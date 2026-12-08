//! Static bundle reconstruction.
//!
//! The pipeline is deliberately boring: detect a module table, wrap each factory as
//! a CommonJS module, run semantics-preserving rewrites, derive names from evidence,
//! and rebuild a loadable tree with a manifest. Nothing in this crate executes the
//! input, opens a socket, or reads a clock.
//!
//! Issue spans in `manifest.json` refer to the module text at the moment the issue was
//! recorded. The `original` range always refers to the input bytes.

pub mod profiles;
pub mod transform;
pub mod verify;

pub(crate) mod analysis;
pub(crate) mod calls;
pub(crate) mod edits;
pub(crate) mod eval;
pub(crate) mod extract;
pub(crate) mod format;
pub(crate) mod passes;
pub(crate) mod sandbox;
pub(crate) mod util;

pub use extract::bun::{BunBundle, BunExtractedModule, extract_bun_sfe};
pub use extract::esm::{lift_cjs_esmodule, lift_webpack_esm};
pub use extract::gtm::{GtmContainer, GtmMacro, GtmTag, extract_gtm_container};
pub use extract::webext::{
    ExecutionWorld, ExtensionManifest, ExtensionReport, ExtensionScriptRecord, ExtensionSummary,
    MessageBusEdge, is_unpacked_extension_dir,
};
pub use profiles::ProfileSet;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::Path;

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_span::{GetSpan, Span};
use rayon::prelude::*;
use serde::Serialize;

use crate::analysis::name::{Name, Registry};
use crate::analysis::{inspect, name, vendor_splice};
use crate::edits::{Edit, apply, normalize};
use crate::extract::bundle::RawModule;
use crate::extract::{bundle, data_uri, esm, gtm, html, polyglot, sourcemap, wasm};
use crate::transform::{Issue, Stats};

/// Input shape that produced the recovered tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Format {
    Bundle,
    SingleFile,
}

/// Byte range in the original input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Origin {
    pub start: u32,
    pub end: u32,
}

/// What the pipeline is allowed to rewrite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    /// Fold string arrays, constants, escapes, and numeric expressions.
    pub fold: bool,
    /// Remove literal branches and prove conditional expressions.
    pub prune: bool,
    /// Rewrite resolved `require` specifiers to recovered module paths.
    pub rewrite_requires: bool,
    /// Reprint each module with stable indentation before rewriting it.
    pub pretty: bool,
    /// Print progress and per-module change summaries to stderr.
    pub progress: bool,
    /// Also render the recovered tree as one flat `.deobfuscate.js` file.
    pub flat: bool,
    /// Opt-in: collapse boilerplate telemetry wrappers (e.g. `_sentryDebugIds`).
    pub strip_telemetry: bool,
    /// Opt-in: prepend a structured audit header comment to recovered modules.
    pub header: bool,
    /// Opt-in (analysis-only): simplify execution-trace canary wrappers (`Y4[k] = tt(n)`).
    pub analysis_simplify: bool,
    /// Opt-in: lift recovered CommonJS / Webpack modules into ES module `import`/`export`.
    pub esm: bool,
    /// Opt-in (requires Cargo feature `wasm-eval`): instantiate embedded import-free WASM
    /// init/decryptor functions inside a fuel- and memory-capped `wasmi` sandbox.
    pub wasm_eval: bool,
    /// Opt-in (requires Cargo feature `sandbox-boa`): enable bounded pure-Rust `boa_engine`
    /// sandbox unpacking and differential equivalence rollback verification.
    pub allow_sandbox: bool,
    /// Optional technology hint profiles (pure ECMAScript core always runs).
    pub profiles: ProfileSet,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            fold: true,
            prune: true,
            rewrite_requires: true,
            pretty: true,
            progress: false,
            flat: false,
            strip_telemetry: false,
            header: false,
            analysis_simplify: false,
            esm: false,
            wasm_eval: false,
            allow_sandbox: false,
            profiles: ProfileSet::default(),
        }
    }
}

/// One module in the manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModuleRecord {
    /// Original bundler id, for example `./src/index.js` or `0`.
    pub id: String,
    pub slug: String,
    pub path: String,
    pub entry: bool,
    pub standalone: bool,
    pub original: Origin,
    pub bytes_in: usize,
    pub bytes_out: usize,
    /// Original ids of literal `require` targets, sorted.
    pub dependencies: Vec<String>,
    pub stats: Stats,
    pub name: Name,
    pub issues: Vec<Issue>,
}

/// Aggregate counters. Sorted and count-based; no timings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Totals {
    pub modules: usize,
    pub strings: usize,
    pub constants: usize,
    pub branches: usize,
    pub calls: usize,
    pub specialized: usize,
    pub dispatchers: usize,
    pub scaffold: usize,
    pub objects: usize,
    pub accessors: usize,
    pub inlined: usize,
    pub unflattened: usize,
    pub dead: usize,
    pub rotations: usize,
    pub issues: usize,
    pub unresolved: usize,
    pub bytes_in: usize,
    pub bytes_out: usize,
}

/// Deterministic description of the recovered tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Manifest {
    pub schema: u32,
    /// Input file name only; never an absolute path.
    pub input: String,
    pub format: Format,
    pub entry: Option<String>,
    pub totals: Totals,
    pub modules: Vec<ModuleRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Node {
    pub id: String,
    pub slug: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Edge {
    pub from: String,
    /// Original module id when the edge resolves, otherwise `null`.
    pub to: Option<String>,
    pub specifier: String,
    pub kind: String,
    pub resolved: bool,
    /// `true` for bare specifiers such as `fs` or an npm package.
    pub external: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Graph {
    pub schema: u32,
    pub entry: Option<String>,
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnresolvedItem {
    pub module: String,
    pub path: String,
    pub specifier: String,
    pub kind: String,
    pub start: u32,
    pub end: u32,
    pub original_start: u32,
    pub original_end: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Unresolved {
    pub schema: u32,
    pub items: Vec<UnresolvedItem>,
}

/// A file to write into the recovered tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputFile {
    /// Path relative to the output directory, using `/`.
    pub path: String,
    pub contents: String,
}

/// Everything produced by one reconstruction run.
#[derive(Debug, Clone)]
pub struct Report {
    pub manifest: Manifest,
    pub graph: Graph,
    pub unresolved: Unresolved,
    /// Function symbols, spans, parameters, and callee labels per module.
    pub(crate) symbols: inspect::Symbols,
    /// Same-module call graph built from the symbol index.
    pub(crate) callgraph: inspect::CallGraph,
    /// Decoded string literals with their enclosing symbol.
    pub(crate) strings: inspect::StringTable,
    /// Fingerprints for the original input, independent of the recovered tree.
    pub signals: prism::signal::Report,
    /// Optional source-map summary attached by the caller.
    pub(crate) source_map: Option<sourcemap::SourceMapInfo>,
    pub files: Vec<OutputFile>,
}

impl Report {
    /// Runs the pipeline. This is pure with respect to the filesystem.
    #[must_use]
    pub fn run(input: &Path, source: &str, options: &Options) -> Self {
        let polyglot_carved = has_polyglot_prefix(source)
            .then(|| polyglot::detect_and_carve(source.as_bytes()))
            .flatten();
        let (effective_source, polyglot_issue): (std::borrow::Cow<'_, str>, Option<Issue>) =
            if let Some(res) = polyglot_carved {
                (
                    std::borrow::Cow::Owned(res.payloads.join("\n")),
                    Some(Issue::new("polyglot", res.detail, 0, 0)),
                )
            } else {
                (std::borrow::Cow::Borrowed(source), None)
            };
        let source = effective_source.as_ref();
        let bundle::Detected {
            modules,
            entry,
            tables,
            aliases,
        } = bundle::detect(input, source);
        let format = if tables == 0 {
            Format::SingleFile
        } else {
            Format::Bundle
        };
        let inline_map = sourcemap::extract_inline_data_uri(source);

        if options.progress {
            tracing::debug!(
                "deobfuscating {} ({} module(s))",
                input.display(),
                modules.len()
            );
        }
        let module_count = modules.len();
        let prepare_one = |raw: RawModule| -> Prepared {
            let sm_origin = inline_map
                .as_ref()
                .map(|map| (map, source, raw.original_start, raw.code_prefix));
            let mut outcome = transform::run_with_bundle_source_map(
                &raw.code,
                options.fold,
                options.prune,
                options.pretty,
                options.profiles,
                sm_origin,
                options.analysis_simplify,
                options.allow_sandbox,
            );
            if raw.standalone && raw.code.len() >= 1500 {
                let analyzed = prism::analyze_file(input, &raw.code, |unit| {
                    vendor_splice::detect_vendor_splices(unit)
                });
                for finding in analyzed.value {
                    outcome.issues.push(Issue::new(
                        "vendor-splice",
                        format!(
                            "suspicious spliced statement #{} (score={}): {}",
                            finding.statement_index,
                            finding.score,
                            finding.reasons.join("; ")
                        ),
                        finding.start,
                        finding.end,
                    ));
                }
            }
            let mut requires = scan_requires(&outcome.code, raw.require_param.as_deref(), &aliases);
            for call in &mut requires {
                let module_span = outcome.original_span(Span::new(call.start, call.end));
                let input_span = to_input(&raw, module_span);
                call.original_start = input_span.start;
                call.original_end = input_span.end;
            }
            let derived = name::derive(&raw.id, &outcome.code);
            Prepared {
                code: outcome.code,
                stats: outcome.stats,
                issues: outcome.issues,
                requires,
                name: derived,
                slug: String::new(),
                path: String::new(),
                entry: false,
                raw,
            }
        };
        let mut prepared: Vec<Prepared> = if module_count > 1 && !options.progress {
            // Multi-module bundles deobfuscate in parallel across cores; the
            // sort by `raw.id` right below preserves 100% deterministic output.
            modules.into_par_iter().map(prepare_one).collect()
        } else {
            let mut out = Vec::with_capacity(module_count);
            for (index, raw) in modules.into_iter().enumerate() {
                if options.progress {
                    tracing::debug!("[{}/{}] {}", index + 1, module_count, raw.id);
                }
                let p = prepare_one(raw);
                if options.progress {
                    tracing::debug!(
                        "    calls={} constants={} dead={} issues={} bytes {} -> {}",
                        p.stats.calls,
                        p.stats.constants,
                        p.stats.dead,
                        p.issues.len(),
                        p.raw.code.len(),
                        p.code.len()
                    );
                }
                out.push(p);
            }
            out
        };
        prepared.sort_by(|left, right| left.raw.id.cmp(&right.raw.id));
        if let Some(issue) = polyglot_issue
            && let Some(first) = prepared.first_mut()
        {
            first.issues.push(issue);
        }
        let gtm_container = gtm::extract_gtm_container(source);
        if let Some(ref gtm) = gtm_container
            && let Some(first) = prepared.first_mut()
        {
            first.issues.push(Issue::new(
                "gtm-container",
                format!(
                    "extracted {} macro(s), {} tag(s), {} predicate(s), {} rule(s)",
                    gtm.macros.len(),
                    gtm.tags.len(),
                    gtm.predicate_count,
                    gtm.rule_count
                ),
                0,
                0,
            ));
        }

        let mut registry = Registry::default();
        let mut used_paths = BTreeSet::new();
        for (index, module) in prepared.iter_mut().enumerate() {
            module.slug = registry.unique(&module.name.value);
            let ordinal = index + 1;
            let base = module_path(&module.raw.id)
                .unwrap_or_else(|| format!("modules/{ordinal:03}_{}.js", module.slug));
            module.path = unique_path(base, &mut used_paths);
            module.entry = entry.as_deref() == Some(module.raw.id.as_str());
        }

        let paths: BTreeMap<String, String> = prepared
            .iter()
            .map(|module| (module.raw.id.clone(), module.path.clone()))
            .collect();
        let mut entry_path = entry.as_ref().and_then(|id| paths.get(id)).cloned();
        // A standalone file is its own entry point. Without this, `index.js`
        // exports an empty object and running the recovered tree prints
        // nothing, which breaks behavioral equivalence for every single-file
        // input.
        if entry_path.is_none()
            && format == Format::SingleFile
            && prepared.len() == 1
            && let Some(module) = prepared.first_mut()
        {
            module.entry = true;
            entry_path = Some(module.path.clone());
        }

        let mut files = Vec::with_capacity(prepared.len() + 1);
        let mut records = Vec::with_capacity(prepared.len());
        let mut edges = Vec::new();
        let mut unresolved_items = Vec::new();
        let mut inspection = inspect::Inspection::default();
        let mut totals = Totals::default();

        let mut wasm_artifacts: Vec<wasm::WasmArtifact> = Vec::new();
        let mut wasm_index = 0usize;
        let mut embedded_scripts: Vec<data_uri::EmbeddedScript> = Vec::new();
        let mut embedded_index = 0usize;

        for module in &mut prepared {
            // Shift transform issues from module-relative coordinates to bundle
            // input coordinates before appending unresolved `require` issues
            // (whose `original_*` spans were already mapped to input coordinates).
            for issue in &mut module.issues {
                let module_span = Span::new(issue.original_start, issue.original_end);
                let input_span = to_input(&module.raw, module_span);
                issue.original_start = input_span.start;
                issue.original_end = input_span.end;
            }

            let mut rewrites = Vec::new();
            let mut dependencies = BTreeSet::new();
            for call in &module.requires {
                dependencies.insert(call.specifier.clone());
                if let Some(target) = paths.get(&call.specifier) {
                    if options.rewrite_requires {
                        let specifier = relative_specifier(&module.path, target);
                        let replacement = if call.whole_call {
                            format!("require(\"{specifier}\")")
                        } else {
                            format!("\"{specifier}\"")
                        };
                        rewrites.push(Edit::new(call.start, call.end, replacement));
                    }
                    edges.push(Edge {
                        from: module.raw.id.clone(),
                        to: Some(call.specifier.clone()),
                        specifier: call.specifier.clone(),
                        kind: "require".to_owned(),
                        resolved: true,
                        external: false,
                    });
                } else {
                    let external = is_external(&call.specifier);
                    edges.push(Edge {
                        from: module.raw.id.clone(),
                        to: None,
                        specifier: call.specifier.clone(),
                        kind: "require".to_owned(),
                        resolved: false,
                        external,
                    });
                    if !external {
                        let mut issue = Issue::new(
                            "require",
                            format!("unresolved specifier {:?}", call.specifier),
                            call.start,
                            call.end,
                        );
                        issue.original_start = call.original_start;
                        issue.original_end = call.original_end;
                        module.issues.push(issue);
                        unresolved_items.push(UnresolvedItem {
                            module: module.raw.id.clone(),
                            path: module.path.clone(),
                            specifier: call.specifier.clone(),
                            kind: "require".to_owned(),
                            start: call.start,
                            end: call.end,
                            original_start: call.original_start,
                            original_end: call.original_end,
                        });
                    }
                }
            }
            module.issues.sort_by(|left, right| {
                left.start
                    .cmp(&right.start)
                    .then_with(|| left.kind.cmp(&right.kind))
                    .then_with(|| left.detail.cmp(&right.detail))
            });
            module.issues.dedup();

            let mut code = apply(&module.code, &normalize(rewrites));
            if options.esm {
                code = esm::lift_webpack_esm(&code, module.raw.require_param.as_deref());
                code = esm::lift_cjs_esmodule(&code);
            }
            if options.strip_telemetry {
                code = format::audit::strip_telemetry_wrappers(&code, options.profiles);
            }
            let wasm_start = wasm_artifacts.len();
            wasm_artifacts.extend(wasm::extract_from_module(
                &module.path,
                &code,
                options.wasm_eval,
                &mut wasm_index,
            ));
            let emb_start = embedded_scripts.len();
            embedded_scripts.extend(data_uri::extract_from_module(
                &module.path,
                &code,
                options,
                &mut embedded_index,
            ));
            embedded_scripts.extend(html::extract_canvas_lsb_from_module(
                &module.path,
                &code,
                options,
                &mut embedded_index,
            ));
            if options.header {
                let hdr = format::audit::build_audit_header(
                    input,
                    &module.raw.id,
                    &module.stats,
                    &module.issues,
                    &code,
                    &wasm_artifacts[wasm_start..],
                    &embedded_scripts[emb_start..],
                );
                code = format!("{hdr}{code}");
            }
            inspection.merge(inspect::Inspection::analyze(&module.path, &code));
            let bytes_in = module.raw.code.len();
            let bytes_out = code.len();

            totals.modules += 1;
            totals.strings += module.stats.strings;
            totals.constants += module.stats.constants;
            totals.branches += module.stats.branches;
            totals.calls += module.stats.calls;
            totals.specialized += module.stats.specialized;
            totals.dispatchers += module.stats.dispatchers;
            totals.scaffold += module.stats.scaffold;
            totals.objects += module.stats.objects;
            totals.accessors += module.stats.accessors;
            totals.inlined += module.stats.inlined;
            totals.unflattened += module.stats.unflattened;
            totals.dead += module.stats.dead;
            totals.rotations += usize::from(module.stats.rotation);
            totals.issues += module.issues.len();
            totals.bytes_in += bytes_in;
            totals.bytes_out += bytes_out;

            records.push(ModuleRecord {
                id: module.raw.id.clone(),
                slug: module.slug.clone(),
                path: module.path.clone(),
                entry: module.entry,
                standalone: module.raw.standalone,
                original: Origin {
                    start: module.raw.original_start,
                    end: module.raw.original_end,
                },
                bytes_in,
                bytes_out,
                dependencies: dependencies.into_iter().collect(),
                stats: module.stats,
                name: module.name.clone(),
                issues: module.issues.clone(),
            });
            files.push(OutputFile {
                path: module.path.clone(),
                contents: code,
            });
        }

        totals.unresolved = unresolved_items.len();
        edges.sort_by(|left, right| {
            left.from
                .cmp(&right.from)
                .then_with(|| left.specifier.cmp(&right.specifier))
                .then_with(|| left.to.cmp(&right.to))
        });
        unresolved_items.sort_by(|left, right| {
            left.module
                .cmp(&right.module)
                .then_with(|| left.specifier.cmp(&right.specifier))
                .then_with(|| left.start.cmp(&right.start))
        });

        let index = match &entry_path {
            Some(path) => {
                format!("// Recovered entry point.\nmodule.exports = require(\"./{path}\");\n")
            }
            None => format!(
                "// No entry point was detected across {} recovered module(s).\nmodule.exports = {{}};\n",
                prepared.len()
            ),
        };
        files.push(OutputFile {
            path: "index.js".to_owned(),
            contents: index,
        });

        if !wasm_artifacts.is_empty() {
            for artifact in &wasm_artifacts {
                files.push(OutputFile {
                    path: artifact.wat_path.clone(),
                    contents: artifact.wat.clone(),
                });
            }
            if let Ok(summary_json) = serde_json::to_string_pretty(&wasm_artifacts) {
                files.push(OutputFile {
                    path: "wasm/summary.json".to_owned(),
                    contents: format!("{summary_json}\n"),
                });
            }
        }

        if let Some(gtm) = gtm_container {
            for m in gtm.macros {
                let raw_len = m.code.len();
                let rec = transform::run_with_profiles(
                    &m.code,
                    options.fold,
                    options.prune,
                    options.pretty,
                    options.profiles,
                );
                let index = embedded_index;
                embedded_index += 1;
                embedded_scripts.push(data_uri::EmbeddedScript {
                    index,
                    source_module: format!("gtm:macro:{}", m.name),
                    encoding: "gtm-macro".to_owned(),
                    bytes_raw: raw_len,
                    bytes_recovered: rec.code.len(),
                    path: format!("embedded/script_{index}.js"),
                    code: rec.code,
                });
            }
            for tag in gtm.tags {
                for script in tag.scripts {
                    let raw_len = script.len();
                    let rec = transform::run_with_profiles(
                        &script,
                        options.fold,
                        options.prune,
                        options.pretty,
                        options.profiles,
                    );
                    let index = embedded_index;
                    embedded_index += 1;
                    embedded_scripts.push(data_uri::EmbeddedScript {
                        index,
                        source_module: format!("gtm:tag:{}", tag.name),
                        encoding: "gtm-tag-html".to_owned(),
                        bytes_raw: raw_len,
                        bytes_recovered: rec.code.len(),
                        path: format!("embedded/script_{index}.js"),
                        code: rec.code,
                    });
                }
            }
        }

        if !embedded_scripts.is_empty() {
            for script in &embedded_scripts {
                files.push(OutputFile {
                    path: script.path.clone(),
                    contents: script.code.clone(),
                });
            }
            if let Ok(summary_json) = serde_json::to_string_pretty(&embedded_scripts) {
                files.push(OutputFile {
                    path: "embedded/summary.json".to_owned(),
                    contents: format!("{summary_json}\n"),
                });
            }
        }

        let manifest = Manifest {
            schema: 2,
            input: input_name(input),
            format,
            entry: entry_path.clone(),
            totals,
            modules: records,
        };
        let graph = Graph {
            schema: 2,
            entry: entry_path,
            nodes: prepared
                .iter()
                .map(|module| Node {
                    id: module.raw.id.clone(),
                    slug: module.slug.clone(),
                    path: module.path.clone(),
                })
                .collect(),
            edges,
        };
        let unresolved = Unresolved {
            schema: 2,
            items: unresolved_items,
        };
        let (symbols, callgraph, strings) = inspection.into_parts();
        let signals = prism::signal::Report::run(input, source);

        Self {
            manifest,
            graph,
            unresolved,
            symbols,
            callgraph,
            strings,
            signals,
            source_map: inline_map,
            files,
        }
    }

    /// Renders the recovered tree as one readable JavaScript file.
    ///
    /// The entry module comes first and remaining modules follow under a comment
    /// banner. Specifiers are left exactly as recovered, so a flat file is a
    /// reading aid rather than a loadable bundle.
    #[must_use]
    pub fn flat_source(&self) -> String {
        let mut by_path: BTreeMap<&str, &OutputFile> = BTreeMap::new();
        for file in &self.files {
            by_path.insert(file.path.as_str(), file);
        }
        let mut records: Vec<&ModuleRecord> = self.manifest.modules.iter().collect();
        // Order entry modules first, preserving manifest order otherwise.
        records.sort_by_key(|record| !record.entry);
        let modules: Vec<(&str, &OutputFile)> = records
            .into_iter()
            .filter_map(|record| {
                by_path
                    .get(record.path.as_str())
                    .map(|file| (record.id.as_str(), *file))
            })
            .collect();
        if modules.len() == 1 {
            return modules[0].1.contents.clone();
        }
        let mut out = String::new();
        for (id, module) in modules {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&format!("// ---- module {id} ----\n"));
            out.push_str(&module.contents);
            out.push('\n');
        }
        out
    }

    /// Attaches a validated source-map summary to the report.
    ///
    /// The caller owns reading the map from disk; `Report::run` stays pure.
    pub fn attach_source_map(&mut self, json: &str) -> Result<(), String> {
        self.source_map = Some(sourcemap::parse(json)?);
        Ok(())
    }

    /// Writes the recovered tree and the JSON artifacts.
    pub fn write(&self, out: &Path) -> io::Result<()> {
        fs::create_dir_all(out.join("modules"))?;
        for file in &self.files {
            let path = out.join(&file.path);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(path, &file.contents)?;
        }
        write_json(&out.join("manifest.json"), &self.manifest)?;
        write_json(&out.join("graph.json"), &self.graph)?;
        write_json(&out.join("unresolved.json"), &self.unresolved)?;
        write_json(&out.join("symbols.json"), &self.symbols)?;
        write_json(&out.join("callgraph.json"), &self.callgraph)?;
        write_json(&out.join("strings.json"), &self.strings)?;
        let signals = self
            .signals
            .to_json()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        fs::write(out.join("signals.json"), signals)?;
        if let Some(source_map) = &self.source_map {
            let source_map = source_map
                .to_json()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            fs::write(out.join("sourcemap.json"), source_map)?;
        }
        Ok(())
    }
}

struct Prepared {
    raw: RawModule,
    code: String,
    stats: Stats,
    issues: Vec<Issue>,
    requires: Vec<Require>,
    name: Name,
    slug: String,
    path: String,
    entry: bool,
}

#[derive(Debug, Clone)]
struct Require {
    specifier: String,
    /// Span of the literal argument in the recovered module text.
    start: u32,
    end: u32,
    /// Corresponding span in the original bundle.
    original_start: u32,
    original_end: u32,
    /// `true` when the span covers the whole call, not just its argument.
    whole_call: bool,
}

fn to_input(raw: &RawModule, span: Span) -> Span {
    let (start, end) = if raw.standalone {
        (span.start, span.end)
    } else {
        (
            raw.original_start
                .saturating_add(span.start.saturating_sub(raw.code_prefix)),
            raw.original_start
                .saturating_add(span.end.saturating_sub(raw.code_prefix)),
        )
    };
    Span::new(start.min(raw.original_end), end.min(raw.original_end))
}

/// Maps a path-like module id to a recovered path, preserving directories.
fn module_path(id: &str) -> Option<String> {
    if id.chars().all(|ch| ch.is_ascii_digit()) {
        return None;
    }
    let normalized = id.strip_prefix("./").unwrap_or(id).replace('\\', "/");
    if normalized.starts_with('/') || normalized.contains(':') {
        return None;
    }
    let path_like = normalized.contains('/')
        || matches!(
            normalized.rsplit_once('.').map(|(_, extension)| extension),
            Some("js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" | "mts" | "cts")
        );
    if !path_like {
        return None;
    }
    let mut segments = Vec::new();
    for segment in normalized.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return None;
        }
        let clean = sanitize_segment(segment);
        if clean.is_empty() {
            return None;
        }
        segments.push(clean);
    }
    let last = segments.last_mut()?;
    let stem = last
        .rsplit_once('.')
        .map_or(last.as_str(), |(stem, _)| stem);
    if stem.is_empty() {
        return None;
    }
    *last = format!("{stem}.js");
    let path = segments.join("/");
    let reserved = path == "index.js"
        || path == "manifest.json"
        || path == "graph.json"
        || path == "unresolved.json"
        || path == "signals.json"
        || path == "sourcemap.json"
        || path == "symbols.json"
        || path == "callgraph.json"
        || path == "strings.json";
    if reserved { None } else { Some(path) }
}

fn sanitize_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for ch in segment.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out.trim_matches('.').to_owned()
}

fn unique_path(base: String, used: &mut BTreeSet<String>) -> String {
    if used.insert(base.clone()) {
        return base;
    }
    let (stem, extension) = base
        .rsplit_once('.')
        .map_or((base.as_str(), "js"), |(stem, extension)| (stem, extension));
    let mut counter = 2;
    loop {
        let candidate = format!("{stem}_{counter}.{extension}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        counter += 1;
    }
}

/// Relative CommonJS specifier from one recovered file to another.
fn relative_specifier(from: &str, to: &str) -> String {
    let from_segments: Vec<&str> = from.split('/').collect();
    let to_segments: Vec<&str> = to.split('/').collect();
    let from_dirs = &from_segments[..from_segments.len().saturating_sub(1)];
    let to_dirs = &to_segments[..to_segments.len().saturating_sub(1)];
    let mut common = 0;
    while common < from_dirs.len() && common < to_dirs.len() && from_dirs[common] == to_dirs[common]
    {
        common += 1;
    }
    let mut parts: Vec<&str> =
        std::iter::repeat_n("..", from_dirs.len().saturating_sub(common)).collect();
    parts.extend_from_slice(&to_segments[common..]);
    if parts.is_empty() {
        return "./".to_owned();
    }
    let joined = parts.join("/");
    if joined.starts_with("..") {
        joined
    } else {
        format!("./{joined}")
    }
}

fn input_name(input: &Path) -> String {
    input
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or("input.js")
        .to_owned()
}

fn is_external(specifier: &str) -> bool {
    !(specifier.starts_with('.')
        || specifier.starts_with('/')
        || (!specifier.is_empty() && specifier.chars().all(|ch| ch.is_ascii_digit())))
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    let mut text = serde_json::to_string_pretty(value)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    text.push('\n');
    fs::write(path, text)
}

fn scan_requires(
    code: &str,
    require_param: Option<&str>,
    aliases: &BTreeMap<String, String>,
) -> Vec<Require> {
    if require_param.is_none() && aliases.is_empty() {
        return Vec::new();
    }
    let analyzed = prism::analyze_file(Path::new("module.js"), code, |unit| {
        let mut visitor = RequireVisitor {
            require_param,
            aliases,
            calls: Vec::new(),
        };
        visitor.visit_program(unit.program);
        visitor.calls
    });
    analyzed.value
}

struct RequireVisitor<'a> {
    require_param: Option<&'a str>,
    aliases: &'a BTreeMap<String, String>,
    calls: Vec<Require>,
}

impl<'a> Visit<'a> for RequireVisitor<'_> {
    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        let mut is_require_call = false;
        if let Expression::Identifier(callee) = &call.callee {
            let name = callee.name.as_str();
            if let Some(specifier) = self.aliases.get(name) {
                if call.arguments.is_empty() {
                    let span = call.span;
                    self.calls.push(Require {
                        specifier: specifier.clone(),
                        start: span.start,
                        end: span.end,
                        original_start: span.start,
                        original_end: span.end,
                        whole_call: true,
                    });
                }
                walk::walk_call_expression(self, call);
                return;
            }
            if self.require_param == Some(name) {
                is_require_call = true;
            }
        } else if let Expression::StaticMemberExpression(member) = &call.callee
            && let Expression::Identifier(obj) = &member.object
            && self.require_param == Some(obj.name.as_str())
            && matches!(member.property.name.as_str(), "r" | "i")
        {
            is_require_call = true;
        }
        if is_require_call && call.arguments.len() == 1 {
            let specifier = match &call.arguments[0] {
                Argument::StringLiteral(literal) => literal.value.as_str().map(ToOwned::to_owned),
                Argument::NumericLiteral(literal) => {
                    Some(crate::util::format_number(literal.value))
                }
                _ => None,
            };
            if let Some(specifier) = specifier {
                let span = call.arguments[0].span();
                self.calls.push(Require {
                    specifier,
                    start: span.start,
                    end: span.end,
                    original_start: span.start,
                    original_end: span.end,
                    whole_call: false,
                });
            }
        }
        walk::walk_call_expression(self, call);
    }
}

#[cfg(test)]
mod tests;

fn has_polyglot_prefix(source: &str) -> bool {
    if source.starts_with("GIF89a/*")
        || source.starts_with("GIF87a/*")
        || source.starts_with("%PDF-")
    {
        return true;
    }
    let trim = source.trim_start();
    let head = trim.get(..16).unwrap_or(trim).to_ascii_lowercase();
    head.starts_with("<!doctype")
        || head.starts_with("<html")
        || head.starts_with("<svg")
        || head.starts_with("<script")
}
