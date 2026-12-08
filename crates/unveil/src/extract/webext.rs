//! Browser extension (Chrome MV2/MV3 `.crx`, Firefox `.xpi`, and unpacked
//! extension directories) manifest analyzer, multi-world deobfuscation driver,
//! and cross-world message-bus / privileged-sink report builder.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::Path;

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::extract::{sourcemap, zip};
use crate::profiles::ProfileSet;
use crate::transform::{Issue, Stats};
use crate::util::{static_key, strip_parens};
use crate::{Options, OutputFile};

const SCHEMA: u32 = 1;

/// Execution world of a script inside a browser extension.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExecutionWorld {
    Background,
    ContentIsolated,
    ContentMain,
    Popup,
    Options,
    Devtools,
    SidePanel,
    Sandbox,
    Offscreen,
    UserScripts,
    WebAccessible,
    Chunk,
}

/// Parsed MV2/MV3 `manifest.json` summary.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExtensionManifest {
    pub manifest_version: u64,
    pub name: Option<String>,
    pub version: Option<String>,
    pub permissions: Vec<String>,
    pub optional_permissions: Vec<String>,
    pub host_permissions: Vec<String>,
    pub declarative_net_request_rulesets: Vec<String>,
    pub web_accessible_resources: Vec<String>,
}

/// Deobfuscation & capability summary for one JS file inside the extension.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionScriptRecord {
    pub path: String,
    pub worlds: Vec<ExecutionWorld>,
    pub content_matches: Vec<String>,
    pub bytes_in: usize,
    pub bytes_out: usize,
    pub source_map_used: bool,
    pub stats: Stats,
    pub issues: Vec<Issue>,
    pub privileged_apis: Vec<String>,
    pub message_sends: Vec<String>,
    pub message_listeners: Vec<String>,
    pub dynamic_flags: Vec<String>,
    pub sandbox_post_message: bool,
    pub window_message_listener: bool,
}

/// Cross-world message-bus link inferred between emitters and listeners.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MessageBusEdge {
    pub from: String,
    pub from_world: ExecutionWorld,
    pub to: String,
    pub to_world: ExecutionWorld,
    pub channel: String,
}

/// A sandbox-to-privileged bridge: a sandboxed script posts a message that a
/// privileged script feeds to a dynamic code sink.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SandboxEvalBridgeEdge {
    pub from: String,
    pub from_world: ExecutionWorld,
    pub to: String,
    pub to_world: ExecutionWorld,
    pub eval_api: String,
}

/// A non-JS extension asset finding (binary or locale JSON payload).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ExtensionAssetAudit {
    pub path: String,
    pub kind: String,
    pub detail: String,
    pub bytes: usize,
}

/// A declarativeNetRequest rule that modifies or strips a response header.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DnrHeaderAudit {
    /// Static ruleset path, or the script path that registered a dynamic rule.
    pub source: String,
    /// `true` for `updateDynamicRules` / `updateSessionRules` registrations.
    pub dynamic: bool,
    pub rule_id: Option<String>,
    pub header: String,
    pub operation: String,
    pub value: Option<String>,
    /// True for `Content-Security-Policy` or `Content-Security-Policy-Report-Only`.
    pub csp: bool,
}

/// Complete serializable summary written to `extension_report.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionSummary {
    pub schema: u32,
    pub input: String,
    pub manifest: ExtensionManifest,
    pub total_scripts: usize,
    pub total_issues: usize,
    pub scripts: Vec<ExtensionScriptRecord>,
    pub message_bus: Vec<MessageBusEdge>,
    pub sandbox_eval_bridges: Vec<SandboxEvalBridgeEdge>,
    pub asset_audit: Vec<ExtensionAssetAudit>,
    pub dnr_header_audit: Vec<DnrHeaderAudit>,
}

/// Full output of deobfuscating a browser extension (`.crx`, `.xpi`, or unpacked dir).
#[derive(Debug, Clone)]
pub struct ExtensionReport {
    pub summary: ExtensionSummary,
    pub files: Vec<OutputFile>,
}

impl ExtensionReport {
    /// Unpacks a `.crx`, `.xpi`, or `.zip` browser extension archive and
    /// deobfuscates every script in parallel.
    pub fn run_from_archive(
        input: &Path,
        archive_bytes: &[u8],
        options: &Options,
    ) -> Result<Self, String> {
        let entries = zip::read_archive(archive_bytes)?;
        let mut virtual_fs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for entry in entries {
            virtual_fs.insert(entry.path, entry.data);
        }
        Self::run_from_vfs(input, &virtual_fs, options)
    }

    /// Reads an unpacked browser extension directory (containing `manifest.json`)
    /// and deobfuscates every script in parallel.
    pub fn run_from_dir(dir: &Path, options: &Options) -> Result<Self, String> {
        let mut virtual_fs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        collect_dir_files(dir, dir, &mut virtual_fs)
            .map_err(|e| format!("cannot read extension directory {}: {e}", dir.display()))?;
        Self::run_from_vfs(dir, &virtual_fs, options)
    }

    /// Writes recovered scripts and `extension_report.json` under `output_dir`.
    pub fn write(&self, output_dir: &Path) -> io::Result<()> {
        fs::create_dir_all(output_dir)?;
        for file in &self.files {
            let dest = output_dir.join(&file.path);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(dest, &file.contents)?;
        }
        let report_json = serde_json::to_string_pretty(&self.summary).map_err(io::Error::other)?;
        fs::write(
            output_dir.join("extension_report.json"),
            format!("{report_json}\n"),
        )?;
        Ok(())
    }

    fn run_from_vfs(
        input: &Path,
        vfs: &BTreeMap<String, Vec<u8>>,
        options: &Options,
    ) -> Result<Self, String> {
        let manifest_bytes = vfs
            .get("manifest.json")
            .ok_or("browser extension is missing top-level manifest.json")?;
        let manifest_str =
            std::str::from_utf8(manifest_bytes).map_err(|_| "manifest.json is not valid UTF-8")?;
        let parsed = parse_manifest(manifest_str, vfs)?;

        // Audit static DNR rulesets before any script work. The ruleset is
        // preserved verbatim in the output, so the report is the only place
        // that surfaces CSP/header stripping it performs.
        let mut dnr_header_audit: BTreeSet<DnrHeaderAudit> = BTreeSet::new();
        for rs_path in &parsed.manifest.declarative_net_request_rulesets {
            if let Some(norm) = normalize_rel(rs_path)
                && let Some(bytes) = vfs.get(&norm)
                && let Ok(text) = std::str::from_utf8(bytes)
                && let Ok(value) = serde_json::from_str::<serde_json::Value>(text)
            {
                audit_dnr_json(&value, &norm, false, &mut dnr_header_audit);
            }
        }

        // Enable `webext` + `web` profiles automatically while respecting user options.
        let ext_options = Options {
            profiles: ProfileSet {
                web: true,
                webext: true,
                ..options.profiles
            },
            ..*options
        };

        // Collect real JS files plus inline HTML script bodies as virtual sources.
        let mut js_sources: BTreeMap<String, String> = vfs
            .iter()
            .filter(|(path, _)| is_js_path(path))
            .filter_map(|(path, bytes)| {
                std::str::from_utf8(bytes)
                    .ok()
                    .map(|src| (path.clone(), src.to_owned()))
            })
            .collect();
        js_sources.extend(
            parsed
                .inline_scripts
                .iter()
                .map(|(path, src)| (path.clone(), src.clone())),
        );

        let processed: Vec<(ExtensionScriptRecord, OutputFile, BTreeSet<DnrHeaderAudit>)> =
            js_sources
                .par_iter()
                .filter_map(|(rel_path, source)| {
                    let raw_src = source.as_str();
                    let sibling_map_path = format!("{rel_path}.map");
                    let sibling_map = vfs
                        .get(&sibling_map_path)
                        .and_then(|b| std::str::from_utf8(b).ok())
                        .and_then(|json| sourcemap::parse(json).ok());
                    let inline_map = if sibling_map.is_none() {
                        sourcemap::extract_inline_data_uri(raw_src)
                    } else {
                        None
                    };
                    let active_map = sibling_map.as_ref().or(inline_map.as_ref());

                    let outcome = crate::transform::run_with_source_map(
                        raw_src,
                        ext_options.fold,
                        ext_options.prune,
                        ext_options.pretty,
                        ext_options.profiles,
                        active_map,
                    );
                    let mut code = outcome.code;
                    if ext_options.strip_telemetry {
                        code = crate::format::audit::strip_telemetry_wrappers(
                            &code,
                            ext_options.profiles,
                        );
                    }

                    let signals = scan_extension_signals(&code, rel_path);
                    let mut worlds: Vec<ExecutionWorld> = parsed
                        .script_worlds
                        .get(rel_path)
                        .map(|set| set.iter().cloned().collect())
                        .unwrap_or_default();
                    if worlds.is_empty() {
                        worlds.push(ExecutionWorld::Chunk);
                    }
                    let content_matches = parsed
                        .content_matches
                        .get(rel_path)
                        .map(|set| set.iter().cloned().collect())
                        .unwrap_or_default();

                    let record = ExtensionScriptRecord {
                        path: rel_path.clone(),
                        worlds,
                        content_matches,
                        bytes_in: raw_src.len(),
                        bytes_out: code.len(),
                        source_map_used: active_map.is_some(),
                        stats: outcome.stats,
                        issues: outcome.issues,
                        privileged_apis: signals.privileged_apis.into_iter().collect(),
                        message_sends: signals.message_sends.into_iter().collect(),
                        message_listeners: signals.message_listeners.into_iter().collect(),
                        dynamic_flags: signals.dynamic_flags.into_iter().collect(),
                        sandbox_post_message: signals.sandbox_post_message,
                        window_message_listener: signals.window_message_listener,
                    };
                    let file = OutputFile {
                        path: rel_path.clone(),
                        contents: code,
                    };
                    Some((record, file, signals.dnr_header_audit))
                })
                .collect();

        let mut scripts = Vec::with_capacity(processed.len());
        let mut files = Vec::with_capacity(processed.len() + 1);
        for (rec, file, script_audit) in processed {
            scripts.push(rec);
            files.push(file);
            dnr_header_audit.extend(script_audit);
        }
        scripts.sort_by(|a, b| a.path.cmp(&b.path));
        files.sort_by(|a, b| a.path.cmp(&b.path));
        // Preserve manifest.json and any DNR JSON rulesets alongside recovered scripts.
        files.push(OutputFile {
            path: "manifest.json".to_owned(),
            contents: manifest_str.to_owned(),
        });
        for rs_path in &parsed.manifest.declarative_net_request_rulesets {
            if let Some(norm) = normalize_rel(rs_path)
                && let Some(bytes) = vfs.get(&norm)
                && let Ok(text) = std::str::from_utf8(bytes)
            {
                files.push(OutputFile {
                    path: norm,
                    contents: text.to_owned(),
                });
            }
        }

        let message_bus = build_message_bus(&scripts);
        let sandbox_eval_bridges = build_sandbox_eval_bridges(&scripts);
        let asset_audit = audit_non_js_assets(vfs);
        let total_issues = scripts.iter().map(|s| s.issues.len()).sum();
        let input_label = input.file_name().map_or_else(
            || input.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );

        let summary = ExtensionSummary {
            schema: SCHEMA,
            input: input_label,
            manifest: parsed.manifest,
            total_scripts: scripts.len(),
            total_issues,
            scripts,
            message_bus,
            sandbox_eval_bridges,
            asset_audit,
            dnr_header_audit: dnr_header_audit.into_iter().collect(),
        };
        Ok(Self { summary, files })
    }
}

/// Returns true if `dir` looks like an unpacked browser extension directory
/// (has a readable `manifest.json` declaring `manifest_version`).
#[must_use]
pub fn is_unpacked_extension_dir(dir: &Path) -> bool {
    let manifest_path = dir.join("manifest.json");
    let Ok(text) = fs::read_to_string(manifest_path) else {
        return false;
    };
    serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|v| {
            v.get("manifest_version")
                .and_then(serde_json::Value::as_u64)
        })
        .is_some()
}

struct ParsedManifest {
    manifest: ExtensionManifest,
    script_worlds: BTreeMap<String, BTreeSet<ExecutionWorld>>,
    content_matches: BTreeMap<String, BTreeSet<String>>,
    /// Virtual paths for inline `<script>` bodies keyed to their JS source.
    inline_scripts: BTreeMap<String, String>,
}

fn parse_manifest(json: &str, vfs: &BTreeMap<String, Vec<u8>>) -> Result<ParsedManifest, String> {
    let val: serde_json::Value =
        serde_json::from_str(json).map_err(|e| format!("invalid manifest.json: {e}"))?;
    let obj = val
        .as_object()
        .ok_or("manifest.json must be a JSON object")?;
    let mv = obj
        .get("manifest_version")
        .and_then(serde_json::Value::as_u64)
        .ok_or("manifest.json is missing integer `manifest_version`")?;

    let mut manifest = ExtensionManifest {
        manifest_version: mv,
        name: obj
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        version: obj
            .get("version")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        permissions: string_array(obj.get("permissions")),
        optional_permissions: string_array(obj.get("optional_permissions")),
        host_permissions: string_array(obj.get("host_permissions")),
        declarative_net_request_rulesets: Vec::new(),
        web_accessible_resources: Vec::new(),
    };

    let mut script_worlds: BTreeMap<String, BTreeSet<ExecutionWorld>> = BTreeMap::new();
    let mut content_matches: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut inline_scripts: BTreeMap<String, String> = BTreeMap::new();

    let add_script =
        |raw: &str, world: ExecutionWorld, map: &mut BTreeMap<String, BTreeSet<ExecutionWorld>>| {
            if let Some(norm) = normalize_rel(raw) {
                map.entry(norm).or_default().insert(world);
            }
        };

    let scan_html_page = |html_rel: &str,
                          world: ExecutionWorld,
                          map: &mut BTreeMap<String, BTreeSet<ExecutionWorld>>,
                          inline: &mut BTreeMap<String, String>| {
        let Some(norm_html) = normalize_rel(html_rel) else {
            return;
        };
        let Some(bytes) = vfs.get(&norm_html) else {
            return;
        };
        let Ok(html) = std::str::from_utf8(bytes) else {
            return;
        };
        let parent = Path::new(&norm_html).parent();
        let (srcs, inline_bodies) = extract_html_scripts(html);
        for src in srcs {
            let joined = resolve_relative(parent, &src);
            if let Some(norm) = joined {
                map.entry(norm).or_default().insert(world.clone());
            }
        }
        for (index, body) in inline_bodies.into_iter().enumerate() {
            let virtual_path = format!("{norm_html}#inline-{}", index + 1);
            map.entry(virtual_path.clone())
                .or_default()
                .insert(world.clone());
            inline.insert(virtual_path, body);
        }
    };

    // Background world (MV3 service_worker or MV2 scripts/page)
    if let Some(bg) = obj.get("background").and_then(serde_json::Value::as_object) {
        if let Some(sw) = bg.get("service_worker").and_then(serde_json::Value::as_str) {
            add_script(sw, ExecutionWorld::Background, &mut script_worlds);
        }
        for script in string_array(bg.get("scripts")) {
            add_script(&script, ExecutionWorld::Background, &mut script_worlds);
        }
        if let Some(page) = bg.get("page").and_then(serde_json::Value::as_str) {
            scan_html_page(
                page,
                ExecutionWorld::Background,
                &mut script_worlds,
                &mut inline_scripts,
            );
        }
    }

    // Content scripts (ISOLATED vs MAIN world + URL match patterns)
    if let Some(cs_list) = obj
        .get("content_scripts")
        .and_then(serde_json::Value::as_array)
    {
        for cs in cs_list {
            let Some(cs_obj) = cs.as_object() else {
                continue;
            };
            let world = match cs_obj.get("world").and_then(serde_json::Value::as_str) {
                Some("MAIN") => ExecutionWorld::ContentMain,
                Some("USER_SCRIPT") | Some("USER_SCRIPTS") => ExecutionWorld::UserScripts,
                _ => ExecutionWorld::ContentIsolated,
            };
            let matches = string_array(cs_obj.get("matches"));
            for js in string_array(cs_obj.get("js")) {
                if let Some(norm) = normalize_rel(&js) {
                    script_worlds
                        .entry(norm.clone())
                        .or_default()
                        .insert(world.clone());
                    let entry = content_matches.entry(norm).or_default();
                    for m in &matches {
                        entry.insert(m.clone());
                    }
                }
            }
        }
    }

    // User Scripts API: manifest `user_scripts.api_script` and Firefox
    // `USER_SCRIPT` content-script worlds run with elevated extension privileges.
    if let Some(user_scripts) = obj.get("user_scripts") {
        if let Some(api) = user_scripts.as_str() {
            add_script(api, ExecutionWorld::UserScripts, &mut script_worlds);
        } else if let Some(user_obj) = user_scripts.as_object() {
            if let Some(api) = user_obj
                .get("api_script")
                .and_then(serde_json::Value::as_str)
            {
                add_script(api, ExecutionWorld::UserScripts, &mut script_worlds);
            }
            for script in string_array(user_obj.get("scripts")) {
                add_script(&script, ExecutionWorld::UserScripts, &mut script_worlds);
            }
        }
    }

    // UI pages: popup, options, devtools, side panel, sandbox
    for key in ["action", "browser_action", "page_action"] {
        if let Some(popup) = obj
            .get(key)
            .and_then(|v| v.get("default_popup"))
            .and_then(serde_json::Value::as_str)
        {
            scan_html_page(
                popup,
                ExecutionWorld::Popup,
                &mut script_worlds,
                &mut inline_scripts,
            );
        }
    }
    if let Some(page) = obj
        .get("options_ui")
        .and_then(|v| v.get("page"))
        .and_then(serde_json::Value::as_str)
        .or_else(|| obj.get("options_page").and_then(serde_json::Value::as_str))
    {
        scan_html_page(
            page,
            ExecutionWorld::Options,
            &mut script_worlds,
            &mut inline_scripts,
        );
    }
    if let Some(page) = obj.get("devtools_page").and_then(serde_json::Value::as_str) {
        scan_html_page(
            page,
            ExecutionWorld::Devtools,
            &mut script_worlds,
            &mut inline_scripts,
        );
    }
    if let Some(page) = obj
        .get("side_panel")
        .and_then(|v| v.get("default_path"))
        .and_then(serde_json::Value::as_str)
    {
        scan_html_page(
            page,
            ExecutionWorld::SidePanel,
            &mut script_worlds,
            &mut inline_scripts,
        );
    }
    if let Some(pages) = obj
        .get("sandbox")
        .and_then(|v| v.get("pages"))
        .and_then(serde_json::Value::as_array)
    {
        for p in pages.iter().filter_map(serde_json::Value::as_str) {
            scan_html_page(
                p,
                ExecutionWorld::Sandbox,
                &mut script_worlds,
                &mut inline_scripts,
            );
        }
    }

    // Offscreen documents: either declared in the manifest or created at
    // runtime through `chrome.offscreen.createDocument({ url })`.
    if let Some(offscreen) = obj.get("offscreen") {
        if let Some(page) = offscreen.as_str() {
            scan_html_page(
                page,
                ExecutionWorld::Offscreen,
                &mut script_worlds,
                &mut inline_scripts,
            );
        } else if let Some(off_obj) = offscreen.as_object() {
            for key in ["document", "page", "url", "html"] {
                if let Some(page) = off_obj.get(key).and_then(serde_json::Value::as_str) {
                    scan_html_page(
                        page,
                        ExecutionWorld::Offscreen,
                        &mut script_worlds,
                        &mut inline_scripts,
                    );
                }
            }
        }
    }
    for (_, bytes) in vfs.iter().filter(|(path, _)| is_js_path(path)) {
        let Ok(code) = std::str::from_utf8(bytes) else {
            continue;
        };
        for url in extract_offscreen_document_urls(code) {
            scan_html_page(
                &url,
                ExecutionWorld::Offscreen,
                &mut script_worlds,
                &mut inline_scripts,
            );
        }
    }

    // Web-accessible resources (MV2 string array OR MV3 `{ resources: [...] }` objects)
    if let Some(war) = obj
        .get("web_accessible_resources")
        .and_then(serde_json::Value::as_array)
    {
        for item in war {
            if let Some(s) = item.as_str() {
                manifest.web_accessible_resources.push(s.to_owned());
                if is_js_path(s) {
                    add_script(s, ExecutionWorld::WebAccessible, &mut script_worlds);
                }
            } else if let Some(res) = item.get("resources") {
                for r in string_array(Some(res)) {
                    manifest.web_accessible_resources.push(r.clone());
                    if is_js_path(&r) {
                        add_script(&r, ExecutionWorld::WebAccessible, &mut script_worlds);
                    }
                }
            }
        }
    }

    // Declarative Net Request static rulesets
    if let Some(rulesets) = obj
        .get("declarative_net_request")
        .and_then(|v| v.get("rule_resources"))
        .and_then(serde_json::Value::as_array)
    {
        for rs in rulesets {
            if let Some(path) = rs.get("path").and_then(serde_json::Value::as_str) {
                manifest
                    .declarative_net_request_rulesets
                    .push(path.to_owned());
            }
        }
    }

    Ok(ParsedManifest {
        manifest,
        script_worlds,
        content_matches,
        inline_scripts,
    })
}

struct OffscreenUrlScan<'a> {
    urls: &'a mut BTreeSet<String>,
}

impl<'a> Visit<'a> for OffscreenUrlScan<'a> {
    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        let Some(chain) = member_chain(strip_parens(&call.callee)) else {
            return;
        };
        if !matches!(
            chain.as_str(),
            "chrome.offscreen.createDocument" | "browser.offscreen.createDocument"
        ) {
            return;
        }
        let Some(argument) = call.arguments.first().and_then(|arg| arg.as_expression()) else {
            return;
        };
        let Expression::ObjectExpression(object) = strip_parens(argument) else {
            return;
        };
        if let Some(Expression::StringLiteral(url)) = object_prop(object, "url").map(strip_parens)
            && let Some(url) = url.value.as_str()
        {
            self.urls.insert(url.to_owned());
        }
    }
}

fn extract_offscreen_document_urls(code: &str) -> BTreeSet<String> {
    let mut urls = BTreeSet::new();
    let _ = prism::analyze_file(Path::new("ext.js"), code, |unit| {
        OffscreenUrlScan { urls: &mut urls }.visit_program(unit.program);
    });
    urls
}

fn is_csp_header(header: &str) -> bool {
    header.eq_ignore_ascii_case("content-security-policy")
        || header.eq_ignore_ascii_case("content-security-policy-report-only")
}

fn json_rule_id(obj: &serde_json::Map<String, serde_json::Value>) -> Option<String> {
    match obj.get("id")? {
        serde_json::Value::String(text) => Some(text.clone()),
        serde_json::Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

fn push_header_audit(
    out: &mut BTreeSet<DnrHeaderAudit>,
    source: &str,
    dynamic: bool,
    rule_id: Option<String>,
    header: &str,
    operation: &str,
    value: Option<String>,
) {
    if operation.eq_ignore_ascii_case("remove") || is_csp_header(header) {
        out.insert(DnrHeaderAudit {
            source: source.to_owned(),
            dynamic,
            rule_id,
            header: header.to_owned(),
            operation: operation.to_owned(),
            value,
            csp: is_csp_header(header),
        });
    }
}

fn audit_json_modify_headers(
    action: &serde_json::Value,
    source: &str,
    dynamic: bool,
    rule_id: Option<String>,
    out: &mut BTreeSet<DnrHeaderAudit>,
) {
    if !action
        .get("type")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|kind| kind.eq_ignore_ascii_case("modifyHeaders"))
    {
        return;
    }
    for list_key in ["responseHeaders", "requestHeaders"] {
        let Some(headers) = action.get(list_key).and_then(serde_json::Value::as_array) else {
            continue;
        };
        for header in headers {
            let Some(obj) = header.as_object() else {
                continue;
            };
            let Some(name) = obj.get("header").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let Some(operation) = obj.get("operation").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let value = obj
                .get("value")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            push_header_audit(
                out,
                source,
                dynamic,
                rule_id.clone(),
                name,
                operation,
                value,
            );
        }
    }
}

fn audit_dnr_json(
    value: &serde_json::Value,
    source: &str,
    dynamic: bool,
    out: &mut BTreeSet<DnrHeaderAudit>,
) {
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                audit_dnr_json(item, source, dynamic, out);
            }
        }
        serde_json::Value::Object(obj) => {
            if let Some(action) = obj.get("action") {
                audit_json_modify_headers(action, source, dynamic, json_rule_id(obj), out);
            }
            if obj.contains_key("type") {
                audit_json_modify_headers(value, source, dynamic, None, out);
            }
            for key in ["addRules", "rules"] {
                if let Some(rules) = obj.get(key) {
                    audit_dnr_json(rules, source, dynamic, out);
                }
            }
        }
        _ => {}
    }
}

fn object_prop<'a, 'b>(object: &'b ObjectExpression<'a>, key: &str) -> Option<&'b Expression<'a>> {
    object.properties.iter().find_map(|property| {
        let ObjectPropertyKind::ObjectProperty(property) = property else {
            return None;
        };
        if static_key(&property.key).as_deref() == Some(key) {
            Some(&property.value)
        } else {
            None
        }
    })
}

fn expr_string(expr: &Expression<'_>) -> Option<String> {
    match strip_parens(expr) {
        Expression::StringLiteral(literal) => literal.value.as_str().map(str::to_owned),
        Expression::NumericLiteral(literal) => Some(literal.value.to_string()),
        _ => None,
    }
}

fn audit_ast_modify_headers<'a>(
    action: &'a Expression<'a>,
    source: &str,
    rule_id: Option<String>,
    out: &mut BTreeSet<DnrHeaderAudit>,
) {
    let Expression::ObjectExpression(object) = strip_parens(action) else {
        return;
    };
    let Some(kind) = object_prop(object, "type").and_then(expr_string) else {
        return;
    };
    if !kind.eq_ignore_ascii_case("modifyHeaders") {
        return;
    }
    for list_key in ["responseHeaders", "requestHeaders"] {
        let Some(Expression::ArrayExpression(array)) =
            object_prop(object, list_key).map(strip_parens)
        else {
            continue;
        };
        for element in &array.elements {
            let Some(Expression::ObjectExpression(header)) =
                element.as_expression().map(strip_parens)
            else {
                continue;
            };
            let Some(name) = object_prop(header, "header").and_then(expr_string) else {
                continue;
            };
            let Some(operation) = object_prop(header, "operation").and_then(expr_string) else {
                continue;
            };
            let value = object_prop(header, "value").and_then(expr_string);
            push_header_audit(out, source, true, rule_id.clone(), &name, &operation, value);
        }
    }
}

fn audit_ast_dnr_rule<'a>(
    expr: &'a Expression<'a>,
    source: &str,
    out: &mut BTreeSet<DnrHeaderAudit>,
) {
    let Expression::ObjectExpression(object) = strip_parens(expr) else {
        return;
    };
    let rule_id = object_prop(object, "id").and_then(expr_string);
    if let Some(action) = object_prop(object, "action") {
        audit_ast_modify_headers(action, source, rule_id, out);
    }
}

fn audit_ast_dnr_expr<'a>(
    expr: &'a Expression<'a>,
    source: &str,
    out: &mut BTreeSet<DnrHeaderAudit>,
) {
    match strip_parens(expr) {
        Expression::ArrayExpression(array) => {
            for element in &array.elements {
                if let Some(rule) = element.as_expression() {
                    audit_ast_dnr_rule(rule, source, out);
                }
            }
        }
        Expression::ObjectExpression(object) => {
            for key in ["addRules", "rules"] {
                if let Some(rules) = object_prop(object, key) {
                    audit_ast_dnr_expr(rules, source, out);
                }
            }
        }
        _ => {}
    }
}

fn audit_ast_dnr_call(call: &CallExpression<'_>, source: &str, out: &mut BTreeSet<DnrHeaderAudit>) {
    let Some(chain) = member_chain(strip_parens(&call.callee)) else {
        return;
    };
    let Some(rest) = chain
        .strip_prefix("chrome.")
        .or_else(|| chain.strip_prefix("browser."))
    else {
        return;
    };
    if !matches!(
        rest,
        "declarativeNetRequest.updateDynamicRules" | "declarativeNetRequest.updateSessionRules"
    ) {
        return;
    }
    for argument in &call.arguments {
        if let Some(expr) = argument.as_expression() {
            audit_ast_dnr_expr(expr, source, out);
        }
    }
}

type ApiAliases = BTreeMap<String, String>;

/// Resolves an expression to a canonical `chrome.*` chain, following simple
/// variable aliases, `globalThis.chrome`/`browser`, and `Reflect.get` reads.
fn effective_chain(expr: &Expression<'_>, aliases: &ApiAliases) -> Option<String> {
    match strip_parens(expr) {
        Expression::Identifier(id) => {
            let name = id.name.as_str();
            if let Some(chain) = aliases.get(name) {
                return Some(chain.clone());
            }
            if matches!(name, "chrome" | "browser") {
                Some("chrome".to_owned())
            } else {
                None
            }
        }
        Expression::StaticMemberExpression(member) => {
            let property = member.property.name.as_str();
            if matches!(property, "chrome" | "browser")
                && matches!(
                    strip_parens(&member.object),
                    Expression::Identifier(id) if id.name == "globalThis"
                )
            {
                return Some("chrome".to_owned());
            }
            let base = effective_chain(&member.object, aliases)?;
            Some(format!("{base}.{property}"))
        }
        Expression::ComputedMemberExpression(member) => {
            let property = expr_string(&member.expression)?;
            if matches!(property.as_str(), "chrome" | "browser")
                && matches!(
                    strip_parens(&member.object),
                    Expression::Identifier(id) if id.name == "globalThis"
                )
            {
                return Some("chrome".to_owned());
            }
            let base = effective_chain(&member.object, aliases)?;
            Some(format!("{base}.{property}"))
        }
        Expression::CallExpression(call)
            if member_chain(strip_parens(&call.callee)).as_deref() == Some("Reflect.get") =>
        {
            let base = call
                .arguments
                .first()
                .and_then(|arg| arg.as_expression())
                .and_then(|expr| effective_chain(expr, aliases))?;
            let key = call
                .arguments
                .get(1)
                .and_then(|arg| arg.as_expression())
                .and_then(expr_string)?;
            Some(format!("{base}.{key}"))
        }
        _ => None,
    }
}

struct ApiAliasScan<'a> {
    aliases: &'a mut ApiAliases,
}

impl<'a> Visit<'a> for ApiAliasScan<'_> {
    fn visit_variable_declarator(&mut self, decl: &VariableDeclarator<'a>) {
        if let BindingPattern::BindingIdentifier(id) = &decl.id
            && let Some(init) = &decl.init
            && let Some(chain) = effective_chain(init, self.aliases)
        {
            self.aliases.insert(id.name.as_str().to_owned(), chain);
        }
        walk::walk_variable_declarator(self, decl);
    }

    fn visit_assignment_expression(&mut self, assign: &AssignmentExpression<'a>) {
        if assign.operator == oxc_syntax::operator::AssignmentOperator::Assign
            && let AssignmentTarget::AssignmentTargetIdentifier(id) = &assign.left
            && let Some(chain) = effective_chain(&assign.right, self.aliases)
        {
            self.aliases.insert(id.name.as_str().to_owned(), chain);
        }
        walk::walk_assignment_expression(self, assign);
    }
}

#[derive(Default)]
struct ExtensionSignals {
    privileged_apis: BTreeSet<String>,
    message_sends: BTreeSet<String>,
    message_listeners: BTreeSet<String>,
    dynamic_flags: BTreeSet<String>,
    sandbox_post_message: bool,
    window_message_listener: bool,
    dnr_header_audit: BTreeSet<DnrHeaderAudit>,
}

fn scan_extension_signals(code: &str, source: &str) -> ExtensionSignals {
    let mut signals = ExtensionSignals::default();
    let _ = prism::analyze_file(Path::new("ext.js"), code, |unit| {
        let mut aliases = ApiAliases::new();
        ApiAliasScan {
            aliases: &mut aliases,
        }
        .visit_program(unit.program);
        let mut scan = SignalScan {
            out: &mut signals,
            source,
            aliases: &aliases,
        };
        scan.visit_program(unit.program);
    });
    signals
}

struct SignalScan<'a> {
    out: &'a mut ExtensionSignals,
    source: &'a str,
    aliases: &'a ApiAliases,
}

impl<'a> Visit<'a> for SignalScan<'_> {
    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if let Some(chain) = effective_chain(&call.callee, self.aliases)
            .or_else(|| member_chain(strip_parens(&call.callee)))
        {
            if matches!(
                chain.as_str(),
                "parent.postMessage"
                    | "window.parent.postMessage"
                    | "top.postMessage"
                    | "window.top.postMessage"
            ) {
                self.out.sandbox_post_message = true;
            }
            if matches!(
                chain.as_str(),
                "window.addEventListener" | "self.addEventListener" | "globalThis.addEventListener"
            ) && call
                .arguments
                .first()
                .and_then(|arg| arg.as_expression())
                .and_then(expr_string)
                .as_deref()
                == Some("message")
            {
                self.out.window_message_listener = true;
            }
        }
        if let Some(chain) = effective_chain(&call.callee, self.aliases)
            && chain.contains('.')
        {
            if let Some(rest) = chain
                .strip_prefix("chrome.")
                .or_else(|| chain.strip_prefix("browser."))
            {
                let api = format!("webext.{rest}");
                if is_privileged_api(rest) {
                    self.out.privileged_apis.insert(api);
                }
                if matches!(
                    rest,
                    "runtime.sendMessage"
                        | "tabs.sendMessage"
                        | "runtime.connect"
                        | "tabs.connect"
                        | "runtime.sendNativeMessage"
                ) {
                    self.out.message_sends.insert(rest.to_owned());
                }
                if matches!(
                    rest,
                    "runtime.onMessage.addListener"
                        | "runtime.onMessageExternal.addListener"
                        | "runtime.onConnect.addListener"
                        | "runtime.onConnectExternal.addListener"
                ) {
                    self.out.message_listeners.insert(rest.to_owned());
                }
                if rest == "runtime.getURL"
                    || rest == "scripting.executeScript"
                    || rest == "tabs.executeScript"
                {
                    self.out.dynamic_flags.insert(rest.to_owned());
                }
            }
        } else if let Expression::Identifier(id) = strip_parens(&call.callee)
            && matches!(id.name.as_str(), "eval" | "Function" | "importScripts")
        {
            self.out.dynamic_flags.insert(id.name.as_str().to_owned());
        }
        audit_ast_dnr_call(call, self.source, &mut self.out.dnr_header_audit);
        walk::walk_call_expression(self, call);
    }

    fn visit_new_expression(&mut self, expr: &NewExpression<'a>) {
        if let Expression::Identifier(id) = strip_parens(&expr.callee)
            && matches!(
                id.name.as_str(),
                "Function" | "AsyncFunction" | "GeneratorFunction"
            )
        {
            self.out.dynamic_flags.insert(id.name.as_str().to_owned());
        }
        walk::walk_new_expression(self, expr);
    }

    fn visit_static_member_expression(&mut self, member: &StaticMemberExpression<'a>) {
        if member.property.name.as_str() == "id"
            && effective_chain(&member.object, self.aliases).as_deref() == Some("chrome.runtime")
        {
            self.out.dynamic_flags.insert("runtime.id".to_owned());
        }
        walk::walk_static_member_expression(self, member);
    }
}

fn member_chain(expr: &Expression<'_>) -> Option<String> {
    let mut parts = Vec::new();
    let mut cur = expr;
    loop {
        match cur {
            Expression::StaticMemberExpression(m) => {
                parts.push(m.property.name.as_str());
                cur = strip_parens(&m.object);
            }
            Expression::ComputedMemberExpression(m) => {
                if let Expression::StringLiteral(s) = strip_parens(&m.expression)
                    && let Some(prop) = s.value.as_str()
                {
                    parts.push(prop);
                    cur = strip_parens(&m.object);
                } else {
                    return None;
                }
            }
            _ => break,
        }
    }
    if let Expression::Identifier(id) = cur {
        parts.push(id.name.as_str());
        parts.reverse();
        Some(parts.join("."))
    } else {
        None
    }
}

fn is_privileged_api(rest: &str) -> bool {
    let ns = rest.split('.').next().unwrap_or("");
    matches!(
        ns,
        "cookies"
            | "tabs"
            | "scripting"
            | "webRequest"
            | "declarativeNetRequest"
            | "storage"
            | "runtime"
            | "debugger"
            | "proxy"
            | "history"
            | "bookmarks"
            | "management"
            | "identity"
            | "downloads"
            | "clipboard"
            | "alarms"
            | "windows"
            | "webNavigation"
    )
}

fn build_message_bus(scripts: &[ExtensionScriptRecord]) -> Vec<MessageBusEdge> {
    let mut edges = BTreeSet::new();
    for sender in scripts {
        if sender.message_sends.is_empty() {
            continue;
        }
        for receiver in scripts {
            if receiver.path == sender.path || receiver.message_listeners.is_empty() {
                continue;
            }
            for send_api in &sender.message_sends {
                let channel = if send_api.contains("connect") {
                    "port"
                } else {
                    "message"
                };
                let matched = receiver.message_listeners.iter().any(|l| {
                    (channel == "port" && l.contains("onConnect"))
                        || (channel == "message" && l.contains("onMessage"))
                });
                if matched {
                    edges.insert(MessageBusEdge {
                        from: sender.path.clone(),
                        from_world: sender
                            .worlds
                            .first()
                            .cloned()
                            .unwrap_or(ExecutionWorld::Chunk),
                        to: receiver.path.clone(),
                        to_world: receiver
                            .worlds
                            .first()
                            .cloned()
                            .unwrap_or(ExecutionWorld::Chunk),
                        channel: channel.to_owned(),
                    });
                }
            }
        }
    }
    edges.into_iter().collect()
}

fn build_sandbox_eval_bridges(scripts: &[ExtensionScriptRecord]) -> Vec<SandboxEvalBridgeEdge> {
    let mut edges = BTreeSet::new();
    for sender in scripts.iter().filter(|script| script.sandbox_post_message) {
        let from_world = sender
            .worlds
            .iter()
            .find(|world| **world == ExecutionWorld::Sandbox)
            .cloned()
            .or_else(|| sender.worlds.first().cloned())
            .unwrap_or(ExecutionWorld::Chunk);
        for receiver in scripts
            .iter()
            .filter(|script| script.window_message_listener)
        {
            if receiver.path == sender.path {
                continue;
            }
            let to_world = receiver
                .worlds
                .first()
                .cloned()
                .unwrap_or(ExecutionWorld::Chunk);
            for api in receiver.dynamic_flags.iter().filter(|flag| {
                matches!(
                    flag.as_str(),
                    "eval" | "Function" | "AsyncFunction" | "GeneratorFunction" | "importScripts"
                )
            }) {
                edges.insert(SandboxEvalBridgeEdge {
                    from: sender.path.clone(),
                    from_world: from_world.clone(),
                    to: receiver.path.clone(),
                    to_world: to_world.clone(),
                    eval_api: api.clone(),
                });
            }
        }
    }
    edges.into_iter().collect()
}

fn string_array(value: Option<&serde_json::Value>) -> Vec<String> {
    value
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

const PNG_SIGNATURE: &[u8] = &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
const WASM_MAGIC: &[u8] = &[0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];

fn push_asset_audit(
    out: &mut BTreeSet<ExtensionAssetAudit>,
    path: &str,
    kind: &str,
    detail: String,
    bytes: usize,
) {
    out.insert(ExtensionAssetAudit {
        path: path.to_owned(),
        kind: kind.to_owned(),
        detail,
        bytes,
    });
}

fn audit_png(path: &str, bytes: &[u8], out: &mut BTreeSet<ExtensionAssetAudit>) {
    if !bytes.starts_with(PNG_SIGNATURE) {
        push_asset_audit(
            out,
            path,
            "png-invalid",
            "invalid PNG signature".to_owned(),
            bytes.len(),
        );
        return;
    }

    let mut pos = PNG_SIGNATURE.len();
    let mut iend_end = None;
    while pos + 12 <= bytes.len() {
        let Some(len_bytes) = bytes
            .get(pos..pos + 4)
            .and_then(|s| <[u8; 4]>::try_from(s).ok())
        else {
            break;
        };
        let len = u32::from_be_bytes(len_bytes) as usize;
        let kind = &bytes[pos + 4..pos + 8];
        let data_start = pos + 8;
        let Some(data_end) = data_start.checked_add(len) else {
            break;
        };
        let Some(chunk_end) = data_end.checked_add(4) else {
            break;
        };
        if chunk_end > bytes.len() {
            break;
        }
        if kind == b"APP1" && bytes[data_start..data_end].starts_with(b"Exif\0\0") {
            push_asset_audit(
                out,
                path,
                "png-exif",
                format!("APP1 Exif profile, {len} bytes"),
                bytes.len(),
            );
        }
        pos = chunk_end;
        if kind == b"IEND" {
            iend_end = Some(chunk_end);
            break;
        }
    }
    if let Some(end) = iend_end
        && end < bytes.len()
    {
        push_asset_audit(
            out,
            path,
            "png-trailing-bytes",
            format!("{} bytes after IEND", bytes.len() - end),
            bytes.len(),
        );
    }
}

fn collect_json_strings(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::String(text) => out.push(text.clone()),
        serde_json::Value::Array(items) => {
            for item in items {
                collect_json_strings(item, out);
            }
        }
        serde_json::Value::Object(obj) => {
            for value in obj.values() {
                collect_json_strings(value, out);
            }
        }
        _ => {}
    }
}

fn audit_locale_json(path: &str, bytes: &[u8], out: &mut BTreeSet<ExtensionAssetAudit>) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        push_asset_audit(
            out,
            path,
            "locale-json-invalid",
            "locale file is not valid UTF-8".to_owned(),
            bytes.len(),
        );
        return;
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        push_asset_audit(
            out,
            path,
            "locale-json-invalid",
            "locale file is not valid JSON".to_owned(),
            bytes.len(),
        );
        return;
    };
    let mut strings = Vec::new();
    collect_json_strings(&value, &mut strings);
    for text in strings {
        let lower = text.to_ascii_lowercase();
        for marker in [
            "<script",
            "eval(",
            "new function",
            "fromcharcode",
            "document.write",
            "javascript:",
        ] {
            if lower.contains(marker) {
                push_asset_audit(
                    out,
                    path,
                    "locale-json-script",
                    format!("locale string contains `{marker}`"),
                    bytes.len(),
                );
            }
        }
    }
}

fn audit_wasm(path: &str, bytes: &[u8], out: &mut BTreeSet<ExtensionAssetAudit>) {
    let validity = if bytes.starts_with(WASM_MAGIC) {
        "valid"
    } else {
        "invalid-magic"
    };
    push_asset_audit(
        out,
        path,
        "wasm",
        format!("{validity} WebAssembly module, {} bytes", bytes.len()),
        bytes.len(),
    );
}

fn audit_non_js_assets(vfs: &BTreeMap<String, Vec<u8>>) -> Vec<ExtensionAssetAudit> {
    let mut out = BTreeSet::new();
    for (path, bytes) in vfs {
        if is_js_path(path) || path == "manifest.json" {
            continue;
        }
        let lower = path.to_ascii_lowercase();
        if lower.ends_with(".png") {
            audit_png(path, bytes, &mut out);
        } else if lower.starts_with("_locales/") && lower.ends_with(".json") {
            audit_locale_json(path, bytes, &mut out);
        } else if lower.ends_with(".wasm") {
            audit_wasm(path, bytes, &mut out);
        }
    }
    out.into_iter().collect()
}

fn is_js_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    (lower.ends_with(".js") || lower.ends_with(".mjs") || lower.ends_with(".cjs"))
        && !lower.ends_with(".deobfuscate.js")
}

fn normalize_rel(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches("./").trim_start_matches('/');
    if trimmed.is_empty() || trimmed.contains("..") || trimmed.contains('\0') {
        return None;
    }
    Some(trimmed.replace('\\', "/"))
}

fn resolve_relative(parent: Option<&Path>, src: &str) -> Option<String> {
    let cleaned = src
        .split('?')
        .next()
        .unwrap_or(src)
        .split('#')
        .next()
        .unwrap_or(src)
        .trim();
    if cleaned.is_empty()
        || cleaned.starts_with("http://")
        || cleaned.starts_with("https://")
        || cleaned.starts_with("data:")
    {
        return None;
    }
    if let Some(root_rel) = cleaned.strip_prefix('/') {
        return normalize_rel(root_rel);
    }
    let joined = match parent {
        Some(dir) if !dir.as_os_str().is_empty() => dir.join(cleaned),
        _ => Path::new(cleaned).to_path_buf(),
    };
    let mut parts = Vec::new();
    for comp in joined.components() {
        match comp {
            std::path::Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
            std::path::Component::ParentDir => {
                parts.pop()?;
            }
            _ => {}
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn lower_html_attr<'a>(tag_lower: &'a str, key: &str) -> Option<&'a str> {
    let key = key.to_ascii_lowercase();
    let mut search = 0usize;
    while let Some(rel) = tag_lower[search..].find(&key) {
        let start = search + rel;
        let boundary_ok = start == 0
            || !matches!(tag_lower.as_bytes()[start - 1], b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_');
        if !boundary_ok {
            search = start + key.len();
            continue;
        }
        let after = tag_lower[start + key.len()..].trim_start();
        let Some(after) = after.strip_prefix('=') else {
            search = start + key.len();
            continue;
        };
        let value = after.trim_start();
        let value = if let Some(rest) = value.strip_prefix('"') {
            rest.split('"').next()?
        } else if let Some(rest) = value.strip_prefix('\'') {
            rest.split('\'').next()?
        } else {
            value
                .split(|c: char| c.is_ascii_whitespace() || c == '>')
                .next()?
        };
        return Some(value);
    }
    None
}

/// Lightweight `<script>` extractor for extension HTML pages. Returns external
/// `src` paths and inline bodies in document order.
fn extract_html_scripts(html: &str) -> (Vec<String>, Vec<String>) {
    let mut srcs = Vec::new();
    let mut inline = Vec::new();
    let lower = html.to_ascii_lowercase();
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find("<script") {
        let tag_start = pos + rel;
        let Some(tag_end_rel) = lower[tag_start..].find('>') else {
            break;
        };
        let tag_end = tag_start + tag_end_rel;
        let tag = &html[tag_start..tag_end];
        let tag_lower = &lower[tag_start..tag_end];

        // Non-JS script blocks (`application/json`, import maps, templates)
        // are not executable extension code.
        let js_type = lower_html_attr(tag_lower, "type").is_none_or(|kind| {
            matches!(
                kind,
                "text/javascript"
                    | "application/javascript"
                    | "text/ecmascript"
                    | "application/ecmascript"
                    | "module"
            )
        });
        if !js_type {
            pos = tag_end + 1;
            continue;
        }

        if let Some(src_pos) = tag_lower.find("src") {
            let after = tag[src_pos + 3..].trim_start();
            if let Some(val_part) = after.strip_prefix('=') {
                let val_part = val_part.trim_start();
                let extracted = if let Some(rest) = val_part.strip_prefix('"') {
                    rest.split('"').next()
                } else if let Some(rest) = val_part.strip_prefix('\'') {
                    rest.split('\'').next()
                } else {
                    val_part.split_whitespace().next()
                };
                if let Some(s) = extracted
                    && !s.is_empty()
                {
                    srcs.push(s.to_owned());
                }
            }
            pos = tag_end + 1;
            continue;
        }

        let Some(close_rel) = lower[tag_end + 1..].find("</script") else {
            break;
        };
        let body_start = tag_end + 1;
        let body_end = body_start + close_rel;
        let body = html[body_start..body_end].trim();
        if !body.is_empty() {
            inline.push(body.to_owned());
        }
        pos = lower[body_end..]
            .find('>')
            .map_or(body_end + "</script".len(), |end_rel| {
                body_end + end_rel + 1
            });
    }
    (srcs, inline)
}

fn collect_dir_files(
    root: &Path,
    cur: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> io::Result<()> {
    for entry in fs::read_dir(cur)? {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            collect_dir_files(root, &path, out)?;
        } else if file_type.is_file() {
            let Ok(rel) = path.strip_prefix(root) else {
                continue;
            };
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if let Ok(bytes) = fs::read(&path) {
                out.insert(rel_str, bytes);
            }
        }
    }
    Ok(())
}
