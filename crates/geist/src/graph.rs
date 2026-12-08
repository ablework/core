//! Cross-file module taint resolution and WebExtension MV2/MV3 cross-world
//! confused-deputy chain detection.

use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

use schema::finding::fingerprint;
use unveil::{ExecutionWorld, ExtensionSummary};

use crate::env::RuntimeEnv;
use crate::model::VulnClass;
use crate::orchestrator::TriageFinding;
use crate::taint::{FileFlowSummary, TraceStep, TraceStepKind};
use crate::taxonomy::TriageTaxonomy;

/// Per-file summary record indexed by project-relative POSIX path.
#[derive(Debug, Clone)]
pub struct IndexedFileSummary {
    pub path: String,
    pub deobfuscated: bool,
    pub summary: FileFlowSummary,
}

/// Resolves relative imports/calls across scanned JS/TS files to flag
/// multi-module `Source (file A) -> Call -> Sink (file B)` flows.
#[must_use]
pub fn resolve_cross_file_findings(files: &[IndexedFileSummary]) -> Vec<TriageFinding> {
    let mut by_path: HashMap<&str, &IndexedFileSummary> = HashMap::with_capacity(files.len());
    for f in files {
        by_path.insert(f.path.as_str(), f);
    }

    let mut out = Vec::new();
    let mut dedup: HashSet<(String, u32, &'static str)> = HashSet::new();

    for caller in files {
        for call in &caller.summary.imported_calls {
            let Some(target_rel) =
                resolve_relative_module(&caller.path, &call.module_specifier, &by_path)
            else {
                continue;
            };
            let Some(callee_file) = by_path.get(target_rel.as_str()) else {
                continue;
            };

            for (arg_idx, arg_taint) in &call.tainted_args {
                for exp_sink in &callee_file.summary.exported_sinks {
                    if exp_sink.param_idx != *arg_idx {
                        continue;
                    }
                    let name_matches = exp_sink.fn_name == call.imported_name
                        || (call.imported_name == "default"
                            && callee_file.summary.exported_sinks.len() == 1);
                    if !name_matches {
                        continue;
                    }
                    if arg_taint.sanitized.contains(&exp_sink.class) {
                        continue;
                    }
                    if !dedup.insert((
                        caller.path.clone(),
                        call.location.start.line,
                        exp_sink.class.id(),
                    )) {
                        continue;
                    }

                    let mut trace = arg_taint.steps.clone();
                    trace.push(TraceStep {
                        kind: TraceStepKind::Propagate,
                        label: format!(
                            "Cross-file call `{}` (`{}` -> `{}`)",
                            exp_sink.fn_name, caller.path, callee_file.path
                        ),
                        snippet: call.snippet.clone(),
                        location: call.location,
                    });
                    trace.push(TraceStep {
                        kind: TraceStepKind::Sink,
                        label: format!(
                            "Sink in `{}` ({}): {}",
                            callee_file.path, exp_sink.location.start.line, exp_sink.message
                        ),
                        snippet: exp_sink.snippet.clone(),
                        location: exp_sink.location,
                    });

                    let rule_id = exp_sink.class.id().to_string();
                    let message = format!(
                        "Cross-file flow from `{}` ({}) into `{}`::`{}` -> {}",
                        caller.path,
                        arg_taint.label,
                        callee_file.path,
                        exp_sink.fn_name,
                        exp_sink.message
                    );
                    let fp = fingerprint(&rule_id, &caller.path, &call.snippet);
                    out.push(TriageFinding {
                        rule_id,
                        title: format!("{} (Cross-File)", exp_sink.class.title()),
                        env: exp_sink.env,
                        severity: exp_sink.class.default_severity(),
                        confidence: exp_sink.class.default_confidence(),
                        path: caller.path.clone(),
                        location: call.location,
                        snippet: call.snippet.clone(),
                        message,
                        fingerprint: fp,
                        deobfuscated: caller.deobfuscated || callee_file.deobfuscated,
                        taxonomy: TriageTaxonomy::for_class(exp_sink.class),
                        trace,
                    });
                }
            }
        }
    }

    out
}

/// Detects MV2/MV3 WebExtension "confused deputy" chains where an untrusted
/// content/web-accessible script relays external input over `chrome.runtime.sendMessage`
/// into a privileged background/service-worker `onMessage` handler.
#[must_use]
pub fn resolve_webext_confused_deputy(
    ext_summary: &ExtensionSummary,
    files: &[IndexedFileSummary],
) -> Vec<TriageFinding> {
    let mut by_path: HashMap<&str, &IndexedFileSummary> = HashMap::with_capacity(files.len());
    for f in files {
        by_path.insert(f.path.as_str(), f);
    }

    let mut out = Vec::new();
    let mut seen: HashSet<(String, String, u32)> = HashSet::new();

    for edge in &ext_summary.message_bus {
        let is_untrusted_sender = matches!(
            edge.from_world,
            ExecutionWorld::ContentIsolated
                | ExecutionWorld::ContentMain
                | ExecutionWorld::WebAccessible
                | ExecutionWorld::Sandbox
        );
        let is_priv_receiver = matches!(edge.to_world, ExecutionWorld::Background);
        if !is_untrusted_sender || !is_priv_receiver {
            continue;
        }
        let (Some(from_file), Some(to_file)) = (
            by_path.get(edge.from.as_str()),
            by_path.get(edge.to.as_str()),
        ) else {
            continue;
        };
        if !from_file.summary.relays_untrusted_to_extension_bus {
            continue;
        }
        for (sink_loc, api_name, sink_snippet) in &to_file.summary.bg_priv_sinks_from_message {
            if !seen.insert((edge.from.clone(), edge.to.clone(), sink_loc.start.line)) {
                continue;
            }
            let rule_id = VulnClass::ExtensionPrivilegeEscalation.id().to_string();
            let message = format!(
                "MV{} confused-deputy chain: `{}` relays untrusted webpage/DOM input via `runtime.sendMessage` to background `{}` which invokes `{}` (even if `sender.id` matches extension ID)",
                ext_summary.manifest.manifest_version, edge.from, edge.to, api_name
            );
            let fp = fingerprint(&rule_id, &edge.to, sink_snippet);
            let trace = vec![
                TraceStep {
                    kind: TraceStepKind::Source,
                    label: format!(
                        "Untrusted webpage/postMessage data read in `{}` and sent via `runtime.sendMessage`",
                        edge.from
                    ),
                    snippet: edge.from.clone(),
                    location: *sink_loc,
                },
                TraceStep {
                    kind: TraceStepKind::Sink,
                    label: format!("Background `{}` executes `{api_name}`", edge.to),
                    snippet: sink_snippet.clone(),
                    location: *sink_loc,
                },
            ];
            out.push(TriageFinding {
                rule_id,
                title: "Extension Cross-World Confused Deputy Escalation".to_string(),
                env: RuntimeEnv::WebExtension,
                severity: VulnClass::ExtensionPrivilegeEscalation.default_severity(),
                confidence: schema::finding::Confidence::High,
                path: edge.to.clone(),
                location: *sink_loc,
                snippet: sink_snippet.clone(),
                message,
                fingerprint: fp,
                deobfuscated: from_file.deobfuscated || to_file.deobfuscated,
                taxonomy: TriageTaxonomy::for_class(VulnClass::ExtensionPrivilegeEscalation),
                trace,
            });
        }
    }

    out
}

fn resolve_relative_module(
    caller_rel: &str,
    specifier: &str,
    by_path: &HashMap<&str, &IndexedFileSummary>,
) -> Option<String> {
    let base_dir = Path::new(caller_rel)
        .parent()
        .unwrap_or_else(|| Path::new(""));
    let joined = normalize_posix_path(&base_dir.join(specifier));

    let candidates = [
        joined.clone(),
        format!("{joined}.js"),
        format!("{joined}.ts"),
        format!("{joined}.mjs"),
        format!("{joined}.cjs"),
        format!("{joined}.tsx"),
        format!("{joined}.jsx"),
        format!("{joined}/index.js"),
        format!("{joined}/index.ts"),
    ];
    candidates
        .into_iter()
        .find(|cand| by_path.contains_key(cand.as_str()))
}

fn normalize_posix_path(path: &Path) -> String {
    let mut parts: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                parts.pop();
            }
            Component::Normal(s) => {
                parts.push(s.to_string_lossy().into_owned());
            }
            Component::RootDir | Component::Prefix(_) => {}
        }
    }
    PathBuf::from(parts.join("/"))
        .to_string_lossy()
        .replace('\\', "/")
}
