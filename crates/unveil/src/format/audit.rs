//! Opt-in audit header generation and telemetry wrapper stripping.

use std::path::Path;

use oxc_ast::ast::Statement;

use crate::edits::{Edit, apply, normalize};
use crate::extract::{data_uri, wasm};
use crate::profiles::ProfileSet;
use crate::transform::{Issue, Stats};
use crate::verify;

/// Opt-in telemetry wrapper stripping: replaces top-level statements matching
/// any active declarative pattern in [`crate::profiles::telemetry`] with a
/// single marker comment. Disabled by default to preserve exact runtime semantics.
pub(crate) fn strip_telemetry_wrappers(source: &str, profiles: ProfileSet) -> String {
    let patterns = profiles.telemetry_patterns();
    if patterns.is_empty()
        || !patterns
            .iter()
            .any(|pat| pat.markers.iter().any(|m| source.contains(m)))
    {
        return source.to_owned();
    }
    let analyzed = prism::analyze_file(Path::new("telemetry.js"), source, |unit| {
        let mut edits = Vec::new();
        for stmt in &unit.program.body {
            if let Statement::ExpressionStatement(es) = stmt {
                let slice = crate::util::slice(unit.source, es.span);
                if let Some(pat) = patterns.iter().find(|pat| pat.matches(slice)) {
                    let full = crate::util::full_line(unit.source, es.span);
                    edits.push(Edit::new(
                        full.start,
                        full.end,
                        format!("/* [stripped telemetry: {}] */\n", pat.label),
                    ));
                }
            }
        }
        edits
    });
    if analyzed.fatal_error || analyzed.value.is_empty() {
        return source.to_owned();
    }
    apply(source, &normalize(analyzed.value))
}

/// Builds a concise opt-in provenance header comment for a recovered module.
pub(crate) fn build_audit_header(
    input: &Path,
    module_id: &str,
    stats: &Stats,
    issues: &[Issue],
    code: &str,
    wasm_items: &[wasm::WasmArtifact],
    embedded_items: &[data_uri::EmbeddedScript],
) -> String {
    let snap = verify::snapshot(code);
    let externals: Vec<&str> = snap.unresolved.iter().map(String::as_str).collect();
    let input_name = input.file_name().map_or_else(
        || input.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    let mut out = String::new();
    out.push_str("/*\n");
    out.push_str(" * Neon Deobfuscator Audit Header\n");
    out.push_str(&format!(
        " * Source:   {input_name} (module: {module_id})\n"
    ));
    out.push_str(&format!(
        " * Stats:    calls={} constants={} objects={} wrappers={} branches={} dead={} issues={}\n",
        stats.calls,
        stats.constants,
        stats.objects,
        stats.wrappers,
        stats.branches,
        stats.dead,
        issues.len()
    ));
    if !externals.is_empty() {
        out.push_str(&format!(" * Globals:  {}\n", externals.join(", ")));
    }
    if !snap.exports.is_empty() {
        let exps: Vec<&str> = snap.exports.iter().map(String::as_str).collect();
        out.push_str(&format!(" * Exports:  {}\n", exps.join(", ")));
    }
    for w in wasm_items {
        out.push_str(&format!(" * WASM:     {}\n", w.summary_line()));
    }
    for e in embedded_items {
        out.push_str(&format!(
            " * Embedded: {} ({}, {} -> {} bytes)\n",
            e.path, e.encoding, e.bytes_raw, e.bytes_recovered
        ));
    }
    out.push_str(" */\n");
    out
}
