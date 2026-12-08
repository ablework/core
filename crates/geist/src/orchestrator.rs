//! Unified `geist` scan orchestrator across single files, directories,
//! obfuscated bundles, and Chrome/Firefox/Edge/Safari browser extensions.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::rules::{RuleSettings, find_rule};
use extension::{audit_extension_full, inspect_crx_header};
use prism::LineIndex;
use schema::finding::{Category, Confidence, Finding, Location, Point, Severity, fingerprint};
use serde::{Deserialize, Serialize};
use unveil::{ExtensionReport, Options as DeobfOptions, is_unpacked_extension_dir};

use crate::env::{EnvDetection, RuntimeEnv, detect_source_env};
use crate::graph::{
    IndexedFileSummary, resolve_cross_file_findings, resolve_webext_confused_deputy,
};
use crate::pack::RulePackSet;
use crate::taint::{
    CustomVulnerability, FileFlowSummary, RawVulnerability, TraceStep, analyze_unit_with_packs,
};
use crate::taxonomy::TriageTaxonomy;

const DEFAULT_MAX_FILE_SIZE: u64 = 2 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum GeistError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("extension error: {0}")]
    Ext(#[from] extension::ExtError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid scan target: {0}")]
    InvalidTarget(String),
    #[error("deobfuscation/archive error: {0}")]
    Archive(String),
}

/// Configuration controlling a `geist` vulnerability scan.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub env_override: Option<RuntimeEnv>,
    pub deobfuscate: bool,
    pub include_baseline_rules: bool,
    pub min_severity: Option<Severity>,
    pub max_file_size: u64,
    pub packs: RulePackSet,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            env_override: None,
            deobfuscate: true,
            include_baseline_rules: true,
            min_severity: None,
            max_file_size: DEFAULT_MAX_FILE_SIZE,
            packs: RulePackSet::default(),
        }
    }
}

/// Complete triage-ready vulnerability finding enriched with disclosure taxonomy
/// and `Source -> Propagate -> Sink` trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TriageFinding {
    pub rule_id: String,
    pub title: String,
    pub env: RuntimeEnv,
    pub severity: Severity,
    pub confidence: Confidence,
    pub path: String,
    pub location: Location,
    pub snippet: String,
    pub message: String,
    pub fingerprint: String,
    pub deobfuscated: bool,
    pub taxonomy: TriageTaxonomy,
    pub trace: Vec<TraceStep>,
}

/// Aggregate counts across a `TriageReport`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TriageSummary {
    pub total: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub files_scanned: usize,
    pub files_deobfuscated: usize,
}

/// Complete scan report across one file, project directory, or browser extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TriageReport {
    pub target: String,
    pub detected_env: RuntimeEnv,
    pub environments: Vec<RuntimeEnv>,
    pub summary: TriageSummary,
    pub findings: Vec<TriageFinding>,
    pub notes: Vec<String>,
}

impl TriageReport {
    /// Returns `true` when at least one finding meets or exceeds `threshold`.
    #[must_use]
    pub fn exceeds_severity(&self, threshold: Severity) -> bool {
        self.findings.iter().any(|f| f.severity >= threshold)
    }
}

/// Scans an in-memory JS/TS source unit without filesystem discovery.
pub fn scan_source(
    relative_path: &str,
    source: &str,
    options: &ScanOptions,
    package_json_hint: Option<&str>,
    has_manifest_json: bool,
) -> Result<TriageReport, GeistError> {
    let mut findings = Vec::new();
    let mut notes = Vec::new();
    let mut env_set = BTreeSet::new();

    let (_deobfuscated, env_det, _summary) = analyze_single_text(
        relative_path,
        source,
        options,
        package_json_hint,
        has_manifest_json,
        false,
        &mut findings,
        &mut notes,
    );
    env_set.extend(env_det.active.iter().copied());

    finalize_report(
        relative_path.to_string(),
        options,
        1,
        usize::from(_deobfuscated),
        env_set,
        findings,
        notes,
    )
}

/// Scans a filesystem target: `.crx`/`.xpi` archive, unpacked WebExtension dir,
/// single JS/TS file, or source project directory.
pub fn scan_target(target: &Path, options: &ScanOptions) -> Result<TriageReport, GeistError> {
    if !target.exists() {
        return Err(GeistError::InvalidTarget(format!(
            "path does not exist: {}",
            target.display()
        )));
    }

    if target.is_file() {
        let ext_lower = target
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        if matches!(ext_lower.as_str(), "crx" | "xpi") {
            return scan_extension_archive(target, options);
        }
        let source = fs::read_to_string(target)?;
        let rel = target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("target.js");
        let pkg_hint = find_nearest_file(target.parent(), "package.json");
        let has_manifest = find_nearest_file(target.parent(), "manifest.json").is_some();
        return scan_source(rel, &source, options, pkg_hint.as_deref(), has_manifest);
    }

    if target.is_dir() && is_unpacked_extension_dir(target) {
        return scan_extension_dir(target, options);
    }

    scan_directory(target, options)
}

fn scan_extension_archive(
    target: &Path,
    options: &ScanOptions,
) -> Result<TriageReport, GeistError> {
    let bytes = fs::read(target)?;
    let crx_id = inspect_crx_header(&bytes);
    let mut notes = Vec::new();
    if let Some(ref ident) = crx_id {
        notes.push(format!(
            "CRX{} identity: id={} pubkey_sha256={} matches_header={}",
            ident.crx_version,
            ident.derived_extension_id,
            ident.pubkey_sha256,
            ident.id_matches_header
        ));
    }

    let ext_report = ExtensionReport::run_from_archive(target, &bytes, &DeobfOptions::default())
        .map_err(|e| GeistError::Archive(e.to_string()))?;
    scan_extension_report(target, &ext_report, crx_id, notes, options)
}

fn scan_extension_dir(target: &Path, options: &ScanOptions) -> Result<TriageReport, GeistError> {
    let ext_report = ExtensionReport::run_from_dir(target, &DeobfOptions::default())
        .map_err(|e| GeistError::Archive(e.to_string()))?;
    scan_extension_report(target, &ext_report, None, Vec::new(), options)
}

fn scan_extension_report(
    target: &Path,
    ext_report: &ExtensionReport,
    crx_id: Option<extension::CrxIdentity>,
    mut notes: Vec<String>,
    options: &ScanOptions,
) -> Result<TriageReport, GeistError> {
    let audit = audit_extension_full(&ext_report.summary, &ext_report.files, crx_id);
    notes.push(format!(
        "WebExtension MV{} risk_score={} findings={} scripts={}",
        ext_report.summary.manifest.manifest_version,
        audit.risk_score,
        audit.findings.len(),
        ext_report.summary.total_scripts
    ));

    let mut findings = Vec::new();
    let mut files_scanned = 0usize;
    let mut files_deobfuscated = 0usize;
    let mut env_set = BTreeSet::new();
    let mut indexed_summaries = Vec::new();
    env_set.insert(RuntimeEnv::WebExtension);

    for file in &ext_report.files {
        if !is_js_ts_rel(&file.path) {
            continue;
        }
        files_scanned += 1;
        let (was_deobf, env_det, flow_summary) = analyze_single_text(
            &file.path,
            &file.contents,
            options,
            None,
            true,
            true,
            &mut findings,
            &mut notes,
        );
        if was_deobf {
            files_deobfuscated += 1;
        }
        env_set.extend(env_det.active.iter().copied());
        indexed_summaries.push(IndexedFileSummary {
            path: file.path.clone(),
            deobfuscated: was_deobf,
            summary: flow_summary,
        });
    }

    findings.extend(resolve_cross_file_findings(&indexed_summaries));
    findings.extend(resolve_webext_confused_deputy(
        &ext_report.summary,
        &indexed_summaries,
    ));

    finalize_report(
        target.display().to_string(),
        options,
        files_scanned,
        files_deobfuscated,
        env_set,
        findings,
        notes,
    )
}

fn scan_directory(root: &Path, options: &ScanOptions) -> Result<TriageReport, GeistError> {
    let pkg_hint = fs::read_to_string(root.join("package.json")).ok();
    let has_manifest = root.join("manifest.json").is_file();

    let mut paths = Vec::new();
    collect_js_ts_files(root, options.max_file_size, &mut paths)?;
    paths.sort();

    let mut findings = Vec::new();
    let mut notes = Vec::new();
    let mut env_set = BTreeSet::new();
    let mut files_deobfuscated = 0usize;
    let mut indexed_summaries = Vec::new();

    for path in &paths {
        let Ok(raw_content) = fs::read_to_string(path) else {
            continue;
        };
        let rel = path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        let source = if is_html_path(&rel) {
            let extracted = extract_html_inline_scripts(&raw_content);
            if extracted.trim().is_empty() {
                continue;
            }
            extracted
        } else {
            raw_content
        };
        let (deobf, env_det, flow_summary) = analyze_single_text(
            &rel,
            &source,
            options,
            pkg_hint.as_deref(),
            has_manifest,
            false,
            &mut findings,
            &mut notes,
        );
        if deobf {
            files_deobfuscated += 1;
        }
        env_set.extend(env_det.active.iter().copied());
        indexed_summaries.push(IndexedFileSummary {
            path: rel,
            deobfuscated: deobf,
            summary: flow_summary,
        });
    }

    findings.extend(resolve_cross_file_findings(&indexed_summaries));

    finalize_report(
        root.display().to_string(),
        options,
        paths.len(),
        files_deobfuscated,
        env_set,
        findings,
        notes,
    )
}

#[allow(clippy::too_many_arguments)]
fn analyze_single_text(
    relative_path: &str,
    source: &str,
    options: &ScanOptions,
    package_json_hint: Option<&str>,
    has_manifest_json: bool,
    already_deobfuscated: bool,
    out_findings: &mut Vec<TriageFinding>,
    notes: &mut Vec<String>,
) -> (bool, EnvDetection, FileFlowSummary) {
    let mut deobfuscated = already_deobfuscated;
    let effective_source = if options.deobfuscate
        && !already_deobfuscated
        && should_auto_deobfuscate(Path::new(relative_path), source)
    {
        let outcome = unveil::transform::run_with(source, true, true, true);
        if !outcome.code.trim().is_empty() && outcome.code != source {
            deobfuscated = true;
            notes.push(format!(
                "Auto-deobfuscated `{relative_path}` before analysis"
            ));
            outcome.code
        } else {
            source.to_string()
        }
    } else {
        source.to_string()
    };

    let mut env_det = detect_source_env(
        Path::new(relative_path),
        &effective_source,
        package_json_hint,
        has_manifest_json,
    );
    if let Some(forced) = options.env_override {
        env_det.primary = forced;
        if !env_det.active.contains(&forced) {
            env_det.active.insert(0, forced);
        }
    }

    let analyzed = prism::analyze_file(Path::new(relative_path), &effective_source, |unit| {
        analyze_unit_with_packs(unit, &env_det, &options.packs)
    });
    let (raw_vulns, custom_vulns, flow_summary) = analyzed.value;

    let mut local_keys: HashSet<(String, u32, String)> = HashSet::new();
    for raw in raw_vulns {
        let finding = raw_to_triage(relative_path, raw, deobfuscated);
        local_keys.insert((
            finding.path.clone(),
            finding.location.start.line,
            finding.taxonomy.cwe_id.clone(),
        ));
        out_findings.push(finding);
    }
    for custom in custom_vulns {
        let finding = custom_to_triage(relative_path, custom, deobfuscated);
        local_keys.insert((
            finding.path.clone(),
            finding.location.start.line,
            finding.taxonomy.cwe_id.clone(),
        ));
        out_findings.push(finding);
    }

    if options.include_baseline_rules {
        let base = crate::rules::analyze_source(
            relative_path,
            &effective_source,
            &RuleSettings::default(),
        );
        let line_index = LineIndex::new(&effective_source);
        for f in base.findings {
            if !is_security_relevant_finding(&f) {
                continue;
            }
            let taxonomy = TriageTaxonomy::from_rule_id(&f.rule_id);
            let key = (
                f.path.clone(),
                f.location.start.line,
                taxonomy.cwe_id.clone(),
            );
            if local_keys.contains(&key) {
                continue;
            }
            local_keys.insert(key);
            let snippet = line_index
                .line_text(&effective_source, f.location.start.line)
                .map(|l| l.trim().to_string())
                .unwrap_or_else(|| f.message.clone());
            let title = find_rule(&f.rule_id)
                .map(|r| r.title.to_string())
                .unwrap_or_else(|| f.rule_id.clone());
            let fp = fingerprint(&f.rule_id, &f.path, &snippet);
            out_findings.push(TriageFinding {
                rule_id: f.rule_id,
                title,
                env: env_det.primary,
                severity: f.severity,
                confidence: f.confidence,
                path: f.path,
                location: f.location,
                snippet,
                message: f.message,
                fingerprint: fp,
                deobfuscated,
                taxonomy,
                trace: vec![TraceStep {
                    kind: crate::taint::TraceStepKind::Sink,
                    label: "Static rule match".to_string(),
                    snippet: String::new(),
                    location: f.location,
                }],
            });
        }
    }

    (deobfuscated, env_det, flow_summary)
}

fn raw_to_triage(path: &str, raw: RawVulnerability, deobfuscated: bool) -> TriageFinding {
    let rule_id = raw.class.id().to_string();
    let title = raw.class.title().to_string();
    let taxonomy = TriageTaxonomy::for_class(raw.class);
    let fp = fingerprint(&rule_id, path, &raw.snippet);
    let _ = Point {
        line: 1,
        column: 1,
        offset: 0,
    };
    TriageFinding {
        rule_id,
        title,
        env: raw.env,
        severity: raw.severity,
        confidence: raw.confidence,
        path: path.to_string(),
        location: raw.location,
        snippet: raw.snippet,
        message: raw.message,
        fingerprint: fp,
        deobfuscated,
        taxonomy,
        trace: raw.trace,
    }
}

fn custom_to_triage(path: &str, custom: CustomVulnerability, deobfuscated: bool) -> TriageFinding {
    let fp = fingerprint(&custom.rule_id, path, &custom.snippet);
    TriageFinding {
        rule_id: custom.rule_id,
        title: custom.title,
        env: custom.env,
        severity: custom.severity,
        confidence: custom.confidence,
        path: path.to_string(),
        location: custom.location,
        snippet: custom.snippet,
        message: custom.message,
        fingerprint: fp,
        deobfuscated,
        taxonomy: custom.taxonomy,
        trace: custom.trace,
    }
}

fn finalize_report(
    target: String,
    options: &ScanOptions,
    files_scanned: usize,
    files_deobfuscated: usize,
    env_set: BTreeSet<RuntimeEnv>,
    mut findings: Vec<TriageFinding>,
    notes: Vec<String>,
) -> Result<TriageReport, GeistError> {
    if let Some(min) = options.min_severity {
        findings.retain(|f| f.severity >= min);
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.location.start.line.cmp(&b.location.start.line))
            .then_with(|| a.location.start.column.cmp(&b.location.start.column))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    let mut summary = TriageSummary {
        total: findings.len(),
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        files_scanned,
        files_deobfuscated,
    };
    for f in &findings {
        match f.severity {
            Severity::Critical => summary.critical += 1,
            Severity::High => summary.high += 1,
            Severity::Medium => summary.medium += 1,
            Severity::Low => summary.low += 1,
        }
    }

    let environments: Vec<RuntimeEnv> = if env_set.is_empty() {
        vec![options.env_override.unwrap_or(RuntimeEnv::Unknown)]
    } else {
        let list: Vec<RuntimeEnv> = env_set
            .into_iter()
            .filter(|e| *e != RuntimeEnv::Unknown)
            .collect();
        if list.is_empty() {
            vec![RuntimeEnv::Unknown]
        } else {
            list
        }
    };
    let detected_env = options
        .env_override
        .unwrap_or_else(|| environments.first().copied().unwrap_or(RuntimeEnv::Unknown));

    Ok(TriageReport {
        target,
        detected_env,
        environments,
        summary,
        findings,
        notes,
    })
}

fn should_auto_deobfuscate(path: &Path, source: &str) -> bool {
    let report = prism::signal::Report::run(path, source);
    let has_obf_signal = report.signals.iter().any(|s| {
        matches!(s.kind, prism::signal::Kind::Obfuscator)
            || (s.high_yield && matches!(s.kind, prism::signal::Kind::Bundler))
    });
    if has_obf_signal {
        return true;
    }
    // Lightweight lexical heuristic for hex-escaped strings, `_0x` arrays, or eval-packed one-liners.
    source.contains("_0x")
        || source.contains("\\x")
        || (source.len() > 512 && source.lines().any(|line| line.len() > 400))
}

fn is_security_relevant_finding(f: &Finding) -> bool {
    matches!(
        f.category,
        Category::Security | Category::Secrets | Category::Cryptography
    ) || f.rule_id.starts_with("sec/")
        || f.rule_id.starts_with("secrets/")
        || f.rule_id.starts_with("crypto/")
}

fn is_html_path(path: &str) -> bool {
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    matches!(ext.as_str(), "html" | "htm")
}

/// Extracts inline `<script>...</script>` bodies while preserving original 1-based line numbers.
fn extract_html_inline_scripts(html: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let mut out = String::new();
    let mut emitted_lines = 1usize;
    let mut pos = 0usize;

    while let Some(rel_start) = lower[pos..].find("<script") {
        let tag_start = pos + rel_start;
        let Some(tag_end_rel) = lower[tag_start..].find('>') else {
            break;
        };
        let tag_end = tag_start + tag_end_rel + 1;
        let open_tag = &lower[tag_start..tag_end];
        let body_end = lower[tag_end..]
            .find("</script>")
            .map(|r| tag_end + r)
            .unwrap_or(html.len());

        // Skip external `<script src="...">` with empty/whitespace inline body, or non-JS script types.
        let is_non_js =
            open_tag.contains("application/json") || open_tag.contains("application/ld+json");
        let body = &html[tag_end..body_end];
        if !is_non_js && !body.trim().is_empty() {
            let target_line = html[..tag_end].bytes().filter(|&b| b == b'\n').count() + 1;
            while emitted_lines < target_line {
                out.push('\n');
                emitted_lines += 1;
            }
            out.push_str(body);
            if !body.ends_with('\n') {
                out.push('\n');
            }
            emitted_lines +=
                body.bytes().filter(|&b| b == b'\n').count() + usize::from(!body.ends_with('\n'));
        }
        pos = (body_end + "</script>".len()).min(html.len());
    }
    out
}

fn is_js_ts_rel(path: &str) -> bool {
    if path.ends_with(".deobfuscated.js") || path.ends_with(".d.ts") {
        return false;
    }
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    matches!(
        ext.as_str(),
        "js" | "mjs" | "cjs" | "ts" | "tsx" | "jsx" | "html" | "htm"
    )
}

fn collect_js_ts_files(dir: &Path, max_size: u64, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if path.is_dir() {
            if matches!(
                name_str.as_ref(),
                "node_modules" | ".git" | "target" | "dist" | "build" | ".next" | "recovered"
            ) {
                continue;
            }
            collect_js_ts_files(&path, max_size, out)?;
        } else if path.is_file() {
            let rel = path.to_string_lossy();
            if is_js_ts_rel(&rel)
                && let Ok(meta) = entry.metadata()
                && meta.len() <= max_size
            {
                out.push(path);
            }
        }
    }
    Ok(())
}

fn find_nearest_file(mut start: Option<&Path>, file_name: &str) -> Option<String> {
    while let Some(dir) = start {
        let candidate = dir.join(file_name);
        if candidate.is_file() {
            return fs::read_to_string(candidate).ok();
        }
        start = dir.parent();
    }
    None
}
