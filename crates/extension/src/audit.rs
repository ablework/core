//! Browser extension permission/capability risk auditor and version-to-version
//! supply-chain diffing.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use unveil::{ExtensionSummary, OutputFile};

use crate::crx::CrxIdentity;
use crate::dnr::analyze_csp_and_dnr;
use crate::ioc::{IocSummary, scan_iocs_and_signals};

/// Risk severity for an audited extension permission or capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFinding {
    pub severity: Severity,
    pub category: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    pub risk_score: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crx_identity: Option<CrxIdentity>,
    #[serde(default)]
    pub iocs: IocSummary,
    pub findings: Vec<AuditFinding>,
}

/// Computes a full audit combining manifest permissions, CSP & DNR rulesets,
/// CRX cryptographic identity, outbound IOCs, and `crates/signal` fingerprints.
#[must_use]
pub fn audit_extension_full(
    summary: &ExtensionSummary,
    files: &[OutputFile],
    crx_identity: Option<CrxIdentity>,
) -> AuditReport {
    let mut report = audit_extension(summary);

    let file_map: BTreeMap<String, String> = files
        .iter()
        .map(|f| (f.path.clone(), f.contents.clone()))
        .collect();
    let mut extra_findings = Vec::new();
    if let Some(manifest_json) = file_map.get("manifest.json") {
        extra_findings.extend(analyze_csp_and_dnr(manifest_json, &file_map));
    }
    let (iocs, ioc_findings) = scan_iocs_and_signals(files);
    extra_findings.extend(ioc_findings);

    if let Some(ref ident) = crx_identity
        && !ident.id_matches_header
    {
        extra_findings.push(AuditFinding {
            severity: Severity::Critical,
            category: "crx-signature".to_owned(),
            detail: format!(
                "CRX3 signed_header_data id {:?} does not match pubkey-derived id {}",
                ident.header_crx_id, ident.derived_extension_id
            ),
        });
    }

    let mut score = report.risk_score;
    for finding in extra_findings {
        let pts = match finding.severity {
            Severity::Critical => 30,
            Severity::High => 18,
            Severity::Medium => 10,
            Severity::Low => 4,
            Severity::Info => 0,
        };
        score = score.saturating_add(pts);
        report.findings.push(finding);
    }

    report.findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.detail.cmp(&b.detail))
    });
    report.risk_score = score.min(100);
    report.crx_identity = crx_identity;
    report.iocs = iocs;
    report
}

/// Computes a deterministic risk score (0–100) and structured findings from a
/// deobfuscated [`ExtensionSummary`].
#[must_use]
pub fn audit_extension(summary: &ExtensionSummary) -> AuditReport {
    let mut findings = Vec::new();
    let mut score = 0u32;

    let mut add = |severity: Severity, pts: u32, category: &str, detail: String| {
        score = score.saturating_add(pts);
        findings.push(AuditFinding {
            severity,
            category: category.to_owned(),
            detail,
        });
    };

    for perm in &summary.manifest.permissions {
        match perm.as_str() {
            "debugger" => add(
                Severity::Critical,
                35,
                "permission",
                "requests `debugger` (full Chrome DevTools Protocol access)".to_owned(),
            ),
            "nativeMessaging" => add(
                Severity::Critical,
                30,
                "permission",
                "requests `nativeMessaging` (can invoke local native binaries)".to_owned(),
            ),
            "proxy" => add(
                Severity::High,
                25,
                "permission",
                "requests `proxy` (can intercept/reroute all browser traffic)".to_owned(),
            ),
            "webRequestBlocking" => add(
                Severity::High,
                25,
                "permission",
                "requests `webRequestBlocking` (can modify/block requests)".to_owned(),
            ),
            "cookies" => add(
                Severity::High,
                20,
                "permission",
                "requests `cookies` (can read/exfiltrate session cookies)".to_owned(),
            ),
            "scripting" => add(
                Severity::Medium,
                12,
                "permission",
                "requests `scripting` (dynamic script injection)".to_owned(),
            ),
            "management" => add(
                Severity::Medium,
                12,
                "permission",
                "requests `management` (can inspect/disable other extensions)".to_owned(),
            ),
            "clipboardRead" => add(
                Severity::Medium,
                12,
                "permission",
                "requests `clipboardRead` (can read clipboard contents)".to_owned(),
            ),
            "history" | "bookmarks" | "tabs" | "webNavigation" => {
                add(
                    Severity::Low,
                    5,
                    "permission",
                    format!("requests `{perm}` browsing access"),
                );
            }
            "<all_urls>" | "*://*/*" | "http://*/*" | "https://*/*" => {
                add(
                    Severity::High,
                    20,
                    "host-permission",
                    format!("broad host access `{perm}`"),
                );
            }
            _ => {}
        }
    }

    for host in &summary.manifest.host_permissions {
        if matches!(
            host.as_str(),
            "<all_urls>" | "*://*/*" | "http://*/*" | "https://*/*"
        ) {
            add(
                Severity::High,
                20,
                "host-permission",
                format!("broad MV3 host permission `{host}`"),
            );
        }
    }

    for script in &summary.scripts {
        for flag in &script.dynamic_flags {
            match flag.as_str() {
                "eval" | "Function" => add(
                    Severity::High,
                    15,
                    "dynamic-code",
                    format!("{}: invokes dynamic code primitive `{flag}`", script.path),
                ),
                "scripting.executeScript" | "tabs.executeScript" => add(
                    Severity::Medium,
                    10,
                    "dynamic-code",
                    format!("{}: dynamically injects scripts via `{flag}`", script.path),
                ),
                "runtime.id" => add(
                    Severity::Info,
                    2,
                    "anti-tamper",
                    format!(
                        "{}: inspects `runtime.id` (possible tamper/repack check)",
                        script.path
                    ),
                ),
                _ => {}
            }
        }
    }

    if !summary.message_bus.is_empty() {
        add(
            Severity::Info,
            0,
            "architecture",
            format!(
                "{} cross-world message-bus edge(s) detected",
                summary.message_bus.len()
            ),
        );
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.detail.cmp(&b.detail))
    });
    AuditReport {
        risk_score: score.min(100),
        crx_identity: None,
        iocs: IocSummary::default(),
        findings,
    }
}

/// Supply-chain diff between two versions (`old` -> `new`) of an extension.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionDiff {
    pub pubkey_rotated: bool,
    pub added_permissions: Vec<String>,
    pub removed_permissions: Vec<String>,
    pub added_host_permissions: Vec<String>,
    pub added_scripts: Vec<String>,
    pub removed_scripts: Vec<String>,
    pub modified_scripts: Vec<String>,
    pub added_privileged_apis: Vec<String>,
    pub added_dynamic_flags: Vec<String>,
}

/// Diffs two deobfuscated extension versions to spotlight permission creep,
/// newly added scripts, and new privileged API or dynamic-code usage.
#[must_use]
pub fn diff_versions(old: &ExtensionSummary, new: &ExtensionSummary) -> VersionDiff {
    diff_versions_with_keys(old, new, None, None)
}

/// Diffs two extension versions including optional CRX publisher public-key
/// SHA-256 fingerprints to flag ownership transfers / key rotations.
#[must_use]
pub fn diff_versions_with_keys(
    old: &ExtensionSummary,
    new: &ExtensionSummary,
    old_pubkey: Option<&str>,
    new_pubkey: Option<&str>,
) -> VersionDiff {
    let diff_sets = |a: &[String], b: &[String]| -> (Vec<String>, Vec<String>) {
        let sa: BTreeSet<&str> = a.iter().map(String::as_str).collect();
        let sb: BTreeSet<&str> = b.iter().map(String::as_str).collect();
        let added = sb.difference(&sa).map(|s| (*s).to_owned()).collect();
        let removed = sa.difference(&sb).map(|s| (*s).to_owned()).collect();
        (added, removed)
    };

    let (added_permissions, removed_permissions) =
        diff_sets(&old.manifest.permissions, &new.manifest.permissions);
    let (added_host_permissions, _) = diff_sets(
        &old.manifest.host_permissions,
        &new.manifest.host_permissions,
    );

    let old_scripts: BTreeMap<&str, &unveil::ExtensionScriptRecord> =
        old.scripts.iter().map(|s| (s.path.as_str(), s)).collect();
    let new_scripts: BTreeMap<&str, &unveil::ExtensionScriptRecord> =
        new.scripts.iter().map(|s| (s.path.as_str(), s)).collect();

    let mut added_scripts = Vec::new();
    let mut removed_scripts = Vec::new();
    let mut modified_scripts = Vec::new();

    for (&path, rec) in &new_scripts {
        match old_scripts.get(path) {
            None => added_scripts.push(path.to_owned()),
            Some(prev) if prev.bytes_in != rec.bytes_in || prev.bytes_out != rec.bytes_out => {
                modified_scripts.push(path.to_owned());
            }
            Some(_) => {}
        }
    }
    for &path in old_scripts.keys() {
        if !new_scripts.contains_key(path) {
            removed_scripts.push(path.to_owned());
        }
    }

    let old_apis: BTreeSet<&str> = old
        .scripts
        .iter()
        .flat_map(|s| s.privileged_apis.iter().map(String::as_str))
        .collect();
    let new_apis: BTreeSet<&str> = new
        .scripts
        .iter()
        .flat_map(|s| s.privileged_apis.iter().map(String::as_str))
        .collect();
    let added_privileged_apis = new_apis
        .difference(&old_apis)
        .map(|s| (*s).to_owned())
        .collect();

    let old_dyn: BTreeSet<&str> = old
        .scripts
        .iter()
        .flat_map(|s| s.dynamic_flags.iter().map(String::as_str))
        .collect();
    let new_dyn: BTreeSet<&str> = new
        .scripts
        .iter()
        .flat_map(|s| s.dynamic_flags.iter().map(String::as_str))
        .collect();
    let added_dynamic_flags = new_dyn
        .difference(&old_dyn)
        .map(|s| (*s).to_owned())
        .collect();

    let pubkey_rotated = match (old_pubkey, new_pubkey) {
        (Some(a), Some(b)) => a != b,
        _ => false,
    };

    VersionDiff {
        pubkey_rotated,
        added_permissions,
        removed_permissions,
        added_host_permissions,
        added_scripts,
        removed_scripts,
        modified_scripts,
        added_privileged_apis,
        added_dynamic_flags,
    }
}
