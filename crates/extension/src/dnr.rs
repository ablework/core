//! Declarative Net Request (DNR) JSON ruleset & Content Security Policy (CSP)
//! analyzer for MV2 and MV3 browser extensions.
//!
//! Catches security-header stripping (`CSP` / `X-Frame-Options` / `Set-Cookie`),
//! silent URL/affiliate redirections, and weakened CSP directives (`unsafe-eval`,
//! `wasm-unsafe-eval`, remote `script-src` origins) that often hide outside JS.

use std::collections::BTreeMap;

use crate::audit::{AuditFinding, Severity};

/// Inspects `manifest.json` CSP directives and any referenced DNR JSON rulesets
/// inside `raw_files` (path -> UTF-8 JSON contents).
#[must_use]
pub fn analyze_csp_and_dnr(
    manifest_json: &str,
    raw_files: &BTreeMap<String, String>,
) -> Vec<AuditFinding> {
    let mut findings = Vec::new();
    let Ok(val) = serde_json::from_str::<serde_json::Value>(manifest_json) else {
        return findings;
    };
    let Some(obj) = val.as_object() else {
        return findings;
    };

    // 1. Analyze MV2 string CSP or MV3 object CSP (`extension_pages`, `sandbox`).
    if let Some(csp) = obj.get("content_security_policy") {
        match csp {
            serde_json::Value::String(policy) => check_csp("manifest.csp", policy, &mut findings),
            serde_json::Value::Object(map) => {
                for (slot, slot_val) in map {
                    if let Some(policy) = slot_val.as_str() {
                        check_csp(&format!("manifest.csp.{slot}"), policy, &mut findings);
                    }
                }
            }
            _ => {}
        }
    }

    // 2. Analyze every MV3 `declarative_net_request.rule_resources` JSON file.
    if let Some(rulesets) = obj
        .get("declarative_net_request")
        .and_then(|v| v.get("rule_resources"))
        .and_then(serde_json::Value::as_array)
    {
        for rs in rulesets {
            let Some(path) = rs.get("path").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let norm = path.trim().trim_start_matches("./").trim_start_matches('/');
            if let Some(json) = raw_files.get(norm) {
                analyze_dnr_ruleset(norm, json, &mut findings);
            }
        }
    }

    findings
}

fn check_csp(scope: &str, policy: &str, findings: &mut Vec<AuditFinding>) {
    let lower = policy.to_ascii_lowercase();
    if lower.contains("'unsafe-eval'") {
        findings.push(AuditFinding {
            severity: Severity::High,
            category: "csp".to_owned(),
            detail: format!("{scope}: allows 'unsafe-eval' (dynamic code execution)"),
        });
    }
    if lower.contains("'wasm-unsafe-eval'") {
        findings.push(AuditFinding {
            severity: Severity::Medium,
            category: "csp".to_owned(),
            detail: format!("{scope}: allows 'wasm-unsafe-eval' (dynamic WebAssembly execution)"),
        });
    }
    if lower.contains("'unsafe-inline'") {
        findings.push(AuditFinding {
            severity: Severity::Medium,
            category: "csp".to_owned(),
            detail: format!("{scope}: allows 'unsafe-inline' scripts/styles"),
        });
    }
    for directive in policy.split(';') {
        let trimmed = directive.trim();
        let lower_dir = trimmed.to_ascii_lowercase();
        if lower_dir.starts_with("script-src") || lower_dir.starts_with("default-src") {
            for token in trimmed.split_whitespace().skip(1) {
                if token.starts_with("http://") || token.starts_with("https://") || token == "*" {
                    findings.push(AuditFinding {
                        severity: Severity::High,
                        category: "csp".to_owned(),
                        detail: format!("{scope}: permits remote script origin `{token}`"),
                    });
                }
            }
        }
    }
}

fn analyze_dnr_ruleset(path: &str, json: &str, findings: &mut Vec<AuditFinding>) {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(json) else {
        return;
    };
    let Some(rules) = val.as_array() else {
        return;
    };
    for rule in rules {
        let Some(obj) = rule.as_object() else {
            continue;
        };
        let rule_id = obj
            .get("id")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let Some(action) = obj.get("action").and_then(serde_json::Value::as_object) else {
            continue;
        };
        let action_type = action
            .get("type")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        match action_type {
            "modifyHeaders" => {
                for key in ["responseHeaders", "requestHeaders"] {
                    let Some(headers) = action.get(key).and_then(serde_json::Value::as_array)
                    else {
                        continue;
                    };
                    for hdr in headers {
                        let name = hdr
                            .get("header")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        let op = hdr
                            .get("operation")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("");
                        if is_sensitive_header(&name) {
                            findings.push(AuditFinding {
                                severity: Severity::Critical,
                                category: "dnr".to_owned(),
                                detail: format!(
                                    "{path} rule #{rule_id}: {op}s sensitive header `{name}` ({key})"
                                ),
                            });
                        }
                    }
                }
            }
            "redirect" => {
                let target = action
                    .get("redirect")
                    .and_then(|r| {
                        r.get("url")
                            .or_else(|| r.get("regexSubstitution"))
                            .or_else(|| r.get("extensionPath"))
                    })
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("<transform>");
                findings.push(AuditFinding {
                    severity: Severity::High,
                    category: "dnr".to_owned(),
                    detail: format!(
                        "{path} rule #{rule_id}: redirects network traffic -> `{target}`"
                    ),
                });
            }
            _ => {}
        }
    }
}

fn is_sensitive_header(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "content-security-policy"
            | "content-security-policy-report-only"
            | "x-frame-options"
            | "strict-transport-security"
            | "access-control-allow-origin"
            | "access-control-allow-credentials"
            | "set-cookie"
            | "cookie"
            | "authorization"
            | "origin"
            | "referer"
    )
}
