//! Pure-static Content Security Policy (CSP Level 3) parser and bypass evaluator.

use std::collections::BTreeMap;

use schema::finding::Severity;
use serde::{Deserialize, Serialize};

/// One weakness or bypass detected in a Content Security Policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CspFinding {
    pub rule_id: String,
    pub directive: String,
    pub severity: Severity,
    pub detail: String,
}

/// Known CDN / JSONP / Angular script-gadget hosts that frequently allow CSP bypasses.
const SCRIPT_GADGET_HOSTS: &[&str] = &[
    "ajax.googleapis.com",
    "cdnjs.cloudflare.com",
    "cdn.jsdelivr.net",
    "unpkg.com",
    "accounts.google.com",
    "apis.google.com",
    "www.google.com",
    "code.angularjs.org",
    "raw.githubusercontent.com",
];

/// Parses a `Content-Security-Policy` header string into lowercased directive -> tokens.
#[must_use]
pub fn parse_csp(header: &str) -> BTreeMap<String, Vec<String>> {
    let mut directives = BTreeMap::new();
    for raw_dir in header.split(';') {
        let mut parts = raw_dir.split_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        let key = name.to_ascii_lowercase();
        let values: Vec<String> = parts.map(str::to_owned).collect();
        // Per CSP3 spec, duplicate directive names are ignored after the first occurrence.
        directives.entry(key).or_insert(values);
    }
    directives
}

/// Evaluates a CSP header for XSS, clickjacking, base-URI hijacking, and script-gadget bypasses.
#[must_use]
pub fn evaluate_csp(header: &str) -> Vec<CspFinding> {
    let directives = parse_csp(header);
    let mut findings = Vec::new();
    if directives.is_empty() {
        findings.push(CspFinding {
            rule_id: "posture/csp-missing".into(),
            directive: "script-src".into(),
            severity: Severity::Medium,
            detail: "Empty or missing Content-Security-Policy header".into(),
        });
        return findings;
    }

    let script_tokens = directives
        .get("script-src")
        .or_else(|| directives.get("default-src"));
    match script_tokens {
        None => findings.push(CspFinding {
            rule_id: "posture/csp-missing-script-src".into(),
            directive: "script-src".into(),
            severity: Severity::High,
            detail: "CSP defines neither `script-src` nor `default-src`".into(),
        }),
        Some(tokens) => evaluate_script_src(tokens, &mut findings),
    }

    if !directives.contains_key("object-src")
        && !directives
            .get("default-src")
            .is_some_and(|v| v.iter().any(|t| t.eq_ignore_ascii_case("'none'")))
    {
        findings.push(CspFinding {
            rule_id: "posture/csp-missing-object-src".into(),
            directive: "object-src".into(),
            severity: Severity::Medium,
            detail: "Missing `object-src 'none'` allows plugin/Flash/object injection".into(),
        });
    }
    if !directives.contains_key("base-uri") {
        findings.push(CspFinding {
            rule_id: "posture/csp-missing-base-uri".into(),
            directive: "base-uri".into(),
            severity: Severity::Medium,
            detail: "Missing `base-uri` allows `<base href>` hijacking of relative scripts".into(),
        });
    }
    if !directives.contains_key("frame-ancestors") {
        findings.push(CspFinding {
            rule_id: "posture/csp-missing-frame-ancestors".into(),
            directive: "frame-ancestors".into(),
            severity: Severity::Low,
            detail:
                "Missing `frame-ancestors` directive (check `X-Frame-Options` for clickjacking)"
                    .into(),
        });
    }
    findings
}

fn evaluate_script_src(tokens: &[String], findings: &mut Vec<CspFinding>) {
    let has_nonce_or_hash = tokens.iter().any(|t| {
        let lower = t.to_ascii_lowercase();
        lower.starts_with("'nonce-")
            || lower.starts_with("'sha256-")
            || lower.starts_with("'sha384-")
    });
    let has_strict_dynamic = tokens
        .iter()
        .any(|t| t.eq_ignore_ascii_case("'strict-dynamic'"));

    for token in tokens {
        let lower = token.to_ascii_lowercase();
        if lower == "'unsafe-inline'" && !has_nonce_or_hash {
            findings.push(CspFinding {
                rule_id: "posture/csp-unsafe-inline".into(),
                directive: "script-src".into(),
                severity: Severity::High,
                detail: "`'unsafe-inline'` allows arbitrary inline script execution".into(),
            });
        } else if lower == "'unsafe-eval'" {
            findings.push(CspFinding {
                rule_id: "posture/csp-unsafe-eval".into(),
                directive: "script-src".into(),
                severity: Severity::Medium,
                detail: "`'unsafe-eval'` permits `eval()` / `new Function()` execution".into(),
            });
        } else if matches!(lower.as_str(), "*" | "http:" | "https:" | "data:")
            && !has_strict_dynamic
        {
            findings.push(CspFinding {
                rule_id: "posture/csp-wildcard-script-src".into(),
                directive: "script-src".into(),
                severity: Severity::High,
                detail: format!(
                    "Overly permissive script source `{token}` allows arbitrary script loading"
                ),
            });
        } else if !has_strict_dynamic && SCRIPT_GADGET_HOSTS.iter().any(|h| lower.contains(h)) {
            findings.push(CspFinding {
                rule_id: "posture/csp-script-gadget-host".into(),
                directive: "script-src".into(),
                severity: Severity::Medium,
                detail: format!(
                    "Allowlisted host `{token}` hosts known JSONP/Angular CSP-bypass gadgets"
                ),
            });
        }
    }
}
