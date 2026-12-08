//! Pure-static HTTP header, CORS, Cookie, Cache-Control, and passive WAF fingerprinting auditor.

use std::collections::BTreeMap;

use schema::finding::Severity;
use serde::{Deserialize, Serialize};

/// One posture issue identified on an HTTP response or web origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostureFinding {
    pub rule_id: String,
    pub target: String,
    pub severity: Severity,
    pub detail: String,
}

/// Audits lowercased HTTP response headers for CORS, HSTS, clickjacking, MIME, and cache leaks.
#[must_use]
pub fn audit_headers(
    target: &str,
    headers: &BTreeMap<String, String>,
    is_authenticated: bool,
) -> Vec<PostureFinding> {
    let mut out = Vec::new();
    // 1. CORS checks
    if let Some(allow_origin) = headers.get("access-control-allow-origin") {
        let allow_creds = headers
            .get("access-control-allow-credentials")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        if allow_origin.trim() == "*" && allow_creds {
            out.push(PostureFinding {
                rule_id: "posture/cors-wildcard-credentials".into(),
                target: target.to_owned(),
                severity: Severity::High,
                detail: "ACAO `*` paired with `Access-Control-Allow-Credentials: true`".into(),
            });
        } else if allow_origin.trim().eq_ignore_ascii_case("null") && allow_creds {
            out.push(PostureFinding {
                rule_id: "posture/cors-null-origin-credentials".into(),
                target: target.to_owned(),
                severity: Severity::High,
                detail:
                    "CORS trusts `Origin: null` with credentials enabled (sandbox iframe bypass)"
                        .into(),
            });
        }
    }
    // 2. HSTS on HTTPS origins
    if target.starts_with("https://") && !headers.contains_key("strict-transport-security") {
        out.push(PostureFinding {
            rule_id: "posture/missing-hsts".into(),
            target: target.to_owned(),
            severity: Severity::Low,
            detail: "HTTPS response omits `Strict-Transport-Security` header".into(),
        });
    }
    // 3. MIME sniffing
    if !headers
        .get("x-content-type-options")
        .is_some_and(|v| v.eq_ignore_ascii_case("nosniff"))
    {
        out.push(PostureFinding {
            rule_id: "posture/missing-nosniff".into(),
            target: target.to_owned(),
            severity: Severity::Low,
            detail: "Response omits `X-Content-Type-Options: nosniff`".into(),
        });
    }
    // 4. Authenticated cache-control leak
    if is_authenticated {
        let cc = headers
            .get("cache-control")
            .map(|v| v.to_ascii_lowercase())
            .unwrap_or_default();
        if cc.contains("public") || !cc.contains("no-store") {
            out.push(PostureFinding {
                rule_id: "posture/authenticated-cache-leak".into(),
                target: target.to_owned(),
                severity: Severity::Medium,
                detail: format!(
                    "Authenticated response lacks `Cache-Control: no-store` (got {cc:?})"
                ),
            });
        }
    }
    out
}

/// Audits `Set-Cookie` header values for missing `HttpOnly`, `Secure`, `SameSite`, and prefix violations.
#[must_use]
pub fn audit_set_cookie(target: &str, set_cookie: &str) -> Vec<PostureFinding> {
    let mut out = Vec::new();
    let mut parts = set_cookie.split(';').map(str::trim);
    let Some(first) = parts.next() else {
        return out;
    };
    let Some((name, _)) = first.split_once('=') else {
        return out;
    };
    let attrs: Vec<String> = parts.map(str::to_ascii_lowercase).collect();
    let has_http_only = attrs.iter().any(|a| a == "httponly");
    let has_secure = attrs.iter().any(|a| a == "secure");
    let has_samesite = attrs.iter().any(|a| a.starts_with("samesite="));
    let has_domain = attrs.iter().any(|a| a.starts_with("domain="));
    let has_root_path = attrs.iter().any(|a| a == "path=/");

    let lower_name = name.to_ascii_lowercase();
    let looks_session = lower_name.contains("sess")
        || lower_name.contains("token")
        || lower_name.contains("auth")
        || lower_name.contains("jwt")
        || lower_name == "sid";

    if looks_session && !has_http_only {
        out.push(PostureFinding {
            rule_id: "posture/cookie-missing-httponly".into(),
            target: target.to_owned(),
            severity: Severity::Medium,
            detail: format!("Session cookie `{name}` is missing `HttpOnly` flag"),
        });
    }
    if looks_session && target.starts_with("https://") && !has_secure {
        out.push(PostureFinding {
            rule_id: "posture/cookie-missing-secure".into(),
            target: target.to_owned(),
            severity: Severity::Medium,
            detail: format!("Session cookie `{name}` on HTTPS is missing `Secure` flag"),
        });
    }
    if looks_session && !has_samesite {
        out.push(PostureFinding {
            rule_id: "posture/cookie-missing-samesite".into(),
            target: target.to_owned(),
            severity: Severity::Low,
            detail: format!("Session cookie `{name}` omits explicit `SameSite` attribute"),
        });
    }
    if name.starts_with("__Host-") && (!has_secure || has_domain || !has_root_path) {
        out.push(PostureFinding {
            rule_id: "posture/cookie-invalid-host-prefix".into(),
            target: target.to_owned(),
            severity: Severity::Medium,
            detail: format!("Cookie `{name}` violates `__Host-` prefix invariants (`Secure`, `Path=/`, no `Domain`)"),
        });
    }
    out
}

/// Evaluates whether a reflected `Access-Control-Allow-Origin` response to a crafted probe origin is vulnerable.
#[must_use]
pub fn evaluate_cors_probe(
    target: &str,
    sent_origin: &str,
    resp_headers: &BTreeMap<String, String>,
) -> Option<PostureFinding> {
    let allow_origin = resp_headers.get("access-control-allow-origin")?.trim();
    let allow_creds = resp_headers
        .get("access-control-allow-credentials")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    if allow_origin.eq_ignore_ascii_case(sent_origin) {
        let severity = if allow_creds {
            Severity::High
        } else {
            Severity::Medium
        };
        return Some(PostureFinding {
            rule_id: "posture/cors-origin-reflection".into(),
            target: target.to_owned(),
            severity,
            detail: format!(
                "Endpoint reflects untrusted Origin `{sent_origin}` (credentials={allow_creds})"
            ),
        });
    }
    None
}

/// Generates the 5 surgical Corsy-style probe `Origin` header values for `target_host`.
#[must_use]
pub fn cors_probe_origins(target_host: &str) -> Vec<String> {
    let clean = target_host.trim().to_ascii_lowercase();
    vec![
        "https://evil.example".to_owned(),
        "null".to_owned(),
        format!("https://{clean}.evil.example"),
        format!("https://evil{clean}"),
        format!("http://{clean}"),
    ]
}

/// Passively fingerprints WAF / CDN / reverse-proxy products from lowercased HTTP headers.
#[must_use]
pub fn fingerprint_waf_cdn(headers: &BTreeMap<String, String>) -> Vec<String> {
    let mut found = Vec::new();
    let server = headers
        .get("server")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if headers.contains_key("cf-ray") || server.contains("cloudflare") {
        found.push("cloudflare".to_owned());
    }
    if headers.contains_key("x-amz-cf-id") || server.contains("cloudfront") {
        found.push("aws-cloudfront".to_owned());
    }
    if headers.contains_key("x-akamai-transformed") || server.contains("akamaighost") {
        found.push("akamai".to_owned());
    }
    if headers.contains_key("x-served-by") && headers.contains_key("x-fastly-request-id") {
        found.push("fastly".to_owned());
    }
    if headers.contains_key("x-iinfo") || headers.contains_key("x-cdn") {
        found.push("imperva".to_owned());
    }
    if headers.contains_key("x-datadome") {
        found.push("datadome".to_owned());
    }
    if server.contains("envoy") {
        found.push("envoy".to_owned());
    }
    found
}
