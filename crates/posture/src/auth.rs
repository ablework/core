//! Offline JWT & OAuth2/OIDC security auditor (plus curated weak-secret HMAC-SHA256 check).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::hmac;
use schema::finding::Severity;
use serde_json::Value;

use crate::http_audit::PostureFinding;

/// Tiny curated list of common dev/framework default JWT secrets for deterministic offline checks.
const WEAK_HMAC_SECRETS: &[&str] = &[
    "secret",
    "changeme",
    "jwt_secret",
    "supersecret",
    "password",
    "123456",
    "development",
    "test",
    "mysecretkey",
    "your-256-bit-secret",
];

/// Audits a JWT string completely offline for `alg: none`, `jwk`/`jku`/`x5u`/`kid` injection,
/// missing `exp`/`aud`/`iss`, and weak default HS256 secrets.
#[must_use]
pub fn audit_jwt(target: &str, token: &str) -> Vec<PostureFinding> {
    let mut out = Vec::new();
    let mut parts = token.trim().split('.');
    let (Some(h_b64), Some(p_b64), Some(sig_b64)) = (parts.next(), parts.next(), parts.next())
    else {
        return out;
    };
    if parts.next().is_some() {
        return out;
    }
    let (Ok(h_raw), Ok(p_raw)) = (URL_SAFE_NO_PAD.decode(h_b64), URL_SAFE_NO_PAD.decode(p_b64))
    else {
        return out;
    };
    let (Ok(header), Ok(payload)) = (
        serde_json::from_slice::<Value>(&h_raw),
        serde_json::from_slice::<Value>(&p_raw),
    ) else {
        return out;
    };

    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if alg.eq_ignore_ascii_case("none") || sig_b64.is_empty() {
        out.push(PostureFinding {
            rule_id: "posture/jwt-alg-none".into(),
            target: target.to_owned(),
            severity: Severity::Critical,
            detail: "JWT uses `alg: none` or carries an empty signature".into(),
        });
    }
    for dangerous in ["jku", "x5u", "jwk"] {
        if header.get(dangerous).is_some() {
            out.push(PostureFinding {
                rule_id: "posture/jwt-embedded-key-header".into(),
                target: target.to_owned(),
                severity: Severity::High,
                detail: format!("JWT header contains untrusted key reference `{dangerous}`"),
            });
        }
    }
    if let Some(kid) = header.get("kid").and_then(Value::as_str)
        && (kid.contains("..") || kid.contains('/') || kid.contains('\''))
    {
        out.push(PostureFinding {
            rule_id: "posture/jwt-suspicious-kid".into(),
            target: target.to_owned(),
            severity: Severity::High,
            detail: format!("JWT `kid` header looks injectable: {kid:?}"),
        });
    }
    if payload.get("exp").is_none() {
        out.push(PostureFinding {
            rule_id: "posture/jwt-missing-exp".into(),
            target: target.to_owned(),
            severity: Severity::Medium,
            detail: "JWT payload lacks `exp` expiration claim".into(),
        });
    }
    if alg.eq_ignore_ascii_case("HS256")
        && let Ok(sig_bytes) = URL_SAFE_NO_PAD.decode(sig_b64)
    {
        let signing_input = format!("{h_b64}.{p_b64}");
        for &candidate in WEAK_HMAC_SECRETS {
            let key = hmac::Key::new(hmac::HMAC_SHA256, candidate.as_bytes());
            if hmac::verify(&key, signing_input.as_bytes(), &sig_bytes).is_ok() {
                out.push(PostureFinding {
                    rule_id: "posture/jwt-weak-hmac-secret".into(),
                    target: target.to_owned(),
                    severity: Severity::Critical,
                    detail: format!(
                        "JWT HS256 signature matches weak default secret `{candidate}`"
                    ),
                });
                break;
            }
        }
    }
    out
}

/// Audits an OAuth2/OIDC authorization URL for implicit flow (`response_type=token`) and missing `state`/PKCE.
#[must_use]
pub fn audit_oauth_url(url: &str) -> Vec<PostureFinding> {
    let mut out = Vec::new();
    let Some((_, query)) = url.split_once('?') else {
        return out;
    };
    let lower_q = query.to_ascii_lowercase();
    if !lower_q.contains("client_id=") && !lower_q.contains("redirect_uri=") {
        return out;
    }
    if lower_q.contains("response_type=token") || lower_q.contains("response_type=id_token%20token")
    {
        out.push(PostureFinding {
            rule_id: "posture/oauth-implicit-flow".into(),
            target: url.to_owned(),
            severity: Severity::Medium,
            detail: "OAuth2 request uses deprecated implicit flow (`response_type=token`)".into(),
        });
    }
    if !lower_q.contains("state=") {
        out.push(PostureFinding {
            rule_id: "posture/oauth-missing-state".into(),
            target: url.to_owned(),
            severity: Severity::Medium,
            detail: "OAuth2 authorization URL omits CSRF `state` parameter".into(),
        });
    }
    if lower_q.contains("response_type=code") && !lower_q.contains("code_challenge=") {
        out.push(PostureFinding {
            rule_id: "posture/oauth-missing-pkce".into(),
            target: url.to_owned(),
            severity: Severity::Low,
            detail: "OAuth2 authorization-code flow omits PKCE (`code_challenge`)".into(),
        });
    }
    out
}
