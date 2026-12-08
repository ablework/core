//! Static-first HTTP, Auth, CSP, CORS, Cookie, Takeover, and WAF security posture auditor.

pub mod auth;
pub mod csp;
pub mod http_audit;
pub mod takeover;

use std::collections::BTreeMap;

use graph::{
    Confidence, EdgeInput, EntityId, EntityInput, EntityKind, EvidenceInput, FactBatch, Relation,
};
use schema::finding::fingerprint;
use schema::{finding_id, kinds, relations};

pub use auth::{audit_jwt, audit_oauth_url};
pub use csp::{CspFinding, evaluate_csp, parse_csp};
pub use http_audit::{
    PostureFinding, audit_headers, audit_set_cookie, cors_probe_origins, evaluate_cors_probe,
    fingerprint_waf_cdn,
};
pub use takeover::{TakeoverCandidate, check_takeover, takeover_findings};

/// Emits posture findings into a `GraphStore` `FactBatch` linked to `parent_entity_id`.
///
/// # Errors
///
/// Returns [`graph::GraphError`] if any graph identifier fails validation.
pub fn emit_posture_graph(
    parent_entity_id: &str,
    findings: &[PostureFinding],
) -> Result<FactBatch, graph::GraphError> {
    let mut batch = FactBatch::default();
    for f in findings {
        let fp = fingerprint(&f.rule_id, &f.target, &f.detail);
        let Some(fid) = finding_id(&fp) else {
            continue;
        };
        let props = BTreeMap::from([
            ("rule_id".to_owned(), f.rule_id.clone()),
            ("severity".to_owned(), f.severity.to_string()),
            ("detail".to_owned(), f.detail.clone()),
        ]);
        batch.entities.push(EntityInput {
            id: EntityId::new(&fid)?,
            kind: EntityKind::new(kinds::FINDING)?,
            label: format!("{} ({})", f.rule_id, f.severity),
            properties: props,
        });
        batch.edges.push(EdgeInput {
            from: EntityId::new(&fid)?,
            relation: Relation::new(relations::FOUND_IN)?,
            to: EntityId::new(parent_entity_id)?,
            properties: BTreeMap::new(),
            evidence: vec![EvidenceInput {
                source: f.target.clone(),
                analyzer: "posture".to_owned(),
                confidence: Confidence::High,
                detail: f.detail.clone(),
                attributes: BTreeMap::new(),
            }],
        });
    }
    Ok(batch)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use domain::DnsReport;
    use ring::hmac;
    use schema::finding::Severity;

    use super::*;

    #[test]
    fn evaluates_csp_cors_cookies_jwt_oauth_and_takeovers() {
        let csp = evaluate_csp("script-src 'unsafe-inline' https://ajax.googleapis.com");
        assert!(csp.iter().any(|f| f.rule_id == "posture/csp-unsafe-inline"));
        assert!(
            csp.iter()
                .any(|f| f.rule_id == "posture/csp-script-gadget-host")
        );
        assert!(
            csp.iter()
                .any(|f| f.rule_id == "posture/csp-missing-base-uri")
        );

        let hdrs = BTreeMap::from([
            (
                "access-control-allow-origin".into(),
                "https://evil.example".into(),
            ),
            ("access-control-allow-credentials".into(), "true".into()),
            ("cf-ray".into(), "12345".into()),
        ]);
        assert!(
            evaluate_cors_probe("https://api.acme.test", "https://evil.example", &hdrs).is_some()
        );
        assert_eq!(fingerprint_waf_cdn(&hdrs), vec!["cloudflare"]);

        let cookie_hits = audit_set_cookie("https://acme.test", "session_token=abc; Path=/");
        assert!(
            cookie_hits
                .iter()
                .any(|f| f.rule_id == "posture/cookie-missing-httponly")
        );
        assert!(
            cookie_hits
                .iter()
                .any(|f| f.rule_id == "posture/cookie-missing-secure")
        );

        // Weak HS256 JWT ("secret")
        let h = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
        let p = URL_SAFE_NO_PAD.encode(r#"{"sub":"1"}"#);
        let key = hmac::Key::new(hmac::HMAC_SHA256, b"secret");
        let sig = URL_SAFE_NO_PAD.encode(hmac::sign(&key, format!("{h}.{p}").as_bytes()).as_ref());
        let jwt_hits = audit_jwt("https://api.acme.test", &format!("{h}.{p}.{sig}"));
        assert!(jwt_hits.iter().any(
            |f| f.rule_id == "posture/jwt-weak-hmac-secret" && f.severity == Severity::Critical
        ));

        let oauth_hits =
            audit_oauth_url("https://auth.acme.test/authorize?client_id=1&response_type=token");
        assert!(
            oauth_hits
                .iter()
                .any(|f| f.rule_id == "posture/oauth-implicit-flow")
        );
        assert!(
            oauth_hits
                .iter()
                .any(|f| f.rule_id == "posture/oauth-missing-state")
        );

        let dns = DnsReport {
            domain: "docs.acme.test".into(),
            cname: vec!["acme-old.github.io".into()],
            dangling_cname: true,
            ..DnsReport::default()
        };
        let to = check_takeover(&dns, Some("There isn't a GitHub Pages site here"));
        assert_eq!(to.len(), 1);
        assert!(to[0].confirmed_by_body);
    }
}
