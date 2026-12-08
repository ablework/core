//! Subdomain takeover CNAME + HTTP body fingerprint matcher (consuming `domain::DnsReport`).

use domain::DnsReport;
use schema::finding::Severity;
use serde::{Deserialize, Serialize};

use crate::http_audit::PostureFinding;

/// One subdomain takeover candidate matched statically from CNAMEs (and optionally confirmed by HTTP body).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakeoverCandidate {
    pub domain: String,
    pub cname: String,
    pub service: String,
    pub confirmed_by_body: bool,
    pub detail: String,
}

struct TakeoverSig {
    service: &'static str,
    cname_suffix: &'static str,
    body_marker: &'static str,
}

const SIGNATURES: &[TakeoverSig] = &[
    TakeoverSig {
        service: "aws-s3",
        cname_suffix: ".s3.amazonaws.com",
        body_marker: "The specified bucket does not exist",
    },
    TakeoverSig {
        service: "aws-s3-website",
        cname_suffix: ".s3-website",
        body_marker: "NoSuchBucket",
    },
    TakeoverSig {
        service: "github-pages",
        cname_suffix: ".github.io",
        body_marker: "There isn't a GitHub Pages site here",
    },
    TakeoverSig {
        service: "heroku",
        cname_suffix: ".herokuapp.com",
        body_marker: "No such app",
    },
    TakeoverSig {
        service: "azure-websites",
        cname_suffix: ".azurewebsites.net",
        body_marker: "404 Web Site not found",
    },
    TakeoverSig {
        service: "fastly",
        cname_suffix: ".fastly.net",
        body_marker: "Fastly error: unknown domain",
    },
    TakeoverSig {
        service: "shopify",
        cname_suffix: ".myshopify.com",
        body_marker: "Sorry, this shop is currently unavailable",
    },
    TakeoverSig {
        service: "netlify",
        cname_suffix: ".netlify.app",
        body_marker: "Not Found - Request ID:",
    },
    TakeoverSig {
        service: "readthedocs",
        cname_suffix: ".readthedocs.io",
        body_marker: "unknown to Read the Docs",
    },
    TakeoverSig {
        service: "zendesk",
        cname_suffix: ".zendesk.com",
        body_marker: "Help Center Closed",
    },
];

/// Matches `DnsReport` CNAME records (and optional HTTP response body) against takeover signatures.
#[must_use]
pub fn check_takeover(dns: &DnsReport, http_body: Option<&str>) -> Vec<TakeoverCandidate> {
    let mut out = Vec::new();
    for cname in &dns.cname {
        let lower = cname.trim().trim_end_matches('.').to_ascii_lowercase();
        for sig in SIGNATURES {
            if lower.contains(sig.cname_suffix) {
                let confirmed = http_body.is_some_and(|b| b.contains(sig.body_marker));
                if dns.dangling_cname || confirmed {
                    out.push(TakeoverCandidate {
                        domain: dns.domain.clone(),
                        cname: lower.clone(),
                        service: sig.service.to_owned(),
                        confirmed_by_body: confirmed,
                        detail: if confirmed {
                            format!(
                                "Confirmed unclaimed {} takeover on CNAME `{lower}` (matched body marker)",
                                sig.service
                            )
                        } else {
                            format!(
                                "Dangling CNAME `{lower}` points to takeover-prone service {}",
                                sig.service
                            )
                        },
                    });
                }
            }
        }
    }
    out
}

/// Converts [`TakeoverCandidate`]s into [`PostureFinding`]s.
#[must_use]
pub fn takeover_findings(candidates: &[TakeoverCandidate]) -> Vec<PostureFinding> {
    candidates
        .iter()
        .map(|c| PostureFinding {
            rule_id: "posture/subdomain-takeover".into(),
            target: c.domain.clone(),
            severity: if c.confirmed_by_body {
                Severity::High
            } else {
                Severity::Medium
            },
            detail: c.detail.clone(),
        })
        .collect()
}
