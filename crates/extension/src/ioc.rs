//! Security IOC extraction (outbound endpoints, webhooks, suspicious tokens)
//! and `crates/signal` obfuscation fingerprinting over recovered extension JS.

use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};
use unveil::OutputFile;

use crate::audit::{AuditFinding, Severity};

/// Extracted IOCs and obfuscation fingerprints across an extension's scripts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IocSummary {
    pub urls: Vec<String>,
    pub hosts: Vec<String>,
    pub obfuscation_signals: Vec<String>,
}

/// Scans recovered JS files for outbound URLs, suspicious exfil endpoints, and
/// `crates/signal` obfuscation/anti-analysis fingerprints.
#[must_use]
pub fn scan_iocs_and_signals(files: &[OutputFile]) -> (IocSummary, Vec<AuditFinding>) {
    let mut urls = BTreeSet::new();
    let mut hosts = BTreeSet::new();
    let mut obf_signals = BTreeSet::new();
    let mut findings = Vec::new();

    for file in files {
        let lower = file.path.to_ascii_lowercase();
        if !(lower.ends_with(".js") || lower.ends_with(".mjs") || lower.ends_with(".cjs")) {
            continue;
        }

        // 1. Run `crates/signal` obfuscation & security fingerprinting on recovered JS.
        let sig_report = prism::signal::Report::run(Path::new(&file.path), &file.contents);
        for sig in &sig_report.signals {
            if matches!(
                sig.kind,
                prism::signal::Kind::Obfuscator
                    | prism::signal::Kind::AntiAnalysis
                    | prism::signal::Kind::Security
            ) {
                obf_signals.insert(format!("{}:{}", file.path, sig.id));
            }
        }

        // 2. Extract URLs (`https://`, `http://`, `wss://`, `ws://`).
        for url in extract_urls(&file.contents) {
            if let Some(host) = extract_host(&url) {
                hosts.insert(host.clone());
                if is_high_risk_exfil_host(&host, &url) {
                    findings.push(AuditFinding {
                        severity: Severity::Critical,
                        category: "ioc".to_owned(),
                        detail: format!(
                            "{}: references potential exfil/webhook endpoint `{url}`",
                            file.path
                        ),
                    });
                }
            }
            urls.insert(url);
        }
    }

    if !obf_signals.is_empty() {
        findings.push(AuditFinding {
            severity: Severity::Medium,
            category: "obfuscation".to_owned(),
            detail: format!(
                "{} residual obfuscation/technique signal(s) detected in recovered scripts",
                obf_signals.len()
            ),
        });
    }

    (
        IocSummary {
            urls: urls.into_iter().collect(),
            hosts: hosts.into_iter().collect(),
            obfuscation_signals: obf_signals.into_iter().collect(),
        },
        findings,
    )
}

fn extract_urls(code: &str) -> Vec<String> {
    let mut out = Vec::new();
    for scheme in ["https://", "http://", "wss://", "ws://"] {
        let mut pos = 0usize;
        while let Some(rel) = code[pos..].find(scheme) {
            let start = pos + rel;
            let rest = &code[start..];
            let end = rest
                .find(|c: char| {
                    c.is_whitespace()
                        || matches!(
                            c,
                            '"' | '\'' | '`' | ')' | ']' | '}' | '<' | '>' | ',' | ';'
                        )
                })
                .unwrap_or(rest.len());
            let candidate = &rest[..end];
            if candidate.len() > scheme.len() + 3 && candidate.len() <= 512 {
                out.push(candidate.to_owned());
            }
            pos = start + scheme.len();
        }
    }
    out
}

fn extract_host(url: &str) -> Option<String> {
    let after = url.split_once("://")?.1;
    let authority = after.split(['/', '?', '#']).next()?;
    let host = authority.split('@').next_back()?.split(':').next()?;
    if host.is_empty() || !host.contains('.') {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

fn is_high_risk_exfil_host(host: &str, url: &str) -> bool {
    let lower_url = url.to_ascii_lowercase();
    host == "api.telegram.org"
        || host.ends_with(".ngrok.io")
        || host.ends_with(".ngrok-free.app")
        || host.ends_with(".trycloudflare.com")
        || host == "pastebin.com"
        || lower_url.contains("discord.com/api/webhooks")
        || lower_url.contains("discordapp.com/api/webhooks")
        || lower_url.contains("webhook.site")
}
