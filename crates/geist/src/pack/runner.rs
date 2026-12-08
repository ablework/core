//! Rulepack scaffolding (`init-pack`) and self-test runner (`test-pack`).

use schema::finding::{Confidence, Severity};

use crate::env::RuntimeEnv;
use crate::model::VulnClass;
use crate::orchestrator::{ScanOptions, scan_source};

use super::{
    PackError, PackFormat, PackRule, PackSanitizer, PackSource, PackTest, Predicate, RulePack,
    RulePackSet,
};

/// Result for one embedded `PackTest` inside a `RulePack`.
#[derive(Debug, Clone)]
pub struct PackTestCaseResult {
    pub name: String,
    pub passed: bool,
    pub missing_expected: Vec<String>,
    pub unexpected_forbidden: Vec<String>,
    pub observed_rules: Vec<String>,
}

/// Summary of executing every test case embedded in a `RulePack`.
#[derive(Debug, Clone)]
pub struct PackTestReport {
    pub pack_name: String,
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub cases: Vec<PackTestCaseResult>,
}

/// Validates and runs every embedded `PackTest` case inside `pack`.
pub fn run_pack_tests(pack: &RulePack) -> Result<PackTestReport, PackError> {
    pack.validate()?;
    let options = ScanOptions {
        env_override: pack.runtime,
        deobfuscate: true,
        include_baseline_rules: false,
        min_severity: None,
        packs: RulePackSet::from_pack(pack.clone()),
        ..ScanOptions::default()
    };

    let mut cases = Vec::with_capacity(pack.tests.len());
    let mut passed_count = 0usize;
    let mut failed_count = 0usize;

    for test in &pack.tests {
        let report = scan_source(&test.path, &test.code, &options, None, false).map_err(|e| {
            PackError::Validation(format!("scan error in test '{}': {e}", test.name))
        })?;
        let observed: Vec<String> = report.findings.iter().map(|f| f.rule_id.clone()).collect();
        let missing_expected: Vec<String> = test
            .expect
            .iter()
            .filter(|id| !observed.contains(id))
            .cloned()
            .collect();
        let unexpected_forbidden: Vec<String> = test
            .forbid
            .iter()
            .filter(|id| observed.contains(id))
            .cloned()
            .collect();
        let passed = missing_expected.is_empty() && unexpected_forbidden.is_empty();
        if passed {
            passed_count += 1;
        } else {
            failed_count += 1;
        }
        cases.push(PackTestCaseResult {
            name: test.name.clone(),
            passed,
            missing_expected,
            unexpected_forbidden,
            observed_rules: observed,
        });
    }

    Ok(PackTestReport {
        pack_name: pack.name.clone(),
        total: cases.len(),
        passed: passed_count,
        failed: failed_count,
        cases,
    })
}

/// Generates a documented starter `RulePack` tailored to a target runtime.
pub fn scaffold_pack(template: &str, format: PackFormat) -> Result<String, PackError> {
    let runtime = template
        .parse::<RuntimeEnv>()
        .map_err(PackError::Validation)?;

    let pack = match runtime {
        RuntimeEnv::Browser | RuntimeEnv::Unknown => RulePack {
            schema: 1,
            name: "custom-browser-pack".into(),
            description: Some("Starter browser security rulepack with custom source, sanitizer, sink, and inline tests.".into()),
            runtime: Some(RuntimeEnv::Browser),
            sources: vec![PackSource {
                match_expr: "window.__INITIAL_STATE__".into(),
                label: "Hydrated SSR bootstrap state".into(),
            }],
            sanitizers: vec![PackSanitizer {
                callee: "AcmeSanitizer.clean".into(),
                cleans: vec![VulnClass::DomXss],
            }],
            rules: vec![PackRule {
                id: "custom/acme-render-raw".into(),
                title: Some("Unsafe HTML passed to AcmeTemplate.renderRaw".into()),
                severity: Severity::High,
                confidence: Confidence::High,
                class: Some(VulnClass::DomXss),
                cwe: "CWE-79".into(),
                cwe_name: None,
                bugcrowd_vrt: Some("Cross-Site Scripting (XSS) > DOM-Based".into()),
                hackerone_weakness: Some("Cross-site Scripting (XSS) - DOM".into()),
                impact: Some("Untrusted input rendered as raw HTML allows arbitrary JavaScript execution in the origin.".into()),
                remediation: Some("Sanitize HTML inputs with AcmeSanitizer.clean() or DOMPurify.sanitize() first.".into()),
                message: "Untrusted input flows into AcmeTemplate.renderRaw without sanitization".into(),
                when: Predicate::And {
                    clauses: vec![
                        Predicate::Call {
                            callee: "AcmeTemplate.renderRaw".into(),
                        },
                        Predicate::TaintedArg {
                            arg_index: 0,
                            class: Some(VulnClass::DomXss),
                        },
                    ],
                },
            }],
            tests: vec![
                PackTest {
                    name: "flags unsanitized renderRaw from bootstrap state".into(),
                    path: "app.js".into(),
                    code: "const html = window.__INITIAL_STATE__.banner;\nAcmeTemplate.renderRaw(html);".into(),
                    expect: vec!["custom/acme-render-raw".into()],
                    forbid: vec![],
                },
                PackTest {
                    name: "suppresses AcmeSanitizer.clean".into(),
                    path: "safe.js".into(),
                    code: "const html = AcmeSanitizer.clean(location.search);\nAcmeTemplate.renderRaw(html);".into(),
                    expect: vec![],
                    forbid: vec!["custom/acme-render-raw".into()],
                },
            ],
        },
        RuntimeEnv::Node | RuntimeEnv::Bun => RulePack {
            schema: 1,
            name: format!("custom-{}-pack", runtime.as_str()),
            description: Some("Starter server-side rulepack detecting insecure TLS verification and raw DB sinks.".into()),
            runtime: Some(runtime),
            sources: vec![],
            sanitizers: vec![],
            rules: vec![PackRule {
                id: "custom/insecure-tls-verify".into(),
                title: Some("TLS certificate verification disabled (`rejectUnauthorized: false`)".into()),
                severity: Severity::High,
                confidence: Confidence::High,
                class: None,
                cwe: "CWE-295".into(),
                cwe_name: None,
                bugcrowd_vrt: Some("Server Security Misconfiguration > SSL/TLS".into()),
                hackerone_weakness: Some("Improper Certificate Validation".into()),
                impact: Some("Disabling TLS certificate validation exposes outbound HTTPS/database traffic to active MitM interception.".into()),
                remediation: Some("Remove `rejectUnauthorized: false` and configure explicit CA certificates instead.".into()),
                message: "TLS client call sets `rejectUnauthorized: false`".into(),
                when: Predicate::And {
                    clauses: vec![
                        Predicate::Or {
                            clauses: vec![
                                Predicate::Call { callee: "https.request".into() },
                                Predicate::Call { callee: "*.connect".into() },
                            ],
                        },
                        Predicate::ArgPropBool {
                            arg_index: 1,
                            property: "rejectUnauthorized".into(),
                            equals: false,
                        },
                    ],
                },
            }],
            tests: vec![
                PackTest {
                    name: "detects rejectUnauthorized false".into(),
                    path: "client.js".into(),
                    code: "https.request('https://api.example.com', { rejectUnauthorized: false });".into(),
                    expect: vec!["custom/insecure-tls-verify".into()],
                    forbid: vec![],
                },
                PackTest {
                    name: "ignores verified TLS request".into(),
                    path: "safe.js".into(),
                    code: "https.request('https://api.example.com', { rejectUnauthorized: true });".into(),
                    expect: vec![],
                    forbid: vec!["custom/insecure-tls-verify".into()],
                },
            ],
        },
        RuntimeEnv::Electron => RulePack {
            schema: 1,
            name: "custom-electron-pack".into(),
            description: Some("Starter Electron desktop rulepack.".into()),
            runtime: Some(RuntimeEnv::Electron),
            sources: vec![],
            sanitizers: vec![],
            rules: vec![PackRule {
                id: "custom/electron-insecure-partition".into(),
                title: Some("In-memory non-persistent or permissive session partition check".into()),
                severity: Severity::Medium,
                confidence: Confidence::Medium,
                class: Some(VulnClass::ElectronSecurity),
                cwe: "CWE-276".into(),
                cwe_name: None,
                bugcrowd_vrt: Some("Desktop Security Misconfiguration".into()),
                hackerone_weakness: None,
                impact: None,
                remediation: Some("Verify renderer permission handlers strictly reject unneeded device/origin prompts.".into()),
                message: "Explicit `setPermissionRequestHandler` callback detected; verify permission allowlist".into(),
                when: Predicate::Call {
                    callee: "*.setPermissionRequestHandler".into(),
                },
            }],
            tests: vec![PackTest {
                name: "detects setPermissionRequestHandler".into(),
                path: "main.js".into(),
                code: "ses.setPermissionRequestHandler((wc, perm, cb) => cb(false));".into(),
                expect: vec!["custom/electron-insecure-partition".into()],
                forbid: vec![],
            }],
        },
        RuntimeEnv::WebExtension => RulePack {
            schema: 1,
            name: "custom-webext-pack".into(),
            description: Some("Starter WebExtension security rulepack.".into()),
            runtime: Some(RuntimeEnv::WebExtension),
            sources: vec![],
            sanitizers: vec![],
            rules: vec![PackRule {
                id: "custom/webext-broad-cookie-access".into(),
                title: Some("Extension reads browser cookies with empty filter".into()),
                severity: Severity::High,
                confidence: Confidence::High,
                class: Some(VulnClass::ExtensionPrivilegeEscalation),
                cwe: "CWE-200".into(),
                cwe_name: None,
                bugcrowd_vrt: Some("Sensitive Data Exposure".into()),
                hackerone_weakness: None,
                impact: None,
                remediation: Some("Scope cookie lookups to an explicit HTTPS domain.".into()),
                message: "Extension enumerates cookies broadly via chrome.cookies.getAll".into(),
                when: Predicate::Or {
                    clauses: vec![
                        Predicate::Call { callee: "chrome.cookies.getAll".into() },
                        Predicate::Call { callee: "browser.cookies.getAll".into() },
                    ],
                },
            }],
            tests: vec![PackTest {
                name: "detects cookies.getAll".into(),
                path: "bg.js".into(),
                code: "chrome.cookies.getAll({}, (c) => console.log(c));".into(),
                expect: vec!["custom/webext-broad-cookie-access".into()],
                forbid: vec![],
            }],
        },
    };

    pack.to_string(format)
}
