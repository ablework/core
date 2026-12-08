//! Security-relevant behavior signals.
//!
//! Owner: security signal workstream. These are annotations, not findings: the
//! scanner in `crates/rules` remains the authority for vulnerabilities. Use
//! stable ids: `security.*`. Be conservative with confidence; a bare `fetch`
//! is low yield and not a signal on its own.

use crate::signal::{Collector, Confidence, Kind, Signal};

/// One group of text needles that share an id, confidence, and detail line.
struct TextRule {
    id: &'static str,
    name: &'static str,
    confidence: Confidence,
    high_yield: bool,
    detail: &'static str,
    needles: &'static [&'static str],
}

/// Records every matching needle. Duplicate ids are merged by the collector,
/// which keeps the highest confidence and the union of evidence.
fn collect_text(collector: &mut Collector<'_, '_>, rules: &[TextRule]) {
    for rule in rules {
        for needle in rule.needles {
            collector.marker(
                Signal::new(
                    rule.id,
                    Kind::Security,
                    rule.name,
                    rule.confidence,
                    rule.high_yield,
                    rule.detail,
                ),
                needle,
            );
        }
    }
}

/// Registers security-relevant behavior signals.
pub fn collect(collector: &mut Collector<'_, '_>) {
    let rules: &[TextRule] = &[
        TextRule {
            id: "security.child_process",
            name: "child process",
            confidence: Confidence::High,
            high_yield: true,
            detail: "process execution capability",
            needles: &["child_process", "execSync(", "spawnSync("],
        },
        TextRule {
            id: "security.child_process",
            name: "child process",
            confidence: Confidence::Medium,
            high_yield: true,
            detail: "process execution capability",
            needles: &["exec(", "spawn("],
        },
        TextRule {
            id: "security.code_injection",
            name: "dynamic code evaluation",
            confidence: Confidence::High,
            high_yield: true,
            detail: "dynamic code evaluation",
            needles: &[
                "vm.runInNewContext(",
                "vm.runInThisContext(",
                "new Function(",
            ],
        },
        TextRule {
            id: "security.dom_html_sink",
            name: "HTML injection sink",
            confidence: Confidence::High,
            high_yield: true,
            detail: "HTML injection sink",
            needles: &[
                "innerHTML",
                "outerHTML",
                "insertAdjacentHTML",
                "document.write(",
                "dangerouslySetInnerHTML",
            ],
        },
        TextRule {
            id: "security.dom_url_sink",
            name: "navigation sink",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "navigation sink",
            needles: &[
                "location.href =",
                "location.assign(",
                "location.replace(",
                "window.open(",
                "javascript:",
            ],
        },
        TextRule {
            id: "security.postmessage",
            name: "postMessage",
            confidence: Confidence::Low,
            high_yield: false,
            detail: "cross-document messaging",
            needles: &["postMessage(", "onmessage"],
        },
        TextRule {
            id: "security.websocket",
            name: "WebSocket",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "WebSocket transport marker",
            needles: &["new WebSocket(", "ws://", "wss://"],
        },
        TextRule {
            id: "security.prototype_pollution",
            name: "prototype pollution",
            confidence: Confidence::Medium,
            high_yield: true,
            detail: "prototype mutation surface",
            needles: &["__proto__", "prototype["],
        },
        TextRule {
            id: "security.secret_literal",
            name: "hard-coded credential",
            confidence: Confidence::High,
            high_yield: true,
            detail: "hard-coded credential-shaped literal",
            needles: &[
                "AKIA",
                "ghp_",
                "github_pat_",
                "xoxb-",
                "-----BEGIN PRIVATE KEY-----", // rules:allow-secret
                "eyJ",
            ],
        },
        TextRule {
            id: "security.deserialization",
            name: "deserialization",
            confidence: Confidence::Medium,
            high_yield: true,
            detail: "unsafe deserialization surface",
            needles: &[
                "unserialize(",
                "node-serialize",
                "deserialize(",
                "yaml.load(",
            ],
        },
    ];

    collect_text(collector, rules);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signal::{Confidence, Kind, Report};
    use std::path::Path;

    fn signal<'a>(report: &'a Report, id: &str) -> &'a Signal {
        report
            .signals
            .iter()
            .find(|signal| signal.id == id)
            .unwrap_or_else(|| panic!("missing signal {id}"))
    }

    fn assert_evidence_in_bounds(report: &Report, source: &str) {
        for signal in &report.signals {
            for evidence in &signal.evidence {
                assert!(
                    evidence.start <= evidence.end,
                    "{} has reversed evidence span",
                    signal.id
                );
                assert!(
                    evidence.end as usize <= source.len(),
                    "{} evidence exceeds source",
                    signal.id
                );
            }
        }
    }

    #[test]
    fn child_process_and_dynamic_code_are_high_confidence() {
        let source = "const cp = require('child_process');\nconst f = new Function('return 1');";
        let report = Report::run(Path::new("x.js"), source);

        let child = signal(&report, "security.child_process");
        assert_eq!(child.kind, Kind::Security);
        assert_eq!(child.confidence, Confidence::High);
        assert!(child.high_yield);
        assert_eq!(child.detail, "process execution capability");
        assert!(!child.evidence.is_empty());

        let code = signal(&report, "security.code_injection");
        assert_eq!(code.kind, Kind::Security);
        assert_eq!(code.confidence, Confidence::High);
        assert!(code.high_yield);
        assert_eq!(code.detail, "dynamic code evaluation");
        assert!(!code.evidence.is_empty());

        assert_evidence_in_bounds(&report, source);
    }

    #[test]
    fn dom_sinks_keep_expected_high_yield() {
        let source = "el.innerHTML = payload;\nlocation.href = target;";
        let report = Report::run(Path::new("x.js"), source);

        let html = signal(&report, "security.dom_html_sink");
        assert_eq!(html.kind, Kind::Security);
        assert_eq!(html.confidence, Confidence::High);
        assert!(html.high_yield);

        let url = signal(&report, "security.dom_url_sink");
        assert_eq!(url.kind, Kind::Security);
        assert_eq!(url.confidence, Confidence::Medium);
        assert!(!url.high_yield);

        assert_evidence_in_bounds(&report, source);
    }

    #[test]
    fn secret_literal_is_detected_without_echoing_it() {
        let secret = "AKIAIOSFODNN7EXAMPLE"; // rules:allow-secret
        let source = format!("const key = '{secret}';");
        let report = Report::run(Path::new("x.js"), &source);

        let found = signal(&report, "security.secret_literal");
        assert_eq!(found.kind, Kind::Security);
        assert_eq!(found.confidence, Confidence::High);
        assert!(found.high_yield);
        assert_eq!(found.detail, "hard-coded credential-shaped literal");
        assert!(!found.detail.contains(secret));
        assert!(!format!("{found:?}").contains(secret));

        assert_evidence_in_bounds(&report, &source);
    }

    #[test]
    fn messaging_and_websocket_are_not_high_yield() {
        let source = "window.postMessage('hello', '*');\nconst ws = new WebSocket('ws://example.test/socket');";
        let report = Report::run(Path::new("x.js"), source);

        let post = signal(&report, "security.postmessage");
        assert_eq!(post.kind, Kind::Security);
        assert_eq!(post.confidence, Confidence::Low);
        assert!(!post.high_yield);

        let ws = signal(&report, "security.websocket");
        assert_eq!(ws.kind, Kind::Security);
        assert_eq!(ws.confidence, Confidence::Medium);
        assert!(!ws.high_yield);

        assert_evidence_in_bounds(&report, source);
    }

    #[test]
    fn plain_source_has_no_high_yield_security_signal() {
        let source = "const x = 1; function add(a,b){return a+b;}";
        let report = Report::run(Path::new("x.js"), source);
        assert!(
            report
                .signals
                .iter()
                .all(|signal| signal.kind != Kind::Security),
            "plain source produced security signals: {report:?}"
        );
        assert_evidence_in_bounds(&report, source);
    }
}
