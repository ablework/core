//! Triage and disclosure report renderers (`pretty`, `json`, `markdown`, `sarif` 2.1.0).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::str::FromStr;

use serde_json::{Value, json};

use crate::orchestrator::{GeistError, TriageFinding, TriageReport};
use crate::taint::TraceStepKind;

/// Supported `geist` report output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Pretty,
    Json,
    Markdown,
    Sarif,
}

impl FromStr for OutputFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "pretty" | "text" => Ok(Self::Pretty),
            "json" => Ok(Self::Json),
            "md" | "markdown" => Ok(Self::Markdown),
            "sarif" => Ok(Self::Sarif),
            other => Err(format!(
                "unknown output format '{other}' (expected pretty, json, markdown, or sarif)"
            )),
        }
    }
}

/// Renders a [`TriageReport`] into the requested output format.
pub fn render_report(report: &TriageReport, format: OutputFormat) -> Result<String, GeistError> {
    match format {
        OutputFormat::Pretty => Ok(render_pretty(report)),
        OutputFormat::Json => Ok(serde_json::to_string_pretty(report)?),
        OutputFormat::Markdown => Ok(render_markdown(report)),
        OutputFormat::Sarif => render_sarif(report),
    }
}

fn render_pretty(report: &TriageReport) -> String {
    let mut out = String::new();
    let envs = report
        .environments
        .iter()
        .map(|e| e.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let _ = writeln!(
        out,
        "geist triage: {} [env: {} (active: {})]",
        report.target, report.detected_env, envs
    );
    let _ = writeln!(
        out,
        "scanned {} file(s) ({} deobfuscated) -> {} finding(s) [critical={}, high={}, medium={}, low={}]",
        report.summary.files_scanned,
        report.summary.files_deobfuscated,
        report.summary.total,
        report.summary.critical,
        report.summary.high,
        report.summary.medium,
        report.summary.low,
    );
    for note in &report.notes {
        let _ = writeln!(out, "  note: {note}");
    }
    for (idx, f) in report.findings.iter().enumerate() {
        let deobf_tag = if f.deobfuscated {
            " [deobfuscated]"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "\n{}. [{}] {} ({}) @ {}:{}:{}{}",
            idx + 1,
            f.severity.to_string().to_ascii_uppercase(),
            f.rule_id,
            f.taxonomy.cwe_id,
            f.path,
            f.location.start.line,
            f.location.start.column,
            deobf_tag
        );
        let _ = writeln!(out, "   Message: {}", f.message);
        let _ = writeln!(out, "   Bugcrowd VRT: {}", f.taxonomy.bugcrowd_vrt);
        if !f.trace.is_empty() {
            let _ = writeln!(out, "   Trace:");
            for step in &f.trace {
                let kind = match step.kind {
                    TraceStepKind::Source => "source",
                    TraceStepKind::Propagate => "flow",
                    TraceStepKind::Sink => "sink",
                };
                let _ = writeln!(
                    out,
                    "     - [{kind}] {} ({}:{})",
                    step.label, step.location.start.line, step.location.start.column
                );
            }
        }
        let _ = writeln!(out, "   Remediation: {}", f.taxonomy.remediation);
    }
    out
}

fn render_markdown(report: &TriageReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Security Triage Report (`zeitgeist/geist`)\n");
    let _ = writeln!(out, "- **Target:** `{}`", report.target);
    let _ = writeln!(out, "- **Primary Runtime:** `{}`", report.detected_env);
    let _ = writeln!(
        out,
        "- **Files Scanned:** {} ({} deobfuscated)",
        report.summary.files_scanned, report.summary.files_deobfuscated
    );
    let _ = writeln!(out, "- **Total Findings:** {}\n", report.summary.total);

    let _ = writeln!(out, "| Severity | Count |");
    let _ = writeln!(out, "| --- | ---: |");
    let _ = writeln!(out, "| Critical | {} |", report.summary.critical);
    let _ = writeln!(out, "| High | {} |", report.summary.high);
    let _ = writeln!(out, "| Medium | {} |", report.summary.medium);
    let _ = writeln!(out, "| Low | {} |\n", report.summary.low);

    if !report.notes.is_empty() {
        let _ = writeln!(out, "## Analysis Notes\n");
        for note in &report.notes {
            let _ = writeln!(out, "- {note}");
        }
        let _ = writeln!(out);
    }

    if report.findings.is_empty() {
        let _ = writeln!(out, "No actionable vulnerabilities detected.");
        return out;
    }

    let _ = writeln!(out, "## Findings\n");
    for (idx, f) in report.findings.iter().enumerate() {
        let _ = writeln!(
            out,
            "### {}. [{}] {} — `{}:{}:{}`\n",
            idx + 1,
            f.severity.to_string().to_ascii_uppercase(),
            f.title,
            f.path,
            f.location.start.line,
            f.location.start.column
        );
        let _ = writeln!(out, "- **Rule ID:** `{}`", f.rule_id);
        let _ = writeln!(out, "- **Runtime:** `{}`", f.env);
        let _ = writeln!(
            out,
            "- **CWE:** {} ({})",
            f.taxonomy.cwe_id, f.taxonomy.cwe_name
        );
        let _ = writeln!(out, "- **Bugcrowd VRT:** {}", f.taxonomy.bugcrowd_vrt);
        let _ = writeln!(
            out,
            "- **HackerOne Weakness:** {}",
            f.taxonomy.hackerone_weakness
        );
        let _ = writeln!(out, "- **Fingerprint:** `{}`", f.fingerprint);
        let _ = writeln!(out, "\n**Description:** {}\n", f.message);

        if !f.snippet.is_empty() {
            let _ = writeln!(out, "```js\n{}\n```\n", f.snippet);
        }

        if !f.trace.is_empty() {
            let _ = writeln!(out, "**Taint & Control Trace:**\n");
            for step in &f.trace {
                let kind = match step.kind {
                    TraceStepKind::Source => "Source",
                    TraceStepKind::Propagate => "Propagate",
                    TraceStepKind::Sink => "Sink",
                };
                let _ = writeln!(
                    out,
                    "1. **{kind}** (`{}:{}:{}`): {}",
                    f.path, step.location.start.line, step.location.start.column, step.label
                );
            }
            let _ = writeln!(out);
        }

        let _ = writeln!(out, "**Security Impact:** {}\n", f.taxonomy.impact);
        let _ = writeln!(out, "**Remediation:** {}\n", f.taxonomy.remediation);
    }

    out
}

fn render_sarif(report: &TriageReport) -> Result<String, GeistError> {
    let mut rules_map: BTreeMap<String, Value> = BTreeMap::new();
    for f in &report.findings {
        rules_map.entry(f.rule_id.clone()).or_insert_with(|| {
            json!({
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": { "text": f.title },
                "fullDescription": { "text": f.taxonomy.impact },
                "help": { "text": f.taxonomy.remediation },
                "properties": {
                    "cwe": f.taxonomy.cwe_id,
                    "bugcrowdVrt": f.taxonomy.bugcrowd_vrt,
                    "hackeroneWeakness": f.taxonomy.hackerone_weakness,
                    "tags": ["security", f.env.as_str(), f.taxonomy.cwe_id]
                }
            })
        });
    }

    let results: Vec<Value> = report
        .findings
        .iter()
        .map(finding_to_sarif_result)
        .collect();
    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "zeitgeist-geist",
                        "version": env!("CARGO_PKG_VERSION"),
                        "rules": rules_map.into_values().collect::<Vec<Value>>()
                    }
                },
                "results": results
            }
        ]
    });
    Ok(serde_json::to_string_pretty(&sarif)?)
}

fn finding_to_sarif_result(f: &TriageFinding) -> Value {
    let mut obj = json!({
        "ruleId": f.rule_id,
        "level": f.severity.sarif_level(),
        "message": { "text": f.message },
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": { "uri": f.path },
                    "region": {
                        "startLine": f.location.start.line,
                        "startColumn": f.location.start.column,
                        "endLine": f.location.end.line,
                        "endColumn": f.location.end.column
                    }
                }
            }
        ],
        "partialFingerprints": {
            "primaryLocationLineHash/v1": f.fingerprint
        }
    });

    if !f.trace.is_empty() {
        let thread_locations: Vec<Value> = f
            .trace
            .iter()
            .map(|step| {
                json!({
                    "location": {
                        "message": { "text": step.label },
                        "physicalLocation": {
                            "artifactLocation": { "uri": f.path },
                            "region": {
                                "startLine": step.location.start.line,
                                "startColumn": step.location.start.column,
                                "endLine": step.location.end.line,
                                "endColumn": step.location.end.column
                            }
                        }
                    }
                })
            })
            .collect();
        obj["codeFlows"] = json!([
            {
                "threadFlows": [
                    {
                        "locations": thread_locations
                    }
                ]
            }
        ]);
    }

    obj
}
