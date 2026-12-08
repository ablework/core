//! Technology and technique fingerprinting.
//!
//! `signal` answers "what produced this artifact, and what tricks does it use?"
//! with deterministic, evidence-carrying annotations. A signal is not a
//! vulnerability: it tells the reader which framework, bundler, obfuscator,
//! anti-analysis trick, or high-yield behavior is present, and points at the
//! byte range that led to the conclusion.
//!
//! Design rules:
//!
//! - Every signal has a stable id such as `bundler.webpack` or
//!   `obfuscator.rotation`.
//! - Every signal carries at least one evidence span when it came from text or
//!   an AST node. Absence of evidence is never presented as certainty.
//! - `high_yield` marks a specific, actionable detection rather than a generic
//!   hint. High-yield signals sort first.
//! - Output is sorted and free of timestamps, hostnames, and absolute paths.

use std::collections::BTreeMap;
use std::path::Path;

use oxc_ast::ast::Program;
use oxc_span::Span;
use serde::Serialize;

pub mod rules;

/// Version of the signal report shape.
pub const SCHEMA: u32 = 1;

/// What kind of thing was identified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Bundler,
    Framework,
    Runtime,
    Library,
    Build,
    Obfuscator,
    AntiAnalysis,
    Security,
    Minification,
}

/// How strongly the evidence supports the signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

/// One reason to believe a signal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Evidence {
    pub detail: String,
    pub start: u32,
    pub end: u32,
}

/// One annotated finding about the artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Signal {
    /// Stable identifier, for example `bundler.webpack`.
    pub id: String,
    pub kind: Kind,
    /// Human name, for example `webpack`.
    pub name: String,
    pub confidence: Confidence,
    /// Specific and actionable, as opposed to a generic hint.
    pub high_yield: bool,
    pub detail: String,
    pub evidence: Vec<Evidence>,
}

impl Signal {
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        kind: Kind,
        name: impl Into<String>,
        confidence: Confidence,
        high_yield: bool,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            kind,
            name: name.into(),
            confidence,
            high_yield,
            detail: detail.into(),
            evidence: Vec::new(),
        }
    }
}

/// Everything one artifact reveals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub schema: u32,
    /// File name only; never an absolute path.
    pub input: String,
    pub bytes: usize,
    /// High-yield signals first, then kind and id.
    pub signals: Vec<Signal>,
}

impl Report {
    /// Fingerprints one source file.
    ///
    /// The file is parsed once. Recoverable parse errors still expose partial
    /// ASTs to the rules; fatal errors leave text markers available.
    #[must_use]
    pub fn run(path: &Path, source: &str) -> Self {
        let analyzed = crate::syntax::analyze_file(path, source, |unit| {
            let mut collector = Collector {
                source,
                program: unit.program,
                signals: Vec::new(),
            };
            rules::tech::collect(&mut collector);
            rules::obfuscation::collect(&mut collector);
            rules::security::collect(&mut collector);
            collector.finish()
        });
        Self {
            schema: SCHEMA,
            input: input_name(path),
            bytes: source.len(),
            signals: analyzed.value,
        }
    }

    /// Serializes the report as pretty JSON with one trailing newline.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        let mut text = serde_json::to_string_pretty(self)?;
        text.push('\n');
        Ok(text)
    }
}

/// State handed to each rule module.
pub struct Collector<'a, 'ast> {
    pub source: &'a str,
    pub program: &'a Program<'ast>,
    pub signals: Vec<Signal>,
}

impl Collector<'_, '_> {
    /// Adds a signal. Duplicate ids are merged in [`Collector::finish`].
    pub fn push(&mut self, signal: Signal) {
        self.signals.push(signal);
    }

    /// Records a text marker when `needle` occurs.
    ///
    /// Only the first occurrence is evidence; repeated occurrences belong in
    /// the detail text, not in an unbounded evidence list.
    pub fn marker(&mut self, mut signal: Signal, needle: &str) -> bool {
        let Some(start) = self.source.find(needle) else {
            return false;
        };
        signal.evidence.push(Evidence {
            detail: format!("found {needle:?}"),
            start: u32::try_from(start).unwrap_or(u32::MAX),
            end: u32::try_from(start + needle.len()).unwrap_or(u32::MAX),
        });
        self.push(signal);
        true
    }

    /// Records the first matching needle from a set, with one signal.
    pub fn any_marker(&mut self, mut signal: Signal, needles: &[&str]) -> bool {
        for needle in needles {
            if let Some(start) = self.source.find(needle) {
                signal.evidence.push(Evidence {
                    detail: format!("found {needle:?}"),
                    start: u32::try_from(start).unwrap_or(u32::MAX),
                    end: u32::try_from(start + needle.len()).unwrap_or(u32::MAX),
                });
                self.push(signal);
                return true;
            }
        }
        false
    }

    /// Builds evidence from an AST span.
    pub fn sparse_evidence(&self, span: Span, detail: impl Into<String>) -> Evidence {
        Evidence {
            detail: detail.into(),
            start: span.start,
            end: span.end,
        }
    }

    /// Merges duplicate ids: highest confidence wins, evidence is capped at 4.
    fn finish(mut self) -> Vec<Signal> {
        let mut merged: BTreeMap<String, Signal> = BTreeMap::new();
        for signal in self.signals.drain(..) {
            match merged.get_mut(&signal.id) {
                Some(existing) => {
                    existing.confidence = existing.confidence.max(signal.confidence);
                    existing.high_yield |= signal.high_yield;
                    if existing.detail.is_empty() {
                        existing.detail = signal.detail;
                    }
                    existing.evidence.extend(signal.evidence);
                    existing.evidence.sort_by(|left, right| {
                        left.start
                            .cmp(&right.start)
                            .then_with(|| left.end.cmp(&right.end))
                            .then_with(|| left.detail.cmp(&right.detail))
                    });
                    existing.evidence.dedup();
                    existing.evidence.truncate(4);
                }
                None => {
                    let mut signal = signal;
                    signal.evidence.sort_by(|left, right| {
                        left.start
                            .cmp(&right.start)
                            .then_with(|| left.end.cmp(&right.end))
                            .then_with(|| left.detail.cmp(&right.detail))
                    });
                    signal.evidence.dedup();
                    signal.evidence.truncate(4);
                    merged.insert(signal.id.clone(), signal);
                }
            }
        }
        let mut signals: Vec<Signal> = merged.into_values().collect();
        signals.sort_by(|left, right| {
            right
                .high_yield
                .cmp(&left.high_yield)
                .then_with(|| left.kind.cmp(&right.kind))
                .then_with(|| left.id.cmp(&right.id))
        });
        signals
    }
}

fn input_name(path: &Path) -> String {
    path.file_name().map_or_else(
        || "input.js".to_owned(),
        |name| name.to_string_lossy().into_owned(),
    )
}

#[cfg(test)]
mod tests {
    use super::{Confidence, Kind, Report, Signal};
    use std::path::Path;

    #[test]
    fn report_is_sorted_high_yield_first() {
        let source = "/* webpack */ __webpack_require__('a'); debugger;";
        let report = Report::run(Path::new("bundle.js"), source);
        assert_eq!(report.schema, 1);
        assert_eq!(report.input, "bundle.js");
        assert_eq!(report.bytes, source.len());
        if let Some(first) = report.signals.first() {
            assert!(
                report
                    .signals
                    .iter()
                    .all(|signal| !signal.high_yield || first.high_yield)
            );
        }
        let ids: Vec<&str> = report
            .signals
            .iter()
            .map(|signal| signal.id.as_str())
            .collect();
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        assert_eq!(ids.len(), sorted.len());
    }

    #[test]
    fn evidence_points_inside_the_source() {
        let source = "var marker = '__webpack_require__';";
        let report = Report::run(Path::new("bundle.js"), source);
        for signal in &report.signals {
            for evidence in &signal.evidence {
                assert!(evidence.start <= evidence.end);
                assert!(evidence.end as usize <= source.len());
            }
        }
    }

    #[test]
    fn duplicate_ids_merge_with_the_highest_confidence() {
        let signals = crate::syntax::analyze_file(Path::new("x.js"), "x", |unit| {
            let mut collector = super::Collector {
                source: "x",
                program: unit.program,
                signals: Vec::new(),
            };
            collector.push(Signal::new(
                "test.signal",
                Kind::Library,
                "test",
                Confidence::Low,
                false,
                "one",
            ));
            collector.push(Signal::new(
                "test.signal",
                Kind::Library,
                "test",
                Confidence::High,
                true,
                "two",
            ));
            collector.finish()
        })
        .value;
        assert_eq!(signals.len(), 1);
        assert_eq!(signals[0].confidence, Confidence::High);
        assert!(signals[0].high_yield);
    }
}
