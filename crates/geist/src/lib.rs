//! Environment-aware JavaScript/TypeScript vulnerability analyzer and
//! disclosure-ready triage orchestrator (`crates/geist`).

pub mod env;
pub mod graph;
pub mod model;
pub mod orchestrator;
pub mod pack;
pub mod rules;
pub mod taint;
pub mod taxonomy;
pub mod triage;

pub use env::{EnvDetection, RuntimeEnv, detect_source_env};
pub use model::{SanitizerSpec, SinkSpec, SourceSpec, VulnClass, is_sanitizer_for};
pub use orchestrator::{
    GeistError, ScanOptions, TriageFinding, TriageReport, TriageSummary, scan_source, scan_target,
};
pub use pack::runner::{PackTestCaseResult, PackTestReport, run_pack_tests, scaffold_pack};
pub use pack::{
    PackError, PackFormat, PackRule, PackSanitizer, PackSource, PackTest, Predicate, RulePack,
    RulePackSet,
};
pub use taint::{
    CustomVulnerability, RawVulnerability, TraceStep, TraceStepKind, analyze_unit,
    analyze_unit_with_packs,
};
pub use taxonomy::TriageTaxonomy;
pub use triage::{OutputFormat, render_report};

#[cfg(test)]
mod tests;
