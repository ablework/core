//! Opt-in pure-Rust zero-trust sandbox & concolic trace tier (Blueprint H).
//!
//! Strictly gated behind Cargo feature `sandbox-boa` AND runtime `Options::allow_sandbox`
//! (`--allow-sandbox`). The default pipeline stays 100% static and never invokes this module.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};

pub(crate) mod diff;
#[cfg(feature = "sandbox-boa")]
pub(crate) mod engine;
pub(crate) mod trace;

#[cfg(test)]
mod tests;

/// Deterministic execution and allocation caps for the opt-in sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SandboxConfig {
    pub max_loop_iterations: u64,
    pub max_recursion: usize,
    pub max_stack_size: usize,
    pub max_alloc_elements: usize,
    pub max_trace_events: usize,
    pub max_capture_bytes: usize,
    pub fixed_epoch_millis: u64,
    pub execute_captured_eval: bool,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            max_loop_iterations: 50_000,
            max_recursion: 128,
            max_stack_size: 4_096,
            max_alloc_elements: 65_536,
            max_trace_events: 4_096,
            max_capture_bytes: 262_144,
            fixed_epoch_millis: 1_700_000_000_000,
            execute_captured_eval: true,
        }
    }
}

/// Recorded external host/DOM/WebExtension property or call access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostAccess {
    pub root: String,
    pub op: String,
    pub path: String,
}

/// Captured dynamic code generation (`eval`, `Function`, `AsyncFunction`, `GeneratorFunction`, `setTimeout`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DynamicEvalCapture {
    pub kind: String,
    pub code: String,
}

/// Recorded switch/dispatch program-counter trace event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PcTraceEvent {
    pub pc: i64,
    pub state: String,
}

/// Recorded branch condition trace event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BranchTraceEvent {
    pub id: usize,
    pub taken: bool,
}

/// Complete deterministic trace emitted by one sandbox evaluation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SandboxTrace {
    pub return_value: String,
    pub exception: Option<String>,
    pub hit_limit: bool,
    pub console_log: Vec<String>,
    pub eval_captures: Vec<DynamicEvalCapture>,
    pub host_accesses: Vec<HostAccess>,
    pub pc_trace: Vec<PcTraceEvent>,
    pub branch_trace: Vec<BranchTraceEvent>,
}

/// Recovered dynamic payloads unpacked through the opt-in sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SandboxUnpackResult {
    pub payloads: Vec<String>,
    pub detail: String,
}

/// MultiSE-style per-PC state value summary across bounded traces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ValueSummary {
    Constant(String),
    Set(BTreeSet<String>),
    Top,
}

/// MultiSE-style per-branch coverage summary across bounded traces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BranchCoverage {
    AlwaysTrue,
    AlwaysFalse,
    Both,
}

/// Aggregated MultiSE value and CFG-transition summary.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct MultiSeSummary {
    pub pc_values: BTreeMap<i64, ValueSummary>,
    pub branches: BTreeMap<usize, BranchCoverage>,
    pub transitions: BTreeMap<i64, BTreeSet<i64>>,
}

/// Result of trace-assisted VM/CFF skeleton synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TraceSynthesisResult {
    pub summary: MultiSeSummary,
    pub structured_js: Option<String>,
}

/// Differential equivalence verdict between original and deobfuscated modules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DiffEquivalence {
    Equivalent,
    Diverged {
        reason: String,
        original_summary: String,
        deobfuscated_summary: String,
    },
    Inconclusive {
        reason: String,
    },
}

/// Executes `source` in the deterministic pure-Rust `boa_engine` sandbox.
#[cfg(feature = "sandbox-boa")]
#[must_use]
pub(crate) fn run_sandboxed(source: &str, config: &SandboxConfig) -> SandboxTrace {
    engine::run_sandboxed_eval(source, config)
}

/// Attempts to capture valid dynamic `eval`/`Function` payloads from `source`.
#[cfg(feature = "sandbox-boa")]
#[must_use]
pub(crate) fn unpack_via_sandbox(
    source: &str,
    config: &SandboxConfig,
) -> Option<SandboxUnpackResult> {
    engine::unpack_via_sandbox(source, config)
}

/// Fail-closed stub when compiled without `--features sandbox-boa`.
#[cfg(not(feature = "sandbox-boa"))]
#[must_use]
#[allow(dead_code)]
pub(crate) fn unpack_via_sandbox(
    _source: &str,
    _config: &SandboxConfig,
) -> Option<SandboxUnpackResult> {
    None
}

/// Runs differential behavioral equivalence checking between `original` and `deobfuscated`.
#[cfg(feature = "sandbox-boa")]
#[must_use]
pub(crate) fn differential_check(
    original: &str,
    deobfuscated: &str,
    config: &SandboxConfig,
) -> DiffEquivalence {
    diff::compare_original_and_deobfuscated(original, deobfuscated, config)
}

/// Fail-closed stub when compiled without `--features sandbox-boa`.
#[cfg(not(feature = "sandbox-boa"))]
#[must_use]
#[allow(dead_code)]
pub(crate) fn differential_check(
    _original: &str,
    _deobfuscated: &str,
    _config: &SandboxConfig,
) -> DiffEquivalence {
    DiffEquivalence::Inconclusive {
        reason: "sandbox-boa feature not enabled".to_owned(),
    }
}
