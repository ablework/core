//! AST-constant seeding and deterministic differential rollback oracle (Blueprint H).

use std::collections::BTreeSet;
use std::path::Path;

use oxc_ast::ast::*;
use oxc_ast_visit::Visit;

#[cfg(feature = "sandbox-boa")]
use crate::sandbox::{DiffEquivalence, SandboxConfig, SandboxTrace, run_sandboxed};

const MAX_SEEDS: usize = 8;
#[cfg(feature = "sandbox-boa")]
const MAX_PROBED_FUNCTIONS: usize = 4;
#[cfg(feature = "sandbox-boa")]
const MAX_PROBED_SEEDS: usize = 4;

/// Extracts deterministic JS literal seeds from `source` (comparisons, calls, switch cases)
/// followed by fixed IEEE-754 / string corner seeds for differential probing.
#[must_use]
pub(crate) fn extract_seed_inputs(source: &str) -> Vec<String> {
    struct SeedVisitor {
        seeds: BTreeSet<String>,
    }
    impl<'a> Visit<'a> for SeedVisitor {
        fn visit_numeric_literal(&mut self, lit: &NumericLiteral<'a>) {
            if self.seeds.len() < MAX_SEEDS && lit.value.is_finite() {
                let s = if lit.value == 0.0 && lit.value.is_sign_negative() {
                    "-0".to_owned()
                } else {
                    crate::util::format_number(lit.value)
                };
                self.seeds.insert(s);
            }
        }

        fn visit_string_literal(&mut self, lit: &StringLiteral<'a>) {
            if self.seeds.len() < MAX_SEEDS
                && let Some(s) = lit.value.as_str()
                && s.len() <= 64
                && let Ok(json) = serde_json::to_string(s)
            {
                self.seeds.insert(json);
            }
        }
    }

    let analyzed = prism::analyze_file(Path::new("seeds.js"), source, |unit| {
        let mut visitor = SeedVisitor {
            seeds: BTreeSet::new(),
        };
        visitor.visit_program(unit.program);
        visitor.seeds
    });

    let mut out: Vec<String> = analyzed.value.into_iter().take(MAX_SEEDS).collect();
    for fallback in ["0", "1", "-1", "\"\"", "\"a\""] {
        if out.len() >= MAX_SEEDS {
            break;
        }
        if !out.iter().any(|existing| existing == fallback) {
            out.push(fallback.to_owned());
        }
    }
    out
}

#[cfg(feature = "sandbox-boa")]
fn extract_top_level_functions(source: &str) -> BTreeSet<String> {
    let analyzed = prism::analyze_file(Path::new("top_fns.js"), source, |unit| {
        let mut names = BTreeSet::new();
        for stmt in &unit.program.body {
            if let Statement::FunctionDeclaration(func) = stmt
                && let Some(id) = &func.id
                && !func.r#async
                && !func.generator
            {
                names.insert(id.name.as_str().to_owned());
            }
        }
        names
    });
    analyzed.value
}

#[cfg(feature = "sandbox-boa")]
fn exception_tag(exc: &Option<String>) -> Option<String> {
    exc.as_deref()
        .map(|msg| msg.split(':').next().unwrap_or(msg).trim().to_owned())
}

#[cfg(feature = "sandbox-boa")]
fn trace_summary(trace: &SandboxTrace) -> String {
    format!(
        "ret={} exc={:?} console={:?} hosts={}",
        trace.return_value,
        exception_tag(&trace.exception),
        trace.console_log,
        trace.host_accesses.len(),
    )
}

#[cfg(feature = "sandbox-boa")]
fn compare_traces(
    label: &str,
    orig: &SandboxTrace,
    deob: &SandboxTrace,
) -> Option<DiffEquivalence> {
    if orig.hit_limit || deob.hit_limit {
        return Some(DiffEquivalence::Inconclusive {
            reason: format!("{label}: sandbox hit deterministic execution/allocation limit"),
        });
    }
    if exception_tag(&orig.exception) != exception_tag(&deob.exception) {
        return Some(DiffEquivalence::Diverged {
            reason: format!("{label}: exception tag mismatch"),
            original_summary: trace_summary(orig),
            deobfuscated_summary: trace_summary(deob),
        });
    }
    if orig.return_value != deob.return_value {
        return Some(DiffEquivalence::Diverged {
            reason: format!("{label}: return value mismatch"),
            original_summary: trace_summary(orig),
            deobfuscated_summary: trace_summary(deob),
        });
    }
    if orig.console_log != deob.console_log {
        return Some(DiffEquivalence::Diverged {
            reason: format!("{label}: console output mismatch"),
            original_summary: trace_summary(orig),
            deobfuscated_summary: trace_summary(deob),
        });
    }
    if orig.host_accesses != deob.host_accesses {
        return Some(DiffEquivalence::Diverged {
            reason: format!("{label}: host access trace mismatch"),
            original_summary: trace_summary(orig),
            deobfuscated_summary: trace_summary(deob),
        });
    }
    None
}

/// Runs `original` and `deobfuscated` in deterministic sandboxes at top-level and over shared
/// top-level functions with AST-extracted seed inputs, returning [`DiffEquivalence::Diverged`]
/// if any observable output, exception tag, console log, or host access differs.
#[cfg(feature = "sandbox-boa")]
#[must_use]
pub(crate) fn compare_original_and_deobfuscated(
    original: &str,
    deobfuscated: &str,
    config: &SandboxConfig,
) -> DiffEquivalence {
    let orig_top = run_sandboxed(original, config);
    let deob_top = run_sandboxed(deobfuscated, config);
    if let Some(verdict) = compare_traces("top-level", &orig_top, &deob_top) {
        return verdict;
    }

    let orig_fns = extract_top_level_functions(original);
    let deob_fns = extract_top_level_functions(deobfuscated);
    let shared_fns: Vec<String> = orig_fns
        .intersection(&deob_fns)
        .take(MAX_PROBED_FUNCTIONS)
        .cloned()
        .collect();
    if shared_fns.is_empty() {
        return DiffEquivalence::Equivalent;
    }

    let seeds = extract_seed_inputs(original);
    for fn_name in &shared_fns {
        for seed in seeds.iter().take(MAX_PROBED_SEEDS) {
            let orig_probe = format!("{original}\n;{fn_name}({seed});");
            let deob_probe = format!("{deobfuscated}\n;{fn_name}({seed});");
            let orig_trace = run_sandboxed(&orig_probe, config);
            let deob_trace = run_sandboxed(&deob_probe, config);
            if let Some(verdict) =
                compare_traces(&format!("{fn_name}({seed})"), &orig_trace, &deob_trace)
            {
                if matches!(verdict, DiffEquivalence::Inconclusive { .. }) {
                    return verdict;
                }
                return verdict;
            }
        }
    }

    DiffEquivalence::Equivalent
}

/// Checks whether a sandbox-unpacked payload preserves the observable return value,
/// exception status, and console output of the wrapping loader (allowing host probe
/// differences inside the outer unpacker stub itself).
#[cfg(feature = "sandbox-boa")]
#[must_use]
pub(crate) fn unpack_preserves_observable(
    wrapper: &str,
    payload: &str,
    config: &SandboxConfig,
) -> bool {
    let orig = run_sandboxed(wrapper, config);
    let cand = run_sandboxed(payload, config);
    !orig.hit_limit
        && !cand.hit_limit
        && exception_tag(&orig.exception) == exception_tag(&cand.exception)
        && orig.return_value == cand.return_value
        && orig.console_log == cand.console_log
}
