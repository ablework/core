//! Deobfuscation pipeline orchestrator.
//!
//! Each pass records [`Edit`]s against one parse of the module, so a module with a
//! thousand replacements is still parsed once. The pipeline repeats until no pass
//! changes the text, verifying static soundness via [`crate::verify`] and rolling
//! back any regressing round or phase.

mod arrays;
pub(crate) mod ast_mutate;
mod branches;
pub(crate) mod literals;

use std::path::Path;

use oxc_span::Span;
use serde::{Deserialize, Serialize};

use crate::calls;
use crate::edits::{Edit, SpanMap, apply_with_map, normalize}; //low-k
use crate::eval::{Machine, Prelude};
use crate::format::pretty::{PrettyMap, pretty};
use crate::passes;
use crate::profiles::ProfileSet;

/// Counts produced by the deobfuscation passes.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stats {
    pub strings: usize,
    pub constants: usize,
    pub branches: usize,
    /// Calls replaced with a primitive value.
    pub calls: usize,
    /// Constant-opcode calls replaced with the dispatcher arm they select.
    pub specialized: usize,
    /// Dispatcher functions rewritten to only the arms their callers use.
    pub dispatchers: usize,
    /// Decoder declarations and rotation prologues removed.
    pub scaffold: usize,
    /// Computed member reads replaced with their literal value.
    pub objects: usize,
    /// `obj["key"]` expressions rewritten as `obj.key`.
    pub accessors: usize,
    /// Accessor-function calls replaced with their resolved value.
    pub inlined: usize,
    /// Switch-dispatcher functions reduced to straight-line code.
    pub unflattened: usize,
    /// Unreferenced local declarations removed.
    pub dead: usize,
    /// Self-defending and debug-protection scaffolding removed.
    pub antidebug: usize,
    /// Object-property wrapper calls inlined and their objects removed.
    pub wrappers: usize,
    /// `true` when a rotation prologue was evaluated.
    pub rotation: bool,
}

impl Stats {
    fn merge(&mut self, other: Self) {
        self.strings += other.strings;
        self.constants += other.constants;
        self.branches += other.branches;
        self.calls += other.calls;
        self.specialized += other.specialized;
        self.dispatchers += other.dispatchers;
        self.scaffold += other.scaffold;
        self.objects += other.objects;
        self.accessors += other.accessors;
        self.inlined += other.inlined;
        self.unflattened += other.unflattened;
        self.dead += other.dead;
        self.antidebug += other.antidebug;
        self.wrappers += other.wrappers;
        self.rotation |= other.rotation;
    }
}

/// Something the static passes could not resolve, kept for the manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Issue {
    pub kind: String,
    pub detail: String,
    pub start: u32,
    pub end: u32,
    pub original_start: u32,
    pub original_end: u32,
}

impl Issue {
    #[must_use]
    pub fn new(kind: impl Into<String>, detail: impl Into<String>, start: u32, end: u32) -> Self {
        Self {
            kind: kind.into(),
            detail: detail.into(),
            start,
            end,
            original_start: start,
            original_end: end,
        }
    }
}

/// Deobfuscated source and what changed.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub code: String,
    pub stats: Stats,
    pub issues: Vec<Issue>,
    /// One new-to-old map per rewrite round, in round order.
    chain: Vec<SpanMap>,
    /// Pre-round mutable AST Tier-1 codegen map `(chain_prefix_len, PrettyMap)`.
    pre_pretty: Option<(usize, PrettyMap)>,
    /// Pretty text back to the module source, when the input was reprinted.
    pretty: Option<PrettyMap>,
    /// Post-codegen readability formatting back to the reprinted text.
    post_pretty: Option<SpanMap>,
}

impl Outcome {
    /// Maps a span in the recovered code back to the module source.
    #[must_use]
    pub fn original_span(&self, span: Span) -> Span {
        let mut span = span;
        if let Some(map) = &self.post_pretty {
            span = map.inverse_span(span);
        }
        if let Some(map) = &self.pretty {
            span = map.inverse_span(span);
        }
        let split = self.pre_pretty.as_ref().map_or(0, |(idx, _)| *idx);
        for map in self.chain[split..].iter().rev() {
            span = map.inverse_span(span);
        }
        if let Some((_, pre)) = &self.pre_pretty {
            span = pre.inverse_span(span);
        }
        for map in self.chain[..split].iter().rev() {
            span = map.inverse_span(span);
        }
        span
    }
}

/// Runs the passes until stable without reprinting.
#[must_use]
pub fn run(source: &str, fold: bool, prune: bool) -> Outcome {
    run_with(source, fold, prune, false)
}

/// Runs the pipeline, optionally reprinting and formatting the recovered module
/// using the default [`ProfileSet`].
#[must_use]
pub fn run_with(source: &str, fold: bool, prune: bool, reprint: bool) -> Outcome {
    run_with_profiles(source, fold, prune, reprint, ProfileSet::default())
}

/// Runs the pipeline with explicit technology-profile selection.
#[must_use]
pub fn run_with_profiles(
    source: &str,
    fold: bool,
    prune: bool,
    reprint: bool,
    profiles: ProfileSet,
) -> Outcome {
    run_with_source_map(source, fold, prune, reprint, profiles, None)
}

/// Runs the pipeline with explicit profiles and an optional decoded Source Map v3
/// for original identifier restoration.
#[must_use]
pub(crate) fn run_with_source_map(
    source: &str,
    fold: bool,
    prune: bool,
    reprint: bool,
    profiles: ProfileSet,
    source_map: Option<&crate::extract::sourcemap::SourceMapInfo>,
) -> Outcome {
    run_with_source_map_and_options(source, fold, prune, reprint, profiles, source_map, false)
}

#[cfg(test)]
#[must_use]
pub(crate) fn run_with_analysis(source: &str) -> Outcome {
    run_with_source_map_and_options(source, true, true, false, ProfileSet::default(), None, true)
}

/// Runs the pipeline with explicit profiles, an optional decoded Source Map v3,
/// and opt-in analysis-only simplification toggles.
#[must_use]
pub(crate) fn run_with_source_map_and_options(
    source: &str,
    fold: bool,
    prune: bool,
    reprint: bool,
    profiles: ProfileSet,
    source_map: Option<&crate::extract::sourcemap::SourceMapInfo>,
    analysis_simplify: bool,
) -> Outcome {
    run_with_bundle_source_map(
        source,
        fold,
        prune,
        reprint,
        profiles,
        source_map.map(|map| (map, source, 0, 0)),
        analysis_simplify,
        false,
    )
}

/// Runs the pipeline with an optional inline Source Map v3 mapped back into
/// a containing bundle's byte coordinates (`bundle_source`, `bundle_offset`, `code_prefix`).
#[must_use]
#[expect(
    clippy::too_many_arguments,
    reason = "internal pipeline entrypoints pass explicit transform toggles and provenance state"
)]
pub(crate) fn run_with_bundle_source_map(
    source: &str,
    fold: bool,
    prune: bool,
    reprint: bool,
    profiles: ProfileSet,
    source_map_origin: Option<(&crate::extract::sourcemap::SourceMapInfo, &str, u32, u32)>,
    analysis_simplify: bool,
    allow_sandbox: bool,
) -> Outcome {
    let mut code = source.to_owned();
    let mut stats = Stats::default();
    let mut issues = Vec::new();
    let mut chain = Vec::new();
    let mut pre_pretty: Option<(usize, PrettyMap)> = None;
    if fold || prune {
        let mut baseline = crate::verify::snapshot(&code);
        if let Some((next, delta, map)) = rewrite_antidebug(&code)
            && verify_phase(&baseline, &next, &mut issues, "antidebug")
        {
            stats.merge(delta);
            chain.push(map);
            code = next;
            // The pre-pass is allowed to drop anti-debug host sinks without
            // failing verification, so its accepted state becomes the sink
            // baseline for the rounds that follow. Imports/exports/unresolved
            // names still compare against the original module.
            baseline.host_sinks = crate::verify::snapshot(&code).host_sinks;
        }
        if fold
            && let Some((next, delta, map)) = ast_mutate::run_tier1(&code, fold, prune)
            && verify_phase(&baseline, &next, &mut issues, "ast_mutate")
        {
            stats.merge(delta);
            pre_pretty = Some((chain.len(), map));
            code = next;
            baseline.host_sinks = crate::verify::snapshot(&code).host_sinks;
        }
        let _ = run_rounds(
            &mut code,
            &mut stats,
            &mut issues,
            &mut chain,
            &mut baseline,
            fold,
            prune,
            analysis_simplify,
            24,
        );
        if fold {
            for _ in 0..4 {
                let Some((next, delta, map)) = rewrite_dispatchers(&code) else {
                    break;
                };
                if next == code {
                    break;
                }
                if !verify_phase(&baseline, &next, &mut issues, "dispatch") {
                    break;
                }
                stats.merge(delta);
                carry_issues(&mut issues, &map);
                chain.push(map);
                code = next;
                baseline.host_sinks = crate::verify::snapshot(&code).host_sinks;
                let _ = run_rounds(
                    &mut code,
                    &mut stats,
                    &mut issues,
                    &mut chain,
                    &mut baseline,
                    fold,
                    prune,
                    analysis_simplify,
                    3,
                );
            }
            let before_deminify = code.clone();
            let stats_before_deminify = stats;
            let chain_before_deminify = chain.len();
            let mut deminify_changed = false;
            for _ in 0..16 {
                let Some((next, delta, map)) = rewrite_deminify(&code, profiles) else {
                    break;
                };
                stats.merge(delta);
                carry_issues(&mut issues, &map);
                chain.push(map);
                if next == code {
                    break;
                }
                deminify_changed = true;
                code = next;
            }
            if deminify_changed {
                if !verify_phase(&baseline, &code, &mut issues, "deminify") {
                    code = before_deminify;
                    stats = stats_before_deminify;
                    chain.truncate(chain_before_deminify);
                } else {
                    baseline.host_sinks = crate::verify::snapshot(&code).host_sinks;
                    let _ = run_rounds(
                        &mut code,
                        &mut stats,
                        &mut issues,
                        &mut chain,
                        &mut baseline,
                        fold,
                        false, // keep branch pruning untouched after deminify lifts comma tests
                        analysis_simplify,
                        8,
                    );
                }
            }
            let before_untranspile = code.clone();
            let stats_before_untranspile = stats;
            let chain_before_untranspile = chain.len();
            let mut untranspile_changed = false;
            for _ in 0..6 {
                let Some((next, delta, map)) = rewrite_untranspile(&code, profiles) else {
                    break;
                };
                stats.merge(delta);
                carry_issues(&mut issues, &map);
                chain.push(map);
                if next == code {
                    break;
                }
                untranspile_changed = true;
                code = next;
            }
            if untranspile_changed {
                if let Some((next, delta, map)) = rewrite_untranspile_helpers(&code) {
                    stats.merge(delta);
                    carry_issues(&mut issues, &map);
                    chain.push(map);
                    code = next;
                }
                if !verify_phase(&baseline, &code, &mut issues, "untranspile") {
                    code = before_untranspile;
                    stats = stats_before_untranspile;
                    chain.truncate(chain_before_untranspile);
                    untranspile_changed = false;
                } else {
                    baseline.host_sinks = crate::verify::snapshot(&code).host_sinks;
                }
            }
            if analysis_simplify {
                let _ = run_rounds(
                    &mut code,
                    &mut stats,
                    &mut issues,
                    &mut chain,
                    &mut baseline,
                    fold,
                    prune,
                    true,
                    3,
                );
            } else if untranspile_changed {
                let _ = run_rounds(
                    &mut code,
                    &mut stats,
                    &mut issues,
                    &mut chain,
                    &mut baseline,
                    fold,
                    prune,
                    false,
                    1,
                );
            }
            if let Some((next, delta, map)) = rewrite_merge_hoisted_vars(&code)
                && verify_phase(&baseline, &next, &mut issues, "merge_vars")
            {
                stats.merge(delta);
                carry_issues(&mut issues, &map);
                chain.push(map);
                code = next;
                baseline.host_sinks = crate::verify::snapshot(&code).host_sinks;
            }
            if allow_sandbox {
                run_sandbox_unpack(
                    &mut code,
                    &mut stats,
                    &mut issues,
                    &mut chain,
                    &mut baseline,
                    fold,
                    prune,
                    analysis_simplify,
                );
            }
            let sm_ctx = source_map_origin.map(|(map, orig_source, bundle_offset, code_prefix)| {
                crate::format::rename::SourceMapContext {
                    map,
                    orig_source,
                    chain: &chain,
                    bundle_offset,
                    code_prefix,
                }
            });
            if let Some((next, delta, map)) = rewrite_rename(&code, profiles, sm_ctx.as_ref()) {
                let pre_rename = crate::verify::snapshot(&code);
                let after_rename = crate::verify::snapshot(&next);
                let base_rep = crate::verify::compare_snapshots(&baseline, &after_rename);
                let rename_rep =
                    crate::verify::compare_rename_snapshots(&pre_rename, &after_rename);
                if !baseline.parsed_ok || (base_rep.ok && rename_rep.ok) {
                    stats.merge(delta);
                    carry_issues(&mut issues, &map);
                    chain.push(map);
                    code = next;
                } else {
                    let detail = base_rep
                        .summary()
                        .or_else(|| rename_rep.summary())
                        .unwrap_or_else(|| "invariant violation".to_owned());
                    issues.push(Issue::new(
                        "verify",
                        format!("rename rolled back: {detail}"),
                        0,
                        0,
                    ));
                }
            }
            if allow_sandbox && code != source {
                apply_sandbox_diff_oracle(
                    source,
                    &mut code,
                    &mut stats,
                    &mut issues,
                    &mut chain,
                    &mut pre_pretty,
                );
            }
        }
        let final_snap = crate::verify::snapshot(&code);
        let final_report = crate::verify::compare_snapshots(&baseline, &final_snap);
        if let Some(detail) = final_report.summary() {
            issues.push(Issue::new("verify", detail, 0, 0));
        }
    }
    for issue in &mut issues {
        let mut span = Span::new(issue.start, issue.end);
        let split = pre_pretty.as_ref().map_or(0, |(idx, _)| *idx);
        for map in chain[split..].iter().rev() {
            span = map.inverse_span(span);
        }
        if let Some((_, pre)) = &pre_pretty {
            span = pre.inverse_span(span);
        }
        for map in chain[..split].iter().rev() {
            span = map.inverse_span(span);
        }
        issue.original_start = span.start;
        issue.original_end = span.end;
    }
    let reprinted = if reprint {
        pretty(&code, !issues.is_empty())
    } else {
        None
    };
    let mut pretty = None;
    let mut post_pretty = None;
    if let Some((printed, map)) = reprinted {
        if let Some(map) = map {
            for issue in &mut issues {
                let span = map.forward_span(Span::new(issue.start, issue.end));
                issue.start = span.start;
                issue.end = span.end;
            }
            pretty = Some(map);
        }
        code = printed;
        if let Some((formatted, map)) = crate::format::post_codegen::format_post_codegen(&code) {
            carry_issues(&mut issues, &map);
            post_pretty = Some(map);
            code = formatted;
        }
    }
    issues.sort_by(|left, right| {
        left.start
            .cmp(&right.start)
            .then_with(|| left.kind.cmp(&right.kind))
            .then_with(|| left.detail.cmp(&right.detail))
    });
    issues.dedup();
    Outcome {
        code,
        stats,
        issues,
        chain,
        pre_pretty,
        pretty,
        post_pretty,
    }
}

fn verify_phase(
    baseline: &crate::verify::Snapshot,
    candidate: &str,
    issues: &mut Vec<Issue>,
    phase: &str,
) -> bool {
    if !baseline.parsed_ok {
        return true;
    }
    let after = crate::verify::snapshot(candidate);
    let report = crate::verify::compare_snapshots(baseline, &after);
    if let Some(detail) = report.summary() {
        issues.push(Issue::new(
            "verify",
            format!("{phase} rolled back: {detail}"),
            0,
            0,
        ));
        return false;
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn run_sandbox_unpack(
    code: &mut String,
    stats: &mut Stats,
    issues: &mut Vec<Issue>,
    chain: &mut Vec<SpanMap>,
    baseline: &mut crate::verify::Snapshot,
    fold: bool,
    prune: bool,
    analysis_simplify: bool,
) {
    #[cfg(feature = "sandbox-boa")]
    {
        if !code.contains("eval(") && !code.contains("Function(") {
            return;
        }
        let config = crate::sandbox::SandboxConfig::default();
        let Some(unpacked) = crate::sandbox::unpack_via_sandbox(code, &config) else {
            return;
        };
        issues.push(Issue::new("sandbox-unpack", unpacked.detail, 0, 0));
        if unpacked.payloads.len() == 1 {
            let candidate = &unpacked.payloads[0];
            if candidate != code
                && crate::verify::snapshot(candidate).parsed_ok
                && crate::sandbox::diff::unpack_preserves_observable(code, candidate, &config)
            {
                let mut tmp_issues = Vec::new();
                if verify_phase(baseline, candidate, &mut tmp_issues, "sandbox_unpack") {
                    *code = candidate.clone();
                    stats.calls += 1;
                    stats.scaffold += 1;
                    baseline.host_sinks = crate::verify::snapshot(code).host_sinks;
                    let _ = run_rounds(
                        code,
                        stats,
                        issues,
                        chain,
                        baseline,
                        fold,
                        prune,
                        analysis_simplify,
                        4,
                    );
                }
            }
        }
    }
    #[cfg(not(feature = "sandbox-boa"))]
    {
        let _ = (
            code,
            stats,
            issues,
            chain,
            baseline,
            fold,
            prune,
            analysis_simplify,
        );
    }
}

fn apply_sandbox_diff_oracle(
    original: &str,
    code: &mut String,
    stats: &mut Stats,
    issues: &mut Vec<Issue>,
    chain: &mut Vec<SpanMap>,
    pre_pretty: &mut Option<(usize, PrettyMap)>,
) {
    #[cfg(feature = "sandbox-boa")]
    {
        let config = crate::sandbox::SandboxConfig::default();
        if let crate::sandbox::DiffEquivalence::Diverged {
            reason,
            original_summary,
            deobfuscated_summary,
        } = crate::sandbox::differential_check(original, code, &config)
        {
            *code = original.to_owned();
            *stats = Stats::default();
            chain.clear();
            *pre_pretty = None;
            issues.push(Issue::new(
                "sandbox-diff-rollback",
                format!(
                    "rolled back after differential divergence ({reason}): orig=[{original_summary}] deob=[{deobfuscated_summary}]"
                ),
                0,
                0,
            ));
        }
    }
    #[cfg(not(feature = "sandbox-boa"))]
    {
        let _ = (original, code, stats, issues, chain, pre_pretty);
    }
}

/// One pass boundary inside a rewrite round, recorded so verification can
/// bisect the round instead of discarding every edit it produced.
//low-k pass-bisection checkpoint
#[derive(Debug, Clone, Copy)]
struct PassCheckpoint {
    name: &'static str,
    /// Number of raw edits emitted by every pass up to and including this one.
    edit_end: usize,
    /// Stats after this pass, used to keep counters in sync when a later pass
    /// is rolled back.
    stats: Stats,
    /// Number of issues emitted up to and including this pass.
    issue_end: usize,
}

/// Everything one fixed-point round produced, including the raw edit list and
/// pass checkpoints needed for rollback bisection.
//low-k round output with provenance
struct RoundOutput {
    code: String,
    stats: Stats,
    issues: Vec<Issue>,
    map: SpanMap,
    unpacked: bool,
    /// Raw edits for the full round, used to rebuild pass prefixes.
    edits: Vec<Edit>,
    /// Snapshot drops the full round's provenance justifies.
    justified_drops: crate::verify::JustifiedDrops, //low-k
    checkpoints: Vec<PassCheckpoint>,
}

/// Applies pass prefixes of a failed round until the first one that keeps the
/// module parseable, preserves its export surface, and does not drop host sinks
/// without provenance.
///
/// Prefixes are evaluated in pass order. A failing prefix stops the search, so
/// the returned index is the last pass that can be kept safely. This is
/// deliberately conservative: later passes are discarded rather than applied on
/// top of a state that already violated an invariant.
//low-k prefix bisection helper
fn best_passing_prefix(
    source: &str,
    baseline: &crate::verify::Snapshot,
    prior: &crate::verify::JustifiedDrops, //low-k cumulative provenance from earlier rounds
    edits: &[Edit],
    checkpoints: &[PassCheckpoint],
) -> Option<(usize, String, crate::verify::JustifiedDrops)> {
    //low-k
    if checkpoints.is_empty() {
        return None;
    }
    let analyzed = prism::analyze_file(Path::new("module.js"), source, |unit| {
        let mut best = None;
        for (index, checkpoint) in checkpoints.iter().enumerate() {
            let normalized = normalize(edits[..checkpoint.edit_end].to_vec());
            let (candidate, _) = apply_with_map(source, &normalized);
            let after = crate::verify::snapshot(&candidate);
            let justified = crate::verify::justified_drops(unit.program, &normalized); //low-k
            let mut allowed = prior.clone(); //low-k
            allowed.merge(&justified); //low-k
            let report = crate::verify::compare_snapshots_with_justified(
                baseline, &after,
                false, //low-k object keys are checked only by the rename phase
                &allowed,
            );
            let hard_violation = report.parse_broken
                || !report.dropped_imports.is_empty()
                || !report.dropped_exports.is_empty()
                || !report.dropped_cjs_exports.is_empty();
            if hard_violation
                || !report.dropped_host_sinks.is_empty()
                || forced_verify_failure_prefix(checkpoint)
            {
                break;
            }
            best = Some((index, candidate, justified));
        }
        best
    });
    analyzed.value
}

// Test-only hook that makes one named pass fail verification deterministically.
// It lets a regression exercise `run_rounds` bisection without relying on a
// fragile input that happens to trip an invariant in a later release.
#[cfg(test)]
thread_local! {
    static FORCED_VERIFY_FAILURE: std::cell::RefCell<Option<&'static str>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
#[must_use]
pub(crate) struct ForcedVerifyFailure(Option<&'static str>);

#[cfg(test)]
impl ForcedVerifyFailure {
    pub(crate) fn after(pass: &'static str) -> Self {
        let previous = FORCED_VERIFY_FAILURE.with(|slot| slot.replace(Some(pass)));
        Self(previous)
    }
}

#[cfg(test)]
impl Drop for ForcedVerifyFailure {
    fn drop(&mut self) {
        FORCED_VERIFY_FAILURE.with(|slot| {
            slot.replace(self.0);
        });
    }
}

#[cfg(test)]
fn forced_verify_failure_at(checkpoints: &[PassCheckpoint]) -> bool {
    let Some(target) = FORCED_VERIFY_FAILURE.with(|slot| *slot.borrow()) else {
        return false;
    };
    checkpoints
        .iter()
        .any(|checkpoint| checkpoint.name == target)
}

#[cfg(test)]
fn forced_verify_failure_prefix(checkpoint: &PassCheckpoint) -> bool {
    FORCED_VERIFY_FAILURE.with(|slot| *slot.borrow()) == Some(checkpoint.name)
}

#[cfg(not(test))]
fn forced_verify_failure_at(_: &[PassCheckpoint]) -> bool {
    false
}

#[cfg(not(test))]
fn forced_verify_failure_prefix(_: &PassCheckpoint) -> bool {
    false
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal round loop carries mutable accumulators and toggle state"
)]
fn run_rounds(
    code: &mut String,
    stats: &mut Stats,
    issues: &mut Vec<Issue>,
    chain: &mut Vec<SpanMap>,
    baseline: &mut crate::verify::Snapshot,
    fold: bool,
    prune: bool,
    analysis_simplify: bool,
    rounds: usize,
) -> bool {
    let mut run_unpack = true;
    let mut run_antidebug = true;
    let mut unpacked_any = false;
    let mut last_clean = (code.clone(), *stats, issues.clone(), chain.len());
    let mut dirty_detail: Option<String> = None;
    // Provenance accumulates across rounds because the baseline snapshot is the
    // original module: a sink removed with justification in round 0 must stay
    // justified when round 3 is compared against the same baseline.
    let mut cumulative_drops = crate::verify::JustifiedDrops::default(); //low-k

    for round in 0..rounds {
        //low-k bisect a failing round by pass prefix
        let mut output = rewrite_once(
            code,
            fold,
            prune,
            run_unpack,
            run_antidebug,
            analysis_simplify,
        );
        if output.code == *code {
            stats.merge(output.stats);
            issues.append(&mut output.issues);
            carry_issues(issues, &output.map);
            chain.push(output.map);
            break;
        }
        if output.unpacked {
            let unpacked_snap = crate::verify::snapshot(&output.code);
            if unpacked_snap.parsed_ok {
                baseline.unresolved.extend(unpacked_snap.unresolved);
            }
        }
        let mut next = std::mem::take(&mut output.code);
        let chosen_drops = std::mem::take(&mut output.justified_drops); //low-k
        let mut allowed_drops = cumulative_drops.clone(); //low-k
        allowed_drops.merge(&chosen_drops); //low-k
        let mut chosen_report = None;
        if baseline.parsed_ok {
            let after = crate::verify::snapshot(&next);
            let report = crate::verify::compare_snapshots_with_justified(
                baseline,
                &after,
                false, //low-k object keys are checked only by the rename phase
                &allowed_drops,
            );
            let hard_violation = report.parse_broken
                || !report.dropped_imports.is_empty()
                || !report.dropped_exports.is_empty()
                || !report.dropped_cjs_exports.is_empty()
                || forced_verify_failure_at(&output.checkpoints);
            let sink_violation = !report.dropped_host_sinks.is_empty();
            if hard_violation || sink_violation {
                match best_passing_prefix(
                    code,
                    baseline,
                    &cumulative_drops,
                    &output.edits,
                    &output.checkpoints,
                ) {
                    Some((index, candidate, justified)) => {
                        let checkpoint = output.checkpoints[index];
                        next = candidate;
                        output.stats = checkpoint.stats;
                        output.issues.truncate(checkpoint.issue_end);
                        cumulative_drops.merge(&justified); //low-k commit kept prefix provenance
                        let kept = index + 1;
                        let rolled_back = output
                            .checkpoints
                            .get(kept)
                            .map_or("none", |checkpoint| checkpoint.name);
                        issues.push(Issue::new(
                            "verify",
                            format!(
                                "round {} kept {kept}/{} pass(es); rolled back from {rolled_back}: {}",
                                round + 1,
                                output.checkpoints.len(),
                                report.summary().unwrap_or_else(|| "host-sink drop".to_owned())
                            ),
                            0,
                            0,
                        ));
                    }
                    None => {
                        if let Some(detail) = report.summary() {
                            issues.push(Issue::new(
                                "verify",
                                format!("round {} rolled back: {detail}", round + 1),
                                0,
                                0,
                            ));
                        }
                        break;
                    }
                }
            } else {
                cumulative_drops.merge(&chosen_drops); //low-k commit round provenance
                chosen_report = Some(report);
            }
        }
        if baseline.parsed_ok {
            let report = chosen_report.unwrap_or_else(|| {
                let after = crate::verify::snapshot(&next);
                crate::verify::compare_snapshots_with_justified(
                    baseline,
                    &after,
                    false,             //low-k object keys are checked only by the rename phase
                    &cumulative_drops, //low-k includes the kept prefix's provenance
                )
            });
            if report.ok {
                dirty_detail = None;
            } else {
                dirty_detail = report.summary();
            }
        }
        unpacked_any |= output.unpacked;
        stats.merge(output.stats);
        issues.append(&mut output.issues);
        carry_issues(issues, &output.map);
        chain.push(output.map);
        *code = next;
        if dirty_detail.is_none() {
            last_clean = (code.clone(), *stats, issues.clone(), chain.len());
        }
        let revealed =
            output.stats.strings > 0 || output.stats.calls > 0 || output.stats.objects > 0;
        run_unpack = round == 0 && revealed || output.stats.strings > 0;
        run_antidebug = revealed || output.stats.wrappers > 0 || output.stats.inlined > 0;
    }

    if let Some(detail) = dirty_detail {
        let (clean_code, clean_stats, mut clean_issues, clean_chain_len) = last_clean;
        *code = clean_code;
        *stats = clean_stats;
        chain.truncate(clean_chain_len);
        clean_issues.push(Issue::new(
            "verify",
            format!("run_rounds rolled back to last clean state: {detail}"),
            0,
            0,
        ));
        *issues = clean_issues;
    }
    unpacked_any
}

fn carry_issues(issues: &mut Vec<Issue>, map: &SpanMap) {
    issues.retain(|issue| !map.is_deleted(Span::new(issue.start, issue.end)));
    for issue in issues {
        let span = map.forward_span(Span::new(issue.start, issue.end));
        issue.start = span.start;
        issue.end = span.end;
    }
}

fn rewrite_dispatchers(source: &str) -> Option<(String, Stats, SpanMap)> {
    let analyzed = prism::analyze_file(Path::new("module.js"), source, |unit| {
        let mut edits = Vec::new();
        let mut stats = Stats::default();
        passes::dispatch::run(unit, &mut edits, &mut stats);
        (edits, stats)
    });
    let (edits, stats) = analyzed.value;
    if edits.is_empty() {
        return None;
    }
    let (code, map) = apply_with_map(source, &normalize(edits));
    Some((code, stats, map))
}

fn rewrite_antidebug(source: &str) -> Option<(String, Stats, SpanMap)> {
    let analyzed = prism::analyze_file(Path::new("module.js"), source, |unit| {
        let mut edits = Vec::new();
        let mut stats = Stats::default();
        passes::antidebug::run(unit, &mut edits, &mut stats);
        (edits, stats)
    });
    let (edits, stats) = analyzed.value;
    if edits.is_empty() {
        return None;
    }
    let (code, map) = apply_with_map(source, &normalize(edits));
    Some((code, stats, map))
}

fn rewrite_deminify(source: &str, profiles: ProfileSet) -> Option<(String, Stats, SpanMap)> {
    let analyzed = prism::analyze_file(Path::new("module.js"), source, |unit| {
        let mut edits = Vec::new();
        let mut stats = Stats::default();
        crate::format::deminify::run(unit, &mut edits, &mut stats, profiles);
        (edits, stats)
    });
    let (edits, stats) = analyzed.value;
    if edits.is_empty() {
        return None;
    }
    let (code, map) = apply_with_map(source, &normalize(edits));
    Some((code, stats, map))
}

fn rewrite_merge_hoisted_vars(source: &str) -> Option<(String, Stats, SpanMap)> {
    let analyzed = prism::analyze_file(Path::new("module.js"), source, |unit| {
        let mut edits = Vec::new();
        let mut stats = Stats::default();
        crate::format::deminify::merge_hoisted_vars(unit, &mut edits, &mut stats);
        (edits, stats)
    });
    let (edits, stats) = analyzed.value;
    if edits.is_empty() {
        return None;
    }
    let (code, map) = apply_with_map(source, &normalize(edits));
    Some((code, stats, map))
}

fn rewrite_untranspile(source: &str, profiles: ProfileSet) -> Option<(String, Stats, SpanMap)> {
    let analyzed = prism::analyze_file(Path::new("module.js"), source, |unit| {
        let mut edits = Vec::new();
        let mut stats = Stats::default();
        crate::passes::untranspile::run(unit, &mut edits, &mut stats, profiles);
        (edits, stats)
    });
    let (edits, stats) = analyzed.value;
    if edits.is_empty() {
        return None;
    }
    let (code, map) = apply_with_map(source, &normalize(edits));
    Some((code, stats, map))
}

fn rewrite_untranspile_helpers(source: &str) -> Option<(String, Stats, SpanMap)> {
    let analyzed = prism::analyze_file(Path::new("module.js"), source, |unit| {
        let mut edits = Vec::new();
        let mut stats = Stats::default();
        crate::passes::untranspile::helpers::prune_dead_helpers(unit, &mut edits, &mut stats);
        (edits, stats)
    });
    let (edits, stats) = analyzed.value;
    if edits.is_empty() {
        return None;
    }
    let (code, map) = apply_with_map(source, &normalize(edits));
    Some((code, stats, map))
}

fn rewrite_rename(
    source: &str,
    profiles: ProfileSet,
    source_map: Option<&crate::format::rename::SourceMapContext<'_>>,
) -> Option<(String, Stats, SpanMap)> {
    let analyzed = prism::analyze_file(Path::new("module.js"), source, |unit| {
        let mut edits = Vec::new();
        let mut stats = Stats::default();
        crate::format::rename::run(unit, &mut edits, &mut stats, profiles, source_map);
        (edits, stats)
    });
    let (edits, stats) = analyzed.value;
    if edits.is_empty() {
        return None;
    }
    let (code, map) = apply_with_map(source, &normalize(edits));
    Some((code, stats, map))
}

fn deobf_timing_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("DEOBF_TIMING").is_some())
}

//low-k checkpointed round
fn rewrite_once(
    source: &str,
    fold: bool,
    prune: bool,
    run_unpack: bool,
    run_antidebug: bool,
    analysis_simplify: bool,
) -> RoundOutput {
    let timing = deobf_timing_enabled();
    let analyzed = prism::analyze_file(Path::new("module.js"), source, |unit| {
        let mut edits = Vec::new();
        let mut stats = Stats::default();
        let mut issues = Vec::new();
        let mut checkpoints: Vec<PassCheckpoint> = Vec::new();
        let mut unpacked = false;
        macro_rules! checkpoint {
            ($name:literal) => {
                checkpoints.push(PassCheckpoint {
                    name: $name,
                    edit_end: edits.len(),
                    stats, //low-k
                    issue_end: issues.len(),
                })
            };
        }
        if fold {
            // One prelude-initialized machine serves every interpreter-backed
            // pass in this round. Primitive constants are seeded before the
            // prelude so passes that run earlier (proxy folding) see the same
            // root state as the call folder.
            let mut machine = Machine::with_allocator(unit.allocator);
            let symbol_constants = calls::collect_symbol_constants(unit.program, unit.semantic);
            calls::seed_machine_constants(&mut machine, &symbol_constants);
            let prelude: Prelude = machine.run_prelude(unit.program);
            // Re-seed after the prelude: an initializer it could not model may
            // have left an `undefined` behind, and every later pass must see
            // the statically resolved value instead.
            calls::seed_machine_constants(&mut machine, &symbol_constants);
            if run_unpack {
                let before = edits.len();
                passes::unpack::run(unit, &mut machine, &mut edits, &mut stats);
                unpacked = edits.len() > before;
                checkpoint!("unpack");
            }
            passes::unicode_stego::run(unit, &mut edits, &mut stats, &mut issues);
            checkpoint!("unicode_stego");
            passes::unicode_names::run(unit, &mut edits, &mut stats);
            checkpoint!("unicode_names");
            let t0 = std::time::Instant::now();
            arrays::fold_string_arrays(unit, &mut edits, &mut stats, &mut issues);
            if timing {
                tracing::debug!("timing fold_string_arrays {}ms", t0.elapsed().as_millis());
            }
            checkpoint!("arrays");
            let t1 = std::time::Instant::now();
            calls::fold(
                unit,
                &mut machine,
                &symbol_constants,
                &prelude,
                &mut edits,
                &mut stats,
                &mut issues,
            );
            if timing {
                tracing::debug!("timing calls::fold {}ms", t1.elapsed().as_millis());
            }
            checkpoint!("calls");
            passes::const_pool::run(unit, &mut machine, &mut edits, &mut stats);
            checkpoint!("const_pool");
            passes::merge_object_assignments::run(unit, &mut edits, &mut stats);
            checkpoint!("merge_object_assignments");
            passes::with_desugar::run(unit, &mut edits, &mut stats);
            checkpoint!("with_desugar");
            let t2 = std::time::Instant::now();
            passes::propagate::run(unit, &mut edits, &mut stats);
            if timing {
                tracing::debug!("timing propagate {}ms", t2.elapsed().as_millis());
            }
            checkpoint!("propagate");
            passes::wrappers::run(unit, &mut edits, &mut stats);
            checkpoint!("wrappers");
            passes::inline::run(unit, &mut edits, &mut stats, &mut issues);
            checkpoint!("inline");
            passes::unmask::run(unit, &mut edits, &mut stats);
            checkpoint!("unmask");
            passes::vm::run(unit, &mut machine, &mut edits, &mut stats);
            checkpoint!("vm");
            passes::cps_vm::run(unit, &mut edits, &mut stats);
            checkpoint!("cps_vm");
            passes::unflatten::run(unit, &mut edits, &mut stats, &mut issues);
            checkpoint!("unflatten");
            passes::cfg_unflatten::run(unit, &mut edits, &mut stats);
            checkpoint!("cfg_unflatten");
            crate::analysis::ssa::fold_constants(unit, &mut edits, &mut stats);
            checkpoint!("ssa_fold");
            passes::mba::run(unit, &mut edits, &mut stats);
            checkpoint!("mba");
            literals::fold_accessors(unit, &mut edits, &mut stats);
            checkpoint!("accessors");
            literals::fold_literals(unit, &mut edits, &mut stats);
            checkpoint!("literals");
            if run_antidebug {
                passes::antidebug::run(unit, &mut edits, &mut stats);
                checkpoint!("antidebug");
            }
            if analysis_simplify {
                passes::analysis_simplify::run(unit, &mut edits, &mut stats);
                checkpoint!("analysis_simplify");
            }
            passes::dead::run(unit, &mut edits, &mut stats);
            checkpoint!("dead");
        }
        if prune {
            branches::prune_branches(unit, &mut edits, &mut stats);
            checkpoint!("branches");
        }
        let normalized = normalize(edits.clone());
        let justified_drops = crate::verify::justified_drops(unit.program, &normalized); //low-k
        (edits, stats, issues, unpacked, justified_drops, checkpoints) //low-k
    });
    let (edits, stats, mut issues, unpacked, justified_drops, checkpoints) = analyzed.value; //low-k
    for diagnostic in &analyzed.diagnostics {
        let (start, end) = diagnostic
            .span
            .map_or((0, 0), |span| (span.start, span.end));
        issues.push(Issue::new("parse", diagnostic.message.clone(), start, end));
    }
    let (code, map) = apply_with_map(source, &normalize(edits.clone()));
    RoundOutput {
        code,
        stats,
        issues,
        map,
        unpacked,
        edits,
        justified_drops,
        checkpoints,
    }
}

#[cfg(test)]
mod tests;
