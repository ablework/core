//! OXC-AST trace instrumentation, MultiSE value summaries, and CFG skeleton synthesis (Blueprint H).
//!
//! Instrumentation, summary aggregation, and Ramsey CFG skeleton synthesis are pure-Rust and
//! compile in all builds; sandboxed trace execution is gated on `#[cfg(feature = "sandbox-boa")]`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_span::GetSpan;
use oxc_syntax::operator::UnaryOperator;

use crate::edits::{Edit, apply, normalize};
use crate::passes::cfg_structurer::{CfgGraph, CfgNode, CfgTerm, structure_cfg_validated};
#[cfg(feature = "sandbox-boa")]
use crate::sandbox::TraceSynthesisResult;
use crate::sandbox::{BranchCoverage, MultiSeSummary, SandboxTrace, ValueSummary};
use crate::util::{slice, strip_parens};

const MAX_VALUE_SET_SIZE: usize = 16;

/// OXC-instrumented JS source plus extracted per-case statement bodies for skeleton synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InstrumentedSource {
    pub code: String,
    pub case_bodies: BTreeMap<i64, Vec<String>>,
    pub entry_pc: Option<i64>,
    pub branch_count: usize,
}

fn eval_const_case_i64(expr: &Expression<'_>) -> Option<i64> {
    match strip_parens(expr) {
        Expression::NumericLiteral(n)
            if n.value.is_finite()
                && n.value.fract() == 0.0
                && n.value >= (i64::MIN as f64)
                && n.value <= (i64::MAX as f64) =>
        {
            Some(n.value as i64)
        }
        Expression::UnaryExpression(u) if u.operator == UnaryOperator::UnaryNegation => {
            eval_const_case_i64(&u.argument).map(i64::wrapping_neg)
        }
        _ => None,
    }
}

fn is_break_stmt(stmt: &Statement<'_>) -> bool {
    matches!(stmt, Statement::BreakStatement(b) if b.label.is_none())
}

struct TraceInstrumenter<'a> {
    source: &'a str,
    loop_depth: usize,
    edits: Vec<Edit>,
    case_bodies: BTreeMap<i64, Vec<String>>,
    entry_pc: Option<i64>,
    next_branch_id: usize,
    found_switch: bool,
}

impl<'a> TraceInstrumenter<'a> {
    fn instrument_switch(&mut self, sw: &SwitchStatement<'a>) {
        if self.found_switch {
            return;
        }
        let discrim_src = slice(self.source, sw.discriminant.span()).trim();
        let mut parsed_cases: Vec<(i64, u32, Vec<String>)> = Vec::new();
        for case in &sw.cases {
            let Some(test) = case.test.as_ref() else {
                continue;
            };
            let Some(case_id) = eval_const_case_i64(test) else {
                continue;
            };
            let insert_at = case
                .consequent
                .first()
                .map_or_else(|| case.span.end, |s| s.span().start);
            let mut stmts = Vec::new();
            for s in &case.consequent {
                if is_break_stmt(s) {
                    continue;
                }
                let text = slice(self.source, s.span()).trim();
                if !text.is_empty() {
                    stmts.push(text.to_owned());
                }
            }
            parsed_cases.push((case_id, insert_at, stmts));
        }
        if parsed_cases.is_empty() {
            return;
        }
        self.found_switch = true;
        self.entry_pc = parsed_cases.first().map(|(id, _, _)| *id);
        for (case_id, insert_at, stmts) in parsed_cases {
            let hook = format!("__sb_record_pc({case_id}, String({discrim_src})); ");
            self.edits.push(Edit::new(insert_at, insert_at, hook));
            self.case_bodies.insert(case_id, stmts);
        }
    }
}

impl<'a> Visit<'a> for TraceInstrumenter<'a> {
    fn visit_while_statement(&mut self, stmt: &WhileStatement<'a>) {
        self.loop_depth += 1;
        walk::walk_while_statement(self, stmt);
        self.loop_depth -= 1;
    }

    fn visit_do_while_statement(&mut self, stmt: &DoWhileStatement<'a>) {
        self.loop_depth += 1;
        walk::walk_do_while_statement(self, stmt);
        self.loop_depth -= 1;
    }

    fn visit_for_statement(&mut self, stmt: &ForStatement<'a>) {
        self.loop_depth += 1;
        walk::walk_for_statement(self, stmt);
        self.loop_depth -= 1;
    }

    fn visit_switch_statement(&mut self, sw: &SwitchStatement<'a>) {
        if self.loop_depth > 0 {
            self.instrument_switch(sw);
        }
        walk::walk_switch_statement(self, sw);
    }

    fn visit_if_statement(&mut self, ifs: &IfStatement<'a>) {
        if self.loop_depth > 0 {
            let id = self.next_branch_id;
            self.next_branch_id += 1;
            let span = ifs.test.span();
            let cond_src = slice(self.source, span);
            self.edits.push(Edit::new(
                span.start,
                span.end,
                format!("__sb_record_branch({id}, Boolean({cond_src}))"),
            ));
        }
        walk::walk_if_statement(self, ifs);
    }
}

/// Injects deterministic `__sb_record_pc` and `__sb_record_branch` hooks into the first
/// loop-hosted `switch` dispatcher found in `source`.
#[must_use]
pub(crate) fn instrument_for_trace(source: &str) -> Option<InstrumentedSource> {
    let analyzed = prism::analyze_file(Path::new("trace_instrument.js"), source, |unit| {
        let mut inst = TraceInstrumenter {
            source: unit.source,
            loop_depth: 0,
            edits: Vec::new(),
            case_bodies: BTreeMap::new(),
            entry_pc: None,
            next_branch_id: 0,
            found_switch: false,
        };
        inst.visit_program(unit.program);
        (
            inst.found_switch,
            inst.edits,
            inst.case_bodies,
            inst.entry_pc,
            inst.next_branch_id,
        )
    });
    let (found_switch, edits, case_bodies, entry_pc, branch_count) = analyzed.value;
    if !found_switch || edits.is_empty() {
        return None;
    }
    let code = apply(source, &normalize(edits));
    Some(InstrumentedSource {
        code,
        case_bodies,
        entry_pc,
        branch_count,
    })
}

/// Aggregates concrete PC/state/branch traces across one or more bounded executions into
/// a deterministic MultiSE-style summary.
#[must_use]
pub(crate) fn summarize_traces(traces: &[SandboxTrace]) -> MultiSeSummary {
    let mut summary = MultiSeSummary::default();
    for trace in traces {
        for window in trace.pc_trace.windows(2) {
            let prev = window[0].pc;
            let next = window[1].pc;
            summary.transitions.entry(prev).or_default().insert(next);
        }
        for ev in &trace.pc_trace {
            let entry = summary
                .pc_values
                .entry(ev.pc)
                .or_insert_with(|| ValueSummary::Constant(ev.state.clone()));
            match entry {
                ValueSummary::Constant(existing) => {
                    if *existing != ev.state {
                        let mut set = BTreeSet::new();
                        set.insert(existing.clone());
                        set.insert(ev.state.clone());
                        *entry = ValueSummary::Set(set);
                    }
                }
                ValueSummary::Set(set) => {
                    set.insert(ev.state.clone());
                    if set.len() > MAX_VALUE_SET_SIZE {
                        *entry = ValueSummary::Top;
                    }
                }
                ValueSummary::Top => {}
            }
        }
        for ev in &trace.branch_trace {
            let cov = if ev.taken {
                BranchCoverage::AlwaysTrue
            } else {
                BranchCoverage::AlwaysFalse
            };
            summary
                .branches
                .entry(ev.id)
                .and_modify(|cur| {
                    if *cur != cov {
                        *cur = BranchCoverage::Both;
                    }
                })
                .or_insert(cov);
        }
    }
    summary
}

/// Synthesizes a structured JavaScript CFG skeleton from observed trace transitions via
/// Blueprint B's Ramsey structurer (`cfg_structurer::structure_cfg_validated`).
#[must_use]
pub(crate) fn synthesize_cfg_skeleton(
    case_bodies: &BTreeMap<i64, Vec<String>>,
    summary: &MultiSeSummary,
    entry_pc: Option<i64>,
) -> Option<String> {
    let mut pcs: BTreeSet<i64> = summary.pc_values.keys().copied().collect();
    for (&from, tos) in &summary.transitions {
        pcs.insert(from);
        pcs.extend(tos.iter().copied());
    }
    if pcs.is_empty() {
        return None;
    }

    let start_pc = entry_pc
        .filter(|pc| pcs.contains(pc))
        .or_else(|| pcs.iter().next().copied())?;
    let mut ordered_pcs = vec![start_pc];
    for pc in pcs {
        if pc != start_pc {
            ordered_pcs.push(pc);
        }
    }

    let pc_to_id: BTreeMap<i64, usize> = ordered_pcs
        .iter()
        .enumerate()
        .map(|(idx, &pc)| (pc, idx))
        .collect();

    let mut nodes: Vec<CfgNode> = Vec::with_capacity(ordered_pcs.len());
    let mut extra_nodes: Vec<CfgNode> = Vec::new();
    let mut next_extra_id = ordered_pcs.len();

    for (idx, &pc) in ordered_pcs.iter().enumerate() {
        let stmts = case_bodies.get(&pc).cloned().unwrap_or_default();
        let succs: Vec<usize> = summary
            .transitions
            .get(&pc)
            .map(|set| {
                set.iter()
                    .filter_map(|t| pc_to_id.get(t).copied())
                    .collect()
            })
            .unwrap_or_default();

        let term = match succs.as_slice() {
            [] => {
                if stmts.iter().any(|s| s.trim_start().starts_with("return")) {
                    CfgTerm::Return
                } else {
                    CfgTerm::Exit
                }
            }
            [only] => CfgTerm::Jump(*only),
            [a, b] => CfgTerm::Branch {
                cond: format!("/* trace pc={pc} */ __trace_cond_{pc}"),
                then_id: *a,
                else_id: *b,
            },
            many => {
                // Chain synthetic binary branches for multi-way trace fanout (>2).
                let first = many[0];
                let chain_head = next_extra_id;
                for i in 1..many.len() - 1 {
                    let node_id = next_extra_id;
                    next_extra_id += 1;
                    let target = many[i];
                    let else_target = if i + 1 == many.len() - 1 {
                        many[i + 1]
                    } else {
                        next_extra_id
                    };
                    extra_nodes.push(CfgNode {
                        id: node_id,
                        origin_id: node_id,
                        stmts: Vec::new(),
                        term: CfgTerm::Branch {
                            cond: format!("/* trace pc={pc}#{i} */ __trace_cond_{pc}_{i}"),
                            then_id: target,
                            else_id: else_target,
                        },
                    });
                }
                CfgTerm::Branch {
                    cond: format!("/* trace pc={pc} */ __trace_cond_{pc}"),
                    then_id: first,
                    else_id: chain_head,
                }
            }
        };

        nodes.push(CfgNode {
            id: idx,
            origin_id: idx,
            stmts,
            term,
        });
    }
    nodes.extend(extra_nodes);

    let graph = CfgGraph { entry: 0, nodes };
    structure_cfg_validated(&graph)
}

/// Runs OXC instrumentation across `harnesses` (setup scripts prepended or appended around
/// the instrumented target), summarizes all traces, and synthesizes a structured CFG skeleton.
#[cfg(feature = "sandbox-boa")]
#[must_use]
pub(crate) fn trace_and_synthesize(
    source: &str,
    harnesses: &[String],
    config: &crate::sandbox::SandboxConfig,
) -> Option<TraceSynthesisResult> {
    let inst = instrument_for_trace(source)?;
    let runs: Vec<String> = if harnesses.is_empty() {
        vec![inst.code.clone()]
    } else {
        harnesses
            .iter()
            .map(|h| format!("{}\n{}", inst.code, h))
            .collect()
    };
    let traces: Vec<SandboxTrace> = runs
        .iter()
        .map(|script| crate::sandbox::run_sandboxed(script, config))
        .collect();
    let summary = summarize_traces(&traces);
    let structured_js = synthesize_cfg_skeleton(&inst.case_bodies, &summary, inst.entry_pc);
    Some(TraceSynthesisResult {
        summary,
        structured_js,
    })
}
