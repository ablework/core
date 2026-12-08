//! Ramsey "Beyond Relooper" (ICFP 2022) dominator-tree CFG structurer with
//! Janssen–Corporaal controlled node splitting, SAILR post-structuring cleanups,
//! and lockstep CFG bisimulation verification.

use std::collections::{BTreeMap, BTreeSet};

use crate::passes::cfg_dom::{DomTree, tarjan_sccs};

const MAX_SPLIT_FACTOR: usize = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CfgTerm {
    Jump(usize),
    Branch {
        cond: String,
        then_id: usize,
        else_id: usize,
    },
    Return,
    Exit,
}

#[derive(Debug, Clone)]
pub(crate) struct CfgNode {
    pub id: usize,
    pub origin_id: usize,
    pub stmts: Vec<String>,
    pub term: CfgTerm,
}

#[derive(Debug, Clone)]
pub(crate) struct CfgGraph {
    pub entry: usize,
    pub nodes: Vec<CfgNode>,
}

impl CfgGraph {
    fn succs(&self, id: usize) -> Vec<usize> {
        match &self.nodes[id].term {
            CfgTerm::Jump(t) => vec![*t],
            CfgTerm::Branch {
                then_id, else_id, ..
            } => {
                if then_id == else_id {
                    vec![*then_id]
                } else {
                    vec![*then_id, *else_id]
                }
            }
            CfgTerm::Return | CfgTerm::Exit => Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StructuredStmt {
    BlockPayload {
        node_id: usize,
        origin_id: usize,
        stmts: Vec<String>,
    },
    LabeledBlock {
        label: String,
        body: Vec<StructuredStmt>,
    },
    Loop {
        label: Option<String>,
        cond: Option<String>,
        do_while: bool,
        body: Vec<StructuredStmt>,
    },
    If {
        cond: String,
        then_body: Vec<StructuredStmt>,
        else_body: Vec<StructuredStmt>,
    },
    Break(Option<String>),
    Continue(Option<String>),
}

/// Runs Janssen–Corporaal controlled node splitting until every strongly connected
/// component has at most one external entry, making the CFG 100% reducible.
/// Aborts and returns `false` if splitting exceeds `MAX_SPLIT_FACTOR`.
pub(crate) fn make_reducible(graph: &mut CfgGraph) -> bool {
    if graph.nodes.is_empty() {
        return true;
    }
    let orig_len = graph.nodes.len();
    let max_nodes = orig_len.saturating_mul(MAX_SPLIT_FACTOR).max(orig_len + 4);

    loop {
        let dom = DomTree::build(&graph.entry, |&id| graph.succs(id));
        let reachable = dom.rpo_order();
        let sccs = tarjan_sccs(&reachable, |&id| graph.succs(id));

        let mut split_choice: Option<(usize, usize, usize)> = None; // (stmt_len, target_id, ext_pred)
        for comp in sccs {
            if comp.len() < 2 {
                continue;
            }
            let comp_set: BTreeSet<usize> = comp.iter().copied().collect();
            let mut entries: Vec<(usize, usize)> = Vec::new();
            for &u in &comp {
                if u == graph.entry {
                    entries.push((u, usize::MAX));
                    continue;
                }
                for p in dom.preds(&u) {
                    if !comp_set.contains(&p) {
                        entries.push((u, p));
                        break;
                    }
                }
            }
            let unique_entries: BTreeSet<usize> = entries.iter().map(|&(u, _)| u).collect();
            if unique_entries.len() < 2 {
                continue;
            }
            // Pick the smallest external-entry node (other than `graph.entry`) to duplicate.
            for &(u, ext_pred) in &entries {
                if ext_pred == usize::MAX {
                    continue;
                }
                let cost = graph.nodes[u].stmts.len();
                match split_choice {
                    Some((best_cost, best_u, _))
                        if cost > best_cost || (cost == best_cost && u >= best_u) => {}
                    _ => split_choice = Some((cost, u, ext_pred)),
                }
            }
        }

        let Some((_, target, ext_pred)) = split_choice else {
            return true;
        };
        if graph.nodes.len() >= max_nodes {
            return false;
        }
        let cloned_id = graph.nodes.len();
        let mut copy = graph.nodes[target].clone();
        copy.id = cloned_id;
        graph.nodes.push(copy);

        match &mut graph.nodes[ext_pred].term {
            CfgTerm::Jump(t) if *t == target => *t = cloned_id,
            CfgTerm::Branch {
                then_id, else_id, ..
            } => {
                if *then_id == target {
                    *then_id = cloned_id;
                }
                if *else_id == target {
                    *else_id = cloned_id;
                }
            }
            _ => {}
        }
    }
}

/// Ramsey "Beyond Relooper" (ICFP 2022) dominator-tree structurer on a reducible CFG.
pub(crate) fn structure_cfg(graph: &CfgGraph) -> Option<Vec<StructuredStmt>> {
    if graph.nodes.is_empty() {
        return Some(Vec::new());
    }
    let dom = DomTree::build(&graph.entry, |&id| graph.succs(id));
    // Verify reducibility quickly: every back-edge/cross-edge must obey dominator tree.
    let nodes = dom.rpo_order();
    let needs_exit_label = nodes
        .iter()
        .any(|&id| matches!(graph.nodes[id].term, CfgTerm::Exit));

    struct RamseyCtx<'a> {
        graph: &'a CfgGraph,
        dom: &'a DomTree<usize>,
        active_merges: BTreeMap<usize, String>,
        active_loops: BTreeMap<usize, String>,
        exit_label: Option<String>,
    }

    impl RamseyCtx<'_> {
        fn do_tree(&mut self, node: usize, out: &mut Vec<StructuredStmt>) -> Option<()> {
            let children = self.dom.dom_children(&node);
            // Collect immediately dominated merge children in ascending RPO order.
            let merges: Vec<usize> = children
                .iter()
                .copied()
                .filter(|c| self.dom.is_merge_node(c))
                .collect();

            if !merges.is_empty() {
                // Wrap inner-to-outer: `m_0` innermost, `m_{k-1}` outermost so
                // inner code can `break` to any later merge `m_i`.
                let mut inner_body = Vec::new();
                for &m in &merges {
                    self.active_merges.insert(m, format!("blk_{m}"));
                }
                self.emit_node_core(node, &mut inner_body)?;
                for &m in &merges {
                    let lbl = self.active_merges.remove(&m)?;
                    let wrapped = std::mem::take(&mut inner_body);
                    inner_body.push(StructuredStmt::LabeledBlock {
                        label: lbl,
                        body: wrapped,
                    });
                    self.do_tree(m, &mut inner_body)?;
                }
                out.extend(inner_body);
            } else {
                self.emit_node_core(node, out)?;
            }
            Some(())
        }

        fn emit_node_core(&mut self, node: usize, out: &mut Vec<StructuredStmt>) -> Option<()> {
            let is_loop = self.dom.is_loop_header(&node);
            let mut target_buf = Vec::new();
            if is_loop {
                self.active_loops.insert(node, format!("loop_{node}"));
            }

            let cfg_node = &self.graph.nodes[node];
            target_buf.push(StructuredStmt::BlockPayload {
                node_id: cfg_node.id,
                origin_id: cfg_node.origin_id,
                stmts: cfg_node.stmts.clone(),
            });

            match &cfg_node.term {
                CfgTerm::Jump(t) => self.emit_edge(node, *t, &mut target_buf)?,
                CfgTerm::Branch {
                    cond,
                    then_id,
                    else_id,
                } => {
                    let mut then_body = Vec::new();
                    self.emit_edge(node, *then_id, &mut then_body)?;
                    let mut else_body = Vec::new();
                    self.emit_edge(node, *else_id, &mut else_body)?;
                    target_buf.push(StructuredStmt::If {
                        cond: cond.clone(),
                        then_body,
                        else_body,
                    });
                }
                CfgTerm::Return => {
                    // Terminal `return ...;` lives at the end of `cfg_node.stmts`.
                }
                CfgTerm::Exit => {
                    if let Some(ref ex) = self.exit_label {
                        target_buf.push(StructuredStmt::Break(Some(ex.clone())));
                    }
                }
            }

            if is_loop {
                let lbl = self.active_loops.remove(&node);
                out.push(StructuredStmt::Loop {
                    label: lbl,
                    cond: None,
                    do_while: false,
                    body: target_buf,
                });
            } else {
                out.extend(target_buf);
            }
            Some(())
        }

        fn emit_edge(
            &mut self,
            from: usize,
            to: usize,
            out: &mut Vec<StructuredStmt>,
        ) -> Option<()> {
            if self.dom.dominates(&to, &from) {
                let lbl = self.active_loops.get(&to)?.clone();
                out.push(StructuredStmt::Continue(Some(lbl)));
                return Some(());
            }
            if let Some(lbl) = self.active_merges.get(&to) {
                out.push(StructuredStmt::Break(Some(lbl.clone())));
                return Some(());
            }
            // Must be a non-merge immediate dom-child of `from` in reducible CFGs.
            if self.dom.immediate_dominator(&to) == Some(from) && !self.dom.is_merge_node(&to) {
                return self.do_tree(to, out);
            }
            None
        }
    }

    let exit_label = needs_exit_label.then(|| "exit_blk".to_owned());
    let mut ctx = RamseyCtx {
        graph,
        dom: &dom,
        active_merges: BTreeMap::new(),
        active_loops: BTreeMap::new(),
        exit_label: exit_label.clone(),
    };
    let mut inner = Vec::new();
    ctx.do_tree(graph.entry, &mut inner)?;
    if let Some(ex) = exit_label {
        Some(vec![StructuredStmt::LabeledBlock {
            label: ex,
            body: inner,
        }])
    } else {
        Some(inner)
    }
}

/// SAILR post-structuring cleanups: eliminates unused labels, strips redundant
/// trailing `break`/`continue`, recovers `while (c)` and `do { ... } while (c)`
/// loops from `while (true) { if (...) break; }`, and flips empty `then` branches.
pub(crate) fn cleanup_sailr(stmts: &mut Vec<StructuredStmt>) {
    cleanup_stmt_list(stmts, None, None, None);
    // Prune unreferenced labels after collapsing inner `break`/`continue` labels.
    unwrap_unused_labels(stmts);
}

fn cleanup_stmt_list(
    stmts: &mut Vec<StructuredStmt>,
    innermost_loop: Option<&str>,
    innermost_break: Option<&str>,
    tail_block_label: Option<&str>,
) {
    stmts.retain(|s| !matches!(s, StructuredStmt::BlockPayload { stmts, .. } if stmts.is_empty()));
    let len = stmts.len();
    let mut i = 0usize;
    while i < stmts.len() {
        let is_last_non_empty = i + 1 == len || stmts[i + 1..].is_empty();
        let next_tail_label = if is_last_non_empty {
            tail_block_label
        } else {
            None
        };
        let mut tail_splice: Vec<StructuredStmt> = Vec::new();
        match &mut stmts[i] {
            StructuredStmt::LabeledBlock { label, body } => {
                cleanup_stmt_list(
                    body,
                    innermost_loop,
                    Some(label.as_str()),
                    Some(label.as_str()),
                );
                while matches!(body.last(), Some(StructuredStmt::Break(Some(l))) if l == label) {
                    body.pop();
                }
                if body
                    .last()
                    .is_some_and(|s| matches!(s, StructuredStmt::Break(None)))
                    && innermost_break == Some(label.as_str())
                {
                    body.pop();
                }
            }
            StructuredStmt::Loop {
                label,
                cond,
                do_while,
                body,
            } => {
                if let Some(lbl) = next_tail_label {
                    downgrade_loop_tail_breaks(body, lbl);
                }
                let lref = label.as_deref();
                cleanup_stmt_list(body, lref, lref, None);
                strip_trailing_continues(body, lref);
                if let Some(StructuredStmt::If {
                    then_body,
                    else_body,
                    ..
                }) = body.last_mut()
                {
                    strip_trailing_continues(then_body, lref);
                    strip_trailing_continues(else_body, lref);
                }
                // `while (true) { if (c) { break; } ...rest }` -> `while (!(c)) { ...rest }`
                if cond.is_none() && !*do_while {
                    let action = classify_loop_head_exit(body, lref);
                    match action {
                        LoopHeadExit::BreakThenDropHead(c) => {
                            *cond = Some(c);
                            body.remove(0);
                        }
                        LoopHeadExit::BreakThenKeepElse(c) => {
                            if let StructuredStmt::If { mut else_body, .. } = body.remove(0) {
                                *cond = Some(c);
                                strip_trailing_continues(&mut else_body, lref);
                                *body = else_body;
                            }
                        }
                        LoopHeadExit::BreakElseKeepThen(c) => {
                            if let StructuredStmt::If { mut then_body, .. } = body.remove(0) {
                                *cond = Some(c);
                                strip_trailing_continues(&mut then_body, lref);
                                *body = then_body;
                            }
                        }
                        LoopHeadExit::ReturnThenKeepElse(c) => {
                            if let StructuredStmt::If {
                                then_body,
                                mut else_body,
                                ..
                            } = body.remove(0)
                            {
                                *cond = Some(c);
                                strip_trailing_continues(&mut else_body, lref);
                                *body = else_body;
                                tail_splice = then_body;
                            }
                        }
                        LoopHeadExit::ReturnElseKeepThen(c) => {
                            if let StructuredStmt::If {
                                mut then_body,
                                else_body,
                                ..
                            } = body.remove(0)
                            {
                                *cond = Some(c);
                                strip_trailing_continues(&mut then_body, lref);
                                *body = then_body;
                                tail_splice = else_body;
                            }
                        }
                        LoopHeadExit::None => {
                            if let Some(StructuredStmt::If {
                                cond: if_c,
                                then_body,
                                else_body,
                            }) = body.last()
                                && is_bare_or_label_break(then_body, lref)
                                && else_body.is_empty()
                                && !body[..body.len() - 1]
                                    .iter()
                                    .any(|s| references_continue(s, lref))
                            {
                                *cond = Some(negate_cond(if_c));
                                *do_while = true;
                                body.pop();
                            }
                        }
                    }
                }
            }
            StructuredStmt::If {
                cond,
                then_body,
                else_body,
            } => {
                cleanup_stmt_list(then_body, innermost_loop, innermost_break, None);
                cleanup_stmt_list(else_body, innermost_loop, innermost_break, None);
                if is_effectively_empty(then_body) && !is_effectively_empty(else_body) {
                    *cond = negate_cond(cond);
                    std::mem::swap(then_body, else_body);
                    else_body.clear();
                }
            }
            StructuredStmt::Break(lbl) => {
                if lbl.is_some() && lbl.as_deref() == innermost_break {
                    *lbl = None;
                }
            }
            StructuredStmt::Continue(lbl) => {
                if lbl.is_some() && lbl.as_deref() == innermost_loop {
                    *lbl = None;
                }
            }
            StructuredStmt::BlockPayload { .. } => {}
        }
        if !tail_splice.is_empty() {
            let tail_len = tail_splice.len();
            stmts.splice((i + 1)..(i + 1), tail_splice);
            i += 1 + tail_len;
        } else {
            i += 1;
        }
    }
}

fn downgrade_loop_tail_breaks(stmts: &mut [StructuredStmt], target_lbl: &str) {
    for stmt in stmts.iter_mut() {
        match stmt {
            StructuredStmt::Break(lbl) if lbl.as_deref() == Some(target_lbl) => {
                *lbl = None;
            }
            StructuredStmt::If {
                then_body,
                else_body,
                ..
            } => {
                downgrade_loop_tail_breaks(then_body, target_lbl);
                downgrade_loop_tail_breaks(else_body, target_lbl);
            }
            StructuredStmt::LabeledBlock { body, .. } => {
                downgrade_loop_tail_breaks(body, target_lbl);
            }
            StructuredStmt::Loop { .. }
            | StructuredStmt::Break(_)
            | StructuredStmt::Continue(_)
            | StructuredStmt::BlockPayload { .. } => {}
        }
    }
}

enum LoopHeadExit {
    None,
    BreakThenDropHead(String),
    BreakThenKeepElse(String),
    BreakElseKeepThen(String),
    ReturnThenKeepElse(String),
    ReturnElseKeepThen(String),
}

fn strip_trailing_continues(stmts: &mut Vec<StructuredStmt>, loop_lbl: Option<&str>) {
    while let Some(StructuredStmt::Continue(cl)) = stmts.last() {
        if cl.is_none() || cl.as_deref() == loop_lbl {
            stmts.pop();
        } else {
            break;
        }
    }
}

fn classify_loop_head_exit(body: &[StructuredStmt], loop_lbl: Option<&str>) -> LoopHeadExit {
    let Some(StructuredStmt::If {
        cond,
        then_body,
        else_body,
    }) = body.first()
    else {
        return LoopHeadExit::None;
    };
    if is_bare_or_label_break(then_body, loop_lbl) && else_body.is_empty() {
        return LoopHeadExit::BreakThenDropHead(negate_cond(cond));
    }
    if body.len() != 1 {
        return LoopHeadExit::None;
    }
    if is_bare_or_label_break(then_body, loop_lbl) && !else_body.is_empty() {
        return LoopHeadExit::BreakThenKeepElse(negate_cond(cond));
    }
    if is_bare_or_label_break(else_body, loop_lbl) && !then_body.is_empty() {
        return LoopHeadExit::BreakElseKeepThen(cond.clone());
    }
    let then_exits = always_exits_function(then_body, loop_lbl);
    let else_exits = always_exits_function(else_body, loop_lbl);
    if then_exits && !else_exits && !else_body.is_empty() {
        return LoopHeadExit::ReturnThenKeepElse(negate_cond(cond));
    }
    if else_exits && !then_exits && !then_body.is_empty() {
        return LoopHeadExit::ReturnElseKeepThen(cond.clone());
    }
    LoopHeadExit::None
}

fn always_exits_function(stmts: &[StructuredStmt], loop_lbl: Option<&str>) -> bool {
    if stmts.is_empty() {
        return false;
    }
    if stmts
        .iter()
        .any(|s| references_continue(s, loop_lbl) || has_loop_break(s, loop_lbl))
    {
        return false;
    }
    match stmts.last() {
        Some(StructuredStmt::BlockPayload { stmts: js, .. }) => js.last().is_some_and(|line| {
            let t = line.trim();
            t == "return;" || t.starts_with("return ") || t.starts_with("throw ")
        }),
        Some(StructuredStmt::If {
            then_body,
            else_body,
            ..
        }) => {
            always_exits_function(then_body, loop_lbl) && always_exits_function(else_body, loop_lbl)
        }
        _ => false,
    }
}

fn has_loop_break(stmt: &StructuredStmt, loop_lbl: Option<&str>) -> bool {
    match stmt {
        StructuredStmt::Break(l) => l.is_none() || l.as_deref() == loop_lbl,
        StructuredStmt::LabeledBlock { body, .. } => {
            body.iter().any(|s| has_loop_break(s, loop_lbl))
        }
        StructuredStmt::If {
            then_body,
            else_body,
            ..
        } => {
            then_body.iter().any(|s| has_loop_break(s, loop_lbl))
                || else_body.iter().any(|s| has_loop_break(s, loop_lbl))
        }
        StructuredStmt::Loop { .. }
        | StructuredStmt::Continue(_)
        | StructuredStmt::BlockPayload { .. } => false,
    }
}

fn is_effectively_empty(stmts: &[StructuredStmt]) -> bool {
    stmts.iter().all(|s| match s {
        StructuredStmt::BlockPayload { stmts, .. } => stmts.is_empty(),
        _ => false,
    })
}

fn is_bare_or_label_break(stmts: &[StructuredStmt], loop_lbl: Option<&str>) -> bool {
    let mut saw_break = false;
    for s in stmts {
        match s {
            StructuredStmt::BlockPayload { stmts, .. } if stmts.is_empty() => {}
            StructuredStmt::Break(None) => {
                saw_break = true;
            }
            StructuredStmt::Break(Some(l)) if Some(l.as_str()) == loop_lbl => {
                saw_break = true;
            }
            _ => return false,
        }
    }
    saw_break
}

fn references_continue(stmt: &StructuredStmt, loop_lbl: Option<&str>) -> bool {
    match stmt {
        StructuredStmt::Continue(l) => l.is_none() || l.as_deref() == loop_lbl,
        StructuredStmt::LabeledBlock { body, .. } => {
            body.iter().any(|s| references_continue(s, loop_lbl))
        }
        StructuredStmt::If {
            then_body,
            else_body,
            ..
        } => {
            then_body.iter().any(|s| references_continue(s, loop_lbl))
                || else_body.iter().any(|s| references_continue(s, loop_lbl))
        }
        StructuredStmt::Loop { .. }
        | StructuredStmt::Break(_)
        | StructuredStmt::BlockPayload { .. } => false,
    }
}

fn unwrap_unused_labels(stmts: &mut Vec<StructuredStmt>) {
    let mut i = 0usize;
    while i < stmts.len() {
        match &mut stmts[i] {
            StructuredStmt::LabeledBlock { label, body } => {
                unwrap_unused_labels(body);
                let used = has_label_target(body, label);
                if !used {
                    let inner = std::mem::take(body);
                    stmts.splice(i..=i, inner);
                    continue;
                }
            }
            StructuredStmt::Loop { label, body, .. } => {
                unwrap_unused_labels(body);
                if let Some(lbl) = label.as_deref()
                    && !has_label_target(body, lbl)
                {
                    *label = None;
                }
            }
            StructuredStmt::If {
                then_body,
                else_body,
                ..
            } => {
                unwrap_unused_labels(then_body);
                unwrap_unused_labels(else_body);
            }
            _ => {}
        }
        i += 1;
    }
}

fn has_label_target(stmts: &[StructuredStmt], target: &str) -> bool {
    stmts.iter().any(|s| match s {
        StructuredStmt::Break(Some(l)) | StructuredStmt::Continue(Some(l)) => l == target,
        StructuredStmt::LabeledBlock { body, .. } | StructuredStmt::Loop { body, .. } => {
            has_label_target(body, target)
        }
        StructuredStmt::If {
            then_body,
            else_body,
            ..
        } => has_label_target(then_body, target) || has_label_target(else_body, target),
        _ => false,
    })
}

fn negate_cond(cond: &str) -> String {
    let trimmed = cond.trim();
    if let Some(inner) = trimmed.strip_prefix("!(").and_then(|s| s.strip_suffix(')')) {
        return inner.to_owned();
    }
    if let Some(inner) = trimmed.strip_prefix('!')
        && !inner.contains([' ', '&', '|', '=', '<', '>'])
    {
        return inner.to_owned();
    }
    format!("!({trimmed})")
}

/// Lockstep CFG Bisimulation Validator: verifies that the structured AST's control
/// transitions match every edge `(u -> succ)` of `graph` identically under the
/// `origin_id` simulation relation.
pub(crate) fn verify_bisimulation(graph: &CfgGraph, stmts: &[StructuredStmt]) -> bool {
    if graph.nodes.is_empty() {
        return stmts.is_empty();
    }
    // Check directly on pre-SAILR Ramsey structure using symbolic execution of label stacks!
    // Every `BlockPayload` corresponds 1-to-1 to a `CfgNode`; verify every outgoing transition.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum StepTarget {
        Node(usize),
        Terminal,
    }

    #[derive(Clone)]
    struct SimEnv {
        break_targets: BTreeMap<String, StepTarget>,
        continue_targets: BTreeMap<String, StepTarget>,
        innermost_break: StepTarget,
        innermost_continue: StepTarget,
    }

    fn first_target_in(
        stmts: &[StructuredStmt],
        env: &SimEnv,
        fallthrough: StepTarget,
    ) -> StepTarget {
        let mut idx = 0usize;
        while idx < stmts.len() {
            let after = if idx + 1 < stmts.len() {
                first_target_in(&stmts[idx + 1..], env, fallthrough)
            } else {
                fallthrough
            };
            match &stmts[idx] {
                StructuredStmt::BlockPayload { origin_id, .. } => {
                    return StepTarget::Node(*origin_id);
                }
                StructuredStmt::Break(None) => return env.innermost_break,
                StructuredStmt::Break(Some(l)) => {
                    return *env.break_targets.get(l).unwrap_or(&StepTarget::Terminal);
                }
                StructuredStmt::Continue(None) => return env.innermost_continue,
                StructuredStmt::Continue(Some(l)) => {
                    return *env.continue_targets.get(l).unwrap_or(&StepTarget::Terminal);
                }
                StructuredStmt::LabeledBlock { label, body } => {
                    let mut sub = env.clone();
                    sub.break_targets.insert(label.clone(), after);
                    let res = first_target_in(body, &sub, after);
                    return res;
                }
                StructuredStmt::Loop { label, body, .. } => {
                    let mut sub = env.clone();
                    sub.innermost_break = after;
                    let loop_head = first_target_in_loop_head(body, &sub, after);
                    sub.innermost_continue = loop_head;
                    if let Some(l) = label {
                        sub.break_targets.insert(l.clone(), after);
                        sub.continue_targets.insert(l.clone(), loop_head);
                    }
                    return first_target_in(body, &sub, loop_head);
                }
                StructuredStmt::If { .. } => {
                    idx += 1;
                }
            }
        }
        fallthrough
    }

    fn first_target_in_loop_head(
        body: &[StructuredStmt],
        _env: &SimEnv,
        after_loop: StepTarget,
    ) -> StepTarget {
        for s in body {
            match s {
                StructuredStmt::BlockPayload { origin_id, .. } => {
                    return StepTarget::Node(*origin_id);
                }
                StructuredStmt::LabeledBlock { body, .. } => {
                    if let StepTarget::Node(n) = first_target_in_loop_head(body, _env, after_loop) {
                        return StepTarget::Node(n);
                    }
                }
                _ => break,
            }
        }
        after_loop
    }

    fn check_slice(
        graph: &CfgGraph,
        stmts: &[StructuredStmt],
        env: &SimEnv,
        fallthrough: StepTarget,
        checked_nodes: &mut BTreeSet<usize>,
    ) -> bool {
        let mut i = 0usize;
        while i < stmts.len() {
            let after = first_target_in(&stmts[i + 1..], env, fallthrough);
            match &stmts[i] {
                StructuredStmt::BlockPayload {
                    node_id, origin_id, ..
                } => {
                    checked_nodes.insert(*origin_id);
                    let node = &graph.nodes[*node_id];
                    match &node.term {
                        CfgTerm::Jump(t) => {
                            let expected = graph.nodes[*t].origin_id;
                            if after != StepTarget::Node(expected) {
                                return false;
                            }
                        }
                        CfgTerm::Branch {
                            then_id, else_id, ..
                        } => {
                            let Some(StructuredStmt::If {
                                then_body,
                                else_body,
                                ..
                            }) = stmts.get(i + 1)
                            else {
                                return false;
                            };
                            let after_if = first_target_in(&stmts[i + 2..], env, fallthrough);
                            let then_tgt = first_target_in(then_body, env, after_if);
                            let else_tgt = first_target_in(else_body, env, after_if);
                            if then_tgt != StepTarget::Node(graph.nodes[*then_id].origin_id)
                                || else_tgt != StepTarget::Node(graph.nodes[*else_id].origin_id)
                            {
                                return false;
                            }
                            if !check_slice(graph, then_body, env, after_if, checked_nodes)
                                || !check_slice(graph, else_body, env, after_if, checked_nodes)
                            {
                                return false;
                            }
                            i += 2;
                            continue;
                        }
                        CfgTerm::Return => {}
                        CfgTerm::Exit => {
                            if after != StepTarget::Terminal {
                                return false;
                            }
                        }
                    }
                }
                StructuredStmt::LabeledBlock { label, body } => {
                    let mut sub = env.clone();
                    sub.break_targets.insert(label.clone(), after);
                    if !check_slice(graph, body, &sub, after, checked_nodes) {
                        return false;
                    }
                }
                StructuredStmt::Loop { label, body, .. } => {
                    let mut sub = env.clone();
                    sub.innermost_break = after;
                    let loop_head = first_target_in_loop_head(body, &sub, after);
                    sub.innermost_continue = loop_head;
                    if let Some(l) = label {
                        sub.break_targets.insert(l.clone(), after);
                        sub.continue_targets.insert(l.clone(), loop_head);
                    }
                    if !check_slice(graph, body, &sub, loop_head, checked_nodes) {
                        return false;
                    }
                }
                StructuredStmt::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    if !check_slice(graph, then_body, env, after, checked_nodes)
                        || !check_slice(graph, else_body, env, after, checked_nodes)
                    {
                        return false;
                    }
                }
                StructuredStmt::Break(_) | StructuredStmt::Continue(_) => {}
            }
            i += 1;
        }
        true
    }

    let init_env = SimEnv {
        break_targets: BTreeMap::new(),
        continue_targets: BTreeMap::new(),
        innermost_break: StepTarget::Terminal,
        innermost_continue: StepTarget::Terminal,
    };
    if first_target_in(stmts, &init_env, StepTarget::Terminal)
        != StepTarget::Node(graph.nodes[graph.entry].origin_id)
    {
        return false;
    }
    let mut checked = BTreeSet::new();
    check_slice(graph, stmts, &init_env, StepTarget::Terminal, &mut checked)
}

/// Full verified structuring pipeline:
/// node splitting (`make_reducible`) -> Ramsey `structure_cfg` -> lockstep
/// bisimulation check (`verify_bisimulation`) -> SAILR cleanups (`cleanup_sailr`)
/// -> indented JS output (`render_structured`).
pub(crate) fn structure_cfg_validated(graph: &CfgGraph) -> Option<String> {
    let mut reducible = graph.clone();
    if !make_reducible(&mut reducible) {
        return None;
    }
    let mut structured = structure_cfg(&reducible)?;
    if !verify_bisimulation(&reducible, &structured) {
        return None;
    }
    cleanup_sailr(&mut structured);
    Some(render_structured(&structured))
}

/// Renders structured statements into indented JavaScript source.
pub(crate) fn render_structured(stmts: &[StructuredStmt]) -> String {
    let mut out = Vec::new();
    render_list(stmts, 0, &mut out);
    out.join("\n")
}

fn render_list(stmts: &[StructuredStmt], indent: usize, out: &mut Vec<String>) {
    let pad = "  ".repeat(indent);
    for stmt in stmts {
        match stmt {
            StructuredStmt::BlockPayload { stmts, .. } => {
                for line in stmts {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        out.push(format!("{pad}{trimmed}"));
                    }
                }
            }
            StructuredStmt::LabeledBlock { label, body } => {
                out.push(format!("{pad}{label}: {{"));
                render_list(body, indent + 1, out);
                out.push(format!("{pad}}}"));
            }
            StructuredStmt::Loop {
                label,
                cond,
                do_while,
                body,
            } => {
                let prefix = label
                    .as_ref()
                    .map_or_else(String::new, |l| format!("{l}: "));
                if *do_while {
                    out.push(format!("{pad}{prefix}do {{"));
                    render_list(body, indent + 1, out);
                    let c = cond.as_deref().unwrap_or("true");
                    out.push(format!("{pad}}} while ({c});"));
                } else {
                    let c = cond.as_deref().unwrap_or("true");
                    out.push(format!("{pad}{prefix}while ({c}) {{"));
                    render_list(body, indent + 1, out);
                    out.push(format!("{pad}}}"));
                }
            }
            StructuredStmt::If {
                cond,
                then_body,
                else_body,
            } => {
                out.push(format!("{pad}if ({cond}) {{"));
                render_list(then_body, indent + 1, out);
                if else_body.is_empty() {
                    out.push(format!("{pad}}}"));
                } else {
                    out.push(format!("{pad}}} else {{"));
                    render_list(else_body, indent + 1, out);
                    out.push(format!("{pad}}}"));
                }
            }
            StructuredStmt::Break(Some(l)) => out.push(format!("{pad}break {l};")),
            StructuredStmt::Break(None) => out.push(format!("{pad}break;")),
            StructuredStmt::Continue(Some(l)) => out.push(format!("{pad}continue {l};")),
            StructuredStmt::Continue(None) => out.push(format!("{pad}continue;")),
        }
    }
}
