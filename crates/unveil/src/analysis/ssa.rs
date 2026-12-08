//! Selective per-function Braun et al. (2013) SSA `JSIR` construction,
//! Wegman–Zadeck Sparse Conditional Constant Propagation (SCCP), and
//! Aggressive Dead Code Elimination (ADCE) over `oxc_semantic`.
//!
//! Only functions whose syntax indicates obfuscation (flattening switches,
//! heavy bitwise/branch obfuscation, or VM dispatch loops) and whose scope tree
//! is free of unresolved direct `eval`/`with` are lifted into `JSIR`. Local
//! variables captured by nested closures stay explicit `LoadLocal`/`StoreLocal`
//! slots; non-captured locals enter SSA directly.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::{ScopeId, Semantic, SymbolId};
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::{AssignmentOperator, BinaryOperator, UnaryOperator, UpdateOperator};
use oxc_syntax::scope::ScopeFlags;
use prism::SyntaxUnit;

use crate::edits::{Edit, merge_spans, overlaps_any};
use crate::transform::Stats;
use crate::util::{slice, strip_parens, to_int32};

const MAX_SCCP_STEPS: usize = 50_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct BlockId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct ValueId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct PhiId(pub u32);

/// Canonicalized SSA constant literal.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum IrConst {
    Int32(i32),
    /// Canonicalized `f64::to_bits()` (`-0.0` normalized to `+0.0`).
    NumBits(u64),
    Str(String),
    Bool(bool),
    Null,
    Undefined,
}

impl IrConst {
    pub(crate) fn from_f64(v: f64) -> Self {
        let is_neg_zero = v == 0.0 && v.is_sign_negative();
        if !is_neg_zero
            && v.is_finite()
            && v.fract() == 0.0
            && v >= f64::from(i32::MIN)
            && v <= f64::from(i32::MAX)
        {
            Self::Int32(v as i32)
        } else {
            Self::NumBits(v.to_bits())
        }
    }

    pub(crate) fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Int32(i) => Some(f64::from(*i)),
            Self::NumBits(bits) => Some(f64::from_bits(*bits)),
            Self::Bool(b) => Some(f64::from(u8::from(*b))),
            Self::Null => Some(0.0),
            Self::Undefined => Some(f64::NAN),
            Self::Str(s) => s.trim().parse::<f64>().ok(),
        }
    }

    pub(crate) fn truthy(&self) -> bool {
        match self {
            Self::Int32(i) => *i != 0,
            Self::NumBits(bits) => {
                let f = f64::from_bits(*bits);
                f != 0.0 && !f.is_nan()
            }
            Self::Str(s) => !s.is_empty(),
            Self::Bool(b) => *b,
            Self::Null | Self::Undefined => false,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) enum IrInst {
    Const(IrConst),
    BinOp {
        op: BinaryOperator,
        lhs: ValueId,
        rhs: ValueId,
    },
    UnOp {
        op: UnaryOperator,
        arg: ValueId,
    },
    Param {
        index: u32,
        name: String,
    },
    LoadLocal(SymbolId),
    StoreLocal(SymbolId, ValueId),
    LoadProp {
        obj: ValueId,
        prop: String,
    },
    Call {
        callee_src: String,
        args: Vec<ValueId>,
    },
    Phi(PhiId),
    OpaqueExpr(String),
    EffectStmt(String),
}

#[derive(Debug, Clone)]
pub(crate) struct PhiNode {
    pub block: BlockId,
    pub var_sym: SymbolId,
    pub dst: ValueId,
    pub operands: Vec<(BlockId, ValueId)>,
    pub dead: bool,
}

#[derive(Debug, Clone)]
pub(crate) enum Terminator {
    Jump(BlockId),
    Branch {
        cond: ValueId,
        cond_src: String,
        then_bb: BlockId,
        else_bb: BlockId,
    },
    Switch {
        scrut: ValueId,
        scrut_sym: Option<SymbolId>,
        arms: Vec<(IrConst, BlockId)>,
        default: Option<BlockId>,
    },
    Return {
        val: Option<ValueId>,
        src: Option<String>,
    },
    Throw {
        val: ValueId,
        src: String,
    },
    Unreachable,
}

impl Terminator {
    pub(crate) fn successors(&self) -> Vec<BlockId> {
        match self {
            Self::Jump(t) => vec![*t],
            Self::Branch {
                then_bb, else_bb, ..
            } => {
                if then_bb == else_bb {
                    vec![*then_bb]
                } else {
                    vec![*then_bb, *else_bb]
                }
            }
            Self::Switch { arms, default, .. } => {
                let mut out = Vec::new();
                for &(_, tgt) in arms {
                    if !out.contains(&tgt) {
                        out.push(tgt);
                    }
                }
                if let Some(d) = default
                    && !out.contains(d)
                {
                    out.push(*d);
                }
                out
            }
            Self::Return { .. } | Self::Throw { .. } | Self::Unreachable => Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ExcEdge {
    pub try_block: BlockId,
    pub catch_block: BlockId,
    pub err_sym: Option<SymbolId>,
    pub err_val: ValueId,
}

#[derive(Debug, Clone)]
pub(crate) struct BasicBlock {
    pub id: BlockId,
    pub insts: Vec<ValueId>,
    pub term: Terminator,
}

#[derive(Debug, Clone)]
pub(crate) struct IrFunc {
    pub entry: BlockId,
    pub blocks: Vec<BasicBlock>,
    pub preds: Vec<Vec<BlockId>>,
    pub phis: Vec<PhiNode>,
    pub insts: Vec<IrInst>,
    pub inst_dead: Vec<bool>,
    pub exc_edges: Vec<ExcEdge>,
    pub captured_syms: BTreeSet<SymbolId>,
    pub untracked_write_syms: BTreeSet<SymbolId>,
    pub sym_names: BTreeMap<SymbolId, String>,
    pub read_spans: BTreeMap<(u32, u32), (ValueId, SymbolId)>,
}

impl IrFunc {
    #[must_use]
    pub(crate) fn live_inst_count(&self) -> usize {
        self.blocks
            .iter()
            .flat_map(|bb| bb.insts.iter())
            .filter(|&&vid| !self.inst_dead.get(vid.0 as usize).copied().unwrap_or(false))
            .count()
    }

    /// Formats the lowered SSA IR and metadata for inspection/testing.
    #[must_use]
    pub(crate) fn dump_ir(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "entry: bb{} (live_insts={})",
            self.entry.0,
            self.live_inst_count()
        );
        if !self.sym_names.is_empty() {
            let _ = write!(out, "syms:");
            for (sym, name) in &self.sym_names {
                let _ = write!(out, " {:?}={name}", sym);
            }
            let _ = writeln!(out);
        }
        for exc in &self.exc_edges {
            let _ = writeln!(
                out,
                "exc: bb{} -> bb{} err_val=v{} err_sym={:?}",
                exc.try_block.0, exc.catch_block.0, exc.err_val.0, exc.err_sym
            );
        }
        for bb in &self.blocks {
            let _ = writeln!(out, "bb{}:", bb.id.0);
            for &vid in &bb.insts {
                let dead_tag = if self.inst_dead.get(vid.0 as usize).copied().unwrap_or(false) {
                    " [dead]"
                } else {
                    ""
                };
                match &self.insts[vid.0 as usize] {
                    IrInst::Const(c) => {
                        let _ = writeln!(out, "  v{} = const {:?}{}", vid.0, c, dead_tag);
                    }
                    IrInst::BinOp { op, lhs, rhs } => {
                        let _ = writeln!(
                            out,
                            "  v{} = {:?} v{}, v{}{}",
                            vid.0, op, lhs.0, rhs.0, dead_tag
                        );
                    }
                    IrInst::UnOp { op, arg } => {
                        let _ = writeln!(out, "  v{} = {:?} v{}{}", vid.0, op, arg.0, dead_tag);
                    }
                    IrInst::Param { index, name } => {
                        let _ = writeln!(out, "  v{} = param #{index} ({name}){dead_tag}", vid.0);
                    }
                    IrInst::LoadLocal(sym) => {
                        let _ = writeln!(out, "  v{} = load {:?}{dead_tag}", vid.0, sym);
                    }
                    IrInst::StoreLocal(sym, val) => {
                        let _ = writeln!(
                            out,
                            "  v{} = store {:?}, v{}{}",
                            vid.0, sym, val.0, dead_tag
                        );
                    }
                    IrInst::LoadProp { obj, prop } => {
                        let _ = writeln!(out, "  v{} = prop v{}.{prop}{dead_tag}", vid.0, obj.0);
                    }
                    IrInst::Call { callee_src, args } => {
                        let _ = writeln!(
                            out,
                            "  v{} = call {callee_src} ({} args){dead_tag}",
                            vid.0,
                            args.len()
                        );
                    }
                    IrInst::Phi(pid) => {
                        let phi = &self.phis[pid.0 as usize];
                        let _ = writeln!(
                            out,
                            "  v{} = phi {:?} (blk=bb{}, ops={}){}",
                            vid.0,
                            phi.var_sym,
                            phi.block.0,
                            phi.operands.len(),
                            dead_tag
                        );
                    }
                    IrInst::OpaqueExpr(src) => {
                        let _ = writeln!(out, "  v{} = opaque {src}{dead_tag}", vid.0);
                    }
                    IrInst::EffectStmt(src) => {
                        let _ = writeln!(out, "  v{} = effect {src}{dead_tag}", vid.0);
                    }
                }
            }
            match &bb.term {
                Terminator::Jump(tgt) => {
                    let _ = writeln!(out, "  jmp bb{}", tgt.0);
                }
                Terminator::Branch {
                    cond,
                    cond_src,
                    then_bb,
                    else_bb,
                } => {
                    let _ = writeln!(
                        out,
                        "  br v{} ({cond_src}) ? bb{} : bb{}",
                        cond.0, then_bb.0, else_bb.0
                    );
                }
                Terminator::Switch {
                    scrut,
                    scrut_sym,
                    arms,
                    default,
                } => {
                    let _ = writeln!(
                        out,
                        "  switch v{} ({:?}) [{} arms, default={:?}]",
                        scrut.0,
                        scrut_sym,
                        arms.len(),
                        default
                    );
                }
                Terminator::Return { val, src } => {
                    let _ = writeln!(out, "  ret {:?} ({:?})", val, src);
                }
                Terminator::Throw { val, src } => {
                    let _ = writeln!(out, "  throw v{} ({src})", val.0);
                }
                Terminator::Unreachable => {
                    let _ = writeln!(out, "  unreachable");
                }
            }
        }
        out
    }
}

/// Selective lifting gate: lifts only functions showing obfuscation structure
/// and free of dynamic `eval`/`with` constructs that break static SSA scopes.
pub(crate) fn should_lift_function(func: &Function<'_>, semantic: &Semantic<'_>) -> bool {
    let Some(scope_id) = func.scope_id.get() else {
        return false;
    };
    if semantic
        .scoping()
        .scope_flags(scope_id)
        .contains_direct_eval()
        || semantic.scoping().scope_flags(scope_id).is_with()
    {
        return false;
    }

    struct TriggerScan<'a, 'ast> {
        semantic: &'a Semantic<'ast>,
        has_eval_or_with: bool,
        loop_or_try_depth: usize,
        loop_depth: usize,
        switch_in_loop_or_try: bool,
        indexed_in_loop: bool,
        bitwise_ops: usize,
        branches: usize,
    }

    impl<'ast> Visit<'ast> for TriggerScan<'_, 'ast> {
        fn visit_function(&mut self, nested: &Function<'ast>, _flags: ScopeFlags) {
            // Check nested function scope for eval/with flags, but do not mix
            // inner obfuscation counters with the outer function.
            if let Some(sid) = nested.scope_id.get() {
                let flags = self.semantic.scoping().scope_flags(sid);
                if flags.contains_direct_eval() || flags.is_with() {
                    self.has_eval_or_with = true;
                }
            }
        }

        fn visit_with_statement(&mut self, _: &WithStatement<'ast>) {
            self.has_eval_or_with = true;
        }

        fn visit_call_expression(&mut self, call: &CallExpression<'ast>) {
            if matches!(strip_parens(&call.callee), Expression::Identifier(id) if id.name.as_str() == "eval")
            {
                self.has_eval_or_with = true;
            }
            walk::walk_call_expression(self, call);
        }

        fn visit_while_statement(&mut self, stmt: &WhileStatement<'ast>) {
            self.loop_depth += 1;
            self.loop_or_try_depth += 1;
            walk::walk_while_statement(self, stmt);
            self.loop_or_try_depth -= 1;
            self.loop_depth -= 1;
        }

        fn visit_for_statement(&mut self, stmt: &ForStatement<'ast>) {
            self.loop_depth += 1;
            self.loop_or_try_depth += 1;
            walk::walk_for_statement(self, stmt);
            self.loop_or_try_depth -= 1;
            self.loop_depth -= 1;
        }

        fn visit_do_while_statement(&mut self, stmt: &DoWhileStatement<'ast>) {
            self.loop_depth += 1;
            self.loop_or_try_depth += 1;
            walk::walk_do_while_statement(self, stmt);
            self.loop_or_try_depth -= 1;
            self.loop_depth -= 1;
        }

        fn visit_try_statement(&mut self, stmt: &TryStatement<'ast>) {
            self.loop_or_try_depth += 1;
            walk::walk_try_statement(self, stmt);
            self.loop_or_try_depth -= 1;
        }

        fn visit_switch_statement(&mut self, stmt: &SwitchStatement<'ast>) {
            if self.loop_or_try_depth > 0 {
                self.switch_in_loop_or_try = true;
            }
            walk::walk_switch_statement(self, stmt);
        }

        fn visit_if_statement(&mut self, stmt: &IfStatement<'ast>) {
            self.branches += 1;
            walk::walk_if_statement(self, stmt);
        }

        fn visit_conditional_expression(&mut self, expr: &ConditionalExpression<'ast>) {
            self.branches += 1;
            walk::walk_conditional_expression(self, expr);
        }

        fn visit_binary_expression(&mut self, bin: &BinaryExpression<'ast>) {
            if matches!(
                bin.operator,
                BinaryOperator::BitwiseAnd
                    | BinaryOperator::BitwiseOR
                    | BinaryOperator::BitwiseXOR
                    | BinaryOperator::ShiftLeft
                    | BinaryOperator::ShiftRight
                    | BinaryOperator::ShiftRightZeroFill
            ) {
                self.bitwise_ops += 1;
            }
            walk::walk_binary_expression(self, bin);
        }

        fn visit_unary_expression(&mut self, unary: &UnaryExpression<'ast>) {
            if unary.operator == UnaryOperator::BitwiseNot {
                self.bitwise_ops += 1;
            }
            walk::walk_unary_expression(self, unary);
        }

        fn visit_computed_member_expression(&mut self, mem: &ComputedMemberExpression<'ast>) {
            if self.loop_depth > 0
                && !matches!(strip_parens(&mem.expression), Expression::StringLiteral(_))
            {
                self.indexed_in_loop = true;
            }
            walk::walk_computed_member_expression(self, mem);
        }
    }

    let Some(body) = &func.body else {
        return false;
    };
    let mut scan = TriggerScan {
        semantic,
        has_eval_or_with: false,
        loop_or_try_depth: 0,
        loop_depth: 0,
        switch_in_loop_or_try: false,
        indexed_in_loop: false,
        bitwise_ops: 0,
        branches: 0,
    };
    scan.visit_function_body(body);

    !scan.has_eval_or_with
        && (scan.switch_in_loop_or_try
            || (scan.bitwise_ops >= 3 && scan.branches >= 1)
            || scan.indexed_in_loop)
}

/// Computes all symbols declared within `func_scope`, separating nested-closure captures
/// (`captured_syms`) from pure single-function SSA locals (`local_ssa_syms`).
fn find_captured_symbols(
    func_scope: ScopeId,
    semantic: &Semantic<'_>,
) -> (
    BTreeSet<SymbolId>,
    BTreeSet<SymbolId>,
    BTreeMap<SymbolId, String>,
) {
    let mut captured = BTreeSet::new();
    let mut local_ssa = BTreeSet::new();
    let mut sym_names = BTreeMap::new();
    let scoping = semantic.scoping();

    let enclosing_fn_scope = |start: ScopeId| -> Option<ScopeId> {
        for sid in scoping.scope_ancestors(start) {
            let flags = scoping.scope_flags(sid);
            if flags.is_function() || flags.is_arrow() {
                return Some(sid);
            }
        }
        None
    };

    for sym in scoping.symbol_ids() {
        let decl_scope = scoping.symbol_scope_id(sym);
        if !scoping.scope_ancestors(decl_scope).any(|s| s == func_scope) {
            continue;
        }
        sym_names.insert(sym, scoping.symbol_name(sym).to_owned());
        if enclosing_fn_scope(decl_scope) != Some(func_scope) {
            // Declared in a nested closure inside `func_scope`; ignore as outer local.
            continue;
        }
        let mut is_captured = false;
        for r in semantic.symbol_references(sym) {
            let ref_scope = semantic.nodes().get_node(r.node_id()).scope_id();
            if enclosing_fn_scope(ref_scope) != Some(func_scope) {
                is_captured = true;
                break;
            }
        }
        if is_captured {
            captured.insert(sym);
        } else {
            local_ssa.insert(sym);
        }
    }
    (captured, local_ssa, sym_names)
}

/// Collects symbols written by unmodeled patterns (destructuring, `for..in`/`for..of` LHS).
struct UnmodeledPatternScan {
    syms: BTreeSet<SymbolId>,
}

impl UnmodeledPatternScan {
    fn collect_binding(&mut self, pat: &BindingPattern<'_>) {
        match pat {
            BindingPattern::BindingIdentifier(id) => {
                if let Some(sym) = id.symbol_id.get() {
                    self.syms.insert(sym);
                }
            }
            BindingPattern::ObjectPattern(obj) => {
                for prop in &obj.properties {
                    self.collect_binding(&prop.value);
                }
                if let Some(rest) = &obj.rest {
                    self.collect_binding(&rest.argument);
                }
            }
            BindingPattern::ArrayPattern(arr) => {
                for elem in arr.elements.iter().flatten() {
                    self.collect_binding(elem);
                }
                if let Some(rest) = &arr.rest {
                    self.collect_binding(&rest.argument);
                }
            }
            BindingPattern::AssignmentPattern(ap) => {
                self.collect_binding(&ap.left);
            }
        }
    }
}

impl<'ast> Visit<'ast> for UnmodeledPatternScan {
    fn visit_function(&mut self, _: &Function<'ast>, _: ScopeFlags) {}
    fn visit_arrow_function_expression(&mut self, _: &ArrowFunctionExpression<'ast>) {}

    fn visit_variable_declarator(&mut self, decl: &VariableDeclarator<'ast>) {
        if !matches!(decl.id, BindingPattern::BindingIdentifier(_)) {
            self.collect_binding(&decl.id);
        }
        walk::walk_variable_declarator(self, decl);
    }

    fn visit_for_in_statement(&mut self, stmt: &ForInStatement<'ast>) {
        if let ForStatementLeft::VariableDeclaration(vd) = &stmt.left {
            for d in &vd.declarations {
                self.collect_binding(&d.id);
            }
        }
        walk::walk_for_in_statement(self, stmt);
    }

    fn visit_for_of_statement(&mut self, stmt: &ForOfStatement<'ast>) {
        if let ForStatementLeft::VariableDeclaration(vd) = &stmt.left {
            for d in &vd.declarations {
                self.collect_binding(&d.id);
            }
        }
        walk::walk_for_of_statement(self, stmt);
    }
}

/// Lifts a single JS function into Braun et al. (2013) SSA `JSIR`.
pub(crate) fn lift_function(func: &Function<'_>, unit: &SyntaxUnit<'_, '_>) -> Option<IrFunc> {
    let func_scope = func.scope_id.get()?;
    let body = func.body.as_deref()?;
    let (captured_syms, local_ssa_syms, sym_names) =
        find_captured_symbols(func_scope, unit.semantic);

    let mut pat_scan = UnmodeledPatternScan {
        syms: BTreeSet::new(),
    };
    pat_scan.visit_function_body(body);

    let mut builder = BraunBuilder::new(
        unit.source,
        unit.semantic,
        captured_syms,
        local_ssa_syms,
        pat_scan.syms,
        sym_names,
    );
    let entry = builder.new_block();

    // Seed formal parameters in the entry block.
    for (index, param) in func.params.items.iter().enumerate() {
        if let BindingPattern::BindingIdentifier(id) = &param.pattern
            && let Some(sym) = id.symbol_id.get()
        {
            let val = builder.emit_inst(
                entry,
                IrInst::Param {
                    index: index as u32,
                    name: id.name.as_str().to_owned(),
                },
            );
            builder.write_variable(sym, entry, val);
        }
    }
    builder.seal_block(entry);

    let mut cur = Some(entry);
    for stmt in &body.statements {
        let Some(bb) = cur else {
            break;
        };
        cur = builder.lower_statement(stmt, bb);
    }
    if let Some(bb) = cur {
        let undef = builder.emit_inst(bb, IrInst::Const(IrConst::Undefined));
        builder.finish_block(
            bb,
            Terminator::Return {
                val: Some(undef),
                src: None,
            },
        );
    }

    // Seal any remaining blocks cleanly (defensive completeness).
    let block_count = builder.ir.blocks.len();
    for idx in 0..block_count {
        builder.seal_block(BlockId(idx as u32));
    }

    builder.rebuild_preds();

    // Mark any local symbol with a write reference not directly modeled by BraunBuilder
    // (e.g. short-circuit / ternary / destructuring / closure writes) so folding skips it.
    let body_span = body.span;
    for &sym in &builder.local_ssa_syms {
        for r in unit.semantic.symbol_references(sym) {
            if r.is_write() {
                let sp = unit.semantic.nodes().get_node(r.node_id()).kind().span();
                if sp.start >= body_span.start
                    && sp.end <= body_span.end
                    && !builder.tracked_write_spans.contains(&(sp.start, sp.end))
                {
                    builder.ir.untracked_write_syms.insert(sym);
                    break;
                }
            }
        }
    }

    Some(builder.ir)
}

struct LoopTargets {
    break_bb: BlockId,
    continue_bb: BlockId,
}

struct TryTarget {
    catch_bb: BlockId,
    err_sym: Option<SymbolId>,
    err_val: ValueId,
}

struct BraunBuilder<'a, 'ast> {
    source: &'a str,
    semantic: &'a Semantic<'ast>,
    ir: IrFunc,
    local_ssa_syms: BTreeSet<SymbolId>,
    tracked_write_spans: BTreeSet<(u32, u32)>,
    current_def: BTreeMap<SymbolId, BTreeMap<BlockId, ValueId>>,
    incomplete_phis: BTreeMap<BlockId, Vec<(SymbolId, PhiId)>>,
    sealed_blocks: BTreeSet<BlockId>,
    loop_stack: Vec<LoopTargets>,
    switch_break_stack: Vec<BlockId>,
    try_stack: Vec<TryTarget>,
}

impl<'a, 'ast> BraunBuilder<'a, 'ast> {
    fn new(
        source: &'a str,
        semantic: &'a Semantic<'ast>,
        captured_syms: BTreeSet<SymbolId>,
        local_ssa_syms: BTreeSet<SymbolId>,
        untracked_write_syms: BTreeSet<SymbolId>,
        sym_names: BTreeMap<SymbolId, String>,
    ) -> Self {
        Self {
            source,
            semantic,
            ir: IrFunc {
                entry: BlockId(0),
                blocks: Vec::new(),
                preds: Vec::new(),
                phis: Vec::new(),
                insts: Vec::new(),
                inst_dead: Vec::new(),
                exc_edges: Vec::new(),
                captured_syms,
                untracked_write_syms,
                sym_names,
                read_spans: BTreeMap::new(),
            },
            local_ssa_syms,
            tracked_write_spans: BTreeSet::new(),
            current_def: BTreeMap::new(),
            incomplete_phis: BTreeMap::new(),
            sealed_blocks: BTreeSet::new(),
            loop_stack: Vec::new(),
            switch_break_stack: Vec::new(),
            try_stack: Vec::new(),
        }
    }

    fn new_block(&mut self) -> BlockId {
        let id = BlockId(self.ir.blocks.len() as u32);
        self.ir.blocks.push(BasicBlock {
            id,
            insts: Vec::new(),
            term: Terminator::Unreachable,
        });
        self.ir.preds.push(Vec::new());
        if let Some(active_try) = self.try_stack.last() {
            self.ir.exc_edges.push(ExcEdge {
                try_block: id,
                catch_block: active_try.catch_bb,
                err_sym: active_try.err_sym,
                err_val: active_try.err_val,
            });
        }
        id
    }

    fn alloc_value(&mut self, inst: IrInst) -> ValueId {
        let id = ValueId(self.ir.insts.len() as u32);
        self.ir.insts.push(inst);
        self.ir.inst_dead.push(false);
        id
    }

    fn emit_inst(&mut self, bb: BlockId, inst: IrInst) -> ValueId {
        let val = self.alloc_value(inst);
        self.ir.blocks[bb.0 as usize].insts.push(val);
        val
    }

    fn finish_block(&mut self, bb: BlockId, term: Terminator) {
        let succs = term.successors();
        self.ir.blocks[bb.0 as usize].term = term;
        for succ in succs {
            let p = &mut self.ir.preds[succ.0 as usize];
            if !p.contains(&bb) {
                p.push(bb);
            }
        }
    }

    fn rebuild_preds(&mut self) {
        for p in &mut self.ir.preds {
            p.clear();
        }
        for bb in &self.ir.blocks {
            for succ in bb.term.successors() {
                let p = &mut self.ir.preds[succ.0 as usize];
                if !p.contains(&bb.id) {
                    p.push(bb.id);
                }
            }
        }
        for exc in &self.ir.exc_edges {
            let p = &mut self.ir.preds[exc.catch_block.0 as usize];
            if !p.contains(&exc.try_block) {
                p.push(exc.try_block);
            }
        }
    }

    fn write_variable(&mut self, sym: SymbolId, bb: BlockId, val: ValueId) {
        self.current_def.entry(sym).or_default().insert(bb, val);
    }

    fn read_variable(&mut self, sym: SymbolId, bb: BlockId) -> ValueId {
        if let Some(&val) = self.current_def.get(&sym).and_then(|m| m.get(&bb)) {
            return val;
        }
        self.read_variable_recursive(sym, bb)
    }

    fn read_variable_recursive(&mut self, sym: SymbolId, bb: BlockId) -> ValueId {
        let val = if !self.sealed_blocks.contains(&bb) {
            let phi_id = PhiId(self.ir.phis.len() as u32);
            let dst = self.alloc_value(IrInst::Phi(phi_id));
            self.ir.blocks[bb.0 as usize].insts.insert(0, dst);
            self.ir.phis.push(PhiNode {
                block: bb,
                var_sym: sym,
                dst,
                operands: Vec::new(),
                dead: false,
            });
            self.incomplete_phis
                .entry(bb)
                .or_default()
                .push((sym, phi_id));
            dst
        } else {
            let preds = self.ir.preds[bb.0 as usize].clone();
            if preds.len() == 1 {
                self.read_variable(sym, preds[0])
            } else if preds.is_empty() {
                self.emit_inst(bb, IrInst::Const(IrConst::Undefined))
            } else {
                let phi_id = PhiId(self.ir.phis.len() as u32);
                let dst = self.alloc_value(IrInst::Phi(phi_id));
                self.ir.blocks[bb.0 as usize].insts.insert(0, dst);
                self.ir.phis.push(PhiNode {
                    block: bb,
                    var_sym: sym,
                    dst,
                    operands: Vec::new(),
                    dead: false,
                });
                // Break cycles in Braun SSA by registering definition before recursing.
                self.write_variable(sym, bb, dst);
                self.add_phi_operands(sym, phi_id)
            }
        };
        self.write_variable(sym, bb, val);
        val
    }

    fn add_phi_operands(&mut self, sym: SymbolId, phi_id: PhiId) -> ValueId {
        let bb = self.ir.phis[phi_id.0 as usize].block;
        let preds = self.ir.preds[bb.0 as usize].clone();
        let mut ops = Vec::with_capacity(preds.len());
        for pred in preds {
            let v = self.read_variable(sym, pred);
            ops.push((pred, v));
        }
        self.ir.phis[phi_id.0 as usize].operands = ops;
        self.try_remove_trivial_phi(phi_id)
    }

    fn try_remove_trivial_phi(&mut self, phi_id: PhiId) -> ValueId {
        let phi = &self.ir.phis[phi_id.0 as usize];
        let dst = phi.dst;
        let mut same: Option<ValueId> = None;
        for &(_, op) in &phi.operands {
            if Some(op) == same || op == dst {
                continue;
            }
            if same.is_some() {
                return dst;
            }
            same = Some(op);
        }
        let replacement = match same {
            Some(v) => v,
            None => return dst,
        };

        self.ir.phis[phi_id.0 as usize].dead = true;
        self.ir.inst_dead[dst.0 as usize] = true;
        self.substitute_value(dst, replacement);

        // Cascade trivial-phi cleanup into any dependent phi users.
        let mut dependent_phis = Vec::new();
        for (idx, p) in self.ir.phis.iter().enumerate() {
            if !p.dead
                && p.operands
                    .iter()
                    .any(|&(_, v)| v == replacement || v == dst)
            {
                dependent_phis.push(PhiId(idx as u32));
            }
        }
        for dep in dependent_phis {
            self.try_remove_trivial_phi(dep);
        }
        replacement
    }

    fn substitute_value(&mut self, from: ValueId, to: ValueId) {
        if from == to {
            return;
        }
        for sym_map in self.current_def.values_mut() {
            for val in sym_map.values_mut() {
                if *val == from {
                    *val = to;
                }
            }
        }
        for phi in &mut self.ir.phis {
            for (_, op) in &mut phi.operands {
                if *op == from {
                    *op = to;
                }
            }
        }
        for inst in &mut self.ir.insts {
            match inst {
                IrInst::BinOp { lhs, rhs, .. } => {
                    if *lhs == from {
                        *lhs = to;
                    }
                    if *rhs == from {
                        *rhs = to;
                    }
                }
                IrInst::UnOp { arg, .. }
                | IrInst::StoreLocal(_, arg)
                | IrInst::LoadProp { obj: arg, .. } => {
                    if *arg == from {
                        *arg = to;
                    }
                }
                IrInst::Call { args, .. } => {
                    for a in args {
                        if *a == from {
                            *a = to;
                        }
                    }
                }
                _ => {}
            }
        }
        for bb in &mut self.ir.blocks {
            match &mut bb.term {
                Terminator::Branch { cond, .. } if *cond == from => *cond = to,
                Terminator::Switch { scrut, .. } if *scrut == from => *scrut = to,
                Terminator::Return { val: Some(v), .. } if *v == from => *v = to,
                Terminator::Throw { val, .. } if *val == from => *val = to,
                _ => {}
            }
        }
        for (vid, _) in self.ir.read_spans.values_mut() {
            if *vid == from {
                *vid = to;
            }
        }
    }

    fn seal_block(&mut self, bb: BlockId) {
        if !self.sealed_blocks.insert(bb) {
            return;
        }
        if let Some(pending) = self.incomplete_phis.remove(&bb) {
            for (sym, phi_id) in pending {
                self.add_phi_operands(sym, phi_id);
            }
        }
    }

    fn sym_of_ident(&self, id: &IdentifierReference<'_>) -> Option<SymbolId> {
        id.reference_id
            .get()
            .and_then(|r| self.semantic.scoping().get_reference(r).symbol_id())
    }

    fn write_symbol(&mut self, sym: SymbolId, bb: BlockId, val: ValueId) {
        if !self.local_ssa_syms.contains(&sym)
            || self.ir.captured_syms.contains(&sym)
            || self.ir.untracked_write_syms.contains(&sym)
        {
            self.emit_inst(bb, IrInst::StoreLocal(sym, val));
        } else {
            self.write_variable(sym, bb, val);
        }
    }

    fn read_symbol(&mut self, sym: SymbolId, bb: BlockId) -> ValueId {
        if !self.local_ssa_syms.contains(&sym)
            || self.ir.captured_syms.contains(&sym)
            || self.ir.untracked_write_syms.contains(&sym)
        {
            self.emit_inst(bb, IrInst::LoadLocal(sym))
        } else {
            self.read_variable(sym, bb)
        }
    }

    fn lower_expr(&mut self, expr: &Expression<'_>, bb: BlockId) -> ValueId {
        match strip_parens(expr) {
            Expression::NumericLiteral(n) => {
                self.emit_inst(bb, IrInst::Const(IrConst::from_f64(n.value)))
            }
            Expression::BooleanLiteral(b) => {
                self.emit_inst(bb, IrInst::Const(IrConst::Bool(b.value)))
            }
            Expression::NullLiteral(_) => self.emit_inst(bb, IrInst::Const(IrConst::Null)),
            Expression::StringLiteral(s) => {
                let st = s.value.as_str().unwrap_or_default().to_owned();
                self.emit_inst(bb, IrInst::Const(IrConst::Str(st)))
            }
            Expression::Identifier(id) => {
                if let Some(sym) = self.sym_of_ident(id) {
                    let val = self.read_symbol(sym, bb);
                    self.ir
                        .read_spans
                        .insert((id.span.start, id.span.end), (val, sym));
                    val
                } else if id.name.as_str() == "undefined" {
                    self.emit_inst(bb, IrInst::Const(IrConst::Undefined))
                } else {
                    self.emit_inst(bb, IrInst::OpaqueExpr(id.name.as_str().to_owned()))
                }
            }
            Expression::UnaryExpression(u) => {
                if u.operator == UnaryOperator::Delete {
                    return self.emit_inst(
                        bb,
                        IrInst::EffectStmt(slice(self.source, u.span).to_owned()),
                    );
                }
                let arg = self.lower_expr(&u.argument, bb);
                self.emit_inst(
                    bb,
                    IrInst::UnOp {
                        op: u.operator,
                        arg,
                    },
                )
            }
            Expression::BinaryExpression(b) => {
                let lhs = self.lower_expr(&b.left, bb);
                let rhs = self.lower_expr(&b.right, bb);
                self.emit_inst(
                    bb,
                    IrInst::BinOp {
                        op: b.operator,
                        lhs,
                        rhs,
                    },
                )
            }
            Expression::StaticMemberExpression(m) => {
                let obj = self.lower_expr(&m.object, bb);
                self.emit_inst(
                    bb,
                    IrInst::LoadProp {
                        obj,
                        prop: m.property.name.as_str().to_owned(),
                    },
                )
            }
            Expression::CallExpression(call) => {
                let mut args = Vec::with_capacity(call.arguments.len());
                for a in &call.arguments {
                    if let Some(e) = a.as_expression() {
                        args.push(self.lower_expr(e, bb));
                    }
                }
                self.emit_inst(
                    bb,
                    IrInst::Call {
                        callee_src: slice(self.source, call.callee.span()).to_owned(),
                        args,
                    },
                )
            }
            Expression::AssignmentExpression(assign) => {
                let rhs = self.lower_expr(&assign.right, bb);
                if let AssignmentTarget::AssignmentTargetIdentifier(lhs) = &assign.left
                    && let Some(sym) = self.sym_of_ident(lhs)
                {
                    self.tracked_write_spans
                        .insert((lhs.span.start, lhs.span.end));
                    let new_val = if assign.operator == AssignmentOperator::Assign {
                        rhs
                    } else if let Some(bin_op) = compound_to_binop(assign.operator) {
                        let prev = self.read_symbol(sym, bb);
                        self.emit_inst(
                            bb,
                            IrInst::BinOp {
                                op: bin_op,
                                lhs: prev,
                                rhs,
                            },
                        )
                    } else {
                        self.emit_inst(
                            bb,
                            IrInst::OpaqueExpr(slice(self.source, assign.span).to_owned()),
                        )
                    };
                    self.write_symbol(sym, bb, new_val);
                    new_val
                } else {
                    self.emit_inst(
                        bb,
                        IrInst::EffectStmt(slice(self.source, assign.span).to_owned()),
                    )
                }
            }
            Expression::UpdateExpression(upd) => {
                if let SimpleAssignmentTarget::AssignmentTargetIdentifier(id) = &upd.argument
                    && let Some(sym) = self.sym_of_ident(id)
                {
                    self.tracked_write_spans
                        .insert((id.span.start, id.span.end));
                    let prev = self.read_symbol(sym, bb);
                    let one = self.emit_inst(bb, IrInst::Const(IrConst::Int32(1)));
                    let op = match upd.operator {
                        UpdateOperator::Increment => BinaryOperator::Addition,
                        UpdateOperator::Decrement => BinaryOperator::Subtraction,
                    };
                    let next = self.emit_inst(
                        bb,
                        IrInst::BinOp {
                            op,
                            lhs: prev,
                            rhs: one,
                        },
                    );
                    self.write_symbol(sym, bb, next);
                    if upd.prefix { next } else { prev }
                } else {
                    self.emit_inst(
                        bb,
                        IrInst::EffectStmt(slice(self.source, upd.span).to_owned()),
                    )
                }
            }
            other => self.emit_inst(
                bb,
                IrInst::OpaqueExpr(slice(self.source, other.span()).to_owned()),
            ),
        }
    }

    fn lower_statement(&mut self, stmt: &Statement<'_>, bb: BlockId) -> Option<BlockId> {
        match stmt {
            Statement::EmptyStatement(_)
            | Statement::DebuggerStatement(_)
            | Statement::FunctionDeclaration(_) => Some(bb),
            Statement::BlockStatement(block) => {
                let mut cur = Some(bb);
                for inner in &block.body {
                    let b = cur?;
                    cur = self.lower_statement(inner, b);
                }
                cur
            }
            Statement::VariableDeclaration(decl) => {
                for d in &decl.declarations {
                    if let BindingPattern::BindingIdentifier(id) = &d.id
                        && let Some(sym) = id.symbol_id.get()
                    {
                        let val = match &d.init {
                            Some(init) => self.lower_expr(init, bb),
                            None => self.emit_inst(bb, IrInst::Const(IrConst::Undefined)),
                        };
                        self.write_symbol(sym, bb, val);
                    }
                }
                Some(bb)
            }
            Statement::ExpressionStatement(es) => {
                let _ = self.lower_expr(&es.expression, bb);
                Some(bb)
            }
            Statement::ReturnStatement(ret) => {
                let val = ret.argument.as_ref().map(|e| self.lower_expr(e, bb));
                let src = ret
                    .argument
                    .as_ref()
                    .map(|e| slice(self.source, e.span()).to_owned());
                self.finish_block(bb, Terminator::Return { val, src });
                None
            }
            Statement::ThrowStatement(th) => {
                let val = self.lower_expr(&th.argument, bb);
                let src = slice(self.source, th.argument.span()).to_owned();
                self.finish_block(bb, Terminator::Throw { val, src });
                None
            }
            Statement::BreakStatement(_) => {
                let target = self
                    .switch_break_stack
                    .last()
                    .copied()
                    .or_else(|| self.loop_stack.last().map(|l| l.break_bb));
                if let Some(tgt) = target {
                    self.finish_block(bb, Terminator::Jump(tgt));
                } else {
                    self.finish_block(bb, Terminator::Unreachable);
                }
                None
            }
            Statement::ContinueStatement(_) => {
                if let Some(tgt) = self.loop_stack.last().map(|l| l.continue_bb) {
                    self.finish_block(bb, Terminator::Jump(tgt));
                } else {
                    self.finish_block(bb, Terminator::Unreachable);
                }
                None
            }
            Statement::IfStatement(ifs) => {
                let cond = self.lower_expr(&ifs.test, bb);
                let cond_src = slice(self.source, ifs.test.span()).to_owned();
                let then_bb = self.new_block();
                let else_bb = self.new_block();
                let merge_bb = self.new_block();
                self.finish_block(
                    bb,
                    Terminator::Branch {
                        cond,
                        cond_src,
                        then_bb,
                        else_bb,
                    },
                );
                self.seal_block(then_bb);
                self.seal_block(else_bb);

                if let Some(then_end) = self.lower_statement(&ifs.consequent, then_bb) {
                    self.finish_block(then_end, Terminator::Jump(merge_bb));
                }
                if let Some(alt) = &ifs.alternate {
                    if let Some(else_end) = self.lower_statement(alt, else_bb) {
                        self.finish_block(else_end, Terminator::Jump(merge_bb));
                    }
                } else {
                    self.finish_block(else_bb, Terminator::Jump(merge_bb));
                }
                self.seal_block(merge_bb);
                Some(merge_bb)
            }
            Statement::WhileStatement(wh) => {
                let hdr_bb = self.new_block();
                let body_bb = self.new_block();
                let exit_bb = self.new_block();
                self.finish_block(bb, Terminator::Jump(hdr_bb));

                let cond = self.lower_expr(&wh.test, hdr_bb);
                let cond_src = slice(self.source, wh.test.span()).to_owned();
                self.finish_block(
                    hdr_bb,
                    Terminator::Branch {
                        cond,
                        cond_src,
                        then_bb: body_bb,
                        else_bb: exit_bb,
                    },
                );
                self.seal_block(body_bb);

                self.loop_stack.push(LoopTargets {
                    break_bb: exit_bb,
                    continue_bb: hdr_bb,
                });
                let body_end = self.lower_statement(&wh.body, body_bb);
                self.loop_stack.pop();
                if let Some(end_bb) = body_end {
                    self.finish_block(end_bb, Terminator::Jump(hdr_bb));
                }
                self.seal_block(hdr_bb);
                self.seal_block(exit_bb);
                Some(exit_bb)
            }
            Statement::DoWhileStatement(dw) => {
                let body_bb = self.new_block();
                let cond_bb = self.new_block();
                let exit_bb = self.new_block();
                self.finish_block(bb, Terminator::Jump(body_bb));

                self.loop_stack.push(LoopTargets {
                    break_bb: exit_bb,
                    continue_bb: cond_bb,
                });
                let body_end = self.lower_statement(&dw.body, body_bb);
                self.loop_stack.pop();
                if let Some(end_bb) = body_end {
                    self.finish_block(end_bb, Terminator::Jump(cond_bb));
                }
                self.seal_block(cond_bb);

                let cond = self.lower_expr(&dw.test, cond_bb);
                let cond_src = slice(self.source, dw.test.span()).to_owned();
                self.finish_block(
                    cond_bb,
                    Terminator::Branch {
                        cond,
                        cond_src,
                        then_bb: body_bb,
                        else_bb: exit_bb,
                    },
                );
                self.seal_block(body_bb);
                self.seal_block(exit_bb);
                Some(exit_bb)
            }
            Statement::ForStatement(fs) => {
                match &fs.init {
                    Some(ForStatementInit::VariableDeclaration(vd)) => {
                        for d in &vd.declarations {
                            if let BindingPattern::BindingIdentifier(id) = &d.id
                                && let Some(sym) = id.symbol_id.get()
                            {
                                let v = match &d.init {
                                    Some(init) => self.lower_expr(init, bb),
                                    None => self.emit_inst(bb, IrInst::Const(IrConst::Undefined)),
                                };
                                self.write_symbol(sym, bb, v);
                            }
                        }
                    }
                    Some(init) => {
                        if let Some(expr) = init.as_expression() {
                            let _ = self.lower_expr(expr, bb);
                        }
                    }
                    None => {}
                }
                let hdr_bb = self.new_block();
                let body_bb = self.new_block();
                let step_bb = self.new_block();
                let exit_bb = self.new_block();
                self.finish_block(bb, Terminator::Jump(hdr_bb));

                if let Some(test) = &fs.test {
                    let cond = self.lower_expr(test, hdr_bb);
                    let cond_src = slice(self.source, test.span()).to_owned();
                    self.finish_block(
                        hdr_bb,
                        Terminator::Branch {
                            cond,
                            cond_src,
                            then_bb: body_bb,
                            else_bb: exit_bb,
                        },
                    );
                } else {
                    self.finish_block(hdr_bb, Terminator::Jump(body_bb));
                }
                self.seal_block(body_bb);

                self.loop_stack.push(LoopTargets {
                    break_bb: exit_bb,
                    continue_bb: step_bb,
                });
                let body_end = self.lower_statement(&fs.body, body_bb);
                self.loop_stack.pop();
                if let Some(end_bb) = body_end {
                    self.finish_block(end_bb, Terminator::Jump(step_bb));
                }
                self.seal_block(step_bb);
                if let Some(update) = &fs.update {
                    let _ = self.lower_expr(update, step_bb);
                }
                self.finish_block(step_bb, Terminator::Jump(hdr_bb));
                self.seal_block(hdr_bb);
                self.seal_block(exit_bb);
                Some(exit_bb)
            }
            Statement::SwitchStatement(sw) => {
                let scrut = self.lower_expr(&sw.discriminant, bb);
                let scrut_sym = match strip_parens(&sw.discriminant) {
                    Expression::Identifier(id) => self.sym_of_ident(id),
                    _ => None,
                };
                let exit_bb = self.new_block();
                let mut case_bbs = Vec::with_capacity(sw.cases.len());
                let mut arms = Vec::new();
                let mut default_bb = None;
                for case in &sw.cases {
                    let cbb = self.new_block();
                    case_bbs.push(cbb);
                    match &case.test {
                        Some(test) => {
                            if let Some(c) = expr_to_const(test) {
                                arms.push((c, cbb));
                            } else if default_bb.is_none() {
                                default_bb = Some(cbb);
                            }
                        }
                        None => default_bb = Some(cbb),
                    }
                }
                self.finish_block(
                    bb,
                    Terminator::Switch {
                        scrut,
                        scrut_sym,
                        arms,
                        default: default_bb.or(Some(exit_bb)),
                    },
                );

                self.switch_break_stack.push(exit_bb);
                let mut prev_fallthrough: Option<BlockId> = None;
                for (idx, case) in sw.cases.iter().enumerate() {
                    let cbb = case_bbs[idx];
                    if let Some(prev) = prev_fallthrough.take() {
                        self.finish_block(prev, Terminator::Jump(cbb));
                    }
                    self.seal_block(cbb);
                    let mut cur = Some(cbb);
                    for cs in &case.consequent {
                        let Some(cb) = cur else {
                            break;
                        };
                        cur = self.lower_statement(cs, cb);
                    }
                    prev_fallthrough = cur;
                }
                self.switch_break_stack.pop();
                if let Some(last) = prev_fallthrough {
                    self.finish_block(last, Terminator::Jump(exit_bb));
                }
                self.seal_block(exit_bb);
                Some(exit_bb)
            }
            Statement::TryStatement(ts) => {
                let catch_bb = self.new_block();
                let exit_bb = self.new_block();
                let (err_sym, err_val) = if let Some(handler) = &ts.handler {
                    let esym = handler.param.as_ref().and_then(|p| match &p.pattern {
                        BindingPattern::BindingIdentifier(id) => id.symbol_id.get(),
                        _ => None,
                    });
                    let ev =
                        self.emit_inst(catch_bb, IrInst::OpaqueExpr("__caught_err__".to_owned()));
                    if let Some(sym) = esym {
                        self.write_symbol(sym, catch_bb, ev);
                    }
                    (esym, ev)
                } else {
                    let ev = self.emit_inst(catch_bb, IrInst::Const(IrConst::Undefined));
                    (None, ev)
                };

                self.try_stack.push(TryTarget {
                    catch_bb,
                    err_sym,
                    err_val,
                });
                let try_bb = self.new_block();
                self.finish_block(bb, Terminator::Jump(try_bb));
                self.seal_block(try_bb);

                let mut try_cur = Some(try_bb);
                for inner in &ts.block.body {
                    let Some(tb) = try_cur else {
                        break;
                    };
                    try_cur = self.lower_statement(inner, tb);
                }
                self.try_stack.pop();
                if let Some(tend) = try_cur {
                    self.finish_block(tend, Terminator::Jump(exit_bb));
                }

                self.seal_block(catch_bb);
                if let Some(handler) = &ts.handler {
                    let mut ccur = Some(catch_bb);
                    for inner in &handler.body.body {
                        let Some(cb) = ccur else {
                            break;
                        };
                        ccur = self.lower_statement(inner, cb);
                    }
                    if let Some(cend) = ccur {
                        self.finish_block(cend, Terminator::Jump(exit_bb));
                    }
                } else {
                    self.finish_block(catch_bb, Terminator::Jump(exit_bb));
                }
                self.seal_block(exit_bb);

                let mut after = exit_bb;
                if let Some(fin) = &ts.finalizer {
                    let mut fcur = Some(after);
                    for inner in &fin.body {
                        let Some(fb) = fcur else {
                            break;
                        };
                        fcur = self.lower_statement(inner, fb);
                    }
                    after = fcur?;
                }
                Some(after)
            }
            other => {
                self.emit_inst(
                    bb,
                    IrInst::EffectStmt(slice(self.source, other.span()).to_owned()),
                );
                Some(bb)
            }
        }
    }
}

fn compound_to_binop(op: AssignmentOperator) -> Option<BinaryOperator> {
    match op {
        AssignmentOperator::Addition => Some(BinaryOperator::Addition),
        AssignmentOperator::Subtraction => Some(BinaryOperator::Subtraction),
        AssignmentOperator::Multiplication => Some(BinaryOperator::Multiplication),
        AssignmentOperator::BitwiseXOR => Some(BinaryOperator::BitwiseXOR),
        AssignmentOperator::BitwiseAnd => Some(BinaryOperator::BitwiseAnd),
        AssignmentOperator::BitwiseOR => Some(BinaryOperator::BitwiseOR),
        AssignmentOperator::ShiftLeft => Some(BinaryOperator::ShiftLeft),
        AssignmentOperator::ShiftRight => Some(BinaryOperator::ShiftRight),
        AssignmentOperator::ShiftRightZeroFill => Some(BinaryOperator::ShiftRightZeroFill),
        _ => None,
    }
}

fn expr_to_const(expr: &Expression<'_>) -> Option<IrConst> {
    match strip_parens(expr) {
        Expression::NumericLiteral(n) => Some(IrConst::from_f64(n.value)),
        Expression::UnaryExpression(u) if u.operator == UnaryOperator::UnaryNegation => {
            match strip_parens(&u.argument) {
                Expression::NumericLiteral(n) => Some(IrConst::from_f64(-n.value)),
                _ => None,
            }
        }
        Expression::BooleanLiteral(b) => Some(IrConst::Bool(b.value)),
        Expression::NullLiteral(_) => Some(IrConst::Null),
        Expression::StringLiteral(s) => s.value.as_str().map(|t| IrConst::Str(t.to_owned())),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LatVal {
    Top,
    Const(IrConst),
    Bottom,
}

impl LatVal {
    fn meet(a: &Self, b: &Self) -> Self {
        match (a, b) {
            (Self::Top, x) | (x, Self::Top) => x.clone(),
            (Self::Bottom, _) | (_, Self::Bottom) => Self::Bottom,
            (Self::Const(c1), Self::Const(c2)) => {
                if c1 == c2 {
                    Self::Const(c1.clone())
                } else {
                    Self::Bottom
                }
            }
        }
    }
}

/// Wegman–Zadeck Sparse Conditional Constant Propagation on `IrFunc`.
///
/// Propagates constants through SSA Phis, binary/unary operations, and
/// narrows conditional branches & switches to unconditional `Jump`s. Returns the
/// number of simplified values/terminators.
pub(crate) fn run_sccp(ir: &mut IrFunc) -> usize {
    let n_vals = ir.insts.len();
    let n_blocks = ir.blocks.len();
    if n_blocks == 0 {
        return 0;
    }

    // Build def-block & use-map for SSA worklist.
    let mut def_block = vec![BlockId(0); n_vals];
    let mut users: Vec<Vec<ValueId>> = vec![Vec::new(); n_vals];
    let mut block_term_users: Vec<Vec<BlockId>> = vec![Vec::new(); n_vals];

    for bb in &ir.blocks {
        for &vid in &bb.insts {
            def_block[vid.0 as usize] = bb.id;
            match &ir.insts[vid.0 as usize] {
                IrInst::BinOp { lhs, rhs, .. } => {
                    users[lhs.0 as usize].push(vid);
                    users[rhs.0 as usize].push(vid);
                }
                IrInst::UnOp { arg, .. }
                | IrInst::StoreLocal(_, arg)
                | IrInst::LoadProp { obj: arg, .. } => {
                    users[arg.0 as usize].push(vid);
                }
                IrInst::Call { args, .. } => {
                    for &a in args {
                        users[a.0 as usize].push(vid);
                    }
                }
                IrInst::Phi(pid) => {
                    for &(_, op) in &ir.phis[pid.0 as usize].operands {
                        users[op.0 as usize].push(vid);
                    }
                }
                _ => {}
            }
        }
        match &bb.term {
            Terminator::Branch { cond, .. } => block_term_users[cond.0 as usize].push(bb.id),
            Terminator::Switch { scrut, .. } => block_term_users[scrut.0 as usize].push(bb.id),
            _ => {}
        }
    }

    let mut lat = vec![LatVal::Top; n_vals];
    let mut exec_blocks = vec![false; n_blocks];
    let mut exec_edges: BTreeSet<(BlockId, BlockId)> = BTreeSet::new();
    let mut cfg_wl: VecDeque<BlockId> = VecDeque::new();
    let mut ssa_wl: VecDeque<ValueId> = VecDeque::new();

    exec_blocks[ir.entry.0 as usize] = true;
    cfg_wl.push_back(ir.entry);

    let mut steps = 0usize;
    while (!cfg_wl.is_empty() || !ssa_wl.is_empty()) && steps < MAX_SCCP_STEPS {
        steps += 1;
        while let Some(bb_id) = cfg_wl.pop_front() {
            let insts = ir.blocks[bb_id.0 as usize].insts.clone();
            for vid in insts {
                let inst = &ir.insts[vid.0 as usize];
                let phi = match inst {
                    IrInst::Phi(pid) => Some(&ir.phis[pid.0 as usize]),
                    _ => None,
                };
                let new_val = sccp_eval_inst(inst, &lat, phi, &exec_edges);
                if new_val != lat[vid.0 as usize] {
                    lat[vid.0 as usize] = new_val;
                    ssa_wl.push_back(vid);
                }
            }
            let reachable_succs = sccp_term_targets(&ir.blocks[bb_id.0 as usize].term, &lat);
            for succ in reachable_succs {
                if exec_edges.insert((bb_id, succ)) {
                    if !exec_blocks[succ.0 as usize] {
                        exec_blocks[succ.0 as usize] = true;
                        cfg_wl.push_back(succ);
                    } else {
                        for &svid in &ir.blocks[succ.0 as usize].insts {
                            if matches!(ir.insts[svid.0 as usize], IrInst::Phi(_)) {
                                ssa_wl.push_back(svid);
                            }
                        }
                    }
                }
            }
            for exc in &ir.exc_edges {
                if exc.try_block == bb_id
                    && exec_edges.insert((bb_id, exc.catch_block))
                    && !exec_blocks[exc.catch_block.0 as usize]
                {
                    exec_blocks[exc.catch_block.0 as usize] = true;
                    cfg_wl.push_back(exc.catch_block);
                }
            }
        }

        while let Some(vid) = ssa_wl.pop_front() {
            for &use_vid in &users[vid.0 as usize] {
                let ubb = def_block[use_vid.0 as usize];
                if !exec_blocks[ubb.0 as usize] {
                    continue;
                }
                let inst = &ir.insts[use_vid.0 as usize];
                let phi = match inst {
                    IrInst::Phi(pid) => Some(&ir.phis[pid.0 as usize]),
                    _ => None,
                };
                let new_val = sccp_eval_inst(inst, &lat, phi, &exec_edges);
                if new_val != lat[use_vid.0 as usize] {
                    lat[use_vid.0 as usize] = new_val;
                    ssa_wl.push_back(use_vid);
                }
            }
            for &ubb in &block_term_users[vid.0 as usize] {
                if exec_blocks[ubb.0 as usize] {
                    cfg_wl.push_back(ubb);
                }
            }
        }
    }

    // Materialize folded constants & narrowed terminators.
    let mut simplified = 0usize;
    for (idx, lv) in lat.iter().enumerate() {
        if let LatVal::Const(c) = lv
            && !matches!(ir.insts[idx], IrInst::Const(_))
        {
            ir.insts[idx] = IrInst::Const(c.clone());
            simplified += 1;
        }
    }
    for bb in &mut ir.blocks {
        match &bb.term {
            Terminator::Branch {
                cond,
                then_bb,
                else_bb,
                ..
            } => {
                if let LatVal::Const(c) = &lat[cond.0 as usize] {
                    let chosen = if c.truthy() { *then_bb } else { *else_bb };
                    bb.term = Terminator::Jump(chosen);
                    simplified += 1;
                }
            }
            Terminator::Switch {
                scrut,
                arms,
                default,
                ..
            } => {
                if let LatVal::Const(c) = &lat[scrut.0 as usize] {
                    let chosen = arms
                        .iter()
                        .find_map(|(k, tgt)| (*k == *c).then_some(*tgt))
                        .or(*default);
                    if let Some(tgt) = chosen {
                        bb.term = Terminator::Jump(tgt);
                        simplified += 1;
                    }
                }
            }
            _ => {}
        }
    }
    simplified
}

fn sccp_eval_inst(
    inst: &IrInst,
    lat: &[LatVal],
    phi: Option<&PhiNode>,
    exec_edges: &BTreeSet<(BlockId, BlockId)>,
) -> LatVal {
    match inst {
        IrInst::Const(c) => LatVal::Const(c.clone()),
        IrInst::UnOp { op, arg } => match &lat[arg.0 as usize] {
            LatVal::Top => LatVal::Top,
            LatVal::Bottom => LatVal::Bottom,
            LatVal::Const(c) => eval_unop(*op, c).map_or(LatVal::Bottom, LatVal::Const),
        },
        IrInst::BinOp { op, lhs, rhs } => match (&lat[lhs.0 as usize], &lat[rhs.0 as usize]) {
            (LatVal::Const(l), LatVal::Const(r)) => {
                eval_binop(*op, l, r).map_or(LatVal::Bottom, LatVal::Const)
            }
            (LatVal::Bottom, _) | (_, LatVal::Bottom) => LatVal::Bottom,
            _ => LatVal::Top,
        },
        IrInst::Phi(_) => {
            let Some(phi_node) = phi else {
                return LatVal::Bottom;
            };
            let mut acc = LatVal::Top;
            for &(pred, op) in &phi_node.operands {
                if exec_edges.contains(&(pred, phi_node.block)) {
                    acc = LatVal::meet(&acc, &lat[op.0 as usize]);
                }
            }
            acc
        }
        _ => LatVal::Bottom,
    }
}

fn sccp_term_targets(term: &Terminator, lat: &[LatVal]) -> Vec<BlockId> {
    match term {
        Terminator::Jump(t) => vec![*t],
        Terminator::Branch {
            cond,
            then_bb,
            else_bb,
            ..
        } => match &lat[cond.0 as usize] {
            LatVal::Top => Vec::new(),
            LatVal::Const(c) => vec![if c.truthy() { *then_bb } else { *else_bb }],
            LatVal::Bottom => term.successors(),
        },
        Terminator::Switch {
            scrut,
            arms,
            default,
            ..
        } => match &lat[scrut.0 as usize] {
            LatVal::Top => Vec::new(),
            LatVal::Const(c) => {
                if let Some(&tgt) = arms.iter().find_map(|(k, tgt)| (*k == *c).then_some(tgt)) {
                    vec![tgt]
                } else if let Some(d) = default {
                    vec![*d]
                } else {
                    Vec::new()
                }
            }
            LatVal::Bottom => term.successors(),
        },
        Terminator::Return { .. } | Terminator::Throw { .. } | Terminator::Unreachable => {
            Vec::new()
        }
    }
}

fn eval_unop(op: UnaryOperator, c: &IrConst) -> Option<IrConst> {
    match op {
        UnaryOperator::LogicalNot => Some(IrConst::Bool(!c.truthy())),
        UnaryOperator::UnaryNegation => c.as_f64().map(|v| IrConst::from_f64(-v)),
        UnaryOperator::UnaryPlus => c.as_f64().map(IrConst::from_f64),
        UnaryOperator::BitwiseNot => c.as_f64().map(|v| IrConst::Int32(!to_int32(v))),
        UnaryOperator::Void => Some(IrConst::Undefined),
        _ => None,
    }
}

fn eval_binop(op: BinaryOperator, l: &IrConst, r: &IrConst) -> Option<IrConst> {
    if let (IrConst::Str(a), IrConst::Str(b)) = (l, r) {
        return match op {
            BinaryOperator::Addition => Some(IrConst::Str(format!("{a}{b}"))),
            BinaryOperator::StrictEquality | BinaryOperator::Equality => {
                Some(IrConst::Bool(a == b))
            }
            BinaryOperator::StrictInequality | BinaryOperator::Inequality => {
                Some(IrConst::Bool(a != b))
            }
            _ => None,
        };
    }
    let a = l.as_f64()?;
    let b = r.as_f64()?;
    if !a.is_finite() || !b.is_finite() {
        return None;
    }
    match op {
        BinaryOperator::Addition => Some(IrConst::from_f64(a + b)),
        BinaryOperator::Subtraction => Some(IrConst::from_f64(a - b)),
        BinaryOperator::Multiplication => Some(IrConst::from_f64(a * b)),
        BinaryOperator::BitwiseAnd => Some(IrConst::Int32(to_int32(a) & to_int32(b))),
        BinaryOperator::BitwiseOR => Some(IrConst::Int32(to_int32(a) | to_int32(b))),
        BinaryOperator::BitwiseXOR => Some(IrConst::Int32(to_int32(a) ^ to_int32(b))),
        BinaryOperator::ShiftLeft => Some(IrConst::Int32(
            to_int32(a).wrapping_shl((to_int32(b) as u32) & 0x1f),
        )),
        BinaryOperator::ShiftRight => Some(IrConst::Int32(
            to_int32(a).wrapping_shr((to_int32(b) as u32) & 0x1f),
        )),
        BinaryOperator::ShiftRightZeroFill => Some(IrConst::from_f64(f64::from(
            (to_int32(a) as u32).wrapping_shr((to_int32(b) as u32) & 0x1f),
        ))),
        BinaryOperator::StrictEquality => Some(IrConst::Bool(l == r)),
        BinaryOperator::StrictInequality => Some(IrConst::Bool(l != r)),
        BinaryOperator::Equality => Some(IrConst::Bool(a == b)),
        BinaryOperator::Inequality => Some(IrConst::Bool(a != b)),
        BinaryOperator::LessThan => Some(IrConst::Bool(a < b)),
        BinaryOperator::LessEqualThan => Some(IrConst::Bool(a <= b)),
        BinaryOperator::GreaterThan => Some(IrConst::Bool(a > b)),
        BinaryOperator::GreaterEqualThan => Some(IrConst::Bool(a >= b)),
        _ => None,
    }
}

/// Aggressive Dead Code Elimination (ADCE) on `IrFunc`.
///
/// Marks side-effecting roots and live terminator operands, propagates backward
/// liveness across SSA instructions and Phi nodes, and eliminates dead pure
/// instructions and phis. Returns the number of newly eliminated nodes.
pub(crate) fn run_adce(ir: &mut IrFunc) -> usize {
    let n_vals = ir.insts.len();
    let mut live = vec![false; n_vals];
    let mut wl: VecDeque<ValueId> = VecDeque::new();

    let mark = |vid: ValueId, live: &mut [bool], wl: &mut VecDeque<ValueId>| {
        if !live[vid.0 as usize] {
            live[vid.0 as usize] = true;
            wl.push_back(vid);
        }
    };

    for (idx, inst) in ir.insts.iter().enumerate() {
        if matches!(
            inst,
            IrInst::EffectStmt(_) | IrInst::StoreLocal(_, _) | IrInst::Call { .. }
        ) {
            mark(ValueId(idx as u32), &mut live, &mut wl);
        }
    }
    for bb in &ir.blocks {
        match &bb.term {
            Terminator::Branch { cond, .. } => mark(*cond, &mut live, &mut wl),
            Terminator::Switch { scrut, .. } => mark(*scrut, &mut live, &mut wl),
            Terminator::Return { val: Some(v), .. } | Terminator::Throw { val: v, .. } => {
                mark(*v, &mut live, &mut wl)
            }
            _ => {}
        }
    }
    for exc in &ir.exc_edges {
        mark(exc.err_val, &mut live, &mut wl);
    }

    while let Some(vid) = wl.pop_front() {
        match &ir.insts[vid.0 as usize] {
            IrInst::BinOp { lhs, rhs, .. } => {
                mark(*lhs, &mut live, &mut wl);
                mark(*rhs, &mut live, &mut wl);
            }
            IrInst::UnOp { arg, .. }
            | IrInst::StoreLocal(_, arg)
            | IrInst::LoadProp { obj: arg, .. } => mark(*arg, &mut live, &mut wl),
            IrInst::Call { args, .. } => {
                for &a in args {
                    mark(a, &mut live, &mut wl);
                }
            }
            IrInst::Phi(pid) => {
                for &(_, op) in &ir.phis[pid.0 as usize].operands {
                    mark(op, &mut live, &mut wl);
                }
            }
            _ => {}
        }
    }

    let mut eliminated = 0usize;
    for (idx, &is_live) in live.iter().enumerate() {
        if !is_live && !ir.inst_dead[idx] {
            ir.inst_dead[idx] = true;
            eliminated += 1;
        }
    }
    for phi in &mut ir.phis {
        if !live[phi.dst.0 as usize] && !phi.dead {
            phi.dead = true;
        }
    }
    for bb in &mut ir.blocks {
        bb.insts
            .retain(|&vid| !ir.inst_dead.get(vid.0 as usize).copied().unwrap_or(false));
    }
    eliminated
}

fn format_ssa_const(c: &IrConst) -> Option<String> {
    match c {
        IrConst::Int32(n) => {
            if *n < 0 {
                Some(format!("({n})"))
            } else {
                Some(n.to_string())
            }
        }
        IrConst::Bool(b) => Some(b.to_string()),
        IrConst::Null => Some("null".to_owned()),
        IrConst::Str(s) if s.len() <= 128 => serde_json::to_string(s).ok(),
        IrConst::NumBits(_) | IrConst::Str(_) | IrConst::Undefined => None,
    }
}

/// Selective per-function SSA SCCP constant propagation pass.
///
/// Lifts obfuscated functions free of `eval`/`with` into Braun SSA, runs
/// Wegman–Zadeck SCCP + ADCE, and replaces provably constant local identifier
/// reads with their literal values.
pub(crate) fn fold_constants(unit: &SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    struct SsaFoldVisitor<'a, 'b> {
        unit: &'b SyntaxUnit<'a, 'b>,
        prior_spans: Vec<(u32, u32)>,
        edits: &'b mut Vec<Edit>,
        stats: &'b mut Stats,
    }

    impl<'a> Visit<'a> for SsaFoldVisitor<'a, '_> {
        fn visit_function(&mut self, func: &Function<'a>, flags: ScopeFlags) {
            if !func.r#async
                && !func.generator
                && let Some(body) = &func.body
                && body.statements.len() <= 200
                && should_lift_function(func, self.unit.semantic)
                && let Some(mut ir) = lift_function(func, self.unit)
            {
                let folded = run_sccp(&mut ir);
                if folded > 0 {
                    let _ = run_adce(&mut ir);
                    if std::env::var_os("DEOBF_DUMP_SSA").is_some() {
                        tracing::debug!("{}", ir.dump_ir());
                    }
                    for (&(start, end), &(vid, sym)) in &ir.read_spans {
                        if ir.untracked_write_syms.contains(&sym) || ir.captured_syms.contains(&sym)
                        {
                            continue;
                        }
                        let span = Span::new(start, end);
                        if overlaps_any(&self.prior_spans, span) {
                            continue;
                        }
                        if let Some(IrInst::Const(c)) = ir.insts.get(vid.0 as usize)
                            && let Some(lit) = format_ssa_const(c)
                        {
                            self.edits.push(Edit::new(start, end, lit));
                            self.stats.constants += 1;
                        }
                    }
                }
            }
            walk::walk_function(self, func, flags);
        }
    }

    let prior_spans = merge_spans(edits);
    let mut visitor = SsaFoldVisitor {
        unit,
        prior_spans,
        edits,
        stats,
    };
    visitor.visit_program(unit.program);
}
