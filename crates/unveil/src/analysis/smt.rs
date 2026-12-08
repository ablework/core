//! Pure-Rust backward-bounded `QF_BV(32)` SMT opaque-predicate prover backed
//! by `oxiz` (Apache-2.0).
//!
//! Extracts compact pure Int32 comparison/boolean expressions (`<= 40` AST
//! nodes, `<= 4` variables), queries `UNSAT(!P)` or `UNSAT(P)` under a
//! deterministic conflict cap (no wall-clock timeout), and cross-validates
//! every solver result against 24 corner-case and deterministic pseudo-random
//! concrete Int32 probes.

use std::collections::{BTreeMap, BTreeSet};

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::SymbolId;
use oxc_syntax::operator::{BinaryOperator, LogicalOperator, UnaryOperator};
use oxiz::{Solver, SolverResult, TermId, TermManager};
use prism::SyntaxUnit;

use crate::analysis::domain::{AbstractValue, eval_expr_abstract};
use crate::util::{strip_parens, to_int32};

const MAX_SMT_NODES: usize = 40;
const MAX_SMT_VARS: usize = 4;
const MAX_SMT_CONFLICTS: u64 = 16_384;

/// Backend-agnostic predicate prover abstraction.
pub(crate) trait PredicateSolver {
    fn prove_int32_predicate(
        &self,
        expr: &Expression<'_>,
        unit: &SyntaxUnit<'_, '_>,
        int32_syms: &BTreeSet<SymbolId>,
    ) -> Option<bool>;
}

/// Pure-Rust `oxiz` `QF_BV(32)` solver with witness cross-validation.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct OxizBvSolver;

impl PredicateSolver for OxizBvSolver {
    fn prove_int32_predicate(
        &self,
        expr: &Expression<'_>,
        unit: &SyntaxUnit<'_, '_>,
        int32_syms: &BTreeSet<SymbolId>,
    ) -> Option<bool> {
        prove_int32_predicate_smt(expr, unit, int32_syms)
    }
}

#[derive(Debug, Clone)]
enum BvExpr {
    Const(i32),
    Var(usize),
    Neg(Box<BvExpr>),
    Not(Box<BvExpr>),
    Bin {
        op: BvBinOp,
        lhs: Box<BvExpr>,
        rhs: Box<BvExpr>,
    },
}

#[derive(Debug, Clone, Copy)]
enum BvBinOp {
    Add,
    Sub,
    Mul,
    And,
    Or,
    Xor,
    Shl,
    Ashr,
    Lshr,
}

#[derive(Debug, Clone)]
enum BvPred {
    Cmp {
        op: BvCmpOp,
        lhs: BvExpr,
        rhs: BvExpr,
    },
    Not(Box<BvPred>),
    And(Box<BvPred>, Box<BvPred>),
    Or(Box<BvPred>, Box<BvPred>),
}

#[derive(Debug, Clone, Copy)]
enum BvCmpOp {
    Eq,
    Ne,
    Slt,
    Sle,
    Sgt,
    Sge,
}

struct ExtractCtx<'a, 'ast> {
    unit: &'a SyntaxUnit<'a, 'ast>,
    int32_syms: &'a BTreeSet<SymbolId>,
    vars: BTreeMap<String, usize>,
    nodes: usize,
}

impl<'a, 'ast> ExtractCtx<'a, 'ast> {
    fn bump(&mut self) -> Option<()> {
        self.nodes += 1;
        (self.nodes <= MAX_SMT_NODES).then_some(())
    }

    fn var_idx(&mut self, name: &str) -> Option<usize> {
        if let Some(&idx) = self.vars.get(name) {
            return Some(idx);
        }
        if self.vars.len() >= MAX_SMT_VARS {
            return None;
        }
        let idx = self.vars.len();
        self.vars.insert(name.to_owned(), idx);
        Some(idx)
    }

    fn is_i32_safe_arith(&self, expr: &Expression<'_>) -> bool {
        let av: AbstractValue = eval_expr_abstract(expr, self.unit, self.int32_syms);
        av.ty.is_int32()
    }

    fn extract_bv(&mut self, expr: &Expression<'_>) -> Option<BvExpr> {
        self.extract_bv_inner(expr, false)
    }

    fn extract_bv_inner(&mut self, expr: &Expression<'_>, in_i32: bool) -> Option<BvExpr> {
        self.bump()?;
        match strip_parens(expr) {
            Expression::NumericLiteral(n) => {
                if n.value.is_finite()
                    && n.value.fract() == 0.0
                    && n.value >= f64::from(i32::MIN)
                    && n.value <= f64::from(i32::MAX)
                {
                    Some(BvExpr::Const(n.value as i32))
                } else {
                    None
                }
            }
            Expression::Identifier(id) => {
                let sym = id
                    .reference_id
                    .get()
                    .and_then(|r| self.unit.semantic.scoping().get_reference(r).symbol_id())?;
                if !self.int32_syms.contains(&sym) {
                    return None;
                }
                let idx = self.var_idx(id.name.as_str())?;
                Some(BvExpr::Var(idx))
            }
            Expression::UnaryExpression(u) => {
                let inner = self.extract_bv_inner(&u.argument, in_i32)?;
                match u.operator {
                    UnaryOperator::UnaryNegation => {
                        if in_i32 || self.is_i32_safe_arith(expr) {
                            Some(BvExpr::Neg(Box::new(inner)))
                        } else {
                            None
                        }
                    }
                    UnaryOperator::BitwiseNot => Some(BvExpr::Not(Box::new(inner))),
                    _ => None,
                }
            }
            Expression::BinaryExpression(b) => {
                // `expr | 0` coerces Int32 wrapping inside arithmetic subtrees cleanly.
                if b.operator == BinaryOperator::BitwiseOR
                    && matches!(strip_parens(&b.right), Expression::NumericLiteral(n) if n.value == 0.0)
                {
                    return self.extract_bv_inner(&b.left, true);
                }
                let arith_ok = in_i32 || self.is_i32_safe_arith(expr);
                let op = match b.operator {
                    BinaryOperator::BitwiseAnd => BvBinOp::And,
                    BinaryOperator::BitwiseOR => BvBinOp::Or,
                    BinaryOperator::BitwiseXOR => BvBinOp::Xor,
                    BinaryOperator::ShiftLeft => BvBinOp::Shl,
                    BinaryOperator::ShiftRight => BvBinOp::Ashr,
                    BinaryOperator::ShiftRightZeroFill => BvBinOp::Lshr,
                    BinaryOperator::Addition if arith_ok => BvBinOp::Add,
                    BinaryOperator::Subtraction if arith_ok => BvBinOp::Sub,
                    BinaryOperator::Multiplication if arith_ok => BvBinOp::Mul,
                    _ => return None,
                };
                let lhs = self.extract_bv_inner(&b.left, in_i32)?;
                let rhs = self.extract_bv_inner(&b.right, in_i32)?;
                Some(BvExpr::Bin {
                    op,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                })
            }
            _ => None,
        }
    }

    fn extract_pred(&mut self, expr: &Expression<'_>) -> Option<BvPred> {
        self.bump()?;
        match strip_parens(expr) {
            Expression::UnaryExpression(u) if u.operator == UnaryOperator::LogicalNot => {
                Some(BvPred::Not(Box::new(self.extract_pred(&u.argument)?)))
            }
            Expression::LogicalExpression(log) => {
                let l = Box::new(self.extract_pred(&log.left)?);
                let r = Box::new(self.extract_pred(&log.right)?);
                match log.operator {
                    LogicalOperator::And => Some(BvPred::And(l, r)),
                    LogicalOperator::Or => Some(BvPred::Or(l, r)),
                    LogicalOperator::Coalesce => None,
                }
            }
            Expression::BinaryExpression(b) => {
                let op = match b.operator {
                    BinaryOperator::StrictEquality | BinaryOperator::Equality => BvCmpOp::Eq,
                    BinaryOperator::StrictInequality | BinaryOperator::Inequality => BvCmpOp::Ne,
                    BinaryOperator::LessThan => BvCmpOp::Slt,
                    BinaryOperator::LessEqualThan => BvCmpOp::Sle,
                    BinaryOperator::GreaterThan => BvCmpOp::Sgt,
                    BinaryOperator::GreaterEqualThan => BvCmpOp::Sge,
                    _ => return None,
                };
                // Only lift comparison when both sides represent pure Int32 expressions.
                let lhs = self.extract_bv(&b.left)?;
                let rhs = self.extract_bv(&b.right)?;
                Some(BvPred::Cmp { op, lhs, rhs })
            }
            _ => None,
        }
    }
}

fn eval_bv_expr(expr: &BvExpr, env: &[i32]) -> i32 {
    match expr {
        BvExpr::Const(c) => *c,
        BvExpr::Var(idx) => env[*idx],
        BvExpr::Neg(inner) => eval_bv_expr(inner, env).wrapping_neg(),
        BvExpr::Not(inner) => !eval_bv_expr(inner, env),
        BvExpr::Bin { op, lhs, rhs } => {
            let l = eval_bv_expr(lhs, env);
            let r = eval_bv_expr(rhs, env);
            let sh = (r as u32) & 0x1f;
            match op {
                BvBinOp::Add => l.wrapping_add(r),
                BvBinOp::Sub => l.wrapping_sub(r),
                BvBinOp::Mul => l.wrapping_mul(r),
                BvBinOp::And => l & r,
                BvBinOp::Or => l | r,
                BvBinOp::Xor => l ^ r,
                BvBinOp::Shl => l.wrapping_shl(sh),
                BvBinOp::Ashr => l.wrapping_shr(sh),
                BvBinOp::Lshr => to_int32(f64::from((l as u32).wrapping_shr(sh))),
            }
        }
    }
}

fn eval_bv_pred(pred: &BvPred, env: &[i32]) -> bool {
    match pred {
        BvPred::Cmp { op, lhs, rhs } => {
            let l = eval_bv_expr(lhs, env);
            let r = eval_bv_expr(rhs, env);
            match op {
                BvCmpOp::Eq => l == r,
                BvCmpOp::Ne => l != r,
                BvCmpOp::Slt => l < r,
                BvCmpOp::Sle => l <= r,
                BvCmpOp::Sgt => l > r,
                BvCmpOp::Sge => l >= r,
            }
        }
        BvPred::Not(p) => !eval_bv_pred(p, env),
        BvPred::And(a, b) => eval_bv_pred(a, env) && eval_bv_pred(b, env),
        BvPred::Or(a, b) => eval_bv_pred(a, env) || eval_bv_pred(b, env),
    }
}

fn encode_bv_expr(tm: &mut TermManager, vars: &[TermId], expr: &BvExpr) -> TermId {
    match expr {
        BvExpr::Const(c) => tm.mk_bitvec(u64::from(*c as u32), 32),
        BvExpr::Var(idx) => vars[*idx],
        BvExpr::Neg(inner) => {
            let z = tm.mk_bitvec(0u64, 32);
            let t = encode_bv_expr(tm, vars, inner);
            tm.mk_bv_sub(z, t)
        }
        BvExpr::Not(inner) => {
            let t = encode_bv_expr(tm, vars, inner);
            tm.mk_bv_not(t)
        }
        BvExpr::Bin { op, lhs, rhs } => {
            let l = encode_bv_expr(tm, vars, lhs);
            let r = encode_bv_expr(tm, vars, rhs);
            let mask31 = tm.mk_bitvec(31u64, 32);
            match op {
                BvBinOp::Add => tm.mk_bv_add(l, r),
                BvBinOp::Sub => tm.mk_bv_sub(l, r),
                BvBinOp::Mul => tm.mk_bv_mul(l, r),
                BvBinOp::And => tm.mk_bv_and(l, r),
                BvBinOp::Or => tm.mk_bv_or(l, r),
                BvBinOp::Xor => tm.mk_bv_xor(l, r),
                BvBinOp::Shl => {
                    let sh = tm.mk_bv_and(r, mask31);
                    tm.mk_bv_shl(l, sh)
                }
                BvBinOp::Ashr => {
                    let sh = tm.mk_bv_and(r, mask31);
                    tm.mk_bv_ashr(l, sh)
                }
                BvBinOp::Lshr => {
                    let sh = tm.mk_bv_and(r, mask31);
                    tm.mk_bv_lshr(l, sh)
                }
            }
        }
    }
}

fn encode_bv_pred(tm: &mut TermManager, vars: &[TermId], pred: &BvPred) -> TermId {
    match pred {
        BvPred::Cmp { op, lhs, rhs } => {
            let l = encode_bv_expr(tm, vars, lhs);
            let r = encode_bv_expr(tm, vars, rhs);
            match op {
                BvCmpOp::Eq => tm.mk_eq(l, r),
                BvCmpOp::Ne => {
                    let eq = tm.mk_eq(l, r);
                    tm.mk_not(eq)
                }
                BvCmpOp::Slt => tm.mk_bv_slt(l, r),
                BvCmpOp::Sle => tm.mk_bv_sle(l, r),
                BvCmpOp::Sgt => tm.mk_bv_slt(r, l),
                BvCmpOp::Sge => tm.mk_bv_sle(r, l),
            }
        }
        BvPred::Not(p) => {
            let inner = encode_bv_pred(tm, vars, p);
            tm.mk_not(inner)
        }
        BvPred::And(a, b) => {
            let ta = encode_bv_pred(tm, vars, a);
            let tb = encode_bv_pred(tm, vars, b);
            tm.mk_and([ta, tb])
        }
        BvPred::Or(a, b) => {
            let ta = encode_bv_pred(tm, vars, a);
            let tb = encode_bv_pred(tm, vars, b);
            tm.mk_or([ta, tb])
        }
    }
}

fn cross_validate_witnesses(pred: &BvPred, n_vars: usize, expected: bool) -> bool {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_i32 = || -> i32 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 32) as i32
    };
    let corners: [i32; 8] = [0, 1, -1, 2, -2, i32::MIN, i32::MAX, 0x1234_5678];
    let mut env = [0i32; MAX_SMT_VARS];
    for round in 0..24 {
        for slot in &mut env[..n_vars] {
            *slot = if round < corners.len() {
                corners[round]
            } else {
                next_i32()
            };
        }
        if eval_bv_pred(pred, &env[..n_vars]) != expected {
            return false;
        }
    }
    true
}

/// Proves whether an Int32 boolean comparison/connective expression is always
/// `true` (`UNSAT(!P)`) or always `false` (`UNSAT(P)`) under 32-bit bitvector
/// arithmetic, cross-validated by 24 concrete Int32 probes.
pub(crate) fn prove_int32_predicate_smt(
    expr: &Expression<'_>,
    unit: &SyntaxUnit<'_, '_>,
    int32_syms: &BTreeSet<SymbolId>,
) -> Option<bool> {
    let mut ctx = ExtractCtx {
        unit,
        int32_syms,
        vars: BTreeMap::new(),
        nodes: 0,
    };
    let pred = ctx.extract_pred(expr)?;
    let n_vars = ctx.vars.len();
    if n_vars == 0 {
        return None;
    }

    // Fast concrete falsification filter before spending solver time.
    let seed_true = eval_bv_pred(&pred, &[0i32; MAX_SMT_VARS][..n_vars]);
    if !cross_validate_witnesses(&pred, n_vars, seed_true) {
        return None;
    }

    let mut solver = Solver::new();
    solver.set_logic("QF_BV");
    solver.set_conflict_limit(MAX_SMT_CONFLICTS);

    let mut tm = TermManager::new();
    let bv32 = tm.sorts.bitvec(32);
    let mut var_terms = Vec::with_capacity(n_vars);
    for i in 0..n_vars {
        var_terms.push(tm.mk_var(&format!("v{i}"), bv32));
    }

    let p_term = encode_bv_pred(&mut tm, &var_terms, &pred);
    if seed_true {
        // Check UNSAT(!P) => P is a tautology (always true).
        let not_p_term = tm.mk_not(p_term);
        solver.push();
        solver.assert(not_p_term, &mut tm);
        let neg_res = solver.check(&mut tm);
        solver.pop();
        if matches!(neg_res, SolverResult::Unsat) && cross_validate_witnesses(&pred, n_vars, true) {
            return Some(true);
        }
    } else {
        // Check UNSAT(P) => P is a contradiction (always false).
        solver.push();
        solver.assert(p_term, &mut tm);
        let pos_res = solver.check(&mut tm);
        solver.pop();
        if matches!(pos_res, SolverResult::Unsat) && cross_validate_witnesses(&pred, n_vars, false)
        {
            return Some(false);
        }
    }

    None
}

/// Fast syntactic check that `expr` is a boolean comparison/connective referencing
/// at least one symbol known to hold Int32 values, so callers do not spend their
/// per-file SMT budget on unrelated expressions.
pub(crate) fn is_smt_candidate(
    expr: &Expression<'_>,
    unit: &SyntaxUnit<'_, '_>,
    int32_syms: &BTreeSet<SymbolId>,
) -> bool {
    if int32_syms.is_empty() {
        return false;
    }
    let is_pred_shape = match strip_parens(expr) {
        Expression::UnaryExpression(u) => u.operator == UnaryOperator::LogicalNot,
        Expression::LogicalExpression(l) => {
            matches!(l.operator, LogicalOperator::And | LogicalOperator::Or)
        }
        Expression::BinaryExpression(b) => matches!(
            b.operator,
            BinaryOperator::StrictEquality
                | BinaryOperator::Equality
                | BinaryOperator::StrictInequality
                | BinaryOperator::Inequality
                | BinaryOperator::LessThan
                | BinaryOperator::LessEqualThan
                | BinaryOperator::GreaterThan
                | BinaryOperator::GreaterEqualThan
        ),
        _ => false,
    };
    if !is_pred_shape {
        return false;
    }
    struct Finder<'a, 'b> {
        unit: &'b SyntaxUnit<'a, 'b>,
        int32_syms: &'b BTreeSet<SymbolId>,
        count: usize,
        found_int32_var: bool,
    }
    impl<'a> Visit<'a> for Finder<'a, '_> {
        fn visit_expression(&mut self, e: &Expression<'a>) {
            self.count += 1;
            if self.count > MAX_SMT_NODES {
                return;
            }
            if let Expression::Identifier(id) = e
                && let Some(sym) = id
                    .reference_id
                    .get()
                    .and_then(|r| self.unit.semantic.scoping().get_reference(r).symbol_id())
                && self.int32_syms.contains(&sym)
            {
                self.found_int32_var = true;
            }
            walk::walk_expression(self, e);
        }
    }
    let mut finder = Finder {
        unit,
        int32_syms,
        count: 0,
        found_int32_var: false,
    };
    finder.visit_expression(expr);
    finder.found_int32_var && finder.count <= MAX_SMT_NODES
}
