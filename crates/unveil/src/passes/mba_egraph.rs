//! Pure-Rust E-Graph equality saturation engine for Int32 Mixed
//! Boolean-Arithmetic (MBA) simplification powered by `egg` (Willsey et al.,
//! POPL 2021).
//!
//! Handles arbitrary-depth linear AND polynomial/non-linear MBA expressions
//! over up to 4 Int32 variables (including shifts `<<`, `>>`, `>>>`, `Math.imul`,
//! and D-810 single-use temp-chain inlining) with deterministic node/iteration
//! budgets (`1024` nodes, `8` iterations) and 16-vector Int32 witness
//! cross-validation before emitting JavaScript.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use egg::{
    Analysis, CostFunction, DidMerge, EGraph, Extractor, Id, Language, Pattern, RecExpr, Rewrite,
    Runner, Symbol, define_language, merge_option,
};
use oxc_ast::ast::*;
use oxc_semantic::SymbolId;
use oxc_syntax::operator::{BinaryOperator, UnaryOperator};
use prism::SyntaxUnit;

use super::mba::is_always_int32;
use crate::util::strip_parens;

const MAX_NODES: usize = 1024;
const MAX_ITERS: usize = 8;
const MAX_VARS: usize = 4;
const MAX_TEMP_DEPTH: usize = 6;

define_language! {
    enum MbaLang {
        Num(i32),
        "neg" = Neg(Id),
        "~" = Not(Id),
        "+" = Add([Id; 2]),
        "-" = Sub([Id; 2]),
        "*" = Mul([Id; 2]),
        "&" = And([Id; 2]),
        "|" = Or([Id; 2]),
        "^" = Xor([Id; 2]),
        "<<" = Shl([Id; 2]),
        ">>" = Ashr([Id; 2]),
        ">>>" = Lshr([Id; 2]),
        Var(Symbol),
    }
}

#[derive(Default)]
struct MbaAnalysis;

impl Analysis<MbaLang> for MbaAnalysis {
    type Data = Option<i32>;

    fn make(egraph: &mut EGraph<MbaLang, Self>, enode: &MbaLang, _id: Id) -> Self::Data {
        let val = |id: &Id| egraph[*id].data;
        match enode {
            MbaLang::Num(c) => Some(*c),
            MbaLang::Neg(a) => Some(val(a)?.wrapping_neg()),
            MbaLang::Not(a) => Some(!val(a)?),
            MbaLang::Add([a, b]) => Some(val(a)?.wrapping_add(val(b)?)),
            MbaLang::Sub([a, b]) => Some(val(a)?.wrapping_sub(val(b)?)),
            MbaLang::Mul([a, b]) => Some(val(a)?.wrapping_mul(val(b)?)),
            MbaLang::And([a, b]) => Some(val(a)? & val(b)?),
            MbaLang::Or([a, b]) => Some(val(a)? | val(b)?),
            MbaLang::Xor([a, b]) => Some(val(a)? ^ val(b)?),
            MbaLang::Shl([a, b]) => Some(val(a)?.wrapping_shl((val(b)? as u32) & 31)),
            MbaLang::Ashr([a, b]) => Some(val(a)?.wrapping_shr((val(b)? as u32) & 31)),
            MbaLang::Lshr([a, b]) => {
                Some(((val(a)? as u32).wrapping_shr((val(b)? as u32) & 31)) as i32)
            }
            MbaLang::Var(_) => None,
        }
    }

    fn merge(&mut self, to: &mut Self::Data, from: Self::Data) -> DidMerge {
        merge_option(to, from, |_a, _b| DidMerge(false, false))
    }

    fn modify(egraph: &mut EGraph<MbaLang, Self>, id: Id) {
        if let Some(c) = egraph[id].data {
            let added = egraph.add(MbaLang::Num(c));
            egraph.union(id, added);
        }
    }
}

struct MbaCost;

impl CostFunction<MbaLang> for MbaCost {
    type Cost = usize;

    fn cost<C>(&mut self, enode: &MbaLang, mut costs: C) -> Self::Cost
    where
        C: FnMut(Id) -> Self::Cost,
    {
        let op_cost = match enode {
            MbaLang::Num(_) | MbaLang::Var(_) => 1,
            MbaLang::Neg(_) | MbaLang::Not(_) => 2,
            MbaLang::Add(_)
            | MbaLang::Sub(_)
            | MbaLang::And(_)
            | MbaLang::Or(_)
            | MbaLang::Xor(_)
            | MbaLang::Shl(_)
            | MbaLang::Ashr(_)
            | MbaLang::Lshr(_) => 3,
            MbaLang::Mul(_) => 4,
        };
        enode.fold(op_cost, |sum, id| sum.saturating_add(costs(id)))
    }
}

/// Single source of truth for all `egg` Int32 MBA rewrite rules, also consumed
/// by the Alive2/TurboTV-style `oxiz` SMT verification test suite.
pub(crate) const MBA_RULE_SPECS: &[(&str, &str, &str)] = &[
    // Commutativity
    ("comm-add", "(+ ?a ?b)", "(+ ?b ?a)"),
    ("comm-mul", "(* ?a ?b)", "(* ?b ?a)"),
    ("comm-and", "(& ?a ?b)", "(& ?b ?a)"),
    ("comm-or", "(| ?a ?b)", "(| ?b ?a)"),
    ("comm-xor", "(^ ?a ?b)", "(^ ?b ?a)"),
    // Associativity (bidirectional, bounded by runner node budget)
    ("assoc-add-l", "(+ ?a (+ ?b ?c))", "(+ (+ ?a ?b) ?c)"),
    ("assoc-add-r", "(+ (+ ?a ?b) ?c)", "(+ ?a (+ ?b ?c))"),
    ("assoc-mul-l", "(* ?a (* ?b ?c))", "(* (* ?a ?b) ?c)"),
    ("assoc-mul-r", "(* (* ?a ?b) ?c)", "(* ?a (* ?b ?c))"),
    ("assoc-and-l", "(& ?a (& ?b ?c))", "(& (& ?a ?b) ?c)"),
    ("assoc-and-r", "(& (& ?a ?b) ?c)", "(& ?a (& ?b ?c))"),
    ("assoc-or-l", "(| ?a (| ?b ?c))", "(| (| ?a ?b) ?c)"),
    ("assoc-or-r", "(| (| ?a ?b) ?c)", "(| ?a (| ?b ?c))"),
    ("assoc-xor-l", "(^ ?a (^ ?b ?c))", "(^ (^ ?a ?b) ?c)"),
    ("assoc-xor-r", "(^ (^ ?a ?b) ?c)", "(^ ?a (^ ?b ?c))"),
    // Identities & annihilators
    ("add-0", "(+ ?x 0)", "?x"),
    ("sub-0", "(- ?x 0)", "?x"),
    ("sub-zero-l", "(- 0 ?x)", "(neg ?x)"),
    ("sub-self", "(- ?x ?x)", "0"),
    ("mul-0", "(* ?x 0)", "0"),
    ("mul-1", "(* ?x 1)", "?x"),
    ("mul-neg1", "(* ?x -1)", "(neg ?x)"),
    ("and-0", "(& ?x 0)", "0"),
    ("and-all1", "(& ?x -1)", "?x"),
    ("and-self", "(& ?x ?x)", "?x"),
    ("or-0", "(| ?x 0)", "?x"),
    ("or-all1", "(| ?x -1)", "-1"),
    ("or-self", "(| ?x ?x)", "?x"),
    ("xor-0", "(^ ?x 0)", "?x"),
    ("xor-all1", "(^ ?x -1)", "(~ ?x)"),
    ("xor-self", "(^ ?x ?x)", "0"),
    ("shl-0", "(<< ?x 0)", "?x"),
    ("ashr-0", "(>> ?x 0)", "?x"),
    ("lshr-0", "(>>> ?x 0)", "?x"),
    // Involutions & complements
    ("neg-neg", "(neg (neg ?x))", "?x"),
    ("not-not", "(~ (~ ?x))", "?x"),
    ("add-neg", "(+ ?x (neg ?x))", "0"),
    ("add-not", "(+ ?x (~ ?x))", "-1"),
    ("not-plus-one", "(+ (~ ?x) 1)", "(neg ?x)"),
    ("neg-not", "(neg (~ ?x))", "(+ ?x 1)"),
    ("not-neg", "(~ (neg ?x))", "(- ?x 1)"),
    ("and-not", "(& ?x (~ ?x))", "0"),
    ("or-not", "(| ?x (~ ?x))", "-1"),
    ("xor-not", "(^ ?x (~ ?x))", "-1"),
    // De Morgan
    ("demorgan-or", "(~ (& (~ ?x) (~ ?y)))", "(| ?x ?y)"),
    ("demorgan-and", "(~ (| (~ ?x) (~ ?y)))", "(& ?x ?y)"),
    // Absorption & inverse cancellations
    ("absorb-and-or", "(& (| ?u ?v) ?u)", "?u"),
    ("absorb-or-and", "(| (& ?u ?v) ?u)", "?u"),
    ("combine-or-and", "(| (& ?u ?v) (& ?u (~ ?v)))", "?u"),
    ("combine-and-or", "(& (| ?u ?v) (| ?u (~ ?v)))", "?u"),
    ("add-and-not", "(+ (& ?u (~ ?v)) (& ?u ?v))", "?u"),
    ("xor-cancel", "(^ (^ ?u ?v) ?v)", "?u"),
    ("sub-add-cancel", "(- (+ ?u ?v) ?v)", "?u"),
    ("add-sub-cancel", "(+ (- ?u ?v) ?v)", "?u"),
    // Linear & shift MBA identities
    ("mba-or-and-add", "(+ (| ?x ?y) (& ?x ?y))", "(+ ?x ?y)"),
    ("mba-or-and-xor", "(- (| ?x ?y) (& ?x ?y))", "(^ ?x ?y)"),
    (
        "mba-xor-2and-add",
        "(+ (^ ?x ?y) (* 2 (& ?x ?y)))",
        "(+ ?x ?y)",
    ),
    (
        "mba-xor-shl1and-add",
        "(+ (^ ?x ?y) (<< (& ?x ?y) 1))",
        "(+ ?x ?y)",
    ),
    (
        "mba-xor-2notand-sub",
        "(- (^ ?x ?y) (* 2 (& (~ ?x) ?y)))",
        "(- ?x ?y)",
    ),
    (
        "mba-xor-shl1notand-sub",
        "(- (^ ?x ?y) (<< (& (~ ?x) ?y) 1))",
        "(- ?x ?y)",
    ),
    // Factoring & shift-mul bridge for polynomial MBA
    ("factor-add", "(+ (* ?k ?u) (* ?k ?v))", "(* ?k (+ ?u ?v))"),
    ("factor-sub", "(- (* ?k ?u) (* ?k ?v))", "(* ?k (- ?u ?v))"),
    ("shl-1-to-mul2", "(<< ?x 1)", "(* 2 ?x)"),
];

fn mba_rules() -> &'static [Rewrite<MbaLang, MbaAnalysis>] {
    static RULES: OnceLock<Vec<Rewrite<MbaLang, MbaAnalysis>>> = OnceLock::new();
    RULES.get_or_init(|| {
        MBA_RULE_SPECS
            .iter()
            .filter_map(|(name, lhs, rhs)| {
                let l: Pattern<MbaLang> = lhs.parse().ok()?;
                let r: Pattern<MbaLang> = rhs.parse().ok()?;
                Rewrite::new(*name, l, r).ok()
            })
            .collect()
    })
}

#[derive(Debug, Clone)]
enum MbaExpr {
    Const(i32),
    Var(u8),
    Neg(Box<MbaExpr>),
    Not(Box<MbaExpr>),
    Add(Box<MbaExpr>, Box<MbaExpr>),
    Sub(Box<MbaExpr>, Box<MbaExpr>),
    Mul(Box<MbaExpr>, Box<MbaExpr>),
    And(Box<MbaExpr>, Box<MbaExpr>),
    Or(Box<MbaExpr>, Box<MbaExpr>),
    Xor(Box<MbaExpr>, Box<MbaExpr>),
    Shl(Box<MbaExpr>, Box<MbaExpr>),
    Ashr(Box<MbaExpr>, Box<MbaExpr>),
    Lshr(Box<MbaExpr>, Box<MbaExpr>),
}

impl MbaExpr {
    fn cost(&self) -> usize {
        match self {
            Self::Const(_) | Self::Var(_) => 1,
            Self::Neg(a) | Self::Not(a) => 2 + a.cost(),
            Self::Add(a, b)
            | Self::Sub(a, b)
            | Self::And(a, b)
            | Self::Or(a, b)
            | Self::Xor(a, b)
            | Self::Shl(a, b)
            | Self::Ashr(a, b)
            | Self::Lshr(a, b) => 3 + a.cost() + b.cost(),
            Self::Mul(a, b) => 4 + a.cost() + b.cost(),
        }
    }

    fn eval(&self, env: &[i32]) -> i32 {
        match self {
            Self::Const(c) => *c,
            Self::Var(i) => env[*i as usize],
            Self::Neg(a) => a.eval(env).wrapping_neg(),
            Self::Not(a) => !a.eval(env),
            Self::Add(a, b) => a.eval(env).wrapping_add(b.eval(env)),
            Self::Sub(a, b) => a.eval(env).wrapping_sub(b.eval(env)),
            Self::Mul(a, b) => a.eval(env).wrapping_mul(b.eval(env)),
            Self::And(a, b) => a.eval(env) & b.eval(env),
            Self::Or(a, b) => a.eval(env) | b.eval(env),
            Self::Xor(a, b) => a.eval(env) ^ b.eval(env),
            Self::Shl(a, b) => a.eval(env).wrapping_shl((b.eval(env) as u32) & 31),
            Self::Ashr(a, b) => a.eval(env).wrapping_shr((b.eval(env) as u32) & 31),
            Self::Lshr(a, b) => {
                ((a.eval(env) as u32).wrapping_shr((b.eval(env) as u32) & 31)) as i32
            }
        }
    }

    fn push_to_recexpr(&self, out: &mut RecExpr<MbaLang>) -> Id {
        let node = match self {
            Self::Const(c) => MbaLang::Num(*c),
            Self::Var(v) => MbaLang::Var(Symbol::from(format!("v{v}"))),
            Self::Neg(a) => MbaLang::Neg(a.push_to_recexpr(out)),
            Self::Not(a) => MbaLang::Not(a.push_to_recexpr(out)),
            Self::Add(a, b) => MbaLang::Add([a.push_to_recexpr(out), b.push_to_recexpr(out)]),
            Self::Sub(a, b) => MbaLang::Sub([a.push_to_recexpr(out), b.push_to_recexpr(out)]),
            Self::Mul(a, b) => MbaLang::Mul([a.push_to_recexpr(out), b.push_to_recexpr(out)]),
            Self::And(a, b) => MbaLang::And([a.push_to_recexpr(out), b.push_to_recexpr(out)]),
            Self::Or(a, b) => MbaLang::Or([a.push_to_recexpr(out), b.push_to_recexpr(out)]),
            Self::Xor(a, b) => MbaLang::Xor([a.push_to_recexpr(out), b.push_to_recexpr(out)]),
            Self::Shl(a, b) => MbaLang::Shl([a.push_to_recexpr(out), b.push_to_recexpr(out)]),
            Self::Ashr(a, b) => MbaLang::Ashr([a.push_to_recexpr(out), b.push_to_recexpr(out)]),
            Self::Lshr(a, b) => MbaLang::Lshr([a.push_to_recexpr(out), b.push_to_recexpr(out)]),
        };
        out.add(node)
    }

    fn from_recexpr(expr: &RecExpr<MbaLang>, id: Id, depth: usize) -> Option<Self> {
        if depth > 64 {
            return None;
        }
        let d = depth + 1;
        Some(match &expr[id] {
            MbaLang::Num(c) => Self::Const(*c),
            MbaLang::Var(sym) => {
                let idx = sym.as_str().strip_prefix('v')?.parse::<u8>().ok()?;
                Self::Var(idx)
            }
            MbaLang::Neg(a) => Self::Neg(Box::new(Self::from_recexpr(expr, *a, d)?)),
            MbaLang::Not(a) => Self::Not(Box::new(Self::from_recexpr(expr, *a, d)?)),
            MbaLang::Add([a, b]) => Self::Add(
                Box::new(Self::from_recexpr(expr, *a, d)?),
                Box::new(Self::from_recexpr(expr, *b, d)?),
            ),
            MbaLang::Sub([a, b]) => Self::Sub(
                Box::new(Self::from_recexpr(expr, *a, d)?),
                Box::new(Self::from_recexpr(expr, *b, d)?),
            ),
            MbaLang::Mul([a, b]) => Self::Mul(
                Box::new(Self::from_recexpr(expr, *a, d)?),
                Box::new(Self::from_recexpr(expr, *b, d)?),
            ),
            MbaLang::And([a, b]) => Self::And(
                Box::new(Self::from_recexpr(expr, *a, d)?),
                Box::new(Self::from_recexpr(expr, *b, d)?),
            ),
            MbaLang::Or([a, b]) => Self::Or(
                Box::new(Self::from_recexpr(expr, *a, d)?),
                Box::new(Self::from_recexpr(expr, *b, d)?),
            ),
            MbaLang::Xor([a, b]) => Self::Xor(
                Box::new(Self::from_recexpr(expr, *a, d)?),
                Box::new(Self::from_recexpr(expr, *b, d)?),
            ),
            MbaLang::Shl([a, b]) => Self::Shl(
                Box::new(Self::from_recexpr(expr, *a, d)?),
                Box::new(Self::from_recexpr(expr, *b, d)?),
            ),
            MbaLang::Ashr([a, b]) => Self::Ashr(
                Box::new(Self::from_recexpr(expr, *a, d)?),
                Box::new(Self::from_recexpr(expr, *b, d)?),
            ),
            MbaLang::Lshr([a, b]) => Self::Lshr(
                Box::new(Self::from_recexpr(expr, *a, d)?),
                Box::new(Self::from_recexpr(expr, *b, d)?),
            ),
        })
    }

    fn render_inner(&self, vars: &[String]) -> String {
        match self {
            Self::Const(c) => c.to_string(),
            Self::Var(i) => vars[*i as usize].clone(),
            Self::Neg(a) => format!("(-{})", a.render_inner(vars)),
            Self::Not(a) => format!("(~{})", a.render_inner(vars)),
            Self::Add(a, b) => format!("({} + {})", a.render_inner(vars), b.render_inner(vars)),
            Self::Sub(a, b) => format!("({} - {})", a.render_inner(vars), b.render_inner(vars)),
            Self::Mul(a, b) => match (a.as_ref(), b.as_ref()) {
                (Self::Const(k), other) | (other, Self::Const(k))
                    if k.unsigned_abs() <= (1 << 20) =>
                {
                    format!("({k} * {})", other.render_inner(vars))
                }
                _ => format!(
                    "Math.imul({}, {})",
                    a.render_inner(vars),
                    b.render_inner(vars)
                ),
            },
            Self::And(a, b) => format!("({} & {})", a.render_inner(vars), b.render_inner(vars)),
            Self::Or(a, b) => format!("({} | {})", a.render_inner(vars), b.render_inner(vars)),
            Self::Xor(a, b) => format!("({} ^ {})", a.render_inner(vars), b.render_inner(vars)),
            Self::Shl(a, b) => format!("({} << {})", a.render_inner(vars), b.render_inner(vars)),
            Self::Ashr(a, b) => format!("({} >> {})", a.render_inner(vars), b.render_inner(vars)),
            Self::Lshr(a, b) => format!("({} >>> {})", a.render_inner(vars), b.render_inner(vars)),
        }
    }

    fn render_top(&self, vars: &[String]) -> String {
        match self {
            Self::Const(c) => c.to_string(),
            Self::Var(i) => format!("({} | 0)", vars[*i as usize]),
            Self::Not(_)
            | Self::And(_, _)
            | Self::Or(_, _)
            | Self::Xor(_, _)
            | Self::Shl(_, _)
            | Self::Ashr(_, _) => self.render_inner(vars),
            Self::Mul(a, b)
                if !matches!(a.as_ref(), Self::Const(k) if k.unsigned_abs() <= (1 << 20))
                    && !matches!(b.as_ref(), Self::Const(k) if k.unsigned_abs() <= (1 << 20)) =>
            {
                self.render_inner(vars)
            }
            _ => format!("({} | 0)", self.render_inner(vars)),
        }
    }
}

fn parse_mba<'a>(
    expr: &Expression<'a>,
    unit: &SyntaxUnit<'_, '_>,
    int32_syms: &BTreeSet<SymbolId>,
    temp_inits: &BTreeMap<SymbolId, &Expression<'a>>,
    vars: &mut Vec<String>,
    depth: usize,
) -> Option<MbaExpr> {
    match strip_parens(expr) {
        Expression::NumericLiteral(n)
            if n.value.is_finite()
                && n.value.fract() == 0.0
                && n.value >= f64::from(i32::MIN)
                && n.value <= f64::from(i32::MAX) =>
        {
            Some(MbaExpr::Const(n.value as i32))
        }
        Expression::Identifier(id) => {
            let sym = id
                .reference_id
                .get()
                .and_then(|r| unit.semantic.scoping().get_reference(r).symbol_id());
            if let Some(sym) = sym
                && depth < MAX_TEMP_DEPTH
                && let Some(init) = temp_inits.get(&sym)
            {
                return parse_mba(init, unit, int32_syms, temp_inits, vars, depth + 1);
            }
            if !is_always_int32(expr, unit, int32_syms) {
                return None;
            }
            let name = id.name.as_str();
            if let Some(pos) = vars.iter().position(|v| v == name) {
                Some(MbaExpr::Var(pos as u8))
            } else if vars.len() < MAX_VARS {
                vars.push(name.to_owned());
                Some(MbaExpr::Var((vars.len() - 1) as u8))
            } else {
                None
            }
        }
        Expression::UnaryExpression(u) => match u.operator {
            UnaryOperator::UnaryNegation => Some(MbaExpr::Neg(Box::new(parse_mba(
                &u.argument,
                unit,
                int32_syms,
                temp_inits,
                vars,
                depth,
            )?))),
            UnaryOperator::BitwiseNot => Some(MbaExpr::Not(Box::new(parse_mba(
                &u.argument,
                unit,
                int32_syms,
                temp_inits,
                vars,
                depth,
            )?))),
            _ => None,
        },
        Expression::BinaryExpression(b) => {
            if b.operator == BinaryOperator::BitwiseOR
                && matches!(strip_parens(&b.right), Expression::NumericLiteral(n) if n.value == 0.0)
            {
                return parse_mba(&b.left, unit, int32_syms, temp_inits, vars, depth);
            }
            let l = parse_mba(&b.left, unit, int32_syms, temp_inits, vars, depth)?;
            let r = parse_mba(&b.right, unit, int32_syms, temp_inits, vars, depth)?;
            match b.operator {
                BinaryOperator::Addition => Some(MbaExpr::Add(Box::new(l), Box::new(r))),
                BinaryOperator::Subtraction => Some(MbaExpr::Sub(Box::new(l), Box::new(r))),
                BinaryOperator::Multiplication => Some(MbaExpr::Mul(Box::new(l), Box::new(r))),
                BinaryOperator::BitwiseAnd => Some(MbaExpr::And(Box::new(l), Box::new(r))),
                BinaryOperator::BitwiseOR => Some(MbaExpr::Or(Box::new(l), Box::new(r))),
                BinaryOperator::BitwiseXOR => Some(MbaExpr::Xor(Box::new(l), Box::new(r))),
                BinaryOperator::ShiftLeft => Some(MbaExpr::Shl(Box::new(l), Box::new(r))),
                BinaryOperator::ShiftRight => Some(MbaExpr::Ashr(Box::new(l), Box::new(r))),
                BinaryOperator::ShiftRightZeroFill => Some(MbaExpr::Lshr(Box::new(l), Box::new(r))),
                _ => None,
            }
        }
        Expression::CallExpression(call)
            if call.arguments.len() == 2
                && matches!(
                    strip_parens(&call.callee),
                    Expression::StaticMemberExpression(m)
                        if m.property.name.as_str() == "imul"
                            && matches!(strip_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == "Math")
                ) =>
        {
            let a = parse_mba(
                call.arguments[0].as_expression()?,
                unit,
                int32_syms,
                temp_inits,
                vars,
                depth,
            )?;
            let b = parse_mba(
                call.arguments[1].as_expression()?,
                unit,
                int32_syms,
                temp_inits,
                vars,
                depth,
            )?;
            Some(MbaExpr::Mul(Box::new(a), Box::new(b)))
        }
        _ => None,
    }
}

/// Simplifies an Int32 expression (valid under enclosing `| 0`) using bounded
/// `egg` equality saturation, double-checked with 16-vector Int32 witnesses.
pub(crate) fn simplify<'a>(
    expr: &Expression<'a>,
    unit: &SyntaxUnit<'_, '_>,
    int32_syms: &BTreeSet<SymbolId>,
    temp_inits: &BTreeMap<SymbolId, &Expression<'a>>,
) -> Option<String> {
    let mut vars = Vec::new();
    let orig = parse_mba(expr, unit, int32_syms, temp_inits, &mut vars, 0)?;
    let orig_cost = orig.cost();
    if orig_cost < 8 {
        return None;
    }

    let mut rec = RecExpr::default();
    let root = orig.push_to_recexpr(&mut rec);

    let runner = Runner::<MbaLang, MbaAnalysis>::default()
        .with_node_limit(MAX_NODES)
        .with_iter_limit(MAX_ITERS)
        .with_expr(&rec)
        .run(mba_rules());

    let extractor = Extractor::new(&runner.egraph, MbaCost);
    let (new_cost, best_rec) = extractor.find_best(runner.roots[0]);
    let _ = root;
    let best_root = Id::from(best_rec.as_ref().len().checked_sub(1)?);
    let simplified = MbaExpr::from_recexpr(&best_rec, best_root, 0)?;
    if new_cost >= orig_cost {
        return None;
    }

    // 16-vector Int32 translation validation across up to 4 variables.
    const SEEDS: [[i32; 4]; 16] = [
        [0, 0, 0, 0],
        [-1, -1, -1, -1],
        [1, 0, -1, 2],
        [0, 1, 2, -1],
        [i32::MIN, i32::MAX, 0, -1],
        [i32::MAX, i32::MIN, -1, 1],
        [0x5555_5555, -0x5555_5556, 0x0f0f_0f0f, -0x0f0f_0f10],
        [0x1234_5678, 0x2345_6789, 0x3456_789a, 0x4567_89ab],
        [13, 29, 47, 97],
        [-13, -29, 47, -97],
        [1 << 30, 1 << 29, 1 << 15, 1 << 7],
        [-2, 3, -5, 7],
        [0x7fff_ffff, 0x7fff_fffe, -0x8000_0000, -0x7fff_ffff],
        [42, 0, 42, -42],
        [0x00ff_00ff, 0x0f0f_0f0f, 0x3333_3333, 0x5555_5555],
        [-1, 1, i32::MIN, 0x0102_0304],
    ];
    for vec in &SEEDS {
        let env = &vec[..vars.len()];
        if orig.eval(env) != simplified.eval(env) {
            return None;
        }
    }

    Some(simplified.render_top(&vars))
}
