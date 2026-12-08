//! Tier-1 in-place mutable OXC AST simplification pass (`oxc_traverse::Traverse` +
//! `oxc_ast::AstBuilder` + `oxc_codegen`).
//!
//! Runs up to 6 bottom-up mutation rounds inside a single `oxc_allocator::Allocator`
//! and `ReusableTraverseCtx` (keeping live `Scoping` across rounds) before advancing
//! to the remaining text-patch passes, eliminating redundant re-parsing and semantic
//! rebuilds for simple constant/Yoda/De Morgan/member/branch cleanups.

use std::path::Path;

use oxc_allocator::{Allocator, GetAllocator, TakeIn};
use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_parser::Parser;
use oxc_semantic::SemanticBuilder;
use oxc_span::SPAN;
use oxc_syntax::operator::{BinaryOperator, LogicalOperator, UnaryOperator};
use oxc_traverse::{ReusableTraverseCtx, Traverse, TraverseCtx, traverse_mut_with_ctx};

use crate::format::pretty::{PrettyMap, codegen_with_map};
use crate::transform::Stats;
use crate::util::{is_identifier_name, is_js_reserved_word, to_int32};

const MAX_AST_ROUNDS: usize = 6;
const MAX_FOLDED_STRING_LEN: usize = 100_000;
const MAX_SAFE_INT: f64 = 9_007_199_254_740_991.0;

/// Runs in-place Tier-1 AST mutations via `oxc_traverse` and emits updated code +
/// [`PrettyMap`] when at least one mutation occurred.
pub(crate) fn run_tier1(
    source: &str,
    fold: bool,
    prune: bool,
) -> Option<(String, Stats, PrettyMap)> {
    if !fold {
        return None;
    }
    let allocator = Allocator::default();
    let source_type = prism::source_type_for_path(Path::new("module.js"));
    let parsed = Parser::new(&allocator, source, source_type).parse();
    if parsed.fatal_error {
        return None;
    }

    let mut program = parsed.program;
    let initial_sem = SemanticBuilder::new_linter().build(&program);
    let initial_error_count = initial_sem.diagnostics.len();
    let scoping = initial_sem.semantic.into_scoping();
    let mut ctx = ReusableTraverseCtx::new((), scoping, &allocator);

    let mut total_mutations = 0usize;
    let mut stats = Stats::default();
    for _ in 0..MAX_AST_ROUNDS {
        let mut mutator = AstMutator {
            prune,
            mutations: 0,
            stats: Stats::default(),
        };
        traverse_mut_with_ctx(&mut mutator, &mut program, &mut ctx);
        if mutator.mutations == 0 {
            break;
        }
        total_mutations += mutator.mutations;
        stats.merge(mutator.stats);
    }

    if total_mutations == 0 {
        return None;
    }

    let rebuilt = SemanticBuilder::new_linter().build(&program);
    if rebuilt.diagnostics.len() > initial_error_count {
        return None;
    }

    let (code, pretty_map) = codegen_with_map(source, &program, true);
    let map = pretty_map?;
    Some((code, stats, map))
}

struct AstMutator {
    prune: bool,
    mutations: usize,
    stats: Stats,
}

impl<'a> AstMutator {
    fn make_bool(&self, value: bool, ctx: &TraverseCtx<'a, ()>) -> Expression<'a> {
        Expression::new_boolean_literal(SPAN, value, &ctx.ast)
    }

    fn make_number(&self, value: f64, ctx: &TraverseCtx<'a, ()>) -> Option<Expression<'a>> {
        if value.is_nan() || value.is_infinite() || (value == 0.0 && value.is_sign_negative()) {
            return None;
        }
        if value < 0.0 {
            let inner =
                Expression::new_numeric_literal(SPAN, -value, None, NumberBase::Decimal, &ctx.ast);
            Some(Expression::new_unary_expression(
                SPAN,
                UnaryOperator::UnaryNegation,
                inner,
                &ctx.ast,
            ))
        } else {
            Some(Expression::new_numeric_literal(
                SPAN,
                value,
                None,
                NumberBase::Decimal,
                &ctx.ast,
            ))
        }
    }

    fn take_unwrapped(
        &self,
        expr: &mut Expression<'a>,
        ctx: &TraverseCtx<'a, ()>,
    ) -> Expression<'a> {
        let mut cur = expr.take_in(&ctx.ast);
        while let Expression::ParenthesizedExpression(p) = &mut cur {
            cur = p.expression.take_in(&ctx.ast);
        }
        cur
    }

    fn try_fold_unary(&mut self, expr: &mut Expression<'a>, ctx: &TraverseCtx<'a, ()>) -> bool {
        let Expression::UnaryExpression(unary) = expr else {
            return false;
        };
        if unary.operator != UnaryOperator::LogicalNot {
            return false;
        }
        // De Morgan / negation of equality comparisons: `!(a === b)` -> `a !== b`, etc.
        if let Expression::BinaryExpression(bin) = strip_parens_mut(&mut unary.argument)
            && let Some(flipped) = invert_equality_op(bin.operator)
        {
            let left = bin.left.take_in(&ctx.ast);
            let right = bin.right.take_in(&ctx.ast);
            *expr = Expression::new_binary_expression(SPAN, left, flipped, right, &ctx.ast);
            self.mutations += 1;
            self.stats.constants += 1;
            return true;
        }
        // `!lit` on constant primitive literals (`!0 -> true`, `!1 -> false`, etc.)
        if let Some(truthy) = literal_truthy(&unary.argument) {
            *expr = self.make_bool(!truthy, ctx);
            self.mutations += 1;
            self.stats.constants += 1;
            return true;
        }
        false
    }

    fn try_fold_binary(&mut self, expr: &mut Expression<'a>, ctx: &TraverseCtx<'a, ()>) -> bool {
        let Expression::BinaryExpression(bin) = expr else {
            return false;
        };
        let op = bin.operator;

        if let (Some(a), Some(b)) = (literal_num(&bin.left), literal_num(&bin.right)) {
            if let Some(num_res) = eval_numeric_binop(op, a, b)
                && let Some(lit) = self.make_number(num_res, ctx)
            {
                *expr = lit;
                self.mutations += 1;
                self.stats.constants += 1;
                return true;
            }
            if let Some(bool_res) = eval_numeric_cmp(op, a, b) {
                *expr = self.make_bool(bool_res, ctx);
                self.mutations += 1;
                self.stats.constants += 1;
                return true;
            }
        }
        if let (Some(sa), Some(sb)) = (literal_str(&bin.left), literal_str(&bin.right)) {
            match op {
                BinaryOperator::Addition if sa.len() + sb.len() <= MAX_FOLDED_STRING_LEN => {
                    let mut combined = String::with_capacity(sa.len() + sb.len());
                    combined.push_str(sa);
                    combined.push_str(sb);
                    let alloc = ctx.ast.allocator().alloc_str(&combined);
                    *expr = Expression::new_string_literal(SPAN, alloc, None, &ctx.ast);
                    self.mutations += 1;
                    self.stats.strings += 1;
                    return true;
                }
                BinaryOperator::StrictEquality | BinaryOperator::Equality => {
                    *expr = self.make_bool(sa == sb, ctx);
                    self.mutations += 1;
                    self.stats.constants += 1;
                    return true;
                }
                BinaryOperator::StrictInequality | BinaryOperator::Inequality => {
                    *expr = self.make_bool(sa != sb, ctx);
                    self.mutations += 1;
                    self.stats.constants += 1;
                    return true;
                }
                _ => {}
            }
        }
        if let (Some(ba), Some(bb)) = (literal_bool(&bin.left), literal_bool(&bin.right))
            && let Some(res) = match op {
                BinaryOperator::StrictEquality | BinaryOperator::Equality => Some(ba == bb),
                BinaryOperator::StrictInequality | BinaryOperator::Inequality => Some(ba != bb),
                _ => None,
            }
        {
            *expr = self.make_bool(res, ctx);
            self.mutations += 1;
            self.stats.constants += 1;
            return true;
        }
        if matches!(
            op,
            BinaryOperator::StrictEquality | BinaryOperator::StrictInequality
        ) && let (Some(ta), Some(tb)) = (literal_kind(&bin.left), literal_kind(&bin.right))
        {
            let eq = ta == tb && ta == LitKind::Null;
            if ta != tb || ta == LitKind::Null {
                let res = if op == BinaryOperator::StrictEquality {
                    eq
                } else {
                    !eq
                };
                *expr = self.make_bool(res, ctx);
                self.mutations += 1;
                self.stats.constants += 1;
                return true;
            }
        }

        // Yoda normalization: `lit === x` -> `x === lit`
        if matches!(
            op,
            BinaryOperator::StrictEquality
                | BinaryOperator::StrictInequality
                | BinaryOperator::Equality
                | BinaryOperator::Inequality
        ) && literal_kind(&bin.left).is_some()
            && literal_kind(&bin.right).is_none()
            && is_yoda_target(&bin.right)
        {
            let right_expr = bin.right.take_in(&ctx.ast);
            let left_expr = bin.left.take_in(&ctx.ast);
            bin.left = right_expr;
            bin.right = left_expr;
            self.mutations += 1;
            self.stats.constants += 1;
            return true;
        }

        false
    }

    fn try_fold_logical_and_cond(
        &mut self,
        expr: &mut Expression<'a>,
        ctx: &TraverseCtx<'a, ()>,
    ) -> bool {
        match expr {
            Expression::LogicalExpression(log) => {
                let Some(truthy) = literal_truthy(&log.left) else {
                    return false;
                };
                match log.operator {
                    LogicalOperator::And => {
                        *expr = if truthy {
                            self.take_unwrapped(&mut log.right, ctx)
                        } else {
                            self.take_unwrapped(&mut log.left, ctx)
                        };
                        self.mutations += 1;
                        self.stats.branches += 1;
                        true
                    }
                    LogicalOperator::Or => {
                        *expr = if !truthy {
                            self.take_unwrapped(&mut log.right, ctx)
                        } else {
                            self.take_unwrapped(&mut log.left, ctx)
                        };
                        self.mutations += 1;
                        self.stats.branches += 1;
                        true
                    }
                    LogicalOperator::Coalesce => {
                        let is_null = matches!(strip_parens(&log.left), Expression::NullLiteral(_));
                        let non_nullish = matches!(
                            strip_parens(&log.left),
                            Expression::BooleanLiteral(_)
                                | Expression::NumericLiteral(_)
                                | Expression::StringLiteral(_)
                        ) || literal_num(&log.left).is_some();
                        if is_null {
                            *expr = self.take_unwrapped(&mut log.right, ctx);
                            self.mutations += 1;
                            self.stats.branches += 1;
                            true
                        } else if non_nullish {
                            *expr = self.take_unwrapped(&mut log.left, ctx);
                            self.mutations += 1;
                            self.stats.branches += 1;
                            true
                        } else {
                            false
                        }
                    }
                }
            }
            Expression::ConditionalExpression(cond) => {
                let Some(truthy) = literal_truthy(&cond.test) else {
                    return false;
                };
                *expr = if truthy {
                    self.take_unwrapped(&mut cond.consequent, ctx)
                } else {
                    self.take_unwrapped(&mut cond.alternate, ctx)
                };
                self.mutations += 1;
                self.stats.branches += 1;
                true
            }
            _ => false,
        }
    }

    fn try_normalize_computed_member(
        &mut self,
        expr: &mut Expression<'a>,
        ctx: &TraverseCtx<'a, ()>,
    ) -> bool {
        let Expression::ComputedMemberExpression(comp) = expr else {
            return false;
        };
        if comp.optional {
            return false;
        }
        if matches!(strip_parens(&comp.object), Expression::NumericLiteral(_)) {
            return false;
        }
        let Expression::StringLiteral(lit) = strip_parens(&comp.expression) else {
            return false;
        };
        let Some(prop_name) = lit.value.as_str() else {
            return false;
        };
        if !is_identifier_name(prop_name)
            || is_js_reserved_word(prop_name)
            || prop_name == "__proto__"
        {
            return false;
        }
        let alloc_name = ctx.ast.allocator().alloc_str(prop_name);
        let object = comp.object.take_in(&ctx.ast);
        let prop = IdentifierName::new(SPAN, alloc_name, &ctx.ast);
        *expr = Expression::new_static_member_expression(SPAN, object, prop, false, &ctx.ast);
        self.mutations += 1;
        self.stats.accessors += 1;
        true
    }

    fn push_unwrapped_stmt(
        &mut self,
        out: &mut oxc_allocator::Vec<'a, Statement<'a>>,
        mut stmt: Statement<'a>,
        ctx: &TraverseCtx<'a, ()>,
    ) {
        match &mut stmt {
            Statement::EmptyStatement(_) => {}
            Statement::BlockStatement(block) if !has_direct_lexical_decl(&block.body) => {
                let inner =
                    std::mem::replace(&mut block.body, oxc_allocator::Vec::new_in(&ctx.ast));
                for s in inner {
                    if !matches!(s, Statement::EmptyStatement(_)) {
                        out.push(s);
                    }
                }
            }
            _ => out.push(stmt),
        }
    }
}

impl<'a> Traverse<'a, ()> for AstMutator {
    fn exit_expression(&mut self, expr: &mut Expression<'a>, ctx: &mut TraverseCtx<'a, ()>) {
        let _ = ctx.scoping();
        if self.try_fold_unary(expr, ctx) {
            return;
        }
        if self.try_fold_binary(expr, ctx) {
            return;
        }
        if self.try_fold_logical_and_cond(expr, ctx) {
            return;
        }
        let _ = self.try_normalize_computed_member(expr, ctx);
    }

    fn exit_statements(
        &mut self,
        stmts: &mut oxc_allocator::Vec<'a, Statement<'a>>,
        ctx: &mut TraverseCtx<'a, ()>,
    ) {
        if !self.prune || stmts.is_empty() {
            return;
        }

        let mut changed = false;
        for stmt in stmts.iter() {
            if matches!(stmt, Statement::EmptyStatement(_))
                || matches!(stmt, Statement::IfStatement(ifs) if literal_truthy(&ifs.test).is_some())
            {
                changed = true;
                break;
            }
        }
        if !changed {
            return;
        }

        let old = std::mem::replace(stmts, oxc_allocator::Vec::new_in(&ctx.ast));
        for mut stmt in old {
            match &mut stmt {
                Statement::EmptyStatement(_) => {
                    self.mutations += 1;
                    self.stats.branches += 1;
                }
                Statement::IfStatement(ifs) => match literal_truthy(&ifs.test) {
                    Some(true) => {
                        let safe_drop = ifs.alternate.as_ref().is_none_or(|alt| {
                            !contains_hoisted_decl(alt) && !mentions_host_sink(alt)
                        });
                        if safe_drop {
                            let cons = ifs.consequent.take_in(&ctx.ast);
                            self.push_unwrapped_stmt(stmts, cons, ctx);
                            self.mutations += 1;
                            self.stats.branches += 1;
                        } else {
                            stmts.push(stmt);
                        }
                    }
                    Some(false) => {
                        let safe_drop = !contains_hoisted_decl(&ifs.consequent)
                            && !mentions_host_sink(&ifs.consequent);
                        if safe_drop {
                            if let Some(alt) = ifs.alternate.take() {
                                self.push_unwrapped_stmt(stmts, alt, ctx);
                            }
                            self.mutations += 1;
                            self.stats.branches += 1;
                        } else {
                            stmts.push(stmt);
                        }
                    }
                    None => stmts.push(stmt),
                },
                _ => stmts.push(stmt),
            }
        }
    }
}

fn strip_parens<'b, 'a>(mut expr: &'b Expression<'a>) -> &'b Expression<'a> {
    while let Expression::ParenthesizedExpression(p) = expr {
        expr = &p.expression;
    }
    expr
}

fn strip_parens_mut<'b, 'a>(mut expr: &'b mut Expression<'a>) -> &'b mut Expression<'a> {
    while let Expression::ParenthesizedExpression(p) = expr {
        expr = &mut p.expression;
    }
    expr
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LitKind {
    Num,
    Str,
    Bool,
    Null,
}

fn literal_kind(expr: &Expression<'_>) -> Option<LitKind> {
    if literal_num(expr).is_some() {
        return Some(LitKind::Num);
    }
    match strip_parens(expr) {
        Expression::StringLiteral(_) => Some(LitKind::Str),
        Expression::BooleanLiteral(_) => Some(LitKind::Bool),
        Expression::NullLiteral(_) => Some(LitKind::Null),
        _ => None,
    }
}

fn literal_num(expr: &Expression<'_>) -> Option<f64> {
    match strip_parens(expr) {
        Expression::NumericLiteral(n) => Some(n.value),
        Expression::UnaryExpression(u) if u.operator == UnaryOperator::UnaryNegation => {
            match strip_parens(&u.argument) {
                Expression::NumericLiteral(n) => Some(-n.value),
                _ => None,
            }
        }
        _ => None,
    }
}

fn literal_str<'a>(expr: &'a Expression<'a>) -> Option<&'a str> {
    match strip_parens(expr) {
        Expression::StringLiteral(s) => s.value.as_str(),
        _ => None,
    }
}

fn literal_bool(expr: &Expression<'_>) -> Option<bool> {
    match strip_parens(expr) {
        Expression::BooleanLiteral(b) => Some(b.value),
        _ => None,
    }
}

fn literal_truthy(expr: &Expression<'_>) -> Option<bool> {
    match strip_parens(expr) {
        Expression::BooleanLiteral(b) => Some(b.value),
        Expression::NullLiteral(_) => Some(false),
        Expression::StringLiteral(s) => s.value.as_str().map(|v| !v.is_empty()),
        _ => literal_num(expr).map(|v| v != 0.0 && !v.is_nan()),
    }
}

fn is_yoda_target(expr: &Expression<'_>) -> bool {
    matches!(
        strip_parens(expr),
        Expression::Identifier(_) | Expression::StaticMemberExpression(_)
    )
}

fn invert_equality_op(op: BinaryOperator) -> Option<BinaryOperator> {
    match op {
        BinaryOperator::StrictEquality => Some(BinaryOperator::StrictInequality),
        BinaryOperator::StrictInequality => Some(BinaryOperator::StrictEquality),
        BinaryOperator::Equality => Some(BinaryOperator::Inequality),
        BinaryOperator::Inequality => Some(BinaryOperator::Equality),
        _ => None,
    }
}

fn is_safe_exact_int(v: f64) -> bool {
    v.is_finite() && v.fract() == 0.0 && v.abs() <= MAX_SAFE_INT
}

fn eval_numeric_binop(op: BinaryOperator, a: f64, b: f64) -> Option<f64> {
    if !a.is_finite() || !b.is_finite() {
        return None;
    }
    match op {
        BinaryOperator::Addition if is_safe_exact_int(a) && is_safe_exact_int(b) => {
            let res = a + b;
            is_safe_exact_int(res).then_some(res)
        }
        BinaryOperator::Subtraction if is_safe_exact_int(a) && is_safe_exact_int(b) => {
            let res = a - b;
            is_safe_exact_int(res).then_some(res)
        }
        BinaryOperator::Multiplication if is_safe_exact_int(a) && is_safe_exact_int(b) => {
            let res = a * b;
            is_safe_exact_int(res).then_some(res)
        }
        BinaryOperator::BitwiseAnd => Some(f64::from(to_int32(a) & to_int32(b))),
        BinaryOperator::BitwiseOR => Some(f64::from(to_int32(a) | to_int32(b))),
        BinaryOperator::BitwiseXOR => Some(f64::from(to_int32(a) ^ to_int32(b))),
        BinaryOperator::ShiftLeft => {
            let shift = (to_int32(b) as u32) & 0x1f;
            Some(f64::from(to_int32(a).wrapping_shl(shift)))
        }
        BinaryOperator::ShiftRight => {
            let shift = (to_int32(b) as u32) & 0x1f;
            Some(f64::from(to_int32(a).wrapping_shr(shift)))
        }
        BinaryOperator::ShiftRightZeroFill => {
            let shift = (to_int32(b) as u32) & 0x1f;
            Some(f64::from((to_int32(a) as u32).wrapping_shr(shift)))
        }
        _ => None,
    }
}

fn eval_numeric_cmp(op: BinaryOperator, a: f64, b: f64) -> Option<bool> {
    match op {
        BinaryOperator::StrictEquality | BinaryOperator::Equality => Some(a == b),
        BinaryOperator::StrictInequality | BinaryOperator::Inequality => Some(a != b),
        BinaryOperator::LessThan => Some(a < b),
        BinaryOperator::LessEqualThan => Some(a <= b),
        BinaryOperator::GreaterThan => Some(a > b),
        BinaryOperator::GreaterEqualThan => Some(a >= b),
        _ => None,
    }
}

fn has_direct_lexical_decl(stmts: &[Statement<'_>]) -> bool {
    stmts.iter().any(|s| match s {
        Statement::VariableDeclaration(d) => d.kind != VariableDeclarationKind::Var,
        Statement::ClassDeclaration(_) => true,
        _ => false,
    })
}

fn contains_hoisted_decl(stmt: &Statement<'_>) -> bool {
    struct HoistFinder(bool);
    impl<'a> Visit<'a> for HoistFinder {
        fn visit_function(&mut self, _func: &Function<'a>, _flags: oxc_syntax::scope::ScopeFlags) {}
        fn visit_variable_declaration(&mut self, decl: &VariableDeclaration<'a>) {
            if decl.kind == VariableDeclarationKind::Var {
                self.0 = true;
            }
            walk::walk_variable_declaration(self, decl);
        }
        fn visit_statement(&mut self, stmt: &Statement<'a>) {
            if matches!(stmt, Statement::FunctionDeclaration(_)) {
                self.0 = true;
                return;
            }
            walk::walk_statement(self, stmt);
        }
    }
    let mut finder = HoistFinder(false);
    finder.visit_statement(stmt);
    finder.0
}

fn mentions_host_sink(stmt: &Statement<'_>) -> bool {
    struct SinkScan(bool);
    impl<'a> Visit<'a> for SinkScan {
        fn visit_call_expression(&mut self, _: &CallExpression<'a>) {
            self.0 = true;
        }
        fn visit_new_expression(&mut self, _: &NewExpression<'a>) {
            self.0 = true;
        }
        fn visit_import_expression(&mut self, _: &ImportExpression<'a>) {
            self.0 = true;
        }
        fn visit_await_expression(&mut self, _: &AwaitExpression<'a>) {
            self.0 = true;
        }
        fn visit_yield_expression(&mut self, _: &YieldExpression<'a>) {
            self.0 = true;
        }
        fn visit_debugger_statement(&mut self, _: &DebuggerStatement) {
            self.0 = true;
        }
    }
    let mut scan = SinkScan(false);
    scan.visit_statement(stmt);
    scan.0
}
