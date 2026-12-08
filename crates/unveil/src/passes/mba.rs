//! Int32-sound Mixed Boolean-Arithmetic (MBA) simplifier and lightweight
//! 4-domain opaque predicate prover (type, parity/mod-2, sign/range, and
//! pure-reflexive equality).
//!
//! JavaScript's `+`, `-`, `*` operate on IEEE-754 `f64` (and `+` concatenates
//! strings), whereas bitwise ops (`&`, `|`, `^`, `~`, `<<`, `>>`, `>>>`)
//! coerce operands with `ToInt32`. Every MBA rewrite here strictly verifies
//! either `Int32` provenance on both operands OR an enclosing `| 0` / `>>> 0`
//! coercion so float/string semantics are never altered.

use std::collections::{BTreeMap, BTreeSet};

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::SymbolId;
use oxc_span::GetSpan;
use oxc_syntax::operator::{BinaryOperator, LogicalOperator, UnaryOperator};
use oxc_syntax::scope::ScopeId;

use crate::analysis::domain::prove_predicate_abstract;
use crate::analysis::smt::{OxizBvSolver, PredicateSolver, is_smt_candidate};
use crate::edits::Edit;
use crate::transform::Stats;
use prism::SyntaxUnit;

const MAX_SMT_QUERIES_PER_FILE: usize = 8;
const MAX_TEMP_CHAIN_DEPTH: usize = 6;
const MAX_TEMP_AST_NODES: usize = 32;
const MAX_SIMBA_VARS: usize = 4;

pub fn run(unit: &SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    // Fast skip: only traverse when the file has bitwise, modulo, typeof, or imul ops.
    let src = unit.source;
    if !src.contains('&')
        && !src.contains('|')
        && !src.contains('^')
        && !src.contains('~')
        && !src.contains('%')
        && !src.contains("typeof")
        && !src.contains("imul")
    {
        return;
    }

    let int32_syms = collect_int32_symbols(unit);
    let temp_inits = collect_single_use_int32_temps(unit, &int32_syms);
    let mut visitor = MbaVisitor {
        unit,
        int32_syms: &int32_syms,
        temp_inits: &temp_inits,
        smt_queries: 0,
        edits,
        stats,
    };
    visitor.visit_program(unit.program);
}

/// Finds `SymbolId`s initialized with an Int32 expression (e.g. `x | 0`,
/// `x & 255`, `~x`, `Math.imul(a, b)`, or small integer literal) and never
/// reassigned, iterating a small fixpoint so chained temps are recognized.
pub(crate) fn collect_int32_symbols(unit: &SyntaxUnit<'_, '_>) -> BTreeSet<SymbolId> {
    let mut syms = BTreeSet::new();
    for _ in 0..4 {
        let before = syms.len();
        let mut scan = Int32DeclScan {
            unit,
            syms: &mut syms,
        };
        scan.visit_program(unit.program);
        if syms.len() == before {
            break;
        }
    }
    syms
}

struct Int32DeclScan<'a, 'b> {
    unit: &'b SyntaxUnit<'a, 'b>,
    syms: &'b mut BTreeSet<SymbolId>,
}

impl<'a> Visit<'a> for Int32DeclScan<'a, '_> {
    fn visit_variable_declarator(&mut self, decl: &VariableDeclarator<'a>) {
        if let BindingPattern::BindingIdentifier(id) = &decl.id
            && let Some(sym) = id.symbol_id.get()
            && let Some(init) = &decl.init
            && !self
                .unit
                .semantic
                .scoping()
                .get_resolved_references(sym)
                .any(|r| r.is_write())
            && is_always_int32(init, self.unit, self.syms)
        {
            self.syms.insert(sym);
        }
        walk::walk_variable_declarator(self, decl);
    }
}

fn strip_parens<'a>(mut expr: &'a Expression<'a>) -> &'a Expression<'a> {
    while let Expression::ParenthesizedExpression(p) = expr {
        expr = &p.expression;
    }
    expr
}

pub(crate) fn is_always_int32(
    expr: &Expression<'_>,
    unit: &SyntaxUnit<'_, '_>,
    int32_syms: &BTreeSet<SymbolId>,
) -> bool {
    match strip_parens(expr) {
        Expression::NumericLiteral(n) => {
            n.value.is_finite()
                && n.value.fract() == 0.0
                && n.value >= f64::from(i32::MIN)
                && n.value <= f64::from(i32::MAX)
        }
        Expression::Identifier(id) => id
            .reference_id
            .get()
            .and_then(|r| unit.semantic.scoping().get_reference(r).symbol_id())
            .is_some_and(|s| int32_syms.contains(&s)),
        Expression::UnaryExpression(u) => u.operator == UnaryOperator::BitwiseNot,
        Expression::BinaryExpression(b) => matches!(
            b.operator,
            BinaryOperator::BitwiseAnd
                | BinaryOperator::BitwiseOR
                | BinaryOperator::BitwiseXOR
                | BinaryOperator::ShiftLeft
                | BinaryOperator::ShiftRight
        ),
        Expression::CallExpression(call)
            if call.arguments.len() == 2
                && matches!(
                    strip_parens(&call.callee),
                    Expression::StaticMemberExpression(m)
                        if m.property.name.as_str() == "imul"
                            && matches!(strip_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == "Math")
                ) =>
        {
            true
        }
        _ => false,
    }
}

/// Collects D-810 single-use immutable Int32/exact-arithmetic temporary
/// declarations whose RHS is a pure arithmetic/bitwise AST tree of `<= 32`
/// nodes and whose captured identifiers are never shadowed at the single read site.
fn collect_single_use_int32_temps<'a, 'sem>(
    unit: &SyntaxUnit<'a, 'sem>,
    int32_syms: &BTreeSet<SymbolId>,
) -> BTreeMap<SymbolId, &'sem Expression<'a>> {
    let mut out: BTreeMap<SymbolId, &'sem Expression<'a>> = BTreeMap::new();
    let scoping = unit.semantic.scoping();
    let mut candidates: Vec<(SymbolId, &'sem Expression<'a>, ScopeId)> = Vec::new();
    for sym in scoping.symbol_ids() {
        let decl_node = scoping.symbol_declaration(sym);
        let oxc_ast::AstKind::VariableDeclarator(decl) =
            unit.semantic.nodes().get_node(decl_node).kind()
        else {
            continue;
        };
        let Some(init) = decl.init.as_ref() else {
            continue;
        };
        let mut refs = scoping.get_resolved_references(sym);
        if let Some(read_ref) = refs.next()
            && !read_ref.is_write()
            && refs.next().is_none()
        {
            candidates.push((sym, init, read_ref.scope_id()));
        }
    }
    for _ in 0..3 {
        let before = out.len();
        for &(sym, init, use_scope) in &candidates {
            if !out.contains_key(&sym)
                && is_pure_mba_temp_init(init, unit, int32_syms, &out, use_scope)
            {
                out.insert(sym, init);
            }
        }
        if out.len() == before {
            break;
        }
    }
    out
}

fn small_int_const(expr: &Expression<'_>) -> Option<i32> {
    match strip_parens(expr) {
        Expression::NumericLiteral(n)
            if n.value.is_finite() && n.value.fract() == 0.0 && n.value.abs() <= 65536.0 =>
        {
            Some(n.value as i32)
        }
        Expression::UnaryExpression(u) if u.operator == UnaryOperator::UnaryNegation => {
            small_int_const(&u.argument).map(i32::wrapping_neg)
        }
        _ => None,
    }
}

fn is_pure_mba_temp_init<'a>(
    expr: &Expression<'a>,
    unit: &SyntaxUnit<'_, '_>,
    int32_syms: &BTreeSet<SymbolId>,
    temp_inits: &BTreeMap<SymbolId, &Expression<'a>>,
    use_scope: ScopeId,
) -> bool {
    struct Checker<'a, 'u> {
        unit: &'u SyntaxUnit<'a, 'u>,
        int32_syms: &'u BTreeSet<SymbolId>,
        temp_inits: &'u BTreeMap<SymbolId, &'u Expression<'a>>,
        use_scope: ScopeId,
        nodes: usize,
        ok: bool,
    }
    impl<'a> Visit<'a> for Checker<'a, '_> {
        fn visit_expression(&mut self, e: &Expression<'a>) {
            if !self.ok {
                return;
            }
            self.nodes += 1;
            if self.nodes > MAX_TEMP_AST_NODES {
                self.ok = false;
                return;
            }
            match e {
                Expression::ParenthesizedExpression(p) => {
                    self.visit_expression(&p.expression);
                }
                Expression::NumericLiteral(n) => {
                    if !(n.value.is_finite()
                        && n.value.fract() == 0.0
                        && n.value >= f64::from(i32::MIN)
                        && n.value <= f64::from(i32::MAX))
                    {
                        self.ok = false;
                    }
                }
                Expression::Identifier(id) => {
                    let scoping = self.unit.semantic.scoping();
                    let Some(sym) = id
                        .reference_id
                        .get()
                        .and_then(|r| scoping.get_reference(r).symbol_id())
                    else {
                        self.ok = false;
                        return;
                    };
                    if !self.int32_syms.contains(&sym) && !self.temp_inits.contains_key(&sym) {
                        self.ok = false;
                        return;
                    }
                    // Capture safety: verify that looking up `id.name` from `use_scope`
                    // reaches the exact same `SymbolId` (no intervening shadow).
                    if scoping.find_binding(self.use_scope, id.name) != Some(sym) {
                        self.ok = false;
                    }
                }
                Expression::UnaryExpression(u)
                    if matches!(
                        u.operator,
                        UnaryOperator::UnaryNegation | UnaryOperator::BitwiseNot
                    ) =>
                {
                    self.visit_expression(&u.argument);
                }
                Expression::BinaryExpression(b) if b.operator == BinaryOperator::Multiplication => {
                    if small_int_const(&b.left).is_none() && small_int_const(&b.right).is_none() {
                        self.ok = false;
                        return;
                    }
                    self.visit_expression(&b.left);
                    self.visit_expression(&b.right);
                }
                Expression::BinaryExpression(b)
                    if matches!(
                        b.operator,
                        BinaryOperator::Addition
                            | BinaryOperator::Subtraction
                            | BinaryOperator::BitwiseAnd
                            | BinaryOperator::BitwiseOR
                            | BinaryOperator::BitwiseXOR
                            | BinaryOperator::ShiftLeft
                            | BinaryOperator::ShiftRight
                            | BinaryOperator::ShiftRightZeroFill
                    ) =>
                {
                    self.visit_expression(&b.left);
                    self.visit_expression(&b.right);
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
                    if let (Some(a), Some(b)) = (
                        call.arguments[0].as_expression(),
                        call.arguments[1].as_expression(),
                    ) {
                        self.visit_expression(a);
                        self.visit_expression(b);
                    } else {
                        self.ok = false;
                    }
                }
                _ => self.ok = false,
            }
        }
    }
    let mut checker = Checker {
        unit,
        int32_syms,
        temp_inits,
        use_scope,
        nodes: 0,
        ok: true,
    };
    checker.visit_expression(expr);
    checker.ok
}

fn is_pure_side_effect_free(expr: &Expression<'_>) -> bool {
    match strip_parens(expr) {
        Expression::Identifier(_)
        | Expression::NumericLiteral(_)
        | Expression::StringLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_) => true,
        Expression::UnaryExpression(u) => {
            u.operator != UnaryOperator::Delete && is_pure_side_effect_free(&u.argument)
        }
        Expression::BinaryExpression(b) => {
            is_pure_side_effect_free(&b.left) && is_pure_side_effect_free(&b.right)
        }
        Expression::LogicalExpression(l) => {
            is_pure_side_effect_free(&l.left) && is_pure_side_effect_free(&l.right)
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
            call.arguments[0]
                .as_expression()
                .is_some_and(is_pure_side_effect_free)
                && call.arguments[1]
                    .as_expression()
                    .is_some_and(is_pure_side_effect_free)
        }
        _ => false,
    }
}

/// Normalized source equality for pure expressions (ignoring whitespace & outer parens).
fn pure_expr_eq(a: &Expression<'_>, b: &Expression<'_>, src: &str) -> bool {
    if !is_pure_side_effect_free(a) || !is_pure_side_effect_free(b) {
        return false;
    }
    let sa = crate::util::slice(src, strip_parens(a).span());
    let sb = crate::util::slice(src, strip_parens(b).span());
    let na: String = sa.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let nb: String = sb.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    na == nb
}

fn is_num_lit(expr: &Expression<'_>, target: f64) -> bool {
    matches!(strip_parens(expr), Expression::NumericLiteral(n) if n.value == target)
}

struct MbaVisitor<'a, 'sem, 'r> {
    unit: &'r SyntaxUnit<'a, 'sem>,
    int32_syms: &'r BTreeSet<SymbolId>,
    temp_inits: &'r BTreeMap<SymbolId, &'sem Expression<'a>>,
    smt_queries: usize,
    edits: &'r mut Vec<Edit>,
    stats: &'r mut Stats,
}

impl<'a> MbaVisitor<'a, '_, '_> {
    fn slice(&self, expr: &Expression<'a>) -> &'a str {
        crate::util::slice(self.unit.source, strip_parens(expr).span()).trim()
    }

    fn int32_operand(&self, expr: &Expression<'a>) -> String {
        let s = self.slice(expr);
        if is_always_int32(expr, self.unit, self.int32_syms) {
            s.to_owned()
        } else {
            format!("({s} | 0)")
        }
    }

    /// Tries to simplify a linear MBA expression `inner` assuming Int32 wrapping
    /// semantics (either because the outer context is `| 0` or both operands are
    /// proven `Int32`).
    fn simplify_linear_mba(
        &self,
        inner: &Expression<'a>,
        force_int32_wrap: bool,
    ) -> Option<String> {
        let Expression::BinaryExpression(bin) = strip_parens(inner) else {
            return None;
        };
        let src = self.unit.source;

        // Pattern 1: `(x ^ y) + 2 * (x & y)` or `2 * (x & y) + (x ^ y)` -> `(x + y)`
        // Also handles `(x ^ y) + ((x & y) << 1)`.
        if bin.operator == BinaryOperator::Addition {
            if let Some((x, y)) = match_xor_plus_2and(&bin.left, &bin.right, src)
                .or_else(|| match_xor_plus_2and(&bin.right, &bin.left, src))
            {
                let sx = self.int32_operand(x);
                let sy = self.int32_operand(y);
                return Some(if force_int32_wrap {
                    format!("(({sx} + {sy}) | 0)")
                } else {
                    format!("({sx} + {sy})")
                });
            }
            // Pattern 2: `(x | y) + (x & y)` -> `(x + y)`
            if let Some((x, y)) = match_bin_pair(
                &bin.left,
                &bin.right,
                BinaryOperator::BitwiseOR,
                BinaryOperator::BitwiseAnd,
                src,
            )
            .or_else(|| {
                match_bin_pair(
                    &bin.right,
                    &bin.left,
                    BinaryOperator::BitwiseOR,
                    BinaryOperator::BitwiseAnd,
                    src,
                )
            }) {
                let sx = self.int32_operand(x);
                let sy = self.int32_operand(y);
                return Some(if force_int32_wrap {
                    format!("(({sx} + {sy}) | 0)")
                } else {
                    format!("({sx} + {sy})")
                });
            }
        }

        // Pattern 3: `(x | y) - (x & y)` -> `(x ^ y)`
        if bin.operator == BinaryOperator::Subtraction {
            if let Some((x, y)) = match_bin_pair(
                &bin.left,
                &bin.right,
                BinaryOperator::BitwiseOR,
                BinaryOperator::BitwiseAnd,
                src,
            ) {
                let sx = self.slice(x);
                let sy = self.slice(y);
                return Some(format!("({sx} ^ {sy})"));
            }
            // Pattern 4: `(x ^ y) - 2 * (~x & y)` -> `(x - y)`
            if let Some((x, y)) = match_xor_minus_2notand(&bin.left, &bin.right, src) {
                let sx = self.int32_operand(x);
                let sy = self.int32_operand(y);
                return Some(if force_int32_wrap {
                    format!("(({sx} - {sy}) | 0)")
                } else {
                    format!("({sx} - {sy})")
                });
            }
        }

        // Pattern 5: bitwise identities on pure operands
        match bin.operator {
            BinaryOperator::BitwiseXOR if pure_expr_eq(&bin.left, &bin.right, src) => {
                return Some("0".to_owned());
            }
            BinaryOperator::BitwiseAnd
                if is_bitwise_not_of(&bin.left, &bin.right, src)
                    || is_bitwise_not_of(&bin.right, &bin.left, src) =>
            {
                return Some("0".to_owned());
            }
            BinaryOperator::BitwiseOR
                if is_bitwise_not_of(&bin.left, &bin.right, src)
                    || is_bitwise_not_of(&bin.right, &bin.left, src) =>
            {
                return Some("-1".to_owned());
            }
            _ => {}
        }

        None
    }

    /// Evaluates opaque predicates using fast syntactic rules, the reduced
    /// abstract-interpretation domain, and (when within per-file budget) the
    /// pure-Rust `oxiz` `QF_BV(32)` solver.
    fn prove_opaque_bool(&mut self, expr: &Expression<'a>) -> Option<bool> {
        let src = self.unit.source;
        match strip_parens(expr) {
            // Type tautologies: `typeof s === "string" || typeof s !== "string"`
            Expression::LogicalExpression(log) => {
                if let (Some((a_expr, a_eq, a_lit)), Some((b_expr, b_eq, b_lit))) =
                    (match_typeof_cmp(&log.left), match_typeof_cmp(&log.right))
                    && pure_expr_eq(a_expr, b_expr, src)
                {
                    if a_lit == b_lit && a_eq != b_eq {
                        return Some(log.operator == LogicalOperator::Or);
                    }
                    if log.operator == LogicalOperator::And && a_eq && b_eq && a_lit != b_lit {
                        return Some(false);
                    }
                }
            }
            Expression::BinaryExpression(bin) => {
                // 1. Parity / Mod-2 domain: `(n * (n + 1)) % 2 === 0`
                if matches!(
                    bin.operator,
                    BinaryOperator::StrictEquality
                        | BinaryOperator::Equality
                        | BinaryOperator::StrictInequality
                        | BinaryOperator::Inequality
                ) {
                    let is_eq = matches!(
                        bin.operator,
                        BinaryOperator::StrictEquality | BinaryOperator::Equality
                    );
                    if let Some(rem_val) =
                        match_mod2_const(&bin.left, &bin.right, self.unit, self.int32_syms).or_else(
                            || match_mod2_const(&bin.right, &bin.left, self.unit, self.int32_syms),
                        )
                    {
                        return Some(if is_eq { rem_val } else { !rem_val });
                    }
                    // 2. Reflexive equality on guaranteed non-NaN Int32 expressions:
                    //    `(n & 1) === (n & 1)` => true, `(n & 1) !== (n & 1)` => false
                    if pure_expr_eq(&bin.left, &bin.right, src)
                        && is_always_int32(&bin.left, self.unit, self.int32_syms)
                    {
                        return Some(is_eq);
                    }
                }
                // 3. Sign / range domain on guaranteed Int32 expressions:
                //    `(x * x) >= 0` => true, `(x >>> 0) >= 0` => true, `(x >>> 0) < 0` => false
                if let Some(val) = match_sign_opaque(bin, self.unit, self.int32_syms) {
                    return Some(val);
                }
            }
            _ => {}
        }

        // 4. Reduced 5-component abstract-interpretation domain prover.
        if let Some(val) = prove_predicate_abstract(expr, self.unit, self.int32_syms) {
            return Some(val);
        }

        // 5. Bounded pure-Rust `oxiz` QF_BV(32) solver for bit-precise MBA predicates.
        if self.smt_queries < MAX_SMT_QUERIES_PER_FILE
            && is_smt_candidate(expr, self.unit, self.int32_syms)
        {
            self.smt_queries += 1;
            return OxizBvSolver.prove_int32_predicate(expr, self.unit, self.int32_syms);
        }

        None
    }
}

impl<'a> Visit<'a> for MbaVisitor<'a, '_, '_> {
    fn visit_binary_expression(&mut self, bin: &BinaryExpression<'a>) {
        let current = crate::util::slice(self.unit.source, bin.span).trim();
        // Case 1: Outer `(<mba>) | 0` — always exact 32-bit wrapping arithmetic!
        if bin.operator == BinaryOperator::BitwiseOR && is_num_lit(&bin.right, 0.0) {
            if let Some(simplified) = self.simplify_linear_mba(&bin.left, true)
                && simplified != current
            {
                self.edits
                    .push(Edit::new(bin.span.start, bin.span.end, simplified));
                self.stats.constants += 1;
                return;
            }
            // Modular affine inverse over Z / 2^32 Z:
            // `Math.imul(a_inv, Math.imul(a, x) + b) | 0` => `((x + a_inv * b) | 0)`.
            if let Some(simplified) = simplify_modular_affine_inverse(
                &bin.left,
                self.unit,
                self.int32_syms,
                self.temp_inits,
            ) && simplified != current
            {
                self.edits
                    .push(Edit::new(bin.span.start, bin.span.end, simplified));
                self.stats.constants += 1;
                return;
            }
            // General Fast Mobius SiMBA + GAMBA solver over Z / 2^32 Z:
            // collapses linear & non-linear outer MBA over 1-4 Int32 / GAMBA
            // pseudo-variables (with D-810 single-use temp-chain inlining) in
            // O(t * 2^t) time.
            if let Some(simplified) =
                solve_general_linear_mba(&bin.left, self.unit, self.int32_syms, self.temp_inits)
                && simplified != current
            {
                self.edits
                    .push(Edit::new(bin.span.start, bin.span.end, simplified));
                self.stats.constants += 1;
                return;
            }
            // `egg` e-graph equality saturation fallback: handles shifts,
            // polynomial factoring, and deep algebraic rewrites over 1-4 variables.
            if let Some(simplified) =
                super::mba_egraph::simplify(&bin.left, self.unit, self.int32_syms, self.temp_inits)
                && simplified != current
            {
                self.edits
                    .push(Edit::new(bin.span.start, bin.span.end, simplified));
                self.stats.constants += 1;
                return;
            }
        }
        // Case 2: Bare MBA where both operands are already proven Int32 (wait: `(x + y)` in JS
        // without `| 0` only matches `((x^y) + 2*(x&y))` when no 32-bit overflow occurs;
        // for `(x | y) - (x & y)` -> `(x ^ y)` it's ALWAYS exact for all Int32!)
        if let Some(simplified) = self.simplify_linear_mba_exact(bin)
            && simplified != current
        {
            self.edits
                .push(Edit::new(bin.span.start, bin.span.end, simplified));
            self.stats.constants += 1;
            return;
        }
        walk::walk_binary_expression(self, bin);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if is_math_imul_call(call) {
            let expr_str = crate::util::slice(self.unit.source, call.span).trim();
            if let Some(simplified) = simplify_modular_affine_inverse_call(
                call,
                self.unit,
                self.int32_syms,
                self.temp_inits,
            ) && simplified != expr_str
            {
                self.edits
                    .push(Edit::new(call.span.start, call.span.end, simplified));
                self.stats.constants += 1;
                return;
            }
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_expression(&mut self, expr: &Expression<'a>) {
        if let Some(val) = self.prove_opaque_bool(expr) {
            let span = expr.span();
            self.edits.push(Edit::new(
                span.start,
                span.end,
                if val { "true" } else { "false" }.to_owned(),
            ));
            self.stats.constants += 1;
            return;
        }
        walk::walk_expression(self, expr);
    }
}

impl<'a> MbaVisitor<'a, '_, '_> {
    /// Exact rewrites valid even without an enclosing `| 0`.
    fn simplify_linear_mba_exact(&self, bin: &BinaryExpression<'a>) -> Option<String> {
        let src = self.unit.source;
        // `(x | y) - (x & y)` === `(x ^ y)` for ALL Int32 inputs (never overflows f64 or i32!)
        if bin.operator == BinaryOperator::Subtraction
            && let Some((x, y)) = match_bin_pair(
                &bin.left,
                &bin.right,
                BinaryOperator::BitwiseOR,
                BinaryOperator::BitwiseAnd,
                src,
            )
            && is_always_int32(x, self.unit, self.int32_syms)
            && is_always_int32(y, self.unit, self.int32_syms)
        {
            return Some(format!("({} ^ {})", self.slice(x), self.slice(y)));
        }
        match bin.operator {
            BinaryOperator::BitwiseXOR
                if pure_expr_eq(&bin.left, &bin.right, src)
                    && is_always_int32(&bin.left, self.unit, self.int32_syms) =>
            {
                Some("0".to_owned())
            }
            BinaryOperator::BitwiseAnd
                if (is_bitwise_not_of(&bin.left, &bin.right, src)
                    && is_always_int32(&bin.right, self.unit, self.int32_syms))
                    || (is_bitwise_not_of(&bin.right, &bin.left, src)
                        && is_always_int32(&bin.left, self.unit, self.int32_syms)) =>
            {
                Some("0".to_owned())
            }
            BinaryOperator::BitwiseOR
                if (is_bitwise_not_of(&bin.left, &bin.right, src)
                    && is_always_int32(&bin.right, self.unit, self.int32_syms))
                    || (is_bitwise_not_of(&bin.right, &bin.left, src)
                        && is_always_int32(&bin.left, self.unit, self.int32_syms)) =>
            {
                Some("-1".to_owned())
            }
            _ => None,
        }
    }
}

fn match_bin_pair<'a>(
    lhs: &'a Expression<'a>,
    rhs: &'a Expression<'a>,
    op1: BinaryOperator,
    op2: BinaryOperator,
    src: &str,
) -> Option<(&'a Expression<'a>, &'a Expression<'a>)> {
    let Expression::BinaryExpression(b1) = strip_parens(lhs) else {
        return None;
    };
    let Expression::BinaryExpression(b2) = strip_parens(rhs) else {
        return None;
    };
    if b1.operator != op1 || b2.operator != op2 {
        return None;
    }
    if (pure_expr_eq(&b1.left, &b2.left, src) && pure_expr_eq(&b1.right, &b2.right, src))
        || (pure_expr_eq(&b1.left, &b2.right, src) && pure_expr_eq(&b1.right, &b2.left, src))
    {
        Some((&b1.left, &b1.right))
    } else {
        None
    }
}

fn match_times2<'a>(expr: &'a Expression<'a>) -> Option<&'a Expression<'a>> {
    let Expression::BinaryExpression(b) = strip_parens(expr) else {
        return None;
    };
    match b.operator {
        BinaryOperator::Multiplication if is_num_lit(&b.left, 2.0) => Some(&b.right),
        BinaryOperator::Multiplication if is_num_lit(&b.right, 2.0) => Some(&b.left),
        BinaryOperator::ShiftLeft if is_num_lit(&b.right, 1.0) => Some(&b.left),
        _ => None,
    }
}

fn match_xor_plus_2and<'a>(
    xor_side: &'a Expression<'a>,
    mul_side: &'a Expression<'a>,
    src: &str,
) -> Option<(&'a Expression<'a>, &'a Expression<'a>)> {
    let and_expr = match_times2(mul_side)?;
    match_bin_pair(
        xor_side,
        and_expr,
        BinaryOperator::BitwiseXOR,
        BinaryOperator::BitwiseAnd,
        src,
    )
}

fn match_xor_minus_2notand<'a>(
    xor_side: &'a Expression<'a>,
    mul_side: &'a Expression<'a>,
    src: &str,
) -> Option<(&'a Expression<'a>, &'a Expression<'a>)> {
    let Expression::BinaryExpression(bx) = strip_parens(xor_side) else {
        return None;
    };
    if bx.operator != BinaryOperator::BitwiseXOR {
        return None;
    }
    let and_expr = match_times2(mul_side)?;
    let Expression::BinaryExpression(ba) = strip_parens(and_expr) else {
        return None;
    };
    if ba.operator != BinaryOperator::BitwiseAnd {
        return None;
    }
    // Check `(~x & y)` or `(y & ~x)`
    if (is_bitwise_not_of(&ba.left, &bx.left, src) && pure_expr_eq(&ba.right, &bx.right, src))
        || (is_bitwise_not_of(&ba.right, &bx.left, src) && pure_expr_eq(&ba.left, &bx.right, src))
    {
        return Some((&bx.left, &bx.right));
    }
    None
}

fn is_bitwise_not_of(maybe_not: &Expression<'_>, target: &Expression<'_>, src: &str) -> bool {
    matches!(
        strip_parens(maybe_not),
        Expression::UnaryExpression(u)
            if u.operator == UnaryOperator::BitwiseNot && pure_expr_eq(&u.argument, target, src)
    )
}

fn match_typeof_cmp<'a>(expr: &'a Expression<'a>) -> Option<(&'a Expression<'a>, bool, &'a str)> {
    let Expression::BinaryExpression(b) = strip_parens(expr) else {
        return None;
    };
    let is_eq = match b.operator {
        BinaryOperator::StrictEquality | BinaryOperator::Equality => true,
        BinaryOperator::StrictInequality | BinaryOperator::Inequality => false,
        _ => return None,
    };
    if let Expression::UnaryExpression(u) = strip_parens(&b.left)
        && u.operator == UnaryOperator::Typeof
        && let Expression::StringLiteral(s) = strip_parens(&b.right)
    {
        return Some((&u.argument, is_eq, s.value.as_str()?));
    }
    if let Expression::UnaryExpression(u) = strip_parens(&b.right)
        && u.operator == UnaryOperator::Typeof
        && let Expression::StringLiteral(s) = strip_parens(&b.left)
    {
        return Some((&u.argument, is_eq, s.value.as_str()?));
    }
    None
}

/// Checks if `mod_side` is `(E % 2)` with provably even `E` (e.g. `n * (n + 1)`
/// or `2 * n` for Int32 `n`) compared to `const_side` (0 or 1).
/// Returns `Some(true)` if `mod_side == const_side` is always true, `Some(false)` if always false.
fn match_mod2_const(
    mod_side: &Expression<'_>,
    const_side: &Expression<'_>,
    unit: &SyntaxUnit<'_, '_>,
    int32_syms: &BTreeSet<SymbolId>,
) -> Option<bool> {
    let Expression::BinaryExpression(rem) = strip_parens(mod_side) else {
        return None;
    };
    if rem.operator != BinaryOperator::Remainder || !is_num_lit(&rem.right, 2.0) {
        return None;
    }
    let Expression::NumericLiteral(target) = strip_parens(const_side) else {
        return None;
    };
    if !is_always_even_int(&rem.left, unit, int32_syms) {
        return None;
    }
    if target.value == 0.0 {
        Some(true)
    } else if target.value == 1.0 || target.value == -1.0 {
        Some(false)
    } else {
        None
    }
}

fn is_always_even_int(
    expr: &Expression<'_>,
    unit: &SyntaxUnit<'_, '_>,
    int32_syms: &BTreeSet<SymbolId>,
) -> bool {
    let Expression::BinaryExpression(mul) = strip_parens(expr) else {
        return false;
    };
    if mul.operator != BinaryOperator::Multiplication {
        return false;
    }
    // `2 * n` or `n * 2` where `n` is Int32
    if (is_num_lit(&mul.left, 2.0) && is_always_int32(&mul.right, unit, int32_syms))
        || (is_num_lit(&mul.right, 2.0) && is_always_int32(&mul.left, unit, int32_syms))
    {
        return true;
    }
    // `n * (n + 1)` or `(n + 1) * n` or `n * (n - 1)` where `n` is pure Int32
    let src = unit.source;
    is_consecutive_pair(&mul.left, &mul.right, unit, int32_syms, src)
        || is_consecutive_pair(&mul.right, &mul.left, unit, int32_syms, src)
}

fn is_consecutive_pair(
    base: &Expression<'_>,
    shifted: &Expression<'_>,
    unit: &SyntaxUnit<'_, '_>,
    int32_syms: &BTreeSet<SymbolId>,
    src: &str,
) -> bool {
    if !is_always_int32(base, unit, int32_syms) || !is_pure_side_effect_free(base) {
        return false;
    }
    let Expression::BinaryExpression(b) = strip_parens(shifted) else {
        return false;
    };
    match b.operator {
        BinaryOperator::Addition => {
            (pure_expr_eq(&b.left, base, src) && is_num_lit(&b.right, 1.0))
                || (pure_expr_eq(&b.right, base, src) && is_num_lit(&b.left, 1.0))
        }
        BinaryOperator::Subtraction => {
            pure_expr_eq(&b.left, base, src) && is_num_lit(&b.right, 1.0)
        }
        _ => false,
    }
}

fn match_sign_opaque(
    bin: &BinaryExpression<'_>,
    unit: &SyntaxUnit<'_, '_>,
    int32_syms: &BTreeSet<SymbolId>,
) -> Option<bool> {
    let src = unit.source;
    let is_non_neg = |e: &Expression<'_>| -> bool {
        match strip_parens(e) {
            Expression::BinaryExpression(b) if b.operator == BinaryOperator::ShiftRightZeroFill => {
                is_pure_side_effect_free(e)
            }
            Expression::BinaryExpression(b) if b.operator == BinaryOperator::Multiplication => {
                pure_expr_eq(&b.left, &b.right, src) && is_always_int32(&b.left, unit, int32_syms)
            }
            _ => false,
        }
    };
    match bin.operator {
        BinaryOperator::GreaterEqualThan
            if is_non_neg(&bin.left) && is_num_lit(&bin.right, 0.0) =>
        {
            Some(true)
        }
        BinaryOperator::LessThan if is_non_neg(&bin.left) && is_num_lit(&bin.right, 0.0) => {
            Some(false)
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Modular Affine Inverse Simplifier over Z / 2^32 Z
// ---------------------------------------------------------------------------

fn is_math_imul_call(call: &CallExpression<'_>) -> bool {
    call.arguments.len() == 2
        && matches!(
            strip_parens(&call.callee),
            Expression::StaticMemberExpression(m)
                if m.property.name.as_str() == "imul"
                    && matches!(strip_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == "Math")
        )
}

fn parse_i32_const<'a>(
    expr: &Expression<'a>,
    unit: &SyntaxUnit<'_, '_>,
    temp_inits: &BTreeMap<SymbolId, &Expression<'a>>,
    depth: usize,
) -> Option<i32> {
    match strip_parens(expr) {
        Expression::NumericLiteral(n)
            if n.value.is_finite()
                && n.value.fract() == 0.0
                && n.value >= f64::from(i32::MIN)
                && n.value <= f64::from(i32::MAX) =>
        {
            Some(n.value as i32)
        }
        Expression::UnaryExpression(u) if u.operator == UnaryOperator::UnaryNegation => {
            parse_i32_const(&u.argument, unit, temp_inits, depth).map(i32::wrapping_neg)
        }
        Expression::UnaryExpression(u) if u.operator == UnaryOperator::BitwiseNot => {
            parse_i32_const(&u.argument, unit, temp_inits, depth).map(|v| !v)
        }
        Expression::Identifier(id) if depth < MAX_TEMP_CHAIN_DEPTH => {
            let sym = id
                .reference_id
                .get()
                .and_then(|r| unit.semantic.scoping().get_reference(r).symbol_id())?;
            let init = temp_inits.get(&sym)?;
            parse_i32_const(init, unit, temp_inits, depth + 1)
        }
        _ => None,
    }
}

fn finish_modular_affine_base<'a>(
    coeffs: (i32, i32, i32),
    base: &Expression<'a>,
    unit: &SyntaxUnit<'_, '_>,
    int32_syms: &BTreeSet<SymbolId>,
    temp_inits: &BTreeMap<SymbolId, &Expression<'a>>,
    depth: usize,
) -> Option<String> {
    let (k1, k2, offset_b) = coeffs;
    if k1.wrapping_mul(k2) != 1 {
        return None;
    }
    let stripped = strip_parens(base);
    if let Expression::BinaryExpression(b) = stripped
        && b.operator == BinaryOperator::BitwiseOR
        && is_num_lit(&b.right, 0.0)
    {
        return finish_modular_affine_base(coeffs, &b.left, unit, int32_syms, temp_inits, depth);
    }
    if let Expression::Identifier(id) = stripped
        && depth < MAX_TEMP_CHAIN_DEPTH
        && let Some(sym) = id
            .reference_id
            .get()
            .and_then(|r| unit.semantic.scoping().get_reference(r).symbol_id())
        && let Some(init) = temp_inits.get(&sym)
    {
        return finish_modular_affine_base(coeffs, init, unit, int32_syms, temp_inits, depth + 1);
    }
    if !is_pure_side_effect_free(stripped) {
        return None;
    }
    let base_slice = crate::util::slice(unit.source, stripped.span()).trim();
    if base_slice.is_empty() {
        return None;
    }

    let c = k1.wrapping_mul(offset_b);
    for w in [0i32, 1, -1, 2, -2, i32::MIN, i32::MAX, 0x1234_5678] {
        let orig = k1.wrapping_mul(k2.wrapping_mul(w).wrapping_add(offset_b));
        if orig != w.wrapping_add(c) {
            return None;
        }
    }

    let base_term = if is_always_int32(stripped, unit, int32_syms) {
        base_slice.to_owned()
    } else {
        format!("({base_slice} | 0)")
    };

    Some(if c == 0 {
        if is_always_int32(stripped, unit, int32_syms) {
            format!("({base_term} | 0)")
        } else {
            base_term
        }
    } else if c > 0 {
        format!("(({base_term} + {c}) | 0)")
    } else {
        format!("(({base_term} - {}) | 0)", c.wrapping_neg())
    })
}

fn try_scaled_affine<'a>(
    k1: i32,
    scaled_expr: &Expression<'a>,
    offset_b: i32,
    unit: &SyntaxUnit<'_, '_>,
    int32_syms: &BTreeSet<SymbolId>,
    temp_inits: &BTreeMap<SymbolId, &Expression<'a>>,
    depth: usize,
) -> Option<String> {
    if depth > MAX_TEMP_CHAIN_DEPTH {
        return None;
    }
    let e = strip_parens(scaled_expr);
    match e {
        Expression::BinaryExpression(b)
            if b.operator == BinaryOperator::BitwiseOR && is_num_lit(&b.right, 0.0) =>
        {
            try_scaled_affine(k1, &b.left, offset_b, unit, int32_syms, temp_inits, depth)
        }
        Expression::Identifier(id) if depth < MAX_TEMP_CHAIN_DEPTH => {
            let sym = id
                .reference_id
                .get()
                .and_then(|r| unit.semantic.scoping().get_reference(r).symbol_id())?;
            let init = temp_inits.get(&sym)?;
            try_scaled_affine(k1, init, offset_b, unit, int32_syms, temp_inits, depth + 1)
        }
        Expression::BinaryExpression(b) if b.operator == BinaryOperator::Multiplication => {
            if let Some(k2) = parse_i32_const(&b.left, unit, temp_inits, depth) {
                return finish_modular_affine_base(
                    (k1, k2, offset_b),
                    &b.right,
                    unit,
                    int32_syms,
                    temp_inits,
                    depth,
                );
            }
            if let Some(k2) = parse_i32_const(&b.right, unit, temp_inits, depth) {
                return finish_modular_affine_base(
                    (k1, k2, offset_b),
                    &b.left,
                    unit,
                    int32_syms,
                    temp_inits,
                    depth,
                );
            }
            None
        }
        Expression::CallExpression(call) if is_math_imul_call(call) => {
            let a = call.arguments[0].as_expression()?;
            let b = call.arguments[1].as_expression()?;
            if let Some(k2) = parse_i32_const(a, unit, temp_inits, depth) {
                return finish_modular_affine_base(
                    (k1, k2, offset_b),
                    b,
                    unit,
                    int32_syms,
                    temp_inits,
                    depth,
                );
            }
            if let Some(k2) = parse_i32_const(b, unit, temp_inits, depth) {
                return finish_modular_affine_base(
                    (k1, k2, offset_b),
                    a,
                    unit,
                    int32_syms,
                    temp_inits,
                    depth,
                );
            }
            None
        }
        _ => None,
    }
}

fn simplify_modular_affine_pair<'a>(
    k1: i32,
    inner: &Expression<'a>,
    unit: &SyntaxUnit<'_, '_>,
    int32_syms: &BTreeSet<SymbolId>,
    temp_inits: &BTreeMap<SymbolId, &Expression<'a>>,
    depth: usize,
) -> Option<String> {
    if k1 == 1 || k1 == -1 || (k1 & 1) == 0 || depth > MAX_TEMP_CHAIN_DEPTH {
        return None;
    }
    let e = strip_parens(inner);
    if let Expression::BinaryExpression(b) = e
        && b.operator == BinaryOperator::BitwiseOR
        && is_num_lit(&b.right, 0.0)
    {
        return simplify_modular_affine_pair(k1, &b.left, unit, int32_syms, temp_inits, depth);
    }
    if let Expression::Identifier(id) = e
        && depth < MAX_TEMP_CHAIN_DEPTH
        && let Some(sym) = id
            .reference_id
            .get()
            .and_then(|r| unit.semantic.scoping().get_reference(r).symbol_id())
        && let Some(init) = temp_inits.get(&sym)
    {
        return simplify_modular_affine_pair(k1, init, unit, int32_syms, temp_inits, depth + 1);
    }

    if let Some(res) = try_scaled_affine(k1, e, 0, unit, int32_syms, temp_inits, depth) {
        return Some(res);
    }

    let Expression::BinaryExpression(b) = e else {
        return None;
    };
    match b.operator {
        BinaryOperator::Addition => {
            if let Some(c) = parse_i32_const(&b.right, unit, temp_inits, depth)
                && let Some(res) =
                    try_scaled_affine(k1, &b.left, c, unit, int32_syms, temp_inits, depth)
            {
                return Some(res);
            }
            if let Some(c) = parse_i32_const(&b.left, unit, temp_inits, depth) {
                return try_scaled_affine(k1, &b.right, c, unit, int32_syms, temp_inits, depth);
            }
            None
        }
        BinaryOperator::Subtraction => {
            let c = parse_i32_const(&b.right, unit, temp_inits, depth)?;
            try_scaled_affine(
                k1,
                &b.left,
                c.wrapping_neg(),
                unit,
                int32_syms,
                temp_inits,
                depth,
            )
        }
        _ => None,
    }
}

fn simplify_modular_affine_inverse<'a>(
    expr: &Expression<'a>,
    unit: &SyntaxUnit<'_, '_>,
    int32_syms: &BTreeSet<SymbolId>,
    temp_inits: &BTreeMap<SymbolId, &Expression<'a>>,
) -> Option<String> {
    let mut cur = expr;
    for depth in 0..=MAX_TEMP_CHAIN_DEPTH {
        let e = strip_parens(cur);
        if let Expression::BinaryExpression(b) = e
            && b.operator == BinaryOperator::BitwiseOR
            && is_num_lit(&b.right, 0.0)
        {
            cur = &b.left;
            continue;
        }
        if let Expression::Identifier(id) = e
            && depth < MAX_TEMP_CHAIN_DEPTH
            && let Some(sym) = id
                .reference_id
                .get()
                .and_then(|r| unit.semantic.scoping().get_reference(r).symbol_id())
            && let Some(init) = temp_inits.get(&sym)
        {
            cur = init;
            continue;
        }
        return match e {
            Expression::BinaryExpression(b) if b.operator == BinaryOperator::Multiplication => {
                if let Some(k1) = parse_i32_const(&b.left, unit, temp_inits, depth)
                    && let Some(res) = simplify_modular_affine_pair(
                        k1, &b.right, unit, int32_syms, temp_inits, depth,
                    )
                {
                    return Some(res);
                }
                if let Some(k1) = parse_i32_const(&b.right, unit, temp_inits, depth) {
                    return simplify_modular_affine_pair(
                        k1, &b.left, unit, int32_syms, temp_inits, depth,
                    );
                }
                None
            }
            Expression::CallExpression(call) if is_math_imul_call(call) => {
                simplify_modular_affine_inverse_call(call, unit, int32_syms, temp_inits)
            }
            _ => None,
        };
    }
    None
}

fn simplify_modular_affine_inverse_call<'a>(
    call: &CallExpression<'a>,
    unit: &SyntaxUnit<'_, '_>,
    int32_syms: &BTreeSet<SymbolId>,
    temp_inits: &BTreeMap<SymbolId, &Expression<'a>>,
) -> Option<String> {
    if !is_math_imul_call(call) {
        return None;
    }
    let a = call.arguments[0].as_expression()?;
    let b = call.arguments[1].as_expression()?;
    if let Some(k1) = parse_i32_const(a, unit, temp_inits, 0) {
        return simplify_modular_affine_pair(k1, b, unit, int32_syms, temp_inits, 0);
    }
    if let Some(k1) = parse_i32_const(b, unit, temp_inits, 0) {
        return simplify_modular_affine_pair(k1, a, unit, int32_syms, temp_inits, 0);
    }
    None
}

// ---------------------------------------------------------------------------
// Fast Mobius SiMBA (1..=4 vars, O(t * 2^t)) + GAMBA Non-Linear Leaves
// ---------------------------------------------------------------------------
//
// By the Linear MBA Fundamental Theorem (Zhou et al. / SiMBA):
// Any expression formed exclusively from Int32 variables / GAMBA non-linear
// pseudo-variables v_0..v_{t-1}, 32-bit integer constants, and linear-MBA ops
// (`+`, `-`, `* const`, `<< const`, `&`, `|`, `^`, `~`, unary `-`) is uniquely
// determined over ALL 2^(32*t) inputs by its values on {0, -1}^t. The t-stage
// in-place Mobius transform recovers all 2^t canonical conjunction basis
// coefficients in O(t * 2^t) time; every output is witness-validated across
// 16 corner and pseudo-random Int32 vectors before emitting.

#[derive(Clone)]
enum LinMbaAst {
    Const(i32),
    Var(usize),
    Neg(Box<LinMbaAst>),
    BitNot(Box<LinMbaAst>),
    Add(Box<LinMbaAst>, Box<LinMbaAst>),
    Sub(Box<LinMbaAst>, Box<LinMbaAst>),
    MulConst(Box<LinMbaAst>, i32),
    ShlConst(Box<LinMbaAst>, u32),
    BitAnd(Box<LinMbaAst>, Box<LinMbaAst>),
    BitOr(Box<LinMbaAst>, Box<LinMbaAst>),
    BitXor(Box<LinMbaAst>, Box<LinMbaAst>),
}

impl LinMbaAst {
    fn eval(&self, vars: &[i32]) -> i32 {
        match self {
            Self::Const(c) => *c,
            Self::Var(i) => vars[*i],
            Self::Neg(a) => a.eval(vars).wrapping_neg(),
            Self::BitNot(a) => !a.eval(vars),
            Self::Add(a, b) => a.eval(vars).wrapping_add(b.eval(vars)),
            Self::Sub(a, b) => a.eval(vars).wrapping_sub(b.eval(vars)),
            Self::MulConst(a, c) => a.eval(vars).wrapping_mul(*c),
            Self::ShlConst(a, s) => a.eval(vars).wrapping_shl(*s & 31),
            Self::BitAnd(a, b) => a.eval(vars) & b.eval(vars),
            Self::BitOr(a, b) => a.eval(vars) | b.eval(vars),
            Self::BitXor(a, b) => a.eval(vars) ^ b.eval(vars),
        }
    }

    fn node_count(&self) -> usize {
        match self {
            Self::Const(_) | Self::Var(_) => 1,
            Self::Neg(a) | Self::BitNot(a) | Self::MulConst(a, _) | Self::ShlConst(a, _) => {
                1 + a.node_count()
            }
            Self::Add(a, b)
            | Self::Sub(a, b)
            | Self::BitAnd(a, b)
            | Self::BitOr(a, b)
            | Self::BitXor(a, b) => 1 + a.node_count() + b.node_count(),
        }
    }
}

struct LinParseVars {
    keys: Vec<String>,
    renders: Vec<String>,
}

impl LinParseVars {
    fn new() -> Self {
        Self {
            keys: Vec::new(),
            renders: Vec::new(),
        }
    }

    fn intern(&mut self, key: String, render: String) -> Option<LinMbaAst> {
        if let Some(pos) = self.keys.iter().position(|k| k == &key) {
            Some(LinMbaAst::Var(pos))
        } else if self.keys.len() < MAX_SIMBA_VARS {
            self.keys.push(key);
            self.renders.push(render);
            Some(LinMbaAst::Var(self.keys.len() - 1))
        } else {
            None
        }
    }
}

fn expr_contains_temp_ref<'a>(
    expr: &Expression<'a>,
    unit: &SyntaxUnit<'_, '_>,
    temp_inits: &BTreeMap<SymbolId, &Expression<'a>>,
) -> bool {
    if temp_inits.is_empty() {
        return false;
    }
    struct Finder<'a, 'u> {
        unit: &'u SyntaxUnit<'a, 'u>,
        temp_inits: &'u BTreeMap<SymbolId, &'u Expression<'a>>,
        found: bool,
    }
    impl<'a> Visit<'a> for Finder<'a, '_> {
        fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
            if !self.found
                && let Some(sym) = id
                    .reference_id
                    .get()
                    .and_then(|r| self.unit.semantic.scoping().get_reference(r).symbol_id())
                && self.temp_inits.contains_key(&sym)
            {
                self.found = true;
            }
        }
    }
    let mut finder = Finder {
        unit,
        temp_inits,
        found: false,
    };
    finder.visit_expression(expr);
    finder.found
}

fn try_intern_gamba_leaf<'a>(
    expr: &Expression<'a>,
    unit: &SyntaxUnit<'_, '_>,
    int32_syms: &BTreeSet<SymbolId>,
    temp_inits: &BTreeMap<SymbolId, &Expression<'a>>,
    vars: &mut LinParseVars,
) -> Option<LinMbaAst> {
    if expr_contains_temp_ref(expr, unit, temp_inits) {
        return None;
    }
    let stripped = strip_parens(expr);
    let pure_i32 = match stripped {
        Expression::CallExpression(call) if is_math_imul_call(call) => {
            call.arguments[0]
                .as_expression()
                .is_some_and(is_pure_side_effect_free)
                && call.arguments[1]
                    .as_expression()
                    .is_some_and(is_pure_side_effect_free)
        }
        Expression::BinaryExpression(b) if b.operator == BinaryOperator::Multiplication => {
            is_always_int32(&b.left, unit, int32_syms)
                && is_always_int32(&b.right, unit, int32_syms)
                && is_pure_side_effect_free(&b.left)
                && is_pure_side_effect_free(&b.right)
        }
        _ => is_always_int32(stripped, unit, int32_syms) && is_pure_side_effect_free(stripped),
    };
    if !pure_i32 {
        return None;
    }
    let raw = crate::util::slice(unit.source, stripped.span()).trim();
    if raw.is_empty() || raw.len() > 64 {
        return None;
    }
    let key: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let render = match stripped {
        Expression::Identifier(_) => raw.to_owned(),
        Expression::CallExpression(_) => raw.to_owned(),
        _ => format!("({raw})"),
    };
    vars.intern(key, render)
}

fn parse_lin_mba<'a>(
    expr: &Expression<'a>,
    unit: &SyntaxUnit<'_, '_>,
    int32_syms: &BTreeSet<SymbolId>,
    temp_inits: &BTreeMap<SymbolId, &Expression<'a>>,
    vars: &mut LinParseVars,
    depth: usize,
) -> Option<LinMbaAst> {
    match strip_parens(expr) {
        Expression::NumericLiteral(n)
            if n.value.is_finite()
                && n.value.fract() == 0.0
                && n.value >= f64::from(i32::MIN)
                && n.value <= f64::from(i32::MAX) =>
        {
            Some(LinMbaAst::Const(n.value as i32))
        }
        Expression::Identifier(id) => {
            let sym = id
                .reference_id
                .get()
                .and_then(|r| unit.semantic.scoping().get_reference(r).symbol_id());
            if let Some(sym) = sym
                && depth < MAX_TEMP_CHAIN_DEPTH
                && let Some(init) = temp_inits.get(&sym)
            {
                return parse_lin_mba(init, unit, int32_syms, temp_inits, vars, depth + 1);
            }
            if !is_always_int32(expr, unit, int32_syms) {
                return None;
            }
            let name = id.name.as_str();
            vars.intern(name.to_owned(), name.to_owned())
        }
        Expression::UnaryExpression(u) => match u.operator {
            UnaryOperator::UnaryNegation => Some(LinMbaAst::Neg(Box::new(parse_lin_mba(
                &u.argument,
                unit,
                int32_syms,
                temp_inits,
                vars,
                depth,
            )?))),
            UnaryOperator::BitwiseNot => Some(LinMbaAst::BitNot(Box::new(parse_lin_mba(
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
            if b.operator == BinaryOperator::BitwiseOR && is_num_lit(&b.right, 0.0) {
                return parse_lin_mba(&b.left, unit, int32_syms, temp_inits, vars, depth);
            }
            let saved = vars.keys.len();
            if let (Some(l), Some(r)) = (
                parse_lin_mba(&b.left, unit, int32_syms, temp_inits, vars, depth),
                parse_lin_mba(&b.right, unit, int32_syms, temp_inits, vars, depth),
            ) {
                let linear = match b.operator {
                    BinaryOperator::Addition => Some(LinMbaAst::Add(Box::new(l), Box::new(r))),
                    BinaryOperator::Subtraction => Some(LinMbaAst::Sub(Box::new(l), Box::new(r))),
                    BinaryOperator::BitwiseAnd => Some(LinMbaAst::BitAnd(Box::new(l), Box::new(r))),
                    BinaryOperator::BitwiseOR => Some(LinMbaAst::BitOr(Box::new(l), Box::new(r))),
                    BinaryOperator::BitwiseXOR => Some(LinMbaAst::BitXor(Box::new(l), Box::new(r))),
                    BinaryOperator::Multiplication => match (l, r) {
                        (LinMbaAst::Const(c), other) | (other, LinMbaAst::Const(c)) => {
                            Some(LinMbaAst::MulConst(Box::new(other), c))
                        }
                        _ => None,
                    },
                    BinaryOperator::ShiftLeft => match r {
                        LinMbaAst::Const(c) if (0..32).contains(&c) => {
                            Some(LinMbaAst::ShlConst(Box::new(l), c as u32))
                        }
                        _ => None,
                    },
                    _ => None,
                };
                if linear.is_some() {
                    return linear;
                }
            }
            // GAMBA fallback: abstract pure Int32 non-linear leaves (`x * y`, `x >> k`, `x >>> k`, etc.)
            vars.keys.truncate(saved);
            vars.renders.truncate(saved);
            if matches!(
                b.operator,
                BinaryOperator::Multiplication
                    | BinaryOperator::ShiftRight
                    | BinaryOperator::ShiftRightZeroFill
                    | BinaryOperator::ShiftLeft
            ) {
                return try_intern_gamba_leaf(expr, unit, int32_syms, temp_inits, vars);
            }
            None
        }
        Expression::CallExpression(call) if is_math_imul_call(call) => {
            let saved = vars.keys.len();
            if let (Some(a), Some(b)) = (
                call.arguments[0].as_expression(),
                call.arguments[1].as_expression(),
            ) && let (Some(la), Some(lb)) = (
                parse_lin_mba(a, unit, int32_syms, temp_inits, vars, depth),
                parse_lin_mba(b, unit, int32_syms, temp_inits, vars, depth),
            ) {
                match (la, lb) {
                    (LinMbaAst::Const(c), other) | (other, LinMbaAst::Const(c)) => {
                        return Some(LinMbaAst::MulConst(Box::new(other), c));
                    }
                    _ => {}
                }
            }
            vars.keys.truncate(saved);
            vars.renders.truncate(saved);
            try_intern_gamba_leaf(expr, unit, int32_syms, temp_inits, vars)
        }
        _ => None,
    }
}

fn eval_mobius_expansion(c0: i32, a: &[i32], env: &[i32]) -> i32 {
    let mut acc = c0;
    for (mask, &coeff) in a.iter().enumerate().skip(1) {
        if coeff == 0 {
            continue;
        }
        let mut conj = -1i32;
        for (bit, &val) in env.iter().enumerate() {
            if (mask & (1 << bit)) != 0 {
                conj &= val;
            }
        }
        acc = acc.wrapping_add(coeff.wrapping_mul(conj));
    }
    acc
}

fn solve_general_linear_mba<'a>(
    expr: &Expression<'a>,
    unit: &SyntaxUnit<'_, '_>,
    int32_syms: &BTreeSet<SymbolId>,
    temp_inits: &BTreeMap<SymbolId, &Expression<'a>>,
) -> Option<String> {
    let mut parse_vars = LinParseVars::new();
    let ast = parse_lin_mba(expr, unit, int32_syms, temp_inits, &mut parse_vars, 0)?;
    let t = parse_vars.renders.len();
    // Only engage solver for non-trivial MBA trees (at least 5 AST nodes).
    if t == 0 || t > MAX_SIMBA_VARS || ast.node_count() < 5 {
        return None;
    }

    let n = 1usize << t;
    let mut env = [0i32; MAX_SIMBA_VARS];
    let mut f = [0i32; 16];
    for (m, slot) in f.iter_mut().take(n).enumerate() {
        for (j, e) in env.iter_mut().take(t).enumerate() {
            *e = if (m & (1 << j)) != 0 { -1 } else { 0 };
        }
        *slot = ast.eval(&env[..t]);
    }

    // Fast O(t * 2^t) in-place Mobius inversion over {0, -1}^t.
    let c0 = f[0];
    let mut a = [0i32; 16];
    for m in 1..n {
        a[m] = f[0].wrapping_sub(f[m]);
    }
    for bit in 0..t {
        for m in 0..n {
            if (m & (1 << bit)) != 0 {
                a[m] = a[m].wrapping_sub(a[m ^ (1 << bit)]);
            }
        }
    }

    // 16-vector Int32 witness validation across corner and pseudo-random inputs.
    const SEEDS: [[i32; MAX_SIMBA_VARS]; 16] = [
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
        let slice = &vec[..t];
        if ast.eval(slice) != eval_mobius_expansion(c0, &a[..n], slice) {
            return None;
        }
    }

    let vars = &parse_vars.renders;
    if t == 1 {
        let cx = a[1];
        let x = &vars[0];
        let rendered = match (cx, c0) {
            (0, c) => format!("{c}"),
            (1, 0) => format!("({x} | 0)"),
            (-1, -1) => format!("(~{x})"),
            (-1, 0) => format!("(-{x} | 0)"),
            (1, c) if c > 0 => format!("(({x} + {c}) | 0)"),
            (1, c) => format!("(({x} - {}) | 0)", c.wrapping_neg()),
            (k, 0) => format!("({} | 0)", format_mul_term(k, x)),
            (k, c) if c > 0 => format!("(({} + {c}) | 0)", format_mul_term(k, x)),
            (k, c) => format!("(({} - {}) | 0)", format_mul_term(k, x), c.wrapping_neg()),
        };
        return Some(rendered);
    }

    if t == 2 {
        let cx = a[1];
        let cy = a[2];
        let cand = a[3];
        let x = &vars[0];
        let y = &vars[1];
        let core = match (cx, cy, cand, c0) {
            (0, 0, 0, c) => return Some(format!("{c}")),
            (1, 1, 0, 0) => format!("(({x} + {y}) | 0)"),
            (1, -1, 0, 0) => format!("(({x} - {y}) | 0)"),
            (-1, 1, 0, 0) => format!("(({y} - {x}) | 0)"),
            (1, 1, -2, 0) => format!("({x} ^ {y})"),
            (1, 1, -1, 0) => format!("({x} | {y})"),
            (0, 0, 1, 0) => format!("({x} & {y})"),
            (1, 0, 0, 0) => format!("({x} | 0)"),
            (0, 1, 0, 0) => format!("({y} | 0)"),
            (-1, -1, 2, -1) => format!("(~({x} ^ {y}))"),
            (-1, -1, 1, -1) => format!("(~({x} | {y}))"),
            (0, 0, -1, -1) => format!("(~({x} & {y}))"),
            _ => render_mobius_terms(vars, &a[..n], c0, ast.node_count())?,
        };
        return Some(core);
    }

    if c0 != 0 && a[1..n].iter().all(|&c| c == 0) {
        return Some(format!("{c0}"));
    }
    if a[1..n].iter().all(|&c| c == 0) {
        return Some("0".to_owned());
    }

    render_mobius_terms(vars, &a[..n], c0, ast.node_count())
}

fn render_mobius_terms(
    vars: &[String],
    a_in: &[i32],
    c0: i32,
    orig_nodes: usize,
) -> Option<String> {
    let t = vars.len();
    let mut a = a_in.to_vec();
    let mut terms: Vec<String> = Vec::new();
    let mut est_nodes = 0usize;

    let push_term =
        |terms: &mut Vec<String>, est: &mut usize, coeff: i32, expr: &str, expr_nodes: usize| {
            match coeff {
                0 => {}
                1 => {
                    terms.push(expr.to_owned());
                    *est += expr_nodes;
                }
                -1 => {
                    terms.push(format!("-{expr}"));
                    *est += 1 + expr_nodes;
                }
                k => {
                    terms.push(format_mul_term(k, expr));
                    *est += 2 + expr_nodes;
                }
            }
        };

    // Fold clean pairwise `(vi ^ vj)` / `(vi | vj)` groups first so multi-var sums stay concise.
    for i in 0..t {
        for j in (i + 1)..t {
            let mi = 1usize << i;
            let mj = 1usize << j;
            let mij = mi | mj;
            let (ai, aj, aij) = (a[mi], a[mj], a[mij]);
            if ai == 1 && aj == 1 && aij == -2 {
                a[mi] = 0;
                a[mj] = 0;
                a[mij] = 0;
                push_term(
                    &mut terms,
                    &mut est_nodes,
                    1,
                    &format!("({} ^ {})", vars[i], vars[j]),
                    3,
                );
            } else if ai == -1 && aj == -1 && aij == 2 {
                a[mi] = 0;
                a[mj] = 0;
                a[mij] = 0;
                push_term(
                    &mut terms,
                    &mut est_nodes,
                    -1,
                    &format!("({} ^ {})", vars[i], vars[j]),
                    3,
                );
            } else if ai == 1 && aj == 1 && aij == -1 {
                a[mi] = 0;
                a[mj] = 0;
                a[mij] = 0;
                push_term(
                    &mut terms,
                    &mut est_nodes,
                    1,
                    &format!("({} | {})", vars[i], vars[j]),
                    3,
                );
            } else if ai == -1 && aj == -1 && aij == 1 {
                a[mi] = 0;
                a[mj] = 0;
                a[mij] = 0;
                push_term(
                    &mut terms,
                    &mut est_nodes,
                    -1,
                    &format!("({} | {})", vars[i], vars[j]),
                    3,
                );
            }
        }
    }

    for (mask, &coeff) in a.iter().enumerate().skip(1) {
        if coeff == 0 {
            continue;
        }
        let mut conj_parts = Vec::new();
        for (bit, name) in vars.iter().enumerate() {
            if (mask & (1 << bit)) != 0 {
                conj_parts.push(name.as_str());
            }
        }
        let conj_nodes = conj_parts.len() * 2 - 1;
        let conj_expr = if conj_parts.len() == 1 {
            conj_parts[0].to_owned()
        } else {
            format!("({})", conj_parts.join(" & "))
        };
        push_term(&mut terms, &mut est_nodes, coeff, &conj_expr, conj_nodes);
    }

    if c0 != 0 {
        terms.push(c0.to_string());
        est_nodes += 1;
    }

    if terms.len() > 5 || est_nodes + terms.len() >= orig_nodes {
        return None;
    }
    if terms.is_empty() {
        Some("0".to_owned())
    } else {
        Some(format!(
            "(({}) | 0)",
            terms.join(" + ").replace("+ -", "- ")
        ))
    }
}

fn format_mul_term(k: i32, expr: &str) -> String {
    if k.unsigned_abs() <= (1 << 20) {
        format!("{k} * {expr}")
    } else {
        format!("Math.imul({k}, {expr})")
    }
}
