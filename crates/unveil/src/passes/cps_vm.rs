//! Curried-thunk and continuation-passing style (CPS) VM defunctionalization.
//!
//! Detects pure curried continuation operators (`op = a => b => k => k(expr)`)
//! and curried IIFEs (`((a) => (b) => expr)(argA)(argB)`), beta-reducing
//! chained continuation calls back into clean straight-line JavaScript while
//! preserving evaluation order and capture-avoidance.

use std::collections::BTreeMap;

use oxc_ast::AstKind;
use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::{SymbolFlags, SymbolId};
use oxc_span::{GetSpan, Span};

use crate::edits::Edit;
use crate::transform::Stats;
use prism::SyntaxUnit;

#[derive(Clone)]
struct CurriedOp {
    params: Vec<String>,
    cont_param: Option<String>,
    body_tmpl: String,
    param_counts: Vec<usize>,
    pure_expr_rhs: bool,
}

pub fn run(unit: &SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    if !unit.source.contains("=>") && !unit.source.contains("function") {
        return;
    }
    let ops = collect_curried_ops(unit);
    let mut visitor = CpsVisitor {
        unit,
        ops,
        edits,
        stats,
        edited_spans: Vec::new(),
    };
    visitor.visit_program(unit.program);
}

// ---------------------------------------------------------------------------
// Operator collection
// ---------------------------------------------------------------------------

fn collect_curried_ops(unit: &SyntaxUnit<'_, '_>) -> BTreeMap<SymbolId, CurriedOp> {
    let mut out = BTreeMap::new();
    let scoping = unit.semantic.scoping();
    let nodes = unit.semantic.nodes();

    for sym in scoping.symbol_ids() {
        let flags = scoping.symbol_flags(sym);
        if !flags.intersects(SymbolFlags::BlockScopedVariable | SymbolFlags::FunctionScopedVariable)
        {
            continue;
        }
        // Only treat immutable local bindings (no write references after init).
        if unit
            .semantic
            .symbol_references(sym)
            .any(|r| r.flags().is_write())
        {
            continue;
        }
        let decl_node = scoping.symbol_declaration(sym);
        let AstKind::VariableDeclarator(decl) = nodes.get_node(decl_node).kind() else {
            continue;
        };
        let Some(init) = &decl.init else {
            continue;
        };
        if let Some(op) = parse_curried_cps_op(init, unit.source) {
            out.insert(sym, op);
        }
    }
    out
}

fn strip_parens<'a>(mut expr: &'a Expression<'a>) -> &'a Expression<'a> {
    while let Expression::ParenthesizedExpression(p) = expr {
        expr = &p.expression;
    }
    expr
}

fn unwrap_single_param_fn<'a>(expr: &'a Expression<'a>) -> Option<(String, FnBodyKind<'a>)> {
    match strip_parens(expr) {
        Expression::ArrowFunctionExpression(arrow) => {
            if arrow.r#async || arrow.params.rest.is_some() || arrow.params.items.len() != 1 {
                return None;
            }
            let BindingPattern::BindingIdentifier(id) = &arrow.params.items[0].pattern else {
                return None;
            };
            if arrow.params.items[0].initializer.is_some() {
                return None;
            }
            let body_kind = match &arrow.body {
                ArrowFunctionBody::FunctionBody(b) => FnBodyKind::Block(&b.statements),
                other => FnBodyKind::Expr(other.as_expression()?),
            };
            Some((id.name.as_str().to_owned(), body_kind))
        }
        Expression::FunctionExpression(func) => {
            if func.r#async
                || func.generator
                || func.params.rest.is_some()
                || func.params.items.len() != 1
            {
                return None;
            }
            let BindingPattern::BindingIdentifier(id) = &func.params.items[0].pattern else {
                return None;
            };
            if func.params.items[0].initializer.is_some() {
                return None;
            }
            let body = func.body.as_ref()?;
            Some((
                id.name.as_str().to_owned(),
                FnBodyKind::Block(&body.statements),
            ))
        }
        _ => None,
    }
}

enum FnBodyKind<'a> {
    Expr(&'a Expression<'a>),
    Block(&'a [Statement<'a>]),
}

fn unwrap_return_expr<'a>(body: FnBodyKind<'a>) -> Option<&'a Expression<'a>> {
    match body {
        FnBodyKind::Expr(e) => Some(e),
        FnBodyKind::Block(stmts) => match stmts {
            [Statement::ReturnStatement(ret)] => ret.argument.as_ref(),
            _ => None,
        },
    }
}

/// Parses `a => ... => k => k(pure_expr(a, ...))`.
fn parse_curried_cps_op(expr: &Expression<'_>, source: &str) -> Option<CurriedOp> {
    let mut cur = expr;
    let mut all_params: Vec<String> = Vec::new();

    for _ in 0..5 {
        let Some((param, body)) = unwrap_single_param_fn(cur) else {
            break;
        };
        if all_params.contains(&param) {
            return None;
        }
        all_params.push(param);
        let ret_expr = unwrap_return_expr(body)?;
        if let Some(k_body) = unwrap_tail_cps_call(ret_expr, all_params.last()?.as_str()) {
            let k_name = all_params.pop()?;
            if all_params.is_empty() {
                return None;
            }
            let (tmpl, counts) = template_pure_expr(k_body, &all_params, source)?;
            return Some(CurriedOp {
                params: all_params,
                cont_param: Some(k_name),
                body_tmpl: tmpl,
                param_counts: counts,
                pure_expr_rhs: true,
            });
        }
        cur = ret_expr;
    }
    None
}

fn unwrap_tail_cps_call<'a>(expr: &'a Expression<'a>, k_name: &str) -> Option<&'a Expression<'a>> {
    let Expression::CallExpression(call) = strip_parens(expr) else {
        return None;
    };
    if call.arguments.len() != 1 {
        return None;
    }
    let Expression::Identifier(callee) = strip_parens(&call.callee) else {
        return None;
    };
    if callee.name.as_str() != k_name {
        return None;
    }
    call.arguments[0].as_expression()
}

fn template_pure_expr(
    expr: &Expression<'_>,
    params: &[String],
    source: &str,
) -> Option<(String, Vec<usize>)> {
    struct Check<'a> {
        params: &'a [String],
        base: u32,
        counts: Vec<usize>,
        edits: Vec<Edit>,
        bad: bool,
    }
    impl<'a> Visit<'a> for Check<'_> {
        fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
            if let Some(idx) = self.params.iter().position(|p| p == id.name.as_str()) {
                self.counts[idx] += 1;
                self.edits.push(Edit::new(
                    id.span.start - self.base,
                    id.span.end - self.base,
                    format!("(__CPS_ARG_{idx}__)"),
                ));
            } else {
                self.bad = true;
            }
        }
        fn visit_call_expression(&mut self, _: &CallExpression<'a>) {
            self.bad = true;
        }
        fn visit_new_expression(&mut self, _: &NewExpression<'a>) {
            self.bad = true;
        }
        fn visit_assignment_expression(&mut self, _: &AssignmentExpression<'a>) {
            self.bad = true;
        }
        fn visit_update_expression(&mut self, _: &UpdateExpression<'a>) {
            self.bad = true;
        }
        fn visit_this_expression(&mut self, _: &ThisExpression) {
            self.bad = true;
        }
        fn visit_await_expression(&mut self, _: &AwaitExpression<'a>) {
            self.bad = true;
        }
        fn visit_yield_expression(&mut self, _: &YieldExpression<'a>) {
            self.bad = true;
        }
    }

    let base = expr.span().start;
    let mut chk = Check {
        params,
        base,
        counts: vec![0; params.len()],
        edits: Vec::new(),
        bad: false,
    };
    chk.visit_expression(expr);
    if chk.bad {
        return None;
    }
    let raw = crate::util::slice(source, expr.span());
    let rendered = crate::edits::apply(raw, &crate::edits::normalize(chk.edits));
    Some((format!("({rendered})"), chk.counts))
}

// ---------------------------------------------------------------------------
// Visitor & reduction
// ---------------------------------------------------------------------------

struct CpsVisitor<'a, 'b> {
    unit: &'b SyntaxUnit<'a, 'b>,
    ops: BTreeMap<SymbolId, CurriedOp>,
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
    edited_spans: Vec<Span>,
}

impl<'a> CpsVisitor<'a, '_> {
    fn overlaps_edited(&self, span: Span) -> bool {
        self.edited_spans
            .iter()
            .any(|s| span.start < s.end && s.start < span.end)
    }

    fn record_edit(&mut self, span: Span, repl: String) {
        self.edited_spans.push(span);
        self.edits.push(Edit::new(span.start, span.end, repl));
        self.stats.inlined += 1;
    }
}

impl<'a> Visit<'a> for CpsVisitor<'a, '_> {
    fn visit_statement(&mut self, stmt: &Statement<'a>) {
        if self.overlaps_edited(stmt.span()) {
            return;
        }
        match stmt {
            Statement::ExpressionStatement(es) => {
                if let Some(repl) = self.try_reduce_stmt_call(&es.expression, false) {
                    self.record_edit(es.span, repl);
                    return;
                }
            }
            Statement::ReturnStatement(ret) => {
                if let Some(arg) = &ret.argument
                    && let Some(repl) = self.try_reduce_stmt_call(arg, true)
                {
                    self.record_edit(ret.span, repl);
                    return;
                }
            }
            _ => {}
        }
        walk::walk_statement(self, stmt);
    }

    fn visit_expression(&mut self, expr: &Expression<'a>) {
        if self.overlaps_edited(expr.span()) {
            return;
        }
        if let Some(repl) = self.try_reduce_expr_call(expr) {
            self.record_edit(expr.span(), repl);
            return;
        }
        walk::walk_expression(self, expr);
    }
}

impl<'a> CpsVisitor<'a, '_> {
    fn peel_curried_call(
        &self,
        expr: &'a Expression<'a>,
    ) -> Option<(&'a Expression<'a>, Vec<&'a Expression<'a>>)> {
        let mut args_rev: Vec<&'a Expression<'a>> = Vec::new();
        let mut cur = strip_parens(expr);
        for _ in 0..6 {
            let Expression::CallExpression(call) = cur else {
                break;
            };
            if call.arguments.len() != 1 {
                return None;
            }
            let arg = call.arguments[0].as_expression()?;
            args_rev.push(arg);
            cur = strip_parens(&call.callee);
        }
        if args_rev.is_empty() {
            return None;
        }
        args_rev.reverse();
        Some((cur, args_rev))
    }

    fn match_op_and_args(
        &self,
        expr: &'a Expression<'a>,
    ) -> Option<(
        CurriedOp,
        Vec<&'a Expression<'a>>,
        Option<&'a Expression<'a>>,
    )> {
        let (root, args) = self.peel_curried_call(expr)?;
        // Case A: Named immutable CPS operator: `op(a1)...(an)(cont)`
        if let Expression::Identifier(id) = root
            && let Some(sym) = self
                .unit
                .semantic
                .scoping()
                .get_reference(id.reference_id())
                .symbol_id()
            && let Some(op) = self.ops.get(&sym)
        {
            let expected = op.params.len() + usize::from(op.cont_param.is_some());
            if args.len() != expected {
                return None;
            }
            let value_args = args[..op.params.len()].to_vec();
            let cont = op.cont_param.as_ref().map(|_| args[op.params.len()]);
            return Some((op.clone(), value_args, cont));
        }

        // Case B: Anonymous curried IIFE: `((a) => (b) => (k) => ...)(argA)(argB)(cont)`
        // or pure curried IIFE: `((a) => (b) => pure_expr)(argA)(argB)`.
        if let Some(op) = parse_curried_cps_op(root, self.unit.source) {
            let expected = op.params.len() + usize::from(op.cont_param.is_some());
            if args.len() == expected {
                let value_args = args[..op.params.len()].to_vec();
                let cont = op.cont_param.as_ref().map(|_| args[op.params.len()]);
                return Some((op, value_args, cont));
            }
        }
        if let Some(op) = parse_pure_curried_iife(root, args.len(), self.unit.source) {
            return Some((op, args, None));
        }
        None
    }

    fn instantiate_rhs(&self, op: &CurriedOp, value_args: &[&Expression<'_>]) -> Option<String> {
        if value_args.len() != op.params.len() {
            return None;
        }
        let mut rendered = op.body_tmpl.clone();
        for (idx, (&arg_expr, &count)) in value_args.iter().zip(op.param_counts.iter()).enumerate()
        {
            if !is_safe_arg(arg_expr, count) {
                return None;
            }
            let arg_text = crate::util::slice(self.unit.source, arg_expr.span()).trim();
            let placeholder = format!("__CPS_ARG_{idx}__");
            rendered = rendered.replace(&placeholder, &format!("({arg_text})"));
        }
        Some(rendered)
    }

    fn try_reduce_stmt_call(&self, expr: &'a Expression<'a>, is_return: bool) -> Option<String> {
        let (op, value_args, Some(cont_expr)) = self.match_op_and_args(expr)? else {
            return None;
        };
        let rhs = self.instantiate_rhs(&op, &value_args)?;
        let (cont_param, cont_body) = unwrap_single_param_fn(cont_expr)?;

        let out = match cont_body {
            FnBodyKind::Expr(e) => {
                let body_src = crate::util::slice(self.unit.source, e.span()).trim();
                let kw = if is_return { "return " } else { "" };
                format!("const {cont_param} = {rhs};\n{kw}{body_src};")
            }
            FnBodyKind::Block(stmts) => {
                if !is_return && stmts.iter().any(contains_return_or_this) {
                    return None;
                }
                let mut parts = Vec::with_capacity(stmts.len() + 1);
                parts.push(format!("const {cont_param} = {rhs};"));
                for s in stmts {
                    parts.push(
                        crate::util::slice(self.unit.source, s.span())
                            .trim()
                            .to_owned(),
                    );
                }
                parts.join("\n")
            }
        };

        validate_js_fragment(&out).then_some(out)
    }

    fn try_reduce_expr_call(&self, expr: &'a Expression<'a>) -> Option<String> {
        let (op, value_args, cont_opt) = self.match_op_and_args(expr)?;
        let rhs = self.instantiate_rhs(&op, &value_args)?;

        let out = match cont_opt {
            None => rhs,
            Some(cont_expr) => {
                let (cont_param, cont_body) = unwrap_single_param_fn(cont_expr)?;
                let cont_ret = unwrap_return_expr(cont_body)?;
                if !op.pure_expr_rhs || value_args.iter().any(|a| !is_pure_expr(a)) {
                    return None;
                }
                substitute_expr_param(cont_ret, &cont_param, &rhs, self.unit.source)?
            }
        };

        let parsed = prism::analyze_file(
            std::path::Path::new("cps_expr.js"),
            &format!("const _v = {out};"),
            |_| (),
        );
        (!parsed.fatal_error && parsed.diagnostics.is_empty()).then_some(out)
    }
}

fn parse_pure_curried_iife(expr: &Expression<'_>, arity: usize, source: &str) -> Option<CurriedOp> {
    if !(1..=4).contains(&arity) {
        return None;
    }
    let mut cur = expr;
    let mut params = Vec::with_capacity(arity);
    for idx in 0..arity {
        let (param, body) = unwrap_single_param_fn(cur)?;
        if params.contains(&param) {
            return None;
        }
        params.push(param);
        let ret = unwrap_return_expr(body)?;
        if idx + 1 == arity {
            let (tmpl, counts) = template_pure_expr(ret, &params, source)?;
            return Some(CurriedOp {
                params,
                cont_param: None,
                body_tmpl: tmpl,
                param_counts: counts,
                pure_expr_rhs: true,
            });
        }
        cur = ret;
    }
    None
}

fn substitute_expr_param(
    expr: &Expression<'_>,
    param: &str,
    replacement: &str,
    source: &str,
) -> Option<String> {
    struct Check<'a> {
        param: &'a str,
        count: usize,
        shadowed: bool,
        base: u32,
        edits: Vec<Edit>,
        replacement: &'a str,
    }
    impl<'a> Visit<'a> for Check<'_> {
        fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
            if id.name.as_str() == self.param {
                self.count += 1;
                self.edits.push(Edit::new(
                    id.span.start - self.base,
                    id.span.end - self.base,
                    format!("({})", self.replacement),
                ));
            }
        }
        fn visit_binding_identifier(&mut self, id: &BindingIdentifier<'a>) {
            if id.name.as_str() == self.param {
                self.shadowed = true;
            }
        }
    }
    let base = expr.span().start;
    let mut chk = Check {
        param,
        count: 0,
        shadowed: false,
        base,
        edits: Vec::new(),
        replacement,
    };
    chk.visit_expression(expr);
    if chk.shadowed || chk.count > 2 {
        return None;
    }
    let raw = crate::util::slice(source, expr.span());
    Some(format!(
        "({})",
        crate::edits::apply(raw, &crate::edits::normalize(chk.edits))
    ))
}

fn is_pure_expr(expr: &Expression<'_>) -> bool {
    struct Check(bool);
    impl<'a> Visit<'a> for Check {
        fn visit_call_expression(&mut self, _: &CallExpression<'a>) {
            self.0 = false;
        }
        fn visit_new_expression(&mut self, _: &NewExpression<'a>) {
            self.0 = false;
        }
        fn visit_assignment_expression(&mut self, _: &AssignmentExpression<'a>) {
            self.0 = false;
        }
        fn visit_update_expression(&mut self, _: &UpdateExpression<'a>) {
            self.0 = false;
        }
        fn visit_yield_expression(&mut self, _: &YieldExpression<'a>) {
            self.0 = false;
        }
        fn visit_await_expression(&mut self, _: &AwaitExpression<'a>) {
            self.0 = false;
        }
    }
    let mut c = Check(true);
    c.visit_expression(expr);
    c.0
}

fn is_safe_arg(expr: &Expression<'_>, use_count: usize) -> bool {
    if use_count <= 1 {
        return true;
    }
    matches!(
        strip_parens(expr),
        Expression::Identifier(_)
            | Expression::NumericLiteral(_)
            | Expression::StringLiteral(_)
            | Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_)
    )
}

fn contains_return_or_this(stmt: &Statement<'_>) -> bool {
    struct Check(bool);
    impl<'a> Visit<'a> for Check {
        fn visit_return_statement(&mut self, _: &ReturnStatement<'a>) {
            self.0 = true;
        }
        fn visit_this_expression(&mut self, _: &ThisExpression) {
            self.0 = true;
        }
        fn visit_function(&mut self, _: &Function<'a>, _: oxc_syntax::scope::ScopeFlags) {}
        fn visit_arrow_function_expression(&mut self, _: &ArrowFunctionExpression<'a>) {}
    }
    let mut c = Check(false);
    c.visit_statement(stmt);
    c.0
}

fn validate_js_fragment(code: &str) -> bool {
    let wrapped = format!("function _cps() {{\n{code}\n}}");
    let parsed = prism::analyze_file(std::path::Path::new("cps_stmt.js"), &wrapped, |_| ());
    !parsed.fatal_error && parsed.diagnostics.is_empty()
}
