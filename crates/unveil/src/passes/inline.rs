//! Safe local helper inlining (accessors, `js-confuser` `calculator`
//! operator dispatchers, and `globalConcealing` helpers).
//!
//! Only rewrites call sites when the callee is a local/module function
//! declaration that is never reassigned, the selected expression is pure with
//! respect to parameter ordering, and scope hygiene is preserved.

use std::collections::{BTreeMap, BTreeSet};

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::{NodeId, SymbolId};
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::{AssignmentOperator, UnaryOperator};

use crate::edits::Edit;
use crate::transform::{Issue, Stats};
use prism::SyntaxUnit;

/// Pre-scanned pure expression template with relative parameter replacement slots.
#[derive(Clone)]
struct ExprTemplate {
    source: String,
    /// `(rel_start, rel_end, param_index)` sorted by `rel_start`.
    slots: Vec<(usize, usize, usize)>,
}

#[derive(Clone)]
enum HelperKind {
    /// `function f(name) { return globalThis[name]; }`
    GlobalLookup,
    /// `function f(op, a, b) { switch (op) { case 0: return a + b; ... } }`
    SwitchExpr {
        op_param_idx: usize,
        cases: Vec<(CaseKey, ExprTemplate)>,
    },
    /// Pure 1-statement wrapper: `function f(n, r) { return n[0][r]; }`.
    SimpleExpr {
        param_count: usize,
        template: ExprTemplate,
    },
}

#[derive(Clone, PartialEq, Eq)]
enum CaseKey {
    Num(u64),
    Str(String),
}

/// Inlines safe local accessor, operator-dispatcher, and global-concealing helpers.
pub fn run(
    unit: &SyntaxUnit<'_, '_>,
    edits: &mut Vec<Edit>,
    stats: &mut Stats,
    _issues: &mut Vec<Issue>,
) {
    unwrap_indirect_calls(unit, edits, stats);
    if !crate::util::observes_bindings(unit.semantic) {
        let meta = AliasMetaScan::collect(unit);
        inline_builtin_aliases(unit, &meta, edits, stats);
        propagate_local_copies(unit, &meta, edits, stats);
    }
    let mut helpers: BTreeMap<SymbolId, HelperKind> = BTreeMap::new();
    {
        let mut collector = HelperCollector {
            unit,
            helpers: &mut helpers,
            depth: 0,
        };
        collector.visit_program(unit.program);
    }
    if helpers.is_empty() {
        return;
    }

    let prior_spans = crate::edits::merge_spans(edits);
    let mut rewriter = InlineRewriter {
        unit,
        helpers: &helpers,
        prior_spans,
        rewritten_calls: Vec::new(),
        edits,
        stats,
    };
    rewriter.visit_program(unit.program);
}

/// Simplifies obfuscated indirect method dispatch:
/// `(function() {}).call.call(fnExpr, thisArg, ...args)` and
/// `Function.prototype.call.call(fnExpr, thisArg, ...args)`
/// to `recv.method(...args)` (or `fnExpr.call(thisArg, ...args)` when `fnExpr`
/// resolves to a local member-read binding / member expression).
fn unwrap_indirect_calls(unit: &SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    let prior_spans = crate::edits::merge_spans(edits);
    let mut pass = IndirectCallUnwrapper {
        unit,
        prior_spans,
        local_defs: BTreeMap::new(),
        edits,
        stats,
    };
    pass.visit_program(unit.program);
}

struct IndirectCallUnwrapper<'a, 'b> {
    unit: &'b SyntaxUnit<'a, 'b>,
    prior_spans: Vec<(u32, u32)>,
    local_defs: BTreeMap<SymbolId, (u32, &'a Expression<'a>)>,
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
}

impl<'a> IndirectCallUnwrapper<'a, '_> {
    fn sym_of(&self, id: &IdentifierReference<'_>) -> Option<SymbolId> {
        let ref_id = id.reference_id.get()?;
        self.unit
            .semantic
            .scoping()
            .get_reference(ref_id)
            .symbol_id()
    }

    fn write_count(&self, sym: SymbolId) -> usize {
        self.unit
            .semantic
            .symbol_references(sym)
            .filter(|r| r.is_write())
            .count()
    }

    fn has_write_between(&self, sym: SymbolId, start: u32, end: u32) -> bool {
        self.unit.semantic.symbol_references(sym).any(|r| {
            if !r.is_write() {
                return false;
            }
            let sp = self
                .unit
                .semantic
                .nodes()
                .get_node(r.node_id())
                .kind()
                .span();
            sp.start >= start && sp.end <= end
        })
    }

    fn record_expr_defs(&mut self, expr: &Expression<'a>) {
        match crate::util::strip_parens(expr) {
            Expression::SequenceExpression(seq) => {
                for item in &seq.expressions {
                    self.record_expr_defs(item);
                }
            }
            Expression::AssignmentExpression(assign)
                if assign.operator == oxc_syntax::operator::AssignmentOperator::Assign =>
            {
                if let AssignmentTarget::AssignmentTargetIdentifier(id) = &assign.left
                    && let Some(ref_id) = id.reference_id.get()
                    && let Some(sym) = self
                        .unit
                        .semantic
                        .scoping()
                        .get_reference(ref_id)
                        .symbol_id()
                    && self.write_count(sym) <= 1
                {
                    let rhs = self.alloc_expr(&assign.right);
                    self.local_defs.insert(sym, (assign.span.end, rhs));
                }
            }
            _ => {}
        }
    }

    fn record_stmt_defs(&mut self, stmts: &[Statement<'a>]) {
        for stmt in stmts {
            match stmt {
                Statement::VariableDeclaration(decl) => {
                    for d in &decl.declarations {
                        if let BindingPattern::BindingIdentifier(id) = &d.id
                            && let Some(sym) = id.symbol_id.get()
                            && let Some(init) = &d.init
                            && self.write_count(sym) == 0
                        {
                            let expr = self.alloc_expr(init);
                            self.local_defs.insert(sym, (d.span.end, expr));
                        }
                    }
                }
                Statement::ExpressionStatement(es) => {
                    self.record_expr_defs(&es.expression);
                }
                Statement::ForStatement(for_stmt) => {
                    if let Some(init) = for_stmt
                        .init
                        .as_ref()
                        .and_then(ForStatementInit::as_expression)
                    {
                        self.record_expr_defs(init);
                    }
                }
                Statement::TryStatement(try_stmt) => {
                    self.record_stmt_defs(&try_stmt.block.body);
                }
                _ => {}
            }
        }
    }

    fn alloc_expr(&self, expr: &Expression<'a>) -> &'a Expression<'a> {
        // Reborrow with AST arena lifetime from SyntaxUnit.
        let ptr: *const Expression<'a> = expr;
        unsafe { &*ptr }
    }

    fn peel_ident_chain<'e>(
        &self,
        mut expr: &'e Expression<'a>,
        call_start: u32,
    ) -> (Option<SymbolId>, String)
    where
        'a: 'e,
    {
        let mut cur_span = expr.span();
        for _ in 0..4 {
            let Expression::Identifier(id) = crate::util::strip_parens(expr) else {
                break;
            };
            let Some(sym) = self.sym_of(id) else {
                return (None, id.name.as_str().to_owned());
            };
            let Some(&(def_end, rhs)) = self.local_defs.get(&sym) else {
                return (Some(sym), id.name.as_str().to_owned());
            };
            if def_end > call_start || self.has_write_between(sym, def_end, call_start) {
                return (Some(sym), id.name.as_str().to_owned());
            }
            if let Expression::Identifier(next_id) = crate::util::strip_parens(rhs) {
                match self.sym_of(next_id) {
                    Some(next_sym) if self.write_count(next_sym) == 0 => {
                        expr = rhs;
                        cur_span = rhs.span();
                        continue;
                    }
                    None if is_std_builtin(next_id.name.as_str()) => {
                        return (None, next_id.name.as_str().to_owned());
                    }
                    _ => {}
                }
            }
            return (Some(sym), id.name.as_str().to_owned());
        }
        (
            None,
            crate::util::slice(self.unit.source, cur_span)
                .trim()
                .to_owned(),
        )
    }

    fn try_unwrap(&mut self, call: &CallExpression<'a>) -> bool {
        if call.optional || call.arguments.len() < 2 {
            return false;
        }
        if crate::edits::overlaps_any(&self.prior_spans, call.span) {
            return false;
        }
        let Some(dispatch_kind) = empty_fn_dispatch_kind(&call.callee) else {
            return false;
        };
        if dispatch_kind == "apply" && call.arguments.len() > 3 {
            return false;
        }
        if matches!(call.arguments[0], Argument::SpreadElement(_))
            || matches!(call.arguments[1], Argument::SpreadElement(_))
        {
            return false;
        }
        let Some(callee_arg) = call.arguments[0].as_expression() else {
            return false;
        };
        let Some(this_arg) = call.arguments[1].as_expression() else {
            return false;
        };
        let (this_sym, this_text) = self.peel_ident_chain(this_arg, call.span.start);

        // Follow local single-write binding for `callee_arg` if it points to a member access.
        let mut resolved_member_expr = crate::util::strip_parens(callee_arg);
        let mut def_time = 0u32;
        if let Expression::Identifier(id) = resolved_member_expr
            && let Some(sym) = self.sym_of(id)
            && let Some(&(def_end, rhs)) = self.local_defs.get(&sym)
            && def_end <= call.span.start
            && !self.has_write_between(sym, def_end, call.span.start)
        {
            resolved_member_expr = crate::util::strip_parens(rhs);
            def_time = def_end;
        }

        let member_parts: Option<(&Expression<'a>, String)> = match resolved_member_expr {
            Expression::StaticMemberExpression(m) if !m.optional => {
                Some((&m.object, format!(".{}", m.property.name.as_str())))
            }
            Expression::ComputedMemberExpression(m) if !m.optional => {
                if let Some(key) = crate::util::static_member_key(&m.expression)
                    && is_valid_js_ident(&key)
                {
                    Some((&m.object, format!(".{key}")))
                } else if matches!(
                    crate::util::strip_parens(&m.expression),
                    Expression::StringLiteral(_) | Expression::NumericLiteral(_)
                ) {
                    let key_slice =
                        crate::util::slice(self.unit.source, m.expression.span()).trim();
                    Some((&m.object, format!("[{key_slice}]")))
                } else if let Expression::Identifier(key_id) =
                    crate::util::strip_parens(&m.expression)
                    && let Some(key_sym) = self.sym_of(key_id)
                    && (def_time == 0
                        || !self.has_write_between(key_sym, def_time, call.span.start))
                {
                    Some((&m.object, format!("[{}]", key_id.name.as_str())))
                } else {
                    None
                }
            }
            _ => None,
        };

        if let Some((recv_obj, prop_suffix)) = member_parts {
            let (recv_sym, recv_text) = self.peel_ident_chain(recv_obj, call.span.start);
            let same_recv = match (recv_sym, this_sym) {
                (Some(rs), Some(ts)) => {
                    rs == ts
                        && (def_time == 0 || !self.has_write_between(rs, def_time, call.span.start))
                }
                (None, None) => recv_text == this_text && is_std_builtin(&this_text),
                _ => false,
            };
            if same_recv {
                let rest_args: Vec<&str> = if dispatch_kind == "apply" {
                    if call.arguments.len() == 2 {
                        Vec::new()
                    } else {
                        let Some(arg_expr) = call.arguments[2].as_expression() else {
                            return false;
                        };
                        let Expression::ArrayExpression(arr) = crate::util::strip_parens(arg_expr)
                        else {
                            return false;
                        };
                        let mut items = Vec::with_capacity(arr.elements.len());
                        for el in &arr.elements {
                            match el {
                                ArrayExpressionElement::SpreadElement(_)
                                | ArrayExpressionElement::Elision(_) => return false,
                                other => {
                                    let Some(e) = other.as_expression() else {
                                        return false;
                                    };
                                    items.push(
                                        crate::util::slice(self.unit.source, e.span()).trim(),
                                    );
                                }
                            }
                        }
                        items
                    }
                } else {
                    call.arguments[2..]
                        .iter()
                        .map(|a| crate::util::slice(self.unit.source, a.span()).trim())
                        .collect()
                };
                let replacement = format!("{this_text}{prop_suffix}({})", rest_args.join(", "));
                self.edits
                    .push(Edit::new(call.span.start, call.span.end, replacement));
                self.stats.inlined += 1;
                return true;
            }
        }
        false
    }
}

impl<'a> Visit<'a> for IndirectCallUnwrapper<'a, '_> {
    fn visit_function_body(&mut self, body: &FunctionBody<'a>) {
        let saved = self.local_defs.clone();
        self.record_stmt_defs(&body.statements);
        walk::walk_function_body(self, body);
        self.local_defs = saved;
    }

    fn visit_block_statement(&mut self, block: &BlockStatement<'a>) {
        let saved = self.local_defs.clone();
        self.record_stmt_defs(&block.body);
        walk::walk_block_statement(self, block);
        self.local_defs = saved;
    }

    fn visit_sequence_expression(&mut self, seq: &SequenceExpression<'a>) {
        let saved = self.local_defs.clone();
        for item in &seq.expressions {
            self.record_expr_defs(item);
        }
        walk::walk_sequence_expression(self, seq);
        self.local_defs = saved;
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if self.try_unwrap(call) {
            return;
        }
        walk::walk_call_expression(self, call);
    }
}

fn member_prop_str<'a>(expr: &'a Expression<'a>) -> Option<(&'a Expression<'a>, String)> {
    match crate::util::strip_parens(expr) {
        Expression::StaticMemberExpression(m) if !m.optional => {
            Some((&m.object, m.property.name.as_str().to_owned()))
        }
        Expression::ComputedMemberExpression(m) if !m.optional => {
            crate::util::static_member_key(&m.expression).map(|k| (&m.object, k))
        }
        _ => None,
    }
}

fn empty_fn_dispatch_kind(expr: &Expression<'_>) -> Option<&'static str> {
    let (outer_obj, outer_prop) = member_prop_str(expr)?;
    if outer_prop != "call" {
        return None;
    }
    let (inner_obj, inner_prop) = member_prop_str(outer_obj)?;
    let kind = match inner_prop.as_str() {
        "call" => "call",
        "apply" => "apply",
        _ => return None,
    };
    let is_empty = match crate::util::strip_parens(inner_obj) {
        Expression::FunctionExpression(f) => {
            f.params.items.is_empty()
                && f.params.rest.is_none()
                && f.body.as_ref().is_some_and(|b| b.statements.is_empty())
        }
        Expression::ArrowFunctionExpression(a) => {
            a.params.items.is_empty()
                && a.params.rest.is_none()
                && a.body.as_expression().is_none()
                && matches!(&a.body, ArrowFunctionBody::FunctionBody(b) if b.statements.is_empty())
        }
        Expression::StaticMemberExpression(proto) => {
            proto.property.name.as_str() == "prototype"
                && matches!(
                    crate::util::strip_parens(&proto.object),
                    Expression::Identifier(id) if id.name.as_str() == "Function"
                )
        }
        _ => false,
    };
    is_empty.then_some(kind)
}

struct HelperCollector<'a, 'b> {
    unit: &'b SyntaxUnit<'a, 'b>,
    helpers: &'b mut BTreeMap<SymbolId, HelperKind>,
    depth: usize,
}

impl<'a> Visit<'a> for HelperCollector<'a, '_> {
    fn visit_function(&mut self, function: &Function<'a>, flags: oxc_syntax::scope::ScopeFlags) {
        if function.r#type == FunctionType::FunctionDeclaration
            && !function.r#async
            && !function.generator
            && let Some(id) = &function.id
            && let Some(symbol) = id.symbol_id.get()
            && !is_reassigned(self.unit, symbol)
            && let Some(kind) = classify_helper(function, self.unit.source, self.depth)
        {
            self.helpers.insert(symbol, kind);
        }
        self.depth += 1;
        walk::walk_function(self, function, flags);
        self.depth -= 1;
    }

    fn visit_arrow_function_expression(&mut self, arrow: &ArrowFunctionExpression<'a>) {
        self.depth += 1;
        walk::walk_arrow_function_expression(self, arrow);
        self.depth -= 1;
    }
}

fn is_reassigned(unit: &SyntaxUnit<'_, '_>, symbol: SymbolId) -> bool {
    unit.semantic
        .scoping()
        .get_resolved_references(symbol)
        .any(|r| r.is_write())
}

fn simple_params(params: &FormalParameters<'_>) -> Option<Vec<String>> {
    if params.rest.is_some() {
        return None;
    }
    let mut names = Vec::with_capacity(params.items.len());
    for item in &params.items {
        if item.initializer.is_some() {
            return None;
        }
        let BindingPattern::BindingIdentifier(id) = &item.pattern else {
            return None;
        };
        names.push(id.name.as_str().to_owned());
    }
    Some(names)
}

fn classify_helper(function: &Function<'_>, source: &str, depth: usize) -> Option<HelperKind> {
    let body = function.body.as_deref()?;
    let params = simple_params(&function.params)?;
    if body.statements.len() != 1 {
        return None;
    }
    match &body.statements[0] {
        Statement::ReturnStatement(ret) => {
            let expr = ret.argument.as_ref()?;
            // Pattern 1: `return globalThis[name];` or `return window[name];`
            if params.len() == 1
                && let Expression::ComputedMemberExpression(member) = expr
                && let Expression::Identifier(obj) = &member.object
                && matches!(obj.name.as_str(), "globalThis" | "window" | "self")
                && let Expression::Identifier(key) = &member.expression
                && key.name.as_str() == params[0]
            {
                return Some(HelperKind::GlobalLookup);
            }
            // Pattern 3: pure single-expression module-local wrapper forwarding all params once in order.
            if depth == 0 {
                return None;
            }
            let template = build_simple_wrapper_template(expr, &params, source)?;
            Some(HelperKind::SimpleExpr {
                param_count: params.len(),
                template,
            })
        }
        Statement::SwitchStatement(sw) => {
            // Pattern 2: `switch (op) { case 0: return a + b; ... }`
            let Expression::Identifier(disc) = &sw.discriminant else {
                return None;
            };
            let op_param_idx = params.iter().position(|p| p == disc.name.as_str())?;
            let mut cases = Vec::new();
            for case in &sw.cases {
                let test = case.test.as_ref()?;
                let key = match test {
                    Expression::NumericLiteral(n) => CaseKey::Num(n.value.to_bits()),
                    Expression::StringLiteral(s) => CaseKey::Str(s.value.as_str()?.to_owned()),
                    _ => return None,
                };
                if case.consequent.len() != 1 {
                    return None;
                }
                let Statement::ReturnStatement(ret) = &case.consequent[0] else {
                    return None;
                };
                let expr = ret.argument.as_ref()?;
                let tpl = build_template(expr, &params, source)?;
                cases.push((key, tpl));
            }
            if cases.is_empty() {
                return None;
            }
            Some(HelperKind::SwitchExpr {
                op_param_idx,
                cases,
            })
        }
        _ => None,
    }
}

fn build_template(expr: &Expression<'_>, params: &[String], source: &str) -> Option<ExprTemplate> {
    let expr_span = expr.span();
    let mut check = ExprParamCheck {
        params,
        base_start: expr_span.start,
        seen: BTreeSet::new(),
        slots: Vec::new(),
        ok: true,
        ops: 0,
    };
    check.visit_expression(expr);
    if !check.ok || check.ops == 0 || check.ops > 6 {
        return None;
    }
    check.slots.sort_by_key(|(s, _, _)| *s);
    Some(ExprTemplate {
        source: crate::util::slice(source, expr_span).to_owned(),
        slots: check.slots,
    })
}

fn build_simple_wrapper_template(
    expr: &Expression<'_>,
    params: &[String],
    source: &str,
) -> Option<ExprTemplate> {
    if params.is_empty() || params.len() > 8 {
        return None;
    }
    let expr_span = expr.span();
    let mut check = SimpleWrapperCheck {
        params,
        base_start: expr_span.start,
        order: Vec::new(),
        slots: Vec::new(),
        ok: true,
        ops: 0,
    };
    check.visit_expression(expr);
    if !check.ok || check.ops == 0 || check.ops > 10 {
        return None;
    }
    let expected: Vec<usize> = (0..params.len()).collect();
    if check.order != expected {
        return None;
    }
    check.slots.sort_by_key(|(s, _, _)| *s);
    Some(ExprTemplate {
        source: crate::util::slice(source, expr_span).to_owned(),
        slots: check.slots,
    })
}

struct SimpleWrapperCheck<'a> {
    params: &'a [String],
    base_start: u32,
    order: Vec<usize>,
    slots: Vec<(usize, usize, usize)>,
    ok: bool,
    ops: usize,
}

impl<'a> Visit<'a> for SimpleWrapperCheck<'_> {
    fn visit_expression(&mut self, expr: &Expression<'a>) {
        if !self.ok {
            return;
        }
        match expr {
            Expression::Identifier(id) => {
                let name = id.name.as_str();
                if let Some(idx) = self.params.iter().position(|p| p == name) {
                    let s = (id.span.start - self.base_start) as usize;
                    let e = (id.span.end - self.base_start) as usize;
                    self.order.push(idx);
                    self.slots.push((s, e, idx));
                } else if matches!(name, "undefined" | "NaN" | "Infinity") {
                    // safe immutable host primitive identifiers
                } else {
                    self.ok = false;
                }
            }
            Expression::NumericLiteral(_)
            | Expression::StringLiteral(_)
            | Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_)
            | Expression::RegExpLiteral(_) => {}
            Expression::StaticMemberExpression(member) => {
                self.ops += 1;
                self.visit_expression(&member.object);
            }
            Expression::ComputedMemberExpression(member) => {
                self.ops += 1;
                self.visit_expression(&member.object);
                self.visit_expression(&member.expression);
            }
            Expression::CallExpression(call) => {
                if call.optional
                    || !matches!(
                        &call.callee,
                        Expression::StaticMemberExpression(_)
                            | Expression::ComputedMemberExpression(_)
                    )
                {
                    self.ok = false;
                    return;
                }
                self.ops += 1;
                self.visit_expression(&call.callee);
                for arg in &call.arguments {
                    let Some(e) = arg.as_expression() else {
                        self.ok = false;
                        return;
                    };
                    self.visit_expression(e);
                }
            }
            Expression::BinaryExpression(bin) => {
                self.ops += 1;
                self.visit_expression(&bin.left);
                self.visit_expression(&bin.right);
            }
            Expression::UnaryExpression(un)
                if un.operator != oxc_syntax::operator::UnaryOperator::Delete =>
            {
                self.ops += 1;
                self.visit_expression(&un.argument);
            }
            Expression::ParenthesizedExpression(p) => self.visit_expression(&p.expression),
            _ => self.ok = false,
        }
    }
}

struct ExprParamCheck<'a> {
    params: &'a [String],
    base_start: u32,
    seen: BTreeSet<usize>,
    slots: Vec<(usize, usize, usize)>,
    ok: bool,
    ops: usize,
}

impl<'a> Visit<'a> for ExprParamCheck<'_> {
    fn visit_expression(&mut self, expr: &Expression<'a>) {
        if !self.ok {
            return;
        }
        match expr {
            Expression::Identifier(id) => {
                if let Some(idx) = self.params.iter().position(|p| p == id.name.as_str()) {
                    if !self.seen.insert(idx) {
                        self.ok = false;
                    } else {
                        let s = (id.span.start - self.base_start) as usize;
                        let e = (id.span.end - self.base_start) as usize;
                        self.slots.push((s, e, idx));
                    }
                } else {
                    self.ok = false;
                }
            }
            Expression::NumericLiteral(_)
            | Expression::StringLiteral(_)
            | Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_) => {}
            Expression::BinaryExpression(bin) => {
                self.ops += 1;
                self.visit_expression(&bin.left);
                self.visit_expression(&bin.right);
            }
            Expression::LogicalExpression(log) => {
                self.ops += 1;
                self.visit_expression(&log.left);
                self.visit_expression(&log.right);
            }
            Expression::UnaryExpression(un)
                if un.operator != oxc_syntax::operator::UnaryOperator::Delete =>
            {
                self.ops += 1;
                self.visit_expression(&un.argument);
            }
            Expression::ParenthesizedExpression(p) => self.visit_expression(&p.expression),
            _ => self.ok = false,
        }
    }
}

struct InlineRewriter<'a, 'b> {
    unit: &'b SyntaxUnit<'a, 'b>,
    helpers: &'b BTreeMap<SymbolId, HelperKind>,
    prior_spans: Vec<(u32, u32)>,
    rewritten_calls: Vec<Span>,
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
}

impl<'a> Visit<'a> for InlineRewriter<'a, '_> {
    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if crate::edits::overlaps_any(&self.prior_spans, call.span)
            || self
                .rewritten_calls
                .iter()
                .any(|outer| crate::util::contains(*outer, call.span))
        {
            walk::walk_call_expression(self, call);
            return;
        }
        if !call.optional
            && let Expression::Identifier(callee) = &call.callee
            && let Some(ref_id) = callee.reference_id.get()
            && let Some(symbol) = self
                .unit
                .semantic
                .scoping()
                .get_reference(ref_id)
                .symbol_id()
            && let Some(kind) = self.helpers.get(&symbol)
            && let Some(replacement) = self.rewrite_call(call, kind)
        {
            self.edits.push(
                Edit::new(call.span.start, call.span.end, replacement)
                    .with_reason(crate::edits::EditReason::SlicePreserving),
            );
            self.rewritten_calls.push(call.span);
            self.stats.inlined += 1;
            return;
        }
        walk::walk_call_expression(self, call);
    }
}

impl<'a> InlineRewriter<'a, '_> {
    fn rewrite_call(&self, call: &CallExpression<'a>, kind: &HelperKind) -> Option<String> {
        if call
            .arguments
            .iter()
            .any(|a| matches!(a, Argument::SpreadElement(_)))
        {
            return None;
        }
        match kind {
            HelperKind::GlobalLookup => {
                let arg = call.arguments.first()?.as_expression()?;
                let Expression::StringLiteral(lit) = arg else {
                    return None;
                };
                let name = lit.value.as_str()?;
                if !is_valid_js_ident(name) || is_js_reserved(name) {
                    return None;
                }
                let known_global = matches!(
                    name,
                    "Math"
                        | "JSON"
                        | "Array"
                        | "Object"
                        | "String"
                        | "Number"
                        | "Boolean"
                        | "Date"
                        | "RegExp"
                        | "Error"
                        | "TypeError"
                        | "RangeError"
                        | "Promise"
                        | "Map"
                        | "Set"
                        | "Uint8Array"
                        | "TextEncoder"
                        | "TextDecoder"
                        | "console"
                        | "parseInt"
                        | "parseFloat"
                        | "isNaN"
                        | "isFinite"
                        | "atob"
                        | "btoa"
                        | "encodeURIComponent"
                        | "decodeURIComponent"
                        | "setTimeout"
                        | "clearTimeout"
                        | "window"
                        | "document"
                        | "globalThis"
                        | "self"
                        | "fetch"
                );
                let shadowed = self
                    .unit
                    .semantic
                    .scoping()
                    .symbol_ids()
                    .any(|sid| self.unit.semantic.scoping().symbol_name(sid) == name);
                if !known_global || shadowed {
                    Some(format!("globalThis.{name}"))
                } else {
                    Some(name.to_owned())
                }
            }
            HelperKind::SwitchExpr {
                op_param_idx,
                cases,
            } => {
                let op_arg = call.arguments.get(*op_param_idx)?.as_expression()?;
                let key = match op_arg {
                    Expression::NumericLiteral(n) => CaseKey::Num(n.value.to_bits()),
                    Expression::UnaryExpression(u)
                        if u.operator == oxc_syntax::operator::UnaryOperator::UnaryNegation =>
                    {
                        let Expression::NumericLiteral(n) = &u.argument else {
                            return None;
                        };
                        CaseKey::Num((-n.value).to_bits())
                    }
                    Expression::StringLiteral(s) => CaseKey::Str(s.value.as_str()?.to_owned()),
                    _ => return None,
                };
                let (_, tpl) = cases.iter().find(|(k, _)| *k == key)?;
                self.render_template(tpl, &call.arguments)
            }
            HelperKind::SimpleExpr {
                param_count,
                template,
            } => {
                if call.arguments.len() != *param_count {
                    return None;
                }
                self.render_template(template, &call.arguments)
            }
        }
    }

    fn render_template(&self, tpl: &ExprTemplate, args: &[Argument<'a>]) -> Option<String> {
        let mut out = String::with_capacity(tpl.source.len() + 16);
        let mut cursor = 0usize;
        for &(start, end, param_idx) in &tpl.slots {
            if start < cursor || end > tpl.source.len() {
                return None;
            }
            out.push_str(&tpl.source[cursor..start]);
            match args.get(param_idx).and_then(|a| a.as_expression()) {
                Some(arg_expr) => {
                    let raw = crate::util::slice(self.unit.source, arg_expr.span()).trim();
                    if needs_arg_parens(arg_expr) {
                        out.push('(');
                        out.push_str(raw);
                        out.push(')');
                    } else {
                        out.push_str(raw);
                    }
                }
                None => out.push_str("undefined"),
            }
            cursor = end;
        }
        out.push_str(&tpl.source[cursor..]);
        Some(format!("({out})"))
    }
}

fn needs_arg_parens(expr: &Expression<'_>) -> bool {
    !matches!(
        expr,
        Expression::Identifier(_)
            | Expression::NumericLiteral(_)
            | Expression::StringLiteral(_)
            | Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_)
            | Expression::ParenthesizedExpression(_)
    )
}

fn is_valid_js_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_' || first == '$')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn is_js_reserved(s: &str) -> bool {
    matches!(
        s,
        "break"
            | "case"
            | "catch"
            | "class"
            | "const"
            | "continue"
            | "debugger"
            | "default"
            | "delete"
            | "do"
            | "else"
            | "enum"
            | "export"
            | "extends"
            | "false"
            | "finally"
            | "for"
            | "function"
            | "if"
            | "import"
            | "in"
            | "instanceof"
            | "new"
            | "null"
            | "return"
            | "super"
            | "switch"
            | "this"
            | "throw"
            | "true"
            | "try"
            | "typeof"
            | "var"
            | "void"
            | "while"
            | "with"
            | "yield"
            | "let"
            | "static"
            | "await"
            | "implements"
            | "interface"
            | "package"
            | "private"
            | "protected"
            | "public"
    )
}

const STD_BUILTIN_GLOBALS: &[&str] = &[
    "Math",
    "Object",
    "Array",
    "Number",
    "String",
    "Boolean",
    "Date",
    "JSON",
    "RegExp",
    "Error",
    "TypeError",
    "RangeError",
    "SyntaxError",
    "ReferenceError",
    "URIError",
    "EvalError",
    "Promise",
    "Uint8Array",
    "Int32Array",
    "Uint32Array",
    "Uint16Array",
    "Float64Array",
    "DataView",
    "ArrayBuffer",
    "Map",
    "Set",
    "WeakMap",
    "WeakSet",
    "Symbol",
    "Reflect",
    "Intl",
    "Proxy",
    "BigInt",
    "Function",
    "URL",
    "URLSearchParams",
    "TextEncoder",
    "TextDecoder",
];

fn is_std_builtin(name: &str) -> bool {
    STD_BUILTIN_GLOBALS.contains(&name)
}

struct AliasMetaScan {
    globally_written_names: BTreeSet<String>,
    decl_counts: BTreeMap<SymbolId, usize>,
    decl_spans: BTreeMap<SymbolId, Span>,
    exported_syms: BTreeSet<SymbolId>,
    shorthand_value_spans: BTreeSet<(u32, u32)>,
    delete_target_spans: BTreeSet<(u32, u32)>,
}

impl AliasMetaScan {
    fn collect(unit: &SyntaxUnit<'_, '_>) -> Self {
        let mut scan = Self {
            globally_written_names: BTreeSet::new(),
            decl_counts: BTreeMap::new(),
            decl_spans: BTreeMap::new(),
            exported_syms: BTreeSet::new(),
            shorthand_value_spans: BTreeSet::new(),
            delete_target_spans: BTreeSet::new(),
        };
        let mut visitor = AliasMetaVisitor {
            unit,
            scan: &mut scan,
        };
        visitor.visit_program(unit.program);
        scan
    }

    fn single_decl(&self, sym: SymbolId) -> bool {
        self.decl_counts.get(&sym).copied().unwrap_or(0) == 1
    }
}

struct AliasMetaVisitor<'a, 'b> {
    unit: &'b SyntaxUnit<'a, 'b>,
    scan: &'b mut AliasMetaScan,
}

impl AliasMetaVisitor<'_, '_> {
    fn sym_of(&self, id: &IdentifierReference<'_>) -> Option<SymbolId> {
        let ref_id = id.reference_id.get()?;
        self.unit
            .semantic
            .scoping()
            .get_reference(ref_id)
            .symbol_id()
    }

    fn record_unscoped_write(&mut self, id: &IdentifierReference<'_>) {
        if self.sym_of(id).is_none() {
            self.scan
                .globally_written_names
                .insert(id.name.as_str().to_owned());
        }
    }
}

impl<'a> Visit<'a> for AliasMetaVisitor<'_, '_> {
    fn visit_binding_identifier(&mut self, id: &BindingIdentifier<'a>) {
        if let Some(sym) = id.symbol_id.get() {
            *self.scan.decl_counts.entry(sym).or_default() += 1;
            self.scan.decl_spans.entry(sym).or_insert(id.span);
        }
    }

    fn visit_export_named_declaration(&mut self, export: &ExportNamedDeclaration<'a>) {
        for spec in &export.specifiers {
            if let ModuleExportName::IdentifierReference(id) = &spec.local
                && let Some(sym) = self.sym_of(id)
            {
                self.scan.exported_syms.insert(sym);
            }
        }
        walk::walk_export_named_declaration(self, export);
    }

    fn visit_export_default_declaration(&mut self, export: &ExportDefaultDeclaration<'a>) {
        if let ExportDefaultDeclarationKind::Identifier(id) = &export.declaration
            && let Some(sym) = self.sym_of(id)
        {
            self.scan.exported_syms.insert(sym);
        }
        walk::walk_export_default_declaration(self, export);
    }

    fn visit_object_property(&mut self, prop: &ObjectProperty<'a>) {
        if prop.shorthand
            && let Expression::Identifier(id) = &prop.value
        {
            self.scan
                .shorthand_value_spans
                .insert((id.span.start, id.span.end));
        }
        walk::walk_object_property(self, prop);
    }

    fn visit_assignment_expression(&mut self, assign: &AssignmentExpression<'a>) {
        match &assign.left {
            AssignmentTarget::AssignmentTargetIdentifier(id) => self.record_unscoped_write(id),
            AssignmentTarget::StaticMemberExpression(member) => {
                if let Expression::Identifier(obj) = crate::util::strip_parens(&member.object) {
                    let oname = obj.name.as_str();
                    if ((oname == "module" && member.property.name.as_str() == "exports")
                        || oname == "exports")
                        && let Expression::Identifier(rhs) =
                            crate::util::strip_parens(&assign.right)
                        && let Some(sym) = self.sym_of(rhs)
                    {
                        self.scan.exported_syms.insert(sym);
                    }
                }
            }
            _ => {}
        }
        walk::walk_assignment_expression(self, assign);
    }

    fn visit_update_expression(&mut self, update: &UpdateExpression<'a>) {
        if let SimpleAssignmentTarget::AssignmentTargetIdentifier(id) = &update.argument {
            self.record_unscoped_write(id);
        }
        walk::walk_update_expression(self, update);
    }

    fn visit_unary_expression(&mut self, unary: &UnaryExpression<'a>) {
        if unary.operator == UnaryOperator::Delete
            && let Expression::Identifier(id) = crate::util::strip_parens(&unary.argument)
        {
            self.record_unscoped_write(id);
            self.scan
                .delete_target_spans
                .insert((id.span.start, id.span.end));
        }
        walk::walk_unary_expression(self, unary);
    }
}

fn resolves_to_target<'a>(
    unit: &SyntaxUnit<'a, '_>,
    ref_node_id: NodeId,
    target: &IdentifierReference<'a>,
    expected_sym: Option<SymbolId>,
) -> bool {
    let scoping = unit.semantic.scoping();
    let ref_scope = unit.semantic.nodes().get_node(ref_node_id).scope_id();
    let bound = scoping
        .scope_ancestors(ref_scope)
        .find_map(|sc| scoping.get_binding(sc, target.name));
    bound == expected_sym
}

/// Replaces single-decl immutable aliases of standard ES builtins (`let vp = Math;`)
/// with the unshadowed builtin global at every safe read site and drops dead decls.
fn inline_builtin_aliases<'a>(
    unit: &SyntaxUnit<'a, '_>,
    meta: &AliasMetaScan,
    edits: &mut Vec<Edit>,
    stats: &mut Stats,
) {
    struct AliasFinder<'a, 'b> {
        unit: &'b SyntaxUnit<'a, 'b>,
        meta: &'b AliasMetaScan,
        prior_spans: Vec<(u32, u32)>,
        edits: &'b mut Vec<Edit>,
        stats: &'b mut Stats,
    }
    impl<'a> Visit<'a> for AliasFinder<'a, '_> {
        fn visit_variable_declaration(&mut self, decl: &VariableDeclaration<'a>) {
            let single_decl_stmt = decl.declarations.len() == 1;
            for declarator in &decl.declarations {
                if let BindingPattern::BindingIdentifier(id) = &declarator.id
                    && let Some(sym) = id.symbol_id.get()
                    && self.meta.single_decl(sym)
                    && !self.meta.exported_syms.contains(&sym)
                    && !is_reassigned(self.unit, sym)
                    && let Some(init) = &declarator.init
                    && let Expression::Identifier(rhs) = crate::util::strip_parens(init)
                    && rhs
                        .reference_id
                        .get()
                        .and_then(|r| self.unit.semantic.scoping().get_reference(r).symbol_id())
                        .is_none()
                    && is_std_builtin(rhs.name.as_str())
                    && !self.meta.globally_written_names.contains(rhs.name.as_str())
                {
                    let decl_scope = self.unit.semantic.scoping().symbol_scope_id(sym);
                    let mut all_safe = true;
                    let mut all_replaced = true;
                    let mut repl_spans = Vec::new();
                    for r in self.unit.semantic.symbol_references(sym) {
                        if r.is_write() {
                            all_safe = false;
                            break;
                        }
                        let node = self.unit.semantic.nodes().get_node(r.node_id());
                        let sp = node.kind().span();
                        if (node.scope_id() == decl_scope && sp.start < decl.span.start)
                            || self
                                .meta
                                .shorthand_value_spans
                                .contains(&(sp.start, sp.end))
                            || self.meta.delete_target_spans.contains(&(sp.start, sp.end))
                            || !resolves_to_target(self.unit, r.node_id(), rhs, None)
                        {
                            all_safe = false;
                            all_replaced = false;
                            continue;
                        }
                        if crate::edits::overlaps_any(&self.prior_spans, sp) {
                            all_replaced = false;
                            continue;
                        }
                        repl_spans.push(sp);
                    }
                    if all_safe {
                        for sp in repl_spans {
                            self.edits
                                .push(Edit::new(sp.start, sp.end, rhs.name.as_str()));
                            self.stats.inlined += 1;
                        }
                        if all_replaced
                            && single_decl_stmt
                            && !crate::edits::overlaps_any(&self.prior_spans, decl.span)
                        {
                            let line = crate::util::full_line(self.unit.source, decl.span);
                            self.edits.push(
                                Edit::new(line.start, line.end, "")
                                    .with_reason(crate::edits::EditReason::StringScaffold),
                            );
                            self.stats.dead += 1;
                        }
                    }
                }
            }
            walk::walk_variable_declaration(self, decl);
        }
    }

    let prior_spans = crate::edits::merge_spans(edits);
    let mut finder = AliasFinder {
        unit,
        meta,
        prior_spans,
        edits,
        stats,
    };
    finder.visit_program(unit.program);
}

enum CopyTarget<'a> {
    BuiltinGlobal(&'a IdentifierReference<'a>),
    ImmutableLocal(SymbolId, &'a IdentifierReference<'a>),
}

/// Propagates function-local single-write copies (`r_2 = e;`, `r_16 = Object;`)
/// and adjacent single-use temps (`r_3 = rhs; return e(r_3);`).
fn propagate_local_copies<'a>(
    unit: &SyntaxUnit<'a, '_>,
    meta: &AliasMetaScan,
    edits: &mut Vec<Edit>,
    stats: &mut Stats,
) {
    struct LocalCopyPass<'a, 'b> {
        unit: &'b SyntaxUnit<'a, 'b>,
        meta: &'b AliasMetaScan,
        prior_spans: Vec<(u32, u32)>,
        claimed: Vec<(u32, u32)>,
        edits: &'b mut Vec<Edit>,
        stats: &'b mut Stats,
    }

    impl<'a> LocalCopyPass<'a, '_> {
        fn span_busy(&self, sp: Span) -> bool {
            crate::edits::overlaps_any(&self.prior_spans, sp)
                || self
                    .claimed
                    .iter()
                    .any(|&(s, e)| sp.start < e && sp.end > s)
        }

        fn sym_of(&self, id: &IdentifierReference<'_>) -> Option<SymbolId> {
            let ref_id = id.reference_id.get()?;
            self.unit
                .semantic
                .scoping()
                .get_reference(ref_id)
                .symbol_id()
        }

        fn write_count(&self, sym: SymbolId) -> usize {
            self.unit
                .semantic
                .symbol_references(sym)
                .filter(|r| r.is_write())
                .count()
        }

        fn extract_single_assign<'s>(
            &self,
            stmt: &'s Statement<'a>,
        ) -> Option<(SymbolId, &'s Expression<'a>, Span, u32)> {
            let Statement::ExpressionStatement(es) = stmt else {
                return None;
            };
            let Expression::AssignmentExpression(assign) =
                crate::util::strip_parens(&es.expression)
            else {
                return None;
            };
            if assign.operator != AssignmentOperator::Assign {
                return None;
            }
            let AssignmentTarget::AssignmentTargetIdentifier(id) = &assign.left else {
                return None;
            };
            let sym = self.sym_of(id)?;
            if !self.meta.single_decl(sym) || self.write_count(sym) != 1 {
                return None;
            }
            Some((sym, &assign.right, stmt.span(), assign.span.end))
        }

        fn process_stmt_list(&mut self, stmts: &[Statement<'a>]) {
            for idx in 0..stmts.len() {
                let stmt = &stmts[idx];
                let Some((sym, rhs, def_span, def_end)) = self.extract_single_assign(stmt) else {
                    continue;
                };
                if self.meta.exported_syms.contains(&sym) || self.span_busy(def_span) {
                    continue;
                }

                // Rule A: immutable identifier / unshadowed core-builtin copy.
                let copy_target =
                    if let Expression::Identifier(rhs_id) = crate::util::strip_parens(rhs) {
                        match self.sym_of(rhs_id) {
                            None if is_std_builtin(rhs_id.name.as_str())
                                && !self
                                    .meta
                                    .globally_written_names
                                    .contains(rhs_id.name.as_str()) =>
                            {
                                Some(CopyTarget::BuiltinGlobal(rhs_id))
                            }
                            Some(rhs_sym)
                                if rhs_sym != sym
                                    && self.meta.single_decl(rhs_sym)
                                    && self.write_count(rhs_sym) == 0
                                    && self
                                        .meta
                                        .decl_spans
                                        .get(&rhs_sym)
                                        .is_some_and(|sp| sp.end <= def_span.start) =>
                            {
                                Some(CopyTarget::ImmutableLocal(rhs_sym, rhs_id))
                            }
                            _ => None,
                        }
                    } else {
                        None
                    };

                if let Some(target) = copy_target {
                    let (target_id, expected_sym) = match target {
                        CopyTarget::BuiltinGlobal(n) => (n, None),
                        CopyTarget::ImmutableLocal(s, n) => (n, Some(s)),
                    };
                    let mut read_spans = Vec::new();
                    let mut ok = true;
                    for r in self.unit.semantic.symbol_references(sym) {
                        if r.is_write() {
                            continue;
                        }
                        let sp = self
                            .unit
                            .semantic
                            .nodes()
                            .get_node(r.node_id())
                            .kind()
                            .span();
                        if sp.start < def_end
                            || self
                                .meta
                                .shorthand_value_spans
                                .contains(&(sp.start, sp.end))
                            || self.meta.delete_target_spans.contains(&(sp.start, sp.end))
                            || self.span_busy(sp)
                            || !resolves_to_target(self.unit, r.node_id(), target_id, expected_sym)
                        {
                            ok = false;
                            break;
                        }
                        read_spans.push(sp);
                    }
                    if ok {
                        let line = crate::util::full_line(self.unit.source, def_span);
                        self.claimed.push((def_span.start, def_span.end));
                        self.edits.push(
                            Edit::new(line.start, line.end, "")
                                .with_reason(crate::edits::EditReason::StringScaffold),
                        );
                        self.stats.dead += 1;
                        for sp in read_spans {
                            self.claimed.push((sp.start, sp.end));
                            self.edits
                                .push(Edit::new(sp.start, sp.end, target_id.name.as_str()));
                            self.stats.inlined += 1;
                        }
                        continue;
                    }
                }

                // Rule B: adjacent single-use temp immediately consumed in `stmts[idx + 1]`.
                if idx + 1 >= stmts.len()
                    || matches!(
                        crate::util::strip_parens(rhs),
                        Expression::AwaitExpression(_)
                    )
                {
                    continue;
                }
                let next_stmt = &stmts[idx + 1];
                if self.span_busy(next_stmt.span()) {
                    continue;
                }
                let mut single_read: Option<Span> = None;
                let mut read_count = 0usize;
                let mut refs_ok = true;
                for r in self.unit.semantic.symbol_references(sym) {
                    if r.is_write() {
                        continue;
                    }
                    read_count += 1;
                    let sp = self
                        .unit
                        .semantic
                        .nodes()
                        .get_node(r.node_id())
                        .kind()
                        .span();
                    if sp.start < next_stmt.span().start || sp.end > next_stmt.span().end {
                        refs_ok = false;
                        break;
                    }
                    single_read = Some(sp);
                }
                if !refs_ok || read_count != 1 {
                    continue;
                }
                let Some(read_sp) = single_read else {
                    continue;
                };
                if self.span_busy(read_sp) {
                    continue;
                }
                let consumed_cleanly = match next_stmt {
                    Statement::ReturnStatement(ret) => {
                        if let Some(arg) = &ret.argument {
                            match crate::util::strip_parens(arg) {
                                Expression::Identifier(id) if id.span == read_sp => true,
                                Expression::CallExpression(call)
                                    if !call.optional && call.arguments.len() == 1 =>
                                {
                                    let callee_pure = match crate::util::strip_parens(&call.callee)
                                    {
                                        Expression::Identifier(fn_id) => match self.sym_of(fn_id) {
                                            Some(fn_sym) => {
                                                self.write_count(fn_sym) == 0
                                                    && !self.meta.exported_syms.contains(&fn_sym)
                                            }
                                            None => is_std_builtin(fn_id.name.as_str()),
                                        },
                                        _ => false,
                                    };
                                    callee_pure
                                        && call.arguments[0].as_expression().is_some_and(|a| {
                                            matches!(
                                                crate::util::strip_parens(a),
                                                Expression::Identifier(id) if id.span == read_sp
                                            )
                                        })
                                }
                                _ => false,
                            }
                        } else {
                            false
                        }
                    }
                    Statement::ExpressionStatement(es) => {
                        if let Expression::AssignmentExpression(assign) =
                            crate::util::strip_parens(&es.expression)
                            && assign.operator == AssignmentOperator::Assign
                            && let AssignmentTarget::AssignmentTargetIdentifier(lhs_id) =
                                &assign.left
                            && self.sym_of(lhs_id) != Some(sym)
                            && matches!(
                                crate::util::strip_parens(&assign.right),
                                Expression::Identifier(id) if id.span == read_sp
                            )
                        {
                            true
                        } else {
                            false
                        }
                    }
                    _ => false,
                };
                if !consumed_cleanly {
                    continue;
                }
                let raw = crate::util::slice(self.unit.source, rhs.span()).trim();
                let rendered = if matches!(
                    crate::util::strip_parens(rhs),
                    Expression::SequenceExpression(_)
                ) && !matches!(rhs, Expression::ParenthesizedExpression(_))
                {
                    format!("({raw})")
                } else {
                    raw.to_owned()
                };
                let line = crate::util::full_line(self.unit.source, def_span);
                self.claimed.push((def_span.start, def_span.end));
                self.claimed.push((read_sp.start, read_sp.end));
                self.edits.push(
                    Edit::new(line.start, line.end, "")
                        .with_reason(crate::edits::EditReason::StringScaffold),
                );
                self.edits
                    .push(Edit::new(read_sp.start, read_sp.end, rendered));
                self.stats.dead += 1;
                self.stats.inlined += 1;
            }
        }
    }

    impl<'a> Visit<'a> for LocalCopyPass<'a, '_> {
        fn visit_function_body(&mut self, body: &FunctionBody<'a>) {
            self.process_stmt_list(&body.statements);
            walk::walk_function_body(self, body);
        }
    }

    let prior_spans = crate::edits::merge_spans(edits);
    let mut pass = LocalCopyPass {
        unit,
        meta,
        prior_spans,
        claimed: Vec::new(),
        edits,
        stats,
    };
    pass.visit_program(unit.program);
}
