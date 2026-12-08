//! Static unpacking for dynamic code wrappers (`eval`, `Function`, packers,
//! JSFuck, JJEncode, AAEncode, and `js-confuser` RGF).
//!
//! Instead of executing untrusted code in a JavaScript runtime, this pass runs
//! the bounded pure interpreter ([`crate::eval::Machine`]) with sink capture
//! enabled. When a top-level statement constructs a constant source string and
//! hands it to `eval(src)` or `Function(src)()`, the machine captures `src`
//! without running host side effects, validates `src` with `oxc_parser`, and
//! splices the unpacked source directly into the module.
//!
//! Separately, `new Function(p1, ..., body)` / `Function(p1, ..., body)`
//! expressions whose arguments are constant strings (e.g. `js-confuser` RGF)
//! are rewritten into ordinary `function(p1, ...) { <body> }` expressions.

use std::collections::BTreeSet;
use std::path::Path;

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::UnaryOperator;

use crate::edits::Edit;
use crate::eval::{EvalError, Machine};
use crate::transform::Stats;
use prism::SyntaxUnit;

/// Maximum unpacked source size per site (8 MiB), preventing zip-bomb DoS.
const MAX_UNPACK_BYTES: usize = 8 * 1024 * 1024;

/// Runs static unpacking over one parsed module.
pub fn run<'a>(
    unit: &SyntaxUnit<'a, '_>,
    machine: &mut Machine<'a>,
    edits: &mut Vec<Edit>,
    stats: &mut Stats,
) {
    unpack_top_level_sinks(unit, edits, stats);
    unpack_rgf_functions(unit, edits, stats);
    fold_proxy_reads(unit, machine, edits, stats);
}

/// Statically evaluates property reads on pure `new Proxy(target, { get })`
/// bindings whose target and `get` trap are self-contained inside `Machine`.
fn fold_proxy_reads<'a>(
    unit: &SyntaxUnit<'a, '_>,
    machine: &mut Machine<'a>,
    edits: &mut Vec<Edit>,
    stats: &mut Stats,
) {
    if !unit.source.contains("Proxy") {
        return;
    }
    let mut has_new_proxy = HasNewProxy(false);
    has_new_proxy.visit_program(unit.program);
    if !has_new_proxy.0 {
        return;
    }
    // Find immutable root-scope bindings whose evaluated value in `machine` is `Value::Proxy`.
    let scoping = unit.semantic.scoping();
    let root_scope = scoping.root_scope_id();
    let mut proxy_syms: std::collections::BTreeMap<oxc_semantic::SymbolId, String> =
        std::collections::BTreeMap::new();
    for sym in scoping.symbol_ids() {
        if scoping.symbol_scope_id(sym) != root_scope {
            continue;
        }
        let name = scoping.symbol_name(sym);
        if matches!(machine.lookup(0, name), Some(crate::eval::Value::Proxy(_)))
            && !scoping.get_resolved_references(sym).any(|r| r.is_write())
        {
            proxy_syms.insert(sym, name.to_owned());
        }
    }
    if proxy_syms.is_empty() {
        return;
    }

    // Record single-declarator `const`/`let` `new Proxy(target, handler)` statements
    // so once every read of a proxy binding is folded, the dead proxy declaration
    // can be removed cleanly (clearing `anti_analysis.proxy_trap`).
    let mut proxy_decl_spans: std::collections::BTreeMap<oxc_semantic::SymbolId, Span> =
        std::collections::BTreeMap::new();
    for stmt in &unit.program.body {
        if let Statement::VariableDeclaration(decl) = stmt
            && matches!(
                decl.kind,
                VariableDeclarationKind::Const | VariableDeclarationKind::Let
            )
            && decl.declarations.len() == 1
            && let BindingPattern::BindingIdentifier(id) = &decl.declarations[0].id
            && let Some(sym) = id.symbol_id.get()
            && proxy_syms.contains_key(&sym)
            && let Some(Expression::NewExpression(ne)) = &decl.declarations[0].init
            && matches!(&ne.callee, Expression::Identifier(cid) if cid.name.as_str() == "Proxy")
            && ne.arguments.len() == 2
            && ne
                .arguments
                .iter()
                .all(|a| a.as_expression().is_some_and(is_pure_proxy_arg))
        {
            proxy_decl_spans.insert(sym, decl.span);
        }
    }

    let mut lhs = ProxyLhsScan::default();
    lhs.visit_program(unit.program);

    let mut folded_counts: std::collections::BTreeMap<oxc_semantic::SymbolId, usize> =
        std::collections::BTreeMap::new();
    let mut visitor = ProxyReadFold {
        unit,
        machine,
        proxy_syms: &proxy_syms,
        lhs: &lhs.spans,
        folded_counts: &mut folded_counts,
        edits,
        stats,
    };
    visitor.visit_program(unit.program);

    for (sym, decl_span) in proxy_decl_spans {
        let total_refs = scoping.get_resolved_references(sym).count();
        let folded = folded_counts.get(&sym).copied().unwrap_or(0);
        if total_refs > 0 && folded == total_refs {
            let full = crate::util::full_line(unit.source, decl_span);
            edits.push(
                Edit::new(full.start, full.end, "")
                    .with_reason(crate::edits::EditReason::StringScaffold),
            );
            stats.dead += 1;
        }
    }
}

fn is_pure_proxy_arg(expr: &Expression<'_>) -> bool {
    match expr {
        Expression::ObjectExpression(obj) => obj.properties.iter().all(|p| match p {
            ObjectPropertyKind::ObjectProperty(prop) => {
                !prop.computed
                    && matches!(
                        &prop.value,
                        Expression::StringLiteral(_)
                            | Expression::NumericLiteral(_)
                            | Expression::BooleanLiteral(_)
                            | Expression::NullLiteral(_)
                            | Expression::FunctionExpression(_)
                            | Expression::ArrowFunctionExpression(_)
                    )
            }
            ObjectPropertyKind::SpreadProperty(_) => false,
        }),
        _ => false,
    }
}

struct HasNewProxy(bool);

impl<'a> Visit<'a> for HasNewProxy {
    fn visit_new_expression(&mut self, expr: &NewExpression<'a>) {
        if matches!(&expr.callee, Expression::Identifier(id) if id.name.as_str() == "Proxy") {
            self.0 = true;
            return;
        }
        walk::walk_new_expression(self, expr);
    }
}

#[derive(Default)]
struct ProxyLhsScan {
    spans: BTreeSet<(u32, u32)>,
}

impl<'a> Visit<'a> for ProxyLhsScan {
    fn visit_assignment_expression(&mut self, assign: &AssignmentExpression<'a>) {
        let sp = assign.left.span();
        self.spans.insert((sp.start, sp.end));
        walk::walk_assignment_expression(self, assign);
    }

    fn visit_update_expression(&mut self, update: &UpdateExpression<'a>) {
        let sp = update.argument.span();
        self.spans.insert((sp.start, sp.end));
        walk::walk_update_expression(self, update);
    }

    fn visit_unary_expression(&mut self, unary: &UnaryExpression<'a>) {
        if unary.operator == UnaryOperator::Delete {
            let sp = unary.argument.span();
            self.spans.insert((sp.start, sp.end));
        }
        walk::walk_unary_expression(self, unary);
    }
}

struct ProxyReadFold<'a, 'ast, 'u, 'b> {
    unit: &'u SyntaxUnit<'a, 'ast>,
    machine: &'b mut Machine<'a>,
    proxy_syms: &'b std::collections::BTreeMap<oxc_semantic::SymbolId, String>,
    lhs: &'b BTreeSet<(u32, u32)>,
    folded_counts: &'b mut std::collections::BTreeMap<oxc_semantic::SymbolId, usize>,
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
}

impl<'a, 'ast, 'u, 'b> ProxyReadFold<'a, 'ast, 'u, 'b> {
    fn proxy_sym_and_name(&self, expr: &Expression<'a>) -> Option<(oxc_semantic::SymbolId, &str)> {
        let Expression::Identifier(id) = expr else {
            return None;
        };
        let sym = id
            .reference_id
            .get()
            .and_then(|r| self.unit.semantic.scoping().get_reference(r).symbol_id())?;
        self.proxy_syms.get(&sym).map(|name| (sym, name.as_str()))
    }

    fn try_fold_member(&mut self, span: Span, object: &Expression<'a>, key: &str) -> bool {
        if self.lhs.contains(&(span.start, span.end)) {
            return false;
        }
        let Some((sym, name)) = self
            .proxy_sym_and_name(object)
            .map(|(s, n)| (s, n.to_owned()))
        else {
            return false;
        };
        let Some(proxy_val) = self.machine.lookup(0, &name) else {
            return false;
        };
        self.machine.begin_trial();
        let result = match self.machine.read_named_public(proxy_val, key) {
            Ok(val) => val,
            Err(_) => {
                self.machine.rollback_trial();
                return false;
            }
        };
        let empty = BTreeSet::new();
        let allowed = self.machine.trial_allows(&empty);
        let rendered = if allowed {
            self.machine.render(result)
        } else {
            None
        };
        self.machine.rollback_trial();
        let Some(rendered) = rendered else {
            return false;
        };
        self.edits.push(Edit::new(span.start, span.end, rendered));
        *self.folded_counts.entry(sym).or_default() += 1;
        self.stats.objects += 1;
        true
    }
}

impl<'a, 'ast, 'u, 'b> Visit<'a> for ProxyReadFold<'a, 'ast, 'u, 'b> {
    fn visit_static_member_expression(&mut self, member: &StaticMemberExpression<'a>) {
        if !member.optional
            && self.try_fold_member(member.span, &member.object, member.property.name.as_str())
        {
            return;
        }
        walk::walk_static_member_expression(self, member);
    }

    fn visit_computed_member_expression(&mut self, member: &ComputedMemberExpression<'a>) {
        if !member.optional
            && let Some(key) = crate::util::static_member_key(&member.expression)
            && self.try_fold_member(member.span, &member.object, &key)
        {
            return;
        }
        walk::walk_computed_member_expression(self, member);
    }
}

/// Evaluates top-level statements sequentially in a bounded machine with
/// `capture_sink = true`. When a statement hands a statically computed source
/// string to `eval(...)` or invokes a dynamic `Function(...)()`, replaces the
/// statement (and any dead setup statements that only fed it) with the parsed
/// unpacked source.
fn unpack_top_level_sinks(unit: &SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    // Fast syntactic gate: only pay interpreter setup when the file contains a
    // plausible dynamic-code sink or esoteric constructor indirection.
    let src = unit.source;
    let has_candidate = src.contains("eval")
        || src.contains("Function")
        || src.contains("constructor")
        || src.contains("import(")
        || src.contains("$=~[]")
        || src.contains("$ = ~[]")
        || src.contains("$.$")
        || src.contains("[][");
    if !has_candidate {
        return;
    }

    let mut machine = Machine::with_allocator(unit.allocator);
    machine.set_capture_sink(true);
    machine.set_step_budget(2_000_000);
    if machine.hoist_program(unit.program).is_err() {
        return;
    }

    // Track preceding pure setup statements (like JJEncode `$=~[]; $={...};`,
    // AAEncode `ﾟωﾟﾉ = "...";`, or GlassWorm `for (const ch of payload)` loops)
    // that executed cleanly inside `Machine` and only wrote to specific root
    // bindings. When a subsequent statement unpacks, any setup statement whose
    // written roots are neither needed by the unpacked code nor by surviving
    // statements is removed cleanly without leaving dangling references.
    let mut preamble_stmts: Vec<(Span, BTreeSet<String>, BTreeSet<String>)> = Vec::new();
    let body = &unit.program.body;

    for (idx, statement) in body.iter().enumerate() {
        match statement {
            Statement::FunctionDeclaration(_) => continue,
            Statement::VariableDeclaration(_)
            | Statement::ExpressionStatement(_)
            | Statement::ForOfStatement(_)
            | Statement::ForStatement(_)
            | Statement::WhileStatement(_)
            | Statement::DoWhileStatement(_)
            | Statement::IfStatement(_)
            | Statement::BlockStatement(_)
            | Statement::SwitchStatement(_)
            | Statement::TryStatement(_)
            | Statement::LabeledStatement(_) => {}
            _ => break,
        }
        match machine.eval_statement_capture(statement) {
            Ok(()) => {
                if let Some((written, refs)) = pure_preamble_stmt_summary(statement) {
                    preamble_stmts.push((statement.span(), written, refs));
                }
            }
            Err(EvalError::CapturedSource(unpacked)) => {
                let trimmed = unpacked.trim();
                if trimmed.is_empty() || trimmed.len() > MAX_UNPACK_BYTES {
                    continue;
                }
                if !parses_cleanly(trimmed) {
                    continue;
                }
                let replacement = if trimmed.ends_with(';') || trimmed.ends_with('}') {
                    trimmed.to_owned()
                } else {
                    format!("{trimmed};")
                };
                let span = statement.span();
                edits.push(
                    Edit::new(span.start, span.end, replacement)
                        .with_reason(crate::edits::EditReason::StringScaffold),
                );
                stats.calls += 1;

                // Prune preceding preamble statements whose written names are
                // not transitively needed by trailing statements, unpacked
                // code, or any kept preamble statement.
                let mut live_idents = collect_ident_names_in_slice(&body[idx + 1..]);
                live_idents.extend(collect_ident_names_in_source(trimmed));
                // Any statement in `0..idx` that we didn't track in
                // `preamble_stmts` (e.g. a non-simple statement or FunctionDecl)
                // stays alive, so include its identifiers in `live_idents`.
                let tracked_spans: BTreeSet<(u32, u32)> = preamble_stmts
                    .iter()
                    .map(|(sp, _, _)| (sp.start, sp.end))
                    .collect();
                for s in &body[..idx] {
                    let sp = s.span();
                    if !tracked_spans.contains(&(sp.start, sp.end)) {
                        let mut c = IdentCollector::default();
                        c.visit_statement(s);
                        live_idents.extend(c.names);
                    }
                }
                let mut keep = vec![false; preamble_stmts.len()];
                loop {
                    let mut changed = false;
                    for (i, (_, written, refs)) in preamble_stmts.iter().enumerate() {
                        if keep[i] {
                            continue;
                        }
                        if written.is_empty() || written.iter().any(|n| live_idents.contains(n)) {
                            keep[i] = true;
                            live_idents.extend(refs.iter().cloned());
                            changed = true;
                        }
                    }
                    if !changed {
                        break;
                    }
                }
                for (i, (pre_span, _, _)) in preamble_stmts.iter().enumerate() {
                    if !keep[i] {
                        let line_span = crate::util::full_line(unit.source, *pre_span);
                        edits.push(
                            Edit::new(line_span.start, line_span.end, "")
                                .with_reason(crate::edits::EditReason::StringScaffold),
                        );
                        stats.dead += 1;
                    }
                }
                // One top-level unpack per round; fixpoint handles nested layers.
                return;
            }
            Err(_) => {
                // Keep scanning subsequent top-level statements only if this
                // statement could not have mutated prelude state we rely on.
                break;
            }
        }
    }
}

/// Rewrites `new Function(p1, ..., body)`, `Function(p1, ..., body)`, and
/// `(async/generator function(){}).constructor(p1, ..., body)` when every
/// argument is a constant string literal (e.g. `js-confuser` RGF).
fn unpack_rgf_functions(unit: &SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    if !unit.source.contains("Function") && !unit.source.contains("constructor") {
        return;
    }
    let mut visitor = RgfVisitor {
        unit,
        edits,
        stats,
        fn_depth: 0,
    };
    visitor.visit_program(unit.program);
}

struct RgfVisitor<'a, 'b> {
    unit: &'b SyntaxUnit<'a, 'b>,
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
    fn_depth: u32,
}

impl<'a> RgfVisitor<'a, '_> {
    fn fn_ctor_kind(&self, expr: &Expression<'a>) -> Option<(bool, bool)> {
        let stripped = crate::util::strip_parens(expr);
        if let Expression::Identifier(ident) = stripped {
            if ident.name.as_str() == "Function"
                && ident
                    .reference_id
                    .get()
                    .and_then(|id| self.unit.semantic.scoping().get_reference(id).symbol_id())
                    .is_none()
            {
                return Some((false, false));
            }
            return None;
        }
        let target = match stripped {
            Expression::StaticMemberExpression(member)
                if member.property.name.as_str() == "constructor" =>
            {
                &member.object
            }
            Expression::ComputedMemberExpression(member)
                if crate::util::static_member_key(&member.expression).as_deref()
                    == Some("constructor") =>
            {
                &member.object
            }
            _ => return None,
        };
        Self::fn_literal_kind(target)
    }

    fn fn_literal_kind(expr: &Expression<'_>) -> Option<(bool, bool)> {
        match crate::util::strip_parens(expr) {
            Expression::FunctionExpression(f) => Some((f.r#async, f.generator)),
            Expression::ArrowFunctionExpression(a) => Some((a.r#async, false)),
            Expression::CallExpression(call)
                if call.arguments.len() == 1
                    && matches!(
                        crate::util::strip_parens(&call.callee),
                        Expression::StaticMemberExpression(m)
                            if matches!(&m.object, Expression::Identifier(o) if o.name.as_str() == "Object")
                                && m.property.name.as_str() == "getPrototypeOf"
                    ) =>
            {
                let inner = call.arguments[0].as_expression()?;
                match crate::util::strip_parens(inner) {
                    Expression::FunctionExpression(f) => Some((f.r#async, f.generator)),
                    Expression::ArrowFunctionExpression(a) => Some((a.r#async, false)),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn try_rewrite_function_ctor(
        &mut self,
        span: Span,
        arguments: &[Argument<'a>],
        is_async: bool,
        is_generator: bool,
    ) -> bool {
        if arguments.is_empty() {
            return false;
        }
        let mut strings = Vec::with_capacity(arguments.len());
        for arg in arguments {
            let Some(Expression::StringLiteral(lit)) = arg.as_expression() else {
                return false;
            };
            let Some(text) = lit.value.as_str() else {
                return false;
            };
            strings.push(text.to_owned());
        }
        let body = strings.pop().unwrap_or_default();
        if body.len() > MAX_UNPACK_BYTES {
            return false;
        }
        let params = strings.join(", ");
        let prefix = match (is_async, is_generator) {
            (true, true) => "async function*",
            (true, false) => "async function",
            (false, true) => "function*",
            (false, false) => "function",
        };
        let candidate = format!("({prefix}({params}) {{\n{body}\n}})");
        if !rgf_candidate_safe(&candidate, self.fn_depth > 0) {
            return false;
        }
        self.edits.push(Edit::new(span.start, span.end, candidate));
        self.stats.inlined += 1;
        true
    }
}

impl<'a> Visit<'a> for RgfVisitor<'a, '_> {
    fn visit_function(&mut self, func: &Function<'a>, flags: oxc_syntax::scope::ScopeFlags) {
        self.fn_depth += 1;
        walk::walk_function(self, func, flags);
        self.fn_depth -= 1;
    }

    fn visit_arrow_function_expression(&mut self, arrow: &ArrowFunctionExpression<'a>) {
        self.fn_depth += 1;
        walk::walk_arrow_function_expression(self, arrow);
        self.fn_depth -= 1;
    }

    fn visit_new_expression(&mut self, expr: &NewExpression<'a>) {
        if let Some((is_async, is_generator)) = self.fn_ctor_kind(&expr.callee)
            && self.try_rewrite_function_ctor(expr.span, &expr.arguments, is_async, is_generator)
        {
            return;
        }
        walk::walk_new_expression(self, expr);
    }

    fn visit_call_expression(&mut self, expr: &CallExpression<'a>) {
        if let Some((is_async, is_generator)) = self.fn_ctor_kind(&expr.callee)
            && self.try_rewrite_function_ctor(expr.span, &expr.arguments, is_async, is_generator)
        {
            return;
        }
        walk::walk_call_expression(self, expr);
    }
}

fn rgf_candidate_safe(source: &str, inside_function: bool) -> bool {
    let analyzed = prism::analyze_file(Path::new("unpacked.js"), source, |unit| {
        if !inside_function {
            return true;
        }
        // Inside an enclosing function, `new Function(...)` executes in global
        // scope; converting it to a function expression is only sound when the
        // body has no free identifier references that could accidentally
        // capture an enclosing local variable.
        let mut has_free = HasUnresolvedRef {
            semantic: unit.semantic,
            found: false,
        };
        has_free.visit_program(unit.program);
        !has_free.found
    });
    !analyzed.fatal_error && analyzed.diagnostics.is_empty() && analyzed.value
}

struct HasUnresolvedRef<'s, 'a> {
    semantic: &'s oxc_semantic::Semantic<'a>,
    found: bool,
}

impl<'a> Visit<'a> for HasUnresolvedRef<'_, 'a> {
    fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
        if let Some(ref_id) = id.reference_id.get()
            && self
                .semantic
                .scoping()
                .get_reference(ref_id)
                .symbol_id()
                .is_none()
        {
            self.found = true;
        }
    }
}

fn parses_cleanly(source: &str) -> bool {
    let analyzed = prism::analyze_file(Path::new("unpacked.js"), source, |_| ());
    !analyzed.fatal_error && analyzed.diagnostics.is_empty()
}

fn pure_preamble_stmt_summary(
    statement: &Statement<'_>,
) -> Option<(BTreeSet<String>, BTreeSet<String>)> {
    if let Some(written) = simple_written_roots(statement) {
        let mut refs = IdentCollector::default();
        refs.visit_statement(statement);
        for name in &written {
            refs.names.remove(name);
        }
        return Some((written, refs.names));
    }
    let mut scan = ControlFlowWriteScan::default();
    scan.visit_statement(statement);
    let mut external_writes = BTreeSet::new();
    for name in &scan.writes {
        if !scan.lexical_locals.contains(name) {
            external_writes.insert(name.clone());
        }
    }
    for name in &scan.var_decls {
        external_writes.insert(name.clone());
    }
    if external_writes.is_empty() {
        return None;
    }
    let mut refs = IdentCollector::default();
    refs.visit_statement(statement);
    for local in &scan.lexical_locals {
        refs.names.remove(local);
    }
    Some((external_writes, refs.names))
}

#[derive(Default)]
struct ControlFlowWriteScan {
    lexical_locals: BTreeSet<String>,
    var_decls: BTreeSet<String>,
    writes: BTreeSet<String>,
}

impl<'a> Visit<'a> for ControlFlowWriteScan {
    fn visit_variable_declaration(&mut self, decl: &VariableDeclaration<'a>) {
        for d in &decl.declarations {
            if let BindingPattern::BindingIdentifier(id) = &d.id {
                let name = id.name.as_str().to_owned();
                if decl.kind == VariableDeclarationKind::Var {
                    self.var_decls.insert(name);
                } else {
                    self.lexical_locals.insert(name);
                }
            }
        }
        walk::walk_variable_declaration(self, decl);
    }

    fn visit_assignment_expression(&mut self, assign: &AssignmentExpression<'a>) {
        let _ = collect_written_root_name_for_target(&assign.left, &mut self.writes);
        walk::walk_assignment_expression(self, assign);
    }

    fn visit_update_expression(&mut self, update: &UpdateExpression<'a>) {
        if let SimpleAssignmentTarget::AssignmentTargetIdentifier(id) = &update.argument {
            self.writes.insert(id.name.as_str().to_owned());
        } else if let SimpleAssignmentTarget::StaticMemberExpression(m) = &update.argument
            && let Some(n) = root_ident_name(&m.object)
        {
            self.writes.insert(n);
        } else if let SimpleAssignmentTarget::ComputedMemberExpression(m) = &update.argument
            && let Some(n) = root_ident_name(&m.object)
        {
            self.writes.insert(n);
        }
        walk::walk_update_expression(self, update);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if let Expression::StaticMemberExpression(m) = &call.callee
            && matches!(
                m.property.name.as_str(),
                "push" | "pop" | "shift" | "unshift" | "splice" | "reverse" | "set"
            )
            && let Some(n) = root_ident_name(&m.object)
        {
            self.writes.insert(n);
        }
        walk::walk_call_expression(self, call);
    }
}

fn simple_written_roots(statement: &Statement<'_>) -> Option<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    match statement {
        Statement::VariableDeclaration(decl) => {
            for d in &decl.declarations {
                if let BindingPattern::BindingIdentifier(id) = &d.id {
                    names.insert(id.name.as_str().to_owned());
                } else {
                    return None;
                }
            }
            Some(names)
        }
        Statement::ExpressionStatement(stmt) => {
            collect_written_root_names(&stmt.expression, &mut names).then_some(names)
        }
        _ => None,
    }
}

fn collect_written_root_name_for_target(
    target: &AssignmentTarget<'_>,
    out: &mut BTreeSet<String>,
) -> bool {
    match target {
        AssignmentTarget::AssignmentTargetIdentifier(id) => {
            out.insert(id.name.as_str().to_owned());
            true
        }
        AssignmentTarget::StaticMemberExpression(m) => {
            root_ident_name(&m.object).is_some_and(|n| {
                out.insert(n);
                true
            })
        }
        AssignmentTarget::ComputedMemberExpression(m) => {
            root_ident_name(&m.object).is_some_and(|n| {
                out.insert(n);
                true
            })
        }
        _ => false,
    }
}

fn collect_written_root_names(expr: &Expression<'_>, out: &mut BTreeSet<String>) -> bool {
    match expr {
        Expression::SequenceExpression(seq) => seq
            .expressions
            .iter()
            .all(|e| collect_written_root_names(e, out)),
        Expression::ParenthesizedExpression(p) => collect_written_root_names(&p.expression, out),
        Expression::AssignmentExpression(assign) => {
            collect_written_root_name_for_target(&assign.left, out)
        }
        _ => false,
    }
}

fn root_ident_name(expr: &Expression<'_>) -> Option<String> {
    match expr {
        Expression::Identifier(id) => Some(id.name.as_str().to_owned()),
        Expression::StaticMemberExpression(m) => root_ident_name(&m.object),
        Expression::ComputedMemberExpression(m) => root_ident_name(&m.object),
        Expression::ParenthesizedExpression(p) => root_ident_name(&p.expression),
        _ => None,
    }
}

#[derive(Default)]
struct IdentCollector {
    names: BTreeSet<String>,
}

impl<'a> Visit<'a> for IdentCollector {
    fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
        self.names.insert(id.name.as_str().to_owned());
    }
}

fn collect_ident_names_in_slice(stmts: &[Statement<'_>]) -> BTreeSet<String> {
    let mut c = IdentCollector::default();
    for s in stmts {
        c.visit_statement(s);
    }
    c.names
}

fn collect_ident_names_in_source(source: &str) -> BTreeSet<String> {
    let analyzed = prism::analyze_file(Path::new("unpacked.js"), source, |unit| {
        let mut c = IdentCollector::default();
        c.visit_program(unit.program);
        c.names
    });
    analyzed.value
}
