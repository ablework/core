//! Reconstructs idiomatic ESM `import`/`export` syntax from Webpack 4/5
//! runtime helpers (`__webpack_require__.{r,d,n,o,g}`) and Babel/TypeScript
//! CommonJS `__esModule` boilerplate.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::{Semantic, SymbolId};
use oxc_span::{GetSpan, Span};

use crate::edits::{Edit, apply, normalize};
use crate::util::{full_line, slice, strip_parens};

/// Lifts Webpack runtime helpers (`req.r`, `req.d`, `req.o`, `req.g`) into
/// standard ES module `export` / `globalThis` / `Object.prototype.hasOwnProperty`
/// expressions when parse verification succeeds.
#[must_use]
pub fn lift_webpack_esm(code: &str, require_param: Option<&str>) -> String {
    let req_name = require_param.unwrap_or("__webpack_require__");
    if !code.contains(req_name) {
        return code.to_owned();
    }
    let analyzed = prism::analyze_file(Path::new("webpack_esm.js"), code, |unit| {
        let mut visitor = WebpackEsmVisitor {
            source: unit.source,
            req_name,
            edits: Vec::new(),
        };
        visitor.visit_program(unit.program);
        visitor.edits
    });
    if analyzed.fatal_error || analyzed.value.is_empty() {
        return code.to_owned();
    }
    let candidate = apply(code, &normalize(analyzed.value));
    let check = prism::analyze_file(Path::new("webpack_esm_out.js"), &candidate, |_| ());
    if !check.fatal_error && check.diagnostics.is_empty() {
        candidate
    } else {
        code.to_owned()
    }
}

struct WebpackEsmVisitor<'a> {
    source: &'a str,
    req_name: &'a str,
    edits: Vec<Edit>,
}

impl WebpackEsmVisitor<'_> {
    fn is_req_prop(&self, expr: &Expression<'_>, wanted: &str) -> bool {
        let Expression::StaticMemberExpression(m) = strip_parens(expr) else {
            return false;
        };
        matches!(strip_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == self.req_name)
            && m.property.name.as_str() == wanted
    }

    fn export_binding_from_getter(expr: &Expression<'_>) -> Option<String> {
        match strip_parens(expr) {
            Expression::ArrowFunctionExpression(arrow) => {
                if let Some(expr) = arrow.body.as_expression() {
                    match strip_parens(expr) {
                        Expression::Identifier(id) => Some(id.name.as_str().to_owned()),
                        _ => None,
                    }
                } else if let ArrowFunctionBody::FunctionBody(body) = &arrow.body {
                    let Statement::ReturnStatement(ret) = body.statements.first()? else {
                        return None;
                    };
                    match strip_parens(ret.argument.as_ref()?) {
                        Expression::Identifier(id) => Some(id.name.as_str().to_owned()),
                        _ => None,
                    }
                } else {
                    None
                }
            }
            Expression::FunctionExpression(func) => {
                let body = func.body.as_ref()?;
                let Statement::ReturnStatement(ret) = body.statements.first()? else {
                    return None;
                };
                match strip_parens(ret.argument.as_ref()?) {
                    Expression::Identifier(id) => Some(id.name.as_str().to_owned()),
                    _ => None,
                }
            }
            _ => None,
        }
    }
}

impl<'a> Visit<'a> for WebpackEsmVisitor<'_> {
    fn visit_expression_statement(&mut self, stmt: &ExpressionStatement<'a>) {
        if let Expression::CallExpression(call) = strip_parens(&stmt.expression) {
            // `req.r(exports);` -> drop
            if self.is_req_prop(&call.callee, "r") && call.arguments.len() == 1 {
                let full = full_line(self.source, stmt.span);
                self.edits.push(Edit::new(full.start, full.end, ""));
                return;
            }
            // Webpack 5: `req.d(exports, { a: () => localA, default: () => localDef });`
            if self.is_req_prop(&call.callee, "d")
                && call.arguments.len() == 2
                && let Some(Argument::ObjectExpression(obj)) = call.arguments.get(1)
            {
                let mut exports = Vec::new();
                for prop in &obj.properties {
                    let ObjectPropertyKind::ObjectProperty(prop) = prop else {
                        continue;
                    };
                    let Some(exported) = crate::util::static_key(&prop.key) else {
                        continue;
                    };
                    if let Some(local) = Self::export_binding_from_getter(&prop.value) {
                        if exported == "default" {
                            exports.push(format!("export default {local};"));
                        } else if exported == local {
                            exports.push(format!("export {{ {local} }};"));
                        } else {
                            exports.push(format!("export {{ {local} as {exported} }};"));
                        }
                    }
                }
                if exports.len() == obj.properties.len() && !exports.is_empty() {
                    self.edits.push(Edit::new(
                        stmt.span.start,
                        stmt.span.end,
                        exports.join("\n"),
                    ));
                    return;
                }
            }
            // Webpack 4: `req.d(exports, "a", function() { return localA; });`
            if self.is_req_prop(&call.callee, "d")
                && call.arguments.len() == 3
                && let Some(exported) = call
                    .arguments
                    .get(1)
                    .and_then(|a| a.as_expression())
                    .and_then(crate::util::static_member_key)
                && let Some(getter) = call.arguments.get(2).and_then(|a| a.as_expression())
                && let Some(local) = Self::export_binding_from_getter(getter)
            {
                let line = if exported == "default" {
                    format!("export default {local};")
                } else if exported == local {
                    format!("export {{ {local} }};")
                } else {
                    format!("export {{ {local} as {exported} }};")
                };
                self.edits
                    .push(Edit::new(stmt.span.start, stmt.span.end, line));
                return;
            }
        }
        walk::walk_expression_statement(self, stmt);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if self.is_req_prop(&call.callee, "o")
            && call.arguments.len() == 2
            && let (Some(obj), Some(prop)) = (
                call.arguments[0].as_expression(),
                call.arguments[1].as_expression(),
            )
        {
            self.edits.push(Edit::new(
                call.span.start,
                call.span.end,
                format!(
                    "Object.prototype.hasOwnProperty.call({}, {})",
                    slice(self.source, obj.span()),
                    slice(self.source, prop.span())
                ),
            ));
            return;
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_static_member_expression(&mut self, member: &StaticMemberExpression<'a>) {
        if matches!(strip_parens(&member.object), Expression::Identifier(id) if id.name.as_str() == self.req_name)
            && member.property.name.as_str() == "g"
        {
            self.edits.push(Edit::new(
                member.span.start,
                member.span.end,
                "globalThis".to_owned(),
            ));
            return;
        }
        walk::walk_static_member_expression(self, member);
    }
}

/// Lifts Babel/TypeScript CommonJS `__esModule` boilerplate (`_interopRequireDefault`,
/// `Object.defineProperty(exports, "__esModule", ...)`, `exports.X = void 0`,
/// `exports.foo = foo`) into clean ES module `import` / `export` syntax when
/// safe and parse-verified.
#[must_use]
pub fn lift_cjs_esmodule(code: &str) -> String {
    if !code.contains("exports") && !code.contains("module.exports") {
        return code.to_owned();
    }
    let analyzed = prism::analyze_file(Path::new("cjs_esm.js"), code, |unit| {
        if !unit.source.contains("__esModule") {
            return Vec::new();
        }
        let mut interop_helpers: BTreeSet<SymbolId> = BTreeSet::new();
        let mut helper_spans: BTreeMap<SymbolId, Span> = BTreeMap::new();
        for stmt in &unit.program.body {
            if let Statement::FunctionDeclaration(func) = stmt
                && let Some(id) = &func.id
                && id.name.as_str().contains("interopRequireDefault")
                && let Some(sym) = id.symbol_id.get()
            {
                interop_helpers.insert(sym);
                helper_spans.insert(sym, stmt.span());
            }
        }

        let mut edits = Vec::new();
        for dir in &unit.program.directives {
            if dir.directive.as_str() == "use strict" {
                let full = full_line(unit.source, dir.span);
                edits.push(Edit::new(full.start, full.end, ""));
            }
        }
        let mut top_decls: BTreeMap<SymbolId, Span> = BTreeMap::new();
        let mut exported_syms: BTreeSet<SymbolId> = BTreeSet::new();
        let mut top_fn_decls: BTreeMap<SymbolId, Span> = BTreeMap::new();
        let mut default_imported: BTreeSet<SymbolId> = BTreeSet::new();
        let mut seen_require_import_spans: BTreeSet<(u32, u32)> = BTreeSet::new();

        for stmt in &unit.program.body {
            match stmt {
                Statement::ExpressionStatement(es) => {
                    if is_directive_or_esmodule_marker(&es.expression)
                        || is_exports_void_init(&es.expression)
                    {
                        let full = full_line(unit.source, stmt.span());
                        edits.push(Edit::new(full.start, full.end, ""));
                        continue;
                    }
                    if let Expression::AssignmentExpression(assign) = strip_parens(&es.expression)
                        && assign.operator == AssignmentOperator::Assign
                        && let Some(export_name) = cjs_export_target(&assign.left)
                    {
                        if let Expression::Identifier(rhs_id) = strip_parens(&assign.right)
                            && let Some(rhs_sym) = rhs_id
                                .reference_id
                                .get()
                                .and_then(|r| unit.semantic.scoping().get_reference(r).symbol_id())
                            && let Some(&decl_span) = top_decls.get(&rhs_sym)
                            && export_name == rhs_id.name.as_str()
                        {
                            // Turn the declaration into `export <decl>` and drop `exports.X = X;`.
                            exported_syms.insert(rhs_sym);
                            edits.push(Edit::new(decl_span.start, decl_span.start, "export "));
                            let full = full_line(unit.source, stmt.span());
                            edits.push(Edit::new(full.start, full.end, ""));
                            continue;
                        }
                        if export_name == "default" {
                            edits.push(Edit::new(
                                stmt.span().start,
                                stmt.span().end,
                                format!(
                                    "export default {};",
                                    slice(unit.source, assign.right.span())
                                ),
                            ));
                        } else if crate::util::is_identifier_name(&export_name) {
                            edits.push(Edit::new(
                                stmt.span().start,
                                stmt.span().end,
                                format!(
                                    "export const {export_name} = {};",
                                    slice(unit.source, assign.right.span())
                                ),
                            ));
                        }
                    }
                }
                Statement::VariableDeclaration(decl) if decl.declarations.len() == 1 => {
                    let d = &decl.declarations[0];
                    if let BindingPattern::BindingIdentifier(id) = &d.id
                        && let Some(sym) = id.symbol_id.get()
                    {
                        if let Some(init) = &d.init
                            && let Some(spec) =
                                match_interop_require(init, unit.semantic, &interop_helpers)
                        {
                            let lit =
                                serde_json::to_string(&spec).unwrap_or_else(|_| "\"\"".to_owned());
                            edits.push(Edit::new(
                                stmt.span().start,
                                stmt.span().end,
                                format!("import {} from {lit};", id.name.as_str()),
                            ));
                            default_imported.insert(sym);
                            seen_require_import_spans.insert((stmt.span().start, stmt.span().end));
                            continue;
                        }
                        top_decls.insert(sym, stmt.span());
                    }
                }
                Statement::FunctionDeclaration(func) => {
                    if let Some(id) = &func.id
                        && let Some(sym) = id.symbol_id.get()
                        && !interop_helpers.contains(&sym)
                    {
                        top_decls.insert(sym, stmt.span());
                        top_fn_decls.insert(sym, stmt.span());
                    }
                }
                _ => {}
            }
        }

        if edits.is_empty() {
            return Vec::new();
        }

        // Unwrap `<imported>.default` references to `<imported>`.
        if !default_imported.is_empty() {
            let mut unwrap = DefaultUnwrap {
                semantic: unit.semantic,
                default_imported: &default_imported,
                edits: &mut edits,
            };
            unwrap.visit_program(unit.program);
        }

        // Prune dead `_interopRequireDefault` helpers if all remaining uses were converted.
        for sym in interop_helpers {
            let mut has_live_ref = false;
            for r in unit.semantic.scoping().get_resolved_references(sym) {
                let node_span = unit.semantic.nodes().get_node(r.node_id()).span();
                let covered = seen_require_import_spans
                    .iter()
                    .any(|&(s, e)| node_span.start >= s && node_span.end <= e);
                if !covered {
                    has_live_ref = true;
                    break;
                }
            }
            if !has_live_ref && let Some(&sp) = helper_spans.get(&sym) {
                let full = full_line(unit.source, sp);
                edits.push(Edit::new(full.start, full.end, ""));
            }
        }

        // In an ES module, unexported top-level functions with zero references
        // outside dead top-level functions (e.g. leftover `_asyncToGenerator` +
        // helper closures) cannot be observed externally and can be pruned.
        if !top_fn_decls.is_empty() {
            let mut live_fns: BTreeSet<SymbolId> = BTreeSet::new();
            let mut changed = true;
            while changed {
                changed = false;
                for (&sym, &_sp) in &top_fn_decls {
                    if live_fns.contains(&sym) {
                        continue;
                    }
                    let is_live = exported_syms.contains(&sym)
                        || unit
                            .semantic
                            .scoping()
                            .get_resolved_references(sym)
                            .any(|r| {
                                let nsp = unit.semantic.nodes().get_node(r.node_id()).span();
                                // Live if referenced outside any dead `top_fn_decls` body
                                // (including self-recursion only if live; only external or live fn callers count).
                                let enclosing = top_fn_decls
                                    .iter()
                                    .find(|(_, fsp)| nsp.start >= fsp.start && nsp.end <= fsp.end)
                                    .map(|(&fsym, _)| fsym);
                                match enclosing {
                                    None => !seen_require_import_spans
                                        .iter()
                                        .any(|&(s, e)| nsp.start >= s && nsp.end <= e),
                                    Some(caller) => caller != sym && live_fns.contains(&caller),
                                }
                            });
                    if is_live {
                        live_fns.insert(sym);
                        changed = true;
                    }
                }
            }
            for (sym, sp) in top_fn_decls {
                if !live_fns.contains(&sym) {
                    let full = full_line(unit.source, sp);
                    edits.push(Edit::new(full.start, full.end, ""));
                }
            }
        }

        edits
    });

    if analyzed.fatal_error || analyzed.value.is_empty() {
        return code.to_owned();
    }
    let candidate = apply(code, &normalize(analyzed.value));
    let check = prism::analyze_file(Path::new("cjs_esm_out.js"), &candidate, |_| ());
    if !check.fatal_error && check.diagnostics.is_empty() {
        candidate
    } else {
        code.to_owned()
    }
}

fn is_directive_or_esmodule_marker(expr: &Expression<'_>) -> bool {
    let Expression::CallExpression(call) = strip_parens(expr) else {
        return false;
    };
    let Expression::StaticMemberExpression(m) = strip_parens(&call.callee) else {
        return false;
    };
    matches!(strip_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == "Object")
        && m.property.name.as_str() == "defineProperty"
        && matches!(call.arguments.first().and_then(|a| a.as_expression()), Some(Expression::Identifier(id)) if id.name.as_str() == "exports")
        && call
            .arguments
            .get(1)
            .and_then(|a| a.as_expression())
            .and_then(crate::util::static_member_key)
            .as_deref()
            == Some("__esModule")
}

fn is_exports_void_init(expr: &Expression<'_>) -> bool {
    let Expression::AssignmentExpression(assign) = strip_parens(expr) else {
        return false;
    };
    if assign.operator != AssignmentOperator::Assign || cjs_export_target(&assign.left).is_none() {
        return false;
    }
    match strip_parens(&assign.right) {
        Expression::Identifier(id) if id.name.as_str() == "undefined" => true,
        Expression::UnaryExpression(u)
            if u.operator == oxc_syntax::operator::UnaryOperator::Void =>
        {
            true
        }
        _ => false,
    }
}

fn cjs_export_target(target: &AssignmentTarget<'_>) -> Option<String> {
    let AssignmentTarget::StaticMemberExpression(m) = target else {
        return None;
    };
    match strip_parens(&m.object) {
        Expression::Identifier(id) if id.name.as_str() == "exports" => {
            Some(m.property.name.as_str().to_owned())
        }
        Expression::StaticMemberExpression(inner)
            if matches!(strip_parens(&inner.object), Expression::Identifier(id) if id.name.as_str() == "module")
                && inner.property.name.as_str() == "exports" =>
        {
            Some(m.property.name.as_str().to_owned())
        }
        _ => None,
    }
}

fn match_interop_require(
    expr: &Expression<'_>,
    semantic: &Semantic<'_>,
    interop_helpers: &BTreeSet<SymbolId>,
) -> Option<String> {
    let Expression::CallExpression(outer) = strip_parens(expr) else {
        return None;
    };
    let Expression::Identifier(callee) = strip_parens(&outer.callee) else {
        return None;
    };
    let sym = callee
        .reference_id
        .get()
        .and_then(|r| semantic.scoping().get_reference(r).symbol_id())?;
    if !interop_helpers.contains(&sym) || outer.arguments.len() != 1 {
        return None;
    }
    let Expression::CallExpression(inner) = strip_parens(outer.arguments[0].as_expression()?)
    else {
        return None;
    };
    if !matches!(strip_parens(&inner.callee), Expression::Identifier(id) if id.name.as_str() == "require")
        || inner.arguments.len() != 1
    {
        return None;
    }
    let Expression::StringLiteral(spec) = strip_parens(inner.arguments[0].as_expression()?) else {
        return None;
    };
    spec.value.as_str().map(ToOwned::to_owned)
}

struct DefaultUnwrap<'a, 'b> {
    semantic: &'b Semantic<'a>,
    default_imported: &'b BTreeSet<SymbolId>,
    edits: &'b mut Vec<Edit>,
}

impl<'a> Visit<'a> for DefaultUnwrap<'a, '_> {
    fn visit_static_member_expression(&mut self, member: &StaticMemberExpression<'a>) {
        if member.property.name.as_str() == "default"
            && let Expression::Identifier(id) = strip_parens(&member.object)
            && let Some(sym) = id
                .reference_id
                .get()
                .and_then(|r| self.semantic.scoping().get_reference(r).symbol_id())
            && self.default_imported.contains(&sym)
        {
            self.edits.push(Edit::new(
                member.span.start,
                member.span.end,
                id.name.as_str().to_owned(),
            ));
            return;
        }
        walk::walk_static_member_expression(self, member);
    }
}
