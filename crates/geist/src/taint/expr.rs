//! Expression taint evaluation, sanitizer tracking, and callee/source predicates.

use std::collections::HashSet;

use oxc_ast::ast::*;
use oxc_semantic::SymbolId;
use oxc_span::GetSpan;
use oxc_syntax::operator::{BinaryOperator, LogicalOperator, UnaryOperator};
use prism::ast_util::{member_property_name, object_property, string_value};
use prism::bindings::ModuleBindings;

use crate::model::{VulnClass, is_sanitizer_for};

use super::{TaintAnalyzer, TaintState};

impl<'a, 'ast> TaintAnalyzer<'a, 'ast> {
    pub(super) fn unsanitized_taint(
        &self,
        expr: &Expression<'ast>,
        class: VulnClass,
    ) -> Option<TaintState> {
        let taint = self.eval_expr_taint(expr)?;
        if taint.sanitized.contains(&class) {
            None
        } else {
            Some(taint)
        }
    }

    pub(super) fn is_path_guarded_expr(&self, expr: &Expression<'ast>) -> bool {
        match expr {
            Expression::Identifier(id) => self
                .resolve_ref_symbol(id)
                .is_some_and(|sym| self.path_guarded_syms.contains(&sym)),
            Expression::ParenthesizedExpression(p) => self.is_path_guarded_expr(&p.expression),
            _ => false,
        }
    }

    pub(super) fn eval_expr_taint(&self, expr: &Expression<'ast>) -> Option<TaintState> {
        match expr {
            Expression::ParenthesizedExpression(p) => self.eval_expr_taint(&p.expression),
            Expression::AwaitExpression(a) => self.eval_expr_taint(&a.argument),
            Expression::TSAsExpression(t) => self.eval_expr_taint(&t.expression),
            Expression::TSSatisfiesExpression(t) => self.eval_expr_taint(&t.expression),
            Expression::TSNonNullExpression(t) => self.eval_expr_taint(&t.expression),
            Expression::Identifier(id) => {
                if let Some(sym) = self.resolve_ref_symbol(id)
                    && let Some(st) = self.sym_taint.get(&sym)
                {
                    return Some(st.clone());
                }
                if !self.packs.is_empty()
                    && let Some(src) = self.packs.match_source(id.name.as_str())
                {
                    return Some(TaintState::from_source(
                        src.label.clone(),
                        self.snippet_of(expr.span()),
                        self.location_of(expr.span()),
                    ));
                }
                None
            }
            Expression::StaticMemberExpression(member) => {
                let prop = member.property.name.as_str();
                if !is_locally_shadowed_root(&member.object, self)
                    && let Some(canon) = self.bindings.canonical_expr(expr)
                {
                    if is_direct_browser_or_cli_source(&canon) {
                        let mut st = TaintState::from_source(
                            format!("source `{canon}`"),
                            self.snippet_of(expr.span()),
                            self.location_of(expr.span()),
                        );
                        st.sensitive_hint = canon.contains("cookie");
                        return Some(st);
                    }
                    if !self.packs.is_empty()
                        && let Some(src) = self.packs.match_source(&canon)
                    {
                        return Some(TaintState::from_source(
                            src.label.clone(),
                            self.snippet_of(expr.span()),
                            self.location_of(expr.span()),
                        ));
                    }
                }
                if let Some(base) = self.eval_expr_taint(&member.object) {
                    let mut b = base;
                    if prop == "cookie" {
                        b.sensitive_hint = true;
                    }
                    return Some(b);
                }
                // Clobberable global read: `document.currentScript.src`, `window.APP_CONFIG`
                if let Some(canon) = self.bindings.canonical_expr(&member.object)
                    && matches!(canon.as_str(), "document.currentScript" | "window")
                    && self.clobber_guarded_depth == 0
                    && !matches!(prop, "location" | "document" | "open" | "fetch")
                {
                    let mut st = TaintState::from_source(
                        format!("DOM global `{canon}.{prop}`"),
                        self.snippet_of(expr.span()),
                        self.location_of(expr.span()),
                    );
                    st.clobber_source = true;
                    return Some(st);
                }
                None
            }
            Expression::ComputedMemberExpression(comp) => {
                if let Some(prop) = member_property_name(expr)
                    && let Some(canon) = self.bindings.canonical_expr(&comp.object)
                {
                    let full = format!("{canon}.{prop}");
                    if is_direct_browser_or_cli_source(&full) {
                        return Some(TaintState::from_source(
                            format!("source `{full}`"),
                            self.snippet_of(expr.span()),
                            self.location_of(expr.span()),
                        ));
                    }
                }
                self.eval_expr_taint(&comp.object)
            }
            Expression::TemplateLiteral(t) => {
                let mut combined: Option<TaintState> = None;
                let starts_with_slash = t
                    .quasis
                    .first()
                    .is_some_and(|q| q.value.raw.starts_with('/'));
                for sub in &t.expressions {
                    if let Some(mut st) = self.eval_expr_taint(sub) {
                        st.dynamic_sql_expr = true;
                        if starts_with_slash {
                            st.cspt_path_expr = true;
                        }
                        combined = Some(merge_taint_states(combined, st));
                    }
                }
                combined
            }
            Expression::BinaryExpression(b) => {
                let left = self.eval_expr_taint(&b.left);
                let right = self.eval_expr_taint(&b.right);
                let starts_with_slash = string_value(&b.left).is_some_and(|s| s.starts_with('/'))
                    || matches!(&b.left, Expression::BinaryExpression(inner) if string_value(&inner.left).is_some_and(|s| s.starts_with('/')));
                match (left, right) {
                    (Some(mut l), Some(mut r)) => {
                        if matches!(b.operator, BinaryOperator::Addition) {
                            l.dynamic_sql_expr = true;
                            r.dynamic_sql_expr = true;
                            if starts_with_slash {
                                l.cspt_path_expr = true;
                                r.cspt_path_expr = true;
                            }
                        }
                        Some(merge_taint_states(Some(l), r))
                    }
                    (Some(mut st), None) | (None, Some(mut st)) => {
                        if matches!(b.operator, BinaryOperator::Addition) {
                            st.dynamic_sql_expr = true;
                            if starts_with_slash {
                                st.cspt_path_expr = true;
                            }
                        }
                        Some(st)
                    }
                    (None, None) => None,
                }
            }
            Expression::LogicalExpression(l) => {
                // `window.MY_CFG || {}` -> clobberable global fallback!
                if matches!(l.operator, LogicalOperator::Or | LogicalOperator::Coalesce)
                    && self.clobber_guarded_depth == 0
                    && let Some(canon) = self.bindings.canonical_expr(&l.left)
                    && (canon.starts_with("window.") || canon.starts_with("document."))
                    && !canon.contains("location")
                {
                    let mut st = TaintState::from_source(
                        format!("DOM clobberable fallback `{canon}`"),
                        self.snippet_of(expr.span()),
                        self.location_of(expr.span()),
                    );
                    st.clobber_source = true;
                    return Some(st);
                }
                self.eval_expr_taint(&l.left)
                    .or_else(|| self.eval_expr_taint(&l.right))
            }
            Expression::ConditionalExpression(c) => self
                .eval_expr_taint(&c.consequent)
                .or_else(|| self.eval_expr_taint(&c.alternate)),
            Expression::ArrayExpression(arr) => arr
                .elements
                .iter()
                .filter_map(ArrayExpressionElement::as_expression)
                .find_map(|e| self.eval_expr_taint(e)),
            Expression::ObjectExpression(obj) => obj.properties.iter().find_map(|p| {
                if let ObjectPropertyKind::ObjectProperty(prop) = p {
                    self.eval_expr_taint(&prop.value)
                } else {
                    None
                }
            }),
            Expression::NewExpression(n) => {
                let canon = self.bindings.canonical_expr(&n.callee).unwrap_or_default();
                if canon == "URLSearchParams" || canon == "URL" {
                    for arg in &n.arguments {
                        if let Some(e) = arg.as_expression()
                            && let Some(st) = self.eval_expr_taint(e)
                        {
                            return Some(st);
                        }
                    }
                }
                None
            }
            Expression::CallExpression(call) => {
                let canon = self
                    .bindings
                    .canonical_expr(&call.callee)
                    .unwrap_or_default();

                if !self.packs.is_empty()
                    && let Some(src) = self.packs.match_source(&canon)
                {
                    return Some(TaintState::from_source(
                        src.label.clone(),
                        self.snippet_of(expr.span()),
                        self.location_of(expr.span()),
                    ));
                }

                // decodeURIComponent(x) strips naive path checks (decode-after-check hazard)
                if canon == "decodeURIComponent"
                    && let Some(arg0) = call.arguments.first().and_then(Argument::as_expression)
                    && let Some(mut st) = self.eval_expr_taint(arg0)
                {
                    st.sanitized.remove(&VulnClass::PathTraversal);
                    st.sanitized.remove(&VulnClass::ClientSidePathTraversal);
                    return Some(st);
                }

                let mut sanitized_classes = [
                    VulnClass::DomXss,
                    VulnClass::OpenRedirect,
                    VulnClass::ClientSidePathTraversal,
                    VulnClass::PathTraversal,
                    VulnClass::CommandInjection,
                    VulnClass::SqlInjection,
                    VulnClass::Ssrf,
                    VulnClass::ExtensionPrivilegeEscalation,
                    VulnClass::ElectronSecurity,
                ]
                .into_iter()
                .filter(|cls| is_sanitizer_for(*cls, &canon))
                .collect::<HashSet<_>>();
                if !self.packs.is_empty() {
                    sanitized_classes.extend(self.packs.sanitized_classes(&canon));
                }

                if !sanitized_classes.is_empty() {
                    if let Some(arg0) = call.arguments.first().and_then(Argument::as_expression)
                        && let Some(mut st) = self.eval_expr_taint(arg0)
                    {
                        st.sanitized.extend(sanitized_classes);
                        return Some(st);
                    }
                    return None;
                }

                if let Expression::StaticMemberExpression(member) = &call.callee
                    && let Some(st) = self.eval_expr_taint(&member.object)
                {
                    return Some(st);
                }

                for arg in &call.arguments {
                    if let Some(e) = arg.as_expression()
                        && let Some(st) = self.eval_expr_taint(e)
                    {
                        return Some(st);
                    }
                }
                None
            }
            _ => None,
        }
    }
}

/// When concatenating two tainted values, preserve only sanitizers present on BOTH.
fn merge_taint_states(prev: Option<TaintState>, next: TaintState) -> TaintState {
    match prev {
        None => next,
        Some(mut a) => {
            a.sanitized.retain(|cls| next.sanitized.contains(cls));
            a.dynamic_sql_expr |= next.dynamic_sql_expr;
            a.cspt_path_expr |= next.cspt_path_expr;
            a.clobber_source |= next.clobber_source;
            a.sensitive_hint |= next.sensitive_hint;
            a
        }
    }
}

pub(super) fn is_create_exec_element_call(
    expr: &Expression<'_>,
    bindings: &ModuleBindings,
) -> bool {
    let Expression::CallExpression(call) = expr else {
        return false;
    };
    let canon = bindings.canonical_expr(&call.callee).unwrap_or_default();
    if canon != "document.createElement" && !canon.ends_with(".createElement") {
        return false;
    }
    call.arguments
        .first()
        .and_then(Argument::as_expression)
        .and_then(string_value)
        .is_some_and(|tag| {
            matches!(
                tag.to_ascii_lowercase().as_str(),
                "script" | "iframe" | "embed" | "object"
            )
        })
}

pub(super) fn eval_static_bool(expr: &Expression<'_>) -> Option<bool> {
    match expr {
        Expression::BooleanLiteral(b) => Some(b.value),
        Expression::ParenthesizedExpression(p) => eval_static_bool(&p.expression),
        Expression::UnaryExpression(u) if matches!(u.operator, UnaryOperator::LogicalNot) => {
            eval_static_bool(&u.argument).map(|v| !v)
        }
        _ => None,
    }
}

pub(super) fn call_method_leaf<'a>(callee: &'a Expression<'a>) -> Option<&'a str> {
    if let Expression::StaticMemberExpression(m) = callee {
        Some(m.property.name.as_str())
    } else {
        None
    }
}

fn is_locally_shadowed_root(expr: &Expression<'_>, analyzer: &TaintAnalyzer<'_, '_>) -> bool {
    match expr {
        Expression::Identifier(id) => {
            let name = id.name.as_str();
            matches!(name, "location" | "window" | "document" | "process" | "Bun")
                && analyzer.resolve_ref_symbol(id).is_some()
        }
        Expression::StaticMemberExpression(m) => is_locally_shadowed_root(&m.object, analyzer),
        Expression::ParenthesizedExpression(p) => is_locally_shadowed_root(&p.expression, analyzer),
        _ => false,
    }
}

pub(super) fn is_http_client_callee(canonical: &str) -> bool {
    let bare = canonical.strip_prefix("node:").unwrap_or(canonical);
    matches!(
        bare,
        "fetch"
            | "window.fetch"
            | "axios"
            | "axios.get"
            | "axios.post"
            | "axios.put"
            | "axios.delete"
            | "axios.request"
            | "needle.get"
            | "needle.post"
            | "needle.request"
            | "got"
            | "got.get"
            | "got.post"
            | "superagent.get"
            | "superagent.post"
            | "request.get"
            | "request.post"
    ) || bare.ends_with("http.request")
        || bare.ends_with("http.get")
        || bare.ends_with("https.get")
}

fn is_direct_browser_or_cli_source(canon: &str) -> bool {
    matches!(
        canon,
        "location.search"
            | "location.hash"
            | "location.href"
            | "window.location"
            | "document.location"
            | "window.location.search"
            | "window.location.hash"
            | "window.location.href"
            | "document.location.search"
            | "document.location.hash"
            | "document.location.href"
            | "document.URL"
            | "document.referrer"
            | "window.name"
            | "process.argv"
            | "Bun.argv"
    ) || canon.starts_with("location.search")
        || canon.starts_with("window.location.search")
        || canon.starts_with("process.argv")
        || canon.starts_with("Bun.argv")
}

pub(super) fn contains_sensitive_keyword(lower: &str) -> bool {
    lower.contains("token")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("apikey")
        || lower.contains("api_key")
        || lower.contains("auth")
        || lower.contains("jwt")
        || lower.contains("session")
}

pub(super) fn has_shell_true_option(expr: &Expression<'_>) -> bool {
    if let Expression::ObjectExpression(obj) = expr
        && let Some(Expression::BooleanLiteral(b)) = object_property(obj, "shell")
    {
        return b.value;
    }
    false
}

pub(super) fn first_param_symbol(cb: &Expression<'_>) -> Option<SymbolId> {
    nth_param_symbol(cb, 0)
}

pub(super) fn nth_param_symbol(cb: &Expression<'_>, idx: usize) -> Option<SymbolId> {
    let params = match cb {
        Expression::ArrowFunctionExpression(a) => &a.params,
        Expression::FunctionExpression(f) => &f.params,
        _ => return None,
    };
    let item = params.items.get(idx)?;
    if let BindingPattern::BindingIdentifier(id) = &item.pattern {
        id.symbol_id.get()
    } else {
        None
    }
}

pub(super) fn first_param_is_request_like(params: &FormalParameters<'_>) -> bool {
    let Some(first) = params.items.first() else {
        return false;
    };
    matches!(
        &first.pattern,
        BindingPattern::BindingIdentifier(id)
            if matches!(id.name.as_str(), "req" | "request" | "ctx")
    )
}

pub(super) fn is_passthrough_identity_fn(expr: &Expression<'_>) -> bool {
    match expr {
        Expression::ArrowFunctionExpression(a) => {
            let Some(first_param) = a.params.items.first() else {
                return false;
            };
            let BindingPattern::BindingIdentifier(pid) = &first_param.pattern else {
                return false;
            };
            match &a.body {
                ArrowFunctionBody::FunctionBody(b) => {
                    if let Some(Statement::ReturnStatement(r)) = b.statements.first()
                        && let Some(Expression::Identifier(id)) = &r.argument
                    {
                        return id.name == pid.name;
                    }
                    false
                }
                other => other.as_expression().is_some_and(
                    |e| matches!(e, Expression::Identifier(id) if id.name == pid.name),
                ),
            }
        }
        Expression::FunctionExpression(f) => {
            let Some(first_param) = f.params.items.first() else {
                return false;
            };
            let BindingPattern::BindingIdentifier(pid) = &first_param.pattern else {
                return false;
            };
            if let Some(b) = &f.body
                && let Some(Statement::ReturnStatement(r)) = b.statements.first()
                && let Some(Expression::Identifier(id)) = &r.argument
            {
                return id.name == pid.name;
            }
            false
        }
        _ => false,
    }
}

pub(super) fn exposes_raw_ipc_listener(expr: &Expression<'_>, bindings: &ModuleBindings) -> bool {
    let stmts = match expr {
        Expression::ArrowFunctionExpression(a) => match &a.body {
            ArrowFunctionBody::FunctionBody(b) => Some(&b.statements),
            other => {
                if let Some(Expression::CallExpression(call)) = other.as_expression() {
                    return call_forwards_raw_cb(call, bindings);
                }
                return false;
            }
        },
        Expression::FunctionExpression(f) => f.body.as_ref().map(|b| &b.statements),
        _ => None,
    };
    let Some(stmts) = stmts else {
        return false;
    };
    stmts.iter().any(|s| {
        if let Statement::ExpressionStatement(es) = s
            && let Expression::CallExpression(call) = &es.expression
        {
            return call_forwards_raw_cb(call, bindings);
        }
        false
    })
}

fn call_forwards_raw_cb(call: &CallExpression<'_>, bindings: &ModuleBindings) -> bool {
    let canon = bindings.canonical_expr(&call.callee).unwrap_or_default();
    if !canon.ends_with("ipcRenderer.on") && canon != "ipcRenderer.once" {
        return false;
    }
    matches!(
        call.arguments.get(1).and_then(Argument::as_expression),
        Some(Expression::Identifier(_))
    )
}
