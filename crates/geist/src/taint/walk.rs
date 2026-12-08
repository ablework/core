//! Statement, block-scope, function/arrow, JSX, and assignment traversal.

use oxc_ast::ast::*;
use oxc_semantic::SymbolId;
use oxc_span::{GetSpan, Span};
use prism::ast_util::{jsx_attribute_name, object_property};

use crate::env::RuntimeEnv;
use crate::model::VulnClass;

use super::expr::{contains_sensitive_keyword, eval_static_bool, is_create_exec_element_call};
use super::guards::{extract_guards, statement_always_exits};
use super::packs_eval::CustomSite;
use super::summary::collect_pattern_syms;
use super::{TaintAnalyzer, TaintState, TraceStep, TraceStepKind};

impl<'a, 'ast> TaintAnalyzer<'a, 'ast> {
    pub(super) fn bind_pattern(
        &mut self,
        pattern: &BindingPattern<'ast>,
        state: &TaintState,
        span: Span,
    ) {
        match pattern {
            BindingPattern::BindingIdentifier(id) => {
                if let Some(sym) = id.symbol_id.get() {
                    let mut propagated = state.clone();
                    let lower_name = id.name.as_str().to_ascii_lowercase();
                    if contains_sensitive_keyword(&lower_name) {
                        propagated.sensitive_hint = true;
                    }
                    if propagated
                        .steps
                        .last()
                        .is_none_or(|s| s.location != self.location_of(span))
                    {
                        propagated.steps.push(TraceStep {
                            kind: TraceStepKind::Propagate,
                            label: format!("Assigned to `{}`", id.name),
                            snippet: self.snippet_of(span),
                            location: self.location_of(span),
                        });
                    }
                    self.sym_taint.insert(sym, propagated);
                }
            }
            BindingPattern::ObjectPattern(obj) => {
                for prop in &obj.properties {
                    self.bind_pattern(&prop.value, state, span);
                }
                if let Some(rest) = &obj.rest {
                    self.bind_pattern(&rest.argument, state, span);
                }
            }
            BindingPattern::ArrayPattern(arr) => {
                for elem in arr.elements.iter().flatten() {
                    self.bind_pattern(elem, state, span);
                }
                if let Some(rest) = &arr.rest {
                    self.bind_pattern(&rest.argument, state, span);
                }
            }
            BindingPattern::AssignmentPattern(assign) => {
                self.bind_pattern(&assign.left, state, span);
            }
        }
    }

    pub(super) fn clear_pattern(&mut self, pattern: &BindingPattern<'ast>) {
        match pattern {
            BindingPattern::BindingIdentifier(id) => {
                if let Some(sym) = id.symbol_id.get() {
                    self.sym_taint.remove(&sym);
                }
            }
            BindingPattern::ObjectPattern(obj) => {
                for prop in &obj.properties {
                    self.clear_pattern(&prop.value);
                }
                if let Some(rest) = &obj.rest {
                    self.clear_pattern(&rest.argument);
                }
            }
            BindingPattern::ArrayPattern(arr) => {
                for elem in arr.elements.iter().flatten() {
                    self.clear_pattern(elem);
                }
                if let Some(rest) = &arr.rest {
                    self.clear_pattern(&rest.argument);
                }
            }
            BindingPattern::AssignmentPattern(assign) => self.clear_pattern(&assign.left),
        }
    }

    pub(super) fn visit_statements(&mut self, stmts: &[Statement<'ast>]) {
        for stmt in stmts {
            self.visit_statement(stmt);
            if let Statement::IfStatement(if_stmt) = stmt
                && statement_always_exits(&if_stmt.consequent)
            {
                let guards = extract_guards(&if_stmt.test, self);
                for g in guards {
                    if g.negated {
                        self.apply_guard(g);
                    }
                }
            }
        }
    }

    pub(super) fn visit_block_scoped(&mut self, stmts: &[Statement<'ast>]) {
        let saved_origin = self.origin_guarded_syms.clone();
        let saved_path = self.path_guarded_syms.clone();
        let saved_missing_slash = self.missing_slash_path_syms.clone();
        let saved_redir_strict = self.redirect_strict_guarded_syms.clone();
        let saved_redir_slash = self.redirect_slash_only_syms.clone();
        let saved_clobber = self.clobber_guarded_depth;
        let saved_electron = self.electron_url_guarded_depth;
        let saved_proto = self.proto_guarded_depth;

        self.visit_statements(stmts);

        self.origin_guarded_syms = saved_origin;
        self.path_guarded_syms = saved_path;
        self.missing_slash_path_syms = saved_missing_slash;
        self.redirect_strict_guarded_syms = saved_redir_strict;
        self.redirect_slash_only_syms = saved_redir_slash;
        self.clobber_guarded_depth = saved_clobber;
        self.electron_url_guarded_depth = saved_electron;
        self.proto_guarded_depth = saved_proto;
    }

    pub(super) fn visit_statement(&mut self, stmt: &Statement<'ast>) {
        match stmt {
            Statement::BlockStatement(block) => self.visit_block_scoped(&block.body),
            Statement::VariableDeclaration(decl) => {
                for d in &decl.declarations {
                    if let Some(init) = &d.init {
                        self.visit_expression(init);
                        if is_create_exec_element_call(init, &self.bindings)
                            && let BindingPattern::BindingIdentifier(id) = &d.id
                            && let Some(sym) = id.symbol_id.get()
                        {
                            self.dom_exec_element_syms.insert(sym);
                        }
                        if let Some(state) = self.eval_expr_taint(init) {
                            self.bind_pattern(&d.id, &state, d.span);
                        } else {
                            self.clear_pattern(&d.id);
                        }
                    }
                }
            }
            Statement::ExpressionStatement(expr_stmt) => {
                self.visit_expression(&expr_stmt.expression);
            }
            Statement::IfStatement(if_stmt) => {
                self.visit_expression(&if_stmt.test);
                if let Some(const_branch) = eval_static_bool(&if_stmt.test) {
                    if const_branch {
                        self.visit_statement(&if_stmt.consequent);
                    } else if let Some(alt) = &if_stmt.alternate {
                        self.visit_statement(alt);
                    }
                    return;
                }
                let guards = extract_guards(&if_stmt.test, self);

                let saved_origin = self.origin_guarded_syms.clone();
                let saved_path = self.path_guarded_syms.clone();
                let saved_missing_slash = self.missing_slash_path_syms.clone();
                let saved_redir_strict = self.redirect_strict_guarded_syms.clone();
                let saved_redir_slash = self.redirect_slash_only_syms.clone();
                let saved_clobber = self.clobber_guarded_depth;
                let saved_electron = self.electron_url_guarded_depth;
                let saved_proto = self.proto_guarded_depth;

                for &g in &guards {
                    if !g.negated {
                        self.apply_guard(g);
                    }
                }
                self.visit_statement(&if_stmt.consequent);

                self.origin_guarded_syms = saved_origin.clone();
                self.path_guarded_syms = saved_path.clone();
                self.missing_slash_path_syms = saved_missing_slash.clone();
                self.redirect_strict_guarded_syms = saved_redir_strict.clone();
                self.redirect_slash_only_syms = saved_redir_slash.clone();
                self.clobber_guarded_depth = saved_clobber;
                self.electron_url_guarded_depth = saved_electron;
                self.proto_guarded_depth = saved_proto;

                if let Some(alt) = &if_stmt.alternate {
                    for &g in &guards {
                        if g.negated {
                            self.apply_guard(g);
                        }
                    }
                    self.visit_statement(alt);

                    self.origin_guarded_syms = saved_origin;
                    self.path_guarded_syms = saved_path;
                    self.missing_slash_path_syms = saved_missing_slash;
                    self.redirect_strict_guarded_syms = saved_redir_strict;
                    self.redirect_slash_only_syms = saved_redir_slash;
                    self.clobber_guarded_depth = saved_clobber;
                    self.electron_url_guarded_depth = saved_electron;
                    self.proto_guarded_depth = saved_proto;
                }
            }
            Statement::ReturnStatement(ret) => {
                if let Some(arg) = &ret.argument {
                    self.visit_expression(arg);
                }
            }
            Statement::ThrowStatement(t) => self.visit_expression(&t.argument),
            Statement::ForStatement(f) => {
                if let Some(ForStatementInit::VariableDeclaration(decl)) = &f.init {
                    for d in &decl.declarations {
                        if let Some(init) = &d.init {
                            self.visit_expression(init);
                        }
                    }
                }
                if let Some(test) = &f.test {
                    self.visit_expression(test);
                }
                if let Some(update) = &f.update {
                    self.visit_expression(update);
                }
                self.visit_statement(&f.body);
            }
            Statement::ForInStatement(f) => {
                self.visit_expression(&f.right);
                let mut key_sym = None;
                let mut loop_taint = self.eval_expr_taint(&f.right);
                let is_param_obj = matches!(&f.right, Expression::Identifier(id) if self.resolve_ref_symbol(id).is_some_and(|s| self.param_syms.contains(&s)));
                if loop_taint.is_none() && is_param_obj && self.proto_guarded_depth == 0 {
                    loop_taint = Some(TaintState::from_source(
                        "parameterized merge source object",
                        self.snippet_of(f.right.span()),
                        self.location_of(f.right.span()),
                    ));
                }
                if let ForStatementLeft::VariableDeclaration(decl) = &f.left
                    && let Some(first) = decl.declarations.first()
                {
                    if let BindingPattern::BindingIdentifier(id) = &first.id {
                        key_sym = id.symbol_id.get();
                    }
                    if let Some(state) = &loop_taint {
                        self.bind_pattern(&first.id, state, f.span);
                    }
                }
                let saved_taint = self.sym_taint.clone();
                let _ = key_sym;
                self.visit_block_scoped_stmt(&f.body);
                self.sym_taint = saved_taint;
            }
            Statement::ForOfStatement(f) => {
                self.visit_expression(&f.right);
                if let Some(state) = self.eval_expr_taint(&f.right)
                    && let ForStatementLeft::VariableDeclaration(decl) = &f.left
                    && let Some(first) = decl.declarations.first()
                {
                    self.bind_pattern(&first.id, &state, f.span);
                }
                self.visit_statement(&f.body);
            }
            Statement::WhileStatement(w) => {
                self.visit_expression(&w.test);
                self.visit_statement(&w.body);
            }
            Statement::DoWhileStatement(w) => {
                self.visit_statement(&w.body);
                self.visit_expression(&w.test);
            }
            Statement::SwitchStatement(sw) => {
                self.visit_expression(&sw.discriminant);
                for case in &sw.cases {
                    if let Some(test) = &case.test {
                        self.visit_expression(test);
                    }
                    self.visit_block_scoped(&case.consequent);
                }
            }
            Statement::TryStatement(tr) => {
                self.visit_block_scoped(&tr.block.body);
                if let Some(handler) = &tr.handler {
                    self.visit_block_scoped(&handler.body.body);
                }
                if let Some(finalizer) = &tr.finalizer {
                    self.visit_block_scoped(&finalizer.body);
                }
            }
            Statement::FunctionDeclaration(func) => {
                self.visit_function(func, None, &[]);
            }
            Statement::ExportDefaultDeclaration(exp) => match &exp.declaration {
                ExportDefaultDeclarationKind::FunctionDeclaration(func) => {
                    self.visit_function(func, None, &[]);
                }
                _ => {
                    if let Some(expr) = exp.declaration.as_expression() {
                        self.visit_expression(expr);
                    }
                }
            },
            Statement::ExportDeclaration(exp) => match &exp.declaration {
                Declaration::VariableDeclaration(v) => {
                    for d in &v.declarations {
                        if let Some(init) = &d.init {
                            self.visit_expression(init);
                            if let Some(state) = self.eval_expr_taint(init) {
                                self.bind_pattern(&d.id, &state, d.span);
                            }
                        }
                    }
                }
                Declaration::FunctionDeclaration(func) => {
                    self.visit_function(func, None, &[]);
                }
                _ => {}
            },
            _ => {}
        }
    }

    pub(super) fn visit_block_scoped_stmt(&mut self, stmt: &Statement<'ast>) {
        match stmt {
            Statement::BlockStatement(b) => {
                let saved_origin = self.origin_guarded_syms.clone();
                let saved_path = self.path_guarded_syms.clone();
                let saved_missing_slash = self.missing_slash_path_syms.clone();
                let saved_redir_strict = self.redirect_strict_guarded_syms.clone();
                let saved_redir_slash = self.redirect_slash_only_syms.clone();
                let saved_clobber = self.clobber_guarded_depth;
                let saved_electron = self.electron_url_guarded_depth;
                let saved_proto = self.proto_guarded_depth;

                for s in &b.body {
                    self.visit_statement(s);
                    if let Statement::IfStatement(if_stmt) = s
                        && statement_always_exits(&if_stmt.consequent)
                    {
                        let guards = extract_guards(&if_stmt.test, self);
                        for g in guards {
                            self.apply_guard(g);
                        }
                    }
                }

                self.origin_guarded_syms = saved_origin;
                self.path_guarded_syms = saved_path;
                self.missing_slash_path_syms = saved_missing_slash;
                self.redirect_strict_guarded_syms = saved_redir_strict;
                self.redirect_slash_only_syms = saved_redir_slash;
                self.clobber_guarded_depth = saved_clobber;
                self.electron_url_guarded_depth = saved_electron;
                self.proto_guarded_depth = saved_proto;
            }
            other => self.visit_statement(other),
        }
    }

    pub(super) fn visit_function(
        &mut self,
        func: &Function<'ast>,
        extra_taint_first_param: Option<(String, RuntimeEnv, Option<SymbolId>)>,
        pre_tainted_params: &[(usize, TaintState)],
    ) {
        let Some(body) = &func.body else {
            return;
        };
        let saved_taint = self.sym_taint.clone();
        let saved_origin = self.origin_guarded_syms.clone();
        let saved_path = self.path_guarded_syms.clone();
        let saved_missing_slash = self.missing_slash_path_syms.clone();
        let saved_redir_strict = self.redirect_strict_guarded_syms.clone();
        let saved_redir_slash = self.redirect_slash_only_syms.clone();
        let saved_clobber = self.clobber_guarded_depth;
        let saved_electron = self.electron_url_guarded_depth;
        let saved_proto = self.proto_guarded_depth;

        self.seed_params_and_run(
            &func.params,
            &body.statements,
            extra_taint_first_param,
            pre_tainted_params,
        );

        self.sym_taint = saved_taint;
        self.origin_guarded_syms = saved_origin;
        self.path_guarded_syms = saved_path;
        self.missing_slash_path_syms = saved_missing_slash;
        self.redirect_strict_guarded_syms = saved_redir_strict;
        self.redirect_slash_only_syms = saved_redir_slash;
        self.clobber_guarded_depth = saved_clobber;
        self.electron_url_guarded_depth = saved_electron;
        self.proto_guarded_depth = saved_proto;
    }

    pub(super) fn visit_arrow(
        &mut self,
        arrow: &ArrowFunctionExpression<'ast>,
        extra_taint_first_param: Option<(String, RuntimeEnv, Option<SymbolId>)>,
        pre_tainted_params: &[(usize, TaintState)],
    ) {
        let saved_taint = self.sym_taint.clone();
        let saved_origin = self.origin_guarded_syms.clone();
        let saved_path = self.path_guarded_syms.clone();
        let saved_missing_slash = self.missing_slash_path_syms.clone();
        let saved_redir_strict = self.redirect_strict_guarded_syms.clone();
        let saved_redir_slash = self.redirect_slash_only_syms.clone();
        let saved_clobber = self.clobber_guarded_depth;
        let saved_electron = self.electron_url_guarded_depth;
        let saved_proto = self.proto_guarded_depth;

        match &arrow.body {
            ArrowFunctionBody::FunctionBody(body) => {
                self.seed_params_and_run(
                    &arrow.params,
                    &body.statements,
                    extra_taint_first_param,
                    pre_tainted_params,
                );
            }
            other => {
                if let Some(expr) = other.as_expression() {
                    self.seed_params_only(
                        &arrow.params,
                        extra_taint_first_param,
                        pre_tainted_params,
                    );
                    self.visit_expression(expr);
                }
            }
        }

        self.sym_taint = saved_taint;
        self.origin_guarded_syms = saved_origin;
        self.path_guarded_syms = saved_path;
        self.missing_slash_path_syms = saved_missing_slash;
        self.redirect_strict_guarded_syms = saved_redir_strict;
        self.redirect_slash_only_syms = saved_redir_slash;
        self.clobber_guarded_depth = saved_clobber;
        self.electron_url_guarded_depth = saved_electron;
        self.proto_guarded_depth = saved_proto;
    }

    fn seed_params_only(
        &mut self,
        params: &FormalParameters<'ast>,
        extra_taint_first_param: Option<(String, RuntimeEnv, Option<SymbolId>)>,
        pre_tainted_params: &[(usize, TaintState)],
    ) -> bool {
        for item in &params.items {
            collect_pattern_syms(&item.pattern, &mut self.param_syms);
        }
        let mut entered_handler = false;
        if extra_taint_first_param.is_none()
            && pre_tainted_params.is_empty()
            && let Some(first) = params.items.first()
            && let BindingPattern::BindingIdentifier(id) = &first.pattern
        {
            let name = id.name.as_str();
            if matches!(name, "req" | "request")
                && let Some(sym) = id.symbol_id.get()
            {
                entered_handler = true;
                let loc = self.location_of(id.span);
                self.sym_taint.insert(
                    sym,
                    TaintState::from_source(
                        format!("HTTP request parameter `{name}`"),
                        self.snippet_of(id.span),
                        loc,
                    ),
                );
            }
        }

        if let Some((label, env, sender_sym)) = extra_taint_first_param
            && let Some(first) = params.items.first()
        {
            if matches!(env, RuntimeEnv::Node | RuntimeEnv::Bun) {
                entered_handler = true;
            }
            let loc = self.location_of(first.span);
            let mut state = TaintState::from_source(label, self.snippet_of(first.span), loc);
            state.from_webext_sender = sender_sym;
            self.bind_pattern(&first.pattern, &state, first.span);
        }

        for (idx, state) in pre_tainted_params {
            if let Some(param) = params.items.get(*idx) {
                self.bind_pattern(&param.pattern, state, param.span);
            }
        }

        entered_handler
    }

    fn seed_params_and_run(
        &mut self,
        params: &FormalParameters<'ast>,
        statements: &[Statement<'ast>],
        extra_taint_first_param: Option<(String, RuntimeEnv, Option<SymbolId>)>,
        pre_tainted_params: &[(usize, TaintState)],
    ) {
        let entered = self.seed_params_only(params, extra_taint_first_param, pre_tainted_params);
        if entered {
            self.in_handler_depth += 1;
        }
        self.visit_statements(statements);
        if entered {
            self.in_handler_depth -= 1;
        }
    }

    pub(super) fn visit_expression(&mut self, expr: &Expression<'ast>) {
        match expr {
            Expression::ParenthesizedExpression(p) => self.visit_expression(&p.expression),
            Expression::AwaitExpression(a) => self.visit_expression(&a.argument),
            Expression::UnaryExpression(u) => self.visit_expression(&u.argument),
            Expression::BinaryExpression(b) => {
                self.visit_expression(&b.left);
                self.visit_expression(&b.right);
            }
            Expression::LogicalExpression(l) => {
                self.visit_expression(&l.left);
                self.visit_expression(&l.right);
            }
            Expression::ConditionalExpression(c) => {
                self.visit_expression(&c.test);
                self.visit_expression(&c.consequent);
                self.visit_expression(&c.alternate);
            }
            Expression::SequenceExpression(s) => {
                for e in &s.expressions {
                    self.visit_expression(e);
                }
            }
            Expression::ArrayExpression(arr) => {
                for elem in &arr.elements {
                    if let Some(e) = elem.as_expression() {
                        self.visit_expression(e);
                    }
                }
            }
            Expression::ObjectExpression(obj) => {
                for prop in &obj.properties {
                    if let ObjectPropertyKind::ObjectProperty(p) = prop {
                        self.visit_expression(&p.value);
                    }
                }
            }
            Expression::TemplateLiteral(t) => {
                for e in &t.expressions {
                    self.visit_expression(e);
                }
            }
            Expression::TaggedTemplateExpression(tagged) => {
                self.visit_expression(&tagged.tag);
                for e in &tagged.quasi.expressions {
                    self.visit_expression(e);
                }
                self.check_tagged_template(tagged);
            }
            Expression::ImportExpression(imp) => {
                self.visit_expression(&imp.source);
                if let Some(taint) = self.unsanitized_taint(&imp.source, VulnClass::DomXss) {
                    self.emit(
                        VulnClass::DomXss,
                        RuntimeEnv::Browser,
                        imp.span,
                        format!(
                            "Untrusted specifier from {} passed to dynamic `import()`",
                            taint.label
                        ),
                        Some(&taint),
                    );
                }
            }
            Expression::AssignmentExpression(assign) => {
                self.visit_expression(&assign.right);
                self.handle_assignment(assign);
            }
            Expression::CallExpression(call) => {
                self.handle_call(call);
            }
            Expression::NewExpression(new_expr) => {
                for arg in &new_expr.arguments {
                    if let Some(e) = arg.as_expression() {
                        self.visit_expression(e);
                    }
                }
                self.check_new_expression(new_expr);
            }
            Expression::ArrowFunctionExpression(arrow) => {
                self.visit_arrow(arrow, None, &[]);
            }
            Expression::FunctionExpression(func) => {
                self.visit_function(func, None, &[]);
            }
            Expression::JSXElement(jsx) => {
                self.check_jsx_element(jsx);
            }
            Expression::JSXFragment(frag) => {
                for child in &frag.children {
                    if let JSXChild::Element(el) = child {
                        self.check_jsx_element(el);
                    } else if let JSXChild::ExpressionContainer(ec) = child
                        && let Some(e) = ec.expression.as_expression()
                    {
                        self.visit_expression(e);
                    }
                }
            }
            _ => {}
        }
    }

    fn check_jsx_element(&mut self, jsx: &JSXElement<'ast>) {
        for attr in &jsx.opening_element.attributes {
            if let JSXAttributeItem::Attribute(a) = attr
                && let Some(name) = jsx_attribute_name(&a.name)
                && let Some(JSXAttributeValue::ExpressionContainer(ec)) = &a.value
                && let Some(expr) = ec.expression.as_expression()
            {
                self.visit_expression(expr);
                self.eval_custom_rules_at(&CustomSite::Jsx {
                    attr: name,
                    rhs: expr,
                    span: a.span,
                });
                if name == "dangerouslySetInnerHTML" {
                    let inner = match expr {
                        Expression::ObjectExpression(obj) => {
                            object_property(obj, "__html").unwrap_or(expr)
                        }
                        _ => expr,
                    };
                    if let Some(taint) = self.unsanitized_taint(inner, VulnClass::DomXss) {
                        self.emit(
                            VulnClass::DomXss,
                            RuntimeEnv::Browser,
                            a.span,
                            format!(
                                "Untrusted data from {} flows into JSX `dangerouslySetInnerHTML`",
                                taint.label
                            ),
                            Some(&taint),
                        );
                    }
                } else if matches!(name, "href" | "src" | "srcDoc" | "action" | "formAction")
                    && let Some(taint) = self.unsanitized_taint(expr, VulnClass::DomXss)
                {
                    self.emit(
                        VulnClass::DomXss,
                        RuntimeEnv::Browser,
                        a.span,
                        format!(
                            "Untrusted URL/markup from {} bound to JSX `{name}` (risk of `javascript:` URI / XSS)",
                            taint.label
                        ),
                        Some(&taint),
                    );
                }
            }
        }
        for child in &jsx.children {
            match child {
                JSXChild::Element(el) => self.check_jsx_element(el),
                JSXChild::ExpressionContainer(ec) => {
                    if let Some(e) = ec.expression.as_expression() {
                        self.visit_expression(e);
                    }
                }
                _ => {}
            }
        }
    }

    fn handle_assignment(&mut self, assign: &AssignmentExpression<'ast>) {
        let rhs_taint = self.eval_expr_taint(&assign.right);
        match &assign.left {
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                if let Some(ref_id) = id.reference_id.get()
                    && let Some(sym) = self
                        .unit
                        .semantic
                        .scoping()
                        .get_reference(ref_id)
                        .symbol_id()
                {
                    // SSR cross-request shared mutable state check
                    if self.in_handler_depth > 0
                        && self.top_level_mutable_syms.contains(&sym)
                        && let Some(ref st) = rhs_taint
                    {
                        self.emit(
                            VulnClass::SsrStateLeak,
                            RuntimeEnv::Node,
                            assign.span,
                            format!(
                                "HTTP request data from {} mutates module-level shared variable `{}` (cross-request SSR state leak)",
                                st.label, id.name
                            ),
                            Some(st),
                        );
                    }

                    if let Some(mut st) = rhs_taint {
                        st.steps.push(TraceStep {
                            kind: TraceStepKind::Propagate,
                            label: format!("Reassigned to `{}`", id.name),
                            snippet: self.snippet_of(assign.span),
                            location: self.location_of(assign.span),
                        });
                        self.sym_taint.insert(sym, st);
                    } else {
                        self.sym_taint.remove(&sym);
                    }
                }
            }
            AssignmentTarget::StaticMemberExpression(member) => {
                let prop = member.property.name.as_str();
                self.eval_custom_rules_at(&CustomSite::Assign {
                    prop,
                    rhs: &assign.right,
                    span: assign.span,
                });
                let obj_canon = self
                    .bindings
                    .canonical_expr(&member.object)
                    .unwrap_or_default();

                if matches!(prop, "innerHTML" | "outerHTML" | "srcdoc") {
                    if let Some(taint) = &rhs_taint {
                        if taint.clobber_source && self.clobber_guarded_depth == 0 {
                            self.emit(
                                VulnClass::DomClobbering,
                                RuntimeEnv::Browser,
                                assign.span,
                                format!(
                                    "Clobberable global from {} assigned to `{prop}`",
                                    taint.label
                                ),
                                Some(taint),
                            );
                            return;
                        }
                        if !taint.sanitized.contains(&VulnClass::DomXss) {
                            self.emit(
                                VulnClass::DomXss,
                                RuntimeEnv::Browser,
                                assign.span,
                                format!(
                                    "Untrusted data from {} assigned to DOM `{prop}`",
                                    taint.label
                                ),
                                Some(taint),
                            );
                        }
                    }
                } else if matches!(prop, "src" | "href" | "action" | "formAction")
                    && (rhs_taint.as_ref().is_some_and(|t| t.clobber_source)
                        || matches!(&member.object, Expression::Identifier(id) if self.resolve_ref_symbol(id).is_some_and(|sym| self.dom_exec_element_syms.contains(&sym)))
                        || obj_canon.contains("script")
                        || obj_canon.contains("iframe")
                        || obj_canon.contains("link")
                        || obj_canon.contains("anchor")
                        || obj_canon.contains("location"))
                {
                    if obj_canon.ends_with("location") {
                        if let Some(taint) =
                            self.unsanitized_taint(&assign.right, VulnClass::OpenRedirect)
                        {
                            self.emit_open_redirect(assign.span, &assign.right, &taint, &obj_canon);
                        }
                    } else if let Some(taint) = &rhs_taint {
                        if taint.clobber_source && self.clobber_guarded_depth == 0 {
                            self.emit(
                                VulnClass::DomClobbering,
                                RuntimeEnv::Browser,
                                assign.span,
                                format!(
                                    "Clobberable DOM global from {} assigned to `{obj_canon}.{prop}`",
                                    taint.label
                                ),
                                Some(taint),
                            );
                        } else if !taint.sanitized.contains(&VulnClass::DomXss) {
                            self.emit(
                                VulnClass::DomXss,
                                RuntimeEnv::Browser,
                                assign.span,
                                format!(
                                    "Untrusted URL from {} assigned to executable sink `{prop}`",
                                    taint.label
                                ),
                                Some(taint),
                            );
                        }
                    }
                } else if prop == "location"
                    && let Some(taint) =
                        self.unsanitized_taint(&assign.right, VulnClass::OpenRedirect)
                {
                    self.emit_open_redirect(assign.span, &assign.right, &taint, "location");
                }
            }
            AssignmentTarget::ComputedMemberExpression(comp) => {
                self.visit_expression(&comp.expression);
                if self.proto_guarded_depth == 0
                    && let Some(key_taint) =
                        self.unsanitized_taint(&comp.expression, VulnClass::PrototypePollution)
                {
                    self.emit(
                        VulnClass::PrototypePollution,
                        RuntimeEnv::Node,
                        assign.span,
                        format!(
                            "Untrusted dynamic property key from {} assigned without `__proto__` guard",
                            key_taint.label
                        ),
                        Some(&key_taint),
                    );
                }
            }
            _ => {}
        }
    }
}
