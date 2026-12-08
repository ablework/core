//! Reverses Babel/TypeScript ES5 compiled class IIFEs (`_inherits`,
//! `__extends`, `_classCallCheck`, `_createClass`, `Foo.prototype.m = ...`) back
//! into idiomatic `class Foo [extends Base] { ... }` declarations.

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_span::GetSpan;

use crate::edits::Edit;
use crate::transform::Stats;
use crate::util::{slice, strip_parens};
use prism::SyntaxUnit;

pub fn run(unit: &SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    if !unit.source.contains("prototype")
        && !unit.source.contains("_createClass")
        && !unit.source.contains("__extends")
        && !unit.source.contains("_inherits")
    {
        return;
    }
    let mut visitor = ClassVisitor {
        source: unit.source,
        edits,
        stats,
    };
    visitor.visit_program(unit.program);
}

struct ClassVisitor<'a, 'b> {
    source: &'a str,
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
}

impl<'a> Visit<'a> for ClassVisitor<'_, '_> {
    fn visit_variable_declaration(&mut self, decl: &VariableDeclaration<'a>) {
        if decl.declarations.len() == 1
            && let Some(class_src) = self.try_lift_class_var(&decl.declarations[0])
        {
            self.edits
                .push(Edit::new(decl.span.start, decl.span.end, class_src));
            self.stats.inlined += 1;
            return;
        }
        walk::walk_variable_declaration(self, decl);
    }
}

impl ClassVisitor<'_, '_> {
    fn try_lift_class_var(&self, d: &VariableDeclarator<'_>) -> Option<String> {
        let BindingPattern::BindingIdentifier(class_id) = &d.id else {
            return None;
        };
        let class_name = class_id.name.as_str();
        let Expression::CallExpression(iife) = strip_parens(d.init.as_ref()?) else {
            return None;
        };
        let Expression::FunctionExpression(outer_fn) = strip_parens(&iife.callee) else {
            return None;
        };
        let body = outer_fn.body.as_deref()?;
        if body.statements.len() < 2 {
            return None;
        }
        // Require `return Foo;` at end of IIFE.
        let Statement::ReturnStatement(ret) = body.statements.last()? else {
            return None;
        };
        if !matches!(ret.argument.as_ref().map(strip_parens), Some(Expression::Identifier(id)) if id.name.as_str() == class_name)
        {
            return None;
        }

        let super_param = outer_fn
            .params
            .items
            .first()
            .and_then(|p| match &p.pattern {
                BindingPattern::BindingIdentifier(id) => Some(id.name.as_str().to_owned()),
                _ => None,
            });
        let base_expr = iife
            .arguments
            .first()
            .and_then(|a| a.as_expression())
            .map(|e| slice(self.source, e.span()).to_owned());

        let mut saw_class_marker = false;
        let mut ctor_fn: Option<&Function<'_>> = None;
        let mut methods: Vec<(String, bool, String)> = Vec::new(); // (key, is_static, fn_text)

        for stmt in &body.statements[..body.statements.len() - 1] {
            match stmt {
                Statement::FunctionDeclaration(f)
                    if f.id
                        .as_ref()
                        .is_some_and(|id| id.name.as_str() == class_name) =>
                {
                    ctor_fn = Some(f);
                }
                Statement::ExpressionStatement(es) => {
                    let expr = strip_parens(&es.expression);
                    if let Expression::CallExpression(call) = expr
                        && let Expression::Identifier(cid) = strip_parens(&call.callee)
                    {
                        let cname = cid.name.as_str();
                        if cname == "_inherits" || cname == "__extends" {
                            saw_class_marker = true;
                            continue;
                        }
                        if cname == "_createClass" && call.arguments.len() >= 2 {
                            saw_class_marker = true;
                            if let Some(Expression::ArrayExpression(arr)) =
                                call.arguments[1].as_expression().map(strip_parens)
                            {
                                collect_create_class_descriptors(
                                    self.source,
                                    arr,
                                    false,
                                    &mut methods,
                                )?;
                            }
                            if let Some(Expression::ArrayExpression(arr)) = call
                                .arguments
                                .get(2)
                                .and_then(|a| a.as_expression())
                                .map(strip_parens)
                            {
                                collect_create_class_descriptors(
                                    self.source,
                                    arr,
                                    true,
                                    &mut methods,
                                )?;
                            }
                            continue;
                        }
                        return None;
                    }
                    if let Expression::AssignmentExpression(assign) = expr
                        && assign.operator == AssignmentOperator::Assign
                        && let AssignmentTarget::StaticMemberExpression(m) = &assign.left
                    {
                        if let Expression::StaticMemberExpression(proto_mem) =
                            strip_parens(&m.object)
                            && matches!(strip_parens(&proto_mem.object), Expression::Identifier(id) if id.name.as_str() == class_name)
                            && proto_mem.property.name.as_str() == "prototype"
                            && let Expression::FunctionExpression(mf) = strip_parens(&assign.right)
                        {
                            saw_class_marker = true;
                            methods.push((
                                m.property.name.as_str().to_owned(),
                                false,
                                render_method_body(self.source, mf, super_param.as_deref())?,
                            ));
                            continue;
                        }
                        if matches!(strip_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == class_name)
                            && let Expression::FunctionExpression(mf) = strip_parens(&assign.right)
                        {
                            methods.push((
                                m.property.name.as_str().to_owned(),
                                true,
                                render_method_body(self.source, mf, super_param.as_deref())?,
                            ));
                            continue;
                        }
                    }
                    return None;
                }
                _ => return None,
            }
        }

        let ctor = ctor_fn?;
        if !saw_class_marker && base_expr.is_none() {
            return None;
        }
        let mut out = String::from("class ");
        out.push_str(class_name);
        if let Some(ref base) = base_expr {
            out.push_str(" extends ");
            out.push_str(base);
        }
        out.push_str(" {\n");

        // Render constructor
        let ctor_rendered = render_constructor(
            self.source,
            ctor,
            super_param.as_deref(),
            base_expr.is_some(),
        )?;
        if !ctor_rendered.is_empty() {
            out.push_str(&ctor_rendered);
            out.push('\n');
        }

        for (name, is_static, body_with_params) in methods {
            out.push_str("  ");
            if is_static {
                out.push_str("static ");
            }
            out.push_str(&name);
            out.push_str(&body_with_params);
            out.push('\n');
        }
        out.push('}');
        Some(out)
    }
}

fn collect_create_class_descriptors(
    source: &str,
    arr: &ArrayExpression<'_>,
    is_static: bool,
    out: &mut Vec<(String, bool, String)>,
) -> Option<()> {
    for el in &arr.elements {
        let Expression::ObjectExpression(obj) = strip_parens(el.as_expression()?) else {
            return None;
        };
        let mut key_name: Option<String> = None;
        let mut value_fn: Option<&Function<'_>> = None;
        for prop in &obj.properties {
            let ObjectPropertyKind::ObjectProperty(p) = prop else {
                return None;
            };
            match crate::util::static_key(&p.key).as_deref() {
                Some("key") => {
                    key_name = crate::util::static_member_key(&p.value);
                }
                Some("value") => {
                    if let Expression::FunctionExpression(f) = strip_parens(&p.value) {
                        value_fn = Some(f);
                    }
                }
                _ => {}
            }
        }
        let k = key_name?;
        let f = value_fn?;
        out.push((k, is_static, render_method_body(source, f, None)?));
    }
    Some(())
}

fn render_method_body(
    source: &str,
    f: &Function<'_>,
    _super_param: Option<&str>,
) -> Option<String> {
    let body = f.body.as_deref()?;
    let params = slice(source, f.params.span);
    let body_text = slice(
        source,
        Span::new(body.span.start + 1, body.span.end.saturating_sub(1)),
    )
    .trim();
    Some(format!("{params} {{ {body_text} }}"))
}

fn render_constructor(
    source: &str,
    ctor: &Function<'_>,
    super_param: Option<&str>,
    has_base: bool,
) -> Option<String> {
    let body = ctor.body.as_deref()?;
    let params = slice(source, ctor.params.span);
    let mut kept = Vec::new();
    let mut super_alias: Option<String> = None;
    let mut pending_uninit_alias: Option<String> = None;

    for stmt in &body.statements {
        // Drop `_classCallCheck(this, Foo);`
        if let Statement::ExpressionStatement(es) = stmt
            && let Expression::CallExpression(call) = strip_parens(&es.expression)
            && matches!(strip_parens(&call.callee), Expression::Identifier(id) if id.name.as_str() == "_classCallCheck")
        {
            continue;
        }
        // `var _this;` emitted when deminify splits `var _this = _super.call(...)`
        if let Statement::VariableDeclaration(decl) = stmt
            && decl.declarations.len() == 1
            && decl.declarations[0].init.is_none()
            && let BindingPattern::BindingIdentifier(id) = &decl.declarations[0].id
            && id.name.as_str().starts_with("_this")
            && super_alias.is_none()
        {
            pending_uninit_alias = Some(id.name.as_str().to_owned());
            continue;
        }
        // `_this = _super.call(this, ...args) || this;` after `var _this;`
        if let Some(ref alias) = pending_uninit_alias
            && let Statement::ExpressionStatement(es) = stmt
            && let Expression::AssignmentExpression(assign) = strip_parens(&es.expression)
            && assign.operator == AssignmentOperator::Assign
            && matches!(&assign.left, AssignmentTarget::AssignmentTargetIdentifier(lhs) if lhs.name.as_str() == alias)
            && let Some(args) =
                extract_super_call_args(Some(&assign.right), super_param, has_base, source)
        {
            super_alias = pending_uninit_alias.take();
            kept.push(format!("super({args});"));
            continue;
        }
        if let Some(prev_alias) = pending_uninit_alias.take() {
            kept.push(format!("var {prev_alias};"));
        }
        // `var _this = _super.call(this, ...args) || this;`
        if let Statement::VariableDeclaration(decl) = stmt
            && decl.declarations.len() == 1
            && let BindingPattern::BindingIdentifier(id) = &decl.declarations[0].id
            && let Some(args) = extract_super_call_args(
                decl.declarations[0].init.as_ref(),
                super_param,
                has_base,
                source,
            )
        {
            super_alias = Some(id.name.as_str().to_owned());
            kept.push(format!("super({args});"));
            continue;
        }
        // `_super.call(this, ...args);` or `return _super.call(this, ...args) || this;`
        let check_expr = match stmt {
            Statement::ExpressionStatement(es) => Some(&es.expression),
            Statement::ReturnStatement(ret) => ret.argument.as_ref(),
            _ => None,
        };
        if let Some(args) = extract_super_call_args(check_expr, super_param, has_base, source) {
            kept.push(format!("super({args});"));
            continue;
        }
        // Drop trailing `return _this;`
        if let Some(ref alias) = super_alias
            && let Statement::ReturnStatement(ret) = stmt
            && matches!(ret.argument.as_ref().map(strip_parens), Some(Expression::Identifier(id)) if id.name.as_str() == alias)
        {
            continue;
        }
        let mut s = slice(source, stmt.span()).to_owned();
        if let Some(ref alias) = super_alias {
            s = s.replace(&format!("{alias}."), "this.");
        }
        kept.push(s);
    }
    if let Some(prev_alias) = pending_uninit_alias.take() {
        kept.push(format!("var {prev_alias};"));
    }

    if kept.is_empty() && ctor.params.items.is_empty() {
        return Some(String::new());
    }
    Some(format!("  constructor{params} {{ {} }}", kept.join(" ")))
}

fn extract_super_call_args(
    expr: Option<&Expression<'_>>,
    super_param: Option<&str>,
    has_base: bool,
    source: &str,
) -> Option<String> {
    let expr = strip_parens(expr?);
    let inner = match expr {
        Expression::LogicalExpression(log)
            if log.operator == oxc_syntax::operator::LogicalOperator::Or
                && matches!(strip_parens(&log.right), Expression::ThisExpression(_)) =>
        {
            strip_parens(&log.left)
        }
        other => other,
    };
    let Expression::CallExpression(call) = inner else {
        return None;
    };
    let Expression::StaticMemberExpression(m) = strip_parens(&call.callee) else {
        return None;
    };
    let Expression::Identifier(obj_id) = strip_parens(&m.object) else {
        return None;
    };
    let obj_name = obj_id.name.as_str();
    let is_super_ref = super_param.is_some_and(|sp| obj_name == sp)
        || (has_base && obj_name.starts_with("_super"));
    if !is_super_ref {
        return None;
    }
    if m.property.name.as_str() == "call"
        && matches!(
            call.arguments
                .first()
                .and_then(|a| a.as_expression())
                .map(strip_parens),
            Some(Expression::ThisExpression(_))
        )
    {
        let args = call.arguments[1..]
            .iter()
            .map(|a| slice(source, a.span()))
            .collect::<Vec<_>>()
            .join(", ");
        return Some(args);
    }
    None
}
