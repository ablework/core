//! Reverses React JSX factories (`React.createElement`, `_jsx`, `_jsxs`,
//! `_jsxDEV`, and `Fragment`) back into JSX elements when `ProfileSet::react`
//! is active.

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_span::GetSpan;

use crate::edits::Edit;
use crate::transform::Stats;
use crate::util::{slice, strip_parens};
use prism::SyntaxUnit;

pub fn run(unit: &SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    if !unit.source.contains("createElement") && !unit.source.contains("_jsx") {
        return;
    }
    let mut visitor = JsxVisitor {
        source: unit.source,
        edits,
        stats,
    };
    visitor.visit_program(unit.program);
}

struct JsxVisitor<'a, 'b> {
    source: &'a str,
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
}

impl<'a> Visit<'a> for JsxVisitor<'_, '_> {
    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if let Some(jsx) = render_jsx_call(self.source, call) {
            self.edits
                .push(Edit::new(call.span.start, call.span.end, jsx));
            self.stats.inlined += 1;
            return;
        }
        walk::walk_call_expression(self, call);
    }
}

fn render_jsx_call(source: &str, call: &CallExpression<'_>) -> Option<String> {
    let kind = classify_jsx_callee(call)?;
    let tag_expr = call.arguments.first()?.as_expression()?;
    let tag_name = render_tag_name(tag_expr)?;
    let is_fragment =
        tag_name == "React.Fragment" || tag_name == "_Fragment" || tag_name == "Fragment";

    let mut attrs = Vec::new();
    let mut children = Vec::new();

    match kind {
        JsxCallee::CreateElement => {
            if let Some(props_expr) = call.arguments.get(1).and_then(|a| a.as_expression()) {
                collect_props(source, props_expr, &mut attrs, None)?;
            }
            for arg in call.arguments.iter().skip(2) {
                let expr = arg.as_expression()?;
                children.push(render_child(source, expr)?);
            }
        }
        JsxCallee::Automatic => {
            if let Some(props_expr) = call.arguments.get(1).and_then(|a| a.as_expression()) {
                collect_props(source, props_expr, &mut attrs, Some(&mut children))?;
            }
        }
    }

    if is_fragment && attrs.is_empty() {
        return Some(format!("<>{}</>", children.join("")));
    }

    let open_tag = if attrs.is_empty() {
        tag_name.clone()
    } else {
        format!("{tag_name} {}", attrs.join(" "))
    };
    if children.is_empty() {
        Some(format!("<{open_tag} />"))
    } else {
        Some(format!("<{open_tag}>{}</{tag_name}>", children.join("")))
    }
}

#[derive(Clone, Copy)]
enum JsxCallee {
    CreateElement,
    Automatic,
}

fn classify_jsx_callee(call: &CallExpression<'_>) -> Option<JsxCallee> {
    if call.arguments.len() < 2 {
        return None;
    }
    match strip_parens(&call.callee) {
        Expression::StaticMemberExpression(m) if m.property.name.as_str() == "createElement" => {
            if is_dom_document_receiver(&m.object) {
                return None;
            }
            let props = call.arguments[1].as_expression().map(strip_parens)?;
            if !is_valid_create_element_props(props, &m.object) {
                return None;
            }
            Some(JsxCallee::CreateElement)
        }
        Expression::Identifier(id)
            if matches!(
                id.name.as_str(),
                "_jsx" | "_jsxs" | "_jsxDEV" | "jsx" | "jsxs"
            ) =>
        {
            Some(JsxCallee::Automatic)
        }
        _ => None,
    }
}

fn is_dom_document_receiver(expr: &Expression<'_>) -> bool {
    let tail = match strip_parens(expr) {
        Expression::Identifier(id) => id.name.as_str(),
        Expression::StaticMemberExpression(m) => m.property.name.as_str(),
        _ => return false,
    };
    let lower = tail.to_ascii_lowercase();
    lower == "doc" || lower == "dom" || lower.ends_with("document")
}

fn is_valid_create_element_props(props: &Expression<'_>, receiver: &Expression<'_>) -> bool {
    match props {
        Expression::NullLiteral(_) => true,
        Expression::Identifier(id) if id.name.as_str() == "undefined" => true,
        Expression::UnaryExpression(u)
            if u.operator == oxc_syntax::operator::UnaryOperator::Void =>
        {
            true
        }
        Expression::ObjectExpression(obj) => {
            // Reject DOM `createElement(tag, { is: "custom-el" })` unless receiver is React.
            let is_react_ident = matches!(
                strip_parens(receiver),
                Expression::Identifier(id) if matches!(id.name.as_str(), "React" | "_react" | "e" | "t")
            );
            let has_dom_is_opt = obj.properties.len() == 1
                && matches!(
                    &obj.properties[0],
                    ObjectPropertyKind::ObjectProperty(p)
                        if crate::util::static_key(&p.key).as_deref() == Some("is")
                );
            !(has_dom_is_opt && !is_react_ident)
        }
        _ => false,
    }
}

fn is_valid_jsx_tag(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic() && chars.all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn is_valid_jsx_attr_name(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_' || first == '$')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '$')
}

fn render_tag_name(expr: &Expression<'_>) -> Option<String> {
    match strip_parens(expr) {
        Expression::StringLiteral(s) => s
            .value
            .as_str()
            .filter(|tag| is_valid_jsx_tag(tag))
            .map(ToOwned::to_owned),
        Expression::Identifier(id) => Some(id.name.as_str().to_owned()),
        Expression::StaticMemberExpression(m) => {
            let parent = render_tag_name(&m.object)?;
            Some(format!("{parent}.{}", m.property.name.as_str()))
        }
        _ => None,
    }
}

fn collect_props(
    source: &str,
    expr: &Expression<'_>,
    attrs: &mut Vec<String>,
    mut children_out: Option<&mut Vec<String>>,
) -> Option<()> {
    match strip_parens(expr) {
        Expression::NullLiteral(_) => Some(()),
        Expression::Identifier(id) if id.name.as_str() == "undefined" => Some(()),
        Expression::UnaryExpression(u)
            if u.operator == oxc_syntax::operator::UnaryOperator::Void =>
        {
            Some(())
        }
        Expression::ObjectExpression(obj) => {
            for p in &obj.properties {
                match p {
                    ObjectPropertyKind::SpreadProperty(sp) => {
                        attrs.push(format!("{{...{}}}", slice(source, sp.argument.span())));
                    }
                    ObjectPropertyKind::ObjectProperty(prop) if !prop.computed => {
                        let key = crate::util::static_key(&prop.key)?;
                        if key == "children"
                            && let Some(ref mut ch_out) = children_out
                        {
                            if let Expression::ArrayExpression(arr) = strip_parens(&prop.value) {
                                for el in &arr.elements {
                                    let ce = el.as_expression()?;
                                    ch_out.push(render_child(source, ce)?);
                                }
                            } else {
                                ch_out.push(render_child(source, &prop.value)?);
                            }
                            continue;
                        }
                        if !is_valid_jsx_attr_name(&key) {
                            return None;
                        }
                        if let Expression::StringLiteral(s) = strip_parens(&prop.value)
                            && let Some(val) = s.value.as_str()
                            && !val.contains('"')
                            && !val.contains('\n')
                            && !val.contains('\r')
                        {
                            attrs.push(format!("{key}=\"{val}\""));
                        } else if matches!(strip_parens(&prop.value), Expression::BooleanLiteral(b) if b.value)
                        {
                            attrs.push(key);
                        } else {
                            attrs.push(format!("{key}={{{}}}", slice(source, prop.value.span())));
                        }
                    }
                    _ => return None,
                }
            }
            Some(())
        }
        _ => None,
    }
}

fn render_child(source: &str, expr: &Expression<'_>) -> Option<String> {
    match strip_parens(expr) {
        Expression::CallExpression(c) => {
            if let Some(nested) = render_jsx_call(source, c) {
                Some(nested)
            } else {
                Some(format!("{{{}}}", slice(source, expr.span())))
            }
        }
        Expression::StringLiteral(s) => s.value.as_str().map(|val| {
            if val.contains(['{', '}', '<', '>']) {
                format!("{{{}}}", slice(source, expr.span()))
            } else {
                val.to_owned()
            }
        }),
        _ => Some(format!("{{{}}}", slice(source, expr.span()))),
    }
}
