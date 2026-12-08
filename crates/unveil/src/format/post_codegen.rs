//! Post-`oxc_codegen` readability formatter powered by our native
//! Wadler–Lindig [`crate::format::doc::Doc`] layout engine.
//!
//! Runs after `oxc_codegen` reprinting to restore formatting choices that the
//! printer intentionally minifies or collapses onto single lines:
//! - wraps long `import { ... }` / `export { ... }` specifier lists;
//! - wraps long single-line object destructuring patterns (`>100` chars);
//! - wraps long single-line chained method pipelines (`>=3` `.method()` calls, `>120` chars);
//! - wraps long single-line multi-argument function calls (`>=3` args, `>120` chars);
//! - wraps long single-line chained ternaries (`>120` chars);
//! - restores scientific integers (`5e3` -> `5000`) and leading-dot decimals (`.5` -> `0.5`).

use std::path::Path;

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_span::GetSpan;

use crate::edits::{Edit, SpanMap, apply_with_map, normalize};
use crate::format::doc::Doc;
use crate::util::strip_parens;

const MAX_LINE_WIDTH: usize = 100;

#[must_use]
pub(crate) fn format_post_codegen(source: &str) -> Option<(String, SpanMap)> {
    let analyzed = prism::analyze_file(Path::new("module.js"), source, |unit| {
        let mut edits = Vec::new();
        let mut visitor = PostCodegenFormatter {
            source: unit.source,
            edits: &mut edits,
        };
        visitor.visit_program(unit.program);
        edits
    });
    if analyzed.fatal_error || analyzed.value.is_empty() {
        return None;
    }
    let normalized = normalize(analyzed.value);
    if normalized.is_empty() {
        return None;
    }
    Some(apply_with_map(source, &normalized))
}

struct PostCodegenFormatter<'a, 'b> {
    source: &'a str,
    edits: &'b mut Vec<Edit>,
}

impl<'a> PostCodegenFormatter<'a, '_> {
    fn slice(&self, span: oxc_span::Span) -> &'a str {
        crate::util::slice(self.source, span)
    }

    fn wrap_braced_specifiers(&mut self, decl_span: oxc_span::Span, spec_spans: &[oxc_span::Span]) {
        if spec_spans.len() < 2 {
            return;
        }
        let bytes = self.source.as_bytes();
        let decl_start = decl_span.start as usize;
        let decl_end = (decl_span.end as usize).min(bytes.len());
        let first_start = spec_spans[0].start as usize;
        let last_end = spec_spans[spec_spans.len() - 1].end as usize;
        let Some(open_brace) = (decl_start..first_start).rev().find(|&i| bytes[i] == b'{') else {
            return;
        };
        let Some(close_brace) = (last_end..decl_end).find(|&i| bytes[i] == b'}') else {
            return;
        };
        if spec_spans.len() < 5 && close_brace.saturating_sub(open_brace) <= 80 {
            return;
        }
        let items: Vec<Doc> = spec_spans
            .iter()
            .map(|&sp| Doc::text(self.slice(sp).trim()))
            .collect();
        let doc = Doc::concat(vec![
            Doc::text("{"),
            Doc::indent(
                4,
                Doc::concat(vec![
                    Doc::hard_line(),
                    Doc::join(Doc::concat(vec![Doc::text(","), Doc::hard_line()]), items),
                ]),
            ),
            Doc::hard_line(),
            Doc::text("}"),
        ]);
        let replacement = doc.render(MAX_LINE_WIDTH, line_indent_at(self.source, decl_start));
        self.edits.push(Edit::new(
            open_brace as u32,
            (close_brace + 1) as u32,
            replacement,
        ));
    }
}

impl<'a> Visit<'a> for PostCodegenFormatter<'a, '_> {
    fn visit_import_declaration(&mut self, decl: &ImportDeclaration<'a>) {
        if let Some(specifiers) = &decl.specifiers {
            let named: Vec<oxc_span::Span> = specifiers
                .iter()
                .filter_map(|spec| match spec {
                    ImportDeclarationSpecifier::ImportSpecifier(s) => Some(s.span),
                    _ => None,
                })
                .collect();
            self.wrap_braced_specifiers(decl.span, &named);
        }
    }

    fn visit_export_named_declaration(&mut self, decl: &ExportNamedDeclaration<'a>) {
        if !decl.specifiers.is_empty() {
            let spans: Vec<oxc_span::Span> = decl.specifiers.iter().map(|s| s.span).collect();
            self.wrap_braced_specifiers(decl.span, &spans);
        }
    }

    fn visit_object_pattern(&mut self, pat: &ObjectPattern<'a>) {
        let total = pat.properties.len() + usize::from(pat.rest.is_some());
        let raw = self.slice(pat.span);
        if total >= 3
            && raw.len() > 100
            && !raw.contains('\n')
            && raw.starts_with('{')
            && raw.ends_with('}')
        {
            let base_indent = line_indent_at(self.source, pat.span.start as usize);
            let mut items = Vec::with_capacity(total);
            for prop in &pat.properties {
                items.push(Doc::text(self.slice(prop.span).trim()));
            }
            if let Some(rest) = &pat.rest {
                items.push(Doc::text(self.slice(rest.span).trim()));
            }
            let doc = Doc::group(Doc::concat(vec![
                Doc::text("{"),
                Doc::indent(
                    4,
                    Doc::concat(vec![
                        Doc::line(),
                        Doc::join(Doc::concat(vec![Doc::text(","), Doc::line()]), items),
                    ]),
                ),
                Doc::line(),
                Doc::text("}"),
            ]));
            let replacement = doc.render(MAX_LINE_WIDTH, base_indent);
            self.edits
                .push(Edit::new(pat.span.start, pat.span.end, replacement));
            return;
        }
        walk::walk_object_pattern(self, pat);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        let raw = self.slice(call.span);
        if raw.len() > 120 && !raw.contains('\n') {
            if let Some(wrapped) = wrap_method_chain(self.source, call) {
                self.edits
                    .push(Edit::new(call.span.start, call.span.end, wrapped));
                return;
            }
            if call.arguments.len() >= 3
                && let Some(wrapped) = wrap_call_arguments(self.source, call)
            {
                self.edits
                    .push(Edit::new(call.span.start, call.span.end, wrapped));
                return;
            }
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_object_expression(&mut self, obj: &ObjectExpression<'a>) {
        let raw = self.slice(obj.span);
        if obj.properties.len() >= 3
            && raw.len() > 100
            && !raw.contains('\n')
            && raw.starts_with('{')
            && raw.ends_with('}')
        {
            let base_indent = line_indent_at(self.source, obj.span.start as usize);
            let items: Vec<Doc> = obj
                .properties
                .iter()
                .map(|p| Doc::text(self.slice(p.span()).trim()))
                .collect();
            let doc = Doc::group(Doc::concat(vec![
                Doc::text("{"),
                Doc::indent(
                    4,
                    Doc::concat(vec![
                        Doc::line(),
                        Doc::join(Doc::concat(vec![Doc::text(","), Doc::line()]), items),
                    ]),
                ),
                Doc::line(),
                Doc::text("}"),
            ]));
            let rendered = doc.render(MAX_LINE_WIDTH, base_indent);
            if rendered.contains('\n') {
                self.edits
                    .push(Edit::new(obj.span.start, obj.span.end, rendered));
                return;
            }
        }
        walk::walk_object_expression(self, obj);
    }

    fn visit_array_expression(&mut self, arr: &ArrayExpression<'a>) {
        let raw = self.slice(arr.span);
        if arr.elements.len() >= 4
            && raw.len() > 100
            && !raw.contains('\n')
            && raw.starts_with('[')
            && raw.ends_with(']')
            && !arr
                .elements
                .iter()
                .any(|el| matches!(el, ArrayExpressionElement::Elision(_)))
        {
            let base_indent = line_indent_at(self.source, arr.span.start as usize);
            let items: Vec<Doc> = arr
                .elements
                .iter()
                .map(|el| Doc::text(self.slice(el.span()).trim()))
                .collect();
            let doc = Doc::group(Doc::concat(vec![
                Doc::text("["),
                Doc::indent(
                    4,
                    Doc::concat(vec![
                        Doc::soft_line(),
                        Doc::join(Doc::concat(vec![Doc::text(","), Doc::line()]), items),
                    ]),
                ),
                Doc::soft_line(),
                Doc::text("]"),
            ]));
            let rendered = doc.render(MAX_LINE_WIDTH, base_indent);
            if rendered.contains('\n') {
                self.edits
                    .push(Edit::new(arr.span.start, arr.span.end, rendered));
                return;
            }
        }
        walk::walk_array_expression(self, arr);
    }

    fn visit_logical_expression(&mut self, log: &LogicalExpression<'a>) {
        let raw = self.slice(log.span);
        if raw.len() > 120
            && !raw.contains('\n')
            && matches!(log.operator, LogicalOperator::And | LogicalOperator::Or)
            && let Some(wrapped) = wrap_logical_chain(self.source, log)
        {
            self.edits
                .push(Edit::new(log.span.start, log.span.end, wrapped));
            return;
        }
        walk::walk_logical_expression(self, log);
    }

    fn visit_conditional_expression(&mut self, cond: &ConditionalExpression<'a>) {
        let raw = self.slice(cond.span);
        if raw.len() > 120
            && !raw.contains('\n')
            && (matches!(
                strip_parens(&cond.alternate),
                Expression::ConditionalExpression(_)
            ) || matches!(
                strip_parens(&cond.consequent),
                Expression::ConditionalExpression(_)
            ))
        {
            let wrapped = wrap_chained_ternary(self.source, cond);
            self.edits
                .push(Edit::new(cond.span.start, cond.span.end, wrapped));
            return;
        }
        walk::walk_conditional_expression(self, cond);
    }

    fn visit_numeric_literal(&mut self, lit: &NumericLiteral<'a>) {
        let raw = self.slice(lit.span);
        if (raw.contains('e') || raw.contains('E'))
            && lit.value.is_finite()
            && lit.value >= 0.0
            && lit.value.fract() == 0.0
            && lit.value <= 1_000_000_000_000.0
        {
            let expanded = format!("{}", lit.value as u64);
            if expanded != raw {
                self.edits
                    .push(Edit::new(lit.span.start, lit.span.end, expanded));
            }
            return;
        }
        if raw.starts_with('.')
            && raw.len() >= 2
            && raw.as_bytes()[1].is_ascii_digit()
            && !raw.contains('e')
            && !raw.contains('E')
        {
            let bytes = self.source.as_bytes();
            let needs_space = lit.span.start > 0 && {
                let prev = bytes[lit.span.start as usize - 1];
                prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'$'
            };
            let replacement = if needs_space {
                format!(" 0{raw}")
            } else {
                format!("0{raw}")
            };
            self.edits
                .push(Edit::new(lit.span.start, lit.span.end, replacement));
        }
    }
}

fn line_indent_at(source: &str, pos: usize) -> usize {
    let bytes = source.as_bytes();
    let clamped = pos.min(bytes.len());
    let line_start = bytes[..clamped]
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |i| i + 1);
    bytes[line_start..clamped]
        .iter()
        .take_while(|&&b| b == b' ')
        .count()
}

fn wrap_call_arguments(source: &str, call: &CallExpression<'_>) -> Option<String> {
    if call.optional {
        return None;
    }
    let callee = crate::util::slice(source, call.callee.span()).trim();
    if callee.contains('\n') {
        return None;
    }
    let args: Vec<Doc> = call
        .arguments
        .iter()
        .map(|arg| Doc::text(crate::util::slice(source, arg.span()).trim()))
        .collect();
    let base_indent = line_indent_at(source, call.span.start as usize);
    let doc = Doc::group(Doc::concat(vec![
        Doc::text(callee),
        Doc::text("("),
        Doc::indent(
            4,
            Doc::concat(vec![
                Doc::soft_line(),
                Doc::join(Doc::concat(vec![Doc::text(","), Doc::line()]), args),
            ]),
        ),
        Doc::if_break(Doc::text(""), Doc::text("")),
        Doc::soft_line(),
        Doc::text(")"),
    ]));
    let rendered = doc.render(MAX_LINE_WIDTH, base_indent);
    if rendered.contains('\n') {
        Some(rendered)
    } else {
        None
    }
}

fn wrap_method_chain(source: &str, outer: &CallExpression<'_>) -> Option<String> {
    let bytes = source.as_bytes();
    let mut dot_offsets: Vec<usize> = Vec::new();
    let mut cur_call = outer;
    while let Expression::StaticMemberExpression(member) = strip_parens(&cur_call.callee) {
        if member.optional {
            break;
        }
        let obj_end = member.object.span().end as usize;
        let prop_start = member.property.span.start as usize;
        let dot = (obj_end..prop_start.min(bytes.len())).find(|&i| bytes[i] == b'.')?;
        dot_offsets.push(dot);
        match strip_parens(&member.object) {
            Expression::CallExpression(prev_call) => cur_call = prev_call,
            _ => break,
        }
    }
    if dot_offsets.len() < 3 {
        return None;
    }
    dot_offsets.sort_unstable();
    let start = outer.span.start as usize;
    let end = (outer.span.end as usize).min(source.len());
    let base_indent = line_indent_at(source, start);

    let mut segments: Vec<Doc> = Vec::with_capacity(dot_offsets.len() + 1);
    let mut prev = start;
    for dot in dot_offsets {
        if dot < prev || dot > end {
            return None;
        }
        segments.push(Doc::text(source[prev..dot].trim_end()));
        prev = dot;
    }
    segments.push(Doc::text(&source[prev..end]));

    let head = segments.remove(0);
    let tail = Doc::indent(
        4,
        Doc::concat(
            segments
                .into_iter()
                .map(|seg| Doc::concat(vec![Doc::hard_line(), seg]))
                .collect(),
        ),
    );
    Some(Doc::concat(vec![head, tail]).render(MAX_LINE_WIDTH, base_indent))
}

fn wrap_chained_ternary(source: &str, outer: &ConditionalExpression<'_>) -> String {
    let base_indent = line_indent_at(source, outer.span.start as usize);
    let mut parts: Vec<Doc> = Vec::new();
    let mut cur = outer;
    loop {
        let test = crate::util::slice(source, cur.test.span()).trim();
        let cons = crate::util::slice(source, cur.consequent.span()).trim();
        parts.push(Doc::text(test));
        parts.push(Doc::indent(
            4,
            Doc::concat(vec![
                Doc::hard_line(),
                Doc::text("? "),
                Doc::text(cons),
                Doc::hard_line(),
                Doc::text(": "),
            ]),
        ));
        match strip_parens(&cur.alternate) {
            Expression::ConditionalExpression(next) => cur = next,
            _ => {
                let alt = crate::util::slice(source, cur.alternate.span()).trim();
                parts.push(Doc::text(alt));
                break;
            }
        }
    }
    Doc::concat(parts).render(MAX_LINE_WIDTH, base_indent)
}

fn wrap_logical_chain(source: &str, outer: &LogicalExpression<'_>) -> Option<String> {
    let op = outer.operator;
    let op_str = match op {
        LogicalOperator::And => "&& ",
        LogicalOperator::Or => "|| ",
        LogicalOperator::Coalesce => return None,
    };
    let mut operands: Vec<&str> = Vec::new();
    fn collect<'a>(
        expr: &'a Expression<'a>,
        op: LogicalOperator,
        source: &'a str,
        out: &mut Vec<&'a str>,
    ) {
        if let Expression::LogicalExpression(l) = expr
            && l.operator == op
        {
            collect(&l.left, op, source, out);
            collect(&l.right, op, source, out);
        } else {
            out.push(crate::util::slice(source, expr.span()).trim());
        }
    }
    collect(&outer.left, op, source, &mut operands);
    collect(&outer.right, op, source, &mut operands);
    if operands.len() < 3 {
        return None;
    }
    let base_indent = line_indent_at(source, outer.span.start as usize);
    let head = Doc::text(operands[0]);
    let tail = Doc::indent(
        4,
        Doc::concat(
            operands[1..]
                .iter()
                .map(|part| {
                    Doc::concat(vec![Doc::hard_line(), Doc::text(op_str), Doc::text(*part)])
                })
                .collect(),
        ),
    );
    Some(Doc::concat(vec![head, tail]).render(MAX_LINE_WIDTH, base_indent))
}
