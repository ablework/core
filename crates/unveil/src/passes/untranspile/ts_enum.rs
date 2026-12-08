//! Reverses TypeScript compiled `enum` IIFEs
//! (`var E; (function (E) { E[E["A"] = 0] = "A"; E["B"] = "b"; })(E || (E = {}));`)
//! back into frozen JavaScript objects (`var E = Object.freeze({ A: 0, 0: "A", B: "b" });`).

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::{AssignmentOperator, LogicalOperator};
use prism::SyntaxUnit;

use crate::edits::Edit;
use crate::transform::Stats;
use crate::util::{
    format_number, full_line, is_identifier_name, is_js_reserved_word, slice, strip_parens,
};

pub fn run(unit: &SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    if !unit.source.contains("function") || !unit.source.contains("||") {
        return;
    }
    let mut visitor = EnumVisitor {
        source: unit.source,
        edits,
        stats,
    };
    visitor.visit_program(unit.program);
}

struct EnumVisitor<'a, 'b> {
    source: &'a str,
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
}

impl EnumVisitor<'_, '_> {
    fn scan_list(&mut self, stmts: &[Statement<'_>]) {
        let mut i = 0usize;
        while i + 1 < stmts.len() {
            if let Some((span_end, rendered)) = try_lift_enum(&stmts[i], &stmts[i + 1], self.source)
            {
                let first_start = stmts[i].span().start;
                self.edits.push(Edit::new(first_start, span_end, rendered));
                self.stats.inlined += 1;
                i += 2;
                continue;
            }
            i += 1;
        }
    }
}

impl<'a> Visit<'a> for EnumVisitor<'_, '_> {
    fn visit_program(&mut self, program: &Program<'a>) {
        self.scan_list(&program.body);
        walk::walk_program(self, program);
    }

    fn visit_block_statement(&mut self, block: &BlockStatement<'a>) {
        self.scan_list(&block.body);
        walk::walk_block_statement(self, block);
    }

    fn visit_function_body(&mut self, body: &FunctionBody<'a>) {
        self.scan_list(&body.statements);
        walk::walk_function_body(self, body);
    }
}

fn try_lift_enum(
    decl_stmt: &Statement<'_>,
    iife_stmt: &Statement<'_>,
    source: &str,
) -> Option<(u32, String)> {
    let Statement::VariableDeclaration(decl) = decl_stmt else {
        return None;
    };
    if decl.declarations.len() != 1 || decl.declarations[0].init.is_some() {
        return None;
    }
    let BindingPattern::BindingIdentifier(enum_id) = &decl.declarations[0].id else {
        return None;
    };
    let enum_name = enum_id.name.as_str();

    let Statement::ExpressionStatement(es) = iife_stmt else {
        return None;
    };
    let Expression::CallExpression(call) = strip_parens(&es.expression) else {
        return None;
    };
    if call.arguments.len() != 1 {
        return None;
    }
    // Verify argument matches `E || (E = {})`.
    if !is_enum_arg(call.arguments[0].as_expression()?, enum_name) {
        return None;
    }
    let Expression::FunctionExpression(func) = strip_parens(&call.callee) else {
        return None;
    };
    if func.params.items.len() != 1 {
        return None;
    }
    let BindingPattern::BindingIdentifier(param_id) = &func.params.items[0].pattern else {
        return None;
    };
    let param_name = param_id.name.as_str();
    let body = func.body.as_deref()?;
    if body.statements.is_empty() {
        return None;
    }

    let mut entries: Vec<String> = Vec::new();
    for stmt in &body.statements {
        let Statement::ExpressionStatement(mes) = stmt else {
            return None;
        };
        let Expression::AssignmentExpression(outer_assign) = strip_parens(&mes.expression) else {
            return None;
        };
        if outer_assign.operator != AssignmentOperator::Assign {
            return None;
        }
        match &outer_assign.left {
            // Pattern 1: `E[E["A"] = 0] = "A";` -> `A: 0, 0: "A"`
            AssignmentTarget::ComputedMemberExpression(comp) if matches!(strip_parens(&comp.object), Expression::Identifier(id) if id.name.as_str() == param_name) =>
            {
                if let Expression::AssignmentExpression(inner_assign) =
                    strip_parens(&comp.expression)
                    && inner_assign.operator == AssignmentOperator::Assign
                    && let Some(member_name) = match_member_target(&inner_assign.left, param_name)
                    && let Expression::StringLiteral(rhs_str) = strip_parens(&outer_assign.right)
                    && rhs_str.value.as_str() == Some(member_name.as_str())
                {
                    let val_expr = strip_parens(&inner_assign.right);
                    let val_src = slice(source, val_expr.span());
                    entries.push(format!("{}: {val_src}", format_obj_key(&member_name)));
                    if let Some(num) = extract_numeric_lit(val_expr) {
                        let reverse_key = format_number(num);
                        let quoted_name = serde_json::to_string(&member_name).ok()?;
                        entries.push(format!("{}: {quoted_name}", format_obj_key(&reverse_key)));
                    }
                    continue;
                }
                // Pattern 2: `E["B"] = "b";`
                if let Expression::StringLiteral(key_lit) = strip_parens(&comp.expression)
                    && let Some(key_str) = key_lit.value.as_str()
                {
                    let val_src = slice(source, outer_assign.right.span());
                    entries.push(format!("{}: {val_src}", format_obj_key(key_str)));
                    continue;
                }
                return None;
            }
            // Pattern 3: `E.B = "b";`
            AssignmentTarget::StaticMemberExpression(st) if matches!(strip_parens(&st.object), Expression::Identifier(id) if id.name.as_str() == param_name) =>
            {
                let key_str = st.property.name.as_str();
                let val_src = slice(source, outer_assign.right.span());
                entries.push(format!("{}: {val_src}", format_obj_key(key_str)));
            }
            _ => return None,
        }
    }

    let line = full_line(
        source,
        Span::new(decl_stmt.span().start, iife_stmt.span().end),
    );
    let rendered = format!(
        "var {enum_name} = Object.freeze({{ {} }});\n",
        entries.join(", ")
    );
    Some((line.end, rendered))
}

fn is_enum_arg(expr: &Expression<'_>, enum_name: &str) -> bool {
    let Expression::LogicalExpression(log) = strip_parens(expr) else {
        return false;
    };
    if log.operator != LogicalOperator::Or {
        return false;
    }
    if !matches!(strip_parens(&log.left), Expression::Identifier(id) if id.name.as_str() == enum_name)
    {
        return false;
    }
    let Expression::AssignmentExpression(assign) = strip_parens(&log.right) else {
        return false;
    };
    assign.operator == AssignmentOperator::Assign
        && matches!(&assign.left, AssignmentTarget::AssignmentTargetIdentifier(id) if id.name.as_str() == enum_name)
        && matches!(strip_parens(&assign.right), Expression::ObjectExpression(obj) if obj.properties.is_empty())
}

fn match_member_target(target: &AssignmentTarget<'_>, param_name: &str) -> Option<String> {
    match target {
        AssignmentTarget::ComputedMemberExpression(comp) if matches!(strip_parens(&comp.object), Expression::Identifier(id) if id.name.as_str() == param_name) => {
            match strip_parens(&comp.expression) {
                Expression::StringLiteral(s) => s.value.as_str().map(ToOwned::to_owned),
                _ => None,
            }
        }
        AssignmentTarget::StaticMemberExpression(st) if matches!(strip_parens(&st.object), Expression::Identifier(id) if id.name.as_str() == param_name) => {
            Some(st.property.name.as_str().to_owned())
        }
        _ => None,
    }
}

fn extract_numeric_lit(expr: &Expression<'_>) -> Option<f64> {
    match strip_parens(expr) {
        Expression::NumericLiteral(n) => Some(n.value),
        Expression::UnaryExpression(u)
            if u.operator == oxc_syntax::operator::UnaryOperator::UnaryNegation =>
        {
            match strip_parens(&u.argument) {
                Expression::NumericLiteral(n) => Some(-n.value),
                _ => None,
            }
        }
        _ => None,
    }
}

fn format_obj_key(key: &str) -> String {
    if (is_identifier_name(key) && !is_js_reserved_word(key) && key != "__proto__")
        || (!key.is_empty() && key.bytes().all(|b| b.is_ascii_digit()))
    {
        key.to_owned()
    } else {
        serde_json::to_string(key).unwrap_or_else(|_| "\"\"".to_owned())
    }
}
