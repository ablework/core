//! Reverses transpiled nullish-coalescing (`a ?? b`).

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_span::GetSpan;

use crate::edits::Edit;
use crate::passes::untranspile::optional_chaining::{
    is_pure_chain, parse_nullish_test, same_pure_chain,
};
use crate::transform::Stats;
use crate::util::{slice, strip_parens};
use prism::SyntaxUnit;

pub fn run(unit: &SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    if !unit.source.contains("null")
        && !unit.source.contains("undefined")
        && !unit.source.contains("void 0")
    {
        return;
    }
    let mut visitor = NullishVisitor {
        source: unit.source,
        edits,
        stats,
    };
    visitor.visit_program(unit.program);
}

struct NullishVisitor<'a, 'b> {
    source: &'a str,
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
}

impl<'a> Visit<'a> for NullishVisitor<'_, '_> {
    fn visit_conditional_expression(&mut self, cond: &ConditionalExpression<'a>) {
        if let Some(rewritten) = self.try_rewrite(cond) {
            self.edits
                .push(Edit::new(cond.span.start, cond.span.end, rewritten));
            self.stats.constants += 1;
            return;
        }
        walk::walk_conditional_expression(self, cond);
    }
}

impl NullishVisitor<'_, '_> {
    fn try_rewrite(&self, cond: &ConditionalExpression<'_>) -> Option<String> {
        let (is_nullish_branch, base_expr, temp_name) = parse_nullish_test(&cond.test)?;
        let (fallback_arm, value_arm) = if is_nullish_branch {
            (&cond.consequent, &cond.alternate)
        } else {
            (&cond.alternate, &cond.consequent)
        };
        let matches = match temp_name {
            Some(ref t) => {
                matches!(strip_parens(value_arm), Expression::Identifier(id) if id.name.as_str() == t)
            }
            None => is_pure_chain(base_expr) && same_pure_chain(value_arm, base_expr),
        };
        if !matches {
            return None;
        }
        let lhs_src = wrap_if_logical_or_cond(slice(self.source, base_expr.span()), base_expr);
        let rhs_src =
            wrap_if_logical_or_cond(slice(self.source, fallback_arm.span()), fallback_arm);
        Some(format!("{lhs_src} ?? {rhs_src}"))
    }
}

fn wrap_if_logical_or_cond(text: &str, expr: &Expression<'_>) -> String {
    match strip_parens(expr) {
        Expression::LogicalExpression(l)
            if l.operator != oxc_syntax::operator::LogicalOperator::Coalesce =>
        {
            format!("({text})")
        }
        Expression::ConditionalExpression(_)
        | Expression::AssignmentExpression(_)
        | Expression::SequenceExpression(_) => format!("({text})"),
        _ => text.to_owned(),
    }
}
