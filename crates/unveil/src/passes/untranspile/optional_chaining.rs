//! Reverses transpiled optional-chaining (`a?.b`, `a?.[k]`, `a?.(...)`).

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_span::GetSpan;
use oxc_syntax::operator::{AssignmentOperator, BinaryOperator, LogicalOperator, UnaryOperator};

use crate::edits::Edit;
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
    let mut visitor = OptChainVisitor {
        source: unit.source,
        edits,
        stats,
    };
    visitor.visit_program(unit.program);
}

struct OptChainVisitor<'a, 'b> {
    source: &'a str,
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
}

impl<'a> Visit<'a> for OptChainVisitor<'_, '_> {
    fn visit_conditional_expression(&mut self, cond: &ConditionalExpression<'a>) {
        if let Some(rewritten) = self.try_rewrite(cond) {
            self.edits
                .push(Edit::new(cond.span.start, cond.span.end, rewritten));
            self.stats.rewrites_or_constants();
            return;
        }
        walk::walk_conditional_expression(self, cond);
    }
}

trait OptStatsExt {
    fn rewrites_or_constants(&mut self);
}
impl OptStatsExt for Stats {
    fn rewrites_or_constants(&mut self) {
        self.constants += 1;
    }
}

impl OptChainVisitor<'_, '_> {
    fn try_rewrite(&self, cond: &ConditionalExpression<'_>) -> Option<String> {
        let (is_nullish_branch_false, base_expr, temp_name) = parse_nullish_test(&cond.test)?;
        let (undef_arm, access_arm) = if is_nullish_branch_false {
            (&cond.consequent, &cond.alternate)
        } else {
            (&cond.alternate, &cond.consequent)
        };
        if !is_undefined_lit(undef_arm) {
            return None;
        }
        let base_src = match temp_name {
            Some(ref t) => {
                // Verify `access_arm` uses `t`, and replace `t` head with `base_expr` source.
                self.rewrite_access_with_target(access_arm, t, Some(base_expr))
            }
            None => {
                // Direct pure base (identifier or static member chain `t.profile`).
                if !is_pure_chain(base_expr) {
                    return None;
                }
                self.rewrite_access_matching_base(access_arm, base_expr)
            }
        }?;
        Some(base_src)
    }

    fn rewrite_access_with_target(
        &self,
        access: &Expression<'_>,
        target_name: &str,
        replacement_base: Option<&Expression<'_>>,
    ) -> Option<String> {
        let base_str = || match replacement_base {
            Some(b) => {
                if needs_base_parens(b) {
                    format!("({})", slice(self.source, b.span()))
                } else {
                    slice(self.source, b.span()).to_owned()
                }
            }
            None => target_name.to_owned(),
        };
        match strip_parens(access) {
            Expression::StaticMemberExpression(m) if matches!(strip_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == target_name) => {
                Some(format!("{}?.{}", base_str(), m.property.name.as_str()))
            }
            Expression::ComputedMemberExpression(m) if matches!(strip_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == target_name) => {
                Some(format!(
                    "{}?.[{}]",
                    base_str(),
                    slice(self.source, m.expression.span())
                ))
            }
            Expression::CallExpression(c) if matches!(strip_parens(&c.callee), Expression::Identifier(id) if id.name.as_str() == target_name) =>
            {
                let args = args_source(self.source, &c.arguments);
                Some(format!("{}?.({args})", base_str()))
            }
            _ => None,
        }
    }

    fn rewrite_access_matching_base(
        &self,
        access: &Expression<'_>,
        expected_base: &Expression<'_>,
    ) -> Option<String> {
        let base_text = slice(self.source, expected_base.span());
        match strip_parens(access) {
            Expression::StaticMemberExpression(m) if same_pure_chain(&m.object, expected_base) => {
                Some(format!("{base_text}?.{}", m.property.name.as_str()))
            }
            Expression::ComputedMemberExpression(m)
                if same_pure_chain(&m.object, expected_base) =>
            {
                Some(format!(
                    "{base_text}?.[{}]",
                    slice(self.source, m.expression.span())
                ))
            }
            Expression::CallExpression(c) if same_pure_chain(&c.callee, expected_base) => {
                let args = args_source(self.source, &c.arguments);
                Some(format!("{base_text}?.({args})"))
            }
            _ => None,
        }
    }
}

/// Parses `(temp = base) === null || temp === void 0` (`is_nullish = true`),
/// `base == null` (`is_nullish = true`), `(temp = base) !== null && temp !== void 0` (`is_nullish = false`), etc.
pub(crate) fn parse_nullish_test<'a>(
    expr: &'a Expression<'a>,
) -> Option<(bool, &'a Expression<'a>, Option<String>)> {
    match strip_parens(expr) {
        // `x == null` / `x != null`
        Expression::BinaryExpression(bin) => match bin.operator {
            BinaryOperator::Equality => {
                let (inner, temp) = unwrap_eq_null(&bin.left, &bin.right)?;
                Some((true, inner, temp))
            }
            BinaryOperator::Inequality => {
                let (inner, temp) = unwrap_eq_null(&bin.left, &bin.right)?;
                Some((false, inner, temp))
            }
            _ => None,
        },
        // `(_a = x) === null || _a === void 0` OR `_a !== null && _a !== void 0`
        Expression::LogicalExpression(log) => match log.operator {
            LogicalOperator::Or => {
                let (base, temp) = match_pair_strict(&log.left, &log.right, true)?;
                Some((true, base, temp))
            }
            LogicalOperator::And => {
                let (base, temp) = match_pair_strict(&log.left, &log.right, false)?;
                Some((false, base, temp))
            }
            _ => None,
        },
        _ => None,
    }
}

fn unwrap_eq_null<'a>(
    left: &'a Expression<'a>,
    right: &'a Expression<'a>,
) -> Option<(&'a Expression<'a>, Option<String>)> {
    let target = if matches!(strip_parens(right), Expression::NullLiteral(_)) {
        left
    } else if matches!(strip_parens(left), Expression::NullLiteral(_)) {
        right
    } else {
        return None;
    };
    if let Expression::AssignmentExpression(assign) = strip_parens(target)
        && assign.operator == AssignmentOperator::Assign
        && let AssignmentTarget::AssignmentTargetIdentifier(id) = &assign.left
    {
        return Some((&assign.right, Some(id.name.as_str().to_owned())));
    }
    Some((target, None))
}

fn match_pair_strict<'a>(
    left: &'a Expression<'a>,
    right: &'a Expression<'a>,
    is_eq: bool,
) -> Option<(&'a Expression<'a>, Option<String>)> {
    let wanted_op = if is_eq {
        BinaryOperator::StrictEquality
    } else {
        BinaryOperator::StrictInequality
    };
    let Expression::BinaryExpression(b1) = strip_parens(left) else {
        return None;
    };
    let Expression::BinaryExpression(b2) = strip_parens(right) else {
        return None;
    };
    if b1.operator != wanted_op || b2.operator != wanted_op {
        return None;
    }
    let (lhs1, is_null1) = split_strict_cmp(b1)?;
    let (lhs2, is_null2) = split_strict_cmp(b2)?;
    if is_null1 == is_null2 {
        return None; // One must check `null` and the other `undefined`/`void 0`.
    }
    if let Expression::AssignmentExpression(assign) = strip_parens(lhs1)
        && assign.operator == AssignmentOperator::Assign
        && let AssignmentTarget::AssignmentTargetIdentifier(id) = &assign.left
        && let Expression::Identifier(id2) = strip_parens(lhs2)
        && id.name.as_str() == id2.name.as_str()
    {
        return Some((&assign.right, Some(id.name.as_str().to_owned())));
    }
    if same_pure_chain(lhs1, lhs2) {
        return Some((lhs1, None));
    }
    None
}

fn split_strict_cmp<'a>(bin: &'a BinaryExpression<'a>) -> Option<(&'a Expression<'a>, bool)> {
    if matches!(strip_parens(&bin.right), Expression::NullLiteral(_)) {
        Some((&bin.left, true))
    } else if matches!(strip_parens(&bin.left), Expression::NullLiteral(_)) {
        Some((&bin.right, true))
    } else if is_undefined_lit(&bin.right) {
        Some((&bin.left, false))
    } else if is_undefined_lit(&bin.left) {
        Some((&bin.right, false))
    } else {
        None
    }
}

pub(crate) fn is_undefined_lit(expr: &Expression<'_>) -> bool {
    match strip_parens(expr) {
        Expression::Identifier(id) => id.name.as_str() == "undefined",
        Expression::UnaryExpression(u) => u.operator == UnaryOperator::Void,
        _ => false,
    }
}

pub(crate) fn is_pure_chain(expr: &Expression<'_>) -> bool {
    match strip_parens(expr) {
        Expression::Identifier(_) => true,
        Expression::ThisExpression(_) => true,
        Expression::StaticMemberExpression(m) => !m.optional && is_pure_chain(&m.object),
        Expression::ComputedMemberExpression(m) => {
            !m.optional
                && is_pure_chain(&m.object)
                && matches!(
                    strip_parens(&m.expression),
                    Expression::StringLiteral(_) | Expression::NumericLiteral(_)
                )
        }
        _ => false,
    }
}

pub(crate) fn same_pure_chain(a: &Expression<'_>, b: &Expression<'_>) -> bool {
    match (strip_parens(a), strip_parens(b)) {
        (Expression::Identifier(i1), Expression::Identifier(i2)) => {
            i1.name.as_str() == i2.name.as_str()
        }
        (Expression::ThisExpression(_), Expression::ThisExpression(_)) => true,
        (Expression::StaticMemberExpression(m1), Expression::StaticMemberExpression(m2)) => {
            m1.property.name.as_str() == m2.property.name.as_str()
                && !m1.optional
                && !m2.optional
                && same_pure_chain(&m1.object, &m2.object)
        }
        (Expression::ComputedMemberExpression(m1), Expression::ComputedMemberExpression(m2)) => {
            same_pure_chain(&m1.object, &m2.object)
                && crate::util::static_member_key(&m1.expression)
                    .zip(crate::util::static_member_key(&m2.expression))
                    .is_some_and(|(k1, k2)| k1 == k2)
        }
        _ => false,
    }
}

fn needs_base_parens(expr: &Expression<'_>) -> bool {
    !matches!(
        strip_parens(expr),
        Expression::Identifier(_)
            | Expression::StaticMemberExpression(_)
            | Expression::ComputedMemberExpression(_)
            | Expression::CallExpression(_)
            | Expression::ThisExpression(_)
    )
}

fn args_source(source: &str, args: &[Argument<'_>]) -> String {
    args.iter()
        .map(|a| slice(source, a.span()))
        .collect::<Vec<_>>()
        .join(", ")
}
