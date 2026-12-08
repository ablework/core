//! Opt-in analysis-only simplification (`--analysis-simplify`).
//!
//! Never runs under default deobfuscation. Removes anti-tamper execution-trace
//! canary pass-through calls (`function rd(n) { Y4[442] = tt(n); return n; }`
//! -> `n`) so reverse-engineering focuses on algorithm logic rather than integrity
//! logging breadcrumbs.

use std::collections::BTreeMap;

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::{Semantic, SymbolId};
use oxc_span::{GetSpan, Span};

use crate::edits::Edit;
use crate::transform::Stats;
use prism::SyntaxUnit;

/// Strips execution-trace canary pass-through calls (`rX(expr)` -> `expr`).
pub fn run(unit: &SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    let prior_spans = crate::edits::merge_spans(edits);
    let canaries = {
        let mut collector = CanaryCollector {
            semantic: unit.semantic,
            map: BTreeMap::new(),
        };
        collector.visit_program(unit.program);
        collector.map
    };
    if canaries.is_empty() {
        return;
    }

    let mut rewriter = CanaryRewriter {
        source: unit.source,
        semantic: unit.semantic,
        canaries: &canaries,
        prior_spans,
        rewritten: Vec::new(),
        edits,
        stats,
    };
    rewriter.visit_program(unit.program);
}

struct CanaryCollector<'a, 'ast> {
    semantic: &'a Semantic<'ast>,
    map: BTreeMap<SymbolId, ()>,
}

impl<'a> Visit<'a> for CanaryCollector<'_, 'a> {
    fn visit_function(&mut self, function: &Function<'a>, flags: oxc_syntax::scope::ScopeFlags) {
        if function.r#type == FunctionType::FunctionDeclaration
            && !function.r#async
            && !function.generator
            && let Some(id) = &function.id
            && let Some(sym) = id.symbol_id.get()
            && !self.semantic.symbol_references(sym).any(|r| r.is_write())
            && is_canary_passthrough(function)
        {
            self.map.insert(sym, ());
        }
        walk::walk_function(self, function, flags);
    }
}

/// True when `function` takes one simple parameter `p` and its body is
/// strictly `<tableExpr>[<numLit>] = <rhs>; return p;` or
/// `return (<tableExpr>[<numLit>] = <rhs>, p);`.
fn is_canary_passthrough(function: &Function<'_>) -> bool {
    if function.params.rest.is_some() || function.params.items.len() != 1 {
        return false;
    }
    let param = &function.params.items[0];
    if param.initializer.is_some() {
        return false;
    }
    let BindingPattern::BindingIdentifier(param_id) = &param.pattern else {
        return false;
    };
    let Some(body) = function.body.as_deref() else {
        return false;
    };
    match body.statements.as_slice() {
        [
            Statement::ExpressionStatement(es),
            Statement::ReturnStatement(ret),
        ] => {
            is_table_num_assign(&es.expression)
                && matches!(
                    ret.argument.as_ref().map(crate::util::strip_parens),
                    Some(Expression::Identifier(ret_id)) if ret_id.name == param_id.name
                )
        }
        [Statement::ReturnStatement(ret)] => {
            let Some(ret_expr) = ret.argument.as_ref().map(crate::util::strip_parens) else {
                return false;
            };
            let Expression::SequenceExpression(seq) = ret_expr else {
                return false;
            };
            if seq.expressions.len() != 2 {
                return false;
            }
            is_table_num_assign(&seq.expressions[0])
                && matches!(
                    crate::util::strip_parens(&seq.expressions[1]),
                    Expression::Identifier(ret_id) if ret_id.name == param_id.name
                )
        }
        _ => false,
    }
}

fn is_table_num_assign(expr: &Expression<'_>) -> bool {
    let Expression::AssignmentExpression(assign) = crate::util::strip_parens(expr) else {
        return false;
    };
    if assign.operator != oxc_syntax::operator::AssignmentOperator::Assign {
        return false;
    }
    let AssignmentTarget::ComputedMemberExpression(lhs) = &assign.left else {
        return false;
    };
    matches!(
        crate::util::strip_parens(&lhs.object),
        Expression::Identifier(_)
    ) && matches!(
        crate::util::strip_parens(&lhs.expression),
        Expression::NumericLiteral(_)
    )
}

struct CanaryRewriter<'a, 'b, 'ast> {
    source: &'a str,
    semantic: &'a Semantic<'ast>,
    canaries: &'b BTreeMap<SymbolId, ()>,
    prior_spans: Vec<(u32, u32)>,
    rewritten: Vec<Span>,
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
}

impl<'a> Visit<'a> for CanaryRewriter<'a, '_, '_> {
    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if crate::edits::overlaps_any(&self.prior_spans, call.span)
            || self
                .rewritten
                .iter()
                .any(|outer| crate::util::contains(*outer, call.span))
        {
            walk::walk_call_expression(self, call);
            return;
        }
        if !call.optional
            && call.arguments.len() == 1
            && let Some(arg) = call.arguments[0].as_expression()
            && let Expression::Identifier(callee) = crate::util::strip_parens(&call.callee)
            && let Some(ref_id) = callee.reference_id.get()
            && let Some(sym) = self.semantic.scoping().get_reference(ref_id).symbol_id()
            && self.canaries.contains_key(&sym)
        {
            let unwrapped = crate::util::strip_parens(arg);
            let raw = crate::util::slice(self.source, unwrapped.span()).trim();
            let text = if matches!(
                unwrapped,
                Expression::Identifier(_)
                    | Expression::NumericLiteral(_)
                    | Expression::StringLiteral(_)
                    | Expression::BooleanLiteral(_)
                    | Expression::NullLiteral(_)
                    | Expression::ParenthesizedExpression(_)
            ) {
                raw.to_owned()
            } else {
                format!("({raw})")
            };
            self.edits.push(
                Edit::new(call.span.start, call.span.end, text)
                    .with_reason(crate::edits::EditReason::SlicePreserving),
            );
            self.rewritten.push(call.span);
            self.stats.inlined += 1;
            return;
        }
        walk::walk_call_expression(self, call);
    }
}
