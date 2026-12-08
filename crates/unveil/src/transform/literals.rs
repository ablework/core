//! Constant expression evaluation, literal/escape folding, and dot-accessor rewrites.

use std::collections::HashSet;

use oxc_allocator::{Allocator, GetAllocator};
use oxc_ast::ast::*;
use oxc_ast::builder::{AstBuilder, GetAstBuilder};
use oxc_ast_visit::{Visit, walk};
use oxc_ecmascript::{
    ConstantValue, GlobalContext,
    constant_evaluation::{ConstantEvaluation, ConstantEvaluationCtx},
    side_effects::{MayHaveSideEffects, MayHaveSideEffectsContext, PropertyReadSideEffects},
};
use oxc_semantic::Semantic;
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::{BinaryOperator, LogicalOperator, UnaryOperator};
use oxc_syntax::reference::ReferenceId;
use prism::SyntaxUnit;

use crate::analysis::purity_expr::is_pure;
use crate::edits::Edit;
use crate::transform::Stats;

const MAX_RENDER: usize = 100_000;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Const {
    Str(String),
    Num(f64),
    Bool(bool),
    Null,
    Undefined,
}

impl Const {
    pub(crate) fn render(&self) -> String {
        match self {
            Self::Str(value) => serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_owned()),
            Self::Num(value) => {
                if *value == 0.0 && value.is_sign_negative() {
                    "-0".to_owned()
                } else {
                    crate::util::format_number(*value)
                }
            }
            Self::Bool(value) => value.to_string(),
            Self::Null => "null".to_owned(),
            Self::Undefined => "undefined".to_owned(),
        }
    }

    pub(crate) fn same_value(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Str(a), Self::Str(b)) => a == b,
            (Self::Num(a), Self::Num(b)) => a.to_bits() == b.to_bits(),
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::Null, Self::Null) | (Self::Undefined, Self::Undefined) => true,
            _ => false,
        }
    }

    pub(crate) fn truthy(&self) -> bool {
        match self {
            Self::Str(value) => !value.is_empty(),
            Self::Num(value) => *value != 0.0 && !value.is_nan(),
            Self::Bool(value) => *value,
            Self::Null | Self::Undefined => false,
        }
    }
}

/// Minimal context for `oxc_ecmascript`'s spec-faithful constant evaluator.
///
/// Everything the pipeline cannot prove is treated as potentially effectful:
/// unresolved globals, property reads, writes, annotations, and manual pure
/// function hints all stay conservative. Bound lookups are reported through
/// `semantic` so the evaluator can use values it already knows without
/// trusting a bare identifier.
struct SpecCtx<'a, 'ast> {
    semantic: &'a Semantic<'ast>,
    builder: AstBuilder<'a>,
}

impl<'a, 'ast> SpecCtx<'a, 'ast> {
    fn new(semantic: &'a Semantic<'ast>, allocator: &'a Allocator) -> Self {
        Self {
            semantic,
            builder: AstBuilder::new(allocator),
        }
    }
}

impl<'a, 'ast> GlobalContext<'a> for SpecCtx<'a, 'ast> {
    fn is_global_reference(&self, reference: &IdentifierReference<'a>) -> bool {
        reference
            .reference_id
            .get()
            .and_then(|id| self.semantic.scoping().get_reference(id).symbol_id())
            .is_none()
    }

    fn get_constant_value_for_reference_id(&self, _: ReferenceId) -> Option<ConstantValue<'a>> {
        None
    }
}

impl<'a, 'ast> MayHaveSideEffectsContext<'a> for SpecCtx<'a, 'ast> {
    fn annotations(&self) -> bool {
        false
    }

    fn manual_pure_functions(&self, _: &Expression<'_>) -> bool {
        false
    }

    fn property_read_side_effects(&self) -> PropertyReadSideEffects {
        PropertyReadSideEffects::All
    }

    fn unknown_global_side_effects(&self) -> bool {
        true
    }
}

impl<'a, 'ast> GetAstBuilder<'a> for SpecCtx<'a, 'ast> {
    type Builder = AstBuilder<'a>;

    fn builder(&self) -> &Self::Builder {
        &self.builder
    }
}

impl<'a, 'ast> GetAllocator<'a> for SpecCtx<'a, 'ast> {
    fn allocator(&self) -> &'a Allocator {
        self.builder.allocator()
    }
}

impl<'a, 'ast> ConstantEvaluationCtx<'a> for SpecCtx<'a, 'ast> {}

/// Folds expressions the hand-written evaluator declines, using ECMA-262
/// semantics. The side-effect check runs first so a pure-looking value with an
/// observable evaluation is never replaced.
fn evaluate_spec<'a, 'ast>(
    expression: &Expression<'ast>,
    ctx: &SpecCtx<'a, 'ast>,
) -> Option<Const> {
    let expression: &Expression<'a> = expression;
    // The stricter project purity rule is deliberately more conservative than
    // ECMA-262 on BigInt/RegExp literals and host globals in discarded arms.
    // Keep that policy here too so a spec fold cannot bypass it.
    if !is_pure(expression) || expression.may_have_side_effects(ctx) {
        return None;
    }
    match expression.evaluate_value(ctx)? {
        ConstantValue::Number(value) => Some(Const::Num(value)),
        ConstantValue::String(value) => Some(Const::Str(value.as_str()?.to_owned())),
        ConstantValue::Boolean(value) => Some(Const::Bool(value)),
        ConstantValue::Undefined => Some(Const::Undefined),
        ConstantValue::Null => Some(Const::Null),
        ConstantValue::BigInt(_) => None,
    }
}

pub(crate) fn evaluate(expression: &Expression<'_>) -> Option<Const> {
    match expression {
        Expression::StringLiteral(literal) => literal
            .value
            .as_str()
            .map(|value| Const::Str(value.to_owned())),
        Expression::TemplateLiteral(template) => evaluate_template(template),
        Expression::NumericLiteral(literal) => Some(Const::Num(literal.value)),
        Expression::BooleanLiteral(literal) => Some(Const::Bool(literal.value)),
        Expression::NullLiteral(_) => Some(Const::Null),
        Expression::ParenthesizedExpression(paren) => evaluate(&paren.expression),
        Expression::SequenceExpression(sequence) => {
            let mut last = None;
            let mut all_eval = true;
            for expression in &sequence.expressions {
                match evaluate(expression) {
                    Some(value) => last = Some(value),
                    None => {
                        all_eval = false;
                        break;
                    }
                }
            }
            if all_eval {
                return last;
            }
            let last_expression = sequence.expressions.last()?;
            if sequence
                .expressions
                .iter()
                .take(sequence.expressions.len().saturating_sub(1))
                .all(is_pure)
            {
                return evaluate(last_expression);
            }
            None
        }
        Expression::UnaryExpression(unary) => evaluate_unary(unary),
        Expression::BinaryExpression(binary) => evaluate_binary(binary),
        Expression::LogicalExpression(logical) => evaluate_logical(logical),
        Expression::ConditionalExpression(conditional) => evaluate_conditional(conditional),
        _ => None,
    }
}

fn evaluate_logical(logical: &LogicalExpression<'_>) -> Option<Const> {
    let left = evaluate(&logical.left)?;
    match logical.operator {
        LogicalOperator::And => {
            if left.truthy() {
                evaluate(&logical.right)
            } else {
                Some(left)
            }
        }
        LogicalOperator::Or => {
            if left.truthy() {
                Some(left)
            } else {
                evaluate(&logical.right)
            }
        }
        LogicalOperator::Coalesce => {
            if matches!(left, Const::Null | Const::Undefined) {
                evaluate(&logical.right)
            } else {
                Some(left)
            }
        }
    }
}

fn evaluate_template(template: &TemplateLiteral<'_>) -> Option<Const> {
    let mut out = String::new();
    let mut all = true;
    for (index, quasi) in template.quasis.iter().enumerate() {
        let text = quasi
            .value
            .cooked
            .and_then(|value| value.as_str())
            .unwrap_or_else(|| quasi.value.raw.as_str());
        out.push_str(text);
        if let Some(expression) = template.expressions.get(index) {
            match evaluate(expression) {
                Some(Const::Str(value)) => out.push_str(&value),
                Some(Const::Num(value)) => out.push_str(&crate::util::format_number(value)),
                Some(Const::Bool(value)) => out.push_str(&value.to_string()),
                Some(Const::Null) => out.push_str("null"),
                Some(Const::Undefined) => out.push_str("undefined"),
                None => {
                    all = false;
                    break;
                }
            }
        }
    }
    if all { Some(Const::Str(out)) } else { None }
}

pub(crate) fn evaluate_conditional(conditional: &ConditionalExpression<'_>) -> Option<Const> {
    match evaluate(&conditional.test) {
        Some(test) => {
            if test.truthy() {
                evaluate(&conditional.consequent)
            } else {
                evaluate(&conditional.alternate)
            }
        }
        None if is_pure(&conditional.test) => {
            let consequent = evaluate(&conditional.consequent);
            let alternate = evaluate(&conditional.alternate);
            match (consequent, alternate) {
                (Some(c), Some(a)) if c.same_value(&a) => Some(c),
                _ => None,
            }
        }
        None => None,
    }
}

fn evaluate_unary(unary: &UnaryExpression<'_>) -> Option<Const> {
    match unary.operator {
        UnaryOperator::Void => (evaluate(&unary.argument).is_some() || is_pure(&unary.argument))
            .then_some(Const::Undefined),
        UnaryOperator::Typeof => match &unary.argument {
            Expression::Identifier(identifier) if identifier.name.as_str() == "globalThis" => {
                Some(Const::Str("object".to_owned()))
            }
            other => evaluate(other).map(|value| {
                Const::Str(
                    match value {
                        Const::Str(_) => "string",
                        Const::Num(_) => "number",
                        Const::Bool(_) => "boolean",
                        Const::Null => "object",
                        Const::Undefined => "undefined",
                    }
                    .to_owned(),
                )
            }),
        },
        UnaryOperator::LogicalNot => {
            evaluate(&unary.argument).map(|value| Const::Bool(!value.truthy()))
        }
        UnaryOperator::UnaryNegation => match evaluate(&unary.argument) {
            Some(Const::Num(value)) => Some(Const::Num(-value)),
            _ => None,
        },
        UnaryOperator::UnaryPlus => match evaluate(&unary.argument) {
            Some(Const::Num(value)) => Some(Const::Num(value)),
            Some(Const::Bool(value)) => Some(Const::Num(if value { 1.0 } else { 0.0 })),
            Some(Const::Null) => Some(Const::Num(0.0)),
            _ => None,
        },
        UnaryOperator::BitwiseNot => match evaluate(&unary.argument) {
            Some(Const::Num(value)) => Some(Const::Num(f64::from(!crate::util::to_int32(value)))),
            _ => None,
        },
        _ => None,
    }
}

fn evaluate_binary(binary: &BinaryExpression<'_>) -> Option<Const> {
    let left = evaluate(&binary.left)?;
    let right = evaluate(&binary.right)?;
    match binary.operator {
        BinaryOperator::Addition => match (left, right) {
            (Const::Str(a), Const::Str(b)) => Some(Const::Str(a + &b)),
            (Const::Str(a), Const::Num(b)) => {
                Some(Const::Str(format!("{a}{}", crate::util::format_number(b))))
            }
            (Const::Num(a), Const::Str(b)) => {
                Some(Const::Str(format!("{}{b}", crate::util::format_number(a))))
            }
            (Const::Str(a), Const::Bool(b)) => Some(Const::Str(format!("{a}{b}"))),
            (Const::Bool(a), Const::Str(b)) => Some(Const::Str(format!("{a}{b}"))),
            (Const::Num(a), Const::Num(b)) => {
                let res = a + b;
                res.is_finite().then_some(Const::Num(res))
            }
            _ => None,
        },
        BinaryOperator::Subtraction => match (left, right) {
            (Const::Num(a), Const::Num(b)) => {
                let res = a - b;
                res.is_finite().then_some(Const::Num(res))
            }
            _ => None,
        },
        BinaryOperator::Multiplication => match (left, right) {
            (Const::Num(a), Const::Num(b)) => {
                let res = a * b;
                res.is_finite().then_some(Const::Num(res))
            }
            _ => None,
        },
        BinaryOperator::Division => match (left, right) {
            (Const::Num(a), Const::Num(b)) if b != 0.0 => {
                let res = a / b;
                res.is_finite().then_some(Const::Num(res))
            }
            _ => None,
        },
        BinaryOperator::Remainder => match (left, right) {
            (Const::Num(a), Const::Num(b)) if b != 0.0 => {
                let res = a % b;
                res.is_finite().then_some(Const::Num(res))
            }
            _ => None,
        },
        BinaryOperator::Exponential => match (left, right) {
            (Const::Num(a), Const::Num(b)) => {
                let res = a.powf(b);
                res.is_finite().then_some(Const::Num(res))
            }
            _ => None,
        },
        BinaryOperator::ShiftLeft => match (left, right) {
            (Const::Num(a), Const::Num(b)) => {
                let shift = (crate::util::to_int32(b) as u32) & 31;
                Some(Const::Num(f64::from(
                    crate::util::to_int32(a).wrapping_shl(shift),
                )))
            }
            _ => None,
        },
        BinaryOperator::ShiftRight => match (left, right) {
            (Const::Num(a), Const::Num(b)) => {
                let shift = (crate::util::to_int32(b) as u32) & 31;
                Some(Const::Num(f64::from(crate::util::to_int32(a) >> shift)))
            }
            _ => None,
        },
        BinaryOperator::ShiftRightZeroFill => match (left, right) {
            (Const::Num(a), Const::Num(b)) => {
                let shift = (crate::util::to_int32(b) as u32) & 31;
                Some(Const::Num(f64::from(
                    (crate::util::to_int32(a) as u32) >> shift,
                )))
            }
            _ => None,
        },
        BinaryOperator::StrictEquality => Some(Const::Bool(strict_equal(&left, &right))),
        BinaryOperator::StrictInequality => Some(Const::Bool(!strict_equal(&left, &right))),
        BinaryOperator::LessThan
        | BinaryOperator::LessEqualThan
        | BinaryOperator::GreaterThan
        | BinaryOperator::GreaterEqualThan => compare(&left, &right, binary.operator),
        BinaryOperator::BitwiseOR => match (left, right) {
            (Const::Num(a), Const::Num(b)) => Some(Const::Num(f64::from(
                crate::util::to_int32(a) | crate::util::to_int32(b),
            ))),
            _ => None,
        },
        BinaryOperator::BitwiseXOR => match (left, right) {
            (Const::Num(a), Const::Num(b)) => Some(Const::Num(f64::from(
                crate::util::to_int32(a) ^ crate::util::to_int32(b),
            ))),
            _ => None,
        },
        BinaryOperator::BitwiseAnd => match (left, right) {
            (Const::Num(a), Const::Num(b)) => Some(Const::Num(f64::from(
                crate::util::to_int32(a) & crate::util::to_int32(b),
            ))),
            _ => None,
        },
        _ => None,
    }
}

fn strict_equal(left: &Const, right: &Const) -> bool {
    match (left, right) {
        (Const::Str(a), Const::Str(b)) => a == b,
        (Const::Num(a), Const::Num(b)) => a == b,
        (Const::Bool(a), Const::Bool(b)) => a == b,
        (Const::Null, Const::Null) => true,
        (Const::Undefined, Const::Undefined) => true,
        _ => false,
    }
}

fn compare(left: &Const, right: &Const, operator: BinaryOperator) -> Option<Const> {
    let ordering = match (left, right) {
        (Const::Num(a), Const::Num(b)) => a.partial_cmp(b)?,
        (Const::Str(a), Const::Str(b)) if a.is_ascii() && b.is_ascii() => a.cmp(b),
        (Const::Bool(a), Const::Bool(b)) => a.cmp(b),
        _ => return None,
    };
    let result = match operator {
        BinaryOperator::LessThan => ordering.is_lt(),
        BinaryOperator::LessEqualThan => ordering.is_le(),
        BinaryOperator::GreaterThan => ordering.is_gt(),
        BinaryOperator::GreaterEqualThan => ordering.is_ge(),
        _ => return None,
    };
    Some(Const::Bool(result))
}

/// Rewrites string-keyed member reads as dot access: `obj["key"]` to `obj.key`.
pub(crate) fn fold_accessors(unit: &SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    let pending = crate::edits::merge_spans(edits);
    let mut visitor = AccessorVisitor {
        source: unit.source,
        pending,
        edits,
        stats,
    };
    visitor.visit_program(unit.program);
}

struct AccessorVisitor<'a, 'b> {
    source: &'a str,
    pending: Vec<(u32, u32)>,
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
}

impl<'a> Visit<'a> for AccessorVisitor<'_, '_> {
    fn visit_computed_member_expression(&mut self, member: &ComputedMemberExpression<'a>) {
        if let Expression::StringLiteral(key) = &member.expression
            && let Some(key) = key.value.as_str()
            && crate::util::is_identifier_name(key)
        {
            let object = member.object.span();
            if crate::edits::overlaps_any(&self.pending, object) {
                walk::walk_computed_member_expression(self, member);
                return;
            }
            let separator = if member.optional { "?." } else { "." };
            let object_text = crate::util::slice(self.source, object);
            let replacement =
                if !member.optional && matches!(member.object, Expression::NumericLiteral(_)) {
                    format!("({object_text}){separator}{key}")
                } else {
                    format!("{object_text}{separator}{key}")
                };
            self.edits
                .push(Edit::new(member.span.start, member.span.end, replacement));
            self.stats.accessors += 1;
            return;
        }
        walk::walk_computed_member_expression(self, member);
    }
}

fn is_json_parse_call(callee: &Expression<'_>) -> bool {
    let Expression::StaticMemberExpression(member) = callee else {
        return false;
    };
    if member.optional {
        return false;
    }
    matches!(&member.object, Expression::Identifier(id) if id.name.as_str() == "JSON")
        && member.property.name.as_str() == "parse"
}

fn contains_proto_key(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(map) => {
            map.contains_key("__proto__") || map.values().any(contains_proto_key)
        }
        serde_json::Value::Array(values) => values.iter().any(contains_proto_key),
        _ => false,
    }
}

fn render_json_value(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::Null => Some("null".to_owned()),
        serde_json::Value::Bool(value) => Some(value.to_string()),
        serde_json::Value::Number(value) => {
            let number = value.as_f64()?;
            Some(crate::util::format_number(number))
        }
        serde_json::Value::String(value) => serde_json::to_string(value).ok(),
        serde_json::Value::Array(values) => {
            let mut out = String::from("[");
            for (index, value) in values.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                out.push_str(&render_json_value(value)?);
            }
            out.push(']');
            Some(out)
        }
        serde_json::Value::Object(map) => {
            let mut out = String::from("{");
            for (index, (key, value)) in map.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                let key = serde_json::to_string(key).ok()?;
                out.push_str(&key);
                out.push_str(": ");
                out.push_str(&render_json_value(value)?);
            }
            out.push('}');
            Some(out)
        }
    }
}

fn render_json_parse_literal(text: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    if contains_proto_key(&value) {
        return None;
    }
    let rendered = render_json_value(&value)?;
    (rendered.len() <= MAX_RENDER).then_some(rendered)
}

pub(crate) fn fold_literals(unit: &SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    let prior = crate::edits::merge_spans(edits);
    let mut globally_written_names = HashSet::new();
    if !crate::util::observes_bindings(unit.semantic) {
        let mut scan = GlobalWriteScan {
            semantic: unit.semantic,
            names: &mut globally_written_names,
        };
        scan.visit_program(unit.program);
    }
    let mut visitor = LiteralVisitor {
        source: unit.source,
        semantic: unit.semantic,
        spec: SpecCtx::new(unit.semantic, unit.allocator),
        observes_bindings: crate::util::observes_bindings(unit.semantic),
        globally_written_names,
        prior,
        edits,
        stats,
    };
    visitor.visit_program(unit.program);
}

struct GlobalWriteScan<'s, 'ast> {
    semantic: &'s Semantic<'ast>,
    names: &'s mut HashSet<String>,
}

impl GlobalWriteScan<'_, '_> {
    fn record_unscoped(&mut self, id: &IdentifierReference<'_>) {
        let is_global = id
            .reference_id
            .get()
            .and_then(|r| self.semantic.scoping().get_reference(r).symbol_id())
            .is_none();
        if is_global {
            self.names.insert(id.name.as_str().to_owned());
        }
    }
}

impl<'a> Visit<'a> for GlobalWriteScan<'_, '_> {
    fn visit_assignment_expression(&mut self, assign: &AssignmentExpression<'a>) {
        if let AssignmentTarget::AssignmentTargetIdentifier(id) = &assign.left {
            self.record_unscoped(id);
        }
        walk::walk_assignment_expression(self, assign);
    }

    fn visit_update_expression(&mut self, update: &UpdateExpression<'a>) {
        if let SimpleAssignmentTarget::AssignmentTargetIdentifier(id) = &update.argument {
            self.record_unscoped(id);
        }
        walk::walk_update_expression(self, update);
    }

    fn visit_unary_expression(&mut self, unary: &UnaryExpression<'a>) {
        if unary.operator == UnaryOperator::Delete
            && let Expression::Identifier(id) = crate::util::strip_parens(&unary.argument)
        {
            self.record_unscoped(id);
        }
        walk::walk_unary_expression(self, unary);
    }
}

struct LiteralVisitor<'a, 'b, 'ast> {
    source: &'a str,
    semantic: &'a oxc_semantic::Semantic<'ast>,
    spec: SpecCtx<'a, 'ast>,
    observes_bindings: bool,
    globally_written_names: HashSet<String>,
    prior: Vec<(u32, u32)>,
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
}

impl LiteralVisitor<'_, '_, '_> {
    fn emit(&mut self, span: Span, value: Const) {
        let rendered = value.render();
        if rendered != crate::util::slice(self.source, span) {
            self.edits.push(Edit::new(span.start, span.end, rendered));
            self.stats.constants += 1;
        }
    }
}

impl<'a> Visit<'a> for LiteralVisitor<'_, '_, '_> {
    fn visit_expression(&mut self, expression: &Expression<'a>) {
        if !crate::edits::overlaps_any(&self.prior, expression.span())
            && let Some(value) = evaluate_spec(expression, &self.spec)
        {
            self.emit(expression.span(), value);
            return;
        }
        walk::walk_expression(self, expression);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if !call.optional
            && call.arguments.len() == 1
            && !crate::edits::overlaps_any(&self.prior, call.span)
            && is_json_parse_call(&call.callee)
            && let Some(argument) = call.arguments[0].as_expression()
            && let Some(Const::Str(text)) = evaluate(argument)
            && let Some(rendered) = render_json_parse_literal(&text)
            && rendered != crate::util::slice(self.source, call.span)
        {
            self.edits
                .push(Edit::new(call.span.start, call.span.end, rendered));
            self.stats.constants += 1;
            return;
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_computed_member_expression(&mut self, member: &ComputedMemberExpression<'a>) {
        if !member.optional
            && !crate::edits::overlaps_any(&self.prior, member.span)
            && let Expression::ArrayExpression(arr) = crate::util::strip_parens(&member.object)
            && let Expression::NumericLiteral(idx) = crate::util::strip_parens(&member.expression)
            && idx.value.is_finite()
            && idx.value >= 0.0
            && idx.value.fract() == 0.0
            && (idx.value as usize) < arr.elements.len()
        {
            let target_idx = idx.value as usize;
            let all_other_pure = arr.elements.iter().enumerate().all(|(i, el)| match el {
                ArrayExpressionElement::SpreadElement(_) => false,
                ArrayExpressionElement::Elision(_) => true,
                _ => {
                    i == target_idx
                        || el
                            .as_expression()
                            .is_some_and(|e| is_pure(e) || is_bound_identifier(e, self.semantic))
                }
            });
            if all_other_pure && let Some(chosen) = arr.elements[target_idx].as_expression() {
                let unwrapped = crate::util::strip_parens(chosen);
                let raw = crate::util::slice(self.source, unwrapped.span()).trim();
                let needs_parens = !matches!(
                    unwrapped,
                    Expression::Identifier(_)
                        | Expression::StringLiteral(_)
                        | Expression::NumericLiteral(_)
                        | Expression::BooleanLiteral(_)
                        | Expression::NullLiteral(_)
                        | Expression::ParenthesizedExpression(_)
                        | Expression::StaticMemberExpression(_)
                        | Expression::ComputedMemberExpression(_)
                        | Expression::CallExpression(_)
                        | Expression::NewExpression(_)
                );
                let text = if needs_parens {
                    format!("({raw})")
                } else {
                    raw.to_owned()
                };
                self.edits
                    .push(Edit::new(member.span.start, member.span.end, text));
                self.stats.constants += 1;
                return;
            }
        }
        walk::walk_computed_member_expression(self, member);
    }

    fn visit_string_literal(&mut self, literal: &StringLiteral<'a>) {
        let Some(raw) = &literal.raw else {
            return;
        };
        let raw = raw.as_str();
        if !(raw.contains("\\x") || raw.contains("\\u")) {
            return;
        }
        let Some(value) = literal.value.as_str() else {
            return;
        };
        let Ok(rendered) = serde_json::to_string(value) else {
            return;
        };
        if rendered != raw {
            self.edits
                .push(Edit::new(literal.span.start, literal.span.end, rendered));
            self.stats.strings += 1;
        }
    }

    fn visit_binary_expression(&mut self, binary: &BinaryExpression<'a>) {
        if let Some(value) = evaluate_binary(binary) {
            self.emit(binary.span, value);
            return;
        }
        walk::walk_binary_expression(self, binary);
    }

    fn visit_unary_expression(&mut self, unary: &UnaryExpression<'a>) {
        if !crate::edits::overlaps_any(&self.prior, unary.span) {
            if let Some(value) = evaluate_unary(unary) {
                self.emit(unary.span, value);
                return;
            }
            if unary.operator == UnaryOperator::Typeof
                && !self.observes_bindings
                && let Expression::Identifier(id) = crate::util::strip_parens(&unary.argument)
                && id
                    .reference_id
                    .get()
                    .and_then(|r| self.semantic.scoping().get_reference(r).symbol_id())
                    .is_none()
                && !self.globally_written_names.contains(id.name.as_str())
            {
                let folded = match id.name.as_str() {
                    "Math" | "JSON" => Some("object"),
                    "Object" | "Array" | "Number" | "String" | "Date" | "RegExp" | "Error"
                    | "TypeError" | "Function" | "Boolean" => Some("function"),
                    _ => None,
                };
                if let Some(ty) = folded {
                    self.emit(unary.span, Const::Str(ty.to_owned()));
                    return;
                }
            }
        }
        walk::walk_unary_expression(self, unary);
    }

    fn visit_logical_expression(&mut self, logical: &LogicalExpression<'a>) {
        if let Some(value) = evaluate_logical(logical) {
            self.emit(logical.span, value);
            return;
        }
        walk::walk_logical_expression(self, logical);
    }

    fn visit_tagged_template_expression(&mut self, tagged: &TaggedTemplateExpression<'a>) {
        self.visit_expression(&tagged.tag);
        for expr in &tagged.quasi.expressions {
            self.visit_expression(expr);
        }
    }

    fn visit_template_literal(&mut self, template: &TemplateLiteral<'a>) {
        if let Some(value) = evaluate_template(template) {
            self.emit(template.span, value);
            return;
        }
        walk::walk_template_literal(self, template);
    }
}

fn is_bound_identifier(expr: &Expression<'_>, semantic: &oxc_semantic::Semantic<'_>) -> bool {
    let Expression::Identifier(id) = crate::util::strip_parens(expr) else {
        return false;
    };
    id.reference_id
        .get()
        .and_then(|r| semantic.scoping().get_reference(r).symbol_id())
        .is_some()
}
