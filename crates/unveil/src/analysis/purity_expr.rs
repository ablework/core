//! Shared purity predicates for discarded-arm pruning.
//!
//! `is_pure*` originally existed in both `dispatch.rs` and `transform.rs` and
//! had drifted. This module keeps the stricter rule per case:
//! - BigInt/RegExp literals are not treated as pure (dispatch side).
//! - `JSON` is not treated as a host global (dispatch side).
//! - Unary plus is treated as pure (dispatch side, shared by both).
//!
//! # What "pure" has to mean here
//!
//! Both callers ([`crate::transform`] and [`crate::passes::dispatch`]) use this
//! predicate for one decision only: may the non-final arms of a comma sequence
//! be *deleted* because the sequence's value is the last arm? Forgetting an
//! effect there silently changes program behaviour, so the rule is "only
//! expressions that cannot observe or mutate state". Several constructs that
//! look inert do run user code while they are evaluated, and are therefore
//! rejected:
//!
//! - `delete x` (`Delete`) mutates the object it names. Deleting an
//!   unresolvable reference is a no-op, but that cannot be proven without a
//!   scope model, so every `delete` is impure.
//! - array and object spread (`[...a]`, `{...a}`) invoke the iterator protocol
//!   and property getters. `ArrayExpressionElement::as_expression()` returns
//!   `None` for a `SpreadElement`, which a naive `is_none_or` turns into
//!   "pure"; both spreads are rejected explicitly instead.
//! - class expressions are not unconditionally inert: computed member keys,
//!   class decorators, `extends` expressions, and `static { ... }` blocks all
//!   evaluate at class-definition time. Only a class with none of those is
//!   pure, and recognising that needs the whole class-body shape, so the
//!   predicate stays conservative and rejects every class expression.
//!
//! Function and arrow expressions remain pure: creating a closure evaluates no
//! body, no parameter default, and no computed key.
//!
//! Note that [`crate::util::is_pure_expression`] is a *different*, narrower
//! predicate used by the fold path to decide whether a callee expression is
//! safe to evaluate against modelled bindings; it deliberately answers `true`
//! for a bare identifier. That predicate must not be substituted here, because
//! it also treats `delete` as impure only for a different reason and rejects
//! closures that are genuinely safe to drop.

use oxc_allocator::{Allocator, GetAllocator};
use oxc_ast::ast::*;
use oxc_ast::builder::{AstBuilder, GetAstBuilder};
use oxc_ecmascript::{
    GlobalContext,
    side_effects::{MayHaveSideEffects, MayHaveSideEffectsContext, PropertyReadSideEffects},
};

/// Conservative context for the spec side-effect gate.
///
/// This predicate has no semantic model, so every identifier is reported as a
/// global reference. Combined with `PropertyReadSideEffects::All` and
/// `unknown_global_side_effects() == true`, this makes the spec check reject
/// host-global reads that the hand-written table used to accept.
struct PurityCtx<'a> {
    builder: AstBuilder<'a>,
}

impl<'a> PurityCtx<'a> {
    fn new(allocator: &'a Allocator) -> Self {
        Self {
            builder: AstBuilder::new(allocator),
        }
    }
}

impl<'a> GlobalContext<'a> for PurityCtx<'a> {
    fn is_global_reference(&self, _: &IdentifierReference<'a>) -> bool {
        true
    }

    fn get_constant_value_for_reference_id(
        &self,
        _: oxc_syntax::reference::ReferenceId,
    ) -> Option<oxc_ecmascript::ConstantValue<'a>> {
        None
    }
}

impl<'a> MayHaveSideEffectsContext<'a> for PurityCtx<'a> {
    fn annotations(&self) -> bool {
        false
    }

    fn manual_pure_functions(&self, callee: &Expression<'_>) -> bool {
        // This crate already proves `String.raw` tagged templates pure in
        // `is_pure_tagged_template`; keep that fold available while leaving all
        // other calls conservative.
        let Expression::StaticMemberExpression(member) = callee else {
            return false;
        };
        let Expression::Identifier(object) = &member.object else {
            return false;
        };
        object.name == "String" && member.property.name == "raw"
    }

    fn property_read_side_effects(&self) -> PropertyReadSideEffects {
        PropertyReadSideEffects::All
    }

    fn unknown_global_side_effects(&self) -> bool {
        true
    }
}

impl<'a> GetAstBuilder<'a> for PurityCtx<'a> {
    type Builder = AstBuilder<'a>;

    fn builder(&self) -> &Self::Builder {
        &self.builder
    }
}

impl<'a> GetAllocator<'a> for PurityCtx<'a> {
    fn allocator(&self) -> &'a Allocator {
        self.builder.allocator()
    }
}

pub(crate) fn is_pure(expression: &Expression<'_>) -> bool {
    let allocator = Allocator::new();
    let ctx = PurityCtx::new(&allocator);
    spec_is_pure(expression) && !expression.may_have_side_effects(&ctx)
}

fn spec_is_pure(expression: &Expression<'_>) -> bool {
    match expression {
        Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_) => true,
        // Creating a closure does not evaluate its body or any parameter
        // default, so it cannot observe or cause a side effect. A class is not
        // covered by the same argument: computed keys, decorators, the
        // `extends` expression, and `static {}` blocks all run at definition
        // time. Rejecting every class expression keeps the discarded-arm rule
        // sound at the cost of one rare fold.
        Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_) => true,
        Expression::ClassExpression(_) => false,
        Expression::Identifier(identifier) => is_host_global(identifier.name.as_str()),
        Expression::ParenthesizedExpression(paren) => is_pure(&paren.expression),
        Expression::StaticMemberExpression(member) => {
            !is_nullish_literal(&member.object) && is_pure(&member.object)
        }
        Expression::ComputedMemberExpression(member) => {
            !is_nullish_literal(&member.object)
                && is_pure(&member.object)
                && is_pure(&member.expression)
        }
        Expression::CallExpression(call) => is_pure_call(call),
        Expression::AssignmentExpression(assignment) => is_pure_assignment(assignment),
        Expression::UpdateExpression(update) => is_pure_update(update),
        Expression::NewExpression(new) => is_pure_new(new),
        Expression::UnaryExpression(unary) => match unary.operator {
            UnaryOperator::Typeof => match &unary.argument {
                Expression::Identifier(_) => true,
                other => is_pure(other),
            },
            // `delete obj.prop` mutates `obj`; `delete unresolved` is a no-op
            // only when the reference does not resolve, which this predicate
            // cannot decide. Either way the arm may not be dropped.
            UnaryOperator::Delete => false,
            // Numeric coercions (`+x`, `-x`, `~x`) call `ToNumber` / `ToPrimitive`,
            // which invokes user-defined `valueOf`/`toString` on object/array literals.
            UnaryOperator::UnaryPlus | UnaryOperator::UnaryNegation | UnaryOperator::BitwiseNot => {
                !may_invoke_value_of(&unary.argument) && is_pure(&unary.argument)
            }
            UnaryOperator::Void | UnaryOperator::LogicalNot => is_pure(&unary.argument),
        },
        Expression::BinaryExpression(binary) => {
            // `in` and `instanceof` throw `TypeError` when the RHS is not an object/callable.
            if matches!(
                binary.operator,
                BinaryOperator::In | BinaryOperator::Instanceof
            ) {
                return false;
            }
            if !matches!(
                binary.operator,
                BinaryOperator::StrictEquality | BinaryOperator::StrictInequality
            ) && (may_invoke_value_of(&binary.left) || may_invoke_value_of(&binary.right))
            {
                return false;
            }
            is_pure(&binary.left) && is_pure(&binary.right)
        }
        Expression::LogicalExpression(logical) => is_pure(&logical.left) && is_pure(&logical.right),
        Expression::ConditionalExpression(conditional) => {
            is_pure(&conditional.test)
                && is_pure(&conditional.consequent)
                && is_pure(&conditional.alternate)
        }
        Expression::SequenceExpression(sequence) => sequence.expressions.iter().all(is_pure),
        Expression::TemplateLiteral(template) => template.expressions.iter().all(is_pure),
        Expression::ObjectExpression(object) => is_pure_object(object),
        // A spread element has no inner expression (`as_expression()` is
        // `None`), so `is_none_or(is_pure)` would report `[...a]` as pure even
        // though spreading runs `a[Symbol.iterator]`. `is_some_and` rejects
        // spreads; a hole (`Elision`) is rejected too, which only costs a fold.
        Expression::ArrayExpression(array) => array
            .elements
            .iter()
            .all(|element| element.as_expression().is_some_and(is_pure)),
        Expression::TaggedTemplateExpression(tagged) => is_pure_tagged_template(tagged),
        _ => false,
    }
}

pub(crate) fn is_host_global(name: &str) -> bool {
    matches!(
        name,
        "window"
            | "document"
            | "navigator"
            | "location"
            | "self"
            | "top"
            | "parent"
            | "frames"
            | "globalThis"
            | "global"
            | "process"
            | "console"
            | "Math"
            | "Object"
            | "Array"
            | "String"
            | "Number"
            | "Boolean"
            | "Date"
            | "RegExp"
            | "Error"
            | "Promise"
            | "undefined"
            | "NaN"
            | "Infinity"
    )
}

pub(crate) fn is_pure_tagged_template(tagged: &TaggedTemplateExpression<'_>) -> bool {
    let Expression::StaticMemberExpression(tag) = &tagged.tag else {
        return false;
    };
    let Expression::Identifier(object) = &tag.object else {
        return false;
    };
    if object.name != "String" || tag.property.name != "raw" {
        return false;
    }
    tagged.quasi.expressions.iter().all(is_pure)
}

/// A computed key runs user code, and an object spread reads every own
/// enumerable property of its argument, which can invoke getters. Neither is
/// droppable, so both are rejected.
pub(crate) fn is_pure_object(object: &ObjectExpression<'_>) -> bool {
    object.properties.iter().all(|property| match property {
        ObjectPropertyKind::ObjectProperty(property) => {
            !property.computed && is_pure(&property.value)
        }
        ObjectPropertyKind::SpreadProperty(_) => false,
    })
}

pub(crate) fn is_pure_call(call: &CallExpression<'_>) -> bool {
    let Expression::StaticMemberExpression(member) = &call.callee else {
        return false;
    };
    // Object literals may define a side-effecting `toString`/`valueOf` method,
    // and calling any method on `null`/`undefined` throws `TypeError`.
    if matches!(
        crate::util::strip_parens(&member.object),
        Expression::ObjectExpression(_)
    ) || is_nullish_literal(&member.object)
        || !is_pure(&member.object)
    {
        return false;
    }
    let method = member.property.name.as_str();
    match method {
        "valueOf" | "toLocaleString" => {
            if !call.arguments.is_empty() {
                return false;
            }
        }
        "toString" => {
            if call.arguments.len() > 1 {
                return false;
            }
            if let Some(arg) = call.arguments.first() {
                let valid_radix = arg.as_expression().is_some_and(|e| {
                    matches!(
                        crate::util::strip_parens(e),
                        Expression::NumericLiteral(n)
                            if n.value.is_finite()
                                && n.value.fract() == 0.0
                                && (2.0..=36.0).contains(&n.value)
                    )
                });
                if !valid_radix {
                    return false;
                }
            }
        }
        "toFixed" | "toExponential" => {
            if call.arguments.len() > 1 {
                return false;
            }
            if let Some(arg) = call.arguments.first() {
                let valid_digits = arg.as_expression().is_some_and(|e| {
                    matches!(
                        crate::util::strip_parens(e),
                        Expression::NumericLiteral(n)
                            if n.value.is_finite()
                                && n.value.fract() == 0.0
                                && (0.0..=100.0).contains(&n.value)
                    )
                });
                if !valid_digits {
                    return false;
                }
            }
        }
        "toPrecision" => {
            if call.arguments.len() > 1 {
                return false;
            }
            if let Some(arg) = call.arguments.first() {
                let valid_prec = arg.as_expression().is_some_and(|e| {
                    matches!(
                        crate::util::strip_parens(e),
                        Expression::NumericLiteral(n)
                            if n.value.is_finite()
                                && n.value.fract() == 0.0
                                && (1.0..=100.0).contains(&n.value)
                    )
                });
                if !valid_prec {
                    return false;
                }
            }
        }
        _ => return false,
    }
    call.arguments.iter().all(|arg| match arg {
        Argument::SpreadElement(_) => false,
        other => other.as_expression().is_some_and(is_pure),
    })
}

fn is_nullish_literal(expr: &Expression<'_>) -> bool {
    match crate::util::strip_parens(expr) {
        Expression::NullLiteral(_) => true,
        Expression::Identifier(id) => id.name.as_str() == "undefined",
        _ => false,
    }
}

fn may_invoke_value_of(expr: &Expression<'_>) -> bool {
    matches!(
        crate::util::strip_parens(expr),
        Expression::ObjectExpression(_) | Expression::ArrayExpression(_)
    )
}

pub(crate) fn is_pure_assignment(_assignment: &AssignmentExpression<'_>) -> bool {
    // Assignments mutate observable state (including host globals like `window.x = 1`).
    false
}

pub(crate) fn is_pure_update(_update: &UpdateExpression<'_>) -> bool {
    // Increment/decrement mutates observable state.
    false
}

pub(crate) fn is_pure_new(new: &NewExpression<'_>) -> bool {
    let Expression::Identifier(ident) = &new.callee else {
        return false;
    };
    let name = ident.name.as_str();
    match name {
        "Object" | "String" | "Number" | "Boolean" | "Date" | "Error" => {}
        "Array" => {
            // `new Array(n)` throws `RangeError` if `n` is a negative, fractional,
            // or `> 2^32 - 1` number.
            if new.arguments.len() == 1 {
                let safe_single =
                    new.arguments[0].as_expression().is_some_and(
                        |e| match crate::util::strip_parens(e) {
                            Expression::StringLiteral(_)
                            | Expression::BooleanLiteral(_)
                            | Expression::NullLiteral(_) => true,
                            Expression::NumericLiteral(n) => {
                                n.value.is_finite()
                                    && n.value.fract() == 0.0
                                    && n.value >= 0.0
                                    && n.value <= f64::from(u32::MAX)
                            }
                            _ => false,
                        },
                    );
                if !safe_single {
                    return false;
                }
            }
        }
        "Map" | "Set" | "WeakMap" | "WeakSet" if new.arguments.is_empty() => {}
        _ => return false,
    }
    new.arguments.iter().all(|arg| match arg {
        Argument::SpreadElement(_) => false,
        other => other.as_expression().is_some_and(is_pure),
    })
}
