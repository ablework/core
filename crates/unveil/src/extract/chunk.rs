//! Chunk module-table signatures.
//!
//! A chunk payload is `<receiver>.push([[chunkIds], { moduleId(factory) { ... } }])`.
//! The receiver name is deliberately not evidence: any array push with this
//! payload shape is treated as a chunk. The object must contain only
//! function-valued factories, which is what distinguishes a module table from
//! a config object.

use oxc_ast::ast::*;

/// True when every property of the payload object is a function-valued module
/// factory. Method shorthand and array-wrapped factories count.
pub(crate) fn is_module_table(object: &ObjectExpression<'_>) -> bool {
    let mut factories = 0;
    for property in &object.properties {
        let ObjectPropertyKind::ObjectProperty(property) = property else {
            return false;
        };
        if property.computed || property.kind != PropertyKind::Init {
            return false;
        }
        let factory = match &property.value {
            Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_) => true,
            Expression::ArrayExpression(array) => matches!(
                array.elements.first(),
                Some(ArrayExpressionElement::FunctionExpression(_))
                    | Some(ArrayExpressionElement::ArrowFunctionExpression(_))
            ),
            _ => false,
        };
        if !factory {
            return false;
        }
        factories += 1;
    }
    factories > 0
}
