//! Small AST helpers shared by native rules.

use oxc_ast::ast::{
    Argument, Expression, JSXAttributeName, ObjectExpression, ObjectPropertyKind, PropertyKey,
    TemplateLiteral,
};

/// Extracts a statically known member property name from an expression.
///
/// Supports `obj.foo` and `obj["foo"]`; computed non-literal keys return `None`.
#[must_use]
pub fn member_property_name(expression: &Expression) -> Option<String> {
    match expression {
        Expression::StaticMemberExpression(member) => Some(member.property.name.to_string()),
        Expression::ComputedMemberExpression(member) => match &member.expression {
            Expression::StringLiteral(literal) => literal.value.as_str().map(ToOwned::to_owned),
            Expression::TemplateLiteral(template) => template_literal_string(template),
            _ => None,
        },
        _ => None,
    }
}

/// Returns a static string value for literals and expression-free template literals.
#[must_use]
pub fn string_value(expression: &Expression) -> Option<String> {
    match expression {
        Expression::StringLiteral(literal) => literal.value.as_str().map(ToOwned::to_owned),
        Expression::TemplateLiteral(template) => template_literal_string(template),
        Expression::ParenthesizedExpression(paren) => string_value(&paren.expression),
        Expression::TSAsExpression(ts) => string_value(&ts.expression),
        Expression::TSSatisfiesExpression(ts) => string_value(&ts.expression),
        Expression::TSNonNullExpression(ts) => string_value(&ts.expression),
        Expression::TSTypeAssertion(ts) => string_value(&ts.expression),
        _ => None,
    }
}

#[must_use]
pub fn template_literal_string(template: &TemplateLiteral<'_>) -> Option<String> {
    if !template.expressions.is_empty() {
        return None;
    }
    let mut value = String::new();
    for quasi in &template.quasis {
        value.push_str(quasi.value.raw.as_str());
    }
    Some(value)
}

/// Returns the expression inside a call/new argument when it is not a spread.
#[must_use]
pub fn argument_expression<'a>(argument: &'a Argument<'a>) -> Option<&'a Expression<'a>> {
    argument.as_expression()
}

#[must_use]
pub fn first_argument<'a>(arguments: &'a [Argument<'a>]) -> Option<&'a Expression<'a>> {
    arguments.first().and_then(argument_expression)
}

/// Looks up a static property in an object literal.
#[must_use]
pub fn object_property<'a>(
    object: &'a ObjectExpression<'a>,
    name: &str,
) -> Option<&'a Expression<'a>> {
    for property in &object.properties {
        let ObjectPropertyKind::ObjectProperty(property) = property else {
            continue;
        };
        if property_key_name(&property.key).as_deref() == Some(name) {
            return Some(&property.value);
        }
    }
    None
}

/// Returns a property key's static name, if it has one.
#[must_use]
pub fn property_key_name(key: &PropertyKey<'_>) -> Option<String> {
    match key {
        PropertyKey::StaticIdentifier(identifier) => Some(identifier.name.to_string()),
        PropertyKey::PrivateIdentifier(identifier) => Some(format!("#{}", identifier.name)),
        _ => key.as_expression().and_then(|expression| match expression {
            Expression::StringLiteral(literal) => literal.value.as_str().map(ToOwned::to_owned),
            Expression::NumericLiteral(literal) => Some(literal.value.to_string()),
            _ => None,
        }),
    }
}

/// Returns the name of a JSX attribute such as `dangerouslySetInnerHTML`.
#[must_use]
pub fn jsx_attribute_name<'a>(name: &'a JSXAttributeName<'a>) -> Option<&'a str> {
    match name {
        JSXAttributeName::Identifier(identifier) => Some(identifier.name.as_str()),
        JSXAttributeName::NamespacedName(_) => None,
    }
}

/// Returns `true` when an object literal option is the boolean literal `true`.
#[must_use]
pub fn object_option_is_true(object: &ObjectExpression<'_>, name: &str) -> bool {
    matches!(
        object_property(object, name),
        Some(Expression::BooleanLiteral(literal)) if literal.value
    )
}

/// Returns `true` when an object literal has a property with a static name.
#[must_use]
pub fn object_has_property(object: &ObjectExpression<'_>, name: &str) -> bool {
    object_property(object, name).is_some()
}

/// Extracts a simple identifier name.
#[must_use]
pub fn identifier_name<'a>(expression: &'a Expression<'a>) -> Option<&'a str> {
    match expression {
        Expression::Identifier(identifier) => Some(identifier.name.as_str()),
        _ => None,
    }
}
