//! Lightweight, intra-file taint facts.
//!
//! This is deliberately a Phase 0 approximation: flow-insensitive within a file and
//! name-based at source boundaries. It is strong enough to prove source-to-sink behavior
//! for command injection, SQL injection, path traversal, SSRF, and open redirects while
//! the summary-based interprocedural engine is built.

use std::collections::HashSet;

use oxc_ast::ast::*;
use oxc_ast_visit::Visit;

use crate::bindings::ModuleBindings;

#[derive(Debug, Clone, Default)]
pub struct TaintFacts {
    tainted: HashSet<String>,
}

impl TaintFacts {
    /// Builds facts from an explicit set of tainted identifiers.
    ///
    /// Used by project-level summaries to model function parameters.
    #[must_use]
    pub fn from_names(names: impl IntoIterator<Item = String>) -> Self {
        Self {
            tainted: names.into_iter().collect(),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tainted.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.tainted.len()
    }

    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.tainted.contains(name)
    }

    /// Marks an identifier as tainted.
    pub fn insert(&mut self, name: impl Into<String>) {
        self.tainted.insert(name.into());
    }

    /// Marks every identifier bound by a binding pattern as tainted.
    pub fn mark_pattern(&mut self, pattern: &BindingPattern<'_>) {
        match pattern {
            BindingPattern::BindingIdentifier(identifier) => {
                self.insert(identifier.name.to_string());
            }
            BindingPattern::ObjectPattern(object) => {
                for property in &object.properties {
                    self.mark_pattern(&property.value);
                }
                if let Some(rest) = &object.rest {
                    self.mark_pattern(&rest.argument);
                }
            }
            BindingPattern::ArrayPattern(array) => {
                for element in array.elements.iter().flatten() {
                    self.mark_pattern(element);
                }
                if let Some(rest) = &array.rest {
                    self.mark_pattern(&rest.argument);
                }
            }
            BindingPattern::AssignmentPattern(assignment) => {
                self.mark_pattern(&assignment.left);
            }
        }
    }

    /// Returns `true` when an expression is derived from request, argv, or browser input.
    #[must_use]
    pub fn is_tainted(&self, expression: &Expression<'_>, bindings: &ModuleBindings) -> bool {
        is_expr_tainted(&self.tainted, bindings, expression)
    }
}

/// Computes taint facts with a small fixpoint so aliases and assignments converge.
#[must_use]
pub fn analyze(program: &Program<'_>, bindings: &ModuleBindings) -> TaintFacts {
    let mut tainted = HashSet::new();
    // Eight passes is plenty for realistic same-file alias chains and is bounded for
    // pathological generated files.
    for _ in 0..8 {
        let before = tainted.len();
        let mut collector = TaintCollector {
            tainted: &mut tainted,
            bindings,
        };
        collector.visit_program(program);
        if tainted.len() == before {
            break;
        }
    }
    TaintFacts { tainted }
}

struct TaintCollector<'a, 'b> {
    tainted: &'a mut HashSet<String>,
    bindings: &'b ModuleBindings,
}

impl TaintCollector<'_, '_> {
    fn mark_pattern(&mut self, pattern: &BindingPattern<'_>) {
        match pattern {
            BindingPattern::BindingIdentifier(identifier) => {
                self.tainted.insert(identifier.name.to_string());
            }
            BindingPattern::ObjectPattern(object) => {
                for property in &object.properties {
                    self.mark_pattern(&property.value);
                }
                if let Some(rest) = &object.rest {
                    self.mark_pattern(&rest.argument);
                }
            }
            BindingPattern::ArrayPattern(array) => {
                for element in array.elements.iter().flatten() {
                    self.mark_pattern(element);
                }
                if let Some(rest) = &array.rest {
                    self.mark_pattern(&rest.argument);
                }
            }
            BindingPattern::AssignmentPattern(assignment) => {
                self.mark_pattern(&assignment.left);
            }
        }
    }
}

impl<'a> Visit<'a> for TaintCollector<'_, '_> {
    fn visit_variable_declarator(&mut self, declarator: &VariableDeclarator<'a>) {
        if let Some(init) = &declarator.init {
            if is_expr_tainted(self.tainted, self.bindings, init) {
                self.mark_pattern(&declarator.id);
            }
            self.visit_expression(init);
        }
        self.visit_binding_pattern(&declarator.id);
    }

    fn visit_assignment_expression(&mut self, assignment: &AssignmentExpression<'a>) {
        if is_expr_tainted(self.tainted, self.bindings, &assignment.right)
            && let AssignmentTarget::AssignmentTargetIdentifier(identifier) = &assignment.left
        {
            self.tainted.insert(identifier.name.to_string());
        }
        self.visit_expression(&assignment.right);
        self.visit_assignment_target(&assignment.left);
    }
}

fn is_expr_tainted(
    tainted: &HashSet<String>,
    bindings: &ModuleBindings,
    expression: &Expression<'_>,
) -> bool {
    match expression {
        Expression::Identifier(identifier) => {
            tainted.contains(identifier.name.as_str())
                || bindings
                    .canonical_expr(expression)
                    .is_some_and(|canonical| is_source_path(&canonical))
        }
        Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BigIntLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_)
        | Expression::RegExpLiteral(_)
        | Expression::FunctionExpression(_)
        | Expression::ArrowFunctionExpression(_)
        | Expression::ClassExpression(_)
        | Expression::JSXElement(_)
        | Expression::JSXFragment(_)
        | Expression::ThisExpression(_)
        | Expression::Super(_)
        | Expression::ImportMeta(_)
        | Expression::NewTarget(_)
        | Expression::V8IntrinsicExpression(_) => false,
        Expression::TemplateLiteral(template) => template
            .expressions
            .iter()
            .any(|expression| is_expr_tainted(tainted, bindings, expression)),
        Expression::TaggedTemplateExpression(tagged) => tagged
            .quasi
            .expressions
            .iter()
            .any(|expression| is_expr_tainted(tainted, bindings, expression)),
        Expression::BinaryExpression(binary) => {
            // Only concatenation preserves the string payload that matters for injection.
            // Arithmetic and comparisons produce non-injectable values.
            matches!(binary.operator, BinaryOperator::Addition)
                && (is_expr_tainted(tainted, bindings, &binary.left)
                    || is_expr_tainted(tainted, bindings, &binary.right))
        }
        Expression::LogicalExpression(logical) => {
            is_expr_tainted(tainted, bindings, &logical.left)
                || is_expr_tainted(tainted, bindings, &logical.right)
        }
        Expression::ConditionalExpression(conditional) => {
            is_expr_tainted(tainted, bindings, &conditional.consequent)
                || is_expr_tainted(tainted, bindings, &conditional.alternate)
        }
        Expression::AssignmentExpression(assignment) => {
            is_expr_tainted(tainted, bindings, &assignment.right)
        }
        Expression::AwaitExpression(await_expression) => {
            is_expr_tainted(tainted, bindings, &await_expression.argument)
        }
        Expression::CallExpression(call) => is_call_tainted(tainted, bindings, call),
        Expression::NewExpression(new_expression) => {
            bindings
                .canonical_expr(&new_expression.callee)
                .is_some_and(|canonical| is_source_call_path(&canonical))
                || is_expr_tainted(tainted, bindings, &new_expression.callee)
                || new_expression
                    .arguments
                    .iter()
                    .filter_map(Argument::as_expression)
                    .any(|argument| is_expr_tainted(tainted, bindings, argument))
        }
        Expression::ChainExpression(chain) => match &chain.expression {
            ChainElement::CallExpression(call) => is_call_tainted(tainted, bindings, call),
            ChainElement::TSNonNullExpression(ts) => {
                is_expr_tainted(tainted, bindings, &ts.expression)
            }
            ChainElement::StaticMemberExpression(member) => {
                is_expr_tainted(tainted, bindings, &member.object)
                    || bindings
                        .canonical_expr(expression)
                        .is_some_and(|canonical| is_source_path(&canonical))
            }
            ChainElement::ComputedMemberExpression(member) => {
                is_expr_tainted(tainted, bindings, &member.object)
                    || bindings
                        .canonical_expr(expression)
                        .is_some_and(|canonical| is_source_path(&canonical))
            }
            ChainElement::PrivateFieldExpression(member) => {
                is_expr_tainted(tainted, bindings, &member.object)
            }
        },
        Expression::StaticMemberExpression(member) => {
            is_expr_tainted(tainted, bindings, &member.object)
                || bindings
                    .canonical_expr(expression)
                    .is_some_and(|canonical| is_source_path(&canonical))
        }
        Expression::ComputedMemberExpression(member) => {
            is_expr_tainted(tainted, bindings, &member.object)
                || is_expr_tainted(tainted, bindings, &member.expression)
                || bindings
                    .canonical_expr(expression)
                    .is_some_and(|canonical| is_source_path(&canonical))
        }
        Expression::PrivateFieldExpression(member) => {
            is_expr_tainted(tainted, bindings, &member.object)
        }
        Expression::ObjectExpression(object) => {
            object.properties.iter().any(|property| match property {
                ObjectPropertyKind::ObjectProperty(property) => {
                    is_expr_tainted(tainted, bindings, &property.value)
                }
                ObjectPropertyKind::SpreadProperty(spread) => {
                    is_expr_tainted(tainted, bindings, &spread.argument)
                }
            })
        }
        Expression::ArrayExpression(array) => array
            .elements
            .iter()
            .filter_map(ArrayExpressionElement::as_expression)
            .any(|element| is_expr_tainted(tainted, bindings, element)),
        Expression::ParenthesizedExpression(parenthesized) => {
            is_expr_tainted(tainted, bindings, &parenthesized.expression)
        }
        Expression::TSAsExpression(ts) => is_expr_tainted(tainted, bindings, &ts.expression),
        Expression::TSSatisfiesExpression(ts) => is_expr_tainted(tainted, bindings, &ts.expression),
        Expression::TSNonNullExpression(ts) => is_expr_tainted(tainted, bindings, &ts.expression),
        Expression::TSTypeAssertion(ts) => is_expr_tainted(tainted, bindings, &ts.expression),
        Expression::TSInstantiationExpression(ts) => {
            is_expr_tainted(tainted, bindings, &ts.expression)
        }
        Expression::SequenceExpression(sequence) => sequence
            .expressions
            .last()
            .is_some_and(|expression| is_expr_tainted(tainted, bindings, expression)),
        Expression::UnaryExpression(_)
        | Expression::UpdateExpression(_)
        | Expression::YieldExpression(_)
        | Expression::PrivateInExpression(_)
        | Expression::ImportExpression(_) => false,
    }
}

fn is_call_tainted(
    tainted: &HashSet<String>,
    bindings: &ModuleBindings,
    call: &CallExpression<'_>,
) -> bool {
    let canonical = bindings.canonical_expr(&call.callee);
    if canonical.as_deref().is_some_and(is_source_call_path) {
        return true;
    }
    // A few standard-library operations produce a value that cannot carry an
    // injection payload (or explicitly strip path structure). This is a small,
    // deliberately conservative sanitizer list for the intra-file engine.
    if canonical.as_deref().is_some_and(is_sanitizer_path) {
        return false;
    }
    is_expr_tainted(tainted, bindings, &call.callee)
        || call
            .arguments
            .iter()
            .filter_map(Argument::as_expression)
            .any(|argument| is_expr_tainted(tainted, bindings, argument))
}

fn is_sanitizer_path(canonical: &str) -> bool {
    matches!(
        canonical,
        "path.basename"
            | "path.extname"
            | "path.parse"
            | "Number"
            | "parseInt"
            | "parseFloat"
            | "BigInt"
            | "Boolean"
    )
}

fn is_source_call_path(canonical: &str) -> bool {
    matches!(canonical, "next/headers.cookies" | "next/headers.headers")
        || is_source_path(canonical)
}

/// Recognizes request/input roots without requiring type information.
#[must_use]
pub fn is_source_path(canonical: &str) -> bool {
    let mut segments = canonical.split('.');
    let Some(root) = segments.next() else {
        return false;
    };
    let next = segments.next();
    match root {
        "req" | "request" | "searchParams" | "requestEvent" => true,
        "ctx" | "context" => matches!(next, Some("req" | "request" | "params" | "query" | "body")),
        "event" => matches!(next, Some("request" | "url" | "params" | "cookies")),
        "process" => next == Some("argv"),
        "location" => matches!(next, Some("search" | "hash" | "href" | "pathname")),
        "window" => matches!(next, Some("location" | "name")),
        "document" => {
            matches!(
                next,
                Some("location" | "URL" | "documentURI" | "referrer" | "cookie")
            )
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use crate::{analyze_file, bindings::ModuleBindings};

    #[test]
    fn follows_request_data_through_aliases() {
        let source = r#"
            function handler(req, res) {
                const { id } = req.query;
                let userId = id;
                const sql = "SELECT * FROM users WHERE id = " + userId;
                db.query(sql);
            }
        "#;
        analyze_file(Path::new("test.js"), source, |unit| {
            let bindings = ModuleBindings::collect(unit.program);
            let taint = super::analyze(unit.program, &bindings);
            assert!(taint.contains("id"));
            assert!(taint.contains("userId"));
            assert!(taint.contains("sql"));
        });
    }

    #[test]
    fn ignores_unrelated_values() {
        let source = "const id = 42; const sql = 'SELECT 1';";
        analyze_file(Path::new("test.js"), source, |unit| {
            let bindings = ModuleBindings::collect(unit.program);
            let taint = super::analyze(unit.program, &bindings);
            assert!(!taint.contains("id"));
            assert!(taint.is_empty());
        });
    }
}
