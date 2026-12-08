//! Best-effort local-to-canonical name resolution.
//!
//! This is intentionally not a full module resolver. It handles the import and `require`
//! forms that dominate real Node.js and Next.js code so security rules can recognize
//! `exec` from `node:child_process` even after aliasing.

use std::collections::HashMap;

use oxc_ast::ast::*;
use oxc_ast_visit::Visit;

use crate::ast_util::{member_property_name, property_key_name, string_value};

#[derive(Debug, Clone, Default)]
pub struct ModuleBindings {
    /// Local identifier -> canonical dotted name, e.g. `run` -> `child_process.exec`.
    names: HashMap<String, String>,
}

impl ModuleBindings {
    #[must_use]
    pub fn collect(program: &Program<'_>) -> Self {
        let mut collector = BindingCollector::default();
        collector.visit_program(program);
        Self {
            names: collector.names,
        }
    }

    #[must_use]
    pub fn resolve(&self, local: &str) -> Option<&str> {
        self.names.get(local).map(String::as_str)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.names
            .iter()
            .map(|(local, canonical)| (local.as_str(), canonical.as_str()))
    }

    /// Resolves an expression to a canonical dotted name where possible.
    ///
    /// Unbound identifiers resolve to themselves, which lets rules match globals such as
    /// `eval`, `fetch`, and `setTimeout` without requiring semantic analysis.
    #[must_use]
    pub fn canonical_expr(&self, expression: &Expression<'_>) -> Option<String> {
        canonical_expr_with(&self.names, expression)
    }

    /// Resolves a member access from its object and statically known property name.
    #[must_use]
    pub fn canonical_member(&self, object: &Expression<'_>, property: &str) -> Option<String> {
        let object = self.canonical_expr(object)?;
        Some(format!("{object}.{property}"))
    }

    /// Resolves a computed member access when the key is statically known.
    #[must_use]
    pub fn canonical_computed_member(
        &self,
        member: &ComputedMemberExpression<'_>,
    ) -> Option<String> {
        let object = self.canonical_expr(&member.object)?;
        let property = member_property_name(&member.expression)?;
        Some(format!("{object}.{property}"))
    }
}

fn canonical_expr_with(
    names: &HashMap<String, String>,
    expression: &Expression<'_>,
) -> Option<String> {
    match expression {
        Expression::Identifier(identifier) => {
            Some(names.get(identifier.name.as_str()).map_or_else(
                || identifier.name.to_string(),
                |canonical| canonical.clone(),
            ))
        }
        Expression::ThisExpression(_) => Some("this".to_owned()),
        Expression::Super(_) => Some("super".to_owned()),
        Expression::ImportMeta(_) => Some("import.meta".to_owned()),
        Expression::StaticMemberExpression(member) => {
            let object = canonical_expr_with(names, &member.object)?;
            Some(format!("{object}.{}", member.property.name))
        }
        Expression::ComputedMemberExpression(member) => {
            let object = canonical_expr_with(names, &member.object)?;
            let property = member_property_name(expression)?;
            Some(format!("{object}.{property}"))
        }
        Expression::PrivateFieldExpression(member) => {
            let object = canonical_expr_with(names, &member.object)?;
            Some(format!("{object}.#{}", member.field.name))
        }
        Expression::ChainExpression(chain) => match &chain.expression {
            ChainElement::CallExpression(call) => canonical_call(names, call),
            ChainElement::TSNonNullExpression(ts) => canonical_expr_with(names, &ts.expression),
            ChainElement::StaticMemberExpression(member) => {
                let object = canonical_expr_with(names, &member.object)?;
                Some(format!("{object}.{}", member.property.name))
            }
            ChainElement::ComputedMemberExpression(member) => {
                let object = canonical_expr_with(names, &member.object)?;
                let property = member_property_name(&member.expression)?;
                Some(format!("{object}.{property}"))
            }
            ChainElement::PrivateFieldExpression(_) => None,
        },
        Expression::CallExpression(call) => canonical_call(names, call),
        Expression::AwaitExpression(await_expression) => {
            canonical_expr_with(names, &await_expression.argument)
        }
        Expression::ParenthesizedExpression(parenthesized) => {
            canonical_expr_with(names, &parenthesized.expression)
        }
        Expression::TSAsExpression(ts) => canonical_expr_with(names, &ts.expression),
        Expression::TSSatisfiesExpression(ts) => canonical_expr_with(names, &ts.expression),
        Expression::TSNonNullExpression(ts) => canonical_expr_with(names, &ts.expression),
        Expression::TSTypeAssertion(ts) => canonical_expr_with(names, &ts.expression),
        Expression::TSInstantiationExpression(ts) => canonical_expr_with(names, &ts.expression),
        Expression::ImportExpression(import) => {
            let source = string_value(&import.source)?;
            Some(normalize_module(&source).to_owned())
        }
        _ => None,
    }
}

fn canonical_call(names: &HashMap<String, String>, call: &CallExpression<'_>) -> Option<String> {
    let callee = canonical_expr_with(names, &call.callee)?;
    if callee == "require" || callee == "module.require" {
        let source = call.arguments.first()?.as_expression()?;
        let source = string_value(source)?;
        return Some(normalize_module(&source).to_owned());
    }
    if callee == "import" {
        let source = call.arguments.first()?.as_expression()?;
        let source = string_value(source)?;
        return Some(normalize_module(&source).to_owned());
    }
    None
}

fn normalize_module(module: &str) -> &str {
    module.strip_prefix("node:").unwrap_or(module)
}

#[derive(Default)]
struct BindingCollector {
    names: HashMap<String, String>,
}

impl BindingCollector {
    fn bind_pattern(&mut self, pattern: &BindingPattern<'_>, canonical: &str) {
        match pattern {
            BindingPattern::BindingIdentifier(identifier) => {
                self.names
                    .insert(identifier.name.to_string(), canonical.to_owned());
            }
            BindingPattern::ObjectPattern(object) => {
                for property in &object.properties {
                    let Some(key) = property_key_name(&property.key) else {
                        continue;
                    };
                    let child = format!("{canonical}.{key}");
                    self.bind_pattern(&property.value, &child);
                }
                if let Some(rest) = &object.rest {
                    self.bind_pattern(&rest.argument, canonical);
                }
            }
            BindingPattern::ArrayPattern(array) => {
                for element in array.elements.iter().flatten() {
                    self.bind_pattern(element, canonical);
                }
                if let Some(rest) = &array.rest {
                    self.bind_pattern(&rest.argument, canonical);
                }
            }
            BindingPattern::AssignmentPattern(assignment) => {
                self.bind_pattern(&assignment.left, canonical);
            }
        }
    }
}

impl<'a> Visit<'a> for BindingCollector {
    fn visit_import_declaration(&mut self, declaration: &ImportDeclaration<'a>) {
        let Some(module) = declaration.source.value.as_str() else {
            return;
        };
        let module = normalize_module(module);
        let Some(specifiers) = &declaration.specifiers else {
            return;
        };
        for specifier in specifiers {
            match specifier {
                ImportDeclarationSpecifier::ImportSpecifier(specifier) => {
                    let imported = match &specifier.imported {
                        ModuleExportName::IdentifierName(identifier) => identifier.name.to_string(),
                        ModuleExportName::IdentifierReference(identifier) => {
                            identifier.name.to_string()
                        }
                        ModuleExportName::StringLiteral(literal) => {
                            literal.value.as_str().unwrap_or_default().to_owned()
                        }
                    };
                    self.names.insert(
                        specifier.local.name.to_string(),
                        format!("{module}.{imported}"),
                    );
                }
                ImportDeclarationSpecifier::ImportDefaultSpecifier(specifier) => {
                    self.names
                        .insert(specifier.local.name.to_string(), module.to_owned());
                }
                ImportDeclarationSpecifier::ImportNamespaceSpecifier(specifier) => {
                    self.names
                        .insert(specifier.local.name.to_string(), module.to_owned());
                }
            }
        }
    }

    fn visit_variable_declarator(&mut self, declarator: &VariableDeclarator<'a>) {
        if let Some(init) = &declarator.init {
            if let Some(canonical) = canonical_expr_with(&self.names, init) {
                let is_object_pattern = matches!(declarator.id, BindingPattern::ObjectPattern(_));
                let is_known_module =
                    self.names.values().any(|known| known == &canonical) || is_module_like(init);
                if canonical.contains('.')
                    || self.names.contains_key(canonical.as_str())
                    || is_known_module
                    || (is_object_pattern && canonical.contains('/'))
                {
                    self.bind_pattern(&declarator.id, canonical.as_str());
                }
            }
            self.visit_expression(init);
        }
        self.visit_binding_pattern(&declarator.id);
    }
}

/// Module-bearing initializers that are not member expressions or calls returning a
/// namespace. Bare `require`/`import` results are covered by their call shape.
fn is_module_like(expression: &Expression<'_>) -> bool {
    matches!(
        expression,
        Expression::CallExpression(_)
            | Expression::ImportExpression(_)
            | Expression::AwaitExpression(_)
            | Expression::StaticMemberExpression(_)
            | Expression::ComputedMemberExpression(_)
    )
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use crate::analyze_file;

    #[test]
    fn resolves_named_and_namespace_imports() {
        let source = r#"
            import { exec as run } from "node:child_process";
            import * as fs from "fs";
            const cp = require("child_process");
            const { spawn } = cp;
            run("ls");
            fs.readFile("x");
            spawn("ls");
        "#;
        analyze_file(Path::new("test.js"), source, |unit| {
            let bindings = super::ModuleBindings::collect(unit.program);
            assert_eq!(bindings.resolve("run"), Some("child_process.exec"));
            assert_eq!(bindings.resolve("fs"), Some("fs"));
            assert_eq!(bindings.resolve("spawn"), Some("child_process.spawn"));
        });
    }

    #[test]
    fn resolves_require_member_and_destructuring() {
        let source = r#"
            const fs = require("node:fs");
            const { readFile: read } = fs;
            const exec = require("child_process").exec;
            read("x");
            exec("ls");
        "#;
        analyze_file(Path::new("test.js"), source, |unit| {
            let bindings = super::ModuleBindings::collect(unit.program);
            assert_eq!(bindings.resolve("read"), Some("fs.readFile"));
            assert_eq!(bindings.resolve("exec"), Some("child_process.exec"));
        });
    }
}
