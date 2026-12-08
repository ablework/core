//! Evidence-based module naming.
//!
//! Naming is deliberately separate from deobfuscation. A transform can be proved
//! locally; a name cannot. This module therefore returns a slug plus the evidence
//! that produced it and an explicit confidence level. Names are a reading aid, not
//! recovered source.

use std::collections::BTreeMap;
use std::path::Path;

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use prism::ast_util::property_key_name;
use serde::Serialize;

/// How strongly the evidence supports the chosen name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    /// Directly present in the artifact, for example a source-path module id.
    High,
    /// Derived from an export, route string, or framework call.
    Medium,
    /// A deterministic placeholder when no better evidence exists.
    Low,
}

/// A module name and the evidence behind it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Name {
    pub value: String,
    pub confidence: Confidence,
    pub evidence: Vec<String>,
}

/// Assigns unique slugs in deterministic (module-id) order.
#[derive(Debug, Default)]
pub struct Registry {
    counts: BTreeMap<String, u32>,
}

impl Registry {
    #[must_use]
    pub fn unique(&mut self, base: &str) -> String {
        let count = self.counts.entry(base.to_owned()).or_insert(0);
        *count += 1;
        if *count == 1 {
            base.to_owned()
        } else {
            format!("{base}_{count}")
        }
    }
}

/// Derives a name for one module.
#[must_use]
pub fn derive(id: &str, code: &str) -> Name {
    if let Some(slug) = path_slug(id) {
        return Name {
            value: slug,
            confidence: Confidence::High,
            evidence: vec![format!("module id {id:?}")],
        };
    }

    let evidence = collect(code);
    if let Some(export) = evidence.exports.first() {
        return Name {
            value: slug_from(export),
            confidence: Confidence::Medium,
            evidence: vec![format!("export {export:?}")],
        };
    }
    if let Some(route) = evidence.routes.first() {
        return Name {
            value: slug_from(route),
            confidence: Confidence::Medium,
            evidence: vec![format!("route {route:?}")],
        };
    }

    Name {
        value: fallback(id),
        confidence: Confidence::Low,
        evidence: vec![format!("fallback from module id {id:?}")],
    }
}

/// Normalizes arbitrary evidence into a lowercase `[a-z0-9_]` slug.
#[must_use]
pub fn sanitize(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut separator = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            separator = false;
        } else if !separator && !out.is_empty() {
            out.push('_');
            separator = true;
        }
    }
    let trimmed = out.trim_matches('_');
    let mut capped = trimmed.to_owned();
    if capped.len() > 48 {
        capped.truncate(48);
        while capped.ends_with('_') {
            capped.pop();
        }
    }
    capped
}

fn slug_from(raw: &str) -> String {
    let slug = sanitize(raw);
    if slug.is_empty() {
        "module".to_owned()
    } else {
        slug
    }
}

/// Uses a path-like module id when it carries a meaningful file name.
fn path_slug(id: &str) -> Option<String> {
    if id.chars().all(|ch| ch.is_ascii_digit()) {
        return None;
    }
    let file = id.rsplit('/').next()?;
    let stem = file.split('.').next()?;
    let slug = sanitize(stem);
    if slug.is_empty() || is_obfuscated(&slug) {
        return None;
    }
    if is_generic(&slug) && !id.contains('/') {
        return None;
    }
    Some(slug)
}

fn fallback(id: &str) -> String {
    let slug = sanitize(id);
    if slug.is_empty() {
        "module".to_owned()
    } else {
        format!("module_{slug}")
    }
}

fn is_generic(slug: &str) -> bool {
    matches!(
        slug,
        "index"
            | "main"
            | "bundle"
            | "chunk"
            | "vendor"
            | "runtime"
            | "polyfills"
            | "entry"
            | "output"
            | "module"
    )
}

fn is_obfuscated(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("_0x")
        || lower.starts_with("0x")
        || lower.len() <= 1
        || lower == "default"
        || lower == "__esmodule"
}

#[derive(Debug, Default)]
struct Evidence {
    exports: Vec<String>,
    routes: Vec<String>,
}

impl Evidence {
    fn push_export(&mut self, name: Option<String>) {
        let Some(name) = name else {
            return;
        };
        if is_obfuscated(&name) || self.exports.iter().any(|existing| existing == &name) {
            return;
        }
        self.exports.push(name);
    }

    fn push_route(&mut self, value: &str) {
        let Some(route) = route_slug(value) else {
            return;
        };
        if self.routes.iter().any(|existing| existing == &route) {
            return;
        }
        self.routes.push(route);
    }
}

fn collect(code: &str) -> Evidence {
    let analyzed = prism::analyze_file(Path::new("module.js"), code, |unit| {
        let mut visitor = EvidenceVisitor {
            evidence: Evidence::default(),
        };
        visitor.visit_program(unit.program);
        visitor.evidence
    });
    analyzed.value
}

struct EvidenceVisitor {
    evidence: Evidence,
}

impl<'a> Visit<'a> for EvidenceVisitor {
    fn visit_export_declaration(&mut self, export: &ExportDeclaration<'a>) {
        collect_declaration(&export.declaration, &mut self.evidence);
        walk::walk_export_declaration(self, export);
    }

    fn visit_export_named_declaration(&mut self, export: &ExportNamedDeclaration<'a>) {
        for specifier in &export.specifiers {
            self.evidence
                .push_export(module_export_name(&specifier.local));
        }
        walk::walk_export_named_declaration(self, export);
    }

    fn visit_assignment_expression(&mut self, assignment: &AssignmentExpression<'a>) {
        if let AssignmentTarget::StaticMemberExpression(member) = &assignment.left {
            let object = match &member.object {
                Expression::Identifier(identifier) => Some(identifier.name.as_str()),
                _ => None,
            };
            let property = member.property.name.as_str();
            match (object, property) {
                (Some("module"), "exports") => {
                    if let Expression::ObjectExpression(object) = &assignment.right {
                        for property in &object.properties {
                            if let ObjectPropertyKind::ObjectProperty(property) = property {
                                self.evidence.push_export(property_key_name(&property.key));
                            }
                        }
                    }
                }
                (Some("exports"), name) => self.evidence.push_export(Some(name.to_owned())),
                (Some("module"), _) => {}
                _ => {}
            }
        }
        walk::walk_assignment_expression(self, assignment);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if let Expression::StaticMemberExpression(callee) = &call.callee
            && callee.property.name.as_str() == "defineProperty"
            && let Expression::Identifier(object) = &callee.object
            && object.name.as_str() == "Object"
            && let Some(Argument::Identifier(exports)) = call.arguments.first()
            && exports.name.as_str() == "exports"
            && let Some(Argument::StringLiteral(name)) = call.arguments.get(1)
        {
            self.evidence
                .push_export(name.value.as_str().map(ToOwned::to_owned));
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_string_literal(&mut self, literal: &StringLiteral<'a>) {
        if let Some(value) = literal.value.as_str() {
            self.evidence.push_route(value);
        }
    }
}

fn collect_declaration(declaration: &Declaration<'_>, evidence: &mut Evidence) {
    match declaration {
        Declaration::FunctionDeclaration(function) => {
            evidence.push_export(function.id.as_ref().map(|id| id.name.as_str().to_owned()));
        }
        Declaration::ClassDeclaration(class) => {
            evidence.push_export(class.id.as_ref().map(|id| id.name.as_str().to_owned()));
        }
        Declaration::VariableDeclaration(variables) => {
            for declarator in &variables.declarations {
                if let BindingPattern::BindingIdentifier(identifier) = &declarator.id {
                    evidence.push_export(Some(identifier.name.as_str().to_owned()));
                }
            }
        }
        _ => {}
    }
}

fn module_export_name(name: &ModuleExportName<'_>) -> Option<String> {
    match name {
        ModuleExportName::IdentifierName(identifier) => Some(identifier.name.as_str().to_owned()),
        ModuleExportName::IdentifierReference(identifier) => {
            Some(identifier.name.as_str().to_owned())
        }
        ModuleExportName::StringLiteral(literal) => literal.value.as_str().map(ToOwned::to_owned),
    }
}

/// Turns an HTTP path into a slug, dropping parameter segments.
fn route_slug(value: &str) -> Option<String> {
    if !value.starts_with('/') || value.starts_with("//") {
        return None;
    }
    let mut segments = Vec::new();
    for segment in value.split('/') {
        let segment = segment.trim();
        if segment.is_empty() || segment.starts_with(':') || segment.starts_with('*') {
            continue;
        }
        if segment.contains('{') {
            continue;
        }
        segments.push(segment);
        if segments.len() == 3 {
            break;
        }
    }
    if segments.len() < 2 {
        return None;
    }
    let joined = segments.join("_");
    let slug = sanitize(&joined);
    if slug.is_empty() || is_generic(&slug) {
        None
    } else {
        Some(slug)
    }
}
