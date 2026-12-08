//! Built-in security rule dispatch, inline suppressions, and single-file finding assembly.

pub mod context;
pub mod crypto;
pub mod injection;
pub mod meta;
pub mod secrets;
pub mod suppressions;

use std::collections::HashSet;
use std::path::Path;

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_span::Span;
use prism::{
    LineIndex, SyntaxUnit, analyze_file,
    ast_util::{jsx_attribute_name, property_key_name, string_value},
    bindings::ModuleBindings,
    taint::{self, TaintFacts},
};
use schema::finding::{FileIssue, Finding, RawFinding, TextSpan, fingerprint};

pub use context::RuleSettings;
pub use meta::{RULES, RuleMeta, find_rule, rule_ids};
pub use suppressions::Suppressions;

const MAX_DIAGNOSTICS_PER_FILE: usize = 20;
const MAX_SNIPPET_CHARACTERS: usize = 240;

/// Runs all enabled native security rules over one parsed file.
#[must_use]
pub fn run(unit: &SyntaxUnit<'_, '_>, settings: &RuleSettings) -> Vec<RawFinding> {
    let bindings = ModuleBindings::collect(unit.program);
    let taint = taint::analyze(unit.program, &bindings);
    let mut visitor = BuiltinVisitor {
        settings,
        bindings: &bindings,
        taint: &taint,
        findings: Vec::new(),
        seen: HashSet::new(),
    };
    visitor.visit_program(unit.program);
    visitor.findings
}

/// Analysis result for a single in-memory source file.
#[derive(Debug, Default)]
pub struct SourceAnalysis {
    pub findings: Vec<Finding>,
    pub issues: Vec<FileIssue>,
    pub suppressed: usize,
    pub fatal_error: bool,
    /// Inline directives parsed from the same source.
    pub suppressions: Suppressions,
}

/// Analyzes source text without reading from disk, honoring inline suppressions.
#[must_use]
pub fn analyze_source(relative: &str, source: &str, settings: &RuleSettings) -> SourceAnalysis {
    let analyzed = analyze_file(Path::new(relative), source, |unit| {
        let suppressions = Suppressions::from_unit(unit);
        let mut findings = Vec::new();
        let mut suppressed = 0;
        if !unit.fatal_error {
            for raw in run(unit, settings) {
                let line = unit.line_index.point(unit.source, raw.span.start).line;
                if suppressions.is_suppressed(line, raw.rule_id) {
                    suppressed += 1;
                    continue;
                }
                if let Some(finding) =
                    resolve_finding(&raw, relative, unit.source, unit.line_index, settings)
                {
                    findings.push(finding);
                }
            }
        }
        (findings, suppressed, suppressions)
    });

    let (findings, suppressed, suppressions) = analyzed.value;
    let mut result = SourceAnalysis {
        findings,
        suppressed,
        fatal_error: analyzed.fatal_error,
        issues: Vec::new(),
        suppressions,
    };

    let line_index = LineIndex::new(source);
    for diagnostic in analyzed.diagnostics.iter().take(MAX_DIAGNOSTICS_PER_FILE) {
        result.issues.push(FileIssue {
            path: relative.to_owned(),
            message: if analyzed.fatal_error {
                format!("fatal parse error: {}", diagnostic.message)
            } else {
                diagnostic.message.clone()
            },
            location: diagnostic
                .span
                .map(|span| line_index.location(source, span)),
        });
    }
    if analyzed.fatal_error && analyzed.diagnostics.is_empty() {
        result.issues.push(FileIssue {
            path: relative.to_owned(),
            message: "fatal parse error; file could not be analyzed".to_owned(),
            location: None,
        });
    }
    result
}

fn resolve_finding(
    raw: &RawFinding,
    path: &str,
    source: &str,
    line_index: &LineIndex,
    settings: &RuleSettings,
) -> Option<Finding> {
    let meta = find_rule(raw.rule_id)?;
    let location = line_index.location(source, raw.span);
    let span_text = source
        .get(raw.span.start as usize..raw.span.end as usize)
        .unwrap_or_default();
    let snippet = line_index
        .line_text(source, location.start.line)
        .map(|line| truncate_snippet(line.trim()));
    let fingerprint_source = if span_text.trim().is_empty() {
        snippet.as_deref().unwrap_or_default()
    } else {
        span_text
    };
    let stable_fingerprint = fingerprint(raw.rule_id, path, fingerprint_source);
    let severity = settings.severity(raw.rule_id).unwrap_or(meta.severity);
    Some(Finding {
        rule_id: raw.rule_id.to_owned(),
        severity,
        category: meta.category,
        confidence: meta.confidence,
        message: raw.message.clone(),
        help: raw.help.clone().or_else(|| Some(meta.help.to_owned())),
        path: path.to_owned(),
        location,
        snippet,
        fingerprint: stable_fingerprint,
    })
}

fn truncate_snippet(line: &str) -> String {
    if line.chars().count() <= MAX_SNIPPET_CHARACTERS {
        return line.to_owned();
    }
    let mut truncated = line
        .chars()
        .take(MAX_SNIPPET_CHARACTERS - 1)
        .collect::<String>();
    truncated.push('…');
    truncated
}

struct BuiltinVisitor<'a> {
    settings: &'a RuleSettings,
    bindings: &'a ModuleBindings,
    taint: &'a TaintFacts,
    findings: Vec<RawFinding>,
    seen: HashSet<(u32, u32, &'static str)>,
}

impl BuiltinVisitor<'_> {
    fn emit(&mut self, rule_id: &'static str, span: Span, message: String) {
        self.emit_with_help(rule_id, span, message, None);
    }

    fn emit_with_help(
        &mut self,
        rule_id: &'static str,
        span: Span,
        message: String,
        help: Option<String>,
    ) {
        if !self.settings.is_enabled(rule_id) {
            return;
        }
        if !self.seen.insert((span.start, span.end, rule_id)) {
            return;
        }
        let help = help
            .or_else(|| find_rule(rule_id).map(|meta| meta.help.to_owned()))
            .filter(|help| !help.is_empty());
        self.findings.push(RawFinding {
            rule_id,
            span: TextSpan::new(span.start, span.end),
            message,
            help,
        });
    }
}

impl<'a> Visit<'a> for BuiltinVisitor<'_> {
    fn visit_object_expression(&mut self, object: &ObjectExpression<'a>) {
        if let Some((span, message)) = crypto::insecure_tls_option(object) {
            self.emit("sec/insecure-tls", span, message);
        }
        walk::walk_object_expression(self, object);
    }

    fn visit_object_property(&mut self, property: &ObjectProperty<'a>) {
        if let Some(name) = property_key_name(&property.key)
            && let Some((span, message)) = secrets::hardcoded_secret(&name, &property.value)
        {
            self.emit("sec/hardcoded-secret", span, message);
        }
        walk::walk_object_property(self, property);
    }

    fn visit_variable_declarator(&mut self, declarator: &VariableDeclarator<'a>) {
        if let (BindingPattern::BindingIdentifier(identifier), Some(init)) =
            (&declarator.id, &declarator.init)
        {
            if let Some((span, message)) = secrets::hardcoded_secret(identifier.name.as_str(), init)
            {
                self.emit("sec/hardcoded-secret", span, message);
            }
            if let Some((span, message)) =
                crypto::weak_random_assignment(identifier.name.as_str(), init, self.bindings)
            {
                self.emit("sec/weak-random", span, message);
            }
        }
        walk::walk_variable_declarator(self, declarator);
    }

    fn visit_assignment_expression(&mut self, assignment: &AssignmentExpression<'a>) {
        if let Some(name) = assignment_target_name(&assignment.left) {
            if let Some((span, message)) = secrets::hardcoded_secret(&name, &assignment.right) {
                self.emit("sec/hardcoded-secret", span, message);
            }
            if let Some((span, message)) =
                crypto::weak_random_assignment(&name, &assignment.right, self.bindings)
            {
                self.emit("sec/weak-random", span, message);
            }
        }
        if let Some((span, message)) = crypto::insecure_tls_assignment(assignment) {
            self.emit("sec/insecure-tls", span, message);
        }
        if let Some((span, message)) =
            injection::dangerous_html_assignment(assignment, self.taint, self.bindings)
        {
            self.emit("sec/dangerous-html", span, message);
        }
        if let Some((span, message)) =
            injection::prototype_pollution_assignment(assignment, self.taint, self.bindings)
        {
            self.emit("sec/prototype-pollution", span, message);
        }
        walk::walk_assignment_expression(self, assignment);
    }

    fn visit_binary_expression(&mut self, expression: &BinaryExpression<'a>) {
        if let Some((span, message)) = crypto::timing_unsafe_compare(expression) {
            self.emit("sec/timing-unsafe-compare", span, message);
        }
        walk::walk_binary_expression(self, expression);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        let canonical = self
            .bindings
            .canonical_expr(&call.callee)
            .unwrap_or_default();
        let mut hits: Vec<(&'static str, Span, String, Option<String>)> = Vec::new();

        if let Some((span, message)) =
            injection::code_injection(call, &canonical, self.taint, self.bindings)
        {
            hits.push(("sec/code-injection", span, message, None));
        }
        if let Some((span, message)) =
            injection::command_injection(call, &canonical, self.taint, self.bindings)
        {
            hits.push(("sec/command-injection", span, message, None));
        }
        if let Some((span, message)) =
            injection::sql_injection(call, &canonical, self.taint, self.bindings)
        {
            hits.push(("sec/sql-injection", span, message, None));
        }
        if let Some((span, message)) =
            injection::nosql_injection(call, &canonical, self.taint, self.bindings)
        {
            hits.push(("sec/nosql-injection", span, message, None));
        }
        if let Some((span, message)) =
            injection::header_injection(call, &canonical, self.taint, self.bindings)
        {
            hits.push(("sec/header-injection", span, message, None));
        }
        if let Some((span, message)) =
            injection::xpath_injection(call, &canonical, self.taint, self.bindings)
        {
            hits.push(("sec/xpath-injection", span, message, None));
        }
        if let Some((span, message)) =
            injection::path_traversal(call, &canonical, self.taint, self.bindings)
        {
            hits.push(("sec/path-traversal", span, message, None));
        }
        if let Some((span, message)) = injection::ssrf(call, &canonical, self.taint, self.bindings)
        {
            hits.push(("sec/ssrf", span, message, None));
        }
        if let Some((span, message)) =
            injection::open_redirect(call, &canonical, self.taint, self.bindings)
        {
            hits.push(("sec/open-redirect", span, message, None));
        }
        if let Some((span, message)) =
            injection::prototype_pollution_call(call, &canonical, self.taint, self.bindings)
        {
            hits.push(("sec/prototype-pollution", span, message, None));
        }
        if let Some((span, message)) =
            injection::dangerous_html_call(call, &canonical, self.taint, self.bindings)
        {
            hits.push(("sec/dangerous-html", span, message, None));
        }
        if let Some((span, message)) = injection::shell_true_hit(call, &canonical) {
            hits.push(("sec/shell-true", span, message, None));
        }
        if let Some((message, help)) = crypto::weak_crypto(&canonical, call) {
            hits.push(("sec/weak-crypto", call.span, message, Some(help)));
        }
        if crypto::jwt_missing_algorithms(&canonical, call) {
            hits.push((
                "sec/jwt-missing-algorithms",
                call.span,
                "`jwt.verify()` has no explicit algorithm allowlist".to_owned(),
                None,
            ));
        }

        for (rule_id, span, message, help) in hits {
            self.emit_with_help(rule_id, span, message, help);
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_new_expression(&mut self, new_expression: &NewExpression<'a>) {
        let canonical = self
            .bindings
            .canonical_expr(&new_expression.callee)
            .unwrap_or_default();
        if let Some((span, message)) =
            injection::new_code_injection(new_expression, &canonical, self.taint, self.bindings)
        {
            self.emit("sec/code-injection", span, message);
        }
        walk::walk_new_expression(self, new_expression);
    }

    fn visit_jsx_attribute(&mut self, attribute: &JSXAttribute<'a>) {
        if jsx_attribute_name(&attribute.name) == Some("dangerouslySetInnerHTML") {
            self.emit(
                "sec/dangerous-html",
                attribute.span,
                "`dangerouslySetInnerHTML` bypasses React's HTML escaping".to_owned(),
            );
        }
        walk::walk_jsx_attribute(self, attribute);
    }

    fn visit_static_member_expression(&mut self, member: &StaticMemberExpression<'a>) {
        let canonical = self
            .bindings
            .canonical_member(&member.object, member.property.name.as_str());
        if let Some(canonical) = canonical
            && let Some(env_name) = secrets::public_env_secret(&canonical)
        {
            self.emit(
                "sec/public-env-secret",
                member.span,
                format!(
                    "`{env_name}` is a public environment variable with a secret-like name; \
                         it will be embedded in the client bundle"
                ),
            );
        }
        walk::walk_static_member_expression(self, member);
    }

    fn visit_computed_member_expression(&mut self, member: &ComputedMemberExpression<'a>) {
        let canonical = self.bindings.canonical_computed_member(member);
        if let Some(canonical) = canonical
            && let Some(env_name) = secrets::public_env_secret(&canonical)
        {
            self.emit(
                "sec/public-env-secret",
                member.span,
                format!(
                    "`{env_name}` is a public environment variable with a secret-like name; \
                         it will be embedded in the client bundle"
                ),
            );
        }
        walk::walk_computed_member_expression(self, member);
    }
}

fn assignment_target_name(target: &AssignmentTarget<'_>) -> Option<String> {
    match target {
        AssignmentTarget::AssignmentTargetIdentifier(identifier) => {
            Some(identifier.name.to_string())
        }
        AssignmentTarget::StaticMemberExpression(member) => Some(member.property.name.to_string()),
        AssignmentTarget::ComputedMemberExpression(member) => string_value(&member.expression),
        _ => None,
    }
}
