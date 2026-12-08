//! Static semantic-preservation invariants for deobfuscation rewrites.
//!
//! Full program equivalence is undecidable in general, but the vast majority of
//! deobfuscator miscompilations (deleted declarations with live references,
//! corrupted syntax like broken tagged templates, or accidentally dropped ESM
//! imports/exports) violate simple syntactic and scope invariants that can be
//! verified 100% statically in milliseconds:
//!
//! 1. **Parse preservation**: valid input must remain parseable with zero
//!    diagnostics after every rewrite.
//! 2. **No newly dangling references**: no rewrite may introduce a brand-new
//!    unresolved non-builtin identifier (which would throw `ReferenceError` at
//!    runtime).
//! 3. **API surface preservation**: all ESM `import` specifiers and `export`
//!    names present before a rewrite must still be present after it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::Semantic;
use oxc_span::{GetSpan, Span}; //low-k
use serde::Serialize;

use crate::edits::Edit;

/// Static invariant summary of one parsed module.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub parsed_ok: bool,
    /// Unresolved identifier reads outside `typeof x` (which never throws).
    pub unresolved: BTreeSet<String>,
    /// ESM `import` module specifiers.
    pub imports: BTreeSet<String>,
    /// ESM exported names (`"default"` for `export default`).
    pub exports: BTreeSet<String>,
    /// CJS exported names (`"default"` for `module.exports = ...`, or property names).
    pub cjs_exports: BTreeSet<String>,
    /// Static CJS `require("...")` module specifiers.
    pub cjs_requires: BTreeSet<String>,
    /// Multiset of static object-literal property keys (guards against shorthand key corruption).
    pub object_prop_keys: BTreeMap<String, u32>,
    /// Multiset of static observable host-API sinks (SHEFD).
    pub host_sinks: BTreeMap<String, u32>,
}

/// Result of comparing an original module snapshot against a rewritten one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerificationReport {
    pub ok: bool,
    pub parse_broken: bool,
    pub new_unresolved: Vec<String>,
    pub dropped_imports: Vec<String>,
    pub dropped_exports: Vec<String>,
    pub dropped_cjs_exports: Vec<String>,
    pub dropped_shorthand_keys: Vec<String>,
    pub dropped_host_sinks: Vec<String>,
}

impl VerificationReport {
    /// Short human-readable summary of the first violation, if any.
    #[must_use]
    pub fn summary(&self) -> Option<String> {
        if self.ok {
            return None;
        }
        let mut parts = Vec::new();
        if self.parse_broken {
            parts.push("introduced parse error".to_owned());
        }
        if !self.new_unresolved.is_empty() {
            parts.push(format!(
                "new unresolved identifier(s): {}",
                self.new_unresolved.join(", ")
            ));
        }
        if !self.dropped_imports.is_empty() {
            parts.push(format!(
                "dropped import(s): {}",
                self.dropped_imports.join(", ")
            ));
        }
        if !self.dropped_exports.is_empty() {
            parts.push(format!(
                "dropped export(s): {}",
                self.dropped_exports.join(", ")
            ));
        }
        if !self.dropped_cjs_exports.is_empty() {
            parts.push(format!(
                "dropped CJS export(s): {}",
                self.dropped_cjs_exports.join(", ")
            ));
        }
        if !self.dropped_shorthand_keys.is_empty() {
            parts.push(format!(
                "corrupted object key(s): {}",
                self.dropped_shorthand_keys.join(", ")
            ));
        }
        if !self.dropped_host_sinks.is_empty() {
            parts.push(format!(
                "dropped host sink(s): {}",
                self.dropped_host_sinks.join(", ")
            ));
        }
        Some(parts.join("; "))
    }
}

/// Captures static invariants of a JavaScript module without executing it.
#[must_use]
pub fn snapshot(source: &str) -> Snapshot {
    let analyzed = prism::analyze_file(Path::new("verify.js"), source, |unit| {
        let mut scan = SnapshotScan {
            semantic: unit.semantic,
            in_typeof_ident: false,
            unresolved: BTreeSet::new(),
            imports: BTreeSet::new(),
            exports: BTreeSet::new(),
            cjs_exports: BTreeSet::new(),
            cjs_requires: BTreeSet::new(),
            object_prop_keys: BTreeMap::new(),
            host_sinks: BTreeMap::new(),
        };
        scan.visit_program(unit.program);
        (
            scan.unresolved,
            scan.imports,
            scan.exports,
            scan.cjs_exports,
            scan.cjs_requires,
            scan.object_prop_keys,
            scan.host_sinks,
        )
    });
    let parsed_ok = !analyzed.fatal_error && analyzed.diagnostics.is_empty();
    let (unresolved, imports, exports, cjs_exports, cjs_requires, object_prop_keys, host_sinks) =
        analyzed.value;
    Snapshot {
        parsed_ok,
        unresolved,
        imports,
        exports,
        cjs_exports,
        cjs_requires,
        object_prop_keys,
        host_sinks,
    }
}

/// Compares a baseline snapshot against a candidate rewritten snapshot.
#[must_use]
pub fn compare_snapshots(before: &Snapshot, after: &Snapshot) -> VerificationReport {
    compare_snapshots_with(before, after, false, false)
}

/// Compares snapshots for pure identifier-renaming phases (`rename.rs`),
/// additionally verifying that object-literal static property keys were preserved.
#[must_use]
pub fn compare_rename_snapshots(before: &Snapshot, after: &Snapshot) -> VerificationReport {
    compare_snapshots_with(before, after, true, false)
}

/// Drops a rewrite round's provenance justifies, split by invariant.
#[derive(Debug, Clone, Default)]
pub struct JustifiedDrops {
    //low-k
    pub host_sinks: BTreeMap<String, u32>,
    pub object_keys: BTreeMap<String, u32>,
}

impl JustifiedDrops {
    //low-k cumulative provenance across fixed-point rounds
    /// Adds another round's (or prefix's) justified drops to this accumulator.
    pub fn merge(&mut self, other: &Self) {
        for (name, count) in &other.host_sinks {
            *self.host_sinks.entry(name.clone()).or_default() += count;
        }
        for (name, count) in &other.object_keys {
            *self.object_keys.entry(name.clone()).or_default() += count;
        }
    }
}

/// Compares snapshots with optional object-key and host-sink checks.
#[must_use]
pub fn compare_snapshots_with(
    before: &Snapshot,
    after: &Snapshot,
    check_object_keys: bool,
    check_host_sinks: bool,
) -> VerificationReport {
    compare_snapshots_impl(
        before,
        after,
        check_object_keys,
        check_host_sinks,
        &JustifiedDrops::default(),
    )
}

/// Compares snapshots with host-sink checking enabled, subtracting edits whose
/// provenance explicitly justifies dropping sinks in dead/scaffold subtrees.
pub fn compare_snapshots_with_justified(
    before: &Snapshot,
    after: &Snapshot,
    check_object_keys: bool,
    justified: &JustifiedDrops,
) -> VerificationReport {
    compare_snapshots_impl(before, after, check_object_keys, true, justified)
}

fn compare_snapshots_impl(
    before: &Snapshot,
    after: &Snapshot,
    check_object_keys: bool,
    check_host_sinks: bool,
    justified: &JustifiedDrops,
) -> VerificationReport {
    let parse_broken = before.parsed_ok && !after.parsed_ok;
    let new_unresolved: Vec<String> = if before.parsed_ok && after.parsed_ok {
        after
            .unresolved
            .difference(&before.unresolved)
            .filter(|name| !crate::util::is_standard_global(name))
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    let dropped_imports: Vec<String> = if before.parsed_ok && after.parsed_ok {
        before.imports.difference(&after.imports).cloned().collect()
    } else {
        Vec::new()
    };
    let dropped_exports: Vec<String> = if before.parsed_ok && after.parsed_ok {
        before.exports.difference(&after.exports).cloned().collect()
    } else {
        Vec::new()
    };
    let dropped_cjs_exports: Vec<String> = if before.parsed_ok && after.parsed_ok {
        before
            .cjs_exports
            .difference(&after.cjs_exports)
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    let dropped_shorthand_keys: Vec<String> =
        if check_object_keys && before.parsed_ok && after.parsed_ok {
            before
                .object_prop_keys
                .iter()
                .filter_map(|(k, &before_cnt)| {
                    let allowed_drop = justified.object_keys.get(k).copied().unwrap_or(0); //low-k
                    let required = before_cnt.saturating_sub(allowed_drop); //low-k
                    let after_cnt = after.object_prop_keys.get(k).copied().unwrap_or(0);
                    (after_cnt < required).then(|| format!("{k} ({before_cnt}->{after_cnt})"))
                })
                .collect()
        } else {
            Vec::new()
        };
    let dropped_host_sinks: Vec<String> = if check_host_sinks && before.parsed_ok && after.parsed_ok
    {
        before
            .host_sinks
            .iter()
            .filter_map(|(k, &before_cnt)| {
                let allowed_drop = justified.host_sinks.get(k).copied().unwrap_or(0); //low-k
                let required = before_cnt.saturating_sub(allowed_drop);
                let after_cnt = after.host_sinks.get(k).copied().unwrap_or(0);
                (after_cnt < required)
                    .then(|| format!("{k} ({before_cnt}->{after_cnt}, allowed={allowed_drop})"))
            })
            .collect()
    } else {
        Vec::new()
    };
    let ok = !parse_broken
        && new_unresolved.is_empty()
        && dropped_imports.is_empty()
        && dropped_exports.is_empty()
        && dropped_cjs_exports.is_empty()
        && dropped_shorthand_keys.is_empty()
        && dropped_host_sinks.is_empty();
    VerificationReport {
        ok,
        parse_broken,
        new_unresolved,
        dropped_imports,
        dropped_exports,
        dropped_cjs_exports,
        dropped_shorthand_keys,
        dropped_host_sinks,
    }
}

/// Computes which host sinks and object keys each provenance-tagged normalized
/// edit is allowed to remove (or prune inside dead/replaced subtrees).
pub fn justified_drops(program: &Program<'_>, normalized_edits: &[Edit]) -> JustifiedDrops {
    //low-k
    let mut justified = JustifiedDrops::default();
    if !normalized_edits
        .iter()
        .any(|e| e.reason.may_drop_host_sinks())
    {
        return justified;
    }
    let mut sinks = collect_host_sink_spans(program);
    let mut keys = collect_object_key_spans(program);
    if sinks.is_empty() && keys.is_empty() {
        return justified;
    }
    sinks.sort_unstable_by_key(|(_, span)| (span.start, span.end));
    keys.sort_unstable_by_key(|(_, span)| (span.start, span.end));
    for edit in normalized_edits {
        if !edit.reason.may_drop_host_sinks() || edit.start >= edit.end {
            continue;
        }
        let inside_sinks = counts_inside(&sinks, edit.start, edit.end);
        let inside_keys = counts_inside(&keys, edit.start, edit.end);
        if inside_sinks.is_empty() && inside_keys.is_empty() {
            continue;
        }
        if edit.text.len() <= 8 {
            add_counts(&mut justified.host_sinks, &inside_sinks);
            add_counts(&mut justified.object_keys, &inside_keys);
            continue;
        }
        let kept = snapshot(&edit.text);
        subtract_kept(&mut justified.host_sinks, &inside_sinks, &kept.host_sinks);
        subtract_kept(
            &mut justified.object_keys,
            &inside_keys,
            &kept.object_prop_keys,
        );
    }
    justified
}

fn counts_inside(spans: &[(String, Span)], start: u32, end: u32) -> BTreeMap<&str, u32> {
    let first = spans.partition_point(|(_, span)| span.start < start);
    let mut counts: BTreeMap<&str, u32> = BTreeMap::new();
    for (name, span) in &spans[first..] {
        if span.start >= end {
            break;
        }
        if span.end <= end {
            *counts.entry(name.as_str()).or_default() += 1;
        }
    }
    counts
}

fn add_counts(target: &mut BTreeMap<String, u32>, counts: &BTreeMap<&str, u32>) {
    for (name, count) in counts {
        *target.entry((*name).to_owned()).or_default() += count;
    }
}

fn subtract_kept(
    target: &mut BTreeMap<String, u32>,
    inside: &BTreeMap<&str, u32>,
    kept: &BTreeMap<String, u32>,
) {
    for (name, before_count) in inside {
        let kept_count = kept.get(*name).copied().unwrap_or(0);
        if *before_count > kept_count {
            *target.entry((*name).to_owned()).or_default() += before_count - kept_count;
        }
    }
}

fn collect_object_key_spans(program: &Program<'_>) -> Vec<(String, Span)> {
    //low-k
    #[derive(Default)]
    struct KeySpanScan(Vec<(String, Span)>);
    impl<'a> Visit<'a> for KeySpanScan {
        fn visit_object_property(&mut self, property: &ObjectProperty<'a>) {
            if !property.computed
                && let Some(key) = crate::util::static_key(&property.key)
            {
                self.0.push((key, property.key.span()));
            }
            walk::walk_object_property(self, property);
        }
    }
    let mut scan = KeySpanScan::default();
    scan.visit_program(program);
    scan.0
}

fn collect_host_sink_spans(program: &Program<'_>) -> Vec<(String, Span)> {
    #[derive(Default)]
    struct SinkSpanScan(Vec<(String, Span)>);
    impl<'a> Visit<'a> for SinkSpanScan {
        fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
            match &call.callee {
                Expression::Identifier(id) => {
                    let name = id.name.as_str();
                    if matches!(
                        name,
                        "fetch" | "setTimeout" | "setInterval" | "queueMicrotask"
                    ) {
                        self.0.push((format!("host.{name}"), call.span));
                    }
                }
                Expression::StaticMemberExpression(member) => {
                    if let Some(sink) = extract_member_host_sink(member) {
                        self.0.push((sink, call.span));
                    }
                }
                _ => {}
            }
            walk::walk_call_expression(self, call);
        }

        fn visit_new_expression(&mut self, expr: &NewExpression<'a>) {
            if let Expression::Identifier(id) = &expr.callee
                && matches!(
                    id.name.as_str(),
                    "XMLHttpRequest" | "WebSocket" | "RTCPeerConnection" | "Worker"
                )
            {
                self.0
                    .push((format!("host.new.{}", id.name.as_str()), expr.span));
            }
            walk::walk_new_expression(self, expr);
        }
    }
    let mut scan = SinkSpanScan::default();
    scan.visit_program(program);
    scan.0
}

/// Compares raw original and recovered JavaScript sources statically.
#[must_use]
pub fn compare(original: &str, recovered: &str) -> VerificationReport {
    let before = snapshot(original);
    let after = snapshot(recovered);
    compare_snapshots(&before, &after)
}

struct SnapshotScan<'s, 'a> {
    semantic: &'s Semantic<'a>,
    in_typeof_ident: bool,
    unresolved: BTreeSet<String>,
    imports: BTreeSet<String>,
    exports: BTreeSet<String>,
    cjs_exports: BTreeSet<String>,
    cjs_requires: BTreeSet<String>,
    object_prop_keys: BTreeMap<String, u32>,
    host_sinks: BTreeMap<String, u32>,
}

impl<'a> Visit<'a> for SnapshotScan<'_, 'a> {
    fn visit_unary_expression(&mut self, unary: &UnaryExpression<'a>) {
        if unary.operator == oxc_syntax::operator::UnaryOperator::Typeof
            && matches!(&unary.argument, Expression::Identifier(_))
        {
            let prev = self.in_typeof_ident;
            self.in_typeof_ident = true;
            walk::walk_unary_expression(self, unary);
            self.in_typeof_ident = prev;
            return;
        }
        walk::walk_unary_expression(self, unary);
    }

    fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
        if !self.in_typeof_ident
            && let Some(ref_id) = id.reference_id.get()
            && self
                .semantic
                .scoping()
                .get_reference(ref_id)
                .symbol_id()
                .is_none()
        {
            self.unresolved.insert(id.name.as_str().to_owned());
        }
    }

    fn visit_assignment_expression(&mut self, assign: &AssignmentExpression<'a>) {
        if assign.operator == oxc_syntax::operator::AssignmentOperator::Assign
            && let AssignmentTarget::StaticMemberExpression(member) = &assign.left
        {
            if let Expression::Identifier(obj) = &member.object {
                if obj.name.as_str() == "module" && member.property.name.as_str() == "exports" {
                    self.cjs_exports.insert("default".to_owned());
                } else if obj.name.as_str() == "exports" {
                    self.cjs_exports
                        .insert(member.property.name.as_str().to_owned());
                }
            } else if let Expression::StaticMemberExpression(inner) = &member.object
                && let Expression::Identifier(obj) = &inner.object
                && obj.name.as_str() == "module"
                && inner.property.name.as_str() == "exports"
            {
                self.cjs_exports
                    .insert(member.property.name.as_str().to_owned());
            }
        }
        walk::walk_assignment_expression(self, assign);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        match &call.callee {
            Expression::Identifier(id) => {
                let name = id.name.as_str();
                if name == "require"
                    && let Some(Argument::StringLiteral(s)) = call.arguments.first()
                    && let Some(spec) = s.value.as_str()
                {
                    self.cjs_requires.insert(spec.to_owned());
                } else if matches!(
                    name,
                    "fetch" | "setTimeout" | "setInterval" | "queueMicrotask"
                ) {
                    *self.host_sinks.entry(format!("host.{name}")).or_default() += 1;
                }
            }
            Expression::StaticMemberExpression(member) => {
                if let Some(sink) = extract_member_host_sink(member) {
                    *self.host_sinks.entry(sink).or_default() += 1;
                }
            }
            _ => {}
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_new_expression(&mut self, expr: &NewExpression<'a>) {
        if let Expression::Identifier(id) = &expr.callee
            && matches!(
                id.name.as_str(),
                "XMLHttpRequest" | "WebSocket" | "RTCPeerConnection" | "Worker"
            )
        {
            *self
                .host_sinks
                .entry(format!("host.new.{}", id.name.as_str()))
                .or_default() += 1;
        }
        walk::walk_new_expression(self, expr);
    }

    fn visit_object_property(&mut self, prop: &ObjectProperty<'a>) {
        if !prop.computed
            && let Some(key) = crate::util::static_key(&prop.key)
        {
            *self.object_prop_keys.entry(key).or_default() += 1;
        }
        walk::walk_object_property(self, prop);
    }

    fn visit_import_declaration(&mut self, decl: &ImportDeclaration<'a>) {
        if let Some(spec) = decl.source.value.as_str() {
            self.imports.insert(spec.to_owned());
        }
        walk::walk_import_declaration(self, decl);
    }

    fn visit_export_declaration(&mut self, decl: &ExportDeclaration<'a>) {
        let mut collector = ExportBindingCollector {
            out: &mut self.exports,
        };
        walk::walk_export_declaration(&mut collector, decl);
        walk::walk_export_declaration(self, decl);
    }

    fn visit_export_named_declaration(&mut self, decl: &ExportNamedDeclaration<'a>) {
        for spec in &decl.specifiers {
            self.exports
                .insert(spec.exported.name().as_str().to_owned());
        }
        walk::walk_export_named_declaration(self, decl);
    }

    fn visit_export_default_declaration(&mut self, decl: &ExportDefaultDeclaration<'a>) {
        self.exports.insert("default".to_owned());
        walk::walk_export_default_declaration(self, decl);
    }

    fn visit_export_all_declaration(&mut self, decl: &ExportAllDeclaration<'a>) {
        if let Some(spec) = decl.source.value.as_str() {
            self.exports.insert(format!("*:{spec}"));
        }
        walk::walk_export_all_declaration(self, decl);
    }
}

fn extract_member_host_sink(member: &StaticMemberExpression<'_>) -> Option<String> {
    let prop = member.property.name.as_str();
    match &member.object {
        Expression::Identifier(obj) => match obj.name.as_str() {
            "localStorage" | "sessionStorage" | "document" => {
                Some(format!("host.{}.{prop}", obj.name.as_str()))
            }
            _ => None,
        },
        Expression::StaticMemberExpression(parent) => match &parent.object {
            Expression::Identifier(root) => {
                match (root.name.as_str(), parent.property.name.as_str()) {
                    ("crypto", "subtle") => Some(format!("host.crypto.subtle.{prop}")),
                    ("chrome" | "browser", ns) => Some(format!("host.webext.{ns}.{prop}")),
                    _ => None,
                }
            }
            Expression::StaticMemberExpression(grand) => {
                if let Expression::Identifier(root) = &grand.object
                    && matches!(root.name.as_str(), "chrome" | "browser")
                {
                    Some(format!(
                        "host.webext.{}.{}.{prop}",
                        grand.property.name.as_str(),
                        parent.property.name.as_str()
                    ))
                } else {
                    None
                }
            }
            _ => None,
        },
        _ => None,
    }
}

/// Collects top-level binding identifiers declared inside an `export ...`
/// statement without descending into function/class/block bodies.
struct ExportBindingCollector<'b> {
    out: &'b mut BTreeSet<String>,
}

impl<'a> Visit<'a> for ExportBindingCollector<'_> {
    fn visit_binding_identifier(&mut self, id: &BindingIdentifier<'a>) {
        self.out.insert(id.name.as_str().to_owned());
    }

    fn visit_function_body(&mut self, _body: &FunctionBody<'a>) {}

    fn visit_formal_parameters(&mut self, _params: &FormalParameters<'a>) {}

    fn visit_block_statement(&mut self, _block: &BlockStatement<'a>) {}

    fn visit_class_body(&mut self, _body: &ClassBody<'a>) {}

    fn visit_expression(&mut self, _expr: &Expression<'a>) {}
}
