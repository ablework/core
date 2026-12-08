//! Deterministic, scope-safe, evidence-based local identifier renaming.
//!
//! Minifiers collapse local variables and parameters to 1–2 letter names
//! (`e`, `t`, `n`, `r`, `i`, `a`, `o`, `s`) and obfuscators generate `_0x...`
//! identifiers. When a local binding has unambiguous structural or API usage
//! evidence (such as `catch (e)` → `err`, `new TextEncoder()` → `encoder`,
//! `const n = r.hostname` → `hostname`, or `.addEventListener(...)` → `el`),
//! this pass renames the binding and all of its resolved references via
//! `oxc_semantic` `SymbolId`s without changing semantics or touching root/global
//! or exported bindings.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::{ScopeId, Semantic, SymbolId};
use oxc_span::Span;

use crate::edits::{Edit, SpanMap};
use crate::extract::sourcemap::{SourceMapInfo, byte_offset_to_line_col, compute_line_starts};
use crate::profiles::{ProfileSet, UsageKind};
use crate::transform::Stats;
use crate::util::strip_parens;
use prism::SyntaxUnit;

/// Optional decoded source-map context mapped back through `chain` to the
/// original pre-transform source coordinates.
pub(crate) struct SourceMapContext<'a> {
    pub(crate) map: &'a SourceMapInfo,
    pub(crate) orig_source: &'a str,
    pub(crate) chain: &'a [SpanMap],
    pub(crate) bundle_offset: u32,
    pub(crate) code_prefix: u32,
}

/// Renames minified local variables and parameters when deterministic usage,
/// initializer, or source-map VLQ evidence gives a clear, collision-free name.
pub fn run(
    unit: &SyntaxUnit<'_, '_>,
    edits: &mut Vec<Edit>,
    stats: &mut Stats,
    profiles: ProfileSet,
    source_map: Option<&SourceMapContext<'_>>,
) {
    if crate::util::observes_bindings(unit.semantic) {
        //low-k
        return;
    }

    let scoping = unit.semantic.scoping();
    let root_scope = scoping.root_scope_id();

    let mut root_syms_by_name: BTreeMap<String, SymbolId> = BTreeMap::new();
    for sym in scoping.symbol_ids() {
        if scoping.symbol_scope_id(sym) == root_scope {
            root_syms_by_name.insert(scoping.symbol_name(sym).to_owned(), sym);
        }
    }

    let mut collector = Collector {
        semantic: unit.semantic,
        profiles,
        root_syms_by_name,
        decl_spans: BTreeMap::new(),
        shorthand_collapse: BTreeMap::new(),
        export_aliases: BTreeMap::new(),
        func_params: BTreeMap::new(),
        call_arg_names: BTreeMap::new(),
        ref_spans: BTreeMap::new(),
        skip_syms: BTreeSet::new(),
        unresolved_names: BTreeSet::new(),
        evidence: BTreeMap::new(),
    };
    collector.visit_program(unit.program);

    // Highest-confidence evidence: restore original author names from an
    // attached or inline Source Map v3 via Base64-VLQ coordinate lookup,
    // mapping each declaration span back through `chain` to original offsets.
    if let Some(sm_ctx) = source_map
        && sm_ctx.map.decoded_mappings > 0
    {
        let line_starts = compute_line_starts(sm_ctx.orig_source);
        for (&sym, spans) in &collector.decl_spans {
            if collector.skip_syms.contains(&sym) {
                continue;
            }
            let current_name = scoping.symbol_name(sym);
            if !is_minified_name(current_name) {
                continue;
            }
            for &decl_span in spans {
                let mut orig_span = decl_span;
                for m in sm_ctx.chain.iter().rev() {
                    orig_span = m.inverse_span(orig_span);
                }
                let mapped_offset = sm_ctx
                    .bundle_offset
                    .saturating_add(orig_span.start.saturating_sub(sm_ctx.code_prefix));
                let (line, col) =
                    byte_offset_to_line_col(sm_ctx.orig_source, &line_starts, mapped_offset);
                if let Some(orig_name) = sm_ctx.map.lookup_name(line, col)
                    && orig_name != current_name
                    && crate::util::is_identifier_name(orig_name)
                    && !is_reserved_or_global(orig_name)
                {
                    let ev = collector.evidence.entry(sym).or_default();
                    ev.sourcemap_hint = Some(orig_name.to_owned());
                    break;
                }
            }
        }
    }

    // Propagate consistent descriptive call-site argument names to minified
    // parameters of local helper functions when every call site agrees.
    for (func_sym, params) in &collector.func_params {
        for (idx, param_sym_opt) in params.iter().enumerate() {
            let Some(param_sym) = param_sym_opt else {
                continue;
            };
            let Some(names) = collector.call_arg_names.get(&(*func_sym, idx)) else {
                continue;
            };
            if names.len() == 1
                && let Some(Some(arg_name)) = names.iter().next()
            {
                let ev = collector.evidence.entry(*param_sym).or_default();
                if ev.call_arg_hint.is_none() {
                    ev.call_arg_hint = Some(arg_name.clone());
                }
            }
        }
    }

    // Build scope hierarchy and occupied binding names per scope so renames
    // can reuse clean names across sibling functions while guaranteeing zero
    // shadowing or capture in any ancestor/descendant scope.
    let mut scope_names: BTreeMap<ScopeId, BTreeSet<String>> = BTreeMap::new();
    let mut scope_children: BTreeMap<ScopeId, BTreeSet<ScopeId>> = BTreeMap::new();
    for sym in scoping.symbol_ids() {
        let scope = scoping.symbol_scope_id(sym);
        scope_names
            .entry(scope)
            .or_default()
            .insert(scoping.symbol_name(sym).to_owned());
        let mut cur = scope;
        while let Some(parent) = scoping.scope_parent_id(cur) {
            let inserted = scope_children.entry(parent).or_default().insert(cur);
            if !inserted {
                break;
            }
            cur = parent;
        }
    }

    // Iterate symbols in deterministic order.
    let syms: Vec<SymbolId> = collector.decl_spans.keys().copied().collect();
    for sym in syms {
        if collector.skip_syms.contains(&sym) {
            continue;
        }
        let decl_scope = scoping.symbol_scope_id(sym);
        let export_alias = collector.export_aliases.get(&sym).cloned();
        if decl_scope == root_scope && export_alias.is_none() {
            continue;
        }
        let orig_name = scoping.symbol_name(sym);
        if !is_minified_name(orig_name) {
            continue;
        }
        let (chosen, collapse_export) = if let Some((alias_name, spec_span)) = export_alias {
            if !is_name_free(
                &alias_name,
                decl_scope,
                scoping,
                &scope_names,
                &scope_children,
                &collector.unresolved_names,
            ) {
                continue;
            }
            (alias_name, Some(spec_span))
        } else {
            let Some(ev) = collector.evidence.get(&sym) else {
                continue;
            };
            let Some(base_name) = ev.best_name(orig_name) else {
                continue;
            };
            if base_name == orig_name {
                continue;
            }
            let Some(chosen) = choose_available_name(
                &base_name,
                decl_scope,
                scoping,
                &scope_names,
                &scope_children,
                &collector.unresolved_names,
            ) else {
                continue;
            };
            (chosen, None)
        };

        scope_names
            .entry(decl_scope)
            .or_default()
            .insert(chosen.clone());

        if let Some(spec_span) = collapse_export {
            edits.push(Edit::new(spec_span.start, spec_span.end, chosen.clone()));
        }

        if let Some(decls) = collector.decl_spans.get(&sym) {
            for &span in decls {
                if let Some((key_start, key_name)) =
                    collector.shorthand_collapse.get(&(span.start, span.end))
                    && chosen == *key_name
                {
                    edits.push(Edit::new(*key_start, span.end, chosen.clone()));
                } else {
                    edits.push(Edit::new(span.start, span.end, chosen.clone()));
                }
            }
        }
        if let Some(refs) = collector.ref_spans.get(&sym) {
            for (&(start, end), &is_shorthand) in refs {
                let replacement = if is_shorthand {
                    format!("{orig_name}: {chosen}")
                } else {
                    chosen.clone()
                };
                edits.push(Edit::new(start, end, replacement));
            }
        }
        stats.constants += 1;
    }
}

fn is_minified_name(name: &str) -> bool {
    if name == "arguments" {
        return false;
    }
    if name.len() <= 2
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
    {
        return !matches!(
            name,
            "el" | "id" | "fn" | "cb" | "db" | "fs" | "os" | "ui" | "ok" | "gl"
        );
    }
    is_hex_obfuscator_name(name)
}

fn is_hex_obfuscator_name(name: &str) -> bool {
    let rest = name
        .strip_prefix("_0x")
        .or_else(|| name.strip_prefix("$0x"))
        .unwrap_or("");
    rest.len() >= 4 && rest.bytes().all(|b| b.is_ascii_hexdigit())
}

fn choose_available_name(
    base: &str,
    decl_scope: ScopeId,
    scoping: &oxc_semantic::Scoping,
    scope_names: &BTreeMap<ScopeId, BTreeSet<String>>,
    scope_children: &BTreeMap<ScopeId, BTreeSet<ScopeId>>,
    unresolved: &BTreeSet<String>,
) -> Option<String> {
    if base == "i" {
        for cand in ["i", "j", "k", "idx"] {
            if is_name_free(
                cand,
                decl_scope,
                scoping,
                scope_names,
                scope_children,
                unresolved,
            ) {
                return Some(cand.to_owned());
            }
        }
        for suffix in 2..=9 {
            let candidate = format!("idx{suffix}");
            if is_name_free(
                &candidate,
                decl_scope,
                scoping,
                scope_names,
                scope_children,
                unresolved,
            ) {
                return Some(candidate);
            }
        }
        return None;
    }
    if is_name_free(
        base,
        decl_scope,
        scoping,
        scope_names,
        scope_children,
        unresolved,
    ) {
        return Some(base.to_owned());
    }
    for suffix in 2..=9 {
        let candidate = format!("{base}{suffix}");
        if is_name_free(
            &candidate,
            decl_scope,
            scoping,
            scope_names,
            scope_children,
            unresolved,
        ) {
            return Some(candidate);
        }
    }
    None
}

fn is_name_free(
    candidate: &str,
    decl_scope: ScopeId,
    scoping: &oxc_semantic::Scoping,
    scope_names: &BTreeMap<ScopeId, BTreeSet<String>>,
    scope_children: &BTreeMap<ScopeId, BTreeSet<ScopeId>>,
    unresolved: &BTreeSet<String>,
) -> bool {
    if is_reserved_or_global(candidate) || unresolved.contains(candidate) {
        return false;
    }
    // Check decl_scope and every ancestor scope.
    let mut cur = Some(decl_scope);
    while let Some(scope) = cur {
        if scope_names
            .get(&scope)
            .is_some_and(|names| names.contains(candidate))
        {
            return false;
        }
        cur = scoping.scope_parent_id(scope);
    }
    // Check every descendant scope of decl_scope.
    let mut queue = VecDeque::new();
    if let Some(children) = scope_children.get(&decl_scope) {
        queue.extend(children.iter().copied());
    }
    while let Some(child) = queue.pop_front() {
        if scope_names
            .get(&child)
            .is_some_and(|names| names.contains(candidate))
        {
            return false;
        }
        if let Some(grand) = scope_children.get(&child) {
            queue.extend(grand.iter().copied());
        }
    }
    true
}

#[derive(Default)]
struct Evidence {
    sourcemap_hint: Option<String>,
    is_catch_param: bool,
    is_loop_index: bool,
    init_hint: Option<String>,
    call_arg_hint: Option<String>,
    init_is_array: bool,
    dom_hits: u32,
    ctx_hits: u32,
    event_hits: u32,
    res_hits: u32,
    date_hits: u32,
    regex_hits: u32,
    url_hits: u32,
    str_hits: u32,
    arr_hits: u32,
    promise_hits: u32,
    map_get_has: bool,
    map_set: bool,
}

impl Evidence {
    fn best_name(&self, orig_name: &str) -> Option<String> {
        if let Some(hint) = &self.sourcemap_hint {
            return Some(hint.clone());
        }
        if self.is_catch_param {
            return Some("err".to_owned());
        }
        if let Some(hint) = &self.init_hint {
            return Some(hint.clone());
        }
        if self.ctx_hits >= 1 {
            return Some("ctx".to_owned());
        }
        if self.event_hits >= 1 {
            return Some("event".to_owned());
        }
        if self.dom_hits >= 1 {
            return Some("el".to_owned());
        }
        if self.date_hits >= 1 {
            return Some("date".to_owned());
        }
        if self.url_hits >= 1 {
            return Some("url".to_owned());
        }
        if self.res_hits >= 1 {
            return Some("res".to_owned());
        }
        if self.regex_hits >= 1 {
            return Some("regex".to_owned());
        }
        if self.map_get_has && self.map_set {
            return Some("map".to_owned());
        }
        if self.promise_hits >= 1 {
            return Some("promise".to_owned());
        }
        if self.str_hits >= 1 && self.arr_hits == 0 {
            return Some("str".to_owned());
        }
        if (self.init_is_array || self.arr_hits >= 1) && self.str_hits == 0 {
            return Some("arr".to_owned());
        }
        if let Some(hint) = &self.call_arg_hint {
            return Some(hint.clone());
        }
        if self.is_loop_index && orig_name.len() == 1 && !matches!(orig_name, "i" | "j" | "k") {
            return Some("i".to_owned());
        }
        None
    }
}

struct Collector<'a, 'ast> {
    semantic: &'a Semantic<'ast>,
    profiles: ProfileSet,
    root_syms_by_name: BTreeMap<String, SymbolId>,
    decl_spans: BTreeMap<SymbolId, Vec<Span>>,
    /// `(decl_start, decl_end) -> (prop_key_start, key_name)` for collapsing
    /// `{ fooBar: n }` → `{ fooBar }` when `n` is renamed to `fooBar`.
    shorthand_collapse: BTreeMap<(u32, u32), (u32, String)>,
    /// Root-scope minified symbols exported under a descriptive alias
    /// (`export { c as AnnouncementList }` → rename `c` to `AnnouncementList`).
    export_aliases: BTreeMap<SymbolId, (String, Span)>,
    /// Local function declarations mapped to their positional parameter symbols.
    func_params: BTreeMap<SymbolId, Vec<Option<SymbolId>>>,
    /// `(func_sym, param_idx) -> set of passed argument identifier names` (`None` if non-ident/non-descriptive).
    call_arg_names: BTreeMap<(SymbolId, usize), BTreeSet<Option<String>>>,
    /// `symbol -> ((start, end) -> is_shorthand_object_prop)`
    ref_spans: BTreeMap<SymbolId, BTreeMap<(u32, u32), bool>>,
    skip_syms: BTreeSet<SymbolId>,
    unresolved_names: BTreeSet<String>,
    evidence: BTreeMap<SymbolId, Evidence>,
}

impl Collector<'_, '_> {
    fn resolve_ref(&self, id: &IdentifierReference<'_>) -> Option<SymbolId> {
        let ref_id = id.reference_id.get()?;
        self.semantic.scoping().get_reference(ref_id).symbol_id()
    }

    fn record_ref(&mut self, id: &IdentifierReference<'_>, is_shorthand: bool) {
        if let Some(sym) = self.resolve_ref(id) {
            let entry = self
                .ref_spans
                .entry(sym)
                .or_default()
                .entry((id.span.start, id.span.end))
                .or_insert(false);
            if is_shorthand {
                *entry = true;
            }
        } else {
            self.unresolved_names.insert(id.name.as_str().to_owned());
        }
    }

    fn record_init_expr(&mut self, sym: SymbolId, expr: &Expression<'_>) {
        let ev = self.evidence.entry(sym).or_default();
        if ev.init_hint.is_none()
            && let Some(hint) = infer_expr_name(expr, self.profiles)
        {
            ev.init_hint = Some(hint);
        }
        if matches!(strip_parens(expr), Expression::ArrayExpression(_)) {
            ev.init_is_array = true;
        }
    }

    fn record_member_usage(&mut self, sym: SymbolId, prop: &str) {
        let Some(kind) = self.profiles.classify_member_usage(prop) else {
            return;
        };
        let ev = self.evidence.entry(sym).or_default();
        match kind {
            UsageKind::Dom => ev.dom_hits += 1,
            UsageKind::Canvas2d => ev.ctx_hits += 1,
            UsageKind::Event => ev.event_hits += 1,
            UsageKind::Response => ev.res_hits += 1,
            UsageKind::Date => ev.date_hits += 1,
            UsageKind::RegExp => ev.regex_hits += 1,
            UsageKind::Url => ev.url_hits += 1,
            UsageKind::String => ev.str_hits += 1,
            UsageKind::Array => ev.arr_hits += 1,
            UsageKind::Promise => ev.promise_hits += 1,
            UsageKind::MapGetHas => ev.map_get_has = true,
            UsageKind::MapSet => ev.map_set = true,
        }
    }
}

impl<'a> Visit<'a> for Collector<'_, 'a> {
    fn visit_binding_identifier(&mut self, id: &BindingIdentifier<'a>) {
        if let Some(sym) = id.symbol_id.get() {
            self.decl_spans.entry(sym).or_default().push(id.span);
        }
        walk::walk_binding_identifier(self, id);
    }

    fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
        self.record_ref(id, false);
        walk::walk_identifier_reference(self, id);
    }

    fn visit_binding_property(&mut self, prop: &BindingProperty<'a>) {
        let ident = match &prop.value {
            BindingPattern::BindingIdentifier(id) => Some(id),
            BindingPattern::AssignmentPattern(ap) => match &ap.left {
                BindingPattern::BindingIdentifier(id) => Some(id),
                _ => None,
            },
            _ => None,
        };
        if prop.shorthand {
            if let Some(id) = ident
                && let Some(sym) = id.symbol_id.get()
            {
                self.skip_syms.insert(sym);
            }
        } else if !prop.computed
            && let PropertyKey::StaticIdentifier(key_id) = &prop.key
            && let Some(id) = ident
            && let Some(sym) = id.symbol_id.get()
        {
            let key_name = key_id.name.as_str();
            if is_descriptive_binding_key(key_name) {
                let ev = self.evidence.entry(sym).or_default();
                if ev.init_hint.is_none() {
                    ev.init_hint = Some(key_name.to_owned());
                }
                self.shorthand_collapse.insert(
                    (id.span.start, id.span.end),
                    (key_id.span.start, key_name.to_owned()),
                );
            }
        }
        walk::walk_binding_property(self, prop);
    }

    fn visit_for_statement(&mut self, stmt: &ForStatement<'a>) {
        if let Some(ForStatementInit::VariableDeclaration(decl)) = &stmt.init
            && decl.declarations.len() == 1
            && let BindingPattern::BindingIdentifier(id) = &decl.declarations[0].id
            && let Some(sym) = id.symbol_id.get()
            && decl.declarations[0].init.as_ref().is_some_and(|init| {
                matches!(strip_parens(init), Expression::NumericLiteral(n) if n.value == 0.0)
            })
            && stmt.update.as_ref().is_some_and(|upd| {
                matches!(
                    strip_parens(upd),
                    Expression::UpdateExpression(u)
                        if matches!(
                            &u.argument,
                            SimpleAssignmentTarget::AssignmentTargetIdentifier(target)
                                if self.resolve_ref(target) == Some(sym)
                        )
                )
            })
        {
            self.evidence.entry(sym).or_default().is_loop_index = true;
        }
        walk::walk_for_statement(self, stmt);
    }

    fn visit_assignment_target_property_identifier(
        &mut self,
        prop: &AssignmentTargetPropertyIdentifier<'a>,
    ) {
        if let Some(sym) = self.resolve_ref(&prop.binding) {
            self.skip_syms.insert(sym);
        }
        walk::walk_assignment_target_property_identifier(self, prop);
    }

    fn visit_object_property(&mut self, prop: &ObjectProperty<'a>) {
        if prop.shorthand
            && let Expression::Identifier(id) = &prop.value
        {
            self.record_ref(id, true);
        }
        walk::walk_object_property(self, prop);
    }

    fn visit_catch_parameter(&mut self, param: &CatchParameter<'a>) {
        if let BindingPattern::BindingIdentifier(id) = &param.pattern
            && let Some(sym) = id.symbol_id.get()
        {
            self.evidence.entry(sym).or_default().is_catch_param = true;
        }
        walk::walk_catch_parameter(self, param);
    }

    fn visit_export_named_declaration(&mut self, decl: &ExportNamedDeclaration<'a>) {
        // Count how many times each local name is exported so we only collapse
        // a 1-to-1 alias `export { c as AnnouncementList }`.
        let mut local_counts: BTreeMap<&str, usize> = BTreeMap::new();
        for spec in &decl.specifiers {
            *local_counts.entry(spec.local.name().as_str()).or_default() += 1;
        }
        for spec in &decl.specifiers {
            let local_name = spec.local.name().as_str();
            let exported_name = spec.exported.name().as_str();
            if local_name != exported_name
                && local_counts.get(local_name) == Some(&1)
                && is_minified_name(local_name)
                && is_descriptive_export_alias(exported_name)
                && let Some(&sym) = self.root_syms_by_name.get(local_name)
            {
                self.export_aliases
                    .insert(sym, (exported_name.to_owned(), spec.span));
            }
        }
        walk::walk_export_named_declaration(self, decl);
    }

    fn visit_function(&mut self, func: &Function<'a>, flags: oxc_syntax::scope::ScopeFlags) {
        if func.r#type == FunctionType::FunctionDeclaration
            && let Some(id) = &func.id
            && let Some(sym) = id.symbol_id.get()
            && self.semantic.scoping().symbol_scope_id(sym)
                != self.semantic.scoping().root_scope_id()
            && func.params.rest.is_none()
        {
            let params: Vec<Option<SymbolId>> = func
                .params
                .items
                .iter()
                .map(|p| match &p.pattern {
                    BindingPattern::BindingIdentifier(pid) => pid.symbol_id.get(),
                    BindingPattern::AssignmentPattern(ap) => match &ap.left {
                        BindingPattern::BindingIdentifier(pid) => pid.symbol_id.get(),
                        _ => None,
                    },
                    _ => None,
                })
                .collect();
            self.func_params.insert(sym, params);
        }
        walk::walk_function(self, func, flags);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if let Expression::Identifier(callee) = strip_parens(&call.callee)
            && let Some(func_sym) = self.resolve_ref(callee)
        {
            for (idx, arg) in call.arguments.iter().enumerate() {
                let name = match arg.as_expression().map(strip_parens) {
                    Some(Expression::Identifier(arg_id)) if self.resolve_ref(arg_id).is_some() => {
                        let s = arg_id.name.as_str();
                        if !is_minified_name(s) && is_descriptive_binding_key(s) {
                            Some(s.to_owned())
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                self.call_arg_names
                    .entry((func_sym, idx))
                    .or_default()
                    .insert(name);
            }
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_variable_declarator(&mut self, decl: &VariableDeclarator<'a>) {
        match &decl.id {
            BindingPattern::BindingIdentifier(id) => {
                if let Some(sym) = id.symbol_id.get()
                    && let Some(init) = &decl.init
                {
                    self.record_init_expr(sym, init);
                }
            }
            BindingPattern::ArrayPattern(pat) if pat.rest.is_none() && pat.elements.len() == 2 => {
                if let Some(init) = &decl.init
                    && let Some((first_name, second_name)) =
                        infer_destructured_pair(init, self.profiles)
                    && let (
                        Some(BindingPattern::BindingIdentifier(first_id)),
                        Some(BindingPattern::BindingIdentifier(second_id)),
                    ) = (&pat.elements[0], &pat.elements[1])
                {
                    if let Some(sym) = first_id.symbol_id.get() {
                        let ev = self.evidence.entry(sym).or_default();
                        if ev.init_hint.is_none() {
                            ev.init_hint = Some(first_name.to_owned());
                        }
                    }
                    if let Some(sym) = second_id.symbol_id.get() {
                        let ev = self.evidence.entry(sym).or_default();
                        if ev.init_hint.is_none() {
                            ev.init_hint = Some(second_name.to_owned());
                        }
                    }
                }
            }
            _ => {}
        }
        walk::walk_variable_declarator(self, decl);
    }

    fn visit_assignment_expression(&mut self, assign: &AssignmentExpression<'a>) {
        if assign.operator == oxc_syntax::operator::AssignmentOperator::Assign
            && let AssignmentTarget::AssignmentTargetIdentifier(id) = &assign.left
            && let Some(sym) = self.resolve_ref(id)
        {
            self.record_init_expr(sym, &assign.right);
        }
        walk::walk_assignment_expression(self, assign);
    }

    fn visit_static_member_expression(&mut self, member: &StaticMemberExpression<'a>) {
        if let Expression::Identifier(obj) = strip_parens(&member.object)
            && let Some(sym) = self.resolve_ref(obj)
        {
            self.record_member_usage(sym, member.property.name.as_str());
        }
        walk::walk_static_member_expression(self, member);
    }
}

fn infer_expr_name(expr: &Expression<'_>, profiles: ProfileSet) -> Option<String> {
    let inner = match strip_parens(expr) {
        Expression::AwaitExpression(await_expr) => strip_parens(&await_expr.argument),
        other => other,
    };
    match inner {
        Expression::RegExpLiteral(_) => Some("regex".to_owned()),
        Expression::Identifier(id) => profiles
            .infer_global_alias_name(id.name.as_str())
            .map(str::to_owned),
        Expression::NewExpression(new_expr) => {
            let ctor_name = match strip_parens(&new_expr.callee) {
                Expression::Identifier(callee) => callee.name.as_str(),
                Expression::StaticMemberExpression(m) => m.property.name.as_str(),
                _ => return None,
            };
            profiles.infer_ctor_name(ctor_name).map(str::to_owned)
        }
        Expression::CallExpression(call) => infer_call_name(call, profiles),
        Expression::StaticMemberExpression(member) => {
            let prop = member.property.name.as_str();
            if prop == "length" {
                return Some("len".to_owned());
            }
            if let Expression::StaticMemberExpression(parent) = strip_parens(&member.object)
                && let Some(alias) =
                    profiles.infer_static_member_alias(parent.property.name.as_str(), prop)
            {
                return Some(alias.to_owned());
            }
            if let Some(builtin_alias) = profiles.infer_builtin_alias_name(prop) {
                return Some(builtin_alias.to_owned());
            }
            if is_descriptive_prop_name(prop) {
                return Some(prop.to_owned());
            }
            None
        }
        _ => None,
    }
}

fn unwrap_indirect_callee<'a>(expr: &'a Expression<'a>) -> &'a Expression<'a> {
    let inner = strip_parens(expr);
    if let Expression::SequenceExpression(seq) = inner
        && seq.expressions.len() == 2
        && matches!(
            strip_parens(&seq.expressions[0]),
            Expression::NumericLiteral(n) if n.value == 0.0
        )
    {
        return strip_parens(&seq.expressions[1]);
    }
    inner
}

fn infer_call_name(call: &CallExpression<'_>, profiles: ProfileSet) -> Option<String> {
    match unwrap_indirect_callee(&call.callee) {
        Expression::Identifier(id) => profiles
            .infer_ident_call_name(id.name.as_str())
            .map(str::to_owned),
        Expression::StaticMemberExpression(member) => {
            let owner = match strip_parens(&member.object) {
                Expression::Identifier(obj) => Some(obj.name.as_str()),
                Expression::StaticMemberExpression(parent) => Some(parent.property.name.as_str()),
                _ => None,
            };
            profiles
                .infer_member_call_name(owner, member.property.name.as_str(), call)
                .map(str::to_owned)
        }
        _ => None,
    }
}

fn infer_destructured_pair(
    expr: &Expression<'_>,
    profiles: ProfileSet,
) -> Option<(&'static str, &'static str)> {
    let Expression::CallExpression(call) = strip_parens(expr) else {
        return None;
    };
    let callee_name = match unwrap_indirect_callee(&call.callee) {
        Expression::Identifier(id) => id.name.as_str(),
        Expression::StaticMemberExpression(m) => m.property.name.as_str(),
        _ => return None,
    };
    profiles.infer_destructured_pair(callee_name)
}

fn is_descriptive_export_alias(name: &str) -> bool {
    if !(3..=48).contains(&name.len()) {
        return false;
    }
    let bytes = name.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return false;
    }
    !is_reserved_or_global(name)
}

fn is_descriptive_binding_key(prop: &str) -> bool {
    if !(3..=32).contains(&prop.len()) {
        return false;
    }
    let bytes = prop.as_bytes();
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return false;
    }
    if is_reserved_or_global(prop) {
        return false;
    }
    !matches!(
        prop,
        "prototype" | "constructor" | "default" | "valueOf" | "toString" | "exports"
    )
}

fn is_descriptive_prop_name(prop: &str) -> bool {
    if !(3..=24).contains(&prop.len()) {
        return false;
    }
    let bytes = prop.as_bytes();
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return false;
    }
    if is_reserved_or_global(prop) {
        return false;
    }
    !matches!(
        prop,
        "prototype"
            | "constructor"
            | "default"
            | "valueOf"
            | "toString"
            | "call"
            | "apply"
            | "bind"
            | "then"
            | "catch"
            | "finally"
            | "exports"
            | "current"
            | "value"
            | "get"
            | "set"
            | "has"
            | "key"
    )
}

fn is_reserved_or_global(name: &str) -> bool {
    crate::util::is_js_reserved_word(name) || crate::util::is_standard_global(name)
}
