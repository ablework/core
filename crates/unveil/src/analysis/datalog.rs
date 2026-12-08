//! Deterministic `ascent` Datalog whole-program static analysis over `oxc_semantic`.
//!
//! Computes transitive copy/alias propagation, alias-aware callgraph construction,
//! transitive function impurity, heap/binding mutation, escape sets, and
//! literal-argument decoder reachability via `ascent::ascent!`, collecting all
//! derived facts into deterministic `BTreeSet` sets.

use std::collections::{BTreeMap, BTreeSet};

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::{ScopeId, Semantic, SymbolId};
use oxc_syntax::operator::UnaryOperator;
use oxc_syntax::scope::ScopeFlags;
use prism::SyntaxUnit;

use crate::util::strip_parens;

ascent::ascent! {
    /// Stratified Datalog program for whole-program JavaScript static analysis.
    struct WholeProgramDatalog;

    // EDB
    relation sym_node(u32);
    relation assign(u32, u32);
    relation def_fn(u32);
    relation def_obj(u32);
    relation def_arr(u32);
    relation def_const(u32);
    relation call_site_rel(u32, u32);
    relation lit_call_callee(u32);
    relation call_arg_rel(u32, u32);
    relation prop_write(u32);
    relation reassigned(u32);
    relation reads_unres_global(u32);
    relation reads_external_sym(u32, u32);
    relation has_side_effect(u32);
    relation escapes_direct(u32);

    // IDB (Stratum 1: positive recursive closures)
    relation alias(u32, u32);
    relation calls(u32, u32);
    relation calls_trans(u32, u32);
    relation impure(u32);
    relation mutated(u32);

    alias(s, s) <-- sym_node(s);
    alias(a, b) <-- assign(a, b);
    alias(a, c) <-- alias(a, b), assign(b, c);

    calls(caller, target) <-- call_site_rel(caller, callee), alias(callee, target), def_fn(target);
    calls_trans(a, b) <-- calls(a, b);
    calls_trans(a, c) <-- calls_trans(a, b), calls(b, c);

    impure(f) <-- has_side_effect(f);
    impure(caller) <-- calls(caller, target), impure(target);

    mutated(s) <-- prop_write(s);
    mutated(s) <-- prop_write(a), alias(a, s);
    mutated(s) <-- prop_write(b), alias(s, b);
    mutated(s) <-- reassigned(s);

    // Stratum 2: calls resolving to at least one pure user function target
    relation has_pure_target(u32);
    has_pure_target(callee) <-- alias(callee, target), def_fn(target), !impure(target);

    // Stratum 3: escape closure + external read summaries
    relation escapes(u32);
    escapes(s) <-- escapes_direct(s);
    escapes(arg) <-- call_arg_rel(callee, arg), alias(callee, target), impure(target);
    escapes(arg) <-- call_arg_rel(callee, arg), !has_pure_target(callee);
    escapes(s) <-- escapes(a), alias(a, s);
    escapes(s) <-- escapes(b), alias(s, b);

    relation reads_mutated_ext(u32);
    relation reads_non_const_ext(u32);
    reads_mutated_ext(f) <-- reads_external_sym(f, ext), mutated(ext);
    reads_non_const_ext(f) <--
        reads_external_sym(f, ext),
        !def_arr(ext),
        !def_obj(ext),
        !def_const(ext);

    // Stratum 4: final pure-function and decoder reachability sets
    relation pure_fn(u32);
    relation decoder_reachable(u32);

    pure_fn(f) <--
        def_fn(f),
        !impure(f),
        !reads_unres_global(f),
        !reads_mutated_ext(f);

    decoder_reachable(target) <--
        lit_call_callee(callee),
        alias(callee, target),
        def_fn(target),
        !impure(target),
        !reads_unres_global(target),
        !reads_mutated_ext(target),
        !reads_non_const_ext(target);
}

#[derive(Debug, Clone)]
struct CallSiteFacts {
    caller: Option<SymbolId>,
    callee: SymbolId,
    arg_syms: Vec<Option<SymbolId>>,
    literal_args_only: bool,
}

/// Whole-program Datalog analysis facts (EDB + derived IDB).
#[derive(Debug, Default)]
pub(crate) struct DatalogFacts {
    sym_names: BTreeMap<SymbolId, String>,
    fn_scopes: BTreeMap<SymbolId, ScopeId>,

    // EDB
    assign: BTreeSet<(SymbolId, SymbolId)>,
    def_fn: BTreeSet<SymbolId>,
    def_obj: BTreeSet<SymbolId>,
    def_arr: BTreeSet<SymbolId>,
    def_const: BTreeSet<SymbolId>,
    call_sites: Vec<CallSiteFacts>,
    prop_write: BTreeSet<SymbolId>,
    reassigned: BTreeSet<SymbolId>,
    reads_unres_global: BTreeSet<SymbolId>,
    reads_external_sym: BTreeSet<(SymbolId, SymbolId)>,
    has_side_effect: BTreeSet<SymbolId>,
    escapes_direct: BTreeSet<SymbolId>,

    // IDB
    alias: BTreeSet<(SymbolId, SymbolId)>,
    calls: BTreeSet<(SymbolId, SymbolId)>,
    calls_trans: BTreeSet<(SymbolId, SymbolId)>,
    impure: BTreeSet<SymbolId>,
    mutated: BTreeSet<SymbolId>,
    escapes: BTreeSet<SymbolId>,
    pure_fn: BTreeSet<SymbolId>,
    decoder_reachable: BTreeSet<SymbolId>,
}

impl DatalogFacts {
    /// Extracts EDB facts from `unit` and computes semi-naive fixed-point closure.
    pub(crate) fn analyze(unit: &SyntaxUnit<'_, '_>) -> Self {
        let mut facts = Self::default();
        let mut extractor = EdbExtractor {
            semantic: unit.semantic,
            facts: &mut facts,
            fn_stack: Vec::new(),
        };
        extractor.visit_program(unit.program);
        facts.derive_closure();
        facts
    }

    #[must_use]
    pub(crate) fn is_pure_fn(&self, sym: SymbolId) -> bool {
        self.pure_fn.contains(&sym)
    }

    #[must_use]
    pub(crate) fn is_mutated(&self, sym: SymbolId) -> bool {
        self.mutated.contains(&sym)
    }

    #[must_use]
    pub(crate) fn escapes(&self, sym: SymbolId) -> bool {
        self.escapes.contains(&sym)
    }

    #[must_use]
    pub(crate) fn aliases_of(&self, sym: SymbolId) -> BTreeSet<SymbolId> {
        self.alias
            .iter()
            .filter_map(|&(a, b)| (a == sym).then_some(b))
            .collect()
    }

    #[must_use]
    pub(crate) fn callees_of(&self, sym: SymbolId) -> BTreeSet<SymbolId> {
        self.calls
            .iter()
            .filter_map(|&(caller, callee)| (caller == sym).then_some(callee))
            .collect()
    }

    #[must_use]
    pub(crate) fn decoder_candidates(&self) -> Vec<SymbolId> {
        self.decoder_reachable.iter().copied().collect()
    }

    #[must_use]
    pub(crate) fn symbol_name(&self, sym: SymbolId) -> Option<&str> {
        self.sym_names.get(&sym).map(String::as_str)
    }

    fn derive_closure(&mut self) {
        let mut prog = WholeProgramDatalog::default();

        let sym_id = |s: SymbolId| -> u32 { u32::try_from(s.index()).unwrap_or(u32::MAX) };
        let from_id = |x: u32| -> SymbolId { SymbolId::from_usize(x as usize) };

        let mut all_syms: BTreeSet<u32> = self.sym_names.keys().map(|&s| sym_id(s)).collect();
        for &(a, b) in &self.assign {
            all_syms.insert(sym_id(a));
            all_syms.insert(sym_id(b));
        }

        prog.sym_node = all_syms.into_iter().map(|s| (s,)).collect();
        prog.assign = self
            .assign
            .iter()
            .map(|&(a, b)| (sym_id(a), sym_id(b)))
            .collect();
        prog.def_fn = self.def_fn.iter().map(|&s| (sym_id(s),)).collect();
        prog.def_obj = self.def_obj.iter().map(|&s| (sym_id(s),)).collect();
        prog.def_arr = self.def_arr.iter().map(|&s| (sym_id(s),)).collect();
        prog.def_const = self.def_const.iter().map(|&s| (sym_id(s),)).collect();
        prog.prop_write = self.prop_write.iter().map(|&s| (sym_id(s),)).collect();
        prog.reassigned = self.reassigned.iter().map(|&s| (sym_id(s),)).collect();
        prog.reads_unres_global = self
            .reads_unres_global
            .iter()
            .map(|&s| (sym_id(s),))
            .collect();
        prog.reads_external_sym = self
            .reads_external_sym
            .iter()
            .map(|&(f, ext)| (sym_id(f), sym_id(ext)))
            .collect();
        prog.has_side_effect = self.has_side_effect.iter().map(|&s| (sym_id(s),)).collect();
        prog.escapes_direct = self.escapes_direct.iter().map(|&s| (sym_id(s),)).collect();

        for site in &self.call_sites {
            let cid = sym_id(site.callee);
            if let Some(caller) = site.caller {
                prog.call_site_rel.push((sym_id(caller), cid));
            }
            if site.literal_args_only {
                prog.lit_call_callee.push((cid,));
            }
            for arg in site.arg_syms.iter().flatten() {
                prog.call_arg_rel.push((cid, sym_id(*arg)));
            }
        }

        prog.run();

        self.alias = prog
            .alias
            .into_iter()
            .map(|(a, b)| (from_id(a), from_id(b)))
            .collect();
        self.calls = prog
            .calls
            .into_iter()
            .map(|(c, t)| (from_id(c), from_id(t)))
            .collect();
        self.calls_trans = prog
            .calls_trans
            .into_iter()
            .map(|(a, b)| (from_id(a), from_id(b)))
            .collect();
        self.impure = prog.impure.into_iter().map(|(s,)| from_id(s)).collect();
        self.mutated = prog.mutated.into_iter().map(|(s,)| from_id(s)).collect();
        self.escapes = prog.escapes.into_iter().map(|(s,)| from_id(s)).collect();
        self.pure_fn = prog.pure_fn.into_iter().map(|(s,)| from_id(s)).collect();
        self.decoder_reachable = prog
            .decoder_reachable
            .into_iter()
            .map(|(s,)| from_id(s))
            .collect();
    }
}

struct EdbExtractor<'a, 'ast> {
    semantic: &'a Semantic<'ast>,
    facts: &'a mut DatalogFacts,
    fn_stack: Vec<(SymbolId, ScopeId)>,
}

impl<'a, 'ast> EdbExtractor<'a, 'ast> {
    fn current_fn(&self) -> Option<SymbolId> {
        self.fn_stack.last().map(|&(sym, _)| sym)
    }

    fn record_sym_name(&mut self, sym: SymbolId) {
        self.facts
            .sym_names
            .entry(sym)
            .or_insert_with(|| self.semantic.scoping().symbol_name(sym).to_owned());
    }

    fn resolve_ref(&mut self, id: &IdentifierReference<'_>) -> Option<SymbolId> {
        let sym = id
            .reference_id
            .get()
            .and_then(|r| self.semantic.scoping().get_reference(r).symbol_id())?;
        self.record_sym_name(sym);
        Some(sym)
    }

    fn is_sym_inside_fn(&self, fn_scope: ScopeId, sym: SymbolId) -> bool {
        let decl_scope = self.semantic.scoping().symbol_scope_id(sym);
        self.semantic
            .scoping()
            .scope_ancestors(decl_scope)
            .any(|s| s == fn_scope)
    }

    fn mark_escape_expr(&mut self, expr: &Expression<'_>) {
        if let Expression::Identifier(id) = strip_parens(expr)
            && let Some(sym) = self.resolve_ref(id)
        {
            self.facts.escapes_direct.insert(sym);
        }
    }

    fn mark_current_side_effect(&mut self) {
        if let Some(cur) = self.current_fn() {
            self.facts.has_side_effect.insert(cur);
        }
    }

    fn enter_function(
        &mut self,
        fn_sym: Option<SymbolId>,
        func: &Function<'ast>,
        flags: ScopeFlags,
    ) {
        if let Some(sym) = fn_sym
            && let Some(scope_id) = func.scope_id.get()
        {
            self.record_sym_name(sym);
            self.facts.def_fn.insert(sym);
            self.facts.fn_scopes.insert(sym, scope_id);
            if func.r#async || func.generator {
                self.facts.has_side_effect.insert(sym);
            }
            self.fn_stack.push((sym, scope_id));
            walk::walk_function(self, func, flags);
            self.fn_stack.pop();
        } else {
            walk::walk_function(self, func, flags);
        }
    }
}

impl<'a> Visit<'a> for EdbExtractor<'_, 'a> {
    fn visit_variable_declarator(&mut self, decl: &VariableDeclarator<'a>) {
        if let BindingPattern::BindingIdentifier(id) = &decl.id
            && let Some(dst_sym) = id.symbol_id.get()
        {
            self.record_sym_name(dst_sym);
            if let Some(init) = &decl.init {
                match strip_parens(init) {
                    Expression::Identifier(src_id) => {
                        if let Some(src_sym) = self.resolve_ref(src_id) {
                            self.facts.assign.insert((dst_sym, src_sym));
                        }
                    }
                    Expression::ObjectExpression(obj) => {
                        self.facts.def_obj.insert(dst_sym);
                        for p in &obj.properties {
                            if let ObjectPropertyKind::ObjectProperty(prop) = p {
                                self.mark_escape_expr(&prop.value);
                            }
                        }
                    }
                    Expression::ArrayExpression(arr) => {
                        self.facts.def_arr.insert(dst_sym);
                        for el in &arr.elements {
                            if let Some(e) = el.as_expression() {
                                self.mark_escape_expr(e);
                            }
                        }
                    }
                    Expression::FunctionExpression(f) => {
                        self.enter_function(Some(dst_sym), f, ScopeFlags::empty());
                        return;
                    }
                    Expression::ArrowFunctionExpression(arrow) => {
                        if let Some(scope_id) = arrow.scope_id.get() {
                            self.facts.def_fn.insert(dst_sym);
                            self.facts.fn_scopes.insert(dst_sym, scope_id);
                            if arrow.r#async {
                                self.facts.has_side_effect.insert(dst_sym);
                            }
                            self.fn_stack.push((dst_sym, scope_id));
                            walk::walk_arrow_function_expression(self, arrow);
                            self.fn_stack.pop();
                            return;
                        }
                    }
                    e if crate::util::is_constant(e) => {
                        self.facts.def_const.insert(dst_sym);
                    }
                    _ => {}
                }
            }
        }
        walk::walk_variable_declarator(self, decl);
    }

    fn visit_function(&mut self, func: &Function<'a>, flags: ScopeFlags) {
        let sym = func.id.as_ref().and_then(|id| id.symbol_id.get());
        self.enter_function(sym, func, flags);
    }

    fn visit_assignment_expression(&mut self, assign: &AssignmentExpression<'a>) {
        match &assign.left {
            AssignmentTarget::AssignmentTargetIdentifier(lhs) => {
                if let Some(lhs_sym) = self.resolve_ref(lhs) {
                    self.facts.reassigned.insert(lhs_sym);
                    if let Expression::Identifier(rhs_id) = strip_parens(&assign.right)
                        && let Some(rhs_sym) = self.resolve_ref(rhs_id)
                    {
                        self.facts.assign.insert((lhs_sym, rhs_sym));
                    }
                    if let Some((_, fn_scope)) = self.fn_stack.last()
                        && !self.is_sym_inside_fn(*fn_scope, lhs_sym)
                    {
                        self.mark_current_side_effect();
                    }
                } else {
                    self.mark_current_side_effect();
                }
            }
            AssignmentTarget::StaticMemberExpression(m) => {
                if let Expression::Identifier(obj_id) = strip_parens(&m.object)
                    && let Some(obj_sym) = self.resolve_ref(obj_id)
                {
                    self.facts.prop_write.insert(obj_sym);
                }
                self.mark_escape_expr(&assign.right);
                self.mark_current_side_effect();
            }
            AssignmentTarget::ComputedMemberExpression(m) => {
                if let Expression::Identifier(obj_id) = strip_parens(&m.object)
                    && let Some(obj_sym) = self.resolve_ref(obj_id)
                {
                    self.facts.prop_write.insert(obj_sym);
                }
                self.mark_escape_expr(&assign.right);
                self.mark_current_side_effect();
            }
            _ => self.mark_current_side_effect(),
        }
        walk::walk_assignment_expression(self, assign);
    }

    fn visit_update_expression(&mut self, upd: &UpdateExpression<'a>) {
        if let SimpleAssignmentTarget::AssignmentTargetIdentifier(id) = &upd.argument {
            if let Some(sym) = self.resolve_ref(id) {
                self.facts.reassigned.insert(sym);
                if let Some((_, fn_scope)) = self.fn_stack.last()
                    && !self.is_sym_inside_fn(*fn_scope, sym)
                {
                    self.mark_current_side_effect();
                }
            } else {
                self.mark_current_side_effect();
            }
        } else {
            self.mark_current_side_effect();
        }
        walk::walk_update_expression(self, upd);
    }

    fn visit_unary_expression(&mut self, unary: &UnaryExpression<'a>) {
        if unary.operator == UnaryOperator::Delete {
            self.mark_current_side_effect();
        }
        walk::walk_unary_expression(self, unary);
    }

    fn visit_throw_statement(&mut self, stmt: &ThrowStatement<'a>) {
        self.mark_escape_expr(&stmt.argument);
        self.mark_current_side_effect();
        walk::walk_throw_statement(self, stmt);
    }

    fn visit_return_statement(&mut self, stmt: &ReturnStatement<'a>) {
        if let Some(arg) = &stmt.argument {
            self.mark_escape_expr(arg);
        }
        walk::walk_return_statement(self, stmt);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        let caller = self.current_fn();
        let literal_args_only = !call.arguments.is_empty()
            && call
                .arguments
                .iter()
                .all(|a| a.as_expression().is_some_and(crate::util::is_constant));
        let mut arg_syms = Vec::with_capacity(call.arguments.len());
        for a in &call.arguments {
            let s = a.as_expression().and_then(|e| match strip_parens(e) {
                Expression::Identifier(id) => self.resolve_ref(id),
                _ => None,
            });
            arg_syms.push(s);
        }

        if let Expression::Identifier(callee_id) = strip_parens(&call.callee)
            && let Some(callee_sym) = self.resolve_ref(callee_id)
        {
            self.facts.call_sites.push(CallSiteFacts {
                caller,
                callee: callee_sym,
                arg_syms,
                literal_args_only,
            });
        } else {
            if !is_known_pure_builtin_call(call) {
                self.mark_current_side_effect();
                for s in arg_syms.into_iter().flatten() {
                    self.facts.escapes_direct.insert(s);
                }
            }
            if let Expression::StaticMemberExpression(m) = strip_parens(&call.callee)
                && matches!(
                    m.property.name.as_str(),
                    "push" | "pop" | "shift" | "unshift" | "splice" | "reverse" | "sort"
                )
                && let Expression::Identifier(obj_id) = strip_parens(&m.object)
                && let Some(obj_sym) = self.resolve_ref(obj_id)
            {
                self.facts.prop_write.insert(obj_sym);
                self.mark_current_side_effect();
            }
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_new_expression(&mut self, ne: &NewExpression<'a>) {
        self.mark_current_side_effect();
        for a in &ne.arguments {
            if let Some(e) = a.as_expression() {
                self.mark_escape_expr(e);
            }
        }
        walk::walk_new_expression(self, ne);
    }

    fn visit_export_default_declaration(&mut self, decl: &ExportDefaultDeclaration<'a>) {
        if let Some(expr) = decl.declaration.as_expression() {
            self.mark_escape_expr(expr);
        }
        walk::walk_export_default_declaration(self, decl);
    }

    fn visit_export_named_declaration(&mut self, decl: &ExportNamedDeclaration<'a>) {
        for spec in &decl.specifiers {
            if let ModuleExportName::IdentifierReference(id) = &spec.local
                && let Some(sym) = self.resolve_ref(id)
            {
                self.facts.escapes_direct.insert(sym);
            }
        }
        walk::walk_export_named_declaration(self, decl);
    }

    fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
        let Some(&(cur_fn, fn_scope)) = self.fn_stack.last() else {
            return;
        };
        if let Some(sym) = self.resolve_ref(id) {
            if !self.is_sym_inside_fn(fn_scope, sym) {
                self.facts.reads_external_sym.insert((cur_fn, sym));
            }
        } else if !is_pure_global_ref(id.name.as_str()) {
            self.facts.reads_unres_global.insert(cur_fn);
        }
    }
}

fn is_pure_global_ref(name: &str) -> bool {
    matches!(
        name,
        "undefined"
            | "NaN"
            | "Infinity"
            | "Math"
            | "Number"
            | "String"
            | "Boolean"
            | "Array"
            | "Object"
            | "parseInt"
            | "parseFloat"
            | "isNaN"
            | "isFinite"
            | "atob"
            | "btoa"
            | "decodeURIComponent"
            | "encodeURIComponent"
    )
}

fn is_known_pure_builtin_call(call: &CallExpression<'_>) -> bool {
    match strip_parens(&call.callee) {
        Expression::Identifier(id) => matches!(
            id.name.as_str(),
            "parseInt"
                | "parseFloat"
                | "isNaN"
                | "isFinite"
                | "atob"
                | "btoa"
                | "decodeURIComponent"
                | "encodeURIComponent"
        ),
        Expression::StaticMemberExpression(m) => {
            matches!(strip_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == "Math" || id.name.as_str() == "String")
        }
        _ => false,
    }
}
