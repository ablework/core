//! Sequential constant-pool, single-write hoisted-binding, 1-shot init call,
//! and state-machine init-loop propagation pass.
//!
//! Resolves:
//! - Dense literal opcode tables (`var aw = 73; ... var vy = 143;` and
//!   `switch` case test identifiers).
//! - Immutable declarations (`const/let/var x = expr;`) whose RHS evaluates
//!   purely in the bounded interpreter (including `pako.inflate`/`atob`/typed
//!   arrays/`parseInt(pool.slice(a, b), 10)` chains).
//! - Hoisted single-write bindings (`var x; ... x = rhs;` or comma sequences).
//! - Deterministic `for (arr[0] = fn0, ...; end !== s;) s = arr[s]();` init
//!   state machines whose inner assignments target single-write bindings.
//! - One-shot 0-argument initializer functions (`var EO = function() { ... };
//!   EO();`) whose sole effects populate single-write bindings.
//! - Direct `CallExpression`/`MemberExpression` reads on large resident string
//!   or immutable byte pools (`pool.slice(a, b)`, `parseInt(pool.slice(a, b), 10)`).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::{Semantic, SymbolId};
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::{AssignmentOperator, UnaryOperator};
use oxc_syntax::scope::ScopeFlags;

use crate::calls::is_allowed_global;
use crate::edits::{Edit, EditReason, overlaps_any};
use crate::eval::{Machine, Value};
use crate::transform::Stats;
use crate::util::strip_parens;
use prism::SyntaxUnit;

/// Maximum rendered literal length eligible for identifier substitution.
/// Longer values (such as inflated 58KB string pools) stay resident in the
/// evaluator so direct `.slice()`/`parseInt(pool.slice(...), 10)` calls fold
/// without duplicating the pool at every reference.
const MAX_INLINE_RENDER_LEN: usize = 512;

/// Maximum iterations allowed when simulating a `for` init state machine.
const MAX_STATE_MACHINE_STEPS: usize = 512;

/// Minimum bare-literal declarators in one statement list before treating
/// bare-literal bindings as a dense obfuscator constant table.
const DENSE_LITERAL_THRESHOLD: usize = 8;

fn debug_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("DEOBF_CONST_POOL_DEBUG").is_some())
}

pub fn run<'a, 'ast>(
    unit: &SyntaxUnit<'a, 'ast>,
    machine: &mut Machine<'a>,
    edits: &mut Vec<Edit>,
    stats: &mut Stats,
) {
    if crate::util::observes_bindings(unit.semantic) {
        //low-k
        return;
    }

    let prior_spans = crate::edits::merge_spans(edits);
    let mut meta = MetaScan::new(unit.semantic);
    meta.visit_program(unit.program);

    let mut pass = ConstPoolPass {
        source: unit.source,
        semantic: unit.semantic,
        meta,
        machine,
        prior_spans,
        known_eval_syms: HashSet::new(),
        resolved_inline: HashMap::new(),
        resident_pools: HashSet::new(),
        form2_writes: HashMap::new(),
        state_machine_for_loops: Vec::new(),
        init_call_stmts: Vec::new(),
        pending_expr_folds: Vec::new(),
        deferred_call_target_refs: HashMap::new(),
    };

    // Root bindings installed by the shared prelude and the call folder are
    // already known to the interpreter. Treat their symbols as known here too,
    // so member reads such as `table[idx]` can be folded from that state.
    let scoping = unit.semantic.scoping();
    let root_scope = scoping.root_scope_id();
    for sym in scoping.symbol_ids() {
        if scoping.symbol_scope_id(sym) == root_scope
            && pass.machine.lookup(0, scoping.symbol_name(sym)).is_some()
        {
            pass.known_eval_syms.insert(sym);
        }
    }

    pass.collect_function_ref_sets(unit.program);
    pass.process_statements(&unit.program.body, 0, 0, &HashMap::new());
    pass.emit_edits(unit.program, edits, stats);
}

#[derive(Clone, Debug)]
struct Form2Write {
    stmt_span: Span,
    in_sequence: bool,
    seq_span: Option<Span>,
    assign_span: Span,
}

#[derive(Clone, Debug)]
struct StateMachineLoop {
    for_span: Span,
    arr_sym: Option<SymbolId>,
    state_sym: Option<SymbolId>,
    setup_assigns: Vec<(Span, Span, Option<Span>)>,
    written_syms: Vec<SymbolId>,
}

#[derive(Clone, Debug)]
struct InitCallStmt {
    stmt_span: Span,
    call_span: Span,
    in_sequence: bool,
    seq_span: Option<Span>,
    fn_sym: SymbolId,
    written_syms: Vec<SymbolId>,
}

struct MetaScan<'a, 'ast> {
    semantic: &'a Semantic<'ast>,
    decl_counts: HashMap<SymbolId, usize>,
    exported_syms: HashSet<SymbolId>,
    shorthand_value_spans: HashSet<(u32, u32)>,
    write_spans: HashSet<(u32, u32)>,
    non_assign_writes: HashSet<SymbolId>,
    member_mutated_syms: HashSet<SymbolId>,
    delete_targets: HashSet<(u32, u32)>,
    switch_case_syms: HashSet<SymbolId>,
}

impl<'a, 'ast> MetaScan<'a, 'ast> {
    fn new(semantic: &'a Semantic<'ast>) -> Self {
        Self {
            semantic,
            decl_counts: HashMap::new(),
            exported_syms: HashSet::new(),
            shorthand_value_spans: HashSet::new(),
            write_spans: HashSet::new(),
            non_assign_writes: HashSet::new(),
            member_mutated_syms: HashSet::new(),
            delete_targets: HashSet::new(),
            switch_case_syms: HashSet::new(),
        }
    }

    fn resolve_ref(&self, id: &IdentifierReference<'_>) -> Option<SymbolId> {
        let ref_id = id.reference_id.get()?;
        self.semantic.scoping().get_reference(ref_id).symbol_id()
    }
}

impl<'a> Visit<'a> for MetaScan<'_, 'a> {
    fn visit_binding_identifier(&mut self, id: &BindingIdentifier<'a>) {
        if let Some(sym) = id.symbol_id.get() {
            *self.decl_counts.entry(sym).or_insert(0) += 1;
        }
    }

    fn visit_switch_case(&mut self, case: &SwitchCase<'a>) {
        if let Some(test) = &case.test
            && let Expression::Identifier(id) = strip_parens(test)
            && let Some(sym) = self.resolve_ref(id)
        {
            self.switch_case_syms.insert(sym);
        }
        walk::walk_switch_case(self, case);
    }

    fn visit_export_named_declaration(&mut self, export: &ExportNamedDeclaration<'a>) {
        for spec in &export.specifiers {
            if let ModuleExportName::IdentifierReference(id) = &spec.local
                && let Some(sym) = self.resolve_ref(id)
            {
                self.exported_syms.insert(sym);
            }
        }
        walk::walk_export_named_declaration(self, export);
    }

    fn visit_export_default_declaration(&mut self, export: &ExportDefaultDeclaration<'a>) {
        if let ExportDefaultDeclarationKind::Identifier(id) = &export.declaration
            && let Some(sym) = self.resolve_ref(id)
        {
            self.exported_syms.insert(sym);
        }
        walk::walk_export_default_declaration(self, export);
    }

    fn visit_object_property(&mut self, prop: &ObjectProperty<'a>) {
        if prop.shorthand
            && let Expression::Identifier(id) = &prop.value
        {
            self.shorthand_value_spans
                .insert((id.span.start, id.span.end));
        }
        walk::walk_object_property(self, prop);
    }

    fn visit_assignment_expression(&mut self, assign: &AssignmentExpression<'a>) {
        match &assign.left {
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                self.write_spans.insert((id.span.start, id.span.end));
                if assign.operator != AssignmentOperator::Assign
                    && let Some(sym) = self.resolve_ref(id)
                {
                    self.non_assign_writes.insert(sym);
                }
            }
            AssignmentTarget::StaticMemberExpression(m) => {
                if let Some(root) = member_root_ident(&m.object)
                    && let Some(sym) = self.resolve_ref(root)
                {
                    self.member_mutated_syms.insert(sym);
                }
            }
            AssignmentTarget::ComputedMemberExpression(m) => {
                if let Some(root) = member_root_ident(&m.object)
                    && let Some(sym) = self.resolve_ref(root)
                {
                    self.member_mutated_syms.insert(sym);
                }
            }
            _ => {}
        }
        let mut is_cjs_export = false;
        if let AssignmentTarget::StaticMemberExpression(member) = &assign.left
            && let Expression::Identifier(obj) = strip_parens(&member.object)
        {
            let oname = obj.name.as_str();
            if (oname == "module" && member.property.name.as_str() == "exports")
                || oname == "exports"
            {
                is_cjs_export = true;
            }
        }
        if is_cjs_export
            && let Expression::Identifier(rhs) = strip_parens(&assign.right)
            && let Some(sym) = self.resolve_ref(rhs)
        {
            self.exported_syms.insert(sym);
        }
        walk::walk_assignment_expression(self, assign);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if let Expression::StaticMemberExpression(m) = strip_parens(&call.callee)
            && matches!(
                m.property.name.as_str(),
                "set"
                    | "push"
                    | "pop"
                    | "shift"
                    | "unshift"
                    | "splice"
                    | "reverse"
                    | "sort"
                    | "fill"
                    | "copyWithin"
            )
            && let Some(root) = member_root_ident(&m.object)
            && let Some(sym) = self.resolve_ref(root)
        {
            self.member_mutated_syms.insert(sym);
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_update_expression(&mut self, update: &UpdateExpression<'a>) {
        if let SimpleAssignmentTarget::AssignmentTargetIdentifier(id) = &update.argument {
            self.write_spans.insert((id.span.start, id.span.end));
            if let Some(sym) = self.resolve_ref(id) {
                self.non_assign_writes.insert(sym);
            }
        }
        walk::walk_update_expression(self, update);
    }

    fn visit_unary_expression(&mut self, unary: &UnaryExpression<'a>) {
        if unary.operator == UnaryOperator::Delete
            && let Expression::Identifier(id) = strip_parens(&unary.argument)
        {
            self.delete_targets.insert((id.span.start, id.span.end));
            if let Some(sym) = self.resolve_ref(id) {
                self.non_assign_writes.insert(sym);
            }
        }
        walk::walk_unary_expression(self, unary);
    }
}

fn member_root_ident<'b, 'a>(mut expr: &'b Expression<'a>) -> Option<&'b IdentifierReference<'a>> {
    loop {
        expr = strip_parens(expr);
        match expr {
            Expression::Identifier(id) => return Some(id),
            Expression::StaticMemberExpression(m) => expr = &m.object,
            Expression::ComputedMemberExpression(m) => expr = &m.object,
            _ => return None,
        }
    }
}

struct ConstPoolPass<'a, 'ast, 'b> {
    source: &'a str,
    semantic: &'a Semantic<'ast>,
    meta: MetaScan<'a, 'ast>,
    machine: &'b mut Machine<'a>,
    prior_spans: Vec<(u32, u32)>,
    known_eval_syms: HashSet<SymbolId>,
    resolved_inline: HashMap<SymbolId, String>,
    resident_pools: HashSet<SymbolId>,
    form2_writes: HashMap<SymbolId, Form2Write>,
    state_machine_for_loops: Vec<StateMachineLoop>,
    init_call_stmts: Vec<InitCallStmt>,
    pending_expr_folds: Vec<(Span, String)>,
    deferred_call_target_refs: HashMap<Span, HashSet<SymbolId>>,
}

impl<'a, 'ast, 'b> ConstPoolPass<'a, 'ast, 'b> {
    fn write_count(&self, sym: SymbolId) -> usize {
        self.semantic
            .symbol_references(sym)
            .filter(|r| r.is_write())
            .count()
    }

    fn single_decl(&self, sym: SymbolId) -> bool {
        self.meta.decl_counts.get(&sym).copied().unwrap_or(0) == 1
            && !self.meta.exported_syms.contains(&sym)
            && !self.meta.non_assign_writes.contains(&sym)
    }

    fn collect_function_ref_sets(&mut self, program: &Program<'a>) {
        struct FnRefCollector<'p, 'a, 'ast> {
            semantic: &'p Semantic<'ast>,
            stack: Vec<(Span, HashSet<SymbolId>)>,
            out: &'p mut HashMap<Span, HashSet<SymbolId>>,
            _marker: std::marker::PhantomData<&'a ()>,
        }
        impl<'a> Visit<'a> for FnRefCollector<'_, 'a, '_> {
            fn visit_function(&mut self, function: &Function<'a>, flags: ScopeFlags) {
                self.stack.push((function.span, HashSet::new()));
                walk::walk_function(self, function, flags);
                if let Some((span, set)) = self.stack.pop() {
                    if let Some((_, parent)) = self.stack.last_mut() {
                        parent.extend(set.iter().copied());
                    }
                    self.out.insert(span, set);
                }
            }
            fn visit_arrow_function_expression(&mut self, arrow: &ArrowFunctionExpression<'a>) {
                self.stack.push((arrow.span, HashSet::new()));
                walk::walk_arrow_function_expression(self, arrow);
                if let Some((span, set)) = self.stack.pop() {
                    if let Some((_, parent)) = self.stack.last_mut() {
                        parent.extend(set.iter().copied());
                    }
                    self.out.insert(span, set);
                }
            }
            fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
                if let Some(ref_id) = id.reference_id.get()
                    && let Some(sym) = self.semantic.scoping().get_reference(ref_id).symbol_id()
                    && let Some((_, set)) = self.stack.last_mut()
                {
                    set.insert(sym);
                }
            }
        }
        let mut collector = FnRefCollector {
            semantic: self.semantic,
            stack: Vec::new(),
            out: &mut self.deferred_call_target_refs,
            _marker: std::marker::PhantomData,
        };
        collector.visit_program(program);
    }

    fn expr_only_reads_known_syms(&self, expr: &Expression<'_>) -> bool {
        struct KnownSymCheck<'s, 'ast> {
            semantic: &'s Semantic<'ast>,
            known: &'s HashSet<SymbolId>,
            ok: bool,
        }
        impl<'a> Visit<'a> for KnownSymCheck<'_, '_> {
            fn visit_function(&mut self, _: &Function<'a>, _: ScopeFlags) {}
            fn visit_arrow_function_expression(&mut self, _: &ArrowFunctionExpression<'a>) {}
            fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
                if !self.ok {
                    return;
                }
                let Some(ref_id) = id.reference_id.get() else {
                    self.ok = false;
                    return;
                };
                match self.semantic.scoping().get_reference(ref_id).symbol_id() {
                    Some(sym) => {
                        if !self.known.contains(&sym) {
                            self.ok = false;
                        }
                    }
                    None => {
                        if !is_allowed_global(id.name.as_str()) {
                            self.ok = false;
                        }
                    }
                }
            }
        }
        let mut check = KnownSymCheck {
            semantic: self.semantic,
            known: &self.known_eval_syms,
            ok: true,
        };
        check.visit_expression(expr);
        check.ok
    }

    fn transitive_fn_refs<'c>(
        &self,
        start_span: Span,
        fn_decl_syms: &HashMap<SymbolId, Span>,
        cache: &'c mut HashMap<Span, HashSet<SymbolId>>,
    ) -> &'c HashSet<SymbolId> {
        cache.entry(start_span).or_insert_with(|| {
            let mut result = HashSet::new();
            let mut visited_spans = HashSet::new();
            let mut worklist = vec![start_span];
            while let Some(sp) = worklist.pop() {
                if !visited_spans.insert(sp) {
                    continue;
                }
                if let Some(refs) = self.deferred_call_target_refs.get(&sp) {
                    for &sym in refs {
                        result.insert(sym);
                        if let Some(&callee_span) = fn_decl_syms.get(&sym)
                            && !visited_spans.contains(&callee_span)
                        {
                            worklist.push(callee_span);
                        }
                    }
                }
            }
            result
        });
        &cache[&start_span]
    }

    fn process_statements(
        &mut self,
        statements: &'a [Statement<'a>],
        parent_env: usize,
        depth: usize,
        fn_syms: &HashMap<String, SymbolId>,
    ) {
        let env = self.machine.push_eval_scope(parent_env);
        let block_span = Span::new(
            statements.first().map_or(0, |s| s.span().start),
            statements.last().map_or(0, |s| s.span().end),
        );

        let mut scope_syms: HashMap<String, SymbolId> = HashMap::new();
        let mut fn_decl_syms: HashMap<SymbolId, Span> = HashMap::new();
        let mut one_shot_fn_syms: HashSet<SymbolId> = HashSet::new();
        let mut dense_literal_var_count = 0usize;

        for stmt in statements {
            self.collect_direct_bindings(stmt, &mut scope_syms, &mut fn_decl_syms);
            if let Statement::VariableDeclaration(decl) = stmt {
                for d in &decl.declarations {
                    if let BindingPattern::BindingIdentifier(id) = &d.id
                        && let Some(sym) = id.symbol_id.get()
                        && let Some(init) = &d.init
                        && self.single_decl(sym)
                        && self.write_count(sym) == 0
                        && is_bare_primitive_literal(init)
                    {
                        dense_literal_var_count += 1;
                    }
                }
            }
        }

        let mut combined_fn_syms = fn_syms.clone();
        for (name, &sym) in &scope_syms {
            combined_fn_syms.insert(name.clone(), sym);
        }

        let mut deferred_fn_spans: Vec<Span> = Vec::new();
        for stmt in statements {
            collect_deferred_fn_spans(stmt, &mut deferred_fn_spans);
        }

        // Hoist FunctionDeclarations and single-write `var f = function(){}` in `env`.
        for stmt in statements {
            match stmt {
                Statement::FunctionDeclaration(function) => {
                    if let Some(id) = &function.id
                        && let Some(sym) = id.symbol_id.get()
                        && self
                            .machine
                            .define_function_in_scope(env, id.name.as_str(), function)
                            .is_ok()
                    {
                        self.known_eval_syms.insert(sym);
                    }
                }
                Statement::VariableDeclaration(decl) => {
                    for declarator in &decl.declarations {
                        if let BindingPattern::BindingIdentifier(id) = &declarator.id
                            && let Some(init) = &declarator.init
                            && let Some(sym) = id.symbol_id.get()
                            && self.single_decl(sym)
                            && self.write_count(sym) == 0
                            && let Expression::FunctionExpression(function) = strip_parens(init)
                            && self
                                .machine
                                .define_function_in_scope(env, id.name.as_str(), function)
                                .is_ok()
                        {
                            self.known_eval_syms.insert(sym);
                            one_shot_fn_syms.insert(sym);
                        }
                    }
                }
                _ => {}
            }
        }
        for &sym in fn_decl_syms.keys() {
            if self.single_decl(sym) && self.write_count(sym) == 0 {
                one_shot_fn_syms.insert(sym);
            }
        }

        let mut earlier_direct_reads: HashSet<SymbolId> = HashSet::new();
        let mut earlier_called_fns: Vec<Span> = Vec::new();
        let mut earlier_escaped = false;
        let mut fn_closure_cache: HashMap<Span, HashSet<SymbolId>> = HashMap::new();

        for idx in 0..statements.len() {
            let stmt = &statements[idx];
            match stmt {
                Statement::VariableDeclaration(decl) => {
                    for declarator in &decl.declarations {
                        if let BindingPattern::BindingIdentifier(id) = &declarator.id
                            && let Some(sym) = id.symbol_id.get()
                            && let Some(init) = &declarator.init
                        {
                            if self.single_decl(sym) && self.write_count(sym) == 0 {
                                let allow_bare = dense_literal_var_count >= DENSE_LITERAL_THRESHOLD
                                    || self.meta.switch_case_syms.contains(&sym);
                                self.try_bind_constant(
                                    sym,
                                    id.name.as_str(),
                                    init,
                                    env,
                                    None,
                                    allow_bare,
                                );
                            }
                            self.fold_resident_in_expr(init, env);
                            self.process_nested_sequences_in_expr(
                                init,
                                env,
                                depth,
                                &combined_fn_syms,
                            );
                        } else if let Some(init) = &declarator.init {
                            self.fold_resident_in_expr(init, env);
                            self.process_nested_sequences_in_expr(
                                init,
                                env,
                                depth,
                                &combined_fn_syms,
                            );
                        }
                    }
                    self.record_stmt_effects(
                        stmt,
                        &fn_decl_syms,
                        &mut earlier_direct_reads,
                        &mut earlier_called_fns,
                        &mut earlier_escaped,
                    );
                }
                Statement::ExpressionStatement(expr_stmt) => {
                    let body_start = statements.first().map_or(0, |s| s.span().start);
                    if let Expression::SequenceExpression(seq) = &expr_stmt.expression {
                        for item in &seq.expressions {
                            if let Expression::CallExpression(call) = strip_parens(item)
                                && !call.optional
                                && call.arguments.is_empty()
                                && let Expression::Identifier(callee) = strip_parens(&call.callee)
                                && let Some(ref_id) = callee.reference_id.get()
                                && let Some(fn_sym) =
                                    self.semantic.scoping().get_reference(ref_id).symbol_id()
                                && one_shot_fn_syms.contains(&fn_sym)
                                && self.semantic.symbol_references(fn_sym).count() == 1
                                && let Some(&fn_span) = fn_decl_syms.get(&fn_sym)
                                && self.try_eval_zero_arg_init_call(
                                    item,
                                    expr_stmt.span,
                                    item.span(),
                                    true,
                                    Some(seq.span),
                                    fn_sym,
                                    fn_span,
                                    env,
                                    depth,
                                    body_start,
                                    &scope_syms,
                                    &fn_decl_syms,
                                    &deferred_fn_spans,
                                    &earlier_direct_reads,
                                    earlier_escaped,
                                    &earlier_called_fns,
                                    &mut fn_closure_cache,
                                )
                            {
                                earlier_called_fns.push(fn_span);
                                continue;
                            }
                            self.try_process_direct_expr(
                                item,
                                expr_stmt.span,
                                true,
                                Some(seq.span),
                                env,
                                depth,
                                body_start,
                                block_span,
                                &scope_syms,
                                fn_syms,
                                &fn_decl_syms,
                                &deferred_fn_spans,
                                &earlier_direct_reads,
                                earlier_escaped,
                                &earlier_called_fns,
                                &mut fn_closure_cache,
                            );
                            self.process_nested_sequences_in_expr(
                                item,
                                env,
                                depth,
                                &combined_fn_syms,
                            );
                            self.record_expr_effects(
                                item,
                                &fn_decl_syms,
                                &mut earlier_direct_reads,
                                &mut earlier_called_fns,
                                &mut earlier_escaped,
                            );
                        }
                    } else {
                        if let Expression::CallExpression(call) =
                            strip_parens(&expr_stmt.expression)
                            && !call.optional
                            && call.arguments.is_empty()
                            && let Expression::Identifier(callee) = strip_parens(&call.callee)
                            && let Some(ref_id) = callee.reference_id.get()
                            && let Some(fn_sym) =
                                self.semantic.scoping().get_reference(ref_id).symbol_id()
                            && one_shot_fn_syms.contains(&fn_sym)
                            && self.semantic.symbol_references(fn_sym).count() == 1
                            && let Some(&fn_span) = fn_decl_syms.get(&fn_sym)
                            && self.try_eval_zero_arg_init_call(
                                &expr_stmt.expression,
                                expr_stmt.span,
                                expr_stmt.expression.span(),
                                false,
                                None,
                                fn_sym,
                                fn_span,
                                env,
                                depth,
                                body_start,
                                &scope_syms,
                                &fn_decl_syms,
                                &deferred_fn_spans,
                                &earlier_direct_reads,
                                earlier_escaped,
                                &earlier_called_fns,
                                &mut fn_closure_cache,
                            )
                        {
                            earlier_called_fns.push(fn_span);
                            continue;
                        }
                        self.try_process_direct_expr(
                            &expr_stmt.expression,
                            expr_stmt.span,
                            false,
                            None,
                            env,
                            depth,
                            body_start,
                            block_span,
                            &scope_syms,
                            fn_syms,
                            &fn_decl_syms,
                            &deferred_fn_spans,
                            &earlier_direct_reads,
                            earlier_escaped,
                            &earlier_called_fns,
                            &mut fn_closure_cache,
                        );
                        self.process_nested_sequences_in_expr(
                            &expr_stmt.expression,
                            env,
                            depth,
                            &combined_fn_syms,
                        );
                        self.record_expr_effects(
                            &expr_stmt.expression,
                            &fn_decl_syms,
                            &mut earlier_direct_reads,
                            &mut earlier_called_fns,
                            &mut earlier_escaped,
                        );
                    }
                    self.fold_resident_in_expr(&expr_stmt.expression, env);
                }
                Statement::ForStatement(for_stmt) => {
                    let body_start = statements.first().map_or(0, |s| s.span().start);
                    let handled = self.try_eval_state_machine_for(
                        for_stmt,
                        &statements[..idx],
                        env,
                        depth,
                        body_start,
                        &scope_syms,
                        &fn_decl_syms,
                        &deferred_fn_spans,
                        &earlier_direct_reads,
                        earlier_escaped,
                        &earlier_called_fns,
                        &mut fn_closure_cache,
                    );
                    if !handled {
                        if let Some(ForStatementInit::SequenceExpression(seq)) = &for_stmt.init {
                            for item in &seq.expressions {
                                self.try_process_direct_expr(
                                    item,
                                    for_stmt.span,
                                    true,
                                    Some(seq.span),
                                    env,
                                    depth,
                                    body_start,
                                    block_span,
                                    &scope_syms,
                                    fn_syms,
                                    &fn_decl_syms,
                                    &deferred_fn_spans,
                                    &earlier_direct_reads,
                                    earlier_escaped,
                                    &earlier_called_fns,
                                    &mut fn_closure_cache,
                                );
                                self.process_nested_sequences_in_expr(
                                    item,
                                    env,
                                    depth,
                                    &combined_fn_syms,
                                );
                                self.record_expr_effects(
                                    item,
                                    &fn_decl_syms,
                                    &mut earlier_direct_reads,
                                    &mut earlier_called_fns,
                                    &mut earlier_escaped,
                                );
                            }
                        } else if let Some(init) = for_stmt
                            .init
                            .as_ref()
                            .and_then(ForStatementInit::as_expression)
                        {
                            self.process_nested_sequences_in_expr(
                                init,
                                env,
                                depth,
                                &combined_fn_syms,
                            );
                        }
                        if let Some(test) = &for_stmt.test {
                            self.process_nested_sequences_in_expr(
                                test,
                                env,
                                depth,
                                &combined_fn_syms,
                            );
                        }
                        if let Some(update) = &for_stmt.update {
                            self.process_nested_sequences_in_expr(
                                update,
                                env,
                                depth,
                                &combined_fn_syms,
                            );
                        }
                        self.fold_resident_in_stmt(stmt, env);
                        self.record_stmt_effects(
                            stmt,
                            &fn_decl_syms,
                            &mut earlier_direct_reads,
                            &mut earlier_called_fns,
                            &mut earlier_escaped,
                        );
                    }
                }
                Statement::FunctionDeclaration(_) | Statement::EmptyStatement(_) => {}
                other => {
                    self.fold_resident_in_stmt(other, env);
                    self.process_nested_sequences_in_stmt(other, env, depth, &combined_fn_syms);
                    self.record_stmt_effects(
                        other,
                        &fn_decl_syms,
                        &mut earlier_direct_reads,
                        &mut earlier_called_fns,
                        &mut earlier_escaped,
                    );
                }
            }
        }

        // Recurse into nested functions / blocks declared in `statements`.
        for stmt in statements {
            self.recurse_stmt(stmt, env, depth, &combined_fn_syms);
        }
    }

    fn collect_direct_bindings(
        &self,
        stmt: &'a Statement<'a>,
        scope_syms: &mut HashMap<String, SymbolId>,
        fn_decl_syms: &mut HashMap<SymbolId, Span>,
    ) {
        match stmt {
            Statement::VariableDeclaration(decl) => {
                for declarator in &decl.declarations {
                    if let BindingPattern::BindingIdentifier(id) = &declarator.id
                        && let Some(sym) = id.symbol_id.get()
                    {
                        scope_syms.insert(id.name.as_str().to_owned(), sym);
                        if let Some(init) = &declarator.init
                            && self.single_decl(sym)
                            && self.write_count(sym) == 0
                            && let Expression::FunctionExpression(f) = strip_parens(init)
                        {
                            fn_decl_syms.insert(sym, f.span);
                        }
                    }
                }
            }
            Statement::FunctionDeclaration(function) => {
                if let Some(id) = &function.id
                    && let Some(sym) = id.symbol_id.get()
                {
                    scope_syms.insert(id.name.as_str().to_owned(), sym);
                    fn_decl_syms.insert(sym, function.span);
                }
            }
            Statement::BlockStatement(block) => {
                for inner in &block.body {
                    self.collect_direct_bindings(inner, scope_syms, fn_decl_syms);
                }
            }
            Statement::IfStatement(if_stmt) => {
                self.collect_direct_bindings(&if_stmt.consequent, scope_syms, fn_decl_syms);
                if let Some(alt) = &if_stmt.alternate {
                    self.collect_direct_bindings(alt, scope_syms, fn_decl_syms);
                }
            }
            _ => {}
        }
    }

    fn record_stmt_effects(
        &self,
        stmt: &Statement<'a>,
        fn_decl_syms: &HashMap<SymbolId, Span>,
        direct_reads: &mut HashSet<SymbolId>,
        called_fns: &mut Vec<Span>,
        escaped: &mut bool,
    ) {
        match stmt {
            Statement::FunctionDeclaration(_) | Statement::EmptyStatement(_) => {}
            Statement::VariableDeclaration(decl) => {
                for d in &decl.declarations {
                    if let Some(init) = &d.init
                        && !matches!(
                            strip_parens(init),
                            Expression::FunctionExpression(_)
                                | Expression::ArrowFunctionExpression(_)
                        )
                    {
                        self.record_expr_effects(
                            init,
                            fn_decl_syms,
                            direct_reads,
                            called_fns,
                            escaped,
                        );
                    }
                }
            }
            Statement::ExpressionStatement(e) => {
                self.record_expr_effects(
                    &e.expression,
                    fn_decl_syms,
                    direct_reads,
                    called_fns,
                    escaped,
                );
            }
            Statement::BlockStatement(b) => {
                for s in &b.body {
                    self.record_stmt_effects(s, fn_decl_syms, direct_reads, called_fns, escaped);
                }
            }
            Statement::IfStatement(if_stmt) => {
                self.record_expr_effects(
                    &if_stmt.test,
                    fn_decl_syms,
                    direct_reads,
                    called_fns,
                    escaped,
                );
                self.record_stmt_effects(
                    &if_stmt.consequent,
                    fn_decl_syms,
                    direct_reads,
                    called_fns,
                    escaped,
                );
                if let Some(alt) = &if_stmt.alternate {
                    self.record_stmt_effects(alt, fn_decl_syms, direct_reads, called_fns, escaped);
                }
            }
            _ => {
                *escaped = true;
            }
        }
    }

    fn record_expr_effects(
        &self,
        expr: &Expression<'a>,
        fn_decl_syms: &HashMap<SymbolId, Span>,
        direct_reads: &mut HashSet<SymbolId>,
        called_fns: &mut Vec<Span>,
        escaped: &mut bool,
    ) {
        struct EffectScan<'s, 'a, 'ast> {
            semantic: &'s Semantic<'ast>,
            fn_decl_syms: &'s HashMap<SymbolId, Span>,
            direct_reads: &'s mut HashSet<SymbolId>,
            called_fns: &'s mut Vec<Span>,
            escaped: &'s mut bool,
            _phantom: std::marker::PhantomData<&'a ()>,
        }
        impl<'a> Visit<'a> for EffectScan<'_, 'a, '_> {
            fn visit_function(&mut self, _: &Function<'a>, _: ScopeFlags) {}
            fn visit_arrow_function_expression(&mut self, _: &ArrowFunctionExpression<'a>) {}
            fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
                if let Some(ref_id) = id.reference_id.get()
                    && let Some(sym) = self.semantic.scoping().get_reference(ref_id).symbol_id()
                {
                    self.direct_reads.insert(sym);
                }
            }
            fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
                match strip_parens(&call.callee) {
                    Expression::Identifier(id) => {
                        if let Some(ref_id) = id.reference_id.get()
                            && let Some(sym) =
                                self.semantic.scoping().get_reference(ref_id).symbol_id()
                        {
                            self.direct_reads.insert(sym);
                            if let Some(&span) = self.fn_decl_syms.get(&sym) {
                                self.called_fns.push(span);
                            } else {
                                *self.escaped = true;
                            }
                        } else if !is_allowed_global(id.name.as_str()) {
                            *self.escaped = true;
                        }
                    }
                    Expression::StaticMemberExpression(m) => {
                        let pure_global_method = matches!(
                            strip_parens(&m.object),
                            Expression::Identifier(id)
                                if id.reference_id.get().and_then(|r| self.semantic.scoping().get_reference(r).symbol_id()).is_none()
                                    && matches!(
                                        id.name.as_str(),
                                        "Math" | "String" | "Number" | "Object" | "Array" | "JSON"
                                            | "globalThis" | "pako" | "zlib"
                                    )
                        );
                        if !pure_global_method {
                            *self.escaped = true;
                        }
                    }
                    _ => {
                        *self.escaped = true;
                    }
                }
                for arg in &call.arguments {
                    walk::walk_argument(self, arg);
                }
            }
            fn visit_new_expression(&mut self, ne: &NewExpression<'a>) {
                let pure_ctor = matches!(
                    strip_parens(&ne.callee),
                    Expression::Identifier(id)
                        if id.reference_id.get().and_then(|r| self.semantic.scoping().get_reference(r).symbol_id()).is_none()
                            && matches!(
                                id.name.as_str(),
                                "Uint8Array" | "Uint16Array" | "Int32Array" | "Uint32Array"
                                    | "TextDecoder" | "TextEncoder" | "Array" | "RegExp"
                            )
                );
                if !pure_ctor {
                    *self.escaped = true;
                }
                for arg in &ne.arguments {
                    walk::walk_argument(self, arg);
                }
            }
        }
        let mut scan = EffectScan {
            semantic: self.semantic,
            fn_decl_syms,
            direct_reads,
            called_fns,
            escaped,
            _phantom: std::marker::PhantomData,
        };
        scan.visit_expression(expr);
    }

    #[expect(clippy::too_many_arguments)]
    fn is_form2_safe_before(
        &self,
        sym: SymbolId,
        body_start: u32,
        assign_start: u32,
        fn_decl_syms: &HashMap<SymbolId, Span>,
        deferred_fn_spans: &[Span],
        earlier_direct_reads: &HashSet<SymbolId>,
        earlier_escaped: bool,
        earlier_called_fns: &[Span],
        fn_closure_cache: &mut HashMap<Span, HashSet<SymbolId>>,
    ) -> bool {
        if earlier_direct_reads.contains(&sym) {
            return false;
        }
        for r in self.semantic.symbol_references(sym) {
            if r.is_write() {
                continue;
            }
            let node_span = self.semantic.nodes().get_node(r.node_id()).kind().span();
            if node_span.start >= body_start && node_span.start < assign_start {
                let inside_deferred = deferred_fn_spans
                    .iter()
                    .any(|fspan| node_span.start >= fspan.start && node_span.end <= fspan.end);
                if !inside_deferred || earlier_escaped {
                    return false;
                }
                for &fspan in earlier_called_fns {
                    if self
                        .transitive_fn_refs(fspan, fn_decl_syms, fn_closure_cache)
                        .contains(&sym)
                    {
                        return false;
                    }
                }
            }
        }
        true
    }

    fn try_bind_constant(
        &mut self,
        sym: SymbolId,
        name: &str,
        rhs: &'a Expression<'a>,
        env: usize,
        form2_write: Option<Form2Write>,
        allow_bare_inline: bool,
    ) -> bool {
        if overlaps_any(&self.prior_spans, rhs.span()) {
            return false;
        }
        if !self.expr_only_reads_known_syms(rhs) {
            return false;
        }
        let saved = self.machine.snapshot_scope(env);
        self.machine.begin_trial();
        let eval_res = self.machine.eval_in_scope(env, rhs);
        let Ok(value) = eval_res else {
            self.machine.rollback_trial();
            self.machine.restore_scope(env, saved);
            return false;
        };
        if !self.machine.trial_allows(&BTreeSet::new()) {
            self.machine.rollback_trial();
            self.machine.restore_scope(env, saved);
            return false;
        }
        self.machine.commit_trial();

        if matches!(value, Value::Array(_) | Value::Object(_) | Value::Bytes(_))
            && self.meta.member_mutated_syms.contains(&sym)
        {
            return false;
        }

        self.machine.define(env, name, value);
        self.known_eval_syms.insert(sym);

        let keep_readable_bare_literal =
            form2_write.is_none() && !allow_bare_inline && is_bare_primitive_literal(rhs);

        match value {
            Value::Str(_) => {
                if let Some(rendered) = self.machine.render(value)
                    && rendered.len() <= MAX_INLINE_RENDER_LEN
                {
                    if keep_readable_bare_literal {
                        return false;
                    }
                    self.resolved_inline.insert(sym, rendered);
                    if let Some(w) = form2_write {
                        self.form2_writes.insert(sym, w);
                    }
                    return true;
                }
                self.resident_pools.insert(sym);
                false
            }
            Value::Bytes(_) => {
                if !self.meta.member_mutated_syms.contains(&sym) {
                    self.resident_pools.insert(sym);
                }
                false
            }
            Value::Num(_) | Value::Bool(_) | Value::Null | Value::Undefined => {
                if keep_readable_bare_literal {
                    return false;
                }
                if let Some(rendered) = self.machine.render(value) {
                    self.resolved_inline.insert(sym, rendered);
                    if let Some(w) = form2_write {
                        self.form2_writes.insert(sym, w);
                    }
                    return true;
                }
                false
            }
            _ => false,
        }
    }

    fn confined_to_span(&self, sym: SymbolId, span: Span) -> bool {
        self.semantic.symbol_references(sym).all(|r| {
            let sp = self.semantic.nodes().get_node(r.node_id()).kind().span();
            sp.start >= span.start && sp.end <= span.end
        })
    }

    fn process_nested_sequences_in_stmt(
        &mut self,
        stmt: &'a Statement<'a>,
        env: usize,
        depth: usize,
        fn_syms: &HashMap<String, SymbolId>,
    ) {
        match stmt {
            Statement::ReturnStatement(r) => {
                if let Some(arg) = &r.argument {
                    self.process_nested_sequences_in_expr(arg, env, depth, fn_syms);
                }
            }
            Statement::ThrowStatement(t) => {
                self.process_nested_sequences_in_expr(&t.argument, env, depth, fn_syms);
            }
            Statement::IfStatement(if_stmt) => {
                self.process_nested_sequences_in_expr(&if_stmt.test, env, depth, fn_syms);
                self.process_nested_sequences_in_stmt(&if_stmt.consequent, env, depth, fn_syms);
                if let Some(alt) = &if_stmt.alternate {
                    self.process_nested_sequences_in_stmt(alt, env, depth, fn_syms);
                }
            }
            Statement::SwitchStatement(sw) => {
                self.process_nested_sequences_in_expr(&sw.discriminant, env, depth, fn_syms);
            }
            Statement::WhileStatement(w) => {
                self.process_nested_sequences_in_expr(&w.test, env, depth, fn_syms);
                self.process_nested_sequences_in_stmt(&w.body, env, depth, fn_syms);
            }
            Statement::DoWhileStatement(d) => {
                self.process_nested_sequences_in_stmt(&d.body, env, depth, fn_syms);
                self.process_nested_sequences_in_expr(&d.test, env, depth, fn_syms);
            }
            Statement::LabeledStatement(l) => {
                self.process_nested_sequences_in_stmt(&l.body, env, depth, fn_syms);
            }
            _ => {}
        }
    }

    fn process_nested_sequences_in_expr(
        &mut self,
        expr: &'a Expression<'a>,
        env: usize,
        depth: usize,
        fn_syms: &HashMap<String, SymbolId>,
    ) {
        match strip_parens(expr) {
            Expression::SequenceExpression(seq) if seq.expressions.len() >= 2 => {
                let prefix_len = seq.expressions.len() - 1;
                for (i, item) in seq.expressions.iter().enumerate() {
                    self.process_nested_sequences_in_expr(item, env, depth, fn_syms);
                    if i >= prefix_len {
                        continue;
                    }
                    if let Expression::AssignmentExpression(assign) = strip_parens(item)
                        && assign.operator == AssignmentOperator::Assign
                        && let AssignmentTarget::AssignmentTargetIdentifier(id) = &assign.left
                        && let Some(ref_id) = id.reference_id.get()
                        && let Some(sym) = self.semantic.scoping().get_reference(ref_id).symbol_id()
                        && fn_syms.values().any(|&s| s == sym)
                        && self.single_decl(sym)
                        && self.write_count(sym) == 1
                        && self.semantic.symbol_references(sym).all(|r| {
                            let sp = self.semantic.nodes().get_node(r.node_id()).kind().span();
                            sp.start >= seq.span.start
                                && sp.end <= seq.span.end
                                && (r.is_write() || sp.start >= assign.span.end)
                        })
                    {
                        let form2 = (depth > 0).then_some(Form2Write {
                            stmt_span: seq.span,
                            in_sequence: true,
                            seq_span: Some(seq.span),
                            assign_span: item.span(),
                        });
                        self.try_bind_constant(
                            sym,
                            id.name.as_str(),
                            &assign.right,
                            env,
                            form2,
                            true,
                        );
                    }
                }
            }
            Expression::SequenceExpression(seq) => {
                for item in &seq.expressions {
                    self.process_nested_sequences_in_expr(item, env, depth, fn_syms);
                }
            }
            Expression::UnaryExpression(u) => {
                self.process_nested_sequences_in_expr(&u.argument, env, depth, fn_syms);
            }
            Expression::BinaryExpression(b) => {
                self.process_nested_sequences_in_expr(&b.left, env, depth, fn_syms);
                self.process_nested_sequences_in_expr(&b.right, env, depth, fn_syms);
            }
            Expression::LogicalExpression(l) => {
                self.process_nested_sequences_in_expr(&l.left, env, depth, fn_syms);
                self.process_nested_sequences_in_expr(&l.right, env, depth, fn_syms);
            }
            Expression::ConditionalExpression(c) => {
                self.process_nested_sequences_in_expr(&c.test, env, depth, fn_syms);
                self.process_nested_sequences_in_expr(&c.consequent, env, depth, fn_syms);
                self.process_nested_sequences_in_expr(&c.alternate, env, depth, fn_syms);
            }
            Expression::AssignmentExpression(a) => {
                self.process_nested_sequences_in_expr(&a.right, env, depth, fn_syms);
            }
            Expression::ArrayExpression(arr) => {
                for el in &arr.elements {
                    match el {
                        ArrayExpressionElement::SpreadElement(s) => {
                            self.process_nested_sequences_in_expr(&s.argument, env, depth, fn_syms);
                        }
                        other => {
                            if let Some(e) = other.as_expression() {
                                self.process_nested_sequences_in_expr(e, env, depth, fn_syms);
                            }
                        }
                    }
                }
            }
            Expression::ObjectExpression(obj) => {
                for prop in &obj.properties {
                    match prop {
                        ObjectPropertyKind::ObjectProperty(p) => {
                            if p.computed
                                && let Some(k) = p.key.as_expression()
                            {
                                self.process_nested_sequences_in_expr(k, env, depth, fn_syms);
                            }
                            self.process_nested_sequences_in_expr(&p.value, env, depth, fn_syms);
                        }
                        ObjectPropertyKind::SpreadProperty(s) => {
                            self.process_nested_sequences_in_expr(&s.argument, env, depth, fn_syms);
                        }
                    }
                }
            }
            Expression::CallExpression(call) => {
                self.process_nested_sequences_in_expr(&call.callee, env, depth, fn_syms);
                for arg in &call.arguments {
                    match arg {
                        Argument::SpreadElement(s) => {
                            self.process_nested_sequences_in_expr(&s.argument, env, depth, fn_syms);
                        }
                        other => {
                            if let Some(e) = other.as_expression() {
                                self.process_nested_sequences_in_expr(e, env, depth, fn_syms);
                            }
                        }
                    }
                }
            }
            Expression::NewExpression(ne) => {
                self.process_nested_sequences_in_expr(&ne.callee, env, depth, fn_syms);
                for arg in &ne.arguments {
                    match arg {
                        Argument::SpreadElement(s) => {
                            self.process_nested_sequences_in_expr(&s.argument, env, depth, fn_syms);
                        }
                        other => {
                            if let Some(e) = other.as_expression() {
                                self.process_nested_sequences_in_expr(e, env, depth, fn_syms);
                            }
                        }
                    }
                }
            }
            Expression::StaticMemberExpression(m) => {
                self.process_nested_sequences_in_expr(&m.object, env, depth, fn_syms);
            }
            Expression::ComputedMemberExpression(m) => {
                self.process_nested_sequences_in_expr(&m.object, env, depth, fn_syms);
                self.process_nested_sequences_in_expr(&m.expression, env, depth, fn_syms);
            }
            Expression::AwaitExpression(a) => {
                self.process_nested_sequences_in_expr(&a.argument, env, depth, fn_syms);
            }
            Expression::YieldExpression(y) => {
                if let Some(arg) = &y.argument {
                    self.process_nested_sequences_in_expr(arg, env, depth, fn_syms);
                }
            }
            Expression::TemplateLiteral(t) => {
                for e in &t.expressions {
                    self.process_nested_sequences_in_expr(e, env, depth, fn_syms);
                }
            }
            _ => {}
        }
    }

    #[expect(clippy::too_many_arguments)]
    fn try_process_direct_expr(
        &mut self,
        expr: &'a Expression<'a>,
        stmt_span: Span,
        in_sequence: bool,
        seq_span: Option<Span>,
        env: usize,
        depth: usize,
        body_start: u32,
        block_span: Span,
        scope_syms: &HashMap<String, SymbolId>,
        fn_syms: &HashMap<String, SymbolId>,
        fn_decl_syms: &HashMap<SymbolId, Span>,
        deferred_fn_spans: &[Span],
        earlier_direct_reads: &HashSet<SymbolId>,
        earlier_escaped: bool,
        earlier_called_fns: &[Span],
        fn_closure_cache: &mut HashMap<Span, HashSet<SymbolId>>,
    ) {
        let Expression::AssignmentExpression(assign) = expr else {
            return;
        };
        if assign.operator != AssignmentOperator::Assign {
            return;
        }
        let AssignmentTarget::AssignmentTargetIdentifier(id) = &assign.left else {
            return;
        };
        let Some(ref_id) = id.reference_id.get() else {
            return;
        };
        let Some(sym) = self.semantic.scoping().get_reference(ref_id).symbol_id() else {
            return;
        };
        let in_scope = scope_syms.values().any(|&s| s == sym);
        let in_enclosing_confined = depth > 0
            && fn_syms.values().any(|&s| s == sym)
            && self.confined_to_span(sym, block_span);
        if !in_scope && !in_enclosing_confined {
            return;
        }
        if !self.single_decl(sym) || self.write_count(sym) != 1 {
            return;
        }
        if !self.is_form2_safe_before(
            sym,
            body_start,
            assign.span.start,
            fn_decl_syms,
            deferred_fn_spans,
            earlier_direct_reads,
            earlier_escaped,
            earlier_called_fns,
            fn_closure_cache,
        ) {
            return;
        }
        let form2 = (depth > 0).then_some(Form2Write {
            stmt_span,
            in_sequence,
            seq_span,
            assign_span: assign.span,
        });
        self.try_bind_constant(sym, id.name.as_str(), &assign.right, env, form2, true);
    }

    #[expect(clippy::too_many_arguments)]
    fn try_eval_zero_arg_init_call(
        &mut self,
        call_expr: &'a Expression<'a>,
        stmt_span: Span,
        call_span: Span,
        in_sequence: bool,
        seq_span: Option<Span>,
        fn_sym: SymbolId,
        fn_span: Span,
        env: usize,
        depth: usize,
        body_start: u32,
        scope_syms: &HashMap<String, SymbolId>,
        fn_decl_syms: &HashMap<SymbolId, Span>,
        deferred_fn_spans: &[Span],
        earlier_direct_reads: &HashSet<SymbolId>,
        earlier_escaped: bool,
        earlier_called_fns: &[Span],
        fn_closure_cache: &mut HashMap<Span, HashSet<SymbolId>>,
    ) -> bool {
        if overlaps_any(&self.prior_spans, call_span) {
            return false;
        }
        let reachable_syms = self
            .transitive_fn_refs(fn_span, fn_decl_syms, fn_closure_cache)
            .clone();
        let mut reachable_spans = vec![fn_span];
        for s in &reachable_syms {
            if let Some(&sp) = fn_decl_syms.get(s) {
                reachable_spans.push(sp);
            }
        }

        let pre_reset_scope = self.machine.snapshot_scope(env);

        // Pre-define/reset candidate Form 2 vars written once inside `reachable_spans`
        // BEFORE `begin_trial()` so variables already populated by `run_prelude` show
        // up as newly modified inside the trial and pass `trial_allows(&private)`.
        for (name, &sym) in scope_syms {
            if self.single_decl(sym)
                && self.write_count(sym) == 1
                && !self.resolved_inline.contains_key(&sym)
            {
                let write_in_reachable = self
                    .semantic
                    .symbol_references(sym)
                    .filter(|r| r.is_write())
                    .all(|r| {
                        let wsp = self.semantic.nodes().get_node(r.node_id()).kind().span();
                        reachable_spans
                            .iter()
                            .any(|sp| wsp.start >= sp.start && wsp.end <= sp.end)
                    });
                if write_in_reachable {
                    self.machine.define(env, name, Value::Undefined);
                }
            }
        }

        let saved_scope = self.machine.snapshot_scope(env);
        self.machine.begin_trial();

        if let Err(err) = self.machine.eval_in_scope(env, call_expr) {
            if debug_enabled() {
                tracing::debug!(
                    "const_pool 1-shot init fail eval span={}: {:?}",
                    stmt_span.start,
                    err
                );
            }
            self.machine.rollback_trial();
            self.machine.restore_scope(env, pre_reset_scope);
            return false;
        }

        let new_vars = self.machine.snapshot_scope(env);
        let mut private = BTreeSet::new();
        let mut newly_written: Vec<(SymbolId, String, Value)> = Vec::new();
        for (k, new_val) in &new_vars {
            let old_val = saved_scope.get(k).copied().unwrap_or(Value::Undefined);
            if new_val == &old_val {
                continue;
            }
            let Some(&sym) = scope_syms.get(k.as_str()) else {
                if debug_enabled() {
                    tracing::debug!("const_pool 1-shot init fail non-local var {k}");
                }
                self.machine.rollback_trial();
                self.machine.restore_scope(env, pre_reset_scope);
                return false;
            };
            if !self.single_decl(sym)
                || self.write_count(sym) != 1
                || self.resolved_inline.contains_key(&sym)
                || !self.is_form2_safe_before(
                    sym,
                    body_start,
                    stmt_span.start,
                    fn_decl_syms,
                    deferred_fn_spans,
                    earlier_direct_reads,
                    earlier_escaped,
                    earlier_called_fns,
                    fn_closure_cache,
                )
            {
                if debug_enabled() {
                    tracing::debug!("const_pool 1-shot init fail safety/write var {k}");
                }
                self.machine.rollback_trial();
                self.machine.restore_scope(env, pre_reset_scope);
                return false;
            }
            private.insert(k.clone());
            newly_written.push((sym, k.clone(), *new_val));
        }

        if !self.machine.trial_allows(&private) {
            if debug_enabled() {
                tracing::debug!(
                    "const_pool 1-shot init fail trial_allows span={}",
                    stmt_span.start
                );
            }
            self.machine.rollback_trial();
            self.machine.restore_scope(env, pre_reset_scope);
            return false;
        }

        self.machine.commit_trial();

        let mut clean_vars = pre_reset_scope;
        let mut written_syms = Vec::new();
        for (sym, name, val) in newly_written {
            if let Some(rendered) = self.machine.render(val)
                && rendered.len() <= MAX_INLINE_RENDER_LEN
            {
                clean_vars.insert(name, val);
                self.known_eval_syms.insert(sym);
                self.resolved_inline.insert(sym, rendered);
                written_syms.push(sym);
            }
        }
        self.machine.restore_scope(env, clean_vars);
        if depth > 0 {
            self.init_call_stmts.push(InitCallStmt {
                stmt_span,
                call_span,
                in_sequence,
                seq_span,
                fn_sym,
                written_syms,
            });
        }
        if debug_enabled() {
            tracing::debug!(
                "const_pool 1-shot init OK span={} resolved={}",
                stmt_span.start,
                self.init_call_stmts
                    .last()
                    .map_or(0, |x| x.written_syms.len())
            );
        }
        true
    }

    #[expect(clippy::too_many_arguments)]
    fn try_eval_state_machine_for(
        &mut self,
        for_stmt: &'a ForStatement<'a>,
        preceding_stmts: &'a [Statement<'a>],
        env: usize,
        depth: usize,
        body_start: u32,
        scope_syms: &HashMap<String, SymbolId>,
        fn_decl_syms: &HashMap<SymbolId, Span>,
        deferred_fn_spans: &[Span],
        earlier_direct_reads: &HashSet<SymbolId>,
        earlier_escaped: bool,
        earlier_called_fns: &[Span],
        fn_closure_cache: &mut HashMap<Span, HashSet<SymbolId>>,
    ) -> bool {
        let Some(test) = &for_stmt.test else {
            return false;
        };
        let Some(state_name) = state_test_ident(test) else {
            return false;
        };
        let Some(arr_name) = for_dispatch_array_name(for_stmt, state_name) else {
            return false;
        };

        let pre_reset_scope = self.machine.snapshot_scope(env);

        for (name, &sym) in scope_syms {
            if self.single_decl(sym)
                && self.write_count(sym) == 1
                && !self.resolved_inline.contains_key(&sym)
            {
                let single_write_inside = self
                    .semantic
                    .symbol_references(sym)
                    .filter(|r| r.is_write())
                    .all(|r| {
                        let wsp = self.semantic.nodes().get_node(r.node_id()).kind().span();
                        wsp.start >= for_stmt.span.start && wsp.end <= for_stmt.span.end
                    });
                if single_write_inside {
                    self.machine.define(env, name, Value::Undefined);
                }
            }
        }

        let saved_scope = self.machine.snapshot_scope(env);
        self.machine.begin_trial();

        let mut setup_assigns = Vec::new();
        for stmt in preceding_stmts {
            match stmt {
                Statement::VariableDeclaration(decl) => {
                    for declarator in &decl.declarations {
                        if let BindingPattern::BindingIdentifier(id) = &declarator.id
                            && (id.name.as_str() == arr_name || id.name.as_str() == state_name)
                            && let Some(init) = &declarator.init
                        {
                            let Ok(val) = self.machine.eval_in_scope(env, init) else {
                                if debug_enabled() {
                                    tracing::debug!(
                                        "const_pool sm {arr_name} fail init var {}",
                                        id.name.as_str()
                                    );
                                }
                                self.machine.rollback_trial();
                                self.machine.restore_scope(env, pre_reset_scope);
                                return false;
                            };
                            self.machine.define(env, id.name.as_str(), val);
                        }
                    }
                }
                Statement::ExpressionStatement(expr_stmt) => {
                    let is_immediately_before = preceding_stmts
                        .last()
                        .is_some_and(|last| last.span() == stmt.span());
                    let (items, seq_span): (Vec<&'a Expression<'a>>, Option<Span>) =
                        if let Expression::SequenceExpression(seq) = &expr_stmt.expression {
                            (seq.expressions.iter().collect(), Some(seq.span))
                        } else {
                            (vec![&expr_stmt.expression], None)
                        };
                    for item in items {
                        if let Expression::AssignmentExpression(a) = item
                            && let AssignmentTarget::AssignmentTargetIdentifier(id) = &a.left
                            && (id.name.as_str() == arr_name || id.name.as_str() == state_name)
                        {
                            if self.machine.eval_in_scope(env, item).is_err() {
                                self.machine.rollback_trial();
                                self.machine.restore_scope(env, pre_reset_scope);
                                return false;
                            }
                            if is_immediately_before {
                                setup_assigns.push((a.span, expr_stmt.span, seq_span));
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        if let Some(init) = &for_stmt.init {
            let ok = match init {
                ForStatementInit::VariableDeclaration(decl) => decl.declarations.iter().all(|d| {
                    let BindingPattern::BindingIdentifier(id) = &d.id else {
                        return false;
                    };
                    let val = match &d.init {
                        Some(expr) => match self.machine.eval_in_scope(env, expr) {
                            Ok(v) => v,
                            Err(_) => return false,
                        },
                        None => Value::Undefined,
                    };
                    self.machine.define(env, id.name.as_str(), val);
                    true
                }),
                other => other
                    .as_expression()
                    .is_some_and(|e| self.machine.eval_in_scope(env, e).is_ok()),
            };
            if !ok {
                if debug_enabled() {
                    tracing::debug!("const_pool sm {arr_name} fail for.init");
                }
                self.machine.rollback_trial();
                self.machine.restore_scope(env, pre_reset_scope);
                return false;
            }
        }

        let mut steps = 0usize;
        let mut ok = true;
        loop {
            let cond = match self.machine.eval_in_scope(env, test) {
                Ok(v) => v,
                Err(_) => {
                    ok = false;
                    break;
                }
            };
            if !value_is_truthy(cond) {
                break;
            }
            steps += 1;
            if steps > MAX_STATE_MACHINE_STEPS {
                ok = false;
                break;
            }
            if !self.eval_loop_step_stmt(&for_stmt.body, env) {
                ok = false;
                break;
            }
            if let Some(update) = &for_stmt.update
                && self.machine.eval_in_scope(env, update).is_err()
            {
                ok = false;
                break;
            }
        }

        if !ok {
            if debug_enabled() {
                tracing::debug!("const_pool sm {arr_name} fail loop exec steps={steps}");
            }
            self.machine.rollback_trial();
            self.machine.restore_scope(env, pre_reset_scope);
            return false;
        }

        let new_vars = self.machine.snapshot_scope(env);
        let mut private = BTreeSet::new();
        private.insert(arr_name.to_owned());
        private.insert(state_name.to_owned());
        let mut newly_written: Vec<(SymbolId, String, Value)> = Vec::new();
        for (k, new_val) in &new_vars {
            if k == arr_name || k == state_name {
                continue;
            }
            let old_val = saved_scope.get(k).copied().unwrap_or(Value::Undefined);
            if new_val == &old_val {
                continue;
            }
            let Some(&sym) = scope_syms.get(k.as_str()) else {
                if debug_enabled() {
                    tracing::debug!("const_pool sm {arr_name} fail non-scope var {k}");
                }
                self.machine.rollback_trial();
                self.machine.restore_scope(env, pre_reset_scope);
                return false;
            };
            if !self.single_decl(sym)
                || self.write_count(sym) != 1
                || self.resolved_inline.contains_key(&sym)
            {
                if debug_enabled() {
                    tracing::debug!(
                        "const_pool sm {arr_name} fail write/decl check {k} single={} writes={}",
                        self.single_decl(sym),
                        self.write_count(sym)
                    );
                }
                self.machine.rollback_trial();
                self.machine.restore_scope(env, pre_reset_scope);
                return false;
            }
            let mut single_write_inside = true;
            for r in self.semantic.symbol_references(sym) {
                if r.is_write() {
                    let wsp = self.semantic.nodes().get_node(r.node_id()).kind().span();
                    if wsp.start < for_stmt.span.start || wsp.end > for_stmt.span.end {
                        single_write_inside = false;
                        break;
                    }
                }
            }
            if !single_write_inside
                || !self.is_form2_safe_before(
                    sym,
                    body_start,
                    for_stmt.span.start,
                    fn_decl_syms,
                    deferred_fn_spans,
                    earlier_direct_reads,
                    earlier_escaped,
                    earlier_called_fns,
                    fn_closure_cache,
                )
            {
                if debug_enabled() {
                    tracing::debug!(
                        "const_pool sm {arr_name} fail form2 safety on {k} inside={single_write_inside}"
                    );
                }
                self.machine.rollback_trial();
                self.machine.restore_scope(env, pre_reset_scope);
                return false;
            }
            private.insert(k.clone());
            newly_written.push((sym, k.clone(), *new_val));
        }

        if !self.machine.trial_allows(&private) {
            if debug_enabled() {
                tracing::debug!("const_pool sm {arr_name} fail trial_allows");
            }
            self.machine.rollback_trial();
            self.machine.restore_scope(env, pre_reset_scope);
            return false;
        }

        self.machine.commit_trial();

        let mut clean_vars = pre_reset_scope;
        let mut written_syms = Vec::new();
        for (sym, name, val) in newly_written {
            if let Some(rendered) = self.machine.render(val)
                && rendered.len() <= MAX_INLINE_RENDER_LEN
            {
                clean_vars.insert(name, val);
                self.known_eval_syms.insert(sym);
                self.resolved_inline.insert(sym, rendered);
                written_syms.push(sym);
            }
        }
        self.machine.restore_scope(env, clean_vars);
        if depth > 0 {
            self.state_machine_for_loops.push(StateMachineLoop {
                for_span: for_stmt.span,
                arr_sym: scope_syms.get(arr_name).copied(),
                state_sym: scope_syms.get(state_name).copied(),
                setup_assigns,
                written_syms,
            });
        }
        if debug_enabled() {
            tracing::debug!(
                "const_pool sm {arr_name} OK written={}",
                self.state_machine_for_loops
                    .last()
                    .map_or(0, |s| s.written_syms.len())
            );
        }
        true
    }

    fn eval_loop_step_stmt(&mut self, stmt: &'a Statement<'a>, env: usize) -> bool {
        match stmt {
            Statement::EmptyStatement(_) => true,
            Statement::ExpressionStatement(e) => {
                self.machine.eval_in_scope(env, &e.expression).is_ok()
            }
            Statement::BlockStatement(b) => b.body.iter().all(|s| self.eval_loop_step_stmt(s, env)),
            _ => false,
        }
    }

    fn fold_resident_in_stmt(&mut self, stmt: &'a Statement<'a>, env: usize) {
        if self.resident_pools.is_empty() {
            return;
        }
        match stmt {
            Statement::BlockStatement(b) => {
                for inner in &b.body {
                    self.fold_resident_in_stmt(inner, env);
                }
            }
            Statement::ExpressionStatement(e) => self.fold_resident_in_expr(&e.expression, env),
            Statement::ReturnStatement(r) => {
                if let Some(arg) = &r.argument {
                    self.fold_resident_in_expr(arg, env);
                }
            }
            Statement::VariableDeclaration(decl) => {
                for d in &decl.declarations {
                    if let Some(init) = &d.init {
                        self.fold_resident_in_expr(init, env);
                    }
                }
            }
            Statement::IfStatement(if_stmt) => {
                self.fold_resident_in_expr(&if_stmt.test, env);
                self.fold_resident_in_stmt(&if_stmt.consequent, env);
                if let Some(alt) = &if_stmt.alternate {
                    self.fold_resident_in_stmt(alt, env);
                }
            }
            Statement::WhileStatement(w) => {
                self.fold_resident_in_expr(&w.test, env);
                self.fold_resident_in_stmt(&w.body, env);
            }
            Statement::DoWhileStatement(d) => {
                self.fold_resident_in_stmt(&d.body, env);
                self.fold_resident_in_expr(&d.test, env);
            }
            Statement::ForStatement(f) => {
                if let Some(ForStatementInit::VariableDeclaration(v)) = &f.init {
                    for d in &v.declarations {
                        if let Some(init) = &d.init {
                            self.fold_resident_in_expr(init, env);
                        }
                    }
                } else if let Some(init) = f.init.as_ref().and_then(ForStatementInit::as_expression)
                {
                    self.fold_resident_in_expr(init, env);
                }
                if let Some(test) = &f.test {
                    self.fold_resident_in_expr(test, env);
                }
                if let Some(update) = &f.update {
                    self.fold_resident_in_expr(update, env);
                }
                self.fold_resident_in_stmt(&f.body, env);
            }
            Statement::SwitchStatement(sw) => {
                self.fold_resident_in_expr(&sw.discriminant, env);
                for case in &sw.cases {
                    if let Some(test) = &case.test {
                        self.fold_resident_in_expr(test, env);
                    }
                    for s in &case.consequent {
                        self.fold_resident_in_stmt(s, env);
                    }
                }
            }
            Statement::TryStatement(t) => {
                for s in &t.block.body {
                    self.fold_resident_in_stmt(s, env);
                }
                if let Some(h) = &t.handler {
                    for s in &h.body.body {
                        self.fold_resident_in_stmt(s, env);
                    }
                }
                if let Some(fin) = &t.finalizer {
                    for s in &fin.body {
                        self.fold_resident_in_stmt(s, env);
                    }
                }
            }
            _ => {}
        }
    }

    fn fold_resident_in_expr(&mut self, expr: &'a Expression<'a>, env: usize) {
        if self.resident_pools.is_empty() {
            return;
        }
        if self.try_fold_resident_expr(expr, env) {
            return;
        }
        match expr {
            Expression::ParenthesizedExpression(p) => {
                self.fold_resident_in_expr(&p.expression, env)
            }
            Expression::UnaryExpression(u) => self.fold_resident_in_expr(&u.argument, env),
            Expression::BinaryExpression(b) => {
                self.fold_resident_in_expr(&b.left, env);
                self.fold_resident_in_expr(&b.right, env);
            }
            Expression::LogicalExpression(l) => {
                self.fold_resident_in_expr(&l.left, env);
                self.fold_resident_in_expr(&l.right, env);
            }
            Expression::ConditionalExpression(c) => {
                self.fold_resident_in_expr(&c.test, env);
                self.fold_resident_in_expr(&c.consequent, env);
                self.fold_resident_in_expr(&c.alternate, env);
            }
            Expression::SequenceExpression(s) => {
                for e in &s.expressions {
                    self.fold_resident_in_expr(e, env);
                }
            }
            Expression::AssignmentExpression(a) => self.fold_resident_in_expr(&a.right, env),
            Expression::ArrayExpression(arr) => {
                for el in &arr.elements {
                    if let Some(e) = el.as_expression() {
                        self.fold_resident_in_expr(e, env);
                    }
                }
            }
            Expression::ObjectExpression(obj) => {
                for prop in &obj.properties {
                    if let ObjectPropertyKind::ObjectProperty(p) = prop {
                        self.fold_resident_in_expr(&p.value, env);
                    }
                }
            }
            Expression::CallExpression(call) => {
                self.fold_resident_in_expr(&call.callee, env);
                for arg in &call.arguments {
                    if let Some(e) = arg.as_expression() {
                        self.fold_resident_in_expr(e, env);
                    }
                }
            }
            Expression::NewExpression(ne) => {
                self.fold_resident_in_expr(&ne.callee, env);
                for arg in &ne.arguments {
                    if let Some(e) = arg.as_expression() {
                        self.fold_resident_in_expr(e, env);
                    }
                }
            }
            Expression::StaticMemberExpression(m) => self.fold_resident_in_expr(&m.object, env),
            Expression::ComputedMemberExpression(m) => {
                self.fold_resident_in_expr(&m.object, env);
                self.fold_resident_in_expr(&m.expression, env);
            }
            _ => {}
        }
    }

    fn try_fold_resident_expr(&mut self, expr: &'a Expression<'a>, env: usize) -> bool {
        if overlaps_any(&self.prior_spans, expr.span()) || self.resident_pools.is_empty() {
            return false;
        }
        match expr {
            Expression::CallExpression(_)
            | Expression::StaticMemberExpression(_)
            | Expression::ComputedMemberExpression(_) => {}
            _ => return false,
        }
        if !self.expr_references_resident_pool(expr) || !self.expr_only_reads_known_syms(expr) {
            return false;
        }
        let saved = self.machine.snapshot_scope(env);
        self.machine.begin_trial();
        let Ok(value) = self.machine.eval_in_scope(env, expr) else {
            self.machine.rollback_trial();
            self.machine.restore_scope(env, saved);
            return false;
        };
        let allowed = self.machine.trial_allows(&BTreeSet::new());
        self.machine.rollback_trial();
        self.machine.restore_scope(env, saved);
        if !allowed {
            return false;
        }
        let Some(rendered) = self.machine.render(value) else {
            return false;
        };
        if rendered.len() > MAX_INLINE_RENDER_LEN {
            return false;
        }
        let text = rendered_in_context(self.source, rendered, expr.span());
        self.pending_expr_folds.push((expr.span(), text));
        true
    }

    fn expr_references_resident_pool(&self, expr: &Expression<'_>) -> bool {
        struct PoolRefCheck<'s, 'ast> {
            semantic: &'s Semantic<'ast>,
            pools: &'s HashSet<SymbolId>,
            found: bool,
        }
        impl<'a> Visit<'a> for PoolRefCheck<'_, '_> {
            fn visit_function(&mut self, _: &Function<'a>, _: ScopeFlags) {}
            fn visit_arrow_function_expression(&mut self, _: &ArrowFunctionExpression<'a>) {}
            fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
                if !self.found
                    && let Some(ref_id) = id.reference_id.get()
                    && let Some(sym) = self.semantic.scoping().get_reference(ref_id).symbol_id()
                    && self.pools.contains(&sym)
                {
                    self.found = true;
                }
            }
        }
        let mut check = PoolRefCheck {
            semantic: self.semantic,
            pools: &self.resident_pools,
            found: false,
        };
        check.visit_expression(expr);
        check.found
    }

    fn enter_function_body(&mut self, body: &'a FunctionBody<'a>, env: usize, depth: usize) {
        let child_env = self.machine.push_eval_scope(env);
        self.process_statements(&body.statements, child_env, depth + 1, &HashMap::new());
    }

    fn recurse_stmt(
        &mut self,
        stmt: &'a Statement<'a>,
        env: usize,
        depth: usize,
        fn_syms: &HashMap<String, SymbolId>,
    ) {
        match stmt {
            Statement::FunctionDeclaration(f) => {
                if let Some(body) = &f.body {
                    self.enter_function_body(body, env, depth);
                }
            }
            Statement::BlockStatement(b) => {
                self.process_statements(&b.body, env, depth, fn_syms);
            }
            Statement::ExpressionStatement(e) => self.recurse_expr(&e.expression, env, depth),
            Statement::ReturnStatement(r) => {
                if let Some(arg) = &r.argument {
                    self.recurse_expr(arg, env, depth);
                }
            }
            Statement::ThrowStatement(t) => self.recurse_expr(&t.argument, env, depth),
            Statement::LabeledStatement(l) => self.recurse_stmt(&l.body, env, depth, fn_syms),
            Statement::VariableDeclaration(decl) => {
                for d in &decl.declarations {
                    if let Some(init) = &d.init {
                        self.recurse_expr(init, env, depth);
                    }
                }
            }
            Statement::IfStatement(if_stmt) => {
                self.recurse_expr(&if_stmt.test, env, depth);
                self.recurse_stmt(&if_stmt.consequent, env, depth, fn_syms);
                if let Some(alt) = &if_stmt.alternate {
                    self.recurse_stmt(alt, env, depth, fn_syms);
                }
            }
            Statement::WhileStatement(w) => {
                self.recurse_expr(&w.test, env, depth);
                self.recurse_stmt(&w.body, env, depth, fn_syms);
            }
            Statement::DoWhileStatement(d) => {
                self.recurse_stmt(&d.body, env, depth, fn_syms);
                self.recurse_expr(&d.test, env, depth);
            }
            Statement::ForStatement(f) => {
                if let Some(ForStatementInit::VariableDeclaration(v)) = &f.init {
                    for d in &v.declarations {
                        if let Some(init) = &d.init {
                            self.recurse_expr(init, env, depth);
                        }
                    }
                } else if let Some(init) = f.init.as_ref().and_then(ForStatementInit::as_expression)
                {
                    self.recurse_expr(init, env, depth);
                }
                if let Some(test) = &f.test {
                    self.recurse_expr(test, env, depth);
                }
                if let Some(update) = &f.update {
                    self.recurse_expr(update, env, depth);
                }
                self.recurse_stmt(&f.body, env, depth, fn_syms);
            }
            Statement::ForInStatement(f) => {
                self.recurse_expr(&f.right, env, depth);
                self.recurse_stmt(&f.body, env, depth, fn_syms);
            }
            Statement::ForOfStatement(f) => {
                self.recurse_expr(&f.right, env, depth);
                self.recurse_stmt(&f.body, env, depth, fn_syms);
            }
            Statement::SwitchStatement(sw) => {
                self.recurse_expr(&sw.discriminant, env, depth);
                for c in &sw.cases {
                    self.process_statements(&c.consequent, env, depth, fn_syms);
                }
            }
            Statement::TryStatement(t) => {
                self.process_statements(&t.block.body, env, depth, fn_syms);
                if let Some(h) = &t.handler {
                    self.process_statements(&h.body.body, env, depth, fn_syms);
                }
                if let Some(fin) = &t.finalizer {
                    self.process_statements(&fin.body, env, depth, fn_syms);
                }
            }
            Statement::ExportDefaultDeclaration(ed) => {
                if let Some(e) = ed.declaration.as_expression() {
                    self.recurse_expr(e, env, depth);
                } else if let ExportDefaultDeclarationKind::FunctionDeclaration(f) = &ed.declaration
                    && let Some(body) = &f.body
                {
                    self.enter_function_body(body, env, depth);
                }
            }
            _ => {}
        }
    }

    fn recurse_expr(&mut self, expr: &'a Expression<'a>, env: usize, depth: usize) {
        match expr {
            Expression::FunctionExpression(f) => {
                if let Some(body) = &f.body {
                    self.enter_function_body(body, env, depth);
                }
            }
            Expression::ArrowFunctionExpression(a) => {
                if let ArrowFunctionBody::FunctionBody(body) = &a.body {
                    self.enter_function_body(body, env, depth);
                }
            }
            Expression::ParenthesizedExpression(p) => self.recurse_expr(&p.expression, env, depth),
            Expression::UnaryExpression(u) => self.recurse_expr(&u.argument, env, depth),
            Expression::BinaryExpression(b) => {
                self.recurse_expr(&b.left, env, depth);
                self.recurse_expr(&b.right, env, depth);
            }
            Expression::LogicalExpression(l) => {
                self.recurse_expr(&l.left, env, depth);
                self.recurse_expr(&l.right, env, depth);
            }
            Expression::ConditionalExpression(c) => {
                self.recurse_expr(&c.test, env, depth);
                self.recurse_expr(&c.consequent, env, depth);
                self.recurse_expr(&c.alternate, env, depth);
            }
            Expression::SequenceExpression(s) => {
                for e in &s.expressions {
                    self.recurse_expr(e, env, depth);
                }
            }
            Expression::AssignmentExpression(a) => self.recurse_expr(&a.right, env, depth),
            Expression::ArrayExpression(arr) => {
                for el in &arr.elements {
                    match el {
                        ArrayExpressionElement::SpreadElement(s) => {
                            self.recurse_expr(&s.argument, env, depth);
                        }
                        other => {
                            if let Some(e) = other.as_expression() {
                                self.recurse_expr(e, env, depth);
                            }
                        }
                    }
                }
            }
            Expression::ObjectExpression(obj) => {
                for prop in &obj.properties {
                    match prop {
                        ObjectPropertyKind::ObjectProperty(p) => {
                            if p.computed
                                && let Some(k) = p.key.as_expression()
                            {
                                self.recurse_expr(k, env, depth);
                            }
                            self.recurse_expr(&p.value, env, depth);
                        }
                        ObjectPropertyKind::SpreadProperty(s) => {
                            self.recurse_expr(&s.argument, env, depth);
                        }
                    }
                }
            }
            Expression::CallExpression(call) => {
                self.recurse_expr(&call.callee, env, depth);
                for arg in &call.arguments {
                    match arg {
                        Argument::SpreadElement(s) => self.recurse_expr(&s.argument, env, depth),
                        other => {
                            if let Some(e) = other.as_expression() {
                                self.recurse_expr(e, env, depth);
                            }
                        }
                    }
                }
            }
            Expression::NewExpression(ne) => {
                self.recurse_expr(&ne.callee, env, depth);
                for arg in &ne.arguments {
                    match arg {
                        Argument::SpreadElement(s) => self.recurse_expr(&s.argument, env, depth),
                        other => {
                            if let Some(e) = other.as_expression() {
                                self.recurse_expr(e, env, depth);
                            }
                        }
                    }
                }
            }
            Expression::StaticMemberExpression(m) => self.recurse_expr(&m.object, env, depth),
            Expression::ComputedMemberExpression(m) => {
                self.recurse_expr(&m.object, env, depth);
                self.recurse_expr(&m.expression, env, depth);
            }
            Expression::ChainExpression(c) => match &c.expression {
                ChainElement::CallExpression(call) => {
                    self.recurse_expr(&call.callee, env, depth);
                    for arg in &call.arguments {
                        match arg {
                            Argument::SpreadElement(s) => {
                                self.recurse_expr(&s.argument, env, depth);
                            }
                            other => {
                                if let Some(e) = other.as_expression() {
                                    self.recurse_expr(e, env, depth);
                                }
                            }
                        }
                    }
                }
                ChainElement::ComputedMemberExpression(m) => {
                    self.recurse_expr(&m.object, env, depth);
                    self.recurse_expr(&m.expression, env, depth);
                }
                ChainElement::StaticMemberExpression(m) => {
                    self.recurse_expr(&m.object, env, depth);
                }
                _ => {}
            },
            Expression::AwaitExpression(a) => self.recurse_expr(&a.argument, env, depth),
            Expression::YieldExpression(y) => {
                if let Some(arg) = &y.argument {
                    self.recurse_expr(arg, env, depth);
                }
            }
            Expression::TemplateLiteral(t) => {
                for e in &t.expressions {
                    self.recurse_expr(e, env, depth);
                }
            }
            Expression::TaggedTemplateExpression(t) => {
                self.recurse_expr(&t.tag, env, depth);
                for e in &t.quasi.expressions {
                    self.recurse_expr(e, env, depth);
                }
            }
            _ => {}
        }
    }

    fn emit_edits(self, program: &Program<'a>, edits: &mut Vec<Edit>, stats: &mut Stats) {
        let mut fold_spans: Vec<(u32, u32)> = self
            .pending_expr_folds
            .iter()
            .map(|(s, _)| (s.start, s.end))
            .collect();
        fold_spans.extend(self.prior_spans.iter().copied());
        fold_spans.sort_unstable();

        struct ReadCollector<'p, 'a, 'ast> {
            source: &'a str,
            semantic: &'p Semantic<'ast>,
            resolved_inline: &'p HashMap<SymbolId, String>,
            shorthand_value_spans: &'p HashSet<(u32, u32)>,
            write_spans: &'p HashSet<(u32, u32)>,
            delete_targets: &'p HashSet<(u32, u32)>,
            skip_spans: &'p [(u32, u32)],
            replacements: Vec<(SymbolId, Span, String)>,
            covered_syms: HashMap<SymbolId, usize>,
            total_reads: HashMap<SymbolId, usize>,
        }
        impl<'a> Visit<'a> for ReadCollector<'_, 'a, '_> {
            fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
                let Some(ref_id) = id.reference_id.get() else {
                    return;
                };
                let r = self.semantic.scoping().get_reference(ref_id);
                let Some(sym) = r.symbol_id() else { return };
                if !self.resolved_inline.contains_key(&sym) {
                    return;
                }
                if r.is_write()
                    || self.write_spans.contains(&(id.span.start, id.span.end))
                    || self.delete_targets.contains(&(id.span.start, id.span.end))
                {
                    return;
                }
                *self.total_reads.entry(sym).or_insert(0) += 1;
                if self
                    .shorthand_value_spans
                    .contains(&(id.span.start, id.span.end))
                {
                    return;
                }
                if overlaps_any(self.skip_spans, id.span) {
                    return;
                }
                let rendered = &self.resolved_inline[&sym];
                let text = rendered_in_context(self.source, rendered.clone(), id.span);
                self.replacements.push((sym, id.span, text));
                *self.covered_syms.entry(sym).or_insert(0) += 1;
            }
        }

        let mut reads = ReadCollector {
            source: self.source,
            semantic: self.semantic,
            resolved_inline: &self.resolved_inline,
            shorthand_value_spans: &self.meta.shorthand_value_spans,
            write_spans: &self.meta.write_spans,
            delete_targets: &self.meta.delete_targets,
            skip_spans: &fold_spans,
            replacements: Vec::new(),
            covered_syms: HashMap::new(),
            total_reads: HashMap::new(),
        };
        reads.visit_program(program);

        for (span, text) in self.pending_expr_folds {
            edits.push(Edit::new(span.start, span.end, text));
            stats.constants += 1;
        }
        for (_sym, span, text) in reads.replacements {
            edits.push(Edit::new(span.start, span.end, text));
            stats.constants += 1;
        }

        let mut seq_removals: HashMap<Span, Vec<Span>> = HashMap::new();
        for (sym, w) in &self.form2_writes {
            let total = reads.total_reads.get(sym).copied().unwrap_or(0);
            let covered = reads.covered_syms.get(sym).copied().unwrap_or(0);
            if total != covered || overlaps_any(&self.prior_spans, w.assign_span) {
                continue;
            }
            if !w.in_sequence {
                edits.push(
                    Edit::new(w.stmt_span.start, w.stmt_span.end, "")
                        .with_reason(EditReason::StringScaffold),
                );
            } else if let Some(seq_span) = w.seq_span {
                seq_removals
                    .entry(seq_span)
                    .or_default()
                    .push(w.assign_span);
            }
        }

        for sm in &self.state_machine_for_loops {
            let all_covered = sm.written_syms.iter().all(|sym| {
                let total = reads.total_reads.get(sym).copied().unwrap_or(0);
                let covered = reads.covered_syms.get(sym).copied().unwrap_or(0);
                total == covered
            });
            if !all_covered || overlaps_any(&self.prior_spans, sm.for_span) {
                continue;
            }
            let arr_local_only = sm.arr_sym.is_none_or(|sym| {
                only_referenced_in(self.semantic, sym, sm.for_span, &sm.setup_assigns)
            });
            let state_local_only = sm.state_sym.is_none_or(|sym| {
                only_referenced_in(self.semantic, sym, sm.for_span, &sm.setup_assigns)
            });
            if arr_local_only && state_local_only {
                edits.push(
                    Edit::new(sm.for_span.start, sm.for_span.end, "")
                        .with_reason(EditReason::StringScaffold),
                );
                for (assign_span, stmt_span, seq_span) in &sm.setup_assigns {
                    if let Some(seq_sp) = seq_span {
                        seq_removals.entry(*seq_sp).or_default().push(*assign_span);
                    } else {
                        edits.push(
                            Edit::new(stmt_span.start, stmt_span.end, "")
                                .with_reason(EditReason::StringScaffold),
                        );
                    }
                }
            }
        }

        for ic in &self.init_call_stmts {
            let all_covered = ic.written_syms.iter().all(|sym| {
                let total = reads.total_reads.get(sym).copied().unwrap_or(0);
                let covered = reads.covered_syms.get(sym).copied().unwrap_or(0);
                total == covered
            });
            if all_covered
                && !overlaps_any(&self.prior_spans, ic.call_span)
                && self.semantic.symbol_references(ic.fn_sym).count() == 1
            {
                if !ic.in_sequence {
                    edits.push(
                        Edit::new(ic.stmt_span.start, ic.stmt_span.end, "")
                            .with_reason(EditReason::StringScaffold),
                    );
                } else if let Some(seq_sp) = ic.seq_span {
                    seq_removals.entry(seq_sp).or_default().push(ic.call_span);
                }
            }
        }

        if !seq_removals.is_empty() {
            let mut cutter = SeqCutter {
                removals: &seq_removals,
                handled_seqs: HashSet::new(),
                edits,
            };
            cutter.visit_program(program);
        }
    }
}

fn is_bare_primitive_literal(expr: &Expression<'_>) -> bool {
    match strip_parens(expr) {
        Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_) => true,
        Expression::TemplateLiteral(t) => t.expressions.is_empty(),
        Expression::Identifier(id) => {
            matches!(id.name.as_str(), "undefined" | "NaN" | "Infinity")
        }
        Expression::UnaryExpression(u) => {
            matches!(
                u.operator,
                UnaryOperator::UnaryNegation | UnaryOperator::UnaryPlus
            ) && matches!(strip_parens(&u.argument), Expression::NumericLiteral(_))
        }
        _ => false,
    }
}

fn only_referenced_in(
    semantic: &Semantic<'_>,
    sym: SymbolId,
    for_span: Span,
    setup: &[(Span, Span, Option<Span>)],
) -> bool {
    for r in semantic.symbol_references(sym) {
        let sp = semantic.nodes().get_node(r.node_id()).kind().span();
        let in_for = sp.start >= for_span.start && sp.end <= for_span.end;
        let in_setup = setup
            .iter()
            .any(|(a, _, _)| sp.start >= a.start && sp.end <= a.end);
        if !in_for && !in_setup {
            return false;
        }
    }
    true
}

struct SeqCutter<'r, 'e> {
    removals: &'r HashMap<Span, Vec<Span>>,
    handled_seqs: HashSet<Span>,
    edits: &'e mut Vec<Edit>,
}

impl<'a> Visit<'a> for SeqCutter<'_, '_> {
    fn visit_expression_statement(&mut self, stmt: &ExpressionStatement<'a>) {
        if let Expression::SequenceExpression(seq) = &stmt.expression
            && let Some(removed_spans) = self.removals.get(&seq.span)
        {
            self.handled_seqs.insert(seq.span);
            let selected: Vec<bool> = seq
                .expressions
                .iter()
                .map(|item| removed_spans.contains(&item.span()))
                .collect();
            if selected.iter().all(|b| *b) {
                self.edits.push(
                    Edit::new(stmt.span.start, stmt.span.end, "")
                        .with_reason(EditReason::StringScaffold),
                );
                return;
            }
            for cut in sequence_cuts(&seq.expressions, &selected) {
                self.edits.push(
                    Edit::new(cut.start, cut.end, "").with_reason(EditReason::StringScaffold),
                );
            }
            for (item, &rm) in seq.expressions.iter().zip(selected.iter()) {
                if !rm {
                    self.visit_expression(item);
                }
            }
            return;
        }
        walk::walk_expression_statement(self, stmt);
    }

    fn visit_for_statement(&mut self, stmt: &ForStatement<'a>) {
        if let Some(ForStatementInit::SequenceExpression(seq)) = &stmt.init
            && let Some(removed_spans) = self.removals.get(&seq.span)
        {
            self.handled_seqs.insert(seq.span);
            let selected: Vec<bool> = seq
                .expressions
                .iter()
                .map(|item| removed_spans.contains(&item.span()))
                .collect();
            if selected.iter().all(|b| *b) {
                self.edits.push(
                    Edit::new(seq.span.start, seq.span.end, "")
                        .with_reason(EditReason::StringScaffold),
                );
            } else {
                for cut in sequence_cuts(&seq.expressions, &selected) {
                    self.edits.push(
                        Edit::new(cut.start, cut.end, "").with_reason(EditReason::StringScaffold),
                    );
                }
            }
        }
        walk::walk_for_statement(self, stmt);
    }

    fn visit_sequence_expression(&mut self, seq: &SequenceExpression<'a>) {
        if !self.handled_seqs.contains(&seq.span)
            && let Some(removed_spans) = self.removals.get(&seq.span)
        {
            self.handled_seqs.insert(seq.span);
            let selected: Vec<bool> = seq
                .expressions
                .iter()
                .map(|item| removed_spans.contains(&item.span()))
                .collect();
            if !selected.is_empty() && selected.iter().any(|b| *b) && !selected.iter().all(|b| *b) {
                for cut in sequence_cuts(&seq.expressions, &selected) {
                    self.edits.push(
                        Edit::new(cut.start, cut.end, "").with_reason(EditReason::StringScaffold),
                    );
                }
            }
        }
        walk::walk_sequence_expression(self, seq);
    }
}

fn sequence_cuts(items: &[Expression<'_>], selected: &[bool]) -> Vec<Span> {
    let mut cuts = Vec::new();
    let mut index = 0;
    while index < items.len() {
        if !selected[index] {
            index += 1;
            continue;
        }
        let start = index;
        while index + 1 < items.len() && selected[index + 1] {
            index += 1;
        }
        let end = index;
        let cut = if start == 0 {
            if end + 1 < items.len() {
                Span::new(items[0].span().start, items[end + 1].span().start)
            } else {
                Span::new(items[0].span().start, items[end].span().end)
            }
        } else {
            Span::new(items[start - 1].span().end, items[end].span().end)
        };
        cuts.push(cut);
        index += 1;
    }
    cuts
}

fn collect_deferred_fn_spans<'a>(stmt: &'a Statement<'a>, out: &mut Vec<Span>) {
    struct DeferredScan<'o> {
        out: &'o mut Vec<Span>,
    }
    impl<'a> Visit<'a> for DeferredScan<'_> {
        fn visit_function(&mut self, function: &Function<'a>, _flags: ScopeFlags) {
            self.out.push(function.span);
        }
        fn visit_arrow_function_expression(&mut self, arrow: &ArrowFunctionExpression<'a>) {
            self.out.push(arrow.span);
        }
        fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
            if matches!(
                strip_parens(&call.callee),
                Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_)
            ) {
                for arg in &call.arguments {
                    walk::walk_argument(self, arg);
                }
                return;
            }
            walk::walk_call_expression(self, call);
        }
    }
    let mut scan = DeferredScan { out };
    scan.visit_statement(stmt);
}

fn state_test_ident<'a>(test: &'a Expression<'a>) -> Option<&'a str> {
    let Expression::BinaryExpression(bin) = strip_parens(test) else {
        return None;
    };
    match (&bin.left, &bin.right) {
        (Expression::Identifier(id), lit) if is_numeric_const(lit) => Some(id.name.as_str()),
        (lit, Expression::Identifier(id)) if is_numeric_const(lit) => Some(id.name.as_str()),
        _ => None,
    }
}

fn is_numeric_const(expr: &Expression<'_>) -> bool {
    match strip_parens(expr) {
        Expression::NumericLiteral(_) => true,
        Expression::UnaryExpression(u) => {
            matches!(
                u.operator,
                UnaryOperator::UnaryNegation | UnaryOperator::UnaryPlus
            ) && is_numeric_const(&u.argument)
        }
        _ => false,
    }
}

fn for_dispatch_array_name<'a>(
    for_stmt: &'a ForStatement<'a>,
    state_name: &str,
) -> Option<&'a str> {
    let assign_expr = find_single_assign_in_stmt(&for_stmt.body).or_else(|| {
        for_stmt
            .update
            .as_ref()
            .and_then(find_single_assign_in_expr)
    })?;
    let AssignmentTarget::AssignmentTargetIdentifier(lhs) = &assign_expr.left else {
        return None;
    };
    if lhs.name.as_str() != state_name {
        return None;
    }
    let Expression::CallExpression(call) = strip_parens(&assign_expr.right) else {
        return None;
    };
    let Expression::ComputedMemberExpression(mem) = strip_parens(&call.callee) else {
        return None;
    };
    let Expression::Identifier(arr) = strip_parens(&mem.object) else {
        return None;
    };
    let Expression::Identifier(idx) = strip_parens(&mem.expression) else {
        return None;
    };
    (idx.name.as_str() == state_name).then(|| arr.name.as_str())
}

fn find_single_assign_in_stmt<'a>(stmt: &'a Statement<'a>) -> Option<&'a AssignmentExpression<'a>> {
    match stmt {
        Statement::ExpressionStatement(e) => find_single_assign_in_expr(&e.expression),
        Statement::BlockStatement(b) if b.body.len() == 1 => find_single_assign_in_stmt(&b.body[0]),
        _ => None,
    }
}

fn find_single_assign_in_expr<'a>(
    expr: &'a Expression<'a>,
) -> Option<&'a AssignmentExpression<'a>> {
    match strip_parens(expr) {
        Expression::AssignmentExpression(a) => Some(a),
        _ => None,
    }
}

fn value_is_truthy(v: Value) -> bool {
    match v {
        Value::Bool(b) => b,
        Value::Num(n) => n != 0.0 && !n.is_nan(),
        Value::Null | Value::Undefined | Value::Unknown(_) => false,
        _ => true,
    }
}

fn rendered_in_context(source: &str, text: String, span: Span) -> String {
    let negative = text.starts_with('-');
    let integer =
        text.starts_with(|c: char| c.is_ascii_digit()) && !text.contains(['.', 'e', 'E', 'x', 'X']);
    if !negative && !integer {
        return text;
    }
    let before = source[..span.start as usize].chars().next_back();
    let after = source[span.end as usize..]
        .chars()
        .find(|c| !c.is_whitespace());
    let collision = (negative && (before == Some('-') || matches!(after, Some('.' | '[' | '*'))))
        || (integer && after == Some('.'));
    if collision { format!("({text})") } else { text }
}
