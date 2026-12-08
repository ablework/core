use super::purity::FunctionPurity;
use super::*;

/// Result of purity analysis.
///
/// `declarations` holds every function that may be invoked directly, keyed by
/// its span. `names` holds the subset whose name has exactly one pure
/// declaration; only those can be installed in the interpreter's root
/// environment, because a name lookup there cannot distinguish two scopes.
pub(crate) struct Purity {
    pub(crate) declarations: BTreeSet<DeclKey>,
    pub(crate) names: BTreeSet<String>,
    /// Declarations whose evaluation may be attempted with mutation tracking
    /// when static purity cannot prove the selected path harmless.
    pub(crate) trial: BTreeSet<DeclKey>,
    /// Names with exactly one trial declaration, installed for nested lookups
    /// made while a trial runs.
    pub(crate) trial_names: BTreeSet<String>,
    /// Primitive bindings with exactly one value, usable as call arguments.
    pub(crate) constants: BTreeSet<String>,
    /// String-valued constants, used to resolve computed member calls.
    pub(crate) constant_strings: BTreeMap<String, String>,
    /// For each declaration, the lookup tables referenced only inside it.
    /// Memo writes to those tables vanish with the calls that folded.
    pub(crate) private: BTreeMap<DeclKey, BTreeSet<String>>,
    /// For each declaration, immutable bindings read only inside it. The
    /// modelled prelude supplies their values; a value it could not model
    /// makes the fold fail rather than guess.
    pub(crate) reads: BTreeMap<DeclKey, BTreeSet<String>>,
    /// Unshadowed lookup tables (`var T = []/{}`) written only inside 0-arg
    /// prelude initializer calls and read exclusively via member indexing
    /// (`table_name -> init_fn_names`).
    pub(crate) prelude_tables: BTreeMap<String, BTreeSet<String>>,
}

pub(crate) fn collect_prelude_tables(
    program: &Program<'_>,
    semantic: &Semantic<'_>,
) -> BTreeMap<String, BTreeSet<String>> {
    use std::collections::{HashMap, HashSet};

    fn ref_symbol<'a>(semantic: &Semantic<'a>, id: &IdentifierReference<'a>) -> Option<SymbolId> {
        let ref_id = id.reference_id.get()?;
        semantic.scoping().get_reference(ref_id).symbol_id()
    }

    #[derive(Default)]
    struct BindingCount<'a>(HashMap<&'a str, usize>);
    impl<'a> Visit<'a> for BindingCount<'a> {
        fn visit_binding_identifier(&mut self, id: &BindingIdentifier<'a>) {
            *self.0.entry(id.name.as_str()).or_insert(0) += 1;
        }
    }

    struct DirectZeroArgCalls<'s, 'ast> {
        semantic: &'s Semantic<'ast>,
        syms: Vec<SymbolId>,
    }
    impl<'a> Visit<'a> for DirectZeroArgCalls<'_, '_> {
        fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
            if !call.optional
                && call.arguments.is_empty()
                && let Expression::Identifier(id) = crate::util::strip_parens(&call.callee)
                && let Some(ref_id) = id.reference_id.get()
                && let Some(sym) = self.semantic.scoping().get_reference(ref_id).symbol_id()
            {
                self.syms.push(sym);
            }
            walk::walk_call_expression(self, call);
        }
    }

    struct PreludeBody<'a> {
        body_span: Span,
        tables: BTreeSet<&'a str>,
        init_fn_spans: HashMap<Span, &'a str>,
        init_fns: HashMap<SymbolId, (&'a str, Span)>,
    }

    fn collect_direct_calls<'a>(
        semantic: &Semantic<'_>,
        expr: &'a Expression<'a>,
        out: &mut Vec<SymbolId>,
    ) {
        match crate::util::strip_parens(expr) {
            Expression::SequenceExpression(seq) => {
                for item in &seq.expressions {
                    collect_direct_calls(semantic, item, out);
                }
            }
            _ => {
                if let Some(call) = crate::eval::as_call(expr)
                    && !call.optional
                    && call.arguments.is_empty()
                    && let Expression::Identifier(id) = crate::util::strip_parens(&call.callee)
                    && let Some(ref_id) = id.reference_id.get()
                    && let Some(sym) = semantic.scoping().get_reference(ref_id).symbol_id()
                {
                    out.push(sym);
                }
            }
        }
    }

    fn collect_bodies<'a>(
        statements: &'a [Statement<'a>],
        body_span: Span,
        depth: u8,
        semantic: &Semantic<'_>,
        binding_counts: &HashMap<&'a str, usize>,
        out: &mut Vec<PreludeBody<'a>>,
    ) {
        if depth >= 8 {
            return;
        }
        let mut tables: BTreeSet<&'a str> = BTreeSet::new();
        let mut zero_arg_fns: HashMap<SymbolId, (&'a str, &'a Function<'a>)> = HashMap::new();
        let mut direct_calls: Vec<SymbolId> = Vec::new();
        for stmt in statements {
            match stmt {
                Statement::VariableDeclaration(decl) => {
                    for declarator in &decl.declarations {
                        if let BindingPattern::BindingIdentifier(id) = &declarator.id
                            && binding_counts.get(id.name.as_str()) == Some(&1)
                            && declarator.init.as_ref().is_some_and(is_table_initializer)
                        {
                            tables.insert(id.name.as_str());
                        }
                    }
                }
                Statement::FunctionDeclaration(func) => {
                    if let Some(id) = &func.id
                        && let Some(sym) = id.symbol_id.get()
                        && func.params.items.is_empty()
                        && func.params.rest.is_none()
                        && func.body.is_some()
                    {
                        zero_arg_fns.insert(sym, (id.name.as_str(), func));
                    }
                }
                Statement::ExpressionStatement(expr_stmt) => {
                    collect_direct_calls(semantic, &expr_stmt.expression, &mut direct_calls);
                }
                _ => {}
            }
        }

        if !tables.is_empty() {
            let mut active: HashSet<SymbolId> = HashSet::new();
            let mut queue: Vec<SymbolId> = Vec::new();
            for sym in direct_calls {
                if zero_arg_fns.contains_key(&sym) && active.insert(sym) {
                    queue.push(sym);
                }
            }
            while let Some(sym) = queue.pop() {
                if let Some(&(_, func)) = zero_arg_fns.get(&sym)
                    && let Some(body) = &func.body
                {
                    let mut calls = DirectZeroArgCalls {
                        semantic,
                        syms: Vec::new(),
                    };
                    calls.visit_function_body(body);
                    for callee_sym in calls.syms {
                        if zero_arg_fns.contains_key(&callee_sym) && active.insert(callee_sym) {
                            queue.push(callee_sym);
                        }
                    }
                }
            }
            let mut init_fn_spans = HashMap::new();
            let mut init_fns = HashMap::new();
            for sym in active {
                if let Some(&(name, func)) = zero_arg_fns.get(&sym)
                    && let Some(body) = &func.body
                {
                    init_fn_spans.insert(body.span, name);
                    init_fns.insert(sym, (name, body.span));
                }
            }
            out.push(PreludeBody {
                body_span,
                tables,
                init_fn_spans,
                init_fns,
            });
        }

        for stmt in statements {
            if let Some(body) = crate::eval::module_wrapper_body(stmt, depth == 0) {
                collect_bodies(
                    &body.statements,
                    body.span,
                    depth + 1,
                    semantic,
                    binding_counts,
                    out,
                );
            }
        }
    }

    let mut counts = BindingCount::default();
    counts.visit_program(program);
    let mut bodies = Vec::new();
    collect_bodies(
        &program.body,
        program.span,
        0,
        semantic,
        &counts.0,
        &mut bodies,
    );
    if bodies.is_empty() {
        return BTreeMap::new();
    }

    let mut table_owner: HashMap<&str, usize> = HashMap::new();
    let mut init_fn_by_sym: HashMap<SymbolId, (usize, Span, &str)> = HashMap::new();
    for (idx, body) in bodies.iter().enumerate() {
        for &table in &body.tables {
            table_owner.insert(table, idx);
        }
        for (&sym, &(fn_name, _)) in &body.init_fns {
            init_fn_by_sym.insert(sym, (idx, body.body_span, fn_name));
        }
    }

    struct Verify<'a, 'b, 'ast> {
        semantic: &'b Semantic<'ast>,
        bodies: &'b [PreludeBody<'a>],
        table_owner: &'b HashMap<&'a str, usize>,
        init_fn_by_sym: &'b HashMap<SymbolId, (usize, Span, &'a str)>,
        fn_body_stack: Vec<Span>,
        member_object_spans: HashSet<Span>,
        rejected_tables: HashSet<&'a str>,
        dirty_inits: HashSet<&'a str>,
        table_writers: BTreeMap<&'a str, BTreeSet<String>>,
    }

    impl<'a> Verify<'a, '_, '_> {
        fn record_table_write(&mut self, table: &'a str) {
            let Some(&body_idx) = self.table_owner.get(table) else {
                return;
            };
            let current_init = self
                .fn_body_stack
                .last()
                .and_then(|span| self.bodies[body_idx].init_fn_spans.get(span).copied());
            match current_init {
                Some(init_name) => {
                    self.table_writers
                        .entry(table)
                        .or_default()
                        .insert(init_name.to_owned());
                }
                None => {
                    self.rejected_tables.insert(table);
                }
            }
        }
    }

    impl<'a> Visit<'a> for Verify<'a, '_, '_> {
        fn visit_function_body(&mut self, body: &FunctionBody<'a>) {
            self.fn_body_stack.push(body.span);
            walk::walk_function_body(self, body);
            self.fn_body_stack.pop();
        }

        fn visit_static_member_expression(&mut self, member: &StaticMemberExpression<'a>) {
            if let Expression::Identifier(id) = crate::util::strip_parens(&member.object)
                && self.table_owner.contains_key(id.name.as_str())
            {
                self.member_object_spans.insert(id.span);
            }
            walk::walk_static_member_expression(self, member);
        }

        fn visit_computed_member_expression(&mut self, member: &ComputedMemberExpression<'a>) {
            if let Expression::Identifier(id) = crate::util::strip_parens(&member.object)
                && self.table_owner.contains_key(id.name.as_str())
            {
                self.member_object_spans.insert(id.span);
            }
            walk::walk_computed_member_expression(self, member);
        }

        fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
            if !call.optional
                && call.arguments.is_empty()
                && let Expression::Identifier(callee) = crate::util::strip_parens(&call.callee)
                && let Some(sym) = ref_symbol(self.semantic, callee)
                && let Some(&(body_idx, owner_span, init_name)) = self.init_fn_by_sym.get(&sym)
            {
                let allowed = match self.fn_body_stack.last().copied() {
                    None => body_idx == 0,
                    Some(cur) => {
                        cur == owner_span || self.bodies[body_idx].init_fn_spans.contains_key(&cur)
                    }
                };
                if !allowed {
                    self.dirty_inits.insert(init_name);
                }
            }
            let mut_recv = match crate::util::strip_parens(&call.callee) {
                Expression::StaticMemberExpression(m)
                    if is_mutating_table_method(m.property.name.as_str()) =>
                {
                    Some(&m.object)
                }
                Expression::ComputedMemberExpression(m)
                    if crate::util::static_member_key(&m.expression)
                        .as_deref()
                        .is_some_and(is_mutating_table_method) =>
                {
                    Some(&m.object)
                }
                _ => None,
            };
            if let Some(recv) = mut_recv
                && let Expression::Identifier(id) = crate::util::strip_parens(recv)
                && let Some((&table, _)) = self.table_owner.get_key_value(id.name.as_str())
            {
                self.record_table_write(table);
            }
            walk::walk_call_expression(self, call);
        }

        fn visit_assignment_expression(&mut self, assign: &AssignmentExpression<'a>) {
            match &assign.left {
                AssignmentTarget::AssignmentTargetIdentifier(id) => {
                    if let Some((&table, _)) = self.table_owner.get_key_value(id.name.as_str()) {
                        self.rejected_tables.insert(table);
                    }
                }
                _ => {
                    if let Some(root) = crate::util::assignment_root(&assign.left)
                        && let Some((&table, _)) = self.table_owner.get_key_value(root)
                    {
                        self.record_table_write(table);
                    }
                }
            }
            walk::walk_assignment_expression(self, assign);
        }

        fn visit_update_expression(&mut self, update: &UpdateExpression<'a>) {
            match &update.argument {
                SimpleAssignmentTarget::AssignmentTargetIdentifier(id) => {
                    if let Some((&table, _)) = self.table_owner.get_key_value(id.name.as_str()) {
                        self.rejected_tables.insert(table);
                    }
                }
                _ => {
                    if let Some(root) = crate::calls::aliases::simple_root(&update.argument)
                        && let Some((&table, _)) = self.table_owner.get_key_value(root)
                    {
                        self.record_table_write(table);
                    }
                }
            }
            walk::walk_update_expression(self, update);
        }

        fn visit_unary_expression(&mut self, unary: &UnaryExpression<'a>) {
            if unary.operator == oxc_syntax::operator::UnaryOperator::Delete
                && let Some(root) = crate::calls::aliases::member_root(&unary.argument)
                && let Some((&table, _)) = self.table_owner.get_key_value(root)
            {
                self.rejected_tables.insert(table);
            }
            walk::walk_unary_expression(self, unary);
        }

        fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
            if let Some((&table, _)) = self.table_owner.get_key_value(id.name.as_str())
                && !self.member_object_spans.contains(&id.span)
            {
                self.rejected_tables.insert(table);
            }
        }
    }

    fn is_mutating_table_method(name: &str) -> bool {
        matches!(
            name,
            "push"
                | "pop"
                | "shift"
                | "unshift"
                | "splice"
                | "sort"
                | "reverse"
                | "fill"
                | "copyWithin"
        )
    }

    let mut verify = Verify {
        semantic,
        bodies: &bodies,
        table_owner: &table_owner,
        init_fn_by_sym: &init_fn_by_sym,
        fn_body_stack: Vec::new(),
        member_object_spans: HashSet::new(),
        rejected_tables: HashSet::new(),
        dirty_inits: HashSet::new(),
        table_writers: BTreeMap::new(),
    };
    verify.visit_program(program);

    let mut result = BTreeMap::new();
    for &table in table_owner.keys() {
        if verify.rejected_tables.contains(table) {
            continue;
        }
        let writers = verify.table_writers.remove(table).unwrap_or_default();
        if writers
            .iter()
            .any(|w| verify.dirty_inits.contains(w.as_str()))
        {
            continue;
        }
        result.insert(table.to_owned(), writers);
    }
    result
}

pub(crate) fn pure_functions<'a>(
    program: &Program<'a>,
    semantic: &Semantic<'a>,
    declarations: &BTreeMap<String, Vec<&'a Function<'a>>>,
) -> Purity {
    let table = collect_constant_table(program);
    let tables = collect_tables(program);
    let mut writes = MutationScan::default();
    writes.visit_program(program);
    let constants = table.names;
    let mut refs = ReferenceList::default();
    refs.visit_program(program);

    // Obfuscated bundles reuse one-letter names in independent scopes, so a
    // program-wide unique-name rule hides most decoders. Check every
    // declaration on its own instead; the call site is later resolved through
    // the lexical scopes, and only same-scope duplicates are ambiguous.
    //
    // A lookup table is private when every reference to it lies inside the
    // function that uses it. Folding then removes the only observer of the
    // table's contents, so memo writes cannot change what the program sees.
    //
    // A binding that is never written is also safe to read when all its
    // references lie inside the function. Obfuscators derive function aliases
    // such as `LW = "".constructor.fromCharCode` once and use them in one
    // decoder; the alias is not a table, but the same privacy argument applies.
    let all_bindings = collect_bindings(program);
    // Name -> (min_start, max_end) bounding box of every reference to that name.
    // Every reference of a name lies inside `function.span` iff its bounding box
    // does (`function.span.start <= min_start && max_end <= function.span.end`).
    // Sorting entries by `min_start` lets each function find its contained
    // bindings via `partition_point` in O(log B + hits) instead of scanning all
    // bindings per function (which was O(D * B)).
    let mut ref_bounds: std::collections::HashMap<&str, (u32, u32)> =
        std::collections::HashMap::new();
    for (name, span) in &refs.references {
        ref_bounds
            .entry(name.as_str())
            .and_modify(|(min_start, max_end)| {
                if span.start < *min_start {
                    *min_start = span.start;
                }
                if span.end > *max_end {
                    *max_end = span.end;
                }
            })
            .or_insert((span.start, span.end));
    }

    let mut unreferenced_tables: Vec<String> = Vec::new();
    let mut referenced_tables: Vec<(u32, u32, &str)> = Vec::new();
    for table in &tables {
        match ref_bounds.get(table.as_str()) {
            Some(&(min_start, max_end)) => {
                referenced_tables.push((min_start, max_end, table.as_str()));
            }
            None => unreferenced_tables.push(table.clone()),
        }
    }
    referenced_tables.sort_unstable_by_key(|(min_start, max_end, _)| (*min_start, *max_end));

    let mut immutable_reads: Vec<(u32, u32, &str)> = Vec::new();
    for binding in &all_bindings {
        if writes.names.contains(binding) {
            continue;
        }
        if let Some(&(min_start, max_end)) = ref_bounds.get(binding.as_str()) {
            immutable_reads.push((min_start, max_end, binding.as_str()));
        }
    }
    immutable_reads.sort_unstable_by_key(|(min_start, max_end, _)| (*min_start, *max_end));

    // Decoder-group-private tables: a lookup/memo table referenced exclusively
    // inside functions belonging to `declarations` (where every reference's
    // innermost enclosing AST function is one of those declarations). This covers
    // CV0-style decoder clusters (`var cache = {}; var O = ...; var W = ...;`)
    // that share a memo object without leaking it to surrounding code.
    let mut table_owner_decls: BTreeMap<String, (bool, Vec<DeclKey>)> = BTreeMap::new();
    {
        struct TableRefScan<'t> {
            tables: &'t BTreeSet<String>,
            decl_keys: std::collections::HashSet<DeclKey>,
            fn_stack: Vec<Option<DeclKey>>,
            info: &'t mut BTreeMap<String, (bool, Vec<DeclKey>)>,
        }
        impl<'a> Visit<'a> for TableRefScan<'_> {
            fn visit_function(&mut self, function: &Function<'a>, flags: ScopeFlags) {
                let key = declaration_key(function);
                self.fn_stack
                    .push(self.decl_keys.contains(&key).then_some(key));
                walk::walk_function(self, function, flags);
                self.fn_stack.pop();
            }
            fn visit_arrow_function_expression(&mut self, arrow: &ArrowFunctionExpression<'a>) {
                self.fn_stack.push(None);
                walk::walk_arrow_function_expression(self, arrow);
                self.fn_stack.pop();
            }
            fn visit_identifier_reference(&mut self, identifier: &IdentifierReference<'a>) {
                let name = identifier.name.as_str();
                if !self.tables.contains(name) {
                    return;
                }
                let entry = self
                    .info
                    .entry(name.to_owned())
                    .or_insert_with(|| (true, Vec::new()));
                match self.fn_stack.last().copied().flatten() {
                    Some(key) => {
                        if !entry.1.contains(&key) {
                            entry.1.push(key);
                        }
                    }
                    None => entry.0 = false,
                }
            }
        }
        let decl_keys: std::collections::HashSet<DeclKey> = declarations
            .values()
            .flatten()
            .map(|function| declaration_key(function))
            .collect();
        let mut scan = TableRefScan {
            tables: &tables,
            decl_keys,
            fn_stack: Vec::new(),
            info: &mut table_owner_decls,
        };
        scan.visit_program(program);
    }

    let mut private_tables: BTreeMap<DeclKey, BTreeSet<String>> = BTreeMap::new();
    let mut private_reads: BTreeMap<DeclKey, BTreeSet<String>> = BTreeMap::new();
    for functions in declarations.values() {
        for function in functions {
            let fspan = function.span;
            let key = declaration_key(function);
            let mut private: BTreeSet<String> = unreferenced_tables.iter().cloned().collect();
            let t_start =
                referenced_tables.partition_point(|(min_start, _, _)| *min_start < fspan.start);
            for &(min_start, max_end, name) in &referenced_tables[t_start..] {
                if min_start >= fspan.end {
                    break;
                }
                if max_end <= fspan.end {
                    private.insert(name.to_owned());
                }
            }
            for (table_name, (all_inside, owners)) in &table_owner_decls {
                if *all_inside && owners.contains(&key) {
                    private.insert(table_name.clone());
                }
            }
            private_tables.insert(key, private);

            let mut reads = BTreeSet::new();
            let r_start =
                immutable_reads.partition_point(|(min_start, _, _)| *min_start < fspan.start);
            for &(min_start, max_end, name) in &immutable_reads[r_start..] {
                if min_start >= fspan.end {
                    break;
                }
                if max_end <= fspan.end {
                    reads.insert(name.to_owned());
                }
            }
            private_reads.insert(key, reads);
        }
    }

    // Every declaration the scan could reason about, collected before the
    // purity closure is built. A reference's ambiguity is judged against this
    // set, not against all declarations of the same spelling.
    let mut scanned: Vec<(String, &'a Function<'a>, FunctionPurity<'a>)> = Vec::new();
    let mut scanned_keys: std::collections::HashSet<DeclKey> = std::collections::HashSet::new();
    for (name, functions) in declarations {
        for function in functions.iter().copied() {
            let key = declaration_key(function);
            let Some(private) = private_tables.get(&key) else {
                continue;
            };
            if !private_reads.contains_key(&key) {
                continue;
            }
            let Some(scan) = scan_function(name, function, private, &table.strings) else {
                continue;
            };
            scanned_keys.insert(key);
            scanned.push((name.to_owned(), function, scan));
        }
    }
    // A declaration is top-level when no other declaration's span strictly
    // contains it (`other.start < f.start && other.end > f.end`). Precompute
    // in O(D log D) via a sweep over spans sorted by `(start, Reverse(end))`
    // instead of an O(D) linear scan inside the reference loop.
    let mut all_decl_spans: Vec<(u32, u32, DeclKey)> = declarations
        .values()
        .flatten()
        .map(|function| {
            (
                function.span.start,
                function.span.end,
                declaration_key(function),
            )
        })
        .collect();
    all_decl_spans.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
    let mut top_level_keys: std::collections::HashSet<DeclKey> =
        std::collections::HashSet::with_capacity(all_decl_spans.len());
    let mut prev_start: Option<u32> = None;
    let mut prev_max_end = 0u32;
    let mut group_max_end = 0u32;
    for (start, end, key) in all_decl_spans {
        if prev_start != Some(start) {
            prev_max_end = prev_max_end.max(group_max_end);
            group_max_end = end;
            prev_start = Some(start);
        } else if end > group_max_end {
            group_max_end = end;
        }
        if end >= prev_max_end {
            top_level_keys.insert(key);
        }
    }

    let purity_debug = {
        static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ENABLED.get_or_init(|| std::env::var_os("DEOBF_PURITY").is_some())
    };
    let prelude_tables = collect_prelude_tables(program, semantic);
    let mut trial: BTreeSet<DeclKey> = BTreeSet::new();
    let mut candidates: BTreeMap<DeclKey, (&'a Function<'a>, BTreeSet<String>)> = BTreeMap::new();
    for (name, function, scan) in &scanned {
        let key = declaration_key(function);
        let private = &private_tables[&key];
        let reads = &private_reads[&key];
        // Trial folding runs the real call and judges the mutations it made.
        // It can only work when every free name resolves in the interpreter's
        // single root environment, so each function reference must name at
        // most one declaration the scan can reason about. A same-named
        // declaration in an unrelated scope that the scan rejected does not
        // make the reference ambiguous: only one of them can be installed.
        let references_known = scan.references.iter().all(|reference| {
            declarations.contains_key(reference)
                || private.contains(reference)
                || reads.contains(reference)
                || constants.contains(reference)
                || prelude_tables.contains_key(reference)
        });
        if purity_debug {
            tracing::debug!(
                "deobf: scan {name} impure={} refs={:?} known={references_known}",
                scan.impure,
                scan.references
            );
        }
        if references_known
            && scan.references.iter().all(|reference| {
                declarations.get(reference).is_none_or(|functions| {
                    functions
                        .iter()
                        .filter(|function| {
                            let k = declaration_key(function);
                            scanned_keys.contains(&k) && top_level_keys.contains(&k)
                        })
                        .count()
                        <= 1
                })
            })
        {
            trial.insert(key);
        }
        if scan.impure || !references_known {
            continue;
        }
        // Only function references participate in the purity closure.
        let calls = scan
            .references
            .iter()
            .filter(|reference| declarations.contains_key(*reference))
            .cloned()
            .collect();
        candidates.insert(key, (*function, calls));
    }

    // A direct call is safe when the callee is pure. A nested name lookup is
    // safe only when that name has one pure declaration, because the
    // interpreter installs it in a single root environment. Drop declarations
    // that depend on an ambiguous or impure callee until the set is stable.
    let mut safe: BTreeSet<DeclKey> = candidates.keys().copied().collect();
    loop {
        let before = safe.len();
        let snapshot = safe.clone();
        safe.retain(|key| {
            let Some((_, calls)) = candidates.get(key) else {
                return false;
            };
            calls.iter().all(|name| {
                declarations.get(name).is_some_and(|functions| {
                    functions
                        .iter()
                        .filter(|function| snapshot.contains(&declaration_key(function)))
                        .count()
                        == 1
                })
            })
        });
        if safe.len() == before {
            break;
        }
    }

    let mut names = BTreeSet::new();
    for (name, declarations) in declarations {
        let pure: Vec<DeclKey> = declarations
            .iter()
            .map(|function| declaration_key(function))
            .filter(|key| safe.contains(key))
            .collect();
        if pure.len() == 1 {
            names.insert(name.clone());
        }
    }
    // A trial calls other declarations by name, so only unambiguous names can
    // be installed in the interpreter's root environment. An installed
    // declaration may mention unmodelled globals in branches the selected path
    // never runs; the interpreter fails only when it reaches one, and the
    // trial then rolls back.
    let mut trial_names = BTreeSet::new();
    for (name, functions) in declarations {
        if functions.len() == 1 {
            trial_names.insert(name.clone());
        }
    }

    // `kuizuo`-style fallback: score call sites (`call_count`, literal-argument
    // ratio, indexed-array length) and trial the declarations that look like
    // decoders even when the static purity scan could not prove them harmless.
    // Unlike a name-only heuristic this accepts reused decoder names: the fold
    // path disambiguates duplicate declarations by semantic symbol id.
    let mut call_stats: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    struct CallScorer<'a> {
        stats: &'a mut BTreeMap<String, (usize, usize)>,
    }
    impl<'a> Visit<'a> for CallScorer<'_> {
        fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
            if let Expression::Identifier(id) = &call.callee {
                let entry = self.stats.entry(id.name.as_str().to_owned()).or_default();
                entry.0 += 1;
                entry.1 += call
                    .arguments
                    .iter()
                    .filter(|argument| {
                        argument
                            .as_expression()
                            .is_some_and(|expr| is_literal_argument(expr))
                    })
                    .count();
            }
            walk::walk_call_expression(self, call);
        }
    }
    let mut scorer = CallScorer {
        stats: &mut call_stats,
    };
    scorer.visit_program(program);
    let array_sizes = collect_array_sizes(program);
    for (name, functions) in declarations {
        // A pure *unique* declaration needs no fallback. A reused name can be
        // in `names` while still needing a scored winner for ambiguous folds.
        if trial_names.contains(name) || (names.contains(name) && functions.len() == 1) {
            continue;
        }
        let Some(&(count, literal_args)) = call_stats.get(name) else {
            continue;
        };
        if count < 2 || literal_args < count {
            continue;
        }
        let mut best: Option<(usize, u32, DeclKey)> = None;
        for function in functions {
            let array_len = body_indexed_array_size(function, &array_sizes);
            if array_len < 2 {
                continue;
            }
            let score = count * 2 + literal_args + array_len;
            if score < 7 {
                continue;
            }
            // Duplicate function declarations share a binding; the last one
            // wins at runtime, so it wins a score tie here too.
            let candidate = (score, function.span.start, declaration_key(function));
            if best.is_none_or(|current| candidate > current) {
                best = Some(candidate);
            }
        }
        if let Some((_, _, key)) = best {
            // General trial collection admits every declaration with known
            // references. For a scored name, only the winner is eligible at a
            // call site; otherwise symbol disambiguation cannot pick a runtime
            // winner when duplicate declarations share one semantic symbol.
            for function in functions {
                let decl_key = declaration_key(function);
                if decl_key != key {
                    trial.remove(&decl_key);
                }
            }
            trial.insert(key);
            trial_names.insert(name.clone());
        }
    }

    Purity {
        declarations: safe,
        names,
        trial,
        trial_names,
        constants,
        constant_strings: table.strings,
        private: private_tables,
        reads: private_reads,
        prelude_tables,
    }
}

fn is_literal_argument(expression: &Expression<'_>) -> bool {
    matches!(
        crate::util::strip_parens(expression),
        Expression::StringLiteral(_)
            | Expression::NumericLiteral(_)
            | Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_)
    )
}

fn collect_array_sizes(program: &Program<'_>) -> BTreeMap<String, usize> {
    struct Visitor {
        arrays: BTreeMap<String, usize>,
    }
    impl<'a> Visit<'a> for Visitor {
        fn visit_variable_declarator(&mut self, declarator: &VariableDeclarator<'a>) {
            if let Some(identifier) = declarator.id.get_binding_identifier()
                && let Some(init) = &declarator.init
                && let Expression::ArrayExpression(array) = crate::util::strip_parens(init)
            {
                self.arrays
                    .insert(identifier.name.to_string(), array.elements.len());
            }
            walk::walk_variable_declarator(self, declarator);
        }
    }
    let mut visitor = Visitor {
        arrays: BTreeMap::new(),
    };
    visitor.visit_program(program);
    visitor.arrays
}

/// Length of the largest literal array the function indexes by identifier.
/// This is the array-length half of the decoder score: a one-element array is
/// too weak a signal, while a multi-element table is the shape obfuscators use.
fn body_indexed_array_size(function: &Function<'_>, arrays: &BTreeMap<String, usize>) -> usize {
    struct Visitor {
        indexed: BTreeSet<String>,
    }
    impl<'a> Visit<'a> for Visitor {
        fn visit_computed_member_expression(&mut self, member: &ComputedMemberExpression<'a>) {
            if let Expression::Identifier(identifier) = crate::util::strip_parens(&member.object) {
                self.indexed.insert(identifier.name.to_string());
            }
            walk::walk_computed_member_expression(self, member);
        }
    }
    let mut visitor = Visitor {
        indexed: BTreeSet::new(),
    };
    if let Some(body) = &function.body {
        visitor.visit_function_body(body);
    }
    visitor
        .indexed
        .iter()
        .filter_map(|name| arrays.get(name).copied())
        .max()
        .unwrap_or(0)
}
