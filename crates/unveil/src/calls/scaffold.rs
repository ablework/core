use super::*;

pub(crate) struct ScaffoldFn {
    pub(crate) sym: Option<SymbolId>,
    pub(crate) name: String,
    pub(crate) span: Span,
}

#[derive(Default)]
pub(crate) struct Scaffold {
    pub(crate) functions: Vec<ScaffoldFn>,
}

pub(crate) fn collect_scaffold(unit: &SyntaxUnit<'_, '_>, rotation_spans: &[Span]) -> Scaffold {
    let mut scan = ScaffoldScan {
        scaffold: Scaffold::default(),
        seen: BTreeSet::new(),
    };
    scan.visit_program(unit.program);

    // Generalize dead-scaffold pruning beyond `_0x`-shaped identifiers: any
    // function declaration reachable from a rotation prologue, plus any direct
    // top-level/nested wrapper function that calls into those rotation helpers
    // via resolved `SymbolId`s, is part of the rotation scaffold cluster and
    // can be pruned as a unit once no external callers remain.
    if !rotation_spans.is_empty() {
        let mut rot_fn_syms: BTreeSet<SymbolId> = BTreeSet::new();
        let mut all_fns: Vec<(SymbolId, String, Span)> = Vec::new();
        let mut fn_scan = AllFnScan { fns: &mut all_fns };
        fn_scan.visit_program(unit.program);
        for (sym, name, span) in &all_fns {
            if rotation_spans.contains(span) {
                rot_fn_syms.insert(*sym);
                if scan.seen.insert(*span) {
                    scan.scaffold.functions.push(ScaffoldFn {
                        sym: Some(*sym),
                        name: name.clone(),
                        span: *span,
                    });
                }
            }
        }
        if !rot_fn_syms.is_empty() {
            let mut ref_scan = ResolvedReferences {
                semantic: unit.semantic,
                references: Vec::new(),
            };
            ref_scan.visit_program(unit.program);
            // Sort once by span.start so each function checks only references
            // inside its own byte range via binary search (O(R log R) total).
            let mut sorted_refs: Vec<(u32, u32, SymbolId)> = ref_scan
                .references
                .into_iter()
                .filter_map(|(_, span, sym)| sym.map(|s| (span.start, span.end, s)))
                .collect();
            sorted_refs.sort_unstable_by_key(|&(start, end, _)| (start, end));

            // Fixed-point: include functions whose resolved references target
            // the rotation cluster (e.g. `function pick(i) { return tableFn()[i]; }`).
            loop {
                let before = rot_fn_syms.len();
                for (sym, name, span) in &all_fns {
                    if rot_fn_syms.contains(sym) {
                        continue;
                    }
                    let first = sorted_refs.partition_point(|&(start, _, _)| start < span.start);
                    let mut calls_cluster = false;
                    for &(start, end, rsym) in &sorted_refs[first..] {
                        if start >= span.end {
                            break;
                        }
                        if end <= span.end && rot_fn_syms.contains(&rsym) {
                            calls_cluster = true;
                            break;
                        }
                    }
                    if calls_cluster {
                        rot_fn_syms.insert(*sym);
                        if scan.seen.insert(*span) {
                            scan.scaffold.functions.push(ScaffoldFn {
                                sym: Some(*sym),
                                name: name.clone(),
                                span: *span,
                            });
                        }
                    }
                }
                if rot_fn_syms.len() == before {
                    break;
                }
            }
        }
    }

    scan.scaffold
}

struct AllFnScan<'b> {
    fns: &'b mut Vec<(SymbolId, String, Span)>,
}

impl<'a> Visit<'a> for AllFnScan<'_> {
    fn visit_statement(&mut self, statement: &Statement<'a>) {
        if let Statement::FunctionDeclaration(function) = statement
            && let Some(id) = &function.id
            && let Some(sym) = id.symbol_id.get()
        {
            self.fns
                .push((sym, id.name.as_str().to_owned(), statement.span()));
        }
        walk::walk_statement(self, statement);
    }
}

/// Every identifier reference with its span, so the dependency closure of the
/// rotation can be walked without re-visiting the whole program per function.
#[derive(Default)]
pub(crate) struct ReferenceList {
    pub(crate) references: Vec<(String, Span)>,
}

impl<'a> Visit<'a> for ReferenceList {
    fn visit_identifier_reference(&mut self, identifier: &IdentifierReference<'a>) {
        self.references
            .push((identifier.name.as_str().to_owned(), identifier.span));
    }
}

/// Every identifier reference with its resolved binding, used to follow calls
/// from the rotation prologue.
pub(crate) struct ResolvedReferences<'s, 'a> {
    pub(crate) semantic: &'s Semantic<'a>,
    pub(crate) references: Vec<(String, Span, Option<SymbolId>)>,
}

impl<'a> Visit<'a> for ResolvedReferences<'_, 'a> {
    fn visit_identifier_reference(&mut self, identifier: &IdentifierReference<'a>) {
        let symbol = identifier
            .reference_id
            .get()
            .and_then(|reference| self.semantic.scoping().get_reference(reference).symbol_id());
        self.references
            .push((identifier.name.as_str().to_owned(), identifier.span, symbol));
    }
}

/// Spans of the rotation prologue and every function declaration reachable from
/// it via resolved bindings.
///
/// Folding a call inside the rotation or one of its helpers (regardless of
/// whether the helper has a `_0x`-shaped name) changes the array or checksum
/// the rotation computes, so those functions must stay verbatim. Unrelated user
/// functions, even if they share a short spelling in another scope, are not in
/// this span set and still fold normally.
pub(crate) fn rotation_protected_spans<'a>(
    program: &Program<'a>,
    rotation: Option<Span>,
    declarations: &BTreeMap<String, Vec<&Function<'a>>>,
    semantic: &Semantic<'a>,
) -> Vec<Span> {
    let Some(rotation) = rotation else {
        return Vec::new();
    };
    let mut scan = ResolvedReferences {
        semantic,
        references: Vec::new(),
    };
    scan.visit_program(program);

    // Spans of the declarations their own symbols resolve to. References to a
    // shadowing local resolve to a different symbol and are ignored.
    let mut function_spans: BTreeMap<SymbolId, Span> = BTreeMap::new();
    for functions in declarations.values() {
        for function in functions {
            if let Some(id) = &function.id
                && let Some(symbol) = id.symbol_id.get()
            {
                function_spans.insert(symbol, function.span);
            }
        }
    }
    if function_spans.is_empty() {
        return vec![rotation];
    }

    let mut visited: BTreeSet<Span> = BTreeSet::new();
    let mut pending = vec![rotation];
    // Sort the references by start offset once, so each popped span can binary
    // search its first candidate instead of rescanning the whole list.
    let mut references: Vec<(u32, u32, Option<SymbolId>)> = scan
        .references
        .iter()
        .map(|(_, span, symbol)| (span.start, span.end, *symbol))
        .collect();
    references.sort_by_key(|(start, end, _)| (*start, *end));
    while let Some(span) = pending.pop() {
        if !visited.insert(span) {
            continue;
        }
        let first = references.partition_point(|(start, _, _)| *start < span.start);
        for (start, end, symbol) in references[first..].iter().copied() {
            if start >= span.end {
                break;
            }
            if end > span.end {
                continue;
            }
            let Some(function_span) = symbol.and_then(|symbol| function_spans.get(&symbol)) else {
                continue;
            };
            if !visited.contains(function_span) {
                pending.push(*function_span);
            }
        }
    }
    visited.into_iter().collect()
}

pub(crate) struct ScaffoldScan {
    pub(crate) scaffold: Scaffold,
    pub(crate) seen: BTreeSet<Span>,
}

impl<'a> Visit<'a> for ScaffoldScan {
    fn visit_statement(&mut self, statement: &Statement<'a>) {
        if let Statement::FunctionDeclaration(function) = statement
            && let Some(id) = &function.id
            && crate::profiles::obfuscators::is_obfuscator_name(id.name.as_str())
        {
            let span = statement.span();
            if self.seen.insert(span) {
                self.scaffold.functions.push(ScaffoldFn {
                    sym: id.symbol_id.get(),
                    name: id.name.as_str().to_owned(),
                    span,
                });
            }
        }
        walk::walk_statement(self, statement);
    }
}

pub(crate) fn prune_scaffold(
    unit: &SyntaxUnit<'_, '_>,
    scaffold: &Scaffold,
    rotation: Option<Span>,
    alias_skip: &[Span],
    edits: &mut Vec<Edit>,
    stats: &mut Stats,
) {
    if scaffold.functions.is_empty() {
        return;
    }
    let source = unit.source;
    let program = unit.program;
    let mut function_syms: BTreeSet<SymbolId> = BTreeSet::new();
    let mut fallback_names: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for function in &scaffold.functions {
        if let Some(sym) = function.sym {
            function_syms.insert(sym);
        } else {
            fallback_names.insert(function.name.as_str());
        }
    }
    let mut scan = RefScan {
        semantic: unit.semantic,
        functions: &scaffold.functions,
        function_syms: &function_syms,
        fallback_names: &fallback_names,
        rotation,
        alias_skip,
        roots: BTreeSet::new(),
        edges: BTreeMap::new(),
        rotation_calls: BTreeSet::new(),
    };
    scan.visit_program(program);

    let mut live = scan.roots;
    let mut queue: Vec<ScaffoldKey> = live.iter().cloned().collect();
    while let Some(key) = queue.pop() {
        if let Some(targets) = scan.edges.get(&key) {
            for target in targets {
                if live.insert(target.clone()) {
                    queue.push(target.clone());
                }
            }
        }
    }

    // The rotation exists only to set up the scaffold functions it calls.
    // Keep it when one of those functions is live from outside; otherwise it
    // is dead even if unrelated obfuscator-named helpers (for example a user
    // function renamed by name obfuscation) are still in use.
    let keep_rotation = scan.rotation_calls.iter().any(|key| live.contains(key));
    if keep_rotation {
        let mut queue: Vec<ScaffoldKey> = scan.rotation_calls.iter().cloned().collect();
        live.extend(scan.rotation_calls.iter().cloned());
        while let Some(key) = queue.pop() {
            if let Some(targets) = scan.edges.get(&key) {
                for target in targets {
                    if live.insert(target.clone()) {
                        queue.push(target.clone());
                    }
                }
            }
        }
    }

    let mut candidates: Vec<Span> = Vec::new();
    for function in &scaffold.functions {
        let key = ScaffoldKey::of(function);
        if live.contains(&key) {
            continue;
        }
        if keep_rotation && rotation.is_some_and(|span| crate::util::contains(span, function.span))
        {
            continue;
        }
        candidates.push(function.span);
    }
    if !keep_rotation && let Some(span) = rotation {
        candidates.push(crate::util::with_sequence_comma(source, span));
    }

    candidates.sort_by(|left, right| {
        left.start
            .cmp(&right.start)
            .then_with(|| right.end.cmp(&left.end))
    });
    let mut kept: Vec<Span> = Vec::new();
    for candidate in candidates {
        if kept
            .iter()
            .any(|outer| crate::util::contains(*outer, candidate))
        {
            continue;
        }
        kept.push(candidate);
    }
    for span in &kept {
        let span = crate::util::full_line(source, *span);
        edits.push(
            Edit::new(span.start, span.end, "")
                .with_reason(crate::edits::EditReason::StringScaffold),
        );
        stats.scaffold += 1;
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ScaffoldKey {
    Sym(SymbolId),
    Name(String),
}

impl ScaffoldKey {
    fn of(function: &ScaffoldFn) -> Self {
        match function.sym {
            Some(sym) => Self::Sym(sym),
            None => Self::Name(function.name.clone()),
        }
    }
}

pub(crate) struct RefScan<'s, 'a> {
    pub(crate) semantic: &'s Semantic<'a>,
    pub(crate) functions: &'a [ScaffoldFn],
    pub(crate) function_syms: &'a BTreeSet<SymbolId>,
    pub(crate) fallback_names: &'a std::collections::HashSet<&'a str>,
    pub(crate) rotation: Option<Span>,
    /// Removed alias declarations. References inside them disappear with the
    /// declaration, so they must not keep a decoder alive.
    pub(crate) alias_skip: &'a [Span],
    pub(crate) roots: BTreeSet<ScaffoldKey>,
    pub(crate) edges: BTreeMap<ScaffoldKey, BTreeSet<ScaffoldKey>>,
    /// Scaffold functions the rotation prologue itself calls.
    pub(crate) rotation_calls: BTreeSet<ScaffoldKey>,
}

impl<'a> Visit<'a> for RefScan<'_, 'a> {
    fn visit_identifier_reference(&mut self, identifier: &IdentifierReference<'a>) {
        let resolved = identifier
            .reference_id
            .get()
            .and_then(|r| self.semantic.scoping().get_reference(r).symbol_id());
        let key = if let Some(sym) = resolved {
            if !self.function_syms.contains(&sym) {
                return;
            }
            ScaffoldKey::Sym(sym)
        } else {
            let name = identifier.name.as_str();
            if !self.fallback_names.contains(name) {
                return;
            }
            ScaffoldKey::Name(name.to_owned())
        };
        if self
            .rotation
            .is_some_and(|span| crate::util::contains(span, identifier.span))
        {
            self.rotation_calls.insert(key);
            return;
        }
        if self
            .alias_skip
            .iter()
            .any(|span| crate::util::contains(*span, identifier.span))
        {
            return;
        }
        let owner = self
            .functions
            .iter()
            .filter(|function| crate::util::contains(function.span, identifier.span))
            .min_by_key(|function| function.span.end - function.span.start);
        match owner {
            Some(owner) => {
                self.edges
                    .entry(ScaffoldKey::of(owner))
                    .or_default()
                    .insert(key);
            }
            None => {
                self.roots.insert(key);
            }
        }
    }
}
