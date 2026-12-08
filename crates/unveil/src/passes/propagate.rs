//! Local constant-object propagation.
//!
//! String-array rotation leaves a recognisable residue: an object is filled with
//! literal values, aliased, then read through computed keys. That is data, not
//! behaviour, and it is safe to substitute when the whole object stays local:
//!
//! ```js
//! var table = {};
//! table["greeting"] = "hello";
//! var alias = table;
//! console.log(alias["greeting"]);
//! ```
//!
//! becomes `console.log("hello");`. The pass only rewrites an object when every
//! reference to it and its aliases is accounted for: the declaration, recorded
//! literal assignments, alias initialisers, and computed reads. Anything else —
//! passing the object to a function, returning it, mutating an unknown key, or
//! capturing it in a closure — leaves the object untouched.

use std::collections::{BTreeMap, BTreeSet};

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::{Semantic, SymbolId};
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::{AssignmentOperator, UnaryOperator};
use oxc_syntax::scope::ScopeFlags;

use crate::edits::Edit;
use crate::transform::Stats;
use prism::SyntaxUnit;

/// Folds literal objects that exist only to be read through constant keys.
pub fn run(unit: &SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    let prior_spans = crate::edits::merge_spans(edits);
    let mut pass = Pass {
        source: unit.source,
        semantic: unit.semantic,
        edits,
        stats,
        prior_spans,
    };
    pass.process(&unit.program.body);
    let mut scopes = ScopeScan { pass: &mut pass };
    scopes.visit_program(unit.program);
}

struct Pass<'a, 'b, 'ast> {
    source: &'a str,
    semantic: &'a Semantic<'ast>,
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
    prior_spans: Vec<(u32, u32)>,
}

impl Pass<'_, '_, '_> {
    fn resolve_ref(&self, identifier: &IdentifierReference<'_>) -> Option<SymbolId> {
        let ref_id = identifier.reference_id.get()?;
        self.semantic.scoping().get_reference(ref_id).symbol_id()
    }

    fn is_reassigned(&self, symbol: SymbolId) -> bool {
        self.semantic
            .symbol_references(symbol)
            .any(|reference| reference.is_write())
    }

    fn process(&mut self, statements: &[Statement<'_>]) {
        let mut objects: BTreeMap<SymbolId, State> = BTreeMap::new();
        let mut aliases: BTreeMap<SymbolId, SymbolId> = BTreeMap::new();
        let mut tainted: BTreeSet<SymbolId> = BTreeSet::new();
        // Hoisted uninitialized declarations (`var arr_0;`) whose single write
        // is `arr_0 = [];` or `arr_0 = {};` later in the same statement list.
        let mut pending_empty_decls: BTreeMap<SymbolId, (Span, bool)> = BTreeMap::new();

        for statement in statements {
            match statement {
                Statement::VariableDeclaration(declaration) => {
                    let single = declaration.declarations.len() == 1;
                    for declarator in &declaration.declarations {
                        let BindingPattern::BindingIdentifier(identifier) = &declarator.id else {
                            continue;
                        };
                        let Some(sym) = identifier.symbol_id.get() else {
                            continue;
                        };
                        if objects.contains_key(&sym) || aliases.contains_key(&sym) {
                            objects.remove(&sym);
                            aliases.remove(&sym);
                            tainted.insert(sym);
                            continue;
                        }
                        if tainted.contains(&sym) {
                            continue;
                        }
                        if declarator.init.is_none() {
                            let write_count = self
                                .semantic
                                .symbol_references(sym)
                                .filter(|r| r.is_write())
                                .count();
                            if write_count == 1
                                && self.semantic.symbol_references(sym).all(|r| {
                                    let sp =
                                        self.semantic.nodes().get_node(r.node_id()).kind().span();
                                    sp.start >= statement.span().start
                                })
                            {
                                pending_empty_decls.insert(sym, (statement.span(), single));
                            }
                            continue;
                        }
                        if self.is_reassigned(sym) {
                            continue;
                        }
                        match declarator.init.as_ref() {
                            Some(Expression::ObjectExpression(object)) => {
                                // Constant properties are tracked even when a
                                // sibling holds a function or other value the
                                // pass cannot model. Reads of the unmodelled
                                // keys keep the object alive; they never make a
                                // constant sibling unsafe.
                                let mut assignments = Vec::new();
                                let mut valid = true;
                                let mut all_constant = true;
                                for property in &object.properties {
                                    let ObjectPropertyKind::ObjectProperty(property) = property
                                    else {
                                        valid = false;
                                        break;
                                    };
                                    if property.kind != PropertyKind::Init
                                        || property.computed
                                        || property.method
                                    {
                                        valid = false;
                                        break;
                                    }
                                    let Some(key) = crate::util::static_key(&property.key) else {
                                        valid = false;
                                        break;
                                    };
                                    let Some(value) = constant_text(self.source, &property.value)
                                    else {
                                        all_constant = false;
                                        continue;
                                    };
                                    assignments.push(Assignment {
                                        key,
                                        value,
                                        stmt: statement.span(),
                                        at: property.span.start,
                                        removable: true,
                                    });
                                }
                                if valid {
                                    objects.insert(
                                        sym,
                                        State {
                                            decl: statement.span(),
                                            extra_decl: None,
                                            remove_decl: single && all_constant,
                                            is_array: false,
                                            init_assign_refs: 0,
                                            assignments,
                                            aliases: Vec::new(),
                                        },
                                    );
                                }
                            }
                            Some(Expression::ArrayExpression(array)) => {
                                let all_string_exprs = !array.elements.is_empty()
                                    && array.elements.iter().all(|e| {
                                        e.as_expression().is_some_and(is_string_const_expr)
                                    });
                                let mut assignments = Vec::new();
                                let mut valid = true;
                                let mut all_constant = true;
                                let mut has_non_number = false;
                                for (index, element) in array.elements.iter().enumerate() {
                                    match element {
                                        ArrayExpressionElement::SpreadElement(_) => {
                                            valid = false;
                                            break;
                                        }
                                        ArrayExpressionElement::Elision(_) => {
                                            all_constant = false;
                                        }
                                        _ => {
                                            let Some(expr) = element.as_expression() else {
                                                valid = false;
                                                break;
                                            };
                                            if !matches!(
                                                crate::util::strip_parens(expr),
                                                Expression::NumericLiteral(_)
                                            ) {
                                                has_non_number = true;
                                            }
                                            let Some(value) = constant_text(self.source, expr)
                                            else {
                                                all_constant = false;
                                                continue;
                                            };
                                            assignments.push(Assignment {
                                                key: index.to_string(),
                                                value,
                                                stmt: statement.span(),
                                                at: expr.span().start,
                                                removable: true,
                                            });
                                        }
                                    }
                                }
                                // Keep plain short numeric arrays (`var arr = [1, 2, 3];`) untouched,
                                // and let `transform/arrays.rs` fold pure string-const arrays
                                // (`stats.strings`). Fold empty `[]` populated tables, mixed/wrapper
                                // arrays, or 4+ numeric tables.
                                if valid
                                    && !all_string_exprs
                                    && (array.elements.is_empty()
                                        || has_non_number
                                        || array.elements.len() >= 4)
                                {
                                    objects.insert(
                                        sym,
                                        State {
                                            decl: statement.span(),
                                            extra_decl: None,
                                            remove_decl: single && all_constant,
                                            is_array: true,
                                            init_assign_refs: 0,
                                            assignments,
                                            aliases: Vec::new(),
                                        },
                                    );
                                }
                            }
                            Some(Expression::Identifier(target)) => {
                                if let Some(target_sym) = self.resolve_ref(target)
                                    && objects.contains_key(&target_sym)
                                {
                                    aliases.insert(sym, target_sym);
                                    if let Some(state) = objects.get_mut(&target_sym) {
                                        state.aliases.push(Alias {
                                            sym,
                                            decl: statement.span(),
                                            remove: single,
                                        });
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Statement::ExpressionStatement(statement) => {
                    let Expression::AssignmentExpression(assignment) = &statement.expression else {
                        continue;
                    };
                    if assignment.operator != AssignmentOperator::Assign {
                        continue;
                    }
                    if let AssignmentTarget::AssignmentTargetIdentifier(id) = &assignment.left
                        && let Some(ref_id) = id.reference_id.get()
                        && let Some(sym) = self.semantic.scoping().get_reference(ref_id).symbol_id()
                        && let Some((decl_span, single_decl)) = pending_empty_decls.remove(&sym)
                    {
                        let empty_kind = match crate::util::strip_parens(&assignment.right) {
                            Expression::ArrayExpression(arr) if arr.elements.is_empty() => {
                                Some(true)
                            }
                            Expression::ObjectExpression(obj) if obj.properties.is_empty() => {
                                Some(false)
                            }
                            _ => None,
                        };
                        if let Some(is_array) = empty_kind
                            && self.semantic.symbol_references(sym).all(|r| {
                                let sp = self.semantic.nodes().get_node(r.node_id()).kind().span();
                                sp.start >= assignment.span.start
                            })
                        {
                            objects.insert(
                                sym,
                                State {
                                    decl: statement.span(),
                                    extra_decl: single_decl.then_some(decl_span),
                                    remove_decl: true,
                                    is_array,
                                    init_assign_refs: 1,
                                    assignments: Vec::new(),
                                    aliases: Vec::new(),
                                },
                            );
                        }
                        continue;
                    }
                    let (object, key) = match &assignment.left {
                        AssignmentTarget::ComputedMemberExpression(member) => {
                            let Expression::Identifier(object) = &member.object else {
                                continue;
                            };
                            let Some(key) = crate::util::static_member_key(&member.expression)
                            else {
                                continue;
                            };
                            (object, key)
                        }
                        AssignmentTarget::StaticMemberExpression(member) => {
                            let Expression::Identifier(object) = &member.object else {
                                continue;
                            };
                            (object, member.property.name.as_str().to_owned())
                        }
                        _ => continue,
                    };
                    let Some(obj_sym) = self.resolve_ref(object) else {
                        continue;
                    };
                    let Some(state) = objects.get_mut(&obj_sym) else {
                        continue;
                    };
                    let Some(value) = constant_text(self.source, &assignment.right) else {
                        continue;
                    };
                    state.assignments.push(Assignment {
                        key,
                        value,
                        stmt: statement.span(),
                        at: statement.span().end,
                        removable: true,
                    });
                }
                Statement::ForStatement(for_stmt) => {
                    let Some(ForStatementInit::SequenceExpression(seq)) = &for_stmt.init else {
                        continue;
                    };
                    for item in &seq.expressions {
                        let Expression::AssignmentExpression(assignment) =
                            crate::util::strip_parens(item)
                        else {
                            continue;
                        };
                        if assignment.operator != AssignmentOperator::Assign {
                            continue;
                        }
                        if let AssignmentTarget::AssignmentTargetIdentifier(id) = &assignment.left
                            && let Some(ref_id) = id.reference_id.get()
                            && let Some(sym) =
                                self.semantic.scoping().get_reference(ref_id).symbol_id()
                            && let Some((decl_span, single_decl)) = pending_empty_decls.remove(&sym)
                        {
                            let empty_kind = match crate::util::strip_parens(&assignment.right) {
                                Expression::ArrayExpression(arr) if arr.elements.is_empty() => {
                                    Some(true)
                                }
                                Expression::ObjectExpression(obj) if obj.properties.is_empty() => {
                                    Some(false)
                                }
                                _ => None,
                            };
                            if let Some(is_array) = empty_kind
                                && self.semantic.symbol_references(sym).all(|r| {
                                    let sp =
                                        self.semantic.nodes().get_node(r.node_id()).kind().span();
                                    sp.start >= assignment.span.start
                                })
                            {
                                objects.insert(
                                    sym,
                                    State {
                                        decl: item.span(),
                                        extra_decl: single_decl.then_some(decl_span),
                                        remove_decl: false,
                                        is_array,
                                        init_assign_refs: 1,
                                        assignments: Vec::new(),
                                        aliases: Vec::new(),
                                    },
                                );
                            }
                            continue;
                        }
                        let (object, key) = match &assignment.left {
                            AssignmentTarget::ComputedMemberExpression(member) => {
                                let Expression::Identifier(object) = &member.object else {
                                    continue;
                                };
                                let Some(key) = crate::util::static_member_key(&member.expression)
                                else {
                                    continue;
                                };
                                (object, key)
                            }
                            AssignmentTarget::StaticMemberExpression(member) => {
                                let Expression::Identifier(object) = &member.object else {
                                    continue;
                                };
                                (object, member.property.name.as_str().to_owned())
                            }
                            _ => continue,
                        };
                        let Some(obj_sym) = self.resolve_ref(object) else {
                            continue;
                        };
                        let Some(state) = objects.get_mut(&obj_sym) else {
                            continue;
                        };
                        let Some(value) = constant_text(self.source, &assignment.right) else {
                            continue;
                        };
                        state.assignments.push(Assignment {
                            key,
                            value,
                            stmt: item.span(),
                            at: item.span().end,
                            removable: false,
                        });
                    }
                }
                _ => {}
            }
        }

        if objects.is_empty() {
            return;
        }

        let known: BTreeSet<SymbolId> = objects.keys().chain(aliases.keys()).copied().collect();
        let mut lhs = LhsScan::default();
        for statement in statements {
            lhs.visit_statement(statement);
        }
        let mut scan = ReadScan {
            semantic: self.semantic,
            known: &known,
            lhs: &lhs.spans,
            callee_spans: &lhs.callee_spans,
            depth: 0,
            refs: Vec::new(),
            reads: Vec::new(),
            dynamic_reads: Vec::new(),
        };
        for statement in statements {
            scan.visit_statement(statement);
        }

        let mut counts: BTreeMap<SymbolId, usize> = BTreeMap::new();
        let mut all_counts: BTreeMap<SymbolId, usize> = BTreeMap::new();
        for &(sym, depth) in &scan.refs {
            *all_counts.entry(sym).or_default() += 1;
            if depth > 0 {
                continue;
            }
            *counts.entry(sym).or_default() += 1;
        }
        for (&sym, state) in &objects {
            let mut escaped = false;
            let object_reads: Vec<&Read> = scan
                .reads
                .iter()
                .filter(|read| read.object == sym || aliases.get(&read.object) == Some(&sym))
                .collect();
            let obj_dyn_reads = scan.dynamic_reads.iter().filter(|(s, _)| *s == sym).count();
            // Properties written after the declaration make the object
            // mutable; then a closure could observe a later value, so only
            // same-scope references are safe to substitute. A literal that is
            // never written is a constant even when a closure reads it.
            let assignment_refs = state
                .assignments
                .iter()
                .filter(|assignment| assignment.stmt != state.decl)
                .count();
            let immutable = assignment_refs == 0;
            let counts = if immutable { &all_counts } else { &counts };
            let expected_object = assignment_refs
                + state.aliases.len()
                + object_reads
                    .iter()
                    .filter(|read| read.object == sym)
                    .count()
                + obj_dyn_reads
                + state.init_assign_refs;
            let global_refs = self.semantic.symbol_references(sym).count();
            if counts.get(&sym).copied().unwrap_or(0) != expected_object
                || global_refs != expected_object
            {
                escaped = true;
            }
            let mut alias_dyn_reads_total = 0usize;
            for alias in &state.aliases {
                let alias_dyn_reads = scan
                    .dynamic_reads
                    .iter()
                    .filter(|(s, _)| *s == alias.sym)
                    .count();
                alias_dyn_reads_total += alias_dyn_reads;
                let expected_alias = object_reads
                    .iter()
                    .filter(|read| read.object == alias.sym)
                    .count()
                    + alias_dyn_reads;
                let alias_global_refs = self.semantic.symbol_references(alias.sym).count();
                if counts.get(&alias.sym).copied().unwrap_or(0) != expected_alias
                    || alias_global_refs != expected_alias
                {
                    escaped = true;
                }
            }
            if !immutable
                && (object_reads.iter().any(|read| read.depth > 0)
                    || scan
                        .dynamic_reads
                        .iter()
                        .any(|(s, d)| (*s == sym || aliases.get(s) == Some(&sym)) && *d > 0))
            {
                escaped = true;
            }
            if state.is_array
                && object_reads.iter().any(|read| {
                    matches!(
                        read.key.as_str(),
                        "push"
                            | "pop"
                            | "shift"
                            | "unshift"
                            | "splice"
                            | "reverse"
                            | "sort"
                            | "fill"
                            | "copyWithin"
                            | "length"
                    )
                })
                && object_reads.iter().any(|read| {
                    matches!(
                        read.key.as_str(),
                        "push"
                            | "pop"
                            | "shift"
                            | "unshift"
                            | "splice"
                            | "reverse"
                            | "sort"
                            | "fill"
                            | "copyWithin"
                    )
                })
            {
                escaped = true;
            }
            if escaped {
                continue;
            }

            let keys: BTreeMap<&str, usize> =
                state
                    .assignments
                    .iter()
                    .fold(BTreeMap::new(), |mut keys, assignment| {
                        *keys.entry(assignment.key.as_str()).or_default() += 1;
                        keys
                    });
            let mut replacements = Vec::new();
            let mut reads = 0;
            for read in &object_reads {
                reads += 1;
                if keys.get(read.key.as_str()) != Some(&1) {
                    continue;
                }
                let Some(assignment) = state
                    .assignments
                    .iter()
                    .find(|assignment| assignment.key == read.key)
                else {
                    continue;
                };
                if assignment.at > read.span.start {
                    continue;
                }
                replacements.push((read.span, assignment.value.clone()));
            }
            // A read of a key the pass cannot model keeps the declaration
            // alive, but the constant reads around it are still safe.
            // Also defer deleting the declaration when a prior pass in this
            // round emitted edits that overlap a read or could have cloned a
            // nested closure body reading this object (e.g. `calls::specialize`);
            // the next round will fold any cloned reads and remove the dead decl.
            let has_dynamic_reads = obj_dyn_reads > 0 || alias_dyn_reads_total > 0;
            let has_closure_read = object_reads.iter().any(|read| read.depth > 0);
            let read_overlaps_prior = replacements
                .iter()
                .any(|(span, _)| crate::edits::overlaps_any(&self.prior_spans, *span));
            let complete = replacements.len() == reads
                && !has_dynamic_reads
                && !read_overlaps_prior
                && !(has_closure_read && !self.prior_spans.is_empty());

            for (span, value) in replacements {
                self.edits.push(Edit::new(span.start, span.end, value));
                self.stats.objects += 1;
            }

            if !complete {
                continue;
            }

            let mut dead = Vec::new();
            if state.remove_decl {
                dead.push(state.decl);
                if let Some(extra) = state.extra_decl {
                    dead.push(extra);
                }
            }
            for assignment in &state.assignments {
                // Literal properties live inside the declaration, so they are
                // only dead when the declaration itself can go.
                if assignment.removable && (assignment.stmt != state.decl || state.remove_decl) {
                    dead.push(assignment.stmt);
                }
            }
            dead.extend(
                state
                    .aliases
                    .iter()
                    .filter(|alias| alias.remove)
                    .map(|alias| alias.decl),
            );
            for span in dead {
                let span = crate::util::full_line(self.source, span);
                self.edits.push(Edit::new(span.start, span.end, ""));
            }
        }
    }
}

struct State {
    decl: Span,
    extra_decl: Option<Span>,
    /// `false` when the declaration binds other names or has an initializer
    /// that cannot be dropped safely.
    remove_decl: bool,
    is_array: bool,
    init_assign_refs: usize,
    assignments: Vec<Assignment>,
    aliases: Vec<Alias>,
}

struct Assignment {
    key: String,
    value: String,
    stmt: Span,
    /// Source position after which the value is visible.
    at: u32,
    removable: bool,
}

struct Alias {
    sym: SymbolId,
    decl: Span,
    /// `false` when the alias shares a declaration with other bindings.
    remove: bool,
}

struct Read {
    object: SymbolId,
    key: String,
    span: Span,
    depth: u32,
}

struct ReadScan<'a, 'ast> {
    semantic: &'a Semantic<'ast>,
    known: &'a BTreeSet<SymbolId>,
    /// Spans of assignment/update/delete targets, which are writes rather than reads.
    lhs: &'a BTreeSet<(u32, u32)>,
    /// Spans of computed-member call callees (`obj[dyn]()`), which could invoke mutators.
    callee_spans: &'a BTreeSet<(u32, u32)>,
    depth: u32,
    /// `(symbol, nesting depth)` for every reference to a tracked binding.
    refs: Vec<(SymbolId, u32)>,
    reads: Vec<Read>,
    dynamic_reads: Vec<(SymbolId, u32)>,
}

impl ReadScan<'_, '_> {
    fn resolve(&self, identifier: &IdentifierReference<'_>) -> Option<SymbolId> {
        let ref_id = identifier.reference_id.get()?;
        self.semantic.scoping().get_reference(ref_id).symbol_id()
    }
}

/// Collects write/mutation targets so `ReadScan` can tell writes from reads.
#[derive(Default)]
struct LhsScan {
    spans: BTreeSet<(u32, u32)>,
    callee_spans: BTreeSet<(u32, u32)>,
}

impl<'a> Visit<'a> for LhsScan {
    fn visit_assignment_expression(&mut self, assignment: &AssignmentExpression<'a>) {
        let span = assignment.left.span();
        self.spans.insert((span.start, span.end));
        walk::walk_assignment_expression(self, assignment);
    }

    fn visit_update_expression(&mut self, update: &UpdateExpression<'a>) {
        let span = update.argument.span();
        self.spans.insert((span.start, span.end));
        walk::walk_update_expression(self, update);
    }

    fn visit_unary_expression(&mut self, unary: &UnaryExpression<'a>) {
        if unary.operator == UnaryOperator::Delete {
            let span = unary.argument.span();
            self.spans.insert((span.start, span.end));
        }
        walk::walk_unary_expression(self, unary);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if let Expression::ComputedMemberExpression(member) =
            crate::util::strip_parens(&call.callee)
        {
            self.callee_spans
                .insert((member.span.start, member.span.end));
        }
        walk::walk_call_expression(self, call);
    }
}

impl<'a> Visit<'a> for ReadScan<'_, '_> {
    fn visit_identifier_reference(&mut self, identifier: &IdentifierReference<'a>) {
        if let Some(sym) = self.resolve(identifier)
            && self.known.contains(&sym)
        {
            self.refs.push((sym, self.depth));
        }
        walk::walk_identifier_reference(self, identifier);
    }

    fn visit_computed_member_expression(&mut self, member: &ComputedMemberExpression<'a>) {
        if !self.lhs.contains(&(member.span.start, member.span.end))
            && let Expression::Identifier(object) = &member.object
            && let Some(sym) = self.resolve(object)
            && self.known.contains(&sym)
        {
            if let Some(key) = crate::util::static_member_key(&member.expression) {
                self.reads.push(Read {
                    object: sym,
                    key,
                    span: member.span,
                    depth: self.depth,
                });
            } else if !self
                .callee_spans
                .contains(&(member.span.start, member.span.end))
            {
                self.dynamic_reads.push((sym, self.depth));
            }
        }
        walk::walk_computed_member_expression(self, member);
    }

    fn visit_static_member_expression(&mut self, member: &StaticMemberExpression<'a>) {
        if !self.lhs.contains(&(member.span.start, member.span.end))
            && let Expression::Identifier(object) = &member.object
            && let Some(sym) = self.resolve(object)
            && self.known.contains(&sym)
        {
            self.reads.push(Read {
                object: sym,
                key: member.property.name.as_str().to_owned(),
                span: member.span,
                depth: self.depth,
            });
        }
        walk::walk_static_member_expression(self, member);
    }

    fn visit_function(&mut self, function: &Function<'a>, flags: ScopeFlags) {
        self.depth += 1;
        walk::walk_function(self, function, flags);
        self.depth -= 1;
    }

    fn visit_arrow_function_expression(&mut self, arrow: &ArrowFunctionExpression<'a>) {
        self.depth += 1;
        walk::walk_arrow_function_expression(self, arrow);
        self.depth -= 1;
    }
}

/// Visits every function body and block statement so each local scope is analysed once.
struct ScopeScan<'a, 'b, 'c, 'ast> {
    pass: &'c mut Pass<'a, 'b, 'ast>,
}

impl<'a> Visit<'a> for ScopeScan<'_, '_, '_, '_> {
    fn visit_function_body(&mut self, body: &FunctionBody<'a>) {
        self.pass.process(&body.statements);
        walk::walk_function_body(self, body);
    }

    fn visit_block_statement(&mut self, block: &BlockStatement<'a>) {
        self.pass.process(&block.body);
        walk::walk_block_statement(self, block);
    }

    fn visit_switch_case(&mut self, case: &SwitchCase<'a>) {
        self.pass.process(&case.consequent);
        walk::walk_switch_case(self, case);
    }
}

fn constant_text(source: &str, expression: &Expression<'_>) -> Option<String> {
    if crate::util::is_constant(expression) {
        let raw = &source[expression.span().start as usize..expression.span().end as usize];
        // Wrap compound constant expressions (`1 + 2`, `-1`) so substituting
        // into `t.a * 3` or `x - t.a` preserves operator precedence and tokens.
        let atomic = matches!(
            expression,
            Expression::StringLiteral(_)
                | Expression::NumericLiteral(_)
                | Expression::BooleanLiteral(_)
                | Expression::NullLiteral(_)
                | Expression::TemplateLiteral(_)
                | Expression::Identifier(_)
                | Expression::ParenthesizedExpression(_)
        );
        if atomic {
            Some(raw.to_owned())
        } else {
            Some(format!("({raw})"))
        }
    } else {
        None
    }
}

fn is_string_const_expr(expr: &Expression<'_>) -> bool {
    match crate::util::strip_parens(expr) {
        Expression::StringLiteral(_) => true,
        Expression::TemplateLiteral(t) => t.expressions.iter().all(is_string_const_expr),
        Expression::BinaryExpression(b)
            if b.operator == oxc_syntax::operator::BinaryOperator::Addition =>
        {
            is_string_const_expr(&b.left) && is_string_const_expr(&b.right)
        }
        _ => false,
    }
}
