//! Scalar replacement for `js-confuser` `variableMasking` (rest-parameter
//! packing `function f(...args) { args[0] = ... }`) and `stack` / JShaman
//! local array-slot flattening (`var _s = [10, 20]; _s[0] += _s[1];`).

use std::collections::{BTreeMap, BTreeSet};

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::SymbolId;
use oxc_span::{GetSpan, Span};

use crate::edits::Edit;
use crate::transform::Stats;
use prism::SyntaxUnit;

const MAX_SLOTS: usize = 256;

/// Un-masks rest-parameter packing and local pseudo-stack arrays.
pub fn run(unit: &SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    let prior_spans = crate::edits::merge_spans(edits);
    unmask_rest_params(unit, &prior_spans, edits, stats);
    unmask_local_stacks(unit, &prior_spans, edits, stats);
}

// ---------------------------------------------------------------------------
// 1. variableMasking: `function f(...args) { args[0] ... }`
// ---------------------------------------------------------------------------

fn unmask_rest_params(
    unit: &SyntaxUnit<'_, '_>,
    prior_spans: &[(u32, u32)],
    edits: &mut Vec<Edit>,
    stats: &mut Stats,
) {
    let mut scan = RestMaskScan {
        unit,
        prior_spans,
        edits,
        stats,
    };
    scan.visit_program(unit.program);
}

struct RestMaskScan<'a, 'b> {
    unit: &'b SyntaxUnit<'a, 'b>,
    prior_spans: &'b [(u32, u32)],
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
}

impl<'a> Visit<'a> for RestMaskScan<'a, '_> {
    fn visit_function(&mut self, function: &Function<'a>, flags: oxc_syntax::scope::ScopeFlags) {
        self.try_unmask_function(function);
        walk::walk_function(self, function, flags);
    }
}

impl<'a> RestMaskScan<'a, '_> {
    fn try_unmask_function(&mut self, function: &Function<'a>) {
        if !function.params.items.is_empty() {
            return;
        }
        let Some(rest) = &function.params.rest else {
            return;
        };
        let BindingPattern::BindingIdentifier(rest_id) = &rest.rest.argument else {
            return;
        };
        let Some(body) = function.body.as_deref() else {
            return;
        };
        let Some(symbol) = rest_id.symbol_id.get() else {
            return;
        };

        // Analyze every reference to `symbol` inside `body`.
        let mut uses = IndexedUseScan {
            unit: self.unit,
            symbol,
            skip_ident_span: None,
            uses: Vec::new(),
            first_is_write: BTreeMap::new(),
            valid: true,
        };
        uses.visit_function_body(body);
        if !uses.valid || uses.uses.is_empty() {
            return;
        }

        // Verify we accounted for every resolved reference to `symbol`.
        let total_refs = self
            .unit
            .semantic
            .scoping()
            .get_resolved_references(symbol)
            .count();
        if total_refs != uses.uses.len() {
            return;
        }
        if crate::edits::overlaps_any(self.prior_spans, rest.span)
            || uses
                .uses
                .iter()
                .any(|(sp, _)| crate::edits::overlaps_any(self.prior_spans, *sp))
        {
            return;
        }

        let max_slot = uses.uses.iter().map(|(_, k)| *k).max().unwrap_or(0);
        if max_slot >= MAX_SLOTS {
            return;
        }

        // Collect names already used in this function to avoid collisions.
        let mut taken = collect_body_names(body);
        taken.insert(rest_id.name.as_str().to_owned());

        // Slots read before their first write (or never written) are parameters;
        // slots written before any read at index > max_param are local variables.
        let max_param = uses
            .first_is_write
            .iter()
            .filter(|(_, is_write)| !**is_write)
            .map(|(k, _)| *k)
            .max();
        let param_count = max_param.map_or(0, |m| m + 1);

        let mut slot_names: BTreeMap<usize, String> = BTreeMap::new();
        let mut param_list = Vec::new();
        for k in 0..param_count {
            let name = fresh_name(&format!("arg{k}"), &mut taken);
            param_list.push(name.clone());
            slot_names.insert(k, name);
        }
        let mut local_decls = Vec::new();
        for k in param_count..=max_slot {
            if uses.first_is_write.contains_key(&k) {
                let name = fresh_name(&format!("local{k}"), &mut taken);
                local_decls.push(name.clone());
                slot_names.insert(k, name);
            }
        }

        // Replace `...args` inside parameter list span.
        let rest_span = rest.span;
        self.edits.push(Edit::new(
            rest_span.start,
            rest_span.end,
            param_list.join(", "),
        ));

        // Prepend local declarations right after opening `{` of function body.
        if !local_decls.is_empty() {
            let insert_at = body.span.start + 1;
            self.edits.push(Edit::new(
                insert_at,
                insert_at,
                format!("\nlet {};", local_decls.join(", ")),
            ));
        }

        // Replace every `args[k]` with its scalar variable name.
        for (member_span, k) in uses.uses {
            if let Some(name) = slot_names.get(&k) {
                self.edits
                    .push(Edit::new(member_span.start, member_span.end, name.clone()));
            }
        }
        self.stats.inlined += 1;
    }
}

// ---------------------------------------------------------------------------
// 2. stack / JShaman local array-slot flattening
// ---------------------------------------------------------------------------

fn unmask_local_stacks(
    unit: &SyntaxUnit<'_, '_>,
    prior_spans: &[(u32, u32)],
    edits: &mut Vec<Edit>,
    stats: &mut Stats,
) {
    let mut scan = StackMaskScan {
        unit,
        prior_spans,
        edits,
        stats,
    };
    scan.visit_program(unit.program);
}

struct StackMaskScan<'a, 'b> {
    unit: &'b SyntaxUnit<'a, 'b>,
    prior_spans: &'b [(u32, u32)],
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
}

impl<'a> Visit<'a> for StackMaskScan<'a, '_> {
    fn visit_function_body(&mut self, body: &FunctionBody<'a>) {
        self.check_statements(&body.statements);
        walk::walk_function_body(self, body);
    }

    fn visit_block_statement(&mut self, block: &BlockStatement<'a>) {
        self.check_statements(&block.body);
        walk::walk_block_statement(self, block);
    }
}

impl<'a> StackMaskScan<'a, '_> {
    fn check_statements(&mut self, statements: &[Statement<'a>]) {
        for stmt in statements {
            let Statement::VariableDeclaration(decl) = stmt else {
                continue;
            };
            if decl.declarations.len() != 1
                || crate::edits::overlaps_any(self.prior_spans, decl.span)
            {
                continue;
            }
            let d = &decl.declarations[0];
            let BindingPattern::BindingIdentifier(id) = &d.id else {
                continue;
            };
            let Some(symbol) = id.symbol_id.get() else {
                continue;
            };
            let write_count = self
                .unit
                .semantic
                .scoping()
                .get_resolved_references(symbol)
                .filter(|r| r.is_write())
                .count();

            let (arr, is_hoisted_init, init_lhs_span, min_use_pos, init_delete_span) = match &d.init
            {
                Some(init_expr) => {
                    let Expression::ArrayExpression(arr) = init_expr.without_parentheses() else {
                        continue;
                    };
                    // The array variable itself must never be reassigned.
                    if write_count != 0 {
                        continue;
                    }
                    (arr.as_ref(), false, None, decl.span.end, None)
                }
                None => {
                    if write_count != 1 {
                        continue;
                    }
                    let Some(hoisted) =
                        find_hoisted_array_init(statements, decl.span.end, symbol, self.unit)
                    else {
                        continue;
                    };
                    if crate::edits::overlaps_any(self.prior_spans, hoisted.delete_span)
                        || hoisted.delete_span.start < decl.span.end
                    {
                        continue;
                    }
                    (
                        hoisted.arr,
                        true,
                        Some(hoisted.assign_lhs_span),
                        hoisted.delete_span.end.max(hoisted.assign_end),
                        Some(hoisted.delete_span),
                    )
                }
            };
            if arr.elements.len() > MAX_SLOTS {
                continue;
            }
            // Require every initial element to be a plain expression (no spread/elision);
            // when hoisting from a later statement, also require pure literals so no
            // side effects or reads can reorder across intervening statements.
            let mut init_slices = Vec::with_capacity(arr.elements.len());
            let mut all_expr = true;
            for el in &arr.elements {
                match el.as_expression() {
                    Some(e) if !is_hoisted_init || is_pure_literal_expr(e) => {
                        init_slices.push(crate::util::slice(self.unit.source, e.span()).to_owned());
                    }
                    _ => {
                        all_expr = false;
                        break;
                    }
                }
            }
            if !all_expr {
                continue;
            }

            let mut uses = IndexedUseScan {
                unit: self.unit,
                symbol,
                skip_ident_span: init_lhs_span,
                uses: Vec::new(),
                first_is_write: BTreeMap::new(),
                valid: true,
            };
            for s in statements {
                uses.visit_statement(s);
            }
            if !uses.valid || uses.uses.is_empty() {
                continue;
            }
            let expected_extra = usize::from(init_delete_span.is_some());
            let total_refs = self
                .unit
                .semantic
                .scoping()
                .get_resolved_references(symbol)
                .count();
            if total_refs != uses.uses.len() + expected_extra {
                continue;
            }
            if uses.uses.iter().any(|(sp, _)| {
                sp.start < min_use_pos || crate::edits::overlaps_any(self.prior_spans, *sp)
            }) {
                continue;
            }

            let mut used_slots: BTreeSet<usize> = (0..init_slices.len()).collect();
            for &(_, k) in &uses.uses {
                used_slots.insert(k);
            }

            let mut taken: BTreeSet<String> = BTreeSet::new();
            for s in statements {
                let mut names = NameCollector::default();
                names.visit_statement(s);
                taken.extend(names.names);
            }
            let base = id.name.as_str();
            let mut slot_names: BTreeMap<usize, String> = BTreeMap::new();
            let mut decl_parts = Vec::with_capacity(used_slots.len());
            for k in used_slots {
                let name = fresh_name(&format!("{base}_{k}"), &mut taken);
                if let Some(init) = init_slices.get(k) {
                    decl_parts.push(format!("{name} = {init}"));
                } else {
                    decl_parts.push(name.clone());
                }
                slot_names.insert(k, name);
            }

            let decl_kw = if decl.kind == VariableDeclarationKind::Var {
                "var"
            } else {
                "let"
            };
            self.edits.push(Edit::new(
                decl.span.start,
                decl.span.end,
                format!("{decl_kw} {};", decl_parts.join(", ")),
            ));
            if let Some(del_sp) = init_delete_span {
                self.edits
                    .push(Edit::new(del_sp.start, del_sp.end, String::new()));
            }
            for (span, k) in uses.uses {
                if let Some(name) = slot_names.get(&k) {
                    self.edits
                        .push(Edit::new(span.start, span.end, name.clone()));
                }
            }
            self.stats.objects += 1;
        }
    }
}

struct HoistedInit<'a> {
    assign_lhs_span: Span,
    assign_end: u32,
    delete_span: Span,
    arr: &'a ArrayExpression<'a>,
}

fn is_pure_literal_expr(expr: &Expression<'_>) -> bool {
    match expr.without_parentheses() {
        Expression::NumericLiteral(_)
        | Expression::StringLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_) => true,
        Expression::UnaryExpression(u)
            if matches!(
                u.operator,
                oxc_syntax::operator::UnaryOperator::UnaryNegation
                    | oxc_syntax::operator::UnaryOperator::UnaryPlus
                    | oxc_syntax::operator::UnaryOperator::Void
            ) =>
        {
            matches!(
                u.argument.without_parentheses(),
                Expression::NumericLiteral(_)
            )
        }
        _ => false,
    }
}

fn is_symbol_array_assign<'a>(
    expr: &'a Expression<'a>,
    symbol: SymbolId,
    unit: &SyntaxUnit<'a, '_>,
) -> Option<(Span, u32, &'a ArrayExpression<'a>)> {
    let Expression::AssignmentExpression(assign) = expr.without_parentheses() else {
        return None;
    };
    if assign.operator != oxc_syntax::operator::AssignmentOperator::Assign {
        return None;
    }
    let AssignmentTarget::AssignmentTargetIdentifier(lhs) = &assign.left else {
        return None;
    };
    let ref_id = lhs.reference_id.get()?;
    if unit.semantic.scoping().get_reference(ref_id).symbol_id() != Some(symbol) {
        return None;
    }
    let Expression::ArrayExpression(arr) = assign.right.without_parentheses() else {
        return None;
    };
    Some((lhs.span, assign.span.end, arr))
}

fn find_seq_array_init<'a>(
    expr: &'a Expression<'a>,
    symbol: SymbolId,
    unit: &SyntaxUnit<'a, '_>,
) -> Option<HoistedInit<'a>> {
    match expr {
        Expression::ParenthesizedExpression(p) => find_seq_array_init(&p.expression, symbol, unit),
        Expression::SequenceExpression(seq) => {
            if let Some((last, non_last)) = seq.expressions.split_last() {
                for item in non_last {
                    if let Some((lhs_span, assign_end, arr)) =
                        is_symbol_array_assign(item, symbol, unit)
                    {
                        return Some(HoistedInit {
                            assign_lhs_span: lhs_span,
                            assign_end,
                            delete_span: crate::util::with_sequence_comma(unit.source, item.span()),
                            arr,
                        });
                    }
                    if let Some(found) = find_seq_array_init(item, symbol, unit) {
                        return Some(found);
                    }
                }
                find_seq_array_init(last, symbol, unit)
            } else {
                None
            }
        }
        Expression::AssignmentExpression(assign) => {
            find_seq_array_init(&assign.right, symbol, unit)
        }
        Expression::UnaryExpression(u)
            if u.operator == oxc_syntax::operator::UnaryOperator::Void =>
        {
            find_seq_array_init(&u.argument, symbol, unit)
        }
        _ => None,
    }
}

fn find_hoisted_array_init<'a>(
    statements: &'a [Statement<'a>],
    after_pos: u32,
    symbol: SymbolId,
    unit: &SyntaxUnit<'a, '_>,
) -> Option<HoistedInit<'a>> {
    for stmt in statements {
        if stmt.span().end <= after_pos {
            continue;
        }
        match stmt {
            Statement::ExpressionStatement(es) => {
                if let Some((lhs_span, assign_end, arr)) =
                    is_symbol_array_assign(&es.expression, symbol, unit)
                {
                    return Some(HoistedInit {
                        assign_lhs_span: lhs_span,
                        assign_end,
                        delete_span: crate::util::full_line(unit.source, es.span),
                        arr,
                    });
                }
                if let Some(found) = find_seq_array_init(&es.expression, symbol, unit) {
                    return Some(found);
                }
            }
            Statement::ReturnStatement(ret) => {
                if let Some(arg) = &ret.argument
                    && let Some(found) = find_seq_array_init(arg, symbol, unit)
                {
                    return Some(found);
                }
            }
            _ => {}
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Shared constant-integer member access scanner
// ---------------------------------------------------------------------------

struct IndexedUseScan<'a, 'b> {
    unit: &'b SyntaxUnit<'a, 'b>,
    symbol: SymbolId,
    skip_ident_span: Option<Span>,
    uses: Vec<(Span, usize)>,
    first_is_write: BTreeMap<usize, bool>,
    valid: bool,
}

impl<'a> IndexedUseScan<'a, '_> {
    fn is_target_ident(&self, expr: &Expression<'a>) -> bool {
        let Expression::Identifier(id) = expr else {
            return false;
        };
        id.reference_id
            .get()
            .and_then(|r| self.unit.semantic.scoping().get_reference(r).symbol_id())
            == Some(self.symbol)
    }

    fn const_index(expr: &Expression<'a>) -> Option<usize> {
        let Expression::NumericLiteral(n) = expr else {
            return None;
        };
        if n.value.is_finite()
            && n.value >= 0.0
            && n.value.fract() == 0.0
            && n.value < MAX_SLOTS as f64
        {
            Some(n.value as usize)
        } else {
            None
        }
    }

    fn record_member(
        &mut self,
        member: &ComputedMemberExpression<'a>,
        is_pure_write: bool,
    ) -> bool {
        if !self.is_target_ident(&member.object) {
            return false;
        }
        if member.optional {
            self.valid = false;
            return true;
        }
        if let Some(k) = Self::const_index(&member.expression) {
            self.uses.push((member.span, k));
            self.first_is_write.entry(k).or_insert(is_pure_write);
        } else {
            self.valid = false;
        }
        true
    }
}

impl<'a> Visit<'a> for IndexedUseScan<'a, '_> {
    fn visit_assignment_expression(&mut self, assign: &AssignmentExpression<'a>) {
        // Visit RHS first so `args[2] = args[0] + args[1]` records reads on 0,1 before write on 2.
        self.visit_expression(&assign.right);
        if let AssignmentTarget::ComputedMemberExpression(member) = &assign.left {
            let pure_write = assign.operator == oxc_syntax::operator::AssignmentOperator::Assign;
            if self.record_member(member, pure_write) {
                return;
            }
        }
        self.visit_assignment_target(&assign.left);
    }

    fn visit_update_expression(&mut self, update: &UpdateExpression<'a>) {
        if let SimpleAssignmentTarget::ComputedMemberExpression(member) = &update.argument
            && self.record_member(member, false)
        {
            return;
        }
        walk::walk_update_expression(self, update);
    }

    fn visit_unary_expression(&mut self, unary: &UnaryExpression<'a>) {
        if unary.operator == oxc_syntax::operator::UnaryOperator::Delete
            && let Expression::ComputedMemberExpression(member) = &unary.argument
            && self.is_target_ident(&member.object)
        {
            self.valid = false;
            return;
        }
        walk::walk_unary_expression(self, unary);
    }

    fn visit_computed_member_expression(&mut self, member: &ComputedMemberExpression<'a>) {
        if self.record_member(member, false) {
            return;
        }
        walk::walk_computed_member_expression(self, member);
    }

    fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
        if self.skip_ident_span == Some(id.span) {
            return;
        }
        if id
            .reference_id
            .get()
            .and_then(|r| self.unit.semantic.scoping().get_reference(r).symbol_id())
            == Some(self.symbol)
        {
            // Escaped bare reference (not an indexed `sym[K]` access).
            self.valid = false;
        }
    }
}

#[derive(Default)]
struct NameCollector {
    names: BTreeSet<String>,
}

impl<'a> Visit<'a> for NameCollector {
    fn visit_binding_identifier(&mut self, id: &BindingIdentifier<'a>) {
        self.names.insert(id.name.as_str().to_owned());
    }

    fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
        self.names.insert(id.name.as_str().to_owned());
    }
}

fn collect_body_names(body: &FunctionBody<'_>) -> BTreeSet<String> {
    let mut c = NameCollector::default();
    c.visit_function_body(body);
    c.names
}

fn fresh_name(base: &str, taken: &mut BTreeSet<String>) -> String {
    if taken.insert(base.to_owned()) {
        return base.to_owned();
    }
    let mut n = 1usize;
    loop {
        let cand = format!("{base}_{n}");
        if taken.insert(cand.clone()) {
            return cand;
        }
        n += 1;
    }
}
