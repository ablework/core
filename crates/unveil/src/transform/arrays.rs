//! Literal string-array index folding (`_0x1a[3]` -> `"beta"`).

use std::collections::{BTreeMap, BTreeSet, HashSet};

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::{ReferenceId, Semantic, SymbolId};
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::UnaryOperator;
use prism::SyntaxUnit;

use crate::edits::Edit;
use crate::transform::{Issue, Stats};

struct Read {
    symbol: Option<SymbolId>,
    ref_id: Option<ReferenceId>,
    index: u32,
    span: Span,
}

struct ArrayDecl {
    name: String,
    symbol: Option<SymbolId>,
    values: Vec<String>,
}

struct ArrayScanPass1<'s, 'ast> {
    source: &'s str,
    semantic: &'s Semantic<'ast>,
    write_targets: BTreeSet<Span>,
    arrays: Vec<ArrayDecl>,
    reads: Vec<Read>,
}

impl<'a> Visit<'a> for ArrayScanPass1<'_, 'a> {
    fn visit_assignment_expression(&mut self, assignment: &AssignmentExpression<'a>) {
        if let AssignmentTarget::ComputedMemberExpression(member) = &assignment.left {
            self.write_targets.insert(member.span);
        }
        walk::walk_assignment_expression(self, assignment);
    }

    fn visit_update_expression(&mut self, update: &UpdateExpression<'a>) {
        if let SimpleAssignmentTarget::ComputedMemberExpression(member) = &update.argument {
            self.write_targets.insert(member.span);
        }
        walk::walk_update_expression(self, update);
    }

    fn visit_unary_expression(&mut self, unary: &UnaryExpression<'a>) {
        if unary.operator == UnaryOperator::Delete
            && let Expression::ComputedMemberExpression(member) = &unary.argument
        {
            self.write_targets.insert(member.span);
        }
        walk::walk_unary_expression(self, unary);
    }

    fn visit_variable_declarator(&mut self, declarator: &VariableDeclarator<'a>) {
        if let BindingPattern::BindingIdentifier(identifier) = &declarator.id
            && let Some(Expression::ArrayExpression(array)) = &declarator.init
        {
            let mut values = Vec::new();
            let mut all_strings = true;
            for element in &array.elements {
                if let ArrayExpressionElement::StringLiteral(literal) = element {
                    values.push(crate::util::slice(self.source, literal.span).to_owned());
                } else {
                    all_strings = false;
                    break;
                }
            }
            if all_strings && values.len() >= 3 {
                self.arrays.push(ArrayDecl {
                    name: identifier.name.as_str().to_owned(),
                    symbol: identifier.symbol_id.get(),
                    values,
                });
            }
        }
        walk::walk_variable_declarator(self, declarator);
    }

    fn visit_computed_member_expression(&mut self, member: &ComputedMemberExpression<'a>) {
        if !self.write_targets.contains(&member.span)
            && let Expression::Identifier(object) = &member.object
            && let Expression::NumericLiteral(index) = &member.expression
            && index.value.fract() == 0.0
            && index.value >= 0.0
            && index.value < u32::MAX as f64
        {
            let ref_id = object.reference_id.get();
            let symbol =
                ref_id.and_then(|id| self.semantic.scoping().get_reference(id).symbol_id());
            self.reads.push(Read {
                symbol,
                ref_id,
                index: index.value as u32,
                span: member.span,
            });
            return;
        }
        walk::walk_computed_member_expression(self, member);
    }
}

pub(crate) fn fold_string_arrays(
    unit: &SyntaxUnit<'_, '_>,
    edits: &mut Vec<Edit>,
    stats: &mut Stats,
    issues: &mut Vec<Issue>,
) {
    let mut scan = ArrayScanPass1 {
        source: unit.source,
        semantic: unit.semantic,
        write_targets: BTreeSet::new(),
        arrays: Vec::new(),
        reads: Vec::new(),
    };
    scan.visit_program(unit.program);
    if scan.arrays.is_empty() {
        return;
    }

    let mut reads_by_symbol: BTreeMap<SymbolId, Vec<&Read>> = BTreeMap::new();
    let mut safe_read_refs: HashSet<ReferenceId> = HashSet::with_capacity(scan.reads.len());
    for read in &scan.reads {
        if let Some(symbol) = read.symbol {
            reads_by_symbol.entry(symbol).or_default().push(read);
        }
        if let Some(ref_id) = read.ref_id {
            safe_read_refs.insert(ref_id);
        }
    }

    for decl in &scan.arrays {
        let Some(symbol) = decl.symbol else {
            continue;
        };
        let Some(reads) = reads_by_symbol.get(&symbol) else {
            continue;
        };
        let mut outside_span: Option<u32> = None;
        for &ref_id in unit.semantic.scoping().get_resolved_reference_ids(symbol) {
            let reference = unit.semantic.scoping().get_reference(ref_id);
            if reference.is_write() || !safe_read_refs.contains(&ref_id) {
                outside_span = Some(
                    unit.semantic
                        .nodes()
                        .get_node(reference.node_id())
                        .span()
                        .start,
                );
                break;
            }
        }
        if let Some(span) = outside_span {
            issues.push(Issue::new(
                "string-array",
                format!("`{}` is used outside numeric reads; array kept", decl.name),
                span,
                span,
            ));
            continue;
        }
        for read in reads {
            let Some(text) = decl.values.get(read.index as usize) else {
                issues.push(Issue::new(
                    "string-array",
                    format!("`{}[{}]` is outside the array", decl.name, read.index),
                    read.span.start,
                    read.span.end,
                ));
                continue;
            };
            edits.push(Edit::new(read.span.start, read.span.end, text.clone()));
            stats.strings += 1;
        }
    }
}
