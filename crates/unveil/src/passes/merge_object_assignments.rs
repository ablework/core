//! Merges a sequence of property assignments into an empty object literal:
//!
//! ```js
//! var table = {};
//! table.a = 1;
//! table.b = 2;
//! ```
//!
//! becomes `var table = { a: 1, b: 2 };`. The merge is purely syntactic and
//! runs before propagation, so an object that later escapes still benefits
//! from the grouped initialiser. Only immediately consecutive assignments with
//! pure right-hand sides are merged, which keeps evaluation order and any
//! intermediate reads observable exactly as in the original.

use std::collections::BTreeSet;

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::{Semantic, SymbolId};
use oxc_span::{GetSpan, Span};

use crate::edits::Edit;
use crate::transform::Stats;
use crate::util::{full_line, is_constant, is_identifier_name, slice, strip_parens};
use prism::SyntaxUnit;

pub fn run(unit: &SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    let mut pass = Pass {
        source: unit.source,
        semantic: unit.semantic,
        edits,
        stats,
    };
    pass.process_list(&unit.program.body);
    let mut visitor = Recurse { pass: &mut pass };
    visitor.visit_program(unit.program);
}

struct Pass<'a, 'b> {
    source: &'a str,
    semantic: &'b Semantic<'a>,
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
}

impl Pass<'_, '_> {
    fn process_list(&mut self, statements: &[Statement<'_>]) {
        let mut index = 0usize;
        while index < statements.len() {
            let Some((target_sym, _decl_span, init_span)) = empty_object_decl(&statements[index])
            else {
                index += 1;
                continue;
            };
            let mut assignments: Vec<(Span, String, Span)> = Vec::new();
            let mut cursor = index + 1;
            let mut seen = BTreeSet::new();
            while cursor < statements.len() {
                let Some((sym, key, rhs, stmt_span)) =
                    assignment_to(&statements[cursor], self.semantic)
                else {
                    break;
                };
                if sym != target_sym || !seen.insert(key.clone()) {
                    break;
                }
                if !is_mergeable_rhs(rhs) {
                    break;
                }
                assignments.push((stmt_span, key, rhs.span()));
                cursor += 1;
            }
            if assignments.is_empty() {
                index += 1;
                continue;
            }
            let mut props = String::from("{");
            for (position, (_, key, rhs_span)) in assignments.iter().enumerate() {
                if position > 0 {
                    props.push_str(", ");
                }
                props.push_str(&format_object_key(key));
                props.push_str(": ");
                props.push_str(slice(self.source, *rhs_span));
            }
            props.push('}');
            self.edits
                .push(Edit::new(init_span.start, init_span.end, props));
            for (stmt_span, _, _) in &assignments {
                let full = full_line(self.source, *stmt_span);
                self.edits.push(
                    Edit::new(full.start, full.end, "")
                        .with_reason(crate::edits::EditReason::Rewrite),
                );
            }
            self.stats.objects += assignments.len();
            index = cursor;
        }
    }
}

struct Recurse<'a, 'b, 'c> {
    pass: &'a mut Pass<'b, 'c>,
}

impl<'a> Visit<'a> for Recurse<'_, 'a, '_> {
    fn visit_function_body(&mut self, body: &FunctionBody<'a>) {
        self.pass.process_list(&body.statements);
        walk::walk_function_body(self, body);
    }

    fn visit_block_statement(&mut self, block: &BlockStatement<'a>) {
        self.pass.process_list(&block.body);
        walk::walk_block_statement(self, block);
    }
}

fn empty_object_decl(statement: &Statement<'_>) -> Option<(SymbolId, Span, Span)> {
    let Statement::VariableDeclaration(declaration) = statement else {
        return None;
    };
    if declaration.declarations.len() != 1 {
        return None;
    }
    let declarator = &declaration.declarations[0];
    let BindingPattern::BindingIdentifier(id) = &declarator.id else {
        return None;
    };
    let sym = id.symbol_id.get()?;
    let init = declarator.init.as_ref()?;
    let Expression::ObjectExpression(object) = init else {
        return None;
    };
    if !object.properties.is_empty() {
        return None;
    }
    Some((sym, declaration.span, init.span()))
}

fn assignment_to<'a>(
    statement: &'a Statement<'a>,
    semantic: &Semantic<'a>,
) -> Option<(SymbolId, String, &'a Expression<'a>, Span)> {
    let Statement::ExpressionStatement(expr_stmt) = statement else {
        return None;
    };
    let Expression::AssignmentExpression(assign) = strip_parens(&expr_stmt.expression) else {
        return None;
    };
    if assign.operator != AssignmentOperator::Assign {
        return None;
    }
    let (object, key) = match &assign.left {
        AssignmentTarget::StaticMemberExpression(member) => {
            (&member.object, member.property.name.as_str().to_owned())
        }
        AssignmentTarget::ComputedMemberExpression(member) => {
            let key = crate::util::static_member_key(&member.expression)?;
            (&member.object, key)
        }
        _ => return None,
    };
    let Expression::Identifier(ident) = object else {
        return None;
    };
    let ref_id = ident.reference_id.get()?;
    let sym = semantic.scoping().get_reference(ref_id).symbol_id()?;
    Some((sym, key, &assign.right, statement.span()))
}

fn is_mergeable_rhs(rhs: &Expression<'_>) -> bool {
    is_constant(rhs)
        || matches!(
            strip_parens(rhs),
            Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_)
        )
}

fn format_object_key(key: &str) -> String {
    if key == "__proto__" {
        return "[\"__proto__\"]".to_owned();
    }
    if is_identifier_name(key) {
        return key.to_owned();
    }
    serde_json::to_string(key).unwrap_or_else(|_| "\"\"".to_owned())
}
