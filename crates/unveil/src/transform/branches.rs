//! Constant branch pruning for `if` statements and conditional expressions.

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_span::GetSpan;
use prism::SyntaxUnit;

use crate::edits::{Edit, EditReason, merge_spans, overlaps_any};
use crate::transform::Stats;
use crate::transform::literals::{evaluate, evaluate_conditional};

pub(crate) fn prune_branches(unit: &SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    let pending = merge_spans(edits);
    let mut visitor = BranchVisitor {
        source: unit.source,
        edits,
        stats,
        pending,
        in_statement_list: false,
    };
    visitor.visit_program(unit.program);
}

struct BranchVisitor<'a, 'b> {
    source: &'a str,
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
    pending: Vec<(u32, u32)>,
    in_statement_list: bool,
}

impl<'a> BranchVisitor<'_, '_> {
    fn visit_statement_list(&mut self, statements: &[Statement<'a>]) {
        for statement in statements {
            let prev = self.in_statement_list;
            self.in_statement_list = true;
            self.visit_statement(statement);
            self.in_statement_list = prev;
        }
    }
}

impl<'a> Visit<'a> for BranchVisitor<'_, '_> {
    fn visit_program(&mut self, program: &Program<'a>) {
        self.visit_statement_list(&program.body);
    }

    fn visit_block_statement(&mut self, block: &BlockStatement<'a>) {
        self.visit_statement_list(&block.body);
    }

    fn visit_function_body(&mut self, body: &FunctionBody<'a>) {
        self.visit_statement_list(&body.statements);
    }

    fn visit_switch_case(&mut self, case: &SwitchCase<'a>) {
        if let Some(test) = &case.test {
            self.visit_expression(test);
        }
        self.visit_statement_list(&case.consequent);
    }

    fn visit_if_statement(&mut self, statement: &IfStatement<'a>) {
        if let Some(value) = evaluate(&statement.test) {
            let condition = value.truthy();
            let kept = if condition {
                Some(statement.consequent.span())
            } else {
                statement
                    .alternate
                    .as_ref()
                    .map(|alternate| alternate.span())
            };
            if kept.is_none_or(|span| !overlaps_any(&self.pending, span)) {
                let text = kept.map_or(if self.in_statement_list { "" } else { ";" }, |span| {
                    crate::util::slice(self.source, span)
                });
                let reason = if kept.is_none() {
                    EditReason::DeadOpaqueBranch
                } else {
                    EditReason::DeadBranchSlice
                };
                self.edits.push(
                    Edit::new(statement.span.start, statement.span.end, text.to_owned())
                        .with_reason(reason),
                );
                self.stats.branches += 1;
                return;
            }
        }
        let prev = self.in_statement_list;
        self.in_statement_list = false;
        walk::walk_if_statement(self, statement);
        self.in_statement_list = prev;
    }

    fn visit_while_statement(&mut self, statement: &WhileStatement<'a>) {
        let prev = self.in_statement_list;
        self.in_statement_list = false;
        walk::walk_while_statement(self, statement);
        self.in_statement_list = prev;
    }

    fn visit_do_while_statement(&mut self, statement: &DoWhileStatement<'a>) {
        let prev = self.in_statement_list;
        self.in_statement_list = false;
        walk::walk_do_while_statement(self, statement);
        self.in_statement_list = prev;
    }

    fn visit_for_statement(&mut self, statement: &ForStatement<'a>) {
        let prev = self.in_statement_list;
        self.in_statement_list = false;
        walk::walk_for_statement(self, statement);
        self.in_statement_list = prev;
    }

    fn visit_for_in_statement(&mut self, statement: &ForInStatement<'a>) {
        let prev = self.in_statement_list;
        self.in_statement_list = false;
        walk::walk_for_in_statement(self, statement);
        self.in_statement_list = prev;
    }

    fn visit_for_of_statement(&mut self, statement: &ForOfStatement<'a>) {
        let prev = self.in_statement_list;
        self.in_statement_list = false;
        walk::walk_for_of_statement(self, statement);
        self.in_statement_list = prev;
    }

    fn visit_labeled_statement(&mut self, statement: &LabeledStatement<'a>) {
        let prev = self.in_statement_list;
        self.in_statement_list = false;
        walk::walk_labeled_statement(self, statement);
        self.in_statement_list = prev;
    }

    fn visit_conditional_expression(&mut self, expression: &ConditionalExpression<'a>) {
        if let Some(value) = evaluate(&expression.test) {
            let branch = if value.truthy() {
                &expression.consequent
            } else {
                &expression.alternate
            };
            if !overlaps_any(&self.pending, branch.span()) {
                let text = crate::util::slice(self.source, branch.span());
                self.edits.push(
                    Edit::new(
                        expression.span.start,
                        expression.span.end,
                        format!("({text})"),
                    )
                    .with_reason(EditReason::DeadBranchSlice),
                );
                self.stats.branches += 1;
                return;
            }
        }
        if let Some(value) = evaluate_conditional(expression) {
            self.edits.push(Edit::new(
                expression.span.start,
                expression.span.end,
                format!("({})", value.render()),
            ));
            self.stats.branches += 1;
            return;
        }
        walk::walk_conditional_expression(self, expression);
    }
}
