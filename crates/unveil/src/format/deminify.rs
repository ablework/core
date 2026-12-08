//! Semantics-preserving de-minification rewrites for Terser, SWC, and esbuild
//! compression idioms:
//!
//! - `typeof x < "u"` / `"u" > typeof x` → `typeof x !== "undefined"`
//! - `typeof x > "u"` / `"u" < typeof x` → `typeof x === "undefined"`
//! - `!(a === b)` → `(a !== b)` (and `!==`, `==`, `!=`)
//! - Scientific integer literals (`1e3` → `1000`, `1e6` → `1000000`)
//! - Block-level statement expansion of comma sequences (`a(), b();`),
//!   short-circuit statements (`cond && fn();`, `cond || fn();`),
//!   statement ternaries (`cond ? a() : b();`), and `return a, b;`.

use std::collections::BTreeSet;

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_span::GetSpan;
use oxc_syntax::operator::{AssignmentOperator, BinaryOperator, LogicalOperator, UnaryOperator};

use crate::edits::Edit;
use crate::profiles::ProfileSet;
use crate::transform::Stats;
use crate::util::strip_parens;
use prism::SyntaxUnit;

pub fn run(
    unit: &SyntaxUnit<'_, '_>,
    edits: &mut Vec<Edit>,
    stats: &mut Stats,
    profiles: ProfileSet,
) {
    let mut visitor = DeminifyVisitor {
        unit,
        edits,
        stats,
        profiles,
        in_try: 0,
    };
    visitor.visit_program(unit.program);
}

/// Merges hoisted uninitialized `var x;` declarations with their earliest
/// later direct `x = rhs;` assignment in the same statement list when no
/// reference to `x` precedes the assignment.
pub fn merge_hoisted_vars(unit: &SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    if crate::util::observes_bindings(unit.semantic) {
        return;
    }
    struct VarMerger<'a, 'b> {
        unit: &'b SyntaxUnit<'a, 'b>,
        edits: &'b mut Vec<Edit>,
        stats: &'b mut Stats,
        merged_spans: BTreeSet<(u32, u32)>,
    }
    impl<'a> VarMerger<'a, '_> {
        fn merge_list(&mut self, stmts: &[Statement<'a>]) {
            for (idx, stmt) in stmts.iter().enumerate() {
                let Statement::VariableDeclaration(decl) = stmt else {
                    continue;
                };
                if decl.kind != VariableDeclarationKind::Var
                    || decl.declarations.len() != 1
                    || self
                        .merged_spans
                        .contains(&(decl.span.start, decl.span.end))
                {
                    continue;
                }
                let Some(declarator) = decl.declarations.first() else {
                    continue;
                };
                if declarator.init.is_some() {
                    continue;
                }
                let BindingPattern::BindingIdentifier(id) = &declarator.id else {
                    continue;
                };
                let Some(sym) = id.symbol_id.get() else {
                    continue;
                };
                if !self
                    .unit
                    .semantic
                    .scoping()
                    .symbol_redeclarations(sym)
                    .is_empty()
                {
                    continue;
                }
                let Some(assign_stmt) = stmts[idx + 1..].iter().find(|later| {
                    if let Statement::ExpressionStatement(es) = later
                        && let Expression::AssignmentExpression(assign) = &es.expression
                        && assign.operator == AssignmentOperator::Assign
                        && let AssignmentTarget::AssignmentTargetIdentifier(lhs_id) = &assign.left
                        && let Some(ref_id) = lhs_id.reference_id.get()
                    {
                        self.unit
                            .semantic
                            .scoping()
                            .get_reference(ref_id)
                            .symbol_id()
                            == Some(sym)
                    } else {
                        false
                    }
                }) else {
                    continue;
                };
                let assign_span = assign_stmt.span();
                if self
                    .merged_spans
                    .contains(&(assign_span.start, assign_span.end))
                {
                    continue;
                }
                let all_after = self.unit.semantic.symbol_references(sym).all(|r| {
                    let sp = self
                        .unit
                        .semantic
                        .nodes()
                        .get_node(r.node_id())
                        .kind()
                        .span();
                    sp.start >= assign_span.start
                });
                if !all_after {
                    continue;
                }
                self.merged_spans.insert((decl.span.start, decl.span.end));
                self.merged_spans
                    .insert((assign_span.start, assign_span.end));
                let line = crate::util::full_line(self.unit.source, decl.span);
                self.edits.push(Edit::new(line.start, line.end, ""));
                self.edits
                    .push(Edit::new(assign_span.start, assign_span.start, "var "));
                self.stats.constants += 1;
            }
        }
    }
    impl<'a> Visit<'a> for VarMerger<'a, '_> {
        fn visit_program(&mut self, program: &Program<'a>) {
            self.merge_list(&program.body);
            walk::walk_program(self, program);
        }
        fn visit_function_body(&mut self, body: &FunctionBody<'a>) {
            self.merge_list(&body.statements);
            walk::walk_function_body(self, body);
        }
        fn visit_block_statement(&mut self, block: &BlockStatement<'a>) {
            self.merge_list(&block.body);
            walk::walk_block_statement(self, block);
        }
    }
    let mut merger = VarMerger {
        unit,
        edits,
        stats,
        merged_spans: BTreeSet::new(),
    };
    merger.visit_program(unit.program);
}

struct DeminifyVisitor<'a, 'b> {
    unit: &'b SyntaxUnit<'a, 'b>,
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
    profiles: ProfileSet,
    in_try: u32,
}

impl<'a> DeminifyVisitor<'a, '_> {
    fn slice(&self, span: oxc_span::Span) -> &'a str {
        crate::util::slice(self.unit.source, span)
    }

    fn line_indent(&self, position: u32) -> &str {
        let start = position as usize;
        let line_start = self.unit.source[..start].rfind('\n').map_or(0, |i| i + 1);
        let prefix = &self.unit.source[line_start..start];
        if prefix.trim().is_empty() { prefix } else { "" }
    }

    fn can_prepend_statement(&self, position: u32) -> bool {
        let start = position as usize;
        let line_start = self.unit.source[..start].rfind('\n').map_or(0, |i| i + 1);
        let before = &self.unit.source[line_start..start];
        if !before.trim().is_empty() {
            return false;
        }
        let trimmed = self.unit.source[start..].trim_start();
        !trimmed.starts_with("else")
    }

    fn format_stmt(&self, expr: &Expression<'a>) -> String {
        let text = self.slice(expr.span()).trim();
        if starts_ambiguous_stmt(text) {
            format!("({text});")
        } else {
            format!("{text};")
        }
    }

    fn expand_statement_list(&mut self, stmts: &[Statement<'a>]) {
        for stmt in stmts {
            match stmt {
                Statement::ExpressionStatement(expr_stmt) => {
                    if let Some((s1, s2)) =
                        split_init_member_assign(&expr_stmt.expression, self.unit.source)
                    {
                        self.edits.push(Edit::new(
                            expr_stmt.span.start,
                            expr_stmt.span.end,
                            format!("{s1};\n{s2};"),
                        ));
                        self.stats.constants += 1;
                        continue;
                    }
                    let inner = strip_parens(&expr_stmt.expression);
                    match inner {
                        Expression::SequenceExpression(seq) if seq.expressions.len() >= 2 => {
                            let mut parts = Vec::with_capacity(seq.expressions.len());
                            for e in &seq.expressions {
                                parts.push(self.format_stmt(e));
                            }
                            self.edits.push(Edit::new(
                                expr_stmt.span.start,
                                expr_stmt.span.end,
                                parts.join("\n"),
                            ));
                            self.stats.constants += 1;
                            continue;
                        }
                        Expression::LogicalExpression(log)
                            if matches!(
                                log.operator,
                                LogicalOperator::And
                                    | LogicalOperator::Or
                                    | LogicalOperator::Coalesce
                            ) =>
                        {
                            let cond = self.slice(log.left.span()).trim();
                            if log.operator == LogicalOperator::Coalesce && cond == "document.all" {
                                self.visit_statement(stmt);
                                continue;
                            }
                            let body_stmt = self.format_stmt(&log.right);
                            let replacement = match log.operator {
                                LogicalOperator::And => {
                                    format!("if ({cond}) {{\n    {body_stmt}\n}}")
                                }
                                LogicalOperator::Or => {
                                    format!("if (!({cond})) {{\n    {body_stmt}\n}}")
                                }
                                LogicalOperator::Coalesce => {
                                    format!("if (({cond}) == null) {{\n    {body_stmt}\n}}")
                                }
                            };
                            self.edits.push(Edit::new(
                                expr_stmt.span.start,
                                expr_stmt.span.end,
                                replacement,
                            ));
                            self.stats.constants += 1;
                            continue;
                        }
                        Expression::ConditionalExpression(cond) => {
                            let test = self.slice(cond.test.span()).trim();
                            let cons_stmt = self.format_stmt(&cond.consequent);
                            let alt_stmt = self.format_stmt(&cond.alternate);
                            let replacement = format!(
                                "if ({test}) {{\n    {cons_stmt}\n}} else {{\n    {alt_stmt}\n}}"
                            );
                            self.edits.push(Edit::new(
                                expr_stmt.span.start,
                                expr_stmt.span.end,
                                replacement,
                            ));
                            self.stats.constants += 1;
                            continue;
                        }
                        _ => {}
                    }
                }
                Statement::ReturnStatement(ret) => {
                    if let Some(arg) = &ret.argument {
                        match strip_parens(arg) {
                            Expression::SequenceExpression(seq) if seq.expressions.len() >= 2 => {
                                let last_idx = seq.expressions.len() - 1;
                                let mut parts = Vec::with_capacity(seq.expressions.len());
                                for e in &seq.expressions[..last_idx] {
                                    parts.push(self.format_stmt(e));
                                }
                                let last_text = self.slice(seq.expressions[last_idx].span()).trim();
                                parts.push(format!("return {last_text};"));
                                self.edits.push(Edit::new(
                                    ret.span.start,
                                    ret.span.end,
                                    parts.join("\n"),
                                ));
                                self.stats.constants += 1;
                                continue;
                            }
                            Expression::ConditionalExpression(cond)
                                if is_sequence_expr(&cond.consequent)
                                    || is_sequence_expr(&cond.alternate) =>
                            {
                                let test = self.slice(cond.test.span()).trim();
                                let cons = self.slice(cond.consequent.span()).trim();
                                let alt = self.slice(cond.alternate.span()).trim();
                                let replacement = format!(
                                    "if ({test}) {{\n    return {cons};\n}} else {{\n    return {alt};\n}}"
                                );
                                self.edits.push(Edit::new(
                                    ret.span.start,
                                    ret.span.end,
                                    replacement,
                                ));
                                self.stats.constants += 1;
                                continue;
                            }
                            _ => {}
                        }
                    }
                }
                Statement::ThrowStatement(throw_stmt) => {
                    if let Expression::SequenceExpression(seq) = strip_parens(&throw_stmt.argument)
                        && seq.expressions.len() >= 2
                    {
                        let last_idx = seq.expressions.len() - 1;
                        let mut parts = Vec::with_capacity(seq.expressions.len());
                        for e in &seq.expressions[..last_idx] {
                            parts.push(self.format_stmt(e));
                        }
                        let last_text = self.slice(seq.expressions[last_idx].span()).trim();
                        parts.push(format!("throw {last_text};"));
                        self.edits.push(Edit::new(
                            throw_stmt.span.start,
                            throw_stmt.span.end,
                            parts.join("\n"),
                        ));
                        self.stats.constants += 1;
                        continue;
                    }
                }
                Statement::IfStatement(if_stmt) => {
                    if let Expression::SequenceExpression(seq) = strip_parens(&if_stmt.test)
                        && seq.expressions.len() >= 2
                    {
                        let last_idx = seq.expressions.len() - 1;
                        let mut prefix = Vec::with_capacity(last_idx);
                        for e in &seq.expressions[..last_idx] {
                            prefix.push(self.format_stmt(e));
                        }
                        let last_text = self.slice(seq.expressions[last_idx].span()).trim();
                        self.edits.push(Edit::new(
                            if_stmt.span.start,
                            if_stmt.span.start,
                            format!("{}\n", prefix.join("\n")),
                        ));
                        self.edits.push(Edit::new(
                            if_stmt.test.span().start,
                            if_stmt.test.span().end,
                            last_text.to_owned(),
                        ));
                        self.stats.constants += 1;
                        if !self.maybe_wrap_single_body(&if_stmt.consequent) {
                            self.visit_statement(&if_stmt.consequent);
                        }
                        if let Some(alt) = &if_stmt.alternate {
                            if should_wrap_else(alt) && self.maybe_wrap_single_body(alt) {
                                continue;
                            }
                            self.visit_statement(alt);
                        }
                        continue;
                    }
                }
                Statement::SwitchStatement(sw) => {
                    if let Expression::SequenceExpression(seq) = strip_parens(&sw.discriminant)
                        && seq.expressions.len() >= 2
                    {
                        let last_idx = seq.expressions.len() - 1;
                        let mut prefix = Vec::with_capacity(last_idx);
                        for e in &seq.expressions[..last_idx] {
                            prefix.push(self.format_stmt(e));
                        }
                        let last_text = self.slice(seq.expressions[last_idx].span()).trim();
                        self.edits.push(Edit::new(
                            sw.span.start,
                            sw.span.start,
                            format!("{}\n", prefix.join("\n")),
                        ));
                        self.edits.push(Edit::new(
                            sw.discriminant.span().start,
                            sw.discriminant.span().end,
                            last_text.to_owned(),
                        ));
                        self.stats.constants += 1;
                        for case in &sw.cases {
                            self.visit_switch_case(case);
                        }
                        continue;
                    }
                }
                Statement::VariableDeclaration(decl) if decl.declarations.len() >= 2 => {
                    let kind = decl.kind.as_str();
                    let mut parts = Vec::with_capacity(decl.declarations.len());
                    for declarator in &decl.declarations {
                        let text = self.slice(declarator.span()).trim();
                        parts.push(format!("{kind} {text};"));
                    }
                    self.edits
                        .push(Edit::new(decl.span.start, decl.span.end, parts.join("\n")));
                    self.stats.constants += 1;
                    continue;
                }
                Statement::VariableDeclaration(decl) if decl.declarations.len() == 1 => {
                    if let Some(expanded) = self.try_split_array_destructuring(decl) {
                        self.edits
                            .push(Edit::new(decl.span.start, decl.span.end, expanded));
                        self.stats.constants += 1;
                        continue;
                    }
                }
                _ => {}
            }
            self.visit_statement(stmt);
        }
    }

    /// Splits matching-arity `var|let|const [a, b, ...] = [e1, e2, ...];` into
    /// separate single-binding declarations when provably safe (no rest, holes,
    /// spreads, or references to any LHS symbol prior to `decl.span.end`).
    fn try_split_array_destructuring(&self, decl: &VariableDeclaration<'a>) -> Option<String> {
        let declarator = decl.declarations.first()?;
        let BindingPattern::ArrayPattern(pat) = &declarator.id else {
            return None;
        };
        if pat.rest.is_some() || pat.elements.len() < 2 {
            return None;
        }
        let init = declarator.init.as_ref()?;
        let Expression::ArrayExpression(arr) = strip_parens(init) else {
            return None;
        };
        if arr.elements.len() != pat.elements.len() {
            return None;
        }
        let nodes = self.unit.semantic.nodes();
        let mut pairs = Vec::with_capacity(pat.elements.len());
        for (lhs_opt, rhs_el) in pat.elements.iter().zip(arr.elements.iter()) {
            let Some(BindingPattern::BindingIdentifier(id)) = lhs_opt else {
                return None;
            };
            if matches!(
                rhs_el,
                ArrayExpressionElement::SpreadElement(_) | ArrayExpressionElement::Elision(_)
            ) {
                return None;
            }
            let rhs_expr = rhs_el.as_expression()?;
            if decl.kind == VariableDeclarationKind::Var
                && self.in_try > 0
                && !is_simple_init(rhs_expr)
            {
                return None;
            }
            let sym = id.symbol_id.get()?;
            for reference in self.unit.semantic.symbol_references(sym) {
                let ref_span = nodes.get_node(reference.node_id()).kind().span();
                if ref_span.start < decl.span.end {
                    return None;
                }
            }
            pairs.push((id.name.as_str(), self.slice(rhs_expr.span()).trim()));
        }
        let kind = decl.kind.as_str();
        let lines: Vec<String> = pairs
            .into_iter()
            .map(|(name, rhs)| format!("{kind} {name} = {rhs};"))
            .collect();
        Some(lines.join("\n"))
    }

    fn maybe_wrap_single_body(&mut self, body: &Statement<'a>) -> bool {
        if !is_expandable_single_stmt(body) {
            return false;
        }
        let text = self.slice(body.span()).trim();
        self.edits.push(Edit::new(
            body.span().start,
            body.span().end,
            format!("{{\n    {text}\n}}"),
        ));
        self.stats.constants += 1;
        true
    }
}

impl DeminifyVisitor<'_, '_> {
    fn return_bool(stmt: &Statement<'_>) -> Option<bool> {
        match stmt {
            Statement::ReturnStatement(ret) => match ret.argument.as_ref() {
                Some(Expression::BooleanLiteral(lit)) => Some(lit.value),
                _ => None,
            },
            Statement::BlockStatement(block) if block.body.len() == 1 => {
                Self::return_bool(&block.body[0])
            }
            _ => None,
        }
    }

    fn assignment_bool(stmt: &Statement<'_>) -> Option<(String, bool)> {
        match stmt {
            Statement::ExpressionStatement(expr) => {
                let Expression::AssignmentExpression(assign) =
                    crate::util::strip_parens(&expr.expression)
                else {
                    return None;
                };
                if assign.operator != AssignmentOperator::Assign {
                    return None;
                }
                let Expression::BooleanLiteral(value) = crate::util::strip_parens(&assign.right)
                else {
                    return None;
                };
                let target = match &assign.left {
                    AssignmentTarget::AssignmentTargetIdentifier(id) => id.name.as_str().to_owned(),
                    _ => return None,
                };
                Some((target, value.value))
            }
            Statement::BlockStatement(block) if block.body.len() == 1 => {
                Self::assignment_bool(&block.body[0])
            }
            _ => None,
        }
    }
}

impl<'a> Visit<'a> for DeminifyVisitor<'a, '_> {
    fn visit_program(&mut self, program: &Program<'a>) {
        self.expand_statement_list(&program.body);
    }

    fn visit_block_statement(&mut self, block: &BlockStatement<'a>) {
        self.expand_statement_list(&block.body);
    }

    fn visit_function_body(&mut self, body: &FunctionBody<'a>) {
        self.expand_statement_list(&body.statements);
    }

    fn visit_switch_case(&mut self, case: &SwitchCase<'a>) {
        if let Some(test) = &case.test {
            self.visit_expression(test);
        }
        self.expand_statement_list(&case.consequent);
    }

    fn visit_try_statement(&mut self, stmt: &TryStatement<'a>) {
        self.in_try += 1;
        self.visit_block_statement(&stmt.block);
        self.in_try -= 1;
        if let Some(handler) = &stmt.handler {
            self.visit_catch_clause(handler);
        }
        if let Some(finalizer) = &stmt.finalizer {
            self.visit_block_statement(finalizer);
        }
    }

    fn visit_if_statement(&mut self, stmt: &IfStatement<'a>) {
        if let (Some((target, cb)), Some((alt_target, ab))) = (
            DeminifyVisitor::assignment_bool(&stmt.consequent),
            stmt.alternate
                .as_ref()
                .and_then(DeminifyVisitor::assignment_bool),
        ) && target == alt_target
            && cb != ab
        {
            let test = self.slice(stmt.test.span());
            let replacement = if cb {
                format!("{target} = !!({test});")
            } else {
                format!("{target} = !({test});")
            };
            self.edits
                .push(Edit::new(stmt.span.start, stmt.span.end, replacement));
            self.stats.constants += 1;
            return;
        }
        let cons_bool = DeminifyVisitor::return_bool(&stmt.consequent);
        let alt_bool = stmt
            .alternate
            .as_ref()
            .and_then(DeminifyVisitor::return_bool);
        if let (Some(cb), Some(ab)) = (cons_bool, alt_bool)
            && cb != ab
        {
            let test = self.slice(stmt.test.span());
            let replacement = if cb {
                format!("return !!({test});")
            } else {
                format!("return !({test});")
            };
            self.edits
                .push(Edit::new(stmt.span.start, stmt.span.end, replacement));
            self.stats.constants += 1;
            return;
        }
        self.visit_expression(&stmt.test);
        if !self.maybe_wrap_single_body(&stmt.consequent) {
            self.visit_statement(&stmt.consequent);
        }
        if let Some(alt) = &stmt.alternate {
            if let Statement::BlockStatement(block) = alt
                && block.body.len() == 1
                && matches!(&block.body[0], Statement::IfStatement(_))
            {
                self.edits
                    .push(Edit::new(block.span.start, block.span.start + 1, ""));
                self.edits
                    .push(Edit::new(block.span.end - 1, block.span.end, ""));
                self.stats.constants += 1;
                self.visit_statement(&block.body[0]);
                return;
            }
            if should_wrap_else(alt) && self.maybe_wrap_single_body(alt) {
                return;
            }
            self.visit_statement(alt);
        }
    }

    fn visit_for_statement(&mut self, stmt: &ForStatement<'a>) {
        if stmt.init.is_none() && stmt.update.is_none() && stmt.span.start < stmt.body.span().start
        {
            let cond = stmt
                .test
                .as_ref()
                .map_or("true", |t| self.slice(t.span()).trim());
            self.edits.push(Edit::new(
                stmt.span.start,
                stmt.body.span().start,
                format!("while ({cond}) "),
            ));
            self.stats.constants += 1;
            if !self.maybe_wrap_single_body(&stmt.body) {
                self.visit_statement(&stmt.body);
            }
            return;
        }
        if let Some(init) = &stmt.init {
            if let ForStatementInit::VariableDeclaration(decl) = init
                && decl.kind == VariableDeclarationKind::Var
                && decl.declarations.len() > 1
                && decl
                    .declarations
                    .iter()
                    .all(|d| matches!(d.id, BindingPattern::BindingIdentifier(_)))
                && self.can_prepend_statement(stmt.span.start)
            {
                let indent = self.line_indent(stmt.span.start);
                let mut prefix = String::new();
                let mut assignments = Vec::new();
                for d in &decl.declarations {
                    let BindingPattern::BindingIdentifier(id) = &d.id else {
                        continue;
                    };
                    let name = id.name.as_str();
                    if let Some(init_expr) = &d.init {
                        prefix.push_str(&format!("{indent}var {name};\n"));
                        assignments
                            .push(format!("{name} = {}", self.slice(init_expr.span()).trim()));
                    } else {
                        prefix.push_str(&format!("{indent}var {name};\n"));
                    }
                }
                let new_init = if assignments.is_empty() {
                    String::new()
                } else {
                    assignments.join(", ")
                };
                self.edits
                    .push(Edit::new(stmt.span.start, stmt.span.start, prefix));
                self.edits
                    .push(Edit::new(decl.span.start, decl.span.end, new_init));
                self.stats.constants += 1;
            }
            self.visit_for_statement_init(init);
        }
        if let Some(test) = &stmt.test {
            self.visit_expression(test);
        }
        if let Some(update) = &stmt.update {
            self.visit_expression(update);
        }
        if !self.maybe_wrap_single_body(&stmt.body) {
            self.visit_statement(&stmt.body);
        }
    }

    fn visit_for_in_statement(&mut self, stmt: &ForInStatement<'a>) {
        self.visit_for_statement_left(&stmt.left);
        self.visit_expression(&stmt.right);
        if !self.maybe_wrap_single_body(&stmt.body) {
            self.visit_statement(&stmt.body);
        }
    }

    fn visit_for_of_statement(&mut self, stmt: &ForOfStatement<'a>) {
        self.visit_for_statement_left(&stmt.left);
        self.visit_expression(&stmt.right);
        if !self.maybe_wrap_single_body(&stmt.body) {
            self.visit_statement(&stmt.body);
        }
    }

    fn visit_while_statement(&mut self, stmt: &WhileStatement<'a>) {
        self.visit_expression(&stmt.test);
        if !self.maybe_wrap_single_body(&stmt.body) {
            self.visit_statement(&stmt.body);
        }
    }

    fn visit_do_while_statement(&mut self, stmt: &DoWhileStatement<'a>) {
        if !self.maybe_wrap_single_body(&stmt.body) {
            self.visit_statement(&stmt.body);
        }
        self.visit_expression(&stmt.test);
    }

    fn visit_arrow_function_expression(&mut self, arrow: &ArrowFunctionExpression<'a>) {
        if let Some(expr) = arrow.body.as_expression()
            && let Expression::SequenceExpression(seq) = strip_parens(expr)
            && seq.expressions.len() >= 2
        {
            let last_idx = seq.expressions.len() - 1;
            let mut parts = Vec::with_capacity(seq.expressions.len());
            for e in &seq.expressions[..last_idx] {
                parts.push(format!("    {}", self.format_stmt(e)));
            }
            let last_text = self.slice(seq.expressions[last_idx].span()).trim();
            parts.push(format!("    return {last_text};"));
            let body_span = arrow.body.span();
            self.edits.push(Edit::new(
                body_span.start,
                body_span.end,
                format!("{{\n{}\n}}", parts.join("\n")),
            ));
            self.stats.constants += 1;
            return;
        }
        walk::walk_arrow_function_expression(self, arrow);
    }

    fn visit_sequence_expression(&mut self, seq: &SequenceExpression<'a>) {
        for item in &seq.expressions {
            if let Some((s1, s2)) = split_init_member_assign(item, self.unit.source) {
                self.edits.push(Edit::new(
                    item.span().start,
                    item.span().end,
                    format!("{s1}, {s2}"),
                ));
                self.stats.constants += 1;
            } else {
                self.visit_expression(item);
            }
        }
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        // Strip `(0, obj.fn)(...)` for exports declared `this`-free by the
        // active profiles without touching arguments so nested calls unwrap
        // in the same pass.
        if let Expression::SequenceExpression(seq) = strip_parens(&call.callee)
            && seq.expressions.len() == 2
            && matches!(
                strip_parens(&seq.expressions[0]),
                Expression::NumericLiteral(n) if n.value == 0.0
            )
            && let Expression::StaticMemberExpression(member) = strip_parens(&seq.expressions[1])
            && !member.optional
            && self
                .profiles
                .is_this_free_export(member.property.name.as_str(), call)
        {
            let target = self.slice(member.span()).trim();
            self.edits.push(Edit::new(
                call.callee.span().start,
                call.callee.span().end,
                target.to_owned(),
            ));
            self.stats.constants += 1;
            for arg in &call.arguments {
                self.visit_argument(arg);
            }
            return;
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_binary_expression(&mut self, bin: &BinaryExpression<'a>) {
        // Yoda condition: `if (5 === x)` -> `if (x === 5)`.
        if let Some(operator) = flip_comparison_operator(bin.operator)
            && matches!(
                bin.left,
                Expression::StringLiteral(_)
                    | Expression::NumericLiteral(_)
                    | Expression::BooleanLiteral(_)
                    | Expression::NullLiteral(_)
            )
            && !matches!(
                bin.right,
                Expression::StringLiteral(_)
                    | Expression::NumericLiteral(_)
                    | Expression::BooleanLiteral(_)
                    | Expression::NullLiteral(_)
            )
        {
            let left = self.slice(bin.left.span());
            let right = self.slice(bin.right.span());
            self.edits.push(Edit::new(
                bin.span.start,
                bin.span.end,
                format!("({right} {operator} {left})"),
            ));
            self.stats.constants += 1;
            return;
        }
        // `typeof x < "u"` => `typeof x !== "undefined"`, `typeof x > "u"` => `typeof x === "undefined"`
        if let Some((typeof_expr, op)) = match_typeof_u_cmp(bin) {
            let lhs = self.slice(typeof_expr.span());
            self.edits.push(Edit::new(
                bin.span.start,
                bin.span.end,
                format!("({lhs} {op} \"undefined\")"),
            ));
            self.stats.constants += 1;
            return;
        }
        // `typeof x == "string"` / `!=` => `===` / `!==` (`typeof` is always a string).
        if matches!(
            bin.operator,
            BinaryOperator::Equality | BinaryOperator::Inequality
        ) && ((is_typeof_expr(&bin.left) && is_string_literal(&bin.right))
            || (is_string_literal(&bin.left) && is_typeof_expr(&bin.right)))
        {
            let strict_op = if bin.operator == BinaryOperator::Equality {
                "==="
            } else {
                "!=="
            };
            let left = self.slice(bin.left.span());
            let right = self.slice(bin.right.span());
            self.edits.push(Edit::new(
                bin.span.start,
                bin.span.end,
                format!("{left} {strict_op} {right}"),
            ));
            self.stats.constants += 1;
            return;
        }
        walk::walk_binary_expression(self, bin);
    }

    fn visit_unary_expression(&mut self, unary: &UnaryExpression<'a>) {
        if unary.operator == UnaryOperator::LogicalNot
            && let Expression::BinaryExpression(bin) = strip_parens(&unary.argument)
        {
            let inverted = match bin.operator {
                BinaryOperator::StrictEquality => Some("!=="),
                BinaryOperator::StrictInequality => Some("==="),
                BinaryOperator::Equality => Some("!="),
                BinaryOperator::Inequality => Some("=="),
                _ => None,
            };
            if let Some(op) = inverted {
                let left = self.slice(bin.left.span());
                let right = self.slice(bin.right.span());
                self.edits.push(Edit::new(
                    unary.span.start,
                    unary.span.end,
                    format!("({left} {op} {right})"),
                ));
                self.stats.constants += 1;
                return;
            }
        }
        // De Morgan: `!(a && b)` -> `(!a || !b)`, `!(a || b)` -> `(!a && !b)`.
        if unary.operator == UnaryOperator::LogicalNot
            && let Expression::LogicalExpression(logical) =
                crate::util::strip_parens(&unary.argument)
            && matches!(logical.operator, LogicalOperator::And | LogicalOperator::Or)
        {
            let left = self.slice(logical.left.span());
            let right = self.slice(logical.right.span());
            let operator = match logical.operator {
                LogicalOperator::And => "||",
                LogicalOperator::Or => "&&",
                _ => unreachable!(),
            };
            self.edits.push(Edit::new(
                unary.span.start,
                unary.span.end,
                format!("(!({left}) {operator} !({right}))"),
            ));
            self.stats.constants += 1;
            return;
        }
        walk::walk_unary_expression(self, unary);
    }

    fn visit_numeric_literal(&mut self, lit: &NumericLiteral<'a>) {
        let raw = self.slice(lit.span);
        if (raw.contains('e') || raw.contains('E'))
            && lit.value.is_finite()
            && lit.value >= 0.0
            && lit.value.fract() == 0.0
            && lit.value <= 1_000_000_000_000.0
        {
            let expanded = format!("{}", lit.value as u64);
            if expanded != raw {
                self.edits
                    .push(Edit::new(lit.span.start, lit.span.end, expanded));
                self.stats.constants += 1;
            }
        }
    }
}

fn is_typeof_expr(expr: &Expression<'_>) -> bool {
    matches!(
        strip_parens(expr),
        Expression::UnaryExpression(u) if u.operator == UnaryOperator::Typeof
    )
}

fn is_u_literal(expr: &Expression<'_>) -> bool {
    match strip_parens(expr) {
        Expression::StringLiteral(s) => s.value.as_str() == Some("u"),
        Expression::TemplateLiteral(t) => {
            t.expressions.is_empty()
                && t.quasis.len() == 1
                && t.quasis[0]
                    .value
                    .cooked
                    .and_then(|v| v.as_str())
                    .unwrap_or_else(|| t.quasis[0].value.raw.as_str())
                    == "u"
        }
        _ => false,
    }
}

fn match_typeof_u_cmp<'a>(
    bin: &'a BinaryExpression<'a>,
) -> Option<(&'a Expression<'a>, &'static str)> {
    match bin.operator {
        BinaryOperator::LessThan | BinaryOperator::LessEqualThan
            if is_typeof_expr(&bin.left) && is_u_literal(&bin.right) =>
        {
            Some((&bin.left, "!=="))
        }
        BinaryOperator::GreaterThan | BinaryOperator::GreaterEqualThan
            if is_u_literal(&bin.left) && is_typeof_expr(&bin.right) =>
        {
            Some((&bin.right, "!=="))
        }
        BinaryOperator::GreaterThan | BinaryOperator::GreaterEqualThan
            if is_typeof_expr(&bin.left) && is_u_literal(&bin.right) =>
        {
            Some((&bin.left, "==="))
        }
        BinaryOperator::LessThan | BinaryOperator::LessEqualThan
            if is_u_literal(&bin.left) && is_typeof_expr(&bin.right) =>
        {
            Some((&bin.right, "==="))
        }
        _ => None,
    }
}

fn is_sequence_expr(expr: &Expression<'_>) -> bool {
    matches!(strip_parens(expr), Expression::SequenceExpression(seq) if seq.expressions.len() >= 2)
}

fn split_init_member_assign(expr: &Expression<'_>, source: &str) -> Option<(String, String)> {
    let Expression::AssignmentExpression(assign) = strip_parens(expr) else {
        return None;
    };
    if assign.operator != AssignmentOperator::Assign {
        return None;
    }
    let AssignmentTarget::ComputedMemberExpression(m) = &assign.left else {
        return None;
    };
    if m.optional {
        return None;
    }
    let Expression::AssignmentExpression(inner) = strip_parens(&m.object) else {
        return None;
    };
    if inner.operator != AssignmentOperator::Assign {
        return None;
    }
    let AssignmentTarget::AssignmentTargetIdentifier(id) = &inner.left else {
        return None;
    };
    let is_empty_lit = match strip_parens(&inner.right) {
        Expression::ArrayExpression(arr) => arr.elements.is_empty(),
        Expression::ObjectExpression(obj) => obj.properties.is_empty(),
        _ => false,
    };
    if !is_empty_lit {
        return None;
    }
    let name = id.name.as_str();
    let init_text = crate::util::slice(source, inner.right.span()).trim();
    let key_text = crate::util::slice(source, m.expression.span()).trim();
    let raw_rhs = crate::util::slice(source, assign.right.span()).trim();
    let rhs_text = if matches!(
        strip_parens(&assign.right),
        Expression::SequenceExpression(_)
    ) && !matches!(&assign.right, Expression::ParenthesizedExpression(_))
    {
        format!("({raw_rhs})")
    } else {
        raw_rhs.to_owned()
    };
    Some((
        format!("{name} = {init_text}"),
        format!("{name}[{key_text}] = {rhs_text}"),
    ))
}

fn is_string_literal(expr: &Expression<'_>) -> bool {
    match strip_parens(expr) {
        Expression::StringLiteral(_) => true,
        Expression::TemplateLiteral(t) => t.expressions.is_empty(),
        _ => false,
    }
}

fn is_simple_init(expr: &Expression<'_>) -> bool {
    match strip_parens(expr) {
        Expression::Identifier(_)
        | Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_)
        | Expression::BigIntLiteral(_)
        | Expression::RegExpLiteral(_)
        | Expression::FunctionExpression(_)
        | Expression::ArrowFunctionExpression(_) => true,
        Expression::StaticMemberExpression(m) => is_simple_init(&m.object),
        Expression::UnaryExpression(u) => {
            u.operator != UnaryOperator::Delete && is_simple_init(&u.argument)
        }
        Expression::BinaryExpression(b) => is_simple_init(&b.left) && is_simple_init(&b.right),
        _ => false,
    }
}

fn should_wrap_else(alt: &Statement<'_>) -> bool {
    match alt {
        Statement::IfStatement(inner) => is_sequence_expr(&inner.test),
        _ => true,
    }
}

fn is_expandable_single_stmt(stmt: &Statement<'_>) -> bool {
    match stmt {
        Statement::ExpressionStatement(expr_stmt) => match strip_parens(&expr_stmt.expression) {
            Expression::SequenceExpression(seq) => seq.expressions.len() >= 2,
            Expression::LogicalExpression(log) => matches!(
                log.operator,
                LogicalOperator::And | LogicalOperator::Or | LogicalOperator::Coalesce
            ),
            Expression::ConditionalExpression(_) => true,
            _ => false,
        },
        Statement::ReturnStatement(ret) => {
            ret.argument
                .as_ref()
                .is_some_and(|arg| match strip_parens(arg) {
                    Expression::SequenceExpression(seq) => seq.expressions.len() >= 2,
                    Expression::ConditionalExpression(cond) => {
                        is_sequence_expr(&cond.consequent) || is_sequence_expr(&cond.alternate)
                    }
                    _ => false,
                })
        }
        Statement::ThrowStatement(t) => is_sequence_expr(&t.argument),
        Statement::IfStatement(if_stmt) => is_sequence_expr(&if_stmt.test),
        Statement::SwitchStatement(sw) => is_sequence_expr(&sw.discriminant),
        _ => false,
    }
}

fn flip_comparison_operator(operator: BinaryOperator) -> Option<&'static str> {
    match operator {
        BinaryOperator::LessThan => Some(">"),
        BinaryOperator::GreaterThan => Some("<"),
        BinaryOperator::LessEqualThan => Some(">="),
        BinaryOperator::GreaterEqualThan => Some("<="),
        BinaryOperator::Equality
        | BinaryOperator::StrictEquality
        | BinaryOperator::Inequality
        | BinaryOperator::StrictInequality => Some(match operator {
            BinaryOperator::Equality => "==",
            BinaryOperator::StrictEquality => "===",
            BinaryOperator::Inequality => "!=",
            BinaryOperator::StrictInequality => "!==",
            _ => unreachable!(),
        }),
        _ => None,
    }
}

fn starts_ambiguous_stmt(text: &str) -> bool {
    text.starts_with('{')
        || text.starts_with("function")
        || text.starts_with("class")
        || text.starts_with("async function")
}
