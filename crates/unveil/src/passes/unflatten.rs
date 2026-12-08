//! Control-flow unflattening and opaque-predicate recovery.
//!
//! Flattened functions look like:
//!
//! ```js
//! function f(a) {
//!   var s = "3|1|2|0|4".split("|");
//!   var i = 0;
//!   while (true) {
//!     switch (s[i++]) {
//!       case "0": a += 1; break;
//!       case "1": a *= 2; break;
//!     }
//!   }
//! }
//! ```
//!
//! Unflattening is only sound when the dispatcher is local, the order is a
//! literal, and the state variable is not observed. Anything else must be
//! reported rather than guessed.
//!
//! This module is a seam: the pipeline calls [`run`] after propagation.

use std::collections::{BTreeMap, BTreeSet};

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::{Semantic, SymbolId};
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::{AssignmentOperator, BinaryOperator, UnaryOperator, UpdateOperator};
use oxc_syntax::scope::ScopeFlags;

use crate::edits::Edit;
use crate::transform::{Issue, Stats};
use prism::SyntaxUnit;

/// Recovers straightforward switch-dispatcher functions.
///
/// A loop is recognized when its body holds a single `switch (order[index++])`
/// (or `order[index]` plus a standalone `index++`) and the loop test is either
/// `index < order.length` or `true`. The dispatcher and index must be `var`/`let`
/// declarations in the same statement list, the dispatcher order must be a
/// literal, and every element must appear in exactly one case. When those hold,
/// the whole `while` statement is replaced by the case bodies in dispatch order.
/// A recognized loop that fails a guard is reported and left untouched.
pub fn run(
    unit: &SyntaxUnit<'_, '_>,
    edits: &mut Vec<Edit>,
    stats: &mut Stats,
    issues: &mut Vec<Issue>,
) {
    let mut scan = ScopeScan {
        source: unit.source,
        semantic: unit.semantic,
        edits,
        stats,
        issues,
    };
    scan.visit_program(unit.program);
}

/// Analyses each statement list once, in source order.
struct ScopeScan<'a, 'b, 'ast> {
    source: &'a str,
    semantic: &'a Semantic<'ast>,
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
    issues: &'b mut Vec<Issue>,
}

impl<'a> Visit<'a> for ScopeScan<'_, '_, '_> {
    fn visit_program(&mut self, program: &Program<'a>) {
        let source = self.source;
        let edits = &mut *self.edits;
        let stats = &mut *self.stats;
        let issues = &mut *self.issues;
        analyze_scope(source, &program.body, edits, stats, issues);
        unroll_closure_array_trampolines(source, self.semantic, &program.body, edits, stats);
        walk::walk_program(self, program);
    }

    fn visit_function_body(&mut self, body: &FunctionBody<'a>) {
        let source = self.source;
        let edits = &mut *self.edits;
        let stats = &mut *self.stats;
        let issues = &mut *self.issues;
        analyze_scope(source, &body.statements, edits, stats, issues);
        unroll_closure_array_trampolines(source, self.semantic, &body.statements, edits, stats);
        walk::walk_function_body(self, body);
    }

    fn visit_block_statement(&mut self, block: &BlockStatement<'a>) {
        let source = self.source;
        let edits = &mut *self.edits;
        let stats = &mut *self.stats;
        let issues = &mut *self.issues;
        analyze_scope(source, &block.body, edits, stats, issues);
        unroll_closure_array_trampolines(source, self.semantic, &block.body, edits, stats);
        walk::walk_block_statement(self, block);
    }
}

/// One entry in a literal dispatch order.
///
/// A string `"1"` and a numeric `1` are different switch cases, so the tag
/// keeps them distinct even after canonicalising numeric literals.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum OrderKey {
    Str(String),
    Num(String),
}

/// What a local declaration contributes to dispatcher recovery.
struct Declaration {
    kind: VariableDeclarationKind,
    /// The literal dispatch order, when the initializer parses as one.
    order: Option<Vec<OrderKey>>,
    /// `true` when the initializer is the numeric literal `0`.
    zero: bool,
    statement: Span,
    /// Every binding introduced by the declaration statement.
    names: Vec<String>,
    /// `true` when every declarator uses a plain identifier binding.
    all_simple: bool,
}

fn analyze_scope<'s, 'a>(
    source: &str,
    statements: &'s [Statement<'a>],
    edits: &mut Vec<Edit>,
    stats: &mut Stats,
    issues: &mut Vec<Issue>,
) {
    if statements.len() < 2
        || !statements
            .iter()
            .any(|statement| matches!(statement, Statement::WhileStatement(_)))
    {
        return;
    }

    let mut usage = UsageScan::default();
    for statement in statements {
        usage.visit_statement(statement);
    }

    let mut declarations: BTreeMap<String, Declaration> = BTreeMap::new();
    for statement in statements {
        if let Statement::VariableDeclaration(declaration) = statement {
            let mut names = Vec::new();
            let mut all_simple = true;
            for declarator in &declaration.declarations {
                if let BindingPattern::BindingIdentifier(identifier) = &declarator.id {
                    names.push(identifier.name.as_str().to_owned());
                } else {
                    all_simple = false;
                }
            }
            for declarator in &declaration.declarations {
                let BindingPattern::BindingIdentifier(identifier) = &declarator.id else {
                    continue;
                };
                let order = declarator.init.as_ref().and_then(literal_order);
                let zero = matches!(
                    declarator.init.as_ref().map(|init| unparen(init)),
                    Some(Expression::NumericLiteral(literal)) if literal.value == 0.0
                );
                declarations.insert(
                    identifier.name.as_str().to_owned(),
                    Declaration {
                        kind: declaration.kind,
                        order,
                        zero,
                        statement: statement.span(),
                        names: names.clone(),
                        all_simple,
                    },
                );
            }
        }
        if let Statement::WhileStatement(looped) = statement {
            recover(source, looped, &declarations, &usage, edits, stats, issues);
        }
    }
}

/// Finds the dispatcher names and the switch of a candidate loop.
struct Shape<'a, 'b> {
    order: &'b str,
    index: &'b str,
    switch: &'b SwitchStatement<'a>,
    block: &'b BlockStatement<'a>,
    /// `true` when the discriminant itself performs `index++`.
    inline: bool,
}

fn shape<'a, 'b>(looped: &'b WhileStatement<'a>) -> Option<Shape<'a, 'b>> {
    let Statement::BlockStatement(block) = &looped.body else {
        return None;
    };
    let mut found: Option<&'b SwitchStatement<'a>> = None;
    for statement in &block.body {
        let Statement::SwitchStatement(candidate) = statement else {
            continue;
        };
        if found.is_some() {
            // Two switches in one loop body is not the shape we recover.
            return None;
        }
        found = Some(candidate);
    }
    let switch = found?;

    let Expression::ComputedMemberExpression(member) = &switch.discriminant else {
        return None;
    };
    if member.optional {
        return None;
    }
    let Expression::Identifier(object) = unparen(&member.object) else {
        return None;
    };
    let (index, inline) = match unparen(&member.expression) {
        Expression::UpdateExpression(update)
            if update.operator == UpdateOperator::Increment && !update.prefix =>
        {
            let SimpleAssignmentTarget::AssignmentTargetIdentifier(target) = &update.argument
            else {
                return None;
            };
            (target.name.as_str(), true)
        }
        Expression::Identifier(target) => (target.name.as_str(), false),
        _ => return None,
    };

    Some(Shape {
        order: object.name.as_str(),
        index,
        switch,
        block,
        inline,
    })
}

fn recover<'a>(
    source: &str,
    looped: &WhileStatement<'a>,
    declarations: &BTreeMap<String, Declaration>,
    usage: &UsageScan,
    edits: &mut Vec<Edit>,
    stats: &mut Stats,
    issues: &mut Vec<Issue>,
) {
    let Some(shape) = shape(looped) else {
        return;
    };
    let (Some(order_decl), Some(index_decl)) =
        (declarations.get(shape.order), declarations.get(shape.index))
    else {
        // No local declaration of the dispatcher: an ordinary switch loop.
        return;
    };

    let span = looped.span;
    match plan(source, looped, &shape, order_decl, index_decl, usage) {
        Ok(plan) => {
            edits.push(
                Edit::new(span.start, span.end, plan.replacement)
                    .with_reason(crate::edits::EditReason::CffScaffold),
            );
            for deletion in plan.deletions {
                edits.push(
                    Edit::new(deletion.start, deletion.end, "")
                        .with_reason(crate::edits::EditReason::CffScaffold),
                );
            }
            stats.unflattened += 1;
        }
        Err(detail) => issues.push(Issue::new("unflatten", detail, span.start, span.end)),
    }
}

struct Plan {
    replacement: String,
    deletions: Vec<Span>,
}

fn plan<'a, 'b>(
    source: &str,
    looped: &WhileStatement<'a>,
    shape: &Shape<'a, 'b>,
    order_decl: &Declaration,
    index_decl: &Declaration,
    usage: &UsageScan,
) -> Result<Plan, String> {
    if shape.order == shape.index {
        return Err("dispatcher and index are the same binding".to_owned());
    }
    if !matches!(
        order_decl.kind,
        VariableDeclarationKind::Var
            | VariableDeclarationKind::Let
            | VariableDeclarationKind::Const
    ) {
        return Err("dispatcher is not a `var`, `let`, or `const` declaration".to_owned());
    }
    if !matches!(
        index_decl.kind,
        VariableDeclarationKind::Var | VariableDeclarationKind::Let
    ) {
        return Err("index is not a `var` or `let` declaration".to_owned());
    }
    let Some(values) = order_decl.order.clone() else {
        return Err("dispatcher order is not a literal".to_owned());
    };
    if values.is_empty() {
        return Err("dispatcher order is empty".to_owned());
    }
    let mut unique = values.clone();
    unique.sort_unstable();
    unique.dedup();
    if unique.len() != values.len() {
        return Err("dispatcher order repeats an entry".to_owned());
    }
    if !index_decl.zero {
        return Err("index does not start at 0".to_owned());
    }

    let test = unparen(&looped.test);
    let infinite = matches!(test, Expression::BooleanLiteral(literal) if literal.value);
    if !infinite {
        let expected = match test {
            Expression::BinaryExpression(binary) => {
                binary.operator == BinaryOperator::LessThan
                    && matches!(
                        unparen(&binary.left),
                        Expression::Identifier(identifier)
                            if identifier.name.as_str() == shape.index
                    )
                    && matches!(
                        unparen(&binary.right),
                        Expression::StaticMemberExpression(member)
                            if !member.optional
                                && member.property.name.as_str() == "length"
                                && matches!(
                                    unparen(&member.object),
                                    Expression::Identifier(identifier)
                                        if identifier.name.as_str() == shape.order
                                )
                    )
            }
            _ => false,
        };
        if !expected {
            return Err("loop test is not `index < order.length`".to_owned());
        }
    }

    // The switch may be followed by one standalone `index++` and, for a
    // `while (true)` loop, one terminating `break`.
    let mut switch_at = None;
    let mut increment: Option<Span> = None;
    let mut loop_break: Option<Span> = None;
    let mut after_break = false;
    for (position, statement) in shape.block.body.iter().enumerate() {
        if let Statement::SwitchStatement(candidate) = statement {
            if candidate.span == shape.switch.span {
                switch_at = Some(position);
                continue;
            }
            return Err("loop body contains another switch".to_owned());
        }
        if matches!(statement, Statement::EmptyStatement(_)) {
            continue;
        }
        if switch_at.is_none() {
            return Err("loop body has a statement before the dispatcher switch".to_owned());
        }
        if loop_break.is_some() {
            after_break = true;
        }
        match statement {
            Statement::ExpressionStatement(statement)
                if is_index_increment(&statement.expression, shape.index) =>
            {
                if increment.is_some() {
                    return Err("index is incremented more than once".to_owned());
                }
                increment = Some(statement.span);
            }
            Statement::BreakStatement(statement) if statement.label.is_none() => {
                if loop_break.is_some() {
                    return Err("loop body has more than one terminating break".to_owned());
                }
                loop_break = Some(statement.span);
            }
            _ => return Err("loop body has an unexpected statement".to_owned()),
        }
    }
    if switch_at.is_none() {
        return Err("loop body has no dispatcher switch".to_owned());
    }
    if after_break {
        return Err("loop body has a statement after its terminating break".to_owned());
    }
    if shape.inline {
        if increment.is_some() {
            return Err("index is incremented twice".to_owned());
        }
    } else if increment.is_none() {
        return Err("index is never incremented in the loop".to_owned());
    }
    if loop_break.is_some() && !infinite {
        return Err("loop ends with an unconditional break".to_owned());
    }

    // The dispatcher and index may only be read in the test and discriminant,
    // and the index may only be written by its increment.
    let discrim = shape.switch.discriminant.span();
    let mut allowed = vec![looped.test.span(), discrim];
    if let Some(span) = increment {
        allowed.push(span);
    }
    let is_allowed = |span: Span| {
        allowed
            .iter()
            .any(|allowed| allowed.start <= span.start && span.end <= allowed.end)
    };
    for name in [shape.order, shape.index] {
        if let Some(reads) = usage.reads.get(name) {
            for &read in reads {
                if !is_allowed(read) {
                    return Err(format!(
                        "`{name}` is used outside the dispatcher test and discriminant"
                    ));
                }
            }
        }
    }
    if usage
        .writes
        .get(shape.order)
        .is_some_and(|writes| !writes.is_empty())
    {
        return Err("dispatcher is reassigned".to_owned());
    }
    if let Some(writes) = usage.writes.get(shape.index) {
        for &write in writes {
            if !is_allowed(write) {
                return Err("index is assigned outside its increment".to_owned());
            }
        }
    }

    let mut guard = GuardScan::default();
    guard.visit_statement(&looped.body);
    if let Some(problem) = guard.problem {
        return Err(problem.to_owned());
    }

    let mut bodies: BTreeMap<OrderKey, Vec<Span>> = BTreeMap::new();
    let mut allowed_breaks: Vec<Span> = Vec::new();
    if let Some(span) = loop_break {
        allowed_breaks.push(span);
    }
    for case in &shape.switch.cases {
        let Some(test) = &case.test else {
            if !case.consequent.is_empty() {
                return Err("switch has a `default` case with statements".to_owned());
            }
            continue;
        };
        let value = match test {
            Expression::StringLiteral(label) => {
                let Some(value) = label.value.as_str() else {
                    return Err("switch case label is not valid UTF-8".to_owned());
                };
                OrderKey::Str(value.to_owned())
            }
            Expression::NumericLiteral(label) => {
                OrderKey::Num(crate::util::format_number(label.value))
            }
            _ => return Err("switch case label is not a string or numeric literal".to_owned()),
        };
        let mut kept: Vec<&Statement<'a>> = case.consequent.iter().collect();
        loop {
            match kept.last().copied() {
                Some(Statement::EmptyStatement(_)) => {
                    kept.pop();
                }
                Some(Statement::BreakStatement(statement)) if statement.label.is_none() => {
                    allowed_breaks.push(statement.span);
                    kept.pop();
                }
                _ => break,
            }
        }
        let kept: Vec<Span> = kept.into_iter().map(GetSpan::span).collect();
        if bodies.insert(value.clone(), kept).is_some() {
            return Err(format!("switch repeats case {value:?}"));
        }
    }
    if bodies.len() != values.len() {
        return Err("switch cases do not match the dispatcher order".to_owned());
    }
    for value in &values {
        if !bodies.contains_key(value) {
            return Err(format!("switch is missing case {value:?}"));
        }
    }

    let mut breaks = BreakScan::default();
    breaks.visit_statement(&looped.body);
    for span in breaks.spans {
        let known = allowed_breaks
            .iter()
            .any(|allowed| allowed.start == span.start && allowed.end == span.end);
        if !known {
            return Err("loop body contains a `break` that is not a case terminator".to_owned());
        }
    }
    if infinite && allowed_breaks.is_empty() {
        return Err("`while (true)` dispatcher has no `break`".to_owned());
    }

    let mut deletions = Vec::new();
    for declaration in [order_decl, index_decl] {
        if declaration.all_simple
            && declaration
                .names
                .iter()
                .all(|name| name.as_str() == shape.order || name.as_str() == shape.index)
        {
            deletions.push(crate::util::full_line(source, declaration.statement));
        }
    }
    deletions.sort_by_key(|span| (span.start, span.end));
    deletions.dedup_by_key(|span| (span.start, span.end));

    let indent = line_indent(source, looped.span.start);
    let mut rendered = Vec::new();
    for value in &values {
        for &span in bodies.get(value).map(Vec::as_slice).unwrap_or_default() {
            let text = crate::util::slice(source, span);
            if !text.trim().is_empty() {
                rendered.push(text.trim_end());
            }
        }
    }
    let separator = format!("\n{indent}");
    Ok(Plan {
        replacement: rendered.join(&separator),
        deletions,
    })
}

fn is_index_increment(expression: &Expression<'_>, index: &str) -> bool {
    let Expression::UpdateExpression(update) = unparen(expression) else {
        return false;
    };
    update.operator == UpdateOperator::Increment
        && matches!(
            &update.argument,
            SimpleAssignmentTarget::AssignmentTargetIdentifier(target)
                if target.name.as_str() == index
        )
}

/// Reads a literal dispatch order from a string or numeric array, or from a
/// string split.
fn literal_order(expression: &Expression<'_>) -> Option<Vec<OrderKey>> {
    match unparen(expression) {
        Expression::ArrayExpression(array) => {
            let mut values = Vec::new();
            for element in &array.elements {
                match element {
                    ArrayExpressionElement::StringLiteral(literal) => {
                        values.push(OrderKey::Str(literal.value.as_str()?.to_owned()));
                    }
                    ArrayExpressionElement::NumericLiteral(literal) => {
                        values.push(OrderKey::Num(crate::util::format_number(literal.value)));
                    }
                    _ => return None,
                }
            }
            (!values.is_empty()).then_some(values)
        }
        Expression::CallExpression(call) => {
            let Expression::StaticMemberExpression(member) = unparen(&call.callee) else {
                return None;
            };
            if member.optional
                || member.property.name.as_str() != "split"
                || call.arguments.len() != 1
            {
                return None;
            }
            let Expression::StringLiteral(receiver) = unparen(&member.object) else {
                return None;
            };
            let Argument::StringLiteral(separator) = &call.arguments[0] else {
                return None;
            };
            let receiver = receiver.value.as_str()?;
            let separator = separator.value.as_str()?;
            if separator.is_empty() {
                return None;
            }
            Some(
                receiver
                    .split(separator)
                    .map(|value| OrderKey::Str(value.to_owned()))
                    .collect(),
            )
        }
        _ => None,
    }
}

/// Identifier reads and writes for every name in one statement list.
#[derive(Default)]
struct UsageScan {
    reads: BTreeMap<String, Vec<Span>>,
    writes: BTreeMap<String, Vec<Span>>,
}

impl<'a> Visit<'a> for UsageScan {
    fn visit_identifier_reference(&mut self, identifier: &IdentifierReference<'a>) {
        self.reads
            .entry(identifier.name.as_str().to_owned())
            .or_default()
            .push(identifier.span);
    }

    fn visit_assignment_expression(&mut self, assignment: &AssignmentExpression<'a>) {
        if let AssignmentTarget::AssignmentTargetIdentifier(target) = &assignment.left {
            self.writes
                .entry(target.name.as_str().to_owned())
                .or_default()
                .push(target.span);
        }
        walk::walk_assignment_expression(self, assignment);
    }

    fn visit_update_expression(&mut self, update: &UpdateExpression<'a>) {
        if let SimpleAssignmentTarget::AssignmentTargetIdentifier(target) = &update.argument {
            self.writes
                .entry(target.name.as_str().to_owned())
                .or_default()
                .push(update.span);
        }
        walk::walk_update_expression(self, update);
    }
}

/// Rejects control flow that would not survive straight-line extraction.
#[derive(Default)]
struct GuardScan {
    problem: Option<&'static str>,
    loop_depth: u32,
}

impl<'a> Visit<'a> for GuardScan {
    fn visit_function(&mut self, _function: &Function<'a>, _flags: oxc_syntax::scope::ScopeFlags) {}

    fn visit_arrow_function_expression(&mut self, _arrow: &ArrowFunctionExpression<'a>) {}

    fn visit_for_statement(&mut self, stmt: &ForStatement<'a>) {
        self.loop_depth += 1;
        walk::walk_for_statement(self, stmt);
        self.loop_depth -= 1;
    }

    fn visit_for_in_statement(&mut self, stmt: &ForInStatement<'a>) {
        self.loop_depth += 1;
        walk::walk_for_in_statement(self, stmt);
        self.loop_depth -= 1;
    }

    fn visit_for_of_statement(&mut self, stmt: &ForOfStatement<'a>) {
        self.loop_depth += 1;
        walk::walk_for_of_statement(self, stmt);
        self.loop_depth -= 1;
    }

    fn visit_while_statement(&mut self, stmt: &WhileStatement<'a>) {
        self.loop_depth += 1;
        walk::walk_while_statement(self, stmt);
        self.loop_depth -= 1;
    }

    fn visit_do_while_statement(&mut self, stmt: &DoWhileStatement<'a>) {
        self.loop_depth += 1;
        walk::walk_do_while_statement(self, stmt);
        self.loop_depth -= 1;
    }

    fn visit_continue_statement(&mut self, statement: &ContinueStatement<'a>) {
        if self.loop_depth == 0 || statement.label.is_some() {
            self.problem.get_or_insert("loop body contains `continue`");
        }
        walk::walk_continue_statement(self, statement);
    }

    fn visit_break_statement(&mut self, statement: &BreakStatement<'a>) {
        if statement.label.is_some() {
            self.problem
                .get_or_insert("loop body contains a labeled break");
        }
        walk::walk_break_statement(self, statement);
    }
}

/// Collects every plain `break` belonging to the outer switch (not nested loops/switches/functions).
#[derive(Default)]
struct BreakScan {
    spans: Vec<Span>,
}

impl<'a> Visit<'a> for BreakScan {
    fn visit_function(&mut self, _function: &Function<'a>, _flags: oxc_syntax::scope::ScopeFlags) {}

    fn visit_arrow_function_expression(&mut self, _arrow: &ArrowFunctionExpression<'a>) {}

    fn visit_for_statement(&mut self, _stmt: &ForStatement<'a>) {}

    fn visit_for_in_statement(&mut self, _stmt: &ForInStatement<'a>) {}

    fn visit_for_of_statement(&mut self, _stmt: &ForOfStatement<'a>) {}

    fn visit_while_statement(&mut self, _stmt: &WhileStatement<'a>) {}

    fn visit_do_while_statement(&mut self, _stmt: &DoWhileStatement<'a>) {}

    fn visit_switch_statement(&mut self, _stmt: &SwitchStatement<'a>) {}

    fn visit_break_statement(&mut self, statement: &BreakStatement<'a>) {
        if statement.label.is_none() {
            self.spans.push(statement.span);
        }
    }
}

fn unparen<'e, 'a>(mut expression: &'e Expression<'a>) -> &'e Expression<'a> {
    while let Expression::ParenthesizedExpression(paren) = expression {
        expression = &paren.expression;
    }
    expression
}

/// Indentation of the line a node starts on, used to lay out case bodies.
fn line_indent(source: &str, position: u32) -> &str {
    let start = position as usize;
    let line_start = source[..start].rfind('\n').map_or(0, |index| index + 1);
    let prefix = &source[line_start..start];
    if prefix.trim().is_empty() { prefix } else { "" }
}

const MAX_TRAMPOLINE_STEPS: usize = 32;

fn span_contains(outer: Span, inner: Span) -> bool {
    inner.start >= outer.start && inner.end <= outer.end
}

fn parse_int_lit(expr: &Expression<'_>) -> Option<i64> {
    match unparen(expr) {
        Expression::NumericLiteral(n)
            if n.value.is_finite() && n.value.fract() == 0.0 && n.value.abs() < 1_000_000.0 =>
        {
            Some(n.value as i64)
        }
        Expression::UnaryExpression(u) if u.operator == UnaryOperator::UnaryNegation => {
            parse_int_lit(&u.argument).map(|v| -v)
        }
        Expression::UnaryExpression(u) if u.operator == UnaryOperator::UnaryPlus => {
            parse_int_lit(&u.argument)
        }
        _ => None,
    }
}

fn match_trampoline_test<'a>(test: &'a Expression<'a>) -> Option<(&'a str, i64)> {
    let Expression::BinaryExpression(bin) = unparen(test) else {
        return None;
    };
    if !matches!(
        bin.operator,
        BinaryOperator::StrictInequality | BinaryOperator::Inequality
    ) {
        return None;
    }
    match (unparen(&bin.left), unparen(&bin.right)) {
        (Expression::Identifier(id), rhs) => parse_int_lit(rhs).map(|v| (id.name.as_str(), v)),
        (lhs, Expression::Identifier(id)) => parse_int_lit(lhs).map(|v| (id.name.as_str(), v)),
        _ => None,
    }
}

fn match_trampoline_body<'a>(stmt: &'a Statement<'a>) -> Option<(&'a str, &'a str, bool)> {
    let expr = match stmt {
        Statement::ExpressionStatement(e) => unparen(&e.expression),
        Statement::BlockStatement(b) if b.body.len() == 1 => {
            let Statement::ExpressionStatement(e) = &b.body[0] else {
                return None;
            };
            unparen(&e.expression)
        }
        _ => return None,
    };
    let (call_expr, assigns_state) = match expr {
        Expression::CallExpression(call) => (call, None),
        Expression::AssignmentExpression(assign)
            if assign.operator == AssignmentOperator::Assign
                && let AssignmentTarget::AssignmentTargetIdentifier(lhs) = &assign.left
                && let Expression::CallExpression(call) = unparen(&assign.right) =>
        {
            (call, Some(lhs.name.as_str()))
        }
        _ => return None,
    };
    if call_expr.optional || !call_expr.arguments.is_empty() {
        return None;
    }
    let Expression::ComputedMemberExpression(mem) = unparen(&call_expr.callee) else {
        return None;
    };
    let Expression::Identifier(arr) = unparen(&mem.object) else {
        return None;
    };
    let Expression::Identifier(idx) = unparen(&mem.expression) else {
        return None;
    };
    if let Some(target_name) = assigns_state
        && target_name != idx.name.as_str()
    {
        return None;
    }
    Some((
        arr.name.as_str(),
        idx.name.as_str(),
        assigns_state.is_some(),
    ))
}

struct TrampolineClosure<'a> {
    body_stmts: &'a [Statement<'a>],
    next_state: i64,
}

struct ClosureSafetyCheck<'s, 'ast> {
    semantic: &'s Semantic<'ast>,
    arr_sym: SymbolId,
    state_sym: SymbolId,
    safe: bool,
}

impl<'a> Visit<'a> for ClosureSafetyCheck<'_, '_> {
    fn visit_function(&mut self, _: &Function<'a>, _: ScopeFlags) {}
    fn visit_arrow_function_expression(&mut self, _: &ArrowFunctionExpression<'a>) {}
    fn visit_this_expression(&mut self, _: &ThisExpression) {
        self.safe = false;
    }
    fn visit_return_statement(&mut self, _: &ReturnStatement<'a>) {
        self.safe = false;
    }
    fn visit_break_statement(&mut self, _: &BreakStatement<'a>) {
        self.safe = false;
    }
    fn visit_continue_statement(&mut self, _: &ContinueStatement<'a>) {
        self.safe = false;
    }
    fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
        if id.name.as_str() == "arguments" {
            self.safe = false;
            return;
        }
        if let Some(ref_id) = id.reference_id.get()
            && let Some(sym) = self.semantic.scoping().get_reference(ref_id).symbol_id()
            && (sym == self.arr_sym || sym == self.state_sym)
        {
            self.safe = false;
        }
    }
    fn visit_variable_declaration(&mut self, decl: &VariableDeclaration<'a>) {
        if !matches!(decl.kind, VariableDeclarationKind::Var) {
            self.safe = false;
            return;
        }
        walk::walk_variable_declaration(self, decl);
    }
}

fn parse_trampoline_arm<'a>(
    expr: &'a Expression<'a>,
    arr_name: &str,
    state_sym: SymbolId,
    arr_sym: SymbolId,
    assigns_state: bool,
    semantic: &Semantic<'_>,
) -> Option<(i64, TrampolineClosure<'a>)> {
    let Expression::AssignmentExpression(assign) = unparen(expr) else {
        return None;
    };
    if assign.operator != AssignmentOperator::Assign {
        return None;
    }
    let AssignmentTarget::StaticMemberExpression(_) = &assign.left else {
        if let AssignmentTarget::ComputedMemberExpression(mem) = &assign.left
            && !mem.optional
            && let Expression::Identifier(arr_id) = unparen(&mem.object)
            && arr_id.name.as_str() == arr_name
            && let Some(key) = parse_int_lit(&mem.expression)
        {
            let body: &'a FunctionBody<'a> = match unparen(&assign.right) {
                Expression::FunctionExpression(f)
                    if !f.r#async
                        && !f.generator
                        && f.params.items.is_empty()
                        && f.params.rest.is_none() =>
                {
                    f.body.as_deref()?
                }
                Expression::ArrowFunctionExpression(a)
                    if !a.r#async
                        && a.params.items.is_empty()
                        && a.params.rest.is_none()
                        && let ArrowFunctionBody::FunctionBody(b) = &a.body =>
                {
                    b
                }
                _ => return None,
            };
            let last = body.statements.last()?;
            let next_state = if assigns_state {
                let Statement::ReturnStatement(ret) = last else {
                    return None;
                };
                parse_int_lit(ret.argument.as_ref()?)?
            } else {
                let Statement::ExpressionStatement(es) = last else {
                    return None;
                };
                let Expression::AssignmentExpression(sa) = unparen(&es.expression) else {
                    return None;
                };
                if sa.operator != AssignmentOperator::Assign {
                    return None;
                }
                let AssignmentTarget::AssignmentTargetIdentifier(sid) = &sa.left else {
                    return None;
                };
                let ssym = sid
                    .reference_id
                    .get()
                    .and_then(|r| semantic.scoping().get_reference(r).symbol_id())?;
                if ssym != state_sym {
                    return None;
                }
                parse_int_lit(&sa.right)?
            };
            let prefix = &body.statements[..body.statements.len() - 1];
            let mut check = ClosureSafetyCheck {
                semantic,
                arr_sym,
                state_sym,
                safe: true,
            };
            for st in prefix {
                check.visit_statement(st);
                if !check.safe {
                    return None;
                }
            }
            return Some((
                key,
                TrampolineClosure {
                    body_stmts: prefix,
                    next_state,
                },
            ));
        }
        return None;
    };
    None
}

fn unroll_closure_array_trampolines(
    source: &str,
    semantic: &Semantic<'_>,
    stmts: &[Statement<'_>],
    edits: &mut Vec<Edit>,
    stats: &mut Stats,
) {
    if stmts.len() < 3
        || !stmts
            .iter()
            .any(|s| matches!(s, Statement::ForStatement(_)))
    {
        return;
    }
    let mut empty_arrays: BTreeMap<String, (SymbolId, Span)> = BTreeMap::new();
    let mut init_states: BTreeMap<String, (SymbolId, i64, Span)> = BTreeMap::new();
    for st in stmts {
        if let Statement::VariableDeclaration(decl) = st
            && decl.declarations.len() == 1
            && let d = &decl.declarations[0]
            && let BindingPattern::BindingIdentifier(id) = &d.id
            && let Some(sym) = id.symbol_id.get()
            && let Some(init) = &d.init
        {
            match unparen(init) {
                Expression::ArrayExpression(arr) if arr.elements.is_empty() => {
                    empty_arrays.insert(id.name.as_str().to_owned(), (sym, st.span()));
                }
                _ => {
                    if let Some(start_val) = parse_int_lit(init) {
                        init_states
                            .insert(id.name.as_str().to_owned(), (sym, start_val, st.span()));
                    }
                }
            }
        }
    }
    if empty_arrays.is_empty() || init_states.is_empty() {
        return;
    }

    for st in stmts {
        let Statement::ForStatement(for_stmt) = st else {
            continue;
        };
        if for_stmt.update.is_some() {
            continue;
        }
        let prior = crate::edits::merge_spans(edits);
        if crate::edits::overlaps_any(&prior, for_stmt.span) {
            continue;
        }
        let Some((test_name, end_state)) = match_trampoline_test(match &for_stmt.test {
            Some(t) => t,
            None => continue,
        }) else {
            continue;
        };
        let Some((arr_name, body_state_name, assigns_state)) =
            match_trampoline_body(&for_stmt.body)
        else {
            continue;
        };
        if body_state_name != test_name {
            continue;
        }
        let Some(&(arr_sym, arr_decl_span)) = empty_arrays.get(arr_name) else {
            continue;
        };
        let Some(&(state_sym, start_state, state_decl_span)) = init_states.get(test_name) else {
            continue;
        };
        if arr_decl_span.end > for_stmt.span.start || state_decl_span.end > for_stmt.span.start {
            continue;
        }
        if crate::edits::overlaps_any(&prior, arr_decl_span)
            || crate::edits::overlaps_any(&prior, state_decl_span)
        {
            continue;
        }
        let refs_contained = |sym: SymbolId, decl_span: Span| {
            semantic.symbol_references(sym).all(|r| {
                let sp = semantic.nodes().get_node(r.node_id()).kind().span();
                span_contains(decl_span, sp) || span_contains(for_stmt.span, sp)
            })
        };
        if !refs_contained(arr_sym, arr_decl_span) || !refs_contained(state_sym, state_decl_span) {
            continue;
        }

        let Some(init) = &for_stmt.init else {
            continue;
        };
        let init_items: Vec<&Expression<'_>> = match init.as_expression() {
            Some(expr) => match unparen(expr) {
                Expression::SequenceExpression(seq) => seq.expressions.iter().collect(),
                other => vec![other],
            },
            None => continue,
        };
        let mut arms: BTreeMap<i64, TrampolineClosure<'_>> = BTreeMap::new();
        let mut parse_ok = !init_items.is_empty();
        for item in init_items {
            let Some((k, arm)) =
                parse_trampoline_arm(item, arr_name, state_sym, arr_sym, assigns_state, semantic)
            else {
                parse_ok = false;
                break;
            };
            if arms.insert(k, arm).is_some() {
                parse_ok = false;
                break;
            }
        }
        if !parse_ok {
            continue;
        }

        let indent = line_indent(source, for_stmt.span.start);
        let mut chunks: Vec<String> = Vec::new();
        let mut cur = start_state;
        let mut visited: BTreeSet<i64> = BTreeSet::new();
        let mut sim_ok = true;
        while cur != end_state {
            if visited.len() >= MAX_TRAMPOLINE_STEPS || !visited.insert(cur) {
                sim_ok = false;
                break;
            }
            let Some(arm) = arms.get(&cur) else {
                sim_ok = false;
                break;
            };
            for inner_st in arm.body_stmts {
                let raw = crate::util::slice(source, inner_st.span()).trim();
                if !raw.is_empty() {
                    chunks.push(raw.to_owned());
                }
            }
            cur = arm.next_state;
        }
        if !sim_ok {
            continue;
        }

        let replacement = if chunks.is_empty() {
            String::new()
        } else {
            chunks.join(&format!("\n{indent}"))
        };
        edits.push(Edit::new(arr_decl_span.start, arr_decl_span.end, ""));
        edits.push(Edit::new(state_decl_span.start, state_decl_span.end, ""));
        edits.push(Edit::new(
            for_stmt.span.start,
            for_stmt.span.end,
            replacement,
        ));
        stats.unflattened += 1;
    }
}
