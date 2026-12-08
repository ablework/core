//! Dispatcher arm pruning.
//!
//! Obfuscated dispatch functions keep one arm for every opcode the obfuscator
//! knows, but a recovered module only calls a subset of them. The unused arms
//! are dead weight: `J` in a typical bundle is a single nested conditional with
//! more than a hundred branches. Rewriting the function as a switch over the
//! opcodes that are actually passed makes the dispatcher readable and removes
//! code no call can reach.
//!
//! The pass is closed-world and deliberately strict:
//!
//! - every reference to the declaration must be a direct call whose first
//!   argument is a constant, so no value can escape with an unknown opcode;
//! - the selected arm is found by symbolically executing the body with the
//!   first parameter bound to each used opcode, so a test that reads any other
//!   value refuses the rewrite instead of guessing;
//! - only declarations, empty statements, `if`, `switch`, `return`, `break`,
//!   and blocks are modelled; loops, calls in tests, and writes to the opcode
//!   parameter refuse the rewrite.

use std::collections::{BTreeMap, BTreeSet};
use std::slice;

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::{NodeId, Semantic, SymbolId};
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::{BinaryOperator, LogicalOperator, UnaryOperator};

use crate::analysis::purity_expr::*;
use crate::edits::Edit;
use crate::transform::Stats;
use prism::SyntaxUnit;

/// Prunes the arms of every dispatcher whose callers all pass known opcodes.
pub fn run(unit: &SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    if crate::util::observes_bindings(unit.semantic) {
        //low-k
        return;
    }
    let constants = collect_constants(unit.program, unit.semantic);
    let declarations = {
        let mut scan = DeclarationScan {
            declarations: Vec::new(),
        };
        scan.visit_program(unit.program);
        scan.declarations
    };
    if declarations.is_empty() {
        return;
    }
    let candidates: BTreeSet<SymbolId> = declarations
        .iter()
        .map(|declaration| declaration.symbol)
        .collect();
    let mut calls = CallScan {
        semantic: unit.semantic,
        constants: &constants,
        candidates: &candidates,
        usage: BTreeMap::new(),
    };
    calls.visit_program(unit.program);
    // A reference that is not a direct call could pass an opcode the
    // analysis never saw, so the closed-world premise fails. A reference to
    // the dispatcher's own property (`F.k = ...`) is not an escape: it cannot
    // carry an unknown opcode, so it is allowed alongside the call sites.
    let mut self_member_scan = SelfMemberScan {
        semantic: unit.semantic,
        candidates: &candidates,
        nodes: BTreeMap::new(),
    };
    self_member_scan.visit_program(unit.program);
    let self_member_refs = self_member_scan.nodes;
    for declaration in declarations {
        let Some(usage) = calls.usage.get(&declaration.symbol) else {
            continue;
        };
        if usage.dynamic || usage.opcodes.is_empty() {
            continue;
        }
        let allowed_nodes: BTreeSet<NodeId> = usage
            .callee_nodes
            .iter()
            .copied()
            .chain(
                self_member_refs
                    .get(&declaration.symbol)
                    .into_iter()
                    .flatten()
                    .copied(),
            )
            .collect();
        if unit
            .semantic
            .symbol_references(declaration.symbol)
            .any(|reference| !allowed_nodes.contains(&reference.node_id()))
        {
            continue;
        }
        let Some(body) = declaration.function.body.as_deref() else {
            continue;
        };
        let Some(parameter) = opcode_parameter(declaration.function, unit.semantic) else {
            continue;
        };
        let Some(replacement) = plan(
            unit.source,
            unit.semantic,
            &constants,
            parameter,
            &usage.opcodes,
            body,
        ) else {
            continue;
        };
        // A stable round renders the same switch again; leaving the body alone
        // lets the phase loop stop instead of counting a no-op rewrite.
        if crate::util::slice(unit.source, body.span) == replacement {
            continue;
        }
        edits.push(
            Edit::new(body.span.start, body.span.end, replacement)
                .with_reason(crate::edits::EditReason::CffScaffold),
        );
        stats.dispatchers += 1;
    }
}

// ---------------------------------------------------------------------------
// Declarations
// ---------------------------------------------------------------------------

struct Declaration<'a> {
    function: &'a Function<'a>,
    symbol: SymbolId,
}

struct DeclarationScan<'a> {
    declarations: Vec<Declaration<'a>>,
}

impl<'a> Visit<'a> for DeclarationScan<'a> {
    fn visit_function(&mut self, function: &Function<'a>, flags: oxc_syntax::scope::ScopeFlags) {
        if function.r#type == FunctionType::FunctionDeclaration
            && let Some(id) = &function.id
            && let Some(symbol) = id.symbol_id.get()
            && function.body.is_some()
        {
            let function = self.alloc(function);
            self.declarations.push(Declaration { function, symbol });
        }
        walk::walk_function(self, function, flags);
    }
}

/// The first parameter, when it is a plain binding the body cannot reassign.
fn opcode_parameter(function: &Function<'_>, semantic: &Semantic<'_>) -> Option<SymbolId> {
    let parameter = function.params.items.first()?;
    if parameter.initializer.is_some() {
        return None;
    }
    if let Some(rest) = &function.params.rest {
        let BindingPattern::BindingIdentifier(identifier) = &rest.rest.argument else {
            return None;
        };
        let symbol = identifier.symbol_id.get()?;
        if semantic
            .symbol_references(symbol)
            .any(|reference| reference.is_write())
        {
            return None;
        }
    }
    let BindingPattern::BindingIdentifier(identifier) = &parameter.pattern else {
        return None;
    };
    let symbol = identifier.symbol_id.get()?;
    if semantic
        .symbol_references(symbol)
        .any(|reference| reference.is_write())
    {
        return None;
    }
    Some(symbol)
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Constant {
    Undefined,
    Null,
    Bool(bool),
    Num(f64),
    Str(Box<str>),
}

impl Constant {
    fn truthy(&self) -> bool {
        match self {
            Self::Undefined | Self::Null | Self::Bool(false) => false,
            Self::Num(value) => !(*value == 0.0 || value.is_nan()),
            Self::Str(value) => !value.is_empty(),
            Self::Bool(true) => true,
        }
    }

    /// A JavaScript literal for a `case` label.
    fn render(&self) -> Option<String> {
        match self {
            Self::Undefined => Some("void 0".to_owned()),
            Self::Null => Some("null".to_owned()),
            Self::Bool(value) => Some(value.to_string()),
            Self::Num(value) if value.is_finite() => {
                if value.fract() == 0.0 && value.abs() < 1e15 {
                    Some(format!("{}", *value as i64))
                } else {
                    Some(format!("{value}"))
                }
            }
            Self::Num(_) => None,
            Self::Str(value) => serde_json::to_string(value).ok(),
        }
    }

    fn strict_eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Undefined, Self::Undefined) | (Self::Null, Self::Null) => true,
            (Self::Bool(left), Self::Bool(right)) => left == right,
            (Self::Num(left), Self::Num(right)) => left == right,
            (Self::Str(left), Self::Str(right)) => left == right,
            _ => false,
        }
    }
}

/// Resolves bindings whose only write is a primitive initializer.
fn collect_constants<'a>(
    program: &'a Program<'a>,
    semantic: &Semantic<'a>,
) -> BTreeMap<SymbolId, Constant> {
    struct Scan<'a> {
        initializers: BTreeMap<SymbolId, &'a Expression<'a>>,
        duplicate: BTreeSet<SymbolId>,
    }

    impl<'a> Visit<'a> for Scan<'a> {
        fn visit_variable_declarator(&mut self, declarator: &VariableDeclarator<'a>) {
            if let BindingPattern::BindingIdentifier(identifier) = &declarator.id
                && let (Some(symbol), Some(init)) = (identifier.symbol_id.get(), &declarator.init)
            {
                let init = self.alloc(init);
                if self.initializers.insert(symbol, init).is_some() {
                    self.duplicate.insert(symbol);
                }
            }
            walk::walk_variable_declarator(self, declarator);
        }
    }

    let mut scan = Scan {
        initializers: BTreeMap::new(),
        duplicate: BTreeSet::new(),
    };
    scan.visit_program(program);
    let mut constants = BTreeMap::new();
    // A short fixed point resolves `var a = 1, b = a;` without a dependency
    // graph; chains in bundles are shallow.
    for _ in 0..4 {
        let mut changed = false;
        for (symbol, expression) in &scan.initializers {
            if scan.duplicate.contains(symbol) || constants.contains_key(symbol) {
                continue;
            }
            if let Some(value) = resolve(expression, semantic, &constants) {
                constants.insert(*symbol, value);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    constants.retain(|symbol, _| {
        !semantic
            .symbol_references(*symbol)
            .any(|reference| reference.is_write())
    });
    constants
}

/// A tagged template is pure when it applies `String.raw` to a template whose
/// interpolations are pure. No other tag is assumed side-effect-free.
/// An object literal is pure when every property value is pure and no key is
/// computed.
fn resolve(
    expression: &Expression<'_>,
    semantic: &Semantic<'_>,
    constants: &BTreeMap<SymbolId, Constant>,
) -> Option<Constant> {
    match expression {
        Expression::NumericLiteral(literal) if literal.value.is_finite() => {
            Some(Constant::Num(literal.value))
        }
        Expression::StringLiteral(literal) => Some(Constant::Str(literal.value.as_str()?.into())),
        Expression::BooleanLiteral(literal) => Some(Constant::Bool(literal.value)),
        Expression::NullLiteral(_) => Some(Constant::Null),
        Expression::ParenthesizedExpression(paren) => {
            resolve(&paren.expression, semantic, constants)
        }
        Expression::SequenceExpression(sequence) => {
            let mut last = None;
            let mut all_resolve = true;
            for expression in &sequence.expressions {
                match resolve(expression, semantic, constants) {
                    Some(value) => last = Some(value),
                    None => {
                        all_resolve = false;
                        break;
                    }
                }
            }
            if all_resolve {
                return last;
            }
            let last_expression = sequence.expressions.last()?;
            if sequence
                .expressions
                .iter()
                .take(sequence.expressions.len().saturating_sub(1))
                .all(|expression| is_pure(expression))
            {
                return resolve(last_expression, semantic, constants);
            }
            None
        }
        Expression::UnaryExpression(unary) => match unary.operator {
            UnaryOperator::UnaryNegation => match resolve(&unary.argument, semantic, constants)? {
                Constant::Num(value) => Some(Constant::Num(-value)),
                _ => None,
            },
            UnaryOperator::UnaryPlus => match resolve(&unary.argument, semantic, constants)? {
                Constant::Num(value) => Some(Constant::Num(value)),
                _ => None,
            },
            UnaryOperator::Void => (resolve(&unary.argument, semantic, constants).is_some()
                || is_pure(&unary.argument))
            .then_some(Constant::Undefined),
            UnaryOperator::LogicalNot => Some(Constant::Bool(
                !resolve(&unary.argument, semantic, constants)?.truthy(),
            )),
            UnaryOperator::BitwiseNot => match resolve(&unary.argument, semantic, constants)? {
                Constant::Num(value) => {
                    Some(Constant::Num(f64::from(!crate::util::to_int32(value))))
                }
                _ => None,
            },
            UnaryOperator::Typeof => match &unary.argument {
                Expression::Identifier(identifier) if identifier.name == "globalThis" => {
                    Some(Constant::Str("object".into()))
                }
                _ => resolve(&unary.argument, semantic, constants).map(|value| {
                    Constant::Str(
                        match value {
                            Constant::Undefined => "undefined",
                            Constant::Null => "object",
                            Constant::Bool(_) => "boolean",
                            Constant::Num(_) => "number",
                            Constant::Str(_) => "string",
                        }
                        .into(),
                    )
                }),
            },
            _ => None,
        },
        Expression::ConditionalExpression(conditional) => {
            if let Some(test) = resolve(&conditional.test, semantic, constants) {
                if test.truthy() {
                    resolve(&conditional.consequent, semantic, constants)
                } else {
                    resolve(&conditional.alternate, semantic, constants)
                }
            } else if crate::analysis::purity_expr::is_pure(&conditional.test) {
                let consequent = resolve(&conditional.consequent, semantic, constants);
                let alternate = resolve(&conditional.alternate, semantic, constants);
                if consequent.is_some() && consequent == alternate {
                    consequent
                } else {
                    None
                }
            } else {
                None
            }
        }
        Expression::BinaryExpression(binary) => {
            let left = resolve(&binary.left, semantic, constants)?;
            let right = resolve(&binary.right, semantic, constants)?;
            match binary.operator {
                BinaryOperator::BitwiseOR => match (left, right) {
                    (Constant::Num(left), Constant::Num(right)) => Some(Constant::Num(f64::from(
                        crate::util::to_int32(left) | crate::util::to_int32(right),
                    ))),
                    _ => None,
                },
                BinaryOperator::Addition => match (left, right) {
                    (Constant::Num(left), Constant::Num(right)) => {
                        Some(Constant::Num(left + right))
                    }
                    (Constant::Str(left), Constant::Str(right)) => {
                        Some(Constant::Str(format!("{left}{right}").into()))
                    }
                    _ => None,
                },
                BinaryOperator::Subtraction => match (left, right) {
                    (Constant::Num(left), Constant::Num(right)) => {
                        Some(Constant::Num(left - right))
                    }
                    _ => None,
                },
                BinaryOperator::Multiplication => match (left, right) {
                    (Constant::Num(left), Constant::Num(right)) => {
                        Some(Constant::Num(left * right))
                    }
                    _ => None,
                },
                BinaryOperator::Division => match (left, right) {
                    (Constant::Num(left), Constant::Num(right)) if right != 0.0 => {
                        Some(Constant::Num(left / right))
                    }
                    _ => None,
                },
                _ => None,
            }
        }
        Expression::Identifier(identifier) => {
            let symbol = reference_symbol(semantic, identifier)?;
            constants.get(&symbol).cloned()
        }
        _ => None,
    }
}

fn reference_symbol(
    semantic: &Semantic<'_>,
    identifier: &IdentifierReference<'_>,
) -> Option<SymbolId> {
    let reference = identifier.reference_id.get()?;
    semantic.scoping().get_reference(reference).symbol_id()
}

// ---------------------------------------------------------------------------
// Call sites
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Usage {
    /// Identifier nodes that are the callee of a direct call.
    callee_nodes: BTreeSet<NodeId>,
    /// Distinct first arguments, in source order.
    opcodes: Vec<Constant>,
    /// A call passed an argument the scan cannot resolve.
    dynamic: bool,
}

struct CallScan<'s, 'a> {
    semantic: &'s Semantic<'a>,
    constants: &'s BTreeMap<SymbolId, Constant>,
    candidates: &'s BTreeSet<SymbolId>,
    usage: BTreeMap<SymbolId, Usage>,
}

impl<'a> Visit<'a> for CallScan<'_, 'a> {
    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        let mut callee = &call.callee;
        while let Expression::ParenthesizedExpression(paren) = callee {
            callee = &paren.expression;
        }
        if let Expression::Identifier(identifier) = callee
            && let Some(symbol) = reference_symbol(self.semantic, identifier)
            && self.candidates.contains(&symbol)
        {
            let reference = identifier.reference_id.get();
            let node = reference
                .map(|reference| self.semantic.scoping().get_reference(reference).node_id());
            let usage = self.usage.entry(symbol).or_default();
            if let Some(node) = node {
                usage.callee_nodes.insert(node);
            }
            match call
                .arguments
                .first()
                .and_then(|argument| argument.as_expression())
                .and_then(|argument| resolve(argument, self.semantic, self.constants))
            {
                Some(value) => {
                    if !usage.opcodes.contains(&value) {
                        usage.opcodes.push(value);
                    }
                }
                None => usage.dynamic = true,
            }
        }
        walk::walk_call_expression(self, call);
    }
}

// ---------------------------------------------------------------------------
// Symbolic arm selection
// ---------------------------------------------------------------------------

enum Flow {
    Return(Option<Span>),
    Break,
    Next,
}

struct Selector<'s, 'a> {
    semantic: &'s Semantic<'a>,
    constants: &'s BTreeMap<SymbolId, Constant>,
    parameter: SymbolId,
    opcode: Constant,
}

fn plan(
    source: &str,
    semantic: &Semantic<'_>,
    constants: &BTreeMap<SymbolId, Constant>,
    parameter: SymbolId,
    opcodes: &[Constant],
    body: &FunctionBody<'_>,
) -> Option<String> {
    let mut prologue = Vec::new();
    let mut index = 0;
    while index < body.statements.len() {
        match &body.statements[index] {
            Statement::VariableDeclaration(_) | Statement::EmptyStatement(_) => {
                prologue.push(&body.statements[index]);
                index += 1;
            }
            _ => break,
        }
    }
    let dispatch = &body.statements[index..];
    if dispatch.is_empty() {
        return None;
    }

    let mut selected = Vec::with_capacity(opcodes.len());
    for opcode in opcodes {
        let selector = Selector {
            semantic,
            constants,
            parameter,
            opcode: opcode.clone(),
        };
        let value = match selector.flow(dispatch)? {
            Flow::Return(value) => value,
            Flow::Next => None,
            Flow::Break => return None,
        };
        selected.push((opcode.clone(), value));
    }

    let mut groups: Vec<(Option<Span>, Vec<Constant>)> = Vec::new();
    for (opcode, value) in selected {
        if let Some((_, group)) = groups.iter_mut().find(|(span, _)| *span == value) {
            group.push(opcode);
        } else {
            groups.push((value, vec![opcode]));
        }
    }
    // A single distinct arm is a forwarder, not a dispatcher: `t` passes its
    // opcode to `N` unchanged, so replacing the call with a one-case switch
    // only adds noise.
    if groups.len() < 2 {
        return None;
    }
    groups.sort_by_key(|(span, _)| span.map_or(u32::MAX, |span| span.start));
    for (_, group) in &mut groups {
        group.sort_by_key(Constant::render);
    }

    let parameter = semantic.scoping().symbol_name(parameter);
    let mut output = String::from("{\n");
    for statement in prologue {
        let text = crate::util::slice(source, statement.span());
        if text.contains("//") || text.contains("/*") {
            return None;
        }
        output.push_str(text);
        output.push('\n');
    }
    output.push_str("switch (");
    output.push_str(parameter);
    output.push_str(") {\n");
    for (value, group) in groups {
        for opcode in group {
            output.push_str("case ");
            output.push_str(&opcode.render()?);
            output.push_str(":\n");
        }
        match value {
            Some(span) => {
                let text = crate::util::slice(source, span);
                if text.contains("//") || text.contains("/*") {
                    return None;
                }
                output.push_str("return ");
                output.push_str(text);
                output.push_str(";\n");
            }
            None => output.push_str("return;\n"),
        }
    }
    output.push_str("}\n}");
    // Large dispatch chains win readability even when the switch is a little
    // wider. Small forwarders must actually shrink or they are left alone.
    let original = (body.span.end - body.span.start) as usize;
    if output.len() >= original && original < 512 {
        return None;
    }
    Some(output)
}

impl Selector<'_, '_> {
    fn flow(&self, statements: &[Statement<'_>]) -> Option<Flow> {
        for statement in statements {
            match statement {
                Statement::EmptyStatement(_) => {}
                Statement::VariableDeclaration(declaration) => {
                    // Declarations are legal, but an initializer executes on the
                    // selected path and may affect later tests. Refuse instead
                    // of accepting an order the scan does not model.
                    if declaration
                        .declarations
                        .iter()
                        .any(|declarator| declarator.init.is_some())
                    {
                        return None;
                    }
                }
                Statement::ReturnStatement(statement) => {
                    let value = match &statement.argument {
                        Some(expression) => self.value(expression)?,
                        None => None,
                    };
                    return Some(Flow::Return(value));
                }
                Statement::IfStatement(statement) => {
                    let condition = self.eval(&statement.test)?;
                    let branch = if condition.truthy() {
                        Some(&statement.consequent)
                    } else {
                        statement.alternate.as_ref()
                    };
                    if let Some(branch) = branch {
                        match self.flow(slice::from_ref(branch))? {
                            Flow::Next => {}
                            flow => return Some(flow),
                        }
                    }
                }
                Statement::SwitchStatement(statement) => {
                    match self.switch(statement)? {
                        Flow::Return(value) => return Some(Flow::Return(value)),
                        // `break` leaves only the switch.
                        Flow::Break | Flow::Next => {}
                    }
                }
                Statement::BlockStatement(block) => match self.flow(&block.body)? {
                    Flow::Next => {}
                    flow => return Some(flow),
                },
                Statement::BreakStatement(statement) if statement.label.is_none() => {
                    return Some(Flow::Break);
                }
                _ => return None,
            }
        }
        Some(Flow::Next)
    }

    fn switch(&self, statement: &SwitchStatement<'_>) -> Option<Flow> {
        let discriminant = self.eval(&statement.discriminant)?;
        let mut matched = None;
        let mut default = None;
        for (index, case) in statement.cases.iter().enumerate() {
            match &case.test {
                Some(test) if matched.is_none() => {
                    if discriminant.strict_eq(&self.eval(test)?) {
                        matched = Some(index);
                    }
                }
                Some(_) => {}
                None => default = default.or(Some(index)),
            }
        }
        let Some(mut index) = matched.or(default) else {
            return Some(Flow::Next);
        };
        while let Some(case) = statement.cases.get(index) {
            match self.flow(&case.consequent)? {
                Flow::Return(value) => return Some(Flow::Return(value)),
                Flow::Break => return Some(Flow::Next),
                Flow::Next => {}
            }
            index += 1;
        }
        Some(Flow::Next)
    }

    /// Selects the expression a return takes. Only conditionals that test the
    /// opcode parameter are dispatch structure; any other expression is an arm
    /// and is copied whole.
    fn value(&self, expression: &Expression<'_>) -> Option<Option<Span>> {
        match expression {
            Expression::ParenthesizedExpression(paren) => self.value(&paren.expression),
            Expression::ConditionalExpression(conditional)
                if self.contains_parameter(&conditional.test) =>
            {
                let condition = self.eval(&conditional.test)?;
                let branch = if condition.truthy() {
                    &conditional.consequent
                } else {
                    &conditional.alternate
                };
                self.value(branch)
            }
            _ => Some(Some(expression.span())),
        }
    }

    fn eval(&self, expression: &Expression<'_>) -> Option<Constant> {
        match expression {
            Expression::NumericLiteral(literal) if literal.value.is_finite() => {
                Some(Constant::Num(literal.value))
            }
            Expression::StringLiteral(literal) => {
                Some(Constant::Str(literal.value.as_str()?.into()))
            }
            Expression::BooleanLiteral(literal) => Some(Constant::Bool(literal.value)),
            Expression::NullLiteral(_) => Some(Constant::Null),
            Expression::ParenthesizedExpression(paren) => self.eval(&paren.expression),
            Expression::Identifier(identifier) => {
                let symbol = reference_symbol(self.semantic, identifier)?;
                if symbol == self.parameter {
                    Some(self.opcode.clone())
                } else {
                    self.constants.get(&symbol).cloned()
                }
            }
            Expression::UnaryExpression(unary) => {
                let value = self.eval(&unary.argument)?;
                match unary.operator {
                    UnaryOperator::LogicalNot => Some(Constant::Bool(!value.truthy())),
                    UnaryOperator::UnaryNegation => match value {
                        Constant::Num(value) => Some(Constant::Num(-value)),
                        _ => None,
                    },
                    UnaryOperator::UnaryPlus => match value {
                        Constant::Num(value) => Some(Constant::Num(value)),
                        _ => None,
                    },
                    UnaryOperator::Void => Some(Constant::Undefined),
                    UnaryOperator::BitwiseNot => match value {
                        Constant::Num(value) => {
                            Some(Constant::Num(f64::from(!crate::util::to_int32(value))))
                        }
                        _ => None,
                    },
                    UnaryOperator::Typeof => Some(Constant::Str(typeof_value(&value).into())),
                    _ => None,
                }
            }
            Expression::BinaryExpression(binary) => {
                let left = self.eval(&binary.left)?;
                let right = self.eval(&binary.right)?;
                eval_binary(binary.operator, left, right)
            }
            Expression::LogicalExpression(logical) => {
                let left = self.eval(&logical.left)?;
                match logical.operator {
                    LogicalOperator::And if !left.truthy() => Some(left),
                    LogicalOperator::Or if left.truthy() => Some(left),
                    LogicalOperator::Coalesce
                        if !matches!(left, Constant::Null | Constant::Undefined) =>
                    {
                        Some(left)
                    }
                    _ => self.eval(&logical.right),
                }
            }
            Expression::ConditionalExpression(conditional) => {
                let condition = self.eval(&conditional.test)?;
                if condition.truthy() {
                    self.eval(&conditional.consequent)
                } else {
                    self.eval(&conditional.alternate)
                }
            }
            _ => None,
        }
    }

    fn contains_parameter(&self, expression: &Expression<'_>) -> bool {
        let mut scan = ParameterScan {
            semantic: self.semantic,
            parameter: self.parameter,
            found: false,
        };
        scan.visit_expression(expression);
        scan.found
    }
}

fn typeof_value(value: &Constant) -> &'static str {
    match value {
        Constant::Undefined => "undefined",
        Constant::Null => "object",
        Constant::Bool(_) => "boolean",
        Constant::Num(_) => "number",
        Constant::Str(_) => "string",
    }
}

fn eval_binary(operator: BinaryOperator, left: Constant, right: Constant) -> Option<Constant> {
    match operator {
        BinaryOperator::StrictEquality => Some(Constant::Bool(left.strict_eq(&right))),
        BinaryOperator::StrictInequality => Some(Constant::Bool(!left.strict_eq(&right))),
        BinaryOperator::LessThan
        | BinaryOperator::LessEqualThan
        | BinaryOperator::GreaterThan
        | BinaryOperator::GreaterEqualThan => {
            let ordering = match (&left, &right) {
                (Constant::Num(left), Constant::Num(right)) => left.partial_cmp(right),
                (Constant::Str(left), Constant::Str(right)) => Some(left.cmp(right)),
                _ => return None,
            }?;
            let value = match operator {
                BinaryOperator::LessThan => ordering.is_lt(),
                BinaryOperator::LessEqualThan => ordering.is_le(),
                BinaryOperator::GreaterThan => ordering.is_gt(),
                _ => ordering.is_ge(),
            };
            Some(Constant::Bool(value))
        }
        BinaryOperator::Addition => match (left, right) {
            (Constant::Num(left), Constant::Num(right)) => Some(Constant::Num(left + right)),
            (Constant::Str(left), Constant::Str(right)) => {
                Some(Constant::Str(format!("{left}{right}").into()))
            }
            _ => None,
        },
        BinaryOperator::Subtraction => numeric(left, right, |left, right| left - right),
        BinaryOperator::Multiplication => numeric(left, right, |left, right| left * right),
        BinaryOperator::Division => numeric(left, right, |left, right| left / right),
        BinaryOperator::Remainder => numeric(left, right, |left, right| left % right),
        BinaryOperator::ShiftLeft
        | BinaryOperator::ShiftRight
        | BinaryOperator::ShiftRightZeroFill
        | BinaryOperator::BitwiseOR
        | BinaryOperator::BitwiseXOR
        | BinaryOperator::BitwiseAnd => {
            let (Constant::Num(left), Constant::Num(right)) = (left, right) else {
                return None;
            };
            let (left, right) = (crate::util::to_int32(left), crate::util::to_int32(right));
            let value = match operator {
                BinaryOperator::ShiftLeft => f64::from(left.wrapping_shl(right as u32)),
                BinaryOperator::ShiftRight => f64::from(left.wrapping_shr(right as u32)),
                BinaryOperator::ShiftRightZeroFill => {
                    f64::from((left as u32).wrapping_shr(right as u32))
                }
                BinaryOperator::BitwiseOR => f64::from(left | right),
                BinaryOperator::BitwiseXOR => f64::from(left ^ right),
                _ => f64::from(left & right),
            };
            Some(Constant::Num(value))
        }
        _ => None,
    }
}

fn numeric(
    left: Constant,
    right: Constant,
    operation: impl Fn(f64, f64) -> f64,
) -> Option<Constant> {
    match (left, right) {
        (Constant::Num(left), Constant::Num(right)) => Some(Constant::Num(operation(left, right))),
        _ => None,
    }
}

struct ParameterScan<'s, 'a> {
    semantic: &'s Semantic<'a>,
    parameter: SymbolId,
    found: bool,
}

impl<'a> Visit<'a> for ParameterScan<'_, 'a> {
    fn visit_identifier_reference(&mut self, identifier: &IdentifierReference<'a>) {
        if reference_symbol(self.semantic, identifier) == Some(self.parameter) {
            self.found = true;
        }
    }

    // A nested function is not evaluated by the condition that contains it.
    fn visit_function(&mut self, _function: &Function<'a>, _flags: oxc_syntax::scope::ScopeFlags) {}

    fn visit_arrow_function_expression(&mut self, _expression: &ArrowFunctionExpression<'a>) {}
}

struct SelfMemberScan<'s, 'a> {
    semantic: &'s Semantic<'a>,
    candidates: &'s BTreeSet<SymbolId>,
    nodes: BTreeMap<SymbolId, BTreeSet<NodeId>>,
}

impl<'a> Visit<'a> for SelfMemberScan<'_, 'a> {
    fn visit_static_member_expression(&mut self, member: &StaticMemberExpression<'a>) {
        if !matches!(member.property.name.as_str(), "call" | "apply" | "bind")
            && let Expression::Identifier(identifier) = &member.object
            && let Some(symbol) = reference_symbol(self.semantic, identifier)
            && self.candidates.contains(&symbol)
            && let Some(reference) = identifier.reference_id.get()
        {
            self.nodes
                .entry(symbol)
                .or_default()
                .insert(self.semantic.scoping().get_reference(reference).node_id());
        }
        walk::walk_static_member_expression(self, member);
    }

    fn visit_computed_member_expression(&mut self, member: &ComputedMemberExpression<'a>) {
        let is_invoke_method = matches!(
            &member.expression,
            Expression::StringLiteral(s) if matches!(s.value.as_str(), Some("call" | "apply" | "bind"))
        );
        if !is_invoke_method
            && let Expression::Identifier(identifier) = &member.object
            && let Some(symbol) = reference_symbol(self.semantic, identifier)
            && self.candidates.contains(&symbol)
            && let Some(reference) = identifier.reference_id.get()
        {
            self.nodes
                .entry(symbol)
                .or_default()
                .insert(self.semantic.scoping().get_reference(reference).node_id());
        }
        walk::walk_computed_member_expression(self, member);
    }
}
