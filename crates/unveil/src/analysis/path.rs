//! Branch selection for path-sensitive dispatcher folding.
//!
//! Obfuscated dispatch functions choose one branch from an opcode. Their
//! unselected branches often read browser state the bounded interpreter does
//! not model, so a whole-function purity check refuses every call even when the
//! selected branch is a pure arithmetic expression.
//!
//! This module computes the expressions one call executes. It never invokes a
//! callee and only evaluates conditions that cannot write or call, so callers
//! can scan the selected path for purity before letting the interpreter run the
//! call itself.

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_syntax::operator::{BinaryOperator, LogicalOperator, UnaryOperator};

use crate::eval::{Machine, Value};

/// How a selected statement sequence ends.
enum Flow {
    /// Reached the end; the next statement after this sequence runs.
    Next,
    /// A `return` ends the function call.
    Return,
    /// A `break` leaves the enclosing `switch`.
    Break,
}

/// Returns the expressions `function` executes when called with `arguments`,
/// together with the parameter bindings the path was evaluated under.
///
/// The caller still evaluates the call; this only selects the path, so a purity
/// scan can inspect exactly the code that call reaches. `None` means the body
/// is outside the modelled dispatcher shapes (a loop, a throw, a nested
/// function, more than one terminal, and so on).
///
/// The bindings let a caller follow a recursive call without invoking the
/// callee: every parameter of the selected path is already bound to the value
/// this invocation passed.
pub type SelectedPath<'a> = (Vec<&'a Expression<'a>>, Vec<(&'a str, Value)>);

pub fn select_with_bindings<'a>(
    machine: &mut Machine<'a>,
    function: &'a Function<'a>,
    arguments: &[Value],
) -> Option<SelectedPath<'a>> {
    let body = function.body.as_deref()?;
    let bindings = parameter_bindings(&function.params, arguments)?;
    let mut expressions = Vec::new();
    // Push the temporary parameter scope ONCE for the entire branch selection
    // instead of allocating a fresh BTreeMap per `case` test inside a
    // 250-arm switch dispatcher.
    let (saved, env) = machine.push_bindings_scope(&bindings);
    let flow = statements(machine, &body.statements, env, &mut expressions);
    machine.pop_bindings_scope(saved);
    match flow? {
        Flow::Return => Some((expressions, bindings)),
        Flow::Next | Flow::Break => None,
    }
}

/// Evaluates a nested call's arguments in the caller's parameter scope.
///
/// A purity scan must not run a call or write just to learn what value it
/// would pass, so only side-effect-free arguments are accepted. `None` means
/// the call cannot be followed without evaluating more than the scan models.
pub fn evaluate_arguments<'a>(
    machine: &mut Machine<'a>,
    bindings: &[(&str, Value)],
    call: &'a CallExpression<'a>,
) -> Option<Vec<Value>> {
    let mut values = Vec::with_capacity(call.arguments.len());
    let (saved, env) = machine.push_bindings_scope(bindings);
    let ok = (|| {
        for argument in &call.arguments {
            let expression = argument.as_expression()?;
            if !selection_safe(expression) {
                return None;
            }
            values.push(machine.eval_in_scope(env, expression).ok()?);
        }
        Some(())
    })();
    machine.pop_bindings_scope(saved);
    ok.map(|()| values)
}

/// Binds simple parameter names to the call's argument values.
fn parameter_bindings<'a>(
    params: &'a FormalParameters<'a>,
    arguments: &[Value],
) -> Option<Vec<(&'a str, Value)>> {
    let mut bindings = Vec::with_capacity(params.items.len());
    for (index, parameter) in params.items.iter().enumerate() {
        let BindingPattern::BindingIdentifier(identifier) = &parameter.pattern else {
            return None;
        };
        // A default initializer would run before the body. Dispatchers bind
        // every parameter from the call, so refusing is cheaper than modelling
        // a second evaluation order.
        if parameter.initializer.is_some() {
            return None;
        }
        let value = arguments.get(index).copied().unwrap_or(Value::Undefined);
        bindings.push((identifier.name.as_str(), value));
    }
    Some(bindings)
}

fn statements<'a>(
    machine: &mut Machine<'a>,
    body: &'a [Statement<'a>],
    env: usize,
    expressions: &mut Vec<&'a Expression<'a>>,
) -> Option<Flow> {
    for statement in body {
        match statement {
            Statement::VariableDeclaration(declaration) => {
                for declarator in &declaration.declarations {
                    let BindingPattern::BindingIdentifier(ident) = &declarator.id else {
                        return None;
                    };
                    let bound = match &declarator.init {
                        Some(init) => {
                            value(machine, init, env, expressions)?;
                            if selection_safe(init) {
                                machine.eval_expression(init, env).ok()?
                            } else {
                                return None;
                            }
                        }
                        None => Value::Undefined,
                    };
                    machine.define(env, ident.name.as_str(), bound);
                }
            }
            Statement::EmptyStatement(_) => {}
            Statement::ExpressionStatement(statement) => {
                value(machine, &statement.expression, env, expressions)?;
            }
            Statement::ReturnStatement(statement) => {
                if let Some(argument) = &statement.argument {
                    value(machine, argument, env, expressions)?;
                }
                return Some(Flow::Return);
            }
            Statement::BreakStatement(statement) if statement.label.is_none() => {
                return Some(Flow::Break);
            }
            Statement::SwitchStatement(switch) => {
                match switch_statement(machine, switch, env, expressions)? {
                    // A break leaves only the switch; the rest of the body runs.
                    Flow::Break | Flow::Next => {}
                    Flow::Return => return Some(Flow::Return),
                }
            }
            Statement::BlockStatement(block) => {
                match statements(machine, &block.body, env, expressions)? {
                    Flow::Next => {}
                    flow => return Some(flow),
                }
            }
            Statement::IfStatement(statement) => {
                let condition = test(machine, &statement.test, env, expressions)?;
                let branch = if machine.is_truthy(condition) {
                    Some(&statement.consequent)
                } else {
                    statement.alternate.as_ref()
                };
                if let Some(branch) = branch {
                    match statements(machine, std::slice::from_ref(branch), env, expressions)? {
                        Flow::Next => {}
                        flow => return Some(flow),
                    }
                }
            }
            _ => return None,
        }
    }
    Some(Flow::Next)
}

fn switch_statement<'a>(
    machine: &mut Machine<'a>,
    switch: &'a SwitchStatement<'a>,
    env: usize,
    expressions: &mut Vec<&'a Expression<'a>>,
) -> Option<Flow> {
    let discriminant = test(machine, &switch.discriminant, env, expressions)?;
    let mut matched = None;
    let mut default = None;
    for (index, case) in switch.cases.iter().enumerate() {
        match &case.test {
            // Case tests run in source order until one matches. Tests after the
            // match are unreachable, so they must not be evaluated or scanned.
            Some(case_test) if matched.is_none() => {
                let value = test(machine, case_test, env, expressions)?;
                if machine.same_value(discriminant, value)? {
                    matched = Some(index);
                }
            }
            Some(_) => {}
            None => {
                if default.is_none() {
                    default = Some(index);
                }
            }
        }
    }
    let Some(start) = matched.or(default) else {
        return Some(Flow::Next);
    };
    for case in &switch.cases[start..] {
        match statements(machine, &case.consequent, env, expressions)? {
            Flow::Return => return Some(Flow::Return),
            Flow::Break => return Some(Flow::Next),
            Flow::Next => {}
        }
    }
    Some(Flow::Next)
}

/// Selects the branch a conditional, logical, or sequence expression takes.
fn value<'a>(
    machine: &mut Machine<'a>,
    expression: &'a Expression<'a>,
    env: usize,
    expressions: &mut Vec<&'a Expression<'a>>,
) -> Option<()> {
    match expression {
        Expression::ConditionalExpression(conditional) => {
            let condition = test(machine, &conditional.test, env, expressions)?;
            let branch = if machine.is_truthy(condition) {
                &conditional.consequent
            } else {
                &conditional.alternate
            };
            value(machine, branch, env, expressions)
        }
        Expression::LogicalExpression(logical) => {
            let left = test(machine, &logical.left, env, expressions)?;
            let take_right = match logical.operator {
                LogicalOperator::And => machine.is_truthy(left),
                LogicalOperator::Or => !machine.is_truthy(left),
                LogicalOperator::Coalesce => matches!(left, Value::Undefined | Value::Null),
            };
            if take_right {
                value(machine, &logical.right, env, expressions)
            } else {
                Some(())
            }
        }
        Expression::SequenceExpression(sequence) => {
            for expression in &sequence.expressions {
                value(machine, expression, env, expressions)?;
            }
            Some(())
        }
        Expression::ParenthesizedExpression(paren) => {
            value(machine, &paren.expression, env, expressions)
        }
        Expression::TSAsExpression(ts) => value(machine, &ts.expression, env, expressions),
        Expression::TSSatisfiesExpression(ts) => value(machine, &ts.expression, env, expressions),
        Expression::TSNonNullExpression(ts) => value(machine, &ts.expression, env, expressions),
        Expression::TSTypeAssertion(ts) => value(machine, &ts.expression, env, expressions),
        _ => {
            expressions.push(expression);
            Some(())
        }
    }
}

/// Evaluates a condition whose shape is known to be free of calls and writes.
fn test<'a>(
    machine: &mut Machine<'a>,
    expression: &'a Expression<'a>,
    env: usize,
    expressions: &mut Vec<&'a Expression<'a>>,
) -> Option<Value> {
    // Fast path for atomic leaf tests (the 99% case for `case 81:`, `case aD:`,
    // `switch (op)`): skip the full AST `SelectionScan` visitor and `value` walk.
    match expression {
        Expression::NumericLiteral(_)
        | Expression::StringLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_)
        | Expression::Identifier(_) => {
            expressions.push(expression);
            return machine.eval_in_scope(env, expression).ok();
        }
        _ => {}
    }
    if !selection_safe(expression) {
        return None;
    }
    value(machine, expression, env, expressions)?;
    machine.eval_in_scope(env, expression).ok()
}

/// True when a test reads only values and arithmetic.
///
/// Calls, member reads, assignments, `this`, `new`, and `delete` can observe or
/// change state, so a dispatcher guarded by one of them is not path-foldable.
pub(crate) fn selection_safe(expression: &Expression<'_>) -> bool {
    let mut scan = SelectionScan::default();
    scan.visit_expression(expression);
    !scan.bad
}

#[derive(Default)]
struct SelectionScan {
    bad: bool,
}

impl<'a> Visit<'a> for SelectionScan {
    fn visit_call_expression(&mut self, _call: &CallExpression<'a>) {
        self.bad = true;
    }

    fn visit_new_expression(&mut self, _expression: &NewExpression<'a>) {
        self.bad = true;
    }

    fn visit_member_expression(&mut self, _member: &MemberExpression<'a>) {
        self.bad = true;
    }

    fn visit_assignment_expression(&mut self, _assignment: &AssignmentExpression<'a>) {
        self.bad = true;
    }

    fn visit_update_expression(&mut self, _update: &UpdateExpression<'a>) {
        self.bad = true;
    }

    fn visit_this_expression(&mut self, _this: &ThisExpression) {
        self.bad = true;
    }

    fn visit_function(&mut self, _function: &Function<'a>, _flags: oxc_syntax::scope::ScopeFlags) {
        self.bad = true;
    }

    fn visit_arrow_function_expression(&mut self, _arrow: &ArrowFunctionExpression<'a>) {
        self.bad = true;
    }

    fn visit_class(&mut self, _class: &Class<'a>) {
        self.bad = true;
    }

    fn visit_await_expression(&mut self, _expression: &AwaitExpression<'a>) {
        self.bad = true;
    }

    fn visit_yield_expression(&mut self, _expression: &YieldExpression<'a>) {
        self.bad = true;
    }

    fn visit_tagged_template_expression(&mut self, _expression: &TaggedTemplateExpression<'a>) {
        self.bad = true;
    }

    fn visit_array_expression(&mut self, _expression: &ArrayExpression<'a>) {
        self.bad = true;
    }

    fn visit_object_expression(&mut self, _expression: &ObjectExpression<'a>) {
        self.bad = true;
    }

    fn visit_chain_expression(&mut self, _expression: &ChainExpression<'a>) {
        self.bad = true;
    }

    fn visit_binary_expression(&mut self, binary: &BinaryExpression<'a>) {
        if matches!(
            binary.operator,
            BinaryOperator::In | BinaryOperator::Instanceof
        ) {
            self.bad = true;
            return;
        }
        walk::walk_binary_expression(self, binary);
    }

    fn visit_unary_expression(&mut self, unary: &UnaryExpression<'a>) {
        if unary.operator == UnaryOperator::Delete {
            self.bad = true;
            return;
        }
        walk::walk_unary_expression(self, unary);
    }
}
