//! Removal of self-defending and debug-protection scaffolding.
//!
//! `javascript-obfuscator` can inject code whose only purpose is to detect
//! tampering and attached debuggers. The code is hostile to analysis and, in a
//! plain Node process, can hang: a self-defending payload runs a regular
//! expression with nested quantifiers over its own function source, and a
//! debug-protection payload compiles a `debugger` statement inside an unbounded
//! recursion.
//!
//! Two shapes are handled:
//!
//! - **marker payloads** — a function expression whose body contains one of the
//!   canonical probe strings (`(((.+)+)+)+$`, `function *\\( *\\)`,
//!   `\\+\\+ *(?:[a-zA-Z_$][0-9a-zA-Z_$]*)`). The statement that installs or
//!   calls that function is removed, together with calls of any wrapper it
//!   binds;
//! - **debug-protection classes** — the template that stores
//!   `"\\w+ *\\(\\) *{\\w+ *"` and `"['|\"].+['|\"];? *}"` in an object and
//!   tests its own method source with them. The class is recognised by those
//!   two literal patterns, which are not string-array encoded, and every
//!   `new Class(...)` call is neutralised. Leaving the class declaration alone
//!   is safe once nothing constructs it, and it keeps the rewrite local.
//!
//! A marker payload is only honoured inside a function expression, which is
//! the shape every template uses. Removing that function's statement removes
//! the scaffold without touching an ordinary `RegExp` test in a named function.

use std::collections::{BTreeMap, BTreeSet};

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::{Semantic, SymbolId};
use oxc_span::{GetSpan, Span};

use crate::edits::Edit;
use crate::profiles::obfuscators::{CLASS_MARKERS, is_self_marker};
use crate::transform::Stats;

/// True for `const f = function () { ... }();`, the shape that binds a
/// self-defending factory. The factory is the declarator to remove when the
/// payload is nested inside the function it returns.
fn is_factory_initializer(expression: &Expression<'_>) -> bool {
    let expression = match expression {
        Expression::ParenthesizedExpression(paren) => &paren.expression,
        other => other,
    };
    let Expression::CallExpression(call) = expression else {
        return false;
    };
    let callee = match &call.callee {
        Expression::ParenthesizedExpression(paren) => &paren.expression,
        other => other,
    };
    matches!(callee, Expression::FunctionExpression(_))
}

enum Frame {
    Statement(Span),
    Declaration {
        statement: Span,
        declarators: Vec<Span>,
        names: Vec<Option<String>>,
    },
    Declarator {
        span: Span,
        factory: bool,
    },
    Function {
        declaration: bool,
        argument: bool,
        body: Option<Span>,
    },
}

/// A self-defending factory whose payload body was cleared.
///
/// The factory and the statement that installs it are only scaffolding when
/// nothing outside the installation chain reads the factory or the callbacks
/// it receives.
struct FactoryScaffold {
    name: String,
    /// Statement that declares the factory binding.
    declaration: Span,
    /// Function body that was cleared because it carried the payload.
    body: Span,
}

/// One source edit produced by the marker scan.
struct Removal {
    span: Span,
    /// Binding whose remaining references must be dropped with the payload.
    name: Option<String>,
    /// Statement removals take their whole line; declarator removals are
    /// already cut with their separating comma.
    line: bool,
}

struct Scan<'m> {
    frames: Vec<Frame>,
    /// Object bindings whose properties hold probe strings.
    markers: &'m BTreeMap<String, BTreeSet<String>>,
    /// Statements that execute an anti-debug payload.
    removals: Vec<Removal>,
    /// Depth inside object and class methods.
    ///
    /// Obfuscators inject the detach branch into ordinary methods too. The
    /// branch is dead, but removing the method's enclosing statement would
    /// delete the method's real return path.
    methods: usize,
    /// Depth inside call and constructor arguments.
    ///
    /// A callback passed to live code can carry an injected copy of the probe
    /// object. The callback is not the payload, so its statement must stay.
    call_arguments: usize,
    /// Payload bodies replaced with `{}`.
    ///
    /// A self-defending branch can be injected into a live factory. Deleting
    /// the local that holds it would leave the factory's `return` statement
    /// referring to a missing binding, so only the hostile body is cleared.
    neutralized: Vec<Span>,
    /// Factories whose neutralized body may be removed with its installation
    /// chain, when the chain has no live reader.
    factories: Vec<FactoryScaffold>,
}

impl<'m> Scan<'m> {
    fn statement(&mut self, span: Span, body: impl FnOnce(&mut Self)) {
        self.frames.push(Frame::Statement(span));
        body(self);
        self.frames.pop();
    }

    fn function(
        &mut self,
        declaration: bool,
        argument: bool,
        body: Option<Span>,
        visit: impl FnOnce(&mut Self),
    ) {
        self.frames.push(Frame::Function {
            declaration,
            argument,
            body,
        });
        visit(self);
        self.frames.pop();
    }

    /// Records the declarator or statement that contains a marker.
    fn hit(&mut self) {
        let Some(index) = self
            .frames
            .iter()
            .rposition(|frame| matches!(frame, Frame::Function { .. }))
        else {
            return;
        };
        let Frame::Function {
            declaration,
            argument,
            body,
        } = self.frames[index]
        else {
            return;
        };
        if declaration {
            return;
        }

        // A marker inside a variable initializer makes only that declarator
        // scaffolding; sibling bindings may still be live. Inside a live
        // function the local holding the payload can be referenced by a later
        // `return`, so keep the binding and clear the hostile body instead.
        if let Some(declarator) = self.frames[..index]
            .iter()
            .rposition(|frame| matches!(frame, Frame::Declarator { .. }))
        {
            let nested = self.frames[..index]
                .iter()
                .any(|frame| matches!(frame, Frame::Function { .. }));
            if nested {
                if let Some(body) = body {
                    if !self.neutralized.contains(&body) {
                        self.neutralized.push(body);
                    }
                    let mut factory = None;
                    // The payload sits inside a `result = armed ? payload :
                    // noop` local. The factory is the outermost declarator
                    // initialised by an immediately-invoked function
                    // expression, not that local.
                    if let Some(declarator) = self.frames[..index]
                        .iter()
                        .position(|frame| matches!(frame, Frame::Declarator { factory: true, .. }))
                        && let Frame::Declarator { span, .. } = self.frames[declarator]
                        && let Some(declaration) = self.frames[..declarator]
                            .iter()
                            .rposition(|frame| matches!(frame, Frame::Declaration { .. }))
                        && let Frame::Declaration {
                            statement,
                            declarators,
                            names,
                        } = &self.frames[declaration]
                        && let Some(position) =
                            declarators.iter().position(|candidate| *candidate == span)
                        && let Some(Some(name)) = names.get(position)
                    {
                        factory = Some(FactoryScaffold {
                            name: name.clone(),
                            declaration: *statement,
                            body,
                        });
                    }
                    if let Some(factory) = factory
                        && !self.factories.iter().any(|candidate| {
                            candidate.declaration == factory.declaration
                                && candidate.body == factory.body
                        })
                    {
                        self.factories.push(factory);
                    }
                }
                return;
            }
            let Frame::Declarator { span, .. } = self.frames[declarator] else {
                return;
            };
            let Some(declaration) = self.frames[..declarator]
                .iter()
                .rposition(|frame| matches!(frame, Frame::Declaration { .. }))
            else {
                return;
            };
            let Frame::Declaration {
                statement,
                declarators,
                names,
            } = &self.frames[declaration]
            else {
                return;
            };
            let Some(position) = declarators.iter().position(|candidate| *candidate == span) else {
                return;
            };
            let single = declarators.len() == 1;
            let removal_span = if single {
                *statement
            } else {
                declarator_removal(span, declarators, position)
            };
            if !self
                .removals
                .iter()
                .any(|removal| removal.span == removal_span)
            {
                self.removals.push(Removal {
                    span: removal_span,
                    name: names.get(position).cloned().flatten(),
                    line: single,
                });
            }
            return;
        }

        // A payload bound by a declaration is scaffold even when the payload
        // function is an argument (`var guard = wrapper(this, function(){})`).
        // A bare callback argument is not: live code such as
        // `stream.on("data", function(){})` can carry an injected probe object,
        // and deleting its statement would delete the program.
        if argument {
            return;
        }

        let statement = self.frames[..index]
            .iter()
            .rev()
            .find_map(|frame| match frame {
                Frame::Statement(span) => Some(*span),
                _ => None,
            });
        let Some(statement) = statement else {
            return;
        };
        if !self
            .removals
            .iter()
            .any(|removal| removal.span == statement)
        {
            self.removals.push(Removal {
                span: statement,
                name: None,
                line: true,
            });
        }
    }
}

/// Cuts one declarator out of a declaration, keeping the commas balanced.
fn declarator_removal(_span: Span, declarators: &[Span], index: usize) -> Span {
    if index == 0 {
        Span::new(declarators[0].start, declarators[1].start)
    } else {
        Span::new(declarators[index - 1].end, declarators[index].end)
    }
}

impl<'a> Visit<'a> for Scan<'_> {
    fn visit_statement(&mut self, statement: &Statement<'a>) {
        let span = statement.span();
        self.statement(span, |scan| walk::walk_statement(scan, statement));
    }

    fn visit_variable_declaration(&mut self, declaration: &VariableDeclaration<'a>) {
        let statement = self
            .frames
            .iter()
            .rev()
            .find_map(|frame| match frame {
                Frame::Statement(span) => Some(*span),
                _ => None,
            })
            .unwrap_or(declaration.span);
        let declarators: Vec<Span> = declaration
            .declarations
            .iter()
            .map(|declarator| declarator.span)
            .collect();
        let names: Vec<Option<String>> = declaration
            .declarations
            .iter()
            .map(|declarator| match &declarator.id {
                BindingPattern::BindingIdentifier(identifier) => {
                    Some(identifier.name.as_str().to_owned())
                }
                _ => None,
            })
            .collect();
        self.frames.push(Frame::Declaration {
            statement,
            declarators,
            names,
        });
        walk::walk_variable_declaration(self, declaration);
        self.frames.pop();
    }

    fn visit_variable_declarator(&mut self, declarator: &VariableDeclarator<'a>) {
        let factory = declarator.init.as_ref().is_some_and(is_factory_initializer);
        self.frames.push(Frame::Declarator {
            span: declarator.span,
            factory,
        });
        walk::walk_variable_declarator(self, declarator);
        self.frames.pop();
    }

    fn visit_function(&mut self, function: &Function<'a>, flags: oxc_syntax::scope::ScopeFlags) {
        let declaration = function.r#type == FunctionType::FunctionDeclaration;
        let argument = self.call_arguments > 0;
        let body_span = function.body.as_ref().map(|body| body.span);
        self.function(declaration, argument, body_span, |scan| {
            if !declaration
                && scan.methods == 0
                && let Some(body) = &function.body
                && is_self_defending_body(body)
            {
                scan.hit();
            }
            walk::walk_function(scan, function, flags);
        });
    }

    fn visit_object_property(&mut self, property: &ObjectProperty<'a>) {
        let method = property.method || property.kind != PropertyKind::Init;
        if method {
            self.methods += 1;
        }
        walk::walk_object_property(self, property);
        if method {
            self.methods -= 1;
        }
    }

    fn visit_method_definition(&mut self, definition: &MethodDefinition<'a>) {
        self.methods += 1;
        walk::walk_method_definition(self, definition);
        self.methods -= 1;
    }

    fn visit_arrow_function_expression(&mut self, function: &ArrowFunctionExpression<'a>) {
        let argument = self.call_arguments > 0;
        let body_span = match &function.body {
            ArrowFunctionBody::FunctionBody(body) => Some(body.span),
            _ => None,
        };
        self.function(false, argument, body_span, |scan| {
            if is_self_defending_arrow(&function.body) {
                scan.hit();
            }
            walk::walk_arrow_function_expression(scan, function);
        });
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        // The callee is invoked, not passed; only arguments are callbacks.
        let saved = self.call_arguments;
        self.call_arguments = 0;
        walk::walk_expression(self, &call.callee);
        self.call_arguments = saved + 1;
        for argument in &call.arguments {
            walk::walk_argument(self, argument);
        }
        self.call_arguments = saved;
    }

    fn visit_new_expression(&mut self, new: &NewExpression<'a>) {
        let saved = self.call_arguments;
        self.call_arguments = 0;
        walk::walk_expression(self, &new.callee);
        self.call_arguments = saved + 1;
        for argument in &new.arguments {
            walk::walk_argument(self, argument);
        }
        self.call_arguments = saved;
    }

    fn visit_string_literal(&mut self, literal: &StringLiteral<'a>) {
        // Class patterns are handled structurally: their containing statement
        // also declares the class and must stay while its call sites remain.
        if literal.value.as_str().is_some_and(is_self_marker) {
            self.hit();
        }
    }

    fn visit_static_member_expression(&mut self, member: &StaticMemberExpression<'a>) {
        if self.marker_read(&member.object, member.property.name.as_str()) {
            self.hit();
        }
        walk::walk_static_member_expression(self, member);
    }

    fn visit_computed_member_expression(&mut self, member: &ComputedMemberExpression<'a>) {
        if let Expression::StringLiteral(key) = &member.expression
            && let Some(key) = key.value.as_str()
            && self.marker_read(&member.object, key)
        {
            self.hit();
        }
        walk::walk_computed_member_expression(self, member);
    }
}

impl Scan<'_> {
    fn marker_read(&self, object: &Expression<'_>, key: &str) -> bool {
        let Expression::Identifier(identifier) = object else {
            return false;
        };
        self.markers
            .get(identifier.name.as_str())
            .is_some_and(|keys| keys.contains(key))
    }
}

/// Object bindings whose properties hold an anti-analysis probe string.
#[derive(Default)]
struct MarkerObjects {
    objects: BTreeMap<String, BTreeSet<String>>,
}

impl<'a> Visit<'a> for MarkerObjects {
    fn visit_variable_declarator(&mut self, declarator: &VariableDeclarator<'a>) {
        if let BindingPattern::BindingIdentifier(identifier) = &declarator.id
            && let Some(Expression::ObjectExpression(object)) = declarator.init.as_ref()
        {
            let mut keys = BTreeSet::new();
            for property in &object.properties {
                let ObjectPropertyKind::ObjectProperty(property) = property else {
                    continue;
                };
                if property.kind != PropertyKind::Init || property.computed || property.method {
                    continue;
                }
                let Some(key) = crate::util::static_key(&property.key) else {
                    continue;
                };
                let Expression::StringLiteral(value) = &property.value else {
                    continue;
                };
                if value.value.as_str().is_some_and(is_self_marker) {
                    keys.insert(key);
                }
            }
            if !keys.is_empty() {
                self.objects
                    .insert(identifier.name.as_str().to_owned(), keys);
            }
        }
        walk::walk_variable_declarator(self, declarator);
    }
}

/// Names of debug-protection classes declared in the program.
#[derive(Default)]
struct ClassNames {
    names: BTreeSet<String>,
    /// Single-binding declarations that can be removed as a whole.
    declarations: Vec<(String, Span)>,
}

impl<'a> Visit<'a> for ClassNames {
    fn visit_variable_declarator(&mut self, declarator: &VariableDeclarator<'a>) {
        if let BindingPattern::BindingIdentifier(identifier) = &declarator.id
            && let Some(init) = &declarator.init
            && has_class_markers(init)
        {
            self.names.insert(identifier.name.as_str().to_owned());
        }
        walk::walk_variable_declarator(self, declarator);
    }

    fn visit_statement(&mut self, statement: &Statement<'a>) {
        if let Statement::VariableDeclaration(declaration) = statement
            && declaration.declarations.len() == 1
            && let declarator = &declaration.declarations[0]
            && let BindingPattern::BindingIdentifier(identifier) = &declarator.id
            && let Some(init) = &declarator.init
            && has_class_markers(init)
        {
            self.declarations
                .push((identifier.name.as_str().to_owned(), statement.span()));
        }
        walk::walk_statement(self, statement);
    }
}

/// Recognises the debugger-detach payload that carries no probe strings.
///
/// Some templates build a function that calls back with `arguments` and then
/// clears the callback (`return callback = null, result`). The probe strings
/// live in a string array, so once the array has been decoded the payload is
/// only visible structurally. Both shapes must occur in the same function body;
/// neither is common in ordinary code.
fn is_self_defending_body(body: &FunctionBody<'_>) -> bool {
    let mut scan = SelfDefendingScan {
        detach: false,
        forwards_arguments: false,
    };
    scan.visit_function_body(body);
    scan.detach && scan.forwards_arguments
}

fn is_self_defending_arrow(body: &ArrowFunctionBody<'_>) -> bool {
    match body {
        ArrowFunctionBody::FunctionBody(body) => is_self_defending_body(body),
        _ => false,
    }
}

#[derive(Default)]
struct SelfDefendingScan {
    /// `return callback = null, result;`
    detach: bool,
    /// A call that forwards this function's `arguments` object.
    forwards_arguments: bool,
}

impl<'a> Visit<'a> for SelfDefendingScan {
    fn visit_function(&mut self, _function: &Function<'a>, _flags: oxc_syntax::scope::ScopeFlags) {
        // Nested bodies are checked on their own; mixing their shapes here
        // would let two unrelated functions look like one payload.
    }

    fn visit_arrow_function_expression(&mut self, _function: &ArrowFunctionExpression<'a>) {}

    fn visit_return_statement(&mut self, statement: &ReturnStatement<'a>) {
        if let Some(Expression::SequenceExpression(sequence)) = &statement.argument
            && let [Expression::AssignmentExpression(assignment), _] =
                sequence.expressions.as_slice()
            && assignment.operator == oxc_syntax::operator::AssignmentOperator::Assign
            && matches!(
                &assignment.left,
                AssignmentTarget::AssignmentTargetIdentifier(_)
            )
            && matches!(&assignment.right, Expression::NullLiteral(_))
        {
            self.detach = true;
        }
        walk::walk_return_statement(self, statement);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if call.arguments.iter().any(|argument| {
            matches!(argument, Argument::Identifier(identifier) if identifier.name == "arguments")
        }) {
            self.forwards_arguments = true;
        }
        walk::walk_call_expression(self, call);
    }
}

fn has_class_markers(expression: &Expression<'_>) -> bool {
    let expression = match expression {
        Expression::ParenthesizedExpression(paren) => &paren.expression,
        other => other,
    };
    let Expression::FunctionExpression(function) = expression else {
        return false;
    };
    let Some(body) = &function.body else {
        return false;
    };
    let mut scan = ClassMarkerScan::default();
    scan.visit_function_body(body);
    scan.first && scan.second
}

#[derive(Default)]
struct ClassMarkerScan {
    first: bool,
    second: bool,
}

impl<'a> Visit<'a> for ClassMarkerScan {
    fn visit_string_literal(&mut self, literal: &StringLiteral<'a>) {
        if let Some(value) = literal.value.as_str() {
            if value == CLASS_MARKERS[0] {
                self.first = true;
            } else if value == CLASS_MARKERS[1] {
                self.second = true;
            }
        }
    }
}

/// Replaces every construction of a debug-protection class with `(0)`.
///
/// The template only uses the class for its side effect, as the first item of a
/// comma expression in the decoder. Replacing the call keeps the surrounding
/// sequence valid and removes the unbounded loop from reachability.
struct Usages<'a> {
    classes: &'a BTreeSet<String>,
    replacements: Vec<Span>,
}

impl Usages<'_> {
    fn is_class(&self, expression: &Expression<'_>) -> bool {
        match expression {
            Expression::Identifier(identifier) => self.classes.contains(identifier.name.as_str()),
            _ => false,
        }
    }

    fn is_new_class(&self, expression: &Expression<'_>) -> bool {
        match expression {
            Expression::NewExpression(new) => self.is_class(&new.callee),
            _ => false,
        }
    }
}

impl<'a> Visit<'a> for Usages<'a> {
    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        let class_call = match &call.callee {
            Expression::StaticMemberExpression(member) => self.is_new_class(&member.object),
            Expression::ComputedMemberExpression(member) => self.is_new_class(&member.object),
            callee => self.is_class(callee),
        };
        if class_call {
            self.replacements.push(call.span);
            return;
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_new_expression(&mut self, new: &NewExpression<'a>) {
        if self.is_class(&new.callee) {
            self.replacements.push(new.span);
            return;
        }
        walk::walk_new_expression(self, new);
    }
}

/// References and prototype assignments of the declared classes.
struct ClassUsage<'n> {
    names: &'n BTreeSet<String>,
    assignments: Vec<(String, Span)>,
    references: Vec<Span>,
}

impl<'n, 'a> Visit<'a> for ClassUsage<'n> {
    fn visit_assignment_expression(&mut self, assignment: &AssignmentExpression<'a>) {
        if let Some(name) = crate::util::assignment_root(&assignment.left)
            && self.names.contains(name)
        {
            self.assignments.push((name.to_owned(), assignment.span));
        }
        walk::walk_assignment_expression(self, assignment);
    }

    fn visit_identifier_reference(&mut self, identifier: &IdentifierReference<'a>) {
        if self.names.contains(identifier.name.as_str()) {
            self.references.push(identifier.span);
        }
    }
}

/// Returns the prototype assignments and declarations of classes that nothing
/// references once the construction sites and removed statements are gone.
///
/// A debug-protection class is a local helper: it is installed on its own
/// prototype and immediately constructed. Once the construction is neutralised
/// the class is dead, but leaving it in place still hides the surrounding
/// decoder from purity analysis. Removing the dead scaffolding makes the
/// decoder a plain pure function again.
fn dead_class_edits(
    program: &Program<'_>,
    classes: &ClassNames,
    covered: &[Span],
) -> (Vec<Span>, Vec<Span>) {
    let mut usage = ClassUsage {
        names: &classes.names,
        assignments: Vec::new(),
        references: Vec::new(),
    };
    usage.visit_program(program);

    let mut removed: BTreeSet<String> = BTreeSet::new();
    loop {
        let mut changed = false;
        for (name, declaration) in &classes.declarations {
            if removed.contains(name) {
                continue;
            }
            // References in the declaration itself, in a removed statement, in
            // a construction site, or in one of the class's own prototype
            // assignments disappear with that edit.
            let survives = usage.references.iter().any(|reference| {
                !crate::util::contains(*declaration, *reference)
                    && !covered
                        .iter()
                        .any(|cover| crate::util::contains(*cover, *reference))
                    && !classes.declarations.iter().any(|(owner, span)| {
                        (removed.contains(owner) || owner == name)
                            && crate::util::contains(*span, *reference)
                    })
                    && !usage.assignments.iter().any(|(owner, span)| {
                        (removed.contains(owner) || owner == name)
                            && crate::util::contains(*span, *reference)
                    })
            });
            if !survives {
                removed.insert(name.clone());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let assignments = usage
        .assignments
        .iter()
        .filter(|(owner, _)| removed.contains(owner))
        .map(|(_, span)| *span)
        .collect();
    let declarations = classes
        .declarations
        .iter()
        .filter(|(name, _)| removed.contains(name))
        .map(|(_, span)| *span)
        .collect();
    (assignments, declarations)
}

/// Finds statements that reference a removed payload binding and drops them.
#[derive(Default)]
struct Cleanup {
    names: BTreeSet<String>,
    /// Whole statements that only serve the payload.
    edits: Vec<Span>,
    /// Comma-separated pieces cut out of a statement that also carries live
    /// code. These are removed in place so the neighbours survive.
    cuts: Vec<Span>,
}

impl<'a> Visit<'a> for Cleanup {
    fn visit_expression_statement(&mut self, statement: &ExpressionStatement<'a>) {
        let mut references = NameRefs {
            names: &self.names,
            found: false,
        };
        references.visit_expression(&statement.expression);
        if !references.found {
            walk::walk_expression_statement(self, statement);
            return;
        }

        // Legacy single-line output often packs the payload call and the whole
        // program into one comma expression. Removing that statement would
        // delete the program with the scaffold.
        let mut expression = &statement.expression;
        while let Expression::ParenthesizedExpression(paren) = expression {
            expression = &paren.expression;
        }
        if let Expression::SequenceExpression(sequence) = expression {
            let selected: Vec<bool> = sequence
                .expressions
                .iter()
                .map(|item| {
                    let mut references = NameRefs {
                        names: &self.names,
                        found: false,
                    };
                    references.visit_expression(item);
                    references.found
                })
                .collect();
            if selected.iter().all(|selected| *selected) {
                self.edits.push(statement.span);
            } else {
                self.cuts
                    .extend(sequence_cuts(&sequence.expressions, &selected));
            }
            return;
        }
        self.edits.push(statement.span);
    }
}

/// Cuts the selected runs out of a comma-separated expression list, balancing
/// the commas so the surviving neighbours still parse.
fn sequence_cuts(items: &[Expression<'_>], selected: &[bool]) -> Vec<Span> {
    let mut cuts = Vec::new();
    let mut index = 0;
    while index < items.len() {
        if !selected[index] {
            index += 1;
            continue;
        }
        let start = index;
        while index + 1 < items.len() && selected[index + 1] {
            index += 1;
        }
        let end = index;
        let cut = if start == 0 {
            if end + 1 < items.len() {
                Span::new(items[0].span().start, items[end + 1].span().start)
            } else {
                Span::new(items[0].span().start, items[end].span().end)
            }
        } else {
            Span::new(items[start - 1].span().end, items[end].span().end)
        };
        cuts.push(cut);
        index += 1;
    }
    cuts
}

struct NameRefs<'n> {
    names: &'n BTreeSet<String>,
    found: bool,
}

impl<'a> Visit<'a> for NameRefs<'_> {
    fn visit_function(&mut self, _function: &Function<'a>, _flags: oxc_syntax::scope::ScopeFlags) {
        // References inside a nested function do not make the enclosing
        // statement payload-only; that function may be the program's handler.
    }

    fn visit_arrow_function_expression(&mut self, _function: &ArrowFunctionExpression<'a>) {}

    fn visit_identifier_reference(&mut self, identifier: &IdentifierReference<'a>) {
        if self.names.contains(identifier.name.as_str()) {
            self.found = true;
        }
        walk::walk_identifier_reference(self, identifier);
    }
}

/// Symbol-resolved references, call callee spans, and declared bindings for
/// deciding whether a self-defending factory has any live reader.
struct ReferenceIndex<'s, 'a> {
    semantic: &'s Semantic<'a>,
    references: Vec<(Span, Option<SymbolId>)>,
    callees: BTreeSet<Span>,
    bindings: Vec<(String, Span, Option<SymbolId>)>,
    /// Declarators of each variable declaration statement, with the binding
    /// each declares. A statement can mix a scaffolding factory with live
    /// siblings, so removal is decided per declarator.
    declarations: BTreeMap<Span, Vec<(Span, Option<SymbolId>)>>,
    statements: Vec<Span>,
}

impl<'a> Visit<'a> for ReferenceIndex<'_, 'a> {
    fn visit_statement(&mut self, statement: &Statement<'a>) {
        self.statements.push(statement.span());
        walk::walk_statement(self, statement);
        self.statements.pop();
    }

    fn visit_identifier_reference(&mut self, identifier: &IdentifierReference<'a>) {
        let symbol = identifier
            .reference_id
            .get()
            .and_then(|reference| self.semantic.scoping().get_reference(reference).symbol_id());
        self.references.push((identifier.span, symbol));
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if let Expression::Identifier(identifier) = &call.callee {
            self.callees.insert(identifier.span);
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_variable_declaration(&mut self, declaration: &VariableDeclaration<'a>) {
        if let Some(statement) = self.statements.last().copied() {
            let declarators = declaration
                .declarations
                .iter()
                .map(|declarator| {
                    let symbol = match &declarator.id {
                        BindingPattern::BindingIdentifier(identifier) => identifier.symbol_id.get(),
                        _ => None,
                    };
                    (declarator.span, symbol)
                })
                .collect();
            self.declarations.insert(statement, declarators);
        }
        walk::walk_variable_declaration(self, declaration);
    }

    fn visit_variable_declarator(&mut self, declarator: &VariableDeclarator<'a>) {
        if let BindingPattern::BindingIdentifier(identifier) = &declarator.id {
            self.bindings.push((
                identifier.name.as_str().to_owned(),
                identifier.span,
                identifier.symbol_id.get(),
            ));
        }
        walk::walk_variable_declarator(self, declarator);
    }
}

/// Direct statements of every program and function body.
#[derive(Default)]
struct BodyIndex {
    bodies: Vec<Vec<Span>>,
}

impl<'a> Visit<'a> for BodyIndex {
    fn visit_program(&mut self, program: &Program<'a>) {
        self.bodies.push(
            program
                .body
                .iter()
                .map(|statement| statement.span())
                .collect(),
        );
        walk::walk_program(self, program);
    }

    fn visit_function_body(&mut self, body: &FunctionBody<'a>) {
        self.bodies.push(
            body.statements
                .iter()
                .map(|statement| statement.span())
                .collect(),
        );
        walk::walk_function_body(self, body);
    }
}

/// Statements and declarators that can be deleted with the factory that
/// installs a neutralized self-defending payload.
///
/// A factory is only removable when every reference to it or to a binding
/// derived from its call is a call callee. In a live factory, the program also
/// reads the binding (`typeof guard`, passing it to a function); such a
/// reference keeps the whole chain and falls back to body neutralization.
fn removable_factories(
    program: &Program<'_>,
    semantic: &Semantic<'_>,
    factories: &[FactoryScaffold],
) -> (Vec<(Span, bool)>, BTreeSet<Span>) {
    if factories.is_empty() {
        return (Vec::new(), BTreeSet::new());
    }
    let mut references = ReferenceIndex {
        semantic,
        references: Vec::new(),
        callees: BTreeSet::new(),
        bindings: Vec::new(),
        declarations: BTreeMap::new(),
        statements: Vec::new(),
    };
    references.visit_program(program);
    let mut bodies = BodyIndex::default();
    bodies.visit_program(program);

    let mut spans = Vec::new();
    let mut cleared = BTreeSet::new();
    for factory in factories {
        let Some(body) = bodies
            .bodies
            .iter()
            .find(|body| body.contains(&factory.declaration))
        else {
            continue;
        };
        let Some(symbol) = references
            .bindings
            .iter()
            .find(|(name, span, _)| {
                name == &factory.name && crate::util::contains(factory.declaration, *span)
            })
            .and_then(|(_, _, symbol)| *symbol)
        else {
            continue;
        };
        let Some(selected) = removable_factory(body, factory, symbol, &references) else {
            continue;
        };
        spans.extend(selected);
        cleared.insert(factory.body);
    }
    spans.sort_by_key(|(span, _)| (span.start, span.end));
    spans.dedup_by(|left, right| left.0 == right.0);
    (spans, cleared)
}

/// Returns whether `span` contains a reference to a known binding, and whether
/// all of them are call callees.
///
/// `None` means a live read keeps the factory: removing the chain would break
/// a value the program still observes.
fn references_known(
    span: Span,
    known: &BTreeSet<SymbolId>,
    index: &ReferenceIndex<'_, '_>,
) -> Option<bool> {
    let mut found = false;
    for (reference_span, reference) in &index.references {
        if !crate::util::contains(span, *reference_span)
            || !reference.is_some_and(|reference| known.contains(&reference))
        {
            continue;
        }
        if !index.callees.contains(reference_span) {
            return None;
        }
        found = true;
    }
    Some(found)
}

/// Cuts the selected declarators out of a declaration, keeping the commas
/// balanced. Mirrors [`declarator_removal`] for a contiguous run.
fn declarator_cuts(declarators: &[(Span, Option<SymbolId>)], selected: &[bool]) -> Vec<Span> {
    let mut cuts = Vec::new();
    let mut index = 0;
    while index < declarators.len() {
        if !selected[index] {
            index += 1;
            continue;
        }
        let start = index;
        while index + 1 < declarators.len() && selected[index + 1] {
            index += 1;
        }
        let end = index;
        let cut = if start == 0 {
            if end + 1 < declarators.len() {
                Span::new(declarators[0].0.start, declarators[end + 1].0.start)
            } else {
                Span::new(declarators[0].0.start, declarators[end].0.end)
            }
        } else {
            Span::new(declarators[start - 1].0.end, declarators[end].0.end)
        };
        cuts.push(cut);
        index += 1;
    }
    cuts
}

fn removable_factory(
    body: &[Span],
    factory: &FactoryScaffold,
    symbol: SymbolId,
    index: &ReferenceIndex<'_, '_>,
) -> Option<Vec<(Span, bool)>> {
    // Remove the factory declarator, not every binding that shares its
    // declaration: `const decoder = a0_0x1a4c, guard = factory()` declares a
    // live decoder alias beside the scaffold.
    let declarators = index.declarations.get(&factory.declaration)?;
    let factory_declarator = declarators
        .iter()
        .find(|(_, binding)| *binding == Some(symbol))
        .map(|(span, _)| *span)?;
    let mut known = BTreeSet::from([symbol]);
    let mut selected: BTreeSet<Span> = BTreeSet::from([factory_declarator]);
    loop {
        let mut changed = false;
        for statement in body {
            if selected.contains(statement) {
                continue;
            }
            let Some(declarators) = index.declarations.get(statement) else {
                if references_known(*statement, &known, index)? {
                    selected.insert(*statement);
                    changed = true;
                }
                continue;
            };
            for (span, binding) in declarators {
                if selected.contains(span) {
                    continue;
                }
                if !references_known(*span, &known, index)? {
                    continue;
                }
                selected.insert(*span);
                if let Some(binding) = binding {
                    known.insert(*binding);
                }
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    // A reference outside the selected pieces would dangle once they are gone,
    // so removal is only safe when the chain is closed.
    for (span, reference) in &index.references {
        if reference.is_some_and(|reference| known.contains(&reference))
            && !selected
                .iter()
                .any(|candidate| crate::util::contains(*candidate, *span))
        {
            return None;
        }
    }

    let mut edits = Vec::new();
    for statement in body {
        let Some(declarators) = index.declarations.get(statement) else {
            if selected.contains(statement) {
                edits.push((*statement, true));
            }
            continue;
        };
        let chosen: Vec<bool> = declarators
            .iter()
            .map(|(span, _)| selected.contains(span))
            .collect();
        if chosen.iter().all(|chosen| *chosen) {
            edits.push((*statement, true));
        } else {
            edits.extend(
                declarator_cuts(declarators, &chosen)
                    .into_iter()
                    .map(|span| (span, false)),
            );
        }
    }
    Some(edits)
}

pub fn run(unit: &prism::SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    let mut classes = ClassNames::default();
    classes.visit_program(unit.program);

    let mut usages = Usages {
        classes: &classes.names,
        replacements: Vec::new(),
    };
    if !classes.names.is_empty() {
        usages.visit_program(unit.program);
    }

    let mut markers = MarkerObjects::default();
    markers.visit_program(unit.program);

    let mut scan = Scan {
        frames: Vec::new(),
        markers: &markers.objects,
        removals: Vec::new(),
        methods: 0,
        call_arguments: 0,
        neutralized: Vec::new(),
        factories: Vec::new(),
    };
    scan.visit_program(unit.program);
    let (factory_statements, cleared) =
        removable_factories(unit.program, unit.semantic, &scan.factories);

    let mut cleanup = Cleanup::default();
    for removal in &scan.removals {
        match &removal.name {
            Some(name) => {
                cleanup.names.insert(name.clone());
            }
            None => cleanup
                .names
                .extend(declared_names(unit.program, removal.span)),
        }
    }
    if !cleanup.names.is_empty() {
        cleanup.visit_program(unit.program);
    }

    for span in &usages.replacements {
        edits.push(
            Edit::new(span.start, span.end, "(0)").with_reason(crate::edits::EditReason::AntiDebug),
        );
        stats.antidebug += 1;
    }

    for span in &scan.neutralized {
        if cleared.contains(span) {
            continue;
        }
        edits.push(
            Edit::new(span.start, span.end, "{}").with_reason(crate::edits::EditReason::AntiDebug),
        );
        stats.antidebug += 1;
    }

    let mut covered: Vec<Span> = usages.replacements.clone();
    covered.extend(scan.removals.iter().map(|removal| removal.span));
    covered.extend(scan.neutralized.iter().copied());
    covered.extend(factory_statements.iter().map(|(span, _)| *span));
    let (class_assignments, class_declarations) =
        dead_class_edits(unit.program, &classes, &covered);
    for span in class_assignments {
        edits.push(
            Edit::new(span.start, span.end, "(0)").with_reason(crate::edits::EditReason::AntiDebug),
        );
        stats.antidebug += 1;
    }

    if !scan.removals.is_empty()
        || !scan.neutralized.is_empty()
        || !factory_statements.is_empty()
        || !cleanup.edits.is_empty()
        || !cleanup.cuts.is_empty()
        || !class_declarations.is_empty()
    {
        let mut spans: Vec<(Span, bool)> = scan
            .removals
            .iter()
            .map(|removal| (removal.span, removal.line))
            .collect();
        spans.extend(factory_statements);
        spans.extend(cleanup.edits.iter().map(|span| (*span, true)));
        spans.extend(cleanup.cuts.iter().map(|span| (*span, false)));
        spans.extend(class_declarations.into_iter().map(|span| (span, true)));
        spans.sort_by_key(|(span, _)| (span.start, span.end));
        for (span, line) in spans {
            let span = if line {
                crate::util::full_line(unit.source, span)
            } else {
                span
            };
            edits.push(
                Edit::new(span.start, span.end, "")
                    .with_reason(crate::edits::EditReason::AntiDebug),
            );
            stats.antidebug += 1;
        }
    }

    neutralize_generic_antidebug(unit, edits, stats);
}

fn neutralize_generic_antidebug(
    unit: &prism::SyntaxUnit<'_, '_>,
    edits: &mut Vec<Edit>,
    stats: &mut Stats,
) {
    let existing = crate::edits::merge_spans(edits);
    let mut scan = GenericAntiDebug {
        source: unit.source,
        semantic: unit.semantic,
        existing: &existing,
        extra: Vec::new(),
        stats,
    };
    scan.visit_program(unit.program);
    edits.extend(scan.extra);
}

struct GenericAntiDebug<'a, 'b, 'ast> {
    source: &'a str,
    semantic: &'a Semantic<'ast>,
    existing: &'b [(u32, u32)],
    extra: Vec<Edit>,
    stats: &'b mut Stats,
}

impl GenericAntiDebug<'_, '_, '_> {
    fn covered(&self, span: Span) -> bool {
        crate::edits::overlaps_any(self.existing, span)
            || self
                .extra
                .iter()
                .any(|e| span.start < e.end && e.start < span.end)
    }

    fn process_stmt_list(&mut self, stmts: &[Statement<'_>]) {
        let mut idx = 0usize;
        while idx < stmts.len() {
            // Pattern: `var t = <now>; debugger; if (<now> - t > K) { ... }`
            if idx + 2 < stmts.len()
                && let Some(timer_name) = extract_clock_binding(&stmts[idx])
                && matches!(&stmts[idx + 1], Statement::DebuggerStatement(_))
                && let Statement::IfStatement(if_stmt) = &stmts[idx + 2]
                && is_timing_delta_check(&if_stmt.test, timer_name)
                && !self.covered(stmts[idx + 1].span())
                && !self.covered(stmts[idx + 2].span())
            {
                let dbg_span = crate::util::full_line(self.source, stmts[idx + 1].span());
                self.extra.push(
                    Edit::new(dbg_span.start, dbg_span.end, "")
                        .with_reason(crate::edits::EditReason::AntiDebug),
                );
                let if_span = crate::util::full_line(self.source, stmts[idx + 2].span());
                self.extra.push(
                    Edit::new(if_span.start, if_span.end, "")
                        .with_reason(crate::edits::EditReason::AntiDebug),
                );
                self.stats.antidebug += 2;
                idx += 3;
                continue;
            }
            if let Statement::DebuggerStatement(dbg) = &stmts[idx]
                && !self.covered(dbg.span)
            {
                let span = crate::util::full_line(self.source, dbg.span);
                self.extra.push(
                    Edit::new(span.start, span.end, "")
                        .with_reason(crate::edits::EditReason::AntiDebug),
                );
                self.stats.antidebug += 1;
            }
            idx += 1;
        }
    }

    fn check_single_stmt_body(&mut self, stmt: &Statement<'_>) {
        if let Statement::DebuggerStatement(dbg) = stmt
            && !self.covered(dbg.span)
        {
            self.extra.push(
                Edit::new(dbg.span.start, dbg.span.end, ";")
                    .with_reason(crate::edits::EditReason::AntiDebug),
            );
            self.stats.antidebug += 1;
        }
    }
}

impl<'a> Visit<'a> for GenericAntiDebug<'_, '_, '_> {
    fn visit_program(&mut self, program: &Program<'a>) {
        self.process_stmt_list(&program.body);
        walk::walk_program(self, program);
    }

    fn visit_function_body(&mut self, body: &FunctionBody<'a>) {
        self.process_stmt_list(&body.statements);
        walk::walk_function_body(self, body);
    }

    fn visit_block_statement(&mut self, block: &BlockStatement<'a>) {
        self.process_stmt_list(&block.body);
        walk::walk_block_statement(self, block);
    }

    fn visit_switch_case(&mut self, case: &SwitchCase<'a>) {
        self.process_stmt_list(&case.consequent);
        walk::walk_switch_case(self, case);
    }

    fn visit_if_statement(&mut self, stmt: &IfStatement<'a>) {
        if !self.covered(stmt.span) && is_generic_antidebug_if(stmt, self.source) {
            let span = crate::util::full_line(self.source, stmt.span);
            self.extra.push(
                Edit::new(span.start, span.end, "")
                    .with_reason(crate::edits::EditReason::AntiDebug),
            );
            self.stats.antidebug += 1;
            return;
        }
        if !matches!(&stmt.consequent, Statement::BlockStatement(_)) {
            self.check_single_stmt_body(&stmt.consequent);
        }
        if let Some(alt) = &stmt.alternate
            && !matches!(alt, Statement::BlockStatement(_))
        {
            self.check_single_stmt_body(alt);
        }
        walk::walk_if_statement(self, stmt);
    }

    fn visit_while_statement(&mut self, stmt: &WhileStatement<'a>) {
        if !matches!(&stmt.body, Statement::BlockStatement(_)) {
            self.check_single_stmt_body(&stmt.body);
        }
        walk::walk_while_statement(self, stmt);
    }

    fn visit_for_statement(&mut self, stmt: &ForStatement<'a>) {
        if !matches!(&stmt.body, Statement::BlockStatement(_)) {
            self.check_single_stmt_body(&stmt.body);
        }
        walk::walk_for_statement(self, stmt);
    }

    fn visit_expression_statement(&mut self, stmt: &ExpressionStatement<'a>) {
        if !self.covered(stmt.span)
            && (is_constructed_debugger_call(&stmt.expression, self.semantic)
                || is_pure_debugger_timer(&stmt.expression, self.semantic)
                || is_generic_antidebug_expr_stmt(stmt, self.source))
        {
            let span = crate::util::full_line(self.source, stmt.span);
            self.extra.push(
                Edit::new(span.start, span.end, "")
                    .with_reason(crate::edits::EditReason::AntiDebug),
            );
            self.stats.antidebug += 1;
            return;
        }
        walk::walk_expression_statement(self, stmt);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if !self.covered(call.span)
            && (is_constructed_debugger_call_node(call, self.semantic)
                || is_pure_debugger_timer_node(call, self.semantic))
        {
            self.extra.push(
                Edit::new(call.span.start, call.span.end, "(0)")
                    .with_reason(crate::edits::EditReason::AntiDebug),
            );
            self.stats.antidebug += 1;
            return;
        }
        walk::walk_call_expression(self, call);
    }
}

fn is_constructed_debugger_call(expr: &Expression<'_>, semantic: &Semantic<'_>) -> bool {
    let Expression::CallExpression(call) = crate::util::strip_parens(expr) else {
        return false;
    };
    is_constructed_debugger_call_node(call, semantic)
}

fn is_constructed_debugger_call_node(call: &CallExpression<'_>, semantic: &Semantic<'_>) -> bool {
    is_debugger_ctor_invocation(&call.callee, &call.arguments, semantic)
}

fn is_debugger_ctor_invocation(
    callee: &Expression<'_>,
    args: &[Argument<'_>],
    semantic: &Semantic<'_>,
) -> bool {
    let inner = crate::util::strip_parens(callee);
    // `(function(){}).constructor("debugger")()`, `Function("debugger")()`,
    // `new Function("debugger")()`, `[]["filter"]["constructor"]("debugger")()`
    let _ = args;
    match inner {
        Expression::CallExpression(inner_call) => {
            is_function_ctor_of_debugger(inner_call, semantic)
        }
        Expression::NewExpression(new_expr) => is_new_function_ctor_of_debugger(new_expr, semantic),
        Expression::StaticMemberExpression(member)
            if matches!(member.property.name.as_str(), "call" | "apply") =>
        {
            match crate::util::strip_parens(&member.object) {
                Expression::CallExpression(inner_call) => {
                    is_function_ctor_of_debugger(inner_call, semantic)
                }
                Expression::NewExpression(new_expr) => {
                    is_new_function_ctor_of_debugger(new_expr, semantic)
                }
                _ => false,
            }
        }
        Expression::Identifier(id) if id.name.as_str() == "eval" => {
            let unshadowed = id
                .reference_id
                .get()
                .and_then(|r| semantic.scoping().get_reference(r).symbol_id())
                .is_none();
            unshadowed
                && args.len() == 1
                && args[0].as_expression().is_some_and(is_debugger_string_expr)
        }
        _ => false,
    }
}

fn is_function_ctor_of_debugger(call: &CallExpression<'_>, semantic: &Semantic<'_>) -> bool {
    if call.arguments.len() != 1
        || !call.arguments[0]
            .as_expression()
            .is_some_and(is_debugger_string_expr)
    {
        return false;
    }
    is_function_constructor_callee(&call.callee, semantic)
}

fn is_new_function_ctor_of_debugger(new_expr: &NewExpression<'_>, semantic: &Semantic<'_>) -> bool {
    if new_expr.arguments.len() != 1
        || !new_expr.arguments[0]
            .as_expression()
            .is_some_and(is_debugger_string_expr)
    {
        return false;
    }
    is_function_constructor_callee(&new_expr.callee, semantic)
}

fn is_function_constructor_callee(callee: &Expression<'_>, semantic: &Semantic<'_>) -> bool {
    match crate::util::strip_parens(callee) {
        Expression::Identifier(id) => {
            id.name.as_str() == "Function"
                && id
                    .reference_id
                    .get()
                    .and_then(|r| semantic.scoping().get_reference(r).symbol_id())
                    .is_none()
        }
        Expression::StaticMemberExpression(m) => m.property.name.as_str() == "constructor",
        Expression::ComputedMemberExpression(m) => {
            crate::util::static_member_key(&m.expression).as_deref() == Some("constructor")
        }
        _ => false,
    }
}

fn is_debugger_string_expr(expr: &Expression<'_>) -> bool {
    let Expression::StringLiteral(lit) = crate::util::strip_parens(expr) else {
        return false;
    };
    let Some(s) = lit.value.as_str() else {
        return false;
    };
    let t = s.trim().trim_end_matches(';').trim();
    t == "debugger"
}

fn is_pure_debugger_timer(expr: &Expression<'_>, semantic: &Semantic<'_>) -> bool {
    let Expression::CallExpression(call) = crate::util::strip_parens(expr) else {
        return false;
    };
    is_pure_debugger_timer_node(call, semantic)
}

fn is_pure_debugger_timer_node(call: &CallExpression<'_>, semantic: &Semantic<'_>) -> bool {
    let timer_name = match crate::util::strip_parens(&call.callee) {
        Expression::Identifier(id) => {
            let unshadowed = id
                .reference_id
                .get()
                .and_then(|r| semantic.scoping().get_reference(r).symbol_id())
                .is_none();
            if unshadowed {
                id.name.as_str()
            } else {
                return false;
            }
        }
        Expression::StaticMemberExpression(m) => m.property.name.as_str(),
        _ => return false,
    };
    if !matches!(timer_name, "setInterval" | "setTimeout") {
        return false;
    }
    let Some(cb) = call.arguments.first().and_then(Argument::as_expression) else {
        return false;
    };
    let stmts = match crate::util::strip_parens(cb) {
        Expression::FunctionExpression(f) => f.body.as_ref().map(|b| b.statements.as_slice()),
        Expression::ArrowFunctionExpression(a) => match &a.body {
            ArrowFunctionBody::FunctionBody(b) => Some(b.statements.as_slice()),
            other => {
                return other
                    .as_expression()
                    .is_some_and(|e| is_constructed_debugger_call(e, semantic));
            }
        },
        _ => None,
    };
    let Some(stmts) = stmts else {
        return false;
    };
    !stmts.is_empty()
        && stmts.iter().all(|s| match s {
            Statement::DebuggerStatement(_) | Statement::EmptyStatement(_) => true,
            Statement::ExpressionStatement(es) => {
                is_constructed_debugger_call(&es.expression, semantic)
            }
            _ => false,
        })
}

fn extract_clock_binding<'a>(stmt: &'a Statement<'a>) -> Option<&'a str> {
    match stmt {
        Statement::VariableDeclaration(decl) if decl.declarations.len() == 1 => {
            let d = &decl.declarations[0];
            let BindingPattern::BindingIdentifier(id) = &d.id else {
                return None;
            };
            let init = d.init.as_ref()?;
            is_clock_read(init).then_some(id.name.as_str())
        }
        Statement::ExpressionStatement(es) => {
            let Expression::AssignmentExpression(a) = crate::util::strip_parens(&es.expression)
            else {
                return None;
            };
            let AssignmentTarget::AssignmentTargetIdentifier(id) = &a.left else {
                return None;
            };
            is_clock_read(&a.right).then_some(id.name.as_str())
        }
        _ => None,
    }
}

fn is_clock_read(expr: &Expression<'_>) -> bool {
    let Expression::CallExpression(call) = crate::util::strip_parens(expr) else {
        return false;
    };
    let Expression::StaticMemberExpression(m) = crate::util::strip_parens(&call.callee) else {
        return false;
    };
    matches!(
        (&m.object, m.property.name.as_str()),
        (Expression::Identifier(obj), "now")
            if matches!(obj.name.as_str(), "Date" | "performance")
    ) || (m.property.name.as_str() == "getTime"
        && matches!(crate::util::strip_parens(&m.object), Expression::NewExpression(new_expr)
            if matches!(crate::util::strip_parens(&new_expr.callee), Expression::Identifier(id) if id.name.as_str() == "Date")))
}

fn is_timing_delta_check(expr: &Expression<'_>, timer_name: &str) -> bool {
    let Expression::BinaryExpression(b) = crate::util::strip_parens(expr) else {
        return false;
    };
    if !matches!(
        b.operator,
        oxc_syntax::operator::BinaryOperator::GreaterThan
            | oxc_syntax::operator::BinaryOperator::GreaterEqualThan
    ) {
        return false;
    }
    let Expression::BinaryExpression(diff) = crate::util::strip_parens(&b.left) else {
        return false;
    };
    diff.operator == oxc_syntax::operator::BinaryOperator::Subtraction
        && is_clock_read(&diff.left)
        && matches!(
            crate::util::strip_parens(&diff.right),
            Expression::Identifier(id) if id.name.as_str() == timer_name
        )
}

fn declared_names(program: &Program<'_>, span: Span) -> Vec<String> {
    let mut scan = NameScan {
        span,
        names: Vec::new(),
    };
    scan.visit_program(program);
    scan.names
}

struct NameScan {
    span: Span,
    names: Vec<String>,
}

impl<'a> Visit<'a> for NameScan {
    fn visit_variable_declaration(&mut self, declaration: &VariableDeclaration<'a>) {
        if declaration.span() == self.span {
            for declarator in &declaration.declarations {
                if let BindingPattern::BindingIdentifier(identifier) = &declarator.id {
                    self.names.push(identifier.name.as_str().to_owned());
                }
            }
        }
        walk::walk_variable_declaration(self, declaration);
    }
}

const MAX_GENERIC_ANTIDEBUG_STMT_BYTES: u32 = 4096;
const MAX_GENERIC_ANTIDEBUG_EXPR_BYTES: u32 = 2048;

fn is_devtools_dimension_delta(test_text: &str) -> bool {
    (test_text.contains("outerWidth") && test_text.contains("innerWidth"))
        || (test_text.contains("outerHeight") && test_text.contains("innerHeight"))
}

fn is_generic_antidebug_if(stmt: &IfStatement<'_>, source: &str) -> bool {
    if stmt.span.size() > MAX_GENERIC_ANTIDEBUG_STMT_BYTES {
        return false;
    }
    let test_text = crate::util::slice(source, stmt.test.span());
    is_devtools_dimension_delta(test_text) || is_tostring_newline_trap(test_text)
}

fn is_generic_antidebug_expr_stmt(stmt: &ExpressionStatement<'_>, source: &str) -> bool {
    is_prepare_stack_trace_expr(&stmt.expression)
        || is_console_getter_trap_call(&stmt.expression, stmt.span, source)
        || is_small_tostring_newline_iife(&stmt.expression, stmt.span, source)
}

fn is_prepare_stack_trace_expr(expr: &Expression<'_>) -> bool {
    match crate::util::strip_parens(expr) {
        Expression::AssignmentExpression(assign) => matches!(
            &assign.left,
            AssignmentTarget::StaticMemberExpression(member)
                if member.property.name.as_str() == "prepareStackTrace"
        ),
        Expression::CallExpression(call) => {
            is_define_property_callee(&call.callee)
                && matches!(
                    call.arguments.first().and_then(Argument::as_expression).map(crate::util::strip_parens),
                    Some(Expression::Identifier(id)) if id.name.as_str() == "Error"
                )
                && call
                    .arguments
                    .get(1)
                    .and_then(Argument::as_expression)
                    .and_then(crate::util::static_member_key)
                    .as_deref()
                    == Some("prepareStackTrace")
        }
        _ => false,
    }
}

fn is_define_property_callee(expr: &Expression<'_>) -> bool {
    let Expression::StaticMemberExpression(member) = crate::util::strip_parens(expr) else {
        return false;
    };
    member.property.name.as_str() == "defineProperty"
        && matches!(
            crate::util::strip_parens(&member.object),
            Expression::Identifier(id) if matches!(id.name.as_str(), "Object" | "Reflect")
        )
}

fn is_console_getter_trap_call(expr: &Expression<'_>, stmt_span: Span, source: &str) -> bool {
    if stmt_span.size() > MAX_GENERIC_ANTIDEBUG_EXPR_BYTES {
        return false;
    }
    let Expression::CallExpression(call) = crate::util::strip_parens(expr) else {
        return false;
    };
    if is_define_property_callee(&call.callee) {
        let targets_console = matches!(
            call.arguments.first().and_then(Argument::as_expression).map(crate::util::strip_parens),
            Some(Expression::Identifier(id)) if id.name.as_str() == "console"
        );
        if targets_console {
            let text = crate::util::slice(source, stmt_span);
            return text.contains("get:") || text.contains("get :") || text.contains("get(");
        }
        return false;
    }
    if let Expression::StaticMemberExpression(member) = crate::util::strip_parens(&call.callee)
        && matches!(crate::util::strip_parens(&member.object), Expression::Identifier(id) if id.name.as_str() == "console")
        && matches!(
            member.property.name.as_str(),
            "__defineGetter__" | "__lookupGetter__"
        )
    {
        return true;
    }
    false
}

fn is_small_tostring_newline_iife(expr: &Expression<'_>, stmt_span: Span, source: &str) -> bool {
    if stmt_span.size() > MAX_GENERIC_ANTIDEBUG_EXPR_BYTES {
        return false;
    }
    let inner = match crate::util::strip_parens(expr) {
        Expression::UnaryExpression(un) => crate::util::strip_parens(&un.argument),
        other => other,
    };
    let Expression::CallExpression(call) = inner else {
        return false;
    };
    let has_module_wrapper_arg = call.arguments.iter().any(|arg| {
        matches!(
            arg.as_expression().map(crate::util::strip_parens),
            Some(Expression::Identifier(id))
                if matches!(id.name.as_str(), "module" | "exports" | "require")
        )
    });
    if has_module_wrapper_arg {
        return false;
    }
    let is_small_closure = match crate::util::strip_parens(&call.callee) {
        Expression::FunctionExpression(func) => func
            .body
            .as_ref()
            .is_some_and(|body| body.statements.len() <= 8),
        Expression::ArrowFunctionExpression(arrow) => {
            arrow.body.as_expression().is_some()
                || matches!(&arrow.body, ArrowFunctionBody::FunctionBody(body) if body.statements.len() <= 8)
        }
        _ => false,
    };
    is_small_closure && is_tostring_newline_trap(crate::util::slice(source, stmt_span))
}

fn is_tostring_newline_trap(text: &str) -> bool {
    if text.contains("eval(") {
        return false;
    }
    let has_tostring_check = text.contains(".toString()")
        && (text.contains("indexOf")
            || text.contains("includes")
            || text.contains("search")
            || text.contains("match")
            || text.contains(".test(")
            || text.contains(".split")
            || text.contains(".length")
            || text.contains(".replace"));
    let has_newline_pat = text.contains("\\n")
        || text.contains("\\r")
        || text.contains("/\\n")
        || text.contains("\\s");
    has_tostring_check
        && has_newline_pat
        && (text.contains("function") || text.contains("Function") || text.contains("return"))
}
