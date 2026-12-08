//! Inlines object-property wrappers left by control-flow flattening.
//!
//! Control-flow flattening replaces an operator with a call through a local
//! object:
//!
//! ```js
//! const ops = {
//!   add: function (a, b) { return a + b; },
//!   unused: "kept as data",
//! };
//! console.log(ops.add("x", name));
//! ```
//!
//! The object is data that only exists to be called. When every reference to
//! the binding is such a call, the wrapper forwards each parameter exactly
//! once in argument order, and the object's other properties are inert, the
//! body can be substituted at the call site and the declaration removed.
//!
//! Evaluation order is what makes the substitution safe. Arguments are
//! evaluated left to right before the call; requiring every parameter to
//! appear once, in the same order, leaves that sequence unchanged. A wrapper
//! that reorders, duplicates, or drops a parameter keeps its object.

use std::collections::{BTreeMap, BTreeSet};

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::{Semantic, SymbolId};
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::UnaryOperator;

use crate::edits::Edit;
use crate::transform::Stats;

/// One object binding whose properties may be inlined at their call sites.
struct Candidate {
    symbol: SymbolId,
    /// Span of the declaration statement, used when it only declares this
    /// binding.
    statement: Span,
    /// Span of the binding's declarator, used to cut it out of a shared
    /// declaration.
    declarator: Span,
    declarators: Vec<Span>,
    index: usize,
    /// Function-valued properties that can be substituted, by static key.
    wrappers: BTreeMap<String, Wrapper>,
}

/// A function whose body is a single returned expression.
struct Wrapper {
    /// Span of the returned expression.
    body: Span,
    /// Every parameter read in `body`, in source order.
    uses: Vec<(Span, usize)>,
    parameters: usize,
}

/// One `obj.key(...)` call site.
struct Site {
    /// Span of the identifier that reads the object.
    object: Span,
    key: String,
    call: Span,
    /// Argument spans; `None` for a spread element. The flag marks arguments
    /// that need parentheses when substituted into the body.
    arguments: Vec<Option<(Span, bool)>>,
    /// Whether each argument is syntactically pure (no observable effects).
    /// Only pure arguments make a parameter-reordering wrapper safe to inline,
    /// because the substitution changes the order in which arguments evaluate.
    arg_pure: Vec<bool>,
}

struct Scan<'s, 'a> {
    semantic: &'s Semantic<'a>,
    statements: Vec<Option<Span>>,
    candidates: Vec<Candidate>,
}

impl<'a> Visit<'a> for Scan<'_, 'a> {
    fn visit_statement(&mut self, statement: &Statement<'a>) {
        let declaration = match statement {
            Statement::VariableDeclaration(declaration) => Some(declaration.span()),
            _ => None,
        };
        self.statements.push(declaration);
        walk::walk_statement(self, statement);
        self.statements.pop();
    }

    fn visit_variable_declaration(&mut self, declaration: &VariableDeclaration<'a>) {
        if self.statements.last().copied().flatten() == Some(declaration.span()) {
            collect_candidates(self.semantic, declaration, &mut self.candidates);
        }
        walk::walk_variable_declaration(self, declaration);
    }
}

fn collect_candidates(
    semantic: &Semantic<'_>,
    declaration: &VariableDeclaration<'_>,
    out: &mut Vec<Candidate>,
) {
    let declarators: Vec<Span> = declaration
        .declarations
        .iter()
        .map(|declarator| declarator.span)
        .collect();
    for (index, declarator) in declaration.declarations.iter().enumerate() {
        let BindingPattern::BindingIdentifier(identifier) = &declarator.id else {
            continue;
        };
        let Some(symbol) = identifier.symbol_id.get() else {
            continue;
        };
        let Some(Expression::ObjectExpression(object)) = &declarator.init else {
            continue;
        };
        let mut wrappers = BTreeMap::new();
        let mut valid = true;
        for property in &object.properties {
            let ObjectPropertyKind::ObjectProperty(property) = property else {
                valid = false;
                break;
            };
            // A computed or shorthand key evaluates an expression while the
            // object is created. Removing the declaration would drop it.
            if property.computed || property.shorthand || property.kind != PropertyKind::Init {
                valid = false;
                break;
            }
            let Some(key) = crate::util::static_key(&property.key) else {
                valid = false;
                break;
            };
            if !inert(&property.value) {
                valid = false;
                break;
            }
            if let Some(wrapper) = wrapper(semantic, &property.value) {
                wrappers.insert(key, wrapper);
            }
        }
        if !valid || wrappers.is_empty() {
            continue;
        }
        out.push(Candidate {
            symbol,
            statement: declaration.span(),
            declarator: declarator.span,
            declarators: declarators.clone(),
            index,
            wrappers,
        });
    }
}

/// True when evaluating the expression cannot do anything but build data.
fn inert(expression: &Expression<'_>) -> bool {
    match expression {
        Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_)
        | Expression::BigIntLiteral(_)
        | Expression::RegExpLiteral(_)
        | Expression::FunctionExpression(_)
        | Expression::ArrowFunctionExpression(_) => true,
        Expression::TemplateLiteral(template) => template.expressions.iter().all(inert),
        Expression::ArrayExpression(array) => array.elements.iter().all(|element| match element {
            ArrayExpressionElement::SpreadElement(_) => false,
            _ => element.as_expression().is_none_or(inert),
        }),
        Expression::ObjectExpression(object) => object.properties.iter().all(|property| {
            let ObjectPropertyKind::ObjectProperty(property) = property else {
                return false;
            };
            !property.computed && !property.shorthand && inert(&property.value)
        }),
        Expression::UnaryExpression(unary) => {
            unary.operator != UnaryOperator::Delete && inert(&unary.argument)
        }
        Expression::BinaryExpression(binary) => inert(&binary.left) && inert(&binary.right),
        Expression::ParenthesizedExpression(paren) => inert(&paren.expression),
        _ => false,
    }
}

/// Extracts a wrapper whose body is one returned expression.
fn wrapper(semantic: &Semantic<'_>, expression: &Expression<'_>) -> Option<Wrapper> {
    let (parameters, body) = match expression {
        Expression::FunctionExpression(function) => {
            if function.r#async || function.generator {
                return None;
            }
            (
                function.params.as_ref(),
                return_expression(function.body.as_ref()?)?,
            )
        }
        Expression::ArrowFunctionExpression(arrow) => {
            if arrow.r#async {
                return None;
            }
            (arrow.params.as_ref(), arrow_expression(&arrow.body)?)
        }
        _ => return None,
    };
    if parameters.rest.is_some() {
        return None;
    }
    let mut symbols = Vec::with_capacity(parameters.items.len());
    for parameter in &parameters.items {
        if parameter.initializer.is_some() {
            return None;
        }
        let BindingPattern::BindingIdentifier(identifier) = &parameter.pattern else {
            return None;
        };
        symbols.push(identifier.symbol_id.get()?);
    }

    let mut scan = BodyScan {
        semantic,
        params: &symbols,
        uses: Vec::new(),
        bad: false,
    };
    scan.visit_expression(body);
    if scan.bad {
        return None;
    }
    // Every parameter must be used exactly once. The call evaluates its
    // arguments left to right, so an in-order wrapper preserves that order.
    // A reordered wrapper is still a candidate: it inlines only when every
    // argument at the call site is pure, which `run` checks per site.
    let order: Vec<usize> = scan.uses.iter().map(|(_, index)| *index).collect();
    let expected: Vec<usize> = (0..symbols.len()).collect();
    let mut sorted = order.clone();
    sorted.sort_unstable();
    if sorted != expected {
        return None;
    }
    Some(Wrapper {
        body: body.span(),
        uses: scan.uses,
        parameters: symbols.len(),
    })
}

fn return_expression<'a>(body: &'a FunctionBody<'a>) -> Option<&'a Expression<'a>> {
    let [Statement::ReturnStatement(statement)] = body.statements.as_slice() else {
        return None;
    };
    statement.argument.as_ref()
}

fn arrow_expression<'a>(body: &'a ArrowFunctionBody<'a>) -> Option<&'a Expression<'a>> {
    match body {
        ArrowFunctionBody::FunctionBody(body) => return_expression(body),
        other => other.as_expression(),
    }
}

struct BodyScan<'s, 'p, 'a> {
    semantic: &'s Semantic<'a>,
    params: &'p [SymbolId],
    uses: Vec<(Span, usize)>,
    bad: bool,
}

impl<'a> Visit<'a> for BodyScan<'_, '_, 'a> {
    fn visit_identifier_reference(&mut self, identifier: &IdentifierReference<'a>) {
        let Some(symbol) = symbol_of(self.semantic, identifier) else {
            self.bad = true;
            return;
        };
        let Some(index) = self.params.iter().position(|param| *param == symbol) else {
            // A free identifier would resolve in the declaration's scope, not
            // at the call site.
            self.bad = true;
            return;
        };
        self.uses.push((identifier.span, index));
    }

    fn visit_logical_expression(&mut self, _expression: &LogicalExpression<'a>) {
        // Short-circuiting (`a && b`, `a || b`, `a ?? b`) would skip evaluating
        // the right argument that a wrapper call always evaluated eagerly.
        self.bad = true;
    }

    fn visit_conditional_expression(&mut self, _expression: &ConditionalExpression<'a>) {
        self.bad = true;
    }

    fn visit_this_expression(&mut self, _expression: &ThisExpression) {
        self.bad = true;
    }

    fn visit_assignment_expression(&mut self, _expression: &AssignmentExpression<'a>) {
        self.bad = true;
    }

    fn visit_update_expression(&mut self, _expression: &UpdateExpression<'a>) {
        self.bad = true;
    }

    fn visit_await_expression(&mut self, _expression: &AwaitExpression<'a>) {
        self.bad = true;
    }

    fn visit_yield_expression(&mut self, _expression: &YieldExpression<'a>) {
        self.bad = true;
    }

    fn visit_function(&mut self, _function: &Function<'a>, _flags: oxc_syntax::scope::ScopeFlags) {
        self.bad = true;
    }

    fn visit_arrow_function_expression(&mut self, _expression: &ArrowFunctionExpression<'a>) {
        self.bad = true;
    }

    fn visit_class(&mut self, _class: &Class<'a>) {
        self.bad = true;
    }
}

struct Usage<'s, 'a> {
    semantic: &'s Semantic<'a>,
    references: BTreeMap<SymbolId, Vec<Span>>,
    /// Spans of object identifiers that appear strictly as the object of a
    /// read-only member expression (not mutated via assign/update/delete).
    member_reads: BTreeMap<SymbolId, BTreeSet<Span>>,
    lhs_spans: BTreeSet<(u32, u32)>,
    sites: Vec<(SymbolId, Site)>,
}

impl<'a> Visit<'a> for Usage<'_, 'a> {
    fn visit_assignment_expression(&mut self, assign: &AssignmentExpression<'a>) {
        let span = assign.left.span();
        self.lhs_spans.insert((span.start, span.end));
        walk::walk_assignment_expression(self, assign);
    }

    fn visit_update_expression(&mut self, update: &UpdateExpression<'a>) {
        let span = update.argument.span();
        self.lhs_spans.insert((span.start, span.end));
        walk::walk_update_expression(self, update);
    }

    fn visit_unary_expression(&mut self, unary: &UnaryExpression<'a>) {
        if unary.operator == UnaryOperator::Delete {
            let span = unary.argument.span();
            self.lhs_spans.insert((span.start, span.end));
        }
        walk::walk_unary_expression(self, unary);
    }

    fn visit_identifier_reference(&mut self, identifier: &IdentifierReference<'a>) {
        let Some(symbol) = symbol_of(self.semantic, identifier) else {
            return;
        };
        self.references
            .entry(symbol)
            .or_default()
            .push(identifier.span);
    }

    fn visit_static_member_expression(&mut self, member: &StaticMemberExpression<'a>) {
        if !self
            .lhs_spans
            .contains(&(member.span.start, member.span.end))
            && let Expression::Identifier(object) = &member.object
            && let Some(symbol) = symbol_of(self.semantic, object)
        {
            self.member_reads
                .entry(symbol)
                .or_default()
                .insert(object.span);
        }
        walk::walk_static_member_expression(self, member);
    }

    fn visit_computed_member_expression(&mut self, member: &ComputedMemberExpression<'a>) {
        if !self
            .lhs_spans
            .contains(&(member.span.start, member.span.end))
            && let Expression::Identifier(object) = &member.object
            && let Some(symbol) = symbol_of(self.semantic, object)
        {
            self.member_reads
                .entry(symbol)
                .or_default()
                .insert(object.span);
        }
        walk::walk_computed_member_expression(self, member);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if !call.optional
            && let Some((symbol, object, key)) = member_call(self.semantic, &call.callee)
        {
            let arguments = call
                .arguments
                .iter()
                .map(|argument| match argument {
                    Argument::SpreadElement(_) => None,
                    other => Some((other.span(), needs_parentheses(other))),
                })
                .collect();
            let arg_pure = call
                .arguments
                .iter()
                .map(|argument| {
                    argument
                        .as_expression()
                        .is_some_and(crate::util::is_pure_expression)
                })
                .collect();
            self.sites.push((
                symbol,
                Site {
                    object,
                    key,
                    call: call.span,
                    arguments,
                    arg_pure,
                },
            ));
        }
        walk::walk_call_expression(self, call);
    }
}

fn symbol_of(semantic: &Semantic<'_>, identifier: &IdentifierReference<'_>) -> Option<SymbolId> {
    let reference = identifier.reference_id.get()?;
    semantic.scoping().get_reference(reference).symbol_id()
}

/// The object binding and property key of `obj.key` used as a callee.
fn member_call(
    semantic: &Semantic<'_>,
    callee: &Expression<'_>,
) -> Option<(SymbolId, Span, String)> {
    let (object, key) = match callee {
        Expression::StaticMemberExpression(member) => {
            (&member.object, member.property.name.as_str().to_owned())
        }
        Expression::ComputedMemberExpression(member) => {
            let key = crate::util::static_member_key(&member.expression)?;
            (&member.object, key)
        }
        _ => return None,
    };
    let Expression::Identifier(identifier) = object else {
        return None;
    };
    Some((symbol_of(semantic, identifier)?, identifier.span, key))
}

/// Renders a wrapper body with its parameters replaced by the call's
/// arguments, parenthesised where precedence requires it.
fn render(source: &str, wrapper: &Wrapper, site: &Site) -> Option<String> {
    if site.arguments.len() != wrapper.parameters {
        return None;
    }
    let mut uses = wrapper.uses.clone();
    uses.sort_by_key(|(span, _)| span.start);
    let mut text = String::new();
    let mut cursor = wrapper.body.start as usize;
    for (span, index) in uses {
        let start = span.start as usize;
        let end = span.end as usize;
        if start < cursor || end > source.len() {
            return None;
        }
        let (argument_span, parentheses) = site.arguments.get(index).copied().flatten()?;
        text.push_str(&source[cursor..start]);
        let argument = crate::util::slice(source, argument_span);
        if parentheses {
            text.push('(');
            text.push_str(argument);
            text.push(')');
        } else {
            text.push_str(argument);
        }
        cursor = end;
    }
    text.push_str(crate::util::slice(
        source,
        Span::new(cursor as u32, wrapper.body.end),
    ));
    Some(text)
}

fn needs_parentheses(argument: &Argument<'_>) -> bool {
    !matches!(
        argument,
        Argument::Identifier(_)
            | Argument::NumericLiteral(_)
            | Argument::StringLiteral(_)
            | Argument::BooleanLiteral(_)
            | Argument::NullLiteral(_)
            | Argument::ThisExpression(_)
            | Argument::ParenthesizedExpression(_)
    )
}

/// Cuts one declarator out of a declaration, keeping the commas balanced.
fn declarator_cut(declarators: &[Span], index: usize) -> Span {
    if index == 0 {
        Span::new(declarators[0].start, declarators[1].start)
    } else {
        Span::new(declarators[index - 1].end, declarators[index].end)
    }
}

pub fn run(unit: &prism::SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    if crate::util::observes_bindings(unit.semantic) {
        //low-k
        return;
    }
    let prior_spans = crate::edits::merge_spans(edits);
    let mut scan = Scan {
        semantic: unit.semantic,
        statements: Vec::new(),
        candidates: Vec::new(),
    };
    scan.visit_program(unit.program);
    if scan.candidates.is_empty() {
        return;
    }
    let mut usage = Usage {
        semantic: unit.semantic,
        references: BTreeMap::new(),
        member_reads: BTreeMap::new(),
        lhs_spans: BTreeSet::new(),
        sites: Vec::new(),
    };
    usage.visit_program(unit.program);

    for candidate in &scan.candidates {
        if unit
            .semantic
            .symbol_references(candidate.symbol)
            .any(|r| r.is_write())
        {
            continue;
        }
        let sites: Vec<&Site> = usage
            .sites
            .iter()
            .filter(|(symbol, _)| *symbol == candidate.symbol)
            .map(|(_, site)| site)
            .collect();
        if sites.is_empty() {
            // No calls to inline. An unused object is the dead-code pass's
            // business, not this one's.
            continue;
        }
        let refs = usage
            .references
            .get(&candidate.symbol)
            .cloned()
            .unwrap_or_default();
        let member_reads = usage.member_reads.get(&candidate.symbol);
        // The object must never escape or be mutated: every reference outside
        // this declarator must be a read-only member access (either a call site
        // we inline or a property read that keeps the object alive until dead
        // branches or constant propagation remove it).
        let escaped = refs.iter().any(|reference| {
            !crate::util::contains(candidate.declarator, *reference)
                && !sites.iter().any(|site| site.object == *reference)
                && !member_reads.is_some_and(|set| set.contains(reference))
        });
        if escaped {
            continue;
        }

        let mut edits_for_candidate = Vec::new();
        let mut inlined_objects = BTreeSet::new();
        let mut inlined_calls = Vec::new();
        for site in &sites {
            if crate::edits::overlaps_any(&prior_spans, site.call) {
                continue;
            }
            let Some(wrapper) = candidate.wrappers.get(&site.key) else {
                continue;
            };
            let identity: Vec<usize> = (0..wrapper.parameters).collect();
            let reordered = wrapper
                .uses
                .iter()
                .map(|(_, index)| *index)
                .collect::<Vec<_>>()
                != identity;
            if reordered && !site.arg_pure.iter().all(|&pure| pure) {
                continue;
            }
            let Some(text) = render(unit.source, wrapper, site) else {
                continue;
            };
            edits_for_candidate.push(Edit::new(
                site.call.start,
                site.call.end,
                format!("({text})"),
            ));
            inlined_objects.insert(site.object);
            inlined_calls.push(site.call);
        }
        if edits_for_candidate.is_empty() {
            continue;
        }

        // Only remove the declaration when every single reference outside this
        // declarator was replaced AND no inlined call was nested inside another
        // inlined call (whose outer edit would drop the inner edit this round).
        let all_replaced = refs.iter().all(|reference| {
            crate::util::contains(candidate.declarator, *reference)
                || inlined_objects.contains(reference)
        });
        let has_nested = inlined_calls.iter().any(|outer| {
            inlined_calls
                .iter()
                .any(|inner| inner != outer && crate::util::contains(*outer, *inner))
        });
        if all_replaced && !has_nested {
            let removal = if candidate.declarators.len() == 1 {
                crate::util::full_line(unit.source, candidate.statement)
            } else {
                declarator_cut(&candidate.declarators, candidate.index)
            };
            edits_for_candidate.push(Edit::new(removal.start, removal.end, ""));
        }
        stats.wrappers += inlined_calls.len();
        edits.extend(edits_for_candidate);
    }
}
