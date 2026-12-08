//! Static dispatch specialization.
//!
//! Control-flow flattening turns straight-line code into calls such as
//! `J(ax, r, t, u)`, where `J` is a dispatcher and `ax` is one opcode. The
//! dispatcher's body is a long conditional chain; only one arm runs. Folding
//! the call would recover the original expression, but the interpreter's call
//! folder requires every argument to be constant, and these arguments are
//! runtime values.
//!
//! This module recovers the arm without running the call. [`analyze`] verifies
//! the arm can be moved to the call site, [`stable`] checks that repeating an
//! argument read cannot observe a different value, and [`render`] substitutes
//! the call arguments for the callee parameters. The caller still requires the
//! path's earlier expressions to be side-effect free, but the selected arm may
//! have effects of its own: moving it to the call site keeps the order between
//! those effects and the (stable) argument reads.
//!
//! The substitution keeps the arm's source text, so comments and formatting
//! survive and the result can be checked in place.

use std::collections::{BTreeMap, BTreeSet};

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::Semantic;
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::UnaryOperator;
use oxc_syntax::symbol::SymbolId;

/// Bindings of one dispatcher declaration.
#[derive(Clone)]
pub(crate) struct Parameters<'a> {
    pub(super) names: Vec<&'a str>,
    /// Symbol of each parameter, so a reference can be mapped to its position.
    pub(super) symbols: BTreeMap<SymbolId, usize>,
    /// Body bindings other than parameters. The arm cannot be moved to a call
    /// site while it reads one of these, because the declaration stays behind.
    pub(super) locals: BTreeSet<String>,
}

/// Describes a callable declaration with simple parameter names.
pub(super) fn parameters<'a>(function: &'a Function<'a>) -> Option<Parameters<'a>> {
    if function.params.rest.is_some() {
        return None;
    }
    let mut names = Vec::with_capacity(function.params.items.len());
    let mut symbols = BTreeMap::new();
    for (index, parameter) in function.params.items.iter().enumerate() {
        // A default initializer runs before the body and would need its own
        // evaluation-order model.
        if parameter.initializer.is_some() {
            return None;
        }
        let BindingPattern::BindingIdentifier(identifier) = &parameter.pattern else {
            return None;
        };
        let symbol = identifier.symbol_id.get()?;
        names.push(identifier.name.as_str());
        symbols.insert(symbol, index);
    }
    let scope = super::AliasScope::for_function(function);
    let params: BTreeSet<&str> = names.iter().copied().collect();
    let locals = scope
        .bindings
        .into_keys()
        .filter(|name| !params.contains(name.as_str()))
        .collect();
    Some(Parameters {
        names,
        symbols,
        locals,
    })
}

/// True when an argument can be re-read after the arm has run.
///
/// The call evaluates every argument before entering the dispatcher. Moving
/// the arm to the call site replaces each parameter with its argument, so an
/// argument the arm uses may be evaluated later. A literal is fixed. A binding
/// is fixed when no code assigns it and its value is therefore the same at
/// every read; object contents can still change, but both versions share the
/// reference. Calls, member reads, and writes are rejected: they have effects,
/// can throw, or can observe state the arm changed.
pub(super) fn stable(expression: &Expression<'_>, semantic: &Semantic<'_>) -> bool {
    match expression {
        Expression::Identifier(identifier) => {
            if matches!(identifier.name.as_str(), "undefined" | "NaN" | "Infinity") {
                return true;
            }
            let Some(reference) = identifier.reference_id.get() else {
                return false;
            };
            let Some(symbol) = semantic.scoping().get_reference(reference).symbol_id() else {
                return false;
            };
            !semantic.scoping().symbol_is_mutated(symbol)
        }
        Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_)
        | Expression::BigIntLiteral(_) => true,
        Expression::ParenthesizedExpression(paren) => stable(&paren.expression, semantic),
        Expression::TSAsExpression(ts) => stable(&ts.expression, semantic),
        Expression::TSSatisfiesExpression(ts) => stable(&ts.expression, semantic),
        Expression::TSNonNullExpression(ts) => stable(&ts.expression, semantic),
        Expression::TSTypeAssertion(ts) => stable(&ts.expression, semantic),
        Expression::UnaryExpression(unary)
            if matches!(
                unary.operator,
                UnaryOperator::Typeof | UnaryOperator::LogicalNot
            ) =>
        {
            stable(&unary.argument, semantic)
        }
        _ => false,
    }
}

/// True when `expression` has no calls, assignments, updates, or control-flow
/// short-circuits that could mutate bindings in the caller scope.
fn is_arm_mutation_free(expression: &Expression<'_>) -> bool {
    struct PureArmScan {
        ok: bool,
    }
    impl<'a> Visit<'a> for PureArmScan {
        fn visit_call_expression(&mut self, _: &CallExpression<'a>) {
            self.ok = false;
        }
        fn visit_new_expression(&mut self, _: &NewExpression<'a>) {
            self.ok = false;
        }
        fn visit_assignment_expression(&mut self, _: &AssignmentExpression<'a>) {
            self.ok = false;
        }
        fn visit_update_expression(&mut self, _: &UpdateExpression<'a>) {
            self.ok = false;
        }
        fn visit_sequence_expression(&mut self, _: &SequenceExpression<'a>) {
            self.ok = false;
        }
        fn visit_function(&mut self, _: &Function<'a>, _: oxc_syntax::scope::ScopeFlags) {
            self.ok = false;
        }
        fn visit_arrow_function_expression(&mut self, _: &ArrowFunctionExpression<'a>) {
            self.ok = false;
        }
        fn visit_unary_expression(&mut self, unary: &UnaryExpression<'a>) {
            if unary.operator == UnaryOperator::Delete {
                self.ok = false;
                return;
            }
            walk::walk_unary_expression(self, unary);
        }
    }
    let mut scan = PureArmScan { ok: true };
    scan.visit_expression(expression);
    scan.ok
}

fn is_pure_local_ident(expression: &Expression<'_>, semantic: &Semantic<'_>) -> bool {
    let Expression::Identifier(id) = crate::util::strip_parens(expression) else {
        return false;
    };
    if matches!(id.name.as_str(), "undefined" | "NaN" | "Infinity") {
        return true;
    }
    id.reference_id
        .get()
        .and_then(|r| semantic.scoping().get_reference(r).symbol_id())
        .is_some()
}

fn is_core_es5_builtin(expression: &Expression<'_>, semantic: &Semantic<'_>) -> bool {
    let Expression::Identifier(id) = crate::util::strip_parens(expression) else {
        return false;
    };
    let is_global = id
        .reference_id
        .get()
        .and_then(|r| semantic.scoping().get_reference(r).symbol_id())
        .is_none();
    is_global
        && matches!(
            id.name.as_str(),
            "Math" | "Object" | "Number" | "String" | "Array" | "JSON" | "Date"
        )
}

fn is_relocatable_base_ident(expression: &Expression<'_>, semantic: &Semantic<'_>) -> bool {
    if is_pure_local_ident(expression, semantic) {
        return true;
    }
    let Expression::Identifier(id) = crate::util::strip_parens(expression) else {
        return false;
    };
    matches!(
        id.name.as_str(),
        "window" | "document" | "navigator" | "performance" | "location" | "globalThis" | "self"
    )
}

fn is_relocatable_member_arg(expression: &Expression<'_>, semantic: &Semantic<'_>) -> bool {
    match crate::util::strip_parens(expression) {
        Expression::Identifier(_) => is_relocatable_base_ident(expression, semantic),
        Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_)
        | Expression::BigIntLiteral(_) => true,
        Expression::StaticMemberExpression(m) => {
            !m.optional && is_relocatable_member_arg(&m.object, semantic)
        }
        Expression::ComputedMemberExpression(m) => {
            !m.optional
                && is_relocatable_member_arg(&m.object, semantic)
                && is_relocatable_member_arg(&m.expression, semantic)
        }
        Expression::UnaryExpression(u) => match u.operator {
            UnaryOperator::Typeof => {
                matches!(
                    crate::util::strip_parens(&u.argument),
                    Expression::Identifier(_)
                ) || is_relocatable_member_arg(&u.argument, semantic)
            }
            UnaryOperator::LogicalNot => is_relocatable_member_arg(&u.argument, semantic),
            _ => false,
        },
        _ => false,
    }
}

/// Verifies every call argument can be safely substituted into `selected` without
/// changing side effects, throwing behavior, or evaluation order.
pub(super) fn arguments_relocatable<'a>(
    arguments: &[&Expression<'a>],
    references: &References<'a>,
    selected: &Expression<'a>,
    semantic: &Semantic<'a>,
) -> bool {
    let mut counts = vec![0usize; arguments.len()];
    for &(_, idx) in &references.uses {
        if let Some(slot) = counts.get_mut(idx) {
            *slot += 1;
        }
    }
    if arguments.iter().all(|arg| stable(arg, semantic)) {
        return true;
    }

    let mutation_free = is_arm_mutation_free(selected);
    let mut needs_order_check = !mutation_free;
    for (idx, arg) in arguments.iter().enumerate() {
        if stable(arg, semantic) {
            continue;
        }
        let count = counts[idx];
        if count == 0 {
            if !is_pure_local_ident(arg, semantic) && !crate::analysis::purity_expr::is_pure(arg) {
                return false;
            }
            continue;
        }
        if count > 1 {
            if mutation_free && is_pure_local_ident(arg, semantic) {
                continue;
            }
            return false;
        }
        if matches!(crate::util::strip_parens(arg), Expression::Identifier(_))
            && !is_relocatable_base_ident(arg, semantic)
        {
            return false;
        }
        if !is_pure_local_ident(arg, semantic) {
            needs_order_check = true;
        }
    }

    // Non-stable non-local arguments (member chains, host reads, single-use calls)
    // must be evaluated unconditionally before any arm side effects (and, for
    // arbitrary expressions, before any arm member reads) in left-to-right arg order.
    if needs_order_check {
        struct OrderCheck<'s, 'r> {
            arguments: &'r [&'r Expression<'r>],
            semantic: &'s Semantic<'r>,
            use_spans: &'r [(Span, usize)],
            saw_effect: bool,
            saw_member: bool,
            branch_depth: usize,
            last_non_stable_idx: Option<usize>,
            ok: bool,
        }
        impl<'a> Visit<'a> for OrderCheck<'_, '_> {
            fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
                if !self.ok {
                    return;
                }
                if let Some(&(_, idx)) = self.use_spans.iter().find(|&&(sp, _)| sp == id.span)
                    && let Some(arg) = self.arguments.get(idx)
                    && !stable(arg, self.semantic)
                {
                    let pure_local = is_pure_local_ident(arg, self.semantic);
                    let relocatable_member = is_relocatable_member_arg(arg, self.semantic);
                    let is_unshadowed_window = matches!(
                        crate::util::strip_parens(arg),
                        Expression::Identifier(wid)
                            if wid.name.as_str() == "window"
                                && wid
                                    .reference_id
                                    .get()
                                    .and_then(|r| self.semantic.scoping().get_reference(r).symbol_id())
                                    .is_none()
                    );
                    if (self.saw_effect && !is_unshadowed_window)
                        || (self.branch_depth > 0 && !pure_local)
                        || (!relocatable_member && self.saw_member)
                    {
                        self.ok = false;
                        return;
                    }
                    if let Some(prev) = self.last_non_stable_idx
                        && idx < prev
                    {
                        self.ok = false;
                        return;
                    }
                    self.last_non_stable_idx = Some(idx);
                }
            }
            fn visit_static_member_expression(&mut self, member: &StaticMemberExpression<'a>) {
                walk::walk_static_member_expression(self, member);
                if !is_core_es5_builtin(&member.object, self.semantic) {
                    self.saw_member = true;
                }
            }
            fn visit_computed_member_expression(&mut self, member: &ComputedMemberExpression<'a>) {
                walk::walk_computed_member_expression(self, member);
                let safe_builtin_lookup = is_core_es5_builtin(&member.object, self.semantic)
                    && (stable(&member.expression, self.semantic)
                        || is_pure_local_ident(&member.expression, self.semantic)
                        || crate::util::static_member_key(&member.expression).is_some());
                if !safe_builtin_lookup {
                    self.saw_member = true;
                }
            }
            fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
                self.visit_expression(&call.callee);
                for arg in &call.arguments {
                    self.visit_argument(arg);
                }
                self.saw_effect = true;
            }
            fn visit_new_expression(&mut self, ne: &NewExpression<'a>) {
                self.visit_expression(&ne.callee);
                for arg in &ne.arguments {
                    self.visit_argument(arg);
                }
                self.saw_effect = true;
            }
            fn visit_assignment_expression(&mut self, assign: &AssignmentExpression<'a>) {
                // Any write marks effect before we allow subsequent non-stable reads.
                self.saw_effect = true;
                walk::walk_assignment_expression(self, assign);
            }
            fn visit_update_expression(&mut self, update: &UpdateExpression<'a>) {
                self.saw_effect = true;
                walk::walk_update_expression(self, update);
            }
            fn visit_unary_expression(&mut self, unary: &UnaryExpression<'a>) {
                if unary.operator == UnaryOperator::Delete {
                    self.saw_effect = true;
                }
                walk::walk_unary_expression(self, unary);
            }
            fn visit_sequence_expression(&mut self, seq: &SequenceExpression<'a>) {
                self.saw_effect = true;
                walk::walk_sequence_expression(self, seq);
            }
            fn visit_conditional_expression(&mut self, cond: &ConditionalExpression<'a>) {
                self.visit_expression(&cond.test);
                self.branch_depth += 1;
                self.visit_expression(&cond.consequent);
                self.visit_expression(&cond.alternate);
                self.branch_depth -= 1;
            }
            fn visit_logical_expression(&mut self, log: &LogicalExpression<'a>) {
                self.visit_expression(&log.left);
                self.branch_depth += 1;
                self.visit_expression(&log.right);
                self.branch_depth -= 1;
            }
        }
        let mut check = OrderCheck {
            arguments,
            semantic,
            use_spans: &references.uses,
            saw_effect: false,
            saw_member: false,
            branch_depth: 0,
            last_non_stable_idx: None,
            ok: true,
        };
        check.visit_expression(selected);
        if !check.ok {
            return false;
        }
    }
    true
}

/// True when the selector never branches on an unknown parameter.
///
/// The selector is given a placeholder for an argument whose value is not
/// statically known. That is safe only when no expression it evaluates before
/// the selected arm reads the parameter; otherwise the selected arm could
/// belong to a different opcode. Only the expressions on this path are checked:
/// an untaken branch may read a runtime value without affecting this call.
pub(super) fn earlier_reads_only_known(
    expressions: &[&Expression<'_>],
    params: &Parameters<'_>,
    known: &[bool],
) -> bool {
    for expression in expressions {
        let mut names = NameScan::default();
        names.visit_expression(expression);
        for name in names.names {
            let Some(index) = params.names.iter().position(|param| *param == name) else {
                continue;
            };
            if !known.get(index).copied().unwrap_or(false) {
                return false;
            }
        }
    }
    true
}

#[derive(Default)]
struct NameScan {
    names: BTreeSet<String>,
}

impl<'a> Visit<'a> for NameScan {
    fn visit_identifier_reference(&mut self, identifier: &IdentifierReference<'a>) {
        self.names.insert(identifier.name.as_str().to_owned());
    }
}

/// One arm selected from a dispatcher.
pub(super) struct References<'a> {
    pub(super) expression: &'a Expression<'a>,
    /// Every read of a parameter, with its argument index.
    pub(super) uses: Vec<(Span, usize)>,
    /// Identifiers that resolve outside the dispatcher declaration. Moving the
    /// arm to a call site is only safe when none of them is shadowed there.
    pub(super) free: BTreeSet<String>,
}

/// Rejects arms that cannot be relocated to a call site.
///
/// The arm is moved into the caller's scope, so `this`, `arguments`, and a
/// nested closure would see a different environment. Writes to a parameter
/// would also target the substituted expression instead of a local. A read of
/// a body local is reported through `free` and rejected by the caller.
pub(super) fn analyze<'a>(
    expression: &'a Expression<'a>,
    params: &Parameters<'a>,
    semantic: &Semantic<'a>,
) -> Option<References<'a>> {
    let mut scan = SelectedScan {
        params,
        semantic,
        uses: Vec::new(),
        free: BTreeSet::new(),
        bad: false,
    };
    scan.visit_expression(expression);
    if scan.bad {
        return None;
    }
    Some(References {
        expression,
        uses: scan.uses,
        free: scan.free,
    })
}

struct SelectedScan<'p, 'a> {
    params: &'p Parameters<'a>,
    semantic: &'p Semantic<'a>,
    uses: Vec<(Span, usize)>,
    free: BTreeSet<String>,
    bad: bool,
}

impl SelectedScan<'_, '_> {
    fn parameter(&self, identifier: &IdentifierReference<'_>) -> Option<usize> {
        let reference = identifier.reference_id.get()?;
        let symbol = self
            .semantic
            .scoping()
            .get_reference(reference)
            .symbol_id()?;
        self.params.symbols.get(&symbol).copied()
    }
}

impl<'a> Visit<'a> for SelectedScan<'_, 'a> {
    fn visit_identifier_reference(&mut self, identifier: &IdentifierReference<'a>) {
        if let Some(index) = self.parameter(identifier) {
            self.uses.push((identifier.span, index));
            return;
        }
        if identifier.name.as_str() == "arguments" {
            self.bad = true;
        }
        self.free.insert(identifier.name.as_str().to_owned());
    }

    fn visit_this_expression(&mut self, _expression: &ThisExpression) {
        self.bad = true;
    }

    fn visit_new_target(&mut self, _target: &NewTarget) {
        self.bad = true;
    }

    fn visit_super(&mut self, _super: &Super) {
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

    fn visit_object_property(&mut self, property: &ObjectProperty<'a>) {
        // `{ r }` would render as `{ <argument> }`, which is only valid when
        // the argument is itself an identifier. Refusing the shorthand keeps
        // every substitution valid without threading render context through
        // the scan.
        if property.shorthand
            && let Expression::Identifier(identifier) = &property.value
            && self.parameter(identifier).is_some()
        {
            self.bad = true;
            return;
        }
        walk::walk_object_property(self, property);
    }

    fn visit_assignment_expression(&mut self, assignment: &AssignmentExpression<'a>) {
        match &assignment.left {
            AssignmentTarget::AssignmentTargetIdentifier(identifier) => {
                if self.parameter(identifier).is_some() {
                    self.bad = true;
                }
            }
            AssignmentTarget::StaticMemberExpression(member) => {
                self.visit_expression(&member.object);
            }
            AssignmentTarget::ComputedMemberExpression(member) => {
                self.visit_expression(&member.object);
                self.visit_expression(&member.expression);
            }
            // A destructuring assignment can hide a parameter target.
            _ => self.bad = true,
        }
        self.visit_expression(&assignment.right);
    }

    fn visit_update_expression(&mut self, update: &UpdateExpression<'a>) {
        if let SimpleAssignmentTarget::AssignmentTargetIdentifier(identifier) = &update.argument
            && self.parameter(identifier).is_some()
        {
            self.bad = true;
        }
        walk::walk_update_expression(self, update);
    }

    fn visit_member_expression(&mut self, member: &MemberExpression<'a>) {
        // Only the object and computed key are expressions; the property name
        // of `a.b` is not a reference.
        match member {
            MemberExpression::StaticMemberExpression(member) => {
                self.visit_expression(&member.object);
            }
            MemberExpression::ComputedMemberExpression(member) => {
                self.visit_expression(&member.object);
                self.visit_expression(&member.expression);
            }
            MemberExpression::PrivateFieldExpression(member) => {
                self.visit_expression(&member.object);
            }
        }
    }
}

/// Renders the selected arm with each parameter replaced by its argument.
///
/// Every argument was checked by [`simple`], so the replacement needs no
/// parentheses unless the argument is a unary expression. Wrapping those keeps
/// `-a ** b` and similar precedence traps out of the generated text.
pub(super) fn render(
    source: &str,
    references: &References<'_>,
    params: &Parameters<'_>,
    arguments: &[&Expression<'_>],
) -> Option<String> {
    let mut uses = references.uses.clone();
    uses.sort_by_key(|(span, _)| span.start);
    let mut text = String::new();
    let mut cursor = references.expression.span().start as usize;
    for (span, index) in uses {
        let start = span.start as usize;
        let end = span.end as usize;
        if start < cursor || index >= params.names.len() {
            return None;
        }
        let argument = arguments.get(index)?;
        let argument_text = &source[argument.span().start as usize..argument.span().end as usize];
        text.push_str(&source[cursor..start]);
        let unwrapped = crate::util::strip_parens(argument);
        if !atomic(unwrapped) || matches!(unwrapped, Expression::UnaryExpression(_)) {
            text.push('(');
            text.push_str(argument_text);
            text.push(')');
        } else {
            text.push_str(argument_text);
        }
        cursor = end;
    }
    let end = references.expression.span().end as usize;
    text.push_str(&source[cursor..end]);
    // A call has member-access precedence. Replacing it with a lower-
    // precedence expression would regroup the surrounding text, so wrap
    // anything that is not already atomic.
    if !atomic(references.expression) {
        text = format!("({text})");
    }
    Some(text)
}

/// True when an expression can stand in for a call without parentheses.
fn atomic(expression: &Expression<'_>) -> bool {
    match expression {
        Expression::Identifier(_)
        | Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_)
        | Expression::ArrayExpression(_)
        | Expression::TemplateLiteral(_)
        | Expression::StaticMemberExpression(_)
        | Expression::ComputedMemberExpression(_)
        | Expression::PrivateFieldExpression(_)
        | Expression::CallExpression(_)
        | Expression::NewExpression(_)
        | Expression::ParenthesizedExpression(_) => true,
        Expression::TSAsExpression(ts) => atomic(&ts.expression),
        Expression::TSSatisfiesExpression(ts) => atomic(&ts.expression),
        Expression::TSNonNullExpression(ts) => atomic(&ts.expression),
        Expression::TSTypeAssertion(ts) => atomic(&ts.expression),
        _ => false,
    }
}
