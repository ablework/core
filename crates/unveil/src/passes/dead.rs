//! Dead local declaration removal.
//!
//! Decoder folding leaves declarations behind: helpers that are no longer called,
//! and constant locals that only fed a folded expression. Removing them makes the
//! recovered module read like source instead of a graveyard.
//!
//! The pass is deliberately conservative:
//!
//! - only declarations inside function bodies are removed, never program-level
//!   bindings that a classic script could expose as globals;
//! - a declaration is removed only when semantic analysis resolves no
//!   reference to its binding anywhere in the file, including nested closures;
//!   a reference with the same spelling but a different binding does not count;
//! - a variable is removed only when every declarator is a simple binding with
//!   a side-effect-free initializer;
//! - the whole pass is disabled when the source contains `eval` or `with`,
//!   because either can observe a binding by name.

use std::collections::BTreeSet;

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::{Semantic, SymbolId};
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::{BinaryOperator, UnaryOperator};
use oxc_syntax::scope::ScopeFlags;

use crate::edits::{Edit, EditReason};
use crate::transform::Stats;
use prism::SyntaxUnit;

/// Removes unreferenced local functions and constant declarations.
pub fn run(unit: &SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    if crate::util::observes_bindings(unit.semantic) {
        //low-k
        return;
    }
    let int32_syms = crate::passes::mba::collect_int32_symbols(unit);
    let mut pass = Pass {
        source: unit.source,
        semantic: unit.semantic,
        int32_syms: &int32_syms,
        initialized_int32: BTreeSet::new(),
        edits,
        stats,
    };
    let mut scopes = ScopeScan {
        pass: &mut pass,
        in_function: false,
    };
    scopes.visit_program(unit.program);
}

struct Pass<'a, 'b, 'ast> {
    source: &'a str,
    semantic: &'a Semantic<'ast>,
    int32_syms: &'a BTreeSet<SymbolId>,
    initialized_int32: BTreeSet<SymbolId>,
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
}

impl<'ast> Pass<'_, '_, 'ast> {
    /// Inspects one statement inside a function body / block / switch case,
    /// returning `true` when the entire statement was deleted as dead/unreachable.
    fn process_statement(&mut self, statement: &Statement<'ast>, terminated: &mut bool) -> bool {
        if *terminated && can_prune_unreachable(statement, self.semantic) {
            let span = crate::util::full_line(self.source, statement.span());
            self.edits
                .push(Edit::new(span.start, span.end, "").with_reason(EditReason::UnreachableDead));
            self.stats.dead += 1;
            return true;
        }
        match statement {
            Statement::ReturnStatement(_)
            | Statement::ThrowStatement(_)
            | Statement::BreakStatement(_)
            | Statement::ContinueStatement(_) => {
                *terminated = true;
            }
            Statement::BlockStatement(block) => {
                self.maybe_unwrap_block(block);
            }
            Statement::FunctionDeclaration(function) => {
                let Some(id) = &function.id else {
                    return false;
                };
                if self.referenced(id.symbol_id.get()) {
                    return false;
                }
                let span = crate::util::full_line(self.source, statement.span());
                self.edits.push(
                    Edit::new(span.start, span.end, "").with_reason(EditReason::UnreachableDead),
                );
                self.stats.dead += 1;
                return true;
            }
            Statement::VariableDeclaration(declaration) => {
                let mut dead_indices = Vec::new();
                let mut first_live = None;
                for (index, declarator) in declaration.declarations.iter().enumerate() {
                    let sym_opt = match &declarator.id {
                        BindingPattern::BindingIdentifier(identifier) => identifier.symbol_id.get(),
                        _ => None,
                    };
                    let dead = match &declarator.id {
                        BindingPattern::BindingIdentifier(identifier) => {
                            !self.referenced(identifier.symbol_id.get())
                                && declarator.init.as_ref().is_none_or(|init| {
                                    side_effect_free(init, self.semantic, &self.initialized_int32)
                                })
                        }
                        _ => false,
                    };
                    if dead {
                        dead_indices.push(index);
                    } else {
                        if first_live.is_none() {
                            first_live = Some(index);
                        }
                        if !*terminated
                            && let Some(sym) = sym_opt
                            && self.int32_syms.contains(&sym)
                        {
                            self.initialized_int32.insert(sym);
                        }
                    }
                }
                if dead_indices.is_empty() {
                    return false;
                }
                let Some(first_live) = first_live else {
                    let span = crate::util::full_line(self.source, statement.span());
                    self.edits.push(
                        Edit::new(span.start, span.end, "")
                            .with_reason(EditReason::UnreachableDead),
                    );
                    self.stats.dead += 1;
                    return true;
                };
                // Cut only the individual dead declarators and their
                // separating commas so live sibling declarators remain
                // untouched and compatible with concurrent edits.
                let spans: Vec<Span> = declaration.declarations.iter().map(|d| d.span).collect();
                for &index in &dead_indices {
                    let cut = if index < first_live {
                        Span::new(spans[index].start, spans[index + 1].start)
                    } else {
                        Span::new(spans[index - 1].end, spans[index].end)
                    };
                    self.edits.push(
                        Edit::new(cut.start, cut.end, "").with_reason(EditReason::UnreachableDead),
                    );
                }
                self.stats.dead += dead_indices.len();
            }
            _ => {}
        }
        false
    }

    /// Unwraps a bare `{ ... }` block inside a statement list when it declares
    /// no block-scoped bindings (`let`/`const`/`using`/`class`/`function`) and
    /// removing its braces cannot trigger ASI hazards. Emits only the two
    /// 1-byte brace deletions so inner edits in the same round are unaffected.
    fn maybe_unwrap_block(&mut self, block: &BlockStatement<'_>) {
        let bytes = self.source.as_bytes();
        let start = block.span.start as usize;
        let end = block.span.end as usize;
        if end < start + 2 || end > bytes.len() || bytes[start] != b'{' || bytes[end - 1] != b'}' {
            return;
        }
        if block_has_direct_lexical_decl(&block.body) {
            return;
        }
        let prev_before = prev_non_ws_byte(bytes, start);
        if !matches!(prev_before, None | Some(b'{' | b';' | b'}' | b':')) {
            return;
        }
        if block.body.is_empty() {
            self.edits.push(
                Edit::new(block.span.start, block.span.end, "")
                    .with_reason(EditReason::UnreachableDead),
            );
            self.stats.dead += 1;
            return;
        }
        let last_inner = prev_non_ws_byte(bytes, end - 1);
        let close_replacement = if matches!(last_inner, Some(b';' | b'}')) {
            ""
        } else {
            ";"
        };
        self.edits
            .push(Edit::new(block.span.start, block.span.start + 1, ""));
        self.edits.push(Edit::new(
            block.span.end - 1,
            block.span.end,
            close_replacement,
        ));
        self.stats.dead += 1;
    }

    /// Resolves the name through the semantic model instead of counting every
    /// identifier with the same spelling. Bundles reuse `r`, `n`, and `t` in
    /// independent scopes, so a parameter reference must not keep an unrelated
    /// decoder declaration alive.
    fn referenced(&self, symbol: Option<SymbolId>) -> bool {
        symbol.is_some_and(|symbol| self.semantic.symbol_references(symbol).next().is_some())
    }
}

fn prev_non_ws_byte(bytes: &[u8], pos: usize) -> Option<u8> {
    let mut i = pos;
    while i > 0 {
        i -= 1;
        if !bytes[i].is_ascii_whitespace() {
            return Some(bytes[i]);
        }
    }
    None
}

fn block_has_direct_lexical_decl(statements: &[Statement<'_>]) -> bool {
    statements.iter().any(|stmt| match stmt {
        Statement::ClassDeclaration(_) | Statement::FunctionDeclaration(_) => true,
        Statement::VariableDeclaration(decl) => decl.kind != VariableDeclarationKind::Var,
        _ => false,
    })
}

/// True when an unreachable statement after an unconditional terminator
/// (`return`/`throw`/`break`/`continue`) declares no binding referenced outside
/// the statement itself (preserving hoisted `var`/`function` declarations used
/// before the terminator).
fn can_prune_unreachable(stmt: &Statement<'_>, semantic: &Semantic<'_>) -> bool {
    let mut checker = UnreachableDeclCheck {
        semantic,
        stmt_span: stmt.span(),
        safe: true,
    };
    checker.visit_statement(stmt);
    checker.safe
}

struct UnreachableDeclCheck<'a, 'ast> {
    semantic: &'a Semantic<'ast>,
    stmt_span: Span,
    safe: bool,
}

impl<'ast> Visit<'ast> for UnreachableDeclCheck<'_, 'ast> {
    fn visit_binding_identifier(&mut self, id: &BindingIdentifier<'ast>) {
        if !self.safe {
            return;
        }
        let Some(sym) = id.symbol_id.get() else {
            self.safe = false;
            return;
        };
        let scoping = self.semantic.scoping();
        let nodes = self.semantic.nodes();
        for reference in self.semantic.symbol_references(sym) {
            let ref_span = nodes.get_node(reference.node_id()).kind().span();
            if ref_span.start < self.stmt_span.start || ref_span.end > self.stmt_span.end {
                self.safe = false;
                return;
            }
        }
        let _ = scoping;
    }

    fn visit_export_named_declaration(&mut self, _: &ExportNamedDeclaration<'ast>) {
        self.safe = false;
    }

    fn visit_export_default_declaration(&mut self, _: &ExportDefaultDeclaration<'ast>) {
        self.safe = false;
    }

    fn visit_export_all_declaration(&mut self, _: &ExportAllDeclaration<'ast>) {
        self.safe = false;
    }
}

/// Visits every function body (and blocks inside functions) statement-by-statement
/// so lexical initialization order for `int32_syms` is respected without leaking
/// across blocks, switch cases, or into hoisted/nested functions.
struct ScopeScan<'p, 's, 'e, 'ast> {
    pass: &'p mut Pass<'s, 'e, 'ast>,
    in_function: bool,
}

impl<'p, 's, 'e, 'ast> ScopeScan<'p, 's, 'e, 'ast> {
    fn process_statements(&mut self, statements: &[Statement<'ast>]) {
        let mut terminated = false;
        for stmt in statements {
            let deleted = self.pass.process_statement(stmt, &mut terminated);
            if !deleted {
                walk::walk_statement(self, stmt);
            }
        }
    }
}

impl<'ast> Visit<'ast> for ScopeScan<'_, '_, '_, 'ast> {
    fn visit_function_body(&mut self, body: &FunctionBody<'ast>) {
        let prev = self.in_function;
        let prev_init = std::mem::take(&mut self.pass.initialized_int32);
        self.in_function = true;
        self.process_statements(&body.statements);
        self.pass.initialized_int32 = prev_init;
        self.in_function = prev;
    }

    fn visit_block_statement(&mut self, block: &BlockStatement<'ast>) {
        if !self.in_function {
            walk::walk_block_statement(self, block);
            return;
        }
        let prev_init = self.pass.initialized_int32.clone();
        self.process_statements(&block.body);
        self.pass.initialized_int32 = prev_init;
    }

    fn visit_switch_case(&mut self, case: &SwitchCase<'ast>) {
        if let Some(test) = &case.test {
            self.visit_expression(test);
        }
        if !self.in_function {
            for stmt in &case.consequent {
                self.visit_statement(stmt);
            }
            return;
        }
        let prev_init = self.pass.initialized_int32.clone();
        self.process_statements(&case.consequent);
        self.pass.initialized_int32 = prev_init;
    }

    fn visit_function(&mut self, function: &Function<'ast>, flags: ScopeFlags) {
        walk::walk_function(self, function, flags);
    }
}

fn is_pure_int32_numeric_expr(
    expr: &Expression<'_>,
    semantic: &Semantic<'_>,
    initialized_int32: &BTreeSet<SymbolId>,
) -> bool {
    match expr {
        Expression::NumericLiteral(_) => true,
        Expression::Identifier(id) => {
            matches!(id.name.as_str(), "NaN" | "Infinity")
                || id
                    .reference_id
                    .get()
                    .and_then(|r| semantic.scoping().get_reference(r).symbol_id())
                    .is_some_and(|sym| initialized_int32.contains(&sym))
        }
        Expression::ParenthesizedExpression(paren) => {
            is_pure_int32_numeric_expr(&paren.expression, semantic, initialized_int32)
        }
        Expression::UnaryExpression(unary) => {
            matches!(
                unary.operator,
                UnaryOperator::UnaryPlus
                    | UnaryOperator::UnaryNegation
                    | UnaryOperator::BitwiseNot
                    | UnaryOperator::LogicalNot
                    | UnaryOperator::Void
                    | UnaryOperator::Typeof
            ) && is_pure_int32_numeric_expr(&unary.argument, semantic, initialized_int32)
        }
        Expression::BinaryExpression(binary) => {
            matches!(
                binary.operator,
                BinaryOperator::Addition
                    | BinaryOperator::Subtraction
                    | BinaryOperator::Multiplication
                    | BinaryOperator::Division
                    | BinaryOperator::Remainder
                    | BinaryOperator::Exponential
                    | BinaryOperator::ShiftLeft
                    | BinaryOperator::ShiftRight
                    | BinaryOperator::ShiftRightZeroFill
                    | BinaryOperator::BitwiseOR
                    | BinaryOperator::BitwiseXOR
                    | BinaryOperator::BitwiseAnd
                    | BinaryOperator::Equality
                    | BinaryOperator::Inequality
                    | BinaryOperator::StrictEquality
                    | BinaryOperator::StrictInequality
                    | BinaryOperator::LessThan
                    | BinaryOperator::LessEqualThan
                    | BinaryOperator::GreaterThan
                    | BinaryOperator::GreaterEqualThan
            ) && is_pure_int32_numeric_expr(&binary.left, semantic, initialized_int32)
                && is_pure_int32_numeric_expr(&binary.right, semantic, initialized_int32)
        }
        Expression::ConditionalExpression(cond) => {
            is_pure_int32_numeric_expr(&cond.test, semantic, initialized_int32)
                && is_pure_int32_numeric_expr(&cond.consequent, semantic, initialized_int32)
                && is_pure_int32_numeric_expr(&cond.alternate, semantic, initialized_int32)
        }
        _ => false,
    }
}

/// True when evaluating the expression cannot call, throw, or observe state.
fn side_effect_free(
    expression: &Expression<'_>,
    semantic: &Semantic<'_>,
    initialized_int32: &BTreeSet<SymbolId>,
) -> bool {
    if is_pure_int32_numeric_expr(expression, semantic, initialized_int32) {
        return true;
    }
    match expression {
        Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_)
        | Expression::BigIntLiteral(_)
        | Expression::RegExpLiteral(_)
        | Expression::FunctionExpression(_)
        | Expression::ArrowFunctionExpression(_) => true,
        Expression::Identifier(identifier) => {
            matches!(identifier.name.as_str(), "undefined" | "NaN" | "Infinity")
        }
        Expression::ParenthesizedExpression(paren) => {
            side_effect_free(&paren.expression, semantic, initialized_int32)
        }
        Expression::UnaryExpression(unary) => {
            unary.operator != UnaryOperator::Delete
                && side_effect_free(&unary.argument, semantic, initialized_int32)
        }
        Expression::BinaryExpression(binary) => {
            !matches!(
                binary.operator,
                BinaryOperator::In | BinaryOperator::Instanceof
            ) && side_effect_free(&binary.left, semantic, initialized_int32)
                && side_effect_free(&binary.right, semantic, initialized_int32)
        }
        Expression::ConditionalExpression(conditional) => {
            side_effect_free(&conditional.test, semantic, initialized_int32)
                && side_effect_free(&conditional.consequent, semantic, initialized_int32)
                && side_effect_free(&conditional.alternate, semantic, initialized_int32)
        }
        Expression::SequenceExpression(sequence) => sequence
            .expressions
            .iter()
            .all(|expr| side_effect_free(expr, semantic, initialized_int32)),
        Expression::TemplateLiteral(template) => template
            .expressions
            .iter()
            .all(|expr| side_effect_free(expr, semantic, initialized_int32)),
        Expression::ArrayExpression(array) => array.elements.iter().all(|element| match element {
            ArrayExpressionElement::SpreadElement(_) => false,
            _ => element
                .as_expression()
                .is_none_or(|expr| side_effect_free(expr, semantic, initialized_int32)),
        }),
        Expression::ObjectExpression(object) => object.properties.iter().all(|property| {
            let ObjectPropertyKind::ObjectProperty(property) = property else {
                return false;
            };
            let key_pure = !property.computed
                || property
                    .key
                    .as_expression()
                    .is_some_and(|expr| side_effect_free(expr, semantic, initialized_int32));
            key_pure
                && property.kind == PropertyKind::Init
                && side_effect_free(&property.value, semantic, initialized_int32)
        }),
        _ => false,
    }
}
