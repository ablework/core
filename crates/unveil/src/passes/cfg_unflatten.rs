//! General stateful Control-Flow Flattening (CFF) and exception-driven CFF
//! recovery.
//!
//! Recovers structured `if`/`else` and `while` control flow from state-machine
//! dispatchers of the form:
//!
//! ```js
//! let state = 10;
//! while (state !== 99) {
//!   switch (state) {
//!     case 10: state = cond ? 20 : 30; break;
//!     case 20: ...; state = 40; break;
//!     ...
//!   }
//! }
//! ```
//!
//! as well as exception-driven dispatchers:
//!
//! ```js
//! let s = 1;
//! while (s !== 4) {
//!   try {
//!     switch (s) { case 1: ...; throw 2; ... }
//!   } catch (e) { s = e; }
//! }
//! ```

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use oxc_ast::ast::*;
use oxc_ast_visit::Visit;
use oxc_semantic::SymbolId;
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::{AssignmentOperator, BinaryOperator, UnaryOperator};

use crate::edits::{Edit, EditReason};
use crate::passes::cfg_structurer::{self, CfgGraph, CfgNode, CfgTerm};
use crate::transform::Stats;
use crate::util::to_int32;
use prism::SyntaxUnit;

const MAX_STATES: usize = 128;
const MAX_SPLIT_NODES: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum StateKey {
    Int(i64),
    Str(String),
}

#[derive(Debug, Clone)]
enum StateArithOp {
    Add,
    Sub,
    BitXor,
    BitOr,
    BitAnd,
    ShiftLeft,
    ShiftRight,
    UShiftRight,
}

#[derive(Debug, Clone)]
enum StateArithExpr {
    Var,
    Int(i64),
    Neg(Box<StateArithExpr>),
    BitNot(Box<StateArithExpr>),
    Binary {
        op: StateArithOp,
        lhs: Box<StateArithExpr>,
        rhs: Box<StateArithExpr>,
    },
}

#[derive(Debug, Clone)]
enum StateUpdate {
    Const(StateKey),
    Arith(StateArithExpr),
}

impl StateUpdate {
    fn eval(&self, current: Option<i64>) -> Option<StateKey> {
        match self {
            Self::Const(k) => Some(k.clone()),
            Self::Arith(expr) => current
                .and_then(|v| eval_state_arith(expr, v))
                .map(StateKey::Int),
        }
    }
}

#[derive(Debug, Clone)]
enum RawTransition {
    Jump(StateUpdate),
    Branch {
        cond: String,
        then_upd: StateUpdate,
        else_upd: StateUpdate,
    },
    Exit,
    Return,
}

#[derive(Debug, Clone)]
struct RawBlock {
    body: Vec<String>,
    transition: RawTransition,
}

#[derive(Debug, Clone)]
enum Transition {
    Jump(StateKey),
    Branch {
        cond: String,
        then_key: StateKey,
        else_key: StateKey,
    },
    Exit,
    Return,
}

#[derive(Debug, Clone)]
struct StateBlock {
    /// Body statements stripped of the trailing state assignment / `break` / `throw`.
    body: Vec<String>,
    transition: Transition,
}

pub fn run(unit: &SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    if !unit.source.contains("switch")
        || (!unit.source.contains("while") && !unit.source.contains("for"))
    {
        return;
    }
    let mut visitor = CffVisitor { unit, edits, stats };
    visitor.visit_program(unit.program);
}

struct CffVisitor<'a, 'b> {
    unit: &'b SyntaxUnit<'a, 'b>,
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
}

impl<'a> CffVisitor<'a, '_> {
    fn inspect_statement_list(&mut self, stmts: &[Statement<'a>]) {
        let mut idx = 0usize;
        while idx + 1 < stmts.len() {
            if let Some((init_span, loop_span, reconstructed)) =
                self.try_unflatten_pair(&stmts[idx], &stmts[idx + 1])
            {
                self.edits.push(
                    Edit::new(init_span.start, init_span.end, "")
                        .with_reason(EditReason::CffScaffold),
                );
                self.edits.push(
                    Edit::new(loop_span.start, loop_span.end, reconstructed)
                        .with_reason(EditReason::CffScaffold),
                );
                self.stats.unflattened += 1;
                idx += 2;
                continue;
            }
            self.visit_statement(&stmts[idx]);
            idx += 1;
        }
        if idx < stmts.len() {
            self.visit_statement(&stmts[idx]);
        }
    }

    fn try_unflatten_pair(
        &self,
        init_stmt: &Statement<'a>,
        loop_stmt: &Statement<'a>,
    ) -> Option<(Span, Span, String)> {
        // 1. Match `let/var state = INIT;`
        let Statement::VariableDeclaration(var_decl) = init_stmt else {
            return None;
        };
        if var_decl.declarations.len() != 1 {
            return None;
        }
        let declarator = &var_decl.declarations[0];
        let BindingPattern::BindingIdentifier(state_id) = &declarator.id else {
            return None;
        };
        let state_sym = state_id.symbol_id.get()?;
        let state_name = state_id.name.as_str();
        let init_key = parse_state_key(declarator.init.as_ref()?)?;

        // 2. Match `while (state !== EXIT)`, `while (true)`, `for (; state !== EXIT;)`, or `for (;;)`
        let (loop_span, exit_key, loop_body) = match loop_stmt {
            Statement::WhileStatement(w) => {
                (w.span, match_loop_exit(&w.test, state_name)?, &w.body)
            }
            Statement::ForStatement(f) => {
                if f.init.is_some() || f.update.is_some() {
                    return None;
                }
                let exit = match &f.test {
                    None => None,
                    Some(test) => match_loop_exit(test, state_name)?,
                };
                (f.span, exit, &f.body)
            }
            _ => return None,
        };

        // 3. Ensure `state` is never referenced outside `loop_stmt` (only inside the loop).
        let all_in_loop = self.all_refs_inside(state_sym, loop_span);
        if !all_in_loop {
            return None;
        }

        // 4. Match either direct `switch (state)` or exception-driven `try { switch (state) } catch (e) { state = e; }`
        let (switch_stmt, exception_mode) = extract_dispatcher_switch(loop_body, state_name)?;
        if switch_stmt.cases.len() < 2 || switch_stmt.cases.len() > MAX_STATES {
            return None;
        }

        // 5. Parse every case (plus optional `default:`) into RawBlock + RawTransition.
        // An unparseable `default:` arm (e.g. an unreachable fallback without a state
        // transition) is left as `None` and only rejects if reached in step 6.
        let mut raw_cases: BTreeMap<StateKey, RawBlock> = BTreeMap::new();
        let mut default_block: Option<RawBlock> = None;
        let mut saw_default = false;
        for case in &switch_stmt.cases {
            if let Some(test) = &case.test {
                let key = parse_state_key(test)?;
                let block = self.parse_case_block(
                    &case.consequent,
                    state_name,
                    exit_key.as_ref(),
                    exception_mode,
                    false,
                )?;
                raw_cases.insert(key, block);
            } else {
                if saw_default {
                    return None;
                }
                saw_default = true;
                default_block = self.parse_case_block(
                    &case.consequent,
                    state_name,
                    exit_key.as_ref(),
                    exception_mode,
                    true,
                );
            }
        }

        // 6. Bounded context-sensitive state exploration (Baek & Lee k-switch AI)
        // resolving concrete keys through constant and XOR/arithmetic updates.
        let blocks = resolve_state_blocks(
            &raw_cases,
            default_block.as_ref(),
            &init_key,
            exit_key.as_ref(),
        )?;

        // 7. Reconstruct structured control flow from `(blocks, init_key, exit_key)`.
        let mut out = Vec::new();
        let mut depth = 0usize;
        if emit_region(
            &blocks,
            &init_key,
            exit_key.as_ref(),
            &BTreeSet::new(),
            &mut out,
            &mut depth,
        ) {
            return Some((var_decl.span, loop_span, out.join("\n")));
        }

        // Fallback to Ramsey "Beyond Relooper" + Janssen–Corporaal node splitting +
        // Lockstep CFG Bisimulation for irreducible or complex multi-exit CFGs.
        let graph = build_cfg_graph(&blocks, &init_key, exit_key.as_ref())?;
        let rendered = cfg_structurer::structure_cfg_validated(&graph)?;
        Some((var_decl.span, loop_span, rendered))
    }

    fn all_refs_inside(&self, sym: SymbolId, span: Span) -> bool {
        let nodes = self.unit.semantic.nodes();
        self.unit.semantic.symbol_references(sym).all(|r| {
            let ref_span = nodes.get_node(r.node_id()).kind().span();
            ref_span.start >= span.start && ref_span.end <= span.end
        })
    }

    fn parse_case_block(
        &self,
        consequent: &[Statement<'a>],
        state_name: &str,
        exit_key: Option<&StateKey>,
        exception_mode: bool,
        allow_empty_exit: bool,
    ) -> Option<RawBlock> {
        // Unwrap a single wrapping `BlockStatement` if present (`case 1: { ... }`).
        let stmts: &[Statement<'a>] = match consequent {
            [Statement::BlockStatement(b)] => &b.body,
            other => other,
        };
        if stmts.is_empty() {
            if allow_empty_exit {
                return Some(RawBlock {
                    body: Vec::new(),
                    transition: RawTransition::Exit,
                });
            }
            return None;
        }

        // Strip trailing `break;` if present.
        let (core, has_break) = match stmts.last() {
            Some(Statement::BreakStatement(b)) if b.label.is_none() => {
                (&stmts[..stmts.len() - 1], true)
            }
            _ => (stmts, false),
        };
        if core.is_empty() {
            if allow_empty_exit && has_break {
                return Some(RawBlock {
                    body: Vec::new(),
                    transition: RawTransition::Exit,
                });
            }
            return None;
        }

        let last = core.last()?;
        let payload_stmts = &core[..core.len() - 1];

        // Ensure no statement in payload mentions `state_name`.
        for s in payload_stmts {
            if mentions_ident(s, state_name) {
                return None;
            }
        }
        let mut body: Vec<String> = payload_stmts
            .iter()
            .map(|s| {
                crate::util::slice(self.unit.source, s.span())
                    .trim()
                    .to_owned()
            })
            .collect();

        // Check `return` termination.
        if matches!(last, Statement::ReturnStatement(_)) {
            if mentions_ident(last, state_name) {
                return None;
            }
            body.push(
                crate::util::slice(self.unit.source, last.span())
                    .trim()
                    .to_owned(),
            );
            return Some(RawBlock {
                body,
                transition: RawTransition::Return,
            });
        }

        // Check exception-driven `throw NEXT;` or `throw state ^ K;` or `throw cond ? A : B;`
        if exception_mode {
            if let Statement::ThrowStatement(th) = last {
                let transition =
                    parse_transition_expr(&th.argument, state_name, exit_key, self.unit.source)?;
                return Some(RawBlock { body, transition });
            }
            if let Statement::IfStatement(if_stmt) = last
                && let Some(tr) = parse_if_throw(if_stmt, state_name, exit_key, self.unit.source)
            {
                return Some(RawBlock {
                    body,
                    transition: tr,
                });
            }
            return None;
        }

        if !has_break {
            return None;
        }

        // Direct or compound state assignment: `state = NEXT;`, `state ^= K;`, `state = cond ? A : B;`
        if let Some(upd) = extract_single_state_update(last, state_name) {
            let transition = match upd {
                StateUpdate::Const(ref k) if exit_key == Some(k) => RawTransition::Exit,
                other => RawTransition::Jump(other),
            };
            return Some(RawBlock { body, transition });
        }
        if let Statement::ExpressionStatement(es) = last
            && let Expression::AssignmentExpression(assign) = strip_parens(&es.expression)
            && assign.operator == AssignmentOperator::Assign
            && let AssignmentTarget::AssignmentTargetIdentifier(id) = &assign.left
            && id.name.as_str() == state_name
        {
            let transition =
                parse_transition_expr(&assign.right, state_name, exit_key, self.unit.source)?;
            return Some(RawBlock { body, transition });
        }

        // `if (cond) { state = A; } else { state = B; }`
        if let Statement::IfStatement(if_stmt) = last
            && let Some(tr) = parse_if_assign(if_stmt, state_name, exit_key, self.unit.source)
        {
            return Some(RawBlock {
                body,
                transition: tr,
            });
        }

        None
    }
}

impl<'a> Visit<'a> for CffVisitor<'a, '_> {
    fn visit_program(&mut self, program: &Program<'a>) {
        self.inspect_statement_list(&program.body);
    }

    fn visit_block_statement(&mut self, block: &BlockStatement<'a>) {
        self.inspect_statement_list(&block.body);
    }

    fn visit_function_body(&mut self, body: &FunctionBody<'a>) {
        self.inspect_statement_list(&body.statements);
    }
}

//low-k removed dead AST-walk helper (superseded by symbol_references)
fn strip_parens<'a>(mut expr: &'a Expression<'a>) -> &'a Expression<'a> {
    while let Expression::ParenthesizedExpression(p) = expr {
        expr = &p.expression;
    }
    expr
}

fn parse_state_key(expr: &Expression<'_>) -> Option<StateKey> {
    match strip_parens(expr) {
        Expression::NumericLiteral(n)
            if n.value.is_finite() && n.value.fract() == 0.0 && n.value.abs() < 1e15 =>
        {
            Some(StateKey::Int(n.value as i64))
        }
        Expression::UnaryExpression(u)
            if u.operator == oxc_syntax::operator::UnaryOperator::UnaryNegation =>
        {
            if let Expression::NumericLiteral(n) = strip_parens(&u.argument)
                && n.value.is_finite()
                && n.value.fract() == 0.0
                && n.value.abs() < 1e15
            {
                Some(StateKey::Int(-(n.value as i64)))
            } else {
                None
            }
        }
        Expression::StringLiteral(s) => Some(StateKey::Str(s.value.as_str()?.to_owned())),
        _ => None,
    }
}

/// Returns `Some(Some(exit_key))` for `state !== EXIT`, `Some(None)` for `while (true)`.
fn match_loop_exit(test: &Expression<'_>, state_name: &str) -> Option<Option<StateKey>> {
    match strip_parens(test) {
        Expression::BooleanLiteral(b) if b.value => Some(None),
        Expression::BinaryExpression(bin)
            if matches!(
                bin.operator,
                BinaryOperator::StrictInequality | BinaryOperator::Inequality
            ) =>
        {
            if let Expression::Identifier(id) = strip_parens(&bin.left)
                && id.name.as_str() == state_name
            {
                return Some(Some(parse_state_key(&bin.right)?));
            }
            if let Expression::Identifier(id) = strip_parens(&bin.right)
                && id.name.as_str() == state_name
            {
                return Some(Some(parse_state_key(&bin.left)?));
            }
            None
        }
        _ => None,
    }
}

fn extract_dispatcher_switch<'a>(
    body: &'a Statement<'a>,
    state_name: &str,
) -> Option<(&'a SwitchStatement<'a>, bool)> {
    let inner = match body {
        Statement::BlockStatement(b) if b.body.len() == 1 => &b.body[0],
        other => other,
    };
    match inner {
        Statement::SwitchStatement(sw) => {
            if let Expression::Identifier(id) = strip_parens(&sw.discriminant)
                && id.name.as_str() == state_name
            {
                return Some((sw, false));
            }
            None
        }
        Statement::TryStatement(tr) => {
            // Match `try { switch (s) { ... } } catch (e) { s = e; }`
            if tr.finalizer.is_some() || tr.block.body.len() != 1 {
                return None;
            }
            let Statement::SwitchStatement(sw) = &tr.block.body[0] else {
                return None;
            };
            let Expression::Identifier(disc) = strip_parens(&sw.discriminant) else {
                return None;
            };
            if disc.name.as_str() != state_name {
                return None;
            }
            let handler = tr.handler.as_ref()?;
            let param = handler.param.as_ref()?;
            let BindingPattern::BindingIdentifier(catch_id) = &param.pattern else {
                return None;
            };
            if handler.body.body.len() != 1 {
                return None;
            }
            let Statement::ExpressionStatement(es) = &handler.body.body[0] else {
                return None;
            };
            let Expression::AssignmentExpression(assign) = strip_parens(&es.expression) else {
                return None;
            };
            if assign.operator != AssignmentOperator::Assign {
                return None;
            }
            let AssignmentTarget::AssignmentTargetIdentifier(lhs) = &assign.left else {
                return None;
            };
            let Expression::Identifier(rhs) = strip_parens(&assign.right) else {
                return None;
            };
            if lhs.name.as_str() == state_name && rhs.name.as_str() == catch_id.name.as_str() {
                Some((sw, true))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn parse_state_arith_expr(expr: &Expression<'_>, state_name: &str) -> Option<StateArithExpr> {
    match strip_parens(expr) {
        Expression::Identifier(id) if id.name.as_str() == state_name => Some(StateArithExpr::Var),
        Expression::NumericLiteral(n)
            if n.value.is_finite() && n.value.fract() == 0.0 && n.value.abs() < 1e15 =>
        {
            Some(StateArithExpr::Int(n.value as i64))
        }
        Expression::UnaryExpression(u) => {
            let inner = parse_state_arith_expr(&u.argument, state_name)?;
            match u.operator {
                UnaryOperator::UnaryNegation => Some(StateArithExpr::Neg(Box::new(inner))),
                UnaryOperator::BitwiseNot => Some(StateArithExpr::BitNot(Box::new(inner))),
                _ => None,
            }
        }
        Expression::BinaryExpression(bin) => {
            let op = match bin.operator {
                BinaryOperator::Addition => StateArithOp::Add,
                BinaryOperator::Subtraction => StateArithOp::Sub,
                BinaryOperator::BitwiseXOR => StateArithOp::BitXor,
                BinaryOperator::BitwiseOR => StateArithOp::BitOr,
                BinaryOperator::BitwiseAnd => StateArithOp::BitAnd,
                BinaryOperator::ShiftLeft => StateArithOp::ShiftLeft,
                BinaryOperator::ShiftRight => StateArithOp::ShiftRight,
                BinaryOperator::ShiftRightZeroFill => StateArithOp::UShiftRight,
                _ => return None,
            };
            let lhs = Box::new(parse_state_arith_expr(&bin.left, state_name)?);
            let rhs = Box::new(parse_state_arith_expr(&bin.right, state_name)?);
            Some(StateArithExpr::Binary { op, lhs, rhs })
        }
        _ => None,
    }
}

fn eval_state_arith(expr: &StateArithExpr, state_val: i64) -> Option<i64> {
    match expr {
        StateArithExpr::Var => Some(state_val),
        StateArithExpr::Int(k) => Some(*k),
        StateArithExpr::Neg(inner) => eval_state_arith(inner, state_val)?.checked_neg(),
        StateArithExpr::BitNot(inner) => {
            let v = eval_state_arith(inner, state_val)?;
            Some(i64::from(!to_int32(v as f64)))
        }
        StateArithExpr::Binary { op, lhs, rhs } => {
            let l = eval_state_arith(lhs, state_val)?;
            let r = eval_state_arith(rhs, state_val)?;
            Some(match op {
                StateArithOp::Add => l.wrapping_add(r),
                StateArithOp::Sub => l.wrapping_sub(r),
                StateArithOp::BitXor => i64::from(to_int32(l as f64) ^ to_int32(r as f64)),
                StateArithOp::BitOr => i64::from(to_int32(l as f64) | to_int32(r as f64)),
                StateArithOp::BitAnd => i64::from(to_int32(l as f64) & to_int32(r as f64)),
                StateArithOp::ShiftLeft => {
                    let shift = (to_int32(r as f64) as u32) & 0x1f;
                    i64::from(to_int32(l as f64).wrapping_shl(shift))
                }
                StateArithOp::ShiftRight => {
                    let shift = (to_int32(r as f64) as u32) & 0x1f;
                    i64::from(to_int32(l as f64).wrapping_shr(shift))
                }
                StateArithOp::UShiftRight => {
                    let shift = (to_int32(r as f64) as u32) & 0x1f;
                    let ul = to_int32(l as f64) as u32;
                    i64::from(ul.wrapping_shr(shift))
                }
            })
        }
    }
}

fn parse_state_update(expr: &Expression<'_>, state_name: &str) -> Option<StateUpdate> {
    if let Some(k) = parse_state_key(expr) {
        return Some(StateUpdate::Const(k));
    }
    parse_state_arith_expr(expr, state_name).map(StateUpdate::Arith)
}

fn parse_transition_expr(
    expr: &Expression<'_>,
    state_name: &str,
    exit_key: Option<&StateKey>,
    source: &str,
) -> Option<RawTransition> {
    if let Some(upd) = parse_state_update(expr, state_name) {
        if let StateUpdate::Const(ref k) = upd
            && exit_key == Some(k)
        {
            return Some(RawTransition::Exit);
        }
        return Some(RawTransition::Jump(upd));
    }
    if let Expression::ConditionalExpression(cond) = strip_parens(expr) {
        if mentions_ident_in_expr(&cond.test, state_name) {
            return None;
        }
        let then_upd = parse_state_update(&cond.consequent, state_name)?;
        let else_upd = parse_state_update(&cond.alternate, state_name)?;
        let cond_src = crate::util::slice(source, cond.test.span())
            .trim()
            .to_owned();
        return Some(RawTransition::Branch {
            cond: cond_src,
            then_upd,
            else_upd,
        });
    }
    None
}

fn extract_single_state_update(stmt: &Statement<'_>, state_name: &str) -> Option<StateUpdate> {
    let inner = match stmt {
        Statement::BlockStatement(b) if b.body.len() == 1 => &b.body[0],
        other => other,
    };
    let Statement::ExpressionStatement(es) = inner else {
        return None;
    };
    let Expression::AssignmentExpression(assign) = strip_parens(&es.expression) else {
        return None;
    };
    let AssignmentTarget::AssignmentTargetIdentifier(id) = &assign.left else {
        return None;
    };
    if id.name.as_str() != state_name {
        return None;
    }
    match assign.operator {
        AssignmentOperator::Assign => parse_state_update(&assign.right, state_name),
        AssignmentOperator::BitwiseXOR
        | AssignmentOperator::Addition
        | AssignmentOperator::Subtraction
        | AssignmentOperator::BitwiseOR
        | AssignmentOperator::BitwiseAnd => {
            let op = match assign.operator {
                AssignmentOperator::BitwiseXOR => StateArithOp::BitXor,
                AssignmentOperator::Addition => StateArithOp::Add,
                AssignmentOperator::Subtraction => StateArithOp::Sub,
                AssignmentOperator::BitwiseOR => StateArithOp::BitOr,
                AssignmentOperator::BitwiseAnd => StateArithOp::BitAnd,
                _ => unreachable!(),
            };
            let rhs = parse_state_arith_expr(&assign.right, state_name)?;
            Some(StateUpdate::Arith(StateArithExpr::Binary {
                op,
                lhs: Box::new(StateArithExpr::Var),
                rhs: Box::new(rhs),
            }))
        }
        _ => None,
    }
}

fn parse_if_assign(
    if_stmt: &IfStatement<'_>,
    state_name: &str,
    _exit_key: Option<&StateKey>,
    source: &str,
) -> Option<RawTransition> {
    if mentions_ident_in_expr(&if_stmt.test, state_name) {
        return None;
    }
    let then_upd = extract_single_state_update(&if_stmt.consequent, state_name)?;
    let else_upd = extract_single_state_update(if_stmt.alternate.as_ref()?, state_name)?;
    let cond = crate::util::slice(source, if_stmt.test.span())
        .trim()
        .to_owned();
    Some(RawTransition::Branch {
        cond,
        then_upd,
        else_upd,
    })
}

fn extract_single_throw(stmt: &Statement<'_>, state_name: &str) -> Option<StateUpdate> {
    let inner = match stmt {
        Statement::BlockStatement(b) if b.body.len() == 1 => &b.body[0],
        other => other,
    };
    let Statement::ThrowStatement(th) = inner else {
        return None;
    };
    parse_state_update(&th.argument, state_name)
}

fn parse_if_throw(
    if_stmt: &IfStatement<'_>,
    state_name: &str,
    _exit_key: Option<&StateKey>,
    source: &str,
) -> Option<RawTransition> {
    if mentions_ident_in_expr(&if_stmt.test, state_name) {
        return None;
    }
    let then_upd = extract_single_throw(&if_stmt.consequent, state_name)?;
    let else_upd = extract_single_throw(if_stmt.alternate.as_ref()?, state_name)?;
    let cond = crate::util::slice(source, if_stmt.test.span())
        .trim()
        .to_owned();
    Some(RawTransition::Branch {
        cond,
        then_upd,
        else_upd,
    })
}

fn resolve_state_blocks(
    raw_cases: &BTreeMap<StateKey, RawBlock>,
    default_block: Option<&RawBlock>,
    init_key: &StateKey,
    exit_key: Option<&StateKey>,
) -> Option<BTreeMap<StateKey, StateBlock>> {
    let mut resolved = BTreeMap::new();
    let mut queue = VecDeque::new();
    let mut enqueued = BTreeSet::new();

    if exit_key != Some(init_key) {
        enqueued.insert(init_key.clone());
        queue.push_back(init_key.clone());
    }

    while let Some(key) = queue.pop_front() {
        if resolved.len() >= MAX_SPLIT_NODES {
            return None;
        }
        let cur_int = match key {
            StateKey::Int(v) => Some(v),
            StateKey::Str(_) => None,
        };
        let raw = raw_cases.get(&key).or(default_block)?;
        let transition = match &raw.transition {
            RawTransition::Return => Transition::Return,
            RawTransition::Exit => Transition::Exit,
            RawTransition::Jump(upd) => {
                let next = upd.eval(cur_int)?;
                if exit_key == Some(&next) {
                    Transition::Exit
                } else {
                    if enqueued.insert(next.clone()) {
                        queue.push_back(next.clone());
                    }
                    Transition::Jump(next)
                }
            }
            RawTransition::Branch {
                cond,
                then_upd,
                else_upd,
            } => {
                let then_key = then_upd.eval(cur_int)?;
                let else_key = else_upd.eval(cur_int)?;
                if exit_key != Some(&then_key) && enqueued.insert(then_key.clone()) {
                    queue.push_back(then_key.clone());
                }
                if exit_key != Some(&else_key) && enqueued.insert(else_key.clone()) {
                    queue.push_back(else_key.clone());
                }
                Transition::Branch {
                    cond: cond.clone(),
                    then_key,
                    else_key,
                }
            }
        };
        resolved.insert(
            key,
            StateBlock {
                body: raw.body.clone(),
                transition,
            },
        );
    }

    if !resolved.contains_key(init_key) {
        return None;
    }
    Some(resolved)
}

fn build_cfg_graph(
    blocks: &BTreeMap<StateKey, StateBlock>,
    init_key: &StateKey,
    exit_key: Option<&StateKey>,
) -> Option<CfgGraph> {
    if !blocks.contains_key(init_key) {
        return None;
    }
    let mut key_to_id: BTreeMap<StateKey, usize> = BTreeMap::new();
    let mut order: Vec<StateKey> = Vec::new();
    let mut q = VecDeque::new();
    key_to_id.insert(init_key.clone(), 0);
    order.push(init_key.clone());
    q.push_back(init_key.clone());

    let mut need_synthetic_exit = false;
    while let Some(k) = q.pop_front() {
        let blk = blocks.get(&k)?;
        for nxt in successors(blk, exit_key) {
            if !key_to_id.contains_key(nxt) {
                let id = order.len();
                key_to_id.insert(nxt.clone(), id);
                order.push(nxt.clone());
                q.push_back(nxt.clone());
            }
        }
        if let Transition::Branch {
            then_key, else_key, ..
        } = &blk.transition
            && (exit_key == Some(then_key) || exit_key == Some(else_key))
        {
            need_synthetic_exit = true;
        }
    }

    let exit_id = if need_synthetic_exit {
        Some(order.len())
    } else {
        None
    };

    let mut nodes = Vec::with_capacity(order.len() + usize::from(need_synthetic_exit));
    for (id, key) in order.iter().enumerate() {
        let blk = &blocks[key];
        let term = match &blk.transition {
            Transition::Return => CfgTerm::Return,
            Transition::Exit => CfgTerm::Exit,
            Transition::Jump(next) => {
                if exit_key == Some(next) {
                    CfgTerm::Exit
                } else {
                    CfgTerm::Jump(*key_to_id.get(next)?)
                }
            }
            Transition::Branch {
                cond,
                then_key,
                else_key,
            } => {
                let then_id = if exit_key == Some(then_key) {
                    exit_id?
                } else {
                    *key_to_id.get(then_key)?
                };
                let else_id = if exit_key == Some(else_key) {
                    exit_id?
                } else {
                    *key_to_id.get(else_key)?
                };
                CfgTerm::Branch {
                    cond: cond.clone(),
                    then_id,
                    else_id,
                }
            }
        };
        nodes.push(CfgNode {
            id,
            origin_id: id,
            stmts: blk.body.clone(),
            term,
        });
    }

    if let Some(eid) = exit_id {
        nodes.push(CfgNode {
            id: eid,
            origin_id: eid,
            stmts: Vec::new(),
            term: CfgTerm::Exit,
        });
    }

    Some(CfgGraph { entry: 0, nodes })
}

fn mentions_ident(stmt: &Statement<'_>, name: &str) -> bool {
    let mut finder = IdentFinder { name, found: false };
    finder.visit_statement(stmt);
    finder.found
}

fn mentions_ident_in_expr(expr: &Expression<'_>, name: &str) -> bool {
    let mut finder = IdentFinder { name, found: false };
    finder.visit_expression(expr);
    finder.found
}

struct IdentFinder<'a> {
    name: &'a str,
    found: bool,
}

impl<'a> Visit<'a> for IdentFinder<'_> {
    fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
        if id.name.as_str() == self.name {
            self.found = true;
        }
    }
}

// ---------------------------------------------------------------------------
// Structured CFG Emission (Relooper-style loop + post-dominator if/else)
// ---------------------------------------------------------------------------

fn successors<'a>(block: &'a StateBlock, exit_key: Option<&StateKey>) -> Vec<&'a StateKey> {
    let mut out = Vec::new();
    match &block.transition {
        Transition::Jump(k) => {
            if exit_key != Some(k) {
                out.push(k);
            }
        }
        Transition::Branch {
            then_key, else_key, ..
        } => {
            if exit_key != Some(then_key) {
                out.push(then_key);
            }
            if exit_key != Some(else_key) {
                out.push(else_key);
            }
        }
        Transition::Exit | Transition::Return => {}
    }
    out
}

/// True if `target` is reachable from `start` without passing through any node in `avoid`.
fn can_reach(
    blocks: &BTreeMap<StateKey, StateBlock>,
    start: &StateKey,
    target: &StateKey,
    avoid: &BTreeSet<StateKey>,
    exit_key: Option<&StateKey>,
) -> bool {
    if start == target {
        return true;
    }
    let mut visited = BTreeSet::new();
    let mut q = VecDeque::new();
    q.push_back(start.clone());
    visited.insert(start.clone());
    while let Some(cur) = q.pop_front() {
        if avoid.contains(&cur) {
            continue;
        }
        let Some(blk) = blocks.get(&cur) else {
            continue;
        };
        for nxt in successors(blk, exit_key) {
            if nxt == target {
                return true;
            }
            if visited.insert(nxt.clone()) {
                q.push_back(nxt.clone());
            }
        }
    }
    false
}

/// True if every path from `start` that avoids `avoid` cannot escape (reach an
/// exit/return/stop node) without passing through `avoid`.
fn must_pass_through(
    blocks: &BTreeMap<StateKey, StateBlock>,
    start: &StateKey,
    target: &StateKey,
    stop: &BTreeSet<StateKey>,
    exit_key: Option<&StateKey>,
) -> bool {
    let mut visited = BTreeSet::new();
    let mut q = VecDeque::new();
    q.push_back(start.clone());
    visited.insert(start.clone());
    while let Some(cur) = q.pop_front() {
        if &cur == target {
            continue;
        }
        if exit_key == Some(&cur) || stop.contains(&cur) {
            return false;
        }
        let Some(blk) = blocks.get(&cur) else {
            return false;
        };
        match &blk.transition {
            Transition::Return | Transition::Exit => return false,
            Transition::Jump(next) if exit_key == Some(next) => return false,
            Transition::Branch {
                then_key, else_key, ..
            } if exit_key == Some(then_key) || exit_key == Some(else_key) => return false,
            _ => {}
        }
        for nxt in successors(blk, exit_key) {
            if visited.insert(nxt.clone()) {
                q.push_back(nxt.clone());
            }
        }
    }
    true
}

/// Finds the nearest common post-dominator merge node for `a` and `b`.
fn find_merge_node(
    blocks: &BTreeMap<StateKey, StateBlock>,
    a: &StateKey,
    b: &StateKey,
    stop: &BTreeSet<StateKey>,
    exit_key: Option<&StateKey>,
) -> Option<StateKey> {
    let reachable_with_dist = |start: &StateKey| -> BTreeMap<StateKey, usize> {
        let mut dist = BTreeMap::new();
        let mut q = VecDeque::new();
        q.push_back((start.clone(), 0usize));
        dist.insert(start.clone(), 0);
        while let Some((cur, d)) = q.pop_front() {
            if stop.contains(&cur) {
                continue;
            }
            let Some(blk) = blocks.get(&cur) else {
                continue;
            };
            for nxt in successors(blk, exit_key) {
                if !dist.contains_key(nxt) {
                    dist.insert(nxt.clone(), d + 1);
                    q.push_back((nxt.clone(), d + 1));
                }
            }
        }
        dist
    };
    let da = reachable_with_dist(a);
    let db = reachable_with_dist(b);
    da.iter()
        .filter_map(|(k, &d1)| db.get(k).map(|&d2| (d1 + d2, k.clone())))
        .filter(|(_, k)| {
            must_pass_through(blocks, a, k, stop, exit_key)
                && must_pass_through(blocks, b, k, stop, exit_key)
        })
        .min_by_key(|(sum, _)| *sum)
        .map(|(_, k)| k)
}

/// Structured IR node emitted by `emit_region` so bounded symbolic
/// path-bisimulation validation can verify every reconstructed control path
/// against the original state machine before emitting JavaScript.
#[derive(Debug, Clone)]
enum StructuredNode {
    Stmt(String),
    If {
        cond: String,
        then_branch: Vec<StructuredNode>,
        else_branch: Vec<StructuredNode>,
    },
    While {
        cond: String,
        negated: bool,
        body: Vec<StructuredNode>,
    },
    Loop {
        body: Vec<StructuredNode>,
    },
    Break,
    Continue,
}

fn render_structured(nodes: &[StructuredNode], out: &mut Vec<String>) {
    for node in nodes {
        match node {
            StructuredNode::Stmt(line) => out.push(line.clone()),
            StructuredNode::Break => out.push("break;".to_owned()),
            StructuredNode::Continue => out.push("continue;".to_owned()),
            StructuredNode::If {
                cond,
                then_branch,
                else_branch,
            } => {
                let mut then_lines = Vec::new();
                render_structured(then_branch, &mut then_lines);
                let mut else_lines = Vec::new();
                render_structured(else_branch, &mut else_lines);
                if else_lines.is_empty() {
                    out.push(format!("if ({cond}) {{\n{}\n}}", then_lines.join("\n")));
                } else {
                    out.push(format!(
                        "if ({cond}) {{\n{}\n}} else {{\n{}\n}}",
                        then_lines.join("\n"),
                        else_lines.join("\n")
                    ));
                }
            }
            StructuredNode::While {
                cond,
                negated,
                body,
            } => {
                let mut body_lines = Vec::new();
                render_structured(body, &mut body_lines);
                if *negated {
                    out.push(format!(
                        "while (!({cond})) {{\n{}\n}}",
                        body_lines.join("\n")
                    ));
                } else {
                    out.push(format!("while ({cond}) {{\n{}\n}}", body_lines.join("\n")));
                }
            }
            StructuredNode::Loop { body } => {
                let mut body_lines = Vec::new();
                render_structured(body, &mut body_lines);
                out.push(format!("while (true) {{\n{}\n}}", body_lines.join("\n")));
            }
        }
    }
}

/// Bounded symbolic path-bisimulation translation validator:
/// Steps both the original `blocks` state machine and the reconstructed
/// structured IR under every boolean branch-decision oracle up to 6 decisions
/// (max 64 paths, max 2 loop back-edges per path) and asserts both produce the
/// exact same ordered sequence of emitted body statements.
fn validate_cfg_bisimulation(
    blocks: &BTreeMap<StateKey, StateBlock>,
    start: &StateKey,
    exit_key: Option<&StateKey>,
    structured: &[StructuredNode],
) -> bool {
    const MAX_DECISIONS: usize = 6;
    const MAX_STEPS: usize = 64;

    for mask in 0u32..(1u32 << MAX_DECISIONS) {
        // 1. Trace original CFG state machine under oracle `mask`.
        let mut orig_trace: Vec<&str> = Vec::new();
        let mut cur = start.clone();
        let mut decision_idx = 0usize;
        let mut steps = 0usize;
        let mut orig_truncated = false;
        loop {
            if exit_key == Some(&cur) {
                break;
            }
            if steps >= MAX_STEPS {
                orig_truncated = true;
                break;
            }
            steps += 1;
            let Some(blk) = blocks.get(&cur) else {
                return false;
            };
            for line in &blk.body {
                orig_trace.push(line.as_str());
            }
            match &blk.transition {
                Transition::Return | Transition::Exit => break,
                Transition::Jump(next) => cur = next.clone(),
                Transition::Branch {
                    then_key, else_key, ..
                } => {
                    if decision_idx >= MAX_DECISIONS {
                        orig_truncated = true;
                        break;
                    }
                    let take_then = ((mask >> decision_idx) & 1) != 0;
                    decision_idx += 1;
                    cur = if take_then {
                        then_key.clone()
                    } else {
                        else_key.clone()
                    };
                }
            }
        }

        // 2. Trace structured IR under the exact same oracle `mask`.
        let mut ir_trace: Vec<&str> = Vec::new();
        let mut ir_decision_idx = 0usize;
        let mut ir_steps = 0usize;
        let mut ir_truncated = false;
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum IrFlow {
            Next,
            Break,
            Continue,
        }
        fn exec_ir<'a>(
            nodes: &'a [StructuredNode],
            mask: u32,
            decision_idx: &mut usize,
            steps: &mut usize,
            truncated: &mut bool,
            trace: &mut Vec<&'a str>,
        ) -> IrFlow {
            for node in nodes {
                if *truncated || *steps >= MAX_STEPS {
                    *truncated = true;
                    return IrFlow::Next;
                }
                match node {
                    StructuredNode::Stmt(line) => {
                        *steps += 1;
                        trace.push(line.as_str());
                    }
                    StructuredNode::Break => return IrFlow::Break,
                    StructuredNode::Continue => return IrFlow::Continue,
                    StructuredNode::If {
                        then_branch,
                        else_branch,
                        ..
                    } => {
                        if *decision_idx >= MAX_DECISIONS {
                            *truncated = true;
                            return IrFlow::Next;
                        }
                        let take_then = ((mask >> *decision_idx) & 1) != 0;
                        *decision_idx += 1;
                        let flow = if take_then {
                            exec_ir(then_branch, mask, decision_idx, steps, truncated, trace)
                        } else {
                            exec_ir(else_branch, mask, decision_idx, steps, truncated, trace)
                        };
                        if flow != IrFlow::Next {
                            return flow;
                        }
                    }
                    StructuredNode::While { negated, body, .. } => loop {
                        if *truncated || *steps >= MAX_STEPS || *decision_idx >= MAX_DECISIONS {
                            *truncated = true;
                            return IrFlow::Next;
                        }
                        let raw_cond = ((mask >> *decision_idx) & 1) != 0;
                        *decision_idx += 1;
                        let cont = if *negated { !raw_cond } else { raw_cond };
                        if !cont {
                            break;
                        }
                        match exec_ir(body, mask, decision_idx, steps, truncated, trace) {
                            IrFlow::Break => break,
                            IrFlow::Next | IrFlow::Continue => {}
                        }
                    },
                    StructuredNode::Loop { body } => loop {
                        if *truncated || *steps >= MAX_STEPS {
                            *truncated = true;
                            return IrFlow::Next;
                        }
                        match exec_ir(body, mask, decision_idx, steps, truncated, trace) {
                            IrFlow::Break => break,
                            IrFlow::Next | IrFlow::Continue => {}
                        }
                    },
                }
            }
            IrFlow::Next
        }
        let _ = exec_ir(
            structured,
            mask,
            &mut ir_decision_idx,
            &mut ir_steps,
            &mut ir_truncated,
            &mut ir_trace,
        );

        if orig_truncated || ir_truncated {
            // On truncated paths (e.g. loop running beyond decision budget),
            // require exact prefix agreement up to the shorter trace.
            let min_len = orig_trace.len().min(ir_trace.len());
            if orig_trace[..min_len] != ir_trace[..min_len] {
                return false;
            }
        } else if orig_trace != ir_trace {
            return false;
        }
    }
    true
}

#[derive(Clone)]
struct LoopContext {
    header: StateKey,
    exit: Option<StateKey>,
}

fn emit_region(
    blocks: &BTreeMap<StateKey, StateBlock>,
    start: &StateKey,
    exit_key: Option<&StateKey>,
    stop: &BTreeSet<StateKey>,
    out: &mut Vec<String>,
    depth: &mut usize,
) -> bool {
    let dom = super::cfg_dom::DomTree::build(start, |k| {
        blocks
            .get(k)
            .map(|blk| successors(blk, exit_key).into_iter().cloned().collect())
            .unwrap_or_default()
    });
    let all_keys: Vec<StateKey> = blocks.keys().cloned().collect();
    let pdom = super::cfg_dom::PostDomTree::build(&all_keys, |k| {
        blocks
            .get(k)
            .map(|blk| successors(blk, exit_key).into_iter().cloned().collect())
            .unwrap_or_default()
    });
    let mut nodes = Vec::new();
    if !emit_region_ir(
        blocks, &dom, &pdom, start, exit_key, stop, None, &mut nodes, depth,
    ) {
        return false;
    }
    if !validate_cfg_bisimulation(blocks, start, exit_key, &nodes) {
        return false;
    }
    render_structured(&nodes, out);
    true
}

#[allow(clippy::too_many_arguments)]
fn emit_region_ir(
    blocks: &BTreeMap<StateKey, StateBlock>,
    dom: &super::cfg_dom::DomTree<StateKey>,
    pdom: &super::cfg_dom::PostDomTree<StateKey>,
    start: &StateKey,
    exit_key: Option<&StateKey>,
    stop: &BTreeSet<StateKey>,
    loop_ctx: Option<&LoopContext>,
    out: &mut Vec<StructuredNode>,
    depth: &mut usize,
) -> bool {
    let mut current = start.clone();
    let mut local_seen = BTreeSet::new();

    loop {
        if let Some(ctx) = loop_ctx {
            if current == ctx.header {
                out.push(StructuredNode::Continue);
                return true;
            }
            if ctx.exit.as_ref() == Some(&current)
                || (ctx.exit.is_none() && exit_key == Some(&current))
            {
                out.push(StructuredNode::Break);
                return true;
            }
        }
        if exit_key == Some(&current) || stop.contains(&current) {
            return true;
        }
        if *depth > MAX_STATES * 2 || !local_seen.insert(current.clone()) {
            return false;
        }
        *depth += 1;

        let Some(blk) = blocks.get(&current) else {
            return false;
        };

        // Cooper–Harvey–Kennedy dominator natural-loop structuring for pre-body
        // (`Jump`) loop headers such as `do { body; } while (cond)` or mid-loop
        // conditional `break` loops.
        if matches!(blk.transition, Transition::Jump(_))
            && loop_ctx.is_none_or(|ctx| ctx.header != current)
            && let Some((_loop_body, exits)) = dom.natural_loop(&current)
            && exits.len() <= 1
        {
            let loop_exit = exits.into_iter().next();
            let Transition::Jump(next) = &blk.transition else {
                unreachable!();
            };
            let ctx = LoopContext {
                header: current.clone(),
                exit: loop_exit.clone(),
            };
            let mut inner_stop = stop.clone();
            inner_stop.insert(current.clone());
            if let Some(ref ex) = loop_exit {
                inner_stop.insert(ex.clone());
            }
            let mut body_nodes: Vec<StructuredNode> =
                blk.body.iter().cloned().map(StructuredNode::Stmt).collect();
            if !emit_region_ir(
                blocks,
                dom,
                pdom,
                next,
                exit_key,
                &inner_stop,
                Some(&ctx),
                &mut body_nodes,
                depth,
            ) {
                return false;
            }
            // Strip a redundant trailing `continue;` at the end of a loop body.
            if matches!(body_nodes.last(), Some(StructuredNode::Continue)) {
                body_nodes.pop();
            }
            out.push(StructuredNode::Loop { body: body_nodes });
            match loop_exit {
                Some(ex) => {
                    current = ex;
                    continue;
                }
                None => return true,
            }
        }

        match &blk.transition {
            Transition::Return => {
                out.extend(blk.body.iter().cloned().map(StructuredNode::Stmt));
                return true;
            }
            Transition::Exit => {
                out.extend(blk.body.iter().cloned().map(StructuredNode::Stmt));
                if let Some(ctx) = loop_ctx
                    && ctx.exit.is_none()
                {
                    out.push(StructuredNode::Break);
                }
                return true;
            }
            Transition::Jump(next) => {
                out.extend(blk.body.iter().cloned().map(StructuredNode::Stmt));
                current = next.clone();
            }
            Transition::Branch {
                cond,
                then_key,
                else_key,
            } => {
                let mut avoid_else = stop.clone();
                avoid_else.insert(else_key.clone());
                let then_loops = exit_key != Some(then_key)
                    && loop_ctx.is_none_or(|c| c.header != current)
                    && can_reach(blocks, then_key, &current, &avoid_else, exit_key);

                let mut avoid_then = stop.clone();
                avoid_then.insert(then_key.clone());
                let else_loops = exit_key != Some(else_key)
                    && loop_ctx.is_none_or(|c| c.header != current)
                    && can_reach(blocks, else_key, &current, &avoid_then, exit_key);

                if then_loops && !else_loops {
                    if body_has_lexical_decl(&blk.body) {
                        return false;
                    }
                    out.extend(blk.body.iter().cloned().map(StructuredNode::Stmt));
                    let mut loop_stop = stop.clone();
                    loop_stop.insert(current.clone());
                    loop_stop.insert(else_key.clone());
                    let mut body_nodes = Vec::new();
                    if !emit_region_ir(
                        blocks,
                        dom,
                        pdom,
                        then_key,
                        exit_key,
                        &loop_stop,
                        None,
                        &mut body_nodes,
                        depth,
                    ) {
                        return false;
                    }
                    body_nodes.extend(blk.body.iter().cloned().map(StructuredNode::Stmt));
                    out.push(StructuredNode::While {
                        cond: cond.clone(),
                        negated: false,
                        body: body_nodes,
                    });
                    current = else_key.clone();
                    continue;
                }
                if else_loops && !then_loops {
                    if body_has_lexical_decl(&blk.body) {
                        return false;
                    }
                    out.extend(blk.body.iter().cloned().map(StructuredNode::Stmt));
                    let mut loop_stop = stop.clone();
                    loop_stop.insert(current.clone());
                    loop_stop.insert(then_key.clone());
                    let mut body_nodes = Vec::new();
                    if !emit_region_ir(
                        blocks,
                        dom,
                        pdom,
                        else_key,
                        exit_key,
                        &loop_stop,
                        None,
                        &mut body_nodes,
                        depth,
                    ) {
                        return false;
                    }
                    body_nodes.extend(blk.body.iter().cloned().map(StructuredNode::Stmt));
                    out.push(StructuredNode::While {
                        cond: cond.clone(),
                        negated: true,
                        body: body_nodes,
                    });
                    current = then_key.clone();
                    continue;
                }

                // Acyclic `if / else` with exact `O(1)` post-dominator (`ipdom`) merge node
                // when valid within the current region, falling back to `find_merge_node`
                // inside loop stop-boundaries.
                out.extend(blk.body.iter().cloned().map(StructuredNode::Stmt));
                let ipdom_merge = pdom
                    .immediate_post_dominator(&current)
                    .filter(|m| !stop.contains(m) && exit_key != Some(m));
                let merge = ipdom_merge
                    .or_else(|| find_merge_node(blocks, then_key, else_key, stop, exit_key));
                let mut branch_stop = stop.clone();
                if let Some(ref m) = merge {
                    branch_stop.insert(m.clone());
                }

                let mut then_nodes = Vec::new();
                if !emit_region_ir(
                    blocks,
                    dom,
                    pdom,
                    then_key,
                    exit_key,
                    &branch_stop,
                    loop_ctx,
                    &mut then_nodes,
                    depth,
                ) {
                    return false;
                }
                let mut else_nodes = Vec::new();
                if !emit_region_ir(
                    blocks,
                    dom,
                    pdom,
                    else_key,
                    exit_key,
                    &branch_stop,
                    loop_ctx,
                    &mut else_nodes,
                    depth,
                ) {
                    return false;
                }

                out.push(StructuredNode::If {
                    cond: cond.clone(),
                    then_branch: then_nodes,
                    else_branch: else_nodes,
                });

                match merge {
                    Some(m) => current = m,
                    None => return true,
                }
            }
        }
    }
}

fn body_has_lexical_decl(body: &[String]) -> bool {
    body.iter().any(|line| {
        let trimmed = line.trim_start();
        trimmed.starts_with("let ") || trimmed.starts_with("const ")
    })
}
