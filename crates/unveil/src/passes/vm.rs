//! Static bytecode VM detector, handler slicer, and two-speed symbolic lifter
//! (VMSpec fast path + Pushan VPC-sensitive 1st Futamura Projection + Blueprint B
//! dominator-tree CFG structuring).
//!
//! Handles both stack VMs (`stack.push`/`stack.pop` and `stack[sp++]`/`stack[--sp]`)
//! and register VMs (`regs[d] = ...`) dispatched via:
//! - `while (ip < code.length) { switch (code[ip++]) { ... } }`
//! - `while (true)` / `for (;;)` with `var op = code[ip++]; switch (op) { ... }`
//! - Function-table indirect dispatch (`handlers[code[ip++]]()`)
//! - Boot-time bytecode decryption (`eval::Machine` trial over pre-loop setup)
//!
//! Handler semantics are sliced (Triton-style backward slicing) and classified
//! directly from AST bodies, making lifting independent of opcode numbering or
//! identifier renaming. Cyclic bytecode CFGs fall back seamlessly from the
//! acyclic fast path to Pushan + `cfg_structurer::structure_cfg_validated`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::SymbolId;
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::{AssignmentOperator, BinaryOperator, UnaryOperator, UpdateOperator};

use crate::edits::Edit;
use crate::eval::{Machine, Value};
use crate::passes::cfg_structurer::{self, CfgGraph, CfgNode, CfgTerm};
use crate::transform::Stats;
use prism::SyntaxUnit;

const MAX_CODE_LEN: usize = 4096;
const MAX_LIFT_STEPS: usize = 512;
const MAX_VM_STATES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
enum VmOp {
    PushImm,
    PushConst,
    BinOp(&'static str),
    CustomBinOp(String),
    UnaryOp(&'static str),
    Pop,
    Dup,
    GetPropStack,
    GetPropConst,
    SetPropStack,
    Call1,
    Jump,
    JumpIfFalse,
    JumpIfTrue,
    Return,
    Throw,
    Nop,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RegVmOp {
    LoadImm,
    LoadConst,
    Move,
    BinOp(&'static str),
    CustomBinOp(String),
    UnaryOp(&'static str),
    GetPropReg,
    GetPropConst,
    SetPropReg,
    Call1,
    Jump,
    JumpIfFalse,
    JumpIfTrue,
    ReturnReg,
    ThrowReg,
    Nop,
}

#[derive(Debug, Clone)]
enum CodeItem {
    Int(i64),
    Expr(String),
}

impl CodeItem {
    fn to_js(&self) -> String {
        match self {
            Self::Int(n) => n.to_string(),
            Self::Expr(s) => s.clone(),
        }
    }
}

enum VmDispatch<'a> {
    Switch(&'a SwitchStatement<'a>),
    Table { table_name: String },
}

struct VmLoopInfo<'a> {
    code_name: String,
    ip_name: String,
    inline_ip_init: Option<i64>,
    dispatch: VmDispatch<'a>,
    loop_span: Span,
}

enum RawHandler<'a> {
    Switch(&'a [Statement<'a>]),
    Func(&'a [Statement<'a>]),
}

pub fn run<'a, 'ast>(
    unit: &'a SyntaxUnit<'a, 'ast>,
    machine: &mut Machine<'a>,
    edits: &mut Vec<Edit>,
    stats: &mut Stats,
) {
    if (!unit.source.contains("while") && !unit.source.contains("for"))
        || (!unit.source.contains("switch") && !unit.source.contains('['))
    {
        return;
    }
    let mut visitor = VmVisitor {
        unit,
        machine,
        edits,
        stats,
    };
    visitor.visit_stmt_list(&unit.program.body);
}

struct VmVisitor<'a, 'ast, 'b> {
    unit: &'a SyntaxUnit<'a, 'ast>,
    machine: &'b mut Machine<'a>,
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
}

impl<'a, 'ast> VmVisitor<'a, 'ast, '_> {
    fn visit_stmt_list(&mut self, stmts: &'a [Statement<'a>]) {
        if self.try_lift_statements(stmts) {
            return;
        }
        for stmt in stmts {
            self.visit_stmt(stmt);
        }
    }

    fn visit_stmt(&mut self, stmt: &'a Statement<'a>) {
        match stmt {
            Statement::BlockStatement(b) => self.visit_stmt_list(&b.body),
            Statement::FunctionDeclaration(f) => {
                if let Some(body) = &f.body {
                    self.visit_stmt_list(&body.statements);
                }
            }
            Statement::IfStatement(ifs) => {
                self.visit_stmt(&ifs.consequent);
                if let Some(alt) = &ifs.alternate {
                    self.visit_stmt(alt);
                }
            }
            Statement::WhileStatement(w) => self.visit_stmt(&w.body),
            Statement::DoWhileStatement(d) => self.visit_stmt(&d.body),
            Statement::ForStatement(f) => self.visit_stmt(&f.body),
            Statement::ForInStatement(f) => self.visit_stmt(&f.body),
            Statement::ForOfStatement(f) => self.visit_stmt(&f.body),
            Statement::SwitchStatement(sw) => {
                for case in &sw.cases {
                    self.visit_stmt_list(&case.consequent);
                }
            }
            Statement::TryStatement(t) => {
                self.visit_stmt_list(&t.block.body);
                if let Some(h) = &t.handler {
                    self.visit_stmt_list(&h.body.body);
                }
                if let Some(f) = &t.finalizer {
                    self.visit_stmt_list(&f.body);
                }
            }
            Statement::LabeledStatement(l) => self.visit_stmt(&l.body),
            Statement::VariableDeclaration(decl) => {
                for d in &decl.declarations {
                    if let Some(init) = &d.init {
                        self.visit_expr_nested_fns(init);
                    }
                }
            }
            Statement::ExpressionStatement(es) => self.visit_expr_nested_fns(&es.expression),
            Statement::ReturnStatement(ret) => {
                if let Some(arg) = &ret.argument {
                    self.visit_expr_nested_fns(arg);
                }
            }
            Statement::ExportDefaultDeclaration(ed) => {
                if let ExportDefaultDeclarationKind::FunctionDeclaration(f) = &ed.declaration
                    && let Some(body) = &f.body
                {
                    self.visit_stmt_list(&body.statements);
                }
            }
            Statement::ExportDeclaration(en) => {
                if let Declaration::FunctionDeclaration(f) = &en.declaration
                    && let Some(body) = &f.body
                {
                    self.visit_stmt_list(&body.statements);
                }
            }
            _ => {}
        }
    }

    fn visit_expr_nested_fns(&mut self, expr: &'a Expression<'a>) {
        match strip_parens(expr) {
            Expression::FunctionExpression(f) => {
                if let Some(body) = &f.body {
                    self.visit_stmt_list(&body.statements);
                }
            }
            Expression::ArrowFunctionExpression(a) => {
                if let ArrowFunctionBody::FunctionBody(body) = &a.body {
                    self.visit_stmt_list(&body.statements);
                } else if let Some(inner) = a.body.as_expression() {
                    self.visit_expr_nested_fns(inner);
                }
            }
            Expression::CallExpression(c) => {
                self.visit_expr_nested_fns(&c.callee);
                for arg in &c.arguments {
                    if let Some(e) = arg.as_expression() {
                        self.visit_expr_nested_fns(e);
                    }
                }
            }
            Expression::AssignmentExpression(a) => self.visit_expr_nested_fns(&a.right),
            Expression::SequenceExpression(s) => {
                for e in &s.expressions {
                    self.visit_expr_nested_fns(e);
                }
            }
            Expression::ObjectExpression(o) => {
                for prop in &o.properties {
                    if let ObjectPropertyKind::ObjectProperty(p) = prop {
                        self.visit_expr_nested_fns(&p.value);
                    }
                }
            }
            Expression::ArrayExpression(a) => {
                for el in &a.elements {
                    if let Some(e) = el.as_expression() {
                        self.visit_expr_nested_fns(e);
                    }
                }
            }
            _ => {}
        }
    }
}

impl<'a, 'ast> VmVisitor<'a, 'ast, '_> {
    fn try_lift_statements(&mut self, stmts: &'a [Statement<'a>]) -> bool {
        let mut candidates: Vec<(usize, VmLoopInfo<'a>)> = Vec::new();
        for (idx, stmt) in stmts.iter().enumerate() {
            if let Some(info) = match_vm_stmt(stmt) {
                candidates.push((idx, info));
            }
        }
        for (loop_idx, loop_info) in candidates {
            if self.try_lift_at(stmts, loop_idx, loop_info) {
                return true;
            }
        }
        false
    }

    fn try_lift_at(
        &mut self,
        stmts: &'a [Statement<'a>],
        loop_idx: usize,
        loop_info: VmLoopInfo<'a>,
    ) -> bool {
        let pre = &stmts[..loop_idx];
        let mut code_decl: Option<(usize, SymbolId, Option<Vec<CodeItem>>)> = None;
        let mut ip_decl: Option<(usize, SymbolId, i64)> = None;
        let mut sp_decl: Option<(usize, SymbolId, String)> = None;
        let mut consts_decl: Option<(usize, SymbolId, String, Option<Vec<String>>)> = None;
        type HandlerEntries<'h> = Vec<(i64, &'h [Statement<'h>])>;
        let mut handlers_decl: Option<(usize, SymbolId, HandlerEntries<'a>)> = None;
        let mut stack_candidates: Vec<(usize, SymbolId, String)> = Vec::new();

        for (idx, stmt) in pre.iter().enumerate() {
            let Statement::VariableDeclaration(decl) = stmt else {
                continue;
            };
            if decl.declarations.len() != 1 {
                continue;
            }
            let d = &decl.declarations[0];
            let BindingPattern::BindingIdentifier(id) = &d.id else {
                continue;
            };
            let Some(sym) = id.symbol_id.get() else {
                continue;
            };
            let name = id.name.as_str();
            let Some(init) = &d.init else {
                continue;
            };

            if name == loop_info.code_name {
                let inline_items = match strip_parens(init) {
                    Expression::ArrayExpression(arr)
                        if !arr.elements.is_empty() && arr.elements.len() <= MAX_CODE_LEN =>
                    {
                        extract_code_items(arr, self.unit.source)
                    }
                    _ => None,
                };
                code_decl = Some((idx, sym, inline_items));
                continue;
            }
            if name == loop_info.ip_name
                && loop_info.inline_ip_init.is_none()
                && let Some(init_ip) = parse_int_lit(init)
            {
                ip_decl = Some((idx, sym, init_ip));
                continue;
            }
            if let VmDispatch::Table { table_name } = &loop_info.dispatch
                && name == table_name
                && let Some(entries) = extract_handler_table(init)
            {
                handlers_decl = Some((idx, sym, entries));
                continue;
            }
            if let Expression::ArrayExpression(arr) = strip_parens(init) {
                if arr.elements.is_empty() {
                    stack_candidates.push((idx, sym, name.to_owned()));
                } else if consts_decl.is_none() && arr.elements.len() <= MAX_CODE_LEN {
                    let pool = extract_const_pool_items(arr, self.unit.source);
                    consts_decl = Some((idx, sym, name.to_owned(), pool));
                }
                continue;
            }
            if matches!(strip_parens(init), Expression::ObjectExpression(obj) if obj.properties.is_empty())
            {
                stack_candidates.push((idx, sym, name.to_owned()));
                continue;
            }
            if parse_int_lit(init) == Some(0) && sp_decl.is_none() {
                sp_decl = Some((idx, sym, name.to_owned()));
            }
        }

        let Some((code_idx, code_sym, mut inline_code)) = code_decl else {
            return false;
        };
        let init_ip = match (ip_decl, loop_info.inline_ip_init) {
            (Some((_, _, ip)), _) => ip,
            (None, Some(ip)) => ip,
            (None, None) => return false,
        };

        // Collect handlers either from the switch cases or from the function table.
        let raw_handlers: Vec<(i64, RawHandler<'a>)> = match &loop_info.dispatch {
            VmDispatch::Switch(sw) => {
                let mut out = Vec::new();
                for case in &sw.cases {
                    let Some(test) = &case.test else {
                        continue;
                    };
                    let Some(op) = parse_int_lit(test) else {
                        return false;
                    };
                    out.push((op, RawHandler::Switch(&case.consequent)));
                }
                out
            }
            VmDispatch::Table { .. } => {
                let Some((_, _, entries)) = &handlers_decl else {
                    return false;
                };
                entries
                    .iter()
                    .map(|&(op, body)| (op, RawHandler::Func(body)))
                    .collect()
            }
        };
        if raw_handlers.len() < 3 {
            return false;
        }

        // Identify the stack/regs array inside the dispatcher.
        let mut chosen_stack = None;
        for (s_idx, s_sym, s_name) in stack_candidates {
            if raw_handlers
                .iter()
                .any(|(_, h)| handler_mentions_ident(h, &s_name))
            {
                chosen_stack = Some((s_idx, s_sym, s_name));
                break;
            }
        }
        let Some((stack_idx, stack_sym, stack_name)) = chosen_stack else {
            return false;
        };

        let sp_info = sp_decl.filter(|(_, _, name)| {
            raw_handlers
                .iter()
                .any(|(_, h)| handler_mentions_ident(h, name))
        });
        let consts_info = consts_decl.filter(|(_, _, name, _)| {
            raw_handlers
                .iter()
                .any(|(_, h)| handler_mentions_ident(h, name))
        });

        // Check whether pre-loop code mutates `code` (boot-time decryption) or if `code` needs evaluation.
        // Skip the dispatch function table declaration itself, whose closures naturally read `code`.
        let handlers_idx = handlers_decl.as_ref().map(|(i, _, _)| *i);
        let code_mutated_before_loop = pre
            .iter()
            .enumerate()
            .skip(code_idx + 1)
            .filter(|(i, _)| Some(*i) != handlers_idx)
            .any(|(_, s)| stmt_mentions_sym(self.unit, s, code_sym));
        let mut extra_setup_indices: Vec<usize> = Vec::new();
        let mut extra_setup_syms: Vec<SymbolId> = Vec::new();
        let mut consts_pool: Option<Vec<String>> =
            consts_info.as_ref().and_then(|(_, _, _, p)| p.clone());

        if inline_code.is_none() || code_mutated_before_loop {
            let consts_name_opt = consts_info.as_ref().map(|(_, _, n, _)| n.as_str());
            let decrypted =
                decrypt_vm_setup(self.machine, pre, &loop_info.code_name, consts_name_opt);
            let Some((items, decrypted_consts)) = decrypted else {
                return false;
            };
            inline_code = Some(items);
            if decrypted_consts.is_some() {
                consts_pool = decrypted_consts;
            }
            // Identify pure helper statements in `pre` (before `loop_idx`) belonging solely to building `code`.
            if !collect_code_prep_stmts(
                self.unit,
                pre,
                code_sym,
                consts_info.as_ref().map(|(_, s, _, _)| *s),
                &[
                    Some(code_idx),
                    ip_decl.map(|(i, _, _)| i),
                    Some(stack_idx),
                    sp_info.as_ref().map(|(i, _, _)| *i),
                    consts_info.as_ref().map(|(i, _, _, _)| *i),
                    handlers_decl.as_ref().map(|(i, _, _)| *i),
                ],
                &mut extra_setup_indices,
                &mut extra_setup_syms,
            ) {
                return false;
            }
        }

        let Some(code_items) = inline_code else {
            return false;
        };
        if code_items.is_empty() || code_items.len() > MAX_CODE_LEN {
            return false;
        }

        // Gather all setup statement indices and verify every VM symbol is confined
        // strictly to those setup statements + `loop_span`.
        let mut setup_indices: BTreeSet<usize> = BTreeSet::new();
        setup_indices.insert(code_idx);
        if let Some((idx, _, _)) = ip_decl {
            setup_indices.insert(idx);
        }
        setup_indices.insert(stack_idx);
        if let Some((idx, _, _)) = &sp_info {
            setup_indices.insert(*idx);
        }
        if let Some((idx, _, _, _)) = &consts_info {
            setup_indices.insert(*idx);
        }
        if let Some((idx, _, _)) = &handlers_decl {
            setup_indices.insert(*idx);
        }
        setup_indices.extend(extra_setup_indices);

        let mut allowed_spans: Vec<Span> = setup_indices.iter().map(|&i| stmts[i].span()).collect();
        allowed_spans.push(loop_info.loop_span);

        let mut vm_syms = vec![code_sym, stack_sym];
        if let Some((_, sym, _)) = ip_decl {
            vm_syms.push(sym);
        }
        if let Some((_, sym, _)) = &sp_info {
            vm_syms.push(*sym);
        }
        if let Some((_, sym, _, _)) = &consts_info {
            vm_syms.push(*sym);
        }
        if let Some((_, sym, _)) = &handlers_decl {
            vm_syms.push(*sym);
        }
        vm_syms.extend(extra_setup_syms);

        for sym in vm_syms {
            if !all_refs_in_spans(self.unit, sym, &allowed_spans) {
                return false;
            }
        }

        let sp_name = sp_info.as_ref().map(|(_, _, n)| n.as_str());
        let consts_name = consts_info.as_ref().map(|(_, _, n, _)| n.as_str());
        let consts_slice = consts_pool.as_deref().unwrap_or(&[]);

        // Attempt Stack-VM classification, then Register-VM classification.
        let mut stack_ops: BTreeMap<i64, VmOp> = BTreeMap::new();
        for &(opcode, ref raw) in &raw_handlers {
            let sliced = slice_handler_stmts(
                raw.stmts(),
                &loop_info.code_name,
                &loop_info.ip_name,
                &stack_name,
                sp_name,
            );
            if let Some(op) = classify_handler(
                &sliced,
                &loop_info.code_name,
                &loop_info.ip_name,
                &stack_name,
                sp_name,
                consts_name,
                self.unit.source,
            ) {
                stack_ops.insert(opcode, op);
            }
        }

        let lifted_code: Option<String> = if stack_ops.len() >= 3 {
            // Fast path (`VMSpec`): acyclic straight-line/tree lifting.
            let mut stack: Vec<String> = Vec::new();
            let mut out: Vec<String> = Vec::new();
            let mut steps = 0usize;
            if lift_stack_fast(
                &code_items,
                consts_slice,
                &stack_ops,
                init_ip,
                &mut stack,
                &mut out,
                &mut steps,
                &BTreeSet::new(),
            ) && !out.is_empty()
            {
                Some(out.join("\n"))
            } else {
                // General path (`Pushan` VPC-sensitive CFG + `cfg_structurer`).
                lift_stack_pushan_cfg(&code_items, consts_slice, &stack_ops, init_ip)
            }
        } else {
            let mut reg_ops: BTreeMap<i64, RegVmOp> = BTreeMap::new();
            for &(opcode, ref raw) in &raw_handlers {
                let sliced = slice_handler_stmts(
                    raw.stmts(),
                    &loop_info.code_name,
                    &loop_info.ip_name,
                    &stack_name,
                    sp_name,
                );
                if let Some(op) = classify_reg_handler(
                    &sliced,
                    &loop_info.code_name,
                    &loop_info.ip_name,
                    &stack_name,
                    consts_name,
                    self.unit.source,
                ) {
                    reg_ops.insert(opcode, op);
                }
            }
            if reg_ops.len() >= 3 {
                let mut regs: BTreeMap<i64, String> = BTreeMap::new();
                let mut out: Vec<String> = Vec::new();
                let mut steps = 0usize;
                if lift_reg_fast(
                    &code_items,
                    consts_slice,
                    &reg_ops,
                    init_ip,
                    &mut regs,
                    &mut out,
                    &mut steps,
                    &BTreeSet::new(),
                ) && !out.is_empty()
                {
                    Some(out.join("\n"))
                } else {
                    lift_reg_pushan_cfg(&code_items, consts_slice, &reg_ops, init_ip)
                }
            } else {
                None
            }
        };

        let Some(lifted) = lifted_code else {
            return false;
        };

        let parsed = prism::analyze_file(
            std::path::Path::new("vm_lifted.js"),
            &format!("function _v() {{\n{lifted}\n}}"),
            |_| (),
        );
        if parsed.fatal_error || !parsed.diagnostics.is_empty() {
            return false;
        }

        for decl_idx in setup_indices {
            let sp = crate::util::full_line(self.unit.source, stmts[decl_idx].span());
            self.edits.push(Edit::new(sp.start, sp.end, ""));
        }
        self.edits.push(Edit::new(
            loop_info.loop_span.start,
            loop_info.loop_span.end,
            lifted,
        ));
        self.stats.unflattened += 1;
        true
    }
}

impl<'a> RawHandler<'a> {
    fn stmts(&self) -> &'a [Statement<'a>] {
        match self {
            Self::Switch(s) | Self::Func(s) => s,
        }
    }
}

// ---------------------------------------------------------------------------
// Structural VM loop & setup matchers (`VMHunt`-style)
// ---------------------------------------------------------------------------

fn strip_parens<'a>(mut expr: &'a Expression<'a>) -> &'a Expression<'a> {
    while let Expression::ParenthesizedExpression(p) = expr {
        expr = &p.expression;
    }
    expr
}

fn parse_int_lit(expr: &Expression<'_>) -> Option<i64> {
    match strip_parens(expr) {
        Expression::NumericLiteral(n)
            if n.value.is_finite() && n.value.fract() == 0.0 && n.value.abs() < 1e15 =>
        {
            Some(n.value as i64)
        }
        Expression::UnaryExpression(u) if u.operator == UnaryOperator::UnaryNegation => {
            parse_int_lit(&u.argument).map(|v| -v)
        }
        _ => None,
    }
}

fn match_vm_stmt<'a>(stmt: &'a Statement<'a>) -> Option<VmLoopInfo<'a>> {
    match stmt {
        Statement::WhileStatement(wh) => {
            let (code_name, ip_name, dispatch) = match_loop_body(&wh.body)?;
            if !loop_cond_ok(&wh.test, &code_name, &ip_name) {
                return None;
            }
            Some(VmLoopInfo {
                code_name,
                ip_name,
                inline_ip_init: None,
                dispatch,
                loop_span: wh.span,
            })
        }
        Statement::ForStatement(fr) => {
            let (code_name, ip_name, dispatch) = match_loop_body(&fr.body)?;
            if let Some(test) = &fr.test
                && !loop_cond_ok(test, &code_name, &ip_name)
            {
                return None;
            }
            if fr.update.is_some() {
                return None;
            }
            let inline_ip_init = match &fr.init {
                None => None,
                Some(ForStatementInit::VariableDeclaration(decl)) => {
                    if decl.declarations.len() != 1 {
                        return None;
                    }
                    let d = &decl.declarations[0];
                    let BindingPattern::BindingIdentifier(id) = &d.id else {
                        return None;
                    };
                    if id.name.as_str() != ip_name {
                        return None;
                    }
                    Some(parse_int_lit(d.init.as_ref()?)?)
                }
                _ => return None,
            };
            Some(VmLoopInfo {
                code_name,
                ip_name,
                inline_ip_init,
                dispatch,
                loop_span: fr.span,
            })
        }
        _ => None,
    }
}

fn loop_cond_ok(test: &Expression<'_>, code_name: &str, ip_name: &str) -> bool {
    match strip_parens(test) {
        Expression::BooleanLiteral(b) => b.value,
        Expression::NumericLiteral(n) => n.value != 0.0,
        Expression::BinaryExpression(bin) if bin.operator == BinaryOperator::LessThan => {
            matches!(strip_parens(&bin.left), Expression::Identifier(id) if id.name.as_str() == ip_name)
                && matches!(
                    strip_parens(&bin.right),
                    Expression::StaticMemberExpression(m)
                        if m.property.name.as_str() == "length"
                        && matches!(strip_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == code_name)
                )
        }
        _ => false,
    }
}

fn match_loop_body<'a>(body: &'a Statement<'a>) -> Option<(String, String, VmDispatch<'a>)> {
    let stmts: &'a [Statement<'a>] = match body {
        Statement::BlockStatement(b) => &b.body,
        other => std::slice::from_ref(other),
    };
    if stmts.is_empty() || stmts.len() > 3 {
        return None;
    }

    // Form 1: single `switch (code[ip++])` or single `handlers[code[ip++]]()`.
    if stmts.len() == 1 {
        if let Statement::SwitchStatement(sw) = &stmts[0]
            && sw.cases.len() >= 3
            && let Some((c, i)) = match_code_ip_postinc(&sw.discriminant)
        {
            return Some((c, i, VmDispatch::Switch(sw)));
        }
        if let Some((table_name, c, i)) = match_indirect_dispatch_call(&stmts[0]) {
            return Some((c, i, VmDispatch::Table { table_name }));
        }
    }

    // Form 2/3: `var op = code[ip++]; [if (ip >= code.length) break;] switch (op) / handlers[op]()`
    if stmts.len() >= 2
        && let Some((op_var, c, i)) = match_fetch_op_var(&stmts[0])
    {
        let last = stmts.last()?;
        if stmts.len() == 3 && !is_bounds_break_stmt(&stmts[1], &c, &i, &op_var) {
            return None;
        }
        if let Statement::SwitchStatement(sw) = last
            && sw.cases.len() >= 3
            && matches!(strip_parens(&sw.discriminant), Expression::Identifier(id) if id.name.as_str() == op_var)
        {
            return Some((c, i, VmDispatch::Switch(sw)));
        }
        if let Some(table_name) = match_indirect_dispatch_by_var(last, &op_var) {
            return Some((c, i, VmDispatch::Table { table_name }));
        }
    }

    // Also allow `if (ip >= code.length) break;` before `switch (code[ip++])`
    if stmts.len() == 2
        && is_bounds_break_stmt(&stmts[0], "", "", "")
        && let Statement::SwitchStatement(sw) = &stmts[1]
        && sw.cases.len() >= 3
        && let Some((c, i)) = match_code_ip_postinc(&sw.discriminant)
    {
        return Some((c, i, VmDispatch::Switch(sw)));
    }

    None
}

fn match_fetch_op_var(stmt: &Statement<'_>) -> Option<(String, String, String)> {
    match stmt {
        Statement::VariableDeclaration(decl) if decl.declarations.len() == 1 => {
            let d = &decl.declarations[0];
            let BindingPattern::BindingIdentifier(id) = &d.id else {
                return None;
            };
            let (c, i) = match_code_ip_postinc(d.init.as_ref()?)?;
            Some((id.name.as_str().to_owned(), c, i))
        }
        Statement::ExpressionStatement(es) => {
            let Expression::AssignmentExpression(a) = strip_parens(&es.expression) else {
                return None;
            };
            if a.operator != AssignmentOperator::Assign {
                return None;
            }
            let AssignmentTarget::AssignmentTargetIdentifier(id) = &a.left else {
                return None;
            };
            let (c, i) = match_code_ip_postinc(&a.right)?;
            Some((id.name.as_str().to_owned(), c, i))
        }
        _ => None,
    }
}

fn is_bounds_break_stmt(stmt: &Statement<'_>, _c: &str, _i: &str, _op: &str) -> bool {
    let Statement::IfStatement(ifs) = stmt else {
        return false;
    };
    if ifs.alternate.is_some() {
        return false;
    }
    match &ifs.consequent {
        Statement::BreakStatement(_) => true,
        Statement::BlockStatement(b) => {
            b.body.len() == 1 && matches!(&b.body[0], Statement::BreakStatement(_))
        }
        _ => false,
    }
}

fn match_indirect_dispatch_call(stmt: &Statement<'_>) -> Option<(String, String, String)> {
    let Statement::ExpressionStatement(es) = stmt else {
        return None;
    };
    let Expression::CallExpression(call) = strip_parens(&es.expression) else {
        return None;
    };
    if !call.arguments.is_empty() {
        return None;
    }
    let Expression::ComputedMemberExpression(m) = strip_parens(&call.callee) else {
        return None;
    };
    let Expression::Identifier(tbl) = strip_parens(&m.object) else {
        return None;
    };
    let (code_name, ip_name) = match_code_ip_postinc(&m.expression)?;
    Some((tbl.name.as_str().to_owned(), code_name, ip_name))
}

fn match_indirect_dispatch_by_var(stmt: &Statement<'_>, op_var: &str) -> Option<String> {
    let Statement::ExpressionStatement(es) = stmt else {
        return None;
    };
    let Expression::CallExpression(call) = strip_parens(&es.expression) else {
        return None;
    };
    if !call.arguments.is_empty() {
        return None;
    }
    let Expression::ComputedMemberExpression(m) = strip_parens(&call.callee) else {
        return None;
    };
    let Expression::Identifier(tbl) = strip_parens(&m.object) else {
        return None;
    };
    if matches!(strip_parens(&m.expression), Expression::Identifier(id) if id.name.as_str() == op_var)
    {
        Some(tbl.name.as_str().to_owned())
    } else {
        None
    }
}

fn extract_handler_table<'a>(init: &'a Expression<'a>) -> Option<Vec<(i64, &'a [Statement<'a>])>> {
    match strip_parens(init) {
        Expression::ArrayExpression(arr) if arr.elements.len() >= 3 => {
            let mut out = Vec::new();
            for (idx, el) in arr.elements.iter().enumerate() {
                if matches!(el, ArrayExpressionElement::Elision(_)) {
                    continue;
                }
                let expr = el.as_expression()?;
                let body = fn_expr_stmts(expr)?;
                out.push((idx as i64, body));
            }
            (out.len() >= 3).then_some(out)
        }
        Expression::ObjectExpression(obj) if obj.properties.len() >= 3 => {
            let mut out = Vec::new();
            for prop in &obj.properties {
                let ObjectPropertyKind::ObjectProperty(p) = prop else {
                    return None;
                };
                if p.computed {
                    return None;
                }
                let op = match &p.key {
                    PropertyKey::NumericLiteral(n)
                        if n.value.is_finite() && n.value.fract() == 0.0 =>
                    {
                        n.value as i64
                    }
                    PropertyKey::StaticIdentifier(id) => id.name.as_str().parse::<i64>().ok()?,
                    PropertyKey::StringLiteral(s) => s.value.as_str()?.parse::<i64>().ok()?,
                    _ => return None,
                };
                let body = fn_expr_stmts(&p.value)?;
                out.push((op, body));
            }
            (out.len() >= 3).then_some(out)
        }
        _ => None,
    }
}

fn fn_expr_stmts<'a>(expr: &'a Expression<'a>) -> Option<&'a [Statement<'a>]> {
    match strip_parens(expr) {
        Expression::FunctionExpression(f) if f.params.items.is_empty() => {
            f.body.as_ref().map(|b| b.statements.as_slice())
        }
        Expression::ArrowFunctionExpression(a) if a.params.items.is_empty() => {
            if let ArrowFunctionBody::FunctionBody(body) = &a.body {
                Some(body.statements.as_slice())
            } else {
                None
            }
        }
        _ => None,
    }
}

fn extract_code_items(arr: &ArrayExpression<'_>, source: &str) -> Option<Vec<CodeItem>> {
    let mut items = Vec::with_capacity(arr.elements.len());
    for el in &arr.elements {
        let expr = el.as_expression()?;
        if let Some(n) = parse_int_lit(expr) {
            items.push(CodeItem::Int(n));
        } else if is_pure_code_operand(expr) {
            items.push(CodeItem::Expr(
                crate::util::slice(source, expr.span()).trim().to_owned(),
            ));
        } else {
            return None;
        }
    }
    Some(items)
}

fn extract_const_pool_items(arr: &ArrayExpression<'_>, source: &str) -> Option<Vec<String>> {
    let mut out = Vec::with_capacity(arr.elements.len());
    for el in &arr.elements {
        let expr = el.as_expression()?;
        if !is_pure_code_operand(expr) {
            return None;
        }
        out.push(crate::util::slice(source, expr.span()).trim().to_owned());
    }
    Some(out)
}

fn is_pure_code_operand(expr: &Expression<'_>) -> bool {
    matches!(
        strip_parens(expr),
        Expression::Identifier(_)
            | Expression::NumericLiteral(_)
            | Expression::StringLiteral(_)
            | Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_)
    )
}

// ---------------------------------------------------------------------------
// Boot-time bytecode decryption (`eval::Machine` bounded trial)
// ---------------------------------------------------------------------------

fn decrypt_vm_setup<'a>(
    machine: &mut Machine<'a>,
    pre_stmts: &'a [Statement<'a>],
    code_name: &str,
    consts_name: Option<&str>,
) -> Option<(Vec<CodeItem>, Option<Vec<String>>)> {
    machine.begin_trial();
    let (saved_scopes, env) = machine.push_bindings_scope(&[]);
    let res = (|| {
        machine.exec_statements(pre_stmts, env).ok()?;
        let code_val = machine.lookup(env, code_name)?;
        let items = value_to_code_items(machine, code_val)?;
        let consts = consts_name.and_then(|cname| {
            let v = machine.lookup(env, cname)?;
            value_to_const_pool(machine, v)
        });
        Some((items, consts))
    })();
    machine.pop_bindings_scope(saved_scopes);
    machine.rollback_trial();
    res
}

fn value_to_code_items(machine: &Machine<'_>, val: Value) -> Option<Vec<CodeItem>> {
    match val {
        Value::Array(id) => {
            let slice = machine.array_slice(id)?;
            if slice.is_empty() || slice.len() > MAX_CODE_LEN {
                return None;
            }
            let mut out = Vec::with_capacity(slice.len());
            for &el in slice {
                out.push(value_to_code_item(machine, el)?);
            }
            Some(out)
        }
        Value::Bytes(id) => {
            let slice = machine.bytes_slice(id)?;
            if slice.is_empty() || slice.len() > MAX_CODE_LEN {
                return None;
            }
            Some(slice.iter().map(|&b| CodeItem::Int(i64::from(b))).collect())
        }
        _ => None,
    }
}

fn value_to_code_item(machine: &Machine<'_>, val: Value) -> Option<CodeItem> {
    match val {
        Value::Num(n) if n.is_finite() && n.fract() == 0.0 && n.abs() < 1e15 => {
            Some(CodeItem::Int(n as i64))
        }
        Value::Num(_) | Value::Bool(_) | Value::Str(_) | Value::Null | Value::Undefined => {
            machine.render(val).map(CodeItem::Expr)
        }
        _ => None,
    }
}

fn value_to_const_pool(machine: &Machine<'_>, val: Value) -> Option<Vec<String>> {
    let Value::Array(id) = val else {
        return None;
    };
    let slice = machine.array_slice(id)?;
    if slice.len() > MAX_CODE_LEN {
        return None;
    }
    slice.iter().map(|&v| machine.render(v)).collect()
}

fn collect_code_prep_stmts(
    unit: &SyntaxUnit<'_, '_>,
    pre: &[Statement<'_>],
    code_sym: SymbolId,
    consts_sym: Option<SymbolId>,
    known_vm_indices: &[Option<usize>],
    extra_indices: &mut Vec<usize>,
    extra_syms: &mut Vec<SymbolId>,
) -> bool {
    let mut tracked_syms: BTreeSet<SymbolId> = BTreeSet::new();
    tracked_syms.insert(code_sym);
    if let Some(cs) = consts_sym {
        tracked_syms.insert(cs);
    }

    let known_set: BTreeSet<usize> = known_vm_indices.iter().flatten().copied().collect();
    // Iterate backward from the end of `pre` collecting statements that write into
    // `code_sym`/`consts_sym` or declare pure scratch vars consumed by those writers.
    let mut candidate_indices: Vec<usize> = Vec::new();
    for (idx, stmt) in pre.iter().enumerate().rev() {
        if known_set.contains(&idx) {
            continue;
        }
        let touches_tracked = tracked_syms
            .iter()
            .any(|&sym| stmt_mentions_sym(unit, stmt, sym));
        if touches_tracked {
            if !is_safe_setup_stmt(unit, stmt) {
                return false;
            }
            candidate_indices.push(idx);
            collect_declared_syms_in_stmt(stmt, &mut tracked_syms, extra_syms);
            continue;
        }
        if let Statement::VariableDeclaration(decl) = stmt
            && decl.declarations.iter().all(|d| {
                matches!(&d.id, BindingPattern::BindingIdentifier(id)
                    if id.symbol_id.get().is_some_and(|s| tracked_syms.contains(&s)))
            })
        {
            if !is_safe_setup_stmt(unit, stmt) {
                return false;
            }
            candidate_indices.push(idx);
        }
    }

    // Also include declarations of scratch variables referenced by `candidate_indices`.
    let mut refd_syms: BTreeSet<SymbolId> = BTreeSet::new();
    for &idx in &candidate_indices {
        collect_referenced_syms(unit, &pre[idx], &mut refd_syms);
    }
    for (idx, stmt) in pre.iter().enumerate() {
        if known_set.contains(&idx) || candidate_indices.contains(&idx) {
            continue;
        }
        let Statement::VariableDeclaration(decl) = stmt else {
            continue;
        };
        let declares_refd = decl.declarations.iter().all(|d| {
            matches!(&d.id, BindingPattern::BindingIdentifier(id)
                if id.symbol_id.get().is_some_and(|s| refd_syms.contains(&s)))
        });
        if declares_refd {
            if !is_safe_setup_stmt(unit, stmt) {
                return false;
            }
            candidate_indices.push(idx);
            collect_declared_syms_in_stmt(stmt, &mut tracked_syms, extra_syms);
        }
    }

    extra_indices.extend(candidate_indices);
    true
}

fn is_safe_setup_stmt(unit: &SyntaxUnit<'_, '_>, stmt: &Statement<'_>) -> bool {
    let mut checker = SetupSafetyCheck {
        unit,
        unsafe_found: false,
    };
    checker.visit_statement(stmt);
    !checker.unsafe_found
}

struct SetupSafetyCheck<'a, 'b> {
    unit: &'b SyntaxUnit<'a, 'b>,
    unsafe_found: bool,
}

impl<'a> Visit<'a> for SetupSafetyCheck<'a, '_> {
    fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
        // Any reference to an unresolved external (other than benign pure builtins) aborts deletion.
        let sym_opt = self
            .unit
            .semantic
            .scoping()
            .get_reference(id.reference_id())
            .symbol_id();
        if sym_opt.is_none()
            && !matches!(
                id.name.as_str(),
                "atob"
                    | "btoa"
                    | "parseInt"
                    | "Number"
                    | "String"
                    | "Array"
                    | "Uint8Array"
                    | "Int8Array"
                    | "Int32Array"
                    | "Uint32Array"
                    | "Math"
                    | "undefined"
            )
        {
            self.unsafe_found = true;
        }
    }
}

fn collect_declared_syms_in_stmt(
    stmt: &Statement<'_>,
    tracked: &mut BTreeSet<SymbolId>,
    extra_syms: &mut Vec<SymbolId>,
) {
    struct DeclWalk<'a>(&'a mut BTreeSet<SymbolId>, &'a mut Vec<SymbolId>);
    impl<'a> Visit<'a> for DeclWalk<'_> {
        fn visit_binding_identifier(&mut self, id: &BindingIdentifier<'a>) {
            if let Some(sym) = id.symbol_id.get()
                && self.0.insert(sym)
            {
                self.1.push(sym);
            }
        }
    }
    DeclWalk(tracked, extra_syms).visit_statement(stmt);
}

fn collect_referenced_syms(
    unit: &SyntaxUnit<'_, '_>,
    stmt: &Statement<'_>,
    out: &mut BTreeSet<SymbolId>,
) {
    struct RefWalk<'a, 'b>(&'b SyntaxUnit<'a, 'b>, &'b mut BTreeSet<SymbolId>);
    impl<'a> Visit<'a> for RefWalk<'a, '_> {
        fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
            if let Some(sym) = self
                .0
                .semantic
                .scoping()
                .get_reference(id.reference_id())
                .symbol_id()
            {
                self.1.insert(sym);
            }
        }
    }
    RefWalk(unit, out).visit_statement(stmt);
}

fn stmt_mentions_sym(unit: &SyntaxUnit<'_, '_>, stmt: &Statement<'_>, sym: SymbolId) -> bool {
    let span = stmt.span();
    let nodes = unit.semantic.nodes();
    unit.semantic.symbol_references(sym).any(|r| {
        let rs = nodes.get_node(r.node_id()).kind().span();
        rs.start >= span.start && rs.end <= span.end
    })
}

fn all_refs_in_spans(unit: &SyntaxUnit<'_, '_>, sym: SymbolId, spans: &[Span]) -> bool {
    let nodes = unit.semantic.nodes();
    unit.semantic.symbol_references(sym).all(|reference| {
        let rs = nodes.get_node(reference.node_id()).kind().span();
        spans
            .iter()
            .any(|sp| rs.start >= sp.start && rs.end <= sp.end)
    })
}

fn handler_mentions_ident(handler: &RawHandler<'_>, name: &str) -> bool {
    struct Finder<'a> {
        name: &'a str,
        found: bool,
    }
    impl<'a> Visit<'a> for Finder<'_> {
        fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
            if id.name.as_str() == self.name {
                self.found = true;
            }
        }
    }
    let mut f = Finder { name, found: false };
    for s in handler.stmts() {
        f.visit_statement(s);
    }
    f.found
}

// ---------------------------------------------------------------------------
// Triton-Style Backward Handler Slicing
// ---------------------------------------------------------------------------

fn slice_handler_stmts<'a>(
    consequent: &'a [Statement<'a>],
    code_name: &str,
    ip_name: &str,
    stack_name: &str,
    sp_name: Option<&str>,
) -> Vec<&'a Statement<'a>> {
    let unwrapped: &'a [Statement<'a>] = match consequent {
        [Statement::BlockStatement(b)] => &b.body,
        other => other,
    };
    let core: &'a [Statement<'a>] = match unwrapped.last() {
        Some(Statement::BreakStatement(b)) if b.label.is_none() => {
            &unwrapped[..unwrapped.len() - 1]
        }
        _ => unwrapped,
    };
    if core.len() <= 1 {
        return core.iter().collect();
    }

    let mut needed_names: BTreeSet<String> = BTreeSet::new();
    let mut keep = vec![false; core.len()];

    for (idx, stmt) in core.iter().enumerate().rev() {
        let defined = stmt_defined_names(stmt);
        let has_vm_effect = stmt_is_vm_effect(stmt, code_name, ip_name, stack_name, sp_name);
        let is_used = !defined.is_empty() && defined.iter().any(|n| needed_names.contains(n));

        if has_vm_effect || is_used {
            keep[idx] = true;
            collect_ident_reads_in_stmt(stmt, &mut needed_names);
        }
    }

    core.iter()
        .enumerate()
        .filter_map(|(i, s)| keep[i].then_some(s))
        .collect()
}

fn stmt_defined_names(stmt: &Statement<'_>) -> Vec<String> {
    let mut out = Vec::new();
    if let Statement::VariableDeclaration(decl) = stmt {
        for d in &decl.declarations {
            if let BindingPattern::BindingIdentifier(id) = &d.id {
                out.push(id.name.as_str().to_owned());
            }
        }
    } else if let Statement::ExpressionStatement(es) = stmt
        && let Expression::AssignmentExpression(a) = strip_parens(&es.expression)
        && let AssignmentTarget::AssignmentTargetIdentifier(id) = &a.left
    {
        out.push(id.name.as_str().to_owned());
    }
    out
}

fn stmt_is_vm_effect(
    stmt: &Statement<'_>,
    code_name: &str,
    ip_name: &str,
    stack_name: &str,
    sp_name: Option<&str>,
) -> bool {
    match stmt {
        Statement::ReturnStatement(_)
        | Statement::ThrowStatement(_)
        | Statement::IfStatement(_)
        | Statement::BlockStatement(_) => true,
        Statement::VariableDeclaration(decl) => {
            // Keep declarations whose RHS reads `code[ip++]` or pops from stack/sp (mutates VM state).
            decl.declarations.iter().any(|d| {
                d.init.as_ref().is_some_and(|e| {
                    expr_mutates_vm_or_calls(e, code_name, ip_name, stack_name, sp_name)
                })
            })
        }
        Statement::ExpressionStatement(es) => {
            expr_mutates_vm_or_calls(&es.expression, code_name, ip_name, stack_name, sp_name)
        }
        _ => true,
    }
}

fn expr_mutates_vm_or_calls(
    expr: &Expression<'_>,
    code_name: &str,
    ip_name: &str,
    stack_name: &str,
    sp_name: Option<&str>,
) -> bool {
    struct Check<'a> {
        code_name: &'a str,
        ip_name: &'a str,
        stack_name: &'a str,
        sp_name: Option<&'a str>,
        found: bool,
    }
    impl<'a> Visit<'a> for Check<'_> {
        fn visit_call_expression(&mut self, _: &CallExpression<'a>) {
            self.found = true;
        }
        fn visit_assignment_expression(&mut self, a: &AssignmentExpression<'a>) {
            match &a.left {
                AssignmentTarget::ComputedMemberExpression(_)
                | AssignmentTarget::StaticMemberExpression(_) => {
                    self.found = true;
                }
                AssignmentTarget::AssignmentTargetIdentifier(id) => {
                    let n = id.name.as_str();
                    if n == self.ip_name
                        || n == self.stack_name
                        || n == self.code_name
                        || self.sp_name == Some(n)
                    {
                        self.found = true;
                    }
                }
                _ => self.found = true,
            }
            walk::walk_assignment_expression(self, a);
        }
        fn visit_update_expression(&mut self, _: &UpdateExpression<'a>) {
            self.found = true;
        }
    }
    let mut c = Check {
        code_name,
        ip_name,
        stack_name,
        sp_name,
        found: false,
    };
    c.visit_expression(expr);
    c.found
}

fn collect_ident_reads_in_stmt(stmt: &Statement<'_>, out: &mut BTreeSet<String>) {
    struct Reads<'b>(&'b mut BTreeSet<String>);
    impl<'a> Visit<'a> for Reads<'_> {
        fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
            self.0.insert(id.name.as_str().to_owned());
        }
    }
    Reads(out).visit_statement(stmt);
}

// ---------------------------------------------------------------------------
// Stack-VM Handler Classification
// ---------------------------------------------------------------------------

fn match_code_ip_postinc(expr: &Expression<'_>) -> Option<(String, String)> {
    let Expression::ComputedMemberExpression(m) = strip_parens(expr) else {
        return None;
    };
    let Expression::Identifier(arr) = strip_parens(&m.object) else {
        return None;
    };
    let Expression::UpdateExpression(upd) = strip_parens(&m.expression) else {
        return None;
    };
    if upd.operator != UpdateOperator::Increment || upd.prefix {
        return None;
    }
    let SimpleAssignmentTarget::AssignmentTargetIdentifier(ip) = &upd.argument else {
        return None;
    };
    Some((arr.name.as_str().to_owned(), ip.name.as_str().to_owned()))
}

fn is_code_read(expr: &Expression<'_>, code_name: &str, ip_name: &str) -> bool {
    match_code_ip_postinc(expr).is_some_and(|(c, i)| c == code_name && i == ip_name)
}

fn is_consts_code_read(
    expr: &Expression<'_>,
    code_name: &str,
    ip_name: &str,
    consts_name: Option<&str>,
) -> bool {
    let Some(cn) = consts_name else {
        return false;
    };
    let Expression::ComputedMemberExpression(m) = strip_parens(expr) else {
        return false;
    };
    matches!(strip_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == cn)
        && is_code_read(&m.expression, code_name, ip_name)
}

fn is_stack_pop(expr: &Expression<'_>, stack_name: &str, sp_name: Option<&str>) -> bool {
    let e = strip_parens(expr);
    if let Expression::CallExpression(call) = e
        && call.arguments.is_empty()
        && let Expression::StaticMemberExpression(m) = &call.callee
        && m.property.name.as_str() == "pop"
        && matches!(strip_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == stack_name)
    {
        return true;
    }
    if let Some(sp) = sp_name
        && let Expression::ComputedMemberExpression(m) = e
        && matches!(strip_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == stack_name)
        && let Expression::UpdateExpression(upd) = strip_parens(&m.expression)
        && upd.operator == UpdateOperator::Decrement
        && upd.prefix
        && matches!(&upd.argument, SimpleAssignmentTarget::AssignmentTargetIdentifier(id) if id.name.as_str() == sp)
    {
        return true;
    }
    false
}

fn match_stack_push<'a>(
    expr: &'a Expression<'a>,
    stack_name: &str,
    sp_name: Option<&str>,
) -> Option<&'a Expression<'a>> {
    let e = strip_parens(expr);
    if let Expression::CallExpression(call) = e
        && call.arguments.len() == 1
        && let Expression::StaticMemberExpression(m) = &call.callee
        && m.property.name.as_str() == "push"
        && matches!(strip_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == stack_name)
    {
        return call.arguments[0].as_expression();
    }
    if let Some(sp) = sp_name
        && let Expression::AssignmentExpression(a) = e
        && a.operator == AssignmentOperator::Assign
        && let AssignmentTarget::ComputedMemberExpression(m) = &a.left
        && matches!(strip_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == stack_name)
        && let Expression::UpdateExpression(upd) = strip_parens(&m.expression)
        && upd.operator == UpdateOperator::Increment
        && !upd.prefix
        && matches!(&upd.argument, SimpleAssignmentTarget::AssignmentTargetIdentifier(id) if id.name.as_str() == sp)
    {
        return Some(&a.right);
    }
    None
}

fn is_stack_top_read(expr: &Expression<'_>, stack_name: &str, sp_name: Option<&str>) -> bool {
    let Expression::ComputedMemberExpression(m) = strip_parens(expr) else {
        return false;
    };
    if !matches!(strip_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == stack_name)
    {
        return false;
    }
    let Expression::BinaryExpression(bin) = strip_parens(&m.expression) else {
        return false;
    };
    if bin.operator != BinaryOperator::Subtraction || parse_int_lit(&bin.right) != Some(1) {
        return false;
    }
    if let Some(sp) = sp_name
        && matches!(strip_parens(&bin.left), Expression::Identifier(id) if id.name.as_str() == sp)
    {
        return true;
    }
    matches!(
        strip_parens(&bin.left),
        Expression::StaticMemberExpression(len)
            if len.property.name.as_str() == "length"
            && matches!(strip_parens(&len.object), Expression::Identifier(id) if id.name.as_str() == stack_name)
    )
}

fn binop_str(op: BinaryOperator) -> Option<&'static str> {
    Some(match op {
        BinaryOperator::Addition => "+",
        BinaryOperator::Subtraction => "-",
        BinaryOperator::Multiplication => "*",
        BinaryOperator::Division => "/",
        BinaryOperator::Remainder => "%",
        BinaryOperator::BitwiseAnd => "&",
        BinaryOperator::BitwiseOR => "|",
        BinaryOperator::BitwiseXOR => "^",
        BinaryOperator::ShiftLeft => "<<",
        BinaryOperator::ShiftRight => ">>",
        BinaryOperator::ShiftRightZeroFill => ">>>",
        BinaryOperator::StrictEquality => "===",
        BinaryOperator::StrictInequality => "!==",
        BinaryOperator::Equality => "==",
        BinaryOperator::Inequality => "!=",
        BinaryOperator::LessThan => "<",
        BinaryOperator::LessEqualThan => "<=",
        BinaryOperator::GreaterThan => ">",
        BinaryOperator::GreaterEqualThan => ">=",
        _ => return None,
    })
}

fn unop_str(op: UnaryOperator) -> Option<&'static str> {
    Some(match op {
        UnaryOperator::UnaryNegation => "-",
        UnaryOperator::UnaryPlus => "+",
        UnaryOperator::LogicalNot => "!",
        UnaryOperator::BitwiseNot => "~",
        _ => return None,
    })
}

fn classify_handler(
    core: &[&Statement<'_>],
    code_name: &str,
    ip_name: &str,
    stack_name: &str,
    sp_name: Option<&str>,
    consts_name: Option<&str>,
    source: &str,
) -> Option<VmOp> {
    if core.is_empty() {
        return Some(VmOp::Nop);
    }

    // 1-statement handlers
    if let [stmt] = core {
        match stmt {
            Statement::ReturnStatement(ret) => {
                if ret
                    .argument
                    .as_ref()
                    .is_some_and(|a| is_stack_pop(a, stack_name, sp_name))
                {
                    return Some(VmOp::Return);
                }
            }
            Statement::ThrowStatement(thr) => {
                if is_stack_pop(&thr.argument, stack_name, sp_name) {
                    return Some(VmOp::Throw);
                }
            }
            Statement::ExpressionStatement(es) => {
                let e = strip_parens(&es.expression);
                if is_stack_pop(e, stack_name, sp_name) {
                    return Some(VmOp::Pop);
                }
                if let Some(pushed) = match_stack_push(e, stack_name, sp_name) {
                    if is_code_read(pushed, code_name, ip_name) {
                        return Some(VmOp::PushImm);
                    }
                    if is_consts_code_read(pushed, code_name, ip_name, consts_name) {
                        return Some(VmOp::PushConst);
                    }
                    if is_stack_top_read(pushed, stack_name, sp_name) {
                        return Some(VmOp::Dup);
                    }
                    if let Expression::UnaryExpression(u) = strip_parens(pushed)
                        && is_stack_pop(&u.argument, stack_name, sp_name)
                        && let Some(op) = unop_str(u.operator)
                    {
                        return Some(VmOp::UnaryOp(op));
                    }
                }
                if let Expression::AssignmentExpression(a) = e
                    && a.operator == AssignmentOperator::Assign
                    && matches!(&a.left, AssignmentTarget::AssignmentTargetIdentifier(id) if id.name.as_str() == ip_name)
                    && is_code_read(&a.right, code_name, ip_name)
                {
                    return Some(VmOp::Jump);
                }
            }
            _ => {}
        }
    }

    // Multi-statement handlers: collect initial `var ...` bindings (single or multiple VariableDeclarations)
    // followed by one final action statement.
    let (decls, last_stmt) = core.split_at(core.len() - 1);
    let action = last_stmt[0];
    let mut pops: Vec<&str> = Vec::new();
    let mut imm_vars: Vec<&str> = Vec::new();
    let mut const_vars: Vec<&str> = Vec::new();
    let mut dup_var: Option<&str> = None;

    for stmt in decls {
        let Statement::VariableDeclaration(decl) = stmt else {
            return None;
        };
        for d in &decl.declarations {
            let BindingPattern::BindingIdentifier(id) = &d.id else {
                return None;
            };
            let init = d.init.as_ref()?;
            if is_stack_pop(init, stack_name, sp_name) {
                pops.push(id.name.as_str());
            } else if is_code_read(init, code_name, ip_name) {
                imm_vars.push(id.name.as_str());
            } else if is_consts_code_read(init, code_name, ip_name, consts_name) {
                const_vars.push(id.name.as_str());
            } else if is_stack_top_read(init, stack_name, sp_name) {
                dup_var = Some(id.name.as_str());
            } else {
                return None;
            }
        }
    }

    match action {
        Statement::ReturnStatement(ret) if pops.len() == 1 => {
            if ret.argument.as_ref().is_some_and(
                |a| matches!(strip_parens(a), Expression::Identifier(id) if id.name.as_str() == pops[0]),
            ) {
                return Some(VmOp::Return);
            }
        }
        Statement::ThrowStatement(thr) if pops.len() == 1 => {
            if matches!(strip_parens(&thr.argument), Expression::Identifier(id) if id.name.as_str() == pops[0])
            {
                return Some(VmOp::Throw);
            }
        }
        Statement::ExpressionStatement(es) => {
            let e = strip_parens(&es.expression);
            // `var b = pop(), a = pop(); push(a <op> b);`
            if pops.len() == 2
                && imm_vars.is_empty()
                && const_vars.is_empty()
                && let Some(pushed) = match_stack_push(e, stack_name, sp_name)
            {
                    if let Expression::BinaryExpression(bin) = strip_parens(pushed)
                        && let Some(op) = binop_str(bin.operator)
                        && matches!(strip_parens(&bin.left), Expression::Identifier(id) if id.name.as_str() == pops[1])
                        && matches!(strip_parens(&bin.right), Expression::Identifier(id) if id.name.as_str() == pops[0])
                    {
                        return Some(VmOp::BinOp(op));
                    }
                    // `push(o[k])` where k=pops[0], o=pops[1]
                    if let Expression::ComputedMemberExpression(cm) = strip_parens(pushed)
                        && matches!(strip_parens(&cm.object), Expression::Identifier(id) if id.name.as_str() == pops[1])
                        && matches!(strip_parens(&cm.expression), Expression::Identifier(id) if id.name.as_str() == pops[0])
                    {
                        return Some(VmOp::GetPropStack);
                    }
                    // `push(fn(arg))` where arg=pops[0], fn=pops[1]
                    if let Expression::CallExpression(call) = strip_parens(pushed)
                        && call.arguments.len() == 1
                        && matches!(strip_parens(&call.callee), Expression::Identifier(id) if id.name.as_str() == pops[1])
                        && call.arguments[0].as_expression().is_some_and(
                            |arg| matches!(strip_parens(arg), Expression::Identifier(id) if id.name.as_str() == pops[0]),
                        )
                    {
                        return Some(VmOp::Call1);
                    }
                    // General composite pure expression (e.g. MBA `(a ^ b) + 2 * (a & b)`)
                    if let Some(tmpl) = render_binary_template(pushed, pops[1], pops[0], source) {
                        return Some(VmOp::CustomBinOp(tmpl));
                    }
            }
            // `var v = pop(), k = pop(), o = pop(); o[k] = v;` (or `o = pop(), k = pop(), v = pop()` -> check order!)
            if pops.len() == 3
                && let Expression::AssignmentExpression(a) = e
                && a.operator == AssignmentOperator::Assign
                && let AssignmentTarget::ComputedMemberExpression(cm) = &a.left
                && matches!(strip_parens(&cm.object), Expression::Identifier(id) if id.name.as_str() == pops[2])
                && matches!(strip_parens(&cm.expression), Expression::Identifier(id) if id.name.as_str() == pops[1])
                && matches!(strip_parens(&a.right), Expression::Identifier(id) if id.name.as_str() == pops[0])
            {
                return Some(VmOp::SetPropStack);
            }
            // `var k = consts[code[ip++]], o = pop(); push(o[k]);`
            if pops.len() == 1
                && const_vars.len() == 1
                && let Some(pushed) = match_stack_push(e, stack_name, sp_name)
                && let Expression::ComputedMemberExpression(cm) = strip_parens(pushed)
                && matches!(strip_parens(&cm.object), Expression::Identifier(id) if id.name.as_str() == pops[0])
                && matches!(strip_parens(&cm.expression), Expression::Identifier(id) if id.name.as_str() == const_vars[0])
            {
                return Some(VmOp::GetPropConst);
            }
            // `var a = pop(); push(<op> a);`
            if pops.len() == 1
                && let Some(pushed) = match_stack_push(e, stack_name, sp_name)
                && let Expression::UnaryExpression(un) = strip_parens(pushed)
                && let Some(op) = unop_str(un.operator)
                && matches!(strip_parens(&un.argument), Expression::Identifier(id) if id.name.as_str() == pops[0])
            {
                return Some(VmOp::UnaryOp(op));
            }
            // `var v = stack[stack.length - 1]; stack.push(v);`
            if let Some(dv) = dup_var
                && let Some(pushed) = match_stack_push(e, stack_name, sp_name)
                && matches!(strip_parens(pushed), Expression::Identifier(id) if id.name.as_str() == dv)
            {
                return Some(VmOp::Dup);
            }
            // `var t = code[ip++]; ip = t;`
            if imm_vars.len() == 1
                && pops.is_empty()
                && let Expression::AssignmentExpression(a) = e
                && a.operator == AssignmentOperator::Assign
                && matches!(&a.left, AssignmentTarget::AssignmentTargetIdentifier(id) if id.name.as_str() == ip_name)
                && matches!(strip_parens(&a.right), Expression::Identifier(id) if id.name.as_str() == imm_vars[0])
            {
                return Some(VmOp::Jump);
            }
        }
        Statement::IfStatement(if_stmt) if if_stmt.alternate.is_none() && imm_vars.len() == 1 => {
            let iv = imm_vars[0];
            if assigns_ident_to_ident(&if_stmt.consequent, ip_name, iv) {
                let cond_matches_pop = |expr: &Expression<'_>| -> bool {
                    is_stack_pop(expr, stack_name, sp_name)
                        || (pops.len() == 1
                            && matches!(strip_parens(expr), Expression::Identifier(id) if id.name.as_str() == pops[0]))
                };
                if cond_matches_pop(&if_stmt.test) {
                    return Some(VmOp::JumpIfTrue);
                }
                if let Expression::UnaryExpression(u) = strip_parens(&if_stmt.test)
                    && u.operator == UnaryOperator::LogicalNot
                    && cond_matches_pop(&u.argument)
                {
                    return Some(VmOp::JumpIfFalse);
                }
            }
        }
        _ => {}
    }

    None
}

/// Renders a composite pure expression referencing ONLY `lhs_name` and `rhs_name`
/// into a template string using `__VM_A__` and `__VM_B__`.
fn render_binary_template(
    expr: &Expression<'_>,
    lhs_name: &str,
    rhs_name: &str,
    source: &str,
) -> Option<String> {
    struct Check<'a> {
        a: &'a str,
        b: &'a str,
        saw_a: usize,
        saw_b: usize,
        bad: bool,
    }
    impl<'a> Visit<'a> for Check<'_> {
        fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
            let n = id.name.as_str();
            if n == self.a {
                self.saw_a += 1;
            } else if n == self.b {
                self.saw_b += 1;
            } else {
                self.bad = true;
            }
        }
        fn visit_call_expression(&mut self, _: &CallExpression<'a>) {
            self.bad = true;
        }
        fn visit_assignment_expression(&mut self, _: &AssignmentExpression<'a>) {
            self.bad = true;
        }
        fn visit_update_expression(&mut self, _: &UpdateExpression<'a>) {
            self.bad = true;
        }
    }
    let mut chk = Check {
        a: lhs_name,
        b: rhs_name,
        saw_a: 0,
        saw_b: 0,
        bad: false,
    };
    chk.visit_expression(expr);
    // Require exact-once read of each operand to keep expression substitution side-effect free & linear-sized,
    // OR allow pure arithmetic/bitwise expressions with up to 3 reads each (for MBA `(a ^ b) + 2 * (a & b)`).
    if chk.bad || chk.saw_a == 0 || chk.saw_b == 0 || chk.saw_a > 3 || chk.saw_b > 3 {
        return None;
    }

    let base = expr.span().start;
    let mut repls: Vec<Edit> = Vec::new();
    struct Repl<'a> {
        a: &'a str,
        b: &'a str,
        base: u32,
        edits: &'a mut Vec<Edit>,
    }
    impl<'a> Visit<'a> for Repl<'_> {
        fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
            let tok = if id.name.as_str() == self.a {
                "(__VM_A__)"
            } else if id.name.as_str() == self.b {
                "(__VM_B__)"
            } else {
                return;
            };
            self.edits.push(Edit::new(
                id.span.start - self.base,
                id.span.end - self.base,
                tok.to_owned(),
            ));
        }
    }
    Repl {
        a: lhs_name,
        b: rhs_name,
        base,
        edits: &mut repls,
    }
    .visit_expression(expr);
    let raw = crate::util::slice(source, expr.span());
    let rendered = crate::edits::apply(raw, &crate::edits::normalize(repls));
    Some(format!("({rendered})"))
}

fn apply_binary_template(tmpl: &str, a: &str, b: &str) -> String {
    tmpl.replace("__VM_A__", a).replace("__VM_B__", b)
}

fn assigns_ident_to_ident(stmt: &Statement<'_>, lhs_name: &str, rhs_name: &str) -> bool {
    let inner = match stmt {
        Statement::BlockStatement(b) if b.body.len() == 1 => &b.body[0],
        other => other,
    };
    matches!(
        inner,
        Statement::ExpressionStatement(es)
            if matches!(
                strip_parens(&es.expression),
                Expression::AssignmentExpression(a)
                    if a.operator == AssignmentOperator::Assign
                    && matches!(&a.left, AssignmentTarget::AssignmentTargetIdentifier(id) if id.name.as_str() == lhs_name)
                    && matches!(strip_parens(&a.right), Expression::Identifier(id) if id.name.as_str() == rhs_name)
            )
    )
}

// ---------------------------------------------------------------------------
// Stack VM Fast Path (`VMSpec`)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn lift_stack_fast(
    code: &[CodeItem],
    consts: &[String],
    ops: &BTreeMap<i64, VmOp>,
    start_ip: i64,
    stack: &mut Vec<String>,
    out: &mut Vec<String>,
    steps: &mut usize,
    active_ips: &BTreeSet<usize>,
) -> bool {
    let Ok(mut ip) = usize::try_from(start_ip) else {
        return false;
    };
    let mut visited = active_ips.clone();

    while ip < code.len() {
        *steps += 1;
        if *steps > MAX_LIFT_STEPS || !visited.insert(ip) {
            return false;
        }
        let CodeItem::Int(opcode) = code[ip] else {
            return false;
        };
        ip += 1;
        let Some(op) = ops.get(&opcode) else {
            return false;
        };
        match op {
            VmOp::Nop => {}
            VmOp::PushImm => {
                let Some(item) = code.get(ip) else {
                    return false;
                };
                ip += 1;
                stack.push(item.to_js());
            }
            VmOp::PushConst => {
                let Some(CodeItem::Int(idx)) = code.get(ip) else {
                    return false;
                };
                ip += 1;
                let Some(val) = usize::try_from(*idx).ok().and_then(|u| consts.get(u)) else {
                    return false;
                };
                stack.push(val.clone());
            }
            VmOp::BinOp(sym) => {
                let (Some(b), Some(a)) = (stack.pop(), stack.pop()) else {
                    return false;
                };
                stack.push(format!("({a} {sym} {b})"));
            }
            VmOp::CustomBinOp(tmpl) => {
                let (Some(b), Some(a)) = (stack.pop(), stack.pop()) else {
                    return false;
                };
                stack.push(apply_binary_template(tmpl, &a, &b));
            }
            VmOp::UnaryOp(sym) => {
                let Some(a) = stack.pop() else {
                    return false;
                };
                stack.push(format!("({sym}{a})"));
            }
            VmOp::Pop => {
                let Some(val) = stack.pop() else {
                    return false;
                };
                if val.contains('(') && !val.starts_with('(') {
                    out.push(format!("{val};"));
                }
            }
            VmOp::Dup => {
                let Some(top) = stack.last().cloned() else {
                    return false;
                };
                stack.push(top);
            }
            VmOp::GetPropStack => {
                let (Some(k), Some(o)) = (stack.pop(), stack.pop()) else {
                    return false;
                };
                stack.push(format!("{o}[{k}]"));
            }
            VmOp::GetPropConst => {
                let Some(CodeItem::Int(idx)) = code.get(ip) else {
                    return false;
                };
                ip += 1;
                let Some(key) = usize::try_from(*idx).ok().and_then(|u| consts.get(u)) else {
                    return false;
                };
                let Some(o) = stack.pop() else {
                    return false;
                };
                stack.push(format!("{o}[{key}]"));
            }
            VmOp::SetPropStack => {
                let (Some(v), Some(k), Some(o)) = (stack.pop(), stack.pop(), stack.pop()) else {
                    return false;
                };
                out.push(format!("{o}[{k}] = {v};"));
            }
            VmOp::Call1 => {
                let (Some(arg), Some(func)) = (stack.pop(), stack.pop()) else {
                    return false;
                };
                stack.push(format!("{func}({arg})"));
            }
            VmOp::Jump => {
                let Some(CodeItem::Int(target)) = code.get(ip) else {
                    return false;
                };
                ip = match usize::try_from(*target) {
                    Ok(v) => v,
                    Err(_) => return false,
                };
            }
            VmOp::JumpIfFalse | VmOp::JumpIfTrue => {
                let Some(CodeItem::Int(target)) = code.get(ip) else {
                    return false;
                };
                ip += 1;
                let Some(cond) = stack.pop() else {
                    return false;
                };
                let (then_ip, else_ip) = if *op == VmOp::JumpIfFalse {
                    (ip as i64, *target)
                } else {
                    (*target, ip as i64)
                };
                let mut then_stack = stack.clone();
                let mut then_out = Vec::new();
                if !lift_stack_fast(
                    code,
                    consts,
                    ops,
                    then_ip,
                    &mut then_stack,
                    &mut then_out,
                    steps,
                    &visited,
                ) {
                    return false;
                }
                let mut else_stack = stack.clone();
                let mut else_out = Vec::new();
                if !lift_stack_fast(
                    code,
                    consts,
                    ops,
                    else_ip,
                    &mut else_stack,
                    &mut else_out,
                    steps,
                    &visited,
                ) {
                    return false;
                }
                out.push(format!(
                    "if ({cond}) {{\n{}\n}} else {{\n{}\n}}",
                    then_out.join("\n"),
                    else_out.join("\n")
                ));
                return true;
            }
            VmOp::Return => {
                let Some(val) = stack.pop() else {
                    return false;
                };
                out.push(format!("return {val};"));
                return true;
            }
            VmOp::Throw => {
                let Some(val) = stack.pop() else {
                    return false;
                };
                out.push(format!("throw {val};"));
                return true;
            }
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Register-File VM Handler Classification & Fast Path
// ---------------------------------------------------------------------------

fn match_reg_index<'a>(expr: &'a Expression<'a>, regs_name: &str) -> Option<&'a str> {
    let Expression::ComputedMemberExpression(m) = strip_parens(expr) else {
        return None;
    };
    if !matches!(strip_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == regs_name)
    {
        return None;
    }
    match strip_parens(&m.expression) {
        Expression::Identifier(id) => Some(id.name.as_str()),
        _ => None,
    }
}

fn match_reg_write<'a>(
    stmt: &'a Statement<'a>,
    regs_name: &str,
) -> Option<(&'a str, &'a Expression<'a>)> {
    let Statement::ExpressionStatement(es) = stmt else {
        return None;
    };
    let Expression::AssignmentExpression(a) = strip_parens(&es.expression) else {
        return None;
    };
    if a.operator != AssignmentOperator::Assign {
        return None;
    }
    let AssignmentTarget::ComputedMemberExpression(m) = &a.left else {
        return None;
    };
    if !matches!(strip_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == regs_name)
    {
        return None;
    }
    let Expression::Identifier(dst) = strip_parens(&m.expression) else {
        return None;
    };
    Some((dst.name.as_str(), &a.right))
}

fn classify_reg_handler(
    core: &[&Statement<'_>],
    code_name: &str,
    ip_name: &str,
    regs_name: &str,
    consts_name: Option<&str>,
    source: &str,
) -> Option<RegVmOp> {
    if core.is_empty() {
        return Some(RegVmOp::Nop);
    }

    if let [stmt] = core {
        if let Statement::ReturnStatement(ret) = stmt
            && let Some(arg) = &ret.argument
            && let Expression::ComputedMemberExpression(m) = strip_parens(arg)
            && matches!(strip_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == regs_name)
            && is_code_read(&m.expression, code_name, ip_name)
        {
            return Some(RegVmOp::ReturnReg);
        }
        if let Statement::ThrowStatement(thr) = stmt
            && let Expression::ComputedMemberExpression(m) = strip_parens(&thr.argument)
            && matches!(strip_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == regs_name)
            && is_code_read(&m.expression, code_name, ip_name)
        {
            return Some(RegVmOp::ThrowReg);
        }
        if let Statement::ExpressionStatement(es) = stmt
            && let Expression::AssignmentExpression(a) = strip_parens(&es.expression)
            && a.operator == AssignmentOperator::Assign
            && matches!(&a.left, AssignmentTarget::AssignmentTargetIdentifier(id) if id.name.as_str() == ip_name)
            && is_code_read(&a.right, code_name, ip_name)
        {
            return Some(RegVmOp::Jump);
        }
    }

    let (decls, last_stmt) = core.split_at(core.len() - 1);
    let action = last_stmt[0];
    let mut imms: Vec<&str> = Vec::new();
    for stmt in decls {
        let Statement::VariableDeclaration(decl) = stmt else {
            return None;
        };
        for d in &decl.declarations {
            let BindingPattern::BindingIdentifier(id) = &d.id else {
                return None;
            };
            if !d
                .init
                .as_ref()
                .is_some_and(|e| is_code_read(e, code_name, ip_name))
            {
                return None;
            }
            imms.push(id.name.as_str());
        }
    }

    match action {
        Statement::ReturnStatement(ret) if imms.len() == 1 => {
            if ret
                .argument
                .as_ref()
                .is_some_and(|arg| match_reg_index(arg, regs_name) == Some(imms[0]))
            {
                return Some(RegVmOp::ReturnReg);
            }
        }
        Statement::ThrowStatement(thr) if imms.len() == 1 => {
            if match_reg_index(&thr.argument, regs_name) == Some(imms[0]) {
                return Some(RegVmOp::ThrowReg);
            }
        }
        Statement::ExpressionStatement(es) => {
            if imms.len() == 1
                && let Expression::AssignmentExpression(a) = strip_parens(&es.expression)
                && a.operator == AssignmentOperator::Assign
                && matches!(&a.left, AssignmentTarget::AssignmentTargetIdentifier(id) if id.name.as_str() == ip_name)
                && matches!(strip_parens(&a.right), Expression::Identifier(id) if id.name.as_str() == imms[0])
            {
                return Some(RegVmOp::Jump);
            }
            if imms.len() == 3
                && let Expression::AssignmentExpression(a) = strip_parens(&es.expression)
                && a.operator == AssignmentOperator::Assign
                && let AssignmentTarget::ComputedMemberExpression(cm) = &a.left
                && match_reg_index(&cm.object, regs_name) == Some(imms[0])
                && match_reg_index(&cm.expression, regs_name) == Some(imms[1])
                && match_reg_index(&a.right, regs_name) == Some(imms[2])
            {
                return Some(RegVmOp::SetPropReg);
            }
            if let Some((dst, rhs)) = match_reg_write(action, regs_name) {
                if imms.first().copied() != Some(dst) {
                    return None;
                }
                if imms.len() == 1 && is_code_read(rhs, code_name, ip_name) {
                    return Some(RegVmOp::LoadImm);
                }
                if imms.len() == 1 && is_consts_code_read(rhs, code_name, ip_name, consts_name) {
                    return Some(RegVmOp::LoadConst);
                }
                if imms.len() == 2
                    && matches!(strip_parens(rhs), Expression::Identifier(id) if id.name.as_str() == imms[1])
                {
                    return Some(RegVmOp::LoadImm);
                }
                if imms.len() == 2
                    && let Some(cn) = consts_name
                    && let Expression::ComputedMemberExpression(cm) = strip_parens(rhs)
                    && matches!(strip_parens(&cm.object), Expression::Identifier(id) if id.name.as_str() == cn)
                    && matches!(strip_parens(&cm.expression), Expression::Identifier(id) if id.name.as_str() == imms[1])
                {
                    return Some(RegVmOp::LoadConst);
                }
                if imms.len() == 2 && match_reg_index(rhs, regs_name) == Some(imms[1]) {
                    return Some(RegVmOp::Move);
                }
                if imms.len() == 2
                    && let Expression::UnaryExpression(u) = strip_parens(rhs)
                    && match_reg_index(&u.argument, regs_name) == Some(imms[1])
                    && let Some(op) = unop_str(u.operator)
                {
                    return Some(RegVmOp::UnaryOp(op));
                }
                if imms.len() == 3 {
                    if let Expression::BinaryExpression(bin) = strip_parens(rhs)
                        && match_reg_index(&bin.left, regs_name) == Some(imms[1])
                        && match_reg_index(&bin.right, regs_name) == Some(imms[2])
                        && let Some(op) = binop_str(bin.operator)
                    {
                        return Some(RegVmOp::BinOp(op));
                    }
                    if let Expression::ComputedMemberExpression(cm) = strip_parens(rhs)
                        && match_reg_index(&cm.object, regs_name) == Some(imms[1])
                        && match_reg_index(&cm.expression, regs_name) == Some(imms[2])
                    {
                        return Some(RegVmOp::GetPropReg);
                    }
                    if let Some(cn) = consts_name
                        && let Expression::ComputedMemberExpression(cm) = strip_parens(rhs)
                        && match_reg_index(&cm.object, regs_name) == Some(imms[1])
                        && let Expression::ComputedMemberExpression(ck) =
                            strip_parens(&cm.expression)
                        && matches!(strip_parens(&ck.object), Expression::Identifier(id) if id.name.as_str() == cn)
                        && matches!(strip_parens(&ck.expression), Expression::Identifier(id) if id.name.as_str() == imms[2])
                    {
                        return Some(RegVmOp::GetPropConst);
                    }
                    if let Expression::CallExpression(call) = strip_parens(rhs)
                        && call.arguments.len() == 1
                        && match_reg_index(&call.callee, regs_name) == Some(imms[1])
                        && call.arguments[0]
                            .as_expression()
                            .is_some_and(|a| match_reg_index(a, regs_name) == Some(imms[2]))
                    {
                        return Some(RegVmOp::Call1);
                    }
                    if let Some(tmpl) =
                        render_reg_binary_template(rhs, regs_name, imms[1], imms[2], source)
                    {
                        return Some(RegVmOp::CustomBinOp(tmpl));
                    }
                }
            }
        }
        Statement::IfStatement(if_stmt)
            if if_stmt.alternate.is_none()
                && imms.len() == 2
                && assigns_ident_to_ident(&if_stmt.consequent, ip_name, imms[1]) =>
        {
            if match_reg_index(&if_stmt.test, regs_name) == Some(imms[0]) {
                return Some(RegVmOp::JumpIfTrue);
            }
            if let Expression::UnaryExpression(u) = strip_parens(&if_stmt.test)
                && u.operator == UnaryOperator::LogicalNot
                && match_reg_index(&u.argument, regs_name) == Some(imms[0])
            {
                return Some(RegVmOp::JumpIfFalse);
            }
        }
        _ => {}
    }

    None
}

fn render_reg_binary_template(
    expr: &Expression<'_>,
    regs_name: &str,
    a_var: &str,
    b_var: &str,
    source: &str,
) -> Option<String> {
    let base = expr.span().start;
    let mut repls: Vec<Edit> = Vec::new();
    struct Walk<'a> {
        regs: &'a str,
        a: &'a str,
        b: &'a str,
        base: u32,
        saw_a: usize,
        saw_b: usize,
        bad: bool,
        edits: &'a mut Vec<Edit>,
    }
    impl<'a> Visit<'a> for Walk<'_> {
        fn visit_computed_member_expression(&mut self, cm: &ComputedMemberExpression<'a>) {
            if matches!(strip_parens(&cm.object), Expression::Identifier(id) if id.name.as_str() == self.regs)
                && let Expression::Identifier(idx) = strip_parens(&cm.expression)
            {
                let tok = if idx.name.as_str() == self.a {
                    self.saw_a += 1;
                    "(__VM_A__)"
                } else if idx.name.as_str() == self.b {
                    self.saw_b += 1;
                    "(__VM_B__)"
                } else {
                    self.bad = true;
                    return;
                };
                self.edits.push(Edit::new(
                    cm.span.start - self.base,
                    cm.span.end - self.base,
                    tok.to_owned(),
                ));
                return;
            }
            walk::walk_computed_member_expression(self, cm);
        }
        fn visit_identifier_reference(&mut self, _: &IdentifierReference<'a>) {
            self.bad = true;
        }
        fn visit_call_expression(&mut self, _: &CallExpression<'a>) {
            self.bad = true;
        }
        fn visit_assignment_expression(&mut self, _: &AssignmentExpression<'a>) {
            self.bad = true;
        }
        fn visit_update_expression(&mut self, _: &UpdateExpression<'a>) {
            self.bad = true;
        }
    }
    let mut w = Walk {
        regs: regs_name,
        a: a_var,
        b: b_var,
        base,
        saw_a: 0,
        saw_b: 0,
        bad: false,
        edits: &mut repls,
    };
    w.visit_expression(expr);
    if w.bad || w.saw_a == 0 || w.saw_b == 0 || w.saw_a > 3 || w.saw_b > 3 {
        return None;
    }
    let raw = crate::util::slice(source, expr.span());
    let rendered = crate::edits::apply(raw, &crate::edits::normalize(repls));
    Some(format!("({rendered})"))
}

#[allow(clippy::too_many_arguments)]
fn lift_reg_fast(
    code: &[CodeItem],
    consts: &[String],
    ops: &BTreeMap<i64, RegVmOp>,
    start_ip: i64,
    regs: &mut BTreeMap<i64, String>,
    out: &mut Vec<String>,
    steps: &mut usize,
    active_ips: &BTreeSet<usize>,
) -> bool {
    let Ok(mut ip) = usize::try_from(start_ip) else {
        return false;
    };
    let mut visited = active_ips.clone();

    while ip < code.len() {
        *steps += 1;
        if *steps > MAX_LIFT_STEPS || !visited.insert(ip) {
            return false;
        }
        let CodeItem::Int(opcode) = code[ip] else {
            return false;
        };
        ip += 1;
        let Some(op) = ops.get(&opcode) else {
            return false;
        };
        let read_int = |ip: &mut usize| -> Option<i64> {
            let CodeItem::Int(v) = *code.get(*ip)? else {
                return None;
            };
            *ip += 1;
            Some(v)
        };
        match op {
            RegVmOp::Nop => {}
            RegVmOp::LoadImm => {
                let Some(dst) = read_int(&mut ip) else {
                    return false;
                };
                let Some(item) = code.get(ip) else {
                    return false;
                };
                ip += 1;
                regs.insert(dst, item.to_js());
            }
            RegVmOp::LoadConst => {
                let (Some(dst), Some(idx)) = (read_int(&mut ip), read_int(&mut ip)) else {
                    return false;
                };
                let Some(val) = usize::try_from(idx).ok().and_then(|u| consts.get(u)) else {
                    return false;
                };
                regs.insert(dst, val.clone());
            }
            RegVmOp::Move => {
                let (Some(dst), Some(src)) = (read_int(&mut ip), read_int(&mut ip)) else {
                    return false;
                };
                let Some(val) = regs.get(&src).cloned() else {
                    return false;
                };
                regs.insert(dst, val);
            }
            RegVmOp::UnaryOp(sym) => {
                let (Some(dst), Some(src)) = (read_int(&mut ip), read_int(&mut ip)) else {
                    return false;
                };
                let Some(a) = regs.get(&src) else {
                    return false;
                };
                regs.insert(dst, format!("({sym}{a})"));
            }
            RegVmOp::BinOp(sym) => {
                let (Some(dst), Some(a_reg), Some(b_reg)) =
                    (read_int(&mut ip), read_int(&mut ip), read_int(&mut ip))
                else {
                    return false;
                };
                let (Some(a), Some(b)) = (regs.get(&a_reg), regs.get(&b_reg)) else {
                    return false;
                };
                regs.insert(dst, format!("({a} {sym} {b})"));
            }
            RegVmOp::CustomBinOp(tmpl) => {
                let (Some(dst), Some(a_reg), Some(b_reg)) =
                    (read_int(&mut ip), read_int(&mut ip), read_int(&mut ip))
                else {
                    return false;
                };
                let (Some(a), Some(b)) = (regs.get(&a_reg), regs.get(&b_reg)) else {
                    return false;
                };
                regs.insert(dst, apply_binary_template(tmpl, a, b));
            }
            RegVmOp::GetPropReg => {
                let (Some(dst), Some(obj_reg), Some(key_reg)) =
                    (read_int(&mut ip), read_int(&mut ip), read_int(&mut ip))
                else {
                    return false;
                };
                let (Some(o), Some(k)) = (regs.get(&obj_reg), regs.get(&key_reg)) else {
                    return false;
                };
                regs.insert(dst, format!("{o}[{k}]"));
            }
            RegVmOp::GetPropConst => {
                let (Some(dst), Some(obj_reg), Some(idx)) =
                    (read_int(&mut ip), read_int(&mut ip), read_int(&mut ip))
                else {
                    return false;
                };
                let Some(o) = regs.get(&obj_reg) else {
                    return false;
                };
                let Some(k) = usize::try_from(idx).ok().and_then(|u| consts.get(u)) else {
                    return false;
                };
                regs.insert(dst, format!("{o}[{k}]"));
            }
            RegVmOp::SetPropReg => {
                let (Some(obj_reg), Some(key_reg), Some(val_reg)) =
                    (read_int(&mut ip), read_int(&mut ip), read_int(&mut ip))
                else {
                    return false;
                };
                let (Some(o), Some(k), Some(v)) =
                    (regs.get(&obj_reg), regs.get(&key_reg), regs.get(&val_reg))
                else {
                    return false;
                };
                out.push(format!("{o}[{k}] = {v};"));
            }
            RegVmOp::Call1 => {
                let (Some(dst), Some(fn_reg), Some(arg_reg)) =
                    (read_int(&mut ip), read_int(&mut ip), read_int(&mut ip))
                else {
                    return false;
                };
                let (Some(f), Some(a)) = (regs.get(&fn_reg), regs.get(&arg_reg)) else {
                    return false;
                };
                regs.insert(dst, format!("{f}({a})"));
            }
            RegVmOp::Jump => {
                let Some(target) = read_int(&mut ip) else {
                    return false;
                };
                ip = match usize::try_from(target) {
                    Ok(v) => v,
                    Err(_) => return false,
                };
            }
            RegVmOp::JumpIfFalse | RegVmOp::JumpIfTrue => {
                let (Some(src), Some(target)) = (read_int(&mut ip), read_int(&mut ip)) else {
                    return false;
                };
                let Some(cond) = regs.get(&src).cloned() else {
                    return false;
                };
                let (then_ip, else_ip) = if *op == RegVmOp::JumpIfFalse {
                    (ip as i64, target)
                } else {
                    (target, ip as i64)
                };
                let mut then_regs = regs.clone();
                let mut then_out = Vec::new();
                if !lift_reg_fast(
                    code,
                    consts,
                    ops,
                    then_ip,
                    &mut then_regs,
                    &mut then_out,
                    steps,
                    &visited,
                ) {
                    return false;
                }
                let mut else_regs = regs.clone();
                let mut else_out = Vec::new();
                if !lift_reg_fast(
                    code,
                    consts,
                    ops,
                    else_ip,
                    &mut else_regs,
                    &mut else_out,
                    steps,
                    &visited,
                ) {
                    return false;
                }
                out.push(format!(
                    "if ({cond}) {{\n{}\n}} else {{\n{}\n}}",
                    then_out.join("\n"),
                    else_out.join("\n")
                ));
                return true;
            }
            RegVmOp::ReturnReg => {
                let Some(src) = read_int(&mut ip) else {
                    return false;
                };
                let Some(val) = regs.get(&src) else {
                    return false;
                };
                out.push(format!("return {val};"));
                return true;
            }
            RegVmOp::ThrowReg => {
                let Some(src) = read_int(&mut ip) else {
                    return false;
                };
                let Some(val) = regs.get(&src) else {
                    return false;
                };
                out.push(format!("throw {val};"));
                return true;
            }
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Pushan VPC-Sensitive 1st Futamura Projection + Blueprint B Structuring
// ---------------------------------------------------------------------------

fn reg_slot_name(r: i64) -> String {
    if r < 0 {
        format!("_rn{}", -r)
    } else {
        format!("_r{r}")
    }
}

fn finish_pushan_cfg(graph: CfgGraph, decl_vars: &BTreeSet<String>) -> Option<String> {
    let structured = cfg_structurer::structure_cfg_validated(&graph)?;
    if structured.trim().is_empty() {
        return None;
    }
    if decl_vars.is_empty() {
        return Some(structured);
    }
    let vars: Vec<&str> = decl_vars.iter().map(String::as_str).collect();
    Some(format!("let {};\n{structured}", vars.join(", ")))
}

#[derive(Debug, Clone)]
enum DecodedRegInst {
    LoadImm {
        dst: i64,
        val: String,
    },
    Move {
        dst: i64,
        src: i64,
    },
    Unary {
        dst: i64,
        src: i64,
        sym: &'static str,
    },
    Bin {
        dst: i64,
        a: i64,
        b: i64,
        sym: &'static str,
    },
    CustomBin {
        dst: i64,
        a: i64,
        b: i64,
        tmpl: String,
    },
    GetPropReg {
        dst: i64,
        o: i64,
        k: i64,
    },
    GetPropConst {
        dst: i64,
        o: i64,
        k: String,
    },
    SetPropReg {
        o: i64,
        k: i64,
        v: i64,
    },
    Call1 {
        dst: i64,
        f: i64,
        a: i64,
    },
    Jump {
        target: usize,
    },
    Branch {
        src: i64,
        fallthrough: usize,
        target: usize,
        jump_if_true: bool,
    },
    Return {
        src: i64,
    },
    Throw {
        src: i64,
    },
    Nop,
}

fn decode_reg_at(
    code: &[CodeItem],
    consts: &[String],
    ops: &BTreeMap<i64, RegVmOp>,
    mut ip: usize,
) -> Option<(DecodedRegInst, usize)> {
    let CodeItem::Int(opcode) = *code.get(ip)? else {
        return None;
    };
    ip += 1;
    let op = ops.get(&opcode)?;
    let read_int = |ip: &mut usize| -> Option<i64> {
        let CodeItem::Int(v) = *code.get(*ip)? else {
            return None;
        };
        *ip += 1;
        Some(v)
    };
    let inst = match op {
        RegVmOp::Nop => DecodedRegInst::Nop,
        RegVmOp::LoadImm => {
            let dst = read_int(&mut ip)?;
            let val = code.get(ip)?.to_js();
            ip += 1;
            DecodedRegInst::LoadImm { dst, val }
        }
        RegVmOp::LoadConst => {
            let dst = read_int(&mut ip)?;
            let idx = usize::try_from(read_int(&mut ip)?).ok()?;
            let val = consts.get(idx)?.clone();
            DecodedRegInst::LoadImm { dst, val }
        }
        RegVmOp::Move => DecodedRegInst::Move {
            dst: read_int(&mut ip)?,
            src: read_int(&mut ip)?,
        },
        RegVmOp::UnaryOp(sym) => DecodedRegInst::Unary {
            dst: read_int(&mut ip)?,
            src: read_int(&mut ip)?,
            sym,
        },
        RegVmOp::BinOp(sym) => DecodedRegInst::Bin {
            dst: read_int(&mut ip)?,
            a: read_int(&mut ip)?,
            b: read_int(&mut ip)?,
            sym,
        },
        RegVmOp::CustomBinOp(tmpl) => DecodedRegInst::CustomBin {
            dst: read_int(&mut ip)?,
            a: read_int(&mut ip)?,
            b: read_int(&mut ip)?,
            tmpl: tmpl.clone(),
        },
        RegVmOp::GetPropReg => DecodedRegInst::GetPropReg {
            dst: read_int(&mut ip)?,
            o: read_int(&mut ip)?,
            k: read_int(&mut ip)?,
        },
        RegVmOp::GetPropConst => {
            let dst = read_int(&mut ip)?;
            let o = read_int(&mut ip)?;
            let idx = usize::try_from(read_int(&mut ip)?).ok()?;
            let k = consts.get(idx)?.clone();
            DecodedRegInst::GetPropConst { dst, o, k }
        }
        RegVmOp::SetPropReg => DecodedRegInst::SetPropReg {
            o: read_int(&mut ip)?,
            k: read_int(&mut ip)?,
            v: read_int(&mut ip)?,
        },
        RegVmOp::Call1 => DecodedRegInst::Call1 {
            dst: read_int(&mut ip)?,
            f: read_int(&mut ip)?,
            a: read_int(&mut ip)?,
        },
        RegVmOp::Jump => {
            let target = usize::try_from(read_int(&mut ip)?).ok()?;
            DecodedRegInst::Jump { target }
        }
        RegVmOp::JumpIfFalse | RegVmOp::JumpIfTrue => {
            let src = read_int(&mut ip)?;
            let target = usize::try_from(read_int(&mut ip)?).ok()?;
            DecodedRegInst::Branch {
                src,
                fallthrough: ip,
                target,
                jump_if_true: *op == RegVmOp::JumpIfTrue,
            }
        }
        RegVmOp::ReturnReg => DecodedRegInst::Return {
            src: read_int(&mut ip)?,
        },
        RegVmOp::ThrowReg => DecodedRegInst::Throw {
            src: read_int(&mut ip)?,
        },
    };
    Some((inst, ip))
}

fn lift_reg_pushan_cfg(
    code: &[CodeItem],
    consts: &[String],
    ops: &BTreeMap<i64, RegVmOp>,
    init_ip: i64,
) -> Option<String> {
    let entry_ip = usize::try_from(init_ip).ok()?;
    // Step 1: Discover all reachable instructions and exact basic-block leaders.
    let mut leaders: BTreeSet<usize> = BTreeSet::new();
    leaders.insert(entry_ip);
    let mut decoded: BTreeMap<usize, (DecodedRegInst, usize)> = BTreeMap::new();
    let mut queue: VecDeque<usize> = VecDeque::from([entry_ip]);

    while let Some(ip) = queue.pop_front() {
        if decoded.contains_key(&ip) || ip >= code.len() {
            continue;
        }
        if decoded.len() >= MAX_VM_STATES {
            return None;
        }
        let (inst, next_ip) = decode_reg_at(code, consts, ops, ip)?;
        match &inst {
            DecodedRegInst::Jump { target, .. } => {
                leaders.insert(*target);
                queue.push_back(*target);
            }
            DecodedRegInst::Branch {
                fallthrough,
                target,
                ..
            } => {
                leaders.insert(*fallthrough);
                leaders.insert(*target);
                queue.push_back(*fallthrough);
                queue.push_back(*target);
            }
            DecodedRegInst::Return { .. } | DecodedRegInst::Throw { .. } => {}
            _ => {
                queue.push_back(next_ip);
            }
        }
        decoded.insert(ip, (inst, next_ip));
    }

    // Step 2: Materialize basic blocks `[leader .. terminator_or_next_leader]`.
    let block_ips: Vec<usize> = leaders
        .iter()
        .copied()
        .filter(|&ip| ip < code.len())
        .collect();
    let mut ip_to_id: BTreeMap<usize, usize> = BTreeMap::new();
    for (id, &ip) in block_ips.iter().enumerate() {
        ip_to_id.insert(ip, id);
    }

    let mut nodes: Vec<CfgNode> = Vec::with_capacity(block_ips.len() + 1);
    let mut exit_node_id: Option<usize> = None;
    let mut decl_vars: BTreeSet<String> = BTreeSet::new();

    for (id, &start_ip) in block_ips.iter().enumerate() {
        let mut cur = start_ip;
        let mut stmts: Vec<String> = Vec::new();
        let term: CfgTerm;

        loop {
            if cur >= code.len() {
                let exit_id = *exit_node_id.get_or_insert(block_ips.len());
                term = CfgTerm::Jump(exit_id);
                break;
            }
            let (inst, next_ip) = decoded.get(&cur)?;
            match inst {
                DecodedRegInst::Nop => {}
                DecodedRegInst::LoadImm { dst, val } => {
                    let r = reg_slot_name(*dst);
                    decl_vars.insert(r.clone());
                    stmts.push(format!("{r} = {val};"));
                }
                DecodedRegInst::Move { dst, src } => {
                    let rd = reg_slot_name(*dst);
                    let rs = reg_slot_name(*src);
                    decl_vars.insert(rd.clone());
                    stmts.push(format!("{rd} = {rs};"));
                }
                DecodedRegInst::Unary { dst, src, sym } => {
                    let rd = reg_slot_name(*dst);
                    let rs = reg_slot_name(*src);
                    decl_vars.insert(rd.clone());
                    stmts.push(format!("{rd} = ({sym}{rs});"));
                }
                DecodedRegInst::Bin { dst, a, b, sym } => {
                    let rd = reg_slot_name(*dst);
                    let ra = reg_slot_name(*a);
                    let rb = reg_slot_name(*b);
                    decl_vars.insert(rd.clone());
                    stmts.push(format!("{rd} = ({ra} {sym} {rb});"));
                }
                DecodedRegInst::CustomBin { dst, a, b, tmpl } => {
                    let rd = reg_slot_name(*dst);
                    let ra = reg_slot_name(*a);
                    let rb = reg_slot_name(*b);
                    decl_vars.insert(rd.clone());
                    stmts.push(format!("{rd} = {};", apply_binary_template(tmpl, &ra, &rb)));
                }
                DecodedRegInst::GetPropReg { dst, o, k } => {
                    let rd = reg_slot_name(*dst);
                    let ro = reg_slot_name(*o);
                    let rk = reg_slot_name(*k);
                    decl_vars.insert(rd.clone());
                    stmts.push(format!("{rd} = {ro}[{rk}];"));
                }
                DecodedRegInst::GetPropConst { dst, o, k } => {
                    let rd = reg_slot_name(*dst);
                    let ro = reg_slot_name(*o);
                    decl_vars.insert(rd.clone());
                    stmts.push(format!("{rd} = {ro}[{k}];"));
                }
                DecodedRegInst::SetPropReg { o, k, v } => {
                    let ro = reg_slot_name(*o);
                    let rk = reg_slot_name(*k);
                    let rv = reg_slot_name(*v);
                    stmts.push(format!("{ro}[{rk}] = {rv};"));
                }
                DecodedRegInst::Call1 { dst, f, a } => {
                    let rd = reg_slot_name(*dst);
                    let rf = reg_slot_name(*f);
                    let ra = reg_slot_name(*a);
                    decl_vars.insert(rd.clone());
                    stmts.push(format!("{rd} = {rf}({ra});"));
                }
                DecodedRegInst::Jump { target, .. } => {
                    let t_id = *ip_to_id.get(target)?;
                    term = CfgTerm::Jump(t_id);
                    break;
                }
                DecodedRegInst::Branch {
                    src,
                    fallthrough,
                    target,
                    jump_if_true,
                    ..
                } => {
                    let cond = reg_slot_name(*src);
                    let t_id = *ip_to_id.get(target)?;
                    let f_id = if *fallthrough >= code.len() {
                        *exit_node_id.get_or_insert(block_ips.len())
                    } else {
                        *ip_to_id.get(fallthrough)?
                    };
                    let (then_id, else_id) = if *jump_if_true {
                        (t_id, f_id)
                    } else {
                        (f_id, t_id)
                    };
                    term = CfgTerm::Branch {
                        cond,
                        then_id,
                        else_id,
                    };
                    break;
                }
                DecodedRegInst::Return { src } => {
                    stmts.push(format!("return {};", reg_slot_name(*src)));
                    term = CfgTerm::Return;
                    break;
                }
                DecodedRegInst::Throw { src } => {
                    stmts.push(format!("throw {};", reg_slot_name(*src)));
                    term = CfgTerm::Exit;
                    break;
                }
            }
            if leaders.contains(next_ip) && *next_ip < code.len() {
                term = CfgTerm::Jump(*ip_to_id.get(next_ip)?);
                break;
            }
            cur = *next_ip;
        }

        nodes.push(CfgNode {
            id,
            origin_id: id,
            stmts,
            term,
        });
    }

    if let Some(exit_id) = exit_node_id {
        nodes.push(CfgNode {
            id: exit_id,
            origin_id: exit_id,
            stmts: Vec::new(),
            term: CfgTerm::Exit,
        });
    }

    let entry = *ip_to_id.get(&entry_ip)?;
    finish_pushan_cfg(CfgGraph { entry, nodes }, &decl_vars)
}

#[derive(Debug, Clone)]
enum DecodedStackInst {
    Op(VmOp, Option<String>),
    Jump {
        target: usize,
    },
    Branch {
        fallthrough: usize,
        target: usize,
        jump_if_true: bool,
    },
}

fn decode_stack_at(
    code: &[CodeItem],
    consts: &[String],
    ops: &BTreeMap<i64, VmOp>,
    mut ip: usize,
) -> Option<(DecodedStackInst, usize)> {
    let CodeItem::Int(opcode) = *code.get(ip)? else {
        return None;
    };
    ip += 1;
    let op = ops.get(&opcode)?.clone();
    let inst = match op {
        VmOp::PushImm => {
            let val = code.get(ip)?.to_js();
            ip += 1;
            DecodedStackInst::Op(VmOp::PushImm, Some(val))
        }
        VmOp::PushConst | VmOp::GetPropConst => {
            let CodeItem::Int(idx) = *code.get(ip)? else {
                return None;
            };
            ip += 1;
            let val = usize::try_from(idx)
                .ok()
                .and_then(|u| consts.get(u))?
                .clone();
            DecodedStackInst::Op(op, Some(val))
        }
        VmOp::Jump => {
            let CodeItem::Int(target) = *code.get(ip)? else {
                return None;
            };
            ip += 1;
            DecodedStackInst::Jump {
                target: usize::try_from(target).ok()?,
            }
        }
        VmOp::JumpIfFalse | VmOp::JumpIfTrue => {
            let CodeItem::Int(target) = *code.get(ip)? else {
                return None;
            };
            ip += 1;
            DecodedStackInst::Branch {
                fallthrough: ip,
                target: usize::try_from(target).ok()?,
                jump_if_true: op == VmOp::JumpIfTrue,
            }
        }
        other => DecodedStackInst::Op(other, None),
    };
    Some((inst, ip))
}

fn stack_op_delta(inst: &DecodedStackInst) -> Option<isize> {
    Some(match inst {
        DecodedStackInst::Jump { .. } => 0,
        DecodedStackInst::Branch { .. } => -1,
        DecodedStackInst::Op(op, _) => match op {
            VmOp::PushImm | VmOp::PushConst | VmOp::Dup => 1,
            VmOp::BinOp(_)
            | VmOp::CustomBinOp(_)
            | VmOp::Pop
            | VmOp::GetPropStack
            | VmOp::Call1
            | VmOp::Return
            | VmOp::Throw => -1,
            VmOp::UnaryOp(_) | VmOp::GetPropConst | VmOp::Nop => 0,
            VmOp::SetPropStack => -3,
            VmOp::Jump | VmOp::JumpIfFalse | VmOp::JumpIfTrue => return None,
        },
    })
}

fn stack_slot_name(idx: usize) -> String {
    format!("_s{idx}")
}

fn flush_stack_slots(
    expr_stack: &[String],
    stmts: &mut Vec<String>,
    decl_vars: &mut BTreeSet<String>,
) {
    let mut updates: Vec<(usize, String)> = Vec::new();
    for (idx, val) in expr_stack.iter().enumerate() {
        let slot = stack_slot_name(idx);
        if val != &slot {
            decl_vars.insert(slot.clone());
            updates.push((idx, val.clone()));
        }
    }
    if updates.is_empty() {
        return;
    }
    // Emit via snapshot temporaries if any updated RHS reads a slot modified earlier in `updates`.
    let written_slots: Vec<String> = updates.iter().map(|(i, _)| stack_slot_name(*i)).collect();
    let has_cycle = updates
        .iter()
        .enumerate()
        .any(|(i, (_, rhs))| written_slots[..i].iter().any(|w| rhs.contains(w.as_str())));
    if has_cycle {
        let mut tmps = Vec::with_capacity(updates.len());
        for (i, (_, rhs)) in updates.iter().enumerate() {
            let tmp = format!("_stmp{i}");
            stmts.push(format!("const {tmp} = {rhs};"));
            tmps.push(tmp);
        }
        for ((idx, _), tmp) in updates.iter().zip(tmps) {
            stmts.push(format!("{} = {tmp};", stack_slot_name(*idx)));
        }
    } else {
        for (idx, rhs) in updates {
            stmts.push(format!("{} = {rhs};", stack_slot_name(idx)));
        }
    }
}

fn lift_stack_pushan_cfg(
    code: &[CodeItem],
    consts: &[String],
    ops: &BTreeMap<i64, VmOp>,
    init_ip: i64,
) -> Option<String> {
    let entry_ip = usize::try_from(init_ip).ok()?;
    let mut leaders: BTreeSet<usize> = BTreeSet::new();
    leaders.insert(entry_ip);
    let mut decoded: BTreeMap<usize, (DecodedStackInst, usize)> = BTreeMap::new();
    let mut queue: VecDeque<usize> = VecDeque::from([entry_ip]);

    while let Some(ip) = queue.pop_front() {
        if decoded.contains_key(&ip) || ip >= code.len() {
            continue;
        }
        if decoded.len() >= MAX_VM_STATES {
            return None;
        }
        let (inst, next_ip) = decode_stack_at(code, consts, ops, ip)?;
        match &inst {
            DecodedStackInst::Jump { target } => {
                leaders.insert(*target);
                queue.push_back(*target);
            }
            DecodedStackInst::Branch {
                fallthrough,
                target,
                ..
            } => {
                leaders.insert(*fallthrough);
                leaders.insert(*target);
                queue.push_back(*fallthrough);
                queue.push_back(*target);
            }
            DecodedStackInst::Op(VmOp::Return | VmOp::Throw, _) => {}
            _ => queue.push_back(next_ip),
        }
        decoded.insert(ip, (inst, next_ip));
    }

    // Track deterministic stack depth at every block leader.
    let block_ips: Vec<usize> = leaders
        .iter()
        .copied()
        .filter(|&ip| ip < code.len())
        .collect();
    let mut ip_to_id: BTreeMap<usize, usize> = BTreeMap::new();
    for (id, &ip) in block_ips.iter().enumerate() {
        ip_to_id.insert(ip, id);
    }

    let mut entry_depths: BTreeMap<usize, usize> = BTreeMap::new();
    entry_depths.insert(entry_ip, 0);
    let mut depth_q: VecDeque<usize> = VecDeque::from([entry_ip]);
    while let Some(b_ip) = depth_q.pop_front() {
        let mut d = *entry_depths.get(&b_ip)? as isize;
        let mut cur = b_ip;
        let mut succs: Vec<usize> = Vec::new();
        loop {
            if cur >= code.len() {
                break;
            }
            let (inst, next_ip) = decoded.get(&cur)?;
            d += stack_op_delta(inst)?;
            if d < 0 {
                return None;
            }
            match inst {
                DecodedStackInst::Jump { target } => {
                    succs.push(*target);
                    break;
                }
                DecodedStackInst::Branch {
                    fallthrough,
                    target,
                    ..
                } => {
                    succs.push(*fallthrough);
                    succs.push(*target);
                    break;
                }
                DecodedStackInst::Op(VmOp::Return | VmOp::Throw, _) => break,
                _ => {
                    if leaders.contains(next_ip) && *next_ip < code.len() {
                        succs.push(*next_ip);
                        break;
                    }
                    cur = *next_ip;
                }
            }
        }
        let exit_d = usize::try_from(d).ok()?;
        for s in succs {
            if s >= code.len() {
                continue;
            }
            if let Some(&prev) = entry_depths.get(&s) {
                if prev != exit_d {
                    return None;
                }
            } else {
                entry_depths.insert(s, exit_d);
                depth_q.push_back(s);
            }
        }
    }

    let mut nodes: Vec<CfgNode> = Vec::with_capacity(block_ips.len() + 1);
    let mut exit_node_id: Option<usize> = None;
    let mut decl_vars: BTreeSet<String> = BTreeSet::new();
    let mut temp_id = 0usize;

    for (id, &start_ip) in block_ips.iter().enumerate() {
        let init_depth = entry_depths.get(&start_ip).copied().unwrap_or(0);
        let mut stack: Vec<String> = (0..init_depth).map(stack_slot_name).collect();
        let mut cur = start_ip;
        let mut stmts: Vec<String> = Vec::new();
        let term: CfgTerm;

        loop {
            if cur >= code.len() {
                flush_stack_slots(&stack, &mut stmts, &mut decl_vars);
                let exit_id = *exit_node_id.get_or_insert(block_ips.len());
                term = CfgTerm::Jump(exit_id);
                break;
            }
            let (inst, next_ip) = decoded.get(&cur)?;
            match inst {
                DecodedStackInst::Op(op, arg) => match op {
                    VmOp::Nop => {}
                    VmOp::PushImm | VmOp::PushConst => {
                        stack.push(arg.clone()?);
                    }
                    VmOp::BinOp(sym) => {
                        let (Some(b), Some(a)) = (stack.pop(), stack.pop()) else {
                            return None;
                        };
                        stack.push(format!("({a} {sym} {b})"));
                    }
                    VmOp::CustomBinOp(tmpl) => {
                        let (Some(b), Some(a)) = (stack.pop(), stack.pop()) else {
                            return None;
                        };
                        stack.push(apply_binary_template(tmpl, &a, &b));
                    }
                    VmOp::UnaryOp(sym) => {
                        let a = stack.pop()?;
                        stack.push(format!("({sym}{a})"));
                    }
                    VmOp::Pop => {
                        let _ = stack.pop()?;
                    }
                    VmOp::Dup => {
                        let top = stack.last()?.clone();
                        stack.push(top);
                    }
                    VmOp::GetPropStack => {
                        let (Some(k), Some(o)) = (stack.pop(), stack.pop()) else {
                            return None;
                        };
                        let t = format!("_vt{temp_id}");
                        temp_id += 1;
                        stmts.push(format!("const {t} = {o}[{k}];"));
                        stack.push(t);
                    }
                    VmOp::GetPropConst => {
                        let o = stack.pop()?;
                        let k = arg.as_ref()?;
                        let t = format!("_vt{temp_id}");
                        temp_id += 1;
                        stmts.push(format!("const {t} = {o}[{k}];"));
                        stack.push(t);
                    }
                    VmOp::SetPropStack => {
                        let (Some(v), Some(k), Some(o)) = (stack.pop(), stack.pop(), stack.pop())
                        else {
                            return None;
                        };
                        stmts.push(format!("{o}[{k}] = {v};"));
                    }
                    VmOp::Call1 => {
                        let (Some(a), Some(f)) = (stack.pop(), stack.pop()) else {
                            return None;
                        };
                        let t = format!("_vt{temp_id}");
                        temp_id += 1;
                        stmts.push(format!("const {t} = {f}({a});"));
                        stack.push(t);
                    }
                    VmOp::Return => {
                        let v = stack.pop()?;
                        stmts.push(format!("return {v};"));
                        term = CfgTerm::Return;
                        break;
                    }
                    VmOp::Throw => {
                        let v = stack.pop()?;
                        stmts.push(format!("throw {v};"));
                        term = CfgTerm::Exit;
                        break;
                    }
                    VmOp::Jump | VmOp::JumpIfFalse | VmOp::JumpIfTrue => return None,
                },
                DecodedStackInst::Jump { target } => {
                    flush_stack_slots(&stack, &mut stmts, &mut decl_vars);
                    term = CfgTerm::Jump(*ip_to_id.get(target)?);
                    break;
                }
                DecodedStackInst::Branch {
                    fallthrough,
                    target,
                    jump_if_true,
                } => {
                    let cond = stack.pop()?;
                    flush_stack_slots(&stack, &mut stmts, &mut decl_vars);
                    let t_id = *ip_to_id.get(target)?;
                    let f_id = if *fallthrough >= code.len() {
                        *exit_node_id.get_or_insert(block_ips.len())
                    } else {
                        *ip_to_id.get(fallthrough)?
                    };
                    let (then_id, else_id) = if *jump_if_true {
                        (t_id, f_id)
                    } else {
                        (f_id, t_id)
                    };
                    term = CfgTerm::Branch {
                        cond,
                        then_id,
                        else_id,
                    };
                    break;
                }
            }
            if leaders.contains(next_ip) && *next_ip < code.len() {
                flush_stack_slots(&stack, &mut stmts, &mut decl_vars);
                term = CfgTerm::Jump(*ip_to_id.get(next_ip)?);
                break;
            }
            cur = *next_ip;
        }

        nodes.push(CfgNode {
            id,
            origin_id: id,
            stmts,
            term,
        });
    }

    if let Some(exit_id) = exit_node_id {
        nodes.push(CfgNode {
            id: exit_id,
            origin_id: exit_id,
            stmts: Vec::new(),
            term: CfgTerm::Exit,
        });
    }

    let entry = *ip_to_id.get(&entry_ip)?;
    finish_pushan_cfg(CfgGraph { entry, nodes }, &decl_vars)
}
