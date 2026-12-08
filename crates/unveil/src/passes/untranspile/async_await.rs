//! Reverses Babel `_asyncToGenerator` wrappers & `regeneratorRuntime` / TypeScript
//! `__awaiter`+`__generator` state machines back into native `async function`s.

use std::collections::{BTreeMap, BTreeSet};

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_span::{GetSpan, Span};

use crate::edits::{Edit, apply, normalize};
use crate::transform::Stats;
use crate::util::{slice, strip_parens};
use prism::SyntaxUnit;

pub fn run(unit: &SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    if !unit.source.contains("_asyncToGenerator")
        && !unit.source.contains("__awaiter")
        && !unit.source.contains("regeneratorRuntime")
    {
        return;
    }
    let mut visitor = AsyncVisitor {
        source: unit.source,
        edits,
        stats,
    };
    visitor.visit_program(unit.program);
}

struct AsyncVisitor<'a, 'b> {
    source: &'a str,
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
}

impl<'a> Visit<'a> for AsyncVisitor<'_, '_> {
    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        // 1. Babel IIFE wrapper:
        //    `(function () { var ref = _asyncToGenerator(function* (...p) { ... }); return function (...) { return ref.apply(this, arguments); }; })()`
        if call.arguments.is_empty()
            && let Some(rendered) = try_unwrap_babel_iife(self.source, call)
        {
            self.edits
                .push(Edit::new(call.span.start, call.span.end, rendered));
            self.stats.inlined += 1;
            return;
        }
        // 2. Direct `_asyncToGenerator(function* (...) { ... })`
        if call.arguments.len() == 1
            && matches!(strip_parens(&call.callee), Expression::Identifier(id) if id.name.as_str().contains("asyncToGenerator"))
            && let Some(Expression::FunctionExpression(gen_fn)) =
                call.arguments[0].as_expression().map(strip_parens)
            && gen_fn.generator
            && let Some(rendered) = render_generator_as_async(self.source, gen_fn)
        {
            self.edits
                .push(Edit::new(call.span.start, call.span.end, rendered));
            self.stats.inlined += 1;
            return;
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_function(&mut self, func: &Function<'a>, flags: oxc_syntax::scope::ScopeFlags) {
        if !func.r#async
            && !func.generator
            && let Some(body) = &func.body
            && let Some(rewritten) = try_lift_awaiter_function(self.source, func, body)
        {
            self.edits
                .push(Edit::new(func.span.start, func.span.end, rewritten));
            self.stats.inlined += 1;
            return;
        }
        walk::walk_function(self, func, flags);
    }
}

fn try_unwrap_babel_iife(source: &str, iife: &CallExpression<'_>) -> Option<String> {
    let outer = match strip_parens(&iife.callee) {
        Expression::FunctionExpression(f) => f,
        _ => return None,
    };
    let body = outer.body.as_deref()?;
    if body.statements.len() != 2 {
        return None;
    }
    let Statement::VariableDeclaration(var_decl) = &body.statements[0] else {
        return None;
    };
    if var_decl.declarations.len() != 1 {
        return None;
    }
    let d = &var_decl.declarations[0];
    let BindingPattern::BindingIdentifier(ref_id) = &d.id else {
        return None;
    };
    let Expression::CallExpression(helper_call) = strip_parens(d.init.as_ref()?) else {
        return None;
    };
    if helper_call.arguments.len() != 1
        || !matches!(
            strip_parens(&helper_call.callee),
            Expression::Identifier(id) if id.name.as_str().contains("asyncToGenerator")
        )
    {
        return None;
    }
    let gen_expr = helper_call.arguments[0].as_expression().map(strip_parens)?;
    // Verify 2nd statement is `return function(...) { return ref.apply(this, arguments); };`
    let Statement::ReturnStatement(ret) = &body.statements[1] else {
        return None;
    };
    let Expression::FunctionExpression(ret_fn) = strip_parens(ret.argument.as_ref()?) else {
        return None;
    };
    let ret_body = ret_fn.body.as_deref()?;
    let Statement::ReturnStatement(inner_ret) = ret_body.statements.first()? else {
        return None;
    };
    let Expression::CallExpression(apply_call) = strip_parens(inner_ret.argument.as_ref()?) else {
        return None;
    };
    let Expression::StaticMemberExpression(m) = strip_parens(&apply_call.callee) else {
        return None;
    };
    if m.property.name.as_str() != "apply"
        || !matches!(strip_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == ref_id.name.as_str())
    {
        return None;
    }

    match gen_expr {
        Expression::FunctionExpression(gen_fn) if gen_fn.generator => {
            render_generator_as_async(source, gen_fn)
        }
        // `regeneratorRuntime.mark(function _callee(...){ return regeneratorRuntime.wrap(...); })`
        Expression::CallExpression(mark_call) => try_lift_regenerator_mark(source, mark_call),
        _ => None,
    }
}

fn render_generator_as_async(source: &str, gen_fn: &Function<'_>) -> Option<String> {
    let body = gen_fn.body.as_deref()?;
    let mut yield_replacer = YieldToAwait {
        source,
        edits: Vec::new(),
    };
    yield_replacer.visit_function_body(body);
    let base = body.span.start;
    let shifted: Vec<Edit> = yield_replacer
        .edits
        .into_iter()
        .map(|e| Edit::new(e.start - base, e.end - base, e.text))
        .collect();
    let rewritten_body = apply(slice(source, body.span), &normalize(shifted));
    let params = slice(source, gen_fn.params.span);
    Some(format!("async function{params} {rewritten_body}"))
}

struct YieldToAwait<'a> {
    source: &'a str,
    edits: Vec<Edit>,
}

impl<'a> Visit<'a> for YieldToAwait<'_> {
    fn visit_function(&mut self, _func: &Function<'a>, _flags: oxc_syntax::scope::ScopeFlags) {
        // Do not cross nested generator function boundaries.
    }

    fn visit_yield_expression(&mut self, y: &YieldExpression<'a>) {
        if y.delegate {
            return;
        }
        let arg = y.argument.as_ref().map_or_else(
            || "undefined".to_owned(),
            |a| slice(self.source, a.span()).to_owned(),
        );
        self.edits
            .push(Edit::new(y.span.start, y.span.end, format!("await {arg}")));
    }
}

fn try_lift_awaiter_function(
    source: &str,
    func: &Function<'_>,
    body: &FunctionBody<'_>,
) -> Option<String> {
    if body.statements.len() != 1 {
        return None;
    }
    let Statement::ReturnStatement(ret) = &body.statements[0] else {
        return None;
    };
    let Expression::CallExpression(call) = strip_parens(ret.argument.as_ref()?) else {
        return None;
    };
    if !matches!(strip_parens(&call.callee), Expression::Identifier(id) if id.name.as_str() == "__awaiter")
        || call.arguments.len() != 4
    {
        return None;
    }
    let Expression::FunctionExpression(gen_fn) = strip_parens(call.arguments[3].as_expression()?)
    else {
        return None;
    };
    let inner_stmts = if gen_fn.generator {
        let gen_body = gen_fn.body.as_deref()?;
        let mut repl = YieldToAwait {
            source,
            edits: Vec::new(),
        };
        repl.visit_function_body(gen_body);
        let base = gen_body.span.start + 1;
        let shifted: Vec<Edit> = repl
            .edits
            .into_iter()
            .map(|e| Edit::new(e.start - base, e.end - base, e.text))
            .collect();
        let inner_raw = slice(
            source,
            Span::new(gen_body.span.start + 1, gen_body.span.end.saturating_sub(1)),
        );
        apply(inner_raw, &normalize(shifted))
    } else {
        try_lower_ts_generator(source, gen_fn)?
    };

    let name_part = func
        .id
        .as_ref()
        .map_or_else(String::new, |id| format!(" {}", id.name.as_str()));
    let params = slice(source, func.params.span);
    Some(format!(
        "async function{name_part}{params} {{\n{inner_stmts}\n}}"
    ))
}

/// Lowers TS `__generator(this, function(_a) { switch (_a.label) { ... } })`
/// linear/branching state machines into straight-line `async` JS statements.
fn try_lower_ts_generator(source: &str, fn_expr: &Function<'_>) -> Option<String> {
    let body = fn_expr.body.as_deref()?;
    let ret = body.statements.iter().find_map(|st| match st {
        Statement::ReturnStatement(r) => r.argument.as_ref().map(strip_parens),
        _ => None,
    })?;
    let Expression::CallExpression(gen_call) = ret else {
        return None;
    };
    if !matches!(strip_parens(&gen_call.callee), Expression::Identifier(id) if id.name.as_str() == "__generator")
        || gen_call.arguments.len() != 2
    {
        return None;
    }
    let Expression::FunctionExpression(state_fn) =
        strip_parens(gen_call.arguments[1].as_expression()?)
    else {
        return None;
    };
    let ctx_name = match state_fn.params.items.first().map(|p| &p.pattern) {
        Some(BindingPattern::BindingIdentifier(id)) => id.name.as_str(),
        _ => return None,
    };
    let state_body = state_fn.body.as_deref()?;
    let Statement::SwitchStatement(sw) = state_body.statements.first()? else {
        return None;
    };

    let mut prelude_vars = Vec::new();
    for st in &body.statements {
        if let Statement::VariableDeclaration(decl) = st {
            prelude_vars.push(slice(source, decl.span).to_owned());
        }
    }

    let mut cases: BTreeMap<usize, &[Statement<'_>]> = BTreeMap::new();
    for c in &sw.cases {
        let Some(Expression::NumericLiteral(n)) = c.test.as_ref().map(strip_parens) else {
            return None;
        };
        cases.insert(n.value as usize, &c.consequent);
    }

    let mut out_lines = prelude_vars;
    let mut visited = BTreeSet::new();
    let stop_labels = BTreeSet::new();
    lower_case_chain(
        source,
        ctx_name,
        0,
        &cases,
        &stop_labels,
        &mut visited,
        &mut out_lines,
    )?;
    Some(out_lines.join("\n"))
}

enum GenOp<'a> {
    Yield(&'a Expression<'a>),          // return [4, expr]
    Goto(usize),                        // return [3, label]
    Return(Option<&'a Expression<'a>>), // return [2, expr?]
    EndFinally,                         // return [7]
    Break,
}

fn classify_ts_op<'a>(stmt: &'a Statement<'a>) -> Option<GenOp<'a>> {
    let Statement::ReturnStatement(ret) = stmt else {
        if matches!(stmt, Statement::BreakStatement(_)) {
            return Some(GenOp::Break);
        }
        return None;
    };
    let Expression::ArrayExpression(arr) = strip_parens(ret.argument.as_ref()?) else {
        return None;
    };
    let Some(Expression::NumericLiteral(op)) = arr
        .elements
        .first()
        .and_then(|e| e.as_expression())
        .map(strip_parens)
    else {
        return None;
    };
    match op.value as u32 {
        2 => Some(GenOp::Return(
            arr.elements.get(1).and_then(|e| e.as_expression()),
        )),
        3 => {
            let Expression::NumericLiteral(lbl) =
                strip_parens(arr.elements.get(1)?.as_expression()?)
            else {
                return None;
            };
            Some(GenOp::Goto(lbl.value as usize))
        }
        4 => Some(GenOp::Yield(arr.elements.get(1)?.as_expression()?)),
        7 => Some(GenOp::EndFinally),
        _ => None,
    }
}

#[derive(Clone)]
struct TsTrySpec {
    try_start: usize,
    catch_lbl: Option<usize>,
    finally_lbl: Option<usize>,
    after_lbl: usize,
}

fn parse_opt_case_num(elem: Option<&ArrayExpressionElement<'_>>) -> Option<usize> {
    let Expression::NumericLiteral(n) = strip_parens(elem?.as_expression()?) else {
        return None;
    };
    Some(n.value as usize)
}

fn match_ts_try_push(stmt: &Statement<'_>, ctx_name: &str) -> Option<TsTrySpec> {
    let Statement::ExpressionStatement(es) = stmt else {
        return None;
    };
    let Expression::CallExpression(call) = strip_parens(&es.expression) else {
        return None;
    };
    let Expression::StaticMemberExpression(push_mem) = strip_parens(&call.callee) else {
        return None;
    };
    if push_mem.property.name.as_str() != "push" {
        return None;
    }
    let Expression::StaticMemberExpression(trys_mem) = strip_parens(&push_mem.object) else {
        return None;
    };
    if trys_mem.property.name.as_str() != "trys"
        || !matches!(strip_parens(&trys_mem.object), Expression::Identifier(id) if id.name.as_str() == ctx_name)
    {
        return None;
    }
    if call.arguments.len() != 1 {
        return None;
    }
    let Expression::ArrayExpression(arr) = strip_parens(call.arguments[0].as_expression()?) else {
        return None;
    };
    if arr.elements.len() < 4 {
        return None;
    }
    let try_start = parse_opt_case_num(arr.elements.first())?;
    let catch_lbl = parse_opt_case_num(arr.elements.get(1));
    let finally_lbl = parse_opt_case_num(arr.elements.get(2));
    let after_lbl = parse_opt_case_num(arr.elements.get(3))?;
    if catch_lbl.is_none() && finally_lbl.is_none() {
        return None;
    }
    Some(TsTrySpec {
        try_start,
        catch_lbl,
        finally_lbl,
        after_lbl,
    })
}

fn extract_ts_catch_binding(stmt: &Statement<'_>, sent_pat: &str, source: &str) -> Option<String> {
    match stmt {
        Statement::ExpressionStatement(es) => {
            let Expression::AssignmentExpression(assign) = strip_parens(&es.expression) else {
                return None;
            };
            let AssignmentTarget::AssignmentTargetIdentifier(id) = &assign.left else {
                return None;
            };
            if slice(source, assign.right.span()).trim() == sent_pat {
                Some(id.name.as_str().to_owned())
            } else {
                None
            }
        }
        Statement::VariableDeclaration(decl) if decl.declarations.len() == 1 => {
            let d = &decl.declarations[0];
            let BindingPattern::BindingIdentifier(id) = &d.id else {
                return None;
            };
            if d.init
                .as_ref()
                .is_some_and(|e| slice(source, e.span()).trim() == sent_pat)
            {
                Some(id.name.as_str().to_owned())
            } else {
                None
            }
        }
        _ => None,
    }
}

fn lower_case_chain(
    source: &str,
    ctx_name: &str,
    label: usize,
    cases: &BTreeMap<usize, &[Statement<'_>]>,
    stop_labels: &BTreeSet<usize>,
    visited: &mut BTreeSet<usize>,
    out: &mut Vec<String>,
) -> Option<()> {
    let mut cur = label;
    let mut start_offset = 0usize;
    let sent_pat = format!("{ctx_name}.sent()");

    loop {
        if stop_labels.contains(&cur) && start_offset == 0 {
            return Some(());
        }
        if start_offset == 0 && !visited.insert(cur) {
            return None; // Bail on cycles in minimal switch lowering
        }
        let stmts = *cases.get(&cur)?;
        let slice_stmts = stmts.get(start_offset..)?;
        start_offset = 0;
        let mut next_label: Option<usize> = None;

        for (i, stmt) in slice_stmts.iter().enumerate() {
            if let Some(spec) = match_ts_try_push(stmt, ctx_name) {
                if spec.try_start != cur {
                    return None;
                }
                let mut try_stops = stop_labels.clone();
                if let Some(c) = spec.catch_lbl {
                    try_stops.insert(c);
                }
                if let Some(f) = spec.finally_lbl {
                    try_stops.insert(f);
                }
                try_stops.insert(spec.after_lbl);

                // Lower remaining statements in `cur` plus continuation of `try` body
                let mut try_out = Vec::new();
                lower_single_block_and_chain(
                    source,
                    ctx_name,
                    cur,
                    &slice_stmts[i + 1..],
                    cases,
                    &try_stops,
                    visited,
                    &mut try_out,
                )?;
                let mut rendered = format!("try {{\n{}\n}}", try_out.join("\n"));

                if let Some(c_lbl) = spec.catch_lbl {
                    let mut catch_stops = stop_labels.clone();
                    if let Some(f) = spec.finally_lbl {
                        catch_stops.insert(f);
                    }
                    catch_stops.insert(spec.after_lbl);
                    let c_stmts = *cases.get(&c_lbl)?;
                    if !visited.insert(c_lbl) {
                        return None;
                    }
                    let (catch_var, c_start) = c_stmts
                        .first()
                        .and_then(|s| extract_ts_catch_binding(s, &sent_pat, source))
                        .map_or_else(|| ("_err".to_owned(), 0usize), |v| (v, 1usize));
                    let mut catch_out = Vec::new();
                    lower_single_block_and_chain(
                        source,
                        ctx_name,
                        c_lbl,
                        &c_stmts[c_start..],
                        cases,
                        &catch_stops,
                        visited,
                        &mut catch_out,
                    )?;
                    rendered.push_str(&format!(
                        " catch ({catch_var}) {{\n{}\n}}",
                        catch_out.join("\n")
                    ));
                }

                if let Some(f_lbl) = spec.finally_lbl {
                    let mut fin_stops = stop_labels.clone();
                    fin_stops.insert(spec.after_lbl);
                    let mut fin_out = Vec::new();
                    lower_case_chain(
                        source,
                        ctx_name,
                        f_lbl,
                        cases,
                        &fin_stops,
                        visited,
                        &mut fin_out,
                    )?;
                    rendered.push_str(&format!(" finally {{\n{}\n}}", fin_out.join("\n")));
                }

                out.push(rendered);
                next_label = Some(spec.after_lbl);
                break;
            }

            if let Some(op) = classify_ts_op(stmt) {
                match op {
                    GenOp::Return(expr) => {
                        if let Some(e) = expr {
                            out.push(format!("return {};", slice(source, e.span())));
                        } else {
                            out.push("return;".to_owned());
                        }
                        return Some(());
                    }
                    GenOp::EndFinally => {
                        return Some(());
                    }
                    GenOp::Goto(target) => {
                        next_label = Some(target);
                        break;
                    }
                    GenOp::Yield(await_expr) => {
                        let await_src = slice(source, await_expr.span());
                        // Check if next case's 1st stmt consumes `_a.sent()` directly
                        let next_lbl = cur + 1;
                        if let Some(next_stmts) = cases.get(&next_lbl)
                            && !stop_labels.contains(&next_lbl)
                            && let Some(first) = next_stmts.first()
                        {
                            let first_src = slice(source, first.span());
                            if first_src.contains(&sent_pat) {
                                out.push(
                                    first_src.replace(&sent_pat, &format!("await {await_src}")),
                                );
                                visited.insert(next_lbl);
                                for rest in &next_stmts[1..] {
                                    if let Some(nop) = classify_ts_op(rest) {
                                        match nop {
                                            GenOp::Return(e) => {
                                                if let Some(re) = e {
                                                    out.push(format!(
                                                        "return {};",
                                                        slice(source, re.span())
                                                    ));
                                                } else {
                                                    out.push("return;".to_owned());
                                                }
                                                return Some(());
                                            }
                                            GenOp::EndFinally => return Some(()),
                                            GenOp::Goto(t) => {
                                                next_label = Some(t);
                                                break;
                                            }
                                            GenOp::Yield(ae2) => {
                                                out.push(format!(
                                                    "await {};",
                                                    slice(source, ae2.span())
                                                ));
                                                next_label = Some(next_lbl + 1);
                                                break;
                                            }
                                            GenOp::Break => return Some(()),
                                        }
                                    } else {
                                        out.push(slice(source, rest.span()).to_owned());
                                    }
                                }
                                if next_label.is_none() {
                                    return Some(());
                                }
                                break;
                            }
                        }
                        out.push(format!("await {await_src};"));
                        next_label = Some(next_lbl);
                        break;
                    }
                    GenOp::Break => {
                        return Some(());
                    }
                }
            }
            let raw = slice(source, stmt.span());
            if raw.contains(&sent_pat) || raw.contains(".trys.push(") {
                return None;
            }
            if i + 1 == slice_stmts.len() && next_label.is_none() {
                out.push(raw.to_owned());
                return Some(());
            }
            out.push(raw.to_owned());
        }

        match next_label {
            Some(lbl) => cur = lbl,
            None => return Some(()),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn lower_single_block_and_chain(
    source: &str,
    ctx_name: &str,
    cur: usize,
    stmts: &[Statement<'_>],
    cases: &BTreeMap<usize, &[Statement<'_>]>,
    stop_labels: &BTreeSet<usize>,
    visited: &mut BTreeSet<usize>,
    out: &mut Vec<String>,
) -> Option<()> {
    let sent_pat = format!("{ctx_name}.sent()");
    let mut next_label: Option<usize> = None;

    for (i, stmt) in stmts.iter().enumerate() {
        if let Some(op) = classify_ts_op(stmt) {
            match op {
                GenOp::Return(expr) => {
                    if let Some(e) = expr {
                        out.push(format!("return {};", slice(source, e.span())));
                    } else {
                        out.push("return;".to_owned());
                    }
                    return Some(());
                }
                GenOp::EndFinally | GenOp::Break => return Some(()),
                GenOp::Goto(target) => {
                    next_label = Some(target);
                    break;
                }
                GenOp::Yield(await_expr) => {
                    let await_src = slice(source, await_expr.span());
                    let next_lbl = cur + 1;
                    if let Some(next_stmts) = cases.get(&next_lbl)
                        && !stop_labels.contains(&next_lbl)
                        && let Some(first) = next_stmts.first()
                    {
                        let first_src = slice(source, first.span());
                        if first_src.contains(&sent_pat) {
                            out.push(first_src.replace(&sent_pat, &format!("await {await_src}")));
                            visited.insert(next_lbl);
                            for rest in &next_stmts[1..] {
                                if let Some(nop) = classify_ts_op(rest) {
                                    match nop {
                                        GenOp::Return(e) => {
                                            if let Some(re) = e {
                                                out.push(format!(
                                                    "return {};",
                                                    slice(source, re.span())
                                                ));
                                            } else {
                                                out.push("return;".to_owned());
                                            }
                                            return Some(());
                                        }
                                        GenOp::EndFinally | GenOp::Break => return Some(()),
                                        GenOp::Goto(t) => {
                                            next_label = Some(t);
                                            break;
                                        }
                                        GenOp::Yield(ae2) => {
                                            out.push(format!(
                                                "await {};",
                                                slice(source, ae2.span())
                                            ));
                                            next_label = Some(next_lbl + 1);
                                            break;
                                        }
                                    }
                                } else {
                                    out.push(slice(source, rest.span()).to_owned());
                                }
                            }
                            if next_label.is_none() {
                                return Some(());
                            }
                            break;
                        }
                    }
                    out.push(format!("await {await_src};"));
                    next_label = Some(next_lbl);
                    break;
                }
            }
        }
        let raw = slice(source, stmt.span());
        if raw.contains(&sent_pat) || raw.contains(".trys.push(") {
            return None;
        }
        if i + 1 == stmts.len() && next_label.is_none() {
            out.push(raw.to_owned());
            return Some(());
        }
        out.push(raw.to_owned());
    }

    if let Some(lbl) = next_label
        && !stop_labels.contains(&lbl)
    {
        return lower_case_chain(source, ctx_name, lbl, cases, stop_labels, visited, out);
    }
    Some(())
}

/// Lowering for Babel `regeneratorRuntime.mark(function _callee(...) { return regeneratorRuntime.wrap(function _callee$(_ctx) { ... }) })`.
fn try_lift_regenerator_mark(source: &str, mark_call: &CallExpression<'_>) -> Option<String> {
    let Expression::StaticMemberExpression(m) = strip_parens(&mark_call.callee) else {
        return None;
    };
    if !matches!(strip_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == "regeneratorRuntime")
        || m.property.name.as_str() != "mark"
        || mark_call.arguments.len() != 1
    {
        return None;
    }
    let Expression::FunctionExpression(callee_fn) =
        strip_parens(mark_call.arguments[0].as_expression()?)
    else {
        return None;
    };
    let callee_body = callee_fn.body.as_deref()?;
    let wrap_ret = callee_body.statements.iter().find_map(|st| match st {
        Statement::ReturnStatement(r) => r.argument.as_ref().map(strip_parens),
        _ => None,
    })?;
    let Expression::CallExpression(wrap_call) = wrap_ret else {
        return None;
    };
    if wrap_call.arguments.is_empty() {
        return None;
    }
    let Expression::FunctionExpression(state_fn) =
        strip_parens(wrap_call.arguments[0].as_expression()?)
    else {
        return None;
    };
    let ctx_name = match state_fn.params.items.first().map(|p| &p.pattern) {
        Some(BindingPattern::BindingIdentifier(id)) => id.name.as_str(),
        _ => return None,
    };
    let state_body = state_fn.body.as_deref()?;
    let Statement::WhileStatement(wh) = state_body.statements.first()? else {
        return None;
    };
    let sw = match &wh.body {
        Statement::BlockStatement(b) => match b.body.first()? {
            Statement::SwitchStatement(sw) => sw,
            _ => return None,
        },
        Statement::SwitchStatement(sw) => sw,
        _ => return None,
    };

    let mut cases: BTreeMap<usize, &[Statement<'_>]> = BTreeMap::new();
    for c in &sw.cases {
        let Expression::NumericLiteral(n) = strip_parens(c.test.as_ref()?) else {
            continue;
        };
        cases.insert(n.value as usize, &c.consequent);
    }

    let mut try_locs: BTreeMap<usize, TsTrySpec> = BTreeMap::new();
    if let Some(locs_expr) = wrap_call.arguments.get(3).and_then(|a| a.as_expression())
        && let Expression::ArrayExpression(outer_arr) = strip_parens(locs_expr)
    {
        for entry in &outer_arr.elements {
            let Some(Expression::ArrayExpression(spec_arr)) =
                entry.as_expression().map(strip_parens)
            else {
                continue;
            };
            if spec_arr.elements.len() < 4 {
                continue;
            }
            if let (Some(try_start), Some(after_lbl)) = (
                parse_opt_case_num(spec_arr.elements.first()),
                parse_opt_case_num(spec_arr.elements.get(3)),
            ) {
                let catch_lbl = parse_opt_case_num(spec_arr.elements.get(1));
                let finally_lbl = parse_opt_case_num(spec_arr.elements.get(2));
                if catch_lbl.is_some() || finally_lbl.is_some() {
                    try_locs.insert(
                        try_start,
                        TsTrySpec {
                            try_start,
                            catch_lbl,
                            finally_lbl,
                            after_lbl,
                        },
                    );
                }
            }
        }
    }

    let mut out_lines = Vec::new();
    for st in &callee_body.statements {
        if let Statement::VariableDeclaration(decl) = st {
            out_lines.push(slice(source, decl.span).to_owned());
        }
    }
    let mut visited = BTreeSet::new();
    let stop_labels = BTreeSet::new();
    lower_regenerator_chain(
        source,
        ctx_name,
        0,
        &cases,
        &try_locs,
        &stop_labels,
        &mut visited,
        &mut out_lines,
    )?;
    let params = slice(source, callee_fn.params.span);
    Some(format!(
        "async function{params} {{\n{}\n}}",
        out_lines.join("\n")
    ))
}

#[allow(clippy::too_many_arguments)]
fn lower_regenerator_chain(
    source: &str,
    ctx_name: &str,
    start_label: usize,
    cases: &BTreeMap<usize, &[Statement<'_>]>,
    try_locs: &BTreeMap<usize, TsTrySpec>,
    stop_labels: &BTreeSet<usize>,
    visited: &mut BTreeSet<usize>,
    out_lines: &mut Vec<String>,
) -> Option<()> {
    let mut cur = start_label;
    let sent_pat = format!("{ctx_name}.sent");
    let next_pat = format!("{ctx_name}.next = ");
    let prev_pat = format!("{ctx_name}.prev = ");
    let catch_pat = format!("{ctx_name}[\"catch\"](");
    let catch_dot_pat = format!("{ctx_name}.catch(");
    let finish_pat = format!("{ctx_name}.finish(");

    loop {
        if stop_labels.contains(&cur) {
            return Some(());
        }
        if !visited.insert(cur) {
            return None;
        }
        if let Some(spec) = try_locs.get(&cur)
            && !stop_labels.contains(&spec.after_lbl)
        {
            let mut try_stops = stop_labels.clone();
            if let Some(c) = spec.catch_lbl {
                try_stops.insert(c);
            }
            if let Some(f) = spec.finally_lbl {
                try_stops.insert(f);
            }
            try_stops.insert(spec.after_lbl);

            // Prevent re-entering the same try spec inside its own body.
            let mut sub_locs = try_locs.clone();
            sub_locs.remove(&cur);
            visited.remove(&cur);

            let mut try_out = Vec::new();
            lower_regenerator_chain(
                source,
                ctx_name,
                cur,
                cases,
                &sub_locs,
                &try_stops,
                visited,
                &mut try_out,
            )?;
            let mut rendered = format!("try {{\n{}\n}}", try_out.join("\n"));

            if let Some(c_lbl) = spec.catch_lbl {
                let mut catch_stops = stop_labels.clone();
                if let Some(f) = spec.finally_lbl {
                    catch_stops.insert(f);
                }
                catch_stops.insert(spec.after_lbl);
                let mut catch_out = Vec::new();
                lower_regenerator_chain(
                    source,
                    ctx_name,
                    c_lbl,
                    cases,
                    &sub_locs,
                    &catch_stops,
                    visited,
                    &mut catch_out,
                )?;
                let (catch_var, catch_body) = if let Some(first) = catch_out.first()
                    && (first.contains(&catch_pat) || first.contains(&catch_dot_pat))
                {
                    if let Some(second) = catch_out.get(1)
                        && second.contains(&format!("= {ctx_name}.t"))
                    {
                        let var_name = second
                            .split('=')
                            .next()
                            .unwrap_or("_err")
                            .trim()
                            .trim_start_matches("var ")
                            .trim_start_matches("let ")
                            .to_owned();
                        (var_name, &catch_out[2..])
                    } else {
                        ("_err".to_owned(), &catch_out[1..])
                    }
                } else {
                    ("_err".to_owned(), &catch_out[..])
                };
                rendered.push_str(&format!(
                    " catch ({catch_var}) {{\n{}\n}}",
                    catch_body.join("\n")
                ));
            }

            if let Some(f_lbl) = spec.finally_lbl {
                let mut fin_stops = stop_labels.clone();
                fin_stops.insert(spec.after_lbl);
                let mut fin_out = Vec::new();
                lower_regenerator_chain(
                    source,
                    ctx_name,
                    f_lbl,
                    cases,
                    &sub_locs,
                    &fin_stops,
                    visited,
                    &mut fin_out,
                )?;
                rendered.push_str(&format!(" finally {{\n{}\n}}", fin_out.join("\n")));
            }

            out_lines.push(rendered);
            cur = spec.after_lbl;
            continue;
        }

        let stmts = *cases.get(&cur)?;
        let mut advance_to: Option<usize> = None;

        for stmt in stmts {
            let raw_pre = slice(source, stmt.span());
            if raw_pre.starts_with(&prev_pat) {
                continue;
            }
            if raw_pre.contains(&finish_pat)
                && let Some(lbl) = match_ctx_finish_return(stmt, ctx_name)
            {
                let _ = lbl;
                return Some(());
            }
            if let Statement::ReturnStatement(ret) = stmt {
                let expr = ret.argument.as_ref()?;
                if let Expression::CallExpression(abrupt) = strip_parens(expr)
                    && let Expression::StaticMemberExpression(am) = strip_parens(&abrupt.callee)
                    && am.property.name.as_str() == "abrupt"
                    && matches!(strip_parens(&am.object), Expression::Identifier(id) if id.name.as_str() == ctx_name)
                    && matches!(abrupt.arguments.first().and_then(|a| a.as_expression()).map(strip_parens), Some(Expression::StringLiteral(s)) if s.value.as_str() == Some("return"))
                {
                    let val = abrupt
                        .arguments
                        .get(1)
                        .and_then(|a| a.as_expression())
                        .map_or_else(
                            || "undefined".to_owned(),
                            |e| slice(source, e.span()).to_owned(),
                        );
                    out_lines.push(format!("return {val};"));
                    return Some(());
                }
                if let Expression::CallExpression(sc) = strip_parens(expr)
                    && let Expression::StaticMemberExpression(sm) = strip_parens(&sc.callee)
                    && matches!(strip_parens(&sm.object), Expression::Identifier(id) if id.name.as_str() == ctx_name)
                    && sm.property.name.as_str() == "stop"
                {
                    return Some(());
                }
                let await_src = slice(source, expr.span());
                if let Some(next_lbl) = advance_to
                    && !stop_labels.contains(&next_lbl)
                    && let Some(next_stmts) = cases.get(&next_lbl)
                    && let Some(first) = next_stmts.first()
                {
                    let first_raw = slice(source, first.span());
                    if first_raw.contains(&sent_pat) {
                        out_lines.push(first_raw.replace(&sent_pat, &format!("await {await_src}")));
                        visited.insert(next_lbl);
                        let mut found_end = false;
                        for rest in &next_stmts[1..] {
                            let rest_raw = slice(source, rest.span());
                            if rest_raw.starts_with(&prev_pat) {
                                continue;
                            }
                            if let Statement::ReturnStatement(r2) = rest
                                && let Some(e2) = r2.argument.as_ref()
                                && let Expression::CallExpression(ab2) = strip_parens(e2)
                                && let Expression::StaticMemberExpression(am2) =
                                    strip_parens(&ab2.callee)
                                && am2.property.name.as_str() == "abrupt"
                            {
                                let val = ab2
                                    .arguments
                                    .get(1)
                                    .and_then(|a| a.as_expression())
                                    .map_or_else(
                                        || "undefined".to_owned(),
                                        |e| slice(source, e.span()).to_owned(),
                                    );
                                out_lines.push(format!("return {val};"));
                                return Some(());
                            } else if let Some(lbl2) = match_ctx_next(rest, ctx_name) {
                                advance_to = Some(lbl2);
                                found_end = true;
                                break;
                            } else if matches!(rest, Statement::BreakStatement(_)) {
                                found_end = true;
                                break;
                            } else {
                                out_lines.push(rest_raw.to_owned());
                            }
                        }
                        if !found_end {
                            return None;
                        }
                        break;
                    }
                }
                out_lines.push(format!("await {await_src};"));
                break;
            }
            if let Some(lbl) = match_ctx_next(stmt, ctx_name) {
                advance_to = Some(lbl);
                continue;
            }
            if matches!(stmt, Statement::BreakStatement(_)) {
                break;
            }
            let raw = slice(source, stmt.span());
            if raw.contains(&next_pat) || raw.contains(&sent_pat) {
                return None;
            }
            out_lines.push(raw.to_owned());
        }

        match advance_to {
            Some(next) => cur = next,
            None => return Some(()),
        }
    }
}

fn match_ctx_finish_return(stmt: &Statement<'_>, ctx_name: &str) -> Option<usize> {
    let Statement::ReturnStatement(ret) = stmt else {
        return None;
    };
    let Expression::CallExpression(call) = strip_parens(ret.argument.as_ref()?) else {
        return None;
    };
    let Expression::StaticMemberExpression(m) = strip_parens(&call.callee) else {
        return None;
    };
    if matches!(strip_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == ctx_name)
        && m.property.name.as_str() == "finish"
        && let Some(Expression::NumericLiteral(n)) = call
            .arguments
            .first()
            .and_then(|a| a.as_expression())
            .map(strip_parens)
    {
        return Some(n.value as usize);
    }
    None
}

fn match_ctx_next(stmt: &Statement<'_>, ctx_name: &str) -> Option<usize> {
    let Statement::ExpressionStatement(es) = stmt else {
        return None;
    };
    let Expression::AssignmentExpression(assign) = strip_parens(&es.expression) else {
        return None;
    };
    let AssignmentTarget::StaticMemberExpression(m) = &assign.left else {
        return None;
    };
    if matches!(strip_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == ctx_name)
        && m.property.name.as_str() == "next"
        && let Expression::NumericLiteral(n) = strip_parens(&assign.right)
    {
        return Some(n.value as usize);
    }
    None
}
