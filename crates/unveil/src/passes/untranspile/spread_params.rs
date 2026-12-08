//! Reverses Babel/TS spread objects/arrays, template `.concat(...)`, and
//! default/rest parameter prologues.

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_span::{GetSpan, Span};

use crate::edits::Edit;
use crate::transform::Stats;
use crate::util::{full_line, slice, strip_parens};
use prism::SyntaxUnit;

pub fn run(unit: &SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    let mut visitor = SpreadParamsVisitor {
        source: unit.source,
        edits,
        stats,
    };
    visitor.visit_program(unit.program);
}

struct SpreadParamsVisitor<'a, 'b> {
    source: &'a str,
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
}

impl<'a> Visit<'a> for SpreadParamsVisitor<'_, '_> {
    fn visit_function(&mut self, func: &Function<'a>, flags: oxc_syntax::scope::ScopeFlags) {
        self.try_restore_function_params(func);
        walk::walk_function(self, func, flags);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if let Some(replacement) = self.try_rewrite_call(call) {
            self.edits
                .push(Edit::new(call.span.start, call.span.end, replacement));
            self.stats.constants += 1;
            return;
        }
        walk::walk_call_expression(self, call);
    }
}

impl SpreadParamsVisitor<'_, '_> {
    fn try_rewrite_call(&self, call: &CallExpression<'_>) -> Option<String> {
        // 1. `Object.assign({}, a, b)` / `_extends({}, a, b)` / `__assign({}, a, b)` -> `{ ...a, ...b }`
        let is_assign_helper = match strip_parens(&call.callee) {
            Expression::Identifier(id) => matches!(id.name.as_str(), "_extends" | "__assign"),
            Expression::StaticMemberExpression(m) => {
                matches!(strip_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == "Object")
                    && m.property.name.as_str() == "assign"
            }
            _ => false,
        };
        if is_assign_helper
            && call.arguments.len() >= 2
            && let Some(Expression::ObjectExpression(first)) =
                call.arguments[0].as_expression().map(strip_parens)
            && first.properties.is_empty()
        {
            let mut parts = Vec::new();
            let mut ok = true;
            for arg in &call.arguments[1..] {
                let Some(expr) = arg.as_expression() else {
                    ok = false;
                    break;
                };
                match strip_parens(expr) {
                    Expression::ObjectExpression(obj) => {
                        let inner = slice(
                            self.source,
                            Span::new(obj.span.start + 1, obj.span.end.saturating_sub(1)),
                        )
                        .trim();
                        if !inner.is_empty() {
                            parts.push(inner.to_owned());
                        }
                    }
                    _ => parts.push(format!("...{}", slice(self.source, expr.span()))),
                }
            }
            if ok && !parts.is_empty() {
                return Some(format!("({{ {} }})", parts.join(", ")));
            }
        }

        // 2. `[].concat(a, b)` when args are arrays or `_toConsumableArray(...)`
        if let Expression::StaticMemberExpression(m) = strip_parens(&call.callee)
            && m.property.name.as_str() == "concat"
            && !call.arguments.is_empty()
        {
            if let Expression::ArrayExpression(recv) = strip_parens(&m.object)
                && recv.elements.is_empty()
            {
                let mut parts = Vec::new();
                let mut saw_spread_evidence = false;
                for arg in &call.arguments {
                    let expr = arg.as_expression()?;
                    if let Expression::CallExpression(inner) = strip_parens(expr)
                        && matches!(strip_parens(&inner.callee), Expression::Identifier(id) if id.name.as_str().contains("toConsumableArray"))
                        && inner.arguments.len() == 1
                        && let Some(inner_arg) = inner.arguments[0].as_expression()
                    {
                        saw_spread_evidence = true;
                        parts.push(format!("...{}", slice(self.source, inner_arg.span())));
                    } else if let Expression::ArrayExpression(arr) = strip_parens(expr) {
                        saw_spread_evidence = true;
                        let inner = slice(
                            self.source,
                            Span::new(arr.span.start + 1, arr.span.end.saturating_sub(1)),
                        )
                        .trim();
                        if !inner.is_empty() {
                            parts.push(inner.to_owned());
                        }
                    } else {
                        parts.push(format!("...{}", slice(self.source, expr.span())));
                    }
                }
                if saw_spread_evidence {
                    return Some(format!("[{}]", parts.join(", ")));
                }
            }

            // 3. Babel `"a".concat(x, "b")` -> `` `a${x}b` ``
            if !call.arguments.is_empty()
                && let Expression::StringLiteral(head) = strip_parens(&m.object)
                && let Some(head_str) = head.value.as_str()
            {
                let mut tpl = String::from("`");
                push_template_text(&mut tpl, head_str);
                for arg in &call.arguments {
                    let expr = arg.as_expression()?;
                    if let Expression::StringLiteral(lit) = strip_parens(expr)
                        && let Some(s) = lit.value.as_str()
                    {
                        push_template_text(&mut tpl, s);
                    } else {
                        tpl.push_str("${");
                        tpl.push_str(slice(self.source, expr.span()));
                        tpl.push('}');
                    }
                }
                tpl.push('`');
                return Some(tpl);
            }
        }

        None
    }

    fn try_restore_function_params(&mut self, func: &Function<'_>) {
        let Some(body) = &func.body else {
            return;
        };
        if body.statements.is_empty() || func.params.rest.is_some() {
            return;
        }
        // Scan leading `var x = arguments.length > I && arguments[I] !== undefined ? arguments[I] : DEF;`
        // or TS `if (p === void 0) { p = DEF; }`, or Babel rest loop `for (var _len = arguments.length, ...)`
        let mut cursor = 0usize;
        let mut rest_param: Option<(usize, String)> = None;
        let mut drop_stmts: Vec<Span> = Vec::new();
        let mut param_defaults: Vec<(usize, String)> = Vec::new();

        // Check existing param names for TS `if (p === void 0) { p = def; }`
        let param_names: Vec<Option<String>> = func
            .params
            .items
            .iter()
            .map(|p| match &p.pattern {
                BindingPattern::BindingIdentifier(id) => Some(id.name.as_str().to_owned()),
                _ => None,
            })
            .collect();

        while cursor < body.statements.len() {
            let stmt = &body.statements[cursor];
            if let Some((idx, name, def_src)) = match_babel_default_param(stmt, self.source)
                && (idx < param_names.len() || idx == param_names.len() + param_defaults.len())
            {
                param_defaults.push((idx, format!("{name} = {def_src}")));
                drop_stmts.push(stmt.span());
                cursor += 1;
                continue;
            }
            if let Some((param_name, def_src)) = match_ts_default_param(stmt, self.source)
                && let Some(pidx) = param_names
                    .iter()
                    .position(|n| n.as_deref() == Some(param_name.as_str()))
                && func.params.items[pidx].initializer.is_none()
            {
                param_defaults.push((pidx, format!("{param_name} = {def_src}")));
                drop_stmts.push(stmt.span());
                cursor += 1;
                continue;
            }
            if let Some((start_idx, rest_name)) = match_babel_rest_for_loop(stmt) {
                rest_param = Some((start_idx, rest_name));
                drop_stmts.push(stmt.span());
                cursor += 1;
                continue;
            }
            if let Some((consumed, start_idx, rest_name)) =
                match_split_babel_rest_for_loop(&body.statements[cursor..])
            {
                rest_param = Some((start_idx, rest_name));
                for k in 0..consumed {
                    drop_stmts.push(body.statements[cursor + k].span());
                }
                cursor += consumed;
                continue;
            }
            break;
        }

        if drop_stmts.is_empty() {
            return;
        }

        // Rebuild formal parameter list inside `func.params.span`.
        let mut new_params: Vec<String> = func
            .params
            .items
            .iter()
            .enumerate()
            .map(|(i, p)| {
                param_defaults
                    .iter()
                    .find(|(idx, _)| *idx == i)
                    .map_or_else(|| slice(self.source, p.span).to_owned(), |(_, s)| s.clone())
            })
            .collect();
        for (idx, decl) in &param_defaults {
            if *idx >= func.params.items.len() {
                new_params.push(decl.clone());
            }
        }
        if let Some((_start_idx, rest_name)) = rest_param {
            new_params.push(format!("...{rest_name}"));
        }
        let params_text = format!("({})", new_params.join(", "));
        self.edits.push(Edit::new(
            func.params.span.start,
            func.params.span.end,
            params_text,
        ));
        for sp in drop_stmts {
            let full = full_line(self.source, sp);
            self.edits.push(Edit::new(full.start, full.end, ""));
        }
        self.stats.constants += 1;
    }
}

fn push_template_text(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '`' => out.push_str("\\`"),
            '\\' => out.push_str("\\\\"),
            '$' => out.push_str("\\$"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
}

fn match_babel_default_param(
    stmt: &Statement<'_>,
    source: &str,
) -> Option<(usize, String, String)> {
    let Statement::VariableDeclaration(decl) = stmt else {
        return None;
    };
    if decl.declarations.len() != 1 {
        return None;
    }
    let d = &decl.declarations[0];
    let BindingPattern::BindingIdentifier(id) = &d.id else {
        return None;
    };
    let Expression::ConditionalExpression(cond) = strip_parens(d.init.as_ref()?) else {
        return None;
    };
    let Expression::LogicalExpression(log) = strip_parens(&cond.test) else {
        return None;
    };
    if log.operator != oxc_syntax::operator::LogicalOperator::And {
        return None;
    }
    // `arguments.length > I`
    let Expression::BinaryExpression(len_cmp) = strip_parens(&log.left) else {
        return None;
    };
    if len_cmp.operator != oxc_syntax::operator::BinaryOperator::GreaterThan {
        return None;
    }
    let Expression::NumericLiteral(idx_lit) = strip_parens(&len_cmp.right) else {
        return None;
    };
    let idx = idx_lit.value as usize;
    let Expression::StaticMemberExpression(len_mem) = strip_parens(&len_cmp.left) else {
        return None;
    };
    if !matches!(strip_parens(&len_mem.object), Expression::Identifier(a) if a.name.as_str() == "arguments")
        || len_mem.property.name.as_str() != "length"
    {
        return None;
    }
    // `arguments[I] !== undefined`
    let Expression::BinaryExpression(undef_cmp) = strip_parens(&log.right) else {
        return None;
    };
    if undef_cmp.operator != oxc_syntax::operator::BinaryOperator::StrictInequality {
        return None;
    }
    if !crate::passes::untranspile::optional_chaining::is_undefined_lit(&undef_cmp.right) {
        return None;
    }
    let Expression::ComputedMemberExpression(cons_mem) = strip_parens(&cond.consequent) else {
        return None;
    };
    if !matches!(strip_parens(&cons_mem.object), Expression::Identifier(a) if a.name.as_str() == "arguments")
    {
        return None;
    }
    Some((
        idx,
        id.name.as_str().to_owned(),
        slice(source, cond.alternate.span()).to_owned(),
    ))
}

fn match_ts_default_param(stmt: &Statement<'_>, source: &str) -> Option<(String, String)> {
    let Statement::IfStatement(ifs) = stmt else {
        return None;
    };
    if ifs.alternate.is_some() {
        return None;
    }
    let Expression::BinaryExpression(bin) = strip_parens(&ifs.test) else {
        return None;
    };
    if bin.operator != oxc_syntax::operator::BinaryOperator::StrictEquality
        || !crate::passes::untranspile::optional_chaining::is_undefined_lit(&bin.right)
    {
        return None;
    }
    let Expression::Identifier(p) = strip_parens(&bin.left) else {
        return None;
    };
    let inner_stmt = match &ifs.consequent {
        Statement::BlockStatement(b) if b.body.len() == 1 => &b.body[0],
        other => other,
    };
    let Statement::ExpressionStatement(es) = inner_stmt else {
        return None;
    };
    let Expression::AssignmentExpression(assign) = strip_parens(&es.expression) else {
        return None;
    };
    if assign.operator == AssignmentOperator::Assign
        && let AssignmentTarget::AssignmentTargetIdentifier(lhs) = &assign.left
        && lhs.name.as_str() == p.name.as_str()
    {
        return Some((
            p.name.as_str().to_owned(),
            slice(source, assign.right.span()).to_owned(),
        ));
    }
    None
}

fn match_babel_rest_for_loop(stmt: &Statement<'_>) -> Option<(usize, String)> {
    let Statement::ForStatement(for_stmt) = stmt else {
        return None;
    };
    let Some(ForStatementInit::VariableDeclaration(decl)) = &for_stmt.init else {
        return None;
    };
    if decl.declarations.len() < 3 {
        return None;
    }
    let mut is_len = false;
    let mut arr_name: Option<String> = None;
    let mut start_idx: Option<usize> = None;
    for d in &decl.declarations {
        if let BindingPattern::BindingIdentifier(id) = &d.id
            && let Some(init) = &d.init
        {
            if let Expression::StaticMemberExpression(m) = strip_parens(init)
                && matches!(strip_parens(&m.object), Expression::Identifier(a) if a.name.as_str() == "arguments")
                && m.property.name.as_str() == "length"
            {
                is_len = true;
            } else if let Expression::NewExpression(ne) = strip_parens(init)
                && matches!(strip_parens(&ne.callee), Expression::Identifier(a) if a.name.as_str() == "Array")
            {
                arr_name = Some(id.name.as_str().to_owned());
            } else if let Expression::NumericLiteral(n) = strip_parens(init)
                && id.name.as_str().contains("key")
            {
                start_idx = Some(n.value as usize);
            }
        }
    }
    if is_len
        && let (Some(rest), Some(idx)) = (arr_name, start_idx)
        && let Statement::BlockStatement(b) = &for_stmt.body
        && b.body.len() == 1
    {
        return Some((idx, rest));
    }
    None
}

/// Matches deminified Babel rest loop where `deminify` split the `for` var-init
/// into leading `var _len; var rest; var _key;` declarations before
/// `for (_len = arguments.length, rest = new Array(...), _key = I; ...; _key++)`.
fn match_split_babel_rest_for_loop(stmts: &[Statement<'_>]) -> Option<(usize, usize, String)> {
    let mut i = 0usize;
    let mut hoisted_vars: Vec<&str> = Vec::new();
    while i < stmts.len() && i < 4 {
        let Statement::VariableDeclaration(decl) = &stmts[i] else {
            break;
        };
        if decl.declarations.len() != 1 || decl.declarations[0].init.is_some() {
            break;
        }
        let BindingPattern::BindingIdentifier(id) = &decl.declarations[0].id else {
            break;
        };
        hoisted_vars.push(id.name.as_str());
        i += 1;
    }
    if hoisted_vars.len() < 3 || i >= stmts.len() {
        return None;
    }
    let Statement::ForStatement(for_stmt) = &stmts[i] else {
        return None;
    };
    let Some(ForStatementInit::SequenceExpression(seq)) = &for_stmt.init else {
        return None;
    };
    if seq.expressions.len() < 3 {
        return None;
    }
    let mut is_len = false;
    let mut arr_name: Option<String> = None;
    let mut start_idx: Option<usize> = None;
    for expr in &seq.expressions {
        let Expression::AssignmentExpression(assign) = strip_parens(expr) else {
            continue;
        };
        let AssignmentTarget::AssignmentTargetIdentifier(id) = &assign.left else {
            continue;
        };
        if !hoisted_vars.contains(&id.name.as_str()) {
            continue;
        }
        if let Expression::StaticMemberExpression(m) = strip_parens(&assign.right)
            && matches!(strip_parens(&m.object), Expression::Identifier(a) if a.name.as_str() == "arguments")
            && m.property.name.as_str() == "length"
        {
            is_len = true;
        } else if let Expression::NewExpression(ne) = strip_parens(&assign.right)
            && matches!(strip_parens(&ne.callee), Expression::Identifier(a) if a.name.as_str() == "Array")
        {
            arr_name = Some(id.name.as_str().to_owned());
        } else if let Expression::NumericLiteral(n) = strip_parens(&assign.right)
            && id.name.as_str().contains("key")
        {
            start_idx = Some(n.value as usize);
        }
    }
    if is_len
        && let (Some(rest), Some(idx)) = (arr_name, start_idx)
        && let Statement::BlockStatement(b) = &for_stmt.body
        && b.body.len() == 1
    {
        return Some((i + 1, idx, rest));
    }
    None
}
