//! Security-guard extraction and bypass auditing (postMessage origin, path, redirect, prototype).

use oxc_ast::ast::*;
use oxc_semantic::SymbolId;
use oxc_syntax::operator::{BinaryOperator, UnaryOperator};
use prism::ast_util::string_value;

use super::TaintAnalyzer;

#[derive(Debug, Clone, Copy)]
pub(super) enum GuardKind {
    Origin(SymbolId),
    PathStartsWith {
        sym: SymbolId,
        has_trailing_sep: bool,
    },
    RedirectStrict(SymbolId),
    RedirectSlashOnly(SymbolId),
    DomClobberSafe,
    ElectronUrlSafe,
    PrototypeKey,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct ExtractedGuard {
    pub(super) kind: GuardKind,
    pub(super) negated: bool,
}

pub(super) fn extract_guards(
    test: &Expression<'_>,
    analyzer: &TaintAnalyzer<'_, '_>,
) -> Vec<ExtractedGuard> {
    let mut out = Vec::new();
    collect_guards(test, analyzer, false, &mut out);

    // Upgrade `RedirectSlashOnly(s)` to `RedirectStrict(s)` when the same condition also blocks `//`.
    let has_double_slash_block = test_blocks_double_slash(test);
    if has_double_slash_block {
        for g in &mut out {
            if let GuardKind::RedirectSlashOnly(sym) = g.kind {
                g.kind = GuardKind::RedirectStrict(sym);
            }
        }
    }
    out
}

fn test_blocks_double_slash(expr: &Expression<'_>) -> bool {
    match expr {
        Expression::ParenthesizedExpression(p) => test_blocks_double_slash(&p.expression),
        Expression::LogicalExpression(l) => {
            test_blocks_double_slash(&l.left) || test_blocks_double_slash(&l.right)
        }
        Expression::UnaryExpression(u) if matches!(u.operator, UnaryOperator::LogicalNot) => {
            if let Expression::CallExpression(call) = &u.argument
                && let Expression::StaticMemberExpression(m) = &call.callee
                && m.property.name == "startsWith"
                && let Some(arg0) = call.arguments.first().and_then(Argument::as_expression)
                && string_value(arg0).is_some_and(|s| s == "//")
            {
                return true;
            }
            false
        }
        _ => false,
    }
}

fn collect_guards(
    expr: &Expression<'_>,
    analyzer: &TaintAnalyzer<'_, '_>,
    negated: bool,
    out: &mut Vec<ExtractedGuard>,
) {
    match expr {
        Expression::ParenthesizedExpression(p) => {
            collect_guards(&p.expression, analyzer, negated, out)
        }
        Expression::UnaryExpression(u) if matches!(u.operator, UnaryOperator::LogicalNot) => {
            collect_guards(&u.argument, analyzer, !negated, out);
            // `!(x instanceof HTMLElement)` -> DomClobberSafe
            if let Expression::BinaryExpression(b) = &u.argument
                && matches!(b.operator, BinaryOperator::Instanceof)
            {
                out.push(ExtractedGuard {
                    kind: GuardKind::DomClobberSafe,
                    negated,
                });
            }
        }
        Expression::LogicalExpression(l) => {
            collect_guards(&l.left, analyzer, negated, out);
            collect_guards(&l.right, analyzer, negated, out);
        }
        Expression::BinaryExpression(b) => {
            let is_eq = matches!(
                b.operator,
                BinaryOperator::StrictEquality | BinaryOperator::Equality
            );
            let is_neq = matches!(
                b.operator,
                BinaryOperator::StrictInequality | BinaryOperator::Inequality
            );
            if is_eq || is_neq {
                let effective_neg = if is_neq { !negated } else { negated };
                // Check for `"null"` origin comparison — NEVER treated as valid!
                let rhs_is_null_origin = string_value(&b.left).as_deref() == Some("null")
                    || string_value(&b.right).as_deref() == Some("null");

                if !rhs_is_null_origin
                    && let Some(sym) = match_origin_or_sender_member(&b.left, analyzer)
                        .or_else(|| match_origin_or_sender_member(&b.right, analyzer))
                {
                    out.push(ExtractedGuard {
                        kind: GuardKind::Origin(sym),
                        negated: effective_neg,
                    });
                }

                // `typeof window.X === "string"` / `"object"`
                if matches!(&b.left, Expression::UnaryExpression(u) if matches!(u.operator, UnaryOperator::Typeof))
                    || matches!(&b.right, Expression::UnaryExpression(u) if matches!(u.operator, UnaryOperator::Typeof))
                {
                    out.push(ExtractedGuard {
                        kind: GuardKind::DomClobberSafe,
                        negated: effective_neg,
                    });
                }

                // `url.protocol === "https:"`
                if let Some(canon) = analyzer
                    .bindings
                    .canonical_expr(&b.left)
                    .or_else(|| analyzer.bindings.canonical_expr(&b.right))
                    && canon.ends_with(".protocol")
                    && (string_value(&b.left).is_some_and(|s| s == "https:" || s == "http:")
                        || string_value(&b.right).is_some_and(|s| s == "https:" || s == "http:"))
                {
                    out.push(ExtractedGuard {
                        kind: GuardKind::ElectronUrlSafe,
                        negated: effective_neg,
                    });
                }

                if is_proto_key_literal(&b.left) || is_proto_key_literal(&b.right) {
                    out.push(ExtractedGuard {
                        kind: GuardKind::PrototypeKey,
                        negated: is_eq ^ negated,
                    });
                }
            } else if matches!(b.operator, BinaryOperator::Instanceof) {
                out.push(ExtractedGuard {
                    kind: GuardKind::DomClobberSafe,
                    negated,
                });
            }
        }
        Expression::CallExpression(call) => {
            if let Expression::StaticMemberExpression(member) = &call.callee {
                let prop = member.property.name.as_str();
                // ALLOWED.includes(event.origin) / ["https:"].includes(parsed.protocol)
                if matches!(prop, "includes" | "has")
                    && let Some(arg0) = call.arguments.first().and_then(Argument::as_expression)
                {
                    if let Some(sym) = match_origin_or_sender_member(arg0, analyzer) {
                        out.push(ExtractedGuard {
                            kind: GuardKind::Origin(sym),
                            negated,
                        });
                    }
                    if let Some(canon) = analyzer.bindings.canonical_expr(arg0)
                        && canon.ends_with(".protocol")
                    {
                        out.push(ExtractedGuard {
                            kind: GuardKind::ElectronUrlSafe,
                            negated,
                        });
                    }
                    if matches!(member.object, Expression::ArrayExpression(_)) {
                        out.push(ExtractedGuard {
                            kind: GuardKind::PrototypeKey,
                            negated: !negated,
                        });
                    }
                }
                // `/^https:\/\/trusted\.com$/.test(event.origin)`
                if prop == "test"
                    && let Expression::RegExpLiteral(re) = &member.object
                    && let Some(arg0) = call.arguments.first().and_then(Argument::as_expression)
                    && let Some(sym) = match_origin_or_sender_member(arg0, analyzer)
                    && is_strict_origin_regex(re.regex.pattern.text.as_str())
                {
                    out.push(ExtractedGuard {
                        kind: GuardKind::Origin(sym),
                        negated,
                    });
                }
                // startsWith checks (path traversal vs open redirect)
                if prop == "startsWith"
                    && let Expression::Identifier(id) = &member.object
                    && let Some(sym) = analyzer.resolve_ref_symbol(id)
                {
                    let arg0_lit = call
                        .arguments
                        .first()
                        .and_then(Argument::as_expression)
                        .and_then(string_value);
                    if arg0_lit.as_deref() == Some("/") {
                        out.push(ExtractedGuard {
                            kind: GuardKind::RedirectSlashOnly(sym),
                            negated,
                        });
                    } else {
                        let has_trailing = arg0_lit
                            .as_deref()
                            .is_some_and(|s| s.ends_with('/') || s.ends_with('\\'));
                        out.push(ExtractedGuard {
                            kind: GuardKind::PathStartsWith {
                                sym,
                                has_trailing_sep: has_trailing,
                            },
                            negated,
                        });
                    }
                }
            }
        }
        _ => {}
    }
}

fn match_origin_or_sender_member(
    expr: &Expression<'_>,
    analyzer: &TaintAnalyzer<'_, '_>,
) -> Option<SymbolId> {
    let Expression::StaticMemberExpression(m) = expr else {
        return None;
    };
    if !matches!(m.property.name.as_str(), "origin" | "id") {
        return None;
    }
    let Expression::Identifier(id) = &m.object else {
        return None;
    };
    analyzer.resolve_ref_symbol(id)
}

fn is_proto_key_literal(expr: &Expression<'_>) -> bool {
    string_value(expr)
        .is_some_and(|s| matches!(s.as_str(), "__proto__" | "constructor" | "prototype"))
}

pub(super) fn statement_always_exits(stmt: &Statement<'_>) -> bool {
    match stmt {
        Statement::ReturnStatement(_)
        | Statement::ThrowStatement(_)
        | Statement::ContinueStatement(_) => true,
        Statement::BlockStatement(b) => b.body.last().is_some_and(statement_always_exits),
        _ => false,
    }
}

pub(super) enum OriginGuardAudit {
    Strict,
    Bypassable(&'static str),
    Missing,
}

pub(super) fn audit_postmessage_origin_guard(
    cb: &Expression<'_>,
    analyzer: &TaintAnalyzer<'_, '_>,
) -> OriginGuardAudit {
    let stmts = match cb {
        Expression::ArrowFunctionExpression(a) => match &a.body {
            ArrowFunctionBody::FunctionBody(body) => &body.statements,
            _ => return OriginGuardAudit::Missing,
        },
        Expression::FunctionExpression(f) => {
            let Some(b) = &f.body else {
                return OriginGuardAudit::Missing;
            };
            &b.statements
        }
        _ => return OriginGuardAudit::Missing,
    };

    for stmt in stmts {
        if let Statement::IfStatement(if_stmt) = stmt {
            if let Some(reason) = detect_bypassable_origin_expr(&if_stmt.test, analyzer) {
                return OriginGuardAudit::Bypassable(reason);
            }
            let guards = extract_guards(&if_stmt.test, analyzer);
            if guards
                .iter()
                .any(|g| matches!(g.kind, GuardKind::Origin(_)))
            {
                return OriginGuardAudit::Strict;
            }
        }
    }
    OriginGuardAudit::Missing
}

fn detect_bypassable_origin_expr(
    expr: &Expression<'_>,
    analyzer: &TaintAnalyzer<'_, '_>,
) -> Option<&'static str> {
    match expr {
        Expression::ParenthesizedExpression(p) => {
            detect_bypassable_origin_expr(&p.expression, analyzer)
        }
        Expression::UnaryExpression(u) => detect_bypassable_origin_expr(&u.argument, analyzer),
        Expression::LogicalExpression(l) => detect_bypassable_origin_expr(&l.left, analyzer)
            .or_else(|| detect_bypassable_origin_expr(&l.right, analyzer)),
        Expression::BinaryExpression(b) => {
            let is_origin = analyzer
                .bindings
                .canonical_expr(&b.left)
                .is_some_and(|c| c.ends_with(".origin"))
                || analyzer
                    .bindings
                    .canonical_expr(&b.right)
                    .is_some_and(|c| c.ends_with(".origin"));
            if is_origin
                && (string_value(&b.left).as_deref() == Some("null")
                    || string_value(&b.right).as_deref() == Some("null"))
            {
                return Some(
                    "comparing `event.origin` to `\"null\"` is bypassable from sandboxed iframes",
                );
            }
            None
        }
        Expression::CallExpression(call) => {
            let Expression::StaticMemberExpression(member) = &call.callee else {
                return None;
            };
            let prop = member.property.name.as_str();
            let receiver_canon = analyzer
                .bindings
                .canonical_expr(&member.object)
                .unwrap_or_default();
            if receiver_canon.ends_with(".origin") {
                return match prop {
                    "startsWith" => Some(
                        "`event.origin.startsWith(...)` allows subdomain/prefix spoofing (e.g. `https://trusted.com.evil.com`)",
                    ),
                    "endsWith" => Some(
                        "`event.origin.endsWith(...)` allows suffix spoofing (e.g. `https://eviltrusted.com`)",
                    ),
                    "includes" | "indexOf" => {
                        Some("`event.origin.includes/indexOf(...)` allows substring spoofing")
                    }
                    "match" => {
                        if let Some(Expression::RegExpLiteral(re)) =
                            call.arguments.first().and_then(Argument::as_expression)
                            && !is_strict_origin_regex(re.regex.pattern.text.as_str())
                        {
                            return Some(
                                "regex origin check lacks strict `^...$` anchors or contains unescaped `.` / `.*`",
                            );
                        }
                        None
                    }
                    _ => None,
                };
            }
            if prop == "test"
                && let Expression::RegExpLiteral(re) = &member.object
                && call
                    .arguments
                    .first()
                    .and_then(Argument::as_expression)
                    .and_then(|a| analyzer.bindings.canonical_expr(a))
                    .is_some_and(|c| c.ends_with(".origin"))
                && !is_strict_origin_regex(re.regex.pattern.text.as_str())
            {
                return Some(
                    "regex `.test(event.origin)` lacks strict `^...$` anchors or uses unescaped `.` / `.*`",
                );
            }
            None
        }
        _ => None,
    }
}

fn is_strict_origin_regex(pattern: &str) -> bool {
    if !pattern.starts_with('^') || !pattern.ends_with('$') || pattern.contains(".*") {
        return false;
    }
    let bytes = pattern.as_bytes();
    let mut in_class = false;
    let mut escaped = false;
    for &b in bytes {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' => escaped = true,
            b'[' => in_class = true,
            b']' => in_class = false,
            b'.' if !in_class => return false, // unescaped `.` wildcard outside char class
            _ => {}
        }
    }
    true
}
