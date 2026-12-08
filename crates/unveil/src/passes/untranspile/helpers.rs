//! Prunes compiler runtime helper scaffolds left dead after
//! `passes/untranspile/` lifts `async`/`await`, classes, or spread/rest.

use std::collections::{BTreeMap, BTreeSet};

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::SymbolId;
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::LogicalOperator;

use crate::edits::{Edit, EditReason};
use crate::transform::Stats;
use crate::util::{full_line, strip_parens};
use prism::SyntaxUnit;

const COMPILER_HELPER_NAMES: &[&str] = &[
    // Async / generator
    "__awaiter",
    "__generator",
    "_asyncToGenerator",
    "asyncGeneratorStep",
    // Class / inheritance
    "__extends",
    "_inherits",
    "_inheritsLoose",
    "_classCallCheck",
    "_createClass",
    "_defineProperties",
    "_possibleConstructorReturn",
    "_assertThisInitialized",
    "_getPrototypeOf",
    "_setPrototypeOf",
    "_createSuper",
    "_isNativeReflectConstruct",
    // Spread / rest
    "_extends",
    "_toConsumableArray",
    "_arrayWithoutHoles",
    "_iterableToArray",
    "_unsupportedIterableToArray",
    "_nonIterableSpread",
    "_arrayLikeToArray",
];

fn is_compiler_helper_name(name: &str) -> bool {
    COMPILER_HELPER_NAMES.contains(&name)
}

/// Removes unreferenced compiler helper definitions (`__awaiter`, `__generator`,
/// `_asyncToGenerator`, `__extends`, `_inherits`, `_createClass`, etc.) when no
/// live code or exported binding references them.
pub fn prune_dead_helpers(unit: &SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    if crate::util::observes_bindings(unit.semantic) {
        return;
    }

    let mut collector = HelperCollector {
        candidates: BTreeMap::new(),
        fn_decls: Vec::new(),
        var_decls: Vec::new(),
    };
    collector.visit_program(unit.program);

    if collector.candidates.is_empty() {
        return;
    }

    let live_helpers = compute_live_helpers(unit, &collector.candidates);

    for (sym, stmt_span) in collector.fn_decls {
        if !live_helpers.contains(&sym) {
            let full = full_line(unit.source, stmt_span);
            edits
                .push(Edit::new(full.start, full.end, "").with_reason(EditReason::UnreachableDead));
            stats.dead += 1;
        }
    }

    for group in collector.var_decls {
        let mut dead_indices = Vec::new();
        let mut first_live = None;
        for (idx, (_, sym_opt)) in group.declarators.iter().enumerate() {
            let is_dead = sym_opt.is_some_and(|sym| !live_helpers.contains(&sym));
            if is_dead {
                dead_indices.push(idx);
            } else if first_live.is_none() {
                first_live = Some(idx);
            }
        }
        if dead_indices.is_empty() {
            continue;
        }
        let Some(first_live) = first_live else {
            let full = full_line(unit.source, group.stmt_span);
            edits
                .push(Edit::new(full.start, full.end, "").with_reason(EditReason::UnreachableDead));
            stats.dead += dead_indices.len();
            continue;
        };
        for &idx in &dead_indices {
            let cut = if idx < first_live {
                Span::new(
                    group.declarators[idx].0.start,
                    group.declarators[idx + 1].0.start,
                )
            } else {
                Span::new(
                    group.declarators[idx - 1].0.end,
                    group.declarators[idx].0.end,
                )
            };
            edits.push(Edit::new(cut.start, cut.end, "").with_reason(EditReason::UnreachableDead));
        }
        stats.dead += dead_indices.len();
    }
}

struct VarDeclGroup {
    stmt_span: Span,
    declarators: Vec<(Span, Option<SymbolId>)>,
}

struct HelperCollector {
    candidates: BTreeMap<SymbolId, Span>,
    fn_decls: Vec<(SymbolId, Span)>,
    var_decls: Vec<VarDeclGroup>,
}

impl HelperCollector {
    fn scan_statements(&mut self, statements: &[Statement<'_>]) {
        for stmt in statements {
            match stmt {
                Statement::FunctionDeclaration(func) => {
                    if let Some(id) = &func.id
                        && is_compiler_helper_name(id.name.as_str())
                        && let Some(sym) = id.symbol_id.get()
                    {
                        self.candidates.entry(sym).or_insert(stmt.span());
                        self.fn_decls.push((sym, stmt.span()));
                    }
                }
                Statement::VariableDeclaration(decl) => {
                    let mut group_decls = Vec::with_capacity(decl.declarations.len());
                    let mut has_candidate = false;
                    for declarator in &decl.declarations {
                        let cand = match (&declarator.id, &declarator.init) {
                            (BindingPattern::BindingIdentifier(id), Some(init))
                                if is_compiler_helper_name(id.name.as_str())
                                    && is_compiler_helper_init(init, id.name.as_str()) =>
                            {
                                id.symbol_id.get().inspect(|&sym| {
                                    self.candidates.entry(sym).or_insert(declarator.span);
                                    has_candidate = true;
                                })
                            }
                            _ => None,
                        };
                        group_decls.push((declarator.span, cand));
                    }
                    if has_candidate {
                        self.var_decls.push(VarDeclGroup {
                            stmt_span: stmt.span(),
                            declarators: group_decls,
                        });
                    }
                }
                _ => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for HelperCollector {
    fn visit_program(&mut self, program: &Program<'ast>) {
        self.scan_statements(&program.body);
        walk::walk_program(self, program);
    }

    fn visit_function_body(&mut self, body: &FunctionBody<'ast>) {
        self.scan_statements(&body.statements);
        walk::walk_function_body(self, body);
    }

    fn visit_export_named_declaration(&mut self, _: &ExportNamedDeclaration<'ast>) {}

    fn visit_export_default_declaration(&mut self, _: &ExportDefaultDeclaration<'ast>) {}
}

fn is_compiler_helper_init(expr: &Expression<'_>, helper_name: &str) -> bool {
    match strip_parens(expr) {
        Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_) => true,
        Expression::CallExpression(call) => {
            call.arguments.is_empty()
                && matches!(
                    strip_parens(&call.callee),
                    Expression::FunctionExpression(_)
                )
        }
        Expression::LogicalExpression(logical) if logical.operator == LogicalOperator::Or => {
            is_ts_this_helper_guard(&logical.left, helper_name)
                && is_compiler_helper_init(&logical.right, helper_name)
        }
        _ => false,
    }
}

fn is_ts_this_helper_guard(expr: &Expression<'_>, helper_name: &str) -> bool {
    let Expression::LogicalExpression(logical) = strip_parens(expr) else {
        return false;
    };
    if logical.operator != LogicalOperator::And {
        return false;
    }
    if !matches!(strip_parens(&logical.left), Expression::ThisExpression(_)) {
        return false;
    }
    let Expression::StaticMemberExpression(member) = strip_parens(&logical.right) else {
        return false;
    };
    matches!(strip_parens(&member.object), Expression::ThisExpression(_))
        && member.property.name.as_str() == helper_name
}

fn compute_live_helpers(
    unit: &SyntaxUnit<'_, '_>,
    candidates: &BTreeMap<SymbolId, Span>,
) -> BTreeSet<SymbolId> {
    let mut live = BTreeSet::new();
    let mut changed = true;
    let scoping = unit.semantic.scoping();
    let nodes = unit.semantic.nodes();

    while changed {
        changed = false;
        for (&sym, &decl_span) in candidates {
            if live.contains(&sym) {
                continue;
            }
            let is_live = scoping.get_resolved_references(sym).any(|r| {
                let nsp = nodes.get_node(r.node_id()).kind().span();
                // Any reassignment outside the helper's own declaration body could change observable state.
                let outside_decl = nsp.start < decl_span.start || nsp.end > decl_span.end;
                if r.is_write() && outside_decl {
                    return true;
                }
                let enclosing = candidates
                    .iter()
                    .find(|(_, cspan)| nsp.start >= cspan.start && nsp.end <= cspan.end)
                    .map(|(&csym, _)| csym);
                match enclosing {
                    None => true,
                    Some(caller) => caller != sym && live.contains(&caller),
                }
            });
            if is_live {
                live.insert(sym);
                changed = true;
            }
        }
    }

    live
}
