//! Deterministic inspection artifacts for recovered modules.
//!
//! The recovered code is the source of truth. These artifacts are an index over
//! it: function symbols with spans and parameters, a same-module call graph, and
//! the decoded string table. They exist so a human or an agent can navigate a
//! large recovered module without re-parsing it or guessing which one-letter
//! helper is which.
//!
//! Nothing here evaluates code. Every identifier is resolved by the same
//! structural rule the source uses: a call edge points at a symbol only when
//! the module declares exactly one function with that name.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_span::Span;
use oxc_syntax::scope::ScopeFlags;
use serde::Serialize;

/// Schema version for all inspection artifacts.
const SCHEMA: u32 = 1;

/// One function symbol and its evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Symbol {
    /// Stable within one run: `<module path>#<ordinal>`.
    pub id: String,
    pub module: String,
    pub name: String,
    pub kind: String,
    pub start: u32,
    pub end: u32,
    /// Enclosing function or module symbol.
    pub parent: Option<String>,
    pub params: Vec<String>,
    /// Callee labels used inside this function, deduplicated and sorted.
    pub calls: Vec<String>,
}

/// A node in the symbol index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Symbols {
    pub schema: u32,
    pub items: Vec<Symbol>,
}

/// A call-graph node. Mirrors the symbol without its parameter list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CallNode {
    pub id: String,
    pub module: String,
    pub name: String,
    pub kind: String,
}

/// A call-graph edge. `to` is `null` when the callee is external, computed, or
/// ambiguous within the module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CallEdge {
    pub from: String,
    pub to: Option<String>,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CallGraph {
    pub schema: u32,
    pub nodes: Vec<CallNode>,
    pub edges: Vec<CallEdge>,
}

/// One decoded string literal and where it occurs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StringItem {
    pub value: String,
    pub module: String,
    /// Symbol that contains the literal, or the module root.
    pub symbol: String,
    pub start: u32,
    pub end: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StringTable {
    pub schema: u32,
    pub items: Vec<StringItem>,
}

/// Accumulates per-module inspections before they are merged into artifacts.
#[derive(Debug, Default)]
pub struct Inspection {
    symbols: Vec<Symbol>,
    strings: Vec<StringItem>,
}

impl Inspection {
    /// Inspects one recovered module. The module path is used verbatim in ids,
    /// so it must already be relative and canonical.
    #[must_use]
    pub fn analyze(module: &str, code: &str) -> Self {
        let analyzed = prism::analyze_file(Path::new("module.js"), code, |unit| {
            let mut collector = Collector::new(module, code.len() as u32);
            collector.visit_program(unit.program);
            collector.finish()
        });
        analyzed.value
    }

    /// Appends another module's inspection.
    pub fn merge(&mut self, other: Self) {
        self.symbols.extend(other.symbols);
        self.strings.extend(other.strings);
    }

    /// Sorts and splits the accumulated data into the three public artifacts.
    #[must_use]
    pub fn into_parts(mut self) -> (Symbols, CallGraph, StringTable) {
        self.symbols.sort_by(|left, right| {
            left.module
                .cmp(&right.module)
                .then_with(|| left.start.cmp(&right.start))
                .then_with(|| left.id.cmp(&right.id))
        });
        self.strings.sort_by(|left, right| {
            left.module
                .cmp(&right.module)
                .then_with(|| left.start.cmp(&right.start))
                .then_with(|| left.symbol.cmp(&right.symbol))
        });

        // A call edge is only meaningful inside the caller's module. Bundles
        // reuse helper names in every module, so a global name index would
        // treat two unrelated `helper` declarations as ambiguous.
        let mut by_name: BTreeMap<(&str, &str), Vec<&Symbol>> = BTreeMap::new();
        for symbol in &self.symbols {
            if symbol.kind == "module" {
                continue;
            }
            by_name
                .entry((symbol.module.as_str(), symbol.name.as_str()))
                .or_default()
                .push(symbol);
        }
        let mut edges = Vec::new();
        for symbol in &self.symbols {
            for name in &symbol.calls {
                let candidates = by_name
                    .get(&(symbol.module.as_str(), name.as_str()))
                    .map_or(&[][..], Vec::as_slice);
                let to = match candidates {
                    [target] => Some(target.id.clone()),
                    _ => None,
                };
                edges.push(CallEdge {
                    from: symbol.id.clone(),
                    to,
                    name: name.clone(),
                });
            }
        }
        edges.sort_by(|left, right| {
            left.from
                .cmp(&right.from)
                .then_with(|| left.name.cmp(&right.name))
                .then_with(|| left.to.cmp(&right.to))
        });
        edges.dedup();

        let nodes = self
            .symbols
            .iter()
            .map(|symbol| CallNode {
                id: symbol.id.clone(),
                module: symbol.module.clone(),
                name: symbol.name.clone(),
                kind: symbol.kind.clone(),
            })
            .collect();
        (
            Symbols {
                schema: SCHEMA,
                items: self.symbols,
            },
            CallGraph {
                schema: SCHEMA,
                nodes,
                edges,
            },
            StringTable {
                schema: SCHEMA,
                items: self.strings,
            },
        )
    }
}

struct Collector<'a> {
    module: &'a str,
    next: u32,
    stack: Vec<String>,
    symbols: Vec<Symbol>,
    calls: BTreeMap<String, BTreeSet<String>>,
    strings: Vec<StringItem>,
}

impl<'a> Collector<'a> {
    fn new(module: &'a str, code_len: u32) -> Self {
        let id = format!("{module}#0000");
        let root = Symbol {
            id: id.clone(),
            module: module.to_owned(),
            name: "<module>".to_owned(),
            kind: "module".to_owned(),
            start: 0,
            end: code_len,
            parent: None,
            params: Vec::new(),
            calls: Vec::new(),
        };
        Self {
            module,
            next: 1,
            stack: vec![id],
            symbols: vec![root],
            calls: BTreeMap::new(),
            strings: Vec::new(),
        }
    }

    fn enter(&mut self, name: String, kind: &str, span: Span, params: Vec<String>) -> String {
        let id = format!("{}#{:04}", self.module, self.next);
        self.next += 1;
        let parent = self.stack.last().cloned();
        self.symbols.push(Symbol {
            id: id.clone(),
            module: self.module.to_owned(),
            name,
            kind: kind.to_owned(),
            start: span.start,
            end: span.end,
            parent,
            params,
            calls: Vec::new(),
        });
        self.stack.push(id.clone());
        id
    }

    fn leave(&mut self) {
        self.stack.pop();
    }

    fn record_call(&mut self, expression: &Expression<'_>) {
        let Some(name) = call_name(expression) else {
            return;
        };
        let Some(current) = self.stack.last() else {
            return;
        };
        self.calls.entry(current.clone()).or_default().insert(name);
    }

    fn finish(mut self) -> Inspection {
        for symbol in &mut self.symbols {
            if let Some(calls) = self.calls.remove(&symbol.id) {
                symbol.calls = calls.into_iter().collect();
            }
        }
        Inspection {
            symbols: self.symbols,
            strings: self.strings,
        }
    }
}

impl<'a> Visit<'a> for Collector<'a> {
    fn visit_function(&mut self, function: &Function<'a>, flags: ScopeFlags) {
        let name = function
            .id
            .as_ref()
            .map_or_else(|| "<anonymous>".to_owned(), |id| id.name.to_string());
        let kind = match function.r#type {
            FunctionType::FunctionDeclaration => "function",
            _ => "expression",
        };
        self.enter(name, kind, function.span, parameter_names(&function.params));
        walk::walk_function(self, function, flags);
        self.leave();
    }

    fn visit_arrow_function_expression(&mut self, function: &ArrowFunctionExpression<'a>) {
        self.enter(
            "<arrow>".to_owned(),
            "arrow",
            function.span,
            parameter_names(&function.params),
        );
        walk::walk_arrow_function_expression(self, function);
        self.leave();
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        self.record_call(&call.callee);
        walk::walk_call_expression(self, call);
    }

    fn visit_new_expression(&mut self, expression: &NewExpression<'a>) {
        self.record_call(&expression.callee);
        walk::walk_new_expression(self, expression);
    }

    fn visit_string_literal(&mut self, literal: &StringLiteral<'a>) {
        if let Some(value) = literal.value.as_str() {
            self.strings.push(StringItem {
                value: value.to_owned(),
                module: self.module.to_owned(),
                symbol: self.stack.last().cloned().unwrap_or_default(),
                start: literal.span.start,
                end: literal.span.end,
            });
        }
        walk::walk_string_literal(self, literal);
    }
}

fn parameter_names(params: &FormalParameters<'_>) -> Vec<String> {
    params
        .items
        .iter()
        .map(|parameter| match &parameter.pattern {
            BindingPattern::BindingIdentifier(identifier) => identifier.name.to_string(),
            _ => "<pattern>".to_owned(),
        })
        .collect()
}

/// Returns the callee label.
///
/// A bare identifier can resolve to a module-local declaration. A member call
/// (`obj.run()`) is labelled with a leading dot so it stays visible as evidence
/// but can never collide with a declared function of the same property name.
fn call_name(expression: &Expression<'_>) -> Option<String> {
    match expression {
        Expression::Identifier(identifier) => Some(identifier.name.to_string()),
        Expression::StaticMemberExpression(member) => Some(format!(".{}", member.property.name)),
        Expression::ComputedMemberExpression(member) => match &member.expression {
            Expression::StringLiteral(literal) => {
                literal.value.as_str().map(|name| format!(".{name}"))
            }
            _ => None,
        },
        Expression::ParenthesizedExpression(paren) => call_name(&paren.expression),
        Expression::TSAsExpression(ts) => call_name(&ts.expression),
        Expression::TSSatisfiesExpression(ts) => call_name(&ts.expression),
        Expression::TSNonNullExpression(ts) => call_name(&ts.expression),
        Expression::TSTypeAssertion(ts) => call_name(&ts.expression),
        _ => None,
    }
}
