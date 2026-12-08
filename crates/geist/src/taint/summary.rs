//! Cross-file exported parameter sink summaries and relative import collection.

use std::collections::{HashMap, HashSet};

use oxc_ast::ast::*;
use oxc_semantic::SymbolId;
use prism::SyntaxUnit;
use prism::ast_util::string_value;
use prism::bindings::ModuleBindings;

use crate::env::EnvDetection;
use crate::model::VulnClass;
use crate::pack::RulePackSet;

use super::{ExportedParamSink, TaintAnalyzer, TaintState};

pub(super) fn extract_exported_param_sinks(
    unit: &SyntaxUnit<'_, '_>,
    detected_env: &EnvDetection,
    bindings: &ModuleBindings,
    packs: &RulePackSet,
) -> Vec<ExportedParamSink> {
    let mut out = Vec::new();
    let exports = collect_exported_functions(&unit.program.body);
    for (fn_name, params, stmts) in exports {
        let param_count = params.items.len().min(4);
        for idx in 0..param_count {
            let mut sub = TaintAnalyzer::new(
                unit,
                bindings.clone(),
                detected_env,
                packs,
                HashSet::new(),
                HashMap::new(),
            );
            let Some(item) = params.items.get(idx) else {
                continue;
            };
            let loc = sub.location_of(item.span);
            let st = TaintState::from_source(
                format!("parameter #{idx} of `{fn_name}`"),
                sub.snippet_of(item.span),
                loc,
            );
            sub.bind_pattern(&item.pattern, &st, item.span);
            sub.visit_statements(stmts);
            for raw in sub.findings {
                // Prototype-pollution in standalone generic helpers is already handled directly.
                if raw.class == VulnClass::PrototypePollution {
                    continue;
                }
                out.push(ExportedParamSink {
                    fn_name: fn_name.clone(),
                    param_idx: idx,
                    class: raw.class,
                    env: raw.env,
                    message: raw.message,
                    location: raw.location,
                    snippet: raw.snippet,
                });
            }
        }
    }
    out
}

fn collect_exported_functions<'a>(
    stmts: &'a [Statement<'a>],
) -> Vec<(String, &'a FormalParameters<'a>, &'a [Statement<'a>])> {
    let mut out = Vec::new();
    for stmt in stmts {
        match stmt {
            Statement::ExportDeclaration(exp) => match &exp.declaration {
                Declaration::FunctionDeclaration(f) => {
                    if let (Some(id), Some(body)) = (&f.id, &f.body) {
                        out.push((
                            id.name.to_string(),
                            f.params.as_ref(),
                            body.statements.as_slice(),
                        ));
                    }
                }
                Declaration::VariableDeclaration(v) => {
                    for d in &v.declarations {
                        if let BindingPattern::BindingIdentifier(id) = &d.id
                            && let Some(init) = &d.init
                        {
                            match init {
                                Expression::ArrowFunctionExpression(a) => {
                                    if let ArrowFunctionBody::FunctionBody(b) = &a.body {
                                        out.push((
                                            id.name.to_string(),
                                            a.params.as_ref(),
                                            b.statements.as_slice(),
                                        ));
                                    }
                                }
                                Expression::FunctionExpression(f) => {
                                    if let Some(b) = &f.body {
                                        out.push((
                                            id.name.to_string(),
                                            f.params.as_ref(),
                                            b.statements.as_slice(),
                                        ));
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
                _ => {}
            },
            Statement::ExpressionStatement(es) => {
                if let Expression::AssignmentExpression(assign) = &es.expression
                    && let AssignmentTarget::StaticMemberExpression(m) = &assign.left
                    && let Expression::Identifier(obj) = &m.object
                    && obj.name == "exports"
                {
                    match &assign.right {
                        Expression::FunctionExpression(f) => {
                            if let Some(b) = &f.body {
                                out.push((
                                    m.property.name.to_string(),
                                    f.params.as_ref(),
                                    b.statements.as_slice(),
                                ));
                            }
                        }
                        Expression::ArrowFunctionExpression(a) => {
                            if let ArrowFunctionBody::FunctionBody(b) = &a.body {
                                out.push((
                                    m.property.name.to_string(),
                                    a.params.as_ref(),
                                    b.statements.as_slice(),
                                ));
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    out
}

pub(super) fn collect_top_level_mutable_syms(stmts: &[Statement<'_>]) -> HashSet<SymbolId> {
    let mut set = HashSet::new();
    for stmt in stmts {
        if let Statement::VariableDeclaration(decl) = stmt
            && matches!(
                decl.kind,
                VariableDeclarationKind::Let | VariableDeclarationKind::Var
            )
        {
            for d in &decl.declarations {
                collect_pattern_syms(&d.id, &mut set);
            }
        }
    }
    set
}

pub(super) fn collect_pattern_syms(pattern: &BindingPattern<'_>, out: &mut HashSet<SymbolId>) {
    match pattern {
        BindingPattern::BindingIdentifier(id) => {
            if let Some(sym) = id.symbol_id.get() {
                out.insert(sym);
            }
        }
        BindingPattern::ObjectPattern(obj) => {
            for prop in &obj.properties {
                collect_pattern_syms(&prop.value, out);
            }
            if let Some(rest) = &obj.rest {
                collect_pattern_syms(&rest.argument, out);
            }
        }
        BindingPattern::ArrayPattern(arr) => {
            for elem in arr.elements.iter().flatten() {
                collect_pattern_syms(elem, out);
            }
            if let Some(rest) = &arr.rest {
                collect_pattern_syms(&rest.argument, out);
            }
        }
        BindingPattern::AssignmentPattern(a) => collect_pattern_syms(&a.left, out),
    }
}

pub(super) fn collect_relative_imports(
    stmts: &[Statement<'_>],
) -> HashMap<SymbolId, (String, String)> {
    let mut map = HashMap::new();
    for stmt in stmts {
        if let Statement::ImportDeclaration(imp) = stmt
            && let Some(spec) = imp.source.value.as_str()
            && spec.starts_with('.')
            && let Some(specifiers) = &imp.specifiers
        {
            for s in specifiers {
                match s {
                    ImportDeclarationSpecifier::ImportSpecifier(sp) => {
                        if let Some(sym) = sp.local.symbol_id.get() {
                            let imported = match &sp.imported {
                                ModuleExportName::IdentifierName(n) => n.name.to_string(),
                                ModuleExportName::IdentifierReference(n) => n.name.to_string(),
                                ModuleExportName::StringLiteral(l) => {
                                    l.value.as_str().unwrap_or("default").to_string()
                                }
                            };
                            map.insert(sym, (spec.to_string(), imported));
                        }
                    }
                    ImportDeclarationSpecifier::ImportDefaultSpecifier(sp) => {
                        if let Some(sym) = sp.local.symbol_id.get() {
                            map.insert(sym, (spec.to_string(), "default".to_string()));
                        }
                    }
                    _ => {}
                }
            }
        } else if let Statement::VariableDeclaration(decl) = stmt {
            for d in &decl.declarations {
                if let Some(Expression::CallExpression(call)) = &d.init
                    && let Expression::Identifier(id) = &call.callee
                    && id.name == "require"
                    && let Some(spec) = call
                        .arguments
                        .first()
                        .and_then(Argument::as_expression)
                        .and_then(string_value)
                    && spec.starts_with('.')
                {
                    match &d.id {
                        BindingPattern::BindingIdentifier(local) => {
                            if let Some(sym) = local.symbol_id.get() {
                                map.insert(sym, (spec, "default".to_string()));
                            }
                        }
                        BindingPattern::ObjectPattern(obj) => {
                            for p in &obj.properties {
                                if let BindingPattern::BindingIdentifier(local) = &p.value
                                    && let Some(sym) = local.symbol_id.get()
                                {
                                    let key = prism::ast_util::property_key_name(&p.key)
                                        .unwrap_or_else(|| local.name.to_string());
                                    map.insert(sym, (spec.clone(), key));
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    map
}
