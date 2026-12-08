//! Scope-hoisted Rollup/Vite bundle splitter using `SymbolId` dependency
//! graphs and Tarjan strongly connected components (SCCs).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use oxc_ast::ast::*;
use oxc_ast_visit::Visit;
use oxc_semantic::{Semantic, SymbolId};
use oxc_span::GetSpan;

use crate::extract::bundle::{Detected, RawModule};

/// Attempts to partition a scope-hoisted Rollup/Vite bundle into logical
/// CommonJS modules using Tarjan SCC partitioning when Rollup/Vite CJS
/// wrappers or Vite preload helpers are present.
#[must_use]
pub fn try_split_rollup(path: &Path, source: &str) -> Option<Detected> {
    if !source.contains("createCommonjsModule") && !source.contains("__vitePreload") {
        return None;
    }
    let analyzed = prism::analyze_file(path, source, |unit| {
        split_program(unit.source, unit.program, unit.semantic)
    });
    if analyzed.fatal_error {
        return None;
    }
    analyzed.value
}

fn split_program(source: &str, program: &Program<'_>, semantic: &Semantic<'_>) -> Option<Detected> {
    let stmts = &program.body;
    if stmts.len() < 2 {
        return None;
    }

    let mut def_to_stmt: BTreeMap<SymbolId, usize> = BTreeMap::new();
    let mut stmt_defs: Vec<Vec<(SymbolId, String)>> = vec![Vec::new(); stmts.len()];
    for (idx, stmt) in stmts.iter().enumerate() {
        let mut defs = TopDefCollector::default();
        defs.visit_statement(stmt);
        for (sym, name) in defs.defs {
            def_to_stmt.insert(sym, idx);
            stmt_defs[idx].push((sym, name));
        }
    }

    let mut adj: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); stmts.len()];
    let mut cross_refs: Vec<BTreeMap<usize, BTreeSet<String>>> = vec![BTreeMap::new(); stmts.len()];
    for (idx, stmt) in stmts.iter().enumerate() {
        let mut refs = StmtRefCollector {
            semantic,
            used: BTreeSet::new(),
        };
        refs.visit_statement(stmt);
        for sym in refs.used {
            if let Some(&owner) = def_to_stmt.get(&sym)
                && owner != idx
            {
                adj[idx].insert(owner);
                let name = semantic.scoping().symbol_name(sym).to_owned();
                cross_refs[idx].entry(owner).or_default().insert(name);
            }
        }
    }

    let sccs = tarjan_sccs(stmts.len(), &adj);
    if sccs.len() < 2 {
        return None;
    }

    let mut modules = Vec::with_capacity(sccs.len());
    let mut exported_names: Vec<BTreeSet<String>> = vec![BTreeSet::new(); sccs.len()];
    let mut stmt_to_scc: Vec<usize> = vec![0; stmts.len()];
    for (scc_idx, comp) in sccs.iter().enumerate() {
        for &stmt_idx in comp {
            stmt_to_scc[stmt_idx] = scc_idx;
        }
    }
    for (stmt_idx, owners) in cross_refs.iter().enumerate() {
        let user_scc = stmt_to_scc[stmt_idx];
        for (owner_stmt, names) in owners {
            let owner_scc = stmt_to_scc[*owner_stmt];
            if owner_scc != user_scc {
                exported_names[owner_scc].extend(names.iter().cloned());
            }
        }
    }

    let mut id_for_scc = Vec::with_capacity(sccs.len());
    for (scc_idx, comp) in sccs.iter().enumerate() {
        let anchor_name = comp
            .iter()
            .find_map(|&si| {
                stmt_defs[si]
                    .first()
                    .map(|(_, n)| format!("rollup_{}", n.trim_start_matches('$')))
            })
            .unwrap_or_else(|| format!("chunk_{scc_idx}"));
        id_for_scc.push(anchor_name);
    }

    for (scc_idx, comp) in sccs.iter().enumerate() {
        let mut ordered_stmts = comp.clone();
        ordered_stmts.sort_unstable();
        let orig_start = ordered_stmts.first().map_or(0, |&i| stmts[i].span().start);
        let orig_end = ordered_stmts.last().map_or(0, |&i| stmts[i].span().end);

        let mut code = String::new();
        let mut dep_sccs: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
        for &si in &ordered_stmts {
            for (owner_stmt, names) in &cross_refs[si] {
                let owner_scc = stmt_to_scc[*owner_stmt];
                if owner_scc != scc_idx {
                    dep_sccs
                        .entry(owner_scc)
                        .or_default()
                        .extend(names.iter().cloned());
                }
            }
        }
        for (dep_scc, names) in dep_sccs {
            let mut list: Vec<String> = names.into_iter().collect();
            list.sort();
            let req_id = &id_for_scc[dep_scc];
            code.push_str(&format!(
                "const {{ {} }} = require({:?});\n",
                list.join(", "),
                req_id
            ));
        }
        let code_prefix = u32::try_from(code.len()).unwrap_or(0);
        for &si in &ordered_stmts {
            let text = crate::util::slice(source, stmts[si].span());
            code.push_str(text);
            if !text.ends_with('\n') {
                code.push('\n');
            }
        }
        for exp in &exported_names[scc_idx] {
            code.push_str(&format!("exports.{exp} = {exp};\n"));
        }

        modules.push(RawModule {
            id: id_for_scc[scc_idx].clone(),
            code,
            standalone: false,
            require_param: Some("require".to_owned()),
            original_start: orig_start,
            original_end: orig_end,
            code_prefix,
        });
    }

    let entry = modules.last().map(|m| m.id.clone());
    Some(Detected {
        modules,
        entry,
        tables: 1,
        aliases: BTreeMap::new(),
    })
}

fn tarjan_sccs(n: usize, adj: &[BTreeSet<usize>]) -> Vec<Vec<usize>> {
    struct State<'a> {
        adj: &'a [BTreeSet<usize>],
        index: usize,
        indices: Vec<Option<usize>>,
        lowlink: Vec<usize>,
        on_stack: Vec<bool>,
        stack: Vec<usize>,
        out: Vec<Vec<usize>>,
    }
    fn strongconnect(v: usize, st: &mut State<'_>) {
        st.indices[v] = Some(st.index);
        st.lowlink[v] = st.index;
        st.index += 1;
        st.stack.push(v);
        st.on_stack[v] = true;

        for &w in &st.adj[v] {
            if st.indices[w].is_none() {
                strongconnect(w, st);
                st.lowlink[v] = st.lowlink[v].min(st.lowlink[w]);
            } else if st.on_stack[w] {
                st.lowlink[v] = st.lowlink[v].min(st.indices[w].unwrap_or(0));
            }
        }

        if st.lowlink[v] == st.indices[v].unwrap_or(0) {
            let mut comp = Vec::new();
            while let Some(w) = st.stack.pop() {
                st.on_stack[w] = false;
                comp.push(w);
                if w == v {
                    break;
                }
            }
            st.out.push(comp);
        }
    }

    let mut st = State {
        adj,
        index: 0,
        indices: vec![None; n],
        lowlink: vec![0; n],
        on_stack: vec![false; n],
        stack: Vec::new(),
        out: Vec::new(),
    };
    for v in 0..n {
        if st.indices[v].is_none() {
            strongconnect(v, &mut st);
        }
    }
    st.out
}

#[derive(Default)]
struct TopDefCollector {
    defs: Vec<(SymbolId, String)>,
}

impl<'a> Visit<'a> for TopDefCollector {
    fn visit_function(&mut self, func: &Function<'a>, _flags: oxc_syntax::scope::ScopeFlags) {
        if let Some(id) = &func.id
            && let Some(sym) = id.symbol_id.get()
        {
            self.defs.push((sym, id.name.as_str().to_owned()));
        }
    }

    fn visit_binding_identifier(&mut self, id: &BindingIdentifier<'a>) {
        if let Some(sym) = id.symbol_id.get() {
            self.defs.push((sym, id.name.as_str().to_owned()));
        }
    }
}

struct StmtRefCollector<'a, 'b> {
    semantic: &'b Semantic<'a>,
    used: BTreeSet<SymbolId>,
}

impl<'a> Visit<'a> for StmtRefCollector<'a, '_> {
    fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
        if let Some(ref_id) = id.reference_id.get()
            && let Some(sym) = self.semantic.scoping().get_reference(ref_id).symbol_id()
        {
            self.used.insert(sym);
        }
    }
}
