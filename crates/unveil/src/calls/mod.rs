//! Bounded call evaluation and dead-scaffold removal.
//!
//! Obfuscated modules decode strings through a chain of small functions: an
//! accessor, a provider, and per-call wrappers. The interpreter in [`crate::eval`]
//! models that chain, so this pass can replace a call whose arguments are
//! constant with the primitive it returns.
//!
//! Two rules keep the rewrite honest:
//!
//! - only functions proven pure are evaluated, so removing a call cannot drop
//!   an observable side effect;
//! - the rotation prologue is never touched while any decoder is still used,
//!   because it mutates the string array those decoders read.
//!
//! Once every reference from non-scaffold code is gone, the decoder functions
//! and the rotation prologue are removed as a unit. That ordering matters: a
//! decoder is never deleted while a call that needs it remains in the source.

mod purity;
mod specialize;

use std::collections::{BTreeMap, BTreeSet};

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::{Semantic, SymbolId};
use oxc_span::{GetSpan, Span};
use oxc_syntax::scope::ScopeFlags;

use crate::edits::Edit;
use crate::eval::{Machine, Prelude, Value};
use crate::transform::{Issue, Stats};
use prism::SyntaxUnit;
use purity::scan_function;

/// Folds constant calls and removes decoder scaffolding that became dead.
pub fn fold<'a>(
    unit: &SyntaxUnit<'a, '_>,
    machine: &mut Machine<'a>,
    symbol_constants: &SymbolConstants,
    prelude: &Prelude,
    edits: &mut Vec<Edit>,
    stats: &mut Stats,
    issues: &mut Vec<Issue>,
) {
    let t0 = std::time::Instant::now();
    crate::calls::folder_fold::reset_phase_timers();
    let declarations = collect_declarations(unit.program);
    if std::env::var_os("DEOBF_TIMING").is_some() {
        tracing::debug!("timing collect_declarations {}ms", t0.elapsed().as_millis());
    }
    let t1 = std::time::Instant::now();
    let purity = pure_functions(unit.program, unit.semantic, &declarations);
    if std::env::var_os("DEOBF_TIMING").is_some() {
        tracing::debug!("timing pure_functions {}ms", t1.elapsed().as_millis());
    }
    let t4 = std::time::Instant::now();
    let rotation_shape = crate::eval::rotation_span(unit.program);
    if std::env::var_os("DEOBF_TIMING").is_some() {
        tracing::debug!("timing rotation_span {}ms", t4.elapsed().as_millis());
    }
    let t7 = std::time::Instant::now();
    let rotation_protected = if rotation_shape.is_some() {
        rotation_protected_spans(unit.program, rotation_shape, &declarations, unit.semantic)
    } else {
        Vec::new()
    };
    if std::env::var_os("DEOBF_TIMING").is_some() {
        tracing::debug!("timing rotation_functions {}ms", t7.elapsed().as_millis());
    }
    let t3 = std::time::Instant::now();
    let scaffold = collect_scaffold(unit, &rotation_protected);
    if std::env::var_os("DEOBF_TIMING").is_some() {
        tracing::debug!("timing collect_scaffold {}ms", t3.elapsed().as_millis());
    }
    if std::env::var_os("DEOBF_DEBUG").is_some() {
        tracing::debug!("deobf: rotation_shape={rotation_shape:?}");
        tracing::debug!("deobf: pure={:?}", purity.names);
        tracing::debug!("deobf: trial={:?}", purity.trial);
        tracing::debug!("deobf: trial_names={:?}", purity.trial_names);
    }

    let datalog = (unit.semantic.scoping().symbols_len() <= 2500)
        .then(|| crate::analysis::datalog::DatalogFacts::analyze(unit));
    let mut trial_names = purity.trial_names.clone();
    if let Some(dl) = &datalog {
        let mut try_promote = |sym| {
            if dl.is_pure_fn(sym)
                && !dl.is_mutated(sym)
                && !dl.escapes(sym)
                && let Some(name) = dl.symbol_name(sym)
                && declarations.get(name).is_some_and(|decls| decls.len() == 1)
                && !purity.names.contains(name)
            {
                trial_names.insert(name.to_owned());
            }
        };
        for cand in dl.decoder_candidates() {
            if dl.is_pure_fn(cand) && !dl.is_mutated(cand) && !dl.escapes(cand) {
                try_promote(cand);
                for sym in dl.aliases_of(cand).into_iter().chain(dl.callees_of(cand)) {
                    try_promote(sym);
                }
            }
        }
    }

    let t6 = std::time::Instant::now();
    let installed: BTreeSet<&String> = purity.names.iter().chain(trial_names.iter()).collect();
    for name in installed {
        if machine.lookup(0, name).is_some() {
            continue;
        }
        let Some(functions) = declarations.get(name) else {
            continue;
        };
        // Prefer a pure or trial declaration when a name is reused. A unique
        // name may still have no candidate: the function can read a global the
        // purity scan does not model, and a trial only discovers whether the
        // selected path touches it. Install the sole declaration so a nested
        // trial can reach it; the trial rolls back if it does.
        let function = functions
            .iter()
            .find(|function| {
                let key = declaration_key(function);
                purity.declarations.contains(&key) || purity.trial.contains(&key)
            })
            .or_else(|| functions.first());
        if let Some(function) = function {
            let _ = machine.define_function_as(name, function);
        }
    }

    if std::env::var_os("DEOBF_TIMING").is_some() {
        tracing::debug!("timing define_functions {}ms", t6.elapsed().as_millis());
    }
    // Only the rotation and the functions it reaches need their original text:
    // folding inside them would change the checksum the rotation computes.
    // Unrelated user functions that merely happen to be renamed to an
    // obfuscator-shaped identifier must still have their decoder calls folded.
    let mut skip: Vec<Span> = if rotation_shape.is_some() {
        rotation_protected
    } else {
        // Without a rotation prelude, preserve the conservative rule and leave
        // obfuscator-shaped functions alone.
        scaffold
            .functions
            .iter()
            .map(|function| function.span)
            .collect()
    };
    if let Some(rotation) = rotation_shape
        && !skip.contains(&rotation)
    {
        skip.push(rotation);
    }

    let edits_before = edits.len();
    let stats_before = *stats;
    let mut folder = CallFolder {
        machine,
        program: unit.program,
        source: unit.source,
        semantic: unit.semantic,
        symbol_constants,
        prelude: Some(prelude.clone()),
        disabled: false,
        edits,
        stats,
        pure: &purity.names,
        trial: &trial_names,
        root_constants: &purity.constants,
        constant_strings: &purity.constant_strings,
        pure_declarations: &purity.declarations,
        trial_declarations: &purity.trial,
        private_tables: &purity.private,
        private_reads: &purity.reads,
        prelude_tables: &purity.prelude_tables,
        scopes: Vec::new(),
        bodies: Vec::new(),
        seeded: BTreeSet::new(),
        alias_cache: BTreeMap::new(),
        visible_cache: BTreeMap::new(),
        scope_bound: BTreeSet::new(),
        scope_bound_stack: Vec::new(),
        decl_idents_cache: std::collections::HashMap::new(),
        scan_base_cache: std::collections::HashMap::new(),
        params_cache: std::collections::HashMap::new(),
        path_foldable_cache: std::collections::HashMap::new(),
        skip: &skip,
    };
    let t5 = std::time::Instant::now();
    folder.visit_program(unit.program);
    if std::env::var_os("DEOBF_TIMING").is_some() {
        tracing::debug!("timing folder.visit_program {}ms", t5.elapsed().as_millis());
    }
    crate::calls::folder_fold::print_phase_timers();
    let prelude = folder.prelude.take();
    drop(folder);
    if std::env::var_os("DEOBF_DEBUG").is_some() {
        tracing::debug!(
            "deobf: prelude rotation={:?} failed={:?}",
            prelude.as_ref().and_then(|prelude| prelude.rotation),
            prelude.as_ref().and_then(|prelude| prelude.rotation_failed)
        );
    }
    if let Some(prelude) = &prelude {
        if let Some(span) = prelude.rotation_failed {
            edits.truncate(edits_before);
            *stats = stats_before;
            issues.push(Issue::new(
                "rotation",
                "rotation-shaped prologue could not be evaluated; call folding skipped",
                span.start,
                span.end,
            ));
            return;
        }
        if prelude.rotation.is_some() {
            stats.rotation = true;
        }
    }
    let rotation = prelude
        .and_then(|prelude| prelude.rotation)
        .or(rotation_shape);
    // An alias that lost its last call keeps the decoder scaffold alive for one
    // more round. Removing it here, based on the current source rather than on
    // a prediction of which fold edits will apply, keeps the two decisions
    // independent: a dropped edit can never delete a live binding.
    let removed = dead_declarations(unit, &declarations, edits, stats);
    prune_scaffold(unit, &scaffold, rotation, &removed, edits, stats);
}

/// Installs statically resolved primitive constants into the shared machine.
///
/// The call folder's symbol scan resolves bindings assigned inside IIFE
/// wrappers that the module prelude never executes. Seeding them before the
/// shared prelude runs lets later passes in the same round evaluate member
/// reads that depend on those bindings.
pub(crate) fn seed_machine_constants(machine: &mut Machine<'_>, constants: &SymbolConstants) {
    for (name, value) in &constants.root_values {
        if let Some(value) = constant_to_value(machine, value) {
            machine.define_global(name, value);
        }
    }
}

// ---------------------------------------------------------------------------
// Function declarations and purity
// ---------------------------------------------------------------------------

mod aliases;
mod constants;
mod dead_decls;
mod declarations;
mod folder;
mod folder_fold;
mod purity_set;
mod scaffold;

pub(crate) use aliases::*;
pub(crate) use constants::*;
pub(crate) use dead_decls::*;
pub(crate) use declarations::*;
pub(crate) use folder::*;
pub(crate) use folder_fold::*;
pub(crate) use purity_set::*;
pub(crate) use scaffold::*;

#[cfg(test)]
mod tests;
