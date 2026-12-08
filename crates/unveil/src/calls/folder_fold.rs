use super::*;

use crate::eval::Builtin;

use std::sync::atomic::{AtomicU64, Ordering};

static T_ALIAS: AtomicU64 = AtomicU64::new(0);
static T_PRELUDE: AtomicU64 = AtomicU64::new(0);
static T_SEED: AtomicU64 = AtomicU64::new(0);
static T_METHOD: AtomicU64 = AtomicU64::new(0);
static T_ARGS: AtomicU64 = AtomicU64::new(0);
static T_PATH: AtomicU64 = AtomicU64::new(0);
static T_FUNCVAL: AtomicU64 = AtomicU64::new(0);
static T_CALLVAL: AtomicU64 = AtomicU64::new(0);
static ALIAS_HITS: AtomicU64 = AtomicU64::new(0);
static ALIAS_MISSES: AtomicU64 = AtomicU64::new(0);
static SEEDED_CALLS: AtomicU64 = AtomicU64::new(0);
static SEEDED_NAMES: AtomicU64 = AtomicU64::new(0);

use std::sync::OnceLock;

/// Cached `DEOBF_TIMING` lookup.
///
/// `visit_call_expression` asks about timing for every call node in the file.
/// `std::env::var_os` takes the environment lock and allocates an `OsString`
/// each time, which is measurable on a bundle with hundreds of thousands of
/// calls and pure waste when timing is off. Resolve it once per process.
pub(crate) fn timing_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("DEOBF_TIMING").is_some())
}

/// Cached `DEOBF_FOLD` lookup, for the same reason as [`timing_enabled`].
/// Every fold failure consults it to decide whether to print a diagnostic.
pub(crate) fn fold_debug_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("DEOBF_FOLD").is_some())
}

pub(crate) fn debug_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("DEOBF_DEBUG").is_some())
}

pub(crate) fn trace_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("DEOBF_TRACE").is_some())
}

struct PhaseTimer {
    /// `None` when timing is disabled, which makes the drop a no-op.
    start: Option<std::time::Instant>,
    total: &'static AtomicU64,
}
impl Drop for PhaseTimer {
    fn drop(&mut self) {
        if let Some(start) = self.start {
            self.total
                .fetch_add(start.elapsed().as_micros() as u64, Ordering::Relaxed);
        }
    }
}
/// Starts a phase timer, or a timer that does nothing when timing is disabled.
///
/// Reading the clock and bumping an `AtomicU64` per fold is measurable on a
/// large bundle, and both used to happen even with `DEOBF_TIMING` unset.
fn phase_timer(total: &'static AtomicU64) -> PhaseTimer {
    PhaseTimer {
        start: timing_enabled().then(std::time::Instant::now),
        total,
    }
}

pub fn reset_phase_timers() {
    T_ALIAS.store(0, Ordering::Relaxed);
    T_PRELUDE.store(0, Ordering::Relaxed);
    T_SEED.store(0, Ordering::Relaxed);
    T_METHOD.store(0, Ordering::Relaxed);
    T_ARGS.store(0, Ordering::Relaxed);
    T_PATH.store(0, Ordering::Relaxed);
    T_FUNCVAL.store(0, Ordering::Relaxed);
    T_CALLVAL.store(0, Ordering::Relaxed);
    ALIAS_HITS.store(0, Ordering::Relaxed);
    ALIAS_MISSES.store(0, Ordering::Relaxed);
    SEEDED_CALLS.store(0, Ordering::Relaxed);
    SEEDED_NAMES.store(0, Ordering::Relaxed);
}
pub fn print_phase_timers() {
    if timing_enabled() {
        tracing::debug!(
            "timing phase alias={}ms prelude={}ms seed={}ms method={}ms args={}ms path={}ms funcval={}ms callval={}ms alias_hits={} alias_misses={} seeded_calls={} seeded_names={}",
            T_ALIAS.load(Ordering::Relaxed) / 1000,
            T_PRELUDE.load(Ordering::Relaxed) / 1000,
            T_SEED.load(Ordering::Relaxed) / 1000,
            T_METHOD.load(Ordering::Relaxed) / 1000,
            T_ARGS.load(Ordering::Relaxed) / 1000,
            T_PATH.load(Ordering::Relaxed) / 1000,
            T_FUNCVAL.load(Ordering::Relaxed) / 1000,
            T_CALLVAL.load(Ordering::Relaxed) / 1000,
            ALIAS_HITS.load(Ordering::Relaxed),
            ALIAS_MISSES.load(Ordering::Relaxed),
            SEEDED_CALLS.load(Ordering::Relaxed),
            SEEDED_NAMES.load(Ordering::Relaxed)
        );
    }
}

fn primitive_args_key(arguments: &[Value]) -> Option<Vec<u64>> {
    let mut key = Vec::with_capacity(arguments.len() * 2);
    for value in arguments {
        match *value {
            Value::Undefined => {
                key.push(0);
                key.push(0);
            }
            Value::Null => {
                key.push(1);
                key.push(0);
            }
            Value::Bool(b) => {
                key.push(2);
                key.push(u64::from(b));
            }
            Value::Num(n) => {
                key.push(3);
                key.push(n.to_bits());
            }
            Value::Str(id) => {
                key.push(4);
                key.push(id as u64);
            }
            _ => return None,
        }
    }
    Some(key)
}

fn is_const_array_transform(expr: &Expression<'_>) -> bool {
    let Expression::CallExpression(call) = expr else {
        return false;
    };
    let Expression::StaticMemberExpression(member) = &call.callee else {
        return false;
    };
    let Expression::ArrayExpression(arr) = &member.object else {
        return false;
    };
    matches!(
        member.property.name.as_str(),
        "map" | "filter" | "slice" | "reverse" | "concat"
    ) && arr
        .elements
        .iter()
        .all(|el| el.as_expression().is_some_and(crate::util::is_constant))
}

impl<'a> CallFolder<'_, 'a, '_> {
    /// The round's shared machine already ran the prelude after primitive
    /// constants were seeded. Only the failure flag still needs applying.
    pub(crate) fn ensure_prelude(&mut self) {
        if self
            .prelude
            .as_ref()
            .is_some_and(|prelude| prelude.rotation_failed.is_some())
        {
            self.disabled = true;
        }
    }

    /// Finds the function declaration a name refers to, if one is directly
    /// visible in an enclosing body.
    pub(crate) fn visible(&mut self, name: &str) -> Visible<'a> {
        let cache_key = self.scopes.last().map(|scope| scope.id).unwrap_or(0);
        if let Some(cached) = self.visible_cache.get(&(cache_key, name.to_owned())) {
            return *cached;
        }
        if !self.scope_bound.contains(name) {
            let result = Visible::None;
            self.visible_cache
                .insert((cache_key, name.to_owned()), result);
            return result;
        }
        let mut result = Visible::None;
        for (index, scope) in self.bodies.iter().enumerate().rev() {
            let Some(functions) = scope.functions.get(name) else {
                continue;
            };
            result = match functions.as_slice() {
                [function] => Visible::One(index, function),
                _ => Visible::Many,
            };
            break;
        }
        self.visible_cache
            .insert((cache_key, name.to_owned()), result);
        result
    }

    /// Every function declaration bound to `name` in the nearest enclosing
    /// body. Used when semantic references disambiguate duplicate declarations
    /// that `visible()` reports as ambiguous.
    fn visible_candidates(&self, name: &str) -> Vec<(usize, &'a Function<'a>)> {
        for (index, scope) in self.bodies.iter().enumerate().rev() {
            if let Some(functions) = scope.functions.get(name) {
                return functions
                    .iter()
                    .map(|function| (index, *function))
                    .collect();
            }
        }
        Vec::new()
    }

    /// Records the bindings of a newly pushed scope in `scope_bound`.
    pub(crate) fn push_scope_bound(&mut self, bindings: &BTreeMap<String, usize>) {
        let mut added = Vec::new();
        for name in bindings.keys() {
            if self.scope_bound.insert(name.clone()) {
                added.push(name.clone());
            }
        }
        self.scope_bound_stack.push(added);
    }

    /// Restores `scope_bound` after a scope is popped.
    pub(crate) fn pop_scope_bound(&mut self) {
        if let Some(added) = self.scope_bound_stack.pop() {
            for name in added {
                self.scope_bound.remove(&name);
            }
        }
    }

    /// Resolves a callee name through the lexical scope stack.
    ///
    /// The nearest scope that binds the name wins. Inside that scope the name
    /// must be a `const` alias with exactly one binding, and its target is
    /// resolved the same way, so `const a = b; const b = decoder;` folds while
    /// a parameter named `b` stops the chain.
    pub(crate) fn alias_root(&mut self, name: &str) -> Option<String> {
        let cache_key = self.scopes.last().map(|scope| scope.id).unwrap_or(0);
        if let Some(cached) = self.alias_cache.get(&(cache_key, name.to_owned())) {
            if timing_enabled() {
                ALIAS_HITS.fetch_add(1, Ordering::Relaxed);
            }
            return cached.clone();
        }
        if timing_enabled() {
            ALIAS_MISSES.fetch_add(1, Ordering::Relaxed);
        }
        if !self.scope_bound.contains(name) {
            let known = self.pure.contains(name) || self.trial.contains(name) || is_builtin(name);
            let result = known.then_some(name.to_owned());
            self.alias_cache
                .insert((cache_key, name.to_owned()), result.clone());
            return result;
        }
        let mut current = name.to_owned();
        let result = 'resolve: {
            for _ in 0..8 {
                let Some(scope) = self
                    .scopes
                    .iter()
                    .rposition(|scope| scope.bindings.contains_key(&current))
                else {
                    let known = self.pure.contains(&current)
                        || self.trial.contains(&current)
                        || is_builtin(&current)
                        || matches!(self.visible(&current), Visible::One(_, _));
                    break 'resolve known.then_some(current);
                };
                let Some(target) = self.scopes[scope].alias(&current) else {
                    break 'resolve matches!(self.visible(&current), Visible::One(_, _))
                        .then_some(current);
                };
                current = target.to_owned();
            }
            None
        };
        self.alias_cache
            .insert((cache_key, name.to_owned()), result.clone());
        result
    }

    /// Evaluates an argument that is a literal or a primitive root constant.
    ///
    /// Obfuscated dispatchers pass opcodes by name (`N(aC, ...)`), and those
    /// names are binding identifiers rather than literals. The machine can read
    /// the value from the root environment, but only when no nearer scope binds
    /// the same spelling: parameter names are reused aggressively in bundles.
    pub(crate) fn constant_argument(&mut self, expression: &'a Expression<'a>) -> Option<Value> {
        self.constant_argument_at(expression, false)
    }

    /// Evaluates a call argument, optionally in a callee's closure scope.
    ///
    /// `env` holds the literal declarations of the body that declares the
    /// callee; `scope` is that body's index in the folder's scope stack. A
    /// name the call site binds more deeply belongs to the call, not to the
    /// callee, so it is never read from the closure scope.
    fn prelude_table_available(&self, name: &str) -> bool {
        let Some(inits) = self.prelude_tables.get(name) else {
            return false;
        };
        match &self.prelude {
            None => true,
            Some(prelude) => inits.iter().all(|fn_name| {
                prelude.executed_inits.contains(fn_name) && !prelude.failed_inits.contains(fn_name)
            }),
        }
    }

    fn is_foldable_argument(&self, expr: &Expression<'_>) -> bool {
        if crate::util::is_constant(expr)
            || crate::util::is_pure_expression(expr)
            || is_constant_callee(expr)
            || is_const_array_transform(expr)
        {
            return true;
        }
        if self.prelude_tables.is_empty() {
            return false;
        }
        match crate::util::strip_parens(expr) {
            Expression::UnaryExpression(unary) => {
                unary.operator != oxc_syntax::operator::UnaryOperator::Delete
                    && self.is_foldable_argument(&unary.argument)
            }
            Expression::BinaryExpression(binary) => {
                self.is_foldable_argument(&binary.left) && self.is_foldable_argument(&binary.right)
            }
            Expression::LogicalExpression(logical) => {
                self.is_foldable_argument(&logical.left)
                    && self.is_foldable_argument(&logical.right)
            }
            Expression::ConditionalExpression(cond) => {
                self.is_foldable_argument(&cond.test)
                    && self.is_foldable_argument(&cond.consequent)
                    && self.is_foldable_argument(&cond.alternate)
            }
            Expression::SequenceExpression(seq) => {
                seq.expressions.iter().all(|e| self.is_foldable_argument(e))
            }
            Expression::TemplateLiteral(tpl) => {
                tpl.expressions.iter().all(|e| self.is_foldable_argument(e))
            }
            Expression::ArrayExpression(arr) => arr.elements.iter().all(|el| match el {
                ArrayExpressionElement::SpreadElement(_) => false,
                ArrayExpressionElement::Elision(_) => true,
                _ => el
                    .as_expression()
                    .is_some_and(|e| self.is_foldable_argument(e)),
            }),
            Expression::ObjectExpression(obj) => obj.properties.iter().all(|prop| match prop {
                ObjectPropertyKind::ObjectProperty(p) => {
                    !p.computed
                        && !p.method
                        && p.kind == PropertyKind::Init
                        && self.is_foldable_argument(&p.value)
                }
                ObjectPropertyKind::SpreadProperty(_) => false,
            }),
            Expression::StaticMemberExpression(member) => {
                matches!(
                    crate::util::strip_parens(&member.object),
                    Expression::Identifier(id) if self.prelude_tables.contains_key(id.name.as_str())
                ) || self.is_foldable_argument(&member.object)
            }
            Expression::ComputedMemberExpression(member) => {
                (matches!(
                    crate::util::strip_parens(&member.object),
                    Expression::Identifier(id) if self.prelude_tables.contains_key(id.name.as_str())
                ) || self.is_foldable_argument(&member.object))
                    && self.is_foldable_argument(&member.expression)
            }
            _ => false,
        }
    }

    pub(crate) fn constant_argument_at(
        &mut self,
        expression: &'a Expression<'a>,
        closure: bool,
    ) -> Option<Value> {
        if let Expression::Identifier(identifier) = expression {
            // Resolve the reference to its binding. Bundles reuse short names
            // in unrelated scopes; a name alone cannot tell the constant from
            // a parameter that shadows it.
            if let Some(reference) = identifier.reference_id.get()
                && let Some(symbol) = self.semantic.scoping().get_reference(reference).symbol_id()
            {
                if let Some(value) = self.symbol_constants.values.get(&symbol) {
                    return self.constant_value(value);
                }
                let name = identifier.name.as_str();
                // A name the call site's own bodies bind is only
                // resolvable when the seed installed its literal value;
                // otherwise its value depends on a run the fold skipped.
                if closure {
                    if self.seeded.contains(name)
                        || (!self
                            .scopes
                            .iter()
                            .skip(1)
                            .any(|scope| scope.bindings.contains_key(name))
                            && !self.bodies.iter().any(|body| body.mutated.contains(name)))
                    {
                        return self.machine.eval_expression(expression, 0).ok();
                    }
                    return None;
                }
                // Otherwise only a root binding is safe: a nearer scope
                // that binds the same spelling makes a name lookup
                // ambiguous.
                if self.symbol_constants.immutable.contains(&symbol)
                    && self.root_constants.contains(name)
                    && !self
                        .scopes
                        .iter()
                        .skip(1)
                        .any(|scope| scope.bindings.contains_key(name))
                {
                    return self.machine.eval_expression(expression, 0).ok();
                }
                return None;
            }
            // An unresolved reference is a global the interpreter may model.
            if !matches!(identifier.name.as_str(), "undefined" | "NaN" | "Infinity") {
                return None;
            }
        } else if !crate::util::is_constant(expression) {
            if debug_enabled() {
                tracing::debug!(
                    "deobf: is_constant=false is_pure={} closure={} span={:?}",
                    crate::util::is_pure_expression(expression),
                    closure,
                    expression.span()
                );
            }
            if !closure || !self.is_foldable_argument(expression) {
                return None;
            }
            let mut names = IdentifierNames::default();
            names.visit_expression(expression);
            if names.0.iter().any(|name| {
                if self.prelude_table_available(name) {
                    return false;
                }
                !self.seeded.contains(name)
                    && (self
                        .scopes
                        .iter()
                        .skip(1)
                        .any(|scope| scope.bindings.contains_key(name.as_str()))
                        || self
                            .bodies
                            .iter()
                            .any(|body| body.mutated.contains(name.as_str())))
            }) {
                return None;
            }
        }
        self.machine.eval_expression(expression, 0).ok()
    }

    /// The body scope that declares `function`, when the folder is inside it.
    fn body_scope_of(&self, function: &Function<'a>) -> Option<usize> {
        self.bodies.iter().rposition(|body| {
            body.functions
                .values()
                .flatten()
                .any(|candidate| std::ptr::eq(*candidate, function))
        })
    }

    /// True when `name`'s nearest binding in `self.bodies[..=scope]` is a literal.
    fn is_closure_seeded(&self, scope: usize, name: &str) -> bool {
        for body in self.bodies[..=scope].iter().rev() {
            if body.literal_index.contains_key(name) {
                return true;
            }
            if body.bound.contains(name) {
                return false;
            }
        }
        false
    }

    /// True when `name` is bound in any non-root body in `self.bodies[1..=scope]`.
    fn is_shadowed_in_bodies(&self, scope: usize, name: &str) -> bool {
        self.bodies[1..=scope]
            .iter()
            .any(|body| body.bound.contains(name))
    }

    /// Installs the literal declarations visible at the current call site.
    ///
    /// Obfuscators put a constants block in a factory they never call, and the
    /// wrapper functions that read it are declared in the same body. Folding
    /// a call needs those values even though the factory never ran, so they are
    /// installed where the interpreter reads free names. `restore` collects
    /// what each name displaced; an initializer that cannot be evaluated
    /// leaves its name unbound rather than guessing.
    fn is_body_bound(&self, name: &str) -> bool {
        self.bodies.iter().any(|body| body.bound.contains(name))
    }

    /// Seeds closure literals needed to evaluate `call.callee` and `call.arguments`.
    ///
    /// Splitting call-site seeding from declaration-body seeding avoids
    /// evaluating and restoring dozens of dispatcher-body closure constants on
    /// runtime calls whose arguments are local parameters and cannot fold.
    fn seed_call_closure(
        &mut self,
        call: &'a CallExpression<'a>,
        restore: &mut Vec<(String, Option<Value>)>,
    ) {
        if self.bodies.iter().all(|body| body.literals.is_empty()) {
            return;
        }
        let mut needed: BTreeSet<&'a str> = BTreeSet::new();
        let mut pending: Vec<&'a str> = Vec::new();
        let mut names = IdentifierSlices::default();
        names.visit_expression(&call.callee);
        for argument in &call.arguments {
            if let Some(expression) = argument.as_expression() {
                names.visit_expression(expression);
            }
        }
        for name in names.0 {
            if self.is_body_bound(name) && needed.insert(name) {
                pending.push(name);
            }
        }
        if needed.is_empty() {
            return;
        }
        self.install_closure_literals(call.span.start, needed, pending, restore);
    }

    /// Seeds additional closure literals needed by `declaration`'s body, called
    /// only after every argument of the call evaluated to a constant.
    fn seed_declaration_closure(
        &mut self,
        call_start: u32,
        declaration: Option<&'a Function<'a>>,
        decl_scope: Option<usize>,
        restore: &mut Vec<(String, Option<Value>)>,
    ) {
        let Some(function) = declaration else {
            return;
        };
        if self.bodies.iter().all(|body| body.literals.is_empty()) {
            return;
        }
        let max_body = decl_scope.unwrap_or_else(|| self.bodies.len().saturating_sub(1));
        let key = declaration_key(function);
        self.decl_idents_cache.entry(key).or_insert_with(|| {
            let mut names = IdentifierSlices::default();
            if let Some(body) = &function.body {
                names.visit_function_body(body);
            }
            names.0.sort_unstable();
            names.0.dedup();
            names.0
        });
        let mut needed: BTreeSet<&'a str> = BTreeSet::new();
        let mut pending: Vec<&'a str> = Vec::new();
        if let Some(cached) = self.decl_idents_cache.get(&key) {
            for &name in cached {
                // Never flatten a closure variable that is shadowed across
                // multiple enclosing bodies (e.g. outer `h = { l: 133 }` read by
                // `Q` vs inner `h = { l: 261 }` read by `k` calling `Q`): seeding
                // it into flat scope 0 would corrupt the outer callee's capture.
                // `propagate.rs` resolves both `h` bindings by `SymbolId` in the
                // same round, after which the next round folds cleanly.
                if !self.seeded.contains(name)
                    && self.is_body_bound(name)
                    && !self.is_shadowed_across_bodies(name)
                    && needed.insert(name)
                {
                    pending.push(name);
                }
            }
        }
        if needed.is_empty() {
            return;
        }
        self.install_closure_literals_up_to(call_start, max_body, needed, pending, restore);
    }

    fn is_shadowed_across_bodies(&self, name: &str) -> bool {
        self.bodies
            .iter()
            .filter(|body| body.bound.contains(name))
            .count()
            > 1
    }

    fn install_closure_literals(
        &mut self,
        call_start: u32,
        needed: BTreeSet<&'a str>,
        pending: Vec<&'a str>,
        restore: &mut Vec<(String, Option<Value>)>,
    ) {
        let max_body = self.bodies.len().saturating_sub(1);
        self.install_closure_literals_up_to(call_start, max_body, needed, pending, restore);
    }

    fn install_closure_literals_up_to(
        &mut self,
        call_start: u32,
        max_body: usize,
        mut needed: BTreeSet<&'a str>,
        mut pending: Vec<&'a str>,
        restore: &mut Vec<(String, Option<Value>)>,
    ) {
        // A literal initializer may itself read another closure constant, so
        // close over those dependencies with a worklist.
        while let Some(name) = pending.pop() {
            if let Some((_, _, init)) =
                self.nearest_closure_literal_up_to(name, call_start, max_body)
            {
                let mut names = IdentifierSlices::default();
                names.visit_expression(init);
                for dependency in names.0 {
                    if !self.seeded.contains(dependency)
                        && self.is_body_bound(dependency)
                        && needed.insert(dependency)
                    {
                        pending.push(dependency);
                    }
                }
            }
        }

        // Resolve only the `needed` names directly via `literal_index` instead
        // of scanning every literal in every enclosing body. Sorting by
        // `(body_index, span_start)` preserves declaration order identically.
        let mut values: Vec<(usize, u32, &'a str, &'a Expression<'a>)> =
            Vec::with_capacity(needed.len());
        for name in needed {
            if let Some((body_index, span_start, init)) =
                self.nearest_closure_literal_up_to(name, call_start, max_body)
            {
                values.push((body_index, span_start, name, init));
            }
        }
        if values.is_empty() {
            return;
        }
        values.sort_unstable_by_key(|(body_index, span_start, _, _)| (*body_index, *span_start));

        let mut added = 0u64;
        for (_, _, name, init) in values {
            if self.seeded.contains(name) {
                continue;
            }
            // A literal in a nested body can share its name with a decoder
            // installed at the root (a nested `var t = "alphabet"` against a
            // module-scope `function t`). Installing it would clobber the
            // decoder, so leave the function binding alone.
            if matches!(self.machine.lookup(0, name), Some(Value::Function(_))) {
                continue;
            }
            let Ok(value) = self.machine.eval_expression(init, 0) else {
                continue;
            };
            let owned = name.to_owned();
            restore.push((owned.clone(), self.machine.take_global(name)));
            self.machine.define_global(name, value);
            self.seeded.insert(owned);
            added += 1;
        }
        if timing_enabled() {
            SEEDED_CALLS.fetch_add(1, Ordering::Relaxed);
            SEEDED_NAMES.fetch_add(added, Ordering::Relaxed);
        }
    }

    fn cached_scan_base(
        &mut self,
        name: &str,
        function: &'a Function<'a>,
    ) -> Option<purity::ScanBase> {
        let key = declaration_key(function);
        if let Some(cached) = self.scan_base_cache.get(&key) {
            return cached.clone();
        }
        let base = purity::scan_base(name, function);
        self.scan_base_cache.insert(key, base.clone());
        base
    }

    /// Returns `(body_index, span_start, init)` for the nearest body at or
    /// outside `max_body` that binds `name`, when it is a literal whose
    /// declaration starts before `call_start`.
    fn nearest_closure_literal_up_to(
        &self,
        name: &str,
        call_start: u32,
        max_body: usize,
    ) -> Option<(usize, u32, &'a Expression<'a>)> {
        let limit = (max_body + 1).min(self.bodies.len());
        for (body_index, body) in self.bodies[..limit].iter().enumerate().rev() {
            if !body.bound.contains(name) {
                continue;
            }
            if let Some(entries) = body.literal_index.get(name) {
                let index = entries.partition_point(|(span, _)| span.start < call_start);
                if index > 0 {
                    let (span, init) = entries[index - 1];
                    return Some((body_index, span.start, init));
                }
            }
            return None;
        }
        None
    }

    fn restore_globals(&mut self, restore: Vec<(String, Option<Value>)>) {
        self.seeded.clear();
        for (name, previous) in restore.into_iter().rev() {
            match previous {
                Some(value) => self.machine.define_global(&name, value),
                None => self.machine.remove_global(&name),
            }
        }
    }

    /// Converts a syntactically resolved constant into an interpreter value.
    pub(crate) fn constant_value(&mut self, value: &Constant) -> Option<Value> {
        constant_to_value(self.machine, value)
    }

    /// True when the selected branch of a dispatcher is pure for these
    /// arguments.
    ///
    /// Whole-function purity refuses a dispatcher whose unselected branches
    /// read state the interpreter does not model. For one call those branches
    /// never run: select the path the arguments take, scan only its
    /// expressions, and require every free name to be a pure function, an
    /// immutable root constant, or a table private to this declaration.
    pub(crate) fn path_is_foldable(
        &mut self,
        name: &str,
        function: &'a Function<'a>,
        arguments: &[Value],
    ) -> bool {
        if self.seeded.is_empty()
            && let Some(arg_key) = primitive_args_key(arguments)
        {
            let cache_key = (declaration_key(function), arg_key);
            if let Some(&cached) = self.path_foldable_cache.get(&cache_key) {
                return cached;
            }
            let result = self.path_is_foldable_at(name, function, arguments, 0);
            self.path_foldable_cache.insert(cache_key, result);
            return result;
        }
        self.path_is_foldable_at(name, function, arguments, 0)
    }

    /// Follows the selected path, including self-calls with constant
    /// arguments.
    ///
    /// A recursive dispatcher is foldable only when every invocation reachable
    /// from this path is pure. Path selection returns the parameter bindings,
    /// so a nested call's arguments can be evaluated without running the
    /// callee; the depth bound stops a path that keeps recursing with new
    /// values.
    pub(crate) fn path_is_foldable_at(
        &mut self,
        name: &str,
        function: &'a Function<'a>,
        arguments: &[Value],
        depth: usize,
    ) -> bool {
        if depth > MAX_RECURSIVE_PATH_DEPTH {
            return false;
        }
        let Some((expressions, bindings)) =
            crate::analysis::path::select_with_bindings(self.machine, function, arguments)
        else {
            return false;
        };
        let (allowed, self_calls) = {
            let key = declaration_key(function);
            let name = function.id.as_ref().map_or(name, |id| id.name.as_str());
            let Some(base) = self.cached_scan_base(name, function) else {
                return false;
            };
            let Some(private) = self.private_tables.get(&key) else {
                return false;
            };
            let Some(reads) = self.private_reads.get(&key) else {
                return false;
            };
            let scan = purity::scan_path_with_base(
                base,
                function,
                private,
                &expressions,
                self.constant_strings,
            );
            if scan.impure {
                return false;
            }
            let needs_scope_check = scan.references.iter().any(|reference| {
                !self.pure.contains(reference)
                    && !private.contains(reference)
                    && !reads.contains(reference)
                    && reference != name
            });
            let allowed = if !needs_scope_check {
                true
            } else {
                // A name bound in a body between the program root and the
                // callee is not a root constant, even when the constant scan found
                // a same-named primitive elsewhere. The closure scope supplies the
                // value when the body's declaration is literal.
                let scope = self.body_scope_of(function);
                scan.references.iter().all(|reference| {
                    self.pure.contains(reference)
                        || (self.root_constants.contains(reference)
                            && !scope.is_some_and(|s| self.is_shadowed_in_bodies(s, reference)))
                        || scope.is_some_and(|s| self.is_closure_seeded(s, reference))
                        || private.contains(reference)
                        || reads.contains(reference)
                        || reference == name
                })
            };
            (allowed, scan.self_calls)
        };
        if !allowed {
            return false;
        }
        for call in self_calls {
            let Some(inner) =
                crate::analysis::path::evaluate_arguments(self.machine, &bindings, call)
            else {
                return false;
            };
            if !self.path_is_foldable_at(name, function, &inner, depth + 1) {
                return false;
            }
        }
        true
    }

    pub(crate) fn try_fold(&mut self, call: &'a CallExpression<'a>) -> Option<String> {
        let start = timing_enabled().then(std::time::Instant::now);
        if trace_enabled() {
            use std::sync::atomic::AtomicUsize;
            static TRACE_COUNT: AtomicUsize = AtomicUsize::new(0);
            let n = TRACE_COUNT.fetch_add(1, Ordering::Relaxed);
            tracing::debug!("trace try_fold enter #{n} span={:?}", call.span);
        }
        // The fold may shadow root bindings with the callee's closure
        // constants. Whatever the outcome, those names must be restored.
        let mut restore = Vec::new();
        let result = self.try_fold_in(call, &mut restore);
        if !restore.is_empty() || !self.seeded.is_empty() {
            self.restore_globals(restore);
        }
        if let Some(start) = start {
            use std::sync::atomic::AtomicUsize;
            let elapsed = start.elapsed();
            static COUNT: AtomicUsize = AtomicUsize::new(0);
            static TOTAL: AtomicUsize = AtomicUsize::new(0);
            let n = COUNT.fetch_add(1, Ordering::Relaxed) + 1;
            TOTAL.fetch_add(elapsed.as_micros() as usize, Ordering::Relaxed);
            if n.is_multiple_of(5000) {
                tracing::debug!(
                    "timing try_fold count={} avg={}us total={}ms",
                    n,
                    TOTAL.load(Ordering::Relaxed) / n,
                    TOTAL.load(Ordering::Relaxed) / 1000
                );
            }
            if elapsed.as_millis() > 50 {
                tracing::debug!(
                    "timing slow try_fold span={} {}ms result={}",
                    call.span.start,
                    elapsed.as_millis(),
                    result.is_some()
                );
            }
        }
        result
    }

    fn try_fold_in(
        &mut self,
        call: &'a CallExpression<'a>,
        restore: &mut Vec<(String, Option<Value>)>,
    ) -> Option<String> {
        if call.optional {
            return None;
        }
        // Obfuscators bind decoders to short aliases (`const a = decoder;`) and
        // call through the alias. Resolve the alias through the lexical scope
        // chain; the interpreter has already defined every pure decoder at the
        // root, so the root name is all it needs.
        let mut root: Option<String> = None;
        let mut declaration: Option<&'a Function<'a>> = None;
        let mut decl_scope: Option<usize> = None;
        let mut method_call: Option<(&'a Expression<'a>, String)> = None;
        let _t_alias = phase_timer(&T_ALIAS);
        match &call.callee {
            Expression::Identifier(identifier) => {
                let name = identifier.name.as_str();
                match self.visible(name) {
                    // A function declared in an enclosing body wins over a
                    // root alias. Bundles reuse `r`, `n`, `t` in every nested
                    // function, so the nearest declaration is the only correct
                    // reading of the call.
                    Visible::One(scope, function) => {
                        // A parameter or a `var` in a nearer body shadows the
                        // declaration even though that body declares no
                        // function of this name. Also verify `SymbolId` so a
                        // block-scoped `let`/`const` shadow is never misattributed.
                        if self.scopes[scope + 1..]
                            .iter()
                            .any(|inner| inner.bindings.contains_key(name))
                        {
                            return None;
                        }
                        if let Some(ref_id) = identifier.reference_id.get()
                            && let Some(ref_sym) =
                                self.semantic.scoping().get_reference(ref_id).symbol_id()
                            && let Some(fn_sym) =
                                function.id.as_ref().and_then(|id| id.symbol_id.get())
                            && ref_sym != fn_sym
                        {
                            return None;
                        }
                        declaration = Some(function);
                        decl_scope = Some(scope);
                    }
                    // The same body declares the name twice. Semantic
                    // references still identify the exact declaration at this
                    // call site, so trial each scored candidate and keep only
                    // the one matching the reference symbol.
                    Visible::Many => {
                        // Only a scored fallback name has a proven runtime
                        // winner. Ordinary duplicates stay ambiguous.
                        if !self.trial.contains(name) {
                            return None;
                        }
                        let reference_symbol = identifier.reference_id.get().and_then(|ref_id| {
                            self.semantic.scoping().get_reference(ref_id).symbol_id()
                        });
                        let chosen =
                            self.visible_candidates(name)
                                .into_iter()
                                .find(|(_, function)| {
                                    let key = declaration_key(function);
                                    self.trial_declarations.contains(&key)
                                        && reference_symbol.is_some_and(|symbol| {
                                            function.id.as_ref().and_then(|id| id.symbol_id.get())
                                                == Some(symbol)
                                        })
                                });
                        let (scope, function) = chosen?;
                        declaration = Some(function);
                        decl_scope = Some(scope);
                    }
                    Visible::None => {
                        let target = self.alias_root(name)?;
                        if !self.pure.contains(&target) && !is_builtin(&target) {
                            // The alias resolves to a declaration the static
                            // scan could not prove pure. Trial folding still
                            // judges the real call and rolls back any write it
                            // cannot attribute, so use the declaration rather
                            // than refusing the alias outright.
                            let Visible::One(scope, function) = self.visible(&target) else {
                                return None;
                            };
                            let key = declaration_key(function);
                            if !self.pure_declarations.contains(&key)
                                && !self.trial_declarations.contains(&key)
                            {
                                return None;
                            }
                            declaration = Some(function);
                            decl_scope = Some(scope);
                        }
                        root = Some(target);
                    }
                }
            }
            Expression::StaticMemberExpression(member) => {
                if !static_builtin(&member.object, member.property.name.as_str()) {
                    return None;
                }
                method_call = Some((&member.object, member.property.name.to_string()));
            }
            Expression::ComputedMemberExpression(member) => match &member.expression {
                Expression::StringLiteral(literal) => {
                    let name = literal.value.as_str()?;
                    if !static_builtin(&member.object, name) {
                        return None;
                    }
                    method_call = Some((&member.object, name.to_owned()));
                }
                // A computed key can still be a constant expression, for
                // example the JSFuck `[]["at"]["constructor"]`. Evaluating it
                // is safe only when every part is a read of a constant.
                _ if is_constant_callee(&call.callee) => {}
                _ => {
                    return None;
                }
            },
            // A callee built by a constant call, such as
            // `Function("return eval")()`, is also safe to evaluate.
            _ if is_constant_callee(&call.callee) => {}
            _ => {
                return None;
            }
        }

        drop(_t_alias);
        // Reject calls with any non-constant / impure argument syntactically
        // BEFORE running the prelude or seeding closure literals. Allow pure
        // partial arguments (Blueprint E: `Value::Unknown(SymbolicHint)`) only
        // for known declarations/roots with at least one concrete/foldable arg
        // or a compact pure/trial function (`<= 4` params).
        let is_known_partial_callee = method_call.is_none()
            && call.arguments.len() <= 8
            && (declaration.is_some_and(|f| {
                let k = declaration_key(f);
                self.pure_declarations.contains(&k) || self.trial_declarations.contains(&k)
            }) || root
                .as_deref()
                .is_some_and(|n| self.pure.contains(n) || self.trial.contains(n)));
        if !call.arguments.iter().all(|argument| {
            argument.as_expression().is_some_and(|expr| {
                self.is_foldable_argument(expr)
                    || (is_known_partial_callee && is_pure_partial_arg(expr))
            })
        }) {
            return None;
        }
        let _t_prelude = phase_timer(&T_PRELUDE);
        self.ensure_prelude();
        if self.disabled {
            return None;
        }
        drop(_t_prelude);
        // Seed closure constants needed strictly to evaluate the call's
        // receiver and arguments, then immediately restore them BEFORE running
        // the callee body so call-site locals (e.g. an inner `o` or `h`) never
        // overwrite an outer callee's lexical bindings in flat scope 0.
        let mut arg_restore = Vec::new();
        let _t_seed = phase_timer(&T_SEED);
        self.seed_call_closure(call, &mut arg_restore);
        drop(_t_seed);
        let method_call = match method_call {
            Some((receiver, name)) => {
                let _t_method = phase_timer(&T_METHOD);
                let receiver = match self.machine.eval_expression(receiver, 0) {
                    Ok(value) => value,
                    Err(_) => {
                        self.restore_globals(arg_restore);
                        return None;
                    }
                };
                drop(_t_method);
                Some((receiver, name))
            }
            None => None,
        };
        let mut arguments = Vec::with_capacity(call.arguments.len());
        let mut has_unknown_arg = false;
        let mut concrete_args = 0usize;
        let _t_args = phase_timer(&T_ARGS);
        for argument in &call.arguments {
            let Some(expression) = argument.as_expression() else {
                self.restore_globals(arg_restore);
                return None;
            };
            if let Some(value) = self.constant_argument_at(expression, true) {
                concrete_args += 1;
                arguments.push(value);
            } else if is_known_partial_callee && is_pure_partial_arg(expression) {
                has_unknown_arg = true;
                let hint = infer_partial_hint(expression);
                arguments.push(self.machine.make_unknown(hint));
            } else {
                self.restore_globals(arg_restore);
                return None;
            }
        }
        drop(_t_args);
        self.restore_globals(arg_restore);
        if has_unknown_arg && concrete_args == 0 {
            return None;
        }
        // Every argument resolved to a constant; now seed only non-shadowed
        // closure constants belonging to `declaration`'s own lexical scope.
        let _t_seed_decl = phase_timer(&T_SEED);
        self.seed_declaration_closure(call.span.start, declaration, decl_scope, restore);
        drop(_t_seed_decl);

        let key = declaration.map(declaration_key);
        let root_name = root.clone();
        let mut trial = false;
        let value = if let Some((receiver, method_name)) = method_call {
            match self.machine.call_method(receiver, &method_name, arguments) {
                Ok(value) => value,
                Err(_) => return None,
            }
        } else {
            let callee = match (declaration, root) {
                (Some(function), _) => {
                    let decl_key = declaration_key(function);
                    let is_pure = self.pure_declarations.contains(&decl_key);
                    // Only run path-sensitivity when static whole-function purity
                    // did not already approve this declaration.
                    let decl_name = function
                        .id
                        .as_ref()
                        .map(|id| id.name.as_str())
                        .or(root_name.as_deref())
                        .unwrap_or("");
                    let foldable = if is_pure || has_unknown_arg {
                        false
                    } else {
                        let _t_path = phase_timer(&T_PATH);
                        self.path_is_foldable(decl_name, function, &arguments)
                    };
                    if fold_debug_enabled() {
                        tracing::debug!(
                            "deobf: decl fold name={:?} pure={is_pure} trial={} foldable={foldable}",
                            function.id.as_ref().map(|id| id.name.as_str()),
                            self.trial_declarations.contains(&decl_key)
                        );
                    }
                    if has_unknown_arg {
                        if !is_pure && !self.trial_declarations.contains(&decl_key) {
                            return None;
                        }
                        trial = true;
                        self.machine.begin_trial();
                    } else if !is_pure && !foldable {
                        if !self.trial_declarations.contains(&decl_key) {
                            if fold_debug_enabled() {
                                tracing::debug!("deobf: fold skip not pure/trial/foldable");
                            }
                            return None;
                        }
                        trial = true;
                        self.machine.begin_trial();
                    }
                    let _t_funcval = phase_timer(&T_FUNCVAL);
                    // When a top-level function declaration was hoisted into root
                    // scope 0 and later self-reassigned during the prelude (e.g.
                    // `function tableFn() { var a = [...]; tableFn = () => a; return tableFn(); }`),
                    // use the live root binding instead of re-instantiating the
                    // original AST, which would allocate a fresh unrotated array
                    // and overwrite the rotated binding.
                    let live_root = (!decl_name.is_empty()
                        && matches!(self.visible(decl_name), Visible::One(0, _)))
                    .then(|| self.machine.lookup(0, decl_name))
                    .flatten()
                    .filter(|value| matches!(value, Value::Function(_)));
                    let func_val = match live_root {
                        Some(value) => Ok(value),
                        None => self.machine.function_value(function),
                    };
                    match func_val {
                        Ok(value) => value,
                        Err(error) => {
                            if fold_debug_enabled() {
                                tracing::debug!("deobf: function_value failed: {error:?}");
                            }
                            if trial {
                                self.machine.rollback_trial();
                            }
                            return None;
                        }
                    }
                }
                (None, Some(name)) => {
                    if has_unknown_arg || (!self.pure.contains(&name) && self.trial.contains(&name))
                    {
                        trial = true;
                        self.machine.begin_trial();
                    }
                    match self.machine.lookup(0, &name) {
                        Some(value) => value,
                        None => {
                            if trial {
                                self.machine.rollback_trial();
                            }
                            return None;
                        }
                    }
                }
                (None, None) => match self.machine.eval_expression(&call.callee, 0) {
                    Ok(value) => value,
                    Err(error) => {
                        if debug_enabled() {
                            tracing::debug!(
                                "deobf: callee eval failed span={} err={:?}",
                                call.span.start,
                                error
                            );
                        }
                        return None;
                    }
                },
            };
            let _t_callval = phase_timer(&T_CALLVAL);
            match self.machine.call_value(callee, arguments.clone()) {
                Ok(value) => value,
                Err(error) => {
                    // The callee and every argument are constants even though
                    // the call itself is outside the model (for example
                    // `eval` running host code). Preserve the call by writing
                    // the constant pieces back in its place.
                    if let Some(text) = self.constant_subexpression_call(callee, &arguments) {
                        if trial {
                            self.machine.rollback_trial();
                        }
                        if fold_debug_enabled() {
                            // `char_indices` keeps the truncation on a
                            // character boundary; `&text[..120]` panics when
                            // byte 120 lands inside a multi-byte character.
                            let text: &str = text
                                .char_indices()
                                .nth(120)
                                .map_or(text.as_str(), |(end, _)| &text[..end]);
                            tracing::debug!("deobf: constant call rewrite => {text}");
                        }
                        return Some(text);
                    }
                    if fold_debug_enabled() {
                        let start = call.span.start as usize;
                        let end = (call.span.end as usize).min(self.source.len());
                        let text = self.source.get(start..end).unwrap_or("");
                        let text: &str = text
                            .char_indices()
                            .nth(120)
                            .map_or(text, |(end, _)| &text[..end]);
                        tracing::debug!(
                            "deobf: fold call failed trial={trial} decl={:?}: {error:?} at {text}",
                            declaration
                                .and_then(|f| f.id.as_ref())
                                .map(|i| i.name.as_str())
                        );
                    }
                    if trial {
                        self.machine.rollback_trial();
                    }
                    return None;
                }
            }
        };
        if fold_debug_enabled() {
            let start = call.span.start as usize;
            let end = (call.span.end as usize).min(self.source.len());
            let text = self.source.get(start..end).unwrap_or("");
            let text = text
                .char_indices()
                .nth(80)
                .map_or(text, |(end, _)| &text[..end]);
            tracing::debug!("deobf: folded call {text} => {value:?}");
        }
        if crate::eval::Machine::is_unknown(value)
            || (has_unknown_arg && matches!(value, Value::Undefined))
        {
            if trial {
                self.machine.rollback_trial();
            }
            return None;
        }
        let Some(text) = self.machine.render(value) else {
            if trial {
                self.machine.rollback_trial();
            }
            return None;
        };
        if trial {
            // Trial folding keeps the call only when every write it made is
            // owned by the folded declaration or by this evaluation.
            let mut private = if let Some(key) = key {
                self.private_tables.get(&key).cloned().unwrap_or_default()
            } else {
                BTreeSet::new()
            };
            // A decoder memoises its cache on its own function object. Those
            // writes are owned by the declaration, which the scaffold pass
            // removes once every call is folded. A root-installed trial binding
            // uses its own name as the holder.
            if let Some(function) = declaration {
                if let Some(name) = function
                    .id
                    .as_ref()
                    .map(|id| id.name.as_str())
                    .or(root_name.as_deref())
                {
                    if fold_debug_enabled() {
                        tracing::debug!("deobf: private insert name={name}");
                    }
                    private.insert(name.to_owned());
                }
            } else if let Some(name) = root_name.clone() {
                if fold_debug_enabled() {
                    tracing::debug!("deobf: private insert root name={name}");
                }
                private.insert(name);
            }
            if !self.machine.trial_allows(&private) {
                if fold_debug_enabled() {
                    tracing::debug!("deobf: trial not allowed private={:?}", private);
                }
                self.machine.rollback_trial();
                return None;
            }
            self.machine.commit_trial();
        }
        Some(self.rendered_in_context(text, call.span))
    }

    /// Replaces a constant-opcode dispatcher call with the arm it selects.
    ///
    /// Unlike [`Self::try_fold`], the arguments are runtime expressions. The
    /// replacement is an expression from the callee, not a computed value, so
    /// it is only produced when the arm is pure and the arguments are simple
    /// reads. [`specialize`] holds the relocation checks.
    pub(crate) fn try_specialize(&mut self, call: &'a CallExpression<'a>) -> Option<String> {
        if call.optional {
            return None;
        }
        let Expression::Identifier(identifier) = &call.callee else {
            return None;
        };
        let name = identifier.name.as_str();
        // Only a declaration visible in an enclosing body is a candidate. An
        // alias or a root lookup would make the parameter list ambiguous.
        let Visible::One(scope, function) = self.visible(name) else {
            return None;
        };
        if self.scopes[scope + 1..]
            .iter()
            .any(|inner| inner.bindings.contains_key(name))
        {
            return None;
        }
        let decl_key = declaration_key(function);
        let params = if let Some(cached) = self.params_cache.get(&decl_key) {
            cached.clone()?
        } else {
            let computed = specialize::parameters(function);
            self.params_cache.insert(decl_key, computed.clone());
            computed?
        };

        let mut arguments = Vec::with_capacity(call.arguments.len());
        for argument in &call.arguments {
            let expression = argument.as_expression()?;
            arguments.push(expression);
        }

        // A placeholder is safe only for parameters no expression before the
        // selected arm reads, which `earlier_reads_only_known` checks next.
        let argument_values: Vec<Option<Value>> = arguments
            .iter()
            .map(|expression| self.constant_argument(expression))
            .collect();
        argument_values.first().copied().flatten()?;
        let values: Vec<Value> = argument_values
            .iter()
            .map(|value| value.unwrap_or(Value::Undefined))
            .collect();
        let known: Vec<bool> = (0..params.names.len())
            .map(|index| argument_values.get(index).is_none_or(Option::is_some))
            .collect();

        let (expressions, _) =
            crate::analysis::path::select_with_bindings(self.machine, function, &values)?;
        // The selector records every expression the path executes: statement
        // initializers and condition tests first, then the returned
        // expression. Dropping the earlier ones is only safe when they have no
        // effects, so they must all be selection-safe. The last expression is
        // the arm that moves to the call site.
        let (selected, earlier) = expressions.split_last()?;
        if !earlier
            .iter()
            .all(|expression| crate::analysis::path::selection_safe(expression))
        {
            return None;
        }
        if !specialize::earlier_reads_only_known(earlier, &params, &known) {
            return None;
        }
        let selected = *selected;
        let references = specialize::analyze(selected, &params, self.semantic)?;
        if !specialize::arguments_relocatable(&arguments, &references, selected, self.semantic) {
            return None;
        }
        // A body local stays behind when the arm moves. A free name shadowed
        // between the declaration and the call site would resolve differently
        // after the move.
        if references
            .free
            .iter()
            .any(|free| params.locals.contains(free))
        {
            return None;
        }
        for free in &references.free {
            if self.scopes[scope + 1..]
                .iter()
                .any(|inner| inner.bindings.contains_key(free))
                || self.bodies[scope + 1..]
                    .iter()
                    .any(|inner| inner.functions.contains_key(free))
            {
                return None;
            }
        }

        let key = declaration_key(function);
        let name = function.id.as_ref().map_or("", |id| id.name.as_str());
        let base = self.cached_scan_base(name, function)?;
        // The selected arm may have effects, so the purity scan no longer
        // gates it. It is still run to follow self-calls; a declaration with no
        // private tables is scanned with an empty set.
        let empty = BTreeSet::new();
        let private = self.private_tables.get(&key).unwrap_or(&empty);
        let scan = purity::scan_path_with_base(
            base,
            function,
            private,
            expressions.as_slice(),
            self.constant_strings,
        );
        // The arm itself may have effects; it runs at the call site instead of
        // inside the dispatcher, which is unobservable as long as every
        // argument is stable. Self-calls stay refused: the selector may have
        // followed them, so the last expression could come from a recursive
        // invocation rather than from this arm.
        if !scan.self_calls.is_empty() {
            return None;
        }

        let text = specialize::render(self.source, &references, &params, &arguments)?;
        let length = call.span.end.saturating_sub(call.span.start) as usize;
        // Keep a large arm from turning every call site into a copy of the
        // dispatcher. Small arms are where specialization pays off.
        if text.len() > length.saturating_mul(2).saturating_add(64) {
            return None;
        }
        Some(text)
    }

    /// Rewrites a call whose callee and arguments are constants but whose body
    /// the model cannot run.
    ///
    /// `eval` is the common case: the payload is a constant string, but running
    /// it may reach a host global. Preserving the call keeps the semantics and
    /// still replaces the JSFuck bootstrap with one readable call.
    fn constant_subexpression_call(&self, callee: Value, arguments: &[Value]) -> Option<String> {
        if !matches!(callee, Value::Builtin(Builtin::Eval | Builtin::Function)) {
            return None;
        }
        let callee = self.machine.render(callee)?;
        let mut rendered = Vec::with_capacity(arguments.len());
        for value in arguments {
            rendered.push(self.machine.render(*value)?);
        }
        Some(format!("{callee}({})", rendered.join(", ")))
    }

    /// Parenthesizes a numeric replacement that would otherwise merge with
    /// the surrounding source.
    ///
    /// `-1.toFixed(...)` is a syntax error: the lexer takes `1.` as the number
    /// and rejects the identifier after it. The same replacement after a `-`
    /// would turn into a decrement (`a--1`), and `-1[0]` negates the member
    /// read instead of reading from the number. Only the rendered forms that
    /// can collide need brackets; wrapping every number would clutter the
    /// output for no benefit.
    pub(crate) fn rendered_in_context(&self, text: String, span: Span) -> String {
        let negative = text.starts_with('-');
        let integer = text.starts_with(|character: char| character.is_ascii_digit())
            && !text.contains(['.', 'e', 'E', 'x', 'X']);
        if !negative && !integer {
            return text;
        }
        let before = self.source[..span.start as usize].chars().next_back();
        // Whitespace between the replacement and a following member access
        // does not separate them: `-1 .toString()` still negates the result
        // of `1 .toString()`. Look at the next significant character.
        let after = self.source[span.end as usize..]
            .chars()
            .find(|character| !character.is_whitespace());
        let collision = (negative
            && (before == Some('-') || matches!(after, Some('.' | '[' | '*'))))
            || (integer && after == Some('.'));
        if collision { format!("({text})") } else { text }
    }
}

/// True when evaluating a callee expression cannot have side effects and is
/// therefore safe to run during a fold.
fn is_constant_callee(expression: &Expression<'_>) -> bool {
    match expression {
        Expression::CallExpression(call) => {
            let callee_ok = match &call.callee {
                Expression::Identifier(id) => id.name.as_str() == "Function",
                other => is_constant_callee(other),
            };
            callee_ok
                && call
                    .arguments
                    .iter()
                    .all(|arg| arg.as_expression().is_some_and(is_constant_callee))
        }
        Expression::ParenthesizedExpression(paren) => is_constant_callee(&paren.expression),
        Expression::UnaryExpression(unary) => {
            unary.operator != oxc_syntax::operator::UnaryOperator::Delete
                && is_constant_callee(&unary.argument)
        }
        Expression::BinaryExpression(binary) => {
            is_constant_callee(&binary.left) && is_constant_callee(&binary.right)
        }
        Expression::LogicalExpression(logical) => {
            is_constant_callee(&logical.left) && is_constant_callee(&logical.right)
        }
        Expression::ConditionalExpression(conditional) => {
            is_constant_callee(&conditional.test)
                && is_constant_callee(&conditional.consequent)
                && is_constant_callee(&conditional.alternate)
        }
        Expression::SequenceExpression(sequence) => {
            sequence.expressions.iter().all(is_constant_callee)
        }
        Expression::StaticMemberExpression(member) => is_constant_callee(&member.object),
        Expression::ComputedMemberExpression(member) => {
            is_constant_callee(&member.object) && is_constant_callee(&member.expression)
        }
        Expression::TemplateLiteral(template) => {
            template.expressions.iter().all(is_constant_callee)
        }
        Expression::ArrayExpression(array) => array.elements.iter().all(|element| {
            !matches!(element, ArrayExpressionElement::SpreadElement(_))
                && element.as_expression().is_some_and(is_constant_callee)
        }),
        Expression::ObjectExpression(object) => {
            object.properties.iter().all(|property| match property {
                ObjectPropertyKind::ObjectProperty(property) => {
                    !property.computed
                        && !property.method
                        && property.kind == PropertyKind::Init
                        && is_constant_callee(&property.value)
                }
                ObjectPropertyKind::SpreadProperty(_) => false,
            })
        }
        Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_)
        | Expression::BigIntLiteral(_)
        | Expression::RegExpLiteral(_) => true,
        Expression::Identifier(id) => matches!(
            id.name.as_str(),
            "undefined"
                | "NaN"
                | "Infinity"
                | "Function"
                | "String"
                | "Array"
                | "Object"
                | "Number"
                | "Boolean"
                | "Math"
                | "JSON"
                | "RegExp"
                | "Uint8Array"
                | "TextDecoder"
                | "TextEncoder"
        ),
        _ => false,
    }
}

/// True when `expression` is a pure side-effect-free partial argument that
/// can be safely over-approximated with [`crate::eval::Value::Unknown`].
fn is_pure_partial_arg(expression: &Expression<'_>) -> bool {
    match crate::util::strip_parens(expression) {
        Expression::Identifier(_)
        | Expression::NumericLiteral(_)
        | Expression::StringLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_)
        | Expression::BigIntLiteral(_) => true,
        Expression::UnaryExpression(unary) => {
            unary.operator != oxc_syntax::operator::UnaryOperator::Delete
                && is_pure_partial_arg(&unary.argument)
        }
        Expression::BinaryExpression(binary) => {
            is_pure_partial_arg(&binary.left) && is_pure_partial_arg(&binary.right)
        }
        Expression::LogicalExpression(logical) => {
            is_pure_partial_arg(&logical.left) && is_pure_partial_arg(&logical.right)
        }
        Expression::ConditionalExpression(cond) => {
            is_pure_partial_arg(&cond.test)
                && is_pure_partial_arg(&cond.consequent)
                && is_pure_partial_arg(&cond.alternate)
        }
        Expression::TemplateLiteral(tpl) => tpl.expressions.iter().all(is_pure_partial_arg),
        _ => false,
    }
}

fn infer_partial_hint(expression: &Expression<'_>) -> crate::eval::SymbolicHint {
    use crate::analysis::domain::JsTypeBitset;
    use oxc_syntax::operator::{BinaryOperator, UnaryOperator};

    let ty = match crate::util::strip_parens(expression) {
        Expression::UnaryExpression(u) => match u.operator {
            UnaryOperator::BitwiseNot => JsTypeBitset::INT32,
            UnaryOperator::LogicalNot => JsTypeBitset::BOOL,
            UnaryOperator::Typeof => JsTypeBitset::STRING,
            UnaryOperator::UnaryPlus | UnaryOperator::UnaryNegation => JsTypeBitset::NUMBER,
            UnaryOperator::Void => JsTypeBitset::UNDEFINED,
            UnaryOperator::Delete => JsTypeBitset::BOOL,
        },
        Expression::BinaryExpression(b) => match b.operator {
            BinaryOperator::BitwiseAnd
            | BinaryOperator::BitwiseOR
            | BinaryOperator::BitwiseXOR
            | BinaryOperator::ShiftLeft
            | BinaryOperator::ShiftRight => JsTypeBitset::INT32,
            BinaryOperator::ShiftRightZeroFill
            | BinaryOperator::Subtraction
            | BinaryOperator::Multiplication
            | BinaryOperator::Division
            | BinaryOperator::Remainder
            | BinaryOperator::Exponential => JsTypeBitset::NUMBER,
            BinaryOperator::Addition => {
                if matches!(
                    crate::util::strip_parens(&b.left),
                    Expression::StringLiteral(_) | Expression::TemplateLiteral(_)
                ) || matches!(
                    crate::util::strip_parens(&b.right),
                    Expression::StringLiteral(_) | Expression::TemplateLiteral(_)
                ) {
                    JsTypeBitset::STRING
                } else {
                    JsTypeBitset::EMPTY
                }
            }
            BinaryOperator::StrictEquality
            | BinaryOperator::StrictInequality
            | BinaryOperator::Equality
            | BinaryOperator::Inequality
            | BinaryOperator::LessThan
            | BinaryOperator::LessEqualThan
            | BinaryOperator::GreaterThan
            | BinaryOperator::GreaterEqualThan
            | BinaryOperator::In
            | BinaryOperator::Instanceof => JsTypeBitset::BOOL,
        },
        Expression::TemplateLiteral(_) => JsTypeBitset::STRING,
        _ => JsTypeBitset::EMPTY,
    };
    crate::eval::SymbolicHint {
        ty,
        ..Default::default()
    }
}
