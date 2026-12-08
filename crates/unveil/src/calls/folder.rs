use super::*;

#[derive(Default)]
pub(crate) struct ReferenceScan {
    /// Every reference to each name, so a candidate declarator can tell an
    /// outside read apart from a read inside another removable initializer.
    pub(crate) names: BTreeMap<String, Vec<Span>>,
}

impl<'a> Visit<'a> for ReferenceScan {
    fn visit_identifier_reference(&mut self, identifier: &IdentifierReference<'a>) {
        self.names
            .entry(identifier.name.as_str().to_owned())
            .or_default()
            .push(identifier.span);
    }
}

/// Collects the names an expression reads.
#[derive(Default)]
pub(crate) struct IdentifierNames(pub(crate) Vec<String>);

impl<'a> Visit<'a> for IdentifierNames {
    fn visit_identifier_reference(&mut self, identifier: &IdentifierReference<'a>) {
        self.0.push(identifier.name.as_str().to_owned());
    }
}

/// Collects AST-borrowed identifier slices without allocating per name.
#[derive(Default)]
pub(crate) struct IdentifierSlices<'a>(pub(crate) Vec<&'a str>);

impl<'a> Visit<'a> for IdentifierSlices<'a> {
    fn visit_identifier_reference(&mut self, identifier: &IdentifierReference<'a>) {
        self.0.push(identifier.name.as_str());
    }
}

pub(crate) fn bindings_observable(source: &str) -> bool {
    source.contains("eval(") || source.contains("with(") || source.contains("with (")
}

pub(crate) fn is_builtin(name: &str) -> bool {
    matches!(
        name,
        "parseInt"
            | "parseFloat"
            | "isNaN"
            | "isFinite"
            | "Number"
            | "String"
            | "Boolean"
            | "atob"
            | "btoa"
            | "decodeURI"
            | "decodeURIComponent"
            | "encodeURI"
            | "encodeURIComponent"
            | "unescape"
            | "escape"
            | "RegExp"
            | "Function"
            | "eval"
    )
}

/// Globals the interpreter models in its root scope. References to these are
/// safe even though they are not declared in the source.
pub(crate) fn is_allowed_global(name: &str) -> bool {
    is_builtin(name)
        || matches!(
            name,
            "undefined"
                | "NaN"
                | "Infinity"
                | "Math"
                | "Array"
                | "Object"
                | "JSON"
                | "RegExp"
                | "Uint8Array"
                | "Uint16Array"
                | "Int32Array"
                | "Uint32Array"
                | "pako"
                | "zlib"
                | "TextDecoder"
                | "TextEncoder"
                | "Proxy"
                | "globalThis"
        )
}

/// Function declarations that are visible directly in one function body.
///
/// Bundles reuse short names (`function r`) in independent scopes. Resolving a
/// call through this stack selects the declaration the source actually sees;
/// only when the name is not bound locally does it fall back to an alias or a
/// root-level decoder.
#[derive(Default)]
pub(crate) struct DeclScope<'a> {
    pub(crate) functions: BTreeMap<String, Vec<&'a Function<'a>>>,
    pub(crate) literals: Vec<(String, &'a Expression<'a>, Span)>,
    /// Literal initializers grouped by name for span-bounded lookup.
    pub(crate) literal_index: BTreeMap<String, Vec<(Span, &'a Expression<'a>)>>,
    pub(crate) bound: BTreeSet<String>,
    /// Names assigned or property-mutated anywhere inside this body.
    pub(crate) mutated: BTreeSet<String>,
}

impl<'a> DeclScope<'a> {
    pub(crate) fn for_statements(statements: &'a [Statement<'a>]) -> Self {
        let mut functions: BTreeMap<String, Vec<&Function<'a>>> = BTreeMap::new();
        let mut literals = Vec::new();
        let mut bound = BTreeSet::new();
        let mut writes = MutationScan::default();
        for statement in statements {
            writes.visit_statement(statement);
        }
        for statement in statements {
            match statement {
                Statement::FunctionDeclaration(function) => {
                    let Some(id) = &function.id else {
                        continue;
                    };
                    let name = id.name.as_str().to_owned();
                    bound.insert(name.clone());
                    functions.entry(name).or_default().push(function);
                }
                Statement::VariableDeclaration(declaration) => {
                    for declarator in &declaration.declarations {
                        let BindingPattern::BindingIdentifier(identifier) = &declarator.id else {
                            continue;
                        };
                        let name = identifier.name.as_str().to_owned();
                        bound.insert(name.clone());
                        if let Some(init) = &declarator.init
                            && !writes.names.contains(&name)
                        {
                            if let Expression::FunctionExpression(function) =
                                crate::util::strip_parens(init)
                            {
                                functions.entry(name).or_default().push(function);
                            } else if crate::util::is_pure_expression(init) {
                                literals.push((name, init, declarator.span));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        let mut literal_index: BTreeMap<String, Vec<(Span, &'a Expression<'a>)>> = BTreeMap::new();
        for (name, init, span) in &literals {
            literal_index
                .entry(name.clone())
                .or_default()
                .push((*span, *init));
        }
        Self {
            functions,
            literals,
            bound,
            literal_index,
            mutated: writes.names,
        }
    }

    /// Records the parameters of the function whose body this scope describes.
    ///
    /// A callee declared in the body can read them, but their values are only
    /// known while the function runs, so they hide outer constants without
    /// supplying a replacement.
    pub(crate) fn with_params(mut self, params: &'a FormalParameters<'a>) -> Self {
        for parameter in &params.items {
            if let BindingPattern::BindingIdentifier(identifier) = &parameter.pattern {
                self.bound.insert(identifier.name.as_str().to_owned());
            }
        }
        if let Some(rest) = &params.rest
            && let BindingPattern::BindingIdentifier(identifier) = &rest.rest.argument
        {
            self.bound.insert(identifier.name.as_str().to_owned());
        }
        self
    }
}

/// Outcome of resolving a name in the lexical scope stack.
#[derive(Clone, Copy)]
pub(crate) enum Visible<'a> {
    /// The declaration and the index of the scope that binds it.
    One(usize, &'a Function<'a>),
    /// Two declarations in the same scope shadow the root decoder; the call is
    /// not safe to fold without block-level scope information.
    Many,
    None,
}

pub(crate) struct CallFolder<'m, 'a, 'b> {
    pub(crate) machine: &'m mut Machine<'a>,
    pub(crate) program: &'a Program<'a>,
    /// Original text, so a replacement can be rendered safely in place.
    pub(crate) source: &'a str,
    /// Semantic model used to bind a reference to the exact symbol it reads.
    pub(crate) semantic: &'b Semantic<'a>,
    /// Constant values keyed by symbol, so shadowed names cannot alias.
    pub(crate) symbol_constants: &'b SymbolConstants,
    /// Evaluated on the first fold candidate.
    ///
    /// The rotation prologue is the expensive part of a round, and later
    /// rounds have nothing left to fold. Running it only when a decoder call
    /// is actually evaluated keeps those rounds cheap without changing what a
    /// round can fold.
    pub(crate) prelude: Option<Prelude>,
    /// Set when the lazy prelude failed: stop folding and let the caller roll
    /// back the edits already produced.
    pub(crate) disabled: bool,
    pub(crate) edits: &'b mut Vec<Edit>,
    pub(crate) stats: &'b mut Stats,
    /// Names with exactly one pure declaration, usable as root lookups.
    pub(crate) pure: &'b BTreeSet<String>,
    pub(crate) trial: &'b BTreeSet<String>,
    /// Primitive bindings with exactly one value, usable as call arguments.
    pub(crate) root_constants: &'b BTreeSet<String>,
    /// String values of those constants, for resolving computed keys.
    pub(crate) constant_strings: &'b BTreeMap<String, String>,
    /// Spans of every declaration that may be invoked directly.
    pub(crate) pure_declarations: &'b BTreeSet<DeclKey>,
    /// Declarations that may be evaluated once with mutation tracking even
    /// when static purity cannot prove them harmless.
    pub(crate) trial_declarations: &'b BTreeSet<DeclKey>,
    /// Tables referenced only inside each declaration, keyed by its span.
    pub(crate) private_tables: &'b BTreeMap<DeclKey, BTreeSet<String>>,
    /// Immutable bindings read only inside each declaration, keyed by its span.
    pub(crate) private_reads: &'b BTreeMap<DeclKey, BTreeSet<String>>,
    /// Unshadowed prelude-populated lookup tables (`table_name -> init_fn_names`).
    pub(crate) prelude_tables: &'b BTreeMap<String, BTreeSet<String>>,
    /// Lexical alias scopes from the program down to the current function.
    pub(crate) scopes: Vec<AliasScope>,
    /// Function declarations visible in each enclosing body.
    pub(crate) bodies: Vec<DeclScope<'a>>,
    /// Literal constants installed for the fold currently in progress.
    pub(crate) seeded: BTreeSet<String>,
    /// Cache for alias resolution by innermost scope pointer and name.
    pub(crate) alias_cache: BTreeMap<(usize, String), Option<String>>,
    /// Cache for declaration lookup by innermost scope and name.
    pub(crate) visible_cache: BTreeMap<(usize, String), Visible<'a>>,
    /// Names bound by any scope on the current lexical stack.
    pub(crate) scope_bound: BTreeSet<String>,
    /// Added names for each pushed scope, for restoring `scope_bound`.
    pub(crate) scope_bound_stack: Vec<Vec<String>>,
    /// Cached identifier references per declaration body, so `seed_closure`
    /// never re-walks the same function AST on every call site.
    pub(crate) decl_idents_cache: std::collections::HashMap<DeclKey, Vec<&'a str>>,
    /// Cached `purity::ScanBase` per declaration so `path_is_foldable` and
    /// `try_specialize` never re-scan a dispatcher's entire body per call site.
    pub(crate) scan_base_cache: std::collections::HashMap<DeclKey, Option<purity::ScanBase>>,
    /// Cached `specialize::Parameters` per declaration so `try_specialize`
    /// never runs `AliasScope::for_function` on the same dispatcher repeatedly.
    pub(crate) params_cache: std::collections::HashMap<DeclKey, Option<specialize::Parameters<'a>>>,
    /// Per-pass memoization of `path_is_foldable` for primitive argument tuples
    /// when no closure constants are temporarily seeded.
    pub(crate) path_foldable_cache: std::collections::HashMap<(DeclKey, Vec<u64>), bool>,
    pub(crate) skip: &'b [Span],
}

impl<'a> Visit<'a> for CallFolder<'_, 'a, '_> {
    fn visit_program(&mut self, program: &Program<'a>) {
        let scope = AliasScope::for_program(program);
        let bindings = scope.bindings.clone();
        self.scopes.push(scope);
        self.push_scope_bound(&bindings);
        self.bodies
            .push(DeclScope::for_statements(&self.program.body));
        walk::walk_program(self, program);
        self.bodies.pop();
        self.scopes.pop();
        self.pop_scope_bound();
    }

    fn visit_function(&mut self, function: &Function<'a>, flags: ScopeFlags) {
        let function = self.alloc(function);
        let scope = AliasScope::for_function(function);
        let bindings = scope.bindings.clone();
        self.scopes.push(scope);
        self.push_scope_bound(&bindings);
        let body = function
            .body
            .as_deref()
            .map_or_else(DeclScope::default, |body| {
                DeclScope::for_statements(&body.statements).with_params(&function.params)
            });
        self.bodies.push(body);
        walk::walk_function(self, function, flags);
        self.bodies.pop();
        self.scopes.pop();
        self.pop_scope_bound();
    }

    fn visit_arrow_function_expression(&mut self, function: &ArrowFunctionExpression<'a>) {
        let function = self.alloc(function);
        let scope = AliasScope::for_arrow(function);
        let bindings = scope.bindings.clone();
        self.scopes.push(scope);
        self.push_scope_bound(&bindings);
        let body = match &function.body {
            ArrowFunctionBody::FunctionBody(body) => {
                DeclScope::for_statements(&body.statements).with_params(&function.params)
            }
            _ => DeclScope::default().with_params(&function.params),
        };
        self.bodies.push(body);
        walk::walk_arrow_function_expression(self, function);
        self.bodies.pop();
        self.scopes.pop();
        self.pop_scope_bound();
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if self.disabled {
            return;
        }
        let call = self.alloc(call);
        // `timing_enabled()` caches the environment lookup. This runs for every
        // call node in the file, so an `env::var_os` here was a per-call lock
        // plus allocation even with timing off.
        if timing_enabled() {
            static HEARTBEAT: std::sync::atomic::AtomicUsize =
                std::sync::atomic::AtomicUsize::new(0);
            let count = HEARTBEAT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if count.is_multiple_of(200_000) {
                tracing::debug!("heartbeat calls={count} span={:?}", call.span);
            }
        }
        if self
            .skip
            .iter()
            .any(|span| crate::util::contains(*span, call.span))
        {
            return;
        }
        if let Some(text) = self.try_fold(call) {
            self.edits
                .push(Edit::new(call.span.start, call.span.end, text));
            self.stats.calls += 1;
            return;
        }
        if let Some(text) = self.try_specialize(call) {
            self.edits
                .push(Edit::new(call.span.start, call.span.end, text));
            self.stats.specialized += 1;
            return;
        }
        walk::walk_call_expression(self, call);
    }
}

pub(crate) fn static_builtin(object: &Expression<'_>, name: &str) -> bool {
    match object {
        Expression::Identifier(identifier) => match identifier.name.as_str() {
            "String" => matches!(name, "fromCharCode" | "fromCodePoint" | "split"),
            "Math" => matches!(
                name,
                "abs"
                    | "floor"
                    | "ceil"
                    | "round"
                    | "trunc"
                    | "min"
                    | "max"
                    | "pow"
                    | "sqrt"
                    | "imul"
                    | "sign"
                    | "log"
            ),
            "Array" => matches!(name, "isArray" | "from"),
            "Object" => matches!(name, "keys" | "values" | "entries"),
            "JSON" => matches!(name, "parse" | "stringify"),
            "globalThis" => matches!(
                name,
                "atob"
                    | "btoa"
                    | "parseInt"
                    | "parseFloat"
                    | "isNaN"
                    | "isFinite"
                    | "decodeURI"
                    | "decodeURIComponent"
                    | "encodeURI"
                    | "encodeURIComponent"
                    | "unescape"
                    | "escape"
            ),
            "RegExp" => false,
            _ => false,
        },
        Expression::StringLiteral(_) => matches!(
            name,
            "split"
                | "toString"
                | "slice"
                | "substring"
                | "substr"
                | "charAt"
                | "charCodeAt"
                | "codePointAt"
                | "indexOf"
                | "lastIndexOf"
                | "includes"
                | "startsWith"
                | "endsWith"
                | "toUpperCase"
                | "toLowerCase"
                | "trim"
                | "trimStart"
                | "trimEnd"
                | "repeat"
                | "concat"
                | "replace"
                | "padStart"
                | "padEnd"
        ),
        Expression::ArrayExpression(_) => {
            matches!(
                name,
                "reverse" | "join" | "toString" | "slice" | "concat" | "indexOf" | "includes"
            )
        }
        Expression::CallExpression(_) => {
            matches!(name, "split" | "reverse" | "join" | "toString")
        }
        _ => false,
    }
}
