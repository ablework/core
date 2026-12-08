//! Structural detection and extraction of bundled JavaScript modules
//! across Webpack 4/5 (minified bootstraps, sparse arrays, multi-chunk `.push`),
//! Browserify, esbuild (minified `__commonJS`/`__esm`), Turbopack (`TURBOPACK.push`),
//! Metro (`__d`/`__r`), and Rollup/Vite scope-hoisted bundles.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_span::{GetSpan, Span};
use oxc_syntax::scope::ScopeFlags;
use prism::ast_util::property_key_name;

use crate::extract::chunk::is_module_table;

/// One module extracted from a bundle, already wrapped as a CommonJS file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawModule {
    /// Bundler module id, for example `0` or `./src/index.js`.
    pub id: String,
    /// Complete module source, ready to parse and transform.
    pub code: String,
    /// `true` when the input was not a bundle and `code` is the whole file.
    pub standalone: bool,
    /// Name of the factory's `require` parameter (or Turbopack context object).
    pub require_param: Option<String>,
    /// Byte range of the original factory in the input.
    pub original_start: u32,
    pub original_end: u32,
    /// Bytes emitted in `code` before the original factory text begins.
    pub code_prefix: u32,
}

/// Calling convention used by a module factory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallStyle {
    /// `(module, exports, require)`
    Webpack,
    /// `(require, module, exports)`
    Browserify,
    /// `(exports, module)`
    Esbuild,
    /// `() => { ... }` (esbuild `__esm`)
    EsbuildEsm,
    /// `(ctx) => { ... ctx.r(id) ... }`
    Turbopack,
}

impl CallStyle {
    fn standard_params(self) -> &'static [&'static str] {
        match self {
            Self::Webpack => &["module", "exports", "require"],
            Self::Browserify => &["require", "module", "exports"],
            Self::Esbuild => &["exports", "module"],
            Self::EsbuildEsm => &[],
            Self::Turbopack => &["__turbopack_context__"],
        }
    }

    fn detect(
        params: &[Option<String>],
        body: Option<&FunctionBody<'_>>,
        turbopack_hint: bool,
        esm_hint: bool,
    ) -> (Self, Option<String>) {
        if esm_hint && params.is_empty() {
            return (Self::EsbuildEsm, None);
        }
        let head = params
            .first()
            .and_then(Option::as_deref)
            .map(normalize_param)
            .unwrap_or_default();
        if head.contains("require") {
            return (Self::Browserify, params.first().cloned().flatten());
        }
        if head == "exports" || head.ends_with("_exports") {
            return (Self::Esbuild, None);
        }
        if head == "module" {
            return (Self::Webpack, params.get(2).cloned().flatten());
        }

        // Behavioral inference on minified `(e, t, n)` / `(ctx)` parameters.
        if let Some(body) = body {
            let roles = infer_param_roles(params, body);
            if params.len() == 1 && (turbopack_hint || roles.turbopack_ctx == Some(0)) {
                return (Self::Turbopack, params.first().cloned().flatten());
            }
            if roles.require_idx == Some(0) {
                return (Self::Browserify, params.first().cloned().flatten());
            }
            if params.len() == 2 && roles.module_idx == Some(1) && roles.require_idx.is_none() {
                return (Self::Esbuild, None);
            }
            if let Some(req_i) = roles.require_idx {
                return (Self::Webpack, params.get(req_i).cloned().flatten());
            }
        } else if turbopack_hint && params.len() == 1 {
            return (Self::Turbopack, params.first().cloned().flatten());
        }

        (Self::Webpack, params.get(2).cloned().flatten())
    }

    fn require_param(self, params: &[Option<String>]) -> Option<String> {
        match self {
            Self::Webpack => params.get(2).cloned().flatten(),
            Self::Browserify => params.first().cloned().flatten(),
            Self::Esbuild | Self::EsbuildEsm => None,
            Self::Turbopack => params.first().cloned().flatten(),
        }
    }

    fn wrap(
        self,
        text: &str,
        inferred_req: Option<String>,
        params: &[Option<String>],
    ) -> (String, Option<String>) {
        match self {
            Self::Browserify => (
                format!("({text})(require, module, exports);\n"),
                inferred_req
                    .or_else(|| params.first().cloned().flatten())
                    .or_else(|| Some("require".to_owned())),
            ),
            Self::Esbuild => (format!("({text})(module.exports, module);\n"), None),
            Self::EsbuildEsm => (format!("({text})();\n"), None),
            Self::Turbopack => (
                format!(
                    "({text})({{ r: require, i: require, s: function () {{}}, v: function () {{}}, n: function (m) {{ return m; }} }});\n"
                ),
                inferred_req.or_else(|| params.first().cloned().flatten()),
            ),
            Self::Webpack => (
                format!("({text})(module, module.exports, require);\n"),
                inferred_req.or_else(|| params.get(2).cloned().flatten()),
            ),
        }
    }
}

#[derive(Default)]
struct ParamRoles {
    require_idx: Option<usize>,
    module_idx: Option<usize>,
    turbopack_ctx: Option<usize>,
}

fn infer_param_roles(params: &[Option<String>], body: &FunctionBody<'_>) -> ParamRoles {
    let mut name_to_idx = BTreeMap::new();
    for (idx, p) in params.iter().enumerate() {
        if let Some(name) = p {
            name_to_idx.insert(name.as_str(), idx);
        }
    }
    if name_to_idx.is_empty() {
        return ParamRoles::default();
    }
    let mut scan = RoleScan {
        name_to_idx,
        roles: ParamRoles::default(),
    };
    scan.visit_function_body(body);
    scan.roles
}

struct RoleScan<'a> {
    name_to_idx: BTreeMap<&'a str, usize>,
    roles: ParamRoles,
}

impl<'a> Visit<'a> for RoleScan<'_> {
    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        match &call.callee {
            Expression::Identifier(id) if call.arguments.len() == 1 => {
                if let Some(&idx) = self.name_to_idx.get(id.name.as_str())
                    && matches!(
                        call.arguments[0].as_expression(),
                        Some(Expression::StringLiteral(_) | Expression::NumericLiteral(_))
                    )
                {
                    self.roles.require_idx.get_or_insert(idx);
                }
            }
            Expression::StaticMemberExpression(m) => {
                if let Expression::Identifier(obj) = &m.object
                    && let Some(&idx) = self.name_to_idx.get(obj.name.as_str())
                {
                    let prop = m.property.name.as_str();
                    if matches!(prop, "d" | "n" | "r" | "e" | "o") && !call.arguments.is_empty() {
                        if prop == "r" && self.name_to_idx.len() == 1 {
                            self.roles.turbopack_ctx.get_or_insert(idx);
                        } else if !matches!(prop, "r") || call.arguments.len() <= 2 {
                            // `req.r(exports)` or `ctx.r(modId)`
                            if call
                                .arguments
                                .first()
                                .and_then(|a| a.as_expression())
                                .is_some_and(|e| {
                                    matches!(
                                        e,
                                        Expression::StringLiteral(_)
                                            | Expression::NumericLiteral(_)
                                    )
                                })
                                && prop == "r"
                            {
                                self.roles.turbopack_ctx.get_or_insert(idx);
                            } else {
                                self.roles.require_idx.get_or_insert(idx);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_static_member_expression(&mut self, m: &StaticMemberExpression<'a>) {
        if let Expression::Identifier(obj) = &m.object
            && let Some(&idx) = self.name_to_idx.get(obj.name.as_str())
        {
            match m.property.name.as_str() {
                "exports" => {
                    self.roles.module_idx.get_or_insert(idx);
                }
                "d" | "n" | "o" | "g" | "e" => {
                    self.roles.require_idx.get_or_insert(idx);
                }
                _ => {}
            }
        }
        walk::walk_static_member_expression(self, m);
    }
}

fn normalize_param(name: &str) -> String {
    name.trim_matches('_').to_ascii_lowercase()
}

fn param_names(params: &FormalParameters<'_>) -> Vec<Option<String>> {
    params
        .items
        .iter()
        .map(|param| match &param.pattern {
            BindingPattern::BindingIdentifier(identifier) => {
                Some(identifier.name.as_str().to_owned())
            }
            _ => None,
        })
        .collect()
}

fn key_name(key: &PropertyKey<'_>) -> Option<String> {
    if let PropertyKey::NumericLiteral(number) = key {
        return Some(crate::util::format_number(number.value));
    }
    property_key_name(key)
}

/// Result of scanning a bundle.
#[derive(Debug, Default)]
pub struct Detected {
    pub modules: Vec<RawModule>,
    pub entry: Option<String>,
    /// Number of module tables found; zero means the file was treated as one module.
    pub tables: usize,
    /// esbuild-style module require bindings, for example `require_src_util`,
    /// mapped to the module id they load.
    pub aliases: BTreeMap<String, String>,
}

#[derive(Debug)]
struct Candidate {
    start: u32,
    properties: Vec<PropInfo>,
    entry_hint: Option<String>,
    has_browserify_pairs: bool,
}

impl Candidate {
    fn from_object(object: &ObjectExpression<'_>, turbopack_hint: bool) -> Option<Self> {
        let mut properties = Vec::new();
        let mut browserify_pairs = 0usize;
        for property in &object.properties {
            let ObjectPropertyKind::ObjectProperty(property) = property else {
                continue;
            };
            if property.computed || property.kind != PropertyKind::Init {
                continue;
            }
            if let Expression::ArrayExpression(arr) = &property.value
                && arr.elements.len() == 2
                && matches!(
                    arr.elements.get(1).and_then(|e| e.as_expression()),
                    Some(Expression::ObjectExpression(_))
                )
            {
                browserify_pairs += 1;
            }
            let is_turbopack = turbopack_hint
                || key_name(&property.key).is_some_and(|k| k.starts_with("[project]/"));
            if let Some(info) = property_info(property, is_turbopack, false) {
                properties.push(info);
            }
        }
        (!properties.is_empty()).then_some(Self {
            start: object.span.start,
            has_browserify_pairs: browserify_pairs == properties.len() && browserify_pairs >= 2,
            properties,
            entry_hint: None,
        })
    }

    fn from_array(array: &ArrayExpression<'_>) -> Option<Self> {
        let mut properties = Vec::new();
        let mut fn_count = 0usize;
        for (idx, element) in array.elements.iter().enumerate() {
            if matches!(element, ArrayExpressionElement::Elision(_)) {
                continue;
            }
            let Some(expr) = element.as_expression() else {
                continue;
            };
            if let Some(info) = expr_prop_info(idx.to_string(), expr, false, false, false) {
                fn_count += 1;
                properties.push(info);
            }
        }
        (fn_count > 0 && !properties.is_empty()).then_some(Self {
            start: array.span.start,
            properties,
            entry_hint: None,
            has_browserify_pairs: false,
        })
    }

    fn has_factory_shape(&self) -> bool {
        self.has_browserify_pairs
            || self
                .properties
                .iter()
                .any(|property| factory_params(&property.params))
    }
}

fn factory_params(params: &[Option<String>]) -> bool {
    let mut has_module = false;
    let mut has_loader = false;
    for name in params.iter().flatten() {
        let name = name.as_str();
        if matches!(
            name,
            "module" | "exports" | "__webpack_module__" | "__webpack_exports__"
        ) {
            has_module = true;
        }
        if name == "require" || name.starts_with("__webpack_require") || name.ends_with("_require")
        {
            has_loader = true;
        }
    }
    has_module && has_loader
}

#[derive(Debug)]
struct CommonJsTable {
    binding: Option<String>,
    candidate: Candidate,
    is_esm: bool,
}

#[derive(Debug)]
struct ChunkTable {
    candidate: Candidate,
}

#[derive(Debug)]
struct MetroModule {
    id: String,
    fn_span: Span,
    params: Vec<Option<String>>,
    deps: Vec<String>,
    rewritten_fn: Option<String>,
}

#[derive(Debug)]
struct PropInfo {
    id: String,
    span: Span,
    params: Vec<Option<String>>,
    method: bool,
    flatten: Option<Span>,
    detected_style: CallStyle,
    inferred_req: Option<String>,
}

/// Detects a module table and returns each module as a standalone CommonJS file.
#[must_use]
pub fn detect(path: &Path, source: &str) -> Detected {
    let fallback = || Detected {
        modules: vec![RawModule {
            id: path.file_stem().map_or_else(
                || "bundle".to_string(),
                |stem| stem.to_string_lossy().into_owned(),
            ),
            code: source.to_string(),
            standalone: true,
            require_param: Some("require".to_owned()),
            original_start: 0,
            original_end: u32::try_from(source.len()).unwrap_or(u32::MAX),
            code_prefix: 0,
        }],
        entry: None,
        tables: 0,
        aliases: BTreeMap::new(),
    };

    let analyzed = prism::analyze_file(path, source, |unit| {
        let mut collector = TableCollector::new(unit.source);
        collector.visit_program(unit.program);
        collector.into_collected()
    });
    if analyzed.fatal_error {
        return fallback();
    }
    let mut collector = analyzed.value;

    // Combine named candidates + structurally detected Webpack bootstraps (if disjoint).
    collector.candidates.extend(collector.bootstraps);
    collector.candidates.sort_by(|left, right| {
        right
            .properties
            .len()
            .cmp(&left.properties.len())
            .then_with(|| left.start.cmp(&right.start))
    });

    if !collector.metro.is_empty() {
        return build_metro_detected(collector.metro, collector.metro_entry, source, &fallback);
    }

    let mut extra_entry: Option<String> = None;
    let (properties, aliases, tables) = if !collector.chunks.is_empty() {
        // Multi-table chunk extraction: merge all chunk tables deterministically.
        let mut merged = Vec::new();
        let mut seen_ids = BTreeSet::new();
        let count = collector.chunks.len();
        for chunk in collector.chunks {
            if extra_entry.is_none() {
                extra_entry = chunk.candidate.entry_hint;
            }
            for prop in chunk.candidate.properties {
                if seen_ids.insert(prop.id.clone()) {
                    merged.push(prop);
                }
            }
        }
        (merged, BTreeMap::new(), count)
    } else if !collector.candidates.is_empty() {
        let best = collector.candidates.remove(0);
        extra_entry = best.entry_hint;
        (best.properties, BTreeMap::new(), 1)
    } else if collector.commonjs.is_empty() {
        if let Some(rollup) = crate::extract::rollup::try_split_rollup(path, source) {
            return rollup;
        }
        return fallback();
    } else {
        let mut properties = Vec::new();
        let mut aliases = BTreeMap::new();
        let mut tables = 0;
        for table in collector.commonjs {
            tables += 1;
            if let (Some(binding), [property]) =
                (table.binding, table.candidate.properties.as_slice())
            {
                aliases.insert(binding, property.id.clone());
            }
            for mut prop in table.candidate.properties {
                if table.is_esm && prop.params.is_empty() {
                    prop.detected_style = CallStyle::EsbuildEsm;
                }
                properties.push(prop);
            }
        }
        (properties, aliases, tables)
    };

    let mut modules = Vec::with_capacity(properties.len());
    for property in &properties {
        if let Some(body) = property.flatten {
            let code = crate::util::slice(source, body);
            if code.is_empty() {
                continue;
            }
            modules.push(RawModule {
                id: property.id.clone(),
                code: code.to_owned(),
                standalone: false,
                require_param: property
                    .inferred_req
                    .clone()
                    .or_else(|| property.detected_style.require_param(&property.params)),
                original_start: body.start,
                original_end: body.end,
                code_prefix: 0,
            });
            continue;
        }
        let text = crate::util::slice(source, property.span);
        if text.is_empty() {
            continue;
        }
        let prefix = if property.method { "function " } else { "" };
        let text = format!("{prefix}{text}");
        let (code, require_param) =
            property
                .detected_style
                .wrap(&text, property.inferred_req.clone(), &property.params);
        modules.push(RawModule {
            id: property.id.clone(),
            code,
            standalone: false,
            require_param,
            original_start: property.span.start,
            original_end: property.span.end,
            code_prefix: 1 + u32::try_from(prefix.len()).unwrap_or(0),
        });
    }
    if modules.is_empty() {
        return fallback();
    }
    modules.sort_by(|left, right| left.id.cmp(&right.id));

    let entry = extra_entry
        .filter(|hint| modules.iter().any(|m| &m.id == hint))
        .or_else(|| {
            detect_entry_list(source).filter(|hint| modules.iter().any(|module| &module.id == hint))
        })
        .or_else(|| pick_entry(&modules));

    Detected {
        modules,
        entry,
        tables,
        aliases,
    }
}

fn build_metro_detected(
    metro: Vec<MetroModule>,
    metro_entry: Option<String>,
    source: &str,
    fallback: &dyn Fn() -> Detected,
) -> Detected {
    let mut modules = Vec::with_capacity(metro.len());
    for m in metro {
        let req_param = m.params.get(1).cloned().flatten();
        let deps_json = serde_json::to_string(&m.deps).unwrap_or_else(|_| "[]".to_owned());
        let raw_fn = m
            .rewritten_fn
            .unwrap_or_else(|| crate::util::slice(source, m.fn_span).to_owned());
        if raw_fn.is_empty() {
            continue;
        }
        let code = format!(
            "({raw_fn})(globalThis, require, require, require, module, module.exports, {deps_json});\n"
        );
        modules.push(RawModule {
            id: m.id,
            code,
            standalone: false,
            require_param: req_param.or_else(|| Some("require".to_owned())),
            original_start: m.fn_span.start,
            original_end: m.fn_span.end,
            code_prefix: 1,
        });
    }
    if modules.is_empty() {
        return fallback();
    }
    modules.sort_by(|a, b| a.id.cmp(&b.id));
    let entry = metro_entry
        .filter(|h| modules.iter().any(|m| &m.id == h))
        .or_else(|| pick_entry(&modules));
    Detected {
        modules,
        entry,
        tables: 1,
        aliases: BTreeMap::new(),
    }
}

fn property_info(
    property: &ObjectProperty<'_>,
    turbopack_hint: bool,
    esm_hint: bool,
) -> Option<PropInfo> {
    let id = key_name(&property.key)?;
    let method = property.method && matches!(property.value, Expression::FunctionExpression(_));
    expr_prop_info(id, &property.value, method, turbopack_hint, esm_hint)
}

fn expr_prop_info(
    id: String,
    expr: &Expression<'_>,
    method: bool,
    turbopack_hint: bool,
    esm_hint: bool,
) -> Option<PropInfo> {
    let (span, params, body_ast_opt, body_span, async_or_generator) = match expr {
        Expression::FunctionExpression(function) => (
            expr.span(),
            param_names(&function.params),
            function.body.as_deref(),
            function.body.as_ref().map(|body| body_content(body)),
            function.r#async || function.generator,
        ),
        Expression::ArrowFunctionExpression(function) => (
            expr.span(),
            param_names(&function.params),
            match &function.body {
                ArrowFunctionBody::FunctionBody(body) => Some(&**body),
                _ => None,
            },
            match &function.body {
                ArrowFunctionBody::FunctionBody(body) => Some(body_content(body)),
                _ => None,
            },
            function.r#async,
        ),
        Expression::ArrayExpression(array) => match array.elements.first() {
            Some(ArrayExpressionElement::FunctionExpression(function)) => (
                function.span,
                param_names(&function.params),
                function.body.as_deref(),
                function.body.as_ref().map(|body| body_content(body)),
                function.r#async || function.generator,
            ),
            Some(ArrayExpressionElement::ArrowFunctionExpression(function)) => (
                function.span,
                param_names(&function.params),
                match &function.body {
                    ArrowFunctionBody::FunctionBody(body) => Some(&**body),
                    _ => None,
                },
                match &function.body {
                    ArrowFunctionBody::FunctionBody(body) => Some(body_content(body)),
                    _ => None,
                },
                function.r#async,
            ),
            _ => return None,
        },
        _ => return None,
    };
    let (detected_style, inferred_req) =
        CallStyle::detect(&params, body_ast_opt, turbopack_hint, esm_hint);
    let flatten = body_span.filter(|_| {
        !async_or_generator && standard_shape(&params) && safe_to_flatten(body_ast_opt)
    });
    Some(PropInfo {
        id,
        span,
        params,
        method,
        flatten,
        detected_style,
        inferred_req,
    })
}

fn body_content(body: &FunctionBody<'_>) -> Span {
    Span::new(
        body.span.start.saturating_add(1),
        body.span.end.saturating_sub(1),
    )
}

fn standard_shape(params: &[Option<String>]) -> bool {
    let Some(style) = params
        .iter()
        .map(|param| param.as_deref())
        .collect::<Option<Vec<_>>>()
        .and_then(|names| match names.as_slice() {
            ["module", "exports", "require"] => Some(CallStyle::Webpack),
            ["require", "module", "exports"] => Some(CallStyle::Browserify),
            ["exports", "module"] => Some(CallStyle::Esbuild),
            _ => None,
        })
    else {
        return false;
    };
    let expected = style.standard_params();
    params.len() == expected.len()
}

fn safe_to_flatten(body: Option<&FunctionBody<'_>>) -> bool {
    let Some(body) = body else {
        return false;
    };
    let mut scan = FlattenScan {
        depth: 0,
        lexical: 0,
        safe: true,
    };
    scan.visit_function_body(body);
    scan.safe
}

struct FlattenScan {
    depth: u32,
    lexical: u32,
    safe: bool,
}

impl<'a> Visit<'a> for FlattenScan {
    fn visit_function(&mut self, function: &Function<'a>, flags: ScopeFlags) {
        self.depth += 1;
        self.lexical += 1;
        walk::walk_function(self, function, flags);
        self.depth -= 1;
        self.lexical -= 1;
    }

    fn visit_arrow_function_expression(&mut self, arrow: &ArrowFunctionExpression<'a>) {
        self.depth += 1;
        walk::walk_arrow_function_expression(self, arrow);
        self.depth -= 1;
    }

    fn visit_return_statement(&mut self, statement: &ReturnStatement<'a>) {
        if self.depth == 0 {
            self.safe = false;
        }
        walk::walk_return_statement(self, statement);
    }

    fn visit_this_expression(&mut self, expression: &ThisExpression) {
        if self.lexical == 0 {
            self.safe = false;
        }
        walk::walk_this_expression(self, expression);
    }

    fn visit_identifier_reference(&mut self, identifier: &IdentifierReference<'a>) {
        if self.lexical == 0 && identifier.name.as_str() == "arguments" {
            self.safe = false;
        }
        walk::walk_identifier_reference(self, identifier);
    }

    fn visit_new_target(&mut self, target: &NewTarget) {
        self.safe = false;
        walk::walk_new_target(self, target);
    }

    fn visit_super(&mut self, super_: &Super) {
        self.safe = false;
        walk::walk_super(self, super_);
    }
}

fn pick_entry(modules: &[RawModule]) -> Option<String> {
    const PREFERRED: [&str; 8] = [
        "./src/index.js",
        "src/index.js",
        "./index.js",
        "index.js",
        "./src/index.ts",
        "src/index.ts",
        "./index.ts",
        "index.ts",
    ];
    for wanted in PREFERRED {
        if let Some(module) = modules.iter().find(|module| module.id == wanted) {
            return Some(module.id.clone());
        }
    }
    modules.first().map(|module| module.id.clone())
}

struct CollectedTables {
    candidates: Vec<Candidate>,
    bootstraps: Vec<Candidate>,
    chunks: Vec<ChunkTable>,
    commonjs: Vec<CommonJsTable>,
    metro: Vec<MetroModule>,
    metro_entry: Option<String>,
}

struct TableCollector<'a> {
    source: &'a str,
    candidates: Vec<Candidate>,
    bootstraps: Vec<Candidate>,
    chunks: Vec<ChunkTable>,
    commonjs: Vec<CommonJsTable>,
    cjs_helpers: BTreeSet<String>,
    esm_helpers: BTreeSet<String>,
    metro: Vec<MetroModule>,
    metro_entry: Option<String>,
}

impl<'a> TableCollector<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            source,
            candidates: Vec::new(),
            bootstraps: Vec::new(),
            chunks: Vec::new(),
            commonjs: Vec::new(),
            cjs_helpers: BTreeSet::new(),
            esm_helpers: BTreeSet::new(),
            metro: Vec::new(),
            metro_entry: None,
        }
    }

    fn into_collected(self) -> CollectedTables {
        CollectedTables {
            candidates: self.candidates,
            bootstraps: self.bootstraps,
            chunks: self.chunks,
            commonjs: self.commonjs,
            metro: self.metro,
            metro_entry: self.metro_entry,
        }
    }
}

impl<'a> Visit<'a> for TableCollector<'a> {
    fn visit_object_expression(&mut self, object: &ObjectExpression<'a>) {
        if let Some(candidate) = Candidate::from_object(object, false)
            && candidate.properties.len() >= 2
            && candidate.has_factory_shape()
        {
            self.candidates.push(candidate);
        }
        walk::walk_object_expression(self, object);
    }

    fn visit_variable_declarator(&mut self, declarator: &VariableDeclarator<'a>) {
        if let BindingPattern::BindingIdentifier(id) = &declarator.id
            && let Some(init) = &declarator.init
        {
            let helper_kind = classify_esbuild_helper(init);
            if matches!(helper_kind, Some(EsbuildHelperKind::CommonJs)) {
                self.cjs_helpers.insert(id.name.as_str().to_owned());
                return;
            } else if matches!(helper_kind, Some(EsbuildHelperKind::Esm)) {
                self.esm_helpers.insert(id.name.as_str().to_owned());
                return;
            }
        }
        if let Some(table) = commonjs_table(
            declarator.init.as_ref(),
            Some(&declarator.id),
            &self.cjs_helpers,
            &self.esm_helpers,
        ) {
            self.commonjs.push(table);
            return;
        }
        walk::walk_variable_declarator(self, declarator);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if let Some(bootstrap) = detect_webpack_bootstrap(call) {
            self.bootstraps.push(bootstrap);
            return;
        }
        if let Some(metro_mod) = detect_metro_define(call, self.source) {
            self.metro.push(metro_mod);
            return;
        }
        if let Some(entry_id) = detect_metro_require(call) {
            self.metro_entry.get_or_insert(entry_id);
        }
        if let Some(chunk) = chunk_table(call) {
            self.chunks.push(chunk);
            return;
        }
        if let Some(table) = commonjs_call(call, None, &self.cjs_helpers, &self.esm_helpers) {
            self.commonjs.push(table);
            return;
        }
        walk::walk_call_expression(self, call);
    }
}

#[derive(Clone, Copy)]
enum EsbuildHelperKind {
    CommonJs,
    Esm,
}

fn classify_esbuild_helper(expr: &Expression<'_>) -> Option<EsbuildHelperKind> {
    let expr = crate::util::strip_parens(expr);
    let (p0, inner_expr) = match expr {
        Expression::ArrowFunctionExpression(outer) if outer.params.items.len() == 2 => {
            let p0 = match &outer.params.items[0].pattern {
                BindingPattern::BindingIdentifier(id) => id.name.as_str(),
                _ => return None,
            };
            let ret_expr = if let Some(e) = outer.body.as_expression() {
                e
            } else if let ArrowFunctionBody::FunctionBody(b) = &outer.body {
                let Statement::ReturnStatement(ret) = b.statements.first()? else {
                    return None;
                };
                ret.argument.as_ref()?
            } else {
                return None;
            };
            (p0, crate::util::strip_parens(ret_expr))
        }
        Expression::FunctionExpression(outer) if outer.params.items.len() == 2 => {
            let p0 = match &outer.params.items[0].pattern {
                BindingPattern::BindingIdentifier(id) => id.name.as_str(),
                _ => return None,
            };
            let outer_body = outer.body.as_deref()?;
            let Statement::ReturnStatement(ret) = outer_body.statements.first()? else {
                return None;
            };
            (p0, crate::util::strip_parens(ret.argument.as_ref()?))
        }
        _ => return None,
    };
    let mut scan = EsbuildHelperBodyScan {
        p0,
        has_exports_obj: false,
        calls_p0_zero: false,
    };
    match inner_expr {
        Expression::ArrowFunctionExpression(a) => {
            if let Some(e) = a.body.as_expression() {
                scan.visit_expression(e);
            } else if let ArrowFunctionBody::FunctionBody(b) = &a.body {
                scan.visit_function_body(b);
            }
        }
        Expression::FunctionExpression(f) => {
            if let Some(b) = &f.body {
                scan.visit_function_body(b);
            }
        }
        _ => return None,
    }
    if scan.has_exports_obj {
        Some(EsbuildHelperKind::CommonJs)
    } else if scan.calls_p0_zero {
        Some(EsbuildHelperKind::Esm)
    } else {
        None
    }
}

struct EsbuildHelperBodyScan<'a> {
    p0: &'a str,
    has_exports_obj: bool,
    calls_p0_zero: bool,
}

impl<'a> Visit<'a> for EsbuildHelperBodyScan<'_> {
    fn visit_object_expression(&mut self, obj: &ObjectExpression<'a>) {
        for p in &obj.properties {
            if let ObjectPropertyKind::ObjectProperty(prop) = p
                && crate::util::static_key(&prop.key).as_deref() == Some("exports")
                && matches!(prop.value, Expression::ObjectExpression(_))
            {
                self.has_exports_obj = true;
            }
        }
        walk::walk_object_expression(self, obj);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if let Expression::Identifier(id) = crate::util::strip_parens(&call.callee)
            && id.name.as_str() == self.p0
            && call.arguments.len() == 1
            && matches!(
                call.arguments[0].as_expression(),
                Some(Expression::AssignmentExpression(a))
                    if matches!(&a.left, AssignmentTarget::AssignmentTargetIdentifier(aid) if aid.name.as_str() == self.p0)
                        && matches!(&a.right, Expression::NumericLiteral(n) if n.value == 0.0)
            )
        {
            self.calls_p0_zero = true;
        }
        walk::walk_call_expression(self, call);
    }
}

/// Structural Webpack 4/5 bootstrap detection (`(function(e){ ... var r = {}; function t(n) { ... e[n].call(...) } ... })({...}|[...])`).
fn detect_webpack_bootstrap(call: &CallExpression<'_>) -> Option<Candidate> {
    if call.arguments.len() != 1 {
        return None;
    }
    let callee = crate::util::strip_parens(&call.callee);
    let (params, body) = match callee {
        Expression::FunctionExpression(f) => (&f.params, f.body.as_deref()?),
        Expression::ArrowFunctionExpression(a) => (
            &a.params,
            match &a.body {
                ArrowFunctionBody::FunctionBody(b) => &**b,
                _ => return None,
            },
        ),
        _ => return None,
    };
    let table_param = match params.items.first().map(|p| &p.pattern) {
        Some(BindingPattern::BindingIdentifier(id)) => id.name.as_str(),
        _ => return None,
    };
    let mut probe = BootstrapScan {
        table_param,
        has_exports_cache_alloc: false,
        has_table_dispatch: false,
        entry_hint: None,
    };
    probe.visit_function_body(body);
    if !probe.has_exports_cache_alloc || !probe.has_table_dispatch {
        return None;
    }
    let mut cand = match &call.arguments[0] {
        Argument::ObjectExpression(obj) => Candidate::from_object(obj, false)?,
        Argument::ArrayExpression(arr) => Candidate::from_array(arr)?,
        _ => return None,
    };
    cand.entry_hint = probe.entry_hint;
    Some(cand)
}

struct BootstrapScan<'a> {
    table_param: &'a str,
    has_exports_cache_alloc: bool,
    has_table_dispatch: bool,
    entry_hint: Option<String>,
}

impl<'a> Visit<'a> for BootstrapScan<'_> {
    fn visit_object_expression(&mut self, obj: &ObjectExpression<'a>) {
        if obj.properties.iter().any(|p| {
            matches!(
                p,
                ObjectPropertyKind::ObjectProperty(prop)
                    if crate::util::static_key(&prop.key).as_deref() == Some("exports")
                        && matches!(prop.value, Expression::ObjectExpression(_))
            )
        }) {
            self.has_exports_cache_alloc = true;
        }
        walk::walk_object_expression(self, obj);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        // Look for `e[id].call(...)` or `e[id](...)`
        match &call.callee {
            Expression::StaticMemberExpression(m) if m.property.name.as_str() == "call" => {
                if let Expression::ComputedMemberExpression(cm) =
                    crate::util::strip_parens(&m.object)
                    && matches!(crate::util::strip_parens(&cm.object), Expression::Identifier(id) if id.name.as_str() == self.table_param)
                {
                    self.has_table_dispatch = true;
                }
            }
            Expression::ComputedMemberExpression(cm) if matches!(crate::util::strip_parens(&cm.object), Expression::Identifier(id) if id.name.as_str() == self.table_param) =>
            {
                self.has_table_dispatch = true;
            }
            _ => {}
        }
        // Entry hint: `r(r.s = 42)` or `r("./index.js")`
        if call.arguments.len() == 1
            && self.entry_hint.is_none()
            && let Some(arg) = call.arguments[0].as_expression()
            && let Expression::AssignmentExpression(assign) = crate::util::strip_parens(arg)
            && matches!(&assign.left, AssignmentTarget::StaticMemberExpression(m) if m.property.name.as_str() == "s")
        {
            self.entry_hint = literal_mod_id(&assign.right);
        }
        walk::walk_call_expression(self, call);
    }
}

fn literal_mod_id(expr: &Expression<'_>) -> Option<String> {
    match crate::util::strip_parens(expr) {
        Expression::StringLiteral(s) => s.value.as_str().map(ToOwned::to_owned),
        Expression::NumericLiteral(n) => Some(crate::util::format_number(n.value)),
        _ => None,
    }
}

fn chunk_table(call: &CallExpression<'_>) -> Option<ChunkTable> {
    let Expression::StaticMemberExpression(member) = &call.callee else {
        return None;
    };
    if member.property.name.as_str() != "push" {
        return None;
    }
    let is_turbopack = matches!(
        crate::util::strip_parens(&member.object),
        Expression::Identifier(id) if id.name.as_str().contains("TURBOPACK")
    ) || matches!(
        crate::util::strip_parens(&member.object),
        Expression::StaticMemberExpression(m) if m.property.name.as_str().contains("TURBOPACK")
    );
    let [Argument::ArrayExpression(payload)] = call.arguments.as_slice() else {
        return None;
    };
    let has_chunk_ids = match payload.elements.first()? {
        ArrayExpressionElement::ArrayExpression(ids) => chunk_id_list(ids),
        ArrayExpressionElement::NumericLiteral(_) | ArrayExpressionElement::StringLiteral(_) => {
            true
        }
        _ => false,
    };
    if !has_chunk_ids {
        return None;
    }
    // Optional 3rd runtime entry function `(t) => { t(t.s = 99); }`
    let entry_hint = payload
        .elements
        .get(2)
        .and_then(|el| el.as_expression())
        .and_then(extract_runtime_entry_hint);

    if let Some(ArrayExpressionElement::ObjectExpression(object)) = payload.elements.get(1) {
        if !is_module_table(object) {
            return None;
        }
        let mut candidate = Candidate::from_object(object, is_turbopack)?;
        candidate.entry_hint = entry_hint;
        return Some(ChunkTable { candidate });
    }
    // Turbopack flat alternating array `[chunkId, "modA", fnA, "modB", fnB, ...]`
    if is_turbopack && payload.elements.len() >= 3 {
        let mut properties = Vec::new();
        let mut idx = 1usize;
        while idx + 1 < payload.elements.len() {
            if let (Some(id_expr), Some(fn_expr)) = (
                payload.elements[idx].as_expression(),
                payload.elements[idx + 1].as_expression(),
            ) && let Some(mod_id) = literal_mod_id(id_expr)
                && let Some(prop) = expr_prop_info(mod_id, fn_expr, false, true, false)
            {
                properties.push(prop);
                idx += 2;
            } else {
                break;
            }
        }
        if !properties.is_empty() {
            return Some(ChunkTable {
                candidate: Candidate {
                    start: payload.span.start,
                    properties,
                    entry_hint,
                    has_browserify_pairs: false,
                },
            });
        }
    }
    None
}

fn extract_runtime_entry_hint(expr: &Expression<'_>) -> Option<String> {
    struct EntryFnScan {
        found: Option<String>,
    }
    impl<'a> Visit<'a> for EntryFnScan {
        fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
            if self.found.is_some() {
                return;
            }
            if call.arguments.len() == 1
                && let Some(arg) = call.arguments[0].as_expression()
            {
                if let Expression::AssignmentExpression(assign) = crate::util::strip_parens(arg)
                    && matches!(&assign.left, AssignmentTarget::StaticMemberExpression(m) if m.property.name.as_str() == "s")
                {
                    self.found = literal_mod_id(&assign.right);
                    return;
                }
                if let Some(id) = literal_mod_id(arg) {
                    self.found = Some(id);
                    return;
                }
            }
            walk::walk_call_expression(self, call);
        }
    }
    let mut scan = EntryFnScan { found: None };
    scan.visit_expression(expr);
    scan.found
}

fn chunk_id_list(array: &ArrayExpression<'_>) -> bool {
    !array.elements.is_empty()
        && array.elements.iter().all(|element| {
            matches!(
                element,
                ArrayExpressionElement::NumericLiteral(_)
                    | ArrayExpressionElement::StringLiteral(_)
            )
        })
}

fn commonjs_table(
    init: Option<&Expression<'_>>,
    binding: Option<&BindingPattern<'_>>,
    cjs_helpers: &BTreeSet<String>,
    esm_helpers: &BTreeSet<String>,
) -> Option<CommonJsTable> {
    let Expression::CallExpression(call) = init? else {
        return None;
    };
    commonjs_call(call, binding, cjs_helpers, esm_helpers)
}

fn commonjs_call(
    call: &CallExpression<'_>,
    binding: Option<&BindingPattern<'_>>,
    cjs_helpers: &BTreeSet<String>,
    esm_helpers: &BTreeSet<String>,
) -> Option<CommonJsTable> {
    let Expression::Identifier(callee) = &call.callee else {
        return None;
    };
    let cname = callee.name.as_str();
    let is_cjs = cname.starts_with("__commonJS") || cjs_helpers.contains(cname);
    let is_esm = cname.starts_with("__esm") || esm_helpers.contains(cname);
    if !is_cjs && !is_esm {
        return None;
    }
    let Some(Argument::ObjectExpression(object)) = call.arguments.first() else {
        return None;
    };
    let mut candidate = Candidate::from_object(object, false)?;
    if is_esm {
        for p in &mut candidate.properties {
            if p.params.is_empty() {
                p.detected_style = CallStyle::EsbuildEsm;
            }
        }
    }
    let binding = match binding {
        Some(BindingPattern::BindingIdentifier(identifier)) => {
            Some(identifier.name.as_str().to_owned())
        }
        _ => None,
    };
    Some(CommonJsTable {
        binding,
        candidate,
        is_esm,
    })
}

fn detect_metro_define(call: &CallExpression<'_>, source: &str) -> Option<MetroModule> {
    let Expression::Identifier(id) = crate::util::strip_parens(&call.callee) else {
        return None;
    };
    if id.name.as_str() != "__d" || call.arguments.len() < 2 {
        return None;
    }
    let fn_expr = call.arguments[0].as_expression()?;
    let (fn_span, params, body_ast_opt) = match crate::util::strip_parens(fn_expr) {
        Expression::FunctionExpression(f) => (f.span, param_names(&f.params), f.body.as_deref()),
        Expression::ArrowFunctionExpression(a) => (
            a.span,
            param_names(&a.params),
            match &a.body {
                ArrowFunctionBody::FunctionBody(b) => Some(&**b),
                _ => None,
            },
        ),
        _ => return None,
    };
    let mod_id = literal_mod_id(call.arguments[1].as_expression()?)?;
    let mut deps = Vec::new();
    if let Some(deps_expr) = call.arguments.get(2).and_then(|a| a.as_expression())
        && let Expression::ArrayExpression(arr) = crate::util::strip_parens(deps_expr)
    {
        for el in &arr.elements {
            if let Some(d) = el.as_expression().and_then(literal_mod_id) {
                deps.push(d);
            }
        }
    }

    // Substitute `d[k]` -> literal `deps[k]` inside function text so `scan_requires` resolves real module ids.
    let deps_param = params.get(6).and_then(Option::as_deref);
    let mut rewritten_fn = None;
    if let (Some(dp), Some(body_ast)) = (deps_param, body_ast_opt)
        && !deps.is_empty()
    {
        let mut scan = MetroDepSubst {
            dp,
            deps: &deps,
            edits: Vec::new(),
        };
        scan.visit_function_body(body_ast);
        if !scan.edits.is_empty() {
            let shifted: Vec<crate::edits::Edit> = scan
                .edits
                .into_iter()
                .filter(|e| e.start >= fn_span.start && e.end <= fn_span.end)
                .map(|e| {
                    crate::edits::Edit::new(e.start - fn_span.start, e.end - fn_span.start, e.text)
                })
                .collect();
            let raw_slice = crate::util::slice(source, fn_span);
            rewritten_fn = Some(crate::edits::apply(
                raw_slice,
                &crate::edits::normalize(shifted),
            ));
        }
    }

    Some(MetroModule {
        id: mod_id,
        fn_span,
        params,
        deps,
        rewritten_fn,
    })
}

struct MetroDepSubst<'a> {
    dp: &'a str,
    deps: &'a [String],
    edits: Vec<crate::edits::Edit>,
}

impl<'a> Visit<'a> for MetroDepSubst<'_> {
    fn visit_computed_member_expression(&mut self, member: &ComputedMemberExpression<'a>) {
        if let Expression::Identifier(obj) = crate::util::strip_parens(&member.object)
            && obj.name.as_str() == self.dp
            && let Expression::NumericLiteral(n) = crate::util::strip_parens(&member.expression)
            && n.value >= 0.0
            && n.value.fract() == 0.0
            && let Some(dep_id) = self.deps.get(n.value as usize)
        {
            let lit = serde_json::to_string(dep_id).unwrap_or_else(|_| "\"\"".to_owned());
            self.edits.push(crate::edits::Edit::new(
                member.span.start,
                member.span.end,
                lit,
            ));
            return;
        }
        walk::walk_computed_member_expression(self, member);
    }
}

fn detect_metro_require(call: &CallExpression<'_>) -> Option<String> {
    let Expression::Identifier(id) = crate::util::strip_parens(&call.callee) else {
        return None;
    };
    if id.name.as_str() == "__r" && call.arguments.len() == 1 {
        return literal_mod_id(call.arguments[0].as_expression()?);
    }
    None
}

/// Finds the entry id from a browserify-style `(...)(modules, cache, [entry])` call.
#[must_use]
pub fn detect_entry_list(source: &str) -> Option<String> {
    let analyzed = prism::analyze_file(Path::new("bundle.js"), source, |unit| {
        let mut collector = EntryCollector { entry: None };
        collector.visit_program(unit.program);
        collector.entry
    });
    analyzed.value
}

struct EntryCollector {
    entry: Option<String>,
}

impl<'a> Visit<'a> for EntryCollector {
    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if let Some(Argument::ArrayExpression(array)) = call.arguments.last()
            && let Some(first) = array.elements.first()
        {
            let id = match first {
                ArrayExpressionElement::NumericLiteral(number) => Some(format!("{}", number.value)),
                ArrayExpressionElement::StringLiteral(string) => {
                    string.value.as_str().map(ToOwned::to_owned)
                }
                _ => None,
            };
            if id.is_some() {
                self.entry = id;
                return;
            }
        }
        walk::walk_call_expression(self, call);
    }
}
