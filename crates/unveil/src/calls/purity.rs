//! Purity analysis for candidate functions.
//!
//! A call can only be replaced by its return value when the callee has no
//! observable effects. Obfuscated bundles hide browser state in branches a
//! particular call never takes, so the scanner can also run over just the
//! expressions a selected path executes.
//!
//! The scan is deliberately conservative. A free name is state the bounded
//! interpreter cannot see, a nested function is opaque, and a recursive call
//! is not a fixpoint unless the whole body was scanned.

use std::collections::{BTreeMap, BTreeSet};

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_span::Span;
use oxc_syntax::scope::ScopeFlags;

use super::is_allowed_global;

pub(super) struct FunctionPurity<'a> {
    /// Free identifiers read by the body: callees, values, and globals.
    pub(super) references: BTreeSet<String>,
    pub(super) impure: bool,
    /// Calls to the scanned function that the selected path executes.
    ///
    /// Whole-function scans leave this empty: the whole body was scanned, so a
    /// recursive invocation executes the same checked code. A path scan only
    /// checked one branch, and the caller follows each self-call with its own
    /// arguments.
    pub(super) self_calls: Vec<&'a CallExpression<'a>>,
}

#[derive(Clone)]
pub(crate) struct ScanBase {
    locals: BTreeSet<String>,
    /// Formal parameters, which the recursive path evaluator binds directly.
    params: BTreeSet<String>,
    mutable: BTreeSet<String>,
    self_name: String,
    memo: Vec<Span>,
}

pub(super) fn scan_base(name: &str, function: &Function<'_>) -> Option<ScanBase> {
    let self_name = function
        .id
        .as_ref()
        .map(|id| id.name.as_str().to_owned())
        .unwrap_or_else(|| name.to_owned());

    let mut locals = LocalScan {
        locals: BTreeSet::new(),
        mutable: BTreeSet::new(),
        self_name: self_name.clone(),
        memo: Vec::new(),
        bad: false,
    };
    locals.visit_formal_parameters(&function.params);
    if let Some(rest) = &function.params.rest
        && let BindingPattern::BindingIdentifier(identifier) = &rest.rest.argument
    {
        locals.locals.insert(identifier.name.as_str().to_owned());
        locals.mutable.insert(identifier.name.as_str().to_owned());
    }
    if locals.bad {
        return None;
    }

    if let Some(body) = &function.body {
        locals.visit_function_body(body);
    }
    if locals.bad {
        return None;
    }

    let mut declared = locals.locals;
    // `arguments` is provided by the interpreter for every invocation.
    declared.insert("arguments".to_owned());
    let mut mutable = locals.mutable;
    mutable.insert("arguments".to_owned());
    let mut params = BTreeSet::new();
    for parameter in &function.params.items {
        if let BindingPattern::BindingIdentifier(identifier) = &parameter.pattern {
            params.insert(identifier.name.as_str().to_owned());
        }
    }
    Some(ScanBase {
        locals: declared,
        params,
        mutable,
        self_name,
        memo: locals.memo,
    })
}

fn purity_scan<'a, 'k>(
    base: ScanBase,
    caches: BTreeSet<String>,
    constant_strings: &'k BTreeMap<String, String>,
) -> PurityScan<'a, 'k> {
    PurityScan {
        locals: base.locals,
        params: base.params,
        mutable: base.mutable,
        self_name: base.self_name,
        self_reassigned: false,
        caches,
        memo: base.memo,
        pure_callbacks: Vec::new(),
        constant_strings,
        references: BTreeSet::new(),
        impure: false,
        self_calls: Vec::new(),
        allow_recursion: false,
    }
}

pub(super) fn scan_function<'a>(
    name: &str,
    function: &'a Function<'a>,
    caches: &BTreeSet<String>,
    constant_strings: &BTreeMap<String, String>,
) -> Option<FunctionPurity<'a>> {
    let base = scan_base(name, function)?;
    let mut scan = purity_scan(base, caches.clone(), constant_strings);
    scan.visit_formal_parameters(&function.params);
    if let Some(body) = &function.body {
        scan.visit_function_body(body);
    }
    Some(FunctionPurity {
        references: scan.references,
        impure: scan.impure,
        self_calls: scan.self_calls,
    })
}

/// Purity of only the expressions a dispatch path executes.
///
/// A dispatcher's unselected branches may read DOM or browser state that the
/// interpreter cannot model. They are unreachable for a given opcode, so they
/// must not make the selected branch unfoldable.
pub(super) fn scan_path_with_base<'a>(
    base: ScanBase,
    function: &'a Function<'a>,
    caches: &BTreeSet<String>,
    expressions: &[&'a Expression<'a>],
    constant_strings: &BTreeMap<String, String>,
) -> FunctionPurity<'a> {
    let mut scan = purity_scan(base, caches.clone(), constant_strings);
    scan.allow_recursion = true;
    scan.visit_formal_parameters(&function.params);
    for expression in expressions {
        scan.visit_expression(expression);
    }
    FunctionPurity {
        references: scan.references,
        impure: scan.impure,
        self_calls: scan.self_calls,
    }
}

/// True when a local initializer creates state the callee owns: a fresh array,
/// object, or the invocation's own `arguments` array.
fn local_object_initializer(expression: &Expression<'_>) -> bool {
    match expression {
        Expression::ArrayExpression(_) | Expression::ObjectExpression(_) => true,
        Expression::NewExpression(new_expr) => is_pure_new_callee(&new_expr.callee),
        Expression::Identifier(identifier) => identifier.name.as_str() == "arguments",
        // `var cache = condition ? null : [];` still creates state the callee
        // owns on at least one path, and null on the other.
        Expression::ConditionalExpression(conditional) => {
            local_object_branch(&conditional.consequent)
                && local_object_branch(&conditional.alternate)
        }
        Expression::ParenthesizedExpression(paren) => local_object_initializer(&paren.expression),
        Expression::TSAsExpression(ts) => local_object_initializer(&ts.expression),
        Expression::TSSatisfiesExpression(ts) => local_object_initializer(&ts.expression),
        Expression::TSNonNullExpression(ts) => local_object_initializer(&ts.expression),
        Expression::TSTypeAssertion(ts) => local_object_initializer(&ts.expression),
        _ => false,
    }
}

fn local_object_branch(expression: &Expression<'_>) -> bool {
    match expression {
        Expression::NullLiteral(_) => true,
        Expression::Identifier(identifier) => identifier.name.as_str() == "undefined",
        _ => local_object_initializer(expression),
    }
}

/// Collects names declared in one function scope, without entering nested
/// function bodies. Nested declarations are names in this scope, but their
/// locals belong to another scope and must not leak upward.
/// True when a member chain is rooted at the function currently being scanned.
fn self_rooted(expression: &Expression<'_>, self_name: &str) -> bool {
    match expression {
        Expression::Identifier(identifier) => identifier.name.as_str() == self_name,
        Expression::StaticMemberExpression(member) => self_rooted(&member.object, self_name),
        Expression::ComputedMemberExpression(member) => self_rooted(&member.object, self_name),
        Expression::ParenthesizedExpression(paren) => self_rooted(&paren.expression, self_name),
        _ => false,
    }
}

struct LocalScan {
    locals: BTreeSet<String>,
    /// Local objects whose writes cannot escape a folded call: parameters
    /// (bound to the folded call's constant arguments), `arguments`, and
    /// variables initialised with an array or object literal.
    mutable: BTreeSet<String>,
    self_name: String,
    /// Spans of `name = function (...) { ... }` expressions, the one nested
    /// body this analysis understands: obfuscators memoise decoders this way.
    memo: Vec<Span>,
    bad: bool,
}

impl<'a> Visit<'a> for LocalScan {
    fn visit_function(&mut self, function: &Function<'a>, _flags: ScopeFlags) {
        if function.r#type == FunctionType::FunctionDeclaration
            && let Some(id) = &function.id
        {
            self.locals.insert(id.name.as_str().to_owned());
        }
    }

    fn visit_arrow_function_expression(&mut self, _arrow: &ArrowFunctionExpression<'a>) {}

    fn visit_class(&mut self, class: &Class<'a>) {
        // A class declaration binds a name in this function scope. Its methods
        // are another scope, so do not descend into them.
        if let Some(id) = &class.id {
            self.locals.insert(id.name.as_str().to_owned());
        }
    }

    fn visit_variable_declarator(&mut self, declarator: &VariableDeclarator<'a>) {
        match &declarator.id {
            BindingPattern::BindingIdentifier(identifier) => {
                let name = identifier.name.as_str().to_owned();
                self.locals.insert(name.clone());
                if declarator
                    .init
                    .as_ref()
                    .is_some_and(local_object_initializer)
                {
                    self.mutable.insert(name);
                }
            }
            _ => self.bad = true,
        }
        if let Some(init) = &declarator.init {
            match init {
                Expression::FunctionExpression(function) => self.memo.push(function.span),
                Expression::ArrowFunctionExpression(arrow) => self.memo.push(arrow.span),
                _ => {}
            }
            self.visit_expression(init);
        }
    }

    fn visit_formal_parameter(&mut self, parameter: &FormalParameter<'a>) {
        match &parameter.pattern {
            BindingPattern::BindingIdentifier(identifier) => {
                let name = identifier.name.as_str().to_owned();
                self.locals.insert(name.clone());
                // A folded call only passes constant arguments, so an object
                // written through a parameter is created for that evaluation.
                self.mutable.insert(name);
            }
            _ => self.bad = true,
        }
        if let Some(init) = &parameter.initializer {
            self.visit_expression(init);
        }
    }

    fn visit_catch_clause(&mut self, clause: &CatchClause<'a>) {
        if let Some(parameter) = &clause.param {
            match &parameter.pattern {
                BindingPattern::BindingIdentifier(identifier) => {
                    self.locals.insert(identifier.name.as_str().to_owned());
                }
                _ => self.bad = true,
            }
        }
        walk::walk_catch_clause(self, clause);
    }

    fn visit_assignment_expression(&mut self, assignment: &AssignmentExpression<'a>) {
        // A decoder memoises helpers both on its own name and on properties of
        // its own function object (`decoder.helper = function () { ... }`).
        // Both are definitions the scan can follow in place.
        let defines_on_self = match &assignment.left {
            AssignmentTarget::AssignmentTargetIdentifier(identifier) => {
                identifier.name.as_str() == self.self_name
            }
            AssignmentTarget::StaticMemberExpression(member) => {
                self_rooted(&member.object, &self.self_name)
            }
            AssignmentTarget::ComputedMemberExpression(member) => {
                self_rooted(&member.object, &self.self_name)
            }
            _ => false,
        };
        if defines_on_self {
            match &assignment.right {
                Expression::FunctionExpression(function) => self.memo.push(function.span),
                Expression::ArrowFunctionExpression(arrow) => self.memo.push(arrow.span),
                _ => {}
            }
        }
        walk::walk_assignment_expression(self, assignment);
    }
}

/// Identifiers that read a body local rather than a parameter.
struct ShadowedLocalScan<'s> {
    locals: &'s BTreeSet<String>,
    params: &'s BTreeSet<String>,
    found: bool,
}

impl<'a> Visit<'a> for ShadowedLocalScan<'_> {
    fn visit_identifier_reference(&mut self, identifier: &IdentifierReference<'a>) {
        let name = identifier.name.as_str();
        if self.locals.contains(name) && !self.params.contains(name) {
            self.found = true;
        }
    }
}

struct PurityScan<'a, 'k> {
    locals: BTreeSet<String>,
    /// Formal parameters, the only locals a recursive argument evaluation can
    /// resolve without running the body.
    params: BTreeSet<String>,
    /// Local objects whose element and property writes stay inside the call.
    mutable: BTreeSet<String>,
    /// Module-level lookup tables referenced only by this function. Memo
    /// writes to them are invisible once every call has been folded.
    caches: BTreeSet<String>,
    /// String-valued constants, used to resolve computed member keys such as
    /// `value["charCodeAt"]` written as `value[key]`.
    constant_strings: &'k BTreeMap<String, String>,
    self_name: String,
    /// True once this body assigns its own name. A later `self()` call then
    /// invokes the assigned value rather than re-entering this body, so it is
    /// not recursive.
    self_reassigned: bool,
    memo: Vec<Span>,
    /// Spans of inline function/arrow callbacks passed to modelled higher-order
    /// array/string methods (`.map(...)`, `.filter(...)`, `.reduce(...)`, `.replace(...)`).
    pure_callbacks: Vec<Span>,
    references: BTreeSet<String>,
    impure: bool,
    /// Self-calls the selected path executes. Only path scans fill this; the
    /// caller follows them with their concrete arguments.
    self_calls: Vec<&'a CallExpression<'a>>,
    /// A path scan checks one branch, so a recursive invocation needs its own
    /// scan. Whole-function scans keep this false and reject recursion.
    allow_recursion: bool,
}

impl<'a, 'k> PurityScan<'a, 'k> {
    /// Records that a construct outside the modelled subset appears. The
    /// label is kept at the call sites so the reason stays documented next to
    /// the construct that triggers it.
    fn mark(&mut self, _reason: &'static str) {
        if deobf_purity_enabled() {
            tracing::debug!("deobf: impure {}: {_reason}", self.self_name);
        }
        self.impure = true;
    }

    /// True when an argument refers to a body local that a recursive argument
    /// evaluation would misread as a root constant.
    fn call_reads_shadowed_local(&self, call: &CallExpression<'_>) -> bool {
        let mut scan = ShadowedLocalScan {
            locals: &self.locals,
            params: &self.params,
            found: false,
        };
        for argument in &call.arguments {
            if let Some(expression) = argument.as_expression() {
                scan.visit_expression(expression);
            }
        }
        scan.found
    }

    fn pure_member(&self, object: &Expression<'_>, name: &str) -> bool {
        match object {
            Expression::Identifier(identifier) => match identifier.name.as_str() {
                "String" => matches!(name, "fromCharCode" | "fromCodePoint"),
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
                "Array" => matches!(name, "isArray" | "from" | "prototype"),
                "Object" => matches!(name, "keys" | "values" | "entries"),
                "JSON" => matches!(name, "parse" | "stringify"),
                "globalThis" => matches!(
                    name,
                    "JSON"
                        | "Array"
                        | "String"
                        | "Math"
                        | "Object"
                        | "Number"
                        | "Boolean"
                        | "atob"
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
                        | "Uint8Array"
                        | "Uint16Array"
                        | "Int32Array"
                        | "Uint32Array"
                        | "TextDecoder"
                        | "TextEncoder"
                        | "RegExp"
                ),
                // Reading the decoder's own properties is modelled state: an
                // unknown property evaluates to `undefined` and the call that
                // follows refuses to fold.
                _ if identifier.name.as_str() == self.self_name => true,
                _ => self.locals.contains(identifier.name.as_str()) && pure_method(name),
            },
            Expression::NewExpression(new_expr) => {
                is_pure_new_callee(&new_expr.callee) && pure_method(name)
            }
            Expression::StringLiteral(_)
            | Expression::TemplateLiteral(_)
            | Expression::ArrayExpression(_) => pure_method(name),
            // A parenthesised value keeps the purity of its contents:
            // `('00' + hex).slice(-2)`.
            Expression::ParenthesizedExpression(paren) => self.pure_member(&paren.expression, name),
            // Static member chains keep the purity of their root when every
            // step is a modelled method: `value.constructor.fromCharCode.apply`.
            Expression::StaticMemberExpression(member) => {
                pure_method(name) && self.pure_member(&member.object, member.property.name.as_str())
            }
            Expression::ComputedMemberExpression(member) => {
                pure_method(name) && self.is_local_object(&member.object)
            }
            Expression::BinaryExpression(binary) => {
                pure_method(name)
                    && self.is_pure_value(&binary.left)
                    && self.is_pure_value(&binary.right)
            }
            // Chained string methods read as one expression:
            // `value.charCodeAt(i).toString(16)`. The inner call is pure by the
            // same rule, so the outer method can be too.
            Expression::CallExpression(call) => match &call.callee {
                Expression::StaticMemberExpression(member) => {
                    pure_method(name)
                        && self.pure_member(&member.object, member.property.name.as_str())
                }
                Expression::ComputedMemberExpression(member) => {
                    let key = match &member.expression {
                        Expression::StringLiteral(literal) => literal.value.as_str(),
                        Expression::Identifier(identifier) => self
                            .constant_strings
                            .get(identifier.name.as_str())
                            .map(String::as_str),
                        _ => None,
                    };
                    key.is_some_and(|key| {
                        pure_method(name) && self.pure_member(&member.object, key)
                    })
                }
                _ => false,
            },
            _ => false,
        }
    }

    /// True when an expression only reads modelled state and constants.
    fn is_pure_value(&self, expression: &Expression<'_>) -> bool {
        match expression {
            Expression::StringLiteral(_)
            | Expression::NumericLiteral(_)
            | Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_)
            | Expression::TemplateLiteral(_) => true,
            Expression::Identifier(identifier) => {
                self.locals.contains(identifier.name.as_str())
                    || identifier.name.as_str() == self.self_name
                    || is_allowed_global(identifier.name.as_str())
            }
            Expression::ParenthesizedExpression(paren) => self.is_pure_value(&paren.expression),
            Expression::UnaryExpression(unary) => self.is_pure_value(&unary.argument),
            Expression::BinaryExpression(binary) => {
                self.is_pure_value(&binary.left) && self.is_pure_value(&binary.right)
            }
            Expression::CallExpression(call) => match &call.callee {
                Expression::StaticMemberExpression(member) => {
                    self.pure_member(&member.object, member.property.name.as_str())
                }
                Expression::ComputedMemberExpression(member) => {
                    let key = match &member.expression {
                        Expression::StringLiteral(literal) => literal.value.as_str(),
                        Expression::Identifier(identifier) => self
                            .constant_strings
                            .get(identifier.name.as_str())
                            .map(String::as_str),
                        _ => None,
                    };
                    key.is_some_and(|key| self.pure_member(&member.object, key))
                }
                Expression::Identifier(identifier) => {
                    self.locals.contains(identifier.name.as_str())
                        || is_allowed_global(identifier.name.as_str())
                }
                _ => false,
            },
            _ => false,
        }
    }

    /// True when a member chain starts at the decoder function itself.
    fn is_self_object(&self, expression: &Expression<'_>) -> bool {
        match expression {
            Expression::Identifier(identifier) => identifier.name.as_str() == self.self_name,
            Expression::StaticMemberExpression(member) => self.is_self_object(&member.object),
            Expression::ComputedMemberExpression(member) => self.is_self_object(&member.object),
            Expression::ParenthesizedExpression(paren) => self.is_self_object(&paren.expression),
            _ => false,
        }
    }

    /// True when a member chain is rooted at a value local to this call.
    fn is_local_object(&self, expression: &Expression<'_>) -> bool {
        match expression {
            Expression::Identifier(identifier) => self.mutable.contains(identifier.name.as_str()),
            Expression::StaticMemberExpression(member) => self.is_local_object(&member.object),
            Expression::ComputedMemberExpression(member) => self.is_local_object(&member.object),
            Expression::ParenthesizedExpression(paren) => self.is_local_object(&paren.expression),
            _ => false,
        }
    }

    /// True when the object is a private module-level lookup table.
    fn is_cache_object(&self, expression: &Expression<'_>) -> bool {
        match expression {
            Expression::Identifier(identifier) => self.caches.contains(identifier.name.as_str()),
            Expression::ParenthesizedExpression(paren) => self.is_cache_object(&paren.expression),
            _ => false,
        }
    }

    fn memo_params(
        &mut self,
        params: &FormalParameters<'_>,
        id: Option<&BindingIdentifier<'_>>,
    ) -> BTreeSet<String> {
        let saved = self.locals.clone();
        if let Some(id) = id {
            self.locals.insert(id.name.as_str().to_owned());
        }
        for parameter in &params.items {
            match &parameter.pattern {
                BindingPattern::BindingIdentifier(identifier) => {
                    self.locals.insert(identifier.name.as_str().to_owned());
                }
                _ => self.impure = true,
            }
        }
        if params.rest.is_some() {
            self.impure = true;
        }
        saved
    }

    /// Adds the locals declared directly in a memo function body.
    ///
    /// The memo body is analysed in place, not as a separate declaration, so
    /// its `var` and function-declaration names must join the current scope.
    /// [`LocalScan`] already collects exactly that set without entering nested
    /// function bodies.
    fn memo_body_locals(&mut self, body: &FunctionBody<'_>) {
        let mut scan = LocalScan {
            locals: BTreeSet::new(),
            mutable: BTreeSet::new(),
            self_name: self.self_name.clone(),
            memo: Vec::new(),
            bad: false,
        };
        scan.visit_function_body(body);
        if scan.bad {
            self.impure = true;
        }
        self.locals.extend(scan.locals);
        self.mutable.extend(scan.mutable);
        // Helper functions declared inside the memo body are part of the
        // decoder, not opaque nested code: analyse them in place too.
        self.memo.extend(scan.memo);
    }
}

impl<'a, 'k> Visit<'a> for PurityScan<'a, 'k> {
    fn visit_function(&mut self, function: &Function<'a>, _flags: ScopeFlags) {
        // Any function reached from the body is nested: a declaration or an
        // expression whose body this scan does not model. Treat it as opaque so
        // a call to it cannot be mistaken for a pure sibling declaration. The
        // exceptions are obfuscator memo assignments and callbacks passed to
        // modelled pure higher-order methods (`.map`, `.replace`, etc.).
        if !self.memo.contains(&function.span) && !self.pure_callbacks.contains(&function.span) {
            self.mark("nested function");
            return;
        }
        let saved_locals = self.locals.clone();
        let saved_mutable = self.mutable.clone();
        let _ = self.memo_params(&function.params, function.id.as_ref());
        if let Some(body) = &function.body {
            self.memo_body_locals(body);
            self.visit_function_body(body);
        }
        self.locals = saved_locals;
        self.mutable = saved_mutable;
    }

    fn visit_arrow_function_expression(&mut self, arrow: &ArrowFunctionExpression<'a>) {
        if !self.memo.contains(&arrow.span) && !self.pure_callbacks.contains(&arrow.span) {
            self.impure = true;
            return;
        }
        let saved_locals = self.locals.clone();
        let saved_mutable = self.mutable.clone();
        let _ = self.memo_params(&arrow.params, None);
        if let ArrowFunctionBody::FunctionBody(body) = &arrow.body {
            self.memo_body_locals(body);
            self.visit_function_body(body);
        } else if let Some(expression) = arrow.body.as_expression() {
            self.visit_expression(expression);
        }
        self.locals = saved_locals;
        self.mutable = saved_mutable;
    }

    fn visit_assignment_expression(&mut self, assignment: &AssignmentExpression<'a>) {
        let self_member = match &assignment.left {
            AssignmentTarget::StaticMemberExpression(member) => self.is_self_object(&member.object),
            AssignmentTarget::ComputedMemberExpression(member) => {
                self.is_self_object(&member.object)
            }
            _ => false,
        };
        if self_member {
            match &assignment.right {
                Expression::FunctionExpression(function) => self.memo.push(function.span),
                Expression::ArrowFunctionExpression(arrow) => self.memo.push(arrow.span),
                _ => {}
            }
        }
        match &assignment.left {
            AssignmentTarget::AssignmentTargetIdentifier(identifier) => {
                let name = identifier.name.as_str();
                if name == self.self_name {
                    // `decoder = function () { ... }; return decoder();` runs
                    // the assigned function, not this body again.
                    self.self_reassigned = true;
                } else if !self.locals.contains(name) {
                    self.mark("assignment");
                }
            }
            // The decoder memoises itself as `decoder.cache = ...`; properties
            // of the function object are state the interpreter models. Element
            // writes through a parameter or a locally created array stay inside
            // the folded call, which only ever receives constant arguments.
            AssignmentTarget::StaticMemberExpression(member) => {
                if !self.is_self_object(&member.object)
                    && !self.is_local_object(&member.object)
                    && !self.is_cache_object(&member.object)
                {
                    self.mark("member assignment");
                }
            }
            AssignmentTarget::ComputedMemberExpression(member) => {
                if !self.is_self_object(&member.object)
                    && !self.is_local_object(&member.object)
                    && !self.is_cache_object(&member.object)
                {
                    self.mark("member assignment");
                }
            }
            _ => self.mark("assignment target"),
        }
        walk::walk_assignment_expression(self, assignment);
    }

    fn visit_update_expression(&mut self, update: &UpdateExpression<'a>) {
        match &update.argument {
            SimpleAssignmentTarget::AssignmentTargetIdentifier(identifier) => {
                let name = identifier.name.as_str();
                if !self.locals.contains(name) && name != self.self_name {
                    self.mark("update");
                }
            }
            _ => self.mark("update target"),
        }
        walk::walk_update_expression(self, update);
    }

    fn visit_unary_expression(&mut self, unary: &UnaryExpression<'a>) {
        if unary.operator == oxc_syntax::operator::UnaryOperator::Delete {
            self.mark("delete");
        }
        walk::walk_unary_expression(self, unary);
    }

    fn visit_identifier_reference(&mut self, identifier: &IdentifierReference<'a>) {
        let name = identifier.name.as_str();
        if self.locals.contains(name) || name == self.self_name || is_allowed_global(name) {
            return;
        }
        // A free variable is state the bounded interpreter cannot see. It may
        // have been assigned after the modelled prelude, so any read of it
        // makes the function unsound to evaluate.
        self.references.insert(name.to_owned());
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        match &call.callee {
            Expression::Identifier(identifier) => {
                let name = identifier.name.as_str();
                // A recursive call re-enters this body. A path scan checked
                // only the branch this path takes, so record the call for the
                // caller to follow with its own arguments. A whole-function
                // scan stays conservative: treating recursion as a fixpoint
                // would change which declarations enter the purity closure, so
                // refuse it there.
                if name == self.self_name && !self.locals.contains(name) && !self.self_reassigned {
                    if self.allow_recursion {
                        // The follow-up evaluation only sees parameter
                        // bindings. An argument that reads a body local could
                        // resolve to a root constant with the same spelling and
                        // select the wrong branch, so refuse to follow it.
                        if self.call_reads_shadowed_local(call) {
                            self.mark("recursive call argument reads a local");
                        } else {
                            let call = self.alloc(call);
                            self.self_calls.push(call);
                        }
                    } else {
                        self.mark("recursive call");
                    }
                }
            }
            Expression::StaticMemberExpression(member) => {
                let method = member.property.name.as_str();
                if matches!(method, "apply" | "call")
                    && let Expression::Identifier(id) = &member.object
                    && !self.locals.contains(id.name.as_str())
                    && id.name.as_str() != self.self_name
                    && !is_allowed_global(id.name.as_str())
                {
                    // `helper.apply(...)` / `helper.call(...)` on a declared function:
                    // let `walk_call_expression` record `helper` in `self.references`
                    // so `purity_set` checks whether the target itself is pure.
                } else if !self.pure_member(&member.object, method) {
                    self.mark("call on member");
                } else if is_higher_order_pure_method(method) {
                    for argument in &call.arguments {
                        if let Some(span) = callback_span(argument) {
                            self.pure_callbacks.push(span);
                        }
                    }
                }
            }
            Expression::ComputedMemberExpression(member) => {
                let name = match &member.expression {
                    Expression::StringLiteral(literal) => literal.value.as_str(),
                    // `value[key]` where `key` is an immutable string constant.
                    // The same method-name check applies, so a local string or
                    // array can still only reach a modelled pure method.
                    Expression::Identifier(identifier) => self
                        .constant_strings
                        .get(identifier.name.as_str())
                        .map(String::as_str),
                    _ => None,
                };
                if !name.is_some_and(|name| self.pure_member(&member.object, name)) {
                    self.mark("call on computed member");
                } else if name.is_some_and(is_higher_order_pure_method) {
                    for argument in &call.arguments {
                        if let Some(span) = callback_span(argument) {
                            self.pure_callbacks.push(span);
                        }
                    }
                }
            }
            _ => self.mark("call"),
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_new_expression(&mut self, expression: &NewExpression<'a>) {
        if !is_pure_new_callee(&expression.callee) {
            self.mark("new");
        }
        walk::walk_new_expression(self, expression);
    }

    fn visit_throw_statement(&mut self, statement: &ThrowStatement<'a>) {
        self.impure = true;
        walk::walk_throw_statement(self, statement);
    }

    fn visit_await_expression(&mut self, expression: &AwaitExpression<'a>) {
        self.impure = true;
        walk::walk_await_expression(self, expression);
    }

    fn visit_yield_expression(&mut self, expression: &YieldExpression<'a>) {
        self.impure = true;
        walk::walk_yield_expression(self, expression);
    }

    fn visit_this_expression(&mut self, expression: &ThisExpression) {
        self.mark("this");
        walk::walk_this_expression(self, expression);
    }

    fn visit_with_statement(&mut self, statement: &WithStatement<'a>) {
        self.impure = true;
        walk::walk_with_statement(self, statement);
    }

    fn visit_tagged_template_expression(&mut self, expression: &TaggedTemplateExpression<'a>) {
        self.impure = true;
        walk::walk_tagged_template_expression(self, expression);
    }

    fn visit_jsx_element(&mut self, element: &JSXElement<'a>) {
        self.impure = true;
        walk::walk_jsx_element(self, element);
    }

    fn visit_class(&mut self, class: &Class<'a>) {
        self.impure = true;
        walk::walk_class(self, class);
    }

    fn visit_object_property(&mut self, property: &ObjectProperty<'a>) {
        if property.kind != PropertyKind::Init || property.method {
            self.impure = true;
        }
        walk::walk_object_property(self, property);
    }
}

fn pure_method(name: &str) -> bool {
    matches!(
        name,
        "push"
            | "pop"
            | "shift"
            | "unshift"
            | "slice"
            | "splice"
            | "join"
            | "indexOf"
            | "lastIndexOf"
            | "includes"
            | "forEach"
            | "map"
            | "filter"
            | "concat"
            | "reverse"
            | "charAt"
            | "charCodeAt"
            | "codePointAt"
            | "substring"
            | "substr"
            | "toUpperCase"
            | "toLowerCase"
            | "toString"
            | "trim"
            | "trimStart"
            | "trimEnd"
            | "repeat"
            | "split"
            | "replace"
            | "startsWith"
            | "endsWith"
            | "hasOwnProperty"
            | "constructor"
            | "fromCharCode"
            | "fromCodePoint"
            | "apply"
            | "call"
            | "stringify"
            | "parse"
            | "prototype"
            | "atob"
            | "btoa"
            | "decode"
            | "encode"
            | "test"
            | "from"
    )
}

fn is_higher_order_pure_method(name: &str) -> bool {
    matches!(
        name,
        "map" | "filter" | "forEach" | "find" | "some" | "every" | "reduce" | "replace"
    )
}

fn callback_span(argument: &Argument<'_>) -> Option<Span> {
    let mut expr = argument.as_expression()?;
    while let Expression::ParenthesizedExpression(paren) = expr {
        expr = &paren.expression;
    }
    match expr {
        Expression::FunctionExpression(f) => Some(f.span),
        Expression::ArrowFunctionExpression(a) => Some(a.span),
        _ => None,
    }
}

fn is_pure_new_callee(callee: &Expression<'_>) -> bool {
    matches!(
        callee,
        Expression::Identifier(id)
            if matches!(
                id.name.as_str(),
                "Uint8Array" | "TextDecoder" | "TextEncoder" | "RegExp" | "Proxy"
            )
    )
}

fn deobf_purity_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("DEOBF_PURITY").is_some())
}
