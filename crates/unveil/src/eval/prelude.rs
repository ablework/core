use super::*;

impl<'a> Machine<'a> {
    // -- module prelude ----------------------------------------------------

    /// Executes top-level initialisation that is safe to model.
    pub fn run_prelude(&mut self, program: &'a Program<'a>) -> Prelude {
        let mut prelude = Prelude::default();
        if self.hoist(&program.body, 0).is_err() {
            self.prelude_run = true;
            return prelude;
        }
        for statement in &program.body {
            match statement {
                Statement::FunctionDeclaration(_) => {}
                Statement::VariableDeclaration(declaration) => {
                    for declarator in &declaration.declarations {
                        let BindingPattern::BindingIdentifier(identifier) = &declarator.id else {
                            continue;
                        };
                        let name = identifier.name.as_str();
                        match &declarator.init {
                            Some(init) => match self.eval_expression(init, 0) {
                                Ok(value) => self.define(0, name, value),
                                // The initializer is outside the model: do not
                                // leave the hoisted `undefined` behind, which a
                                // later fold would mistake for the real value.
                                Err(_) => self.undefine(0, name),
                            },
                            None => self.define(0, name, Value::Undefined),
                        }
                    }
                }
                Statement::ExpressionStatement(statement) => {
                    let Some(call) = as_call(&statement.expression) else {
                        self.run_prelude_assignments(&statement.expression, None);
                        continue;
                    };
                    let rotation = self.is_rotation(call);
                    let result = if rotation {
                        self.eval_rotation(call)
                    } else {
                        self.eval_expression(&statement.expression, 0).map(|_| ())
                    };
                    match result {
                        Ok(()) => {
                            if rotation {
                                prelude.rotation = Some(statement.span);
                            }
                        }
                        Err(_) => {
                            if rotation {
                                prelude.rotation_failed = Some(statement.span);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        // A rotation prologue can sit inside a lazily initialised module
        // factory instead of the program root (a function expression passed to
        // a wrapper that invokes it on first access). The structural signature
        // is unchanged, so evaluate the first such statement here: the decoders
        // it feeds cannot be folded until the array has its final rotation.
        if prelude.rotation.is_none()
            && prelude.rotation_failed.is_none()
            && let Some((span, call)) = find_rotation_call(&program.body)
        {
            let result = self.eval_rotation(call);
            match result {
                Ok(()) => prelude.rotation = Some(span),
                Err(error) => {
                    if std::env::var_os("DEOBF_DEBUG").is_some() {
                        tracing::debug!("deobf: nested rotation error: {error:?}");
                    }
                    prelude.rotation_failed = Some(span);
                }
            }
        }
        // Bundlers and obfuscators wrap a module in one or more IIFEs, so the
        // constants and caches a decoder reads are declared inside a function
        // body rather than at the program root. Model those declarations
        // without executing the surrounding statements: the prelude is meant
        // to supply values, not to run the application.
        for statement in &program.body {
            self.run_nested_prelude(statement, 0, &mut prelude);
        }
        self.prelude_run = true;
        prelude
    }

    /// Evaluates a rotation prologue, replaying a cached result when possible.
    ///
    /// The loop is deterministic: it repeatedly rotates the same array until a
    /// checksum built from decoded strings matches. Later rewrite rounds start
    /// from the same accessor and array, so the final contents are known from
    /// the first round. Reusing them removes the loop from every later round.
    pub(crate) fn eval_rotation(&mut self, call: &'a CallExpression<'a>) -> Result<(), EvalError> {
        // The prologue's first act is to obtain the array through the accessor
        // passed as its first argument. Calling an identifier accessor here is
        // the same read the loop performs, and it gives the cache a concrete
        // array to compare. Other argument shapes are evaluated normally.
        let Some((accessor, id)) = self.rotation_array(call) else {
            if std::env::var_os("DEOBF_DEBUG").is_some() {
                tracing::debug!("deobf: rotation accessor not resolved");
            }
            return self.eval_call(call, 0).map(|_| ());
        };
        let Some(initial) = self.array_strings(id) else {
            if std::env::var_os("DEOBF_DEBUG").is_some() {
                tracing::debug!("deobf: rotation array {id} has no strings");
            }
            return self.eval_call(call, 0).map(|_| ());
        };
        let Some(checksum) = self.rotation_checksum(call) else {
            if std::env::var_os("DEOBF_DEBUG").is_some() {
                tracing::debug!("deobf: rotation checksum not resolved");
            }
            return self.eval_call(call, 0).map(|_| ());
        };
        if std::env::var_os("DEOBF_DEBUG").is_some() {
            tracing::debug!(
                "deobf: rotation accessor={accessor} id={id} len={} checksum={checksum}",
                initial.len()
            );
        }
        let cached = ROTATION_CACHE.with(|cache| {
            cache
                .borrow()
                .iter()
                .find(|entry| {
                    entry.accessor == accessor
                        && entry.initial == initial
                        && entry.checksum == checksum
                })
                .map(|entry| entry.rotated.clone())
        });
        if let Some(rotated) = cached {
            let mut values = Vec::with_capacity(rotated.len());
            for value in &rotated {
                values.push(self.intern(value)?);
            }
            self.arrays[id] = values;
            return Ok(());
        }
        let prev_guard = self.rotation_guard.replace(initial.len().saturating_add(4));
        let eval_result = self.eval_call(call, 0);
        self.rotation_guard = prev_guard;
        eval_result?;
        if std::env::var_os("DEOBF_DEBUG").is_some()
            && let Some(now) = self.array_strings(id)
        {
            let shifted = now.iter().position(|value| *value == initial[0]);
            tracing::debug!(
                "deobf: rotation initial[0]={:?} now[0]={:?} shift={:?}",
                initial[0],
                now[0],
                shifted
            );
        }
        if let Some(rotated) = self.array_strings(id) {
            ROTATION_CACHE.with(|cache| {
                let mut cache = cache.borrow_mut();
                if cache.len() >= ROTATION_CACHE_LIMIT {
                    cache.clear();
                }
                cache.push(RotationCacheEntry {
                    accessor: accessor.to_owned(),
                    initial,
                    checksum,
                    rotated,
                });
            });
        }
        Ok(())
    }

    /// Returns the accessor name and array a rotation prologue rotates, if its
    /// first argument is a plain identifier holding the accessor (or the array
    /// itself).
    pub(crate) fn rotation_array(
        &mut self,
        call: &'a CallExpression<'a>,
    ) -> Option<(&'a str, usize)> {
        let Some(Argument::Identifier(identifier)) = call.arguments.first() else {
            return None;
        };
        let value = self.lookup(0, identifier.name.as_str())?;
        let array = match value {
            Value::Array(_) => value,
            Value::Function(_) => self.call_value(value, Vec::new()).ok()?,
            _ => return None,
        };
        let Value::Array(id) = array else {
            return None;
        };
        Some((identifier.name.as_str(), id))
    }

    /// Evaluates the checksum argument of a rotation prologue.
    ///
    /// Only side-effect-free values are accepted; anything else falls back to
    /// evaluating the whole statement without the cache.
    pub(crate) fn rotation_checksum(&mut self, call: &'a CallExpression<'a>) -> Option<u64> {
        let argument = call.arguments.get(1)?;
        let expression = argument.as_expression()?;
        if !is_prelude_value(expression) {
            return None;
        }
        match self.eval_expression(expression, 0).ok()? {
            Value::Num(value) => Some(value.to_bits()),
            _ => None,
        }
    }

    /// Returns an array's contents when every element is a string.
    ///
    /// Rotation arrays hold decoded strings, and those are the only values the
    /// cache can carry between machines: arena indices are machine-local.
    pub(crate) fn array_strings(&self, id: usize) -> Option<Vec<String>> {
        let values = self.arrays.get(id)?;
        let mut out = Vec::with_capacity(values.len());
        for value in values {
            match value {
                Value::Str(index) => out.push(self.strings.get(*index)?.clone()),
                _ => return None,
            }
        }
        Some(out)
    }

    /// Applies the constant writes a prelude statement performs, in order.
    ///
    /// A root statement may initialise any binding the module declared. Inside
    /// a wrapper IIFE only names declared by that same body are accepted: an
    /// unqualified write to an outer binding would be state the prelude has no
    /// licence to invent.
    pub(crate) fn run_prelude_assignments(
        &mut self,
        expression: &'a Expression<'a>,
        declared: Option<&BTreeSet<&'a str>>,
    ) {
        if let Some(assignments) = prelude_assignments(expression) {
            for (name, right) in assignments {
                if declared.is_some_and(|declared| !declared.contains(name))
                    || self.lookup_local(0, name).is_none()
                {
                    continue;
                }
                match self.eval_expression(right, 0) {
                    Ok(value) => {
                        let _ = self.assign_ident(0, name, value);
                    }
                    // A later assignment in the same sequence can read this one,
                    // so stop where the real sequence would.
                    Err(_) => break,
                }
            }
            return;
        }
        self.run_prelude_member_assignments(expression, declared);
    }

    fn run_prelude_member_assignments(
        &mut self,
        expression: &'a Expression<'a>,
        declared: Option<&BTreeSet<&'a str>>,
    ) {
        let Some(writes) = prelude_member_assignments(expression) else {
            return;
        };
        for (obj_name, key, right) in writes {
            if declared.is_some_and(|declared| !declared.contains(obj_name))
                || self.lookup_local(0, obj_name).is_none()
            {
                continue;
            }
            let value = match self.eval_expression(right, 0) {
                Ok(v) => v,
                Err(_) => break,
            };
            let Some(obj) = self.lookup_local(0, obj_name) else {
                continue;
            };
            let key_val = match self.intern(&key) {
                Ok(v) => v,
                Err(_) => break,
            };
            if self.write_to_member(obj, key_val, value).is_err() {
                break;
            }
        }
    }

    /// Defines variable declarations found through directly nested IIFEs.
    ///
    /// Only expression statements whose callee is an immediately invoked
    /// function are followed. That is the wrapper shape bundlers emit; a
    /// callback stored for later is not a prelude, and executing it would
    /// invent state the input does not have.
    pub(crate) fn run_nested_prelude(
        &mut self,
        statement: &'a Statement<'a>,
        depth: u8,
        prelude: &mut Prelude,
    ) {
        if depth >= MAX_PRELUDE_DEPTH {
            return;
        }
        let Some(body) = module_wrapper_body(statement, depth == 0) else {
            return;
        };
        let mut declared: BTreeSet<&'a str> = BTreeSet::new();
        let mut declared_fns: BTreeMap<&'a str, &'a Function<'a>> = BTreeMap::new();
        for statement in &body.statements {
            match statement {
                Statement::VariableDeclaration(declaration) => {
                    for declarator in &declaration.declarations {
                        if let BindingPattern::BindingIdentifier(identifier) = &declarator.id {
                            declared.insert(identifier.name.as_str());
                        }
                    }
                }
                Statement::FunctionDeclaration(function) => {
                    if let Some(id) = &function.id {
                        let name = id.name.as_str();
                        declared.insert(name);
                        declared_fns.insert(name, function);
                        if self.lookup(0, name).is_none()
                            && let Ok(value) = self.make_function(function, 0)
                        {
                            self.define(0, name, value);
                        }
                    }
                }
                _ => {}
            }
        }
        let allowed_names: BTreeSet<String> = declared.iter().map(|&n| n.to_owned()).collect();
        let mut empty_tables: Vec<&'a str> = Vec::new();
        let mut body_failed_inits: Vec<&'a str> = Vec::new();
        for statement in &body.statements {
            match statement {
                Statement::VariableDeclaration(declaration) => {
                    for declarator in &declaration.declarations {
                        let BindingPattern::BindingIdentifier(identifier) = &declarator.id else {
                            continue;
                        };
                        let name = identifier.name.as_str();
                        if self.lookup(0, name).is_some() {
                            continue;
                        }
                        match &declarator.init {
                            Some(init) => match self.eval_expression(init, 0) {
                                Ok(value) => {
                                    let is_empty_table = match value {
                                        Value::Array(id) => {
                                            self.arrays.get(id).is_some_and(Vec::is_empty)
                                        }
                                        Value::Object(id) => {
                                            self.objects.get(id).is_some_and(IndexMap::is_empty) //low-k
                                        }
                                        _ => false,
                                    };
                                    if is_empty_table {
                                        empty_tables.push(name);
                                    }
                                    self.define(0, name, value);
                                }
                                Err(_) => self.undefine(0, name),
                            },
                            None => self.define(0, name, Value::Undefined),
                        }
                    }
                }
                Statement::ExpressionStatement(statement) => {
                    self.run_nested_prelude_expr(
                        &statement.expression,
                        &declared,
                        &allowed_names,
                        &mut body_failed_inits,
                        prelude,
                    );
                }
                _ => {}
            }
        }
        if !body_failed_inits.is_empty() && !empty_tables.is_empty() {
            let tainted = collect_transitive_idents(&body_failed_inits, &declared_fns);
            for name in empty_tables {
                if !tainted.contains(name) {
                    continue;
                }
                let still_empty = match self.lookup(0, name) {
                    Some(Value::Array(id)) => self.arrays.get(id).is_some_and(Vec::is_empty),
                    Some(Value::Object(id)) => {
                        self.objects.get(id).is_some_and(IndexMap::is_empty) //low-k
                    }
                    _ => false,
                };
                if still_empty {
                    self.undefine(0, name);
                }
            }
        }
        for statement in &body.statements {
            self.run_nested_prelude(statement, depth + 1, prelude);
        }
    }

    fn run_nested_prelude_expr(
        &mut self,
        expr: &'a Expression<'a>,
        declared: &BTreeSet<&'a str>,
        allowed_names: &BTreeSet<String>,
        body_failed_inits: &mut Vec<&'a str>,
        prelude: &mut Prelude,
    ) {
        let stripped = crate::util::strip_parens(expr);
        if let Expression::SequenceExpression(seq) = stripped {
            for item in &seq.expressions {
                self.run_nested_prelude_expr(
                    item,
                    declared,
                    allowed_names,
                    body_failed_inits,
                    prelude,
                );
            }
            return;
        }
        if let Expression::CallExpression(call) = stripped
            && !call.optional
            && call.arguments.is_empty()
            && let Expression::Identifier(id) = crate::util::strip_parens(&call.callee)
            && declared.contains(id.name.as_str())
            && matches!(self.lookup(0, id.name.as_str()), Some(Value::Function(_)))
        {
            self.begin_trial();
            let ok = self.eval_expression(stripped, 0).is_ok() && self.trial_allows(allowed_names);
            if ok {
                self.commit_trial();
                prelude.executed_inits.insert(id.name.as_str().to_owned());
            } else {
                self.rollback_trial();
                prelude.failed_inits.insert(id.name.as_str().to_owned());
                body_failed_inits.push(id.name.as_str());
            }
            return;
        }
        self.run_prelude_assignments(expr, Some(declared));
    }

    /// Defines a function declaration in the root scope.
    ///
    /// Defines a function under an explicit binding name in root scope `0`.
    pub fn define_function_as(
        &mut self,
        name: &str,
        function: &'a Function<'a>,
    ) -> Result<(), EvalError> {
        self.define_function_in_scope(0, name, function)
    }

    pub fn define_function_in_scope(
        &mut self,
        env: usize,
        name: &str,
        function: &'a Function<'a>,
    ) -> Result<(), EvalError> {
        let value = self.make_function(function, env)?;
        self.define(env, name, value);
        Ok(())
    }

    /// Builds a callable value for one specific declaration.
    ///
    /// A bundle can reuse a short name (`function r`) in several scopes. The
    /// folder resolves the call site to the declaration it can see, so it must
    /// invoke that AST rather than look the name up in the root environment,
    /// where a different `r` may have been installed.
    pub fn function_value(&mut self, function: &'a Function<'a>) -> Result<Value, EvalError> {
        self.make_function(function, 0)
    }

    /// Pushes a temporary scope holding `bindings` for repeated read-only
    /// evaluations (such as scanning every `case` label in a large `switch`
    /// dispatcher without allocating a fresh `BTreeMap` per `case`).
    pub fn push_bindings_scope(&mut self, bindings: &[(&str, Value)]) -> (usize, usize) {
        let saved = self.scopes.len();
        let env = self.push_function_scope(Some(0));
        for (name, value) in bindings {
            self.define(env, name, *value);
        }
        (saved, env)
    }

    /// Evaluates an expression inside an active scope pushed by
    /// [`Self::push_bindings_scope`].
    pub fn eval_in_scope(
        &mut self,
        env: usize,
        expression: &'a Expression<'a>,
    ) -> Result<Value, EvalError> {
        self.eval_expression(expression, env)
    }

    /// Restores the scope stack saved by [`Self::push_bindings_scope`].
    pub fn pop_bindings_scope(&mut self, saved: usize) {
        self.scopes.truncate(saved);
    }

    /// JavaScript truthiness for a modelled value.
    #[must_use]
    pub fn is_truthy(&self, value: Value) -> bool {
        self.truthy(value)
    }

    /// Strict equality for modelled values. `None` means the pair is outside
    /// the modelled subset and the caller must not branch on it.
    #[must_use]
    pub fn same_value(&self, left: Value, right: Value) -> Option<bool> {
        match (left, right) {
            (Value::Undefined, Value::Undefined) | (Value::Null, Value::Null) => Some(true),
            (Value::Bool(left), Value::Bool(right)) => Some(left == right),
            (Value::Num(left), Value::Num(right)) => Some(left == right),
            (Value::BigInt(left), Value::BigInt(right)) => Some(left == right),
            (Value::Str(left), Value::Str(right)) => {
                Some(self.strings.get(left) == self.strings.get(right))
            }
            (Value::Array(left), Value::Array(right))
            | (Value::Object(left), Value::Object(right))
            | (Value::Bytes(left), Value::Bytes(right))
            | (Value::DataView(left), Value::DataView(right))
            | (Value::Proxy(left), Value::Proxy(right))
            | (Value::Function(left), Value::Function(right)) => Some(left == right),
            (Value::Builtin(left), Value::Builtin(right)) => Some(left == right),
            _ => Some(false),
        }
    }

    /// Returns true when the call has the shape of a string-array rotation
    /// prologue: an immediately invoked function that pushes and shifts an
    /// array-like first argument.
    pub(crate) fn is_rotation(&self, call: &'a CallExpression<'a>) -> bool {
        is_rotation_shape(call)
    }
}

/// Returns the span of the first rotation-shaped statement.
///
/// The check is structural, so pruning can identify the prologue even when no
/// fold candidate forced the interpreter to evaluate it. The statement may be
/// nested inside a lazily initialised module factory rather than at the
/// program root.
pub fn rotation_span(program: &Program<'_>) -> Option<Span> {
    find_rotation_call(&program.body).map(|(span, _)| span)
}

/// Finds the first rotation-shaped call and the expression statement that
/// contains it.
fn find_rotation_call<'a>(
    statements: &'a [Statement<'a>],
) -> Option<(Span, &'a CallExpression<'a>)> {
    statements.iter().find_map(find_rotation_in_statement)
}

fn find_rotation_in_statement<'a>(
    statement: &'a Statement<'a>,
) -> Option<(Span, &'a CallExpression<'a>)> {
    match statement {
        Statement::ExpressionStatement(expression) => {
            if let Some(call) = as_call(&expression.expression)
                && is_rotation_shape(call)
            {
                return Some((expression.span, call));
            }
            find_rotation_in_expression(&expression.expression).map(|call| (call.span, call))
        }
        Statement::FunctionDeclaration(function) => function
            .body
            .as_deref()
            .and_then(|body| find_rotation_call(&body.statements)),
        Statement::ReturnStatement(statement) => statement
            .argument
            .as_ref()
            .and_then(find_rotation_in_expression)
            .map(|call| (call.span, call)),
        Statement::BlockStatement(block) => find_rotation_call(&block.body),
        Statement::IfStatement(statement) => find_rotation_in_statement(&statement.consequent)
            .or_else(|| {
                statement
                    .alternate
                    .as_ref()
                    .and_then(find_rotation_in_statement)
            }),
        Statement::WhileStatement(statement) => find_rotation_in_statement(&statement.body),
        Statement::DoWhileStatement(statement) => find_rotation_in_statement(&statement.body),
        Statement::ForStatement(statement) => find_rotation_in_statement(&statement.body),
        Statement::ForOfStatement(statement) => find_rotation_in_statement(&statement.body),
        Statement::ForInStatement(statement) => find_rotation_in_statement(&statement.body),
        Statement::TryStatement(statement) => find_rotation_call(&statement.block.body)
            .or_else(|| {
                statement
                    .handler
                    .as_ref()
                    .and_then(|handler| find_rotation_call(&handler.body.body))
            })
            .or_else(|| {
                statement
                    .finalizer
                    .as_ref()
                    .and_then(|finalizer| find_rotation_call(&finalizer.body))
            }),
        Statement::SwitchStatement(statement) => statement
            .cases
            .iter()
            .find_map(|case| find_rotation_call(&case.consequent)),
        Statement::LabeledStatement(statement) => find_rotation_in_statement(&statement.body),
        Statement::WithStatement(statement) => find_rotation_in_statement(&statement.body),
        _ => None,
    }
}

fn find_rotation_in_expression<'a>(
    expression: &'a Expression<'a>,
) -> Option<&'a CallExpression<'a>> {
    if let Expression::CallExpression(call) = expression {
        if is_rotation_shape(call) {
            return Some(call);
        }
        return find_rotation_in_expression(&call.callee).or_else(|| {
            call.arguments.iter().find_map(|argument| {
                argument
                    .as_expression()
                    .and_then(find_rotation_in_expression)
            })
        });
    }
    match expression {
        Expression::NewExpression(new) => find_rotation_in_expression(&new.callee).or_else(|| {
            new.arguments.iter().find_map(|argument| {
                argument
                    .as_expression()
                    .and_then(find_rotation_in_expression)
            })
        }),
        Expression::FunctionExpression(function) => function
            .body
            .as_deref()
            .and_then(|body| find_rotation_call(&body.statements))
            .map(|(_, call)| call),
        Expression::ArrowFunctionExpression(arrow) => match &arrow.body {
            ArrowFunctionBody::FunctionBody(body) => {
                find_rotation_call(&body.statements).map(|(_, call)| call)
            }
            body => body.as_expression().and_then(find_rotation_in_expression),
        },
        Expression::ParenthesizedExpression(paren) => {
            find_rotation_in_expression(&paren.expression)
        }
        Expression::AssignmentExpression(assignment) => {
            find_rotation_in_expression(&assignment.right)
        }
        Expression::SequenceExpression(sequence) => sequence
            .expressions
            .iter()
            .find_map(find_rotation_in_expression),
        Expression::ConditionalExpression(conditional) => {
            find_rotation_in_expression(&conditional.test)
                .or_else(|| find_rotation_in_expression(&conditional.consequent))
                .or_else(|| find_rotation_in_expression(&conditional.alternate))
        }
        Expression::BinaryExpression(binary) => find_rotation_in_expression(&binary.left)
            .or_else(|| find_rotation_in_expression(&binary.right)),
        Expression::LogicalExpression(logical) => find_rotation_in_expression(&logical.left)
            .or_else(|| find_rotation_in_expression(&logical.right)),
        Expression::UnaryExpression(unary) => find_rotation_in_expression(&unary.argument),
        Expression::StaticMemberExpression(member) => find_rotation_in_expression(&member.object),
        Expression::ComputedMemberExpression(member) => find_rotation_in_expression(&member.object)
            .or_else(|| find_rotation_in_expression(&member.expression)),
        Expression::AwaitExpression(await_expression) => {
            find_rotation_in_expression(&await_expression.argument)
        }
        Expression::TemplateLiteral(template) => template
            .expressions
            .iter()
            .find_map(find_rotation_in_expression),
        _ => None,
    }
}

pub(crate) fn is_rotation_shape(call: &CallExpression<'_>) -> bool {
    if call.arguments.len() < 2 || call.arguments.len() > 3 {
        return false;
    }
    let has_module_arg = call.arguments.iter().any(|arg| {
        arg.as_expression().is_some_and(|expr| {
            let expr = crate::util::strip_parens(expr);
            match expr {
                Expression::Identifier(id) => matches!(
                    id.name.as_str(),
                    "module" | "exports" | "require" | "window" | "document"
                ),
                Expression::StaticMemberExpression(m) => matches!(
                    crate::util::strip_parens(&m.object),
                    Expression::Identifier(id) if id.name.as_str() == "module"
                ),
                _ => false,
            }
        })
    });
    if has_module_arg {
        return false;
    }

    let mut scan = RotationScan::default();
    let callee = crate::util::strip_parens(&call.callee);
    match callee {
        Expression::FunctionExpression(function) => {
            if let Some(body) = &function.body {
                scan.visit_function_body(body);
            } else {
                return false;
            }
        }
        Expression::ArrowFunctionExpression(arrow) => match &arrow.body {
            ArrowFunctionBody::FunctionBody(body) => scan.visit_function_body(body),
            _ => return false,
        },
        _ => return false,
    }
    scan.has_loop
        && !scan.has_external_global
        && ((scan.push && scan.shift) || (scan.unshift && scan.pop))
}

/// Structural check for obfuscator.io string-array rotation IIFEs. Never
/// descends into nested functions and rejects DOM/module wrappers.
#[derive(Default)]
struct RotationScan {
    push: bool,
    shift: bool,
    unshift: bool,
    pop: bool,
    has_loop: bool,
    has_external_global: bool,
}

impl<'a> oxc_ast_visit::Visit<'a> for RotationScan {
    fn visit_function(&mut self, _: &Function<'a>, _: ScopeFlags) {}

    fn visit_arrow_function_expression(&mut self, _: &ArrowFunctionExpression<'a>) {}

    fn visit_while_statement(&mut self, statement: &WhileStatement<'a>) {
        self.has_loop = true;
        oxc_ast_visit::walk::walk_while_statement(self, statement);
    }

    fn visit_for_statement(&mut self, statement: &ForStatement<'a>) {
        self.has_loop = true;
        oxc_ast_visit::walk::walk_for_statement(self, statement);
    }

    fn visit_do_while_statement(&mut self, statement: &DoWhileStatement<'a>) {
        self.has_loop = true;
        oxc_ast_visit::walk::walk_do_while_statement(self, statement);
    }

    fn visit_identifier_reference(&mut self, identifier: &IdentifierReference<'a>) {
        if matches!(
            identifier.name.as_str(),
            "window" | "document" | "console" | "require" | "module" | "exports" | "fetch" | "self"
        ) {
            self.has_external_global = true;
        }
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if let Some(name) = call_property_name(call) {
            match name {
                "push" => self.push = true,
                "shift" => self.shift = true,
                "unshift" => self.unshift = true,
                "pop" => self.pop = true,
                _ => {}
            }
        }
        oxc_ast_visit::walk::walk_call_expression(self, call);
    }
}

pub(crate) fn as_call<'a>(expression: &'a Expression<'a>) -> Option<&'a CallExpression<'a>> {
    match expression {
        Expression::CallExpression(call) => Some(call),
        Expression::ParenthesizedExpression(paren) => as_call(&paren.expression),
        Expression::UnaryExpression(unary)
            if matches!(
                unary.operator,
                UnaryOperator::LogicalNot
                    | UnaryOperator::BitwiseNot
                    | UnaryOperator::UnaryPlus
                    | UnaryOperator::UnaryNegation
                    | UnaryOperator::Void
            ) =>
        {
            as_call(&unary.argument)
        }
        _ => None,
    }
}

/// Flattens a statement expression into plain assignments of side-effect-free
/// values.
///
/// Obfuscators declare a block of names with `var a, b, ...;` and initialise
/// them later with one sequence expression: `a = 1, b = "x", ...;`. The
/// interpreter must observe those writes to supply the constants a decoder
/// reads, but the prelude must never run application code. Only `name = value`
/// whose value cannot call, construct, write, or reach a getter is accepted.
pub(crate) fn prelude_assignments<'a>(
    expression: &'a Expression<'a>,
) -> Option<Vec<(&'a str, &'a Expression<'a>)>> {
    match expression {
        Expression::SequenceExpression(sequence) => {
            let mut assignments = Vec::new();
            for expression in &sequence.expressions {
                assignments.extend(prelude_assignments(expression)?);
            }
            Some(assignments)
        }
        Expression::AssignmentExpression(assignment) => {
            if assignment.operator != AssignmentOperator::Assign {
                return None;
            }
            let AssignmentTarget::AssignmentTargetIdentifier(identifier) = &assignment.left else {
                return None;
            };
            is_prelude_value(&assignment.right)
                .then_some(vec![(identifier.name.as_str(), &assignment.right)])
        }
        Expression::ParenthesizedExpression(paren) => prelude_assignments(&paren.expression),
        _ => None,
    }
}

/// Flattens ordered member-population writes: `t.k = v` / `t["k"] = v` where
/// `t` is a plain binding, key is static, and value is a prelude-safe constant.
/// This enables eval prelude to model table initialization patterns used by
/// decoders without executing arbitrary code.
pub(crate) fn prelude_member_assignments<'a>(
    expression: &'a Expression<'a>,
) -> Option<Vec<(&'a str, String, &'a Expression<'a>)>> {
    match expression {
        Expression::SequenceExpression(sequence) => {
            let mut assignments = Vec::new();
            for expression in &sequence.expressions {
                assignments.extend(prelude_member_assignments(expression)?);
            }
            Some(assignments)
        }
        Expression::AssignmentExpression(assignment) => {
            if assignment.operator != AssignmentOperator::Assign {
                return None;
            }
            let (obj_name, key) = static_member_target(&assignment.left)?;
            if !is_prelude_value(&assignment.right) {
                return None;
            }
            Some(vec![(obj_name, key, &assignment.right)])
        }
        Expression::ParenthesizedExpression(paren) => prelude_member_assignments(&paren.expression),
        _ => None,
    }
}

fn static_member_target<'a>(target: &'a AssignmentTarget<'a>) -> Option<(&'a str, String)> {
    match target {
        AssignmentTarget::StaticMemberExpression(member) => {
            let obj = crate::util::strip_parens(&member.object);
            let Expression::Identifier(id) = obj else {
                return None;
            };
            Some((id.name.as_str(), member.property.name.as_str().to_owned()))
        }
        AssignmentTarget::ComputedMemberExpression(member) => {
            let obj = crate::util::strip_parens(&member.object);
            let Expression::Identifier(id) = obj else {
                return None;
            };
            let key = crate::util::static_member_key(&member.expression)?;
            Some((id.name.as_str(), key))
        }
        _ => None,
    }
}

/// True for an expression whose evaluation in the prelude cannot run user code
/// or mutate modelled state.
pub(crate) fn is_prelude_value(expression: &Expression<'_>) -> bool {
    match expression {
        Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_)
        | Expression::BigIntLiteral(_)
        | Expression::RegExpLiteral(_) => true,
        // A plain binding read has no getter and no initializer side effect.
        Expression::Identifier(_) => true,
        Expression::TemplateLiteral(template) => template.expressions.iter().all(is_prelude_value),
        Expression::UnaryExpression(unary) => {
            unary.operator != UnaryOperator::Delete && is_prelude_value(&unary.argument)
        }
        Expression::BinaryExpression(binary) => {
            is_prelude_value(&binary.left) && is_prelude_value(&binary.right)
        }
        Expression::LogicalExpression(logical) => {
            is_prelude_value(&logical.left) && is_prelude_value(&logical.right)
        }
        Expression::ConditionalExpression(conditional) => {
            is_prelude_value(&conditional.test)
                && is_prelude_value(&conditional.consequent)
                && is_prelude_value(&conditional.alternate)
        }
        Expression::ParenthesizedExpression(paren) => is_prelude_value(&paren.expression),
        Expression::TSAsExpression(ts) => is_prelude_value(&ts.expression),
        Expression::TSSatisfiesExpression(ts) => is_prelude_value(&ts.expression),
        Expression::TSNonNullExpression(ts) => is_prelude_value(&ts.expression),
        Expression::TSTypeAssertion(ts) => is_prelude_value(&ts.expression),
        _ => false,
    }
}

/// Returns the body of an immediately invoked function expression, if the
/// statement is one. Unary operators such as the leading `!` in
/// `!function () { ... }()` are transparent here.
pub(crate) fn iife_body<'a>(statement: &'a Statement<'a>) -> Option<&'a FunctionBody<'a>> {
    let Statement::ExpressionStatement(statement) = statement else {
        return None;
    };
    let mut expression = &statement.expression;
    loop {
        expression = match expression {
            Expression::ParenthesizedExpression(paren) => &paren.expression,
            Expression::UnaryExpression(unary) => &unary.argument,
            _ => break,
        };
    }
    let Expression::CallExpression(call) = expression else {
        return None;
    };
    let mut callee = &call.callee;
    while let Expression::ParenthesizedExpression(paren) = callee {
        callee = &paren.expression;
    }
    match callee {
        Expression::FunctionExpression(function) => function.body.as_deref(),
        Expression::ArrowFunctionExpression(arrow) => match &arrow.body {
            ArrowFunctionBody::FunctionBody(body) => Some(body),
            _ => None,
        },
        _ => None,
    }
}

/// Returns the body of an IIFE or (at module root) a bare module factory
/// wrapper such as `(function(n, r) { ... })` extracted by the bundle splitter.
pub(crate) fn module_wrapper_body<'a>(
    statement: &'a Statement<'a>,
    allow_bare_fn: bool,
) -> Option<&'a FunctionBody<'a>> {
    if let Some(body) = iife_body(statement) {
        return Some(body);
    }
    if !allow_bare_fn {
        return None;
    }
    let Statement::ExpressionStatement(statement) = statement else {
        return None;
    };
    match crate::util::strip_parens(&statement.expression) {
        Expression::FunctionExpression(function) => function.body.as_deref(),
        Expression::ArrowFunctionExpression(arrow) => match &arrow.body {
            ArrowFunctionBody::FunctionBody(body) => Some(body),
            _ => None,
        },
        _ => None,
    }
}

fn collect_transitive_idents<'a>(
    roots: &[&'a str],
    declared_fns: &BTreeMap<&'a str, &'a Function<'a>>,
) -> BTreeSet<&'a str> {
    #[derive(Default)]
    struct IdentScan<'a>(Vec<&'a str>);
    impl<'a> Visit<'a> for IdentScan<'a> {
        fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
            self.0.push(id.name.as_str());
        }
    }

    let mut visited_fns: BTreeSet<&'a str> = BTreeSet::new();
    let mut idents: BTreeSet<&'a str> = BTreeSet::new();
    let mut queue: Vec<&'a str> = roots.to_vec();
    while let Some(name) = queue.pop() {
        if !visited_fns.insert(name) {
            continue;
        }
        if let Some(func) = declared_fns.get(name)
            && let Some(body) = &func.body
        {
            let mut scan = IdentScan::default();
            scan.visit_function_body(body);
            for ident in scan.0 {
                idents.insert(ident);
                if declared_fns.contains_key(ident) && !visited_fns.contains(ident) {
                    queue.push(ident);
                }
            }
        }
    }
    idents
}

pub(crate) fn call_property_name<'a>(call: &'a CallExpression<'a>) -> Option<&'a str> {
    match &call.callee {
        Expression::StaticMemberExpression(member) => Some(member.property.name.as_str()),
        Expression::ComputedMemberExpression(member) => match &member.expression {
            Expression::StringLiteral(literal) => literal.value.as_str(),
            _ => None,
        },
        _ => None,
    }
}
