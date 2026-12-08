use super::*;

/// Removes unreferenced bindings whose initializer cannot run code or throw.
///
/// The analysis is program-wide rather than per declaration: obfuscators chain
/// dead aliases across statements (`const a = decoder;` at the top, then
/// `const b = a;` inside a method), and a read inside another removable
/// initializer must not keep the chain alive. Candidates are rejected until
/// every surviving read lies outside a removed initializer.
pub(crate) fn dead_declarations(
    unit: &SyntaxUnit<'_, '_>,
    functions: &BTreeMap<String, Vec<&Function<'_>>>,
    edits: &mut Vec<Edit>,
    stats: &mut Stats,
) -> Vec<Span> {
    if bindings_observable(unit.source) {
        return Vec::new();
    }
    let mut refs = ReferenceScan::default();
    refs.visit_program(unit.program);
    let aliases = quiet_aliases(unit.program, functions);

    let mut scan = DeclarationScan {
        functions,
        aliases,
        declarations: Vec::new(),
        depth: 0,
    };
    scan.visit_program(unit.program);

    let mut accepted: Vec<Vec<bool>> = scan
        .declarations
        .iter()
        .map(|declaration| {
            declaration
                .declarators
                .iter()
                .map(|declarator| declarator.candidate.is_some())
                .collect()
        })
        .collect();

    // A binding may go only when every read of it disappears too. Reads inside
    // any removable initializer are fine; a read from live code vetoes the
    // binding. Dropping one declarator can expose a read into another, so
    // reject candidates until the set stops shrinking.
    loop {
        let mut removable_spans: Vec<Span> = Vec::new();
        for (declaration, accepted) in scan.declarations.iter().zip(&accepted) {
            for (declarator, accepted) in declaration.declarators.iter().zip(accepted) {
                if let (Some(candidate), true) = (&declarator.candidate, accepted) {
                    removable_spans.push(candidate.span);
                }
            }
        }
        removable_spans.sort_unstable_by_key(|span| (span.start, span.end));
        let mut changed = false;
        for (declaration, accepted) in scan.declarations.iter().zip(&mut accepted) {
            for (declarator, accepted) in declaration.declarators.iter().zip(accepted) {
                if !*accepted {
                    continue;
                }
                let Some(candidate) = &declarator.candidate else {
                    *accepted = false;
                    continue;
                };
                let outside = refs
                    .names
                    .get(candidate.name.as_str())
                    .is_some_and(|references| {
                        references.iter().any(|reference| {
                            // A reference lies inside some removable declarator iff
                            // there is a span with `span.start <= reference.start`
                            // and `reference.end <= span.end`.
                            let idx = removable_spans
                                .partition_point(|span| span.start <= reference.start);
                            let mut covered = false;
                            for span in removable_spans[..idx].iter().rev() {
                                if crate::util::contains(*span, *reference) {
                                    covered = true;
                                    break;
                                }
                                if span.end < reference.start {
                                    break;
                                }
                            }
                            !covered
                        })
                    });
                if outside {
                    *accepted = false;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    let mut removed = Vec::new();
    for (declaration, accepted) in scan.declarations.iter().zip(&accepted) {
        emit_dead_declaration(
            unit.source,
            declaration,
            accepted,
            edits,
            stats,
            &mut removed,
        );
    }
    removed
}

/// Collects removable variable declarations with a candidate flag per
/// declarator.
///
/// Obfuscators pack decoder aliases and object tables into one declaration, so
/// a dead alias usually shares the statement with live bindings. Individual
/// declarators are cut out with their separating comma; only a declaration
/// whose bindings are all dead is removed whole. Top-level `var` and `let`
/// bindings stay observable to later scripts and are never candidates.
pub(crate) struct DeclarationScan<'s, 'a> {
    pub(crate) functions: &'s BTreeMap<String, Vec<&'a Function<'a>>>,
    pub(crate) aliases: BTreeSet<String>,
    pub(crate) declarations: Vec<DeclarationInfo>,
    /// Function nesting depth. A top-level `var` or `let` is observable by
    /// later scripts, so only `const` may disappear at depth zero.
    pub(crate) depth: usize,
}

pub(crate) struct DeclarationInfo {
    pub(crate) statement: Span,
    pub(crate) declarators: Vec<DeclaratorInfo>,
}

pub(crate) struct DeclaratorInfo {
    pub(crate) span: Span,
    pub(crate) candidate: Option<Candidate>,
}

impl<'a> Visit<'a> for DeclarationScan<'_, 'a> {
    fn visit_statement(&mut self, statement: &Statement<'a>) {
        if let Statement::VariableDeclaration(declaration) = statement {
            self.declaration(declaration, statement.span(), self.depth == 0);
        }
        walk::walk_statement(self, statement);
    }

    fn visit_function(&mut self, function: &Function<'a>, flags: ScopeFlags) {
        self.depth += 1;
        walk::walk_function(self, function, flags);
        self.depth -= 1;
    }

    fn visit_arrow_function_expression(&mut self, function: &ArrowFunctionExpression<'a>) {
        self.depth += 1;
        walk::walk_arrow_function_expression(self, function);
        self.depth -= 1;
    }
}

impl<'a> DeclarationScan<'_, 'a> {
    pub(crate) fn declaration(
        &mut self,
        declaration: &VariableDeclaration<'a>,
        statement: Span,
        top_level: bool,
    ) {
        // Declarators are initialised left to right, so a later initializer may
        // read any binding declared before it. Avoid cloning `self.aliases` per
        // declaration by tracking only the names declared earlier in this
        // statement alongside `&self.aliases`.
        let mut earlier: Vec<&str> = Vec::new();
        let mut declarators = Vec::with_capacity(declaration.declarations.len());
        for declarator in &declaration.declarations {
            let BindingPattern::BindingIdentifier(identifier) = &declarator.id else {
                declarators.push(DeclaratorInfo {
                    span: declarator.span,
                    candidate: None,
                });
                continue;
            };
            let quiet = declarator.init.as_ref().is_none_or(|init| {
                quiet_initializer_in(init, self.functions, &self.aliases, &earlier)
            });
            // Top-level `var` and `let` bindings are observable by later
            // scripts, so only `const` and obfuscator decoder aliases may go.
            let allowed = !top_level
                || declaration.kind == VariableDeclarationKind::Const
                || self.obfuscator_alias(declarator);
            declarators.push(DeclaratorInfo {
                span: declarator.span,
                candidate: (quiet && allowed).then(|| Candidate {
                    name: identifier.name.as_str().to_owned(),
                    span: declarator.span,
                }),
            });
            earlier.push(identifier.name.as_str());
        }
        self.declarations.push(DeclarationInfo {
            statement,
            declarators,
        });
    }

    /// True when a top-level `var` or `let` declarator is only an alias for an
    /// obfuscator-shaped function declaration. Such aliases exist to shorten
    /// decoder calls and are dead once every call has been folded; keeping one
    /// would also keep the decoder, its table, and the rotation alive.
    pub(crate) fn obfuscator_alias(&self, declarator: &VariableDeclarator<'_>) -> bool {
        let Some(target) = declarator.init.as_ref().and_then(simple_identifier) else {
            return false;
        };
        crate::profiles::obfuscators::is_obfuscator_name(target)
            && self.functions.contains_key(target)
    }
}

/// One declarator that may disappear if every read of its binding does.
pub(crate) struct Candidate {
    pub(crate) name: String,
    pub(crate) span: Span,
}

pub(crate) fn emit_dead_declaration(
    source: &str,
    declaration: &DeclarationInfo,
    accepted: &[bool],
    edits: &mut Vec<Edit>,
    stats: &mut Stats,
    removed: &mut Vec<Span>,
) {
    if accepted.iter().all(|flag| *flag) {
        let span = crate::util::full_line(source, declaration.statement);
        edits.push(
            Edit::new(span.start, span.end, "")
                .with_reason(crate::edits::EditReason::StringScaffold),
        );
        stats.dead += 1;
        removed.push(declaration.statement);
        return;
    }
    if declaration.declarators.len() == 1 {
        return;
    }

    let mut index = 0;
    while index < declaration.declarators.len() {
        if !accepted[index] {
            index += 1;
            continue;
        }
        let start = index;
        while index + 1 < declaration.declarators.len() && accepted[index + 1] {
            index += 1;
        }
        let end = index;
        let span = if start == 0 {
            Span::new(
                declaration.declarators[0].span.start,
                declaration.declarators[end + 1].span.start,
            )
        } else {
            Span::new(
                declaration.declarators[start - 1].span.end,
                declaration.declarators[end].span.end,
            )
        };
        edits.push(
            Edit::new(span.start, span.end, "")
                .with_reason(crate::edits::EditReason::StringScaffold),
        );
        stats.dead += 1;
        removed.push(span);
        index += 1;
    }
}

/// As [`quiet_initializer`], but also accepts bindings declared earlier in the
/// same statement. Initializers run left to right, so those reads are defined
/// even while the declaration is still on disk.
pub(crate) fn quiet_initializer_in(
    expression: &Expression<'_>,
    functions: &BTreeMap<String, Vec<&Function<'_>>>,
    bound: &BTreeSet<String>,
    earlier: &[&str],
) -> bool {
    match expression {
        Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_)
        | Expression::BigIntLiteral(_)
        | Expression::RegExpLiteral(_)
        | Expression::FunctionExpression(_)
        | Expression::ArrowFunctionExpression(_) => true,
        Expression::ObjectExpression(object) => object.properties.iter().all(|property| {
            let ObjectPropertyKind::ObjectProperty(property) = property else {
                return false;
            };
            property.kind == PropertyKind::Init
                && !property.computed
                && !property.method
                && quiet_initializer_in(&property.value, functions, bound, earlier)
        }),
        Expression::ArrayExpression(array) => array.elements.iter().all(|element| match element {
            ArrayExpressionElement::SpreadElement(_) => false,
            element => element.as_expression().is_some_and(|expression| {
                quiet_initializer_in(expression, functions, bound, earlier)
            }),
        }),
        Expression::Identifier(identifier) => {
            let name = identifier.name.as_str();
            bound.contains(name)
                || earlier.contains(&name)
                || functions.contains_key(name)
                || is_allowed_global(name)
        }
        Expression::ParenthesizedExpression(paren) => {
            quiet_initializer_in(&paren.expression, functions, bound, earlier)
        }
        Expression::TSAsExpression(ts) => {
            quiet_initializer_in(&ts.expression, functions, bound, earlier)
        }
        Expression::TSSatisfiesExpression(ts) => {
            quiet_initializer_in(&ts.expression, functions, bound, earlier)
        }
        Expression::TSNonNullExpression(ts) => {
            quiet_initializer_in(&ts.expression, functions, bound, earlier)
        }
        Expression::TSTypeAssertion(ts) => {
            quiet_initializer_in(&ts.expression, functions, bound, earlier)
        }
        Expression::CallExpression(call) => quiet_iife(call, functions, bound, earlier),
        Expression::SequenceExpression(sequence) => sequence
            .expressions
            .iter()
            .all(|expression| quiet_initializer_in(expression, functions, bound, earlier)),
        Expression::UnaryExpression(unary) => {
            matches!(
                unary.operator,
                oxc_syntax::operator::UnaryOperator::LogicalNot
                    | oxc_syntax::operator::UnaryOperator::Typeof
                    | oxc_syntax::operator::UnaryOperator::Void
            ) && quiet_initializer_in(&unary.argument, functions, bound, earlier)
        }
        Expression::BinaryExpression(binary) => {
            matches!(
                binary.operator,
                oxc_syntax::operator::BinaryOperator::StrictEquality
                    | oxc_syntax::operator::BinaryOperator::StrictInequality
            ) && quiet_initializer_in(&binary.left, functions, bound, earlier)
                && quiet_initializer_in(&binary.right, functions, bound, earlier)
        }
        Expression::LogicalExpression(logical) => {
            quiet_initializer_in(&logical.left, functions, bound, earlier)
                && quiet_initializer_in(&logical.right, functions, bound, earlier)
        }
        Expression::ConditionalExpression(conditional) => {
            quiet_initializer_in(&conditional.test, functions, bound, earlier)
                && quiet_initializer_in(&conditional.consequent, functions, bound, earlier)
                && quiet_initializer_in(&conditional.alternate, functions, bound, earlier)
        }
        _ => false,
    }
}

/// Recognises `function () { ... }()` when running it only touches literals,
/// arguments, and its own locals.
///
/// Obfuscators leave such closure factories behind after the anti-analysis
/// payload they guarded has been removed. Dropping one matters for more than
/// size: it is often the last reader of a decoder alias, and that alias keeps
/// the rotation prologue alive.
pub(crate) fn quiet_iife(
    call: &CallExpression<'_>,
    functions: &BTreeMap<String, Vec<&Function<'_>>>,
    bound: &BTreeSet<String>,
    earlier: &[&str],
) -> bool {
    if call.optional || call.type_arguments.is_some() {
        return false;
    }
    if !call.arguments.iter().all(|argument| {
        argument
            .as_expression()
            .is_some_and(|argument| quiet_initializer_in(argument, functions, bound, earlier))
    }) {
        return false;
    }
    match unwrapped(&call.callee) {
        Expression::FunctionExpression(function) => {
            let Some(body) = &function.body else {
                return false;
            };
            let Some(mut locals) = quiet_parameters(&function.params, bound, earlier) else {
                return false;
            };
            quiet_body(&body.statements, functions, &mut locals)
        }
        Expression::ArrowFunctionExpression(function) => {
            let Some(mut locals) = quiet_parameters(&function.params, bound, earlier) else {
                return false;
            };
            if let ArrowFunctionBody::FunctionBody(body) = &function.body {
                quiet_body(&body.statements, functions, &mut locals)
            } else {
                function.body.as_expression().is_some_and(|expression| {
                    quiet_initializer_in(expression, functions, &locals, &[])
                })
            }
        }
        _ => false,
    }
}

pub(crate) fn unwrapped<'a>(expression: &'a Expression<'a>) -> &'a Expression<'a> {
    match expression {
        Expression::ParenthesizedExpression(paren) => unwrapped(&paren.expression),
        Expression::TSAsExpression(ts) => unwrapped(&ts.expression),
        Expression::TSSatisfiesExpression(ts) => unwrapped(&ts.expression),
        Expression::TSNonNullExpression(ts) => unwrapped(&ts.expression),
        Expression::TSTypeAssertion(ts) => unwrapped(&ts.expression),
        _ => expression,
    }
}

pub(crate) fn quiet_parameters(
    parameters: &FormalParameters<'_>,
    bound: &BTreeSet<String>,
    earlier: &[&str],
) -> Option<BTreeSet<String>> {
    if parameters.rest.is_some() {
        return None;
    }
    let mut locals = bound.clone();
    for name in earlier {
        locals.insert((*name).to_owned());
    }
    for parameter in &parameters.items {
        let BindingPattern::BindingIdentifier(identifier) = &parameter.pattern else {
            return None;
        };
        locals.insert(identifier.name.as_str().to_owned());
    }
    Some(locals)
}

/// True when executing the statements can only read locals and literals.
pub(crate) fn quiet_body(
    statements: &[Statement<'_>],
    functions: &BTreeMap<String, Vec<&Function<'_>>>,
    locals: &mut BTreeSet<String>,
) -> bool {
    for statement in statements {
        match statement {
            Statement::ReturnStatement(statement) => {
                return statement
                    .argument
                    .as_ref()
                    .is_none_or(|argument| quiet_initializer_in(argument, functions, locals, &[]));
            }
            Statement::ExpressionStatement(statement) => {
                if !quiet_initializer_in(&statement.expression, functions, locals, &[]) {
                    return false;
                }
            }
            Statement::VariableDeclaration(declaration) => {
                for declarator in &declaration.declarations {
                    let BindingPattern::BindingIdentifier(identifier) = &declarator.id else {
                        return false;
                    };
                    if let Some(init) = &declarator.init
                        && !quiet_initializer_in(init, functions, locals, &[])
                    {
                        return false;
                    }
                    locals.insert(identifier.name.as_str().to_owned());
                }
            }
            Statement::IfStatement(statement) => {
                let Some(value) = constant_bool(&statement.test) else {
                    return false;
                };
                let branch = if value {
                    Some(&statement.consequent)
                } else {
                    statement.alternate.as_ref()
                };
                if let Some(branch) = branch
                    && !quiet_branch(branch, functions, locals)
                {
                    return false;
                }
            }
            Statement::BlockStatement(block) => {
                let mut scoped = locals.clone();
                if !quiet_body(&block.body, functions, &mut scoped) {
                    return false;
                }
            }
            Statement::FunctionDeclaration(function) => {
                if let Some(id) = &function.id {
                    locals.insert(id.name.as_str().to_owned());
                }
            }
            Statement::EmptyStatement(_) | Statement::DebuggerStatement(_) => {}
            _ => return false,
        }
    }
    true
}

pub(crate) fn quiet_branch(
    statement: &Statement<'_>,
    functions: &BTreeMap<String, Vec<&Function<'_>>>,
    locals: &BTreeSet<String>,
) -> bool {
    let mut scoped = locals.clone();
    quiet_body(std::slice::from_ref(statement), functions, &mut scoped)
}

/// Evaluates a condition made only of literals. `None` means the condition is
/// not statically known, so neither branch can be assumed to run.
pub(crate) fn constant_bool(expression: &Expression<'_>) -> Option<bool> {
    match expression {
        Expression::BooleanLiteral(literal) => Some(literal.value),
        Expression::NumericLiteral(literal) => Some(literal.value != 0.0),
        Expression::StringLiteral(literal) => {
            Some(!literal.value.as_str().is_some_and(str::is_empty))
        }
        Expression::NullLiteral(_) => Some(false),
        Expression::ParenthesizedExpression(paren) => constant_bool(&paren.expression),
        Expression::UnaryExpression(unary)
            if unary.operator == oxc_syntax::operator::UnaryOperator::LogicalNot =>
        {
            constant_bool(&unary.argument).map(|value| !value)
        }
        Expression::BinaryExpression(binary)
            if matches!(
                binary.operator,
                oxc_syntax::operator::BinaryOperator::StrictEquality
                    | oxc_syntax::operator::BinaryOperator::StrictInequality
            ) =>
        {
            let left = constant_value(&binary.left)?;
            let right = constant_value(&binary.right)?;
            let equal = left == right;
            Some(
                if binary.operator == oxc_syntax::operator::BinaryOperator::StrictEquality {
                    equal
                } else {
                    !equal
                },
            )
        }
        _ => None,
    }
}
