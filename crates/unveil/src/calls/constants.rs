use super::*;

/// One value written to a binding: an evaluated primitive, a syntactic
/// constant whose value the scan does not compute, or a non-constant write.
pub(crate) enum WrittenValue {
    Value(Constant),
    Constant,
    Mutable,
}

/// Collects every value written to a binding name, whether by a declarator
/// initializer or by an assignment. A name with exactly one primitive value is
/// immutable in practice: every read of that binding sees the same value.
///
/// Obfuscators often emit `var a, b, c; ... a = 1, b = "x", c = 2;` instead of
/// declarator initializers. Those names are constants for folding purposes, but
/// treating them as mutable hides every decoder that reads them.
#[derive(Default)]
pub(crate) struct ConstantValueScan {
    pub(crate) values: BTreeMap<String, Vec<WrittenValue>>,
}

pub(crate) fn written_value(expression: &Expression<'_>) -> WrittenValue {
    match constant_value(expression) {
        Some(value) => WrittenValue::Value(value),
        None if is_primitive_constant(expression) => WrittenValue::Constant,
        None => WrittenValue::Mutable,
    }
}

impl<'a> Visit<'a> for ConstantValueScan {
    fn visit_variable_declarator(&mut self, declarator: &VariableDeclarator<'a>) {
        if let BindingPattern::BindingIdentifier(identifier) = &declarator.id
            && let Some(init) = &declarator.init
        {
            self.values
                .entry(identifier.name.as_str().to_owned())
                .or_default()
                .push(written_value(init));
        }
        walk::walk_variable_declarator(self, declarator);
    }

    fn visit_assignment_expression(&mut self, assignment: &AssignmentExpression<'a>) {
        if let AssignmentTarget::AssignmentTargetIdentifier(identifier) = &assignment.left {
            let value = if assignment.operator == oxc_syntax::operator::AssignmentOperator::Assign {
                written_value(&assignment.right)
            } else {
                WrittenValue::Mutable
            };
            self.values
                .entry(identifier.name.as_str().to_owned())
                .or_default()
                .push(value);
        }
        walk::walk_assignment_expression(self, assignment);
    }

    fn visit_update_expression(&mut self, update: &UpdateExpression<'a>) {
        if let SimpleAssignmentTarget::AssignmentTargetIdentifier(identifier) = &update.argument {
            self.values
                .entry(identifier.name.as_str().to_owned())
                .or_default()
                .push(WrittenValue::Mutable);
        }
        walk::walk_update_expression(self, update);
    }
}

/// One write seen by the semantic constant scan.
pub(crate) struct SymbolWrite {
    pub(crate) value: WrittenValue,
    /// True for a declarator initializer, which has no write reference.
    pub(crate) declarator: bool,
}

/// Constant values keyed by the binding they belong to.
///
/// A name alone cannot identify a binding: bundles reuse `r`, `n`, and `t` in
/// independent scopes, and a write in a nested closure can target an outer
/// `var`. Resolving each declarator, assignment, and reference through the
/// semantic model keeps those bindings apart.
#[derive(Default)]
pub(crate) struct SymbolConstants {
    pub(crate) values: BTreeMap<SymbolId, Constant>,
    /// Bindings with one primitive write whose value the scan does not
    /// compute. The interpreter may still have installed the initializer.
    pub(crate) immutable: BTreeSet<SymbolId>,
    /// Values of constants whose name has one symbol in the whole program.
    /// The interpreter's root environment is name-keyed, so only these can
    /// be installed there without risking a different same-named binding.
    pub(crate) root_values: BTreeMap<String, Constant>,
}

pub(crate) struct SymbolValueScan<'s, 'a> {
    pub(crate) semantic: &'s Semantic<'a>,
    pub(crate) writes: BTreeMap<SymbolId, Vec<SymbolWrite>>,
    /// Function and arrow spans that are immediately invoked. A bundle's
    /// constants live in these wrappers; an ordinary function's locals do not.
    pub(crate) wrappers: BTreeSet<Span>,
    /// Spans of the functions enclosing the current node.
    pub(crate) functions: Vec<Span>,
    /// Declarator bindings whose value may be installed in the root
    /// environment: program-level, or inside IIFE wrappers only. Parameters
    /// are excluded because their value belongs to one call.
    pub(crate) seedable: BTreeSet<SymbolId>,
}

/// Collects the spans of function and arrow expressions used as IIFE callees.
#[derive(Default)]
pub(crate) struct WrapperScan {
    pub(crate) spans: BTreeSet<Span>,
}

impl<'a> Visit<'a> for WrapperScan {
    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if let Some(span) = iife_span(call) {
            self.spans.insert(span);
        }
        walk::walk_call_expression(self, call);
    }
}

/// Returns the span of a function or arrow expression invoked by the call.
pub(crate) fn iife_span(call: &CallExpression<'_>) -> Option<Span> {
    let mut callee = &call.callee;
    loop {
        match callee {
            Expression::ParenthesizedExpression(paren) => callee = &paren.expression,
            Expression::FunctionExpression(function) => return Some(function.span),
            Expression::ArrowFunctionExpression(arrow) => return Some(arrow.span),
            _ => return None,
        }
    }
}

impl<'s, 'a> SymbolValueScan<'s, 'a> {
    pub(crate) fn reference_symbol(
        &self,
        identifier: &IdentifierReference<'a>,
    ) -> Option<SymbolId> {
        let reference = identifier.reference_id.get()?;
        self.semantic.scoping().get_reference(reference).symbol_id()
    }

    pub(crate) fn merge(&mut self, symbol: SymbolId, write: SymbolWrite) {
        self.writes.entry(symbol).or_default().push(write);
    }

    /// Number of semantic write references for a binding, including writes
    /// from destructuring and `for-of` that the AST scan does not enumerate.
    pub(crate) fn write_references(&self, symbol: SymbolId) -> usize {
        self.semantic
            .symbol_references(symbol)
            .filter(|reference| reference.is_write())
            .count()
    }

    pub(crate) fn finish(mut self) -> SymbolConstants {
        let mut constants = SymbolConstants::default();
        let mut name_counts: BTreeMap<String, usize> = BTreeMap::new();
        for symbol in self.semantic.scoping().symbol_ids() {
            *name_counts
                .entry(self.semantic.scoping().symbol_name(symbol).to_owned())
                .or_default() += 1;
        }
        let writes = std::mem::take(&mut self.writes);
        for (symbol, mut writes) in writes {
            if writes.len() != 1 {
                continue;
            }
            let Some(write) = writes.pop() else {
                continue;
            };
            // A declarator initializer has no write reference; an assignment
            // has exactly one. Any extra write reference means another
            // statement can change the binding.
            let expected = usize::from(!write.declarator);
            if self.write_references(symbol) != expected {
                continue;
            }
            let name = self.semantic.scoping().symbol_name(symbol).to_owned();
            match write.value {
                WrittenValue::Value(value) => {
                    // The interpreter's root environment is keyed by name.
                    // Install a value only when this is the program's sole
                    // binding with that spelling and the binding is a real
                    // variable, so a function or class of the same name is
                    // never replaced.
                    let flags = self.semantic.scoping().symbol_flags(symbol);
                    if self.seedable.contains(&symbol)
                        && name_counts.get(&name) == Some(&1)
                        && flags.intersects(oxc_syntax::symbol::SymbolFlags::Variable)
                        && !flags.intersects(
                            oxc_syntax::symbol::SymbolFlags::Function
                                | oxc_syntax::symbol::SymbolFlags::Class,
                        )
                    {
                        constants.root_values.insert(name, value.clone());
                    }
                    constants.values.insert(symbol, value);
                }
                WrittenValue::Constant => {
                    constants.immutable.insert(symbol);
                }
                WrittenValue::Mutable => {}
            }
        }
        constants
    }
}

impl<'a> Visit<'a> for SymbolValueScan<'_, 'a> {
    fn visit_variable_declarator(&mut self, declarator: &VariableDeclarator<'a>) {
        if let BindingPattern::BindingIdentifier(identifier) = &declarator.id
            && let Some(symbol) = identifier.symbol_id.get()
        {
            if self
                .functions
                .iter()
                .all(|span| self.wrappers.contains(span))
            {
                self.seedable.insert(symbol);
            }
            if let Some(init) = &declarator.init {
                self.merge(
                    symbol,
                    SymbolWrite {
                        value: written_value(init),
                        declarator: true,
                    },
                );
            }
        }
        walk::walk_variable_declarator(self, declarator);
    }

    fn visit_function(&mut self, function: &Function<'a>, flags: ScopeFlags) {
        self.functions.push(function.span);
        walk::walk_function(self, function, flags);
        self.functions.pop();
    }

    fn visit_arrow_function_expression(&mut self, function: &ArrowFunctionExpression<'a>) {
        self.functions.push(function.span);
        walk::walk_arrow_function_expression(self, function);
        self.functions.pop();
    }

    fn visit_assignment_expression(&mut self, assignment: &AssignmentExpression<'a>) {
        if let AssignmentTarget::AssignmentTargetIdentifier(identifier) = &assignment.left
            && let Some(symbol) = self.reference_symbol(identifier)
        {
            let value = if assignment.operator == oxc_syntax::operator::AssignmentOperator::Assign {
                written_value(&assignment.right)
            } else {
                WrittenValue::Mutable
            };
            self.merge(
                symbol,
                SymbolWrite {
                    value,
                    declarator: false,
                },
            );
        }
        walk::walk_assignment_expression(self, assignment);
    }

    fn visit_update_expression(&mut self, update: &UpdateExpression<'a>) {
        if let SimpleAssignmentTarget::AssignmentTargetIdentifier(identifier) = &update.argument
            && let Some(symbol) = self.reference_symbol(identifier)
        {
            self.merge(
                symbol,
                SymbolWrite {
                    value: WrittenValue::Mutable,
                    declarator: false,
                },
            );
        }
        walk::walk_update_expression(self, update);
    }
}

pub(crate) fn collect_symbol_constants<'a>(
    program: &'a Program<'a>,
    semantic: &Semantic<'a>,
) -> SymbolConstants {
    let mut wrappers = WrapperScan::default();
    wrappers.visit_program(program);
    let mut scan = SymbolValueScan {
        semantic,
        writes: BTreeMap::new(),
        wrappers: wrappers.spans,
        functions: Vec::new(),
        seedable: BTreeSet::new(),
    };
    scan.visit_program(program);
    scan.finish()
}

/// Primitive constants plus the string values used as computed member keys.
pub(crate) struct ConstantTable {
    pub(crate) names: BTreeSet<String>,
    pub(crate) strings: BTreeMap<String, String>,
}

pub(crate) fn collect_constant_table(program: &Program<'_>) -> ConstantTable {
    let declared = collect_bindings(program);
    let mut scan = ConstantValueScan::default();
    scan.visit_program(program);
    let mut names = BTreeSet::new();
    let mut strings = BTreeMap::new();
    for (name, values) in &scan.values {
        // Parameters can shadow a constant, but the interpreter resolves the
        // call lexically and the folder refuses a shadowed argument name. A
        // name declared anywhere with one constant write is therefore usable.
        if !declared.contains(name) || values.len() != 1 {
            continue;
        }
        match values.first() {
            Some(WrittenValue::Value(Constant::String(text))) => {
                names.insert(name.clone());
                strings.insert(name.clone(), text.clone());
            }
            Some(WrittenValue::Value(_)) | Some(WrittenValue::Constant) => {
                names.insert(name.clone());
            }
            Some(WrittenValue::Mutable) | None => {}
        }
    }
    ConstantTable { names, strings }
}

pub(crate) fn is_table_initializer(expression: &Expression<'_>) -> bool {
    match expression {
        Expression::ObjectExpression(_) | Expression::ArrayExpression(_) => true,
        Expression::ParenthesizedExpression(paren) => is_table_initializer(&paren.expression),
        Expression::TSAsExpression(ts) => is_table_initializer(&ts.expression),
        Expression::TSSatisfiesExpression(ts) => is_table_initializer(&ts.expression),
        Expression::TSNonNullExpression(ts) => is_table_initializer(&ts.expression),
        Expression::TSTypeAssertion(ts) => is_table_initializer(&ts.expression),
        _ => false,
    }
}

/// True for an initializer whose value the prelude can evaluate without
/// reading mutable state. Only primitive constants qualify: an object or array
/// may be mutated through a call the analysis cannot see.
pub(crate) fn is_primitive_constant(expression: &Expression<'_>) -> bool {
    match expression {
        Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_) => true,
        Expression::Identifier(identifier) => {
            matches!(identifier.name.as_str(), "undefined" | "NaN" | "Infinity")
        }
        Expression::ParenthesizedExpression(paren) => is_primitive_constant(&paren.expression),
        Expression::TSAsExpression(ts) => is_primitive_constant(&ts.expression),
        Expression::TSSatisfiesExpression(ts) => is_primitive_constant(&ts.expression),
        Expression::TSNonNullExpression(ts) => is_primitive_constant(&ts.expression),
        Expression::TSTypeAssertion(ts) => is_primitive_constant(&ts.expression),
        Expression::UnaryExpression(unary) => {
            unary.operator != oxc_syntax::operator::UnaryOperator::Delete
                && is_primitive_constant(&unary.argument)
        }
        Expression::ConditionalExpression(conditional) => {
            is_primitive_constant(&conditional.test)
                && is_primitive_constant(&conditional.consequent)
                && is_primitive_constant(&conditional.alternate)
        }
        Expression::TemplateLiteral(template) => {
            template.expressions.iter().all(is_primitive_constant)
        }
        _ => false,
    }
}

#[derive(Clone, PartialEq)]
pub(crate) enum Constant {
    Null,
    Boolean(bool),
    Number(f64),
    String(String),
}

impl Constant {
    pub(crate) fn truthy_value(&self) -> bool {
        match self {
            Self::Null => false,
            Self::Boolean(value) => *value,
            Self::Number(value) => *value != 0.0 && !value.is_nan(),
            Self::String(value) => !value.is_empty(),
        }
    }
}

/// Materialises a resolved constant in the interpreter's arenas.
pub(crate) fn constant_to_value(machine: &mut Machine<'_>, value: &Constant) -> Option<Value> {
    match value {
        Constant::Null => Some(Value::Null),
        Constant::Boolean(value) => Some(Value::Bool(*value)),
        Constant::Number(value) => Some(Value::Num(*value)),
        Constant::String(text) => machine.intern_string(text),
    }
}

pub(crate) fn constant_value(expression: &Expression<'_>) -> Option<Constant> {
    match expression {
        Expression::NullLiteral(_) => Some(Constant::Null),
        Expression::BooleanLiteral(literal) => Some(Constant::Boolean(literal.value)),
        Expression::NumericLiteral(literal) => Some(Constant::Number(literal.value)),
        Expression::StringLiteral(literal) => {
            Some(Constant::String(literal.value.as_str()?.to_owned()))
        }
        Expression::ParenthesizedExpression(paren) => constant_value(&paren.expression),
        Expression::Identifier(identifier) if identifier.name == "globalThis" => {
            // `globalThis` is modelled as an object by the interpreter. Expose
            // that assumption here so a `typeof globalThis` probe can fold.
            None
        }
        Expression::UnaryExpression(unary) => match unary.operator {
            oxc_syntax::operator::UnaryOperator::UnaryNegation => constant_value(&unary.argument)
                .and_then(|value| match value {
                    Constant::Number(value) => Some(Constant::Number(-value)),
                    _ => None,
                }),
            oxc_syntax::operator::UnaryOperator::UnaryPlus => constant_value(&unary.argument)
                .and_then(|value| match value {
                    Constant::Number(value) => Some(Constant::Number(value)),
                    _ => None,
                }),
            oxc_syntax::operator::UnaryOperator::LogicalNot => constant_value(&unary.argument)
                .map(|value| Constant::Boolean(!value.truthy_value())),
            oxc_syntax::operator::UnaryOperator::BitwiseNot => constant_value(&unary.argument)
                .and_then(|value| match value {
                    Constant::Number(value) => {
                        Some(Constant::Number(f64::from(!crate::util::to_int32(value))))
                    }
                    _ => None,
                }),
            oxc_syntax::operator::UnaryOperator::Typeof => match &unary.argument {
                Expression::Identifier(identifier) if identifier.name == "globalThis" => {
                    Some(Constant::String("object".to_owned()))
                }
                _ => None,
            },
            _ => None,
        },
        Expression::BinaryExpression(binary) => {
            let left = constant_value(&binary.left)?;
            let right = constant_value(&binary.right)?;
            match binary.operator {
                oxc_syntax::operator::BinaryOperator::Addition => match (left, right) {
                    (Constant::Number(left), Constant::Number(right)) => {
                        Some(Constant::Number(left + right))
                    }
                    (Constant::String(left), Constant::String(right)) => {
                        Some(Constant::String(left + &right))
                    }
                    _ => None,
                },
                oxc_syntax::operator::BinaryOperator::Subtraction => match (left, right) {
                    (Constant::Number(left), Constant::Number(right)) => {
                        Some(Constant::Number(left - right))
                    }
                    _ => None,
                },
                oxc_syntax::operator::BinaryOperator::Multiplication => match (left, right) {
                    (Constant::Number(left), Constant::Number(right)) => {
                        Some(Constant::Number(left * right))
                    }
                    _ => None,
                },
                oxc_syntax::operator::BinaryOperator::Division => match (left, right) {
                    (Constant::Number(left), Constant::Number(right)) if right != 0.0 => {
                        Some(Constant::Number(left / right))
                    }
                    _ => None,
                },
                oxc_syntax::operator::BinaryOperator::Remainder => match (left, right) {
                    (Constant::Number(left), Constant::Number(right)) if right != 0.0 => {
                        Some(Constant::Number(left % right))
                    }
                    _ => None,
                },
                oxc_syntax::operator::BinaryOperator::BitwiseOR => match (left, right) {
                    (Constant::Number(left), Constant::Number(right)) => Some(Constant::Number(
                        f64::from(crate::util::to_int32(left) | crate::util::to_int32(right)),
                    )),
                    _ => None,
                },
                oxc_syntax::operator::BinaryOperator::BitwiseXOR => match (left, right) {
                    (Constant::Number(left), Constant::Number(right)) => Some(Constant::Number(
                        f64::from(crate::util::to_int32(left) ^ crate::util::to_int32(right)),
                    )),
                    _ => None,
                },
                oxc_syntax::operator::BinaryOperator::BitwiseAnd => match (left, right) {
                    (Constant::Number(left), Constant::Number(right)) => Some(Constant::Number(
                        f64::from(crate::util::to_int32(left) & crate::util::to_int32(right)),
                    )),
                    _ => None,
                },
                oxc_syntax::operator::BinaryOperator::ShiftLeft => match (left, right) {
                    (Constant::Number(left), Constant::Number(right)) => {
                        let shift = (crate::util::to_int32(right) as u32) & 31;
                        Some(Constant::Number(f64::from(
                            crate::util::to_int32(left).wrapping_shl(shift),
                        )))
                    }
                    _ => None,
                },
                _ => None,
            }
        }
        Expression::ConditionalExpression(conditional) => {
            if let Some(test) = constant_value(&conditional.test) {
                if test.truthy_value() {
                    constant_value(&conditional.consequent)
                } else {
                    constant_value(&conditional.alternate)
                }
            } else if crate::analysis::purity_expr::is_pure(&conditional.test) {
                let consequent = constant_value(&conditional.consequent);
                let alternate = constant_value(&conditional.alternate);
                if consequent.is_some() && consequent == alternate {
                    consequent
                } else {
                    None
                }
            } else {
                None
            }
        }
        _ => None,
    }
}
