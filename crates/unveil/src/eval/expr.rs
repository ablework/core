use super::*;

impl<'a> Machine<'a> {
    // -- expressions -------------------------------------------------------

    pub fn eval_expression(
        &mut self,
        expression: &'a Expression<'a>,
        env: usize,
    ) -> Result<Value, EvalError> {
        self.tick()?;
        match expression {
            Expression::StringLiteral(literal) => {
                let text = literal
                    .value
                    .as_str()
                    .ok_or_else(|| EvalError::unsupported("invalid string"))?;
                self.intern(text)
            }
            Expression::NumericLiteral(literal) => Ok(Value::Num(literal.value)),
            Expression::BigIntLiteral(literal) => parse_bigint_literal(literal.value.as_str())
                .map(Value::BigInt)
                .ok_or_else(|| EvalError::unsupported("BigInt literal overflow")),
            Expression::BooleanLiteral(literal) => Ok(Value::Bool(literal.value)),
            Expression::NullLiteral(_) => Ok(Value::Null),
            Expression::RegExpLiteral(regex) => {
                let pattern = regex.regex.pattern.text.as_str().to_owned();
                let flags = regex.regex.flags.to_string();
                let mut values = IndexMap::new(); //low-k
                values.insert("__regexp_pattern__".to_owned(), self.intern(&pattern)?);
                values.insert("__regexp_flags__".to_owned(), self.intern(&flags)?);
                Ok(self.object_of(values))
            }
            Expression::NewExpression(new_expr) => {
                let callee = self.eval_expression(&new_expr.callee, env)?;
                let args = self.eval_arguments(&new_expr.arguments, env)?;
                match callee {
                    Value::Builtin(
                        builtin @ (Builtin::RegExpCreate
                        | Builtin::ArrayBuffer
                        | Builtin::DataView
                        | Builtin::Uint8Array
                        | Builtin::Uint16Array
                        | Builtin::Int32Array
                        | Builtin::Uint32Array
                        | Builtin::TextDecoder
                        | Builtin::TextEncoder
                        | Builtin::Proxy
                        | Builtin::Function
                        | Builtin::ArrayObject
                        | Builtin::ObjectObject
                        | Builtin::String
                        | Builtin::Number
                        | Builtin::Boolean),
                    ) => self.call_builtin(builtin, args),
                    Value::Proxy(id) => {
                        let Some(proxy) = self.proxies.get(id).copied() else {
                            return Err(EvalError::unsupported("unknown proxy"));
                        };
                        let Some(trap) = proxy.construct else {
                            return Err(EvalError::unsupported("Proxy without construct trap"));
                        };
                        let args_array = self.array_of(args)?;
                        self.call_value(trap, vec![proxy.target, args_array, Value::Proxy(id)])
                    }
                    _ => Err(EvalError::unsupported("new expression")),
                }
            }
            Expression::Identifier(identifier) => self
                .resolve_ident(env, identifier.name.as_str())?
                .ok_or_else(|| EvalError::unsupported(format!("unknown `{}`", identifier.name))),
            Expression::ThisExpression(_) => self
                .resolve_ident(env, "this")?
                .ok_or_else(|| EvalError::unsupported("this")),
            Expression::AwaitExpression(await_expr) => {
                let awaited = self.eval_expression(&await_expr.argument, env)?;
                if let Value::Object(id) = awaited
                    && let Some(inner) = self
                        .objects
                        .get(id)
                        .and_then(|m| m.get("__promise_value__"))
                        .copied()
                {
                    Ok(inner)
                } else {
                    Ok(awaited)
                }
            }
            Expression::ImportExpression(import_expr) => {
                let spec = self.eval_expression(&import_expr.source, env)?;
                let url = self.to_string(spec)?;
                if self.capture_sink
                    && let Some(decoded) = decode_js_data_uri(&url)
                {
                    return Err(EvalError::CapturedSource(decoded));
                }
                Err(EvalError::unsupported("import expression"))
            }
            Expression::ParenthesizedExpression(paren) => {
                self.eval_expression(&paren.expression, env)
            }
            Expression::TSAsExpression(ts) => self.eval_expression(&ts.expression, env),
            Expression::TSSatisfiesExpression(ts) => self.eval_expression(&ts.expression, env),
            Expression::TSNonNullExpression(ts) => self.eval_expression(&ts.expression, env),
            Expression::TSTypeAssertion(ts) => self.eval_expression(&ts.expression, env),
            Expression::ArrayExpression(array) => {
                let mut values = Vec::with_capacity(array.elements.len());
                for element in &array.elements {
                    match element {
                        ArrayExpressionElement::Elision(_) => values.push(Value::Undefined),
                        ArrayExpressionElement::SpreadElement(spread) => {
                            let value = self.eval_expression(&spread.argument, env)?;
                            match value {
                                Value::Array(id) => {
                                    values.extend(self.arrays.get(id).cloned().unwrap_or_default());
                                }
                                Value::Str(id) => {
                                    for ch in
                                        self.strings.get(id).cloned().unwrap_or_default().chars()
                                    {
                                        values.push(Value::Str({
                                            self.strings.push(ch.to_string());
                                            self.strings.len() - 1
                                        }));
                                    }
                                }
                                _ => return Err(EvalError::unsupported("spread")),
                            }
                        }
                        other => values.push(
                            self.eval_expression(
                                other
                                    .as_expression()
                                    .ok_or_else(|| EvalError::unsupported("array element"))?,
                                env,
                            )?,
                        ),
                    }
                }
                self.array_of(values)
            }
            Expression::ObjectExpression(object) => {
                let mut values = IndexMap::new(); //low-k
                let mut getters = IndexMap::new();
                for property in &object.properties {
                    match property {
                        ObjectPropertyKind::ObjectProperty(property) => {
                            let key = if property.computed {
                                let key = property
                                    .key
                                    .as_expression()
                                    .ok_or_else(|| EvalError::unsupported("computed key"))?;
                                let value = self.eval_expression(key, env)?;
                                self.property_key_name(value)?
                            } else {
                                prism::ast_util::property_key_name(&property.key)
                                    .ok_or_else(|| EvalError::unsupported("property key"))?
                            };
                            match property.kind {
                                PropertyKind::Get => {
                                    let Expression::FunctionExpression(f) = &property.value else {
                                        return Err(EvalError::unsupported("object getter"));
                                    };
                                    let getter = self.make_function(f, env)?;
                                    values.insert(key.clone(), Value::Undefined);
                                    getters.insert(key, getter);
                                    continue;
                                }
                                PropertyKind::Set => {
                                    return Err(EvalError::unsupported("accessor setter"));
                                }
                                PropertyKind::Init => {}
                            }
                            if property.method {
                                if let Expression::FunctionExpression(f) = &property.value {
                                    let value = self.make_function(f, env)?;
                                    values.insert(key.clone(), value);
                                    getters.shift_remove(&key);
                                    continue;
                                }
                                return Err(EvalError::unsupported("object method"));
                            }
                            let value = self.eval_expression(&property.value, env)?;
                            values.insert(key.clone(), value);
                            getters.shift_remove(&key);
                        }
                        ObjectPropertyKind::SpreadProperty(spread) => {
                            let value = self.eval_expression(&spread.argument, env)?;
                            if let Value::Object(id) = value {
                                let keys = self
                                    .objects
                                    .get(id)
                                    .map(crate::eval::builtins::ordered_object_keys)
                                    .unwrap_or_default();
                                for key in keys {
                                    let prop_val = self.read_named(Value::Object(id), &key)?;
                                    values.insert(key.clone(), prop_val);
                                    getters.shift_remove(&key);
                                }
                            } else {
                                return Err(EvalError::unsupported("spread property"));
                            }
                        }
                    }
                }
                let obj = self.object_of(values);
                if !getters.is_empty()
                    && let Value::Object(id) = obj
                    && let Some(slot) = self.object_getters.get_mut(id)
                {
                    *slot = getters;
                }
                Ok(obj)
            }
            Expression::FunctionExpression(function) => self.make_function(function, env),
            Expression::ArrowFunctionExpression(arrow) => self.make_arrow(arrow, env),
            Expression::UnaryExpression(unary) => self.eval_unary(unary, env),
            Expression::BinaryExpression(binary) => {
                let left = self.eval_expression(&binary.left, env)?;
                let right = self.eval_expression(&binary.right, env)?;
                let result = self.binary(binary.operator, left, right)?;
                Ok(result)
            }
            Expression::LogicalExpression(logical) => {
                let left = self.eval_expression(&logical.left, env)?;
                match logical.operator {
                    LogicalOperator::And => {
                        if self.try_truthy(left)? {
                            self.eval_expression(&logical.right, env)
                        } else {
                            Ok(left)
                        }
                    }
                    LogicalOperator::Or => {
                        if self.try_truthy(left)? {
                            Ok(left)
                        } else {
                            self.eval_expression(&logical.right, env)
                        }
                    }
                    LogicalOperator::Coalesce => {
                        if let Value::Unknown(id) = left {
                            let non_nullish = self.unknowns.get(id).is_some_and(|h| {
                                !h.ty.is_empty()
                                    && !h.ty.intersects(
                                        crate::analysis::domain::JsTypeBitset::NULL.union(
                                            crate::analysis::domain::JsTypeBitset::UNDEFINED,
                                        ),
                                    )
                            });
                            if non_nullish {
                                Ok(left)
                            } else {
                                Err(EvalError::unsupported("coalesce on unknown"))
                            }
                        } else if matches!(left, Value::Undefined | Value::Null) {
                            self.eval_expression(&logical.right, env)
                        } else {
                            Ok(left)
                        }
                    }
                }
            }
            Expression::ConditionalExpression(conditional) => {
                match self.eval_expression(&conditional.test, env) {
                    Ok(test) => {
                        if self.try_truthy(test)? {
                            self.eval_expression(&conditional.consequent, env)
                        } else {
                            self.eval_expression(&conditional.alternate, env)
                        }
                    }
                    Err(EvalError::Unsupported(_))
                        if self.trial.is_none()
                            && crate::analysis::purity_expr::is_pure(&conditional.test) =>
                    {
                        self.begin_trial();
                        let consequent = self.eval_expression(&conditional.consequent, env).ok();
                        self.rollback_trial();
                        self.begin_trial();
                        let alternate = self.eval_expression(&conditional.alternate, env).ok();
                        self.rollback_trial();
                        if consequent.is_some() && consequent == alternate {
                            consequent.ok_or(EvalError::unsupported("conditional test"))
                        } else {
                            Err(EvalError::unsupported("conditional test"))
                        }
                    }
                    Err(err) => Err(err),
                }
            }
            Expression::SequenceExpression(sequence) => {
                let mut last = Value::Undefined;
                for expression in &sequence.expressions {
                    last = self.eval_expression(expression, env)?;
                }
                Ok(last)
            }
            Expression::AssignmentExpression(assignment) => self.eval_assignment(assignment, env),
            Expression::UpdateExpression(update) => self.eval_update(update, env),
            Expression::CallExpression(call) => self.eval_call(call, env),
            Expression::TemplateLiteral(template) => {
                let mut out = String::new();
                for (index, quasi) in template.quasis.iter().enumerate() {
                    let text = quasi
                        .value
                        .cooked
                        .and_then(|text| text.as_str())
                        .unwrap_or_else(|| quasi.value.raw.as_str());
                    out.push_str(text);
                    if let Some(expression) = template.expressions.get(index) {
                        let value = self.eval_expression(expression, env)?;
                        out.push_str(&self.to_string(value)?);
                    }
                }
                self.intern(&out)
            }
            Expression::ComputedMemberExpression(member) => {
                let object = self.eval_expression(&member.object, env)?;
                let key = self.eval_expression(&member.expression, env)?;
                self.read_member(object, key)
            }
            Expression::StaticMemberExpression(member) => {
                let object = self.eval_expression(&member.object, env)?;
                self.read_named(object, member.property.name.as_str())
            }
            other => Err(EvalError::unsupported(format!("expression {other:?}"))),
        }
    }

    pub(crate) fn eval_unary(
        &mut self,
        unary: &'a UnaryExpression<'a>,
        env: usize,
    ) -> Result<Value, EvalError> {
        if unary.operator == UnaryOperator::Delete {
            // `delete` is a reference operation. A member reference removes
            // the property and reports `true`; a bare identifier in sloppy
            // mode reports whether the binding was unresolvable; any other
            // operand is evaluated for its effects and then discarded.
            match crate::util::strip_parens(&unary.argument) {
                Expression::Identifier(identifier) => {
                    let name = identifier.name.as_str();
                    let mut current = Some(env);
                    while let Some(scope) = current {
                        if let Some(with_obj) = self.scopes[scope].with_object
                            && self.has_with_property(with_obj, name)?
                        {
                            return Ok(Value::Bool(self.delete_named(with_obj, name)?));
                        }
                        if self.scopes[scope].vars.contains_key(name) {
                            return Ok(Value::Bool(false));
                        }
                        current = self.scopes[scope].parent;
                    }
                    return Ok(Value::Bool(true));
                }
                Expression::StaticMemberExpression(member) => {
                    let object = self.eval_expression(&member.object, env)?;
                    return Ok(Value::Bool(
                        self.delete_named(object, member.property.name.as_str())?,
                    ));
                }
                Expression::ComputedMemberExpression(member) => {
                    let object = self.eval_expression(&member.object, env)?;
                    let key = self.eval_expression(&member.expression, env)?;
                    let key = self.property_key_name(key)?;
                    return Ok(Value::Bool(self.delete_named(object, &key)?));
                }
                argument => {
                    let _ = self.eval_expression(argument, env)?;
                    return Ok(Value::Bool(true));
                }
            }
        }
        if unary.operator == UnaryOperator::Typeof
            && let Expression::Identifier(identifier) = &unary.argument
        {
            let resolved = self.resolve_ident(env, identifier.name.as_str())?;
            let text = match resolved {
                // `typeof undeclared` is `"undefined"` in JavaScript, but
                // an unknown name here may also be a host global the
                // interpreter does not model (`window`, `document`). A
                // bundled module is browser code, so assuming `undefined`
                // would fold a branch that only runs in Node. Refuse
                // instead: a missed fold is cheaper than a wrong one.
                None => {
                    return Err(EvalError::unsupported(format!(
                        "typeof unknown name {}",
                        identifier.name
                    )));
                }
                Some(Value::Unknown(id)) => {
                    self.unknowns
                        .get(id)
                        .and_then(|h| h.ty.typeof_str())
                        .ok_or_else(|| EvalError::unsupported("typeof unknown value"))?
                }
                Some(Value::Undefined) => "undefined",
                Some(Value::Bool(_)) => "boolean",
                Some(Value::Num(_)) => "number",
                Some(Value::BigInt(_)) => "bigint",
                Some(Value::Str(_)) => "string",
                // `Math` and `JSON` are namespace objects, not functions.
                Some(Value::Builtin(Builtin::MathObject | Builtin::JsonObject)) => "object",
                Some(Value::Function(_) | Value::Builtin(_)) => "function",
                Some(_) => "object",
            };
            return self.intern(text);
        }
        let value = self.eval_expression(&unary.argument, env)?;
        if let Value::Unknown(id) = value {
            use crate::analysis::domain::JsTypeBitset;
            return match unary.operator {
                UnaryOperator::Void => Ok(Value::Undefined),
                UnaryOperator::LogicalNot => Ok(self.make_unknown(SymbolicHint {
                    ty: JsTypeBitset::BOOL,
                    ..SymbolicHint::default()
                })),
                UnaryOperator::BitwiseNot => Ok(self.make_unknown(SymbolicHint {
                    ty: JsTypeBitset::INT32,
                    ..SymbolicHint::default()
                })),
                UnaryOperator::UnaryPlus | UnaryOperator::UnaryNegation => {
                    Ok(self.make_unknown(SymbolicHint {
                        ty: JsTypeBitset::NUMBER,
                        ..SymbolicHint::default()
                    }))
                }
                UnaryOperator::Typeof => {
                    let s = self
                        .unknowns
                        .get(id)
                        .and_then(|h| h.ty.typeof_str())
                        .ok_or_else(|| EvalError::unsupported("typeof unknown value"))?;
                    self.intern(s)
                }
                UnaryOperator::Delete => Ok(Value::Bool(true)),
            };
        }
        match unary.operator {
            UnaryOperator::UnaryPlus => match value {
                Value::BigInt(_) => Err(EvalError::unsupported("unary + on BigInt")),
                _ => Ok(Value::Num(self.to_number(value))),
            },
            UnaryOperator::UnaryNegation => match value {
                Value::BigInt(n) => n
                    .checked_neg()
                    .map(Value::BigInt)
                    .ok_or_else(|| EvalError::unsupported("BigInt neg overflow")),
                _ => Ok(Value::Num(-self.to_number(value))),
            },
            UnaryOperator::LogicalNot => Ok(Value::Bool(!self.try_truthy(value)?)),
            UnaryOperator::BitwiseNot => match value {
                Value::BigInt(n) => Ok(Value::BigInt(!n)),
                _ => Ok(Value::Num(f64::from(!crate::util::to_int32(
                    self.to_number(value),
                )))),
            },
            UnaryOperator::Typeof => {
                let text = match value {
                    Value::Undefined => "undefined",
                    Value::Bool(_) => "boolean",
                    Value::Num(_) => "number",
                    Value::BigInt(_) => "bigint",
                    Value::Str(_) => "string",
                    Value::Builtin(Builtin::MathObject | Builtin::JsonObject) => "object",
                    Value::Function(_) | Value::Builtin(_) => "function",
                    _ => "object",
                };
                self.intern(text)
            }
            UnaryOperator::Void => Ok(Value::Undefined),
            UnaryOperator::Delete => Ok(Value::Bool(true)),
        }
    }

    pub(crate) fn binary(
        &mut self,
        operator: BinaryOperator,
        left: Value,
        right: Value,
    ) -> Result<Value, EvalError> {
        if matches!(left, Value::Unknown(_)) || matches!(right, Value::Unknown(_)) {
            return self.binary_with_unknown(operator, left, right);
        }
        if let (Value::BigInt(a), Value::BigInt(b)) = (left, right) {
            match operator {
                BinaryOperator::Addition => {
                    return a
                        .checked_add(b)
                        .map(Value::BigInt)
                        .ok_or_else(|| EvalError::unsupported("BigInt add overflow"));
                }
                BinaryOperator::Subtraction => {
                    return a
                        .checked_sub(b)
                        .map(Value::BigInt)
                        .ok_or_else(|| EvalError::unsupported("BigInt sub overflow"));
                }
                BinaryOperator::Multiplication => {
                    return a
                        .checked_mul(b)
                        .map(Value::BigInt)
                        .ok_or_else(|| EvalError::unsupported("BigInt mul overflow"));
                }
                BinaryOperator::Division => {
                    return if b == 0 {
                        Err(EvalError::unsupported("BigInt divide by zero"))
                    } else {
                        a.checked_div(b)
                            .map(Value::BigInt)
                            .ok_or_else(|| EvalError::unsupported("BigInt div overflow"))
                    };
                }
                BinaryOperator::Remainder => {
                    return if b == 0 {
                        Err(EvalError::unsupported("BigInt mod by zero"))
                    } else {
                        a.checked_rem(b)
                            .map(Value::BigInt)
                            .ok_or_else(|| EvalError::unsupported("BigInt rem overflow"))
                    };
                }
                BinaryOperator::Exponential => {
                    return u32::try_from(b)
                        .ok()
                        .and_then(|exp| a.checked_pow(exp))
                        .map(Value::BigInt)
                        .ok_or_else(|| EvalError::unsupported("BigInt pow overflow"));
                }
                BinaryOperator::BitwiseAnd => return Ok(Value::BigInt(a & b)),
                BinaryOperator::BitwiseOR => return Ok(Value::BigInt(a | b)),
                BinaryOperator::BitwiseXOR => return Ok(Value::BigInt(a ^ b)),
                BinaryOperator::ShiftLeft => {
                    let sh = u32::try_from(b)
                        .ok()
                        .filter(|&s| s < 127)
                        .ok_or_else(|| EvalError::unsupported("BigInt shift"))?;
                    return a
                        .checked_shl(sh)
                        .map(Value::BigInt)
                        .ok_or_else(|| EvalError::unsupported("BigInt shl overflow"));
                }
                BinaryOperator::ShiftRight => {
                    let sh = u32::try_from(b)
                        .ok()
                        .filter(|&s| s < 127)
                        .ok_or_else(|| EvalError::unsupported("BigInt shift"))?;
                    return Ok(Value::BigInt(a >> sh));
                }
                BinaryOperator::StrictEquality | BinaryOperator::Equality => {
                    return Ok(Value::Bool(a == b));
                }
                BinaryOperator::StrictInequality | BinaryOperator::Inequality => {
                    return Ok(Value::Bool(a != b));
                }
                BinaryOperator::LessThan => return Ok(Value::Bool(a < b)),
                BinaryOperator::LessEqualThan => return Ok(Value::Bool(a <= b)),
                BinaryOperator::GreaterThan => return Ok(Value::Bool(a > b)),
                BinaryOperator::GreaterEqualThan => return Ok(Value::Bool(a >= b)),
                BinaryOperator::ShiftRightZeroFill => {
                    return Err(EvalError::unsupported("BigInt >>>"));
                }
                _ => {}
            }
        }
        match operator {
            BinaryOperator::Addition => {
                // `+` applies ToPrimitive(default) to both operands before it
                // decides string concatenation vs numeric addition.
                let left = match left {
                    Value::Object(id) if self.object_has_custom_to_primitive(id) => {
                        self.to_primitive(left, crate::eval::convert::PrimitiveHint::Default)?
                    }
                    other => other,
                };
                let right = match right {
                    Value::Object(id) if self.object_has_custom_to_primitive(id) => {
                        self.to_primitive(right, crate::eval::convert::PrimitiveHint::Default)?
                    }
                    other => other,
                };
                let stringy = |value: &Value| {
                    matches!(
                        value,
                        Value::Str(_)
                            | Value::Array(_)
                            | Value::Object(_)
                            | Value::Bytes(_)
                            | Value::Proxy(_)
                            | Value::Function(_)
                            | Value::Builtin(_)
                    )
                };
                if stringy(&left) || stringy(&right) {
                    let left_text = self.to_string(left)?;
                    let right_text = self.to_string(right)?;
                    let mut text = left_text.clone();
                    text.push_str(&right_text);
                    self.intern(&text)
                } else {
                    Ok(Value::Num(self.to_number(left) + self.to_number(right)))
                }
            }
            BinaryOperator::Subtraction => {
                Ok(Value::Num(self.to_number(left) - self.to_number(right)))
            }
            BinaryOperator::Multiplication => {
                Ok(Value::Num(self.to_number(left) * self.to_number(right)))
            }
            BinaryOperator::Division => {
                Ok(Value::Num(self.to_number(left) / self.to_number(right)))
            }
            BinaryOperator::Remainder => {
                Ok(Value::Num(self.to_number(left) % self.to_number(right)))
            }
            BinaryOperator::Exponential => {
                Ok(Value::Num(self.to_number(left).powf(self.to_number(right))))
            }
            BinaryOperator::ShiftLeft => {
                let shift = to_uint32(self.to_number(right)) & 31;
                Ok(Value::Num(f64::from(
                    crate::util::to_int32(self.to_number(left)).wrapping_shl(shift),
                )))
            }
            BinaryOperator::ShiftRight => {
                let shift = to_uint32(self.to_number(right)) & 31;
                Ok(Value::Num(f64::from(
                    crate::util::to_int32(self.to_number(left)) >> shift,
                )))
            }
            BinaryOperator::ShiftRightZeroFill => {
                let shift = to_uint32(self.to_number(right)) & 31;
                Ok(Value::Num(f64::from(
                    to_uint32(self.to_number(left)) >> shift,
                )))
            }
            BinaryOperator::BitwiseOR => Ok(Value::Num(f64::from(
                crate::util::to_int32(self.to_number(left))
                    | crate::util::to_int32(self.to_number(right)),
            ))),
            BinaryOperator::BitwiseXOR => Ok(Value::Num(f64::from(
                crate::util::to_int32(self.to_number(left))
                    ^ crate::util::to_int32(self.to_number(right)),
            ))),
            BinaryOperator::BitwiseAnd => Ok(Value::Num(f64::from(
                crate::util::to_int32(self.to_number(left))
                    & crate::util::to_int32(self.to_number(right)),
            ))),
            BinaryOperator::StrictEquality => Ok(Value::Bool(self.try_strict_eq(left, right)?)),
            BinaryOperator::StrictInequality => Ok(Value::Bool(!self.try_strict_eq(left, right)?)),
            BinaryOperator::Equality => Ok(Value::Bool(self.try_loose_eq(left, right)?)),
            BinaryOperator::Inequality => Ok(Value::Bool(!self.try_loose_eq(left, right)?)),
            BinaryOperator::LessThan
            | BinaryOperator::LessEqualThan
            | BinaryOperator::GreaterThan
            | BinaryOperator::GreaterEqualThan => {
                let ordering = self.try_compare(left, right)?;
                Ok(Value::Bool(match operator {
                    BinaryOperator::LessThan => ordering.is_some_and(|o| o.is_lt()),
                    BinaryOperator::LessEqualThan => ordering.is_some_and(|o| o.is_le()),
                    BinaryOperator::GreaterThan => ordering.is_some_and(|o| o.is_gt()),
                    BinaryOperator::GreaterEqualThan => ordering.is_some_and(|o| o.is_ge()),
                    _ => false,
                }))
            }
            BinaryOperator::In => {
                let key = self.to_string(left)?;
                let found = match right {
                    Value::Object(id) => self
                        .objects
                        .get(id)
                        .is_some_and(|values| values.contains_key(&key)),
                    Value::Array(id) => {
                        key == "length"
                            || self
                                .array_props
                                .get(id)
                                .is_some_and(|p| p.contains_key(&key))
                            || key.parse::<usize>().ok().is_some_and(|index| {
                                self.arrays.get(id).is_some_and(|v| index < v.len())
                            })
                    }
                    Value::Proxy(id) => {
                        let Some(proxy) = self.proxies.get(id).copied() else {
                            return Err(EvalError::unsupported("unknown proxy"));
                        };
                        if let Some(trap) = proxy.has {
                            let key_val = self.intern(&key)?;
                            let result = self.call_value(trap, vec![proxy.target, key_val])?;
                            return self.try_truthy(result).map(Value::Bool);
                        }
                        return self.binary(BinaryOperator::In, left, proxy.target);
                    }
                    _ => false,
                };
                Ok(Value::Bool(found))
            }
            BinaryOperator::Instanceof => Err(EvalError::unsupported("instanceof")),
        }
    }

    fn concrete_type_bitset(&self, value: Value) -> crate::analysis::domain::JsTypeBitset {
        use crate::analysis::domain::JsTypeBitset;
        match value {
            Value::Undefined => JsTypeBitset::UNDEFINED,
            Value::Null => JsTypeBitset::NULL,
            Value::Bool(_) => JsTypeBitset::BOOL,
            Value::Num(n) => {
                if n.is_finite()
                    && n.fract() == 0.0
                    && n >= f64::from(i32::MIN)
                    && n <= f64::from(i32::MAX)
                {
                    JsTypeBitset::INT32
                } else {
                    JsTypeBitset::FLOAT64
                }
            }
            Value::Str(_) => JsTypeBitset::STRING,
            Value::BigInt(_) => JsTypeBitset::BIGINT,
            Value::Array(_) => JsTypeBitset::ARRAY,
            Value::Object(_) | Value::Bytes(_) | Value::DataView(_) | Value::Proxy(_) => {
                JsTypeBitset::OBJECT
            }
            Value::Function(_) | Value::Builtin(_) => JsTypeBitset::FUNCTION,
            Value::Unknown(id) => self.unknowns.get(id).map_or(JsTypeBitset::EMPTY, |h| h.ty),
        }
    }

    fn binary_with_unknown(
        &mut self,
        operator: BinaryOperator,
        left: Value,
        right: Value,
    ) -> Result<Value, EvalError> {
        use crate::analysis::domain::JsTypeBitset;
        let prim_non_obj = JsTypeBitset::UNDEFINED
            .union(JsTypeBitset::NULL)
            .union(JsTypeBitset::BOOL)
            .union(JsTypeBitset::NUMBER)
            .union(JsTypeBitset::STRING);
        let safe_primitive_non_obj = |val: Value| -> bool {
            match val {
                Value::Undefined | Value::Null | Value::Bool(_) | Value::Num(_) | Value::Str(_) => {
                    true
                }
                Value::Unknown(id) => self
                    .unknowns
                    .get(id)
                    .is_some_and(|h| !h.ty.is_empty() && prim_non_obj.contains(h.ty)),
                _ => false,
            }
        };
        let exact_const_i32 = |val: Value| -> Option<i32> {
            match val {
                Value::Num(n) if n.is_finite() => Some(crate::util::to_int32(n)),
                Value::Bool(b) => Some(i32::from(b)),
                Value::Null | Value::Undefined => Some(0),
                _ => None,
            }
        };
        match operator {
            BinaryOperator::BitwiseAnd => {
                if (exact_const_i32(left) == Some(0) && safe_primitive_non_obj(right))
                    || (exact_const_i32(right) == Some(0) && safe_primitive_non_obj(left))
                {
                    return Ok(Value::Num(0.0));
                }
                Ok(self.make_unknown(SymbolicHint {
                    ty: JsTypeBitset::INT32,
                    ..SymbolicHint::default()
                }))
            }
            BinaryOperator::BitwiseOR => {
                if (exact_const_i32(left) == Some(-1) && safe_primitive_non_obj(right))
                    || (exact_const_i32(right) == Some(-1) && safe_primitive_non_obj(left))
                {
                    return Ok(Value::Num(-1.0));
                }
                Ok(self.make_unknown(SymbolicHint {
                    ty: JsTypeBitset::INT32,
                    ..SymbolicHint::default()
                }))
            }
            BinaryOperator::BitwiseXOR | BinaryOperator::ShiftLeft | BinaryOperator::ShiftRight => {
                Ok(self.make_unknown(SymbolicHint {
                    ty: JsTypeBitset::INT32,
                    ..SymbolicHint::default()
                }))
            }
            BinaryOperator::Addition => {
                let left_str = self.concrete_type_bitset(left) == JsTypeBitset::STRING;
                let right_str = self.concrete_type_bitset(right) == JsTypeBitset::STRING;
                if left_str || right_str {
                    Ok(self.make_unknown(SymbolicHint {
                        ty: JsTypeBitset::STRING,
                        ..SymbolicHint::default()
                    }))
                } else {
                    Err(EvalError::unsupported("addition with unknown"))
                }
            }
            BinaryOperator::StrictEquality => self.try_strict_eq(left, right).map(Value::Bool),
            BinaryOperator::StrictInequality => {
                self.try_strict_eq(left, right).map(|b| Value::Bool(!b))
            }
            BinaryOperator::LessThan
            | BinaryOperator::LessEqualThan
            | BinaryOperator::GreaterThan
            | BinaryOperator::GreaterEqualThan => {
                let ord = self.try_compare(left, right)?;
                Ok(Value::Bool(match operator {
                    BinaryOperator::LessThan => ord.is_some_and(|o| o.is_lt()),
                    BinaryOperator::LessEqualThan => ord.is_some_and(|o| o.is_le()),
                    BinaryOperator::GreaterThan => ord.is_some_and(|o| o.is_gt()),
                    BinaryOperator::GreaterEqualThan => ord.is_some_and(|o| o.is_ge()),
                    _ => false,
                }))
            }
            _ => Err(EvalError::unsupported("binary operation with unknown")),
        }
    }

    pub(crate) fn try_strict_eq(&self, left: Value, right: Value) -> Result<bool, EvalError> {
        if !matches!(left, Value::Unknown(_)) && !matches!(right, Value::Unknown(_)) {
            return Ok(self.strict_eq(left, right));
        }
        let lt = self.concrete_type_bitset(left);
        let rt = self.concrete_type_bitset(right);
        if !lt.is_empty() && !rt.is_empty() && !lt.intersects(rt) {
            return Ok(false);
        }
        Err(EvalError::unsupported("strict equality with unknown"))
    }

    pub(crate) fn try_loose_eq(&mut self, left: Value, right: Value) -> Result<bool, EvalError> {
        if matches!(left, Value::Unknown(_)) || matches!(right, Value::Unknown(_)) {
            return Err(EvalError::unsupported("loose equality with unknown"));
        }
        Ok(self.loose_eq(left, right))
    }

    pub(crate) fn try_compare(
        &mut self,
        left: Value,
        right: Value,
    ) -> Result<Option<std::cmp::Ordering>, EvalError> {
        if let (Value::Unknown(id), Value::Num(n)) = (left, right)
            && n.is_finite()
            && let Some(Some((lo, hi))) = self.unknowns.get(id).map(|h| h.int_range)
        {
            if f64::from(hi) < n {
                return Ok(Some(std::cmp::Ordering::Less));
            }
            if f64::from(lo) > n {
                return Ok(Some(std::cmp::Ordering::Greater));
            }
        }
        if let (Value::Num(n), Value::Unknown(id)) = (left, right)
            && n.is_finite()
            && let Some(Some((lo, hi))) = self.unknowns.get(id).map(|h| h.int_range)
        {
            if n < f64::from(lo) {
                return Ok(Some(std::cmp::Ordering::Less));
            }
            if n > f64::from(hi) {
                return Ok(Some(std::cmp::Ordering::Greater));
            }
        }
        if matches!(left, Value::Unknown(_)) || matches!(right, Value::Unknown(_)) {
            return Err(EvalError::unsupported("compare with unknown"));
        }
        Ok(self.compare(left, right))
    }

    pub(crate) fn strict_eq(&self, left: Value, right: Value) -> bool {
        match (left, right) {
            (Value::Undefined, Value::Undefined) | (Value::Null, Value::Null) => true,
            (Value::Bool(a), Value::Bool(b)) => a == b,
            (Value::Num(a), Value::Num(b)) => a == b,
            (Value::BigInt(a), Value::BigInt(b)) => a == b,
            (Value::Str(a), Value::Str(b)) => self.strings.get(a) == self.strings.get(b),
            (Value::Array(a), Value::Array(b)) => a == b,
            (Value::Object(a), Value::Object(b)) => a == b,
            (Value::Bytes(a), Value::Bytes(b)) => a == b,
            (Value::DataView(a), Value::DataView(b)) => a == b,
            (Value::Proxy(a), Value::Proxy(b)) => a == b,
            (Value::Function(a), Value::Function(b)) => a == b,
            (Value::Builtin(a), Value::Builtin(b)) => a == b,
            _ => false,
        }
    }

    pub(crate) fn loose_eq(&mut self, left: Value, right: Value) -> bool {
        // Abstract equality converts an object with ToPrimitive only when the
        // other side is a primitive. `[] == ''` and `[0] == false` therefore
        // compare the coerced value, while `[] == []` stays a reference test.
        let left_object = matches!(left, Value::Array(_) | Value::Object(_));
        let right_object = matches!(right, Value::Array(_) | Value::Object(_));
        if left_object && right_object {
            return match (left, right) {
                (Value::Array(a), Value::Array(b)) => a == b,
                (Value::Object(a), Value::Object(b)) => a == b,
                _ => false,
            };
        }
        let primitive = |machine: &mut Self, value: Value| -> Option<Value> {
            match value {
                Value::Object(id) if machine.object_has_custom_to_primitive(id) => machine
                    .to_primitive(value, crate::eval::convert::PrimitiveHint::Default)
                    .ok(),
                Value::Array(_) | Value::Object(_) => machine
                    .to_string(value)
                    .ok()
                    .and_then(|text| machine.intern_string(&text)),
                other => Some(other),
            }
        };
        let (Some(left), Some(right)) = (primitive(self, left), primitive(self, right)) else {
            return false;
        };
        match (left, right) {
            (Value::Null | Value::Undefined, Value::Null | Value::Undefined) => true,
            (Value::Num(a), Value::Num(b)) => a == b,
            (Value::Str(a), Value::Str(b)) => self.strings.get(a) == self.strings.get(b),
            (Value::Bool(a), Value::Bool(b)) => a == b,
            (Value::BigInt(a), Value::BigInt(b)) => a == b,
            (Value::BigInt(a), Value::Num(b)) | (Value::Num(b), Value::BigInt(a)) => {
                b.is_finite() && b.fract() == 0.0 && (a as f64) == b
            }
            (Value::Num(a), Value::Str(b)) => self
                .strings
                .get(b)
                .is_some_and(|text| a == parse_number(text)),
            (Value::Str(a), Value::Num(b)) => self
                .strings
                .get(a)
                .is_some_and(|text| parse_number(text) == b),
            (Value::Bool(a), other) | (other, Value::Bool(a)) => {
                self.loose_eq(Value::Num(f64::from(u8::from(a))), other)
            }
            _ => false,
        }
    }

    pub(crate) fn compare(&mut self, left: Value, right: Value) -> Option<std::cmp::Ordering> {
        match (left, right) {
            (Value::Str(a), Value::Str(b)) => self
                .strings
                .get(a)
                .zip(self.strings.get(b))
                .map(|(a, b)| a.cmp(b)),
            (Value::BigInt(a), Value::BigInt(b)) => Some(a.cmp(&b)),
            (Value::BigInt(a), Value::Num(b)) => (a as f64).partial_cmp(&b),
            (Value::Num(a), Value::BigInt(b)) => a.partial_cmp(&(b as f64)),
            _ => self.to_number(left).partial_cmp(&self.to_number(right)),
        }
    }

    pub(crate) fn eval_assignment(
        &mut self,
        assignment: &'a AssignmentExpression<'a>,
        env: usize,
    ) -> Result<Value, EvalError> {
        let target = self.resolve_assignment_target(&assignment.left, env)?;
        match assignment.operator {
            AssignmentOperator::Assign => {
                let right = self.eval_expression(&assignment.right, env)?;
                self.write_resolved_target(&target, env, right)?;
                Ok(right)
            }
            AssignmentOperator::LogicalOr => {
                let current = self.read_resolved_target(&target, env)?;
                if self.try_truthy(current)? {
                    Ok(current)
                } else {
                    let right = self.eval_expression(&assignment.right, env)?;
                    self.write_resolved_target(&target, env, right)?;
                    Ok(right)
                }
            }
            AssignmentOperator::LogicalAnd => {
                let current = self.read_resolved_target(&target, env)?;
                if !self.try_truthy(current)? {
                    Ok(current)
                } else {
                    let right = self.eval_expression(&assignment.right, env)?;
                    self.write_resolved_target(&target, env, right)?;
                    Ok(right)
                }
            }
            AssignmentOperator::LogicalNullish => {
                let current = self.read_resolved_target(&target, env)?;
                if matches!(current, Value::Unknown(_)) {
                    return Err(EvalError::unsupported("nullish assign on unknown"));
                }
                if !matches!(current, Value::Undefined | Value::Null) {
                    Ok(current)
                } else {
                    let right = self.eval_expression(&assignment.right, env)?;
                    self.write_resolved_target(&target, env, right)?;
                    Ok(right)
                }
            }
            other => {
                let current = self.read_resolved_target(&target, env)?;
                let right = self.eval_expression(&assignment.right, env)?;
                let operator = other
                    .to_binary_operator()
                    .ok_or_else(|| EvalError::unsupported("assignment operator"))?;
                let value = self.binary(operator, current, right)?;
                self.write_resolved_target(&target, env, value)?;
                Ok(value)
            }
        }
    }

    pub(crate) fn eval_update(
        &mut self,
        update: &'a UpdateExpression<'a>,
        env: usize,
    ) -> Result<Value, EvalError> {
        let target = self.resolve_simple_target(&update.argument, env)?;
        let current = self.read_resolved_target(&target, env)?;
        if Self::is_unknown(current) {
            return Err(EvalError::unsupported("update on unknown"));
        }
        let old = self.to_number(current);
        let new = match update.operator {
            UpdateOperator::Increment => old + 1.0,
            UpdateOperator::Decrement => old - 1.0,
        };
        self.write_resolved_target(&target, env, Value::Num(new))?;
        Ok(Value::Num(if update.prefix { new } else { old }))
    }

    fn resolve_assignment_target(
        &mut self,
        target: &'a AssignmentTarget<'a>,
        env: usize,
    ) -> Result<ResolvedTarget, EvalError> {
        match target {
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                Ok(ResolvedTarget::Ident(id.name.as_str().to_owned()))
            }
            AssignmentTarget::StaticMemberExpression(member) => {
                let object = self.eval_expression(&member.object, env)?;
                Ok(ResolvedTarget::Named(
                    object,
                    member.property.name.as_str().to_owned(),
                ))
            }
            AssignmentTarget::ComputedMemberExpression(member) => {
                let object = self.eval_expression(&member.object, env)?;
                let key = self.eval_expression(&member.expression, env)?;
                let name = self.property_key_name(key)?;
                Ok(ResolvedTarget::Named(object, name))
            }
            _ => Err(EvalError::unsupported("assignment target")),
        }
    }

    fn resolve_simple_target(
        &mut self,
        target: &'a SimpleAssignmentTarget<'a>,
        env: usize,
    ) -> Result<ResolvedTarget, EvalError> {
        match target {
            SimpleAssignmentTarget::AssignmentTargetIdentifier(id) => {
                Ok(ResolvedTarget::Ident(id.name.as_str().to_owned()))
            }
            SimpleAssignmentTarget::StaticMemberExpression(member) => {
                let object = self.eval_expression(&member.object, env)?;
                Ok(ResolvedTarget::Named(
                    object,
                    member.property.name.as_str().to_owned(),
                ))
            }
            SimpleAssignmentTarget::ComputedMemberExpression(member) => {
                let object = self.eval_expression(&member.object, env)?;
                let key = self.eval_expression(&member.expression, env)?;
                let name = self.property_key_name(key)?;
                Ok(ResolvedTarget::Named(object, name))
            }
            _ => Err(EvalError::unsupported("update target")),
        }
    }

    fn read_resolved_target(
        &mut self,
        target: &ResolvedTarget,
        env: usize,
    ) -> Result<Value, EvalError> {
        match target {
            ResolvedTarget::Ident(name) => self
                .resolve_ident(env, name)?
                .ok_or_else(|| EvalError::unsupported(format!("unknown name {name}"))),
            ResolvedTarget::Named(object, name) => self.read_named(*object, name),
        }
    }

    fn write_resolved_target(
        &mut self,
        target: &ResolvedTarget,
        env: usize,
        value: Value,
    ) -> Result<(), EvalError> {
        match target {
            ResolvedTarget::Ident(name) => {
                if self.assign_ident(env, name, value)? {
                    Ok(())
                } else if self.capture_sink {
                    self.define(0, name, value);
                    Ok(())
                } else {
                    Err(EvalError::unsupported(format!(
                        "assign unknown name {name}"
                    )))
                }
            }
            ResolvedTarget::Named(object, name) => self.write_named(*object, name, value),
        }
    }
}

fn decode_js_data_uri(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("data:text/javascript")
        .or_else(|| trimmed.strip_prefix("data:application/javascript"))?;
    let (meta, body) = rest.split_once(',')?;
    if meta
        .split(';')
        .any(|part| part.trim().eq_ignore_ascii_case("base64"))
    {
        let bytes = crate::util::base64_decode_bytes(body.trim())?;
        String::from_utf8(bytes).ok()
    } else if body.contains('%') {
        percent_decode(body)
    } else {
        Some(body.to_owned())
    }
}

pub(crate) fn parse_bigint_literal(raw: &str) -> Option<i128> {
    let s = raw.trim().trim_end_matches('n');
    let (neg, body) = if let Some(rest) = s.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = s.strip_prefix('+') {
        (false, rest)
    } else {
        (false, s)
    };
    let clean: String = body.chars().filter(|&c| c != '_').collect();
    let val = if let Some(hex) = clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
    {
        i128::from_str_radix(hex, 16).ok()?
    } else if let Some(oct) = clean
        .strip_prefix("0o")
        .or_else(|| clean.strip_prefix("0O"))
    {
        i128::from_str_radix(oct, 8).ok()?
    } else if let Some(bin) = clean
        .strip_prefix("0b")
        .or_else(|| clean.strip_prefix("0B"))
    {
        i128::from_str_radix(bin, 2).ok()?
    } else {
        clean.parse::<i128>().ok()?
    };
    if neg { val.checked_neg() } else { Some(val) }
}

enum ResolvedTarget {
    Ident(String),
    Named(Value, String),
}
