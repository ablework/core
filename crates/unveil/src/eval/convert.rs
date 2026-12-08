use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PrimitiveHint {
    Default,
    String,
    Number,
}

impl<'a> Machine<'a> {
    // -- conversions -------------------------------------------------------

    pub(crate) fn is_primitive(value: Value) -> bool {
        matches!(
            value,
            Value::Undefined
                | Value::Null
                | Value::Bool(_)
                | Value::Num(_)
                | Value::BigInt(_)
                | Value::Str(_)
        )
    }

    pub(crate) fn is_internal_object(&self, id: usize) -> bool {
        self.objects.get(id).is_some_and(|m| {
            m.contains_key("__regexp_pattern__")
                || m.contains_key("__text_decoder__")
                || m.contains_key("__text_encoder__")
                || m.contains_key("__promise_value__")
                || m.contains_key("__crypto_key__")
                || m.contains_key("__array_iterator__")
                || m.contains_key("__fn_proto_ctor__")
        })
    }

    pub(crate) fn property_key_name(&mut self, value: Value) -> Result<String, EvalError> {
        if matches!(value, Value::Builtin(Builtin::SymbolToPrimitive)) {
            return Ok(SYMBOL_TO_PRIMITIVE_KEY.to_owned());
        }
        self.to_string(value)
    }

    pub(crate) fn object_has_custom_to_primitive(&self, id: usize) -> bool {
        if id == 0 || self.is_internal_object(id) {
            return false;
        }
        let has_map_hook = self.objects.get(id).is_some_and(|m| {
            m.contains_key(SYMBOL_TO_PRIMITIVE_KEY)
                || m.contains_key("valueOf")
                || m.contains_key("toString")
        });
        let has_getter_hook = self.object_getters.get(id).is_some_and(|g| {
            g.contains_key(SYMBOL_TO_PRIMITIVE_KEY)
                || g.contains_key("valueOf")
                || g.contains_key("toString")
        });
        has_map_hook || has_getter_hook
    }

    /// ECMA-262 `ToPrimitive` / `OrdinaryToPrimitive` (`Symbol.toPrimitive` ->
    /// `valueOf`/`toString`).
    #[expect(
        clippy::wrong_self_convention,
        reason = "ECMA-262 coercion helpers mutate Machine state"
    )]
    pub(crate) fn to_primitive(
        &mut self,
        value: Value,
        hint: PrimitiveHint,
    ) -> Result<Value, EvalError> {
        if Self::is_primitive(value) {
            return Ok(value);
        }
        let Value::Object(id) = value else {
            return Ok(value);
        };
        if id == 0 || self.is_internal_object(id) {
            return Ok(value);
        }
        if let Some(exotic) = self.read_optional_own(id, SYMBOL_TO_PRIMITIVE_KEY)?
            && !matches!(exotic, Value::Undefined | Value::Null)
        {
            let hint_str = match hint {
                PrimitiveHint::Default => "default",
                PrimitiveHint::String => "string",
                PrimitiveHint::Number => "number",
            };
            let hint_val = self.intern(hint_str)?;
            let res = self.call_value_with_this(exotic, Some(value), vec![hint_val])?;
            if Self::is_primitive(res) {
                return Ok(res);
            }
            return Err(EvalError::unsupported("Symbol.toPrimitive non-primitive"));
        }
        let method_names = match hint {
            PrimitiveHint::String => ["toString", "valueOf"],
            PrimitiveHint::Number | PrimitiveHint::Default => ["valueOf", "toString"],
        };
        for name in method_names {
            if let Some(method) = self.read_optional_own(id, name)?
                && matches!(method, Value::Function(_) | Value::Builtin(_))
            {
                let res = self.call_value_with_this(method, Some(value), Vec::new())?;
                if Self::is_primitive(res) {
                    return Ok(res);
                }
            }
        }
        Ok(value)
    }

    fn read_optional_own(&mut self, id: usize, key: &str) -> Result<Option<Value>, EvalError> {
        if let Some(getter) = self
            .object_getters
            .get(id)
            .and_then(|getters| getters.get(key))
            .copied()
        {
            return self
                .call_value_with_this(getter, Some(Value::Object(id)), Vec::new())
                .map(Some);
        }
        Ok(self.objects.get(id).and_then(|m| m.get(key)).copied())
    }

    pub(crate) fn try_truthy(&self, value: Value) -> Result<bool, EvalError> {
        if matches!(value, Value::Unknown(_)) {
            return Err(EvalError::unsupported("truthy on unknown"));
        }
        Ok(self.truthy(value))
    }

    pub(crate) fn truthy(&self, value: Value) -> bool {
        match value {
            Value::Undefined | Value::Null | Value::Unknown(_) => false,
            Value::Bool(value) => value,
            Value::Num(value) => value != 0.0 && !value.is_nan(),
            Value::BigInt(n) => n != 0,
            Value::Str(id) => self.strings.get(id).is_some_and(|text| !text.is_empty()),
            Value::Array(_)
            | Value::Object(_)
            | Value::Bytes(_)
            | Value::DataView(_)
            | Value::Proxy(_)
            | Value::Function(_)
            | Value::Builtin(_) => true,
        }
    }

    #[expect(
        clippy::wrong_self_convention,
        reason = "ECMA-262 coercion helpers mutate Machine state"
    )]
    pub(crate) fn to_number(&mut self, value: Value) -> f64 {
        let value = match value {
            Value::Object(id) if self.object_has_custom_to_primitive(id) => {
                match self.to_primitive(value, PrimitiveHint::Number) {
                    Ok(prim) => prim,
                    Err(_) => return f64::NAN,
                }
            }
            other => other,
        };
        match value {
            Value::Undefined => f64::NAN,
            Value::Null => 0.0,
            Value::Bool(value) => f64::from(u8::from(value)),
            Value::Num(value) => value,
            Value::Str(id) => {
                let Some(text) = self.strings.get(id) else {
                    return f64::NAN;
                };
                parse_number(text)
            }
            Value::Array(id) => {
                let Ok(text) = self.to_string(Value::Array(id)) else {
                    return f64::NAN;
                };
                parse_number(&text)
            }
            Value::Object(_)
            | Value::Bytes(_)
            | Value::DataView(_)
            | Value::BigInt(_)
            | Value::Proxy(_)
            | Value::Function(_)
            | Value::Builtin(_)
            | Value::Unknown(_) => f64::NAN,
        }
    }

    #[expect(
        clippy::wrong_self_convention,
        reason = "ECMA-262 coercion helpers mutate Machine state"
    )]
    pub(crate) fn to_string(&mut self, value: Value) -> Result<String, EvalError> {
        self.to_string_depth(value, 0)
    }

    #[expect(
        clippy::wrong_self_convention,
        reason = "ECMA-262 coercion helpers mutate Machine state"
    )]
    fn to_string_depth(&mut self, value: Value, depth: usize) -> Result<String, EvalError> {
        if depth > MAX_DEPTH {
            return Err(EvalError::Depth);
        }
        let text = match value {
            Value::Undefined => "undefined".to_owned(),
            Value::Null => "null".to_owned(),
            Value::Bool(value) => value.to_string(),
            Value::Num(value) => {
                if value.is_nan() {
                    "NaN".to_owned()
                } else if value.is_infinite() {
                    if value.is_sign_negative() {
                        "-Infinity".to_owned()
                    } else {
                        "Infinity".to_owned()
                    }
                } else {
                    crate::util::format_number(value)
                }
            }
            Value::Str(id) => self.strings.get(id).cloned().unwrap_or_default(),
            Value::Array(id) => {
                let values = self.arrays.get(id).cloned().unwrap_or_default();
                let mut parts = Vec::with_capacity(values.len());
                for value in values {
                    match value {
                        // `join`/`toString` render a hole or null as empty, but
                        // a nested array recurses: `[1,[2,3]] + ""` is
                        // `"1,2,3"`, not `"1,"`.
                        Value::Undefined | Value::Null => parts.push(String::new()),
                        other => parts.push(self.to_string_depth(other, depth + 1)?),
                    }
                }
                parts.join(",")
            }
            Value::Object(id) => {
                if let Some((pattern, flags)) = self.regexp_parts(id) {
                    let p = if pattern.is_empty() { "(?:)" } else { &pattern };
                    format!("/{p}/{flags}")
                } else if self
                    .objects
                    .get(id)
                    .is_some_and(|m| m.contains_key("__array_iterator__"))
                {
                    "[object Array Iterator]".to_owned()
                } else if self.object_has_custom_to_primitive(id) {
                    let prim = self.to_primitive(value, PrimitiveHint::String)?;
                    if Self::is_primitive(prim) {
                        self.to_string_depth(prim, depth + 1)?
                    } else {
                        "[object Object]".to_owned()
                    }
                } else {
                    "[object Object]".to_owned()
                }
            }
            Value::Proxy(_) => "[object Object]".to_owned(),
            Value::BigInt(n) => n.to_string(),
            Value::Bytes(id) => self
                .bytes
                .get(id)
                .map(|data| {
                    data.iter()
                        .map(|b| b.to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .unwrap_or_default(),
            Value::DataView(_) => "[object DataView]".to_owned(),
            Value::Function(_) => "function () { [native code] }".to_owned(),
            Value::Unknown(_) => return Err(EvalError::unsupported("toString on unknown")),
            Value::Builtin(builtin) => match builtin_name(builtin) {
                // Native methods stringify with their own name. JSFuck indexes
                // into this text to spell `constructor` without naming it.
                Some(name) => format!("function {name}() {{ [native code] }}"),
                None => "function () { [native code] }".to_owned(),
            },
        };
        if text.len() > MAX_STRING {
            return Err(EvalError::Budget);
        }
        Ok(text)
    }

    // -- rendering ---------------------------------------------------------

    /// Renders a primitive so it can replace a call expression.
    ///
    /// Arrays, objects, and functions are never rendered: replacing a call with a
    /// literal copy would change identity, and there is no literal syntax that
    /// preserves it.
    pub fn render(&self, value: Value) -> Option<String> {
        match value {
            Value::Undefined => Some("undefined".to_owned()),
            Value::Null => Some("null".to_owned()),
            Value::Bool(value) => Some(value.to_string()),
            Value::Num(value) if value.is_finite() => Some(crate::util::format_number(value)),
            Value::Num(value) if value.is_nan() => Some("NaN".to_owned()),
            Value::Num(value) if value.is_sign_negative() => Some("-Infinity".to_owned()),
            Value::Num(_) => Some("Infinity".to_owned()),
            Value::BigInt(n) => Some(format!("{n}n")),
            Value::Str(id) => {
                let text = self.strings.get(id)?;
                if text.len() > MAX_RENDER {
                    return None;
                }
                serde_json::to_string(text).ok()
            }
            // A builtin that is a standard global can be rendered by its name.
            // This lets a fold preserve a call it cannot execute, for example
            // `Function("return eval")("...")` -> `eval("...")`.
            Value::Builtin(builtin @ (Builtin::Eval | Builtin::Function)) => {
                builtin_name(builtin).map(str::to_owned)
            }
            // A call result may be mutated through another binding (the
            // rotation prologue rotates the array a decoder reads). A literal
            // copy would freeze that shared state, so only primitives are
            // rendered.
            Value::Array(_)
            | Value::Object(_)
            | Value::Bytes(_)
            | Value::DataView(_)
            | Value::Proxy(_)
            | Value::Function(_)
            | Value::Builtin(_)
            | Value::Unknown(_) => None,
        }
    }

    pub(crate) fn json_to_value(&mut self, value: serde_json::Value) -> Result<Value, EvalError> {
        match value {
            serde_json::Value::Null => Ok(Value::Null),
            serde_json::Value::Bool(value) => Ok(Value::Bool(value)),
            serde_json::Value::Number(number) => {
                let value = number
                    .as_f64()
                    .ok_or_else(|| EvalError::unsupported("JSON number"))?;
                Ok(Value::Num(value))
            }
            serde_json::Value::String(text) => self.intern(&text),
            serde_json::Value::Array(values) => {
                let mut out = Vec::with_capacity(values.len());
                for value in values {
                    out.push(self.json_to_value(value)?);
                }
                self.array_of(out)
            }
            serde_json::Value::Object(values) => {
                let mut out = IndexMap::new(); //low-k
                for (key, value) in values {
                    out.insert(key, self.json_to_value(value)?);
                }
                Ok(self.object_of(out))
            }
        }
    }

    pub(crate) fn value_to_json(&self, value: Value) -> Result<serde_json::Value, EvalError> {
        self.value_to_json_depth(value, 0)
    }

    fn value_to_json_depth(
        &self,
        value: Value,
        depth: usize,
    ) -> Result<serde_json::Value, EvalError> {
        if depth > MAX_DEPTH {
            return Err(EvalError::Depth);
        }
        match value {
            Value::Undefined => Ok(serde_json::Value::Null),
            Value::Null => Ok(serde_json::Value::Null),
            Value::Bool(value) => Ok(serde_json::Value::Bool(value)),
            Value::Num(value) if value.is_finite() => {
                // JSON writes integral numbers without a fraction, so
                // `JSON.stringify(1)` is `"1"`, not `"1.0"`.
                if value.fract() == 0.0 && value.abs() <= 9_007_199_254_740_991.0 {
                    Ok(serde_json::Value::Number(serde_json::Number::from(
                        value as i64,
                    )))
                } else {
                    serde_json::Number::from_f64(value)
                        .map(serde_json::Value::Number)
                        .ok_or_else(|| EvalError::unsupported("JSON number"))
                }
            }
            Value::Num(_) => Err(EvalError::unsupported("non-finite JSON number")),
            Value::Str(id) => {
                let text = self
                    .strings
                    .get(id)
                    .cloned()
                    .ok_or_else(|| EvalError::unsupported("string"))?;
                Ok(serde_json::Value::String(text))
            }
            Value::Array(id) => {
                let values = self.arrays.get(id).cloned().unwrap_or_default();
                let mut out = Vec::with_capacity(values.len());
                for value in values {
                    out.push(self.value_to_json_depth(value, depth + 1)?);
                }
                Ok(serde_json::Value::Array(out))
            }
            Value::Object(id) => {
                if self
                    .object_getters
                    .get(id)
                    .is_some_and(|getters| !getters.is_empty())
                {
                    return Err(EvalError::unsupported("JSON accessor property"));
                }
                let values = self.objects.get(id).cloned().unwrap_or_default();
                if values.contains_key("__regexp_pattern__") {
                    return Ok(serde_json::Value::Object(serde_json::Map::new()));
                }
                // `Machine::objects` stores properties in a `BTreeMap`, which
                // orders keys alphabetically rather than in JavaScript
                // insertion order. Refuse multi-key objects rather than
                // producing JSON with reordered keys.
                if values.len() > 1 {
                    return Err(EvalError::unsupported("JSON object key order"));
                }
                let mut out = serde_json::Map::new();
                for (key, value) in values {
                    if matches!(value, Value::Undefined) {
                        continue;
                    }
                    out.insert(key, self.value_to_json_depth(value, depth + 1)?);
                }
                Ok(serde_json::Value::Object(out))
            }
            _ => Err(EvalError::unsupported("JSON value")),
        }
    }
}
