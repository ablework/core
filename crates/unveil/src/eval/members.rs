use super::*;
use crate::eval::builtins::canonical_array_index;
use crate::eval::methods::build_js_regex;

impl<'a> Machine<'a> {
    pub(crate) fn read_member(&mut self, object: Value, key: Value) -> Result<Value, EvalError> {
        let key = self.property_key_name(key)?;
        self.read_named(object, &key)
    }

    /// `Object.getOwnPropertyDescriptor` / `Reflect.getOwnPropertyDescriptor`
    /// for the modelled object kinds, honouring a proxy trap when present.
    pub(crate) fn own_property_descriptor(
        &mut self,
        object: Value,
        key: &str,
    ) -> Result<Value, EvalError> {
        if let Value::Proxy(id) = object {
            let Some(proxy) = self.proxies.get(id).copied() else {
                return Err(EvalError::unsupported("unknown proxy"));
            };
            if let Some(trap) = proxy.get_own_property_descriptor {
                let key_val = self.intern(key)?;
                let result = self.call_value(trap, vec![proxy.target, key_val])?;
                return match result {
                    Value::Object(_) | Value::Undefined | Value::Null => Ok(result),
                    _ => Err(EvalError::unsupported(
                        "Proxy getOwnPropertyDescriptor result",
                    )),
                };
            }
            return self.own_property_descriptor(proxy.target, key);
        }
        if let Value::Object(id) = object
            && let Some(getter) = self
                .object_getters
                .get(id)
                .and_then(|getters| getters.get(key))
                .copied()
        {
            let mut desc = IndexMap::new();
            desc.insert("get".to_owned(), getter);
            desc.insert("set".to_owned(), Value::Undefined);
            desc.insert("enumerable".to_owned(), Value::Bool(true));
            desc.insert("configurable".to_owned(), Value::Bool(true));
            return Ok(self.object_of(desc));
        }
        let value = match object {
            Value::Object(id) => self.objects.get(id).and_then(|m| m.get(key)).copied(),
            Value::Array(id) => {
                if key == "length" {
                    Some(Value::Num(self.arrays.get(id).map_or(0, Vec::len) as f64))
                } else if let Some(index) = canonical_array_index(key) {
                    self.arrays
                        .get(id)
                        .and_then(|v| v.get(index as usize))
                        .copied()
                } else {
                    self.array_props.get(id).and_then(|m| m.get(key)).copied()
                }
            }
            _ => return Err(EvalError::unsupported("getOwnPropertyDescriptor target")),
        };
        let Some(value) = value else {
            return Ok(Value::Undefined);
        };
        let mut desc = IndexMap::new();
        desc.insert("value".to_owned(), value);
        desc.insert("writable".to_owned(), Value::Bool(true));
        desc.insert("enumerable".to_owned(), Value::Bool(true));
        desc.insert("configurable".to_owned(), Value::Bool(true));
        Ok(self.object_of(desc))
    }

    pub(crate) fn read_named(&mut self, object: Value, name: &str) -> Result<Value, EvalError> {
        match object {
            Value::Array(id) => {
                let Some(values) = self.arrays.get(id) else {
                    return Err(EvalError::unsupported("unknown array"));
                };
                if name == "length" {
                    return Ok(Value::Num(values.len() as f64));
                }
                if name == "constructor" {
                    return Ok(Value::Builtin(Builtin::ArrayObject));
                }
                if name == "reverse" {
                    return Ok(Value::Builtin(Builtin::ArrayReverse));
                }
                if name == "join" {
                    return Ok(Value::Builtin(Builtin::ArrayJoin));
                }
                // Any other standard prototype method is a function object.
                // JSFuck reads one only to reach `.constructor`, but keeping
                // the name makes `[]["at"] + ""` the native source text the
                // source then indexes into.
                if let Some(method) = array_method(name) {
                    return Ok(Value::Builtin(Builtin::ArrayMethod(method)));
                }
                if let Some(index) = parse_index(name) {
                    // A fresh array could not have been mutated by code outside
                    // the model before it existed, so a missing element is a
                    // real `undefined`. Arrays from the prelude may have been
                    // rotated or shifted by skipped statements; for those a
                    // missing element is not proof.
                    if let Some(value) = values.get(index) {
                        return Ok(*value);
                    }
                    if crate::calls::debug_enabled() {
                        tracing::debug!(
                            "deobf: array index {index} out of {} fresh={}",
                            values.len(),
                            self.fresh_arrays.contains(&id)
                        );
                    }
                    return if self.fresh_arrays.contains(&id) {
                        Ok(Value::Undefined)
                    } else {
                        Err(EvalError::unsupported("array index outside the array"))
                    };
                }
                if let Some(value) = self.array_props.get(id).and_then(|p| p.get(name)).copied() {
                    return Ok(value);
                }
                if is_unmodeled_array_proto_prop(name) {
                    return Err(EvalError::unsupported("unmodeled array prototype property"));
                }
                // A missing non-index property on an array created by this
                // evaluation is a real `undefined`: no code outside the model
                // could have written to an object that did not exist yet.
                Ok(Value::Undefined)
            }
            Value::Str(id) => {
                let Some(text) = self.strings.get(id) else {
                    return Err(EvalError::unsupported("unknown string"));
                };
                if name == "length" {
                    let len = if text.is_ascii() {
                        text.len()
                    } else {
                        text.chars().count()
                    };
                    return Ok(Value::Num(len as f64));
                }
                // `"x".constructor.fromCharCode` is how decoders reach the
                // String builtin without naming it. Resolve the constructor to
                // the same builtin the global would produce.
                if name == "constructor" {
                    return Ok(Value::Builtin(Builtin::String));
                }
                if name == "split" {
                    return Ok(Value::Builtin(Builtin::StringSplit));
                }
                let Some(index) = parse_index(name) else {
                    return Err(EvalError::unsupported("unmodeled string property"));
                };
                let found = if text.is_ascii() {
                    text.as_bytes().get(index).map(|&b| char::from(b))
                } else {
                    text.chars().nth(index)
                };
                match found {
                    Some(ch) if ch.is_ascii() => Ok(self.intern_ascii_byte(ch as u8)),
                    Some(ch) => {
                        let mut buf = [0u8; 4];
                        self.intern(ch.encode_utf8(&mut buf))
                    }
                    // Strings are immutable, so a missing character is a real
                    // `undefined` the source asked for.
                    None => Ok(Value::Undefined),
                }
            }
            Value::Function(id) => {
                let Some(function) = self.functions.get(id) else {
                    return Err(EvalError::unsupported("unknown function"));
                };
                // Custom properties start out `undefined`, which is what the
                // decoder's `if (decoder.marker === undefined)` prologue reads.
                if let Some(value) = function.props.get(name) {
                    return Ok(*value);
                }
                // Every function inherits `constructor` from its prototype constructor.
                if name == "constructor" {
                    let ctor = match (function.is_async, function.is_generator) {
                        (true, true) => Builtin::AsyncGeneratorFunction,
                        (true, false) => Builtin::AsyncFunction,
                        (false, true) => Builtin::GeneratorFunction,
                        (false, false) => Builtin::Function,
                    };
                    return Ok(Value::Builtin(ctor));
                }
                Ok(Value::Undefined)
            }
            Value::Object(id) => {
                if name == "constructor"
                    && let Some(ctor) = self
                        .objects
                        .get(id)
                        .and_then(|m| m.get("__fn_proto_ctor__"))
                        .copied()
                {
                    return Ok(ctor);
                }
                if let Some(getter) = self
                    .object_getters
                    .get(id)
                    .and_then(|getters| getters.get(name))
                    .copied()
                {
                    return self.call_value_with_this(getter, Some(Value::Object(id)), Vec::new());
                }
                let Some(values) = self.objects.get(id) else {
                    return Err(EvalError::unsupported("unknown object"));
                };
                match values.get(name).copied() {
                    Some(value) => Ok(value),
                    // A missing key on an object created by this evaluation is
                    // a real `undefined`. On an older object it is not proof:
                    // top-level writes the prelude skipped may have added it.
                    None if id != 0 && self.fresh_objects.contains(&id) => Ok(Value::Undefined),
                    None => Err(EvalError::unsupported("unknown object property")),
                }
            }
            Value::Bytes(id) => {
                let Some(data) = self.bytes.get(id) else {
                    return Err(EvalError::unsupported("unknown bytes"));
                };
                match name {
                    "length" | "byteLength" => return Ok(Value::Num(data.len() as f64)),
                    "byteOffset" => return Ok(Value::Num(0.0)),
                    "BYTES_PER_ELEMENT" => return Ok(Value::Num(1.0)),
                    "buffer" => return Ok(Value::Bytes(id)),
                    _ => {}
                }
                if let Some(index) = parse_index(name) {
                    return Ok(data
                        .get(index)
                        .map_or(Value::Undefined, |&b| Value::Num(f64::from(b))));
                }
                Err(EvalError::unsupported("unmodeled bytes property"))
            }
            Value::DataView(id) => {
                let Some(dv) = self.dataviews.get(id).copied() else {
                    return Err(EvalError::unsupported("unknown DataView"));
                };
                match name {
                    "byteLength" => Ok(Value::Num(dv.byte_length as f64)),
                    "byteOffset" => Ok(Value::Num(dv.byte_offset as f64)),
                    "buffer" => Ok(Value::Bytes(dv.bytes_id)),
                    _ => Err(EvalError::unsupported("unmodeled DataView property")),
                }
            }
            Value::Proxy(id) => {
                let Some(proxy) = self.proxies.get(id).copied() else {
                    return Err(EvalError::unsupported("unknown proxy"));
                };
                if let Some(get_trap) = proxy.get {
                    let key_val = self.intern(name)?;
                    return self
                        .call_value(get_trap, vec![proxy.target, key_val, Value::Proxy(id)]);
                }
                self.read_named(proxy.target, name)
            }
            Value::Builtin(Builtin::MathObject) => math_builtin(name)
                .map(Value::Builtin)
                .ok_or_else(|| EvalError::unsupported("Math member")),
            Value::Builtin(Builtin::String) if name == "fromCharCode" => {
                Ok(Value::Builtin(Builtin::StringFromCharCode))
            }
            Value::Builtin(Builtin::String) if name == "fromCodePoint" => {
                Ok(Value::Builtin(Builtin::StringFromCodePoint))
            }
            Value::Builtin(Builtin::ArrayObject) if name == "isArray" => {
                Ok(Value::Builtin(Builtin::ArrayIsArray))
            }
            Value::Builtin(Builtin::ArrayObject) if name == "from" => {
                Ok(Value::Builtin(Builtin::ArrayFrom))
            }
            Value::Builtin(Builtin::ArrayObject) if name == "prototype" => {
                Ok(Value::Builtin(Builtin::ArrayPrototype))
            }
            Value::Builtin(Builtin::ArrayPrototype) => match name {
                "reverse" => Ok(Value::Builtin(Builtin::ArrayReverse)),
                "join" => Ok(Value::Builtin(Builtin::ArrayJoin)),
                other => match array_method(other) {
                    Some(method) => Ok(Value::Builtin(Builtin::ArrayMethod(method))),
                    None => Ok(Value::Undefined),
                },
            },
            Value::Builtin(Builtin::ObjectObject) if name == "keys" => {
                Ok(Value::Builtin(Builtin::ObjectKeys))
            }
            Value::Builtin(Builtin::ObjectObject) if name == "values" => {
                Ok(Value::Builtin(Builtin::ObjectValues))
            }
            Value::Builtin(Builtin::ObjectObject) if name == "entries" => {
                Ok(Value::Builtin(Builtin::ObjectEntries))
            }
            Value::Builtin(Builtin::ObjectObject) if name == "defineProperty" => {
                Ok(Value::Builtin(Builtin::ObjectDefineProperty))
            }
            Value::Builtin(Builtin::ObjectObject) if name == "getOwnPropertyDescriptor" => {
                Ok(Value::Builtin(Builtin::ObjectGetOwnPropertyDescriptor))
            }
            Value::Builtin(Builtin::ObjectObject) if name == "assign" => {
                Ok(Value::Builtin(Builtin::ObjectAssign))
            }
            Value::Builtin(Builtin::ObjectObject) if name == "getPrototypeOf" => {
                Ok(Value::Builtin(Builtin::ObjectGetPrototypeOf))
            }
            Value::Builtin(Builtin::SymbolObject) if name == "toPrimitive" => {
                Ok(Value::Builtin(Builtin::SymbolToPrimitive))
            }
            Value::Builtin(Builtin::Number) if name == "prototype" => {
                Ok(Value::Builtin(Builtin::NumberPrototype))
            }
            Value::Builtin(Builtin::NumberPrototype) if name == "toString" => {
                Ok(Value::Builtin(Builtin::NumberToString))
            }
            Value::Builtin(Builtin::Boolean) if name == "prototype" => {
                Ok(Value::Builtin(Builtin::BooleanPrototype))
            }
            Value::Builtin(Builtin::CryptoObject) if name == "subtle" => {
                Ok(Value::Builtin(Builtin::CryptoSubtleObject))
            }
            Value::Builtin(Builtin::CryptoSubtleObject) => match name {
                "importKey" => Ok(Value::Builtin(Builtin::CryptoSubtleImportKey)),
                "decrypt" => Ok(Value::Builtin(Builtin::CryptoSubtleDecrypt)),
                "digest" => Ok(Value::Builtin(Builtin::CryptoSubtleDigest)),
                _ => Ok(Value::Undefined),
            },
            Value::Builtin(Builtin::JsonObject) if name == "parse" => {
                Ok(Value::Builtin(Builtin::JsonParse))
            }
            Value::Builtin(Builtin::JsonObject) if name == "stringify" => {
                Ok(Value::Builtin(Builtin::JsonStringify))
            }
            Value::Builtin(Builtin::Uint8Array) if name == "from" => {
                Ok(Value::Builtin(Builtin::Uint8ArrayFrom))
            }
            Value::Builtin(Builtin::BufferObject) if name == "from" => {
                Ok(Value::Builtin(Builtin::BufferFrom))
            }
            Value::Builtin(Builtin::ReflectObject) if name == "get" => {
                Ok(Value::Builtin(Builtin::ReflectGet))
            }
            Value::Builtin(Builtin::ReflectObject) if name == "set" => {
                Ok(Value::Builtin(Builtin::ReflectSet))
            }
            Value::Builtin(Builtin::ReflectObject) if name == "has" => {
                Ok(Value::Builtin(Builtin::ReflectHas))
            }
            Value::Builtin(Builtin::ReflectObject) if name == "ownKeys" => {
                Ok(Value::Builtin(Builtin::ReflectOwnKeys))
            }
            Value::Builtin(Builtin::ReflectObject) if name == "deleteProperty" => {
                Ok(Value::Builtin(Builtin::ReflectDeleteProperty))
            }
            Value::Builtin(Builtin::ReflectObject) if name == "apply" => {
                Ok(Value::Builtin(Builtin::ReflectApply))
            }
            Value::Builtin(Builtin::ReflectObject) if name == "defineProperty" => {
                Ok(Value::Builtin(Builtin::ReflectDefineProperty))
            }
            Value::Builtin(Builtin::ReflectObject) if name == "getOwnPropertyDescriptor" => {
                Ok(Value::Builtin(Builtin::ReflectGetOwnPropertyDescriptor))
            }
            Value::Builtin(Builtin::PakoObject) => match name {
                "inflate" => Ok(Value::Builtin(Builtin::InflateZlib)),
                "inflateRaw" => Ok(Value::Builtin(Builtin::InflateRaw)),
                "ungzip" => Ok(Value::Builtin(Builtin::InflateGzip)),
                _ => Ok(Value::Undefined),
            },
            Value::Builtin(Builtin::ZlibObject) => match name {
                "inflateSync" => Ok(Value::Builtin(Builtin::InflateZlib)),
                "inflateRawSync" => Ok(Value::Builtin(Builtin::InflateRaw)),
                "gunzipSync" => Ok(Value::Builtin(Builtin::InflateGzip)),
                _ => Ok(Value::Undefined),
            },
            // Any builtin function object inherits `Function.prototype.constructor`.
            Value::Builtin(_) if name == "constructor" => Ok(Value::Builtin(Builtin::Function)),
            Value::Bool(_) if name == "constructor" => Ok(Value::Builtin(Builtin::Boolean)),
            Value::Num(_) if name == "constructor" => Ok(Value::Builtin(Builtin::Number)),
            Value::Num(_) if name == "toString" => Ok(Value::Builtin(Builtin::NumberToString)),
            // A boxed number has no indexed own properties, so any numeric
            // key is a real `undefined` rather than a construct to model.
            Value::Num(_) if parse_index(name).is_some() => Ok(Value::Undefined),
            Value::Builtin(builtin) if name == "name" => match builtin_name(builtin) {
                Some(name) => self.intern(name),
                None => Ok(Value::Undefined),
            },
            // A function object without the property has a real `undefined`
            // value; it inherits only the members handled above.
            Value::Builtin(_) => Ok(Value::Undefined),
            Value::Unknown(id) => self
                .unknowns
                .get(id)
                .and_then(|h| h.known_props.get(name))
                .copied()
                .ok_or_else(|| EvalError::unsupported("member read on unknown")),
            Value::Undefined | Value::Null => Err(EvalError::unsupported("member of null")),
            _ => Err(EvalError::unsupported("member read")),
        }
    }

    pub(crate) fn write_to_member(
        &mut self,
        object: Value,
        key: Value,
        value: Value,
    ) -> Result<(), EvalError> {
        let name = self.property_key_name(key)?;
        self.write_named(object, &name, value)
    }

    pub(crate) fn write_named(
        &mut self,
        object: Value,
        name: &str,
        value: Value,
    ) -> Result<(), EvalError> {
        match object {
            Value::Array(id) => {
                if name == "length" {
                    return Err(EvalError::unsupported("array length write"));
                }
                if let Some(index) = parse_index(name) {
                    if index >= MAX_ARRAY {
                        return Err(EvalError::Budget);
                    }
                    self.snapshot_array(id);
                    let Some(values) = self.arrays.get_mut(id) else {
                        return Err(EvalError::unsupported("array"));
                    };
                    if values.len() > MAX_ARRAY {
                        return Err(EvalError::Budget);
                    }
                    while values.len() <= index {
                        values.push(Value::Undefined);
                    }
                    values[index] = value;
                    return Ok(());
                }
                self.snapshot_array_props(id);
                let Some(properties) = self.array_props.get_mut(id) else {
                    return Err(EvalError::unsupported("array"));
                };
                properties.insert(name.to_owned(), value);
                Ok(())
            }
            Value::Object(id) => {
                if self
                    .object_getters
                    .get(id)
                    .is_some_and(|getters| getters.contains_key(name))
                {
                    return Err(EvalError::unsupported("write to accessor property"));
                }
                self.snapshot_object(id);
                if let Some(values) = self.objects.get_mut(id) {
                    values.insert(name.to_owned(), value);
                    Ok(())
                } else {
                    Err(EvalError::unsupported("object"))
                }
            }
            Value::Bytes(id) => {
                if let Some(index) = parse_index(name) {
                    if Self::is_unknown(value) {
                        return Err(EvalError::unsupported("write unknown to bytes"));
                    }
                    let byte = (crate::util::to_int32(self.to_number(value)) & 0xff) as u8;
                    self.snapshot_bytes(id);
                    if let Some(data) = self.bytes.get_mut(id) {
                        if index < data.len() {
                            data[index] = byte;
                        }
                        return Ok(());
                    }
                    return Err(EvalError::unsupported("bytes"));
                }
                Ok(())
            }
            Value::Function(id) => {
                if deobf_cache_enabled() && name.parse::<u32>().is_ok() {
                    tracing::debug!(
                        "deobf: fn {id} cache[{name}] = {value:?} trial={}",
                        self.trial.is_some()
                    );
                }
                self.snapshot_function(id);
                if let Some(function) = self.functions.get_mut(id) {
                    function.props.insert(name.to_owned(), value);
                    Ok(())
                } else {
                    Err(EvalError::unsupported("function"))
                }
            }
            _ => Err(EvalError::unsupported("member write")),
        }
    }

    /// Deletes an own property, mirroring the non-strict `delete` operator.
    ///
    /// The model has no property descriptors, so every own property is
    /// configurable. Array index deletion leaves a hole; the dense `Vec`
    /// representation records it as `undefined` while preserving `length`,
    /// which is what decoders observe (`arr.length`, `arr[i] === undefined`).
    /// A proxy with only a `get` trap forwards deletion to its target, the
    /// OrdinaryDeleteProperty default when no `deleteProperty` trap exists.
    pub(crate) fn delete_named(&mut self, object: Value, name: &str) -> Result<bool, EvalError> {
        match object {
            Value::Array(id) => {
                if name == "length" {
                    return Err(EvalError::unsupported("array length delete"));
                }
                if let Some(index) = parse_index(name) {
                    if self
                        .arrays
                        .get(id)
                        .is_some_and(|values| index < values.len())
                    {
                        self.snapshot_array(id);
                        if let Some(values) = self.arrays.get_mut(id) {
                            values[index] = Value::Undefined;
                        }
                    }
                    return Ok(true);
                }
                self.snapshot_array_props(id);
                if let Some(properties) = self.array_props.get_mut(id) {
                    properties.shift_remove(name);
                }
                Ok(true)
            }
            Value::Object(id) => {
                self.snapshot_object(id);
                if let Some(values) = self.objects.get_mut(id) {
                    values.shift_remove(name);
                }
                if let Some(getters) = self.object_getters.get_mut(id) {
                    getters.shift_remove(name);
                }
                Ok(true)
            }
            Value::Function(id) => {
                self.snapshot_function(id);
                if let Some(function) = self.functions.get_mut(id) {
                    function.props.remove(name);
                }
                Ok(true)
            }
            Value::Proxy(id) => {
                let Some(proxy) = self.proxies.get(id).copied() else {
                    return Err(EvalError::unsupported("unknown proxy"));
                };
                self.delete_named(proxy.target, name)
            }
            Value::Bytes(_)
            | Value::DataView(_)
            | Value::Str(_)
            | Value::Builtin(_)
            | Value::Num(_)
            | Value::BigInt(_)
            | Value::Bool(_) => {
                // Typed-array elements are non-configurable, and primitives
                // have no own properties to remove; both report `true`.
                Ok(true)
            }
            Value::Undefined | Value::Null => Err(EvalError::unsupported("delete of null")),
            Value::Unknown(_) => Err(EvalError::unsupported("delete on unknown")),
        }
    }

    pub(crate) fn eval_call(
        &mut self,
        call: &'a CallExpression<'a>,
        env: usize,
    ) -> Result<Value, EvalError> {
        match &call.callee {
            Expression::StaticMemberExpression(member) => {
                let receiver = self.eval_expression(&member.object, env)?;
                let args = self.eval_arguments(&call.arguments, env)?;
                self.call_method(receiver, member.property.name.as_str(), args)
            }
            Expression::ComputedMemberExpression(member) => {
                let receiver = self.eval_expression(&member.object, env)?;
                let key = self.eval_expression(&member.expression, env)?;
                let name = self.property_key_name(key)?;
                let args = self.eval_arguments(&call.arguments, env)?;
                let result = self.call_method(receiver, &name, args);
                if result.is_err() && deobf_debug_enabled() {
                    tracing::debug!(
                        "deobf: failed method call span={:?} name={name:?} receiver={receiver:?}",
                        call.span
                    );
                }
                result
            }
            callee => {
                let value = self.eval_expression(callee, env)?;
                let args = self.eval_arguments(&call.arguments, env)?;
                self.call_value(value, args)
            }
        }
    }

    pub(crate) fn eval_arguments(
        &mut self,
        arguments: &'a [Argument<'a>],
        env: usize,
    ) -> Result<Vec<Value>, EvalError> {
        let mut values = Vec::with_capacity(arguments.len());
        for argument in arguments {
            if let Some(expression) = argument.as_expression() {
                values.push(self.eval_expression(expression, env)?);
            } else if let Argument::SpreadElement(spread) = argument {
                let value = self.eval_expression(&spread.argument, env)?;
                match value {
                    Value::Array(id) => {
                        values.extend(self.arrays.get(id).cloned().unwrap_or_default());
                    }
                    _ => return Err(EvalError::unsupported("spread of non-array")),
                }
            } else {
                return Err(EvalError::unsupported("argument shape"));
            }
        }
        Ok(values)
    }

    pub fn call_value(&mut self, callee: Value, args: Vec<Value>) -> Result<Value, EvalError> {
        self.call_value_with_this(callee, None, args)
    }

    pub(crate) fn call_value_with_this(
        &mut self,
        callee: Value,
        this_val: Option<Value>,
        args: Vec<Value>,
    ) -> Result<Value, EvalError> {
        match callee {
            Value::Function(id) => {
                if deobf_cache_enabled()
                    && args.len() == 2
                    && matches!(args[0], Value::Num(_))
                    && matches!(args[1], Value::Str(_))
                {
                    tracing::debug!(
                        "deobf: call fn {id} args={args:?} trial={}",
                        self.trial.is_some()
                    );
                }
                let dynamic_source = self
                    .capture_sink
                    .then(|| self.dynamic_fn_sources.get(&id).cloned())
                    .flatten();
                match self.invoke_with_this(id, this_val, args) {
                    Ok(value) => {
                        if let Some(source) = dynamic_source
                            && matches!(value, Value::Undefined)
                            && self.depth == 0
                        {
                            return Err(EvalError::CapturedSource(source));
                        }
                        Ok(value)
                    }
                    Err(EvalError::CapturedSource(source)) => {
                        Err(EvalError::CapturedSource(source))
                    }
                    Err(err @ EvalError::Unsupported(_)) => {
                        if let Some(source) = dynamic_source {
                            Err(EvalError::CapturedSource(source))
                        } else {
                            Err(err)
                        }
                    }
                    Err(other) => Err(other),
                }
            }
            Value::Builtin(builtin) => self.call_builtin(builtin, args),
            Value::Proxy(id) => {
                let Some(proxy) = self.proxies.get(id).copied() else {
                    return Err(EvalError::unsupported("unknown proxy"));
                };
                let Some(trap) = proxy.apply else {
                    return Err(EvalError::unsupported("Proxy without apply trap"));
                };
                let this_arg = this_val.unwrap_or(Value::Undefined);
                let args_array = self.array_of(args)?;
                self.call_value(trap, vec![proxy.target, this_arg, args_array])
            }
            _ => Err(EvalError::unsupported("call of non-function")),
        }
    }

    pub(crate) fn call_method(
        &mut self,
        receiver: Value,
        name: &str,
        args: Vec<Value>,
    ) -> Result<Value, EvalError> {
        // `Function.prototype.apply` and `call` are how decoders reach a
        // builtin with a computed argument list, for example
        // `"x".constructor.fromCharCode.apply(null, bytes)`.
        // Exclude namespace objects with their own `apply` (e.g. Reflect.apply).
        if matches!(name, "apply" | "call")
            && matches!(receiver, Value::Function(_) | Value::Builtin(_))
            && !matches!(receiver, Value::Builtin(Builtin::ReflectObject))
        {
            return self.call_function_method(receiver, name, args);
        }
        match receiver {
            Value::Array(id) => self.array_method(id, name, args),
            Value::Str(id) => self.string_method(id, name, args),
            Value::Bytes(id) => self.bytes_method(id, name, args),
            Value::DataView(id) => self.dataview_method(id, name, args),
            Value::BigInt(n) if name == "toString" => {
                let radix = args
                    .first()
                    .copied()
                    .filter(|v| !matches!(v, Value::Undefined))
                    .map(|v| crate::util::to_int32(self.to_number(v)))
                    .unwrap_or(10);
                if radix == 16 {
                    self.intern(&format!("{n:x}"))
                } else if radix == 10 {
                    self.intern(&n.to_string())
                } else {
                    Err(EvalError::unsupported("BigInt.toString radix"))
                }
            }
            Value::Num(value) => self.number_method(value, name, args),
            Value::Bool(value) if name == "toString" => self.intern(&value.to_string()),
            Value::Object(id) => {
                if let Some(inner) = self
                    .objects
                    .get(id)
                    .and_then(|m| m.get("__promise_value__"))
                    .copied()
                {
                    match name {
                        "then" => {
                            if let Some(on_fulfilled) = args.first().copied()
                                && matches!(on_fulfilled, Value::Function(_) | Value::Builtin(_))
                            {
                                let next = self.call_value(on_fulfilled, vec![inner])?;
                                if let Value::Object(next_id) = next
                                    && self
                                        .objects
                                        .get(next_id)
                                        .is_some_and(|m| m.contains_key("__promise_value__"))
                                {
                                    return Ok(next);
                                }
                                return Ok(self.make_resolved_promise(next));
                            }
                            return Ok(Value::Object(id));
                        }
                        "catch" => return Ok(Value::Object(id)),
                        _ => {}
                    }
                }
                if name == "hasOwnProperty" {
                    let key = args
                        .first()
                        .copied()
                        .map(|value| self.property_key_name(value))
                        .transpose()?
                        .unwrap_or_default();
                    return Ok(Value::Bool(
                        self.objects
                            .get(id)
                            .is_some_and(|values| values.contains_key(&key)),
                    ));
                }
                if name == "toString"
                    && let Some((pattern, flags)) = self.regexp_parts(id)
                {
                    let p = if pattern.is_empty() { "(?:)" } else { &pattern };
                    return self.intern(&format!("/{p}/{flags}"));
                }
                if name == "test"
                    && let Some((pattern, flags)) = self.regexp_parts(id)
                {
                    let text = self.to_string(args.first().copied().unwrap_or(Value::Undefined))?;
                    let re = build_js_regex(&pattern, &flags)?;
                    return Ok(Value::Bool(re.is_match(&text)));
                }
                if name == "decode"
                    && let Some(Value::Str(enc_id)) = self
                        .objects
                        .get(id)
                        .and_then(|m| m.get("__text_decoder__"))
                        .copied()
                {
                    let encoding = self.strings.get(enc_id).cloned().unwrap_or_default();
                    let raw: Vec<u8> = match args.first().copied() {
                        Some(Value::Bytes(bid)) => self.bytes.get(bid).cloned().unwrap_or_default(),
                        Some(Value::Array(aid)) => {
                            let vals = self.arrays.get(aid).cloned().unwrap_or_default();
                            vals.into_iter()
                                .map(|v| (crate::util::to_int32(self.to_number(v)) & 0xff) as u8)
                                .collect()
                        }
                        None | Some(Value::Undefined) => Vec::new(),
                        _ => return Err(EvalError::unsupported("TextDecoder.decode input")),
                    };
                    let decoded = if encoding == "latin1" || encoding == "iso-8859-1" {
                        raw.into_iter().map(char::from).collect()
                    } else {
                        String::from_utf8_lossy(&raw).into_owned()
                    };
                    return self.intern(&decoded);
                }
                if name == "encode"
                    && self
                        .objects
                        .get(id)
                        .and_then(|m| m.get("__text_encoder__"))
                        .is_some()
                {
                    let text = self.to_string(args.first().copied().unwrap_or(Value::Undefined))?;
                    return self.bytes_of(text.into_bytes());
                }
                match self
                    .objects
                    .get(id)
                    .and_then(|values| values.get(name))
                    .copied()
                {
                    Some(value @ (Value::Function(_) | Value::Builtin(_))) => {
                        self.call_value_with_this(value, Some(Value::Object(id)), args)
                    }
                    _ => Err(EvalError::unsupported("object method")),
                }
            }
            Value::Builtin(Builtin::Uint8Array) if name == "from" => {
                self.call_builtin(Builtin::Uint8ArrayFrom, args)
            }
            Value::Builtin(Builtin::ArrayObject) if name == "from" => {
                self.call_builtin(Builtin::ArrayFrom, args)
            }
            Value::Builtin(Builtin::BufferObject) if name == "from" => {
                self.call_builtin(Builtin::BufferFrom, args)
            }
            Value::Builtin(Builtin::CryptoSubtleObject) => match name {
                "importKey" => self.call_builtin(Builtin::CryptoSubtleImportKey, args),
                "decrypt" => self.call_builtin(Builtin::CryptoSubtleDecrypt, args),
                "digest" => self.call_builtin(Builtin::CryptoSubtleDigest, args),
                _ => Err(EvalError::unsupported("crypto.subtle method")),
            },
            Value::Builtin(Builtin::PakoObject) => match name {
                "inflate" => self.call_builtin(Builtin::InflateZlib, args),
                "inflateRaw" => self.call_builtin(Builtin::InflateRaw, args),
                "ungzip" => self.call_builtin(Builtin::InflateGzip, args),
                _ => Err(EvalError::unsupported("pako method")),
            },
            Value::Builtin(Builtin::ZlibObject) => match name {
                "inflateSync" => self.call_builtin(Builtin::InflateZlib, args),
                "inflateRawSync" => self.call_builtin(Builtin::InflateRaw, args),
                "gunzipSync" => self.call_builtin(Builtin::InflateGzip, args),
                _ => Err(EvalError::unsupported("zlib method")),
            },
            Value::Builtin(Builtin::MathObject) => {
                let builtin =
                    math_builtin(name).ok_or_else(|| EvalError::unsupported("Math method"))?;
                self.call_builtin(builtin, args)
            }
            Value::Builtin(Builtin::ArrayObject) if name == "isArray" => {
                Ok(Value::Bool(matches!(args.first(), Some(Value::Array(_)))))
            }
            Value::Builtin(Builtin::ObjectObject) if name == "keys" => {
                self.call_builtin(Builtin::ObjectKeys, args)
            }
            Value::Builtin(Builtin::String) if name == "fromCharCode" => {
                self.call_builtin(Builtin::StringFromCharCode, args)
            }
            _ => {
                let value = self.read_named(receiver, name)?;
                self.call_value(value, args)
            }
        }
    }
    // -- functions ---------------------------------------------------------

    pub(crate) fn make_function(
        &mut self,
        function: &'a Function<'a>,
        env: usize,
    ) -> Result<Value, EvalError> {
        let body = function
            .body
            .as_deref()
            .ok_or_else(|| EvalError::unsupported("function without a body"))?;
        let (params, rest) = self.params(&function.params)?;
        // Every ordinary function owns a fresh `prototype` object. Prototype
        // assignments are part of the debug-protection class template, and
        // modelling the object keeps those statements evaluable even though
        // nothing constructs the class.
        let prototype = self.object_of(IndexMap::new()); //low-k
        let mut props = BTreeMap::new();
        props.insert("prototype".to_owned(), prototype);
        self.functions.push(FunctionDef {
            params,
            rest,
            body: Body::Block(body),
            env,
            is_async: function.r#async,
            is_generator: function.generator,
            props,
        });
        Ok(Value::Function(self.functions.len() - 1))
    }

    pub(crate) fn make_arrow(
        &mut self,
        arrow: &'a ArrowFunctionExpression<'a>,
        env: usize,
    ) -> Result<Value, EvalError> {
        let (params, rest) = self.params(&arrow.params)?;
        let body = match &arrow.body {
            ArrowFunctionBody::FunctionBody(body) => Body::Block(body),
            other => Body::Expression(
                other
                    .as_expression()
                    .ok_or_else(|| EvalError::unsupported("arrow body"))?,
            ),
        };
        self.functions.push(FunctionDef {
            params,
            rest,
            body,
            env,
            is_async: arrow.r#async,
            is_generator: false,
            props: BTreeMap::new(),
        });
        Ok(Value::Function(self.functions.len() - 1))
    }

    pub(crate) fn params(
        &self,
        params: &'a FormalParameters<'a>,
    ) -> Result<(Vec<Param<'a>>, Option<String>), EvalError> {
        let mut out = Vec::with_capacity(params.items.len());
        for param in &params.items {
            let BindingPattern::BindingIdentifier(identifier) = &param.pattern else {
                return Err(EvalError::unsupported("destructured parameter"));
            };
            out.push(Param {
                name: identifier.name.as_str().to_owned(),
                default: param.initializer.as_deref(),
            });
        }
        let rest = match &params.rest {
            Some(rest) => match &rest.rest.argument {
                BindingPattern::BindingIdentifier(identifier) => {
                    Some(identifier.name.as_str().to_owned())
                }
                _ => return Err(EvalError::unsupported("destructured rest parameter")),
            },
            None => None,
        };
        Ok((out, rest))
    }

    pub(crate) fn invoke_with_this(
        &mut self,
        function: usize,
        this_val: Option<Value>,
        args: Vec<Value>,
    ) -> Result<Value, EvalError> {
        if self.depth >= MAX_DEPTH {
            return Err(EvalError::Depth);
        }
        let Some(def) = self.functions.get(function).cloned() else {
            return Err(EvalError::unsupported("missing function"));
        };
        self.depth += 1;
        let result = (|| {
            let env = self.push_function_scope(Some(def.env));
            if let Some(this_arg) = this_val {
                self.define(env, "this", this_arg);
            }
            for (index, param) in def.params.iter().enumerate() {
                let mut value = args.get(index).copied().unwrap_or(Value::Undefined);
                if value == Value::Undefined
                    && let Some(default) = param.default
                {
                    value = self.eval_expression(default, env)?;
                }
                self.define(env, &param.name, value);
            }
            if let Some(rest) = &def.rest {
                let remaining = args.get(def.params.len()..).unwrap_or(&[]).to_vec();
                let rest_value = self.array_of(remaining)?;
                self.define(env, rest, rest_value);
            }
            let arguments = self.array_of(args.clone())?;
            self.define(env, "arguments", arguments);
            let result = match def.body {
                Body::Expression(expression) => self.eval_expression(expression, env),
                Body::Block(body) => {
                    self.hoist_function_vars(&body.statements, env);
                    let flow = self.exec_statements(&body.statements, env)?;
                    match flow {
                        Flow::Return(value) => Ok(value),
                        _ => Ok(Value::Undefined),
                    }
                }
            }?;
            if def.is_async {
                if let Value::Object(pid) = result
                    && self
                        .objects
                        .get(pid)
                        .is_some_and(|m| m.contains_key("__promise_value__"))
                {
                    Ok(result)
                } else {
                    Ok(self.make_resolved_promise(result))
                }
            } else {
                Ok(result)
            }
        })();
        self.depth -= 1;
        result
    }
}

fn deobf_cache_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("DEOBF_CACHE").is_some())
}

fn deobf_debug_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("DEOBF_DEBUG").is_some())
}

/// Standard `Array.prototype` methods, as static names.
///
/// `join` and `reverse` have dedicated callable builtins; the rest are only
/// needed as function objects so `.constructor` and `toString` work.
fn array_method(name: &str) -> Option<&'static str> {
    Some(match name {
        "at" => "at",
        "concat" => "concat",
        "copyWithin" => "copyWithin",
        "entries" => "entries",
        "every" => "every",
        "fill" => "fill",
        "filter" => "filter",
        "find" => "find",
        "findIndex" => "findIndex",
        "findLast" => "findLast",
        "findLastIndex" => "findLastIndex",
        "flat" => "flat",
        "flatMap" => "flatMap",
        "forEach" => "forEach",
        "includes" => "includes",
        "indexOf" => "indexOf",
        "keys" => "keys",
        "lastIndexOf" => "lastIndexOf",
        "map" => "map",
        "pop" => "pop",
        "push" => "push",
        "reduce" => "reduce",
        "reduceRight" => "reduceRight",
        "shift" => "shift",
        "slice" => "slice",
        "some" => "some",
        "sort" => "sort",
        "splice" => "splice",
        "toReversed" => "toReversed",
        "toSorted" => "toSorted",
        "toSpliced" => "toSpliced",
        "toString" => "toString",
        "unshift" => "unshift",
        "values" => "values",
        "with" => "with",
        _ => return None,
    })
}

fn is_unmodeled_array_proto_prop(name: &str) -> bool {
    array_method(name).is_some() || matches!(name, "valueOf" | "hasOwnProperty" | "constructor")
}
