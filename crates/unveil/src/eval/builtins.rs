use super::*;

use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_span::SourceType;

/// Largest source string `Function`/`eval` will parse.
const MAX_DYNAMIC_SOURCE: usize = 1 << 20;
/// Total dynamic-source bytes one machine may parse. The module arena owns
/// those ASTs when the pipeline supplies one, so this is a memory bound rather
/// than the old 64-source count cap.
pub(super) const MAX_DYNAMIC_TOTAL: usize = 8 << 20;

/// A dynamic `Function`/`eval` source parsed into the machine's arena.
struct DynamicParsed<'a> {
    program: &'a Program<'a>,
    fatal_error: bool,
}

/// Canonical ECMAScript array-index check for property ordering.
///
/// A key is an array index only when it is the canonical decimal spelling of an
/// integer in `0..=2^32-2`; `"01"`, `"-1"`, and `"4294967295"` are strings.
pub(crate) fn canonical_array_index(key: &str) -> Option<u32> {
    //low-k
    if key.is_empty() || key.len() > 10 || (key.len() > 1 && key.starts_with('0')) {
        return None;
    }
    if !key.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let index: u32 = key.parse().ok()?;
    (index != u32::MAX).then_some(index)
}

/// ECMA-262 `OrdinaryOwnPropertyKeys`: integer indices ascending, then string
/// keys in insertion order (excluding internal `@@` symbol sentinels).
pub(crate) fn ordered_object_keys(values: &IndexMap<String, Value>) -> Vec<String> {
    //low-k
    let mut indices = Vec::new();
    let mut strings = Vec::new();
    for key in values.keys() {
        if key.starts_with("@@") {
            continue;
        }
        match canonical_array_index(key) {
            Some(index) => indices.push((index, key.clone())),
            None => strings.push(key.clone()),
        }
    }
    indices.sort_unstable_by_key(|(index, _)| *index);
    indices
        .into_iter()
        .map(|(_, key)| key)
        .chain(strings)
        .collect()
}

/// Array own keys: dense element indices, then extra string properties.
fn ordered_array_keys(machine: &Machine<'_>, id: usize) -> Vec<String> {
    //low-k
    let len = machine.arrays.get(id).map_or(0, Vec::len);
    let mut keys: Vec<String> = (0..len).map(|index| index.to_string()).collect();
    if let Some(extra) = machine.array_props.get(id) {
        for key in ordered_object_keys(extra) {
            if canonical_array_index(&key).is_none() {
                keys.push(key);
            }
        }
    }
    keys
}

impl<'a> Machine<'a> {
    pub(crate) fn call_builtin(
        &mut self,
        builtin: Builtin,
        args: Vec<Value>,
    ) -> Result<Value, EvalError> {
        if args.iter().any(|v| Self::is_unknown(*v)) {
            return Err(EvalError::unsupported("builtin call with unknown argument"));
        }
        let arg = |index: usize| args.get(index).copied().unwrap_or(Value::Undefined);
        match builtin {
            Builtin::ParseInt => {
                let text = self.to_string(arg(0))?;
                let radix = if args.len() > 1 {
                    self.to_number(arg(1))
                } else {
                    0.0
                };
                Ok(Value::Num(parse_int(&text, radix)))
            }
            Builtin::ParseFloat => {
                let text = self.to_string(arg(0))?;
                Ok(Value::Num(parse_float(&text)))
            }
            Builtin::IsNaN => Ok(Value::Bool(self.to_number(arg(0)).is_nan())),
            Builtin::IsFinite => Ok(Value::Bool(self.to_number(arg(0)).is_finite())),
            Builtin::Number => Ok(Value::Num(self.to_number(arg(0)))),
            Builtin::String => {
                let text = self.to_string(arg(0))?;
                self.intern(&text)
            }
            Builtin::Boolean => Ok(Value::Bool(self.try_truthy(arg(0))?)),
            Builtin::AtoB => {
                let text = self.to_string(arg(0))?;
                match base64_decode_bytes(&text) {
                    Some(bytes) => {
                        let text: String = bytes.into_iter().map(char::from).collect();
                        self.intern(&text)
                    }
                    None => Err(EvalError::unsupported("atob input")),
                }
            }
            Builtin::BtoA => {
                let text = self.to_string(arg(0))?;
                let bytes: Option<Vec<u8>> = text
                    .chars()
                    .map(|ch| u8::try_from(u32::from(ch)).ok())
                    .collect();
                match bytes.and_then(|bytes| base64_encode(&bytes)) {
                    Some(text) => self.intern(&text),
                    None => Err(EvalError::unsupported("btoa input")),
                }
            }
            Builtin::DecodeUri => {
                let text = self.to_string(arg(0))?;
                match percent_decode(&text) {
                    Some(decoded) => self.intern(&decoded),
                    // `decodeURIComponent` throws a `URIError` on malformed
                    // input. Rotation loops use that throw to advance to the
                    // next offset, so it must stay catchable.
                    None => {
                        let name = self.intern("URIError")?;
                        let message = self.intern("URI malformed")?;
                        let mut error = IndexMap::new(); //low-k
                        error.insert("name".to_owned(), name);
                        error.insert("message".to_owned(), message);
                        Err(EvalError::Thrown(self.object_of(error)))
                    }
                }
            }
            Builtin::EncodeUri => {
                let text = self.to_string(arg(0))?;
                self.intern(&percent_encode(&text))
            }
            Builtin::Unescape => {
                let text = self.to_string(arg(0))?;
                self.intern(&unescape(&text))
            }
            Builtin::Escape => {
                let text = self.to_string(arg(0))?;
                self.intern(&escape(&text))
            }
            Builtin::StringFromCharCode => {
                if args.len() == 1 {
                    let code = (self.to_number(args[0]) as i64 & 0xffff) as u16;
                    if code < 128 {
                        return Ok(self.intern_ascii_byte(code as u8));
                    }
                    return self.intern(&String::from_utf16_lossy(&[code]));
                }
                let mut units = Vec::with_capacity(args.len());
                for value in args {
                    units.push((self.to_number(value) as i64 & 0xffff) as u16);
                }
                self.intern(&String::from_utf16_lossy(&units))
            }
            Builtin::StringFromCodePoint => {
                let mut text = String::new();
                for value in args {
                    let code = self.to_number(value) as i64;
                    if (0..=0x10ffff).contains(&code)
                        && let Some(ch) = char::from_u32(code as u32)
                    {
                        text.push(ch);
                    }
                }
                self.intern(&text)
            }
            Builtin::StringSplit => {
                let text = self.to_string(arg(0))?;
                let parts: Vec<Value> = if args.len() > 1 {
                    let separator = self.to_string(arg(1))?;
                    if separator.is_empty() {
                        text.chars()
                            .map(|ch| {
                                self.strings.push(ch.to_string());
                                Value::Str(self.strings.len() - 1)
                            })
                            .collect()
                    } else {
                        text.split(&separator)
                            .map(|part| {
                                self.strings.push(part.to_owned());
                                Value::Str(self.strings.len() - 1)
                            })
                            .collect()
                    }
                } else {
                    vec![self.intern(&text)?]
                };
                self.array_of(parts)
            }
            Builtin::ArrayReverse => {
                let values = match arg(0) {
                    Value::Array(id) => self.arrays.get(id).cloned().unwrap_or_default(),
                    _ => return Err(EvalError::unsupported("Array.reverse")),
                };
                let mut values = values;
                values.reverse();
                self.array_of(values)
            }
            Builtin::ArrayJoin => {
                let values = match arg(0) {
                    Value::Array(id) => self.arrays.get(id).cloned().unwrap_or_default(),
                    _ => return Err(EvalError::unsupported("Array.join")),
                };
                let separator = if args.len() > 1 {
                    self.to_string(arg(1))?
                } else {
                    ",".to_owned()
                };
                let mut parts = Vec::with_capacity(values.len());
                for value in values {
                    match value {
                        Value::Undefined | Value::Null => parts.push(String::new()),
                        // Nested arrays and objects recurse through the same
                        // `toString` rule as `+`.
                        other => parts.push(self.to_string(other)?),
                    }
                }
                self.intern(&parts.join(&separator))
            }
            Builtin::ArrayIsArray => Ok(Value::Bool(matches!(arg(0), Value::Array(_)))),
            Builtin::JsonObject => Err(EvalError::unsupported("JSON object")),
            Builtin::ObjectKeys => {
                let values = match arg(0) {
                    Value::Object(id) => self
                        .objects
                        .get(id)
                        .map(ordered_object_keys) //low-k
                        .unwrap_or_default(),
                    Value::Array(id) => ordered_array_keys(self, id), //low-k
                    _ => return Err(EvalError::unsupported("Object.keys")),
                };
                let mut out = Vec::with_capacity(values.len());
                for value in values {
                    out.push(self.intern(&value)?);
                }
                self.array_of(out)
            }
            Builtin::ObjectValues => {
                let values = match arg(0) {
                    Value::Object(id) => {
                        let keys = self
                            .objects
                            .get(id)
                            .map(ordered_object_keys) //low-k
                            .unwrap_or_default();
                        let mut values = Vec::with_capacity(keys.len());
                        for key in keys {
                            values.push(self.read_named(Value::Object(id), &key)?);
                        }
                        values
                    }
                    Value::Array(id) => ordered_array_keys(self, id) //low-k
                        .into_iter()
                        .map(|key| match canonical_array_index(&key) {
                            Some(index) => self
                                .arrays
                                .get(id)
                                .and_then(|values| values.get(index as usize))
                                .copied()
                                .unwrap_or(Value::Undefined),
                            None => self
                                .array_props
                                .get(id)
                                .and_then(|properties| properties.get(&key))
                                .copied()
                                .unwrap_or(Value::Undefined),
                        })
                        .collect(),
                    _ => return Err(EvalError::unsupported("Object.values")),
                };
                self.array_of(values)
            }
            Builtin::ObjectEntries => {
                let pairs: Vec<(String, Value)> = match arg(0) {
                    Value::Object(id) => {
                        let keys = self
                            .objects
                            .get(id)
                            .map(ordered_object_keys) //low-k
                            .unwrap_or_default();
                        let mut pairs = Vec::with_capacity(keys.len());
                        for key in keys {
                            let value = self.read_named(Value::Object(id), &key)?;
                            pairs.push((key, value));
                        }
                        pairs
                    }
                    Value::Array(id) => ordered_array_keys(self, id) //low-k
                        .into_iter()
                        .map(|key| {
                            let value = match canonical_array_index(&key) {
                                Some(index) => self
                                    .arrays
                                    .get(id)
                                    .and_then(|values| values.get(index as usize))
                                    .copied()
                                    .unwrap_or(Value::Undefined),
                                None => self
                                    .array_props
                                    .get(id)
                                    .and_then(|properties| properties.get(&key))
                                    .copied()
                                    .unwrap_or(Value::Undefined),
                            };
                            (key, value)
                        })
                        .collect(),
                    _ => return Err(EvalError::unsupported("Object.entries")),
                };
                let mut out = Vec::with_capacity(pairs.len());
                for (key, value) in pairs {
                    let key_val = self.intern(&key)?;
                    out.push(self.array_of(vec![key_val, value])?);
                }
                self.array_of(out)
            }
            Builtin::ObjectDefineProperty => {
                let Value::Object(obj_id) = arg(0) else {
                    return Err(EvalError::unsupported("Object.defineProperty target"));
                };
                let key = self.property_key_name(arg(1))?;
                let Value::Object(desc_id) = arg(2) else {
                    return Err(EvalError::unsupported("Object.defineProperty descriptor"));
                };
                let desc = self.objects.get(desc_id).cloned().unwrap_or_default();
                if let Some(getter) = desc.get("get").copied() {
                    if !matches!(getter, Value::Function(_) | Value::Builtin(_)) {
                        return Err(EvalError::unsupported(
                            "Object.defineProperty getter is not callable",
                        ));
                    }
                    self.snapshot_object(obj_id);
                    if let Some(obj) = self.objects.get_mut(obj_id) {
                        obj.insert(key.clone(), Value::Undefined);
                    }
                    if let Some(getters) = self.object_getters.get_mut(obj_id) {
                        getters.insert(key, getter);
                    }
                    return Ok(arg(0));
                }
                if let Some(value) = desc.get("value").copied() {
                    self.snapshot_object(obj_id);
                    if let Some(obj) = self.objects.get_mut(obj_id) {
                        obj.insert(key.clone(), value);
                    }
                    if let Some(getters) = self.object_getters.get_mut(obj_id) {
                        getters.shift_remove(&key);
                    }
                    return Ok(arg(0));
                }
                Err(EvalError::unsupported("Object.defineProperty descriptor"))
            }
            Builtin::ObjectGetOwnPropertyDescriptor => {
                let key = self.property_key_name(arg(1))?;
                self.own_property_descriptor(arg(0), &key)
            }
            Builtin::ObjectGetPrototypeOf => match arg(0) {
                Value::Function(id) => {
                    let Some(f) = self.functions.get(id) else {
                        return Err(EvalError::unsupported("unknown function"));
                    };
                    let ctor = match (f.is_async, f.is_generator) {
                        (true, true) => Builtin::AsyncGeneratorFunction,
                        (true, false) => Builtin::AsyncFunction,
                        (false, true) => Builtin::GeneratorFunction,
                        (false, false) => Builtin::Function,
                    };
                    let mut proto = IndexMap::new();
                    proto.insert("__fn_proto_ctor__".to_owned(), Value::Builtin(ctor));
                    Ok(self.object_of(proto))
                }
                Value::Array(_) => Ok(Value::Builtin(Builtin::ArrayPrototype)),
                Value::Num(_) => Ok(Value::Builtin(Builtin::NumberPrototype)),
                Value::Bool(_) => Ok(Value::Builtin(Builtin::BooleanPrototype)),
                _ => Err(EvalError::unsupported("Object.getPrototypeOf")),
            },
            Builtin::ReflectGet => {
                let key = self.property_key_name(arg(1))?;
                self.read_named(arg(0), &key)
            }
            Builtin::ReflectSet => {
                let key = self.property_key_name(arg(1))?;
                self.write_named(arg(0), &key, arg(2))?;
                Ok(Value::Bool(true))
            }
            Builtin::ReflectHas => {
                let key = self.property_key_name(arg(1))?;
                if let Value::Proxy(id) = arg(0) {
                    let Some(proxy) = self.proxies.get(id).copied() else {
                        return Err(EvalError::unsupported("unknown proxy"));
                    };
                    if let Some(trap) = proxy.has {
                        let key_val = self.intern(&key)?;
                        let result = self.call_value(trap, vec![proxy.target, key_val])?;
                        return self.try_truthy(result).map(Value::Bool);
                    }
                    return self.call_builtin(Builtin::ReflectHas, vec![proxy.target, arg(1)]);
                }
                let has = match arg(0) {
                    Value::Object(id) => self.objects.get(id).is_some_and(|m| m.contains_key(&key)),
                    Value::Array(id) => {
                        if key == "length" {
                            true
                        } else if let Some(index) = canonical_array_index(&key) {
                            self.arrays
                                .get(id)
                                .is_some_and(|v| (index as usize) < v.len())
                        } else {
                            self.array_props
                                .get(id)
                                .is_some_and(|m| m.contains_key(&key))
                        }
                    }
                    _ => return Err(EvalError::unsupported("Reflect.has")),
                };
                Ok(Value::Bool(has))
            }
            Builtin::ReflectDeleteProperty => {
                let key = self.property_key_name(arg(1))?;
                match arg(0) {
                    Value::Object(id) => {
                        self.snapshot_object(id);
                        if let Some(obj) = self.objects.get_mut(id) {
                            obj.shift_remove(&key);
                        }
                        if let Some(getters) = self.object_getters.get_mut(id) {
                            getters.shift_remove(&key);
                        }
                        Ok(Value::Bool(true))
                    }
                    Value::Array(id) => {
                        self.snapshot_array(id);
                        if key == "length" {
                            return Ok(Value::Bool(false));
                        }
                        if let Some(index) = canonical_array_index(&key) {
                            if let Some(arr) = self.arrays.get_mut(id)
                                && (index as usize) < arr.len()
                            {
                                arr[index as usize] = Value::Undefined;
                            }
                        } else if let Some(props) = self.array_props.get_mut(id) {
                            props.shift_remove(&key);
                        }
                        Ok(Value::Bool(true))
                    }
                    _ => Err(EvalError::unsupported("Reflect.deleteProperty")),
                }
            }
            Builtin::ReflectOwnKeys => {
                if let Value::Proxy(id) = arg(0) {
                    let Some(proxy) = self.proxies.get(id).copied() else {
                        return Err(EvalError::unsupported("unknown proxy"));
                    };
                    if let Some(trap) = proxy.own_keys {
                        let result = self.call_value(trap, vec![proxy.target])?;
                        return match result {
                            Value::Array(_) => Ok(result),
                            _ => Err(EvalError::unsupported("Proxy ownKeys result")),
                        };
                    }
                    return self.call_builtin(Builtin::ReflectOwnKeys, vec![proxy.target]);
                }
                let values = match arg(0) {
                    Value::Object(id) => self
                        .objects
                        .get(id)
                        .map(ordered_object_keys)
                        .unwrap_or_default(),
                    Value::Array(id) => ordered_array_keys(self, id),
                    _ => return Err(EvalError::unsupported("Reflect.ownKeys")),
                };
                let mut out = Vec::with_capacity(values.len());
                for key in values {
                    out.push(self.intern(&key)?);
                }
                self.array_of(out)
            }
            Builtin::ReflectApply => {
                let target = arg(0);
                let args_list = match arg(2) {
                    Value::Array(id) => self.arrays.get(id).cloned().unwrap_or_default(),
                    _ => return Err(EvalError::unsupported("Reflect.apply args")),
                };
                self.call_value(target, args_list)
            }
            Builtin::ReflectDefineProperty => {
                let Value::Object(obj_id) = arg(0) else {
                    return Ok(Value::Bool(false));
                };
                let key = self.property_key_name(arg(1))?;
                let Value::Object(desc_id) = arg(2) else {
                    return Ok(Value::Bool(false));
                };
                let desc = self.objects.get(desc_id).cloned().unwrap_or_default();
                if let Some(getter) = desc.get("get").copied() {
                    if !matches!(getter, Value::Function(_) | Value::Builtin(_)) {
                        return Ok(Value::Bool(false));
                    }
                    self.snapshot_object(obj_id);
                    if let Some(obj) = self.objects.get_mut(obj_id) {
                        obj.insert(key.clone(), Value::Undefined);
                    }
                    if let Some(getters) = self.object_getters.get_mut(obj_id) {
                        getters.insert(key, getter);
                    }
                    return Ok(Value::Bool(true));
                }
                if let Some(value) = desc.get("value").copied() {
                    self.snapshot_object(obj_id);
                    if let Some(obj) = self.objects.get_mut(obj_id) {
                        obj.insert(key.clone(), value);
                    }
                    if let Some(getters) = self.object_getters.get_mut(obj_id) {
                        getters.shift_remove(&key);
                    }
                    return Ok(Value::Bool(true));
                }
                Ok(Value::Bool(false))
            }
            Builtin::ReflectGetOwnPropertyDescriptor => {
                let key = self.property_key_name(arg(1))?;
                match self.own_property_descriptor(arg(0), &key) {
                    Ok(value) => Ok(value),
                    Err(EvalError::Unsupported(_)) => Ok(Value::Undefined),
                    Err(other) => Err(other),
                }
            }
            Builtin::ObjectAssign => {
                let target = arg(0);
                let Value::Object(target_id) = target else {
                    return Err(EvalError::unsupported("Object.assign target"));
                };
                for source in args.iter().copied().skip(1) {
                    match source {
                        Value::Object(id) => {
                            let keys = self
                                .objects
                                .get(id)
                                .map(ordered_object_keys)
                                .unwrap_or_default();
                            for key in keys {
                                if self
                                    .object_getters
                                    .get(target_id)
                                    .is_some_and(|getters| getters.contains_key(&key))
                                {
                                    return Err(EvalError::unsupported(
                                        "Object.assign accessor target",
                                    ));
                                }
                                let value = self.read_named(Value::Object(id), &key)?;
                                self.snapshot_object(target_id);
                                if let Some(obj) = self.objects.get_mut(target_id) {
                                    obj.insert(key, value);
                                }
                            }
                        }
                        Value::Array(id) => {
                            let keys = ordered_array_keys(self, id);
                            for key in keys {
                                let value = if key == "length" {
                                    continue;
                                } else if let Some(index) = canonical_array_index(&key) {
                                    self.arrays
                                        .get(id)
                                        .and_then(|v| v.get(index as usize))
                                        .copied()
                                        .unwrap_or(Value::Undefined)
                                } else {
                                    self.array_props
                                        .get(id)
                                        .and_then(|m| m.get(&key))
                                        .copied()
                                        .unwrap_or(Value::Undefined)
                                };
                                self.snapshot_object(target_id);
                                if let Some(obj) = self.objects.get_mut(target_id) {
                                    obj.insert(key, value);
                                }
                            }
                        }
                        Value::Undefined | Value::Null => {}
                        _ => {}
                    }
                }
                Ok(target)
            }
            Builtin::JsonParse => {
                let text = self.to_string(arg(0))?;
                let parsed: serde_json::Value = serde_json::from_str(&text)
                    .map_err(|_| EvalError::unsupported("JSON parse"))?;
                self.json_to_value(parsed)
            }
            Builtin::JsonStringify => {
                let value = arg(0);
                if matches!(
                    value,
                    Value::Undefined | Value::Function(_) | Value::Builtin(_)
                ) {
                    return Ok(Value::Undefined);
                }
                let json = self.value_to_json(value)?;
                let text = serde_json::to_string(&json)
                    .map_err(|_| EvalError::unsupported("JSON stringify"))?;
                self.intern(&text)
            }
            Builtin::RegExpCreate => {
                let pattern = self.to_string(arg(0))?;
                let flags = if args.len() > 1 {
                    self.to_string(arg(1))?
                } else {
                    String::new()
                };
                let mut values = IndexMap::new(); //low-k
                values.insert("__regexp_pattern__".to_owned(), self.intern(&pattern)?);
                values.insert("__regexp_flags__".to_owned(), self.intern(&flags)?);
                Ok(self.object_of(values))
            }
            Builtin::BigInt => {
                let val = arg(0);
                let res = match val {
                    Value::BigInt(n) => n,
                    Value::Bool(b) => i128::from(u8::from(b)),
                    Value::Num(n) if n.is_finite() && n.fract() == 0.0 => n as i128,
                    Value::Str(id) => {
                        let text = self.strings.get(id).cloned().unwrap_or_default();
                        crate::eval::expr::parse_bigint_literal(&text)
                            .ok_or_else(|| EvalError::unsupported("BigInt parse"))?
                    }
                    _ => return Err(EvalError::unsupported("BigInt conversion")),
                };
                Ok(Value::BigInt(res))
            }
            Builtin::ArrayBuffer => {
                let len = match args.first().copied() {
                    None | Some(Value::Undefined) => 0usize,
                    Some(v) => {
                        let n = self.to_number(v);
                        if !n.is_finite() || n < 0.0 {
                            return Err(EvalError::unsupported("ArrayBuffer length"));
                        }
                        n.trunc() as usize
                    }
                };
                if len > MAX_ARRAY {
                    return Err(EvalError::Budget);
                }
                self.bytes_of(vec![0u8; len])
            }
            Builtin::DataView => {
                let Value::Bytes(bytes_id) = arg(0) else {
                    return Err(EvalError::unsupported("DataView requires ArrayBuffer"));
                };
                let buf_len = self
                    .bytes
                    .get(bytes_id)
                    .map(Vec::len)
                    .ok_or_else(|| EvalError::unsupported("unknown ArrayBuffer"))?;
                let byte_offset = match args.get(1).copied() {
                    None | Some(Value::Undefined) => 0usize,
                    Some(v) => {
                        let n = self.to_number(v);
                        if !n.is_finite() || n < 0.0 {
                            return Err(EvalError::unsupported("DataView offset"));
                        }
                        n.trunc() as usize
                    }
                };
                if byte_offset > buf_len {
                    return Err(EvalError::unsupported("DataView offset out of bounds"));
                }
                let byte_length = match args.get(2).copied() {
                    None | Some(Value::Undefined) => buf_len - byte_offset,
                    Some(v) => {
                        let n = self.to_number(v);
                        if !n.is_finite() || n < 0.0 {
                            return Err(EvalError::unsupported("DataView length"));
                        }
                        n.trunc() as usize
                    }
                };
                if byte_offset.saturating_add(byte_length) > buf_len {
                    return Err(EvalError::unsupported("DataView bounds overflow"));
                }
                let id = self.dataviews.len();
                self.dataviews.push(crate::eval::DataViewData {
                    bytes_id,
                    byte_offset,
                    byte_length,
                });
                Ok(Value::DataView(id))
            }
            Builtin::Uint8Array => {
                let data = match args.first().copied() {
                    None | Some(Value::Undefined) => Vec::new(),
                    Some(Value::Num(n)) => {
                        let len = if n.is_finite() && n > 0.0 {
                            n.trunc() as usize
                        } else {
                            0
                        };
                        if len > MAX_ARRAY {
                            return Err(EvalError::Budget);
                        }
                        vec![0u8; len]
                    }
                    Some(Value::Array(id)) => {
                        let values = self.arrays.get(id).cloned().unwrap_or_default();
                        let mut out = Vec::with_capacity(values.len());
                        for v in values {
                            out.push((crate::util::to_int32(self.to_number(v)) & 0xff) as u8);
                        }
                        out
                    }
                    Some(Value::Bytes(id)) => self.bytes.get(id).cloned().unwrap_or_default(),
                    Some(_) => return Err(EvalError::unsupported("Uint8Array argument")),
                };
                self.bytes_of(data)
            }
            Builtin::Uint8ArrayFrom => {
                let map_fn = args
                    .get(1)
                    .copied()
                    .filter(|v| !matches!(v, Value::Undefined));
                let mut items: Vec<Value> = match arg(0) {
                    Value::Array(id) => self.arrays.get(id).cloned().unwrap_or_default(),
                    Value::Str(id) => {
                        let text = self.strings.get(id).cloned().unwrap_or_default();
                        let mut out = Vec::with_capacity(text.len());
                        for ch in text.chars() {
                            if ch.is_ascii() {
                                out.push(self.intern_ascii_byte(ch as u8));
                            } else {
                                let mut buf = [0u8; 4];
                                out.push(self.intern(ch.encode_utf8(&mut buf))?);
                            }
                        }
                        out
                    }
                    Value::Bytes(id) => self
                        .bytes
                        .get(id)
                        .map(|d| d.iter().map(|&b| Value::Num(f64::from(b))).collect())
                        .unwrap_or_default(),
                    _ => return Err(EvalError::unsupported("Uint8Array.from source")),
                };
                if items.len() > MAX_ARRAY {
                    return Err(EvalError::Budget);
                }
                let mut out = Vec::with_capacity(items.len());
                for (index, item) in items.drain(..).enumerate() {
                    let v = match map_fn {
                        Some(cb) => self.call_value(cb, vec![item, Value::Num(index as f64)])?,
                        None => item,
                    };
                    out.push((crate::util::to_int32(self.to_number(v)) & 0xff) as u8);
                }
                self.bytes_of(out)
            }
            Builtin::BufferFrom => {
                if matches!(arg(0), Value::Str(_)) {
                    let text = self.to_string(arg(0))?;
                    let encoding = if args.len() > 1 {
                        self.to_string(arg(1))?
                    } else {
                        "utf8".to_owned()
                    };
                    let bytes = match encoding.to_ascii_lowercase().as_str() {
                        "utf8" | "utf-8" => text.into_bytes(),
                        "hex" => decode_hex(&text)
                            .ok_or_else(|| EvalError::unsupported("Buffer.from hex"))?,
                        "base64" => base64_decode_bytes(&text)
                            .ok_or_else(|| EvalError::unsupported("Buffer.from base64"))?,
                        "latin1" | "binary" => text.bytes().collect(),
                        _ => return Err(EvalError::unsupported("Buffer.from encoding")),
                    };
                    return self.bytes_of(bytes);
                }
                let mut items: Vec<Value> = match arg(0) {
                    Value::Array(id) => self.arrays.get(id).cloned().unwrap_or_default(),
                    Value::Bytes(id) => self
                        .bytes
                        .get(id)
                        .map(|d| d.iter().map(|&b| Value::Num(f64::from(b))).collect())
                        .unwrap_or_default(),
                    _ => return Err(EvalError::unsupported("Buffer.from source")),
                };
                if items.len() > MAX_ARRAY {
                    return Err(EvalError::Budget);
                }
                let mut out = Vec::with_capacity(items.len());
                for item in items.drain(..) {
                    out.push((crate::util::to_int32(self.to_number(item)) & 0xff) as u8);
                }
                self.bytes_of(out)
            }
            Builtin::Uint16Array | Builtin::Int32Array | Builtin::Uint32Array => {
                self.construct_typed_int_array(builtin, args.first().copied())
            }
            Builtin::InflateZlib | Builtin::InflateRaw | Builtin::InflateGzip => {
                self.eval_inflate_builtin(builtin, arg(0), args.get(1).copied())
            }
            Builtin::TextDecoder => {
                let encoding = if args.is_empty() || matches!(arg(0), Value::Undefined) {
                    "utf-8".to_owned()
                } else {
                    self.to_string(arg(0))?.to_ascii_lowercase()
                };
                if !matches!(
                    encoding.as_str(),
                    "utf-8" | "utf8" | "ascii" | "latin1" | "iso-8859-1"
                ) {
                    return Err(EvalError::unsupported("TextDecoder encoding"));
                }
                let mut values = IndexMap::new(); //low-k
                values.insert("__text_decoder__".to_owned(), self.intern(&encoding)?);
                Ok(self.object_of(values))
            }
            Builtin::TextEncoder => {
                let mut values = IndexMap::new(); //low-k
                values.insert("__text_encoder__".to_owned(), Value::Bool(true));
                Ok(self.object_of(values))
            }
            Builtin::Proxy => {
                let target = arg(0);
                let Value::Object(handler_id) = arg(1) else {
                    return Err(EvalError::unsupported("Proxy handler"));
                };
                let handler = self.objects.get(handler_id).cloned().unwrap_or_default(); //low-k
                let trap = |name: &str| {
                    handler
                        .get(name)
                        .copied()
                        .filter(|v| matches!(v, Value::Function(_) | Value::Builtin(_)))
                };
                let data = crate::eval::ProxyData {
                    target,
                    get: trap("get"),
                    has: trap("has"),
                    own_keys: trap("ownKeys"),
                    get_own_property_descriptor: trap("getOwnPropertyDescriptor"),
                    apply: trap("apply"),
                    construct: trap("construct"),
                };
                if data.get.is_none()
                    && data.has.is_none()
                    && data.own_keys.is_none()
                    && data.get_own_property_descriptor.is_none()
                    && data.apply.is_none()
                    && data.construct.is_none()
                {
                    return Err(EvalError::unsupported("Proxy without modelled trap"));
                }
                self.proxies.push(data);
                Ok(Value::Proxy(self.proxies.len() - 1))
            }
            Builtin::MathAbs => Ok(Value::Num(self.to_number(arg(0)).abs())),
            Builtin::MathFloor => Ok(Value::Num(self.to_number(arg(0)).floor())),
            Builtin::MathCeil => Ok(Value::Num(self.to_number(arg(0)).ceil())),
            Builtin::MathRound => Ok(Value::Num(js_round(self.to_number(arg(0))))),
            Builtin::MathTrunc => Ok(Value::Num(self.to_number(arg(0)).trunc())),
            Builtin::MathSqrt => Ok(Value::Num(self.to_number(arg(0)).sqrt())),
            Builtin::MathLog => Ok(Value::Num(self.to_number(arg(0)).ln())),
            Builtin::MathSign => {
                let value = self.to_number(arg(0));
                Ok(Value::Num(if value.is_nan() || value == 0.0 {
                    value
                } else {
                    value.signum()
                }))
            }
            Builtin::MathPow => Ok(Value::Num(
                self.to_number(arg(0)).powf(self.to_number(arg(1))),
            )),
            Builtin::MathImul => {
                let a = crate::util::to_int32(self.to_number(arg(0)));
                let b = crate::util::to_int32(self.to_number(arg(1)));
                Ok(Value::Num(f64::from(a.wrapping_mul(b))))
            }
            Builtin::MathMin => {
                let mut result = f64::INFINITY;
                for value in args {
                    let n = self.to_number(value);
                    if n.is_nan() {
                        return Ok(Value::Num(f64::NAN));
                    }
                    if n < result || (n == 0.0 && result == 0.0 && n.is_sign_negative()) {
                        result = n;
                    }
                }
                Ok(Value::Num(result))
            }
            Builtin::MathMax => {
                let mut result = f64::NEG_INFINITY;
                for value in args {
                    let n = self.to_number(value);
                    if n.is_nan() {
                        return Ok(Value::Num(f64::NAN));
                    }
                    if n > result || (n == 0.0 && result == 0.0 && n.is_sign_positive()) {
                        result = n;
                    }
                }
                Ok(Value::Num(result))
            }
            Builtin::ArrayMethod(name) => Err(EvalError::unsupported(format!(
                "Array.prototype.{name} call"
            ))),
            Builtin::Function
            | Builtin::AsyncFunction
            | Builtin::GeneratorFunction
            | Builtin::AsyncGeneratorFunction => {
                let body = match args.last().copied() {
                    Some(value) => self.to_string(value)?,
                    None => String::new(),
                };
                let mut params = Vec::with_capacity(args.len().saturating_sub(1));
                for value in args.iter().take(args.len().saturating_sub(1)) {
                    params.push(self.to_string(*value)?);
                }
                if !self.capture_sink
                    && matches!(builtin, Builtin::Function)
                    && is_only_debugger(&body)
                {
                    return self.get_or_create_noop_function();
                }
                let prefix = match builtin {
                    Builtin::AsyncFunction => "async function anonymous",
                    Builtin::GeneratorFunction => "function* anonymous",
                    Builtin::AsyncGeneratorFunction => "async function* anonymous",
                    _ => "function anonymous",
                };
                let source = format!("{prefix}({}) {{\n{body}\n}}", params.join(","));
                if deobf_fold_enabled() {
                    tracing::debug!("deobf: Function body={body:?} params={params:?}");
                }
                let value = self.dynamic_function(&source)?;
                if params.is_empty()
                    && let Value::Function(id) = value
                {
                    self.dynamic_fn_sources.insert(id, body);
                }
                Ok(value)
            }
            Builtin::ArrayFrom => {
                let map_fn = args
                    .get(1)
                    .copied()
                    .filter(|v| !matches!(v, Value::Undefined));
                let mut items: Vec<Value> = match arg(0) {
                    Value::Array(id) => self.arrays.get(id).cloned().unwrap_or_default(),
                    Value::Str(id) => {
                        let text = self.strings.get(id).cloned().unwrap_or_default();
                        let mut out = Vec::with_capacity(text.len());
                        for ch in text.chars() {
                            if ch.is_ascii() {
                                out.push(self.intern_ascii_byte(ch as u8));
                            } else {
                                let mut buf = [0u8; 4];
                                out.push(self.intern(ch.encode_utf8(&mut buf))?);
                            }
                        }
                        out
                    }
                    Value::Bytes(id) => self
                        .bytes
                        .get(id)
                        .map(|d| d.iter().map(|&b| Value::Num(f64::from(b))).collect())
                        .unwrap_or_default(),
                    _ => return Err(EvalError::unsupported("Array.from source")),
                };
                if items.len() > MAX_ARRAY {
                    return Err(EvalError::Budget);
                }
                let mut out = Vec::with_capacity(items.len());
                for (index, item) in items.drain(..).enumerate() {
                    let v = match map_fn {
                        Some(cb) => self.call_value(cb, vec![item, Value::Num(index as f64)])?,
                        None => item,
                    };
                    out.push(v);
                }
                self.array_of(out)
            }
            Builtin::CryptoSubtleImportKey => {
                let format = self.to_string(arg(0))?;
                if format != "raw" {
                    return Err(EvalError::unsupported("crypto.subtle.importKey format"));
                }
                let key_bytes = self.extract_bytes_arg(arg(1))?;
                let alg_name = match arg(2) {
                    Value::Str(_) => self.to_string(arg(2))?,
                    Value::Object(obj_id) => {
                        let name_val = self
                            .objects
                            .get(obj_id)
                            .and_then(|m| m.get("name"))
                            .copied()
                            .ok_or_else(|| EvalError::unsupported("importKey algorithm name"))?;
                        self.to_string(name_val)?
                    }
                    _ => return Err(EvalError::unsupported("importKey algorithm")),
                };
                let bytes_val = self.bytes_of(key_bytes)?;
                let alg_val = self.intern(&alg_name.to_ascii_uppercase())?;
                let mut key_obj = IndexMap::new();
                key_obj.insert("__crypto_key__".to_owned(), bytes_val);
                key_obj.insert("__crypto_alg__".to_owned(), alg_val);
                let obj = self.object_of(key_obj);
                Ok(self.make_resolved_promise(obj))
            }
            Builtin::CryptoSubtleDecrypt => {
                let Value::Object(alg_id) = arg(0) else {
                    return Err(EvalError::unsupported("crypto.subtle.decrypt algorithm"));
                };
                let alg_map = self.objects.get(alg_id).cloned().unwrap_or_default();
                let name_val = alg_map
                    .get("name")
                    .copied()
                    .ok_or_else(|| EvalError::unsupported("decrypt algorithm name"))?;
                let alg_name = self.to_string(name_val)?.to_ascii_uppercase();
                let iv_val = alg_map
                    .get("iv")
                    .copied()
                    .ok_or_else(|| EvalError::unsupported("decrypt iv"))?;
                let iv = self.extract_bytes_arg(iv_val)?;
                let aad = match alg_map.get("additionalData").copied() {
                    Some(v) if !matches!(v, Value::Undefined) => self.extract_bytes_arg(v)?,
                    _ => Vec::new(),
                };
                let Value::Object(key_id) = arg(1) else {
                    return Err(EvalError::unsupported("decrypt key"));
                };
                let Some(Value::Bytes(key_bytes_id)) = self
                    .objects
                    .get(key_id)
                    .and_then(|m| m.get("__crypto_key__"))
                    .copied()
                else {
                    return Err(EvalError::unsupported("decrypt key handle"));
                };
                let key = self.bytes.get(key_bytes_id).cloned().unwrap_or_default();
                let ciphertext = self.extract_bytes_arg(arg(2))?;
                let plaintext = match alg_name.as_str() {
                    "AES-GCM" => crate::eval::crypto::aes_gcm_decrypt(&key, &iv, &aad, &ciphertext)
                        .ok_or_else(|| EvalError::unsupported("AES-GCM decrypt failed"))?,
                    "AES-CBC" => crate::eval::crypto::aes_cbc_decrypt(&key, &iv, &ciphertext)
                        .ok_or_else(|| EvalError::unsupported("AES-CBC decrypt failed"))?,
                    _ => return Err(EvalError::unsupported("crypto.subtle.decrypt algorithm")),
                };
                let out = self.bytes_of(plaintext)?;
                Ok(self.make_resolved_promise(out))
            }
            Builtin::CryptoSubtleDigest => {
                let alg_name = match arg(0) {
                    Value::Str(_) => self.to_string(arg(0))?,
                    Value::Object(obj_id) => {
                        let name_val = self
                            .objects
                            .get(obj_id)
                            .and_then(|m| m.get("name"))
                            .copied()
                            .ok_or_else(|| EvalError::unsupported("digest algorithm"))?;
                        self.to_string(name_val)?
                    }
                    _ => return Err(EvalError::unsupported("digest algorithm")),
                };
                if !alg_name.eq_ignore_ascii_case("SHA-256") {
                    return Err(EvalError::unsupported("digest algorithm"));
                }
                let data = self.extract_bytes_arg(arg(1))?;
                let hash = crate::eval::crypto::sha256(&data);
                let out = self.bytes_of(hash)?;
                Ok(self.make_resolved_promise(out))
            }
            Builtin::Eval => {
                let source = self.to_string(arg(0))?;
                if self.capture_sink {
                    return Err(EvalError::CapturedSource(source));
                }
                if is_only_debugger(&source) {
                    return Ok(Value::Undefined);
                }
                if deobf_fold_enabled() {
                    // Truncate on a character boundary: these sources are
                    // attacker-controlled text and a fixed byte offset can
                    // land inside a multi-byte character, which panics.
                    let shown: &str = source
                        .char_indices()
                        .nth(200)
                        .map_or(source.as_str(), |(end, _)| &source[..end]);
                    tracing::debug!("deobf: eval source={shown:?}");
                }
                self.dynamic_eval(&source)
            }
            Builtin::ArrayObject => {
                if args.len() == 1
                    && let Value::Num(n) = args[0]
                    && n.is_finite()
                    && n >= 0.0
                    && n.fract() == 0.0
                    && (n as usize) <= MAX_ARRAY
                {
                    return self.array_of(vec![Value::Undefined; n as usize]);
                }
                self.array_of(args)
            }
            Builtin::ObjectObject => Ok(self.object_of(IndexMap::new())), //low-k
            other => Err(EvalError::unsupported(format!("builtin call: {other:?}"))),
        }
    }

    fn extract_bytes_arg(&mut self, value: Value) -> Result<Vec<u8>, EvalError> {
        match value {
            Value::Bytes(id) => Ok(self.bytes.get(id).cloned().unwrap_or_default()),
            Value::Array(id) => {
                let vals = self.arrays.get(id).cloned().unwrap_or_default();
                Ok(vals
                    .into_iter()
                    .map(|v| (crate::util::to_int32(self.to_number(v)) & 0xff) as u8)
                    .collect())
            }
            _ => Err(EvalError::unsupported("crypto bytes argument")),
        }
    }

    fn construct_typed_int_array(
        &mut self,
        kind: Builtin,
        first: Option<Value>,
    ) -> Result<Value, EvalError> {
        let mask_val = |kind: Builtin, raw: i32| -> Value {
            let n = match kind {
                Builtin::Uint16Array => f64::from((raw as u16) as u32),
                Builtin::Uint32Array => f64::from(raw as u32),
                Builtin::Int32Array => f64::from(raw),
                _ => f64::from(raw),
            };
            Value::Num(n)
        };
        let data = match first {
            None | Some(Value::Undefined) => Vec::new(),
            Some(Value::Num(n)) => {
                let len = if n.is_finite() && n > 0.0 {
                    n.trunc() as usize
                } else {
                    0
                };
                if len > MAX_ARRAY {
                    return Err(EvalError::Budget);
                }
                vec![Value::Num(0.0); len]
            }
            Some(Value::Array(id)) => {
                let values = self.arrays.get(id).cloned().unwrap_or_default();
                let mut out = Vec::with_capacity(values.len());
                for v in values {
                    let i = crate::util::to_int32(self.to_number(v));
                    out.push(mask_val(kind, i));
                }
                out
            }
            Some(Value::Bytes(id)) => self
                .bytes
                .get(id)
                .map(|bytes| {
                    bytes
                        .iter()
                        .map(|&b| mask_val(kind, i32::from(b)))
                        .collect()
                })
                .unwrap_or_default(),
            Some(_) => return Err(EvalError::unsupported("typed array argument")),
        };
        self.array_of(data)
    }

    fn eval_inflate_builtin(
        &mut self,
        kind: Builtin,
        input: Value,
        options: Option<Value>,
    ) -> Result<Value, EvalError> {
        let raw: Vec<u8> = match input {
            Value::Bytes(id) => self.bytes.get(id).cloned().unwrap_or_default(),
            Value::Array(id) => {
                let vals = self.arrays.get(id).cloned().unwrap_or_default();
                vals.into_iter()
                    .map(|v| (crate::util::to_int32(self.to_number(v)) & 0xff) as u8)
                    .collect()
            }
            Value::Str(id) => {
                let text = self.strings.get(id).cloned().unwrap_or_default();
                text.chars()
                    .map(|ch| (u32::from(ch) & 0xff) as u8)
                    .collect()
            }
            _ => return Err(EvalError::unsupported("inflate input")),
        };
        let inflated = match kind {
            Builtin::InflateZlib => crate::extract::inflate::inflate_zlib(&raw, MAX_STRING)
                .or_else(|_| crate::extract::inflate::inflate_raw(&raw, MAX_STRING))
                .map_err(|_| EvalError::unsupported("zlib inflate failed"))?,
            Builtin::InflateRaw => crate::extract::inflate::inflate_raw(&raw, MAX_STRING)
                .map_err(|_| EvalError::unsupported("raw inflate failed"))?,
            Builtin::InflateGzip => crate::extract::inflate::inflate_gzip(&raw, MAX_STRING)
                .map_err(|_| EvalError::unsupported("gzip inflate failed"))?,
            _ => return Err(EvalError::unsupported("inflate kind")),
        };
        let to_string = if let Some(Value::Object(opt_id)) = options
            && let Some(Value::Str(to_id)) =
                self.objects.get(opt_id).and_then(|m| m.get("to")).copied()
        {
            self.strings.get(to_id).is_some_and(|s| s == "string")
        } else {
            false
        };
        if to_string {
            let text = String::from_utf8_lossy(&inflated).into_owned();
            self.intern(&text)
        } else {
            self.bytes_of(inflated)
        }
    }

    fn get_or_create_noop_function(&mut self) -> Result<Value, EvalError> {
        if let Some(id) = self.noop_function {
            return Ok(Value::Function(id));
        }
        let val = self.dynamic_function("function anonymous() {}")?;
        if let Value::Function(id) = val {
            self.noop_function = Some(id);
        }
        Ok(val)
    }

    /// Parses `function anonymous(...) { ... }` into a callable value.
    ///
    /// The arena and source are leaked because [`Machine`] holds AST nodes for
    /// its whole lifetime, so the number of attempts — not the number of
    /// successes — is what the budget has to cap. Counting after a successful
    /// parse let a stream of syntactically invalid `Function` bodies leak an
    /// allocator and up to `MAX_DYNAMIC_SOURCE` bytes each without ever
    /// advancing `dynamic_sources`, because the early return skipped the
    /// increment. The attempt is therefore counted before anything is leaked.
    /// Parses one dynamic source into an AST that lives as long as the
    /// machine. With a module arena the AST and its source text are allocated
    /// there and freed with the module; the fallback leak path keeps unit
    /// tests (which construct `Machine::new()`) working under the byte budget.
    fn parse_dynamic_source(&self, source: &str) -> Result<DynamicParsed<'a>, EvalError> {
        if let Some(allocator) = self.allocator {
            let text = allocator.alloc_str(source);
            let parsed = Parser::new(allocator, text, SourceType::mjs()).parse();
            let program = allocator.alloc(parsed.program);
            return Ok(DynamicParsed {
                program,
                fatal_error: parsed.fatal_error,
            });
        }
        let allocator: &'static Allocator = Box::leak(Box::new(Allocator::default()));
        let text: &'static str = Box::leak(source.to_owned().into_boxed_str());
        let parsed = Parser::new(allocator, text, SourceType::mjs()).parse();
        let program: &'static Program<'static> = Box::leak(Box::new(parsed.program));
        Ok(DynamicParsed {
            program,
            fatal_error: parsed.fatal_error,
        })
    }

    pub(super) fn dynamic_function(&mut self, source: &str) -> Result<Value, EvalError> {
        if source.len() > MAX_DYNAMIC_SOURCE
            || self.dynamic_bytes.saturating_add(source.len()) > MAX_DYNAMIC_TOTAL
        {
            return Err(EvalError::Budget);
        }
        self.dynamic_bytes += source.len();
        let parsed = self.parse_dynamic_source(source)?;
        if parsed.fatal_error {
            return Err(EvalError::unsupported("Function syntax"));
        }
        let program = parsed.program;
        let function = program
            .body
            .iter()
            .find_map(|statement| match statement {
                Statement::FunctionDeclaration(function) => Some(&**function),
                _ => None,
            })
            .ok_or_else(|| EvalError::unsupported("Function body"))?;
        self.make_function(function, 0)
    }

    /// Parses and runs an `eval` argument as global code.
    ///
    /// The completion value follows the language rule: the last expression
    /// statement's value, or `undefined` when the last statement is not an
    /// expression. As in [`Self::dynamic_function`], the budget counts attempts
    /// so an invalid body cannot leak its arena for free.
    fn dynamic_eval(&mut self, source: &str) -> Result<Value, EvalError> {
        if source.len() > MAX_DYNAMIC_SOURCE
            || self.dynamic_bytes.saturating_add(source.len()) > MAX_DYNAMIC_TOTAL
        {
            return Err(EvalError::Budget);
        }
        self.dynamic_bytes += source.len();
        let parsed = self.parse_dynamic_source(source)?;
        if parsed.fatal_error {
            return Err(EvalError::unsupported("eval syntax"));
        }
        let program = parsed.program;
        let mut value = Value::Undefined;
        for statement in &program.body {
            if let Statement::ExpressionStatement(expression) = statement {
                value = self.eval_expression(&expression.expression, 0)?;
            } else {
                self.exec_statement(statement, 0)?;
                value = Value::Undefined;
            }
        }
        Ok(value)
    }
}

fn is_only_debugger(source: &str) -> bool {
    let trimmed = source.trim();
    if trimmed.is_empty() {
        return false;
    }
    trimmed
        .split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .all(|part| part == "debugger")
}

fn deobf_fold_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("DEOBF_FOLD").is_some())
}
