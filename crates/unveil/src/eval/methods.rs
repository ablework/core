use super::*;

impl<'a> Machine<'a> {
    pub(crate) fn call_function_method(
        &mut self,
        callee: Value,
        name: &str,
        args: Vec<Value>,
    ) -> Result<Value, EvalError> {
        let method_for_receiver = match callee {
            Value::Builtin(Builtin::ArrayMethod(method)) => Some(method),
            Value::Builtin(Builtin::ArrayJoin) => Some("join"),
            Value::Builtin(Builtin::ArrayReverse) => Some("reverse"),
            _ => None,
        };
        if let Some(arr_method) = method_for_receiver {
            let Some(&Value::Array(arr_id)) = args.first() else {
                return Err(EvalError::unsupported("array prototype method receiver"));
            };
            let method_args = match name {
                "call" => args.into_iter().skip(1).collect(),
                "apply" => match args.get(1).copied() {
                    Some(Value::Array(id)) => self.arrays.get(id).cloned().unwrap_or_default(),
                    None | Some(Value::Undefined) | Some(Value::Null) => Vec::new(),
                    Some(_) => return Err(EvalError::unsupported("apply arguments")),
                },
                _ => return Err(EvalError::unsupported("function method")),
            };
            return self.array_method(arr_id, arr_method, method_args);
        }
        if matches!(callee, Value::Builtin(Builtin::NumberToString)) {
            let receiver = args.first().copied().unwrap_or(Value::Undefined);
            if Self::is_unknown(receiver) {
                return Err(EvalError::unsupported("number toString on unknown"));
            }
            let method_args = match name {
                "call" => args.into_iter().skip(1).collect(),
                "apply" => match args.get(1).copied() {
                    Some(Value::Array(id)) => self.arrays.get(id).cloned().unwrap_or_default(),
                    None | Some(Value::Undefined) | Some(Value::Null) => Vec::new(),
                    Some(_) => return Err(EvalError::unsupported("apply arguments")),
                },
                _ => return Err(EvalError::unsupported("function method")),
            };
            let n = self.to_number(receiver);
            return self.number_method(n, "toString", method_args);
        }
        match name {
            "apply" => {
                let this_arg = args
                    .first()
                    .copied()
                    .filter(|v| !matches!(v, Value::Undefined));
                let applied = match args.get(1).copied() {
                    Some(Value::Array(id)) => self.arrays.get(id).cloned().unwrap_or_default(),
                    None | Some(Value::Undefined) | Some(Value::Null) => Vec::new(),
                    Some(_) => return Err(EvalError::unsupported("apply arguments")),
                };
                self.call_value_with_this(callee, this_arg, applied)
            }
            "call" => {
                let this_arg = args
                    .first()
                    .copied()
                    .filter(|v| !matches!(v, Value::Undefined));
                self.call_value_with_this(callee, this_arg, args.into_iter().skip(1).collect())
            }
            _ => Err(EvalError::unsupported("function method")),
        }
    }

    pub(crate) fn array_method(
        &mut self,
        id: usize,
        name: &str,
        args: Vec<Value>,
    ) -> Result<Value, EvalError> {
        match name {
            "push" => {
                self.snapshot_array(id);
                let Some(values) = self.arrays.get_mut(id) else {
                    return Err(EvalError::unsupported("array"));
                };
                if values.len() + args.len() > MAX_ARRAY {
                    return Err(EvalError::Budget);
                }
                values.extend(args);
                Ok(Value::Num(values.len() as f64))
            }
            "unshift" => {
                self.snapshot_array(id);
                let Some(values) = self.arrays.get_mut(id) else {
                    return Err(EvalError::unsupported("array"));
                };
                if values.len() + args.len() > MAX_ARRAY {
                    return Err(EvalError::Budget);
                }
                for (index, value) in args.into_iter().enumerate() {
                    values.insert(index, value);
                }
                Ok(Value::Num(values.len() as f64))
            }
            "pop" => {
                self.snapshot_array(id);
                let value = self
                    .arrays
                    .get_mut(id)
                    .and_then(Vec::pop)
                    .unwrap_or(Value::Undefined);
                Ok(value)
            }
            "shift" => {
                if let Some(remaining) = &mut self.rotation_guard {
                    if *remaining == 0 {
                        return Err(EvalError::Budget);
                    }
                    *remaining -= 1;
                }
                self.snapshot_array(id);
                let value = self
                    .arrays
                    .get_mut(id)
                    .filter(|values| !values.is_empty())
                    .map(|values| values.remove(0))
                    .unwrap_or(Value::Undefined);
                Ok(value)
            }
            "slice" => {
                let values = self.arrays.get(id).cloned().unwrap_or_default();
                let start = normalize_index(args.first().copied(), 0, values.len());
                let end = normalize_index(args.get(1).copied(), values.len(), values.len());
                let kept = if start <= end {
                    values[start..end].to_vec()
                } else {
                    Vec::new()
                };
                self.array_of(kept)
            }
            "splice" => {
                let len = self.arrays.get(id).map_or(0, Vec::len);
                let start = normalize_index(args.first().copied(), 0, len);
                let count = args
                    .get(1)
                    .map(|value| self.to_number(*value).max(0.0) as usize)
                    .unwrap_or(len.saturating_sub(start))
                    .min(len.saturating_sub(start));
                self.snapshot_array(id);
                let Some(values) = self.arrays.get_mut(id) else {
                    return Err(EvalError::unsupported("array"));
                };
                let removed: Vec<Value> = values
                    .splice(start..start + count, args.iter().skip(2).copied())
                    .collect();
                self.array_of(removed)
            }
            "reverse" => {
                self.snapshot_array(id);
                if let Some(values) = self.arrays.get_mut(id) {
                    values.reverse();
                }
                Ok(Value::Array(id))
            }
            "concat" => {
                let mut values = self.arrays.get(id).cloned().unwrap_or_default();
                for value in args {
                    match value {
                        Value::Array(other) => {
                            values.extend(self.arrays.get(other).cloned().unwrap_or_default());
                        }
                        other => values.push(other),
                    }
                }
                self.array_of(values)
            }
            "join" => {
                let separator = match args.first() {
                    Some(Value::Undefined) | None => ",".to_owned(),
                    Some(value) => self.to_string(*value)?,
                };
                let values = self.arrays.get(id).cloned().unwrap_or_default();
                let mut parts = Vec::with_capacity(values.len());
                for value in values {
                    match value {
                        Value::Undefined | Value::Null => parts.push(String::new()),
                        other => parts.push(self.to_string(other)?),
                    }
                }
                let text = parts.join(&separator);
                self.intern(&text)
            }
            "indexOf" => {
                let needle = args.first().copied().unwrap_or(Value::Undefined);
                let values = self.arrays.get(id).cloned().unwrap_or_default();
                let mut found = -1.0;
                for (index, value) in values.iter().enumerate() {
                    if self.try_strict_eq(*value, needle)? {
                        found = index as f64;
                        break;
                    }
                }
                Ok(Value::Num(found))
            }
            "includes" => {
                let needle = args.first().copied().unwrap_or(Value::Undefined);
                let values = self.arrays.get(id).cloned().unwrap_or_default();
                let mut has = false;
                for value in values {
                    let matched = match (value, needle) {
                        (Value::Num(a), Value::Num(b)) if a.is_nan() && b.is_nan() => true,
                        _ => self.try_strict_eq(value, needle)?,
                    };
                    if matched {
                        has = true;
                        break;
                    }
                }
                Ok(Value::Bool(has))
            }
            "forEach" | "map" | "filter" | "find" | "some" | "every" => {
                let Some(callback) = args.first().copied() else {
                    return Err(EvalError::unsupported("callback"));
                };
                let values = self.arrays.get(id).cloned().unwrap_or_default();
                let mut out = Vec::new();
                for (index, value) in values.iter().copied().enumerate() {
                    let result = self.call_value(
                        callback,
                        vec![value, Value::Num(index as f64), Value::Array(id)],
                    )?;
                    let truthy = self.try_truthy(result)?;
                    match name {
                        "map" => out.push(result),
                        "filter" if truthy => out.push(value),
                        "find" if truthy => return Ok(value),
                        "some" if truthy => return Ok(Value::Bool(true)),
                        "every" if !truthy => return Ok(Value::Bool(false)),
                        _ => {}
                    }
                }
                match name {
                    "forEach" | "find" => Ok(Value::Undefined),
                    "some" => Ok(Value::Bool(false)),
                    "every" => Ok(Value::Bool(true)),
                    _ => self.array_of(out),
                }
            }
            "reduce" => {
                let Some(callback) = args.first().copied() else {
                    return Err(EvalError::unsupported("callback"));
                };
                let values = self.arrays.get(id).cloned().unwrap_or_default();
                let (mut acc, start) = if args.len() > 1 {
                    (args[1], 0)
                } else if let Some(&first) = values.first() {
                    (first, 1)
                } else {
                    return Err(EvalError::unsupported("reduce empty array"));
                };
                for (index, value) in values.iter().copied().enumerate().skip(start) {
                    acc = self.call_value(
                        callback,
                        vec![acc, value, Value::Num(index as f64), Value::Array(id)],
                    )?;
                }
                Ok(acc)
            }
            "flat" => {
                let depth = match args.first().copied() {
                    None | Some(Value::Undefined) => 1usize,
                    Some(v) => {
                        let n = self.to_number(v);
                        if n.is_infinite() && n.is_sign_positive() {
                            64usize
                        } else if n.is_nan() || n <= 0.0 {
                            0usize
                        } else {
                            (n.trunc() as usize).min(64)
                        }
                    }
                };
                let mut out = Vec::new();
                self.flatten_array(id, depth, &mut out)?;
                self.array_of(out)
            }
            "entries" | "keys" | "values" => {
                let mut map = IndexMap::new();
                map.insert("__array_iterator__".to_owned(), Value::Bool(true));
                Ok(self.object_of(map))
            }
            _ => {
                let value = self.read_named(Value::Array(id), name)?;
                self.call_value(value, args)
            }
        }
    }

    fn flatten_array(
        &self,
        id: usize,
        depth: usize,
        out: &mut Vec<Value>,
    ) -> Result<(), EvalError> {
        let Some(values) = self.arrays.get(id) else {
            return Ok(());
        };
        for &v in values {
            if depth > 0
                && let Value::Array(sub_id) = v
            {
                self.flatten_array(sub_id, depth - 1, out)?;
            } else {
                if out.len() >= MAX_ARRAY {
                    return Err(EvalError::Budget);
                }
                out.push(v);
            }
        }
        Ok(())
    }

    pub(crate) fn bytes_method(
        &mut self,
        id: usize,
        name: &str,
        args: Vec<Value>,
    ) -> Result<Value, EvalError> {
        let len = self.bytes.get(id).map_or(0, Vec::len);
        match name {
            "slice" | "subarray" => {
                let start = normalize_index(args.first().copied(), 0, len);
                let end = normalize_index(args.get(1).copied(), len, len);
                let kept = if start <= end {
                    self.bytes
                        .get(id)
                        .map_or_else(Vec::new, |b| b[start..end].to_vec())
                } else {
                    Vec::new()
                };
                self.bytes_of(kept)
            }
            "set" => {
                let offset = args
                    .get(1)
                    .map_or(0, |v| self.to_number(*v).max(0.0).trunc() as usize);
                let src: Vec<u8> = match args.first().copied() {
                    Some(Value::Bytes(src_id)) => {
                        self.bytes.get(src_id).cloned().unwrap_or_default()
                    }
                    Some(Value::Array(arr_id)) => {
                        let values = self.arrays.get(arr_id).cloned().unwrap_or_default();
                        values
                            .into_iter()
                            .map(|v| (crate::util::to_int32(self.to_number(v)) & 0xff) as u8)
                            .collect()
                    }
                    _ => return Err(EvalError::unsupported("Uint8Array.set input")),
                };
                if offset.saturating_add(src.len()) > len {
                    return Err(EvalError::unsupported("Uint8Array.set out of bounds"));
                }
                self.snapshot_bytes(id);
                if let Some(dst) = self.bytes.get_mut(id) {
                    dst[offset..offset + src.len()].copy_from_slice(&src);
                }
                Ok(Value::Undefined)
            }
            "join" => {
                let separator = match args.first() {
                    Some(Value::Undefined) | None => ",".to_owned(),
                    Some(value) => self.to_string(*value)?,
                };
                let parts: Vec<String> = self
                    .bytes
                    .get(id)
                    .map(|data| data.iter().map(u8::to_string).collect())
                    .unwrap_or_default();
                self.intern(&parts.join(&separator))
            }
            "toString" => {
                let encoding = match args.first() {
                    Some(Value::Undefined) | None => "utf8".to_owned(),
                    Some(value) => self.to_string(*value)?,
                };
                let data = self.bytes.get(id).cloned().unwrap_or_default();
                let text = match encoding.to_ascii_lowercase().as_str() {
                    "utf8" | "utf-8" => String::from_utf8_lossy(&data).into_owned(),
                    "hex" => data.iter().map(|b| format!("{b:02x}")).collect(),
                    "base64" => crate::eval::numeric::base64_encode(&data)
                        .ok_or_else(|| EvalError::unsupported("bytes toString base64"))?,
                    "latin1" | "binary" => data.iter().map(|&b| char::from(b)).collect(),
                    _ => return Err(EvalError::unsupported("bytes toString encoding")),
                };
                self.intern(&text)
            }
            _ => Err(EvalError::unsupported("bytes method")),
        }
    }

    pub(crate) fn number_method(
        &mut self,
        value: f64,
        name: &str,
        args: Vec<Value>,
    ) -> Result<Value, EvalError> {
        match name {
            "toString" => {
                let radix = args
                    .first()
                    .map_or(10.0, |value| self.to_number(*value).trunc());
                self.intern(&number_to_string(value, radix)?)
            }
            _ => Err(EvalError::unsupported("number method")),
        }
    }

    pub(crate) fn string_method(
        &mut self,
        id: usize,
        name: &str,
        args: Vec<Value>,
    ) -> Result<Value, EvalError> {
        match name {
            "charAt" => {
                let raw = args
                    .first()
                    .map_or(0.0, |value| self.to_number(*value).trunc());
                let found = if raw.is_nan() {
                    self.strings.get(id).and_then(|text| text.chars().next())
                } else if raw < 0.0 || !raw.is_finite() {
                    None
                } else {
                    let index = raw as usize;
                    self.strings.get(id).and_then(|text| {
                        if text.is_ascii() {
                            text.as_bytes().get(index).map(|&b| char::from(b))
                        } else {
                            text.chars().nth(index)
                        }
                    })
                };
                match found {
                    Some(ch) if ch.is_ascii() => Ok(self.intern_ascii_byte(ch as u8)),
                    Some(ch) => {
                        let mut buf = [0u8; 4];
                        self.intern(ch.encode_utf8(&mut buf))
                    }
                    None => self.intern(""),
                }
            }
            "charCodeAt" => {
                let raw = args
                    .first()
                    .map_or(0.0, |value| self.to_number(*value).trunc());
                let found = if raw.is_nan() {
                    self.strings
                        .get(id)
                        .and_then(|text| text.chars().next().map(|ch| f64::from(u32::from(ch))))
                } else if raw < 0.0 || !raw.is_finite() {
                    None
                } else {
                    let index = raw as usize;
                    self.strings.get(id).and_then(|text| {
                        if text.is_ascii() {
                            text.as_bytes().get(index).map(|&b| f64::from(b))
                        } else {
                            text.chars().nth(index).map(|ch| f64::from(u32::from(ch)))
                        }
                    })
                };
                Ok(Value::Num(found.unwrap_or(f64::NAN)))
            }
            "codePointAt" => {
                let raw = args
                    .first()
                    .map_or(0.0, |value| self.to_number(*value).trunc());
                let found = if raw.is_nan() {
                    self.strings
                        .get(id)
                        .and_then(|text| text.chars().next().map(|ch| f64::from(u32::from(ch))))
                } else if raw < 0.0 || !raw.is_finite() {
                    None
                } else {
                    let index = raw as usize;
                    self.strings.get(id).and_then(|text| {
                        if text.is_ascii() {
                            text.as_bytes().get(index).map(|&b| f64::from(b))
                        } else {
                            text.chars().nth(index).map(|ch| f64::from(u32::from(ch)))
                        }
                    })
                };
                match found {
                    Some(code) => Ok(Value::Num(code)),
                    None => Ok(Value::Undefined),
                }
            }
            "slice" | "substring" | "substr" => {
                let is_ascii = self.strings.get(id).is_some_and(|s| s.is_ascii());
                let len = self
                    .strings
                    .get(id)
                    .map_or(0, |s| if is_ascii { s.len() } else { s.chars().count() });
                let (start, end) = match name {
                    "substr" => {
                        let start = normalize_index(args.first().copied(), 0, len);
                        let length = args
                            .get(1)
                            .map(|value| self.to_number(*value).max(0.0) as usize)
                            .unwrap_or(len);
                        (start, start.saturating_add(length).min(len))
                    }
                    "substring" => {
                        let mut clamp = |arg: Option<Value>, default: usize| -> usize {
                            match arg {
                                None | Some(Value::Undefined) => default,
                                Some(value) => {
                                    let n = self.to_number(value);
                                    if n.is_nan() || n <= 0.0 {
                                        0
                                    } else if n >= len as f64 {
                                        len
                                    } else {
                                        n.trunc() as usize
                                    }
                                }
                            }
                        };
                        let start = clamp(args.first().copied(), 0);
                        let end = clamp(args.get(1).copied(), len);
                        if start > end {
                            (end, start)
                        } else {
                            (start, end)
                        }
                    }
                    _ => {
                        let start = normalize_index(args.first().copied(), 0, len);
                        let end = normalize_index(args.get(1).copied(), len, len);
                        (start, end)
                    }
                };
                let end = end.max(start);
                if start == end {
                    return self.intern("");
                }
                if is_ascii {
                    let slice = self
                        .strings
                        .get(id)
                        .map_or("", |s| &s[start..end])
                        .to_owned();
                    return self.intern(&slice);
                }
                let out: String = self
                    .strings
                    .get(id)
                    .map(|text| text.chars().skip(start).take(end - start).collect())
                    .unwrap_or_default();
                self.intern(&out)
            }
            "indexOf" => {
                let needle = args
                    .first()
                    .copied()
                    .map(|value| self.to_string(value))
                    .transpose()?
                    .unwrap_or_default();
                let result = self.strings.get(id).map_or(-1.0, |text| {
                    text.find(&needle).map_or(-1.0, |byte| {
                        if text.is_ascii() {
                            byte as f64
                        } else {
                            text[..byte].chars().count() as f64
                        }
                    })
                });
                Ok(Value::Num(result))
            }
            "lastIndexOf" => {
                let needle = args
                    .first()
                    .copied()
                    .map(|value| self.to_string(value))
                    .transpose()?
                    .unwrap_or_default();
                let result = self.strings.get(id).map_or(-1.0, |text| {
                    text.rfind(&needle).map_or(-1.0, |byte| {
                        if text.is_ascii() {
                            byte as f64
                        } else {
                            text[..byte].chars().count() as f64
                        }
                    })
                });
                Ok(Value::Num(result))
            }
            "includes" => {
                let needle = args
                    .first()
                    .copied()
                    .map(|value| self.to_string(value))
                    .transpose()?
                    .unwrap_or_default();
                let found = self
                    .strings
                    .get(id)
                    .is_some_and(|text| text.contains(&needle));
                Ok(Value::Bool(found))
            }
            "startsWith" => {
                let needle = args
                    .first()
                    .copied()
                    .map(|value| self.to_string(value))
                    .transpose()?
                    .unwrap_or_default();
                let found = self
                    .strings
                    .get(id)
                    .is_some_and(|text| text.starts_with(&needle));
                Ok(Value::Bool(found))
            }
            "endsWith" => {
                let needle = args
                    .first()
                    .copied()
                    .map(|value| self.to_string(value))
                    .transpose()?
                    .unwrap_or_default();
                let found = self
                    .strings
                    .get(id)
                    .is_some_and(|text| text.ends_with(&needle));
                Ok(Value::Bool(found))
            }
            "toUpperCase" => {
                let out = self
                    .strings
                    .get(id)
                    .map(|s| s.to_uppercase())
                    .unwrap_or_default();
                self.intern(&out)
            }
            "toLowerCase" => {
                let out = self
                    .strings
                    .get(id)
                    .map(|s| s.to_lowercase())
                    .unwrap_or_default();
                self.intern(&out)
            }
            "trim" => {
                let out = self
                    .strings
                    .get(id)
                    .map(|s| s.trim().to_owned())
                    .unwrap_or_default();
                self.intern(&out)
            }
            "trimStart" => {
                let out = self
                    .strings
                    .get(id)
                    .map(|s| s.trim_start().to_owned())
                    .unwrap_or_default();
                self.intern(&out)
            }
            "trimEnd" => {
                let out = self
                    .strings
                    .get(id)
                    .map(|s| s.trim_end().to_owned())
                    .unwrap_or_default();
                self.intern(&out)
            }
            "padStart" | "padEnd" => {
                let target_len = args
                    .first()
                    .map_or(0, |value| self.to_number(*value).max(0.0) as usize);
                if target_len > MAX_STRING {
                    return Err(EvalError::Budget);
                }
                let pad_str = match args.get(1).copied() {
                    None | Some(Value::Undefined) => " ".to_owned(),
                    Some(value) => self.to_string(value)?,
                };
                let text = self.strings.get(id).cloned().unwrap_or_default();
                let current_len = text.chars().count();
                if target_len <= current_len || pad_str.is_empty() {
                    return self.intern(&text);
                }
                let needed = target_len - current_len;
                let pad: String = pad_str.chars().cycle().take(needed).collect();
                let out = if name == "padStart" {
                    format!("{pad}{text}")
                } else {
                    format!("{text}{pad}")
                };
                self.intern(&out)
            }
            "repeat" => {
                let count = args
                    .first()
                    .map_or(0, |value| self.to_number(*value).max(0.0) as usize);
                let len = self.strings.get(id).map_or(0, String::len);
                if len.saturating_mul(count) > MAX_STRING {
                    return Err(EvalError::Budget);
                }
                let out = self
                    .strings
                    .get(id)
                    .map(|s| s.repeat(count))
                    .unwrap_or_default();
                self.intern(&out)
            }
            "concat" => {
                let mut out = self.strings.get(id).cloned().unwrap_or_default();
                for value in args {
                    out.push_str(&self.to_string(value)?);
                }
                self.intern(&out)
            }
            "split" => {
                let text = self.strings.get(id).cloned().unwrap_or_default();
                let separator = match args.first() {
                    Some(value) => self.to_string(*value)?,
                    None => return self.array_of(vec![Value::Str(id)]),
                };
                let parts: Vec<Value> = if separator.is_empty() {
                    text.chars()
                        .map(|ch| {
                            if ch.is_ascii() {
                                self.intern_ascii_byte(ch as u8)
                            } else {
                                self.strings.push(ch.to_string());
                                Value::Str(self.strings.len() - 1)
                            }
                        })
                        .collect()
                } else {
                    text.split(&separator)
                        .map(|part| {
                            self.strings.push(part.to_owned());
                            Value::Str(self.strings.len() - 1)
                        })
                        .collect()
                };
                self.array_of(parts)
            }
            "replace" => {
                let text = self.strings.get(id).cloned().unwrap_or_default();
                let first = args.first().copied().unwrap_or(Value::Undefined);
                let second = args.get(1).copied().unwrap_or(Value::Undefined);
                let is_cb = matches!(second, Value::Function(_) | Value::Builtin(_));

                if let Value::Object(obj_id) = first
                    && let Some((pattern, flags)) = self.regexp_parts(obj_id)
                {
                    let re = build_js_regex(&pattern, &flags)?;
                    let global = flags.contains('g');
                    let mut out = String::with_capacity(text.len());
                    let mut last = 0usize;
                    let mut count = 0usize;
                    let repl_str = if is_cb {
                        None
                    } else {
                        Some(self.to_string(second)?)
                    };
                    for caps in re.captures_iter(&text) {
                        let Some(m) = caps.get(0) else {
                            continue;
                        };
                        out.push_str(&text[last..m.start()]);
                        if is_cb {
                            let mut cb_args = Vec::with_capacity(caps.len() + 2);
                            for gi in 0..caps.len() {
                                match caps.get(gi) {
                                    Some(g) => cb_args.push(self.intern(g.as_str())?),
                                    None => cb_args.push(Value::Undefined),
                                }
                            }
                            cb_args.push(Value::Num(m.start() as f64));
                            cb_args.push(Value::Str(id));
                            let res = self.call_value(second, cb_args)?;
                            out.push_str(&self.to_string(res)?);
                        } else if let Some(ref rep) = repl_str {
                            append_js_replacement(&mut out, rep, &caps, &text, m.start(), m.end());
                        }
                        if out.len() > MAX_STRING {
                            return Err(EvalError::Budget);
                        }
                        last = m.end();
                        count += 1;
                        if !global || count > 100_000 {
                            break;
                        }
                    }
                    out.push_str(&text[last..]);
                    return self.intern(&out);
                }

                let needle = self.to_string(first)?;
                if is_cb {
                    if let Some(pos) = text.find(&needle) {
                        let m_val = self.intern(&needle)?;
                        let res = self.call_value(
                            second,
                            vec![m_val, Value::Num(pos as f64), Value::Str(id)],
                        )?;
                        let rep = self.to_string(res)?;
                        let mut out = String::with_capacity(text.len() + rep.len());
                        out.push_str(&text[..pos]);
                        out.push_str(&rep);
                        out.push_str(&text[pos + needle.len()..]);
                        return self.intern(&out);
                    }
                    return self.intern(&text);
                }
                let replacement = self.to_string(second)?;
                let out = text.replacen(&needle, &replacement, 1);
                self.intern(&out)
            }
            // Annex B HTML wrapper methods. JSFuck calls these on the empty
            // string to synthesize markup such as `<font color="undefined">`
            // and then indexes into it for characters it cannot spell
            // directly. The argument uses the ordinary `ToString` rule, so an
            // omitted argument is the text `undefined`.
            "anchor" | "link" | "fontcolor" | "fontsize" => {
                let (tag, attribute) = match name {
                    "anchor" => ("a", "name"),
                    "link" => ("a", "href"),
                    "fontcolor" => ("font", "color"),
                    _ => ("font", "size"),
                };
                let argument = self.to_string(args.first().copied().unwrap_or(Value::Undefined))?;
                let escaped = argument.replace('"', "&quot;");
                let text = self.strings.get(id).cloned().unwrap_or_default();
                self.intern(&format!("<{tag} {attribute}=\"{escaped}\">{text}</{tag}>"))
            }
            "big" | "blink" | "bold" | "fixed" | "italics" | "small" | "strike" | "sub" | "sup" => {
                let tag = match name {
                    "big" => "big",
                    "blink" => "blink",
                    "bold" => "b",
                    "fixed" => "tt",
                    "italics" => "i",
                    "small" => "small",
                    "strike" => "strike",
                    "sub" => "sub",
                    _ => "sup",
                };
                let text = self.strings.get(id).cloned().unwrap_or_default();
                self.intern(&format!("<{tag}>{text}</{tag}>"))
            }
            _ => Err(EvalError::unsupported("string method")),
        }
    }

    pub(crate) fn dataview_method(
        &mut self,
        id: usize,
        name: &str,
        args: Vec<Value>,
    ) -> Result<Value, EvalError> {
        let Some(dv) = self.dataviews.get(id).copied() else {
            return Err(EvalError::unsupported("unknown DataView"));
        };
        if args.iter().any(|v| Self::is_unknown(*v)) {
            return Err(EvalError::unsupported("DataView op on unknown"));
        }
        let off = args
            .first()
            .map_or(0, |v| self.to_number(*v).max(0.0).trunc() as usize);
        let little = match args.get(1).copied() {
            Some(v) => self.try_truthy(v)?,
            None => false,
        };
        let set_little = match args.get(2).copied() {
            Some(v) => self.try_truthy(v)?,
            None => false,
        };
        let read_slice = |len: usize| -> Result<&[u8], EvalError> {
            let start = dv.byte_offset.checked_add(off).ok_or(EvalError::Budget)?;
            let end = start.checked_add(len).ok_or(EvalError::Budget)?;
            if off.saturating_add(len) > dv.byte_length {
                return Err(EvalError::unsupported("DataView read OOB"));
            }
            self.bytes
                .get(dv.bytes_id)
                .and_then(|b| b.get(start..end))
                .ok_or_else(|| EvalError::unsupported("DataView read OOB"))
        };
        let write_slice = |machine: &mut Self, bytes: &[u8]| -> Result<Value, EvalError> {
            let len = bytes.len();
            let start = dv.byte_offset.checked_add(off).ok_or(EvalError::Budget)?;
            let end = start.checked_add(len).ok_or(EvalError::Budget)?;
            if off.saturating_add(len) > dv.byte_length {
                return Err(EvalError::unsupported("DataView write OOB"));
            }
            machine.snapshot_bytes(dv.bytes_id);
            let slot = machine
                .bytes
                .get_mut(dv.bytes_id)
                .and_then(|b| b.get_mut(start..end))
                .ok_or_else(|| EvalError::unsupported("DataView write OOB"))?;
            slot.copy_from_slice(bytes);
            Ok(Value::Undefined)
        };
        match name {
            "getUint8" => Ok(Value::Num(f64::from(read_slice(1)?[0]))),
            "getInt8" => Ok(Value::Num(f64::from(read_slice(1)?[0] as i8))),
            "getUint16" => {
                let s = read_slice(2)?;
                let b = [s[0], s[1]];
                Ok(Value::Num(f64::from(if little {
                    u16::from_le_bytes(b)
                } else {
                    u16::from_be_bytes(b)
                })))
            }
            "getInt16" => {
                let s = read_slice(2)?;
                let b = [s[0], s[1]];
                Ok(Value::Num(f64::from(if little {
                    i16::from_le_bytes(b)
                } else {
                    i16::from_be_bytes(b)
                })))
            }
            "getUint32" => {
                let s = read_slice(4)?;
                let b = [s[0], s[1], s[2], s[3]];
                Ok(Value::Num(f64::from(if little {
                    u32::from_le_bytes(b)
                } else {
                    u32::from_be_bytes(b)
                })))
            }
            "getInt32" => {
                let s = read_slice(4)?;
                let b = [s[0], s[1], s[2], s[3]];
                Ok(Value::Num(f64::from(if little {
                    i32::from_le_bytes(b)
                } else {
                    i32::from_be_bytes(b)
                })))
            }
            "setUint8" | "setInt8" => {
                let val = crate::util::to_int32(
                    self.to_number(args.get(1).copied().unwrap_or(Value::Undefined)),
                ) as u8;
                write_slice(self, &[val])
            }
            "setUint16" | "setInt16" => {
                let val = crate::util::to_int32(
                    self.to_number(args.get(1).copied().unwrap_or(Value::Undefined)),
                ) as u16;
                let b = if set_little {
                    val.to_le_bytes()
                } else {
                    val.to_be_bytes()
                };
                write_slice(self, &b)
            }
            "setUint32" | "setInt32" => {
                let val = crate::util::to_int32(
                    self.to_number(args.get(1).copied().unwrap_or(Value::Undefined)),
                ) as u32;
                let b = if set_little {
                    val.to_le_bytes()
                } else {
                    val.to_be_bytes()
                };
                write_slice(self, &b)
            }
            _ => Err(EvalError::unsupported("DataView method")),
        }
    }

    pub(crate) fn regexp_parts(&self, id: usize) -> Option<(String, String)> {
        let map = self.objects.get(id)?;
        let Value::Str(pat_id) = *map.get("__regexp_pattern__")? else {
            return None;
        };
        let Value::Str(flag_id) = *map.get("__regexp_flags__")? else {
            return None;
        };
        Some((
            self.strings.get(pat_id)?.clone(),
            self.strings.get(flag_id)?.clone(),
        ))
    }
}

pub(crate) fn build_js_regex(pattern: &str, flags: &str) -> Result<regex::Regex, EvalError> {
    regex::RegexBuilder::new(pattern)
        .size_limit(256 * 1024)
        .dfa_size_limit(256 * 1024)
        .case_insensitive(flags.contains('i'))
        .multi_line(flags.contains('m'))
        .dot_matches_new_line(flags.contains('s'))
        .build()
        .map_err(|_| EvalError::unsupported("regexp pattern"))
}

fn append_js_replacement(
    out: &mut String,
    rep: &str,
    caps: &regex::Captures<'_>,
    whole: &str,
    start: usize,
    end: usize,
) {
    if !rep.contains('$') {
        out.push_str(rep);
        return;
    }
    let bytes = rep.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'$' => {
                    out.push('$');
                    i += 2;
                    continue;
                }
                b'&' => {
                    if let Some(m) = caps.get(0) {
                        out.push_str(m.as_str());
                    }
                    i += 2;
                    continue;
                }
                b'`' => {
                    out.push_str(&whole[..start]);
                    i += 2;
                    continue;
                }
                b'\'' => {
                    out.push_str(&whole[end..]);
                    i += 2;
                    continue;
                }
                b'0'..=b'9' => {
                    let mut num = (bytes[i + 1] - b'0') as usize;
                    let mut advance = 2;
                    if i + 2 < bytes.len() && bytes[i + 2].is_ascii_digit() {
                        let two = num * 10 + (bytes[i + 2] - b'0') as usize;
                        if two < caps.len() {
                            num = two;
                            advance = 3;
                        }
                    }
                    if num > 0 && num < caps.len() {
                        if let Some(g) = caps.get(num) {
                            out.push_str(g.as_str());
                        }
                        i += advance;
                        continue;
                    }
                }
                _ => {}
            }
        }
        let Some(ch) = rep[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
}
