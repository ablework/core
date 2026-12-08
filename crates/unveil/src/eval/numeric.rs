use super::*;

pub(crate) fn number_to_string(value: f64, radix: f64) -> Result<String, EvalError> {
    if value.is_nan() {
        return Ok("NaN".to_owned());
    }
    if value.is_infinite() {
        return Ok(if value.is_sign_negative() {
            "-Infinity".to_owned()
        } else {
            "Infinity".to_owned()
        });
    }
    let radix = if radix.is_nan() { 10.0 } else { radix };
    if radix == 10.0 {
        return Ok(crate::util::format_number(value));
    }
    if !(2.0..=36.0).contains(&radix) || radix.fract() != 0.0 {
        return Err(EvalError::unsupported("number radix"));
    }
    // Beyond 2^53 an integer is not exactly representable, and fractional
    // output in an arbitrary radix is not modelled.
    if value.fract() != 0.0 || value.abs() > 9_007_199_254_740_992.0 {
        return Err(EvalError::unsupported("number toString"));
    }
    let mut magnitude = value.abs() as u64;
    if magnitude == 0 {
        return Ok("0".to_owned());
    }
    let radix = radix as u64;
    let mut digits = Vec::new();
    while magnitude > 0 {
        let digit = (magnitude % radix) as u8;
        digits.push(if digit < 10 {
            b'0' + digit
        } else {
            b'a' + digit - 10
        });
        magnitude /= radix;
    }
    if value.is_sign_negative() {
        digits.push(b'-');
    }
    digits.reverse();
    String::from_utf8(digits).map_err(|_| EvalError::unsupported("number digits"))
}

pub(crate) fn math_builtin(name: &str) -> Option<Builtin> {
    Some(match name {
        "abs" => Builtin::MathAbs,
        "floor" => Builtin::MathFloor,
        "ceil" => Builtin::MathCeil,
        "round" => Builtin::MathRound,
        "trunc" => Builtin::MathTrunc,
        "min" => Builtin::MathMin,
        "max" => Builtin::MathMax,
        "pow" => Builtin::MathPow,
        "sqrt" => Builtin::MathSqrt,
        "imul" => Builtin::MathImul,
        "sign" => Builtin::MathSign,
        "log" => Builtin::MathLog,
        _ => return None,
    })
}

pub(crate) fn parse_index(name: &str) -> Option<usize> {
    if name.is_empty() || !name.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    name.parse().ok()
}

pub(crate) fn normalize_index(value: Option<Value>, default: usize, len: usize) -> usize {
    let Some(value) = value else {
        return default;
    };
    let number = match value {
        Value::Num(number) => number,
        _ => return default,
    };
    if number.is_nan() {
        return 0;
    }
    if number < 0.0 {
        (len as f64 + number).max(0.0) as usize
    } else {
        (number as usize).min(len)
    }
}

pub(crate) fn parse_number(text: &str) -> f64 {
    let text = text.trim();
    if text.is_empty() {
        return 0.0;
    }
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return f64::NAN;
        }
        return u64::from_str_radix(hex, 16).map_or(f64::NAN, |value| value as f64);
    }
    if let Some(binary) = text.strip_prefix("0b").or_else(|| text.strip_prefix("0B")) {
        if binary.is_empty() || !binary.bytes().all(|b| matches!(b, b'0' | b'1')) {
            return f64::NAN;
        }
        return u64::from_str_radix(binary, 2).map_or(f64::NAN, |value| value as f64);
    }
    if let Some(octal) = text.strip_prefix("0o").or_else(|| text.strip_prefix("0O")) {
        if octal.is_empty() || !octal.bytes().all(|b| matches!(b, b'0'..=b'7')) {
            return f64::NAN;
        }
        return u64::from_str_radix(octal, 8).map_or(f64::NAN, |value| value as f64);
    }
    match text {
        "Infinity" | "+Infinity" => f64::INFINITY,
        "-Infinity" => f64::NEG_INFINITY,
        // Rust's `f64::from_str` accepts `"inf"`, `"infinity"`, and `"nan"`
        // case-insensitively, whereas ECMA-262 `StringNumericLiteral` rejects all of them.
        other => {
            if other
                .bytes()
                .any(|b| b.is_ascii_alphabetic() && !matches!(b, b'e' | b'E'))
            {
                return f64::NAN;
            }
            other.parse().unwrap_or(f64::NAN)
        }
    }
}

/// `parseInt(string, radix)` with the specification's argument order.
///
/// Two details of the spec are easy to lose and both change folded values:
///
/// 1. `ToInt32(radix)` wraps, it does not truncate into range. `4096` stays
///    `4096` (out of range, so `NaN`), but `4294967296` wraps to `0`, which the
///    spec then treats as "absent" and substitutes `10`.
/// 2. `stripPrefix` — the rule that removes a leading `0x` — is true only when
///    the radix argument is absent (`0`) or exactly `16`. With an explicit
///    `10`, `parseInt("0x10", 10)` parses `0` and stops at `x`, so the result
///    is `0`, not `16`. The previous version stripped the prefix for radix 10
///    and folded `16`, which silently changed every constant built that way.
///
/// The sign is applied after the digit scan, so `parseInt("-0x10")` is `-16`
/// and `parseInt("-")` is `NaN`.
pub(crate) fn parse_int(text: &str, radix: f64) -> f64 {
    let text = text.trim_start();
    let (sign, text) = match text.strip_prefix('-') {
        Some(rest) => (-1.0, rest),
        None => (1.0, text.strip_prefix('+').unwrap_or(text)),
    };
    let mut text = text;

    // Step 5-9 of the spec: coerce the radix, then decide whether a `0x`
    // prefix is stripped and which radix actually drives the scan.
    let requested = crate::util::to_int32(radix);
    let mut strip_prefix = true;
    let mut radix = 10.0f64;
    if requested != 0 && !(2..=36).contains(&requested) {
        return f64::NAN;
    }
    if requested != 0 {
        // Only an explicit 16 strips the prefix; every other explicit radix
        // keeps it and therefore stops at the `x`.
        strip_prefix = requested == 16;
        radix = f64::from(requested);
    }
    if strip_prefix && (text.starts_with("0x") || text.starts_with("0X")) {
        text = &text[2..];
        radix = 16.0;
    }
    let radix = radix as u32;
    let mut value: f64 = 0.0;
    let mut digits = 0usize;
    for ch in text.chars() {
        let Some(digit) = ch.to_digit(radix) else {
            break;
        };
        value = value * f64::from(radix) + f64::from(digit);
        digits += 1;
    }
    if digits == 0 { f64::NAN } else { sign * value }
}

pub(crate) fn parse_float(text: &str) -> f64 {
    let text = text.trim_start();
    if text.starts_with("Infinity") || text.starts_with("+Infinity") {
        return f64::INFINITY;
    }
    if text.starts_with("-Infinity") {
        return f64::NEG_INFINITY;
    }
    let bytes = text.as_bytes();
    let mut end = 0usize;
    let mut seen_digit = false;
    let mut seen_dot = false;
    let mut seen_exp = false;
    let mut exp_digits = false;
    let mut before_exp = 0usize;
    for (index, byte) in bytes.iter().enumerate() {
        match byte {
            b'0'..=b'9' => {
                seen_digit = true;
                if seen_exp {
                    exp_digits = true;
                }
                end = index + 1;
            }
            b'+' | b'-' if index == 0 => {}
            b'+' | b'-' if seen_exp && matches!(bytes.get(index - 1), Some(b'e' | b'E')) => {}
            b'.' if !seen_dot && !seen_exp => {
                seen_dot = true;
                if seen_digit {
                    end = index + 1;
                }
            }
            b'e' | b'E' if !seen_exp && seen_digit => {
                seen_exp = true;
                before_exp = end;
            }
            _ => break,
        }
    }
    if seen_exp && !exp_digits {
        end = before_exp;
    }
    text[..end].parse().unwrap_or(f64::NAN)
}

pub(crate) fn to_uint32(value: f64) -> u32 {
    if !value.is_finite() || value == 0.0 {
        return 0;
    }
    value.trunc().rem_euclid(4_294_967_296.0) as u32
}

pub(crate) fn js_round(value: f64) -> f64 {
    if !value.is_finite() {
        return value;
    }
    let floor = value.floor();
    if value - floor >= 0.5 {
        floor + 1.0
    } else {
        floor
    }
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub(crate) fn base64_decode_bytes(text: &str) -> Option<Vec<u8>> {
    let mut cleaned = Vec::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_whitespace() {
            continue;
        }
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => 64,
            _ => return None,
        };
        cleaned.push(value);
    }
    let mut out = Vec::with_capacity(cleaned.len() * 3 / 4);
    let mut chunk = [0u8; 4];
    let mut index = 0;
    for value in cleaned {
        if value == 64 {
            break;
        }
        chunk[index] = value;
        index += 1;
        if index == 4 {
            let a = u32::from(chunk[0]);
            let b = u32::from(chunk[1]);
            let c = u32::from(chunk[2]);
            let d = u32::from(chunk[3]);
            out.push(((a << 2) | (b >> 4)) as u8);
            out.push((((b & 0b1111) << 4) | (c >> 2)) as u8);
            out.push((((c & 0b11) << 6) | d) as u8);
            index = 0;
        }
    }
    if index >= 2 {
        let a = u32::from(chunk[0]);
        let b = u32::from(chunk[1]);
        out.push(((a << 2) | (b >> 4)) as u8);
    }
    if index >= 3 {
        let b = u32::from(chunk[1]);
        let c = u32::from(chunk[2]);
        out.push((((b & 0b1111) << 4) | (c >> 2)) as u8);
    }
    Some(out)
}

pub(crate) fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn base64_encode(bytes: &[u8]) -> Option<String> {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        out.push(BASE64[(first >> 2) as usize] as char);
        out.push(BASE64[(((first & 0b11) << 4) | (second >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(BASE64[(((second & 0b1111) << 2) | (third >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(BASE64[(third & 0b111111) as usize] as char);
        } else {
            out.push('=');
        }
    }
    Some(out)
}

/// Decodes percent-encoded UTF-8, returning `None` for the malformed input
/// `decodeURIComponent` rejects with a `URIError`.
pub(crate) fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'%' {
            out.push(bytes[index]);
            index += 1;
            continue;
        }
        let hex = text.get(index + 1..index + 3)?;
        if !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        out.push(u8::from_str_radix(hex, 16).ok()?);
        index += 3;
    }
    String::from_utf8(out).ok()
}

pub(crate) fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
            )
        {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub(crate) fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let chars: Vec<char> = text.chars().collect();
    let mut index = 0;
    while index < chars.len() {
        if chars[index] == '%' && index + 1 < chars.len() {
            if chars.get(index + 1) == Some(&'u')
                && let Some(hex) = chars.get(index + 2..index + 6)
                && let Ok(code) = u32::from_str_radix(&hex.iter().collect::<String>(), 16)
                && let Some(ch) = char::from_u32(code)
            {
                out.push(ch);
                index += 6;
                continue;
            }
            if let Some(hex) = chars.get(index + 1..index + 3)
                && let Ok(code) = u32::from_str_radix(&hex.iter().collect::<String>(), 16)
            {
                out.push(char::from(code as u8));
                index += 3;
                continue;
            }
        }
        out.push(chars[index]);
        index += 1;
    }
    out
}

pub(crate) fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        let code = u32::from(ch);
        if ch.is_ascii_alphanumeric() || matches!(ch, '@' | '*' | '_' | '+' | '-' | '.' | '/') {
            out.push(ch);
        } else if code < 256 {
            out.push_str(&format!("%{code:02X}"));
        } else if code <= 0xffff {
            out.push_str(&format!("%u{code:04X}"));
        } else {
            out.push_str(&format!("%u{code:04X}%u{:04X}", 0));
        }
    }
    out
}
