//! Shared helpers used by the deobfuscation passes.

use oxc_ast::ast::*;
use oxc_span::Span;

pub fn full_line(source: &str, span: Span) -> Span {
    let start = span.start as usize;
    let end = span.end as usize;
    let line_start = source[..start].rfind('\n').map_or(0, |index| index + 1);
    let prefix = &source[line_start..start];
    let from = if prefix.trim().is_empty() {
        line_start
    } else {
        start
    };

    let line_end = source[end..]
        .find('\n')
        .map_or(source.len(), |index| end + index + 1);
    let suffix = &source[end..line_end];
    let to = if suffix.trim().is_empty() {
        line_end
    } else {
        end
    };
    Span::new(from as u32, to as u32)
}

/// Widens a span to cover an adjacent comma.
///
/// A rotation prologue can be one element of a comma sequence that also
/// defines live code. Removing just the call would leave the comma behind, so
/// the removal span takes the separator with it.
pub fn with_sequence_comma(source: &str, span: Span) -> Span {
    let mut start = span.start as usize;
    let mut end = span.end as usize;
    let after = &source[end..];
    let trimmed = after.trim_start();
    let whitespace = after.len() - trimmed.len();
    if trimmed.starts_with(',') {
        end += whitespace + 1;
    } else {
        let before = &source[..start];
        let trimmed_before = before.trim_end();
        let whitespace = before.len() - trimmed_before.len();
        if trimmed_before.ends_with(',') {
            start -= whitespace + 1;
        }
    }
    Span::new(start as u32, end as u32)
}

pub fn slice(source: &str, span: Span) -> &str {
    let start = span.start as usize;
    let end = span.end as usize;
    if start > end || end > source.len() {
        return "";
    }
    &source[start..end]
}

pub fn static_key(key: &PropertyKey<'_>) -> Option<String> {
    match key {
        PropertyKey::StaticIdentifier(identifier) => Some(identifier.name.as_str().to_owned()),
        PropertyKey::StringLiteral(literal) => literal.value.as_str().map(str::to_owned),
        PropertyKey::NumericLiteral(literal) => Some(format_number(literal.value)),
        _ => None,
    }
}

pub fn static_member_key(expression: &Expression<'_>) -> Option<String> {
    match strip_parens(expression) {
        Expression::StringLiteral(literal) => literal.value.as_str().map(str::to_owned),
        Expression::NumericLiteral(literal) => Some(format_number(literal.value)),
        Expression::UnaryExpression(unary)
            if unary.operator == oxc_syntax::operator::UnaryOperator::UnaryNegation =>
        {
            if let Expression::NumericLiteral(literal) = strip_parens(&unary.argument) {
                Some(format_number(-literal.value))
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn contains(outer: Span, inner: Span) -> bool {
    outer.start <= inner.start && inner.end <= outer.end
}

pub fn assignment_root<'a>(target: &'a AssignmentTarget<'a>) -> Option<&'a str> {
    match target {
        AssignmentTarget::AssignmentTargetIdentifier(identifier) => Some(identifier.name.as_str()),
        AssignmentTarget::StaticMemberExpression(member) => expression_root(&member.object),
        AssignmentTarget::ComputedMemberExpression(member) => expression_root(&member.object),
        _ => None,
    }
}

fn expression_root<'a>(expression: &'a Expression<'a>) -> Option<&'a str> {
    match expression {
        Expression::Identifier(identifier) => Some(identifier.name.as_str()),
        Expression::StaticMemberExpression(member) => expression_root(&member.object),
        Expression::ComputedMemberExpression(member) => expression_root(&member.object),
        Expression::ParenthesizedExpression(paren) => expression_root(&paren.expression),
        _ => None,
    }
}

pub fn to_int32(value: f64) -> i32 {
    if !value.is_finite() || value == 0.0 {
        return 0;
    }
    let value = value.trunc();
    let modulo = value.rem_euclid(4_294_967_296.0);
    if modulo >= 2_147_483_648.0 {
        (modulo - 4_294_967_296.0) as i32
    } else {
        modulo as i32
    }
}

pub fn format_number(value: f64) -> String {
    if value.is_nan() {
        return "NaN".to_owned();
    }
    if value.is_infinite() {
        return if value.is_sign_negative() {
            "-Infinity".to_owned()
        } else {
            "Infinity".to_owned()
        };
    }
    // `(-0).toString()` is "0" in JavaScript.
    if value == 0.0 {
        return "0".to_owned();
    }
    // Integers inside the fixed-notation window print without a decimal point
    // or exponent. The bound is 1e21, the point where JavaScript switches to
    // exponential notation.
    if value.fract() == 0.0 && value.abs() < 1e21 {
        return format!("{value:.0}");
    }
    // Rust's shortest round-trip form and JavaScript's agree for fixed
    // notation. Outside the window JavaScript uses exponential form with a
    // shortest mantissa, so read the exponent from Rust's scientific form and
    // decide which style applies.
    let scientific = format!("{value:e}");
    let Some((mantissa, exponent)) = scientific.split_once('e') else {
        return format!("{value}");
    };
    let Ok(exponent) = exponent.parse::<i32>() else {
        return format!("{value}");
    };
    if (-6..21).contains(&exponent) {
        return format!("{value}");
    }
    // Strip trailing zeros from the mantissa (`1.50e21` -> `1.5e+21`) and add
    // the sign JavaScript requires on a positive exponent.
    let mantissa = if mantissa.contains('.') {
        mantissa.trim_end_matches('0').trim_end_matches('.')
    } else {
        mantissa
    };
    let sign = if exponent >= 0 { "+" } else { "-" };
    format!("{mantissa}e{sign}{}", exponent.abs())
}

//low-k semantic scope check replaces substring scan
pub fn observes_bindings(semantic: &oxc_semantic::Semantic<'_>) -> bool {
    let scoping = semantic.scoping();
    scoping.scope_descendants_from_root().any(|scope| {
        let flags = scoping.scope_flags(scope);
        flags.contains_direct_eval() || flags.is_with()
    })
}

/// True when evaluating `expression` can only read values.
///
/// This is the syntactic half of an evaluation guard: it admits literals,
/// name and member reads, and operators over them, but never a call, write,
/// `new`, or `this`. A caller that has a scope holding the names the
/// expression may read can therefore evaluate it without effects.
///
/// # Not the same predicate as [`crate::analysis::purity_expr::is_pure`]
///
/// [`crate::analysis::purity_expr::is_pure`] answers a different question — "may this
/// expression be *deleted* as a discarded comma arm?" — and the two disagree
/// deliberately, so neither may be substituted for the other:
///
/// | expression | here | `purity_expr::is_pure` |
/// |---|---|---|
/// | bare identifier | `true` (a read of a modelled binding) | `true` only for a host global |
/// | `delete x` | `false` | `false` |
/// | `[...a]` | `false` | `false` |
/// | function/arrow | `false` | `true` (creation is inert) |
///
/// A bare identifier is only safe *here* because the caller has already proven
/// that every name the expression reads is bound in the machine's scope; a
/// discarded arm has no such proof, so the other predicate must answer `false`.
/// The `delete`/spread rows used to disagree in the unsafe direction: this
/// predicate rejected them while `purity_expr` accepted them, which deleted
/// live effects. Both now reject them for the reasons documented there.
pub fn is_pure_expression(expression: &Expression<'_>) -> bool {
    match expression {
        Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_)
        | Expression::BigIntLiteral(_)
        | Expression::Identifier(_) => true,
        Expression::ParenthesizedExpression(paren) => is_pure_expression(&paren.expression),
        Expression::UnaryExpression(unary) => {
            unary.operator != oxc_syntax::operator::UnaryOperator::Delete
                && is_pure_expression(&unary.argument)
        }
        Expression::BinaryExpression(binary) => {
            is_pure_expression(&binary.left) && is_pure_expression(&binary.right)
        }
        Expression::LogicalExpression(logical) => {
            is_pure_expression(&logical.left) && is_pure_expression(&logical.right)
        }
        Expression::ConditionalExpression(conditional) => {
            is_pure_expression(&conditional.test)
                && is_pure_expression(&conditional.consequent)
                && is_pure_expression(&conditional.alternate)
        }
        Expression::SequenceExpression(sequence) => {
            sequence.expressions.iter().all(is_pure_expression)
        }
        Expression::StaticMemberExpression(member) => is_pure_expression(&member.object),
        Expression::ComputedMemberExpression(member) => {
            is_pure_expression(&member.object) && is_pure_expression(&member.expression)
        }
        Expression::TemplateLiteral(template) => {
            template.expressions.iter().all(is_pure_expression)
        }
        Expression::ArrayExpression(array) => array.elements.iter().all(|element| {
            !matches!(element, ArrayExpressionElement::SpreadElement(_))
                && element.as_expression().is_some_and(is_pure_expression)
        }),
        Expression::ObjectExpression(object) => {
            object.properties.iter().all(|property| match property {
                ObjectPropertyKind::ObjectProperty(property) => {
                    !property.computed
                        && !property.method
                        && property.kind == PropertyKind::Init
                        && is_pure_expression(&property.value)
                }
                ObjectPropertyKind::SpreadProperty(_) => false,
            })
        }
        _ => false,
    }
}

pub fn strip_parens<'b, 'a>(mut expr: &'b Expression<'a>) -> &'b Expression<'a> {
    while let Expression::ParenthesizedExpression(p) = expr {
        expr = &p.expression;
    }
    expr
}

pub fn is_identifier_name(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
        return false;
    }
    chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '$')
}

pub fn base64_decode_bytes(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

pub fn is_js_reserved_word(name: &str) -> bool {
    matches!(
        name,
        "abstract"
            | "arguments"
            | "async"
            | "await"
            | "boolean"
            | "break"
            | "byte"
            | "case"
            | "catch"
            | "char"
            | "class"
            | "const"
            | "continue"
            | "debugger"
            | "default"
            | "delete"
            | "do"
            | "double"
            | "else"
            | "enum"
            | "eval"
            | "export"
            | "extends"
            | "false"
            | "final"
            | "finally"
            | "float"
            | "for"
            | "from"
            | "function"
            | "goto"
            | "if"
            | "implements"
            | "import"
            | "in"
            | "instanceof"
            | "int"
            | "interface"
            | "let"
            | "long"
            | "native"
            | "new"
            | "null"
            | "of"
            | "package"
            | "private"
            | "protected"
            | "public"
            | "return"
            | "short"
            | "static"
            | "super"
            | "switch"
            | "synchronized"
            | "this"
            | "throw"
            | "throws"
            | "transient"
            | "true"
            | "try"
            | "typeof"
            | "undefined"
            | "var"
            | "void"
            | "volatile"
            | "while"
            | "with"
            | "yield"
    )
}

pub fn is_standard_global(name: &str) -> bool {
    matches!(
        name,
        "undefined"
            | "NaN"
            | "Infinity"
            | "globalThis"
            | "window"
            | "self"
            | "document"
            | "console"
            | "Object"
            | "Array"
            | "String"
            | "Number"
            | "Boolean"
            | "Function"
            | "Symbol"
            | "BigInt"
            | "Math"
            | "Date"
            | "RegExp"
            | "Error"
            | "TypeError"
            | "RangeError"
            | "SyntaxError"
            | "ReferenceError"
            | "URIError"
            | "EvalError"
            | "JSON"
            | "Promise"
            | "Map"
            | "Set"
            | "WeakMap"
            | "WeakSet"
            | "Proxy"
            | "Reflect"
            | "ArrayBuffer"
            | "SharedArrayBuffer"
            | "DataView"
            | "Uint8Array"
            | "Int8Array"
            | "Uint8ClampedArray"
            | "Uint16Array"
            | "Int16Array"
            | "Uint32Array"
            | "Int32Array"
            | "Float32Array"
            | "Float64Array"
            | "BigInt64Array"
            | "BigUint64Array"
            | "TextEncoder"
            | "TextDecoder"
            | "URL"
            | "URLSearchParams"
            | "Headers"
            | "Request"
            | "Response"
            | "FormData"
            | "AbortController"
            | "AbortSignal"
            | "Blob"
            | "File"
            | "Event"
            | "CustomEvent"
            | "EventTarget"
            | "WebSocket"
            | "XMLHttpRequest"
            | "Worker"
            | "Intl"
            | "WebAssembly"
            | "parseInt"
            | "parseFloat"
            | "isNaN"
            | "isFinite"
            | "atob"
            | "btoa"
            | "encodeURI"
            | "decodeURI"
            | "encodeURIComponent"
            | "decodeURIComponent"
            | "escape"
            | "unescape"
            | "eval"
            | "fetch"
            | "setTimeout"
            | "clearTimeout"
            | "setInterval"
            | "clearInterval"
            | "queueMicrotask"
            | "structuredClone"
            | "performance"
            | "crypto"
            | "navigator"
            | "location"
            | "chrome"
            | "browser"
            | "importScripts"
            | "clients"
            | "registration"
            | "require"
            | "module"
            | "exports"
            | "process"
            | "Buffer"
            | "__dirname"
            | "__filename"
    )
}

pub fn is_constant(expression: &Expression<'_>) -> bool {
    match expression {
        Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_) => true,
        Expression::Identifier(identifier) => {
            matches!(identifier.name.as_str(), "undefined" | "NaN" | "Infinity")
        }
        Expression::ParenthesizedExpression(paren) => is_constant(&paren.expression),
        Expression::UnaryExpression(unary) => {
            unary.operator != oxc_syntax::operator::UnaryOperator::Delete
                && is_constant(&unary.argument)
        }
        Expression::BinaryExpression(binary) => {
            is_constant(&binary.left) && is_constant(&binary.right)
        }
        Expression::TemplateLiteral(template) => template.expressions.iter().all(is_constant),
        _ => false,
    }
}
