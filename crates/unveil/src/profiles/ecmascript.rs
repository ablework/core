//! Pure ECMAScript standard-library naming hints.
//!
//! Contains only standard ECMA-262 constructors, methods, and properties — no
//! browser DOM, Web Platform, or frontend framework assumptions.

use oxc_ast::ast::CallExpression;

use super::UsageKind;

pub(crate) fn infer_ctor_name(ctor: &str) -> Option<&'static str> {
    Some(match ctor {
        "Uint8Array" | "Int8Array" | "Uint16Array" | "Uint32Array" | "Uint8ClampedArray" => "bytes",
        "ArrayBuffer" => "buf",
        "DataView" => "view",
        "RegExp" => "regex",
        "Date" => "date",
        "Map" => "map",
        "Set" => "set",
        "WeakMap" => "weakMap",
        "WeakSet" => "weakSet",
        "Promise" => "promise",
        "Error" | "TypeError" | "RangeError" | "SyntaxError" => "err",
        _ => return None,
    })
}

pub(crate) fn infer_builtin_alias_name(prop: &str) -> Option<&'static str> {
    Some(match prop {
        "Number" => "toNumber",
        "Uint8Array" => "uint8Array",
        "Uint32Array" => "uint32Array",
        "Int8Array" => "int8Array",
        "ArrayBuffer" => "arrayBuffer",
        "Date" => "dateCtor",
        "Math" => "math",
        "Array" => "arrayCtor",
        "Object" => "objectCtor",
        "String" => "stringCtor",
        "RegExp" => "regExpCtor",
        "Promise" => "promiseCtor",
        "JSON" => "jsonApi",
        "Reflect" => "reflectApi",
        "Proxy" => "proxyCtor",
        _ => return None,
    })
}

pub(crate) fn infer_static_member_alias(owner: &str, prop: &str) -> Option<&'static str> {
    Some(match (owner, prop) {
        ("Array", "from") => "arrayFrom",
        ("Object", "keys") => "objectKeys",
        ("Object", "assign") => "objectAssign",
        ("Date", "now") => "dateNow",
        _ => return None,
    })
}

pub(crate) fn infer_ident_call_name(name: &str) -> Option<&'static str> {
    Some(match name {
        "encodeURIComponent" => "encoded",
        "decodeURIComponent" => "decoded",
        _ => return None,
    })
}

pub(crate) fn infer_member_call_name(
    owner: Option<&str>,
    prop: &str,
    _call: &CallExpression<'_>,
) -> Option<&'static str> {
    if let Some(owner) = owner {
        match (owner, prop) {
            ("JSON", "parse") => return Some("parsed"),
            ("JSON", "stringify") => return Some("json"),
            ("Date", "now") => return Some("now"),
            ("Object", "keys") => return Some("keys"),
            ("Object", "values") => return Some("values"),
            ("Object", "entries") => return Some("entries"),
            ("Array", "from") => return Some("items"),
            _ => {}
        }
    }
    match prop {
        "matchAll" => Some("matches"),
        _ => None,
    }
}

pub(crate) fn classify_member_usage(prop: &str) -> Option<UsageKind> {
    Some(match prop {
        "getTime" | "toISOString" | "getUTCFullYear" | "getTimezoneOffset" | "getFullYear" => {
            UsageKind::Date
        }
        "exec" | "test" => UsageKind::RegExp,
        "charCodeAt" | "charAt" | "substring" | "startsWith" | "endsWith" | "trim" | "split"
        | "toLowerCase" | "toUpperCase" | "padStart" | "padEnd" | "codePointAt" => {
            UsageKind::String
        }
        "push" | "pop" | "shift" | "unshift" | "splice" | "join" => UsageKind::Array,
        "then" | "finally" => UsageKind::Promise,
        "has" | "get" => UsageKind::MapGetHas,
        "set" => UsageKind::MapSet,
        _ => return None,
    })
}
