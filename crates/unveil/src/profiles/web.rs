//! Browser / Web Platform API naming and usage hints.
//!
//! Covers DOM, Canvas 2D/WebGL, Fetch, URL, WebRTC, Streams, WebSockets, and
//! browser observer APIs. Can be disabled via `ProfileSet::generic()`.

use oxc_ast::ast::{Argument, CallExpression};

use super::UsageKind;

pub(crate) fn infer_global_alias_name(name: &str) -> Option<&'static str> {
    Some(match name {
        "document" => "doc",
        "window" => "win",
        "navigator" => "nav",
        "location" => "loc",
        "performance" => "perf",
        "crypto" => "webCrypto",
        _ => return None,
    })
}

pub(crate) fn infer_ctor_name(ctor: &str) -> Option<&'static str> {
    Some(match ctor {
        "TextEncoder" => "encoder",
        "TextDecoder" => "decoder",
        "URL" => "url",
        "URLSearchParams" => "params",
        "Headers" => "headers",
        "FormData" => "formData",
        "XMLHttpRequest" => "xhr",
        "AbortController" => "controller",
        "WebSocket" => "socket",
        "BroadcastChannel" | "MessageChannel" => "channel",
        "MutationObserver" | "IntersectionObserver" | "ResizeObserver" | "PerformanceObserver" => {
            "observer"
        }
        "RTCPeerConnection" => "peer",
        "ReadableStream" | "WritableStream" | "TransformStream" => "stream",
        "AudioContext" => "audioCtx",
        "Worker" => "worker",
        _ => return None,
    })
}

pub(crate) fn infer_builtin_alias_name(prop: &str) -> Option<&'static str> {
    Some(match prop {
        "TextEncoder" => "textEncoder",
        "TextDecoder" => "textDecoder",
        "RTCPeerConnection" => "rtcPeerCtor",
        "PerformanceObserver" => "perfObserverCtor",
        "MutationObserver" => "mutationObserverCtor",
        "AbortController" => "abortControllerCtor",
        "URL" => "urlCtor",
        "URLSearchParams" => "urlSearchParamsCtor",
        _ => return None,
    })
}

pub(crate) fn infer_ident_call_name(name: &str) -> Option<&'static str> {
    Some(match name {
        "fetch" => "response",
        "atob" => "decoded",
        "btoa" => "encoded",
        "getComputedStyle" => "style",
        _ => return None,
    })
}

pub(crate) fn infer_member_call_name(
    owner: Option<&str>,
    prop: &str,
    call: &CallExpression<'_>,
) -> Option<&'static str> {
    if let Some(owner) = owner {
        match (owner, prop) {
            ("performance", "now") => return Some("now"),
            ("URL", "parse") => return Some("url"),
            ("document", "createElement") => {
                if let Some(Argument::StringLiteral(tag)) = call.arguments.first() {
                    return Some(match tag.value.as_str() {
                        Some("canvas") => "canvas",
                        Some("div") => "div",
                        Some("iframe") => "iframe",
                        Some("script") => "scriptEl",
                        Some("style") => "styleEl",
                        Some("img") => "img",
                        _ => "el",
                    });
                }
                return Some("el");
            }
            ("document", "getElementById") => return Some("el"),
            _ => {}
        }
    }
    Some(match prop {
        "querySelector" => "el",
        "querySelectorAll" => "elements",
        "getContext" => {
            if let Some(Argument::StringLiteral(kind)) = call.arguments.first() {
                match kind.value.as_str() {
                    Some("2d") => "ctx",
                    Some("webgl" | "webgl2" | "experimental-webgl") => "gl",
                    _ => "ctx",
                }
            } else {
                "ctx"
            }
        }
        "json" if call.arguments.is_empty() => "data",
        "text" if call.arguments.is_empty() => "text",
        "arrayBuffer" if call.arguments.is_empty() => "buffer",
        "toDataURL" => "dataUrl",
        "getBoundingClientRect" => "rect",
        "getComputedStyle" => "style",
        "digest" => "digest",
        "createOffer" => "offer",
        "createDataChannel" => "channel",
        _ => return None,
    })
}

pub(crate) fn classify_member_usage(prop: &str) -> Option<UsageKind> {
    Some(match prop {
        "addEventListener"
        | "removeEventListener"
        | "appendChild"
        | "removeChild"
        | "setAttribute"
        | "getAttribute"
        | "querySelector"
        | "querySelectorAll"
        | "classList"
        | "innerHTML"
        | "textContent"
        | "getBoundingClientRect"
        | "insertBefore"
        | "parentNode"
        | "parentElement" => UsageKind::Dom,

        "fillRect"
        | "fillText"
        | "getImageData"
        | "createLinearGradient"
        | "beginPath"
        | "stroke"
        | "measureText"
        | "arc" => UsageKind::Canvas2d,

        "preventDefault" | "stopPropagation" | "stopImmediatePropagation" | "currentTarget" => {
            UsageKind::Event
        }

        "arrayBuffer" | "blob" | "statusText" => UsageKind::Response,

        "pathname" | "hostname" | "searchParams" | "origin" => UsageKind::Url,

        _ => return None,
    })
}
