//! Browser extension (Chrome MV2/MV3 & Firefox WebExtensions) naming and usage hints.
//!
//! Covers `chrome.*` / `browser.*` privileged APIs (`runtime`, `storage`,
//! `tabs`, `cookies`, `scripting`, `webRequest`, `declarativeNetRequest`,
//! `windows`, `alarms`). Enabled via `--profile webext` or automatically when
//! deobfuscating an extension archive/directory with `manifest.json`.

use oxc_ast::ast::CallExpression;

pub(crate) fn infer_member_call_name(
    owner: Option<&str>,
    prop: &str,
    _call: &CallExpression<'_>,
) -> Option<&'static str> {
    if let Some(owner) = owner {
        match (owner, prop) {
            ("tabs", "query") => return Some("tabs"),
            ("tabs", "get" | "create" | "update") => return Some("tab"),
            ("cookies", "getAll") => return Some("cookies"),
            ("cookies", "get" | "set") => return Some("cookie"),
            ("runtime", "connect" | "connectNative") => return Some("port"),
            ("runtime", "getManifest") => return Some("manifest"),
            ("runtime", "getURL") => return Some("assetUrl"),
            ("runtime", "sendMessage" | "sendNativeMessage") => return Some("reply"),
            ("local" | "sync" | "session" | "managed", "get") => return Some("stored"),
            ("windows", "getCurrent" | "getLastFocused" | "create") => return Some("win"),
            ("windows", "getAll") => return Some("windows"),
            ("alarms", "getAll") => return Some("alarms"),
            ("bookmarks", "getTree" | "search") => return Some("bookmarks"),
            ("history", "search") => return Some("historyItems"),
            ("scripting", "executeScript") => return Some("injectResults"),
            _ => {}
        }
    }
    match prop {
        "getManifest" => Some("manifest"),
        "getURL" => Some("assetUrl"),
        "sendNativeMessage" => Some("nativeReply"),
        _ => None,
    }
}
