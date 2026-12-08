use std::path::Path;

use crate::Options;
use crate::extract::tests::zip::{build_test_zip, wrap_as_crx3};
use crate::extract::webext::{ExecutionWorld, ExtensionReport};

#[test]
fn deobfuscates_mv3_crx3_extension_and_links_message_bus() {
    let manifest = br#"{
        "manifest_version": 3,
        "name": "Demo Ext",
        "version": "1.2.3",
        "permissions": ["cookies", "storage", "tabs"],
        "host_permissions": ["https://*.example.com/*"],
        "background": { "service_worker": "bg/sw.js" },
        "content_scripts": [
            {
                "matches": ["https://example.com/*"],
                "js": ["content/inject.js"],
                "world": "ISOLATED"
            }
        ],
        "action": { "default_popup": "ui/popup.html" }
    }"#;

    let bg_js = br#"
const _s = ["getAll", "example.com", "pad"];
chrome.runtime.onMessage.addListener(function(m, s, r) {
    const a = chrome.cookies[_s[0]]({ domain: _s[1] });
    return r(a);
});
"#;
    let content_js = br#"
var _t = ["ping"];
function send(x) {
    const a = chrome.runtime.sendMessage({ type: _t[0], val: x });
    return a;
}
console.log(send(chrome.runtime.id));
"#;
    let popup_html = br#"<!doctype html><script src="./popup.js"></script>"#;
    let popup_js = br#"const p = chrome.storage.local.get(["k"]); console.log(p);"#;

    let zip = build_test_zip(&[
        ("manifest.json", manifest),
        ("bg/sw.js", bg_js),
        ("content/inject.js", content_js),
        ("ui/popup.html", popup_html),
        ("ui/popup.js", popup_js),
    ]);
    let crx = wrap_as_crx3(&zip);

    let report =
        ExtensionReport::run_from_archive(Path::new("demo.crx"), &crx, &Options::default())
            .expect("deobfuscate crx");

    assert_eq!(report.summary.manifest.manifest_version, 3);
    assert_eq!(report.summary.manifest.name.as_deref(), Some("Demo Ext"));
    assert_eq!(report.summary.total_scripts, 3);
    assert_eq!(report.summary.total_issues, 0);

    let bg = report
        .summary
        .scripts
        .iter()
        .find(|s| s.path == "bg/sw.js")
        .expect("bg");
    assert_eq!(bg.worlds, vec![ExecutionWorld::Background]);
    assert!(
        bg.privileged_apis
            .iter()
            .any(|a| a == "webext.cookies.getAll"),
        "{:?}",
        bg.privileged_apis
    );
    assert!(
        bg.message_listeners
            .iter()
            .any(|l| l == "runtime.onMessage.addListener")
    );

    let bg_file = report
        .files
        .iter()
        .find(|f| f.path == "bg/sw.js")
        .expect("bg file");
    assert!(
        bg_file.contents.contains("chrome.cookies.getAll"),
        "{}",
        bg_file.contents
    );
    assert!(
        bg_file.contents.contains("const cookies ="),
        "{}",
        bg_file.contents
    );

    let cs = report
        .summary
        .scripts
        .iter()
        .find(|s| s.path == "content/inject.js")
        .expect("cs");
    assert_eq!(cs.worlds, vec![ExecutionWorld::ContentIsolated]);
    assert!(
        cs.dynamic_flags.iter().any(|f| f == "runtime.id"),
        "{:?}",
        cs.dynamic_flags
    );

    let popup = report
        .summary
        .scripts
        .iter()
        .find(|s| s.path == "ui/popup.js")
        .expect("popup");
    assert_eq!(popup.worlds, vec![ExecutionWorld::Popup]);

    assert_eq!(report.summary.message_bus.len(), 1);
    assert_eq!(report.summary.message_bus[0].from, "content/inject.js");
    assert_eq!(report.summary.message_bus[0].to, "bg/sw.js");
    assert_eq!(report.summary.message_bus[0].channel, "message");
}

#[test]
fn audits_static_and_dynamic_dnr_csp_header_stripping() {
    let manifest = br#"{
        "manifest_version": 3,
        "name": "DNR Header Stripper",
        "version": "1.0.0",
        "permissions": ["declarativeNetRequest"],
        "background": { "service_worker": "bg/sw.js" },
        "declarative_net_request": {
            "rule_resources": [
                { "id": "csp", "enabled": true, "path": "rules/csp.json" }
            ]
        }
    }"#;
    let static_rules = br#"[
        {
            "id": 1,
            "action": {
                "type": "modifyHeaders",
                "responseHeaders": [
                    { "header": "Content-Security-Policy", "operation": "remove" },
                    { "header": "X-Test", "operation": "remove" }
                ]
            },
            "condition": { "resourceTypes": ["main_frame"] }
        }
    ]"#;
    let bg_js = br#"
chrome.declarativeNetRequest.updateDynamicRules({
    addRules: [{
        id: 2,
        action: {
            type: "modifyHeaders",
            responseHeaders: [
                { header: "content-security-policy-report-only", operation: "remove" }
            ]
        },
        condition: { resourceTypes: ["main_frame"] }
    }]
});
"#;

    let zip = build_test_zip(&[
        ("manifest.json", manifest),
        ("rules/csp.json", static_rules),
        ("bg/sw.js", bg_js),
    ]);
    let report = ExtensionReport::run_from_archive(Path::new("dnr.crx"), &zip, &Options::default())
        .expect("deobfuscate dnr crx");

    let audit = &report.summary.dnr_header_audit;
    assert!(
        audit.iter().any(|entry| {
            entry.source == "rules/csp.json"
                && !entry.dynamic
                && entry.header.eq_ignore_ascii_case("Content-Security-Policy")
                && entry.operation == "remove"
                && entry.csp
        }),
        "{audit:?}"
    );
    assert!(
        audit.iter().any(|entry| {
            entry.source == "rules/csp.json" && entry.header.eq_ignore_ascii_case("X-Test")
        }),
        "{audit:?}"
    );
    assert!(
        audit.iter().any(|entry| {
            entry.source == "bg/sw.js"
                && entry.dynamic
                && entry
                    .header
                    .eq_ignore_ascii_case("content-security-policy-report-only")
                && entry.operation == "remove"
                && entry.csp
        }),
        "{audit:?}"
    );
}

#[test]
fn classifies_offscreen_user_scripts_and_extracts_inline_scripts() {
    let manifest = br#"{
        "manifest_version": 3,
        "name": "Worlds",
        "version": "1.0.0",
        "background": { "service_worker": "bg/sw.js" },
        "content_scripts": [
            {
                "matches": ["https://example.com/*"],
                "js": ["content/user.js"],
                "world": "USER_SCRIPT"
            }
        ],
        "user_scripts": { "api_script": "userscript/api.js" },
        "action": { "default_popup": "ui/popup.html" }
    }"#;
    let bg_js = br#"
chrome.offscreen.createDocument({
    url: "offscreen/doc.html",
    reasons: ["TEST"],
    justification: "audit"
});
"#;
    let offscreen_html = br#"
<!doctype html><html><body>
<script src="frame.js"></script>
<script>
var _o = ["offscreen-secret"];
console.log(_o[0]);
</script>
</body></html>
"#;
    let frame_js = br#"console.log("frame");"#;
    let user_js = br#"console.log("user");"#;
    let api_js = br#"console.log("api");"#;
    let popup_html = br#"<html><body><script>console.log("popup-inline");</script></body></html>"#;

    let zip = build_test_zip(&[
        ("manifest.json", manifest),
        ("bg/sw.js", bg_js),
        ("offscreen/doc.html", offscreen_html),
        ("offscreen/frame.js", frame_js),
        ("content/user.js", user_js),
        ("userscript/api.js", api_js),
        ("ui/popup.html", popup_html),
    ]);
    let report =
        ExtensionReport::run_from_archive(Path::new("worlds.crx"), &zip, &Options::default())
            .expect("deobfuscate worlds crx");

    let worlds = |path: &str| -> Vec<String> {
        report
            .summary
            .scripts
            .iter()
            .find(|script| script.path == path)
            .map(|script| {
                script
                    .worlds
                    .iter()
                    .map(|world| format!("{world:?}"))
                    .collect()
            })
            .unwrap_or_default()
    };

    assert_eq!(worlds("offscreen/frame.js"), vec!["Offscreen".to_owned()]);
    assert_eq!(
        worlds("offscreen/doc.html#inline-1"),
        vec!["Offscreen".to_owned()]
    );
    assert_eq!(worlds("content/user.js"), vec!["UserScripts".to_owned()]);
    assert_eq!(worlds("userscript/api.js"), vec!["UserScripts".to_owned()]);
    assert_eq!(worlds("ui/popup.html#inline-1"), vec!["Popup".to_owned()]);
    assert!(
        report.files.iter().any(|file| {
            file.path == "offscreen/doc.html#inline-1"
                && file.contents.contains("\"offscreen-secret\"")
        }),
        "{:?}",
        report.files.iter().map(|f| &f.path).collect::<Vec<_>>()
    );
}

#[test]
fn reports_sandbox_eval_bridge_edges() {
    let manifest = br#"{
        "manifest_version": 3,
        "name": "Sandbox Bridge",
        "version": "1.0.0",
        "background": { "service_worker": "bg/sw.js" },
        "sandbox": { "pages": ["sandbox/bridge.html"] }
    }"#;
    let sandbox_html = br#"<html><body><script src="child.js"></script></body></html>"#;
    let child_js = br#"window.parent.postMessage("payload", "*");"#;
    let bg_js = br#"
self.addEventListener("message", function (event) {
    eval(event.data);
});
"#;

    let zip = build_test_zip(&[
        ("manifest.json", manifest),
        ("sandbox/bridge.html", sandbox_html),
        ("sandbox/child.js", child_js),
        ("bg/sw.js", bg_js),
    ]);
    let report =
        ExtensionReport::run_from_archive(Path::new("bridge.crx"), &zip, &Options::default())
            .expect("deobfuscate bridge crx");

    let bridges = &report.summary.sandbox_eval_bridges;
    assert_eq!(bridges.len(), 1, "{bridges:?}");
    let bridge = &bridges[0];
    assert_eq!(bridge.from, "sandbox/child.js");
    assert_eq!(format!("{:?}", bridge.from_world), "Sandbox");
    assert_eq!(bridge.to, "bg/sw.js");
    assert_eq!(format!("{:?}", bridge.to_world), "Background");
    assert_eq!(bridge.eval_api, "eval");
}

#[test]
fn audits_non_js_assets_for_png_exif_locale_scripts_and_wasm() {
    fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut chunk = Vec::new();
        chunk.extend_from_slice(&(data.len() as u32).to_be_bytes());
        chunk.extend_from_slice(kind);
        chunk.extend_from_slice(data);
        chunk.extend_from_slice(&[0; 4]);
        chunk
    }

    let manifest = br#"{
        "manifest_version": 3,
        "name": "Asset Audit",
        "version": "1.0.0"
    }"#;

    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend_from_slice(&png_chunk(b"IHDR", &[0; 13]));
    png.extend_from_slice(&png_chunk(b"IDAT", &[1, 2, 3]));
    png.extend_from_slice(&png_chunk(b"APP1", b"Exif\0\0camera metadata"));
    png.extend_from_slice(&png_chunk(b"IEND", &[]));
    png.extend_from_slice(b"TRAILING-PAYLOAD");

    let locale = br#"{
        "hello": { "message": "hello" },
        "payload": { "message": "eval(atob('cGF5bG9hZA=='))" }
    }"#;
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    wasm.extend_from_slice(&[0x0a, 0x04, 0x01, 0x02, 0x03, 0x04]);

    let zip = build_test_zip(&[
        ("manifest.json", manifest),
        ("assets/icon.png", &png),
        ("_locales/en/messages.json", locale),
        ("wasm/decoder.wasm", &wasm),
    ]);
    let report =
        ExtensionReport::run_from_archive(Path::new("assets.crx"), &zip, &Options::default())
            .expect("deobfuscate asset crx");

    let audit = &report.summary.asset_audit;
    assert!(
        audit.iter().any(|entry| {
            entry.path == "assets/icon.png"
                && entry.kind == "png-exif"
                && entry.detail.contains("Exif")
        }),
        "{audit:?}"
    );
    assert!(
        audit.iter().any(|entry| {
            entry.path == "assets/icon.png"
                && entry.kind == "png-trailing-bytes"
                && entry.detail.contains("16")
        }),
        "{audit:?}"
    );
    assert!(
        audit.iter().any(|entry| {
            entry.path == "_locales/en/messages.json"
                && entry.kind == "locale-json-script"
                && entry.detail.contains("eval(")
        }),
        "{audit:?}"
    );
    assert!(
        audit.iter().any(|entry| {
            entry.path == "wasm/decoder.wasm"
                && entry.kind == "wasm"
                && entry.detail.contains("valid")
        }),
        "{audit:?}"
    );
}

#[test]
fn tracks_privileged_calls_through_aliases_and_reflect_get() {
    let manifest = br#"{
        "manifest_version": 3,
        "name": "Aliases",
        "version": "1.0.0",
        "background": { "service_worker": "bg/sw.js" }
    }"#;
    let bg_js = br#"
var g = chrome;
var cookies = Reflect.get(g, "cookies");
cookies.getAll({ domain: "example.com" });
var runtime = globalThis.browser.runtime;
runtime.sendMessage("ping");
"#;

    let zip = build_test_zip(&[("manifest.json", manifest), ("bg/sw.js", bg_js)]);
    let report =
        ExtensionReport::run_from_archive(Path::new("aliases.crx"), &zip, &Options::default())
            .expect("deobfuscate aliases crx");

    let script = report
        .summary
        .scripts
        .iter()
        .find(|script| script.path == "bg/sw.js")
        .expect("background script record");
    assert!(
        script
            .privileged_apis
            .iter()
            .any(|api| api == "webext.cookies.getAll"),
        "{:?}",
        script.privileged_apis
    );
    assert!(
        script
            .privileged_apis
            .iter()
            .any(|api| api == "webext.runtime.sendMessage"),
        "{:?}",
        script.privileged_apis
    );
    assert!(
        script
            .message_sends
            .iter()
            .any(|api| api == "runtime.sendMessage"),
        "{:?}",
        script.message_sends
    );
}
