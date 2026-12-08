use std::fs;

use serde_json::Value;

use crate::env::RuntimeEnv;
use crate::model::VulnClass;
use crate::orchestrator::{ScanOptions, scan_source, scan_target};
use crate::triage::{OutputFormat, render_report};

use super::{build_zip, has_class, temp_workspace, wrap_crx3};

#[test]
fn webext_external_message_unguarded_vs_sender_guarded() {
    let bad = r#"
        chrome.runtime.onMessageExternal.addListener((msg, sender, sendResponse) => {
            chrome.scripting.executeScript({
                target: { tabId: sender.tab.id },
                func: msg.code
            });
            chrome.tabs.update({ url: msg.redirectUrl });
        });
    "#;
    let rep = scan_source("bg.js", bad, &ScanOptions::default(), None, true).unwrap();
    assert_eq!(rep.detected_env, RuntimeEnv::WebExtension);
    assert!(has_class(&rep, VulnClass::ExtensionPrivilegeEscalation));

    let guarded = r#"
        chrome.runtime.onMessageExternal.addListener((msg, sender) => {
            if (sender.id !== "trusted-companion-id") return;
            chrome.tabs.update({ url: msg.redirectUrl });
        });
    "#;
    let safe_rep = scan_source("bg_safe.js", guarded, &ScanOptions::default(), None, true).unwrap();
    assert!(!has_class(
        &safe_rep,
        VulnClass::ExtensionPrivilegeEscalation
    ));
}

#[test]
fn auto_deobfuscate_hex_escaped_dom_xss() {
    let obf = r#"
        var _0xabc = ["\x73\x65\x61\x72\x63\x68", "\x67\x65\x74\x45\x6c\x65\x6d\x65\x6e\x74\x42\x79\x49\x64", "\x76\x69\x65\x77"];
        const q = location[_0xabc[0]];
        document[_0xabc[1]](_0xabc[2]).innerHTML = q;
    "#;
    let rep = scan_source("obf.js", obf, &ScanOptions::default(), None, false).unwrap();
    assert_eq!(rep.summary.files_deobfuscated, 1);
    assert!(has_class(&rep, VulnClass::DomXss));
    assert!(rep.findings.iter().any(|f| f.deobfuscated));
}

#[test]
fn scan_crx3_extension_archive_end_to_end() {
    let dir = temp_workspace("crx3");
    let crx_path = dir.join("sample.crx");
    let manifest = br#"{
        "manifest_version": 3,
        "name": "Sample Vulnerable Ext",
        "version": "1.0.0",
        "background": { "service_worker": "bg.js" },
        "permissions": ["scripting", "tabs"]
    }"#;
    let bg = br#"
        chrome.runtime.onMessageExternal.addListener((msg, sender) => {
            chrome.tabs.update({ url: msg.targetUrl });
        });
    "#;
    let zip = build_zip(&[("manifest.json", manifest), ("bg.js", bg)]);
    let crx = wrap_crx3(&zip);
    fs::write(&crx_path, crx).unwrap();

    let rep = scan_target(&crx_path, &ScanOptions::default()).unwrap();
    let _ = fs::remove_dir_all(&dir);

    assert_eq!(rep.detected_env, RuntimeEnv::WebExtension);
    assert!(rep.notes.iter().any(|n| n.contains("CRX3 identity")));
    assert!(has_class(&rep, VulnClass::ExtensionPrivilegeEscalation));
}

#[test]
fn render_all_triage_formats_including_sarif_code_flows() {
    let code = r#"
        const input = window.location.hash;
        document.getElementById("root").innerHTML = input;
    "#;
    let rep = scan_source("app.js", code, &ScanOptions::default(), None, false).unwrap();

    let pretty = render_report(&rep, OutputFormat::Pretty).unwrap();
    assert!(pretty.contains("geist/dom-xss"));
    assert!(pretty.contains("CWE-79"));

    let md = render_report(&rep, OutputFormat::Markdown).unwrap();
    assert!(md.contains("Bugcrowd VRT"));
    assert!(md.contains("HackerOne Weakness"));
    assert!(md.contains("**Taint & Control Trace:**"));

    let json_text = render_report(&rep, OutputFormat::Json).unwrap();
    let parsed_json: Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(parsed_json["detectedEnv"], "browser");

    let sarif_text = render_report(&rep, OutputFormat::Sarif).unwrap();
    let sarif: Value = serde_json::from_str(&sarif_text).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert!(
        !sarif["runs"][0]["results"][0]["codeFlows"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}
