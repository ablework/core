use std::fs;

use crate::model::VulnClass;
use crate::orchestrator::{ScanOptions, scan_source};
use crate::pack::runner::{run_pack_tests, scaffold_pack};
use crate::pack::{PackFormat, RulePack, RulePackSet};

use super::{has_class, temp_workspace};

#[test]
fn parses_sexp_and_roundtrips_json_losslessly() {
    let sexp = r#"
        ; Sample rulepack
        (pack "acme-test"
          :description "Round-trip check"
          :runtime browser
          (source "window.__BOOTSTRAP__" :label "SSR state")
          (sanitizer "Acme.clean" :cleans (dom-xss))
          (rule "custom/raw-tpl"
            :severity high
            :class dom-xss
            :cwe "CWE-79"
            :when (and (call "Acme.render") (tainted-arg 0 :class dom-xss))
            :message "Untrusted input into Acme.render")
          (test "flags bootstrap state"
            :code "Acme.render(window.__BOOTSTRAP__.msg);"
            :expect ("custom/raw-tpl"))
          (test "suppresses Acme.clean"
            :code "Acme.render(Acme.clean(window.__BOOTSTRAP__.msg));"
            :forbid ("custom/raw-tpl")))
    "#;

    let pack = RulePack::from_str(sexp, PackFormat::Sexp).expect("parse sexp");
    let report = run_pack_tests(&pack).expect("run tests");
    assert_eq!(report.total, 2);
    assert_eq!(report.failed, 0, "cases: {:?}", report.cases);

    let json_text = pack.to_string(PackFormat::Json).expect("to json");
    let from_json = RulePack::from_str(&json_text, PackFormat::Json).expect("parse json");
    assert_eq!(pack, from_json);

    let back_to_sexp = from_json.to_string(PackFormat::Sexp).expect("to sexp");
    let reparsed = RulePack::from_str(&back_to_sexp, PackFormat::Sexp).expect("reparse sexp");
    assert_eq!(pack, reparsed);
}

#[test]
fn custom_source_flows_into_builtin_dom_xss_sink_without_recompiling() {
    let sexp = r#"
        (pack "boot-source" :runtime browser
          (source "window.__BOOT_DATA__" :label "Custom SSR payload"))
    "#;
    let pack = RulePack::from_str(sexp, PackFormat::Sexp).unwrap();
    let opts = ScanOptions {
        packs: RulePackSet::from_pack(pack),
        include_baseline_rules: false,
        ..ScanOptions::default()
    };
    let rep = scan_source(
        "client/boot.js",
        r#"document.getElementById("root").innerHTML = window.__BOOT_DATA__.html;"#,
        &opts,
        None,
        false,
    )
    .unwrap();
    assert!(has_class(&rep, VulnClass::DomXss));
}

#[test]
fn pack_dir_loader_and_scaffold_and_syntax_error_line_col() {
    for tmpl in ["browser", "node", "bun", "electron", "webext"] {
        let generated = scaffold_pack(tmpl, PackFormat::Sexp).expect("scaffold sexp");
        let parsed = RulePack::from_str(&generated, PackFormat::Sexp).expect("parse scaffold");
        let report = run_pack_tests(&parsed).expect("run scaffold tests");
        assert_eq!(
            report.failed, 0,
            "template {tmpl} failed: {:?}",
            report.cases
        );
    }

    // Syntax error reports exact line & column
    let bad_sexp = "(pack \"bad\"\n  (unknown-form 1))";
    let err = RulePack::from_str(bad_sexp, PackFormat::Sexp).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("2:3"), "got: {msg}");

    // Directory loader reads both .geist and .json manifests
    let dir = temp_workspace("pack_dir");
    fs::write(
        dir.join("a.geist"),
        r#"(pack "a" (rule "custom/eval-str" :severity high :when (and (call "runUnsafe") (not (arg-literal 0 "safe"))) :message "unsafe"))"#,
    )
    .unwrap();
    fs::write(
        dir.join("b.json"),
        scaffold_pack("node", PackFormat::Json).unwrap(),
    )
    .unwrap();
    let mut set = RulePackSet::default();
    let loaded = set.load_dir(&dir).unwrap();
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(loaded, 2);
}
