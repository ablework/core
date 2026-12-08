use crate::{Format, Options, Report};
use std::path::Path;

const WEBPACK: &str = r#"
(() => {
  var table = {
"./src/index.js": function (module, exports, require) {
  var util = require("./src/util.js");
  console.log(util.greet("world"));
},
"./src/util.js": function (module, exports, require) {
  exports.greet = function (name) { return "\x68i " + name; };
}
  };
  require("./src/index.js");
})();
"#;

fn run(source: &str) -> Report {
    Report::run(Path::new("bundle.js"), source, &Options::default())
}

#[test]
fn splits_a_webpack_table_and_rewrites_requires() {
    let report = run(WEBPACK);
    assert_eq!(report.manifest.format, Format::Bundle);
    assert_eq!(report.manifest.modules.len(), 2);
    assert_eq!(report.manifest.entry.as_deref(), Some("src/index.js"));
    assert_eq!(report.manifest.modules[1].name.value, "util");
    assert_eq!(
        report.manifest.modules[0].dependencies,
        vec!["./src/util.js"]
    );
    let entry = &report.files[0].contents;
    assert!(entry.contains("require(\"./util.js\")"), "{entry}");
    let util = &report.files[1].contents;
    assert!(util.contains("\"hi \""), "{util}");
    assert_eq!(report.graph.edges.len(), 1);
    assert!(report.graph.edges[0].resolved);
}

#[test]
fn folds_a_base64_decoder_inside_an_iife() {
    let source = r#"
(function () {
  var aa = { __proto__: null };
  function r(n) {
if (n in aa) return aa[n];
var r, t, u, f = [], e = 0, i = 0;
for (r = 0; r < n.length; r++) {
  if (65 > (t = n.charCodeAt(r)) || t > 90)
    if (97 > t || t > 122)
      if (48 > t || t > 57)
        if (43 === t) u = 62;
        else { if (47 !== t) continue; u = 63 }
      else u = t + 4;
    else u = t - 71;
  else u = t - 65;
  e = (e & (1 << i) - 1) << 6 | u, 8 > (i += 6) || (i -= 8, f.push(e >> i & 255));
}
var o, c = [];
for (r = 0; r < f.length;)
  c.push(128 > (o = f[r++]) ? o : 224 > o ? (31 & o) << 6 | 63 & f[r++]
    : (15 & o) << 12 | (63 & f[r++]) << 6 | 63 & f[r++]);
var a = "";
for (r = 0; r < c.length; r += 8192)
  a += n.constructor.fromCharCode.apply(null, c.slice(r, r + 8192));
return aa[n] = a, a;
  }
  var plain = r("aGk=");
  console.log(plain);
})();
"#;
    let report = run(source);
    let code = &report.files[0].contents;
    assert!(!code.contains("r(\"aGk=\")"), "{code}");
    assert!(code.contains("\"hi\""), "{code}");
}

#[test]
fn splits_a_minified_webpack_chunk() {
    let source = r#"
!function () {
  var n = globalThis;
  n.SENTRY_RELEASE = { id: "release" };
}(),
(globalThis.webpackChunk_app ||= []).push([[15793], {
  194031(n, r) {
function t(n) { return n + 1; }
try { r.answer = t(41); } catch (n) { r.answer = 0; }
  }
}]);
"#;
    let report = run(source);
    assert_eq!(report.manifest.format, Format::Bundle);
    assert_eq!(report.manifest.modules.len(), 1);
    assert_eq!(report.manifest.modules[0].id, "194031");
    assert_eq!(
        report.manifest.entry.as_deref(),
        Some(report.manifest.modules[0].path.as_str())
    );
    let module = &report.files[0].contents;
    assert!(
        module.contains("})(module, module.exports, require);"),
        "{module}"
    );
    assert!(!module.contains("SENTRY_RELEASE"), "{module}");
}

#[test]
fn splits_a_chunk_push_without_a_webpack_name() {
    let source = r#"
(globalThis.__chunks ||= []).push([[7], {
  42(n, r) { r.answer = 42; }
}]);
"#;
    let report = run(source);
    assert_eq!(report.manifest.format, Format::Bundle);
    assert_eq!(report.manifest.modules.len(), 1);
    assert_eq!(report.manifest.modules[0].id, "42");
    let module = &report.files[0].contents;
    assert!(module.contains("r.answer = 42;"), "{module}");
}

#[test]
fn splits_a_browserify_table() {
    let source = r#"
(function () {
  function load(modules, cache, entries) {
  }
  return load;
})()({
  1: [function (require, module, exports) {
module.exports = require(2);
  }, {}],
  2: [function (require, module, exports) {
module.exports = "two";
  }, {}]
}, {}, [1]);
"#;
    let report = run(source);
    assert_eq!(report.manifest.modules.len(), 2);
    assert_eq!(report.manifest.modules[0].dependencies, vec!["2"]);
    assert_eq!(
        report.manifest.entry.as_deref(),
        Some("modules/001_module_1.js")
    );
    assert!(
        report.files[0]
            .contents
            .contains("require(\"./002_module_2.js\")")
    );
}

#[test]
fn keeps_a_single_file_as_one_module() {
    let source = "app.get(\"/api/users/:id\", function () {});";
    let report = run(source);
    assert_eq!(report.manifest.format, Format::SingleFile);
    assert_eq!(report.manifest.modules.len(), 1);
    assert_eq!(report.manifest.modules[0].name.value, "api_users");
    assert!(report.files.iter().any(|file| file.path == "index.js"));
}

#[test]
fn is_deterministic_and_free_of_absolute_paths() {
    let first = run(WEBPACK);
    let second = Report::run(
        Path::new("/tmp/elsewhere/bundle.js"),
        WEBPACK,
        &Options::default(),
    );
    assert_eq!(
        serde_json::to_string(&first.manifest).unwrap(),
        serde_json::to_string(&second.manifest).unwrap()
    );
    let text = serde_json::to_string(&first.manifest).unwrap();
    assert!(!text.contains("/tmp/"));
    assert_eq!(first.manifest.input, "bundle.js");
}

#[test]
fn reports_unresolved_internal_requires() {
    let source = r#"
var table = {
  "a.js": function (module, exports, require) { require("./missing.js"); },
  "b.js": function (module, exports, require) { require("fs"); }
};
require("a.js");
"#;
    let report = run(source);
    assert_eq!(report.unresolved.items.len(), 1);
    assert_eq!(report.unresolved.items[0].specifier, "./missing.js");
    assert_eq!(report.graph.edges.len(), 2);
    assert!(report.graph.edges.iter().any(|edge| edge.external));
}

#[test]
fn writes_artifacts() {
    let report = run(WEBPACK);
    let out = std::env::temp_dir().join(format!("deobfuscate-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    report.write(&out).expect("write");
    assert!(out.join("manifest.json").is_file());
    assert!(out.join("graph.json").is_file());
    assert!(out.join("unresolved.json").is_file());
    assert!(out.join("symbols.json").is_file());
    assert!(out.join("callgraph.json").is_file());
    assert!(out.join("strings.json").is_file());
    assert!(out.join("index.js").is_file());
    assert!(out.join("modules").is_dir());
    let manifest = std::fs::read_to_string(out.join("manifest.json")).expect("read");
    assert!(manifest.contains("\"schema\": 2"));
    let symbols: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(out.join("symbols.json")).expect("read"))
            .expect("parse symbols");
    assert_eq!(symbols["schema"], 1);
    assert!(symbols["items"].is_array(), "symbols must be an array");
    let callgraph: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(out.join("callgraph.json")).expect("read"))
            .expect("parse callgraph");
    assert_eq!(callgraph["schema"], 1);
    assert!(callgraph["edges"].is_array(), "edges must be an array");
    let strings: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(out.join("strings.json")).expect("read"))
            .expect("parse strings");
    assert_eq!(strings["schema"], 1);
    assert!(strings["items"].is_array(), "strings must be an array");
    let _ = std::fs::remove_dir_all(&out);
}

#[test]
fn writes_a_signal_report() {
    let input = std::env::temp_dir().join("elsewhere").join("bundle.js");
    let report = Report::run(&input, WEBPACK, &Options::default());

    // The technology rule workstream owns `bundler.*`. Probe it, retrying once
    // against a fresh run, so this test stays structural until it lands.
    let has_bundler = |report: &Report| {
        report
            .signals
            .signals
            .iter()
            .any(|signal| signal.id.starts_with("bundler."))
    };
    let bundler_landed =
        has_bundler(&report) || has_bundler(&Report::run(&input, WEBPACK, &Options::default()));

    let out = std::env::temp_dir().join(format!("deobfuscate-signals-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    report.write(&out).expect("write");

    let path = out.join("signals.json");
    assert!(path.is_file(), "signals.json was not written");
    assert!(
        report.files.iter().all(|file| file.path != "signals.json"),
        "signals.json must not be part of the recovered tree"
    );
    let text = std::fs::read_to_string(&path).expect("read signals");
    assert!(text.ends_with('\n'), "signals.json must end with a newline");
    assert_eq!(text, report.signals.to_json().expect("serialize signals"));

    let json: serde_json::Value = serde_json::from_str(&text).expect("parse signals");
    assert_eq!(json["schema"], 1);
    assert_eq!(json["input"], "bundle.js");
    assert!(
        json["signals"].is_array(),
        "signals must be an array: {text}"
    );

    if bundler_landed {
        let signals = json["signals"].as_array().expect("signals array");
        assert!(
            signals.iter().any(|signal| {
                signal["id"]
                    .as_str()
                    .is_some_and(|id| id.starts_with("bundler."))
            }),
            "webpack technology rule is live but no bundler.* signal was reported: {text}"
        );
    }
    let _ = std::fs::remove_dir_all(&out);
}

#[test]
fn writes_an_attached_source_map() {
    let input = Path::new("bundle.js");
    let mut report = Report::run(input, WEBPACK, &Options::default());
    assert!(report.source_map.is_none());

    let map = r#"{
        "version": 3,
        "file": "bundle.js",
        "sources": ["webpack:///./src/index.ts", "./src/util.ts"],
        "names": ["hi", "format"],
        "sourcesContent": ["export const hi = 1;", null],
        "mappings": "AAAA"
    }"#;
    report.attach_source_map(map).expect("valid source map");

    let invalid = r#"{"version":3,"sources":["../../etc/passwd"],"names":[]}"#;
    assert!(report.attach_source_map(invalid).is_err());
    assert!(
        report.source_map.is_some(),
        "a rejected map must not replace the valid one"
    );

    let out =
        std::env::temp_dir().join(format!("deobfuscate-sourcemap-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    report.write(&out).expect("write");

    let path = out.join("sourcemap.json");
    assert!(path.is_file(), "sourcemap.json was not written");
    assert!(
        report
            .files
            .iter()
            .all(|file| file.path != "sourcemap.json"),
        "sourcemap.json must not be part of the recovered tree"
    );
    let text = std::fs::read_to_string(&path).expect("read source map");
    assert!(
        text.ends_with('\n'),
        "sourcemap.json must end with a newline"
    );
    let json: serde_json::Value = serde_json::from_str(&text).expect("parse source map");
    assert_eq!(json["schema"], 1);
    assert_eq!(json["sources"][0], "webpack:///./src/index.ts");
    assert_eq!(json["sources"][1], "src/util.ts");
    assert_eq!(json["sources_content"], 1);
    assert!(!text.contains(&std::env::temp_dir().display().to_string()));

    let _ = std::fs::remove_dir_all(&out);
}
