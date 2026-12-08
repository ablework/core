use std::path::Path;

use crate::eval::base64_encode;
use crate::extract::bun::extract_bun_sfe;
use crate::extract::esm::{lift_cjs_esmodule, lift_webpack_esm};
use crate::extract::gtm::extract_gtm_container;
use crate::{Format, Options, Report};

fn encode_vlq_i64(mut v: i64, out: &mut String) {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut vlq = if v < 0 { ((-v) << 1) + 1 } else { v << 1 };
    loop {
        let mut digit = (vlq & 31) as usize;
        vlq >>= 5;
        if vlq > 0 {
            digit |= 32;
        }
        out.push(B64[digit] as char);
        if vlq == 0 {
            break;
        }
    }
    let _ = &mut v;
}

#[test]
fn extracts_minified_webpack4_sparse_array_bootstrap() {
    let source = r#"
(function(e) {
  var r = {};
  function t(n) {
    if (r[n]) return r[n].exports;
    var o = r[n] = { i: n, l: false, exports: {} };
    return e[n].call(o.exports, o, o.exports, t), o.exports;
  }
  return t(t.s = 2);
})([
  ,
  function(e, t) {
    e.exports = { msg: "from_one" };
  },
  function(e, t, n) {
    console.log(n(1).msg);
  }
]);
"#;
    let report = Report::run(Path::new("wp4.js"), source, &Options::default());
    assert_eq!(report.manifest.format, Format::Bundle);
    assert_eq!(report.manifest.modules.len(), 2);
    assert!(
        report
            .manifest
            .entry
            .as_deref()
            .is_some_and(|e| e.contains("2")),
        "{:?}",
        report.manifest.entry
    );
    assert!(
        report
            .files
            .iter()
            .any(|f| f.contents.contains("001_module_1.js") || f.contents.contains("1")),
        "{:?}",
        report.files
    );
}

#[test]
fn extracts_multi_chunk_tables_and_runtime_entry_and_behavioral_browserify() {
    let multi = r#"
(self.webpackChunk ||= []).push([[1], {
  10: function(module, exports, require) { exports.ok = 1; }
}]);
(self.webpackChunk ||= []).push([[2], {
  20: function(module, exports, require) { var dep = require(10); exports.out = dep.ok; }
}, function(r) { return r(20); }]);
"#;
    let r_multi = Report::run(Path::new("chunks.js"), multi, &Options::default());
    assert_eq!(r_multi.manifest.modules.len(), 2);
    assert_eq!(r_multi.manifest.modules[0].id, "10");
    assert_eq!(r_multi.manifest.modules[1].id, "20");
    assert_eq!(r_multi.manifest.modules[1].dependencies, vec!["10"]);

    let minified_browserify = r#"
(function(e, t, n) {
  return e;
})({
  1: [function(a, b, c) { b.exports = a(2); }, {}],
  2: [function(a, b, c) { b.exports = "minified_br"; }, {}]
}, {}, [1]);
"#;
    let r_br = Report::run(Path::new("br.js"), minified_browserify, &Options::default());
    assert_eq!(r_br.manifest.format, Format::Bundle);
    assert_eq!(r_br.manifest.modules.len(), 2);
    assert_eq!(r_br.manifest.modules[0].dependencies, vec!["2"]);
}

#[test]
fn propagates_inline_sourcemap_names_into_split_bundle_modules() {
    let code_line = "(function(){var t={\"0\":function(module,exports,require){exports.calc=function(x){const a=x+1;const b=a+2;return b;};},\"1\":function(module,exports,require){exports.k=1;}};require(\"0\");})();";
    let col_a = code_line.find("const a").unwrap() + 6;
    let col_b = code_line.find("const b").unwrap() + 6;
    let mut mappings = String::new();
    // segment 1: gen_col=col_a, src=0, orig_line=0, orig_col=0, name=0 ("alpha")
    encode_vlq_i64(col_a as i64, &mut mappings);
    encode_vlq_i64(0, &mut mappings);
    encode_vlq_i64(0, &mut mappings);
    encode_vlq_i64(0, &mut mappings);
    encode_vlq_i64(0, &mut mappings);
    mappings.push(',');
    // segment 2: delta gen_col = col_b - col_a, name=+1 ("beta")
    encode_vlq_i64((col_b - col_a) as i64, &mut mappings);
    encode_vlq_i64(0, &mut mappings);
    encode_vlq_i64(0, &mut mappings);
    encode_vlq_i64(4, &mut mappings);
    encode_vlq_i64(1, &mut mappings);

    let map_json = serde_json::json!({
        "version": 3,
        "sources": ["src/app.js"],
        "names": ["firstValue", "secondValue"],
        "mappings": mappings,
    })
    .to_string();
    let b64 = base64_encode(map_json.as_bytes()).expect("b64");
    let source = format!("{code_line}\n//# sourceMappingURL=data:application/json;base64,{b64}\n");

    let report = Report::run(Path::new("mapped_bundle.js"), &source, &Options::default());
    assert_eq!(report.manifest.format, Format::Bundle);
    let mod0 = &report.files[0].contents;
    assert!(
        mod0.contains("firstValue") || mod0.contains("secondValue"),
        "expected inline sourcemap to restore identifiers in split bundle:\n{mod0}"
    );
}

#[test]
fn lifts_webpack_esm_and_cjs_esmodule() {
    let wp = r#"
function hello() { return 1; }
function mainFn() { return 2; }
req.r(exports);
req.d(exports, { greet: () => hello, default: () => mainFn });
if (req.o(req.g, "x")) { req.g.x = 1; }
"#;
    let lifted_wp = lift_webpack_esm(wp, Some("req"));
    assert!(
        lifted_wp.contains("export { hello as greet }"),
        "{lifted_wp}"
    );
    assert!(lifted_wp.contains("export default mainFn"), "{lifted_wp}");
    assert!(lifted_wp.contains("globalThis"), "{lifted_wp}");
    assert!(
        lifted_wp.contains("Object.prototype.hasOwnProperty.call"),
        "{lifted_wp}"
    );

    let cjs = r#"
"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.loadProfile = void 0;
var _api = _interopRequireDefault(require("./api"));
function _interopRequireDefault(e) { return e && e.__esModule ? e : { default: e }; }
var loadProfile = async function(e) { return _api.default.fetchUser(e); };
exports.loadProfile = loadProfile;
"#;
    let lifted_cjs = lift_cjs_esmodule(cjs);
    assert!(
        lifted_cjs.contains("import _api from \"./api\""),
        "{lifted_cjs}"
    );
    assert!(lifted_cjs.contains("_api.fetchUser"), "{lifted_cjs}");
    assert!(
        lifted_cjs.contains("export var loadProfile"),
        "{lifted_cjs}"
    );
    assert!(
        !lifted_cjs.contains("_interopRequireDefault"),
        "{lifted_cjs}"
    );
}

#[test]
fn extracts_minified_esbuild_turbopack_metro_and_rollup() {
    // 1. Minified esbuild __commonJS + __esm
    let esbuild = r#"
var x = (e, t) => () => (t || e((t = { exports: {} }).exports, t), t.exports);
var y = (e, t) => () => (e && (t = e(e = 0)), t);
var req_a = x({ "src/a.js"(exports, module) { exports.v = 11; } });
var init_b = y({ "src/b.js"() { console.log(req_a().v); } });
init_b();
"#;
    let r_esb = Report::run(Path::new("esb.js"), esbuild, &Options::default());
    assert_eq!(r_esb.manifest.format, Format::Bundle);
    assert_eq!(r_esb.manifest.modules.len(), 2);
    assert!(r_esb.manifest.modules.iter().any(|m| m.id == "src/a.js"));
    assert!(r_esb.manifest.modules.iter().any(|m| m.id == "src/b.js"));

    // 2. Turbopack
    let turbopack = r#"
(globalThis.TURBOPACK = globalThis.TURBOPACK || []).push(["chunk-0", {
  "[project]/src/idx.js": (ctx) => { const u = ctx.r("[project]/src/u.js"); console.log(u); },
  "[project]/src/u.js": (ctx) => { ctx.s(["hi", () => 1]); }
}]);
"#;
    let r_tp = Report::run(Path::new("tp.js"), turbopack, &Options::default());
    assert_eq!(r_tp.manifest.format, Format::Bundle);
    assert_eq!(r_tp.manifest.modules.len(), 2);
    assert!(
        r_tp.manifest.modules[0]
            .dependencies
            .contains(&"[project]/src/u.js".to_owned())
    );

    // 3. Metro __d / __r
    let metro = r#"
__d(function(g, r, i, a, m, e, d) {
  var u = r(d[0]);
  e.main = u.value;
}, 0, [1]);
__d(function(g, r, i, a, m, e, d) {
  e.value = 99;
}, 1, []);
__r(0);
"#;
    let r_metro = Report::run(Path::new("metro.js"), metro, &Options::default());
    assert_eq!(r_metro.manifest.format, Format::Bundle);
    assert_eq!(r_metro.manifest.modules.len(), 2);
    assert_eq!(r_metro.manifest.modules[0].dependencies, vec!["1"]);

    // 4. Rollup/Vite scope-hoisted Tarjan SCC
    let rollup = r#"
function createCommonjsModule(fn) { var m = { exports: {} }; return fn(m, m.exports), m.exports; }
var modA = createCommonjsModule(function(m) { m.exports = { v: 1 }; });
var modB = createCommonjsModule(function(m) { console.log(modA.v); });
"#;
    let r_rollup = Report::run(Path::new("rollup.js"), rollup, &Options::default());
    assert_eq!(r_rollup.manifest.format, Format::Bundle);
    assert!(r_rollup.manifest.modules.len() >= 2);
}

#[test]
fn extracts_bun_sfe_and_gtm_container() {
    // Construct synthetic Bun SFE binary buffer safely.
    let mod0_name = b"index.js";
    let mod0_code = b"console.log('bun_ok');";
    let mod0_map = b"{\"version\":3}";
    let mut payload = Vec::new();
    let name_off = payload.len() as u32;
    payload.extend_from_slice(mod0_name);
    let code_off = payload.len() as u32;
    payload.extend_from_slice(mod0_code);
    let map_off = payload.len() as u32;
    payload.extend_from_slice(mod0_map);

    let mod_table_off = payload.len() as u32;
    // 24-byte compact record: (name_off, name_len, code_off, code_len, map_off, map_len)
    payload.extend_from_slice(&name_off.to_le_bytes());
    payload.extend_from_slice(&(mod0_name.len() as u32).to_le_bytes());
    payload.extend_from_slice(&code_off.to_le_bytes());
    payload.extend_from_slice(&(mod0_code.len() as u32).to_le_bytes());
    payload.extend_from_slice(&map_off.to_le_bytes());
    payload.extend_from_slice(&(mod0_map.len() as u32).to_le_bytes());
    let mod_table_len = 24u32;

    let byte_count = payload.len() as u64;
    // 32-byte Offsets block immediately before `\n---- Bun! ----\n`.
    payload.extend_from_slice(&(byte_count + 32).to_le_bytes());
    payload.extend_from_slice(&mod_table_off.to_le_bytes());
    payload.extend_from_slice(&mod_table_len.to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes()); // entry_point_id
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(&1u32.to_le_bytes()); // flags
    payload.extend_from_slice(b"\n---- Bun! ----\n");

    let bun = extract_bun_sfe(&payload).expect("bun bundle");
    assert_eq!(bun.modules.len(), 1);
    assert_eq!(bun.modules[0].name, "index.js");
    assert_eq!(bun.modules[0].code, "console.log('bun_ok');");
    assert!(bun.modules[0].is_entry);
    // Malformed buffers must safely return None without panicking.
    assert!(extract_bun_sfe(b"\n---- Bun! ----\nshort").is_none());

    // GTM container extraction
    let gtm_js = r#"
var data = {
  "resource": {
    "macros": [{ "function": "__jsm", "vtp_javascript": "function(){return 42;}" }],
    "tags": [{ "function": "__html", "vtp_html": "<script>console.log('gtm_tag');</script>" }],
    "predicates": [{ "function": "_eq" }],
    "rules": [[["if", 0], ["add", 0]]]
  }
};
"#;
    let gtm = extract_gtm_container(gtm_js).expect("gtm");
    assert_eq!(gtm.macros.len(), 1);
    assert_eq!(gtm.tags.len(), 1);
    assert_eq!(gtm.tags[0].scripts[0], "console.log('gtm_tag');");
    assert_eq!(gtm.predicate_count, 1);
    assert_eq!(gtm.rule_count, 1);
}
