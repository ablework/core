use crate::transform::run;

#[test]
fn folds_literal_string_array_reads() {
    let source = r#"var a = ["alpha", "beta", "gamma"]; console.log(a[1]);"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("\"beta\""), "{}", outcome.code);
    assert!(!outcome.code.contains("a[1]"));
    assert_eq!(outcome.stats.strings, 1);
}

#[test]
fn keeps_mutated_string_arrays() {
    let source = r#"var a = ["a", "b", "c"]; a.push("d"); use(a[0]);"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("a[0]"), "{}", outcome.code);
    assert!(!outcome.issues.is_empty());
}

#[test]
fn folds_constant_expressions_and_escapes() {
    let source = r#"var s = "\x41\x42"; var n = 1 + 2 * 3; var t = !0;"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("\"AB\""), "{}", outcome.code);
    assert!(outcome.code.contains('7'), "{}", outcome.code);
    assert!(outcome.code.contains("true"), "{}", outcome.code);
}

#[test]
fn prunes_literal_branches() {
    let source = "if (false) { dead(); } else { live(); }";
    let outcome = run(source, true, true);
    assert!(!outcome.code.contains("dead"), "{}", outcome.code);
    assert!(outcome.code.contains("live"), "{}", outcome.code);
}

#[test]
fn stricter_purity_rejects_bigint_discarded_arm() {
    let source = "if ((1n, true)) { console.log(\"A\"); } else { console.log(\"B\"); }";
    let outcome = run(source, true, true);
    assert!(
        outcome.code.contains("console.log(\"A\")"),
        "{}",
        outcome.code
    );
    assert!(
        outcome.code.contains("console.log(\"B\")"),
        "{}",
        outcome.code
    );
}

#[test]
fn stricter_purity_rejects_regexp_discarded_arm() {
    let source = "if ((/a/, true)) { console.log(\"A\"); } else { console.log(\"B\"); }";
    let outcome = run(source, true, true);
    assert!(
        outcome.code.contains("console.log(\"A\")"),
        "{}",
        outcome.code
    );
    assert!(
        outcome.code.contains("console.log(\"B\")"),
        "{}",
        outcome.code
    );
}

#[test]
fn stricter_purity_rejects_json_discarded_arm() {
    let source = "if ((JSON, true)) { console.log(\"A\"); } else { console.log(\"B\"); }";
    let outcome = run(source, true, true);
    assert!(
        outcome.code.contains("console.log(\"A\")"),
        "{}",
        outcome.code
    );
    assert!(
        outcome.code.contains("console.log(\"B\")"),
        "{}",
        outcome.code
    );
}

#[test]
fn void_with_side_effect_is_not_dropped() {
    let source = "var a = void sideEffect(); var b = void 0;";
    let outcome = run(source, true, true);
    assert!(
        outcome.code.contains("void sideEffect()"),
        "{}",
        outcome.code
    );
    assert!(
        outcome.code.contains("var b = undefined;"),
        "{}",
        outcome.code
    );
}

#[test]
fn string_array_does_not_collide_across_scopes() {
    let source =
        r#"var a = ["alpha", "beta", "gamma"]; function f(a) { return a[0]; } console.log(a[1]);"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("return a[0]"), "{}", outcome.code);
    assert!(
        outcome.code.contains(r#"console.log("beta")"#),
        "{}",
        outcome.code
    );
}

#[test]
fn string_array_mutated_via_index_or_reassignment_is_kept() {
    let index_write = r#"var a = ["x", "y", "z"]; a[0] = "hacked"; console.log(a[0]);"#;
    let out1 = run(index_write, true, true);
    assert!(out1.code.contains("console.log(a[0])"), "{}", out1.code);

    let reassign = r#"var a = ["x", "y", "z"]; a = other; console.log(a[0]);"#;
    let out2 = run(reassign, true, true);
    assert!(out2.code.contains("console.log(a[0])"), "{}", out2.code);

    let deleted = r#"var a = ["x", "y", "z"]; delete a[0]; console.log(a[0]);"#;
    let out3 = run(deleted, true, true);
    assert!(out3.code.contains("console.log(a[0])"), "{}", out3.code);
}

#[test]
fn numeric_literal_computed_accessor_stays_valid_js() {
    let source = r#"var s = 1["toString"]();"#;
    let outcome = run(source, true, true);
    assert!(!outcome.code.contains("1.toString"), "{}", outcome.code);
    assert!(outcome.issues.is_empty(), "{:?}", outcome.issues);
}

#[test]
fn pruning_if_false_in_single_statement_position_preserves_syntax() {
    let source = "while (cond) if (false) dead(); live();";
    let outcome = run(source, true, true);
    assert!(!outcome.code.contains("dead"), "{}", outcome.code);
    assert!(
        outcome.code.contains("while (cond) ; live();"),
        "{}",
        outcome.code
    );
    assert!(outcome.issues.is_empty(), "{:?}", outcome.issues);
}

#[test]
fn folds_extended_constant_operators_and_truthy_branches() {
    let source = r#"var a = ~0; var b = +true; var c = typeof "hi"; var d = 10 % 3; var e = 1 << 4; var f = "k" + 1; if (1) { ok(); } else { dead(); }"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("var a = -1;"), "{}", outcome.code);
    assert!(outcome.code.contains("var b = 1;"), "{}", outcome.code);
    assert!(
        outcome.code.contains("var c = \"string\";"),
        "{}",
        outcome.code
    );
    assert!(outcome.code.contains("var d = 1;"), "{}", outcome.code);
    assert!(outcome.code.contains("var e = 16;"), "{}", outcome.code);
    assert!(outcome.code.contains("var f = \"k1\";"), "{}", outcome.code);
    assert!(outcome.code.contains("ok()"), "{}", outcome.code);
    assert!(!outcome.code.contains("dead"), "{}", outcome.code);
}

#[test]
fn prune_branches_does_not_clobber_wrapper_inlining_in_same_round() {
    let source = r#"
function f(x) {
var O = {
    mod8: function (a, b) { return a % b; }
};
if (true) {
    return O.mod8(x, 8);
} else {
    return 0;
}
}
f(19);
"#;
    let outcome = run(source, true, true);
    assert!(!outcome.code.contains("O.mod8"), "{}", outcome.code);
    assert!(outcome.code.contains("x % 8"), "{}", outcome.code);
    assert!(outcome.issues.is_empty(), "{:?}", outcome.issues);
}

#[test]
fn shadowed_closure_offset_objects_fold_with_lexical_scope() {
    let source = r#"
function outer() {
var arr = ["wrong0", "right1", "wrong2", "right3"];
function base(idx) { return arr[idx]; }
function Q(n) {
    var h = { l: 1 };
    return base(n + h.l);
}
function inner() {
    var h = { l: 3 };
    function k(n) { return Q(n + h.l - 3); }
    return k(0) + ":" + k(2);
}
return inner();
}
outer();
"#;
    let outcome = run(source, true, true);
    assert!(
        outcome.code.contains("\"right1:right3\""),
        "{}",
        outcome.code
    );
    assert!(
        outcome.issues.is_empty(),
        "{:?}\nCODE:\n{}",
        outcome.issues,
        outcome.code
    );
}

#[test]
fn strips_generic_antidebug_markers() {
    let source = r#"
function check() {
    if (window.outerWidth - window.innerWidth > 160) { while (true) {} }
    Error.prepareStackTrace = function() {};
}
check();
"#;
    let outcome = run(source, true, true);
    assert!(!outcome.code.contains("outerWidth"), "{}", outcome.code);
    assert!(
        !outcome.code.contains("prepareStackTrace"),
        "{}",
        outcome.code
    );
}

#[test]
fn strips_console_getter_and_tostring_newline_antidebug() {
    let source = r#"
Object.defineProperty(console, "_commandLineAPI", { get: function() { throw "detected"; } });
(function trap() { return trap.toString().indexOf("\n") !== -1; })();
"#;
    let outcome = run(source, true, true);
    assert!(
        !outcome.code.contains("defineProperty(console"),
        "{}",
        outcome.code
    );
    assert!(
        !outcome.code.contains("toString().indexOf(\"\\n\")"),
        "{}",
        outcome.code
    );
}

#[test]
fn folds_frequent_array_decoder_via_trial_fallback() {
    let source = r#"
var arr = ["alpha", "beta", "gamma"];
function dec(i) { return arr[i]; }
console.log(dec(0), dec(1));
"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("\"alpha\""), "{}", outcome.code);
    assert!(outcome.code.contains("\"beta\""), "{}", outcome.code);
}

#[test]
fn rename_ignores_eval_in_strings_for_binding_observation() {
    let source = r#"
function f() {
  var a = 1;
  var s = "eval('x')";
  return a + s.length;
}
f();
"#;
    let outcome = run(source, true, true);
    // With eval in string, observes_bindings should not disable rename globally;
    // at minimum the code should remain valid and not be broken.
    assert!(
        outcome.issues.is_empty(),
        "{:?}\n{}",
        outcome.issues,
        outcome.code
    );
    assert!(
        outcome.code.contains("eval('x')") || outcome.code.contains("eval(\"x\")"),
        "{}",
        outcome.code
    );
}

#[test]
fn strips_gettime_debugger_timing_trap() {
    let source = r#"
function f() {
  var t = new Date().getTime();
  debugger;
  if (new Date().getTime() - t > 100) { while (true) {} }
  return 1;
}
f();
"#;
    let outcome = run(source, true, true);
    assert!(!outcome.code.contains("debugger"), "{}", outcome.code);
    assert!(!outcome.code.contains("while (true)"), "{}", outcome.code);
}

#[test]
fn antidebug_host_sink_drop_is_justified() {
    let source = r#"
function f() {
  var t = Date.now();
  debugger;
  if (Date.now() - t > 100) { fetch("/beacon"); while (true) {} }
  return 1;
}
f();
"#;
    let outcome = run(source, true, true);
    assert!(!outcome.code.contains("debugger"), "{}", outcome.code);
    assert!(
        !outcome.code.contains("fetch(\"/beacon\")"),
        "{}",
        outcome.code
    );
    assert!(
        outcome
            .issues
            .iter()
            .all(|i| !i.detail.contains("rolled back")),
        "{:?}\n{}",
        outcome.issues,
        outcome.code
    );
}

#[test]
fn folds_spec_constant_expressions_via_oxc() {
    let source = r#"var flag = 1 == "1"; var num = +"7" + 2;"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("true"), "{}", outcome.code);
    assert!(outcome.code.contains("9"), "{}", outcome.code);
    assert!(!outcome.code.contains("1 == \"1\""), "{}", outcome.code);
}

#[test]
fn oxc_side_effect_gate_keeps_global_read_discarded_arm() {
    let source = r#"if ((global, true)) { console.log("A"); } else { console.log("B"); }"#;
    let outcome = run(source, true, true);
    assert!(
        outcome.code.contains("console.log(\"A\")"),
        "{}",
        outcome.code
    );
    assert!(
        outcome.code.contains("console.log(\"B\")"),
        "{}",
        outcome.code
    );
}

#[test]
fn rollback_bisection_keeps_earlier_passes_when_later_pass_fails_verification() {
    let source = r#"
var a = ["alpha", "beta", "gamma"];
console.log(a[1]);
var keep = 1 == "1";
"#;
    let _forced = crate::transform::ForcedVerifyFailure::after("literals");
    let mut code = source.to_owned();
    let mut stats = crate::transform::Stats::default();
    let mut issues = Vec::new();
    let mut chain = Vec::new();
    let mut baseline = crate::verify::snapshot(source);
    crate::transform::run_rounds(
        &mut code,
        &mut stats,
        &mut issues,
        &mut chain,
        &mut baseline,
        true,
        true,
        false,
        1,
    );
    assert!(code.contains("\"beta\""), "{}", code);
    assert!(code.contains("1 == \"1\""), "{}", code);
    assert!(
        issues
            .iter()
            .any(|issue| { issue.detail.contains("pass(es); rolled back from literals") }),
        "{:?}\n{}",
        issues,
        code
    );
}

#[test]
fn folds_frequent_duplicate_decoder_by_call_symbol() {
    let source = r#"
var a = ["alpha", "beta"];
function dec(i) { return a[i]; }
function dec(i) { return a[i] + "!"; }
console.log(dec(0), dec(1));
"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("\"alpha!\""), "{}", outcome.code);
    assert!(outcome.code.contains("\"beta!\""), "{}", outcome.code);
    assert!(!outcome.code.contains("dec(0)"), "{}", outcome.code);
}

#[test]
fn shares_prelude_machine_across_passes_within_a_round() {
    let source = r#"
var key;
(function () { key = 1; })();
var idx;
idx = key;
var table = ["alpha", "beta"];
console.log(table[idx]);
"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("\"beta\""), "{}", outcome.code);
    assert!(!outcome.code.contains("table[idx]"), "{}", outcome.code);
}

#[test]
fn preserves_emoji_variation_selectors_and_flags_glassworm_stego_end_to_end() {
    let safe = r#"var label = "\u{2764}\u{FE0F} safe \u{E001}"; console.log(label);"#;
    let safe_out = run(safe, true, true);
    assert!(
        safe_out.issues.iter().all(|i| i.kind != "unicode-stego"),
        "{:?}",
        safe_out.issues
    );

    // Build GlassWorm variation-selector stego payload encoding `console.log("glassworm_unpacked");`.
    let inner = r#"console.log("glassworm_unpacked");"#;
    let encoded: String = inner
        .bytes()
        .filter_map(|b| {
            let cp = if b < 16 {
                0xFE00 + u32::from(b)
            } else {
                0xE0100 + u32::from(b - 16)
            };
            char::from_u32(cp)
        })
        .collect();
    let source = format!(
        r#"const payload = "{encoded}";
const bytes = [];
for (const ch of payload) {{
    const cp = ch.codePointAt(0);
    if (cp >= 0xFE00 && cp <= 0xFE0F) {{
        bytes.push(cp - 0xFE00);
    }} else if (cp >= 0xE0100 && cp <= 0xE01EF) {{
        bytes.push(cp - 0xE0100 + 16);
    }}
}}
eval(Buffer.from(bytes).toString("utf8"));
"#
    );
    let outcome = run(&source, true, true);
    assert!(
        outcome
            .code
            .contains(r#"console.log("glassworm_unpacked")"#),
        "expected unpacked GlassWorm payload:\n{}",
        outcome.code
    );
    assert!(!outcome.code.contains("codePointAt"), "{}", outcome.code);
}

#[test]
fn unpacks_async_generator_constructors_and_data_uri_dynamic_import() {
    let s1 = r#"(async () => {}).constructor("console.log(\"async_ctor\")")();"#;
    let out1 = run(s1, true, true);
    assert!(
        out1.code.contains("console.log(\"async_ctor\")"),
        "{}",
        out1.code
    );

    let s2 = r#"Object.getPrototypeOf(async function () {}).constructor("console.log(\"proto_ctor\")")();"#;
    let out2 = run(s2, true, true);
    assert!(
        out2.code.contains("console.log(\"proto_ctor\")"),
        "{}",
        out2.code
    );

    let s3 = r#"(function* () {}).constructor("console.log(\"gen_ctor\")")();"#;
    let out3 = run(s3, true, true);
    assert!(
        out3.code.contains("console.log(\"gen_ctor\")"),
        "{}",
        out3.code
    );

    let s4 = r#"import("data:text/javascript;base64," + btoa("console.log(\"dyn_import\");"));"#;
    let out4 = run(s4, true, true);
    assert!(
        out4.code.contains("console.log(\"dyn_import\")"),
        "{}",
        out4.code
    );

    // RGF-style uncalled async/generator constructor expression
    let s5 =
        r#"var f = (async function () {}).constructor("x", "return x + 1;"); console.log(f(2));"#;
    let out5 = run(s5, true, true);
    assert!(out5.code.contains("async function"), "{}", out5.code);
    assert!(out5.code.contains("return x + 1"), "{}", out5.code);
}

#[test]
fn unpacks_crypto_subtle_aes_cbc_then_chain_and_await() {
    // Encrypt `console.log("aes_ok");` via AES-128-CBC by finding a known block?
    // Wait: we can encrypt directly using ring/FIPS-197 reverse test? Actually let's use
    // NIST Test Case: 16-byte ciphertext block whose decrypted block XOR IV = 16 bytes!
    // Wait: AES-128(key=0^128, pt=0^128) = 0x66e94bd4ef8a2c3b884cfa59ca342b2e!
    // If IV = ("console.log(1); " + 1-byte pad? Wait: 15 bytes = "console.log(1);" + 1-byte pad 0x01!):
    // In CBC: P = Dec_K(C) ^ IV!
    // If C = 0x66e94bd4ef8a2c3b884cfa59ca342b2e and K = 0^16, then Dec_K(C) = 0^16!
    // Therefore P = IV!! Setting IV = "console.log(1);\x01" decrypts to "console.log(1);\x01",
    // which PKCS#7-unpads to exact 15-byte JS `console.log(1);`!!
    let ct = "[102,233,75,212,239,138,44,59,136,76,250,89,202,52,43,46]";
    let iv_bytes: Vec<u8> = b"console.log(1);\x01".to_vec();
    let iv_str = iv_bytes
        .iter()
        .map(|b| b.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let source = format!(
        r#"
crypto.subtle.importKey("raw", new Uint8Array(16), {{ name: "AES-CBC" }}, false, ["decrypt"])
    .then(function (k) {{
        return crypto.subtle.decrypt({{ name: "AES-CBC", iv: new Uint8Array([{iv_str}]) }}, k, new Uint8Array({ct}));
    }})
    .then(function (pt) {{
        eval(new TextDecoder().decode(pt));
    }});
"#
    );
    let outcome = run(&source, true, true);
    assert!(outcome.code.contains("console.log(1);"), "{}", outcome.code);
}

#[test]
fn unpacks_dean_edwards_packer_without_antidebug_false_positive() {
    let packer = r#"eval(function(p,a,c,k,e,d){e=function(c){return c.toString(36)};if(!''.replace(/^/,String)){while(c--)d[e(c)]=k[c]||e(c);k=[function(e){return d[e]}];e=function(){return'\\w+'};c=1};while(c--)if(k[c])p=p.replace(new RegExp('\\b'+e(c)+'\\b','g'),k[c]);return p}('0 1(2) {\n  3 4 = 5;\n  6 (3 7 = 8; 7 <= 2; 7++) {\n    4 += 7 * 9;\n  }\n  a "b=" + 4;\n}\nc.d(1(e));',36,15,'function|compute|n|let|acc|0|for|i|1|2|return|sum|console|log|6'.split('|'),0,{}));"#;
    let outcome = run(packer, true, true);
    assert!(
        !outcome.code.is_empty(),
        "antidebug must not delete packer eval"
    );
    assert!(outcome.code.contains("sum="), "{}", outcome.code);
    assert!(!outcome.code.contains("eval("), "{}", outcome.code);
}

#[test]
fn partial_arg_call_folding_folds_concrete_slot_around_unknown() {
    let source = r#"
function pick(k, unused) {
    const arr = ["alpha", unused, "beta"];
    return arr[k];
}
function run(u) {
    console.log(pick(0, u));
    console.log(pick(1, u));
}
window.run = run;
"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("\"alpha\""), "{}", outcome.code);
    assert!(!outcome.code.contains("pick(0"), "{}", outcome.code);
    assert!(outcome.code.contains("pick(1, u)"), "{}", outcome.code);
}
