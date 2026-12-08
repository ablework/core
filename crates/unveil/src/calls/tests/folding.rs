#[test]
fn folds_a_decoder_call_and_removes_its_scaffold() {
    let source = r#"
function _0x1a2b(i) { return ["zero", "one", "two"][i]; }
console.log(_0x1a2b(1));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(outcome.code.contains("\"one\""), "{}", outcome.code);
    assert!(!outcome.code.contains("_0x1a2b"), "{}", outcome.code);
    assert_eq!(outcome.stats.calls, 1);
    assert_eq!(outcome.stats.scaffold, 1);
}

#[test]
fn keeps_a_decoder_that_receives_a_runtime_argument() {
    let source = r#"
function _0x1a2b(i) { return ["zero", "one", "two"][i]; }
console.log(_0x1a2b(index));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(outcome.code.contains("_0x1a2b"), "{}", outcome.code);
}

#[test]
fn refuses_to_fold_impure_functions() {
    let source = r#"
var calls = 0;
function _0x1a2b(i) { calls = calls + 1; return ["zero", "one"][i]; }
console.log(_0x1a2b(1));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(outcome.code.contains("_0x1a2b"), "{}", outcome.code);
}

#[test]
fn refuses_to_fold_a_call_through_a_free_variable() {
    // The interpreter's prelude models `t` as `{}` but cannot see the
    // property write below it, so `t["k"]` must not be folded to `undefined`.
    let source = r#"
var t = {};
t["k"] = "v";
function f() { return t["k"]; }
console.log(f());
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(
        !outcome.code.contains("console.log(undefined)"),
        "{}",
        outcome.code
    );
    assert!(
        outcome.code.contains("console.log(f())") || outcome.code.contains("console.log(\"v\")"),
        "{}",
        outcome.code
    );
}

#[test]
fn refuses_to_fold_a_function_that_reads_a_free_global() {
    let source = r#"
function g() { return window.x; }
g();
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(outcome.code.contains("g()"), "{}", outcome.code);
}

#[test]
fn folds_a_duplicate_name_through_its_nearest_declaration() {
    // Bundles reuse `r` in every scope. The call inside `run` must reach the
    // inner declaration, and the outer call must reach the outer one.
    let source = r#"
function r(n) { return n + "-outer"; }
function run() {
    function r(n) { return n + "-inner"; }
    return r("at");
}
console.log(r("out"));
console.log(run);
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(outcome.code.contains("\"out-outer\""), "{}", outcome.code);
    assert!(outcome.code.contains("\"at-inner\""), "{}", outcome.code);
    assert!(!outcome.code.contains("r(\"out\")"), "{}", outcome.code);
}

#[test]
fn refuses_an_ambiguous_duplicate_in_one_scope() {
    // Two declarations in the same body shadow nothing; without block-scope
    // information the call cannot be attributed, so it must stay.
    let source = r#"
function r(n) { return "first"; }
function r(n) { return "second"; }
console.log(r("x"));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(outcome.code.contains("r(\"x\")"), "{}", outcome.code);
}

#[test]
fn folds_a_genuinely_constant_call() {
    let source = r#"
function add(a, b) { return a + b; }
console.log(add(1, 2));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(outcome.code.contains("console.log(3)"), "{}", outcome.code);
}

#[test]
fn folds_a_call_through_named_constants() {
    let source = r#"
function label(code) { return "op:" + code; }
const opcode = 73;
console.log(label(opcode));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(outcome.code.contains("\"op:73\""), "{}", outcome.code);
    assert!(!outcome.code.contains("label(opcode)"), "{}", outcome.code);
}

#[test]
fn refuses_to_fold_typeof_an_unmodelled_host_global() {
    // The nested helper is opaque to the static purity scan, so `probe`
    // is attempted as a trial. The interpreter does not model `window`;
    // assuming `"undefined"` would fold browser code to its Node branch.
    let source = r#"
function probe() {
    function host() { return typeof window; }
    return host();
}
console.log(probe());
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(outcome.code.contains("probe()"), "{}", outcome.code);
    assert!(!outcome.code.contains("\"undefined\""), "{}", outcome.code);
}

#[test]
fn folds_a_decoder_with_a_private_array_cache() {
    let source = r#"
var cache = [];
function decode(n) {
    if (cache[n] !== undefined) return cache[n];
    return cache[n] = n + 1;
}
console.log(decode(4), decode(4));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(
        outcome.code.contains("console.log(5, 5)"),
        "{}",
        outcome.code
    );
    assert!(!outcome.code.contains("decode(4)"), "{}", outcome.code);
}

#[test]
fn keeps_an_observed_cache_write_when_specializing() {
    // Relocating the arm must keep the write that `cache[4]` reads. It
    // does: the assignment is part of the substituted expression.
    let source = r#"
var cache = [];
function decode(n) {
    return cache[n] = n + 1;
}
console.log(decode(4), cache[4]);
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(!outcome.code.contains("decode(4)"), "{}", outcome.code);
    assert!(outcome.code.contains("cache[4] = 5"), "{}", outcome.code);
    assert!(
        !outcome.code.contains("console.log(5, 5)"),
        "{}",
        outcome.code
    );
}

#[test]
fn folds_a_decoder_that_uses_late_assigned_constants() {
    let source = r#"
var cache = [], key;
key = "fromCharCode";
function decode(n) {
    if (cache[n] !== undefined) return cache[n];
    return cache[n] = "".constructor[key](n);
}
console.log(decode(65));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(
        outcome.code.contains("console.log(\"A\")"),
        "{}",
        outcome.code
    );
    assert!(!outcome.code.contains("decode(65)"), "{}", outcome.code);
}

#[test]
fn folds_a_decoder_with_a_conditional_local_cache() {
    let source = r#"
function decode(n) {
    var out = n > 0 ? [] : null;
    if (!out) return 0;
    out[0] = n;
    return out[0] + 1;
}
console.log(decode(4));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(outcome.code.contains("console.log(5)"), "{}", outcome.code);
    assert!(!outcome.code.contains("decode(4)"), "{}", outcome.code);
}

#[test]
fn folds_a_call_used_as_a_member_object() {
    let source = r#"
function _0x1a2b(i) { return ["zero", "one", "two"][i]; }
const a0_0x9f = _0x1a2b;
const r = a0_0x9f(2)["toUpperCase"]();
console.log(r);
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(!outcome.code.contains("a0_0x9f(2)"), "{}", outcome.code);
    assert!(outcome.code.contains("\"TWO\""), "{}", outcome.code);
}

#[test]
fn folds_a_call_used_as_an_unknown_member_object() {
    let source = r#"
function _0x1a2b(i) { return ["zero", "one", "two"][i]; }
const a0_0x9f = _0x1a2b;
const r = a0_0x9f(2)["customMethod"]();
console.log(r);
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(!outcome.code.contains("a0_0x9f(2)"), "{}", outcome.code);
    assert!(
        outcome.code.contains("\"two\".customMethod()"),
        "{}",
        outcome.code
    );
}

#[test]
fn protects_non_0x_rotation_callees_from_self_folding() {
    // Non-`_0x` decoder and array accessor reachable from a rotation
    // prologue must not have `n()` folded inside `t()` or `n()` itself,
    // while user calls to `t(1)` still fold to the rotated string.
    let source = r#"
function n() {
    var e = ["10", "hello", "world"];
    n = function() { return e; };
    return n();
}
function t(i) {
    var a = n();
    return a[i];
}
(function(fn, target) {
    var arr = fn();
    while (true) {
        if (parseInt(t(0)) === target) break;
        arr.push(arr.shift());
    }
})(n, 10);
console.log(t(1));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(outcome.code.contains("\"hello\""), "{}", outcome.code);
    // Once every call to `t` has folded, the non-`_0x` rotation scaffold is pruned cleanly.
    assert!(!outcome.code.contains("function n("), "{}", outcome.code);
    assert!(!outcome.code.contains("function t("), "{}", outcome.code);
    // Re-running on the deobfuscated output must also succeed cleanly.
    let rerun = crate::transform::run(&outcome.code, true, true);
    assert!(rerun.issues.is_empty(), "{:?}", rerun.issues);

    // When a runtime call keeps `t` live, `t`'s body must still call `n()`,
    // not inline a stale literal array.
    let live_source = source.replace("console.log(t(1));", "console.log(t(1), t(idx));");
    let live_outcome = crate::transform::run(&live_source, true, true);
    assert!(
        live_outcome.code.contains("\"hello\""),
        "{}",
        live_outcome.code
    );
    assert!(
        live_outcome.code.contains("var a = n()"),
        "{}",
        live_outcome.code
    );
}

#[test]
fn does_not_fold_mutated_top_level_object_or_reorder_json_keys() {
    let mutated = r#"
const obj = {};
obj.retries = 3;
console.log(JSON.stringify(obj));
"#;
    let out1 = crate::transform::run(mutated, true, true);
    assert!(!out1.code.contains(r#"console.log("{}")"#), "{}", out1.code);

    let multi = r#"
console.log(JSON.stringify({ retries: 3, label: "job", enabled: true }));
"#;
    let out2 = crate::transform::run(multi, true, true);
    assert!(
        !out2.code.contains(r#"enabled\":true,\"label"#),
        "{}",
        out2.code
    );
}

#[test]
fn installs_a_unique_nested_callee_that_is_not_a_trial_candidate() {
    // `inner` reads an unknown global on a branch `n = 1` never takes, so
    // the static scan cannot classify it as pure or trial. A trial of the
    // caller still needs the name to resolve at run time, where only the
    // selected branch executes.
    let source = r#"
function outer(n) { return inner(n); }
function inner(n) {
    if (n === 0) return missingGlobal;
    return "v" + n;
}
console.log(outer(1));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(
        outcome.code.contains("console.log(\"v1\")"),
        "{}",
        outcome.code
    );
    assert!(outcome.issues.is_empty(), "{:?}", outcome.issues);
}
