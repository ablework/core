#[test]
fn refuses_a_named_constant_shadowed_by_a_parameter() {
    // `decode(key)` inside `use` reads the parameter, not the root
    // constant. `use` is impure so the whole call cannot fold first.
    let source = r#"
function decode(key) { return "op:" + key; }
const key = 73;
function use(key) { console.log("!"); return decode(key); }
use(9);
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(outcome.code.contains("decode(key)"), "{}", outcome.code);
    assert!(!outcome.code.contains("decode(73)"), "{}", outcome.code);
}

#[test]
fn folds_a_decoder_that_reads_a_private_builtin_alias() {
    let source = r#"
var key = "fromCharCode";
var from = "".constructor[key];
function decode(n) { return from(n); }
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
fn does_not_fold_through_a_reassigned_builtin_alias() {
    // The prelude skips the assignment, so computing the return value
    // would fold to the old function even though runtime uses the new one.
    // Relocating the arm keeps the read at call time and is sound.
    let source = r#"
var from = String.fromCharCode;
function decode(n) { return from(n); }
from = function(n) { return "x" + n; };
console.log(decode(65));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(outcome.code.contains("from(65)"), "{}", outcome.code);
    assert!(!outcome.code.contains("decode(65)"), "{}", outcome.code);
    assert!(!outcome.code.contains("\"A\""), "{}", outcome.code);
}

#[test]
fn folds_a_call_through_a_const_alias() {
    let source = r#"
function _0x1a2b(i) { return ["zero", "one", "two"][i]; }
const a0_0x9f = _0x1a2b;
console.log(a0_0x9f(1));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(outcome.code.contains("\"one\""), "{}", outcome.code);
    assert!(!outcome.code.contains("a0_0x9f(1)"), "{}", outcome.code);
    assert_eq!(outcome.stats.calls, 1);
}

#[test]
fn folds_a_call_through_an_alias_chain() {
    let source = r#"
function _0x1a2b(i) { return ["zero", "one", "two"][i]; }
const a0_0x9f = _0x1a2b;
const a0_0xa1 = a0_0x9f;
console.log(a0_0xa1(2));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(outcome.code.contains("\"two\""), "{}", outcome.code);
    assert!(!outcome.code.contains("a0_0xa1(2)"), "{}", outcome.code);
}

#[test]
fn refuses_a_shadowed_alias() {
    let source = r#"
function _0x1a2b(i) { return ["zero", "one", "two"][i]; }
const a0_0x9f = _0x1a2b;
function use(a0_0x9f) { return a0_0x9f(2); }
console.log(use((i) => "shadowed:" + i));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(outcome.code.contains("a0_0x9f(2)"), "{}", outcome.code);
}

#[test]
fn refuses_a_parameter_that_shadows_a_pure_function() {
    // The parameter `f` is not an alias. Resolving `f(1)` against the
    // root declaration would fold the caller's function instead.
    let source = r#"
function f(n) { return "root" + n; }
function use(f) { return f(1); }
console.log(use((n) => "shadow" + n));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(outcome.code.contains("f(1)"), "{}", outcome.code);
}

#[test]
fn refuses_an_alias_to_an_impure_function() {
    let source = r#"
var calls = 0;
function _0x1a2b(i) { calls = calls + 1; return ["zero", "one"][i]; }
const a0_0x9f = _0x1a2b;
console.log(a0_0x9f(1));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(outcome.code.contains("a0_0x9f(1)"), "{}", outcome.code);
    assert!(
        !outcome.code.contains("console.log(\"one\")"),
        "{}",
        outcome.code
    );
}

#[test]
fn folds_an_alias_of_a_builtin() {
    let source = r#"
const parse = parseInt;
console.log(parse("10", 10));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(outcome.code.contains("console.log(10)"), "{}", outcome.code);
}
