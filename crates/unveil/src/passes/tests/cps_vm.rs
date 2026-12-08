use crate::transform::run;

#[test]
fn reduces_nested_reese84_cps_chain_in_statements_and_expressions() {
    let src = r#"
const add = a => b => k => k(a + b);
const mul = a => b => k => k(a * b);
function f(x) {
    return add(x)(1)(t1 => mul(t1)(2)(t2 => t2 + 3));
}
"#;
    let out = run(src, true, true);
    assert!(
        !out.code.contains("t1 =>"),
        "CPS continuation should be defunctionalized:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("add("),
        "curried add calls should be gone:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("mul("),
        "curried mul calls should be gone:\n{}",
        out.code
    );
    assert!(
        out.code.contains("return"),
        "must preserve return:\n{}",
        out.code
    );
}

#[test]
fn reduces_statement_cps_block_continuations_and_curried_iife() {
    let src = r#"
const xor = function (a) { return function (b) { return function (k) { return k(a ^ b); }; }; };
function runIt(x) {
    const z = ((p) => (q) => p + q)(x)(10);
    xor(z)(3)(t1 => {
        console.log(t1);
    });
}
"#;
    let out = run(src, true, true);
    assert!(
        !out.code.contains("xor("),
        "statement CPS chain should unroll:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("(p) =>"),
        "curried IIFE should beta-reduce:\n{}",
        out.code
    );
    assert!(
        out.code.contains("console.log"),
        "host sink must be preserved:\n{}",
        out.code
    );
}

#[test]
fn refuses_duplicating_side_effecting_arg_referenced_twice() {
    let src = r#"
const dupSum = a => k => k(a + a);
function f() {
    return dupSum(sideEffect())(r => r);
}
"#;
    let out = run(src, true, true);
    assert_eq!(
        out.code.matches("sideEffect()").count(),
        1,
        "must never duplicate side-effecting call:\n{}",
        out.code
    );
}
