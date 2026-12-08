use crate::transform::run;

#[test]
fn egraph_simplifies_polynomial_mba_via_factoring() {
    let source = r#"
function f(a, b, c) {
    const x = a | 0;
    const y = b | 0;
    const z = c | 0;
    return ((x * (y ^ z)) + (2 * (x * (y & z)))) | 0;
}
console.log(f(3, 5, 7));
"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("Math.imul("), "{}", outcome.code);
    assert!(!outcome.code.contains("y ^ z"), "{}", outcome.code);
    assert!(!outcome.code.contains("y & z"), "{}", outcome.code);
}

#[test]
fn egraph_simplifies_three_variable_de_morgan_and_absorption() {
    let source = r#"
function g(a, b, c) {
    const x = a | 0;
    const y = b | 0;
    const z = c | 0;
    return ((~(~x & ~y) + (x & y)) + ((z & x) | (z & ~x))) | 0;
}
console.log(g(1, 2, 3));
"#;
    let outcome = run(source, true, true);
    assert!(!outcome.code.contains("~x"), "{}", outcome.code);
    assert!(!outcome.code.contains("~y"), "{}", outcome.code);
    assert!(!outcome.code.contains("~z"), "{}", outcome.code);
}

#[test]
fn d810_temp_chain_mba_folds_across_single_use_locals() {
    let source = r#"
function h(a, b) {
    const x = a | 0;
    const y = b | 0;
    const t1 = x ^ y;
    const t2 = 2 * (x & y);
    return (t1 + t2) | 0;
}
console.log(h(10, 25));
"#;
    let outcome = run(source, true, true);
    assert!(!outcome.code.contains("t1 + t2"), "{}", outcome.code);
    assert!(outcome.code.contains("x + y"), "{}", outcome.code);
}

#[test]
fn simba_four_variable_fast_mobius_collapses_linear_mba() {
    let source = r#"
function mix4(p, q, r, s) {
    const w = p | 0;
    const x = q | 0;
    const y = r | 0;
    const z = s | 0;
    return (((w ^ x) + 2 * (w & x)) + ((y | z) - (y & z))) | 0;
}
console.log(mix4(1, 2, 4, 8));
"#;
    let outcome = run(source, true, true);
    assert!(!outcome.code.contains("w & x"), "{}", outcome.code);
    assert!(!outcome.code.contains("y & z"), "{}", outcome.code);
    assert!(outcome.code.contains("w + x"), "{}", outcome.code);
    assert!(outcome.code.contains("y ^ z"), "{}", outcome.code);
}

#[test]
fn gamba_and_modular_affine_inverse_simplify() {
    let source = r#"
function gamba_fn(a, b, c) {
    const x = a | 0;
    const y = b | 0;
    const z = c | 0;
    const u = ((Math.imul(x, y) ^ z) + 2 * (Math.imul(x, y) & z)) | 0;
    const v = Math.imul(-1431655765, Math.imul(3, x) + 6) | 0;
    return (u ^ v);
}
console.log(gamba_fn(5, 7, 9));
"#;
    let outcome = run(source, true, true);
    assert!(
        !outcome.code.contains("Math.imul(x, y) ^ z"),
        "{}",
        outcome.code
    );
    assert!(
        outcome.code.contains("Math.imul(x, y) + z"),
        "{}",
        outcome.code
    );
    assert!(!outcome.code.contains("-1431655765"), "{}", outcome.code);
    assert!(outcome.code.contains("x + 2"), "{}", outcome.code);
}

#[test]
fn domain_and_oxiz_prove_opaque_predicates_in_pipeline() {
    let source = r#"
function branch(a, b) {
    const x = a | 0;
    const y = b | 0;
    if (((x << 2) & 3) === 0) {
        console.log("domain_live");
    } else {
        console.log("domain_dead");
    }
    if ((((x ^ y) + 2 * (x & y)) | 0) === (((x | y) + (x & y)) | 0)) {
        console.log("smt_live");
    } else {
        console.log("smt_dead");
    }
}
branch(3, 5);
"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("domain_live"), "{}", outcome.code);
    assert!(!outcome.code.contains("domain_dead"), "{}", outcome.code);
    assert!(outcome.code.contains("smt_live"), "{}", outcome.code);
    assert!(!outcome.code.contains("smt_dead"), "{}", outcome.code);
}
