use crate::transform::run;

#[test]
fn specializes_a_constant_opcode_with_runtime_arguments() {
    let source = r#"
function dispatch(n, r) {
return n === 4 ? r + 1 : n === 6 ? r * 2 : 0;
}
function use(x) {
return dispatch(4, x);
}
console.log(use(external));
"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("x + 1"), "{}", outcome.code);
    assert!(!outcome.code.contains("dispatch(4"), "{}", outcome.code);
    assert!(outcome.stats.specialized >= 1, "{:?}", outcome.stats);
}

#[test]
fn relocates_an_arm_that_reads_host_state() {
    let source = r#"
function dispatch(n, r) {
return n === 4 ? window.x : r;
}
function use(a) {
return dispatch(4, a);
}
console.log(use(external));
"#;
    let outcome = run(source, true, true);
    assert!(!outcome.code.contains("dispatch(4"), "{}", outcome.code);
    assert!(outcome.code.contains("window.x"), "{}", outcome.code);
}

#[test]
fn ignores_unknown_tests_in_untaken_branches() {
    let source = r#"
function dispatch(n, r) {
return n === 1 ? r + 1 : n === 2 ? (r || 3) : 0;
}
function use(x) {
return dispatch(1, x);
}
console.log(use(external));
"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("x + 1"), "{}", outcome.code);
    assert!(!outcome.code.contains("dispatch(1"), "{}", outcome.code);
    assert!(outcome.stats.specialized >= 1, "{:?}", outcome.stats);
}

#[test]
fn refuses_when_an_early_expression_reads_an_unknown_opcode() {
    let source = r#"
function dispatch(n, r) {
var gate = n === r;
return gate ? 1 : 2;
}
function use(x) {
return dispatch(x, 1);
}
console.log(use(external));
"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("dispatch(x"), "{}", outcome.code);
}

#[test]
fn specializes_an_impure_arm_when_arguments_are_stable() {
    let source = r#"
function probe(v) { return v; }
function dispatch(n, r) {
return n === 4 ? r === probe(r) : 0;
}
function use(x) {
return dispatch(4, x);
}
console.log(use(external));
"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("x === probe(x)"), "{}", outcome.code);
    assert!(!outcome.code.contains("dispatch(4"), "{}", outcome.code);
    assert!(outcome.stats.specialized >= 1, "{:?}", outcome.stats);
}

#[test]
fn refuses_when_an_earlier_path_expression_has_effects() {
    let source = r#"
var calls = 0;
function bump() { calls = calls + 1; return calls; }
function dispatch(n, r) {
var probe = bump();
return n === 4 ? r + probe : 0;
}
function use(x) {
return dispatch(4, x);
}
console.log(use(external), calls);
"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("dispatch(4"), "{}", outcome.code);
}

#[test]
fn refuses_an_argument_the_arm_can_mutate() {
    let source = r#"
var x = 1;
function dispatch(n, r) {
return n === 4 ? (x = 2, r + x) : 0;
}
function use() {
return dispatch(4, x);
}
console.log(use(), x);
"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("dispatch(4"), "{}", outcome.code);
}

#[test]
fn refuses_when_the_opcode_is_not_constant() {
    let source = r#"
function dispatch(n, r) {
return n === 4 ? r + 1 : 0;
}
function use(n, x) {
return dispatch(n, x);
}
console.log(use(4, 3));
"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("dispatch(n"), "{}", outcome.code);
}

#[test]
fn refuses_to_drop_a_side_effecting_argument() {
    let source = r#"
var calls = 0;
function bump() { calls = calls + 1; return calls; }
function dispatch(n, r) {
return n === 4 ? 1 : r;
}
function use() {
return dispatch(4, bump());
}
console.log(use(), calls);
"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("dispatch(4"), "{}", outcome.code);
    assert!(outcome.code.contains("bump()"), "{}", outcome.code);
}

#[test]
fn refuses_to_move_an_arm_that_reads_a_body_local() {
    let source = r#"
function dispatch(n, r) {
var hidden = 40;
return n === 4 ? hidden + r : 0;
}
function use(x) {
return dispatch(4, x);
}
console.log(use(external));
"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("dispatch(4"), "{}", outcome.code);
}

#[test]
fn refuses_an_arm_with_a_shorthand_property() {
    let source = r#"
function dispatch(n, r) {
return n === 4 ? { r } : null;
}
function use(x) {
return dispatch(4, x);
}
console.log(use(external));
"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("dispatch(4"), "{}", outcome.code);
}

#[test]
fn parenthesizes_an_object_arm_in_statement_position() {
    let source = r#"
function dispatch(n) {
return n === 4 ? { value: 1 } : null;
}
dispatch(4);
"#;
    let outcome = run(source, true, true);
    assert!(!outcome.code.contains("dispatch(4"), "{}", outcome.code);
    assert!(outcome.code.contains("({"), "{}", outcome.code);
}

#[test]
fn refuses_an_arm_whose_free_name_is_shadowed_at_the_call_site() {
    let source = r#"
function helper(v) { return v + 1; }
function dispatch(n, r) {
return n === 4 ? helper(r) : 0;
}
function use(helper, x) {
return dispatch(4, x);
}
console.log(use(external, external));
"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("dispatch(4"), "{}", outcome.code);
}

#[test]
fn specializes_typeof_host_and_single_use_call_args() {
    let source = r#"
function nd(a, b) { return a === 1 ? "function" : "undefined"; }
function fX(v) { return v.length; }
function er(v) { return [v]; }
function J(n, r, a, b) {
    switch (n) {
        case 16: return r === nd(a, b);
        case 80: return fX(r) >>> 0;
        default: return false;
    }
}
function check(win) {
    var permissions = win.navigator.permissions;
    return [
        J(16, typeof SharedWorker, 2, 0),
        J(16, typeof permissions.query, 1, 0),
        J(80, er(Object.keys(win)))
    ];
}
console.log(check(globalThis));
"#;
    let outcome = run(source, true, true);
    assert_eq!(outcome.issues.len(), 0, "{:?}", outcome.issues);
    assert!(
        outcome
            .code
            .contains("(typeof SharedWorker) === \"undefined\""),
        "{}",
        outcome.code
    );
    assert!(
        outcome
            .code
            .contains("(typeof permissions.query) === \"function\""),
        "{}",
        outcome.code
    );
    assert!(
        outcome.code.contains("fX(er(Object.keys(win))) >>> 0"),
        "{}",
        outcome.code
    );
    assert!(!outcome.code.contains("J(16"), "{}", outcome.code);
    assert!(!outcome.code.contains("J(80"), "{}", outcome.code);
}

#[test]
fn refuses_single_use_call_arg_after_arm_member_read() {
    let source = r#"
function F(n, a, x) {
    return n === 1 ? a.b + x : 0;
}
console.log(F(1, globalThis, sideEffect()));
"#;
    let outcome = run(source, true, true);
    assert!(
        outcome.code.contains("F(1, globalThis, sideEffect())"),
        "{}",
        outcome.code
    );
}

#[test]
fn specializes_core_builtin_computed_method_and_window_in() {
    let source = r#"
function nd(a, b) { return a === 1 ? "Notification" : "other"; }
function Z(n, r, t, u, f) {
    switch (n) {
        case 59: return Math[r](t * u) / f;
        default: return 0;
    }
}
function N(n, a, b, e) {
    switch (n) {
        case 64: return nd(a, b) in e;
        default: return false;
    }
}
function probe(x) {
    return [
        Z(59, "round", x > 0 ? x : 0, 1000, 1000),
        N(64, 1, 0, window)
    ];
}
console.log(probe(1.2345));
"#;
    let outcome = run(source, true, true);
    assert_eq!(outcome.issues.len(), 0, "{:?}", outcome.issues);
    assert!(!outcome.code.contains("Z(59"), "{}", outcome.code);
    assert!(!outcome.code.contains("N(64"), "{}", outcome.code);
    assert!(outcome.code.contains("Math.round"), "{}", outcome.code);
    assert!(
        outcome.code.contains("\"Notification\" in window"),
        "{}",
        outcome.code
    );
}
