#[test]
fn folds_the_selected_branch_of_an_impure_dispatcher() {
    // The default branch reads browser state, so whole-function purity
    // refuses the call. For opcode 0 that branch never runs.
    let source = r#"
function dispatch(code) {
    switch (code) {
        case 0: return 42;
        default: return window.value;
    }
}
console.log(dispatch(0));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(outcome.code.contains("console.log(42)"), "{}", outcome.code);
    assert!(!outcome.code.contains("dispatch(0)"), "{}", outcome.code);
}

#[test]
fn folds_a_ternary_dispatcher_branch() {
    let source = r#"
function dispatch(code) {
    return code === 0 ? 42 : window.value;
}
console.log(dispatch(0));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(outcome.code.contains("console.log(42)"), "{}", outcome.code);
    assert!(!outcome.code.contains("dispatch(0)"), "{}", outcome.code);
}

#[test]
fn relocates_a_dispatcher_branch_that_reads_host_state() {
    let source = r#"
function dispatch(code) {
    switch (code) {
        case 0: return window.value;
        default: return 42;
    }
}
console.log(dispatch(0));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(!outcome.code.contains("dispatch(0)"), "{}", outcome.code);
    assert!(outcome.code.contains("window.value"), "{}", outcome.code);
}

#[test]
fn relocates_a_recursive_dispatcher_whose_selected_branch_reads_host_state() {
    // `check(0)` selects `!check(1)`. The inner invocation selects the
    // branch that reads `window`. The selector follows the recursion with
    // its concrete argument, so the relocated expression is the branch
    // this call actually reaches, not a constant guess.
    let source = r#"
function check(code) {
    switch (code) {
        case 0: return !check(1);
        case 1: return window.ready;
        default: return false;
    }
}
console.log(check(0));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(!outcome.code.contains("check(0)"), "{}", outcome.code);
    assert!(outcome.code.contains("window.ready"), "{}", outcome.code);
    assert!(
        !outcome.code.contains("console.log(true)"),
        "{}",
        outcome.code
    );
}

#[test]
fn folds_a_pure_recursive_dispatcher_path() {
    // `check(0)` executes `!check(1)`, and the inner invocation selects a
    // pure branch. The path scan follows the self-call with its concrete
    // argument, so the recursion is no longer a blanket refusal.
    let source = r#"
function check(code) {
    switch (code) {
        case 0: return !check(1);
        case 1: return true;
        default: return false;
    }
}
console.log(check(0));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(
        outcome.code.contains("console.log(false)"),
        "{}",
        outcome.code
    );
    assert!(!outcome.code.contains("check(0)"), "{}", outcome.code);
}

#[test]
fn refuses_a_recursive_call_whose_argument_reads_a_shadowed_local() {
    // The follow-up evaluation only knows parameter bindings. `key` in the
    // self-call is a body local (`1`), not the root constant (`2`), so
    // resolving it from the root would select the pure case 2 while the
    // real call reaches the shared-array write in case 1.
    let source = r#"
const key = 2;
const shared = [];
function dispatch(code) {
    var key = 1;
    switch (code) {
        case 0: return dispatch(key);
        case 1: shared.push(9); return 1;
        case 2: return 42;
    }
}
console.log(dispatch(0), shared.length);
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(outcome.code.contains("dispatch(0)"), "{}", outcome.code);
}

#[test]
fn refuses_a_recursive_path_that_never_reaches_a_terminal_branch() {
    // `spin` only recurses with a larger argument. Following that path
    // would never finish, so the depth bound must turn it into a refusal.
    // The trial evaluator also refuses it, because its own depth budget
    // runs out before a value is produced.
    let source = r#"
function spin(n) {
    switch (n) {
        case 0: return 0;
        default: return spin(n + 1);
    }
}
console.log(spin(1));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(outcome.code.contains("spin(1)"), "{}", outcome.code);
    assert!(!outcome.code.contains("console.log(0)"), "{}", outcome.code);
}

#[test]
fn follows_switch_fallthrough_and_default() {
    let source = r#"
function dispatch(code) {
    switch (code) {
        case 0:
        case 1: return 7;
        default: return 9;
    }
}
console.log(dispatch(1), dispatch(5));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(
        outcome.code.contains("console.log(7, 9)"),
        "{}",
        outcome.code
    );
    assert!(!outcome.code.contains("dispatch(1)"), "{}", outcome.code);
    assert!(!outcome.code.contains("dispatch(5)"), "{}", outcome.code);
}

#[test]
fn folds_a_decoder_through_an_impure_dispatcher() {
    // `dispatch` mentions `window` in a branch this call never takes, so
    // static purity rejects it. The trial runs the selected branch and
    // keeps the fold only because the cache write is private.
    let source = r#"
var cache = [];
function dispatch(op, n, values) {
    return op === 3 ? n < values["length"] : window.state;
}
function decode(n) {
    var cached = cache[n];
    if (cached !== undefined) return cached;
    var text = "ABC", out = [];
    for (var i = 0; i < text.length; i++) {
        if (!dispatch(3, i, text)) break;
        out.push("".constructor.fromCharCode(text.charCodeAt(i)));
    }
    return cache[n] = out.join("");
}
console.log(decode(1));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(
        outcome.code.contains("console.log(\"ABC\")"),
        "{}",
        outcome.code
    );
    assert!(!outcome.code.contains("decode(1)"), "{}", outcome.code);
}

#[test]
fn hoists_a_var_declared_in_a_sibling_switch_case() {
    // Only `case 1` runs the `for (var c = ...)`, but `var` is
    // function-scoped: `case 2` may write `c` without running that case.
    let source = r#"
function pick(mode) {
    switch (mode) {
        case 1:
            for (var c = 0; c < 2; c++) {}
            break;
        case 2:
            c = 5;
            return c;
    }
    return c;
}
console.log(pick(2));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(outcome.code.contains("console.log(5)"), "{}", outcome.code);
    assert!(outcome.issues.is_empty(), "{:?}", outcome.issues);
}
