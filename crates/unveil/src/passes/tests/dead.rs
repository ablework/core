use crate::transform::run;

fn compact(code: &str) -> String {
    code.chars().filter(|ch| !ch.is_whitespace()).collect()
}

#[test]
fn removes_a_declaration_shadowed_by_a_parameter_name() {
    // The decoder is unreferenced. The `decode` reference inside `use`
    // resolves to the parameter, not to the function declaration, so a
    // by-name scan would keep the decoder alive.
    let source = r#"function factory(n){function decode(x){return "decoded:"+x;}function use(decode){return decode(n);}return use(n);}factory("y");"#;
    let outcome = run(source, true, true);
    let compacted = compact(&outcome.code);
    assert!(!compacted.contains("functiondecode"), "{}", outcome.code);
    assert!(
        compacted.contains("functionuse(decode)"),
        "{}",
        outcome.code
    );
}

#[test]
fn removes_unused_helper_functions() {
    let source = r#"function hi(){function unused(){return 1;}function used(){return Math.random();}return used();}hi();"#;
    let outcome = run(source, true, true);
    let compacted = compact(&outcome.code);
    assert!(!compacted.contains("unused"), "{}", outcome.code);
    assert!(compacted.contains("functionused"), "{}", outcome.code);
    assert!(outcome.stats.dead >= 1, "{}", outcome.code);
}

#[test]
fn removes_unused_constant_locals() {
    let source = r#"function hi(){var a="x";var b=call();return 1;}hi();"#;
    let outcome = run(source, true, true);
    let compacted = compact(&outcome.code);
    assert!(!compacted.contains("vara"), "{}", outcome.code);
    assert!(compacted.contains("varb=call()"), "{}", outcome.code);
}

#[test]
fn keeps_closure_capture() {
    // The captured value comes from a call, so it is not a literal the
    // folder may seed into the callee's environment and the wrapper cannot
    // be folded away.
    let source = r#"function hi(){var v=call();function f(){return v;}return f();}hi();"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("call()"), "{}", outcome.code);
    assert!(outcome.code.contains("function f"), "{}", outcome.code);
}

#[test]
fn folds_a_wrapper_reading_a_literal_local() {
    // A wrapper that only reads a literal local can be replaced by that
    // value; the local and the wrapper then have no remaining reader.
    let source = r#"function hi(){var v="x";function f(){return v;}return f();}hi();"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("\"x\""), "{}", outcome.code);
    assert!(!outcome.code.contains("function f"), "{}", outcome.code);
}

#[test]
fn keeps_top_level_bindings() {
    let source = r#"var top="x";function also(){return 1;}console.log("ok");"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("var top"), "{}", outcome.code);
    assert!(outcome.code.contains("function also"), "{}", outcome.code);
}

#[test]
fn eval_disables_the_pass() {
    let source =
        r#"function hi(){var secret="x";function unused(){return 1;}eval("window");}hi();"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("function unused"), "{}", outcome.code);
    assert!(outcome.stats.dead == 0, "{}", outcome.code);
}

#[test]
fn keeps_unused_object_with_computed_key_side_effect() {
    let source = r#"function hi(){var x={[sideEffect()]:1};return 0;}hi();"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("sideEffect()"), "{}", outcome.code);
}

#[test]
fn prunes_unreachable_code_after_return_while_preserving_hoisted_decls() {
    let source = r#"
function f(x) {
var v = hoisted();
return x + v;
decoy(x[8]);
function hoisted() { return ext(); }
}
f(1);
"#;
    let outcome = run(source, true, true);
    assert!(!outcome.code.contains("decoy"), "{}", outcome.code);
    assert!(
        outcome.code.contains("function hoisted"),
        "{}",
        outcome.code
    );
    assert!(outcome.issues.is_empty(), "{:?}", outcome.issues);
}

#[test]
fn unwraps_redundant_bare_blocks_without_lexical_decls() {
    let source = r#"
function f(x) {
if (true) {
    log(x);
}
{
    let scoped = x + 1;
    log(scoped);
}
}
f(1);
"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("log(x);"), "{}", outcome.code);
    assert!(outcome.code.contains("let scoped"), "{}", outcome.code);
    assert!(outcome.issues.is_empty(), "{:?}", outcome.issues);
}

#[test]
fn removes_dead_int32_mba_temps_after_folding() {
    let source = r#"
function mbaAdd(a, b) {
    const x = a | 0;
    const y = b | 0;
    const t1 = x ^ y;
    const t2 = 2 * (x & y);
    return (t1 + t2) | 0;
}
"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("x + y"), "{}", outcome.code);
    assert!(!outcome.code.contains("t1"), "{}", outcome.code);
    assert!(!outcome.code.contains("t2"), "{}", outcome.code);
    assert!(outcome.issues.is_empty(), "{:?}", outcome.issues);
}

#[test]
fn keeps_uncoerced_param_bitwise_dead_local_and_tdz_reads() {
    let uncoerced = r#"
function f(a, b) {
    const t = a ^ b;
    return 1;
}
f(1, 2);
"#;
    let uncoerced_out = run(uncoerced, true, true);
    assert!(
        uncoerced_out.code.contains("const t = a ^ b"),
        "{}",
        uncoerced_out.code
    );

    let tdz = r#"
function outer(a) {
    function inner() {
        const t = x ^ 1;
        return 0;
    }
    const r = inner();
    const x = a | 0;
    return r + x;
}
outer(3);
"#;
    let tdz_out = run(tdz, true, true);
    assert!(tdz_out.code.contains("const t = x ^ 1"), "{}", tdz_out.code);
}
