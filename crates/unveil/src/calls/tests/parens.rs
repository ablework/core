#[test]
fn parenthesizes_a_negative_result_before_a_member_access() {
    // `-1.toFixed(2)` does not parse: the lexer reads `1.` as the number
    // and rejects `toFixed` after it. The fold must keep the call's result
    // as one operand so the member access applies to it.
    let source = r#"
function minus() { return -1; }
console.log(minus().toFixed(2));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(outcome.code.contains("(-1).toFixed(2)"), "{}", outcome.code);
    assert!(outcome.issues.is_empty(), "{:?}", outcome.issues);
}

#[test]
fn parenthesizes_an_integer_result_before_a_member_access() {
    // `1.toFixed(2)` is the same trap for a positive integer.
    let source = r#"
function one() { return 1; }
console.log(one().toFixed(2));
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(outcome.code.contains("(1).toFixed(2)"), "{}", outcome.code);
    assert!(outcome.issues.is_empty(), "{:?}", outcome.issues);
}

#[test]
fn parenthesizes_a_negative_result_after_a_minus_operator() {
    // Without brackets the replacement joins the operator into `--`.
    let source = r#"
function minus() { return -1; }
console.log(window.n-minus());
"#;
    let outcome = crate::transform::run(source, true, true);
    assert!(outcome.code.contains("window.n-(-1)"), "{}", outcome.code);
    assert!(outcome.issues.is_empty(), "{:?}", outcome.issues);
}
