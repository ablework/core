use crate::transform::run;

#[test]
fn desugars_with_statement_and_enables_constant_folding() {
    let source = r#"
const tbl = { a: 10, b: 32 };
with (tbl) {
    console.log(a + b);
}
"#;
    let outcome = run(source, true, true);
    assert!(!outcome.code.contains("with"), "{}", outcome.code);
    assert!(outcome.code.contains("console.log(42)"), "{}", outcome.code);
}

#[test]
fn respects_local_shadowing_inside_with_statement() {
    let source = r#"
const tbl = { a: 10, b: 32 };
with (tbl) {
    let a = 5;
    console.log(a + b);
}
"#;
    let outcome = run(source, true, true);
    assert!(!outcome.code.contains("with"), "{}", outcome.code);
    assert!(!outcome.code.contains("tbl."), "{}", outcome.code);
    assert!(outcome.code.contains("a + 32"), "{}", outcome.code);
}
