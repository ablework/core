use crate::transform::run;

fn compact(code: &str) -> String {
    code.chars().filter(|ch| !ch.is_whitespace()).collect()
}

#[test]
fn inlines_a_wrapper_and_keeps_a_sibling_declarator() {
    let source = r#"
const ops = { add: function (a, b) { return a + b; }, label: "kept" }, name = "x";
console.log(ops.add("a", name));
"#;
    let outcome = run(source, true, false);
    assert!(!outcome.code.contains("ops"), "{}", outcome.code);
    assert!(outcome.code.contains("name = \"x\""), "{}", outcome.code);
    assert!(
        compact(&outcome.code).contains("console.log((\"a\"+name))"),
        "{}",
        outcome.code
    );
}

#[test]
fn keeps_an_object_read_outside_a_call() {
    let source = r#"
const ops = { add: function (a, b) { return a + b; } };
const add = ops.add;
console.log(add("a", "b"));
"#;
    let outcome = run(source, true, false);
    assert!(outcome.code.contains("ops.add"), "{}", outcome.code);
}

#[test]
fn inlines_a_wrapper_that_reorders_pure_arguments() {
    let source = r#"
const ops = { add: function (a, b) { return b + a; } };
console.log(ops.add("a", "b"));
"#;
    let outcome = run(source, true, false);
    assert!(!outcome.code.contains("ops"), "{}", outcome.code);
    assert!(outcome.code.contains("\"ba\""), "{}", outcome.code);
}

#[test]
fn keeps_a_wrapper_that_reorders_impure_arguments() {
    let source = r#"
const ops = { add: function (a, b) { return b + a; } };
console.log(ops.add(console.log("a"), "b"));
"#;
    let outcome = run(source, true, false);
    assert!(outcome.code.contains("ops.add"), "{}", outcome.code);
}
