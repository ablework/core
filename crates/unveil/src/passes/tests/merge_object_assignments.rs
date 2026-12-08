use crate::transform::run;

fn compact(code: &str) -> String {
    code.chars().filter(|ch| !ch.is_whitespace()).collect()
}

#[test]
fn quotes_non_identifier_property_keys() {
    let source =
        r#"function f() { var t = {}; t["foo-bar"] = 1; t["baz qux"] = 2; return t; } f();"#;
    let outcome = run(source, true, true);
    let compacted = compact(&outcome.code);
    assert!(
        compacted.contains(r#""foo-bar":1"#) && compacted.contains(r#""bazqux":2"#)
            || outcome.code.contains(r#""foo-bar": 1"#),
        "{}",
        outcome.code
    );
    assert!(
        outcome.issues.is_empty(),
        "{:?}\n{}",
        outcome.issues,
        outcome.code
    );
}

#[test]
fn protects_proto_property_with_computed_key() {
    let source = r#"function f() { var t = {}; t["__proto__"] = 1; return t; } f();"#;
    let outcome = run(source, true, true);
    let compacted = compact(&outcome.code);
    assert!(compacted.contains(r#"["__proto__"]:1"#), "{}", outcome.code);
    assert!(
        outcome.issues.is_empty(),
        "{:?}\n{}",
        outcome.issues,
        outcome.code
    );
}

#[test]
fn does_not_merge_shadowed_binding_with_same_name() {
    let source = r#"
var t = 10;
function f() {
    var t = {};
    t.a = 1;
    return t;
}
console.log(t, f());
"#;
    let outcome = run(source, true, true);
    let analyzed = prism::analyze_file(std::path::Path::new("out.js"), &outcome.code, |_| ());
    assert!(
        !analyzed.fatal_error && analyzed.diagnostics.is_empty(),
        "{}",
        outcome.code
    );
    assert!(
        outcome.issues.is_empty(),
        "{:?}\n{}",
        outcome.issues,
        outcome.code
    );
}

#[test]
fn merges_pure_function_expression_rhs() {
    let source = r#"
function f(x) {
    var ops = {};
    ops.add = function(a, b) { return a + b; };
    ops.sub = function(a, b) { return a - b; };
    return ops.add(x, 1) + ops.sub(x, 2);
}
console.log(f(5));
"#;
    let outcome = run(source, true, true);
    // Once ops.add/ops.sub are merged into the object literal, wrappers/inline folds them.
    assert!(
        outcome.code.contains("x + 1") || outcome.code.contains("add:"),
        "{}",
        outcome.code
    );
    assert!(!outcome.code.contains("ops.add ="), "{}", outcome.code);
}
