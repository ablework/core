use crate::transform::run;

/// Removes whitespace so assertions do not depend on printer indentation.
fn compact(code: &str) -> String {
    code.chars().filter(|ch| !ch.is_whitespace()).collect()
}

#[test]
fn folds_local_object_read_through_alias() {
    let source = r#"function hi(){var t={};t["k"]="v";var a=t;console.log(a["k"]);}hi();"#;
    let outcome = run(source, true, true);
    let compacted = compact(&outcome.code);
    assert!(
        outcome.code.contains("console.log(\"v\")"),
        "{}",
        outcome.code
    );
    assert!(!compacted.contains("vart="), "{}", outcome.code);
    assert!(!compacted.contains("vara="), "{}", outcome.code);
    assert!(outcome.stats.objects >= 1, "{}", outcome.code);
}

#[test]
fn keeps_object_passed_to_unknown_consumer() {
    let source = r#"function hi(){var t={};t["k"]="v";use(t);console.log(t["k"]);}hi();"#;
    let outcome = run(source, true, true);
    let compacted = compact(&outcome.code);
    assert!(compacted.contains("vart={k:\"v\"}"), "{}", outcome.code);
    assert_eq!(outcome.stats.objects, 1, "{}", outcome.code);
}

#[test]
fn keeps_object_captured_by_closure() {
    let source = r#"var t={};t["k"]="v";function f(){return t["k"];}console.log(f());"#;
    let outcome = run(source, true, true);
    let compacted = compact(&outcome.code);
    assert!(
        outcome.code.contains("console.log(\"v\")"),
        "{}",
        outcome.code
    );
    assert!(!compacted.contains("vart="), "{}", outcome.code);
}

#[test]
fn folds_known_key_beside_unknown_key() {
    let source = r#"function hi(){var t={};t["k"]="v";var a=t;console.log(a["k"]);console.log(t["other"]);}hi();"#;
    let outcome = run(source, true, true);
    let compacted = compact(&outcome.code);
    assert!(
        outcome.code.contains("console.log(\"v\")"),
        "{}",
        outcome.code
    );
    assert!(compacted.contains("vart={k:\"v\"}"), "{}", outcome.code);
    assert!(compacted.contains("t.other"), "{}", outcome.code);
    assert!(outcome.stats.objects >= 2, "{}", outcome.code);
}

#[test]
fn keeps_object_with_non_constant_assignment() {
    let source = r#"function hi(){var t={};t["k"]=window.x;console.log(t["k"]);}hi();"#;
    let outcome = run(source, true, true);
    let compacted = compact(&outcome.code);
    assert!(compacted.contains("vart={};"), "{}", outcome.code);
    assert_eq!(outcome.stats.objects, 0, "{}", outcome.code);
}

#[test]
fn rewrites_string_key_accessors_only() {
    let source = r#"console["log"]("x");var arr=[1,2,3];console.log(arr[0]);"#;
    let outcome = run(source, true, true);
    assert!(
        outcome.code.contains("console.log(\"x\")"),
        "{}",
        outcome.code
    );
    assert!(outcome.stats.accessors >= 1, "{}", outcome.code);
    assert!(outcome.code.contains("arr[0]"), "{}", outcome.code);
    assert!(!outcome.code.contains("arr.0"), "{}", outcome.code);
}

#[test]
fn keeps_object_whose_alias_escapes() {
    let source = r#"function hi(){var t={};t["k"]="v";var a=t;f(a);}hi();"#;
    let outcome = run(source, true, true);
    let compacted = compact(&outcome.code);
    assert!(compacted.contains("vart={k:\"v\"}"), "{}", outcome.code);
    assert!(compacted.contains("vara=t"), "{}", outcome.code);
    assert_eq!(outcome.stats.objects, 1, "{}", outcome.code);
}

#[test]
fn folds_literal_object_reads_through_alias() {
    let source = r#"function hi(){var table={"greeting":"Hello",name:"World"};var a=table;console.log(a["greeting"]+" "+a.name);}hi();"#;
    let outcome = run(source, true, true);
    assert!(
        outcome.code.contains("console.log(\"Hello World\")"),
        "{}",
        outcome.code
    );
    let compacted = compact(&outcome.code);
    assert!(!compacted.contains("vartable="), "{}", outcome.code);
    assert!(!compacted.contains("vara="), "{}", outcome.code);
    assert!(outcome.stats.objects >= 2, "{}", outcome.code);
}

#[test]
fn folds_constant_property_beside_unmodelled_one() {
    let source = r#"function hi(){var table={a:"x",b:window.y};console.log(table["a"]);}hi();"#;
    let outcome = run(source, true, true);
    let compacted = compact(&outcome.code);
    assert!(
        outcome.code.contains("console.log(\"x\")"),
        "{}",
        outcome.code
    );
    assert!(compacted.contains("vartable={"), "{}", outcome.code);
    assert!(outcome.stats.objects >= 1, "{}", outcome.code);
}

#[test]
fn folds_immutable_object_across_closure_when_inner_param_reuses_name() {
    let source = r#"
function bundle(arg) {
var v = { l: 187 }, other = call();
function Z(e, n) { return use(n - -v.l, e); }
function shadow(v) { return v + arg; }
return [Z("k", arg), shadow(5), other];
}
bundle(x);
"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("arg - -187"), "{}", outcome.code);
    assert!(!outcome.code.contains("l: 187"), "{}", outcome.code);
    assert!(outcome.code.contains("5 + arg"), "{}", outcome.code);
}
