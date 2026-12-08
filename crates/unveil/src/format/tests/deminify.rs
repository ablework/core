use crate::transform::{run, run_with};

#[test]
fn expands_single_statement_loop_and_multi_declarator() {
    let source = r#"
function f(xs) {
var a = 1, b = 2;
for (var i = 0, n = xs.length; i < n; i++) a += xs[i], b += 1;
if (a > 0) log(a), log(b);
return a + b;
}
f(list);
"#;
    let out = run(source, true, true);
    assert!(out.code.contains("var a = 1;"), "{}", out.code);
    assert!(out.code.contains("var b = 2;"), "{}", out.code);
    assert!(out.code.contains("var i;"), "{}", out.code);
    assert!(out.code.contains("i = 0, len = xs.length"), "{}", out.code);
    assert!(out.code.contains("a += xs[i];"), "{}", out.code);
    assert!(out.code.contains("b += 1;"), "{}", out.code);
    assert!(out.code.contains("log(a);"), "{}", out.code);
    assert!(out.code.contains("log(b);"), "{}", out.code);
}

#[test]
fn expands_typeof_u_comparisons_without_touching_strings_or_comments() {
    let out1 = run(
        r#"var x = typeof foo < "u" ? foo : {}; var y = typeof window.location >= `u`;"#,
        true,
        true,
    );
    assert!(
        out1.code.contains(r#"typeof foo !== "undefined""#),
        "{}",
        out1.code
    );
    assert!(
        out1.code
            .contains(r#"typeof window.location === "undefined""#),
        "{}",
        out1.code
    );

    let untouched = r#"var s = "typeof globalThis < `u`"; // typeof x < `u`"#;
    let out2 = run(untouched, true, true);
    assert!(
        out2.code.contains(r#""typeof globalThis < `u`""#),
        "{}",
        out2.code
    );
}

#[test]
fn expands_array_destructuring_control_flow_and_indirect_react_calls() {
    let source = r#"
function demo(x, r) {
var [p, f] = [document, window];
var [a, b] = [b, a];
if (setup(), x) throw log(), new Error("boom");
for (; x > 0; ) x--;
var ok = typeof x == "number";
var cache = (0, r.c)(4);
var fn = () => (step1(), step2());
use(fn);
return ok ? (s1(), 1) : (s2(), 2);
}
demo(1, react);
"#;
    let out = run_with(source, true, true, true);
    assert!(out.code.contains("var doc = document;"), "{}", out.code);
    assert!(out.code.contains("var win = window;"), "{}", out.code);
    assert!(out.code.contains("[a, b] = [b, a]"), "{}", out.code);
    assert!(out.code.contains("setup();"), "{}", out.code);
    assert!(out.code.contains("while (x > 0)"), "{}", out.code);
    assert!(out.code.contains("typeof x === \"number\""), "{}", out.code);
    assert!(out.code.contains("r.c(4)"), "{}", out.code);
    assert!(!out.code.contains("(0, r.c)"), "{}", out.code);
    assert!(out.code.contains("step1();"), "{}", out.code);
    assert!(out.code.contains("return step2();"), "{}", out.code);
    assert!(out.code.contains("s1();"), "{}", out.code);
    assert!(out.code.contains("return 1;"), "{}", out.code);
    assert!(out.issues.is_empty(), "{:?}", out.issues);
}

#[test]
fn formats_post_codegen_imports_exports_and_numbers() {
    let source = r#"import { alpha, beta, gamma, delta, epsilon } from "./mod";
var x = 5000;
var y = 0.5;
export { alpha, beta, gamma, delta, epsilon };
"#;
    let out = run_with(source, true, true, true);
    assert!(
        out.code.contains("import {\n    alpha,\n    beta,"),
        "{}",
        out.code
    );
    assert!(
        out.code.contains("export {\n    alpha,\n    beta,"),
        "{}",
        out.code
    );
    assert!(out.code.contains("var x = 5000;"), "{}", out.code);
    assert!(out.code.contains("var y = 0.5;"), "{}", out.code);
    assert!(out.issues.is_empty(), "{:?}", out.issues);
}

#[test]
fn wraps_long_method_chains_and_chained_ternaries() {
    let source = r#"
function f(items, a, b) {
const out = items.filter((item) => item.enabled && item.score > 10).map((item) => item.name.trim().toUpperCase()).concat(["EXTRA_MARKER_VALUE"]).join(", ");
const label = a === 1 ? "first_long_branch_label_value_here" : b === 2 ? "second_long_branch_label_value_here" : "fallback_long_branch_label_value_here";
return [out, label];
}
f(list, 1, 2);
"#;
    let out = run_with(source, true, true, true);
    assert!(out.code.contains("\n        .map("), "{}", out.code);
    assert!(out.code.contains("\n        ? "), "{}", out.code);
    assert!(out.code.contains("\n        : "), "{}", out.code);
    assert!(out.issues.is_empty(), "{:?}", out.issues);
}
