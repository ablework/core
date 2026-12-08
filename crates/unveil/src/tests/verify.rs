use crate::verify::*;

#[test]
fn detects_new_dangling_reference() {
    let orig = r#"function f() { const a = 1; return a + 2; }"#;
    let broken = r#"function f() { return a + 2; }"#;
    let report = compare(orig, broken);
    assert!(!report.ok);
    assert_eq!(report.new_unresolved, vec!["a".to_owned()]);
}

#[test]
fn detects_broken_syntax_and_dropped_exports() {
    let orig = r#"import { x } from "./dep.js"; export const foo = String.raw`a\nb`; export default function bar() { return x; }"#;
    let broken_syntax = r#"import { x } from "./dep.js"; export const foo = String.raw"a\nb";"#;
    assert!(compare(orig, broken_syntax).parse_broken);

    let dropped_export = r#"import { x } from "./dep.js"; const foo = String.raw`a\nb`;"#;
    let report = compare(orig, dropped_export);
    assert!(!report.ok);
    assert_eq!(
        report.dropped_exports,
        vec!["default".to_owned(), "foo".to_owned()]
    );
}

#[test]
fn accepts_clean_folding_and_standard_globals() {
    let orig = r#"function f(x) { return globalThis["Math"].imul(x, 3); }"#;
    let clean = r#"function f(x) { return Math.imul(x, 3); }"#;
    let report = compare(orig, clean);
    assert!(report.ok, "{report:?}");
}

#[test]
fn detects_dropped_cjs_exports_and_corrupted_shorthand_keys() {
    let before = "function f(a) { return { a }; }\nmodule.exports = { f };";
    let dropped_cjs = "function f(a) { return { a }; }";
    let rep = compare(before, dropped_cjs);
    assert!(!rep.ok);
    assert!(rep.dropped_cjs_exports.contains(&"default".to_owned()));

    let bad_shorthand = "function f(renamed) { return { renamed }; }\nmodule.exports = { f };";
    let rep2 = compare_rename_snapshots(&snapshot(before), &snapshot(bad_shorthand));
    assert!(!rep2.ok);
    assert!(
        rep2.dropped_shorthand_keys
            .iter()
            .any(|k| k.starts_with("a ")),
        "{rep2:?}"
    );
}
