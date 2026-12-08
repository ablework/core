use crate::transform::run;

#[test]
fn renames_catch_and_api_locals_safely() {
    let source = r#"
function setup(a, b) {
try {
    var c = new TextEncoder();
    var d = document.createElement("canvas");
    var f = d.getContext("2d");
    a.addEventListener("click", function(e) {
        e.preventDefault();
        return f.fillRect(0, 0, 10, 10);
    });
    return { c, b };
} catch (e) {
    console.error(e);
}
}
setup(btn, 1);
"#;
    let out = run(source, true, true);
    assert!(out.code.contains("catch (err)"), "{}", out.code);
    assert!(
        out.code.contains("var encoder = new TextEncoder()"),
        "{}",
        out.code
    );
    assert!(
        out.code
            .contains("var canvas = document.createElement(\"canvas\")"),
        "{}",
        out.code
    );
    assert!(
        out.code.contains("var ctx = canvas.getContext(\"2d\")"),
        "{}",
        out.code
    );
    assert!(out.code.contains("el.addEventListener"), "{}", out.code);
    assert!(out.code.contains("event.preventDefault()"), "{}", out.code);
    // Shorthand property `{ c }` must preserve original key `c: encoder`.
    assert!(out.code.contains("c: encoder"), "{}", out.code);
}

#[test]
fn does_not_collide_with_existing_or_outer_bindings() {
    let source = r#"
function outer() {
var err = "outer";
try {
    risky();
} catch (e) {
    return [err, e];
}
}
outer();
"#;
    let out = run(source, true, true);
    // Must pick `err2` instead of shadowing outer `err`.
    assert!(out.code.contains("catch (err2)"), "{}", out.code);
    assert!(out.code.contains("[err, err2]"), "{}", out.code);
}

#[test]
fn collapses_destructured_aliases_and_renames_react_and_loops() {
    let source = r#"
function comp(props, r) {
const { userName: n, isActive: a = true } = props;
const t = r.c(2);
for (let e = 0; e < n.length; e++) {
    t[0] = n[e];
}
return [userNameCheck(n), a, t];
}
comp(p, r);
"#;
    let out = crate::transform::run_with(source, true, true, true);
    assert!(out.code.contains("userName,"), "{}", out.code);
    assert!(out.code.contains("isActive = true"), "{}", out.code);
    assert!(!out.code.contains("userName: userName"), "{}", out.code);
    assert!(out.code.contains("const $cache = r.c(2);"), "{}", out.code);
    assert!(
        out.code
            .contains("for (let i = 0; i < userName.length; i++)"),
        "{}",
        out.code
    );
    assert!(out.issues.is_empty(), "{:?}", out.issues);
}

#[test]
fn renames_export_aliases_use_state_and_consistent_helper_params() {
    let source = r#"
function c(props, r) {
const [a, b] = r.useState(0);
function helper(x) { return x + a; }
const totalCount = props.totalCount;
return [helper(totalCount), b];
}
export { c as AnnouncementList };
"#;
    let out = crate::transform::run_with(source, true, true, true);
    assert!(
        out.code.contains("function AnnouncementList("),
        "{}",
        out.code
    );
    assert!(
        out.code.contains("export { AnnouncementList };"),
        "{}",
        out.code
    );
    assert!(
        out.code
            .contains("const [state, setState] = r.useState(0);"),
        "{}",
        out.code
    );
    assert!(
        out.code.contains("function helper(totalCount"),
        "{}",
        out.code
    );
    assert!(out.issues.is_empty(), "{:?}", out.issues);
}
