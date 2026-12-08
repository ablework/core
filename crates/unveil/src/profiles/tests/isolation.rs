use crate::profiles::ProfileSet;
use crate::transform::run_with_profiles;

#[test]
fn generic_profile_applies_ecmascript_hints_without_react_or_web() {
    let source = r#"
function app(a) {
    const b = new Map();
    const c = document.createElement("canvas");
    const d = r.c(2);
    const [e, f] = r.useState(0);
    return (0, r.jsx)("div", { b, c, d, e, f, a });
}
export { app };
"#;
    let generic = run_with_profiles(source, true, true, false, ProfileSet::generic());
    // Pure ECMAScript naming still works.
    assert!(
        generic.code.contains("const map = new Map()"),
        "{}",
        generic.code
    );
    // Web Platform & React hints stay off in generic mode.
    assert!(!generic.code.contains("const canvas ="), "{}", generic.code);
    assert!(!generic.code.contains("const $cache ="), "{}", generic.code);
    assert!(
        !generic.code.contains("[state, setState]"),
        "{}",
        generic.code
    );
    assert!(generic.code.contains("(0, r.jsx)"), "{}", generic.code);
}

#[test]
fn web_profile_enables_dom_hints_without_react() {
    let source = r#"
function draw() {
    const c = document.createElement("canvas");
    const d = r.c(2);
    const [e, f] = r.useState(0);
    return (0, r.jsx)("div", { c, d, e, f });
}
export { draw };
"#;
    let web = run_with_profiles(source, true, true, false, ProfileSet::web());
    assert!(web.code.contains("const canvas ="), "{}", web.code);
    assert!(!web.code.contains("const $cache ="), "{}", web.code);
    assert!(!web.code.contains("[state, setState]"), "{}", web.code);
    assert!(web.code.contains("(0, r.jsx)"), "{}", web.code);
}

#[test]
fn all_profile_enables_react_and_web_hints() {
    let source = r#"
function app() {
    const c = document.createElement("canvas");
    const d = r.c(2);
    const [e, f] = r.useState(0);
    return (0, r.jsx)("div", { c, d, e, f });
}
export { app };
"#;
    let all = run_with_profiles(source, true, true, false, ProfileSet::all());
    assert!(all.code.contains("const canvas ="), "{}", all.code);
    assert!(all.code.contains("const $cache ="), "{}", all.code);
    assert!(all.code.contains("[state, setState]"), "{}", all.code);
    assert!(!all.code.contains("(0, r.jsx)"), "{}", all.code);
    assert!(all.code.contains("r.jsx("), "{}", all.code);
}

#[test]
fn profile_parser_accepts_single_and_combined_names() {
    assert_eq!(
        ProfileSet::from_name("generic").unwrap(),
        ProfileSet::generic()
    );
    assert_eq!(
        ProfileSet::from_name("web").unwrap(),
        ProfileSet {
            web: true,
            react: false,
            webext: false,
            telemetry: false
        }
    );
    assert_eq!(
        ProfileSet::from_name("web,react").unwrap(),
        ProfileSet {
            web: true,
            react: true,
            webext: false,
            telemetry: false
        }
    );
    assert_eq!(
        ProfileSet::from_name("webext").unwrap(),
        ProfileSet {
            web: false,
            react: false,
            webext: true,
            telemetry: false
        }
    );
    assert_eq!(ProfileSet::from_name("all").unwrap(), ProfileSet::all());
    assert!(ProfileSet::from_name("unknown-fw").is_err());
}
