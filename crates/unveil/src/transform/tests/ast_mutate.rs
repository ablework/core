use crate::transform::{ast_mutate, run};

#[test]
fn mutates_unary_binary_yoda_de_morgan_members_and_branches_in_place() {
    let source = r#"
const a = !0;
const b = !!1;
const c = (1 << 4) + (0xff & 0x0f);
const d = !(x === 5);
const e = "ok" === status;
const f = obj["foo_bar"];
if (false) {
    const unused = 123;
}
if (true) {
    console.log(a, b, c, d, e, f);
} else {
    const dead = 999;
}
"#;
    let (code, stats, _map) = ast_mutate::run_tier1(source, true, true).expect("should mutate");
    assert!(stats.constants >= 4, "{stats:?}");
    assert!(stats.accessors >= 1, "{stats:?}");
    assert!(stats.branches >= 2, "{stats:?}");
    assert!(code.contains("const a = true;"), "{code}");
    assert!(code.contains("const b = true;"), "{code}");
    assert!(code.contains("const c = 31;"), "{code}");
    assert!(code.contains("x !== 5"), "{code}");
    assert!(code.contains("status === \"ok\""), "{code}");
    assert!(code.contains("obj.foo_bar"), "{code}");
    assert!(!code.contains("123"), "{code}");
    assert!(!code.contains("999"), "{code}");
    assert!(code.contains("console.log(a, b, c, d, e, f);"), "{code}");
}

#[test]
fn preserves_negative_zero_hoisted_var_and_host_sinks_and_returns_none_when_no_op() {
    let clean = "const x = foo.bar + 1;\n";
    assert!(ast_mutate::run_tier1(clean, true, true).is_none());

    let tricky = r#"
const trigger = !0;
const negZero = -1 * 0;
if (false) {
    var hoisted = 1;
}
if (false) {
    eval("1+1");
}
const proto = obj["__proto__"];
console.log(negZero, proto, trigger);
"#;
    let (tier1_code, _, _) = ast_mutate::run_tier1(tricky, true, true).expect("trigger mutates");
    assert!(tier1_code.contains("trigger = true"), "{tier1_code}");
    assert!(!tier1_code.contains("negZero = 0;"), "{tier1_code}");
    assert!(tier1_code.contains("var hoisted = 1;"), "{tier1_code}");
    assert!(tier1_code.contains("eval(\"1+1\")"), "{tier1_code}");
    assert!(tier1_code.contains("[\"__proto__\"]"), "{tier1_code}");

    let out = run(tricky, true, true);
    assert!(out.code.contains("console.log("), "{}", out.code);
}
