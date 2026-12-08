use crate::transform::run;

#[test]
fn pure_string_raw_discarded_arm_is_pure() {
    let source =
        r#"if ((String.raw`\u0041${1}`, true)) { console.log("A"); } else { console.log("B"); }"#;
    let outcome = run(source, true, true);
    assert!(
        outcome.code.contains("console.log(\"A\")"),
        "{}",
        outcome.code
    );
    assert!(
        !outcome.code.contains("console.log(\"B\")"),
        "{}",
        outcome.code
    );
}

#[test]
fn impure_string_raw_interpolation_is_not_pure() {
    let source =
        r#"if ((String.raw`\u0041${f()}`, true)) { console.log("A"); } else { console.log("B"); }"#;
    let outcome = run(source, true, true);
    assert!(
        outcome.code.contains("console.log(\"A\")"),
        "{}",
        outcome.code
    );
    assert!(
        outcome.code.contains("console.log(\"B\")"),
        "{}",
        outcome.code
    );
}

// A discarded comma arm may only be dropped when evaluating it cannot
// change program state. Each case below reached `is_pure`, was reported
// pure, and had its effect deleted along with the arm.

#[test]
fn discarded_delete_arm_keeps_both_branches() {
    let source = r#"if ((delete window.x, true)) { a(); } else { b(); }"#;
    let outcome = run(source, true, true);
    assert!(
        outcome.code.contains("b()"),
        "dropped a delete: {}",
        outcome.code
    );
}

#[test]
fn discarded_array_spread_arm_keeps_both_branches() {
    let source = r#"if (([...window.list], true)) { a(); } else { b(); }"#;
    let outcome = run(source, true, true);
    assert!(
        outcome.code.contains("b()"),
        "dropped a spread: {}",
        outcome.code
    );
}

#[test]
fn discarded_object_spread_arm_keeps_both_branches() {
    let source = r#"if (({...window.list}, true)) { a(); } else { b(); }"#;
    let outcome = run(source, true, true);
    assert!(
        outcome.code.contains("b()"),
        "dropped an object spread: {}",
        outcome.code
    );
}

#[test]
fn discarded_class_arm_keeps_both_branches() {
    let source = r#"if ((class { [f()]() {} }, true)) { a(); } else { b(); }"#;
    let outcome = run(source, true, true);
    assert!(
        outcome.code.contains("b()"),
        "dropped a class expression: {}",
        outcome.code
    );
}

#[test]
fn discarded_constant_arm_is_still_dropped() {
    let source = r#"if ((1, true)) { a(); } else { b(); }"#;
    let outcome = run(source, true, true);
    assert!(
        !outcome.code.contains("b()"),
        "constant arm no longer folds: {}",
        outcome.code
    );
}

#[test]
fn ecma262_throwing_discards_are_not_dropped() {
    for expr in [
        "1 in 2",
        "1 instanceof 2",
        "null.foo",
        "undefined.foo",
        "(1).toFixed(200)",
        "new Array(-1)",
        "+{ valueOf: () => sideEffect() }",
    ] {
        let source =
            format!("if (({expr}, true)) {{ console.log(\"A\"); }} else {{ console.log(\"B\"); }}");
        let outcome = run(&source, true, true);
        assert!(
            outcome.code.contains("console.log(\"B\")"),
            "throwing/effectful expression `{expr}` must not be dropped:\n{}",
            outcome.code
        );
    }
}
