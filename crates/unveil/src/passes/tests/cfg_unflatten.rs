use crate::transform::run;

#[test]
fn dominator_structuring_recovers_post_test_natural_loop() {
    // State 1 is a Jump-header (body runs BEFORE condition check in state 2):
    // without Cooper-Harvey-Kennedy dominator natural-loop detection this stays flattened.
    let source = r#"
function countUp(limit) {
    let total = 0;
    let i = 0;
    let s = 1;
    while (s !== 99) {
        switch (s) {
            case 1:
                total += i;
                i += 1;
                s = 2;
                break;
            case 2:
                s = i < limit ? 1 : 3;
                break;
            case 3:
                return total;
        }
    }
}
console.log(countUp(5));
"#;
    let outcome = run(source, true, true);
    assert!(
        !outcome.code.contains("switch"),
        "code={}\nissues={:?}",
        outcome.code,
        outcome.issues
    );
    assert!(outcome.code.contains("while (true)"), "{}", outcome.code);
    assert!(outcome.code.contains("break;"), "{}", outcome.code);
    assert!(outcome.stats.unflattened >= 1, "{:?}", outcome.stats);
}

#[test]
fn unflattens_for_ever_xor_state_machine_with_default_arm() {
    let source = r#"
function compute(x) {
    let acc = 0;
    let state = 1;
    for (;;) {
        switch (state) {
            case 1:
                acc += 10;
                state = x > 0 ? state ^ 3 : state ^ 7;
                break;
            case 2:
                acc += 5;
                state ^= 2;
                break;
            case 6:
                acc += 1;
                state = 0;
                break;
            case 0:
                return acc;
            default:
                acc = -1;
                break;
        }
    }
}
console.log(compute(1), compute(-1));
"#;
    let outcome = run(source, true, true);
    assert!(
        !outcome.code.contains("switch"),
        "code={}\nissues={:?}",
        outcome.code,
        outcome.issues
    );
    assert!(outcome.code.contains("acc += 10"), "{}", outcome.code);
    assert!(outcome.code.contains("acc += 5"), "{}", outcome.code);
    assert!(outcome.code.contains("return acc"), "{}", outcome.code);
    assert!(outcome.stats.unflattened >= 1, "{:?}", outcome.stats);
}

#[test]
fn unflattens_irreducible_two_entry_switch_via_cfg_structurer() {
    let source = r#"
function irred(entryFlag, keepGoing) {
    let s = 0;
    while (s !== 99) {
        switch (s) {
            case 0:
                init();
                s = entryFlag ? 1 : 2;
                break;
            case 1:
                step1();
                s = 2;
                break;
            case 2:
                step2();
                s = keepGoing ? 1 : 99;
                break;
        }
    }
    done();
}
irred(true, false);
"#;
    let outcome = run(source, true, true);
    assert!(
        !outcome.code.contains("switch"),
        "code={}\nissues={:?}",
        outcome.code,
        outcome.issues
    );
    assert!(outcome.code.contains("step1()"), "{}", outcome.code);
    assert!(outcome.code.contains("step2()"), "{}", outcome.code);
    assert!(outcome.stats.unflattened >= 1, "{:?}", outcome.stats);
}
