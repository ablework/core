use crate::transform::run;

#[test]
fn keeps_only_called_arms() {
    let source = r#"
        function J(n, r) { return n === 1 ? one(r) : n === 2 ? two(r) : n === 3 ? three(r) : undefined; }
        J(1, x); J(3, y);
    "#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("case 1"), "{}", outcome.code);
    assert!(outcome.code.contains("case 3"), "{}", outcome.code);
    assert!(!outcome.code.contains("case 2"), "{}", outcome.code);
    assert!(!outcome.code.contains("two("), "{}", outcome.code);
    assert_eq!(outcome.stats.dispatchers, 1);
}

#[test]
fn refuses_a_function_used_as_a_value() {
    let source = r#"
        function J(n) { return n === 1 ? "one" : n === 2 ? "two" : undefined; }
        use(J); J(1);
    "#;
    let outcome = run(source, true, true);
    assert!(!outcome.code.contains("case 1"), "{}", outcome.code);
    assert_eq!(outcome.stats.dispatchers, 0);
}

#[test]
fn refuses_an_unknown_opcode() {
    let source = r#"
        function J(n) { return n === 1 ? "one" : n === 2 ? "two" : undefined; }
        J(1); J(x);
    "#;
    let outcome = run(source, true, true);
    assert!(!outcome.code.contains("case 1"), "{}", outcome.code);
    assert_eq!(outcome.stats.dispatchers, 0);
}

#[test]
fn prunes_guarded_if_dispatchers() {
    let source = r#"
        function W(n, r) {
            if (n === 1) return one(r);
            if (n !== 2) {
                if (n === 3) return three(r);
            }
            return undefined;
        }
        W(1, x); W(3, y);
    "#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("case 1"), "{}", outcome.code);
    assert!(outcome.code.contains("case 3"), "{}", outcome.code);
    assert!(!outcome.code.contains("case 2"), "{}", outcome.code);
    assert!(!outcome.code.contains("n !== 2"), "{}", outcome.code);
    assert_eq!(outcome.stats.dispatchers, 1);
}

#[test]
fn prunes_switch_dispatchers() {
    let source = r#"
        function N(n, r) {
            switch (n) {
                case 0:
                case 1: return r;
                case 2: return r * 2;
            }
            return undefined;
        }
        N(0, x); N(2, y);
    "#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("case 0"), "{}", outcome.code);
    assert!(outcome.code.contains("case 2"), "{}", outcome.code);
    assert!(!outcome.code.contains("case 1"), "{}", outcome.code);
    assert!(!outcome.code.contains("other("), "{}", outcome.code);
    assert_eq!(outcome.stats.dispatchers, 1);
}

#[test]
fn resolves_constant_opcodes() {
    let source = r#"
        var a = 1, b = 2, c = 3;
        function J(n, r) {
            return n === 1 ? one(r) : n === 2 ? two(r) : n === 3 ? three(r) : undefined;
        }
        J(a, x); J(b, y);
    "#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("case 1"), "{}", outcome.code);
    assert!(outcome.code.contains("case 2"), "{}", outcome.code);
    assert!(!outcome.code.contains("case 3"), "{}", outcome.code);
    assert!(!outcome.code.contains("three("), "{}", outcome.code);
    assert_eq!(outcome.stats.dispatchers, 1);
}

#[test]
fn refuses_a_reassigned_dispatcher() {
    let source = r#"
        function J(n) { return n === 1 ? "one" : n === 2 ? "two" : undefined; }
        J(1); J = other;
    "#;
    let outcome = run(source, true, true);
    assert!(!outcome.code.contains("case 1"), "{}", outcome.code);
    assert_eq!(outcome.stats.dispatchers, 0);
}
