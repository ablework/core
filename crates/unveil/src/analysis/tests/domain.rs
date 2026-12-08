use std::collections::BTreeSet;
use std::path::Path;

use oxc_ast::ast::Statement;

use crate::analysis::domain::{
    AbstractValue, Congruence, IntInterval, JsTypeBitset, StringDomain, Tnum,
    prove_predicate_abstract,
};
use crate::analysis::smt::{OxizBvSolver, PredicateSolver};

#[test]
fn tnum_interval_congruence_and_string_domains_reduce_cleanly() {
    assert!(!JsTypeBitset::EMPTY.contains(JsTypeBitset::INT32));
    assert!(
        JsTypeBitset::INT32
            .union(JsTypeBitset::BOOL)
            .contains(JsTypeBitset::BOOL)
    );
    assert_eq!(
        Tnum::from_const(2).join(Tnum::from_const(4)).is_even(),
        Some(true)
    );
    assert_eq!(
        IntInterval::from_const(1).join(IntInterval::from_const(5)),
        IntInterval { lo: 1, hi: 5 }
    );
    assert_eq!(
        Congruence::from_const(2)
            .join(Congruence::from_const(6))
            .is_even(),
        Some(true)
    );
    assert!(matches!(
        StringDomain::from_const("a").join(&StringDomain::Top),
        StringDomain::Top
    ));

    // Tnum shift + mask: ((x << 2) | 1) has bottom two bits fixed as `01`.
    let shifted = Tnum::unknown().shl_const(2).bitor(Tnum::from_const(1));
    assert_eq!(shifted.value & 0b11, 0b01);
    assert_eq!(shifted.mask & 0b11, 0);
    assert_eq!(shifted.is_even(), Some(false));
    assert!(shifted.is_nonzero_i32());

    // Reduced-product exchange: non-negative 8-bit Tnum tightens interval to [0, 255].
    let mut masked = AbstractValue {
        ty: JsTypeBitset::INT32,
        tnum: Tnum::unknown().bitand(Tnum::from_const(0xff)),
        interval: IntInterval::int32_full(),
        cong: Congruence::top(),
        string: StringDomain::Bottom,
    };
    masked.reduce();
    assert_eq!(masked.interval, IntInterval { lo: 0, hi: 255 });
    assert!(masked.interval.always_lt(IntInterval::from_const(256)) == Some(true));

    // Congruence mod 2 for products and sums.
    let even = Congruence::from_mod(2, 0);
    let one = Congruence::from_const(1);
    assert_eq!(even.add(one).is_even(), Some(false));

    // String prefix/suffix + length interval.
    let s = StringDomain::from_const("pre_").concat(&StringDomain::unknown());
    assert_eq!(
        s.len_interval().always_lt(IntInterval::from_const(4)),
        Some(false)
    );

    // End-to-end AST predicate proofs via reduced product.
    let source = r#"
function test(a, s) {
    const x = a | 0;
    const p1 = ((x << 2) & 3) === 0;
    const p2 = (x & 255) < 256;
    const p3 = typeof (s + "") === "string";
    const p4 = (x * (x + 1)) % 2 === 0;
    const p5 = ((x & 1) | 2) === 0;
}
"#;
    prism::analyze_file(Path::new("domain.js"), source, |unit| {
        let Statement::FunctionDeclaration(func) = &unit.program.body[0] else {
            panic!("fn");
        };
        let body = func.body.as_deref().unwrap();
        let mut i32_syms = BTreeSet::new();
        for stmt in &body.statements {
            if let Statement::VariableDeclaration(vd) = stmt
                && let oxc_ast::ast::BindingPattern::BindingIdentifier(id) = &vd.declarations[0].id
                && let Some(sym) = id.symbol_id.get()
            {
                if id.name.as_str() == "x" {
                    i32_syms.insert(sym);
                } else if id.name.as_str().starts_with('p') {
                    let expected = id.name.as_str() != "p5";
                    let got = prove_predicate_abstract(
                        vd.declarations[0].init.as_ref().unwrap(),
                        unit,
                        &i32_syms,
                    );
                    assert_eq!(got, Some(expected), "failed on {}", id.name);
                }
            }
        }
    });
}

#[test]
fn oxiz_qf_bv_proves_nontrivial_mba_tautology_and_contradiction() {
    let source = r#"
function check(a, b) {
    const x = a | 0;
    const y = b | 0;
    const eq = ((x ^ y) + 2 * (x & y) | 0) === ((x | y) + (x & y) | 0);
    const ne = ((x ^ y) | 0) === ((x + y) | 0) && ((x & y) > 0);
}
"#;
    prism::analyze_file(Path::new("smt.js"), source, |unit| {
        let Statement::FunctionDeclaration(func) = &unit.program.body[0] else {
            panic!("fn");
        };
        let body = func.body.as_deref().unwrap();
        let mut i32_syms = BTreeSet::new();
        let solver = OxizBvSolver;
        for stmt in &body.statements {
            if let Statement::VariableDeclaration(vd) = stmt
                && let oxc_ast::ast::BindingPattern::BindingIdentifier(id) = &vd.declarations[0].id
                && let Some(sym) = id.symbol_id.get()
            {
                if id.name.as_str() == "x" || id.name.as_str() == "y" {
                    i32_syms.insert(sym);
                } else if id.name.as_str() == "eq" {
                    let res = solver.prove_int32_predicate(
                        vd.declarations[0].init.as_ref().unwrap(),
                        unit,
                        &i32_syms,
                    );
                    assert_eq!(
                        res,
                        Some(true),
                        "oxiz must prove linear MBA identity tautology"
                    );
                } else if id.name.as_str() == "ne" {
                    let res = solver.prove_int32_predicate(
                        vd.declarations[0].init.as_ref().unwrap(),
                        unit,
                        &i32_syms,
                    );
                    assert_eq!(res, Some(false), "oxiz must refute x^y==x+y && (x&y)>0");
                }
            }
        }
    });
}
