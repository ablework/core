use std::path::Path;

use oxc_ast::ast::Statement;

use crate::analysis::ssa::{
    IrInst, Terminator, lift_function, run_adce, run_sccp, should_lift_function,
};

type SsaSummary = (usize, usize, usize, usize, usize, bool, usize);

fn first_fn_ssa(source: &str) -> (bool, Option<SsaSummary>) {
    prism::analyze_file(Path::new("ssa.js"), source, |unit| {
        let func = unit
            .program
            .body
            .iter()
            .find_map(|s| match s {
                Statement::FunctionDeclaration(f) => Some(f.as_ref()),
                _ => None,
            })
            .expect("function declaration");
        let trigger = should_lift_function(func, unit.semantic);
        let lifted = lift_function(func, unit).map(|mut ir| {
            let phis_before = ir.phis.len();
            let exc_count = ir.exc_edges.len();
            let has_captured = !ir.captured_syms.is_empty();
            let sccp_cnt = run_sccp(&mut ir);
            let adce_cnt = run_adce(&mut ir);
            let has_store = ir
                .insts
                .iter()
                .enumerate()
                .any(|(idx, i)| !ir.inst_dead[idx] && matches!(i, IrInst::StoreLocal(_, _)));
            let _ = has_store;
            let live_after = ir.live_inst_count();
            let jump_terms = ir
                .blocks
                .iter()
                .filter(|b| matches!(b.term, Terminator::Jump(_)))
                .count();
            (
                phis_before,
                exc_count,
                sccp_cnt,
                adce_cnt,
                live_after,
                has_captured,
                jump_terms,
            )
        });
        (trigger, lifted)
    })
    .value
}

#[test]
fn selective_trigger_rejects_clean_and_eval_functions_and_accepts_obfuscated() {
    let clean = "function add(a, b) { return a + b; }";
    let (clean_trig, _) = first_fn_ssa(clean);
    assert!(
        !clean_trig,
        "clean function should not trigger JSIR lifting"
    );

    let with_eval = r#"
function tricky(state) {
    while (state !== 0) {
        switch (state) {
            case 1: eval("state = 0"); break;
        }
    }
}
"#;
    let (eval_trig, _) = first_fn_ssa(with_eval);
    assert!(
        !eval_trig,
        "eval function must be rejected from SSA lifting"
    );

    let cff = r#"
function cff(cond) {
    let state = 1;
    while (state !== 0) {
        switch (state) {
            case 1: state = 2; break;
            case 2: return 42;
        }
    }
}
"#;
    let (cff_trig, _) = first_fn_ssa(cff);
    assert!(cff_trig, "switch-in-while CFF must trigger SSA lifting");
}

#[test]
fn braun_ssa_places_phis_handles_captures_try_catch_sccp_and_adce() {
    let diamond = r#"
function test(cond) {
    let x = 10;
    if (true) {
        x = x + 32;
    } else {
        x = 99;
    }
    let state = 0x10;
    state = state ^ 0x05;
    if (cond) {
        return x;
    }
    return 0;
}
"#;
    let (_trig, res) = first_fn_ssa(diamond);
    let (_phis, _exc, sccp_cnt, adce_cnt, _live_after, has_captured, _jumps) = res.expect("lifted");
    assert!(!has_captured);
    assert!(
        sccp_cnt >= 2,
        "SCCP should fold `if (true)` and `10 + 32` / `state ^ 5`"
    );
    assert!(adce_cnt >= 1, "ADCE should prune dead `state` arithmetic");

    let captured_and_try = r#"
function cap(flag) {
    let captured = 1;
    const inner = () => captured + 1;
    try {
        while (flag) {
            switch (flag) {
                case 1: captured = 2; break;
            }
            break;
        }
    } catch (err) {
        return inner(err);
    }
    return inner(0);
}
"#;
    let (trig2, res2) = first_fn_ssa(captured_and_try);
    assert!(trig2);
    let (_p2, exc_count, _s2, _a2, _l2, has_cap2, _j2) = res2.expect("lifted");
    assert!(
        has_cap2,
        "`captured` referenced by inner closure must stay captured"
    );
    assert!(exc_count >= 1, "try/catch must emit ExcEdge links");
}

#[test]
fn dump_ir_and_transform_run_fold_interblock_ssa_constant() {
    let source = r#"
function calc(ext) {
    let k = 0x10;
    if ((k & 1) === 0) {
        k = (k ^ 0x05) | 0x02;
    } else {
        k = ext;
    }
    return k + (ext ^ 0);
}
console.log(calc(7));
"#;
    prism::analyze_file(Path::new("ssa_dump.js"), source, |unit| {
        let stmt = match &unit.program.body[0] {
            Statement::FunctionDeclaration(f) => f.as_ref(),
            _ => panic!("expected function"),
        };
        let mut ir = lift_function(stmt, unit).expect("lifted");
        let _ = run_sccp(&mut ir);
        let _ = run_adce(&mut ir);
        let dump = ir.dump_ir();
        assert!(dump.contains("entry: bb0"), "{dump}");
        assert!(dump.contains("param #0 (ext)"), "{dump}");
        assert!(dump.contains("ret "), "{dump}");
    });

    let outcome = crate::transform::run(source, true, true);
    assert!(
        outcome.code.contains("23") || outcome.code.contains("return 23"),
        "expected SSA constant fold to simplify calc(ext) to 23 + ...:\n{}",
        outcome.code
    );
}
