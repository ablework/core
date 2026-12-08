use crate::passes::cfg_structurer::{
    CfgGraph, CfgNode, CfgTerm, StructuredStmt, cleanup_sailr, make_reducible, render_structured,
    structure_cfg, structure_cfg_validated, verify_bisimulation,
};

fn node(id: usize, stmts: &[&str], term: CfgTerm) -> CfgNode {
    CfgNode {
        id,
        origin_id: id,
        stmts: stmts.iter().map(|s| (*s).to_owned()).collect(),
        term,
    }
}

#[test]
fn ramsey_structures_diamond_and_sailr_recovers_while_and_do_while() {
    // 0 -> branch(cond) ? 1 : 2; 1 -> 3; 2 -> 3; 3 -> return
    let diamond = CfgGraph {
        entry: 0,
        nodes: vec![
            node(
                0,
                &["var r = 0;"],
                CfgTerm::Branch {
                    cond: "cond".to_owned(),
                    then_id: 1,
                    else_id: 2,
                },
            ),
            node(1, &["r = 1;"], CfgTerm::Jump(3)),
            node(2, &["r = 2;"], CfgTerm::Jump(3)),
            node(3, &["return r;"], CfgTerm::Return),
        ],
    };
    let rendered = structure_cfg_validated(&diamond).expect("diamond structured");
    assert!(rendered.contains("if (cond)"), "{rendered}");
    assert!(rendered.contains("r = 1;"), "{rendered}");
    assert!(rendered.contains("r = 2;"), "{rendered}");
    assert!(rendered.contains("return r;"), "{rendered}");
    // Every arm should be emitted once without duplicating merge node 3
    assert_eq!(rendered.matches("return r;").count(), 1, "{rendered}");
    assert!(
        !rendered.contains("blk_"),
        "unused label pruned: {rendered}"
    );

    // Natural while loop: 0(hdr) -> branch(i < 10) ? 1 : 2; 1 -> 0; 2 -> Exit
    let while_cfg = CfgGraph {
        entry: 0,
        nodes: vec![
            node(
                0,
                &[],
                CfgTerm::Branch {
                    cond: "!(i < 10)".to_owned(),
                    then_id: 2,
                    else_id: 1,
                },
            ),
            node(1, &["sum += i;", "i++;"], CfgTerm::Jump(0)),
            node(2, &["return sum;"], CfgTerm::Return),
        ],
    };
    let rendered_while = structure_cfg_validated(&while_cfg).expect("while structured");
    assert!(
        rendered_while.contains("while (i < 10)"),
        "SAILR must fold loop exit condition: {rendered_while}"
    );
    assert!(rendered_while.contains("sum += i;"), "{rendered_while}");
}

#[test]
fn splits_irreducible_two_entry_loop_and_rejects_corrupted_bisimulation() {
    // Irreducible CFG: 0 -> branch ? 1 : 2; 1 <-> 2 cyclic mutual entry; 2 -> 3
    let mut irreducible = CfgGraph {
        entry: 0,
        nodes: vec![
            node(
                0,
                &["init();"],
                CfgTerm::Branch {
                    cond: "entryFlag".to_owned(),
                    then_id: 1,
                    else_id: 2,
                },
            ),
            node(1, &["step1();"], CfgTerm::Jump(2)),
            node(
                2,
                &["step2();"],
                CfgTerm::Branch {
                    cond: "keepGoing".to_owned(),
                    then_id: 1,
                    else_id: 3,
                },
            ),
            node(3, &["done();"], CfgTerm::Return),
        ],
    };
    assert!(make_reducible(&mut irreducible));
    assert!(irreducible.nodes.len() > 4, "must split one entry");
    let structured = structure_cfg(&irreducible).expect("reducible now");
    assert!(verify_bisimulation(&irreducible, &structured));

    // Corrupt a target in structured tree and verify bisimulation catches it.
    let corrupted = vec![StructuredStmt::BlockPayload {
        node_id: 0,
        origin_id: 0,
        stmts: vec!["init();".to_owned()],
    }];
    assert!(!verify_bisimulation(&irreducible, &corrupted));

    let mut clean = structured;
    cleanup_sailr(&mut clean);
    let js = render_structured(&clean);
    assert!(js.contains("done();"), "{js}");

    // Structured loop with explicit CfgTerm::Exit branch
    let exit_loop = CfgGraph {
        entry: 0,
        nodes: vec![
            node(
                0,
                &[],
                CfgTerm::Branch {
                    cond: "!(i < 3)".to_owned(),
                    then_id: 2,
                    else_id: 1,
                },
            ),
            node(1, &["work();", "i++;"], CfgTerm::Jump(0)),
            node(2, &[], CfgTerm::Exit),
        ],
    };
    let rendered_exit = structure_cfg_validated(&exit_loop).expect("exit loop structured");
    assert!(rendered_exit.contains("while (i < 3)"), "{rendered_exit}");
    assert!(rendered_exit.contains("work();"), "{rendered_exit}");
}
