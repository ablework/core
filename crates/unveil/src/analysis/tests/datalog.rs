use std::path::Path;

use crate::analysis::datalog::DatalogFacts;

#[test]
fn datalog_tracks_transitive_aliases_callgraph_impurity_and_mutation() {
    let source = r#"
function impureSink(x) {
    console.log(x);
}
function wrapper(y) {
    const fnAlias = impureSink;
    fnAlias(y);
}
function pureAdd(a, b) {
    return a + b;
}
const arr = ["alpha", "beta"];
const arrAlias = arr;
arrAlias.push("gamma");
const leaked = { secret: 1 };
const leakedAlias = leaked;
export { leakedAlias };
"#;
    let res = prism::analyze_file(Path::new("datalog.js"), source, |unit| {
        let facts = DatalogFacts::analyze(unit);
        let find = |name: &str| {
            unit.semantic
                .scoping()
                .symbol_ids()
                .find(|&id| unit.semantic.scoping().symbol_name(id) == name)
                .expect(name)
        };
        let sink = find("impureSink");
        let wrapper = find("wrapper");
        let pure_add = find("pureAdd");
        let arr = find("arr");
        let arr_alias = find("arrAlias");
        let leaked = find("leaked");
        let leaked_alias = find("leakedAlias");

        assert!(!facts.is_pure_fn(sink));
        assert!(
            !facts.is_pure_fn(wrapper),
            "wrapper should inherit impurity through fnAlias"
        );
        assert!(facts.callees_of(wrapper).contains(&sink));
        assert!(facts.is_pure_fn(pure_add));
        assert!(facts.is_mutated(arr_alias));
        assert!(
            facts.is_mutated(arr),
            "arr.push via arrAlias must mark arr mutated"
        );
        assert!(facts.escapes(leaked_alias));
        assert!(
            facts.escapes(leaked),
            "escape should propagate through leakedAlias"
        );
        assert!(facts.aliases_of(arr_alias).contains(&arr));
        assert_eq!(facts.symbol_name(pure_add), Some("pureAdd"));
    });
    assert!(!res.fatal_error);
}

#[test]
fn datalog_identifies_literal_arg_decoder_candidates_via_aliases() {
    let source = r#"
const table = ["foo", "bar", "baz"];
function dec(i) {
    return table[i];
}
const d = dec;
console.log(d(0), d(1));
"#;
    prism::analyze_file(Path::new("decoder.js"), source, |unit| {
        let facts = DatalogFacts::analyze(unit);
        let dec = unit
            .semantic
            .scoping()
            .symbol_ids()
            .find(|&id| unit.semantic.scoping().symbol_name(id) == "dec")
            .expect("dec");
        assert!(!facts.is_mutated(dec));
        let cands = facts.decoder_candidates();
        assert!(
            cands.contains(&dec),
            "dec should be reachable via alias `d(0)`"
        );
    });
}
