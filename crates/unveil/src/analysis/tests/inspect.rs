use crate::analysis::inspect::*;

#[test]
fn indexes_symbols_calls_and_strings() {
    let source = r#"
function outer(a) {
function inner() { return helper("secret"); }
return inner();
}
outer(1);
"#;
    let inspection = Inspection::analyze("modules/example.js", source);
    let (symbols, graph, strings) = inspection.into_parts();

    let outer = symbols
        .items
        .iter()
        .find(|symbol| symbol.name == "outer")
        .expect("outer");
    let inner = symbols
        .items
        .iter()
        .find(|symbol| symbol.name == "inner")
        .expect("inner");
    assert_eq!(outer.params, vec!["a"]);
    assert_eq!(inner.parent.as_deref(), Some(outer.id.as_str()));
    assert!(outer.calls.contains(&"inner".to_owned()));
    assert!(inner.calls.contains(&"helper".to_owned()));

    let edge = graph
        .edges
        .iter()
        .find(|edge| edge.from == outer.id && edge.name == "inner")
        .expect("outer -> inner");
    assert_eq!(edge.to.as_deref(), Some(inner.id.as_str()));
    assert!(
        graph
            .edges
            .iter()
            .any(|edge| { edge.from == inner.id && edge.name == "helper" && edge.to.is_none() })
    );

    assert!(
        strings
            .items
            .iter()
            .any(|item| { item.value == "secret" && item.symbol == inner.id })
    );
}

#[test]
fn refuses_to_resolve_duplicate_names() {
    let source = r#"
function r() { return "first"; }
function r() { return "second"; }
r();
"#;
    let inspection = Inspection::analyze("modules/example.js", source);
    let (_, graph, _) = inspection.into_parts();
    let edge = graph
        .edges
        .iter()
        .find(|edge| edge.name == "r")
        .expect("edge");
    assert!(edge.to.is_none());
}

#[test]
fn resolves_names_within_their_module() {
    let mut merged = Inspection::analyze("a.js", "function helper() {} helper();");
    merged.merge(Inspection::analyze(
        "b.js",
        "function helper() {} helper();",
    ));
    let (_, graph, _) = merged.into_parts();

    for module in ["a.js", "b.js"] {
        let helper = graph
            .nodes
            .iter()
            .find(|node| node.module == module && node.name == "helper")
            .expect("helper node");
        let root = graph
            .nodes
            .iter()
            .find(|node| node.module == module && node.kind == "module")
            .expect("module node");
        let edge = graph
            .edges
            .iter()
            .find(|edge| edge.from == root.id && edge.name == "helper")
            .expect("edge");
        assert_eq!(edge.to.as_deref(), Some(helper.id.as_str()), "{module}");
    }
}

#[test]
fn is_deterministic() {
    let source = "function f(a) { return g(a, \"x\"); } f(1);";
    let first = Inspection::analyze("m.js", source).into_parts();
    let second = Inspection::analyze("m.js", source).into_parts();
    assert_eq!(
        serde_json::to_string(&first).unwrap(),
        serde_json::to_string(&second).unwrap()
    );
}
