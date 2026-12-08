use crate::format::doc::Doc;
use crate::format::post_codegen::format_post_codegen;

#[test]
fn doc_keeps_short_group_flat_and_breaks_long_group() {
    let make = |items: &[&str]| {
        Doc::group(Doc::concat(vec![
            Doc::text("fn("),
            Doc::indent(
                4,
                Doc::concat(vec![
                    Doc::soft_line(),
                    Doc::join(
                        Doc::concat(vec![Doc::text(","), Doc::line()]),
                        items.iter().map(|s| Doc::text(*s)).collect(),
                    ),
                ]),
            ),
            Doc::soft_line(),
            Doc::text(")"),
        ]))
    };
    assert_eq!(make(&["a", "b", "c"]).render(40, 0), "fn(a, b, c)");
    assert_eq!(
        make(&["alphaValue", "betaValue", "gammaValue"]).render(20, 0),
        "fn(\n    alphaValue,\n    betaValue,\n    gammaValue\n)"
    );
}

#[test]
fn post_codegen_wraps_long_multi_arg_call_cleanly() {
    let source = "const result = createSessionPayload(firstLongIdentifierName, secondLongIdentifierName, thirdLongIdentifierName, fourthLongIdentifierName);\n";
    let (formatted, _map) = format_post_codegen(source).expect("should wrap long call");
    assert!(
        formatted.contains("createSessionPayload(\n    firstLongIdentifierName,"),
        "{formatted}"
    );
    assert!(formatted.contains("\n);"), "{formatted}");
}

#[test]
fn post_codegen_wraps_long_object_array_and_logical_chain() {
    let obj = "const cfg = { firstConfigurationKey: alphaValue, secondConfigurationKey: betaValue, thirdConfigurationKey: gammaValue };\n";
    let (fmt_obj, _) = format_post_codegen(obj).expect("wrap object");
    assert!(
        fmt_obj.contains("{\n    firstConfigurationKey: alphaValue,"),
        "{fmt_obj}"
    );

    let arr = "const items = [firstElementIdentifier, secondElementIdentifier, thirdElementIdentifier, fourthElementIdentifier, fifthElementIdentifier];\n";
    let (fmt_arr, _) = format_post_codegen(arr).expect("wrap array");
    assert!(
        fmt_arr.contains("[\n    firstElementIdentifier,"),
        "{fmt_arr}"
    );

    let log = "const ok = firstConditionIdentifier && secondConditionIdentifier && thirdConditionIdentifier && fourthConditionIdentifier && fifthConditionIdentifier;\n";
    let (fmt_log, _) = format_post_codegen(log).expect("wrap logical chain");
    assert!(
        fmt_log.contains("\n    && secondConditionIdentifier"),
        "{fmt_log}"
    );
}
