use crate::extract::sourcemap::*;

const BASIC: &str = r#"{
    "version": 3,
    "file": "bundle.js",
    "sourceRoot": "",
    "sources": ["src/app.tsx", "./src/util.ts", "src/app.tsx"],
    "names": ["handleClick", "userId", "handleClick"],
    "sourcesContent": ["export const a = 1;", null],
    "mappings": "AAAA"
}"#;

#[test]
fn parses_and_deduplicates() {
    let info = parse(BASIC).expect("parse");
    assert_eq!(info.schema, SCHEMA);
    assert_eq!(info.file.as_deref(), Some("bundle.js"));
    assert_eq!(info.sources, ["src/app.tsx", "src/util.ts"]);
    assert_eq!(info.names, ["handleClick", "userId"]);
    assert_eq!(info.sources_content, 1);
    assert!(info.has_embedded_source());
    assert!(!info.indexed);
    assert_eq!(info.virtual_sources, 0);
}

#[test]
fn rejects_escaping_and_absolute_sources() {
    for source in [
        "../secret.js",
        "/etc/passwd",
        "C:\\Windows\\x.js",
        "a/../../b.js",
    ] {
        let json = format!(r#"{{"version":3,"sources":["{source}"],"names":[]}}"#);
        assert!(parse(&json).is_err(), "{source} should be rejected");
    }
}

#[test]
fn accepts_virtual_schemes_as_provenance() {
    let json =
        r#"{"version":3,"sources":["webpack:///./src/a.js","https://cdn.test/b.js"],"names":[]}"#;
    let info = parse(json).expect("parse");
    assert_eq!(info.sources.len(), 2);
    assert_eq!(info.virtual_sources, 2);
}

#[test]
fn flattens_indexed_sections() {
    let json = r#"{
        "version": 3,
        "sections": [
            {"offset": {"line": 0, "column": 0}, "map": {"version": 3, "sources": ["a.js"], "names": ["a"]}},
            {"offset": {"line": 1, "column": 0}, "map": {"version": 3, "sources": ["b.js"], "names": ["b", "a"]}}
        ]
    }"#;
    let info = parse(json).expect("parse");
    assert!(info.indexed);
    assert_eq!(info.sources, ["a.js", "b.js"]);
    assert_eq!(info.names, ["a", "b"]);
}

#[test]
fn rejects_wrong_version_and_missing_sources() {
    assert!(parse(r#"{"version":2,"sources":["a.js"]}"#).is_err());
    assert!(parse(r#"{"version":3,"names":[]}"#).is_err());
    assert!(parse("not json").is_err());
}

#[test]
fn json_is_deterministic_and_has_no_trailing_spaces() {
    let info = parse(BASIC).expect("parse");
    let first = info.to_json().expect("json");
    let second = info.to_json().expect("json");
    assert_eq!(first, second);
    assert!(first.ends_with('\n'));
    assert!(!first.contains("\\u0000"));
}

#[test]
fn decodes_vlq_mappings_and_resolves_names_across_lines_and_sections() {
    // Line 0: col 0 -> src 0 (0,0) name 0 ("handleClick"); col 10 -> src 0 (0,12) name 1 ("userId")
    // Line 1: col 4 -> src 1 (2,0) name 1 ("userId")
    // VLQ deltas:
    //   (0,0,0,0,0) = "AAAAA"
    //   (+10, +0, +0, +12, +1) = U(20), A(0), A(0), Y(24), C(2) = "UAAYC"
    //   line 1: (4, +1, +2, -12, +0) = I(8), C(2), E(4), Z(25), A(0) = "ICEZA"
    let json = r#"{
        "version": 3,
        "sources": ["src/app.tsx", "src/util.ts"],
        "names": ["handleClick", "userId"],
        "mappings": "AAAAA,UAAYC;ICEZA"
    }"#;
    let info = parse(json).expect("parse");
    assert_eq!(info.decoded_mappings, 3);

    let m0 = info.lookup(0, 0).expect("line 0 col 0");
    assert_eq!(m0.source, "src/app.tsx");
    assert_eq!((m0.orig_line, m0.orig_col), (0, 0));
    assert_eq!(m0.name, Some("handleClick"));

    let m1 = info.lookup(0, 12).expect("line 0 col 12 nearest preceding");
    assert_eq!((m1.orig_line, m1.orig_col), (0, 12));
    assert_eq!(m1.name, Some("userId"));

    let m2 = info.lookup(1, 4).expect("line 1 col 4");
    assert_eq!(m2.source, "src/util.ts");
    assert_eq!((m2.orig_line, m2.orig_col), (2, 0));
    assert_eq!(info.lookup_name(1, 4), Some("userId"));
    assert_eq!(info.lookup(2, 0), None);
}

#[test]
fn inline_source_map_restores_original_binding_names_via_vlq() {
    // Minified JS on line 0:
    //   0123456789012345678901234567890123456789012345
    //   function calc(a,b){const c=a+b;return c*2;}
    // Columns: `a` at 14, `b` at 16, `c` at 25
    // VLQ deltas for (gen_col, src=0, orig_line=0, orig_col=0, name):
    //   col 14, name 0 ("userCount"):    c(28), A(0), A(0), A(0), A(0) -> "cAAAA"
    //   col +2 (=16), name +1 ("bonus"): E(4),  A(0), A(0), A(0), C(2) -> "EAAAC"
    //   col +9 (=25), name +1 ("total"): S(18), A(0), A(0), A(0), C(2) -> "SAAAC"
    let map_json = r#"{"version":3,"sources":["src/calc.js"],"names":["userCount","bonus","total"],"mappings":"cAAAA,EAAAC,SAAAC"}"#;
    let encoded = "eyJ2ZXJzaW9uIjozLCJzb3VyY2VzIjpbInNyYy9jYWxjLmpzIl0sIm5hbWVzIjpbInVzZXJDb3VudCIsImJvbnVzIiwidG90YWwiXSwibWFwcGluZ3MiOiJjQUFBQSxFQUFBQyxTQUFBQyJ9";
    let js = format!(
        "function calc(a,b){{const c=a+b;return c*2;}}console.log(calc(x,y));\n//# sourceMappingURL=data:application/json;base64,{encoded}\n"
    );
    let report = crate::Report::run(
        std::path::Path::new("calc.js"),
        &js,
        &crate::Options::default(),
    );
    let flat = report.flat_source();
    assert!(flat.contains("function calc(userCount, bonus)"), "{flat}");
    assert!(flat.contains("const total = userCount + bonus"), "{flat}");
    let sm = parse(map_json).expect("map");
    assert_eq!(sm.lookup_name(0, 14), Some("userCount"));
}
