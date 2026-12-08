use crate::transform::run;

#[test]
fn normalizes_cyrillic_homoglyph_spoofing_to_distinct_ascii() {
    // Cyrillic `а` (U+0430) masquerading as ASCII `a` in `аdmin` alongside real `admin`.
    let source = "function f() { const admin = 1; const \u{0430}dmin = 2; return admin + \u{0430}dmin; } console.log(f());";
    let outcome = run(source, true, true);
    assert!(!outcome.code.contains('\u{0430}'), "{}", outcome.code);
    assert!(outcome.code.contains("admin_u0"), "{}", outcome.code);
}

#[test]
fn normalizes_fullwidth_and_math_latin_identifiers() {
    let source =
        "function f() { const \u{FF41}\u{FF42} = 42; return \u{FF41}\u{FF42}; } console.log(f());";
    let outcome = run(source, true, true);
    assert!(!outcome.code.contains('\u{FF41}'), "{}", outcome.code);
    assert!(outcome.code.contains("42"), "{}", outcome.code);
}

#[test]
fn normalizes_majority_non_ascii_symbol_identifiers() {
    let source = "function f() { const \u{03B8} = 3; const \u{03BB} = 4; return \u{03B8} + \u{03BB}; } console.log(f());";
    let outcome = run(source, true, true);
    assert!(
        !outcome.code.contains('\u{03B8}') && !outcome.code.contains('\u{03BB}'),
        "{}",
        outcome.code
    );
}
