use oxc_span::Span;

use crate::edits::{Edit, SpanMap, apply, apply_with_map, normalize};

#[test]
fn identity_map_round_trips_spans() {
    let map = SpanMap::identity(10);
    let span = Span::new(2, 5);
    assert_eq!(map.forward_span(span), span);
    assert_eq!(map.inverse_span(span), span);

    let (code, map) = apply_with_map("abcdef", &[]);
    assert_eq!(code, "abcdef");
    assert_eq!(map.forward_span(Span::new(0, 6)), Span::new(0, 6));
    assert_eq!(map.inverse_span(Span::new(3, 3)), Span::new(3, 3));
}

#[test]
fn replacement_maps_forward_and_inverse() {
    let (code, map) = apply_with_map("abcdef", &[Edit::new(2, 4, "XY")]);
    assert_eq!(code, "abXYef");

    let whole = map.forward_span(Span::new(0, 6));
    assert_eq!(whole, Span::new(0, 6));
    assert_eq!(
        whole,
        Span::new(0, u32::try_from(code.len()).expect("short"))
    );

    // A span entirely inside the replacement maps back to the whole old range.
    assert_eq!(map.inverse_span(Span::new(2, 4)), Span::new(2, 4));
    assert_eq!(map.inverse_span(Span::new(3, 3)), Span::new(2, 4));
    assert!(!map.is_deleted(Span::new(2, 4)));

    // Text that is actually removed is reported as deleted, while a kept
    // replacement is not.
    let (code, map) = apply_with_map("abcdef", &[Edit::new(2, 4, "XY"), Edit::new(5, 6, "")]);
    assert_eq!(code, "abXYe");
    assert!(!map.is_deleted(Span::new(2, 4)));
    assert!(map.is_deleted(Span::new(5, 6)));
}

#[test]
fn word_replacements_keep_a_token_boundary() {
    // `case-0x1` folded to `0` must not become the single token `case0`.
    let (code, _) = apply_with_map("case-0x1:", &[Edit::new(4, 8, "0")]);
    assert_eq!(code, "case 0:");
    // `f()in obj` folded to `true` must not become `truein obj`.
    let (code, _) = apply_with_map("f()in obj", &[Edit::new(0, 3, "true")]);
    assert_eq!(code, "true in obj");
    let (code, _) = apply_with_map(r#"!""in obj"#, &[Edit::new(0, 3, "true")]);
    assert_eq!(code, "true in obj");
    // Adjacent punctuation needs no separator.
    let (code, _) = apply_with_map("a+0x1", &[Edit::new(2, 5, "2")]);
    assert_eq!(code, "a+2");
}

#[test]
fn deletion_collapses_coordinates() {
    let (code, map) = apply_with_map("abcdef", &[Edit::new(2, 4, "")]);
    assert_eq!(code, "abef");

    assert_eq!(map.forward_span(Span::new(0, 6)), Span::new(0, 4));
    assert_eq!(map.forward_span(Span::new(0, 2)), Span::new(0, 2));
    assert_eq!(map.forward_span(Span::new(4, 6)), Span::new(2, 4));
    // A point at the start of the removed text collapses onto the deletion.
    assert_eq!(map.forward_span(Span::new(2, 2)), Span::new(2, 2));
    assert_eq!(map.forward_span(Span::new(4, 4)), Span::new(2, 2));

    assert!(map.is_deleted(Span::new(2, 4)));
    assert!(map.is_deleted(Span::new(3, 4)));
    assert!(!map.is_deleted(Span::new(0, 3)));
    assert!(!map.is_deleted(Span::new(4, 6)));

    // The deletion point itself maps back to the range that was removed.
    assert_eq!(map.inverse_span(Span::new(2, 2)), Span::new(2, 4));
    // A point after the deleted range maps at or after that range. It never
    // panics and never claims a position inside the removed text.
    let after = map.inverse_span(Span::new(3, 3));
    assert_eq!(after, Span::new(5, 5));
    assert!(after.start >= 4);
    assert_eq!(map.inverse_span(Span::new(0, 4)), Span::new(0, 6));
}

#[test]
fn successive_edits_compose() {
    let (first, map1) = apply_with_map("abcdef", &[Edit::new(1, 3, "XY")]);
    assert_eq!(first, "aXYdef");
    let (second, map2) = apply_with_map(&first, &[Edit::new(2, 5, "ZZ")]);
    assert_eq!(second, "aXZZf");

    // Forwarding through map1 and then map2 is forwarding through both.
    let original = Span::new(0, 6);
    let forwarded = map2.forward_span(map1.forward_span(original));
    assert_eq!(forwarded, Span::new(0, 5));
    assert_eq!(
        forwarded,
        Span::new(0, u32::try_from(second.len()).expect("short"))
    );

    // Text untouched by either edit keeps its coordinates.
    assert_eq!(
        map2.forward_span(map1.forward_span(Span::new(0, 1))),
        Span::new(0, 1)
    );

    // Inverse composition runs in reverse order: map2 then map1.
    let inverted = map1.inverse_span(map2.inverse_span(forwarded));
    assert_eq!(inverted, original);
    assert_eq!(
        map1.inverse_span(map2.inverse_span(Span::new(0, 1))),
        Span::new(0, 1)
    );
}

#[test]
fn multibyte_offsets_stay_on_char_boundaries() {
    let source = "const café = \"héllo\";";
    let start = u32::try_from(source.find("café").expect("café in source")).expect("short");
    let end = start + u32::try_from("café".len()).expect("short");
    let (code, map) = apply_with_map(source, &[Edit::new(start, end, "coffee")]);
    assert_eq!(code, "const coffee = \"héllo\";");

    assert_eq!(
        map.forward_span(Span::new(0, u32::try_from(source.len()).expect("short"))),
        Span::new(0, u32::try_from(code.len()).expect("short"))
    );

    let replacement_start =
        u32::try_from(code.find("coffee").expect("coffee in output")).expect("short");
    let replacement_end = replacement_start + u32::try_from("coffee".len()).expect("short");
    assert_eq!(
        map.forward_span(Span::new(start, end)),
        Span::new(replacement_start, replacement_end)
    );
    // The whole replacement maps back to the exact replaced byte range.
    assert_eq!(
        map.inverse_span(Span::new(replacement_start, replacement_end)),
        Span::new(start, end)
    );
    assert_eq!(
        map.inverse_span(Span::new(replacement_start + 1, replacement_start + 1)),
        Span::new(start, end)
    );

    // Multibyte text after the edit is shifted, not split.
    let hello_source =
        u32::try_from(source.find("héllo").expect("héllo in source")).expect("short");
    let hello_output = u32::try_from(code.find("héllo").expect("héllo in output")).expect("short");
    let hello_len = u32::try_from("héllo".len()).expect("short");
    assert_eq!(
        map.forward_span(Span::new(hello_source, hello_source + hello_len)),
        Span::new(hello_output, hello_output + hello_len)
    );
    assert_eq!(
        map.inverse_span(Span::new(hello_output, hello_output + hello_len)),
        Span::new(hello_source, hello_source + hello_len)
    );
}

#[test]
fn outermost_edit_wins() {
    let edits = vec![Edit::new(0, 10, "outer"), Edit::new(2, 5, "inner")];
    let kept = normalize(edits);
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].text, "outer");
}

#[test]
fn adjacent_edits_both_apply() {
    let source = "abcdef";
    let edits = vec![Edit::new(0, 2, "X"), Edit::new(3, 5, "Y")];
    assert_eq!(apply(source, &normalize(edits)), "XcYf");
}

#[test]
fn identical_spans_collapse() {
    let edits = vec![Edit::new(1, 3, "a"), Edit::new(1, 3, "a")];
    assert_eq!(normalize(edits).len(), 1);
}
