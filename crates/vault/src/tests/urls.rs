use crate::{VaultError, source_path};

fn mapped(url: &str) -> String {
    source_path(url).unwrap().to_string()
}

#[test]
fn mirrors_scheme_host_and_path() {
    assert_eq!(
        mapped("https://Example.COM/static/js/app.js"),
        "sources/https/example.com/static/js/app.js"
    );
    assert_eq!(
        mapped("http://user:pw@cdn.example.com:8080/a.js#frag"),
        "sources/http/cdn.example.com_8080/a.js"
    );
}

#[test]
fn empty_and_directory_paths_map_to_index() {
    assert_eq!(
        mapped("https://example.com"),
        "sources/https/example.com/index"
    );
    assert_eq!(
        mapped("https://example.com/js/"),
        "sources/https/example.com/js/index"
    );
}

#[test]
fn dot_segments_never_climb_above_host() {
    assert_eq!(
        mapped("https://example.com/../../etc/passwd"),
        "sources/https/example.com/etc/passwd"
    );
    assert_eq!(
        mapped("https://example.com/a/./b/../c.js"),
        "sources/https/example.com/a/c.js"
    );
}

#[test]
fn query_variants_stay_distinct_and_keep_extension() {
    let v1 = mapped("https://example.com/app.js?v=1");
    let v2 = mapped("https://example.com/app.js?v=2");
    assert_ne!(v1, v2);
    assert!(v1.starts_with("sources/https/example.com/app.q-"), "{v1}");
    assert!(
        std::path::Path::new(&v1)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("js")),
        "{v1}"
    );
    assert_eq!(
        mapped("https://example.com/app.js?"),
        "sources/https/example.com/app.js"
    );
}

#[test]
fn unsafe_characters_are_replaced() {
    assert_eq!(
        mapped("https://example.com/a:b\\c*.js"),
        "sources/https/example.com/a_b_c_.js"
    );
}

#[test]
fn long_segments_are_shortened_uniquely() {
    let a = mapped(&format!("https://example.com/{}a.js", "x".repeat(300)));
    let b = mapped(&format!("https://example.com/{}b.js", "x".repeat(300)));
    assert_ne!(a, b);
    assert!(a.rsplit('/').next().unwrap().len() <= 255);
}

#[test]
fn rejects_non_urls() {
    for url in [
        "example.com/app.js",
        "data:text/javascript,1",
        "https:///x.js",
        "1http://x/y",
    ] {
        assert!(
            matches!(source_path(url), Err(VaultError::InvalidUrl { .. })),
            "{url:?} should be rejected"
        );
    }
}
