use crate::{VPath, VaultError};

#[test]
fn accepts_safe_relative_paths() {
    for raw in [
        "a",
        "sources/https/example.com/app.js",
        "a b/ü.js",
        "x/.hidden",
    ] {
        assert_eq!(VPath::new(raw).unwrap().as_str(), raw);
    }
}

#[test]
fn rejects_paths_that_could_escape() {
    for raw in [
        "",
        "/etc/passwd",
        "../x",
        "a/../b",
        "a/./b",
        "a//b",
        "a/",
        "a\\b",
        "C:/x",
        "a\0b",
        "a\nb",
    ] {
        assert!(
            matches!(VPath::new(raw), Err(VaultError::InvalidPath { .. })),
            "{raw:?} should be rejected"
        );
    }
    assert!(VPath::new("a/".repeat(600)).is_err());
    assert!(VPath::new("x".repeat(256)).is_err());
}

#[test]
fn prefix_checks_are_segment_aware() {
    let path = VPath::new("sources/a/b.js").unwrap();
    let sources = VPath::new("sources").unwrap();
    let lookalike = VPath::new("sourc").unwrap();
    assert!(path.starts_with(&sources));
    assert!(!path.starts_with(&lookalike));
    assert_eq!(path.strip_prefix(&sources), Some("a/b.js"));
    assert_eq!(path.file_name(), "b.js");
}

#[test]
fn serde_round_trip_validates() {
    let path = VPath::new("a/b").unwrap();
    let json = serde_json::to_string(&path).unwrap();
    assert_eq!(json, "\"a/b\"");
    assert_eq!(serde_json::from_str::<VPath>(&json).unwrap(), path);
    assert!(serde_json::from_str::<VPath>("\"../x\"").is_err());
}
