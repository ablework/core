use crate::analysis::name::{Confidence, Registry, derive, sanitize};

#[test]
fn prefers_meaningful_module_ids() {
    let name = derive("./src/user/repository.js", "");
    assert_eq!(name.value, "repository");
    assert_eq!(name.confidence, Confidence::High);
}

#[test]
fn uses_commonjs_exports_before_fallback() {
    let name = derive("7", "exports.createSession = function () {};");
    assert_eq!(name.value, "createSession".to_ascii_lowercase());
    assert_eq!(name.confidence, Confidence::Medium);
}

#[test]
fn uses_route_evidence() {
    let name = derive("2", "app.get(\"/api/users/:id\", handler);");
    assert_eq!(name.value, "api_users");
    assert_eq!(name.confidence, Confidence::Medium);
}

#[test]
fn falls_back_deterministically() {
    let name = derive("15", "var _0xabc = [1,2,3];");
    assert_eq!(name.value, "module_15");
    assert_eq!(name.confidence, Confidence::Low);
}

#[test]
fn registry_deduplicates_in_order() {
    let mut registry = Registry::default();
    assert_eq!(registry.unique("index"), "index");
    assert_eq!(registry.unique("index"), "index_2");
    assert_eq!(registry.unique("util"), "util");
    assert_eq!(registry.unique("index"), "index_3");
}

#[test]
fn sanitize_collapses_separators() {
    assert_eq!(sanitize("./src/a b-c.js"), "src_a_b_c_js");
    assert_eq!(sanitize("---"), "");
}
