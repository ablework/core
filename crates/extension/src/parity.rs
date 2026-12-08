//! Cross-store parity checker (Chrome vs. Firefox vs. Edge vs. Safari).
//!
//! Spotlights store-specific permissions, scripts, privileged APIs, and dynamic
//! code flags so analysts can catch extensions that ship a clean build to one
//! store (e.g. Firefox AMO review) while hiding payloads in another.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use unveil::ExtensionSummary;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParityReport {
    pub left_label: String,
    pub right_label: String,
    pub left_only_permissions: Vec<String>,
    pub right_only_permissions: Vec<String>,
    pub left_only_host_permissions: Vec<String>,
    pub right_only_host_permissions: Vec<String>,
    pub left_only_scripts: Vec<String>,
    pub right_only_scripts: Vec<String>,
    pub left_only_privileged_apis: Vec<String>,
    pub right_only_privileged_apis: Vec<String>,
    pub left_only_dynamic_flags: Vec<String>,
    pub right_only_dynamic_flags: Vec<String>,
    pub has_divergence: bool,
}

#[must_use]
pub fn compare_cross_store(
    left_label: impl Into<String>,
    left: &ExtensionSummary,
    right_label: impl Into<String>,
    right: &ExtensionSummary,
) -> ParityReport {
    let sym_diff = |a: BTreeSet<&str>, b: BTreeSet<&str>| -> (Vec<String>, Vec<String>) {
        let lo = a.difference(&b).map(|s| (*s).to_owned()).collect();
        let ro = b.difference(&a).map(|s| (*s).to_owned()).collect();
        (lo, ro)
    };

    let (left_only_permissions, right_only_permissions) = sym_diff(
        left.manifest
            .permissions
            .iter()
            .map(String::as_str)
            .collect(),
        right
            .manifest
            .permissions
            .iter()
            .map(String::as_str)
            .collect(),
    );
    let (left_only_host_permissions, right_only_host_permissions) = sym_diff(
        left.manifest
            .host_permissions
            .iter()
            .map(String::as_str)
            .collect(),
        right
            .manifest
            .host_permissions
            .iter()
            .map(String::as_str)
            .collect(),
    );
    let (left_only_scripts, right_only_scripts) = sym_diff(
        left.scripts.iter().map(|s| s.path.as_str()).collect(),
        right.scripts.iter().map(|s| s.path.as_str()).collect(),
    );
    let (left_only_privileged_apis, right_only_privileged_apis) = sym_diff(
        left.scripts
            .iter()
            .flat_map(|s| s.privileged_apis.iter().map(String::as_str))
            .collect(),
        right
            .scripts
            .iter()
            .flat_map(|s| s.privileged_apis.iter().map(String::as_str))
            .collect(),
    );
    let (left_only_dynamic_flags, right_only_dynamic_flags) = sym_diff(
        left.scripts
            .iter()
            .flat_map(|s| s.dynamic_flags.iter().map(String::as_str))
            .collect(),
        right
            .scripts
            .iter()
            .flat_map(|s| s.dynamic_flags.iter().map(String::as_str))
            .collect(),
    );

    let has_divergence = !left_only_permissions.is_empty()
        || !right_only_permissions.is_empty()
        || !left_only_host_permissions.is_empty()
        || !right_only_host_permissions.is_empty()
        || !left_only_scripts.is_empty()
        || !right_only_scripts.is_empty()
        || !left_only_privileged_apis.is_empty()
        || !right_only_privileged_apis.is_empty()
        || !left_only_dynamic_flags.is_empty()
        || !right_only_dynamic_flags.is_empty();

    ParityReport {
        left_label: left_label.into(),
        right_label: right_label.into(),
        left_only_permissions,
        right_only_permissions,
        left_only_host_permissions,
        right_only_host_permissions,
        left_only_scripts,
        right_only_scripts,
        left_only_privileged_apis,
        right_only_privileged_apis,
        left_only_dynamic_flags,
        right_only_dynamic_flags,
        has_divergence,
    }
}
