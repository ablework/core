//! Client-side JavaScript library SBOM extractor (`package.json`, `package-lock.json`, and JS banners).

use std::collections::BTreeMap;

use graph::{Confidence, EdgeInput, EntityId, EntityInput, EntityKind, EvidenceInput, FactBatch};
use schema::{kinds, relations, tech_id};
use serde::{Deserialize, Serialize};

use crate::error::Result;

/// One discovered software component ready for `crates/atlas` advisory matching.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Component {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub source: String,
}

#[derive(Debug, Deserialize)]
struct PackageJson {
    #[serde(default)]
    dependencies: BTreeMap<String, String>,
    #[serde(default, rename = "devDependencies")]
    dev_dependencies: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct LockEntry {
    #[serde(default)]
    version: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PackageLockJson {
    #[serde(default)]
    packages: BTreeMap<String, LockEntry>,
    #[serde(default)]
    dependencies: BTreeMap<String, LockEntry>,
}

/// Extracts `npm` dependency components from a `package.json` buffer.
///
/// # Errors
///
/// Returns [`crate::UnpackError::Json`] if `raw` is not valid JSON.
pub fn parse_package_json(raw: &[u8], source_path: &str) -> Result<Vec<Component>> {
    let pkg: PackageJson = serde_json::from_slice(raw)?;
    let mut out = Vec::new();
    for (name, ver) in pkg.dependencies.into_iter().chain(pkg.dev_dependencies) {
        if let Some(clean_ver) = normalize_semver_hint(&ver) {
            out.push(Component {
                ecosystem: "npm".into(),
                name: name.to_ascii_lowercase(),
                version: clean_ver,
                source: source_path.to_owned(),
            });
        }
    }
    Ok(out)
}

/// Extracts exact `npm` versions from a `package-lock.json` (v2/v3) buffer.
///
/// # Errors
///
/// Returns [`crate::UnpackError::Json`] if `raw` is not valid JSON.
pub fn parse_package_lock(raw: &[u8], source_path: &str) -> Result<Vec<Component>> {
    let lock: PackageLockJson = serde_json::from_slice(raw)?;
    let mut dedup: BTreeMap<(String, String), Component> = BTreeMap::new();
    for (path, entry) in lock.packages {
        let Some(ver) = entry.version.as_deref().and_then(normalize_semver_hint) else {
            continue;
        };
        let Some(name) = path.rsplit_once("node_modules/").map(|(_, n)| n) else {
            continue;
        };
        let name = name.to_ascii_lowercase();
        dedup.insert(
            (name.clone(), ver.clone()),
            Component {
                ecosystem: "npm".into(),
                name,
                version: ver,
                source: source_path.to_owned(),
            },
        );
    }
    for (name, entry) in lock.dependencies {
        if let Some(ver) = entry.version.as_deref().and_then(normalize_semver_hint) {
            let lower = name.to_ascii_lowercase();
            dedup
                .entry((lower.clone(), ver.clone()))
                .or_insert(Component {
                    ecosystem: "npm".into(),
                    name: lower,
                    version: ver,
                    source: source_path.to_owned(),
                });
        }
    }
    Ok(dedup.into_values().collect())
}

/// Extracts well-known JS library versions from license/header banners in minified JS.
#[must_use]
pub fn extract_js_banner_components(js: &str, source_path: &str) -> Vec<Component> {
    const PATTERNS: &[(&str, &str)] = &[
        ("jquery v", "jquery"),
        ("jquery javascript library v", "jquery"),
        ("lodash ", "lodash"),
        ("react v", "react"),
        ("axios v", "axios"),
        ("moment.js v", "moment"),
        ("angularjs v", "angular"),
        ("vue.js v", "vue"),
        ("handlebars v", "handlebars"),
        ("dompurify ", "dompurify"),
        ("bootstrap v", "bootstrap"),
    ];
    let head = js.get(..js.len().min(8_192)).unwrap_or(js);
    let lower = head.to_ascii_lowercase();
    let mut found = BTreeMap::new();

    for &(needle, pkg) in PATTERNS {
        if let Some(pos) = lower.find(needle) {
            let after = &head[pos + needle.len()..];
            let token: String = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
                .collect();
            if let Some(ver) = normalize_semver_hint(&token) {
                found.insert(
                    pkg.to_owned(),
                    Component {
                        ecosystem: "npm".into(),
                        name: pkg.to_owned(),
                        version: ver,
                        source: source_path.to_owned(),
                    },
                );
            }
        }
    }
    found.into_values().collect()
}

/// Emits `parent_entity --uses--> tech:<ecosystem>.<name>@<version>` facts.
///
/// # Errors
///
/// Returns [`crate::UnpackError::Graph`] if any graph identifier fails validation.
pub fn emit_sbom_graph(parent_entity_id: &str, components: &[Component]) -> Result<FactBatch> {
    let mut batch = FactBatch::default();
    for comp in components {
        let Some(tid) = tech_id(&format!(
            "{}.{}@{}",
            comp.ecosystem, comp.name, comp.version
        )) else {
            continue;
        };
        let props = BTreeMap::from([
            ("ecosystem".to_owned(), comp.ecosystem.clone()),
            ("package".to_owned(), comp.name.clone()),
            ("version".to_owned(), comp.version.clone()),
        ]);
        batch.entities.push(EntityInput {
            id: EntityId::new(&tid)?,
            kind: EntityKind::new(kinds::TECH)?,
            label: format!("{}@{}", comp.name, comp.version),
            properties: props,
        });
        batch.edges.push(EdgeInput {
            from: EntityId::new(parent_entity_id)?,
            relation: graph::Relation::new(relations::USES)?,
            to: EntityId::new(&tid)?,
            properties: BTreeMap::new(),
            evidence: vec![EvidenceInput {
                source: comp.source.clone(),
                analyzer: "unpack:sbom".to_owned(),
                confidence: Confidence::High,
                detail: format!("{} {}@{}", comp.ecosystem, comp.name, comp.version),
                attributes: BTreeMap::new(),
            }],
        });
    }
    Ok(batch)
}

fn normalize_semver_hint(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_start_matches(['^', '~', '=', '>', '<', 'v', 'V', ' ']);
    let mut parts = trimmed.split('.');
    let major = parts.next()?;
    let minor = parts.next()?;
    if major.is_empty()
        || !major.bytes().all(|b| b.is_ascii_digit())
        || minor.is_empty()
        || !minor.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let rest = parts.next().unwrap_or("0");
    let patch: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    if patch.is_empty() {
        return None;
    }
    Some(format!("{major}.{minor}.{patch}"))
}
