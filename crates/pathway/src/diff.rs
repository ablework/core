//! Cross-source shadow-surface detection, snapshot diffing, and endpoint `feeds_into` inference.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::model::{Pathway, PathwayReport};

/// Difference between an older/documented baseline and a newer/observed [`PathwayReport`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathwayDiff {
    pub added_endpoints: Vec<String>,
    pub removed_endpoints: Vec<String>,
    pub added_params: BTreeMap<String, Vec<String>>,
}

/// Directed dataflow edge where `from_endpoint` returns a field consumed by `to_endpoint`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedsIntoEdge {
    pub from_id: String,
    pub to_id: String,
    pub shared_fields: Vec<String>,
}

/// Computes added/removed endpoints and newly introduced parameters between two snapshots
/// (or between `OpenAPI` spec vs. observed JS AST to find undocumented/shadow Mass Assignment fields).
#[must_use]
pub fn diff_reports(baseline: &PathwayReport, observed: &PathwayReport) -> PathwayDiff {
    let base_map = index_by_id(&baseline.pathways);
    let obs_map = index_by_id(&observed.pathways);
    let mut diff = PathwayDiff::default();

    for (id, obs) in &obs_map {
        match base_map.get(id) {
            None => diff.added_endpoints.push(id.clone()),
            Some(base) => {
                let base_params: BTreeSet<&str> =
                    base.params.iter().map(|p| p.name.as_str()).collect();
                let new_params: Vec<String> = obs
                    .params
                    .iter()
                    .filter(|p| !base_params.contains(p.name.as_str()))
                    .map(|p| p.name.clone())
                    .collect();
                if !new_params.is_empty() {
                    diff.added_params.insert(id.clone(), new_params);
                }
            }
        }
    }
    for id in base_map.keys() {
        if !obs_map.contains_key(id) {
            diff.removed_endpoints.push(id.clone());
        }
    }
    diff
}

/// Infers `from_endpoint --feeds_into--> to_endpoint` workflow links by matching
/// non-trivial response fields (e.g. `uploadToken`, `sessionId`, `fileKey`) to downstream request params.
#[must_use]
pub fn infer_feeds_into(pathways: &[Pathway]) -> Vec<FeedsIntoEdge> {
    const GENERIC_IGNORE: &[&str] = &[
        "id", "ok", "status", "message", "error", "data", "type", "name",
    ];
    let mut edges = Vec::new();

    for from in pathways {
        let Some(from_id) = from.canonical_id() else {
            continue;
        };
        let meaningful_outputs: BTreeSet<&str> = from
            .response_fields
            .iter()
            .map(String::as_str)
            .filter(|f| f.len() >= 4 && !GENERIC_IGNORE.contains(&f.to_ascii_lowercase().as_str()))
            .collect();
        if meaningful_outputs.is_empty() {
            continue;
        }
        for to in pathways {
            let Some(to_id) = to.canonical_id() else {
                continue;
            };
            if from_id == to_id {
                continue;
            }
            let shared: Vec<String> = to
                .params
                .iter()
                .filter(|p| meaningful_outputs.contains(p.name.as_str()))
                .map(|p| p.name.clone())
                .collect();
            if !shared.is_empty() {
                edges.push(FeedsIntoEdge {
                    from_id: from_id.clone(),
                    to_id,
                    shared_fields: shared,
                });
            }
        }
    }
    edges
}

fn index_by_id(pathways: &[Pathway]) -> BTreeMap<String, &Pathway> {
    let mut map = BTreeMap::new();
    for p in pathways {
        if let Some(id) = p.canonical_id() {
            map.insert(id, p);
        }
    }
    map
}
