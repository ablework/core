//! Emits `PathwayReport` facts into `GraphStore` and commits full JSON reports into `Vault`.

use std::collections::BTreeMap;

use graph::{
    Confidence, EdgeInput, EntityId, EntityInput, EntityKind, EvidenceInput, FactBatch, Relation,
};
use schema::{artifact_id, kinds, relations, website_id};
use vault::{CreateOptions, Kind, VPath, Vault};

use crate::diff::infer_feeds_into;
use crate::model::{PathwayReport, Result};

fn build_pathway_properties(p: &crate::model::Pathway) -> BTreeMap<String, String> {
    let param_names: Vec<&str> = p.params.iter().map(|pm| pm.name.as_str()).collect();
    let mut props = BTreeMap::from([
        ("protocol".to_owned(), p.protocol.slug().to_owned()),
        ("method".to_owned(), p.method.clone()),
        ("path_template".to_owned(), p.path_template.clone()),
        ("accepts_upload".to_owned(), p.accepts_upload.to_string()),
        (
            "with_credentials".to_owned(),
            p.with_credentials.to_string(),
        ),
    ]);
    if !param_names.is_empty() {
        props.insert("params".to_owned(), param_names.join(","));
    }
    if let Some(op) = &p.operation {
        props.insert("operation".to_owned(), op.clone());
    }
    if let Some(auth) = &p.auth_hint {
        props.insert("auth_hint".to_owned(), auth.clone());
    }
    if !p.guard_hints.is_empty() {
        let guards: Vec<&str> = p.guard_hints.iter().map(String::as_str).collect();
        props.insert("guard_hints".to_owned(), guards.join("; "));
    }
    if !p.sensitive_params.is_empty() {
        let sens: Vec<&str> = p.sensitive_params.iter().map(String::as_str).collect();
        props.insert("sensitive_params".to_owned(), sens.join(","));
    }
    props
}

/// Converts a [`PathwayReport`] into `endpoint`, `exposes`, `references`, and `feeds_into` facts.
///
/// # Errors
///
/// Returns [`crate::PathwayError::Graph`] if any generated graph identifier is invalid.
pub fn emit_pathway_graph(
    report: &PathwayReport,
    source_artifact_digest: Option<&str>,
) -> Result<FactBatch> {
    let mut batch = FactBatch::default();
    let art_ent = source_artifact_digest.and_then(artifact_id);

    for p in &report.pathways {
        let Some(ep_id) = p.canonical_id() else {
            continue;
        };
        let props = build_pathway_properties(p);
        let label = format!("{} {}", p.method, p.path_template);
        batch.entities.push(EntityInput {
            id: EntityId::new(&ep_id)?,
            kind: EntityKind::new(kinds::ENDPOINT)?,
            label,
            properties: props,
        });

        let ev_src = p
            .sources
            .iter()
            .next()
            .cloned()
            .unwrap_or_else(|| "pathway".to_owned());
        if let Some(orig) = &p.origin
            && let Some(site_id) = website_id(orig)
        {
            batch.entities.push(EntityInput {
                id: EntityId::new(&site_id)?,
                kind: EntityKind::new(kinds::WEBSITE)?,
                label: orig.clone(),
                properties: BTreeMap::new(),
            });
            batch.edges.push(EdgeInput {
                from: EntityId::new(&site_id)?,
                relation: Relation::new(relations::EXPOSES)?,
                to: EntityId::new(&ep_id)?,
                properties: BTreeMap::new(),
                evidence: vec![EvidenceInput {
                    source: ev_src.clone(),
                    analyzer: "pathway".to_owned(),
                    confidence: Confidence::High,
                    detail: p.path_template.clone(),
                    attributes: BTreeMap::new(),
                }],
            });
        }
        if let Some(aid) = &art_ent {
            batch.edges.push(EdgeInput {
                from: EntityId::new(aid)?,
                relation: Relation::new(relations::REFERENCES)?,
                to: EntityId::new(&ep_id)?,
                properties: BTreeMap::new(),
                evidence: vec![EvidenceInput {
                    source: ev_src,
                    analyzer: "pathway:ast".to_owned(),
                    confidence: Confidence::High,
                    detail: p.path_template.clone(),
                    attributes: BTreeMap::new(),
                }],
            });
        }
    }

    for link in infer_feeds_into(&report.pathways) {
        batch.edges.push(EdgeInput {
            from: EntityId::new(&link.from_id)?,
            relation: Relation::new(relations::FEEDS_INTO)?,
            to: EntityId::new(&link.to_id)?,
            properties: BTreeMap::from([("fields".to_owned(), link.shared_fields.join(","))]),
            evidence: vec![EvidenceInput {
                source: "pathway:dataflow".to_owned(),
                analyzer: "pathway:feeds_into".to_owned(),
                confidence: Confidence::Medium,
                detail: link.shared_fields.join(","),
                attributes: BTreeMap::new(),
            }],
        });
    }
    Ok(batch)
}

/// Persists a full [`PathwayReport`] JSON document into `vault` under `reports/<slug>/pathways.json`.
///
/// # Errors
///
/// Returns [`crate::PathwayError`] if serialization or Vault commit fails.
pub fn save_report_to_vault(
    report: &PathwayReport,
    vault: &Vault,
    sandbox_name: &str,
    slug: &str,
) -> Result<(u64, String)> {
    let mut sandbox = vault.open_or_create(sandbox_name, CreateOptions::default())?;
    let mut draft = sandbox.stage()?;
    let clean_slug: String = slug
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let vpath = VPath::new(format!("reports/{clean_slug}/pathways.json"))?;
    let bytes = serde_json::to_vec_pretty(report)?;
    draft.put(vpath.clone(), &bytes, Kind::Report)?;
    let committed = draft.commit(Some(&format!("pathway report {clean_slug}")))?;
    Ok((committed.id, vpath.into()))
}
