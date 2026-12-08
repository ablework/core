//! Source Map v3 (`.js.map`) and inline `data:` source map reconstructor into [`Vault`].

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use graph::{Confidence, EdgeInput, EntityId, EntityInput, EntityKind, EvidenceInput, FactBatch};
use schema::{artifact_id, kinds, relations, vault_source};
use serde::{Deserialize, Serialize};
use vault::{CreateOptions, Derivation, Digest, Kind, VPath, Vault};

use crate::error::{Result, UnpackError};

const MAX_MAP_FILES: usize = 4_096;
const MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;

/// One reconstructed file extracted from a Source Map v3 payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceMapEntry {
    pub original_path: String,
    pub vault_rel_path: String,
    pub content: String,
}

/// Summary of unpacking a Source Map v3 into a [`Vault`] sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceMapReport {
    pub sandbox: String,
    pub snapshot: Option<u64>,
    pub files: Vec<UnpackedFile>,
}

/// One file committed into a [`Vault`] sandbox by any unpacker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnpackedFile {
    pub original_path: String,
    pub vault_path: String,
    pub digest: String,
    pub size: u64,
}

#[derive(Debug, Deserialize)]
struct RawSourceMap {
    version: Option<u32>,
    #[serde(default, rename = "sourceRoot")]
    source_root: Option<String>,
    #[serde(default)]
    sources: Vec<Option<String>>,
    #[serde(default, rename = "sourcesContent")]
    sources_content: Vec<Option<String>>,
}

/// Extracts an inline `//# sourceMappingURL=data:application/json;base64,...` map from JS source.
#[must_use]
pub fn extract_inline_sourcemap(js_source: &str) -> Option<Vec<u8>> {
    for line in js_source.lines().rev().take(16) {
        let trimmed = line.trim();
        let rest = trimmed
            .strip_prefix("//# sourceMappingURL=")
            .or_else(|| trimmed.strip_prefix("//@ sourceMappingURL="))?;
        let url = rest.trim();
        if let Some((_, b64)) = url.split_once(";base64,") {
            let cleaned: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
            if let Ok(decoded) = STANDARD.decode(cleaned) {
                return Some(decoded);
            }
        }
    }
    None
}

/// Parses Source Map v3 JSON bytes into sanitized relative source entries.
///
/// # Errors
///
/// Returns [`UnpackError::Json`], [`UnpackError::Format`], or [`UnpackError::LimitExceeded`].
pub fn parse_sourcemap(raw_json: &[u8]) -> Result<Vec<SourceMapEntry>> {
    let map: RawSourceMap = serde_json::from_slice(raw_json)?;
    if let Some(ver) = map.version
        && ver != 3
    {
        return Err(UnpackError::Format(format!(
            "unsupported source map version {ver} (expected 3)"
        )));
    }
    let root = map.source_root.as_deref().unwrap_or("").trim();
    let mut out = Vec::new();
    let mut total_bytes = 0usize;

    for (idx, content_opt) in map.sources_content.into_iter().enumerate() {
        let Some(content) = content_opt else {
            continue;
        };
        if out.len() >= MAX_MAP_FILES {
            return Err(UnpackError::LimitExceeded(format!(
                "source map exceeds {MAX_MAP_FILES} files"
            )));
        }
        total_bytes = total_bytes.saturating_add(content.len());
        if total_bytes > MAX_TOTAL_BYTES {
            return Err(UnpackError::LimitExceeded(format!(
                "source map exceeds {MAX_TOTAL_BYTES} bytes"
            )));
        }
        let raw_name = map
            .sources
            .get(idx)
            .and_then(|s| s.as_deref())
            .unwrap_or("unknown.js");
        let combined = if root.is_empty() || raw_name.contains("://") {
            raw_name.to_owned()
        } else {
            format!(
                "{}/{}",
                root.trim_end_matches('/'),
                raw_name.trim_start_matches('/')
            )
        };
        let sanitized = sanitize_rel_path(&combined, idx);
        out.push(SourceMapEntry {
            original_path: combined,
            vault_rel_path: sanitized,
            content,
        });
    }
    Ok(out)
}

/// Unpacks Source Map v3 JSON into `vault` under `recovered/sourcemap/<bundle_slug>/...`.
///
/// # Errors
///
/// Returns [`UnpackError`] if parsing or Vault staging/commit fails.
pub fn unpack_sourcemap_to_vault(
    raw_json: &[u8],
    vault: &Vault,
    sandbox_name: &str,
    bundle_slug: &str,
    source_vpath: Option<&VPath>,
) -> Result<SourceMapReport> {
    let entries = parse_sourcemap(raw_json)?;
    if entries.is_empty() {
        return Ok(SourceMapReport {
            sandbox: sandbox_name.to_owned(),
            snapshot: None,
            files: Vec::new(),
        });
    }
    let mut sandbox = vault.open_or_create(sandbox_name, CreateOptions::default())?;
    let mut draft = sandbox.stage()?;
    let slug = sanitize_segment(bundle_slug);
    let mut files = Vec::with_capacity(entries.len());

    let map_digest = Digest::of(raw_json);
    for entry in entries {
        let full = format!("recovered/sourcemap/{slug}/{}", entry.vault_rel_path);
        let vpath = VPath::new(full)?;
        let bytes = entry.content.as_bytes();
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let digest = if let Some(src) = source_vpath {
            draft.put_derived(
                vpath.clone(),
                bytes,
                Kind::Recovered,
                Derivation {
                    source: src.clone(),
                    digest: map_digest.clone(),
                    pipeline: "sourcemap-v3".to_owned(),
                },
            )?
        } else {
            draft.put(vpath.clone(), bytes, Kind::Recovered)?
        };
        files.push(UnpackedFile {
            original_path: entry.original_path,
            vault_path: vpath.into(),
            digest: digest.into(),
            size,
        });
    }

    let msg = format!("unpack sourcemap {slug} ({} files)", files.len());
    let committed = draft.commit(Some(&msg))?;
    Ok(SourceMapReport {
        sandbox: sandbox_name.to_owned(),
        snapshot: Some(committed.id),
        files,
    })
}

/// Emits `artifact --derived_from--> artifact` edges into a `FactBatch`.
///
/// # Errors
///
/// Returns [`UnpackError::Graph`] if any entity ID or relation is invalid.
pub fn emit_sourcemap_graph(
    report: &SourceMapReport,
    parent_bundle_digest: Option<&str>,
) -> Result<FactBatch> {
    let mut batch = FactBatch::default();
    let parent_id = parent_bundle_digest.and_then(artifact_id);
    let snap = report.snapshot.unwrap_or(0);

    for file in &report.files {
        let Some(art_id) = artifact_id(&file.digest) else {
            continue;
        };
        let props = BTreeMap::from([
            ("original_path".to_owned(), file.original_path.clone()),
            ("vault_path".to_owned(), file.vault_path.clone()),
            ("size".to_owned(), file.size.to_string()),
            ("unpacker".to_owned(), "sourcemap".to_owned()),
        ]);
        batch.entities.push(EntityInput {
            id: EntityId::new(&art_id)?,
            kind: EntityKind::new(kinds::ARTIFACT)?,
            label: file.vault_path.clone(),
            properties: props,
        });
        if let Some(pid) = &parent_id {
            let src = vault_source(&report.sandbox, snap, &file.vault_path);
            batch.edges.push(EdgeInput {
                from: EntityId::new(&art_id)?,
                relation: graph::Relation::new(relations::DERIVED_FROM)?,
                to: EntityId::new(pid)?,
                properties: BTreeMap::new(),
                evidence: vec![EvidenceInput {
                    source: src,
                    analyzer: "unpack:sourcemap".to_owned(),
                    confidence: Confidence::High,
                    detail: file.original_path.clone(),
                    attributes: BTreeMap::new(),
                }],
            });
        }
    }
    Ok(batch)
}

/// Sanitizes any untrusted archive/source-map path into safe relative segments.
#[must_use]
pub(crate) fn sanitize_rel_path(raw: &str, fallback_idx: usize) -> String {
    let stripped = raw
        .trim()
        .strip_prefix("webpack:///")
        .or_else(|| raw.trim().strip_prefix("webpack://"))
        .or_else(|| raw.trim().strip_prefix("vite://"))
        .or_else(|| raw.trim().strip_prefix("file://"))
        .unwrap_or(raw.trim());
    let no_query = stripped.split(['?', '#']).next().unwrap_or(stripped);
    let mut parts = Vec::new();
    for seg in no_query.split(['/', '\\']) {
        let trimmed = seg.trim();
        if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
            continue;
        }
        let cleaned = sanitize_segment(trimmed);
        if !cleaned.is_empty() {
            parts.push(cleaned);
        }
    }
    if parts.is_empty() {
        format!("file_{fallback_idx}.js")
    } else {
        parts.join("/")
    }
}

pub(crate) fn sanitize_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len().min(96));
    for ch in seg.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | '@') {
            out.push(ch);
        } else {
            out.push('_');
        }
        if out.len() >= 96 {
            break;
        }
    }
    let trimmed = out.trim_matches('.');
    if trimmed.is_empty() {
        "entry".to_owned()
    } else {
        trimmed.to_owned()
    }
}
