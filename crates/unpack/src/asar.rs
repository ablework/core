//! Pure-Rust Electron `.asar` archive parser and [`Vault`] extractor.
//!
//! Parses the Chromium Pickle binary framing and JSON file tree without executing
//! any Electron code or touching the host filesystem.

use std::collections::BTreeMap;

use serde::Deserialize;
use vault::{CreateOptions, Kind, VPath, Vault};

use crate::error::{Result, UnpackError};
use crate::sourcemap::{UnpackedFile, sanitize_rel_path, sanitize_segment};

const MAX_ASAR_FILES: usize = 4_096;
const MAX_ASAR_TOTAL_BYTES: usize = 64 * 1024 * 1024;

/// One extracted file from an Electron `.asar` archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsarEntry {
    pub path: String,
    pub data: Vec<u8>,
}

#[derive(Debug, Deserialize)]
struct AsarNode {
    #[serde(default)]
    files: BTreeMap<String, Self>,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    offset: Option<String>,
    #[serde(default)]
    unpacked: bool,
}

/// Parses an Electron `.asar` buffer into in-memory [`AsarEntry`] slices.
///
/// # Errors
///
/// Returns [`UnpackError::Format`] or [`UnpackError::LimitExceeded`] on invalid or oversized archives.
pub fn parse_asar(bytes: &[u8]) -> Result<Vec<AsarEntry>> {
    if bytes.len() < 16 {
        return Err(UnpackError::Format(
            "ASAR archive too small (< 16 bytes)".into(),
        ));
    }
    let header_pickle_payload_size = read_u32_le(bytes, 4)? as usize;
    let header_str_len = read_u32_le(bytes, 12)? as usize;
    let header_end = 16usize
        .checked_add(header_str_len)
        .ok_or_else(|| UnpackError::Format("ASAR header length overflow".into()))?;
    let payload_base = 8usize
        .checked_add(header_pickle_payload_size)
        .ok_or_else(|| UnpackError::Format("ASAR payload offset overflow".into()))?;
    if header_end > bytes.len() || payload_base > bytes.len() || header_end > payload_base {
        return Err(UnpackError::Format("truncated ASAR header".into()));
    }
    let root: AsarNode = serde_json::from_slice(&bytes[16..header_end])?;
    let payload = &bytes[payload_base..];
    let mut entries = Vec::new();
    let mut total_bytes = 0usize;
    collect_asar_node(&root, "", payload, &mut entries, &mut total_bytes)?;
    Ok(entries)
}

fn collect_asar_node(
    node: &AsarNode,
    prefix: &str,
    payload: &[u8],
    out: &mut Vec<AsarEntry>,
    total_bytes: &mut usize,
) -> Result<()> {
    if !node.files.is_empty() {
        for (name, child) in &node.files {
            let next = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            collect_asar_node(child, &next, payload, out, total_bytes)?;
        }
        return Ok(());
    }
    if node.unpacked {
        return Ok(());
    }
    let (Some(offset_raw), Some(size_u64)) = (&node.offset, node.size) else {
        return Ok(());
    };
    if out.len() >= MAX_ASAR_FILES {
        return Err(UnpackError::LimitExceeded(format!(
            "ASAR exceeds {MAX_ASAR_FILES} files"
        )));
    }
    let offset = offset_raw
        .parse::<usize>()
        .map_err(|_| UnpackError::Format(format!("bad ASAR offset {offset_raw:?}")))?;
    let size = usize::try_from(size_u64)
        .map_err(|_| UnpackError::LimitExceeded("ASAR entry size overflow".into()))?;
    *total_bytes = total_bytes.saturating_add(size);
    if *total_bytes > MAX_ASAR_TOTAL_BYTES {
        return Err(UnpackError::LimitExceeded(format!(
            "ASAR exceeds {MAX_ASAR_TOTAL_BYTES} bytes"
        )));
    }
    let end = offset
        .checked_add(size)
        .ok_or_else(|| UnpackError::Format("ASAR entry range overflow".into()))?;
    let slice = payload
        .get(offset..end)
        .ok_or_else(|| UnpackError::Format(format!("ASAR entry {prefix:?} out of bounds")))?;
    out.push(AsarEntry {
        path: prefix.to_owned(),
        data: slice.to_vec(),
    });
    Ok(())
}

/// Unpacks an Electron `.asar` archive directly into `vault` under `recovered/asar/<app_slug>/...`.
///
/// # Errors
///
/// Returns [`UnpackError`] if parsing or Vault staging/commit fails.
pub fn unpack_asar_to_vault(
    bytes: &[u8],
    vault: &Vault,
    sandbox_name: &str,
    app_slug: &str,
) -> Result<(Option<u64>, Vec<UnpackedFile>)> {
    let entries = parse_asar(bytes)?;
    if entries.is_empty() {
        return Ok((None, Vec::new()));
    }
    let mut sandbox = vault.open_or_create(sandbox_name, CreateOptions::default())?;
    let mut draft = sandbox.stage()?;
    let slug = sanitize_segment(app_slug);
    let mut files = Vec::with_capacity(entries.len());

    for (idx, entry) in entries.into_iter().enumerate() {
        let rel = sanitize_rel_path(&entry.path, idx);
        let vpath = VPath::new(format!("recovered/asar/{slug}/{rel}"))?;
        let size = u64::try_from(entry.data.len()).unwrap_or(u64::MAX);
        let digest = draft.put(vpath.clone(), &entry.data, Kind::Recovered)?;
        files.push(UnpackedFile {
            original_path: entry.path,
            vault_path: vpath.into(),
            digest: digest.into(),
            size,
        });
    }
    let msg = format!("unpack asar {slug} ({} files)", files.len());
    let committed = draft.commit(Some(&msg))?;
    Ok((Some(committed.id), files))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| UnpackError::Format("unexpected EOF reading u32".into()))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}
