//! Pure-Rust `.git` loose-object, commit, tree, and `index` v2/v3 parser.
//!
//! Never executes the `git` CLI (preventing `.git/config` / `.git/hooks` RCE).

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::error::{Result, UnpackError};
use crate::inflate::inflate_zlib;

const MAX_GIT_OBJECT_BYTES: usize = 32 * 1024 * 1024;

/// Decoded Git loose object (`blob`, `tree`, `commit`, or `tag`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitObject {
    pub kind: String,
    pub body: Vec<u8>,
}

/// One staged path entry parsed from a `.git/index` (v2/v3) file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitIndexEntry {
    pub path: String,
    pub oid_hex: String,
    pub mode: u32,
    pub file_size: u32,
}

/// One child entry inside a Git `tree` object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitTreeEntry {
    pub mode: String,
    pub name: String,
    pub oid_hex: String,
}

/// Parsed Git `commit` metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitCommit {
    pub tree: Option<String>,
    pub parents: Vec<String>,
    pub author: Option<String>,
    pub message: String,
}

/// Inflates and parses a zlib-compressed Git loose object (`.git/objects/xx/yyyy...`).
///
/// # Errors
///
/// Returns [`UnpackError::Format`] if zlib decompression or header parsing fails.
pub fn parse_git_object(compressed: &[u8]) -> Result<GitObject> {
    let raw = inflate_zlib(compressed, MAX_GIT_OBJECT_BYTES)
        .map_err(|e| UnpackError::Format(format!("git object inflate failed: {e}")))?;
    let nul = raw
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| UnpackError::Format("git object missing NUL header delimiter".into()))?;
    let header = std::str::from_utf8(&raw[..nul])
        .map_err(|_| UnpackError::Format("git object header is not UTF-8".into()))?;
    let (kind, size_str) = header
        .split_once(' ')
        .ok_or_else(|| UnpackError::Format(format!("malformed git object header {header:?}")))?;
    let expected: usize = size_str
        .parse()
        .map_err(|_| UnpackError::Format(format!("bad git object size {size_str:?}")))?;
    let body = raw[nul + 1..].to_vec();
    if body.len() != expected {
        return Err(UnpackError::Format(format!(
            "git object size mismatch: header={expected}, actual={}",
            body.len()
        )));
    }
    Ok(GitObject {
        kind: kind.to_owned(),
        body,
    })
}

/// Parses a Git `tree` object body into child `(mode, name, sha1_hex)` entries.
///
/// # Errors
///
/// Returns [`UnpackError::Format`] if the tree payload is truncated or malformed.
pub fn parse_git_tree(body: &[u8]) -> Result<Vec<GitTreeEntry>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() {
        let sp = body[pos..]
            .iter()
            .position(|&b| b == b' ')
            .ok_or_else(|| UnpackError::Format("git tree missing mode delimiter".into()))?;
        let mode = String::from_utf8_lossy(&body[pos..pos + sp]).into_owned();
        pos += sp + 1;
        let nul = body[pos..]
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| UnpackError::Format("git tree missing name NUL".into()))?;
        let name = String::from_utf8_lossy(&body[pos..pos + nul]).into_owned();
        pos += nul + 1;
        let oid = body
            .get(pos..pos + 20)
            .ok_or_else(|| UnpackError::Format("truncated git tree SHA-1".into()))?;
        out.push(GitTreeEntry {
            mode,
            name,
            oid_hex: to_hex(oid),
        });
        pos += 20;
    }
    Ok(out)
}

/// Parses a Git `commit` object body into tree, parent OIDs, author, and message.
#[must_use]
pub fn parse_git_commit(body: &[u8]) -> GitCommit {
    let text = String::from_utf8_lossy(body);
    let (headers, message) = text.split_once("\n\n").unwrap_or((text.as_ref(), ""));
    let mut commit = GitCommit {
        tree: None,
        parents: Vec::new(),
        author: None,
        message: message.trim().to_owned(),
    };
    for line in headers.lines() {
        if let Some(tree) = line.strip_prefix("tree ") {
            commit.tree = Some(tree.trim().to_owned());
        } else if let Some(parent) = line.strip_prefix("parent ") {
            commit.parents.push(parent.trim().to_owned());
        } else if let Some(author) = line.strip_prefix("author ") {
            commit.author = Some(author.trim().to_owned());
        }
    }
    commit
}

/// Parses a `.git/index` v2 or v3 binary file into staged path + SHA-1 OID entries.
///
/// # Errors
///
/// Returns [`UnpackError::Format`] if the `DIRC` signature, version, or entries are malformed.
pub fn parse_git_index(bytes: &[u8]) -> Result<Vec<GitIndexEntry>> {
    if bytes.len() < 12 || &bytes[0..4] != b"DIRC" {
        return Err(UnpackError::Format(
            "not a valid DIRC .git/index file".into(),
        ));
    }
    let version = read_u32_be(bytes, 4)?;
    if !matches!(version, 2 | 3) {
        return Err(UnpackError::Format(format!(
            "unsupported .git/index version {version}"
        )));
    }
    let count = read_u32_be(bytes, 8)? as usize;
    let mut pos = 12usize;
    let mut entries = Vec::with_capacity(count.min(4_096));

    for _ in 0..count {
        let entry_start = pos;
        if pos + 62 > bytes.len() {
            return Err(UnpackError::Format("truncated .git/index entry".into()));
        }
        let mode = read_u32_be(bytes, pos + 24)?;
        let file_size = read_u32_be(bytes, pos + 36)?;
        let oid_hex = to_hex(&bytes[pos + 40..pos + 60]);
        let flags = u16::from_be_bytes([bytes[pos + 60], bytes[pos + 61]]);
        pos += 62;
        if version >= 3 && (flags & 0x4000) != 0 {
            if pos + 2 > bytes.len() {
                return Err(UnpackError::Format("truncated .git/index v3 flags".into()));
            }
            pos += 2;
        }
        let nul = bytes[pos..]
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| UnpackError::Format("git index entry missing NUL terminator".into()))?;
        let path = String::from_utf8_lossy(&bytes[pos..pos + nul]).into_owned();
        pos += nul + 1;
        // Entries are NUL-padded to an 8-byte boundary from entry_start.
        let entry_len = pos - entry_start;
        let pad = (8 - (entry_len % 8)) % 8;
        pos = pos.saturating_add(pad);

        entries.push(GitIndexEntry {
            path,
            oid_hex,
            mode,
            file_size,
        });
    }
    Ok(entries)
}

fn read_u32_be(bytes: &[u8], offset: usize) -> Result<u32> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| UnpackError::Format("unexpected EOF reading u32".into()))?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}
