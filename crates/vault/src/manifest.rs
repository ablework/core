//! Persistent metadata: sandbox descriptor and snapshots.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::digest::Digest;
use crate::path::VPath;

/// On-disk metadata schema version.
pub const SCHEMA: u32 = 1;

/// Size guards applied to every write into a sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    /// Largest single file, in bytes.
    pub max_file_bytes: u64,
    /// Most files one snapshot may hold.
    pub max_files: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_file_bytes: 64 * 1024 * 1024,
            max_files: 100_000,
        }
    }
}

/// `sandbox.json`: identity, limits, and the current head snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxMeta {
    pub schema: u32,
    pub name: String,
    /// What this sandbox is about, for example `https://example.com`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Latest committed snapshot id; `None` until the first commit.
    pub head: Option<u64>,
    pub limits: Limits,
}

/// Role of a file inside a sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    /// Original input collected from the target.
    Source,
    /// Readable single-file deobfuscated output.
    Deobfuscated,
    /// One module split out of a bundle.
    Recovered,
    /// Machine-readable analysis output (JSON).
    Report,
}

/// Provenance of a derived file, used to skip up-to-date work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Derivation {
    /// Source file this was produced from.
    pub source: VPath,
    /// Digest of that source when this was produced.
    pub digest: Digest,
    /// Fingerprint of the analyzer and its options.
    pub pipeline: String,
}

/// One file in a snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub digest: Digest,
    pub size: u64,
    pub kind: Kind,
    /// Where the bytes came from, for example the script URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub derived_from: Option<Derivation>,
}

/// An immutable, sorted view of every file in a sandbox at one point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub schema: u32,
    /// Sequential id starting at 1; `0` denotes the empty pre-commit state.
    pub id: u64,
    pub parent: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    pub files: BTreeMap<VPath, Entry>,
}

impl Snapshot {
    pub(crate) fn empty() -> Self {
        Self {
            schema: SCHEMA,
            id: 0,
            parent: None,
            message: None,
            files: BTreeMap::new(),
        }
    }

    /// Entry at `path`, if any.
    #[must_use]
    pub fn get(&self, path: &VPath) -> Option<&Entry> {
        self.files.get(path)
    }

    /// Files of one kind, in path order.
    pub fn of_kind(&self, kind: Kind) -> impl Iterator<Item = (&VPath, &Entry)> {
        self.files
            .iter()
            .filter(move |(_, entry)| entry.kind == kind)
    }

    /// Files under `prefix` (inclusive), in path order.
    pub fn under<'a>(&'a self, prefix: &'a VPath) -> impl Iterator<Item = (&'a VPath, &'a Entry)> {
        self.files
            .range(prefix.clone()..)
            .take_while(move |(path, _)| path.as_str().starts_with(prefix.as_str()))
            .filter(move |(path, _)| path.starts_with(prefix))
    }

    /// Sum of all file sizes.
    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.files.values().map(|entry| entry.size).sum()
    }
}
