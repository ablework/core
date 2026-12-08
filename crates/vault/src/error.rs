//! Typed errors for every vault operation.

use std::io;

use thiserror::Error;

/// Result alias used throughout the crate.
pub type Result<T> = std::result::Result<T, VaultError>;

/// Everything that can go wrong while reading or writing a sandbox.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("invalid path {path:?}: {reason}")]
    InvalidPath { path: String, reason: &'static str },
    #[error("invalid sandbox name {name:?}: {reason}")]
    InvalidName { name: String, reason: &'static str },
    #[error("invalid url {url:?}: {reason}")]
    InvalidUrl { url: String, reason: &'static str },
    #[error("invalid digest {0:?}")]
    InvalidDigest(String),
    #[error("sandbox {0:?} already exists")]
    AlreadyExists(String),
    #[error("sandbox {0:?} not found")]
    NotFound(String),
    #[error("snapshot {0} not found")]
    SnapshotNotFound(u64),
    #[error("file {0:?} not found")]
    FileNotFound(String),
    #[error("object {0} is missing or corrupt")]
    CorruptObject(String),
    #[error("file {path:?} is {size} bytes, over the {limit}-byte limit")]
    FileTooLarge { path: String, size: u64, limit: u64 },
    #[error("snapshot would hold {count} files, over the {limit}-file limit")]
    TooManyFiles { count: usize, limit: usize },
    #[error("sandbox head moved from {expected:?} to {found:?} while staging; re-stage and retry")]
    Conflict {
        expected: Option<u64>,
        found: Option<u64>,
    },
    #[error("refusing symlink at {0:?}")]
    Symlink(String),
    #[error("unsupported sandbox schema {0}")]
    UnsupportedSchema(u32),
    #[error("i/o error at {path:?}: {source}")]
    Io {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("malformed json at {path:?}: {source}")]
    Json {
        path: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("storage backend lock poisoned")]
    Poisoned,
}

impl VaultError {
    pub(crate) fn io(path: impl Into<String>, source: io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}
