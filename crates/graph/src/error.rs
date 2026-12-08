//! Typed errors for the knowledge graph store.

use std::io;

use thiserror::Error;

/// Result alias used throughout `graph`.
pub type Result<T> = std::result::Result<T, GraphError>;

/// Errors returned by [`crate::GraphStore`] and model constructors.
#[derive(Debug, Error)]
pub enum GraphError {
    #[error("invalid entity id {id:?}: {reason}")]
    InvalidEntityId { id: String, reason: &'static str },
    #[error("invalid entity kind {kind:?}: {reason}")]
    InvalidKind { kind: String, reason: &'static str },
    #[error("invalid relation {relation:?}: {reason}")]
    InvalidRelation {
        relation: String,
        reason: &'static str,
    },
    #[error("invalid graph query: {0}")]
    InvalidQuery(String),
    #[error("entity {0:?} not found")]
    NotFound(String),
    #[error("unsupported graph schema version {0}")]
    UnsupportedSchema(u32),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("json serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("i/o error at {path:?}: {source}")]
    Io {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("graph store lock poisoned")]
    Poisoned,
}

impl GraphError {
    pub(crate) fn io(path: impl Into<String>, source: io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}
