//! Typed errors for `crates/unpack`.

use thiserror::Error;

/// Result alias for `unpack`.
pub type Result<T> = std::result::Result<T, UnpackError>;

/// Errors produced while parsing or unpacking client containers and source trees.
#[derive(Debug, Error)]
pub enum UnpackError {
    #[error("invalid archive or format: {0}")]
    Format(String),
    #[error("size or entry limit exceeded: {0}")]
    LimitExceeded(String),
    #[error("vault operation failed: {0}")]
    Vault(#[from] vault::VaultError),
    #[error("graph operation failed: {0}")]
    Graph(#[from] graph::GraphError),
    #[error("json parse error: {0}")]
    Json(#[from] serde_json::Error),
}
