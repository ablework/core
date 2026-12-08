//! Typed errors for the analyzer worker.

use thiserror::Error;

/// Everything that can fail while running a worker pass against `VaultService`.
#[derive(Debug, Error)]
pub enum WorkerError {
    #[error("failed to connect to vault service: {0}")]
    Transport(#[from] tonic::transport::Error),
    #[error("vault RPC failed: {0}")]
    Rpc(#[from] tonic::Status),
    #[error("blocking analyzer task failed: {0}")]
    TaskJoin(#[from] tokio::task::JoinError),
    #[error("failed to serialize JSON artifact {path:?}: {source}")]
    Json {
        path: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("invalid worker configuration: {0}")]
    InvalidConfig(String),
}
