//! Typed errors for the domain reconnaissance engine.

use thiserror::Error;

/// Result alias used throughout `domain`.
pub type Result<T> = std::result::Result<T, DomainError>;

/// Errors returned by scope checks, recon stages, and `ReconEngine`.
#[derive(Debug, Error)]
pub enum DomainError {
    #[error("target {0:?} is outside the configured recon scope")]
    OutOfScope(String),
    #[error("refusing blocked/non-public IP address {0}")]
    BlockedIp(String),
    #[error("operation disallowed under current recon mode: {0}")]
    ModeDisallowed(&'static str),
    #[error("invalid recon input: {0}")]
    InvalidInput(String),
    #[error("DNS lookup failed: {0}")]
    Dns(String),
    #[error("TLS inspection failed: {0}")]
    Tls(String),
    #[error("HTTP fetch failed: {0}")]
    Http(String),
    #[error("RDAP lookup failed: {0}")]
    Rdap(String),
    #[error("graph indexing failed: {0}")]
    Graph(#[from] graph::GraphError),
    #[error("operation timed out: {0}")]
    Timeout(String),
}
