//! Multi-source browser extension manager (`crates/extension`).
//!
//! Fetches, caches, verifies (SHA-256), audits, diffs, and deobfuscates browser
//! extensions across Chrome Web Store (`.crx`), Firefox AMO (`.xpi`), Microsoft
//! Edge Add-ons (`.crx`), Safari Web Extensions (App Store metadata + local
//! `.app`/`.appex` bundles), direct archive URLs, and local unpacked folders.

pub mod audit;
pub mod browser;
pub mod crx;
pub mod dnr;
pub mod http;
pub mod ioc;
pub mod lockfile;
pub mod parity;
pub mod safari;
pub mod sources;
pub mod store;

pub use audit::{
    AuditFinding, AuditReport, Severity, VersionDiff, audit_extension, audit_extension_full,
    diff_versions, diff_versions_with_keys,
};
pub use browser::{BrowserKind, DiscoveredExtension, discover_installed};
pub use crx::{CrxIdentity, inspect_crx_header};
pub use http::{Fetcher, HttpResponse, RustlsFetcher};
pub use ioc::IocSummary;
pub use lockfile::{ExtLockfile, LockCheckReport, LockEntry};
pub use parity::{ParityReport, compare_cross_store};
pub use sources::{DownloadPlan, ExtSource, ExtSpec, SafariAppInfo};
pub use store::{ExtRecord, ExtStore, InstallOutcome, StoreIndex, UpdateEvent};

#[derive(Debug, thiserror::Error)]
pub enum ExtError {
    #[error("invalid extension reference: {0}")]
    InvalidSpec(String),
    #[error("network fetch failed: {0}")]
    Fetch(String),
    #[error("unsupported or missing payload: {0}")]
    Unsupported(String),
    #[error("archive or manifest error: {0}")]
    Archive(String),
    #[error("extension not found in store: {0}")]
    NotFound(String),
    #[error("integrity check failed: {0}")]
    Integrity(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, ExtError>;

#[cfg(test)]
mod tests;
