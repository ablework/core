//! Per-target sandboxed virtual filesystem.
//!
//! A [`Vault`] holds many [`Sandbox`]es, one per analysis target (for example
//! one website). Everything collected or produced for that target lives inside
//! its sandbox and nowhere else: original JavaScript sources, deobfuscated
//! output, recovered bundle modules, and JSON reports.
//!
//! # Model
//!
//! - **Virtual paths.** Files are named by [`VPath`], a validated relative
//!   path that cannot contain `..`, absolute roots, backslashes, or control
//!   characters, so nothing can name a location outside the sandbox.
//! - **Content-addressed blobs.** File bytes are stored once under their
//!   SHA-256 [`Digest`] and verified on every read.
//! - **Snapshots.** Every change is committed as an immutable [`Snapshot`]
//!   (a sorted map of path to [`Entry`]). Re-analyzing a target keeps the
//!   history; identical files are deduplicated for free.
//! - **Pluggable storage.** [`DiskBackend`] persists to a directory and refuses
//!   symlinks; [`MemoryBackend`] is for tests and ephemeral jobs.
//!
//! The vault is a pure storage library with no analyzer or network
//! dependencies. External callers (such as `worker` over gRPC) read inputs,
//! run analyzers, and commit derived outputs back into the sandbox.
//!
//! # Layout of a sandbox's virtual tree
//!
//! ```text
//! sources/<scheme>/<host>/<path>        original files, mirrored by URL
//! deobfuscated/<scheme>/<host>/<path>   readable single-file deobfuscated output
//! recovered/<scheme>/<host>/<path>/...  split modules recovered from bundles
//! reports/<scheme>/<host>/<path>/*.json deobfuscator manifest, graph, signals
//! ```

mod backend;
mod digest;
mod error;
mod manifest;
mod path;
mod sandbox;
mod url;

#[cfg(test)]
mod tests;

pub use backend::{Backend, DiskBackend, MemoryBackend};
pub use digest::Digest;
pub use error::{Result, VaultError};
pub use manifest::{Derivation, Entry, Kind, Limits, SandboxMeta, Snapshot};
pub use path::VPath;
pub use sandbox::{CreateOptions, Draft, Sandbox, Vault};
pub use url::source_path;
