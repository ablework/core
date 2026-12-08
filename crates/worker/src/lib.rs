//! Analyzer worker clients that operate on sandboxes via `VaultService`
//! and index discovered facts into `GraphService`.

pub mod deob;
pub mod error;
pub mod graph;

pub use deob::{
    DeobfuscateSummary, MAX_MESSAGE_BYTES, Skipped, connect_vault, deobfuscate_and_index,
    deobfuscate_sandbox,
};
pub use error::WorkerError;
pub use graph::{IndexedSource, build_fact_batch, connect_graph};
