//! Domain-agnostic, SQLite-backed property graph for linking arbitrary
//! entities, typed relations, and provenance evidence.
//!
//! [`GraphStore`] imposes no hardcoded domain ontology: callers define their
//! own entity kinds, entity ids, relation names, and provenance attributes.

mod error;
mod model;
mod query;
mod schema;
mod store;

#[cfg(test)]
mod tests;

pub use error::{GraphError, Result};
pub use model::{
    Confidence, Direction, Edge, EdgeInput, Entity, EntityId, EntityInput, EntityKind, EntityQuery,
    Evidence, EvidenceInput, FactBatch, FactPredicate, GraphStats, ListFilter, Neighbor,
    NeighborQuery, Relation, Subgraph, TraverseQuery, UpsertResult,
};
pub use store::GraphStore;
