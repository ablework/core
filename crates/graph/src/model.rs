//! Domain-agnostic property graph model: open validated kinds, relations,
//! opaque entity ids, and generic provenance evidence.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};

use crate::error::{GraphError, Result};

/// Maximum accepted length of an [`EntityId`], in bytes.
pub const MAX_ENTITY_ID_BYTES: usize = 512;
/// Maximum accepted length of an [`EntityKind`] or [`Relation`] slug, in bytes.
pub const MAX_SLUG_BYTES: usize = 64;

/// Validates a lowercase slug (`[a-z][a-z0-9_.-]*`, 1..=64 bytes).
fn validate_slug(raw: &str) -> std::result::Result<(), &'static str> {
    if raw.is_empty() || raw.len() > MAX_SLUG_BYTES {
        return Err("must be 1-64 bytes");
    }
    let mut bytes = raw.bytes();
    if !bytes.next().is_some_and(|b| b.is_ascii_lowercase()) {
        return Err("must start with an ASCII lowercase letter");
    }
    if !bytes
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err("allowed characters are a-z, 0-9, '_', '.', '-'");
    }
    Ok(())
}

/// Open, validated entity kind slug (for example `"website"`, `"cert"`, `"asn"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct EntityKind(String);

impl EntityKind {
    /// Validates `raw` as an entity kind slug (`[a-z][a-z0-9_.-]*`).
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::InvalidKind`] when `raw` does not match the slug rule.
    pub fn new(raw: impl Into<String>) -> Result<Self> {
        let raw = raw.into();
        match validate_slug(&raw) {
            Ok(()) => Ok(Self(raw)),
            Err(reason) => Err(GraphError::InvalidKind { kind: raw, reason }),
        }
    }

    /// String slice form.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for EntityKind {
    type Error = GraphError;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl TryFrom<&str> for EntityKind {
    type Error = GraphError;

    fn try_from(value: &str) -> Result<Self> {
        Self::new(value)
    }
}

impl From<EntityKind> for String {
    fn from(value: EntityKind) -> Self {
        value.0
    }
}

impl fmt::Display for EntityKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated opaque entity identifier (1..=512 bytes, no whitespace or control chars).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct EntityId(String);

impl EntityId {
    /// Validates an opaque entity id.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::InvalidEntityId`] when `raw` is empty, exceeds
    /// [`MAX_ENTITY_ID_BYTES`], or contains whitespace / control characters.
    pub fn new(raw: impl Into<String>) -> Result<Self> {
        let raw = raw.into();
        let invalid = |reason| GraphError::InvalidEntityId {
            id: raw.clone(),
            reason,
        };
        if raw.is_empty() || raw.len() > MAX_ENTITY_ID_BYTES {
            return Err(invalid("must be 1-512 bytes"));
        }
        if raw.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
            return Err(invalid("must not contain whitespace or control characters"));
        }
        Ok(Self(raw))
    }

    /// String slice form.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Fallback `(kind, label)` used only when an edge references an entity not
    /// yet stored in the graph.
    pub(crate) fn fallback_kind_and_label(&self) -> (String, String) {
        if let Some((prefix, rest)) = self.0.split_once(':')
            && !rest.is_empty()
            && validate_slug(prefix).is_ok()
        {
            return (prefix.to_owned(), rest.to_owned());
        }
        ("unknown".to_owned(), self.0.clone())
    }
}

impl TryFrom<String> for EntityId {
    type Error = GraphError;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl TryFrom<&str> for EntityId {
    type Error = GraphError;

    fn try_from(value: &str) -> Result<Self> {
        Self::new(value)
    }
}

impl From<EntityId> for String {
    fn from(value: EntityId) -> Self {
        value.0
    }
}

impl fmt::Display for EntityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Open, validated relationship slug (for example `"hosted_on"`, `"issued_by"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Relation(String);

impl Relation {
    /// Validates `raw` as a relation slug (`[a-z][a-z0-9_.-]*`).
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::InvalidRelation`] when `raw` does not match the slug rule.
    pub fn new(raw: impl Into<String>) -> Result<Self> {
        let raw = raw.into();
        match validate_slug(&raw) {
            Ok(()) => Ok(Self(raw)),
            Err(reason) => Err(GraphError::InvalidRelation {
                relation: raw,
                reason,
            }),
        }
    }

    /// String slice form.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Relation {
    type Error = GraphError;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl TryFrom<&str> for Relation {
    type Error = GraphError;

    fn try_from(value: &str) -> Result<Self> {
        Self::new(value)
    }
}

impl From<Relation> for String {
    fn from(value: Relation) -> Self {
        value.0
    }
}

impl fmt::Display for Relation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Confidence level of an evidence record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    #[must_use]
    pub fn from_str_name(raw: &str) -> Option<Self> {
        match raw {
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            _ => None,
        }
    }
}

/// Edge traversal direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Outgoing,
    Incoming,
    Both,
}

/// Stored entity node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entity {
    pub id: EntityId,
    pub kind: EntityKind,
    pub label: String,
    pub properties: BTreeMap<String, String>,
    pub first_rev: u64,
    pub last_rev: u64,
}

/// Input payload to create or merge an entity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityInput {
    pub id: EntityId,
    pub kind: EntityKind,
    pub label: String,
    pub properties: BTreeMap<String, String>,
}

/// Stored generic provenance record supporting an edge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub id: String,
    pub source: String,
    pub analyzer: String,
    pub confidence: Confidence,
    pub detail: String,
    pub attributes: BTreeMap<String, String>,
    pub rev: u64,
}

/// Input provenance record attached to an edge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceInput {
    pub source: String,
    pub analyzer: String,
    pub confidence: Confidence,
    pub detail: String,
    pub attributes: BTreeMap<String, String>,
}

impl EvidenceInput {
    /// Deterministic SHA-256 fingerprint used to deduplicate identical evidence.
    #[must_use]
    pub fn fingerprint(&self, from: &EntityId, relation: &Relation, to: &EntityId) -> String {
        let mut buf = Vec::with_capacity(128);
        push_field(&mut buf, from.as_str().as_bytes());
        push_field(&mut buf, relation.as_str().as_bytes());
        push_field(&mut buf, to.as_str().as_bytes());
        push_field(&mut buf, self.source.as_bytes());
        push_field(&mut buf, self.analyzer.as_bytes());
        push_field(&mut buf, self.confidence.as_str().as_bytes());
        push_field(&mut buf, self.detail.as_bytes());
        buf.extend_from_slice(&(self.attributes.len() as u64).to_le_bytes());
        for (key, value) in &self.attributes {
            push_field(&mut buf, key.as_bytes());
            push_field(&mut buf, value.as_bytes());
        }

        let sum = digest(&SHA256, &buf);
        let mut hex = String::with_capacity(64);
        for byte in sum.as_ref() {
            let _ = write!(hex, "{byte:02x}");
        }
        hex
    }
}

fn push_field(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    buf.extend_from_slice(bytes);
}

/// Stored edge between two entities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edge {
    pub from: EntityId,
    pub relation: Relation,
    pub to: EntityId,
    pub properties: BTreeMap<String, String>,
    pub first_rev: u64,
    pub last_rev: u64,
    pub evidence: Vec<Evidence>,
}

/// Input payload to upsert an edge and attach provenance evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeInput {
    pub from: EntityId,
    pub relation: Relation,
    pub to: EntityId,
    pub properties: BTreeMap<String, String>,
    pub evidence: Vec<EvidenceInput>,
}

/// Atomic batch of entities and edges to upsert.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactBatch {
    pub entities: Vec<EntityInput>,
    pub edges: Vec<EdgeInput>,
}

/// Summary returned by [`crate::GraphStore::upsert_batch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertResult {
    pub revision: u64,
    pub entities_upserted: usize,
    pub edges_upserted: usize,
    pub evidence_added: usize,
}

/// Filter for [`crate::GraphStore::list_entities`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListFilter {
    pub kind: Option<EntityKind>,
    pub label_contains: Option<String>,
    pub property_key: Option<String>,
    pub property_value: Option<String>,
    pub limit: usize,
}

/// Parameters for [`crate::GraphStore::neighbors`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighborQuery {
    pub entity: EntityId,
    pub direction: Direction,
    pub relations: Vec<Relation>,
    pub include_evidence: bool,
    pub limit: usize,
}

/// One adjacent edge and peer node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbor {
    pub edge: Edge,
    pub peer: Entity,
    pub direction: Direction,
}

/// Parameters for [`crate::GraphStore::traverse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraverseQuery {
    pub start: EntityId,
    pub direction: Direction,
    pub relations: Vec<Relation>,
    pub max_depth: u32,
    pub max_nodes: usize,
}

/// Bounded connected subgraph returned by [`crate::GraphStore::traverse`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Subgraph {
    pub entities: Vec<Entity>,
    pub edges: Vec<Edge>,
}

/// One relational predicate used by [`EntityQuery`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactPredicate {
    pub direction: Direction,
    pub relation: Relation,
    pub peer_id: Option<EntityId>,
    pub peer_kind: Option<EntityKind>,
}

/// Multi-predicate intersection query over entities and their incident edges.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EntityQuery {
    pub kind: Option<EntityKind>,
    pub predicates: Vec<FactPredicate>,
    pub limit: usize,
}

/// Aggregate counts across the knowledge graph.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GraphStats {
    pub revision: u64,
    pub entities_by_kind: BTreeMap<String, u64>,
    pub edges_by_relation: BTreeMap<String, u64>,
    pub evidence_count: u64,
}
