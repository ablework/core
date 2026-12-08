//! Transactional SQLite storage and mutation operations for [`GraphStore`].

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use rusqlite::{Connection, OptionalExtension, Transaction, params};

use crate::error::{GraphError, Result};
use crate::model::{
    Confidence, EdgeInput, Entity, EntityId, EntityInput, EntityKind, Evidence, EvidenceInput,
    FactBatch, GraphStats, Relation, UpsertResult,
};
use crate::schema::init_schema;

/// Thread-safe handle to a SQLite-backed knowledge graph.
#[derive(Debug, Clone)]
pub struct GraphStore {
    conn: Arc<Mutex<Connection>>,
}

impl GraphStore {
    /// Opens (creating if needed) a SQLite knowledge graph at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::Io`] if parent directories cannot be created,
    /// [`GraphError::Sqlite`] if SQLite fails to open, or
    /// [`GraphError::UnsupportedSchema`] for incompatible existing databases.
    #[tracing::instrument(skip_all, fields(path = %path.as_ref().display()))]
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|source| GraphError::io(parent.display().to_string(), source))?;
        }
        let conn = Connection::open(path)?;
        init_schema(&conn, true)?;
        tracing::debug!("opened disk graph store");
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Creates an ephemeral in-memory knowledge graph.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::Sqlite`] if SQLite fails to initialize.
    pub fn in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        init_schema(&conn, false)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub(crate) fn lock(&self) -> Result<MutexGuard<'_, Connection>> {
        self.conn.lock().map_err(|_| GraphError::Poisoned)
    }

    /// Atomically upserts entities, edges, and deduplicated provenance evidence.
    ///
    /// Missing edge endpoints are automatically created with fallback kinds and
    /// labels so batches remain order-independent.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::Sqlite`], [`GraphError::Json`], or
    /// [`GraphError::Poisoned`].
    #[tracing::instrument(skip_all, fields(entities = batch.entities.len(), edges = batch.edges.len()))]
    pub fn upsert_batch(&self, batch: &FactBatch) -> Result<UpsertResult> {
        let mut conn = self.lock()?;
        if batch.entities.is_empty() && batch.edges.is_empty() {
            let revision = read_revision(&conn)?;
            return Ok(UpsertResult {
                revision,
                entities_upserted: 0,
                edges_upserted: 0,
                evidence_added: 0,
            });
        }

        let tx = conn.transaction()?;
        let next_rev = read_revision(&tx)? + 1;
        let next_rev_sql = to_sql_u64(next_rev)?;

        for entity in &batch.entities {
            upsert_entity(&tx, entity, next_rev_sql)?;
        }

        let mut evidence_added = 0usize;
        for edge in &batch.edges {
            ensure_entity(&tx, &edge.from, next_rev_sql)?;
            ensure_entity(&tx, &edge.to, next_rev_sql)?;
            upsert_edge(&tx, edge, next_rev_sql)?;
            for ev in &edge.evidence {
                if insert_evidence(&tx, edge, ev, next_rev_sql)? {
                    evidence_added += 1;
                }
            }
        }

        tx.execute(
            "UPDATE meta SET value = ?1 WHERE key = 'revision'",
            [next_rev.to_string()],
        )?;
        tx.commit()?;

        let result = UpsertResult {
            revision: next_rev,
            entities_upserted: batch.entities.len(),
            edges_upserted: batch.edges.len(),
            evidence_added,
        };
        tracing::info!(
            revision = result.revision,
            entities = result.entities_upserted,
            edges = result.edges_upserted,
            evidence = result.evidence_added,
            "upserted graph batch"
        );
        Ok(result)
    }

    /// Looks up one entity by id.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::NotFound`] when missing, or [`GraphError::Sqlite`].
    pub fn get_entity(&self, id: &EntityId) -> Result<Entity> {
        let conn = self.lock()?;
        get_entity_in(&conn, id)
    }

    /// Deletes an entity and cascades all incident edges and evidence.
    /// Returns `true` if the entity existed.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::Sqlite`] or [`GraphError::Poisoned`].
    pub fn delete_entity(&self, id: &EntityId) -> Result<bool> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let deleted = tx.execute("DELETE FROM entities WHERE id = ?1", [id.as_str()])?;
        if deleted > 0 {
            let next_rev = read_revision(&tx)? + 1;
            tx.execute(
                "UPDATE meta SET value = ?1 WHERE key = 'revision'",
                [next_rev.to_string()],
            )?;
        }
        tx.commit()?;
        Ok(deleted > 0)
    }

    /// Returns aggregate entity, edge, and evidence counts.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::Sqlite`] or [`GraphError::Poisoned`].
    pub fn stats(&self) -> Result<GraphStats> {
        let conn = self.lock()?;
        let revision = read_revision(&conn)?;
        let entities_by_kind =
            count_grouped(&conn, "SELECT kind, COUNT(*) FROM entities GROUP BY kind")?;
        let edges_by_relation = count_grouped(
            &conn,
            "SELECT relation, COUNT(*) FROM edges GROUP BY relation",
        )?;
        let evidence_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM evidence", [], |row| row.get(0))?;
        Ok(GraphStats {
            revision,
            entities_by_kind,
            edges_by_relation,
            evidence_count: from_sql_u64(evidence_count)?,
        })
    }
}

pub(crate) fn get_entity_in(conn: &Connection, id: &EntityId) -> Result<Entity> {
    conn.query_row(
        "SELECT id, kind, label, properties, first_rev, last_rev FROM entities WHERE id = ?1",
        [id.as_str()],
        row_to_entity,
    )
    .optional()?
    .ok_or_else(|| GraphError::NotFound(id.to_string()))
}

pub(crate) fn row_to_entity(row: &rusqlite::Row<'_>) -> rusqlite::Result<Entity> {
    let raw_id: String = row.get(0)?;
    let raw_kind: String = row.get(1)?;
    let label: String = row.get(2)?;
    let raw_props: String = row.get(3)?;
    let first_rev: i64 = row.get(4)?;
    let last_rev: i64 = row.get(5)?;

    let id = EntityId::new(raw_id).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(err))
    })?;
    let kind = EntityKind::new(raw_kind).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, Box::new(err))
    })?;
    let properties: BTreeMap<String, String> = serde_json::from_str(&raw_props).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, Box::new(err))
    })?;

    Ok(Entity {
        id,
        kind,
        label,
        properties,
        first_rev: u64::try_from(first_rev).unwrap_or(0),
        last_rev: u64::try_from(last_rev).unwrap_or(0),
    })
}

pub(crate) fn load_edge_evidence(
    conn: &Connection,
    from: &EntityId,
    relation: &Relation,
    to: &EntityId,
) -> Result<Vec<Evidence>> {
    let mut stmt = conn.prepare(
        "SELECT id, source, analyzer, confidence, detail, attributes, rev
         FROM evidence
         WHERE from_id = ?1 AND relation = ?2 AND to_id = ?3
         ORDER BY id ASC",
    )?;
    let rows = stmt.query_map(
        params![from.as_str(), relation.as_str(), to.as_str()],
        row_to_evidence,
    )?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn row_to_evidence(row: &rusqlite::Row<'_>) -> rusqlite::Result<Evidence> {
    let raw_conf: String = row.get(3)?;
    let confidence = Confidence::from_str_name(&raw_conf).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Text,
            Box::new(GraphError::InvalidQuery(format!(
                "unknown confidence {raw_conf}"
            ))),
        )
    })?;
    let raw_attrs: String = row.get(5)?;
    let attributes: BTreeMap<String, String> = serde_json::from_str(&raw_attrs).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(5, rusqlite::types::Type::Text, Box::new(err))
    })?;
    let rev: i64 = row.get(6)?;

    Ok(Evidence {
        id: row.get(0)?,
        source: row.get(1)?,
        analyzer: row.get(2)?,
        confidence,
        detail: row.get(4)?,
        attributes,
        rev: u64::try_from(rev).unwrap_or(0),
    })
}

fn read_revision(conn: &Connection) -> Result<u64> {
    let raw: String =
        conn.query_row("SELECT value FROM meta WHERE key = 'revision'", [], |row| {
            row.get(0)
        })?;
    raw.parse::<u64>()
        .map_err(|_| GraphError::InvalidQuery(format!("corrupt revision {raw:?}")))
}

fn count_grouped(conn: &Connection, sql: &str) -> Result<BTreeMap<String, u64>> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map([], |row| {
        let key: String = row.get(0)?;
        let count: i64 = row.get(1)?;
        Ok((key, count))
    })?;
    let mut map = BTreeMap::new();
    for row in rows {
        let (key, count) = row?;
        map.insert(key, from_sql_u64(count)?);
    }
    Ok(map)
}

fn upsert_entity(tx: &Transaction<'_>, entity: &EntityInput, rev: i64) -> Result<()> {
    let existing: Option<(String, String)> = tx
        .query_row(
            "SELECT label, properties FROM entities WHERE id = ?1",
            [entity.id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;

    let (label, merged_props) = if let Some((old_label, old_props_json)) = existing {
        let mut props: BTreeMap<String, String> = serde_json::from_str(&old_props_json)?;
        for (k, v) in &entity.properties {
            props.insert(k.clone(), v.clone());
        }
        let label = if entity.label.is_empty() {
            old_label
        } else {
            entity.label.clone()
        };
        (label, props)
    } else {
        let label = if entity.label.is_empty() {
            entity.id.as_str().to_owned()
        } else {
            entity.label.clone()
        };
        (label, entity.properties.clone())
    };

    let props_json = serde_json::to_string(&merged_props)?;
    tx.execute(
        "INSERT INTO entities (id, kind, label, properties, first_rev, last_rev)
         VALUES (?1, ?2, ?3, ?4, ?5, ?5)
         ON CONFLICT(id) DO UPDATE SET
           kind = excluded.kind,
           label = excluded.label,
           properties = excluded.properties,
           last_rev = excluded.last_rev",
        params![
            entity.id.as_str(),
            entity.kind.as_str(),
            label,
            props_json,
            rev
        ],
    )?;
    Ok(())
}

fn ensure_entity(tx: &Transaction<'_>, id: &EntityId, rev: i64) -> Result<()> {
    let (kind, label) = id.fallback_kind_and_label();
    tx.execute(
        "INSERT OR IGNORE INTO entities (id, kind, label, properties, first_rev, last_rev)
         VALUES (?1, ?2, ?3, '{}', ?4, ?4)",
        params![id.as_str(), kind, label, rev],
    )?;
    Ok(())
}

fn upsert_edge(tx: &Transaction<'_>, edge: &EdgeInput, rev: i64) -> Result<()> {
    let existing: Option<String> = tx
        .query_row(
            "SELECT properties FROM edges WHERE from_id = ?1 AND relation = ?2 AND to_id = ?3",
            params![edge.from.as_str(), edge.relation.as_str(), edge.to.as_str()],
            |row| row.get(0),
        )
        .optional()?;

    let merged_props = match existing {
        Some(old_json) => {
            let mut props: BTreeMap<String, String> = serde_json::from_str(&old_json)?;
            for (k, v) in &edge.properties {
                props.insert(k.clone(), v.clone());
            }
            props
        }
        None => edge.properties.clone(),
    };
    let props_json = serde_json::to_string(&merged_props)?;
    tx.execute(
        "INSERT INTO edges (from_id, relation, to_id, properties, first_rev, last_rev)
         VALUES (?1, ?2, ?3, ?4, ?5, ?5)
         ON CONFLICT(from_id, relation, to_id) DO UPDATE SET
           properties = excluded.properties,
           last_rev = excluded.last_rev",
        params![
            edge.from.as_str(),
            edge.relation.as_str(),
            edge.to.as_str(),
            props_json,
            rev
        ],
    )?;
    Ok(())
}

fn insert_evidence(
    tx: &Transaction<'_>,
    edge: &EdgeInput,
    ev: &EvidenceInput,
    rev: i64,
) -> Result<bool> {
    let id = ev.fingerprint(&edge.from, &edge.relation, &edge.to);
    let attrs_json = serde_json::to_string(&ev.attributes)?;

    let rows = tx.execute(
        "INSERT OR IGNORE INTO evidence (
            id, from_id, relation, to_id, source, analyzer, confidence, detail, attributes, rev
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            id,
            edge.from.as_str(),
            edge.relation.as_str(),
            edge.to.as_str(),
            ev.source,
            ev.analyzer,
            ev.confidence.as_str(),
            ev.detail,
            attrs_json,
            rev,
        ],
    )?;
    Ok(rows > 0)
}

pub(crate) fn to_sql_u64(val: u64) -> Result<i64> {
    i64::try_from(val).map_err(|_| GraphError::InvalidQuery(format!("integer {val} exceeds i64")))
}

pub(crate) fn from_sql_u64(val: i64) -> Result<u64> {
    u64::try_from(val).map_err(|_| GraphError::InvalidQuery(format!("negative integer {val}")))
}
