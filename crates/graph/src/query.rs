//! Read, neighborhood, bounded traversal, and relational intersection queries.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;

use rusqlite::types::Value as SqlValue;
use rusqlite::{Connection, params_from_iter};

use crate::error::Result;
use crate::model::{
    Direction, Edge, Entity, EntityId, EntityKind, EntityQuery, FactPredicate, ListFilter,
    Neighbor, NeighborQuery, Relation, Subgraph, TraverseQuery,
};
use crate::store::{GraphStore, get_entity_in, load_edge_evidence, row_to_entity, to_sql_u64};

const DEFAULT_LIMIT: usize = 100;
const MAX_LIMIT: usize = 10_000;
const MAX_DEPTH: u32 = 6;

impl GraphStore {
    /// Lists entities matching optional kind, label, and property filters.
    ///
    /// # Errors
    ///
    /// Returns [`crate::GraphError::Sqlite`] or [`crate::GraphError::Poisoned`].
    pub fn list_entities(&self, filter: &ListFilter) -> Result<Vec<Entity>> {
        let conn = self.lock()?;
        let mut sql = String::from(
            "SELECT id, kind, label, properties, first_rev, last_rev FROM entities WHERE 1=1",
        );
        let mut values: Vec<SqlValue> = Vec::new();

        if let Some(kind) = &filter.kind {
            push_param(
                &mut sql,
                &mut values,
                " AND kind = ",
                kind.as_str().to_owned(),
            );
        }
        if let Some(needle) = &filter.label_contains
            && !needle.is_empty()
        {
            sql.push_str(" AND INSTR(LOWER(label), LOWER(?");
            values.push(SqlValue::Text(needle.clone()));
            let _ = write!(sql, "{})) > 0", values.len());
        }
        if let Some(key) = &filter.property_key {
            values.push(SqlValue::Text(key.clone()));
            let key_idx = values.len();
            if let Some(val) = &filter.property_value {
                values.push(SqlValue::Text(val.clone()));
                let val_idx = values.len();
                let _ = write!(
                    sql,
                    " AND EXISTS (SELECT 1 FROM json_each(entities.properties) WHERE key = ?{key_idx} AND value = ?{val_idx})"
                );
            } else {
                let _ = write!(
                    sql,
                    " AND EXISTS (SELECT 1 FROM json_each(entities.properties) WHERE key = ?{key_idx})"
                );
            }
        }

        let limit = clamp_limit(filter.limit);
        values.push(SqlValue::Integer(to_sql_u64(limit as u64)?));
        let _ = write!(sql, " ORDER BY id ASC LIMIT ?{}", values.len());

        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(values), row_to_entity)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    /// Returns direct edges and adjacent peer entities for `query.entity`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::GraphError::NotFound`] if `query.entity` does not exist,
    /// or [`crate::GraphError::Sqlite`].
    pub fn neighbors(&self, query: &NeighborQuery) -> Result<Vec<Neighbor>> {
        let conn = self.lock()?;
        let _root = get_entity_in(&conn, &query.entity)?;
        neighbors_in(&conn, query)
    }

    /// Performs a bounded breadth-first traversal starting from `query.start`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::GraphError::NotFound`] if `query.start` does not exist,
    /// or [`crate::GraphError::Sqlite`].
    pub fn traverse(&self, query: &TraverseQuery) -> Result<Subgraph> {
        let conn = self.lock()?;
        let start = get_entity_in(&conn, &query.start)?;
        let max_depth = query.max_depth.clamp(1, MAX_DEPTH);
        let max_nodes = clamp_limit(query.max_nodes);

        let mut entities = BTreeMap::new();
        entities.insert(start.id.clone(), start.clone());
        let mut edges: BTreeMap<(EntityId, Relation, EntityId), Edge> = BTreeMap::new();
        let mut visited = BTreeSet::new();
        visited.insert(start.id.clone());
        let mut queue = VecDeque::new();
        queue.push_back((start.id, 0u32));

        while let Some((node_id, depth)) = queue.pop_front() {
            if depth >= max_depth {
                continue;
            }
            let step = neighbors_in(
                &conn,
                &NeighborQuery {
                    entity: node_id,
                    direction: query.direction,
                    relations: query.relations.clone(),
                    include_evidence: false,
                    limit: MAX_LIMIT,
                },
            )?;
            for item in step {
                let key = (
                    item.edge.from.clone(),
                    item.edge.relation.clone(),
                    item.edge.to.clone(),
                );
                if !entities.contains_key(&item.peer.id) {
                    if entities.len() >= max_nodes {
                        continue;
                    }
                    entities.insert(item.peer.id.clone(), item.peer.clone());
                }
                edges.entry(key).or_insert(item.edge);
                if visited.insert(item.peer.id.clone()) {
                    queue.push_back((item.peer.id, depth + 1));
                }
            }
        }

        Ok(Subgraph {
            entities: entities.into_values().collect(),
            edges: edges.into_values().collect(),
        })
    }

    /// Finds entities matching an optional kind and all relational predicates.
    ///
    /// # Errors
    ///
    /// Returns [`crate::GraphError::Sqlite`] or [`crate::GraphError::Poisoned`].
    pub fn query_entities(&self, query: &EntityQuery) -> Result<Vec<Entity>> {
        let conn = self.lock()?;
        let mut sql = String::from(
            "SELECT e.id, e.kind, e.label, e.properties, e.first_rev, e.last_rev FROM entities e WHERE 1=1",
        );
        let mut values: Vec<SqlValue> = Vec::new();

        if let Some(kind) = &query.kind {
            push_param(
                &mut sql,
                &mut values,
                " AND e.kind = ",
                kind.as_str().to_owned(),
            );
        }
        for pred in &query.predicates {
            append_predicate(&mut sql, &mut values, pred);
        }

        let limit = clamp_limit(query.limit);
        values.push(SqlValue::Integer(to_sql_u64(limit as u64)?));
        let _ = write!(sql, " ORDER BY e.id ASC LIMIT ?{}", values.len());

        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(values), row_to_entity)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }
}

fn neighbors_in(conn: &Connection, query: &NeighborQuery) -> Result<Vec<Neighbor>> {
    let mut out = Vec::new();
    let limit = clamp_limit(query.limit);

    if matches!(query.direction, Direction::Outgoing | Direction::Both) {
        collect_side(conn, query, Direction::Outgoing, limit, &mut out)?;
    }
    if matches!(query.direction, Direction::Incoming | Direction::Both) && out.len() < limit {
        collect_side(
            conn,
            query,
            Direction::Incoming,
            limit - out.len(),
            &mut out,
        )?;
    }
    Ok(out)
}

fn collect_side(
    conn: &Connection,
    query: &NeighborQuery,
    side: Direction,
    limit: usize,
    out: &mut Vec<Neighbor>,
) -> Result<()> {
    let (join_col, filter_col) = match side {
        Direction::Outgoing => ("to_id", "from_id"),
        Direction::Incoming => ("from_id", "to_id"),
        Direction::Both => return Ok(()),
    };

    let mut sql = format!(
        "SELECT ed.from_id, ed.relation, ed.to_id, ed.properties, ed.first_rev, ed.last_rev,
                p.id, p.kind, p.label, p.properties, p.first_rev, p.last_rev
         FROM edges ed
         JOIN entities p ON p.id = ed.{join_col}
         WHERE ed.{filter_col} = ?1"
    );
    let mut values: Vec<SqlValue> = vec![SqlValue::Text(query.entity.as_str().to_owned())];

    if !query.relations.is_empty() {
        sql.push_str(" AND ed.relation IN (");
        for (idx, rel) in query.relations.iter().enumerate() {
            if idx > 0 {
                sql.push_str(", ");
            }
            values.push(SqlValue::Text(rel.as_str().to_owned()));
            let _ = write!(sql, "?{}", values.len());
        }
        sql.push(')');
    }

    values.push(SqlValue::Integer(to_sql_u64(limit as u64)?));
    let _ = write!(
        sql,
        " ORDER BY ed.relation ASC, p.id ASC LIMIT ?{}",
        values.len()
    );

    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(params_from_iter(values))?;
    while let Some(row) = rows.next()? {
        let mut edge = row_to_edge(row)?;
        let peer = row_to_entity_offset(row, 6)?;
        if query.include_evidence {
            edge.evidence = load_edge_evidence(conn, &edge.from, &edge.relation, &edge.to)?;
        }
        out.push(Neighbor {
            edge,
            peer,
            direction: side,
        });
    }
    Ok(())
}

fn row_to_edge(row: &rusqlite::Row<'_>) -> Result<Edge> {
    let from_raw: String = row.get(0)?;
    let rel_raw: String = row.get(1)?;
    let to_raw: String = row.get(2)?;
    let props_raw: String = row.get(3)?;
    let first_rev: i64 = row.get(4)?;
    let last_rev: i64 = row.get(5)?;

    Ok(Edge {
        from: EntityId::new(from_raw)?,
        relation: Relation::new(rel_raw)?,
        to: EntityId::new(to_raw)?,
        properties: serde_json::from_str(&props_raw)?,
        first_rev: u64::try_from(first_rev).unwrap_or(0),
        last_rev: u64::try_from(last_rev).unwrap_or(0),
        evidence: Vec::new(),
    })
}

fn row_to_entity_offset(row: &rusqlite::Row<'_>, offset: usize) -> Result<Entity> {
    let raw_id: String = row.get(offset)?;
    let raw_kind: String = row.get(offset + 1)?;
    let label: String = row.get(offset + 2)?;
    let raw_props: String = row.get(offset + 3)?;
    let first_rev: i64 = row.get(offset + 4)?;
    let last_rev: i64 = row.get(offset + 5)?;

    Ok(Entity {
        id: EntityId::new(raw_id)?,
        kind: EntityKind::new(raw_kind)?,
        label,
        properties: serde_json::from_str(&raw_props)?,
        first_rev: u64::try_from(first_rev).unwrap_or(0),
        last_rev: u64::try_from(last_rev).unwrap_or(0),
    })
}

fn append_predicate(sql: &mut String, values: &mut Vec<SqlValue>, pred: &FactPredicate) {
    let (join_cond, edge_filter) = match pred.direction {
        Direction::Outgoing => ("p.id = ed.to_id", "ed.from_id = e.id"),
        Direction::Incoming => ("p.id = ed.from_id", "ed.to_id = e.id"),
        Direction::Both => (
            "p.id = CASE WHEN ed.from_id = e.id THEN ed.to_id ELSE ed.from_id END",
            "(ed.from_id = e.id OR ed.to_id = e.id)",
        ),
    };
    values.push(SqlValue::Text(pred.relation.as_str().to_owned()));
    let rel_idx = values.len();
    let _ = write!(
        sql,
        " AND EXISTS (SELECT 1 FROM edges ed JOIN entities p ON {join_cond} WHERE {edge_filter} AND ed.relation = ?{rel_idx}"
    );
    if let Some(peer_id) = &pred.peer_id {
        push_param(sql, values, " AND p.id = ", peer_id.as_str().to_owned());
    }
    if let Some(peer_kind) = &pred.peer_kind {
        push_param(sql, values, " AND p.kind = ", peer_kind.as_str().to_owned());
    }
    sql.push(')');
}

fn push_param(sql: &mut String, values: &mut Vec<SqlValue>, prefix: &str, text: String) {
    values.push(SqlValue::Text(text));
    let _ = write!(sql, "{prefix}?{}", values.len());
}

fn clamp_limit(limit: usize) -> usize {
    if limit == 0 {
        DEFAULT_LIMIT
    } else {
        limit.min(MAX_LIMIT)
    }
}
