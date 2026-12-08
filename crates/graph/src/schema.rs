//! SQLite schema initialization and version checks.

use rusqlite::{Connection, OptionalExtension};

use crate::error::{GraphError, Result};

/// Current SQLite schema version.
pub const SCHEMA_VERSION: u32 = 1;

const DDL: &str = "
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS entities (
    id         TEXT PRIMARY KEY,
    kind       TEXT NOT NULL,
    label      TEXT NOT NULL,
    properties TEXT NOT NULL,
    first_rev  INTEGER NOT NULL,
    last_rev   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS edges (
    from_id    TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    relation   TEXT NOT NULL,
    to_id      TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    properties TEXT NOT NULL,
    first_rev  INTEGER NOT NULL,
    last_rev   INTEGER NOT NULL,
    PRIMARY KEY (from_id, relation, to_id)
);

CREATE TABLE IF NOT EXISTS evidence (
    id          TEXT PRIMARY KEY,
    from_id     TEXT NOT NULL,
    relation    TEXT NOT NULL,
    to_id       TEXT NOT NULL,
    source      TEXT NOT NULL,
    analyzer    TEXT NOT NULL,
    confidence  TEXT NOT NULL,
    detail      TEXT NOT NULL,
    attributes  TEXT NOT NULL,
    rev         INTEGER NOT NULL,
    FOREIGN KEY (from_id, relation, to_id)
        REFERENCES edges(from_id, relation, to_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_entities_kind ON entities(kind);
CREATE INDEX IF NOT EXISTS idx_edges_to_rel ON edges(to_id, relation);
CREATE INDEX IF NOT EXISTS idx_edges_rel_to ON edges(relation, to_id);
CREATE INDEX IF NOT EXISTS idx_evidence_edge ON evidence(from_id, relation, to_id);
CREATE INDEX IF NOT EXISTS idx_evidence_source ON evidence(source);
";

/// Initializes pragmas, tables, indexes, and schema metadata.
pub(crate) fn init_schema(conn: &Connection, file_backed: bool) -> Result<()> {
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    if file_backed {
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")?;
    }
    conn.execute_batch(DDL)?;

    let existing: Option<String> = conn
        .query_row("SELECT value FROM meta WHERE key = 'schema'", [], |row| {
            row.get(0)
        })
        .optional()?;

    match existing {
        Some(raw) => {
            let version: u32 = raw.parse().map_err(|_| GraphError::UnsupportedSchema(0))?;
            if version != SCHEMA_VERSION {
                return Err(GraphError::UnsupportedSchema(version));
            }
        }
        None => {
            conn.execute(
                "INSERT INTO meta (key, value) VALUES ('schema', ?1), ('revision', '0')",
                [SCHEMA_VERSION.to_string()],
            )?;
        }
    }
    Ok(())
}
