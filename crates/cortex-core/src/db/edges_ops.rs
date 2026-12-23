//! Graph `edges`, `pending_compaction_ops`, `transcript_watermarks`, and `outbox_queue`
//! operations on `cortex.sqlite`.

#![forbid(unsafe_code)]

use crate::schema::{EdgeRecord, EdgeRelation, NewEdge, Sensitivity, StageStatus};
use rusqlite::{Connection, OptionalExtension, params};

const EDGE_SELECT_BY_ID_SQL: &str = "\
    SELECT edge_id, namespace, src_uid, dst_uid, relation, weight, stage_status,
           rev_seq, wal_seq, valid_from, valid_until, change_reason, updated_at
    FROM edges
    WHERE edge_id = ?1";

const EDGE_SELECT_SINCE_WAL_SQL: &str = "\
    SELECT edge_id, namespace, src_uid, dst_uid, relation, weight, stage_status,
           rev_seq, wal_seq, valid_from, valid_until, change_reason, updated_at
    FROM edges
    WHERE wal_seq > ?1
    ORDER BY wal_seq ASC";

const EDGE_SELECT_ACTIVE_SQL: &str = "\
    SELECT edge_id, namespace, src_uid, dst_uid, relation, weight, stage_status,
           rev_seq, wal_seq, valid_from, valid_until, change_reason, updated_at
    FROM edges
    WHERE stage_status = 'ACTIVE'
    ORDER BY wal_seq ASC";

pub(crate) fn map_edge_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<EdgeRecord> {
    let rel_raw: String = row.get(4)?;
    let stage_raw: String = row.get(6)?;
    let parse_err = |msg: String| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, msg)),
        )
    };
    Ok(EdgeRecord {
        edge_id: row.get(0)?,
        namespace: row.get(1)?,
        src_uid: row.get(2)?,
        dst_uid: row.get(3)?,
        relation: rel_raw.parse::<EdgeRelation>().map_err(parse_err)?,
        weight: row.get(5)?,
        stage_status: stage_raw.parse::<StageStatus>().map_err(parse_err)?,
        rev_seq: row.get(7)?,
        wal_seq: row.get(8)?,
        valid_from: row.get(9)?,
        valid_until: row.get(10)?,
        change_reason: row.get(11)?,
        updated_at: row.get(12)?,
    })
}

pub fn insert_edge_for_namespace(
    conn: &Connection,
    namespace: &str,
    edge: &NewEdge,
) -> rusqlite::Result<EdgeRecord> {
    conn.execute(
        "INSERT INTO edges (
            edge_id, namespace, src_uid, dst_uid, relation, weight, stage_status, valid_from, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            edge.edge_id,
            namespace,
            edge.src_uid,
            edge.dst_uid,
            edge.relation.as_str(),
            edge.weight,
            edge.stage_status.as_str(),
            edge.valid_from,
            edge.updated_at,
        ],
    )?;
    get_edge_by_id(conn, &edge.edge_id)?.ok_or(rusqlite::Error::QueryReturnedNoRows)
}

pub fn insert_edge(conn: &Connection, edge: &NewEdge) -> rusqlite::Result<EdgeRecord> {
    insert_edge_for_namespace(conn, "", edge)
}

pub fn get_edge_by_id(conn: &Connection, edge_id: &str) -> rusqlite::Result<Option<EdgeRecord>> {
    conn.query_row(EDGE_SELECT_BY_ID_SQL, params![edge_id], map_edge_row)
        .optional()
}

pub fn list_edges_since_wal_seq(
    conn: &Connection,
    after_wal_seq: u64,
) -> rusqlite::Result<Vec<EdgeRecord>> {
    let mut stmt = conn.prepare(EDGE_SELECT_SINCE_WAL_SQL)?;
    let rows = stmt.query_map(params![after_wal_seq as i64], map_edge_row)?;
    rows.collect()
}

pub fn list_active_edges(conn: &Connection) -> rusqlite::Result<Vec<EdgeRecord>> {
    let mut stmt = conn.prepare(EDGE_SELECT_ACTIVE_SQL)?;
    let rows = stmt.query_map([], map_edge_row)?;
    rows.collect()
}

/// Append a compaction journal entry to SQLite `pending_compaction_ops`.
pub fn log_pending_compaction_op(
    conn: &Connection,
    snapshot_epoch: u64,
    op_kind: &str,
    rowid_id: i64,
    node_uid: &str,
    wal_seq: u64,
    created_at: &str,
) -> rusqlite::Result<i64> {
    conn.execute(
        "INSERT INTO pending_compaction_ops (
            snapshot_epoch, op_kind, rowid_id, node_uid, wal_seq, created_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            snapshot_epoch as i64,
            op_kind,
            rowid_id,
            node_uid,
            wal_seq as i64,
            created_at
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn clear_pending_compaction_ops(
    conn: &Connection,
    up_to_op_seq: i64,
) -> rusqlite::Result<usize> {
    conn.execute(
        "DELETE FROM pending_compaction_ops WHERE op_seq <= ?1",
        params![up_to_op_seq],
    )
}

/// Upsert `transcript_watermarks` (`byte_offset >= 0` enforced by SQLite `CHECK`).
pub fn upsert_transcript_watermark(
    conn: &Connection,
    conversation_id: &str,
    namespace: &str,
    transcript_path: &str,
    byte_offset: i64,
    updated_at: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO transcript_watermarks (
            conversation_id, namespace, transcript_path, byte_offset, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5)
        ON CONFLICT(conversation_id, namespace) DO UPDATE SET
            transcript_path = excluded.transcript_path,
            byte_offset = excluded.byte_offset,
            updated_at = excluded.updated_at",
        params![
            conversation_id,
            namespace,
            transcript_path,
            byte_offset,
            updated_at
        ],
    )?;
    Ok(())
}

pub fn get_transcript_watermark(
    conn: &Connection,
    conversation_id: &str,
    namespace: &str,
) -> rusqlite::Result<Option<i64>> {
    conn.query_row(
        "SELECT byte_offset FROM transcript_watermarks WHERE conversation_id = ?1 AND namespace = ?2",
        params![conversation_id, namespace],
        |r| r.get(0),
    )
    .optional()
}

/// Fetch `(transcript_path, byte_offset)` for `(conversation_id, namespace)` so callers can reset
/// the byte offset cleanly if the canonical transcript path changed.
pub fn get_transcript_watermark_with_path(
    conn: &Connection,
    conversation_id: &str,
    namespace: &str,
) -> rusqlite::Result<Option<(String, i64)>> {
    conn.query_row(
        "SELECT transcript_path, byte_offset FROM transcript_watermarks WHERE conversation_id = ?1 AND namespace = ?2",
        params![conversation_id, namespace],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
}

/// Enqueue an `outbox_queue` item with sensitivity inheritance (`MAX(event_sens, matched_nodes_sens)`).
#[allow(clippy::too_many_arguments)]
pub fn enqueue_outbox_with_inherited_sensitivity(
    conn: &Connection,
    outbox_id: &str,
    namespace: &str,
    event_type: &str,
    payload_json: &str,
    event_sensitivity: Sensitivity,
    matched_sensitivities: &[Sensitivity],
    origin_trace_id: Option<&str>,
    now: &str,
) -> rusqlite::Result<Sensitivity> {
    let base_sensitivity = if origin_trace_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some()
    {
        Sensitivity::LocalOnly
    } else {
        event_sensitivity
    };
    let inherited = matched_sensitivities
        .iter()
        .copied()
        .fold(base_sensitivity, Sensitivity::inherit_max);
    conn.execute(
        "INSERT INTO outbox_queue (
            outbox_id, namespace, event_type, payload_json, sensitivity,
            origin_trace_id, status, attempts, created_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'PENDING', 0, ?7, ?7)",
        params![
            outbox_id,
            namespace,
            event_type,
            payload_json,
            inherited.as_str(),
            origin_trace_id,
            now
        ],
    )?;
    Ok(inherited)
}
