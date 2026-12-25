//! Parameterized static-SQL CRUD and WAL-delta query layer for Schema v6 tables
//! (`adr_amendments`, `adr_amendment_revisions`, `adr_epistemic_meta`, `ADR-20261222-BD73E9`).

#![forbid(unsafe_code)]

use crate::db::migrations::{msg_err_to_sqlite, sqlite_table_exists};
use crate::schema::StageStatus;
use crate::schema_v6::{AdrAmendmentOrigin, AdrAmendmentRecord, AdrEpistemicMetaRecord};
use crate::util::next_monotonic_iso;
use rusqlite::{Connection, OptionalExtension, Row, params};
use std::str::FromStr;

fn row_to_amendment(r: &Row<'_>) -> rusqlite::Result<AdrAmendmentRecord> {
    let origin_s: String = r.get(3)?;
    let stage_s: String = r.get(4)?;
    let origin = AdrAmendmentOrigin::from_str(&origin_s).map_err(msg_err_to_sqlite)?;
    let stage_status = StageStatus::from_str(&stage_s).map_err(msg_err_to_sqlite)?;
    Ok(AdrAmendmentRecord {
        namespace: r.get(0)?,
        src_uid: r.get(1)?,
        dst_uid: r.get(2)?,
        origin,
        stage_status,
        rev_seq: r.get(5)?,
        wal_seq: r.get(6)?,
        valid_from: r.get(7)?,
        valid_until: r.get(8)?,
        change_reason: r.get(9)?,
        updated_at: r.get(10)?,
    })
}

fn parse_json_str_vec(raw: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(raw).unwrap_or_default()
}

fn row_to_epistemic_meta(r: &Row<'_>) -> rusqlite::Result<AdrEpistemicMetaRecord> {
    let assumptions_json: String = r.get(2)?;
    let revisit_if_json: String = r.get(3)?;
    let exclude_globs_json: String = r.get(4)?;
    let verified_by_json: String = r.get(5)?;
    Ok(AdrEpistemicMetaRecord {
        namespace: r.get(0)?,
        uid: r.get(1)?,
        assumptions: parse_json_str_vec(&assumptions_json),
        revisit_if: parse_json_str_vec(&revisit_if_json),
        exclude_path_globs: parse_json_str_vec(&exclude_globs_json),
        verified_by: parse_json_str_vec(&verified_by_json),
        last_reviewed_at: r.get(6)?,
        contest_status: r.get(7)?,
        contest_reason: r.get(8)?,
        revocation_kind: r.get(9)?,
        wal_seq: r.get(10)?,
        updated_at: r.get(11)?,
    })
}

/// Fetch a single `adr_amendments` row by `(namespace, src_uid, dst_uid)`.
pub fn get_adr_amendment(
    conn: &Connection,
    namespace: &str,
    src_uid: &str,
    dst_uid: &str,
) -> rusqlite::Result<Option<AdrAmendmentRecord>> {
    if !sqlite_table_exists(conn, "adr_amendments")? {
        return Ok(None);
    }
    conn.query_row(
        "SELECT namespace, src_uid, dst_uid, origin, stage_status, rev_seq, wal_seq,
                valid_from, valid_until, change_reason, updated_at
         FROM adr_amendments
         WHERE namespace = ?1 AND src_uid = ?2 AND dst_uid = ?3",
        params![namespace, src_uid, dst_uid],
        row_to_amendment,
    )
    .optional()
}

/// Return `true` iff an `ACTIVE` `SUPERSEDES` edge already exists between `src_uid` and `dst_uid`
/// (in either direction) inside `namespace`.
pub fn has_active_supersedes_edge_between(
    conn: &Connection,
    namespace: &str,
    src_uid: &str,
    dst_uid: &str,
) -> rusqlite::Result<bool> {
    if !sqlite_table_exists(conn, "edges")? {
        return Ok(false);
    }
    conn.query_row(
        "SELECT EXISTS(
             SELECT 1 FROM edges
             WHERE namespace = ?1
               AND relation = 'SUPERSEDES'
               AND stage_status = 'ACTIVE'
               AND ((lower(src_uid) = lower(?2) AND lower(dst_uid) = lower(?3))
                 OR (lower(src_uid) = lower(?3) AND lower(dst_uid) = lower(?2)))
         )",
        params![namespace, src_uid, dst_uid],
        |r| r.get(0),
    )
}

/// Return `true` iff an `ACTIVE` `adr_amendments` row already exists between `uid_a` and `uid_b`
/// (in either direction, case-insensitively) inside `namespace`.
pub fn has_active_amendment_between(
    conn: &Connection,
    namespace: &str,
    uid_a: &str,
    uid_b: &str,
) -> rusqlite::Result<bool> {
    if !sqlite_table_exists(conn, "adr_amendments")? {
        return Ok(false);
    }
    conn.query_row(
        "SELECT EXISTS(
             SELECT 1 FROM adr_amendments
             WHERE namespace = ?1
               AND stage_status = 'ACTIVE'
               AND ((lower(src_uid) = lower(?2) AND lower(dst_uid) = lower(?3))
                 OR (lower(src_uid) = lower(?3) AND lower(dst_uid) = lower(?2)))
         )",
        params![namespace, uid_a, uid_b],
        |r| r.get(0),
    )
}

/// Insert or reactivate an `ACTIVE` `adr_amendments` row with monotonic `origin` preservation:
/// - Already-`ACTIVE` `'frontmatter'` rows never downgrade to `'cli_db'` (zero WAL churn on no-op).
/// - Already-`ACTIVE` `'cli_db'` rows upgrade cleanly to `'frontmatter'`.
/// - `DEPRECATED -> ACTIVE` reactivations allocate a strictly monotonic `valid_from` (`next_monotonic_iso`),
///   archive the prior state into `adr_amendment_revisions`, and set the requested `origin`.
pub fn upsert_adr_amendment_active(
    conn: &Connection,
    namespace: &str,
    src_uid: &str,
    dst_uid: &str,
    origin: AdrAmendmentOrigin,
    now_iso: &str,
    reason: &str,
) -> rusqlite::Result<AdrAmendmentRecord> {
    if src_uid.eq_ignore_ascii_case(dst_uid) {
        return Err(msg_err_to_sqlite(
            "SELF_AMENDMENT_FORBIDDEN: src_uid and dst_uid must differ",
        ));
    }
    let existing = get_adr_amendment(conn, namespace, src_uid, dst_uid)?;
    let eff_ts = existing
        .as_ref()
        .map(|row| next_monotonic_iso(&row.valid_from, now_iso))
        .unwrap_or_else(|| now_iso.to_string());

    conn.execute(
        "INSERT INTO adr_amendments (
             namespace, src_uid, dst_uid, origin, stage_status, rev_seq, wal_seq,
             valid_from, valid_until, change_reason, updated_at
         ) VALUES (?1, ?2, ?3, ?4, 'ACTIVE', 1, 0, ?5, NULL, ?6, ?5)
         ON CONFLICT(namespace, src_uid, dst_uid) DO UPDATE SET
             origin = CASE
                 WHEN adr_amendments.stage_status = 'ACTIVE'
                  AND adr_amendments.origin = 'frontmatter'
                 THEN 'frontmatter'
                 ELSE excluded.origin
             END,
             stage_status = 'ACTIVE',
             valid_from = excluded.valid_from,
             valid_until = NULL,
             change_reason = excluded.change_reason,
             updated_at = excluded.updated_at
         WHERE adr_amendments.stage_status != 'ACTIVE'
            OR (adr_amendments.origin = 'cli_db' AND excluded.origin = 'frontmatter')",
        params![namespace, src_uid, dst_uid, origin.as_str(), eff_ts, reason],
    )?;

    get_adr_amendment(conn, namespace, src_uid, dst_uid)?
        .ok_or(rusqlite::Error::QueryReturnedNoRows)
}

/// Soft-deprecate a single `ACTIVE` `adr_amendments` row (`ACTIVE -> DEPRECATED`), preserving
/// per-row monotonic `valid_from` and archiving the prior state into `adr_amendment_revisions`.
pub fn soft_deprecate_adr_amendment(
    conn: &Connection,
    namespace: &str,
    src_uid: &str,
    dst_uid: &str,
    now_iso: &str,
    reason: &str,
) -> rusqlite::Result<Option<AdrAmendmentRecord>> {
    if !sqlite_table_exists(conn, "adr_amendments")? {
        return Ok(None);
    }
    let Some(existing) = get_adr_amendment(conn, namespace, src_uid, dst_uid)? else {
        return Ok(None);
    };
    if existing.stage_status != StageStatus::Active {
        return Ok(None);
    }
    let row_ts = next_monotonic_iso(&existing.valid_from, now_iso);
    let updated = conn.execute(
        "UPDATE adr_amendments
         SET stage_status = 'DEPRECATED',
             valid_from = ?4,
             valid_until = ?4,
             change_reason = ?5,
             updated_at = ?4
         WHERE namespace = ?1 AND src_uid = ?2 AND dst_uid = ?3 AND stage_status = 'ACTIVE'",
        params![namespace, src_uid, dst_uid, row_ts, reason],
    )?;
    if updated == 0 {
        return Ok(None);
    }
    get_adr_amendment(conn, namespace, src_uid, dst_uid)
}

/// Soft-deprecate EVERY `ACTIVE` `adr_amendments` row touching `node_uid` as either `src_uid`
/// OR `dst_uid` inside `namespace` (regardless of `origin`), using per-row `next_monotonic_iso`.
/// Safe to invoke inside any existing transaction or savepoint, and no-op on v5 DBs.
pub fn soft_deprecate_amendments_for_node_in_tx(
    tx: &Connection,
    namespace: &str,
    node_uid: &str,
    now_iso: &str,
    reason: &str,
) -> rusqlite::Result<Vec<AdrAmendmentRecord>> {
    if !sqlite_table_exists(tx, "adr_amendments")? {
        return Ok(Vec::new());
    }
    let mut stmt = tx.prepare(
        "SELECT src_uid, dst_uid, valid_from
         FROM adr_amendments
         WHERE namespace = ?1
           AND stage_status = 'ACTIVE'
           AND (src_uid = ?2 OR dst_uid = ?2)
         ORDER BY src_uid ASC, dst_uid ASC",
    )?;
    let targets: Vec<(String, String, String)> = stmt
        .query_map(params![namespace, node_uid], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    drop(stmt);

    let mut deprecated = Vec::with_capacity(targets.len());
    for (src_uid, dst_uid, old_valid_from) in targets {
        let row_ts = next_monotonic_iso(&old_valid_from, now_iso);
        let updated = tx.execute(
            "UPDATE adr_amendments
             SET stage_status = 'DEPRECATED',
                 valid_from = ?4,
                 valid_until = ?4,
                 change_reason = ?5,
                 updated_at = ?4
             WHERE namespace = ?1 AND src_uid = ?2 AND dst_uid = ?3 AND stage_status = 'ACTIVE'",
            params![namespace, src_uid, dst_uid, row_ts, reason],
        )?;
        if updated > 0
            && let Some(rec) = get_adr_amendment(tx, namespace, &src_uid, &dst_uid)?
        {
            deprecated.push(rec);
        }
    }
    Ok(deprecated)
}

/// Soft-deprecate any conflicting `ACTIVE` `adr_amendments` row between `src_uid` and `dst_uid`
/// (in either direction) when an `ACTIVE` `SUPERSEDES` edge is recorded, preserving
/// `amends ∩ supersedes == ∅` unconditionally.
pub fn soft_deprecate_conflicting_amendment_in_tx(
    tx: &Connection,
    namespace: &str,
    src_uid: &str,
    dst_uid: &str,
    now_iso: &str,
    reason: &str,
) -> rusqlite::Result<Vec<AdrAmendmentRecord>> {
    if !sqlite_table_exists(tx, "adr_amendments")? {
        return Ok(Vec::new());
    }
    let mut stmt = tx.prepare(
        "SELECT src_uid, dst_uid, valid_from
         FROM adr_amendments
         WHERE namespace = ?1
           AND stage_status = 'ACTIVE'
           AND ((lower(src_uid) = lower(?2) AND lower(dst_uid) = lower(?3))
             OR (lower(src_uid) = lower(?3) AND lower(dst_uid) = lower(?2)))
         ORDER BY src_uid ASC, dst_uid ASC",
    )?;
    let targets: Vec<(String, String, String)> = stmt
        .query_map(params![namespace, src_uid, dst_uid], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    drop(stmt);

    let mut deprecated = Vec::with_capacity(targets.len());
    for (s, d, old_vf) in targets {
        let row_ts = next_monotonic_iso(&old_vf, now_iso);
        let updated = tx.execute(
            "UPDATE adr_amendments
             SET stage_status = 'DEPRECATED',
                 valid_from = ?4,
                 valid_until = ?4,
                 change_reason = ?5,
                 updated_at = ?4
             WHERE namespace = ?1 AND src_uid = ?2 AND dst_uid = ?3 AND stage_status = 'ACTIVE'",
            params![namespace, s, d, row_ts, reason],
        )?;
        if updated > 0
            && let Some(rec) = get_adr_amendment(tx, namespace, &s, &d)?
        {
            deprecated.push(rec);
        }
    }
    Ok(deprecated)
}

/// List all `ACTIVE` outgoing `origin = 'frontmatter'` amendments for `(namespace, src_uid)`.
pub fn list_active_frontmatter_amendments_by_src(
    conn: &Connection,
    namespace: &str,
    src_uid: &str,
) -> rusqlite::Result<Vec<AdrAmendmentRecord>> {
    if !sqlite_table_exists(conn, "adr_amendments")? {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT namespace, src_uid, dst_uid, origin, stage_status, rev_seq, wal_seq,
                valid_from, valid_until, change_reason, updated_at
         FROM adr_amendments
         WHERE namespace = ?1 AND src_uid = ?2 AND stage_status = 'ACTIVE' AND origin = 'frontmatter'
         ORDER BY dst_uid ASC",
    )?;
    let rows = stmt.query_map(params![namespace, src_uid], row_to_amendment)?;
    rows.collect()
}

/// List all `ACTIVE` `adr_amendments` across all namespaces (for cold RCU rebuild).
pub fn list_active_adr_amendments(conn: &Connection) -> rusqlite::Result<Vec<AdrAmendmentRecord>> {
    if !sqlite_table_exists(conn, "adr_amendments")? {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT namespace, src_uid, dst_uid, origin, stage_status, rev_seq, wal_seq,
                valid_from, valid_until, change_reason, updated_at
         FROM adr_amendments
         WHERE stage_status = 'ACTIVE'
         ORDER BY wal_seq ASC, namespace ASC, src_uid ASC, dst_uid ASC",
    )?;
    let rows = stmt.query_map([], row_to_amendment)?;
    rows.collect()
}

/// List all `ACTIVE` `adr_amendments` scoped to `namespace`.
pub fn list_active_adr_amendments_for_namespace(
    conn: &Connection,
    namespace: &str,
) -> rusqlite::Result<Vec<AdrAmendmentRecord>> {
    if !sqlite_table_exists(conn, "adr_amendments")? {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT namespace, src_uid, dst_uid, origin, stage_status, rev_seq, wal_seq,
                valid_from, valid_until, change_reason, updated_at
         FROM adr_amendments
         WHERE namespace = ?1 AND stage_status = 'ACTIVE'
         ORDER BY valid_from DESC, wal_seq DESC, src_uid ASC, dst_uid ASC",
    )?;
    let rows = stmt.query_map(params![namespace], row_to_amendment)?;
    rows.collect()
}

/// List all `adr_amendments` (both `ACTIVE` and `DEPRECATED`) whose `wal_seq > since_wal_seq`.
pub fn list_adr_amendments_since_wal_seq(
    conn: &Connection,
    since_wal_seq: i64,
) -> rusqlite::Result<Vec<AdrAmendmentRecord>> {
    if !sqlite_table_exists(conn, "adr_amendments")? {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT namespace, src_uid, dst_uid, origin, stage_status, rev_seq, wal_seq,
                valid_from, valid_until, change_reason, updated_at
         FROM adr_amendments
         WHERE wal_seq > ?1
         ORDER BY wal_seq ASC, namespace ASC, src_uid ASC, dst_uid ASC",
    )?;
    let rows = stmt.query_map(params![since_wal_seq], row_to_amendment)?;
    rows.collect()
}

fn clean_epistemic_list(items: &[String]) -> Vec<String> {
    items
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

/// Fetch `adr_epistemic_meta` for `(namespace, uid)` (safe on v5 DBs).
pub fn get_adr_epistemic_meta(
    conn: &Connection,
    namespace: &str,
    uid: &str,
) -> rusqlite::Result<Option<AdrEpistemicMetaRecord>> {
    if !sqlite_table_exists(conn, "adr_epistemic_meta")? {
        return Ok(None);
    }
    conn.query_row(
        "SELECT namespace, uid, assumptions_json, revisit_if_json, exclude_path_globs_json,
                verified_by_json, last_reviewed_at, contest_status, contest_reason,
                revocation_kind, wal_seq, updated_at
         FROM adr_epistemic_meta
         WHERE namespace = ?1 AND uid = ?2",
        params![namespace, uid],
        row_to_epistemic_meta,
    )
    .optional()
}

/// Upsert frontmatter-managed epistemic lists into `adr_epistemic_meta` using a 4-column `WHERE`
/// diff guard that preserves all pre-provisioned lifecycle columns and causes zero WAL churn on
/// no-op syncs. When all four lists are empty and no row exists yet, skips inserting an empty row
/// and returns `Ok(None)`.
#[allow(clippy::too_many_arguments)]
pub fn upsert_adr_epistemic_meta(
    conn: &Connection,
    namespace: &str,
    uid: &str,
    assumptions: &[String],
    revisit_if: &[String],
    exclude_path_globs: &[String],
    verified_by: &[String],
    now_iso: &str,
) -> rusqlite::Result<Option<AdrEpistemicMetaRecord>> {
    if !sqlite_table_exists(conn, "adr_epistemic_meta")? {
        return Ok(None);
    }
    let clean_assumptions = clean_epistemic_list(assumptions);
    let clean_revisit_if = clean_epistemic_list(revisit_if);
    let clean_excludes = clean_epistemic_list(exclude_path_globs);
    let clean_verified_by = clean_epistemic_list(verified_by);
    let all_empty = clean_assumptions.is_empty()
        && clean_revisit_if.is_empty()
        && clean_excludes.is_empty()
        && clean_verified_by.is_empty();

    let existing = get_adr_epistemic_meta(conn, namespace, uid)?;
    if all_empty && existing.is_none() {
        return Ok(None);
    }

    let assumptions_json = serde_json::to_string(&clean_assumptions)
        .map_err(|e| msg_err_to_sqlite(format!("serialize assumptions_json: {e}")))?;
    let revisit_if_json = serde_json::to_string(&clean_revisit_if)
        .map_err(|e| msg_err_to_sqlite(format!("serialize revisit_if_json: {e}")))?;
    let exclude_globs_json = serde_json::to_string(&clean_excludes)
        .map_err(|e| msg_err_to_sqlite(format!("serialize exclude_path_globs_json: {e}")))?;
    let verified_by_json = serde_json::to_string(&clean_verified_by)
        .map_err(|e| msg_err_to_sqlite(format!("serialize verified_by_json: {e}")))?;

    conn.execute(
        "INSERT INTO adr_epistemic_meta (
             namespace, uid, assumptions_json, revisit_if_json,
             exclude_path_globs_json, verified_by_json, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(namespace, uid) DO UPDATE SET
             assumptions_json = excluded.assumptions_json,
             revisit_if_json = excluded.revisit_if_json,
             exclude_path_globs_json = excluded.exclude_path_globs_json,
             verified_by_json = excluded.verified_by_json,
             updated_at = excluded.updated_at
         WHERE adr_epistemic_meta.assumptions_json IS NOT excluded.assumptions_json
            OR adr_epistemic_meta.revisit_if_json IS NOT excluded.revisit_if_json
            OR adr_epistemic_meta.exclude_path_globs_json IS NOT excluded.exclude_path_globs_json
            OR adr_epistemic_meta.verified_by_json IS NOT excluded.verified_by_json",
        params![
            namespace,
            uid,
            assumptions_json,
            revisit_if_json,
            exclude_globs_json,
            verified_by_json,
            now_iso
        ],
    )?;

    get_adr_epistemic_meta(conn, namespace, uid)
}

/// List all `adr_epistemic_meta` rows across all namespaces (for cold RCU rebuild).
pub fn list_all_adr_epistemic_meta(conn: &Connection) -> rusqlite::Result<Vec<AdrEpistemicMetaRecord>> {
    if !sqlite_table_exists(conn, "adr_epistemic_meta")? {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT namespace, uid, assumptions_json, revisit_if_json, exclude_path_globs_json,
                verified_by_json, last_reviewed_at, contest_status, contest_reason,
                revocation_kind, wal_seq, updated_at
         FROM adr_epistemic_meta
         ORDER BY wal_seq ASC, namespace ASC, uid ASC",
    )?;
    let rows = stmt.query_map([], row_to_epistemic_meta)?;
    rows.collect()
}

/// List all `adr_epistemic_meta` rows with `wal_seq > since_wal_seq`.
pub fn list_adr_epistemic_meta_since_wal_seq(
    conn: &Connection,
    since_wal_seq: i64,
) -> rusqlite::Result<Vec<AdrEpistemicMetaRecord>> {
    if !sqlite_table_exists(conn, "adr_epistemic_meta")? {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT namespace, uid, assumptions_json, revisit_if_json, exclude_path_globs_json,
                verified_by_json, last_reviewed_at, contest_status, contest_reason,
                revocation_kind, wal_seq, updated_at
         FROM adr_epistemic_meta WHERE wal_seq > ?1 ORDER BY wal_seq ASC, namespace ASC, uid ASC",
    )?;
    stmt.query_map(params![since_wal_seq], row_to_epistemic_meta)?
        .collect()
}

/// List `adr_epistemic_meta` rows for live recallable nodes only, alongside the global
/// `MAX(wal_seq)` across all `adr_epistemic_meta` rows (for cold RCU rebuild).
pub fn list_live_adr_epistemic_meta_and_max_wal(
    conn: &Connection,
) -> rusqlite::Result<(Vec<AdrEpistemicMetaRecord>, u64)> {
    if !sqlite_table_exists(conn, "adr_epistemic_meta")? {
        return Ok((Vec::new(), 0));
    }
    let max_wal: i64 = conn.query_row(
        "SELECT COALESCE(MAX(wal_seq), 0) FROM adr_epistemic_meta",
        [],
        |r| r.get(0),
    )?;
    let mut stmt = conn.prepare(
        "SELECT m.namespace, m.uid, m.assumptions_json, m.revisit_if_json,
                m.exclude_path_globs_json, m.verified_by_json, m.last_reviewed_at,
                m.contest_status, m.contest_reason, m.revocation_kind, m.wal_seq, m.updated_at
         FROM adr_epistemic_meta m
         JOIN nodes n ON n.namespace = m.namespace AND n.uid = m.uid
         WHERE n.stage_status = 'ACTIVE'
           AND n.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
         ORDER BY m.wal_seq ASC, m.namespace ASC, m.uid ASC",
    )?;
    let rows = stmt
        .query_map([], row_to_epistemic_meta)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok((rows, max_wal.max(0) as u64))
}

/// List all `adr_epistemic_meta` rows scoped to `namespace` (v5 DB safe).
pub fn list_adr_epistemic_meta_for_namespace(
    conn: &Connection,
    namespace: &str,
) -> rusqlite::Result<Vec<AdrEpistemicMetaRecord>> {
    if !sqlite_table_exists(conn, "adr_epistemic_meta")? {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT namespace, uid, assumptions_json, revisit_if_json, exclude_path_globs_json,
                verified_by_json, last_reviewed_at, contest_status, contest_reason,
                revocation_kind, wal_seq, updated_at
         FROM adr_epistemic_meta
         WHERE namespace = ?1
         ORDER BY uid ASC",
    )?;
    stmt.query_map(params![namespace], row_to_epistemic_meta)?
        .collect()
}

fn validate_contest_status_sql(status: &str) -> rusqlite::Result<&str> {
    match status.trim() {
        "none" => Ok("none"),
        "contested" => Ok("contested"),
        "resolved" => Ok("resolved"),
        other => Err(msg_err_to_sqlite(format!(
            "invalid adr_epistemic_meta.contest_status `{other}`"
        ))),
    }
}

fn validate_revocation_kind_sql(kind: Option<&str>) -> rusqlite::Result<Option<&str>> {
    match kind.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some("superseded_by_evolution") => Ok(Some("superseded_by_evolution")),
        Some("failed_in_production") => Ok(Some("failed_in_production")),
        Some("vetoed_security") => Ok(Some("vetoed_security")),
        Some("out_of_scope") => Ok(Some("out_of_scope")),
        Some(other) => Err(msg_err_to_sqlite(format!(
            "invalid adr_epistemic_meta.revocation_kind `{other}`"
        ))),
    }
}

/// Upsert the 4 lifecycle columns on `adr_epistemic_meta` while preserving all 4 frontmatter list
/// columns (`assumptions_json`, `revisit_if_json`, `exclude_path_globs_json`, `verified_by_json`)
/// and using a 4-column `WHERE` diff guard so no-op updates cause zero WAL churn.
#[allow(clippy::too_many_arguments)]
pub fn upsert_adr_epistemic_lifecycle(
    conn: &Connection,
    namespace: &str,
    uid: &str,
    last_reviewed_at: Option<&str>,
    contest_status: &str,
    contest_reason: Option<&str>,
    revocation_kind: Option<&str>,
    now_iso: &str,
) -> rusqlite::Result<Option<AdrEpistemicMetaRecord>> {
    if !sqlite_table_exists(conn, "adr_epistemic_meta")? {
        return Ok(None);
    }
    let clean_status = validate_contest_status_sql(contest_status)?;
    let clean_kind = validate_revocation_kind_sql(revocation_kind)?;
    let clean_lr = last_reviewed_at.map(str::trim).filter(|s| !s.is_empty());
    let clean_cr = contest_reason.map(str::trim).filter(|s| !s.is_empty());

    let changed = conn.execute(
        "INSERT INTO adr_epistemic_meta (
             namespace, uid, last_reviewed_at, contest_status, contest_reason,
             revocation_kind, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(namespace, uid) DO UPDATE SET
             last_reviewed_at = excluded.last_reviewed_at,
             contest_status = excluded.contest_status,
             contest_reason = excluded.contest_reason,
             revocation_kind = excluded.revocation_kind,
             updated_at = excluded.updated_at
         WHERE adr_epistemic_meta.last_reviewed_at IS NOT excluded.last_reviewed_at
            OR adr_epistemic_meta.contest_status IS NOT excluded.contest_status
            OR adr_epistemic_meta.contest_reason IS NOT excluded.contest_reason
            OR adr_epistemic_meta.revocation_kind IS NOT excluded.revocation_kind",
        params![
            namespace,
            uid,
            clean_lr,
            clean_status,
            clean_cr,
            clean_kind,
            now_iso
        ],
    )?;
    if changed == 0 {
        return Ok(None);
    }

    get_adr_epistemic_meta(conn, namespace, uid)
}

/// Record `revocation_kind` on `adr_epistemic_meta` only when inserting or when currently `NULL`
/// (preserving an explicit `revocation_kind` already recorded by a lifecycle review). Safe on v5 DBs.
pub fn set_adr_revocation_kind_if_unset_in_tx(
    conn: &Connection,
    namespace: &str,
    uid: &str,
    revocation_kind: &str,
    now_iso: &str,
) -> rusqlite::Result<Option<AdrEpistemicMetaRecord>> {
    if !sqlite_table_exists(conn, "adr_epistemic_meta")? {
        return Ok(None);
    }
    let clean_kind = validate_revocation_kind_sql(Some(revocation_kind))?.ok_or_else(|| {
        msg_err_to_sqlite("revocation_kind must not be empty".to_string())
    })?;
    let changed = conn.execute(
        "INSERT INTO adr_epistemic_meta (
             namespace, uid, revocation_kind, updated_at
         ) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(namespace, uid) DO UPDATE SET
             revocation_kind = excluded.revocation_kind,
             updated_at = excluded.updated_at
         WHERE adr_epistemic_meta.revocation_kind IS NULL",
        params![namespace, uid, clean_kind, now_iso],
    )?;
    if changed == 0 {
        return Ok(None);
    }
    get_adr_epistemic_meta(conn, namespace, uid)
}

/// Resolve `revocation_kind` for revoked decisions in `namespace`: reads `adr_epistemic_meta`
/// when present (`v5` DB safe) and defaults `H8` `PROVISIONAL + DEPRECATED` verified-veto rows
/// to `"vetoed_security"` when `revocation_kind IS NULL` without altering ordinary `HUMAN_VERIFIED`
/// rows (`ADR-20261222-9807F7` §3.2).
pub fn resolve_revocation_kind_map(
    conn: &Connection,
    namespace: &str,
    revoked: &[crate::schema::NodeRecord],
) -> rusqlite::Result<std::collections::HashMap<String, String>> {
    let mut out = std::collections::HashMap::new();
    if revoked.is_empty() {
        return Ok(out);
    }
    if sqlite_table_exists(conn, "adr_epistemic_meta")? {
        let wanted: std::collections::HashSet<&str> =
            revoked.iter().map(|r| r.uid.as_str()).collect();
        let mut stmt = conn.prepare_cached(
            "SELECT uid, revocation_kind
             FROM adr_epistemic_meta
             WHERE namespace = ?1 AND revocation_kind IS NOT NULL",
        )?;
        let rows = stmt.query_map(params![namespace], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (uid, kind) = row?;
            let clean = kind.trim();
            if !clean.is_empty() && wanted.contains(uid.as_str()) {
                out.insert(uid, clean.to_string());
            }
        }
    }
    for rec in revoked {
        if !out.contains_key(&rec.uid)
            && rec.epistemic_status == crate::schema::EpistemicStatus::Provisional
        {
            out.insert(rec.uid.clone(), "vetoed_security".to_string());
        }
    }
    Ok(out)
}
