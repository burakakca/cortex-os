//! Additive, idempotent `schema_migrations` runner for `cortex.sqlite` (`D2`, `D3`).
//!
//! Keeps `CORTEX_SCHEMA_VERSION = "3.3.0-FINAL"` (`Axis 2` wire/storage contract) intact while
//! evolving additive governance tables such as `hitl_approvals` safely across binary upgrades.

#![forbid(unsafe_code)]

use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

/// Bootstrap DDL for the additive migration tracking table.
pub const SCHEMA_MIGRATIONS_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL
);
"#;

/// Migration 1: Multi-reviewer / signed HITL approval ledger (`hitl_approvals`).
pub const MIGRATION_001_HITL_APPROVALS_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS hitl_approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mutation_id TEXT NOT NULL,
    reviewer_id TEXT NOT NULL,
    channel TEXT NOT NULL,
    signature TEXT,
    approved_at TEXT NOT NULL,
    UNIQUE(mutation_id, reviewer_id)
);
CREATE INDEX IF NOT EXISTS idx_hitl_approvals_mutation
    ON hitl_approvals(mutation_id);
"#;

/// Migration 2 (`#16`): Harden `nodes` HITL triggers (guard `PROVISIONAL -> HUMAN_VERIFIED/CONSTITUTIONAL`,
/// `namespace`/`node_type`/`rev_seq` mutations, `DEPRECATED <-> ARCHIVED` transitions, and raw verified `INSERT`).
pub const MIGRATION_002_HARDEN_NODES_HITL_TRIGGERS_DDL: &str = r#"
DROP TRIGGER IF EXISTS trg_nodes_guard_verified_insert;
DROP TRIGGER IF EXISTS trg_nodes_guard_verified_hitl;
DROP TRIGGER IF EXISTS trg_nodes_monotonic_valid_from;
DROP TRIGGER IF EXISTS trg_nodes_archive_revision;

CREATE TRIGGER IF NOT EXISTS trg_nodes_guard_verified_insert
BEFORE INSERT ON nodes
WHEN NEW.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
BEGIN
    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE NOT EXISTS (
        SELECT 1
        FROM hitl_approvals a
        WHERE a.mutation_id = 'INSERT:' || NEW.uid
          AND a.channel IN (
              'tty_pin_verified',
              'webauthn_verified',
              'maintainer_sshsig',
              'constitution_seed',
              'relay_quorum_verified'
          )
    );
END;

CREATE TRIGGER IF NOT EXISTS trg_nodes_guard_verified_hitl
BEFORE UPDATE OF namespace, node_type, rev_seq, title, body, reversibility, sensitivity, stage_status, epistemic_status ON nodes
BEGIN
    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status = 'PROVISIONAL'
      AND NEW.epistemic_status = 'HUMAN_VERIFIED'
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'PROMOTE_TEACH_RULE'
      );

    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status = 'PROVISIONAL'
      AND NEW.epistemic_status = 'CONSTITUTIONAL'
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'MODIFY_CONSTITUTIONAL'
      );

    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
      AND OLD.stage_status IN ('ACTIVE', 'ARCHIVED')
      AND NEW.stage_status = 'DEPRECATED'
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'DEPRECATE'
      );

    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
      AND OLD.stage_status IN ('ACTIVE', 'DEPRECATED')
      AND NEW.stage_status = 'ARCHIVED'
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'ARCHIVE'
      );

    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
      AND (
            (OLD.epistemic_status = 'CONSTITUTIONAL' AND NEW.epistemic_status != 'CONSTITUTIONAL')
         OR (OLD.epistemic_status = 'HUMAN_VERIFIED' AND NEW.epistemic_status = 'PROVISIONAL')
      )
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'DEMOTE'
      );

    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
      AND (
            OLD.namespace IS NOT NEW.namespace
         OR OLD.node_type IS NOT NEW.node_type
         OR OLD.title IS NOT NEW.title
         OR OLD.body IS NOT NEW.body
         OR OLD.reversibility IS NOT NEW.reversibility
         OR (OLD.rev_seq IS NOT NEW.rev_seq AND NOT (
                NEW.rev_seq = OLD.rev_seq + 1
            AND OLD.wal_seq IS NOT NEW.wal_seq
            AND NEW.wal_seq = (SELECT next_wal_seq FROM cortex_meta WHERE id = 1)
            AND EXISTS (
                SELECT 1
                FROM node_revisions r
                WHERE r.node_uid = OLD.uid
                  AND r.rev_seq = OLD.rev_seq
            )
         ))
         OR (OLD.stage_status IN ('DEPRECATED', 'ARCHIVED') AND NEW.stage_status = 'ACTIVE')
         OR (OLD.epistemic_status = 'HUMAN_VERIFIED' AND NEW.epistemic_status = 'CONSTITUTIONAL')
         OR (OLD.epistemic_status = 'CONSTITUTIONAL' AND OLD.sensitivity IS NOT NEW.sensitivity)
         OR (OLD.epistemic_status = 'HUMAN_VERIFIED' AND (
                (OLD.sensitivity = 'local_only' AND NEW.sensitivity != 'local_only')
             OR (OLD.sensitivity = 'shareable' AND NEW.sensitivity = 'public')
         ))
      )
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'MODIFY_CONSTITUTIONAL'
      );
END;

CREATE TRIGGER IF NOT EXISTS trg_nodes_monotonic_valid_from
BEFORE UPDATE OF namespace, node_type, title, body, reversibility, epistemic_status, stage_status, sensitivity, model_id ON nodes
WHEN (
    OLD.namespace IS NOT NEW.namespace
    OR OLD.node_type IS NOT NEW.node_type
    OR OLD.title IS NOT NEW.title
    OR OLD.body IS NOT NEW.body
    OR OLD.reversibility IS NOT NEW.reversibility
    OR OLD.epistemic_status IS NOT NEW.epistemic_status
    OR OLD.stage_status IS NOT NEW.stage_status
    OR OLD.sensitivity IS NOT NEW.sensitivity
    OR OLD.model_id IS NOT NEW.model_id
)
AND NEW.valid_from <= OLD.valid_from
BEGIN
    SELECT RAISE(ABORT, 'NON_MONOTONIC_VALID_FROM');
END;

CREATE TRIGGER IF NOT EXISTS trg_nodes_archive_revision
AFTER UPDATE OF namespace, node_type, title, body, reversibility, epistemic_status, stage_status, sensitivity, model_id ON nodes
WHEN (
    OLD.namespace IS NOT NEW.namespace
    OR OLD.node_type IS NOT NEW.node_type
    OR OLD.title IS NOT NEW.title
    OR OLD.body IS NOT NEW.body
    OR OLD.reversibility IS NOT NEW.reversibility
    OR OLD.epistemic_status IS NOT NEW.epistemic_status
    OR OLD.stage_status IS NOT NEW.stage_status
    OR OLD.sensitivity IS NOT NEW.sensitivity
    OR OLD.model_id IS NOT NEW.model_id
)
BEGIN
    INSERT INTO node_revisions (
        node_uid, rev_seq, title, body, reversibility, epistemic_status, stage_status,
        sensitivity, model_id, valid_from, valid_until, wal_seq, change_reason, archived_at
    ) VALUES (
        OLD.uid, OLD.rev_seq, OLD.title, OLD.body, OLD.reversibility, OLD.epistemic_status, OLD.stage_status,
        OLD.sensitivity, OLD.model_id, OLD.valid_from, NEW.valid_from, OLD.wal_seq,
        COALESCE(NEW.change_reason, 'unspecified_mutation'), NEW.updated_at
    );

    UPDATE nodes
    SET rev_seq = OLD.rev_seq + 1,
        wal_seq = (SELECT next_wal_seq FROM cortex_meta WHERE id = 1),
        change_reason = NULL
    WHERE rowid_id = NEW.rowid_id;

    UPDATE cortex_meta
    SET next_wal_seq = next_wal_seq + 1
    WHERE id = 1;
END;
"#;

/// Migration 3 (`v3.6.0`): Close residual `trg_nodes_guard_verified_hitl` gaps by guarding `uid`,
/// `model_id`, `valid_from`, `valid_until`, `wal_seq`, `origin_trace_id`, `review_horizon_days`, and
/// every `HUMAN_VERIFIED`/`CONSTITUTIONAL` `sensitivity` transition (including narrowing) on verified nodes.
/// Only `trg_nodes_archive_revision` `rev_seq`/`wal_seq` bumps, the insert-time `wal_seq` assignment,
/// and `APPROVED` HITL-backed mutations pass.
pub const MIGRATION_003_GUARD_VERIFIED_HITL_RESIDUAL_COLUMNS_DDL: &str = r#"
DROP TRIGGER IF EXISTS trg_nodes_guard_verified_hitl;

CREATE TRIGGER IF NOT EXISTS trg_nodes_guard_verified_hitl
BEFORE UPDATE OF uid, namespace, node_type, rev_seq, wal_seq, title, body, reversibility, sensitivity, stage_status, epistemic_status, model_id, valid_from, valid_until, origin_trace_id, review_horizon_days ON nodes
BEGIN
    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status = 'PROVISIONAL'
      AND NEW.epistemic_status = 'HUMAN_VERIFIED'
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'PROMOTE_TEACH_RULE'
      );

    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status = 'PROVISIONAL'
      AND NEW.epistemic_status = 'CONSTITUTIONAL'
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'MODIFY_CONSTITUTIONAL'
      );

    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
      AND OLD.stage_status IN ('ACTIVE', 'ARCHIVED')
      AND NEW.stage_status = 'DEPRECATED'
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'DEPRECATE'
      );

    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
      AND OLD.stage_status IN ('ACTIVE', 'DEPRECATED')
      AND NEW.stage_status = 'ARCHIVED'
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'ARCHIVE'
      );

    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
      AND (
            (OLD.epistemic_status = 'CONSTITUTIONAL' AND NEW.epistemic_status != 'CONSTITUTIONAL')
         OR (OLD.epistemic_status = 'HUMAN_VERIFIED' AND NEW.epistemic_status = 'PROVISIONAL')
      )
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'DEMOTE'
      );

    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
      AND (
            OLD.uid IS NOT NEW.uid
         OR OLD.namespace IS NOT NEW.namespace
         OR OLD.node_type IS NOT NEW.node_type
         OR OLD.title IS NOT NEW.title
         OR OLD.body IS NOT NEW.body
         OR OLD.reversibility IS NOT NEW.reversibility
         OR OLD.sensitivity IS NOT NEW.sensitivity
         OR OLD.model_id IS NOT NEW.model_id
         OR OLD.valid_until IS NOT NEW.valid_until
         OR OLD.origin_trace_id IS NOT NEW.origin_trace_id
         OR OLD.review_horizon_days IS NOT NEW.review_horizon_days
         OR (OLD.rev_seq IS NOT NEW.rev_seq AND NOT (
                NEW.rev_seq = OLD.rev_seq + 1
            AND OLD.wal_seq IS NOT NEW.wal_seq
            AND NEW.wal_seq = (SELECT next_wal_seq FROM cortex_meta WHERE id = 1)
            AND EXISTS (
                SELECT 1
                FROM node_revisions r
                WHERE r.node_uid = OLD.uid
                  AND r.rev_seq = OLD.rev_seq
            )
         ))
         OR (OLD.wal_seq IS NOT NEW.wal_seq AND NOT (
                (
                    NEW.rev_seq = OLD.rev_seq + 1
                AND NEW.wal_seq = (SELECT next_wal_seq FROM cortex_meta WHERE id = 1)
                AND EXISTS (
                    SELECT 1
                    FROM node_revisions r
                    WHERE r.node_uid = OLD.uid
                      AND r.rev_seq = OLD.rev_seq
                )
                )
             OR (
                    OLD.wal_seq = 0
                AND NEW.rev_seq = OLD.rev_seq
                AND NEW.wal_seq = (SELECT next_wal_seq FROM cortex_meta WHERE id = 1)
                AND NOT EXISTS (
                    SELECT 1
                    FROM node_revisions r
                    WHERE r.node_uid = OLD.uid
                )
                )
         ))
         OR (OLD.valid_from IS NOT NEW.valid_from AND NOT (
                OLD.namespace IS NOT NEW.namespace
             OR OLD.node_type IS NOT NEW.node_type
             OR OLD.title IS NOT NEW.title
             OR OLD.body IS NOT NEW.body
             OR OLD.reversibility IS NOT NEW.reversibility
             OR OLD.epistemic_status IS NOT NEW.epistemic_status
             OR OLD.stage_status IS NOT NEW.stage_status
         ))
         OR (OLD.stage_status IN ('DEPRECATED', 'ARCHIVED') AND NEW.stage_status = 'ACTIVE')
         OR (OLD.epistemic_status = 'HUMAN_VERIFIED' AND NEW.epistemic_status = 'CONSTITUTIONAL')
      )
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'MODIFY_CONSTITUTIONAL'
      );
END;
"#;

struct MigrationSpec {
    version: i64,
    name: &'static str,
    ddl: &'static str,
}

const CORTEX_MIGRATIONS: &[MigrationSpec] = &[
    MigrationSpec {
        version: 1,
        name: "hitl_approvals",
        ddl: MIGRATION_001_HITL_APPROVALS_DDL,
    },
    MigrationSpec {
        version: 2,
        name: "harden_nodes_hitl_triggers",
        ddl: MIGRATION_002_HARDEN_NODES_HITL_TRIGGERS_DDL,
    },
    MigrationSpec {
        version: 3,
        name: "guard_verified_hitl_residual_columns",
        ddl: MIGRATION_003_GUARD_VERIFIED_HITL_RESIDUAL_COLUMNS_DDL,
    },
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaMigrationRecord {
    pub version: i64,
    pub name: String,
    pub applied_at: String,
}

/// Metadata describing an additive migration that has not yet been applied to `cortex.sqlite`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingMigrationInfo {
    pub version: i64,
    pub name: String,
}

/// Strictly read-only inspection returning all additive `cortex.sqlite` migrations not yet present
/// in `schema_migrations`. Performs zero writes (safe for `cortex upgrade --dry-run`).
pub fn pending_migrations(conn: &Connection) -> rusqlite::Result<Vec<PendingMigrationInfo>> {
    let table_exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations')",
        [],
        |r| r.get(0),
    )?;
    if !table_exists {
        return Ok(CORTEX_MIGRATIONS
            .iter()
            .map(|m| PendingMigrationInfo {
                version: m.version,
                name: m.name.to_string(),
            })
            .collect());
    }
    let mut pending = Vec::new();
    for mig in CORTEX_MIGRATIONS {
        let already: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = ?1)",
            params![mig.version],
            |r| r.get(0),
        )?;
        if !already {
            pending.push(PendingMigrationInfo {
                version: mig.version,
                name: mig.name.to_string(),
            });
        }
    }
    Ok(pending)
}

/// Apply all pending additive `cortex.sqlite` migrations atomically inside a single
/// `BEGIN IMMEDIATE` transaction with an explicit `busy_timeout` (`5000ms`), returning the list
/// of migrations applied during this invocation (empty when already up to date).
pub fn apply_pending_migrations(conn: &Connection) -> rusqlite::Result<Vec<PendingMigrationInfo>> {
    conn.execute_batch("PRAGMA busy_timeout = 5000;")?;
    conn.execute_batch("BEGIN IMMEDIATE;")?;
    let tx_res = (|| -> rusqlite::Result<Vec<PendingMigrationInfo>> {
        conn.execute_batch(SCHEMA_MIGRATIONS_DDL)?;
        let mut applied = Vec::new();
        for mig in CORTEX_MIGRATIONS {
            let already_applied: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = ?1)",
                params![mig.version],
                |r| r.get(0),
            )?;
            if already_applied {
                continue;
            }
            conn.execute_batch(mig.ddl)?;
            conn.execute(
                "INSERT OR IGNORE INTO schema_migrations (version, name, applied_at)
                 VALUES (?1, ?2, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))",
                params![mig.version, mig.name],
            )?;
            applied.push(PendingMigrationInfo {
                version: mig.version,
                name: mig.name.to_string(),
            });
        }
        Ok(applied)
    })();
    match tx_res {
        Ok(applied) => {
            conn.execute_batch("COMMIT;")?;
            Ok(applied)
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(err)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HitlApprovalRecord {
    pub id: i64,
    pub mutation_id: String,
    pub reviewer_id: String,
    pub channel: String,
    pub signature: Option<String>,
    pub approved_at: String,
}

/// Apply all pending additive `cortex.sqlite` migrations idempotently.
/// Returns the count of newly applied migrations in this call (`0` when already up to date).
pub fn run_cortex_migrations(conn: &Connection) -> rusqlite::Result<usize> {
    conn.execute_batch(SCHEMA_MIGRATIONS_DDL)?;
    let mut applied_now = 0usize;

    for mig in CORTEX_MIGRATIONS {
        let already_applied: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = ?1)",
            params![mig.version],
            |r| r.get(0),
        )?;
        if already_applied {
            continue;
        }

        let sp_name = format!("cortex_mig_{}", mig.version);
        conn.execute_batch(&format!("SAVEPOINT {sp_name};"))?;
        let step_res = (|| -> rusqlite::Result<()> {
            conn.execute_batch(mig.ddl)?;
            conn.execute(
                "INSERT OR IGNORE INTO schema_migrations (version, name, applied_at)
                 VALUES (?1, ?2, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))",
                params![mig.version, mig.name],
            )?;
            Ok(())
        })();

        match step_res {
            Ok(()) => {
                conn.execute_batch(&format!("RELEASE SAVEPOINT {sp_name};"))?;
                applied_now += 1;
            }
            Err(err) => {
                let _ = conn.execute_batch(&format!(
                    "ROLLBACK TO SAVEPOINT {sp_name}; RELEASE SAVEPOINT {sp_name};"
                ));
                return Err(err);
            }
        }
    }

    Ok(applied_now)
}

/// List all applied `schema_migrations` ordered by `version ASC`.
pub fn list_applied_migrations(conn: &Connection) -> rusqlite::Result<Vec<SchemaMigrationRecord>> {
    let mut stmt = conn.prepare(
        "SELECT version, name, applied_at FROM schema_migrations ORDER BY version ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(SchemaMigrationRecord {
            version: r.get(0)?,
            name: r.get(1)?,
            applied_at: r.get(2)?,
        })
    })?;
    rows.collect()
}

/// Record a reviewer approval on `hitl_approvals` (`UNIQUE(mutation_id, reviewer_id)`).
/// Returns `Ok(true)` if newly inserted, `Ok(false)` if this reviewer already approved `mutation_id`.
pub fn record_hitl_approval(
    conn: &Connection,
    mutation_id: &str,
    reviewer_id: &str,
    channel: &str,
    signature: Option<&str>,
    approved_at: &str,
) -> rusqlite::Result<bool> {
    let inserted = conn.execute(
        "INSERT OR IGNORE INTO hitl_approvals (
            mutation_id, reviewer_id, channel, signature, approved_at
        ) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![mutation_id, reviewer_id, channel, signature, approved_at],
    )?;
    Ok(inserted > 0)
}

/// List recorded reviewer approvals for `mutation_id` ordered by `id ASC`.
pub fn list_hitl_approvals_for_mutation(
    conn: &Connection,
    mutation_id: &str,
) -> rusqlite::Result<Vec<HitlApprovalRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, mutation_id, reviewer_id, channel, signature, approved_at
         FROM hitl_approvals
         WHERE mutation_id = ?1
         ORDER BY id ASC",
    )?;
    let rows = stmt.query_map(params![mutation_id], |r| {
        Ok(HitlApprovalRecord {
            id: r.get(0)?,
            mutation_id: r.get(1)?,
            reviewer_id: r.get(2)?,
            channel: r.get(3)?,
            signature: r.get(4)?,
            approved_at: r.get(5)?,
        })
    })?;
    rows.collect()
}

/// Count distinct reviewer approvals recorded for `mutation_id`.
pub fn count_hitl_approvals_for_mutation(
    conn: &Connection,
    mutation_id: &str,
) -> rusqlite::Result<usize> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM hitl_approvals WHERE mutation_id = ?1",
        params![mutation_id],
        |r| r.get(0),
    )?;
    Ok(n.max(0) as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{SqlitePool, read_cortex_meta};
    use crate::schema::CORTEX_SCHEMA_VERSION;

    #[test]
    fn migrations_are_idempotent_and_preserve_frozen_schema_version() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("open cortex pool");
        let conn = pool.acquire().expect("acquire");

        let meta = read_cortex_meta(&conn).expect("meta");
        assert_eq!(meta.schema_version, CORTEX_SCHEMA_VERSION);
        assert_eq!(meta.schema_version, "3.3.0-FINAL");

        // Running migrations again is a no-op (`0` newly applied).
        assert_eq!(run_cortex_migrations(&conn).expect("re-run"), 0);

        let migs = list_applied_migrations(&conn).expect("list migrations");
        assert_eq!(migs.len(), 3);
        assert_eq!(migs[0].version, 1);
        assert_eq!(migs[0].name, "hitl_approvals");
        assert_eq!(migs[1].version, 2);
        assert_eq!(migs[1].name, "harden_nodes_hitl_triggers");
        assert_eq!(migs[2].version, 3);
        assert_eq!(migs[2].name, "guard_verified_hitl_residual_columns");

        assert!(
            record_hitl_approval(
                &conn,
                "HITL-001",
                "alice",
                "tty_pin",
                Some("sig-a"),
                "2026-11-18T12:00:00Z",
            )
            .expect("first approval")
        );
        // Duplicate `(mutation_id, reviewer_id)` is ignored cleanly.
        assert!(
            !record_hitl_approval(
                &conn,
                "HITL-001",
                "alice",
                "tty_pin",
                Some("sig-a2"),
                "2026-11-18T12:01:00Z",
            )
            .expect("duplicate approval")
        );
        assert_eq!(
            count_hitl_approvals_for_mutation(&conn, "HITL-001").expect("count"),
            1
        );
    }

    #[test]
    fn migration_v2_upgrades_legacy_v1_triggers_and_enforces_insert_guard() {
        let conn = Connection::open_in_memory().expect("open mem");
        crate::db::apply_connection_init_hook(&conn).expect("pragmas");
        conn.execute_batch(crate::schema::CORTEX_SQLITE_DDL).expect("ddl");
        // Simulate legacy v1 database where v1 ran, v2 has NOT run, and old triggers exist.
        conn.execute_batch(SCHEMA_MIGRATIONS_DDL).expect("mig table");
        conn.execute_batch(MIGRATION_001_HITL_APPROVALS_DDL).expect("mig 1");
        conn.execute(
            "INSERT INTO schema_migrations (version, name, applied_at) VALUES (1, 'hitl_approvals', '2026-11-01T00:00:00Z')",
            [],
        )
        .expect("mark v1");
        conn.execute_batch("DROP TRIGGER IF EXISTS trg_nodes_guard_verified_insert;")
            .expect("drop insert trigger");

        let newly_applied = run_cortex_migrations(&conn).expect("upgrade to v2");
        assert_eq!(newly_applied, 2);

        let err = conn
            .execute(
                "INSERT INTO nodes (
                    uid, namespace, node_type, title, body, reversibility,
                    epistemic_status, stage_status, sensitivity, model_id,
                    valid_from, created_at, updated_at
                ) VALUES (
                    'MIG-V2-BYPASS', 'ns', 'AXIOM', 'T', 'B', 'one_way_door',
                    'CONSTITUTIONAL', 'ACTIVE', 'public', 'm1',
                    '2026-11-18T00:00:00Z', '2026-11-18T00:00:00Z', '2026-11-18T00:00:00Z'
                )",
                [],
            )
            .unwrap_err()
            .to_string();
        assert!(err.contains("HITL_APPROVAL_REQUIRED"), "{err}");
    }

    fn seed_verified_node(conn: &Connection, uid: &str, epistemic: &str, sensitivity: &str) {
        record_hitl_approval(
            conn,
            &format!("INSERT:{uid}"),
            "seed",
            "constitution_seed",
            None,
            "2026-01-01T00:00:00Z",
        )
        .expect("seed insert approval");
        conn.execute(
            "INSERT INTO nodes (
                uid, namespace, node_type, title, body, reversibility,
                epistemic_status, stage_status, sensitivity, model_id,
                valid_from, created_at, updated_at
            ) VALUES (
                ?1, 'ns', 'RULE', 'T', 'B', 'one_way_door',
                ?2, 'ACTIVE', ?3, 'm1',
                '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'
            )",
            params![uid, epistemic, sensitivity],
        )
        .expect("seed verified node");
    }

    fn approve(conn: &Connection, mutation_id: &str, uid: &str, action: &str) {
        let rev_seq: i64 = conn
            .query_row("SELECT rev_seq FROM nodes WHERE uid = ?1", params![uid], |r| r.get(0))
            .expect("rev_seq");
        conn.execute(
            "INSERT INTO pending_hitl_mutations (
                mutation_id, target_uid, target_rev_seq, requested_action, status, actor, reason, created_at
            ) VALUES (?1, ?2, ?3, ?4, 'APPROVED', 'tester', 'test', '2026-01-02T00:00:00Z')",
            params![mutation_id, uid, rev_seq, action],
        )
        .expect("approved mutation");
    }

    fn node_state(conn: &Connection, uid: &str) -> (String, i64, i64, String, String) {
        conn.query_row(
            "SELECT model_id, rev_seq, wal_seq, valid_from, sensitivity FROM nodes WHERE uid = ?1",
            params![uid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .expect("node state")
    }

    const RESIDUAL_TAMPER_SQL: &[&str] = &[
        "UPDATE nodes SET model_id = 'tampered-model', valid_from = '2026-02-01T00:00:00Z', updated_at = '2026-02-01T00:00:00Z' WHERE uid = 'AX-C6'",
        "UPDATE nodes SET valid_from = '9999-12-31T00:00:00Z' WHERE uid = 'AX-C6'",
        "UPDATE nodes SET wal_seq = 0 WHERE uid = 'AX-C6'",
        "UPDATE nodes SET valid_until = '2026-03-01T00:00:00Z' WHERE uid = 'AX-C6'",
        "UPDATE nodes SET origin_trace_id = 'forged-trace' WHERE uid = 'AX-C6'",
        "UPDATE nodes SET review_horizon_days = 999999 WHERE uid = 'AX-C6'",
        "UPDATE nodes SET uid = 'HV-C6-HIJACKED' WHERE uid = 'HV-C6-FRESH'",
        "UPDATE nodes SET sensitivity = 'local_only', valid_from = '2026-02-01T00:00:00Z', updated_at = '2026-02-01T00:00:00Z' WHERE uid = 'HV-C6-PUB'",
        "UPDATE nodes SET sensitivity = 'local_only', valid_from = '2026-02-01T00:00:00Z', updated_at = '2026-02-01T00:00:00Z' WHERE uid = 'HV-C6-FRESH'",
    ];

    fn assert_residual_tamper_blocked(conn: &Connection) {
        seed_verified_node(conn, "AX-C6", "CONSTITUTIONAL", "public");
        seed_verified_node(conn, "HV-C6-PUB", "HUMAN_VERIFIED", "public");
        seed_verified_node(conn, "HV-C6-FRESH", "HUMAN_VERIFIED", "shareable");
        let before: Vec<_> = ["AX-C6", "HV-C6-PUB", "HV-C6-FRESH"]
            .iter()
            .map(|u| node_state(conn, u))
            .collect();

        for sql in RESIDUAL_TAMPER_SQL {
            let err = conn.execute(sql, []).unwrap_err().to_string();
            assert!(err.contains("HITL_APPROVAL_REQUIRED"), "{sql}: {err}");
        }

        let after: Vec<_> = ["AX-C6", "HV-C6-PUB", "HV-C6-FRESH"]
            .iter()
            .map(|u| node_state(conn, u))
            .collect();
        assert_eq!(before, after, "unapproved residual updates must not mutate nodes");
        let revisions: i64 = conn
            .query_row("SELECT COUNT(*) FROM node_revisions", [], |r| r.get(0))
            .expect("revision count");
        assert_eq!(revisions, 0);
    }

    #[test]
    fn migration_v3_trigger_matches_frozen_schema_ddl() {
        let body = MIGRATION_003_GUARD_VERIFIED_HITL_RESIDUAL_COLUMNS_DDL
            .trim_start()
            .strip_prefix("DROP TRIGGER IF EXISTS trg_nodes_guard_verified_hitl;")
            .expect("drop prefix")
            .trim();
        assert!(crate::schema::CORTEX_SQLITE_DDL.contains(body));
    }

    #[test]
    fn guard_verified_hitl_blocks_unapproved_residual_column_updates() {
        let pool = SqlitePool::open_cortex_in_memory(1).expect("open cortex pool");
        let conn = pool.acquire().expect("acquire");
        assert_residual_tamper_blocked(&conn);
    }

    #[test]
    fn migration_v3_upgrades_legacy_v2_trigger_and_blocks_residual_updates() {
        let conn = Connection::open_in_memory().expect("open mem");
        crate::db::apply_connection_init_hook(&conn).expect("pragmas");
        conn.execute_batch(crate::schema::CORTEX_SQLITE_DDL).expect("ddl");
        conn.execute_batch(SCHEMA_MIGRATIONS_DDL).expect("mig table");
        conn.execute_batch(MIGRATION_001_HITL_APPROVALS_DDL).expect("mig 1");
        // Simulate a v3.5.0 database: migration 2 applied with its legacy (gapped) trigger.
        conn.execute_batch(MIGRATION_002_HARDEN_NODES_HITL_TRIGGERS_DDL).expect("mig 2");
        conn.execute_batch(
            "INSERT INTO schema_migrations (version, name, applied_at) VALUES
                (1, 'hitl_approvals', '2026-11-01T00:00:00Z'),
                (2, 'harden_nodes_hitl_triggers', '2026-11-01T00:00:00Z');",
        )
        .expect("mark v1+v2");

        assert_eq!(run_cortex_migrations(&conn).expect("upgrade to v3"), 1);
        assert_residual_tamper_blocked(&conn);
    }

    #[test]
    fn guard_verified_hitl_allows_approved_and_internal_mutations() {
        let pool = SqlitePool::open_cortex_in_memory(1).expect("open cortex pool");
        let conn = pool.acquire().expect("acquire");
        seed_verified_node(&conn, "AX-OK", "CONSTITUTIONAL", "public");
        seed_verified_node(&conn, "HV-OK", "HUMAN_VERIFIED", "public");
        seed_verified_node(&conn, "HV-DEP", "HUMAN_VERIFIED", "shareable");
        // Insert-time `wal_seq` assignment succeeded for verified rows.
        assert!(node_state(&conn, "AX-OK").2 > 0);

        // Approved MODIFY_CONSTITUTIONAL: model_id + review horizon + valid_from, with archive bump.
        approve(&conn, "MOD-AX-OK", "AX-OK", "MODIFY_CONSTITUTIONAL");
        let (_, rev0, wal0, _, _) = node_state(&conn, "AX-OK");
        conn.execute(
            "UPDATE nodes SET model_id = 'm2', review_horizon_days = 365, valid_from = '2026-02-01T00:00:00Z', updated_at = '2026-02-01T00:00:00Z' WHERE uid = 'AX-OK'",
            [],
        )
        .expect("approved model_id update");
        let (model, rev1, wal1, valid_from, _) = node_state(&conn, "AX-OK");
        assert_eq!(model, "m2");
        assert_eq!(rev1, rev0 + 1);
        assert!(wal1 > wal0);
        assert_eq!(valid_from, "2026-02-01T00:00:00Z");

        // Approved MODIFY_CONSTITUTIONAL: HUMAN_VERIFIED sensitivity narrowing.
        approve(&conn, "MOD-HV-OK", "HV-OK", "MODIFY_CONSTITUTIONAL");
        conn.execute(
            "UPDATE nodes SET sensitivity = 'local_only', valid_from = '2026-02-01T00:00:00Z', updated_at = '2026-02-01T00:00:00Z' WHERE uid = 'HV-OK'",
            [],
        )
        .expect("approved sensitivity narrowing");
        assert_eq!(node_state(&conn, "HV-OK").4, "local_only");

        // Approved DEPRECATE: stage + valid_from change passes, archive revision bumps rev/wal.
        approve(&conn, "DEP-HV", "HV-DEP", "DEPRECATE");
        let (_, rev_d0, _, _, _) = node_state(&conn, "HV-DEP");
        crate::db::deprecate_node(&conn, "HV-DEP", "2026-03-01T00:00:00Z", "retired")
            .expect("approved deprecate");
        assert_eq!(node_state(&conn, "HV-DEP").1, rev_d0 + 1);
    }
}
