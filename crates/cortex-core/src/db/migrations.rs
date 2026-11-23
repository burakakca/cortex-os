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
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaMigrationRecord {
    pub version: i64,
    pub name: String,
    pub applied_at: String,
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
        assert_eq!(migs.len(), 2);
        assert_eq!(migs[0].version, 1);
        assert_eq!(migs[0].name, "hitl_approvals");
        assert_eq!(migs[1].version, 2);
        assert_eq!(migs[1].name, "harden_nodes_hitl_triggers");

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
        assert_eq!(newly_applied, 1);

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
}
