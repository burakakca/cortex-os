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

struct MigrationSpec {
    version: i64,
    name: &'static str,
    ddl: &'static str,
}

const CORTEX_MIGRATIONS: &[MigrationSpec] = &[MigrationSpec {
    version: 1,
    name: "hitl_approvals",
    ddl: MIGRATION_001_HITL_APPROVALS_DDL,
}];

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
        assert_eq!(migs.len(), 1);
        assert_eq!(migs[0].version, 1);
        assert_eq!(migs[0].name, "hitl_approvals");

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
}
