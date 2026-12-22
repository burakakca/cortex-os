//! Crash-safe SQLite Schema v5 migration (`3.4.0-FINAL` -> `3.5.0-FINAL`, `PRAGMA user_version = 5`,
//! `ADR-0009` §1).
//!
//! Creates a verified `O_NOFOLLOW` `0600` Online Backup (`<db_dir>/backups/cortex-pre-v5-<utc-ts>.sqlite`)
//! before executing additive Schema v5 DDL and `trg_nodes_guard_verified_hitl` recreation, with
//! fail-closed auto-restore (`restore_pre_v5_backup`) on any DDL, trigger, FK, or integrity error.

#![forbid(unsafe_code)]

use crate::db::migrations::{
    io_err_to_sqlite, sqlite_table_exists, verify_sqlite_foreign_key_check,
    verify_sqlite_integrity_check,
};
use crate::fs_safe::verify_no_symlink_chain_full;
use crate::schema_v5::{
    MIGRATION_005_ADD_RELATED_CANDIDATES_JSON_SQL, MIGRATION_005_ADD_SUPERSEDES_UID_SQL,
    MIGRATION_005_GUARD_VERIFIED_HITL_TRIGGER_DDL, MIGRATION_005_SET_USER_VERSION_SQL,
    SHADOW_RULE_CANDIDATES_DDL,
};

const V5_SCHEMA_VERSION: &str = "3.5.0-FINAL";
use rusqlite::backup::Backup;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static V5_BACKUP_NONCE_SEQ: AtomicU64 = AtomicU64::new(1);

fn compact_utc_timestamp() -> String {
    let unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    crate::grants::format_unix_to_rfc3339_utc(unix).replace(['-', ':'], "")
}

fn ensure_private_backups_dir_nofollow(backups_dir: &Path) -> io::Result<()> {
    verify_no_symlink_chain_full(backups_dir)
        .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;
    let euid = cortex_sys::uid::current_euid();
    match fs::symlink_metadata(backups_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(backups_dir)?;
            fs::set_permissions(backups_dir, fs::Permissions::from_mode(0o700))?;
            Ok(())
        }
        Err(e) => Err(e),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != euid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing symlink, non-directory, or foreign-owned backups dir `{}`",
                        backups_dir.display()
                    ),
                ));
            }
            fs::set_permissions(backups_dir, fs::Permissions::from_mode(0o700))?;
            Ok(())
        }
    }
}

/// Create a verified `0600` (`O_NOFOLLOW`, ancestor-symlink & EUID checked) SQLite Online Backup
/// snapshot under `<db_dir>/backups/cortex-pre-v5-<utc-ts>.sqlite` before executing Migration v5
/// (`ADR-0009` §1, `security-stride #2`).
pub fn backup_sqlite_pre_v5(source_conn: &Connection, db_path: &Path) -> rusqlite::Result<PathBuf> {
    verify_no_symlink_chain_full(db_path)
        .map_err(|msg| io_err_to_sqlite(io::Error::new(io::ErrorKind::PermissionDenied, msg)))?;
    let db_dir = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let backups_dir = db_dir.join("backups");
    ensure_private_backups_dir_nofollow(&backups_dir).map_err(io_err_to_sqlite)?;

    let ts = compact_utc_timestamp();
    let euid = cortex_sys::uid::current_euid();
    let mut backup_path = backups_dir.join(format!("cortex-pre-v5-{ts}.sqlite"));
    for attempt in 0..64u64 {
        if attempt > 0 {
            let seq = V5_BACKUP_NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
            backup_path = backups_dir.join(format!("cortex-pre-v5-{ts}-{seq}.sqlite"));
        }
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&backup_path)
        {
            Ok(_created) => break,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(io_err_to_sqlite(e)),
        }
    }

    let meta = fs::symlink_metadata(&backup_path).map_err(io_err_to_sqlite)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.uid() != euid {
        let _ = fs::remove_file(&backup_path);
        return Err(io_err_to_sqlite(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pre-v5 backup target failed O_NOFOLLOW regular-file EUID verification",
        )));
    }
    fs::set_permissions(&backup_path, fs::Permissions::from_mode(0o600))
        .map_err(io_err_to_sqlite)?;

    let backup_res = (|| -> rusqlite::Result<()> {
        let mut dst_conn = Connection::open_with_flags(
            &backup_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        {
            let backup = Backup::new(source_conn, &mut dst_conn)?;
            backup.run_to_completion(100, Duration::from_millis(5), None)?;
        }
        verify_sqlite_integrity_check(&dst_conn)?;
        Ok(())
    })();
    if let Err(err) = backup_res {
        let _ = fs::remove_file(&backup_path);
        return Err(err);
    }

    fs::set_permissions(&backup_path, fs::Permissions::from_mode(0o600))
        .map_err(io_err_to_sqlite)?;
    Ok(backup_path)
}

/// Atomically restore `db_path` from a verified `0600` pre-v5 backup (`ADR-0009` §1 rollback).
pub fn restore_pre_v5_backup(db_path: &Path, backup_path: &Path) -> rusqlite::Result<()> {
    verify_no_symlink_chain_full(backup_path)
        .map_err(|msg| io_err_to_sqlite(io::Error::new(io::ErrorKind::PermissionDenied, msg)))?;
    verify_no_symlink_chain_full(db_path)
        .map_err(|msg| io_err_to_sqlite(io::Error::new(io::ErrorKind::PermissionDenied, msg)))?;

    let euid = cortex_sys::uid::current_euid();
    let bmeta = fs::symlink_metadata(backup_path).map_err(io_err_to_sqlite)?;
    if bmeta.file_type().is_symlink() || !bmeta.file_type().is_file() || bmeta.uid() != euid {
        return Err(io_err_to_sqlite(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pre-v5 backup path must be a regular non-symlink file owned by current EUID",
        )));
    }
    if let Ok(dmeta) = fs::symlink_metadata(db_path)
        && (dmeta.file_type().is_symlink() || !dmeta.file_type().is_file())
    {
        return Err(io_err_to_sqlite(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "target cortex.sqlite path must not be a symlink or non-regular file",
        )));
    }

    let src_conn = Connection::open_with_flags(
        backup_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    verify_sqlite_integrity_check(&src_conn)?;

    let seq = V5_BACKUP_NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        "{}.restore-v5.{}.{seq}.tmp",
        db_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("cortex.sqlite"),
        std::process::id(),
    );
    let tmp_path = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join(&tmp_name))
        .unwrap_or_else(|| PathBuf::from(&tmp_name));

    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)
        .map_err(io_err_to_sqlite)?;

    let stage_res = (|| -> rusqlite::Result<()> {
        let mut dst_conn = Connection::open_with_flags(
            &tmp_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        {
            let backup = Backup::new(&src_conn, &mut dst_conn)?;
            backup.run_to_completion(100, Duration::from_millis(5), None)?;
        }
        verify_sqlite_integrity_check(&dst_conn)?;
        Ok(())
    })();

    if let Err(err) = stage_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    drop(src_conn);

    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))
        .map_err(io_err_to_sqlite)?;

    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let _ = fs::remove_file(PathBuf::from(wal_os));
    let mut shm_os = db_path.as_os_str().to_os_string();
    shm_os.push("-shm");
    let _ = fs::remove_file(PathBuf::from(shm_os));

    fs::rename(&tmp_path, db_path).map_err(io_err_to_sqlite)?;
    Ok(())
}

fn pending_hitl_columns(conn: &Connection) -> rusqlite::Result<HashSet<String>> {
    let mut stmt = conn.prepare("PRAGMA table_info(pending_hitl_mutations);")?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(1))?;
    let mut cols = HashSet::new();
    for r in rows {
        cols.insert(r?);
    }
    Ok(cols)
}

/// Strictly read-only check determining whether any Schema v5 table, column, or trigger update
/// is missing from `cortex.sqlite`.
pub(crate) fn needs_v5_schema_upgrade(conn: &Connection) -> rusqlite::Result<bool> {
    let has_shadow = sqlite_table_exists(conn, "shadow_rule_candidates")?;
    let hitl_v5_ok = if sqlite_table_exists(conn, "pending_hitl_mutations")? {
        let cols = pending_hitl_columns(conn)?;
        cols.contains("supersedes_uid") && cols.contains("related_candidates_json")
    } else {
        true
    };
    let trg_v5_ok = if sqlite_table_exists(conn, "nodes")? {
        let trg_sql: Option<String> = conn
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = 'trg_nodes_guard_verified_hitl'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        trg_sql.is_some_and(|sql| sql.contains("supersedes_uid"))
    } else {
        true
    };
    Ok(!(has_shadow && hitl_v5_ok && trg_v5_ok))
}

/// Execute additive Schema v5 DDL, trigger recreation, metadata bump (`"3.5.0-FINAL"` /
/// `PRAGMA user_version = 5`), and in-transaction FK/integrity checks (`ADR-0009` §1).
///
/// Caller MUST hold an active `BEGIN IMMEDIATE` transaction (or `SAVEPOINT`). Zero `DROP TABLE`
/// statements are executed (`node_access_counts` and `outbox_queue` stay dormant until `v4.0.0`).
pub(crate) fn execute_v5_migration_steps_in_tx(conn: &Connection) -> rusqlite::Result<()> {
    // 1. Create Tier-2 `shadow_rule_candidates` table & `(namespace, expires_at)` index.
    conn.execute_batch(SHADOW_RULE_CANDIDATES_DDL)?;

    // 2. Idempotently add nullable `supersedes_uid` & `related_candidates_json` to `pending_hitl_mutations`.
    if sqlite_table_exists(conn, "pending_hitl_mutations")? {
        let cols = pending_hitl_columns(conn)?;
        if !cols.contains("supersedes_uid") {
            conn.execute_batch(MIGRATION_005_ADD_SUPERSEDES_UID_SQL)?;
        }
        if !cols.contains("related_candidates_json") {
            conn.execute_batch(MIGRATION_005_ADD_RELATED_CANDIDATES_JSON_SQL)?;
        }
    }

    // 3. Recreate `trg_nodes_guard_verified_hitl` allowing `HUMAN_VERIFIED` `ACTIVE -> DEPRECATED`
    //    via `APPROVED` `PROMOTE_TEACH_RULE` (`supersedes_uid = OLD.uid`), while keeping
    //    `CONSTITUTIONAL` strictly immune.
    if sqlite_table_exists(conn, "nodes")? {
        conn.execute_batch(MIGRATION_005_GUARD_VERIFIED_HITL_TRIGGER_DDL)?;
    }

    // 4. Advance `cortex_meta.schema_version` to `"3.5.0-FINAL"` and `PRAGMA user_version = 5`.
    if sqlite_table_exists(conn, "cortex_meta")? {
        conn.execute(
            "UPDATE cortex_meta SET schema_version = ?1 WHERE id = 1",
            params![V5_SCHEMA_VERSION],
        )?;
    }
    conn.execute_batch(MIGRATION_005_SET_USER_VERSION_SQL)?;

    // 5. Verify FK and database integrity before commit.
    verify_sqlite_foreign_key_check(conn)?;
    verify_sqlite_integrity_check(conn)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::migrations::{
        MIGRATION_004_V4_TRIGGERS_AND_INDEXES_DDL, SCHEMA_MIGRATIONS_DDL, list_applied_migrations,
        record_hitl_approval, run_cortex_migrations, sqlite_user_version,
    };
    use crate::db::{SqlitePool, read_cortex_meta};
    use std::os::unix::fs::symlink;

    fn seed_genuine_v4_db(db_path: &Path) {
        let conn = Connection::open(db_path).expect("open v4 db");
        crate::db::apply_connection_init_hook(&conn).expect("pragmas");
        conn.execute_batch(
            "PRAGMA auto_vacuum = INCREMENTAL;
             CREATE TABLE cortex_meta (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 schema_version TEXT NOT NULL,
                 model_id TEXT NOT NULL,
                 next_wal_seq INTEGER NOT NULL DEFAULT 1,
                 snapshot_epoch INTEGER NOT NULL DEFAULT 0
             );
             INSERT INTO cortex_meta (id, schema_version, model_id, next_wal_seq, snapshot_epoch)
             VALUES (1, '3.4.0-FINAL', 'multilingual-e5-small-v1-candle-f16', 10, 3);

             CREATE TABLE nodes (
                 rowid_id INTEGER PRIMARY KEY AUTOINCREMENT,
                 uid TEXT NOT NULL,
                 namespace TEXT NOT NULL,
                 node_type TEXT NOT NULL CHECK (node_type IN ('DECISION','RULE','AXIOM','CONVENTION','GOTCHA','ANTI_PATTERN')),
                 title TEXT NOT NULL,
                 body TEXT NOT NULL,
                 reversibility TEXT NOT NULL CHECK (reversibility IN ('one_way_door','two_way_door')),
                 epistemic_status TEXT NOT NULL CHECK (epistemic_status IN ('PROVISIONAL','HUMAN_VERIFIED','CONSTITUTIONAL')),
                 stage_status TEXT NOT NULL CHECK (stage_status IN ('ACTIVE','DEPRECATED','ARCHIVED')),
                 sensitivity TEXT NOT NULL DEFAULT 'local_only' CHECK (sensitivity IN ('public','shareable','local_only')),
                 model_id TEXT NOT NULL,
                 rev_seq INTEGER NOT NULL DEFAULT 1,
                 wal_seq INTEGER NOT NULL DEFAULT 0,
                 valid_from TEXT NOT NULL,
                 valid_until TEXT,
                 origin_trace_id TEXT,
                 review_horizon_days INTEGER NOT NULL DEFAULT 180,
                 change_reason TEXT,
                 created_at TEXT NOT NULL,
                 updated_at TEXT NOT NULL,
                 UNIQUE(namespace, uid)
             );
             CREATE TABLE pending_hitl_mutations (
                 mutation_id TEXT PRIMARY KEY,
                 target_namespace TEXT NOT NULL DEFAULT '',
                 target_uid TEXT NOT NULL,
                 target_rev_seq INTEGER NOT NULL,
                 requested_action TEXT NOT NULL CHECK (
                     requested_action IN ('DEPRECATE','ARCHIVE','DEMOTE','MODIFY_CONSTITUTIONAL','PROMOTE_TEACH_RULE')
                 ),
                 status TEXT NOT NULL CHECK (status IN ('PENDING','APPROVED','REJECTED','EXPIRED')),
                 actor TEXT NOT NULL,
                 reason TEXT NOT NULL,
                 created_at TEXT NOT NULL,
                 resolved_at TEXT
             );
             CREATE TABLE hitl_approvals (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 mutation_id TEXT NOT NULL,
                 reviewer_id TEXT NOT NULL,
                 channel TEXT NOT NULL,
                 signature TEXT,
                 approved_at TEXT NOT NULL,
                 UNIQUE(mutation_id, reviewer_id)
             );
             CREATE TABLE node_revisions (
                 namespace TEXT NOT NULL DEFAULT '',
                 node_uid TEXT NOT NULL,
                 rev_seq INTEGER NOT NULL,
                 title TEXT NOT NULL,
                 body TEXT NOT NULL,
                 reversibility TEXT NOT NULL CHECK (reversibility IN ('one_way_door','two_way_door')),
                 epistemic_status TEXT NOT NULL,
                 stage_status TEXT NOT NULL,
                 sensitivity TEXT NOT NULL CHECK (sensitivity IN ('public','shareable','local_only')),
                 model_id TEXT NOT NULL,
                 valid_from TEXT NOT NULL,
                 valid_until TEXT NOT NULL,
                 wal_seq INTEGER NOT NULL,
                 change_reason TEXT NOT NULL,
                 archived_at TEXT NOT NULL,
                 PRIMARY KEY (namespace, node_uid, rev_seq),
                 FOREIGN KEY (namespace, node_uid) REFERENCES nodes(namespace, uid),
                 CHECK (valid_until > valid_from)
             );
             CREATE VIRTUAL TABLE nodes_fts USING fts5(
                 uid UNINDEXED, namespace UNINDEXED, title, body,
                 content='nodes', content_rowid='rowid_id',
                 tokenize='unicode61 remove_diacritics 2'
             );
             CREATE TABLE edges (
                 edge_id TEXT PRIMARY KEY,
                 namespace TEXT NOT NULL DEFAULT '',
                 src_uid TEXT NOT NULL,
                 dst_uid TEXT NOT NULL,
                 relation TEXT NOT NULL CHECK (relation IN ('SUPERSEDES','DEPENDS_ON','CONFLICTS_WITH','DERIVES_FROM','GOVERNED_BY')),
                 weight REAL NOT NULL DEFAULT 1.0,
                 stage_status TEXT NOT NULL CHECK (stage_status IN ('ACTIVE','DEPRECATED')),
                 rev_seq INTEGER NOT NULL DEFAULT 1,
                 wal_seq INTEGER NOT NULL DEFAULT 0,
                 valid_from TEXT NOT NULL,
                 valid_until TEXT,
                 change_reason TEXT,
                 updated_at TEXT NOT NULL
             );
             CREATE TABLE edge_revisions (
                 edge_id TEXT NOT NULL REFERENCES edges(edge_id),
                 rev_seq INTEGER NOT NULL,
                 relation TEXT NOT NULL,
                 weight REAL NOT NULL,
                 stage_status TEXT NOT NULL,
                 valid_from TEXT NOT NULL,
                 valid_until TEXT NOT NULL,
                 wal_seq INTEGER NOT NULL,
                 change_reason TEXT NOT NULL,
                 archived_at TEXT NOT NULL,
                 PRIMARY KEY (edge_id, rev_seq),
                 CHECK (valid_until > valid_from)
             );
             CREATE TABLE node_access_counts (
                 rowid_id INTEGER PRIMARY KEY,
                 access_count INTEGER NOT NULL DEFAULT 0 CHECK (access_count >= 0),
                 updated_at TEXT NOT NULL
             );
             CREATE TABLE outbox_queue (
                 outbox_id TEXT PRIMARY KEY,
                 namespace TEXT NOT NULL,
                 event_type TEXT NOT NULL CHECK (event_type IN ('NOVELTY_QUEUE','MUTATION_QUEUE','RULE_CANDIDATE')),
                 payload_json TEXT NOT NULL,
                 sensitivity TEXT NOT NULL CHECK (sensitivity IN ('public','shareable','local_only')),
                 origin_trace_id TEXT,
                 status TEXT NOT NULL CHECK (status IN ('PENDING','PROCESSING','COMPLETED','FAILED')),
                 attempts INTEGER NOT NULL DEFAULT 0,
                 created_at TEXT NOT NULL,
                 updated_at TEXT NOT NULL
             );",
        )
        .expect("v4 tables");
        conn.execute_batch(SCHEMA_MIGRATIONS_DDL).expect("schema_migrations");
        conn.execute_batch(MIGRATION_004_V4_TRIGGERS_AND_INDEXES_DDL)
            .expect("v4 triggers");
        conn.execute_batch(
            "INSERT INTO schema_migrations VALUES
                (1, 'hitl_approvals', '2026-01-01T00:00:00Z'),
                (2, 'harden_nodes_hitl_triggers', '2026-01-01T00:00:00Z'),
                (3, 'guard_verified_hitl_residual_columns', '2026-01-01T00:00:00Z'),
                (4, 'namespace_scoped_nodes_v4', '2026-01-01T00:00:00Z');
             PRAGMA user_version = 4;",
        )
        .expect("mark v4");

        record_hitl_approval(
            &conn,
            "INSERT:ws:v4:AX-001",
            "genesis",
            "constitution_seed",
            Some("seed"),
            "2026-01-01T00:00:00Z",
        )
        .expect("seed ax approval");
        record_hitl_approval(
            &conn,
            "INSERT:ws:v4:RULE-OLD",
            "human",
            "tty_pin_verified",
            Some("pin"),
            "2026-01-01T00:00:00Z",
        )
        .expect("seed hv approval");

        conn.execute_batch(
            "INSERT INTO nodes (
                 uid, namespace, node_type, title, body, reversibility,
                 epistemic_status, stage_status, sensitivity, model_id,
                 valid_from, created_at, updated_at
             ) VALUES
                 ('AX-001', 'ws:v4', 'AXIOM', 'Constitutional Axiom', 'Never bypass auth.', 'one_way_door',
                  'CONSTITUTIONAL', 'ACTIVE', 'public', 'multilingual-e5-small-v1-candle-f16',
                  '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'),
                 ('RULE-OLD', 'ws:v4', 'RULE', 'Old Timeout Rule', 'Use 5s timeout.', 'two_way_door',
                  'HUMAN_VERIFIED', 'ACTIVE', 'shareable', 'multilingual-e5-small-v1-candle-f16',
                  '2026-01-02T00:00:00Z', '2026-01-02T00:00:00Z', '2026-01-02T00:00:00Z'),
                 ('RULE-NEW', 'ws:v4', 'RULE', 'New Timeout Rule', 'Use 30s timeout.', 'two_way_door',
                  'PROVISIONAL', 'ACTIVE', 'local_only', 'multilingual-e5-small-v1-candle-f16',
                  '2026-01-03T00:00:00Z', '2026-01-03T00:00:00Z', '2026-01-03T00:00:00Z');
             INSERT INTO pending_hitl_mutations (
                 mutation_id, target_namespace, target_uid, target_rev_seq, requested_action,
                 status, actor, reason, created_at
             ) VALUES (
                 'MUT-V4-EXISTING', 'ws:v4', 'RULE-NEW', 1, 'PROMOTE_TEACH_RULE',
                 'PENDING', 'agent', 'existing v4 pending row', '2026-01-03T00:00:00Z'
             );",
        )
        .expect("seed v4 rows");
    }

    #[test]
    fn v4_to_v5_migration_creates_0600_backup_preserves_data_is_idempotent_and_guards_constitutional() {
        let dir = std::env::temp_dir().join(format!("cx_mig_v5_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let db_path = dir.join("cortex.sqlite");
        seed_genuine_v4_db(&db_path);

        let pool = SqlitePool::open_cortex(&db_path, 2).expect("open & migrate v4->v5");

        let backups_dir = dir.join("backups");
        let v5_backups: Vec<PathBuf> = fs::read_dir(&backups_dir)
            .expect("backups dir")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.starts_with("cortex-pre-v5-") && n.ends_with(".sqlite"))
            })
            .collect();
        assert_eq!(v5_backups.len(), 1, "expected exactly 1 pre-v5 backup");
        let backup_path = &v5_backups[0];
        let mode = fs::symlink_metadata(backup_path)
            .expect("stat backup")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "pre-v5 backup must be 0600");

        // Verify v4 backup was NOT unnecessarily triggered.
        let v4_backups: Vec<PathBuf> = fs::read_dir(&backups_dir)
            .expect("backups dir")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.starts_with("cortex-pre-v4-"))
            })
            .collect();
        assert!(v4_backups.is_empty(), "v4->v5 must not create pre-v4 backup");

        {
            let conn = pool.acquire().expect("conn");
            let meta = read_cortex_meta(&conn).expect("meta");
            assert_eq!(meta.schema_version, "3.6.0");
            assert_eq!(sqlite_user_version(&conn).expect("uv"), 6);
            assert!(sqlite_table_exists(&conn, "shadow_rule_candidates").expect("shadow exists"));
            assert!(sqlite_table_exists(&conn, "adr_amendments").expect("amendments exists"));
            assert!(sqlite_table_exists(&conn, "adr_epistemic_meta").expect("meta exists"));
            assert!(sqlite_table_exists(&conn, "node_access_counts").expect("dormant table kept"));
            assert!(sqlite_table_exists(&conn, "outbox_queue").expect("dormant outbox kept"));

            let migs = list_applied_migrations(&conn).expect("migs");
            assert_eq!(migs.len(), 6);
            assert_eq!(migs[4].version, 5);
            assert_eq!(migs[4].name, "schema_v5_shadow_and_supersedes");
            assert_eq!(migs[5].version, 6);
            assert_eq!(migs[5].name, "schema_v6_adr_amendments_and_epistemic_meta");

            // Existing pending mutation row preserved with NULL v5 columns.
            let mut_row = crate::db::get_hitl_mutation_row(&conn, "MUT-V4-EXISTING")
                .expect("get row")
                .expect("row present");
            assert_eq!(mut_row.target_uid, "RULE-NEW");
            assert_eq!(mut_row.supersedes_uid, None);
            assert_eq!(mut_row.related_candidates_json, None);

            // Idempotent re-run is a strict no-op (0 newly applied, no extra backup files).
            assert_eq!(run_cortex_migrations(&conn).expect("idempotent v5"), 0);

            // Trigger contract test 1: CONSTITUTIONAL node MUST REJECT PROMOTE_TEACH_RULE supersession!
            conn.execute(
                "INSERT INTO pending_hitl_mutations (
                     mutation_id, target_namespace, target_uid, target_rev_seq, requested_action,
                     status, actor, reason, created_at, supersedes_uid
                 ) VALUES (
                     'MUT-TRY-SUP-AX', 'ws:v4', 'RULE-NEW', 1, 'PROMOTE_TEACH_RULE',
                     'APPROVED', 'attacker', 'try supersede axiom', '2026-01-04T00:00:00Z', 'AX-001'
                 )",
                [],
            )
            .expect("insert approved mutation targeting AX-001 as supersedes_uid");
            let ax_err = conn
                .execute(
                    "UPDATE nodes SET stage_status = 'DEPRECATED', valid_from = '2026-01-05T00:00:00Z',
                     updated_at = '2026-01-05T00:00:00Z' WHERE namespace = 'ws:v4' AND uid = 'AX-001'",
                    [],
                )
                .expect_err("CONSTITUTIONAL node must remain immune to PROMOTE_TEACH_RULE supersession")
                .to_string();
            assert!(ax_err.contains("HITL_APPROVAL_REQUIRED"), "{ax_err}");

            // Trigger contract test 2: HUMAN_VERIFIED ACTIVE -> DEPRECATED IS allowed when backed
            // by an APPROVED PROMOTE_TEACH_RULE with `m.supersedes_uid = OLD.uid AND m.target_uid != OLD.uid`.
            conn.execute(
                "UPDATE pending_hitl_mutations
                 SET status = 'APPROVED', resolved_at = '2026-01-05T00:00:00Z', supersedes_uid = 'RULE-OLD'
                 WHERE mutation_id = 'MUT-V4-EXISTING'",
                [],
            )
            .expect("approve with supersedes_uid");
            conn.execute(
                "UPDATE nodes SET stage_status = 'DEPRECATED', valid_from = '2026-01-05T00:00:00Z',
                 change_reason = 'superseded by RULE-NEW', updated_at = '2026-01-05T00:00:00Z'
                 WHERE namespace = 'ws:v4' AND uid = 'RULE-OLD'",
                [],
            )
            .expect("HUMAN_VERIFIED ACTIVE -> DEPRECATED allowed via APPROVED PROMOTE_TEACH_RULE supersession");
            let old_rec = crate::db::get_node_by_namespace_and_uid(&conn, "ws:v4", "RULE-OLD")
                .expect("get old")
                .expect("old exists");
            assert_eq!(old_rec.stage_status, crate::schema::StageStatus::Deprecated);
            assert_eq!(old_rec.rev_seq, 2, "trg_nodes_archive_revision must archive old revision");
        }
        drop(pool);

        // Restore pre-v5 backup restores exact v4 database (`3.4.0-FINAL`, `user_version = 4`).
        restore_pre_v5_backup(&db_path, backup_path).expect("restore pre-v5");
        {
            let restored = Connection::open(&db_path).expect("open restored");
            verify_sqlite_integrity_check(&restored).expect("restored ok");
            let meta = read_cortex_meta(&restored).expect("restored meta");
            assert_eq!(meta.schema_version, "3.4.0-FINAL");
            assert_eq!(sqlite_user_version(&restored).expect("restored uv"), 4);
            assert!(!sqlite_table_exists(&restored, "shadow_rule_candidates").expect("no shadow"));
        }

        // Symlinked backups directory fails closed BEFORE migration!
        let sym_dir = dir.join("sym_test");
        let real_target = dir.join("real_backups");
        fs::create_dir_all(&sym_dir).expect("mkdir sym_test");
        fs::create_dir_all(&real_target).expect("mkdir real_backups");
        let sym_db = sym_dir.join("cortex.sqlite");
        seed_genuine_v4_db(&sym_db);
        symlink(&real_target, sym_dir.join("backups")).expect("symlink backups");
        let sym_err = SqlitePool::open_cortex(&sym_db, 1)
            .err()
            .expect("symlinked backups dir must fail closed")
            .to_string();
        assert!(sym_err.contains("POLICY_TAMPER_DETECTED") || sym_err.contains("symlink"), "{sym_err}");

        let _ = fs::remove_dir_all(&dir);
    }
}
