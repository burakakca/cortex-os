//! Crash-safe SQLite Schema v6 migration (`"3.5.0-FINAL"` -> `"3.6.0"`, `PRAGMA user_version = 6`,
//! `ADR-20261222-BD73E9` §3).
//!
//! Creates a verified `O_NOFOLLOW` `0600` Online Backup (`<db_dir>/backups/cortex-pre-v6-<utc-ts>.sqlite`)
//! before executing strictly additive Schema v6 DDL (`adr_amendments`, `adr_amendment_revisions`,
//! `adr_epistemic_meta`), with fail-closed auto-restore (`restore_pre_v6_backup`) on any DDL,
//! trigger, FK, or integrity error.

#![forbid(unsafe_code)]

use crate::db::migrations::{
    io_err_to_sqlite, sqlite_table_exists, verify_sqlite_foreign_key_check,
    verify_sqlite_integrity_check,
};
use crate::fs_safe::verify_no_symlink_chain_full;
use crate::schema::CORTEX_SCHEMA_VERSION;
use crate::schema_v6::{MIGRATION_006_SET_USER_VERSION_SQL, SCHEMA_V6_DDL};
use rusqlite::backup::Backup;
use rusqlite::{Connection, OpenFlags, params};
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static V6_BACKUP_NONCE_SEQ: AtomicU64 = AtomicU64::new(1);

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
/// snapshot under `<db_dir>/backups/cortex-pre-v6-<utc-ts>.sqlite` before executing Migration v6.
pub fn backup_sqlite_pre_v6(source_conn: &Connection, db_path: &Path) -> rusqlite::Result<PathBuf> {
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
    let mut backup_path = backups_dir.join(format!("cortex-pre-v6-{ts}.sqlite"));
    let mut created = false;
    for attempt in 0..64u64 {
        if attempt > 0 {
            let seq = V6_BACKUP_NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
            backup_path = backups_dir.join(format!("cortex-pre-v6-{ts}-{seq}.sqlite"));
        }
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&backup_path)
        {
            Ok(_created) => {
                created = true;
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(io_err_to_sqlite(e)),
        }
    }
    if !created {
        return Err(io_err_to_sqlite(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "exhausted 64 unique pre-v6 backup filename attempts",
        )));
    }

    let meta = fs::symlink_metadata(&backup_path).map_err(io_err_to_sqlite)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.uid() != euid {
        let _ = fs::remove_file(&backup_path);
        return Err(io_err_to_sqlite(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pre-v6 backup target failed O_NOFOLLOW regular-file EUID verification",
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

/// Atomically restore `db_path` from a verified `0600` pre-v6 backup.
pub fn restore_pre_v6_backup(db_path: &Path, backup_path: &Path) -> rusqlite::Result<()> {
    verify_no_symlink_chain_full(backup_path)
        .map_err(|msg| io_err_to_sqlite(io::Error::new(io::ErrorKind::PermissionDenied, msg)))?;
    verify_no_symlink_chain_full(db_path)
        .map_err(|msg| io_err_to_sqlite(io::Error::new(io::ErrorKind::PermissionDenied, msg)))?;

    let euid = cortex_sys::uid::current_euid();
    let bmeta = fs::symlink_metadata(backup_path).map_err(io_err_to_sqlite)?;
    if bmeta.file_type().is_symlink() || !bmeta.file_type().is_file() || bmeta.uid() != euid {
        return Err(io_err_to_sqlite(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pre-v6 backup path must be a regular non-symlink file owned by current EUID",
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

    let seq = V6_BACKUP_NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        "{}.restore-v6.{}.{seq}.tmp",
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

/// Strictly read-only check determining whether any Schema v6 table or required trigger
/// is missing from `cortex.sqlite`.
pub(crate) fn needs_v6_schema_upgrade(conn: &Connection) -> rusqlite::Result<bool> {
    let has_amendments = sqlite_table_exists(conn, "adr_amendments")?;
    let has_revisions = sqlite_table_exists(conn, "adr_amendment_revisions")?;
    let has_meta = sqlite_table_exists(conn, "adr_epistemic_meta")?;
    let has_archive_trg: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND name = 'trg_adr_amendments_archive_revision')",
        [],
        |r| r.get(0),
    )?;
    Ok(!(has_amendments && has_revisions && has_meta && has_archive_trg))
}

/// Execute strictly additive Schema v6 DDL, advance `cortex_meta.schema_version` to `"3.6.0"`
/// and `PRAGMA user_version = 6`, and verify FK + database integrity before commit.
pub(crate) fn execute_v6_migration_steps_in_tx(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(SCHEMA_V6_DDL)?;
    if sqlite_table_exists(conn, "cortex_meta")? {
        conn.execute(
            "UPDATE cortex_meta SET schema_version = ?1 WHERE id = 1",
            params![CORTEX_SCHEMA_VERSION],
        )?;
    }
    conn.execute_batch(MIGRATION_006_SET_USER_VERSION_SQL)?;
    verify_sqlite_foreign_key_check(conn)?;
    verify_sqlite_integrity_check(conn)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::adr_epistemic_ops::{
        soft_deprecate_adr_amendment, upsert_adr_amendment_active, upsert_adr_epistemic_meta,
    };
    use crate::db::migrations::{
        list_applied_migrations, run_cortex_migrations, sqlite_user_version,
    };
    use crate::db::{SqlitePool, read_cortex_meta};
    use crate::schema_v6::AdrAmendmentOrigin;
    use std::os::unix::fs::symlink;

    fn seed_genuine_v5_db(db_path: &Path) {
        let conn = Connection::open(db_path).expect("open v5 db");
        crate::db::apply_connection_init_hook(&conn).expect("pragmas");
        conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL;")
            .expect("auto_vacuum");
        conn.execute_batch(crate::schema::CORTEX_SQLITE_DDL)
            .expect("v4 ddl");
        conn.execute_batch(crate::schema_v5::SHADOW_RULE_CANDIDATES_DDL)
            .expect("v5 shadow");
        conn.execute_batch(crate::schema_v5::MIGRATION_005_GUARD_VERIFIED_HITL_TRIGGER_DDL)
            .expect("v5 trigger");
        conn.execute_batch(crate::db::migrations::SCHEMA_MIGRATIONS_DDL)
            .expect("schema_migrations");
        conn.execute_batch(
            "INSERT INTO cortex_meta (id, schema_version, model_id, next_wal_seq, snapshot_epoch)
             VALUES (1, '3.5.0-FINAL', 'multilingual-e5-small-v1-candle-f16', 12, 4);
             INSERT INTO schema_migrations (version, name, applied_at) VALUES
               (1, 'hitl_approvals', '2026-01-01T00:00:00Z'),
               (2, 'harden_nodes_hitl_triggers', '2026-01-01T00:00:00Z'),
               (3, 'guard_verified_hitl_residual_columns', '2026-01-01T00:00:00Z'),
               (4, 'namespace_scoped_nodes_v4', '2026-01-01T00:00:00Z'),
               (5, 'schema_v5_shadow_and_supersedes', '2026-01-02T00:00:00Z');
             INSERT INTO hitl_approvals (mutation_id, reviewer_id, channel, approved_at) VALUES
               ('INSERT:ws:v5:ADR-0001', 'alice', 'tty_pin_verified', '2026-01-02T00:00:00Z'),
               ('INSERT:ws:v5:ADR-0002', 'alice', 'tty_pin_verified', '2026-01-02T00:00:00Z');
             INSERT INTO nodes (
                 uid, namespace, node_type, title, body, reversibility, epistemic_status,
                 stage_status, sensitivity, model_id, rev_seq, valid_from,
                 created_at, updated_at
             ) VALUES
               ('ADR-0001', 'ws:v5', 'DECISION', 'Base Decision', 'Keep baseline contract.',
                'one_way_door', 'HUMAN_VERIFIED', 'ACTIVE', 'public',
                'multilingual-e5-small-v1-candle-f16', 1, '2026-01-02T00:00:00Z',
                '2026-01-02T00:00:00Z', '2026-01-02T00:00:00Z'),
               ('ADR-0002', 'ws:v5', 'DECISION', 'Narrow Amendment', 'Refine clause 2.',
                'two_way_door', 'HUMAN_VERIFIED', 'ACTIVE', 'public',
                'multilingual-e5-small-v1-candle-f16', 1, '2026-01-02T00:01:00Z',
                '2026-01-02T00:01:00Z', '2026-01-02T00:01:00Z');
             PRAGMA user_version = 5;",
        )
        .expect("seed genuine v5 db");
    }

    #[test]
    fn migration_v5_to_v6_backs_up_upgrades_enforces_triggers_and_restores_exact_v5() {
        let dir = std::env::temp_dir().join(format!(
            "cortex-mig-v6-{}-{}",
            std::process::id(),
            compact_utc_timestamp()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let db_path = dir.join("cortex.sqlite");
        seed_genuine_v5_db(&db_path);

        let pool = SqlitePool::open_cortex(&db_path, 2).expect("open & migrate v5 -> v6");
        let backups_dir = dir.join("backups");
        let v6_backups: Vec<PathBuf> = fs::read_dir(&backups_dir)
            .expect("backups dir")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.starts_with("cortex-pre-v6-") && n.ends_with(".sqlite"))
            })
            .collect();
        assert_eq!(v6_backups.len(), 1, "expected exactly 1 pre-v6 backup");
        let backup_path = &v6_backups[0];
        let mode = fs::symlink_metadata(backup_path)
            .expect("stat backup")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "pre-v6 backup must be mode 0600");

        {
            let conn = pool.acquire().expect("conn");
            let meta = read_cortex_meta(&conn).expect("meta");
            assert_eq!(meta.schema_version, "3.6.0");
            assert_eq!(sqlite_user_version(&conn).expect("uv"), 6);
            assert!(sqlite_table_exists(&conn, "adr_amendments").expect("adr_amendments"));
            assert!(sqlite_table_exists(&conn, "adr_amendment_revisions").expect("revisions"));
            assert!(sqlite_table_exists(&conn, "adr_epistemic_meta").expect("meta"));
            assert_eq!(run_cortex_migrations(&conn).expect("idempotent v6"), 0);

            let migs = list_applied_migrations(&conn).expect("migs");
            assert_eq!(migs.len(), 6);
            assert_eq!(migs[5].version, 6);
            assert_eq!(migs[5].name, "schema_v6_adr_amendments_and_epistemic_meta");

            // Insert active amendment, verify physical delete forbidden, soft-deprecate, verify append-only revision.
            let am = upsert_adr_amendment_active(
                &conn,
                "ws:v5",
                "ADR-0002",
                "ADR-0001",
                AdrAmendmentOrigin::Frontmatter,
                "2026-01-03T00:00:00Z",
                "initial frontmatter amend",
            )
            .expect("insert amendment");
            assert!(am.wal_seq >= 12);
            assert_eq!(am.origin, AdrAmendmentOrigin::Frontmatter);

            // Monotonic origin: DB-only upsert must NOT downgrade `'frontmatter'` to `'cli_db'`.
            let kept = upsert_adr_amendment_active(
                &conn,
                "ws:v5",
                "ADR-0002",
                "ADR-0001",
                AdrAmendmentOrigin::CliDb,
                "2026-01-03T00:01:00Z",
                "cli_db replay",
            )
            .expect("keep frontmatter origin");
            assert_eq!(kept.origin, AdrAmendmentOrigin::Frontmatter);
            assert_eq!(kept.wal_seq, am.wal_seq, "no-op upsert must cause zero WAL churn");

            // Physical DELETE on adr_amendments must fail closed.
            let del_err = conn
                .execute(
                    "DELETE FROM adr_amendments WHERE namespace = 'ws:v5' AND src_uid = 'ADR-0002'",
                    [],
                )
                .expect_err("physical delete on adr_amendments must fail")
                .to_string();
            assert!(del_err.contains("PHYSICAL_DELETE_FORBIDDEN"), "{del_err}");

            // Soft-deprecate archives prior revision; revision is immutable and cannot be deleted.
            let dep = soft_deprecate_adr_amendment(
                &conn,
                "ws:v5",
                "ADR-0002",
                "ADR-0001",
                "2026-01-03T00:02:00Z",
                "removed from frontmatter",
            )
            .expect("soft deprecate")
            .expect("row");
            assert_eq!(dep.rev_seq, 2);
            assert!(dep.wal_seq > am.wal_seq);

            let rev_upd_err = conn
                .execute(
                    "UPDATE adr_amendment_revisions SET change_reason = 'tampered' WHERE namespace = 'ws:v5'",
                    [],
                )
                .expect_err("revision update must fail")
                .to_string();
            assert!(rev_upd_err.contains("APPEND_ONLY_REVISION_IMMUTABLE"), "{rev_upd_err}");

            let rev_del_err = conn
                .execute(
                    "DELETE FROM adr_amendment_revisions WHERE namespace = 'ws:v5'",
                    [],
                )
                .expect_err("revision delete must fail")
                .to_string();
            assert!(rev_del_err.contains("PHYSICAL_DELETE_FORBIDDEN"), "{rev_del_err}");

            // Epistemic meta upsert preserves pre-provisioned lifecycle columns & avoids WAL churn on no-op.
            let m1 = upsert_adr_epistemic_meta(
                &conn,
                "ws:v5",
                "ADR-0001",
                &["assumption a".to_string()],
                &["revisit a".to_string()],
                &["tests/**".to_string()],
                &["AX-001-RAW-SQL-RS".to_string()],
                "2026-01-03T00:03:00Z",
            )
            .expect("meta upsert 1")
            .expect("meta present");
            conn.execute(
                "UPDATE adr_epistemic_meta SET last_reviewed_at = '2026-01-04T00:00:00Z', contest_status = 'contested', contest_reason = 'audit' WHERE namespace = 'ws:v5' AND uid = 'ADR-0001'",
                [],
            )
            .expect("seed lifecycle cols");
            let m_after_lc = crate::db::adr_epistemic_ops::get_adr_epistemic_meta(&conn, "ws:v5", "ADR-0001")
                .expect("get meta")
                .expect("exists");
            let m2 = upsert_adr_epistemic_meta(
                &conn,
                "ws:v5",
                "ADR-0001",
                &["assumption a".to_string()],
                &["revisit a".to_string()],
                &["tests/**".to_string()],
                &["AX-001-RAW-SQL-RS".to_string()],
                "2026-01-05T00:00:00Z",
            )
            .expect("noop meta upsert")
            .expect("exists");
            assert_eq!(m2.wal_seq, m_after_lc.wal_seq, "no-op meta upsert must not bump wal_seq");
            assert_eq!(m2.last_reviewed_at.as_deref(), Some("2026-01-04T00:00:00Z"));
            assert_eq!(m2.contest_status, "contested");
            assert_eq!(m2.contest_reason.as_deref(), Some("audit"));
            assert!(m1.wal_seq > 0);

            let meta_del_err = conn
                .execute(
                    "DELETE FROM adr_epistemic_meta WHERE namespace = 'ws:v5' AND uid = 'ADR-0001'",
                    [],
                )
                .expect_err("physical delete on adr_epistemic_meta must fail")
                .to_string();
            assert!(meta_del_err.contains("PHYSICAL_DELETE_FORBIDDEN"), "{meta_del_err}");
        }
        drop(pool);

        // Restore pre-v6 backup restores exact v5 database (`"3.5.0-FINAL"`, `user_version = 5`).
        restore_pre_v6_backup(&db_path, backup_path).expect("restore pre-v6");
        {
            let restored = Connection::open(&db_path).expect("open restored");
            verify_sqlite_integrity_check(&restored).expect("restored ok");
            let meta = read_cortex_meta(&restored).expect("restored meta");
            assert_eq!(meta.schema_version, "3.5.0-FINAL");
            assert_eq!(sqlite_user_version(&restored).expect("restored uv"), 5);
            assert!(!sqlite_table_exists(&restored, "adr_amendments").expect("no amendments"));
            assert!(!sqlite_table_exists(&restored, "adr_epistemic_meta").expect("no meta"));
        }

        // Symlinked backups directory fails closed BEFORE v6 migration!
        let sym_dir = dir.join("sym_v6");
        let real_target = dir.join("real_backups");
        fs::create_dir_all(&sym_dir).expect("mkdir sym_v6");
        fs::create_dir_all(&real_target).expect("mkdir real_backups");
        let sym_db = sym_dir.join("cortex.sqlite");
        seed_genuine_v5_db(&sym_db);
        symlink(&real_target, sym_dir.join("backups")).expect("symlink backups");
        let sym_err = SqlitePool::open_cortex(&sym_db, 1)
            .err()
            .expect("symlinked backups dir must fail closed")
            .to_string();
        assert!(
            sym_err.contains("POLICY_TAMPER_DETECTED") || sym_err.contains("symlink"),
            "{sym_err}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
