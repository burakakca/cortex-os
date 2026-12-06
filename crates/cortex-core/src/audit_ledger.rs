//! Tamper-evident `BLAKE3` hash-chained governance audit ledger (`audit_ledger` table inside
//! `events.sqlite`), keeping `cortex.sqlite` (`CORTEX_SCHEMA_VERSION = "3.3.0-FINAL"`) untouched.

#![forbid(unsafe_code)]

use crate::db::apply_connection_init_hook;
use crate::fs_safe::{
    create_dir_0700_nofollow, verify_no_symlink_chain_full, write_atomic_nofollow_0600,
};
use crate::ipc_auth::constant_time_eq;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// Canonical 64-hex-zero genesis anchor (`"0".repeat(64)`) for `seq == 1`.
pub const GENESIS_AUDIT_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

pub const AUDIT_ERR_SEQUENCE_GAP: &str = "SEQUENCE_GAP";
pub const AUDIT_ERR_CHAIN_LINK_MISMATCH: &str = "CHAIN_LINK_MISMATCH";
pub const AUDIT_ERR_HASH_MISMATCH: &str = "HASH_MISMATCH";

static AUDIT_MEM_SEQ: AtomicU64 = AtomicU64::new(1);

const AUDIT_LEDGER_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS audit_ledger (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    entry_id TEXT NOT NULL UNIQUE,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target_uid TEXT,
    namespace TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_ledger_ns_seq ON audit_ledger(namespace, seq DESC);
CREATE INDEX IF NOT EXISTS idx_audit_ledger_created ON audit_ledger(created_at DESC);
"#;

fn default_detail_json() -> String {
    "{}".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLedgerInput {
    pub entry_id: String,
    pub actor: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_uid: Option<String>,
    pub namespace: String,
    #[serde(default = "default_detail_json")]
    pub detail_json: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLedgerEntry {
    pub seq: i64,
    pub entry_id: String,
    pub actor: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_uid: Option<String>,
    pub namespace: String,
    pub detail_json: String,
    pub prev_hash: String,
    pub entry_hash: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerifyReport {
    pub ok: bool,
    pub total_entries: usize,
    pub head_seq: i64,
    pub head_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_broken_seq: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

/// Deterministic `BLAKE3` hex digest for an audit entry using NUL (`\0`) field separators.
#[allow(clippy::too_many_arguments)]
pub fn compute_audit_entry_hash(
    prev_hash: &str,
    entry_id: &str,
    actor: &str,
    action: &str,
    target_uid: Option<&str>,
    namespace: &str,
    detail_json: &str,
    created_at: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"cortex-audit-ledger-v1\0");
    for seg in [prev_hash, entry_id, actor, action] {
        hasher.update(seg.as_bytes());
        hasher.update(b"\0");
    }
    match target_uid {
        Some(uid) => {
            hasher.update(b"1:");
            hasher.update(uid.as_bytes());
        }
        None => {
            hasher.update(b"0:");
        }
    }
    for seg in [namespace, detail_json, created_at] {
        hasher.update(b"\0");
        hasher.update(seg.as_bytes());
    }
    hasher.finalize().to_hex().to_string()
}

fn check_no_symlink_parent_or_target(target: &Path, ensure_parent_dir: bool) -> io::Result<()> {
    if target.as_os_str().is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty target path"));
    }
    // Walk EVERY path component from root to target (never breaking at the first existing parent),
    // blocking symlinked grandparents, parents, and leaf targets (`M7`).
    verify_no_symlink_chain_full(target)
        .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() && ensure_parent_dir && !parent.exists() {
        create_dir_0700_nofollow(parent)?;
        verify_no_symlink_chain_full(target)
            .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;
    }
    Ok(())
}

fn validate_audit_input(input: &AuditLedgerInput) -> rusqlite::Result<String> {
    let req = [
        input.entry_id.as_str(),
        input.actor.as_str(),
        input.action.as_str(),
        input.namespace.as_str(),
        input.created_at.as_str(),
    ];
    let bad = req.iter().any(|v| v.trim().is_empty() || v.contains('\0'))
        || input.target_uid.as_deref().is_some_and(|u| u.contains('\0'))
        || input.detail_json.contains('\0');
    if bad {
        return Err(rusqlite::Error::ToSqlConversionFailure(Box::new(io::Error::new(
            io::ErrorKind::InvalidInput,
            "audit_ledger fields must be non-empty and contain zero NUL bytes",
        ))));
    }
    Ok(if input.detail_json.trim().is_empty() { "{}".to_string() } else { input.detail_json.clone() })
}

fn map_entry_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditLedgerEntry> {
    Ok(AuditLedgerEntry {
        seq: row.get(0)?,
        entry_id: row.get(1)?,
        actor: row.get(2)?,
        action: row.get(3)?,
        target_uid: row.get(4)?,
        namespace: row.get(5)?,
        detail_json: row.get(6)?,
        prev_hash: row.get(7)?,
        entry_hash: row.get(8)?,
        created_at: row.get(9)?,
    })
}

pub(crate) fn append_entry_on_conn(
    conn: &mut Connection,
    input: &AuditLedgerInput,
) -> rusqlite::Result<AuditLedgerEntry> {
    let detail_json = validate_audit_input(input)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let prev_hash: String = tx
        .query_row("SELECT entry_hash FROM audit_ledger ORDER BY seq DESC LIMIT 1", [], |r| r.get(0))
        .optional()?
        .unwrap_or_else(|| GENESIS_AUDIT_HASH.to_string());
    let entry_hash = compute_audit_entry_hash(
        &prev_hash,
        &input.entry_id,
        &input.actor,
        &input.action,
        input.target_uid.as_deref(),
        &input.namespace,
        &detail_json,
        &input.created_at,
    );
    tx.execute(
        "INSERT INTO audit_ledger (entry_id, actor, action, target_uid, namespace, detail_json, prev_hash, entry_hash, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            input.entry_id, input.actor, input.action, input.target_uid,
            input.namespace, detail_json, prev_hash, entry_hash, input.created_at,
        ],
    )?;
    let seq = tx.last_insert_rowid();
    tx.commit()?;
    Ok(AuditLedgerEntry {
        seq,
        entry_id: input.entry_id.clone(),
        actor: input.actor.clone(),
        action: input.action.clone(),
        target_uid: input.target_uid.clone(),
        namespace: input.namespace.clone(),
        detail_json,
        prev_hash,
        entry_hash,
        created_at: input.created_at.clone(),
    })
}

/// Append-only `BLAKE3` hash-chained ledger store backed by `events.sqlite`.
pub struct AuditLedgerStore {
    path_opt: Option<PathBuf>,
    conn: Mutex<Connection>,
}

impl AuditLedgerStore {
    fn init_audit_schema(conn: &Connection, is_file: bool) -> rusqlite::Result<()> {
        let existing_tables: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
            [],
            |r| r.get(0),
        )?;
        if existing_tables == 0 {
            conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL;")?;
        }
        if is_file {
            let _: String = conn.query_row("PRAGMA journal_mode = WAL;", [], |r| r.get(0))?;
        }
        apply_connection_init_hook(conn)?;
        conn.execute_batch(AUDIT_LEDGER_DDL)
    }

    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        check_no_symlink_parent_or_target(path, true)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)?;
        Self::init_audit_schema(&conn, true)?;
        Ok(Self { path_opt: Some(path.to_path_buf()), conn: Mutex::new(conn) })
    }

    /// Strictly read-only opener (`ADR-0022` §1): performs zero directory creation, zero DDL,
    /// zero WAL/auto_vacuum writes, rejects symlinks and non-regular files fail-closed, and locks
    /// the SQLite connection with `SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`.
    pub fn open_readonly(path: &Path) -> rusqlite::Result<Self> {
        check_no_symlink_parent_or_target(path, false)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(rusqlite::Error::ToSqlConversionFailure(Box::new(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "POLICY_TAMPER_DETECTED: refusing symlink or non-regular audit ledger `{}`",
                    path.display()
                ),
            ))));
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)?;
        conn.execute_batch("PRAGMA query_only = ON; PRAGMA busy_timeout = 5000;")?;
        Ok(Self { path_opt: Some(path.to_path_buf()), conn: Mutex::new(conn) })
    }

    pub fn open_in_memory() -> rusqlite::Result<Self> {
        let id = AUDIT_MEM_SEQ.fetch_add(1, Ordering::Relaxed);
        let uri = format!("file:cortex_audit_mem_{id}?mode=memory&cache=shared");
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(uri, flags)?;
        Self::init_audit_schema(&conn, false)?;
        Ok(Self { path_opt: None, conn: Mutex::new(conn) })
    }

    pub fn path(&self) -> Option<&Path> {
        self.path_opt.as_deref()
    }

    pub fn append_entry(&self, input: &AuditLedgerInput) -> rusqlite::Result<AuditLedgerEntry> {
        let mut guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        append_entry_on_conn(&mut guard, input)
    }

    fn audit_table_exists(guard: &Connection) -> rusqlite::Result<bool> {
        let count: i64 = guard.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'audit_ledger'",
            [],
            |r| r.get(0),
        )?;
        Ok(count > 0)
    }

    fn fetch_all_ordered(&self, guard: &Connection) -> rusqlite::Result<Vec<AuditLedgerEntry>> {
        if !Self::audit_table_exists(guard)? {
            return Ok(Vec::new());
        }
        let mut stmt = guard.prepare(
            "SELECT seq, entry_id, actor, action, target_uid, namespace, detail_json, prev_hash, entry_hash, created_at
             FROM audit_ledger ORDER BY seq ASC",
        )?;
        stmt.query_map([], map_entry_row)?.collect::<rusqlite::Result<Vec<_>>>()
    }

    pub fn verify_chain(&self) -> rusqlite::Result<AuditVerifyReport> {
        let guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        if !Self::audit_table_exists(&guard)? {
            return Ok(AuditVerifyReport {
                ok: true,
                total_entries: 0,
                head_seq: 0,
                head_hash: GENESIS_AUDIT_HASH.to_string(),
                first_broken_seq: None,
                failure_reason: None,
            });
        }
        let rows = self.fetch_all_ordered(&guard)?;
        let seq_hwm: i64 = guard
            .query_row("SELECT seq FROM sqlite_sequence WHERE name = 'audit_ledger'", [], |r| r.get(0))
            .optional()?
            .unwrap_or(0);
        let total_entries = rows.len();
        let (head_seq, head_hash) = rows
            .last()
            .map(|e| (e.seq, e.entry_hash.clone()))
            .unwrap_or_else(|| (0, GENESIS_AUDIT_HASH.to_string()));
        let broken = |seq: i64, reason: &str| AuditVerifyReport {
            ok: false,
            total_entries,
            head_seq,
            head_hash: head_hash.clone(),
            first_broken_seq: Some(seq),
            failure_reason: Some(reason.to_string()),
        };

        let mut expected_prev: &str = GENESIS_AUDIT_HASH;
        for (idx, entry) in rows.iter().enumerate() {
            if entry.seq != (idx + 1) as i64 {
                return Ok(broken(entry.seq, AUDIT_ERR_SEQUENCE_GAP));
            }
            if !constant_time_eq(entry.prev_hash.as_bytes(), expected_prev.as_bytes()) {
                return Ok(broken(entry.seq, AUDIT_ERR_CHAIN_LINK_MISMATCH));
            }
            let recomputed = compute_audit_entry_hash(
                &entry.prev_hash,
                &entry.entry_id,
                &entry.actor,
                &entry.action,
                entry.target_uid.as_deref(),
                &entry.namespace,
                &entry.detail_json,
                &entry.created_at,
            );
            if !constant_time_eq(entry.entry_hash.as_bytes(), recomputed.as_bytes()) {
                return Ok(broken(entry.seq, AUDIT_ERR_HASH_MISMATCH));
            }
            expected_prev = &entry.entry_hash;
        }
        if seq_hwm > head_seq {
            return Ok(broken(head_seq + 1, AUDIT_ERR_SEQUENCE_GAP));
        }
        Ok(AuditVerifyReport {
            ok: true,
            total_entries,
            head_seq,
            head_hash,
            first_broken_seq: None,
            failure_reason: None,
        })
    }

    pub fn list_entries(&self, limit: usize) -> rusqlite::Result<Vec<AuditLedgerEntry>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        if !Self::audit_table_exists(&guard)? {
            return Ok(Vec::new());
        }
        let capped = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = guard.prepare(
            "SELECT seq, entry_id, actor, action, target_uid, namespace, detail_json, prev_hash, entry_hash, created_at
             FROM (SELECT seq, entry_id, actor, action, target_uid, namespace, detail_json, prev_hash, entry_hash, created_at
                   FROM audit_ledger ORDER BY seq DESC LIMIT ?1)
             ORDER BY seq ASC",
        )?;
        stmt.query_map(params![capped], map_entry_row)?.collect::<rusqlite::Result<Vec<_>>>()
    }

    pub fn export_jsonl_nofollow(&self, out_path: &Path, limit: Option<usize>) -> io::Result<AuditVerifyReport> {
        check_no_symlink_parent_or_target(out_path, false)?;
        let report = self.verify_chain().map_err(|e| io::Error::other(e.to_string()))?;
        if !report.ok {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "POLICY_TAMPER_DETECTED: refusing export of broken audit chain at seq={:?} ({})",
                    report.first_broken_seq,
                    report.failure_reason.as_deref().unwrap_or("UNKNOWN")
                ),
            ));
        }
        let entries = match limit {
            Some(lim) => self.list_entries(lim).map_err(|e| io::Error::other(e.to_string()))?,
            None => {
                let guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
                self.fetch_all_ordered(&guard).map_err(|e| io::Error::other(e.to_string()))?
            }
        };
        let mut payload = Vec::with_capacity(entries.len() * 192);
        for entry in &entries {
            payload.extend_from_slice(
                &serde_json::to_vec(entry).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
            );
            payload.push(b'\n');
        }
        check_no_symlink_parent_or_target(out_path, true)?;
        write_atomic_nofollow_0600(out_path, &payload)?;
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn m7_audit_ledger_rejects_symlinked_grandparent_ancestor_on_open_and_export() {
        let base = std::env::temp_dir().join(format!("cx-m7-audit-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let outside = base.join("outside");
        let real_parent = outside.join("real_parent");
        fs::create_dir_all(&real_parent).unwrap();
        let real_dir = base.join("real_ws");
        fs::create_dir_all(&real_dir).unwrap();

        // Symlinked grandparent (`sym_gp -> outside`), with an existing real immediate parent
        // (`sym_gp/real_parent`): old code stopped at `real_parent` and missed `sym_gp`!
        let sym_gp = base.join("sym_gp");
        std::os::unix::fs::symlink(&outside, &sym_gp).unwrap();
        let poisoned_db = sym_gp.join("real_parent").join("events.sqlite");
        let err_open = match AuditLedgerStore::open(&poisoned_db) {
            Ok(_) => panic!("symlinked grandparent must fail closed on AuditLedgerStore::open"),
            Err(e) => e.to_string(),
        };
        assert!(err_open.contains("POLICY_TAMPER_DETECTED"), "{err_open}");

        // Legitimate non-symlink store opens, appends, verifies, and rejects symlinked export grandparent!
        let clean_db = real_dir.join("events.sqlite");
        let store = AuditLedgerStore::open(&clean_db).expect("clean open");
        store
            .append_entry(&AuditLedgerInput {
                entry_id: "AUD-M7-1".into(),
                actor: "tester".into(),
                action: "GRANT_APPROVED".into(),
                target_uid: Some("GRT-1".into()),
                namespace: "ns-m7".into(),
                detail_json: "{}".into(),
                created_at: "2026-11-26T12:00:00Z".into(),
            })
            .expect("append");
        assert!(store.verify_chain().expect("verify").ok);

        let poisoned_export = sym_gp.join("real_parent").join("audit.jsonl");
        let err_export = store
            .export_jsonl_nofollow(&poisoned_export, None)
            .expect_err("symlinked grandparent must fail closed on export_jsonl_nofollow");
        assert_eq!(err_export.kind(), io::ErrorKind::PermissionDenied);
        assert!(err_export.to_string().contains("POLICY_TAMPER_DETECTED"), "{err_export}");

        let _ = fs::remove_dir_all(&base);
    }
}
