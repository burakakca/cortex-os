//! Dedicated `events.sqlite` audit & token telemetry store (`EventsStore`) decoupled from
//! `cortex.sqlite` to eliminate WAL writer contention (`D4`, `RISK-S07`).
//!
//! Supports lock-free `O_APPEND` JSONL queuing (`append_event_jsonl_line`) for `StatelessZeroModel`
//! hook/CI processes, batch ingestion under `TransactionBehavior::Immediate`, token statistics
//! aggregation (`query_token_stats`), and `90`-day retention GC + `incremental_vacuum`.

#![forbid(unsafe_code)]

use crate::db::apply_connection_init_hook;
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// Default retention window (`90` days) for `gc_older_than_days`.
pub const DEFAULT_EVENTS_RETENTION_DAYS: u32 = 90;

static EVENTS_MEM_SEQ: AtomicU64 = AtomicU64::new(1);
static DRAIN_SEQ: AtomicU64 = AtomicU64::new(1);

const EVENTS_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS governance_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    namespace TEXT NOT NULL,
    harness TEXT NOT NULL,
    event_kind TEXT NOT NULL,
    decision TEXT NOT NULL,
    exit_code INTEGER NOT NULL DEFAULT 0,
    rule_or_uid TEXT,
    detail_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_gov_events_created
    ON governance_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_gov_events_ns_kind
    ON governance_events(namespace, event_kind, created_at DESC);

CREATE TABLE IF NOT EXISTS token_usage_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    namespace TEXT NOT NULL,
    session_id TEXT NOT NULL,
    surface TEXT NOT NULL,
    estimated_tokens INTEGER NOT NULL CHECK (estimated_tokens >= 0),
    saved_tokens_dedup INTEGER NOT NULL DEFAULT 0 CHECK (saved_tokens_dedup >= 0),
    budget_tokens INTEGER NOT NULL DEFAULT 0 CHECK (budget_tokens >= 0),
    truncated INTEGER NOT NULL DEFAULT 0 CHECK (truncated IN (0, 1)),
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tok_events_created
    ON token_usage_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_tok_events_ns_surface
    ON token_usage_events(namespace, surface, created_at DESC);
"#;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceEventRecord {
    pub event_id: String,
    pub namespace: String,
    pub harness: String,
    pub event_kind: String,
    pub decision: String,
    pub exit_code: i32,
    pub rule_or_uid: Option<String>,
    pub detail_json: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsageEventRecord {
    pub event_id: String,
    pub namespace: String,
    pub session_id: String,
    pub surface: String,
    pub estimated_tokens: u64,
    pub saved_tokens_dedup: u64,
    pub budget_tokens: u64,
    pub truncated: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum QueuedEventEnvelope {
    Governance(GovernanceEventRecord),
    TokenUsage(TokenUsageEventRecord),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenSurfaceBreakdown {
    pub surface: String,
    pub invocations: u64,
    pub estimated_tokens: u64,
    pub saved_tokens_dedup: u64,
    pub truncated_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenStatsSummary {
    pub days: u32,
    pub total_invocations: u64,
    pub total_estimated_tokens: u64,
    pub total_saved_tokens_dedup: u64,
    pub truncated_invocations: u64,
    pub governance_denials: u64,
    pub by_surface: Vec<TokenSurfaceBreakdown>,
}

/// Separate SQLite store (`events.sqlite`) using `TransactionBehavior::Immediate` for writes.
pub struct EventsStore {
    path_opt: Option<PathBuf>,
    conn: Mutex<Connection>,
}

impl EventsStore {
    fn init_events_schema(conn: &Connection, is_file: bool) -> rusqlite::Result<()> {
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
        conn.execute_batch(EVENTS_DDL)?;
        Ok(())
    }

    /// Open a persistent `events.sqlite` database in WAL + `INCREMENTAL` auto-vacuum mode.
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        Self::init_events_schema(&conn, true)?;
        Ok(Self {
            path_opt: Some(path.to_path_buf()),
            conn: Mutex::new(conn),
        })
    }

    /// Open an isolated in-memory `EventsStore` for unit tests.
    pub fn open_in_memory() -> rusqlite::Result<Self> {
        let id = EVENTS_MEM_SEQ.fetch_add(1, Ordering::Relaxed);
        let uri = format!("file:cortex_events_mem_{id}?mode=memory&cache=shared");
        let conn = Connection::open_with_flags(
            uri,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        Self::init_events_schema(&conn, false)?;
        Ok(Self {
            path_opt: None,
            conn: Mutex::new(conn),
        })
    }

    pub fn path(&self) -> Option<&Path> {
        self.path_opt.as_deref()
    }

    fn insert_gov_tx(tx: &rusqlite::Transaction<'_>, ev: &GovernanceEventRecord) -> rusqlite::Result<bool> {
        let n = tx.execute(
            "INSERT OR IGNORE INTO governance_events (
                event_id, namespace, harness, event_kind, decision,
                exit_code, rule_or_uid, detail_json, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                ev.event_id,
                ev.namespace,
                ev.harness,
                ev.event_kind,
                ev.decision,
                ev.exit_code,
                ev.rule_or_uid,
                ev.detail_json,
                ev.created_at,
            ],
        )?;
        Ok(n > 0)
    }

    fn insert_tok_tx(tx: &rusqlite::Transaction<'_>, ev: &TokenUsageEventRecord) -> rusqlite::Result<bool> {
        let n = tx.execute(
            "INSERT OR IGNORE INTO token_usage_events (
                event_id, namespace, session_id, surface, estimated_tokens,
                saved_tokens_dedup, budget_tokens, truncated, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                ev.event_id,
                ev.namespace,
                ev.session_id,
                ev.surface,
                ev.estimated_tokens as i64,
                ev.saved_tokens_dedup as i64,
                ev.budget_tokens as i64,
                i64::from(ev.truncated),
                ev.created_at,
            ],
        )?;
        Ok(n > 0)
    }

    pub fn record_governance_event(&self, ev: &GovernanceEventRecord) -> rusqlite::Result<bool> {
        let mut guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let inserted = Self::insert_gov_tx(&tx, ev)?;
        tx.commit()?;
        Ok(inserted)
    }

    pub fn record_token_usage_event(&self, ev: &TokenUsageEventRecord) -> rusqlite::Result<bool> {
        let mut guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let inserted = Self::insert_tok_tx(&tx, ev)?;
        tx.commit()?;
        Ok(inserted)
    }

    /// Atomically rotate `queue_path` and batch-ingest all queued JSONL envelopes into `events.sqlite`
    /// inside a single `TransactionBehavior::Immediate` transaction.
    pub fn ingest_jsonl_queue(&self, queue_path: &Path) -> anyhow::Result<usize> {
        match fs::symlink_metadata(queue_path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e.into()),
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    anyhow::bail!("events JSONL queue must be a non-symlink regular file");
                }
            }
        }

        let seq = DRAIN_SEQ.fetch_add(1, Ordering::Relaxed);
        let drain_path =
            queue_path.with_extension(format!("draining.{}.{seq}", std::process::id()));
        match fs::rename(queue_path, &drain_path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e.into()),
        }

        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&drain_path)?;
        let reader = BufReader::new(file);
        let mut parsed_items = Vec::new();
        for line_res in reader.lines() {
            let line = line_res?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(env) = serde_json::from_str::<QueuedEventEnvelope>(trimmed) {
                parsed_items.push(env);
            }
        }

        let mut ingested = 0usize;
        {
            let mut guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
            for item in &parsed_items {
                let added = match item {
                    QueuedEventEnvelope::Governance(g) => Self::insert_gov_tx(&tx, g)?,
                    QueuedEventEnvelope::TokenUsage(t) => Self::insert_tok_tx(&tx, t)?,
                };
                if added {
                    ingested += 1;
                }
            }
            tx.commit()?;
        }

        let _ = fs::remove_file(&drain_path);
        Ok(ingested)
    }

    /// Aggregate token usage & governance denial telemetry over the last `days` (`>= 1`).
    pub fn query_token_stats(&self, days: u32) -> rusqlite::Result<TokenStatsSummary> {
        let effective_days = days.max(1);
        let guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let modifier = format!("-{effective_days} days");
        let cutoff_iso: String = guard.query_row(
            "SELECT strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?1)",
            params![modifier],
            |r| r.get(0),
        )?;
        drop(guard);
        self.query_token_stats_since(&cutoff_iso, effective_days)
    }

    /// Deterministic cutoff variant of [`Self::query_token_stats`] for exact-timestamp queries.
    pub fn query_token_stats_since(
        &self,
        cutoff_iso: &str,
        days_label: u32,
    ) -> rusqlite::Result<TokenStatsSummary> {
        let guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let (total_inv, total_est, total_saved, total_trunc): (i64, i64, i64, i64) = guard
            .query_row(
                "SELECT
                    COUNT(*),
                    COALESCE(SUM(estimated_tokens), 0),
                    COALESCE(SUM(saved_tokens_dedup), 0),
                    COALESCE(SUM(truncated), 0)
                 FROM token_usage_events
                 WHERE created_at >= ?1",
                params![cutoff_iso],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?;

        let gov_denials: i64 = guard.query_row(
            "SELECT COUNT(*) FROM governance_events
             WHERE created_at >= ?1 AND (decision = 'deny' OR exit_code != 0)",
            params![cutoff_iso],
            |r| r.get(0),
        )?;

        let mut stmt = guard.prepare(
            "SELECT
                surface,
                COUNT(*),
                COALESCE(SUM(estimated_tokens), 0),
                COALESCE(SUM(saved_tokens_dedup), 0),
                COALESCE(SUM(truncated), 0)
             FROM token_usage_events
             WHERE created_at >= ?1
             GROUP BY surface
             ORDER BY COALESCE(SUM(estimated_tokens), 0) DESC, surface ASC",
        )?;
        let by_surface = stmt
            .query_map(params![cutoff_iso], |r| {
                Ok(TokenSurfaceBreakdown {
                    surface: r.get(0)?,
                    invocations: r.get::<_, i64>(1)?.max(0) as u64,
                    estimated_tokens: r.get::<_, i64>(2)?.max(0) as u64,
                    saved_tokens_dedup: r.get::<_, i64>(3)?.max(0) as u64,
                    truncated_count: r.get::<_, i64>(4)?.max(0) as u64,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        Ok(TokenStatsSummary {
            days: days_label,
            total_invocations: total_inv.max(0) as u64,
            total_estimated_tokens: total_est.max(0) as u64,
            total_saved_tokens_dedup: total_saved.max(0) as u64,
            truncated_invocations: total_trunc.max(0) as u64,
            governance_denials: gov_denials.max(0) as u64,
            by_surface,
        })
    }

    /// Garbage-collect audit & token rows older than `days` (defaults to `90` when `days == 0`),
    /// followed by `PRAGMA incremental_vacuum` to return free pages to the filesystem.
    pub fn gc_older_than_days(&self, days: u32) -> rusqlite::Result<usize> {
        let effective_days = if days == 0 {
            DEFAULT_EVENTS_RETENTION_DAYS
        } else {
            days
        };
        let cutoff_iso: String = {
            let guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            let modifier = format!("-{effective_days} days");
            guard.query_row(
                "SELECT strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?1)",
                params![modifier],
                |r| r.get(0),
            )?
        };
        self.gc_before_iso(&cutoff_iso)
    }

    /// Delete events strictly older than `cutoff_iso` and run `PRAGMA incremental_vacuum`.
    pub fn gc_before_iso(&self, cutoff_iso: &str) -> rusqlite::Result<usize> {
        let mut guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let deleted = {
            let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let d1 = tx.execute(
                "DELETE FROM governance_events WHERE created_at < ?1",
                params![cutoff_iso],
            )?;
            let d2 = tx.execute(
                "DELETE FROM token_usage_events WHERE created_at < ?1",
                params![cutoff_iso],
            )?;
            tx.commit()?;
            d1 + d2
        };
        let _ = guard.execute_batch("PRAGMA incremental_vacuum(256);");
        Ok(deleted)
    }
}

/// Append a single compact JSONL event line to `queue_path` (`O_APPEND | O_NOFOLLOW`, `0600`)
/// for `StatelessZeroModel` hook and CI callers that never open SQLite directly.
pub fn append_event_jsonl_line(queue_path: &Path, event: &QueuedEventEnvelope) -> io::Result<()> {
    if let Some(parent) = queue_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut line =
        serde_json::to_vec(event).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    line.push(b'\n');

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(queue_path)?;
    file.write_all(&line)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jsonl_queue_ingest_stats_and_gc_lifecycle() {
        let dir = std::env::temp_dir().join(format!("cx_ev_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let db_path = dir.join("events.sqlite");
        let q_path = dir.join("events.queue.jsonl");

        append_event_jsonl_line(
            &q_path,
            &QueuedEventEnvelope::TokenUsage(TokenUsageEventRecord {
                event_id: "EV-TOK-1".to_string(),
                namespace: "ns1".to_string(),
                session_id: "sess-a".to_string(),
                surface: "hook_pre_invocation".to_string(),
                estimated_tokens: 420,
                saved_tokens_dedup: 310,
                budget_tokens: 1200,
                truncated: false,
                created_at: "2099-01-02T00:00:00Z".to_string(),
            }),
        )
        .expect("append tok");
        append_event_jsonl_line(
            &q_path,
            &QueuedEventEnvelope::Governance(GovernanceEventRecord {
                event_id: "EV-GOV-OLD".to_string(),
                namespace: "ns1".to_string(),
                harness: "antigravity".to_string(),
                event_kind: "pre_tool_use".to_string(),
                decision: "deny".to_string(),
                exit_code: 78,
                rule_or_uid: Some("POLICY_TAMPER_DETECTED".to_string()),
                detail_json: "{}".to_string(),
                created_at: "2020-01-01T00:00:00Z".to_string(),
            }),
        )
        .expect("append gov");

        let store = EventsStore::open(&db_path).expect("open events.sqlite");
        assert_eq!(store.ingest_jsonl_queue(&q_path).expect("ingest"), 2);
        assert!(!q_path.exists(), "drained queue file must be removed");

        let stats = store.query_token_stats(30).expect("stats");
        assert_eq!(stats.total_invocations, 1);
        assert_eq!(stats.total_estimated_tokens, 420);
        assert_eq!(stats.total_saved_tokens_dedup, 310);

        let gc_deleted = store.gc_older_than_days(90).expect("gc 90d");
        assert_eq!(gc_deleted, 1, "2020 event must be pruned while 2099 event stays");

        let _ = fs::remove_dir_all(&dir);
    }
}
