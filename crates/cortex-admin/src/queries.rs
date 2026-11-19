//! Read-only SQLite queries for CORTEX-OS administrative surfaces (`cortex-admin`).

#![forbid(unsafe_code)]

pub use crate::dto::{
    AdminFinOpsReport, AdminGovernanceEventItem, AdminNodeItem, AdminOverviewSnapshot,
    AdminPendingHitlItem, AdminRuleItem, AdminViolationHeatmapRow,
};
use crate::dto::{count_workspace_adrs, list_rules_nofollow};
use anyhow::Context;
use cortex_core::{TokenStatsSummary, TokenSurfaceBreakdown};
use rusqlite::{Connection, OpenFlags, params};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

const READONLY_FLAGS: OpenFlags =
    OpenFlags::SQLITE_OPEN_READ_ONLY.union(OpenFlags::SQLITE_OPEN_NO_MUTEX);

/// Strictly read-only administrative store (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`).
pub struct AdminReadStore {
    cortex_conn: Mutex<Connection>,
    events_conn: Option<Mutex<Connection>>,
    workspace_root: Option<PathBuf>,
}

impl AdminReadStore {
    /// Open `cortex.sqlite` (mandatory) and optional `events.sqlite` strictly read-only.
    /// If `events_db` is `None` or missing on disk, returns empty telemetry/stats
    /// without ever creating any files or initializing any embedder.
    pub fn open(
        cortex_db: &Path,
        events_db: Option<&Path>,
        workspace_root: Option<&Path>,
    ) -> anyhow::Result<Self> {
        let cortex_conn = open_readonly_sqlite(cortex_db)
            .with_context(|| format!("failed opening read-only cortex db: {}", cortex_db.display()))?;

        let events_conn = match events_db {
            Some(ep) => match fs::symlink_metadata(ep) {
                Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_file() => {
                    let conn = open_readonly_sqlite(ep).with_context(|| {
                        format!("failed opening read-only events db: {}", ep.display())
                    })?;
                    Some(Mutex::new(conn))
                }
                Ok(_) => {
                    anyhow::bail!("refusing non-regular or symlinked events.sqlite: {}", ep.display());
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(e).context("failed inspecting events.sqlite path"),
            },
            None => None,
        };

        Ok(Self {
            cortex_conn: Mutex::new(cortex_conn),
            events_conn,
            workspace_root: workspace_root.map(Path::to_path_buf),
        })
    }

    pub fn cortex_conn(&self) -> MutexGuard<'_, Connection> {
        self.cortex_conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn has_events_db(&self) -> bool {
        self.events_conn.is_some()
    }

    pub fn workspace_root(&self) -> Option<&Path> {
        self.workspace_root.as_deref()
    }

    pub fn overview(&self) -> anyhow::Result<AdminOverviewSnapshot> {
        let conn = self.cortex_conn();
        let (schema_version, model_id, next_wal_seq, snapshot_epoch): (String, String, i64, i64) =
            conn.query_row(
                "SELECT schema_version, model_id, next_wal_seq, snapshot_epoch FROM cortex_meta WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?;
        let active_nodes: i64 = conn.query_row(
            "SELECT COUNT(*) FROM nodes WHERE stage_status = 'ACTIVE' AND epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')",
            [],
            |r| r.get(0),
        )?;
        let provisional_nodes: i64 = conn.query_row(
            "SELECT COUNT(*) FROM nodes WHERE stage_status = 'ACTIVE' AND epistemic_status = 'PROVISIONAL'",
            [],
            |r| r.get(0),
        )?;
        let deprecated_nodes: i64 = conn.query_row(
            "SELECT COUNT(*) FROM nodes WHERE stage_status = 'DEPRECATED'",
            [],
            |r| r.get(0),
        )?;
        let pending_hitl_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM pending_hitl_mutations WHERE status = 'PENDING'",
            [],
            |r| r.get(0),
        )?;
        let applied_migrations = if sqlite_table_exists(&conn, "schema_migrations")? {
            conn.query_row("SELECT COUNT(*) FROM schema_migrations", [], |r| r.get::<_, i64>(0))?
        } else {
            0
        };
        drop(conn);

        let rules_count = self.list_rules().map(|r| r.len()).unwrap_or(0);
        let adr_count = self.workspace_root.as_deref().map(count_workspace_adrs).unwrap_or(0);

        Ok(AdminOverviewSnapshot {
            schema_version,
            model_id,
            next_wal_seq: next_wal_seq.max(0) as u64,
            snapshot_epoch: snapshot_epoch.max(0) as u64,
            active_nodes: active_nodes.max(0) as usize,
            provisional_nodes: provisional_nodes.max(0) as usize,
            deprecated_nodes: deprecated_nodes.max(0) as usize,
            pending_hitl_count: pending_hitl_count.max(0) as usize,
            applied_migrations: applied_migrations.max(0) as usize,
            rules_count,
            adr_count,
        })
    }

    pub fn list_pending_hitl(&self, limit: usize) -> anyhow::Result<Vec<AdminPendingHitlItem>> {
        let cap = limit.clamp(1, 500) as i64;
        let conn = self.cortex_conn();
        let has_approvals = sqlite_table_exists(&conn, "hitl_approvals")?;
        let mut stmt = conn.prepare(
            "SELECT m.mutation_id, m.target_uid, m.target_rev_seq,
                    COALESCE(n.title, ''), COALESCE(n.reversibility, 'two_way_door'),
                    m.requested_action, m.status, m.actor, m.reason, m.created_at
             FROM pending_hitl_mutations m
             LEFT JOIN nodes n ON n.uid = m.target_uid
             WHERE m.status = 'PENDING'
             ORDER BY m.created_at DESC, m.mutation_id ASC
             LIMIT ?1",
        )?;

        let mut rows = stmt
            .query_map(params![cap], |r| {
                Ok(AdminPendingHitlItem {
                    mutation_id: r.get(0)?,
                    target_uid: r.get(1)?,
                    target_rev_seq: r.get(2)?,
                    target_title: r.get(3)?,
                    target_reversibility: r.get(4)?,
                    requested_action: r.get(5)?,
                    status: r.get(6)?,
                    actor: r.get(7)?,
                    reason: r.get(8)?,
                    approvals_count: 0,
                    created_at: r.get(9)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        if has_approvals {
            for item in &mut rows {
                let cnt: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM hitl_approvals WHERE mutation_id = ?1",
                    params![item.mutation_id],
                    |r| r.get(0),
                )?;
                item.approvals_count = cnt.max(0) as usize;
            }
        }
        Ok(rows)
    }

    pub fn list_nodes(
        &self,
        namespace: Option<&str>,
        epistemic_status: Option<&str>,
        stage_status: Option<&str>,
        limit: usize,
    ) -> anyhow::Result<Vec<AdminNodeItem>> {
        let cap = limit.clamp(1, 1000) as i64;
        let conn = self.cortex_conn();
        let mut stmt = conn.prepare(
            "SELECT uid, namespace, node_type, title, body, epistemic_status,
                    stage_status, reversibility, sensitivity, rev_seq, wal_seq,
                    valid_from, updated_at
             FROM nodes
             WHERE (?1 IS NULL OR namespace = ?1)
               AND (?2 IS NULL OR epistemic_status = ?2)
               AND (?3 IS NULL OR stage_status = ?3)
             ORDER BY wal_seq DESC, rowid_id DESC
             LIMIT ?4",
        )?;
        let rows = stmt
            .query_map(params![namespace, epistemic_status, stage_status, cap], |r| {
                Ok(AdminNodeItem {
                    uid: r.get(0)?,
                    namespace: r.get(1)?,
                    node_type: r.get(2)?,
                    title: r.get(3)?,
                    body: r.get(4)?,
                    epistemic_status: r.get(5)?,
                    stage_status: r.get(6)?,
                    reversibility: r.get(7)?,
                    sensitivity: r.get(8)?,
                    rev_seq: r.get(9)?,
                    wal_seq: r.get(10)?,
                    valid_from: r.get(11)?,
                    updated_at: r.get(12)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn list_rules(&self) -> anyhow::Result<Vec<AdminRuleItem>> {
        match self.workspace_root.as_deref() {
            Some(ws) => list_rules_nofollow(ws),
            None => Ok(Vec::new()),
        }
    }

    pub fn list_governance_events(
        &self,
        limit: usize,
    ) -> anyhow::Result<Vec<AdminGovernanceEventItem>> {
        let Some(ref ev_mtx) = self.events_conn else {
            return Ok(Vec::new());
        };
        let conn = ev_mtx.lock().unwrap_or_else(|e| e.into_inner());
        if !sqlite_table_exists(&conn, "governance_events")? {
            return Ok(Vec::new());
        }
        let cap = limit.clamp(1, 500) as i64;
        let mut stmt = conn.prepare(
            "SELECT event_id, namespace, harness, event_kind, decision,
                    exit_code, rule_or_uid, detail_json, created_at
             FROM governance_events ORDER BY created_at DESC, id DESC LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![cap], |r| {
                Ok(AdminGovernanceEventItem {
                    event_id: r.get(0)?,
                    namespace: r.get(1)?,
                    harness: r.get(2)?,
                    event_kind: r.get(3)?,
                    decision: r.get(4)?,
                    exit_code: r.get(5)?,
                    rule_or_uid: r.get(6)?,
                    detail_json: r.get(7)?,
                    created_at: r.get(8)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn violation_heatmap(
        &self,
        days: u32,
        limit: usize,
    ) -> anyhow::Result<Vec<AdminViolationHeatmapRow>> {
        let Some(ref ev_mtx) = self.events_conn else {
            return Ok(Vec::new());
        };
        let conn = ev_mtx.lock().unwrap_or_else(|e| e.into_inner());
        if !sqlite_table_exists(&conn, "governance_events")? {
            return Ok(Vec::new());
        }
        let modifier = format!("-{} days", if days == 0 { 30 } else { days });
        let cap = limit.clamp(1, 200) as i64;
        let mut stmt = conn.prepare(
            "SELECT COALESCE(NULLIF(TRIM(rule_or_uid), ''), event_kind) AS target_key,
                    harness,
                    SUM(CASE WHEN decision = 'deny' OR exit_code != 0 THEN 1 ELSE 0 END) AS denials,
                    COUNT(*) AS total_events
             FROM governance_events
             WHERE created_at >= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?1)
             GROUP BY target_key, harness
             ORDER BY denials DESC, total_events DESC, target_key ASC, harness ASC
             LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![modifier, cap], |r| {
                Ok(AdminViolationHeatmapRow {
                    rule_or_uid: r.get(0)?,
                    harness: r.get(1)?,
                    denials: r.get::<_, i64>(2)?.max(0) as u64,
                    total_events: r.get::<_, i64>(3)?.max(0) as u64,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn finops_report(&self, days: u32) -> anyhow::Result<AdminFinOpsReport> {
        let effective_days = if days == 0 { 30 } else { days };
        let Some(ref ev_mtx) = self.events_conn else {
            return Ok(empty_finops_report(effective_days));
        };
        let conn = ev_mtx.lock().unwrap_or_else(|e| e.into_inner());
        if !sqlite_table_exists(&conn, "token_usage_events")? {
            return Ok(empty_finops_report(effective_days));
        }

        let cutoff_iso: String = conn.query_row(
            "SELECT strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?1)",
            params![format!("-{effective_days} days")],
            |r| r.get(0),
        )?;
        let (total_inv, total_est, total_saved, total_trunc): (i64, i64, i64, i64) = conn
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(estimated_tokens), 0),
                        COALESCE(SUM(saved_tokens_dedup), 0), COALESCE(SUM(truncated), 0)
                 FROM token_usage_events WHERE created_at >= ?1",
                params![cutoff_iso],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?;
        let gov_denials: i64 = if sqlite_table_exists(&conn, "governance_events")? {
            conn.query_row(
                "SELECT COUNT(*) FROM governance_events
                 WHERE created_at >= ?1 AND (decision = 'deny' OR exit_code != 0)",
                params![cutoff_iso],
                |r| r.get(0),
            )?
        } else {
            0
        };

        let mut stmt = conn.prepare(
            "SELECT surface, COUNT(*), COALESCE(SUM(estimated_tokens), 0),
                    COALESCE(SUM(saved_tokens_dedup), 0), COALESCE(SUM(truncated), 0)
             FROM token_usage_events WHERE created_at >= ?1
             GROUP BY surface ORDER BY COALESCE(SUM(estimated_tokens), 0) DESC, surface ASC",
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

        let saved_u64 = total_saved.max(0) as u64;
        let token_stats = TokenStatsSummary {
            days: effective_days,
            total_invocations: total_inv.max(0) as u64,
            total_estimated_tokens: total_est.max(0) as u64,
            total_saved_tokens_dedup: saved_u64,
            truncated_invocations: total_trunc.max(0) as u64,
            governance_denials: gov_denials.max(0) as u64,
            by_surface: by_surface.clone(),
        };
        Ok(AdminFinOpsReport {
            token_stats,
            estimated_usd_saved_at_3_per_m: (saved_u64 as f64) * 3.0 / 1_000_000.0,
            top_surfaces: by_surface,
        })
    }
}

fn empty_finops_report(days: u32) -> AdminFinOpsReport {
    AdminFinOpsReport {
        token_stats: TokenStatsSummary {
            days,
            total_invocations: 0,
            total_estimated_tokens: 0,
            total_saved_tokens_dedup: 0,
            truncated_invocations: 0,
            governance_denials: 0,
            by_surface: Vec::new(),
        },
        estimated_usd_saved_at_3_per_m: 0.0,
        top_surfaces: Vec::new(),
    }
}

fn open_readonly_sqlite(path: &Path) -> rusqlite::Result<Connection> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CANTOPEN),
            Some(e.to_string()),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CANTOPEN),
            Some("refusing symlink or non-regular sqlite path".to_string()),
        ));
    }
    let conn = Connection::open_with_flags(path, READONLY_FLAGS)?;
    conn.execute_batch("PRAGMA query_only = ON; PRAGMA busy_timeout = 5000;")?;
    Ok(conn)
}

fn sqlite_table_exists(conn: &Connection, table: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        params![table],
        |r| r.get(0),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortex_core::db::SqlitePool;

    #[test]
    fn readonly_store_rejects_writes_and_handles_missing_events_db() {
        let dir = std::env::temp_dir().join(format!("cx_admin_ro_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let cortex_db = dir.join("cortex.sqlite");
        let missing_events_db = dir.join("events.sqlite");

        {
            let pool = SqlitePool::open_cortex(&cortex_db, 1).expect("create cortex db");
            let _conn = pool.acquire().expect("acquire");
        }

        let store = AdminReadStore::open(&cortex_db, Some(&missing_events_db), Some(&dir))
            .expect("open read-only store");
        assert!(!missing_events_db.exists());
        assert!(!store.has_events_db());

        let write_err = store
            .cortex_conn()
            .execute("UPDATE cortex_meta SET snapshot_epoch = 99 WHERE id = 1", [])
            .expect_err("query_only = ON must reject writes");
        assert!(write_err.to_string().to_lowercase().contains("read"));
        assert_eq!(store.overview().expect("overview").active_nodes, 0);
        assert_eq!(store.finops_report(30).expect("finops").token_stats.total_invocations, 0);
        assert!(store.list_governance_events(10).expect("events").is_empty());
        assert!(store.violation_heatmap(30, 10).expect("heatmap").is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
