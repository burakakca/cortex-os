//! Read-only SQLite queries for CORTEX-OS administrative surfaces (`cortex-admin`, `#9`, `#14`).

#![forbid(unsafe_code)]

mod events;
mod shadow;

use events::sqlite_table_exists;
pub use crate::dto::{
    AdminEntityRevisionItem, AdminFinOpsReport, AdminGovernanceEventItem, AdminNodeItem,
    AdminOverviewSnapshot, AdminPendingHitlItem, AdminRuleItem, AdminShadowCandidateItem,
    AdminViolationHeatmapRow,
};
use crate::dto::{count_workspace_adrs, list_rules_nofollow};
use anyhow::Context;
use cortex_core::adr_health::{
    OpenRoOutcome, is_os_sandbox_eperm_io, open_sqlite_readonly_wal_safe,
};
use rusqlite::{params, Connection, OpenFlags};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

const READONLY_FLAGS: OpenFlags =
    OpenFlags::SQLITE_OPEN_READ_ONLY.union(OpenFlags::SQLITE_OPEN_NO_MUTEX);

/// Redaction placeholder used when `local_only` node bodies are omitted from non-verified-local UI responses.
pub const REDACTED_LOCAL_ONLY_BODY: &str = "[REDACTED: local_only]";

/// Strictly read-only administrative store (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`).
pub struct AdminReadStore {
    pub(crate) cortex_conn: Mutex<Connection>,
    pub(crate) events_conn: Option<Mutex<Connection>>,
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

    /// Open `cortex.sqlite` (mandatory) and optional `events.sqlite` using `open_sqlite_readonly_wal_safe`
    /// with full parent/leaf/`-wal`/`-shm`/`-journal` symlink and EUID verification.
    ///
    /// When `allow_shm_create` is `false`, strictly zero `-shm` sidecar files are created on disk
    /// and hot `-journal` rollback files fail closed instead of opening under `?mode=ro&immutable=1`.
    pub fn open_wal_safe(
        cortex_db: &Path,
        events_db: Option<&Path>,
        workspace_root: Option<&Path>,
        expected_euid: u32,
        allow_shm_create: bool,
    ) -> anyhow::Result<Self> {
        let cortex_conn =
            open_readonly_wal_safe_checked(cortex_db, expected_euid, allow_shm_create, true)?
                .ok_or_else(|| anyhow::anyhow!("cortex.sqlite not found at {}", cortex_db.display()))?;

        let events_conn = match events_db {
            Some(ep) => open_readonly_wal_safe_checked(ep, expected_euid, allow_shm_create, false)?
                .map(Mutex::new),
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

    pub fn workspace_root(&self) -> Option<&Path> {
        self.workspace_root.as_deref()
    }

    pub fn overview_for_namespace(
        &self,
        namespace: Option<&str>,
    ) -> anyhow::Result<AdminOverviewSnapshot> {
        self.overview_for_namespace_scoped(namespace, true)
    }

    pub fn overview_for_namespace_scoped(
        &self,
        namespace: Option<&str>,
        include_local_and_provisional_rules: bool,
    ) -> anyhow::Result<AdminOverviewSnapshot> {
        let conn = self.cortex_conn();
        let ns_opt = namespace.map(str::trim).filter(|s| !s.is_empty());
        let (schema_version, model_id, next_wal_seq, snapshot_epoch): (String, String, i64, i64) =
            conn.query_row(
                "SELECT schema_version, model_id, next_wal_seq, snapshot_epoch FROM cortex_meta WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?;
        let active_nodes: i64 = conn.query_row(
            "SELECT COUNT(*) FROM nodes
             WHERE stage_status = 'ACTIVE'
               AND epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
               AND (?1 IS NULL OR namespace = ?1
                    OR (LENGTH(namespace) > LENGTH(?1) + 2
                        AND SUBSTR(namespace, 1, LENGTH(?1) + 2) = (?1 || '::')))",
            params![ns_opt],
            |r| r.get(0),
        )?;
        let provisional_nodes: i64 = conn.query_row(
            "SELECT COUNT(*) FROM nodes
             WHERE stage_status = 'ACTIVE'
               AND epistemic_status = 'PROVISIONAL'
               AND (?1 IS NULL OR namespace = ?1
                    OR (LENGTH(namespace) > LENGTH(?1) + 2
                        AND SUBSTR(namespace, 1, LENGTH(?1) + 2) = (?1 || '::')))",
            params![ns_opt],
            |r| r.get(0),
        )?;
        let deprecated_nodes: i64 = conn.query_row(
            "SELECT COUNT(*) FROM nodes
             WHERE stage_status = 'DEPRECATED'
               AND (?1 IS NULL OR namespace = ?1
                    OR (LENGTH(namespace) > LENGTH(?1) + 2
                        AND SUBSTR(namespace, 1, LENGTH(?1) + 2) = (?1 || '::')))",
            params![ns_opt],
            |r| r.get(0),
        )?;
        let pending_hitl_count: i64 = if ns_opt.is_some() {
            conn.query_row(
                "SELECT COUNT(*)
                 FROM pending_hitl_mutations m
                 INNER JOIN nodes n
                   ON n.namespace = m.target_namespace
                  AND n.uid = m.target_uid
                 WHERE m.status = 'PENDING'
                   AND (m.target_namespace = ?1
                        OR (LENGTH(m.target_namespace) > LENGTH(?1) + 2
                            AND SUBSTR(m.target_namespace, 1, LENGTH(?1) + 2) = (?1 || '::')))",
                params![ns_opt],
                |r| r.get(0),
            )?
        } else {
            conn.query_row(
                "SELECT COUNT(*) FROM pending_hitl_mutations WHERE status = 'PENDING'",
                [],
                |r| r.get(0),
            )?
        };
        let applied_migrations = if sqlite_table_exists(&conn, "schema_migrations")? {
            conn.query_row("SELECT COUNT(*) FROM schema_migrations", [], |r| r.get::<_, i64>(0))?
        } else {
            0
        };
        drop(conn);

        let rules_count = match self.list_rules_scoped(include_local_and_provisional_rules) {
            Ok(r) => r.len(),
            Err(e) if e.to_string().contains("POLICY_TAMPER_DETECTED") => return Err(e),
            Err(_) => 0,
        };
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

    pub fn list_pending_hitl_for_namespace(
        &self,
        namespace: Option<&str>,
        limit: usize,
    ) -> anyhow::Result<Vec<AdminPendingHitlItem>> {
        let cap = limit.clamp(1, 500) as i64;
        let ns_opt = namespace.map(str::trim).filter(|s| !s.is_empty());
        let conn = self.cortex_conn();
        let has_approvals = sqlite_table_exists(&conn, "hitl_approvals")?;
        let has_v5_cols = pending_hitl_has_v5_columns(&conn)?;
        let mut stmt = match (ns_opt.is_some(), has_v5_cols) {
            (true, true) => conn.prepare(
                "SELECT m.mutation_id, m.target_uid, m.target_rev_seq,
                        COALESCE(n.title, ''), COALESCE(n.body, ''), COALESCE(n.reversibility, 'two_way_door'),
                        m.requested_action, m.status, m.actor, m.reason, m.created_at,
                        m.supersedes_uid, m.related_candidates_json
                 FROM pending_hitl_mutations m
                 INNER JOIN nodes n
                   ON n.namespace = m.target_namespace
                  AND n.uid = m.target_uid
                 WHERE m.status = 'PENDING'
                   AND (m.target_namespace = ?1
                        OR (LENGTH(m.target_namespace) > LENGTH(?1) + 2
                            AND SUBSTR(m.target_namespace, 1, LENGTH(?1) + 2) = (?1 || '::')))
                 ORDER BY m.created_at DESC, m.mutation_id ASC
                 LIMIT ?2",
            )?,
            (false, true) => conn.prepare(
                "SELECT m.mutation_id, m.target_uid, m.target_rev_seq,
                        COALESCE(n.title, ''), COALESCE(n.body, ''), COALESCE(n.reversibility, 'two_way_door'),
                        m.requested_action, m.status, m.actor, m.reason, m.created_at,
                        m.supersedes_uid, m.related_candidates_json
                 FROM pending_hitl_mutations m
                 LEFT JOIN nodes n
                   ON n.namespace = m.target_namespace
                  AND n.uid = m.target_uid
                 WHERE m.status = 'PENDING' AND (?1 IS NULL OR 1 = 1)
                 ORDER BY m.created_at DESC, m.mutation_id ASC
                 LIMIT ?2",
            )?,
            (true, false) => conn.prepare(
                "SELECT m.mutation_id, m.target_uid, m.target_rev_seq,
                        COALESCE(n.title, ''), COALESCE(n.body, ''), COALESCE(n.reversibility, 'two_way_door'),
                        m.requested_action, m.status, m.actor, m.reason, m.created_at,
                        NULL, NULL
                 FROM pending_hitl_mutations m
                 INNER JOIN nodes n
                   ON n.namespace = m.target_namespace
                  AND n.uid = m.target_uid
                 WHERE m.status = 'PENDING'
                   AND (m.target_namespace = ?1
                        OR (LENGTH(m.target_namespace) > LENGTH(?1) + 2
                            AND SUBSTR(m.target_namespace, 1, LENGTH(?1) + 2) = (?1 || '::')))
                 ORDER BY m.created_at DESC, m.mutation_id ASC
                 LIMIT ?2",
            )?,
            (false, false) => conn.prepare(
                "SELECT m.mutation_id, m.target_uid, m.target_rev_seq,
                        COALESCE(n.title, ''), COALESCE(n.body, ''), COALESCE(n.reversibility, 'two_way_door'),
                        m.requested_action, m.status, m.actor, m.reason, m.created_at,
                        NULL, NULL
                 FROM pending_hitl_mutations m
                 LEFT JOIN nodes n
                   ON n.namespace = m.target_namespace
                  AND n.uid = m.target_uid
                 WHERE m.status = 'PENDING' AND (?1 IS NULL OR 1 = 1)
                 ORDER BY m.created_at DESC, m.mutation_id ASC
                 LIMIT ?2",
            )?,
        };

        let mut rows = stmt
            .query_map(params![ns_opt, cap], |r| {
                let supersedes_uid = r
                    .get::<_, Option<String>>(11)?
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let related_candidates_json = r
                    .get::<_, Option<String>>(12)?
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                Ok(AdminPendingHitlItem {
                    mutation_id: r.get(0)?,
                    target_uid: r.get(1)?,
                    target_rev_seq: r.get(2)?,
                    target_title: r.get(3)?,
                    target_body: r.get(4)?,
                    target_reversibility: r.get(5)?,
                    requested_action: r.get(6)?,
                    status: r.get(7)?,
                    actor: r.get(8)?,
                    reason: r.get(9)?,
                    approvals_count: 0,
                    created_at: r.get(10)?,
                    supersedes_uid,
                    related_candidates_json,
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
        self.list_nodes_scoped(namespace, epistemic_status, stage_status, false, limit)
    }

    pub fn list_nodes_scoped(
        &self,
        namespace: Option<&str>,
        epistemic_status: Option<&str>,
        stage_status: Option<&str>,
        redact_local_only_body: bool,
        limit: usize,
    ) -> anyhow::Result<Vec<AdminNodeItem>> {
        let cap = limit.clamp(1, 1000) as i64;
        let ns_opt = namespace.map(str::trim).filter(|s| !s.is_empty());
        let conn = self.cortex_conn();
        let has_epistemic_meta = sqlite_table_exists(&conn, "adr_epistemic_meta")?;
        let mut stmt = if has_epistemic_meta {
            conn.prepare(
                "SELECT n.uid, n.namespace, n.node_type, n.title, n.body, n.epistemic_status,
                        n.stage_status, n.reversibility, n.sensitivity, n.rev_seq, n.wal_seq,
                        n.valid_from, n.updated_at, n.review_horizon_days,
                        m.last_reviewed_at, m.contest_status, m.revocation_kind
                 FROM nodes n
                 LEFT JOIN adr_epistemic_meta m
                   ON m.namespace = n.namespace AND m.uid = n.uid
                 WHERE (?1 IS NULL OR n.namespace = ?1
                        OR (LENGTH(n.namespace) > LENGTH(?1) + 2
                            AND SUBSTR(n.namespace, 1, LENGTH(?1) + 2) = (?1 || '::')))
                   AND (?2 IS NULL OR n.epistemic_status = ?2)
                   AND (?3 IS NULL OR n.stage_status = ?3)
                 ORDER BY n.wal_seq DESC, n.rowid_id DESC
                 LIMIT ?4",
            )?
        } else {
            conn.prepare(
                "SELECT uid, namespace, node_type, title, body, epistemic_status,
                        stage_status, reversibility, sensitivity, rev_seq, wal_seq,
                        valid_from, updated_at, review_horizon_days,
                        NULL, NULL, NULL
                 FROM nodes
                 WHERE (?1 IS NULL OR namespace = ?1
                        OR (LENGTH(namespace) > LENGTH(?1) + 2
                            AND SUBSTR(namespace, 1, LENGTH(?1) + 2) = (?1 || '::')))
                   AND (?2 IS NULL OR epistemic_status = ?2)
                   AND (?3 IS NULL OR stage_status = ?3)
                 ORDER BY wal_seq DESC, rowid_id DESC
                 LIMIT ?4",
            )?
        };
        let rows = stmt
            .query_map(params![ns_opt, epistemic_status, stage_status, cap], |r| {
                let sensitivity: String = r.get(8)?;
                let raw_body: String = r.get(4)?;
                let body = if redact_local_only_body && sensitivity == "local_only" {
                    REDACTED_LOCAL_ONLY_BODY.to_string()
                } else {
                    raw_body
                };
                let contest_raw: Option<String> = r.get(15)?;
                let contest_status = contest_raw.filter(|s| s == "contested" || s == "resolved");
                Ok(AdminNodeItem {
                    uid: r.get(0)?,
                    namespace: r.get(1)?,
                    node_type: r.get(2)?,
                    title: r.get(3)?,
                    body,
                    epistemic_status: r.get(5)?,
                    stage_status: r.get(6)?,
                    reversibility: r.get(7)?,
                    sensitivity,
                    rev_seq: r.get(9)?,
                    wal_seq: r.get(10)?,
                    valid_from: r.get(11)?,
                    updated_at: r.get(12)?,
                    review_horizon_days: r.get(13)?,
                    last_reviewed_at: r.get(14)?,
                    contest_status,
                    revocation_kind: r.get(16)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn list_rules(&self) -> anyhow::Result<Vec<AdminRuleItem>> {
        self.list_rules_scoped(true)
    }

    pub fn list_rules_scoped(
        &self,
        include_local_and_provisional: bool,
    ) -> anyhow::Result<Vec<AdminRuleItem>> {
        match self.workspace_root.as_deref() {
            Some(ws) => list_rules_nofollow(ws, include_local_and_provisional),
            None => Ok(Vec::new()),
        }
    }

    /// Read archived revision history across both `node_revisions` and `edge_revisions` (`DC-6`),
    /// enforcing namespace scoping and optional `local_only` body redaction.
    pub fn list_entity_revisions_for_namespace(
        &self,
        namespace: Option<&str>,
        entity_id: Option<&str>,
        redact_local_only_body: bool,
        limit: usize,
    ) -> anyhow::Result<Vec<AdminEntityRevisionItem>> {
        let cap = limit.clamp(1, 500);
        let cap_i64 = cap as i64;
        let ns_opt = namespace.map(str::trim).filter(|s| !s.is_empty());
        let id_opt = entity_id.map(str::trim).filter(|s| !s.is_empty());
        let conn = self.cortex_conn();
        let mut out = Vec::new();

        if sqlite_table_exists(&conn, "node_revisions")? {
            let mut stmt = conn.prepare(
                "SELECT namespace, node_uid, rev_seq, title, body, epistemic_status,
                        stage_status, sensitivity, valid_from, valid_until, wal_seq,
                        change_reason, archived_at
                 FROM node_revisions
                 WHERE (?1 IS NULL OR namespace = ?1
                        OR (LENGTH(namespace) > LENGTH(?1) + 2
                            AND SUBSTR(namespace, 1, LENGTH(?1) + 2) = (?1 || '::')))
                   AND (?2 IS NULL OR node_uid = ?2)
                 ORDER BY archived_at DESC, wal_seq DESC, rev_seq DESC
                 LIMIT ?3",
            )?;
            let node_rows = stmt
                .query_map(params![ns_opt, id_opt, cap_i64], |r| {
                    let sensitivity: String = r.get(7)?;
                    let redact = redact_local_only_body && sensitivity == "local_only";
                    let title_or_relation: String = if redact {
                        REDACTED_LOCAL_ONLY_BODY.to_string()
                    } else {
                        r.get(3)?
                    };
                    let body_or_weight: String = if redact {
                        REDACTED_LOCAL_ONLY_BODY.to_string()
                    } else {
                        r.get(4)?
                    };
                    let change_reason: String = if redact {
                        REDACTED_LOCAL_ONLY_BODY.to_string()
                    } else {
                        r.get(11)?
                    };
                    Ok(AdminEntityRevisionItem {
                        entity_kind: "node".to_string(),
                        entity_id: r.get(1)?,
                        namespace: r.get(0)?,
                        rev_seq: r.get(2)?,
                        title_or_relation,
                        body_or_weight,
                        epistemic_status: Some(r.get(5)?),
                        stage_status: r.get(6)?,
                        sensitivity: Some(sensitivity),
                        valid_from: r.get(8)?,
                        valid_until: r.get(9)?,
                        wal_seq: r.get(10)?,
                        change_reason,
                        archived_at: r.get(12)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            out.extend(node_rows);
        }

        if sqlite_table_exists(&conn, "edge_revisions")? {
            let redact_flag: i64 = if redact_local_only_body { 1 } else { 0 };
            let mut stmt = if ns_opt.is_some() {
                conn.prepare(
                    "SELECT e.namespace, r.edge_id, r.rev_seq, r.relation, r.weight,
                            r.stage_status, r.valid_from, r.valid_until, r.wal_seq,
                            r.change_reason, r.archived_at,
                            COALESCE(s.sensitivity, 'local_only'),
                            COALESCE(d.sensitivity, 'local_only')
                     FROM edge_revisions r
                     INNER JOIN edges e ON e.edge_id = r.edge_id
                     LEFT JOIN nodes s ON s.namespace = e.namespace AND s.uid = e.src_uid
                     LEFT JOIN nodes d ON d.namespace = e.namespace AND d.uid = e.dst_uid
                     WHERE (e.namespace = ?1
                            OR (LENGTH(e.namespace) > LENGTH(?1) + 2
                                AND SUBSTR(e.namespace, 1, LENGTH(?1) + 2) = (?1 || '::')))
                       AND (?4 = 0 OR (e.edge_id IS NOT NULL
                                   AND s.sensitivity IN ('public', 'shareable')
                                   AND d.sensitivity IN ('public', 'shareable')))
                       AND (?2 IS NULL OR r.edge_id = ?2)
                     ORDER BY r.archived_at DESC, r.wal_seq DESC, r.rev_seq DESC
                     LIMIT ?3",
                )?
            } else {
                conn.prepare(
                    "SELECT COALESCE(e.namespace, ''), r.edge_id, r.rev_seq, r.relation, r.weight,
                            r.stage_status, r.valid_from, r.valid_until, r.wal_seq,
                            r.change_reason, r.archived_at,
                            COALESCE(s.sensitivity, 'local_only'),
                            COALESCE(d.sensitivity, 'local_only')
                     FROM edge_revisions r
                     LEFT JOIN edges e ON e.edge_id = r.edge_id
                     LEFT JOIN nodes s ON s.namespace = e.namespace AND s.uid = e.src_uid
                     LEFT JOIN nodes d ON d.namespace = e.namespace AND d.uid = e.dst_uid
                     WHERE (?1 IS NULL OR 1 = 1)
                       AND (?4 = 0 OR (e.edge_id IS NOT NULL
                                   AND s.sensitivity IN ('public', 'shareable')
                                   AND d.sensitivity IN ('public', 'shareable')))
                       AND (?2 IS NULL OR r.edge_id = ?2)
                     ORDER BY r.archived_at DESC, r.wal_seq DESC, r.rev_seq DESC
                     LIMIT ?3",
                )?
            };
            let edge_rows = stmt
                .query_map(params![ns_opt, id_opt, cap_i64, redact_flag], |r| {
                    let weight: f64 = r.get(4)?;
                    let src_sens: String = r.get(11)?;
                    let dst_sens: String = r.get(12)?;
                    let eff_sens = if src_sens.eq_ignore_ascii_case("local_only")
                        || dst_sens.eq_ignore_ascii_case("local_only")
                    {
                        "local_only"
                    } else if src_sens.eq_ignore_ascii_case("shareable")
                        || dst_sens.eq_ignore_ascii_case("shareable")
                    {
                        "shareable"
                    } else {
                        "public"
                    };
                    Ok(AdminEntityRevisionItem {
                        entity_kind: "edge".to_string(),
                        entity_id: r.get(1)?,
                        namespace: r.get(0)?,
                        rev_seq: r.get(2)?,
                        title_or_relation: r.get(3)?,
                        body_or_weight: format!("{weight:.3}"),
                        epistemic_status: None,
                        stage_status: r.get(5)?,
                        sensitivity: Some(eff_sens.to_string()),
                        valid_from: r.get(6)?,
                        valid_until: r.get(7)?,
                        wal_seq: r.get(8)?,
                        change_reason: r.get(9)?,
                        archived_at: r.get(10)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            out.extend(edge_rows);
        }

        if sqlite_table_exists(&conn, "adr_amendment_revisions")? {
            let redact_flag: i64 = if redact_local_only_body { 1 } else { 0 };
            let mut stmt = conn.prepare(
                "SELECT r.namespace, r.src_uid, r.dst_uid, r.origin, r.rev_seq,
                        r.stage_status, r.valid_from, r.valid_until, r.wal_seq,
                        r.change_reason, r.archived_at,
                        COALESCE(s.sensitivity, 'local_only'),
                        COALESCE(d.sensitivity, 'local_only')
                 FROM adr_amendment_revisions r
                 LEFT JOIN nodes s ON s.namespace = r.namespace AND s.uid = r.src_uid
                 LEFT JOIN nodes d ON d.namespace = r.namespace AND d.uid = r.dst_uid
                 WHERE (?1 IS NULL OR r.namespace = ?1
                        OR (LENGTH(r.namespace) > LENGTH(?1) + 2
                            AND SUBSTR(r.namespace, 1, LENGTH(?1) + 2) = (?1 || '::')))
                   AND (?4 = 0 OR (s.sensitivity IN ('public', 'shareable')
                               AND d.sensitivity IN ('public', 'shareable')))
                   AND (?2 IS NULL
                        OR ('AMENDS:' || r.src_uid || '->' || r.dst_uid) = ?2
                        OR r.src_uid = ?2
                        OR r.dst_uid = ?2)
                 ORDER BY r.archived_at DESC, r.wal_seq DESC, r.rev_seq DESC
                 LIMIT ?3",
            )?;
            let am_rows = stmt
                .query_map(params![ns_opt, id_opt, cap_i64, redact_flag], |r| {
                    let src_uid: String = r.get(1)?;
                    let dst_uid: String = r.get(2)?;
                    let origin: String = r.get(3)?;
                    let src_sens: String = r.get(11)?;
                    let dst_sens: String = r.get(12)?;
                    let eff_sens = if src_sens == "local_only" || dst_sens == "local_only" {
                        "local_only"
                    } else if src_sens == "shareable" || dst_sens == "shareable" {
                        "shareable"
                    } else {
                        "public"
                    };
                    Ok(AdminEntityRevisionItem {
                        entity_kind: "adr_amendment".to_string(),
                        entity_id: format!("AMENDS:{src_uid}->{dst_uid}"),
                        namespace: r.get(0)?,
                        rev_seq: r.get(4)?,
                        title_or_relation: format!("AMENDS ({origin})"),
                        body_or_weight: format!("{src_uid} -> {dst_uid}"),
                        epistemic_status: None,
                        stage_status: r.get(5)?,
                        sensitivity: Some(eff_sens.to_string()),
                        valid_from: r.get(6)?,
                        valid_until: r.get(7)?,
                        wal_seq: r.get(8)?,
                        change_reason: r.get(9)?,
                        archived_at: r.get(10)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            out.extend(am_rows);
        }

        out.sort_by(|a, b| {
            b.archived_at
                .cmp(&a.archived_at)
                .then_with(|| b.wal_seq.cmp(&a.wal_seq))
                .then_with(|| a.entity_kind.cmp(&b.entity_kind))
                .then_with(|| a.entity_id.cmp(&b.entity_id))
                .then_with(|| b.rev_seq.cmp(&a.rev_seq))
        });
        out.truncate(cap);
        Ok(out)
    }
}

fn pending_hitl_has_v5_columns(conn: &Connection) -> rusqlite::Result<bool> {
    let mut stmt = conn.prepare("PRAGMA table_info(pending_hitl_mutations)")?;
    let mut has_sup = false;
    let mut has_rel = false;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name == "supersedes_uid" {
            has_sup = true;
        } else if name == "related_candidates_json" {
            has_rel = true;
        }
    }
    Ok(has_sup && has_rel)
}

fn inspect_sidecar_tamper(path: &Path, expected_euid: u32) -> anyhow::Result<bool> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) if is_os_sandbox_eperm_io(&e) => {
            anyhow::bail!("SANDBOX_EPERM inspecting `{}`: {e}", path.display())
        }
        Err(e) => anyhow::bail!(
            "POLICY_TAMPER_DETECTED: failed inspecting `{}`: {e}",
            path.display()
        ),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                anyhow::bail!(
                    "POLICY_TAMPER_DETECTED: `{}` must be a regular non-symlink file",
                    path.display()
                );
            }
            if meta.uid() != expected_euid {
                anyhow::bail!(
                    "POLICY_TAMPER_DETECTED: EUID mismatch on `{}` (expected {expected_euid}, got {})",
                    path.display(),
                    meta.uid()
                );
            }
            Ok(true)
        }
    }
}

fn validate_ancestors_nofollow(db_path: &Path, required: bool) -> anyhow::Result<Option<PathBuf>> {
    let raw_bytes = db_path.as_os_str().as_encoded_bytes();
    if raw_bytes.is_empty()
        || raw_bytes.contains(&0)
        || db_path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        anyhow::bail!(
            "POLICY_TAMPER_DETECTED: unsafe SQLite path `{}`",
            db_path.display()
        );
    }
    let abs = if db_path.is_absolute() {
        db_path.to_path_buf()
    } else {
        let cwd = std::env::current_dir().map_err(|e| {
            if is_os_sandbox_eperm_io(&e) {
                anyhow::anyhow!("SANDBOX_EPERM resolving cwd: {e}")
            } else {
                anyhow::anyhow!(
                    "POLICY_TAMPER_DETECTED: failed resolving cwd for `{}`: {e}",
                    db_path.display()
                )
            }
        })?;
        cwd.join(db_path)
    };

    let Some(parent_dir) = abs.parent() else {
        return Ok(Some(abs));
    };
    let mut acc = PathBuf::new();
    for comp in parent_dir.components() {
        acc.push(comp.as_os_str());
        if matches!(
            comp,
            std::path::Component::RootDir
                | std::path::Component::Prefix(_)
                | std::path::Component::CurDir
        ) {
            continue;
        }
        match fs::symlink_metadata(&acc) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) if is_os_sandbox_eperm_io(&e) => {
                if !required {
                    return Ok(None);
                }
                anyhow::bail!("SANDBOX_EPERM inspecting `{}`: {e}", acc.display());
            }
            Err(e) => {
                anyhow::bail!(
                    "POLICY_TAMPER_DETECTED: failed inspecting `{}`: {e}",
                    acc.display()
                );
            }
            Ok(pm) => {
                let is_macos_root =
                    pm.file_type().is_symlink() && cortex_core::fs_safe::is_macos_os_root_symlink(&acc);
                if (!is_macos_root && pm.file_type().is_symlink())
                    || (!is_macos_root && !pm.is_dir())
                    || (is_macos_root && !acc.is_dir())
                {
                    anyhow::bail!(
                        "POLICY_TAMPER_DETECTED: SQLite ancestor `{}` must be a real non-symlink directory",
                        acc.display()
                    );
                }
            }
        }
    }
    Ok(Some(abs))
}

fn open_readonly_wal_safe_checked(
    db_path: &Path,
    expected_euid: u32,
    allow_shm_create: bool,
    required: bool,
) -> anyhow::Result<Option<Connection>> {
    // Reject empty/NUL/`..` paths and any symlinked ancestor directory before inspecting
    // `-journal` so `POLICY_TAMPER_DETECTED` always preempts unreadable hot-journal verdicts.
    let Some(abs_db) = validate_ancestors_nofollow(db_path, required)? else {
        return Ok(None);
    };

    // Check `<db>`, `-wal`, and `-shm` tamper before `-journal` so tamper always preempts `64`/`77`.
    let mut wal_os = OsString::from(abs_db.as_os_str());
    wal_os.push("-wal");
    let mut shm_os = OsString::from(abs_db.as_os_str());
    shm_os.push("-shm");
    let mut journal_os = OsString::from(abs_db.as_os_str());
    journal_os.push("-journal");

    for target in [abs_db.as_path(), Path::new(&wal_os), Path::new(&shm_os)] {
        if let Err(err) = inspect_sidecar_tamper(target, expected_euid) {
            if !required && err.to_string().contains("SANDBOX_EPERM") {
                return Ok(None);
            }
            return Err(err);
        }
    }
    match inspect_sidecar_tamper(Path::new(&journal_os), expected_euid) {
        Ok(true) if !allow_shm_create => {
            if !required {
                return Ok(None);
            }
            anyhow::bail!(
                "hot rollback journal `{}` present; refusing immutable read — recover via `cortex serve`",
                Path::new(&journal_os).display()
            );
        }
        Ok(_) => {}
        Err(err) if !required && err.to_string().contains("SANDBOX_EPERM") => return Ok(None),
        Err(err) => return Err(err),
    }

    match open_sqlite_readonly_wal_safe(&abs_db, expected_euid, allow_shm_create) {
        OpenRoOutcome::Opened(conn) => Ok(Some(conn)),
        OpenRoOutcome::Absent => Ok(None),
        OpenRoOutcome::Tamper(msg) => anyhow::bail!("{msg}"),
        OpenRoOutcome::SandboxRestricted(msg) => {
            if !required {
                Ok(None)
            } else {
                anyhow::bail!("SANDBOX_EPERM: {msg}")
            }
        }
        OpenRoOutcome::Unreadable(msg) => {
            if !required {
                Ok(None)
            } else {
                anyhow::bail!("{msg}")
            }
        }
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

#[cfg(test)]
mod tests;
