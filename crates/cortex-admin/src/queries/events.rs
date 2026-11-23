//! Read-only SQLite governance event, heatmap, and FinOps queries for `cortex-admin` (`#14`).

#![forbid(unsafe_code)]

use super::AdminReadStore;
use crate::dto::{AdminFinOpsReport, AdminGovernanceEventItem, AdminViolationHeatmapRow};
use cortex_core::{TokenStatsSummary, TokenSurfaceBreakdown};
use rusqlite::{params, Connection};

impl AdminReadStore {
    pub fn list_governance_events(
        &self,
        limit: usize,
    ) -> anyhow::Result<Vec<AdminGovernanceEventItem>> {
        self.list_governance_events_for_namespace(None, limit)
    }

    pub fn list_governance_events_for_namespace(
        &self,
        namespace: Option<&str>,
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
        let ns_opt = namespace.map(str::trim).filter(|s| !s.is_empty());
        let mut stmt = conn.prepare(
            "SELECT event_id, namespace, harness, event_kind, decision,
                    exit_code, rule_or_uid, detail_json, created_at
             FROM governance_events
             WHERE (?1 IS NULL OR namespace = ?1
                    OR (LENGTH(namespace) > LENGTH(?1) + 2
                        AND SUBSTR(namespace, 1, LENGTH(?1) + 2) = (?1 || '::')))
             ORDER BY created_at DESC, id DESC
             LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![ns_opt, cap], |r| {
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
        self.violation_heatmap_for_namespace(None, days, limit)
    }

    pub fn violation_heatmap_for_namespace(
        &self,
        namespace: Option<&str>,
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
        let ns_opt = namespace.map(str::trim).filter(|s| !s.is_empty());
        let mut stmt = conn.prepare(
            "SELECT COALESCE(NULLIF(TRIM(rule_or_uid), ''), event_kind) AS target_key,
                    harness,
                    SUM(CASE WHEN decision = 'deny' OR exit_code != 0 THEN 1 ELSE 0 END) AS denials,
                    COUNT(*) AS total_events
             FROM governance_events
             WHERE created_at >= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?1)
               AND (?2 IS NULL OR namespace = ?2
                    OR (LENGTH(namespace) > LENGTH(?2) + 2
                        AND SUBSTR(namespace, 1, LENGTH(?2) + 2) = (?2 || '::')))
             GROUP BY target_key, harness
             ORDER BY denials DESC, total_events DESC, target_key ASC, harness ASC
             LIMIT ?3",
        )?;
        let rows = stmt
            .query_map(params![modifier, ns_opt, cap], |r| {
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
        self.finops_report_for_namespace(None, days)
    }

    pub fn finops_report_for_namespace(
        &self,
        namespace: Option<&str>,
        days: u32,
    ) -> anyhow::Result<AdminFinOpsReport> {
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
        let ns_opt = namespace.map(str::trim).filter(|s| !s.is_empty());
        let (total_inv, total_est, total_saved, total_trunc): (i64, i64, i64, i64) = conn
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(estimated_tokens), 0),
                        COALESCE(SUM(saved_tokens_dedup), 0), COALESCE(SUM(truncated), 0)
                 FROM token_usage_events
                 WHERE created_at >= ?1
                   AND (?2 IS NULL OR namespace = ?2
                        OR (LENGTH(namespace) > LENGTH(?2) + 2
                            AND SUBSTR(namespace, 1, LENGTH(?2) + 2) = (?2 || '::')))",
                params![cutoff_iso, ns_opt],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?;
        let gov_denials: i64 = if sqlite_table_exists(&conn, "governance_events")? {
            conn.query_row(
                "SELECT COUNT(*) FROM governance_events
                 WHERE created_at >= ?1
                   AND (decision = 'deny' OR exit_code != 0)
                   AND (?2 IS NULL OR namespace = ?2
                        OR (LENGTH(namespace) > LENGTH(?2) + 2
                            AND SUBSTR(namespace, 1, LENGTH(?2) + 2) = (?2 || '::')))",
                params![cutoff_iso, ns_opt],
                |r| r.get(0),
            )?
        } else {
            0
        };

        let mut stmt = conn.prepare(
            "SELECT surface, COUNT(*), COALESCE(SUM(estimated_tokens), 0),
                    COALESCE(SUM(saved_tokens_dedup), 0), COALESCE(SUM(truncated), 0)
             FROM token_usage_events
             WHERE created_at >= ?1
               AND (?2 IS NULL OR namespace = ?2
                    OR (LENGTH(namespace) > LENGTH(?2) + 2
                        AND SUBSTR(namespace, 1, LENGTH(?2) + 2) = (?2 || '::')))
             GROUP BY surface ORDER BY COALESCE(SUM(estimated_tokens), 0) DESC, surface ASC",
        )?;
        let by_surface = stmt
            .query_map(params![cutoff_iso, ns_opt], |r| {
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

pub(crate) fn sqlite_table_exists(conn: &Connection, table: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        params![table],
        |r| r.get(0),
    )
}
