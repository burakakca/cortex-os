//! Read-only aggregate telemetry for U-Gate v2 `EscalateConflict` HITL resolutions.
//!
//! Opens strictly the sibling `cortex.sqlite` next to `metrics.jsonl` in read-only mode
//! (`O_NOFOLLOW`, `SQLITE_OPEN_READ_ONLY`, `PRAGMA query_only = ON`) and returns strictly
//! aggregate integer counts and ratios with zero workspace paths, UIDs, or `local_only` prose.

#![forbid(unsafe_code)]

use crate::harnesses::io_safe::{HARNESS_O_NOFOLLOW, HARNESS_O_NONBLOCK};
use crate::ipc::current_euid;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Windowed U-Gate v2 `EscalateConflict` cohort telemetry (`created_at >= cutoff`) alongside
/// in-window triage resolution counts (`COALESCE(resolved_at, created_at) >= cutoff`).
/// Contains strictly integer counts and ratios (zero workspace namespaces, UIDs, or rule prose).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct UgateHitlWindowStats {
    pub days: u32,
    pub pending: usize,
    pub approved: usize,
    pub rejected: usize,
    pub expired: usize,
    pub resolved_total: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejected_ratio: Option<f64>,
    pub workspaces_with_resolved: usize,
    pub workspaces_above_10pct_fp: usize,
    #[serde(default)]
    pub resolved_in_window_approved: usize,
    #[serde(default)]
    pub resolved_in_window_rejected: usize,
}

/// Aggregate U-Gate v2 `EscalateConflict` resolution telemetry across local workspaces.
/// Contains strictly integer counts and ratios (zero workspace namespaces, UIDs, or rule prose).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct UgateHitlStatsReport {
    pub pending: usize,
    pub approved: usize,
    pub rejected: usize,
    pub expired: usize,
    pub resolved_total: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejected_ratio: Option<f64>,
    pub workspaces_with_resolved: usize,
    pub workspaces_above_10pct_fp: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windowed: Option<UgateHitlWindowStats>,
}

fn verify_optional_sqlite_sidecar(path: &Path, euid: u32) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot stat `{}`: {e}", path.display())),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.uid() != euid {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: refusing symlink, non-regular, or foreign-owned sqlite sidecar `{}`",
                    path.display()
                ));
            }
            Ok(())
        }
    }
}

fn sqlite_sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn parse_iso_unix_secs(iso: &str) -> Option<u64> {
    cortex_core::util::parse_canonical_utc_sort_key(iso.trim())
        .and_then(|(secs, _)| u64::try_from(secs).ok())
}

fn optional_text_column(row: &rusqlite::Row<'_>, idx: usize) -> Option<String> {
    match row.get_ref(idx) {
        Ok(rusqlite::types::ValueRef::Text(bytes)) => {
            std::str::from_utf8(bytes).ok().map(ToOwned::to_owned)
        }
        _ => None,
    }
}

fn finalize_workspace_fp_counts(per_workspace: &BTreeMap<String, (usize, usize)>) -> (usize, usize) {
    let mut with_resolved = 0usize;
    let mut above_10pct = 0usize;
    for (ws_approved, ws_rejected) in per_workspace.values().copied() {
        let ws_resolved = ws_approved.saturating_add(ws_rejected);
        if ws_resolved > 0 {
            with_resolved += 1;
            if ws_rejected.saturating_mul(10) > ws_resolved {
                above_10pct += 1;
            }
        }
    }
    (with_resolved, above_10pct)
}

/// Query aggregate U-Gate v2 `EscalateConflict` HITL outcomes from the sibling `cortex.sqlite`
/// alongside `metrics_path` using strictly read-only SQLite access.
///
/// - Missing or 0-byte `cortex.sqlite` fails soft (`Ok(None)`).
/// - Symlink, non-regular file, foreign UID, or tampered `-wal`/`-shm` sidecars fail closed with
///   `POLICY_TAMPER_DETECTED`.
pub fn query_ugate_hitl_stats_readonly(
    metrics_path: &Path,
) -> Result<Option<UgateHitlStatsReport>, String> {
    query_ugate_hitl_stats_readonly_inner(metrics_path, None)
}

/// Query both lifetime and trailing-`days` windowed U-Gate v2 `EscalateConflict` HITL outcomes
/// from the sibling `cortex.sqlite` alongside `metrics_path` using strictly read-only SQLite
/// access.
pub fn query_ugate_hitl_stats_readonly_windowed(
    metrics_path: &Path,
    days: u32,
    now_unix: u64,
) -> Result<Option<UgateHitlStatsReport>, String> {
    query_ugate_hitl_stats_readonly_inner(metrics_path, Some((days, now_unix)))
}

fn query_ugate_hitl_stats_readonly_inner(
    metrics_path: &Path,
    window_opt: Option<(u32, u64)>,
) -> Result<Option<UgateHitlStatsReport>, String> {
    let Some(parent) = metrics_path.parent() else {
        return Ok(None);
    };
    let db_path = parent.join("cortex.sqlite");
    let euid = current_euid();

    let stat_meta = match fs::symlink_metadata(&db_path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot stat `{}`: {e}", db_path.display())),
        Ok(meta) => meta,
    };
    if stat_meta.file_type().is_symlink()
        || !stat_meta.file_type().is_file()
        || stat_meta.uid() != euid
    {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: refusing symlink, non-regular, or foreign-owned sqlite database `{}`",
            db_path.display()
        ));
    }
    if stat_meta.len() == 0 {
        return Ok(None);
    }

    verify_optional_sqlite_sidecar(&sqlite_sidecar_path(&db_path, "-wal"), euid)?;
    verify_optional_sqlite_sidecar(&sqlite_sidecar_path(&db_path, "-shm"), euid)?;

    let probe = OpenOptions::new()
        .read(true)
        .custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK)
        .open(&db_path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                format!(
                    "POLICY_TAMPER_DETECTED: refusing symlink sqlite database `{}`: {e}",
                    db_path.display()
                )
            } else {
                format!("failed opening `{}`: {e}", db_path.display())
            }
        })?;
    let opened_meta = probe
        .metadata()
        .map_err(|e| format!("cannot fstat `{}`: {e}", db_path.display()))?;
    if !opened_meta.file_type().is_file()
        || opened_meta.uid() != euid
        || opened_meta.dev() != stat_meta.dev()
        || opened_meta.ino() != stat_meta.ino()
    {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: sqlite database `{}` changed identity or ownership during verification",
            db_path.display()
        ));
    }
    drop(probe);

    let Ok(conn) = Connection::open_with_flags(
        &db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) else {
        return Ok(None);
    };
    if conn
        .execute_batch("PRAGMA query_only = ON; PRAGMA busy_timeout = 1000;")
        .is_err()
    {
        return Ok(None);
    }

    let has_table: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'pending_hitl_mutations')",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map(|v| v != 0)
        .unwrap_or(false);
    if !has_table {
        return Ok(None);
    }

    let has_resolved_at = conn
        .prepare("PRAGMA table_info(pending_hitl_mutations)")
        .ok()
        .and_then(|mut s| {
            let mut found = false;
            let mapped = s
                .query_map([], |row| row.get::<_, String>(1))
                .ok()?;
            for col in mapped.flatten() {
                if col.eq_ignore_ascii_case("resolved_at") {
                    found = true;
                    break;
                }
            }
            Some(found)
        })
        .unwrap_or(false);

    let sql = if has_resolved_at {
        "SELECT target_namespace, status, created_at, resolved_at
         FROM pending_hitl_mutations
         WHERE actor = 'ugate_v2_escalate_conflict'"
    } else {
        "SELECT target_namespace, status, created_at, NULL
         FROM pending_hitl_mutations
         WHERE actor = 'ugate_v2_escalate_conflict'"
    };
    let mut stmt = match conn.prepare(sql) {
        Ok(s) => s,
        Err(_) => return Ok(None),
    };

    let mut report = UgateHitlStatsReport::default();
    let mut per_workspace: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let cutoff_opt =
        window_opt.map(|(days, now_unix)| (days, now_unix.saturating_sub((days as u64).saturating_mul(86_400))));
    let mut win_report = cutoff_opt.map(|(days, _)| UgateHitlWindowStats {
        days,
        ..UgateHitlWindowStats::default()
    });
    let mut win_per_workspace: BTreeMap<String, (usize, usize)> = BTreeMap::new();

    let rows = match stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            optional_text_column(row, 2),
            optional_text_column(row, 3),
        ))
    }) {
        Ok(r) => r,
        Err(_) => return Ok(None),
    };

    for row_res in rows {
        let Ok((namespace, status, created_at_opt, resolved_at_opt)) = row_res else {
            return Ok(None);
        };
        match status.as_str() {
            "PENDING" => report.pending = report.pending.saturating_add(1),
            "APPROVED" => {
                report.approved = report.approved.saturating_add(1);
                let entry = per_workspace.entry(namespace.clone()).or_insert((0, 0));
                entry.0 = entry.0.saturating_add(1);
            }
            "REJECTED" => {
                report.rejected = report.rejected.saturating_add(1);
                let entry = per_workspace.entry(namespace.clone()).or_insert((0, 0));
                entry.1 = entry.1.saturating_add(1);
            }
            "EXPIRED" => report.expired = report.expired.saturating_add(1),
            _ => {}
        }

        if let (Some((_, cutoff)), Some(win)) = (cutoff_opt, win_report.as_mut()) {
            let created_ts = created_at_opt.as_deref().and_then(parse_iso_unix_secs);
            if created_ts.is_some_and(|ts| ts >= cutoff) {
                match status.as_str() {
                    "PENDING" => win.pending = win.pending.saturating_add(1),
                    "APPROVED" => {
                        win.approved = win.approved.saturating_add(1);
                        let entry = win_per_workspace.entry(namespace.clone()).or_insert((0, 0));
                        entry.0 = entry.0.saturating_add(1);
                    }
                    "REJECTED" => {
                        win.rejected = win.rejected.saturating_add(1);
                        let entry = win_per_workspace.entry(namespace).or_insert((0, 0));
                        entry.1 = entry.1.saturating_add(1);
                    }
                    "EXPIRED" => win.expired = win.expired.saturating_add(1),
                    _ => {}
                }
            }
            if matches!(status.as_str(), "APPROVED" | "REJECTED") {
                let effective_resolved_ts = match resolved_at_opt
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(raw_resolved) => parse_iso_unix_secs(raw_resolved),
                    None => created_ts,
                };
                if effective_resolved_ts.is_some_and(|ts| ts >= cutoff) {
                    if status == "APPROVED" {
                        win.resolved_in_window_approved =
                            win.resolved_in_window_approved.saturating_add(1);
                    } else {
                        win.resolved_in_window_rejected =
                            win.resolved_in_window_rejected.saturating_add(1);
                    }
                }
            }
        }
    }

    report.resolved_total = report.approved.saturating_add(report.rejected);
    report.rejected_ratio = (report.resolved_total > 0)
        .then(|| (report.rejected as f64) / (report.resolved_total as f64));
    let (ws_res, ws_fp) = finalize_workspace_fp_counts(&per_workspace);
    report.workspaces_with_resolved = ws_res;
    report.workspaces_above_10pct_fp = ws_fp;

    if let Some(mut win) = win_report {
        win.resolved_total = win.approved.saturating_add(win.rejected);
        win.rejected_ratio =
            (win.resolved_total > 0).then(|| (win.rejected as f64) / (win.resolved_total as f64));
        let (win_ws_res, win_ws_fp) = finalize_workspace_fp_counts(&win_per_workspace);
        win.workspaces_with_resolved = win_ws_res;
        win.workspaces_above_10pct_fp = win_ws_fp;
        report.windowed = Some(win);
    }

    Ok(Some(report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn missing_and_zero_byte_db_fail_soft_and_symlink_db_fails_closed() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-hitl-stats-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let metrics = base.join("metrics.jsonl");

        // Missing sibling DB -> Ok(None).
        assert_eq!(query_ugate_hitl_stats_readonly(&metrics).unwrap(), None);

        // Zero-byte placeholder DB -> Ok(None).
        let db = base.join("cortex.sqlite");
        fs::write(&db, b"").unwrap();
        assert_eq!(query_ugate_hitl_stats_readonly(&metrics).unwrap(), None);

        // Symlinked DB -> fail closed with POLICY_TAMPER_DETECTED.
        let outside = base.join("outside.sqlite");
        fs::write(&outside, b"not empty").unwrap();
        fs::remove_file(&db).unwrap();
        symlink(&outside, &db).unwrap();
        let err = query_ugate_hitl_stats_readonly(&metrics)
            .expect_err("symlinked cortex.sqlite must fail closed");
        assert!(err.contains("POLICY_TAMPER_DETECTED"), "got: {err}");

        // Symlinked WAL sidecar -> fail closed with POLICY_TAMPER_DETECTED.
        fs::remove_file(&db).unwrap();
        fs::write(&db, b"non-empty-placeholder").unwrap();
        let wal = base.join("cortex.sqlite-wal");
        symlink(&outside, &wal).unwrap();
        let wal_err = query_ugate_hitl_stats_readonly(&metrics)
            .expect_err("symlinked cortex.sqlite-wal must fail closed");
        assert!(wal_err.contains("POLICY_TAMPER_DETECTED"), "got: {wal_err}");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn aggregates_escalate_conflict_fp_across_workspaces_without_leaking_namespaces() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-hitl-agg-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let metrics = base.join("metrics.jsonl");
        let db = base.join("cortex.sqlite");

        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE pending_hitl_mutations (
                mutation_id TEXT PRIMARY KEY,
                target_namespace TEXT NOT NULL,
                target_uid TEXT NOT NULL,
                target_rev_seq INTEGER NOT NULL,
                requested_action TEXT NOT NULL,
                status TEXT NOT NULL,
                actor TEXT NOT NULL,
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL
            );",
        )
        .unwrap();

        let rows = [
            // Workspace A: 9 approved, 1 rejected -> 10.0% (NOT strictly above 10%)
            ("m-a1", "ws-secret-alpha", "APPROVED", "ugate_v2_escalate_conflict"),
            ("m-a2", "ws-secret-alpha", "APPROVED", "ugate_v2_escalate_conflict"),
            ("m-a3", "ws-secret-alpha", "APPROVED", "ugate_v2_escalate_conflict"),
            ("m-a4", "ws-secret-alpha", "APPROVED", "ugate_v2_escalate_conflict"),
            ("m-a5", "ws-secret-alpha", "APPROVED", "ugate_v2_escalate_conflict"),
            ("m-a6", "ws-secret-alpha", "APPROVED", "ugate_v2_escalate_conflict"),
            ("m-a7", "ws-secret-alpha", "APPROVED", "ugate_v2_escalate_conflict"),
            ("m-a8", "ws-secret-alpha", "APPROVED", "ugate_v2_escalate_conflict"),
            ("m-a9", "ws-secret-alpha", "APPROVED", "ugate_v2_escalate_conflict"),
            ("m-a10", "ws-secret-alpha", "REJECTED", "ugate_v2_escalate_conflict"),
            ("m-a11", "ws-secret-alpha", "PENDING", "ugate_v2_escalate_conflict"),
            // Workspace B: 2 approved, 1 rejected -> 33.3% (> 10% FP!)
            ("m-b1", "ws-secret-beta", "APPROVED", "ugate_v2_escalate_conflict"),
            ("m-b2", "ws-secret-beta", "APPROVED", "ugate_v2_escalate_conflict"),
            ("m-b3", "ws-secret-beta", "REJECTED", "ugate_v2_escalate_conflict"),
            ("m-b4", "ws-secret-beta", "EXPIRED", "ugate_v2_escalate_conflict"),
            // Workspace C: only PENDING -> not counted in workspaces_with_resolved
            ("m-c1", "ws-secret-gamma", "PENDING", "ugate_v2_escalate_conflict"),
            // Non-EscalateConflict actor -> must be excluded
            ("m-other", "ws-secret-beta", "REJECTED", "mcp_teach_rule"),
        ];
        for (id, ns, status, actor) in rows {
            conn.execute(
                "INSERT INTO pending_hitl_mutations
                 (mutation_id, target_namespace, target_uid, target_rev_seq, requested_action, status, actor, reason, created_at)
                 VALUES (?1, ?2, 'U-1', 1, 'PROMOTE_TEACH_RULE', ?3, ?4, 'secret local_only prose', '2026-01-01T00:00:00Z')",
                rusqlite::params![id, ns, status, actor],
            )
            .unwrap();
        }
        drop(conn);

        let stats = query_ugate_hitl_stats_readonly(&metrics)
            .expect("query readonly")
            .expect("stats present");
        assert_eq!(stats.pending, 2);
        assert_eq!(stats.approved, 11);
        assert_eq!(stats.rejected, 2);
        assert_eq!(stats.expired, 1);
        assert_eq!(stats.resolved_total, 13);
        assert!((stats.rejected_ratio.unwrap() - (2.0 / 13.0)).abs() < 1e-9);
        assert_eq!(stats.workspaces_with_resolved, 2);
        assert_eq!(stats.workspaces_above_10pct_fp, 1);

        let json = serde_json::to_string(&stats).unwrap();
        assert!(!json.contains("ws-secret"));
        assert!(!json.contains("local_only"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn windowed_hitl_stats_separates_created_cohort_from_backlog_triage_and_handles_legacy_schema() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-hitl-win-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let metrics = base.join("metrics.jsonl");
        let db = base.join("cortex.sqlite");

        // Reference clock: 2026-12-25T12:00:00Z -> 7-day cutoff: 2026-12-18T12:00:00Z.
        let now_unix = parse_iso_unix_secs("2026-12-25T12:00:00Z").expect("now");

        // 1. Full schema with `resolved_at`: old backlog resolved in window must NOT pollute
        //    the created-in-window cohort ratio, while resolved_in_window counts track triage.
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE pending_hitl_mutations (
                mutation_id TEXT PRIMARY KEY,
                target_namespace TEXT NOT NULL,
                target_uid TEXT NOT NULL,
                target_rev_seq INTEGER NOT NULL,
                requested_action TEXT NOT NULL,
                status TEXT NOT NULL,
                actor TEXT NOT NULL,
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL,
                resolved_at TEXT
            );",
        )
        .unwrap();
        let full_rows: [(&str, &str, &str, &str, Option<&str>); 5] = [
            // Created 20 days ago, rejected yesterday -> lifetime rejected, NOT in 7d created cohort,
            // YES in resolved_in_window_rejected.
            (
                "m-old-backlog",
                "ws-secret-a",
                "REJECTED",
                "2026-12-05T10:00:00Z",
                Some("2026-12-24T10:00:00Z"),
            ),
            // Created 2 days ago, approved 1 day ago -> in both 7d cohort and resolved_in_window.
            (
                "m-new-ok",
                "ws-secret-a",
                "APPROVED",
                "2026-12-23T10:00:00Z",
                Some("2026-12-24T11:00:00Z"),
            ),
            // Created 1 day ago, still pending -> in 7d pending cohort.
            (
                "m-new-pending",
                "ws-secret-b",
                "PENDING",
                "2026-12-24T09:00:00Z",
                None,
            ),
            // Created 30 days ago, rejected 29 days ago -> lifetime only.
            (
                "m-ancient",
                "ws-secret-b",
                "REJECTED",
                "2026-11-25T10:00:00Z",
                Some("2026-11-26T10:00:00Z"),
            ),
            // Malformed timestamp -> preserved in lifetime totals, skipped only for windowed bucket.
            (
                "m-bad-ts",
                "ws-secret-c",
                "REJECTED",
                "not-a-timestamp",
                None,
            ),
        ];
        for (id, ns, status, created, resolved) in full_rows {
            conn.execute(
                "INSERT INTO pending_hitl_mutations
                 (mutation_id, target_namespace, target_uid, target_rev_seq, requested_action, status, actor, reason, created_at, resolved_at)
                 VALUES (?1, ?2, 'U-1', 1, 'PROMOTE_TEACH_RULE', ?3, 'ugate_v2_escalate_conflict', 'secret prose', ?4, ?5)",
                rusqlite::params![id, ns, status, created, resolved],
            )
            .unwrap();
        }
        drop(conn);

        let rep = query_ugate_hitl_stats_readonly_windowed(&metrics, 7, now_unix)
            .expect("query windowed")
            .expect("stats present");
        assert_eq!(rep.pending, 1);
        assert_eq!(rep.approved, 1);
        assert_eq!(rep.rejected, 3);
        assert_eq!(rep.resolved_total, 4);

        let win = rep.windowed.as_ref().expect("windowed stats");
        assert_eq!(win.days, 7);
        assert_eq!(win.pending, 1);
        assert_eq!(win.approved, 1);
        assert_eq!(win.rejected, 0);
        assert_eq!(win.resolved_total, 1);
        assert_eq!(win.rejected_ratio, Some(0.0));
        assert_eq!(win.workspaces_with_resolved, 1);
        assert_eq!(win.workspaces_above_10pct_fp, 0);
        assert_eq!(win.resolved_in_window_approved, 1);
        assert_eq!(win.resolved_in_window_rejected, 1);

        let json = serde_json::to_string(&rep).unwrap();
        assert!(!json.contains("ws-secret"));
        assert!(!json.contains("secret prose"));

        // 2. Legacy minimal schema lacking `resolved_at` column still works cleanly.
        let legacy_db = base.join("legacy/cortex.sqlite");
        fs::create_dir_all(legacy_db.parent().unwrap()).unwrap();
        let lconn = Connection::open(&legacy_db).unwrap();
        lconn
            .execute_batch(
                "CREATE TABLE pending_hitl_mutations (
                    mutation_id TEXT PRIMARY KEY,
                    target_namespace TEXT NOT NULL,
                    target_uid TEXT NOT NULL,
                    target_rev_seq INTEGER NOT NULL,
                    requested_action TEXT NOT NULL,
                    status TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );",
            )
            .unwrap();
        lconn
            .execute(
                "INSERT INTO pending_hitl_mutations
                 (mutation_id, target_namespace, target_uid, target_rev_seq, requested_action, status, actor, reason, created_at)
                 VALUES ('m1', 'ws-leg', 'U-1', 1, 'PROMOTE_TEACH_RULE', 'REJECTED', 'ugate_v2_escalate_conflict', 'x', '2026-12-24T10:00:00Z')",
                [],
            )
            .unwrap();
        drop(lconn);

        let leg_rep = query_ugate_hitl_stats_readonly_windowed(
            &base.join("legacy/metrics.jsonl"),
            7,
            now_unix,
        )
        .expect("legacy windowed ok")
        .expect("legacy present");
        let leg_win = leg_rep.windowed.expect("legacy windowed");
        assert_eq!(leg_win.rejected, 1);
        assert_eq!(leg_win.resolved_in_window_rejected, 1);

        // 3. NULL created_at, non-UTC offset (+05:00), and malformed non-empty resolved_at must
        //    never wipe out lifetime totals or falsely count into windowed buckets.
        let edge_db = base.join("edge/cortex.sqlite");
        fs::create_dir_all(edge_db.parent().unwrap()).unwrap();
        let econn = Connection::open(&edge_db).unwrap();
        econn
            .execute_batch(
                "CREATE TABLE pending_hitl_mutations (
                    mutation_id TEXT PRIMARY KEY,
                    target_namespace TEXT NOT NULL,
                    target_uid TEXT NOT NULL,
                    target_rev_seq INTEGER NOT NULL,
                    requested_action TEXT NOT NULL,
                    status TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    created_at TEXT,
                    resolved_at TEXT
                );",
            )
            .unwrap();
        econn
            .execute(
                "INSERT INTO pending_hitl_mutations
                 (mutation_id, target_namespace, target_uid, target_rev_seq, requested_action, status, actor, reason, created_at, resolved_at)
                 VALUES
                 ('e-null', 'ws-e', 'U-1', 1, 'PROMOTE_TEACH_RULE', 'REJECTED', 'ugate_v2_escalate_conflict', 'x', NULL, NULL),
                 ('e-offset', 'ws-e', 'U-2', 1, 'PROMOTE_TEACH_RULE', 'REJECTED', 'ugate_v2_escalate_conflict', 'x', '2026-12-18T13:00:00+05:00', NULL),
                 ('e-bad-res', 'ws-e', 'U-3', 1, 'PROMOTE_TEACH_RULE', 'APPROVED', 'ugate_v2_escalate_conflict', 'x', '2026-12-24T10:00:00Z', 'corrupt-resolved-ts')",
                [],
            )
            .unwrap();
        drop(econn);

        let edge_rep = query_ugate_hitl_stats_readonly_windowed(
            &base.join("edge/metrics.jsonl"),
            7,
            now_unix,
        )
        .expect("edge windowed ok")
        .expect("NULL created_at must not drop report");
        assert_eq!(edge_rep.rejected, 2);
        assert_eq!(edge_rep.approved, 1);
        let edge_win = edge_rep.windowed.expect("edge windowed");
        assert_eq!(edge_win.rejected, 0, "NULL and non-UTC +05:00 must stay excluded from 7d window");
        assert_eq!(edge_win.approved, 1, "valid UTC created_at row stays counted in 7d cohort");
        assert_eq!(
            edge_win.resolved_in_window_approved, 0,
            "malformed non-empty resolved_at must NOT fall back to created_at"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
