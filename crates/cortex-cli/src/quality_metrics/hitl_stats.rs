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

/// Query aggregate U-Gate v2 `EscalateConflict` HITL outcomes from the sibling `cortex.sqlite`
/// alongside `metrics_path` using strictly read-only SQLite access.
///
/// - Missing or 0-byte `cortex.sqlite` fails soft (`Ok(None)`).
/// - Symlink, non-regular file, foreign UID, or tampered `-wal`/`-shm` sidecars fail closed with
///   `POLICY_TAMPER_DETECTED`.
pub fn query_ugate_hitl_stats_readonly(
    metrics_path: &Path,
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

    let mut stmt = match conn.prepare(
        "SELECT target_namespace, status, COUNT(*)
         FROM pending_hitl_mutations
         WHERE actor = 'ugate_v2_escalate_conflict'
         GROUP BY target_namespace, status",
    ) {
        Ok(s) => s,
        Err(_) => return Ok(None),
    };

    let mut report = UgateHitlStatsReport::default();
    let mut per_workspace: BTreeMap<String, (usize, usize)> = BTreeMap::new();

    let rows = match stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, i64>(2)?,
        ))
    }) {
        Ok(r) => r,
        Err(_) => return Ok(None),
    };

    for row_res in rows {
        let Ok((namespace, status, count_raw)) = row_res else {
            return Ok(None);
        };
        let count = usize::try_from(count_raw).unwrap_or(0);
        match status.as_str() {
            "PENDING" => report.pending = report.pending.saturating_add(count),
            "APPROVED" => {
                report.approved = report.approved.saturating_add(count);
                let entry = per_workspace.entry(namespace).or_insert((0, 0));
                entry.0 = entry.0.saturating_add(count);
            }
            "REJECTED" => {
                report.rejected = report.rejected.saturating_add(count);
                let entry = per_workspace.entry(namespace).or_insert((0, 0));
                entry.1 = entry.1.saturating_add(count);
            }
            "EXPIRED" => report.expired = report.expired.saturating_add(count),
            _ => {}
        }
    }

    report.resolved_total = report.approved.saturating_add(report.rejected);
    report.rejected_ratio = (report.resolved_total > 0)
        .then(|| (report.rejected as f64) / (report.resolved_total as f64));
    for (ws_approved, ws_rejected) in per_workspace.values().copied() {
        let ws_resolved = ws_approved.saturating_add(ws_rejected);
        if ws_resolved > 0 {
            report.workspaces_with_resolved += 1;
            if ws_rejected.saturating_mul(10) > ws_resolved {
                report.workspaces_above_10pct_fp += 1;
            }
        }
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
}
