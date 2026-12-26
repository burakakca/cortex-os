//! `DOC-12` ("Scoped Access Grants Audit") strictly read-only, zero-model preflight check
//! (`ADR-0002`, `TM-24`, `TM-29`, `TM-30`).
//!
//! Guarantees:
//! - Strictly `StatelessZeroModel` (`heavy_inits == 0`): opens ZERO SQLite databases.
//! - Strictly read-only: creates ZERO files or directories in `workspace` or `$CORTEX_HOME`.
//! - Fails closed (`status = "fail"`, `EXIT 78` `GRANT_STORE_TAMPERED`) on ANY directory/file
//!   permission violation, symlink (`O_NOFOLLOW`), foreign UID, `BLAKE3_keyed` MAC failure, or
//!   `epoch.lock` rollback mismatch.
//! - Surfaces active or overdue `--permanent` standing grants with `status = "warn"` (`EXIT 0`)
//!   and exact `cortex grant review <ID>` / `cortex grant revoke <ID>` remediation commands.

#![forbid(unsafe_code)]

use crate::commands::common::compute_workspace_namespace_readonly;
use crate::doctor::{DoctorCheckResult, DoctorOptions};
use crate::exit_codes::CanonicalExitCode;
use crate::grants::reauth::audit_reauth_store_readonly;
use crate::grants::{audit_grants_store_readonly, current_unix_secs};
use cortex_core::grants::{
    ActiveGrant, GrantDuration, GrantStatus, is_grant_currently_valid, is_standing_grant_overdue,
};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct Doc12Result {
    pub summary_label: String,
    pub active_grants: usize,
    pub standing_grants: usize,
    pub overdue_standing_grants: usize,
    pub check: DoctorCheckResult,
}

fn is_grant_active_for_audit(g: &ActiveGrant, now_unix: u64) -> bool {
    let sid_opt = match &g.duration {
        GrantDuration::Session { session_id, .. } => Some(session_id.as_str()),
        _ => None,
    };
    is_grant_currently_valid(g, now_unix, sid_opt)
}

fn doc12_error_result(
    err_str: String,
    first_failure: &mut Option<(CanonicalExitCode, String)>,
) -> Doc12Result {
    if crate::doctor::is_os_sandbox_eperm_msg(&err_str) {
        let msg = format!(
            "SANDBOX_EPERM: cannot audit `$CORTEX_HOME/grants` under OS sandbox: {err_str}"
        );
        if first_failure.is_none() {
            *first_failure = Some((CanonicalExitCode::SandboxUnavailable, msg.clone()));
        }
        Doc12Result {
            summary_label: "sandbox_restricted".to_string(),
            active_grants: 0,
            standing_grants: 0,
            overdue_standing_grants: 0,
            check: DoctorCheckResult {
                id: "DOC-12".to_string(),
                title: "Scoped Access Grants Audit".to_string(),
                status: "sandbox_restricted".to_string(),
                detail: msg,
                remediation: Some(crate::doctor::SANDBOX_EPERM_REMEDIATION.to_string()),
            },
        }
    } else {
        let msg = format!("GRANT_STORE_TAMPERED: {err_str}");
        if first_failure
            .as_ref()
            .is_none_or(|(c, _)| *c != CanonicalExitCode::PolicyTamperDetected)
        {
            *first_failure = Some((CanonicalExitCode::PolicyTamperDetected, msg.clone()));
        }
        Doc12Result {
            summary_label: "fail".to_string(),
            active_grants: 0,
            standing_grants: 0,
            overdue_standing_grants: 0,
            check: DoctorCheckResult {
                id: "DOC-12".to_string(),
                title: "Scoped Access Grants Audit".to_string(),
                status: "fail".to_string(),
                detail: msg,
                remediation: Some(
                    "Inspect `$CORTEX_HOME/grants/` permissions (0700 dir / 0600 files), symlinks, and MAC integrity, or remove `$CORTEX_HOME/grants/` to reset to strict default-deny."
                        .to_string(),
                ),
            },
        }
    }
}

/// Evaluate `DOC-12` ("Scoped Access Grants Audit") at deterministic timestamp `now_unix`.
pub fn run_doc12_access_grants_check(
    workspace: &Path,
    cortex_home: &Path,
    now_unix: u64,
    first_failure: &mut Option<(CanonicalExitCode, String)>,
) -> Doc12Result {
    let grants_dir = cortex_home.join("grants");
    let workspace_ns = compute_workspace_namespace_readonly(workspace);

    let snap_opt = match audit_grants_store_readonly(&grants_dir, &workspace_ns) {
        Ok(None) => {
            return Doc12Result {
                summary_label: "ok".to_string(),
                active_grants: 0,
                standing_grants: 0,
                overdue_standing_grants: 0,
                check: DoctorCheckResult {
                    id: "DOC-12".to_string(),
                    title: "Scoped Access Grants Audit".to_string(),
                    status: "ok".to_string(),
                    detail: "0 active grants; grant store not initialized (clean baseline)"
                        .to_string(),
                    remediation: None,
                },
            };
        }
        Err(err) => return doc12_error_result(err.to_string(), first_failure),
        Ok(Some(snap_opt)) => snap_opt,
    };

    let reauth_count = match audit_reauth_store_readonly(&grants_dir) {
        Ok(count) => count,
        Err(err) => return doc12_error_result(err.to_string(), first_failure),
    };
    let reauth_suffix = if reauth_count > 0 {
        format!(", reauth_sessions={reauth_count}")
    } else {
        String::new()
    };

    match snap_opt {
        None => Doc12Result {
            summary_label: "ok".to_string(),
            active_grants: 0,
            standing_grants: 0,
            overdue_standing_grants: 0,
            check: DoctorCheckResult {
                id: "DOC-12".to_string(),
                title: "Scoped Access Grants Audit".to_string(),
                status: "ok".to_string(),
                detail: format!(
                    "verified grant store (active_grants=0, standing=0, overdue_standing=0{reauth_suffix})"
                ),
                remediation: None,
            },
        },
        Some(snap) => {
            let mut active_grants = 0usize;
            let mut standing_entries: Vec<(&ActiveGrant, bool)> = Vec::new();

            for g in &snap.grants {
                if g.status != GrantStatus::Active {
                    continue;
                }
                if matches!(g.duration, GrantDuration::Standing { .. }) {
                    let overdue = is_standing_grant_overdue(g, now_unix);
                    if !overdue && is_grant_active_for_audit(g, now_unix) {
                        active_grants += 1;
                    }
                    standing_entries.push((g, overdue));
                } else if is_grant_active_for_audit(g, now_unix) {
                    active_grants += 1;
                }
            }

            // Sort overdue standing grants first so remediation surfaces urgent renewals first.
            standing_entries
                .sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.grant_id.cmp(&b.0.grant_id)));

            let standing_count = standing_entries.len();
            let overdue_count = standing_entries.iter().filter(|(_, ov)| *ov).count();

            if standing_count > 0 {
                let summary_label = if overdue_count > 0 {
                    "warn_standing_overdue"
                } else {
                    "warn_standing"
                };
                let previews: Vec<String> = standing_entries
                    .iter()
                    .take(6)
                    .map(|(g, ov)| {
                        let next_rev = match &g.duration {
                            GrantDuration::Standing { next_review_at, .. } => {
                                next_review_at.as_str()
                            }
                            _ => "unknown",
                        };
                        if *ov {
                            format!(
                                "{} [OVERDUE next_review={} target={}]",
                                g.grant_id,
                                next_rev,
                                g.target.display_summary()
                            )
                        } else {
                            format!(
                                "{} [next_review={} target={}]",
                                g.grant_id,
                                next_rev,
                                g.target.display_summary()
                            )
                        }
                    })
                    .collect();
                let remediations: Vec<String> = standing_entries
                    .iter()
                    .take(4)
                    .map(|(g, _)| {
                        format!(
                            "`cortex grant review {}` or `cortex grant revoke {}`",
                            g.grant_id, g.grant_id
                        )
                    })
                    .collect();
                Doc12Result {
                    summary_label: summary_label.to_string(),
                    active_grants,
                    standing_grants: standing_count,
                    overdue_standing_grants: overdue_count,
                    check: DoctorCheckResult {
                        id: "DOC-12".to_string(),
                        title: "Scoped Access Grants Audit".to_string(),
                        status: "warn".to_string(),
                        detail: format!(
                            "active_grants={active_grants}, standing={standing_count}, overdue_standing={overdue_count}{reauth_suffix}; standing_grants=[{}]",
                            previews.join(", ")
                        ),
                        remediation: Some(format!(
                            "Review or revoke standing grants: {}",
                            remediations.join("; ")
                        )),
                    },
                }
            } else {
                Doc12Result {
                    summary_label: "ok".to_string(),
                    active_grants,
                    standing_grants: 0,
                    overdue_standing_grants: 0,
                    check: DoctorCheckResult {
                        id: "DOC-12".to_string(),
                        title: "Scoped Access Grants Audit".to_string(),
                        status: "ok".to_string(),
                        detail: format!(
                            "verified grant store (active_grants={active_grants}, standing=0, overdue_standing=0{reauth_suffix})"
                        ),
                        remediation: None,
                    },
                }
            }
        }
    }
}

pub(crate) fn run_doc12_for_options(
    opts: &DoctorOptions,
    first_failure: &mut Option<(CanonicalExitCode, String)>,
) -> Doc12Result {
    run_doc12_access_grants_check(
        &opts.workspace,
        &opts.cortex_home,
        current_unix_secs(),
        first_failure,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::common::resolve_workspace_namespace;
    use crate::doctor::execute_doctor_checks;
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    fn snapshot_tree(root: &Path) -> BTreeSet<PathBuf> {
        let mut out = BTreeSet::new();
        fn walk(base: &Path, cur: &Path, out: &mut BTreeSet<PathBuf>) {
            let Ok(entries) = fs::read_dir(cur) else {
                return;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                if let Ok(rel) = p.strip_prefix(base) {
                    out.insert(rel.to_path_buf());
                }
                if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                    walk(base, &p, out);
                }
            }
        }
        if root.exists() {
            walk(root, root, &mut out);
        }
        out
    }

    #[test]
    fn doc12_and_doctor_are_strictly_readonly_in_fresh_git_repo_m12() {
        let root = std::env::temp_dir().join(format!(
            "cx-doc12-m12-{}-{}",
            std::process::id(),
            crate::xml_envelope::generate_csprng_nonce_128()
                .unwrap_or_else(|_| "1234abcd".to_string())
                .chars()
                .take(8)
                .collect::<String>()
        ));
        let _ = fs::remove_dir_all(&root);
        let ws = root.join("fresh-repo");
        let cortex_home = root.join("cortex-home");
        fs::create_dir_all(&ws).expect("mkdir ws");

        let init_status = Command::new("git")
            .args(["init", "-q"])
            .current_dir(&ws)
            .status()
            .expect("git init");
        assert!(init_status.success(), "git init failed");
        assert!(!ws.join(".git/cortex").exists());
        assert!(!cortex_home.exists());

        let before_ws = snapshot_tree(&ws);
        let ns_readonly = compute_workspace_namespace_readonly(&ws);
        assert!(ns_readonly.starts_with("ws:"));
        assert!(
            !ws.join(".git/cortex").exists(),
            "compute_workspace_namespace_readonly must not create .git/cortex"
        );

        let mut first_failure = None;
        let doc12 =
            run_doc12_access_grants_check(&ws, &cortex_home, 1_700_000_000, &mut first_failure);
        assert_eq!(doc12.check.status, "ok");
        assert!(first_failure.is_none());

        let report = execute_doctor_checks(&DoctorOptions {
            workspace: ws.clone(),
            cortex_home: cortex_home.clone(),
            socket_override: None,
            heavy_inits: 0,
        });
        assert_eq!(report.heavy_inits, 0);
        let doc04 = report
            .checks
            .iter()
            .find(|c| c.id == "DOC-04")
            .expect("DOC-04 present");
        assert!(
            doc04.detail.contains("daemon_listening="),
            "DOC-04 detail={}",
            doc04.detail
        );
        let doc05 = report
            .checks
            .iter()
            .find(|c| c.id == "DOC-05")
            .expect("DOC-05 present");
        assert_eq!(doc05.status, "ok", "DOC-05 detail={}", doc05.detail);
        assert!(
            doc05.detail.contains("scip_sensitivity=local_only")
                && doc05.detail.contains("scip_index=absent"),
            "DOC-05 detail={}",
            doc05.detail
        );
        let doc13 = report
            .checks
            .iter()
            .find(|c| c.id == "DOC-13")
            .expect("DOC-13 present");
        assert_eq!(doc13.status, "ok", "DOC-13 detail={}", doc13.detail);
        assert!(
            doc13.remediation.as_deref().is_some_and(|r| {
                r.starts_with("Optional:")
                    && !r.contains("cortex policy reseal")
                    && r.contains("cortex init --write-policy-lock")
            }),
            "DOC-13 absent lockfile must provide optional init/protect advisory without invalid reseal hint: {:?}",
            doc13.remediation
        );
        assert!(
            !ws.join(".git/cortex").exists(),
            "cortex doctor must NEVER create .git/cortex/"
        );
        assert!(
            !ws.join(".git/cortex/ws_cap.token").exists(),
            "cortex doctor must NEVER create .git/cortex/ws_cap.token"
        );
        assert!(
            !cortex_home.exists(),
            "cortex doctor must NEVER create $CORTEX_HOME"
        );

        let after_ws = snapshot_tree(&ws);
        assert_eq!(
            before_ws, after_ws,
            "cortex doctor must create 0 files or directories in a fresh git repo"
        );

        // Verify namespace digest matches `resolve_workspace_namespace` identically.
        let ns_full = resolve_workspace_namespace(&ws, None);
        assert_eq!(ns_readonly, ns_full);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn doc12_audits_reauth_store_readonly_and_fails_closed_on_tamper() {
        use crate::grants::reauth::{REAUTH_SESSIONS_FILENAME, mint_reauth_session_in_store};
        use crate::ipc::current_euid;
        use cortex_sys::proc::ProcInfo;

        let root = std::env::temp_dir().join(format!(
            "cx-doc12-reauth-{}-{}",
            std::process::id(),
            crate::xml_envelope::generate_csprng_nonce_128()
                .unwrap_or_else(|_| "abcdef12".to_string())
                .chars()
                .take(8)
                .collect::<String>()
        ));
        let _ = fs::remove_dir_all(&root);
        let ws = root.join("repo");
        let cortex_home = root.join("cortex_home");
        let grants_dir = cortex_home.join("grants");
        let events_db = cortex_home.join("events.sqlite");
        let fake_bin = root.join("parent-node");
        fs::create_dir_all(&ws).expect("mkdir ws");
        fs::write(&fake_bin, "#!/bin/sh\n").expect("write bin");
        let canonical_bin = fs::canonicalize(&fake_bin)
            .expect("canon bin")
            .to_string_lossy()
            .into_owned();
        let ws_ns = compute_workspace_namespace_readonly(&ws);
        let now = 1_795_000_000u64;

        let proc_info = ProcInfo {
            pid: 6123,
            ppid: 1,
            pgid: 6123,
            sid: 6123,
            uid: current_euid(),
            exe_path: Some(canonical_bin.clone()),
            comm: Some("parent-node".to_string()),
            has_controlling_tty: false,
            start_time_token: Some(77_889),
        };
        mint_reauth_session_in_store(
            &grants_dir,
            &events_db,
            &ws_ns,
            &proc_info,
            &canonical_bin,
            77_889,
            3_600,
            now,
        )
        .expect("mint reauth");

        let mut first_failure = None;
        let ok_res = run_doc12_access_grants_check(&ws, &cortex_home, now + 5, &mut first_failure);
        assert_eq!(ok_res.check.status, "ok");
        assert!(ok_res.check.detail.contains("reauth_sessions=1"));
        assert!(first_failure.is_none());

        // Tamper 1 byte of reauth_sessions.json -> DOC-12 fails closed with EXIT 78.
        let sessions_path = grants_dir.join(REAUTH_SESSIONS_FILENAME);
        let mut raw = fs::read(&sessions_path).expect("read reauth");
        if let Some(pos) = raw.windows(6).position(|w| w == b"REAUTH") {
            raw[pos] = b'X';
        }
        fs::write(&sessions_path, &raw).expect("write tampered");

        let mut tamper_failure = None;
        let fail_res =
            run_doc12_access_grants_check(&ws, &cortex_home, now + 10, &mut tamper_failure);
        assert_eq!(fail_res.check.status, "fail");
        assert!(fail_res.check.detail.contains("GRANT_STORE_TAMPERED"));
        assert_eq!(
            tamper_failure.expect("failure set").0,
            CanonicalExitCode::PolicyTamperDetected
        );

        let _ = fs::remove_dir_all(&root);
    }
}
