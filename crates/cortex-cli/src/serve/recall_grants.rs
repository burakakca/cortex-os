//! Live per-call Tier-B `<active_grants>` visibility, `ADR-0027` `ReauthSessionAttestation`
//! verification, and disjoint `SessionDedupCache` scoping for daemon `RecallContext`
//! (`ADR-0027`, `ADR-20261222-29EB87`).

#![forbid(unsafe_code)]

use super::{AuthenticatedSession, CortexCoreBackend};
use crate::ipc::current_euid;
pub(crate) use crate::ipc::peer_process::{
    PeerAncestryTier, REAUTH_DEDUP_SCOPE_PREFIX, REAUTH_SUBAGENT_DEDUP_SCOPE_PREFIX,
    UNVERIFIED_ANCESTRY_TRACE_PREFIX, is_reserved_internal_trace_prefix,
};
use crate::xml_envelope::RecallGrantsVisibility;
use cortex_sys::proc::ProcInfo;
use std::io;
use std::path::{Path, PathBuf};

/// Resolved Tier-B `<active_grants>` visibility paired with its disjoint `SessionDedupCache`
/// origin-trace scope key (`ADR-20261222-29EB87`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedRecallGrantsScope {
    pub visibility: RecallGrantsVisibility,
    pub dedup_origin_trace: Option<String>,
}

/// Resolve the daemon's home directory, preferring an explicit test override, then `HOME`, and
/// falling back to POSIX `getpwuid_r(geteuid())` when `HOME` is unset under `launchd`.
pub(crate) fn resolve_daemon_home_dir(home_override: Option<&Path>) -> Option<PathBuf> {
    home_override
        .map(Path::to_path_buf)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|val| !val.is_empty())
                .map(PathBuf::from)
        })
        .or_else(|| cortex_sys::uid::home_dir_for_uid(current_euid()))
}

/// Resolve the strict daemon `grants` directory and effective home directory for recall rendering.
///
/// Preserves `CortexCoreBackend.{cortex_home_override,home_dir_override}` test isolation and
/// `ADR-0002` `TM-29` fail-closed behavior when neither `CORTEX_HOME` nor a real home directory
/// is available.
pub(crate) fn resolve_daemon_grants_dir_and_home(
    cortex_backend: Option<&CortexCoreBackend>,
) -> (Option<PathBuf>, Option<PathBuf>) {
    let ch_env = cortex_backend
        .and_then(|cb| cb.cortex_home_override.clone())
        .or_else(|| {
            std::env::var_os("CORTEX_HOME")
                .filter(|val| !val.is_empty())
                .map(PathBuf::from)
        });
    let home_override = cortex_backend.and_then(|cb| cb.home_dir_override.as_deref());
    let home_env = resolve_daemon_home_dir(home_override);
    let grants_dir_opt = crate::grants::resolve_strict_cortex_home_with_env(
        ch_env.as_deref(),
        home_env.as_deref(),
    )
    .ok()
    .map(|root| root.join("grants"));
    (grants_dir_opt, home_env)
}

/// Resolve 3-state `<active_grants>` visibility for a session without live reauth store lookup
/// (used by unit tests without a backing grants directory).
#[cfg(test)]
pub(crate) fn resolve_session_recall_grants_visibility(
    session: &AuthenticatedSession,
) -> RecallGrantsVisibility {
    resolve_session_recall_grants_scope_with_proc_reader(session, None, 0, |_| {
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "live proc inspection unavailable",
        ))
    })
    .visibility
}

/// Resolve live Tier-B `<active_grants>` visibility and disjoint `SessionDedupCache` scope for
/// an authenticated UDS recall session (`ADR-0027`, `ADR-20261222-29EB87`).
pub(crate) fn resolve_session_recall_grants_scope(
    session: &AuthenticatedSession,
    grants_dir_opt: Option<&Path>,
    now_unix: u64,
) -> ResolvedRecallGrantsScope {
    resolve_session_recall_grants_scope_with_proc_reader(
        session,
        grants_dir_opt,
        now_unix,
        cortex_sys::proc::read_proc_info,
    )
}

pub(crate) fn resolve_session_recall_grants_scope_with_proc_reader<F>(
    session: &AuthenticatedSession,
    grants_dir_opt: Option<&Path>,
    now_unix: u64,
    read_proc: F,
) -> ResolvedRecallGrantsScope
where
    F: FnOnce(u32) -> io::Result<ProcInfo>,
{
    let session_trace = session
        .origin_trace_id
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty());

    match &session.peer_tier {
        PeerAncestryTier::VerifiedHumanParent => {
            if let Some(trace) = session_trace {
                if is_reserved_internal_trace_prefix(trace) {
                    ResolvedRecallGrantsScope {
                        visibility: RecallGrantsVisibility::None,
                        dedup_origin_trace: Some(format!(
                            "{UNVERIFIED_ANCESTRY_TRACE_PREFIX}reserved_client_trace"
                        )),
                    }
                } else {
                    ResolvedRecallGrantsScope {
                        visibility: RecallGrantsVisibility::SubagentReadOnlyOnly,
                        dedup_origin_trace: Some(trace.to_string()),
                    }
                }
            } else if session.peer_privilege_verified {
                ResolvedRecallGrantsScope {
                    visibility: RecallGrantsVisibility::AllWorkspaceGrants,
                    dedup_origin_trace: None,
                }
            } else {
                ResolvedRecallGrantsScope {
                    visibility: RecallGrantsVisibility::None,
                    dedup_origin_trace: Some(format!(
                        "{UNVERIFIED_ANCESTRY_TRACE_PREFIX}unprivileged_peer"
                    )),
                }
            }
        }
        PeerAncestryTier::CleanEnvOrphan { root_candidate } => {
            if let Some(trace) = session_trace
                && is_reserved_internal_trace_prefix(trace)
            {
                return ResolvedRecallGrantsScope {
                    visibility: RecallGrantsVisibility::None,
                    dedup_origin_trace: Some(format!(
                        "{UNVERIFIED_ANCESTRY_TRACE_PREFIX}reserved_client_trace"
                    )),
                };
            }
            if let Some(att_id) = verify_live_orphan_reauth(
                root_candidate,
                grants_dir_opt,
                &session.bound_namespace,
                now_unix,
                read_proc,
            ) {
                if let Some(trace) = session_trace {
                    ResolvedRecallGrantsScope {
                        visibility: RecallGrantsVisibility::SubagentReadOnlyOnly,
                        dedup_origin_trace: Some(format!(
                            "{REAUTH_SUBAGENT_DEDUP_SCOPE_PREFIX}{att_id}:{trace}"
                        )),
                    }
                } else {
                    ResolvedRecallGrantsScope {
                        visibility: RecallGrantsVisibility::AllWorkspaceGrants,
                        dedup_origin_trace: Some(format!("{REAUTH_DEDUP_SCOPE_PREFIX}{att_id}")),
                    }
                }
            } else {
                // Unattested orphan always receives zero grants and ignores any client-supplied
                // trace when keying `SessionDedupCache` so it can never pollute a subagent bucket.
                ResolvedRecallGrantsScope {
                    visibility: RecallGrantsVisibility::None,
                    dedup_origin_trace: Some(format!(
                        "{UNVERIFIED_ANCESTRY_TRACE_PREFIX}unattested_orphan"
                    )),
                }
            }
        }
        PeerAncestryTier::QuarantinedSubagent { trace_id } => {
            let effective = session_trace.unwrap_or_else(|| trace_id.trim());
            if effective.is_empty() || is_reserved_internal_trace_prefix(effective) {
                ResolvedRecallGrantsScope {
                    visibility: RecallGrantsVisibility::None,
                    dedup_origin_trace: Some(format!(
                        "{UNVERIFIED_ANCESTRY_TRACE_PREFIX}reserved_trace"
                    )),
                }
            } else {
                ResolvedRecallGrantsScope {
                    visibility: RecallGrantsVisibility::SubagentReadOnlyOnly,
                    dedup_origin_trace: Some(effective.to_string()),
                }
            }
        }
        PeerAncestryTier::Unverified { reason } => ResolvedRecallGrantsScope {
            visibility: RecallGrantsVisibility::None,
            dedup_origin_trace: Some(format!("{UNVERIFIED_ANCESTRY_TRACE_PREFIX}{reason}")),
        },
    }
}

fn verify_live_orphan_reauth<F>(
    root_candidate: &ProcInfo,
    grants_dir_opt: Option<&Path>,
    workspace_ns: &str,
    now_unix: u64,
    read_proc: F,
) -> Option<String>
where
    F: FnOnce(u32) -> io::Result<ProcInfo>,
{
    let grants_dir = grants_dir_opt
        .filter(|dir| matches!(crate::grants::verify_private_dir_strict(dir), Ok(true)))?;
    let live = read_proc(root_candidate.pid).ok()?;
    let live_matches = live.pid == root_candidate.pid
        && live.uid == root_candidate.uid
        && live.start_time_token.is_some()
        && live.start_time_token == root_candidate.start_time_token
        && live.exe_path.is_some()
        && live.exe_path == root_candidate.exe_path;
    if !live_matches {
        return None;
    }
    match crate::grants::reauth::find_matching_reauth_attestation(
        grants_dir,
        workspace_ns,
        root_candidate,
        now_unix,
    ) {
        Ok(Some(att)) if att.workspace_ns == workspace_ns => Some(att.attestation_id),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grants::reauth::mint_reauth_session_in_store;
    use crate::grants::revoke_grants_in_store;
    use crate::serve::session_dedup::{
        compute_scoped_session_key_with_epoch, derive_session_nonce_hex,
    };
    use crate::xml_envelope::generate_csprng_nonce_128;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn sample_proc(pid: u32, exe: &str, start_time: u64) -> ProcInfo {
        ProcInfo {
            pid,
            ppid: 1,
            pgid: pid,
            sid: pid,
            uid: current_euid(),
            exe_path: Some(exe.to_string()),
            comm: Some("agy".to_string()),
            has_controlling_tty: false,
            start_time_token: Some(start_time),
        }
    }

    fn orphan_session(
        ws: &Path,
        ns: &str,
        root: ProcInfo,
        origin_trace_id: Option<String>,
    ) -> AuthenticatedSession {
        AuthenticatedSession {
            canonical_workspace_root: ws.to_path_buf(),
            bound_namespace: ns.to_string(),
            effective_egress_mode: "cloud_llm",
            origin_trace_id,
            peer_pid: Some(std::process::id()),
            peer_privilege_verified: false,
            peer_tier: PeerAncestryTier::CleanEnvOrphan {
                root_candidate: root,
            },
        }
    }

    #[test]
    fn live_reauth_immediately_promotes_and_revoke_rename_or_spoof_drops_to_none() {
        let nonce = generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-recall-reauth-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        let grants_dir = base.join("grants");
        let bin_dir = base.join("bin");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&grants_dir).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();
        fs::set_permissions(&grants_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let exe_path = bin_dir.join("agy");
        fs::write(&exe_path, b"#!/bin/sh\n").unwrap();
        let canon_exe = fs::canonicalize(&exe_path)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let ws_ns = "ws:recallreauthtest00000000000000";
        let now = 1_800_000_000u64;
        let root = sample_proc(1660, &canon_exe, 42_000_000);

        // 1. Unattested CleanEnvOrphan gets None; even spoofing `origin_trace_id = "sub-1"` gets
        //    None and stays pinned to `__unverified_ancestry__:unattested_orphan`.
        let sess_unattested = orphan_session(&ws, ws_ns, root.clone(), None);
        let scope1 = resolve_session_recall_grants_scope_with_proc_reader(
            &sess_unattested,
            Some(&grants_dir),
            now,
            |_| Ok(root.clone()),
        );
        assert_eq!(scope1.visibility, RecallGrantsVisibility::None);
        assert_eq!(
            scope1.dedup_origin_trace.as_deref(),
            Some("__unverified_ancestry__:unattested_orphan")
        );

        let sess_spoofed = orphan_session(&ws, ws_ns, root.clone(), Some("sub-1".to_string()));
        let scope_spoof = resolve_session_recall_grants_scope_with_proc_reader(
            &sess_spoofed,
            Some(&grants_dir),
            now,
            |_| Ok(root.clone()),
        );
        assert_eq!(scope_spoof.visibility, RecallGrantsVisibility::None);
        assert_eq!(
            scope_spoof.dedup_origin_trace.as_deref(),
            Some("__unverified_ancestry__:unattested_orphan")
        );

        let events_db = base.join("events.sqlite");
        // 2. Mint live ADR-0027 attestation -> same session immediately gets AllWorkspaceGrants!
        let att = mint_reauth_session_in_store(
            &grants_dir,
            &events_db,
            ws_ns,
            &root,
            &canon_exe,
            42_000_000,
            3600,
            now,
        )
        .expect("mint reauth attestation");
        let scope_attested = resolve_session_recall_grants_scope_with_proc_reader(
            &sess_unattested,
            Some(&grants_dir),
            now + 5,
            |_| Ok(root.clone()),
        );
        assert_eq!(
            scope_attested.visibility,
            RecallGrantsVisibility::AllWorkspaceGrants
        );
        let expected_reauth_scope = format!("__reauth__:{}", att.attestation_id);
        assert_eq!(
            scope_attested.dedup_origin_trace.as_deref(),
            Some(expected_reauth_scope.as_str())
        );

        // 3. Attested orphan tagging a delegated subagent call gets SubagentReadOnlyOnly under
        //    disjoint `__reauth_sub__:` scope.
        let scope_attested_sub = resolve_session_recall_grants_scope_with_proc_reader(
            &sess_spoofed,
            Some(&grants_dir),
            now + 5,
            |_| Ok(root.clone()),
        );
        assert_eq!(
            scope_attested_sub.visibility,
            RecallGrantsVisibility::SubagentReadOnlyOnly
        );
        assert_eq!(
            scope_attested_sub.dedup_origin_trace.as_deref(),
            Some(format!("__reauth_sub__:{}:sub-1", att.attestation_id).as_str())
        );

        // 4. Reserved prefix spoof (`__reauth__:<id>` and `__reauth_sub__:<id>:sub`) across tiers
        //    fails closed to None with disjoint dedup key AND distinct XML nonce from attested parent!
        let parent_key = compute_scoped_session_key_with_epoch(
            "sess-shared",
            ws_ns,
            "cloud_llm",
            scope_attested.dedup_origin_trace.as_deref(),
            None,
        );
        let nonce_key = [0x5Au8; 32];
        let parent_nonce = derive_session_nonce_hex(&nonce_key, &parent_key);
        let expected_reauth_sub_scope = format!("__reauth_sub__:{}:sub-1", att.attestation_id);
        let parent_sub_key = compute_scoped_session_key_with_epoch(
            "sess-shared",
            ws_ns,
            "cloud_llm",
            scope_attested_sub.dedup_origin_trace.as_deref(),
            None,
        );
        let parent_sub_nonce = derive_session_nonce_hex(&nonce_key, &parent_sub_key);
        assert_ne!(parent_key, parent_sub_key);
        assert_ne!(parent_nonce, parent_sub_nonce);

        for spoof_trace in [&expected_reauth_scope, &expected_reauth_sub_scope] {
            for spoof_tier in [
                PeerAncestryTier::VerifiedHumanParent,
                PeerAncestryTier::CleanEnvOrphan {
                    root_candidate: root.clone(),
                },
                PeerAncestryTier::QuarantinedSubagent {
                    trace_id: spoof_trace.clone(),
                },
            ] {
                let spoof_sess = AuthenticatedSession {
                    canonical_workspace_root: ws.clone(),
                    bound_namespace: ws_ns.to_string(),
                    effective_egress_mode: "cloud_llm",
                    origin_trace_id: Some(spoof_trace.clone()),
                    peer_pid: Some(std::process::id()),
                    peer_privilege_verified: false,
                    peer_tier: spoof_tier,
                };
                let spoof_scope = resolve_session_recall_grants_scope_with_proc_reader(
                    &spoof_sess,
                    Some(&grants_dir),
                    now + 5,
                    |_| Ok(root.clone()),
                );
                assert_eq!(spoof_scope.visibility, RecallGrantsVisibility::None);
                let spoof_key = compute_scoped_session_key_with_epoch(
                    "sess-shared",
                    ws_ns,
                    "cloud_llm",
                    spoof_scope.dedup_origin_trace.as_deref(),
                    None,
                );
                let spoof_nonce = derive_session_nonce_hex(&nonce_key, &spoof_key);
                assert_ne!(parent_key, spoof_key);
                assert_ne!(parent_nonce, spoof_nonce);
                assert_ne!(parent_sub_key, spoof_key);
                assert_ne!(parent_sub_nonce, spoof_nonce);
            }
        }

        // 5. Post-HELLO rename (`agy -> agy.123.old`), PID-reuse (`start_time_token` change),
        //    root process exit (`NotFound`), or TTL expiry immediately fails closed to None!
        let renamed_live = sample_proc(1660, &format!("{canon_exe}.123.old"), 42_000_000);
        let scope_renamed = resolve_session_recall_grants_scope_with_proc_reader(
            &sess_unattested,
            Some(&grants_dir),
            now + 5,
            |_| Ok(renamed_live),
        );
        assert_eq!(scope_renamed.visibility, RecallGrantsVisibility::None);

        let reused_live = sample_proc(1660, &canon_exe, 99_999_999);
        let scope_reused = resolve_session_recall_grants_scope_with_proc_reader(
            &sess_unattested,
            Some(&grants_dir),
            now + 5,
            |_| Ok(reused_live),
        );
        assert_eq!(scope_reused.visibility, RecallGrantsVisibility::None);

        let scope_exited = resolve_session_recall_grants_scope_with_proc_reader(
            &sess_unattested,
            Some(&grants_dir),
            now + 5,
            |_| Err(io::Error::new(io::ErrorKind::NotFound, "exited")),
        );
        assert_eq!(scope_exited.visibility, RecallGrantsVisibility::None);

        let scope_expired = resolve_session_recall_grants_scope_with_proc_reader(
            &sess_unattested,
            Some(&grants_dir),
            now + 3601,
            |_| Ok(root.clone()),
        );
        assert_eq!(scope_expired.visibility, RecallGrantsVisibility::None);

        // 6. `revoke_grants_in_store(..., revoke_all = true)` immediately drops the existing session back to None.
        let _ = revoke_grants_in_store(
            &grants_dir,
            Some(&events_db),
            ws_ns,
            None,
            true,
            "tty-test",
            now + 10,
        )
        .expect("revoke all");
        let scope_revoked = resolve_session_recall_grants_scope_with_proc_reader(
            &sess_unattested,
            Some(&grants_dir),
            now + 11,
            |_| Ok(root.clone()),
        );
        assert_eq!(scope_revoked.visibility, RecallGrantsVisibility::None);

        let _ = fs::remove_dir_all(&base);
    }
}
