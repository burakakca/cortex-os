//! Verification, quorum counting, and transactional SQLite application helpers for HITL promote (`#8`, `#10`, `#14`).

#![forbid(unsafe_code)]

use super::challenges::{has_controlling_tty, ChallengeCallerBinding, PendingPromoteChallenge, PromoteCommitRequest};
use crate::ipc::peer_process::{
    inspect_current_process_origin_trace, verify_privileged_human_peer, PeerCredentials,
};
use crate::ipc::{constant_time_eq, current_euid, is_namespace_within_boundary};
use crate::serve::CortexCoreBackend;
use crate::ui::webauthn::{verify_webauthn_against_store, VerifiedWebAuthnAssertion};
use cortex_core::db::{count_hitl_approvals_for_mutation, deprecate_node, get_node_by_uid};
use cortex_core::{MaintainersRegistry, NodeRecord, Sensitivity};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;

/// Authenticated caller context for HITL challenge/commit/reject operations (`#8`, `#15`).
#[derive(Debug, Clone, Copy)]
pub enum PromoteCallerContext<'a> {
    UdsPeer {
        peer_pid: Option<u32>,
        peer_privilege_verified: bool,
        origin_trace_id: Option<&'a str>,
    },
    HttpUiSession {
        csrf_verified: bool,
        origin_trace_id: Option<&'a str>,
        has_controlling_tty: bool,
    },
}

pub(crate) fn verify_caller_context(
    caller: PromoteCallerContext<'_>,
) -> Result<(ChallengeCallerBinding, bool), (String, String)> {
    match caller {
        PromoteCallerContext::UdsPeer {
            peer_pid,
            peer_privilege_verified,
            origin_trace_id,
        } => {
            if !peer_privilege_verified {
                return Err((
                    "PERMISSION_DENIED".to_string(),
                    "SelfCorroborationForbidden: peer process privilege verification failed"
                        .to_string(),
                ));
            }
            let creds = PeerCredentials {
                uid: current_euid(),
                pid: peer_pid,
            };
            verify_privileged_human_peer(&creds, origin_trace_id)
                .map_err(|m| ("PERMISSION_DENIED".to_string(), m))?;
            let pid = peer_pid
                .ok_or_else(|| ("PERMISSION_DENIED".to_string(), "missing peer PID".to_string()))?;
            Ok((ChallengeCallerBinding::UdsPeer(pid), has_controlling_tty()))
        }
        PromoteCallerContext::HttpUiSession {
            csrf_verified,
            origin_trace_id,
            has_controlling_tty: ui_tty,
        } => {
            if !csrf_verified {
                return Err((
                    "INVALID_CSRF".to_string(),
                    "X-Cortex-CSRF authentication required".to_string(),
                ));
            }
            if origin_trace_id.map(str::trim).is_some_and(|s| !s.is_empty())
                || inspect_current_process_origin_trace().is_some()
            {
                return Err((
                    "PERMISSION_DENIED".to_string(),
                    "SelfCorroborationForbidden: subagent session cannot invoke UI HITL promotion"
                        .to_string(),
                ));
            }
            Ok((
                ChallengeCallerBinding::HttpUiSession,
                ui_tty && has_controlling_tty(),
            ))
        }
    }
}

pub(crate) fn load_maintainers_fail_closed(
    workspace_root: &Path,
) -> Result<Option<MaintainersRegistry>, (String, String)> {
    MaintainersRegistry::load_from_workspace_nofollow(workspace_root).map_err(|e| {
        (
            "MAINTAINERS_TAMPERED".to_string(),
            format!("_genesis/maintainers.toml failed verification: {e}"),
        )
    })
}

pub(crate) fn load_pending_mutation_and_node(
    conn: &Connection,
    mutation_id: &str,
    authorized_namespace: &str,
) -> Result<(String, i64, String, NodeRecord), (String, String)> {
    let (t_uid, t_rev, act, st): (String, i64, String, String) = conn
        .query_row(
            "SELECT target_uid, target_rev_seq, requested_action, status FROM pending_hitl_mutations WHERE mutation_id = ?1",
            params![mutation_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?
        .ok_or_else(|| {
            (
                "MUTATION_NOT_FOUND".to_string(),
                format!("unknown mutation_id '{mutation_id}'"),
            )
        })?;
    if st != "PENDING" {
        return Err((
            "MUTATION_NOT_PENDING".to_string(),
            format!("mutation '{mutation_id}' status is '{st}'"),
        ));
    }
    let node = get_node_by_uid(conn, &t_uid)
        .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?
        .ok_or_else(|| ("NODE_NOT_FOUND".to_string(), format!("target node '{t_uid}' missing")))?;
    if !is_namespace_within_boundary(authorized_namespace, &node.namespace) {
        return Err((
            "NAMESPACE_BOLA_DENIED".to_string(),
            format!(
                "target node '{}' namespace '{}' is outside authorized workspace boundary '{}'",
                node.uid, node.namespace, authorized_namespace
            ),
        ));
    }
    Ok((t_uid, t_rev, act, node))
}

pub(crate) fn parse_target_sensitivity_fail_closed(
    raw: Option<&str>,
) -> Result<Sensitivity, (String, String)> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::parse::<Sensitivity>)
        .transpose()
        .map_err(|e| ("INVALID_REQUEST".to_string(), format!("invalid sensitivity: {e}")))
        .map(|opt| opt.unwrap_or(Sensitivity::LocalOnly))
}

fn verify_webauthn_for_origins(
    store_path: &Path,
    proof_payload: &str,
    challenge_hex: &str,
    expected_origins: &[&str],
) -> Result<VerifiedWebAuthnAssertion, (String, String)> {
    let mut last_err = String::new();
    for rp_id in ["localhost", "127.0.0.1", "::1"] {
        match verify_webauthn_against_store(
            store_path,
            proof_payload,
            challenge_hex,
            rp_id,
            expected_origins,
        ) {
            Ok(v) => return Ok(v),
            Err(e) => last_err = e,
        }
    }
    Err(("WEBAUTHN_FAILED".to_string(), last_err))
}

fn is_active_maintainer(reg: &MaintainersRegistry, id: &str, now_iso: &str) -> bool {
    reg.maintainers
        .iter()
        .any(|m| m.id == id && m.is_active_at(now_iso))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_proof_and_resolve_reviewer(
    backend: &CortexCoreBackend,
    challenge: &PendingPromoteChallenge,
    maintainers_opt: Option<&MaintainersRegistry>,
    required_quorum: usize,
    now_iso: &str,
    webauthn_store_opt: Option<&Path>,
    expected_origins: &[&str],
    req: &PromoteCommitRequest,
) -> Result<(String, String, String), (String, String)> {
    let req_reviewer = req.reviewer_id.trim();
    match req.auth_kind.trim() {
        "webauthn" => {
            let store_path = webauthn_store_opt
                .map(Path::to_path_buf)
                .unwrap_or_else(|| {
                    backend
                        .resolve_effective_cortex_home()
                        .join("webauthn_creds.json")
                });
            let verified = verify_webauthn_for_origins(
                &store_path,
                &req.proof_payload,
                &challenge.challenge_hex,
                expected_origins,
            )?;
            if !req_reviewer.is_empty() && req_reviewer != verified.maintainer_id {
                return Err((
                    "REVIEWER_MISMATCH".to_string(),
                    format!(
                        "requested reviewer_id '{req_reviewer}' disagrees with verified credential maintainer_id '{}'",
                        verified.maintainer_id
                    ),
                ));
            }
            if let Some(reg) = maintainers_opt
                && !is_active_maintainer(reg, &verified.maintainer_id, now_iso)
            {
                return Err((
                    "UNAUTHORIZED_REVIEWER".to_string(),
                    format!(
                        "maintainer '{}' is not active in _genesis/maintainers.toml",
                        verified.maintainer_id
                    ),
                ));
            }
            let sig_digest = blake3::hash(
                format!(
                    "{}:{}:{}",
                    verified.credential_id, challenge.challenge_hex, verified.sign_count
                )
                .as_bytes(),
            )
            .to_hex()
            .to_string();
            Ok((
                verified.maintainer_id,
                "webauthn_verified".to_string(),
                sig_digest,
            ))
        }
        "tty_pin" => {
            let Some(expected_pin) = challenge.tty_pin.as_deref() else {
                return Err((
                    "AUTH_FAILED".to_string(),
                    "TTY PIN unavailable: controlling /dev/tty was not present when challenge was issued"
                        .to_string(),
                ));
            };
            if !constant_time_eq(req.proof_payload.trim().as_bytes(), expected_pin.as_bytes()) {
                return Err(("AUTH_FAILED".to_string(), "invalid 4-digit TTY PIN".to_string()));
            }
            if let Some(reg) = maintainers_opt {
                if req_reviewer.is_empty() || !is_active_maintainer(reg, req_reviewer, now_iso) {
                    return Err((
                        "UNAUTHORIZED_REVIEWER".to_string(),
                        format!(
                            "reviewer '{req_reviewer}' is not an active maintainer in _genesis/maintainers.toml"
                        ),
                    ));
                }
                if required_quorum > 1 {
                    return Err((
                        "CRYPTO_AUTH_REQUIRED".to_string(),
                        format!(
                            "M-of-N quorum ({required_quorum}) requires WebAuthn maintainer authentication; tty_pin cannot attest distinct maintainers"
                        ),
                    ));
                }
            }
            let sig_digest = blake3::hash(challenge.challenge_hex.as_bytes())
                .to_hex()
                .to_string();
            Ok((
                "local_human_tty".to_string(),
                "tty_pin_verified".to_string(),
                sig_digest,
            ))
        }
        other => Err((
            "UNSUPPORTED_AUTH_KIND".to_string(),
            format!("unsupported auth_kind '{other}'"),
        )),
    }
}

pub(crate) fn count_verified_approvals(
    conn: &Connection,
    mutation_id: &str,
    maintainers_opt: Option<&MaintainersRegistry>,
    required_quorum: usize,
    now_iso: &str,
) -> rusqlite::Result<usize> {
    if required_quorum <= 1 {
        return count_hitl_approvals_for_mutation(conn, mutation_id);
    }
    let Some(reg) = maintainers_opt else {
        return count_hitl_approvals_for_mutation(conn, mutation_id);
    };
    let mut stmt = conn.prepare(
        "SELECT DISTINCT reviewer_id FROM hitl_approvals
         WHERE mutation_id = ?1 AND channel IN ('webauthn_verified', 'maintainer_sshsig')",
    )?;
    let rows = stmt
        .query_map(params![mutation_id], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows
        .iter()
        .filter(|id| is_active_maintainer(reg, id, now_iso))
        .count())
}

pub(crate) fn apply_hitl_action_in_tx(
    tx: &Connection,
    target_uid: &str,
    expected_rev_seq: i64,
    action_raw: &str,
    target_sens: Sensitivity,
    now_iso: &str,
    reason: &str,
) -> rusqlite::Result<NodeRecord> {
    match action_raw {
        "PROMOTE_TEACH_RULE" => {
            let rows = tx.execute(
                "UPDATE nodes SET epistemic_status = 'HUMAN_VERIFIED', sensitivity = ?2,
                 valid_from = ?3, change_reason = ?4, updated_at = ?3
                 WHERE uid = ?1 AND epistemic_status = 'PROVISIONAL' AND rev_seq = ?5",
                params![target_uid, target_sens.as_str(), now_iso, reason, expected_rev_seq],
            )?;
            if rows != 1 {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            }
            get_node_by_uid(tx, target_uid)?.ok_or(rusqlite::Error::QueryReturnedNoRows)
        }
        "DEPRECATE" => deprecate_node(tx, target_uid, now_iso, reason),
        "ARCHIVE" => {
            let rows = tx.execute(
                "UPDATE nodes SET stage_status = 'ARCHIVED', valid_from = ?2,
                 change_reason = ?3, updated_at = ?2
                 WHERE uid = ?1 AND rev_seq = ?4",
                params![target_uid, now_iso, reason, expected_rev_seq],
            )?;
            if rows != 1 {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            }
            get_node_by_uid(tx, target_uid)?.ok_or(rusqlite::Error::QueryReturnedNoRows)
        }
        other => Err(rusqlite::Error::InvalidParameterName(format!(
            "unsupported HITL action '{other}'"
        ))),
    }
}
