//! Verification, quorum counting, and transactional SQLite application helpers for HITL promote (`#8`, `#10`, `#14`).

#![forbid(unsafe_code)]

use super::challenges::{
    has_controlling_tty, ChallengeCallerBinding, PendingPromoteChallenge, PromoteCommitRequest,
};
use crate::commands::governance::sig_verify::{
    canonical_hitl_approve_payload, extract_embedded_sshsig_signer, hitl_node_content_blake3,
    is_authorized_vetoer, partition_hitl_approval_rows, verify_hitl_approval_sshsig,
    verify_hitl_reject_sshsig_material, OwnedDecisionScopeTarget, MAINTAINER_SSHSIG_CHANNEL,
    MAINTAINER_VETO_SSHSIG_CHANNEL, WEBAUTHN_VERIFIED_CHANNEL, WEBAUTHN_VETO_CHANNEL,
};
use crate::ipc::peer_process::{
    inspect_current_process_origin_trace, verify_privileged_human_peer, PeerCredentials,
};
use crate::ipc::{constant_time_eq, current_euid, is_namespace_within_boundary};
use crate::serve::CortexCoreBackend;
use crate::ui::webauthn::{verify_webauthn_against_store, VerifiedWebAuthnAssertion};
use cortex_core::db::nodes::{
    deprecate_node_in_namespace, get_hitl_mutation_row, get_node_by_namespace_and_uid,
};
use cortex_core::db::{
    approve_hitl_mutation, count_hitl_approvals_for_mutation, list_hitl_approvals_for_mutation,
    promote_teach_rule_in_tx, validate_supersedes_target_for_node_type_in_namespace,
    ApprovalAttestation, PromoteTeachRuleOutcome, PromoteTeachRuleRequest,
};
use cortex_core::{
    EffectiveApprovalPolicy, GovernanceVerdict, MaintainersRegistry, NodeRecord, NodeType,
    PolicyLockfile, Sensitivity,
};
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

pub(crate) fn load_policy_lock_fail_closed(
    workspace_root: &Path,
) -> Result<Option<PolicyLockfile>, (String, String)> {
    cortex_core::verify_policy_lock_nofollow(workspace_root)
        .map_err(|msg| ("POLICY_TAMPER_DETECTED".to_string(), msg))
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
    let (t_ns, t_uid, t_rev, act, st): (String, String, i64, String, String) = conn
        .query_row(
            "SELECT target_namespace, target_uid, target_rev_seq, requested_action, status
             FROM pending_hitl_mutations WHERE mutation_id = ?1",
            params![mutation_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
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
    let node = get_node_by_namespace_and_uid(conn, &t_ns, &t_uid)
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
    target_node: &NodeRecord,
    maintainers_opt: Option<&MaintainersRegistry>,
    effective_policy_opt: Option<&EffectiveApprovalPolicy>,
    required_quorum: usize,
    trust_utc: &str,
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
            if let Some(reg) = maintainers_opt {
                if !is_active_maintainer(reg, &verified.maintainer_id, trust_utc) {
                    return Err((
                        "UNAUTHORIZED_REVIEWER".to_string(),
                        format!(
                            "maintainer '{}' is not active in _genesis/maintainers.toml",
                            verified.maintainer_id
                        ),
                    ));
                }
                if let Some(ep) = effective_policy_opt
                    && !ep.eligible_maintainer_ids.contains(&verified.maintainer_id)
                {
                    return Err((
                        "UNAUTHORIZED_REVIEWER".to_string(),
                        format!(
                            "maintainer '{}' is outside authorized scope for target '{}'",
                            verified.maintainer_id, target_node.uid
                        ),
                    ));
                }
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
                WEBAUTHN_VERIFIED_CHANNEL.to_string(),
                sig_digest,
            ))
        }
        "sshsig" | "maintainer_sshsig" => {
            let Some(reg) = maintainers_opt else {
                return Err((
                    "POLICY_TAMPER_DETECTED".to_string(),
                    "sshsig approval supplied without `_genesis/maintainers.toml`".to_string(),
                ));
            };
            let payload = canonical_hitl_approve_payload(
                &challenge.mutation_id,
                &challenge.target_uid,
                challenge.target_rev_seq,
                &challenge.action_kind,
            );
            let hint = (!req_reviewer.is_empty()).then_some(req_reviewer);
            let Some((verified_id, normalized_pem)) =
                verify_hitl_approval_sshsig(reg, &payload, &req.proof_payload, hint, trust_utc)
            else {
                return Err((
                    "SSHSIG_FAILED".to_string(),
                    "maintainer SSHSIG verification failed for HITL approval".to_string(),
                ));
            };
            if let Some(ep) = effective_policy_opt
                && !ep.eligible_maintainer_ids.contains(&verified_id)
            {
                return Err((
                    "UNAUTHORIZED_REVIEWER".to_string(),
                    format!(
                        "maintainer '{verified_id}' is outside authorized scope for target '{}'",
                        target_node.uid
                    ),
                ));
            }
            Ok((verified_id, MAINTAINER_SSHSIG_CHANNEL.to_string(), normalized_pem))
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
            // Uniform Invariant (`ADR-0004` Section 3): whenever `_genesis/maintainers.toml` is
            // present, unsigned `tty_pin` NEVER satisfies ANY quorum (including quorum 1!),
            // preventing unauthenticated `req_reviewer` spoofing.
            if let Some(reg) = maintainers_opt {
                if req_reviewer.is_empty() || !is_active_maintainer(reg, req_reviewer, trust_utc) {
                    return Err((
                        "UNAUTHORIZED_REVIEWER".to_string(),
                        format!(
                            "reviewer '{req_reviewer}' is not an active maintainer in _genesis/maintainers.toml"
                        ),
                    ));
                }
                return Err((
                    "CRYPTO_AUTH_REQUIRED".to_string(),
                    format!(
                        "_genesis/maintainers.toml is active (effective quorum={required_quorum}); unsigned tty_pin is forbidden even at quorum 1 (`ADR-0004`). Authenticate with WebAuthn or maintainer SSHSIG."
                    ),
                ));
            }
            if required_quorum > 1 {
                return Err((
                    "CRYPTO_AUTH_REQUIRED".to_string(),
                    format!(
                        "policy.lock.json requires quorum {required_quorum} > 1; unsigned tty_pin cannot satisfy quorum"
                    ),
                ));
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

/// Verify cryptographic rejection/veto proof for `handle_promote_reject_with_backend` (`ADR-0004`).
/// Enforces uniform unsigned-`tty_pin` refusal when `_genesis/maintainers.toml` exists, domain-separated
/// `cortex-hitl-reject-v1` SSHSIG or WebAuthn (`webauthn_veto`) verification, and `veto_roles`/scope eligibility.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_reject_proof_and_resolve_reviewer(
    backend: &CortexCoreBackend,
    challenge: &PendingPromoteChallenge,
    target_node: &NodeRecord,
    maintainers_opt: Option<&MaintainersRegistry>,
    effective_policy_opt: Option<&EffectiveApprovalPolicy>,
    lock_quorum: usize,
    trust_utc: &str,
    webauthn_store_opt: Option<&Path>,
    expected_origins: &[&str],
    req: &PromoteCommitRequest,
) -> Result<(String, String, String), (String, String)> {
    let req_reviewer = req.reviewer_id.trim();
    match req.auth_kind.trim() {
        "webauthn" | "webauthn_veto" => {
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
            if let Some(reg) = maintainers_opt {
                if !is_active_maintainer(reg, &verified.maintainer_id, trust_utc) {
                    return Err((
                        "UNAUTHORIZED_REVIEWER".to_string(),
                        format!(
                            "maintainer '{}' is not active in _genesis/maintainers.toml",
                            verified.maintainer_id
                        ),
                    ));
                }
                if let Some(ep) = effective_policy_opt
                    && !is_authorized_vetoer(ep, &verified.maintainer_id)
                {
                    return Err((
                        "UNAUTHORIZED_VETOER".to_string(),
                        format!(
                            "maintainer '{}' is not scope-eligible or lacks a required veto role ({:?}) for target '{}'",
                            verified.maintainer_id, ep.veto_roles, target_node.uid
                        ),
                    ));
                }
            }
            let sig_digest = blake3::hash(
                format!(
                    "veto:{}:{}:{}",
                    verified.credential_id, challenge.challenge_hex, verified.sign_count
                )
                .as_bytes(),
            )
            .to_hex()
            .to_string();
            Ok((
                verified.maintainer_id,
                WEBAUTHN_VETO_CHANNEL.to_string(),
                sig_digest,
            ))
        }
        "sshsig" | "maintainer_veto_sshsig" => {
            let Some(reg) = maintainers_opt else {
                return Err((
                    "POLICY_TAMPER_DETECTED".to_string(),
                    "sshsig veto supplied without `_genesis/maintainers.toml`".to_string(),
                ));
            };
            let embedded = extract_embedded_sshsig_signer(&req.proof_payload);
            if let Some(emb) = embedded
                && !req_reviewer.is_empty()
                && req_reviewer != emb
            {
                return Err((
                    "REVIEWER_MISMATCH".to_string(),
                    format!(
                        "requested reviewer_id '{req_reviewer}' disagrees with embedded sshsig signer '{emb}'"
                    ),
                ));
            }
            let effective_reviewer = if !req_reviewer.is_empty() {
                req_reviewer
            } else if let Some(emb) = embedded {
                emb
            } else {
                return Err((
                    "UNAUTHORIZED_REVIEWER".to_string(),
                    "reviewer_id is required for `cortex-hitl-reject-v1` SSHSIG verification"
                        .to_string(),
                ));
            };
            let content_blake3 = hitl_node_content_blake3(target_node);
            let Some((verified_id, normalized_pem)) = verify_hitl_reject_sshsig_material(
                reg,
                &challenge.mutation_id,
                &challenge.target_uid,
                &content_blake3,
                effective_reviewer,
                &req.proof_payload,
                trust_utc,
            ) else {
                return Err((
                    "SSHSIG_FAILED".to_string(),
                    "`cortex-hitl-reject-v1` SSHSIG verification failed (invalid signature, wrong namespace/payload, signer mismatch, or revoked key)"
                        .to_string(),
                ));
            };
            if let Some(ep) = effective_policy_opt
                && !is_authorized_vetoer(ep, &verified_id)
            {
                return Err((
                    "UNAUTHORIZED_VETOER".to_string(),
                    format!(
                        "maintainer '{verified_id}' is not scope-eligible or lacks a required veto role ({:?}) for target '{}'",
                        ep.veto_roles, target_node.uid
                    ),
                ));
            }
            Ok((
                verified_id,
                MAINTAINER_VETO_SSHSIG_CHANNEL.to_string(),
                normalized_pem,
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
                if req_reviewer.is_empty() || !is_active_maintainer(reg, req_reviewer, trust_utc) {
                    return Err((
                        "UNAUTHORIZED_REVIEWER".to_string(),
                        format!(
                            "reviewer '{req_reviewer}' is not an active maintainer in _genesis/maintainers.toml"
                        ),
                    ));
                }
                return Err((
                    "CRYPTO_AUTH_REQUIRED".to_string(),
                    "_genesis/maintainers.toml is active; unsigned tty_pin cannot authorize rejection/veto (`ADR-0004`). Authenticate with WebAuthn (`webauthn_veto`) or a `cortex-hitl-reject-v1` SSHSIG."
                        .to_string(),
                ));
            }
            if lock_quorum > 1 {
                return Err((
                    "CRYPTO_AUTH_REQUIRED".to_string(),
                    format!(
                        "policy.lock.json requires quorum {lock_quorum} > 1; unsigned tty_pin cannot authorize rejection"
                    ),
                ));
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

/// Evaluate cryptographic approvals AND vetoes in `hitl_approvals` against `_genesis/maintainers.toml`
/// via [`MaintainersRegistry::evaluate_decision_signatures`] (`ADR-0004`).
/// NEVER falls back to raw `count_hitl_approvals_for_mutation`.
pub(crate) fn evaluate_hitl_promotion_verdict(
    conn: &Connection,
    mutation_id: &str,
    reg: &MaintainersRegistry,
    scope_target: &OwnedDecisionScopeTarget,
    lock_quorum: usize,
    trust_utc: &str,
) -> rusqlite::Result<GovernanceVerdict> {
    let rows = list_hitl_approvals_for_mutation(conn, mutation_id)?;
    let (approvers, vetoers) = partition_hitl_approval_rows(&rows);
    Ok(reg.evaluate_decision_signatures(
        &scope_target.as_target(),
        lock_quorum,
        trust_utc,
        &approvers,
        &vetoers,
    ))
}

/// Count solo-dev approvals ONLY when `_genesis/maintainers.toml` is absent.
/// Returns `0` fail-closed whenever `lock_quorum > 1`.
pub(crate) fn count_solo_approvals(
    conn: &Connection,
    mutation_id: &str,
    lock_quorum: usize,
) -> rusqlite::Result<usize> {
    if lock_quorum > 1 {
        return Ok(0);
    }
    count_hitl_approvals_for_mutation(conn, mutation_id)
}

/// Atomically record (or override a prior approval with) a verified veto row in `hitl_approvals`.
pub(crate) fn upsert_hitl_veto_in_tx(
    tx: &Connection,
    mutation_id: &str,
    reviewer_id: &str,
    channel: &str,
    signature: Option<&str>,
    recorded_at: &str,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO hitl_approvals (
            mutation_id, reviewer_id, channel, signature, approved_at
         ) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(mutation_id, reviewer_id) DO UPDATE SET
            channel = excluded.channel,
            signature = excluded.signature,
            approved_at = excluded.approved_at",
        params![mutation_id, reviewer_id, channel, signature, recorded_at],
    )?;
    Ok(())
}

pub(crate) struct AppliedHitlAction {
    pub node: NodeRecord,
    pub promotion_outcome: Option<PromoteTeachRuleOutcome>,
    pub apply_ts: String,
}

pub(crate) fn build_promote_attestation(
    reviewer_id: &str,
    verified_channel: &str,
    sig_digest: &str,
) -> Result<ApprovalAttestation, (String, String)> {
    match verified_channel {
        WEBAUTHN_VERIFIED_CHANNEL => Ok(ApprovalAttestation::WebAuthn {
            reviewer_id: reviewer_id.to_string(),
            assertion_digest: sig_digest.to_string(),
        }),
        MAINTAINER_SSHSIG_CHANNEL => Ok(ApprovalAttestation::SshSig {
            reviewer_id: reviewer_id.to_string(),
            signature: sig_digest.to_string(),
            namespace: "cortex-hitl-approve-v1".to_string(),
        }),
        "tty_pin_verified" => Ok(ApprovalAttestation::TtyPin {
            reviewer_id: reviewer_id.to_string(),
            pin_nonce_hash: sig_digest.to_string(),
        }),
        other => Err((
            "APPROVAL_ATTESTATION_REQUIRED".to_string(),
            format!("unsupported approval verification channel '{other}'"),
        )),
    }
}

fn map_promote_tx_rpc_err(err: rusqlite::Error) -> (String, String) {
    let msg = err.to_string();
    let code = if msg.contains("CONSTITUTIONAL_SUPERSEDES_FORBIDDEN")
        || msg.contains("DECISION_SUPERSEDES_FORBIDDEN")
    {
        "POLICY_TAMPER_DETECTED"
    } else if msg.contains("NAMESPACE_BOLA_DENIED") {
        "NAMESPACE_BOLA_DENIED"
    } else if msg.contains("APPROVAL_ATTESTATION_REQUIRED") {
        "APPROVAL_ATTESTATION_REQUIRED"
    } else if msg.contains("MUTATION_NOT_PENDING") {
        "MUTATION_NOT_PENDING"
    } else {
        "PROMOTE_APPLY_ERROR"
    };
    (code.to_string(), msg)
}

pub(crate) fn validate_pending_supersedes_if_present(
    tx: &Connection,
    mutation_id: &str,
    target_namespace: &str,
    target_uid: &str,
    target_node_type: NodeType,
) -> Result<(), (String, String)> {
    let Some(row) = get_hitl_mutation_row(tx, mutation_id)
        .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?
    else {
        return Ok(());
    };
    if let Some(sup) = row
        .supersedes_uid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_supersedes_target_for_node_type_in_namespace(
            tx,
            target_namespace,
            target_uid,
            target_node_type,
            sup,
        )
        .map_err(map_promote_tx_rpc_err)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_hitl_action_in_tx(
    tx: &Connection,
    mutation_id: &str,
    target_namespace: &str,
    target_uid: &str,
    expected_rev_seq: i64,
    action_raw: &str,
    target_sens: Sensitivity,
    now_iso: &str,
    reason: &str,
    attestation: Option<&ApprovalAttestation>,
) -> Result<AppliedHitlAction, (String, String)> {
    match action_raw {
        "PROMOTE_TEACH_RULE" => {
            let outcome = promote_teach_rule_in_tx(
                tx,
                &PromoteTeachRuleRequest {
                    namespace: target_namespace,
                    mutation_id,
                    supersedes_override: None,
                    target_sensitivity: Some(target_sens),
                    reason,
                    now_iso,
                    attestation,
                    allow_pre_approved: false,
                },
            )
            .map_err(map_promote_tx_rpc_err)?;
            Ok(AppliedHitlAction {
                node: outcome.promoted_node.clone(),
                apply_ts: outcome.apply_ts.clone(),
                promotion_outcome: Some(outcome),
            })
        }
        "DEPRECATE" => {
            let approved_rows = approve_hitl_mutation(tx, mutation_id, now_iso)
                .map_err(|e| ("PROMOTE_APPLY_ERROR".to_string(), e.to_string()))?;
            if approved_rows != 1 {
                return Err((
                    "MUTATION_NOT_PENDING".to_string(),
                    format!("approve_hitl_mutation updated {approved_rows} rows (expected 1)"),
                ));
            }
            let node =
                deprecate_node_in_namespace(tx, target_namespace, target_uid, now_iso, reason)
                    .map_err(|e| ("PROMOTE_APPLY_ERROR".to_string(), e.to_string()))?;
            Ok(AppliedHitlAction {
                node,
                promotion_outcome: None,
                apply_ts: now_iso.to_string(),
            })
        }
        "ARCHIVE" => {
            let approved_rows = approve_hitl_mutation(tx, mutation_id, now_iso)
                .map_err(|e| ("PROMOTE_APPLY_ERROR".to_string(), e.to_string()))?;
            if approved_rows != 1 {
                return Err((
                    "MUTATION_NOT_PENDING".to_string(),
                    format!("approve_hitl_mutation updated {approved_rows} rows (expected 1)"),
                ));
            }
            let rows = tx
                .execute(
                    "UPDATE nodes SET stage_status = 'ARCHIVED', valid_from = ?3,
                     change_reason = ?4, updated_at = ?3
                     WHERE namespace = ?1 AND uid = ?2 AND rev_seq = ?5",
                    params![target_namespace, target_uid, now_iso, reason, expected_rev_seq],
                )
                .map_err(|e| ("PROMOTE_APPLY_ERROR".to_string(), e.to_string()))?;
            if rows != 1 {
                return Err((
                    "PROMOTE_APPLY_ERROR".to_string(),
                    format!("ARCHIVE updated {rows} rows (expected 1)"),
                ));
            }
            cortex_core::db::conflicts_ops::soft_deprecate_incident_epistemic_links_for_node_in_tx(
                tx,
                target_namespace,
                target_uid,
                now_iso,
                reason,
            )
            .map_err(|e| ("PROMOTE_APPLY_ERROR".to_string(), e.to_string()))?;
            let node = get_node_by_namespace_and_uid(tx, target_namespace, target_uid)
                .map_err(|e| ("PROMOTE_APPLY_ERROR".to_string(), e.to_string()))?
                .ok_or_else(|| {
                    (
                        "PROMOTE_APPLY_ERROR".to_string(),
                        "archived node missing after update".to_string(),
                    )
                })?;
            Ok(AppliedHitlAction {
                node,
                promotion_outcome: None,
                apply_ts: now_iso.to_string(),
            })
        }
        other => Err((
            "INVALID_HITL_ACTION".to_string(),
            format!("unsupported HITL action '{other}'"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortex_core::db::{
        insert_node, insert_node_attested, request_hitl_mutation_for_namespace_v5,
    };
    use cortex_core::{EpistemicStatus, NewNode, Reversibility, SqlitePool, StageStatus};

    #[test]
    fn decision_supersedes_forbidden_maps_to_policy_tamper_detected_for_non_decision_targets() {
        let pool = SqlitePool::open_cortex_in_memory(1).expect("pool");
        let conn = pool.acquire().expect("conn");
        let att = ApprovalAttestation::TtyPin {
            reviewer_id: "lead".to_string(),
            pin_nonce_hash: "ee".repeat(32),
        };
        insert_node_attested(
            &conn,
            &NewNode {
                uid: "ADR-RPC-1".to_string(),
                namespace: "ws:rpc".to_string(),
                node_type: NodeType::Decision,
                title: "RPC ADR".to_string(),
                body: "## Decision\n\nKeep immutable.\n".to_string(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                valid_from: "2026-12-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-12-01T00:00:00Z".to_string(),
            },
            &att,
        )
        .expect("seed adr");
        let prov = insert_node(
            &conn,
            &NewNode {
                uid: "RULE-RPC-1".to_string(),
                namespace: "ws:rpc".to_string(),
                node_type: NodeType::Rule,
                title: "Pending Rule".to_string(),
                body: "Body".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::Provisional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: None,
                valid_from: "2026-12-02T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-12-02T00:00:00Z".to_string(),
            },
        )
        .expect("seed rule");
        request_hitl_mutation_for_namespace_v5(
            &conn,
            "MUT-RPC-ADR",
            "ws:rpc",
            &prov.uid,
            prov.rev_seq,
            cortex_core::HitlAction::PromoteTeachRule,
            "ugate_v2_escalate_conflict",
            "legacy pending rule targeting adr",
            "2026-12-02T00:00:00Z",
            Some("ADR-RPC-1"),
            None,
        )
        .expect("seed pending");

        let (code, msg) = validate_pending_supersedes_if_present(
            &conn,
            "MUT-RPC-ADR",
            "ws:rpc",
            "RULE-RPC-1",
            NodeType::Rule,
        )
        .expect_err("Rule target superseding Decision must fail closed");
        assert_eq!(code, "POLICY_TAMPER_DETECTED");
        assert!(msg.contains("DECISION_SUPERSEDES_FORBIDDEN"), "{msg}");

        assert!(
            validate_pending_supersedes_if_present(
                &conn,
                "MUT-RPC-ADR",
                "ws:rpc",
                "ADR-RPC-2",
                NodeType::Decision,
            )
            .is_ok(),
            "Decision target superseding Decision must pass validation"
        );
    }
}
