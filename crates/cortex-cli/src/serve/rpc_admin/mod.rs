//! `cortex serve` namespace-scoped administrative read-only RPC handlers (`admin_*`) and
//! non-subagent human-present HITL promotion challenge/commit/reject handlers (`promote_*`, `#10`, `#14`).

#![forbid(unsafe_code)]

pub mod challenges;
pub mod promote;
mod promote_verify;

pub use challenges::{
    emit_hitl_pin_to_controlling_tty, has_controlling_tty, AdminEventsPayload, AdminEventsRequest,
    AdminNodesRequest, AdminTokenStatsRequest, ChallengeCallerBinding, PendingPromoteChallenge,
    PromoteChallengeRequest, PromoteChallengeResponse, PromoteChallengeStore, PromoteCommitRequest,
    PromoteCommitResponse, PromoteRejectRequest, MAX_PROMOTE_CHALLENGES, PROMOTE_CHALLENGE_TTL_SECS,
};
pub use promote::{
    handle_promote_challenge, handle_promote_challenge_with_backend, handle_promote_commit,
    handle_promote_commit_with_backend, PromoteCallerContext,
};

use super::{monotonic_iso8601_utc, AuthenticatedSession, CortexCoreBackend, DaemonState};
use crate::ipc::peer_process::{verify_privileged_human_peer, PeerCredentials};
use crate::ipc::{current_euid, resolve_authorized_namespace};
use cortex_admin::{
    AdminFinOpsReport, AdminNodeItem, AdminOverviewSnapshot, AdminPendingHitlItem, AdminReadStore,
    AdminRuleItem,
};
use cortex_core::db::reject_hitl_mutation;
use promote_verify::{
    load_maintainers_fail_closed, load_pending_mutation_and_node,
    parse_target_sensitivity_fail_closed, verify_caller_context, verify_proof_and_resolve_reviewer,
};
use std::path::{Path, PathBuf};

pub(crate) fn backend_from_state(
    state: &DaemonState,
) -> Result<&CortexCoreBackend, (String, String)> {
    state.backend.as_cortex_backend().ok_or_else(|| {
        (
            "ADMIN_UNSUPPORTED".to_string(),
            "daemon backend does not expose CortexCoreBackend".to_string(),
        )
    })
}

fn open_store(
    state: &DaemonState,
    session: &AuthenticatedSession,
) -> Result<AdminReadStore, (String, String)> {
    if !session.peer_privilege_verified {
        return Err((
            "PERMISSION_DENIED".to_string(),
            "SelfCorroborationForbidden: peer process privilege verification failed".to_string(),
        ));
    }
    let creds = PeerCredentials {
        uid: current_euid(),
        pid: session.peer_pid,
    };
    verify_privileged_human_peer(&creds, session.origin_trace_id.as_deref())
        .map_err(|m| ("PERMISSION_DENIED".to_string(), m))?;
    let backend = backend_from_state(state)?;
    open_admin_read_store_for_backend(backend, Some(&session.canonical_workspace_root))
}

pub fn open_admin_read_store_for_backend(
    backend: &CortexCoreBackend,
    workspace_root: Option<&Path>,
) -> Result<AdminReadStore, (String, String)> {
    let conn = backend
        .engine()
        .cortex_pool()
        .acquire()
        .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?;
    let mut stmt = conn
        .prepare("PRAGMA database_list;")
        .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?;
    let mut rows = stmt
        .query([])
        .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?;
    let mut main_file = None;
    while let Some(row) = rows
        .next()
        .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?
    {
        if row.get::<_, String>(1).unwrap_or_default() == "main" {
            let f: String = row.get(2).unwrap_or_default();
            if !f.trim().is_empty() {
                main_file = Some(PathBuf::from(f));
                break;
            }
        }
    }
    let cortex_db = main_file.ok_or_else(|| {
        (
            "ADMIN_DB_ERROR".to_string(),
            "file-backed cortex.sqlite required".to_string(),
        )
    })?;
    let events_db = cortex_db
        .parent()
        .map(|p| p.join("events.sqlite"))
        .filter(|p| p.exists())
        .unwrap_or_else(|| backend.resolve_effective_cortex_home().join("events.sqlite"));
    AdminReadStore::open(&cortex_db, Some(&events_db), workspace_root)
        .map_err(|e| ("ADMIN_READ_STORE_ERROR".to_string(), e.to_string()))
}

pub fn handle_admin_overview(
    state: &DaemonState,
    session: &AuthenticatedSession,
) -> Result<AdminOverviewSnapshot, (String, String)> {
    open_store(state, session)?
        .overview_for_namespace(Some(&session.bound_namespace))
        .map_err(|e| ("ADMIN_QUERY_ERROR".to_string(), e.to_string()))
}

pub fn handle_admin_pending_hitl(
    state: &DaemonState,
    session: &AuthenticatedSession,
    limit: usize,
) -> Result<Vec<AdminPendingHitlItem>, (String, String)> {
    open_store(state, session)?
        .list_pending_hitl_for_namespace(Some(&session.bound_namespace), limit)
        .map_err(|e| ("ADMIN_QUERY_ERROR".to_string(), e.to_string()))
}

pub fn handle_admin_nodes(
    state: &DaemonState,
    session: &AuthenticatedSession,
    req: &AdminNodesRequest,
) -> Result<Vec<AdminNodeItem>, (String, String)> {
    let store = open_store(state, session)?;
    let auth_ns = resolve_authorized_namespace(&session.bound_namespace, req.namespace.as_deref())
        .map_err(|m| ("NAMESPACE_BOLA_DENIED".to_string(), m.to_string()))?;
    let redact_local_only_body = session.effective_egress_mode != "strictly_local";
    store
        .list_nodes_scoped(
            Some(&auth_ns),
            req.epistemic_status.as_deref(),
            req.stage_status.as_deref(),
            redact_local_only_body,
            req.limit.unwrap_or(100),
        )
        .map_err(|e| ("ADMIN_QUERY_ERROR".to_string(), e.to_string()))
}

pub fn handle_admin_rules(
    state: &DaemonState,
    session: &AuthenticatedSession,
) -> Result<Vec<AdminRuleItem>, (String, String)> {
    open_store(state, session)?
        .list_rules_scoped(session.effective_egress_mode == "strictly_local")
        .map_err(|e| ("ADMIN_QUERY_ERROR".to_string(), e.to_string()))
}

pub fn handle_admin_events(
    state: &DaemonState,
    session: &AuthenticatedSession,
    req: &AdminEventsRequest,
) -> Result<AdminEventsPayload, (String, String)> {
    let store = open_store(state, session)?;
    let ns = Some(session.bound_namespace.as_str());
    let events = store
        .list_governance_events_for_namespace(ns, req.limit.unwrap_or(100))
        .map_err(|e| ("ADMIN_QUERY_ERROR".to_string(), e.to_string()))?;
    let heatmap = store
        .violation_heatmap_for_namespace(ns, req.days.unwrap_or(30), 50)
        .map_err(|e| ("ADMIN_QUERY_ERROR".to_string(), e.to_string()))?;
    Ok(AdminEventsPayload { events, heatmap })
}

pub fn handle_admin_token_stats(
    state: &DaemonState,
    session: &AuthenticatedSession,
    req: &AdminTokenStatsRequest,
) -> Result<AdminFinOpsReport, (String, String)> {
    open_store(state, session)?
        .finops_report_for_namespace(Some(&session.bound_namespace), req.days.unwrap_or(30))
        .map_err(|e| ("ADMIN_QUERY_ERROR".to_string(), e.to_string()))
}

pub fn handle_promote_reject(
    state: &DaemonState,
    session: &AuthenticatedSession,
    peer_pid: Option<u32>,
    challenges: &PromoteChallengeStore,
    webauthn_store_opt: Option<&Path>,
    expected_origins: &[&str],
    req: &PromoteRejectRequest,
) -> Result<PromoteCommitResponse, (String, String)> {
    let backend = backend_from_state(state)?;
    let caller = PromoteCallerContext::UdsPeer {
        peer_pid,
        peer_privilege_verified: session.peer_privilege_verified,
        origin_trace_id: session.origin_trace_id.as_deref(),
    };
    let commit_req = PromoteCommitRequest {
        mutation_id: req.mutation_id.clone(),
        challenge_hex: req.challenge_hex.clone(),
        reviewer_id: req.reviewer_id.clone(),
        auth_kind: req.auth_kind.clone(),
        proof_payload: req.proof_payload.clone(),
        target_sensitivity: None,
        note: None,
    };
    handle_promote_reject_with_backend(
        backend,
        &session.canonical_workspace_root,
        &session.bound_namespace,
        caller,
        challenges,
        webauthn_store_opt,
        expected_origins,
        &commit_req,
        &req.reason,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn handle_promote_reject_with_backend(
    backend: &CortexCoreBackend,
    workspace_root: &Path,
    authorized_namespace: &str,
    caller: PromoteCallerContext<'_>,
    challenges: &PromoteChallengeStore,
    webauthn_store_opt: Option<&Path>,
    expected_origins: &[&str],
    req: &PromoteCommitRequest,
    reject_reason: &str,
) -> Result<PromoteCommitResponse, (String, String)> {
    let (binding, _) = verify_caller_context(caller)?;
    let maintainers_opt = load_maintainers_fail_closed(workspace_root)?;
    let target_sens = parse_target_sensitivity_fail_closed(req.target_sensitivity.as_deref())?;
    let conn = backend
        .engine()
        .cortex_pool()
        .acquire()
        .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?;
    let (target_uid, target_rev_seq, _act, node) =
        load_pending_mutation_and_node(&conn, &req.mutation_id, authorized_namespace)?;
    let challenge = challenges
        .consume_bound(
            &req.challenge_hex,
            &req.mutation_id,
            target_rev_seq,
            "REJECT",
            target_sens,
            authorized_namespace,
            binding,
        )
        .map_err(|m| ("CHALLENGE_INVALID".to_string(), m))?;
    let now_iso = monotonic_iso8601_utc();
    let _ = verify_proof_and_resolve_reviewer(
        backend,
        &challenge,
        maintainers_opt.as_ref(),
        1,
        &now_iso,
        webauthn_store_opt,
        expected_origins,
        req,
    )?;
    if !reject_hitl_mutation(&conn, &req.mutation_id, &now_iso, reject_reason)
        .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?
    {
        return Err((
            "MUTATION_NOT_PENDING".to_string(),
            "mutation could not be rejected".to_string(),
        ));
    }
    Ok(PromoteCommitResponse {
        status: "rejected".to_string(),
        mutation_id: req.mutation_id.clone(),
        target_uid,
        approvals_count: 0,
        required_quorum: 1,
        epistemic_status: node.epistemic_status.as_str().to_string(),
        sensitivity: node.sensitivity.as_str().to_string(),
        stage_status: node.stage_status.as_str().to_string(),
    })
}
