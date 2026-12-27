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
use crate::commands::governance::sig_verify::{is_authorized_vetoer, OwnedDecisionScopeTarget};
use crate::ipc::peer_process::{verify_privileged_human_peer, PeerCredentials};
use crate::ipc::{current_euid, resolve_authorized_namespace};
use cortex_admin::{
    AdminFinOpsReport, AdminNodeItem, AdminOverviewSnapshot, AdminPendingHitlItem, AdminReadStore,
    AdminRuleItem,
};
use cortex_core::db::nodes::get_node_by_namespace_and_uid;
use cortex_core::db::reject_hitl_mutation_in_namespace;
use promote_verify::{
    load_maintainers_fail_closed, load_pending_mutation_and_node, load_policy_lock_fail_closed,
    parse_target_sensitivity_fail_closed, upsert_hitl_veto_in_tx, verify_caller_context,
    verify_reject_proof_and_resolve_reviewer,
};
use rusqlite::TransactionBehavior;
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
    if !session.allows_tier_a_human_admin() {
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
        .overview_for_namespace_scoped(
            Some(&session.bound_namespace),
            session.effective_egress_mode == "strictly_local",
        )
        .map_err(|e| ("ADMIN_QUERY_ERROR".to_string(), e.to_string()))
}

fn is_egress_shareable_or_public(sens: Option<&str>) -> bool {
    sens.map(str::trim).is_some_and(|s| {
        s.eq_ignore_ascii_case("shareable") || s.eq_ignore_ascii_case("public")
    })
}

/// Fail-closed scrubbing of `related_candidates_json` for non-`strictly_local` endpoints (`ADR-0009` §3).
/// Drops any candidate whose node in `target_namespace` is `local_only`, unknown, or unreadable,
/// and clears the field completely if the JSON is malformed or no shareable/public candidates remain.
fn redact_related_candidates_json_fail_closed(
    conn: &rusqlite::Connection,
    target_namespace: &str,
    raw_json: &str,
) -> Option<String> {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    let entries = parsed.as_array()?;
    let mut safe_entries = Vec::with_capacity(entries.len());
    for entry in entries {
        let uid = entry
            .as_object()
            .and_then(|obj| obj.get("uid"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        let kind_lower = entry
            .as_object()
            .and_then(|obj| obj.get("kind"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim);
        if uid.starts_with("SHADOW-VARIANT:")
            || kind_lower.is_some_and(|k| {
                k.eq_ignore_ascii_case("shadow_variant")
                    || k.eq_ignore_ascii_case("prior_rejection")
                    || k.eq_ignore_ascii_case("prior_deprecation")
                    || k.eq_ignore_ascii_case("related_pending")
            })
        {
            continue;
        }
        let cand_sens = conn
            .query_row(
                "SELECT sensitivity FROM nodes WHERE namespace = ?1 AND uid = ?2 LIMIT 1",
                rusqlite::params![target_namespace, uid],
                |r| r.get::<_, String>(0),
            )
            .ok();
        if is_egress_shareable_or_public(cand_sens.as_deref()) {
            safe_entries.push(entry.clone());
        }
    }
    if safe_entries.is_empty() {
        None
    } else {
        serde_json::to_string(&safe_entries).ok()
    }
}

/// Redact `local_only` (or unreadable, fail-closed) pending HITL titles, reasons, and
/// `related_candidates_json` when serving non-`strictly_local` UI/RPC endpoints (`L8`, `ADR-0009` §3).
pub(crate) fn redact_local_only_pending_hitl_items(
    store: &AdminReadStore,
    items: &mut [AdminPendingHitlItem],
) {
    let conn = store.cortex_conn();
    for item in items {
        let meta = conn
            .query_row(
                "SELECT m.target_namespace, n.sensitivity
                 FROM pending_hitl_mutations m
                 JOIN nodes n
                   ON n.namespace = m.target_namespace
                  AND n.uid = m.target_uid
                 WHERE m.mutation_id = ?1
                 LIMIT 1",
                [item.mutation_id.as_str()],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .ok();
        let Some((target_ns, sens)) = meta else {
            item.target_title = "[REDACTED: local_only]".to_string();
            item.target_body = "[REDACTED: local_only]".to_string();
            item.reason = "[REDACTED: local_only]".to_string();
            item.related_candidates_json = None;
            continue;
        };
        if !is_egress_shareable_or_public(Some(&sens)) {
            item.target_title = "[REDACTED: local_only]".to_string();
            item.target_body = "[REDACTED: local_only]".to_string();
            item.reason = "[REDACTED: local_only]".to_string();
            item.related_candidates_json = None;
            continue;
        }
        if let Some(raw_rel) = item.related_candidates_json.as_deref() {
            item.related_candidates_json =
                redact_related_candidates_json_fail_closed(&conn, &target_ns, raw_rel);
        }
    }
}

pub fn handle_admin_pending_hitl(
    state: &DaemonState,
    session: &AuthenticatedSession,
    limit: usize,
) -> Result<Vec<AdminPendingHitlItem>, (String, String)> {
    let store = open_store(state, session)?;
    let mut items = store
        .list_pending_hitl_for_namespace(Some(&session.bound_namespace), limit)
        .map_err(|e| ("ADMIN_QUERY_ERROR".to_string(), e.to_string()))?;
    if session.effective_egress_mode != "strictly_local" {
        redact_local_only_pending_hitl_items(&store, &mut items);
    }
    Ok(items)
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
        peer_privilege_verified: session.allows_tier_a_human_admin(),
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
    let policy_lock_opt = load_policy_lock_fail_closed(workspace_root)?;
    let maintainers_opt = load_maintainers_fail_closed(workspace_root)?;
    let target_sens = parse_target_sensitivity_fail_closed(req.target_sensitivity.as_deref())?;

    let (target_uid, target_rev_seq, _act, node) = {
        let conn = backend
            .engine()
            .cortex_pool()
            .acquire()
            .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?;
        load_pending_mutation_and_node(&conn, &req.mutation_id, authorized_namespace)?
    };

    let trust_utc = monotonic_iso8601_utc();
    if maintainers_opt
        .as_ref()
        .is_some_and(|reg| reg.active_count(&trust_utc) == 0)
    {
        return Err((
            "POLICY_TAMPER_DETECTED".to_string(),
            "_genesis/maintainers.toml has no active maintainers".to_string(),
        ));
    }

    let scope_target = OwnedDecisionScopeTarget::from_node(&node);
    let lock_quorum = policy_lock_opt
        .as_ref()
        .map(|lock| {
            cortex_core::effective_quorum_floor(&lock.effective_controls, scope_target.is_high_risk)
        })
        .unwrap_or(1);
    let effective_policy_opt = maintainers_opt
        .as_ref()
        .map(|reg| reg.evaluate_effective_policy(&scope_target.as_target(), lock_quorum, &trust_utc));
    let required_quorum = effective_policy_opt
        .as_ref()
        .map(|ep| ep.effective_min_quorum)
        .unwrap_or(lock_quorum);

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

    let (reviewer, veto_channel, sig_material) = verify_reject_proof_and_resolve_reviewer(
        backend,
        &challenge,
        &node,
        maintainers_opt.as_ref(),
        effective_policy_opt.as_ref(),
        lock_quorum,
        &trust_utc,
        webauthn_store_opt,
        expected_origins,
        req,
    )?;

    let mut conn = backend
        .engine()
        .cortex_pool()
        .acquire()
        .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?;

    let (_, _, _, current_node) =
        load_pending_mutation_and_node(&tx, &req.mutation_id, authorized_namespace)?;
    if current_node.rev_seq != target_rev_seq {
        return Err((
            "CONFLICT".to_string(),
            "target node revision changed concurrently".to_string(),
        ));
    }

    if let Some(reg) = maintainers_opt.as_ref() {
        let tx_scope = OwnedDecisionScopeTarget::from_node(&current_node);
        let tx_lock_quorum = policy_lock_opt
            .as_ref()
            .map(|lock| {
                cortex_core::effective_quorum_floor(
                    &lock.effective_controls,
                    tx_scope.is_high_risk,
                )
            })
            .unwrap_or(1);
        let tx_policy =
            reg.evaluate_effective_policy(&tx_scope.as_target(), tx_lock_quorum, &trust_utc);
        if !is_authorized_vetoer(&tx_policy, &reviewer) {
            return Err((
                "UNAUTHORIZED_VETOER".to_string(),
                format!(
                    "maintainer '{reviewer}' is not scope-eligible or lacks a required veto role ({:?}) for target '{}'",
                    tx_policy.veto_roles, current_node.uid
                ),
            ));
        }
    }

    upsert_hitl_veto_in_tx(
        &tx,
        &req.mutation_id,
        &reviewer,
        &veto_channel,
        Some(&sig_material),
        &trust_utc,
    )
    .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?;

    if !reject_hitl_mutation_in_namespace(
        &tx,
        &current_node.namespace,
        &req.mutation_id,
        &trust_utc,
        reject_reason,
    )
    .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?
    {
        return Err((
            "MUTATION_NOT_PENDING".to_string(),
            "mutation could not be rejected".to_string(),
        ));
    }
    let post_reject_node = get_node_by_namespace_and_uid(&tx, &current_node.namespace, &target_uid)
        .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?
        .unwrap_or(current_node);
    tx.commit()
        .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?;

    let events_db = crate::commands::governance::resolve_events_db_path_for_conn(&conn);
    crate::commands::governance::append_governance_audit_entry(
        events_db.as_deref(),
        &reviewer,
        "PROMOTE_REJECT",
        Some(&target_uid),
        authorized_namespace,
        serde_json::json!({
            "mutation_id": req.mutation_id,
            "reason": reject_reason,
            "verification_channel": veto_channel,
        }),
        &trust_utc,
    )
    .map_err(|msg| ("POLICY_TAMPER_DETECTED".to_string(), msg))?;

    Ok(PromoteCommitResponse {
        status: "rejected".to_string(),
        mutation_id: req.mutation_id.clone(),
        target_uid,
        approvals_count: 0,
        required_quorum,
        epistemic_status: post_reject_node.epistemic_status.as_str().to_string(),
        sensitivity: post_reject_node.sensitivity.as_str().to_string(),
        stage_status: post_reject_node.stage_status.as_str().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::governance::sig_verify::{
        canonical_hitl_approve_payload, hitl_node_content_blake3, sign_hitl_approval_ssh_keygen,
        MAINTAINER_VETO_SSHSIG_CHANNEL,
    };
    use cortex_core::db::list_hitl_approvals_for_mutation;
    use cortex_core::db::nodes::{get_hitl_mutation_row, get_node_by_uid};
    use cortex_core::maintainers::{create_private_sshsig_tmp_dir, sign_hitl_reject_sshsig};
    use cortex_core::{CortexEngine, Reversibility, Sensitivity, TeachRuleRequest};
    use std::fs;
    use std::process::Command;

    fn gen_ed25519(dir: &Path, name: &str) -> (PathBuf, String) {
        let kp = dir.join(name);
        let st = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&kp)
            .status()
            .expect("spawn ssh-keygen");
        assert!(st.success());
        let pub_s = fs::read_to_string(kp.with_extension("pub"))
            .expect("read pub")
            .trim()
            .to_string();
        (kp, pub_s)
    }

    #[test]
    fn rpc_closes_quorum1_tty_pin_spoofing_raw_count_and_enforces_signed_reject_veto() {
        let dir = create_private_sshsig_tmp_dir("cx_rpc_adr0004").expect("tmp");
        let ws = dir.join("repo");
        fs::create_dir_all(ws.join("_genesis")).expect("mkdir");

        let (priv_sec, pub_sec) = gen_ed25519(&dir, "alice_sec");
        let (priv_dev, pub_dev) = gen_ed25519(&dir, "dave_dev");
        let toml = format!(
            "version = \"1\"\n\
             quorum_two_way_door = 1\n\
             quorum_one_way_door = 2\n\n\
             [[maintainers]]\nid = \"alice-sec\"\nname = \"Alice\"\nrole = \"security\"\npubkey = \"{pub_sec}\"\n\n\
             [[maintainers]]\nid = \"dave-dev\"\nname = \"Dave\"\nrole = \"developer\"\npubkey = \"{pub_dev}\"\n\n\
             [[approval_policies]]\nname = \"auth-veto\"\npath_globs = [\"crates/auth/**\"]\nmin_quorum = 1\nveto_roles = [\"security\"]\n"
        );
        fs::write(ws.join("_genesis/maintainers.toml"), &toml).expect("write maintainers");

        let db_path = dir.join("cortex.sqlite");
        let engine = CortexEngine::open(&db_path, None, None, None, 2).expect("open");
        let ns = "proj:rpc-test";
        let taught = engine
            .teach_rule(&TeachRuleRequest {
                uid_opt: Some("RULE-RPC-Q1"),
                title: "Two-way door auth rule",
                body: "path_globs: [crates/auth/**]\nRequire explicit audience check.",
                reversibility: Reversibility::TwoWayDoor,
                namespace: ns,
                actor: "agent",
                origin_trace_id: None,
                now_iso: "2026-11-26T10:00:00Z",
            })
            .expect("teach");

        let backend = CortexCoreBackend::new(std::sync::Arc::new(engine));
        let challenges = PromoteChallengeStore::new();
        let caller = PromoteCallerContext::UdsPeer {
            peer_pid: Some(std::process::id()),
            peer_privilege_verified: true,
            origin_trace_id: None,
        };
        let origins = ["http://localhost:8080"];

        // 1. Quorum-1 `tty_pin` with `maintainers.toml` present MUST fail closed (`CRYPTO_AUTH_REQUIRED`),
        //    closing unauthenticated `req_reviewer` spoofing!
        let ch_pin = challenges
            .issue_bound(
                &taught.mutation_id,
                &taught.node.uid,
                taught.node.rev_seq,
                "PROMOTE_TEACH_RULE",
                Sensitivity::LocalOnly,
                ns,
                ChallengeCallerBinding::UdsPeer(std::process::id()),
                true,
            )
            .expect("issue");
        let (pin_code, _) = handle_promote_commit_with_backend(
            &backend,
            &ws,
            ns,
            caller,
            &challenges,
            None,
            &origins,
            &PromoteCommitRequest {
                mutation_id: taught.mutation_id.clone(),
                challenge_hex: ch_pin.challenge_hex,
                reviewer_id: "alice-sec".into(),
                auth_kind: "tty_pin".into(),
                proof_payload: ch_pin.tty_pin.unwrap(),
                target_sensitivity: None,
                note: None,
            },
        )
        .expect_err("quorum-1 tty_pin must fail when maintainers.toml exists");
        assert_eq!(pin_code, "CRYPTO_AUTH_REQUIRED");

        // 2. Reject with `tty_pin` when `maintainers.toml` exists MUST also fail closed!
        let ch_rej_pin = challenges
            .issue_bound(
                &taught.mutation_id,
                &taught.node.uid,
                taught.node.rev_seq,
                "REJECT",
                Sensitivity::LocalOnly,
                ns,
                ChallengeCallerBinding::UdsPeer(std::process::id()),
                true,
            )
            .expect("issue reject pin");
        let (rpin_code, _) = handle_promote_reject_with_backend(
            &backend,
            &ws,
            ns,
            caller,
            &challenges,
            None,
            &origins,
            &PromoteCommitRequest {
                mutation_id: taught.mutation_id.clone(),
                challenge_hex: ch_rej_pin.challenge_hex,
                reviewer_id: "alice-sec".into(),
                auth_kind: "tty_pin".into(),
                proof_payload: ch_rej_pin.tty_pin.unwrap(),
                target_sensitivity: None,
                note: None,
            },
            "unsigned reject attempt",
        )
        .expect_err("unsigned tty_pin reject must fail");
        assert_eq!(rpin_code, "CRYPTO_AUTH_REQUIRED");

        // 3. Replaying an approve SSHSIG against `handle_promote_reject_with_backend` fails (`SSHSIG_FAILED`).
        let approve_payload = canonical_hitl_approve_payload(
            &taught.mutation_id,
            &taught.node.uid,
            taught.node.rev_seq,
            "PROMOTE_TEACH_RULE",
        );
        let approve_sig = sign_hitl_approval_ssh_keygen(&priv_sec, &approve_payload).expect("sign approve");
        let ch_rej_replay = challenges
            .issue_bound(
                &taught.mutation_id,
                &taught.node.uid,
                taught.node.rev_seq,
                "REJECT",
                Sensitivity::LocalOnly,
                ns,
                ChallengeCallerBinding::UdsPeer(std::process::id()),
                false,
            )
            .expect("issue replay");
        let (rep_code, _) = handle_promote_reject_with_backend(
            &backend,
            &ws,
            ns,
            caller,
            &challenges,
            None,
            &origins,
            &PromoteCommitRequest {
                mutation_id: taught.mutation_id.clone(),
                challenge_hex: ch_rej_replay.challenge_hex,
                reviewer_id: "alice-sec".into(),
                auth_kind: "maintainer_veto_sshsig".into(),
                proof_payload: approve_sig,
                target_sensitivity: None,
                note: None,
            },
            "replayed approve sig",
        )
        .expect_err("approve sig must not verify as veto");
        assert_eq!(rep_code, "SSHSIG_FAILED");

        // 4. Valid `cortex-hitl-reject-v1` sig from non-veto-role `dave-dev` -> `UNAUTHORIZED_VETOER`.
        let content_hash = {
            let conn = backend.engine().cortex_pool().acquire().expect("conn");
            let node = get_node_by_uid(&conn, "RULE-RPC-Q1").unwrap().unwrap();
            hitl_node_content_blake3(&node)
        };
        let dave_veto_sig = sign_hitl_reject_sshsig(
            &priv_dev,
            &taught.mutation_id,
            &taught.node.uid,
            &content_hash,
            "dave-dev",
        )
        .expect("dave veto sig");
        let ch_rej_dave = challenges
            .issue_bound(
                &taught.mutation_id,
                &taught.node.uid,
                taught.node.rev_seq,
                "REJECT",
                Sensitivity::LocalOnly,
                ns,
                ChallengeCallerBinding::UdsPeer(std::process::id()),
                false,
            )
            .expect("issue dave");
        let (dave_code, _) = handle_promote_reject_with_backend(
            &backend,
            &ws,
            ns,
            caller,
            &challenges,
            None,
            &origins,
            &PromoteCommitRequest {
                mutation_id: taught.mutation_id.clone(),
                challenge_hex: ch_rej_dave.challenge_hex,
                reviewer_id: "dave-dev".into(),
                auth_kind: "maintainer_veto_sshsig".into(),
                proof_payload: dave_veto_sig,
                target_sensitivity: None,
                note: None,
            },
            "unauthorized vetoer",
        )
        .expect_err("non-veto role must fail");
        assert_eq!(dave_code, "UNAUTHORIZED_VETOER");

        // 5. Valid `cortex-hitl-reject-v1` sig from authorized `alice-sec` -> records `maintainer_veto_sshsig`
        //    and transitions `pending_hitl_mutations.status = 'REJECTED'` atomically!
        let alice_veto_sig = sign_hitl_reject_sshsig(
            &priv_sec,
            &taught.mutation_id,
            &taught.node.uid,
            &content_hash,
            "alice-sec",
        )
        .expect("alice veto sig");
        let ch_rej_alice = challenges
            .issue_bound(
                &taught.mutation_id,
                &taught.node.uid,
                taught.node.rev_seq,
                "REJECT",
                Sensitivity::LocalOnly,
                ns,
                ChallengeCallerBinding::UdsPeer(std::process::id()),
                false,
            )
            .expect("issue alice");
        let resp = handle_promote_reject_with_backend(
            &backend,
            &ws,
            ns,
            caller,
            &challenges,
            None,
            &origins,
            &PromoteCommitRequest {
                mutation_id: taught.mutation_id.clone(),
                challenge_hex: ch_rej_alice.challenge_hex,
                reviewer_id: "alice-sec".into(),
                auth_kind: "maintainer_veto_sshsig".into(),
                proof_payload: alice_veto_sig,
                target_sensitivity: None,
                note: None,
            },
            "security veto via RPC",
        )
        .expect("authorized security veto succeeds");
        assert_eq!(resp.status, "rejected");
        assert_eq!(
            resp.stage_status, "ARCHIVED",
            "post-commit admin RPC response must report committed ARCHIVED stage_status"
        );

        let conn = backend.engine().cortex_pool().acquire().expect("conn");
        let row = get_hitl_mutation_row(&conn, &taught.mutation_id).unwrap().unwrap();
        assert_eq!(row.status, "REJECTED");
        let post_node = get_node_by_uid(&conn, &taught.node.uid).unwrap().unwrap();
        assert_eq!(post_node.stage_status, cortex_core::StageStatus::Archived);
        let approvals = list_hitl_approvals_for_mutation(&conn, &taught.mutation_id).unwrap();
        assert_eq!(approvals.len(), 1);
        assert_eq!(approvals[0].reviewer_id, "alice-sec");
        assert_eq!(approvals[0].channel, MAINTAINER_VETO_SSHSIG_CHANNEL);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn m5_promote_rpc_fails_closed_before_inserting_approval_and_l8_redacts_local_only_hitl() {
        use cortex_core::policy_ratchet::{
            compute_policy_lock, write_policy_lock_nofollow, PolicyControls, PolicyTemplateKind,
        };
        use std::sync::Arc;

        let dir = create_private_sshsig_tmp_dir("cx_rpc_m5_l8").expect("tmp");
        let ws = dir.join("repo");
        fs::create_dir_all(&ws).unwrap();

        // No `_genesis/maintainers.toml`, but `policy.lock.json` requires `quorum_one_way_door = 2`!
        let mut controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        controls.quorum_one_way_door = 2;
        let lock = compute_policy_lock(&ws, &controls, &[]).expect("lock");
        write_policy_lock_nofollow(&ws, &lock).unwrap();

        let db_path = dir.join("cortex.sqlite");
        let engine = Arc::new(CortexEngine::open(&db_path, None, None, None, 2).expect("open eng"));
        let ns = "ws:0123456789abcdef0123456789abcdef";
        let taught = engine
            .teach_rule(&TeachRuleRequest {
                uid_opt: Some("RULE-M5-SECRET"),
                title: "TOP_SECRET_LOCAL_ONLY_HITL_TITLE",
                body: "Sensitive body",
                reversibility: Reversibility::OneWayDoor,
                namespace: ns,
                actor: "agent",
                origin_trace_id: None,
                now_iso: "2026-11-26T10:00:00Z",
            })
            .expect("teach");

        let backend = CortexCoreBackend::new(engine);
        let challenges = PromoteChallengeStore::default();
        let caller = PromoteCallerContext::UdsPeer {
            peer_pid: Some(std::process::id()),
            peer_privilege_verified: true,
            origin_trace_id: None,
        };
        let ch = challenges
            .issue_bound(
                &taught.mutation_id,
                &taught.node.uid,
                taught.node.rev_seq,
                "PROMOTE_TEACH_RULE",
                Sensitivity::LocalOnly,
                ns,
                ChallengeCallerBinding::UdsPeer(std::process::id()),
                true,
            )
            .expect("issue challenge");

        // 1. `M5`: Solo promote commit when `maintainers.toml` absent and `quorum=2` MUST fail closed
        //    with `POLICY_TAMPER_DETECTED` AND insert ZERO rows into `hitl_approvals`!
        let (code, msg) = handle_promote_commit_with_backend(
            &backend,
            &ws,
            ns,
            caller,
            &challenges,
            None,
            &[],
            &PromoteCommitRequest {
                mutation_id: taught.mutation_id.clone(),
                challenge_hex: ch.challenge_hex,
                reviewer_id: "local_human_tty".into(),
                auth_kind: "tty_pin".into(),
                proof_payload: ch.tty_pin.expect("pin"),
                target_sensitivity: Some("local_only".into()),
                note: None,
            },
        )
        .expect_err("M5: must fail closed before recording approval");
        assert_eq!(code, "POLICY_TAMPER_DETECTED", "{msg}");
        {
            let conn = backend.engine().cortex_pool().acquire().unwrap();
            let rows = list_hitl_approvals_for_mutation(&conn, &taught.mutation_id).unwrap();
            assert!(
                rows.is_empty(),
                "M5: zero hitl_approvals rows may be written on fail-closed quorum>=2 refusal, got {rows:?}"
            );
        }

        // 2. `L8`: Pending HITL items targeting `local_only` nodes must be redacted on non-local views!
        let store = AdminReadStore::open(&db_path, None, Some(&ws)).expect("open admin store");
        let mut items = store
            .list_pending_hitl_for_namespace(Some(ns), 20)
            .expect("list pending");
        assert_eq!(items.len(), 1);
        assert!(items[0].target_title.contains("TOP_SECRET_LOCAL_ONLY_HITL_TITLE"));
        redact_local_only_pending_hitl_items(&store, &mut items);
        assert_eq!(items[0].target_title, "[REDACTED: local_only]");
        assert_eq!(items[0].target_body, "[REDACTED: local_only]");
        assert_eq!(items[0].reason, "[REDACTED: local_only]");
        assert!(items[0].related_candidates_json.is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn adr0009_redacts_local_only_related_candidates_on_non_local_and_preserves_on_strictly_local() {
        use cortex_core::db::nodes::{insert_node_attested, request_hitl_mutation_for_namespace_v5};
        use cortex_core::{
            ApprovalAttestation, EpistemicStatus, HitlAction, NewNode, NodeType,
            RelatedRuleCandidate, StageStatus,
        };

        let dir = create_private_sshsig_tmp_dir("cx_rpc_adr0009_redact").expect("tmp");
        let ws = dir.join("repo");
        fs::create_dir_all(&ws).unwrap();
        let db_path = dir.join("cortex.sqlite");
        let engine = CortexEngine::open(&db_path, None, None, None, 2).expect("open eng");
        let ns = "ws:adr0009-redact";
        let att = ApprovalAttestation::TtyPin {
            reviewer_id: "lead".to_string(),
            pin_nonce_hash: "aa".repeat(32),
        };

        {
            let conn = engine.cortex_pool().acquire().unwrap();
            // Verified shareable rule + verified local_only rule (secret title).
            insert_node_attested(
                &conn,
                &NewNode {
                    uid: "RULE-SHAREABLE-1".into(),
                    namespace: ns.into(),
                    node_type: NodeType::Rule,
                    title: "Public gRPC 5s timeout".into(),
                    body: "Public body".into(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: None,
                    valid_from: "2026-11-01T00:00:00Z".into(),
                    origin_trace_id: None,
                    review_horizon_days: Some(90),
                    created_at: "2026-11-01T00:00:00Z".into(),
                },
                &att,
            )
            .unwrap();
            insert_node_attested(
                &conn,
                &NewNode {
                    uid: "RULE-LOCAL-SECRET".into(),
                    namespace: ns.into(),
                    node_type: NodeType::Rule,
                    title: "TOP_SECRET_INTERNAL_PAYROLL_KEY_RULE".into(),
                    body: "Local only secret body".into(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: None,
                    valid_from: "2026-11-01T00:01:00Z".into(),
                    origin_trace_id: None,
                    review_horizon_days: Some(90),
                    created_at: "2026-11-01T00:01:00Z".into(),
                },
                &att,
            )
            .unwrap();

            // Case A: shareable pending target with mixed related_candidates (shareable + local_only + missing/unreadable).
            let target_share = insert_node_attested(
                &conn,
                &NewNode {
                    uid: "RULE-CAND-SHARE".into(),
                    namespace: ns.into(),
                    node_type: NodeType::Rule,
                    title: "Updated gRPC 30s timeout".into(),
                    body: "Shareable candidate".into(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::Provisional,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: None,
                    valid_from: "2026-11-02T00:00:00Z".into(),
                    origin_trace_id: None,
                    review_horizon_days: Some(90),
                    created_at: "2026-11-02T00:00:00Z".into(),
                },
                &ApprovalAttestation::Provisional,
            )
            .unwrap();
            let mixed_json = serde_json::to_string(&vec![
                RelatedRuleCandidate {
                    uid: "RULE-SHAREABLE-1".into(),
                    title: "Public gRPC 5s timeout".into(),
                    cosine: 0.92,
                },
                RelatedRuleCandidate {
                    uid: "RULE-LOCAL-SECRET".into(),
                    title: "TOP_SECRET_INTERNAL_PAYROLL_KEY_RULE".into(),
                    cosine: 0.89,
                },
                RelatedRuleCandidate {
                    uid: "RULE-MISSING-UNREADABLE".into(),
                    title: "SHOULD_BE_SCRUBBED_MISSING_NODE".into(),
                    cosine: 0.77,
                },
            ])
            .unwrap();
            request_hitl_mutation_for_namespace_v5(
                &conn,
                "HITL-MIXED-SHARE",
                ns,
                &target_share.uid,
                target_share.rev_seq,
                HitlAction::PromoteTeachRule,
                "mcp-agent",
                "Shareable candidate reason",
                "2026-11-02T00:01:00Z",
                Some("RULE-SHAREABLE-1"),
                Some(&mixed_json),
            )
            .unwrap();

            // Case B: local_only pending target with shareable candidate -> entire related_candidates_json cleared fail-closed.
            let target_local = insert_node_attested(
                &conn,
                &NewNode {
                    uid: "RULE-CAND-LOCAL".into(),
                    namespace: ns.into(),
                    node_type: NodeType::Rule,
                    title: "LOCAL_ONLY_TARGET_TITLE".into(),
                    body: "Local candidate".into(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::Provisional,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: None,
                    valid_from: "2026-11-02T00:02:00Z".into(),
                    origin_trace_id: None,
                    review_horizon_days: Some(90),
                    created_at: "2026-11-02T00:02:00Z".into(),
                },
                &ApprovalAttestation::Provisional,
            )
            .unwrap();
            let share_only_json = serde_json::to_string(&vec![RelatedRuleCandidate {
                uid: "RULE-SHAREABLE-1".into(),
                title: "Public gRPC 5s timeout".into(),
                cosine: 0.88,
            }])
            .unwrap();
            request_hitl_mutation_for_namespace_v5(
                &conn,
                "HITL-LOCAL-TARGET",
                ns,
                &target_local.uid,
                target_local.rev_seq,
                HitlAction::PromoteTeachRule,
                "mcp-agent",
                "Local candidate reason",
                "2026-11-02T00:03:00Z",
                None,
                Some(&share_only_json),
            )
            .unwrap();
        }

        let store = AdminReadStore::open(&db_path, None, Some(&ws)).expect("open admin store");

        // 1. `strictly_local` view preserves all candidate titles (including local_only)!
        let strictly_local_items = store
            .list_pending_hitl_for_namespace(Some(ns), 20)
            .expect("list pending");
        let share_local_view = strictly_local_items
            .iter()
            .find(|i| i.mutation_id == "HITL-MIXED-SHARE")
            .expect("shareable item present");
        let raw_before = share_local_view
            .related_candidates_json
            .as_deref()
            .expect("related_candidates_json preserved in strictly_local");
        assert!(raw_before.contains("TOP_SECRET_INTERNAL_PAYROLL_KEY_RULE"));
        assert!(raw_before.contains("Public gRPC 5s timeout"));

        // 2. Non-local view (`effective_egress_mode != "strictly_local"`):
        let mut non_local_items = strictly_local_items;
        redact_local_only_pending_hitl_items(&store, &mut non_local_items);

        let share_redacted = non_local_items
            .iter()
            .find(|i| i.mutation_id == "HITL-MIXED-SHARE")
            .expect("shareable item present");
        assert_eq!(share_redacted.target_title, "Updated gRPC 30s timeout");
        let scrubbed_raw = share_redacted
            .related_candidates_json
            .as_deref()
            .expect("shareable candidate remains after scrubbing local_only/missing");
        assert!(!scrubbed_raw.contains("TOP_SECRET_INTERNAL_PAYROLL_KEY_RULE"));
        assert!(!scrubbed_raw.contains("RULE-LOCAL-SECRET"));
        assert!(!scrubbed_raw.contains("SHOULD_BE_SCRUBBED_MISSING_NODE"));
        let scrubbed_list: Vec<RelatedRuleCandidate> =
            serde_json::from_str(scrubbed_raw).expect("valid scrubbed json");
        assert_eq!(scrubbed_list.len(), 1);
        assert_eq!(scrubbed_list[0].uid, "RULE-SHAREABLE-1");

        let local_redacted = non_local_items
            .iter()
            .find(|i| i.mutation_id == "HITL-LOCAL-TARGET")
            .expect("local item present");
        assert_eq!(local_redacted.target_title, "[REDACTED: local_only]");
        assert_eq!(local_redacted.target_body, "[REDACTED: local_only]");
        assert_eq!(local_redacted.reason, "[REDACTED: local_only]");
        assert!(
            local_redacted.related_candidates_json.is_none(),
            "local_only target must completely clear related_candidates_json fail-closed"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn adr0009_rpc_promote_commit_atomically_supersedes_updates_rcu_and_audits() {
        use cortex_core::db::list_active_edges;
        use cortex_core::{
            ApprovalAttestation, AuditLedgerStore, EdgeRelation, EpistemicStatus,
            HumanDecideRequest, NodeType, StageStatus, TeachRuleOptions,
        };
        use std::sync::Arc;

        let dir = create_private_sshsig_tmp_dir("cx_rpc_adr0009_sup").expect("tmp");
        let ws = dir.join("repo");
        fs::create_dir_all(&ws).unwrap();
        let db_path = dir.join("cortex.sqlite");
        let events_db = dir.join("events.sqlite");
        let engine = Arc::new(CortexEngine::open(&db_path, None, None, None, 2).expect("open eng"));
        let ns = "ws:rpc-supersedes";

        engine
            .human_decide_attested(
                &HumanDecideRequest {
                    uid_opt: Some("RULE-RPC-OLD"),
                    node_type: NodeType::Rule,
                    title: "Old 5s timeout",
                    body: "Enforce 5s timeout.",
                    reversibility: Reversibility::TwoWayDoor,
                    sensitivity: Some(Sensitivity::Shareable),
                    namespace: ns,
                    now_iso: "2026-11-10T10:00:00Z",
                    review_horizon_days: 180,
                },
                &ApprovalAttestation::TtyPin {
                    reviewer_id: "lead".to_string(),
                    pin_nonce_hash: "11".repeat(32),
                },
            )
            .expect("seed verified rule");

        let taught = engine
            .teach_rule_with_options(
                &TeachRuleRequest {
                    uid_opt: Some("RULE-RPC-NEW"),
                    title: "New 30s timeout",
                    body: "Enforce 30s timeout.",
                    reversibility: Reversibility::TwoWayDoor,
                    namespace: ns,
                    actor: "mcp-agent",
                    origin_trace_id: None,
                    now_iso: "2026-11-11T10:00:00Z",
                },
                &TeachRuleOptions {
                    supersedes_uid: Some("RULE-RPC-OLD"),
                    polarity_hint: Some("revocation"),
                },
            )
            .expect("teach rule with supersedes");

        let backend = CortexCoreBackend::new(Arc::clone(&engine));
        let challenges = PromoteChallengeStore::default();
        let caller = PromoteCallerContext::UdsPeer {
            peer_pid: Some(std::process::id()),
            peer_privilege_verified: true,
            origin_trace_id: None,
        };
        let ch = challenges
            .issue_bound(
                &taught.mutation_id,
                &taught.node.uid,
                taught.node.rev_seq,
                "PROMOTE_TEACH_RULE",
                Sensitivity::Shareable,
                ns,
                ChallengeCallerBinding::UdsPeer(std::process::id()),
                true,
            )
            .expect("issue challenge");

        let resp = handle_promote_commit_with_backend(
            &backend,
            &ws,
            ns,
            caller,
            &challenges,
            None,
            &[],
            &PromoteCommitRequest {
                mutation_id: taught.mutation_id.clone(),
                challenge_hex: ch.challenge_hex,
                reviewer_id: "local_human_tty".into(),
                auth_kind: "tty_pin".into(),
                proof_payload: ch.tty_pin.expect("pin"),
                target_sensitivity: Some("shareable".into()),
                note: Some("RPC supersession approval".into()),
            },
        )
        .expect("RPC supersession commit must succeed");
        assert_eq!(resp.status, "applied");
        assert_eq!(resp.epistemic_status, EpistemicStatus::HumanVerified.as_str());

        // Verify SQLite: old rule DEPRECATED + SUPERSEDES edge exists.
        {
            let conn = engine.cortex_pool().acquire().unwrap();
            let old_node = get_node_by_uid(&conn, "RULE-RPC-OLD").unwrap().unwrap();
            assert_eq!(old_node.stage_status, StageStatus::Deprecated);
            let edges = list_active_edges(&conn).unwrap();
            assert!(edges.iter().any(|e| {
                e.src_uid == "RULE-RPC-NEW"
                    && e.dst_uid == "RULE-RPC-OLD"
                    && e.relation == EdgeRelation::Supersedes
            }));
        }

        // Verify live RCU: new rule active, old rule tombstoned!
        let snap = engine.rcu().load_snapshot();
        assert!(snap.find_live_node_in_namespace(ns, "RULE-RPC-NEW").is_some());
        assert!(snap.find_live_node_in_namespace(ns, "RULE-RPC-OLD").is_none());

        // Verify AuditLedgerStore recorded `supersedes_uid`.
        let ledger = AuditLedgerStore::open(&events_db).expect("open audit ledger");
        let entries = ledger.list_entries(10).expect("list audit");
        assert!(
            entries.iter().any(|e| {
                e.action == "PROMOTE_APPLIED" && e.detail_json.contains("RULE-RPC-OLD")
            }),
            "expected PROMOTE_APPLIED audit entry recording supersedes_uid, got: {entries:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn redacts_shadow_related_evidence_preserving_shareable_constitutional_kind() {
        use cortex_core::db::nodes::{
            insert_node, insert_node_attested, request_hitl_mutation_for_namespace_v5,
        };
        use cortex_core::{
            ApprovalAttestation, EpistemicStatus, HitlAction, NewNode, NodeType,
            ShadowRelatedEvidence, StageStatus,
        };

        let dir = create_private_sshsig_tmp_dir("cx_rpc_shadow_rel").expect("tmp");
        let db_path = dir.join("cortex.sqlite");
        let engine = CortexEngine::open(&db_path, None, None, None, 2).expect("open");
        let ns = "ws:shadow-rel-redaction";

        {
            let conn = engine.cortex_pool().acquire().expect("conn");
            insert_node_attested(
                &conn,
                &NewNode {
                    uid: "AX-PUBLIC-1".into(),
                    namespace: ns.into(),
                    node_type: NodeType::Axiom,
                    title: "Public constitutional axiom".into(),
                    body: "Never bypass TLS verification.".into(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::Constitutional,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: None,
                    valid_from: "2026-11-01T00:00:00Z".into(),
                    origin_trace_id: None,
                    review_horizon_days: Some(365),
                    created_at: "2026-11-01T00:00:00Z".into(),
                },
                &ApprovalAttestation::ConstitutionGenesis {
                    constitution_blake3: "aa".repeat(32),
                },
            )
            .expect("seed public constitutional");
            insert_node_attested(
                &conn,
                &NewNode {
                    uid: "AX-LOCAL-SECRET".into(),
                    namespace: ns.into(),
                    node_type: NodeType::Axiom,
                    title: "LOCAL_ONLY_CONSTITUTIONAL_SECRET".into(),
                    body: "Internal secret axiom.".into(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::Constitutional,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: None,
                    valid_from: "2026-11-01T00:00:00Z".into(),
                    origin_trace_id: None,
                    review_horizon_days: Some(365),
                    created_at: "2026-11-01T00:00:00Z".into(),
                },
                &ApprovalAttestation::ConstitutionGenesis {
                    constitution_blake3: "bb".repeat(32),
                },
            )
            .expect("seed local constitutional");
            let share_target = insert_node(
                &conn,
                &NewNode {
                    uid: "PROV-SHARE-TARGET".into(),
                    namespace: ns.into(),
                    node_type: NodeType::Rule,
                    title: "Shareable candidate near axioms".into(),
                    body: "Enforce strict TLS 1.3.".into(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::Provisional,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: None,
                    valid_from: "2026-11-02T00:00:00Z".into(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-11-02T00:00:00Z".into(),
                },
            )
            .expect("seed share target");
            let local_sib = insert_node(
                &conn,
                &NewNode {
                    uid: "PROV-SHADOW-SIBLOCAL".into(),
                    namespace: ns.into(),
                    node_type: NodeType::Rule,
                    title: "LOCAL_ONLY_PENDING_SIBLING".into(),
                    body: "Local-only pending sibling rule.".into(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::Provisional,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: None,
                    valid_from: "2026-11-02T00:00:00Z".into(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-11-02T00:00:00Z".into(),
                },
            )
            .expect("seed local sibling");
            let adr_att = ApprovalAttestation::TtyPin {
                reviewer_id: "lead".into(),
                pin_nonce_hash: "cc".repeat(32),
            };
            insert_node_attested(
                &conn,
                &NewNode {
                    uid: "ADR-PUB-UNIT".into(),
                    namespace: ns.into(),
                    node_type: NodeType::Decision,
                    title: "Public Gateway Timeout ADR".into(),
                    body: "## Decision\n\nTimeout is 30 s.\n".into(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: None,
                    valid_from: "2026-11-01T00:00:00Z".into(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-11-01T00:00:00Z".into(),
                },
                &adr_att,
            )
            .expect("seed pub adr");
            insert_node_attested(
                &conn,
                &NewNode {
                    uid: "ADR-LOCAL-UNIT".into(),
                    namespace: ns.into(),
                    node_type: NodeType::Decision,
                    title: "LOCAL_ONLY_ADR_UNIT_SECRET".into(),
                    body: "## Decision\n\nPrivate timeout is 45 s.\n".into(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: None,
                    valid_from: "2026-11-01T00:00:00Z".into(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-11-01T00:00:00Z".into(),
                },
                &adr_att,
            )
            .expect("seed local adr");
            let rel_json = serde_json::to_string(&vec![
                ShadowRelatedEvidence {
                    uid: "SHADOW-VARIANT:SHAD-1:0123456789ab".into(),
                    title: "LOCAL_ONLY_SHADOW_VARIANT_TEXT".into(),
                    cosine: 0.98,
                    kind: Some("shadow_variant".into()),
                    mutation_id: None,
                },
                ShadowRelatedEvidence {
                    uid: "AX-PUBLIC-1".into(),
                    title: "Prior rejection at 2026-11-01T00:00:00Z (SECRET_REJECTION_NOTE)".into(),
                    cosine: 0.97,
                    kind: Some("prior_rejection".into()),
                    mutation_id: Some("HITL-SHADOW-oldrej".into()),
                },
                ShadowRelatedEvidence {
                    uid: "AX-PUBLIC-1".into(),
                    title: "Prior deprecated rule (2026-11-01T00:00:00Z): SECRET_DEPRECATION_NOTE".into(),
                    cosine: 0.96,
                    kind: Some("prior_deprecation".into()),
                    mutation_id: Some("HITL-SHADOW-olddep".into()),
                },
                ShadowRelatedEvidence {
                    uid: "AX-PUBLIC-1".into(),
                    title: "PUBLIC_UID_RELATED_PENDING_LEAK".into(),
                    cosine: 0.955,
                    kind: Some("related_pending".into()),
                    mutation_id: Some("HITL-SHADOW-sibpub".into()),
                },
                ShadowRelatedEvidence {
                    uid: local_sib.uid.clone(),
                    title: "LOCAL_ONLY_PENDING_SIBLING".into(),
                    cosine: 0.95,
                    kind: Some("related_pending".into()),
                    mutation_id: Some("HITL-SHADOW-siblocal".into()),
                },
                ShadowRelatedEvidence {
                    uid: "AX-PUBLIC-1".into(),
                    title: "Public constitutional axiom".into(),
                    cosine: 0.93,
                    kind: Some("constitutional".into()),
                    mutation_id: None,
                },
                ShadowRelatedEvidence {
                    uid: "AX-LOCAL-SECRET".into(),
                    title: "LOCAL_ONLY_CONSTITUTIONAL_SECRET".into(),
                    cosine: 0.91,
                    kind: Some("constitutional".into()),
                    mutation_id: None,
                },
                ShadowRelatedEvidence {
                    uid: "ADR-PUB-UNIT".into(),
                    title: "[unit ms: 5000ms vs 30000ms] Public Gateway Timeout ADR".into(),
                    cosine: 0.0,
                    kind: Some("adr_unit_conflict".into()),
                    mutation_id: None,
                },
                ShadowRelatedEvidence {
                    uid: "ADR-LOCAL-UNIT".into(),
                    title: "[unit ms: 5000ms vs 45000ms] LOCAL_ONLY_ADR_UNIT_SECRET".into(),
                    cosine: 0.0,
                    kind: Some("adr_unit_conflict".into()),
                    mutation_id: None,
                },
            ])
            .expect("serialize shadow evidence");
            request_hitl_mutation_for_namespace_v5(
                &conn,
                "HITL-SHAD-REL-1",
                ns,
                &share_target.uid,
                share_target.rev_seq,
                HitlAction::PromoteTeachRule,
                "shadow_buffer_corroboration",
                "corroborated (constitutional_conflict=AX-PUBLIC-1)",
                "2026-11-02T00:01:00Z",
                None,
                Some(&rel_json),
            )
            .expect("seed mutation");
        }

        let store = AdminReadStore::open(&db_path, None, None).expect("open store");
        let mut items = store
            .list_pending_hitl_for_namespace(Some(ns), 10)
            .expect("list pending");
        redact_local_only_pending_hitl_items(&store, &mut items);
        let scrubbed_raw = items[0]
            .related_candidates_json
            .as_deref()
            .expect("public constitutional evidence must survive redaction");
        assert!(!scrubbed_raw.contains("LOCAL_ONLY_CONSTITUTIONAL_SECRET"));
        assert!(!scrubbed_raw.contains("AX-LOCAL-SECRET"));
        assert!(!scrubbed_raw.contains("LOCAL_ONLY_SHADOW_VARIANT_TEXT"));
        assert!(!scrubbed_raw.contains("SHADOW-VARIANT:"));
        assert!(!scrubbed_raw.contains("SECRET_REJECTION_NOTE"));
        assert!(!scrubbed_raw.contains("SECRET_DEPRECATION_NOTE"));
        assert!(!scrubbed_raw.contains("PUBLIC_UID_RELATED_PENDING_LEAK"));
        assert!(!scrubbed_raw.contains("LOCAL_ONLY_PENDING_SIBLING"));
        assert!(!scrubbed_raw.contains("PROV-SHADOW-SIBLOCAL"));
        assert!(!scrubbed_raw.contains("ADR-LOCAL-UNIT"));
        assert!(!scrubbed_raw.contains("LOCAL_ONLY_ADR_UNIT_SECRET"));
        let parsed: Vec<ShadowRelatedEvidence> =
            serde_json::from_str(scrubbed_raw).expect("valid scrubbed shadow evidence");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].uid, "AX-PUBLIC-1");
        assert_eq!(parsed[0].kind.as_deref(), Some("constitutional"));
        assert_eq!(parsed[1].uid, "ADR-PUB-UNIT");
        assert_eq!(parsed[1].kind.as_deref(), Some("adr_unit_conflict"));

        let _ = fs::remove_dir_all(&dir);
    }
}
