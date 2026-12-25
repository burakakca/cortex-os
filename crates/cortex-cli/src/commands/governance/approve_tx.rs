//! Single `BEGIN IMMEDIATE` transactional execution for `cortex approve` (`#41`).

#![forbid(unsafe_code)]

use super::sig_verify::{partition_hitl_approval_rows, OwnedDecisionScopeTarget};
use crate::exit_codes::CanonicalExitCode;
use crate::serve::monotonic_iso8601_after;
use cortex_core::db::nodes::{
    approve_hitl_mutation, get_hitl_mutation_row, get_node_by_namespace_and_uid,
    PendingHitlMutationRow,
};
use cortex_core::db::{
    count_hitl_approvals_for_mutation, list_hitl_approvals_for_mutation, promote_teach_rule_in_tx,
    record_hitl_approval, validate_supersedes_target_for_node_type_in_namespace,
    PromoteTeachRuleOutcome, PromoteTeachRuleRequest,
};
use cortex_core::{GovernanceVerdict, MaintainersRegistry, NodeRecord, Sensitivity};
use rusqlite::{params, Connection, TransactionBehavior};
use std::process::ExitCode;

pub(super) enum ApproveTxOutcome {
    QuorumPending {
        approvals: usize,
        required_quorum: usize,
        missing_roles: Vec<String>,
    },
    Applied {
        approvals: usize,
        required_quorum: usize,
        node: Box<NodeRecord>,
        promotion_outcome: Option<Box<PromoteTeachRuleOutcome>>,
        apply_ts: String,
        idempotent_replay: bool,
    },
}

pub(super) struct ApproveTxParams<'a> {
    pub mutation_id: &'a str,
    pub expected_action: &'a str,
    pub expected_target_namespace: &'a str,
    pub expected_target_uid: &'a str,
    pub expected_target_rev_seq: i64,
    pub expected_mutation_supersedes: Option<&'a str>,
    pub expected_review_binding_hash: Option<&'a str>,
    pub effective_reviewer: &'a str,
    pub approval_channel: &'a str,
    pub sig_to_store: Option<&'a str>,
    pub supersedes_override: Option<&'a str>,
    pub target_sens: Sensitivity,
    pub quorum_floor: usize,
    pub trust_utc: &'a str,
    pub reason: &'a str,
    pub registry_opt: Option<&'a MaintainersRegistry>,
}

fn norm_opt_str(opt: Option<&str>) -> Option<&str> {
    opt.map(str::trim).filter(|s| !s.is_empty())
}

fn hash_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

/// Bind every mutation, target-node, and optional superseded-node field shown to a reviewer before
/// `/dev/tty` confirmation so approval commit rejects any modification that occurred while the
/// human was reviewing. Deliberately excludes `hitl_approvals` counts so concurrent quorum
/// reviewers can approve the same pending mutation without false conflicts.
pub(crate) fn compute_review_binding_hash(
    row: &PendingHitlMutationRow,
    node: &NodeRecord,
    superseded_node: Option<&NodeRecord>,
) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"cortex-approve-review-binding-v2\0");
    hash_len_prefixed(&mut h, row.mutation_id.as_bytes());
    hash_len_prefixed(&mut h, row.target_namespace.as_bytes());
    hash_len_prefixed(&mut h, row.target_uid.as_bytes());
    h.update(&row.target_rev_seq.to_le_bytes());
    hash_len_prefixed(&mut h, row.requested_action.as_bytes());
    hash_len_prefixed(&mut h, row.actor.as_bytes());
    hash_len_prefixed(&mut h, row.reason.as_bytes());
    hash_len_prefixed(&mut h, norm_opt_str(row.supersedes_uid.as_deref()).unwrap_or("").as_bytes());
    hash_len_prefixed(
        &mut h,
        norm_opt_str(row.related_candidates_json.as_deref()).unwrap_or("").as_bytes(),
    );
    hash_len_prefixed(&mut h, node.node_type.as_str().as_bytes());
    hash_len_prefixed(&mut h, node.title.as_bytes());
    hash_len_prefixed(&mut h, node.body.as_bytes());
    hash_len_prefixed(&mut h, node.epistemic_status.as_str().as_bytes());
    hash_len_prefixed(&mut h, node.stage_status.as_str().as_bytes());
    hash_len_prefixed(&mut h, node.reversibility.as_str().as_bytes());
    hash_len_prefixed(&mut h, node.sensitivity.as_str().as_bytes());
    h.update(&node.rev_seq.to_le_bytes());
    match superseded_node {
        Some(sup) => {
            h.update(&[1u8]);
            hash_len_prefixed(&mut h, sup.uid.as_bytes());
            h.update(&sup.rev_seq.to_le_bytes());
            hash_len_prefixed(&mut h, sup.title.as_bytes());
            hash_len_prefixed(&mut h, sup.body.as_bytes());
            hash_len_prefixed(&mut h, sup.epistemic_status.as_str().as_bytes());
            hash_len_prefixed(&mut h, sup.stage_status.as_str().as_bytes());
        }
        None => {
            h.update(&[0u8]);
        }
    }
    h.finalize().to_hex().to_string()
}

fn map_promote_tx_err(err: rusqlite::Error) -> (ExitCode, String) {
    let msg = err.to_string();
    if msg.contains("CONSTITUTIONAL_SUPERSEDES_FORBIDDEN")
        || msg.contains("DECISION_SUPERSEDES_FORBIDDEN")
        || msg.contains("NAMESPACE_BOLA_DENIED")
        || msg.contains("APPROVAL_ATTESTATION_REQUIRED")
    {
        (ExitCode::from(CanonicalExitCode::PolicyTamperDetected), msg)
    } else {
        (ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage), msg)
    }
}

pub(super) fn execute_approve_tx(
    conn: &mut Connection,
    p: &ApproveTxParams<'_>,
) -> Result<ApproveTxOutcome, (ExitCode, String)> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| {
            (
                ExitCode::from(CanonicalExitCode::SandboxUnavailable),
                format!("failed starting BEGIN IMMEDIATE transaction: {e}"),
            )
        })?;
    let usage = |m: String| (ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage), m);
    let tamper = |m: String| (ExitCode::from(CanonicalExitCode::PolicyTamperDetected), m);

    let supersedes_override = p
        .supersedes_override
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let row = get_hitl_mutation_row(&tx, p.mutation_id)
        .map_err(|e| usage(e.to_string()))?
        .ok_or_else(|| usage(format!("unknown mutation_id '{}'", p.mutation_id)))?;
    if supersedes_override.is_some() && row.requested_action != "PROMOTE_TEACH_RULE" {
        return Err(usage(format!(
            "`--supersede` is only supported for PROMOTE_TEACH_RULE mutations (got '{}')",
            row.requested_action
        )));
    }
    // Check immutable target identity first (never mutated by legitimate reject/approve/replay),
    // before dereferencing `row.target_uid`, so repointing to a missing node still fails closed.
    let identity_changed = row.target_namespace != p.expected_target_namespace
        || row.target_uid != p.expected_target_uid
        || row.target_rev_seq != p.expected_target_rev_seq
        || row.requested_action != p.expected_action;
    if identity_changed {
        return Err(tamper(format!(
            "MUTATION_CHANGED_SINCE_REVIEW: mutation '{}' target identity changed between review and commit",
            p.mutation_id
        )));
    }
    let existing = get_node_by_namespace_and_uid(&tx, &row.target_namespace, &row.target_uid)
        .map_err(|e| usage(e.to_string()))?
        .ok_or_else(|| usage(format!("target node '{}' not found", row.target_uid)))?;

    let scope_target = OwnedDecisionScopeTarget::from_node(&existing);

    // Idempotent crash-after-commit retry handling (`ADR-0004` distributed-sre):
    // if this mutation was ALREADY transitioned to `APPROVED` and this exact verified reviewer
    // already recorded a matching approval on it, return `Applied` idempotently instead of failing.
    if row.status == "APPROVED" && row.requested_action == p.expected_action {
        let rows = list_hitl_approvals_for_mutation(&tx, p.mutation_id)
            .map_err(|e| usage(format!("failed listing approvals: {e}")))?;
        let reviewer_recorded = rows
            .iter()
            .any(|a| a.reviewer_id == p.effective_reviewer && a.channel == p.approval_channel);
        if reviewer_recorded {
            let (approvals, required_quorum) = if let Some(reg) = p.registry_opt {
                let (approvers, vetoers) = partition_hitl_approval_rows(&rows);
                match reg.evaluate_decision_signatures(
                    &scope_target.as_target(),
                    p.quorum_floor,
                    p.trust_utc,
                    &approvers,
                    &vetoers,
                ) {
                    GovernanceVerdict::Approved {
                        effective_policy,
                        verified_approvers,
                    } => (verified_approvers.len(), effective_policy.effective_min_quorum),
                    GovernanceVerdict::Vetoed { reason, .. } => {
                        return Err(tamper(format!("VETOED: {reason}")));
                    }
                    GovernanceVerdict::Denied { reason, .. } => {
                        return Err(tamper(reason));
                    }
                }
            } else {
                let cnt = count_hitl_approvals_for_mutation(&tx, p.mutation_id)
                    .map_err(|e| usage(format!("failed counting approvals: {e}")))?;
                (cnt, p.quorum_floor)
            };
            let apply_ts = row
                .resolved_at
                .unwrap_or_else(|| existing.updated_at.clone());
            if row.requested_action == "PROMOTE_TEACH_RULE" {
                let po = promote_teach_rule_in_tx(
                    &tx,
                    &PromoteTeachRuleRequest {
                        namespace: &row.target_namespace,
                        mutation_id: p.mutation_id,
                        supersedes_override,
                        target_sensitivity: Some(p.target_sens),
                        reason: p.reason,
                        now_iso: &apply_ts,
                        attestation: None,
                        allow_pre_approved: true,
                    },
                )
                .map_err(map_promote_tx_err)?;
                return Ok(ApproveTxOutcome::Applied {
                    approvals,
                    required_quorum,
                    node: Box::new(po.promoted_node.clone()),
                    apply_ts: po.apply_ts.clone(),
                    promotion_outcome: Some(Box::new(po)),
                    idempotent_replay: true,
                });
            }
            return Ok(ApproveTxOutcome::Applied {
                approvals,
                required_quorum,
                node: Box::new(existing),
                promotion_outcome: None,
                apply_ts,
                idempotent_replay: true,
            });
        }
    }

    if row.status != "PENDING" {
        return Err(usage(format!(
            "mutation '{}' is not PENDING (status={})",
            p.mutation_id, row.status
        )));
    }

    // Verify that every reviewed field of the still-PENDING mutation, target node, and effective
    // superseded node matches what was shown on `/dev/tty` before PIN confirmation.
    let effective_sup_opt = if row.requested_action == "PROMOTE_TEACH_RULE" {
        supersedes_override.or_else(|| norm_opt_str(row.supersedes_uid.as_deref()))
    } else {
        None
    };
    let supersedes_changed =
        norm_opt_str(row.supersedes_uid.as_deref()) != norm_opt_str(p.expected_mutation_supersedes);
    let binding_changed = if let Some(expected) = p.expected_review_binding_hash {
        let sup_node = match effective_sup_opt {
            Some(sup_uid) => get_node_by_namespace_and_uid(&tx, &row.target_namespace, sup_uid)
                .map_err(|e| usage(e.to_string()))?,
            None => None,
        };
        compute_review_binding_hash(&row, &existing, sup_node.as_ref()) != expected
    } else {
        false
    };
    if supersedes_changed || binding_changed {
        return Err(tamper(format!(
            "MUTATION_CHANGED_SINCE_REVIEW: mutation '{}' or its target node changed between review and commit",
            p.mutation_id
        )));
    }

    if row.target_rev_seq != existing.rev_seq || row.requested_action != p.expected_action {
        return Err(usage(format!(
            "stale or concurrently modified mutation '{}' (target_rev_seq={}, node rev_seq={})",
            p.mutation_id, row.target_rev_seq, existing.rev_seq
        )));
    }

    // Fail closed immediately on invalid/CONSTITUTIONAL/cross-namespace supersedes target
    // BEFORE inserting any `hitl_approvals` row (`ADR-0009` §3).
    if row.requested_action == "PROMOTE_TEACH_RULE" {
        let effective_sup = supersedes_override.or_else(|| {
            row.supersedes_uid
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });
        if let Some(sup_uid) = effective_sup {
            validate_supersedes_target_for_node_type_in_namespace(
                &tx,
                &row.target_namespace,
                &row.target_uid,
                existing.node_type,
                sup_uid,
            )
            .map_err(map_promote_tx_err)?;
        }
    }

    // Fail closed immediately on any pre-existing authorized veto or scope-ineligible signer
    // when `_genesis/maintainers.toml` governs the workspace (`ADR-0004`).
    if let Some(reg) = p.registry_opt {
        if reg.active_count(p.trust_utc) == 0 {
            return Err(tamper(
                "POLICY_TAMPER_DETECTED: no active maintainers in `_genesis/maintainers.toml`"
                    .to_string(),
            ));
        }
        let pre_rows = list_hitl_approvals_for_mutation(&tx, p.mutation_id)
            .map_err(|e| usage(format!("failed listing approvals: {e}")))?;
        let (pre_approvers, pre_vetoers) = partition_hitl_approval_rows(&pre_rows);
        let pre_verdict = reg.evaluate_decision_signatures(
            &scope_target.as_target(),
            p.quorum_floor,
            p.trust_utc,
            &pre_approvers,
            &pre_vetoers,
        );
        if let GovernanceVerdict::Vetoed { reason, .. } = pre_verdict {
            return Err(tamper(format!("VETOED: {reason}")));
        }
        if !pre_verdict
            .effective_policy()
            .eligible_maintainer_ids
            .contains(p.effective_reviewer)
        {
            return Err(tamper(format!(
                "UNAUTHORIZED_REVIEWER: maintainer `{}` is not active or does not cover target scope",
                p.effective_reviewer
            )));
        }
    }

    // `M5`: When `_genesis/maintainers.toml` is absent and `policy.lock.json` requires
    // `quorum >= 2`, fail closed immediately with EXIT 78 BEFORE inserting any `hitl_approvals` row!
    if p.registry_opt.is_none() && p.quorum_floor > 1 {
        return Err(tamper(format!(
            "POLICY_TAMPER_DETECTED: policy.lock.json requires quorum {} >= 2, but `_genesis/maintainers.toml` is absent; refusing to record unanchored HITL approval",
            p.quorum_floor
        )));
    }

    let apply_ts = monotonic_iso8601_after(&existing.valid_from);

    let inserted = record_hitl_approval(
        &tx,
        p.mutation_id,
        p.effective_reviewer,
        p.approval_channel,
        p.sig_to_store,
        &apply_ts,
    )
    .map_err(|e| usage(format!("failed recording approval: {e}")))?;
    if !inserted {
        return Err(usage(format!(
            "duplicate reviewer approval rejected (`{}` already approved `{}`)",
            p.effective_reviewer, p.mutation_id
        )));
    }

    // Whenever `_genesis/maintainers.toml` is configured, evaluate verified cryptographic
    // approvals AND vetoes via `MaintainersRegistry::evaluate_decision_signatures` (`ADR-0004`).
    let (approvals, required_quorum) = if let Some(reg) = p.registry_opt {
        let rows = list_hitl_approvals_for_mutation(&tx, p.mutation_id)
            .map_err(|e| usage(format!("failed listing approvals: {e}")))?;
        let (verified_approvers, verified_vetoers) = partition_hitl_approval_rows(&rows);
        match reg.evaluate_decision_signatures(
            &scope_target.as_target(),
            p.quorum_floor,
            p.trust_utc,
            &verified_approvers,
            &verified_vetoers,
        ) {
            GovernanceVerdict::Approved {
                effective_policy,
                verified_approvers,
            } => (verified_approvers.len(), effective_policy.effective_min_quorum),
            GovernanceVerdict::Vetoed { reason, .. } => {
                return Err(tamper(format!("VETOED: {reason}")));
            }
            GovernanceVerdict::Denied {
                effective_policy,
                verified_approvers,
                missing_roles,
                reason,
            } => {
                if effective_policy.unsatisfiable_reason.is_some() {
                    return Err(tamper(reason));
                }
                tx.commit().map_err(|e| usage(format!("commit failed: {e}")))?;
                return Ok(ApproveTxOutcome::QuorumPending {
                    approvals: verified_approvers.len(),
                    required_quorum: effective_policy.effective_min_quorum,
                    missing_roles: missing_roles.into_iter().collect(),
                });
            }
        }
    } else if p.quorum_floor > 1 {
        return Err(tamper(format!(
            "POLICY_TAMPER_DETECTED: policy.lock.json requires quorum {} >= 2, but `_genesis/maintainers.toml` is absent",
            p.quorum_floor
        )));
    } else {
        let cnt = count_hitl_approvals_for_mutation(&tx, p.mutation_id)
            .map_err(|e| usage(format!("failed counting approvals: {e}")))?;
        if cnt < p.quorum_floor {
            tx.commit().map_err(|e| usage(format!("commit failed: {e}")))?;
            return Ok(ApproveTxOutcome::QuorumPending {
                approvals: cnt,
                required_quorum: p.quorum_floor,
                missing_roles: Vec::new(),
            });
        }
        (cnt, p.quorum_floor)
    };

    if row.requested_action == "PROMOTE_TEACH_RULE" {
        let po = promote_teach_rule_in_tx(
            &tx,
            &PromoteTeachRuleRequest {
                namespace: &row.target_namespace,
                mutation_id: p.mutation_id,
                supersedes_override,
                target_sensitivity: Some(p.target_sens),
                reason: p.reason,
                now_iso: &apply_ts,
                attestation: None,
                allow_pre_approved: false,
            },
        )
        .map_err(map_promote_tx_err)?;
        let final_ts = po.apply_ts.clone();
        let updated = po.promoted_node.clone();
        tx.commit().map_err(|e| usage(format!("commit failed: {e}")))?;
        return Ok(ApproveTxOutcome::Applied {
            approvals,
            required_quorum,
            node: Box::new(updated),
            promotion_outcome: Some(Box::new(po)),
            apply_ts: final_ts,
            idempotent_replay: false,
        });
    }

    let approved_rows = approve_hitl_mutation(&tx, p.mutation_id, &apply_ts)
        .map_err(|e| usage(format!("approve_hitl_mutation failed: {e}")))?;
    if approved_rows != 1 {
        return Err(usage(format!(
            "concurrent HITL state transition rejected (approve_hitl_mutation affected {approved_rows} rows)"
        )));
    }

    let node_rows = match row.requested_action.as_str() {
        "DEPRECATE" => tx
            .execute(
                "UPDATE nodes
                 SET stage_status = 'DEPRECATED',
                     valid_from = ?3,
                     change_reason = ?4,
                     updated_at = ?3
                 WHERE namespace = ?1 AND uid = ?2 AND rev_seq = ?5",
                params![row.target_namespace, row.target_uid, apply_ts, p.reason, existing.rev_seq],
            )
            .map_err(|e| usage(format!("DEPRECATE update failed: {e}")))?,
        "ARCHIVE" => tx
            .execute(
                "UPDATE nodes
                 SET stage_status = 'ARCHIVED',
                     valid_from = ?3,
                     change_reason = ?4,
                     updated_at = ?3
                 WHERE namespace = ?1 AND uid = ?2 AND rev_seq = ?5",
                params![row.target_namespace, row.target_uid, apply_ts, p.reason, existing.rev_seq],
            )
            .map_err(|e| usage(format!("ARCHIVE update failed: {e}")))?,
        other => return Err(usage(format!("unsupported HITL action '{other}'"))),
    };
    if node_rows != 1 {
        return Err(usage(format!(
            "target node '{}' update affected {node_rows} rows (expected 1); transaction rolled back",
            row.target_uid
        )));
    }
    cortex_core::db::conflicts_ops::soft_deprecate_incident_epistemic_links_for_node_in_tx(
        &tx,
        &row.target_namespace,
        &row.target_uid,
        &apply_ts,
        p.reason,
    )
    .map_err(|e| usage(format!("soft-deprecating incident links failed: {e}")))?;

    let updated = get_node_by_namespace_and_uid(&tx, &row.target_namespace, &row.target_uid)
        .map_err(|e| usage(e.to_string()))?
        .ok_or_else(|| usage("updated node missing after commit prep".to_string()))?;
    tx.commit().map_err(|e| usage(format!("commit failed: {e}")))?;
    Ok(ApproveTxOutcome::Applied {
        approvals,
        required_quorum,
        node: Box::new(updated),
        promotion_outcome: None,
        apply_ts,
        idempotent_replay: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::governance::sig_verify::{
        MAINTAINER_SSHSIG_CHANNEL, MAINTAINER_VETO_SSHSIG_CHANNEL,
    };
    use cortex_core::db::nodes::{insert_node_attested, request_hitl_mutation};
    use cortex_core::db::SqlitePool;
    use cortex_core::{
        ApprovalAttestation, EpistemicStatus, HitlAction, NewNode, NodeType, Reversibility,
        StageStatus,
    };

    const FAKE_ED25519_A: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    const FAKE_ED25519_B: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCDEF";
    const FAKE_ED25519_C: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";

    fn sample_registry() -> MaintainersRegistry {
        MaintainersRegistry::from_toml_str(&format!(
            "version = \"1\"\n\
             quorum_two_way_door = 1\n\
             quorum_one_way_door = 2\n\n\
             [[maintainers]]\nid = \"alice-sec\"\nname = \"Alice\"\nrole = \"security\"\npubkey = \"{FAKE_ED25519_A}\"\nscopes = [\"crates/auth/**\"]\n\n\
             [[maintainers]]\nid = \"bob-arch\"\nname = \"Bob\"\nrole = \"architect\"\npubkey = \"{FAKE_ED25519_B}\"\n\n\
             [[maintainers]]\nid = \"carol-ui\"\nname = \"Carol\"\nrole = \"frontend\"\npubkey = \"{FAKE_ED25519_C}\"\nscopes = [\"crates/ui/**\"]\n\n\
             [[approval_policies]]\nname = \"auth-boundary\"\npath_globs = [\"crates/auth/**\"]\nrisk_tags = [\"security\", \"one_way_door\"]\nmin_quorum = 2\nrequired_roles = [\"security\"]\nveto_roles = [\"security\", \"architect\"]\n"
        ))
        .expect("parse registry")
    }

    fn seed_provisional_auth_mutation(conn: &Connection, mut_id: &str, uid: &str) {
        let node = insert_node_attested(
            conn,
            &NewNode {
                uid: uid.to_string(),
                namespace: "proj:test".to_string(),
                node_type: NodeType::Rule,
                title: "Auth JWT Rule".to_string(),
                body: "path_globs: [crates/auth/**]\nrisk_tags: [security]\nEnforce short-lived JWTs.".to_string(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::Provisional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: None,
                valid_from: "2026-11-20T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(90),
                created_at: "2026-11-20T00:00:00Z".to_string(),
            },
            &ApprovalAttestation::Provisional,
        )
        .expect("insert node");
        request_hitl_mutation(
            conn,
            mut_id,
            &node.uid,
            node.rev_seq,
            HitlAction::PromoteTeachRule,
            "agent",
            "promote auth rule",
            "2026-11-20T00:01:00Z",
        )
        .expect("request hitl");
    }

    #[test]
    fn approve_tx_enforces_rbac_roles_veto_precedence_and_idempotent_retry() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let mut conn = pool.acquire().expect("conn");
        let reg = sample_registry();
        let trust_utc = "2026-11-26T12:00:00Z";

        seed_provisional_auth_mutation(&conn, "MUT-AUTH-1", "RULE-AUTH-1");

        // 1. Out-of-scope maintainer `carol-ui` is refused fail-closed (`PolicyTamperDetected`).
        let (code, msg) = execute_approve_tx(
            &mut conn,
            &ApproveTxParams {
                mutation_id: "MUT-AUTH-1",
                expected_action: "PROMOTE_TEACH_RULE",
                expected_target_namespace: "proj:test",
                expected_target_uid: "RULE-AUTH-1",
                expected_target_rev_seq: 1,
                expected_mutation_supersedes: None,
                expected_review_binding_hash: None,
                effective_reviewer: "carol-ui",
                approval_channel: MAINTAINER_SSHSIG_CHANNEL,
                sig_to_store: Some("sig-carol"),
                supersedes_override: None,
                target_sens: Sensitivity::LocalOnly,
                quorum_floor: 1,
                trust_utc,
                reason: "carol attempt",
                registry_opt: Some(&reg),
            },
        )
        .err()
        .expect("out of scope must fail");
        assert_eq!(code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        assert!(msg.contains("UNAUTHORIZED_REVIEWER"), "{msg}");

        // 2. Global `bob-arch` approves -> `QuorumPending` with `missing_roles = ["security"]`.
        let out1 = execute_approve_tx(
            &mut conn,
            &ApproveTxParams {
                mutation_id: "MUT-AUTH-1",
                expected_action: "PROMOTE_TEACH_RULE",
                expected_target_namespace: "proj:test",
                expected_target_uid: "RULE-AUTH-1",
                expected_target_rev_seq: 1,
                expected_mutation_supersedes: None,
                expected_review_binding_hash: None,
                effective_reviewer: "bob-arch",
                approval_channel: MAINTAINER_SSHSIG_CHANNEL,
                sig_to_store: Some("sig-bob"),
                supersedes_override: None,
                target_sens: Sensitivity::LocalOnly,
                quorum_floor: 1,
                trust_utc,
                reason: "bob LGTM",
                registry_opt: Some(&reg),
            },
        )
        .expect("bob pending");
        match out1 {
            ApproveTxOutcome::QuorumPending {
                approvals,
                required_quorum,
                missing_roles,
            } => {
                assert_eq!(approvals, 1);
                assert_eq!(required_quorum, 2);
                assert_eq!(missing_roles, vec!["security".to_string()]);
            }
            ApproveTxOutcome::Applied { .. } => panic!("must stay pending without security role"),
        }

        // 3. In-scope `alice-sec` (role=security) approves -> `Applied`!
        let out2 = execute_approve_tx(
            &mut conn,
            &ApproveTxParams {
                mutation_id: "MUT-AUTH-1",
                expected_action: "PROMOTE_TEACH_RULE",
                expected_target_namespace: "proj:test",
                expected_target_uid: "RULE-AUTH-1",
                expected_target_rev_seq: 1,
                expected_mutation_supersedes: None,
                expected_review_binding_hash: None,
                effective_reviewer: "alice-sec",
                approval_channel: MAINTAINER_SSHSIG_CHANNEL,
                sig_to_store: Some("sig-alice"),
                supersedes_override: None,
                target_sens: Sensitivity::Shareable,
                quorum_floor: 1,
                trust_utc,
                reason: "alice LGTM",
                registry_opt: Some(&reg),
            },
        )
        .expect("alice applies");
        match out2 {
            ApproveTxOutcome::Applied {
                approvals,
                required_quorum,
                node,
                idempotent_replay,
                ..
            } => {
                assert_eq!(approvals, 2);
                assert_eq!(required_quorum, 2);
                assert_eq!(node.epistemic_status, EpistemicStatus::HumanVerified);
                assert!(!idempotent_replay);
            }
            ApproveTxOutcome::QuorumPending { .. } => panic!("must apply"),
        }

        // 4. Crash-after-commit retry by `alice-sec` succeeds idempotently!
        let out_retry = execute_approve_tx(
            &mut conn,
            &ApproveTxParams {
                mutation_id: "MUT-AUTH-1",
                expected_action: "PROMOTE_TEACH_RULE",
                expected_target_namespace: "proj:test",
                expected_target_uid: "RULE-AUTH-1",
                expected_target_rev_seq: 1,
                expected_mutation_supersedes: None,
                expected_review_binding_hash: None,
                effective_reviewer: "alice-sec",
                approval_channel: MAINTAINER_SSHSIG_CHANNEL,
                sig_to_store: Some("sig-alice"),
                supersedes_override: None,
                target_sens: Sensitivity::Shareable,
                quorum_floor: 1,
                trust_utc,
                reason: "alice retry",
                registry_opt: Some(&reg),
            },
        )
        .expect("idempotent retry");
        match out_retry {
            ApproveTxOutcome::Applied {
                idempotent_replay, ..
            } => assert!(idempotent_replay),
            ApproveTxOutcome::QuorumPending { .. } => panic!("retry must return Applied"),
        }

        // 5. Vetoed mutation: even with `bob-arch` + `alice-sec`, a verified veto blocks promotion!
        seed_provisional_auth_mutation(&conn, "MUT-VETO-1", "RULE-VETO-1");
        record_hitl_approval(
            &conn,
            "MUT-VETO-1",
            "alice-sec",
            MAINTAINER_VETO_SSHSIG_CHANNEL,
            Some("veto-sig"),
            "2026-11-26T11:00:00Z",
        )
        .expect("seed veto");
        let (vcode, vmsg) = execute_approve_tx(
            &mut conn,
            &ApproveTxParams {
                mutation_id: "MUT-VETO-1",
                expected_action: "PROMOTE_TEACH_RULE",
                expected_target_namespace: "proj:test",
                expected_target_uid: "RULE-VETO-1",
                expected_target_rev_seq: 1,
                expected_mutation_supersedes: None,
                expected_review_binding_hash: None,
                effective_reviewer: "bob-arch",
                approval_channel: MAINTAINER_SSHSIG_CHANNEL,
                sig_to_store: Some("sig-bob"),
                supersedes_override: None,
                target_sens: Sensitivity::LocalOnly,
                quorum_floor: 1,
                trust_utc,
                reason: "bob attempt after veto",
                registry_opt: Some(&reg),
            },
        )
        .err()
        .expect("vetoed mutation must refuse promotion");
        assert_eq!(vcode, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        assert!(vmsg.contains("VETOED"), "{vmsg}");
    }

    #[test]
    fn m5_absent_maintainers_with_quorum_ge_2_fails_closed_before_inserting_approval_row() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let mut conn = pool.acquire().expect("conn");
        seed_provisional_auth_mutation(&conn, "MUT-M5-1", "RULE-M5-1");

        let (code, msg) = execute_approve_tx(
            &mut conn,
            &ApproveTxParams {
                mutation_id: "MUT-M5-1",
                expected_action: "PROMOTE_TEACH_RULE",
                expected_target_namespace: "proj:test",
                expected_target_uid: "RULE-M5-1",
                expected_target_rev_seq: 1,
                expected_mutation_supersedes: None,
                expected_review_binding_hash: None,
                effective_reviewer: "local_human_tty",
                approval_channel: "tty_pin_verified",
                sig_to_store: None,
                supersedes_override: None,
                target_sens: Sensitivity::LocalOnly,
                quorum_floor: 2,
                trust_utc: "2026-11-26T12:00:00Z",
                reason: "solo attempt under quorum=2",
                registry_opt: None,
            },
        )
        .err()
        .expect("must fail closed EXIT 78 when maintainers.toml absent and quorum >= 2");
        assert_eq!(code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        assert!(msg.contains("POLICY_TAMPER_DETECTED"), "{msg}");

        let rows = list_hitl_approvals_for_mutation(&conn, "MUT-M5-1").expect("list approvals");
        assert!(
            rows.is_empty(),
            "M5: zero hitl_approvals rows may be inserted on fail-closed quorum>=2 refusal, got: {rows:?}"
        );
    }

    #[test]
    fn approve_tx_supersedes_override_promotes_deprecates_edges_and_protects_constitutional() {
        use cortex_core::db::list_active_edges;
        use cortex_core::EdgeRelation;

        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let mut conn = pool.acquire().expect("conn");
        let att = ApprovalAttestation::TtyPin {
            reviewer_id: "lead".to_string(),
            pin_nonce_hash: "ab".repeat(32),
        };
        let const_att = ApprovalAttestation::ConstitutionGenesis {
            constitution_blake3: "cd".repeat(32),
        };

        // Seed verified rule (with newer valid_from than provisional node to verify monotonic ts)
        // plus an immune CONSTITUTIONAL axiom.
        insert_node_attested(
            &conn,
            &NewNode {
                uid: "RULE-OLD-AUTH".to_string(),
                namespace: "proj:test".to_string(),
                node_type: NodeType::Rule,
                title: "Legacy JWT rule".to_string(),
                body: "Allow 24h JWTs.".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                valid_from: "2026-11-25T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(90),
                created_at: "2026-11-25T00:00:00Z".to_string(),
            },
            &att,
        )
        .expect("insert verified old rule");
        insert_node_attested(
            &conn,
            &NewNode {
                uid: "AX-IMMUNE".to_string(),
                namespace: "proj:test".to_string(),
                node_type: NodeType::Axiom,
                title: "Constitutional Axiom".to_string(),
                body: "Never drop invariants.".to_string(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::Constitutional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Public),
                model_id: None,
                valid_from: "2026-11-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: None,
                created_at: "2026-11-01T00:00:00Z".to_string(),
            },
            &const_att,
        )
        .expect("insert constitutional axiom");
        seed_provisional_auth_mutation(&conn, "MUT-SUP-1", "RULE-NEW-AUTH");

        // 1. Attempting `--supersede AX-IMMUNE` fails closed (PolicyTamperDetected) with 0 approval rows!
        let (ccode, cmsg) = execute_approve_tx(
            &mut conn,
            &ApproveTxParams {
                mutation_id: "MUT-SUP-1",
                expected_action: "PROMOTE_TEACH_RULE",
                expected_target_namespace: "proj:test",
                expected_target_uid: "RULE-NEW-AUTH",
                expected_target_rev_seq: 1,
                expected_mutation_supersedes: None,
                expected_review_binding_hash: None,
                effective_reviewer: "local_human_tty",
                approval_channel: "tty_pin_verified",
                sig_to_store: None,
                supersedes_override: Some("AX-IMMUNE"),
                target_sens: Sensitivity::Shareable,
                quorum_floor: 1,
                trust_utc: "2026-11-26T12:00:00Z",
                reason: "bad supersede",
                registry_opt: None,
            },
        )
        .err()
        .expect("CONSTITUTIONAL supersede must fail closed");
        assert_eq!(ccode, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        assert!(cmsg.contains("CONSTITUTIONAL_SUPERSEDES_FORBIDDEN"), "{cmsg}");
        assert!(
            list_hitl_approvals_for_mutation(&conn, "MUT-SUP-1")
                .unwrap()
                .is_empty()
        );

        // 2. Valid `--supersede RULE-OLD-AUTH` atomically promotes, deprecates old, inserts edge,
        //    and computes monotonic apply_ts > MAX(new.valid_from, old.valid_from).
        let applied = execute_approve_tx(
            &mut conn,
            &ApproveTxParams {
                mutation_id: "MUT-SUP-1",
                expected_action: "PROMOTE_TEACH_RULE",
                expected_target_namespace: "proj:test",
                expected_target_uid: "RULE-NEW-AUTH",
                expected_target_rev_seq: 1,
                expected_mutation_supersedes: None,
                expected_review_binding_hash: None,
                effective_reviewer: "local_human_tty",
                approval_channel: "tty_pin_verified",
                sig_to_store: None,
                supersedes_override: Some("RULE-OLD-AUTH"),
                target_sens: Sensitivity::Shareable,
                quorum_floor: 1,
                trust_utc: "2026-11-26T12:00:00Z",
                reason: "human approved supersession",
                registry_opt: None,
            },
        )
        .expect("valid supersede approve must succeed");
        match applied {
            ApproveTxOutcome::Applied {
                node,
                promotion_outcome,
                apply_ts,
                idempotent_replay,
                ..
            } => {
                assert!(!idempotent_replay);
                assert!(apply_ts.as_str() > "2026-11-25T00:00:00Z", "{apply_ts}");
                assert_eq!(node.epistemic_status, EpistemicStatus::HumanVerified);
                let po = promotion_outcome.expect("promotion_outcome present");
                let old = po.superseded_node.expect("superseded_node present");
                assert_eq!(old.uid, "RULE-OLD-AUTH");
                assert_eq!(old.stage_status, StageStatus::Deprecated);
                let edge = po.supersedes_edge.expect("supersedes_edge present");
                assert_eq!(edge.src_uid, "RULE-NEW-AUTH");
                assert_eq!(edge.dst_uid, "RULE-OLD-AUTH");
                assert_eq!(edge.relation, EdgeRelation::Supersedes);
            }
            ApproveTxOutcome::QuorumPending { .. } => panic!("expected Applied"),
        }

        let edges = list_active_edges(&conn).expect("list edges");
        assert!(edges.iter().any(|e| {
            e.src_uid == "RULE-NEW-AUTH"
                && e.dst_uid == "RULE-OLD-AUTH"
                && e.relation == EdgeRelation::Supersedes
        }));

        // 3. Replaying with a different `--supersede` fails closed (`SUPERSEDES_IMMUTABLE_ON_REPLAY`).
        let (_, rmsg) = execute_approve_tx(
            &mut conn,
            &ApproveTxParams {
                mutation_id: "MUT-SUP-1",
                expected_action: "PROMOTE_TEACH_RULE",
                expected_target_namespace: "proj:test",
                expected_target_uid: "RULE-NEW-AUTH",
                expected_target_rev_seq: 1,
                expected_mutation_supersedes: Some("RULE-OLD-AUTH"),
                expected_review_binding_hash: None,
                effective_reviewer: "local_human_tty",
                approval_channel: "tty_pin_verified",
                sig_to_store: None,
                supersedes_override: Some("RULE-DIFFERENT"),
                target_sens: Sensitivity::Shareable,
                quorum_floor: 1,
                trust_utc: "2026-11-26T12:00:00Z",
                reason: "tampered replay",
                registry_opt: None,
            },
        )
        .err()
        .expect("mutating supersede on replay must fail closed");
        assert!(rmsg.contains("SUPERSEDES_IMMUTABLE_ON_REPLAY"), "{rmsg}");
    }

    #[test]
    fn approve_tx_rejects_mutation_modified_between_review_and_commit() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let mut conn = pool.acquire().expect("conn");
        seed_provisional_auth_mutation(&conn, "MUT-TOCTOU-1", "RULE-TOCTOU-1");
        let pre_row = get_hitl_mutation_row(&conn, "MUT-TOCTOU-1")
            .unwrap()
            .unwrap();
        let pre_node = get_node_by_namespace_and_uid(&conn, "proj:test", "RULE-TOCTOU-1")
            .unwrap()
            .unwrap();
        let binding = compute_review_binding_hash(&pre_row, &pre_node, None);

        // Tamper with `reason` after the reviewer already inspected the mutation.
        conn.execute(
            "UPDATE pending_hitl_mutations SET reason = 'silently altered reason' WHERE mutation_id = 'MUT-TOCTOU-1'",
            [],
        )
        .expect("alter reason");
        let (code, msg) = execute_approve_tx(
            &mut conn,
            &ApproveTxParams {
                mutation_id: "MUT-TOCTOU-1",
                expected_action: "PROMOTE_TEACH_RULE",
                expected_target_namespace: &pre_row.target_namespace,
                expected_target_uid: &pre_row.target_uid,
                expected_target_rev_seq: pre_row.target_rev_seq,
                expected_mutation_supersedes: pre_row.supersedes_uid.as_deref(),
                expected_review_binding_hash: Some(&binding),
                effective_reviewer: "local_human_tty",
                approval_channel: "tty_pin_verified",
                sig_to_store: None,
                supersedes_override: None,
                target_sens: Sensitivity::LocalOnly,
                quorum_floor: 1,
                trust_utc: "2026-11-26T12:00:00Z",
                reason: "approved after review",
                registry_opt: None,
            },
        )
        .err()
        .expect("altered reason must fail closed");
        assert_eq!(code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        assert!(msg.contains("MUTATION_CHANGED_SINCE_REVIEW"), "{msg}");
        assert!(
            list_hitl_approvals_for_mutation(&conn, "MUT-TOCTOU-1")
                .unwrap()
                .is_empty(),
            "zero approvals may be recorded when mutation changed since review"
        );

        // Also reject repointing `supersedes_uid` even without passing a hash.
        conn.execute(
            "UPDATE pending_hitl_mutations SET supersedes_uid = 'RULE-OTHER' WHERE mutation_id = 'MUT-TOCTOU-1'",
            [],
        )
        .expect("alter supersedes");
        let (code2, msg2) = execute_approve_tx(
            &mut conn,
            &ApproveTxParams {
                mutation_id: "MUT-TOCTOU-1",
                expected_action: "PROMOTE_TEACH_RULE",
                expected_target_namespace: &pre_row.target_namespace,
                expected_target_uid: &pre_row.target_uid,
                expected_target_rev_seq: pre_row.target_rev_seq,
                expected_mutation_supersedes: None,
                expected_review_binding_hash: None,
                effective_reviewer: "local_human_tty",
                approval_channel: "tty_pin_verified",
                sig_to_store: None,
                supersedes_override: None,
                target_sens: Sensitivity::LocalOnly,
                quorum_floor: 1,
                trust_utc: "2026-11-26T12:00:00Z",
                reason: "approved after review",
                registry_opt: None,
            },
        )
        .err()
        .expect("altered supersedes_uid must fail closed");
        assert_eq!(code2, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        assert!(msg2.contains("MUTATION_CHANGED_SINCE_REVIEW"), "{msg2}");
    }

    #[test]
    fn approve_tx_handles_concurrent_reject_teammate_approve_replay_and_superseded_node_edit() {
        use cortex_core::db::nodes::reject_hitl_mutation;

        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let mut conn = pool.acquire().expect("conn");

        // 1. Concurrent `cortex reject` during human think time (changes status + overwrites reason)
        //    must return usage error (`status=REJECTED`), NOT tamper `MUTATION_CHANGED_SINCE_REVIEW`.
        seed_provisional_auth_mutation(&conn, "MUT-CONC-REJ", "RULE-CONC-REJ");
        let rej_row = get_hitl_mutation_row(&conn, "MUT-CONC-REJ").unwrap().unwrap();
        let rej_node = get_node_by_namespace_and_uid(&conn, "proj:test", "RULE-CONC-REJ")
            .unwrap()
            .unwrap();
        let rej_binding = compute_review_binding_hash(&rej_row, &rej_node, None);
        assert!(reject_hitl_mutation(&conn, "MUT-CONC-REJ", "2026-11-26T12:00:01Z", "superseded").unwrap());
        let (code, msg) = execute_approve_tx(
            &mut conn,
            &ApproveTxParams {
                mutation_id: "MUT-CONC-REJ",
                expected_action: "PROMOTE_TEACH_RULE",
                expected_target_namespace: &rej_row.target_namespace,
                expected_target_uid: &rej_row.target_uid,
                expected_target_rev_seq: rej_row.target_rev_seq,
                expected_mutation_supersedes: None,
                expected_review_binding_hash: Some(&rej_binding),
                effective_reviewer: "local_human_tty",
                approval_channel: "tty_pin_verified",
                sig_to_store: None,
                supersedes_override: None,
                target_sens: Sensitivity::LocalOnly,
                quorum_floor: 1,
                trust_utc: "2026-11-26T12:00:02Z",
                reason: "approved after reject",
                registry_opt: None,
            },
        )
        .err()
        .expect("rejected mutation must not approve");
        assert_eq!(code, ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage), "{msg}");
        assert!(msg.contains("status=REJECTED"), "{msg}");

        // 2. Concurrent approval by another reviewer returns `status=APPROVED` (EXIT 64), while a
        //    concurrent same-reviewer race returns `idempotent_replay: true` cleanly.
        seed_provisional_auth_mutation(&conn, "MUT-CONC-APP", "RULE-CONC-APP");
        let app_row = get_hitl_mutation_row(&conn, "MUT-CONC-APP").unwrap().unwrap();
        let app_node = get_node_by_namespace_and_uid(&conn, "proj:test", "RULE-CONC-APP")
            .unwrap()
            .unwrap();
        let app_binding = compute_review_binding_hash(&app_row, &app_node, None);
        execute_approve_tx(
            &mut conn,
            &ApproveTxParams {
                mutation_id: "MUT-CONC-APP",
                expected_action: "PROMOTE_TEACH_RULE",
                expected_target_namespace: &app_row.target_namespace,
                expected_target_uid: &app_row.target_uid,
                expected_target_rev_seq: app_row.target_rev_seq,
                expected_mutation_supersedes: None,
                expected_review_binding_hash: Some(&app_binding),
                effective_reviewer: "reviewer-a",
                approval_channel: "tty_pin_verified",
                sig_to_store: None,
                supersedes_override: None,
                target_sens: Sensitivity::LocalOnly,
                quorum_floor: 1,
                trust_utc: "2026-11-26T12:00:05Z",
                reason: "first approval",
                registry_opt: None,
            },
        )
        .expect("first approval");

        let (other_code, other_msg) = execute_approve_tx(
            &mut conn,
            &ApproveTxParams {
                mutation_id: "MUT-CONC-APP",
                expected_action: "PROMOTE_TEACH_RULE",
                expected_target_namespace: &app_row.target_namespace,
                expected_target_uid: &app_row.target_uid,
                expected_target_rev_seq: app_row.target_rev_seq,
                expected_mutation_supersedes: None,
                expected_review_binding_hash: Some(&app_binding),
                effective_reviewer: "reviewer-b",
                approval_channel: "tty_pin_verified",
                sig_to_store: None,
                supersedes_override: None,
                target_sens: Sensitivity::LocalOnly,
                quorum_floor: 1,
                trust_utc: "2026-11-26T12:00:06Z",
                reason: "second reviewer after already approved",
                registry_opt: None,
            },
        )
        .err()
        .expect("other reviewer on already-approved must return usage error");
        assert_eq!(other_code, ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage), "{other_msg}");
        assert!(other_msg.contains("status=APPROVED"), "{other_msg}");

        let replay = execute_approve_tx(
            &mut conn,
            &ApproveTxParams {
                mutation_id: "MUT-CONC-APP",
                expected_action: "PROMOTE_TEACH_RULE",
                expected_target_namespace: &app_row.target_namespace,
                expected_target_uid: &app_row.target_uid,
                expected_target_rev_seq: app_row.target_rev_seq,
                expected_mutation_supersedes: None,
                expected_review_binding_hash: Some(&app_binding),
                effective_reviewer: "reviewer-a",
                approval_channel: "tty_pin_verified",
                sig_to_store: None,
                supersedes_override: None,
                target_sens: Sensitivity::LocalOnly,
                quorum_floor: 1,
                trust_utc: "2026-11-26T12:00:07Z",
                reason: "same reviewer retry",
                registry_opt: None,
            },
        )
        .expect("same-reviewer race must succeed as idempotent replay");
        assert!(matches!(replay, ApproveTxOutcome::Applied { idempotent_replay: true, .. }));

        // 3. Modifying the superseded node's title/body during human think time must fail closed
        //    with `MUTATION_CHANGED_SINCE_REVIEW`.
        let att = ApprovalAttestation::TtyPin {
            reviewer_id: "lead".to_string(),
            pin_nonce_hash: "cc".repeat(32),
        };
        let old_sup = insert_node_attested(
            &conn,
            &NewNode {
                uid: "RULE-SUP-BIND".to_string(),
                namespace: "proj:test".to_string(),
                node_type: NodeType::Rule,
                title: "Original superseded title".to_string(),
                body: "Original superseded body.".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                valid_from: "2026-11-20T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-20T00:00:00Z".to_string(),
            },
            &att,
        )
        .expect("seed old sup");
        seed_provisional_auth_mutation(&conn, "MUT-SUP-BIND", "RULE-NEW-BIND");
        let new_row = get_hitl_mutation_row(&conn, "MUT-SUP-BIND").unwrap().unwrap();
        let new_node = get_node_by_namespace_and_uid(&conn, "proj:test", "RULE-NEW-BIND")
            .unwrap()
            .unwrap();
        let mut stale_sup = old_sup.clone();
        stale_sup.title = "Different title shown before PIN".to_string();
        let stale_binding = compute_review_binding_hash(&new_row, &new_node, Some(&stale_sup));
        let (sup_code, sup_msg) = execute_approve_tx(
            &mut conn,
            &ApproveTxParams {
                mutation_id: "MUT-SUP-BIND",
                expected_action: "PROMOTE_TEACH_RULE",
                expected_target_namespace: &new_row.target_namespace,
                expected_target_uid: &new_row.target_uid,
                expected_target_rev_seq: new_row.target_rev_seq,
                expected_mutation_supersedes: None,
                expected_review_binding_hash: Some(&stale_binding),
                effective_reviewer: "local_human_tty",
                approval_channel: "tty_pin_verified",
                sig_to_store: None,
                supersedes_override: Some("RULE-SUP-BIND"),
                target_sens: Sensitivity::LocalOnly,
                quorum_floor: 1,
                trust_utc: "2026-11-26T12:00:10Z",
                reason: "approve with mutated superseded node",
                registry_opt: None,
            },
        )
        .err()
        .expect("mutated superseded node must fail closed");
        assert_eq!(sup_code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        assert!(sup_msg.contains("MUTATION_CHANGED_SINCE_REVIEW"), "{sup_msg}");
    }

    #[test]
    fn decision_supersedes_forbidden_fails_closed_with_exit_78_before_recording_approval() {
        let pool = cortex_core::SqlitePool::open_cortex_in_memory(1).expect("pool");
        let mut conn = pool.acquire().expect("conn");
        let att = ApprovalAttestation::TtyPin {
            reviewer_id: "lead".to_string(),
            pin_nonce_hash: "dd".repeat(32),
        };
        let sealed_adr = insert_node_attested(
            &conn,
            &NewNode {
                uid: "ADR-SEALED-1".to_string(),
                namespace: "proj:test".to_string(),
                node_type: NodeType::Decision,
                title: "Sealed ADR".to_string(),
                body: "## Decision\n\nKeep immutable.\n".to_string(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                valid_from: "2026-11-20T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-20T00:00:00Z".to_string(),
            },
            &att,
        )
        .expect("seed sealed adr");
        seed_provisional_auth_mutation(&conn, "MUT-RULE-VS-ADR", "RULE-CAND-1");
        let row = get_hitl_mutation_row(&conn, "MUT-RULE-VS-ADR").unwrap().unwrap();
        let node = get_node_by_namespace_and_uid(&conn, "proj:test", "RULE-CAND-1")
            .unwrap()
            .unwrap();
        let binding = compute_review_binding_hash(&row, &node, Some(&sealed_adr));

        let (code, msg) = execute_approve_tx(
            &mut conn,
            &ApproveTxParams {
                mutation_id: "MUT-RULE-VS-ADR",
                expected_action: "PROMOTE_TEACH_RULE",
                expected_target_namespace: &row.target_namespace,
                expected_target_uid: &row.target_uid,
                expected_target_rev_seq: row.target_rev_seq,
                expected_mutation_supersedes: None,
                expected_review_binding_hash: Some(&binding),
                effective_reviewer: "local_human_tty",
                approval_channel: "tty_pin_verified",
                sig_to_store: None,
                supersedes_override: Some("ADR-SEALED-1"),
                target_sens: Sensitivity::LocalOnly,
                quorum_floor: 1,
                trust_utc: "2026-11-26T12:00:10Z",
                reason: "attempt rule supersede adr",
                registry_opt: None,
            },
        )
        .err()
        .expect("Rule superseding Decision ADR must fail closed");
        assert_eq!(code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        assert!(msg.contains("DECISION_SUPERSEDES_FORBIDDEN"), "{msg}");
        assert_eq!(
            count_hitl_approvals_for_mutation(&conn, "MUT-RULE-VS-ADR").unwrap(),
            0,
            "failed DECISION_SUPERSEDES_FORBIDDEN must record 0 hitl_approvals rows"
        );
    }
}
