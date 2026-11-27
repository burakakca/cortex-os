//! Single `BEGIN IMMEDIATE` transactional execution for `cortex approve` (`#41`).

#![forbid(unsafe_code)]

use super::sig_verify::{partition_hitl_approval_rows, OwnedDecisionScopeTarget};
use crate::exit_codes::CanonicalExitCode;
use crate::serve::monotonic_iso8601_after;
use cortex_core::db::nodes::{
    approve_hitl_mutation, get_hitl_mutation_row, get_node_by_namespace_and_uid,
};
use cortex_core::db::{
    count_hitl_approvals_for_mutation, list_hitl_approvals_for_mutation, record_hitl_approval,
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
        apply_ts: String,
        idempotent_replay: bool,
    },
}

pub(super) struct ApproveTxParams<'a> {
    pub mutation_id: &'a str,
    pub expected_action: &'a str,
    pub effective_reviewer: &'a str,
    pub approval_channel: &'a str,
    pub sig_to_store: Option<&'a str>,
    pub target_sens: Sensitivity,
    pub quorum_floor: usize,
    pub trust_utc: &'a str,
    pub reason: &'a str,
    pub registry_opt: Option<&'a MaintainersRegistry>,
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

    let row = get_hitl_mutation_row(&tx, p.mutation_id)
        .map_err(|e| usage(e.to_string()))?
        .ok_or_else(|| usage(format!("unknown mutation_id '{}'", p.mutation_id)))?;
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
            return Ok(ApproveTxOutcome::Applied {
                approvals,
                required_quorum,
                node: Box::new(existing),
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
    if row.target_rev_seq != existing.rev_seq || row.requested_action != p.expected_action {
        return Err(usage(format!(
            "stale or concurrently modified mutation '{}' (target_rev_seq={}, node rev_seq={})",
            p.mutation_id, row.target_rev_seq, existing.rev_seq
        )));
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

    let approved_rows = approve_hitl_mutation(&tx, p.mutation_id, &apply_ts)
        .map_err(|e| usage(format!("approve_hitl_mutation failed: {e}")))?;
    if approved_rows != 1 {
        return Err(usage(format!(
            "concurrent HITL state transition rejected (approve_hitl_mutation affected {approved_rows} rows)"
        )));
    }

    let node_rows = match row.requested_action.as_str() {
        "PROMOTE_TEACH_RULE" => tx
            .execute(
                "UPDATE nodes
                 SET epistemic_status = 'HUMAN_VERIFIED',
                     sensitivity = ?3,
                     valid_from = ?4,
                     change_reason = ?5,
                     updated_at = ?4
                 WHERE namespace = ?1 AND uid = ?2 AND rev_seq = ?6 AND epistemic_status = 'PROVISIONAL'",
                params![
                    row.target_namespace,
                    row.target_uid,
                    p.target_sens.as_str(),
                    apply_ts,
                    p.reason,
                    existing.rev_seq
                ],
            )
            .map_err(|e| usage(format!("PROMOTE_TEACH_RULE update failed: {e}")))?,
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

    let updated = get_node_by_namespace_and_uid(&tx, &row.target_namespace, &row.target_uid)
        .map_err(|e| usage(e.to_string()))?
        .ok_or_else(|| usage("updated node missing after commit prep".to_string()))?;
    tx.commit().map_err(|e| usage(format!("commit failed: {e}")))?;
    Ok(ApproveTxOutcome::Applied {
        approvals,
        required_quorum,
        node: Box::new(updated),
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
                effective_reviewer: "carol-ui",
                approval_channel: MAINTAINER_SSHSIG_CHANNEL,
                sig_to_store: Some("sig-carol"),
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
                effective_reviewer: "bob-arch",
                approval_channel: MAINTAINER_SSHSIG_CHANNEL,
                sig_to_store: Some("sig-bob"),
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
                effective_reviewer: "alice-sec",
                approval_channel: MAINTAINER_SSHSIG_CHANNEL,
                sig_to_store: Some("sig-alice"),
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
                effective_reviewer: "alice-sec",
                approval_channel: MAINTAINER_SSHSIG_CHANNEL,
                sig_to_store: Some("sig-alice"),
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
                effective_reviewer: "bob-arch",
                approval_channel: MAINTAINER_SSHSIG_CHANNEL,
                sig_to_store: Some("sig-bob"),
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
                effective_reviewer: "local_human_tty",
                approval_channel: "tty_pin_verified",
                sig_to_store: None,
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
}
