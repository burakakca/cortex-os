//! Atomic transactional `cortex approve` handler enforcing fail-closed `_genesis/maintainers.toml`
//! M-of-N quorum (`#3`), Ed25519 SSHSIG reviewer authentication (`#4`), fail-closed `local_only`
//! default sensitivity (`#40`), and `BEGIN IMMEDIATE` state transitions (`#41`).

#![forbid(unsafe_code)]

use super::advisory::maybe_emit_local_only_cloud_advisory;
use super::approve_tx::{execute_approve_tx, ApproveTxOutcome, ApproveTxParams};
use super::sig_verify::{
    canonical_hitl_approve_payload, resolve_sig_material, verify_hitl_approval_sshsig,
    OwnedDecisionScopeTarget, MAINTAINER_SSHSIG_CHANNEL,
};
use super::{
    append_governance_audit_entry, ensure_registry_has_active_maintainers,
    ensure_target_within_workspace, resolve_events_db_path_for_conn,
};
use crate::cli::ApproveArgs;
use crate::commands::common::{open_local_cli_engine, resolve_workspace_or_cwd};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::serve::monotonic_iso8601_utc;
use crate::tty_challenge::verify_human_tty_presence_for_db;
use crate::tui::sanitize_terminal_text;
use cortex_core::db::nodes::{get_hitl_mutation_row, get_node_by_namespace_and_uid};
use cortex_core::db::apply_promotion_outcome_to_rcu;
use cortex_core::{MaintainersRegistry, RelatedRuleCandidate, Sensitivity};
use serde_json::json;
use std::process::ExitCode;

const CANONICAL_LOCAL_TTY_REVIEWER: &str = "local_human_tty";

pub(crate) fn format_approve_supersedes_context(
    supersedes_uid: Option<&str>,
    related_candidates_json: Option<&str>,
) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(sup) = supersedes_uid.map(str::trim).filter(|s| !s.is_empty()) {
        lines.push(format!("  supersedes: {}", sanitize_terminal_text(sup)));
    }
    if let Some(raw) = related_candidates_json
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Ok(candidates) = serde_json::from_str::<Vec<RelatedRuleCandidate>>(raw) {
            if !candidates.is_empty() {
                lines.push("  related verified rules:".to_string());
                for c in candidates {
                    lines.push(format!(
                        "    - {} (cos={:.2}): {}",
                        sanitize_terminal_text(&c.uid),
                        c.cosine,
                        sanitize_terminal_text(&c.title),
                    ));
                }
            }
        } else {
            lines.push(format!(
                "  related_candidates_json: {}",
                sanitize_terminal_text(raw)
            ));
        }
    }
    lines
}

pub fn run_approve_cli_with_quorum(args: ApproveArgs, quorum_override: Option<usize>) -> ExitCode {
    let tty_target = match args
        .supersede
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(sup) => format!("{} (supersede={sup})", args.mutation_id),
        None => args.mutation_id.clone(),
    };
    let verified_channel = match verify_human_tty_presence_for_db(
        "cortex approve",
        &tty_target,
        args.db.as_deref(),
        false,
    ) {
        Ok(ch) => ch,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };

    if matches!(quorum_override, Some(0)) {
        eprintln!("cortex approve: `--quorum` must be >= 1");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }

    let supersedes_override = match args.supersede.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                eprintln!("cortex approve: `--supersede` must not be empty");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
            Some(trimmed.to_string())
        }
        None => None,
    };

    let reviewer_trimmed = args.reviewer.trim();
    if reviewer_trimmed.is_empty() {
        eprintln!("cortex approve: `--reviewer` must not be empty");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }
    let target_sens = if args.sensitivity.trim().is_empty() {
        Sensitivity::LocalOnly
    } else {
        match args.sensitivity.parse::<Sensitivity>() {
            Ok(s) => s,
            Err(_) => {
                eprintln!("invalid --sensitivity: {}", args.sensitivity);
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        }
    };

    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    // Fail closed (`EXIT 78`) on ANY `policy.lock.json` tamper/drift (`ADR-0003`).
    let policy_lock_opt = match cortex_core::verify_policy_lock_nofollow(&ws) {
        Ok(l) => l,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    let locked_egress_mode = policy_lock_opt
        .as_ref()
        .map(|lock| lock.effective_controls.egress_mode.as_str());

    // Fail closed (`EXIT 78`) on ANY `_genesis/maintainers.toml` symlink/tamper/parse error (`#3`).
    let registry_opt = match MaintainersRegistry::load_from_workspace_nofollow(&ws) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("POLICY_TAMPER_DETECTED: failed reading `_genesis/maintainers.toml`: {e}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };

    let engine = match open_local_cli_engine(args.db) {
        Ok(eng) => eng,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };

    let (pre_row, pre_node) = {
        let conn = match engine.cortex_pool().acquire() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("failed acquiring DB connection: {e}");
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
        };
        let Some(row) = get_hitl_mutation_row(&conn, &args.mutation_id)
            .ok()
            .flatten()
        else {
            eprintln!("cortex approve: unknown mutation_id '{}'", args.mutation_id);
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        };
        if row.status != "PENDING" && row.status != "APPROVED" {
            eprintln!(
                "cortex approve: mutation '{}' is not PENDING (status={})",
                args.mutation_id, row.status
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
        let Some(existing) =
            get_node_by_namespace_and_uid(&conn, &row.target_namespace, &row.target_uid)
                .ok()
                .flatten()
        else {
            eprintln!("cortex approve: target node '{}' not found", row.target_uid);
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        };
        if row.status == "PENDING" && row.target_rev_seq != existing.rev_seq {
            eprintln!(
                "cortex approve: stale mutation '{}' (target_rev_seq={} != current rev_seq={})",
                args.mutation_id, row.target_rev_seq, existing.rev_seq
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
        (row, existing)
    };

    if let Err(msg) = ensure_target_within_workspace(&ws, &pre_node.namespace) {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    if pre_row.requested_action == "MODIFY_CONSTITUTIONAL" {
        eprintln!(
            "cortex approve: rejecting payloadless MODIFY_CONSTITUTIONAL mutation '{}'; constitutional changes require an atomic revision payload",
            args.mutation_id
        );
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }
    if !matches!(
        pre_row.requested_action.as_str(),
        "PROMOTE_TEACH_RULE" | "DEPRECATE" | "ARCHIVE"
    ) {
        eprintln!(
            "cortex approve: unsupported HITL action '{}'",
            pre_row.requested_action
        );
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }

    let trust_utc = monotonic_iso8601_utc();
    if let Err(msg) = ensure_registry_has_active_maintainers(registry_opt.as_ref(), &trust_utc) {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    let scope_target = OwnedDecisionScopeTarget::from_node(&pre_node);
    let lock_quorum = policy_lock_opt
        .as_ref()
        .map(|lock| {
            cortex_core::effective_quorum_floor(&lock.effective_controls, scope_target.is_high_risk)
        })
        .unwrap_or(1);
    let quorum_floor = lock_quorum.max(quorum_override.unwrap_or(1));

    let payload = canonical_hitl_approve_payload(
        &args.mutation_id,
        &pre_row.target_uid,
        pre_row.target_rev_seq,
        &pre_row.requested_action,
    );
    let raw_sig_opt = match resolve_sig_material(
        args.sig.as_deref(),
        args.sign_key.as_deref(),
        &payload,
    ) {
        Ok(s) => s,
        Err((code, msg)) => {
            eprintln!("{msg}");
            return code;
        }
    };

    let (effective_reviewer, approval_channel, sig_to_store) = if let Some(raw_sig) = raw_sig_opt {
        let Some(ref reg) = registry_opt else {
            eprintln!(
                "POLICY_TAMPER_DETECTED: signature supplied without `_genesis/maintainers.toml`"
            );
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        };
        let hint = (!matches!(
            reviewer_trimmed,
            "local_human_cli" | CANONICAL_LOCAL_TTY_REVIEWER
        ))
        .then_some(reviewer_trimmed);
        let Some((verified_id, pem)) =
            verify_hitl_approval_sshsig(reg, &payload, &raw_sig, hint, &trust_utc)
        else {
            eprintln!(
                "POLICY_TAMPER_DETECTED: maintainer SSHSIG verification failed (invalid signature, reviewer mismatch, or revoked key)"
            );
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        };
        let pre_policy =
            reg.evaluate_effective_policy(&scope_target.as_target(), quorum_floor, &trust_utc);
        if !pre_policy.eligible_maintainer_ids.contains(&verified_id) {
            eprintln!(
                "UNAUTHORIZED_REVIEWER: maintainer `{verified_id}` does not cover target scope for `{}`",
                pre_row.target_uid
            );
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        (verified_id, MAINTAINER_SSHSIG_CHANNEL.to_string(), Some(pem))
    } else if registry_opt.is_some() {
        // `_genesis/maintainers.toml` governs this workspace: only active-maintainer
        // cryptographic approvals count, so an unsigned `/dev/tty` approval is refused.
        eprintln!(
            "UNAUTHORIZED_REVIEWER: `_genesis/maintainers.toml` requires a maintainer SSHSIG (`--sig` or `--sign-key`); unsigned approvals are not accepted"
        );
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    } else {
        (CANONICAL_LOCAL_TTY_REVIEWER.to_string(), verified_channel, None)
    };

    let reason = args.note.unwrap_or_else(|| {
        format!(
            "approved via cortex approve by {} ({})",
            effective_reviewer, args.mutation_id
        )
    });

    let effective_supersedes = supersedes_override.as_deref().or_else(|| {
        pre_row
            .supersedes_uid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    });

    let mut conn = match engine.cortex_pool().acquire() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("failed acquiring DB connection: {e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };
    let tx_outcome = execute_approve_tx(
        &mut conn,
        &ApproveTxParams {
            mutation_id: &args.mutation_id,
            expected_action: &pre_row.requested_action,
            effective_reviewer: &effective_reviewer,
            approval_channel: &approval_channel,
            sig_to_store: sig_to_store.as_deref(),
            supersedes_override: supersedes_override.as_deref(),
            target_sens,
            quorum_floor,
            trust_utc: &trust_utc,
            reason: &reason,
            registry_opt: registry_opt.as_ref(),
        },
    );

    match tx_outcome {
        Ok(ApproveTxOutcome::QuorumPending {
            approvals,
            required_quorum,
            missing_roles,
        }) => {
            let events_db = resolve_events_db_path_for_conn(&conn);
            if let Err(msg) = append_governance_audit_entry(
                events_db.as_deref(),
                &effective_reviewer,
                "HITL_APPROVE_QUORUM_PENDING",
                Some(&pre_row.target_uid),
                &pre_node.namespace,
                json!({
                    "mutation_id": args.mutation_id,
                    "action": pre_row.requested_action,
                    "approvals": approvals,
                    "required_quorum": required_quorum,
                    "missing_roles": missing_roles,
                    "verification_channel": approval_channel,
                    "supersedes_uid": effective_supersedes,
                }),
                &trust_utc,
            ) {
                eprintln!("{msg}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
            if args.json {
                println!(
                    "{}",
                    json!({
                        "status": "quorum_pending",
                        "mutation_id": args.mutation_id,
                        "action": pre_row.requested_action,
                        "uid": pre_row.target_uid,
                        "reviewer": effective_reviewer,
                        "approvals": approvals,
                        "required_quorum": required_quorum,
                        "missing_roles": missing_roles,
                        "verification_channel": approval_channel,
                        "supersedes_uid": effective_supersedes,
                    })
                );
            } else {
                if missing_roles.is_empty() {
                    println!(
                        "cortex approve: quorum_pending for {} ({}) -> approvals={}/{}",
                        args.mutation_id, pre_row.target_uid, approvals, required_quorum
                    );
                } else {
                    println!(
                        "cortex approve: quorum_pending for {} ({}) -> approvals={}/{} (missing_roles={})",
                        args.mutation_id,
                        pre_row.target_uid,
                        approvals,
                        required_quorum,
                        missing_roles.join(",")
                    );
                }
                for line in format_approve_supersedes_context(
                    effective_supersedes,
                    pre_row.related_candidates_json.as_deref(),
                ) {
                    println!("{line}");
                }
            }
            ExitCode::from(EXIT_OK)
        }
        Ok(ApproveTxOutcome::Applied {
            approvals,
            required_quorum,
            node: rec,
            promotion_outcome,
            apply_ts,
            idempotent_replay,
        }) => {
            let events_db = resolve_events_db_path_for_conn(&conn);
            match pre_row.requested_action.as_str() {
                "PROMOTE_TEACH_RULE" => {
                    if let Some(ref po) = promotion_outcome {
                        let _ = apply_promotion_outcome_to_rcu(
                            Some(&conn),
                            engine.rcu(),
                            engine.embedder().as_ref(),
                            po,
                        );
                    }
                }
                "DEPRECATE" | "ARCHIVE" => {
                    let _ = engine.rcu().mark_deprecated_in_namespace(
                        Some(&conn),
                        &rec.namespace,
                        &rec.uid,
                        rec.rowid_id,
                        rec.wal_seq.max(0) as u64,
                        &apply_ts,
                    );
                }
                _ => {}
            }
            drop(conn);
            let _ = engine.persist_snapshot();
            let superseded_uid = promotion_outcome
                .as_ref()
                .and_then(|po| po.superseded_node.as_ref())
                .map(|n| n.uid.as_str());
            let supersedes_edge_id = promotion_outcome
                .as_ref()
                .and_then(|po| po.supersedes_edge.as_ref())
                .map(|e| e.edge_id.as_str());
            let recorded_supersedes = superseded_uid.or(effective_supersedes);
            if !idempotent_replay
                && let Err(e) = append_governance_audit_entry(
                    events_db.as_deref(),
                    &effective_reviewer,
                    "HITL_APPROVE_APPLIED",
                    Some(&rec.uid),
                    &rec.namespace,
                    json!({
                        "mutation_id": args.mutation_id,
                        "action": pre_row.requested_action,
                        "approvals": approvals,
                        "required_quorum": required_quorum,
                        "epistemic_status": rec.epistemic_status.as_str(),
                        "sensitivity": rec.sensitivity.as_str(),
                        "stage_status": rec.stage_status.as_str(),
                        "verification_channel": approval_channel,
                        "supersedes_uid": recorded_supersedes,
                        "supersedes_edge_id": supersedes_edge_id,
                    }),
                    &apply_ts,
                )
            {
                eprintln!("{e}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
            if pre_row.requested_action == "PROMOTE_TEACH_RULE" {
                maybe_emit_local_only_cloud_advisory(
                    &ws,
                    "cortex approve",
                    rec.sensitivity,
                    locked_egress_mode,
                );
            }
            if args.json {
                println!(
                    "{}",
                    json!({
                        "status": "approved",
                        "mutation_id": args.mutation_id,
                        "action": pre_row.requested_action,
                        "uid": rec.uid,
                        "reviewer": effective_reviewer,
                        "approvals": approvals,
                        "required_quorum": required_quorum,
                        "epistemic_status": rec.epistemic_status.as_str(),
                        "sensitivity": rec.sensitivity.as_str(),
                        "stage_status": rec.stage_status.as_str(),
                        "verification_channel": approval_channel,
                        "supersedes_uid": recorded_supersedes,
                        "supersedes_edge_id": supersedes_edge_id,
                        "idempotent": idempotent_replay,
                    })
                );
            } else {
                let sup_suffix = recorded_supersedes
                    .map(|s| format!(", supersedes={}", sanitize_terminal_text(s)))
                    .unwrap_or_default();
                println!(
                    "cortex approve: {} applied on {} -> epistemic={}, sensitivity={}, stage={}{} (approvals={}/{})",
                    pre_row.requested_action,
                    rec.uid,
                    rec.epistemic_status.as_str(),
                    rec.sensitivity.as_str(),
                    rec.stage_status.as_str(),
                    sup_suffix,
                    approvals,
                    required_quorum
                );
                for line in format_approve_supersedes_context(
                    recorded_supersedes,
                    pre_row.related_candidates_json.as_deref(),
                ) {
                    println!("{line}");
                }
            }
            ExitCode::from(EXIT_OK)
        }
        Err((code, msg)) => {
            eprintln!("cortex approve failed: {msg}");
            code
        }
    }
}

#[cfg(test)]
mod tests {
    use super::format_approve_supersedes_context;

    #[test]
    fn format_approve_supersedes_context_renders_supersedes_and_sanitized_candidates() {
        let raw = r#"[{"uid":"RULE-OLD","title":"Use 5s \u001b[31mtimeout\u001b[0m","cosine":0.91}]"#;
        let lines = format_approve_supersedes_context(Some("RULE-OLD"), Some(raw));
        assert!(lines.iter().any(|l| l.contains("supersedes: RULE-OLD")));
        assert!(lines.iter().any(|l| l.contains("related verified rules:")));
        assert!(
            lines
                .iter()
                .any(|l| l.contains("RULE-OLD (cos=0.91): Use 5s timeout") && !l.contains('\x1b')),
            "must sanitize ANSI escapes: {lines:?}"
        );
        assert!(format_approve_supersedes_context(None, None).is_empty());
    }
}
