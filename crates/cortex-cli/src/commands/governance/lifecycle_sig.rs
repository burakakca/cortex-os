//! Signing and verification bridge for `cortex-adr-lifecycle-v1` payloads in
//! `cortex adr review` (`ADR-20261222-9807F7`, `ADR-0004`).

#![forbid(unsafe_code)]

use cortex_core::adr_lifecycle::sigs::{
    AdrLifecycleSigAuditResult, sign_adr_lifecycle_sshsig, verify_adr_lifecycle_entry_against_policy,
    verify_adr_lifecycle_signature,
};
use cortex_core::adr_lifecycle::{AdrLifecycleEntry, AdrLifecycleSignature, AdrLifecycleStatus};
use cortex_core::{
    DecisionScopeTarget, GovernanceVerdict, MaintainersRegistry, PolicyLockfile,
    effective_quorum_floor,
};
use std::collections::BTreeSet;
use std::path::Path;

/// Pre-PIN validation and projected quorum summary for team ADR lifecycle signing.
///
/// Performs zero `ssh-keygen -Y sign` invocations so the human operator sees the review card and
/// confirms `/dev/tty` PIN before any private key passphrase or hardware token touch is requested.
#[derive(Debug, Clone)]
pub(crate) struct TeamLifecyclePreflight {
    pub(crate) projected_awaiting_co_signers: bool,
    pub(crate) projected_stage_pending_deprecate: bool,
    pub(crate) projected_required_quorum: usize,
}

/// Validate signer identity, `--sign-key` regular-file `O_NOFOLLOW` readability, eligibility,
/// duplicate-signature guard, active vetoes, and projected quorum strictly BEFORE `/dev/tty` PIN.
#[allow(clippy::too_many_arguments)]
pub(crate) fn preflight_team_lifecycle_signing(
    registry: &MaintainersRegistry,
    policy_lock_opt: Option<&PolicyLockfile>,
    ledger_id: &str,
    uid: &str,
    entry_without_new_sig: &AdrLifecycleEntry,
    target_scope: &DecisionScopeTarget<'_>,
    git_target_vetoers: &BTreeSet<String>,
    eligible_for_git_ledger: bool,
    allow_sqlite_pending_stage: bool,
    signer_id: &str,
    sign_key_path: &Path,
    now_iso: &str,
) -> Result<TeamLifecyclePreflight, String> {
    let signer_trimmed = signer_id.trim();
    if signer_trimmed.is_empty() {
        return Err(
            "POLICY_TAMPER_DETECTED: `--signer <MAINTAINER_ID>` is required for team ADR lifecycle signing"
                .to_string(),
        );
    }
    crate::adr::validate_signing_key_nofollow(sign_key_path).map_err(|e| {
        format!("POLICY_TAMPER_DETECTED: invalid `--sign-key`: {e}")
    })?;
    let Some(maint) = registry
        .maintainers
        .iter()
        .find(|m| m.id == signer_trimmed)
    else {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: unknown maintainer `{signer_trimmed}` in `_genesis/maintainers.toml`"
        ));
    };
    if !maint.is_active_at(now_iso) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: maintainer `{signer_trimmed}` is revoked at `{now_iso}`"
        ));
    }
    if entry_without_new_sig
        .signatures
        .iter()
        .any(|s| s.signer.trim() == signer_trimmed)
    {
        return Err(format!(
            "cortex adr review: maintainer `{signer_trimmed}` has already signed `{uid}` at revision {}",
            entry_without_new_sig.revision
        ));
    }

    let lock_floor = policy_lock_opt
        .map(|l| effective_quorum_floor(&l.effective_controls, target_scope.is_high_risk))
        .unwrap_or(1);
    let eff_policy = registry.evaluate_effective_policy(target_scope, lock_floor, now_iso);
    if let Some(unsat) = eff_policy.unsatisfiable_reason {
        return Err(format!("POLICY_TAMPER_DETECTED: {unsat}"));
    }
    if !eff_policy.eligible_maintainer_ids.contains(signer_trimmed) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: maintainer `{signer_trimmed}` is not eligible for target ADR `{uid}` scope"
        ));
    }

    let mut projected_approvers = BTreeSet::new();
    projected_approvers.insert(signer_trimmed.to_string());
    for existing in &entry_without_new_sig.signatures {
        if let Some(verified) = verify_adr_lifecycle_signature(
            registry,
            ledger_id,
            uid,
            entry_without_new_sig,
            &existing.sig,
            Some(&existing.signer),
            now_iso,
        ) {
            projected_approvers.insert(verified);
        }
    }
    let empty_vetoers = BTreeSet::new();
    let effective_vetoers = if entry_without_new_sig.status == AdrLifecycleStatus::Active {
        git_target_vetoers
    } else {
        &empty_vetoers
    };
    let approvers_vec: Vec<String> = projected_approvers.iter().cloned().collect();
    let vetoers_vec: Vec<String> = effective_vetoers.iter().cloned().collect();
    let projected_verdict = registry.evaluate_decision_signatures(
        target_scope,
        lock_floor,
        now_iso,
        &approvers_vec,
        &vetoers_vec,
    );
    if let GovernanceVerdict::Vetoed { .. } = &projected_verdict {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: {}",
            projected_verdict
                .reason()
                .unwrap_or("ADR lifecycle action blocked by active maintainer veto")
        ));
    }
    let projected_required_quorum = eff_policy.effective_min_quorum;
    let (projected_awaiting_co_signers, projected_stage_pending_deprecate) =
        if projected_verdict.is_approved() {
            (false, false)
        } else if eligible_for_git_ledger {
            (true, false)
        } else if allow_sqlite_pending_stage
            && projected_required_quorum > 1
            && projected_approvers.len() < projected_required_quorum
        {
            (false, true)
        } else {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: lifecycle review for `{uid}` did not meet required quorum ({}/{}): {}",
                projected_approvers.len(),
                projected_required_quorum,
                projected_verdict.reason().unwrap_or("denied")
            ));
        };

    Ok(TeamLifecyclePreflight {
        projected_awaiting_co_signers,
        projected_stage_pending_deprecate,
        projected_required_quorum,
    })
}

/// Outcome of signing and verifying a candidate `_cortex/adr_lifecycle.json` entry against
/// `_genesis/maintainers.toml` and `policy.lock.json`.
#[derive(Debug, Clone)]
pub(crate) struct LifecycleSignOutcome {
    pub(crate) signature: AdrLifecycleSignature,
    pub(crate) audit: AdrLifecycleSigAuditResult,
}

/// Sign `entry` under `cortex-adr-lifecycle-v1` with `(signer_id, sign_key_path)` and verify
/// both signer eligibility (`ADR-0004` without `exclude_path_globs`) and full entry quorum.
#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_and_audit_lifecycle_entry(
    registry: &MaintainersRegistry,
    policy_lock_opt: Option<&PolicyLockfile>,
    ledger_id: &str,
    uid: &str,
    entry_without_new_sig: &AdrLifecycleEntry,
    expected_target_bound_digest: &str,
    target_scope: &DecisionScopeTarget<'_>,
    git_target_vetoers: &BTreeSet<String>,
    signer_id: &str,
    sign_key_path: &Path,
    now_iso: &str,
) -> Result<LifecycleSignOutcome, String> {
    let signer_trimmed = signer_id.trim();
    if signer_trimmed.is_empty() {
        return Err(
            "POLICY_TAMPER_DETECTED: `--signer <MAINTAINER_ID>` is required for team ADR lifecycle signing"
                .to_string(),
        );
    }
    let Some(maint) = registry
        .maintainers
        .iter()
        .find(|m| m.id == signer_trimmed)
    else {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: unknown maintainer `{signer_trimmed}` in `_genesis/maintainers.toml`"
        ));
    };
    if !maint.is_active_at(now_iso) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: maintainer `{signer_trimmed}` is revoked at `{now_iso}`"
        ));
    }
    if entry_without_new_sig
        .signatures
        .iter()
        .any(|s| s.signer.trim() == signer_trimmed)
    {
        return Err(format!(
            "cortex adr review: maintainer `{signer_trimmed}` has already signed `{uid}` at revision {}",
            entry_without_new_sig.revision
        ));
    }

    let lock_floor = policy_lock_opt
        .map(|l| effective_quorum_floor(&l.effective_controls, target_scope.is_high_risk))
        .unwrap_or(1);
    let eff_policy = registry.evaluate_effective_policy(target_scope, lock_floor, now_iso);
    if let Some(unsat) = eff_policy.unsatisfiable_reason {
        return Err(format!("POLICY_TAMPER_DETECTED: {unsat}"));
    }
    if !eff_policy.eligible_maintainer_ids.contains(signer_trimmed) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: maintainer `{signer_trimmed}` is not eligible for target ADR `{uid}` scope"
        ));
    }

    let sig_armor = sign_adr_lifecycle_sshsig(sign_key_path, ledger_id, uid, entry_without_new_sig)
        .map_err(|e| {
            let detail = e.to_string();
            let clean = detail.trim();
            if clean.is_empty() {
                "POLICY_TAMPER_DETECTED: `cortex-adr-lifecycle-v1` signing failed (no ledger or database changes were written)".to_string()
            } else {
                format!(
                    "POLICY_TAMPER_DETECTED: `cortex-adr-lifecycle-v1` signing failed: {clean} (no ledger or database changes were written)"
                )
            }
        })?;
    let verified = verify_adr_lifecycle_signature(
        registry,
        ledger_id,
        uid,
        entry_without_new_sig,
        &sig_armor,
        Some(signer_trimmed),
        now_iso,
    );
    if verified.as_deref() != Some(signer_trimmed) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: `--sign-key` does not verify against registered pubkey for maintainer `{signer_trimmed}`"
        ));
    }

    let new_sig = AdrLifecycleSignature {
        signer: signer_trimmed.to_string(),
        sig: sig_armor,
        signed_at: Some(now_iso.to_string()),
    };
    let mut candidate = entry_without_new_sig.clone();
    candidate.signatures.push(new_sig.clone());

    let empty_vetoers = BTreeSet::new();
    let effective_vetoers = if candidate.status == AdrLifecycleStatus::Active {
        git_target_vetoers
    } else {
        &empty_vetoers
    };
    let audit = verify_adr_lifecycle_entry_against_policy(
        registry,
        ledger_id,
        uid,
        &candidate,
        expected_target_bound_digest,
        target_scope,
        lock_floor,
        effective_vetoers,
        now_iso,
    )
    .map_err(|e| format!("POLICY_TAMPER_DETECTED: {e}"))?;
    if let GovernanceVerdict::Vetoed { .. } = &audit.verdict {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: {}",
            audit
                .verdict
                .reason()
                .unwrap_or("ADR lifecycle action blocked by active maintainer veto")
        ));
    }

    Ok(LifecycleSignOutcome {
        signature: new_sig,
        audit,
    })
}
