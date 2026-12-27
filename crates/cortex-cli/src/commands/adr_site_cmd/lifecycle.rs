//! Verified `_cortex/adr_lifecycle.json` exclusion and badge projection for `cortex adr site`.

#![forbid(unsafe_code)]

use super::PortalAdrItem;
use super::rules_io::tamper_err;
use crate::commands::common::try_resolve_cortex_home_dir;
use cortex_core::adr_lifecycle::sigs::verify_adr_lifecycle_entry_against_policy;
use cortex_core::adr_lifecycle::solo_pin::{SoloPinOutcome, verify_solo_lifecycle_pin};
use cortex_core::adr_lifecycle::{
    AdrContestStatus, AdrLifecycleLedger, AdrLifecycleStatus,
    load_adr_lifecycle_ledger_nofollow_with_raw,
};
use cortex_core::{
    DecisionScopeTarget, MaintainersRegistry, PolicyLockfile, effective_quorum_floor,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::ExitCode;

pub(super) struct ApprovedPortalAdrMeta {
    pub uid: String,
    pub path_globs: Vec<String>,
    pub risk_tags: Vec<String>,
    pub is_high_risk: bool,
    pub is_constitutional: bool,
    pub verified_approvers: Vec<String>,
    pub verified_vetoers: Vec<String>,
    pub amends: Vec<String>,
    pub depends_on: Vec<String>,
    pub supersedes: Vec<String>,
    pub target_bound_digest: Option<String>,
}

pub(super) struct NonActivePortalAdrMeta {
    pub path_globs: Vec<String>,
    pub risk_tags: Vec<String>,
    pub is_high_risk: bool,
    pub target_bound_digest: String,
}

pub(super) fn load_and_check_portal_ledger(
    ws: &Path,
    maintainers_opt: Option<&MaintainersRegistry>,
    probe_host_solo_pin: bool,
) -> Result<(Option<AdrLifecycleLedger>, bool), (ExitCode, String)> {
    let loaded = load_adr_lifecycle_ledger_nofollow_with_raw(ws)
        .map_err(|e| tamper_err(format!("POLICY_TAMPER_DETECTED: {e}")))?;
    let solo_verified = if maintainers_opt.is_none() && probe_host_solo_pin {
        let ch = try_resolve_cortex_home_dir().ok();
        match verify_solo_lifecycle_pin(
            ch.as_deref(),
            ws,
            loaded.as_ref().map(|(_, raw, _)| raw.as_slice()),
            loaded.as_ref().map(|(l, _, _)| l),
        ) {
            SoloPinOutcome::Verified { .. } => true,
            SoloPinOutcome::NotApplicable
            | SoloPinOutcome::Unpinned { .. }
            | SoloPinOutcome::SandboxRestricted { .. } => false,
            SoloPinOutcome::LedgerDeleted { pinned_revision } => {
                return Err(tamper_err(format!(
                    "POLICY_TAMPER_DETECTED: pinned `_cortex/adr_lifecycle.json` (rev {pinned_revision}) was deleted"
                )));
            }
            SoloPinOutcome::Tamper { reason } => {
                return Err(tamper_err(format!("POLICY_TAMPER_DETECTED: {reason}")));
            }
        }
    } else {
        false
    };
    Ok((loaded.map(|(l, _, _)| l), solo_verified))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn apply_verified_lifecycle_ledger_to_portal(
    ledger: &AdrLifecycleLedger,
    maintainers_opt: Option<&MaintainersRegistry>,
    policy_lock_opt: Option<&PolicyLockfile>,
    solo_ledger_verified: bool,
    approved_meta: &BTreeMap<String, ApprovedPortalAdrMeta>,
    non_active_meta: &BTreeMap<String, NonActivePortalAdrMeta>,
    now_iso: &str,
    out: &mut Vec<PortalAdrItem>,
    blocked_uids: &mut BTreeSet<String>,
) -> Result<(), (ExitCode, String)> {
    let blocked_upper: BTreeSet<String> = blocked_uids
        .iter()
        .map(|u| u.to_ascii_uppercase())
        .collect();
    for (entry_uid, entry) in &ledger.entries {
        let entry_upper = entry_uid.to_ascii_uppercase();
        let verified = if let Some(reg) = maintainers_opt {
            if let Some(meta) = approved_meta.get(&entry_upper)
                && let Some(ref bound) = meta.target_bound_digest
            {
                let lock_floor = policy_lock_opt
                    .map(|l| effective_quorum_floor(&l.effective_controls, meta.is_high_risk))
                    .unwrap_or(1);
                let target = DecisionScopeTarget {
                    path_globs: &meta.path_globs,
                    risk_tags: &meta.risk_tags,
                    is_high_risk: meta.is_high_risk,
                    is_constitutional: meta.is_constitutional,
                };
                let vetoers: BTreeSet<String> = if entry.status == AdrLifecycleStatus::Active {
                    meta.verified_vetoers.iter().cloned().collect()
                } else {
                    BTreeSet::new()
                };
                let audit = verify_adr_lifecycle_entry_against_policy(
                    reg,
                    &ledger.ledger_id,
                    entry_uid,
                    entry,
                    bound,
                    &target,
                    lock_floor,
                    &vetoers,
                    now_iso,
                )
                .map_err(|e| tamper_err(format!("POLICY_TAMPER_DETECTED: {e}")))?;
                if !audit.verdict.is_approved() {
                    return Err(tamper_err(format!(
                        "POLICY_TAMPER_DETECTED: lifecycle ledger entry `{entry_uid}` failed verification: {}",
                        audit.verdict.reason().unwrap_or("denied")
                    )));
                }
                true
            } else if entry.status == AdrLifecycleStatus::Deprecated
                && let Some(na) = non_active_meta.get(&entry_upper)
            {
                let lock_floor = policy_lock_opt
                    .map(|l| effective_quorum_floor(&l.effective_controls, na.is_high_risk))
                    .unwrap_or(1);
                let target = DecisionScopeTarget {
                    path_globs: &na.path_globs,
                    risk_tags: &na.risk_tags,
                    is_high_risk: na.is_high_risk,
                    is_constitutional: false,
                };
                let empty_vetoers = BTreeSet::new();
                let audit = verify_adr_lifecycle_entry_against_policy(
                    reg,
                    &ledger.ledger_id,
                    entry_uid,
                    entry,
                    &na.target_bound_digest,
                    &target,
                    lock_floor,
                    &empty_vetoers,
                    now_iso,
                )
                .map_err(|e| tamper_err(format!("POLICY_TAMPER_DETECTED: {e}")))?;
                if !audit.verdict.is_approved() {
                    return Err(tamper_err(format!(
                        "POLICY_TAMPER_DETECTED: lifecycle ledger entry `{entry_uid}` failed verification: {}",
                        audit.verdict.reason().unwrap_or("denied")
                    )));
                }
                true
            } else if entry.status == AdrLifecycleStatus::Active
                && (blocked_upper.contains(&entry_upper)
                    || non_active_meta.contains_key(&entry_upper))
            {
                // Rotated-signer, vetoed, or `local_only` ADR already excluded from the public
                // portal (`blocked_uids`): keep it excluded without aborting the portal build.
                continue;
            } else {
                return Err(tamper_err(format!(
                    "POLICY_TAMPER_DETECTED: lifecycle ledger entry `{entry_uid}` has no matching verified ADR"
                )));
            }
        } else {
            solo_ledger_verified
        };

        if !verified {
            // Unpinned stateless solo portal: `_cortex/adr_lifecycle.json` is Tier-1 protected;
            // apply `status: deprecated` strictly monotonically to suppress `UNVERIFIED_STAMP_ONLY`
            // solo Markdown items without modifying `blocked_uids`, SQLite-verified rows, or
            // applying `Active` badges.
            if maintainers_opt.is_none() && entry.status == AdrLifecycleStatus::Deprecated {
                out.retain(|item| {
                    !(item.epistemic_status == "UNVERIFIED_STAMP_ONLY"
                        && item.uid.eq_ignore_ascii_case(entry_uid))
                });
            }
            continue;
        }
        if entry.status == AdrLifecycleStatus::Deprecated {
            blocked_uids.insert(entry_upper);
            out.retain(|item| !item.uid.eq_ignore_ascii_case(entry_uid));
        } else if let Some(item) = out
            .iter_mut()
            .find(|item| item.uid.eq_ignore_ascii_case(entry_uid))
        {
            item.last_reviewed_at = entry.last_reviewed_at.clone();
            item.contest_status =
                (entry.contest_status == AdrContestStatus::Contested).then(|| "contested".to_string());
        }
    }
    Ok(())
}
