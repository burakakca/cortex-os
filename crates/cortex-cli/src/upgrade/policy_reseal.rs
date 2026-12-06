//! Step 4b `policy.lock.json` schema upgrade (`v1.0`/`v1.1`/`v1.2` -> `v1.3`) and monotonic
//! post-apply re-seal helper (`H10`, `ADR-0003`, `ADR-0011`, `ADR-0018`, `ADR-0020`, `ADR-0021`).

#![forbid(unsafe_code)]

use crate::upgrade::journal::UpgradeJournal;
use crate::upgrade::read_regular_bytes_nofollow;
use crate::upgrade::types::UpgradeError;
use crate::upgrade::validators::is_policy_lock_sealed_path_norm;
use cortex_core::{UpgradePolicyLockState, sha256_hex};
use std::path::Path;

/// Execute Step 4b non-destructive `policy.lock.json` upgrade/re-seal whenever a legacy `v1.0`
/// lockfile is present OR Step 4 modified any `policy.lock.json`-sealed artifact (or crash-resumed
/// between Step 4 and Step 4b).
pub(super) fn apply_policy_lock_reseal_step4b(
    workspace: &Path,
    pre_upgrade_policy_lock: Option<UpgradePolicyLockState>,
    resumed_pre_4b_lock: bool,
    updated_files: &mut Vec<String>,
    journal: &mut UpgradeJournal,
) -> Result<(), UpgradeError> {
    let modified_lock_sealed_artifact = resumed_pre_4b_lock
        || updated_files
            .iter()
            .any(|rel| is_policy_lock_sealed_path_norm(rel));
    let lock_to_reseal = match pre_upgrade_policy_lock {
        Some(UpgradePolicyLockState::LegacyV1(lock)) => Some(lock),
        Some(UpgradePolicyLockState::CurrentV1_1(lock)) if modified_lock_sealed_artifact => {
            Some(lock)
        }
        Some(UpgradePolicyLockState::CurrentV1_1(_)) | None => None,
    };
    let Some(existing_lock) = lock_to_reseal else {
        return Ok(());
    };

    if resumed_pre_4b_lock || updated_files.iter().any(|p| p == "_genesis/constitution.yaml") {
        let (merged_const, _) = cortex_core::Constitution::load_from_workspace(workspace)
            .map_err(|e| {
                UpgradeError::PolicyTamper(format!(
                    "POLICY_TAMPER_DETECTED: failed reloading merged `_genesis/constitution.yaml`: {e}"
                ))
            })?;
        let axiom_violations = cortex_core::check_required_axioms(
            &existing_lock.effective_controls,
            &merged_const,
        );
        if !axiom_violations.is_empty() {
            return Err(UpgradeError::PolicyTamper(format!(
                "POLICY_TAMPER_DETECTED: merged constitution violates locked required axioms: {}",
                axiom_violations.join("; ")
            )));
        }
    }

    let mut effective = existing_lock.effective_controls.clone();
    let mut parent_floor = existing_lock.parent_controls_floor.clone();
    if existing_lock.schema_version.trim() != cortex_core::POLICY_LOCK_SCHEMA_VERSION {
        effective.materialize_v1_3_defaults();
        if let Some(ref mut floor) = parent_floor {
            floor.materialize_v1_3_defaults();
        }
    }
    let preserved_controls = cortex_core::merge_policy_ratchet(&effective, &effective).map_err(|v| {
        UpgradeError::PolicyTamper(format!("POLICY_RATCHET_VIOLATION: {}", v.join("; ")))
    })?;
    let resealed_lock = cortex_core::compute_policy_lock_with_parent_floor(
        workspace,
        &preserved_controls,
        &existing_lock.hierarchy,
        parent_floor.as_ref(),
    )
    .map_err(UpgradeError::PolicyTamper)?;
    cortex_core::write_policy_lock_nofollow(workspace, &resealed_lock)
        .map_err(|e| UpgradeError::UsageOrIo(format!("failed upgrading policy.lock.json: {e}")))?;

    let lock_bytes = read_regular_bytes_nofollow(
        &workspace.join(cortex_core::POLICY_LOCK_FILENAME),
        cortex_core::MAX_POLICY_LOCK_BYTES as u64,
    )
    .map_err(|e| UpgradeError::UsageOrIo(format!("failed hashing upgraded policy.lock.json: {e}")))?;
    journal.applied_files.insert(
        cortex_core::POLICY_LOCK_FILENAME.to_string(),
        sha256_hex(&lock_bytes),
    );
    updated_files.push(cortex_core::POLICY_LOCK_FILENAME.to_string());
    Ok(())
}
