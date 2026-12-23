//! Commit-endpoint-pure, anti-rollback/anti-deletion verification of `_cortex/adr_lifecycle.json`
//! for `cortex ci-check` (`ADR-20261222-9807F7` §2.1).
//!
//! - Commit-to-commit diff mode reads `_cortex/adr_lifecycle.json`, `_genesis/maintainers.toml`,
//!   `policy.lock.json`, and target ADRs strictly from Git objects (`GitBatchBlobReader`) /
//!   `--policy-dir`, NEVER `/workspace`.
//! - Local `pre-commit` (`is_local_worktree_head_check`) inspects staged index and worktree
//!   against `HEAD` and gates `AWAITING_CO_SIGNERS` strictly off `head_is_tree`.
//! - Team repos fail closed unconditionally (`EXIT 78`, ignoring `--policy-approved`) on
//!   unsigned, tampered, empty, deleted, replayed, or under-quorum ledgers.

#![forbid(unsafe_code)]

use super::adr_lifecycle_git::{
    ParsedCiTargetAdr, check_cortex_dir_entry_in_git, collect_git_adrs_by_uid,
    collect_git_vetoers, collect_staged_adrs_by_uid, collect_worktree_adrs_by_uid,
    load_base_constitution_axiom_ids, load_ledger_from_git, read_staged_lifecycle_ledger,
    tamper_err,
};
use super::git_batch::GitBatchBlobReader;
use super::policy_lock::{MaintainersLookup, load_base_maintainers_registry};
use crate::commands::common::read_nofollow_utf8_bounded;
use cortex_core::adr_lifecycle::{
    ADR_LIFECYCLE_LEDGER_REL_PATH, AdrLifecycleLedger, AdrLifecycleStatus, LedgerTransitionKind,
    load_adr_lifecycle_ledger_nofollow_with_raw, validate_lifecycle_ledger_transition,
    verify_adr_lifecycle_entry_against_policy_with_strict_base,
};
use cortex_core::maintainers::{
    DecisionScopeTarget, MaintainersRegistry, verify_adr_signatures_against_policy,
};
use cortex_core::policy_ratchet::{PolicyLockfile, effective_quorum_floor};
use cortex_core::schema::EpistemicStatus;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

pub(super) struct VerifyAdrLifecycleDiffInput<'a> {
    pub workspace: &'a Path,
    pub effective_base: &'a str,
    pub head_oid: &'a str,
    pub is_local_worktree_head_check: bool,
    pub policy_dir: Option<&'a Path>,
    pub base_lock: Option<&'a PolicyLockfile>,
    pub touched_paths: &'a BTreeSet<String>,
    pub gitignored_hard_hits: &'a BTreeSet<String>,
    pub now_iso: &'a str,
}

#[derive(Debug, Default)]
pub(super) struct AdrLifecycleCiOutcome {
    pub exempt_canonical_ledger: bool,
    pub policy_warnings: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
fn verify_team_ledger_transition(
    reg: &MaintainersRegistry,
    base_lock: Option<&PolicyLockfile>,
    base_ledger: Option<&AdrLifecycleLedger>,
    head_ledger: &AdrLifecycleLedger,
    base_adrs: &HashMap<String, Vec<ParsedCiTargetAdr>>,
    head_adrs: &HashMap<String, Vec<ParsedCiTargetAdr>>,
    allow_precommit_awaiting: bool,
    now_iso: &str,
) -> Result<Vec<String>, (u8, String)> {
    let kind = validate_lifecycle_ledger_transition(base_ledger, head_ledger).map_err(tamper_err)?;
    let uids_to_verify: BTreeSet<String> = match kind {
        LedgerTransitionKind::Unchanged => return Ok(Vec::new()),
        LedgerTransitionKind::PureCoSign { co_signed_uids } => co_signed_uids,
        LedgerTransitionKind::SemanticChange {
            added_uids,
            modified_uids,
        } => added_uids.into_iter().chain(modified_uids).collect(),
    };

    let mut warnings = Vec::new();
    for uid in &uids_to_verify {
        let entry = head_ledger
            .entries
            .get(uid)
            .ok_or_else(|| tamper_err(format!("missing lifecycle entry `{uid}`")))?;
        let up = uid.to_ascii_uppercase();
        let Some(head_matches) = head_adrs.get(&up) else {
            return Err(tamper_err(format!(
                "lifecycle ledger entry `{uid}` does not match any ADR in `docs/adr/` or `_cortex/decisions/`"
            )));
        };
        if head_matches.len() > 1 {
            return Err(tamper_err(format!(
                "ADR_DUPLICATE_UID: lifecycle ledger entry `{uid}` matches {} ADR files",
                head_matches.len()
            )));
        }
        let head_adr = &head_matches[0];
        if head_adr.uid != *uid {
            return Err(tamper_err(format!(
                "ADR_UID_COLLISION: lifecycle ledger key `{uid}` differs in casing from target ADR `{}`",
                head_adr.uid
            )));
        }
        let base_adr_opt = match base_adrs.get(&up) {
            None => None,
            Some(v) if v.len() == 1 => Some(&v[0]),
            Some(v) => {
                return Err(tamper_err(format!(
                    "ADR_DUPLICATE_UID: base tree contains {} ADR files matching lifecycle target `{uid}`",
                    v.len()
                )));
            }
        };

        // Reject CONSTITUTIONAL/Axiom if EITHER base or head classifies it as CONSTITUTIONAL.
        if head_adr.is_constitutional || base_adr_opt.is_some_and(|b| b.is_constitutional) {
            return Err(tamper_err(format!(
                "CONSTITUTIONAL_LIFECYCLE_FORBIDDEN: lifecycle ledger cannot target `{uid}`"
            )));
        }

        // Strictest union of base and head DecisionScopeTarget (exclude_path_globs NEVER subtracted).
        let mut union_globs = head_adr.path_globs.clone();
        let mut union_tags = head_adr.fm.risk_tags.clone();
        let mut union_high_risk = head_adr.is_high_risk;
        if let Some(base_adr) = base_adr_opt {
            for g in &base_adr.path_globs {
                if !union_globs.contains(g) {
                    union_globs.push(g.clone());
                }
            }
            for t in &base_adr.fm.risk_tags {
                if !union_tags.iter().any(|x| x.eq_ignore_ascii_case(t)) {
                    union_tags.push(t.clone());
                }
            }
            union_high_risk |= base_adr.is_high_risk;
        }
        let lock_floor = base_lock
            .map(|l| effective_quorum_floor(&l.effective_controls, union_high_risk))
            .unwrap_or(1);
        let union_scope = DecisionScopeTarget {
            path_globs: &union_globs,
            risk_tags: &union_tags,
            is_high_risk: union_high_risk,
            is_constitutional: false,
        };

        let Some(ref head_bound) = head_adr.bound_digest else {
            return Err(tamper_err(format!(
                "target ADR `{uid}` lacks a verified stamp/bound digest"
            )));
        };

        // Target ADR MUST be a sealed `HUMAN_VERIFIED` ADR (never a `PROVISIONAL` draft).
        if head_adr.fm.epistemic_status != Some(EpistemicStatus::HumanVerified) {
            return Err(tamper_err(format!(
                "target ADR `{uid}` is not a sealed HUMAN_VERIFIED ADR"
            )));
        }

        // Simultaneous target-ADR edit defense: newly added or edited targets MUST carry valid
        // maintainer approval (or a policy-effective maintainer veto when deprecating).
        // Reuse `adr_audit.verified_vetoers` when `target_changed` to avoid verifying veto sigs twice.
        let target_changed = base_adr_opt.is_none_or(|b| b.raw != head_adr.raw);
        let git_vetoers = if target_changed {
            let adr_audit = verify_adr_signatures_against_policy(
                reg,
                &head_adr.uid,
                head_bound,
                head_adr.fm.cortex_sig.as_deref(),
                head_adr.fm.cortex_signer.as_deref(),
                &head_adr.fm.cortex_sigs,
                &union_scope,
                lock_floor,
                now_iso,
            );
            let allowed_vetoed_dep =
                entry.status == AdrLifecycleStatus::Deprecated && adr_audit.verdict.is_vetoed();
            if !adr_audit.verdict.is_approved() && !allowed_vetoed_dep {
                return Err(tamper_err(format!(
                    "target ADR `{uid}` was added or modified in this diff without valid maintainer signatures"
                )));
            }
            adr_audit.verified_vetoers
        } else {
            collect_git_vetoers(reg, &head_adr.uid, head_adr, now_iso)
        };

        // Single-pass cryptographic verification: enforce EVERY newly appended signature verifies
        // (defeating garbage sig stuffing) AND compute full `ADR-0004` policy verdict in one pass.
        // Inherit `base_sigs` ONLY for pure co-signing on an unchanged `(revision, semantic_state)`.
        let base_sigs = base_ledger
            .and_then(|b| b.entries.get(uid))
            .filter(|be| {
                be.revision == entry.revision && be.semantic_state() == entry.semantic_state()
            })
            .map(|e| e.signatures.as_slice())
            .unwrap_or(&[]);
        let audit = verify_adr_lifecycle_entry_against_policy_with_strict_base(
            reg,
            &head_ledger.ledger_id,
            uid,
            entry,
            head_bound,
            &union_scope,
            lock_floor,
            &git_vetoers,
            now_iso,
            Some(base_sigs),
        )
        .map_err(tamper_err)?;

        if !audit.verdict.is_approved() {
            let req_q = audit.effective_policy.effective_min_quorum.max(lock_floor).max(1);
            let can_await = allow_precommit_awaiting
                && req_q > 1
                && !audit.verdict.is_vetoed()
                && !audit.verified_approvers.is_empty();
            if can_await {
                warnings.push(format!(
                    "AWAITING_CO_SIGNERS: `{ADR_LIFECYCLE_LEDGER_REL_PATH}` entry `{uid}` has {}/{req_q} verified maintainer signature(s); co-signing required before remote CI passes",
                    audit.verified_approvers.len()
                ));
            } else {
                return Err(tamper_err(format!(
                    "`{ADR_LIFECYCLE_LEDGER_REL_PATH}` entry `{uid}` failed maintainer quorum ({:?}, verified {}/{req_q})",
                    audit.verdict,
                    audit.verified_approvers.len()
                )));
            }
        }
    }

    Ok(warnings)
}

/// Verify `_cortex/adr_lifecycle.json` in diff mode (commit-to-commit, `--head-tree`, or local `pre-commit`).
pub(super) fn verify_adr_lifecycle_diff(
    batch: &mut GitBatchBlobReader,
    input: &VerifyAdrLifecycleDiffInput<'_>,
) -> Result<AdrLifecycleCiOutcome, (u8, String)> {
    // Reject any case-variant touched in diff immediately.
    for p in input.touched_paths {
        if p.eq_ignore_ascii_case(ADR_LIFECYCLE_LEDGER_REL_PATH)
            && p != ADR_LIFECYCLE_LEDGER_REL_PATH
        {
            return Err(tamper_err(format!(
                "case-colliding ADR lifecycle ledger path `{p}` in diff"
            )));
        }
    }

    check_cortex_dir_entry_in_git(batch, input.effective_base)?;
    if input.head_oid != input.effective_base {
        check_cortex_dir_entry_in_git(batch, input.head_oid)?;
    }

    let gitignored_ledger = input
        .gitignored_hard_hits
        .iter()
        .any(|p| p.eq_ignore_ascii_case(ADR_LIFECYCLE_LEDGER_REL_PATH));

    let base_ledger = load_ledger_from_git(batch, input.effective_base)?;

    // Local `pre-commit` / `pre-push` (`effective_base == head_oid && !head_is_tree && policy_dir.is_none()`):
    // inspect staged index + working tree against `HEAD`.
    if input.is_local_worktree_head_check {
        let (staged_opt, staged_present) = read_staged_lifecycle_ledger(batch, input.workspace)?;
        let wt_opt = load_adr_lifecycle_ledger_nofollow_with_raw(input.workspace)
            .map_err(|e| tamper_err(format!("invalid worktree `{ADR_LIFECYCLE_LEDGER_REL_PATH}`: {e}")))?
            .map(|(l, _, _)| l);

        if base_ledger.is_none() && staged_opt.is_none() && wt_opt.is_none() {
            return Ok(AdrLifecycleCiOutcome::default());
        }
        let maintainers = match load_base_maintainers_registry(batch, None, input.effective_base) {
            MaintainersLookup::Team(reg) => Some(reg),
            MaintainersLookup::SoloMissing => None,
            MaintainersLookup::Tampered(msg) => return Err(tamper_err(msg)),
        };
        let Some(reg) = maintainers else {
            // Solo local pre-commit: JSON/symlink validity already enforced above.
            return Ok(AdrLifecycleCiOutcome::default());
        };

        if base_ledger.is_some() && !staged_present {
            return Err(tamper_err(format!(
                "ADR_LIFECYCLE_DELETED: staged index removes `{ADR_LIFECYCLE_LEDGER_REL_PATH}`"
            )));
        }
        if base_ledger.is_some() && wt_opt.is_none() {
            return Err(tamper_err(format!(
                "ADR_LIFECYCLE_DELETED: working tree removes `{ADR_LIFECYCLE_LEDGER_REL_PATH}`"
            )));
        }

        let staged_changed = staged_opt
            .as_ref()
            .is_some_and(|s| base_ledger.as_ref() != Some(s));
        let wt_changed = wt_opt
            .as_ref()
            .is_some_and(|w| base_ledger.as_ref() != Some(w) && staged_opt.as_ref() != Some(w));
        if !staged_changed && !wt_changed {
            return Ok(AdrLifecycleCiOutcome {
                exempt_canonical_ledger: !gitignored_ledger,
                policy_warnings: Vec::new(),
            });
        }

        // Lazily load ONLY the ADR snapshots actually needed for changed ledger endpoints.
        let axioms = load_base_constitution_axiom_ids(batch, None, input.effective_base);
        let base_adrs = collect_git_adrs_by_uid(batch, input.effective_base, &axioms)?;
        let mut warnings = Vec::new();
        if staged_changed
            && let Some(ref staged) = staged_opt
        {
            let staged_adrs = collect_staged_adrs_by_uid(batch, input.workspace, &axioms)?;
            warnings.extend(verify_team_ledger_transition(
                &reg,
                input.base_lock,
                base_ledger.as_ref(),
                staged,
                &base_adrs,
                &staged_adrs,
                true,
                input.now_iso,
            )?);
        }
        if wt_changed
            && let Some(ref wt) = wt_opt
        {
            let wt_adrs = collect_worktree_adrs_by_uid(input.workspace, &axioms)?;
            warnings.extend(verify_team_ledger_transition(
                &reg,
                input.base_lock,
                base_ledger.as_ref(),
                wt,
                &base_adrs,
                &wt_adrs,
                true,
                input.now_iso,
            )?);
        }
        return Ok(AdrLifecycleCiOutcome {
            exempt_canonical_ledger: !gitignored_ledger,
            policy_warnings: warnings,
        });
    }

    // Commit-to-commit or `--head-tree` diff mode: Git objects ONLY (never `/workspace`).
    let touched_canonical = input
        .touched_paths
        .contains(ADR_LIFECYCLE_LEDGER_REL_PATH);
    let head_ledger = load_ledger_from_git(batch, input.head_oid)?;

    if base_ledger.is_none() && head_ledger.is_none() && !touched_canonical {
        return Ok(AdrLifecycleCiOutcome::default());
    }

    let maintainers =
        match load_base_maintainers_registry(batch, input.policy_dir, input.effective_base) {
            MaintainersLookup::Team(reg) => Some(reg),
            MaintainersLookup::SoloMissing => None,
            MaintainersLookup::Tampered(msg) => return Err(tamper_err(msg)),
        };

    let Some(reg) = maintainers else {
        // Solo mode: corrupt/symlink already failed above; stay HardTamper in `tampered_paths`.
        return Ok(AdrLifecycleCiOutcome {
            exempt_canonical_ledger: false,
            policy_warnings: Vec::new(),
        });
    };

    if base_ledger.is_some() && head_ledger.is_none() {
        return Err(tamper_err(format!(
            "ADR_LIFECYCLE_DELETED: `{ADR_LIFECYCLE_LEDGER_REL_PATH}` cannot be deleted or renamed away in a team repository"
        )));
    }
    let Some(ref head) = head_ledger else {
        return Ok(AdrLifecycleCiOutcome::default());
    };
    if base_ledger.as_ref() == Some(head) && !touched_canonical {
        return Ok(AdrLifecycleCiOutcome::default());
    }

    let axioms = load_base_constitution_axiom_ids(batch, input.policy_dir, input.effective_base);
    let base_adrs = collect_git_adrs_by_uid(batch, input.effective_base, &axioms)?;
    let head_adrs = collect_git_adrs_by_uid(batch, input.head_oid, &axioms)?;
    let warnings = verify_team_ledger_transition(
        &reg,
        input.base_lock,
        base_ledger.as_ref(),
        head,
        &base_adrs,
        &head_adrs,
        false, // NEVER relax quorum on commit-to-commit or `--head <TREE_OID>` / `--head-tree`!
        input.now_iso,
    )?;

    Ok(AdrLifecycleCiOutcome {
        exempt_canonical_ledger: !gitignored_ledger,
        policy_warnings: warnings,
    })
}

/// Verify `_cortex/adr_lifecycle.json` on an unborn `HEAD` (`execute_unborn_head_ci_check`).
pub(super) fn verify_adr_lifecycle_unborn(
    workspace: &Path,
    worktree_files: &[String],
    policy_dir: Option<&Path>,
    unborn_lock: Option<&PolicyLockfile>,
    tampered: &mut BTreeSet<String>,
    now_iso: &str,
) -> Result<Vec<String>, (u8, String)> {
    for rel in worktree_files {
        if rel.eq_ignore_ascii_case(ADR_LIFECYCLE_LEDGER_REL_PATH)
            && rel != ADR_LIFECYCLE_LEDGER_REL_PATH
        {
            return Err(tamper_err(format!(
                "case-colliding ADR lifecycle ledger path `{rel}` on unborn HEAD"
            )));
        }
    }
    let loaded = load_adr_lifecycle_ledger_nofollow_with_raw(workspace)
        .map_err(|e| tamper_err(format!("invalid `{ADR_LIFECYCLE_LEDGER_REL_PATH}` on unborn HEAD: {e}")))?;
    let Some((ledger, _raw, _digest)) = loaded else {
        return Ok(Vec::new());
    };

    // When `--policy-dir` is supplied, read `_genesis/maintainers.toml` and `_genesis/constitution.yaml`
    // strictly from `policy_dir` (never falling back to untrusted `workspace`).
    let trust_root = policy_dir.unwrap_or(workspace);
    let reg_opt = MaintainersRegistry::load_from_workspace_nofollow(trust_root)
        .map_err(|e| tamper_err(format!("failed loading `_genesis/maintainers.toml`: {e}")))?;
    let Some(reg) = reg_opt else {
        // Solo unborn HEAD: mark as tampered (requires `--policy-approved`).
        tampered.insert(ADR_LIFECYCLE_LEDGER_REL_PATH.to_string());
        return Ok(Vec::new());
    };

    let axioms: HashSet<String> = read_nofollow_utf8_bounded(
        &trust_root.join("_genesis").join("constitution.yaml"),
        64 * 1024,
    )
    .ok()
    .and_then(|raw| cortex_core::Constitution::from_yaml_str(&raw).ok())
            .map(|c| {
                c.axioms
                    .into_iter()
                    .map(|a| a.id.trim().to_ascii_uppercase())
                    .filter(|id| !id.is_empty())
                    .collect()
            })
            .unwrap_or_default();
    let empty_base = HashMap::new();
    let wt_adrs = collect_worktree_adrs_by_uid(workspace, &axioms)?;
    verify_team_ledger_transition(
        &reg,
        unborn_lock,
        None,
        &ledger,
        &empty_base,
        &wt_adrs,
        policy_dir.is_none(),
        now_iso,
    )
}
