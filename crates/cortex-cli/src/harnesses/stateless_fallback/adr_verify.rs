//! Offline verified Markdown ADR loading, multi-sig/RBAC/veto verification, and
//! pre-truncation `amended_by` resolution for stateless fallback (`H12`, `ADR-0004`, `ADR-20261222-BD73E9`).

#![forbid(unsafe_code)]

use crate::adr::split_markdown_frontmatter;
use crate::harnesses::io_safe::{read_regular_utf8_nofollow, verify_dir_chain_nofollow};
use crate::ipc::constant_time_eq;
use crate::xml_envelope::{RecallNodeItem, RevokedDecisionItem};
use cortex_core::adr_lifecycle::sigs::verify_adr_lifecycle_entry_against_policy;
use cortex_core::adr_lifecycle::{
    AdrContestStatus, AdrLifecycleStatus, load_adr_lifecycle_ledger_nofollow_with_raw,
};
use cortex_core::retrieval::is_review_horizon_due_with_last_reviewed;
use cortex_core::{
    DecisionScopeTarget, EpistemicStatus, MaintainersRegistry, PolicyLockfile, Reversibility,
    Sensitivity, adr_frontmatter_signing_digest, effective_quorum_floor,
    extract_path_globs_from_text, parse_markdown_adr, verify_adr_signatures_against_policy,
};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;

pub(super) struct VerifiedOfflineAdr {
    pub(super) item: RecallNodeItem,
    pub(super) verified_approvers: Vec<String>,
    pub(super) verified_vetoers: Vec<String>,
    pub(super) path_globs: Vec<String>,
    pub(super) risk_tags: Vec<String>,
    pub(super) is_high_risk: bool,
    pub(super) is_constitutional: bool,
    pub(super) amends: Vec<String>,
    pub(super) supersedes: Vec<String>,
    pub(super) exclude_path_globs: Vec<String>,
    pub(super) review_horizon_days: i64,
    pub(super) target_bound_digest: String,
}

/// Digest-verified, non-`local_only`, non-`CONSTITUTIONAL` Markdown ADR that failed active
/// approval (e.g. due to maintainer veto or rotated original signer), retained strictly for
/// verifying `status: deprecated` entries in `_cortex/adr_lifecycle.json` (`ADR-20261222-9807F7`).
pub(super) struct OfflineDeprecatedLookup {
    pub(super) uid: String,
    pub(super) title: String,
    pub(super) body: String,
    pub(super) sensitivity: String,
    pub(super) path_globs: Vec<String>,
    pub(super) risk_tags: Vec<String>,
    pub(super) is_high_risk: bool,
    pub(super) target_bound_digest: String,
}

pub(super) struct OfflineRevokedCandidate {
    pub(super) item: RevokedDecisionItem,
    pub(super) path_globs: Vec<String>,
    pub(super) updated_at: String,
}

enum ParsedOfflineAdr {
    Active(Box<VerifiedOfflineAdr>),
    NonActiveLookup(OfflineDeprecatedLookup),
    SkippedLocalOnly(String),
    Skipped,
}

fn verify_stamped_adr_markdown_with_policy(
    reg: &MaintainersRegistry,
    policy_lock_opt: Option<&PolicyLockfile>,
    now_iso: &str,
    raw: &str,
    fallback_stem: &str,
) -> ParsedOfflineAdr {
    let (_, raw_body_after_fm) = split_markdown_frontmatter(raw);
    let Ok(parsed) = parse_markdown_adr(raw) else {
        return ParsedOfflineAdr::Skipped;
    };
    let sb = parsed
        .frontmatter
        .stamped_blake3
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let cs = parsed
        .frontmatter
        .cortex_stamp
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let (Some(a), Some(b)) = (sb, cs)
        && !constant_time_eq(
            a.to_ascii_lowercase().as_bytes(),
            b.to_ascii_lowercase().as_bytes(),
        )
    {
        return ParsedOfflineAdr::Skipped;
    }
    let Some(stamp) = cs
        .or(sb)
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    else {
        return ParsedOfflineAdr::Skipped;
    };
    let stamp_lower = stamp.to_ascii_lowercase();

    let canonical_body = raw_body_after_fm.trim();
    let hash_canonical = blake3::hash(canonical_body.as_bytes()).to_hex();
    let hash_parsed = blake3::hash(parsed.body.trim().as_bytes()).to_hex();
    let hash_trimmed_start =
        blake3::hash(raw_body_after_fm.trim_start_matches(['\r', '\n']).as_bytes()).to_hex();
    if !constant_time_eq(stamp_lower.as_bytes(), hash_canonical.as_str().as_bytes())
        && !constant_time_eq(stamp_lower.as_bytes(), hash_parsed.as_str().as_bytes())
        && !constant_time_eq(
            stamp_lower.as_bytes(),
            hash_trimmed_start.as_str().as_bytes(),
        )
    {
        return ParsedOfflineAdr::Skipped;
    }

    // Always reject `Constitutional` and `Provisional` in Markdown ADRs; axioms come strictly from `_genesis/constitution.yaml`.
    let Some(status) = parsed.frontmatter.epistemic_status else {
        return ParsedOfflineAdr::Skipped;
    };
    let uid = parsed
        .frontmatter
        .uid
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("ADR-{}", fallback_stem.to_ascii_uppercase()));
    let sens = parsed
        .frontmatter
        .sensitivity
        .unwrap_or(Sensitivity::LocalOnly);
    if sens == Sensitivity::LocalOnly {
        // Fail-closed `cloud_llm` privacy wall (`H12`): record UID so a `local_only` entry in
        // `_cortex/adr_lifecycle.json` is silently excluded without bricking public offline recall.
        return ParsedOfflineAdr::SkippedLocalOnly(uid);
    }

    let frontmatter_globs = if !parsed.frontmatter.path_globs.is_empty() {
        parsed.frontmatter.path_globs.clone()
    } else {
        parsed
            .raw_frontmatter_yaml
            .as_deref()
            .map(extract_path_globs_from_text)
            .unwrap_or_default()
    };
    let is_constitutional = parsed.frontmatter.epistemic_status
        == Some(EpistemicStatus::Constitutional)
        || parsed.frontmatter.node_type == Some(cortex_core::NodeType::Axiom)
        || parsed
            .frontmatter
            .risk_tags
            .iter()
            .any(|t| t.eq_ignore_ascii_case("constitutional"));
    if is_constitutional {
        return ParsedOfflineAdr::Skipped;
    }
    let is_high_risk = parsed.frontmatter.node_type == Some(cortex_core::NodeType::Axiom)
        || parsed
            .frontmatter
            .reversibility
            .unwrap_or(Reversibility::OneWayDoor)
            == Reversibility::OneWayDoor;
    let lock_quorum_floor = policy_lock_opt
        .map(|l| effective_quorum_floor(&l.effective_controls, is_high_risk))
        .unwrap_or(1);
    let target = DecisionScopeTarget {
        path_globs: &frontmatter_globs,
        risk_tags: &parsed.frontmatter.risk_tags,
        is_high_risk,
        is_constitutional: false,
    };
    let bound_digest = adr_frontmatter_signing_digest(&parsed.frontmatter, &stamp_lower);
    if let Some(claimed_bound) = parsed
        .frontmatter
        .cortex_bound_blake3
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !constant_time_eq(
            claimed_bound.to_ascii_lowercase().as_bytes(),
            bound_digest.as_bytes(),
        )
    {
        return ParsedOfflineAdr::Skipped;
    }

    let title = parsed
        .frontmatter
        .title
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            parsed
                .body
                .lines()
                .find_map(|l| l.trim().strip_prefix("# "))
                .unwrap_or(&uid)
                .to_string()
        });
    let has_any_sig = parsed
        .frontmatter
        .cortex_sig
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || !parsed.frontmatter.cortex_sigs.is_empty();

    if status != EpistemicStatus::HumanVerified {
        return ParsedOfflineAdr::Skipped;
    }
    if !has_any_sig {
        return ParsedOfflineAdr::NonActiveLookup(OfflineDeprecatedLookup {
            uid,
            title,
            body: parsed.body.trim().to_string(),
            sensitivity: sens.as_str().to_string(),
            path_globs: frontmatter_globs,
            risk_tags: parsed.frontmatter.risk_tags,
            is_high_risk,
            target_bound_digest: bound_digest,
        });
    }

    let audit = verify_adr_signatures_against_policy(
        reg,
        &uid,
        &bound_digest,
        parsed.frontmatter.cortex_sig.as_deref(),
        parsed.frontmatter.cortex_signer.as_deref(),
        &parsed.frontmatter.cortex_sigs,
        &target,
        lock_quorum_floor,
        now_iso,
    );
    if !audit.verdict.is_approved() {
        return ParsedOfflineAdr::NonActiveLookup(OfflineDeprecatedLookup {
            uid,
            title,
            body: parsed.body.trim().to_string(),
            sensitivity: sens.as_str().to_string(),
            path_globs: frontmatter_globs,
            risk_tags: parsed.frontmatter.risk_tags,
            is_high_risk,
            target_bound_digest: bound_digest,
        });
    }

    let rev = parsed
        .frontmatter
        .reversibility
        .map(|r| r.as_str().to_string())
        .unwrap_or_else(|| "one_way_door".to_string());

    let valid_from = parsed
        .frontmatter
        .valid_from
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            parsed
                .frontmatter
                .stamped_at
                .filter(|s| !s.trim().is_empty())
        });
    let review_horizon_days = parsed.frontmatter.review_horizon_days.unwrap_or(180);

    ParsedOfflineAdr::Active(Box::new(VerifiedOfflineAdr {
        item: RecallNodeItem {
            uid,
            node_type: "Decision".to_string(),
            title,
            body: parsed.body.trim().to_string(),
            epistemic_status: status.as_str().to_string(),
            reversibility: rev,
            sensitivity: sens.as_str().to_string(),
            omitted_clauses: 0,
            valid_from,
            review_due: false,
            amended_by: Vec::new(),
            conflicts_with: Vec::new(),
            last_reviewed_at: None,
            contest_status: None,
        },
        verified_approvers: audit.verified_approvers.into_iter().collect(),
        verified_vetoers: audit.verified_vetoers.into_iter().collect(),
        path_globs: frontmatter_globs,
        risk_tags: parsed.frontmatter.risk_tags,
        is_high_risk,
        is_constitutional: false,
        amends: parsed.frontmatter.amends,
        supersedes: parsed.frontmatter.supersedes,
        exclude_path_globs: parsed.frontmatter.exclude_path_globs,
        review_horizon_days,
        target_bound_digest: bound_digest,
    }))
}

pub(super) struct OfflineAdrScanState {
    pub(super) active: Vec<VerifiedOfflineAdr>,
    pub(super) non_active_lookup: HashMap<String, OfflineDeprecatedLookup>,
    pub(super) skipped_local_only_upper: HashSet<String>,
    pub(super) seen_upper_uids: HashSet<String>,
    pub(super) duplicate_uids: Vec<String>,
}

impl OfflineAdrScanState {
    pub(super) fn new() -> Self {
        Self {
            active: Vec::new(),
            non_active_lookup: HashMap::new(),
            skipped_local_only_upper: HashSet::new(),
            seen_upper_uids: HashSet::new(),
            duplicate_uids: Vec::new(),
        }
    }
}

pub(super) fn collect_stamped_adrs_in_dir(
    ws: &Path,
    rel: &[&str],
    reg: &MaintainersRegistry,
    policy_lock_opt: Option<&PolicyLockfile>,
    now_iso: &str,
    state: &mut OfflineAdrScanState,
) {
    if !matches!(verify_dir_chain_nofollow(ws, rel), Ok(true)) {
        return;
    }
    let dir = rel.iter().fold(ws.to_path_buf(), |p, seg| p.join(seg));
    let Ok(entries) = fs::read_dir(&dir) else {
        return;
    };
    let mut md_paths: Vec<_> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
        })
        .collect();
    md_paths.sort();

    for path in md_paths.into_iter().take(512) {
        if let Ok(raw) = read_regular_utf8_nofollow(&path, 256 * 1024, "stateless ADR") {
            let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("adr");
            match verify_stamped_adr_markdown_with_policy(
                reg,
                policy_lock_opt,
                now_iso,
                &raw,
                stem,
            ) {
                ParsedOfflineAdr::Active(adr_box) => {
                    let adr = *adr_box;
                    let upper = adr.item.uid.to_ascii_uppercase();
                    if !state.seen_upper_uids.insert(upper) {
                        state.duplicate_uids.push(adr.item.uid.clone());
                    }
                    state.active.push(adr);
                }
                ParsedOfflineAdr::NonActiveLookup(entry) => {
                    let upper = entry.uid.to_ascii_uppercase();
                    if !state.seen_upper_uids.insert(upper.clone()) {
                        state.duplicate_uids.push(entry.uid.clone());
                    }
                    state.non_active_lookup.insert(upper, entry);
                }
                ParsedOfflineAdr::SkippedLocalOnly(uid) => {
                    state
                        .skipped_local_only_upper
                        .insert(uid.to_ascii_uppercase());
                }
                ParsedOfflineAdr::Skipped => {}
            }
        }
    }
}

/// Verify `_cortex/adr_lifecycle.json` fail-closed against on-disk team ADRs, remove verified
/// `Deprecated` entries from `state.active` into `Vec<OfflineRevokedCandidate>`, apply verified
/// `Active` metadata (`last_reviewed_at`, `contest_status`), and compute real offline `review_due`.
pub(super) fn apply_offline_lifecycle_ledger(
    ws: &Path,
    state: &mut OfflineAdrScanState,
    reg: &MaintainersRegistry,
    policy_lock_opt: Option<&PolicyLockfile>,
    now_iso: &str,
) -> Result<Vec<OfflineRevokedCandidate>, String> {
    let loaded = load_adr_lifecycle_ledger_nofollow_with_raw(ws)
        .map_err(|e| format!("POLICY_TAMPER_DETECTED: failed reading `_cortex/adr_lifecycle.json`: {e}"))?;

    let mut revoked_out = Vec::new();
    if let Some((ledger, _, _)) = loaded {
        if !state.duplicate_uids.is_empty() {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: duplicate ADR UID(s) in workspace: {}",
                state.duplicate_uids.join(", ")
            ));
        }
        let mut deprecated_upper: HashSet<String> = HashSet::new();
        let mut active_updates: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
        let active_idx_by_upper: HashMap<String, usize> = state
            .active
            .iter()
            .enumerate()
            .map(|(idx, a)| (a.item.uid.to_ascii_uppercase(), idx))
            .collect();

        for (uid, entry) in &ledger.entries {
            let upper = uid.to_ascii_uppercase();
            if state.skipped_local_only_upper.contains(&upper) {
                // `H12` `local_only` ADR: never leak and never falsely brick public offline recall.
                continue;
            }
            if let Some(&idx) = active_idx_by_upper.get(&upper) {
                let adr = &state.active[idx];
                let lock_floor = policy_lock_opt
                    .map(|l| effective_quorum_floor(&l.effective_controls, adr.is_high_risk))
                    .unwrap_or(1);
                let target = DecisionScopeTarget {
                    path_globs: &adr.path_globs,
                    risk_tags: &adr.risk_tags,
                    is_high_risk: adr.is_high_risk,
                    is_constitutional: adr.is_constitutional,
                };
                let vetoers: BTreeSet<String> = if entry.status == AdrLifecycleStatus::Active {
                    adr.verified_vetoers.iter().cloned().collect()
                } else {
                    BTreeSet::new()
                };
                let audit = verify_adr_lifecycle_entry_against_policy(
                    reg,
                    &ledger.ledger_id,
                    uid,
                    entry,
                    &adr.target_bound_digest,
                    &target,
                    lock_floor,
                    &vetoers,
                    now_iso,
                )
                .map_err(|e| format!("POLICY_TAMPER_DETECTED: {e}"))?;
                if !audit.verdict.is_approved() {
                    return Err(format!(
                        "POLICY_TAMPER_DETECTED: lifecycle ledger entry `{uid}` failed quorum/policy verification: {}",
                        audit.verdict.reason().unwrap_or("denied")
                    ));
                }
                if entry.status == AdrLifecycleStatus::Deprecated {
                    deprecated_upper.insert(upper);
                    revoked_out.push(OfflineRevokedCandidate {
                        item: RevokedDecisionItem {
                            uid: adr.item.uid.clone(),
                            title: adr.item.title.clone(),
                            body: adr.item.body.clone(),
                            sensitivity: adr.item.sensitivity.clone(),
                            superseded_by: entry.superseded_by.clone(),
                            revocation_kind: entry.revocation_kind.map(|k| k.as_str().to_string()),
                        },
                        path_globs: adr.path_globs.clone(),
                        updated_at: entry.updated_at.clone(),
                    });
                } else {
                    let contest = (entry.contest_status == AdrContestStatus::Contested)
                        .then(|| "contested".to_string());
                    active_updates.insert(upper, (entry.last_reviewed_at.clone(), contest));
                }
            } else if entry.status == AdrLifecycleStatus::Deprecated
                && let Some(lookup) = state.non_active_lookup.get(&upper)
            {
                let lock_floor = policy_lock_opt
                    .map(|l| effective_quorum_floor(&l.effective_controls, lookup.is_high_risk))
                    .unwrap_or(1);
                let target = DecisionScopeTarget {
                    path_globs: &lookup.path_globs,
                    risk_tags: &lookup.risk_tags,
                    is_high_risk: lookup.is_high_risk,
                    is_constitutional: false,
                };
                let empty_vetoers = BTreeSet::new();
                let audit = verify_adr_lifecycle_entry_against_policy(
                    reg,
                    &ledger.ledger_id,
                    uid,
                    entry,
                    &lookup.target_bound_digest,
                    &target,
                    lock_floor,
                    &empty_vetoers,
                    now_iso,
                )
                .map_err(|e| format!("POLICY_TAMPER_DETECTED: {e}"))?;
                if !audit.verdict.is_approved() {
                    return Err(format!(
                        "POLICY_TAMPER_DETECTED: lifecycle ledger entry `{uid}` failed quorum/policy verification: {}",
                        audit.verdict.reason().unwrap_or("denied")
                    ));
                }
                revoked_out.push(OfflineRevokedCandidate {
                    item: RevokedDecisionItem {
                        uid: lookup.uid.clone(),
                        title: lookup.title.clone(),
                        body: lookup.body.clone(),
                        sensitivity: lookup.sensitivity.clone(),
                        superseded_by: entry.superseded_by.clone(),
                        revocation_kind: entry.revocation_kind.map(|k| k.as_str().to_string()),
                    },
                    path_globs: lookup.path_globs.clone(),
                    updated_at: entry.updated_at.clone(),
                });
            } else if entry.status == AdrLifecycleStatus::Active
                && state.non_active_lookup.contains_key(&upper)
            {
                // Rotated-signer or vetoed `.md` ADR is already excluded from `state.active`;
                // keep it excluded without aborting all offline recall.
                continue;
            } else {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: lifecycle ledger entry `{uid}` references missing, local_only, constitutional, or unverified ADR"
                ));
            }
        }

        state
            .active
            .retain(|adr| !deprecated_upper.contains(&adr.item.uid.to_ascii_uppercase()));
        for adr in &mut state.active {
            if let Some((lr, cs)) = active_updates.get(&adr.item.uid.to_ascii_uppercase()) {
                adr.item.last_reviewed_at = lr.clone();
                adr.item.contest_status = cs.clone();
            }
        }
    }

    for adr in &mut state.active {
        if let Some(vf) = adr.item.valid_from.as_deref() {
            adr.item.review_due = is_review_horizon_due_with_last_reviewed(
                vf,
                adr.item.last_reviewed_at.as_deref(),
                adr.review_horizon_days,
                Some(now_iso),
            );
        }
    }

    Ok(revoked_out)
}

/// Resolve `H12`-filtered `amended_by` annotations across ALL verified non-`local_only` ADRs
/// BEFORE keyword scoring and `truncate(8)`, enforcing offline `ADR-0004` `src ∪ dst` RBAC with
/// `dst`'s own quorum floor and rejecting `CONSTITUTIONAL`, self-amendment, and `amends ∩ supersedes`.
pub(super) fn resolve_offline_amended_by(
    adrs: &mut [VerifiedOfflineAdr],
    reg: &MaintainersRegistry,
    policy_lock_opt: Option<&PolicyLockfile>,
    now_iso: &str,
) {
    let idx_by_uid: HashMap<&str, usize> = adrs
        .iter()
        .enumerate()
        .map(|(i, a)| (a.item.uid.as_str(), i))
        .collect();
    let mut incoming: HashMap<String, Vec<(Option<String>, String, String)>> = HashMap::new();
    for src in adrs.iter() {
        for raw_dst in &src.amends {
            let dst_uid = raw_dst.trim();
            if dst_uid.is_empty()
                || src.item.uid.eq_ignore_ascii_case(dst_uid)
                || src
                    .supersedes
                    .iter()
                    .any(|s| s.trim().eq_ignore_ascii_case(dst_uid))
            {
                continue;
            }
            let Some(&dst_idx) = idx_by_uid.get(dst_uid) else {
                continue;
            };
            let dst = &adrs[dst_idx];
            if dst.is_constitutional
                || dst.item.epistemic_status != "HUMAN_VERIFIED"
                || dst
                    .supersedes
                    .iter()
                    .any(|s| s.trim().eq_ignore_ascii_case(&src.item.uid))
            {
                continue;
            }
            let dst_floor = policy_lock_opt
                .map(|l| effective_quorum_floor(&l.effective_controls, dst.is_high_risk))
                .unwrap_or(1);
            let dst_target = DecisionScopeTarget {
                path_globs: &dst.path_globs,
                risk_tags: &dst.risk_tags,
                is_high_risk: dst.is_high_risk,
                is_constitutional: false,
            };
            let mut vetoers = src.verified_vetoers.clone();
            for v in &dst.verified_vetoers {
                if !vetoers.iter().any(|e| e == v) {
                    vetoers.push(v.clone());
                }
            }
            if reg
                .evaluate_decision_signatures(
                    &dst_target,
                    dst_floor,
                    now_iso,
                    &src.verified_approvers,
                    &vetoers,
                )
                .is_approved()
            {
                incoming.entry(dst.item.uid.clone()).or_default().push((
                    src.item.valid_from.clone(),
                    src.item.uid.clone(),
                    src.item.title.clone(),
                ));
            }
        }
    }
    for adr in adrs.iter_mut() {
        if let Some(mut list) = incoming.remove(&adr.item.uid) {
            list.sort_by(|a, b| {
                let ka = a
                    .0
                    .as_deref()
                    .and_then(cortex_core::util::parse_canonical_utc_sort_key);
                let kb = b
                    .0
                    .as_deref()
                    .and_then(cortex_core::util::parse_canonical_utc_sort_key);
                kb.cmp(&ka).then_with(|| a.1.cmp(&b.1))
            });
            let mut seen = HashSet::new();
            for (_, uid, title) in list {
                if seen.insert(uid.clone()) {
                    adr.item
                        .amended_by
                        .push(cortex_core::format_amended_by_entry(&uid, &title));
                    if adr.item.amended_by.len() >= 3 {
                        break;
                    }
                }
            }
        }
    }
}
