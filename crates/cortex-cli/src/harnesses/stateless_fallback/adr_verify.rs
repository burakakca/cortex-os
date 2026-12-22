//! Offline verified Markdown ADR loading, multi-sig/RBAC/veto verification, and
//! pre-truncation `amended_by` resolution for stateless fallback (`H12`, `ADR-0004`, `ADR-20261222-BD73E9`).

#![forbid(unsafe_code)]

use crate::adr::split_markdown_frontmatter;
use crate::harnesses::io_safe::{read_regular_utf8_nofollow, verify_dir_chain_nofollow};
use crate::ipc::constant_time_eq;
use crate::xml_envelope::RecallNodeItem;
use cortex_core::{
    DecisionScopeTarget, EpistemicStatus, MaintainersRegistry, PolicyLockfile, Reversibility,
    Sensitivity, adr_frontmatter_signing_digest, effective_quorum_floor,
    extract_path_globs_from_text, parse_markdown_adr, verify_adr_signatures_against_policy,
};
use std::collections::{HashMap, HashSet};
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
}

fn verify_stamped_adr_markdown_with_policy(
    reg: &MaintainersRegistry,
    policy_lock_opt: Option<&PolicyLockfile>,
    now_iso: &str,
    raw: &str,
    fallback_stem: &str,
) -> Option<VerifiedOfflineAdr> {
    let (_, raw_body_after_fm) = split_markdown_frontmatter(raw);
    let parsed = parse_markdown_adr(raw).ok()?;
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
        return None;
    }
    let stamp = cs
        .or(sb)
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))?;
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
        return None;
    }

    // Always reject `Constitutional` and `Provisional` in Markdown ADRs; axioms come strictly from `_genesis/constitution.yaml`.
    let status = parsed.frontmatter.epistemic_status?;
    if status != EpistemicStatus::HumanVerified {
        return None;
    }
    let sens = parsed
        .frontmatter
        .sensitivity
        .unwrap_or(Sensitivity::LocalOnly);
    if sens == Sensitivity::LocalOnly {
        return None; // Fail-closed `cloud_llm` privacy wall (`H12`).
    }

    let has_any_sig = parsed
        .frontmatter
        .cortex_sig
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || !parsed.frontmatter.cortex_sigs.is_empty();
    if !has_any_sig {
        return None;
    }

    let uid = parsed
        .frontmatter
        .uid
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("ADR-{}", fallback_stem.to_ascii_uppercase()));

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
    let is_high_risk = is_constitutional
        || parsed.frontmatter.node_type == Some(cortex_core::NodeType::Axiom)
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
        is_constitutional,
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
        return None;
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
        return None;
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

    Some(VerifiedOfflineAdr {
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
        },
        verified_approvers: audit.verified_approvers.into_iter().collect(),
        verified_vetoers: audit.verified_vetoers.into_iter().collect(),
        path_globs: frontmatter_globs,
        risk_tags: parsed.frontmatter.risk_tags,
        is_high_risk,
        is_constitutional,
        amends: parsed.frontmatter.amends,
        supersedes: parsed.frontmatter.supersedes,
        exclude_path_globs: parsed.frontmatter.exclude_path_globs,
    })
}

pub(super) fn collect_stamped_adrs_in_dir(
    ws: &Path,
    rel: &[&str],
    reg: &MaintainersRegistry,
    policy_lock_opt: Option<&PolicyLockfile>,
    now_iso: &str,
    out: &mut Vec<VerifiedOfflineAdr>,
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

    for path in md_paths.into_iter().take(64) {
        if let Ok(raw) = read_regular_utf8_nofollow(&path, 256 * 1024, "stateless ADR") {
            let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("adr");
            if let Some(item) = verify_stamped_adr_markdown_with_policy(
                reg,
                policy_lock_opt,
                now_iso,
                &raw,
                stem,
            ) {
                out.push(item);
            }
        }
    }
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
            let Some(dst) = adrs.iter().find(|a| a.item.uid == dst_uid) else {
                continue;
            };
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
