//! Static ADR portal rendering, Markdown ADR collection, constitution loading, and
//! `O_NOFOLLOW` file output helpers for `cortex adr site` (`#38`, `#72`).

#![forbid(unsafe_code)]

use super::lifecycle::{
    ApprovedPortalAdrMeta, NonActivePortalAdrMeta, apply_verified_lifecycle_ledger_to_portal,
    load_and_check_portal_ledger,
};
use super::rules_io::{
    escape_html, tamper_err, usage_err,
};
#[cfg(test)]
use super::rules_io::collect_portal_rules_nofollow;
use super::{PortalAdrItem, PortalData, PortalEdgeItem};
use crate::adr::split_markdown_frontmatter;
use crate::commands::common::read_nofollow_utf8_with_tamper_code;
use crate::harnesses::io_safe::verify_dir_chain_nofollow;
use crate::serve::monotonic_iso8601_utc;
use cortex_core::ipc_auth::constant_time_eq;
use cortex_core::{
    adr_frontmatter_signing_digest, effective_quorum_floor, extract_path_globs_from_text,
    has_any_epistemic_frontmatter_field, parse_markdown_adr, verify_adr_signatures_against_policy,
    verify_policy_lock_nofollow, Constitution, DecisionScopeTarget, EpistemicStatus,
    GovernanceVerdict, MaintainersRegistry, PolicyLockfile, Reversibility, Sensitivity,
    MAX_ADR_FILE_BYTES,
};
use std::fs;
use std::path::Path;
use std::process::ExitCode;

enum MarkdownAdrVerification {
    Approved {
        verified_count: usize,
        required_quorum: usize,
        verified_approvers: Vec<String>,
        verified_vetoers: Vec<String>,
    },
    Vetoed {
        vetoers: Vec<String>,
        verified_approvers: usize,
        required_quorum: usize,
    },
    /// Solo workspace (`_genesis/maintainers.toml` absent, `lock_quorum_floor <= 1`, no
    /// signatures, and no tampered stamp or unbounded epistemic frontmatter): unstamped files
    /// stay excluded while validly stamped `docs/adr/` files render as `UNVERIFIED_STAMP_ONLY`
    /// unless upgraded by a verified SQLite row.
    UnverifiedSolo { has_valid_stamp: bool },
    Denied,
}

#[allow(clippy::too_many_arguments)]
fn verify_markdown_adr_human_verified(
    raw_md: &str,
    uid: &str,
    parsed_body: &str,
    raw_frontmatter_yaml: Option<&str>,
    fm: &cortex_core::MarkdownFrontmatter,
    maintainers_opt: Option<&MaintainersRegistry>,
    policy_lock_opt: Option<&PolicyLockfile>,
    now_iso: &str,
) -> MarkdownAdrVerification {
    let effective_reversibility = fm.reversibility.unwrap_or(Reversibility::OneWayDoor);
    let is_constitutional = fm.epistemic_status == Some(EpistemicStatus::Constitutional)
        || fm.node_type == Some(cortex_core::NodeType::Axiom)
        || fm
            .risk_tags
            .iter()
            .any(|t| t.eq_ignore_ascii_case("constitutional"));
    let is_high_risk = effective_reversibility == Reversibility::OneWayDoor
        || fm.node_type == Some(cortex_core::NodeType::Axiom)
        || is_constitutional;
    let lock_quorum_floor = policy_lock_opt
        .map(|l| effective_quorum_floor(&l.effective_controls, is_high_risk))
        .unwrap_or(1);

    let sb = fm.stamped_blake3.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let cs = fm.cortex_stamp.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if let (Some(a), Some(b)) = (sb, cs)
        && !constant_time_eq(a.to_ascii_lowercase().as_bytes(), b.to_ascii_lowercase().as_bytes())
    {
        return MarkdownAdrVerification::Denied;
    }
    let raw_stamp_opt = sb.or(cs);
    let claimed_bound_opt = fm
        .cortex_bound_blake3
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if claimed_bound_opt.is_some() && raw_stamp_opt.is_none() {
        return MarkdownAdrVerification::Denied;
    }
    let has_any_sig = fm
        .cortex_sig
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || !fm.cortex_sigs.is_empty();

    // Always validate any present stamp + `cortex_bound_blake3` against body & frontmatter —
    // even in solo mode — so tampered stamps fail closed as `Denied` and block stale SQLite fallback.
    let verified_stamp_lower = if let Some(raw_stamp) = raw_stamp_opt {
        if raw_stamp.len() != 64 || !raw_stamp.bytes().all(|b| b.is_ascii_hexdigit()) {
            return MarkdownAdrVerification::Denied;
        }
        let (_, raw_body_after_fm) = split_markdown_frontmatter(raw_md);
        let trimmed_start = raw_body_after_fm.trim_start_matches(['\r', '\n']);
        let trimmed_nl = trimmed_start.trim_end_matches(['\r', '\n']);
        let hash_start = blake3::hash(trimmed_start.as_bytes()).to_hex().to_string();
        let hash_nl = blake3::hash(trimmed_nl.as_bytes()).to_hex().to_string();
        let hash_parsed = blake3::hash(parsed_body.trim().as_bytes())
            .to_hex()
            .to_string();
        let stamp_lower = raw_stamp.to_ascii_lowercase();
        if !constant_time_eq(hash_start.as_bytes(), stamp_lower.as_bytes())
            && !constant_time_eq(hash_nl.as_bytes(), stamp_lower.as_bytes())
            && !constant_time_eq(hash_parsed.as_bytes(), stamp_lower.as_bytes())
        {
            return MarkdownAdrVerification::Denied;
        }
        if let Some(claimed_bound) = claimed_bound_opt {
            if claimed_bound.len() != 64 || !claimed_bound.bytes().all(|b| b.is_ascii_hexdigit()) {
                return MarkdownAdrVerification::Denied;
            }
            let expected_bound = adr_frontmatter_signing_digest(fm, &stamp_lower);
            if !constant_time_eq(
                claimed_bound.to_ascii_lowercase().as_bytes(),
                expected_bound.as_bytes(),
            ) {
                return MarkdownAdrVerification::Denied;
            }
        }
        Some(stamp_lower)
    } else {
        None
    };

    let Some(reg) = maintainers_opt else {
        if lock_quorum_floor > 1 || has_any_sig {
            return MarkdownAdrVerification::Denied;
        }
        if has_any_epistemic_frontmatter_field(fm)
            && (verified_stamp_lower.is_none() || claimed_bound_opt.is_none())
        {
            return MarkdownAdrVerification::Denied;
        }
        return MarkdownAdrVerification::UnverifiedSolo { has_valid_stamp: verified_stamp_lower.is_some() };
    };
    let Some(stamp_lower) = verified_stamp_lower else {
        return MarkdownAdrVerification::Denied;
    };
    if !has_any_sig {
        return MarkdownAdrVerification::Denied;
    }

    let frontmatter_globs = if !fm.path_globs.is_empty() {
        fm.path_globs.clone()
    } else {
        raw_frontmatter_yaml
            .map(extract_path_globs_from_text)
            .unwrap_or_default()
    };
    let target = DecisionScopeTarget {
        path_globs: &frontmatter_globs,
        risk_tags: &fm.risk_tags,
        is_high_risk,
        is_constitutional,
    };
    let bound = adr_frontmatter_signing_digest(fm, &stamp_lower);
    let audit = verify_adr_signatures_against_policy(
        reg,
        uid,
        &bound,
        fm.cortex_sig.as_deref(),
        fm.cortex_signer.as_deref(),
        &fm.cortex_sigs,
        &target,
        lock_quorum_floor,
        now_iso,
    );
    let vetoers_all: Vec<String> = audit.verified_vetoers.into_iter().collect();
    match audit.verdict {
        GovernanceVerdict::Approved {
            effective_policy,
            verified_approvers,
        } => MarkdownAdrVerification::Approved {
            verified_count: verified_approvers.len(),
            required_quorum: effective_policy.effective_min_quorum,
            verified_approvers: verified_approvers.into_iter().collect(),
            verified_vetoers: vetoers_all,
        },
        GovernanceVerdict::Vetoed {
            effective_policy,
            verified_approvers,
            verified_vetoers,
            ..
        } => MarkdownAdrVerification::Vetoed {
            vetoers: verified_vetoers.into_iter().collect(),
            verified_approvers: verified_approvers.len(),
            required_quorum: effective_policy.effective_min_quorum,
        },
        GovernanceVerdict::Denied { .. } => MarkdownAdrVerification::Denied,
    }
}

#[derive(Debug, Default)]
pub(super) struct CollectedMarkdownAdrs {
    pub items: Vec<PortalAdrItem>,
    pub blocked_uids: std::collections::BTreeSet<String>,
    pub amendment_edges: Vec<PortalEdgeItem>,
    pub policy_lock: Option<PolicyLockfile>,
    pub solo_ledger_verified: bool,
}

fn record_denied_non_active_meta(
    raw: &str,
    parsed_body: &str,
    raw_frontmatter_yaml: Option<&str>,
    fm: &cortex_core::MarkdownFrontmatter,
    uid: &str,
    non_active_meta: &mut std::collections::BTreeMap<String, NonActivePortalAdrMeta>,
) {
    let Some(st) = fm
        .stamped_blake3
        .as_deref()
        .or(fm.cortex_stamp.as_deref())
        .map(str::trim)
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    else {
        return;
    };
    let (_, raw_body_after_fm) = split_markdown_frontmatter(raw);
    let trimmed_start = raw_body_after_fm.trim_start_matches(['\r', '\n']);
    let trimmed_nl = trimmed_start.trim_end_matches(['\r', '\n']);
    let st_low = st.to_ascii_lowercase();
    let h1 = blake3::hash(trimmed_start.as_bytes()).to_hex().to_string();
    let h2 = blake3::hash(trimmed_nl.as_bytes()).to_hex().to_string();
    let h3 = blake3::hash(parsed_body.trim().as_bytes()).to_hex().to_string();
    if !constant_time_eq(h1.as_bytes(), st_low.as_bytes())
        && !constant_time_eq(h2.as_bytes(), st_low.as_bytes())
        && !constant_time_eq(h3.as_bytes(), st_low.as_bytes())
    {
        return;
    }
    let fg = if !fm.path_globs.is_empty() {
        fm.path_globs.clone()
    } else {
        raw_frontmatter_yaml
            .map(extract_path_globs_from_text)
            .unwrap_or_default()
    };
    let is_hr =
        fm.reversibility.unwrap_or(Reversibility::OneWayDoor) == Reversibility::OneWayDoor;
    non_active_meta.insert(
        uid.to_ascii_uppercase(),
        NonActivePortalAdrMeta {
            path_globs: fg,
            risk_tags: fm.risk_tags.clone(),
            is_high_risk: is_hr,
            target_bound_digest: adr_frontmatter_signing_digest(fm, &st_low),
        },
    );
}

pub(super) fn collect_markdown_adrs_nofollow(
    ws: &Path,
    constitution: &Constitution,
) -> Result<CollectedMarkdownAdrs, (ExitCode, String)> {
    // `H11`: Always verify `policy.lock.json`, locked `required_axiom_ids`, and
    // `_genesis/maintainers.toml` BEFORE checking ADR directories so tampering is never bypassed.
    let policy_lock_opt = verify_policy_lock_nofollow(ws).map_err(tamper_err)?;
    if let Some(ref lock) = policy_lock_opt {
        let ax_errs = cortex_core::check_required_axioms(&lock.effective_controls, constitution);
        if !ax_errs.is_empty() {
            return Err(tamper_err(format!(
                "POLICY_TAMPER_DETECTED: {}",
                ax_errs.join("; ")
            )));
        }
    }
    let maintainers_opt = if verify_dir_chain_nofollow(ws, &["_genesis"]).map_err(tamper_err)? {
        MaintainersRegistry::load_from_workspace_nofollow(ws).map_err(|e| {
            tamper_err(format!(
                "POLICY_TAMPER_DETECTED: failed loading `_genesis/maintainers.toml`: {e}"
            ))
        })?
    } else {
        None
    };
    let (loaded_ledger, solo_ledger_verified) =
        load_and_check_portal_ledger(ws, maintainers_opt.as_ref())?;
    let mut md_paths = Vec::new();
    for rel_dir in [&["docs", "adr"][..], &["_cortex", "decisions"][..]] {
        let is_docs_adr = rel_dir == ["docs", "adr"];
        if !verify_dir_chain_nofollow(ws, rel_dir).map_err(tamper_err)? {
            continue;
        }
        let adr_dir = rel_dir.iter().fold(ws.to_path_buf(), |p, seg| p.join(seg));
        for entry in fs::read_dir(&adr_dir)
            .map_err(|e| usage_err(format!("read_dir `{}`: {e}", adr_dir.display())))?
        {
            let p = entry.map_err(|e| usage_err(e.to_string()))?.path();
            let meta = fs::symlink_metadata(&p).map_err(|e| {
                tamper_err(format!("POLICY_TAMPER_DETECTED: lstat `{}`: {e}", p.display()))
            })?;
            if meta.file_type().is_symlink() {
                return Err(tamper_err(format!(
                    "POLICY_TAMPER_DETECTED: refusing symlinked ADR `{}`",
                    p.display()
                )));
            }
            if meta.file_type().is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("md"))
            {
                md_paths.push((p, is_docs_adr));
            }
        }
    }
    if md_paths.is_empty() && loaded_ledger.is_none() {
        return Ok(CollectedMarkdownAdrs {
            policy_lock: policy_lock_opt,
            solo_ledger_verified,
            ..Default::default()
        });
    }
    md_paths.sort_by(|a, b| a.0.cmp(&b.0));

    let now_iso = monotonic_iso8601_utc();
    let mut out = Vec::new();
    let mut blocked_uids = std::collections::BTreeSet::new();
    let mut approved_meta: std::collections::BTreeMap<String, ApprovedPortalAdrMeta> =
        std::collections::BTreeMap::new();
    let mut non_active_meta: std::collections::BTreeMap<String, NonActivePortalAdrMeta> =
        std::collections::BTreeMap::new();
    for (path, is_docs_adr) in md_paths {
        let raw = read_nofollow_utf8_with_tamper_code(&path, MAX_ADR_FILE_BYTES as u64)?;
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("ADR")
            .to_ascii_uppercase();
        let Ok(parsed) = parse_markdown_adr(&raw) else {
            blocked_uids.insert(stem);
            let (fm_opt, _) = split_markdown_frontmatter(&raw);
            if let Some(fm_raw) = fm_opt {
                for line in fm_raw.lines() {
                    if let Some(rest) = line.trim().strip_prefix("uid:") {
                        let candidate = rest.trim().trim_matches(|c| c == '"' || c == '\'');
                        if !candidate.is_empty() {
                            blocked_uids.insert(candidate.to_string());
                        }
                    }
                }
            }
            continue;
        };
        let fm = parsed.frontmatter;
        let uid = fm
            .uid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or(stem);
        // Fail-closed privacy & epistemic wall (`#38`, `#14`, `H11`): exclude `local_only`,
        // `PROVISIONAL`, unanchored `CONSTITUTIONAL`, and unsigned/forged/vetoed `HUMAN_VERIFIED`
        // Markdown ADRs, and record their UIDs in `blocked_uids` so stale SQLite rows NEVER
        // resurrect them as `ACTIVE`.
        let sens = fm.sensitivity.unwrap_or(Sensitivity::LocalOnly);
        let epistemic = fm.epistemic_status.unwrap_or(EpistemicStatus::Provisional);
        if sens == Sensitivity::LocalOnly
            || !matches!(epistemic, EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional)
        {
            blocked_uids.insert(uid);
            continue;
        }
        let (effective_epistemic, effective_stage, effective_source) = match epistemic {
            EpistemicStatus::Constitutional => {
                let anchored = constitution
                    .axioms
                    .iter()
                    .any(|ax| ax.id == uid && ax.statement.trim() == parsed.body.trim());
                if !anchored {
                    blocked_uids.insert(uid);
                    continue;
                }
                (
                    epistemic.as_str().to_string(),
                    "ACTIVE".to_string(),
                    "markdown".to_string(),
                )
            }
            EpistemicStatus::HumanVerified => match verify_markdown_adr_human_verified(
                &raw,
                &uid,
                &parsed.body,
                parsed.raw_frontmatter_yaml.as_deref(),
                &fm,
                maintainers_opt.as_ref(),
                policy_lock_opt.as_ref(),
                &now_iso,
            ) {
                MarkdownAdrVerification::Approved {
                    verified_count,
                    required_quorum,
                    verified_approvers,
                    verified_vetoers,
                } => {
                    let fg = if !fm.path_globs.is_empty() {
                        fm.path_globs.clone()
                    } else {
                        parsed
                            .raw_frontmatter_yaml
                            .as_deref()
                            .map(extract_path_globs_from_text)
                            .unwrap_or_default()
                    };
                    let is_const = fm.node_type == Some(cortex_core::NodeType::Axiom)
                        || fm.risk_tags.iter().any(|t| t.eq_ignore_ascii_case("constitutional"));
                    let is_hr = is_const
                        || fm.reversibility.unwrap_or(Reversibility::OneWayDoor)
                            == Reversibility::OneWayDoor;
                    let bound_opt = fm
                        .stamped_blake3
                        .as_deref()
                        .or(fm.cortex_stamp.as_deref())
                        .map(str::trim)
                        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                        .map(|st| adr_frontmatter_signing_digest(&fm, &st.to_ascii_lowercase()));
                    approved_meta.insert(
                        uid.to_ascii_uppercase(),
                        ApprovedPortalAdrMeta {
                            uid: uid.clone(),
                            path_globs: fg,
                            risk_tags: fm.risk_tags.clone(),
                            is_high_risk: is_hr,
                            is_constitutional: is_const,
                            verified_approvers,
                            verified_vetoers,
                            amends: fm.amends.clone(),
                            depends_on: fm.depends_on.clone(),
                            supersedes: fm.supersedes.clone(),
                            target_bound_digest: bound_opt,
                        },
                    );
                    (
                        epistemic.as_str().to_string(),
                        "ACTIVE".to_string(),
                        format!("markdown ({verified_count}/{required_quorum} sigs verified)"),
                    )
                }
                MarkdownAdrVerification::Vetoed {
                    vetoers,
                    verified_approvers,
                    required_quorum,
                } => {
                    if let Some(st) = fm
                        .stamped_blake3
                        .as_deref()
                        .or(fm.cortex_stamp.as_deref())
                        .map(str::trim)
                        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                    {
                        let fg = if !fm.path_globs.is_empty() {
                            fm.path_globs.clone()
                        } else {
                            parsed
                                .raw_frontmatter_yaml
                                .as_deref()
                                .map(extract_path_globs_from_text)
                                .unwrap_or_default()
                        };
                        let is_hr = fm.reversibility.unwrap_or(Reversibility::OneWayDoor)
                            == Reversibility::OneWayDoor;
                        non_active_meta.insert(
                            uid.to_ascii_uppercase(),
                            NonActivePortalAdrMeta {
                                path_globs: fg,
                                risk_tags: fm.risk_tags.clone(),
                                is_high_risk: is_hr,
                                target_bound_digest: adr_frontmatter_signing_digest(
                                    &fm,
                                    &st.to_ascii_lowercase(),
                                ),
                            },
                        );
                    }
                    blocked_uids.insert(uid.clone());
                    (
                        "VETOED".to_string(),
                        "VETOED".to_string(),
                        format!(
                            "markdown (vetoed by {}; {verified_approvers}/{required_quorum} sigs)",
                            vetoers.join(", ")
                        ),
                    )
                }
                MarkdownAdrVerification::UnverifiedSolo { has_valid_stamp } => {
                    if !has_valid_stamp || !is_docs_adr {
                        continue;
                    }
                    (
                        "UNVERIFIED_STAMP_ONLY".to_string(),
                        "UNVERIFIED".to_string(),
                        "markdown (unverified solo stamp)".to_string(),
                    )
                }
                MarkdownAdrVerification::Denied => {
                    record_denied_non_active_meta(
                        &raw,
                        &parsed.body,
                        parsed.raw_frontmatter_yaml.as_deref(),
                        &fm,
                        &uid,
                        &mut non_active_meta,
                    );
                    blocked_uids.insert(uid);
                    continue;
                }
            },
            EpistemicStatus::Provisional => {
                blocked_uids.insert(uid);
                continue;
            }
        };
        let title = fm.title.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned).unwrap_or_else(|| uid.clone());
        let effective_rev = fm
            .reversibility
            .unwrap_or(Reversibility::OneWayDoor)
            .as_str()
            .to_string();
        out.push(PortalAdrItem {
            uid,
            title,
            body: parsed.body,
            epistemic_status: effective_epistemic,
            stage_status: effective_stage,
            reversibility: effective_rev,
            sensitivity: sens.as_str().to_string(),
            valid_from: fm.valid_from.unwrap_or_default(),
            review_horizon_days: fm.review_horizon_days.unwrap_or(180),
            source: effective_source,
            last_reviewed_at: None,
            contest_status: None,
            enforcement_status: None,
            enforcing_rules: Vec::new(),
            advisory_rules: Vec::new(),
        });
    }

    if let Some(ref ledger) = loaded_ledger {
        apply_verified_lifecycle_ledger_to_portal(
            ledger,
            maintainers_opt.as_ref(),
            policy_lock_opt.as_ref(),
            solo_ledger_verified,
            &approved_meta,
            &non_active_meta,
            &now_iso,
            &mut out,
            &mut blocked_uids,
        )?;
    }

    let blocked_upper: std::collections::BTreeSet<String> = blocked_uids
        .iter()
        .map(|u| u.to_ascii_uppercase())
        .collect();
    blocked_uids = blocked_upper;

    let amendment_edges = collect_markdown_epistemic_edges(
        &approved_meta,
        &blocked_uids,
        constitution,
        maintainers_opt.as_ref(),
        policy_lock_opt.as_ref(),
        &now_iso,
    );

    Ok(CollectedMarkdownAdrs {
        items: out,
        blocked_uids,
        amendment_edges,
        policy_lock: policy_lock_opt,
        solo_ledger_verified,
    })
}

fn collect_markdown_epistemic_edges(
    approved_meta: &std::collections::BTreeMap<String, ApprovedPortalAdrMeta>,
    blocked_uids: &std::collections::BTreeSet<String>,
    constitution: &Constitution,
    maintainers_opt: Option<&MaintainersRegistry>,
    policy_lock_opt: Option<&PolicyLockfile>,
    now_iso: &str,
) -> Vec<PortalEdgeItem> {
    let axiom_id_by_upper: std::collections::BTreeMap<String, String> = constitution
        .axioms
        .iter()
        .map(|ax| (ax.id.trim().to_ascii_uppercase(), ax.id.trim().to_string()))
        .collect();
    let mut edges = Vec::new();
    for (src_upper, src_meta) in approved_meta {
        if blocked_uids.contains(src_upper) {
            continue;
        }
        let src_uid = src_meta.uid.as_str();
        for raw_dst in &src_meta.amends {
            let dst_uid = raw_dst.trim();
            let dst_upper = dst_uid.to_ascii_uppercase();
            if dst_uid.is_empty()
                || src_uid.eq_ignore_ascii_case(dst_uid)
                || blocked_uids.contains(&dst_upper)
                || src_meta.supersedes.iter().any(|s| s.trim().eq_ignore_ascii_case(dst_uid))
            {
                continue;
            }
            let Some(dst_meta) = approved_meta.get(&dst_upper) else {
                continue;
            };
            if dst_meta.is_constitutional
                || dst_meta.supersedes.iter().any(|s| s.trim().eq_ignore_ascii_case(src_uid))
            {
                continue;
            }
            if let Some(reg) = maintainers_opt {
                let dst_floor = policy_lock_opt
                    .map(|l| effective_quorum_floor(&l.effective_controls, dst_meta.is_high_risk))
                    .unwrap_or(1);
                let dst_target = DecisionScopeTarget {
                    path_globs: &dst_meta.path_globs,
                    risk_tags: &dst_meta.risk_tags,
                    is_high_risk: dst_meta.is_high_risk,
                    is_constitutional: false,
                };
                let mut vetoers = src_meta.verified_vetoers.clone();
                for v in &dst_meta.verified_vetoers {
                    if !vetoers.iter().any(|e| e == v) {
                        vetoers.push(v.clone());
                    }
                }
                if !reg
                    .evaluate_decision_signatures(
                        &dst_target, dst_floor, now_iso, &src_meta.verified_approvers, &vetoers,
                    )
                    .is_approved()
                {
                    continue;
                }
            }
            edges.push(PortalEdgeItem {
                edge_id: format!("AMENDS:{src_uid}->{}", dst_meta.uid),
                src_uid: src_uid.to_string(),
                dst_uid: dst_meta.uid.clone(),
                relation: "AMENDS".to_string(),
                stage_status: "ACTIVE".to_string(),
            });
        }
        // `depends_on:` uses `src`-only RBAC (`src` is already verified in `approved_meta`) and
        // accepts active verified ADRs or `CONSTITUTIONAL` axioms from `constitution.axioms`.
        for raw_dst in &src_meta.depends_on {
            let dst_uid = raw_dst.trim();
            let dst_upper = dst_uid.to_ascii_uppercase();
            if dst_uid.is_empty()
                || src_uid.eq_ignore_ascii_case(dst_uid)
                || blocked_uids.contains(&dst_upper)
                || src_meta.supersedes.iter().any(|s| s.trim().eq_ignore_ascii_case(dst_uid))
            {
                continue;
            }
            let resolved_dst = if let Some(dst_meta) = approved_meta.get(&dst_upper) {
                if dst_meta.supersedes.iter().any(|s| s.trim().eq_ignore_ascii_case(src_uid)) {
                    continue;
                }
                dst_meta.uid.clone()
            } else if let Some(ax_id) = axiom_id_by_upper.get(&dst_upper) {
                ax_id.clone()
            } else {
                continue;
            };
            edges.push(PortalEdgeItem {
                edge_id: format!("DEPENDS_ON:{src_uid}->{resolved_dst}"),
                src_uid: src_uid.to_string(),
                dst_uid: resolved_dst,
                relation: "DEPENDS_ON".to_string(),
                stage_status: "ACTIVE".to_string(),
            });
        }
    }
    edges
}

pub(super) fn render_portal_html(data: &PortalData, safe_json: &str) -> String {
    let mut fallback = String::new();
    for adr in &data.adrs {
        let amends_str: Vec<&str> = data
            .edges
            .iter()
            .filter(|e| e.relation == "AMENDS" && e.src_uid == adr.uid)
            .map(|e| e.dst_uid.as_str())
            .collect();
        let amended_by_str: Vec<&str> = data
            .edges
            .iter()
            .filter(|e| e.relation == "AMENDS" && e.dst_uid == adr.uid)
            .map(|e| e.src_uid.as_str())
            .collect();
        let depends_on_set: std::collections::BTreeSet<&str> = data
            .edges
            .iter()
            .filter(|e| e.relation == "DEPENDS_ON" && e.src_uid == adr.uid)
            .map(|e| e.dst_uid.as_str())
            .collect();
        let depended_on_by_set: std::collections::BTreeSet<&str> = data
            .edges
            .iter()
            .filter(|e| e.relation == "DEPENDS_ON" && e.dst_uid == adr.uid)
            .map(|e| e.src_uid.as_str())
            .collect();
        let conflicts_with_set: std::collections::BTreeSet<&str> = data
            .edges
            .iter()
            .filter(|e| e.relation == "CONFLICTS_WITH")
            .filter_map(|e| {
                if e.src_uid == adr.uid {
                    Some(e.dst_uid.as_str())
                } else if e.dst_uid == adr.uid {
                    Some(e.src_uid.as_str())
                } else {
                    None
                }
            })
            .collect();
        let mut amend_badges = String::new();
        if let Some(lr_ymd) = adr
            .last_reviewed_at
            .as_deref()
            .and_then(cortex_core::util::extract_iso_ymd_date)
        {
            amend_badges.push_str(&format!(
                "<span class=\"badge ok\">Reviewed: {}</span>",
                escape_html(lr_ymd)
            ));
        }
        if adr
            .contest_status
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("contested"))
        {
            amend_badges.push_str("<span class=\"badge warn\">CONTESTED</span>");
        }
        if !amends_str.is_empty() {
            amend_badges.push_str(&format!(
                "<span class=\"badge\">Amends: {}</span>",
                escape_html(&amends_str.join(", "))
            ));
        }
        if !amended_by_str.is_empty() {
            amend_badges.push_str(&format!(
                "<span class=\"badge warn\">Amended by: {}</span>",
                escape_html(&amended_by_str.join(", "))
            ));
        }
        if !depends_on_set.is_empty() {
            let dep_vec: Vec<&str> = depends_on_set.into_iter().collect();
            amend_badges.push_str(&format!(
                "<span class=\"badge\">Depends on: {}</span>",
                escape_html(&dep_vec.join(", "))
            ));
        }
        if !depended_on_by_set.is_empty() {
            let depb_vec: Vec<&str> = depended_on_by_set.into_iter().collect();
            amend_badges.push_str(&format!(
                "<span class=\"badge\">Depended on by: {}</span>",
                escape_html(&depb_vec.join(", "))
            ));
        }
        if !conflicts_with_set.is_empty() {
            let cf_vec: Vec<&str> = conflicts_with_set.into_iter().collect();
            amend_badges.push_str(&format!(
                "<span class=\"badge warn\">Conflicts with: {}</span>",
                escape_html(&cf_vec.join(", "))
            ));
        }
        amend_badges.push_str(&super::enforcement::render_enforcement_badges_html(adr));
        fallback.push_str(&format!(
            "<article class=\"card\"><h3>{} — {}</h3><p class=\"k\">{} · {} · {} · {} · {}</p>{}<p>{}</p></article>\n",
            escape_html(&adr.uid), escape_html(&adr.title), escape_html(&adr.epistemic_status),
            escape_html(&adr.stage_status), escape_html(&adr.sensitivity),
            escape_html(&adr.source), escape_html(&adr.valid_from), amend_badges, escape_html(&adr.body),
        ));
    }
    let proj = escape_html(data.project_id.as_deref().unwrap_or("workspace"));
    let generated_ts = escape_html(&data.generated_at);
    format!(
r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'">
<title>CORTEX-OS ADR Portal — {proj}</title>
<style>:root{{--bg:#0d1117;--panel:#161b22;--border:#30363d;--fg:#e6edf3;--muted:#8b949e;--acc:#58a6ff;--ok:#3fb950;--warn:#d29922}}*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}}header,.controls{{display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;padding:12px 20px;background:var(--panel);border-bottom:1px solid var(--border)}}.brand{{font-weight:700;color:var(--acc)}}input,select{{background:var(--bg);color:var(--fg);border:1px solid var(--border);border-radius:6px;padding:6px 10px;font:inherit}}main{{padding:20px;max-width:1200px;margin:0 auto;display:grid;gap:14px}}.card{{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:12px;margin-bottom:8px}}.k{{color:var(--muted);font-size:12px}}.badge{{display:inline-block;padding:2px 6px;border-radius:4px;border:1px solid var(--border);font-size:11px;margin-right:6px}}.badge.ok{{border-color:var(--ok);color:var(--ok)}}.badge.warn{{border-color:var(--warn);color:var(--warn)}}h2{{margin:4px 0 8px 0;font-size:16px;color:var(--acc)}}</style>
</head><body>
<header><div class="brand">CORTEX-OS Static ADR Portal ({proj})</div><div class="k">Generated: {generated_ts} · Zero-CDN · local_only excluded</div></header>
<div class="controls"><input id="q" type="search" size="34" placeholder="Filter ADRs, axioms, rules..."><select id="st"><option value="">All Epistemic</option><option value="CONSTITUTIONAL">CONSTITUTIONAL</option><option value="HUMAN_VERIFIED">HUMAN_VERIFIED</option><option value="UNVERIFIED_STAMP_ONLY">UNVERIFIED_STAMP_ONLY</option><option value="VETOED">VETOED</option></select></div>
<main id="app"><section id="static-summary"><h2>Decisions &amp; ADRs</h2>{fallback}</section></main>
<script id="portal-data" type="application/json">{safe_json}</script>
<script>(()=>{{const d=JSON.parse(document.getElementById("portal-data").textContent||"{{}}"),app=document.getElementById("app"),qE=document.getElementById("q"),sE=document.getElementById("st");const el=(t,tx,c)=>{{const n=document.createElement(t);if(tx!=null)n.textContent=String(tx);if(c)n.className=c;return n;}};function render(){{const q=(qE.value||"").toLowerCase(),st=sE.value||"";app.replaceChildren();const sA=el("section");sA.appendChild(el("h2","ADR Timeline ("+(d.adrs||[]).length+")"));for(const a of (d.adrs||[]).slice().sort((x,y)=>(y.valid_from||"").localeCompare(x.valid_from||""))){{if(st&&a.epistemic_status!==st)continue;if(q&&!(a.uid+" "+a.title+" "+a.body+" "+(a.source||"")).toLowerCase().includes(q))continue;const c=el("article",null,"card");c.appendChild(el("h3",a.uid+" — "+a.title));const m=el("div");m.appendChild(el("span",a.epistemic_status,(a.epistemic_status==="VETOED"||a.epistemic_status==="UNVERIFIED_STAMP_ONLY")?"badge warn":"badge ok"));m.appendChild(el("span",a.stage_status,(a.stage_status==="VETOED"||a.stage_status==="UNVERIFIED")?"badge warn":"badge"));m.appendChild(el("span",a.sensitivity,"badge"));if(a.source)m.appendChild(el("span",a.source,"badge"));if(Array.isArray(a.enforcing_rules)&&a.enforcing_rules.length)m.appendChild(el("span","Enforced in CI: "+a.enforcing_rules.join(", "),"badge ok"));if(Array.isArray(a.advisory_rules)&&a.advisory_rules.length)m.appendChild(el("span","Advisory: "+a.advisory_rules.join(", "),"badge warn"));if(a.last_reviewed_at)m.appendChild(el("span","Reviewed: "+String(a.last_reviewed_at).slice(0,10),"badge ok"));if(a.contest_status==="contested")m.appendChild(el("span","CONTESTED","badge warn"));const am=(d.edges||[]).filter(e=>e.relation==="AMENDS"&&e.src_uid===a.uid).map(e=>e.dst_uid);if(am.length)m.appendChild(el("span","Amends: "+am.join(", "),"badge"));const amb=(d.edges||[]).filter(e=>e.relation==="AMENDS"&&e.dst_uid===a.uid).map(e=>e.src_uid);if(amb.length)m.appendChild(el("span","Amended by: "+amb.join(", "),"badge warn"));const dep=[...new Set((d.edges||[]).filter(e=>e.relation==="DEPENDS_ON"&&e.src_uid===a.uid).map(e=>e.dst_uid))].sort();if(dep.length)m.appendChild(el("span","Depends on: "+dep.join(", "),"badge"));const depb=[...new Set((d.edges||[]).filter(e=>e.relation==="DEPENDS_ON"&&e.dst_uid===a.uid).map(e=>e.src_uid))].sort();if(depb.length)m.appendChild(el("span","Depended on by: "+depb.join(", "),"badge"));const cf=[...new Set((d.edges||[]).filter(e=>e.relation==="CONFLICTS_WITH"&&(e.src_uid===a.uid||e.dst_uid===a.uid)).map(e=>e.src_uid===a.uid?e.dst_uid:e.src_uid))].sort();if(cf.length)m.appendChild(el("span","Conflicts with: "+cf.join(", "),"badge warn"));m.appendChild(el("span",a.valid_from||"undated","k"));c.appendChild(m);c.appendChild(el("p",a.body));sA.appendChild(c);}}app.appendChild(sA);const sX=el("section");sX.appendChild(el("h2","Constitution Axioms ("+((d.constitution&&d.constitution.axioms)||[]).length+")"));for(const x of ((d.constitution&&d.constitution.axioms)||[])){{const c=el("div",null,"card");c.appendChild(el("strong",x.id+" ("+x.reversibility+")"));c.appendChild(el("p",x.statement));sX.appendChild(c);}}app.appendChild(sX);const sR=el("section");sR.appendChild(el("h2","Rules Overview ("+(d.rules||[]).length+")"));for(const r of (d.rules||[])){{const c=el("div",null,"card");c.appendChild(el("strong",r.id+" ["+r.severity+"] "));c.appendChild(el("span",r.source_path+" ","k"));if(Array.isArray(r.enforces)&&r.enforces.length)c.appendChild(el("span","Enforces: "+r.enforces.join(", "),"badge"));c.appendChild(el("p",r.summary));sR.appendChild(c);}}app.appendChild(sR);const sE2=el("section");sE2.appendChild(el("h2","Supersession & Graph Links ("+(d.edges||[]).length+")"));for(const e of (d.edges||[]))sE2.appendChild(el("div",e.src_uid+" --["+e.relation+"]--> "+e.dst_uid,"card"));app.appendChild(sE2);}}qE.addEventListener("input",render);sE.addEventListener("change",render);render();}})();</script>
</body></html>
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adr::{stamp_markdown_document_with_sig, veto_markdown_document};
    use cortex_core::{compute_policy_lock, write_policy_lock_nofollow, PolicyControls, PolicyTemplateKind};
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::process::Command;

    fn gen_key(dir: &Path, name: &str) -> (PathBuf, String) {
        let kp = dir.join(format!("{name}_ed25519"));
        let _ = fs::remove_file(&kp);
        let _ = fs::remove_file(kp.with_extension("pub"));
        assert!(
            Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(&kp)
                .status()
                .expect("ssh-keygen")
                .success()
        );
        let pubkey = fs::read_to_string(kp.with_extension("pub"))
            .expect("read pub")
            .trim()
            .to_string();
        (kp, pubkey)
    }

    #[test]
    fn adr_site_verifies_multisig_policy_lock_veto_and_recursive_rules() {
        let tmp = std::env::temp_dir().join(format!("cx-site-p2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let ws = tmp.join("ws");
        fs::create_dir_all(ws.join("_genesis")).unwrap();
        fs::create_dir_all(ws.join("docs/adr")).unwrap();
        fs::create_dir_all(ws.join(".cortex/rules/nested/deep")).unwrap();

        let (alice_k, alice_pub) = gen_key(&tmp, "alice");
        let (bob_k, bob_pub) = gen_key(&tmp, "bob");
        fs::write(
            ws.join("_genesis/maintainers.toml"),
            format!(
                "\
quorum_two_way_door = 1
quorum_one_way_door = 2

[[maintainers]]
id = \"alice-sec\"
role = \"security\"
pubkey = \"{alice_pub}\"

[[maintainers]]
id = \"bob-arch\"
role = \"architect\"
pubkey = \"{bob_pub}\"

[[approval_policies]]
name = \"sec-gate\"
path_globs = [\"crates/auth/**\"]
min_quorum = 2
required_roles = [\"security\"]
veto_roles = [\"architect\"]
"
            ),
        )
        .unwrap();
        fs::write(
            ws.join(".cortex/rules/nested/deep/nested-rule.yaml"),
            "id: nested-sec-rule\nsensitivity: shareable\nepistemic_status: HUMAN_VERIFIED\nseverity: error\nmessage: nested ok\n",
        )
        .unwrap();
        let lock = compute_policy_lock(
            &ws,
            &PolicyControls::from_template(PolicyTemplateKind::Balanced),
            &[],
        )
        .expect("compute lock");
        write_policy_lock_nofollow(&ws, &lock).unwrap();

        // 1. 1-sig OWD ADR must be excluded (below quorum 2).
        let base_adr = "---\nuid: ADR-ONE\ntitle: Single Sig Only\nreversibility: one_way_door\nsensitivity: shareable\npath_globs:\n  - \"crates/auth/**\"\n---\n\nNeeds two signers.\n";
        let (one_sig, _, _) = stamp_markdown_document_with_sig(
            base_adr,
            "docs/adr/ADR-ONE.md",
            "2026-11-26T10:00:00Z",
            Some("alice-sec"),
            Some(&alice_k),
        )
        .unwrap();
        fs::write(ws.join("docs/adr/ADR-ONE.md"), &one_sig).unwrap();

        // 2. 2-sig OWD ADR passes quorum=2 + security role!
        let multi_raw = "---\nuid: ADR-MULTI\ntitle: Multi Sig Approved\nreversibility: one_way_door\nsensitivity: shareable\npath_globs:\n  - \"crates/auth/**\"\n---\n\nEnforce mTLS.\n";
        let (m1, _, _) = stamp_markdown_document_with_sig(
            multi_raw,
            "docs/adr/ADR-MULTI.md",
            "2026-11-26T10:00:00Z",
            Some("alice-sec"),
            Some(&alice_k),
        )
        .unwrap();
        let (m2, _, _) = stamp_markdown_document_with_sig(
            &m1,
            "docs/adr/ADR-MULTI.md",
            "2026-11-26T10:01:00Z",
            Some("bob-arch"),
            Some(&bob_k),
        )
        .unwrap();
        fs::write(ws.join("docs/adr/ADR-MULTI.md"), &m2).unwrap();

        // 3. Vetoed ADR renders explicitly with VETOED status (never HUMAN_VERIFIED).
        let veto_raw = "---\nuid: ADR-VETO\ntitle: Vetoed Proposal\nreversibility: one_way_door\nsensitivity: shareable\npath_globs:\n  - \"crates/auth/**\"\n---\n\nWeak session cookies.\n";
        let (v1, _, _) = stamp_markdown_document_with_sig(
            veto_raw,
            "docs/adr/ADR-VETO.md",
            "2026-11-26T10:00:00Z",
            Some("alice-sec"),
            Some(&alice_k),
        )
        .unwrap();
        let (v2, _, _, _) = veto_markdown_document(
            &v1,
            "docs/adr/ADR-VETO.md",
            "2026-11-26T10:02:00Z",
            "bob-arch",
            &bob_k,
            Some("Violates session binding"),
        )
        .unwrap();
        fs::write(ws.join("docs/adr/ADR-VETO.md"), &v2).unwrap();

        let collected = collect_markdown_adrs_nofollow(&ws, &Constitution::default_profile())
            .expect("collect adrs");
        let adrs = &collected.items;
        assert!(!adrs.iter().any(|a| a.uid == "ADR-ONE"), "1-sig OWD ADR must be denied");
        assert!(collected.blocked_uids.contains("ADR-ONE"), "denied ADR must be tracked in blocked_uids");
        assert!(collected.blocked_uids.contains("ADR-VETO"), "vetoed ADR must be tracked in blocked_uids");
        let multi = adrs.iter().find(|a| a.uid == "ADR-MULTI").expect("multi-sig ADR included");
        assert_eq!(multi.epistemic_status, "HUMAN_VERIFIED");
        assert!(multi.source.contains("2/2 sigs verified"), "source={}", multi.source);
        let vetoed = adrs.iter().find(|a| a.uid == "ADR-VETO").expect("vetoed ADR surfaced");
        assert_eq!(vetoed.epistemic_status, "VETOED");
        assert_eq!(vetoed.stage_status, "VETOED");
        assert!(vetoed.source.contains("vetoed by bob-arch"), "source={}", vetoed.source);

        // 4. Nested `.cortex/rules/**` discovered recursively; symlinked rule fails closed (`H11`).
        let rules = collect_portal_rules_nofollow(&ws, collected.policy_lock.as_ref())
            .expect("collect recursive rules");
        assert!(rules.iter().any(|r| r.id == "nested-sec-rule" && r.source_path == ".cortex/rules/nested/deep/nested-rule.yaml"));

        let outside = tmp.join("outside.yaml");
        fs::write(
            &outside,
            "id: sym-leak-rule\nsensitivity: shareable\nepistemic_status: HUMAN_VERIFIED\nmessage: leak\n",
        )
        .unwrap();
        symlink(&outside, ws.join(".cortex/rules/sym.yaml")).unwrap();

        assert!(
            collect_portal_rules_nofollow(&ws, None).is_err(),
            "H11: symlinked rule in .cortex/rules must fail closed"
        );
        assert!(
            collect_markdown_adrs_nofollow(&ws, &Constitution::default_profile()).is_err(),
            "policy.lock.json must still fail closed on symlinked rule tamper"
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
