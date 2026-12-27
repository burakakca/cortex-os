//! Lazy `<effective_base>` governing-ADR / axiom verification, SARIF `2.1.0` emission, and
//! `CiCheckReport` attribution for `cortex ci-check` (`ADR-20261227-23206D`).

#![forbid(unsafe_code)]

use super::adr_lifecycle_git::{check_cortex_dir_entry_in_git, load_ledger_from_git};
use super::git_batch::{GitBatchBlobReader, GitTreeBlobOutcome};
use super::policy_lock::{MaintainersLookupWithHash, load_base_maintainers_registry_with_hash};
use super::protected::{read_nofollow_utf8_file, write_sarif_checked};
use super::{CiCheckOptions, CiCheckReport, combine_tier1_sarif_violations};
use cortex_core::adr_id::{
    derive_canonical_adr_fallback_uid, extract_leading_dated_adr_uid_from_stem,
};
use cortex_core::adr_lifecycle::AdrLifecycleStatus;
use cortex_core::adr_registry::{MAX_ADR_FILE_BYTES, is_valid_adr_uid};
use cortex_core::adr_verify::{
    StampedAdrVerificationOutcome, StampedAdrVerifyContext, verify_stamped_adr_readonly,
};
use cortex_core::exocortex::{Constitution, MAX_CONSTITUTION_BYTES};
use cortex_core::ipc_auth::constant_time_eq;
use cortex_core::maintainers::{
    AdrSignatureEntry, DecisionScopeTarget, MaintainersRegistry,
    verify_adr_signatures_against_policy,
};
use cortex_core::md_sync::parse_markdown_adr;
use cortex_core::policy_ratchet::{PolicyLockfile, effective_quorum_floor};
use cortex_core::sarif::{
    SarifAdrAttribution, apply_rule_adr_attributions_to_metadata,
    build_combined_sarif_log_with_metadata, collect_tier1_sarif_rule_metadata,
    collect_tier2_sarif_rule_metadata, normalize_enforced_adrs, sanitize_sarif_adr_path,
    sanitize_sarif_adr_title,
};
use cortex_core::schema::{EpistemicStatus, Sensitivity};
use cortex_core::yaml_rule_severity::MAX_RULE_ENFORCES_UIDS;
use cortex_core::{CompiledAstPolicyRule, ScipPathAssertionRule};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io;
use std::path::Path;

pub(super) struct DiffAttributionCtx<'a> {
    pub effective_base: &'a str,
    pub policy_dir: Option<&'a Path>,
    pub base_policy_lock: Option<&'a PolicyLockfile>,
    pub suppress_enrichment: bool,
    pub now_iso: &'a str,
}

struct VerifiedBaseAdr {
    uid: String,
    uid_upper: String,
    title: Option<String>,
    path: String,
    supersedes: Vec<String>,
    path_globs: Vec<String>,
    risk_tags: Vec<String>,
    is_high_risk: bool,
    bound_digest: Option<String>,
    cortex_sig: Option<String>,
    cortex_signer: Option<String>,
    cortex_sigs: Vec<AdrSignatureEntry>,
}

struct BaseConstitutionLookup {
    verified_axioms: BTreeMap<String, SarifAdrAttribution>,
    all_axiom_ids_upper: HashSet<String>,
}

fn read_policy_dir_constitution_raw(policy_dir: &Path) -> Result<Option<String>, String> {
    let genesis_dir = policy_dir.join("_genesis");
    match fs::symlink_metadata(&genesis_dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
            return Err(format!(
                "refusing symlinked or non-directory `{}` inside `--policy-dir`",
                genesis_dir.display()
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "failed inspecting `{}` inside `--policy-dir`: {e}",
                genesis_dir.display()
            ));
        }
    }
    let cand = genesis_dir.join("constitution.yaml");
    match fs::symlink_metadata(&cand) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => Err(format!(
            "refusing symlink or non-regular `{}` inside `--policy-dir`",
            cand.display()
        )),
        Ok(_) => read_nofollow_utf8_file(&cand, MAX_CONSTITUTION_BYTES)
            .map(Some)
            .map_err(|(_, msg)| msg),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!(
            "failed inspecting `{}` inside `--policy-dir`: {e}",
            cand.display()
        )),
    }
}

fn load_verified_base_constitution(
    batch: &mut GitBatchBlobReader,
    policy_dir: Option<&Path>,
    effective_base: &str,
    base_policy_lock: Option<&PolicyLockfile>,
    policy_warnings: &mut Vec<String>,
) -> BaseConstitutionLookup {
    let mut all_axiom_ids_upper: HashSet<String> = base_policy_lock
        .map(|lock| {
            lock.effective_controls
                .required_axiom_ids
                .iter()
                .map(|id| id.trim().to_ascii_uppercase())
                .filter(|id| !id.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let empty = BaseConstitutionLookup {
        verified_axioms: BTreeMap::new(),
        all_axiom_ids_upper: all_axiom_ids_upper.clone(),
    };
    let raw_opt = if let Some(pdir) = policy_dir {
        match read_policy_dir_constitution_raw(pdir) {
            Ok(Some(raw)) => Some(raw),
            Ok(None) => None,
            Err(msg) => {
                policy_warnings.push(format!(
                    "ADR_ATTRIBUTION_DEGRADED: base constitution unavailable ({msg}); emitted UID-only axiom attribution"
                ));
                return empty;
            }
        }
    } else {
        None
    };

    let raw = match raw_opt {
        Some(r) => r,
        None => {
            match batch.lookup_entry(effective_base, "_genesis") {
                Ok(Some(meta)) if meta.mode != "040000" => {
                    policy_warnings.push(format!(
                        "ADR_ATTRIBUTION_DEGRADED: `_genesis` at `{effective_base}` has non-directory mode `{}`; emitted UID-only axiom attribution",
                        meta.mode
                    ));
                    return empty;
                }
                Err((_, reason)) => {
                    policy_warnings.push(format!(
                        "ADR_ATTRIBUTION_DEGRADED: failed inspecting `_genesis` at `{effective_base}` ({reason}); emitted UID-only axiom attribution"
                    ));
                    return empty;
                }
                _ => {}
            }
            match batch.inspect_blob(
                effective_base,
                "_genesis/constitution.yaml",
                MAX_CONSTITUTION_BYTES,
            ) {
                GitTreeBlobOutcome::RegularUtf8(r) => r,
                GitTreeBlobOutcome::Missing => return empty,
                other => {
                    policy_warnings.push(format!(
                        "ADR_ATTRIBUTION_DEGRADED: base `_genesis/constitution.yaml` unusable ({other:?}); emitted UID-only axiom attribution"
                    ));
                    return empty;
                }
            }
        }
    };

    if let Some(lock) = base_policy_lock {
        let Some(expected_hex) = lock.constitution_blake3.as_deref() else {
            policy_warnings.push(
                "ADR_ATTRIBUTION_DEGRADED: base `_genesis/constitution.yaml` is unsealed under `policy.lock.json`; emitted UID-only axiom attribution".to_string(),
            );
            return empty;
        };
        let actual_hex = blake3::hash(raw.as_bytes()).to_hex().to_string();
        if !constant_time_eq(actual_hex.as_bytes(), expected_hex.as_bytes()) {
            policy_warnings.push(
                "ADR_ATTRIBUTION_DEGRADED: base `_genesis/constitution.yaml` digest mismatches `policy.lock.json`; emitted UID-only axiom attribution".to_string(),
            );
            return empty;
        }
    }

    let constitution = match Constitution::from_yaml_str(&raw) {
        Ok(c) => c,
        Err(e) => {
            policy_warnings.push(format!(
                "ADR_ATTRIBUTION_DEGRADED: corrupt base `_genesis/constitution.yaml` ({e}); emitted UID-only axiom attribution"
            ));
            return empty;
        }
    };
    let mut id_counts: HashMap<String, usize> = HashMap::new();
    for ax in &constitution.axioms {
        let upper = ax.id.trim().to_ascii_uppercase();
        if !upper.is_empty() {
            all_axiom_ids_upper.insert(upper.clone());
            *id_counts.entry(upper).or_insert(0) += 1;
        }
    }

    let mut verified_axioms = BTreeMap::new();
    for ax in constitution.axioms {
        let id = ax.id.trim();
        let upper = id.to_ascii_uppercase();
        if !is_valid_adr_uid(id) || id_counts.get(&upper).copied().unwrap_or(0) != 1 {
            continue;
        }
        let title = sanitize_sarif_adr_title(&ax.statement)
            .filter(|t| !t.eq_ignore_ascii_case(id));
        verified_axioms.insert(
            upper,
            SarifAdrAttribution {
                uid: id.to_string(),
                title,
                path: Some("_genesis/constitution.yaml".to_string()),
            },
        );
    }

    BaseConstitutionLookup {
        verified_axioms,
        all_axiom_ids_upper,
    }
}

fn parse_fence_run(trimmed: &str) -> Option<(u8, usize, &str)> {
    let first = *trimmed.as_bytes().first()?;
    if first != b'`' && first != b'~' {
        return None;
    }
    let count = trimmed.bytes().take_while(|&b| b == first).count();
    if count < 3 {
        return None;
    }
    Some((first, count, &trimmed[count..]))
}

fn strip_commonmark_closing_atx_hashes(raw: &str) -> &str {
    let trimmed = raw.trim();
    let without_hashes = trimmed.trim_end_matches('#');
    if without_hashes.len() == trimmed.len() {
        return trimmed;
    }
    if without_hashes.is_empty() {
        return "";
    }
    if without_hashes
        .chars()
        .last()
        .is_some_and(|c| c.is_ascii_whitespace())
    {
        without_hashes.trim_end()
    } else {
        trimmed
    }
}

fn strip_up_to_three_leading_spaces(line: &str) -> Option<&str> {
    let spaces = line.bytes().take_while(|&b| b == b' ').count();
    if spaces > 3 {
        return None;
    }
    let rest = &line[spaces..];
    if rest.starts_with('\t') {
        return None;
    }
    Some(rest.trim_end())
}

fn extract_fallback_h1_title(body: &str) -> Option<String> {
    let mut open_fence: Option<(u8, usize)> = None;
    for line in body.lines() {
        let Some(trimmed) = strip_up_to_three_leading_spaces(line) else {
            continue;
        };
        if let Some((fch, flen)) = open_fence {
            if let Some((ch, count, rest)) = parse_fence_run(trimmed)
                && ch == fch
                && count >= flen
                && rest.trim().is_empty()
            {
                open_fence = None;
            }
            continue;
        }
        if let Some((ch, count, rest)) = parse_fence_run(trimmed)
            && (ch == b'~' || !rest.contains('`'))
        {
            open_fence = Some((ch, count));
            continue;
        }
        if let Some(after_hash) = trimmed.strip_prefix('#')
            && let Some(rest) = after_hash
                .strip_prefix(' ')
                .or_else(|| after_hash.strip_prefix('\t'))
        {
            let clean = strip_commonmark_closing_atx_hashes(rest);
            if !clean.is_empty() {
                return Some(clean.to_string());
            }
        }
    }
    None
}

fn extract_leading_numeric_adr_uid_from_stem(stem: &str) -> Option<String> {
    let b = stem.as_bytes();
    if b.len() < 5 || !b[0..4].eq_ignore_ascii_case(b"ADR-") {
        return None;
    }
    let digits = b[4..].iter().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 {
        return None;
    }
    let end = 4 + digits;
    if end < b.len() && b[end] != b'-' && b[end] != b'_' {
        return None;
    }
    let candidate = stem[..end].to_ascii_uppercase();
    is_valid_adr_uid(&candidate).then_some(candidate)
}

fn collect_fallback_stem_uids(rel_path: &str, out: &mut HashSet<String>) {
    let path = Path::new(rel_path);
    out.insert(derive_canonical_adr_fallback_uid(path).to_ascii_uppercase());
    if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
        if let Some(dated) = extract_leading_dated_adr_uid_from_stem(stem) {
            out.insert(dated);
        } else if let Some(numeric) = extract_leading_numeric_adr_uid_from_stem(stem) {
            out.insert(numeric);
        }
    }
}

fn record_fallback_stem_uids(rel_path: &str, counts: &mut HashMap<String, usize>) {
    let mut file_uids = HashSet::new();
    collect_fallback_stem_uids(rel_path, &mut file_uids);
    for uid_upper in file_uids {
        *counts.entry(uid_upper).or_insert(0) += 1;
    }
}

fn strip_yaml_inline_comment(val: &str) -> &str {
    let trimmed = val.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        return rest.find('"').map_or_else(|| rest.trim_end(), |end| &rest[..end]);
    }
    if let Some(rest) = trimmed.strip_prefix('\'') {
        return rest.find('\'').map_or_else(|| rest.trim_end(), |end| &rest[..end]);
    }
    trimmed
        .find('#')
        .map_or(trimmed, |idx| trimmed[..idx].trim_end())
}

fn record_unparseable_adr_uids(rel_path: &str, raw: &str, counts: &mut HashMap<String, usize>) {
    let mut file_uids = HashSet::new();
    collect_fallback_stem_uids(rel_path, &mut file_uids);

    let mut lines = raw.strip_prefix('\u{feff}').unwrap_or(raw).lines();
    if lines.next().is_some_and(|first| first.trim() == "---") {
        for line in lines {
            let trimmed = line.trim();
            if trimmed == "---" || trimmed == "..." {
                break;
            }
            if let Some(rest) = trimmed.strip_prefix("uid:") {
                let cand = strip_yaml_inline_comment(rest).trim();
                if !cand.is_empty() {
                    file_uids.insert(cand.to_ascii_uppercase());
                }
            }
        }
    }

    for uid_upper in file_uids {
        *counts.entry(uid_upper).or_insert(0) += 1;
    }
}

fn load_base_deprecated_uids(
    batch: &mut GitBatchBlobReader,
    effective_base: &str,
) -> Result<BTreeSet<String>, String> {
    check_cortex_dir_entry_in_git(batch, effective_base).map_err(|(_, msg)| msg)?;
    let Some(ledger) = load_ledger_from_git(batch, effective_base).map_err(|(_, msg)| msg)? else {
        return Ok(BTreeSet::new());
    };
    let mut deprecated = BTreeSet::new();
    for (uid, entry) in &ledger.entries {
        if entry.status == AdrLifecycleStatus::Deprecated {
            deprecated.insert(uid.trim().to_ascii_uppercase());
        }
    }
    Ok(deprecated)
}

fn is_supersedes_authorized_for_dst(
    src: &VerifiedBaseAdr,
    dst: &VerifiedBaseAdr,
    maintainers: Option<&MaintainersRegistry>,
    base_policy_lock: Option<&PolicyLockfile>,
    now_iso: &str,
) -> bool {
    let dst_lock_floor = base_policy_lock
        .map(|l| effective_quorum_floor(&l.effective_controls, dst.is_high_risk))
        .unwrap_or(1);
    if let Some(reg) = maintainers {
        let Some(bound_digest) = src.bound_digest.as_deref() else {
            return false;
        };
        let dst_target = DecisionScopeTarget {
            path_globs: &dst.path_globs,
            risk_tags: &dst.risk_tags,
            is_high_risk: dst.is_high_risk,
            is_constitutional: false,
        };
        verify_adr_signatures_against_policy(
            reg,
            &src.uid,
            bound_digest,
            src.cortex_sig.as_deref(),
            src.cortex_signer.as_deref(),
            &src.cortex_sigs,
            &dst_target,
            dst_lock_floor,
            now_iso,
        )
        .verdict
        .is_approved()
    } else {
        dst_lock_floor <= 1
    }
}

fn collect_superseded_base_uids(
    unique_candidates: &BTreeMap<String, VerifiedBaseAdr>,
    all_axiom_ids_upper: &HashSet<String>,
    maintainers: Option<&MaintainersRegistry>,
    base_policy_lock: Option<&PolicyLockfile>,
    now_iso: &str,
) -> BTreeSet<String> {
    let mut superseded = BTreeSet::new();
    for src in unique_candidates.values() {
        for raw_target in &src.supersedes {
            let target_upper = raw_target.trim().to_ascii_uppercase();
            if target_upper.is_empty()
                || target_upper == src.uid_upper
                || target_upper.starts_with("AX-")
                || all_axiom_ids_upper.contains(&target_upper)
            {
                continue;
            }
            if let Some(dst) = unique_candidates.get(&target_upper)
                && is_supersedes_authorized_for_dst(
                    src,
                    dst,
                    maintainers,
                    base_policy_lock,
                    now_iso,
                )
            {
                superseded.insert(target_upper);
            }
        }
    }
    superseded
}

fn parse_and_verify_base_adr_file(
    batch: &mut GitBatchBlobReader,
    effective_base: &str,
    rel_path: &str,
    all_axiom_ids_upper: &HashSet<String>,
    verify_ctx: &StampedAdrVerifyContext<'_>,
    seen_uid_counts: &mut HashMap<String, usize>,
) -> Option<VerifiedBaseAdr> {
    let Some(safe_path) = sanitize_sarif_adr_path(rel_path) else {
        record_fallback_stem_uids(rel_path, seen_uid_counts);
        return None;
    };
    let raw = match batch.inspect_blob(effective_base, rel_path, MAX_ADR_FILE_BYTES) {
        GitTreeBlobOutcome::RegularUtf8(raw) => raw,
        _ => {
            record_fallback_stem_uids(rel_path, seen_uid_counts);
            return None;
        }
    };
    let Ok(parsed) = parse_markdown_adr(&raw) else {
        record_unparseable_adr_uids(rel_path, &raw, seen_uid_counts);
        return None;
    };
    let fm = parsed.frontmatter;
    let uid = fm
        .uid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| derive_canonical_adr_fallback_uid(Path::new(rel_path)));
    let uid_upper = uid.to_ascii_uppercase();
    *seen_uid_counts.entry(uid_upper.clone()).or_insert(0) += 1;

    if !is_valid_adr_uid(&uid)
        || uid_upper.starts_with("AX-")
        || all_axiom_ids_upper.contains(&uid_upper)
        || fm.epistemic_status != Some(EpistemicStatus::HumanVerified)
        || !matches!(
            fm.sensitivity,
            Some(Sensitivity::Public | Sensitivity::Shareable)
        )
    {
        return None;
    }

    let outcome = verify_stamped_adr_readonly(
        &raw,
        &uid,
        &parsed.body,
        parsed.raw_frontmatter_yaml.as_deref(),
        &fm,
        verify_ctx,
    );
    let (path_globs, is_high_risk, bound_digest) = match outcome {
        StampedAdrVerificationOutcome::Approved {
            stamp,
            path_globs,
            is_high_risk,
            is_constitutional,
            ..
        } if !is_constitutional => (path_globs, is_high_risk, Some(stamp.bound_digest)),
        StampedAdrVerificationOutcome::UnverifiedSolo {
            stamp: Some(stamp),
            path_globs,
            is_high_risk,
            is_constitutional,
        } if verify_ctx.maintainers.is_none() && !is_constitutional => {
            (path_globs, is_high_risk, Some(stamp.bound_digest))
        }
        _ => return None,
    };

    let raw_title = fm
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| extract_fallback_h1_title(&parsed.body));
    let title = raw_title
        .as_deref()
        .and_then(sanitize_sarif_adr_title)
        .filter(|t| !t.eq_ignore_ascii_case(&uid));

    Some(VerifiedBaseAdr {
        uid,
        uid_upper,
        title,
        path: safe_path,
        supersedes: fm.supersedes,
        path_globs,
        risk_tags: fm.risk_tags,
        is_high_risk,
        bound_digest,
        cortex_sig: fm.cortex_sig,
        cortex_signer: fm.cortex_signer,
        cortex_sigs: fm.cortex_sigs,
    })
}

fn load_verified_base_adrs(
    batch: &mut GitBatchBlobReader,
    ctx: &DiffAttributionCtx<'_>,
    all_axiom_ids_upper: &HashSet<String>,
    policy_warnings: &mut Vec<String>,
) -> BTreeMap<String, SarifAdrAttribution> {
    let (maintainers, actual_maintainers_blake3) =
        match load_base_maintainers_registry_with_hash(batch, ctx.policy_dir, ctx.effective_base) {
            MaintainersLookupWithHash::Team {
                registry,
                blake3_hex,
            } => (Some(registry), Some(blake3_hex)),
            MaintainersLookupWithHash::SoloMissing => (None, None),
            MaintainersLookupWithHash::Tampered(msg) => {
                policy_warnings.push(format!(
                    "ADR_ATTRIBUTION_DEGRADED: base maintainers unavailable ({msg}); emitted UID-only attribution"
                ));
                return BTreeMap::new();
            }
        };
    if let Some(lock) = ctx.base_policy_lock {
        let digest_ok = match (
            actual_maintainers_blake3.as_deref(),
            lock.maintainers_blake3.as_deref(),
        ) {
            (Some(actual), Some(expected)) => {
                constant_time_eq(actual.as_bytes(), expected.as_bytes())
            }
            (None, None) => true,
            _ => false,
        };
        if !digest_ok {
            policy_warnings.push(
                "ADR_ATTRIBUTION_DEGRADED: base `_genesis/maintainers.toml` digest mismatches `policy.lock.json`; emitted UID-only attribution".to_string(),
            );
            return BTreeMap::new();
        }
    }

    let deprecated_uids = match load_base_deprecated_uids(batch, ctx.effective_base) {
        Ok(set) => set,
        Err(msg) => {
            policy_warnings.push(format!(
                "ADR_ATTRIBUTION_DEGRADED: base lifecycle ledger unusable ({msg}); emitted UID-only attribution"
            ));
            return BTreeMap::new();
        }
    };

    let mut md_paths = match batch.list_markdown_files_in_dir(ctx.effective_base, "docs/adr") {
        Ok(paths) => paths,
        Err((_, msg)) => {
            policy_warnings.push(format!(
                "ADR_ATTRIBUTION_DEGRADED: base `docs/adr` scan rejected ({msg}); emitted UID-only attribution"
            ));
            return BTreeMap::new();
        }
    };
    md_paths.sort();

    let verify_ctx = StampedAdrVerifyContext {
        maintainers: maintainers.as_ref(),
        policy_lock: ctx.base_policy_lock,
        now_iso: ctx.now_iso,
    };
    let mut seen_uid_counts: HashMap<String, usize> = HashMap::new();
    let mut candidates: Vec<VerifiedBaseAdr> = Vec::new();
    for rel_path in md_paths {
        if let Some(cand) = parse_and_verify_base_adr_file(
            batch,
            ctx.effective_base,
            &rel_path,
            all_axiom_ids_upper,
            &verify_ctx,
            &mut seen_uid_counts,
        ) {
            candidates.push(cand);
        }
    }

    let mut unique_candidates = BTreeMap::new();
    for cand in candidates {
        if seen_uid_counts.get(&cand.uid_upper).copied().unwrap_or(0) == 1 {
            unique_candidates.insert(cand.uid_upper.clone(), cand);
        }
    }

    let superseded_uids = collect_superseded_base_uids(
        &unique_candidates,
        all_axiom_ids_upper,
        maintainers.as_ref(),
        ctx.base_policy_lock,
        ctx.now_iso,
    );

    let mut out = BTreeMap::new();
    for (uid_upper, cand) in unique_candidates {
        if deprecated_uids.contains(&uid_upper) || superseded_uids.contains(&uid_upper) {
            continue;
        }
        out.insert(
            uid_upper,
            SarifAdrAttribution {
                uid: cand.uid,
                title: cand.title,
                path: Some(cand.path),
            },
        );
    }
    out
}

fn collect_triggered_rule_enforces(
    triggered_ids: &BTreeSet<String>,
    rule_enforces: impl IntoIterator<Item = (String, Vec<String>)>,
) -> BTreeMap<String, Vec<String>> {
    let mut by_rule: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (rule_id, uids) in rule_enforces {
        if !triggered_ids.contains(&rule_id) || uids.is_empty() {
            continue;
        }
        let set = by_rule.entry(rule_id).or_default();
        for uid in uids {
            let trimmed = uid.trim();
            if is_valid_adr_uid(trimmed) {
                set.insert(trimmed.to_string());
            }
        }
    }
    by_rule
        .into_iter()
        .filter(|(_, set)| !set.is_empty())
        .map(|(k, set)| (k, set.into_iter().take(MAX_RULE_ENFORCES_UIDS).collect()))
        .collect()
}

fn resolve_rule_adr_attributions(
    batch: &mut GitBatchBlobReader,
    triggered_enforces: &BTreeMap<String, Vec<String>>,
    diff_ctx: Option<&DiffAttributionCtx<'_>>,
    policy_warnings: &mut Vec<String>,
) -> BTreeMap<String, Vec<SarifAdrAttribution>> {
    if triggered_enforces.is_empty() {
        return BTreeMap::new();
    }

    let enrich_allowed = diff_ctx.filter(|ctx| !ctx.suppress_enrichment);
    let (verified_axioms, verified_adrs) = if let Some(ctx) = enrich_allowed {
        let constitution = load_verified_base_constitution(
            batch,
            ctx.policy_dir,
            ctx.effective_base,
            ctx.base_policy_lock,
            policy_warnings,
        );
        let need_docs_adr = triggered_enforces.values().flatten().any(|uid| {
            let upper = uid.to_ascii_uppercase();
            !upper.starts_with("AX-") && !constitution.all_axiom_ids_upper.contains(&upper)
        });
        let adrs = if need_docs_adr {
            load_verified_base_adrs(batch, ctx, &constitution.all_axiom_ids_upper, policy_warnings)
        } else {
            BTreeMap::new()
        };
        (constitution.verified_axioms, adrs)
    } else {
        (BTreeMap::new(), BTreeMap::new())
    };

    let mut out = BTreeMap::new();
    for (rule_id, uids) in triggered_enforces {
        let resolved: Vec<SarifAdrAttribution> = uids
            .iter()
            .map(|uid| {
                let upper = uid.to_ascii_uppercase();
                verified_axioms
                    .get(&upper)
                    .or_else(|| verified_adrs.get(&upper))
                    .cloned()
                    .unwrap_or_else(|| SarifAdrAttribution {
                        uid: uid.clone(),
                        title: None,
                        path: None,
                    })
            })
            .collect();
        if !resolved.is_empty() {
            out.insert(rule_id.clone(), resolved);
        }
    }
    out
}

/// Populate `report.rule_adr_attributions` and emit optional Tier 1 SARIF `2.1.0` output.
pub(super) fn populate_tier1_attribution_and_sarif(
    batch: &mut GitBatchBlobReader,
    opts: &CiCheckOptions,
    ast_rules: &[CompiledAstPolicyRule],
    diff_ctx: Option<&DiffAttributionCtx<'_>>,
    report: &mut CiCheckReport,
) -> Result<(), (u8, String)> {
    let triggered_ids: BTreeSet<String> = report
        .tier1_blocking_violations
        .iter()
        .chain(report.tier1_advisory_violations.iter())
        .map(|v| v.rule_id.clone())
        .collect();
    let triggered_enforces = collect_triggered_rule_enforces(
        &triggered_ids,
        ast_rules.iter().map(|r| (r.id.clone(), r.enforces.clone())),
    );
    report.rule_adr_attributions = resolve_rule_adr_attributions(
        batch,
        &triggered_enforces,
        diff_ctx,
        &mut report.policy_warnings,
    );

    if let Some(ref sarif_path) = opts.sarif_out {
        let sarif_violations = combine_tier1_sarif_violations(
            &report.tier1_blocking_violations,
            &report.tier1_advisory_violations,
        );
        let mut rule_meta = collect_tier1_sarif_rule_metadata(ast_rules);
        apply_rule_adr_attributions_to_metadata(&mut rule_meta, &report.rule_adr_attributions);
        let sarif_log = build_combined_sarif_log_with_metadata(
            "cortex-ci-tier1",
            &sarif_violations,
            &[],
            &[],
            &report.custom_tier2a_audit_paths,
            &rule_meta,
        );
        write_sarif_checked(sarif_path, &opts.workspace, &sarif_log)?;
        report.sarif_out_path = Some(sarif_path.display().to_string());
    }
    Ok(())
}

/// Populate `report.rule_adr_attributions` and emit optional Tier 2 SARIF `2.1.0` output.
pub(super) fn populate_tier2_attribution_and_sarif(
    batch: &mut GitBatchBlobReader,
    opts: &CiCheckOptions,
    scip_rules: &[ScipPathAssertionRule],
    diff_ctx: Option<&DiffAttributionCtx<'_>>,
    report: &mut CiCheckReport,
) -> Result<(), (u8, String)> {
    let triggered_ids: BTreeSet<String> = report
        .tier2_blocking_violations
        .iter()
        .map(|v| v.rule_id.clone())
        .collect();
    let triggered_enforces = collect_triggered_rule_enforces(
        &triggered_ids,
        scip_rules
            .iter()
            .map(|r| (r.id.clone(), r.enforces.clone())),
    );
    report.rule_adr_attributions = resolve_rule_adr_attributions(
        batch,
        &triggered_enforces,
        diff_ctx,
        &mut report.policy_warnings,
    );

    if let Some(ref sarif_path) = opts.sarif_out {
        let mut rule_meta = collect_tier2_sarif_rule_metadata(scip_rules);
        apply_rule_adr_attributions_to_metadata(&mut rule_meta, &report.rule_adr_attributions);
        let sarif_log = build_combined_sarif_log_with_metadata(
            "cortex-ci-tier2",
            &[],
            &[],
            &report.tier2_blocking_violations,
            &report.custom_tier2a_audit_paths,
            &rule_meta,
        );
        write_sarif_checked(sarif_path, &opts.workspace, &sarif_log)?;
        report.sarif_out_path = Some(sarif_path.display().to_string());
    }
    Ok(())
}

/// Format a concise single-line governing-ADR suffix for CLI violation logs and `orchestrate`
/// feedback, enforcing UID-only formatting whenever `strictly_local` is `true`.
pub(crate) fn format_enforced_adrs_suffix(
    adrs: &[SarifAdrAttribution],
    strictly_local: bool,
) -> String {
    let normalized = normalize_enforced_adrs(adrs);
    if normalized.is_empty() {
        return String::new();
    }
    let parts: Vec<String> = normalized
        .into_iter()
        .map(|adr| {
            if strictly_local {
                return adr.uid;
            }
            match (adr.title.as_deref(), adr.path.as_deref()) {
                (Some(title), Some(path)) => format!("{} (\"{title}\", {path})", adr.uid),
                (Some(title), None) => format!("{} (\"{title}\")", adr.uid),
                (None, Some(path)) => format!("{} ({path})", adr.uid),
                (None, None) => adr.uid,
            }
        })
        .collect();
    format!(" [enforces: {}]", parts.join("; "))
}

/// Look up and format governing-ADR attribution for `rule_id` from `CiCheckReport`.
pub(crate) fn format_rule_adr_attribution_suffix(
    attributions: &BTreeMap<String, Vec<SarifAdrAttribution>>,
    rule_id: &str,
    strictly_local: bool,
) -> String {
    attributions
        .get(rule_id)
        .map(|adrs| format_enforced_adrs_suffix(adrs, strictly_local))
        .unwrap_or_default()
}
