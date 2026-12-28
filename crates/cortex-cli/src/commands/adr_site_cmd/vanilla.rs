//! Mixed-workspace safe vanilla Nygard/MADR ADR collection for `cortex adr site --vanilla`.

#![forbid(unsafe_code)]

use super::PortalAdrItem;
use super::lifecycle::apply_verified_lifecycle_ledger_to_portal;
use super::render::{
    CollectedMarkdownAdrs, StrictAdrCollectState, StrictAdrVerifyEnv,
    collect_markdown_epistemic_edges, evaluate_strict_markdown_adr,
};
use super::rules_io::{tamper_err, usage_err};
use crate::ipc::current_euid;
use cortex_core::adr_dir_scan::{
    AdrDirScanError, canonicalize_workspace_root_nofollow, resolve_adr_dir_nofollow,
    scan_adr_dir_recursive_nofollow,
};
use cortex_core::adr_lifecycle::AdrLifecycleLedger;
use cortex_core::adr_vanilla::{VanillaParsedAdr, parse_vanilla_adr};
use cortex_core::{derive_canonical_adr_fallback_uid, is_valid_adr_uid};
use std::collections::BTreeSet;
use std::path::Path;
use std::process::ExitCode;

pub(super) fn map_site_scan_err(err: AdrDirScanError) -> (ExitCode, String) {
    match err {
        AdrDirScanError::Tamper(msg) => tamper_err(msg),
        AdrDirScanError::NotFound(msg)
        | AdrDirScanError::UsageOrLimit(msg)
        | AdrDirScanError::SandboxRestricted(msg) => usage_err(msg),
    }
}

fn truncate_utf8_at_most(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = 0;
    for (idx, ch) in s.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    &s[..end]
}

fn disambiguate_vanilla_uid(
    base_uid: String,
    dir_rel_path: &str,
    reserved_uids: &mut BTreeSet<String>,
) -> String {
    let up = base_uid.to_ascii_uppercase();
    if reserved_uids.insert(up) {
        return base_uid;
    }
    let digest = blake3::hash(dir_rel_path.as_bytes()).to_hex().to_uppercase();
    let suffix = &digest[..6];
    let prefix = truncate_utf8_at_most(&base_uid, 57).trim_end_matches('-');
    let safe_prefix = if prefix.is_empty() { "ADR" } else { prefix };
    let candidate = format!("{safe_prefix}-{suffix}");
    reserved_uids.insert(candidate.to_ascii_uppercase());
    candidate
}

fn build_vanilla_portal_item(
    parsed: VanillaParsedAdr,
    dir_rel_path: &str,
    reserved_uids: &mut BTreeSet<String>,
) -> PortalAdrItem {
    let base_uid = parsed
        .uid
        .as_deref()
        .map(str::trim)
        .filter(|s| is_valid_adr_uid(s))
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| derive_canonical_adr_fallback_uid(Path::new(dir_rel_path)));
    let uid = disambiguate_vanilla_uid(base_uid, dir_rel_path, reserved_uids);
    PortalAdrItem {
        uid,
        title: parsed.title,
        body: parsed.body,
        epistemic_status: "VANILLA_UNVERIFIED".to_string(),
        stage_status: parsed.status.as_stage_status().to_string(),
        reversibility: "one_way_door".to_string(),
        sensitivity: "unclassified".to_string(),
        valid_from: parsed.valid_date_ymd.unwrap_or_default(),
        review_horizon_days: 180,
        source: "vanilla-markdown".to_string(),
        last_reviewed_at: None,
        contest_status: None,
        enforcement_status: None,
        enforcing_rules: Vec::new(),
        advisory_rules: Vec::new(),
    }
}

pub(super) fn collect_vanilla_portal_adrs_nofollow(
    ws: &Path,
    dir_override: Option<&Path>,
    env: &StrictAdrVerifyEnv<'_>,
    loaded_ledger: Option<&AdrLifecycleLedger>,
    solo_ledger_verified: bool,
) -> Result<CollectedMarkdownAdrs, (ExitCode, String)> {
    let euid = current_euid();
    let canon_ws = canonicalize_workspace_root_nofollow(ws).map_err(map_site_scan_err)?;
    let Some(resolved) =
        resolve_adr_dir_nofollow(&canon_ws, dir_override, true, euid).map_err(map_site_scan_err)?
    else {
        return Ok(CollectedMarkdownAdrs {
            policy_lock: env.policy_lock_opt.cloned(),
            solo_ledger_verified,
            ..Default::default()
        });
    };
    let scanned = scan_adr_dir_recursive_nofollow(&canon_ws, &resolved, euid, true)
        .map_err(map_site_scan_err)?;

    let mut out: Vec<PortalAdrItem> = Vec::new();
    let mut state = StrictAdrCollectState::default();
    let mut reserved_uids: BTreeSet<String> = BTreeSet::new();
    let mut deferred_vanilla: Vec<(VanillaParsedAdr, String)> = Vec::new();

    // Pass 1: Evaluate all excluded and CORTEX-keyed files first so `blocked_uids` and verified
    // UIDs are complete before rendering unsealed vanilla files (`H11`/`H12` anti-shadowing).
    for file in scanned {
        let Ok(raw) = file.content else {
            state
                .blocked_uids
                .insert(derive_canonical_adr_fallback_uid(Path::new(&file.rel_path)));
            continue;
        };
        let parsed = parse_vanilla_adr(&raw, &file.rel_path);
        if parsed.inspection.explicit_local_only
            || parsed.inspection.unclosed_frontmatter
            || parsed.inspection.claimed_provisional
        {
            if let Some(u) = parsed.uid.or(parsed.inspection.raw_uid) {
                state.blocked_uids.insert(u);
            }
            continue;
        }
        if parsed.inspection.has_cortex_epistemic_or_sealing_keys {
            if let Some(item) = evaluate_strict_markdown_adr(
                &raw,
                &file.abs_path,
                resolved.is_canonical_docs_adr,
                env,
                &mut state,
            ) {
                reserved_uids.insert(item.uid.to_ascii_uppercase());
                out.push(item);
            }
            continue;
        }
        deferred_vanilla.push((parsed, file.dir_rel_path));
    }

    if resolved.is_canonical_docs_adr && let Some(ledger) = loaded_ledger {
        apply_verified_lifecycle_ledger_to_portal(
            ledger,
            env.maintainers_opt,
            env.policy_lock_opt,
            solo_ledger_verified,
            &state.approved_meta,
            &state.non_active_meta,
            env.now_iso,
            &mut out,
            &mut state.blocked_uids,
        )?;
    }

    // Pass 2: Reserve all blocked UIDs before assigning vanilla display UIDs so no unsealed
    // vanilla file can ever shadow a blocked, vetoed, secret, or verified CORTEX ADR UID.
    let blocked_upper: BTreeSet<String> = state
        .blocked_uids
        .iter()
        .map(|u| u.to_ascii_uppercase())
        .collect();
    reserved_uids.extend(blocked_upper.iter().cloned());
    for (parsed, dir_rel_path) in deferred_vanilla {
        out.push(build_vanilla_portal_item(
            parsed,
            &dir_rel_path,
            &mut reserved_uids,
        ));
    }

    let amendment_edges = collect_markdown_epistemic_edges(
        &state.approved_meta,
        &blocked_upper,
        env.constitution,
        env.maintainers_opt,
        env.policy_lock_opt,
        env.now_iso,
    );

    Ok(CollectedMarkdownAdrs {
        items: out,
        blocked_uids: blocked_upper,
        amendment_edges,
        policy_lock: env.policy_lock_opt.cloned(),
        solo_ledger_verified,
        resolved_adr_dir: Some(resolved.rel_dir),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disambiguate_vanilla_uid_handles_multibyte_utf8_without_panic() {
        let mut reserved = BTreeSet::new();
        let multibyte = format!("ADR-{}", "é".repeat(40)); // > 57 UTF-8 bytes
        let first = disambiguate_vanilla_uid(multibyte.clone(), "a.md", &mut reserved);
        let second = disambiguate_vanilla_uid(multibyte, "b.md", &mut reserved);
        assert_ne!(first, second);
        assert!(second.len() <= 64);
    }
}
