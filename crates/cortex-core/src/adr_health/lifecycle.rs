//! Verified `_cortex/adr_lifecycle.json` evaluation for `cortex adr health`
//! (`ADR-20261222-9807F7` §4.1).

#![forbid(unsafe_code)]

use super::workspace_files::{WorkspaceContext, is_os_sandbox_eperm_io};
use super::{
    AdrHealthConfig, AdrHealthError, AdrHealthFinding, AdrHealthSeverity, CODE_ADR_CONTESTED,
    CODE_ADR_LIFECYCLE_INVALID, CODE_ADR_LIFECYCLE_UNPINNED, ParsedLocalAdr,
};
use crate::adr_id::derive_canonical_adr_fallback_uid;
use crate::adr_lifecycle::{
    ADR_LIFECYCLE_LEDGER_REL_PATH, AdrContestStatus, AdrLifecycleEntry, AdrLifecycleLedger,
    AdrLifecycleStatus, AdrRevocationKind, SoloPinOutcome,
    load_adr_lifecycle_ledger_nofollow_with_raw, verify_adr_lifecycle_entry_against_policy,
    verify_solo_lifecycle_pin,
};
use crate::ipc_auth::constant_time_eq;
use crate::maintainers::{DecisionScopeTarget, SignatureDecision, verify_adr_veto_sshsig};
use crate::md_sync::{
    MarkdownFrontmatter, adr_frontmatter_signing_digest, parse_markdown_adr,
    raw_body_after_frontmatter,
};
use crate::path_globs::extract_path_globs_from_text;
use crate::policy_ratchet::effective_quorum_floor;
use crate::schema::{EpistemicStatus, NodeType, Reversibility, Sensitivity};
use crate::util::parse_iso_epoch_days;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io;
use std::path::Path;

/// Verified lifecycle metadata for a visible deprecated ADR entry used to distinguish
/// historical amendments to a later-evolved ADR from fresh or non-evolution deprecations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LedgerDeprecatedMeta {
    pub(crate) revocation_kind: Option<AdrRevocationKind>,
    pub(crate) superseded_by: Option<String>,
    pub(crate) updated_at: String,
}

pub(crate) struct LifecycleHealthOutcome {
    pub(crate) ledger_deprecated_uids: HashSet<String>,
    pub(crate) ledger_deprecated_visible_meta: HashMap<String, LedgerDeprecatedMeta>,
    pub(crate) ledger_superseded_by: Vec<(String, String, String)>,
    pub(crate) ledger_last_reviewed_by_upper: HashMap<String, String>,
    pub(crate) ledger_contested_uids: HashSet<String>,
    pub(crate) rotated_signer_deprecated_ok: HashSet<String>,
    pub(crate) pin_sandbox_restricted: bool,
    pub(crate) findings: Vec<AdrHealthFinding>,
}

struct TargetAdrInfo {
    rel_path: String,
    fm: MarkdownFrontmatter,
    path_globs: Vec<String>,
    effective_sensitivity: Sensitivity,
    body_stamp_verified_lower: Option<String>,
    bound_digest: Option<String>,
    is_constitutional: bool,
    is_high_risk: bool,
    git_vetoers: BTreeSet<String>,
}

fn verify_body_stamp_and_bound(raw_md: &str, fm: &MarkdownFrontmatter, parsed_body: &str) -> (Option<String>, Option<String>) {
    let sb = fm.stamped_blake3.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let cs = fm.cortex_stamp.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if let (Some(a), Some(b)) = (sb, cs)
        && !constant_time_eq(
            a.to_ascii_lowercase().as_bytes(),
            b.to_ascii_lowercase().as_bytes(),
        )
    {
        return (None, None);
    }
    let Some(stamp_hex) = sb.or(cs) else {
        return (None, None);
    };
    if stamp_hex.len() != 64 || !stamp_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return (None, None);
    }
    let stamp_lower = stamp_hex.to_ascii_lowercase();
    let raw_after = raw_body_after_frontmatter(raw_md).trim_start_matches(['\r', '\n']);
    let raw_stripped_nl = raw_after.trim_end_matches(['\r', '\n']);
    let h1 = blake3::hash(raw_after.as_bytes()).to_hex().to_string();
    let h2 = blake3::hash(raw_stripped_nl.as_bytes()).to_hex().to_string();
    let h3 = blake3::hash(parsed_body.trim().as_bytes()).to_hex().to_string();
    let matches = constant_time_eq(h1.as_bytes(), stamp_lower.as_bytes())
        || constant_time_eq(h2.as_bytes(), stamp_lower.as_bytes())
        || constant_time_eq(h3.as_bytes(), stamp_lower.as_bytes());
    if !matches {
        return (None, None);
    }
    let expected_bound = adr_frontmatter_signing_digest(fm, &stamp_lower);
    if let Some(claimed_bound) = fm
        .cortex_bound_blake3
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && (claimed_bound.len() != 64
            || !claimed_bound.bytes().all(|b| b.is_ascii_hexdigit())
            || !constant_time_eq(
                claimed_bound.to_ascii_lowercase().as_bytes(),
                expected_bound.as_bytes(),
            ))
    {
        return (Some(stamp_lower), None);
    }
    (Some(stamp_lower), Some(expected_bound))
}

struct TargetAdrInput<'a> {
    rel_path: String,
    raw: &'a str,
    parsed_body: &'a str,
    uid: &'a str,
    up: &'a str,
    fm: MarkdownFrontmatter,
    path_globs: Vec<String>,
}

fn build_target_adr_info(
    input: TargetAdrInput<'_>,
    ws_ctx: &WorkspaceContext,
    config: &AdrHealthConfig,
) -> TargetAdrInfo {
    let TargetAdrInput {
        rel_path,
        raw,
        parsed_body,
        uid,
        up,
        fm,
        path_globs,
    } = input;
    let (body_stamp, bound_digest) = verify_body_stamp_and_bound(raw, &fm, parsed_body);
    let is_constitutional = fm.epistemic_status == Some(EpistemicStatus::Constitutional)
        || fm.node_type == Some(NodeType::Axiom)
        || ws_ctx.constitution_axiom_ids.contains(up);
    let is_high_risk = fm.reversibility == Some(Reversibility::OneWayDoor) || is_constitutional;
    let mut git_vetoers = BTreeSet::new();
    if let (Some(reg), Some(bound)) = (ws_ctx.maintainers.as_ref(), bound_digest.as_ref()) {
        for sig in &fm.cortex_sigs {
            if sig.decision == SignatureDecision::Veto
                && !sig.sig.trim().is_empty()
                && let Some(vid) = verify_adr_veto_sshsig(
                    reg,
                    uid,
                    bound,
                    &sig.sig,
                    Some(sig.signer.as_str()).filter(|s| !s.trim().is_empty()),
                    &config.now_iso,
                )
            {
                git_vetoers.insert(vid);
            }
        }
    }
    let effective_sensitivity = fm.sensitivity.unwrap_or(Sensitivity::LocalOnly);
    TargetAdrInfo {
        rel_path,
        fm,
        path_globs,
        effective_sensitivity,
        body_stamp_verified_lower: body_stamp,
        bound_digest,
        is_constitutional,
        is_high_risk,
        git_vetoers,
    }
}

fn collect_target_adr_infos(
    parsed_adrs: &[ParsedLocalAdr],
    ws_ctx: &WorkspaceContext,
    config: &AdrHealthConfig,
    ledger_upper_uids: &HashSet<String>,
) -> HashMap<String, Vec<TargetAdrInfo>> {
    let mut map: HashMap<String, Vec<TargetAdrInfo>> = HashMap::new();
    if ledger_upper_uids.is_empty() {
        return map;
    }

    // Reuse already-parsed `docs/adr/` entries without re-running YAML deserialization.
    for adr in parsed_adrs {
        let up = adr.uid.to_ascii_uppercase();
        if !ledger_upper_uids.contains(&up) {
            continue;
        }
        let Some(raw) = adr
            .raw_file_idx
            .and_then(|idx| ws_ctx.adr_files.get(idx))
            .and_then(|f| f.content.as_deref().ok())
        else {
            continue;
        };
        // Use the un-substituted raw body after frontmatter so empty-body ADRs hash `""` rather
        // than the title/UID fallback stored on `ParsedLocalAdr.parsed_body`.
        let raw_body = raw_body_after_frontmatter(raw).trim();
        let info = build_target_adr_info(
            TargetAdrInput {
                rel_path: adr.rel_path.clone(),
                raw,
                parsed_body: raw_body,
                uid: &adr.uid,
                up: &up,
                fm: adr.frontmatter.clone(),
                path_globs: adr.path_globs.clone(),
            },
            ws_ctx,
            config,
        );
        map.entry(up).or_default().push(info);
    }

    // Parse `_cortex/decisions/` external ADRs only when the lifecycle ledger is non-empty.
    for file in &ws_ctx.external_decision_files {
        let Ok(raw) = file.content.as_deref() else {
            continue;
        };
        let Ok(parsed) = parse_markdown_adr(raw) else {
            continue;
        };
        let fm = parsed.frontmatter;
        let uid = fm
            .uid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| derive_canonical_adr_fallback_uid(Path::new(&file.rel_path)));
        let up = uid.to_ascii_uppercase();
        if !ledger_upper_uids.contains(&up) {
            continue;
        }
        let path_globs = if !fm.path_globs.is_empty() {
            fm.path_globs.clone()
        } else {
            parsed
                .raw_frontmatter_yaml
                .as_deref()
                .map(extract_path_globs_from_text)
                .unwrap_or_default()
        };
        let info = build_target_adr_info(
            TargetAdrInput {
                rel_path: file.rel_path.clone(),
                raw,
                parsed_body: &parsed.body,
                uid: &uid,
                up: &up,
                fm,
                path_globs,
            },
            ws_ctx,
            config,
        );
        map.entry(up).or_default().push(info);
    }
    map
}

fn invalid_finding(uid: Option<String>, path: Option<String>, message: String) -> AdrHealthFinding {
    AdrHealthFinding {
        code: CODE_ADR_LIFECYCLE_INVALID.to_string(),
        severity: AdrHealthSeverity::Error,
        uid,
        related_uid: None,
        path,
        message,
    }
}

pub(crate) fn evaluate_lifecycle_ledger_health(
    parsed_adrs: &[ParsedLocalAdr],
    ws_ctx: &WorkspaceContext,
    config: &AdrHealthConfig,
    strictly_local: bool,
) -> Result<LifecycleHealthOutcome, AdrHealthError> {
    let mut out = LifecycleHealthOutcome {
        ledger_deprecated_uids: HashSet::new(),
        ledger_deprecated_visible_meta: HashMap::new(),
        ledger_superseded_by: Vec::new(),
        ledger_last_reviewed_by_upper: HashMap::new(),
        ledger_contested_uids: HashSet::new(),
        rotated_signer_deprecated_ok: HashSet::new(),
        pin_sandbox_restricted: false,
        findings: Vec::new(),
    };

    let loaded_opt: Option<(AdrLifecycleLedger, Vec<u8>)> =
        match load_adr_lifecycle_ledger_nofollow_with_raw(&ws_ctx.canon_ws_root) {
            Ok(Some((ledger, raw, _))) => Some((ledger, raw)),
            Ok(None) => None,
            Err(e) if is_os_sandbox_eperm_io(&e) => {
                out.pin_sandbox_restricted = true;
                return Ok(out);
            }
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                return Err(AdrHealthError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: {e}"
                )));
            }
            Err(e) => {
                out.findings.push(invalid_finding(
                    None,
                    Some(ADR_LIFECYCLE_LEDGER_REL_PATH.to_string()),
                    format!("invalid `{ADR_LIFECYCLE_LEDGER_REL_PATH}`: {e}"),
                ));
                return Ok(out);
            }
        };

    // Solo mode: verify host-local keyed-MAC pin BEFORE short-circuiting on absent ledger
    // so deletion of a previously pinned ledger emits `ADR_LIFECYCLE_INVALID`.
    if ws_ctx.maintainers.is_none() {
        let (ledger_ref, raw_ref) = match loaded_opt.as_ref() {
            Some((l, r)) => (Some(l), Some(r.as_slice())),
            None => (None, None),
        };
        match verify_solo_lifecycle_pin(
            config.cortex_home.as_deref(),
            &ws_ctx.canon_ws_root,
            raw_ref,
            ledger_ref,
        ) {
            SoloPinOutcome::NotApplicable => return Ok(out),
            SoloPinOutcome::SandboxRestricted { .. } => {
                out.pin_sandbox_restricted = true;
                return Ok(out);
            }
            SoloPinOutcome::Unpinned { reason } => {
                out.findings.push(AdrHealthFinding {
                    code: CODE_ADR_LIFECYCLE_UNPINNED.to_string(),
                    severity: AdrHealthSeverity::Info,
                    uid: None,
                    related_uid: None,
                    path: Some(ADR_LIFECYCLE_LEDGER_REL_PATH.to_string()),
                    message: reason,
                });
                return Ok(out);
            }
            SoloPinOutcome::LedgerDeleted { pinned_revision } => {
                out.findings.push(invalid_finding(
                    None,
                    Some(ADR_LIFECYCLE_LEDGER_REL_PATH.to_string()),
                    format!(
                        "pinned solo lifecycle ledger (revision {pinned_revision}) was deleted from workspace"
                    ),
                ));
                return Ok(out);
            }
            SoloPinOutcome::Tamper { reason } => {
                out.findings.push(invalid_finding(
                    None,
                    Some(ADR_LIFECYCLE_LEDGER_REL_PATH.to_string()),
                    format!("solo lifecycle pin tamper: {reason}"),
                ));
                return Ok(out);
            }
            SoloPinOutcome::Verified { .. } => {}
        }
    }

    let Some((ledger, _raw)) = loaded_opt else {
        return Ok(out);
    };

    let ledger_upper_uids: HashSet<String> = ledger
        .entries
        .keys()
        .map(|k| k.to_ascii_uppercase())
        .collect();
    let targets = collect_target_adr_infos(parsed_adrs, ws_ctx, config, &ledger_upper_uids);
    let today_days = parse_iso_epoch_days(&config.now_iso);

    for (uid, entry) in &ledger.entries {
        let up = uid.to_ascii_uppercase();
        let Some(matches) = targets.get(&up) else {
            out.findings.push(invalid_finding(
                Some(uid.clone()),
                Some(ADR_LIFECYCLE_LEDGER_REL_PATH.to_string()),
                format!(
                    "lifecycle ledger entry `{uid}` does not match any ADR in `docs/adr/` or `_cortex/decisions/`"
                ),
            ));
            continue;
        };
        if matches.len() > 1 {
            out.findings.push(invalid_finding(
                Some(uid.clone()),
                Some(ADR_LIFECYCLE_LEDGER_REL_PATH.to_string()),
                format!(
                    "ADR_DUPLICATE_UID: lifecycle ledger entry `{uid}` matches multiple ADR files"
                ),
            ));
            continue;
        }
        let target = &matches[0];
        let visible = strictly_local || target.effective_sensitivity != Sensitivity::LocalOnly;
        let out_uid = visible.then(|| uid.clone());
        let disp_uid = if visible {
            uid.as_str()
        } else {
            "[redacted local_only ADR]"
        };
        let disp_target_path = if visible {
            target.rel_path.clone()
        } else {
            ADR_LIFECYCLE_LEDGER_REL_PATH.to_string()
        };

        if target.is_constitutional {
            out.findings.push(invalid_finding(
                out_uid,
                Some(ADR_LIFECYCLE_LEDGER_REL_PATH.to_string()),
                format!("lifecycle ledger cannot target CONSTITUTIONAL decision `{disp_uid}`"),
            ));
            continue;
        }
        let Some(ref expected_bound) = target.bound_digest else {
            out.findings.push(invalid_finding(
                out_uid,
                Some(disp_target_path),
                format!("target ADR `{disp_uid}` lacks a verified stamp/bound digest"),
            ));
            continue;
        };
        if !constant_time_eq(
            entry.target_bound_digest.as_bytes(),
            expected_bound.as_bytes(),
        ) {
            let msg = if target.body_stamp_verified_lower.is_some() {
                if visible {
                    format!(
                        "lifecycle ledger entry `{disp_uid}` target_bound_digest drifted after `--allow-restamp`; run `cortex adr review {disp_uid} --reaffirm` in /dev/tty"
                    )
                } else {
                    format!(
                        "lifecycle ledger entry `{disp_uid}` target_bound_digest drifted after `--allow-restamp`"
                    )
                }
            } else {
                format!("lifecycle ledger entry `{disp_uid}` target_bound_digest mismatch")
            };
            out.findings.push(invalid_finding(
                out_uid,
                Some(ADR_LIFECYCLE_LEDGER_REL_PATH.to_string()),
                msg,
            ));
            continue;
        }

        if let (Some(td), Some(lr)) = (today_days, entry.last_reviewed_at.as_deref())
            && let Some(lr_d) = parse_iso_epoch_days(lr)
            && lr_d > td.saturating_add(1)
        {
            out.findings.push(invalid_finding(
                out_uid.clone(),
                Some(ADR_LIFECYCLE_LEDGER_REL_PATH.to_string()),
                format!(
                    "lifecycle ledger entry `{disp_uid}` has future last_reviewed_at `{lr}` (> now + 1d)"
                ),
            ));
            continue;
        }

        if let Some(ref reg) = ws_ctx.maintainers {
            let lock_floor = ws_ctx
                .policy_lock
                .as_ref()
                .map(|l| effective_quorum_floor(&l.effective_controls, target.is_high_risk))
                .unwrap_or(1);
            let scope = DecisionScopeTarget {
                path_globs: &target.path_globs,
                risk_tags: &target.fm.risk_tags,
                is_high_risk: target.is_high_risk,
                is_constitutional: false,
            };
            match verify_adr_lifecycle_entry_against_policy(
                reg,
                &ledger.ledger_id,
                uid,
                entry,
                expected_bound,
                &scope,
                lock_floor,
                &target.git_vetoers,
                &config.now_iso,
            ) {
                Ok(audit) if audit.verdict.is_approved() => {}
                Ok(audit) => {
                    out.findings.push(invalid_finding(
                        out_uid,
                        Some(ADR_LIFECYCLE_LEDGER_REL_PATH.to_string()),
                        format!(
                            "lifecycle ledger entry `{disp_uid}` failed maintainer policy verdict ({:?})",
                            audit.verdict
                        ),
                    ));
                    continue;
                }
                Err(msg) => {
                    let safe_msg = if visible {
                        msg
                    } else {
                        format!("lifecycle ledger entry `{disp_uid}` failed cryptographic verification")
                    };
                    out.findings.push(invalid_finding(
                        out_uid,
                        Some(ADR_LIFECYCLE_LEDGER_REL_PATH.to_string()),
                        safe_msg,
                    ));
                    continue;
                }
            }
        }

        record_verified_entry(&mut out, uid, &up, entry, &target.rel_path, visible);
    }

    Ok(out)
}

fn record_verified_entry(
    out: &mut LifecycleHealthOutcome,
    uid: &str,
    up: &str,
    entry: &AdrLifecycleEntry,
    target_rel_path: &str,
    visible: bool,
) {
    if let Some(ref lr) = entry.last_reviewed_at {
        out.ledger_last_reviewed_by_upper
            .insert(up.to_string(), lr.clone());
    }
    match entry.status {
        AdrLifecycleStatus::Deprecated => {
            out.ledger_deprecated_uids.insert(up.to_string());
            out.rotated_signer_deprecated_ok.insert(up.to_string());
            if visible {
                out.ledger_deprecated_visible_meta.insert(
                    up.to_string(),
                    LedgerDeprecatedMeta {
                        revocation_kind: entry.revocation_kind,
                        superseded_by: entry.superseded_by.clone(),
                        updated_at: entry.updated_at.clone(),
                    },
                );
                if let Some(ref sup) = entry.superseded_by {
                    out.ledger_superseded_by.push((
                        uid.to_string(),
                        target_rel_path.to_string(),
                        sup.clone(),
                    ));
                }
            }
        }
        AdrLifecycleStatus::Active => {
            if entry.contest_status == AdrContestStatus::Contested {
                out.ledger_contested_uids.insert(up.to_string());
            }
        }
    }
}

fn is_pure_rotated_signer_stamp_message(msg: &str) -> bool {
    let mut saw_any = false;
    for part in msg.split("; ") {
        let clean = part.trim();
        if clean.is_empty() {
            continue;
        }
        saw_any = true;
        let Some(rest) = clean.strip_prefix("[UNAPPROVED_EPISTEMIC_STATUS] ") else {
            return false;
        };
        if !rest.contains("maintainer signature policy rejected sealed ADR")
            && !rest.contains("is unsigned while")
        {
            return false;
        }
    }
    saw_any
}

/// Suppress false `ADR_BROKEN_STAMP` findings on rotated-original-signer ADRs that are validly
/// deprecated by active maintainers in `_cortex/adr_lifecycle.json` (body/bound intact).
/// Uses a strict positive allowlist so security findings (`PROMPT_INJECTION_DETECTED`,
/// `FORBIDDEN_UNICODE_CONTROL`, `INVALID_ADR_UID`, etc.) are NEVER suppressed.
pub(crate) fn suppress_rotated_deprecated_stamp_errors(
    rotated_ok: &HashSet<String>,
    parsed_adrs: &mut [ParsedLocalAdr],
    findings: &mut Vec<AdrHealthFinding>,
) {
    if rotated_ok.is_empty() {
        return;
    }
    let mut suppressed_uids: HashSet<String> = HashSet::new();
    findings.retain(|f| {
        if f.code == super::CODE_ADR_BROKEN_STAMP
            && let Some(u) = f.uid.as_deref()
            && rotated_ok.contains(&u.to_ascii_uppercase())
            && is_pure_rotated_signer_stamp_message(&f.message)
        {
            suppressed_uids.insert(u.to_ascii_uppercase());
            return false;
        }
        true
    });
    for adr in parsed_adrs {
        if suppressed_uids.contains(&adr.uid.to_ascii_uppercase()) {
            adr.has_broken_stamp = false;
        }
    }
}

/// Merge `last_reviewed_at` timestamps across read-only SQLite and verified lifecycle ledger,
/// selecting the newest UTC timestamp per uppercase UID.
pub(crate) fn merge_last_reviewed_maps(
    mut db_map: HashMap<String, String>,
    ledger_map: HashMap<String, String>,
) -> HashMap<String, String> {
    for (up, lr) in ledger_map {
        let replace = match db_map.get(&up) {
            None => true,
            Some(existing) => {
                crate::util::parse_canonical_utc_sort_key(&lr)
                    >= crate::util::parse_canonical_utc_sort_key(existing)
            }
        };
        if replace {
            db_map.insert(up, lr);
        }
    }
    db_map
}

/// Emit `ADR_CONTESTED` (`Warning`) for active visible ADRs marked `contested` in either the
/// verified lifecycle ledger or read-only `adr_epistemic_meta` (`H12`-filtered).
pub(crate) fn emit_contested_findings(
    parsed_adrs: &[ParsedLocalAdr],
    contested_uids: &HashSet<String>,
    findings: &mut Vec<AdrHealthFinding>,
) {
    for adr in parsed_adrs {
        if !adr.is_active_sealed {
            continue;
        }
        if contested_uids.contains(&adr.uid.to_ascii_uppercase()) {
            findings.push(AdrHealthFinding {
                code: CODE_ADR_CONTESTED.to_string(),
                severity: AdrHealthSeverity::Warning,
                uid: Some(adr.uid.clone()),
                related_uid: None,
                path: Some(adr.rel_path.clone()),
                message: format!(
                    "active ADR `{}` is marked contested; inspect drift and run `cortex adr review {} --resolve-contest` or `--deprecate` in /dev/tty",
                    adr.uid, adr.uid
                ),
            });
        }
    }
}
