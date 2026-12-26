//! Grant minting and `cortex grant approve` / `cortex grant add` CLI handlers (`ADR-0002`).

#![forbid(unsafe_code)]

use super::review::{canonical_standing_grant_payload, verify_standing_grant_sshsig_for_workspace};
use super::{
    GrantCliContext, confirm_grant_on_dev_tty_with_options, generate_audit_entry_id,
    generate_prefixed_id, map_events_store_cli_err, open_events_store_for_cli,
    resolve_grant_cli_context, resolve_requested_duration_with_subagents,
};
use crate::commands::common::resolve_home_dir_opt;
use crate::exit_codes::CanonicalExitCode;
use crate::grants::classify::classify_target_for_workspace_with_policy_for_op;
use crate::grants::consume::{canonical_workspace_root_str, collect_home_roots};
use crate::grants::store::{
    GrantStoreError, acquire_grants_lock, find_pending_request, load_or_create_grants_key,
    load_verified_workspace_grants, remove_pending_request_locked,
    save_verified_workspace_grants_locked,
};
use cortex_core::db::grant_audit_action;
use cortex_core::grants::{
    ActiveGrant, GRANT_STORE_SCHEMA_VERSION, GrantCapability, GrantDuration, GrantStatus,
    GrantStoreSnapshot, GrantTarget, GrantTier, OperationKind, PendingGrantRequest,
    format_unix_to_rfc3339_utc,
    parse_git_local_actions, sanitize_grant_reason, validate_canonical_target_scope,
    validate_grant_invariants,
};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

pub(super) struct ApproveGrantOptions<'a> {
    pub(super) request_id: &'a str,
    pub(super) once: bool,
    pub(super) ttl: Option<&'a str>,
    pub(super) session: Option<&'a str>,
    pub(super) permanent: bool,
    pub(super) review_days: Option<u16>,
    pub(super) signer: Option<&'a str>,
    pub(super) sign_key: Option<&'a Path>,
    pub(super) sig: Option<&'a str>,
    pub(super) ack_secret_risk: bool,
    pub(super) allow_subagents: bool,
    pub(super) workspace_opt: Option<PathBuf>,
    pub(super) json_out: bool,
}

pub(super) struct AddGrantOptions<'a> {
    pub(super) path_opt: Option<&'a str>,
    pub(super) mode_opt: Option<&'a str>,
    pub(super) recursive: bool,
    pub(super) git_local_opt: Option<&'a str>,
    pub(super) once: bool,
    pub(super) ttl: Option<&'a str>,
    pub(super) session: Option<&'a str>,
    pub(super) permanent: bool,
    pub(super) review_days: Option<u16>,
    pub(super) signer: Option<&'a str>,
    pub(super) sign_key: Option<&'a Path>,
    pub(super) sig: Option<&'a str>,
    pub(super) ack_secret_risk: bool,
    pub(super) allow_subagents: bool,
    pub(super) reason_opt: Option<&'a str>,
    pub(super) workspace_opt: Option<PathBuf>,
    pub(super) json_out: bool,
}

/// Persist a validated, human-confirmed [`ActiveGrant`] into BOTH `$CORTEX_HOME/grants/`
/// (signed flat-file projection + monotonic `epoch.lock`) and `events.sqlite` (`access_grants`
/// + `audit_ledger`).
#[allow(clippy::too_many_arguments)]
pub fn mint_grant_into_store(
    grants_dir: &Path,
    events_db_opt: Option<&Path>,
    workspace_ns: &str,
    request_id: Option<&str>,
    tier: GrantTier,
    capability: GrantCapability,
    target: GrantTarget,
    duration: GrantDuration,
    reason: &str,
    approved_by: &str,
    expires_at_unix: Option<u64>,
    expires_at: Option<String>,
    now_unix: u64,
) -> Result<ActiveGrant, (CanonicalExitCode, String)> {
    mint_grant_into_store_with_subagents(
        grants_dir,
        events_db_opt,
        workspace_ns,
        request_id,
        tier,
        capability,
        target,
        duration,
        reason,
        approved_by,
        expires_at_unix,
        expires_at,
        now_unix,
        false,
    )
}

/// Persist a validated, human-confirmed [`ActiveGrant`] with explicit opt-in `allow_subagents`
/// delegation (`ADR-0027` §1).
#[allow(clippy::too_many_arguments)]
pub fn mint_grant_into_store_with_subagents(
    grants_dir: &Path,
    events_db_opt: Option<&Path>,
    workspace_ns: &str,
    request_id: Option<&str>,
    tier: GrantTier,
    capability: GrantCapability,
    target: GrantTarget,
    duration: GrantDuration,
    reason: &str,
    approved_by: &str,
    expires_at_unix: Option<u64>,
    expires_at: Option<String>,
    now_unix: u64,
    allow_subagents: bool,
) -> Result<ActiveGrant, (CanonicalExitCode, String)> {
    let grant_id =
        generate_prefixed_id("GRT").map_err(|e| (CanonicalExitCode::SandboxUnavailable, e))?;
    let created_at = format_unix_to_rfc3339_utc(now_unix);
    let clean_reason = sanitize_grant_reason(reason);

    let mut grant = ActiveGrant {
        grant_id,
        request_id: request_id.map(ToOwned::to_owned),
        workspace_ns: workspace_ns.to_string(),
        tier,
        capability,
        target,
        duration,
        status: GrantStatus::Active,
        reason: clean_reason,
        approved_by: approved_by.to_string(),
        created_at: created_at.clone(),
        created_at_unix: now_unix,
        expires_at,
        expires_at_unix,
        consumed_at: None,
        revoked_at: None,
        use_count: 0,
        allow_subagents,
        mac_hex: String::new(),
    };
    validate_grant_invariants(&grant).map_err(|e| (CanonicalExitCode::PolicyTamperDetected, e))?;

    let ev_store_opt = open_events_store_for_cli(
        events_db_opt,
        "failed opening grant audit ledger before mint",
    )?;

    let _lock = acquire_grants_lock(grants_dir)
        .map_err(|e| (CanonicalExitCode::PolicyTamperDetected, e.to_string()))?;
    let key = load_or_create_grants_key(grants_dir)
        .map_err(|e| (CanonicalExitCode::PolicyTamperDetected, e.to_string()))?;
    let mut snap = load_verified_workspace_grants(grants_dir, workspace_ns)
        .map_err(|e| (CanonicalExitCode::PolicyTamperDetected, e.to_string()))?
        .unwrap_or(GrantStoreSnapshot {
            schema_version: GRANT_STORE_SCHEMA_VERSION,
            workspace_ns: workspace_ns.to_string(),
            store_generation: 0,
            updated_at: created_at.clone(),
            grants: Vec::new(),
            revoked_tombstones: Vec::new(),
            store_mac_hex: String::new(),
        });

    snap.grants.push(grant.clone());
    snap.updated_at = created_at.clone();
    save_verified_workspace_grants_locked(grants_dir, &key, &mut snap).map_err(|e| {
        let code = match e {
            GrantStoreError::ResourceLimit(_) => CanonicalExitCode::ShallowRepoOrUsage,
            _ => CanonicalExitCode::PolicyTamperDetected,
        };
        (code, e.to_string())
    })?;
    if let Some(saved) = snap.grants.last() {
        grant = saved.clone();
    }

    if let Some(req_id) = request_id {
        let _ = remove_pending_request_locked(grants_dir, workspace_ns, req_id, now_unix);
    }

    if let Some(ev_store) = ev_store_opt {
        ev_store.upsert_access_grant(&grant).map_err(|e| {
            map_events_store_cli_err("failed persisting approved grant in events.sqlite", e)
        })?;
        let action = grant_audit_action(grant.tier, "approved");
        let detail = json!({
            "grant_id": grant.grant_id,
            "request_id": grant.request_id,
            "tier": grant.tier.as_str(),
            "capability": grant.capability.as_str(),
            "target": grant.target.display_summary(),
            "mode": grant.duration.mode_str(),
            "expires_at": grant.expires_at,
            "approved_by": grant.approved_by,
            "allow_subagents": grant.allow_subagents,
        })
        .to_string();
        ev_store
            .record_grant_audit_entry(
                &generate_audit_entry_id("AUD-GRT"),
                &grant.approved_by,
                &action,
                Some(&grant.grant_id),
                workspace_ns,
                &detail,
                &created_at,
            )
            .map_err(|e| {
                map_events_store_cli_err(
                    &format!("failed persisting `{action}` audit ledger entry"),
                    e,
                )
            })?;
    }

    Ok(grant)
}

struct FinalizeMintParams<'a> {
    ctx: &'a GrantCliContext,
    action_slug: &'a str,
    action_label: &'a str,
    verb_label: &'a str,
    request_id: Option<&'a str>,
    tier: GrantTier,
    capability: GrantCapability,
    target: GrantTarget,
    duration: GrantDuration,
    exp_unix: Option<u64>,
    exp_iso: Option<String>,
    reason: &'a str,
    signer: Option<&'a str>,
    sign_key: Option<&'a Path>,
    sig: Option<&'a str>,
    allow_subagents: bool,
    json_out: bool,
}

fn validate_allow_subagents_pre_tty(
    tier: GrantTier,
    capability: GrantCapability,
    target: &GrantTarget,
    allow_subagents: bool,
) -> Result<(), (CanonicalExitCode, String)> {
    if !allow_subagents {
        return Ok(());
    }
    if tier != GrantTier::Tier2Grantable
        || capability != GrantCapability::FsRead
        || !matches!(target, GrantTarget::Path { .. })
    {
        return Err((
            CanonicalExitCode::PolicyTamperDetected,
            "POLICY_TAMPER_DETECTED: --allow-subagents is permitted ONLY on Tier-2A (`tier2_grantable`) read-only (`fs_read`) canonical path grants"
                .to_string(),
        ));
    }
    Ok(())
}

fn finalize_and_mint_grant(p: FinalizeMintParams<'_>) -> ExitCode {
    let target_disp = p.target.display_summary();
    let sshsig_maintainer = if let GrantDuration::Standing {
        review_horizon_days,
        ..
    } = &p.duration
    {
        let payload = canonical_standing_grant_payload(
            p.action_slug,
            &p.ctx.ws_ns,
            p.capability,
            &target_disp,
            *review_horizon_days,
        );
        let now_iso = format_unix_to_rfc3339_utc(p.ctx.now_unix);
        match verify_standing_grant_sshsig_for_workspace(
            &p.ctx.ws, &payload, p.signer, p.sign_key, p.sig, &now_iso,
        ) {
            Ok(id) => id,
            Err((code, msg)) => {
                eprintln!("{msg}");
                return ExitCode::from(code);
            }
        }
    } else {
        None
    };

    let tty_channel = match confirm_grant_on_dev_tty_with_options(
        p.action_label,
        p.tier,
        p.capability,
        &target_disp,
        &p.duration,
        p.reason,
        p.allow_subagents,
    ) {
        Ok(ch) => ch,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    let approved_by = match sshsig_maintainer {
        Some(mid) => format!("maintainer_sshsig:{mid}"),
        None => tty_channel,
    };

    match mint_grant_into_store_with_subagents(
        &p.ctx.grants_dir,
        p.ctx.events_db.as_deref(),
        &p.ctx.ws_ns,
        p.request_id,
        p.tier,
        p.capability,
        p.target,
        p.duration,
        p.reason,
        &approved_by,
        p.exp_unix,
        p.exp_iso,
        p.ctx.now_unix,
        p.allow_subagents,
    ) {
        Ok(grant) => {
            if p.json_out {
                crate::fmt::print_json(&grant);
            } else {
                let subagent_suffix = if grant.allow_subagents {
                    ", allow_subagents=true"
                } else {
                    ""
                };
                println!(
                    "{} {} (tier={}, cap={}, mode={}, target={}, expires={}{})",
                    p.verb_label,
                    grant.grant_id,
                    grant.tier.as_str(),
                    grant.capability.as_str(),
                    grant.duration.mode_str(),
                    grant.target.display_summary(),
                    grant.expires_at.as_deref().unwrap_or("standing"),
                    subagent_suffix
                );
            }
            ExitCode::SUCCESS
        }
        Err((code, msg)) => {
            eprintln!("{msg}");
            ExitCode::from(code)
        }
    }
}

/// Resolve effective duration flags for `cortex grant approve`: when the human omits all four
/// duration flags (`--once`, `--ttl`, `--session`, `--permanent`), default to
/// `pending.suggested_duration` (still validated through `resolve_requested_duration_with_subagents`).
pub(super) fn resolve_approve_duration_defaults<'a>(
    once: bool,
    ttl: Option<&'a str>,
    session: Option<&'a str>,
    permanent: bool,
    suggested_duration: &'a str,
    pending_session_id: Option<&'a str>,
) -> (bool, Option<&'a str>, Option<&'a str>) {
    if once || ttl.is_some() || session.is_some() || permanent {
        return (once, ttl, session);
    }
    let suggested = suggested_duration.trim();
    if suggested.eq_ignore_ascii_case("once") {
        (true, None, None)
    } else if suggested.eq_ignore_ascii_case("session") {
        match pending_session_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(sid) => (false, None, Some(sid)),
            None => (false, Some("1h"), None),
        }
    } else if !suggested.is_empty() && !suggested.eq_ignore_ascii_case("permanent") {
        (false, Some(suggested), None)
    } else {
        (false, None, None)
    }
}

fn reclassify_pending_path_target(
    ctx: &GrantCliContext,
    pending: &PendingGrantRequest,
) -> Result<GrantTier, ExitCode> {
    let mut effective_tier = pending.tier;
    if let GrantTarget::Path {
        ref canonical_path,
        recursive,
        ..
    } = pending.target
    {
        let home_opt = resolve_home_dir_opt();
        let cortex_home_opt = ctx.grants_dir.parent();
        let policy = cortex_core::policy_ratchet::load_verified_repo_path_policy_fast(&ctx.ws)
            .map_err(|msg| {
                eprintln!("{msg}");
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
            })?;
        let classified = classify_target_for_workspace_with_policy_for_op(
            canonical_path,
            &ctx.ws,
            home_opt.as_deref(),
            cortex_home_opt,
            &policy,
            OperationKind::from_capability(pending.capability),
        )
        .map_err(|msg| {
            eprintln!("{msg}");
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
        })?;
        if classified.saw_symlink || !classified.tier.is_grantable() {
            eprintln!(
                "{}: target `{}` cannot be approved (tier={}, symlink={})",
                classified.tier.denial_code(),
                classified.canonical_path,
                classified.tier.as_str(),
                classified.saw_symlink
            );
            return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        }
        if classified.tier == GrantTier::Tier2SensitiveBreakGlass
            && (recursive || classified.is_existing_dir)
        {
            eprintln!(
                "TIER2_SENSITIVE_BREAK_GLASS: directory/recursive grants are FORBIDDEN for Tier 2B"
            );
            return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        }
        let ws_canon = canonical_workspace_root_str(&ctx.ws);
        let home_roots = collect_home_roots(home_opt.as_deref());
        if let Err(msg) = validate_canonical_target_scope(
            classified.tier,
            &classified.canonical_path,
            recursive,
            &ws_canon,
            &home_roots,
        ) {
            eprintln!("{msg}");
            return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        }
        effective_tier = effective_tier.max_precedence(classified.tier);
    }
    Ok(effective_tier)
}

pub(super) fn run_grant_approve(opts: ApproveGrantOptions<'_>) -> ExitCode {
    let ctx =
        match resolve_grant_cli_context("cortex grant approve", opts.workspace_opt, true, true) {
            Ok(c) => c,
            Err(code) => return code,
        };

    let pending =
        match find_pending_request(&ctx.grants_dir, &ctx.ws_ns, opts.request_id, ctx.now_unix) {
            Ok(Some(p)) => p,
            Ok(None) => {
                eprintln!(
                    "pending grant request `{}` not found or expired for workspace `{}`",
                    opts.request_id, ctx.ws_ns
                );
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        };

    // Re-classify path targets at approval time to defeat TOCTOU between request and approve (`TM-01`, `TM-07`).
    let effective_tier = match reclassify_pending_path_target(&ctx, &pending) {
        Ok(t) => t,
        Err(code) => return code,
    };

    if effective_tier == GrantTier::Tier2SensitiveBreakGlass && !opts.ack_secret_risk {
        eprintln!(
            "TIER2_SENSITIVE_BREAK_GLASS: approving Tier-2B secret/persistence target requires explicit `--ack-secret-risk` flag"
        );
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    // `pending.request_subagent_read` is an untrusted advisory hint only and MUST NEVER enable
    // `allow_subagents`; strictly require explicit human `--allow-subagents` flag (`ADR-0027` §1).
    let allow_subagents = opts.allow_subagents;
    if let Err((code, msg)) = validate_allow_subagents_pre_tty(
        effective_tier,
        pending.capability,
        &pending.target,
        allow_subagents,
    ) {
        eprintln!("{msg}");
        return ExitCode::from(code);
    }

    let (eff_once, eff_ttl, eff_session) = resolve_approve_duration_defaults(
        opts.once,
        opts.ttl,
        opts.session,
        opts.permanent,
        &pending.suggested_duration,
        pending.session_id.as_deref(),
    );

    let (duration, exp_unix, exp_iso) = match resolve_requested_duration_with_subagents(
        effective_tier,
        pending.capability,
        eff_once,
        eff_ttl,
        eff_session,
        pending.session_id.as_deref(),
        opts.permanent,
        opts.review_days,
        ctx.now_unix,
        allow_subagents,
    ) {
        Ok(v) => v,
        Err((code, msg)) => {
            eprintln!("{msg}");
            return ExitCode::from(code);
        }
    };

    finalize_and_mint_grant(FinalizeMintParams {
        ctx: &ctx,
        action_slug: "approve",
        action_label: "cortex grant approve",
        verb_label: "Approved grant",
        request_id: Some(&pending.request_id),
        tier: effective_tier,
        capability: pending.capability,
        target: pending.target,
        duration,
        exp_unix,
        exp_iso,
        reason: &pending.reason,
        signer: opts.signer,
        sign_key: opts.sign_key,
        sig: opts.sig,
        allow_subagents,
        json_out: opts.json_out,
    })
}

pub(super) fn run_grant_add(opts: AddGrantOptions<'_>) -> ExitCode {
    let ctx = match resolve_grant_cli_context("cortex grant add", opts.workspace_opt, true, true) {
        Ok(c) => c,
        Err(code) => return code,
    };

    let (tier, capability, target) = match (opts.path_opt, opts.git_local_opt) {
        (Some(_), Some(_)) | (None, None) => {
            eprintln!(
                "specify exactly one of `--path <PATH> --mode <read|write>` or `--git-local <add,commit,branch,stash>`"
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
        (None, Some(actions_raw)) => {
            if opts.recursive || opts.mode_opt.is_some() {
                eprintln!("--recursive and --mode cannot be combined with --git-local");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
            let actions = match parse_git_local_actions(actions_raw) {
                Ok(a) => a,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                }
            };
            (
                GrantTier::Tier2Grantable,
                GrantCapability::GitLocalWrite,
                GrantTarget::GitLocal { actions },
            )
        }
        (Some(raw_path), None) => {
            let cap = match opts.mode_opt.and_then(GrantCapability::from_str_strict) {
                Some(GrantCapability::FsRead) => GrantCapability::FsRead,
                Some(GrantCapability::FsWrite) => GrantCapability::FsWrite,
                _ => {
                    eprintln!("--path requires `--mode read` or `--mode write`");
                    return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                }
            };
            let home_opt = resolve_home_dir_opt();
            let cortex_home_opt = ctx.grants_dir.parent();
            let policy =
                match cortex_core::policy_ratchet::load_verified_repo_path_policy_fast(&ctx.ws) {
                    Ok(p) => p,
                    Err(msg) => {
                        eprintln!("{msg}");
                        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                    }
                };
            let classified = match classify_target_for_workspace_with_policy_for_op(
                raw_path,
                &ctx.ws,
                home_opt.as_deref(),
                cortex_home_opt,
                &policy,
                OperationKind::from_capability(cap),
            ) {
                Ok(c) => c,
                Err(msg) => {
                    eprintln!("{msg}");
                    let code = if msg.contains("POLICY_TAMPER_DETECTED") {
                        CanonicalExitCode::PolicyTamperDetected
                    } else {
                        CanonicalExitCode::ShallowRepoOrUsage
                    };
                    return ExitCode::from(code);
                }
            };
            if classified.saw_symlink {
                eprintln!("POLICY_TAMPER_DETECTED: refusing symlinked target `{raw_path}`");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
            if !classified.tier.is_grantable() {
                eprintln!(
                    "{}: target `{}` (tier={}) is not grantable",
                    classified.tier.denial_code(),
                    classified.canonical_path,
                    classified.tier.as_str()
                );
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
            if classified.tier == GrantTier::Tier2SensitiveBreakGlass {
                if opts.recursive || classified.is_existing_dir {
                    eprintln!(
                        "TIER2_SENSITIVE_BREAK_GLASS: single canonical file ONLY (directory/recursive forbidden for Tier 2B)"
                    );
                    return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                }
                if !opts.ack_secret_risk {
                    eprintln!(
                        "TIER2_SENSITIVE_BREAK_GLASS: granting Tier-2B target `{}` requires explicit `--ack-secret-risk`",
                        classified.canonical_path
                    );
                    return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                }
            }

            let ws_canon = canonical_workspace_root_str(&ctx.ws);
            let home_roots = collect_home_roots(home_opt.as_deref());
            if let Err(msg) = validate_canonical_target_scope(
                classified.tier,
                &classified.canonical_path,
                opts.recursive,
                &ws_canon,
                &home_roots,
            ) {
                eprintln!("{msg}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }

            (
                classified.tier,
                cap,
                GrantTarget::Path {
                    canonical_path: classified.canonical_path,
                    recursive: opts.recursive,
                    anchor_ancestor: classified.anchor_ancestor,
                    rel_tail: classified.rel_tail,
                },
            )
        }
    };

    if let Err((code, msg)) =
        validate_allow_subagents_pre_tty(tier, capability, &target, opts.allow_subagents)
    {
        eprintln!("{msg}");
        return ExitCode::from(code);
    }

    let (duration, exp_unix, exp_iso) = match resolve_requested_duration_with_subagents(
        tier,
        capability,
        opts.once,
        opts.ttl,
        opts.session,
        None,
        opts.permanent,
        opts.review_days,
        ctx.now_unix,
        opts.allow_subagents,
    ) {
        Ok(v) => v,
        Err((code, msg)) => {
            eprintln!("{msg}");
            return ExitCode::from(code);
        }
    };

    let reason = sanitize_grant_reason(opts.reason_opt.unwrap_or("Direct human CLI grant"));
    finalize_and_mint_grant(FinalizeMintParams {
        ctx: &ctx,
        action_slug: "add",
        action_label: "cortex grant add",
        verb_label: "Granted",
        request_id: None,
        tier,
        capability,
        target,
        duration,
        exp_unix,
        exp_iso,
        reason: &reason,
        signer: opts.signer,
        sign_key: opts.sign_key,
        sig: opts.sig,
        allow_subagents: opts.allow_subagents,
        json_out: opts.json_out,
    })
}
