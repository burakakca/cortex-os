//! Grant minting and `cortex grant approve` / `cortex grant add` CLI handlers (`ADR-0002`).

#![forbid(unsafe_code)]

use super::review::{canonical_standing_grant_payload, verify_standing_grant_sshsig_for_workspace};
use super::{
    GrantCliContext, confirm_grant_on_dev_tty, generate_audit_entry_id, generate_prefixed_id,
    map_events_store_cli_err, open_events_store_for_cli, resolve_grant_cli_context,
    resolve_requested_duration,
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
    GrantStoreSnapshot, GrantTarget, GrantTier, OperationKind, format_unix_to_rfc3339_utc,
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
    let grant_id = generate_prefixed_id("GRT")
        .map_err(|e| (CanonicalExitCode::SandboxUnavailable, e))?;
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
        mac_hex: String::new(),
    };
    validate_grant_invariants(&grant)
        .map_err(|e| (CanonicalExitCode::PolicyTamperDetected, e))?;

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
    json_out: bool,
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
            &p.ctx.ws,
            &payload,
            p.signer,
            p.sign_key,
            p.sig,
            &now_iso,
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

    let tty_channel = match confirm_grant_on_dev_tty(
        p.action_label,
        p.tier,
        p.capability,
        &target_disp,
        &p.duration,
        p.reason,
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

    match mint_grant_into_store(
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
    ) {
        Ok(grant) => {
            if p.json_out {
                println!("{}", serde_json::to_string_pretty(&grant).unwrap_or_default());
            } else {
                println!(
                    "{} {} (tier={}, cap={}, mode={}, target={}, expires={})",
                    p.verb_label,
                    grant.grant_id,
                    grant.tier.as_str(),
                    grant.capability.as_str(),
                    grant.duration.mode_str(),
                    grant.target.display_summary(),
                    grant.expires_at.as_deref().unwrap_or("standing")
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

pub(super) fn run_grant_approve(opts: ApproveGrantOptions<'_>) -> ExitCode {
    let ctx = match resolve_grant_cli_context("cortex grant approve", opts.workspace_opt, true, true) {
        Ok(c) => c,
        Err(code) => return code,
    };

    let pending = match find_pending_request(&ctx.grants_dir, &ctx.ws_ns, opts.request_id, ctx.now_unix) {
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
    let mut effective_tier = pending.tier;
    if let GrantTarget::Path {
        ref canonical_path,
        recursive,
        ..
    } = pending.target
    {
        let home_opt = resolve_home_dir_opt();
        let cortex_home_opt = ctx.grants_dir.parent();
        let policy = match cortex_core::policy_ratchet::load_verified_repo_path_policy_fast(&ctx.ws)
        {
            Ok(p) => p,
            Err(msg) => {
                eprintln!("{msg}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        };
        let classified = match classify_target_for_workspace_with_policy_for_op(
            canonical_path,
            &ctx.ws,
            home_opt.as_deref(),
            cortex_home_opt,
            &policy,
            OperationKind::from_capability(pending.capability),
        ) {
            Ok(c) => c,
            Err(msg) => {
                eprintln!("{msg}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        };
        if classified.saw_symlink || !classified.tier.is_grantable() {
            eprintln!(
                "{}: target `{}` cannot be approved (tier={}, symlink={})",
                classified.tier.denial_code(),
                classified.canonical_path,
                classified.tier.as_str(),
                classified.saw_symlink
            );
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        if classified.tier == GrantTier::Tier2SensitiveBreakGlass
            && (recursive || classified.is_existing_dir)
        {
            eprintln!(
                "TIER2_SENSITIVE_BREAK_GLASS: directory/recursive grants are FORBIDDEN for Tier 2B"
            );
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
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
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        effective_tier = effective_tier.max_precedence(classified.tier);
    }

    if effective_tier == GrantTier::Tier2SensitiveBreakGlass && !opts.ack_secret_risk {
        eprintln!(
            "TIER2_SENSITIVE_BREAK_GLASS: approving Tier-2B secret/persistence target requires explicit `--ack-secret-risk` flag"
        );
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    let (duration, exp_unix, exp_iso) = match resolve_requested_duration(
        effective_tier,
        pending.capability,
        opts.once,
        opts.ttl,
        opts.session,
        pending.session_id.as_deref(),
        opts.permanent,
        opts.review_days,
        ctx.now_unix,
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

    let (duration, exp_unix, exp_iso) = match resolve_requested_duration(
        tier,
        capability,
        opts.once,
        opts.ttl,
        opts.session,
        None,
        opts.permanent,
        opts.review_days,
        ctx.now_unix,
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
        json_out: opts.json_out,
    })
}
