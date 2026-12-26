//! `cortex grant list`, `cortex grant revoke`, and `cortex grant prune` handlers and store operations.

#![forbid(unsafe_code)]

use super::{
    confirm_simple_tty_pin, generate_audit_entry_id, map_events_store_cli_err,
    open_events_store_for_cli, resolve_grant_cli_context,
};
use crate::exit_codes::CanonicalExitCode;
use crate::grants::store::{
    acquire_grants_lock, list_pending_requests, load_or_create_grants_key,
    load_verified_workspace_grants, prune_pending_requests_detailed_locked,
    remove_consumed_once_receipt, remove_write_receipts_locked,
    save_verified_workspace_grants_locked,
};
use cortex_core::db::grant_audit_action;
use cortex_core::grants::{
    ActiveGrant, GrantDuration, GrantStatus, GrantTier, format_unix_to_rfc3339_utc,
    is_grant_currently_valid, is_standing_grant_overdue,
};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn tamper_err(err: impl std::fmt::Display) -> (CanonicalExitCode, String) {
    (CanonicalExitCode::PolicyTamperDetected, err.to_string())
}

fn emit_cli_result<T>(
    res: Result<T, (CanonicalExitCode, String)>,
    render: impl FnOnce(T),
) -> ExitCode {
    match res {
        Ok(val) => {
            render(val);
            ExitCode::SUCCESS
        }
        Err((code, msg)) => {
            eprintln!("{msg}");
            ExitCode::from(code)
        }
    }
}

/// Revoke a single grant or all grants (`all == true`) in `workspace_ns`, removing any `consumed/`
/// and write receipts immediately and recording `GRANT_REVOKED` / `BREAK_GLASS_GRANT_REVOKED`.
/// When `all == true`, also atomically revokes all workspace `reauth_sessions` under the same lock.
pub fn revoke_grants_in_store(
    grants_dir: &Path,
    events_db_opt: Option<&Path>,
    workspace_ns: &str,
    grant_id_opt: Option<&str>,
    all: bool,
    revoked_by: &str,
    now_unix: u64,
) -> Result<Vec<String>, (CanonicalExitCode, String)> {
    revoke_grants_and_reauth_in_store(
        grants_dir,
        events_db_opt,
        workspace_ns,
        grant_id_opt,
        all,
        revoked_by,
        now_unix,
    )
    .map(|(revoked_grants, _)| revoked_grants)
}

/// Revoke workspace grants and (when `all == true`) all workspace `reauth_sessions` atomically
/// under a single `grants.lock` acquisition (`ADR-0027` §2.3), returning
/// `(revoked_grant_ids, revoked_reauth_ids)`.
pub fn revoke_grants_and_reauth_in_store(
    grants_dir: &Path,
    events_db_opt: Option<&Path>,
    workspace_ns: &str,
    grant_id_opt: Option<&str>,
    all: bool,
    revoked_by: &str,
    now_unix: u64,
) -> Result<(Vec<String>, Vec<String>), (CanonicalExitCode, String)> {
    let ev_store_opt = open_events_store_for_cli(
        events_db_opt,
        "failed opening grant audit ledger before revoke",
    )?;
    let lock = acquire_grants_lock(grants_dir).map_err(tamper_err)?;
    let key = load_or_create_grants_key(grants_dir).map_err(tamper_err)?;

    let now_iso = format_unix_to_rfc3339_utc(now_unix);
    let mut revoked_ids: Vec<(String, GrantTier)> = Vec::new();
    if let Some(mut snap) =
        load_verified_workspace_grants(grants_dir, workspace_ns).map_err(tamper_err)?
    {
        for g in &mut snap.grants {
            let should_revoke =
                all || grant_id_opt.is_some_and(|gid| g.grant_id.eq_ignore_ascii_case(gid.trim()));
            if should_revoke && g.status != GrantStatus::Revoked {
                g.status = GrantStatus::Revoked;
                g.revoked_at = Some(now_iso.clone());
                if !snap.revoked_tombstones.contains(&g.grant_id) {
                    snap.revoked_tombstones.push(g.grant_id.clone());
                }
                revoked_ids.push((g.grant_id.clone(), g.tier));
            }
        }

        if !revoked_ids.is_empty() {
            snap.updated_at = now_iso.clone();
            save_verified_workspace_grants_locked(grants_dir, &key, &mut snap)
                .map_err(tamper_err)?;

            for (gid, _) in &revoked_ids {
                remove_consumed_once_receipt(grants_dir, gid);
                let _ = remove_write_receipts_locked(grants_dir, &key, workspace_ns, Some(gid));
            }
        }
    }

    if let Some(ref ev_store) = ev_store_opt {
        for (gid, tier) in &revoked_ids {
            ev_store
                .mark_access_grant_revoked(gid, &now_iso, revoked_by)
                .map_err(|e| {
                    map_events_store_cli_err("failed marking grant revoked in events.sqlite", e)
                })?;
            let action = grant_audit_action(*tier, "revoked");
            let detail = json!({
                "grant_id": gid,
                "revoked_by": revoked_by,
                "all": all,
            })
            .to_string();
            ev_store
                .record_grant_audit_entry(
                    &generate_audit_entry_id("AUD-REV"),
                    revoked_by,
                    &action,
                    Some(gid),
                    workspace_ns,
                    &detail,
                    &now_iso,
                )
                .map_err(|e| {
                    map_events_store_cli_err(
                        &format!("failed persisting `{action}` audit ledger entry"),
                        e,
                    )
                })?;
        }
    }

    let revoked_reauth_ids = if all {
        crate::grants::reauth::revoke_reauth_sessions_locked(
            grants_dir,
            &lock,
            &key,
            workspace_ns,
            None,
            true,
            now_unix,
            ev_store_opt.as_ref(),
        )
        .map_err(tamper_err)?
    } else {
        Vec::new()
    };

    Ok((
        revoked_ids.into_iter().map(|(id, _)| id).collect(),
        revoked_reauth_ids,
    ))
}

/// Prune expired/consumed/revoked grants and stale pending requests in `workspace_ns`,
/// emitting per-grant `GRANT_EXPIRED` / `BREAK_GLASS_GRANT_EXPIRED` and `GRANT_PRUNED`
/// records into `audit_ledger`.
pub fn prune_grants_in_store(
    grants_dir: &Path,
    events_db_opt: Option<&Path>,
    workspace_ns: &str,
    now_unix: u64,
) -> Result<(usize, usize), (CanonicalExitCode, String)> {
    let ev_store_opt = open_events_store_for_cli(
        events_db_opt,
        "failed opening grant audit ledger before prune",
    )?;
    let _lock = acquire_grants_lock(grants_dir).map_err(tamper_err)?;
    let expired_pending =
        prune_pending_requests_detailed_locked(grants_dir, workspace_ns, now_unix)
            .map_err(tamper_err)?;
    let pruned_pending = expired_pending.len();
    let now_iso = format_unix_to_rfc3339_utc(now_unix);

    let mut pruned_grants = 0usize;
    let mut expired_active_grants: Vec<(String, GrantTier, Option<String>)> = Vec::new();
    if let Some(mut snap) =
        load_verified_workspace_grants(grants_dir, workspace_ns).map_err(tamper_err)?
    {
        let key = load_or_create_grants_key(grants_dir).map_err(tamper_err)?;
        let mut removed_ids = Vec::new();
        snap.grants.retain(|g| {
            let is_expired_active = g.status == GrantStatus::Active
                && g.expires_at_unix.is_some_and(|exp| now_unix > exp);
            let keep = g.status == GrantStatus::Active && !is_expired_active;
            if is_expired_active {
                expired_active_grants.push((g.grant_id.clone(), g.tier, g.expires_at.clone()));
            }
            if !keep {
                removed_ids.push(g.grant_id.clone());
            }
            keep
        });
        pruned_grants = removed_ids.len();
        if pruned_grants > 0 {
            snap.updated_at = now_iso.clone();
            save_verified_workspace_grants_locked(grants_dir, &key, &mut snap)
                .map_err(tamper_err)?;
            for gid in &removed_ids {
                remove_consumed_once_receipt(grants_dir, gid);
                let _ = remove_write_receipts_locked(grants_dir, &key, workspace_ns, Some(gid));
            }
        }
    }

    if let Some(ev_store) = ev_store_opt {
        let mut expired_entries: Vec<(GrantTier, String, String)> = expired_active_grants
            .iter()
            .map(|(gid, tier, expires_at)| {
                let detail = json!({
                    "grant_id": gid,
                    "tier": tier.as_str(),
                    "kind": "active_grant",
                    "expires_at": expires_at,
                })
                .to_string();
                (*tier, gid.clone(), detail)
            })
            .collect();
        for req in &expired_pending {
            let detail = json!({
                "request_id": req.request_id,
                "tier": req.tier.as_str(),
                "kind": "pending_request",
                "expires_at": req.expires_at,
            })
            .to_string();
            expired_entries.push((req.tier, req.request_id.clone(), detail));
        }
        for (tier, target_id, detail) in &expired_entries {
            let action = grant_audit_action(*tier, "expired");
            ev_store
                .record_grant_audit_entry(
                    &generate_audit_entry_id("AUD-EXP"),
                    "human_tty_cli",
                    &action,
                    Some(target_id),
                    workspace_ns,
                    detail,
                    &now_iso,
                )
                .map_err(|e| {
                    map_events_store_cli_err(&format!("failed persisting `{action}` audit"), e)
                })?;
        }
        if pruned_grants > 0 || pruned_pending > 0 {
            ev_store
                .expire_stale_access_grants(workspace_ns, now_unix)
                .map_err(|e| {
                    map_events_store_cli_err("failed expiring stale grants in events.sqlite", e)
                })?;
            ev_store
                .record_grant_audit_entry(
                    &generate_audit_entry_id("AUD-PRN"),
                    "human_tty_cli",
                    "GRANT_PRUNED",
                    None,
                    workspace_ns,
                    &json!({
                        "pruned_grants": pruned_grants,
                        "pruned_pending": pruned_pending,
                    })
                    .to_string(),
                    &now_iso,
                )
                .map_err(|e| {
                    map_events_store_cli_err(
                        "failed persisting `GRANT_PRUNED` audit ledger entry",
                        e,
                    )
                })?;
        }
    }

    Ok((pruned_grants, pruned_pending))
}

pub(super) fn run_grant_list(
    pending_only: bool,
    include_expired: bool,
    workspace_opt: Option<PathBuf>,
    json_out: bool,
) -> ExitCode {
    let ctx = match resolve_grant_cli_context("cortex grant list", workspace_opt, false, false) {
        Ok(c) => c,
        Err(code) => return code,
    };

    let pending = match list_pending_requests(&ctx.grants_dir, &ctx.ws_ns, ctx.now_unix) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };

    let grants: Vec<ActiveGrant> = if pending_only {
        Vec::new()
    } else {
        match load_verified_workspace_grants(&ctx.grants_dir, &ctx.ws_ns) {
            Ok(Some(snap)) => snap
                .grants
                .into_iter()
                .filter(|g| {
                    if include_expired {
                        true
                    } else {
                        is_standing_grant_overdue(g, ctx.now_unix)
                            || is_grant_currently_valid(
                                g,
                                ctx.now_unix,
                                match &g.duration {
                                    GrantDuration::Session { session_id, .. } => {
                                        Some(session_id.as_str())
                                    }
                                    _ => None,
                                },
                            )
                    }
                })
                .collect(),
            Ok(None) => Vec::new(),
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        }
    };

    if json_out {
        crate::fmt::print_json(&json!({
            "workspace_ns": ctx.ws_ns,
            "grants": grants,
            "pending": pending,
        }));
    } else {
        if !pending_only {
            println!(
                "Active/Matching Grants ({}) for {}:",
                grants.len(),
                ctx.ws_ns
            );
            for g in &grants {
                let status_label = if is_standing_grant_overdue(g, ctx.now_unix) {
                    "review_overdue"
                } else {
                    g.status.as_str()
                };
                let expiry_label = match &g.duration {
                    GrantDuration::Standing { next_review_at, .. } => {
                        format!("next_review={next_review_at}")
                    }
                    _ => format!("expires={}", g.expires_at.as_deref().unwrap_or("none")),
                };
                println!(
                    "  {} [{}] tier={} cap={} mode={} target={} {}",
                    g.grant_id,
                    status_label,
                    g.tier.short_label(),
                    g.capability.as_str(),
                    g.duration.mode_str(),
                    g.target.display_summary(),
                    expiry_label
                );
            }
        }
        if pending_only || !pending.is_empty() {
            println!("Pending Requests ({}) for {}:", pending.len(), ctx.ws_ns);
            for p in &pending {
                println!(
                    "  {} tier={} cap={} target={} suggested={} expires={} reason={}",
                    p.request_id,
                    p.tier.short_label(),
                    p.capability.as_str(),
                    p.target.display_summary(),
                    p.suggested_duration,
                    p.expires_at,
                    crate::tui::escape_for_terminal_review(&p.reason).0
                );
            }
        }
    }
    ExitCode::SUCCESS
}

pub(super) fn run_grant_revoke(
    grant_id_opt: Option<&str>,
    all: bool,
    workspace_opt: Option<PathBuf>,
    json_out: bool,
) -> ExitCode {
    if let Err(msg) =
        crate::ipc::peer_process::ensure_human_non_subagent_process("cortex grant revoke")
    {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    if !all && grant_id_opt.is_none() {
        eprintln!("specify `<GRANT_ID>` or `--all`");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }
    let ctx = match resolve_grant_cli_context("cortex grant revoke", workspace_opt, false, true) {
        Ok(c) => c,
        Err(code) => return code,
    };
    if let Some(gid) = grant_id_opt {
        let target_id = gid.trim();
        let snap = match load_verified_workspace_grants(&ctx.grants_dir, &ctx.ws_ns) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        };
        let exists_active = snap.as_ref().is_some_and(|s| {
            s.grants
                .iter()
                .any(|g| g.grant_id.eq_ignore_ascii_case(target_id) && g.status != GrantStatus::Revoked)
        });
        if !exists_active {
            let (safe_id, _) = crate::tui::escape_for_terminal_review(target_id);
            eprintln!(
                "grant `{safe_id}` not found or already revoked in workspace `{}`",
                ctx.ws_ns
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    }
    let target_label = if all {
        format!("ALL grants and reauth sessions in {}", ctx.ws_ns)
    } else {
        grant_id_opt.unwrap_or_default().to_string()
    };

    let revoked_by = match confirm_simple_tty_pin("cortex grant revoke", &target_label) {
        Ok(ch) => ch,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };

    emit_cli_result(
        revoke_grants_and_reauth_in_store(
            &ctx.grants_dir,
            ctx.events_db.as_deref(),
            &ctx.ws_ns,
            grant_id_opt,
            all,
            &revoked_by,
            ctx.now_unix,
        ),
        |(ids, reauth_ids)| {
            if json_out {
                crate::fmt::print_json(&json!({
                    "workspace_ns": ctx.ws_ns,
                    "revoked": ids,
                    "revoked_reauth_sessions": reauth_ids,
                }));
            } else if all || !reauth_ids.is_empty() {
                let grants_part = if ids.is_empty() {
                    format!("{} grant(s)", ids.len())
                } else {
                    format!("{} grant(s) ({})", ids.len(), ids.join(", "))
                };
                let reauth_part = if reauth_ids.is_empty() {
                    format!("{} reauth session(s)", reauth_ids.len())
                } else {
                    format!(
                        "{} reauth session(s) ({})",
                        reauth_ids.len(),
                        reauth_ids.join(", ")
                    )
                };
                println!("Revoked {grants_part} and {reauth_part}.");
            } else if ids.is_empty() {
                println!("Revoked 0 grant(s).");
            } else {
                println!("Revoked {} grant(s): {}", ids.len(), ids.join(", "));
            }
        },
    )
}

pub(super) fn run_grant_prune(workspace_opt: Option<PathBuf>, json_out: bool) -> ExitCode {
    let ctx = match resolve_grant_cli_context("cortex grant prune", workspace_opt, true, true) {
        Ok(c) => c,
        Err(code) => return code,
    };

    emit_cli_result(
        prune_grants_in_store(
            &ctx.grants_dir,
            ctx.events_db.as_deref(),
            &ctx.ws_ns,
            ctx.now_unix,
        ),
        |(pruned_grants, pruned_pending)| {
            if json_out {
                crate::fmt::print_json(&json!({
                    "workspace_ns": ctx.ws_ns,
                    "pruned_grants": pruned_grants,
                    "pruned_pending": pruned_pending,
                }));
            } else {
                println!(
                    "Pruned {pruned_grants} inactive grant(s) and {pruned_pending} expired pending request(s)."
                );
            }
        },
    )
}
