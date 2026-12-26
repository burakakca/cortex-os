//! Human-only `/dev/tty` `cortex grant reauth-session` CLI handler (`ADR-0027` §2.3).
//!
//! Enforces `ensure_human_non_subagent_process("grant_reauth_session")` (never bypassable by
//! reauth), fail-closed live target validation (`validate_reauth_target_proc` +
//! `inspect_peer_process_ancestry` requiring zero `FoundTrace` AND `all_hops_env_clean`),
//! and physical `/dev/tty` 4-digit PIN confirmation prior to minting or revoking.

#![forbid(unsafe_code)]

use super::{
    GrantCliContext, confirm_simple_tty_pin, open_events_store_for_cli, open_verified_dev_tty,
    resolve_grant_cli_context,
};
use crate::exit_codes::CanonicalExitCode;
use crate::grants::reauth::{
    REAUTH_TTL_DEFAULT_SECS, REAUTH_TTL_MAX_SECS, REAUTH_TTL_MIN_SECS,
    load_verified_reauth_sessions, mint_reauth_session_in_store, revoke_reauth_sessions_locked,
    validate_reauth_target_proc,
};
use crate::grants::store::{GrantStoreError, acquire_grants_lock, load_grants_key_readonly};
use crate::ipc::current_euid;
use crate::ipc::peer_process::{
    PeerAncestryInspection, PeerTraceInspection, inspect_peer_process_ancestry,
};
use crate::tty_challenge::{
    generate_csprng_4digit_pin, verify_tty_pin_exchange_interactive,
};
use crate::tui::escape_for_terminal_review;
use cortex_core::grants::{
    contains_forbidden_terminal_chars, format_unix_to_rfc3339_utc, parse_grant_duration_secs,
};
use serde_json::json;
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;

pub(super) struct ReauthSessionOptions<'a> {
    pub(super) pid: Option<u32>,
    pub(super) ttl: Option<&'a str>,
    pub(super) revoke: Option<&'a str>,
    pub(super) revoke_all: bool,
    pub(super) workspace_opt: Option<PathBuf>,
    pub(super) json_out: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReauthMode<'a> {
    Mint { pid: u32, ttl_secs: u64 },
    RevokeOne(&'a str),
    RevokeAll,
}

pub(crate) fn parse_reauth_ttl_secs(
    ttl_opt: Option<&str>,
) -> Result<u64, (CanonicalExitCode, String)> {
    let Some(raw) = ttl_opt else {
        return Ok(REAUTH_TTL_DEFAULT_SECS);
    };
    let secs = parse_grant_duration_secs(raw)
        .map_err(|err| (CanonicalExitCode::ShallowRepoOrUsage, err))?;
    if secs < REAUTH_TTL_MIN_SECS {
        return Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            format!("--ttl must be at least {REAUTH_TTL_MIN_SECS}s (1m), got {secs}s"),
        ));
    }
    if secs > REAUTH_TTL_MAX_SECS {
        return Err((
            CanonicalExitCode::PolicyTamperDetected,
            format!(
                "POLICY_TAMPER_DETECTED: --ttl {secs}s exceeds hard maximum ({REAUTH_TTL_MAX_SECS}s / 8h) for reauth-session"
            ),
        ));
    }
    Ok(secs)
}

pub(crate) fn validate_reauth_mode_args<'a>(
    pid: Option<u32>,
    ttl: Option<&'a str>,
    revoke: Option<&'a str>,
    revoke_all: bool,
) -> Result<ReauthMode<'a>, (CanonicalExitCode, String)> {
    let modes_set =
        usize::from(pid.is_some()) + usize::from(revoke.is_some()) + usize::from(revoke_all);
    if modes_set != 1 {
        return Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            "specify exactly one of `--pid <PID>`, `--revoke <ID>`, or `--revoke-all`".to_string(),
        ));
    }
    if ttl.is_some() && pid.is_none() {
        return Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            "`--ttl` may only be used together with `--pid <PID>`".to_string(),
        ));
    }
    if let Some(target_pid) = pid {
        return Ok(ReauthMode::Mint {
            pid: target_pid,
            ttl_secs: parse_reauth_ttl_secs(ttl)?,
        });
    }
    if let Some(raw_id) = revoke {
        let trimmed = raw_id.trim();
        if trimmed.is_empty() {
            return Err((
                CanonicalExitCode::ShallowRepoOrUsage,
                "`--revoke` requires a non-empty attestation ID (e.g. `REAUTH-7A4F9C2E`)"
                    .to_string(),
            ));
        }
        if cortex_core::grants::contains_forbidden_terminal_chars(trimmed) {
            return Err((
                CanonicalExitCode::PolicyTamperDetected,
                "POLICY_TAMPER_DETECTED: `--revoke` ID contains forbidden control, ANSI, or Bidi characters"
                    .to_string(),
            ));
        }
        return Ok(ReauthMode::RevokeOne(trimmed));
    }
    Ok(ReauthMode::RevokeAll)
}

pub(crate) fn validate_reauth_target_ancestry(
    pid: u32,
    inspection: &PeerAncestryInspection,
) -> Result<(), (CanonicalExitCode, String)> {
    match &inspection.verdict {
        PeerTraceInspection::FoundTrace(trace) => Err((
            CanonicalExitCode::PolicyTamperDetected,
            format!(
                "SelfCorroborationForbidden: refusing reauth-session for PID {pid} because subagent trace CORTEX_ORIGIN_TRACE_ID={trace} was detected in process or ancestry"
            ),
        )),
        PeerTraceInspection::Clean | PeerTraceInspection::Unverified(_) => {
            if !inspection.all_hops_env_clean || inspection.chain.is_empty() {
                let reason = match &inspection.verdict {
                    PeerTraceInspection::Unverified(r) => r.as_str(),
                    PeerTraceInspection::Clean if inspection.chain.is_empty() => {
                        "incomplete ancestry chain"
                    }
                    PeerTraceInspection::Clean => "unverified ancestor process environment",
                    PeerTraceInspection::FoundTrace(t) => t.as_str(),
                };
                return Err((
                    CanonicalExitCode::PolicyTamperDetected,
                    format!(
                        "SelfCorroborationForbidden: refusing reauth-session for PID {pid} because process ancestry environment could not be verified clean ({reason})"
                    ),
                ));
            }
            Ok(())
        }
    }
}

/// Pure stream-based `/dev/tty` 4-digit PIN exchange for `cortex grant reauth-session`.
#[allow(clippy::too_many_arguments)]
pub fn confirm_reauth_session_on_tty_streams<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    pid: u32,
    comm_opt: Option<&str>,
    canonical_exe_path: &str,
    start_time_token: u64,
    workspace_ns: &str,
    ttl_secs: u64,
    expected_pin: &str,
) -> Result<String, String> {
    if contains_forbidden_terminal_chars(canonical_exe_path)
        || contains_forbidden_terminal_chars(workspace_ns)
    {
        return Err(
            "POLICY_TAMPER_DETECTED: reauth target display contains forbidden control, ANSI, or Bidi characters"
                .to_string(),
        );
    }
    let raw_comm = comm_opt.unwrap_or("(unknown)");
    let (esc_comm, _) = escape_for_terminal_review(raw_comm);
    let comm_display = if esc_comm.trim().is_empty() {
        "(unknown)"
    } else {
        esc_comm.trim()
    };
    let pid_str = pid.to_string();
    let start_str = start_time_token.to_string();
    let ttl_str = format!("{ttl_secs}s");
    let (card, _) = crate::fmt::build_simple_review_card(
        "---- Orphan Reauth Session Review Card (cortex grant reauth-session) ----",
        &[
            ("pid", &pid_str),
            ("comm", raw_comm),
            ("exe", canonical_exe_path),
            ("start_time_token", &start_str),
            ("workspace_ns", workspace_ns),
            ("ttl", &ttl_str),
        ],
    );
    let summary = format!(
        "pid={pid} comm={comm_display} exe={canonical_exe_path} start_time_token={start_time_token} workspace_ns={workspace_ns} ttl={ttl_secs}s"
    );
    verify_tty_pin_exchange_interactive(
        reader,
        writer,
        "cortex grant reauth-session",
        &summary,
        &card.render_lines(),
        &[],
        expected_pin,
        false,
        || Ok(expected_pin.to_string()),
    )
}

#[allow(clippy::too_many_arguments)]
fn confirm_reauth_session_on_dev_tty_interactive<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    pid: u32,
    comm_opt: Option<&str>,
    canonical_exe_path: &str,
    start_time_token: u64,
    workspace_ns: &str,
    ttl_secs: u64,
    expected_pin: &str,
) -> Result<String, String> {
    let raw_comm = comm_opt.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("(unknown)");
    let (esc_comm, _) = crate::tui::escape_for_terminal_review(raw_comm);
    let comm_display = if esc_comm.trim().is_empty() { "(unknown)" } else { esc_comm.trim() };
    let pid_str = pid.to_string();
    let start_str = start_time_token.to_string();
    let ttl_str = format!("{ttl_secs}s");
    let (card, _) = crate::fmt::build_simple_review_card(
        "---- Orphan Reauth Session Review Card (cortex grant reauth-session) ----",
        &[
            ("pid", &pid_str),
            ("comm", raw_comm),
            ("exe", canonical_exe_path),
            ("start_time_token", &start_str),
            ("workspace_ns", workspace_ns),
            ("ttl", &ttl_str),
        ],
    );
    let summary = format!(
        "pid={pid} comm={comm_display} exe={canonical_exe_path} start_time_token={start_time_token} workspace_ns={workspace_ns} ttl={ttl_secs}s"
    );
    verify_tty_pin_exchange_interactive(
        reader,
        writer,
        "cortex grant reauth-session",
        &summary,
        &card.render_lines(),
        &[],
        expected_pin,
        true,
        || generate_csprng_4digit_pin().map_err(|e| format!("CSPRNG `/dev/tty` PIN error: {e}")),
    )
}

fn map_reauth_store_err(err: GrantStoreError) -> (CanonicalExitCode, String) {
    let code = match err {
        GrantStoreError::ResourceLimit(_) => CanonicalExitCode::ShallowRepoOrUsage,
        GrantStoreError::Io(_) => CanonicalExitCode::SandboxUnavailable,
        GrantStoreError::MissingCortexHome(_)
        | GrantStoreError::Tampered(_)
        | GrantStoreError::RollbackDetected(_)
        | GrantStoreError::AlreadyConsumed(_) => CanonicalExitCode::PolicyTamperDetected,
    };
    (code, err.to_string())
}

fn run_reauth_mint(
    ctx: &GrantCliContext,
    pid: u32,
    ttl_secs: u64,
    json_out: bool,
) -> Result<(), (CanonicalExitCode, String)> {
    let self_pid = std::process::id();
    if pid <= 1 || pid == self_pid || pid > i32::MAX as u32 {
        return Err((
            CanonicalExitCode::PolicyTamperDetected,
            format!(
                "POLICY_TAMPER_DETECTED: invalid target PID {pid} for reauth-session (self_pid={self_pid})"
            ),
        ));
    }
    let proc_info = cortex_sys::proc::read_proc_info(pid).map_err(|err| {
        (
            CanonicalExitCode::PolicyTamperDetected,
            format!(
                "POLICY_TAMPER_DETECTED: failed reading live process info for PID {pid}: {err}"
            ),
        )
    })?;
    let (start_time_token, canonical_exe_path) =
        validate_reauth_target_proc(&proc_info, current_euid(), self_pid)
            .map_err(map_reauth_store_err)?;

    let inspection = inspect_peer_process_ancestry(pid);
    validate_reauth_target_ancestry(pid, &inspection)?;
    if let Some(inspected_proc) = inspection.chain.first()
        && (inspected_proc.pid != proc_info.pid
            || inspected_proc.uid != proc_info.uid
            || inspected_proc.start_time_token != proc_info.start_time_token)
    {
        return Err((
            CanonicalExitCode::PolicyTamperDetected,
            format!(
                "POLICY_TAMPER_DETECTED: target PID {pid} changed identity during ancestry inspection"
            ),
        ));
    }

    let (mut reader, mut tty_writer, pin) = open_verified_dev_tty("grant_reauth_session")
        .map_err(|msg| (CanonicalExitCode::PolicyTamperDetected, msg))?;
    confirm_reauth_session_on_dev_tty_interactive(
        &mut reader,
        &mut tty_writer,
        pid,
        proc_info.comm.as_deref(),
        &canonical_exe_path,
        start_time_token,
        &ctx.ws_ns,
        ttl_secs,
        &pin,
    )
    .map_err(|msg| (CanonicalExitCode::PolicyTamperDetected, msg))?;

    let events_db = ctx.events_db.as_deref().ok_or_else(|| {
        (
            CanonicalExitCode::PolicyTamperDetected,
            "POLICY_TAMPER_DETECTED: events.sqlite path unavailable for reauth-session".to_string(),
        )
    })?;
    let attestation = mint_reauth_session_in_store(
        &ctx.grants_dir,
        events_db,
        &ctx.ws_ns,
        &proc_info,
        &canonical_exe_path,
        start_time_token,
        ttl_secs,
        ctx.now_unix,
    )
    .map_err(map_reauth_store_err)?;

    if json_out {
        crate::fmt::print_json(&attestation);
    } else {
        println!(
            "Re-authenticated orphan parent session {} (pid={}, start_time_token={}, exe={}, workspace={}, expires={})",
            attestation.attestation_id,
            attestation.pid,
            attestation.start_time_token,
            attestation.canonical_exe_path,
            attestation.workspace_ns,
            format_unix_to_rfc3339_utc(attestation.expires_at_unix)
        );
    }
    Ok(())
}

fn run_reauth_revoke(
    ctx: &GrantCliContext,
    revoke_id: Option<&str>,
    revoke_all: bool,
    json_out: bool,
) -> Result<(), (CanonicalExitCode, String)> {
    if let Some(att_id) = revoke_id {
        let sessions =
            load_verified_reauth_sessions(&ctx.grants_dir).map_err(map_reauth_store_err)?;
        let exists_active = sessions.iter().any(|sess| {
            sess.workspace_ns == ctx.ws_ns && sess.attestation_id.eq_ignore_ascii_case(att_id)
        });
        if !exists_active {
            let (safe_id, _) = escape_for_terminal_review(att_id);
            return Err((
                CanonicalExitCode::ShallowRepoOrUsage,
                format!(
                    "reauth session `{safe_id}` not found or already revoked in workspace `{}`",
                    ctx.ws_ns
                ),
            ));
        }
    }
    let target_label = if revoke_all {
        format!("ALL reauth sessions in {}", ctx.ws_ns)
    } else {
        format!(
            "reauth session {} in {}",
            revoke_id.unwrap_or_default(),
            ctx.ws_ns
        )
    };
    confirm_simple_tty_pin("grant_reauth_session", &target_label)
        .map_err(|msg| (CanonicalExitCode::PolicyTamperDetected, msg))?;

    let ev_store_opt = open_events_store_for_cli(
        ctx.events_db.as_deref(),
        "failed opening grant audit ledger before reauth revoke",
    )?;
    let lock = acquire_grants_lock(&ctx.grants_dir).map_err(map_reauth_store_err)?;
    let revoked_ids = match load_grants_key_readonly(&ctx.grants_dir)
        .map_err(map_reauth_store_err)?
    {
        Some(key) => revoke_reauth_sessions_locked(
            &ctx.grants_dir,
            &lock,
            &key,
            &ctx.ws_ns,
            revoke_id,
            revoke_all,
            ctx.now_unix,
            ev_store_opt.as_ref(),
        )
        .map_err(map_reauth_store_err)?,
        None => {
            let _ = load_verified_reauth_sessions(&ctx.grants_dir).map_err(map_reauth_store_err)?;
            Vec::new()
        }
    };

    if json_out {
        crate::fmt::print_json(&json!({
            "workspace_ns": ctx.ws_ns,
            "revoked_reauth_sessions": revoked_ids,
        }));
    } else if revoked_ids.is_empty() {
        println!("Revoked 0 reauth session(s).");
    } else {
        println!(
            "Revoked {} reauth session(s): {}",
            revoked_ids.len(),
            revoked_ids.join(", ")
        );
    }
    Ok(())
}

pub(super) fn run_grant_reauth_session(opts: ReauthSessionOptions<'_>) -> ExitCode {
    let ctx =
        match resolve_grant_cli_context("grant_reauth_session", opts.workspace_opt, true, true) {
            Ok(ctx) => ctx,
            Err(code) => return code,
        };
    let result = validate_reauth_mode_args(opts.pid, opts.ttl, opts.revoke, opts.revoke_all)
        .and_then(|mode| match mode {
            ReauthMode::Mint { pid, ttl_secs } => {
                run_reauth_mint(&ctx, pid, ttl_secs, opts.json_out)
            }
            ReauthMode::RevokeOne(att_id) => {
                run_reauth_revoke(&ctx, Some(att_id), false, opts.json_out)
            }
            ReauthMode::RevokeAll => run_reauth_revoke(&ctx, None, true, opts.json_out),
        });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            eprintln!("{msg}");
            ExitCode::from(code)
        }
    }
}
