//! Human-only `/dev/tty` CLI (`cortex grant approve|add|review|list|revoke|prune`) and
//! `cortex_request_access` pending request staging engine (`ADR-0002`).
//!
//! Security invariants:
//! - `#![forbid(unsafe_code)]`, zero production env-var bypasses (`TM-34`).
//! - All mutating subcommands enforce `ensure_human_non_subagent_process` + physical `/dev/tty`
//!   (`O_RDWR | O_NOFOLLOW` character device) 4-digit CSPRNG PIN.
//! - Tier 2B break-glass enforces all 5 guardrails: single canonical file ONLY, `--once <= 10m`
//!   or `--ttl <= 30m` ONLY (`--session`/`--permanent` exit `78`), `--ack-secret-risk`,
//!   `cloud_llm` exfiltration warning banner, 4-digit PIN + verbatim canonical target path,
//!   and `BREAK_GLASS_GRANT_*` `audit_ledger` records.

#![forbid(unsafe_code)]

mod approve;
mod list;
mod reauth_cmd;
mod request;
mod review;
#[cfg(test)]
mod tests;

pub use approve::{mint_grant_into_store, mint_grant_into_store_with_subagents};
pub use list::{prune_grants_in_store, revoke_grants_and_reauth_in_store, revoke_grants_in_store};
pub use reauth_cmd::confirm_reauth_session_on_tty_streams;
pub use request::{
    StageAccessRequestError, StageAccessRequestInput, StageAccessRequestOutcome,
    stage_access_request_for_workspace,
};
pub use review::{
    CORTEX_STANDING_GRANT_SSHSIG_NAMESPACE, canonical_standing_grant_payload,
    review_standing_grant_in_store, sign_standing_grant_ssh_keygen,
    verify_standing_grant_sshsig_for_workspace,
};

use crate::cli::{GrantArgs, GrantSubcommand};
use crate::commands::common::{resolve_workspace_namespace, resolve_workspace_or_cwd};
use crate::exit_codes::CanonicalExitCode;
use crate::grants::store::{resolve_strict_events_db_path, resolve_strict_grants_dir};
use crate::ipc::constant_time_eq;
use crate::tty_challenge::{
    BoundedTtyLine, generate_csprng_4digit_pin, read_bounded_tty_line,
    verify_tty_pin_exchange_interactive,
};
use crate::tui::escape_for_terminal_review;
use crate::xml_envelope::generate_csprng_nonce_128;
use cortex_core::db::EventsStore;
use cortex_core::grants::{
    GrantCapability, GrantDuration, GrantTier, ONCE_GRANT_MAX_IDLE_SECS,
    SESSION_GRANT_HARD_CAP_SECS, STANDING_REVIEW_DEFAULT_DAYS, STANDING_REVIEW_MAX_DAYS,
    STANDING_REVIEW_MIN_DAYS, SUBAGENT_RO_TTL_MAX_SECS, TIER2B_TTL_MAX_SECS, TTL_GRANT_MAX_SECS,
    TTL_GRANT_MIN_SECS, format_unix_to_rfc3339_utc, is_valid_harness_session_id,
    parse_grant_duration_secs,
};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_795_000_000)
}

pub(crate) fn generate_prefixed_id(prefix: &str) -> Result<String, String> {
    let nonce = generate_csprng_nonce_128().map_err(|e| format!("CSPRNG error: {e}"))?;
    Ok(format!("{prefix}-{}", nonce[..8].to_ascii_uppercase()))
}

pub(crate) fn generate_audit_entry_id(prefix: &str) -> String {
    let nonce = generate_csprng_nonce_128()
        .unwrap_or_else(|_| format!("{:032x}", std::process::id() as u128));
    format!("{prefix}-{}", nonce[..12].to_ascii_uppercase())
}

pub(crate) fn is_events_store_tamper_error(err: &rusqlite::Error) -> bool {
    let msg = err.to_string();
    msg.contains("POLICY_TAMPER_DETECTED")
        || msg.contains("symlink")
        || msg.contains("PermissionDenied")
        || msg.contains("Permission denied")
}

pub(super) fn map_events_store_cli_err(
    context: &str,
    err: rusqlite::Error,
) -> (CanonicalExitCode, String) {
    let code = if is_events_store_tamper_error(&err) {
        CanonicalExitCode::PolicyTamperDetected
    } else {
        CanonicalExitCode::SandboxUnavailable
    };
    (code, format!("{context}: {err}"))
}

pub(super) fn open_events_store_for_cli(
    events_db_opt: Option<&Path>,
    context: &str,
) -> Result<Option<EventsStore>, (CanonicalExitCode, String)> {
    match events_db_opt {
        Some(ev_path) => EventsStore::open(ev_path)
            .map(Some)
            .map_err(|e| map_events_store_cli_err(context, e)),
        None => Ok(None),
    }
}

pub(super) struct GrantCliContext {
    pub(super) ws: PathBuf,
    pub(super) grants_dir: PathBuf,
    pub(super) events_db: Option<PathBuf>,
    pub(super) ws_ns: String,
    pub(super) now_unix: u64,
}

pub(super) fn resolve_grant_cli_context(
    action_label: &str,
    workspace_opt: Option<PathBuf>,
    require_human: bool,
    need_events_db: bool,
) -> Result<GrantCliContext, ExitCode> {
    if require_human
        && let Err(msg) = crate::ipc::peer_process::ensure_human_non_subagent_process(action_label)
    {
        eprintln!("{msg}");
        return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
    }
    let ws = match resolve_workspace_or_cwd(workspace_opt) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return Err(ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));
        }
    };
    let grants_dir = match resolve_strict_grants_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        }
    };
    let events_db = if need_events_db {
        match resolve_strict_events_db_path() {
            Ok(p) => Some(p),
            Err(e) => {
                eprintln!("{e}");
                return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
            }
        }
    } else {
        None
    };
    let ws_ns = resolve_workspace_namespace(&ws, None);
    Ok(GrantCliContext {
        ws,
        grants_dir,
        events_db,
        ws_ns,
        now_unix: current_unix_secs(),
    })
}

// ============================================================================
// High-Friction `/dev/tty` Confirmation Streams (`TM-24`, `TM-26`, `TM-34`)
// ============================================================================

/// Pure stream-based `/dev/tty` confirmation exchange supporting:
/// - Standard Tier-2A ephemeral grants: 4-digit CSPRNG PIN.
/// - Opt-in Tier-2A `FsRead` `--allow-subagents` grants: explicit subagent read-only notice prior
///   to 4-digit PIN.
/// - Tier-2A `--permanent` standing grants: 4-digit PIN + verbatim canonical target typing.
/// - Tier-2B break-glass grants: explicit `cloud_llm` exfiltration warning banner + 4-digit PIN
///   + verbatim canonical target path typing.
#[allow(clippy::too_many_arguments)]
pub fn confirm_grant_on_tty_streams<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    action_label: &str,
    tier: GrantTier,
    capability: GrantCapability,
    target_display: &str,
    duration: &GrantDuration,
    reason: &str,
    expected_pin: &str,
) -> Result<String, String> {
    confirm_grant_on_tty_streams_with_options(
        reader,
        writer,
        action_label,
        tier,
        capability,
        target_display,
        duration,
        reason,
        expected_pin,
        false,
    )
}

fn format_grant_duration_for_review(duration: &GrantDuration) -> String {
    match duration {
        GrantDuration::Once { max_idle_secs } => {
            format!("once (single use, <={}m idle)", max_idle_secs / 60)
        }
        GrantDuration::Ttl { ttl_secs } => {
            if *ttl_secs % 3600 == 0 {
                format!("ttl ({}h)", ttl_secs / 3600)
            } else if *ttl_secs % 60 == 0 {
                format!("ttl ({}m)", ttl_secs / 60)
            } else {
                format!("ttl ({ttl_secs}s)")
            }
        }
        GrantDuration::Session {
            session_id,
            hard_cap_secs,
        } => {
            format!("session ({session_id}, <={}h cap)", hard_cap_secs / 3600)
        }
        GrantDuration::Standing {
            review_horizon_days,
            next_review_at,
            ..
        } => {
            format!("permanent (review every {review_horizon_days}d; next {next_review_at})")
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn confirm_grant_on_tty_streams_with_options<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    action_label: &str,
    tier: GrantTier,
    capability: GrantCapability,
    target_display: &str,
    duration: &GrantDuration,
    reason: &str,
    expected_pin: &str,
    allow_subagents: bool,
) -> Result<String, String> {
    confirm_grant_on_tty_streams_inner(
        reader,
        writer,
        action_label,
        tier,
        capability,
        target_display,
        duration,
        reason,
        expected_pin,
        allow_subagents,
        false,
        || Ok(expected_pin.to_string()),
    )
}

#[allow(clippy::too_many_arguments)]
fn confirm_grant_on_tty_streams_inner<
    R: BufRead,
    W: Write,
    F: FnMut() -> Result<String, String>,
>(
    reader: &mut R,
    writer: &mut W,
    action_label: &str,
    tier: GrantTier,
    capability: GrantCapability,
    target_display: &str,
    duration: &GrantDuration,
    reason: &str,
    expected_pin: &str,
    allow_subagents: bool,
    allow_retry: bool,
    next_pin: F,
) -> Result<String, String> {
    if cortex_core::grants::contains_forbidden_terminal_chars(target_display) {
        return Err(
            "POLICY_TAMPER_DETECTED: target display contains forbidden control, ANSI, or Bidi characters"
                .to_string(),
        );
    }
    let (escaped_reason, _) = escape_for_terminal_review(reason);
    let safe_reason = escaped_reason.trim();
    if tier == GrantTier::Tier2SensitiveBreakGlass {
        writeln!(
            writer,
            "\n==================== [BREAK-GLASS WARNING: TIER 2B SECRET/PERSISTENCE] ===================="
        )
        .and_then(|()| {
            writeln!(
                writer,
                "WARNING: `egress_mode` is `cloud_llm` by default. Granting access to `{target_display}`"
            )
        })
        .and_then(|()| {
            writeln!(
                writer,
                "may expose secret file contents to remote cloud LLM providers in subsequent tool turns!"
            )
        })
        .and_then(|()| {
            writeln!(
                writer,
                "This break-glass grant is SINGLE-FILE EPHEMERAL ONLY and recorded as BREAK_GLASS_GRANT_*."
            )
        })
        .and_then(|()| {
            writeln!(
                writer,
                "==========================================================================================="
            )
        })
        .map_err(|e| format!("failed writing break-glass banner to /dev/tty: {e}"))?;
    }

    if allow_subagents {
        writeln!(
            writer,
            "Subagent Read-Only: ENABLED (Tier-2A FsRead only; writes/Tier-2B/secrets remain blocked)"
        )
        .map_err(|e| format!("failed writing subagent read-only notice to /dev/tty: {e}"))?;
    }

    let reason_label = if safe_reason.is_empty() {
        "(none)"
    } else {
        safe_reason
    };
    let duration_desc = format_grant_duration_for_review(duration);
    let mut rows: Vec<(&str, &str)> = vec![
        ("tier", tier.as_str()),
        ("capability", capability.as_str()),
        ("duration", &duration_desc),
        ("target", target_display),
        ("reason", if reason.trim().is_empty() { "(none)" } else { reason }),
    ];
    if allow_subagents {
        rows.push(("subagents", "enabled (Tier-2A FsRead only)"));
    }
    let (card, _) = crate::fmt::build_simple_review_card(
        &format!("---- Access Grant Review Card ({action_label}) ----"),
        &rows,
    );
    let summary = format!(
        "tier={} cap={} mode={} target={} reason={}",
        tier.as_str(),
        capability.as_str(),
        duration.mode_str(),
        target_display,
        reason_label
    );
    verify_tty_pin_exchange_interactive(
        reader,
        writer,
        action_label,
        &summary,
        &card.render_lines(),
        &[],
        expected_pin,
        allow_retry,
        next_pin,
    )?;

    let requires_verbatim_target = tier == GrantTier::Tier2SensitiveBreakGlass
        || matches!(duration, GrantDuration::Standing { .. });
    if requires_verbatim_target {
        write!(
            writer,
            "Type the exact canonical target path `{target_display}` to confirm: "
        )
        .and_then(|()| writer.flush())
        .map_err(|e| format!("failed writing target confirmation prompt to /dev/tty: {e}"))?;
        let typed = match read_bounded_tty_line(reader, 1024)
            .map_err(|e| format!("failed reading target confirmation from /dev/tty: {e}"))?
        {
            BoundedTtyLine::Line(s) => s,
            BoundedTtyLine::Overlong { .. } | BoundedTtyLine::Eof => {
                return Err(
                    "verbatim canonical target path confirmation failed (mismatch or aborted)"
                        .to_string(),
                );
            }
        };
        if !constant_time_eq(typed.trim().as_bytes(), target_display.as_bytes()) {
            return Err(
                "verbatim canonical target path confirmation failed (mismatch or aborted)"
                    .to_string(),
            );
        }
    }

    let channel = if tier == GrantTier::Tier2SensitiveBreakGlass {
        "human_tty_break_glass"
    } else if matches!(duration, GrantDuration::Standing { .. }) {
        "human_tty_pin_path_confirm"
    } else {
        "human_tty_pin"
    };
    Ok(channel.to_string())
}

pub(super) fn open_verified_dev_tty(
    action_label: &str,
) -> Result<(BufReader<File>, File, String), String> {
    crate::ipc::peer_process::ensure_human_non_subagent_process(action_label)?;
    let tty_writer = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open("/dev/tty")
        .map_err(|e| {
            format!(
                "controlling terminal `/dev/tty` unavailable ({e}); run `{action_label}` directly from an interactive human terminal"
            )
        })?;
    if !tty_writer
        .metadata()
        .map_err(|e| format!("failed stating `/dev/tty`: {e}"))?
        .file_type()
        .is_char_device()
    {
        return Err("POLICY_TAMPER_DETECTED: `/dev/tty` is not a character device".to_string());
    }
    let reader = BufReader::new(
        tty_writer
            .try_clone()
            .map_err(|e| format!("failed cloning `/dev/tty`: {e}"))?,
    );
    let pin =
        generate_csprng_4digit_pin().map_err(|e| format!("CSPRNG `/dev/tty` PIN error: {e}"))?;
    Ok((reader, tty_writer, pin))
}

pub(super) fn confirm_grant_on_dev_tty(
    action_label: &str,
    tier: GrantTier,
    capability: GrantCapability,
    target_display: &str,
    duration: &GrantDuration,
    reason: &str,
) -> Result<String, String> {
    confirm_grant_on_dev_tty_with_options(
        action_label,
        tier,
        capability,
        target_display,
        duration,
        reason,
        false,
    )
}

pub(super) fn confirm_grant_on_dev_tty_with_options(
    action_label: &str,
    tier: GrantTier,
    capability: GrantCapability,
    target_display: &str,
    duration: &GrantDuration,
    reason: &str,
    allow_subagents: bool,
) -> Result<String, String> {
    let (mut reader, mut tty_writer, pin) = open_verified_dev_tty(action_label)?;
    confirm_grant_on_tty_streams_inner(
        &mut reader,
        &mut tty_writer,
        action_label,
        tier,
        capability,
        target_display,
        duration,
        reason,
        &pin,
        allow_subagents,
        true,
        || generate_csprng_4digit_pin().map_err(|e| format!("CSPRNG `/dev/tty` PIN error: {e}")),
    )
}

pub(super) fn confirm_simple_tty_pin(
    action_label: &str,
    target_summary: &str,
) -> Result<String, String> {
    let (card, _) = crate::fmt::build_simple_review_card(
        &format!("---- Access Grant Review Card ({action_label}) ----"),
        &[("action", action_label), ("target", target_summary)],
    );
    let (safe_target, _) = escape_for_terminal_review(target_summary);
    crate::tty_challenge::verify_human_pin_for_action_with_card(action_label, &safe_target, &card)
}

// ============================================================================
// Duration Parsing & Guardrail Validation
// ============================================================================

pub type ResolvedDurationSpec = (GrantDuration, Option<u64>, Option<String>);

#[allow(clippy::too_many_arguments)]
pub fn resolve_requested_duration(
    tier: GrantTier,
    capability: GrantCapability,
    once: bool,
    ttl: Option<&str>,
    session: Option<&str>,
    pending_session_id: Option<&str>,
    permanent: bool,
    review_days: Option<u16>,
    now_unix: u64,
) -> Result<ResolvedDurationSpec, (CanonicalExitCode, String)> {
    resolve_requested_duration_with_subagents(
        tier,
        capability,
        once,
        ttl,
        session,
        pending_session_id,
        permanent,
        review_days,
        now_unix,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn resolve_requested_duration_with_subagents(
    tier: GrantTier,
    capability: GrantCapability,
    once: bool,
    ttl: Option<&str>,
    session: Option<&str>,
    pending_session_id: Option<&str>,
    permanent: bool,
    review_days: Option<u16>,
    now_unix: u64,
    allow_subagents: bool,
) -> Result<ResolvedDurationSpec, (CanonicalExitCode, String)> {
    if allow_subagents {
        if tier != GrantTier::Tier2Grantable {
            return Err((
                CanonicalExitCode::PolicyTamperDetected,
                format!(
                    "POLICY_TAMPER_DETECTED: --allow-subagents is FORBIDDEN for tier `{}` (strictly Tier-2A `tier2_grantable` only)",
                    tier.as_str()
                ),
            ));
        }
        if capability != GrantCapability::FsRead {
            return Err((
                CanonicalExitCode::PolicyTamperDetected,
                format!(
                    "POLICY_TAMPER_DETECTED: --allow-subagents is FORBIDDEN for capability `{}` (strictly read-only `fs_read` only)",
                    capability.as_str()
                ),
            ));
        }
    }

    let flags_set = usize::from(once)
        + usize::from(ttl.is_some())
        + usize::from(session.is_some())
        + usize::from(permanent);
    if flags_set == 0 {
        return Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            "specify exactly one duration flag: --once, --ttl <dur>, --session <id>, or --permanent"
                .to_string(),
        ));
    }
    if flags_set > 1 {
        return Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            "duration flags (--once, --ttl, --session, --permanent) are mutually exclusive"
                .to_string(),
        ));
    }

    if once {
        let exp = now_unix.saturating_add(ONCE_GRANT_MAX_IDLE_SECS);
        return Ok((
            GrantDuration::Once {
                max_idle_secs: ONCE_GRANT_MAX_IDLE_SECS,
            },
            Some(exp),
            Some(format_unix_to_rfc3339_utc(exp)),
        ));
    }

    if let Some(ttl_raw) = ttl {
        let secs = parse_grant_duration_secs(ttl_raw)
            .map_err(|e| (CanonicalExitCode::ShallowRepoOrUsage, e))?;
        let max_allowed = if tier == GrantTier::Tier2SensitiveBreakGlass {
            TIER2B_TTL_MAX_SECS
        } else if allow_subagents {
            SUBAGENT_RO_TTL_MAX_SECS
        } else {
            TTL_GRANT_MAX_SECS
        };
        if secs < TTL_GRANT_MIN_SECS {
            return Err((
                CanonicalExitCode::ShallowRepoOrUsage,
                format!("--ttl must be at least {TTL_GRANT_MIN_SECS}s (1m), got {secs}s"),
            ));
        }
        if secs > max_allowed {
            if allow_subagents {
                return Err((
                    CanonicalExitCode::PolicyTamperDetected,
                    format!(
                        "POLICY_TAMPER_DETECTED: --ttl {secs}s exceeds hard maximum ({SUBAGENT_RO_TTL_MAX_SECS}s / 2h) for --allow-subagents"
                    ),
                ));
            }
            let code = if tier == GrantTier::Tier2SensitiveBreakGlass {
                CanonicalExitCode::PolicyTamperDetected
            } else {
                CanonicalExitCode::ShallowRepoOrUsage
            };
            return Err((
                code,
                format!(
                    "--ttl {secs}s exceeds hard maximum ({max_allowed}s) for tier `{}`",
                    tier.as_str()
                ),
            ));
        }
        let exp = now_unix.saturating_add(secs);
        return Ok((
            GrantDuration::Ttl { ttl_secs: secs },
            Some(exp),
            Some(format_unix_to_rfc3339_utc(exp)),
        ));
    }

    if let Some(sess_flag) = session {
        if allow_subagents {
            return Err((
                CanonicalExitCode::PolicyTamperDetected,
                "POLICY_TAMPER_DETECTED: --allow-subagents is FORBIDDEN with --session (use --once or --ttl <= 2h)"
                    .to_string(),
            ));
        }
        if tier == GrantTier::Tier2SensitiveBreakGlass {
            return Err((
                CanonicalExitCode::PolicyTamperDetected,
                "TIER2_SENSITIVE_BREAK_GLASS: --session is FORBIDDEN for Tier 2B targets (use --once or --ttl <= 30m)"
                    .to_string(),
            ));
        }
        let raw_sid = if !sess_flag.trim().is_empty() {
            sess_flag
        } else if let Some(psid) = pending_session_id.filter(|s| !s.trim().is_empty()) {
            psid
        } else {
            return Err((
                CanonicalExitCode::ShallowRepoOrUsage,
                "--session requires an explicit harness session ID (e.g. --session <SESSION_ID>)"
                    .to_string(),
            ));
        };
        if !is_valid_harness_session_id(raw_sid) {
            return Err((
                CanonicalExitCode::PolicyTamperDetected,
                format!("POLICY_TAMPER_DETECTED: invalid or sentinel session_id `{raw_sid}`"),
            ));
        }
        let sid = raw_sid.trim().to_string();
        let exp = now_unix.saturating_add(SESSION_GRANT_HARD_CAP_SECS);
        return Ok((
            GrantDuration::Session {
                session_id: sid,
                hard_cap_secs: SESSION_GRANT_HARD_CAP_SECS,
            },
            Some(exp),
            Some(format_unix_to_rfc3339_utc(exp)),
        ));
    }

    // --permanent (Standing)
    if allow_subagents {
        return Err((
            CanonicalExitCode::PolicyTamperDetected,
            "POLICY_TAMPER_DETECTED: --allow-subagents is FORBIDDEN with --permanent (use --once or --ttl <= 2h)"
                .to_string(),
        ));
    }
    if tier == GrantTier::Tier2SensitiveBreakGlass {
        return Err((
            CanonicalExitCode::PolicyTamperDetected,
            "TIER2_SENSITIVE_BREAK_GLASS: --permanent is FORBIDDEN for Tier 2B targets (use --once or --ttl <= 30m)"
                .to_string(),
        ));
    }
    if capability == GrantCapability::GitLocalWrite {
        return Err((
            CanonicalExitCode::PolicyTamperDetected,
            "POLICY_TAMPER_DETECTED: --permanent is FORBIDDEN for --git-local grants (use --once, --ttl, or --session)"
                .to_string(),
        ));
    }
    let horizon = review_days.unwrap_or(STANDING_REVIEW_DEFAULT_DAYS);
    if !(STANDING_REVIEW_MIN_DAYS..=STANDING_REVIEW_MAX_DAYS).contains(&horizon) {
        return Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            format!(
                "--review-days must be within {STANDING_REVIEW_MIN_DAYS}..={STANDING_REVIEW_MAX_DAYS}, got {horizon}"
            ),
        ));
    }
    let confirmed_iso = format_unix_to_rfc3339_utc(now_unix);
    let next_review_iso =
        format_unix_to_rfc3339_utc(now_unix.saturating_add(u64::from(horizon) * 86_400));
    Ok((
        GrantDuration::Standing {
            review_horizon_days: horizon,
            next_review_at: next_review_iso,
            last_confirmed_at: confirmed_iso,
        },
        None,
        None,
    ))
}

// ============================================================================
// Top-Level CLI Dispatcher (`cortex grant ...`)
// ============================================================================

pub fn run_grant_cli(args: GrantArgs) -> ExitCode {
    match args.action {
        GrantSubcommand::Approve {
            request_id,
            once,
            ttl,
            session,
            permanent,
            review_days,
            signer,
            sign_key,
            sig,
            ack_secret_risk,
            allow_subagents,
            workspace,
            json: json_out,
        } => approve::run_grant_approve(approve::ApproveGrantOptions {
            request_id: &request_id,
            once,
            ttl: ttl.as_deref(),
            session: session.as_deref(),
            permanent,
            review_days,
            signer: signer.as_deref(),
            sign_key: sign_key.as_deref(),
            sig: sig.as_deref(),
            ack_secret_risk,
            allow_subagents,
            workspace_opt: workspace,
            json_out,
        }),
        GrantSubcommand::Add {
            path,
            mode,
            recursive,
            git_local,
            once,
            ttl,
            session,
            permanent,
            review_days,
            signer,
            sign_key,
            sig,
            ack_secret_risk,
            allow_subagents,
            reason,
            workspace,
            json: json_out,
        } => approve::run_grant_add(approve::AddGrantOptions {
            path_opt: path.as_deref(),
            mode_opt: mode.as_deref(),
            recursive,
            git_local_opt: git_local.as_deref(),
            once,
            ttl: ttl.as_deref(),
            session: session.as_deref(),
            permanent,
            review_days,
            signer: signer.as_deref(),
            sign_key: sign_key.as_deref(),
            sig: sig.as_deref(),
            ack_secret_risk,
            allow_subagents,
            reason_opt: reason.as_deref(),
            workspace_opt: workspace,
            json_out,
        }),
        GrantSubcommand::Review {
            grant_id,
            review_days,
            signer,
            sign_key,
            sig,
            workspace,
            json: json_out,
        } => review::run_grant_review(review::ReviewGrantOptions {
            grant_id: &grant_id,
            review_days,
            signer: signer.as_deref(),
            sign_key: sign_key.as_deref(),
            sig: sig.as_deref(),
            workspace_opt: workspace,
            json_out,
        }),
        GrantSubcommand::List {
            pending,
            expired,
            workspace,
            json: json_out,
        } => list::run_grant_list(pending, expired, workspace, json_out),
        GrantSubcommand::Revoke {
            grant_id,
            all,
            workspace,
            json: json_out,
        } => list::run_grant_revoke(grant_id.as_deref(), all, workspace, json_out),
        GrantSubcommand::Prune {
            workspace,
            json: json_out,
        } => list::run_grant_prune(workspace, json_out),
        GrantSubcommand::ReauthSession {
            pid,
            ttl,
            revoke,
            revoke_all,
            workspace,
            json: json_out,
        } => reauth_cmd::run_grant_reauth_session(reauth_cmd::ReauthSessionOptions {
            pid,
            ttl: ttl.as_deref(),
            revoke: revoke.as_deref(),
            revoke_all,
            workspace_opt: workspace,
            json_out,
        }),
    }
}
