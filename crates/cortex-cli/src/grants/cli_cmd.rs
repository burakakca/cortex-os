//! Human-only `/dev/tty` CLI (`cortex grant approve|add|list|revoke|prune`) and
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

use crate::cli::{GrantArgs, GrantSubcommand};
use crate::commands::common::{
    read_nofollow_utf8_with_tamper_code, resolve_home_dir_opt, resolve_workspace_namespace,
    resolve_workspace_or_cwd,
};
use crate::commands::governance::ensure_registry_has_active_maintainers;
use crate::exit_codes::CanonicalExitCode;
use crate::grants::consume::{
    canonical_workspace_root_str, classify_target_for_workspace, collect_home_roots,
};
use crate::grants::store::{
    GrantStoreError, acquire_grants_lock, find_pending_request, list_pending_requests,
    load_or_create_grants_key, load_verified_workspace_grants, prune_pending_requests_locked,
    remove_consumed_once_receipt, remove_pending_request_locked, remove_write_receipts_locked,
    resolve_strict_events_db_path, resolve_strict_grants_dir,
    save_verified_workspace_grants_locked, stage_pending_request,
};
use crate::ipc::constant_time_eq;
use crate::tty_challenge::{generate_csprng_4digit_pin, verify_tty_pin_exchange};
use crate::xml_envelope::generate_csprng_nonce_128;
use cortex_core::db::{EventsStore, grant_audit_action};
use cortex_core::grants::{
    ActiveGrant, GRANT_STORE_SCHEMA_VERSION, GrantCapability, GrantDuration, GrantStatus,
    GrantStoreSnapshot, GrantTarget, GrantTier, ONCE_GRANT_MAX_IDLE_SECS,
    PENDING_REQUEST_TTL_SECS, PendingGrantRequest, SESSION_GRANT_HARD_CAP_SECS,
    STANDING_REVIEW_DEFAULT_DAYS, STANDING_REVIEW_MAX_DAYS, STANDING_REVIEW_MIN_DAYS,
    TIER2B_TTL_MAX_SECS, TTL_GRANT_MAX_SECS, TTL_GRANT_MIN_SECS, format_unix_to_rfc3339_utc,
    is_grant_currently_valid, is_standing_grant_overdue, is_valid_harness_session_id,
    parse_git_local_actions, parse_grant_duration_secs, sanitize_grant_reason,
    validate_canonical_target_scope, validate_grant_invariants,
};
use cortex_core::maintainers::{
    MaintainerEntry, MaintainersRegistry, create_private_sshsig_tmp_dir,
    parse_canonical_ssh_pubkey, trusted_ssh_keygen_command,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

/// Domain-separated SSHSIG namespace for `--permanent` standing grant approval and renewal (`TM-24`).
pub const CORTEX_STANDING_GRANT_SSHSIG_NAMESPACE: &str = "cortex-grant-standing-v1";

pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_795_000_000)
}

fn generate_prefixed_id(prefix: &str) -> Result<String, String> {
    let nonce = generate_csprng_nonce_128().map_err(|e| format!("CSPRNG error: {e}"))?;
    Ok(format!("{prefix}-{}", nonce[..8].to_ascii_uppercase()))
}

fn generate_audit_entry_id(prefix: &str) -> String {
    let nonce = generate_csprng_nonce_128()
        .unwrap_or_else(|_| format!("{:032x}", std::process::id() as u128));
    format!("{prefix}-{}", nonce[..12].to_ascii_uppercase())
}

// ============================================================================
// Shared `cortex_request_access` Staging Engine (Used by MCP & Serve RPC)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageAccessRequestInput {
    pub target: String,
    pub capability: String,
    #[serde(default)]
    pub recursive: bool,
    pub reason: String,
    #[serde(default)]
    pub suggested_duration: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageAccessRequestOutcome {
    pub status: String,
    pub request_id: String,
    pub tier: String,
    pub capability: String,
    pub canonical_target: String,
    pub recursive: bool,
    pub reason: String,
    pub expires_at: String,
    pub human_command: String,
    pub alternatives: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StageAccessRequestError {
    InvalidParams(String),
    PermissionDenied(String),
    ResourceLimit(String),
    Internal(String),
}

impl std::fmt::Display for StageAccessRequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidParams(m)
            | Self::PermissionDenied(m)
            | Self::ResourceLimit(m)
            | Self::Internal(m) => f.write_str(m),
        }
    }
}

/// Validate and stage a `PROVISIONAL` Tier-2A or Tier-2B single-file access request into
/// `<ws_blake3>.pending.json`. Never auto-approves; rejects Tier 1 and Tier 0 immediately.
#[allow(clippy::too_many_arguments)]
pub fn stage_access_request_for_workspace(
    grants_dir: &Path,
    events_db_opt: Option<&Path>,
    workspace_root: &Path,
    workspace_ns: &str,
    home_dir: Option<&Path>,
    cortex_home: Option<&Path>,
    input: &StageAccessRequestInput,
    now_unix: u64,
) -> Result<StageAccessRequestOutcome, StageAccessRequestError> {
    let capability = GrantCapability::from_str_strict(&input.capability).ok_or_else(|| {
        StageAccessRequestError::InvalidParams(format!(
            "invalid capability `{}` (allowed: fs_read, fs_write, git_local_write)",
            input.capability
        ))
    })?;

    let suggested = input
        .suggested_duration
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("once")
        .to_ascii_lowercase();
    if !matches!(suggested.as_str(), "once" | "15m" | "1h" | "session") {
        return Err(StageAccessRequestError::InvalidParams(format!(
            "invalid suggested_duration `{suggested}` (allowed: once, 15m, 1h, session; agents may NEVER request permanent)"
        )));
    }

    let clean_reason = sanitize_grant_reason(&input.reason);
    if clean_reason.is_empty() {
        return Err(StageAccessRequestError::InvalidParams(
            "reason must be a non-empty printable explanation".to_string(),
        ));
    }

    let (tier, grant_target, canon_display) = match capability {
        GrantCapability::GitLocalWrite => {
            if input.recursive {
                return Err(StageAccessRequestError::InvalidParams(
                    "recursive=true is not applicable to git_local_write".to_string(),
                ));
            }
            if cortex_core::grants::contains_forbidden_terminal_chars(&input.target) {
                return Err(StageAccessRequestError::PermissionDenied(
                    "POLICY_TAMPER_DETECTED: target contains forbidden control/ANSI/Bidi characters"
                        .to_string(),
                ));
            }
            let actions = parse_git_local_actions(&input.target)
                .map_err(StageAccessRequestError::InvalidParams)?;
            let target = GrantTarget::GitLocal { actions };
            let disp = target.display_summary();
            (GrantTier::Tier2Grantable, target, disp)
        }
        GrantCapability::FsRead | GrantCapability::FsWrite => {
            let classified = classify_target_for_workspace(
                &input.target,
                workspace_root,
                home_dir,
                cortex_home,
            )
            .map_err(|msg| {
                if msg.contains("POLICY_TAMPER_DETECTED") {
                    StageAccessRequestError::PermissionDenied(msg)
                } else {
                    StageAccessRequestError::InvalidParams(msg)
                }
            })?;

            if classified.saw_symlink {
                return Err(StageAccessRequestError::PermissionDenied(format!(
                    "POLICY_TAMPER_DETECTED: refusing symlinked target `{}`",
                    input.target
                )));
            }

            match classified.tier {
                GrantTier::Tier1CortexInvariant => {
                    return Err(StageAccessRequestError::PermissionDenied(format!(
                        "NON_GRANTABLE_INVARIANT: `{}` is a Tier-1 CORTEX trust root or invariant and can never be granted",
                        input.target
                    )));
                }
                GrantTier::Tier0ManagedTemplate => {
                    return Err(StageAccessRequestError::PermissionDenied(format!(
                        "MANAGED_BY_CORTEX_UPGRADE: `{}` is owned by .cortex/managed.lock.json. Ask the human to run `cortex upgrade`.",
                        input.target
                    )));
                }
                GrantTier::NormalWorkspace => {
                    return Err(StageAccessRequestError::InvalidParams(format!(
                        "target `{}` is a normal workspace path and does not require a Tier-2 grant",
                        input.target
                    )));
                }
                GrantTier::Tier2SensitiveBreakGlass => {
                    if input.recursive || classified.is_existing_dir {
                        return Err(StageAccessRequestError::PermissionDenied(format!(
                            "TIER2_SENSITIVE_BREAK_GLASS: `{}` must be a single canonical file (directory/recursive grants are forbidden for Tier 2B)",
                            classified.canonical_path
                        )));
                    }
                }
                GrantTier::Tier2Grantable => {}
            }

            let ws_canon = canonical_workspace_root_str(workspace_root);
            let home_roots = collect_home_roots(home_dir);
            validate_canonical_target_scope(
                classified.tier,
                &classified.canonical_path,
                input.recursive,
                &ws_canon,
                &home_roots,
            )
            .map_err(StageAccessRequestError::PermissionDenied)?;

            let target = GrantTarget::Path {
                canonical_path: classified.canonical_path.clone(),
                recursive: input.recursive,
                anchor_ancestor: classified.anchor_ancestor,
                rel_tail: classified.rel_tail,
            };
            let disp = target.display_summary();
            (classified.tier, target, disp)
        }
    };

    let req_id = generate_prefixed_id("GRQ").map_err(StageAccessRequestError::Internal)?;
    let created_at = format_unix_to_rfc3339_utc(now_unix);
    let expires_at_unix = now_unix.saturating_add(PENDING_REQUEST_TTL_SECS);
    let expires_at = format_unix_to_rfc3339_utc(expires_at_unix);
    let effective_suggested = if tier == GrantTier::Tier2SensitiveBreakGlass
        && matches!(suggested.as_str(), "1h" | "session")
    {
        "15m".to_string()
    } else {
        suggested
    };

    let pending = PendingGrantRequest {
        request_id: req_id,
        workspace_ns: workspace_ns.to_string(),
        tier,
        capability,
        target: grant_target,
        reason: clean_reason,
        suggested_duration: effective_suggested.clone(),
        session_id: input
            .session_id
            .as_deref()
            .filter(|s| is_valid_harness_session_id(s))
            .map(|s| s.trim().to_string()),
        created_at: created_at.clone(),
        expires_at: expires_at.clone(),
        created_at_unix: now_unix,
        expires_at_unix,
    };

    let staged = stage_pending_request(grants_dir, pending, now_unix).map_err(|e| match e {
        GrantStoreError::ResourceLimit(m) => StageAccessRequestError::ResourceLimit(m),
        GrantStoreError::Tampered(m) | GrantStoreError::MissingCortexHome(m) => {
            StageAccessRequestError::PermissionDenied(m)
        }
        other => StageAccessRequestError::Internal(other.to_string()),
    })?;

    if let Some(ev_path) = events_db_opt
        && let Ok(ev_store) = EventsStore::open(ev_path)
    {
        let action = grant_audit_action(staged.tier, "requested");
        let detail = json!({
            "request_id": staged.request_id,
            "tier": staged.tier.as_str(),
            "capability": staged.capability.as_str(),
            "target": canon_display,
            "reason": staged.reason,
        })
        .to_string();
        let _ = ev_store.record_grant_audit_entry(
            &generate_audit_entry_id("AUD-GRQ"),
            "mcp_request_access",
            &action,
            Some(&staged.request_id),
            workspace_ns,
            &detail,
            &created_at,
        );
    }

    let (human_command, alternatives, warning) = if staged.tier == GrantTier::Tier2SensitiveBreakGlass {
        let primary_flag = match effective_suggested.as_str() {
            "15m" => "--ttl 15m",
            _ => "--once",
        };
        (
            format!(
                "cortex grant approve {} {primary_flag} --ack-secret-risk",
                staged.request_id
            ),
            vec![
                format!("cortex grant approve {} --once --ack-secret-risk", staged.request_id),
                format!("cortex grant approve {} --ttl 15m --ack-secret-risk", staged.request_id),
                format!("cortex grant approve {} --ttl 30m --ack-secret-risk", staged.request_id),
            ],
            Some(
                "TIER 2B BREAK-GLASS: Sensitive secret/persistence file. Ephemeral single-file only (<= 30m); cloud_llm egress may transmit read contents to remote LLM providers."
                    .to_string(),
            ),
        )
    } else {
        let primary_flag = match effective_suggested.as_str() {
            "15m" => "--ttl 15m",
            "1h" => "--ttl 1h",
            "session" => "--session",
            _ => "--once",
        };
        (
            format!("cortex grant approve {} {primary_flag}", staged.request_id),
            vec![
                format!("cortex grant approve {} --once", staged.request_id),
                format!("cortex grant approve {} --ttl 15m", staged.request_id),
                format!("cortex grant approve {} --session", staged.request_id),
            ],
            None,
        )
    };

    Ok(StageAccessRequestOutcome {
        status: "PROVISIONAL_PENDING_HUMAN_APPROVAL".to_string(),
        request_id: staged.request_id,
        tier: staged.tier.as_str().to_string(),
        capability: staged.capability.as_str().to_string(),
        canonical_target: canon_display,
        recursive: input.recursive,
        reason: staged.reason,
        expires_at: staged.expires_at,
        human_command,
        alternatives,
        warning,
    })
}

// ============================================================================
// High-Friction `/dev/tty` Confirmation Streams (`TM-24`, `TM-26`, `TM-34`)
// ============================================================================

/// Pure stream-based `/dev/tty` confirmation exchange supporting:
/// - Standard Tier-2A ephemeral grants: 4-digit CSPRNG PIN.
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
    if cortex_core::grants::contains_forbidden_terminal_chars(target_display) {
        return Err(
            "POLICY_TAMPER_DETECTED: target display contains forbidden control, ANSI, or Bidi characters"
                .to_string(),
        );
    }
    let safe_reason = sanitize_grant_reason(reason);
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

    let summary = format!(
        "tier={} cap={} mode={} target={} reason={}",
        tier.as_str(),
        capability.as_str(),
        duration.mode_str(),
        target_display,
        if safe_reason.is_empty() {
            "(none)"
        } else {
            safe_reason.as_str()
        }
    );
    verify_tty_pin_exchange(reader, writer, action_label, &summary, expected_pin)?;

    let requires_verbatim_target =
        tier == GrantTier::Tier2SensitiveBreakGlass || matches!(duration, GrantDuration::Standing { .. });
    if requires_verbatim_target {
        write!(
            writer,
            "Type the exact canonical target path `{target_display}` to confirm: "
        )
        .and_then(|()| writer.flush())
        .map_err(|e| format!("failed writing target confirmation prompt to /dev/tty: {e}"))?;
        let mut typed = String::new();
        reader
            .by_ref()
            .take(1024)
            .read_line(&mut typed)
            .map_err(|e| format!("failed reading target confirmation from /dev/tty: {e}"))?;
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

#[allow(clippy::too_many_arguments)]
fn confirm_grant_on_dev_tty(
    action_label: &str,
    tier: GrantTier,
    capability: GrantCapability,
    target_display: &str,
    duration: &GrantDuration,
    reason: &str,
) -> Result<String, String> {
    crate::ipc::peer_process::ensure_human_non_subagent_process(action_label)?;
    let mut tty_writer = OpenOptions::new()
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
    let mut reader = BufReader::new(
        tty_writer
            .try_clone()
            .map_err(|e| format!("failed cloning `/dev/tty`: {e}"))?,
    );
    let pin =
        generate_csprng_4digit_pin().map_err(|e| format!("CSPRNG `/dev/tty` PIN error: {e}"))?;
    confirm_grant_on_tty_streams(
        &mut reader,
        &mut tty_writer,
        action_label,
        tier,
        capability,
        target_display,
        duration,
        reason,
        &pin,
    )
}

fn confirm_simple_tty_pin(action_label: &str, target_summary: &str) -> Result<String, String> {
    crate::ipc::peer_process::ensure_human_non_subagent_process(action_label)?;
    let mut tty_writer = OpenOptions::new()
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
    let mut reader = BufReader::new(
        tty_writer
            .try_clone()
            .map_err(|e| format!("failed cloning `/dev/tty`: {e}"))?,
    );
    let pin =
        generate_csprng_4digit_pin().map_err(|e| format!("CSPRNG `/dev/tty` PIN error: {e}"))?;
    verify_tty_pin_exchange(&mut reader, &mut tty_writer, action_label, target_summary, &pin)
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
    let flags_set =
        usize::from(once) + usize::from(ttl.is_some()) + usize::from(session.is_some()) + usize::from(permanent);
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
        if tier == GrantTier::Tier2SensitiveBreakGlass {
            return Err((
                CanonicalExitCode::PolicyTamperDetected,
                "TIER2_SENSITIVE_BREAK_GLASS: --session is FORBIDDEN for Tier 2B targets (use --once or --ttl <= 30m)"
                    .to_string(),
            ));
        }
        let sid = if !sess_flag.trim().is_empty() {
            sess_flag.trim().to_string()
        } else if let Some(psid) = pending_session_id.filter(|s| !s.trim().is_empty()) {
            psid.trim().to_string()
        } else {
            return Err((
                CanonicalExitCode::ShallowRepoOrUsage,
                "--session requires an explicit harness session ID (e.g. --session <SESSION_ID>)"
                    .to_string(),
            ));
        };
        if !is_valid_harness_session_id(&sid) {
            return Err((
                CanonicalExitCode::PolicyTamperDetected,
                format!("POLICY_TAMPER_DETECTED: invalid or sentinel session_id `{sid}`"),
            ));
        }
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
// Standing Grant Ed25519 SSHSIG Verification (`TM-24`)
// ============================================================================

struct ScopedGrantVerifyDir(PathBuf);

impl Drop for ScopedGrantVerifyDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Canonical domain-separated signing payload for `--permanent` standing grant approval and renewal.
pub fn canonical_standing_grant_payload(
    action: &str,
    workspace_ns: &str,
    capability: GrantCapability,
    target_summary: &str,
    review_horizon_days: u16,
) -> String {
    format!(
        "{CORTEX_STANDING_GRANT_SSHSIG_NAMESPACE}\n{action}\n{workspace_ns}\n{}\n{target_summary}\n{review_horizon_days}",
        capability.as_str()
    )
}

/// Sign a standing-grant payload with an Ed25519/ECDSA SSH private key via verified root-owned `ssh-keygen`.
pub fn sign_standing_grant_ssh_keygen(
    privkey_path: &Path,
    payload: &str,
) -> Result<String, (CanonicalExitCode, String)> {
    let meta = fs::symlink_metadata(privkey_path).map_err(|e| {
        (
            CanonicalExitCode::ShallowRepoOrUsage,
            format!("cannot inspect signing key `{}`: {e}", privkey_path.display()),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err((
            CanonicalExitCode::PolicyTamperDetected,
            format!(
                "POLICY_TAMPER_DETECTED: refusing symlink/non-regular signing key `{}`",
                privkey_path.display()
            ),
        ));
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(privkey_path)
        .map_err(|e| {
            (
                CanonicalExitCode::PolicyTamperDetected,
                format!(
                    "POLICY_TAMPER_DETECTED: failed opening `{}`: {e}",
                    privkey_path.display()
                ),
            )
        })?;
    drop(f);

    let mut keygen = trusted_ssh_keygen_command().map_err(|e| {
        (
            CanonicalExitCode::PolicyTamperDetected,
            format!("POLICY_TAMPER_DETECTED: no trusted system `ssh-keygen`: {e}"),
        )
    })?;
    let mut child = keygen
        .args(["-Y", "sign", "-q", "-f"])
        .arg(privkey_path)
        .args(["-n", CORTEX_STANDING_GRANT_SSHSIG_NAMESPACE])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            (
                CanonicalExitCode::ShallowRepoOrUsage,
                format!("failed spawning `ssh-keygen`: {e}"),
            )
        })?;
    if let Some(mut sin) = child.stdin.take() {
        let _ = sin.write_all(payload.as_bytes());
    }
    let out = child.wait_with_output().map_err(|e| {
        (
            CanonicalExitCode::ShallowRepoOrUsage,
            format!("`ssh-keygen -Y sign` failed: {e}"),
        )
    })?;
    if !out.status.success() {
        return Err((
            CanonicalExitCode::PolicyTamperDetected,
            format!(
                "POLICY_TAMPER_DETECTED: `ssh-keygen -Y sign` failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }
    String::from_utf8(out.stdout)
        .map(|s| s.trim().to_string())
        .map_err(|e| {
            (
                CanonicalExitCode::PolicyTamperDetected,
                format!("invalid UTF-8 signature output: {e}"),
            )
        })
}

fn verify_standing_grant_sshsig_against_registry(
    registry: &MaintainersRegistry,
    payload: &str,
    raw_sig: &str,
    signer_hint: Option<&str>,
    now_iso: &str,
) -> Option<String> {
    let trimmed = raw_sig.trim();
    let (embedded_id, raw_pem) = if let Some(rest) = trimmed.strip_prefix("sshsig:") {
        let (id_part, pem_part) = rest.split_once(':')?;
        (Some(id_part.trim()), pem_part.trim())
    } else {
        (None, trimmed)
    };
    let normalized_pem = raw_pem.replace("\\n", "\n");
    if !normalized_pem.contains("-----BEGIN SSH SIGNATURE-----") {
        return None;
    }

    let hint = signer_hint.map(str::trim).filter(|s| !s.is_empty());
    if let (Some(emb), Some(h)) = (embedded_id, hint)
        && emb != h
    {
        return None;
    }
    let effective_hint = embedded_id.or(hint);

    let candidates: Vec<(&MaintainerEntry, &str, &str)> = registry
        .maintainers
        .iter()
        .filter_map(|m| {
            if !m.is_active_at(now_iso) || effective_hint.is_some_and(|h| m.id != h) {
                return None;
            }
            let (kt, kb) = parse_canonical_ssh_pubkey(&m.pubkey)?;
            Some((m, kt, kb))
        })
        .collect();
    if candidates.is_empty() {
        return None;
    }

    let tmp_dir = create_private_sshsig_tmp_dir("cx_grant_sig").ok()?;
    let _guard = ScopedGrantVerifyDir(tmp_dir.clone());

    let allowed_path = tmp_dir.join("allowed_signers");
    let sig_path = tmp_dir.join("standing_grant.sig");
    let mut allowed_body = String::new();
    for (m, kt, kb) in &candidates {
        allowed_body.push_str(&format!(
            "{} namespaces=\"{CORTEX_STANDING_GRANT_SSHSIG_NAMESPACE}\" {kt} {kb}\n",
            m.id
        ));
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&allowed_path)
        .and_then(|mut f| f.write_all(allowed_body.as_bytes()))
        .ok()?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&sig_path)
        .and_then(|mut f| {
            f.write_all(normalized_pem.as_bytes())?;
            f.write_all(b"\n")
        })
        .ok()?;

    for (m, _, _) in candidates {
        let Ok(mut keygen) = trusted_ssh_keygen_command() else {
            return None;
        };
        let Ok(mut child) = keygen
            .args(["-Y", "verify", "-f"])
            .arg(&allowed_path)
            .args(["-I", &m.id, "-n", CORTEX_STANDING_GRANT_SSHSIG_NAMESPACE, "-s"])
            .arg(&sig_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return None;
        };
        if let Some(mut sin) = child.stdin.take() {
            let _ = sin.write_all(payload.as_bytes());
        }
        if child.wait().map(|st| st.success()).unwrap_or(false) {
            return Some(m.id.clone());
        }
    }
    None
}

/// Enforce Ed25519 SSHSIG verification for `--permanent` standing grants whenever
/// `_genesis/maintainers.toml` is active in `workspace` (`TM-24`).
///
/// - If `_genesis/maintainers.toml` is absent -> returns `Ok(None)` (unless a stray signature was passed).
/// - If `_genesis/maintainers.toml` is tampered/symlinked/malformed or has 0 active maintainers -> fails closed (`EXIT 78`).
/// - If `_genesis/maintainers.toml` is active -> requires valid Ed25519 SSHSIG via `--sign-key` or `--sig`
///   and returns `Ok(Some(verified_maintainer_id))`.
pub fn verify_standing_grant_sshsig_for_workspace(
    workspace: &Path,
    payload: &str,
    signer_hint: Option<&str>,
    sign_key: Option<&Path>,
    sig: Option<&str>,
    now_iso: &str,
) -> Result<Option<String>, (CanonicalExitCode, String)> {
    let registry_opt = MaintainersRegistry::load_from_workspace_nofollow(workspace).map_err(|e| {
        (
            CanonicalExitCode::PolicyTamperDetected,
            format!("POLICY_TAMPER_DETECTED: failed reading `_genesis/maintainers.toml`: {e}"),
        )
    })?;

    if let Err(msg) = ensure_registry_has_active_maintainers(registry_opt.as_ref(), now_iso) {
        return Err((CanonicalExitCode::PolicyTamperDetected, msg));
    }

    if sig.is_some() && sign_key.is_some() {
        return Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            "pass either `--sig` or `--sign-key`, not both".to_string(),
        ));
    }

    let raw_sig_opt = if let Some(key_path) = sign_key {
        Some(sign_standing_grant_ssh_keygen(key_path, payload)?)
    } else if let Some(raw) = sig.map(str::trim).filter(|s| !s.is_empty()) {
        if raw.contains("-----BEGIN SSH SIGNATURE-----") || raw.starts_with("sshsig:") {
            Some(raw.to_string())
        } else {
            let text = read_nofollow_utf8_with_tamper_code(Path::new(raw), 64 * 1024)
                .map_err(|(_, msg)| (CanonicalExitCode::PolicyTamperDetected, msg))?;
            Some(text)
        }
    } else {
        None
    };

    match (registry_opt, raw_sig_opt) {
        (None, None) => Ok(None),
        (None, Some(_)) => Err((
            CanonicalExitCode::PolicyTamperDetected,
            "POLICY_TAMPER_DETECTED: standing grant signature supplied without `_genesis/maintainers.toml`"
                .to_string(),
        )),
        (Some(_), None) => Err((
            CanonicalExitCode::PolicyTamperDetected,
            "UNAUTHORIZED_REVIEWER: `_genesis/maintainers.toml` is active; `--permanent` standing grants require Ed25519 SSHSIG (`--sign-key <PATH>` or `--sig <SIG>`)"
                .to_string(),
        )),
        (Some(ref reg), Some(ref raw_sig)) => {
            let Some(verified_id) = verify_standing_grant_sshsig_against_registry(
                reg,
                payload,
                raw_sig,
                signer_hint,
                now_iso,
            ) else {
                return Err((
                    CanonicalExitCode::PolicyTamperDetected,
                    "POLICY_TAMPER_DETECTED: standing grant Ed25519 SSHSIG verification failed (invalid signature, signer mismatch, or revoked maintainer key)"
                        .to_string(),
                ));
            };
            Ok(Some(verified_id))
        }
    }
}

// ============================================================================
// Core Store Mutation Operations (Used by CLI & Deterministic Unit Tests)
// ============================================================================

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

    if let Some(ev_path) = events_db_opt
        && let Ok(ev_store) = EventsStore::open(ev_path)
    {
        let _ = ev_store.upsert_access_grant(&grant);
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
        let _ = ev_store.record_grant_audit_entry(
            &generate_audit_entry_id("AUD-GRT"),
            &grant.approved_by,
            &action,
            Some(&grant.grant_id),
            workspace_ns,
            &detail,
            &created_at,
        );
    }

    Ok(grant)
}

/// Renew an active or overdue `Standing` (`--permanent`) grant, updating `last_confirmed_at` /
/// `next_review_at` / `review_horizon_days`, recomputing MAC & `epoch.lock`, upserting into
/// `events.sqlite::access_grants`, and logging `GRANT_REVIEWED` to `audit_ledger` (`TM-24`).
#[allow(clippy::too_many_arguments)]
pub fn review_standing_grant_in_store(
    grants_dir: &Path,
    events_db_opt: Option<&Path>,
    workspace_ns: &str,
    grant_id: &str,
    new_review_days: Option<u16>,
    reviewed_by: &str,
    now_unix: u64,
) -> Result<ActiveGrant, (CanonicalExitCode, String)> {
    let _lock = acquire_grants_lock(grants_dir)
        .map_err(|e| (CanonicalExitCode::PolicyTamperDetected, e.to_string()))?;
    let key = load_or_create_grants_key(grants_dir)
        .map_err(|e| (CanonicalExitCode::PolicyTamperDetected, e.to_string()))?;
    let Some(mut snap) = load_verified_workspace_grants(grants_dir, workspace_ns)
        .map_err(|e| (CanonicalExitCode::PolicyTamperDetected, e.to_string()))?
    else {
        return Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            format!("grant `{grant_id}` not found for workspace `{workspace_ns}`"),
        ));
    };

    let now_iso = format_unix_to_rfc3339_utc(now_unix);
    let mut updated_idx: Option<usize> = None;
    for (idx, g) in snap.grants.iter_mut().enumerate() {
        if !g.grant_id.eq_ignore_ascii_case(grant_id.trim()) {
            continue;
        }
        if g.status != GrantStatus::Active {
            return Err((
                CanonicalExitCode::ShallowRepoOrUsage,
                format!(
                    "grant `{}` is not active (status={})",
                    g.grant_id,
                    g.status.as_str()
                ),
            ));
        }
        let GrantDuration::Standing {
            review_horizon_days,
            next_review_at,
            last_confirmed_at,
        } = &mut g.duration
        else {
            return Err((
                CanonicalExitCode::ShallowRepoOrUsage,
                format!(
                    "grant `{}` is not a `--permanent` standing grant (mode={})",
                    g.grant_id,
                    g.duration.mode_str()
                ),
            ));
        };
        let horizon = new_review_days.unwrap_or(*review_horizon_days);
        if !(STANDING_REVIEW_MIN_DAYS..=STANDING_REVIEW_MAX_DAYS).contains(&horizon) {
            return Err((
                CanonicalExitCode::ShallowRepoOrUsage,
                format!(
                    "--review-days must be within {STANDING_REVIEW_MIN_DAYS}..={STANDING_REVIEW_MAX_DAYS}, got {horizon}"
                ),
            ));
        }
        *review_horizon_days = horizon;
        *last_confirmed_at = now_iso.clone();
        *next_review_at =
            format_unix_to_rfc3339_utc(now_unix.saturating_add(u64::from(horizon) * 86_400));
        g.approved_by = reviewed_by.to_string();
        validate_grant_invariants(g)
            .map_err(|e| (CanonicalExitCode::PolicyTamperDetected, e))?;
        updated_idx = Some(idx);
        break;
    }

    let Some(idx) = updated_idx else {
        return Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            format!("grant `{grant_id}` not found for workspace `{workspace_ns}`"),
        ));
    };

    snap.updated_at = now_iso.clone();
    save_verified_workspace_grants_locked(grants_dir, &key, &mut snap)
        .map_err(|e| (CanonicalExitCode::PolicyTamperDetected, e.to_string()))?;

    let updated = snap.grants[idx].clone();
    if let Some(ev_path) = events_db_opt
        && let Ok(ev_store) = EventsStore::open(ev_path)
    {
        let _ = ev_store.upsert_access_grant(&updated);
        let (horizon_days, next_review_iso) = match &updated.duration {
            GrantDuration::Standing {
                review_horizon_days,
                next_review_at,
                ..
            } => (*review_horizon_days, next_review_at.as_str()),
            _ => (0, ""),
        };
        let detail = json!({
            "grant_id": updated.grant_id,
            "tier": updated.tier.as_str(),
            "capability": updated.capability.as_str(),
            "target": updated.target.display_summary(),
            "review_horizon_days": horizon_days,
            "next_review_at": next_review_iso,
            "reviewed_by": reviewed_by,
        })
        .to_string();
        let _ = ev_store.record_grant_audit_entry(
            &generate_audit_entry_id("AUD-REVW"),
            reviewed_by,
            "GRANT_REVIEWED",
            Some(&updated.grant_id),
            workspace_ns,
            &detail,
            &now_iso,
        );
    }

    Ok(updated)
}

/// Revoke a single grant or all grants (`all == true`) in `workspace_ns`, removing any `consumed/`
/// and write receipts immediately and recording `GRANT_REVOKED` / `BREAK_GLASS_GRANT_REVOKED`.
pub fn revoke_grants_in_store(
    grants_dir: &Path,
    events_db_opt: Option<&Path>,
    workspace_ns: &str,
    grant_id_opt: Option<&str>,
    all: bool,
    revoked_by: &str,
    now_unix: u64,
) -> Result<Vec<String>, (CanonicalExitCode, String)> {
    let _lock = acquire_grants_lock(grants_dir)
        .map_err(|e| (CanonicalExitCode::PolicyTamperDetected, e.to_string()))?;
    let key = load_or_create_grants_key(grants_dir)
        .map_err(|e| (CanonicalExitCode::PolicyTamperDetected, e.to_string()))?;
    let Some(mut snap) = load_verified_workspace_grants(grants_dir, workspace_ns)
        .map_err(|e| (CanonicalExitCode::PolicyTamperDetected, e.to_string()))?
    else {
        return Ok(Vec::new());
    };

    let now_iso = format_unix_to_rfc3339_utc(now_unix);
    let mut revoked_ids: Vec<(String, GrantTier)> = Vec::new();
    for g in &mut snap.grants {
        let should_revoke = all
            || grant_id_opt
                .is_some_and(|gid| g.grant_id.eq_ignore_ascii_case(gid.trim()));
        if should_revoke && g.status != GrantStatus::Revoked {
            g.status = GrantStatus::Revoked;
            g.revoked_at = Some(now_iso.clone());
            if !snap.revoked_tombstones.contains(&g.grant_id) {
                snap.revoked_tombstones.push(g.grant_id.clone());
            }
            revoked_ids.push((g.grant_id.clone(), g.tier));
        }
    }

    if revoked_ids.is_empty() {
        return Ok(Vec::new());
    }

    snap.updated_at = now_iso.clone();
    save_verified_workspace_grants_locked(grants_dir, &key, &mut snap)
        .map_err(|e| (CanonicalExitCode::PolicyTamperDetected, e.to_string()))?;

    for (gid, _) in &revoked_ids {
        remove_consumed_once_receipt(grants_dir, gid);
        let _ = remove_write_receipts_locked(grants_dir, &key, workspace_ns, Some(gid));
    }

    if let Some(ev_path) = events_db_opt
        && let Ok(ev_store) = EventsStore::open(ev_path)
    {
        for (gid, tier) in &revoked_ids {
            let _ = ev_store.mark_access_grant_revoked(gid, &now_iso, revoked_by);
            let action = grant_audit_action(*tier, "revoked");
            let detail = json!({
                "grant_id": gid,
                "revoked_by": revoked_by,
                "all": all,
            })
            .to_string();
            let _ = ev_store.record_grant_audit_entry(
                &generate_audit_entry_id("AUD-REV"),
                revoked_by,
                &action,
                Some(gid),
                workspace_ns,
                &detail,
                &now_iso,
            );
        }
    }

    Ok(revoked_ids.into_iter().map(|(id, _)| id).collect())
}

/// Prune expired/consumed/revoked grants and stale pending requests in `workspace_ns`.
pub fn prune_grants_in_store(
    grants_dir: &Path,
    events_db_opt: Option<&Path>,
    workspace_ns: &str,
    now_unix: u64,
) -> Result<(usize, usize), (CanonicalExitCode, String)> {
    let _lock = acquire_grants_lock(grants_dir)
        .map_err(|e| (CanonicalExitCode::PolicyTamperDetected, e.to_string()))?;
    let pruned_pending = prune_pending_requests_locked(grants_dir, workspace_ns, now_unix)
        .map_err(|e| (CanonicalExitCode::PolicyTamperDetected, e.to_string()))?;

    let mut pruned_grants = 0usize;
    if let Some(mut snap) = load_verified_workspace_grants(grants_dir, workspace_ns)
        .map_err(|e| (CanonicalExitCode::PolicyTamperDetected, e.to_string()))?
    {
        let key = load_or_create_grants_key(grants_dir)
            .map_err(|e| (CanonicalExitCode::PolicyTamperDetected, e.to_string()))?;
        let now_iso = format_unix_to_rfc3339_utc(now_unix);
        let mut removed_ids = Vec::new();
        snap.grants.retain(|g| {
            let keep = g.status == GrantStatus::Active
                && g.expires_at_unix.is_none_or(|exp| now_unix <= exp);
            if !keep {
                removed_ids.push(g.grant_id.clone());
            }
            keep
        });
        pruned_grants = removed_ids.len();
        if pruned_grants > 0 {
            snap.updated_at = now_iso.clone();
            save_verified_workspace_grants_locked(grants_dir, &key, &mut snap)
                .map_err(|e| (CanonicalExitCode::PolicyTamperDetected, e.to_string()))?;
            for gid in &removed_ids {
                remove_consumed_once_receipt(grants_dir, gid);
                let _ = remove_write_receipts_locked(grants_dir, &key, workspace_ns, Some(gid));
            }
            if let Some(ev_path) = events_db_opt
                && let Ok(ev_store) = EventsStore::open(ev_path)
            {
                let _ = ev_store.expire_stale_access_grants(workspace_ns, now_unix);
                let _ = ev_store.record_grant_audit_entry(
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
                );
            }
        }
    }

    Ok((pruned_grants, pruned_pending))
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
            workspace,
            json: json_out,
        } => run_grant_approve(
            &request_id,
            once,
            ttl.as_deref(),
            session.as_deref(),
            permanent,
            review_days,
            signer.as_deref(),
            sign_key.as_deref(),
            sig.as_deref(),
            ack_secret_risk,
            workspace,
            json_out,
        ),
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
            reason,
            workspace,
            json: json_out,
        } => run_grant_add(
            path.as_deref(),
            mode.as_deref(),
            recursive,
            git_local.as_deref(),
            once,
            ttl.as_deref(),
            session.as_deref(),
            permanent,
            review_days,
            signer.as_deref(),
            sign_key.as_deref(),
            sig.as_deref(),
            ack_secret_risk,
            reason.as_deref(),
            workspace,
            json_out,
        ),
        GrantSubcommand::Review {
            grant_id,
            review_days,
            signer,
            sign_key,
            sig,
            workspace,
            json: json_out,
        } => run_grant_review(
            &grant_id,
            review_days,
            signer.as_deref(),
            sign_key.as_deref(),
            sig.as_deref(),
            workspace,
            json_out,
        ),
        GrantSubcommand::List {
            pending,
            expired,
            workspace,
            json: json_out,
        } => run_grant_list(pending, expired, workspace, json_out),
        GrantSubcommand::Revoke {
            grant_id,
            all,
            workspace,
            json: json_out,
        } => run_grant_revoke(grant_id.as_deref(), all, workspace, json_out),
        GrantSubcommand::Prune {
            workspace,
            json: json_out,
        } => run_grant_prune(workspace, json_out),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_grant_approve(
    request_id: &str,
    once: bool,
    ttl: Option<&str>,
    session: Option<&str>,
    permanent: bool,
    review_days: Option<u16>,
    signer: Option<&str>,
    sign_key: Option<&Path>,
    sig: Option<&str>,
    ack_secret_risk: bool,
    workspace_opt: Option<std::path::PathBuf>,
    json_out: bool,
) -> ExitCode {
    if let Err(msg) = crate::ipc::peer_process::ensure_human_non_subagent_process("cortex grant approve") {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    let ws = match resolve_workspace_or_cwd(workspace_opt) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let grants_dir = match resolve_strict_grants_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    let events_db = resolve_strict_events_db_path().ok();
    let ws_ns = resolve_workspace_namespace(&ws, None);
    let now_unix = current_unix_secs();

    let pending = match find_pending_request(&grants_dir, &ws_ns, request_id, now_unix) {
        Ok(Some(p)) => p,
        Ok(None) => {
            eprintln!("pending grant request `{request_id}` not found or expired for workspace `{ws_ns}`");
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
        let cortex_home_opt = grants_dir.parent();
        let classified = match classify_target_for_workspace(
            canonical_path,
            &ws,
            home_opt.as_deref(),
            cortex_home_opt,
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
        let ws_canon = canonical_workspace_root_str(&ws);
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

    if effective_tier == GrantTier::Tier2SensitiveBreakGlass && !ack_secret_risk {
        eprintln!(
            "TIER2_SENSITIVE_BREAK_GLASS: approving Tier-2B secret/persistence target requires explicit `--ack-secret-risk` flag"
        );
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    let (duration, exp_unix, exp_iso) = match resolve_requested_duration(
        effective_tier,
        pending.capability,
        once,
        ttl,
        session,
        pending.session_id.as_deref(),
        permanent,
        review_days,
        now_unix,
    ) {
        Ok(v) => v,
        Err((code, msg)) => {
            eprintln!("{msg}");
            return ExitCode::from(code);
        }
    };

    let target_disp = pending.target.display_summary();
    let sshsig_maintainer = if let GrantDuration::Standing {
        review_horizon_days,
        ..
    } = &duration
    {
        let payload = canonical_standing_grant_payload(
            "approve",
            &ws_ns,
            pending.capability,
            &target_disp,
            *review_horizon_days,
        );
        let now_iso = format_unix_to_rfc3339_utc(now_unix);
        match verify_standing_grant_sshsig_for_workspace(
            &ws,
            &payload,
            signer,
            sign_key,
            sig,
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
        "cortex grant approve",
        effective_tier,
        pending.capability,
        &target_disp,
        &duration,
        &pending.reason,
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
        &grants_dir,
        events_db.as_deref(),
        &ws_ns,
        Some(&pending.request_id),
        effective_tier,
        pending.capability,
        pending.target,
        duration,
        &pending.reason,
        &approved_by,
        exp_unix,
        exp_iso,
        now_unix,
    ) {
        Ok(grant) => {
            if json_out {
                println!("{}", serde_json::to_string_pretty(&grant).unwrap_or_default());
            } else {
                println!(
                    "Approved grant {} (tier={}, cap={}, mode={}, target={}, expires={})",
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

#[allow(clippy::too_many_arguments)]
fn run_grant_add(
    path_opt: Option<&str>,
    mode_opt: Option<&str>,
    recursive: bool,
    git_local_opt: Option<&str>,
    once: bool,
    ttl: Option<&str>,
    session: Option<&str>,
    permanent: bool,
    review_days: Option<u16>,
    signer: Option<&str>,
    sign_key: Option<&Path>,
    sig: Option<&str>,
    ack_secret_risk: bool,
    reason_opt: Option<&str>,
    workspace_opt: Option<std::path::PathBuf>,
    json_out: bool,
) -> ExitCode {
    if let Err(msg) = crate::ipc::peer_process::ensure_human_non_subagent_process("cortex grant add") {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    let ws = match resolve_workspace_or_cwd(workspace_opt) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let grants_dir = match resolve_strict_grants_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    let events_db = resolve_strict_events_db_path().ok();
    let ws_ns = resolve_workspace_namespace(&ws, None);
    let now_unix = current_unix_secs();

    let (tier, capability, target) = match (path_opt, git_local_opt) {
        (Some(_), Some(_)) | (None, None) => {
            eprintln!("specify exactly one of `--path <PATH> --mode <read|write>` or `--git-local <add,commit,branch,stash>`");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
        (None, Some(actions_raw)) => {
            if recursive || mode_opt.is_some() {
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
            let cap = match mode_opt.and_then(GrantCapability::from_str_strict) {
                Some(GrantCapability::FsRead) => GrantCapability::FsRead,
                Some(GrantCapability::FsWrite) => GrantCapability::FsWrite,
                _ => {
                    eprintln!("--path requires `--mode read` or `--mode write`");
                    return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                }
            };
            let home_opt = resolve_home_dir_opt();
            let cortex_home_opt = grants_dir.parent();
            let classified = match classify_target_for_workspace(
                raw_path,
                &ws,
                home_opt.as_deref(),
                cortex_home_opt,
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
                if recursive || classified.is_existing_dir {
                    eprintln!(
                        "TIER2_SENSITIVE_BREAK_GLASS: single canonical file ONLY (directory/recursive forbidden for Tier 2B)"
                    );
                    return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                }
                if !ack_secret_risk {
                    eprintln!(
                        "TIER2_SENSITIVE_BREAK_GLASS: granting Tier-2B target `{}` requires explicit `--ack-secret-risk`",
                        classified.canonical_path
                    );
                    return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                }
            }

            let ws_canon = canonical_workspace_root_str(&ws);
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

            (
                classified.tier,
                cap,
                GrantTarget::Path {
                    canonical_path: classified.canonical_path,
                    recursive,
                    anchor_ancestor: classified.anchor_ancestor,
                    rel_tail: classified.rel_tail,
                },
            )
        }
    };

    let (duration, exp_unix, exp_iso) = match resolve_requested_duration(
        tier,
        capability,
        once,
        ttl,
        session,
        None,
        permanent,
        review_days,
        now_unix,
    ) {
        Ok(v) => v,
        Err((code, msg)) => {
            eprintln!("{msg}");
            return ExitCode::from(code);
        }
    };

    let reason = sanitize_grant_reason(reason_opt.unwrap_or("Direct human CLI grant"));
    let target_disp = target.display_summary();
    let sshsig_maintainer = if let GrantDuration::Standing {
        review_horizon_days,
        ..
    } = &duration
    {
        let payload = canonical_standing_grant_payload(
            "add",
            &ws_ns,
            capability,
            &target_disp,
            *review_horizon_days,
        );
        let now_iso = format_unix_to_rfc3339_utc(now_unix);
        match verify_standing_grant_sshsig_for_workspace(
            &ws,
            &payload,
            signer,
            sign_key,
            sig,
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
        "cortex grant add",
        tier,
        capability,
        &target_disp,
        &duration,
        &reason,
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
        &grants_dir,
        events_db.as_deref(),
        &ws_ns,
        None,
        tier,
        capability,
        target,
        duration,
        &reason,
        &approved_by,
        exp_unix,
        exp_iso,
        now_unix,
    ) {
        Ok(grant) => {
            if json_out {
                println!("{}", serde_json::to_string_pretty(&grant).unwrap_or_default());
            } else {
                println!(
                    "Granted {} (tier={}, cap={}, mode={}, target={}, expires={})",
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

#[allow(clippy::too_many_arguments)]
fn run_grant_review(
    grant_id: &str,
    review_days: Option<u16>,
    signer: Option<&str>,
    sign_key: Option<&Path>,
    sig: Option<&str>,
    workspace_opt: Option<std::path::PathBuf>,
    json_out: bool,
) -> ExitCode {
    if let Err(msg) = crate::ipc::peer_process::ensure_human_non_subagent_process("cortex grant review") {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    let ws = match resolve_workspace_or_cwd(workspace_opt) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let grants_dir = match resolve_strict_grants_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    let events_db = resolve_strict_events_db_path().ok();
    let ws_ns = resolve_workspace_namespace(&ws, None);
    let now_unix = current_unix_secs();

    let existing = match load_verified_workspace_grants(&grants_dir, &ws_ns) {
        Ok(Some(snap)) => snap
            .grants
            .into_iter()
            .find(|g| g.grant_id.eq_ignore_ascii_case(grant_id.trim())),
        Ok(None) => None,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    let Some(existing) = existing else {
        eprintln!("grant `{grant_id}` not found for workspace `{ws_ns}`");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    };
    if existing.status != GrantStatus::Active {
        eprintln!(
            "grant `{}` is not active (status={})",
            existing.grant_id,
            existing.status.as_str()
        );
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }
    let GrantDuration::Standing {
        review_horizon_days: current_horizon,
        ..
    } = existing.duration
    else {
        eprintln!(
            "grant `{}` is not a `--permanent` standing grant (mode={})",
            existing.grant_id,
            existing.duration.mode_str()
        );
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    };

    let effective_horizon = review_days.unwrap_or(current_horizon);
    if !(STANDING_REVIEW_MIN_DAYS..=STANDING_REVIEW_MAX_DAYS).contains(&effective_horizon) {
        eprintln!(
            "--review-days must be within {STANDING_REVIEW_MIN_DAYS}..={STANDING_REVIEW_MAX_DAYS}, got {effective_horizon}"
        );
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }

    // Re-classify path target at review time so a newly-Tier-1/Tier-0/symlinked path can never be renewed.
    if let GrantTarget::Path {
        ref canonical_path,
        recursive,
        ..
    } = existing.target
    {
        let home_opt = resolve_home_dir_opt();
        let cortex_home_opt = grants_dir.parent();
        let classified = match classify_target_for_workspace(
            canonical_path,
            &ws,
            home_opt.as_deref(),
            cortex_home_opt,
        ) {
            Ok(c) => c,
            Err(msg) => {
                eprintln!("{msg}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        };
        if classified.saw_symlink || classified.tier != GrantTier::Tier2Grantable {
            eprintln!(
                "{}: standing grant target `{}` can no longer be renewed (tier={}, symlink={})",
                classified.tier.denial_code(),
                classified.canonical_path,
                classified.tier.as_str(),
                classified.saw_symlink
            );
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        let ws_canon = canonical_workspace_root_str(&ws);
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
    }

    let target_disp = existing.target.display_summary();
    let now_iso = format_unix_to_rfc3339_utc(now_unix);
    let payload = canonical_standing_grant_payload(
        "review",
        &ws_ns,
        existing.capability,
        &target_disp,
        effective_horizon,
    );
    let sshsig_maintainer = match verify_standing_grant_sshsig_for_workspace(
        &ws,
        &payload,
        signer,
        sign_key,
        sig,
        &now_iso,
    ) {
        Ok(id) => id,
        Err((code, msg)) => {
            eprintln!("{msg}");
            return ExitCode::from(code);
        }
    };

    let renewed_duration = GrantDuration::Standing {
        review_horizon_days: effective_horizon,
        next_review_at: format_unix_to_rfc3339_utc(
            now_unix.saturating_add(u64::from(effective_horizon) * 86_400),
        ),
        last_confirmed_at: now_iso,
    };
    let tty_channel = match confirm_grant_on_dev_tty(
        "cortex grant review",
        existing.tier,
        existing.capability,
        &target_disp,
        &renewed_duration,
        &existing.reason,
    ) {
        Ok(ch) => ch,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    let reviewed_by = match sshsig_maintainer {
        Some(mid) => format!("maintainer_sshsig:{mid}"),
        None => tty_channel,
    };

    match review_standing_grant_in_store(
        &grants_dir,
        events_db.as_deref(),
        &ws_ns,
        &existing.grant_id,
        Some(effective_horizon),
        &reviewed_by,
        now_unix,
    ) {
        Ok(grant) => {
            if json_out {
                println!("{}", serde_json::to_string_pretty(&grant).unwrap_or_default());
            } else {
                let next_review = match &grant.duration {
                    GrantDuration::Standing { next_review_at, .. } => next_review_at.as_str(),
                    _ => "unknown",
                };
                println!(
                    "Reviewed standing grant {} (tier={}, cap={}, target={}, review_days={}, next_review={})",
                    grant.grant_id,
                    grant.tier.as_str(),
                    grant.capability.as_str(),
                    grant.target.display_summary(),
                    effective_horizon,
                    next_review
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

fn run_grant_list(
    pending_only: bool,
    include_expired: bool,
    workspace_opt: Option<std::path::PathBuf>,
    json_out: bool,
) -> ExitCode {
    let ws = match resolve_workspace_or_cwd(workspace_opt) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let grants_dir = match resolve_strict_grants_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    let ws_ns = resolve_workspace_namespace(&ws, None);
    let now_unix = current_unix_secs();

    let pending = match list_pending_requests(&grants_dir, &ws_ns, now_unix) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };

    let grants: Vec<ActiveGrant> = if pending_only {
        Vec::new()
    } else {
        match load_verified_workspace_grants(&grants_dir, &ws_ns) {
            Ok(Some(snap)) => snap
                .grants
                .into_iter()
                .filter(|g| {
                    if include_expired {
                        true
                    } else {
                        is_standing_grant_overdue(g, now_unix)
                            || is_grant_currently_valid(g, now_unix, match &g.duration {
                                GrantDuration::Session { session_id, .. } => Some(session_id.as_str()),
                                _ => None,
                            })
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
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "workspace_ns": ws_ns,
                "grants": grants,
                "pending": pending,
            }))
            .unwrap_or_default()
        );
    } else {
        if !pending_only {
            println!("Active/Matching Grants ({}) for {}:", grants.len(), ws_ns);
            for g in &grants {
                let status_label = if is_standing_grant_overdue(g, now_unix) {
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
            println!("Pending Requests ({}) for {}:", pending.len(), ws_ns);
            for p in &pending {
                println!(
                    "  {} tier={} cap={} target={} suggested={} expires={} reason={}",
                    p.request_id,
                    p.tier.short_label(),
                    p.capability.as_str(),
                    p.target.display_summary(),
                    p.suggested_duration,
                    p.expires_at,
                    sanitize_grant_reason(&p.reason)
                );
            }
        }
    }
    ExitCode::SUCCESS
}

fn run_grant_revoke(
    grant_id_opt: Option<&str>,
    all: bool,
    workspace_opt: Option<std::path::PathBuf>,
    json_out: bool,
) -> ExitCode {
    if let Err(msg) = crate::ipc::peer_process::ensure_human_non_subagent_process("cortex grant revoke") {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    if !all && grant_id_opt.is_none() {
        eprintln!("specify `<GRANT_ID>` or `--all`");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }
    let ws = match resolve_workspace_or_cwd(workspace_opt) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let grants_dir = match resolve_strict_grants_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    let events_db = resolve_strict_events_db_path().ok();
    let ws_ns = resolve_workspace_namespace(&ws, None);
    let target_label = if all {
        format!("ALL grants in {ws_ns}")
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

    match revoke_grants_in_store(
        &grants_dir,
        events_db.as_deref(),
        &ws_ns,
        grant_id_opt,
        all,
        &revoked_by,
        current_unix_secs(),
    ) {
        Ok(ids) => {
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "workspace_ns": ws_ns,
                        "revoked": ids,
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!("Revoked {} grant(s): {}", ids.len(), ids.join(", "));
            }
            ExitCode::SUCCESS
        }
        Err((code, msg)) => {
            eprintln!("{msg}");
            ExitCode::from(code)
        }
    }
}

fn run_grant_prune(workspace_opt: Option<std::path::PathBuf>, json_out: bool) -> ExitCode {
    if let Err(msg) = crate::ipc::peer_process::ensure_human_non_subagent_process("cortex grant prune") {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    let ws = match resolve_workspace_or_cwd(workspace_opt) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let grants_dir = match resolve_strict_grants_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    let events_db = resolve_strict_events_db_path().ok();
    let ws_ns = resolve_workspace_namespace(&ws, None);

    match prune_grants_in_store(
        &grants_dir,
        events_db.as_deref(),
        &ws_ns,
        current_unix_secs(),
    ) {
        Ok((pruned_grants, pruned_pending)) => {
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "workspace_ns": ws_ns,
                        "pruned_grants": pruned_grants,
                        "pruned_pending": pruned_pending,
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!(
                    "Pruned {pruned_grants} inactive grant(s) and {pruned_pending} expired pending request(s)."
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
