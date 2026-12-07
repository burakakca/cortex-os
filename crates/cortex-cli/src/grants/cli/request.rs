//! Shared `cortex_request_access` staging engine (`PROVISIONAL` Tier-2A / Tier-2B requests).

#![forbid(unsafe_code)]

use super::{generate_audit_entry_id, generate_prefixed_id, is_events_store_tamper_error};
use crate::grants::classify::classify_target_for_workspace_with_policy_for_op;
use crate::grants::consume::{canonical_workspace_root_str, collect_home_roots};
use crate::grants::store::{GrantStoreError, stage_pending_request};
use cortex_core::db::{EventsStore, grant_audit_action};
use cortex_core::grants::{
    GrantCapability, GrantTarget, GrantTier, OperationKind, PENDING_REQUEST_TTL_SECS,
    PendingGrantRequest, format_unix_to_rfc3339_utc, is_valid_harness_session_id,
    parse_git_local_actions, sanitize_grant_reason, validate_canonical_target_scope,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::Path;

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
    #[serde(default)]
    pub request_subagent_read: bool,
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
    if input.request_subagent_read {
        if capability != GrantCapability::FsRead {
            return Err(StageAccessRequestError::InvalidParams(
                "request_subagent_read=true is only allowed for capability `fs_read` on Tier-2A paths"
                    .to_string(),
            ));
        }
        if suggested == "session" {
            return Err(StageAccessRequestError::InvalidParams(
                "request_subagent_read=true is only allowed for ephemeral durations (`once`, `15m`, `1h`; never `session` or `permanent`)"
                    .to_string(),
            ));
        }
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
            let policy =
                cortex_core::policy_ratchet::load_verified_repo_path_policy_fast(workspace_root)
                    .map_err(StageAccessRequestError::PermissionDenied)?;
            let op = OperationKind::from_capability(capability);
            let classified = classify_target_for_workspace_with_policy_for_op(
                &input.target,
                workspace_root,
                home_dir,
                cortex_home,
                &policy,
                op,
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
                        "target `{}` is already allowed for `{}` under the active policy and does not require a Tier-2 grant",
                        input.target,
                        capability.as_str()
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

    if input.request_subagent_read
        && (tier != GrantTier::Tier2Grantable || !matches!(grant_target, GrantTarget::Path { .. }))
    {
        return Err(StageAccessRequestError::InvalidParams(
            "request_subagent_read=true is only allowed for Tier-2A (`tier2_grantable`) canonical path targets (never Tier-2B secrets or git_local_write)"
                .to_string(),
        ));
    }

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
        request_subagent_read: input.request_subagent_read,
        created_at: created_at.clone(),
        expires_at: expires_at.clone(),
        created_at_unix: now_unix,
        expires_at_unix,
    };

    let ev_store_opt = match events_db_opt {
        Some(ev_path) => Some(EventsStore::open(ev_path).map_err(|e| {
            let msg = format!(
                "failed opening grant audit ledger `{}`: {e}",
                ev_path.display()
            );
            if is_events_store_tamper_error(&e) {
                StageAccessRequestError::PermissionDenied(msg)
            } else {
                StageAccessRequestError::Internal(msg)
            }
        })?),
        None => None,
    };

    let staged = stage_pending_request(grants_dir, pending, now_unix).map_err(|e| match e {
        GrantStoreError::ResourceLimit(m) => StageAccessRequestError::ResourceLimit(m),
        GrantStoreError::Tampered(m) | GrantStoreError::MissingCortexHome(m) => {
            StageAccessRequestError::PermissionDenied(m)
        }
        other => StageAccessRequestError::Internal(other.to_string()),
    })?;

    if let Some(ev_store) = ev_store_opt {
        let action = grant_audit_action(staged.tier, "requested");
        let detail = json!({
            "request_id": staged.request_id,
            "tier": staged.tier.as_str(),
            "capability": staged.capability.as_str(),
            "target": canon_display,
            "reason": staged.reason,
            "request_subagent_read": staged.request_subagent_read,
        })
        .to_string();
        ev_store
            .record_grant_audit_entry(
                &generate_audit_entry_id("AUD-GRQ"),
                "mcp_request_access",
                &action,
                Some(&staged.request_id),
                workspace_ns,
                &detail,
                &created_at,
            )
            .map_err(|e| {
                let msg = format!("failed persisting `{action}` audit ledger entry: {e}");
                if is_events_store_tamper_error(&e) {
                    StageAccessRequestError::PermissionDenied(msg)
                } else {
                    StageAccessRequestError::Internal(msg)
                }
            })?;
    }

    let (human_command, alternatives, warning) = if staged.tier
        == GrantTier::Tier2SensitiveBreakGlass
    {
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
    } else if staged.request_subagent_read {
        let primary_flag = match effective_suggested.as_str() {
            "15m" => "--ttl 15m",
            "1h" => "--ttl 1h",
            _ => "--once",
        };
        (
            format!(
                "cortex grant approve {} {primary_flag} --allow-subagents",
                staged.request_id
            ),
            vec![
                format!(
                    "cortex grant approve {} --once --allow-subagents",
                    staged.request_id
                ),
                format!(
                    "cortex grant approve {} --ttl 15m --allow-subagents",
                    staged.request_id
                ),
                format!(
                    "cortex grant approve {} --ttl 1h --allow-subagents",
                    staged.request_id
                ),
            ],
            Some(
                "ADVISORY SUBAGENT READ-ONLY HINT: Holds zero authority until a human operator explicitly approves with `--allow-subagents` on physical /dev/tty (ephemeral Tier-2A FsRead only)."
                    .to_string(),
            ),
        )
    } else {
        let valid_sid = staged
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let session_flag_hint = match valid_sid {
            Some(sid) => format!("--session {sid}"),
            None => "--session <SESSION_ID>".to_string(),
        };
        let primary_flag = match effective_suggested.as_str() {
            "15m" => "--ttl 15m".to_string(),
            "1h" => "--ttl 1h".to_string(),
            "session" => match valid_sid {
                Some(sid) => format!("--session {sid}"),
                None => "--ttl 1h".to_string(),
            },
            _ => "--once".to_string(),
        };
        let mut alternatives = vec![
            format!("cortex grant approve {} --once", staged.request_id),
            format!("cortex grant approve {} --ttl 15m", staged.request_id),
        ];
        if valid_sid.is_none() {
            alternatives.push(format!(
                "cortex grant approve {} --ttl 1h",
                staged.request_id
            ));
        }
        alternatives.push(format!(
            "cortex grant approve {} {session_flag_hint}",
            staged.request_id
        ));
        (
            format!("cortex grant approve {} {primary_flag}", staged.request_id),
            alternatives,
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
