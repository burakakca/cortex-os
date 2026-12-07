//! Active-grant loading and `<active_grants>` XML section rendering (`ADR-0002` §4).

#![forbid(unsafe_code)]

use super::{
    ActiveGrantItem, LoadedRecallGrants, MAX_ACTIVE_GRANT_SCOPE_CHARS, MAX_ACTIVE_GRANTS_BYTES,
    MAX_ACTIVE_GRANTS_ITEMS, MIN_ACTIVE_GRANTS_BYTES, RecallEnvelopeData, escape_xml,
    truncate_chars_at_boundary,
};
use crate::grants::{
    canonical_workspace_root_str, collect_home_roots, consumed_once_receipt_path,
    load_verified_workspace_grants,
};
use cortex_core::grants::{
    ActiveGrant, GrantCapability, GrantDuration, GrantStatus, GrantTarget, GrantTier,
    is_grant_currently_valid, is_grant_eligible_for_subagent_read, parse_rfc3339_utc_to_unix,
    strip_path_prefix_ci,
};
use std::collections::HashMap;
use std::path::Path;

/// Visibility scope controlling which workspace grants may surface in `<active_grants>` (`ADR-0027`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecallGrantsVisibility {
    /// Verified human parent (or re-authenticated orphan parent): sees all workspace grants.
    AllWorkspaceGrants,
    /// Quarantined subagent with a real `origin_trace_id`: sees strictly ephemeral Tier-2A
    /// `FsRead` canonical path grants explicitly approved with `allow_subagents == true`.
    SubagentReadOnlyOnly,
    /// Unverified orphan (`__unverified_ancestry__:*`) or unverified peer: sees zero grants.
    None,
}

/// Return `true` iff `grant` is an opt-in subagent-delegated ephemeral Tier-2A `FsRead` path grant (`ADR-0027`).
pub fn is_grant_visible_to_subagent(grant: &ActiveGrant) -> bool {
    is_grant_eligible_for_subagent_read(grant)
}

/// Return `true` iff an envelope [`ActiveGrantItem`] represents an opt-in ephemeral Tier-2A
/// `FsRead` subagent grant (`ADR-0027`).
pub fn is_grant_item_visible_to_subagent(item: &ActiveGrantItem) -> bool {
    item.allow_subagents
        && item.tier == GrantTier::Tier2Grantable.short_label()
        && item.cap == GrantCapability::FsRead.as_str()
        && matches!(item.mode.as_str(), "once" | "ttl")
}

fn format_grant_scope_display(
    target: &GrantTarget,
    ws_canon: &str,
    home_roots: &[String],
) -> String {
    let raw = match target {
        GrantTarget::Path {
            canonical_path,
            recursive,
            ..
        } => {
            let base = if let Some(rel) = strip_path_prefix_ci(canonical_path, ws_canon) {
                rel
            } else if let Some(home_rel) = home_roots
                .iter()
                .find_map(|home_root| strip_path_prefix_ci(canonical_path, home_root))
            {
                format!("~/{home_rel}")
            } else {
                canonical_path.clone()
            };
            if *recursive {
                format!("{base}/**")
            } else {
                base
            }
        }
        GrantTarget::GitLocal { .. } => target.display_summary(),
    };
    truncate_chars_at_boundary(&raw, MAX_ACTIVE_GRANT_SCOPE_CHARS)
}

fn grant_mode_envelope_label(duration: &GrantDuration) -> &'static str {
    match duration {
        GrantDuration::Once { .. } => "once",
        GrantDuration::Ttl { .. } => "ttl",
        GrantDuration::Session { .. } => "session",
        GrantDuration::Standing { .. } => "permanent",
    }
}

fn active_grant_to_item(
    grant: &ActiveGrant,
    ws_canon: &str,
    home_roots: &[String],
    status: &str,
) -> ActiveGrantItem {
    ActiveGrantItem {
        grant_id: grant.grant_id.clone(),
        tier: grant.tier.short_label().to_string(),
        cap: grant.capability.as_str().to_string(),
        scope: format_grant_scope_display(&grant.target, ws_canon, home_roots),
        mode: grant_mode_envelope_label(&grant.duration).to_string(),
        expires_at: grant.expires_at.clone(),
        status: status.to_string(),
        allow_subagents: grant.allow_subagents,
    }
}

fn effective_expiry_sort_key(grant: &ActiveGrant) -> (u64, String) {
    let exp = grant
        .expires_at_unix
        .unwrap_or_else(|| match &grant.duration {
            GrantDuration::Standing { next_review_at, .. } => {
                parse_rfc3339_utc_to_unix(next_review_at).unwrap_or(u64::MAX)
            }
            _ => u64::MAX,
        });
    (exp, grant.grant_id.clone())
}

/// Load verified workspace grants from `$CORTEX_HOME/grants/` (`< 0.3 ms`, zero SQLite opens),
/// filtering out consumed `--once` grants, expired grants, overdue standing grants, and grants
/// bound to a different `session_id`, sorted by soonest expiry (`ADR-0002` §4).
/// Fails closed (`LoadedRecallGrants::default()`) on missing or tampered grant stores.
pub fn load_recall_grants_for_workspace(
    grants_dir: &Path,
    workspace_root: &Path,
    workspace_ns: &str,
    session_id: Option<&str>,
    home_dir: Option<&Path>,
    now_unix: u64,
) -> LoadedRecallGrants {
    load_recall_grants_for_workspace_with_visibility(
        grants_dir,
        workspace_root,
        workspace_ns,
        session_id,
        home_dir,
        now_unix,
        RecallGrantsVisibility::AllWorkspaceGrants,
    )
}

/// Load verified workspace grants from `$CORTEX_HOME/grants/` applying 3-state `ADR-0027` visibility:
/// - `AllWorkspaceGrants`: all active and inactive workspace grants
/// - `SubagentReadOnlyOnly`: strictly `is_grant_visible_to_subagent(grant)` for BOTH `active` AND
///   `inactive` (never exposing write, `GitLocalWrite`, Tier-2B, parent-only grants/revocations, or `reason`)
/// - `None`: empty `LoadedRecallGrants::default()` with zero store reads
pub fn load_recall_grants_for_workspace_with_visibility(
    grants_dir: &Path,
    workspace_root: &Path,
    workspace_ns: &str,
    session_id: Option<&str>,
    home_dir: Option<&Path>,
    now_unix: u64,
    visibility: RecallGrantsVisibility,
) -> LoadedRecallGrants {
    if visibility == RecallGrantsVisibility::None {
        return LoadedRecallGrants::default();
    }
    let Ok(Some(snap)) = load_verified_workspace_grants(grants_dir, workspace_ns) else {
        return LoadedRecallGrants::default();
    };
    let ws_canon = canonical_workspace_root_str(workspace_root);
    let home_roots = collect_home_roots(home_dir);

    let mut active_sorted: Vec<((u64, String), ActiveGrantItem)> = Vec::new();
    let mut inactive: HashMap<String, ActiveGrantItem> = HashMap::new();

    for grant in &snap.grants {
        if visibility == RecallGrantsVisibility::SubagentReadOnlyOnly
            && !is_grant_visible_to_subagent(grant)
        {
            continue;
        }
        let once_consumed = matches!(grant.duration, GrantDuration::Once { .. })
            && consumed_once_receipt_path(grants_dir, &grant.grant_id)
                .is_ok_and(|path| path.exists());
        if grant.status == GrantStatus::Active
            && !once_consumed
            && is_grant_currently_valid(grant, now_unix, session_id)
        {
            let item = active_grant_to_item(grant, &ws_canon, &home_roots, "active");
            active_sorted.push((effective_expiry_sort_key(grant), item));
        } else {
            let ended_status = if grant.status == GrantStatus::Consumed || once_consumed {
                "consumed"
            } else if grant.status == GrantStatus::Revoked
                || snap
                    .revoked_tombstones
                    .iter()
                    .any(|id| id == &grant.grant_id)
            {
                "revoked"
            } else {
                "expired"
            };
            inactive.insert(
                grant.grant_id.clone(),
                active_grant_to_item(grant, &ws_canon, &home_roots, ended_status),
            );
        }
    }

    active_sorted.sort_by(|lhs, rhs| lhs.0.cmp(&rhs.0));
    LoadedRecallGrants {
        active: active_sorted.into_iter().map(|(_, item)| item).collect(),
        inactive,
    }
}

/// Render `<active_grants>` strictly capped at `<= 10%` of `available_body_bytes` clamped to
/// `[160, 480]` B when other sections exist (carved from the tail reserve), or `<= 480` B
/// standalone; omitted (`0` B) when empty (`ADR-0002` §4).
pub(super) fn render_active_grants_section(
    data: &RecallEnvelopeData,
    available_body_bytes: usize,
    max_body_bytes: usize,
    inner: &mut String,
    rendered_grant_ids: &mut Vec<String>,
) {
    if data.active_grants.is_empty() {
        return;
    }
    let has_other_sections = !data.revoked_decisions.is_empty()
        || !data.active_nodes.is_empty()
        || !data.code_symbols.is_empty()
        || !data.review_reminders.is_empty();
    let grants_quota_bytes = if has_other_sections {
        ((available_body_bytes * 10) / 100).clamp(MIN_ACTIVE_GRANTS_BYTES, MAX_ACTIVE_GRANTS_BYTES)
    } else {
        available_body_bytes.min(MAX_ACTIVE_GRANTS_BYTES)
    };
    let mut section = String::from("<active_grants>\n");
    let mut added_any = false;
    for grant in data.active_grants.iter().take(MAX_ACTIVE_GRANTS_ITEMS) {
        let scope_bounded = truncate_chars_at_boundary(&grant.scope, MAX_ACTIVE_GRANT_SCOPE_CHARS);
        let expires_attr = match grant
            .expires_at
            .as_deref()
            .map(str::trim)
            .filter(|val| !val.is_empty())
        {
            Some(exp) => {
                let exp_bounded = truncate_chars_at_boundary(exp, 32);
                format!(" expires=\"{}\"", escape_xml(&exp_bounded))
            }
            None => String::new(),
        };
        let entry = format!(
            "  <grant id=\"{}\" tier=\"{}\" cap=\"{}\" scope=\"{}\" mode=\"{}\"{} status=\"{}\" />\n",
            escape_xml(&grant.grant_id),
            escape_xml(&grant.tier),
            escape_xml(&grant.cap),
            escape_xml(&scope_bounded),
            escape_xml(&grant.mode),
            expires_attr,
            escape_xml(&grant.status),
        );
        let projected_sec = section.len() + entry.len() + "</active_grants>\n".len();
        if projected_sec <= grants_quota_bytes && inner.len() + projected_sec <= max_body_bytes {
            section.push_str(&entry);
            rendered_grant_ids.push(grant.grant_id.clone());
            added_any = true;
        } else {
            break;
        }
    }
    if added_any {
        section.push_str("</active_grants>\n");
        inner.push_str(&section);
    }
}
