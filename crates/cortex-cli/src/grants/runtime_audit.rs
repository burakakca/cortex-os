//! Runtime grant lifecycle audit persistence (`events.sqlite` `audit_ledger` + JSONL queue)
//! split from [`super::consume`] with caller-identity attribution (`M7`, `ADR-0002`, `ADR-0027`).

#![forbid(unsafe_code)]

use crate::grants::caller::BatchCallerScope;
use crate::grants::cli::generate_audit_entry_id as generate_runtime_audit_entry_id;
use cortex_core::db::{
    EventsStore, GovernanceEventRecord, QueuedEventEnvelope, append_event_jsonl_line,
    grant_audit_action,
};
use cortex_core::grants::{ActiveGrant, GrantTier, format_unix_to_rfc3339_utc};
use std::path::Path;

fn attach_caller_scope_fields(detail: &mut serde_json::Value, caller_scope: BatchCallerScope<'_>) {
    let Some(map) = detail.as_object_mut() else {
        return;
    };
    match caller_scope {
        BatchCallerScope::HumanParent => {}
        BatchCallerScope::ReauthenticatedOrphanParent { attestation_id } => {
            map.insert(
                "caller_identity".to_string(),
                serde_json::Value::String("reauthenticated_orphan_parent".to_string()),
            );
            map.insert(
                "reauth_attestation_id".to_string(),
                serde_json::Value::String(attestation_id.to_string()),
            );
        }
        BatchCallerScope::SubagentReadOnly { origin_trace_id } => {
            map.insert(
                "caller_identity".to_string(),
                serde_json::Value::String("quarantined_subagent".to_string()),
            );
            map.insert(
                "origin_trace_id".to_string(),
                serde_json::Value::String(origin_trace_id.to_string()),
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn append_grant_queue_event(
    grants_dir: &Path,
    workspace_ns: &str,
    grant: &ActiveGrant,
    event_kind: &str,
    decision: &str,
    exit_code: i32,
    caller_scope: BatchCallerScope<'_>,
    now_iso: &str,
) {
    let Some(cortex_home) = grants_dir.parent() else {
        return;
    };
    let queue_path = cortex_home.join("queue").join("events.jsonl");
    let event_id = format!(
        "EV-GRT-{}-{}",
        grant.grant_id,
        now_iso.replace([':', '-', '.'], "")
    );
    let mut detail_obj = serde_json::json!({
        "grant_id": grant.grant_id,
        "tier": grant.tier.as_str(),
        "capability": grant.capability.as_str(),
        "target": grant.target.display_summary(),
        "mode": grant.duration.mode_str(),
    });
    attach_caller_scope_fields(&mut detail_obj, caller_scope);
    let detail_json = detail_obj.to_string();
    let _ = append_event_jsonl_line(
        &queue_path,
        &QueuedEventEnvelope::Governance(GovernanceEventRecord {
            event_id,
            namespace: workspace_ns.to_string(),
            harness: "pre_tool_use".to_string(),
            event_kind: event_kind.to_string(),
            decision: decision.to_string(),
            exit_code,
            rule_or_uid: Some(grant.grant_id.clone()),
            detail_json,
            created_at: now_iso.to_string(),
        }),
    );
}

pub(super) fn open_runtime_events_store(grants_dir: &Path) -> Result<Option<EventsStore>, String> {
    let Some(cortex_home) = grants_dir
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    else {
        return Ok(None);
    };
    let events_db = cortex_home.join("events.sqlite");
    EventsStore::open(&events_db).map(Some).map_err(|open_err| {
        format!(
            "POLICY_TAMPER_DETECTED: failed opening grant audit ledger `{}`: {open_err}",
            events_db.display()
        )
    })
}

/// Persist a grant lifecycle runtime event (`used`, `consumed`, or `expired`) into BOTH the
/// `StatelessZeroModel` JSONL queue and the hash-chained `audit_ledger` inside `events.sqlite`
/// (`M7`, `ADR-0002` guardrail #5, `ADR-0027` caller attribution).
#[allow(clippy::too_many_arguments)]
pub(super) fn persist_grant_runtime_audit(
    grants_dir: &Path,
    ev_store_opt: Option<&EventsStore>,
    workspace_ns: &str,
    grant: &ActiveGrant,
    verb: &str,
    caller_scope: BatchCallerScope<'_>,
    now_unix: u64,
    now_iso: &str,
) -> Result<(), String> {
    let queue_kind = if grant.tier == GrantTier::Tier2SensitiveBreakGlass {
        format!("break_glass_grant_{verb}")
    } else {
        format!("grant_{verb}")
    };
    let (decision, exit_code) = if verb == "expired" {
        ("deny", 78)
    } else {
        ("allow", 0)
    };
    append_grant_queue_event(
        grants_dir,
        workspace_ns,
        grant,
        &queue_kind,
        decision,
        exit_code,
        caller_scope,
        now_iso,
    );

    let Some(ev_store) = ev_store_opt else {
        return Ok(());
    };
    if verb == "consumed" {
        ev_store
            .mark_access_grant_consumed(&grant.grant_id, now_iso)
            .map_err(|store_err| {
                format!(
                    "POLICY_TAMPER_DETECTED: failed marking grant `{}` consumed in events.sqlite: {store_err}",
                    grant.grant_id
                )
            })?;
    } else if verb == "expired" {
        ev_store
            .expire_stale_access_grants(workspace_ns, now_unix)
            .map_err(|store_err| {
                format!(
                    "POLICY_TAMPER_DETECTED: failed expiring stale grants in events.sqlite: {store_err}"
                )
            })?;
    }

    let action = grant_audit_action(grant.tier, verb);
    let prefix = match verb {
        "consumed" => "AUD-CON",
        "expired" => "AUD-EXP",
        _ => "AUD-USE",
    };
    let mut detail_obj = serde_json::json!({
        "grant_id": grant.grant_id,
        "tier": grant.tier.as_str(),
        "capability": grant.capability.as_str(),
        "target": grant.target.display_summary(),
        "mode": grant.duration.mode_str(),
        "expires_at": grant.expires_at,
    });
    attach_caller_scope_fields(&mut detail_obj, caller_scope);
    let detail = detail_obj.to_string();
    ev_store
        .record_grant_audit_entry(
            &generate_runtime_audit_entry_id(prefix),
            "pre_tool_use",
            &action,
            Some(&grant.grant_id),
            workspace_ns,
            &detail,
            now_iso,
        )
        .map_err(|audit_err| {
            format!(
                "POLICY_TAMPER_DETECTED: failed persisting `{action}` audit ledger entry for `{}`: {audit_err}",
                grant.grant_id
            )
        })?;
    Ok(())
}

/// Persist runtime expiry audit entries for every expired grant matching a denied requirement.
pub(super) fn record_expired_grants_audit(
    grants_dir: &Path,
    expired_grants: &[&ActiveGrant],
    workspace_ns: &str,
    caller_scope: BatchCallerScope<'_>,
    now_unix: u64,
) -> Result<(), String> {
    if expired_grants.is_empty() {
        return Ok(());
    }
    let now_iso = format_unix_to_rfc3339_utc(now_unix);
    let ev_store_opt = open_runtime_events_store(grants_dir)?;
    for expired_grant in expired_grants {
        persist_grant_runtime_audit(
            grants_dir,
            ev_store_opt.as_ref(),
            workspace_ns,
            expired_grant,
            "expired",
            caller_scope,
            now_unix,
            &now_iso,
        )?;
    }
    Ok(())
}
