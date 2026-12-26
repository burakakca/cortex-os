//! Strictly read-only Grants and Shadow Buffer data loaders for `cortex tui` (zero disk writes,
//! zero `session_id`/`mac_hex`/`store_mac_hex`/`grants.key`/`embedding_q8` leakage).

#![forbid(unsafe_code)]

use crate::commands::common::try_resolve_cortex_home_dir;
use crate::grants::reauth::audit_reauth_store_readonly;
use crate::grants::{
    GrantStoreError, audit_grants_store_readonly, current_unix_secs, list_pending_requests,
};
use crate::serve::monotonic_iso8601_utc;
use cortex_admin::{AdminReadStore, AdminShadowCandidateItem};
use cortex_core::adr_health::is_os_sandbox_eperm_msg;
use cortex_core::grants::{GrantDuration, GrantStatus, is_standing_grant_overdue};
use cortex_core::schema_v5::SHADOW_MAX_ROWS_PER_NAMESPACE;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Sanitized pending Tier-2 grant request (omits `session_id`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuiPendingGrantItem {
    pub request_id: String,
    pub tier: String,
    pub capability: String,
    pub target: String,
    pub suggested_duration: String,
    pub expires_at: String,
    pub reason: String,
}

/// Sanitized active or overdue Tier-2 grant (omits `mac_hex`, `session_id`, and signatures).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuiActiveGrantItem {
    pub grant_id: String,
    pub tier: String,
    pub capability: String,
    pub target: String,
    pub duration_label: String,
    pub status: String,
    pub overdue: bool,
    pub expires_or_review_at: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TuiGrantsSnapshot {
    #[serde(default)]
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default)]
    pub pending: Vec<TuiPendingGrantItem>,
    #[serde(default)]
    pub active: Vec<TuiActiveGrantItem>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct TuiShadowSnapshot {
    #[serde(default)]
    pub candidates: Vec<AdminShadowCandidateItem>,
    #[serde(default)]
    pub corroborated_count: usize,
    #[serde(default)]
    pub single_hit_count: usize,
}

/// Resolve the grants directory strictly read-only without `/tmp` fallback.
/// Prefers a sibling `<db_parent>/grants` only when that directory already exists (isolated test
/// or custom `--db` directories), otherwise resolves `$CORTEX_HOME/grants` via
/// `try_resolve_cortex_home_dir()`.
pub(crate) fn resolve_tui_grants_dir(cortex_db: Option<&Path>) -> Option<PathBuf> {
    if let Some(parent) = cortex_db
        .and_then(Path::parent)
        .filter(|p| !p.as_os_str().is_empty())
    {
        let sibling = parent.join("grants");
        match std::fs::symlink_metadata(&sibling) {
            Ok(_) => return Some(sibling),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            // Preserve non-NotFound errors (ELOOP/EACCES/EPERM) so tamper/sandbox checks run fail-closed.
            Err(_) => return Some(sibling),
        }
    }
    try_resolve_cortex_home_dir()
        .ok()
        .map(|home| home.join("grants"))
}

fn format_duration_summary(
    duration: &GrantDuration,
    expires_at: Option<&str>,
) -> (String, String) {
    let exp = expires_at.unwrap_or("-").to_string();
    match duration {
        GrantDuration::Once { .. } => ("once".to_string(), exp),
        GrantDuration::Ttl { ttl_secs } => (format!("ttl:{ttl_secs}s"), exp),
        GrantDuration::Session { .. } => ("session".to_string(), exp),
        GrantDuration::Standing {
            review_horizon_days,
            next_review_at,
            ..
        } => (
            format!("standing({review_horizon_days}d)"),
            next_review_at.clone(),
        ),
    }
}

fn classify_grant_store_error(err: GrantStoreError) -> Result<String, String> {
    let msg = err.to_string();
    if matches!(err, GrantStoreError::Io(_)) && is_os_sandbox_eperm_msg(&msg) {
        Ok(msg)
    } else {
        Err(format!("POLICY_TAMPER_DETECTED: {msg}"))
    }
}

/// Audit both grants and reauth stores plus pending requests strictly read-only (zero writes).
/// Returns `Err("POLICY_TAMPER_DETECTED: ...")` on any tamper or rollback anomaly, while routing
/// OS sandbox `EPERM` to `status = "sandbox_restricted"`.
pub fn load_tui_grants_readonly(
    grants_dir: Option<&Path>,
    namespace: Option<&str>,
    now_unix: u64,
) -> Result<TuiGrantsSnapshot, String> {
    let Some(ns) = namespace.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(TuiGrantsSnapshot {
            status: "no_workspace".to_string(),
            ..TuiGrantsSnapshot::default()
        });
    };
    let Some(dir) = grants_dir else {
        return Ok(TuiGrantsSnapshot {
            status: "unavailable".to_string(),
            detail: Some("CORTEX_HOME and HOME unset".to_string()),
            ..TuiGrantsSnapshot::default()
        });
    };

    let mut sandbox_detail: Option<String> = None;
    let snap_opt = match audit_grants_store_readonly(dir, ns) {
        Ok(opt) => opt.flatten(),
        Err(err) => {
            sandbox_detail.get_or_insert(classify_grant_store_error(err)?);
            None
        }
    };

    // Always audit reauth store even when `.grants.json` is absent or EPERM so tamper wins.
    if let Err(err) = audit_reauth_store_readonly(dir) {
        sandbox_detail.get_or_insert(classify_grant_store_error(err)?);
    }

    let pending_raw = match list_pending_requests(dir, ns, now_unix) {
        Ok(list) => list,
        Err(err) => {
            sandbox_detail.get_or_insert(classify_grant_store_error(err)?);
            Vec::new()
        }
    };

    let pending = pending_raw
        .into_iter()
        .map(|req| TuiPendingGrantItem {
            request_id: req.request_id,
            tier: req.tier.as_str().to_string(),
            capability: req.capability.as_str().to_string(),
            target: req.target.display_summary(),
            suggested_duration: req.suggested_duration,
            expires_at: req.expires_at,
            reason: req.reason,
        })
        .collect();

    let mut active = Vec::new();
    if let Some(snap) = snap_opt {
        for g in snap.grants {
            if g.status != GrantStatus::Active
                || g.expires_at_unix.is_some_and(|exp| now_unix > exp)
            {
                continue;
            }
            let overdue = is_standing_grant_overdue(&g, now_unix);
            let (duration_label, expires_or_review_at) =
                format_duration_summary(&g.duration, g.expires_at.as_deref());
            active.push(TuiActiveGrantItem {
                grant_id: g.grant_id,
                tier: g.tier.as_str().to_string(),
                capability: g.capability.as_str().to_string(),
                target: g.target.display_summary(),
                duration_label,
                status: if overdue {
                    "overdue".to_string()
                } else {
                    "active".to_string()
                },
                overdue,
                expires_or_review_at,
                reason: g.reason,
            });
        }
        active.sort_by(|a, b| b.overdue.cmp(&a.overdue).then_with(|| a.grant_id.cmp(&b.grant_id)));
    }

    let status = if sandbox_detail.is_some() {
        "sandbox_restricted"
    } else {
        "ok"
    };
    Ok(TuiGrantsSnapshot {
        status: status.to_string(),
        detail: sandbox_detail,
        pending,
        active,
    })
}

/// Read active unpromoted shadow candidates from the already-open single read-only `AdminReadStore`.
pub fn load_tui_shadow_readonly(
    store: &AdminReadStore,
    namespace: Option<&str>,
) -> anyhow::Result<TuiShadowSnapshot> {
    let now_iso = monotonic_iso8601_utc();
    let candidates = store.list_shadow_candidates_for_namespace(
        namespace,
        &now_iso,
        false,
        SHADOW_MAX_ROWS_PER_NAMESPACE,
    )?;
    let corroborated_count = candidates.iter().filter(|c| c.hit_count >= 2).count();
    let single_hit_count = candidates.len().saturating_sub(corroborated_count);
    Ok(TuiShadowSnapshot {
        candidates,
        corroborated_count,
        single_hit_count,
    })
}

/// Current UNIX timestamp helper re-exported for TUI snapshot builders.
pub(crate) fn tui_now_unix_secs() -> u64 {
    current_unix_secs()
}
