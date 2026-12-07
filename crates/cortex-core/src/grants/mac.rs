//! Grant invariants, expiry/coverage checks, and `BLAKE3_keyed` MAC primitives (`ADR-0002`).

#![forbid(unsafe_code)]

use super::tiers::{eq_path_ci, strip_path_prefix_ci};
use super::types::{
    ActiveGrant, CLOCK_ROLLBACK_TOLERANCE_SECS, ConsumedOnceReceipt, GRANT_MAC_DOMAIN,
    GRANT_STORE_SCHEMA_VERSION, GitLocalAction, GrantCapability, GrantDuration, GrantStatus,
    GrantStoreSnapshot, GrantTarget, GrantTier, GrantWriteReceipt, ONCE_GRANT_MAX_IDLE_SECS,
    SESSION_GRANT_HARD_CAP_SECS, STANDING_REVIEW_MAX_DAYS, STANDING_REVIEW_MIN_DAYS,
    SUBAGENT_RO_TTL_MAX_SECS, TIER2B_TTL_MAX_SECS, TTL_GRANT_MAX_SECS, TTL_GRANT_MIN_SECS,
    parse_rfc3339_utc_to_unix,
};
use super::{
    contains_forbidden_terminal_chars, is_broad_os_top_level_dir, is_valid_harness_session_id,
};
use crate::ipc_auth::constant_time_eq;

// ============================================================================
// Grant Invariants, Expiry & Matching Helpers
// ============================================================================

/// Return `true` iff `grant` satisfies the structural `ADR-0027` subagent read-only predicate:
/// `allow_subagents == true`, `Tier2Grantable`, `FsRead`, canonical `GrantTarget::Path`, and
/// ephemeral `Once` or `Ttl { ttl_secs <= SUBAGENT_RO_TTL_MAX_SECS }`.
pub fn is_grant_eligible_for_subagent_read(grant: &ActiveGrant) -> bool {
    let valid_duration = match grant.duration {
        GrantDuration::Once { .. } => true,
        GrantDuration::Ttl { ttl_secs } => {
            (TTL_GRANT_MIN_SECS..=SUBAGENT_RO_TTL_MAX_SECS).contains(&ttl_secs)
        }
        GrantDuration::Session { .. } | GrantDuration::Standing { .. } => false,
    };
    grant.allow_subagents
        && grant.tier == GrantTier::Tier2Grantable
        && grant.capability == GrantCapability::FsRead
        && matches!(grant.target, GrantTarget::Path { .. })
        && valid_duration
}

/// Enforce `ADR-0027` structural guardrails when `grant.allow_subagents` is `true`.
fn validate_subagent_grant_invariants(grant: &ActiveGrant) -> Result<(), String> {
    if grant.tier != GrantTier::Tier2Grantable {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: allow_subagents is strictly limited to tier2_grantable (got `{}`)",
            grant.tier.as_str()
        ));
    }
    if grant.capability != GrantCapability::FsRead {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: allow_subagents is strictly limited to fs_read (got `{}`)",
            grant.capability.as_str()
        ));
    }
    let GrantTarget::Path { canonical_path, .. } = &grant.target else {
        return Err(
            "POLICY_TAMPER_DETECTED: allow_subagents requires a canonical Path target".to_string(),
        );
    };
    if is_broad_os_top_level_dir(canonical_path) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: allow_subagents grant cannot target broad OS directory `{canonical_path}`"
        ));
    }
    if canonical_path
        .chars()
        .any(|ch| matches!(ch, '*' | '?' | '[' | '{'))
    {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: allow_subagents grant path `{canonical_path}` must not contain glob wildcards"
        ));
    }
    if canonical_path
        .split(['/', '\\'])
        .any(|segment| segment == "..")
    {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: allow_subagents grant path `{canonical_path}` must not contain `..` traversal"
        ));
    }
    match &grant.duration {
        GrantDuration::Once { .. } => {}
        GrantDuration::Ttl { ttl_secs } => {
            if !(TTL_GRANT_MIN_SECS..=SUBAGENT_RO_TTL_MAX_SECS).contains(ttl_secs) {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: allow_subagents TTL ({ttl_secs}s) outside allowed bounds ({TTL_GRANT_MIN_SECS}..={SUBAGENT_RO_TTL_MAX_SECS}s)"
                ));
            }
            let Some(expires_unix) = grant.expires_at_unix else {
                return Err(
                    "POLICY_TAMPER_DETECTED: allow_subagents TTL grant must carry expires_at_unix"
                        .to_string(),
                );
            };
            if expires_unix < grant.created_at_unix
                || expires_unix.saturating_sub(grant.created_at_unix) > SUBAGENT_RO_TTL_MAX_SECS
            {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: allow_subagents TTL expires_at_unix exceeds {SUBAGENT_RO_TTL_MAX_SECS}s ceiling"
                ));
            }
        }
        GrantDuration::Session { .. } | GrantDuration::Standing { .. } => {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: allow_subagents forbids `{}` duration (only once or ttl <= {SUBAGENT_RO_TTL_MAX_SECS}s allowed)",
                grant.duration.mode_str()
            ));
        }
    }
    Ok(())
}

/// Validate all structural & tier guardrails on an [`ActiveGrant`] (`ADR-0002`, `ADR-0027`, `TM-18..24`).
pub fn validate_grant_invariants(grant: &ActiveGrant) -> Result<(), String> {
    if grant.grant_id.trim().is_empty() || contains_forbidden_terminal_chars(&grant.grant_id) {
        return Err("invalid grant_id".to_string());
    }
    if !grant.workspace_ns.starts_with("ws:") || grant.workspace_ns.len() < 11 {
        return Err("grant workspace_ns must be a canonical `ws:<blake3>` digest".to_string());
    }
    if grant.allow_subagents {
        validate_subagent_grant_invariants(grant)?;
    }
    if !grant.tier.is_grantable() {
        return Err(format!(
            "{}: tier `{}` is never grantable",
            grant.tier.denial_code(),
            grant.tier.as_str()
        ));
    }

    // Target <-> Capability consistency & Tier 2B single-file guardrail.
    match (&grant.capability, &grant.target) {
        (GrantCapability::FsRead | GrantCapability::FsWrite, GrantTarget::Path { canonical_path, recursive, .. }) => {
            if canonical_path.is_empty()
                || !canonical_path.starts_with('/')
                || contains_forbidden_terminal_chars(canonical_path)
            {
                return Err("grant path target must be a clean canonical absolute path".to_string());
            }
            if grant.tier == GrantTier::Tier2SensitiveBreakGlass && *recursive {
                return Err(
                    "TIER2_SENSITIVE_BREAK_GLASS: recursive grants are forbidden for Tier 2B"
                        .to_string(),
                );
            }
        }
        (GrantCapability::GitLocalWrite, GrantTarget::GitLocal { actions }) => {
            if grant.tier == GrantTier::Tier2SensitiveBreakGlass {
                return Err("GitLocalWrite cannot have Tier2SensitiveBreakGlass tier".to_string());
            }
            if actions.is_empty() {
                return Err("GitLocalWrite requires at least one action".to_string());
            }
        }
        _ => {
            return Err("grant capability does not match target variant".to_string());
        }
    }

    // Duration & Tier 2B ephemeral guardrails.
    match &grant.duration {
        GrantDuration::Once { max_idle_secs } => {
            if *max_idle_secs == 0 || *max_idle_secs > ONCE_GRANT_MAX_IDLE_SECS {
                return Err(format!(
                    "Once max_idle_secs ({max_idle_secs}) exceeds hard cap ({ONCE_GRANT_MAX_IDLE_SECS}s)"
                ));
            }
            let Some(exp) = grant.expires_at_unix else {
                return Err("Once grant must carry expires_at_unix".to_string());
            };
            if exp < grant.created_at_unix || exp - grant.created_at_unix > ONCE_GRANT_MAX_IDLE_SECS {
                return Err("Once grant expiry exceeds 10m idle cap".to_string());
            }
        }
        GrantDuration::Ttl { ttl_secs } => {
            let max_allowed = if grant.tier == GrantTier::Tier2SensitiveBreakGlass {
                TIER2B_TTL_MAX_SECS
            } else {
                TTL_GRANT_MAX_SECS
            };
            if *ttl_secs < TTL_GRANT_MIN_SECS || *ttl_secs > max_allowed {
                return Err(format!(
                    "TTL ({ttl_secs}s) outside allowed bounds ({TTL_GRANT_MIN_SECS}..={max_allowed}s)"
                ));
            }
            let Some(exp) = grant.expires_at_unix else {
                return Err("TTL grant must carry expires_at_unix".to_string());
            };
            if exp < grant.created_at_unix || exp - grant.created_at_unix > max_allowed {
                return Err("TTL grant expires_at_unix exceeds ceiling".to_string());
            }
        }
        GrantDuration::Session {
            session_id,
            hard_cap_secs,
        } => {
            if grant.tier == GrantTier::Tier2SensitiveBreakGlass {
                return Err(
                    "TIER2_SENSITIVE_BREAK_GLASS: --session grants are FORBIDDEN for Tier 2B"
                        .to_string(),
                );
            }
            if !is_valid_harness_session_id(session_id) {
                return Err("Session grant requires a valid non-sentinel session_id".to_string());
            }
            if *hard_cap_secs == 0 || *hard_cap_secs > SESSION_GRANT_HARD_CAP_SECS {
                return Err(format!(
                    "Session hard_cap_secs ({hard_cap_secs}) exceeds {SESSION_GRANT_HARD_CAP_SECS}s cap"
                ));
            }
            let Some(exp) = grant.expires_at_unix else {
                return Err("Session grant must carry expires_at_unix".to_string());
            };
            if exp < grant.created_at_unix
                || exp - grant.created_at_unix > SESSION_GRANT_HARD_CAP_SECS
            {
                return Err("Session grant expiry exceeds 12h hard cap".to_string());
            }
        }
        GrantDuration::Standing {
            review_horizon_days,
            next_review_at,
            last_confirmed_at,
        } => {
            if grant.tier != GrantTier::Tier2Grantable {
                return Err(
                    "TIER2_SENSITIVE_BREAK_GLASS: --permanent standing grants are strictly Tier-2A only"
                        .to_string(),
                );
            }
            if grant.capability == GrantCapability::GitLocalWrite {
                return Err("--permanent is disallowed for GitLocalWrite".to_string());
            }
            if let GrantTarget::Path { canonical_path, .. } = &grant.target {
                if is_broad_os_top_level_dir(canonical_path) {
                    return Err(format!(
                        "POLICY_TAMPER_DETECTED: --permanent standing grant cannot target broad OS directory `{canonical_path}`"
                    ));
                }
            } else {
                return Err("--permanent standing grants require a canonical Path target".to_string());
            }
            if *review_horizon_days < STANDING_REVIEW_MIN_DAYS
                || *review_horizon_days > STANDING_REVIEW_MAX_DAYS
            {
                return Err(format!(
                    "Standing review_horizon_days ({review_horizon_days}) outside 1..={STANDING_REVIEW_MAX_DAYS}"
                ));
            }
            let (Some(confirmed_unix), Some(next_unix)) = (
                parse_rfc3339_utc_to_unix(last_confirmed_at),
                parse_rfc3339_utc_to_unix(next_review_at),
            ) else {
                return Err("Standing grant requires valid RFC 3339 review timestamps".to_string());
            };
            let max_next = confirmed_unix.saturating_add(u64::from(*review_horizon_days) * 86_400);
            if next_unix < confirmed_unix || next_unix > max_next {
                return Err(
                    "Standing grant next_review_at exceeds review_horizon_days ceiling".to_string(),
                );
            }
        }
    }

    Ok(())
}

/// Compute the effective hard soft-expiry Unix timestamp for a `Standing` (`--permanent`) grant
/// (`min(last_confirmed_at + review_horizon_days * 86400, next_review_at)`).
/// Returns `None` for non-standing grants or malformed timestamps.
pub fn standing_grant_review_deadline_unix(grant: &ActiveGrant) -> Option<u64> {
    let GrantDuration::Standing {
        review_horizon_days,
        next_review_at,
        last_confirmed_at,
    } = &grant.duration
    else {
        return None;
    };
    let confirmed_unix = parse_rfc3339_utc_to_unix(last_confirmed_at)?;
    let next_unix = parse_rfc3339_utc_to_unix(next_review_at)?;
    let horizon_deadline = confirmed_unix.saturating_add(u64::from(*review_horizon_days) * 86_400);
    Some(horizon_deadline.min(next_unix))
}

/// Return `true` iff `grant` is an `Active` standing (`--permanent`) grant whose review horizon
/// has elapsed (or whose review timestamps are invalid/rolled back).
pub fn is_standing_grant_overdue(grant: &ActiveGrant, now_unix: u64) -> bool {
    if grant.status != GrantStatus::Active || !matches!(grant.duration, GrantDuration::Standing { .. }) {
        return false;
    }
    let Some(deadline) = standing_grant_review_deadline_unix(grant) else {
        return true;
    };
    now_unix > deadline
}

/// Check whether `grant` is currently active, structurally valid, unexpired, unaffected by clock
/// rollback (`TM-20`), and matching `session_id` when session-scoped (`TM-21`, `TM-22`).
pub fn is_grant_currently_valid(
    grant: &ActiveGrant,
    now_unix: u64,
    session_id: Option<&str>,
) -> bool {
    if grant.status != GrantStatus::Active {
        return false;
    }
    if validate_grant_invariants(grant).is_err() {
        return false;
    }
    // Fail closed on clock rollback (`now + 5s < created_at`, `TM-20`).
    if now_unix.saturating_add(CLOCK_ROLLBACK_TOLERANCE_SECS) < grant.created_at_unix {
        return false;
    }
    if let Some(exp) = grant.expires_at_unix
        && now_unix > exp
    {
        return false;
    }
    match &grant.duration {
        GrantDuration::Once { .. } | GrantDuration::Ttl { .. } => true,
        GrantDuration::Session {
            session_id: bound_sid,
            ..
        } => {
            let Some(actual_sid) = session_id else {
                return false;
            };
            is_valid_harness_session_id(actual_sid)
                && constant_time_eq(bound_sid.as_bytes(), actual_sid.trim().as_bytes())
        }
        GrantDuration::Standing {
            last_confirmed_at,
            ..
        } => {
            let Some(confirmed_unix) = parse_rfc3339_utc_to_unix(last_confirmed_at) else {
                return false;
            };
            if now_unix.saturating_add(CLOCK_ROLLBACK_TOLERANCE_SECS) < confirmed_unix {
                return false;
            }
            let Some(deadline) = standing_grant_review_deadline_unix(grant) else {
                return false;
            };
            now_unix <= deadline
        }
    }
}

/// Return `true` iff `grant` covers `target_canon` for `required_cap` using strict component-wise
/// boundary matching (`TM-09`, `TM-10`, `TM-14`).
pub fn grant_covers_path(
    grant: &ActiveGrant,
    target_canon: &str,
    required_cap: GrantCapability,
) -> bool {
    let cap_ok = matches!(
        (grant.capability, required_cap),
        (
            GrantCapability::FsWrite,
            GrantCapability::FsWrite | GrantCapability::FsRead
        ) | (GrantCapability::FsRead, GrantCapability::FsRead)
    );
    if !cap_ok {
        return false;
    }
    let GrantTarget::Path {
        canonical_path,
        recursive,
        ..
    } = &grant.target
    else {
        return false;
    };
    if eq_path_ci(target_canon, canonical_path) {
        return true;
    }
    if *recursive && grant.tier == GrantTier::Tier2Grantable {
        return strip_path_prefix_ci(target_canon, canonical_path).is_some();
    }
    false
}

/// Return `true` iff `grant` authorizes bounded local git action `action`.
pub fn grant_covers_git_action(grant: &ActiveGrant, action: GitLocalAction) -> bool {
    if grant.capability != GrantCapability::GitLocalWrite {
        return false;
    }
    matches!(&grant.target, GrantTarget::GitLocal { actions } if actions.contains(&action))
}

// ============================================================================
// BLAKE3_keyed MAC Sign & Constant-Time Verify (`TM-29`, `TM-30`, `TM-31`)
// ============================================================================

fn update_len_prefixed(hasher: &mut blake3::Hasher, s: &str) {
    hasher.update(&(s.len() as u64).to_le_bytes());
    hasher.update(s.as_bytes());
    hasher.update(b"\0");
}

fn update_opt_str(hasher: &mut blake3::Hasher, opt: Option<&str>) {
    match opt {
        Some(v) => {
            hasher.update(b"1:");
            update_len_prefixed(hasher, v);
        }
        None => {
            hasher.update(b"0:\0");
        }
    }
}

fn update_opt_u64(hasher: &mut blake3::Hasher, opt: Option<u64>) {
    match opt {
        Some(v) => {
            hasher.update(b"1:");
            hasher.update(&v.to_le_bytes());
            hasher.update(b"\0");
        }
        None => {
            hasher.update(b"0:\0");
        }
    }
}

/// Compute `BLAKE3_keyed(key, "cortex-grants-v1\0" || ...)` over all canonical fields of `grant`.
pub fn compute_grant_mac(key: &[u8; 32], grant: &ActiveGrant) -> String {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(GRANT_MAC_DOMAIN);
    h.update(b"active_grant\0");
    h.update(&GRANT_STORE_SCHEMA_VERSION.to_le_bytes());
    update_len_prefixed(&mut h, &grant.grant_id);
    update_opt_str(&mut h, grant.request_id.as_deref());
    update_len_prefixed(&mut h, &grant.workspace_ns);
    update_len_prefixed(&mut h, grant.tier.as_str());
    update_len_prefixed(&mut h, grant.capability.as_str());
    match &grant.target {
        GrantTarget::Path {
            canonical_path,
            recursive,
            anchor_ancestor,
            rel_tail,
        } => {
            h.update(b"path\0");
            update_len_prefixed(&mut h, canonical_path);
            h.update(&[u8::from(*recursive)]);
            update_opt_str(&mut h, anchor_ancestor.as_deref());
            update_opt_str(&mut h, rel_tail.as_deref());
        }
        GrantTarget::GitLocal { actions } => {
            h.update(b"git_local\0");
            h.update(&(actions.len() as u64).to_le_bytes());
            for a in actions {
                update_len_prefixed(&mut h, a.as_str());
            }
        }
    }
    match &grant.duration {
        GrantDuration::Once { max_idle_secs } => {
            h.update(b"once\0");
            h.update(&max_idle_secs.to_le_bytes());
        }
        GrantDuration::Ttl { ttl_secs } => {
            h.update(b"ttl\0");
            h.update(&ttl_secs.to_le_bytes());
        }
        GrantDuration::Session {
            session_id,
            hard_cap_secs,
        } => {
            h.update(b"session\0");
            update_len_prefixed(&mut h, session_id);
            h.update(&hard_cap_secs.to_le_bytes());
        }
        GrantDuration::Standing {
            review_horizon_days,
            next_review_at,
            last_confirmed_at,
        } => {
            h.update(b"standing\0");
            h.update(&review_horizon_days.to_le_bytes());
            update_len_prefixed(&mut h, next_review_at);
            update_len_prefixed(&mut h, last_confirmed_at);
        }
    }
    update_len_prefixed(&mut h, grant.status.as_str());
    update_len_prefixed(&mut h, &grant.reason);
    update_len_prefixed(&mut h, &grant.approved_by);
    update_len_prefixed(&mut h, &grant.created_at);
    h.update(&grant.created_at_unix.to_le_bytes());
    update_opt_str(&mut h, grant.expires_at.as_deref());
    update_opt_u64(&mut h, grant.expires_at_unix);
    update_opt_str(&mut h, grant.consumed_at.as_deref());
    update_opt_str(&mut h, grant.revoked_at.as_deref());
    h.update(&grant.use_count.to_le_bytes());
    if grant.allow_subagents {
        h.update(b"allow_subagents:1\0");
    }
    h.finalize().to_hex().to_string()
}

/// Constant-time verification of `grant.mac_hex`.
pub fn verify_grant_mac(key: &[u8; 32], grant: &ActiveGrant) -> bool {
    let expected = compute_grant_mac(key, grant);
    constant_time_eq(grant.mac_hex.as_bytes(), expected.as_bytes())
}

/// Compute store-wide `BLAKE3_keyed` MAC over snapshot metadata, generation, grants, and tombstones (`TM-30`).
pub fn compute_snapshot_mac(key: &[u8; 32], snap: &GrantStoreSnapshot) -> String {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(GRANT_MAC_DOMAIN);
    h.update(b"snapshot\0");
    h.update(&snap.schema_version.to_le_bytes());
    update_len_prefixed(&mut h, &snap.workspace_ns);
    h.update(&snap.store_generation.to_le_bytes());
    update_len_prefixed(&mut h, &snap.updated_at);
    h.update(&(snap.grants.len() as u64).to_le_bytes());
    for g in &snap.grants {
        update_len_prefixed(&mut h, &g.grant_id);
        update_len_prefixed(&mut h, &g.mac_hex);
    }
    h.update(&(snap.revoked_tombstones.len() as u64).to_le_bytes());
    for id in &snap.revoked_tombstones {
        update_len_prefixed(&mut h, id);
    }
    h.finalize().to_hex().to_string()
}

/// Constant-time verification of `snap.store_mac_hex` AND every embedded grant's MAC + workspace binding.
pub fn verify_snapshot_mac(key: &[u8; 32], snap: &GrantStoreSnapshot) -> bool {
    if snap.schema_version != GRANT_STORE_SCHEMA_VERSION {
        return false;
    }
    let expected = compute_snapshot_mac(key, snap);
    if !constant_time_eq(snap.store_mac_hex.as_bytes(), expected.as_bytes()) {
        return false;
    }
    for g in &snap.grants {
        if !constant_time_eq(g.workspace_ns.as_bytes(), snap.workspace_ns.as_bytes()) {
            return false;
        }
        if !verify_grant_mac(key, g) {
            return false;
        }
    }
    true
}

/// Compute `BLAKE3_keyed` MAC over a [`ConsumedOnceReceipt`].
pub fn compute_consumed_once_receipt_mac(key: &[u8; 32], r: &ConsumedOnceReceipt) -> String {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(GRANT_MAC_DOMAIN);
    h.update(b"consumed_once_receipt\0");
    update_len_prefixed(&mut h, &r.grant_id);
    update_len_prefixed(&mut h, &r.workspace_ns);
    update_len_prefixed(&mut h, &r.head_oid);
    update_len_prefixed(&mut h, &r.canonical_rel_path);
    update_opt_str(&mut h, r.session_id.as_deref());
    update_len_prefixed(&mut h, &r.consumed_at);
    h.update(&r.consumed_at_unix.to_le_bytes());
    h.finalize().to_hex().to_string()
}

/// Constant-time verification of a [`ConsumedOnceReceipt`].
pub fn verify_consumed_once_receipt_mac(key: &[u8; 32], r: &ConsumedOnceReceipt) -> bool {
    let expected = compute_consumed_once_receipt_mac(key, r);
    constant_time_eq(r.mac_hex.as_bytes(), expected.as_bytes())
}

/// Compute `BLAKE3_keyed` MAC over a [`GrantWriteReceipt`].
pub fn compute_write_receipt_mac(key: &[u8; 32], r: &GrantWriteReceipt) -> String {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(GRANT_MAC_DOMAIN);
    h.update(b"write_receipt\0");
    update_len_prefixed(&mut h, &r.grant_id);
    update_len_prefixed(&mut h, &r.workspace_ns);
    update_len_prefixed(&mut h, &r.head_oid);
    update_len_prefixed(&mut h, &r.canonical_rel_path);
    update_len_prefixed(&mut h, r.tier.as_str());
    update_opt_str(&mut h, r.session_id.as_deref());
    update_len_prefixed(&mut h, &r.issued_at);
    h.update(&r.issued_at_unix.to_le_bytes());
    update_opt_u64(&mut h, r.expires_at_unix);
    h.finalize().to_hex().to_string()
}

/// Constant-time verification of a [`GrantWriteReceipt`].
pub fn verify_write_receipt_mac(key: &[u8; 32], r: &GrantWriteReceipt) -> bool {
    let expected = compute_write_receipt_mac(key, r);
    constant_time_eq(r.mac_hex.as_bytes(), expected.as_bytes())
}
