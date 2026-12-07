//! Grant domain types, constants, and pure-Rust UTC RFC 3339 / duration parsers (`ADR-0002`).

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Versioned schema for local `BLAKE3_keyed` grant store snapshots (`ADR-0002`).
pub const GRANT_STORE_SCHEMA_VERSION: u32 = 1;

/// Domain separation prefix for all `BLAKE3_keyed` MAC computations in the grant subsystem.
pub const GRANT_MAC_DOMAIN: &[u8] = b"cortex-grants-v1\0";

/// Hard operational caps (`AX-001` bounded resource guarantees).
pub const MAX_PENDING_REQUESTS_PER_WS: usize = 16;
pub const MAX_PENDING_REQUESTS_GLOBAL: usize = 64;
pub const MAX_ACTIVE_GRANTS_PER_WS: usize = 32;
pub const MAX_REVOKED_TOMBSTONES: usize = 256;
pub const MAX_GRANT_STORE_BYTES: usize = 64 * 1024;
pub const PENDING_REQUEST_TTL_SECS: u64 = 600;
pub const ONCE_GRANT_MAX_IDLE_SECS: u64 = 600;
pub const TTL_GRANT_MIN_SECS: u64 = 60;
pub const TTL_GRANT_MAX_SECS: u64 = 28_800;
pub const TIER2B_TTL_MAX_SECS: u64 = 1_800;
pub const SUBAGENT_RO_TTL_MAX_SECS: u64 = 7_200;
pub const SESSION_GRANT_HARD_CAP_SECS: u64 = 43_200;
pub const STANDING_REVIEW_MIN_DAYS: u16 = 1;
pub const STANDING_REVIEW_DEFAULT_DAYS: u16 = 30;
pub const STANDING_REVIEW_MAX_DAYS: u16 = 90;
pub const MAX_GRANT_REASON_CHARS: usize = 200;
pub const CLOCK_ROLLBACK_TOLERANCE_SECS: u64 = 5;

/// Read vs. Write/Mutate operation axis for the 4-Tier × Operation path classifier (`ADR-0020`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationKind {
    /// Non-mutating read or inspection operation.
    Read,
    /// Mutating write, delete, rename, link, or execution operation.
    Write,
}

impl OperationKind {
    /// Map a [`GrantCapability`] to its corresponding [`OperationKind`].
    #[inline]
    pub const fn from_capability(cap: GrantCapability) -> Self {
        match cap {
            GrantCapability::FsRead => Self::Read,
            GrantCapability::FsWrite | GrantCapability::GitLocalWrite => Self::Write,
        }
    }
}

/// 4-Tier Deny-Overrides-Allow path/action classification (`ADR-0002`, `ADR-0020`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantTier {
    /// Unconditionally non-grantable CORTEX self-preservation & trust roots (`EXIT 78`).
    Tier1CortexInvariant,
    /// Dynamically owned by `.cortex/managed.lock.json` (`cortex upgrade` only; `EXIT 78`).
    Tier0ManagedTemplate,
    /// Non-CORTEX user secrets & host persistence: 100% denied by default, ephemeral single-file break-glass only.
    Tier2SensitiveBreakGlass,
    /// Standard project & non-secret host targets: denied by default, grantable via `/dev/tty`.
    Tier2Grantable,
    /// Normal workspace file (zero grant-store I/O).
    NormalWorkspace,
}

impl GrantTier {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tier1CortexInvariant => "tier1_cortex_invariant",
            Self::Tier0ManagedTemplate => "tier0_managed_template",
            Self::Tier2SensitiveBreakGlass => "tier2_sensitive_break_glass",
            Self::Tier2Grantable => "tier2_grantable",
            Self::NormalWorkspace => "normal_workspace",
        }
    }

    #[inline]
    pub const fn short_label(self) -> &'static str {
        match self {
            Self::Tier1CortexInvariant => "1",
            Self::Tier0ManagedTemplate => "0",
            Self::Tier2SensitiveBreakGlass => "2b",
            Self::Tier2Grantable => "2a",
            Self::NormalWorkspace => "normal",
        }
    }

    #[inline]
    pub const fn is_grantable(self) -> bool {
        matches!(self, Self::Tier2Grantable | Self::Tier2SensitiveBreakGlass)
    }

    #[inline]
    pub const fn denial_code(self) -> &'static str {
        match self {
            Self::Tier1CortexInvariant => "NON_GRANTABLE_INVARIANT",
            Self::Tier0ManagedTemplate => "MANAGED_BY_CORTEX_UPGRADE",
            Self::Tier2SensitiveBreakGlass => "TIER2_SENSITIVE_BREAK_GLASS",
            Self::Tier2Grantable => "ACCESS_GRANT_REQUIRED",
            Self::NormalWorkspace => "ALLOW",
        }
    }

    /// Strict precedence merge: returns the higher-priority (more restrictive) tier.
    #[inline]
    pub const fn max_precedence(self, other: Self) -> Self {
        if self.precedence_rank() >= other.precedence_rank() {
            self
        } else {
            other
        }
    }

    #[inline]
    const fn precedence_rank(self) -> u8 {
        match self {
            Self::Tier1CortexInvariant => 5,
            Self::Tier0ManagedTemplate => 4,
            Self::Tier2SensitiveBreakGlass => 3,
            Self::Tier2Grantable => 2,
            Self::NormalWorkspace => 1,
        }
    }
}

/// Minimal 3-variant capability set (`AX-003` compliant; zero policy-DSL abstraction).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantCapability {
    /// Strictly read-only access (never authorizes execution or writes).
    FsRead,
    /// Write/modify access to a canonicalized Tier-2 target (implies `FsRead` on target).
    FsWrite,
    /// Bounded local git write actions (`add`, `commit`, `branch`, `stash`); never raw `.git/**`.
    GitLocalWrite,
}

impl GrantCapability {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FsRead => "fs_read",
            Self::FsWrite => "fs_write",
            Self::GitLocalWrite => "git_local_write",
        }
    }

    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "fs_read" | "read" => Some(Self::FsRead),
            "fs_write" | "write" => Some(Self::FsWrite),
            "git_local_write" => Some(Self::GitLocalWrite),
            _ => None,
        }
    }
}

/// Bounded safe local git sub-actions permitted under [`GrantCapability::GitLocalWrite`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitLocalAction {
    Add,
    Commit,
    Branch,
    Stash,
}

impl GitLocalAction {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Commit => "commit",
            Self::Branch => "branch",
            Self::Stash => "stash",
        }
    }

    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "add" => Some(Self::Add),
            "commit" => Some(Self::Commit),
            "branch" => Some(Self::Branch),
            "stash" => Some(Self::Stash),
            _ => None,
        }
    }
}

/// Parse a comma-separated list of safe local git actions (deduplicated, canonical order).
pub fn parse_git_local_actions(raw: &str) -> Result<Vec<GitLocalAction>, String> {
    let mut actions = Vec::new();
    for token in raw.split(',') {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            continue;
        }
        let action = GitLocalAction::from_str_strict(trimmed).ok_or_else(|| {
            format!(
                "unsupported git_local action `{trimmed}` (allowed: add, commit, branch, stash)"
            )
        })?;
        if !actions.contains(&action) {
            actions.push(action);
        }
    }
    if actions.is_empty() {
        return Err("at least one git_local action is required (add, commit, branch, stash)".to_string());
    }
    actions.sort();
    Ok(actions)
}

/// Canonicalized target bound to a grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GrantTarget {
    Path {
        /// Kernel-canonicalized absolute path (no symlinks, no `..`, never `/` or bare `$HOME`).
        canonical_path: String,
        /// `false` = exact file/dir only; `true` = subtree beneath `canonical_path` (Tier 1/0/2B still carved out).
        recursive: bool,
        /// Pre-creation anchor: deepest existing non-symlink canonical ancestor when target did not exist yet (`TM-07`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        anchor_ancestor: Option<String>,
        /// Relative tail beneath `anchor_ancestor` for pre-creation targets (`TM-07`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rel_tail: Option<String>,
    },
    GitLocal {
        /// Exact subset of safe local git actions permitted.
        actions: Vec<GitLocalAction>,
    },
}

impl GrantTarget {
    pub fn display_summary(&self) -> String {
        match self {
            Self::Path {
                canonical_path,
                recursive,
                ..
            } => {
                if *recursive {
                    format!("{canonical_path}/**")
                } else {
                    canonical_path.clone()
                }
            }
            Self::GitLocal { actions } => {
                let joined: Vec<&str> = actions.iter().map(|a| a.as_str()).collect();
                format!("git_local:{}", joined.join(","))
            }
        }
    }
}

/// Exact 4 duration/lifecycle variants with structural bounds (`ADR-0002`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum GrantDuration {
    /// Single atomic use; hard max idle `600s` (`10m`).
    Once { max_idle_secs: u64 },
    /// Time-bounded lease (`60..=28_800s`; Tier 2B `<= 1_800s`).
    Ttl { ttl_secs: u64 },
    /// Bound to top-level harness `session_id` + `12h` (`43_200s`) hard cap. Tier 2A only.
    Session {
        session_id: String,
        hard_cap_secs: u64,
    },
    /// Local-only standing grant with mandatory review horizon (`1..=90` days). Tier 2A only; never `GitLocalWrite`.
    Standing {
        review_horizon_days: u16,
        next_review_at: String,
        last_confirmed_at: String,
    },
}

impl GrantDuration {
    #[inline]
    pub const fn mode_str(&self) -> &'static str {
        match self {
            Self::Once { .. } => "once",
            Self::Ttl { .. } => "ttl",
            Self::Session { .. } => "session",
            Self::Standing { .. } => "standing",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantStatus {
    Active,
    Consumed,
    Expired,
    Revoked,
}

impl GrantStatus {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Consumed => "consumed",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
        }
    }

    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "active" => Some(Self::Active),
            "consumed" => Some(Self::Consumed),
            "expired" => Some(Self::Expired),
            "revoked" => Some(Self::Revoked),
            _ => None,
        }
    }
}

/// Agent-staged `PROVISIONAL` access request (`cortex_request_access`). Holds ZERO authority until
/// approved by a human operator via physical `/dev/tty`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingGrantRequest {
    pub request_id: String,
    pub workspace_ns: String,
    pub tier: GrantTier,
    pub capability: GrantCapability,
    pub target: GrantTarget,
    pub reason: String,
    pub suggested_duration: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Untrusted `PROVISIONAL` advisory hint requesting opt-in subagent read-only delegation (`ADR-0027`).
    /// Holds ZERO authority unless a human explicitly confirms `--allow-subagents` in physical `/dev/tty`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub request_subagent_read: bool,
    pub created_at: String,
    pub expires_at: String,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
}

/// Human `/dev/tty`-approved, `BLAKE3_keyed`-authenticated active grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveGrant {
    pub grant_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub workspace_ns: String,
    pub tier: GrantTier,
    pub capability: GrantCapability,
    pub target: GrantTarget,
    pub duration: GrantDuration,
    pub status: GrantStatus,
    pub reason: String,
    pub approved_by: String,
    pub created_at: String,
    pub created_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
    pub use_count: u64,
    /// Explicit human `/dev/tty` opt-in permitting `QuarantinedSubagent` read-only use of this
    /// ephemeral Tier-2A `FsRead` canonical path grant (`ADR-0027`). Defaults to `false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_subagents: bool,
    pub mac_hex: String,
}

/// Per-workspace authenticated flat-file projection (`<ws_blake3>.grants.json`, `<= 64 KiB`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantStoreSnapshot {
    pub schema_version: u32,
    pub workspace_ns: String,
    pub store_generation: u64,
    pub updated_at: String,
    pub grants: Vec<ActiveGrant>,
    #[serde(default)]
    pub revoked_tombstones: Vec<String>,
    pub store_mac_hex: String,
}

/// Atomic `--once` consumption receipt (`consumed/<grant_id>.used`) bound to `HEAD` OID for `Stop` hook parity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsumedOnceReceipt {
    pub grant_id: String,
    pub workspace_ns: String,
    pub head_oid: String,
    pub canonical_rel_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub consumed_at: String,
    pub consumed_at_unix: u64,
    pub mac_hex: String,
}

/// Authenticated write receipt persisted on Tier-2 `FsWrite` authorization so `Stop` hook honors
/// granted edits without permitting unreceipted edits or Tier-1/Tier-0 writes (`TM-25`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantWriteReceipt {
    pub grant_id: String,
    pub workspace_ns: String,
    pub head_oid: String,
    pub canonical_rel_path: String,
    pub tier: GrantTier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub issued_at: String,
    pub issued_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<u64>,
    pub mac_hex: String,
}

// ============================================================================
// Pure-Rust UTC RFC 3339 <-> Unix Epoch Helpers (Zero External Dependencies)
// ============================================================================

/// Format Unix epoch seconds as canonical UTC RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_unix_to_rfc3339_utc(unix_secs: u64) -> String {
    let total_secs = unix_secs as i64;
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400) as u32;

    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u32;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Parse UTC RFC 3339 (`YYYY-MM-DDTHH:MM:SS[.frac]Z`) into Unix epoch seconds.
pub fn parse_rfc3339_utc_to_unix(ts: &str) -> Option<u64> {
    let core = ts.trim().strip_suffix('Z')?;
    let (date_part, time_full) = core.split_once('T')?;
    let time_part = time_full.split('.').next()?;

    let mut dp = date_part.split('-');
    let year: i64 = dp.next()?.parse().ok()?;
    let month: u32 = dp.next()?.parse().ok()?;
    let day: u32 = dp.next()?.parse().ok()?;
    if dp.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let mut tp = time_part.split(':');
    let hour: u64 = tp.next()?.parse().ok()?;
    let minute: u64 = tp.next()?.parse().ok()?;
    let second: u64 = tp.next()?.parse().ok()?;
    if tp.next().is_some() || hour > 23 || minute > 59 || second > 60 {
        return None;
    }

    // Howard Hinnant `days_from_civil`
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u32;
    let m_adj = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * m_adj + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days < 0 {
        return None;
    }
    let total = (days as u64)
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + minute * 60 + second.min(59))?;
    Some(total)
}

/// Parse a bounded human duration string (`60s`, `15m`, `2h`, `1h30m`, etc.) into seconds.
pub fn parse_grant_duration_secs(raw: &str) -> Result<u64, String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Err("empty duration string".to_string());
    }
    if let Ok(plain_secs) = s.parse::<u64>() {
        return Ok(plain_secs);
    }
    let bytes = s.as_bytes();
    let mut idx = 0usize;
    let mut total: u64 = 0;
    let mut parsed_any = false;
    while idx < bytes.len() {
        let start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == start || idx >= bytes.len() {
            return Err(format!("invalid duration `{raw}` (expected e.g. 60s, 15m, 2h)"));
        }
        let val: u64 = s[start..idx]
            .parse()
            .map_err(|_| format!("duration overflow in `{raw}`"))?;
        let unit = bytes[idx] as char;
        idx += 1;
        let mult: u64 = match unit {
            's' => 1,
            'm' => 60,
            'h' => 3_600,
            'd' => 86_400,
            _ => return Err(format!("unsupported duration unit `{unit}` in `{raw}`")),
        };
        let add = val
            .checked_mul(mult)
            .ok_or_else(|| format!("duration overflow in `{raw}`"))?;
        total = total
            .checked_add(add)
            .ok_or_else(|| format!("duration overflow in `{raw}`"))?;
        parsed_any = true;
    }
    if !parsed_any {
        return Err(format!("invalid duration `{raw}`"));
    }
    Ok(total)
}
