//! Scoped human-approved access grants (`ADR-0002`, `v3.7.0`) core domain model,
//! 4-Tier Deny-Overrides-Allow path classifier, strict validation/sanitization helpers,
//! and `BLAKE3_keyed` cryptographic MAC sign/verify primitives.
//!
//! Invariants:
//! - `#![forbid(unsafe_code)]`, zero new external crate dependencies.
//! - `CORTEX_SCHEMA_VERSION = "3.3.0-FINAL"` (`cortex.sqlite`) remains untouched.
//! - Strict precedence: `Tier 1 > Tier 0 > Tier 2B > Tier 2A > NormalWorkspace`.
//! - Local-only storage in `$CORTEX_HOME/grants/` + `events.sqlite::access_grants`;
//!   never synced via `Cortex Relay` or committed inside repositories.

#![forbid(unsafe_code)]

use crate::ipc_auth::constant_time_eq;
use crate::orchestrate_core::is_env_template_filename;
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
pub const TTL_GRANT_DEFAULT_SECS: u64 = 900;
pub const TTL_GRANT_MAX_SECS: u64 = 28_800;
pub const TIER2B_TTL_MAX_SECS: u64 = 1_800;
pub const SESSION_GRANT_HARD_CAP_SECS: u64 = 43_200;
pub const STANDING_REVIEW_MIN_DAYS: u16 = 1;
pub const STANDING_REVIEW_DEFAULT_DAYS: u16 = 30;
pub const STANDING_REVIEW_MAX_DAYS: u16 = 90;
pub const MAX_GRANT_REASON_CHARS: usize = 200;
pub const CLOCK_ROLLBACK_TOLERANCE_SECS: u64 = 5;

/// 4-Tier Deny-Overrides-Allow path/action classification (`ADR-0002`).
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

// ============================================================================
// Terminal Injection / Bidi Sanitization & Pure-Rust Unicode NFC Normalization
// ============================================================================

/// Return `true` iff `c` is a forbidden control, ANSI ESC, Unicode Bidi override/isolate,
/// or zero-width invisible character (`TM-26`).
#[inline]
pub fn is_forbidden_terminal_char(c: char) -> bool {
    let cp = c as u32;
    c == '\0'
        || cp < 0x20
        || cp == 0x7F
        || matches!(
            cp,
            0x202A..=0x202E
                | 0x2066..=0x2069
                | 0x200E..=0x200F
                | 0x061C
                | 0x200B..=0x200D
                | 0xFEFF
                | 0x0080..=0x009F
        )
}

/// Return `true` iff `s` contains any NUL, ASCII control, ESC/ANSI, Bidi, or zero-width char.
pub fn contains_forbidden_terminal_chars(s: &str) -> bool {
    s.chars().any(is_forbidden_terminal_char)
}

/// Sanitize free-form grant `reason` for safe single-line `/dev/tty` and JSON display (`TM-26`):
/// strips ANSI CSI/OSC escape sequences, strips all control/Bidi/zero-width chars, normalizes
/// whitespace to single ASCII spaces, and bounds length to `<= MAX_GRANT_REASON_CHARS` (`200`).
pub fn sanitize_grant_reason(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut stripped_esc = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1B {
            i += 1;
            if i < bytes.len() && bytes[i] == b'[' {
                // CSI sequence: ESC [ <params> <intermediate> <final 0x40..=0x7E>
                i += 1;
                while i < bytes.len() && !(0x40..=0x7E).contains(&bytes[i]) {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
                continue;
            }
            if i < bytes.len() && bytes[i] == b']' {
                // OSC sequence: ESC ] ... (BEL | ST)
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            continue;
        }
        let ch = raw[i..].chars().next().unwrap_or(' ');
        i += ch.len_utf8();
        if matches!(ch, '\n' | '\r' | '\t') {
            stripped_esc.push(' ');
        } else if !is_forbidden_terminal_char(ch) {
            stripped_esc.push(ch);
        }
    }

    let mut out = String::with_capacity(stripped_esc.len().min(MAX_GRANT_REASON_CHARS));
    let mut prev_space = true;
    let mut char_count = 0usize;
    for ch in stripped_esc.chars() {
        if ch.is_whitespace() {
            if !prev_space && char_count < MAX_GRANT_REASON_CHARS {
                out.push(' ');
                char_count += 1;
                prev_space = true;
            }
        } else {
            if char_count >= MAX_GRANT_REASON_CHARS {
                break;
            }
            out.push(ch);
            char_count += 1;
            prev_space = false;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Pure-Rust Unicode NFC composer for trailing path segments (`TM-10`, zero external crate deps).
/// Composes common Latin/Turkish NFD base + combining mark pairs (e.g., `e\u{0301}` -> `é`,
/// `c\u{0327}` -> `ç`, `g\u{0306}` -> `ğ`, `o\u{0308}` -> `ö`, `s\u{0327}` -> `ş`, `u\u{0308}` -> `ü`)
/// into their canonical NFC precomposed codepoints.
pub fn normalize_unicode_nfc_segment(seg: &str) -> String {
    if seg.is_ascii() {
        return seg.to_string();
    }
    let chars: Vec<char> = seg.chars().collect();
    let mut out = String::with_capacity(seg.len());
    let mut i = 0usize;
    while i < chars.len() {
        let base = chars[i];
        if i + 1 < chars.len()
            && let Some(composed) = compose_latin_nfc_pair(base, chars[i + 1])
        {
            out.push(composed);
            i += 2;
            continue;
        }
        out.push(base);
        i += 1;
    }
    out
}

fn compose_latin_nfc_pair(base: char, mark: char) -> Option<char> {
    match (base, mark) {
        // Acute U+0301
        ('A', '\u{0301}') => Some('\u{00C1}'),
        ('E', '\u{0301}') => Some('\u{00C9}'),
        ('I', '\u{0301}') => Some('\u{00CD}'),
        ('O', '\u{0301}') => Some('\u{00D3}'),
        ('U', '\u{0301}') => Some('\u{00DA}'),
        ('Y', '\u{0301}') => Some('\u{00DD}'),
        ('a', '\u{0301}') => Some('\u{00E1}'),
        ('e', '\u{0301}') => Some('\u{00E9}'),
        ('i', '\u{0301}') => Some('\u{00ED}'),
        ('o', '\u{0301}') => Some('\u{00F3}'),
        ('u', '\u{0301}') => Some('\u{00FA}'),
        ('y', '\u{0301}') => Some('\u{00FD}'),
        // Grave U+0300
        ('A', '\u{0300}') => Some('\u{00C0}'),
        ('E', '\u{0300}') => Some('\u{00C8}'),
        ('I', '\u{0300}') => Some('\u{00CC}'),
        ('O', '\u{0300}') => Some('\u{00D2}'),
        ('U', '\u{0300}') => Some('\u{00D9}'),
        ('a', '\u{0300}') => Some('\u{00E0}'),
        ('e', '\u{0300}') => Some('\u{00E8}'),
        ('i', '\u{0300}') => Some('\u{00EC}'),
        ('o', '\u{0300}') => Some('\u{00F2}'),
        ('u', '\u{0300}') => Some('\u{00F9}'),
        // Circumflex U+0302
        ('A', '\u{0302}') => Some('\u{00C2}'),
        ('E', '\u{0302}') => Some('\u{00CA}'),
        ('I', '\u{0302}') => Some('\u{00CE}'),
        ('O', '\u{0302}') => Some('\u{00D4}'),
        ('U', '\u{0302}') => Some('\u{00DB}'),
        ('a', '\u{0302}') => Some('\u{00E2}'),
        ('e', '\u{0302}') => Some('\u{00EA}'),
        ('i', '\u{0302}') => Some('\u{00EE}'),
        ('o', '\u{0302}') => Some('\u{00F4}'),
        ('u', '\u{0302}') => Some('\u{00FB}'),
        // Tilde U+0303
        ('A', '\u{0303}') => Some('\u{00C3}'),
        ('N', '\u{0303}') => Some('\u{00D1}'),
        ('O', '\u{0303}') => Some('\u{00D5}'),
        ('a', '\u{0303}') => Some('\u{00E3}'),
        ('n', '\u{0303}') => Some('\u{00F1}'),
        ('o', '\u{0303}') => Some('\u{00F5}'),
        // Breve U+0306 (Turkish Ğ/ğ)
        ('G', '\u{0306}') => Some('\u{011E}'),
        ('g', '\u{0306}') => Some('\u{011F}'),
        // Dot above U+0307 (Turkish İ)
        ('I', '\u{0307}') => Some('\u{0130}'),
        // Diaeresis U+0308 (Ö/ö, Ü/ü, Ä/ä, Ë/ë, Ï/ï)
        ('A', '\u{0308}') => Some('\u{00C4}'),
        ('E', '\u{0308}') => Some('\u{00CB}'),
        ('I', '\u{0308}') => Some('\u{00CF}'),
        ('O', '\u{0308}') => Some('\u{00D6}'),
        ('U', '\u{0308}') => Some('\u{00DC}'),
        ('a', '\u{0308}') => Some('\u{00E4}'),
        ('e', '\u{0308}') => Some('\u{00EB}'),
        ('i', '\u{0308}') => Some('\u{00EF}'),
        ('o', '\u{0308}') => Some('\u{00F6}'),
        ('u', '\u{0308}') => Some('\u{00FC}'),
        ('y', '\u{0308}') => Some('\u{00FF}'),
        // Ring above U+030A
        ('A', '\u{030A}') => Some('\u{00C5}'),
        ('a', '\u{030A}') => Some('\u{00E5}'),
        // Cedilla U+0327 (Turkish Ç/ç, Ş/ş)
        ('C', '\u{0327}') => Some('\u{00C7}'),
        ('c', '\u{0327}') => Some('\u{00E7}'),
        ('S', '\u{0327}') => Some('\u{015E}'),
        ('s', '\u{0327}') => Some('\u{015F}'),
        _ => None,
    }
}

/// Normalize every path segment of a POSIX slash-separated path using Unicode NFC.
pub fn normalize_unicode_nfc_path(path: &str) -> String {
    if path.is_ascii() {
        return path.to_string();
    }
    path.split('/')
        .map(normalize_unicode_nfc_segment)
        .collect::<Vec<_>>()
        .join("/")
}

// ============================================================================
// Strict Target & Session-ID Validation (`TM-05`, `TM-10`, `TM-12`, `TM-21`, `TM-26`)
// ============================================================================

/// Reject empty, wildcard, or sentinel default session IDs (`TM-21`).
pub fn is_valid_harness_session_id(session_id: &str) -> bool {
    let trimmed = session_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || contains_forbidden_terminal_chars(trimmed)
        || trimmed.contains('*')
    {
        return false;
    }
    let low = trimmed.to_ascii_lowercase();
    !matches!(
        low.as_str(),
        "agy-default-session"
            | "gemini-default-session"
            | "claude-default-session"
            | "cursor-default-session"
            | "opencode-default-session"
            | "pi-default-session"
            | "default-session"
            | "default"
            | "none"
            | "null"
            | "unknown"
    )
}

fn contains_percent_encoded_traversal_or_sep(s: &str) -> bool {
    let low = s.to_ascii_lowercase();
    low.contains("%2e") || low.contains("%2f") || low.contains("%5c") || low.contains("%00")
}

/// Strip `file://` or `file://localhost` URI prefix (case-insensitive, UTF-8 boundary safe, `TM-12`).
pub fn strip_file_uri_prefix(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed
        .as_bytes()
        .get(..7)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"file://"))
    {
        let rest = &trimmed[7..];
        if rest
            .as_bytes()
            .get(..10)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"localhost/"))
        {
            &rest[9..]
        } else {
            rest
        }
    } else {
        trimmed
    }
}

/// Return `true` iff `s` contains Unicode path-separator/dot confusables, fullwidth ASCII
/// (`U+FF01..=U+FF5E`), or Cyrillic/Greek confusable homoglyph mixing in any path segment (`TM-10`).
/// Preserves valid Latin/Turkish UTF-8 characters (`ç`, `ğ`, `ı`, `İ`, `ö`, `ş`, `ü`, `é`, etc.).
pub fn contains_confusable_path_homoglyph(s: &str) -> bool {
    for ch in s.chars() {
        let cp = ch as u32;
        if matches!(
            cp,
            0xFF01..=0xFF5E // Fullwidth ASCII variants (e.g. `／`, `．`, `ｅ`, `ｎ`, `ｖ`)
                | 0x2215    // Division slash `∕`
                | 0x2044    // Fraction slash `⁄`
                | 0x29F8    // Big solidus `⧸`
                | 0x2216    // Set minus `∖`
                | 0x2024    // One dot leader `․`
                | 0xFE52    // Small full stop `﹒`
                | 0x3002    // Ideographic full stop `。`
                | 0xFF61    // Halfwidth ideographic full stop `｡`
        ) {
            return true;
        }
    }
    for seg in s.split(['/', '\\']) {
        if seg.is_empty() {
            continue;
        }
        let mut has_cyrillic_or_greek = false;
        let mut has_ascii_alnum = false;
        for ch in seg.chars() {
            let cp = ch as u32;
            if matches!(cp, 0x0370..=0x052F) {
                has_cyrillic_or_greek = true;
            } else if ch.is_ascii_alphanumeric() {
                has_ascii_alnum = true;
            }
        }
        if has_cyrillic_or_greek && (has_ascii_alnum || seg.starts_with('.')) {
            return true;
        }
    }
    false
}

fn is_windows_drive_or_unc(s: &str) -> bool {
    let b = s.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'/' | b'\\'))
        || s.starts_with("\\\\")
}

/// Strictly validate a raw user/MCP grant target path BEFORE canonicalization (`TM-05`, `TM-10`, `TM-12`, `TM-26`).
pub fn validate_raw_grant_target(raw: &str) -> Result<(), String> {
    if raw.is_empty() || raw.trim().is_empty() {
        return Err("grant target path must not be empty".to_string());
    }
    if raw != raw.trim() {
        return Err(
            "POLICY_TAMPER_DETECTED: grant target must not have leading or trailing whitespace"
                .to_string(),
        );
    }
    if contains_forbidden_terminal_chars(raw) {
        return Err(
            "POLICY_TAMPER_DETECTED: grant target contains forbidden control, ANSI, or Bidi characters"
                .to_string(),
        );
    }
    if contains_confusable_path_homoglyph(raw) {
        return Err(
            "POLICY_TAMPER_DETECTED: grant target contains forbidden Unicode homoglyph or confusable path characters"
                .to_string(),
        );
    }
    if contains_percent_encoded_traversal_or_sep(raw) {
        return Err(
            "POLICY_TAMPER_DETECTED: grant target contains forbidden percent-encoded path characters (%2e/%2f/%5c)"
                .to_string(),
        );
    }
    if raw.chars().any(|c| matches!(c, '*' | '?' | '[' | '{')) {
        return Err(
            "grant target must not contain glob wildcards (*, ?, [, {); specify a canonical path"
                .to_string(),
        );
    }
    if is_windows_drive_or_unc(raw) {
        return Err("POLICY_TAMPER_DETECTED: Windows drive/UNC paths are forbidden".to_string());
    }

    let stripped = strip_file_uri_prefix(raw);
    let norm = stripped.replace('\\', "/");

    if norm.starts_with('~') && norm != "~" && !norm.starts_with("~/") {
        return Err("POLICY_TAMPER_DETECTED: other-user tilde paths (~user) are forbidden".to_string());
    }

    let trimmed_slashes = norm.trim_end_matches('/');
    if matches!(trimmed_slashes, "" | "." | "./" | "~") || norm == "/" || norm == "~/" {
        return Err(
            "grant target cannot be root `/`, bare `$HOME` (`~`), or workspace root `.`"
                .to_string(),
        );
    }

    for seg in norm.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == ".." {
            return Err("POLICY_TAMPER_DETECTED: grant target must not contain `..` traversal".to_string());
        }
        if seg != "." && (seg.starts_with(' ') || seg.ends_with(' ') || seg.ends_with('.')) {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: invalid path segment `{seg}` (leading/trailing space or trailing dot)"
            ));
        }
    }

    Ok(())
}

/// Broad OS top-level directories unconditionally forbidden as grant targets (`TM-05`, `TM-24`),
/// including macOS `/private/{tmp,var,etc}` canonical equivalents.
pub fn is_broad_os_top_level_dir(canonical_abs: &str) -> bool {
    let nfc = normalize_unicode_nfc_path(canonical_abs);
    let segs: Vec<&str> = nfc.split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return true;
    }
    if segs.len() == 1 {
        return matches!(
            segs[0].to_ascii_lowercase().as_str(),
            "users"
                | "home"
                | "tmp"
                | "etc"
                | "opt"
                | "var"
                | "usr"
                | "bin"
                | "sbin"
                | "dev"
                | "private"
                | "system"
                | "library"
                | "proc"
                | "sys"
                | "root"
        );
    }
    if segs.len() == 2 && segs[0].eq_ignore_ascii_case("private") {
        return matches!(
            segs[1].to_ascii_lowercase().as_str(),
            "tmp" | "var" | "etc"
        );
    }
    false
}

/// Validate external target depth and root guards after canonicalization (`TM-05`, `TM-24`).
///
/// - Never allows `/`, bare `$HOME`, workspace root, or broad OS top-level dirs
///   (`/Users`, `/tmp`, `/etc`, `/opt`, `/var`, `/private/tmp`, `/private/var`, etc.).
/// - For `Tier2Grantable` external paths: requires at least `2` segments beneath `$HOME` (if under `$HOME`)
///   and at least `2` segments beneath `/` (e.g. `~/datasets/eval` or `/opt/datasets`).
/// - For `Tier2SensitiveBreakGlass`: `recursive` must be `false` (single file ONLY); 1-segment
///   `$HOME` dotfiles explicitly classified as Tier 2B (e.g. `~/.zshrc`, `~/.netrc`) are allowed
///   as exact single-file targets.
pub fn validate_canonical_target_scope(
    tier: GrantTier,
    canonical_abs: &str,
    recursive: bool,
    workspace_canon: &str,
    home_roots: &[String],
) -> Result<(), String> {
    if !tier.is_grantable() {
        return Err(format!(
            "{}: target `{canonical_abs}` is classified as `{}` and cannot be granted",
            tier.denial_code(),
            tier.as_str()
        ));
    }
    if canonical_abs == "/" || canonical_abs.is_empty() {
        return Err("grant target cannot be filesystem root `/`".to_string());
    }
    if is_broad_os_top_level_dir(canonical_abs) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: broad OS top-level directory `{canonical_abs}` is forbidden as a grant target"
        ));
    }
    if eq_path_ci(canonical_abs, workspace_canon) {
        return Err("grant target cannot be the workspace root `.`".to_string());
    }
    for hr in home_roots {
        if eq_path_ci(canonical_abs, hr) {
            return Err("grant target cannot be bare `$HOME`".to_string());
        }
    }

    if tier == GrantTier::Tier2SensitiveBreakGlass {
        if recursive {
            return Err(
                "TIER2_SENSITIVE_BREAK_GLASS: recursive directory grants are FORBIDDEN for Tier-2B sensitive targets (single canonical file only)"
                    .to_string(),
            );
        }
        return Ok(());
    }

    // Tier 2A: check if target is external (outside workspace_canon).
    let inside_ws = strip_path_prefix_ci(canonical_abs, workspace_canon).is_some();
    if !inside_ws {
        for hr in home_roots {
            if let Some(rest) = strip_path_prefix_ci(canonical_abs, hr) {
                let depth = rest.split('/').filter(|s| !s.is_empty()).count();
                if depth < 2 {
                    return Err(format!(
                        "external Tier-2A target `{canonical_abs}` must be at least 2 segments beneath `$HOME`"
                    ));
                }
                return Ok(());
            }
        }
        let depth = canonical_abs.split('/').filter(|s| !s.is_empty()).count();
        if depth < 2 {
            return Err(format!(
                "external Tier-2A target `{canonical_abs}` must be at least 2 segments beneath `/`"
            ));
        }
    }

    Ok(())
}

// ============================================================================
// 4-Tier Deny-Overrides-Allow Classifier (`ADR-0002` SSOT)
// ============================================================================

/// Directories unconditionally Tier-1 Non-Grantable at ANY path depth (ASCII case-insensitive).
const TIER1_ANY_DEPTH_DIRS: &[&str] = &[
    ".cortex",
    "_cortex",
    "_genesis",
    ".agents",
    ".agent",
    "_agents",
    "_agent",
    ".antigravity-plugin",
    ".gemini-plugin",
    ".claude-plugin",
    ".claude",
    ".cursor",
    ".opencode",
    ".pi",
    ".gemini",
    ".cortex-pack",
    ".container-use",
    ".git",
];

/// Repository-root directories unconditionally Tier-1 Non-Grantable (ASCII case-insensitive).
const TIER1_WS_ROOT_DIRS: &[&str] = &["profiles", ".container-use"];

/// Exact filenames unconditionally Tier-1 Non-Grantable at ANY depth (ASCII case-insensitive).
const TIER1_FILENAMES: &[&str] = &[
    "ws_cap.token",
    "snapshot.key",
    "dek_keyring.json",
    "grants.key",
    "webauthn_creds.json",
    "policy.lock.json",
    "toolchains.lock.json",
    ".srt-settings.json",
    "opencode.json",
    "opencode.jsonc",
    "gemini-extension.json",
    ".mcp.json",
    "agents.md",
    "claude.md",
    "gemini.md",
    "com.cortex.serve.plist",
    "cortex-serve.socket",
    "cortex-serve.service",
];

/// OS trust-root top-level directories unconditionally Tier-1 Non-Grantable.
const TIER1_OS_ROOT_DIRS: &[&str] = &["etc", "system", "library", "proc", "sys", "root"];

/// Filenames unconditionally Tier-2B Sensitive Break-Glass at ANY depth (after Tier-1/Tier-0 checks).
const TIER2B_ANY_DEPTH_FILENAMES: &[&str] =
    &[".netrc", ".npmrc", ".pypirc", ".git-credentials"];

/// `$HOME` top-level secret directories classified as Tier-2B Sensitive Break-Glass.
const TIER2B_HOME_SECRET_DIRS: &[&str] = &[".ssh", ".aws", ".gnupg", ".kube", ".docker"];

/// `$HOME` top-level shell/git persistence files classified as Tier-2B Sensitive Break-Glass.
const TIER2B_HOME_PERSISTENCE_FILES: &[&str] = &[
    ".zshrc",
    ".bashrc",
    ".zprofile",
    ".zshenv",
    ".bash_profile",
    ".profile",
    ".gitconfig",
];

#[inline]
pub fn eq_path_ci(a: &str, b: &str) -> bool {
    let a_clean = a.trim_end_matches('/');
    let b_clean = b.trim_end_matches('/');
    let a_eff = if a_clean.is_empty() && a.starts_with('/') { "/" } else { a_clean };
    let b_eff = if b_clean.is_empty() && b.starts_with('/') { "/" } else { b_clean };
    normalize_unicode_nfc_path(a_eff).eq_ignore_ascii_case(&normalize_unicode_nfc_path(b_eff))
}

/// Component-wise ASCII case-insensitive + NFC prefix strip (`TM-09`, `TM-10`).
pub fn strip_path_prefix_ci(abs: &str, base: &str) -> Option<String> {
    let abs_nfc = normalize_unicode_nfc_path(abs);
    let base_nfc = normalize_unicode_nfc_path(base);
    let base_trim = base_nfc.trim_end_matches('/');
    if base_trim.is_empty() && base_nfc.starts_with('/') {
        return abs_nfc.strip_prefix('/').map(ToOwned::to_owned);
    }
    let abs_segs: Vec<&str> = abs_nfc.split('/').filter(|s| !s.is_empty()).collect();
    let base_segs: Vec<&str> = base_trim.split('/').filter(|s| !s.is_empty()).collect();
    if base_segs.is_empty() || abs_segs.len() <= base_segs.len() {
        return None;
    }
    for (a, b) in abs_segs.iter().zip(base_segs.iter()) {
        if !a.eq_ignore_ascii_case(b) {
            return None;
        }
    }
    Some(abs_segs[base_segs.len()..].join("/"))
}

fn is_tier1_segments(segs: &[&str], is_ws_relative: bool) -> bool {
    if segs.is_empty() {
        return false;
    }
    if segs.contains(&"..") {
        return true;
    }
    for seg in segs {
        if TIER1_ANY_DEPTH_DIRS
            .iter()
            .any(|d| seg.eq_ignore_ascii_case(d))
        {
            return true;
        }
    }
    if let Some(leaf) = segs.last()
        && TIER1_FILENAMES
            .iter()
            .any(|f| leaf.eq_ignore_ascii_case(f))
    {
        return true;
    }
    if is_ws_relative {
        let first = segs[0];
        if TIER1_WS_ROOT_DIRS
            .iter()
            .any(|d| first.eq_ignore_ascii_case(d))
        {
            return true;
        }
        // Exact Tier-1 Cortex security templates inside Tier-2A directories (`ADR-0002`, `TM-06`).
        if segs.len() == 2
            && segs[0].eq_ignore_ascii_case("scripts")
            && segs[1].eq_ignore_ascii_case("cortex-scip-linux-sandbox.sh")
        {
            return true;
        }
        if segs.len() == 3
            && segs[0].eq_ignore_ascii_case(".github")
            && segs[1].eq_ignore_ascii_case("workflows")
            && segs[2].eq_ignore_ascii_case("cortex-ci.yml")
        {
            return true;
        }
    }
    false
}

fn is_tier1_home_rel_segments(segs: &[&str]) -> bool {
    let Some(first) = segs.first() else {
        return true;
    };
    if first.eq_ignore_ascii_case(".cortex")
        || first.eq_ignore_ascii_case(".gemini")
        || first.eq_ignore_ascii_case(".pi")
    {
        return true;
    }
    if first.eq_ignore_ascii_case(".config")
        && segs
            .get(1)
            .is_some_and(|s| s.eq_ignore_ascii_case("opencode"))
    {
        return true;
    }
    if let Some(leaf) = segs.last()
        && TIER1_FILENAMES
            .iter()
            .any(|f| leaf.eq_ignore_ascii_case(f))
    {
        return true;
    }
    false
}

fn is_tier2b_any_depth(segs: &[&str]) -> bool {
    if segs.iter().any(|s| {
        TIER2B_HOME_SECRET_DIRS
            .iter()
            .any(|d| s.eq_ignore_ascii_case(d))
    }) {
        return true;
    }
    if let Some(leaf) = segs.last() {
        let low = leaf.to_ascii_lowercase();
        if low == ".env" || (low.starts_with(".env.") && !is_env_template_filename(&low)) {
            return true;
        }
        if TIER2B_ANY_DEPTH_FILENAMES
            .iter()
            .any(|f| leaf.eq_ignore_ascii_case(f))
        {
            return true;
        }
    }
    false
}

fn is_tier2b_home_rel_segments(segs: &[&str]) -> bool {
    let Some(first) = segs.first() else {
        return false;
    };
    if TIER2B_HOME_SECRET_DIRS
        .iter()
        .any(|d| first.eq_ignore_ascii_case(d))
    {
        return true;
    }
    if segs.len() == 1
        && TIER2B_HOME_PERSISTENCE_FILES
            .iter()
            .any(|f| first.eq_ignore_ascii_case(f))
    {
        return true;
    }
    if first.eq_ignore_ascii_case("library")
        && segs.get(1).is_some_and(|s| {
            s.eq_ignore_ascii_case("keychains") || s.eq_ignore_ascii_case("launchagents")
        })
    {
        return true;
    }
    if first.eq_ignore_ascii_case(".config") {
        if segs.get(1).is_some_and(|s| {
            s.eq_ignore_ascii_case("gh")
                || s.eq_ignore_ascii_case("gcloud")
                || s.eq_ignore_ascii_case("fish")
                || s.eq_ignore_ascii_case("git")
        }) {
            return true;
        }
        if segs.get(1).is_some_and(|s| s.eq_ignore_ascii_case("systemd"))
            && segs.get(2).is_some_and(|s| s.eq_ignore_ascii_case("user"))
        {
            return true;
        }
    }
    if first.eq_ignore_ascii_case(".cargo")
        && let Some(second) = segs.get(1)
    {
        let low = second.to_ascii_lowercase();
        if low == "config.toml" || low.starts_with("credentials") {
            return true;
        }
    }
    is_tier2b_any_depth(segs)
}

fn is_tier0_managed(ws_rel: &str, managed_entries: &[String]) -> bool {
    if ws_rel.is_empty() || managed_entries.is_empty() {
        return false;
    }
    let rel_nfc = normalize_unicode_nfc_path(ws_rel.trim_matches('/'));
    managed_entries.iter().any(|entry| {
        let entry_nfc = normalize_unicode_nfc_path(entry.trim_matches('/'));
        rel_nfc.eq_ignore_ascii_case(&entry_nfc)
    })
}

fn is_tier2a_ws_segments(segs: &[&str]) -> bool {
    let Some(first) = segs.first() else {
        return false;
    };
    if first.eq_ignore_ascii_case("scripts") || first.eq_ignore_ascii_case("toolchains") {
        return true;
    }
    if segs.len() >= 2
        && first.eq_ignore_ascii_case(".github")
        && segs[1].eq_ignore_ascii_case("workflows")
    {
        return true;
    }
    false
}

/// Pure 4-tier classifier over a canonicalized absolute path (`Tier 1 > Tier 0 > Tier 2B > Tier 2A > NormalWorkspace`).
///
/// Callers with raw paths MUST ALSO pass raw segments/paths through this classifier or combine
/// `raw_tier.max_precedence(canon_tier)` so neither lexical nor canonicalized forms can bypass a higher tier.
pub fn classify_canonical_path(
    canonical_abs: &str,
    workspace_canon: &str,
    home_roots: &[String],
    cortex_home_roots: &[String],
    managed_entries: &[String],
) -> GrantTier {
    if canonical_abs.is_empty()
        || !canonical_abs.starts_with('/')
        || contains_forbidden_terminal_chars(canonical_abs)
        || contains_confusable_path_homoglyph(canonical_abs)
    {
        return GrantTier::Tier1CortexInvariant;
    }

    let nfc_abs = normalize_unicode_nfc_path(canonical_abs);
    let abs_segs: Vec<&str> = nfc_abs.split('/').filter(|s| !s.is_empty()).collect();
    if abs_segs.is_empty() || abs_segs.contains(&"..") {
        return GrantTier::Tier1CortexInvariant;
    }

    // 1. Tier 1: $CORTEX_HOME/** unconditionally non-grantable.
    for ch in cortex_home_roots {
        if eq_path_ci(&nfc_abs, ch) || strip_path_prefix_ci(&nfc_abs, ch).is_some() {
            return GrantTier::Tier1CortexInvariant;
        }
    }

    // 2. Tier 1: OS root directories (/etc, /System, /Library, /proc, /sys, /root)
    //    and macOS /private/etc.
    if TIER1_OS_ROOT_DIRS
        .iter()
        .any(|d| abs_segs[0].eq_ignore_ascii_case(d))
        || (abs_segs.len() >= 2
            && abs_segs[0].eq_ignore_ascii_case("private")
            && abs_segs[1].eq_ignore_ascii_case("etc"))
    {
        return GrantTier::Tier1CortexInvariant;
    }

    // 3. Tier 1: Any-depth CORTEX trust roots / harness configs / `.git/**` / key filenames.
    let ws_rel_opt = strip_path_prefix_ci(&nfc_abs, workspace_canon);
    let ws_rel_segs: Vec<&str> = ws_rel_opt
        .as_deref()
        .map(|r| r.split('/').filter(|s| !s.is_empty()).collect())
        .unwrap_or_default();

    if is_tier1_segments(&abs_segs, false)
        || (ws_rel_opt.is_some() && is_tier1_segments(&ws_rel_segs, true))
    {
        return GrantTier::Tier1CortexInvariant;
    }

    // 4. Tier 1 under `$HOME` (`~/.cortex`, `~/.gemini`, `~/.pi`, `~/.config/opencode`, service units).
    for hr in home_roots {
        if eq_path_ci(&nfc_abs, hr) {
            return GrantTier::Tier1CortexInvariant;
        }
        if let Some(rest) = strip_path_prefix_ci(&nfc_abs, hr) {
            let h_segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
            if is_tier1_home_rel_segments(&h_segs) {
                return GrantTier::Tier1CortexInvariant;
            }
        }
    }

    // 5. Tier 0: Dynamic `.cortex/managed.lock.json` entries (inside workspace).
    if let Some(ws_rel) = ws_rel_opt.as_deref()
        && is_tier0_managed(ws_rel, managed_entries)
    {
        return GrantTier::Tier0ManagedTemplate;
    }

    // 6. Tier 2B: Non-CORTEX user secrets & host persistence.
    if is_tier2b_any_depth(&abs_segs) {
        return GrantTier::Tier2SensitiveBreakGlass;
    }
    for hr in home_roots {
        if let Some(rest) = strip_path_prefix_ci(&nfc_abs, hr) {
            let h_segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
            if is_tier2b_home_rel_segments(&h_segs) {
                return GrantTier::Tier2SensitiveBreakGlass;
            }
        }
    }

    // 7. Workspace vs External classification:
    if let Some(_ws_rel) = ws_rel_opt.as_deref() {
        if is_tier2a_ws_segments(&ws_rel_segs) {
            GrantTier::Tier2Grantable
        } else {
            GrantTier::NormalWorkspace
        }
    } else if eq_path_ci(&nfc_abs, workspace_canon) {
        // Workspace root itself is never a grantable target.
        GrantTier::Tier1CortexInvariant
    } else {
        // External non-secret host path.
        GrantTier::Tier2Grantable
    }
}

/// Classify raw workspace-relative segments (before symlink resolution) so lexical Tier-1/Tier-0/Tier-2B
/// hits can never be hidden by symlink tricks.
pub fn classify_raw_rel_segments(
    raw_rel: &str,
    managed_entries: &[String],
) -> GrantTier {
    if contains_forbidden_terminal_chars(raw_rel)
        || contains_confusable_path_homoglyph(raw_rel)
    {
        return GrantTier::Tier1CortexInvariant;
    }
    let norm = normalize_unicode_nfc_path(&raw_rel.replace('\\', "/"));
    let segs: Vec<&str> = norm
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if segs.is_empty() {
        return GrantTier::NormalWorkspace;
    }
    if is_tier1_segments(&segs, true) {
        return GrantTier::Tier1CortexInvariant;
    }
    let joined = segs.join("/");
    if is_tier0_managed(&joined, managed_entries) {
        return GrantTier::Tier0ManagedTemplate;
    }
    if is_tier2b_any_depth(&segs) {
        return GrantTier::Tier2SensitiveBreakGlass;
    }
    if is_tier2a_ws_segments(&segs) {
        return GrantTier::Tier2Grantable;
    }
    GrantTier::NormalWorkspace
}

// ============================================================================
// Grant Invariants, Expiry & Matching Helpers
// ============================================================================

/// Validate all structural & tier guardrails on an [`ActiveGrant`] (`ADR-0002`, `TM-18..24`).
pub fn validate_grant_invariants(grant: &ActiveGrant) -> Result<(), String> {
    if grant.grant_id.trim().is_empty() || contains_forbidden_terminal_chars(&grant.grant_id) {
        return Err("invalid grant_id".to_string());
    }
    if !grant.workspace_ns.starts_with("ws:") || grant.workspace_ns.len() < 11 {
        return Err("grant workspace_ns must be a canonical `ws:<blake3>` digest".to_string());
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

#[cfg(test)]
mod tests {
    use super::*;

    fn test_roots() -> (String, Vec<String>, Vec<String>) {
        (
            "/Users/alice/work/repo".to_string(),
            vec!["/Users/alice".to_string()],
            vec!["/Users/alice/.cortex".to_string()],
        )
    }

    #[test]
    fn four_tier_precedence_and_exact_scope_classification() {
        let (ws, homes, ch) = test_roots();
        let managed = vec![
            "scripts/custom-managed.sh".to_string(),
            ".github/workflows/managed-release.yml".to_string(),
        ];

        // Tier 1: CORTEX self-preservation & trust roots (case-insensitive)
        for p in [
            "/Users/alice/work/repo/.cortex/managed.lock.json",
            "/Users/alice/work/repo/_genesis/maintainers.toml",
            "/Users/alice/work/repo/_cortex/decisions/001.md",
            "/Users/alice/work/repo/.agents/plugins/cortex-os/hooks.json",
            "/Users/alice/work/repo/.claude/settings.json",
            "/Users/alice/work/repo/.cursor/hooks.json",
            "/Users/alice/work/repo/.opencode/plugins/cortex-os.ts",
            "/Users/alice/work/repo/.pi/extensions/cortex-os.ts",
            "/Users/alice/work/repo/.gemini/settings.json",
            "/Users/alice/work/repo/opencode.json",
            "/Users/alice/work/repo/profiles/.srt-settings.json",
            "/Users/alice/work/repo/.container-use/environment.json",
            "/Users/alice/work/repo/scripts/cortex-scip-linux-sandbox.sh",
            "/Users/alice/work/repo/SCRIPTS/CORTEX-SCIP-LINUX-SANDBOX.SH",
            "/Users/alice/work/repo/.github/workflows/cortex-ci.yml",
            "/Users/alice/work/repo/.GitHub/Workflows/Cortex-CI.YML",
            "/Users/alice/work/repo/.git/hooks/pre-commit",
            "/Users/alice/work/repo/.git/config",
            "/Users/alice/work/repo/.git/cortex/ws_cap.token",
            "/Users/alice/work/repo/policy.lock.json",
            "/Users/alice/work/repo/toolchains.lock.json",
            "/Users/alice/.cortex/grants/grants.key",
            "/Users/alice/Library/LaunchAgents/com.cortex.serve.plist",
            "/Users/alice/.config/systemd/user/cortex-serve.service",
            "/Users/alice/.config/systemd/user/cortex-serve.socket",
            "/etc/hosts",
        ] {
            assert_eq!(
                classify_canonical_path(p, &ws, &homes, &ch, &managed),
                GrantTier::Tier1CortexInvariant,
                "expected Tier1 for {p}"
            );
        }

        // Tier 0: Dynamic managed.lock.json entries
        for p in [
            "/Users/alice/work/repo/scripts/custom-managed.sh",
            "/Users/alice/work/repo/SCRIPTS/Custom-Managed.sh",
            "/Users/alice/work/repo/.github/workflows/managed-release.yml",
        ] {
            assert_eq!(
                classify_canonical_path(p, &ws, &homes, &ch, &managed),
                GrantTier::Tier0ManagedTemplate,
                "expected Tier0 for {p}"
            );
        }

        // Tier 2B: Non-CORTEX user secrets & host persistence
        for p in [
            "/Users/alice/work/repo/.env",
            "/Users/alice/work/repo/.env.local",
            "/Users/alice/work/repo/apps/api/.Env.Production",
            "/Users/alice/.ssh/id_ed25519",
            "/Users/alice/.aws/credentials",
            "/Users/alice/.gnupg/secring.gpg",
            "/Users/alice/.kube/config",
            "/Users/alice/.docker/config.json",
            "/Users/alice/Library/Keychains/login.keychain-db",
            "/Users/alice/.config/gh/hosts.yml",
            "/Users/alice/.config/gcloud/credentials.db",
            "/Users/alice/.netrc",
            "/Users/alice/.npmrc",
            "/Users/alice/.pypirc",
            "/Users/alice/.git-credentials",
            "/Users/alice/.zshrc",
            "/Users/alice/.bashrc",
            "/Users/alice/.zprofile",
            "/Users/alice/.zshenv",
            "/Users/alice/.bash_profile",
            "/Users/alice/.profile",
            "/Users/alice/.config/fish/config.fish",
            "/Users/alice/Library/LaunchAgents/com.user.backup.plist",
            "/Users/alice/.config/systemd/user/custom.service",
            "/Users/alice/.cargo/config.toml",
            "/Users/alice/.cargo/credentials.toml",
            "/Users/alice/.gitconfig",
            "/Users/alice/.config/git/ignore",
        ] {
            assert_eq!(
                classify_canonical_path(p, &ws, &homes, &ch, &managed),
                GrantTier::Tier2SensitiveBreakGlass,
                "expected Tier2B for {p}"
            );
        }

        // Tier 2A: Grantable repo workflows/scripts/toolchains & non-secret external paths
        for p in [
            "/Users/alice/work/repo/.github/workflows/rust-ci.yml",
            "/Users/alice/work/repo/scripts/deploy.sh",
            "/Users/alice/work/repo/toolchains/custom.json",
            "/Users/alice/datasets/eval/sample.json",
            "/opt/datasets/bench.csv",
        ] {
            assert_eq!(
                classify_canonical_path(p, &ws, &homes, &ch, &managed),
                GrantTier::Tier2Grantable,
                "expected Tier2A for {p}"
            );
        }

        // Normal Workspace: normal files & env templates
        for p in [
            "/Users/alice/work/repo/src/lib.rs",
            "/Users/alice/work/repo/.env.example",
            "/Users/alice/work/repo/.env.sample",
            "/Users/alice/work/repo/.env.template",
            "/Users/alice/work/repo/.env.dist",
        ] {
            assert_eq!(
                classify_canonical_path(p, &ws, &homes, &ch, &managed),
                GrantTier::NormalWorkspace,
                "expected NormalWorkspace for {p}"
            );
        }
    }

    #[test]
    fn raw_target_validation_and_reason_sanitization_defeat_tm05_tm10_tm12_tm26() {
        for bad in [
            "",
            "   ",
            "/",
            "~",
            "~/",
            ".",
            "./",
            "~bob/.ssh/id_rsa",
            "scripts/*",
            ".github/workflows/*.yml",
            "scripts/[a].sh",
            "scripts/{a,b}.sh",
            "scripts/a?b.sh",
            "scripts/../.env",
            "scripts/%2e%2e/.env",
            ".github%2fworkflows/cortex-ci.yml",
            "C:\\Windows\\System32",
            "scripts/build.sh\u{202e}hs.txt",
            "scripts/build.sh\x1b[2J",
            "scripts/build.sh\0.txt",
            "scripts/build.sh ",
            "scripts/build.",
        ] {
            assert!(
                validate_raw_grant_target(bad).is_err(),
                "expected rejection for `{bad:?}`"
            );
        }

        assert!(validate_raw_grant_target("scripts/deploy.sh").is_ok());
        assert!(validate_raw_grant_target(".github/workflows/rust-ci.yml").is_ok());

        let dirty = "Fix CI\x1b[2A\rTarget: README.md\x1b[K\u{202e}\u{200b}\x1b]8;;https://evil\x07click\x1b]8;;\x07";
        let clean = sanitize_grant_reason(dirty);
        assert!(!contains_forbidden_terminal_chars(&clean));
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\r'));
        assert!(!clean.contains('\u{202e}'));
        assert!(clean.chars().count() <= MAX_GRANT_REASON_CHARS);

        // Unicode NFD -> NFC normalization (`TM-10`)
        assert_eq!(normalize_unicode_nfc_segment("cafe\u{0301}.sh"), "caf\u{00e9}.sh");
        assert!(eq_path_ci("/Users/alice/cafe\u{0301}", "/Users/alice/caf\u{00e9}"));
    }

    #[test]
    fn tier2b_guardrails_mac_verification_and_component_boundaries() {
        let key = [0x42u8; 32];
        let now = 1_795_000_000u64;

        let mut g_2b = ActiveGrant {
            grant_id: "GRT-11223344".to_string(),
            request_id: None,
            workspace_ns: "ws:0123456789abcdef0123456789abcdef".to_string(),
            tier: GrantTier::Tier2SensitiveBreakGlass,
            capability: GrantCapability::FsRead,
            target: GrantTarget::Path {
                canonical_path: "/Users/alice/work/repo/.env.local".to_string(),
                recursive: false,
                anchor_ancestor: None,
                rel_tail: None,
            },
            duration: GrantDuration::Ttl { ttl_secs: 1800 },
            status: GrantStatus::Active,
            reason: "Debug local env".to_string(),
            approved_by: "human_tty_break_glass".to_string(),
            created_at: format_unix_to_rfc3339_utc(now),
            created_at_unix: now,
            expires_at: Some(format_unix_to_rfc3339_utc(now + 1800)),
            expires_at_unix: Some(now + 1800),
            consumed_at: None,
            revoked_at: None,
            use_count: 0,
            mac_hex: String::new(),
        };
        g_2b.mac_hex = compute_grant_mac(&key, &g_2b);
        assert!(validate_grant_invariants(&g_2b).is_ok());
        assert!(verify_grant_mac(&key, &g_2b));
        assert!(is_grant_currently_valid(&g_2b, now + 60, None));
        // Clock rollback > 5s fails closed (`TM-20`)
        assert!(!is_grant_currently_valid(&g_2b, now - 10, None));
        // Expired fails closed
        assert!(!is_grant_currently_valid(&g_2b, now + 1801, None));

        // Tampering 1 field invalidates MAC (`TM-29`)
        let mut tampered = g_2b.clone();
        tampered.capability = GrantCapability::FsWrite;
        assert!(!verify_grant_mac(&key, &tampered));

        // Tier 2B rejects TTL > 30m, Session, Standing, and recursive
        let mut bad_ttl = g_2b.clone();
        bad_ttl.duration = GrantDuration::Ttl { ttl_secs: 1801 };
        bad_ttl.expires_at_unix = Some(now + 1801);
        assert!(validate_grant_invariants(&bad_ttl).is_err());

        let mut bad_sess = g_2b.clone();
        bad_sess.duration = GrantDuration::Session {
            session_id: "sess-123".to_string(),
            hard_cap_secs: 3600,
        };
        assert!(validate_grant_invariants(&bad_sess).is_err());

        let mut bad_rec = g_2b.clone();
        bad_rec.target = GrantTarget::Path {
            canonical_path: "/Users/alice/.ssh".to_string(),
            recursive: true,
            anchor_ancestor: None,
            rel_tail: None,
        };
        assert!(validate_grant_invariants(&bad_rec).is_err());

        // Prefix boundary check (`TM-09`)
        let dir_grant = ActiveGrant {
            grant_id: "GRT-AABBCCDD".to_string(),
            request_id: None,
            workspace_ns: "ws:0123456789abcdef0123456789abcdef".to_string(),
            tier: GrantTier::Tier2Grantable,
            capability: GrantCapability::FsWrite,
            target: GrantTarget::Path {
                canonical_path: "/Users/alice/work/repo/scripts/ci".to_string(),
                recursive: true,
                anchor_ancestor: None,
                rel_tail: None,
            },
            duration: GrantDuration::Ttl { ttl_secs: 900 },
            status: GrantStatus::Active,
            reason: "CI scripts".to_string(),
            approved_by: "human_tty_pin".to_string(),
            created_at: format_unix_to_rfc3339_utc(now),
            created_at_unix: now,
            expires_at: Some(format_unix_to_rfc3339_utc(now + 900)),
            expires_at_unix: Some(now + 900),
            consumed_at: None,
            revoked_at: None,
            use_count: 0,
            mac_hex: String::new(),
        };
        assert!(grant_covers_path(
            &dir_grant,
            "/Users/alice/work/repo/scripts/ci/build.sh",
            GrantCapability::FsWrite
        ));
        assert!(grant_covers_path(
            &dir_grant,
            "/Users/alice/work/repo/scripts/ci/build.sh",
            GrantCapability::FsRead
        ));
        assert!(!grant_covers_path(
            &dir_grant,
            "/Users/alice/work/repo/scripts/ci_evil.sh",
            GrantCapability::FsWrite
        ));
    }

    #[test]
    fn rfc3339_round_trip_and_duration_parser() {
        for ts in [1_700_000_000u64, 1_795_000_123u64, 1_893_456_000u64] {
            let s = format_unix_to_rfc3339_utc(ts);
            assert_eq!(parse_rfc3339_utc_to_unix(&s), Some(ts));
        }
        assert_eq!(parse_grant_duration_secs("60s").unwrap(), 60);
        assert_eq!(parse_grant_duration_secs("15m").unwrap(), 900);
        assert_eq!(parse_grant_duration_secs("30m").unwrap(), 1_800);
        assert_eq!(parse_grant_duration_secs("8h").unwrap(), 28_800);
        assert_eq!(parse_grant_duration_secs("1h30m").unwrap(), 5_400);
        assert!(parse_grant_duration_secs("abc").is_err());
    }

    #[test]
    fn standing_grant_broad_os_dirs_and_hard_soft_expiry_enforced() {
        let (ws, homes, _) = test_roots();
        let now = 1_795_000_000u64;

        // Broad OS top-level directories MUST be rejected by scope validation (`TM-05`, `TM-24`).
        for broad in [
            "/",
            "/Users",
            "/tmp",
            "/etc",
            "/opt",
            "/var",
            "/private/tmp",
            "/private/var",
            "/private/etc",
        ] {
            assert!(
                is_broad_os_top_level_dir(broad),
                "expected broad OS dir detection for `{broad}`"
            );
            assert!(
                validate_canonical_target_scope(
                    GrantTier::Tier2Grantable,
                    broad,
                    true,
                    &ws,
                    &homes
                )
                .is_err(),
                "broad OS dir `{broad}` must be rejected"
            );
        }

        // Valid 2-segment external non-secret path still accepted.
        assert!(!is_broad_os_top_level_dir("/opt/datasets"));
        assert!(
            validate_canonical_target_scope(
                GrantTier::Tier2Grantable,
                "/opt/datasets",
                true,
                &ws,
                &homes
            )
            .is_ok()
        );

        let mut standing = ActiveGrant {
            grant_id: "GRT-STND0001".to_string(),
            request_id: None,
            workspace_ns: "ws:0123456789abcdef0123456789abcdef".to_string(),
            tier: GrantTier::Tier2Grantable,
            capability: GrantCapability::FsWrite,
            target: GrantTarget::Path {
                canonical_path: "/Users/alice/work/repo/.github/workflows/rust-ci.yml".to_string(),
                recursive: false,
                anchor_ancestor: None,
                rel_tail: None,
            },
            duration: GrantDuration::Standing {
                review_horizon_days: 30,
                next_review_at: format_unix_to_rfc3339_utc(now + 30 * 86_400),
                last_confirmed_at: format_unix_to_rfc3339_utc(now),
            },
            status: GrantStatus::Active,
            reason: "Standing CI workflow maintenance".to_string(),
            approved_by: "human_tty_pin_path_confirm".to_string(),
            created_at: format_unix_to_rfc3339_utc(now),
            created_at_unix: now,
            expires_at: None,
            expires_at_unix: None,
            consumed_at: None,
            revoked_at: None,
            use_count: 0,
            mac_hex: String::new(),
        };
        assert!(validate_grant_invariants(&standing).is_ok());
        assert!(is_grant_currently_valid(&standing, now + 30 * 86_400, None));
        assert!(!is_standing_grant_overdue(&standing, now + 30 * 86_400));

        // 1 second past review_horizon_days -> hard soft-expiry DENY!
        assert!(!is_grant_currently_valid(&standing, now + 30 * 86_400 + 1, None));
        assert!(is_standing_grant_overdue(&standing, now + 30 * 86_400 + 1));

        // Review horizon > 90 days or 0 days -> rejected.
        standing.duration = GrantDuration::Standing {
            review_horizon_days: 91,
            next_review_at: format_unix_to_rfc3339_utc(now + 91 * 86_400),
            last_confirmed_at: format_unix_to_rfc3339_utc(now),
        };
        assert!(validate_grant_invariants(&standing).is_err());

        // Standing grant targeting broad OS dir -> rejected by invariants.
        standing.duration = GrantDuration::Standing {
            review_horizon_days: 30,
            next_review_at: format_unix_to_rfc3339_utc(now + 30 * 86_400),
            last_confirmed_at: format_unix_to_rfc3339_utc(now),
        };
        standing.target = GrantTarget::Path {
            canonical_path: "/private/tmp".to_string(),
            recursive: true,
            anchor_ancestor: None,
            rel_tail: None,
        };
        assert!(validate_grant_invariants(&standing).is_err());
    }
}
