//! Scoped human-approved access grants (`ADR-0002`, `v3.7.0`) core domain model,
//! 4-Tier Deny-Overrides-Allow path classifier, strict validation/sanitization helpers,
//! and `BLAKE3_keyed` cryptographic MAC sign/verify primitives.

#![forbid(unsafe_code)]

pub mod mac;
pub mod tiers;
pub mod tiers_host;
pub mod types;

#[cfg(test)]
mod tests;

pub use crate::util::strip_file_uri_prefix;
pub use mac::{
    compute_consumed_once_receipt_mac, compute_grant_mac, compute_snapshot_mac,
    compute_write_receipt_mac, grant_covers_git_action, grant_covers_path,
    is_grant_currently_valid, is_grant_eligible_for_subagent_read, is_standing_grant_overdue,
    standing_grant_review_deadline_unix, validate_grant_invariants,
    verify_consumed_once_receipt_mac, verify_grant_mac, verify_snapshot_mac,
    verify_write_receipt_mac,
};
pub use tiers::{
    TIER1B_SECRET_FILENAMES, classify_canonical_path, classify_canonical_path_for_op,
    classify_canonical_path_with_policy, classify_raw_rel_segments,
    classify_raw_rel_segments_for_op, classify_raw_rel_segments_with_policy,
    classify_ws_rel_segments, classify_ws_rel_segments_for_op,
    classify_ws_rel_segments_with_policy, eq_path_ci, is_protected_ancestor_ws_segments,
    is_protected_ancestor_ws_segments_with_policy, strip_path_prefix_ci,
};
pub use types::{
    ActiveGrant, CLOCK_ROLLBACK_TOLERANCE_SECS, ConsumedOnceReceipt, GRANT_MAC_DOMAIN,
    GRANT_STORE_SCHEMA_VERSION, GitLocalAction, GrantCapability, GrantDuration, GrantStatus,
    GrantStoreSnapshot, GrantTarget, GrantTier, GrantWriteReceipt, MAX_ACTIVE_GRANTS_PER_WS,
    MAX_GRANT_REASON_CHARS, MAX_GRANT_STORE_BYTES, MAX_PENDING_REQUESTS_GLOBAL,
    MAX_PENDING_REQUESTS_PER_WS, MAX_REVOKED_TOMBSTONES, ONCE_GRANT_MAX_IDLE_SECS, OperationKind,
    PENDING_REQUEST_TTL_SECS, PendingGrantRequest, SESSION_GRANT_HARD_CAP_SECS,
    STANDING_REVIEW_DEFAULT_DAYS, STANDING_REVIEW_MAX_DAYS, STANDING_REVIEW_MIN_DAYS,
    SUBAGENT_RO_TTL_MAX_SECS, TIER2B_TTL_MAX_SECS, TTL_GRANT_MAX_SECS, TTL_GRANT_MIN_SECS,
    format_unix_to_rfc3339_utc, parse_git_local_actions, parse_grant_duration_secs,
    parse_rfc3339_utc_to_unix,
};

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
