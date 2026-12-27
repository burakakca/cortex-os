//! Isolated unsealed vanilla Nygard / `adr-tools` / MADR 2–4 parser and fail-closed raw
//! frontmatter inspector (`ADR-20261227-84F0B9`).
//!
//! Strictly decoupled from [`crate::yaml_lite`], preserving strict YAML 1.2 parity for all
//! CORTEX-sealed ADRs, rule packs, and security-critical governance files.

#![forbid(unsafe_code)]

use crate::adr_dir_scan::{compute_yaml_root_indent, decode_yaml_key, line_leading_spaces};
use crate::adr_id::{extract_leading_dated_adr_uid_from_stem, validate_utc_yyyymmdd};
use crate::md_sync::{ParsedAdrDocument, parse_markdown_adr};
use crate::schema::{EpistemicStatus, Sensitivity};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VanillaAdrStatus {
    Accepted,
    Proposed,
    Deprecated,
    Superseded,
    Rejected,
    Unknown,
}

impl VanillaAdrStatus {
    pub const fn is_retired(self) -> bool {
        matches!(self, Self::Deprecated | Self::Superseded | Self::Rejected)
    }

    pub const fn as_stage_status(self) -> &'static str {
        match self {
            Self::Accepted => "ACCEPTED",
            Self::Proposed => "PROPOSED",
            Self::Deprecated => "DEPRECATED",
            Self::Superseded => "SUPERSEDED",
            Self::Rejected => "REJECTED",
            Self::Unknown => "UNVERIFIED",
        }
    }
}

/// Fail-closed raw frontmatter classification performed prior to strict YAML or fallback parsing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawFrontmatterInspection {
    pub has_frontmatter: bool,
    pub unclosed_frontmatter: bool,
    /// Monotonically `true` if ANY `sensitivity:` occurrence has a value other than explicit
    /// `public` or `shareable` (including empty, block scalars, flow lists, or duplicates).
    pub explicit_local_only: bool,
    pub explicit_sensitivity_value: Option<String>,
    pub has_cortex_epistemic_or_sealing_keys: bool,
    pub has_sealing_keys: bool,
    pub claimed_provisional: bool,
    pub claimed_sealed: bool,
    pub raw_uid: Option<String>,
}

/// Extracted metadata from a vanilla Nygard, `adr-tools`, or MADR 2–4 ADR file.
#[derive(Debug, Clone)]
pub struct VanillaParsedAdr {
    pub rel_path: String,
    pub inspection: RawFrontmatterInspection,
    pub strict_parsed: Option<ParsedAdrDocument>,
    pub used_madr_fallback: bool,
    pub uid: Option<String>,
    pub title: String,
    pub body: String,
    pub status: VanillaAdrStatus,
    pub yaml_status: VanillaAdrStatus,
    pub body_status: VanillaAdrStatus,
    pub yaml_body_status_contradiction: bool,
    pub raw_date: Option<String>,
    pub valid_date_ymd: Option<String>,
    pub has_invalid_date: bool,
    pub numeric_prefix: Option<u64>,
    pub path_globs: Vec<String>,
    pub exclude_path_globs: Vec<String>,
    pub risk_tags: Vec<String>,
    pub supersedes: Vec<String>,
    pub amends: Vec<String>,
    pub depends_on: Vec<String>,
    pub assumptions: Vec<String>,
    pub revisit_if: Vec<String>,
    pub verified_by: Vec<String>,
    pub superseded_by_refs: Vec<VanillaStatusRef>,
    pub supersedes_refs: Vec<VanillaStatusRef>,
}

/// Reference target parsed from a vanilla `status:` or `## Status` supersession statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VanillaStatusRef {
    pub raw_label: String,
    pub relative_link: Option<String>,
    pub numeric_ref: Option<u64>,
    pub uid_ref: Option<String>,
}

fn strip_unquoted_yaml_comment(trimmed: &str) -> &str {
    let bytes = trimmed.as_bytes();
    for i in 1..bytes.len() {
        if bytes[i] == b'#' && (bytes[i - 1] == b' ' || bytes[i - 1] == b'\t') {
            return &trimmed[..i];
        }
    }
    trimmed
}

fn extract_raw_yaml_scalar(raw_val: &str) -> String {
    let trimmed = raw_val.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                if let Some(esc) = chars.next() {
                    out.push(esc);
                }
            } else if ch == '"' {
                return out.trim().to_string();
            } else {
                out.push(ch);
            }
        }
        return out.trim().to_string();
    }
    if let Some(rest) = trimmed.strip_prefix('\'') {
        let mut out = String::new();
        let mut chars = rest.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    chars.next();
                    out.push('\'');
                } else {
                    return out.trim().to_string();
                }
            } else {
                out.push(ch);
            }
        }
        return out.trim().to_string();
    }
    if trimmed.starts_with('#') {
        return String::new();
    }
    strip_unquoted_yaml_comment(trimmed).trim().to_string()
}

fn split_raw_frontmatter_lines(raw: &str) -> (bool, bool, Vec<&str>, String) {
    let stripped = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let mut iter = stripped.split_inclusive('\n');
    let Some(first_raw) = iter.next() else {
        return (false, false, Vec::new(), stripped.to_string());
    };
    if first_raw.trim() != "---" {
        return (false, false, Vec::new(), stripped.to_string());
    }
    let mut header = Vec::new();
    let mut consumed = first_raw.len();
    for line_raw in iter {
        consumed += line_raw.len();
        let trimmed = line_raw.trim();
        if trimmed == "---" || trimmed == "..." {
            let body = stripped.get(consumed..).unwrap_or("").to_string();
            return (true, false, header, body);
        }
        header.push(line_raw.trim_end_matches(['\r', '\n']));
    }
    (true, true, header, String::new())
}

/// Fail-closed inspection of raw frontmatter sensitivity and CORTEX sealing/epistemic markers.
pub fn inspect_raw_frontmatter_markers(raw: &str) -> RawFrontmatterInspection {
    let (has_fm, unclosed, header_lines, _) = split_raw_frontmatter_lines(raw);
    if !has_fm {
        return RawFrontmatterInspection::default();
    }
    let mut info = RawFrontmatterInspection {
        has_frontmatter: true,
        unclosed_frontmatter: unclosed,
        ..Default::default()
    };
    let root_indent = compute_yaml_root_indent(&header_lines);
    for line in &header_lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with('\t') && line_leading_spaces(line) != root_indent {
            continue;
        }
        let Some((raw_key, raw_val)) = trimmed.split_once(':') else {
            continue;
        };
        let key = decode_yaml_key(raw_key).to_ascii_lowercase();
        let val = extract_raw_yaml_scalar(raw_val);
        match key.as_str() {
            "sensitivity" => {
                if val.eq_ignore_ascii_case("public") || val.eq_ignore_ascii_case("shareable") {
                    if !info.explicit_local_only {
                        info.explicit_sensitivity_value = Some(val.to_ascii_lowercase());
                    }
                } else {
                    info.explicit_local_only = true;
                    info.explicit_sensitivity_value = Some("local_only".to_string());
                }
            }
            "epistemic_status" => {
                info.has_cortex_epistemic_or_sealing_keys = true;
                if val.eq_ignore_ascii_case("provisional") {
                    info.claimed_provisional = true;
                } else {
                    // Fail closed on `HUMAN_VERIFIED`, `CONSTITUTIONAL`, block scalars (`|`/`>`),
                    // or malformed `epistemic_status` tokens so none can downgrade to vanilla.
                    info.claimed_sealed = true;
                }
            }
            "stamped_blake3" | "cortex_stamp" | "cortex_bound_blake3" | "cortex_sig"
            | "cortex_signer" | "cortex_sigs" => {
                info.has_cortex_epistemic_or_sealing_keys = true;
                info.has_sealing_keys = true;
            }
            "uid" if !val.is_empty() && info.raw_uid.is_none() => {
                info.raw_uid = Some(val);
            }
            _ => {}
        }
    }
    info
}

#[derive(Default)]
struct MadrFallbackMeta {
    uid: Option<String>,
    title: Option<String>,
    status: Option<String>,
    date: Option<String>,
    valid_from: Option<String>,
    path_globs: Vec<String>,
    exclude_path_globs: Vec<String>,
    risk_tags: Vec<String>,
    supersedes: Vec<String>,
    amends: Vec<String>,
    depends_on: Vec<String>,
    assumptions: Vec<String>,
    revisit_if: Vec<String>,
    verified_by: Vec<String>,
}

fn parse_inline_list_items(raw_val: &str) -> Vec<String> {
    let t = raw_val.trim();
    if let Some(inner) = t.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner
            .split(',')
            .map(extract_raw_yaml_scalar)
            .filter(|s| !s.is_empty())
            .collect();
    }
    let single = extract_raw_yaml_scalar(t);
    if single.is_empty() {
        Vec::new()
    } else {
        vec![single]
    }
}

fn parse_madr4_fallback_frontmatter(header_lines: &[&str]) -> MadrFallbackMeta {
    let mut meta = MadrFallbackMeta::default();
    let mut active_list_key: Option<String> = None;
    let root_indent = compute_yaml_root_indent(header_lines);

    for &line in header_lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line_leading_spaces(line);
        if indent > root_indent || line.starts_with('\t') {
            if let Some(item_raw) = trimmed.strip_prefix("- ")
                && let Some(ref list_key) = active_list_key
            {
                let val = extract_raw_yaml_scalar(item_raw);
                if !val.is_empty() {
                    push_madr_list_field(&mut meta, list_key, vec![val]);
                }
            }
            continue;
        }
        active_list_key = None;
        let Some((raw_key, raw_val)) = trimmed.split_once(':') else {
            continue;
        };
        let key = decode_yaml_key(raw_key).to_ascii_lowercase();
        let val = extract_raw_yaml_scalar(raw_val);
        match key.as_str() {
            "uid" if !val.is_empty() => meta.uid = Some(val),
            "title" if !val.is_empty() => meta.title = Some(val),
            "status" if !val.is_empty() => meta.status = Some(val),
            "date" if !val.is_empty() => meta.date = Some(val),
            "valid_from" if !val.is_empty() => meta.valid_from = Some(val),
            "path_globs" | "exclude_path_globs" | "risk_tags" | "supersedes" | "amends"
            | "depends_on" | "assumptions" | "revisit_if" | "verified_by" => {
                let items = parse_inline_list_items(raw_val);
                if items.is_empty() {
                    active_list_key = Some(key);
                } else {
                    push_madr_list_field(&mut meta, &key, items);
                }
            }
            _ => {}
        }
    }
    meta
}

fn push_madr_list_field(meta: &mut MadrFallbackMeta, key: &str, items: Vec<String>) {
    match key {
        "path_globs" => meta.path_globs.extend(items),
        "exclude_path_globs" => meta.exclude_path_globs.extend(items),
        "risk_tags" => meta.risk_tags.extend(items),
        "supersedes" => meta.supersedes.extend(items),
        "amends" => meta.amends.extend(items),
        "depends_on" => meta.depends_on.extend(items),
        "assumptions" => meta.assumptions.extend(items),
        "revisit_if" => meta.revisit_if.extend(items),
        "verified_by" => meta.verified_by.extend(items),
        _ => {}
    }
}

/// Strictly validate `YYYY-MM-DD` or RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ` / offset) calendar dates,
/// returning normalized `"YYYY-MM-DD"`.
pub fn parse_strict_vanilla_date(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == '`');
    let b = trimmed.as_bytes();
    if b.len() < 10
        || b[4] != b'-'
        || b[7] != b'-'
        || !b[0..4].iter().all(u8::is_ascii_digit)
        || !b[5..7].iter().all(u8::is_ascii_digit)
        || !b[8..10].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let ymd_compact = format!("{}{}{}", &trimmed[0..4], &trimmed[5..7], &trimmed[8..10]);
    let (_, iso_date) = validate_utc_yyyymmdd(&ymd_compact).ok()?;
    if b.len() == 10 {
        return Some(iso_date);
    }
    if !(b[10] == b'T' || b[10] == b't')
        || b.len() < 20
        || b[13] != b':'
        || b[16] != b':'
        || !b[11..13].iter().all(u8::is_ascii_digit)
        || !b[14..16].iter().all(u8::is_ascii_digit)
        || !b[17..19].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let hh: u32 = trimmed.get(11..13)?.parse().ok()?;
    let mm: u32 = trimmed.get(14..16)?.parse().ok()?;
    let ss: u32 = trimmed.get(17..19)?.parse().ok()?;
    if hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    let mut rest = &trimmed[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if frac_len == 0 {
            return None;
        }
        rest = &after_dot[frac_len..];
    }
    if rest.eq_ignore_ascii_case("z") {
        return Some(iso_date);
    }
    let rb = rest.as_bytes();
    if rb.len() == 6 && (rb[0] == b'+' || rb[0] == b'-') && rb[3] == b':' {
        let oh: u32 = rest.get(1..3)?.parse().ok()?;
        let om: u32 = rest.get(4..6)?.parse().ok()?;
        if oh <= 23 && om <= 59 {
            return Some(iso_date);
        }
    }
    None
}

fn is_iso_date_prefix(rest: &str) -> bool {
    let b = rest.as_bytes();
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    if !(b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit))
    {
        return false;
    }
    let mm: u32 = rest[5..7].parse().unwrap_or(0);
    let dd: u32 = rest[8..10].parse().unwrap_or(0);
    if !(1..=12).contains(&mm) || !(1..=31).contains(&dd) {
        return false;
    }
    b.len() == 10 || !b[10].is_ascii_alphanumeric()
}

/// Extract a leading sequential numeric prefix (`1..=6` digits after optional `ADR-`) from a
/// filename stem, excluding dated CSPRNG UIDs (`ADR-YYYYMMDD-<6HEX>`) and ISO date prefixes.
pub fn extract_vanilla_numeric_prefix(rel_path: &str) -> Option<u64> {
    let stem = Path::new(rel_path).file_stem().and_then(|s| s.to_str())?;
    if extract_leading_dated_adr_uid_from_stem(stem).is_some() {
        return None;
    }
    let rest = if stem.len() >= 4 && stem.as_bytes()[0..4].eq_ignore_ascii_case(b"ADR-") {
        &stem[4..]
    } else {
        stem
    };
    let digit_len = rest.bytes().take_while(u8::is_ascii_digit).count();
    if !(1..=6).contains(&digit_len) {
        return None;
    }
    if digit_len == 4 && is_iso_date_prefix(rest) {
        return None;
    }
    let after = rest.as_bytes().get(digit_len).copied();
    if let Some(ch) = after
        && !matches!(ch, b'-' | b'_' | b'.' | b' ')
    {
        return None;
    }
    rest[..digit_len].parse::<u64>().ok()
}

fn fence_marker(trimmed: &str) -> Option<(u8, usize)> {
    let bytes = trimmed.as_bytes();
    let first = *bytes.first()?;
    if first != b'`' && first != b'~' {
        return None;
    }
    let len = bytes.iter().take_while(|&&b| b == first).count();
    if len < 3 || (first == b'`' && trimmed[len..].contains('`')) {
        return None;
    }
    Some((first, len))
}

fn strip_leading_list_and_bold(line: &str) -> &str {
    let mut s = line.trim();
    loop {
        if let Some(rest) = s
            .strip_prefix("- ")
            .or_else(|| s.strip_prefix("* "))
            .or_else(|| s.strip_prefix("> "))
        {
            s = rest.trim_start();
            continue;
        }
        break;
    }
    s
}

fn extract_key_value_from_meta_line(line: &str, key_lower: &str) -> Option<String> {
    let s = strip_leading_list_and_bold(line);
    let clean = s.trim_start_matches('*');
    let (lhs, rhs) = clean.split_once(':')?;
    let key = lhs.trim().trim_matches('*').trim();
    if !key.eq_ignore_ascii_case(key_lower) {
        return None;
    }
    let val = rhs.trim().trim_start_matches('*').trim();
    (!val.is_empty()).then(|| val.to_string())
}

fn extract_status_refs_from_tail(tail: &str) -> Vec<VanillaStatusRef> {
    let mut refs = Vec::new();
    let mut rest = tail;
    while let Some(open_b) = rest.find('[') {
        let after_b = &rest[open_b + 1..];
        let Some(close_b) = after_b.find("](") else {
            break;
        };
        let label = after_b[..close_b].trim();
        let after_paren = &after_b[close_b + 2..];
        let Some(close_p) = after_paren.find(')') else {
            break;
        };
        let target = after_paren[..close_p].trim();
        if !target.is_empty() {
            let num = extract_number_from_token(label)
                .or_else(|| extract_vanilla_numeric_prefix(target));
            let uid = extract_uid_token(label);
            refs.push(VanillaStatusRef {
                raw_label: label.to_string(),
                relative_link: Some(target.to_string()),
                numeric_ref: num,
                uid_ref: uid,
            });
        }
        rest = &after_paren[close_p + 1..];
    }
    if refs.is_empty() {
        let uid = extract_uid_token(tail);
        let num = extract_number_from_token(tail);
        if uid.is_some() || num.is_some() {
            refs.push(VanillaStatusRef {
                raw_label: tail.trim().to_string(),
                relative_link: None,
                numeric_ref: num,
                uid_ref: uid,
            });
        }
    }
    refs
}

fn extract_uid_token(text: &str) -> Option<String> {
    for raw_tok in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_') {
        let tok = raw_tok.trim_matches(['-', '_']);
        if tok.len() >= 5 && tok.as_bytes()[0..4].eq_ignore_ascii_case(b"ADR-") {
            return Some(tok.to_ascii_uppercase());
        }
    }
    None
}

fn extract_number_from_token(text: &str) -> Option<u64> {
    for raw_tok in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '-') {
        let stripped = if raw_tok.len() >= 4 && raw_tok.as_bytes()[0..4].eq_ignore_ascii_case(b"ADR-")
        {
            &raw_tok[4..]
        } else {
            raw_tok
        };
        if (1..=6).contains(&stripped.len())
            && stripped.bytes().all(|b| b.is_ascii_digit())
            && let Ok(n) = stripped.parse::<u64>()
        {
            return Some(n);
        }
    }
    None
}

fn classify_status_line(
    line: &str,
    superseded_by_refs: &mut Vec<VanillaStatusRef>,
    supersedes_refs: &mut Vec<VanillaStatusRef>,
) -> Option<VanillaAdrStatus> {
    let clean = strip_leading_list_and_bold(line)
        .trim_matches('*')
        .trim();
    if clean.is_empty() {
        return None;
    }
    let low = clean.to_ascii_lowercase();
    if low.starts_with("superseded by") || low.starts_with("superceded by") {
        let tail = clean.get(13..).unwrap_or("").trim();
        superseded_by_refs.extend(extract_status_refs_from_tail(tail));
        return Some(VanillaAdrStatus::Superseded);
    }
    if low == "superseded"
        || low.starts_with("superseded ")
        || low.starts_with("superseded:")
        || low.starts_with("superseded.")
        || low.starts_with("superseded,")
        || low.starts_with("superceded")
    {
        if let Some((_, tail)) = clean.split_once(':') {
            superseded_by_refs.extend(extract_status_refs_from_tail(tail.trim()));
        }
        return Some(VanillaAdrStatus::Superseded);
    }
    if low.starts_with("supersedes ") || low.starts_with("supercedes ") {
        let tail = clean.get(10..).unwrap_or("").trim();
        supersedes_refs.extend(extract_status_refs_from_tail(tail));
        return None;
    }
    if low.starts_with("amends ") || low.starts_with("amended by") {
        return None;
    }
    if low == "deprecated"
        || low.starts_with("deprecated ")
        || low.starts_with("deprecated:")
        || low.starts_with("deprecated.")
    {
        return Some(VanillaAdrStatus::Deprecated);
    }
    if low == "rejected"
        || low.starts_with("rejected ")
        || low.starts_with("rejected:")
        || low.starts_with("rejected.")
    {
        return Some(VanillaAdrStatus::Rejected);
    }
    if low == "accepted"
        || low.starts_with("accepted ")
        || low.starts_with("accepted:")
        || low.starts_with("accepted.")
        || low == "approved"
        || low.starts_with("approved ")
    {
        return Some(VanillaAdrStatus::Accepted);
    }
    if low == "proposed"
        || low.starts_with("proposed ")
        || low.starts_with("proposed:")
        || low.starts_with("proposed.")
        || low == "draft"
        || low.starts_with("draft ")
    {
        return Some(VanillaAdrStatus::Proposed);
    }
    None
}

fn merge_status_history(current: VanillaAdrStatus, next: VanillaAdrStatus) -> VanillaAdrStatus {
    if next.is_retired() {
        next
    } else if current.is_retired() {
        current
    } else if next == VanillaAdrStatus::Accepted {
        VanillaAdrStatus::Accepted
    } else if current == VanillaAdrStatus::Unknown {
        next
    } else {
        current
    }
}

struct BodyMetadataScan {
    h1_title: Option<String>,
    body_date: Option<String>,
    body_status: VanillaAdrStatus,
    superseded_by_refs: Vec<VanillaStatusRef>,
    supersedes_refs: Vec<VanillaStatusRef>,
}

fn scan_vanilla_body_metadata(body: &str) -> BodyMetadataScan {
    let mut scan = BodyMetadataScan {
        h1_title: None,
        body_date: None,
        body_status: VanillaAdrStatus::Unknown,
        superseded_by_refs: Vec::new(),
        supersedes_refs: Vec::new(),
    };
    let mut open_fence: Option<(u8, usize)> = None;
    let mut in_status_section = false;
    let mut seen_h2 = false;

    for raw_line in body.lines() {
        let trimmed = raw_line.trim();
        if let Some((ch, len)) = fence_marker(trimmed) {
            match open_fence {
                None => open_fence = Some((ch, len)),
                Some((och, olen)) if och == ch && len >= olen && trimmed[len..].trim().is_empty() => {
                    open_fence = None;
                }
                Some(_) => {}
            }
            continue;
        }
        if open_fence.is_some() || trimmed.is_empty() {
            continue;
        }
        if let Some(h1) = trimmed.strip_prefix("# ") {
            if scan.h1_title.is_none() {
                let t = h1.trim();
                if !t.is_empty() {
                    scan.h1_title = Some(t.to_string());
                }
            }
            continue;
        }
        if let Some(h2) = trimmed.strip_prefix("## ") {
            seen_h2 = true;
            in_status_section = h2.trim().eq_ignore_ascii_case("status");
            continue;
        }
        if !seen_h2 || in_status_section {
            if scan.body_date.is_none()
                && let Some(d) = extract_key_value_from_meta_line(trimmed, "date")
            {
                scan.body_date = Some(d);
            }
            if let Some(st_val) = extract_key_value_from_meta_line(trimmed, "status") {
                if let Some(st) = classify_status_line(
                    &st_val,
                    &mut scan.superseded_by_refs,
                    &mut scan.supersedes_refs,
                ) {
                    scan.body_status = merge_status_history(scan.body_status, st);
                }
            } else if in_status_section
                && let Some(st) = classify_status_line(
                    trimmed,
                    &mut scan.superseded_by_refs,
                    &mut scan.supersedes_refs,
                )
            {
                scan.body_status = merge_status_history(scan.body_status, st);
            }
        }
    }
    scan
}

fn fallback_stem_title(rel_path: &str) -> String {
    Path::new(rel_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Untitled ADR")
        .to_string()
}

fn fold_strict_frontmatter_into_inspection(
    sp: &ParsedAdrDocument,
    inspection: &mut RawFrontmatterInspection,
) {
    let fm = &sp.frontmatter;
    match fm.sensitivity {
        Some(Sensitivity::LocalOnly) => {
            inspection.explicit_local_only = true;
            inspection.explicit_sensitivity_value = Some("local_only".to_string());
        }
        Some(Sensitivity::Public) if !inspection.explicit_local_only => {
            inspection.explicit_sensitivity_value = Some("public".to_string());
        }
        Some(Sensitivity::Shareable) if !inspection.explicit_local_only => {
            inspection.explicit_sensitivity_value = Some("shareable".to_string());
        }
        _ => {}
    }
    match fm.epistemic_status {
        Some(EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional) => {
            inspection.claimed_sealed = true;
            inspection.has_cortex_epistemic_or_sealing_keys = true;
        }
        Some(EpistemicStatus::Provisional) => {
            inspection.claimed_provisional = true;
            inspection.has_cortex_epistemic_or_sealing_keys = true;
        }
        None => {}
    }
    if fm.stamped_blake3.is_some()
        || fm.cortex_stamp.is_some()
        || fm.cortex_bound_blake3.is_some()
        || fm.cortex_sig.is_some()
        || fm.cortex_signer.is_some()
        || !fm.cortex_sigs.is_empty()
    {
        inspection.has_cortex_epistemic_or_sealing_keys = true;
        inspection.has_sealing_keys = true;
    }
    if inspection.raw_uid.is_none()
        && let Some(u) = fm.uid.as_deref().map(str::trim).filter(|s| !s.is_empty())
    {
        inspection.raw_uid = Some(u.to_string());
    }
}

/// Parse an unsealed Nygard, `adr-tools`, or MADR 2–4 document without relaxing strict `yaml_lite`.
pub fn parse_vanilla_adr(raw_md: &str, rel_path: &str) -> VanillaParsedAdr {
    let mut inspection = inspect_raw_frontmatter_markers(raw_md);
    let (_, _, header_lines, split_body) = split_raw_frontmatter_lines(raw_md);
    let strict_parsed = parse_markdown_adr(raw_md).ok();
    if let Some(ref sp) = strict_parsed {
        fold_strict_frontmatter_into_inspection(sp, &mut inspection);
    }

    let mut used_madr_fallback = false;
    let mut madr_meta = MadrFallbackMeta::default();
    let body = if let Some(ref sp) = strict_parsed {
        sp.body.clone()
    } else if !inspection.unclosed_frontmatter && !inspection.claimed_sealed {
        if inspection.has_frontmatter {
            used_madr_fallback = true;
            madr_meta = parse_madr4_fallback_frontmatter(&header_lines);
        }
        split_body
    } else {
        String::new()
    };

    // Extract raw `status:` and `date:` from YAML header even when strict `yaml_lite` succeeded,
    // since `MarkdownFrontmatter` intentionally does not map MADR `status:` or `date:` keys.
    let mut header_status_raw = madr_meta.status.clone();
    let mut header_date_raw = madr_meta.date.clone();
    if strict_parsed.is_some() && !header_lines.is_empty() {
        let extra = parse_madr4_fallback_frontmatter(&header_lines);
        header_status_raw = extra.status;
        header_date_raw = extra.date;
    }

    let mut body_scan = scan_vanilla_body_metadata(&body);
    let yaml_status = header_status_raw
        .as_deref()
        .and_then(|s| {
            classify_status_line(
                s,
                &mut body_scan.superseded_by_refs,
                &mut body_scan.supersedes_refs,
            )
        })
        .unwrap_or(VanillaAdrStatus::Unknown);

    let yaml_body_status_contradiction = (yaml_status == VanillaAdrStatus::Accepted
        && body_scan.body_status.is_retired())
        || (yaml_status.is_retired() && body_scan.body_status == VanillaAdrStatus::Accepted);
    let status = if body_scan.body_status.is_retired() {
        body_scan.body_status
    } else if yaml_status != VanillaAdrStatus::Unknown {
        yaml_status
    } else {
        body_scan.body_status
    };

    let (uid, fm_title, fm_valid_from, path_globs, exclude_path_globs, risk_tags, supersedes, amends, depends_on, assumptions, revisit_if, verified_by) =
        if let Some(ref sp) = strict_parsed {
            let fm = &sp.frontmatter;
            (
                fm.uid.clone(),
                fm.title.clone(),
                fm.valid_from.clone(),
                fm.path_globs.clone(),
                fm.exclude_path_globs.clone(),
                fm.risk_tags.clone(),
                fm.supersedes.clone(),
                fm.amends.clone(),
                fm.depends_on.clone(),
                fm.assumptions.clone(),
                fm.revisit_if.clone(),
                fm.verified_by.clone(),
            )
        } else {
            (
                madr_meta.uid,
                madr_meta.title,
                madr_meta.valid_from,
                madr_meta.path_globs,
                madr_meta.exclude_path_globs,
                madr_meta.risk_tags,
                madr_meta.supersedes,
                madr_meta.amends,
                madr_meta.depends_on,
                madr_meta.assumptions,
                madr_meta.revisit_if,
                madr_meta.verified_by,
            )
        };

    let raw_date = header_date_raw
        .or(fm_valid_from)
        .or(body_scan.body_date);
    let valid_date_ymd = raw_date.as_deref().and_then(parse_strict_vanilla_date);
    let has_invalid_date = raw_date.is_some() && valid_date_ymd.is_none();

    let title = fm_title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or(body_scan.h1_title)
        .unwrap_or_else(|| fallback_stem_title(rel_path));

    VanillaParsedAdr {
        rel_path: rel_path.to_string(),
        inspection,
        strict_parsed,
        used_madr_fallback,
        uid,
        title,
        body,
        status,
        yaml_status,
        body_status: body_scan.body_status,
        yaml_body_status_contradiction,
        raw_date,
        valid_date_ymd,
        has_invalid_date,
        numeric_prefix: extract_vanilla_numeric_prefix(rel_path),
        path_globs,
        exclude_path_globs,
        risk_tags,
        supersedes,
        amends,
        depends_on,
        assumptions,
        revisit_if,
        verified_by,
        superseded_by_refs: body_scan.superseded_by_refs,
        supersedes_refs: body_scan.supersedes_refs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fail_closed_raw_sensitivity_handles_bom_crlf_quotes_unclosed_and_duplicates() {
        let bom_quoted = "\u{feff}---\r\n\"Sensitivity\": 'local_only' # comment\r\n---\r\n# Title\r\n";
        let i1 = inspect_raw_frontmatter_markers(bom_quoted);
        assert!(i1.explicit_local_only);
        assert!(!i1.unclosed_frontmatter);

        let dup_smuggle = "---\nsensitivity: local_only\nsensitivity: public\n---\n# Title\n";
        assert!(inspect_raw_frontmatter_markers(dup_smuggle).explicit_local_only);

        let block_scalar = "---\nsensitivity: |\n  local_only\n---\n# Title\n";
        assert!(inspect_raw_frontmatter_markers(block_scalar).explicit_local_only);

        let unclosed = "---\nsensitivity: local_only\ntitle: Oops\n# Body\n";
        let iu = inspect_raw_frontmatter_markers(unclosed);
        assert!(iu.unclosed_frontmatter);
        assert!(iu.explicit_local_only);

        let public_ok = "---\nsensitivity: public\n---\n# Public\n";
        let ip = inspect_raw_frontmatter_markers(public_ok);
        assert!(!ip.explicit_local_only);
        assert_eq!(ip.explicit_sensitivity_value.as_deref(), Some("public"));
    }

    #[test]
    fn parses_madr4_fallback_and_adr_tools_status_history() {
        let madr4 = "---\nstatus: accepted\ndate: {YYYY-MM-DD}\ndecision-makers: @alice, @bob\n---\n# Use PostgreSQL\n\n## Decision\nUse Postgres.\n";
        let p = parse_vanilla_adr(madr4, "docs/decisions/0003-use-postgres.md");
        assert!(p.used_madr_fallback);
        assert_eq!(p.title, "Use PostgreSQL");
        assert_eq!(p.status, VanillaAdrStatus::Accepted);
        assert!(p.has_invalid_date);
        assert_eq!(p.numeric_prefix, Some(3));

        let adr_tools = "# 1. Record architecture decisions\n\nDate: 2024-02-29\n\n## Status\n\nAccepted\n\nSuperseded by [2. Use MADR](0002-use-madr.md)\n";
        let p2 = parse_vanilla_adr(adr_tools, "doc/adr/0001-record-architecture-decisions.md");
        assert_eq!(p2.status, VanillaAdrStatus::Superseded);
        assert_eq!(p2.valid_date_ymd.as_deref(), Some("2024-02-29"));
        assert!(!p2.has_invalid_date);
        assert_eq!(p2.superseded_by_refs.len(), 1);
        assert_eq!(
            p2.superseded_by_refs[0].relative_link.as_deref(),
            Some("0002-use-madr.md")
        );

        // Active-voice `Supersedes` does NOT retire the ADR.
        let active_sup = "# 2. Use MADR\n\n- Status: Accepted\n- **Date:** 2026-01-15T10:00:00Z\n\n## Status\n\nAccepted\n\nSupersedes [1. Record](0001-record.md)\n";
        let p3 = parse_vanilla_adr(active_sup, "doc/adr/0002-use-madr.md");
        assert_eq!(p3.status, VanillaAdrStatus::Accepted);
        assert_eq!(p3.valid_date_ymd.as_deref(), Some("2026-01-15"));
        assert_eq!(p3.supersedes_refs.len(), 1);
    }

    #[test]
    fn numeric_prefix_excludes_iso_dates_and_dated_csprng_uids() {
        assert_eq!(extract_vanilla_numeric_prefix("docs/decisions/0001-foo.md"), Some(1));
        assert_eq!(extract_vanilla_numeric_prefix("docs/decisions/ADR-0042-bar.md"), Some(42));
        assert_eq!(extract_vanilla_numeric_prefix("docs/decisions/2026-01-15-foo.md"), None);
        assert_eq!(extract_vanilla_numeric_prefix("docs/decisions/20260115-foo.md"), None);
        assert_eq!(
            extract_vanilla_numeric_prefix("docs/adr/ADR-20261215-2C9408-slug.md"),
            None
        );
    }
}
