//! RFC 3986 URI normalization/decoding, SARIF region builders, and line-shift-tolerant
//! `cortex/v1` result fingerprinting.

#![forbid(unsafe_code)]

use crate::sarif::{CORTEX_SARIF_FINGERPRINT_KEY, SarifRegion};
use crate::scip_ingest::SCIP_EXTERNAL_FILE_SENTINEL;
use std::collections::BTreeMap;

pub(super) fn is_synthetic_uri_sentinel(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.is_empty()
        || trimmed == SCIP_EXTERNAL_FILE_SENTINEL
        || (trimmed.len() >= 2
            && trimmed.starts_with('<')
            && trimmed.ends_with('>')
            && !trimmed[1..trimmed.len() - 1].contains(['/', '\\', '<', '>']))
}

fn has_control_chars(raw: &str) -> bool {
    raw.chars().any(char::is_control)
}

pub(super) fn is_unusable_uri_input(raw: &str) -> bool {
    is_synthetic_uri_sentinel(raw) || has_control_chars(raw)
}

fn strip_all_file_uri_prefixes(raw: &str) -> (&str, bool) {
    let mut stripped = raw.trim();
    let mut stripped_any = false;
    loop {
        let next = crate::util::strip_file_uri_prefix(stripped);
        if next.len() == stripped.len() {
            break;
        }
        stripped = next;
        stripped_any = true;
    }
    (stripped, stripped_any)
}

fn collapse_posix_segments(raw: &str) -> Vec<&str> {
    let (stripped, _) = strip_all_file_uri_prefixes(raw);
    let stripped = stripped.trim_start_matches('/');
    let mut stack: Vec<&str> = Vec::new();
    for seg in stripped.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                let _ = stack.pop();
            }
            other => stack.push(other),
        }
    }
    stack
}

fn percent_encode_uri_segment(seg: &str, is_first_segment: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(seg.len());
    for &b in seg.as_bytes() {
        let is_unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
        let is_sub_delim = matches!(
            b,
            b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
        );
        let is_safe_extra = b == b'@' || (b == b':' && !is_first_segment);
        if is_unreserved || is_sub_delim || is_safe_extra {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_segment(seg: &str) -> String {
    let bytes = seg.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

pub(super) fn try_normalize_sarif_artifact_uri(raw_path: &str) -> Option<String> {
    if is_unusable_uri_input(raw_path) {
        return None;
    }
    let (stripped, was_file_uri) = strip_all_file_uri_prefixes(raw_path);
    let owned_decoded;
    let effective = if was_file_uri {
        owned_decoded = percent_decode_segment(stripped);
        if is_unusable_uri_input(&owned_decoded) {
            return None;
        }
        owned_decoded.as_str()
    } else {
        stripped
    };
    let slash_norm = effective.replace('\\', "/");
    let stack = collapse_posix_segments(&slash_norm);
    if stack.is_empty() || (stack.len() == 1 && is_unusable_uri_input(stack[0])) {
        return None;
    }
    Some(
        stack
            .into_iter()
            .enumerate()
            .map(|(idx, seg)| percent_encode_uri_segment(seg, idx == 0))
            .collect::<Vec<_>>()
            .join("/"),
    )
}

/// Sanitize a file path into an RFC 3986 relative POSIX SARIF `artifactLocation.uri` accepted by
/// `github/codeql-action/upload-sarif@v4`.
pub fn normalize_sarif_artifact_uri(raw_path: &str, fallback_uri: &str) -> String {
    try_normalize_sarif_artifact_uri(raw_path)
        .or_else(|| try_normalize_sarif_artifact_uri(fallback_uri))
        .unwrap_or_else(|| "unknown_artifact".to_string())
}

fn try_decode_clean_rel_path(raw: &str) -> Option<String> {
    if is_unusable_uri_input(raw) {
        return None;
    }
    let decoded = percent_decode_segment(raw.trim());
    if is_unusable_uri_input(&decoded) {
        return None;
    }
    let slash_norm = decoded.replace('\\', "/");
    let stack = collapse_posix_segments(&slash_norm);
    if stack.is_empty() || (stack.len() == 1 && is_unusable_uri_input(stack[0])) {
        None
    } else {
        Some(stack.join("/"))
    }
}

/// Decode a SARIF `artifactLocation.uri` into a clean relative POSIX display/filesystem path
/// without double-encoding percent escapes, control/NUL injection, or `..` traversal.
pub fn decode_sarif_artifact_uri_to_rel_path(uri: &str, fallback_path: &str) -> String {
    try_decode_clean_rel_path(uri)
        .or_else(|| try_decode_clean_rel_path(fallback_path))
        .unwrap_or_else(|| "unknown_artifact".to_string())
}

pub(super) fn make_line_only_region(start_line: usize, end_line: usize) -> SarifRegion {
    let sl = start_line.max(1);
    let el = end_line.max(sl);
    SarifRegion {
        start_line: sl,
        start_column: None,
        end_line: el,
        end_column: None,
    }
}

pub(super) fn make_valid_region(
    start_line: usize,
    start_col: usize,
    end_line: usize,
    end_col: usize,
) -> SarifRegion {
    let sl = start_line.max(1);
    let el = end_line.max(sl);
    if start_col == 0 || (el == sl && end_col <= start_col) {
        return make_line_only_region(sl, el);
    }
    let sc = start_col.max(1);
    let ec = (end_col > 0).then_some(end_col);
    SarifRegion {
        start_line: sl,
        start_column: Some(sc),
        end_line: el,
        end_column: ec,
    }
}

fn strip_anon_line_suffix(seg: &str) -> String {
    if let Some(inner) = seg.strip_prefix('<').and_then(|s| s.strip_suffix('>'))
        && let Some((prefix, digits)) = inner.rsplit_once('@')
        && prefix.starts_with("anon")
        && !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
    {
        return format!("<{prefix}>");
    }
    seg.to_string()
}

fn normalize_fingerprint_scope(scope: Option<&str>) -> String {
    let Some(raw) = scope else {
        return String::new();
    };
    raw.split("::")
        .map(strip_anon_line_suffix)
        .collect::<Vec<_>>()
        .join("::")
}

#[derive(Default)]
pub(super) struct FingerprintRegistry {
    occurrences: BTreeMap<String, usize>,
}

impl FingerprintRegistry {
    pub(super) fn next_fingerprint(
        &mut self,
        rule_id: &str,
        uri: &str,
        scope: Option<&str>,
        anchor_text: &str,
    ) -> BTreeMap<String, String> {
        let norm_scope = normalize_fingerprint_scope(scope);
        let mut hasher = blake3::Hasher::new();
        hasher.update(rule_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(uri.as_bytes());
        hasher.update(b"\0");
        hasher.update(norm_scope.as_bytes());
        hasher.update(b"\0");
        hasher.update(anchor_text.as_bytes());
        let hex = hasher.finalize().to_hex();
        let base = hex.as_str()[..32].to_string();
        let occ = self.occurrences.entry(base.clone()).or_insert(0);
        *occ += 1;
        let mut map = BTreeMap::new();
        map.insert(
            CORTEX_SARIF_FINGERPRINT_KEY.to_string(),
            format!("{base}:{occ}"),
        );
        map
    }
}
