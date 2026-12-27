//! Governing-ADR attribution types, control/bidi sanitization, Markdown escaping, and SARIF
//! `help` / `properties.enforcedAdrs` helpers (`ADR-20261227-23206D`).

#![forbid(unsafe_code)]

use crate::adr_registry::is_valid_adr_uid;
use crate::sarif::rule_help::md_inline_code;
use crate::yaml_rule_severity::MAX_RULE_ENFORCES_UIDS;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Upper bound on sanitized governing-ADR title characters emitted in SARIF and repair feedback.
pub const MAX_SARIF_ADR_TITLE_CHARS: usize = 160;
/// Upper bound on validated repo-relative governing-ADR path characters.
pub const MAX_SARIF_ADR_PATH_CHARS: usize = 256;

/// Verified governing-ADR or constitutional-axiom attribution attached to a SARIF rule descriptor
/// and `CiCheckReport`. `title` and `path` remain `None` when suppressed or unverified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifAdrAttribution {
    pub uid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// Optional OASIS SARIF `2.1.0` `reportingDescriptor.properties` payload for governing ADRs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifReportingDescriptorProperties {
    #[serde(rename = "enforcedAdrs", default, skip_serializing_if = "Vec::is_empty")]
    pub enforced_adrs: Vec<SarifAdrAttribution>,
}

fn is_unsafe_control_or_bidi_char(c: char) -> bool {
    let code = c as u32;
    code < 0x20
        || code == 0x7F
        || (0x80..=0x9F).contains(&code)
        || matches!(
            c,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202F}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E0FFF}'
        )
}

/// Sanitize a governing-ADR title or axiom summary into bounded single-line text free of ASCII
/// controls and Unicode bidi/zero-width formatting characters.
pub fn sanitize_sarif_adr_title(raw: &str) -> Option<String> {
    let mut cleaned = String::with_capacity(raw.len().min(MAX_SARIF_ADR_TITLE_CHARS * 2));
    for c in raw.chars() {
        if matches!(c, '\r' | '\n' | '\t' | '\u{2028}' | '\u{2029}') {
            cleaned.push(' ');
        } else if !is_unsafe_control_or_bidi_char(c) {
            cleaned.push(c);
        }
    }
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return None;
    }
    if collapsed.chars().count() <= MAX_SARIF_ADR_TITLE_CHARS {
        return Some(collapsed);
    }
    let budget = MAX_SARIF_ADR_TITLE_CHARS.saturating_sub(3);
    let prefix: String = collapsed.chars().take(budget).collect();
    Some(format!("{}...", prefix.trim_end()))
}

/// Validate a repo-relative governing-ADR or constitution path (`docs/adr/.../*.md` or exact
/// `_genesis/constitution.yaml`), rejecting control/bidi chars, traversal, backslashes, and URIs.
pub fn sanitize_sarif_adr_path(raw: &str) -> Option<String> {
    if raw.chars().any(is_unsafe_control_or_bidi_char) {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_SARIF_ADR_PATH_CHARS
        || trimmed.starts_with('/')
        || trimmed.contains('\\')
        || trimmed.contains("://")
    {
        return None;
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return None;
        }
    }
    if trimmed == "_genesis/constitution.yaml" {
        return Some(trimmed.to_string());
    }
    let tail = trimmed.strip_prefix("docs/adr/")?;
    let leaf = tail.rsplit('/').next()?;
    if leaf.len() <= 3 || !leaf.to_ascii_lowercase().ends_with(".md") {
        return None;
    }
    Some(trimmed.to_string())
}

/// Escape Markdown control characters so titles remain inert text inside SARIF `help.markdown`.
pub fn escape_sarif_markdown_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        if matches!(
            c,
            '\\' | '[' | ']' | '(' | ')' | '<' | '>' | '`' | '*' | '_' | '#' | '|' | '!' | '~'
        ) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

pub fn normalize_enforced_adrs(raw: &[SarifAdrAttribution]) -> Vec<SarifAdrAttribution> {
    let mut seen_upper = BTreeSet::new();
    let mut out = Vec::new();
    for item in raw {
        let uid = item.uid.trim();
        if !is_valid_adr_uid(uid) {
            continue;
        }
        let upper = uid.to_ascii_uppercase();
        if !seen_upper.insert(upper) {
            continue;
        }
        let title = item
            .title
            .as_deref()
            .and_then(sanitize_sarif_adr_title)
            .filter(|t| !t.eq_ignore_ascii_case(uid));
        let path = item.path.as_deref().and_then(sanitize_sarif_adr_path);
        out.push(SarifAdrAttribution {
            uid: uid.to_string(),
            title,
            path,
        });
        if out.len() >= MAX_RULE_ENFORCES_UIDS {
            break;
        }
    }
    out
}

pub(super) fn merge_enforced_uids(dst: &mut Vec<SarifAdrAttribution>, uids: &[String]) {
    if uids.is_empty() {
        return;
    }
    let mut by_upper: BTreeMap<String, SarifAdrAttribution> = BTreeMap::new();
    for existing in dst.drain(..) {
        if is_valid_adr_uid(existing.uid.trim()) {
            by_upper
                .entry(existing.uid.trim().to_ascii_uppercase())
                .or_insert(existing);
        }
    }
    for raw_uid in uids {
        let uid = raw_uid.trim();
        if !is_valid_adr_uid(uid) {
            continue;
        }
        by_upper
            .entry(uid.to_ascii_uppercase())
            .or_insert_with(|| SarifAdrAttribution {
                uid: uid.to_string(),
                title: None,
                path: None,
            });
    }
    *dst = by_upper.into_values().take(MAX_RULE_ENFORCES_UIDS).collect();
}

pub(super) fn build_descriptor_properties(
    enforced_adrs: &[SarifAdrAttribution],
) -> Option<SarifReportingDescriptorProperties> {
    if enforced_adrs.is_empty() {
        None
    } else {
        Some(SarifReportingDescriptorProperties {
            enforced_adrs: enforced_adrs.to_vec(),
        })
    }
}

pub(super) fn append_enforced_adrs_to_help(
    help_text: &mut String,
    help_md: &mut String,
    enforced_adrs: &[SarifAdrAttribution],
) {
    if enforced_adrs.is_empty() {
        return;
    }
    help_text.push_str("\n\nGoverning ADRs:");
    help_md.push_str("\n\n### Governing ADRs\n");
    for adr in enforced_adrs {
        match (adr.title.as_deref(), adr.path.as_deref()) {
            (Some(title), Some(path)) => {
                help_text.push_str(&format!("\n- {}: {title} ({path})", adr.uid));
                help_md.push_str(&format!(
                    "\n- {} — {} ({})",
                    md_inline_code(&adr.uid),
                    escape_sarif_markdown_text(title),
                    md_inline_code(path)
                ));
            }
            (Some(title), None) => {
                help_text.push_str(&format!("\n- {}: {title}", adr.uid));
                help_md.push_str(&format!(
                    "\n- {} — {}",
                    md_inline_code(&adr.uid),
                    escape_sarif_markdown_text(title)
                ));
            }
            (None, Some(path)) => {
                help_text.push_str(&format!("\n- {} ({path})", adr.uid));
                help_md.push_str(&format!(
                    "\n- {} ({})",
                    md_inline_code(&adr.uid),
                    md_inline_code(path)
                ));
            }
            (None, None) => {
                help_text.push_str(&format!("\n- {}", adr.uid));
                help_md.push_str(&format!("\n- {}", md_inline_code(&adr.uid)));
            }
        }
    }
}
