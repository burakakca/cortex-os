//! Fence-aware Alternatives Considered and MADR 3/4 option parser (`ADR-20261227-EB62D3`).

#![forbid(unsafe_code)]

use crate::adr_frontmatter_lint::parse_atx_heading;
use crate::util::normalize_unicode_lower;
use std::collections::{HashMap, HashSet};

pub(super) const MAX_OPTIONS_PER_ADR: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AltSectionKind {
    RejectedExplicit,
    NeutralMadrConsidered,
    NeutralMadrProsCons,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedRejectedOption {
    pub(crate) label: String,
    pub(crate) match_text: String,
    pub(crate) rationale: String,
    pub(super) section_kind: AltSectionKind,
}

struct DraftOptionAcc {
    label: String,
    generic_summary: Option<String>,
    rationale_parts: Vec<String>,
    bad_parts: Vec<String>,
    section_kind: AltSectionKind,
    is_h3: bool,
    base_indent: usize,
}

impl DraftOptionAcc {
    fn finalize(self) -> ParsedRejectedOption {
        let match_text = if self.is_h3 && is_generic_option_heading(&self.label) {
            self.generic_summary
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| self.label.clone())
        } else {
            self.label.clone()
        };
        let rationale = if !self.bad_parts.is_empty() {
            self.bad_parts.join("; ")
        } else {
            self.rationale_parts.join(" ")
        };
        ParsedRejectedOption {
            label: self.label,
            match_text,
            rationale,
            section_kind: self.section_kind,
        }
    }
}

struct ParseLoopState {
    section: Option<AltSectionKind>,
    current: Option<DraftOptionAcc>,
    fence_state: Option<(u8, usize)>,
    raw_options: Vec<ParsedRejectedOption>,
}

fn update_fence_state(trimmed: &str, fence_state: &mut Option<(u8, usize)>) {
    let first_b = trimmed.as_bytes().first().copied();
    if let Some((f_char, f_len)) = *fence_state {
        if first_b == Some(f_char) {
            let run = trimmed.bytes().take_while(|&b| b == f_char).count();
            if run >= f_len && trimmed[run..].trim().is_empty() {
                *fence_state = None;
            }
        }
    } else if matches!(first_b, Some(b'`') | Some(b'~')) {
        let f_char = first_b.unwrap();
        let run = trimmed.bytes().take_while(|&b| b == f_char).count();
        if run >= 3 && (f_char == b'~' || !trimmed[run..].contains('`')) {
            *fence_state = Some((f_char, run));
        }
    }
}

fn line_indent_columns(line: &str) -> usize {
    let mut cols = 0usize;
    for b in line.bytes() {
        match b {
            b' ' => cols += 1,
            b'\t' => cols += 2,
            _ => break,
        }
    }
    cols
}

fn classify_alternatives_h2(heading: &str) -> Option<AltSectionKind> {
    let low = heading.trim().to_ascii_lowercase();
    if low == "alternatives"
        || low.starts_with("alternatives considered")
        || low.starts_with("rejected alternatives")
        || low.starts_with("rejected options")
        || low.starts_with("options considered")
    {
        return Some(AltSectionKind::RejectedExplicit);
    }
    if low == "options" || low.starts_with("considered options") {
        return Some(AltSectionKind::NeutralMadrConsidered);
    }
    if low.starts_with("pros and cons") {
        return Some(AltSectionKind::NeutralMadrProsCons);
    }
    None
}

fn strip_list_marker(trimmed: &str) -> Option<&str> {
    if let Some(rest) = trimmed.strip_prefix("- ").or_else(|| trimmed.strip_prefix("* ")) {
        return Some(rest.trim());
    }
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i > 0 && i + 1 < bytes.len() && bytes[i] == b'.' && bytes[i + 1] == b' ' {
        return Some(trimmed[i + 2..].trim());
    }
    None
}

fn is_stored_metadata_trailer_line(line: &str) -> bool {
    line_indent_columns(line) == 0 && {
        let t = line.trim_start();
        t.starts_with("path_globs:") || t.starts_with("risk_tags:")
    }
}

fn is_horizontal_rule(trimmed: &str) -> bool {
    let bytes = trimmed.as_bytes();
    bytes.len() >= 3
        && matches!(bytes[0], b'-' | b'*' | b'_')
        && bytes.iter().all(|&b| b == bytes[0] || b == b' ')
        && bytes.iter().filter(|&&b| b == bytes[0]).count() >= 3
}

fn normalize_option_key(raw: &str) -> String {
    let mut s = raw.trim();
    loop {
        let prev = s;
        s = s
            .trim()
            .trim_matches(['"', '\'', '`', '*', '_'])
            .trim();
        if let Some(inner) = s.strip_prefix('[').and_then(|t| t.strip_suffix(']')) {
            s = inner.trim();
        }
        s = s
            .trim_end_matches([':', '.', ';', '—', '-'])
            .trim();
        if s == prev {
            break;
        }
    }
    normalize_unicode_lower(s)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_short_option_designator(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if bytes.len() == 1 {
        return bytes[0].is_ascii_alphanumeric();
    }
    if bytes.len() <= 3 && bytes.iter().all(u8::is_ascii_digit) {
        return true;
    }
    bytes.len() <= 4
        && bytes[0].is_ascii_digit()
        && bytes[..bytes.len() - 1].iter().all(u8::is_ascii_digit)
        && bytes[bytes.len() - 1].is_ascii_alphabetic()
}

fn split_option_designator_prefix(norm: &str) -> Option<(&str, &str)> {
    let rest = norm.strip_prefix("option ")?;
    let idx = rest.find(|c: char| !c.is_alphanumeric())?;
    let desig = &rest[..idx];
    if !is_short_option_designator(desig) {
        return None;
    }
    let after_desig = rest[idx..].trim_start();
    if !after_desig
        .chars()
        .next()
        .is_some_and(|c| matches!(c, ':' | '-' | '.' | '—' | ')'))
    {
        return None;
    }
    let after = after_desig.trim_start_matches([':', '-', '.', '—', ')', ' ']);
    if after.is_empty() {
        return None;
    }
    Some((&norm[.."option ".len() + idx], after))
}

fn strip_option_number_prefix(norm: &str) -> Option<&str> {
    split_option_designator_prefix(norm).map(|(_, after)| after)
}

fn is_generic_option_heading(raw: &str) -> bool {
    let norm = normalize_option_key(raw);
    norm.strip_prefix("option ")
        .is_some_and(is_short_option_designator)
}

fn option_designator_prefix_len(trimmed: &str) -> usize {
    let low = trimmed.to_ascii_lowercase();
    let Some(rest) = low.strip_prefix("option ") else {
        return 0;
    };
    let ws_before = rest.len() - rest.trim_start().len();
    let after_ws = &rest[ws_before..];
    let Some(idx) = after_ws.find(|c: char| !c.is_alphanumeric()) else {
        return 0;
    };
    if !is_short_option_designator(&after_ws[..idx]) {
        return 0;
    }
    let after_desig = &after_ws[idx..];
    let ws_before_punct = after_desig.len() - after_desig.trim_start().len();
    let punct_tail = &after_desig[ws_before_punct..];
    if !punct_tail
        .chars()
        .next()
        .is_some_and(|c| matches!(c, ':' | '-' | '.' | '—' | ')'))
    {
        return 0;
    }
    let after_punct = punct_tail.trim_start_matches([':', '-', '.', '—', ')', ' ']);
    trimmed.len() - after_punct.len()
}

fn find_marker_outside_backticks(s: &str, marker: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let m_bytes = marker.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let run = bytes[i..].iter().take_while(|&&b| b == b'`').count();
            let mut j = i + run;
            let mut closed = None;
            while j < bytes.len() {
                if bytes[j] == b'`' {
                    let close_run = bytes[j..].iter().take_while(|&&b| b == b'`').count();
                    if close_run == run {
                        closed = Some(j + close_run);
                        break;
                    }
                    j += close_run;
                } else {
                    j += 1;
                }
            }
            i = closed.unwrap_or(i + run);
            continue;
        }
        if bytes[i..].starts_with(m_bytes) {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn extract_chosen_option_from_line(trimmed: &str) -> Option<String> {
    let without_bullet = strip_list_marker(trimmed).unwrap_or(trimmed);
    let clean = without_bullet
        .trim_start_matches('*')
        .trim_start_matches('_')
        .trim_start();
    let low = clean.to_ascii_lowercase();
    let after_key = low
        .strip_prefix("chosen option")
        .map(|r| &clean[clean.len() - r.len()..])?;
    let val = after_key
        .trim_start_matches('*')
        .trim_start_matches('_')
        .trim_start()
        .strip_prefix(':')?
        .trim()
        .trim_start_matches('*')
        .trim_start_matches('_')
        .trim();
    if val.is_empty() {
        return None;
    }
    let val_low = val.to_ascii_lowercase();
    let mut end = val.len();
    for sep in [", because", " because ", " — ", "—", " -- ", " - "] {
        if let Some(pos) = val_low.find(sep) {
            end = end.min(pos);
        }
    }
    let norm = normalize_option_key(val[..end].trim());
    (!norm.is_empty()).then_some(norm)
}

fn collect_chosen_options(body: &str) -> HashSet<String> {
    let mut chosen = HashSet::new();
    let mut fence_state: Option<(u8, usize)> = None;
    for line in body.lines() {
        let trimmed = line.trim();
        let was_in_fence = fence_state.is_some();
        update_fence_state(trimmed, &mut fence_state);
        if was_in_fence || fence_state.is_some() || trimmed.is_empty() {
            continue;
        }
        if let Some(norm) = extract_chosen_option_from_line(trimmed) {
            if let Some((desig, stripped)) = split_option_designator_prefix(&norm) {
                chosen.insert(desig.to_string());
                chosen.insert(stripped.to_string());
            }
            chosen.insert(norm);
        }
    }
    chosen
}

fn split_list_item_label_and_rationale(item: &str) -> (String, String) {
    let trimmed = item.trim();
    for marker in ["**", "__"] {
        if let Some(rest) = trimmed.strip_prefix(marker)
            && let Some(end) = find_marker_outside_backticks(rest, marker)
        {
            let label = rest[..end]
                .trim()
                .trim_end_matches([':', '.', '—', '-'])
                .trim();
            let rationale = rest[end + marker.len()..]
                .trim()
                .trim_start_matches([':', '—', '-'])
                .trim();
            if !label.is_empty() {
                return (label.to_string(), rationale.to_string());
            }
        }
    }
    let search_from = option_designator_prefix_len(trimmed);
    let tail = &trimmed[search_from..];
    for sep in [": ", " — ", "—", " - "] {
        if let Some(rel_pos) = tail.find(sep) {
            let split_at = search_from + rel_pos;
            let l = trimmed[..split_at].trim().trim_end_matches('.').trim();
            let right = &trimmed[split_at + sep.len()..];
            if !l.is_empty() && l.chars().count() <= 120 {
                return (l.to_string(), right.trim().to_string());
            }
        }
    }
    (trimmed.to_string(), String::new())
}

fn is_good_or_neutral_madr_bullet(trimmed: &str) -> bool {
    let clean = strip_list_marker(trimmed)
        .unwrap_or(trimmed)
        .trim_start_matches('*')
        .trim_start_matches('_')
        .trim_start()
        .to_ascii_lowercase();
    ["good,", "good:", "neutral,", "neutral:", "pro:", "pros:"]
        .iter()
        .any(|p| clean.starts_with(p))
}

fn extract_madr_bad_reason(trimmed: &str) -> Option<String> {
    let clean = strip_list_marker(trimmed)
        .unwrap_or(trimmed)
        .trim_start_matches('*')
        .trim_start_matches('_')
        .trim_start();
    let low = clean.to_ascii_lowercase();
    for prefix in ["bad, because ", "bad, ", "bad:", "con:", "cons:"] {
        if low.starts_with(prefix) {
            let rest = clean[prefix.len()..].trim();
            if !rest.is_empty() {
                return Some(rest.to_string());
            }
        }
    }
    None
}

fn has_explicit_rejection_verdict(rationale: &str) -> bool {
    let low = rationale.trim().to_ascii_lowercase();
    if low.is_empty() {
        return false;
    }
    let opening = low.split(['.', ';', '\n']).next().unwrap_or("").trim();
    const VERDICTS: [&str; 7] = [
        "rejected",
        "not chosen",
        "ruled out",
        "declined",
        "abandoned",
        "dismissed",
        "deferred",
    ];
    VERDICTS.iter().any(|v| opening.starts_with(v))
        || low.ends_with("rejected.")
        || low.ends_with("rejected")
        || low.contains(". rejected")
        || opening.contains("— rejected")
        || opening.contains("- rejected")
        || opening.contains("(rejected")
}

const NON_REJECTED_TAGS: [&str; 16] = [
    "(chosen)", "[chosen]", "(selected)", "[selected]", "(adopted)", "[adopted]",
    "(accepted)", "[accepted]", "(shipped)", "[shipped]", "(implemented)", "[implemented]",
    "(kept)", "[kept]", "(current)", "[current]",
];

fn label_has_non_rejected_tag(label: &str) -> bool {
    let low = label.to_ascii_lowercase();
    NON_REJECTED_TAGS.iter().any(|t| low.contains(t))
}

fn rationale_starts_with_non_rejected_tag(rationale: &str) -> bool {
    let low = rationale.trim().to_ascii_lowercase();
    NON_REJECTED_TAGS.iter().any(|t| low.starts_with(t))
}

fn opening_clause_is_shipped_or_chosen(rationale: &str) -> bool {
    let low = rationale.trim().to_ascii_lowercase();
    if low.is_empty() || has_explicit_rejection_verdict(&low) {
        return false;
    }
    let opening = low.split(['.', ';', '\n']).next().unwrap_or("").trim();
    let shipped_phrase = [
        "shipped regardless",
        "also shipped",
        "kept regardless",
        "retained regardless",
    ]
    .iter()
    .any(|phrase| opening.contains(phrase));
    if shipped_phrase {
        return true;
    }
    ["chosen", "selected", "adopted", "accepted", "implemented", "shipped"]
        .iter()
        .any(|lead| {
            opening.strip_prefix(lead).is_some_and(|rest| {
                rest.is_empty() || !rest.chars().next().is_some_and(char::is_alphanumeric)
            })
        })
}

fn matches_chosen_set(label: &str, chosen: &HashSet<String>) -> bool {
    if chosen.is_empty() {
        return false;
    }
    let norm = normalize_option_key(label);
    chosen.contains(&norm)
        || split_option_designator_prefix(&norm)
            .is_some_and(|(desig, stripped)| chosen.contains(desig) || chosen.contains(stripped))
}

fn should_keep_option(opt: &ParsedRejectedOption, chosen: &HashSet<String>) -> bool {
    if opt.label.trim().is_empty()
        || label_has_non_rejected_tag(&opt.label)
        || rationale_starts_with_non_rejected_tag(&opt.rationale)
        || matches_chosen_set(&opt.label, chosen)
        || matches_chosen_set(&opt.match_text, chosen)
        || opening_clause_is_shipped_or_chosen(&opt.rationale)
    {
        return false;
    }
    if matches!(
        opt.section_kind,
        AltSectionKind::NeutralMadrConsidered | AltSectionKind::NeutralMadrProsCons
    ) && chosen.is_empty()
    {
        return has_explicit_rejection_verdict(&opt.rationale);
    }
    true
}

fn flush_option(acc: &mut Option<DraftOptionAcc>, out: &mut Vec<ParsedRejectedOption>) {
    if let Some(done) = acc.take() {
        out.push(done.finalize());
    }
}

fn process_alternatives_line(line: &str, state: &mut ParseLoopState) {
    let trimmed = line.trim();
    let was_in_fence = state.fence_state.is_some();
    update_fence_state(trimmed, &mut state.fence_state);
    if was_in_fence || state.fence_state.is_some() {
        return;
    }
    if is_stored_metadata_trailer_line(line) {
        flush_option(&mut state.current, &mut state.raw_options);
        state.section = None;
        return;
    }
    if let Some((level, heading)) = parse_atx_heading(trimmed) {
        if level <= 2 {
            flush_option(&mut state.current, &mut state.raw_options);
            state.section = (level == 2)
                .then(|| classify_alternatives_h2(heading))
                .flatten();
            return;
        }
        if level == 3
            && let Some(kind) = state.section
        {
            flush_option(&mut state.current, &mut state.raw_options);
            let clean = heading.trim();
            if !clean.is_empty() {
                state.current = Some(DraftOptionAcc {
                    label: clean.to_string(),
                    generic_summary: None,
                    rationale_parts: Vec::new(),
                    bad_parts: Vec::new(),
                    section_kind: kind,
                    is_h3: true,
                    base_indent: 0,
                });
            }
            return;
        }
    }
    let Some(kind) = state.section else {
        return;
    };
    if trimmed.is_empty()
        || trimmed.starts_with('|')
        || is_horizontal_rule(trimmed)
        || extract_chosen_option_from_line(trimmed).is_some()
    {
        if !state.current.as_ref().is_some_and(|c| c.is_h3) {
            flush_option(&mut state.current, &mut state.raw_options);
        }
        return;
    }
    process_alternatives_body_line(line, trimmed, kind, state);
}

fn process_alternatives_body_line(
    line: &str,
    trimmed: &str,
    kind: AltSectionKind,
    state: &mut ParseLoopState,
) {
    if let Some(cur) = state.current.as_mut()
        && cur.is_h3
    {
        if let Some(bad) = extract_madr_bad_reason(trimmed) {
            cur.bad_parts.push(bad);
        } else if !is_good_or_neutral_madr_bullet(trimmed) {
            let text = strip_list_marker(trimmed).unwrap_or(trimmed).to_string();
            if cur.generic_summary.is_none()
                && is_generic_option_heading(&cur.label)
                && !has_explicit_rejection_verdict(&text)
                && !opening_clause_is_shipped_or_chosen(&text)
            {
                cur.generic_summary = Some(text.clone());
            }
            cur.rationale_parts.push(text);
        }
        return;
    }
    let indent = line_indent_columns(line);
    let starts_top_level_item = state
        .current
        .as_ref()
        .is_none_or(|cur| indent <= cur.base_indent);
    if indent <= 3
        && starts_top_level_item
        && let Some(item_text) = strip_list_marker(trimmed)
    {
        flush_option(&mut state.current, &mut state.raw_options);
        let (label, rationale) = split_list_item_label_and_rationale(item_text);
        let mut rationale_parts = Vec::new();
        if !rationale.is_empty() {
            rationale_parts.push(rationale);
        }
        state.current = Some(DraftOptionAcc {
            label,
            generic_summary: None,
            rationale_parts,
            bad_parts: Vec::new(),
            section_kind: kind,
            is_h3: false,
            base_indent: indent,
        });
        return;
    }
    if let Some(cur) = state.current.as_mut()
        && (indent > cur.base_indent || strip_list_marker(trimmed).is_none())
    {
        cur.rationale_parts
            .push(strip_list_marker(trimmed).unwrap_or(trimmed).to_string());
    }
}

fn dedup_and_filter_options(
    raw_options: Vec<ParsedRejectedOption>,
    chosen: &HashSet<String>,
) -> Vec<ParsedRejectedOption> {
    let mut by_key: HashMap<String, usize> = HashMap::new();
    let mut deduped: Vec<ParsedRejectedOption> = Vec::new();
    for opt in raw_options {
        if !should_keep_option(&opt, chosen) {
            continue;
        }
        let norm = normalize_option_key(&opt.label);
        let key = strip_option_number_prefix(&norm)
            .unwrap_or(norm.as_str())
            .to_string();
        if let Some(&idx) = by_key.get(&key) {
            let prefer_new = opt.section_kind == AltSectionKind::NeutralMadrProsCons
                && deduped[idx].section_kind == AltSectionKind::NeutralMadrConsidered;
            if prefer_new {
                deduped[idx] = opt;
            }
        } else if deduped.len() < MAX_OPTIONS_PER_ADR {
            by_key.insert(key, deduped.len());
            deduped.push(opt);
        }
    }
    deduped
}

/// Extract deduplicated, non-chosen rejected options from a raw ADR Markdown body outside
/// fenced code blocks (`ADR-20261227-EB62D3`).
pub(crate) fn extract_rejected_options_from_body(body: &str) -> Vec<ParsedRejectedOption> {
    let chosen = collect_chosen_options(body);
    let mut state = ParseLoopState {
        section: None,
        current: None,
        fence_state: None,
        raw_options: Vec::new(),
    };
    for line in body.lines() {
        process_alternatives_line(line, &mut state);
    }
    flush_option(&mut state.current, &mut state.raw_options);
    dedup_and_filter_options(state.raw_options, &chosen)
}
