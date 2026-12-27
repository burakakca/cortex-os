//! Authorized bracketed/parenthetical UID affix stripping, Stage-5 O(1) exact-duplicate lookup,
//! and negation-safe canonical unit-normalized verbatim equivalence (`ADR-0015` §1,
//! `ADR-20261223-BF2BA3` §2, `#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use super::prefilter::{
    exact_dedup_hash, is_diff_json_or_stack_line, split_raw_sentences_for_ingest,
};
use super::prefilter_structural::{
    is_colon_terminated_label, is_markdown_atx_heading, is_structural_non_prose_line,
    strip_leading_markdown_prefix,
};
use super::units::{
    CanonicalUnitParam, canonicalize_units_for_verbatim_eq, extract_canonical_unit_params,
    unit_params_conflict,
};
use crate::rcu::ActiveSnapshot;
use crate::util::normalize_unicode_lower;

const MAX_UID_TOKEN_BYTES: usize = 64;
const MAX_CONSTITUENT_BODY_BYTES: usize = 2048;

fn is_bracketed_uid_token(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    (2..=MAX_UID_TOKEN_BYTES).contains(&bytes.len())
        && bytes[0].is_ascii_alphabetic()
        && bytes.contains(&b'-')
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Parse an optional leading bracketed governance UID prefix (`[AX-001]: ...`, `[AX-001] ...`,
/// `[AX-001]：...`, `**[AX-001]:** ...`, `**[AX-001]**: ...`, `**[AX-001]：**...`, or
/// `**[AX-001]** ...`, optionally preceded by a Markdown list/blockquote prefix). Returns
/// `Some((uid_token, remainder))` when syntax matches and `remainder` is non-empty.
pub(crate) fn strip_leading_bracketed_uid_prefix(text: &str) -> Option<(&str, &str)> {
    let (s, _) = strip_leading_markdown_prefix(text.trim_start());
    let (has_open_bold, after_bold) = match s.strip_prefix("**") {
        Some(rest) => (true, rest),
        None => (false, s),
    };
    let after_open = after_bold.strip_prefix('[')?;
    let close_idx = after_open.find(']')?;
    let uid_tok = &after_open[..close_idx];
    if !is_bracketed_uid_token(uid_tok) {
        return None;
    }
    let after_close = &after_open[close_idx + 1..];
    let (after_delim, require_ws) = if has_open_bold {
        if let Some(rest) = after_close
            .strip_prefix("：**")
            .or_else(|| after_close.strip_prefix("**："))
        {
            (rest, false)
        } else {
            let rest = after_close
                .strip_prefix(":**")
                .or_else(|| after_close.strip_prefix("**:"))
                .or_else(|| after_close.strip_prefix("**"))?;
            (rest, true)
        }
    } else if let Some(rest) = after_close.strip_prefix('：') {
        (rest, false)
    } else if let Some(rest) = after_close.strip_prefix(':') {
        (rest, true)
    } else {
        (after_close, true)
    };
    if require_ws && !after_delim.starts_with(char::is_whitespace) {
        return None;
    }
    let remainder = after_delim.trim();
    (!remainder.is_empty()).then_some((uid_tok, remainder))
}

fn split_single_trailing_period(s: &str) -> (&str, Option<&str>) {
    for (single, doubled) in [
        (".", ".."),
        ("。", "。。"),
        ("।", "।।"),
        ("։", "։։"),
        ("።", "።።"),
    ] {
        if s.ends_with(single) && !s.ends_with(doubled) {
            return (s[..s.len() - single.len()].trim_end(), Some(single));
        }
    }
    (s, None)
}

/// Parse an optional trailing governance UID citation (`... (RULE-001).`, ``... (`RULE-001`).``,
/// `... **(RULE-001)**.`, `... (**RULE-001**).`, `... [RULE-001].`, or fullwidth
/// `...（RULE-001）。`), strictly pairing matching delimiters from the right and requiring preceding
/// whitespace for ASCII `(...)` / `[...]` so code calls such as `foo(RULE-001)` are never
/// stripped. Returns `Some((uid_token, remainder, trailing_period))`.
pub(crate) fn strip_trailing_uid_citation(text: &str) -> Option<(&str, &str, Option<&str>)> {
    let (raw_body, trailing_period) = split_single_trailing_period(text.trim());
    let (body, outer_bold) = match raw_body.strip_suffix("**") {
        Some(stripped) => (stripped, true),
        None => (raw_body, false),
    };
    let (open, close_len, require_ws) = if body.ends_with(')') {
        ('(', 1usize, true)
    } else if body.ends_with(']') {
        ('[', 1usize, true)
    } else if body.ends_with('）') {
        ('（', '）'.len_utf8(), false)
    } else {
        return None;
    };
    let before_close = &body[..body.len() - close_len];
    let open_idx = before_close.rfind(open)?;
    let raw_inner = before_close[open_idx + open.len_utf8()..].trim();
    let unbold_inner = raw_inner
        .strip_prefix("**")
        .and_then(|s| s.strip_suffix("**"))
        .unwrap_or(raw_inner)
        .trim();
    let uid_tok = unbold_inner
        .strip_prefix('`')
        .and_then(|s| s.strip_suffix('`'))
        .unwrap_or(unbold_inner)
        .trim();
    if !is_bracketed_uid_token(uid_tok) {
        return None;
    }
    let before_open = if outer_bold {
        body[..open_idx].strip_suffix("**")?
    } else {
        &body[..open_idx]
    };
    if require_ws && !before_open.ends_with(char::is_whitespace) {
        return None;
    }
    let remainder = before_open.trim();
    (!remainder.is_empty()).then_some((uid_tok, remainder, trailing_period))
}

/// Authorize a parsed bracketed or parenthetical UID tag strictly against `target_uid`
/// (`ADR-0015` §1, `ADR-20261223-BF2BA3` §2): accepts only an exact case-insensitive match to the
/// live candidate's `uid`, unconditionally rejecting semantic, negation, scope, or unit tags.
#[inline]
pub(crate) fn is_authorized_uid_prefix_for_target(tag_uid: &str, target_uid: &str) -> bool {
    tag_uid.eq_ignore_ascii_case(target_uid)
}

/// Strip an authorized leading `[UID]:` prefix and/or authorized trailing `(UID)`/`[UID]`/`（UID）`
/// citation strictly matching `target_uid`, returning `Some(stripped)` when at least one affix was
/// removed and the remainder is non-empty.
pub(crate) fn strip_authorized_uid_affixes_for_target<'a>(
    text: &'a str,
    target_uid: &str,
) -> Option<&'a str> {
    let mut cur = text;
    let mut changed = false;
    if let Some((tag_uid, stripped)) = strip_leading_bracketed_uid_prefix(cur)
        && is_authorized_uid_prefix_for_target(tag_uid, target_uid)
    {
        cur = stripped;
        changed = true;
    }
    if let Some((tag_uid, stripped, _)) = strip_trailing_uid_citation(cur)
        && is_authorized_uid_prefix_for_target(tag_uid, target_uid)
    {
        cur = stripped;
        changed = true;
    }
    (changed && !cur.is_empty()).then_some(cur)
}

/// Stage-5 O(1) exact live-body duplicate lookup via RCU snapshot, supporting exact raw matches
/// plus authorized leading `[UID]:` and/or trailing `(UID)`/`[UID]`/`（UID）` citations without
/// weakening target-UID authorization or burning neural passes on period-terminated live rules.
pub(super) fn find_live_exact_body_duplicate_with_uid_affixes(
    live_snap: &ActiveSnapshot,
    namespace: &str,
    raw_display: &str,
    dedup_hex: &str,
    norm_raw: &str,
) -> Option<String> {
    if let Some(matched_uid) =
        live_snap.find_live_exact_body_duplicate(namespace, dedup_hex, norm_raw)
    {
        return Some(matched_uid);
    }
    let try_authorized = |cand: &str, tags: &[&str]| -> Option<String> {
        let hex = exact_dedup_hash(namespace, cand);
        let norm = normalize_unicode_lower(cand);
        let matched = live_snap.find_live_exact_body_duplicate(namespace, &hex, &norm)?;
        tags.iter()
            .all(|t| is_authorized_uid_prefix_for_target(t, &matched))
            .then_some(matched)
    };
    let try_trailing = |text: &str, lead_tag: Option<&str>| -> Option<String> {
        let (trail_tag, rem, period_opt) = strip_trailing_uid_citation(text)?;
        let tags: Vec<&str> = lead_tag.into_iter().chain(std::iter::once(trail_tag)).collect();
        if let Some(uid) = try_authorized(rem, &tags) {
            return Some(uid);
        }
        if let Some(period) = period_opt
            && !rem.ends_with(['.', '。', '।', '։', '።', '!', '！', '?', '？', '؟'])
        {
            let restored = format!("{rem}{period}");
            return try_authorized(&restored, &tags);
        }
        None
    };
    if let Some((lead_tag, stripped)) = strip_leading_bracketed_uid_prefix(raw_display) {
        if let Some(uid) = try_authorized(stripped, &[lead_tag]) {
            return Some(uid);
        }
        if let Some(uid) = try_trailing(stripped, Some(lead_tag)) {
            return Some(uid);
        }
    }
    try_trailing(raw_display, None)
}

/// Return `true` strictly for compact, single-line plain-prose multi-sentence rule bodies with
/// zero Markdown list/blockquote prefixes, headings, labels, fences, or structural non-prose
/// lines so multi-line anti-pattern examples (under bullets, numbered lists, bold captions,
/// colon labels, or blockquotes) can never silently `DropDuplicate`.
fn is_plain_multi_sentence_rule_body(body: &str) -> bool {
    let trimmed = body.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_CONSTITUENT_BODY_BYTES
        || trimmed.contains('\n')
        || trimmed == "---"
        || trimmed.contains("```")
        || trimmed.contains("~~~")
        || is_markdown_atx_heading(trimmed)
        || is_colon_terminated_label(trimmed)
        || is_diff_json_or_stack_line(trimmed)
        || is_structural_non_prose_line(trimmed)
    {
        return false;
    }
    let (unprefixed, had_blockquote) = strip_leading_markdown_prefix(trimmed);
    !had_blockquote && unprefixed.len() == trimmed.len()
}

pub(crate) fn is_unit_normalized_verbatim_match_with_mode(
    canonical_sentence: &str,
    event_units: &[CanonicalUnitParam],
    title: &str,
    body: &str,
    allow_constituent_sentences: bool,
) -> bool {
    let title = title.trim();
    let body = body.trim();
    let combined = if !title.is_empty() && !body.is_empty() {
        let clean_title = if title.ends_with('.') && !title.ends_with("..") {
            title.strip_suffix('.').unwrap_or(title).trim_end()
        } else {
            title
        };
        Some(format!("{clean_title}. {body}"))
    } else {
        None
    };
    let cand_text: &str = match (&combined, body.is_empty(), title.is_empty()) {
        (Some(c), _, _) => c.as_str(),
        (None, false, _) => body,
        (None, true, false) => title,
        (None, true, true) => return false,
    };
    // Enforce candidate-wide unit parity (title + body) matching `route_ugate_v2` so a unit
    // constraint in `title` or another sentence can never be silently dropped (`ADR-0015` §1).
    if unit_params_conflict(event_units, &extract_canonical_unit_params(cand_text)) {
        return false;
    }
    if !body.is_empty() {
        if canonical_sentence == canonicalize_units_for_verbatim_eq(body)
            || combined
                .as_deref()
                .is_some_and(|c| canonical_sentence == canonicalize_units_for_verbatim_eq(c))
        {
            return true;
        }
        if allow_constituent_sentences && is_plain_multi_sentence_rule_body(body) {
            let sentences = split_raw_sentences_for_ingest(body);
            if (2..=16).contains(&sentences.len()) {
                return sentences
                    .iter()
                    .any(|(seg_raw, _)| canonical_sentence == canonicalize_units_for_verbatim_eq(seg_raw));
            }
        }
        false
    } else {
        canonical_sentence == canonicalize_units_for_verbatim_eq(title)
    }
}

#[cfg(test)]
pub(crate) fn is_unit_normalized_verbatim_match(
    canonical_sentence: &str,
    event_units: &[CanonicalUnitParam],
    title: &str,
    body: &str,
) -> bool {
    is_unit_normalized_verbatim_match_with_mode(canonical_sentence, event_units, title, body, true)
}

/// Evaluate canonical unit-normalized verbatim equivalence against a live node (`cand_uid`,
/// `title`, `body`), also matching inputs carrying an authorized leading `[UID]:` prefix and/or
/// trailing `(UID)`/`[UID]`/`（UID）` citation without stripping semantic/negation tags or
/// weakening `ADR-0015` §1 unit and polarity checks. Set `allow_constituent_sentences = false`
/// for `NodeType::Decision` ADRs so prose sections are never matched sentence-by-sentence.
pub(crate) fn is_unit_normalized_verbatim_match_for_uid(
    sentence: &str,
    cand_uid: &str,
    title: &str,
    body: &str,
    allow_constituent_sentences: bool,
) -> bool {
    let raw_units = extract_canonical_unit_params(sentence);
    let raw_canon = canonicalize_units_for_verbatim_eq(sentence);
    if is_unit_normalized_verbatim_match_with_mode(
        &raw_canon,
        &raw_units,
        title,
        body,
        allow_constituent_sentences,
    ) {
        return true;
    }
    if let Some(stripped) = strip_authorized_uid_affixes_for_target(sentence, cand_uid) {
        let stripped_units = extract_canonical_unit_params(stripped);
        let stripped_canon = canonicalize_units_for_verbatim_eq(stripped);
        return is_unit_normalized_verbatim_match_with_mode(
            &stripped_canon,
            &stripped_units,
            title,
            body,
            allow_constituent_sentences,
        );
    }
    false
}
