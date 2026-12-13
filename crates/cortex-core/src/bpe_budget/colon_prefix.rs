//! Balanced delimiter inspection, colon-label extraction, and bounded intro compaction helpers
//! shared across clause extraction and sentence-level distillation.

#![forbid(unsafe_code)]

/// Byte cap for the compact intro prefix carried by subsequent children of a medium-length intro.
pub(super) const COMPACT_INTRO_MAX_BYTES: usize = 68;

pub(super) fn has_balanced_backticks(s: &str) -> bool {
    s.bytes().filter(|&b| b == b'`').count() % 2 == 0
}

pub(super) fn has_balanced_delimiters(s: &str) -> bool {
    if !has_balanced_backticks(s) {
        return false;
    }
    let mut paren_depth = 0i32;
    let mut bracket_depth = 0i32;
    let mut brace_depth = 0i32;
    let mut in_bt = false;
    for ch in s.chars() {
        if ch == '`' {
            in_bt = !in_bt;
            continue;
        }
        if in_bt {
            continue;
        }
        match ch {
            '(' => paren_depth += 1,
            ')' => {
                paren_depth -= 1;
                if paren_depth < 0 {
                    return false;
                }
            }
            '[' => bracket_depth += 1,
            ']' => {
                bracket_depth -= 1;
                if bracket_depth < 0 {
                    return false;
                }
            }
            '{' => brace_depth += 1,
            '}' => {
                brace_depth -= 1;
                if brace_depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    paren_depth == 0 && bracket_depth == 0 && brace_depth == 0
}

pub(super) fn extract_short_colon_prefix_bounded(clean: &str, max_len: usize) -> Option<String> {
    let (prefix, _) = clean.split_once(": ")?;
    let trimmed = prefix.trim();
    if !trimmed.is_empty() && trimmed.len() <= max_len && has_balanced_delimiters(trimmed) {
        Some(format!("{trimmed}:"))
    } else {
        None
    }
}

pub(super) fn extract_short_colon_prefix(clean: &str) -> Option<String> {
    extract_short_colon_prefix_bounded(clean, 96)
}

/// Nearest short `Label:` heading a clause's first sentence, skipping leading intro segments
/// (an `> max_len && <= 260 B` nested intro or a compact `"...:"` intro prefix) so a nested child
/// keeps its own label when a later sentence is chosen. When a leading intro carries no nested
/// child label of its own, falls back to its bounded compact prefix so later sentences retain
/// their parent subject instead of dangling pronouns.
/// Separators are `": "` outside backticks and parentheses/brackets.
pub(super) fn nearest_colon_label_bounded(s0: &str, max_len: usize) -> Option<String> {
    let bytes = s0.as_bytes();
    let (mut in_bt, mut depth, mut start) = (false, 0usize, 0usize);
    let mut fallback_intro: Option<&str> = None;
    for (idx, ch) in s0.char_indices() {
        match ch {
            '`' => in_bt = !in_bt,
            '(' | '[' | '{' if !in_bt => depth += 1,
            ')' | ']' | '}' if !in_bt => depth = depth.saturating_sub(1),
            ':' if !in_bt && depth == 0 && bytes.get(idx + 1) == Some(&b' ') => {
                let seg = s0[start..idx].trim();
                let is_intro = seg.ends_with("...") || (seg.len() > max_len && seg.len() <= 260);
                if !is_intro {
                    if !seg.is_empty() && seg.len() <= max_len && has_balanced_delimiters(seg) {
                        return Some(format!("{seg}:"));
                    }
                    break;
                }
                if start == 0 && fallback_intro.is_none() && has_balanced_delimiters(seg) {
                    fallback_intro = Some(seg);
                }
                start = idx + 2;
            }
            _ => {}
        }
    }
    if let Some(intro) = fallback_intro {
        let with_colon = format!("{intro}:");
        let compact = if intro.ends_with("...") {
            with_colon
        } else {
            compact_intro_prefix(&with_colon)
        };
        if compact.len() <= max_len + 1 && has_balanced_delimiters(&compact) {
            return Some(compact);
        }
    }
    None
}

/// Compact a medium-length colon intro (`"Permit ... hold simultaneously:"`) to a word-boundary
/// prefix of at most [`COMPACT_INTRO_MAX_BYTES`] ending in `"...:"`, cutting strictly at whitespace
/// outside backticks and balanced delimiters (`(...)`, `[...]`, `{...}`) so an unclosed opener
/// never disables sentence splitting or child-label recovery downstream. Returns the intro
/// unchanged when it is already short or has no safe cut point.
pub(super) fn compact_intro_prefix(intro: &str) -> String {
    let body = intro.trim_end_matches(':').trim_end();
    if body.len() <= COMPACT_INTRO_MAX_BYTES {
        return intro.to_string();
    }
    let mut in_bt = false;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut cut = None;
    for (idx, ch) in body.char_indices() {
        if idx > COMPACT_INTRO_MAX_BYTES {
            break;
        }
        match ch {
            '`' => in_bt = !in_bt,
            '(' if !in_bt => paren_depth += 1,
            ')' if !in_bt => paren_depth = paren_depth.saturating_sub(1),
            '[' if !in_bt => bracket_depth += 1,
            ']' if !in_bt => bracket_depth = bracket_depth.saturating_sub(1),
            '{' if !in_bt => brace_depth += 1,
            '}' if !in_bt => brace_depth = brace_depth.saturating_sub(1),
            _ if ch.is_whitespace()
                && !in_bt
                && paren_depth == 0
                && bracket_depth == 0
                && brace_depth == 0 =>
            {
                cut = Some(idx);
            }
            _ => {}
        }
    }
    match cut.map(|idx| body[..idx].trim_end_matches([',', ';', ' '])) {
        Some(prefix) if !prefix.is_empty() => format!("{prefix}...:"),
        _ => intro.to_string(),
    }
}

/// If `clause` starts with a `<= 260 B` balanced colon intro (`"intro: rest"`) that compacts to a
/// strictly shorter prefix, return `Some(format!("{compact} {rest}"))` so an oversized
/// single-sentence clause can fit cleanly without mid-sentence truncation.
pub(super) fn compact_leading_intro_clause(clause: &str) -> Option<String> {
    let bytes = clause.as_bytes();
    let (mut in_bt, mut depth) = (false, 0usize);
    for (idx, ch) in clause.char_indices() {
        if idx > 260 {
            return None;
        }
        match ch {
            '`' => in_bt = !in_bt,
            '(' | '[' | '{' if !in_bt => depth += 1,
            ')' | ']' | '}' if !in_bt => depth = depth.saturating_sub(1),
            ':' if !in_bt && depth == 0 && bytes.get(idx + 1) == Some(&b' ') => {
                let seg = clause[..idx].trim();
                let rest = clause[idx + 2..].trim();
                if seg.len() <= COMPACT_INTRO_MAX_BYTES
                    || seg.ends_with("...")
                    || rest.is_empty()
                    || !has_balanced_delimiters(seg)
                {
                    return None;
                }
                let with_colon = format!("{seg}:");
                let compact = compact_intro_prefix(&with_colon);
                if compact.len() < with_colon.len() {
                    return Some(format!("{compact} {rest}"));
                }
                return None;
            }
            _ => {}
        }
    }
    None
}

pub(super) fn is_substantive_orphan_colon_label(label: &str) -> bool {
    let stripped = label.trim().trim_end_matches(':').trim_end();
    stripped.len() >= 40 && stripped.split_whitespace().count() >= 6
}

/// Finalize a dangling colon-ending prose or introducer clause without ever emitting a trailing `:`.
/// Returns `None` for short header-like fragments (`< min_bytes`) that lack standalone meaning.
pub(super) fn finalize_colon_clause(raw: &str, min_bytes: usize) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches(':').trim_end();
    if trimmed.len() < min_bytes {
        return None;
    }
    if trimmed.ends_with(['.', '!', '?', '。', '！', '？']) {
        Some(trimmed.to_string())
    } else {
        Some(format!("{trimmed}."))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_intro_prefix_is_bounded_and_backtick_safe() {
        let intro = "Permit `invoke_subagent` to bypass prompt-text governance-CLI and inline-suppression string scanning strictly when ALL of the following conditions hold simultaneously:";
        let c = compact_intro_prefix(intro);
        assert!(c.ends_with("...:") && c.len() <= COMPACT_INTRO_MAX_BYTES + 4, "{c}");
        assert_eq!(c.matches('`').count() % 2, 0, "unbalanced backticks: {c}");
        let ticked = format!(
            "Run `{}` before every release when ALL gates hold:",
            "a b ".repeat(30)
        );
        let c = compact_intro_prefix(&ticked);
        assert_eq!(c.matches('`').count() % 2, 0, "unbalanced backticks: {c}");
        assert_eq!(compact_intro_prefix("Short intro:"), "Short intro:");
    }

    #[test]
    fn nearest_colon_label_skips_intro_segments_and_recovers_long_intro_subject() {
        let full = "Permit `invoke_subagent` to bypass prompt-text governance-CLI and inline-suppression string scanning strictly when ALL of the following conditions hold simultaneously: Zero Conflicting / Duplicate Aliases (Global `invoke_subagent` Invariant): Normalize every key.";
        assert_eq!(
            nearest_colon_label_bounded(full, 80).as_deref(),
            Some("Zero Conflicting / Duplicate Aliases (Global `invoke_subagent` Invariant):")
        );
        let compact = "Permit `invoke_subagent` to bypass prompt-text...: Exact Untrimmed `TypeName`: `typename` is present.";
        assert_eq!(
            nearest_colon_label_bounded(compact, 80).as_deref(),
            Some("Exact Untrimmed `TypeName`:")
        );
        // 81..=100 B plain intro skips cleanly to the child's own short label.
        let mid_intro = "To prevent flag smuggling, error-oracle secret leaks, and shell-vs-script classifier drift: Strict Pre-Subcommand (`is_cli_flag`): Enforce strict predicates.";
        assert_eq!(
            nearest_colon_label_bounded(mid_intro, 80).as_deref(),
            Some("Strict Pre-Subcommand (`is_cli_flag`):")
        );
        // Long intro with no nested child label falls back to its compact prefix so later sentences
        // retain their subject instead of emitting a dangling pronoun.
        let adr26 = "Zero-Egress Static Template & Explicit `DOC-07` Drift-Lock Upgrade Boundary (`profiles/.srt-settings.json` & `.container-use/environment.json`): Narrow canonical tracked files.";
        let recovered = nearest_colon_label_bounded(adr26, 80).expect("recovered intro label");
        assert!(
            recovered.starts_with("Zero-Egress Static Template") && recovered.ends_with("...:"),
            "unexpected recovered label: {recovered}"
        );
        assert!(recovered.len() <= 81 && has_balanced_delimiters(&recovered));

        assert_eq!(
            nearest_colon_label_bounded("Label: body: more.", 80).as_deref(),
            Some("Label:")
        );
        assert_eq!(nearest_colon_label_bounded("Run `a: b` now (e.g.: x).", 80), None);
        assert_eq!(nearest_colon_label_bounded("No label here.", 80), None);
        assert_eq!(
            nearest_colon_label_bounded("Step 1) Permit invoke_subagent...: Child Label: Body.", 80)
                .as_deref(),
            Some("Child Label:")
        );
        assert_eq!(nearest_colon_label_bounded("Broken): Body.", 80), None);
        // Braced `{key: val}` inside an intro must not prematurely terminate colon scanning.
        assert_eq!(
            nearest_colon_label_bounded(
                "Validate payload {key: val} before write: Target Label: Body.",
                80
            )
            .as_deref(),
            Some("Validate payload {key: val} before write:")
        );
        let long_braced = "Validate strict envelope payload {key: val, mode: strict} before persisting any state transitions across workspaces: Enforce globally.";
        let compacted = compact_leading_intro_clause(long_braced).expect("compact braced intro");
        assert!(
            compacted.ends_with("Enforce globally.") && has_balanced_delimiters(&compacted),
            "braced intro must compact cleanly without splitting inside braces: {compacted}"
        );
    }

    #[test]
    fn compact_intro_prefix_preserves_balanced_delimiters() {
        let intros = [
            "Human '/dev/tty' Merge Resolution Contract ('--resolve <REL_PATH>' + '--accept-local' or '--accept-upstream' flags for verified offline merges):",
            "Enforce tiered validation across workspace paths [Tier-1 protected, Tier-2A grant-gated, Tier-3 open] before running mutations:",
            "Validate strict envelope fields {nonce, active_decisions, revoked_decisions, code_symbols} under every token budget ceiling:",
            "Permit `invoke_subagent` with nested metadata (group [alpha {beta, gamma}] and extra context) when all conditions hold:",
        ];
        for intro in intros {
            let c = compact_intro_prefix(intro);
            assert!(c.ends_with("...:"), "long intro should compact cleanly: {c}");
            assert_eq!(c.matches('`').count() % 2, 0, "unbalanced backticks: {c}");
            assert_eq!(c.matches('(').count(), c.matches(')').count(), "unbalanced parens: {c}");
            assert_eq!(c.matches('[').count(), c.matches(']').count(), "unbalanced brackets: {c}");
            assert_eq!(c.matches('{').count(), c.matches('}').count(), "unbalanced braces: {c}");
        }
        let unclosed_at_zero = format!("({} still open before colon):", "word ".repeat(30));
        let fallback = compact_intro_prefix(&unclosed_at_zero);
        assert_eq!(fallback, unclosed_at_zero);
        assert_eq!(fallback.matches('(').count(), fallback.matches(')').count());
    }
}
