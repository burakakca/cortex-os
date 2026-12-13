//! Structured normative ADR clause extraction (`## Decision` + `###` section tracking,
//! nested colon labels, delimiter-aware prose splitting) split from `bpe_budget.rs`.

#![forbid(unsafe_code)]

use super::sentence::{
    clean_clause_markdown, is_boilerplate_adr_bullet, is_bare_bullet_marker, is_decision_heading,
    is_markdown_table_or_rule, split_complete_sentences, strip_list_markers_deep,
};

#[derive(Debug, Clone)]
pub(super) struct StructuredClause {
    pub(super) orig_idx: usize,
    pub(super) section_idx: usize,
    pub(super) section_heading: String,
    pub(super) text: String,
}

/// Medium-length (101..=260 B) colon-ending introducer awaiting its indented children. Unlike a
/// short `LabelEntry`, the intro is prepended to EVERY direct child sibling (`child_indent`
/// records the first child's indent so deeper descendants fall through to the label stack),
/// preventing parent-label loss on 2- and 3-level nested colon lists. When no child ever claims
/// the intro (`child_indent: None`), it is finalized as a standalone clause on flush.
#[derive(Debug, Clone)]
struct PendingLongIntro {
    indent: usize,
    text: String,
    child_indent: Option<usize>,
}

#[derive(Debug, Clone)]
struct LabelEntry {
    indent: usize,
    label: String,
    has_children: bool,
    flush_if_orphan: bool,
}

#[inline]
fn leading_indent_width(raw_line: &str) -> usize {
    let mut width = 0usize;
    for ch in raw_line.chars() {
        match ch {
            ' ' => width += 1,
            '\t' => width += 2,
            _ => break,
        }
    }
    width
}

fn has_balanced_backticks(s: &str) -> bool {
    s.bytes().filter(|&b| b == b'`').count() % 2 == 0
}

fn has_balanced_delimiters(s: &str) -> bool {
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

fn extract_short_colon_prefix(clean: &str) -> Option<String> {
    extract_short_colon_prefix_bounded(clean, 96)
}

/// Nearest short `Label:` heading a clause's first sentence, skipping leading intro segments
/// (a full 101..=260 B nested intro, or a compact `"...:"` intro prefix) so a nested child keeps
/// its OWN label (`Zero Conflicting / Duplicate Aliases (...):`) when a later sentence is chosen.
/// Separators are `": "` outside backticks and parentheses.
pub(super) fn nearest_colon_label_bounded(s0: &str, max_len: usize) -> Option<String> {
    let bytes = s0.as_bytes();
    let (mut in_bt, mut depth, mut start) = (false, 0usize, 0usize);
    for (idx, ch) in s0.char_indices() {
        match ch {
            '`' => in_bt = !in_bt,
            '(' | '[' if !in_bt => depth += 1,
            ')' | ']' if !in_bt => depth = depth.saturating_sub(1),
            ':' if !in_bt && depth == 0 && bytes.get(idx + 1) == Some(&b' ') => {
                let seg = s0[start..idx].trim();
                let is_intro = seg.ends_with("...") || (seg.len() > 100 && seg.len() <= 260);
                if !is_intro {
                    return (!seg.is_empty() && seg.len() <= max_len && has_balanced_delimiters(seg))
                        .then(|| format!("{seg}:"));
                }
                start = idx + 2;
            }
            _ => {}
        }
    }
    None
}

/// Byte cap for the compact intro prefix carried by 2nd+ children of a medium-length intro.
const COMPACT_INTRO_MAX_BYTES: usize = 68;

/// Compact a medium-length colon intro (`"Permit ... hold simultaneously:"`) to a word-boundary
/// prefix of at most [`COMPACT_INTRO_MAX_BYTES`] ending in `"...:"`, cutting ONLY at whitespace
/// outside backticks and balanced delimiters (`(...)`, `[...]`, `{...}`) so an unclosed opener
/// never disables sentence splitting or child-label recovery downstream. Returns the intro
/// unchanged when it is already short or has no safe cut point.
fn compact_intro_prefix(intro: &str) -> String {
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

fn is_substantive_orphan_colon_label(label: &str) -> bool {
    let stripped = label.trim().trim_end_matches(':').trim_end();
    stripped.len() >= 40 && stripped.split_whitespace().count() >= 6
}

/// Finalize a dangling colon-ending prose or introducer clause without ever emitting a trailing `:`.
/// Returns `None` for short header-like fragments (`< min_bytes`) that lack standalone meaning.
fn finalize_colon_clause(raw: &str, min_bytes: usize) -> Option<String> {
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

fn push_structured_clause(
    out: &mut Vec<StructuredClause>,
    section_idx: usize,
    section_heading: &str,
    raw_text: String,
) {
    let trimmed = raw_text.trim();
    if trimmed.is_empty() {
        return;
    }
    let finalized = if trimmed.ends_with(':') {
        match finalize_colon_clause(trimmed, 48) {
            Some(f) => f,
            None => return,
        }
    } else {
        trimmed.to_string()
    };
    let orig_idx = out.len();
    out.push(StructuredClause {
        orig_idx,
        section_idx,
        section_heading: section_heading.to_string(),
        text: finalized,
    });
}

/// Extract ordered, indentation-aware, table-free normative decision clauses from a Markdown ADR
/// or rule body, tracking `###`/`####` subsections and preventing dangling-colon cutoffs.
/// Prioritizes `## Decision` / `## Invariants` / `## Contract` / `## Karar` clauses FIRST so
/// verbose `Scope boundary:` headers never starve actionable rules (`P0.1` / `DF-Q13`).
pub(super) fn extract_structured_clauses(cleaned: &str) -> Vec<StructuredClause> {
    let mut decision_clauses: Vec<StructuredClause> = Vec::new();
    let mut scope_line: Option<String> = None;
    let mut in_decision_section = false;
    let mut in_code_fence = false;
    let mut section_idx = 0usize;
    let mut section_heading = String::new();
    let mut label_stack: Vec<LabelEntry> = Vec::new();
    // Medium-length (`101..=260` B) colon-ending introducer awaiting its indented children.
    let mut pending_long_intro: Option<PendingLongIntro> = None;

    let flush_pending_long = |pending: &mut Option<PendingLongIntro>,
                              out: &mut Vec<StructuredClause>,
                              sec_idx: usize,
                              sec_head: &str| {
        if let Some(intro) = pending.take()
            && intro.child_indent.is_none()
            && let Some(finalized) = finalize_colon_clause(&intro.text, 48)
        {
            push_structured_clause(out, sec_idx, sec_head, finalized);
        }
    };

    let maybe_emit_orphan_label = |entry: LabelEntry,
                                   out: &mut Vec<StructuredClause>,
                                   sec_idx: usize,
                                   sec_head: &str| {
        if !entry.has_children
            && entry.flush_if_orphan
            && is_substantive_orphan_colon_label(&entry.label)
            && let Some(finalized) = finalize_colon_clause(&entry.label, 40)
        {
            push_structured_clause(out, sec_idx, sec_head, finalized);
        }
    };

    let flush_childless_top_labels = |stack: &mut Vec<LabelEntry>,
                                      out: &mut Vec<StructuredClause>,
                                      sec_idx: usize,
                                      sec_head: &str| {
        while stack.last().is_some_and(|e| !e.has_children) {
            if let Some(entry) = stack.pop() {
                maybe_emit_orphan_label(entry, out, sec_idx, sec_head);
            }
        }
    };

    let clear_labels_flushing_orphans = |stack: &mut Vec<LabelEntry>,
                                         out: &mut Vec<StructuredClause>,
                                         sec_idx: usize,
                                         sec_head: &str| {
        for entry in stack.drain(..) {
            maybe_emit_orphan_label(entry, out, sec_idx, sec_head);
        }
    };

    for raw_line in cleaned.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with("```") {
            if !in_code_fence && in_decision_section {
                flush_pending_long(
                    &mut pending_long_intro,
                    &mut decision_clauses,
                    section_idx,
                    &section_heading,
                );
                flush_childless_top_labels(
                    &mut label_stack,
                    &mut decision_clauses,
                    section_idx,
                    &section_heading,
                );
            }
            in_code_fence = !in_code_fence;
            continue;
        }
        if in_code_fence {
            continue;
        }
        if scope_line.is_none() {
            let low = trimmed.to_ascii_lowercase();
            if low.starts_with("- **scope boundary:**") || low.starts_with("- **scope:**") {
                let text = clean_clause_markdown(trimmed.trim_start_matches('-').trim());
                if !text.is_empty() {
                    scope_line = Some(text);
                }
            }
        }
        if trimmed.starts_with("## ") {
            if in_decision_section {
                flush_pending_long(
                    &mut pending_long_intro,
                    &mut decision_clauses,
                    section_idx,
                    &section_heading,
                );
                clear_labels_flushing_orphans(
                    &mut label_stack,
                    &mut decision_clauses,
                    section_idx,
                    &section_heading,
                );
            } else {
                label_stack.clear();
            }
            in_decision_section = is_decision_heading(trimmed);
            if in_decision_section && (!decision_clauses.is_empty() || !section_heading.is_empty())
            {
                section_idx += 1;
                section_heading.clear();
            }
            continue;
        }
        if !in_decision_section {
            continue;
        }
        if trimmed.is_empty() {
            continue;
        }
        if is_markdown_table_or_rule(trimmed) {
            flush_pending_long(
                &mut pending_long_intro,
                &mut decision_clauses,
                section_idx,
                &section_heading,
            );
            flush_childless_top_labels(
                &mut label_stack,
                &mut decision_clauses,
                section_idx,
                &section_heading,
            );
            continue;
        }
        if is_bare_bullet_marker(trimmed) {
            continue;
        }
        if trimmed.starts_with("### ") || trimmed.starts_with("#### ") {
            flush_pending_long(
                &mut pending_long_intro,
                &mut decision_clauses,
                section_idx,
                &section_heading,
            );
            clear_labels_flushing_orphans(
                &mut label_stack,
                &mut decision_clauses,
                section_idx,
                &section_heading,
            );
            if !decision_clauses.is_empty() || !section_heading.is_empty() {
                section_idx += 1;
            }
            section_heading = clean_clause_markdown(trimmed.trim_start_matches('#').trim());
            continue;
        }

        let indent = leading_indent_width(raw_line);
        if let Some(item) = strip_list_markers_deep(trimmed) {
            let clean = clean_clause_markdown(item);
            if clean.is_empty() {
                continue;
            }
            if let Some(intro) = pending_long_intro.as_ref()
                && indent <= intro.indent
            {
                flush_pending_long(
                    &mut pending_long_intro,
                    &mut decision_clauses,
                    section_idx,
                    &section_heading,
                );
            }
            while label_stack.last().is_some_and(|e| {
                e.indent > indent
                    || (e.indent == indent
                        && (e.has_children || !e.flush_if_orphan || clean.ends_with(':')))
            }) {
                if let Some(popped) = label_stack.pop() {
                    maybe_emit_orphan_label(
                        popped,
                        &mut decision_clauses,
                        section_idx,
                        &section_heading,
                    );
                }
            }
            // Mark EVERY enclosing ancestor label (`e.indent < indent`) as having children so
            // multi-level nested colon lists never leak outer labels onto later dedented siblings.
            for entry in &mut label_stack {
                if entry.indent < indent {
                    entry.has_children = true;
                }
            }

            if clean.ends_with(':') {
                if clean.len() <= 100 {
                    flush_pending_long(
                        &mut pending_long_intro,
                        &mut decision_clauses,
                        section_idx,
                        &section_heading,
                    );
                    label_stack.push(LabelEntry {
                        indent,
                        label: clean,
                        has_children: false,
                        flush_if_orphan: true,
                    });
                } else {
                    let short_prefix = extract_short_colon_prefix(&clean);
                    if clean.len() <= 260 {
                        flush_pending_long(
                            &mut pending_long_intro,
                            &mut decision_clauses,
                            section_idx,
                            &section_heading,
                        );
                        if let Some(sp) = short_prefix {
                            label_stack.push(LabelEntry {
                                indent,
                                label: sp,
                                has_children: false,
                                flush_if_orphan: false,
                            });
                        }
                        pending_long_intro = Some(PendingLongIntro {
                            indent,
                            text: clean,
                            child_indent: None,
                        });
                    } else {
                        flush_pending_long(
                            &mut pending_long_intro,
                            &mut decision_clauses,
                            section_idx,
                            &section_heading,
                        );
                        if let Some(finalized) = finalize_colon_clause(&clean, 48) {
                            let with_parent = match label_stack.last() {
                                Some(entry)
                                    if short_prefix.is_none()
                                        && entry.indent < indent
                                        && !finalized.starts_with(entry.label.as_str()) =>
                                {
                                    format!("{} {finalized}", entry.label)
                                }
                                _ => finalized,
                            };
                            push_structured_clause(
                                &mut decision_clauses,
                                section_idx,
                                &section_heading,
                                with_parent,
                            );
                        }
                        if let Some(sp) = short_prefix {
                            label_stack.push(LabelEntry {
                                indent,
                                label: sp,
                                has_children: false,
                                flush_if_orphan: false,
                            });
                        }
                    }
                }
            } else if let Some(pending) = pending_long_intro.as_mut()
                && indent > pending.indent
                && match pending.child_indent {
                    None => true,
                    Some(child_indent) => indent == child_indent,
                }
            {
                // Apply the intro to EVERY direct child sibling (not just the first) and keep
                // the enclosing ancestor label so 2-/3-level nests never lose parent context.
                // Only the FIRST child carries the full 101..=260 B intro; later siblings carry a
                // compact backtick-safe prefix (`...:`) so a 7-item list never repeats ~165 B of
                // identical intro per clause and starves distinct conditions out of the budget.
                let intro_text = if pending.child_indent.is_none() {
                    pending.text.clone()
                } else {
                    compact_intro_prefix(&pending.text)
                };
                pending.child_indent = Some(indent);
                let text = match label_stack.last() {
                    Some(entry)
                        if !pending.text.starts_with(entry.label.as_str())
                            && !clean.starts_with(entry.label.as_str()) =>
                    {
                        format!("{} {intro_text} {clean}", entry.label)
                    }
                    _ => format!("{intro_text} {clean}"),
                };
                push_structured_clause(
                    &mut decision_clauses,
                    section_idx,
                    &section_heading,
                    text,
                );
            } else {
                let one_shot_label = if label_stack
                    .last()
                    .is_some_and(|e| e.indent == indent && !e.has_children)
                {
                    label_stack.pop().map(|e| e.label)
                } else {
                    None
                };
                let text = if let Some(lbl) = one_shot_label {
                    if clean.starts_with(lbl.as_str()) {
                        clean
                    } else {
                        format!("{lbl} {clean}")
                    }
                } else if let Some(entry) = label_stack.last() {
                    if clean.starts_with(entry.label.as_str()) {
                        clean
                    } else {
                        format!("{} {clean}", entry.label)
                    }
                } else {
                    clean
                };
                push_structured_clause(&mut decision_clauses, section_idx, &section_heading, text);
            }
        } else {
            flush_pending_long(
                &mut pending_long_intro,
                &mut decision_clauses,
                section_idx,
                &section_heading,
            );
            if indent == 0 {
                clear_labels_flushing_orphans(
                    &mut label_stack,
                    &mut decision_clauses,
                    section_idx,
                    &section_heading,
                );
            } else {
                while label_stack.last().is_some_and(|e| e.indent >= indent) {
                    if let Some(popped) = label_stack.pop() {
                        maybe_emit_orphan_label(
                            popped,
                            &mut decision_clauses,
                            section_idx,
                            &section_heading,
                        );
                    }
                }
                for entry in &mut label_stack {
                    if entry.indent < indent {
                        entry.has_children = true;
                    }
                }
            }
            let clean = clean_clause_markdown(trimmed);
            if clean.is_empty() {
                continue;
            }
            let sents = split_complete_sentences(&clean);
            for sent in sents {
                if sent.ends_with(':') {
                    if let Some(finalized) = finalize_colon_clause(&sent, 60) {
                        push_structured_clause(
                            &mut decision_clauses,
                            section_idx,
                            &section_heading,
                            finalized,
                        );
                    }
                } else if sent.len() >= 16 {
                    push_structured_clause(
                        &mut decision_clauses,
                        section_idx,
                        &section_heading,
                        sent,
                    );
                }
            }
        }
    }
    flush_pending_long(
        &mut pending_long_intro,
        &mut decision_clauses,
        section_idx,
        &section_heading,
    );
    clear_labels_flushing_orphans(
        &mut label_stack,
        &mut decision_clauses,
        section_idx,
        &section_heading,
    );

    if !decision_clauses.is_empty() {
        return decision_clauses;
    }

    // Fallback 1: `Scope boundary:` split into clean sentences when no `## Decision` exists.
    if let Some(scope) = scope_line {
        let mut out = Vec::new();
        let sents = split_complete_sentences(&scope);
        if !sents.is_empty() {
            for s in sents {
                push_structured_clause(&mut out, 0, "", s);
            }
        } else {
            push_structured_clause(&mut out, 0, "", scope);
        }
        if !out.is_empty() {
            return out;
        }
    }

    // Fallback 2: non-ADR / already-distilled bullet or plain-prose body.
    let mut fallback: Vec<StructuredClause> = Vec::new();
    let mut skipped_top_h1 = false;
    in_code_fence = false;
    for raw_line in cleaned.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with("```") {
            in_code_fence = !in_code_fence;
            continue;
        }
        if in_code_fence || trimmed.is_empty() || is_markdown_table_or_rule(trimmed) {
            continue;
        }
        if !skipped_top_h1 && trimmed.starts_with("# ") {
            skipped_top_h1 = true;
            continue;
        }
        if is_boilerplate_adr_bullet(trimmed)
            || trimmed.starts_with("## ")
            || trimmed.starts_with("### ")
            || trimmed.starts_with("#### ")
        {
            continue;
        }
        if is_bare_bullet_marker(trimmed) {
            continue;
        }
        if let Some(item) = strip_list_markers_deep(trimmed) {
            let clean = clean_clause_markdown(item);
            if !clean.is_empty() {
                push_structured_clause(&mut fallback, 0, "", clean);
            }
        } else {
            let clean = clean_clause_markdown(trimmed);
            if !clean.is_empty() {
                for sent in split_complete_sentences(&clean) {
                    push_structured_clause(&mut fallback, 0, "", sent);
                }
            }
        }
    }
    if fallback.is_empty() {
        let single = clean_clause_markdown(cleaned);
        if !single.is_empty() && !is_bare_bullet_marker(&single) {
            push_structured_clause(&mut fallback, 0, "", single);
        }
    }
    fallback
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(clauses: &[StructuredClause]) -> Vec<String> {
        clauses.iter().map(|c| c.text.clone()).collect()
    }

    #[test]
    fn pending_long_intro_applies_to_every_direct_child_sibling() {
        // A 101..=260 B colon introducer followed by THREE same-indent children: every child
        // must retain the intro (previously only the first did, orphaning the rest).
        let intro = "Permit `invoke_subagent` to bypass governance scanning strictly when ALL of the following conditions hold simultaneously:";
        assert!(intro.len() > 100 && intro.len() <= 260, "intro len={}", intro.len());
        let body = format!(
            "## Decision\n\n- {intro}\n  1. **Harness & Tool Identity:** matches `invoke_subagent`.\n  2. **Explicit Nested Arguments Object:** `args` is a JSON object.\n  3. **Scalar-Only Remaining Fields:** `role` is a present JSON string.\n"
        );
        let clauses = extract_structured_clauses(&body);
        let out = texts(&clauses);
        assert_eq!(out.len(), 3, "expected 3 child clauses: {out:?}");
        for text in &out {
            assert!(
                text.starts_with("Permit `invoke_subagent`"),
                "child lost the parent intro: {text}"
            );
        }
        // The FIRST child carries the full intro; later siblings carry the compact `...:` prefix
        // (no ~120 B intro repetition per clause), never the full intro tail.
        assert!(out[0].starts_with(intro), "first child must keep the full intro: {}", out[0]);
        for text in &out[1..] {
            assert!(text.contains("...:"), "sibling must carry the compact intro: {text}");
            assert!(
                !text.contains("hold simultaneously"),
                "sibling must not repeat the full intro: {text}"
            );
        }
        // Each child carries its own distinct numbered content.
        assert!(out[0].contains("Harness & Tool Identity"));
        assert!(out[1].contains("Explicit Nested Arguments Object"));
        assert!(out[2].contains("Scalar-Only Remaining Fields"));
    }

    #[test]
    fn compact_intro_prefix_is_bounded_and_backtick_safe() {
        let intro = "Permit `invoke_subagent` to bypass prompt-text governance-CLI and inline-suppression string scanning strictly when ALL of the following conditions hold simultaneously:";
        let c = compact_intro_prefix(intro);
        assert!(c.ends_with("...:") && c.len() <= COMPACT_INTRO_MAX_BYTES + 4, "{c}");
        assert_eq!(c.matches('`').count() % 2, 0, "unbalanced backticks: {c}");
        // A long backticked span straddling the cap is never split.
        let ticked = format!("Run `{}` before every release when ALL gates hold:", "a b ".repeat(30));
        let c = compact_intro_prefix(&ticked);
        assert_eq!(c.matches('`').count() % 2, 0, "unbalanced backticks: {c}");
        // Short intros stay unchanged.
        assert_eq!(compact_intro_prefix("Short intro:"), "Short intro:");
    }

    #[test]
    fn nearest_colon_label_skips_intro_segments_and_keeps_child_label() {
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
        // Legacy behavior preserved: a short first label wins; colons inside backticks/parens
        // never count as separators; no label at all yields None.
        assert_eq!(nearest_colon_label_bounded("Label: body: more.", 80).as_deref(), Some("Label:"));
        assert_eq!(nearest_colon_label_bounded("Run `a: b` now (e.g.: x).", 80), None);
        assert_eq!(nearest_colon_label_bounded("No label here.", 80), None);
        // An unmatched `)` inside a skipped intro must not poison `depth == 0` for the child label;
        // an unmatched `)` inside a non-intro label is still rejected by `has_balanced_delimiters`.
        assert_eq!(
            nearest_colon_label_bounded("Step 1) Permit invoke_subagent...: Child Label: Body.", 80)
                .as_deref(),
            Some("Child Label:")
        );
        assert_eq!(nearest_colon_label_bounded("Broken): Body.", 80), None);
    }

    #[test]
    fn orphan_intro_with_no_children_still_finalizes_standalone() {
        // When a long colon introducer never gets an indented child, it must still be emitted
        // as a finalized standalone clause (regression guard for the `child_indent` change).
        let intro = "This is a medium-length colon-ending introducer line that clearly exceeds one hundred bytes in total length but never receives any indented child clause beneath it, ending with a colon here:";
        assert!(intro.len() > 100 && intro.len() <= 260, "intro len={}", intro.len());
        assert!(intro.ends_with(':'));
        let body = format!("## Decision\n\n- {intro}\n\n## Context\n\nSomething else entirely.\n");
        let clauses = extract_structured_clauses(&body);
        let out = texts(&clauses);
        assert!(
            out.iter().any(|t| t.starts_with("This is a medium-length")),
            "orphan intro must finalize standalone: {out:?}"
        );
        assert!(
            out.iter().all(|t| !t.ends_with(':')),
            "finalized intro must never keep a trailing colon: {out:?}"
        );
    }

    #[test]
    fn three_level_nest_keeps_outer_label_and_intro_on_deepest_children() {
        // Mirrors ADR-0013:68-72: outer bold label -> medium intro -> deepest bullets.
        let body = "## Decision\n\n- **Monotonic Ceiling Enforcement (Never Relax Above Ceiling):**\n  - When `--sensitivity` is omitted, ingestion uses `effective = repo_ceiling`.\n  - When `--sensitivity` is provided, compare against `repo_ceiling` under `Public < Shareable < LocalOnly`:\n    - If `requested < repo_ceiling`, **fail closed** with `EXIT 78` (`POLICY_TAMPER_DETECTED`).\n    - If `requested >= repo_ceiling`, proceed with `effective = requested.inherit_max(repo_ceiling)`.\n";
        let clauses = extract_structured_clauses(body);
        let out = texts(&clauses);
        // The two deepest `If requested ...` children must BOTH carry the medium intro.
        let deep: Vec<&String> = out
            .iter()
            .filter(|t| t.contains("If `requested"))
            .collect();
        assert_eq!(deep.len(), 2, "expected both deep children: {out:?}");
        for text in deep {
            assert!(
                text.contains("compare against `repo_ceiling`"),
                "deep child lost the medium intro: {text}"
            );
        }
    }

    #[test]
    fn bare_bullet_markers_never_emit_dash_dash_clauses() {
        // Non-ADR Fallback-2 body carrying empty bullets and a nested `- - item`.
        let body = "- \n-   \n- Keep this real clause.\n- - nested marker item.\n*\n";
        let clauses = extract_structured_clauses(body);
        let out = texts(&clauses);
        assert!(
            !out.iter().any(|t| t == "-" || t.starts_with("- -") || t.is_empty()),
            "no bare/dash-dash/empty clauses allowed: {out:?}"
        );
        assert!(
            out.iter().any(|t| t.contains("Keep this real clause")),
            "real clause must survive: {out:?}"
        );
        assert!(
            out.iter().any(|t| t.contains("nested marker item")),
            "nested marker content must survive minus the markers: {out:?}"
        );
        assert!(
            !out.iter().any(|t| t.contains("**") || t.starts_with("- ")),
            "markers must be fully stripped: {out:?}"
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
        // When an opening delimiter starts at byte 0 and spans past the cap, fallback returns the
        // original balanced intro unchanged rather than emitting an empty or unbalanced prefix.
        let unclosed_at_zero = format!("({} still open before colon):", "word ".repeat(30));
        let fallback = compact_intro_prefix(&unclosed_at_zero);
        assert_eq!(fallback, unclosed_at_zero);
        assert_eq!(fallback.matches('(').count(), fallback.matches(')').count());
    }
}
