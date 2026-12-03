//! Structured normative ADR clause extraction (`## Decision` + `###` section tracking,
//! nested colon labels, delimiter-aware prose splitting) split from `bpe_budget.rs`.

#![forbid(unsafe_code)]

use super::sentence::{
    clean_clause_markdown, is_boilerplate_adr_bullet, is_decision_heading,
    is_markdown_table_or_rule, split_complete_sentences, strip_list_marker,
};

#[derive(Debug, Clone)]
pub(super) struct StructuredClause {
    pub(super) orig_idx: usize,
    pub(super) section_idx: usize,
    pub(super) section_heading: String,
    pub(super) text: String,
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
    // Medium-length (`101..=260` B) colon-ending introducer awaiting its first indented child.
    let mut pending_long_intro: Option<(usize, String)> = None;

    let flush_pending_long = |pending: &mut Option<(usize, String)>,
                              out: &mut Vec<StructuredClause>,
                              sec_idx: usize,
                              sec_head: &str| {
        if let Some((_, text)) = pending.take()
            && let Some(finalized) = finalize_colon_clause(&text, 48)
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
        if let Some(item) = strip_list_marker(trimmed) {
            let clean = clean_clause_markdown(item);
            if clean.is_empty() {
                continue;
            }
            if let Some((intro_indent, _)) = pending_long_intro
                && indent <= intro_indent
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
                        pending_long_intro = Some((indent, clean));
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
            } else if let Some((intro_indent, long_intro)) = pending_long_intro.take()
                && indent > intro_indent
            {
                push_structured_clause(
                    &mut decision_clauses,
                    section_idx,
                    &section_heading,
                    format!("{long_intro} {clean}"),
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
        if let Some(item) = strip_list_marker(trimmed) {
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
        if !single.is_empty() {
            push_structured_clause(&mut fallback, 0, "", single);
        }
    }
    fallback
}
