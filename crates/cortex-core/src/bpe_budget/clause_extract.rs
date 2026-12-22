//! Structured normative ADR clause extraction (`## Decision` + `###` section tracking,
//! nested colon labels, plain-paragraph colon lead-ins, and delimiter-aware prose splitting).

#![forbid(unsafe_code)]

use super::colon_prefix::{
    compact_intro_prefix, extract_short_colon_prefix, finalize_colon_clause,
    is_substantive_orphan_colon_label,
};
use super::sentence::{
    clean_clause_markdown, is_bare_bullet_marker, is_boilerplate_adr_bullet, is_decision_heading,
    is_markdown_table_or_rule, split_complete_sentences, strip_list_markers_deep,
};

#[derive(Debug, Clone)]
pub(crate) struct StructuredClause {
    pub(crate) orig_idx: usize,
    pub(crate) section_idx: usize,
    pub(crate) section_heading: String,
    pub(crate) text: String,
}

/// Byte ceiling for combining a long plain-paragraph colon intro (`> 100 B`) onto a self-labeled
/// first list item before flushing the intro standalone to avoid single-sentence budget bloat.
const PLAIN_PARA_COMBINED_FIRST_SENT_MAX_BYTES: usize = 340;

/// Medium-length colon-ending introducer (list item `101..=260 B` or plain paragraph `<= 260 B`)
/// awaiting its following child list items.
///
/// Tracks `min_child_indent` (`indent + 1` for list intros, `indent` for plain-paragraph intros)
/// and `orphan_min_bytes` (`48` for list intros, `60` for plain-paragraph intros) so unclaimed
/// intros finalize cleanly on tables, code fences, headings, or EOF while short fragments drop.
#[derive(Debug, Clone)]
struct PendingLongIntro {
    min_child_indent: usize,
    text: String,
    child_indent: Option<usize>,
    orphan_min_bytes: usize,
    from_plain_para: bool,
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

#[inline]
fn fence_marker_char(trimmed: &str) -> Option<u8> {
    if trimmed.starts_with("```") {
        Some(b'`')
    } else if trimmed.starts_with("~~~") {
        Some(b'~')
    } else {
        None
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

struct DecisionClauseBuilder {
    decision_clauses: Vec<StructuredClause>,
    section_idx: usize,
    section_heading: String,
    label_stack: Vec<LabelEntry>,
    pending_long_intro: Option<PendingLongIntro>,
}

impl DecisionClauseBuilder {
    fn new() -> Self {
        Self {
            decision_clauses: Vec::new(),
            section_idx: 0,
            section_heading: String::new(),
            label_stack: Vec::new(),
            pending_long_intro: None,
        }
    }

    fn push_clause(&mut self, raw_text: String) {
        push_structured_clause(
            &mut self.decision_clauses,
            self.section_idx,
            &self.section_heading,
            raw_text,
        );
    }

    fn flush_pending_long(&mut self) {
        if let Some(intro) = self.pending_long_intro.take()
            && intro.child_indent.is_none()
            && let Some(finalized) = finalize_colon_clause(&intro.text, intro.orphan_min_bytes)
        {
            self.push_clause(finalized);
        }
    }

    fn maybe_emit_orphan_label(&mut self, entry: LabelEntry) {
        if !entry.has_children
            && entry.flush_if_orphan
            && is_substantive_orphan_colon_label(&entry.label)
            && let Some(finalized) = finalize_colon_clause(&entry.label, 40)
        {
            self.push_clause(finalized);
        }
    }

    fn flush_childless_top_labels(&mut self) {
        while self.label_stack.last().is_some_and(|e| !e.has_children) {
            if let Some(entry) = self.label_stack.pop() {
                self.maybe_emit_orphan_label(entry);
            }
        }
    }

    fn clear_labels_flushing_orphans(&mut self) {
        for entry in std::mem::take(&mut self.label_stack) {
            self.maybe_emit_orphan_label(entry);
        }
    }

    fn emit_with_label_stack(&mut self, indent: usize, clean: String) {
        let one_shot_label = if self
            .label_stack
            .last()
            .is_some_and(|e| e.indent == indent && !e.has_children)
        {
            self.label_stack.pop().map(|e| e.label)
        } else {
            None
        };
        let text = if let Some(lbl) = one_shot_label {
            if clean.starts_with(lbl.as_str()) {
                clean
            } else {
                format!("{lbl} {clean}")
            }
        } else if let Some(entry) = self.label_stack.last() {
            if clean.starts_with(entry.label.as_str()) {
                clean
            } else {
                format!("{} {clean}", entry.label)
            }
        } else {
            clean
        };
        self.push_clause(text);
    }

    fn handle_list_item(&mut self, indent: usize, clean: String) {
        if let Some(intro) = self.pending_long_intro.as_ref()
            && indent < intro.min_child_indent
        {
            self.flush_pending_long();
        }
        while self.label_stack.last().is_some_and(|e| {
            e.indent > indent
                || (e.indent == indent
                    && (e.has_children || !e.flush_if_orphan || clean.ends_with(':')))
        }) {
            if let Some(popped) = self.label_stack.pop() {
                self.maybe_emit_orphan_label(popped);
            }
        }
        // Mark every enclosing ancestor label (`e.indent < indent`) as having children so
        // multi-level nested colon lists never leak outer labels onto later dedented siblings.
        for entry in &mut self.label_stack {
            if entry.indent < indent {
                entry.has_children = true;
            }
        }

        if clean.ends_with(':') {
            if clean.len() <= 100 {
                self.flush_pending_long();
                self.label_stack.push(LabelEntry {
                    indent,
                    label: clean,
                    has_children: false,
                    flush_if_orphan: true,
                });
                return;
            }
            let short_prefix = extract_short_colon_prefix(&clean);
            if clean.len() <= 260 {
                self.flush_pending_long();
                if let Some(sp) = short_prefix {
                    self.label_stack.push(LabelEntry {
                        indent,
                        label: sp,
                        has_children: false,
                        flush_if_orphan: false,
                    });
                }
                self.pending_long_intro = Some(PendingLongIntro {
                    min_child_indent: indent + 1,
                    text: clean,
                    child_indent: None,
                    orphan_min_bytes: 48,
                    from_plain_para: false,
                });
                return;
            }
            self.flush_pending_long();
            if let Some(finalized) = finalize_colon_clause(&clean, 48) {
                let with_parent = match self.label_stack.last() {
                    Some(entry)
                        if short_prefix.is_none()
                            && entry.indent < indent
                            && !finalized.starts_with(entry.label.as_str()) =>
                    {
                        format!("{} {finalized}", entry.label)
                    }
                    _ => finalized,
                };
                self.push_clause(with_parent);
            }
            if let Some(sp) = short_prefix {
                self.label_stack.push(LabelEntry {
                    indent,
                    label: sp,
                    has_children: false,
                    flush_if_orphan: false,
                });
            }
            return;
        }

        let matches_pending = self.pending_long_intro.as_ref().is_some_and(|pending| {
            indent >= pending.min_child_indent
                && pending.child_indent.is_none_or(|ci| indent == ci)
        });
        if matches_pending {
            let child_has_short_label = extract_short_colon_prefix(&clean).is_some();
            // Avoid single-sentence budget blowup when a long (`> 100 B`) plain-paragraph intro
            // precedes a self-labeled long first item: flush the intro standalone instead.
            let should_flush_long_plain = self.pending_long_intro.as_ref().is_some_and(|pending| {
                if !(pending.from_plain_para
                    && pending.child_indent.is_none()
                    && pending.text.len() > 100
                    && child_has_short_label)
                {
                    return false;
                }
                let first_sent_len = split_complete_sentences(&clean)
                    .first()
                    .map_or(clean.len(), String::len);
                pending.text.len() + 1 + first_sent_len > PLAIN_PARA_COMBINED_FIRST_SENT_MAX_BYTES
            });
            if should_flush_long_plain {
                self.flush_pending_long();
                self.emit_with_label_stack(indent, clean);
                return;
            }

            // Avoid repeating a plain-paragraph intro onto subsequent siblings that already carry
            // their own short `Label:`, preventing intra-ADR DF inflation across list items while
            // still giving compact prefixes to unlabeled siblings.
            let skip_repeat_on_self_labeled =
                self.pending_long_intro.as_ref().is_some_and(|pending| {
                    pending.from_plain_para
                        && pending.child_indent.is_some()
                        && child_has_short_label
                });
            if skip_repeat_on_self_labeled {
                self.emit_with_label_stack(indent, clean);
                return;
            }

            let pending = self
                .pending_long_intro
                .as_mut()
                .expect("checked pending intro");
            let intro_text = if pending.child_indent.is_none() {
                pending.text.clone()
            } else {
                compact_intro_prefix(&pending.text)
            };
            let full_intro = pending.text.clone();
            pending.child_indent = Some(indent);
            let text = match self.label_stack.last() {
                Some(entry)
                    if !full_intro.starts_with(entry.label.as_str())
                        && !clean.starts_with(entry.label.as_str()) =>
                {
                    format!("{} {intro_text} {clean}", entry.label)
                }
                _ => format!("{intro_text} {clean}"),
            };
            self.push_clause(text);
            return;
        }

        self.emit_with_label_stack(indent, clean);
    }

    fn handle_plain_prose(&mut self, indent: usize, trimmed: &str) {
        self.flush_pending_long();
        if indent == 0 {
            self.clear_labels_flushing_orphans();
        } else {
            while self.label_stack.last().is_some_and(|e| e.indent >= indent) {
                if let Some(popped) = self.label_stack.pop() {
                    self.maybe_emit_orphan_label(popped);
                }
            }
            for entry in &mut self.label_stack {
                if entry.indent < indent {
                    entry.has_children = true;
                }
            }
        }
        let clean = clean_clause_markdown(trimmed);
        if clean.is_empty() {
            return;
        }
        let is_blockquote = trimmed.starts_with('>');
        let mut sents = split_complete_sentences(&clean);
        let last_sent = sents.pop();
        for sent in sents {
            if sent.ends_with(':') {
                if let Some(finalized) = finalize_colon_clause(&sent, 60) {
                    self.push_clause(finalized);
                }
            } else if sent.len() >= 16 {
                self.push_clause(sent);
            }
        }
        if let Some(last) = last_sent {
            if !is_blockquote
                && last.ends_with(':')
                && last.len() <= 260
                && !last.trim_end_matches(':').trim().is_empty()
            {
                self.pending_long_intro = Some(PendingLongIntro {
                    min_child_indent: indent,
                    text: last,
                    child_indent: None,
                    orphan_min_bytes: 60,
                    from_plain_para: true,
                });
            } else if last.ends_with(':') {
                if let Some(finalized) = finalize_colon_clause(&last, 60) {
                    self.push_clause(finalized);
                }
            } else if last.len() >= 16 {
                self.push_clause(last);
            }
        }
    }
}

fn collect_decision_clauses_and_scope(
    cleaned: &str,
    is_heading: fn(&str) -> bool,
) -> (Vec<StructuredClause>, Option<String>) {
    let mut builder = DecisionClauseBuilder::new();
    let mut scope_line: Option<String> = None;
    let mut in_decision_section = false;
    let mut open_fence: Option<u8> = None;

    for raw_line in cleaned.lines() {
        let trimmed = raw_line.trim();
        if let Some(marker) = fence_marker_char(trimmed) {
            match open_fence {
                None => {
                    if in_decision_section {
                        builder.flush_pending_long();
                        builder.flush_childless_top_labels();
                    }
                    open_fence = Some(marker);
                }
                Some(open) if open == marker => open_fence = None,
                Some(_) => {}
            }
            continue;
        }
        if open_fence.is_some() {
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
                builder.flush_pending_long();
                builder.clear_labels_flushing_orphans();
            } else {
                builder.label_stack.clear();
            }
            in_decision_section = is_heading(trimmed);
            if in_decision_section
                && (!builder.decision_clauses.is_empty() || !builder.section_heading.is_empty())
            {
                builder.section_idx += 1;
                builder.section_heading.clear();
            }
            continue;
        }
        if !in_decision_section || trimmed.is_empty() {
            continue;
        }
        if is_markdown_table_or_rule(trimmed) {
            builder.flush_pending_long();
            builder.flush_childless_top_labels();
            continue;
        }
        if is_bare_bullet_marker(trimmed) {
            continue;
        }
        if trimmed.starts_with("### ") || trimmed.starts_with("#### ") {
            builder.flush_pending_long();
            builder.clear_labels_flushing_orphans();
            if !builder.decision_clauses.is_empty() || !builder.section_heading.is_empty() {
                builder.section_idx += 1;
            }
            builder.section_heading = clean_clause_markdown(trimmed.trim_start_matches('#').trim());
            continue;
        }

        let indent = leading_indent_width(raw_line);
        if let Some(item) = strip_list_markers_deep(trimmed) {
            let clean = clean_clause_markdown(item);
            if !clean.is_empty() {
                builder.handle_list_item(indent, clean);
            }
        } else {
            builder.handle_plain_prose(indent, trimmed);
        }
    }
    builder.flush_pending_long();
    builder.clear_labels_flushing_orphans();
    (builder.decision_clauses, scope_line)
}

/// Extract normative clauses strictly inside headings accepted by `is_heading`, skipping fenced
/// code blocks and Markdown tables with zero fallback to non-decision sections.
pub(crate) fn extract_decision_clauses_with_heading(
    cleaned: &str,
    is_heading: fn(&str) -> bool,
) -> Vec<StructuredClause> {
    collect_decision_clauses_and_scope(cleaned, is_heading).0
}

/// Extract ordered, indentation-aware, table-free normative decision clauses from a Markdown ADR
/// or rule body, tracking `###`/`####` subsections and preventing dangling-colon cutoffs.
/// Prioritizes `## Decision` / `## Invariants` / `## Contract` / `## Karar` clauses first so
/// verbose `Scope boundary:` headers never starve actionable rules.
pub(crate) fn extract_structured_clauses(cleaned: &str) -> Vec<StructuredClause> {
    let (decision_clauses, scope_line) =
        collect_decision_clauses_and_scope(cleaned, is_decision_heading);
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
    let mut open_fence: Option<u8> = None;
    for raw_line in cleaned.lines() {
        let trimmed = raw_line.trim();
        if let Some(marker) = fence_marker_char(trimmed) {
            match open_fence {
                None => open_fence = Some(marker),
                Some(open) if open == marker => open_fence = None,
                Some(_) => {}
            }
            continue;
        }
        if open_fence.is_some() || trimmed.is_empty() || is_markdown_table_or_rule(trimmed) {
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
            || is_bare_bullet_marker(trimmed)
        {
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
        assert!(out[0].starts_with(intro), "first child must keep the full intro: {}", out[0]);
        for text in &out[1..] {
            assert!(text.contains("...:"), "sibling must carry the compact intro: {text}");
            assert!(
                !text.contains("hold simultaneously"),
                "sibling must not repeat the full intro: {text}"
            );
        }
        assert!(out[0].contains("Harness & Tool Identity"));
        assert!(out[1].contains("Explicit Nested Arguments Object"));
        assert!(out[2].contains("Scalar-Only Remaining Fields"));
    }

    #[test]
    fn orphan_intro_with_no_children_still_finalizes_standalone() {
        let intro = "This is a medium-length colon-ending introducer line that clearly exceeds one hundred bytes in total length but never receives any indented child clause beneath it, ending with a colon here:";
        assert!(intro.len() > 100 && intro.len() <= 260, "intro len={}", intro.len());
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
        let body = "## Decision\n\n- **Monotonic Ceiling Enforcement (Never Relax Above Ceiling):**\n  - When `--sensitivity` is omitted, ingestion uses `effective = repo_ceiling`.\n  - When `--sensitivity` is provided, compare against `repo_ceiling` under `Public < Shareable < LocalOnly`:\n    - If `requested < repo_ceiling`, **fail closed** with `EXIT 78` (`POLICY_TAMPER_DETECTED`).\n    - If `requested >= repo_ceiling`, proceed with `effective = requested.inherit_max(repo_ceiling)`.\n";
        let clauses = extract_structured_clauses(body);
        let out = texts(&clauses);
        let deep: Vec<&String> = out.iter().filter(|t| t.contains("If `requested")).collect();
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
        let body = "- \n-   \n- Keep this real clause.\n- - nested marker item.\n*\n";
        let clauses = extract_structured_clauses(body);
        let out = texts(&clauses);
        assert!(!out.iter().any(|t| t == "-" || t.starts_with("- -") || t.is_empty()));
        assert!(out.iter().any(|t| t.contains("Keep this real clause")));
        assert!(out.iter().any(|t| t.contains("nested marker item")));
        assert!(!out.iter().any(|t| t.contains("**") || t.starts_with("- ")));
    }

    #[test]
    fn plain_paragraph_colon_leadins_attach_cleanly_and_flush_on_non_list_followers() {
        // 1. Plain colon lead-in above unlabeled list attaches full intro to #1 and compact to #2+.
        let unlabeled = "## Decision\n\nAdd `fn is_neural_e5(&self) -> bool { false }` to `cortex_core::Embedder` (`crates/cortex-core/src/tensor.rs`):\n\n- Return `true` exclusively for genuine 12-layer E5 backends.\n- Return `false` explicitly for deterministic and pread fallbacks.\n";
        let out = texts(&extract_structured_clauses(unlabeled));
        assert_eq!(out.len(), 2, "expected 2 attached items: {out:?}");
        assert!(out[0].contains("is_neural_e5") && out[0].contains("Return `true`"));
        assert!(out[1].contains("...:") && out[1].contains("Return `false`"));

        // 2. Non-list followers (table, code fence, tilde fence, blockquote, EOF) still finalize
        //    substantive (`>= 60 B`) intros standalone without attaching across boundaries.
        let table_and_fence = "## Decision\n\nEnforce verbatim canonical equivalence without static stop-word tables across every supported backend:\n\n| Mode | Outcome |\n| :--- | :--- |\n| Match | DropDuplicate |\n\nVerify every execution path in strict fail-closed evaluation precedence order:\n\n~~~text\nTier-1 > Tier-2A > Tier-3\n~~~\n\n> Quoted advisory ending with a colon should never become a list introducer:\n\n- Standalone list rule after blockquote.\n";
        let tf_out = texts(&extract_structured_clauses(table_and_fence));
        assert!(
            tf_out.iter().any(|t| t.contains("stop-word") && t.ends_with('.')),
            "table lead-in must finalize standalone: {tf_out:?}"
        );
        assert!(
            tf_out
                .iter()
                .any(|t| t.contains("strict fail-closed evaluation precedence order.")),
            "tilde-fence lead-in must finalize standalone: {tf_out:?}"
        );
        assert!(
            tf_out
                .iter()
                .any(|t| t == "Standalone list rule after blockquote."),
            "blockquote must never attach as list introducer: {tf_out:?}"
        );
    }

    #[test]
    fn all_27_sealed_adrs_distill_cleanly_without_dangling_colons_hollow_leads_or_truncation() {
        let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("repo root");
        let adr_dir = repo_root.join("docs/adr");
        let mut adr_paths: Vec<std::path::PathBuf> = std::fs::read_dir(&adr_dir)
            .expect("read docs/adr")
            .filter_map(|e| e.ok().map(|de| de.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("ADR-") && n.ends_with(".md"))
            })
            .collect();
        adr_paths.sort();
        assert!(adr_paths.len() >= 27, "expected >= 27 ADRs, found {}", adr_paths.len());

        for path in &adr_paths {
            let raw = std::fs::read_to_string(path).expect("read adr");
            let fname = path.file_name().unwrap().to_string_lossy();
            let clauses = extract_structured_clauses(&raw);
            assert!(!clauses.is_empty(), "{fname} produced 0 clauses");
            for c in &clauses {
                assert!(
                    !c.text.ends_with(':'),
                    "{fname} emitted trailing colon clause: {}",
                    c.text
                );
            }
            let distilled =
                crate::bpe_budget::distill_decision_body_to_token_budget_detailed_for_query(
                    &raw, 400, "",
                );
            assert!(
                !distilled.truncated,
                "{fname} truncated at 400-token budget:\n{}",
                distilled.text
            );
            let distilled_wide =
                crate::bpe_budget::distill_decision_body_to_token_budget_detailed_for_query(
                    &raw, 1200, "",
                );
            assert!(
                !distilled_wide.truncated,
                "{fname} truncated at 1200-token budget:\n{}",
                distilled_wide.text
            );
        }

        // ADR-0022: no standalone fragment Clause #0 and Item #4 ("Read-Only Path Operand
        // Confinement") surfaces cleanly for error-oracle secret leak queries.
        let adr22 = std::fs::read_to_string(
            adr_dir.join("ADR-0022-clap-derived-shell-cli-governance-boundary.md"),
        )
        .expect("read ADR-0022");
        let c22 = extract_structured_clauses(&adr22);
        assert!(
            !c22.iter().any(|c| c.text
                == "To prevent flag smuggling, error-oracle secret leaks, and shell-vs-script classifier drift."),
            "ADR-0022 must not emit standalone colon fragment"
        );
        let d22 = crate::bpe_budget::distill_decision_body_to_token_budget_detailed_for_query(
            &adr22,
            320,
            "prevent secret error-oracle leaks in shell CLI",
        );
        assert!(
            d22.text.contains("Read-Only Path Operand Confinement"),
            "ADR-0022 query distillation must surface Item #4 Read-Only Path Operand Confinement:\n{}",
            d22.text
        );

        // ADR-0008: multi-sentence plain paragraph ending in a colon attaches to its bullets.
        let adr08 = std::fs::read_to_string(
            adr_dir.join("ADR-0008-language-agnostic-ugate-e5-decision-head.md"),
        )
        .expect("read ADR-0008");
        let c08 = extract_structured_clauses(&adr08);
        assert!(
            !c08.iter().any(|c| c.text.ends_with(':')),
            "ADR-0008 must not emit trailing-colon clauses"
        );

        // Synthetic edge cases: bare `:`, >340B Item #1 flush, ``` fence after colon, EOF after colon.
        let edge_md = "## Decision\n\n**:**\n\n- Keep clean bullet item without leading colon prefix.\n\n\
            Enforce strict cryptographic verification across every workspace boundary, daemon socket, and managed template before allowing execution:\n\n\
            - **Item One Label:** Validate every signed manifest entry against the canonical lockfile, rejecting symlinks, path traversal, unverified digests, or tampered policy headers across all supported platforms and agent harnesses.\n\
            - **Item Two Label:** Reject unverified override flags.\n\n\
            Run this verification command before stamping any release artifact in your repository:\n\n\
            ```bash\n\
            cortex adr audit\n\
            ```\n\n\
            Always audit every managed lockfile invariant across all workspace branches before releasing:";
        let c_edge = extract_structured_clauses(edge_md);
        assert!(
            c_edge.iter().all(|c| !c.text.starts_with(": ") && !c.text.ends_with(':')),
            "bare colon, fence, and EOF must never emit dangling colons: {c_edge:?}"
        );
        assert!(
            c_edge
                .iter()
                .any(|c| c.text.starts_with("Item One Label:") && c.text.len() <= 260),
            "oversized >340B combined plain-intro + labeled Item #1 must flush intro separately: {c_edge:?}"
        );
        assert!(
            c_edge
                .iter()
                .any(|c| c.text.contains("Run this verification command")),
            "colon paragraph before fenced code block must flush cleanly: {c_edge:?}"
        );
        assert!(
            c_edge
                .iter()
                .any(|c| c.text.contains("Always audit every managed lockfile")),
            "substantive colon paragraph at EOF must flush cleanly: {c_edge:?}"
        );

        // ADR-0024: 60 B colon intro before colon list item must not emit hollow stub Clause #0.
        let adr24 = std::fs::read_to_string(
            adr_dir.join("ADR-0024-multi-preset-constitutions-and-personal-calibration.md"),
        )
        .expect("read ADR-0024");
        let c24 = extract_structured_clauses(&adr24);
        assert!(
            !c24.iter()
                .any(|c| c.text == "Separate repository initialization into two orthogonal axes."),
            "ADR-0024 must not emit hollow 59 B stub"
        );

        // ADR-0026: query hitting sentence #2 ("Both files are Tier-1 write-denied...") must retain
        // its parent subject label instead of starting with a bare dangling pronoun.
        let adr26 = std::fs::read_to_string(
            adr_dir.join("ADR-0026-curated-per-runner-srt-egress-allowlist.md"),
        )
        .expect("read ADR-0026");
        let d26 = crate::bpe_budget::distill_decision_body_to_token_budget_detailed_for_query(
            &adr26,
            320,
            "historical_template_hashes.json Tier-1 write-denied Category A managed",
        );
        assert!(
            !d26.text.contains("- Both files are Tier-1 write-denied"),
            "ADR-0026 must not emit dangling pronoun without parent subject:\n{}",
            d26.text
        );
        assert!(
            d26.text.contains("Zero-Egress Static Template"),
            "ADR-0026 must preserve parent intro subject on sentence #2:\n{}",
            d26.text
        );

        // ADR-0015: table lead-in retains literal `"stop-word"`.
        let adr15 = std::fs::read_to_string(
            adr_dir.join("ADR-0015-ugate-negation-safe-drop-duplicate.md"),
        )
        .expect("read ADR-0015");
        let c15 = extract_structured_clauses(&adr15);
        assert!(c15.iter().any(|c| c.text.contains("stop-word")));
    }
}
