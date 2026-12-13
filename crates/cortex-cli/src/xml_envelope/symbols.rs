//! `<code_symbols>` section rendering:
//! self-identifying `[Kind] name (file_path)` inner headers, whole-relation packing that never
//! slices mid-identifier, clean-boundary doc truncation, and header-aware protected-slot reserves.

#![forbid(unsafe_code)]

use super::render::escaped_xml_len;
use super::{CodeSymbolItem, RecallEnvelopeData, escape_xml};

/// Minimum per-sibling byte floor reserved for each later protected multi-target slot.
const PROTECTED_SIBLING_RESERVE_BYTES: usize = 220;
/// Minimum doc-summary room reserved on top of each later protected sibling's header-inclusive
/// empty entry, so protected siblings keep a short summary rather than rendering header-only.
const PROTECTED_SIBLING_SUMMARY_FLOOR_BYTES: usize = 40;
const MAX_CODE_SYMBOL_DOC_SUMMARY_BYTES: usize = 200;

/// Separator between a rustdoc summary and its compact relations tail as produced by
/// `serve/rpc_handlers.rs::format_code_symbol_doc_summary` (`"{doc} | relations: ..."`).
const RELATIONS_SEP: &str = " | relations: ";
/// Prefix of a doc-less relations-only summary (`format_compact_scip_relations`).
const RELATIONS_PREFIX: &str = "relations: ";

/// Split the compact relations tail into whole relation labels, splitting on `", "` only
/// OUTSIDE backticks so backticked generics containing spaces (`` [`Vec<T, A>`]len() ``) stay
/// intact.
pub(super) fn split_whole_relations(rel_body: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut in_backticks = false;
    let mut start = 0usize;
    let bytes = rel_body.as_bytes();
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        match bytes[i] {
            b'`' => in_backticks = !in_backticks,
            b',' if !in_backticks && bytes[i + 1] == b' ' => {
                out.push(rel_body[start..i].trim());
                i += 1;
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    out.push(rel_body[start..].trim());
    out.retain(|s| !s.is_empty());
    out
}

/// Truncate a `<symbol>` doc summary to at most `max_bytes` bytes, always ending at a clean
/// word boundary with `"..."`: unlike `truncate_doc_summary_utf8`
/// (which keeps a mid-word cut when no whitespace sits in the budget's second half), this snaps
/// back past ANY partial trailing token, and returns empty when no clean prefix exists so the
/// caller can drop the summary instead of emitting `overview_for_namespac...`.
pub(crate) fn truncate_symbol_summary_clean(raw: &str, max_bytes: usize) -> String {
    if !raw.chars().any(char::is_alphanumeric) {
        return String::new();
    }
    if raw.len() <= max_bytes {
        return raw.to_string();
    }
    if max_bytes <= 3 {
        return String::new();
    }
    let limit = max_bytes - 3;
    let mut end = limit.min(raw.len());
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    // A cut landing exactly on whitespace is already clean: keep the whole preceding word.
    let ws_idx = if raw[end..].starts_with(char::is_whitespace) {
        end
    } else {
        match raw[..end].rfind(char::is_whitespace) {
            Some(idx) => idx,
            // Single unbroken token longer than the budget: no clean prefix exists.
            None => return String::new(),
        }
    };
    let trimmed = raw[..ws_idx].trim_end();
    if trimmed.is_empty() || !trimmed.chars().any(char::is_alphanumeric) {
        return String::new();
    }
    format!("{trimmed}...")
}

/// Word-boundary shrink loop: truncate unescaped, escape, and
/// shrink the cap proportionally until the escaped form fits `max_esc_bytes`.
fn flat_fit_escaped_summary(raw: &str, max_esc_bytes: usize) -> String {
    let mut cap = MAX_CODE_SYMBOL_DOC_SUMMARY_BYTES.min(max_esc_bytes);
    for _ in 0..4 {
        if cap == 0 {
            break;
        }
        let truncated = truncate_symbol_summary_clean(raw, cap);
        let escaped = escape_xml(&truncated);
        if escaped.len() <= max_esc_bytes {
            return escaped;
        }
        let next_cap = (cap.saturating_mul(max_esc_bytes)) / escaped.len().max(1);
        cap = next_cap.min(cap.saturating_sub(8));
    }
    String::new()
}

/// Pack a doc-less relations-only summary (`"relations: CALLS a, CALLS b"`) whole-label-at-a-time
/// from the tail within `max_esc_bytes`; returns empty (header-only entry) when not even the first
/// whole relation fits — never a flat `relations: CALLS...` / `relations:...` cut.
fn fit_relations_only_escaped(rel_body: &str, max_esc_bytes: usize) -> String {
    let mut rels: Vec<&str> = split_whole_relations(rel_body)
        .into_iter()
        .filter(|r| r.chars().any(char::is_alphanumeric))
        .collect();
    while !rels.is_empty() {
        let rel_str = rels.join(", ");
        if RELATIONS_PREFIX.len() + escaped_xml_len(&rel_str) <= max_esc_bytes {
            return format!("{RELATIONS_PREFIX}{}", escape_xml(&rel_str));
        }
        rels.pop();
    }
    String::new()
}

/// Fit an escaped `<symbol>` doc summary within `max_esc_bytes`:
/// collapse raw rustdoc newlines, never slice the relations tail mid-identifier (relations drop
/// whole from the tail, in both the `"{doc} | relations: ..."` and the doc-less
/// `"relations: ..."` shapes), and never return a summary without word characters (checked
/// before XML escaping so `&quot;` / `&lt;` entities cannot spoof alphanumeric content).
pub(super) fn fit_escaped_code_doc_summary(raw_doc: &str, max_esc_bytes: usize) -> String {
    if max_esc_bytes == 0 || raw_doc.is_empty() {
        return String::new();
    }
    // Collapse raw `\n` / `\n\n` rustdoc breaks so tag-stripped hosts never see blank-line gaps.
    let normalized = raw_doc.split_whitespace().collect::<Vec<_>>().join(" ");
    if !normalized.chars().any(char::is_alphanumeric) {
        return String::new();
    }
    let max_esc_bytes = max_esc_bytes.min(MAX_CODE_SYMBOL_DOC_SUMMARY_BYTES);
    if let Some(rel_body) = normalized
        .strip_prefix(RELATIONS_PREFIX)
        .or_else(|| normalized.strip_prefix(RELATIONS_SEP.trim_start()))
    {
        // Doc-less shape from `format_code_symbol_doc_summary(None, rels)` (or an empty doc
        // whose leading space was collapsed by whitespace normalization).
        fit_relations_only_escaped(rel_body, max_esc_bytes)
    } else if let Some((doc_part, rel_body)) = normalized.split_once(RELATIONS_SEP) {
        if doc_part.trim().is_empty() || !doc_part.chars().any(char::is_alphanumeric) {
            return fit_relations_only_escaped(rel_body, max_esc_bytes);
        }
        // Pack relations whole from the tail, giving the doc as much room as possible.
        let mut rels: Vec<&str> = split_whole_relations(rel_body)
            .into_iter()
            .filter(|r| r.chars().any(char::is_alphanumeric))
            .collect();
        let mut fitted = None;
        loop {
            let rel_str = rels.join(", ");
            let rel_cost = if rels.is_empty() {
                0
            } else {
                escaped_xml_len(&rel_str) + RELATIONS_SEP.len()
            };
            let doc_budget = max_esc_bytes.saturating_sub(rel_cost);
            if escaped_xml_len(doc_part) <= doc_budget {
                // Escape BOTH halves: relation labels can carry raw `<`/`>`/`&`/quotes from
                // generic SCIP descriptors (e.g. ``impl::[`Vec<T, A>`]len()``), and `code_symbols`
                // is an untrusted source — the five-entity escaping contract (Architecture §5.2)
                // is mandatory. `rel_cost` already budgets the escaped length, so this fits exactly.
                fitted = Some(if rels.is_empty() {
                    escape_xml(doc_part)
                } else {
                    format!(
                        "{}{RELATIONS_SEP}{}",
                        escape_xml(doc_part),
                        escape_xml(&rel_str)
                    )
                });
                break;
            }
            if rels.is_empty() {
                break;
            }
            rels.pop();
        }
        fitted.unwrap_or_else(|| flat_fit_escaped_summary(doc_part, max_esc_bytes))
    } else {
        flat_fit_escaped_summary(&normalized, max_esc_bytes)
    }
}

/// Collapse every whitespace run (incl. raw newlines) to one space: untrusted SCIP identity
/// fields must never inject extra lines into tag-stripped element text.
fn one_line(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Build the escaped `<symbol ...>` open tag and the escaped self-identifying inner header
/// `[Kind] display_name (file_path)` so tag-stripping hosts never lose symbol
/// identity and empty-doc symbols still render a non-empty line.
fn symbol_frame(sym: &CodeSymbolItem) -> (String, String) {
    let compact_sym = {
        let stripped = cortex_core::scip_prune::strip_scip_symbol_prefix(&sym.symbol);
        if stripped.is_empty() {
            sym.symbol.as_str()
        } else {
            stripped
        }
    };
    let tag_prefix = format!(
        "  <symbol file_path=\"{}\" symbol=\"{}\" kind=\"{}\" display_name=\"{}\">",
        escape_xml(&sym.file_path),
        escape_xml(compact_sym),
        escape_xml(&sym.kind),
        escape_xml(&sym.display_name),
    );
    let display = if sym.display_name.trim().is_empty() {
        one_line(compact_sym)
    } else {
        one_line(&sym.display_name)
    };
    let kind = one_line(&sym.kind);
    let file_path = one_line(&sym.file_path);
    let header = if kind.is_empty() {
        format!("{display} ({file_path})")
    } else {
        format!("[{kind}] {display} ({file_path})")
    };
    (tag_prefix, escape_xml(&header))
}

const SYMBOL_TAG_SUFFIX: &str = "</symbol>\n";
const OPEN_SYMBOLS_TAG: &str = "<code_symbols>\n";
const CLOSE_SYMBOLS_TAG: &str = "</code_symbols>\n";

/// Header-inclusive length of an entry with an empty summary (`tag + header + "\n" + suffix`).
fn empty_entry_len(tag_prefix: &str, esc_header: &str) -> usize {
    tag_prefix.len() + esc_header.len() + 1 + SYMBOL_TAG_SUFFIX.len()
}

/// Minimum `<code_symbols>` section bytes needed to fit the first `slots` symbols as
/// self-identifying header-only entries. Used by
/// `compute_tail_reserve_bytes` (clamped by the `>= 65%` active floor) so adding the inner header
/// does not starve protected symbols at tight budgets (e.g. 600–800 tokens).
pub(super) fn header_aware_symbol_floor_bytes(
    code_symbols: &[CodeSymbolItem],
    slots: usize,
) -> usize {
    if code_symbols.is_empty() || slots == 0 {
        return 0;
    }
    let entries: usize = code_symbols
        .iter()
        .take(slots)
        .map(|sym| {
            let (tag_prefix, esc_header) = symbol_frame(sym);
            empty_entry_len(&tag_prefix, &esc_header)
        })
        .sum();
    OPEN_SYMBOLS_TAG.len() + CLOSE_SYMBOLS_TAG.len() + entries
}

pub(super) struct SymbolSectionBudget<'a> {
    pub(super) token_budget: usize,
    pub(super) available_body_bytes: usize,
    pub(super) max_body_bytes: usize,
    pub(super) multi_target_slots: usize,
    pub(super) distinct_symbol_files: usize,
    pub(super) open_tag: &'a str,
    pub(super) close_tag: &'a str,
}

fn empty_entry_tokens(tag_prefix: &str, esc_header: &str) -> usize {
    let mut c = cortex_core::bpe_budget::BpeSampleCounter::default();
    c.push(tag_prefix);
    c.push(esc_header);
    c.push("\n");
    c.push(SYMBOL_TAG_SUFFIX);
    c.estimated_tokens()
}

pub(super) fn render_code_symbols_section(
    data: &RecallEnvelopeData,
    budget: &SymbolSectionBudget<'_>,
    inner: &mut String,
    rendered_symbols: &mut Vec<(String, String)>,
) {
    if data.code_symbols.is_empty() {
        return;
    }
    let reminder_reserve = if !data.review_reminders.is_empty() {
        ((budget.available_body_bytes * 5) / 100).clamp(110, 240)
    } else {
        0
    };
    let symbols_ceiling = budget.max_body_bytes.saturating_sub(reminder_reserve);
    let reminder_token_reserve = if reminder_reserve > 0 {
        reminder_reserve.div_ceil(3)
    } else {
        0
    };
    let effective_token_budget = budget
        .token_budget
        .max(64)
        .saturating_sub(reminder_token_reserve);
    let protected_slots = budget
        .multi_target_slots
        .max(if budget.distinct_symbol_files >= 2 { 2 } else { 0 })
        .min(data.code_symbols.len());
    // Multi-target floor: each later protected sibling reserves room for ITS OWN header-inclusive
    // empty entry plus a short summary (never less than 220 B) in bytes AND its own
    // header-only token cost, so the inner header can never starve a protected sibling
    // nor push syntax-dense symbol blocks past the hard BPE token ceiling.
    let mut protected_byte_reserves = Vec::with_capacity(protected_slots);
    let mut protected_token_reserves = Vec::with_capacity(protected_slots);
    for sym in data.code_symbols.iter().take(protected_slots) {
        let (tag_prefix, esc_header) = symbol_frame(sym);
        protected_byte_reserves.push(
            (empty_entry_len(&tag_prefix, &esc_header) + PROTECTED_SIBLING_SUMMARY_FLOOR_BYTES)
                .max(PROTECTED_SIBLING_RESERVE_BYTES),
        );
        protected_token_reserves.push(empty_entry_tokens(&tag_prefix, &esc_header));
    }
    let mut tok_counter = cortex_core::bpe_budget::BpeSampleCounter::default();
    tok_counter.push(budget.open_tag);
    tok_counter.push(budget.close_tag);
    tok_counter.push(inner);
    tok_counter.push(OPEN_SYMBOLS_TAG);
    tok_counter.push(CLOSE_SYMBOLS_TAG);
    let mut section = String::from(OPEN_SYMBOLS_TAG);
    let mut added_any = false;

    for (idx, sym) in data.code_symbols.iter().enumerate() {
        let (tag_prefix, esc_header) = symbol_frame(sym);
        let used = inner.len() + section.len() + CLOSE_SYMBOLS_TAG.len();
        let empty_len = empty_entry_len(&tag_prefix, &esc_header);
        if used + empty_len > symbols_ceiling {
            break;
        }
        let mut empty_probe = tok_counter;
        empty_probe.push(&tag_prefix);
        empty_probe.push(&esc_header);
        empty_probe.push("\n");
        empty_probe.push(SYMBOL_TAG_SUFFIX);
        let empty_tok = empty_probe.estimated_tokens();
        if empty_tok > effective_token_budget {
            break;
        }
        let sibling_reserve: usize = if idx < protected_slots {
            protected_byte_reserves[idx + 1..].iter().sum()
        } else {
            0
        };
        let reserved_ceiling = symbols_ceiling.saturating_sub(sibling_reserve);
        let effective_ceiling = if used + empty_len <= reserved_ceiling {
            reserved_ceiling
        } else {
            used + empty_len
        };
        let max_esc_summary = effective_ceiling.saturating_sub(used + empty_len);
        let later_protected_tokens: usize = if idx < protected_slots {
            protected_token_reserves[idx + 1..].iter().sum()
        } else {
            0
        };
        let entry_token_ceiling = effective_token_budget
            .saturating_sub(later_protected_tokens)
            .max(empty_tok);
        let esc_summary = sym
            .doc_summary
            .as_deref()
            .map(|raw| {
                if entry_token_ceiling <= empty_tok {
                    return String::new();
                }
                let allowed_toks = entry_token_ceiling.saturating_sub(empty_tok);
                let mut cap = max_esc_summary;
                for _ in 0..6 {
                    if cap == 0 {
                        break;
                    }
                    let cand = fit_escaped_code_doc_summary(raw, cap);
                    if cand.is_empty() {
                        break;
                    }
                    let mut cand_probe = empty_probe;
                    cand_probe.push(&cand);
                    let est = cand_probe.estimated_tokens();
                    if est <= entry_token_ceiling {
                        return cand;
                    }
                    let cand_toks = est.saturating_sub(empty_tok).max(1);
                    let prop_cap = cand.len().saturating_mul(allowed_toks) / cand_toks;
                    cap = prop_cap.min(cand.len().saturating_sub(1));
                }
                String::new()
            })
            .unwrap_or_default();
        let entry = if esc_summary.is_empty() {
            format!("{tag_prefix}{esc_header}\n{SYMBOL_TAG_SUFFIX}")
        } else {
            format!("{tag_prefix}{esc_header}\n{esc_summary}{SYMBOL_TAG_SUFFIX}")
        };
        let mut final_probe = tok_counter;
        final_probe.push(&entry);
        if used + entry.len() <= symbols_ceiling
            && final_probe.estimated_tokens() <= effective_token_budget
        {
            section.push_str(&entry);
            tok_counter = final_probe;
            rendered_symbols.push((sym.file_path.clone(), sym.symbol.clone()));
            added_any = true;
        } else {
            break;
        }
    }
    if added_any {
        section.push_str(CLOSE_SYMBOLS_TAG);
        inner.push_str(&section);
    }
}
