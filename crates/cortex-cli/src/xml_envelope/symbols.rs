//! `<code_symbols>` section rendering:
//! compact `<symbol symbol="...">` framing with self-identifying `[Kind] name (file_path)` inner
//! headers, single-stage unified doc + whole-relation fitting, exact 1-pass XML-text escaping
//! bounds, and demand-capped protected-slot reserves.

#![forbid(unsafe_code)]

use super::{
    CodeSymbolItem, RecallEnvelopeData, RenderedSymbolInfo, escape_xml, escape_xml_text,
};
use std::collections::HashMap;
#[cfg(test)]
pub(crate) use cortex_core::truncate_symbol_summary_clean;
#[cfg(test)]
pub(super) use cortex_core::xml_safe::{fit_escaped_symbol_summary, split_whole_relations};
pub(super) use cortex_core::xml_safe::{
    MAX_CODE_SYMBOL_DOC_SUMMARY_BYTES, fit_escaped_symbol_summary_with_rel_count,
};

/// Minimum per-sibling byte floor reserved for each later protected multi-target slot (capped by
/// the sibling's actual max entry demand).
const PROTECTED_SIBLING_RESERVE_BYTES: usize = 220;
/// Minimum doc-summary byte room reserved on top of each later protected sibling's empty entry.
const PROTECTED_SIBLING_SUMMARY_FLOOR_BYTES: usize = 40;
/// Minimum doc-summary token room reserved for each later protected sibling with a non-empty summary.
const PROTECTED_SIBLING_SUMMARY_FLOOR_TOKENS: usize = 16;

/// Legacy single-string entry point retained for unit tests.
#[cfg(test)]
pub(super) fn fit_escaped_code_doc_summary(raw_doc: &str, max_esc_bytes: usize) -> String {
    fit_escaped_symbol_summary(Some(raw_doc), &[], max_esc_bytes)
}

/// Collapse every whitespace run (incl. raw newlines) to one space so untrusted SCIP identity
/// fields never inject extra lines into tags or tag-stripped element text.
fn one_line(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Build the compact `<symbol symbol="...">\n` open tag and the XML-text-escaped self-identifying
/// inner header `[Kind] display_name (file_path)` so both XML and tag-stripped views retain full
/// identity without repeating `file_path`, `kind`, and `display_name` in attributes.
fn symbol_frame(sym: &CodeSymbolItem) -> (String, String) {
    let compact_sym = {
        let stripped = cortex_core::scip_prune::strip_scip_symbol_prefix(&sym.symbol);
        one_line(if stripped.is_empty() {
            sym.symbol.as_str()
        } else {
            stripped
        })
    };
    let tag_prefix = format!("  <symbol symbol=\"{}\">\n", escape_xml(&compact_sym));
    let display = if sym.display_name.trim().is_empty() {
        compact_sym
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
    (tag_prefix, escape_xml_text(&header))
}

const SYMBOL_TAG_SUFFIX: &str = "\n  </symbol>\n\n";
const OPEN_SYMBOLS_TAG: &str = "<code_symbols>\n";
const CLOSE_SYMBOLS_TAG: &str = "</code_symbols>\n";

/// Header-inclusive byte length of an entry without a summary line (`tag + header + suffix`).
fn empty_entry_len(tag_prefix: &str, esc_header: &str) -> usize {
    tag_prefix.len() + esc_header.len() + SYMBOL_TAG_SUFFIX.len()
}

/// Minimum `<code_symbols>` section bytes needed to fit the first `slots` symbols as
/// self-identifying header-only entries.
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
    c.push(SYMBOL_TAG_SUFFIX);
    c.estimated_tokens()
}

pub(super) fn render_code_symbols_section(
    data: &RecallEnvelopeData,
    budget: &SymbolSectionBudget<'_>,
    inner: &mut String,
    rendered_symbols: &mut Vec<(String, String)>,
    rendered_symbol_states: &mut HashMap<(String, String), RenderedSymbolInfo>,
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

    let mut tok_counter = cortex_core::bpe_budget::BpeSampleCounter::default();
    tok_counter.push(budget.open_tag);
    tok_counter.push(budget.close_tag);
    tok_counter.push(inner);
    tok_counter.push(OPEN_SYMBOLS_TAG);
    tok_counter.push(CLOSE_SYMBOLS_TAG);

    let natural_summaries: Vec<(String, u8)> = data
        .code_symbols
        .iter()
        .map(|sym| {
            fit_escaped_symbol_summary_with_rel_count(
                sym.doc_summary.as_deref(),
                &sym.outgoing_relations,
                MAX_CODE_SYMBOL_DOC_SUMMARY_BYTES,
            )
        })
        .collect();

    let initial_used = inner.len() + OPEN_SYMBOLS_TAG.len() + CLOSE_SYMBOLS_TAG.len();
    let mut protected_byte_reserves = Vec::with_capacity(protected_slots);
    let mut protected_token_reserves = Vec::with_capacity(protected_slots);
    for (sym, (full_summary, _)) in data
        .code_symbols
        .iter()
        .zip(natural_summaries.iter())
        .take(protected_slots)
    {
        let (tag_prefix, esc_header) = symbol_frame(sym);
        let empty_len = empty_entry_len(&tag_prefix, &esc_header);
        let mut init_probe = tok_counter;
        init_probe.push(&tag_prefix);
        init_probe.push(&esc_header);
        init_probe.push(SYMBOL_TAG_SUFFIX);
        // Never reserve budget for a protected sibling that cannot even fit header-only.
        if initial_used + empty_len > symbols_ceiling
            || init_probe.estimated_tokens() > effective_token_budget
        {
            protected_byte_reserves.push(0);
            protected_token_reserves.push(0);
            continue;
        }
        let max_entry_bytes = empty_len
            + if full_summary.is_empty() {
                0
            } else {
                full_summary.len() + 1
            };
        let desired_byte_reserve = if full_summary.is_empty() {
            empty_len
        } else {
            (empty_len + full_summary.len().min(PROTECTED_SIBLING_SUMMARY_FLOOR_BYTES) + 1)
                .max(PROTECTED_SIBLING_RESERVE_BYTES)
                .min(max_entry_bytes)
        };
        let summary_tok_floor = if full_summary.is_empty() {
            0
        } else {
            let mut sum_c = cortex_core::bpe_budget::BpeSampleCounter::default();
            sum_c.push("\n");
            sum_c.push(full_summary);
            sum_c
                .estimated_tokens()
                .min(PROTECTED_SIBLING_SUMMARY_FLOOR_TOKENS)
        };
        protected_byte_reserves.push(desired_byte_reserve);
        protected_token_reserves
            .push(empty_entry_tokens(&tag_prefix, &esc_header) + summary_tok_floor);
    }

    let mut section = String::from(OPEN_SYMBOLS_TAG);
    let mut added_any = false;

    for (idx, sym) in data.code_symbols.iter().enumerate() {
        let (tag_prefix, esc_header) = symbol_frame(sym);
        let used = inner.len() + section.len() + CLOSE_SYMBOLS_TAG.len();
        let empty_len = empty_entry_len(&tag_prefix, &esc_header);
        if used + empty_len > symbols_ceiling {
            continue;
        }
        let mut empty_probe = tok_counter;
        empty_probe.push(&tag_prefix);
        empty_probe.push(&esc_header);
        empty_probe.push(SYMBOL_TAG_SUFFIX);
        let empty_tok = empty_probe.estimated_tokens();
        if empty_tok > effective_token_budget {
            continue;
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
        // Account for the `'\n'` separating `{esc_header}` and `{esc_summary}` when non-empty.
        let max_esc_summary = effective_ceiling.saturating_sub(used + empty_len + 1);
        let later_protected_tokens: usize = if idx < protected_slots {
            protected_token_reserves[idx + 1..].iter().sum()
        } else {
            0
        };
        let entry_token_ceiling = effective_token_budget
            .saturating_sub(later_protected_tokens)
            .max(empty_tok);

        let (natural_summary, natural_rel_count) = &natural_summaries[idx];
        let (esc_summary, rendered_relation_count) = if !natural_summary.is_empty() {
            if entry_token_ceiling <= empty_tok || max_esc_summary == 0 {
                (String::new(), 0u8)
            } else {
                let allowed_toks = entry_token_ceiling.saturating_sub(empty_tok);
                let mut cap = max_esc_summary;
                let mut chosen = (String::new(), 0u8);
                for _ in 0..6 {
                    if cap == 0 {
                        break;
                    }
                    let (cand, cand_rels) = if cap >= natural_summary.len() {
                        (natural_summary.clone(), *natural_rel_count)
                    } else {
                        fit_escaped_symbol_summary_with_rel_count(
                            sym.doc_summary.as_deref(),
                            &sym.outgoing_relations,
                            cap,
                        )
                    };
                    if cand.is_empty() {
                        break;
                    }
                    let mut cand_probe = empty_probe;
                    cand_probe.push("\n");
                    cand_probe.push(&cand);
                    let est = cand_probe.estimated_tokens();
                    if est <= entry_token_ceiling {
                        chosen = (cand, cand_rels);
                        break;
                    }
                    let cand_toks = est.saturating_sub(empty_tok).max(1);
                    let prop_cap = cand.len().saturating_mul(allowed_toks) / cand_toks;
                    cap = prop_cap.min(cand.len().saturating_sub(1));
                }
                chosen
            }
        } else {
            (String::new(), 0u8)
        };

        let entry = if esc_summary.is_empty() {
            format!("{tag_prefix}{esc_header}{SYMBOL_TAG_SUFFIX}")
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
            let is_full_delivery =
                esc_summary == *natural_summary && rendered_relation_count == *natural_rel_count;
            let info = RenderedSymbolInfo {
                rendered_summary_bytes: esc_summary.len(),
                rendered_relation_count,
                is_full_delivery,
            };
            rendered_symbol_states
                .entry((sym.file_path.clone(), sym.symbol.clone()))
                .and_modify(|existing| {
                    let existing_rank = (
                        existing.rendered_relation_count,
                        existing.rendered_summary_bytes,
                    );
                    let new_rank = (info.rendered_relation_count, info.rendered_summary_bytes);
                    if new_rank > existing_rank {
                        existing.rendered_relation_count = info.rendered_relation_count;
                        existing.rendered_summary_bytes = info.rendered_summary_bytes;
                    }
                    existing.is_full_delivery |= info.is_full_delivery;
                })
                .or_insert(info);
            rendered_symbols.push((sym.file_path.clone(), sym.symbol.clone()));
            added_any = true;
        } else {
            continue;
        }
    }
    if added_any {
        section.push_str(CLOSE_SYMBOLS_TAG);
        inner.push_str(&section);
    }
}
