//! Normative lexical piercing rescue (`Step 4`), review-horizon evaluation, and U-Gate v2
//! chatter-only SCIP skip helpers split from `retrieval.rs`.

#![forbid(unsafe_code)]

use super::RecallNodeHit;
use crate::rcu::{ActiveSnapshot, IndexedNode};
use crate::tensor::Embedder;
use std::collections::{HashMap, HashSet};

fn parse_ymd_days(iso: &str) -> Option<i64> {
    if iso.len() < 10 {
        return None;
    }
    let y: i64 = iso[0..4].parse().ok()?;
    let m: i64 = iso[5..7].parse().ok()?;
    let d: i64 = iso[8..10].parse().ok()?;
    Some(y * 365 + (y / 4) + m * 30 + d)
}

pub(super) fn is_review_horizon_due(
    valid_from: &str,
    horizon_days: i64,
    now_iso_opt: Option<&str>,
) -> bool {
    let Some(now_iso) = now_iso_opt else {
        return false;
    };
    let (Some(start_d), Some(now_d)) = (parse_ymd_days(valid_from), parse_ymd_days(now_iso)) else {
        return false;
    };
    now_d.saturating_sub(start_d) >= horizon_days
}

/// Minimum `IntentClass::ChatterAck` softmax probability required to skip SCIP code-symbol
/// lookup on pure conversational turns (`ADR-0008` U-Gate v2).
pub(crate) const SCIP_CHATTER_PROB_FLOOR: f32 = 0.50;
/// Minimum probability margin between `ChatterAck` and the strongest non-chatter class required
/// to skip SCIP code-symbol lookup (`QuestionExplain` and `EphemeralTaskDebug` are never muted).
pub(crate) const SCIP_CHATTER_MARGIN_FLOOR: f32 = 0.20;

/// Returns `true` when `recall_context` should skip `cortex_code.sqlite` SCIP symbol lookup
/// because the prompt is confident pure conversational chatter (`ADR-0008` U-Gate v2
/// `IntentClass::ChatterAck`).
///
/// Strictly fails open (returns `false`, preserving SCIP lookup) unless ALL hold:
/// 1. `embedder.is_neural_e5()` is `true` (`ADR-0008` §3 — never score deterministic/pread vectors),
/// 2. `active_paths` has no non-empty path focus,
/// 3. `!query_has_code_shaped_token(raw_query)` (any `_`, `::`, `/`, digits, dotted path, or `CamelCase`),
/// 4. `query_vec` is a valid finite 384-dim E5 vector,
/// 5. `head.score(query_vec)` classifies `IntentClass::ChatterAck` with confident probability & margin.
pub(crate) fn should_skip_scip_for_chatter_with_head(
    embedder: &dyn Embedder,
    head: &crate::ugate::DecisionHead,
    raw_query: &str,
    query_vec: &[f32],
    active_paths: &[String],
) -> bool {
    if !embedder.is_neural_e5()
        || crate::path_globs::has_meaningful_active_paths(active_paths)
        || crate::scip_prune::query_has_code_shaped_token(raw_query)
        || query_vec.len() != crate::ugate::DECISION_HEAD_INPUT_DIM
        || query_vec.iter().any(|v| !v.is_finite())
    {
        return false;
    }
    let score = head.score(query_vec);
    let chatter_prob = score.probs[crate::ugate::IntentClass::ChatterAck as usize];
    let best_non_chatter = score.probs[crate::ugate::IntentClass::StandingRule as usize]
        .max(score.probs[crate::ugate::IntentClass::QuestionExplain as usize])
        .max(score.probs[crate::ugate::IntentClass::EphemeralTaskDebug as usize]);
    score.best_class == crate::ugate::IntentClass::ChatterAck
        && chatter_prob >= SCIP_CHATTER_PROB_FLOOR
        && (chatter_prob - best_non_chatter) >= SCIP_CHATTER_MARGIN_FLOOR
}

pub(super) struct NormativeRescueCorpusCtx {
    pub(super) word_groups: Vec<Vec<(String, bool, bool)>>,
    pub(super) corpus_df: HashMap<String, usize>,
    pub(super) heading_df: HashMap<String, usize>,
    pub(super) total_docs: usize,
}

/// Lazily compute workspace-corpus normative document frequency (`corpus_df` over `title + ### +
/// ## Decision`, and `heading_df` over `title + ###` headings) for `raw_query`'s distinct word
/// token groups strictly across live recallable nodes (`Step 4`). Zero static stop-words (`ADR-0008`).
pub(super) fn build_normative_rescue_corpus_df(
    snap: &ActiveSnapshot,
    namespace: &str,
    effective_egress: &str,
    raw_query: &str,
) -> NormativeRescueCorpusCtx {
    let mut word_groups = crate::bpe_budget::extract_query_word_token_groups(raw_query);
    if word_groups.is_empty() {
        return NormativeRescueCorpusCtx {
            word_groups,
            corpus_df: HashMap::new(),
            heading_df: HashMap::new(),
            total_docs: 0,
        };
    }
    // Evaluate code-bearing and longer compound word groups first so subtokens of an already
    // matched compound word (`core` vs `cortex-core`, `env` vs `.env`) cannot double-count
    // regardless of word order in the query (`Step 4` Round-2 Blocking #1).
    word_groups.sort_by(|a, b| {
        let a_code = a.iter().any(|(_, c, _)| *c);
        let b_code = b.iter().any(|(_, c, _)| *c);
        let a_max = a.iter().map(|(t, _, _)| t.len()).max().unwrap_or(0);
        let b_max = b.iter().map(|(t, _, _)| t.len()).max().unwrap_or(0);
        let a_first = a.first().map(|(t, _, _)| t.as_str()).unwrap_or("");
        let b_first = b.first().map(|(t, _, _)| t.as_str()).unwrap_or("");
        b_code
            .cmp(&a_code)
            .then_with(|| b_max.cmp(&a_max))
            .then_with(|| a_first.cmp(b_first))
    });
    let query_tok_set: HashSet<&str> = word_groups
        .iter()
        .flat_map(|g| g.iter().map(|(t, _, _)| t.as_str()))
        .collect();

    let delta_active = snap.delta.iter_active();
    let mut live_nodes: Vec<&IndexedNode> = Vec::new();
    let mut seen_uids: HashSet<&str> = HashSet::new();
    // Walk newest delta entries first and record every namespace-matching UID in `seen_uids`
    // BEFORE checking `is_live_recallable()` / egress so a newer tombstoned or local_only delta
    // version masks any older base-snapshot slot for the same UID (`Step 4` Round-2 Nit #3).
    for entry in delta_active.iter().rev() {
        let n = &entry.node;
        if n.namespace != namespace {
            continue;
        }
        if !seen_uids.insert(n.uid.as_str()) {
            continue;
        }
        if n.is_live_recallable() && n.sensitivity.is_allowed_for_egress(effective_egress) {
            live_nodes.push(n);
            if live_nodes.len() >= 256 {
                break;
            }
        }
    }
    if live_nodes.len() < 256 {
        for (slot, n) in snap.nodes.iter().enumerate() {
            if !snap.is_slot_active(slot) {
                continue;
            }
            if n.namespace != namespace {
                continue;
            }
            if !seen_uids.insert(n.uid.as_str()) {
                continue;
            }
            if n.is_live_recallable() && n.sensitivity.is_allowed_for_egress(effective_egress) {
                live_nodes.push(n);
                if live_nodes.len() >= 256 {
                    break;
                }
            }
        }
    }

    let total_docs = live_nodes.len();
    let mut corpus_df: HashMap<String, usize> = HashMap::with_capacity(query_tok_set.len());
    let mut heading_df: HashMap<String, usize> = HashMap::with_capacity(query_tok_set.len());
    let mut present: HashSet<&str> = HashSet::with_capacity(query_tok_set.len());
    let mut heading_buf = String::new();
    let mut combined = String::new();
    for n in &live_nodes {
        let (sec_headings, norm_body) =
            crate::bpe_budget::extract_normative_decision_headings_and_body(&n.body);
        heading_buf.clear();
        heading_buf.push_str(&n.title);
        if !sec_headings.is_empty() {
            heading_buf.push(' ');
            heading_buf.push_str(&sec_headings);
        }
        crate::bpe_budget::collect_present_query_tokens(&heading_buf, &query_tok_set, &mut present);
        for &qt in &present {
            *heading_df.entry(qt.to_string()).or_insert(0) += 1;
        }
        combined.clear();
        combined.push_str(&heading_buf);
        if !norm_body.is_empty() {
            combined.push(' ');
            combined.push_str(&norm_body);
        }
        crate::bpe_budget::collect_present_query_tokens(&combined, &query_tok_set, &mut present);
        for &qt in &present {
            *corpus_df.entry(qt.to_string()).or_insert(0) += 1;
        }
    }
    NormativeRescueCorpusCtx {
        word_groups,
        corpus_df,
        heading_df,
        total_docs,
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub(super) struct NormativePiercingMatch {
    pub(super) matched_words: usize,
    pub(super) matched_code: usize,
    pub(super) matched_heading: usize,
    pub(super) matched_rare_heading: usize,
    pub(super) matched_moderate_code: usize,
}

fn insert_credited_token_and_parts(tok: &str, credited: &mut HashSet<String>) {
    credited.insert(tok.to_string());
    if let Some(stripped_dot) = tok.strip_prefix('.')
        && !stripped_dot.is_empty()
    {
        credited.insert(stripped_dot.to_string());
    }
    for seg in tok.split(['/', ':', '.']) {
        if seg.is_empty() {
            continue;
        }
        let canon = seg.replace('-', "_");
        credited.insert(canon.clone());
        for part in canon.split('_') {
            if part.chars().count() >= 3 {
                credited.insert(part.to_string());
            }
        }
    }
}

/// Count normative lexical piercing evidence between `raw_query`'s deduplicated word token groups
/// and `hit`'s strictly normative `(title + ### headings + ## Decision)` text (excluding
/// `path_globs:`, `Scope boundary:`, and `## Context` cross-references) (`Step 4`).
pub(super) fn count_normative_piercing_matches(
    hit: &RecallNodeHit,
    word_groups: &[Vec<(String, bool, bool)>],
    corpus_df: &HashMap<String, usize>,
    heading_df: &HashMap<String, usize>,
    total_docs: usize,
) -> NormativePiercingMatch {
    let (sec_headings, norm_body) =
        crate::bpe_budget::extract_normative_decision_headings_and_body(&hit.body);
    let heading_text = if sec_headings.is_empty() {
        hit.title.clone()
    } else {
        format!("{} {sec_headings}", hit.title)
    };
    let heading_toks = crate::bpe_budget::extract_distill_tokens_with_flags(&heading_text);
    let mut hit_toks = crate::bpe_budget::extract_distill_tokens_with_flags(&norm_body);
    for (tok, (is_code, is_acr)) in &heading_toks {
        hit_toks
            .entry(tok.clone())
            .and_modify(|(prev_code, prev_acr)| {
                *prev_code |= *is_code;
                *prev_acr |= *is_acr;
            })
            .or_insert((*is_code, *is_acr));
    }
    if hit_toks.is_empty() {
        return NormativePiercingMatch::default();
    }

    let mut out = NormativePiercingMatch::default();
    let mut credited_tokens: HashSet<String> = HashSet::new();
    for group in word_groups {
        // Strict total order key so selection is 100% deterministic across runs (`Blocking #1`):
        // `(is_code && in_heading, is_code, in_heading, is_rare_heading, tok.len(), Reverse(tok))`.
        let mut best_rare: Option<(&str, bool, bool, bool)> = None;
        let mut best_moderate_code: Option<(&str, bool)> = None;
        for (tok, q_is_code, q_is_acr) in group {
            let Some(&(hit_is_code, hit_is_acr)) = hit_toks.get(tok.as_str()) else {
                continue;
            };
            if credited_tokens.contains(tok.as_str()) {
                continue;
            }
            let is_code = *q_is_code || hit_is_code;
            let is_acronym = *q_is_acr || hit_is_acr;
            let doc_freq = corpus_df.get(tok.as_str()).copied().unwrap_or(0);
            // A token present in every live workspace ADR has zero discriminative power.
            if total_docs >= 2 && doc_freq >= total_docs {
                continue;
            }
            let char_len = tok.chars().count();
            let in_heading = heading_toks.contains_key(tok.as_str());
            let h_df = heading_df.get(tok.as_str()).copied().unwrap_or(0);
            let is_rare_heading = in_heading
                && total_docs >= 4
                && char_len >= 3
                && h_df <= 2
                && h_df * 10 <= total_docs * 2
                && (is_code || is_acronym || char_len >= 5)
                && doc_freq * 10 <= total_docs * 4;
            let rare_enough = is_rare_heading
                || if is_code {
                    if total_docs <= 1 {
                        true
                    } else if total_docs < 4 {
                        doc_freq <= 1
                    } else {
                        doc_freq * 10 <= total_docs * 4
                    }
                } else if char_len >= 4 {
                    if total_docs <= 1 {
                        true
                    } else if total_docs < 4 {
                        doc_freq <= 1
                    } else {
                        doc_freq * 10 <= total_docs * 3
                    }
                } else if char_len == 3 && is_acronym {
                    // Only ALL-CAPS technical acronyms (`FFI`, `SQL`, `JWT`, `UDS`) qualify at len 3.
                    if total_docs <= 1 {
                        true
                    } else if total_docs < 4 {
                        doc_freq <= 1
                    } else {
                        doc_freq * 5 <= total_docs
                    }
                } else {
                    false
                };
            if rare_enough {
                let cand_key = (
                    is_code && in_heading,
                    is_code,
                    in_heading,
                    is_rare_heading,
                    tok.len(),
                    std::cmp::Reverse(tok.as_str()),
                );
                let replace = best_rare.is_none_or(|(b_tok, b_code, b_heading, b_rare_h)| {
                    let best_key = (
                        b_code && b_heading,
                        b_code,
                        b_heading,
                        b_rare_h,
                        b_tok.len(),
                        std::cmp::Reverse(b_tok),
                    );
                    cand_key > best_key
                });
                if replace {
                    best_rare = Some((tok.as_str(), is_code, in_heading, is_rare_heading));
                }
            } else if is_code
                && total_docs >= 4
                && doc_freq < total_docs
                && doc_freq * 100 <= total_docs * 85
            {
                // Workspace-common code identifier (e.g. `cortex-core` across ~75% of monorepo ADRs):
                // never sufficient on its own; only pairs with an independent `is_rare_heading` topic
                // token from a distinct word group (`Nit #1`).
                let cand_key = (in_heading, tok.len(), std::cmp::Reverse(tok.as_str()));
                let replace = best_moderate_code.is_none_or(|(b_tok, b_heading)| {
                    cand_key > (b_heading, b_tok.len(), std::cmp::Reverse(b_tok))
                });
                if replace {
                    best_moderate_code = Some((tok.as_str(), in_heading));
                }
            }
        }
        if let Some((tok, is_code, in_heading, is_rare_heading)) = best_rare {
            insert_credited_token_and_parts(tok, &mut credited_tokens);
            out.matched_words += 1;
            if is_code {
                out.matched_code += 1;
            }
            if in_heading {
                out.matched_heading += 1;
            }
            if is_rare_heading {
                out.matched_rare_heading += 1;
            }
        } else if let Some((tok, _)) = best_moderate_code {
            insert_credited_token_and_parts(tok, &mut credited_tokens);
            out.matched_moderate_code += 1;
        }
    }
    out
}
