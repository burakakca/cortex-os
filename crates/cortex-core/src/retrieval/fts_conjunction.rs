//! Monotonic selective multi-code conjunction analysis, non-steelman line scanning, and
//! per-parent compound `snake_case` sub-token dominance helpers for FTS recall filtering.

#![forbid(unsafe_code)]

use super::fts_filter::{
    RECALL_NEURAL_FTS_STRONG_LEXICAL_FLOOR, RECALL_NEURAL_FTS_STRONG_LEXICAL_MEDIAN_MARGIN,
    ScoredFtsHit,
};
use super::fts_match::FtsQueryMatcher;
use super::fts_tokens::{for_each_fts_token, normalized_corpus_idf};
use crate::rcu::IndexedNode;

/// Neural cosine floor above which selective conjunction matches on focused workspaces (where
/// `vec_bg_median` is tight) are admitted unconditionally, aligned with the vector-only escape
/// floor in `retrieval.rs`.
const CONJUNCTION_NEURAL_ESCAPE_COSINE: f32 = 0.89;

/// Neural cosine floor for selective conjunction on IVF workspaces (`vec_bg_median == None`),
/// aligned with `RECALL_NEURAL_VEC_ONLY_NO_MEDIAN_FLOOR` (`0.85`) in `retrieval.rs`.
const CONJUNCTION_NEURAL_IVF_FLOOR: f32 = 0.85;

/// Cap on the monotonic bonus contributed by non-discriminative code tokens inside a selective
/// conjunction so moderate-DF code tokens never outweigh genuine rare discriminative tokens.
const MAX_CONJUNCTION_BONUS_IDF: f64 = 0.75;

/// Fixed-width 256-bit exact-match mask matching `MAX_DIRECT_QUERY_TOKENS = 256` so every direct
/// code/domain query token receives a bit slot without order-dependent starvation.
pub(super) type ExactMask = [u64; 4];

const ZERO_MASK: ExactMask = [0; 4];

#[inline]
fn mask_set(mask: &mut ExactMask, bit: u8) -> bool {
    let word = (bit as usize) >> 6;
    let bit_mask = 1u64 << (bit & 63);
    if (mask[word] & bit_mask) == 0 {
        mask[word] |= bit_mask;
        true
    } else {
        false
    }
}

#[inline]
fn mask_count_ones(mask: &ExactMask) -> usize {
    (mask[0].count_ones() + mask[1].count_ones() + mask[2].count_ones() + mask[3].count_ones())
        as usize
}

#[inline]
fn mask_contains(doc: &ExactMask, req: &ExactMask) -> bool {
    (doc[0] & req[0]) == req[0]
        && (doc[1] & req[1]) == req[1]
        && (doc[2] & req[2]) == req[2]
        && (doc[3] & req[3]) == req[3]
}

#[inline]
fn mask_is_zero(mask: &ExactMask) -> bool {
    *mask == ZERO_MASK
}

/// Walk every line of `body`, tracking fenced code blocks, `## Decision` `### ` headings, and
/// `## Steelman Coverage` boundaries. Stops early if `visit` returns `false`.
fn for_each_body_line(body: &str, mut visit: impl FnMut(&str, bool, bool, bool, bool) -> bool) {
    let mut in_decision = false;
    let mut in_steelman = false;
    let mut fence_state: Option<(u8, usize)> = None;
    for line in body.lines() {
        let trimmed = line.trim();
        let first_b = trimmed.as_bytes().first().copied();
        if let Some((f_char, f_len)) = fence_state {
            if first_b == Some(f_char) {
                let run = trimmed.bytes().take_while(|&b| b == f_char).count();
                if run >= f_len && trimmed[run..].trim().is_empty() {
                    fence_state = None;
                }
            }
        } else if matches!(first_b, Some(b'`') | Some(b'~')) {
            let f_char = first_b.unwrap();
            let run = trimmed.bytes().take_while(|&b| b == f_char).count();
            if run >= 3 && (f_char == b'~' || !trimmed[run..].contains('`')) {
                fence_state = Some((f_char, run));
            }
        }
        let in_fence = fence_state.is_some();
        if !in_fence && let Some(h2) = trimmed.strip_prefix("## ") {
            let h2_t = h2.trim();
            in_decision = h2_t.eq_ignore_ascii_case("decision");
            in_steelman = h2_t.eq_ignore_ascii_case("steelman coverage");
        }
        let is_decision_h3 = !in_fence && !in_steelman && in_decision && trimmed.starts_with("### ");
        if !visit(line, in_fence, is_decision_h3, in_decision, in_steelman) {
            break;
        }
    }
}

/// Walk every line of `body` outside `## Steelman Coverage`, tracking fenced code blocks and
/// emitting `(line, in_fence, is_decision_h3, in_decision)`. Shared with per-document scoring so
/// `## Steelman Coverage` cross-references never drift between corpus scanning and scoring.
pub(super) fn for_each_non_steelman_line(
    body: &str,
    mut visit: impl FnMut(&str, bool, bool, bool),
) {
    for_each_body_line(
        body,
        |line, in_fence, is_decision_h3, in_decision, in_steelman| {
            if !in_steelman {
                visit(line, in_fence, is_decision_h3, in_decision);
            }
            true
        },
    );
}

pub(super) struct CorpusConjunctionState {
    pub(super) df: Vec<usize>,
    pub(super) non_steelman_df: Vec<usize>,
    pub(super) exact_df: Vec<usize>,
    pub(super) bit_of_entry: Vec<Option<u8>>,
    pub(super) doc_exact_masks: Vec<ExactMask>,
    pub(super) conj_code: Vec<bool>,
    pub(super) conj_domain: Vec<bool>,
    pub(super) can_form_conjunction: bool,
    pub(super) has_unseen_code_token: bool,
}

/// Compute per-token corpus DF across `live_nodes` alongside 256-bit non-steelman exact-match
/// masks and non-steelman morphological DF so conjunction eligibility stays immune to
/// `## Steelman Coverage` cross-references and morphological plural drift.
pub(super) fn build_corpus_conjunction_state(
    live_nodes: &[&IndexedNode],
    matcher: &FtsQueryMatcher,
) -> CorpusConjunctionState {
    let entries = matcher.entries();
    let num_tokens = entries.len();
    let total_docs = live_nodes.len();

    let mut bit_of_entry: Vec<Option<u8>> = vec![None; num_tokens];
    let mut next_bit = 0usize;
    for (idx, entry) in entries.iter().enumerate() {
        if !matcher.is_synthetic_subtoken(idx)
            && (entry.is_code || entry.char_len >= 6)
            && next_bit < 256
        {
            bit_of_entry[idx] = Some(next_bit as u8);
            next_bit += 1;
        }
    }
    let exact_cap = next_bit;

    let mut df: Vec<usize> = vec![0; num_tokens];
    let mut non_steelman_df: Vec<usize> = vec![0; num_tokens];
    let mut exact_df: Vec<usize> = vec![0; num_tokens];
    let mut doc_exact_masks: Vec<ExactMask> = Vec::with_capacity(total_docs);
    let mut lower_buf = String::with_capacity(64);
    let mut fold_buf = String::with_capacity(64);
    let mut seen_gen: Vec<u32> = vec![0; num_tokens];
    let mut ns_seen_gen: Vec<u32> = vec![0; num_tokens];
    let mut cur_gen = 0u32;

    for node in live_nodes {
        cur_gen = cur_gen.wrapping_add(1);
        if cur_gen == 0 {
            seen_gen.fill(0);
            ns_seen_gen.fill(0);
            cur_gen = 1;
        }
        let mut matched_count = 0usize;
        let mut ns_matched_count = 0usize;
        let mut exact_mask = ZERO_MASK;
        let mut scan_text = |text: &str, exact_allowed: bool| -> bool {
            let mut keep_going = true;
            for_each_fts_token(text, false, &mut lower_buf, |tok, _, _, _| {
                matcher.for_each_match(tok, &mut fold_buf, |idx, is_exact| {
                    if exact_allowed {
                        if ns_seen_gen[idx] != cur_gen {
                            ns_seen_gen[idx] = cur_gen;
                            non_steelman_df[idx] += 1;
                            ns_matched_count += 1;
                        }
                        if is_exact
                            && let Some(bit) = bit_of_entry[idx]
                            && mask_set(&mut exact_mask, bit)
                        {
                            exact_df[idx] += 1;
                        }
                    }
                    if seen_gen[idx] != cur_gen {
                        seen_gen[idx] = cur_gen;
                        df[idx] += 1;
                        matched_count += 1;
                    }
                    if matched_count == num_tokens
                        && ns_matched_count == num_tokens
                        && mask_count_ones(&exact_mask) >= exact_cap
                    {
                        keep_going = false;
                        return false;
                    }
                    true
                })
            });
            keep_going
        };
        if scan_text(node.title.as_str(), true) {
            // Single-pass body scan: update full corpus DF across every line while excluding
            // `## Steelman Coverage` cross-references from `non_steelman_df` and `doc_exact_masks`.
            for_each_body_line(node.body.as_str(), |line, _, _, _, in_steelman| {
                scan_text(line, !in_steelman)
            });
        }
        doc_exact_masks.push(exact_mask);
    }

    let mut conj_code: Vec<bool> = vec![false; num_tokens];
    let mut conj_domain: Vec<bool> = vec![false; num_tokens];
    let mut conj_code_count = 0usize;
    let mut conj_domain_count = 0usize;
    let mut has_unseen_code_token = false;

    for (idx, entry) in entries.iter().enumerate() {
        if matcher.is_suppressed_by_seen_parent(idx, &non_steelman_df) {
            continue;
        }
        let doc_freq = df[idx];
        if doc_freq == 0 {
            let starts_with_digit = entry
                .folded
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_digit);
            if entry.is_code
                && !matcher.is_synthetic_subtoken(idx)
                && !starts_with_digit
                && !matcher.is_decomposed_compound_with_seen_sub(idx, &non_steelman_df)
            {
                has_unseen_code_token = true;
            }
            continue;
        }
        let ns_exact_df = exact_df[idx];
        let ns_morph_df = non_steelman_df[idx];
        if total_docs >= 6
            && bit_of_entry[idx].is_some()
            && ns_exact_df > 0
            && !matcher.is_synthetic_subtoken(idx)
        {
            if entry.is_code
                && ns_exact_df < total_docs
                && ns_exact_df * 20 <= total_docs * 17
            {
                conj_code[idx] = true;
                conj_code_count += 1;
            } else if !entry.is_code
                && entry.char_len >= 6
                && ns_morph_df > 0
                && ns_morph_df < total_docs
                && ns_morph_df * 5 <= total_docs * 2
            {
                conj_domain[idx] = true;
                conj_domain_count += 1;
            }
        }
    }

    let can_form_conjunction =
        conj_code_count >= 2 || (conj_code_count >= 1 && conj_domain_count >= 1);

    CorpusConjunctionState {
        df,
        non_steelman_df,
        exact_df,
        bit_of_entry,
        doc_exact_masks,
        conj_code,
        conj_domain,
        can_form_conjunction,
        has_unseen_code_token,
    }
}

/// Evaluate order-independent, superset-monotone selective code conjunction and compute its
/// bounded non-discriminative bonus IDF score.
#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_selective_code_conjunction(
    state: &CorpusConjunctionState,
    matcher: &FtsQueryMatcher,
    discriminative: &[bool],
    title_matched: &[bool],
    h3_matched: &[bool],
    body_matched: &[usize],
    exact_matched: &[bool],
    total_docs: usize,
    is_neural_e5: bool,
    explicit_uid: bool,
    rare_code_matches: usize,
    sim_opt: Option<f32>,
    vec_bg_median: Option<f32>,
) -> (bool, f64) {
    if total_docs < 6 || !state.can_form_conjunction {
        return (false, 0.0);
    }

    let mut matched_codes: Vec<usize> = Vec::new();
    let mut matched_domains: Vec<usize> = Vec::new();
    let mut conj_mask = ZERO_MASK;
    let mut bonus_idf = 0.0f64;

    for idx in 0..matcher.len() {
        let in_primary_title = title_matched[idx];
        let in_any_heading = in_primary_title || h3_matched[idx];
        let body_tf = body_matched[idx];
        if !exact_matched[idx] || !(in_any_heading || body_tf > 0) {
            continue;
        }
        let Some(bit) = state.bit_of_entry[idx] else {
            continue;
        };
        if state.conj_code[idx] {
            matched_codes.push(idx);
            let _ = mask_set(&mut conj_mask, bit);
            if !discriminative[idx] {
                let base_mult = if in_primary_title { 1.50 } else { 1.0 };
                let tf_factor = 1.0 + 0.20 * (body_tf.clamp(1, 16) as f64).ln();
                bonus_idf += 0.20
                    * normalized_corpus_idf(state.exact_df[idx], total_docs)
                    * base_mult
                    * tf_factor;
            }
        } else if state.conj_domain[idx] {
            matched_domains.push(idx);
            let _ = mask_set(&mut conj_mask, bit);
        }
    }

    if matched_codes.is_empty() || mask_is_zero(&conj_mask) {
        return (false, 0.0);
    }

    // Order-independent distinct-concept check: true iff some matched code token pairs with
    // another matched code or discriminative domain token representing a distinct concept.
    let has_distinct_pair = matched_codes.iter().enumerate().any(|(pos, &c_idx)| {
        matched_codes[pos + 1..]
            .iter()
            .any(|&other| !matcher.is_same_concept(c_idx, other))
            || matched_domains
                .iter()
                .any(|&d_idx| !matcher.is_same_concept(c_idx, d_idx))
    });
    if !has_distinct_pair {
        return (false, 0.0);
    }

    let joint_df = state
        .doc_exact_masks
        .iter()
        .filter(|m| mask_contains(m, &conj_mask))
        .count();
    if joint_df == 0 || joint_df * 10 > total_docs * 3 {
        return (false, 0.0);
    }

    // Symmetric neural sanity check for selective conjunction hits without rare code tokens:
    // withhold conjunction-only admission and bonus IDF on flat-median hubs regardless of `in_vec`
    // or `disc_matches`, while preserving high-cosine (`>= 0.89`) focused-workspace matches,
    // IVF (`vec_bg_median == None`, `>= 0.85`) matches, and normal discriminative/homogeneous paths.
    if is_neural_e5
        && !explicit_uid
        && rare_code_matches == 0
        && let Some(sim) = sim_opt
    {
        let high_escape = sim >= CONJUNCTION_NEURAL_ESCAPE_COSINE;
        let ivf_escape = vec_bg_median.is_none() && sim >= CONJUNCTION_NEURAL_IVF_FLOOR;
        let margin_ok = sim >= RECALL_NEURAL_FTS_STRONG_LEXICAL_FLOOR
            && vec_bg_median.is_some_and(|med| {
                med.is_finite() && (sim - med) >= RECALL_NEURAL_FTS_STRONG_LEXICAL_MEDIAN_MARGIN
            });
        if !high_escape && !ivf_escape && !margin_ok {
            return (false, 0.0);
        }
    }

    (true, bonus_idf.min(MAX_CONJUNCTION_BONUS_IDF))
}

/// Apply per-parent strict-superset dominance over single-synthetic-subtoken hits: a hit that
/// matched only one synthetic sub-token `S` of an unseen compound `snake_case` parent `P` (with no
/// direct discriminative/code token match) is dropped when body-only — or scaled `0.40x` and
/// ranked below dominating peers when title/heading-matched — strictly when another admitted peer
/// matched `S` itself plus at least one other informative sibling segment of `P`.
pub(super) fn apply_multi_subtoken_competition(
    scored: &mut Vec<ScoredFtsHit>,
    matcher: &FtsQueryMatcher,
    df: &[usize],
) {
    let dominated_flags: Vec<bool> = scored
        .iter()
        .enumerate()
        .map(|(i, cand)| {
            let Some(sub_idx) = cand.sole_synthetic_sub else {
                return false;
            };
            let unseen_parents = matcher.unseen_parent_indices(sub_idx, df);
            if unseen_parents.is_empty() {
                return false;
            }
            scored.iter().enumerate().any(|(j, peer)| {
                i != j
                    && peer.compound_sibling_matches.contains(&sub_idx)
                    && unseen_parents.iter().any(|&p| {
                        peer.compound_sibling_matches
                            .iter()
                            .any(|&other| other != sub_idx && matcher.has_compound_origin(other, p))
                    })
            })
        })
        .collect();

    if !dominated_flags.iter().any(|&d| d) {
        return;
    }

    let mut idx = 0usize;
    scored.retain_mut(|s| {
        let is_dom = dominated_flags[idx];
        idx += 1;
        if !is_dom {
            return true;
        }
        if s.explicit_uid || s.disc_title_matches >= 1 || s.dominant_heading_disc_matches >= 1 {
            s.dominated_single_sub = true;
            s.weighted_idf_score *= 0.40;
            s.disc_idf_score *= 0.40;
            true
        } else {
            false
        }
    });
}
