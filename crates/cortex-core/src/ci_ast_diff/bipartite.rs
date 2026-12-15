//! Rule 2 & Rule 4: Exact Kuhn-Munkres (Hungarian) 1-to-1 Max-Weight Bipartite Matcher.

#![forbid(unsafe_code)]

use crate::ast_synthesis::split_scoped_function_name;
use crate::ci_ast_diff::{
    ExtractedAstFunction, MAX_BIPARTITE_DIM, MOVED_SYMBOL_MIN_JACCARD, MOVED_SYMBOL_MIN_LINES,
    MOVED_SYMBOL_MIN_SUBSTANTIVE_TOKENS, MOVED_SYMBOL_MIN_TOKENS, MOVED_SYMBOL_WARNING_TAG,
    MovedSymbolCandidate, Tier1AstDiffConfig,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

type ExactTwinKey<'a> = (&'a str, &'a str, &'a [String], &'a BTreeSet<String>);
type ShiftedAnonKey<'a> = (&'a str, &'a str, &'a [String], &'a BTreeSet<String>);

struct PreparedTokenBag<'a> {
    total_len: usize,
    counts: Vec<(&'a str, usize)>,
}

fn prepare_token_bag(tokens: &[String]) -> PreparedTokenBag<'_> {
    if tokens.is_empty() {
        return PreparedTokenBag { total_len: 0, counts: Vec::new() };
    }
    let mut sorted: Vec<&str> = tokens.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    let mut counts: Vec<(&str, usize)> = Vec::with_capacity(sorted.len().min(64));
    for tok in sorted {
        if let Some(last) = counts.last_mut()
            && last.0 == tok
        {
            last.1 += 1;
            continue;
        }
        counts.push((tok, 1));
    }
    PreparedTokenBag { total_len: tokens.len(), counts }
}

#[inline]
fn bag_jaccard_with_threshold(
    a: &PreparedTokenBag<'_>,
    b: &PreparedTokenBag<'_>,
    min_threshold: f64,
) -> f64 {
    if a.total_len == 0 && b.total_len == 0 {
        return 1.0;
    }
    if a.total_len == 0 || b.total_len == 0 {
        return 0.0;
    }
    let min_len = a.total_len.min(b.total_len) as f64;
    let max_len = a.total_len.max(b.total_len) as f64;
    if (min_len / max_len) + 1e-12 < min_threshold {
        return 0.0;
    }
    let (mut ia, mut ib, mut intersection, mut union) = (0usize, 0usize, 0usize, 0usize);
    while ia < a.counts.len() && ib < b.counts.len() {
        match a.counts[ia].0.cmp(b.counts[ib].0) {
            std::cmp::Ordering::Equal => {
                let (ca, cb) = (a.counts[ia].1, b.counts[ib].1);
                intersection += ca.min(cb);
                union += ca.max(cb);
                ia += 1;
                ib += 1;
            }
            std::cmp::Ordering::Less => {
                union += a.counts[ia].1;
                ia += 1;
            }
            std::cmp::Ordering::Greater => {
                union += b.counts[ib].1;
                ib += 1;
            }
        }
    }
    while ia < a.counts.len() {
        union += a.counts[ia].1;
        ia += 1;
    }
    while ib < b.counts.len() {
        union += b.counts[ib].1;
        ib += 1;
    }
    if union == 0 { 0.0 } else { (intersection as f64) / (union as f64) }
}

#[inline]
fn is_anonymous_symbol(symbol_name: &str) -> bool {
    split_scoped_function_name(symbol_name).1.starts_with("<anon@")
}

#[inline]
fn count_substantive_tokens(tokens: &[String]) -> usize {
    tokens
        .iter()
        .filter(|tok| tok.bytes().any(|b| b.is_ascii_alphanumeric()))
        .count()
}

#[inline]
fn function_line_span(func: &ExtractedAstFunction) -> usize {
    if func.start_line == 0 || func.end_line < func.start_line {
        0
    } else {
        (func.end_line - func.start_line).saturating_add(1)
    }
}

/// Pair exact unchanged same-file functions (and line-shifted identical anonymous closures in
/// the same file and enclosing scope) in `O(N log N)` before [`MAX_BIPARTITE_DIM`] capping and
/// Kuhn-Munkres matching so untouched functions never starve real renames or suffer asymmetric
/// alphabetical truncation.
fn prematch_unchanged_same_file_twins(
    base_fns: &[ExtractedAstFunction],
    head_fns: &[ExtractedAstFunction],
    base_bags: &[Option<PreparedTokenBag<'_>>],
    head_bags: &[Option<PreparedTokenBag<'_>>],
    pairs: &mut Vec<(usize, usize, f64)>,
) -> (Vec<bool>, Vec<bool>) {
    let mut matched_base = vec![false; base_fns.len()];
    let mut matched_head = vec![false; head_fns.len()];

    let mut exact_head_buckets: BTreeMap<ExactTwinKey<'_>, VecDeque<usize>> = BTreeMap::new();
    for (hi, hf) in head_fns.iter().enumerate() {
        if head_bags[hi].is_none() {
            continue;
        }
        exact_head_buckets
            .entry((
                hf.file_path.as_str(),
                hf.symbol_name.as_str(),
                hf.normalized_tokens.as_slice(),
                &hf.taint_and_sink_classes,
            ))
            .or_default()
            .push_back(hi);
    }

    for (bi, bf) in base_fns.iter().enumerate() {
        if base_bags[bi].is_none() {
            continue;
        }
        let key: ExactTwinKey<'_> = (
            bf.file_path.as_str(),
            bf.symbol_name.as_str(),
            bf.normalized_tokens.as_slice(),
            &bf.taint_and_sink_classes,
        );
        if let Some(hi) = exact_head_buckets.get_mut(&key).and_then(VecDeque::pop_front) {
            matched_base[bi] = true;
            matched_head[hi] = true;
            pairs.push((bi, hi, 1.0));
        }
    }

    let mut anon_head_buckets: BTreeMap<ShiftedAnonKey<'_>, VecDeque<usize>> = BTreeMap::new();
    for (hi, hf) in head_fns.iter().enumerate() {
        if matched_head[hi] || head_bags[hi].is_none() {
            continue;
        }
        let (scope, method) = split_scoped_function_name(&hf.symbol_name);
        if !method.starts_with("<anon@") {
            continue;
        }
        anon_head_buckets
            .entry((
                hf.file_path.as_str(),
                scope,
                hf.normalized_tokens.as_slice(),
                &hf.taint_and_sink_classes,
            ))
            .or_default()
            .push_back(hi);
    }

    for (bi, bf) in base_fns.iter().enumerate() {
        if matched_base[bi] || base_bags[bi].is_none() {
            continue;
        }
        let (scope, method) = split_scoped_function_name(&bf.symbol_name);
        if !method.starts_with("<anon@") {
            continue;
        }
        let key: ShiftedAnonKey<'_> = (
            bf.file_path.as_str(),
            scope,
            bf.normalized_tokens.as_slice(),
            &bf.taint_and_sink_classes,
        );
        if let Some(hi) = anon_head_buckets.get_mut(&key).and_then(VecDeque::pop_front) {
            matched_base[bi] = true;
            matched_head[hi] = true;
            pairs.push((bi, hi, 1.0));
        }
    }

    (matched_base, matched_head)
}

fn prefilter_bipartite_candidates(
    base_fns: &[ExtractedAstFunction],
    head_fns: &[ExtractedAstFunction],
    rem_base: &[usize],
    rem_head: &[usize],
    base_bags: &[Option<PreparedTokenBag<'_>>],
    head_bags: &[Option<PreparedTokenBag<'_>>],
    min_jaccard: f64,
) -> (Vec<usize>, Vec<usize>) {
    let mut best_base = vec![-1.0f64; rem_base.len()];
    let mut best_head = vec![-1.0f64; rem_head.len()];

    for (rbi, &orig_bi) in rem_base.iter().enumerate() {
        let Some(b_bag) = base_bags[orig_bi].as_ref() else {
            continue;
        };
        for (rhi, &orig_hi) in rem_head.iter().enumerate() {
            let Some(h_bag) = head_bags[orig_hi].as_ref() else {
                continue;
            };
            let j = bag_jaccard_with_threshold(b_bag, h_bag, min_jaccard);
            if j >= min_jaccard {
                if j > best_base[rbi] {
                    best_base[rbi] = j;
                }
                if j > best_head[rhi] {
                    best_head[rhi] = j;
                }
            }
        }
    }

    let mut ranked_base: Vec<(usize, f64)> = best_base
        .into_iter()
        .enumerate()
        .filter(|&(_, score)| score >= min_jaccard)
        .map(|(rbi, score)| (rem_base[rbi], score))
        .collect();
    ranked_base.sort_by(|&(ai, sa), &(bi, sb)| {
        sb.total_cmp(&sa)
            .then_with(|| base_fns[ai].file_path.cmp(&base_fns[bi].file_path))
            .then_with(|| base_fns[ai].symbol_name.cmp(&base_fns[bi].symbol_name))
            .then_with(|| ai.cmp(&bi))
    });
    ranked_base.truncate(MAX_BIPARTITE_DIM);

    let mut ranked_head: Vec<(usize, f64)> = best_head
        .into_iter()
        .enumerate()
        .filter(|&(_, score)| score >= min_jaccard)
        .map(|(rhi, score)| (rem_head[rhi], score))
        .collect();
    ranked_head.sort_by(|&(ai, sa), &(bi, sb)| {
        sb.total_cmp(&sa)
            .then_with(|| head_fns[ai].file_path.cmp(&head_fns[bi].file_path))
            .then_with(|| head_fns[ai].symbol_name.cmp(&head_fns[bi].symbol_name))
            .then_with(|| ai.cmp(&bi))
    });
    ranked_head.truncate(MAX_BIPARTITE_DIM);

    (
        ranked_base.into_iter().map(|(i, _)| i).collect(),
        ranked_head.into_iter().map(|(i, _)| i).collect(),
    )
}

fn qualifies_as_moved_symbol_candidate(
    bf: &ExtractedAstFunction,
    hf: &ExtractedAstFunction,
    jaccard: f64,
    head_live_symbols: &BTreeSet<(&str, &str)>,
) -> bool {
    bf.file_path != hf.file_path
        && jaccard >= MOVED_SYMBOL_MIN_JACCARD
        && bf.normalized_tokens.len() >= MOVED_SYMBOL_MIN_TOKENS
        && hf.normalized_tokens.len() >= MOVED_SYMBOL_MIN_TOKENS
        && !is_anonymous_symbol(&bf.symbol_name)
        && !is_anonymous_symbol(&hf.symbol_name)
        && !head_live_symbols.contains(&(bf.file_path.as_str(), bf.symbol_name.as_str()))
        && function_line_span(bf) >= MOVED_SYMBOL_MIN_LINES
        && function_line_span(hf) >= MOVED_SYMBOL_MIN_LINES
        && count_substantive_tokens(&bf.normalized_tokens) >= MOVED_SYMBOL_MIN_SUBSTANTIVE_TOKENS
        && count_substantive_tokens(&hf.normalized_tokens) >= MOVED_SYMBOL_MIN_SUBSTANTIVE_TOKENS
}

fn solve_hungarian_max_weight(dim: usize, weight_matrix: &[i64]) -> Vec<usize> {
    let mut u = vec![0i64; dim + 1];
    let mut v = vec![0i64; dim + 1];
    let mut p = vec![0usize; dim + 1];
    let mut way = vec![0usize; dim + 1];
    let mut minv = vec![0i64; dim + 1];
    let mut used = vec![false; dim + 1];

    for i in 1..=dim {
        p[0] = i;
        let mut j0 = 0usize;
        minv.fill(i64::MAX / 4);
        used.fill(false);
        loop {
            used[j0] = true;
            let i0 = p[j0];
            let row_off = (i0 - 1) * dim;
            let mut delta = i64::MAX / 4;
            let mut j1 = 0usize;
            for j in 1..=dim {
                if !used[j] {
                    let cur = -weight_matrix[row_off + (j - 1)] - u[i0] - v[j];
                    if cur < minv[j] {
                        minv[j] = cur;
                        way[j] = j0;
                    }
                    if minv[j] < delta {
                        delta = minv[j];
                        j1 = j;
                    }
                }
            }
            for j in 0..=dim {
                if used[j] {
                    u[p[j]] += delta;
                    v[j] -= delta;
                } else {
                    minv[j] -= delta;
                }
            }
            j0 = j1;
            if p[j0] == 0 {
                break;
            }
        }
        loop {
            let j1 = way[j0];
            p[j0] = p[j1];
            j0 = j1;
            if j0 == 0 {
                break;
            }
        }
    }
    p
}

/// Solve exact 1-to-1 maximum-weight bipartite matching over `(base_fns, head_fns)` enforcing:
/// - Rule 1 (`min_ast_nodes >= 15`, `min_normalized_tokens >= 25`),
/// - Rule 2 (`Jaccard >= min_rename_jaccard` (`0.80`)),
/// - Rule 4 (`[MOVED_SYMBOL_CANDIDATE]` when a named, non-trivial function disappears from its
///   `BASE` file and reappears cross-file with `Jaccard >= 0.95`, `tokens >= 30`, `lines >= 4`,
///   and substantive non-punctuation `tokens >= 15`).
///
/// Exact unchanged same-file twins (and line-shifted identical anonymous closures in the same file
/// and scope) are matched in `O(N log N)` prior to capping so untouched functions never consume
/// [`MAX_BIPARTITE_DIM`] slots. When the remaining unmatched candidates still exceed
/// [`MAX_BIPARTITE_DIM`], each side is deterministically pre-filtered to the top
/// [`MAX_BIPARTITE_DIM`] candidates ranked by best-pair Jaccard (`>= min_rename_jaccard`) with
/// `(file_path, symbol_name)` tie-breaking to bound the Kuhn-Munkres solver at
/// `O(MAX_BIPARTITE_DIM^3)`.
pub fn match_renamed_functions_bipartite(
    base_fns: &[ExtractedAstFunction],
    head_fns: &[ExtractedAstFunction],
    cfg: &Tier1AstDiffConfig,
) -> (Vec<(usize, usize, f64)>, Vec<MovedSymbolCandidate>) {
    let n_base_total = base_fns.len();
    let n_head_total = head_fns.len();
    if n_base_total == 0
        || n_head_total == 0
        || cfg.min_rename_jaccard.is_nan()
        || cfg.min_rename_jaccard <= 0.0
        || cfg.min_rename_jaccard > 1.0
    {
        return (Vec::new(), Vec::new());
    }

    let base_bags: Vec<Option<PreparedTokenBag<'_>>> = base_fns
        .iter()
        .map(|bf| {
            bf.meets_short_wrapper_floor(cfg.min_ast_nodes, cfg.min_normalized_tokens)
                .then(|| prepare_token_bag(&bf.normalized_tokens))
        })
        .collect();
    let head_bags: Vec<Option<PreparedTokenBag<'_>>> = head_fns
        .iter()
        .map(|hf| {
            hf.meets_short_wrapper_floor(cfg.min_ast_nodes, cfg.min_normalized_tokens)
                .then(|| prepare_token_bag(&hf.normalized_tokens))
        })
        .collect();

    let mut pairs = Vec::new();
    let (matched_base, matched_head) =
        prematch_unchanged_same_file_twins(base_fns, head_fns, &base_bags, &head_bags, &mut pairs);

    let rem_base: Vec<usize> = (0..n_base_total)
        .filter(|&bi| !matched_base[bi] && base_bags[bi].is_some())
        .collect();
    let rem_head: Vec<usize> = (0..n_head_total)
        .filter(|&hi| !matched_head[hi] && head_bags[hi].is_some())
        .collect();

    let mut moved_candidates = Vec::new();
    if !rem_base.is_empty() && !rem_head.is_empty() {
        let (selected_base, selected_head) =
            if rem_base.len().max(rem_head.len()) > MAX_BIPARTITE_DIM {
                prefilter_bipartite_candidates(
                    base_fns,
                    head_fns,
                    &rem_base,
                    &rem_head,
                    &base_bags,
                    &head_bags,
                    cfg.min_rename_jaccard,
                )
            } else {
                (rem_base, rem_head)
            };

        let n_base = selected_base.len();
        let n_head = selected_head.len();
        if n_base > 0 && n_head > 0 {
            let dim = n_base.max(n_head);
            let mut sim_matrix = vec![0.0f64; n_base * n_head];
            let mut weight_matrix = vec![0i64; dim * dim];

            for (sub_bi, &orig_bi) in selected_base.iter().enumerate() {
                let Some(b_bag) = base_bags[orig_bi].as_ref() else {
                    continue;
                };
                let bf = &base_fns[orig_bi];
                for (sub_hi, &orig_hi) in selected_head.iter().enumerate() {
                    let Some(h_bag) = head_bags[orig_hi].as_ref() else {
                        continue;
                    };
                    let j = bag_jaccard_with_threshold(b_bag, h_bag, cfg.min_rename_jaccard);
                    sim_matrix[sub_bi * n_head + sub_hi] = j;
                    if j >= cfg.min_rename_jaccard {
                        // Slight tie-break bonus (+1) for same-file matches at identical Jaccard.
                        let same_file_bonus = i64::from(bf.file_path == head_fns[orig_hi].file_path);
                        weight_matrix[sub_bi * dim + sub_hi] =
                            ((j * 1_000_000.0).round() as i64) * 2 + same_file_bonus;
                    }
                }
            }

            let p = solve_hungarian_max_weight(dim, &weight_matrix);
            let head_live_symbols: BTreeSet<(&str, &str)> = head_fns
                .iter()
                .map(|hf| (hf.file_path.as_str(), hf.symbol_name.as_str()))
                .collect();

            for j in 1..=dim {
                let i = p[j];
                if i >= 1
                    && i <= n_base
                    && j <= n_head
                    && weight_matrix[(i - 1) * dim + (j - 1)] > 0
                {
                    let (sub_bi, sub_hi) = (i - 1, j - 1);
                    let (orig_bi, orig_hi) = (selected_base[sub_bi], selected_head[sub_hi]);
                    let jaccard = sim_matrix[sub_bi * n_head + sub_hi];
                    pairs.push((orig_bi, orig_hi, jaccard));

                    let bf = &base_fns[orig_bi];
                    let hf = &head_fns[orig_hi];
                    if qualifies_as_moved_symbol_candidate(bf, hf, jaccard, &head_live_symbols) {
                        let tok_len = hf.normalized_tokens.len();
                        moved_candidates.push(MovedSymbolCandidate {
                            base_file: bf.file_path.clone(),
                            base_symbol: bf.symbol_name.clone(),
                            base_start_line: bf.start_line,
                            base_end_line: bf.end_line,
                            head_file: hf.file_path.clone(),
                            head_symbol: hf.symbol_name.clone(),
                            head_start_line: hf.start_line,
                            head_end_line: hf.end_line,
                            jaccard,
                            normalized_tokens: tok_len,
                            warning_message: format!(
                                "{MOVED_SYMBOL_WARNING_TAG} `{}` ({}) -> `{}` ({}) [Jaccard={jaccard:.3}, tokens={tok_len}]",
                                bf.symbol_name, bf.file_path, hf.symbol_name, hf.file_path
                            ),
                        });
                    }
                }
            }
        }
    }

    pairs.sort_by_key(|a| a.1);
    moved_candidates.sort_by(|a, b| {
        a.head_file
            .cmp(&b.head_file)
            .then_with(|| a.head_start_line.cmp(&b.head_start_line))
            .then_with(|| a.head_symbol.cmp(&b.head_symbol))
            .then_with(|| a.base_file.cmp(&b.base_file))
            .then_with(|| a.base_start_line.cmp(&b.base_start_line))
            .then_with(|| a.base_symbol.cmp(&b.base_symbol))
    });

    (pairs, moved_candidates)
}
