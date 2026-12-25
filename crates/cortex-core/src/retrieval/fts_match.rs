//! Language-agnostic FTS query token matcher combining Latin-diacritic folding (aligned with
//! SQLite FTS5 `unicode61 remove_diacritics 2` plus Turkish dotless-`ı`), conditional compound
//! `snake_case` sub-token emission, and bounded morphological prefix equivalence with O(1)
//! 5-char prefix bucket indexing.

#![forbid(unsafe_code)]

use super::fts_tokens::{
    extract_compound_snake_subtokens, for_each_fts_token_cased, lower_token_into,
};
use crate::util::fold_diacritics_for_fts_into;
use std::collections::HashMap;

const MAX_DIRECT_QUERY_TOKENS: usize = 256;
const MAX_MORPH_FORMS_PER_ENTRY: usize = 8;

/// Return `true` when `a` and `b` are distinct, purely alphabetic non-code tokens related by a
/// bounded prefix/suffix inflection (`min_len >= 5`, `1 <= delta <= 4`, and `delta * 2 <= min_len`,
/// i.e., len 5 allows delta `<= 2`, len 6..=7 allows `<= 3`, len 8+ allows `<= 4`).
///
/// Rejects underscore-joined identifiers (`rename` vs `rename_all`), digits, and disproportionate
/// compound extensions (`local` vs `localhost`, `start` vs `starttime`, `check` vs `checklist`).
pub(crate) fn morph_equiv(a: &str, b: &str) -> bool {
    if a == b || a.contains('_') || b.contains('_') {
        return false;
    }
    if !a.chars().all(char::is_alphabetic) || !b.chars().all(char::is_alphabetic) {
        return false;
    }
    let a_chars = a.chars().count();
    let b_chars = b.chars().count();
    let (shorter, shorter_chars, longer, longer_chars) = if a_chars <= b_chars {
        (a, a_chars, b, b_chars)
    } else {
        (b, b_chars, a, a_chars)
    };
    if shorter_chars < 5 {
        return false;
    }
    let delta = longer_chars - shorter_chars;
    delta > 0 && delta <= 4 && delta * 2 <= shorter_chars && longer.starts_with(shorter)
}

#[inline]
fn prefix_5_chars(s: &str) -> Option<&str> {
    if s.is_ascii() {
        return (s.len() >= 5).then(|| &s[..5]);
    }
    let mut indices = s.char_indices();
    for _ in 0..5 {
        indices.next()?;
    }
    match indices.next() {
        Some((byte_idx, _)) => Some(&s[..byte_idx]),
        None => Some(s),
    }
}

#[derive(Default)]
struct ByteMask([u64; 4]);

impl ByteMask {
    #[inline]
    fn set(&mut self, b: u8) {
        self.0[(b >> 6) as usize] |= 1u64 << (b & 63);
    }

    #[inline]
    fn contains(&self, b: u8) -> bool {
        (self.0[(b >> 6) as usize] & (1u64 << (b & 63))) != 0
    }
}

#[inline]
fn fold_doc_token<'a>(doc_tok_lower: &'a str, fold_buf: &'a mut String) -> &'a str {
    if doc_tok_lower.is_ascii() {
        if !doc_tok_lower.bytes().any(|b| b.is_ascii_uppercase()) {
            return doc_tok_lower;
        }
        fold_buf.clear();
        fold_buf.push_str(doc_tok_lower);
        fold_buf.make_ascii_lowercase();
        return fold_buf.as_str();
    }
    fold_diacritics_for_fts_into(doc_tok_lower, fold_buf);
    fold_buf.as_str()
}

struct MatcherPrefilters {
    exact_first_bytes: ByteMask,
    min_exact_len: usize,
    max_exact_len: usize,
    morph_first_bytes: ByteMask,
}

fn build_morph_buckets(entries: &[QueryTokenEntry]) -> HashMap<String, Vec<usize>> {
    let mut morph_buckets: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, entry) in entries.iter().enumerate() {
        if entry.morph_eligible
            && let Some(p5) = prefix_5_chars(&entry.folded)
        {
            morph_buckets.entry(p5.to_string()).or_default().push(idx);
        }
    }
    morph_buckets
}

fn build_matcher_prefilters(
    exact_map: &HashMap<String, usize>,
    morph_buckets: &HashMap<String, Vec<usize>>,
) -> MatcherPrefilters {
    let mut exact_first_bytes = ByteMask::default();
    let mut min_exact_len = usize::MAX;
    let mut max_exact_len = 0usize;
    for key in exact_map.keys() {
        if let Some(&b0) = key.as_bytes().first() {
            exact_first_bytes.set(b0);
            let len = key.len();
            if len < min_exact_len {
                min_exact_len = len;
            }
            if len > max_exact_len {
                max_exact_len = len;
            }
        }
    }
    let mut morph_first_bytes = ByteMask::default();
    for key in morph_buckets.keys() {
        if let Some(&b0) = key.as_bytes().first() {
            morph_first_bytes.set(b0);
        }
    }
    MatcherPrefilters {
        exact_first_bytes,
        min_exact_len,
        max_exact_len,
        morph_first_bytes,
    }
}

struct PrecomputedDfEntry {
    folded: String,
    morph_eligible: bool,
    morph_forms: Vec<String>,
    doc_freq: usize,
}

/// Snapshot- and scope-bound active-corpus document frequencies computed during active FTS
/// filtering, reusable by revoked-decision specificity gating strictly for the same snapshot,
/// namespace, egress mode, and canonical query token entries.
pub(crate) struct PrecomputedActiveCorpusDf {
    snapshot_epoch: u64,
    last_wal_seq: u64,
    namespace: String,
    effective_egress: &'static str,
    total_docs: usize,
    entries: Vec<PrecomputedDfEntry>,
}

impl PrecomputedActiveCorpusDf {
    pub(crate) fn from_snapshot_matcher_df(
        snap: &crate::rcu::ActiveSnapshot,
        namespace: &str,
        effective_egress: &'static str,
        total_docs: usize,
        matcher: &FtsQueryMatcher,
        df: &[usize],
    ) -> Self {
        let entries = matcher
            .entries()
            .iter()
            .enumerate()
            .map(|(idx, e)| PrecomputedDfEntry {
                folded: e.folded.clone(),
                morph_eligible: e.morph_eligible,
                morph_forms: e.morph_forms.clone(),
                doc_freq: df.get(idx).copied().unwrap_or(0),
            })
            .collect();
        Self {
            snapshot_epoch: snap.snapshot_epoch,
            last_wal_seq: snap.last_wal_seq,
            namespace: namespace.to_string(),
            effective_egress,
            total_docs,
            entries,
        }
    }

    pub(crate) fn resolve_for_matcher(
        &self,
        snap: &crate::rcu::ActiveSnapshot,
        namespace: &str,
        effective_egress: &str,
        matcher: &FtsQueryMatcher,
    ) -> Option<(usize, Vec<usize>)> {
        if self.snapshot_epoch != snap.snapshot_epoch
            || self.last_wal_seq != snap.last_wal_seq
            || self.namespace != namespace
            || self.effective_egress != effective_egress
        {
            return None;
        }
        let mut out = Vec::with_capacity(matcher.len());
        for entry in matcher.entries() {
            if (entry.is_pure_num && entry.char_len < 3)
                || entry.morph_forms.len() >= MAX_MORPH_FORMS_PER_ENTRY
            {
                return None;
            }
            let matched = self.entries.iter().find(|e| {
                e.folded == entry.folded
                    && e.morph_eligible == entry.morph_eligible
                    && e.morph_forms.len() < MAX_MORPH_FORMS_PER_ENTRY
                    && e.morph_forms == entry.morph_forms
            })?;
            out.push(matched.doc_freq);
        }
        Some((self.total_docs, out))
    }
}

#[derive(Debug, Clone)]
pub(crate) struct QueryTokenEntry {
    pub(crate) folded: String,
    pub(crate) char_len: usize,
    pub(crate) is_code: bool,
    pub(crate) is_acronym: bool,
    pub(crate) is_3char_acronym: bool,
    pub(crate) is_pure_num: bool,
    pub(crate) morph_eligible: bool,
    /// Canonical folded token plus any morphologically absorbed query forms (bounded to
    /// [`MAX_MORPH_FORMS_PER_ENTRY`]) so collapsing `"formatter"` into `"format"` still matches
    /// `"formatters"` against the single canonical slot without double-counting.
    morph_forms: Vec<String>,
    /// Non-empty strictly when this token was emitted solely as a compound `snake_case` sub-token
    /// (never typed standalone in the prompt). Stores canonical entry indices of its originating
    /// compound identifiers so sub-tokens are suppressed whenever every originating identifier
    /// already exists in the workspace corpus (`df[parent] > 0`).
    parent_indices: Vec<usize>,
    /// All canonical compound `snake_case` parent entry indices from which this token was
    /// extracted, retained even when the segment was also typed standalone so sibling dominance
    /// checks stay monotonic across queries like `"process_stripe_refund refund"`.
    compound_origins: Vec<usize>,
    /// Folded `>= 3`-char word segments extracted from `CamelCase` / acronym-`CamelCase` query
    /// identifiers (e.g., `StripeWebhook` -> `["stripe", "webhook"]`, `GrpcServer` -> `["grpc",
    /// "server"]`) so `is_same_concept` treats `CamelCase` and `snake_case` symmetrically.
    camel_segments: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct RawQueryToken {
    pub(crate) raw_lower: String,
    pub(crate) is_code: bool,
    pub(crate) is_acronym: bool,
    pub(crate) is_pure_num: bool,
    pub(crate) compound_parent_folded: Option<String>,
    pub(crate) camel_segments: Vec<String>,
}

/// Extract folded `>= 3`-char segments from a cased `CamelCase` / acronym-`CamelCase` token
/// (`StripeWebhook` -> `["stripe", "webhook"]`, `HTTPServer` -> `["http", "server"]`). Returns
/// empty for non-CamelCase or underscore-joined tokens.
fn extract_camel_segments(raw_cased: &str) -> Vec<String> {
    if raw_cased.contains('_') {
        return Vec::new();
    }
    let chars: Vec<char> = raw_cased.chars().collect();
    if chars.len() < 4 {
        return Vec::new();
    }
    let mut segs: Vec<String> = Vec::new();
    let mut start = 0usize;
    let mut low_buf = String::with_capacity(32);
    let mut fold_buf = String::with_capacity(32);
    let mut push_seg = |slice: &[char]| {
        if slice.len() >= 3 {
            let s: String = slice.iter().collect();
            lower_token_into(&s, &mut low_buf);
            fold_diacritics_for_fts_into(&low_buf, &mut fold_buf);
            if fold_buf.chars().count() >= 3 && !segs.iter().any(|x| x == &fold_buf) {
                segs.push(fold_buf.clone());
            }
        }
    };
    for i in 1..chars.len() {
        let prev = chars[i - 1];
        let cur = chars[i];
        let next = chars.get(i + 1).copied();
        let lower_to_upper = prev.is_lowercase() && cur.is_uppercase();
        let digit_to_upper = prev.is_numeric() && cur.is_uppercase();
        let acronym_end =
            prev.is_uppercase() && cur.is_uppercase() && next.is_some_and(char::is_lowercase);
        if lower_to_upper || digit_to_upper || acronym_end {
            push_seg(&chars[start..i]);
            start = i;
        }
    }
    if start == 0 {
        return Vec::new();
    }
    push_seg(&chars[start..]);
    segs
}

/// Extract bounded direct query tokens plus bounded `>= 4`-char alphabetic sub-tokens from
/// `>= 3`-segment compound `snake_case` identifiers, tagging each synthetic sub-token with its
/// parent identifier.
pub(crate) fn collect_query_raw_tokens(
    raw_query: &str,
    skip_short_pure_num: bool,
) -> Vec<RawQueryToken> {
    let mut raw_tokens: Vec<RawQueryToken> = Vec::new();
    let mut direct_count = 0usize;
    let mut q_buf = String::with_capacity(64);
    let mut parent_fold = String::with_capacity(64);
    for_each_fts_token_cased(
        raw_query,
        true,
        &mut q_buf,
        |low, raw_cased, is_code, is_acronym, is_pure_num| {
            if skip_short_pure_num && is_pure_num && low.chars().count() < 3 {
                return true;
            }
            direct_count += 1;
            let camel_segments = if is_code {
                extract_camel_segments(raw_cased)
            } else {
                Vec::new()
            };
            raw_tokens.push(RawQueryToken {
                raw_lower: low.to_string(),
                is_code,
                is_acronym,
                is_pure_num,
                compound_parent_folded: None,
                camel_segments,
            });
            if low.contains('_') {
                fold_diacritics_for_fts_into(low, &mut parent_fold);
                for sub in extract_compound_snake_subtokens(low) {
                    raw_tokens.push(RawQueryToken {
                        raw_lower: sub,
                        is_code: false,
                        is_acronym: false,
                        is_pure_num: false,
                        compound_parent_folded: Some(parent_fold.clone()),
                        camel_segments: Vec::new(),
                    });
                }
            }
            direct_count < MAX_DIRECT_QUERY_TOKENS
        },
    );
    raw_tokens
}

/// Canonical query token matcher shared by active FTS filtering and revoked-decision gating.
///
/// Guarantees exact parity between corpus DF computation and per-document candidate scoring:
/// - merges folded-exact duplicates (preserving direct origin and `is_code` / `is_acronym` flags),
/// - collapses non-code morphological query variants (`watermark` / `watermarks`) into one
///   canonical entry so repeated inflections never double-count matches or fabricate same-line pairs,
/// - tracks synthetic compound `snake_case` sub-tokens so they activate only when their parent
///   identifier is unseen in the workspace corpus, and
/// - indexes eligible `>= 5`-char alphabetic entries by their 5-char prefix for O(1) lookup.
pub(crate) struct FtsQueryMatcher {
    entries: Vec<QueryTokenEntry>,
    exact_map: HashMap<String, usize>,
    morph_buckets: HashMap<String, Vec<usize>>,
    prefilters: MatcherPrefilters,
}

/// Return `true` when `entry` has an informative (non-ubiquitous, corpus-present) document
/// frequency for compound `snake_case` sibling dominance on a workspace of `total_docs` active
/// documents: code identifiers up to `<= 85%` DF, `>= 5`-char terms up to `<= 50%` DF, and
/// `<= 4`-char terms up to `<= 30%` DF.
#[inline]
pub(crate) fn is_informative_sibling_df(
    entry: &QueryTokenEntry,
    doc_freq: usize,
    total_docs: usize,
) -> bool {
    if doc_freq == 0 || doc_freq >= total_docs {
        return false;
    }
    if entry.is_code {
        doc_freq * 20 <= total_docs * 17
    } else if entry.char_len >= 5 {
        doc_freq * 2 <= total_docs
    } else {
        doc_freq * 10 <= total_docs * 3
    }
}

impl FtsQueryMatcher {
    pub(crate) fn from_raw_tokens(raw_tokens: Vec<RawQueryToken>) -> Self {
        let mut entries: Vec<QueryTokenEntry> = Vec::with_capacity(raw_tokens.len());
        let mut raw_parents: Vec<Option<Vec<String>>> = Vec::with_capacity(raw_tokens.len());
        let mut raw_origins: Vec<Vec<String>> = Vec::with_capacity(raw_tokens.len());
        let mut exact_map: HashMap<String, usize> = HashMap::with_capacity(raw_tokens.len());
        let mut fold_buf = String::with_capacity(64);

        for rt in raw_tokens {
            fold_diacritics_for_fts_into(&rt.raw_lower, &mut fold_buf);
            if fold_buf.is_empty() {
                continue;
            }
            let char_len = fold_buf.chars().count();
            let is_3char_acronym = char_len == 3 && rt.is_acronym;
            if let Some(&idx) = exact_map.get(fold_buf.as_str()) {
                let entry = &mut entries[idx];
                entry.is_code |= rt.is_code;
                entry.is_acronym |= rt.is_acronym;
                entry.is_3char_acronym |= is_3char_acronym;
                entry.is_pure_num &= rt.is_pure_num;
                entry.morph_eligible = !entry.is_code
                    && !entry.is_acronym
                    && !entry.is_pure_num
                    && entry.char_len >= 5
                    && entry.folded.chars().all(char::is_alphabetic);
                for seg in rt.camel_segments {
                    if !entry.camel_segments.contains(&seg) {
                        entry.camel_segments.push(seg);
                    }
                }
                if let Some(ref p) = rt.compound_parent_folded
                    && !raw_origins[idx].contains(p)
                {
                    raw_origins[idx].push(p.clone());
                }
                match (&mut raw_parents[idx], rt.compound_parent_folded) {
                    (Some(_), None) => raw_parents[idx] = None, // standalone overrides synthetic
                    (Some(ps), Some(p)) => {
                        if !ps.contains(&p) {
                            ps.push(p);
                        }
                    }
                    (None, _) => {}
                }
                continue;
            }
            let morph_eligible = !rt.is_code
                && !rt.is_acronym
                && !rt.is_pure_num
                && char_len >= 5
                && fold_buf.chars().all(char::is_alphabetic);
            let idx = entries.len();
            exact_map.insert(fold_buf.clone(), idx);
            raw_origins.push(
                rt.compound_parent_folded
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>(),
            );
            raw_parents.push(rt.compound_parent_folded.map(|p| vec![p]));
            entries.push(QueryTokenEntry {
                folded: fold_buf.clone(),
                char_len,
                is_code: rt.is_code,
                is_acronym: rt.is_acronym,
                is_3char_acronym,
                is_pure_num: rt.is_pure_num,
                morph_eligible,
                morph_forms: vec![fold_buf.clone()],
                parent_indices: Vec::new(),
                compound_origins: Vec::new(),
                camel_segments: rt.camel_segments,
            });
        }

        // Collapse morphological duplicates among eligible non-code query tokens in O(N) time by
        // probing the at-most-4 valid shorter char-prefixes of each token against `exact_map`,
        // preferring the shortest canonical root while retaining absorbed forms and standalone
        // provenance whenever either form was typed directly.
        let mut canonical_of: Vec<usize> = (0..entries.len()).collect();
        let mut absorbed_forms: Vec<Vec<String>> = vec![Vec::new(); entries.len()];
        let mut order: Vec<usize> = (0..entries.len()).collect();
        order.sort_by(|&a, &b| {
            entries[a]
                .char_len
                .cmp(&entries[b].char_len)
                .then_with(|| a.cmp(&b))
        });
        for &idx in &order {
            if !entries[idx].morph_eligible {
                continue;
            }
            let len = entries[idx].char_len;
            if len < 6 {
                continue;
            }
            let folded = entries[idx].folded.as_str();
            let min_plen = len.saturating_sub(4).max(5);
            let mut found_root: Option<usize> = None;
            for (char_pos, (byte_idx, _)) in folded.char_indices().enumerate() {
                if char_pos >= min_plen && char_pos < len {
                    let delta = len - char_pos;
                    if delta <= 4 && delta * 2 <= char_pos {
                        let prefix = &folded[..byte_idx];
                        if let Some(&parent_idx) = exact_map.get(prefix)
                            && entries[parent_idx].morph_eligible
                        {
                            found_root = Some(canonical_of[parent_idx]);
                            break;
                        }
                    }
                }
            }
            if let Some(root_idx) = found_root
                && root_idx != idx
            {
                canonical_of[idx] = root_idx;
                if absorbed_forms[root_idx].len() + 1 < MAX_MORPH_FORMS_PER_ENTRY
                    && !absorbed_forms[root_idx].iter().any(|f| f == folded)
                {
                    absorbed_forms[root_idx].push(folded.to_string());
                }
                let other_origins = raw_origins[idx].clone();
                for p in other_origins {
                    if !raw_origins[root_idx].contains(&p) {
                        raw_origins[root_idx].push(p);
                    }
                }
                let other_parents = raw_parents[idx].clone();
                match (&mut raw_parents[root_idx], other_parents) {
                    (Some(_), None) => raw_parents[root_idx] = None,
                    (Some(ps), Some(ops)) => {
                        for p in ops {
                            if !ps.contains(&p) {
                                ps.push(p);
                            }
                        }
                    }
                    (None, _) => {}
                }
            }
        }

        let mut kept_entries: Vec<QueryTokenEntry> = Vec::with_capacity(entries.len());
        let mut kept_raw_parents: Vec<Option<Vec<String>>> = Vec::with_capacity(entries.len());
        let mut kept_raw_origins: Vec<Vec<String>> = Vec::with_capacity(entries.len());
        let mut old_to_new: Vec<usize> = vec![usize::MAX; entries.len()];
        for (old_idx, entry) in entries.iter().enumerate() {
            if canonical_of[old_idx] == old_idx {
                let new_idx = kept_entries.len();
                old_to_new[old_idx] = new_idx;
                let mut cloned = entry.clone();
                cloned.morph_forms.extend(absorbed_forms[old_idx].iter().cloned());
                kept_entries.push(cloned);
                kept_raw_parents.push(raw_parents[old_idx].clone());
                kept_raw_origins.push(raw_origins[old_idx].clone());
            }
        }
        let mut final_exact: HashMap<String, usize> = HashMap::with_capacity(entries.len());
        for (old_idx, entry) in entries.into_iter().enumerate() {
            let canon_new = old_to_new[canonical_of[old_idx]];
            final_exact.insert(entry.folded, canon_new);
        }

        for (new_idx, parents_opt) in kept_raw_parents.into_iter().enumerate() {
            if let Some(parent_keys) = parents_opt {
                for pk in parent_keys {
                    if let Some(&p_idx) = final_exact.get(&pk)
                        && p_idx != new_idx
                        && !kept_entries[new_idx].parent_indices.contains(&p_idx)
                    {
                        kept_entries[new_idx].parent_indices.push(p_idx);
                    }
                }
            }
        }
        for (new_idx, origin_keys) in kept_raw_origins.into_iter().enumerate() {
            for pk in origin_keys {
                if let Some(&p_idx) = final_exact.get(&pk)
                    && p_idx != new_idx
                    && !kept_entries[new_idx].compound_origins.contains(&p_idx)
                {
                    kept_entries[new_idx].compound_origins.push(p_idx);
                }
            }
        }

        let morph_buckets = build_morph_buckets(&kept_entries);
        let prefilters = build_matcher_prefilters(&final_exact, &morph_buckets);
        Self {
            entries: kept_entries,
            exact_map: final_exact,
            morph_buckets,
            prefilters,
        }
    }

    #[inline]
    pub(crate) fn entries(&self) -> &[QueryTokenEntry] {
        &self.entries
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Return `true` when `idx` is a synthetic `snake_case` sub-token (never typed standalone).
    #[inline]
    pub(crate) fn is_synthetic_subtoken(&self, idx: usize) -> bool {
        !self.entries[idx].parent_indices.is_empty()
    }

    /// Return `true` when `parent_idx` is an unseen compound `snake_case` identifier that has at
    /// least one corpus-present (`df > 0`) extracted sub-token.
    pub(crate) fn is_decomposed_compound_with_seen_sub(&self, parent_idx: usize, df: &[usize]) -> bool {
        self.entries[parent_idx].folded.contains('_')
            && self
                .entries
                .iter()
                .enumerate()
                .any(|(idx, e)| e.compound_origins.contains(&parent_idx) && df.get(idx).copied().unwrap_or(0) > 0)
    }

    /// Return `true` when `idx` originated from at least one unseen (`df == 0`) compound
    /// `snake_case` query token (including segments also typed standalone).
    #[inline]
    pub(crate) fn has_unseen_compound_origin(&self, idx: usize, df: &[usize]) -> bool {
        self.entries[idx]
            .compound_origins
            .iter()
            .any(|&p| df.get(p).copied().unwrap_or(0) == 0)
    }

    /// Return `true` when `idx` originated from compound `snake_case` parent `parent_idx`.
    #[inline]
    pub(crate) fn has_compound_origin(&self, idx: usize, parent_idx: usize) -> bool {
        self.entries[idx].compound_origins.contains(&parent_idx)
    }

    /// Return `true` when any compound `snake_case` parent in this query is unseen (`df == 0`).
    pub(crate) fn has_unseen_compound_parent(&self, df: &[usize]) -> bool {
        self.entries.iter().any(|e| {
            e.parent_indices
                .iter()
                .any(|&p| df.get(p).copied().unwrap_or(0) == 0)
        })
    }

    /// Return unseen (`df == 0`) compound `snake_case` parent indices for synthetic sub-token `idx`.
    pub(crate) fn unseen_parent_indices(&self, idx: usize, df: &[usize]) -> Vec<usize> {
        self.entries[idx]
            .parent_indices
            .iter()
            .copied()
            .filter(|&p| df.get(p).copied().unwrap_or(0) == 0)
            .collect()
    }

    /// Return `true` when two canonical query tokens represent the same underlying concept:
    /// exact match, `snake_case` vs `CamelCase` equivalence (`stripe_webhook` / `StripeWebhook`),
    /// underscore/dot/hyphen or `CamelCase` word-segment containment (`stripe_webhook` + `webhook`,
    /// `StripeWebhook` + `webhook`, `GrpcServer` + `gRPC`), or bounded inflection (`WebSocket` +
    /// `websockets`, avoiding collapsing distinct `CamelCase` compounds such as `HttpClient` vs
    /// `HttpClientPool`).
    pub(crate) fn is_same_concept(&self, a_idx: usize, b_idx: usize) -> bool {
        if a_idx == b_idx {
            return true;
        }
        let ea = &self.entries[a_idx];
        let eb = &self.entries[b_idx];
        let a = ea.folded.as_str();
        let b = eb.folded.as_str();
        if a == b {
            return true;
        }
        let both_code = ea.is_code && eb.is_code;
        let strip_under = |s: &str| -> String { s.chars().filter(|&c| c != '_').collect() };
        let (a_flat, b_flat) = (strip_under(a), strip_under(b));
        if a_flat == b_flat {
            return true;
        }
        let flat_delta = a_flat.chars().count().abs_diff(b_flat.chars().count());
        if (!both_code || flat_delta <= 2) && morph_equiv(&a_flat, &b_flat) {
            return true;
        }
        let contains_segment = |entry: &QueryTokenEntry, other: &QueryTokenEntry| {
            let matches_seg = |seg: &str| {
                !seg.is_empty()
                    && other.morph_forms.iter().any(|part| {
                        seg == part.as_str()
                            || ((!both_code
                                || seg.chars().count().abs_diff(part.chars().count()) <= 2)
                                && morph_equiv(seg, part.as_str()))
                    })
            };
            (entry.folded.contains(['_', '.', '-'])
                && entry.folded.split(['_', '.', '-']).any(matches_seg))
                || entry
                    .camel_segments
                    .iter()
                    .any(|seg| matches_seg(seg.as_str()))
        };
        contains_segment(ea, eb) || contains_segment(eb, ea)
    }

    /// Return `true` when `idx` is a synthetic `snake_case` sub-token whose originating compound
    /// identifiers all already exist verbatim in the workspace corpus (`df[parent] > 0`).
    #[inline]
    pub(crate) fn is_suppressed_by_seen_parent(&self, idx: usize, df: &[usize]) -> bool {
        let parents = &self.entries[idx].parent_indices;
        !parents.is_empty() && parents.iter().all(|&p| df.get(p).copied().unwrap_or(0) > 0)
    }

    /// Count direct (non-synthetic) canonical query tokens.
    pub(crate) fn direct_len(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.parent_indices.is_empty())
            .count()
    }

    /// Count active (non-suppressed) query tokens given corpus `df`.
    pub(crate) fn active_len(&self, df: &[usize]) -> usize {
        (0..self.entries.len())
            .filter(|&idx| !self.is_suppressed_by_seen_parent(idx, df))
            .count()
    }

    /// Invoke `on_match(entry_idx, is_exact)` for every query entry matched by `doc_tok_lower`
    /// (via folded exact equivalence or bounded morphological equivalence). Returns `false` if
    /// `on_match` requests early stop.
    pub(crate) fn for_each_match(
        &self,
        doc_tok_lower: &str,
        fold_buf: &mut String,
        mut on_match: impl FnMut(usize, bool) -> bool,
    ) -> bool {
        let folded = fold_doc_token(doc_tok_lower, fold_buf);
        let Some(&first_byte) = folded.as_bytes().first() else {
            return true;
        };
        let exact_idx = if folded.len() >= self.prefilters.min_exact_len
            && folded.len() <= self.prefilters.max_exact_len
            && self.prefilters.exact_first_bytes.contains(first_byte)
        {
            self.exact_map.get(folded).copied()
        } else {
            None
        };
        if let Some(idx) = exact_idx
            && !on_match(idx, true)
        {
            return false;
        }
        if !self.morph_buckets.is_empty()
            && folded.len() >= 5
            && self.prefilters.morph_first_bytes.contains(first_byte)
            && !folded.contains('_')
            && let Some(p5) = prefix_5_chars(folded)
            && let Some(bucket) = self.morph_buckets.get(p5)
            && if folded.is_ascii() {
                folded.bytes().all(|b| b.is_ascii_alphabetic())
            } else {
                folded.chars().all(char::is_alphabetic)
            }
        {
            for &cand_idx in bucket {
                if Some(cand_idx) == exact_idx {
                    continue;
                }
                if self.entries[cand_idx]
                    .morph_forms
                    .iter()
                    .any(|form| morph_equiv(form, folded))
                    && !on_match(cand_idx, false)
                {
                    return false;
                }
            }
        }
        true
    }

    /// Return at most one matched `(entry_idx, is_exact)` for `doc_tok_lower` (preferring
    /// folded-exact match over bounded morphological match).
    #[cfg(test)]
    pub(crate) fn best_match(
        &self,
        doc_tok_lower: &str,
        fold_buf: &mut String,
    ) -> Option<(usize, bool)> {
        let mut best_exact: Option<usize> = None;
        let mut best_morph: Option<usize> = None;
        self.for_each_match(doc_tok_lower, fold_buf, |idx, is_exact| {
            if is_exact && best_exact.is_none() {
                best_exact = Some(idx);
                return false;
            }
            if !is_exact && best_morph.is_none() {
                best_morph = Some(idx);
            }
            true
        });
        best_exact
            .map(|i| (i, true))
            .or_else(|| best_morph.map(|i| (i, false)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn morph_equiv_accepts_bounded_inflections_and_rejects_compounds_and_underscores() {
        for (a, b) in [
            ("watermark", "watermarks"),
            ("watermark", "watermarking"),
            ("message", "messages"),
            ("token", "tokens"),
            ("table", "tables"),
            ("izolasyon", "izolasyonu"),
            ("guvensiz", "guvensizlik"),
        ] {
            assert!(morph_equiv(a, b), "expected morph_equiv({a}, {b}) == true");
            assert!(morph_equiv(b, a), "expected morph_equiv({b}, {a}) == true");
        }
        for (a, b) in [
            ("rename", "rename_all"),
            ("update", "updated_at"),
            ("session", "session_id"),
            ("local", "localhost"),
            ("local", "localonly"),
            ("start", "starttime"),
            ("priority", "prior"),
            ("checklist", "check"),
            ("index", "indexers"),
            ("port", "ports"),
            ("watermark", "watermark"),
        ] {
            assert!(!morph_equiv(a, b), "expected morph_equiv({a}, {b}) == false");
            assert!(!morph_equiv(b, a), "expected morph_equiv({b}, {a}) == false");
        }
    }

    #[test]
    fn matcher_deduplicates_morph_variants_folds_diacritics_and_tracks_parent_suppression() {
        let matcher = FtsQueryMatcher::from_raw_tokens(vec![
            RawQueryToken {
                raw_lower: "watermarks".to_string(),
                is_code: false,
                is_acronym: false,
                is_pure_num: false,
                compound_parent_folded: None,
                camel_segments: Vec::new(),
            },
            RawQueryToken {
                raw_lower: "watermark".to_string(),
                is_code: false,
                is_acronym: false,
                is_pure_num: false,
                compound_parent_folded: None,
                camel_segments: Vec::new(),
            },
            RawQueryToken {
                raw_lower: "guvensiz".to_string(),
                is_code: false,
                is_acronym: false,
                is_pure_num: false,
                compound_parent_folded: None,
                camel_segments: Vec::new(),
            },
        ]);
        assert_eq!(
            matcher.len(),
            2,
            "watermark + watermarks must collapse into one canonical entry"
        );
        let mut buf = String::new();
        assert_eq!(matcher.best_match("watermarking", &mut buf), Some((0, false)));
        assert_eq!(matcher.best_match("watermarks", &mut buf), Some((0, true)));
        assert_eq!(matcher.best_match("güvensiz", &mut buf), Some((1, true)));
        assert_eq!(matcher.best_match("güvensizlik", &mut buf), Some((1, false)));

        // Compound sub-token is suppressed when parent identifier exists in corpus (`df[parent] > 0`),
        // but remains active when `df[parent] == 0` or when also typed standalone.
        let cm = FtsQueryMatcher::from_raw_tokens(collect_query_raw_tokens(
            "check sync_workspace_constitution_with_digest constitution",
            false,
        ));
        let idx_parent = cm
            .entries()
            .iter()
            .position(|e| e.folded == "sync_workspace_constitution_with_digest")
            .expect("parent");
        let idx_ws = cm
            .entries()
            .iter()
            .position(|e| e.folded == "workspace")
            .expect("workspace sub");
        let idx_const = cm
            .entries()
            .iter()
            .position(|e| e.folded == "constitution")
            .expect("constitution standalone");
        let mut df_unseen = vec![0; cm.len()];
        assert!(!cm.is_suppressed_by_seen_parent(idx_ws, &df_unseen));
        df_unseen[idx_parent] = 1;
        assert!(cm.is_suppressed_by_seen_parent(idx_ws, &df_unseen));
        assert!(
            !cm.is_suppressed_by_seen_parent(idx_const, &df_unseen),
            "standalone word must never be suppressed by seen compound parent"
        );
    }

    #[test]
    fn turkish_dotted_i_dotless_i_multi_parent_all_absorbed_morph_forms_and_linear_dos_bounds() {
        use super::super::fts_tokens::sanitize_fts5_query;

        // 1. Lowercase Turkish `İ` (`i\u{0307}`) must never shatter mid-word.
        let lowered_tr = "İSTANBUL İZOLASYON".to_lowercase();
        assert_eq!(
            sanitize_fts5_query(&lowered_tr).as_deref(),
            Some("\"istanbul\"* OR \"izolasyon\"*")
        );
        let tr_raw = collect_query_raw_tokens(&lowered_tr, true);
        let tr_toks: Vec<&str> = tr_raw.iter().map(|t| t.raw_lower.as_str()).collect();
        assert_eq!(tr_toks, vec!["istanbul", "izolasyon"]);

        // 2. Turkish dotless `ı` (`U+0131`) is kept distinct from ASCII `i` in SQLite FTS5
        //    deduplication and emits its `'i'`-folded companion so Turkish queries match ASCII docs.
        assert_eq!(
            sanitize_fts5_query("yazılım yazilim").as_deref(),
            Some("\"yazılım\"* OR \"yazilim\"*")
        );
        assert_eq!(
            sanitize_fts5_query("yazılım").as_deref(),
            Some("\"yazılım\"* OR \"yazilim\"*")
        );

        // 3. Multi-parent synthetic sub-token uses `.all()`: stays active when any parent is unseen.
        let mp = FtsQueryMatcher::from_raw_tokens(collect_query_raw_tokens(
            "sync_watermark_state flush_watermarks_batch",
            true,
        ));
        let idx_p1 = mp
            .entries()
            .iter()
            .position(|e| e.folded == "sync_watermark_state")
            .expect("p1");
        let idx_p2 = mp
            .entries()
            .iter()
            .position(|e| e.folded == "flush_watermarks_batch")
            .expect("p2");
        let idx_wm = mp
            .entries()
            .iter()
            .position(|e| e.folded == "watermark")
            .expect("watermark");
        let mut df = vec![0; mp.len()];
        df[idx_p1] = 1;
        assert!(
            !mp.is_suppressed_by_seen_parent(idx_wm, &df),
            "unseen second compound parent must keep shared sub-token active"
        );
        df[idx_p2] = 1;
        assert!(
            mp.is_suppressed_by_seen_parent(idx_wm, &df),
            "sub-token must suppress once every originating parent is seen"
        );

        // 4. Absorbed morphological forms (`format` + `formatter`) still match `formatters`.
        let fm = FtsQueryMatcher::from_raw_tokens(collect_query_raw_tokens("format formatter", true));
        assert_eq!(fm.len(), 1);
        let mut buf = String::new();
        assert_eq!(fm.best_match("formatters", &mut buf), Some((0, false)));

        // 5. Pathological large inputs (10k distinct words & 5k-segment snake_case) stay bounded.
        let giant_words: String = (0..10_000)
            .map(|i| format!("alpha{:05}", i).replace(|c: char| c.is_ascii_digit(), "x"))
            .enumerate()
            .map(|(i, _)| {
                let a = (b'a' + ((i / 676) % 26) as u8) as char;
                let b = (b'a' + ((i / 26) % 26) as u8) as char;
                let c = (b'a' + (i % 26) as u8) as char;
                format!("prefix{a}{b}{c}")
            })
            .collect::<Vec<_>>()
            .join(" ");
        let raw_giant = collect_query_raw_tokens(&giant_words, true);
        assert!(raw_giant.len() <= MAX_DIRECT_QUERY_TOKENS);
        let matcher_giant = FtsQueryMatcher::from_raw_tokens(raw_giant);
        assert!(matcher_giant.len() <= MAX_DIRECT_QUERY_TOKENS);
        let giant_snake: String = (0..5_000)
            .map(|i| format!("seg{}{}{}", (b'a' + ((i / 676) % 26) as u8) as char, (b'a' + ((i / 26) % 26) as u8) as char, (b'a' + (i % 26) as u8) as char))
            .collect::<Vec<_>>()
            .join("_");
        assert!(extract_compound_snake_subtokens(&giant_snake).len() <= 12);
        assert!(sanitize_fts5_query(&giant_words).is_some());
    }

    #[test]
    fn is_same_concept_and_informative_df_distinguish_camelcase_compounds_and_glue_words() {
        let m = FtsQueryMatcher::from_raw_tokens(collect_query_raw_tokens(
            "stripe_webhook StripeWebhook stripe_webhooks webhook stripe gRPC GrpcServer GrpcClient HttpClient HttpClientPool with the refund",
            false,
        ));
        let idx = |s: &str| {
            m.entries()
                .iter()
                .position(|e| e.folded == s)
                .unwrap_or_else(|| panic!("missing token {s}"))
        };
        assert!(m.is_same_concept(idx("stripe_webhook"), idx("stripewebhook")));
        assert!(m.is_same_concept(idx("stripe_webhook"), idx("stripe_webhooks")));
        assert!(
            m.is_same_concept(idx("stripewebhook"), idx("webhook")),
            "CamelCase identifier must match its own word segment `webhook`"
        );
        assert!(
            m.is_same_concept(idx("stripewebhook"), idx("stripe")),
            "CamelCase identifier must match its own word segment `stripe`"
        );
        assert!(
            m.is_same_concept(idx("grpc"), idx("grpcserver")),
            "`gRPC` and `GrpcServer` must be treated as the same concept"
        );
        assert!(
            !m.is_same_concept(idx("grpcserver"), idx("grpcclient")),
            "`GrpcServer` and `GrpcClient` must stay distinct concepts"
        );
        assert!(
            !m.is_same_concept(idx("httpclient"), idx("httpclientpool")),
            "distinct CamelCase compounds with delta > 2 must stay distinct concepts"
        );
        // Alphanumeric digit-to-upper transitions (`HTTP2Server`, `Base64Encoder`, `S3Bucket`)
        // and absorbed morphological forms (`StripeFormatters format formatter`).
        let m2 = FtsQueryMatcher::from_raw_tokens(collect_query_raw_tokens(
            "HTTP2Server http2 server Base64Encoder encoder S3Bucket bucket StripeFormatters format formatter",
            false,
        ));
        let idx2 = |s: &str| {
            m2.entries()
                .iter()
                .position(|e| e.folded == s)
                .unwrap_or_else(|| panic!("missing token {s}"))
        };
        assert!(m2.is_same_concept(idx2("http2server"), idx2("http2")));
        assert!(m2.is_same_concept(idx2("http2server"), idx2("server")));
        assert!(m2.is_same_concept(idx2("base64encoder"), idx2("encoder")));
        assert!(m2.is_same_concept(idx2("s3bucket"), idx2("bucket")));
        assert!(
            m2.is_same_concept(idx2("stripeformatters"), idx2("format")),
            "absorbed morph form `formatter` must keep `StripeFormatters` same-concept under `format formatter`"
        );
        assert!(!is_informative_sibling_df(&m.entries()[idx("the")], 4, 10));
        assert!(!is_informative_sibling_df(&m.entries()[idx("with")], 5, 10));
        assert!(is_informative_sibling_df(&m.entries()[idx("with")], 3, 10));
        assert!(is_informative_sibling_df(&m.entries()[idx("refund")], 5, 10));
        assert!(!is_informative_sibling_df(&m.entries()[idx("refund")], 6, 10));
        assert!(!is_informative_sibling_df(&m.entries()[idx("refund")], 10, 10));
    }

    #[test]
    fn ascii_tokenizer_and_matcher_prefilters_match_unicode_semantics() {
        let sample = "Check .env, /.ssh, \x0b.gemini, policy.lock.json, AND OR NOT NEAR, 42 78 404 12345, verifySession SQL JWT2 snake_case_tok Http2Server";
        let mut ascii_query_out = Vec::new();
        let mut ascii_doc_out = Vec::new();
        let mut buf = String::new();
        for_each_fts_token_cased(sample, true, &mut buf, |low, raw, c, a, n| {
            ascii_query_out.push((low.to_string(), raw.to_string(), c, a, n));
            true
        });
        for_each_fts_token_cased(sample, false, &mut buf, |low, raw, c, a, n| {
            ascii_doc_out.push((low.to_string(), raw.to_string(), c, a, n));
            true
        });
        // Appending a non-ASCII suffix forces the Unicode path on the exact same ASCII prefix.
        let unicode_sample = format!("{sample} —");
        let mut uni_query_out = Vec::new();
        let mut uni_doc_out = Vec::new();
        for_each_fts_token_cased(&unicode_sample, true, &mut buf, |low, raw, c, a, n| {
            uni_query_out.push((low.to_string(), raw.to_string(), c, a, n));
            true
        });
        for_each_fts_token_cased(&unicode_sample, false, &mut buf, |low, raw, c, a, n| {
            uni_doc_out.push((low.to_string(), raw.to_string(), c, a, n));
            true
        });
        assert_eq!(ascii_query_out, uni_query_out);
        assert_eq!(ascii_doc_out, uni_doc_out);

        let matcher = FtsQueryMatcher::from_raw_tokens(collect_query_raw_tokens(
            "watermark SQL .env güvensiz",
            false,
        ));
        let mut fold_buf = String::new();
        assert_eq!(matcher.best_match("WATERMARK", &mut fold_buf), Some((0, true)));
        assert_eq!(matcher.best_match("watermarks", &mut fold_buf), Some((0, false)));
        assert_eq!(matcher.best_match("sql", &mut fold_buf), Some((1, true)));
        assert_eq!(matcher.best_match(".env", &mut fold_buf), Some((2, true)));
        assert_eq!(matcher.best_match("güvensizlik", &mut fold_buf), Some((3, false)));
        assert_eq!(matcher.best_match("unrelated", &mut fold_buf), None);
    }
}
