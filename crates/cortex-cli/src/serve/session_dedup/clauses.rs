//! Clause-level large-ADR deduplication state, bullet parsing, domain-separated
//! zero-allocation BLAKE3 clause digests, compact delta stripping, and bounded
//! post-render recording (`DF-317-05`, `R2-1`).

#![forbid(unsafe_code)]

use super::MAX_TRACKED_ITEMS_PER_SESSION;
use super::keys::hash_u64_nonzero;
use crate::xml_envelope::{RecallNodeItem, RenderedEnvelopeReport};
use cortex_core::estimate_bpe_tokens;
use std::collections::HashMap;

/// Hard FIFO cap on tracked clause digests per active node (`<= 64` clauses/node).
pub const MAX_SEEN_CLAUSES_PER_NODE: usize = 64;
/// Hard per-session cap on total tracked clause digests (`<= 2048` digests = `<= 16 KiB`/session).
pub const MAX_SEEN_CLAUSES_PER_SESSION: usize = 2048;
/// Hard FIFO cap on fallback whole-body partial slice tags per node (`<= 4` slices/node).
pub const MAX_SEEN_PARTIAL_SLICES_PER_NODE: usize = 4;
/// Maximum unseen backfill clauses surfaced when a user explicitly names an already-seen ADR UID
/// without targeting any specific clause lexically.
const MAX_EXPLICIT_UID_FOLLOWUP_CLAUSES: usize = 2;

/// Per-node query-relevance metadata propagated from Stage-1 clause distillation so repeat
/// session turns emit only newly relevant clauses and report accurate remaining `omitted_clauses`.
#[derive(Debug, Clone, Default)]
pub struct ActiveNodeClauseMeta {
    pub matched_bullet_flags: Vec<bool>,
    pub total_clauses: usize,
    pub explicit_uid_mentioned: bool,
    pub bullet_source_indices: Vec<usize>,
    pub bullet_uncondensed_flags: Vec<bool>,
    pub stage1_incomplete: bool,
    pub fallback_ordered_clauses: Vec<(usize, String)>,
    pub uncondensed_orig_idx_by_digest: HashMap<u64, usize>,
}

impl ActiveNodeClauseMeta {
    /// Populate `uncondensed_orig_idx_by_digest` from a `RecallNodeItem` so `record_rendered_active_node`
    /// can map any rendered bullet (even after `EmitDelta` or explicit-UID pagination) back to its
    /// exact canonical source clause index without storing raw prose in `SessionDedupCache`.
    pub fn index_uncondensed_digests_for_node(&mut self, node: &RecallNodeItem) {
        self.uncondensed_orig_idx_by_digest.clear();
        if let Some(bullets) = parse_distilled_bullet_clauses(&node.body)
            && self.bullet_source_indices.len() == bullets.len()
            && self.bullet_uncondensed_flags.len() == bullets.len()
        {
            for ((clause, &orig_idx), &uncondensed) in bullets
                .into_iter()
                .zip(self.bullet_source_indices.iter())
                .zip(self.bullet_uncondensed_flags.iter())
            {
                if uncondensed {
                    let digest = clause_digest_for_node(node, clause);
                    self.uncondensed_orig_idx_by_digest.insert(digest, orig_idx);
                }
            }
        }
        for (orig_idx, clause_text) in &self.fallback_ordered_clauses {
            let digest = clause_digest_for_node(node, clause_text);
            self.uncondensed_orig_idx_by_digest
                .entry(digest)
                .or_insert(*orig_idx);
        }
    }
}

/// Per-node deduplication tracking record stored inside a scoped session entry.
///
/// Never retains raw ADR prose: only `wal_seq`, delivery completeness flag, canonical
/// uncondensed clause indices, and non-zero 64-bit BLAKE3 digests of rendered clauses/slices.
#[derive(Debug, Default)]
pub(super) struct NodeDedupState {
    pub wal_seq: u64,
    pub metadata_tag: u64,
    pub is_full_delivery: bool,
    pub seen_clauses: Vec<u64>,
    pub seen_orig_indices: Vec<usize>,
    pub orig_indices_evicted: bool,
    pub seen_body_tags: Vec<u64>,
}

/// Decision returned by [`filter_active_node`] for a candidate active recall node.
pub(super) enum ActiveNodeFilterOutcome {
    SuppressFull {
        saved_tokens: u64,
    },
    EmitDelta {
        node: RecallNodeItem,
        saved_tokens: u64,
    },
    KeepUnchanged {
        node: RecallNodeItem,
    },
}

fn amended_by_digest_bytes(amended_by: &[String]) -> [u8; 8] {
    if amended_by.is_empty() {
        return [0u8; 8];
    }
    let mut h = blake3::Hasher::new();
    h.update(b"cortex-dedup-amended-by-v1\0");
    for entry in amended_by {
        h.update(&(entry.len() as u64).to_le_bytes());
        h.update(entry.as_bytes());
    }
    let mut out = [0u8; 8];
    out.copy_from_slice(&h.finalize().as_bytes()[..8]);
    out
}

fn conflicts_with_digest_bytes(conflicts_with: &[String]) -> [u8; 8] {
    if conflicts_with.is_empty() {
        return [0u8; 8];
    }
    let mut h = blake3::Hasher::new();
    h.update(b"cortex-dedup-conflicts-with-v1\0");
    for entry in conflicts_with {
        h.update(&(entry.len() as u64).to_le_bytes());
        h.update(entry.as_bytes());
    }
    let mut out = [0u8; 8];
    out.copy_from_slice(&h.finalize().as_bytes()[..8]);
    out
}

fn active_node_metadata_tag(node: &RecallNodeItem) -> u64 {
    let review_flag = [u8::from(node.review_due)];
    let amended_tag = amended_by_digest_bytes(&node.amended_by);
    let conflicts_tag = conflicts_with_digest_bytes(&node.conflicts_with);
    hash_u64_nonzero(&[
        node.uid.as_bytes(),
        node.title.as_bytes(),
        node.epistemic_status.as_bytes(),
        node.valid_from.as_deref().unwrap_or("").as_bytes(),
        &review_flag,
        &amended_tag,
        &conflicts_tag,
        node.last_reviewed_at.as_deref().unwrap_or("").as_bytes(),
        node.contest_status.as_deref().unwrap_or("").as_bytes(),
    ])
}

fn fallback_node_version_tag(node: &RecallNodeItem) -> u64 {
    let review_flag = [u8::from(node.review_due)];
    let amended_tag = amended_by_digest_bytes(&node.amended_by);
    let conflicts_tag = conflicts_with_digest_bytes(&node.conflicts_with);
    hash_u64_nonzero(&[
        node.uid.as_bytes(),
        node.title.as_bytes(),
        node.body.as_bytes(),
        node.epistemic_status.as_bytes(),
        node.valid_from.as_deref().unwrap_or("").as_bytes(),
        &review_flag,
        &amended_tag,
        &conflicts_tag,
        node.last_reviewed_at.as_deref().unwrap_or("").as_bytes(),
        node.contest_status.as_deref().unwrap_or("").as_bytes(),
    ])
}

/// Compute `(wal_seq_or_0, body_tag)` for an active node in `SessionDedupCache`:
/// `body_tag` hashes `(wal_seq, uid, title, body, epistemic_status, valid_from, review_due,
/// amended_by, conflicts_with, last_reviewed_at, contest_status)`.
pub(super) fn active_node_dedup_key(
    node: &RecallNodeItem,
    node_wal_seqs: &HashMap<String, u64>,
) -> (u64, u64) {
    let wal_seq = node_wal_seqs.get(&node.uid).copied().unwrap_or(0);
    if wal_seq > 0 {
        let wal_bytes = wal_seq.to_le_bytes();
        let review_flag = [u8::from(node.review_due)];
        let amended_tag = amended_by_digest_bytes(&node.amended_by);
        let conflicts_tag = conflicts_with_digest_bytes(&node.conflicts_with);
        let tag = hash_u64_nonzero(&[
            &wal_bytes,
            node.uid.as_bytes(),
            node.title.as_bytes(),
            node.body.as_bytes(),
            node.epistemic_status.as_bytes(),
            node.valid_from.as_deref().unwrap_or("").as_bytes(),
            &review_flag,
            &amended_tag,
            &conflicts_tag,
            node.last_reviewed_at.as_deref().unwrap_or("").as_bytes(),
            node.contest_status.as_deref().unwrap_or("").as_bytes(),
        ]);
        (wal_seq, tag)
    } else {
        (0, fallback_node_version_tag(node))
    }
}

fn is_adr_boilerplate_clause(clause: &str) -> bool {
    let lower = clause.to_ascii_lowercase();
    lower.starts_with("**lifecycle:**")
        || lower.starts_with("**steelman:**")
        || lower.starts_with("**status:**")
        || lower.starts_with("**scope boundary:**")
        || lower.starts_with("**scope:**")
}

/// Parse Stage-1/Stage-2 distilled bullet clauses (`"- <clause>"`).
///
/// Returns `Some(clauses)` strictly when `body` contains `>= 1` non-empty line, EVERY non-empty
/// trimmed line starts with `"- "` followed by non-empty clause text, and NO line is raw ADR
/// Markdown metadata boilerplate (`- **lifecycle:**`, `- **steelman:**`, `- **status:**`,
/// `- **scope boundary:**`, `- **scope:**`). Plain prose, raw `## Decision` Markdown, and
/// non-bullet zero-starvation `"..."` fallbacks return `None`.
pub(super) fn parse_distilled_bullet_clauses(body: &str) -> Option<Vec<&str>> {
    let mut clauses = Vec::new();
    for raw_line in body.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rest = trimmed.strip_prefix("- ")?;
        let clause = rest.trim();
        if clause.is_empty() || is_adr_boilerplate_clause(clause) {
            return None;
        }
        clauses.push(clause);
    }
    if clauses.is_empty() {
        None
    } else {
        Some(clauses)
    }
}

/// Compute a zero-allocation, domain-separated streaming BLAKE3 digest (`non-zero u64`) over
/// `(node.title, node.epistemic_status, whitespace-normalized clause)`.
///
/// Preserves exact case, punctuation, and Turkish UTF-8 codepoints while collapsing arbitrary
/// inter-token whitespace to a single ASCII space (`0x20`). Even synthetic `wal_seq == 0` callers
/// detect title or epistemic status mutations without retaining raw ADR prose in RAM.
pub(super) fn clause_digest_for_node(node: &RecallNodeItem, clause: &str) -> u64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"cortex-dedup-clause-v1\0");
    hasher.update(&(node.title.len() as u64).to_le_bytes());
    hasher.update(node.title.as_bytes());
    hasher.update(&(node.epistemic_status.len() as u64).to_le_bytes());
    hasher.update(node.epistemic_status.as_bytes());
    let mut is_first_token = true;
    for token in clause.split_whitespace() {
        if !is_first_token {
            hasher.update(b" ");
        }
        is_first_token = false;
        hasher.update(token.as_bytes());
    }
    let mut le_bytes = [0u8; 8];
    le_bytes.copy_from_slice(&hasher.finalize().as_bytes()[..8]);
    u64::from_le_bytes(le_bytes).max(1)
}

/// Filter a single candidate active node against previously rendered session state:
/// 1. Fast-path suppress full deliveries (`is_full_delivery`) or matched fallback `seen_body_tags`.
/// 2. For distilled bullet lists with previously seen clauses, strip delivered clauses while
///    preserving Stage-1 priority order. When Stage-1 `ActiveNodeClauseMeta` is supplied, repeat
///    turns withhold unmatched round-robin backfill clauses (falling back to at most 2 unseen
///    clauses only when the user explicitly named the ADR UID without targeting already-delivered
///    clauses) and recompute `node.omitted_clauses` from session-wide remaining undelivered count.
pub(super) fn filter_active_node(
    mut node: RecallNodeItem,
    sent_nodes: &HashMap<String, NodeDedupState>,
    node_wal_seqs: &HashMap<String, u64>,
    clause_meta_opt: Option<&ActiveNodeClauseMeta>,
) -> ActiveNodeFilterOutcome {
    let (wal_seq, body_tag) = active_node_dedup_key(&node, node_wal_seqs);
    let metadata_tag = active_node_metadata_tag(&node);
    let Some(state) = sent_nodes
        .get(&node.uid)
        .filter(|entry| entry.wal_seq == wal_seq && entry.metadata_tag == metadata_tag)
    else {
        return ActiveNodeFilterOutcome::KeepUnchanged { node };
    };

    if state.is_full_delivery || state.seen_body_tags.contains(&body_tag) {
        let saved_tokens =
            (estimate_bpe_tokens(&node.title) + estimate_bpe_tokens(&node.body)) as u64;
        return ActiveNodeFilterOutcome::SuppressFull { saved_tokens };
    }

    if !state.seen_clauses.is_empty()
        && let Some(clauses) = parse_distilled_bullet_clauses(&node.body)
    {
        let candidate_count = clauses.len();
        if let Some(meta) =
            clause_meta_opt.filter(|m| m.matched_bullet_flags.len() == candidate_count)
        {
            let any_matched_in_candidate = meta.matched_bullet_flags.iter().any(|&m| m);
            let has_canonical_indices = meta.bullet_source_indices.len() == candidate_count
                && meta.bullet_uncondensed_flags.len() == candidate_count;
            struct UnseenClause<'a> {
                text: &'a str,
                matched: bool,
                digest: u64,
                source: Option<(usize, bool)>,
            }
            let all_unseen: Vec<UnseenClause<'_>> = clauses
                .into_iter()
                .enumerate()
                .filter_map(|(i, clause)| {
                    let digest = clause_digest_for_node(&node, clause);
                    if state.seen_clauses.contains(&digest) {
                        return None;
                    }
                    let source = has_canonical_indices
                        .then(|| (meta.bullet_source_indices[i], meta.bullet_uncondensed_flags[i]));
                    Some(UnseenClause {
                        text: clause,
                        matched: meta.matched_bullet_flags[i],
                        digest,
                        source,
                    })
                })
                .collect();

            if all_unseen.is_empty() {
                // Explicit-UID follow-up pagination: when Stage 1 packed the same leading window
                // already delivered on Turn 1, surface up to 2 unseen clauses from the full
                // ordered clause list instead of deadlocking on the Stage-1 window.
                if meta.explicit_uid_mentioned && !meta.fallback_ordered_clauses.is_empty() {
                    let mut paged: Vec<(usize, &str)> = Vec::new();
                    let mut paged_digests: Vec<u64> = Vec::new();
                    for (orig_idx, text) in &meta.fallback_ordered_clauses {
                        if state.seen_orig_indices.contains(orig_idx) {
                            continue;
                        }
                        let digest = clause_digest_for_node(&node, text);
                        if state.seen_clauses.contains(&digest) || paged_digests.contains(&digest) {
                            continue;
                        }
                        paged_digests.push(digest);
                        paged.push((*orig_idx, text.as_str()));
                        if paged.len() >= MAX_EXPLICIT_UID_FOLLOWUP_CLAUSES {
                            break;
                        }
                    }
                    if !paged.is_empty() {
                        let mut delivered_orig = state.seen_orig_indices.clone();
                        for (orig_idx, _) in &paged {
                            if !delivered_orig.contains(orig_idx) {
                                delivered_orig.push(*orig_idx);
                            }
                        }
                        let before_body_tokens = estimate_bpe_tokens(&node.body);
                        let mut delta_body = String::new();
                        for (idx, (_, clause)) in paged.iter().enumerate() {
                            if idx > 0 {
                                delta_body.push('\n');
                            }
                            delta_body.push_str("- ");
                            delta_body.push_str(clause);
                        }
                        let after_body_tokens = estimate_bpe_tokens(&delta_body);
                        let saved_tokens =
                            before_body_tokens.saturating_sub(after_body_tokens) as u64;
                        node.body = delta_body;
                        if meta.total_clauses > 0 {
                            let delivered_count = if !state.orig_indices_evicted
                                && (!state.seen_orig_indices.is_empty()
                                    || !meta.uncondensed_orig_idx_by_digest.is_empty())
                            {
                                delivered_orig.len()
                            } else {
                                state.seen_clauses.len().saturating_add(paged.len())
                            };
                            let mut rem = meta.total_clauses.saturating_sub(delivered_count);
                            if state.orig_indices_evicted {
                                rem = rem.max(1);
                            }
                            node.omitted_clauses = rem;
                        }
                        return ActiveNodeFilterOutcome::EmitDelta { node, saved_tokens };
                    }
                }
                let saved_tokens =
                    (estimate_bpe_tokens(&node.title) + estimate_bpe_tokens(&node.body)) as u64;
                return ActiveNodeFilterOutcome::SuppressFull { saved_tokens };
            }

            let mut unique_all_unseen_digests: Vec<u64> = Vec::with_capacity(all_unseen.len());
            for item in &all_unseen {
                if !unique_all_unseen_digests.contains(&item.digest) {
                    unique_all_unseen_digests.push(item.digest);
                }
            }
            let matched_unseen: Vec<&UnseenClause<'_>> =
                all_unseen.iter().filter(|item| item.matched).collect();
            let selected: Vec<&UnseenClause<'_>> = if !matched_unseen.is_empty() {
                matched_unseen
            } else if meta.explicit_uid_mentioned && !any_matched_in_candidate {
                all_unseen
                    .iter()
                    .take(MAX_EXPLICIT_UID_FOLLOWUP_CLAUSES)
                    .collect()
            } else {
                let saved_tokens =
                    (estimate_bpe_tokens(&node.title) + estimate_bpe_tokens(&node.body)) as u64;
                return ActiveNodeFilterOutcome::SuppressFull { saved_tokens };
            };
            let mut unique_selected_digests = Vec::with_capacity(selected.len());
            let mut selected_any_condensed = false;
            let mut delivered_orig = state.seen_orig_indices.clone();
            for item in &selected {
                if !unique_selected_digests.contains(&item.digest) {
                    unique_selected_digests.push(item.digest);
                }
                if let Some((orig_idx, uncondensed)) = item.source {
                    if uncondensed {
                        if !delivered_orig.contains(&orig_idx) {
                            delivered_orig.push(orig_idx);
                        }
                    } else {
                        selected_any_condensed = true;
                    }
                }
            }
            let withheld_unseen = unique_all_unseen_digests
                .len()
                .saturating_sub(unique_selected_digests.len());
            if meta.total_clauses > 0 {
                let delivered_after = if has_canonical_indices
                    && (!state.seen_orig_indices.is_empty()
                        || !meta.uncondensed_orig_idx_by_digest.is_empty())
                {
                    delivered_orig.len()
                } else {
                    state
                        .seen_clauses
                        .len()
                        .saturating_add(unique_selected_digests.len())
                };
                let mut exact_remaining = meta.total_clauses.saturating_sub(delivered_after);
                if state.orig_indices_evicted || selected_any_condensed || meta.stage1_incomplete {
                    exact_remaining = exact_remaining.max(1);
                }
                node.omitted_clauses = exact_remaining.max(withheld_unseen);
            } else if withheld_unseen > 0 {
                node.omitted_clauses = node.omitted_clauses.saturating_add(withheld_unseen);
            }
            if selected.len() < candidate_count {
                let before_body_tokens = estimate_bpe_tokens(&node.body);
                let mut delta_body = String::with_capacity(node.body.len());
                for (idx, item) in selected.iter().enumerate() {
                    if idx > 0 {
                        delta_body.push('\n');
                    }
                    delta_body.push_str("- ");
                    delta_body.push_str(item.text);
                }
                let after_body_tokens = estimate_bpe_tokens(&delta_body);
                let saved_tokens = before_body_tokens.saturating_sub(after_body_tokens) as u64;
                node.body = delta_body;
                return ActiveNodeFilterOutcome::EmitDelta { node, saved_tokens };
            }
            return ActiveNodeFilterOutcome::KeepUnchanged { node };
        }

        let unseen: Vec<&str> = clauses
            .into_iter()
            .filter(|clause| {
                !state
                    .seen_clauses
                    .contains(&clause_digest_for_node(&node, clause))
            })
            .collect();
        if unseen.is_empty() {
            let saved_tokens =
                (estimate_bpe_tokens(&node.title) + estimate_bpe_tokens(&node.body)) as u64;
            return ActiveNodeFilterOutcome::SuppressFull { saved_tokens };
        }
        if unseen.len() < candidate_count {
            let before_body_tokens = estimate_bpe_tokens(&node.body);
            let mut delta_body = String::with_capacity(node.body.len());
            for (idx, clause) in unseen.iter().enumerate() {
                if idx > 0 {
                    delta_body.push('\n');
                }
                delta_body.push_str("- ");
                delta_body.push_str(clause);
            }
            let after_body_tokens = estimate_bpe_tokens(&delta_body);
            let saved_tokens = before_body_tokens.saturating_sub(after_body_tokens) as u64;
            node.body = delta_body;
            return ActiveNodeFilterOutcome::EmitDelta { node, saved_tokens };
        }
    }

    ActiveNodeFilterOutcome::KeepUnchanged { node }
}

/// Record ONLY the Stage-2-rendered clauses or fallback body tag for an active node present in
/// `report.rendered_active_uids`, maintaining the exact `total_seen_clauses` session invariant.
pub(super) fn record_rendered_active_node(
    node: &RecallNodeItem,
    report: &RenderedEnvelopeReport,
    node_wal_seqs: &HashMap<String, u64>,
    clause_meta_opt: Option<&ActiveNodeClauseMeta>,
    sent_nodes: &mut HashMap<String, NodeDedupState>,
    total_seen_clauses: &mut usize,
) {
    let (wal_seq, body_tag) = active_node_dedup_key(node, node_wal_seqs);
    let (rendered_body, was_truncated, stage2_omitted, total_omitted) =
        match report.rendered_active_nodes.get(&node.uid) {
            Some(info) => (
                info.rendered_body.as_str(),
                info.truncated,
                info.stage2_omitted_clauses,
                info.total_omitted_clauses,
            ),
            None => (node.body.as_str(), false, 0, node.omitted_clauses),
        };

    let cand_bullets = parse_distilled_bullet_clauses(&node.body);
    let rendered_bullets = if !was_truncated {
        parse_distilled_bullet_clauses(rendered_body)
    } else {
        None
    };

    // Detect Stage-2 single-clause sentence condensation where `distilled.omitted_clauses == 0`
    // even though part of a multi-sentence bullet was dropped.
    let stage2_condensed_bullet = match (&cand_bullets, &rendered_bullets) {
        (Some(cand), Some(rendered)) => {
            rendered.len() != cand.len()
                || rendered
                    .iter()
                    .zip(cand.iter())
                    .any(|(rend_clause, cand_clause)| {
                        clause_digest_for_node(node, rend_clause)
                            != clause_digest_for_node(node, cand_clause)
                    })
        }
        (Some(_), None) => true,
        (None, _) => false,
    };

    let stage1_incomplete = clause_meta_opt.is_some_and(|m| m.stage1_incomplete);
    let is_full = wal_seq > 0
        && total_omitted == 0
        && !was_truncated
        && !stage2_condensed_bullet
        && !stage1_incomplete
        && !report
            .rendered_partial_active_uids
            .contains(node.uid.as_str());

    if !sent_nodes.contains_key(&node.uid) && sent_nodes.len() >= MAX_TRACKED_ITEMS_PER_SESSION {
        sent_nodes.clear();
        *total_seen_clauses = 0;
    }

    let metadata_tag = active_node_metadata_tag(node);
    let skip_partial = {
        let slot = sent_nodes
            .entry(node.uid.clone())
            .or_insert_with(|| NodeDedupState {
                wal_seq,
                metadata_tag,
                is_full_delivery: false,
                seen_clauses: Vec::new(),
                seen_orig_indices: Vec::new(),
                orig_indices_evicted: false,
                seen_body_tags: Vec::new(),
            });
        if slot.wal_seq != wal_seq || slot.metadata_tag != metadata_tag {
            *total_seen_clauses = total_seen_clauses.saturating_sub(slot.seen_clauses.len());
            slot.wal_seq = wal_seq;
            slot.metadata_tag = metadata_tag;
            slot.is_full_delivery = false;
            slot.seen_clauses.clear();
            slot.seen_clauses.shrink_to_fit();
            slot.seen_orig_indices.clear();
            slot.seen_orig_indices.shrink_to_fit();
            slot.orig_indices_evicted = false;
            slot.seen_body_tags.clear();
        }
        if is_full {
            *total_seen_clauses = total_seen_clauses.saturating_sub(slot.seen_clauses.len());
            slot.is_full_delivery = true;
            slot.seen_clauses.clear();
            slot.seen_clauses.shrink_to_fit();
            slot.seen_orig_indices.clear();
            slot.seen_orig_indices.shrink_to_fit();
            slot.orig_indices_evicted = false;
            slot.seen_body_tags.clear();
            slot.seen_body_tags.push(body_tag);
            true
        } else {
            slot.is_full_delivery
        }
    };
    if skip_partial {
        debug_assert_eq!(
            *total_seen_clauses,
            sent_nodes
                .values()
                .map(|state| state.seen_clauses.len())
                .sum::<usize>()
        );
        return;
    }

    if let Some(bullets) = rendered_bullets {
        let mut unique_rendered = Vec::with_capacity(bullets.len());
        for clause in bullets {
            let digest = clause_digest_for_node(node, clause);
            if !unique_rendered.contains(&digest) {
                unique_rendered.push(digest);
            }
        }
        if !unique_rendered.is_empty() {
            let (cur_len, incoming_count) =
                sent_nodes
                    .get(&node.uid)
                    .map_or((0, unique_rendered.len()), |slot| {
                        let count = unique_rendered
                            .iter()
                            .filter(|digest| !slot.seen_clauses.contains(digest))
                            .count();
                        (slot.seen_clauses.len(), count)
                    });
            let projected_len = cur_len
                .saturating_add(incoming_count)
                .min(MAX_SEEN_CLAUSES_PER_NODE);
            let net_add = projected_len.saturating_sub(cur_len);
            if total_seen_clauses.saturating_add(net_add) > MAX_SEEN_CLAUSES_PER_SESSION {
                for node_state in sent_nodes.values_mut() {
                    node_state.seen_clauses.clear();
                    node_state.seen_clauses.shrink_to_fit();
                    node_state.seen_orig_indices.clear();
                    node_state.seen_orig_indices.shrink_to_fit();
                    node_state.orig_indices_evicted = true;
                }
                *total_seen_clauses = 0;
            }
            if let Some(slot) = sent_nodes.get_mut(&node.uid) {
                let record_canonical = !was_truncated && !stage2_condensed_bullet;
                for digest in unique_rendered {
                    if !slot.seen_clauses.contains(&digest) {
                        if slot.seen_clauses.len() >= MAX_SEEN_CLAUSES_PER_NODE {
                            slot.seen_clauses.remove(0);
                            *total_seen_clauses = total_seen_clauses.saturating_sub(1);
                            slot.orig_indices_evicted = true;
                        }
                        slot.seen_clauses.push(digest);
                        *total_seen_clauses = total_seen_clauses.saturating_add(1);
                    }
                    if record_canonical
                        && let Some(orig_idx) = clause_meta_opt
                            .and_then(|m| m.uncondensed_orig_idx_by_digest.get(&digest).copied())
                        && !slot.seen_orig_indices.contains(&orig_idx)
                    {
                        if slot.seen_orig_indices.len() >= MAX_SEEN_CLAUSES_PER_NODE {
                            slot.seen_orig_indices.remove(0);
                            slot.orig_indices_evicted = true;
                        }
                        slot.seen_orig_indices.push(orig_idx);
                    }
                }
            }
        }
    }

    let should_record_body_tag = cand_bullets.is_none()
        || (stage2_omitted == 0 && (was_truncated || stage2_condensed_bullet));
    if should_record_body_tag
        && let Some(slot) = sent_nodes.get_mut(&node.uid)
        && !slot.seen_body_tags.contains(&body_tag)
    {
        if slot.seen_body_tags.len() >= MAX_SEEN_PARTIAL_SLICES_PER_NODE {
            slot.seen_body_tags.remove(0);
        }
        slot.seen_body_tags.push(body_tag);
    }

    debug_assert_eq!(
        *total_seen_clauses,
        sent_nodes
            .values()
            .map(|state| state.seen_clauses.len())
            .sum::<usize>()
    );
}
