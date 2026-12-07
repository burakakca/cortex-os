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

/// Per-node deduplication tracking record stored inside a scoped session entry.
///
/// Never retains raw ADR prose: only `wal_seq`, delivery completeness flag, and
/// non-zero 64-bit BLAKE3 digests of rendered clauses or fallback slices.
#[derive(Debug, Default)]
pub(super) struct NodeDedupState {
    pub wal_seq: u64,
    pub is_full_delivery: bool,
    pub seen_clauses: Vec<u64>,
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

fn fallback_node_version_tag(node: &RecallNodeItem) -> u64 {
    hash_u64_nonzero(&[
        node.uid.as_bytes(),
        node.title.as_bytes(),
        node.body.as_bytes(),
        node.epistemic_status.as_bytes(),
    ])
}

/// Compute `(wal_seq_or_0, body_tag)` for an active node in `SessionDedupCache`:
/// `body_tag` hashes `(wal_seq, uid, title, body, epistemic_status)` via length-prefixed BLAKE3.
pub(super) fn active_node_dedup_key(
    node: &RecallNodeItem,
    node_wal_seqs: &HashMap<String, u64>,
) -> (u64, u64) {
    let wal_seq = node_wal_seqs.get(&node.uid).copied().unwrap_or(0);
    if wal_seq > 0 {
        let wal_bytes = wal_seq.to_le_bytes();
        let tag = hash_u64_nonzero(&[
            &wal_bytes,
            node.uid.as_bytes(),
            node.title.as_bytes(),
            node.body.as_bytes(),
            node.epistemic_status.as_bytes(),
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
///    preserving Stage-1 priority order:
///    - `0` unseen -> `SuppressFull` (crediting full `title + body` tokens).
///    - `0 < unseen < total` -> `EmitDelta` (rewriting `node.body` to unseen bullets, crediting
///      body token delta, and leaving `node.omitted_clauses` unchanged).
///    - `unseen == total` -> `KeepUnchanged`.
pub(super) fn filter_active_node(
    mut node: RecallNodeItem,
    sent_nodes: &HashMap<String, NodeDedupState>,
    node_wal_seqs: &HashMap<String, u64>,
) -> ActiveNodeFilterOutcome {
    let (wal_seq, body_tag) = active_node_dedup_key(&node, node_wal_seqs);
    let Some(state) = sent_nodes
        .get(&node.uid)
        .filter(|entry| entry.wal_seq == wal_seq)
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
        let total_clauses = clauses.len();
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
        if unseen.len() < total_clauses {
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

    // Detect Stage-2 single-clause sentence condensation (`bpe_budget.rs:367-411`) where
    // `distilled.omitted_clauses == 0` even though part of a multi-sentence bullet was dropped.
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

    let is_full = wal_seq > 0
        && total_omitted == 0
        && !was_truncated
        && !stage2_condensed_bullet
        && !report
            .rendered_partial_active_uids
            .contains(node.uid.as_str());

    if !sent_nodes.contains_key(&node.uid) && sent_nodes.len() >= MAX_TRACKED_ITEMS_PER_SESSION {
        sent_nodes.clear();
        *total_seen_clauses = 0;
    }

    let skip_partial = {
        let slot = sent_nodes
            .entry(node.uid.clone())
            .or_insert_with(|| NodeDedupState {
                wal_seq,
                is_full_delivery: false,
                seen_clauses: Vec::new(),
                seen_body_tags: Vec::new(),
            });
        if slot.wal_seq != wal_seq {
            *total_seen_clauses = total_seen_clauses.saturating_sub(slot.seen_clauses.len());
            slot.wal_seq = wal_seq;
            slot.is_full_delivery = false;
            slot.seen_clauses.clear();
            slot.seen_clauses.shrink_to_fit();
            slot.seen_body_tags.clear();
        }
        if is_full {
            *total_seen_clauses = total_seen_clauses.saturating_sub(slot.seen_clauses.len());
            slot.is_full_delivery = true;
            slot.seen_clauses.clear();
            slot.seen_clauses.shrink_to_fit();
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
                }
                *total_seen_clauses = 0;
            }
            if let Some(slot) = sent_nodes.get_mut(&node.uid) {
                for digest in unique_rendered {
                    if !slot.seen_clauses.contains(&digest) {
                        if slot.seen_clauses.len() >= MAX_SEEN_CLAUSES_PER_NODE {
                            slot.seen_clauses.remove(0);
                            *total_seen_clauses = total_seen_clauses.saturating_sub(1);
                        }
                        slot.seen_clauses.push(digest);
                        *total_seen_clauses = total_seen_clauses.saturating_add(1);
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
