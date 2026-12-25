//! Session-scoped cryptographic nonce derivation, collision-free BLAKE3 scope keys
//! across `(session_id, namespace, egress_mode, origin_trace_id, compaction_epoch)`,
//! non-zero BLAKE3 version tags, and bounded map insertion helpers (`D4`, `DF-317-05`).

#![forbid(unsafe_code)]

use super::MAX_TRACKED_ITEMS_PER_SESSION;
use crate::xml_envelope::{
    ActiveGrantItem, CodeSymbolItem, RecallEnvelopeData, RenderedActiveNodeInfo,
    RenderedEnvelopeReport, RenderedSymbolInfo, RevokedDecisionItem,
};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::hash::Hash;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) fn generate_daemon_boot_secret() -> [u8; 32] {
    let mut key = [0u8; 32];
    if let Ok(mut file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open("/dev/urandom")
        && file.read_exact(&mut key).is_ok()
    {
        return key;
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur| dur.as_nanos());
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"cortex-daemon-boot-fallback:");
    hasher.update(&std::process::id().to_le_bytes());
    hasher.update(&nanos.to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// Derive a deterministic 128-bit (`32` lowercase hex chars) session-scoped XML boundary nonce
/// via `BLAKE3_keyed(daemon_boot_secret, scoped_key)`.
pub fn derive_session_nonce_hex(boot_secret: &[u8; 32], session_id: &str) -> String {
    blake3::keyed_hash(boot_secret, session_id.as_bytes())
        .to_hex()
        .as_str()[..32]
        .to_string()
}

/// Compute a collision-free BLAKE3 scope key isolating both dedup cache state and derived XML
/// nonces across `(session_id, bound_namespace, effective_egress_mode, origin_trace_id)` and
/// optional compaction epoch using length-prefixed framing with explicit `Option` presence tags.
pub fn compute_scoped_session_key_with_epoch(
    session_id: &str,
    bound_namespace: &str,
    effective_egress_mode: &str,
    origin_trace_id: Option<&str>,
    compaction_epoch: Option<&str>,
) -> String {
    let mut hasher = blake3::Hasher::new();
    let update_bytes = |h: &mut blake3::Hasher, bytes: &[u8]| {
        h.update(&(bytes.len() as u64).to_le_bytes());
        h.update(bytes);
    };
    let update_opt = |h: &mut blake3::Hasher, opt: Option<&str>| match opt
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        Some(val) => {
            h.update(&[1u8]);
            update_bytes(h, val.as_bytes());
        }
        None => {
            h.update(&[0u8]);
        }
    };
    update_bytes(&mut hasher, session_id.trim().as_bytes());
    update_bytes(&mut hasher, bound_namespace.trim().as_bytes());
    update_bytes(&mut hasher, effective_egress_mode.trim().as_bytes());
    update_opt(&mut hasher, origin_trace_id);
    update_opt(&mut hasher, compaction_epoch);
    hasher.finalize().to_hex().to_string()
}

/// Compute a collision-free BLAKE3 scope key isolating both dedup cache state and derived XML
/// nonces across `(session_id, bound_namespace, effective_egress_mode, origin_trace_id)`.
pub fn compute_scoped_session_key(
    session_id: &str,
    bound_namespace: &str,
    effective_egress_mode: &str,
    origin_trace_id: Option<&str>,
) -> String {
    compute_scoped_session_key_with_epoch(
        session_id,
        bound_namespace,
        effective_egress_mode,
        origin_trace_id,
        None,
    )
}

pub(super) fn hash_u64_nonzero(parts: &[&[u8]]) -> u64 {
    let mut hasher = blake3::Hasher::new();
    for part in parts {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    let mut le_bytes = [0u8; 8];
    le_bytes.copy_from_slice(&hasher.finalize().as_bytes()[..8]);
    u64::from_le_bytes(le_bytes).max(1)
}

pub(super) fn fallback_revoked_version_tag(revoked: &RevokedDecisionItem) -> u64 {
    hash_u64_nonzero(&[
        revoked.uid.as_bytes(),
        revoked.title.as_bytes(),
        revoked.body.as_bytes(),
        revoked.sensitivity.as_bytes(),
        revoked.superseded_by.as_deref().unwrap_or("").as_bytes(),
        revoked.revocation_kind.as_deref().unwrap_or("").as_bytes(),
    ])
}

/// Combine optional `node_wal_seqs` with [`fallback_revoked_version_tag`] so changes to
/// `superseded_by` or `revocation_kind` ALWAYS invalidate `sent_revoked`, even when `wal_seq > 0`.
pub(super) fn revoked_dedup_version_tag(
    revoked: &RevokedDecisionItem,
    node_wal_seqs: &HashMap<String, u64>,
) -> u64 {
    let wal_seq = node_wal_seqs.get(&revoked.uid).copied().unwrap_or(0);
    let content_tag = fallback_revoked_version_tag(revoked);
    if wal_seq > 0 {
        hash_u64_nonzero(&[&wal_seq.to_le_bytes(), &content_tag.to_le_bytes()])
    } else {
        content_tag
    }
}

/// Per-symbol session dedup state distinguishing full deliveries from header-only or
/// budget-clipped deliveries so symbols can upgrade when budget opens up without spamming
/// indefinitely under permanently tiny budgets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SymbolDedupState {
    pub(super) version_tag: u64,
    pub(super) is_full_delivery: bool,
    pub(super) best_rendered_relations: u8,
    pub(super) best_rendered_summary_bytes: usize,
    pub(super) stagnant_retries: u8,
}

impl SymbolDedupState {
    #[inline]
    pub(super) fn should_suppress(&self, incoming_ver: u64) -> bool {
        if self.version_tag != incoming_ver {
            return false;
        }
        self.is_full_delivery
            || (self.best_rendered_summary_bytes == 0
                && self.best_rendered_relations == 0
                && self.stagnant_retries >= 2)
            || ((self.best_rendered_summary_bytes > 0 || self.best_rendered_relations > 0)
                && self.stagnant_retries >= 1)
    }
}

pub(super) fn advance_symbol_dedup_state(
    prev: Option<SymbolDedupState>,
    ver: u64,
    info: RenderedSymbolInfo,
) -> SymbolDedupState {
    let prev_same_ver = prev.filter(|p| p.version_tag == ver);
    match prev_same_ver {
        Some(prev) if prev.is_full_delivery => prev,
        Some(prev) if info.is_full_delivery => SymbolDedupState {
            version_tag: ver,
            is_full_delivery: true,
            best_rendered_relations: prev
                .best_rendered_relations
                .max(info.rendered_relation_count),
            best_rendered_summary_bytes: prev
                .best_rendered_summary_bytes
                .max(info.rendered_summary_bytes),
            stagnant_retries: 0,
        },
        Some(prev)
            if (info.rendered_relation_count, info.rendered_summary_bytes)
                > (prev.best_rendered_relations, prev.best_rendered_summary_bytes) =>
        {
            SymbolDedupState {
                version_tag: ver,
                is_full_delivery: false,
                best_rendered_relations: info.rendered_relation_count,
                best_rendered_summary_bytes: info.rendered_summary_bytes,
                stagnant_retries: 0,
            }
        }
        Some(prev) => SymbolDedupState {
            version_tag: ver,
            is_full_delivery: false,
            best_rendered_relations: prev.best_rendered_relations,
            best_rendered_summary_bytes: prev.best_rendered_summary_bytes,
            stagnant_retries: prev.stagnant_retries.saturating_add(1),
        },
        None => SymbolDedupState {
            version_tag: ver,
            is_full_delivery: info.is_full_delivery,
            best_rendered_relations: info.rendered_relation_count,
            best_rendered_summary_bytes: info.rendered_summary_bytes,
            stagnant_retries: 0,
        },
    }
}

pub(super) fn estimate_suppressed_symbol_tokens(symbol: &CodeSymbolItem) -> u64 {
    let fitted = cortex_core::xml_safe::fit_escaped_symbol_summary(
        symbol.doc_summary.as_deref(),
        &symbol.outgoing_relations,
        cortex_core::xml_safe::MAX_CODE_SYMBOL_DOC_SUMMARY_BYTES,
    );
    let est = cortex_core::estimate_bpe_tokens(&symbol.display_name)
        .saturating_add(cortex_core::estimate_bpe_tokens(&fitted));
    est as u64
}

pub(super) fn symbol_version_tag(symbol: &CodeSymbolItem) -> u64 {
    let mut hasher = blake3::Hasher::new();
    for part in [
        symbol.file_path.as_bytes(),
        symbol.symbol.as_bytes(),
        symbol.kind.as_bytes(),
        symbol.display_name.as_bytes(),
        symbol.doc_summary.as_deref().unwrap_or("").as_bytes(),
    ] {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    let rels = cortex_core::compact_scip_relation_labels(&symbol.outgoing_relations, 3);
    hasher.update(&(rels.len() as u64).to_le_bytes());
    for rel in &rels {
        let bytes = rel.as_bytes();
        hasher.update(&(bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    }
    let mut le_bytes = [0u8; 8];
    le_bytes.copy_from_slice(&hasher.finalize().as_bytes()[..8]);
    u64::from_le_bytes(le_bytes).max(1)
}

pub(super) fn grant_version_tag(grant: &ActiveGrantItem) -> u64 {
    let subagent_flag = [u8::from(grant.allow_subagents)];
    hash_u64_nonzero(&[
        grant.grant_id.as_bytes(),
        grant.tier.as_bytes(),
        grant.cap.as_bytes(),
        grant.scope.as_bytes(),
        grant.mode.as_bytes(),
        grant.expires_at.as_deref().unwrap_or("").as_bytes(),
        grant.status.as_bytes(),
        &subagent_flag,
    ])
}

pub(super) fn insert_bounded<K: Eq + Hash, V>(map: &mut HashMap<K, V>, key: K, val: V) {
    if !map.contains_key(&key) && map.len() >= MAX_TRACKED_ITEMS_PER_SESSION {
        map.clear();
    }
    map.insert(key, val);
}

/// Build a synthetic [`RenderedEnvelopeReport`] matching all kept items in `filtered`
/// for `SessionDedupCache::filter_and_record_envelope`.
pub(super) fn build_synthetic_rendered_report(
    filtered: &RecallEnvelopeData,
) -> RenderedEnvelopeReport {
    RenderedEnvelopeReport {
        xml: String::new(),
        rendered_active_uids: filtered
            .active_nodes
            .iter()
            .map(|node| node.uid.clone())
            .collect(),
        rendered_revoked_uids: filtered
            .revoked_decisions
            .iter()
            .map(|revoked| revoked.uid.clone())
            .collect(),
        rendered_symbols: filtered
            .code_symbols
            .iter()
            .map(|symbol| (symbol.file_path.clone(), symbol.symbol.clone()))
            .collect(),
        rendered_grant_ids: filtered
            .active_grants
            .iter()
            .map(|grant| grant.grant_id.clone())
            .collect(),
        active_truncated_count: 0,
        active_omitted_clauses_total: filtered
            .active_nodes
            .iter()
            .map(|node| node.omitted_clauses)
            .sum(),
        rendered_partial_active_uids: filtered
            .active_nodes
            .iter()
            .filter(|node| node.omitted_clauses > 0)
            .map(|node| node.uid.clone())
            .collect(),
        rendered_active_nodes: filtered
            .active_nodes
            .iter()
            .map(|node| {
                (
                    node.uid.clone(),
                    RenderedActiveNodeInfo {
                        rendered_body: node.body.clone(),
                        truncated: false,
                        stage2_omitted_clauses: 0,
                        total_omitted_clauses: node.omitted_clauses,
                    },
                )
            })
            .collect(),
        rendered_symbol_states: filtered
            .code_symbols
            .iter()
            .map(|symbol| {
                let (summary, rel_count) =
                    cortex_core::xml_safe::fit_escaped_symbol_summary_with_rel_count(
                        symbol.doc_summary.as_deref(),
                        &symbol.outgoing_relations,
                        cortex_core::xml_safe::MAX_CODE_SYMBOL_DOC_SUMMARY_BYTES,
                    );
                (
                    (symbol.file_path.clone(), symbol.symbol.clone()),
                    RenderedSymbolInfo {
                        rendered_summary_bytes: summary.len(),
                        rendered_relation_count: rel_count,
                        is_full_delivery: true,
                    },
                )
            })
            .collect(),
    }
}
