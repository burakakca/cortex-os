//! Session-scoped cryptographic nonce derivation, collision-free BLAKE3 scope keys
//! across `(session_id, namespace, egress_mode, origin_trace_id, compaction_epoch)`,
//! non-zero BLAKE3 version tags, and bounded map insertion helpers (`D4`, `DF-317-05`).

#![forbid(unsafe_code)]

use super::MAX_TRACKED_ITEMS_PER_SESSION;
use crate::xml_envelope::{
    ActiveGrantItem, CodeSymbolItem, RecallEnvelopeData, RenderedActiveNodeInfo,
    RenderedEnvelopeReport, RevokedDecisionItem,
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
/// optional compaction epoch.
pub fn compute_scoped_session_key_with_epoch(
    session_id: &str,
    bound_namespace: &str,
    effective_egress_mode: &str,
    origin_trace_id: Option<&str>,
    compaction_epoch: Option<&str>,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(session_id.trim().as_bytes());
    hasher.update(b"\0");
    hasher.update(bound_namespace.trim().as_bytes());
    hasher.update(b"\0");
    hasher.update(effective_egress_mode.trim().as_bytes());
    hasher.update(b"\0");
    hasher.update(origin_trace_id.map(str::trim).unwrap_or("").as_bytes());
    if let Some(epoch) = compaction_epoch
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        hasher.update(b"\0");
        hasher.update(epoch.as_bytes());
    }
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
    ])
}

pub(super) fn symbol_version_tag(symbol: &CodeSymbolItem) -> u64 {
    hash_u64_nonzero(&[
        symbol.file_path.as_bytes(),
        symbol.symbol.as_bytes(),
        symbol.doc_summary.as_deref().unwrap_or("").as_bytes(),
    ])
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
    }
}
