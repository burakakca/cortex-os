//! Bounded `BLAKE3` dedup key/hash helpers for offline `stateless_fallback` active nodes,
//! revoked decisions, and grants (`ADR-20261222-9807F7`).

#![forbid(unsafe_code)]

use crate::xml_envelope::{ActiveGrantItem, RecallNodeItem, RevokedDecisionItem};
use std::path::Path;

pub(super) fn compute_uid_key_and_hash(canonical_ws: &Path, item: &RecallNodeItem) -> (String, String) {
    let uid_key = blake3::hash(item.uid.as_bytes()).to_hex().as_str()[..24].to_string();
    let ws = canonical_ws.to_string_lossy();
    let mut h = blake3::Hasher::new();
    let review_flag = [u8::from(item.review_due)];
    for f in [
        ws.as_bytes(),
        item.uid.as_bytes(),
        item.node_type.as_bytes(),
        item.title.as_bytes(),
        item.body.as_bytes(),
        item.epistemic_status.as_bytes(),
        item.reversibility.as_bytes(),
        item.sensitivity.as_bytes(),
        item.valid_from.as_deref().unwrap_or("").as_bytes(),
        &review_flag,
        item.last_reviewed_at.as_deref().unwrap_or("").as_bytes(),
        item.contest_status.as_deref().unwrap_or("").as_bytes(),
    ] {
        h.update(f);
        h.update(b"\0");
    }
    for ab in &item.amended_by {
        h.update(ab.as_bytes());
        h.update(b"\x1f");
    }
    if !item.conflicts_with.is_empty() {
        h.update(b"cortex-dedup-conflicts-with-v1\0");
        for cw in &item.conflicts_with {
            h.update(cw.as_bytes());
            h.update(b"\x1e");
        }
    }
    (uid_key, h.finalize().to_hex().as_str()[..32].to_string())
}

pub(super) fn compute_revoked_key_and_hash(
    canonical_ws: &Path,
    item: &RevokedDecisionItem,
) -> (String, String) {
    let uid_hex = blake3::hash(item.uid.as_bytes()).to_hex();
    let key = format!("rev:{}", &uid_hex.as_str()[..24]);
    let ws = canonical_ws.to_string_lossy();
    let mut h = blake3::Hasher::new();
    for f in [
        ws.as_bytes(),
        item.uid.as_bytes(),
        item.title.as_bytes(),
        item.body.as_bytes(),
        item.sensitivity.as_bytes(),
        item.superseded_by.as_deref().unwrap_or("").as_bytes(),
        item.revocation_kind.as_deref().unwrap_or("").as_bytes(),
    ] {
        h.update(f);
        h.update(b"\0");
    }
    (key, h.finalize().to_hex().as_str()[..32].to_string())
}

pub(super) fn compute_grant_state_hash(canonical_ws: &Path, item: &ActiveGrantItem) -> String {
    let ws = canonical_ws.to_string_lossy();
    let subagent_flag = [u8::from(item.allow_subagents)];
    let mut h = blake3::Hasher::new();
    for f in [
        ws.as_bytes(),
        item.grant_id.as_bytes(),
        item.tier.as_bytes(),
        item.cap.as_bytes(),
        item.scope.as_bytes(),
        item.mode.as_bytes(),
        item.expires_at.as_deref().unwrap_or("").as_bytes(),
        item.status.as_bytes(),
        &subagent_flag,
    ] {
        h.update(f);
        h.update(b"\0");
    }
    h.finalize().to_hex().as_str()[..32].to_string()
}
