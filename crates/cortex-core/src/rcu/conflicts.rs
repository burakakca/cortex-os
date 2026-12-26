//! Live RCU `EdgeRelation::ConflictsWith` lookup, compact UID-only XML-safe formatting,
//! single-publish atomic retirement eviction, and `O(E)` batch edge WAL replay (`ADR-20261223-63CB25`).

#![forbid(unsafe_code)]

use crate::rcu::{ActiveSnapshot, CompactionCoordinator, IndexedEdge, IndexedNode, RcuIndex};
use crate::schema::{EdgeRecord, EdgeRelation, StageStatus};
use crate::util::parse_canonical_utc_sort_key;
use std::collections::HashMap;
use std::sync::Arc;

/// Maximum peer UIDs rendered inline inside a `conflicts_with="..."` attribute before appending `(+N)`.
pub const MAX_CONFLICTS_WITH_ITEMS: usize = 3;
/// Maximum sorted `H12`-filtered conflicting peer UIDs retained on recall/dedup items so 4th+
/// conflict additions/resolutions remain visible to `SessionDedupCache` and `(+N)` counts.
pub const MAX_CONFLICTS_WITH_RESOLVED: usize = 32;
/// Hard post-XML-escape UTF-8 byte cap for the `conflicts_with="..."` attribute value.
pub const MAX_CONFLICTS_WITH_ATTR_BYTES: usize = 96;

fn escape_xml_char(ch: char) -> Option<&'static str> {
    match ch {
        '&' => Some("&amp;"),
        '<' => Some("&lt;"),
        '>' => Some("&gt;"),
        '"' => Some("&quot;"),
        '\'' => Some("&apos;"),
        _ => None,
    }
}

fn escape_uid_for_xml(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_space = true;
    for ch in raw.chars() {
        let mapped = if ch.is_control() || ch.is_whitespace() {
            ' '
        } else {
            ch
        };
        if mapped == ' ' {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
            continue;
        }
        prev_space = false;
        if let Some(ent) = escape_xml_char(mapped) {
            out.push_str(ent);
        } else {
            out.push(mapped);
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn truncate_escaped_xml_with_ellipsis(raw: &str, max_bytes: usize) -> String {
    const ELLIPSIS: &str = "...";
    if max_bytes == 0 {
        return String::new();
    }
    if max_bytes <= ELLIPSIS.len() {
        return ELLIPSIS[..max_bytes].to_string();
    }
    let budget = max_bytes - ELLIPSIS.len();
    let mut out = String::with_capacity(max_bytes);
    let mut prev_space = true;
    for ch in raw.chars() {
        let mapped = if ch.is_control() || ch.is_whitespace() {
            ' '
        } else {
            ch
        };
        if mapped == ' ' {
            if prev_space {
                continue;
            }
            if out.len() + 1 > budget {
                break;
            }
            out.push(' ');
            prev_space = true;
            continue;
        }
        prev_space = false;
        if let Some(ent) = escape_xml_char(mapped) {
            if out.len() + ent.len() > budget {
                break;
            }
            out.push_str(ent);
        } else {
            let need = mapped.len_utf8();
            if out.len() + need > budget {
                break;
            }
            out.push(mapped);
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out.push_str(ELLIPSIS);
    out
}

/// Format UID-only `conflicts_with` attribute value (`"ADR-0012, ADR-0019"` or
/// `"ADR-0012, ADR-0019 (+2)"`) capped at [`MAX_CONFLICTS_WITH_ITEMS`] visible UIDs and
/// strictly `<= max_bytes` post-XML-escape UTF-8 bytes without splitting XML entities or
/// multi-byte UTF-8 characters.
pub fn format_conflicts_with_attr_xml_escaped(peer_uids: &[String], max_bytes: usize) -> String {
    if max_bytes == 0 {
        return String::new();
    }
    let mut cleaned: Vec<String> = Vec::with_capacity(peer_uids.len());
    let mut first_raw: Option<&str> = None;
    for raw in peer_uids {
        let esc = escape_uid_for_xml(raw);
        if !esc.is_empty() {
            if first_raw.is_none() {
                first_raw = Some(raw.as_str());
            }
            cleaned.push(esc);
        }
    }
    let Some(first_raw) = first_raw else {
        return String::new();
    };
    let total = cleaned.len();
    let max_shown = total.min(MAX_CONFLICTS_WITH_ITEMS);
    for shown in (1..=max_shown).rev() {
        let joined = cleaned[..shown].join(", ");
        let rem = total.saturating_sub(shown);
        let candidate = if rem > 0 {
            format!("{joined} (+{rem})")
        } else {
            joined
        };
        if candidate.len() <= max_bytes {
            return candidate;
        }
    }
    let rem = total.saturating_sub(1);
    if rem > 0 {
        let suffix = format!(" (+{rem})");
        if suffix.len() + 4 <= max_bytes {
            let prefix = truncate_escaped_xml_with_ellipsis(
                first_raw,
                max_bytes.saturating_sub(suffix.len()),
            );
            return format!("{prefix}{suffix}");
        }
    }
    truncate_escaped_xml_with_ellipsis(first_raw, max_bytes)
}

impl ActiveSnapshot {
    /// Return all live, recallable, `H12`-egress-allowed conflicting peer ADRs for
    /// `(namespace, uid)` by scanning BOTH `adj_out` and `adj_in`, deduplicated by peer UID and
    /// sorted deterministically by `(peer_canonical_valid_from DESC, edge.wal_seq DESC, peer_uid ASC)`.
    pub fn active_conflicting_peers_for(
        &self,
        namespace: &str,
        uid: &str,
        effective_egress: &str,
    ) -> Vec<(IndexedEdge, IndexedNode)> {
        let mut best_by_peer: HashMap<String, (IndexedEdge, IndexedNode)> = HashMap::new();
        let mut consider = |edge: &IndexedEdge, peer_uid: &str| {
            if edge.namespace != namespace || edge.relation != EdgeRelation::ConflictsWith {
                return;
            }
            if peer_uid.eq_ignore_ascii_case(uid) {
                return;
            }
            let Some(peer) = self.get_live_node_in_namespace(namespace, peer_uid) else {
                return;
            };
            if !peer.is_live_recallable()
                || !peer.sensitivity.is_allowed_for_egress(effective_egress)
                || peer.uid.eq_ignore_ascii_case(uid)
            {
                return;
            }
            let key = peer.uid.clone();
            match best_by_peer.get(&key) {
                Some((prev, _)) if prev.wal_seq >= edge.wal_seq => {}
                _ => {
                    best_by_peer.insert(key, (edge.clone(), peer));
                }
            }
        };

        if let Some(out_edges) = self.adj_out.get(uid) {
            for e in out_edges {
                consider(e, &e.dst_uid);
            }
        }
        if let Some(in_edges) = self.adj_in.get(uid) {
            for e in in_edges {
                consider(e, &e.src_uid);
            }
        }

        let mut hits: Vec<(IndexedEdge, IndexedNode)> = best_by_peer.into_values().collect();
        hits.sort_by(|a, b| {
            let ka = parse_canonical_utc_sort_key(&a.1.valid_from);
            let kb = parse_canonical_utc_sort_key(&b.1.valid_from);
            kb.cmp(&ka)
                .then_with(|| b.0.wal_seq.cmp(&a.0.wal_seq))
                .then_with(|| a.1.uid.cmp(&b.1.uid))
        });
        hits
    }

    /// Resolve up to [`MAX_CONFLICTS_WITH_RESOLVED`] sorted `H12`-filtered conflicting peer UIDs
    /// for `(namespace, uid)`.
    pub fn resolve_conflicts_with_for(
        &self,
        namespace: &str,
        uid: &str,
        effective_egress: &str,
    ) -> Vec<String> {
        self.active_conflicting_peers_for(namespace, uid, effective_egress)
            .into_iter()
            .take(MAX_CONFLICTS_WITH_RESOLVED)
            .map(|(_, peer)| peer.uid)
            .collect()
    }
}

fn rebuild_edge_adjacency(
    edges_map: &HashMap<String, IndexedEdge>,
) -> (HashMap<String, Vec<IndexedEdge>>, HashMap<String, Vec<IndexedEdge>>) {
    let mut adj_out: HashMap<String, Vec<IndexedEdge>> = HashMap::new();
    let mut adj_in: HashMap<String, Vec<IndexedEdge>> = HashMap::new();
    for e in edges_map.values() {
        adj_out.entry(e.src_uid.clone()).or_default().push(e.clone());
        adj_in.entry(e.dst_uid.clone()).or_default().push(e.clone());
    }
    (adj_out, adj_in)
}

impl RcuIndex {
    /// Apply a batch of edge mutations in a single `coord` lock acquisition and single `O(E)`
    /// adjacency rebuild, returning `true` iff `unpublished_wal_barrier` clamped `last_wal_seq`
    /// (signaling callers to invalidate `QueryLruCache`).
    pub fn apply_edge_mutations(&self, edges: &[EdgeRecord]) -> bool {
        if edges.is_empty() {
            return false;
        }
        let mut coord = self.coord.lock().unwrap_or_else(|e| e.into_inner());
        let mut max_wal = 0u64;
        for edge in edges {
            max_wal = max_wal.max(edge.wal_seq.max(0) as u64);
        }
        let _ = coord.record_visible_wal(max_wal);
        let barrier_clamped = coord.unpublished_wal_barrier.is_some();
        let snap = self.snapshot.load_full();

        let mut edges_map = snap.edges_by_id.clone();
        for edge in edges {
            if edge.stage_status == StageStatus::Active {
                edges_map.insert(edge.edge_id.clone(), IndexedEdge::from_record(edge));
            } else {
                edges_map.remove(&edge.edge_id);
            }
        }
        let (adj_out, adj_in) = rebuild_edge_adjacency(&edges_map);
        let updated = Self::shallow_clone_snapshot(
            &snap,
            snap.snapshot_epoch,
            coord.published_wal_seq.max(snap.last_wal_seq),
            edges_map,
            adj_out,
            adj_in,
            Arc::clone(&snap.delta),
        );
        self.snapshot.store(Arc::new(updated));
        barrier_clamped
    }

    /// Advance tracked `last_wal_seq` while returning `true` iff `unpublished_wal_barrier`
    /// prevented `published_wal_seq` from reaching `wal_seq`.
    pub fn advance_wal_seq_checked(&self, wal_seq: u64) -> bool {
        let mut coord = self.coord.lock().unwrap_or_else(|e| e.into_inner());
        let pub_wal = coord.record_visible_wal(wal_seq);
        let barrier_clamped = coord.unpublished_wal_barrier.is_some();
        if let Some(target_wal) = pub_wal {
            self.publish_wal_seq_locked(target_wal);
        }
        barrier_clamped
    }

    /// Atomically evict amendments, cached `epistemic_meta`, AND incident `CONFLICTS_WITH` /
    /// `DEPENDS_ON` edges touching `uid` in a single `self.snapshot.store(...)` publish under
    /// `coord` lock.
    pub(super) fn evict_epistemic_and_conflicts_for_node_locked(
        &self,
        coord: &mut CompactionCoordinator,
        namespace: Option<&str>,
        uid: &str,
        wal_seq: u64,
    ) {
        let snap = self.snapshot.load_full();
        let pub_wal = coord.record_visible_wal(wal_seq);
        let mut next_ep = (*snap.epistemic).clone();
        let removed_am = next_ep.evict_node_amendments(namespace, uid);
        let removed_meta = next_ep.evict_node_meta(namespace, uid);

        let has_incident_edge = snap.edges_by_id.values().any(|e| {
            matches!(e.relation, EdgeRelation::ConflictsWith | EdgeRelation::DependsOn)
                && namespace.is_none_or(|ns| e.namespace == ns)
                && (e.src_uid.eq_ignore_ascii_case(uid) || e.dst_uid.eq_ignore_ascii_case(uid))
        });

        if removed_am || removed_meta || has_incident_edge {
            let target_wal = pub_wal.unwrap_or(snap.last_wal_seq);
            let (edges_map, adj_out, adj_in) = if has_incident_edge {
                let mut filtered = snap.edges_by_id.clone();
                filtered.retain(|_, e| {
                    !(matches!(e.relation, EdgeRelation::ConflictsWith | EdgeRelation::DependsOn)
                        && namespace.is_none_or(|ns| e.namespace == ns)
                        && (e.src_uid.eq_ignore_ascii_case(uid)
                            || e.dst_uid.eq_ignore_ascii_case(uid)))
                });
                let (o, i) = rebuild_edge_adjacency(&filtered);
                (filtered, o, i)
            } else {
                (
                    snap.edges_by_id.clone(),
                    snap.adj_out.clone(),
                    snap.adj_in.clone(),
                )
            };
            let mut updated = Self::shallow_clone_snapshot(
                &snap,
                snap.snapshot_epoch,
                target_wal,
                edges_map,
                adj_out,
                adj_in,
                Arc::clone(&snap.delta),
            );
            if removed_am || removed_meta {
                updated.epistemic = Arc::new(next_ep);
            }
            self.snapshot.store(Arc::new(updated));
        } else if let Some(target_wal) = pub_wal {
            self.publish_wal_seq_locked(target_wal);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_conflicts_with_attr_skips_leading_empty_uid_in_truncation_fallback() {
        let peers = vec![
            "   ".to_string(),
            "ADR-VERY-LONG-CONFLICT-IDENTIFIER-0123456789".to_string(),
            "ADR-SECOND".to_string(),
        ];
        let attr = format_conflicts_with_attr_xml_escaped(&peers, 24);
        assert!(attr.len() <= 24, "exceeded max_bytes: {attr}");
        assert!(
            attr.starts_with("ADR-VERY"),
            "fallback must truncate first non-empty UID, got `{attr}`"
        );
        assert!(attr.ends_with(" (+1)"), "expected (+1) suffix, got `{attr}`");
    }
}
