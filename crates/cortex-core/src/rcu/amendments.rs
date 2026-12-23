//! RCU in-memory storage, `H12`-filtered `amended_by` formatting, bidirectional eviction,
//! and WAL recovery helpers for Schema v6 `adr_amendments` and `adr_epistemic_meta`
//! (`ADR-20261222-BD73E9`, `ADR-20261222-9807F7`).

#![forbid(unsafe_code)]

use crate::db::adr_epistemic_ops::{
    list_active_adr_amendments, list_adr_amendments_since_wal_seq,
    list_adr_epistemic_meta_since_wal_seq, list_live_adr_epistemic_meta_and_max_wal,
};
use crate::rcu::{ActiveSnapshot, CompactionCoordinator, IndexedNode, RcuIndex};
use crate::schema::StageStatus;
use crate::schema_v6::{AdrAmendmentOrigin, AdrAmendmentRecord, AdrEpistemicMetaRecord};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;

/// Maximum number of active amending ADRs surfaced per target node in `amended_by`.
pub const MAX_AMENDED_BY_ITEMS: usize = 3;

/// Maximum UTF-8 byte length of the post-XML-escaped `amended_by` attribute value (`ADR-20261222-BD73E9`).
pub const MAX_AMENDED_BY_ATTR_BYTES: usize = 160;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedAmendment {
    pub namespace: String,
    pub src_uid: String,
    pub dst_uid: String,
    pub origin: AdrAmendmentOrigin,
    pub valid_from: String,
    pub wal_seq: u64,
}

impl IndexedAmendment {
    pub fn from_record(rec: &AdrAmendmentRecord) -> Self {
        Self {
            namespace: rec.namespace.clone(),
            src_uid: rec.src_uid.clone(),
            dst_uid: rec.dst_uid.clone(),
            origin: rec.origin,
            valid_from: rec.valid_from.clone(),
            wal_seq: rec.wal_seq.max(0) as u64,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedEpistemicMeta {
    pub namespace: String,
    pub uid: String,
    pub assumptions: Vec<String>,
    pub revisit_if: Vec<String>,
    pub exclude_path_globs: Vec<String>,
    pub verified_by: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reviewed_at: Option<String>,
    #[serde(default = "default_contest_status_none")]
    pub contest_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contest_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_kind: Option<String>,
    pub wal_seq: u64,
}

fn default_contest_status_none() -> String {
    "none".to_string()
}

/// Snapshot-derived lifecycle summary for a single active recallable node.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeLifecycleView {
    pub review_due: bool,
    pub last_reviewed_at: Option<String>,
    pub contest_status: Option<String>,
}

impl IndexedEpistemicMeta {
    pub fn from_record(rec: &AdrEpistemicMetaRecord) -> Self {
        Self {
            namespace: rec.namespace.clone(),
            uid: rec.uid.clone(),
            assumptions: rec.assumptions.clone(),
            revisit_if: rec.revisit_if.clone(),
            exclude_path_globs: rec.exclude_path_globs.clone(),
            verified_by: rec.verified_by.clone(),
            last_reviewed_at: rec.last_reviewed_at.clone(),
            contest_status: rec.contest_status.clone(),
            contest_reason: rec.contest_reason.clone(),
            revocation_kind: rec.revocation_kind.clone(),
            wal_seq: rec.wal_seq.max(0) as u64,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.assumptions.is_empty()
            && self.revisit_if.is_empty()
            && self.exclude_path_globs.is_empty()
            && self.verified_by.is_empty()
            && self.last_reviewed_at.is_none()
            && (self.contest_status.is_empty() || self.contest_status == "none")
            && self.contest_reason.is_none()
            && self.revocation_kind.is_none()
    }
}

/// Immutable snapshot-coupled state for active `adr_amendments` and `adr_epistemic_meta`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SnapshotEpistemicState {
    pub amendments_by_dst: HashMap<(String, String), Vec<IndexedAmendment>>,
    pub amendments_by_src: HashMap<(String, String), Vec<IndexedAmendment>>,
    pub epistemic_meta: HashMap<(String, String), IndexedEpistemicMeta>,
}

impl SnapshotEpistemicState {
    pub fn insert_amendment(&mut self, am: IndexedAmendment) {
        let dst_key = (am.namespace.clone(), am.dst_uid.clone());
        let src_key = (am.namespace.clone(), am.src_uid.clone());
        let dst_vec = self.amendments_by_dst.entry(dst_key).or_default();
        dst_vec.retain(|e| !(e.src_uid == am.src_uid && e.dst_uid == am.dst_uid));
        dst_vec.push(am.clone());
        let src_vec = self.amendments_by_src.entry(src_key).or_default();
        src_vec.retain(|e| !(e.src_uid == am.src_uid && e.dst_uid == am.dst_uid));
        src_vec.push(am);
    }

    pub fn remove_amendment(&mut self, namespace: &str, src_uid: &str, dst_uid: &str) -> bool {
        let mut removed = false;
        let dst_key = (namespace.to_string(), dst_uid.to_string());
        if let Some(v) = self.amendments_by_dst.get_mut(&dst_key) {
            let before = v.len();
            v.retain(|e| !(e.src_uid == src_uid && e.dst_uid == dst_uid));
            removed |= v.len() != before;
            if v.is_empty() {
                self.amendments_by_dst.remove(&dst_key);
            }
        }
        let src_key = (namespace.to_string(), src_uid.to_string());
        if let Some(v) = self.amendments_by_src.get_mut(&src_key) {
            let before = v.len();
            v.retain(|e| !(e.src_uid == src_uid && e.dst_uid == dst_uid));
            removed |= v.len() != before;
            if v.is_empty() {
                self.amendments_by_src.remove(&src_key);
            }
        }
        removed
    }

    /// Evict every amendment touching `uid` as either `src_uid` OR `dst_uid`
    /// (scoped to `namespace` when `Some`, or across all namespaces when `None`).
    pub fn evict_node_amendments(&mut self, namespace: Option<&str>, uid: &str) -> bool {
        let mut removed = false;
        self.amendments_by_dst.retain(|(ns, dst), list| {
            if namespace.is_some_and(|want| ns != want) {
                return true;
            }
            if dst == uid {
                removed = true;
                return false;
            }
            let before = list.len();
            list.retain(|e| e.src_uid != uid && e.dst_uid != uid);
            if list.len() != before {
                removed = true;
            }
            !list.is_empty()
        });
        self.amendments_by_src.retain(|(ns, src), list| {
            if namespace.is_some_and(|want| ns != want) {
                return true;
            }
            if src == uid {
                removed = true;
                return false;
            }
            let before = list.len();
            list.retain(|e| e.src_uid != uid && e.dst_uid != uid);
            if list.len() != before {
                removed = true;
            }
            !list.is_empty()
        });
        removed
    }

    pub fn upsert_meta(&mut self, meta: IndexedEpistemicMeta) {
        let key = (meta.namespace.clone(), meta.uid.clone());
        if meta.is_empty() {
            self.epistemic_meta.remove(&key);
        } else {
            self.epistemic_meta.insert(key, meta);
        }
    }

    pub fn remove_meta(&mut self, namespace: &str, uid: &str) -> bool {
        self.epistemic_meta
            .remove(&(namespace.to_string(), uid.to_string()))
            .is_some()
    }

    pub fn evict_node_meta(&mut self, namespace: Option<&str>, uid: &str) -> bool {
        let before = self.epistemic_meta.len();
        self.epistemic_meta
            .retain(|(ns, u), _| !(u == uid && namespace.is_none_or(|want| ns == want)));
        self.epistemic_meta.len() != before
    }

    pub fn load_all_from_conn(conn: &Connection) -> rusqlite::Result<(Self, u64)> {
        let mut state = Self::default();
        let mut max_wal = 0u64;
        for rec in list_active_adr_amendments(conn)? {
            max_wal = max_wal.max(rec.wal_seq.max(0) as u64);
            state.insert_amendment(IndexedAmendment::from_record(&rec));
        }
        let (live_metas, meta_max_wal) = list_live_adr_epistemic_meta_and_max_wal(conn)?;
        max_wal = max_wal.max(meta_max_wal);
        for rec in live_metas {
            state.upsert_meta(IndexedEpistemicMeta::from_record(&rec));
        }
        Ok((state, max_wal))
    }
}

/// Canonical single-line formatter for one `amended_by` entry shared across daemon recall
/// and offline `stateless_fallback` (`ADR-20261222-BD73E9` §4.2).
pub fn format_amended_by_entry(uid: &str, title: &str) -> String {
    let clean_uid = uid.trim();
    let clean_title: String = title
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if clean_title.is_empty() {
        clean_uid.to_string()
    } else {
        format!("{clean_uid} ({clean_title})")
    }
}

fn push_xml_escaped_char(out: &mut String, ch: char) {
    match ch {
        '&' => out.push_str("&amp;"),
        '<' => out.push_str("&lt;"),
        '>' => out.push_str("&gt;"),
        '"' => out.push_str("&quot;"),
        '\'' => out.push_str("&apos;"),
        c if c.is_control() => out.push(' '),
        c => out.push(c),
    }
}

fn xml_escaped_char_len(ch: char) -> usize {
    match ch {
        '&' => 5,
        '<' | '>' => 4,
        '"' | '\'' => 6,
        c if c.is_control() => 1,
        c => c.len_utf8(),
    }
}

/// Join up to [`MAX_AMENDED_BY_ITEMS`] entries with `"; "`, XML-escape every character,
/// and bound the final post-escape output strictly to `<= max_bytes` UTF-8 bytes without
/// ever splitting an XML entity (`&quot;`/`&amp;`) or UTF-8 codepoint boundary.
pub fn format_amended_by_attr_xml_escaped(entries: &[String], max_bytes: usize) -> String {
    if entries.is_empty() || max_bytes == 0 {
        return String::new();
    }
    let joined = entries
        .iter()
        .take(MAX_AMENDED_BY_ITEMS)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("; ");
    if joined.is_empty() {
        return String::new();
    }
    let mut full_escaped = String::with_capacity(joined.len().min(max_bytes + 16));
    for ch in joined.chars() {
        push_xml_escaped_char(&mut full_escaped, ch);
    }
    if full_escaped.len() <= max_bytes {
        return full_escaped;
    }
    let ellipsis = "...";
    let budget = max_bytes.saturating_sub(ellipsis.len());
    let mut out = String::with_capacity(max_bytes);
    for ch in joined.chars() {
        let need = xml_escaped_char_len(ch);
        if out.len() + need > budget {
            break;
        }
        push_xml_escaped_char(&mut out, ch);
    }
    if max_bytes >= ellipsis.len() {
        out.push_str(ellipsis);
    }
    out
}

impl ActiveSnapshot {
    /// Fetch the live recallable node `(namespace, uid)` from `delta` or active `base` slot.
    pub fn get_live_node_in_namespace(&self, namespace: &str, uid: &str) -> Option<IndexedNode> {
        let mut latest_delta: Option<IndexedNode> = None;
        for entry in self.delta.iter_active() {
            if entry.node.namespace == namespace && entry.node.uid == uid {
                latest_delta = Some(entry.node.clone());
            }
        }
        if let Some(n) = latest_delta {
            return n.is_live_recallable().then_some(n);
        }
        let &slot = self
            .ns_uid_to_slot
            .get(&(namespace.to_string(), uid.to_string()))?;
        if !self.is_slot_active(slot) {
            return None;
        }
        let node = self.nodes.get(slot)?;
        node.is_live_recallable().then(|| node.clone())
    }

    pub fn epistemic_meta_for(&self, namespace: &str, uid: &str) -> Option<&IndexedEpistemicMeta> {
        self.epistemic
            .epistemic_meta
            .get(&(namespace.to_string(), uid.to_string()))
    }

    pub fn exclude_path_globs_for(&self, namespace: &str, uid: &str) -> &[String] {
        self.epistemic_meta_for(namespace, uid)
            .map(|m| m.exclude_path_globs.as_slice())
            .unwrap_or(&[])
    }

    /// Resolve review-horizon status (`max(valid_from, last_reviewed_at)`), `last_reviewed_at`,
    /// and active `contest_status` (`Some("contested")` only when contested) for a live node.
    pub fn node_lifecycle_for(
        &self,
        namespace: &str,
        uid: &str,
        valid_from: &str,
        horizon_days: i64,
        now_iso_opt: Option<&str>,
    ) -> NodeLifecycleView {
        let meta = self.epistemic_meta_for(namespace, uid);
        let last_reviewed_at = meta.and_then(|m| m.last_reviewed_at.clone());
        let contest_status =
            meta.and_then(|m| (m.contest_status == "contested").then(|| "contested".to_string()));
        let review_due = crate::retrieval::normative_rescue::is_review_horizon_due_with_last_reviewed(
            valid_from,
            last_reviewed_at.as_deref(),
            horizon_days,
            now_iso_opt,
        );
        NodeLifecycleView {
            review_due,
            last_reviewed_at,
            contest_status,
        }
    }

    /// Return active incoming `adr_amendments` for `(namespace, dst_uid)` whose amending source
    /// node is live-recallable and permitted under `effective_egress` (`H12` privacy wall),
    /// ordered deterministically by `(valid_from DESC, wal_seq DESC, src_uid ASC)`.
    pub fn active_amending_sources_for(
        &self,
        namespace: &str,
        dst_uid: &str,
        effective_egress: &str,
    ) -> Vec<(IndexedAmendment, IndexedNode)> {
        let Some(list) = self
            .epistemic
            .amendments_by_dst
            .get(&(namespace.to_string(), dst_uid.to_string()))
        else {
            return Vec::new();
        };
        let mut hits: Vec<(IndexedAmendment, IndexedNode)> = Vec::new();
        for am in list {
            let Some(src) = self.get_live_node_in_namespace(namespace, &am.src_uid) else {
                continue;
            };
            if !src.is_live_recallable() || !src.sensitivity.is_allowed_for_egress(effective_egress)
            {
                continue;
            }
            hits.push((am.clone(), src));
        }
        hits.sort_by(|a, b| {
            b.0.valid_from
                .cmp(&a.0.valid_from)
                .then_with(|| b.0.wal_seq.cmp(&a.0.wal_seq))
                .then_with(|| a.0.src_uid.cmp(&b.0.src_uid))
        });
        hits
    }

    /// Resolve up to [`MAX_AMENDED_BY_ITEMS`] `H12`-filtered `amended_by` display entries for
    /// `(namespace, dst_uid)`.
    pub fn resolve_amended_by_for(
        &self,
        namespace: &str,
        dst_uid: &str,
        effective_egress: &str,
    ) -> Vec<String> {
        self.active_amending_sources_for(namespace, dst_uid, effective_egress)
            .into_iter()
            .take(MAX_AMENDED_BY_ITEMS)
            .map(|(_, src)| format_amended_by_entry(&src.uid, &src.title))
            .collect()
    }
}

impl RcuIndex {
    /// Apply an `adr_amendments` row mutation to the live `ActiveSnapshot` and advance `wal_seq`.
    pub fn apply_amendment_mutation(&self, rec: &AdrAmendmentRecord) {
        let mut coord = self.coord.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.snapshot.load_full();
        let mut next_ep = (*snap.epistemic).clone();
        if rec.stage_status == StageStatus::Active {
            next_ep.insert_amendment(IndexedAmendment::from_record(rec));
        } else {
            let _ = next_ep.remove_amendment(&rec.namespace, &rec.src_uid, &rec.dst_uid);
        }
        let target_wal = coord
            .record_visible_wal(rec.wal_seq.max(0) as u64)
            .unwrap_or(snap.last_wal_seq);
        let mut updated = Self::shallow_clone_snapshot(
            &snap,
            snap.snapshot_epoch,
            target_wal,
            snap.edges_by_id.clone(),
            snap.adj_out.clone(),
            snap.adj_in.clone(),
            Arc::clone(&snap.delta),
        );
        updated.epistemic = Arc::new(next_ep);
        self.snapshot.store(Arc::new(updated));
    }

    /// Apply an `adr_epistemic_meta` row mutation to the live `ActiveSnapshot` and advance `wal_seq`.
    /// Caches metadata strictly for live recallable nodes while unconditionally advancing `last_wal_seq`
    /// so `QueryLruCache` invalidates even for deprecated nodes (`ADR-20261222-9807F7` §3.1).
    pub fn apply_epistemic_meta_mutation(&self, rec: &AdrEpistemicMetaRecord) {
        let mut coord = self.coord.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.snapshot.load_full();
        let mut next_ep = (*snap.epistemic).clone();
        if snap.get_live_node_in_namespace(&rec.namespace, &rec.uid).is_some() {
            next_ep.upsert_meta(IndexedEpistemicMeta::from_record(rec));
        } else {
            let _ = next_ep.remove_meta(&rec.namespace, &rec.uid);
        }
        let target_wal = coord
            .record_visible_wal(rec.wal_seq.max(0) as u64)
            .unwrap_or(snap.last_wal_seq);
        let mut updated = Self::shallow_clone_snapshot(
            &snap,
            snap.snapshot_epoch,
            target_wal,
            snap.edges_by_id.clone(),
            snap.adj_out.clone(),
            snap.adj_in.clone(),
            Arc::clone(&snap.delta),
        );
        updated.epistemic = Arc::new(next_ep);
        self.snapshot.store(Arc::new(updated));
    }

    /// Evict both outgoing/incoming amendments AND cached `epistemic_meta` touching `uid` from
    /// `self.snapshot` under `coord` lock, publishing a shallow clone whenever any epistemic entry
    /// was removed (and advancing `last_wal_seq` whenever `record_visible_wal` permits).
    pub(super) fn evict_amendments_for_node_locked(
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
        if removed_am || removed_meta {
            let target_wal = pub_wal.unwrap_or(snap.last_wal_seq);
            let mut updated = Self::shallow_clone_snapshot(
                &snap,
                snap.snapshot_epoch,
                target_wal,
                snap.edges_by_id.clone(),
                snap.adj_out.clone(),
                snap.adj_in.clone(),
                Arc::clone(&snap.delta),
            );
            updated.epistemic = Arc::new(next_ep);
            self.snapshot.store(Arc::new(updated));
        } else if let Some(target_wal) = pub_wal {
            self.publish_wal_seq_locked(target_wal);
        }
    }

    pub(crate) fn replay_epistemic_wal_since(
        &self,
        conn: &Connection,
        since_wal_seq: u64,
    ) -> rusqlite::Result<()> {
        let since_i64 = i64::try_from(since_wal_seq).unwrap_or(i64::MAX);
        for am in list_adr_amendments_since_wal_seq(conn, since_i64)? {
            self.apply_amendment_mutation(&am);
        }
        for meta in list_adr_epistemic_meta_since_wal_seq(conn, since_i64)? {
            self.apply_epistemic_meta_mutation(&meta);
        }
        Ok(())
    }
}
