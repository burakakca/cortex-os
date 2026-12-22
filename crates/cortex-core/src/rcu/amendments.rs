//! RCU in-memory storage, `H12`-filtered `amended_by` formatting, bidirectional eviction,
//! `CXSNAP36` binary sub-codec, and WAL recovery helpers for Schema v6 `adr_amendments`
//! and `adr_epistemic_meta` (`ADR-20261222-BD73E9`).

#![forbid(unsafe_code)]

use crate::db::adr_epistemic_ops::{
    list_active_adr_amendments, list_adr_amendments_since_wal_seq,
    list_adr_epistemic_meta_since_wal_seq, list_all_adr_epistemic_meta,
};
use crate::rcu::{ActiveSnapshot, CompactionCoordinator, IndexedNode, RcuIndex};
use crate::schema::StageStatus;
use crate::schema_v6::{AdrAmendmentOrigin, AdrAmendmentRecord, AdrEpistemicMetaRecord};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io;
use std::sync::Arc;

/// Maximum number of active amending ADRs surfaced per target node in `amended_by`.
pub const MAX_AMENDED_BY_ITEMS: usize = 3;

/// Maximum UTF-8 byte length of the post-XML-escaped `amended_by` attribute value (`ADR-20261222-BD73E9`).
pub const MAX_AMENDED_BY_ATTR_BYTES: usize = 160;

const MAX_SNAPSHOT_STR_BYTES: usize = 4 * 1024 * 1024;
const MAX_SNAPSHOT_LIST_ITEMS: usize = 1024;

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
    pub wal_seq: u64,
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
            wal_seq: rec.wal_seq.max(0) as u64,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.assumptions.is_empty()
            && self.revisit_if.is_empty()
            && self.exclude_path_globs.is_empty()
            && self.verified_by.is_empty()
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

    pub fn load_all_from_conn(conn: &Connection) -> rusqlite::Result<(Self, u64)> {
        let mut state = Self::default();
        let mut max_wal = 0u64;
        for rec in list_active_adr_amendments(conn)? {
            max_wal = max_wal.max(rec.wal_seq.max(0) as u64);
            state.insert_amendment(IndexedAmendment::from_record(&rec));
        }
        for rec in list_all_adr_epistemic_meta(conn)? {
            max_wal = max_wal.max(rec.wal_seq.max(0) as u64);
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
    pub fn apply_epistemic_meta_mutation(&self, rec: &AdrEpistemicMetaRecord) {
        let mut coord = self.coord.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.snapshot.load_full();
        let mut next_ep = (*snap.epistemic).clone();
        next_ep.upsert_meta(IndexedEpistemicMeta::from_record(rec));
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

    /// Evict both outgoing and incoming amendments touching `uid` from `self.snapshot` under
    /// `coord` lock, publishing a shallow clone unconditionally whenever any amendment entry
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
        let removed = next_ep.evict_node_amendments(namespace, uid);
        if removed {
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

fn put_str_v36(buf: &mut Vec<u8>, s: &str) -> io::Result<()> {
    let len = u32::try_from(s.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "snapshot string > u32::MAX"))?;
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
    Ok(())
}

fn put_str_vec_v36(buf: &mut Vec<u8>, items: &[String]) -> io::Result<()> {
    let count = u32::try_from(items.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "snapshot list > u32::MAX"))?;
    buf.extend_from_slice(&count.to_le_bytes());
    for item in items {
        put_str_v36(buf, item)?;
    }
    Ok(())
}

fn read_bytes_v36<'a>(buf: &'a [u8], cursor: &mut usize, n: usize) -> io::Result<&'a [u8]> {
    let end = cursor
        .checked_add(n)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "snapshot cursor overflow"))?;
    if end > buf.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin truncated epistemic payload",
        ));
    }
    let slice = &buf[*cursor..end];
    *cursor = end;
    Ok(slice)
}

fn read_u8_v36(buf: &[u8], cursor: &mut usize) -> io::Result<u8> {
    Ok(read_bytes_v36(buf, cursor, 1)?[0])
}

fn read_u32_v36(buf: &[u8], cursor: &mut usize) -> io::Result<u32> {
    let b = read_bytes_v36(buf, cursor, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64_v36(buf: &[u8], cursor: &mut usize) -> io::Result<u64> {
    let b = read_bytes_v36(buf, cursor, 8)?;
    Ok(u64::from_le_bytes(b.try_into().unwrap()))
}

fn read_str_v36(buf: &[u8], cursor: &mut usize) -> io::Result<String> {
    let len = read_u32_v36(buf, cursor)? as usize;
    if len > MAX_SNAPSHOT_STR_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin string exceeds safety cap",
        ));
    }
    let raw = read_bytes_v36(buf, cursor, len)?;
    std::str::from_utf8(raw)
        .map(ToOwned::to_owned)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn read_str_vec_v36(buf: &[u8], cursor: &mut usize) -> io::Result<Vec<String>> {
    let count = read_u32_v36(buf, cursor)? as usize;
    if count > MAX_SNAPSHOT_LIST_ITEMS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin epistemic list count exceeds cap",
        ));
    }
    let remaining = buf.len().saturating_sub(*cursor);
    if count.saturating_mul(4) > remaining {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin declared epistemic list count exceeds payload length",
        ));
    }
    let mut out = Vec::with_capacity(count.min(256));
    for _ in 0..count {
        out.push(read_str_v36(buf, cursor)?);
    }
    Ok(out)
}

/// Deterministic `CXSNAP36` binary sub-encoder for active `adr_amendments` and `adr_epistemic_meta`.
pub(crate) fn encode_epistemic_state_v36(
    buf: &mut Vec<u8>,
    state: &SnapshotEpistemicState,
) -> io::Result<()> {
    let mut amendments: Vec<&IndexedAmendment> = state
        .amendments_by_src
        .values()
        .flat_map(|v| v.iter())
        .collect();
    amendments.sort_by(|a, b| {
        a.namespace
            .cmp(&b.namespace)
            .then_with(|| a.src_uid.cmp(&b.src_uid))
            .then_with(|| a.dst_uid.cmp(&b.dst_uid))
    });
    let am_count = u32::try_from(amendments.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "amendment count > u32::MAX"))?;
    buf.extend_from_slice(&am_count.to_le_bytes());
    for am in amendments {
        put_str_v36(buf, &am.namespace)?;
        put_str_v36(buf, &am.src_uid)?;
        put_str_v36(buf, &am.dst_uid)?;
        buf.push(match am.origin {
            AdrAmendmentOrigin::Frontmatter => 0,
            AdrAmendmentOrigin::CliDb => 1,
        });
        put_str_v36(buf, &am.valid_from)?;
        buf.extend_from_slice(&am.wal_seq.to_le_bytes());
    }

    let mut metas: Vec<&IndexedEpistemicMeta> = state.epistemic_meta.values().collect();
    metas.sort_by(|a, b| a.namespace.cmp(&b.namespace).then_with(|| a.uid.cmp(&b.uid)));
    let meta_count = u32::try_from(metas.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "epistemic count > u32::MAX"))?;
    buf.extend_from_slice(&meta_count.to_le_bytes());
    for m in metas {
        put_str_v36(buf, &m.namespace)?;
        put_str_v36(buf, &m.uid)?;
        put_str_vec_v36(buf, &m.assumptions)?;
        put_str_vec_v36(buf, &m.revisit_if)?;
        put_str_vec_v36(buf, &m.exclude_path_globs)?;
        put_str_vec_v36(buf, &m.verified_by)?;
        buf.extend_from_slice(&m.wal_seq.to_le_bytes());
    }
    Ok(())
}

/// Bounded `CXSNAP36` binary sub-decoder for active `adr_amendments` and `adr_epistemic_meta`.
pub(crate) fn decode_epistemic_state_v36(
    body: &[u8],
    cursor: &mut usize,
) -> io::Result<SnapshotEpistemicState> {
    let mut state = SnapshotEpistemicState::default();
    let am_count = read_u32_v36(body, cursor)? as usize;
    let remaining = body.len().saturating_sub(*cursor);
    let min_am_bytes = am_count
        .checked_mul(25)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "amendment count overflow"))?;
    if min_am_bytes > remaining {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin declared amendment count exceeds payload length",
        ));
    }
    for _ in 0..am_count {
        let namespace = read_str_v36(body, cursor)?;
        let src_uid = read_str_v36(body, cursor)?;
        let dst_uid = read_str_v36(body, cursor)?;
        let origin = match read_u8_v36(body, cursor)? {
            0 => AdrAmendmentOrigin::Frontmatter,
            1 => AdrAmendmentOrigin::CliDb,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid amendment origin tag in CXSNAP36",
                ));
            }
        };
        let valid_from = read_str_v36(body, cursor)?;
        let wal_seq = read_u64_v36(body, cursor)?;
        state.insert_amendment(IndexedAmendment {
            namespace,
            src_uid,
            dst_uid,
            origin,
            valid_from,
            wal_seq,
        });
    }

    let meta_count = read_u32_v36(body, cursor)? as usize;
    let remaining_after_am = body.len().saturating_sub(*cursor);
    let min_meta_bytes = meta_count
        .checked_mul(32)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "epistemic meta count overflow"))?;
    if min_meta_bytes > remaining_after_am {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin declared epistemic_meta count exceeds payload length",
        ));
    }
    for _ in 0..meta_count {
        let namespace = read_str_v36(body, cursor)?;
        let uid = read_str_v36(body, cursor)?;
        let assumptions = read_str_vec_v36(body, cursor)?;
        let revisit_if = read_str_vec_v36(body, cursor)?;
        let exclude_path_globs = read_str_vec_v36(body, cursor)?;
        let verified_by = read_str_vec_v36(body, cursor)?;
        let wal_seq = read_u64_v36(body, cursor)?;
        state.upsert_meta(IndexedEpistemicMeta {
            namespace,
            uid,
            assumptions,
            revisit_if,
            exclude_path_globs,
            verified_by,
            wal_seq,
        });
    }
    Ok(state)
}
