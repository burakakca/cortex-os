//! Authenticated RCU snapshot persistence (`CXSNAP35` compact binary + backward-compatible
//! `CXSNAP33` JSON reader) protected by a `0600` 256-bit BLAKE3 MAC key (`D3`).

#![deny(unsafe_op_in_unsafe_fn)]

use crate::ipc_auth::{constant_time_eq, fill_os_csprng_bytes};
use crate::rcu::amendments::{decode_epistemic_state_v36, encode_epistemic_state_v36};
use crate::rcu::{ActiveSnapshot, DeltaOverlay, IndexedEdge, IndexedNode};
use crate::schema::{
    CORTEX_SCHEMA_VERSION, EdgeRelation, EpistemicStatus, NodeType, Reversibility, Sensitivity,
    StageStatus,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Arc;

/// Legacy `v3.3` JSON-bodied snapshot magic (`read_verified_snapshot` retains full read support).
pub const SNAPSHOT_MAGIC_V33: &[u8; 8] = b"CXSNAP33";

/// Legacy `v3.4`–`v3.10.0` binary snapshot magic (edges omitted `namespace`; cleanly rejected on
/// read so startup performs a one-time deterministic rebuild from SQLite).
pub const SNAPSHOT_MAGIC_V34: &[u8; 8] = b"CXSNAP34";

/// Legacy Schema v5 binary snapshot magic (omitted `adr_amendments` and `adr_epistemic_meta`;
/// cleanly rejected on read so startup performs a one-time deterministic rebuild from SQLite).
pub const SNAPSHOT_MAGIC_V35: &[u8; 8] = b"CXSNAP35";

/// Compact Schema v6 little-endian binary snapshot magic (encodes `IndexedEdge.namespace`,
/// active `adr_amendments`, and `adr_epistemic_meta`) written by `write_verified_snapshot`.
pub const SNAPSHOT_MAGIC_V36: &[u8; 8] = b"CXSNAP36";

/// Hard upper bound (`256 MiB`) on `snapshot.bin` reads (`#14`).
pub const MAX_SNAPSHOT_BYTES: usize = 256 * 1024 * 1024;
const SNAPSHOT_HEADER_BYTES: usize = 48;
const MAX_SNAPSHOT_STR_BYTES: usize = 4 * 1024 * 1024;
const MAX_SNAPSHOT_DIM: usize = 4096;

#[derive(Serialize, Deserialize)]
struct LegacySnapshotPayloadV33 {
    schema_version: String,
    model_id: String,
    snapshot_epoch: u64,
    last_wal_seq: u64,
    dim: usize,
    entries: Vec<(IndexedNode, Vec<f32>)>,
    edges: Vec<IndexedEdge>,
}

/// Load or generate a `0600` 256-bit (`32`-byte) BLAKE3 MAC key for `snapshot.bin`.
pub fn load_or_create_snapshot_key(key_path: &Path) -> io::Result<[u8; 32]> {
    let euid = cortex_sys::uid::current_euid();
    if key_path.exists() {
        let mut opts = OpenOptions::new();
        opts.read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let mut f = opts.open(key_path)?;
        let meta = f.metadata()?;
        if !meta.file_type().is_file() || meta.uid() != euid || (meta.mode() & 0o077) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "snapshot.key must be a 0600 regular file owned by current UID",
            ));
        }
        let mut key = [0u8; 32];
        f.read_exact(&mut key)?;
        return Ok(key);
    }

    if let Some(parent) = key_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut key = [0u8; 32];
    fill_os_csprng_bytes(&mut key)?;

    let tmp_path = key_path.with_extension(format!("key.tmp.{}", std::process::id()));
    {
        let mut opts = OpenOptions::new();
        opts.write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        let mut f = opts.open(&tmp_path)?;
        f.write_all(&key)?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, key_path)?;
    if let Some(parent) = key_path.parent()
        && let Ok(df) = File::open(parent)
    {
        let _ = df.sync_all();
    }
    Ok(key)
}

fn collect_sorted_live_entries_and_edges(
    snap: &ActiveSnapshot,
) -> (Vec<(IndexedNode, Vec<f32>)>, Vec<IndexedEdge>) {
    let mut merged: HashMap<(String, String), (IndexedNode, Vec<f32>)> = HashMap::new();
    for (slot, node) in snap.nodes.iter().enumerate() {
        if snap.is_slot_active(slot) && node.is_live_recallable() {
            let vec = snap.vectors[slot * snap.dim..(slot + 1) * snap.dim].to_vec();
            merged.insert((node.namespace.clone(), node.uid.clone()), (node.clone(), vec));
        }
    }
    for entry in snap.delta.iter_active() {
        if entry.node.is_live_recallable() {
            merged.insert(
                (entry.node.namespace.clone(), entry.node.uid.clone()),
                (entry.node.clone(), entry.vector.to_vec()),
            );
        }
    }

    let mut entries: Vec<(IndexedNode, Vec<f32>)> = merged.into_values().collect();
    entries.sort_by_key(|(n, _)| n.rowid_id);

    let mut edges: Vec<IndexedEdge> = snap.edges_by_id.values().cloned().collect();
    edges.sort_by(|a, b| a.edge_id.cmp(&b.edge_id));
    (entries, edges)
}

#[inline]
fn put_str(buf: &mut Vec<u8>, s: &str) -> io::Result<()> {
    let len = u32::try_from(s.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "snapshot string > u32::MAX"))?;
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
    Ok(())
}

fn read_bytes<'a>(buf: &'a [u8], cursor: &mut usize, n: usize) -> io::Result<&'a [u8]> {
    let end = cursor.checked_add(n).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "snapshot binary cursor overflow")
    })?;
    if end > buf.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin truncated binary payload",
        ));
    }
    let slice = &buf[*cursor..end];
    *cursor = end;
    Ok(slice)
}

fn read_u8(buf: &[u8], cursor: &mut usize) -> io::Result<u8> {
    Ok(read_bytes(buf, cursor, 1)?[0])
}

fn read_u32(buf: &[u8], cursor: &mut usize) -> io::Result<u32> {
    let b = read_bytes(buf, cursor, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64(buf: &[u8], cursor: &mut usize) -> io::Result<u64> {
    let b = read_bytes(buf, cursor, 8)?;
    Ok(u64::from_le_bytes(b.try_into().unwrap()))
}

fn read_i64(buf: &[u8], cursor: &mut usize) -> io::Result<i64> {
    let b = read_bytes(buf, cursor, 8)?;
    Ok(i64::from_le_bytes(b.try_into().unwrap()))
}

fn read_str(buf: &[u8], cursor: &mut usize) -> io::Result<String> {
    let len = read_u32(buf, cursor)? as usize;
    if len > MAX_SNAPSHOT_STR_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin string exceeds safety cap",
        ));
    }
    let raw = read_bytes(buf, cursor, len)?;
    std::str::from_utf8(raw)
        .map(ToOwned::to_owned)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn encode_cxsnap36_body(
    snap: &ActiveSnapshot,
    entries: &[(IndexedNode, Vec<f32>)],
    edges: &[IndexedEdge],
) -> io::Result<Vec<u8>> {
    let approx = 128 + entries.len() * (160 + snap.dim * 4) + edges.len() * 128;
    let mut buf = Vec::with_capacity(approx);

    put_str(&mut buf, CORTEX_SCHEMA_VERSION)?;
    put_str(&mut buf, &snap.model_id)?;
    buf.extend_from_slice(&snap.snapshot_epoch.to_le_bytes());
    buf.extend_from_slice(&snap.last_wal_seq.to_le_bytes());
    buf.extend_from_slice(&(snap.dim as u32).to_le_bytes());
    buf.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(edges.len() as u32).to_le_bytes());

    for (n, v) in entries {
        if v.len() != snap.dim {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "snapshot entry vector length does not match snapshot dim",
            ));
        }
        buf.extend_from_slice(&n.rowid_id.to_le_bytes());
        put_str(&mut buf, &n.uid)?;
        put_str(&mut buf, &n.namespace)?;
        let nt_tag: u8 = match n.node_type {
            NodeType::Decision => 0,
            NodeType::Rule => 1,
            NodeType::Axiom => 2,
            NodeType::Convention => 3,
            NodeType::Gotcha => 4,
            NodeType::AntiPattern => 5,
        };
        buf.push(nt_tag);
        put_str(&mut buf, &n.title)?;
        put_str(&mut buf, &n.body)?;
        buf.push(match n.reversibility {
            Reversibility::OneWayDoor => 0,
            Reversibility::TwoWayDoor => 1,
        });
        buf.push(match n.epistemic_status {
            EpistemicStatus::Provisional => 0,
            EpistemicStatus::HumanVerified => 1,
            EpistemicStatus::Constitutional => 2,
        });
        buf.push(match n.stage_status {
            StageStatus::Active => 0,
            StageStatus::Deprecated => 1,
            StageStatus::Archived => 2,
        });
        buf.push(match n.sensitivity {
            Sensitivity::Public => 0,
            Sensitivity::Shareable => 1,
            Sensitivity::LocalOnly => 2,
        });
        put_str(&mut buf, &n.model_id)?;
        buf.extend_from_slice(&n.wal_seq.to_le_bytes());
        put_str(&mut buf, &n.valid_from)?;
        buf.extend_from_slice(&n.review_horizon_days.to_le_bytes());
    }

    for (_, v) in entries {
        for &f in v {
            buf.extend_from_slice(&f.to_le_bytes());
        }
    }

    for e in edges {
        put_str(&mut buf, &e.edge_id)?;
        put_str(&mut buf, &e.namespace)?;
        put_str(&mut buf, &e.src_uid)?;
        put_str(&mut buf, &e.dst_uid)?;
        buf.push(match e.relation {
            EdgeRelation::Supersedes => 0,
            EdgeRelation::DependsOn => 1,
            EdgeRelation::ConflictsWith => 2,
            EdgeRelation::DerivesFrom => 3,
            EdgeRelation::GovernedBy => 4,
        });
        buf.extend_from_slice(&e.weight.to_le_bytes());
        buf.extend_from_slice(&e.wal_seq.to_le_bytes());
    }

    encode_epistemic_state_v36(&mut buf, &snap.epistemic)?;

    Ok(buf)
}

fn decode_cxsnap36_body(body: &[u8], expected_model_id: &str) -> io::Result<ActiveSnapshot> {
    let mut cursor = 0usize;
    let schema_version = read_str(body, &mut cursor)?;
    if schema_version != CORTEX_SCHEMA_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin schema_version mismatch",
        ));
    }
    let model_id = read_str(body, &mut cursor)?;
    if model_id != expected_model_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin model_id mismatch (re-embedding required)",
        ));
    }

    let snapshot_epoch = read_u64(body, &mut cursor)?;
    let last_wal_seq = read_u64(body, &mut cursor)?;
    let dim = read_u32(body, &mut cursor)? as usize;
    if dim == 0 || dim > MAX_SNAPSHOT_DIM {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin invalid embedding dimension",
        ));
    }
    let node_count = read_u32(body, &mut cursor)? as usize;
    let edge_count = read_u32(body, &mut cursor)? as usize;

    let remaining = body.len().saturating_sub(cursor);
    let min_matrix_bytes = node_count
        .checked_mul(dim)
        .and_then(|elems| elems.checked_mul(4))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "matrix byte size overflow"))?;
    let min_edge_bytes = edge_count
        .checked_mul(33)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "edge byte size overflow"))?;
    if min_matrix_bytes.saturating_add(min_edge_bytes) > remaining {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin declared node/edge counts exceed payload length",
        ));
    }

    let mut nodes_only = Vec::with_capacity(node_count.min(4096));
    for _ in 0..node_count {
        let rowid_id = read_i64(body, &mut cursor)?;
        let uid = read_str(body, &mut cursor)?;
        let namespace = read_str(body, &mut cursor)?;
        let node_type = match read_u8(body, &mut cursor)? {
            0 => NodeType::Decision,
            1 => NodeType::Rule,
            2 => NodeType::Axiom,
            3 => NodeType::Convention,
            4 => NodeType::Gotcha,
            5 => NodeType::AntiPattern,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid node_type tag in CXSNAP35",
                ));
            }
        };
        let title = read_str(body, &mut cursor)?;
        let n_body = read_str(body, &mut cursor)?;
        let reversibility = match read_u8(body, &mut cursor)? {
            0 => Reversibility::OneWayDoor,
            1 => Reversibility::TwoWayDoor,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid reversibility tag in CXSNAP35",
                ));
            }
        };
        let epistemic_status = match read_u8(body, &mut cursor)? {
            0 => EpistemicStatus::Provisional,
            1 => EpistemicStatus::HumanVerified,
            2 => EpistemicStatus::Constitutional,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid epistemic_status tag in CXSNAP35",
                ));
            }
        };
        let stage_status = match read_u8(body, &mut cursor)? {
            0 => StageStatus::Active,
            1 => StageStatus::Deprecated,
            2 => StageStatus::Archived,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid stage_status tag in CXSNAP35",
                ));
            }
        };
        let sensitivity = match read_u8(body, &mut cursor)? {
            0 => Sensitivity::Public,
            1 => Sensitivity::Shareable,
            2 => Sensitivity::LocalOnly,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid sensitivity tag in CXSNAP35",
                ));
            }
        };
        let node_model_id = read_str(body, &mut cursor)?;
        let wal_seq = read_u64(body, &mut cursor)?;
        let valid_from = read_str(body, &mut cursor)?;
        let review_horizon_days = read_i64(body, &mut cursor)?;

        nodes_only.push(IndexedNode {
            rowid_id,
            uid,
            namespace,
            node_type,
            title,
            body: n_body,
            reversibility,
            epistemic_status,
            stage_status,
            sensitivity,
            model_id: node_model_id,
            wal_seq,
            valid_from,
            review_horizon_days,
        });
    }

    let matrix_bytes = node_count
        .checked_mul(dim)
        .and_then(|elems| elems.checked_mul(4))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "matrix byte size overflow"))?;
    let raw_matrix = read_bytes(body, &mut cursor, matrix_bytes)?;

    let mut entries = Vec::with_capacity(node_count);
    for (idx, node) in nodes_only.into_iter().enumerate() {
        let mut vec = Vec::with_capacity(dim);
        let row_bytes = &raw_matrix[idx * dim * 4..(idx + 1) * dim * 4];
        for &f_bytes in row_bytes.as_chunks::<4>().0 {
            vec.push(f32::from_le_bytes(f_bytes));
        }
        entries.push((node, vec));
    }

    let mut edges = Vec::with_capacity(edge_count.min(4096));
    for _ in 0..edge_count {
        let edge_id = read_str(body, &mut cursor)?;
        let namespace = read_str(body, &mut cursor)?;
        let src_uid = read_str(body, &mut cursor)?;
        let dst_uid = read_str(body, &mut cursor)?;
        let relation = match read_u8(body, &mut cursor)? {
            0 => EdgeRelation::Supersedes,
            1 => EdgeRelation::DependsOn,
            2 => EdgeRelation::ConflictsWith,
            3 => EdgeRelation::DerivesFrom,
            4 => EdgeRelation::GovernedBy,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid relation tag in CXSNAP35",
                ));
            }
        };
        let w_bytes = read_bytes(body, &mut cursor, 8)?;
        let weight = f64::from_le_bytes(w_bytes.try_into().unwrap());
        let wal_seq = read_u64(body, &mut cursor)?;
        edges.push(IndexedEdge {
            edge_id,
            namespace,
            src_uid,
            dst_uid,
            relation,
            weight,
            wal_seq,
        });
    }

    let epistemic_state = decode_epistemic_state_v36(body, &mut cursor)?;

    if cursor != body.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin trailing unconsumed bytes in CXSNAP36 payload",
        ));
    }

    let mut snap = ActiveSnapshot::build(
        snapshot_epoch,
        last_wal_seq,
        model_id,
        dim,
        entries,
        edges,
        Arc::new(DeltaOverlay::new()),
    );
    snap.epistemic = Arc::new(epistemic_state);
    Ok(snap)
}

fn compute_cxsnap36_mac(mac_key: &[u8; 32], body: &[u8]) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new_keyed(mac_key);
    hasher.update(SNAPSHOT_MAGIC_V36);
    hasher.update(body);
    hasher.finalize()
}

fn write_framed_atomic(
    snapshot_path: &Path,
    magic: &[u8; 8],
    mac: &[u8; 32],
    body_bytes: &[u8],
) -> io::Result<()> {
    if let Some(parent) = snapshot_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp_name = format!(
        "{}.tmp",
        snapshot_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("snapshot.bin")
    );
    let tmp_path = snapshot_path.with_file_name(tmp_name);
    {
        let mut opts = OpenOptions::new();
        opts.write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        let raw_file = opts.open(&tmp_path)?;
        let mut writer = BufWriter::new(raw_file);
        writer.write_all(magic)?;
        writer.write_all(mac)?;
        writer.write_all(&(body_bytes.len() as u64).to_le_bytes())?;
        writer.write_all(body_bytes)?;
        let inner = writer.into_inner().map_err(io::IntoInnerError::into_error)?;
        inner.sync_all()?;
    }

    fs::rename(&tmp_path, snapshot_path)?;
    if let Some(parent) = snapshot_path.parent()
        && let Ok(dir_file) = File::open(parent)
    {
        let _ = dir_file.sync_all();
    }
    Ok(())
}

/// Persist `ActiveSnapshot` + `DeltaOverlay` in compact binary `CXSNAP36` framing with keyed BLAKE3 MAC.
pub fn write_verified_snapshot(
    snapshot_path: &Path,
    mac_key: &[u8; 32],
    snap: &ActiveSnapshot,
) -> io::Result<()> {
    let (entries, edges) = collect_sorted_live_entries_and_edges(snap);
    let body_bytes = encode_cxsnap36_body(snap, &entries, &edges)?;
    let mac = compute_cxsnap36_mac(mac_key, &body_bytes);
    write_framed_atomic(snapshot_path, SNAPSHOT_MAGIC_V36, mac.as_bytes(), &body_bytes)
}

/// Canonical atomic snapshot writer (delegates to [`write_verified_snapshot`] `CXSNAP36`).
pub fn write_snapshot_atomic(
    snapshot_path: &Path,
    mac_key: &[u8; 32],
    snap: &ActiveSnapshot,
) -> io::Result<()> {
    write_verified_snapshot(snapshot_path, mac_key, snap)
}

/// Legacy `CXSNAP33` JSON snapshot writer used to verify backward-compatible upgrades in tests.
#[cfg(any(test, feature = "test-support"))]
pub fn write_legacy_cxsnap33_snapshot(
    snapshot_path: &Path,
    mac_key: &[u8; 32],
    snap: &ActiveSnapshot,
) -> io::Result<()> {
    let (entries, edges) = collect_sorted_live_entries_and_edges(snap);
    let payload = LegacySnapshotPayloadV33 {
        schema_version: CORTEX_SCHEMA_VERSION.to_string(),
        model_id: snap.model_id.clone(),
        snapshot_epoch: snap.snapshot_epoch,
        last_wal_seq: snap.last_wal_seq,
        dim: snap.dim,
        entries,
        edges,
    };
    let body_bytes =
        serde_json::to_vec(&payload).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mac = blake3::keyed_hash(mac_key, &body_bytes);
    write_framed_atomic(snapshot_path, SNAPSHOT_MAGIC_V33, mac.as_bytes(), &body_bytes)
}

/// Read, bound-check, and MAC-authenticate a `snapshot.bin` frame (`CXSNAP36` or `CXSNAP33`),
/// rejecting legacy `CXSNAP34`/`CXSNAP35` frames cleanly so startup rebuilds deterministically
/// from SQLite, and returning `(magic, verified_body_bytes)`.
fn read_and_authenticate_snapshot_frame(
    snapshot_path: &Path,
    mac_key: &[u8; 32],
) -> io::Result<([u8; 8], Vec<u8>)> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = opts.open(snapshot_path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin must be a regular file",
        ));
    }
    if meta.len() < SNAPSHOT_HEADER_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin truncated header",
        ));
    }
    if meta.len() > MAX_SNAPSHOT_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("snapshot.bin exceeds {} bytes limit", MAX_SNAPSHOT_BYTES),
        ));
    }

    let mut header = [0u8; SNAPSHOT_HEADER_BYTES];
    file.read_exact(&mut header)?;
    let magic: [u8; 8] = header[0..8].try_into().unwrap();
    if &magic == SNAPSHOT_MAGIC_V34 || &magic == SNAPSHOT_MAGIC_V35 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin legacy CXSNAP34/CXSNAP35 format requires deterministic SQLite rebuild",
        ));
    }
    if &magic != SNAPSHOT_MAGIC_V36 && &magic != SNAPSHOT_MAGIC_V33 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin magic mismatch",
        ));
    }
    let stored_mac = &header[8..40];
    let body_len_u64 = u64::from_le_bytes(header[40..48].try_into().unwrap());
    let max_body_bytes = (MAX_SNAPSHOT_BYTES - SNAPSHOT_HEADER_BYTES) as u64;
    if body_len_u64 > max_body_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("snapshot.bin declared body exceeds {} bytes limit", max_body_bytes),
        ));
    }
    let expected_total = (SNAPSHOT_HEADER_BYTES as u64)
        .checked_add(body_len_u64)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "snapshot.bin size overflow"))?;
    if meta.len() != expected_total {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin length mismatch",
        ));
    }
    let body_len = usize::try_from(body_len_u64)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "snapshot.bin body_len overflow"))?;

    let mut body = Vec::with_capacity(body_len.min(1024 * 1024));
    (&mut file)
        .take(max_body_bytes + 1)
        .read_to_end(&mut body)?;
    if body.len() as u64 > max_body_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("snapshot.bin read exceeded {} bytes limit", MAX_SNAPSHOT_BYTES),
        ));
    }
    if body.len() != body_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin length mismatch",
        ));
    }

    let mac_ok = if &magic == SNAPSHOT_MAGIC_V36 {
        let computed = compute_cxsnap36_mac(mac_key, &body);
        constant_time_eq(stored_mac, computed.as_bytes())
    } else {
        let computed = blake3::keyed_hash(mac_key, &body);
        constant_time_eq(stored_mac, computed.as_bytes())
    };
    if !mac_ok {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin keyed BLAKE3 MAC verification failed",
        ));
    }

    Ok((magic, body))
}

/// Authenticate `snapshot.bin` (`O_NOFOLLOW`, bounded read, keyed BLAKE3 MAC, `schema_version`)
/// and return the authenticated `model_id` tag stored in its header (`ADR-0006` §1, `H14`).
pub fn read_verified_snapshot_model_id(
    snapshot_path: &Path,
    mac_key: &[u8; 32],
) -> io::Result<String> {
    let (magic, body) = read_and_authenticate_snapshot_frame(snapshot_path, mac_key)?;
    if &magic == SNAPSHOT_MAGIC_V36 {
        let mut cursor = 0usize;
        let schema_version = read_str(&body, &mut cursor)?;
        if schema_version != CORTEX_SCHEMA_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "snapshot.bin schema_version mismatch",
            ));
        }
        read_str(&body, &mut cursor)
    } else {
        #[derive(Deserialize)]
        struct LegacyHeader {
            schema_version: String,
            model_id: String,
        }
        let header: LegacyHeader = serde_json::from_slice(&body)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if header.schema_version != CORTEX_SCHEMA_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "snapshot.bin schema_version mismatch",
            ));
        }
        Ok(header.model_id)
    }
}

/// Read and authenticate `snapshot.bin`, accepting compact `CXSNAP36` binary frames and
/// legacy `CXSNAP33` JSON frames (pre-`CXSNAP35` `CXSNAP33` payloads containing edges without
/// `namespace` fail closed with `InvalidData` to trigger a deterministic SQLite rebuild),
/// rejecting legacy `CXSNAP34`/`CXSNAP35` frames for SQLite rebuild, and enforcing
/// `MAX_SNAPSHOT_BYTES` bounded reads (`#14`), keyed BLAKE3 MAC, `schema_version`, and `model_id`.
pub fn read_verified_snapshot(
    snapshot_path: &Path,
    mac_key: &[u8; 32],
    expected_model_id: &str,
) -> io::Result<ActiveSnapshot> {
    let (magic, body) = read_and_authenticate_snapshot_frame(snapshot_path, mac_key)?;

    if &magic == SNAPSHOT_MAGIC_V36 {
        decode_cxsnap36_body(&body, expected_model_id)
    } else {
        let payload: LegacySnapshotPayloadV33 = serde_json::from_slice(&body)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if payload.schema_version != CORTEX_SCHEMA_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "snapshot.bin schema_version mismatch",
            ));
        }
        if payload.model_id != expected_model_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "snapshot.bin model_id mismatch (re-embedding required)",
            ));
        }
        Ok(ActiveSnapshot::build(
            payload.snapshot_epoch,
            payload.last_wal_seq,
            payload.model_id,
            payload.dim,
            payload.entries,
            payload.edges,
            Arc::new(DeltaOverlay::new()),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tensor::E5_HIDDEN_SIZE;

    #[test]
    fn cxsnap35_and_cxsnap33_roundtrip_and_tamper_and_v34_rejection() {
        let dir = std::env::temp_dir().join(format!("cx_snap35_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        let key = load_or_create_snapshot_key(&dir.join("snapshot.key")).expect("key");
        let node = IndexedNode {
            rowid_id: 7,
            uid: "DEC-SNAP-01".to_string(),
            namespace: "ns".to_string(),
            node_type: NodeType::Decision,
            title: "Binary Snapshot".to_string(),
            body: "Compact little-endian f32 vectors.".to_string(),
            reversibility: Reversibility::OneWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            stage_status: StageStatus::Active,
            sensitivity: Sensitivity::Shareable,
            model_id: "m1".to_string(),
            wal_seq: 9,
            valid_from: "2026-11-18T00:00:00Z".to_string(),
            review_horizon_days: 180,
        };
        let edge = IndexedEdge {
            edge_id: "EDGE-SNAP-01".to_string(),
            namespace: "ns".to_string(),
            src_uid: "DEC-SNAP-01".to_string(),
            dst_uid: "DEC-SNAP-01".to_string(),
            relation: EdgeRelation::DependsOn,
            weight: 0.75,
            wal_seq: 10,
        };
        let mut vec = vec![0.25f32; E5_HIDDEN_SIZE];
        vec[0] = 0.75;
        let mut snap = ActiveSnapshot::build(
            3,
            10,
            "m1".to_string(),
            E5_HIDDEN_SIZE,
            vec![(node, vec)],
            vec![edge.clone()],
            Arc::new(DeltaOverlay::new()),
        );
        let mut ep = crate::rcu::SnapshotEpistemicState::default();
        ep.insert_amendment(crate::rcu::IndexedAmendment {
            namespace: "ns".to_string(),
            src_uid: "DEC-AMEND-01".to_string(),
            dst_uid: "DEC-SNAP-01".to_string(),
            origin: crate::schema_v6::AdrAmendmentOrigin::Frontmatter,
            valid_from: "2026-11-19T00:00:00Z".to_string(),
            wal_seq: 11,
        });
        ep.upsert_meta(crate::rcu::IndexedEpistemicMeta {
            namespace: "ns".to_string(),
            uid: "DEC-SNAP-01".to_string(),
            assumptions: vec!["single-region".to_string()],
            revisit_if: vec!["multi-region".to_string()],
            exclude_path_globs: vec!["tests/**".to_string()],
            verified_by: vec!["AX-001-RAW-SQL-RS".to_string()],
            wal_seq: 12,
        });
        snap.epistemic = Arc::new(ep);

        let p36 = dir.join("snap36.bin");
        let p33 = dir.join("snap33.bin");
        write_verified_snapshot(&p36, &key, &snap).expect("write v36");
        write_legacy_cxsnap33_snapshot(&p33, &key, &snap).expect("write v33");

        assert_eq!(&fs::read(&p36).unwrap()[..8], SNAPSHOT_MAGIC_V36);
        assert!(fs::metadata(&p36).unwrap().len() < fs::metadata(&p33).unwrap().len());

        let r36 = read_verified_snapshot(&p36, &key, "m1").expect("read v36");
        let r33 = read_verified_snapshot(&p33, &key, "m1").expect("read v33");
        assert_eq!(read_verified_snapshot_model_id(&p36, &key).expect("v36 mid"), "m1");
        assert_eq!(read_verified_snapshot_model_id(&p33, &key).expect("v33 mid"), "m1");
        assert_eq!(r36.active_node_count(), 1);
        assert_eq!(r33.active_node_count(), 1);
        assert_eq!(r36.edges_by_id.get("EDGE-SNAP-01"), Some(&edge));
        assert_eq!(r36.epistemic.as_ref(), snap.epistemic.as_ref());
        assert!(r36.ivf.is_none(), "IVF must remain disabled below 50k threshold");
        assert!(r33.ivf.is_none(), "IVF must remain disabled below 50k threshold");
        assert!(read_verified_snapshot(&p36, &key, "wrong-model").is_err());

        // Legacy CXSNAP34 and CXSNAP35 payloads must be cleanly rejected for deterministic SQLite rebuild.
        for (name, magic) in [("legacy_snap34.bin", SNAPSHOT_MAGIC_V34), ("legacy_snap35.bin", SNAPSHOT_MAGIC_V35)] {
            let p_old = dir.join(name);
            let mut h_old = blake3::Hasher::new_keyed(&key);
            h_old.update(magic);
            h_old.update(b"legacy-body");
            let mac_old = h_old.finalize();
            write_framed_atomic(&p_old, magic, mac_old.as_bytes(), b"legacy-body")
                .expect("write legacy");
            let err = read_verified_snapshot(&p_old, &key, "m1")
                .err()
                .expect("legacy snapshot must be rejected");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(read_verified_snapshot_model_id(&p_old, &key).is_err());
        }

        let mut bytes = fs::read(&p36).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x55;
        fs::write(&p36, bytes).unwrap();
        assert!(read_verified_snapshot(&p36, &key, "m1").is_err());
        assert!(read_verified_snapshot_model_id(&p36, &key).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_oversized_and_malformed_snapshot_bounds_before_allocating() {
        let dir = std::env::temp_dir().join(format!("cx_snap_bounds_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let key = [0x99u8; 32];

        // 1. Oversized sparse file (> MAX_SNAPSHOT_BYTES) rejected via metadata BEFORE reading/allocating.
        let huge_path = dir.join("huge.bin");
        {
            let f = File::create(&huge_path).expect("create sparse");
            f.set_len((MAX_SNAPSHOT_BYTES + 4096) as u64).expect("set_len sparse");
        }
        let huge_err = read_verified_snapshot(&huge_path, &key, "m1")
            .err()
            .expect("oversized snapshot must fail");
        assert_eq!(huge_err.kind(), io::ErrorKind::InvalidData);
        assert!(huge_err.to_string().contains("exceeds"));

        // 2. Declared `body_len = u64::MAX` in 48-byte header rejected cleanly without overflow.
        let bad_len_path = dir.join("bad_len.bin");
        let mut hdr = Vec::with_capacity(48);
        hdr.extend_from_slice(SNAPSHOT_MAGIC_V36);
        hdr.extend_from_slice(&[0u8; 32]);
        hdr.extend_from_slice(&u64::MAX.to_le_bytes());
        fs::write(&bad_len_path, &hdr).expect("write bad hdr");
        let bad_len_err = read_verified_snapshot(&bad_len_path, &key, "m1")
            .err()
            .expect("overflowing body_len must fail");
        assert_eq!(bad_len_err.kind(), io::ErrorKind::InvalidData);

        // 3. Valid-MAC CXSNAP36 payload claiming `node_count = u32::MAX` rejected before allocating.
        let mut forged_body = Vec::new();
        put_str(&mut forged_body, CORTEX_SCHEMA_VERSION).unwrap();
        put_str(&mut forged_body, "m1").unwrap();
        forged_body.extend_from_slice(&1u64.to_le_bytes()); // epoch
        forged_body.extend_from_slice(&1u64.to_le_bytes()); // wal_seq
        forged_body.extend_from_slice(&384u32.to_le_bytes()); // dim
        forged_body.extend_from_slice(&u32::MAX.to_le_bytes()); // node_count
        forged_body.extend_from_slice(&0u32.to_le_bytes()); // edge_count
        let mac = compute_cxsnap36_mac(&key, &forged_body);
        let forged_path = dir.join("forged_counts.bin");
        write_framed_atomic(&forged_path, SNAPSHOT_MAGIC_V36, mac.as_bytes(), &forged_body)
            .expect("write forged");
        let count_err = read_verified_snapshot(&forged_path, &key, "m1")
            .err()
            .expect("forged node_count must fail");
        assert_eq!(count_err.kind(), io::ErrorKind::InvalidData);

        let _ = fs::remove_dir_all(&dir);
    }
}
