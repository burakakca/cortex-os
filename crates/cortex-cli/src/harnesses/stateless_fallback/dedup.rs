//! User-private `0700` cross-process session delta deduplication & TTL-bounded offline notices (`D3`, `GAP-08`).

#![forbid(unsafe_code)]

use super::{
    collect_stateless_fallback_candidates, render_stateless_fallback_xml_with_report,
    workspace_has_cortex_markers,
};
use crate::harnesses::io_safe::{HARNESS_O_NOFOLLOW, HARNESS_O_NONBLOCK};
use crate::ipc::{constant_time_eq, current_euid};
use crate::xml_envelope::RecallNodeItem;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Once-per-session diagnostic emitted when `cortex serve` is offline and no local stamped fallback exists (`GAP-08`).
pub const OFFLINE_DAEMON_SESSION_WARNING: &str =
    "[CORTEX-OS WARNING: cortex serve offline — memory recall skipped; using stateless hooks only]";

/// TTL (in seconds) before an identical stateless fallback XML snapshot or notice re-emits (`30` min).
pub const STATELESS_DEDUP_TTL_SECS: u64 = 1800;

const CLOCK_SKEW_TOLERANCE_SECS: u64 = 5;
const MAX_DEDUP_MARKER_FILES: usize = 512;
const MAX_TRACKED_UIDS_PER_SESSION: usize = 256;

/// Outcome of session-deduplicated stateless offline XML fallback evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatelessFallbackOutcome {
    Emit(String),
    AlreadyEmittedForSession,
    NoLocalSnapshot,
}

static STATELESS_MARKER_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn normalize_session_id(opt: Option<&str>) -> Option<&str> {
    opt.map(str::trim).filter(|s| !s.is_empty())
}

fn current_origin_trace_id() -> Option<String> {
    std::env::var("CORTEX_ORIGIN_TRACE_ID").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn current_unix_time() -> (u64, u32) {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()))
}

fn is_timestamp_fresh(stored_ts: u64, now_secs: u64) -> bool {
    stored_ts <= now_secs.saturating_add(CLOCK_SKEW_TOLERANCE_SECS)
        && now_secs.saturating_sub(stored_ts) < STATELESS_DEDUP_TTL_SECS
}

fn normalize_compaction_epoch(opt: Option<&str>) -> Option<&str> {
    opt.map(str::trim).filter(|s| !s.is_empty())
}

fn compute_session_scope_hex_with_epoch(
    canonical_ws: &Path,
    sid: &str,
    origin_trace_opt: Option<&str>,
    compaction_epoch_opt: Option<&str>,
) -> String {
    let mut h = blake3::Hasher::new();
    h.update(canonical_ws.to_string_lossy().as_bytes());
    h.update(b"\0");
    h.update(sid.as_bytes());
    if let Some(trace) = origin_trace_opt.map(str::trim).filter(|s| !s.is_empty()) {
        h.update(b"\0");
        h.update(trace.as_bytes());
    }
    if let Some(epoch) = normalize_compaction_epoch(compaction_epoch_opt) {
        h.update(b"\0");
        h.update(epoch.as_bytes());
    }
    h.finalize().to_hex().to_string()
}

fn compute_session_scope_hex(canonical_ws: &Path, sid: &str, origin_trace_opt: Option<&str>) -> String {
    compute_session_scope_hex_with_epoch(canonical_ws, sid, origin_trace_opt, None)
}

fn compute_seen_entry_mac(key: &[u8; 32], scope_hex: &str, k: &str, h: &str, ts: u64) -> String {
    let msg = format!("{scope_hex}\0{k}\0{h}\0{ts}");
    blake3::keyed_hash(key, msg.as_bytes()).to_hex().as_str()[..32].to_string()
}

fn compute_uid_key_and_hash(canonical_ws: &Path, item: &RecallNodeItem) -> (String, String) {
    let uid_key = blake3::hash(item.uid.as_bytes()).to_hex().as_str()[..24].to_string();
    let ws = canonical_ws.to_string_lossy();
    let mut h = blake3::Hasher::new();
    for f in [
        ws.as_bytes(), item.uid.as_bytes(), item.node_type.as_bytes(), item.title.as_bytes(),
        item.body.as_bytes(), item.epistemic_status.as_bytes(), item.reversibility.as_bytes(),
        item.sensitivity.as_bytes(),
    ] {
        h.update(f);
        h.update(b"\0");
    }
    (uid_key, h.finalize().to_hex().as_str()[..32].to_string())
}

fn verify_private_dir(dir: &Path, euid: u32) -> io::Result<()> {
    let m = fs::symlink_metadata(dir)?;
    if m.file_type().is_symlink() || !m.is_dir() || m.uid() != euid || (m.mode() & 0o777) != 0o700 {
        return Err(io::Error::new(ErrorKind::PermissionDenied, "dedup dir failed 0700/UID check"));
    }
    Ok(())
}

fn ensure_real_dir_segment(path: &Path, is_leaf: bool, euid: u32) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if !m.file_type().is_symlink() && m.is_dir() => {
            if is_leaf { verify_private_dir(path, euid)?; }
            Ok(())
        }
        Ok(_) => Err(io::Error::new(ErrorKind::PermissionDenied, "dedup path is symlink/non-dir")),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            match DirBuilder::new().mode(0o700).create(path) {
                Ok(()) => { let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700)); }
                Err(ce) if ce.kind() == ErrorKind::AlreadyExists => {}
                Err(ce) => return Err(ce),
            }
            if is_leaf {
                verify_private_dir(path, euid)
            } else if fs::symlink_metadata(path).map_or(true, |m| m.file_type().is_symlink() || !m.is_dir()) {
                Err(io::Error::new(ErrorKind::PermissionDenied, "dedup parent race"))
            } else {
                Ok(())
            }
        }
        Err(e) => Err(e),
    }
}

fn ensure_private_dedup_chain(base: &Path, segments: &[&str], euid: u32) -> io::Result<PathBuf> {
    if let Err(e) = fs::symlink_metadata(base)
        && e.kind() == ErrorKind::NotFound
        && let Some(p) = base.parent().filter(|p| !p.as_os_str().is_empty())
    {
        let pm = fs::symlink_metadata(p)?;
        if pm.file_type().is_symlink() || !pm.is_dir() {
            return Err(io::Error::new(ErrorKind::PermissionDenied, "dedup base parent is symlink"));
        }
    }
    ensure_real_dir_segment(base, false, euid)?;
    let mut cur = base.to_path_buf();
    for (idx, seg) in segments.iter().enumerate() {
        cur.push(seg);
        ensure_real_dir_segment(&cur, idx + 1 == segments.len(), euid)?;
    }
    Ok(cur)
}

fn resolve_private_dedup_dir(euid: u32) -> Option<PathBuf> {
    let env_dir = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    if let Some(ch) = env_dir("CORTEX_HOME") && let Ok(d) = ensure_private_dedup_chain(&ch, &["run", "dedup"], euid) {
        return Some(d);
    }
    if let Some(home) = env_dir("HOME") && let Ok(d) = ensure_private_dedup_chain(&home, &[".cortex", "run", "dedup"], euid) {
        return Some(d);
    }
    if let Some(xdg) = env_dir("XDG_RUNTIME_DIR") && let Ok(d) = ensure_private_dedup_chain(&xdg, &["cortex-dedup"], euid) {
        return Some(d);
    }
    let tmp_seg = format!("cortex-dedup-{euid}");
    ensure_private_dedup_chain(&std::env::temp_dir(), &[tmp_seg.as_str()], euid).ok()
}

fn read_verified_dedup_key(key_path: &Path, euid: u32) -> io::Result<[u8; 32]> {
    let mut f = OpenOptions::new().read(true).custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK).open(key_path)?;
    let m = f.metadata()?;
    if !m.file_type().is_file() || m.uid() != euid || (m.mode() & 0o077) != 0 || m.len() != 32 {
        return Err(io::Error::new(ErrorKind::PermissionDenied, "dedup key failed 0600/UID/size check"));
    }
    let mut key = [0u8; 32];
    f.read_exact(&mut key)?;
    Ok(key)
}

fn load_or_create_dedup_key(dir: &Path, euid: u32) -> Option<[u8; 32]> {
    let key_path = dir.join(".dedup.key");
    match read_verified_dedup_key(&key_path, euid) {
        Ok(k) => return Some(k),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(_) => return None,
    }
    let mut rng = OpenOptions::new().read(true).custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK).open("/dev/urandom").ok()?;
    let mut key = [0u8; 32];
    rng.read_exact(&mut key).ok()?;
    let seq = STATELESS_MARKER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".dedup.key.{}.{seq}.tmp", std::process::id()));
    let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(HARNESS_O_NOFOLLOW).open(&tmp).ok()?;
    let wrote = f.write_all(&key).is_ok();
    drop(f);
    let link_res = if wrote { fs::hard_link(&tmp, &key_path) } else { Err(io::Error::other("write failed")) };
    let _ = fs::remove_file(&tmp);
    match link_res {
        Ok(()) => Some(key),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => read_verified_dedup_key(&key_path, euid).ok(),
        Err(_) => None,
    }
}

fn read_verified_marker(path: &Path, max_bytes: u64, euid: u32) -> Option<String> {
    let f = OpenOptions::new().read(true).custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK).open(path).ok()?;
    let m = f.metadata().ok()?;
    if !m.file_type().is_file() || m.uid() != euid || (m.mode() & 0o077) != 0 || m.len() > max_bytes {
        return None;
    }
    let mut raw = String::new();
    f.take(max_bytes + 1).read_to_string(&mut raw).ok()?;
    (raw.len() as u64 <= max_bytes).then_some(raw)
}

fn prune_dedup_dir(dir: &Path, now_secs: u64) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    let mut live_seen = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else { continue };
        if !meta.file_type().is_file() { continue; }
        let mtime = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
        let name = entry.file_name();
        let s = name.to_string_lossy();
        if s.ends_with(".tmp") && now_secs.saturating_sub(mtime) > CLOCK_SKEW_TOLERANCE_SECS {
            let _ = fs::remove_file(&path);
        } else if s.ends_with(".seen") {
            if !is_timestamp_fresh(mtime, now_secs) { let _ = fs::remove_file(&path); }
            else { live_seen.push((mtime, path)); }
        }
    }
    if live_seen.len() > MAX_DEDUP_MARKER_FILES {
        live_seen.sort_by_key(|(ts, _)| *ts);
        for (_, p) in live_seen.iter().take(live_seen.len() - MAX_DEDUP_MARKER_FILES) { let _ = fs::remove_file(p); }
    }
}

fn write_marker_atomic(dir: &Path, target: &Path, prefix: &str, payload: &[u8], now_secs: u64, now_nanos: u32) {
    let seq = STATELESS_MARKER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".{prefix}.{}.{seq}.{now_nanos}.tmp", std::process::id()));
    let opened = OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(HARNESS_O_NOFOLLOW).open(&tmp);
    if let Ok(mut f) = opened {
        let ok = f.write_all(payload).is_ok();
        drop(f);
        if !ok || fs::rename(&tmp, target).is_err() { let _ = fs::remove_file(&tmp); }
        else { prune_dedup_dir(dir, now_secs); }
    }
}

/// Emit [`OFFLINE_DAEMON_SESSION_WARNING`] at most once per `session_key` (bounded to `256` entries).
pub fn format_offline_notice_once(session_key_opt: Option<&str>) -> Option<&'static str> {
    static SEEN: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    let key = normalize_session_id(session_key_opt).unwrap_or("default-session").to_string();
    let mut guard = SEEN.get_or_init(|| Mutex::new(HashSet::new())).lock().unwrap_or_else(|e| e.into_inner());
    if guard.contains(&key) { return None; }
    if guard.len() >= 256 { guard.clear(); }
    guard.insert(key);
    Some(OFFLINE_DAEMON_SESSION_WARNING)
}

/// Emit [`OFFLINE_DAEMON_SESSION_WARNING`] at most once per `(workspace, session, origin_trace)` within
/// [`STATELESS_DEDUP_TTL_SECS`] when the workspace has CORTEX-OS markers.
pub fn format_offline_notice_once_for_workspace(ws: &Path, session_key_opt: Option<&str>) -> Option<&'static str> {
    if !workspace_has_cortex_markers(ws) { return None; }
    let Some(sid) = normalize_session_id(session_key_opt) else { return format_offline_notice_once(None); };
    let canonical_ws = fs::canonicalize(ws).unwrap_or_else(|_| ws.to_path_buf());
    let trace_opt = current_origin_trace_id();
    let scope_hex = compute_session_scope_hex(&canonical_ws, sid, trace_opt.as_deref());
    let euid = current_euid();
    let Some(dir) = resolve_private_dedup_dir(euid) else { return format_offline_notice_once(Some(scope_hex.as_str())); };
    let Some(dk) = load_or_create_dedup_key(&dir, euid) else { return format_offline_notice_once(Some(scope_hex.as_str())); };
    let (now_secs, now_nanos) = current_unix_time();
    let prefix = format!("cortex-offline-notice-{}", &scope_hex[..24]);
    let marker = dir.join(format!("{prefix}.seen"));
    if let Some(raw) = read_verified_marker(&marker, 256, euid) {
        let mut p = raw.trim().split('\t');
        if let (Some(ts_s), Some(mac), None) = (p.next(), p.next(), p.next())
            && let Ok(t) = ts_s.parse::<u64>()
            && is_timestamp_fresh(t, now_secs)
            && constant_time_eq(compute_seen_entry_mac(&dk, &scope_hex, "offline-notice", "1", t).as_bytes(), mac.as_bytes())
        {
            return None;
        }
    }
    let mac = compute_seen_entry_mac(&dk, &scope_hex, "offline-notice", "1", now_secs);
    write_marker_atomic(&dir, &marker, &prefix, format!("{now_secs}\t{mac}\n").as_bytes(), now_secs, now_nanos);
    Some(OFFLINE_DAEMON_SESSION_WARNING)
}

/// Emit a passive once-per-session workspace template drift notice (HMAC-authenticated `0700`
/// dedup marker bounded by [`STATELESS_DEDUP_TTL_SECS`]) suggesting `cortex upgrade --dry-run`.
/// Strictly read-only, `0` heavy init, and never blocks.
pub fn format_drift_notice_once_for_workspace(ws: &Path, session_key_opt: Option<&str>) -> Option<String> {
    let notice = crate::upgrade::quick_drift_notice_line(ws)?;
    let notice_hash = blake3::hash(notice.as_bytes()).to_hex().as_str()[..24].to_string();
    let Some(sid) = normalize_session_id(session_key_opt) else {
        static SEEN_DRIFT: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
        let key = format!("{}::{notice_hash}", ws.display());
        let mut guard = SEEN_DRIFT
            .get_or_init(|| Mutex::new(HashSet::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.contains(&key) {
            return None;
        }
        if guard.len() >= 256 {
            guard.clear();
        }
        guard.insert(key);
        return Some(notice);
    };
    let canonical_ws = fs::canonicalize(ws).unwrap_or_else(|_| ws.to_path_buf());
    let trace_opt = current_origin_trace_id();
    let scope_hex = compute_session_scope_hex(&canonical_ws, sid, trace_opt.as_deref());
    let euid = current_euid();
    let Some(dir) = resolve_private_dedup_dir(euid) else {
        return Some(notice);
    };
    let Some(dk) = load_or_create_dedup_key(&dir, euid) else {
        return Some(notice);
    };
    let (now_secs, now_nanos) = current_unix_time();
    let prefix = format!("cortex-drift-notice-{}", &scope_hex[..24]);
    let marker = dir.join(format!("{prefix}.seen"));
    if let Some(raw) = read_verified_marker(&marker, 256, euid) {
        let mut p = raw.trim().split('\t');
        if let (Some(h_stored), Some(ts_s), Some(mac), None) = (p.next(), p.next(), p.next(), p.next())
            && let Ok(t) = ts_s.parse::<u64>()
            && is_timestamp_fresh(t, now_secs)
            && constant_time_eq(h_stored.as_bytes(), notice_hash.as_bytes())
            && constant_time_eq(
                compute_seen_entry_mac(&dk, &scope_hex, "drift-notice", &notice_hash, t).as_bytes(),
                mac.as_bytes(),
            )
        {
            return None;
        }
    }
    let mac = compute_seen_entry_mac(&dk, &scope_hex, "drift-notice", &notice_hash, now_secs);
    write_marker_atomic(
        &dir,
        &marker,
        &prefix,
        format!("{notice_hash}\t{now_secs}\t{mac}\n").as_bytes(),
        now_secs,
        now_nanos,
    );
    Some(notice)
}

/// Build a session-deduplicated `<cortex_context_<nonce>>` XML snapshot emitting only new or changed
/// UIDs per `(workspace, session, origin_trace)` within [`STATELESS_DEDUP_TTL_SECS`].
pub fn build_stateless_offline_xml_fallback_deduped(
    workspace_root: &Path,
    query: &str,
    session_key_opt: Option<&str>,
) -> StatelessFallbackOutcome {
    build_stateless_offline_xml_fallback_deduped_with_epoch(
        workspace_root,
        query,
        session_key_opt,
        None,
    )
}

/// Build a session- and compaction-epoch-deduplicated `<cortex_context_<nonce>>` XML snapshot
/// emitting only new or changed UIDs per `(workspace, session, origin_trace, compaction_epoch)`
/// within [`STATELESS_DEDUP_TTL_SECS`].
pub fn build_stateless_offline_xml_fallback_deduped_with_epoch(
    workspace_root: &Path,
    query: &str,
    session_key_opt: Option<&str>,
    compaction_epoch_opt: Option<&str>,
) -> StatelessFallbackOutcome {
    let Some(candidates) = collect_stateless_fallback_candidates(workspace_root, query) else {
        return StatelessFallbackOutcome::NoLocalSnapshot;
    };
    let Some(sid) = normalize_session_id(session_key_opt) else {
        return render_stateless_fallback_xml_with_report(candidates)
            .map_or(StatelessFallbackOutcome::NoLocalSnapshot, |(xml, _)| StatelessFallbackOutcome::Emit(xml));
    };

    let canonical_ws = fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
    let trace_opt = current_origin_trace_id();
    let scope_hex = compute_session_scope_hex_with_epoch(
        &canonical_ws,
        sid,
        trace_opt.as_deref(),
        compaction_epoch_opt,
    );
    let (now_secs, now_nanos) = current_unix_time();
    let euid = current_euid();
    let dedup_dir = resolve_private_dedup_dir(euid);
    let dedup_key = dedup_dir.as_deref().and_then(|d| load_or_create_dedup_key(d, euid));
    let prefix = format!("cortex-stateless-ctx-{}", &scope_hex[..24]);
    let marker = dedup_dir.as_ref().map(|d| d.join(format!("{prefix}.seen")));

    let mut seen: BTreeMap<String, (String, u64)> = BTreeMap::new();
    if let (Some(mp), Some(dk)) = (marker.as_ref(), dedup_key.as_ref())
        && let Some(raw) = read_verified_marker(mp, 48 * 1024, euid)
    {
        for line in raw.lines() {
            let mut p = line.split('\t');
            if let (Some(k), Some(h), Some(ts), Some(mac), None) = (p.next(), p.next(), p.next(), p.next(), p.next())
                && let Ok(t) = ts.trim().parse::<u64>()
                && is_timestamp_fresh(t, now_secs)
                && constant_time_eq(compute_seen_entry_mac(dk, &scope_hex, k, h, t).as_bytes(), mac.trim().as_bytes())
            {
                seen.insert(k.to_string(), (h.to_string(), t));
            }
        }
    }

    let (mut delta_items, mut delta_by_uid) = (Vec::new(), HashMap::new());
    for item in candidates {
        let (k, h) = compute_uid_key_and_hash(&canonical_ws, &item);
        if !seen.get(&k).is_some_and(|(sh, _)| constant_time_eq(sh.as_bytes(), h.as_bytes())) {
            delta_by_uid.insert(item.uid.clone(), (k, h));
            delta_items.push(item);
        }
    }
    if delta_items.is_empty() { return StatelessFallbackOutcome::AlreadyEmittedForSession; }

    let Some((rendered, rendered_active_uids)) = render_stateless_fallback_xml_with_report(delta_items) else {
        return StatelessFallbackOutcome::NoLocalSnapshot;
    };
    for uid in &rendered_active_uids {
        if let Some((k, h)) = delta_by_uid.get(uid) { seen.insert(k.clone(), (h.clone(), now_secs)); }
    }
    while seen.len() > MAX_TRACKED_UIDS_PER_SESSION {
        let Some(oldest) = seen.iter().min_by_key(|(_, (_, ts))| *ts).map(|(k, _)| k.clone()) else { break };
        seen.remove(&oldest);
    }
    if let (Some(dir), Some(mp), Some(dk)) = (dedup_dir.as_ref(), marker.as_ref(), dedup_key.as_ref()) {
        let payload: String = seen.iter().map(|(k, (h, ts))| {
            let mac = compute_seen_entry_mac(dk, &scope_hex, k, h, *ts);
            format!("{k}\t{h}\t{ts}\t{mac}\n")
        }).collect();
        write_marker_atomic(dir, mp, &prefix, payload.as_bytes(), now_secs, now_nanos);
    }
    StatelessFallbackOutcome::Emit(rendered)
}