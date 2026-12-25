//! User-private `0700` cross-process session delta deduplication & TTL-bounded offline notices (`D3`, `GAP-08`).

#![forbid(unsafe_code)]

use super::dedup_hash::{
    compute_grant_state_hash, compute_revoked_key_and_hash, compute_uid_key_and_hash,
};
use super::{
    StatelessCandidatesOutcome, build_policy_tamper_warning_xml,
    collect_stateless_fallback_candidates_mode, load_stateless_recall_grants_with_visibility,
    render_stateless_fallback_xml_with_report, workspace_has_cortex_markers,
};
use crate::harnesses::io_safe::{HARNESS_O_NOFOLLOW, HARNESS_O_NONBLOCK};
use crate::ipc::{constant_time_eq, current_euid};
use crate::xml_envelope::{ActiveGrantItem, RecallGrantsVisibility};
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
const DEDUP_PRUNE_INTERVAL_SECS: u64 = 60;
const TIMEOUT_CIRCUIT_BREAKER_WINDOW_SECS: u64 = 30;
const TIMEOUT_CIRCUIT_BREAKER_THRESHOLD: u32 = 2;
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

pub(super) fn normalize_session_id(opt: Option<&str>) -> Option<&str> {
    opt.map(str::trim).filter(|s| !s.is_empty())
}

pub(super) fn current_origin_trace_id() -> Option<String> {
    std::env::var("CORTEX_ORIGIN_TRACE_ID").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

pub(crate) fn current_unix_time() -> (u64, u32) {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()))
}

pub(crate) fn is_timestamp_fresh(stored_ts: u64, now_secs: u64) -> bool {
    stored_ts <= now_secs.saturating_add(CLOCK_SKEW_TOLERANCE_SECS)
        && now_secs.saturating_sub(stored_ts) < STATELESS_DEDUP_TTL_SECS
}

pub(super) fn normalize_compaction_epoch(opt: Option<&str>) -> Option<&str> {
    opt.map(str::trim).filter(|s| !s.is_empty())
}

pub(in crate::harnesses) fn compute_session_scope_hex_with_epoch(
    canonical_ws: &Path,
    sid: &str,
    origin_trace_opt: Option<&str>,
    compaction_epoch_opt: Option<&str>,
) -> String {
    let mut h = blake3::Hasher::new();
    let put = |hasher: &mut blake3::Hasher, bytes: &[u8]| {
        hasher.update(&(bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    };
    let put_opt = |hasher: &mut blake3::Hasher, opt: Option<&str>| match opt {
        Some(v) => {
            hasher.update(&[1u8]);
            put(hasher, v.as_bytes());
        }
        None => {
            hasher.update(&[0u8]);
        }
    };
    put(&mut h, canonical_ws.to_string_lossy().as_bytes());
    put(&mut h, sid.trim().as_bytes());
    put_opt(&mut h, origin_trace_opt.map(str::trim).filter(|s| !s.is_empty()));
    put_opt(&mut h, normalize_compaction_epoch(compaction_epoch_opt));
    h.finalize().to_hex().to_string()
}

pub(super) fn compute_session_scope_hex(canonical_ws: &Path, sid: &str, origin_trace_opt: Option<&str>) -> String {
    compute_session_scope_hex_with_epoch(canonical_ws, sid, origin_trace_opt, None)
}

pub(super) fn compute_seen_entry_mac(key: &[u8; 32], scope_hex: &str, k: &str, h: &str, ts: u64) -> String {
    let msg = format!("{scope_hex}\0{k}\0{h}\0{ts}");
    blake3::keyed_hash(key, msg.as_bytes()).to_hex().as_str()[..32].to_string()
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

pub(crate) fn resolve_private_dedup_dir(euid: u32) -> Option<PathBuf> {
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

pub(crate) fn load_or_create_dedup_key(dir: &Path, euid: u32) -> Option<[u8; 32]> {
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

pub(crate) fn read_verified_marker(path: &Path, max_bytes: u64, euid: u32) -> Option<String> {
    let f = OpenOptions::new().read(true).custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK).open(path).ok()?;
    let m = f.metadata().ok()?;
    if !m.file_type().is_file() || m.uid() != euid || (m.mode() & 0o077) != 0 || m.len() > max_bytes {
        return None;
    }
    let mut raw = String::new();
    f.take(max_bytes + 1).read_to_string(&mut raw).ok()?;
    (raw.len() as u64 <= max_bytes).then_some(raw)
}

fn maybe_prune_dedup_dir(dir: &Path, now_secs: u64) {
    let stamp = dir.join(".last_prune");
    if let Ok(meta) = fs::symlink_metadata(&stamp) && meta.file_type().is_file() {
        let last = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
        if last <= now_secs.saturating_add(CLOCK_SKEW_TOLERANCE_SECS)
            && now_secs.saturating_sub(last) < DEDUP_PRUNE_INTERVAL_SECS
        {
            return;
        }
    }
    let _ = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600)
        .custom_flags(HARNESS_O_NOFOLLOW).open(&stamp)
        .and_then(|mut f| f.write_all(format!("{now_secs}\n").as_bytes()));
    prune_dedup_dir(dir, now_secs);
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

pub(crate) fn write_marker_atomic(dir: &Path, target: &Path, prefix: &str, payload: &[u8], now_secs: u64, now_nanos: u32) {
    let seq = STATELESS_MARKER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".{prefix}.{}.{seq}.{now_nanos}.tmp", std::process::id()));
    let opened = OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(HARNESS_O_NOFOLLOW).open(&tmp);
    if let Ok(mut f) = opened {
        let ok = f.write_all(payload).is_ok();
        drop(f);
        if !ok || fs::rename(&tmp, target).is_err() { let _ = fs::remove_file(&tmp); }
        else { maybe_prune_dedup_dir(dir, now_secs); }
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

fn compute_drift_cache_key(ws: &Path) -> Option<String> {
    let lock_path = ws.join(crate::upgrade::MANIFEST_REL_PATH);
    let lock_stat = match fs::symlink_metadata(&lock_path) {
        Ok(m) if !m.file_type().is_symlink() && m.is_file() => format!(
            "{}:{}:{}:{}:{}:{}:{}",
            m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec()
        ),
        Err(e) if e.kind() == ErrorKind::NotFound => "absent".to_string(),
        _ => return None,
    };
    let mut h = blake3::Hasher::new();
    h.update(b"drift-cache-v1\0");
    h.update(crate::CORTEX_CLI_VERSION.as_bytes());
    h.update(b"\0");
    h.update(lock_stat.as_bytes());
    Some(h.finalize().to_hex().as_str()[..24].to_string())
}

/// Emit a passive once-per-session workspace template drift notice (HMAC-authenticated `0700`
/// dedup marker bounded by [`STATELESS_DEDUP_TTL_SECS`]) suggesting `cortex upgrade --dry-run`.
/// Caches both clean and drifted states keyed on `(binary_version, .cortex/managed.lock.json stat)`.
pub fn format_drift_notice_once_for_workspace(ws: &Path, session_key_opt: Option<&str>) -> Option<String> {
    let Some(sid) = normalize_session_id(session_key_opt) else {
        let notice = crate::upgrade::quick_drift_notice_line(ws)?;
        let notice_hash = blake3::hash(notice.as_bytes()).to_hex().as_str()[..24].to_string();
        static SEEN_DRIFT: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
        let key = format!("{}::{notice_hash}", ws.display());
        let mut guard = SEEN_DRIFT.get_or_init(|| Mutex::new(HashSet::new())).lock().unwrap_or_else(|e| e.into_inner());
        if guard.contains(&key) { return None; }
        if guard.len() >= 256 { guard.clear(); }
        guard.insert(key);
        return Some(notice);
    };
    let canonical_ws = fs::canonicalize(ws).unwrap_or_else(|_| ws.to_path_buf());
    let scope_hex = compute_session_scope_hex(&canonical_ws, sid, current_origin_trace_id().as_deref());
    let euid = current_euid();
    let dir_opt = resolve_private_dedup_dir(euid);
    let dk_opt = dir_opt.as_deref().and_then(|d| load_or_create_dedup_key(d, euid));
    let (now_secs, now_nanos) = current_unix_time();
    let prefix = format!("cortex-drift-notice-{}", &scope_hex[..24]);
    let marker_opt = dir_opt.as_ref().map(|d| d.join(format!("{prefix}.seen")));
    let cache_key_opt = compute_drift_cache_key(&canonical_ws);

    if let (Some(marker), Some(dk), Some(cache_key)) = (marker_opt.as_ref(), dk_opt.as_ref(), cache_key_opt.as_deref())
        && let Some(raw) = read_verified_marker(marker, 256, euid)
    {
        let mut p = raw.trim().split('\t');
        if let (Some(st), Some(ck), Some(ts_s), Some(mac), None) = (p.next(), p.next(), p.next(), p.next(), p.next())
            && let Ok(t) = ts_s.parse::<u64>()
            && is_timestamp_fresh(t, now_secs)
            && constant_time_eq(ck.as_bytes(), cache_key.as_bytes())
            && constant_time_eq(
                compute_seen_entry_mac(dk, &scope_hex, "drift-notice-v2", &format!("{st}:{ck}"), t).as_bytes(),
                mac.as_bytes(),
            )
        {
            return None;
        }
    }

    let notice_opt = crate::upgrade::quick_drift_notice_line(ws);
    if let (Some(dir), Some(marker), Some(dk), Some(cache_key)) =
        (dir_opt.as_deref(), marker_opt.as_ref(), dk_opt.as_ref(), cache_key_opt.as_deref())
    {
        let st = match notice_opt.as_deref() {
            Some(notice) => format!("drifted:{}", &blake3::hash(notice.as_bytes()).to_hex().as_str()[..24]),
            None => "clean".to_string(),
        };
        let mac = compute_seen_entry_mac(dk, &scope_hex, "drift-notice-v2", &format!("{st}:{cache_key}"), now_secs);
        write_marker_atomic(dir, marker, &prefix, format!("{st}\t{cache_key}\t{now_secs}\t{mac}\n").as_bytes(), now_secs, now_nanos);
    }
    notice_opt
}

fn timeout_cb_marker_scope(
    ws: &Path,
    session_key_opt: Option<&str>,
    query: &str,
) -> (String, String) {
    let sid = normalize_session_id(session_key_opt).unwrap_or("default-session");
    let canonical_ws = fs::canonicalize(ws).unwrap_or_else(|_| ws.to_path_buf());
    let base_scope = compute_session_scope_hex(&canonical_ws, sid, current_origin_trace_id().as_deref());
    let prompt_tag = blake3::hash(query.trim().as_bytes()).to_hex().as_str()[..16].to_string();
    let scope_hex = format!("{base_scope}:{prompt_tag}");
    let prefix = format!("cortex-timeout-cb-{}-{prompt_tag}", &base_scope[..16]);
    (scope_hex, prefix)
}

/// Return `true` when the `PreInvocation` timeout circuit breaker is currently tripped
/// (`>= 2` consecutive timeouts within `30 s`) for `(workspace, session, trace, prompt_hash)`.
pub fn is_timeout_circuit_open(ws: &Path, session_key_opt: Option<&str>, query: &str) -> bool {
    let (scope_hex, prefix) = timeout_cb_marker_scope(ws, session_key_opt, query);
    let euid = current_euid();
    let Some(dir) = resolve_private_dedup_dir(euid) else { return false };
    let Some(dk) = load_or_create_dedup_key(&dir, euid) else { return false };
    let (now_secs, _) = current_unix_time();
    let marker = dir.join(format!("{prefix}.seen"));
    let Some(raw) = read_verified_marker(&marker, 256, euid) else { return false };
    let mut p = raw.trim().split('\t');
    let (Some(cnt_s), Some(ts_s), Some(mac), None) = (p.next(), p.next(), p.next(), p.next()) else {
        return false;
    };
    let (Ok(cnt), Ok(prev_ts)) = (cnt_s.parse::<u32>(), ts_s.parse::<u64>()) else {
        return false;
    };
    cnt >= TIMEOUT_CIRCUIT_BREAKER_THRESHOLD
        && prev_ts <= now_secs.saturating_add(CLOCK_SKEW_TOLERANCE_SECS)
        && now_secs.saturating_sub(prev_ts) <= TIMEOUT_CIRCUIT_BREAKER_WINDOW_SECS
        && constant_time_eq(
            compute_seen_entry_mac(&dk, &scope_hex, "timeout-cb", cnt_s, prev_ts).as_bytes(),
            mac.as_bytes(),
        )
}

/// Clear the timeout circuit-breaker marker after a successful daemon recall.
pub fn reset_timeout_circuit_breaker(ws: &Path, session_key_opt: Option<&str>, query: &str) {
    let (_scope_hex, prefix) = timeout_cb_marker_scope(ws, session_key_opt, query);
    let euid = current_euid();
    let Some(dir) = resolve_private_dedup_dir(euid) else { return };
    let marker = dir.join(format!("{prefix}.seen"));
    let _ = fs::remove_file(marker);
}

/// Record a `PreInvocation` daemon IPC timeout in the `0700` HMAC-authenticated marker store and
/// return `true` once `>= 2` timeouts occur within a `30 s` window for `(workspace, session, trace, prompt_hash)`.
pub fn record_timeout_and_should_fallback(
    ws: &Path,
    session_key_opt: Option<&str>,
    query: &str,
) -> bool {
    let (scope_hex, prefix) = timeout_cb_marker_scope(ws, session_key_opt, query);
    let euid = current_euid();
    let Some(dir) = resolve_private_dedup_dir(euid) else { return false };
    let Some(dk) = load_or_create_dedup_key(&dir, euid) else { return false };
    let (now_secs, now_nanos) = current_unix_time();
    let marker = dir.join(format!("{prefix}.seen"));

    let mut count: u32 = 1;
    if let Some(raw) = read_verified_marker(&marker, 256, euid) {
        let mut p = raw.trim().split('\t');
        if let (Some(cnt_s), Some(ts_s), Some(mac), None) = (p.next(), p.next(), p.next(), p.next())
            && let (Ok(prev_cnt), Ok(prev_ts)) = (cnt_s.parse::<u32>(), ts_s.parse::<u64>())
            && prev_ts <= now_secs.saturating_add(CLOCK_SKEW_TOLERANCE_SECS)
            && now_secs.saturating_sub(prev_ts) <= TIMEOUT_CIRCUIT_BREAKER_WINDOW_SECS
            && constant_time_eq(compute_seen_entry_mac(&dk, &scope_hex, "timeout-cb", cnt_s, prev_ts).as_bytes(), mac.as_bytes())
        {
            count = prev_cnt.saturating_add(1);
        }
    }
    let cnt_str = count.to_string();
    let mac = compute_seen_entry_mac(&dk, &scope_hex, "timeout-cb", &cnt_str, now_secs);
    write_marker_atomic(&dir, &marker, &prefix, format!("{cnt_str}\t{now_secs}\t{mac}\n").as_bytes(), now_secs, now_nanos);
    count >= TIMEOUT_CIRCUIT_BREAKER_THRESHOLD
}

/// Return `true` at most once per `(workspace, session, origin_trace, code)` within
/// [`STATELESS_DEDUP_TTL_SECS`] so `BUILD_HASH_MISMATCH` / `VERSION_MISMATCH` notices never spam
/// stderr or standalone XML across repeated turns.
pub fn should_emit_mismatch_notice_once_for_workspace(
    ws: &Path,
    session_key_opt: Option<&str>,
    code: &str,
) -> bool {
    let code_clean = code.trim();
    if code_clean.is_empty() {
        return false;
    }
    let code_hash = blake3::hash(code_clean.as_bytes()).to_hex().as_str()[..24].to_string();
    let Some(sid) = normalize_session_id(session_key_opt) else {
        static SEEN_MISMATCH: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
        let key = format!("{}::{code_hash}", ws.display());
        let mut guard = SEEN_MISMATCH
            .get_or_init(|| Mutex::new(HashSet::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.contains(&key) {
            return false;
        }
        if guard.len() >= 256 {
            guard.clear();
        }
        guard.insert(key);
        return true;
    };
    let canonical_ws = fs::canonicalize(ws).unwrap_or_else(|_| ws.to_path_buf());
    let trace_opt = current_origin_trace_id();
    let scope_hex = compute_session_scope_hex(&canonical_ws, sid, trace_opt.as_deref());
    let euid = current_euid();
    let Some(dir) = resolve_private_dedup_dir(euid) else {
        return true;
    };
    let Some(dk) = load_or_create_dedup_key(&dir, euid) else {
        return true;
    };
    let (now_secs, now_nanos) = current_unix_time();
    let prefix = format!("cortex-mismatch-notice-{}", &scope_hex[..24]);
    let marker = dir.join(format!("{prefix}.seen"));
    if let Some(raw) = read_verified_marker(&marker, 256, euid) {
        let mut p = raw.trim().split('\t');
        if let (Some(h_stored), Some(ts_s), Some(mac), None) =
            (p.next(), p.next(), p.next(), p.next())
            && let Ok(t) = ts_s.parse::<u64>()
            && is_timestamp_fresh(t, now_secs)
            && constant_time_eq(h_stored.as_bytes(), code_hash.as_bytes())
            && constant_time_eq(
                compute_seen_entry_mac(&dk, &scope_hex, "mismatch-notice", &code_hash, t)
                    .as_bytes(),
                mac.as_bytes(),
            )
        {
            return false;
        }
    }
    let mac = compute_seen_entry_mac(&dk, &scope_hex, "mismatch-notice", &code_hash, now_secs);
    write_marker_atomic(
        &dir,
        &marker,
        &prefix,
        format!("{code_hash}\t{now_secs}\t{mac}\n").as_bytes(),
        now_secs,
        now_nanos,
    );
    true
}

pub fn build_stateless_offline_xml_fallback_deduped(
    workspace_root: &Path,
    query: &str,
    session_key_opt: Option<&str>,
) -> StatelessFallbackOutcome {
    build_stateless_offline_xml_fallback_deduped_inner(
        workspace_root, query, session_key_opt, None, None, None, None, None, false,
    )
}

pub fn build_stateless_offline_xml_fallback_deduped_with_epoch(
    workspace_root: &Path,
    query: &str,
    session_key_opt: Option<&str>,
    compaction_epoch_opt: Option<&str>,
) -> StatelessFallbackOutcome {
    build_stateless_offline_xml_fallback_deduped_inner(
        workspace_root, query, session_key_opt, compaction_epoch_opt, None, None, None, None, false,
    )
}

pub(super) fn build_stateless_offline_xml_fallback_deduped_mode(
    workspace_root: &Path,
    query: &str,
    session_key_opt: Option<&str>,
    compaction_epoch_opt: Option<&str>,
    bootstrap_mode: bool,
) -> StatelessFallbackOutcome {
    build_stateless_offline_xml_fallback_deduped_inner(
        workspace_root, query, session_key_opt, compaction_epoch_opt, None, None, None, None,
        bootstrap_mode,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_stateless_offline_xml_fallback_deduped_with_overrides(
    workspace_root: &Path,
    query: &str,
    session_key_opt: Option<&str>,
    compaction_epoch_opt: Option<&str>,
    grants_dir_override: Option<&Path>,
    home_override: Option<&Path>,
    origin_trace_override: Option<&str>,
    now_secs_override: Option<u64>,
) -> StatelessFallbackOutcome {
    build_stateless_offline_xml_fallback_deduped_inner(
        workspace_root, query, session_key_opt, compaction_epoch_opt, grants_dir_override,
        home_override, origin_trace_override, now_secs_override, false,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_stateless_offline_xml_fallback_deduped_inner(
    workspace_root: &Path,
    query: &str,
    session_key_opt: Option<&str>,
    compaction_epoch_opt: Option<&str>,
    grants_dir_override: Option<&Path>,
    home_override: Option<&Path>,
    origin_trace_override: Option<&str>,
    now_secs_override: Option<u64>,
    bootstrap_mode: bool,
) -> StatelessFallbackOutcome {
    let (node_candidates, revoked_candidates) =
        match collect_stateless_fallback_candidates_mode(workspace_root, query, bootstrap_mode) {
        StatelessCandidatesOutcome::PolicyTamper(reason) => {
            return StatelessFallbackOutcome::Emit(build_policy_tamper_warning_xml(&reason));
        }
        StatelessCandidatesOutcome::StrictlyLocalSuppressed => {
            return StatelessFallbackOutcome::Emit(
                crate::commands::hooks_common::build_strictly_local_suppressed_notice_xml(),
            );
        }
        StatelessCandidatesOutcome::Ready { active, revoked } => (active, revoked),
        StatelessCandidatesOutcome::Empty => (Vec::new(), Vec::new()),
    };
    let (wall_secs, now_nanos) = current_unix_time();
    let now_secs = now_secs_override.unwrap_or(wall_secs);
    let sid_opt = normalize_session_id(session_key_opt);
    let (grants_visibility, resolved_trace_opt, loaded_grants) =
        load_stateless_recall_grants_with_visibility(
            workspace_root,
            sid_opt,
            now_secs,
            grants_dir_override,
            home_override,
            origin_trace_override,
        );
    let grants_visible = grants_visibility != RecallGrantsVisibility::None;

    let Some(sid) = sid_opt else {
        if node_candidates.is_empty() && revoked_candidates.is_empty() && loaded_grants.active.is_empty() {
            return StatelessFallbackOutcome::NoLocalSnapshot;
        }
        return render_stateless_fallback_xml_with_report(
            node_candidates,
            revoked_candidates,
            loaded_grants.active,
            query,
            bootstrap_mode,
        )
            .map_or(StatelessFallbackOutcome::NoLocalSnapshot, |(xml, _, _, _)| {
                StatelessFallbackOutcome::Emit(xml)
            });
    };

    let canonical_ws = fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
    let trace_opt = resolved_trace_opt.or_else(current_origin_trace_id);
    let scope_hex = compute_session_scope_hex_with_epoch(
        &canonical_ws,
        sid,
        trace_opt.as_deref(),
        compaction_epoch_opt,
    );
    let euid = current_euid();
    let dedup_dir = if let Some(ch) = grants_dir_override.and_then(|g| g.parent()) {
        ensure_private_dedup_chain(ch, &["run", "dedup"], euid).ok()
    } else {
        resolve_private_dedup_dir(euid)
    };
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

    let has_seen_active_grants = grants_visible
        && seen
            .iter()
            .any(|(k, (h, _))| k.starts_with("grt:") && h.starts_with("active:"));

    if node_candidates.is_empty()
        && revoked_candidates.is_empty()
        && loaded_grants.active.is_empty()
        && !has_seen_active_grants
    {
        return StatelessFallbackOutcome::NoLocalSnapshot;
    }

    let (mut delta_items, mut delta_by_uid) = (Vec::new(), HashMap::new());
    for item in node_candidates {
        let (k, h) = compute_uid_key_and_hash(&canonical_ws, &item);
        if !seen.get(&k).is_some_and(|(sh, _)| constant_time_eq(sh.as_bytes(), h.as_bytes())) {
            delta_by_uid.insert(item.uid.clone(), (k, h));
            delta_items.push(item);
        }
    }
    let (mut delta_revoked, mut delta_revoked_by_uid) = (Vec::new(), HashMap::new());
    for item in revoked_candidates {
        let (k, h) = compute_revoked_key_and_hash(&canonical_ws, &item);
        if !seen.get(&k).is_some_and(|(sh, _)| constant_time_eq(sh.as_bytes(), h.as_bytes())) {
            delta_revoked_by_uid.insert(item.uid.clone(), (k, h));
            delta_revoked.push(item);
        }
    }

    let mut delta_grants: Vec<ActiveGrantItem> = Vec::new();
    let mut delta_grant_states: HashMap<String, (String, String)> = HashMap::new();
    if grants_visible {
        let mut active_ids: HashSet<String> = HashSet::with_capacity(loaded_grants.active.len());
        for g in loaded_grants.active {
            active_ids.insert(g.grant_id.clone());
            let k = format!("grt:{}", g.grant_id);
            let h = format!("active:{}", compute_grant_state_hash(&canonical_ws, &g));
            if !seen
                .get(&k)
                .is_some_and(|(sh, _)| constant_time_eq(sh.as_bytes(), h.as_bytes()))
            {
                delta_grant_states.insert(g.grant_id.clone(), (k, h));
                delta_grants.push(g);
            }
        }
        let mut ended_gids: Vec<String> = seen
            .iter()
            .filter_map(|(k, (sh, _))| {
                let gid = k.strip_prefix("grt:")?;
                (sh.starts_with("active:") && !active_ids.contains(gid)).then(|| gid.to_string())
            })
            .collect();
        ended_gids.sort();
        for gid in ended_gids {
            let ended_item = if let Some(inactive) = loaded_grants.inactive.get(&gid) {
                inactive.clone()
            } else {
                ActiveGrantItem {
                    grant_id: gid.clone(),
                    tier: "2a".to_string(),
                    cap: "unknown".to_string(),
                    scope: "(revoked)".to_string(),
                    mode: "unknown".to_string(),
                    expires_at: None,
                    status: "revoked".to_string(),
                    allow_subagents: grants_visibility
                        == RecallGrantsVisibility::SubagentReadOnlyOnly,
                }
            };
            let k = format!("grt:{gid}");
            let h = format!("ended:{}", compute_grant_state_hash(&canonical_ws, &ended_item));
            delta_grant_states.insert(gid, (k, h));
            delta_grants.push(ended_item);
        }
    }

    if delta_items.is_empty() && delta_revoked.is_empty() && delta_grants.is_empty() {
        return StatelessFallbackOutcome::AlreadyEmittedForSession;
    }

    let Some((rendered, rendered_active_uids, rendered_revoked_uids, rendered_grant_ids)) =
        render_stateless_fallback_xml_with_report(
            delta_items,
            delta_revoked,
            delta_grants,
            query,
            bootstrap_mode,
        )
    else {
        return if has_seen_active_grants {
            StatelessFallbackOutcome::AlreadyEmittedForSession
        } else {
            StatelessFallbackOutcome::NoLocalSnapshot
        };
    };
    for uid in &rendered_active_uids {
        if let Some((k, h)) = delta_by_uid.get(uid) {
            seen.insert(k.clone(), (h.clone(), now_secs));
        }
    }
    for uid in &rendered_revoked_uids {
        if let Some((k, h)) = delta_revoked_by_uid.get(uid) {
            seen.insert(k.clone(), (h.clone(), now_secs));
        }
    }
    for gid in &rendered_grant_ids {
        if let Some((k, h)) = delta_grant_states.get(gid) {
            seen.insert(k.clone(), (h.clone(), now_secs));
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::step_fast_path::{
        check_pre_invocation_step_fast_path_in_dir, commit_pre_invocation_step_fast_path_in_dir,
        evaluate_pre_invocation_step_fast_path_in_dir, StepFastPathDecision, StepFastPathInput,
    };
    use cortex_core::grants::{
        GrantCapability, GrantDuration, GrantTarget, GrantTier, format_unix_to_rfc3339_utc,
    };

    #[test]
    fn offline_stateless_grants_emit_without_adrs_dedup_delta_compaction_and_subagent_wall() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-offline-grt-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let cortex_home = home.join(".cortex");
        let grants_dir = cortex_home.join("grants");
        let ws = base.join("repo");
        fs::create_dir_all(ws.join(".github/workflows")).unwrap();
        fs::write(ws.join(".github/workflows/deploy.yml"), "name: deploy\n").unwrap();
        fs::write(ws.join(".github/workflows/ci.yml"), "name: ci\n").unwrap();

        let ws_ns = super::super::resolve_workspace_namespace_readonly(&ws);
        let (now, _) = current_unix_time();

        let c_script = crate::grants::classify_target_for_workspace(
            ".github/workflows/deploy.yml",
            &ws,
            Some(&home),
            Some(&cortex_home),
        )
        .unwrap();
        let c_ci = crate::grants::classify_target_for_workspace(
            ".github/workflows/ci.yml",
            &ws,
            Some(&home),
            Some(&cortex_home),
        )
        .unwrap();

        let g_once = crate::grants::mint_grant_into_store(
            &grants_dir,
            None,
            &ws_ns,
            None,
            GrantTier::Tier2Grantable,
            GrantCapability::FsWrite,
            GrantTarget::Path {
                canonical_path: c_script.canonical_path.clone(),
                recursive: false,
                anchor_ancestor: None,
                rel_tail: None,
            },
            GrantDuration::Once { max_idle_secs: 600 },
            "OFFLINE_REASON_MUST_NOT_LEAK",
            "human_tty_pin",
            Some(now + 600),
            Some(format_unix_to_rfc3339_utc(now + 600)),
            now,
        )
        .unwrap();

        let g_ttl = crate::grants::mint_grant_into_store(
            &grants_dir,
            None,
            &ws_ns,
            None,
            GrantTier::Tier2Grantable,
            GrantCapability::FsRead,
            GrantTarget::Path {
                canonical_path: c_ci.canonical_path.clone(),
                recursive: false,
                anchor_ancestor: None,
                rel_tail: None,
            },
            GrantDuration::Ttl { ttl_secs: 1800 },
            "TTL_REASON_MUST_NOT_LEAK",
            "human_tty_pin",
            Some(now + 1800),
            Some(format_unix_to_rfc3339_utc(now + 1800)),
            now,
        )
        .unwrap();

        let sess = "sess-offline-grt-1";

        // Subagent MUST NEVER receive grants (with no constitution/ADRs -> NoLocalSnapshot).
        let sub_out = build_stateless_offline_xml_fallback_deduped_with_overrides(
            &ws,
            "deploy",
            Some(sess),
            None,
            Some(&grants_dir),
            Some(&home),
            Some("trace-sub-offline"),
            Some(now + 1),
        );
        assert_eq!(sub_out, StatelessFallbackOutcome::NoLocalSnapshot);

        // Turn 1 (no constitution/ADRs, 2 active grants): emits both!
        let t1 = build_stateless_offline_xml_fallback_deduped_with_overrides(
            &ws,
            "deploy",
            Some(sess),
            None,
            Some(&grants_dir),
            Some(&home),
            None,
            Some(now + 2),
        );
        let xml1 = match t1 {
            StatelessFallbackOutcome::Emit(x) => x,
            other => panic!("expected Emit on Turn 1, got {other:?}"),
        };
        assert!(xml1.contains("<active_grants>"));
        assert!(xml1.contains(&g_once.grant_id));
        assert!(xml1.contains(&g_ttl.grant_id));
        assert!(!xml1.contains("OFFLINE_REASON_MUST_NOT_LEAK"));
        assert!(!xml1.contains("TTL_REASON_MUST_NOT_LEAK"));

        // Verify `grt:<id>` entries are persisted in the HMAC `.seen` file.
        let dedup_dir = cortex_home.join("run/dedup");
        let canonical_ws = fs::canonicalize(&ws).unwrap();
        let scope0 = compute_session_scope_hex_with_epoch(&canonical_ws, sess, None, None);
        let seen_raw = fs::read_to_string(
            dedup_dir.join(format!("cortex-stateless-ctx-{}.seen", &scope0[..24])),
        )
        .expect("read .seen");
        assert!(seen_raw.contains(&format!("grt:{}", g_once.grant_id)));
        assert!(seen_raw.contains(&format!("grt:{}", g_ttl.grant_id)));

        // Turn 2: unchanged -> suppressed!
        let t2 = build_stateless_offline_xml_fallback_deduped_with_overrides(
            &ws,
            "deploy",
            Some(sess),
            None,
            Some(&grants_dir),
            Some(&home),
            None,
            Some(now + 3),
        );
        assert_eq!(t2, StatelessFallbackOutcome::AlreadyEmittedForSession);

        // Consume `g_once` -> Turn 3 emits one-shot `"consumed"` delta ONLY for `g_once`!
        let req = crate::grants::BatchGrantRequirement::Path {
            canonical_path: c_script.canonical_path,
            workspace_rel_path: c_script.workspace_rel_path,
            tier: GrantTier::Tier2Grantable,
            capability: GrantCapability::FsWrite,
        };
        let dec = crate::grants::check_and_consume_grants_for_batch(
            &grants_dir,
            &ws,
            &ws_ns,
            None,
            None,
            &[req],
            now + 4,
        );
        assert!(matches!(dec, crate::grants::BatchGrantDecision::Allowed { .. }));

        let t3 = build_stateless_offline_xml_fallback_deduped_with_overrides(
            &ws,
            "deploy",
            Some(sess),
            None,
            Some(&grants_dir),
            Some(&home),
            None,
            Some(now + 5),
        );
        let xml3 = match t3 {
            StatelessFallbackOutcome::Emit(x) => x,
            other => panic!("expected Emit delta on Turn 3, got {other:?}"),
        };
        assert!(xml3.contains(&g_once.grant_id));
        assert!(xml3.contains("status=\"consumed\""));
        assert!(!xml3.contains(&g_ttl.grant_id));

        // Turn 4: delta already delivered -> suppressed!
        let t4 = build_stateless_offline_xml_fallback_deduped_with_overrides(
            &ws,
            "deploy",
            Some(sess),
            None,
            Some(&grants_dir),
            Some(&home),
            None,
            Some(now + 6),
        );
        assert_eq!(t4, StatelessFallbackOutcome::AlreadyEmittedForSession);

        // Turn 5: compaction_epoch increment -> re-emits active `g_ttl`, omits consumed `g_once`!
        let t5 = build_stateless_offline_xml_fallback_deduped_with_overrides(
            &ws,
            "deploy",
            Some(sess),
            Some("count=1"),
            Some(&grants_dir),
            Some(&home),
            None,
            Some(now + 7),
        );
        let xml5 = match t5 {
            StatelessFallbackOutcome::Emit(x) => x,
            other => panic!("expected Emit after compaction_epoch bump, got {other:?}"),
        };
        assert!(xml5.contains(&g_ttl.grant_id));
        assert!(xml5.contains("status=\"active\""));
        assert!(!xml5.contains(&g_once.grant_id));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn wave1_antigravity_step_fast_path_skips_unchanged_steps_and_detects_prompt_change_and_reset() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-step-fp-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let dedup_dir = base.join("dedup");
        let ws = base.join("repo");
        fs::create_dir_all(&ws).unwrap();
        DirBuilder::new().mode(0o700).recursive(true).create(&dedup_dir).unwrap();
        let _ = fs::set_permissions(&dedup_dir, fs::Permissions::from_mode(0o700));
        let euid = current_euid();
        let (now, _) = current_unix_time();
        let sess = Some("conv-agy-step-1");

        // 1. Step 1 (Turn 1) -> RunRecall
        assert_eq!(
            evaluate_pre_invocation_step_fast_path_in_dir(
                &dedup_dir,
                euid,
                &StepFastPathInput {
                    ws: &ws,
                    session_id_opt: sess,
                    invocation_num_opt: Some(1),
                    query: "audit hooks security",
                    compaction_epoch_opt: None,
                    active_paths: &[],
                },
                now,
                1,
            ),
            StepFastPathDecision::RunRecall { implicit_reset_epoch: None }
        );

        // 2. Step 2 (same Turn 1 prompt, both inv_num==1 and inv_num==2) -> SkipUnchangedStep (DF-J)!
        assert_eq!(
            evaluate_pre_invocation_step_fast_path_in_dir(
                &dedup_dir,
                euid,
                &StepFastPathInput {
                    ws: &ws,
                    session_id_opt: sess,
                    invocation_num_opt: Some(1),
                    query: "audit hooks security",
                    compaction_epoch_opt: None,
                    active_paths: &[],
                },
                now + 1,
                2,
            ),
            StepFastPathDecision::SkipUnchangedStep
        );
        assert_eq!(
            evaluate_pre_invocation_step_fast_path_in_dir(
                &dedup_dir,
                euid,
                &StepFastPathInput {
                    ws: &ws,
                    session_id_opt: sess,
                    invocation_num_opt: Some(2),
                    query: "audit hooks security",
                    compaction_epoch_opt: None,
                    active_paths: &[],
                },
                now + 1,
                3,
            ),
            StepFastPathDecision::SkipUnchangedStep
        );

        // 3. Step 3 (new Turn 2 prompt) -> RunRecall!
        assert_eq!(
            evaluate_pre_invocation_step_fast_path_in_dir(
                &dedup_dir,
                euid,
                &StepFastPathInput {
                    ws: &ws,
                    session_id_opt: sess,
                    invocation_num_opt: Some(3),
                    query: "start wave 1 roadmap",
                    compaction_epoch_opt: None,
                    active_paths: &[],
                },
                now + 2,
                3,
            ),
            StepFastPathDecision::RunRecall { implicit_reset_epoch: None }
        );

        // 4. Step 4 (same Turn 2 prompt) -> SkipUnchangedStep!
        assert_eq!(
            evaluate_pre_invocation_step_fast_path_in_dir(
                &dedup_dir,
                euid,
                &StepFastPathInput {
                    ws: &ws,
                    session_id_opt: sess,
                    invocation_num_opt: Some(4),
                    query: "start wave 1 roadmap",
                    compaction_epoch_opt: None,
                    active_paths: &[],
                },
                now + 3,
                4,
            ),
            StepFastPathDecision::SkipUnchangedStep
        );

        // 5. Explicit new active_paths forces RunRecall even with same prompt, while repeating
        //    the identical active_paths on the next step skips cleanly (`DF-O`).
        let ap = ["crates/cortex-core/src/retrieval.rs".to_string()];
        assert_eq!(
            evaluate_pre_invocation_step_fast_path_in_dir(
                &dedup_dir,
                euid,
                &StepFastPathInput {
                    ws: &ws,
                    session_id_opt: sess,
                    invocation_num_opt: Some(5),
                    query: "start wave 1 roadmap",
                    compaction_epoch_opt: None,
                    active_paths: &ap,
                },
                now + 4,
                5,
            ),
            StepFastPathDecision::RunRecall { implicit_reset_epoch: None }
        );
        assert_eq!(
            evaluate_pre_invocation_step_fast_path_in_dir(
                &dedup_dir,
                euid,
                &StepFastPathInput {
                    ws: &ws,
                    session_id_opt: sess,
                    invocation_num_opt: Some(6),
                    query: "start wave 1 roadmap",
                    compaction_epoch_opt: None,
                    active_paths: &ap,
                },
                now + 4,
                6,
            ),
            StepFastPathDecision::SkipUnchangedStep
        );

        // 6. Reactive background-task wakeup where `invocationNum` restarts (`6 -> 1`) on the SAME
        //    prompt + active_paths must STILL SkipUnchangedStep (no false `inv-reset` nonce churn, `DF-O`)!
        assert_eq!(
            evaluate_pre_invocation_step_fast_path_in_dir(
                &dedup_dir,
                euid,
                &StepFastPathInput {
                    ws: &ws,
                    session_id_opt: sess,
                    invocation_num_opt: Some(1),
                    query: "start wave 1 roadmap",
                    compaction_epoch_opt: None,
                    active_paths: &ap,
                },
                now + 5,
                7,
            ),
            StepFastPathDecision::SkipUnchangedStep
        );

        // 7. New user turn with absent or 0-based `invocationNum` records `(0, prompt_hash)` so
        //    Step 2 (`invocationNum: Some(1)`) skips cleanly without rotating the session nonce (`DF-O`)!
        assert_eq!(
            evaluate_pre_invocation_step_fast_path_in_dir(
                &dedup_dir,
                euid,
                &StepFastPathInput {
                    ws: &ws,
                    session_id_opt: sess,
                    invocation_num_opt: None,
                    query: "okey continue wave 4",
                    compaction_epoch_opt: None,
                    active_paths: &[],
                },
                now + 6,
                8,
            ),
            StepFastPathDecision::RunRecall { implicit_reset_epoch: None }
        );
        assert_eq!(
            evaluate_pre_invocation_step_fast_path_in_dir(
                &dedup_dir,
                euid,
                &StepFastPathInput {
                    ws: &ws,
                    session_id_opt: sess,
                    invocation_num_opt: Some(1),
                    query: "okey continue wave 4",
                    compaction_epoch_opt: None,
                    active_paths: &[],
                },
                now + 7,
                9,
            ),
            StepFastPathDecision::SkipUnchangedStep
        );

        // 8. Explicit compaction epoch STILL forces RunRecall cleanly!
        assert_eq!(
            evaluate_pre_invocation_step_fast_path_in_dir(
                &dedup_dir,
                euid,
                &StepFastPathInput {
                    ws: &ws,
                    session_id_opt: sess,
                    invocation_num_opt: Some(1),
                    query: "okey continue wave 4",
                    compaction_epoch_opt: Some("epoch=2"),
                    active_paths: &[],
                },
                now + 8,
                10,
            ),
            StepFastPathDecision::RunRecall { implicit_reset_epoch: None }
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn step1_deferred_commit_prevents_killed_step1_from_poisoning_step2() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-step1-defer-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let dedup_dir = base.join("dedup");
        let ws = base.join("repo");
        fs::create_dir_all(&ws).unwrap();
        DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&dedup_dir)
            .unwrap();
        let _ = fs::set_permissions(&dedup_dir, fs::Permissions::from_mode(0o700));
        let euid = current_euid();
        let (now, _) = current_unix_time();
        let sess = Some("conv-step1-defer");

        // 1. Step 1 checks (returns RunRecall) and is killed before committing `.seen`.
        let step1 = StepFastPathInput {
            ws: &ws,
            session_id_opt: sess,
            invocation_num_opt: None,
            query: "Default code symbol indexing visibility to public",
            compaction_epoch_opt: None,
            active_paths: &[],
        };
        assert_eq!(
            check_pre_invocation_step_fast_path_in_dir(&dedup_dir, euid, &step1, now),
            StepFastPathDecision::RunRecall {
                implicit_reset_epoch: None
            }
        );

        // 2. Step 2 with the exact same prompt MUST STILL run recall (not poisoned into skip!).
        let step2 = StepFastPathInput {
            ws: &ws,
            session_id_opt: sess,
            invocation_num_opt: Some(1),
            query: "Default code symbol indexing visibility to public",
            compaction_epoch_opt: None,
            active_paths: &[],
        };
        assert_eq!(
            check_pre_invocation_step_fast_path_in_dir(&dedup_dir, euid, &step2, now + 1),
            StepFastPathDecision::RunRecall {
                implicit_reset_epoch: None
            }
        );

        // 3. After Step 2 completes and commits `.seen`, Step 3 skips cleanly!
        commit_pre_invocation_step_fast_path_in_dir(&dedup_dir, euid, &step2, now + 1, 1);
        let step3 = StepFastPathInput {
            ws: &ws,
            session_id_opt: sess,
            invocation_num_opt: Some(2),
            query: "Default code symbol indexing visibility to public",
            compaction_epoch_opt: None,
            active_paths: &[],
        };
        assert_eq!(
            check_pre_invocation_step_fast_path_in_dir(&dedup_dir, euid, &step3, now + 2),
            StepFastPathDecision::SkipUnchangedStep
        );

        // 4. Persistent compaction counter (`count=1`): runs once on bump, then skips on Step 2!
        let c1_s1 = StepFastPathInput {
            ws: &ws,
            session_id_opt: sess,
            invocation_num_opt: Some(3),
            query: "Default code symbol indexing visibility to public",
            compaction_epoch_opt: Some("count=1"),
            active_paths: &[],
        };
        assert_eq!(
            check_pre_invocation_step_fast_path_in_dir(&dedup_dir, euid, &c1_s1, now + 3),
            StepFastPathDecision::RunRecall {
                implicit_reset_epoch: None
            }
        );
        commit_pre_invocation_step_fast_path_in_dir(&dedup_dir, euid, &c1_s1, now + 3, 2);
        let c1_s2 = StepFastPathInput {
            invocation_num_opt: Some(4),
            ..c1_s1
        };
        assert_eq!(
            check_pre_invocation_step_fast_path_in_dir(&dedup_dir, euid, &c1_s2, now + 4),
            StepFastPathDecision::SkipUnchangedStep
        );

        // 5. One-shot `reset=1` invalidates prior marker immediately so a killed post-compaction
        //    recall can never fall back to skipping via a stale pre-compaction `.seen` marker!
        let reset_step = StepFastPathInput {
            ws: &ws,
            session_id_opt: sess,
            invocation_num_opt: Some(5),
            query: "Default code symbol indexing visibility to public",
            compaction_epoch_opt: Some("reset=1"),
            active_paths: &[],
        };
        assert_eq!(
            check_pre_invocation_step_fast_path_in_dir(&dedup_dir, euid, &reset_step, now + 5),
            StepFastPathDecision::RunRecall {
                implicit_reset_epoch: None
            }
        );
        // Simulate killed reset step (no commit); next step with `None` MUST still run recall!
        let after_killed_reset = StepFastPathInput {
            ws: &ws,
            session_id_opt: sess,
            invocation_num_opt: Some(6),
            query: "Default code symbol indexing visibility to public",
            compaction_epoch_opt: None,
            active_paths: &[],
        };
        assert_eq!(
            check_pre_invocation_step_fast_path_in_dir(
                &dedup_dir,
                euid,
                &after_killed_reset,
                now + 6
            ),
            StepFastPathDecision::RunRecall {
                implicit_reset_epoch: None
            }
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn adr0027_offline_dedup_subagent_visibility_delta_and_unverified_orphan_isolation() {
        use cortex_core::grants::{
            ActiveGrant, GRANT_STORE_SCHEMA_VERSION, GrantStatus, GrantStoreSnapshot,
        };

        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-offline-vis-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let cortex_home = base.join("cortex_home");
        let grants_dir = cortex_home.join("grants");
        let workspace = base.join("repo");
        fs::create_dir_all(workspace.join(".github/workflows")).unwrap();
        fs::create_dir_all(&home).unwrap();
        fs::write(
            workspace.join(".github/workflows/sub-ro.yml"),
            "name: sub\n",
        )
        .unwrap();
        fs::write(
            workspace.join(".github/workflows/parent-wr.yml"),
            "name: parent\n",
        )
        .unwrap();

        let ws_ns = super::super::resolve_workspace_namespace_readonly(&workspace);
        let (now, _) = current_unix_time();
        let sub_cls = crate::grants::classify_target_for_workspace(
            ".github/workflows/sub-ro.yml",
            &workspace,
            Some(&home),
            Some(&cortex_home),
        )
        .unwrap();
        let parent_cls = crate::grants::classify_target_for_workspace(
            ".github/workflows/parent-wr.yml",
            &workspace,
            Some(&home),
            Some(&cortex_home),
        )
        .unwrap();

        let mut snap = GrantStoreSnapshot {
            schema_version: GRANT_STORE_SCHEMA_VERSION,
            workspace_ns: ws_ns.clone(),
            store_generation: 0,
            updated_at: format_unix_to_rfc3339_utc(now),
            grants: vec![
                ActiveGrant {
                    grant_id: "GRT-OFF-SUB-RO".to_string(),
                    request_id: None,
                    workspace_ns: ws_ns.clone(),
                    tier: GrantTier::Tier2Grantable,
                    capability: GrantCapability::FsRead,
                    target: GrantTarget::Path {
                        canonical_path: sub_cls.canonical_path,
                        recursive: false,
                        anchor_ancestor: None,
                        rel_tail: None,
                    },
                    duration: GrantDuration::Ttl { ttl_secs: 1800 },
                    status: GrantStatus::Active,
                    reason: "OFFLINE_SUB_REASON_DO_NOT_LEAK".to_string(),
                    approved_by: "human_tty_pin".to_string(),
                    created_at: format_unix_to_rfc3339_utc(now),
                    created_at_unix: now,
                    expires_at: Some(format_unix_to_rfc3339_utc(now + 1800)),
                    expires_at_unix: Some(now + 1800),
                    consumed_at: None,
                    revoked_at: None,
                    use_count: 0,
                    allow_subagents: true,
                    mac_hex: String::new(),
                },
                ActiveGrant {
                    grant_id: "GRT-OFF-PARENT-WR".to_string(),
                    request_id: None,
                    workspace_ns: ws_ns.clone(),
                    tier: GrantTier::Tier2Grantable,
                    capability: GrantCapability::FsWrite,
                    target: GrantTarget::Path {
                        canonical_path: parent_cls.canonical_path,
                        recursive: false,
                        anchor_ancestor: None,
                        rel_tail: None,
                    },
                    duration: GrantDuration::Once { max_idle_secs: 600 },
                    status: GrantStatus::Active,
                    reason: "OFFLINE_PARENT_REASON_DO_NOT_LEAK".to_string(),
                    approved_by: "human_tty_pin".to_string(),
                    created_at: format_unix_to_rfc3339_utc(now),
                    created_at_unix: now,
                    expires_at: Some(format_unix_to_rfc3339_utc(now + 600)),
                    expires_at_unix: Some(now + 600),
                    consumed_at: None,
                    revoked_at: None,
                    use_count: 0,
                    allow_subagents: false,
                    mac_hex: String::new(),
                },
            ],
            revoked_tombstones: Vec::new(),
            store_mac_hex: String::new(),
        };
        {
            let _lock = crate::grants::acquire_grants_lock(&grants_dir).unwrap();
            let key = crate::grants::load_or_create_grants_key(&grants_dir).unwrap();
            crate::grants::save_verified_workspace_grants_locked(&grants_dir, &key, &mut snap)
                .unwrap();
        }

        // 1. Unverified orphan (`__unverified_ancestry__:*`) MUST receive 0 grants!
        let orphan_out = build_stateless_offline_xml_fallback_deduped_with_overrides(
            &workspace,
            "workflow",
            Some("sess-off-vis"),
            None,
            Some(&grants_dir),
            Some(&home),
            Some("__unverified_ancestry__:pid1_untrusted"),
            Some(now + 1),
        );
        assert_eq!(orphan_out, StatelessFallbackOutcome::NoLocalSnapshot);

        // 2. Real subagent sees ONLY `GRT-OFF-SUB-RO` on Turn 1, suppresses on Turn 2, ignores
        //    parent revocation, and receives one-shot `"revoked"` delta on subagent grant revocation.
        let sub_t1 = build_stateless_offline_xml_fallback_deduped_with_overrides(
            &workspace,
            "workflow",
            Some("sess-off-vis"),
            None,
            Some(&grants_dir),
            Some(&home),
            Some("trace-sub-off-vis"),
            Some(now + 2),
        );
        let sub_xml1 = match sub_t1 {
            StatelessFallbackOutcome::Emit(xml) => xml,
            other => panic!("expected Emit for subagent Turn 1, got {other:?}"),
        };
        assert!(sub_xml1.contains("GRT-OFF-SUB-RO"));
        assert!(!sub_xml1.contains("GRT-OFF-PARENT-WR"));
        assert!(!sub_xml1.contains("OFFLINE_SUB_REASON_DO_NOT_LEAK"));
        assert!(!sub_xml1.contains("OFFLINE_PARENT_REASON_DO_NOT_LEAK"));

        let sub_t2 = build_stateless_offline_xml_fallback_deduped_with_overrides(
            &workspace,
            "workflow",
            Some("sess-off-vis"),
            None,
            Some(&grants_dir),
            Some(&home),
            Some("trace-sub-off-vis"),
            Some(now + 3),
        );
        assert_eq!(sub_t2, StatelessFallbackOutcome::AlreadyEmittedForSession);

        crate::grants::revoke_grants_in_store(
            &grants_dir,
            None,
            &ws_ns,
            Some("GRT-OFF-PARENT-WR"),
            false,
            "human_tty_pin",
            now + 4,
        )
        .unwrap();
        let sub_t2b = build_stateless_offline_xml_fallback_deduped_with_overrides(
            &workspace,
            "workflow",
            Some("sess-off-vis"),
            None,
            Some(&grants_dir),
            Some(&home),
            Some("trace-sub-off-vis"),
            Some(now + 5),
        );
        assert_eq!(sub_t2b, StatelessFallbackOutcome::AlreadyEmittedForSession);

        crate::grants::revoke_grants_in_store(
            &grants_dir,
            None,
            &ws_ns,
            Some("GRT-OFF-SUB-RO"),
            false,
            "human_tty_pin",
            now + 6,
        )
        .unwrap();
        let sub_t3 = build_stateless_offline_xml_fallback_deduped_with_overrides(
            &workspace,
            "workflow",
            Some("sess-off-vis"),
            None,
            Some(&grants_dir),
            Some(&home),
            Some("trace-sub-off-vis"),
            Some(now + 7),
        );
        let sub_xml3 = match sub_t3 {
            StatelessFallbackOutcome::Emit(xml) => xml,
            other => panic!("expected Emit revoked delta for subagent Turn 3, got {other:?}"),
        };
        assert!(sub_xml3.contains("GRT-OFF-SUB-RO"));
        assert!(sub_xml3.contains("status=\"revoked\""));

        let sub_t4 = build_stateless_offline_xml_fallback_deduped_with_overrides(
            &workspace,
            "workflow",
            Some("sess-off-vis"),
            None,
            Some(&grants_dir),
            Some(&home),
            Some("trace-sub-off-vis"),
            Some(now + 8),
        );
        assert_eq!(sub_t4, StatelessFallbackOutcome::NoLocalSnapshot);

        // 3. `compute_grant_state_hash` incorporates `allow_subagents`.
        let item_parent = ActiveGrantItem {
            grant_id: "GRT-HASH".to_string(),
            tier: "2a".to_string(),
            cap: "fs_read".to_string(),
            scope: ".github/workflows/sub-ro.yml".to_string(),
            mode: "ttl".to_string(),
            expires_at: None,
            status: "active".to_string(),
            allow_subagents: false,
        };
        let mut item_sub = item_parent.clone();
        item_sub.allow_subagents = true;
        assert_ne!(
            compute_grant_state_hash(&workspace, &item_parent),
            compute_grant_state_hash(&workspace, &item_sub)
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn timeout_circuit_breaker_trips_on_second_timeout_within_window() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-timeout-cb-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        fs::create_dir_all(&ws).unwrap();
        let sid = format!("sess-cb-{}", &nonce[..10]);

        assert!(
            !is_timeout_circuit_open(&ws, Some(&sid), "same prompt"),
            "circuit starts closed"
        );
        assert!(
            !record_timeout_and_should_fallback(&ws, Some(&sid), "same prompt"),
            "first transient timeout must not trip circuit breaker"
        );
        assert!(!is_timeout_circuit_open(&ws, Some(&sid), "same prompt"));
        assert!(
            record_timeout_and_should_fallback(&ws, Some(&sid), "same prompt"),
            "second timeout within 30s must trip circuit breaker to stateless fallback"
        );
        assert!(is_timeout_circuit_open(&ws, Some(&sid), "same prompt"));
        assert!(
            !is_timeout_circuit_open(&ws, Some(&sid), "different prompt"),
            "circuit breaker is scoped per prompt hash"
        );
        reset_timeout_circuit_breaker(&ws, Some(&sid), "same prompt");
        assert!(!is_timeout_circuit_open(&ws, Some(&sid), "same prompt"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn clean_workspace_drift_cache_hits_and_invalidates_on_lock_change() {
        use crate::upgrade::{ManagedLockManifest, write_manifest_nofollow};
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-drift-cache-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        fs::create_dir_all(&ws).unwrap();
        let m_clean = ManagedLockManifest::new(crate::CORTEX_CLI_VERSION);
        write_manifest_nofollow(&ws, &m_clean).unwrap();
        let sid = format!("sess-dc-{}", &nonce[..10]);

        // First call computes clean state and caches it in the authenticated dedup marker.
        assert!(format_drift_notice_once_for_workspace(&ws, Some(&sid)).is_none());
        // Second call hits cached clean marker without returning a notice.
        assert!(format_drift_notice_once_for_workspace(&ws, Some(&sid)).is_none());

        // Replacing `.cortex/managed.lock.json` with an older version changes its stat fingerprint
        // and invalidates the cached clean entry, surfacing a drift notice immediately.
        let m_old = ManagedLockManifest::new("3.4.0");
        write_manifest_nofollow(&ws, &m_old).unwrap();
        let after_change = format_drift_notice_once_for_workspace(&ws, Some(&sid));
        assert!(
            after_change.as_deref().is_some_and(|s| s.contains("cortex upgrade --dry-run")),
            "lockfile stat change must invalidate clean cache, got: {after_change:?}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn offline_session_scope_prevents_ascii_and_nul_field_collisions() {
        let ws = Path::new("/tmp/ws-alpha");
        let trace_only = compute_session_scope_hex_with_epoch(ws, "s1", Some("x"), None);
        let epoch_only = compute_session_scope_hex_with_epoch(ws, "s1", None, Some("x"));
        let nul_spoof = compute_session_scope_hex_with_epoch(ws, "s1", Some("\0x"), None);
        assert_ne!(trace_only, epoch_only);
        assert_ne!(epoch_only, nul_spoof);
        assert_ne!(trace_only, nul_spoof);

        let blank = compute_session_scope_hex_with_epoch(ws, "s1", Some("  "), Some("  "));
        let none = compute_session_scope_hex_with_epoch(ws, "s1", None, None);
        assert_eq!(blank, none);
    }
}
