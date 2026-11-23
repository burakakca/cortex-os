//! User-private `0700` cross-process session delta deduplication & TTL-bounded offline notices (`D3`, `GAP-08`).

#![forbid(unsafe_code)]

use super::{
    collect_stateless_fallback_candidates, derive_stateless_session_nonce,
    render_stateless_fallback_xml, workspace_has_cortex_markers,
};
use crate::harnesses::io_safe::{HARNESS_O_NOFOLLOW, HARNESS_O_NONBLOCK};
use crate::ipc::{constant_time_eq, current_euid};
use crate::xml_envelope::RecallNodeItem;
use std::collections::{BTreeMap, HashSet};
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

const CLOCK_SKEW_TOLERANCE_SECS: u64 = 60;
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

fn current_unix_time() -> (u64, u32) {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()))
}

fn is_timestamp_fresh(stored_ts: u64, now_secs: u64) -> bool {
    stored_ts <= now_secs.saturating_add(CLOCK_SKEW_TOLERANCE_SECS)
        && now_secs.saturating_sub(stored_ts) < STATELESS_DEDUP_TTL_SECS
}

fn compute_session_scope_hex(canonical_ws: &Path, sid: &str) -> String {
    let mut h = blake3::Hasher::new();
    h.update(canonical_ws.to_string_lossy().as_bytes());
    h.update(b"\0");
    h.update(sid.as_bytes());
    h.finalize().to_hex().to_string()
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

fn ensure_private_dedup_dir(dir: &Path, euid: u32) -> io::Result<()> {
    match verify_private_dir(dir, euid) {
        Ok(()) => return Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    if let Some(p) = dir.parent().filter(|p| !p.as_os_str().is_empty() && !p.exists()) {
        DirBuilder::new().recursive(true).mode(0o700).create(p)?;
    }
    match DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => { let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700)); }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    verify_private_dir(dir, euid)
}

fn resolve_private_dedup_dir(euid: u32) -> Option<PathBuf> {
    let env_dir = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    let candidates = [
        env_dir("CORTEX_HOME").map(|p| p.join("run").join("dedup")),
        env_dir("XDG_RUNTIME_DIR").map(|p| p.join("cortex-dedup")),
        env_dir("HOME").map(|p| p.join(".cortex").join("run").join("dedup")),
        Some(std::env::temp_dir().join(format!("cortex-dedup-{euid}"))),
    ];
    candidates.into_iter().flatten().find(|d| ensure_private_dedup_dir(d, euid).is_ok())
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
        for (_, p) in live_seen.iter().take(live_seen.len() - MAX_DEDUP_MARKER_FILES) {
            let _ = fs::remove_file(p);
        }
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

/// Emit [`OFFLINE_DAEMON_SESSION_WARNING`] at most once per `(workspace, session)` within
/// [`STATELESS_DEDUP_TTL_SECS`] when the workspace has CORTEX-OS markers.
pub fn format_offline_notice_once_for_workspace(ws: &Path, session_key_opt: Option<&str>) -> Option<&'static str> {
    if !workspace_has_cortex_markers(ws) { return None; }
    let Some(sid) = normalize_session_id(session_key_opt) else { return format_offline_notice_once(None); };
    let canonical_ws = fs::canonicalize(ws).unwrap_or_else(|_| ws.to_path_buf());
    let scope_hex = compute_session_scope_hex(&canonical_ws, sid);
    let euid = current_euid();
    let Some(dir) = resolve_private_dedup_dir(euid) else {
        return format_offline_notice_once(Some(scope_hex.as_str()));
    };
    let (now_secs, now_nanos) = current_unix_time();
    let prefix = format!("cortex-offline-notice-{}", &scope_hex[..24]);
    let marker = dir.join(format!("{prefix}.seen"));
    if let Some(raw) = read_verified_marker(&marker, 128, euid)
        && let Ok(stored_ts) = raw.trim().parse::<u64>()
        && is_timestamp_fresh(stored_ts, now_secs)
    {
        return None;
    }
    write_marker_atomic(&dir, &marker, &prefix, format!("{now_secs}\n").as_bytes(), now_secs, now_nanos);
    Some(OFFLINE_DAEMON_SESSION_WARNING)
}

/// Build a session-deduplicated `<cortex_context_<nonce>>` XML snapshot emitting only new or changed
/// UIDs per `(workspace, session)` within [`STATELESS_DEDUP_TTL_SECS`]. When `session_key_opt` is
/// `None`/blank, renders directly without colliding on a global `"default-session"` marker.
pub fn build_stateless_offline_xml_fallback_deduped(
    workspace_root: &Path,
    query: &str,
    session_key_opt: Option<&str>,
) -> StatelessFallbackOutcome {
    let Some(candidates) = collect_stateless_fallback_candidates(workspace_root, query) else {
        return StatelessFallbackOutcome::NoLocalSnapshot;
    };
    let Some(sid) = normalize_session_id(session_key_opt) else {
        return render_stateless_fallback_xml(candidates, None)
            .map_or(StatelessFallbackOutcome::NoLocalSnapshot, StatelessFallbackOutcome::Emit);
    };

    let canonical_ws = fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
    let scope_hex = compute_session_scope_hex(&canonical_ws, sid);
    let (now_secs, now_nanos) = current_unix_time();
    let euid = current_euid();
    let dedup_dir = resolve_private_dedup_dir(euid);
    let prefix = format!("cortex-stateless-ctx-{}", &scope_hex[..24]);
    let marker = dedup_dir.as_ref().map(|d| d.join(format!("{prefix}.seen")));

    let mut seen: BTreeMap<String, (String, u64)> = BTreeMap::new();
    if let Some(ref mp) = marker
        && let Some(raw) = read_verified_marker(mp, 32 * 1024, euid)
    {
        for line in raw.lines() {
            let mut p = line.split('\t');
            if let (Some(k), Some(h), Some(ts)) = (p.next(), p.next(), p.next())
                && let Ok(t) = ts.trim().parse::<u64>()
                && is_timestamp_fresh(t, now_secs)
            {
                seen.insert(k.to_string(), (h.to_string(), t));
            }
        }
    }

    let (mut delta_items, mut delta_records) = (Vec::new(), Vec::new());
    for item in candidates {
        let (k, h) = compute_uid_key_and_hash(&canonical_ws, &item);
        if !seen.get(&k).is_some_and(|(sh, _)| constant_time_eq(sh.as_bytes(), h.as_bytes())) {
            delta_records.push((k, h));
            delta_items.push(item);
        }
    }
    if delta_items.is_empty() { return StatelessFallbackOutcome::AlreadyEmittedForSession; }

    let nonce = derive_stateless_session_nonce(&canonical_ws, sid);
    let Some(rendered) = render_stateless_fallback_xml(delta_items, Some(&nonce)) else {
        return StatelessFallbackOutcome::NoLocalSnapshot;
    };

    for (k, h) in delta_records { seen.insert(k, (h, now_secs)); }
    while seen.len() > MAX_TRACKED_UIDS_PER_SESSION {
        let Some(oldest) = seen.iter().min_by_key(|(_, (_, ts))| *ts).map(|(k, _)| k.clone()) else { break };
        seen.remove(&oldest);
    }
    if let (Some(dir), Some(mp)) = (dedup_dir.as_ref(), marker.as_ref()) {
        let payload: String = seen.iter().map(|(k, (h, ts))| format!("{k}\t{h}\t{ts}\n")).collect();
        write_marker_atomic(dir, mp, &prefix, payload.as_bytes(), now_secs, now_nanos);
    }
    StatelessFallbackOutcome::Emit(rendered)
}
