//! Shared read-only SQLite witness validation and lifecycle-safe singleflight background warmup
//! for `PathStatsLruCache` (`cortex_code.sqlite`).

#![forbid(unsafe_code)]

use super::code_search_stats::compute_workspace_path_stats;
use super::code_search_store::{PathStatsCacheKey, PathStatsLruCache};
use super::runtime_guard::{
    effective_runtime_capability, enforce_sqlite_open_allowed, enter_scoped_runtime_capability,
};
use crate::retrieval::normalize_retrieval_egress;
use rusqlite::{Connection, OpenFlags, params};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

const MAX_CONCURRENT_WARMUP_WORKERS: usize = 3;
const MAX_IN_FLIGHT_WARMUP_KEYS: usize = 16;
const BG_WARMUP_DEADLINE: Duration = Duration::from_secs(15);
const BG_CONN_BUSY_TIMEOUT_MS: u64 = 50;
const POOL_DROP_WARMUP_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);
const MAX_WARMUP_ATTEMPTS_PER_KEY: usize = 3;
const WARMUP_BUSY_RETRY_BACKOFF: Duration = Duration::from_millis(5);

static NEXT_WITNESS_EPOCH: AtomicU64 = AtomicU64::new(1);

/// Snapshot stamp read atomically from a pool's dedicated read-only witness connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WitnessStamp {
    pub(crate) witness_epoch: u64,
    pub(crate) data_version: i64,
    pub(crate) schema_version: i64,
    pub(crate) write_epoch: u64,
}

impl WitnessStamp {
    pub(crate) fn to_cache_key(
        self,
        namespace: &str,
        effective_egress: &'static str,
    ) -> PathStatsCacheKey {
        PathStatsCacheKey {
            conn_id: 0,
            witness_epoch: self.witness_epoch,
            namespace: namespace.to_string(),
            effective_egress,
            data_version: self.data_version,
            schema_version: self.schema_version,
            write_epoch: self.write_epoch,
        }
    }
}

/// Immutable database path and file-identity metadata captured when opening a shared witness.
#[derive(Debug, Clone)]
pub(crate) struct WitnessFileInfo {
    pub(crate) db_path: PathBuf,
    pub(crate) expected_file_id: Option<(u64, u64)>,
}

/// Dedicated strictly read-only SQLite connection used to observe external and cross-connection
/// WAL commits in `O(1)` via a single `BEGIN DEFERRED` transaction with a short bounded busy
/// timeout (`PRAGMA busy_timeout = 5`) so transient WAL checkpoints succeed cleanly while
/// external exclusive locks fail promptly.
pub(crate) struct SharedWitness {
    epoch: u64,
    db_path: PathBuf,
    expected_file_id: Option<(u64, u64)>,
    write_epoch: Arc<AtomicU64>,
    conn: Mutex<Connection>,
}

impl std::fmt::Debug for SharedWitness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedWitness")
            .field("epoch", &self.epoch)
            .field("db_path", &self.db_path)
            .field("expected_file_id", &self.expected_file_id)
            .finish_non_exhaustive()
    }
}

#[cfg(unix)]
pub(crate) fn capture_db_file_identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
pub(crate) fn capture_db_file_identity(path: &Path) -> Option<(u64, u64)> {
    let _ = path;
    None
}

/// Verify via `symlink_metadata` (never following symlinks) that `path` is still a regular file
/// with the exact `(dev, ino)` captured when the pool opened.
pub(crate) fn verify_db_file_identity(path: &Path, expected: Option<(u64, u64)>) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match expected {
            Some((exp_dev, exp_ino)) => meta.dev() == exp_dev && meta.ino() == exp_ino,
            None => false,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = expected;
        true
    }
}

/// Read `(PRAGMA data_version, PRAGMA schema_version)` inside one `BEGIN DEFERRED` transaction
/// and unconditionally return the connection to autocommit so no idle WAL read mark is retained.
fn read_witness_versions(conn: &Connection) -> rusqlite::Result<(i64, i64)> {
    if !conn.is_autocommit() {
        let _ = conn.execute_batch("ROLLBACK;");
    }
    conn.execute_batch("BEGIN DEFERRED;")?;
    let res = (|| -> rusqlite::Result<(i64, i64)> {
        let dv: i64 = conn.query_row("PRAGMA data_version;", [], |r| r.get(0))?;
        let sv: i64 = conn.query_row("PRAGMA schema_version;", [], |r| r.get(0))?;
        Ok((dv, sv))
    })();
    let _ = conn.execute_batch("COMMIT;");
    if !conn.is_autocommit() {
        let _ = conn.execute_batch("ROLLBACK;");
    }
    res
}

/// Resolve `db_path`'s parent directory to its canonical realpath while keeping the leaf filename
/// unfollowed (so macOS `/var -> /private/var` and `/tmp -> /private/tmp` symlinks do not cause
/// `SQLITE_OPEN_NOFOLLOW` to reject legitimate regular database files, while a symlinked leaf
/// remains strictly rejected by both `symlink_metadata` and `O_NOFOLLOW`).
fn resolve_canonical_parent_db_path(db_path: &Path) -> Option<PathBuf> {
    let file_name = db_path.file_name()?;
    let parent = match db_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let canon_parent = std::fs::canonicalize(parent).ok()?;
    Some(canon_parent.join(file_name))
}

impl SharedWitness {
    fn open_checked(db_path: &Path, write_epoch: Arc<AtomicU64>) -> Result<Self, String> {
        enforce_sqlite_open_allowed(&format!("readonly-witness:{}", db_path.display()))
            .map_err(|e| format!("enforce_sqlite_open_allowed: {e}"))?;
        let expected_file_id = capture_db_file_identity(db_path);
        #[cfg(unix)]
        if expected_file_id.is_none() {
            return Err("capture_db_file_identity returned None".to_string());
        }
        #[cfg(not(unix))]
        if !verify_db_file_identity(db_path, None) {
            return Err("verify_db_file_identity returned false".to_string());
        }
        let open_path = resolve_canonical_parent_db_path(db_path)
            .ok_or_else(|| "resolve_canonical_parent_db_path failed".to_string())?;
        if !verify_db_file_identity(&open_path, expected_file_id) {
            return Err("verify_db_file_identity failed after canonicalizing parent".to_string());
        }
        let conn = Connection::open_with_flags(
            &open_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|e| format!("open_with_flags: {e}"))?;
        // Short bounded busy timeout absorbs transient WAL checkpoint contention without stalling
        // callers behind external exclusive locks (such as an out-of-process VACUUM).
        conn.execute_batch("PRAGMA query_only = ON; PRAGMA busy_timeout = 5;")
            .map_err(|e| format!("execute_batch pragmas: {e}"))?;
        let _ = read_witness_versions(&conn)
            .map_err(|e| format!("read_witness_versions: {e}"))?;
        let epoch = NEXT_WITNESS_EPOCH.fetch_add(1, Ordering::Relaxed);
        Ok(Self {
            epoch,
            db_path: open_path,
            expected_file_id,
            write_epoch,
            conn: Mutex::new(conn),
        })
    }

    pub(crate) fn open(db_path: &Path, write_epoch: Arc<AtomicU64>) -> Option<Self> {
        Self::open_checked(db_path, write_epoch).ok()
    }

    #[inline]
    pub(crate) fn matches_file_id(&self, conn_file_id: Option<(u64, u64)>) -> bool {
        #[cfg(unix)]
        {
            self.expected_file_id.is_some() && self.expected_file_id == conn_file_id
        }
        #[cfg(not(unix))]
        {
            let _ = conn_file_id;
            true
        }
    }

    pub(crate) fn read_stamp(&self) -> rusqlite::Result<WitnessStamp> {
        // Use non-blocking `try_lock` so concurrent callers never pile up behind a single
        // `PRAGMA busy_timeout = 5` wait under external write contention; callers treat
        // `SQLITE_BUSY` as `TransientWitnessBusy` and degrade to fast path-only stats.
        let Ok(guard) = self.conn.try_lock() else {
            return Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
                Some("shared witness busy".to_string()),
            ));
        };
        let write_epoch = self.write_epoch.load(Ordering::Acquire);
        let (data_version, schema_version) = read_witness_versions(&guard)?;
        Ok(WitnessStamp {
            witness_epoch: self.epoch,
            data_version,
            schema_version,
            write_epoch,
        })
    }

    pub(crate) fn file_info(&self) -> WitnessFileInfo {
        WitnessFileInfo {
            db_path: self.db_path.clone(),
            expected_file_id: self.expected_file_id,
        }
    }
}

#[derive(Default)]
struct WarmupCoordinator {
    /// Maps `(namespace, effective_egress) -> dirty_retry`.
    in_flight: HashMap<(String, &'static str), bool>,
    active_workers: usize,
}

/// Bounded singleflight coordinator and cooperative cancellation gate for background warmup threads.
pub(crate) struct WarmupControl {
    cancelled: AtomicBool,
    state: Mutex<WarmupCoordinator>,
    cvar: Condvar,
}

impl WarmupControl {
    pub(crate) fn new() -> Self {
        Self {
            cancelled: AtomicBool::new(false),
            state: Mutex::new(WarmupCoordinator::default()),
            cvar: Condvar::new(),
        }
    }

    #[inline]
    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub(crate) fn is_key_in_flight(&self, namespace: &str, effective_egress: &'static str) -> bool {
        let guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        guard
            .in_flight
            .keys()
            .any(|(ns, eg)| ns == namespace && *eg == effective_egress)
    }

    /// Signal all background warmup workers to interrupt SQLite scans and wait up to `timeout`
    /// for every active worker to close its connection and exit.
    pub(crate) fn cancel_and_drain(&self, timeout: Duration) {
        self.cancelled.store(true, Ordering::Release);
        let deadline = Instant::now().checked_add(timeout);
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        while guard.active_workers > 0 {
            let rem = match deadline {
                Some(dl) => dl.saturating_duration_since(Instant::now()),
                None => Duration::ZERO,
            };
            if rem.is_zero() {
                break;
            }
            let (next_guard, wait_res) = self
                .cvar
                .wait_timeout(guard, rem)
                .unwrap_or_else(|p| p.into_inner());
            guard = next_guard;
            if wait_res.timed_out() {
                break;
            }
        }
    }

    fn clear_dirty_retry(&self, key: &(String, &'static str)) {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(flag) = guard.in_flight.get_mut(key) {
            *flag = false;
        }
    }

    /// Atomically remove `key` from `in_flight` unless `can_retry` is true and a concurrent
    /// mutation marked `dirty_retry` while this attempt ran (in which case reset the flag and
    /// return `false` so the worker executes its bounded retry).
    fn try_finish_key(&self, key: &(String, &'static str), can_retry: bool) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if can_retry && guard.in_flight.get(key).copied().unwrap_or(false) {
            if let Some(flag) = guard.in_flight.get_mut(key) {
                *flag = false;
            }
            return false;
        }
        guard.in_flight.remove(key);
        true
    }
}

/// RAII owner shared by `SqlitePool` and all `PooledConnection`s; dropping the last reference
/// cancels and drains every background warmup worker before `PathStatsLruCache` closes its witness.
pub(crate) struct WarmupLifecycle {
    control: Arc<WarmupControl>,
}

impl WarmupLifecycle {
    pub(crate) fn new() -> Self {
        Self {
            control: Arc::new(WarmupControl::new()),
        }
    }

    #[inline]
    pub(crate) fn control(&self) -> &Arc<WarmupControl> {
        &self.control
    }
}

impl Drop for WarmupLifecycle {
    fn drop(&mut self) {
        self.control.cancel_and_drain(POOL_DROP_WARMUP_DRAIN_TIMEOUT);
    }
}

struct WarmupWorkerGuard {
    control: Arc<WarmupControl>,
}

impl Drop for WarmupWorkerGuard {
    fn drop(&mut self) {
        let mut guard = self.control.state.lock().unwrap_or_else(|p| p.into_inner());
        guard.active_workers = guard.active_workers.saturating_sub(1);
        self.control.cvar.notify_all();
    }
}

struct WarmupKeyGuard {
    control: Arc<WarmupControl>,
    key: (String, &'static str),
    armed: bool,
}

impl WarmupKeyGuard {
    fn new(control: Arc<WarmupControl>, key: (String, &'static str)) -> Self {
        Self {
            control,
            key,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for WarmupKeyGuard {
    fn drop(&mut self) {
        if self.armed {
            let mut guard = self.control.state.lock().unwrap_or_else(|p| p.into_inner());
            guard.in_flight.remove(&self.key);
        }
    }
}

fn open_warmup_ro_connection(db_path: &Path) -> rusqlite::Result<Connection> {
    enforce_sqlite_open_allowed(&format!("readonly-warmup:{}", db_path.display()))?;
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    conn.execute_batch(&format!(
        "PRAGMA query_only = ON; PRAGMA busy_timeout = {BG_CONN_BUSY_TIMEOUT_MS};"
    ))?;
    Ok(conn)
}

fn install_warmup_progress_handler(
    conn: &Connection,
    control: &Arc<WarmupControl>,
    weak_cache: &Weak<PathStatsLruCache>,
    bg_deadline: Instant,
) {
    let control_cb = Arc::clone(control);
    let weak_cb = Weak::clone(weak_cache);
    conn.progress_handler(
        2000,
        Some(move || {
            control_cb.is_cancelled()
                || weak_cb.strong_count() == 0
                || Instant::now() >= bg_deadline
        }),
    );
}

fn is_transient_sqlite_busy(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(inner, _)
            if matches!(
                inner.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            )
    )
}

fn wait_for_busy_retry(control: &WarmupControl, bg_deadline: Instant) -> bool {
    if control.is_cancelled() {
        return false;
    }
    let rem = bg_deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return false;
    }
    std::thread::sleep(WARMUP_BUSY_RETRY_BACKOFF.min(rem));
    !control.is_cancelled() && Instant::now() < bg_deadline
}

/// Execute up to `MAX_WARMUP_ATTEMPTS_PER_KEY` bounded background scans for an already-reserved
/// `(namespace, effective_egress)` key, dropping `bg_conn` before touching `Weak<PathStatsLruCache>`
/// or `WarmupControl` locks.
fn warm_reserved_namespace(
    control: &Arc<WarmupControl>,
    weak_cache: &Weak<PathStatsLruCache>,
    witness_info: &WitnessFileInfo,
    key_guard: &mut WarmupKeyGuard,
    bg_deadline: Instant,
) {
    let namespace = key_guard.key.0.clone();
    let effective_egress = key_guard.key.1;

    for attempt in 0..MAX_WARMUP_ATTEMPTS_PER_KEY {
        if control.is_cancelled() || Instant::now() >= bg_deadline {
            break;
        }
        control.clear_dirty_retry(&key_guard.key);

        let stamp_before = {
            let Some(cache) = weak_cache.upgrade() else {
                break;
            };
            let stamp = match cache.read_witness_stamp() {
                Ok(s) => s,
                Err(err)
                    if is_transient_sqlite_busy(&err)
                        && attempt + 1 < MAX_WARMUP_ATTEMPTS_PER_KEY =>
                {
                    drop(cache);
                    if !wait_for_busy_retry(control, bg_deadline) {
                        break;
                    }
                    continue;
                }
                Err(_) => break,
            };
            let cache_key = stamp.to_cache_key(&namespace, effective_egress);
            if cache.has_ready_entry(&cache_key) {
                if control.try_finish_key(&key_guard.key, attempt + 1 < MAX_WARMUP_ATTEMPTS_PER_KEY)
                {
                    key_guard.disarm();
                    return;
                }
                continue;
            }
            stamp
        };

        if control.is_cancelled()
            || Instant::now() >= bg_deadline
            || !verify_db_file_identity(&witness_info.db_path, witness_info.expected_file_id)
        {
            break;
        }

        let scan_res = {
            match open_warmup_ro_connection(&witness_info.db_path) {
                Ok(bg_conn) => {
                    install_warmup_progress_handler(&bg_conn, control, weak_cache, bg_deadline);
                    compute_workspace_path_stats(&bg_conn, &namespace, effective_egress)
                }
                Err(err) => Err(err),
            }
        };

        let stats = match scan_res {
            Ok(s) => s,
            Err(err)
                if is_transient_sqlite_busy(&err)
                    && attempt + 1 < MAX_WARMUP_ATTEMPTS_PER_KEY =>
            {
                if !wait_for_busy_retry(control, bg_deadline) {
                    break;
                }
                continue;
            }
            Err(_) => break,
        };

        if control.is_cancelled()
            || !verify_db_file_identity(&witness_info.db_path, witness_info.expected_file_id)
        {
            break;
        }

        let stamp_matched = {
            let Some(cache) = weak_cache.upgrade() else {
                break;
            };
            match cache.read_witness_stamp() {
                Ok(stamp_after) if stamp_after == stamp_before => {
                    let cache_key = stamp_before.to_cache_key(&namespace, effective_egress);
                    cache.insert(cache_key, Arc::new(stats));
                    true
                }
                Ok(_) => false,
                Err(err)
                    if is_transient_sqlite_busy(&err)
                        && attempt + 1 < MAX_WARMUP_ATTEMPTS_PER_KEY =>
                {
                    drop(cache);
                    if !wait_for_busy_retry(control, bg_deadline) {
                        break;
                    }
                    continue;
                }
                Err(_) => break,
            }
        };

        if stamp_matched
            && control.try_finish_key(&key_guard.key, attempt + 1 < MAX_WARMUP_ATTEMPTS_PER_KEY)
        {
            key_guard.disarm();
            return;
        }
    }
}

/// Spawn a non-blocking singleflight background warmup worker for `(namespace, egress_mode)`
/// without acquiring a `code_pool` permit. When `mark_dirty_if_in_flight` is `true` (post-write
/// callers), an already-running worker for the same key is signaled to rescan once if needed.
pub(crate) fn spawn_path_stats_warmup(
    control: &Arc<WarmupControl>,
    cache: &Arc<PathStatsLruCache>,
    namespace: &str,
    egress_mode: &str,
    mark_dirty_if_in_flight: bool,
) {
    let caller_cap = effective_runtime_capability();
    if !caller_cap.allows_sqlite() || control.is_cancelled() {
        return;
    }
    let Some(witness_info) = cache.witness_file_info() else {
        return;
    };
    let effective_egress = normalize_retrieval_egress(egress_mode);
    if !mark_dirty_if_in_flight
        && let Ok(stamp) = cache.read_witness_stamp()
        && cache.has_ready_entry(&stamp.to_cache_key(namespace, effective_egress))
    {
        return;
    }
    let key = (namespace.to_string(), effective_egress);

    {
        let mut guard = control.state.lock().unwrap_or_else(|p| p.into_inner());
        if control.is_cancelled() {
            return;
        }
        if let Some(dirty_flag) = guard.in_flight.get_mut(&key) {
            if mark_dirty_if_in_flight {
                *dirty_flag = true;
            }
            return;
        }
        if guard.active_workers >= MAX_CONCURRENT_WARMUP_WORKERS
            || guard.in_flight.len() >= MAX_IN_FLIGHT_WARMUP_KEYS
        {
            return;
        }
        guard.in_flight.insert(key.clone(), false);
        guard.active_workers += 1;
    }

    let control_worker = Arc::clone(control);
    let weak_cache = Arc::downgrade(cache);
    let key_worker = key.clone();
    let spawn_res = std::thread::Builder::new()
        .name("cortex-code-warmup".to_string())
        .spawn(move || {
            let _worker_guard = WarmupWorkerGuard {
                control: Arc::clone(&control_worker),
            };
            let mut key_guard = WarmupKeyGuard::new(Arc::clone(&control_worker), key_worker);
            let _cap = enter_scoped_runtime_capability(caller_cap);
            let bg_deadline = Instant::now()
                .checked_add(BG_WARMUP_DEADLINE)
                .unwrap_or_else(Instant::now);
            if control_worker.is_cancelled()
                || !verify_db_file_identity(&witness_info.db_path, witness_info.expected_file_id)
            {
                return;
            }
            warm_reserved_namespace(
                &control_worker,
                &weak_cache,
                &witness_info,
                &mut key_guard,
                bg_deadline,
            );
        });

    if spawn_res.is_err() {
        let mut guard = control.state.lock().unwrap_or_else(|p| p.into_inner());
        guard.in_flight.remove(&key);
        guard.active_workers = guard.active_workers.saturating_sub(1);
        control.cvar.notify_all();
    }
}

fn load_indexed_scip_namespaces(
    db_path: &Path,
    priority_namespace: Option<&str>,
    max_namespaces: usize,
    control: &Arc<WarmupControl>,
    weak_cache: &Weak<PathStatsLruCache>,
    bg_deadline: Instant,
) -> Vec<String> {
    let Ok(meta_conn) = open_warmup_ro_connection(db_path) else {
        return Vec::new();
    };
    install_warmup_progress_handler(&meta_conn, control, weak_cache, bg_deadline);
    let limit = max_namespaces.min(MAX_IN_FLIGHT_WARMUP_KEYS) as i64;
    let query_res: rusqlite::Result<Vec<String>> = match priority_namespace {
        Some(priority) => (|| {
            let mut stmt = meta_conn.prepare(
                "SELECT namespace FROM scip_meta
                 ORDER BY CASE WHEN namespace = ?1 THEN 0 ELSE 1 END, indexed_at DESC
                 LIMIT ?2",
            )?;
            stmt.query_map(params![priority, limit], |r| r.get::<_, String>(0))?
                .collect()
        })(),
        None => (|| {
            let mut stmt = meta_conn.prepare(
                "SELECT namespace FROM scip_meta
                 ORDER BY indexed_at DESC
                 LIMIT ?1",
            )?;
            stmt.query_map(params![limit], |r| r.get::<_, String>(0))?
                .collect()
        })(),
    };
    query_res.unwrap_or_default()
}

/// Spawn a single non-blocking daemon startup pre-warm worker that discovers only real indexed
/// namespaces from `scip_meta` (optionally prioritizing `priority_namespace`) and populates
/// `PathStatsLruCache` across `egress_modes` without consuming `code_pool` permits.
pub(crate) fn spawn_startup_path_stats_prewarm(
    control: &Arc<WarmupControl>,
    cache: &Arc<PathStatsLruCache>,
    priority_namespace: Option<String>,
    egress_modes: &[&'static str],
    max_namespaces: usize,
) {
    let caller_cap = effective_runtime_capability();
    if !caller_cap.allows_sqlite()
        || control.is_cancelled()
        || max_namespaces == 0
        || egress_modes.is_empty()
    {
        return;
    }
    let Some(witness_info) = cache.witness_file_info() else {
        return;
    };
    let mut normalized_modes: Vec<&'static str> = Vec::with_capacity(egress_modes.len());
    for &mode in egress_modes {
        let norm = normalize_retrieval_egress(mode);
        if !normalized_modes.contains(&norm) {
            normalized_modes.push(norm);
        }
    }
    if normalized_modes.is_empty() {
        return;
    }

    {
        let mut guard = control.state.lock().unwrap_or_else(|p| p.into_inner());
        if control.is_cancelled() || guard.active_workers >= MAX_CONCURRENT_WARMUP_WORKERS {
            return;
        }
        guard.active_workers += 1;
    }

    let control_worker = Arc::clone(control);
    let weak_cache = Arc::downgrade(cache);
    let spawn_res = std::thread::Builder::new()
        .name("cortex-code-prewarm".to_string())
        .spawn(move || {
            let _worker_guard = WarmupWorkerGuard {
                control: Arc::clone(&control_worker),
            };
            let _cap = enter_scoped_runtime_capability(caller_cap);
            let bg_deadline = Instant::now()
                .checked_add(BG_WARMUP_DEADLINE)
                .unwrap_or_else(Instant::now);
            if control_worker.is_cancelled()
                || !verify_db_file_identity(&witness_info.db_path, witness_info.expected_file_id)
            {
                return;
            }
            let namespaces = load_indexed_scip_namespaces(
                &witness_info.db_path,
                priority_namespace.as_deref(),
                max_namespaces,
                &control_worker,
                &weak_cache,
                bg_deadline,
            );
            for ns in namespaces {
                for &egress in &normalized_modes {
                    if control_worker.is_cancelled() || Instant::now() >= bg_deadline {
                        return;
                    }
                    let key = (ns.clone(), egress);
                    let reserved = {
                        let mut guard = control_worker
                            .state
                            .lock()
                            .unwrap_or_else(|p| p.into_inner());
                        if control_worker.is_cancelled()
                            || guard.in_flight.contains_key(&key)
                            || guard.in_flight.len() >= MAX_IN_FLIGHT_WARMUP_KEYS
                        {
                            false
                        } else {
                            guard.in_flight.insert(key.clone(), false);
                            true
                        }
                    };
                    if !reserved {
                        continue;
                    }
                    let mut key_guard = WarmupKeyGuard::new(Arc::clone(&control_worker), key);
                    warm_reserved_namespace(
                        &control_worker,
                        &weak_cache,
                        &witness_info,
                        &mut key_guard,
                        bg_deadline,
                    );
                }
            }
        });

    if spawn_res.is_err() {
        let mut guard = control.state.lock().unwrap_or_else(|p| p.into_inner());
        guard.active_workers = guard.active_workers.saturating_sub(1);
        control.cvar.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::code_search_paths::resolve_unambiguous_scip_paths_for_pool;
    use crate::db::code_search_stats::{
        compute_workspace_path_stats_for_pool, compute_workspace_path_stats_for_pool_budgeted,
    };
    use crate::db::code_search_store::upsert_scip_meta_for_namespace;
    use crate::db::{RuntimeCapabilityTier, SqlitePool, upsert_scip_symbol_for_namespace};
    use crate::schema::{ScipSymbol, Sensitivity};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{uniq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    fn seed_bulk_defs(conn: &Connection, ns: &str, files: usize, defs_per_file: usize) {
        conn.execute_batch("BEGIN IMMEDIATE;").expect("begin bulk");
        let mut stmt = conn
            .prepare(
                "INSERT OR REPLACE INTO scip_symbols
                 (namespace, file_path, symbol, kind, display_name, doc_summary, sensitivity)
                 VALUES (?1, ?2, ?3, 'Function', ?4, NULL, 'shareable')",
            )
            .expect("prepare bulk");
        for f in 0..files {
            let fp = format!("src/mod_{f:03}/handler.rs");
            for d in 0..defs_per_file {
                let dn = format!("verify_policy_handler_{f}_{d}");
                let sym = format!("rust-analyzer cargo app 1.0 mod_{f:03}/{dn}().");
                stmt.execute(params![ns, fp, sym, dn])
                    .expect("insert bulk sym");
            }
        }
        drop(stmt);
        conn.execute_batch("COMMIT;").expect("commit bulk");
    }

    fn wait_for_ready_cache_entry(
        pool: &SqlitePool,
        ns: &str,
        egress: &'static str,
        timeout: Duration,
    ) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Ok(stamp) = pool.path_stats_cache.read_witness_stamp() {
                let key = stamp.to_cache_key(ns, egress);
                if pool.path_stats_cache.has_ready_entry(&key) {
                    return true;
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        false
    }

    #[test]
    fn startup_prewarm_only_warms_scip_meta_without_pool_permits_and_drains_cleanly_on_drop() {
        let dir = unique_temp_dir("cx_startup_prewarm");
        let db_path = dir.join("code.sqlite");
        let pool = SqlitePool::open_code(&db_path, 2).expect("open pool");
        let ns_real = "ws:real-indexed-repo";
        let ns_bogus = "ws:nonexistent-home";
        {
            let conn = pool.acquire().expect("seed conn");
            seed_bulk_defs(&conn, ns_real, 30, 10);
            upsert_scip_meta_for_namespace(
                &conn,
                ns_real,
                "0.4.0",
                "abc123",
                "2026-12-14T10:00:00Z",
            )
            .expect("seed meta");
        }

        // Hold EVERY pool connection permit checked out while startup pre-warm runs.
        let permit_1 = pool.acquire().expect("permit 1");
        let permit_2 = pool.acquire().expect("permit 2");
        pool.spawn_startup_path_stats_prewarm(Some(ns_bogus.to_string()), &["cloud_llm"], 4);

        assert!(
            wait_for_ready_cache_entry(&pool, ns_real, "cloud_llm", Duration::from_secs(5)),
            "startup pre-warm must populate real scip_meta namespace while all pool permits are held"
        );
        let stamp = pool
            .path_stats_cache
            .read_witness_stamp()
            .expect("witness stamp");
        assert!(
            pool.path_stats_cache
                .get(&stamp.to_cache_key(ns_bogus, "cloud_llm"))
                .is_none(),
            "startup pre-warm must never fabricate cache entries for unindexed priority_ns"
        );
        let cached = pool
            .path_stats_cache
            .get(&stamp.to_cache_key(ns_real, "cloud_llm"))
            .expect("real namespace cached");
        assert!(cached.symbol_df_ready);
        assert!(cached.ubiquitous_symbol_tokens.contains("verify"));

        drop(permit_2);
        drop(permit_1);
        drop(pool);
        std::fs::remove_dir_all(&dir).expect("remove_dir_all must succeed immediately after drop");
    }

    #[test]
    fn dirty_retry_flag_and_concurrent_mutation_never_leave_stale_cache() {
        // Unit check on atomic dirty-retry handoff inside WarmupControl.
        let control = WarmupControl::new();
        let k = ("ws:dirty".to_string(), "cloud_llm");
        {
            let mut g = control.state.lock().unwrap();
            g.in_flight.insert(k.clone(), true);
        }
        assert!(
            !control.try_finish_key(&k, true),
            "dirty_retry == true with remaining attempts must request retry instead of removing key"
        );
        assert!(
            control.is_key_in_flight("ws:dirty", "cloud_llm"),
            "key must remain reserved during retry"
        );
        assert!(
            control.try_finish_key(&k, true),
            "clean attempt must atomically remove key"
        );
        assert!(!control.is_key_in_flight("ws:dirty", "cloud_llm"));

        // End-to-end concurrent mutation during in-flight warmup.
        let dir = unique_temp_dir("cx_dirty_retry");
        let db_path = dir.join("code.sqlite");
        let pool = SqlitePool::open_code(&db_path, 2).expect("open pool");
        let ns = "ws:dirty-e2e";
        {
            let conn = pool.acquire().expect("seed conn");
            seed_bulk_defs(&conn, ns, 40, 120);
        }

        pool.spawn_path_stats_warmup(ns, "cloud_llm");
        {
            let ext = Connection::open(&db_path).expect("ext mutator");
            ext.execute(
                "INSERT INTO scip_symbols (namespace, file_path, symbol, kind, display_name, doc_summary, sensitivity)
                 VALUES (?1, 'src/fresh_after_mutation.rs', 'app fresh/post_mutation_fn().', 'Function', 'post_mutation_fn', NULL, 'shareable')",
                params![ns],
            )
            .expect("insert post-mutation symbol");
            ext.execute(
                "UPDATE scip_symbols SET sensitivity = 'local_only' WHERE namespace = ?1 AND file_path = 'src/mod_000/handler.rs'",
                params![ns],
            )
            .expect("downgrade mod_000");
        }
        pool.spawn_path_stats_warmup(ns, "cloud_llm");

        assert!(
            wait_for_ready_cache_entry(&pool, ns, "cloud_llm", Duration::from_secs(5)),
            "post-mutation warmup must populate fresh ready cache entry"
        );
        let conn = pool.acquire().expect("verify conn");
        let stats = compute_workspace_path_stats_for_pool(&conn, ns, "cloud_llm").expect("stats");
        assert!(stats.symbol_df_ready);
        assert!(
            stats
                .indexed_paths_lower
                .iter()
                .any(|p| p == "src/fresh_after_mutation.rs"),
            "warmed cache must include post-mutation path"
        );
        assert!(
            !stats
                .indexed_paths_lower
                .iter()
                .any(|p| p == "src/mod_000/handler.rs"),
            "warmed cache must never retain downgraded local_only path"
        );

        drop(conn);
        drop(pool);
        std::fs::remove_dir_all(&dir).expect("clean dir removal");
    }

    #[test]
    fn inode_replacement_and_stateless_zero_db_block_background_warmup() {
        let dir = unique_temp_dir("cx_inode_and_stateless");
        let db_path = dir.join("code.sqlite");
        let pool = SqlitePool::open_code(&db_path, 2).expect("open pool");
        let ns = "ws:guard-test";
        {
            let conn = pool.acquire().expect("seed conn");
            seed_bulk_defs(&conn, ns, 30, 10);
            upsert_scip_meta_for_namespace(
                &conn,
                ns,
                "0.4.0",
                "def456",
                "2026-12-14T10:00:00Z",
            )
            .expect("seed meta");
        }

        // StatelessZeroDb must block spawning any warmup worker and leave cache untouched.
        {
            let _cap_guard = enter_scoped_runtime_capability(RuntimeCapabilityTier::StatelessZeroDb);
            pool.spawn_path_stats_warmup(ns, "cloud_llm");
            pool.spawn_startup_path_stats_prewarm(None, &["cloud_llm"], 4);
            let guard = pool.warmup_lifecycle.control().state.lock().unwrap();
            assert_eq!(guard.active_workers, 0);
            assert!(guard.in_flight.is_empty());
        }

        let info = pool
            .path_stats_cache
            .witness_file_info()
            .unwrap_or_else(|| {
                let err = SharedWitness::open_checked(&db_path, Arc::new(AtomicU64::new(1)))
                    .err()
                    .unwrap_or_else(|| "succeeded on retry".to_string());
                panic!("witness file info missing for {}: {err}", db_path.display());
            });
        assert!(verify_db_file_identity(&db_path, info.expected_file_id));

        // Replace db_path with a brand-new file (new inode on Unix) containing a decoy symbol.
        let moved_path = dir.join("code_old.sqlite");
        std::fs::rename(&db_path, &moved_path).expect("rename original db");
        {
            let decoy_pool = SqlitePool::open_code(&db_path, 1).expect("open replacement db");
            let decoy_conn = decoy_pool.acquire().expect("decoy conn");
            upsert_scip_symbol_for_namespace(
                &decoy_conn,
                ns,
                Sensitivity::Shareable,
                &ScipSymbol {
                    file_path: "src/decoy_replaced.rs".to_string(),
                    symbol: "app decoy/decoy_fn().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "decoy_fn".to_string(),
                    doc_summary: None,
                },
            )
            .expect("seed decoy");
        }
        #[cfg(unix)]
        {
            assert!(
                !verify_db_file_identity(&db_path, info.expected_file_id),
                "replaced DB file inode must fail identity verification"
            );
            pool.spawn_path_stats_warmup(ns, "cloud_llm");
            pool.cancel_and_drain_warmups(Duration::from_millis(250));
            let stamp = pool
                .path_stats_cache
                .read_witness_stamp()
                .expect("old witness stamp");
            assert!(
                pool.path_stats_cache
                    .get(&stamp.to_cache_key(ns, "cloud_llm"))
                    .is_none(),
                "warmup must never cache stats read from a replaced inode"
            );

            // Symlink at db_path must also be rejected by verify_db_file_identity and SharedWitness::open.
            let link_path = dir.join("code_symlink.sqlite");
            std::os::unix::fs::symlink(&db_path, &link_path).expect("create symlink");
            assert!(!verify_db_file_identity(&link_path, info.expected_file_id));
            assert!(
                SharedWitness::open(&link_path, Arc::new(AtomicU64::new(1))).is_none(),
                "SharedWitness::open must reject symlinks"
            );
        }

        drop(pool);
        std::fs::remove_dir_all(&dir).expect("clean dir removal");
    }

    #[test]
    fn prose_path_resolution_and_pool_drop_drain_large_workspace_without_blocking() {
        let dir = unique_temp_dir("cx_prose_and_drain");
        let db_path = dir.join("code.sqlite");
        let pool = SqlitePool::open_code(&db_path, 2).expect("open pool");
        let ns = "ws:large-prose";
        {
            let conn = pool.acquire().expect("seed conn");
            seed_bulk_defs(&conn, ns, 60, 260);
            upsert_scip_symbol_for_namespace(
                &conn,
                ns,
                Sensitivity::Shareable,
                &ScipSymbol {
                    file_path: "src/special/unique_leaf.rs".to_string(),
                    symbol: "rust-analyzer cargo app 1.0 special/unique_leaf/execute_unique_target().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "execute_unique_target".to_string(),
                    doc_summary: Some("Target function".to_string()),
                },
            )
            .expect("seed unique leaf");
        }

        // Cold prose path resolution skips synchronous symbol-DF scan, returns exact leaf path,
        // and triggers background warmup.
        let conn = pool.acquire().expect("read conn");
        let resolved = resolve_unambiguous_scip_paths_for_pool(
            &conn,
            ns,
            "cloud_llm",
            "inspect unique_leaf.rs",
            8,
        )
        .expect("resolve prose path");
        assert_eq!(resolved, vec!["src/special/unique_leaf.rs"]);

        // Tight budgeted lookup returns immediately (non-blocking), triggers/reuses background warmup.
        let tight_deadline = Instant::now() + Duration::from_millis(8);
        let (stats, _, _) = {
            let outer_guard =
                crate::db::code_search_store::SqliteDeadlineGuard::install(&conn, Some(tight_deadline));
            compute_workspace_path_stats_for_pool_budgeted(&conn, ns, "cloud_llm", &outer_guard)
                .expect("budgeted lookup")
        };
        assert!(stats.indexed_paths_lower.len() >= 61);

        // Wait for background warmup to complete and verify O(1) hit.
        assert!(
            wait_for_ready_cache_entry(&pool, ns, "cloud_llm", Duration::from_secs(10)),
            "background warmup must finish and populate symbol_df_ready == true"
        );
        let t0 = Instant::now();
        let (warm_stats, complete, warm_state) = {
            let outer_guard = crate::db::code_search_store::SqliteDeadlineGuard::install(
                &conn,
                Some(Instant::now() + Duration::from_millis(40)),
            );
            compute_workspace_path_stats_for_pool_budgeted(&conn, ns, "cloud_llm", &outer_guard)
                .expect("warm budgeted lookup")
        };
        assert!(complete);
        assert_eq!(warm_state, crate::db::code_search_store::PathStatsCacheState::WarmReady);
        assert!(warm_stats.symbol_df_ready);
        assert!(warm_stats.ubiquitous_symbol_tokens.contains("verify"));
        assert!(
            t0.elapsed() < Duration::from_millis(20),
            "warm budgeted lookup should hit cache fast, took {:?}",
            t0.elapsed()
        );

        // Trigger a fresh background warmup after an external write, then immediately drop pool
        // to verify cooperative cancel-and-drain allows clean directory deletion.
        drop(conn);
        {
            let ext = Connection::open(&db_path).expect("ext bump");
            ext.execute(
                "INSERT INTO scip_symbols (namespace, file_path, symbol, kind, display_name, doc_summary, sensitivity)
                 VALUES (?1, 'src/special/bump.rs', 'app bump/bump_fn().', 'Function', 'bump_fn', NULL, 'shareable')",
                params![ns],
            )
            .expect("ext bump insert");
        }
        pool.spawn_path_stats_warmup(ns, "cloud_llm");
        drop(pool);
        std::fs::remove_dir_all(&dir).expect("remove_dir_all must succeed cleanly after drop drain");
    }

    #[test]
    fn inline_symbol_df_slice_completes_on_medium_repo_and_interrupts_cleanly_on_large_repo() {
        // 1. Medium workspace (30 files * 10 defs): cold budgeted lookup with 50 ms budget runs
        //    the inline symbol-DF slice to completion synchronously (`stats_complete == true`).
        let dir_med = unique_temp_dir("cx_inline_slice_med");
        let med_path = dir_med.join("code_med.sqlite");
        let med_pool = SqlitePool::open_code(&med_path, 2).expect("open med pool");
        let ns_med = "ws:inline-med";
        {
            let conn = med_pool.acquire().expect("seed med");
            seed_bulk_defs(&conn, ns_med, 30, 10);
        }
        {
            let conn = med_pool.acquire().expect("med read");
            let (hits, timed_out, stats_complete, _) =
                crate::db::code_search::search_code_symbols_for_paths_pooled_budgeted_detailed(
                    &conn,
                    ns_med,
                    "cloud_llm",
                    "verify_policy_handler_0_0",
                    &[],
                    4,
                    Some(Instant::now() + Duration::from_millis(100)),
                )
                .expect("med budgeted search");
            assert!(timed_out.is_none());
            assert!(
                stats_complete,
                "medium cold workspace should complete inline symbol-DF slice synchronously"
            );
            assert!(
                hits.iter()
                    .any(|h| h.display_name == "verify_policy_handler_0_0")
            );
            let stamp = med_pool
                .path_stats_cache
                .read_witness_stamp()
                .expect("med stamp");
            assert!(
                med_pool
                    .path_stats_cache
                    .has_ready_entry(&stamp.to_cache_key(ns_med, "cloud_llm"))
            );
        }
        drop(med_pool);
        std::fs::remove_dir_all(&dir_med).expect("clean med dir");

        // 2. Large workspace (60 files * 350 defs = 21,000 defs): cold budgeted lookup with
        //    20 ms outer budget (>= 12 ms threshold -> 4 ms inline slice) interrupts the inline
        //    slice, restores the outer deadline, caches partial stats, triggers background warmup,
        //    and returns the exact target SCIP hit with `timed_out == false`.
        let dir_lg = unique_temp_dir("cx_inline_slice_large");
        let lg_path = dir_lg.join("code_lg.sqlite");
        let lg_pool = SqlitePool::open_code(&lg_path, 2).expect("open lg pool");
        let ns_lg = "ws:inline-lg";
        {
            let conn = lg_pool.acquire().expect("seed lg");
            seed_bulk_defs(&conn, ns_lg, 60, 350);
            upsert_scip_symbol_for_namespace(
                &conn,
                ns_lg,
                Sensitivity::Shareable,
                &ScipSymbol {
                    file_path: "src/target/inline_slice_target.rs".to_string(),
                    symbol: "rust-analyzer cargo app 1.0 target/run_inline_slice_target()."
                        .to_string(),
                    kind: "Function".to_string(),
                    display_name: "run_inline_slice_target".to_string(),
                    doc_summary: Some("Inline slice target".to_string()),
                },
            )
            .expect("seed target");
        }
        {
            let conn = lg_pool.acquire().expect("lg read");
            let (hits, timed_out, stats_complete, _) =
                crate::db::code_search::search_code_symbols_for_paths_pooled_budgeted_detailed(
                    &conn,
                    ns_lg,
                    "cloud_llm",
                    "run_inline_slice_target",
                    &[],
                    4,
                    Some(Instant::now() + Duration::from_millis(20)),
                )
                .expect("lg budgeted search");
            assert!(
                timed_out.is_none(),
                "inline micro-slice interrupt must restore outer deadline and complete FTS5 search"
            );
            assert!(
                hits.iter()
                    .any(|h| h.display_name == "run_inline_slice_target"),
                "expected target hit after inline micro-slice fallback, got {hits:?}"
            );
            assert!(
                !stats_complete,
                "4 ms inline slice on 21,000 definitions should defer symbol-DF scan to background warmup"
            );
            // Connection must be clean after outer guard drop (no lingering progress handler).
            let ok_check: i64 = conn
                .query_row("SELECT 1", [], |r| r.get(0))
                .expect("connection must have no leaked progress handler");
            assert_eq!(ok_check, 1);
            assert!(
                wait_for_ready_cache_entry(&lg_pool, ns_lg, "cloud_llm", Duration::from_secs(10)),
                "background warmup spawned after inline slice interrupt must reach symbol_df_ready == true"
            );
        }
        drop(lg_pool);
        std::fs::remove_dir_all(&dir_lg).expect("clean lg dir");
    }

    #[test]
    fn lazy_pooled_connection_after_inode_replacement_and_external_ddl_handles_cache_safely() {
        let dir = unique_temp_dir("cx_lazy_inode_ddl");
        let db_path = dir.join("code.sqlite");
        let pool = SqlitePool::open_code(&db_path, 3).expect("open pool");
        let ns = "ws:ddl-and-inode";
        {
            let conn = pool.acquire().expect("seed");
            upsert_scip_symbol_for_namespace(
                &conn,
                ns,
                Sensitivity::Shareable,
                &ScipSymbol {
                    file_path: "src/orig.rs".to_string(),
                    symbol: "app orig/orig_fn().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "orig_fn".to_string(),
                    doc_summary: None,
                },
            )
            .expect("seed orig");
        }
        // Check out conn_1 so idle pool has 1 connection with known schema_version, then drop it.
        {
            let c1 = pool.acquire().expect("c1");
            let s1 = compute_workspace_path_stats_for_pool(&c1, ns, "cloud_llm").expect("s1");
            assert_eq!(s1.indexed_paths_lower, vec!["src/orig.rs"]);
        }
        // External DDL bumps schema_version while conn_1 is idle in pool.
        let epoch_before_ddl = pool.acquire().expect("probe epoch").pool_write_epoch();
        {
            let ext = Connection::open(&db_path).expect("ext ddl");
            ext.execute_batch("CREATE TABLE IF NOT EXISTS _ext_ddl_check (id INTEGER PRIMARY KEY);")
                .expect("ext create table");
        }
        // Acquiring idle conn_1 must refresh checkout_schema_version (no Bypass, no spurious write_epoch bump).
        {
            let c1 = pool.acquire().expect("c1 after ddl");
            let s_after = compute_workspace_path_stats_for_pool(&c1, ns, "cloud_llm").expect("s_after");
            assert_eq!(s_after.indexed_paths_lower, vec!["src/orig.rs"]);
            let s_hit = compute_workspace_path_stats_for_pool(&c1, ns, "cloud_llm").expect("s_hit");
            assert!(
                Arc::ptr_eq(&s_after, &s_hit),
                "refreshed idle connection must hit shared witness cache after external DDL"
            );
        }
        let epoch_after_ddl_read = pool.acquire().expect("epoch after read").pool_write_epoch();
        assert_eq!(
            epoch_after_ddl_read, epoch_before_ddl,
            "read-only checkout after external DDL must not spuriously bump pool write_epoch"
        );

        // Hold conn_1 (bound to original inode A), atomically replace db_path with inode B
        // where `src/orig.rs` is downgraded to `local_only`, then lazily open conn_2 (inode B).
        #[cfg(unix)]
        {
            let c1 = pool.acquire().expect("hold c1 on inode A");
            let _cached_a = compute_workspace_path_stats_for_pool(&c1, ns, "cloud_llm").expect("cache A");
            let moved = dir.join("code_inode_a.sqlite");
            std::fs::rename(&db_path, &moved).expect("rename to inode A backup");
            {
                let b_pool = SqlitePool::open_code(&db_path, 1).expect("create inode B db");
                let b_conn = b_pool.acquire().expect("b_conn");
                upsert_scip_symbol_for_namespace(
                    &b_conn,
                    ns,
                    Sensitivity::LocalOnly,
                    &ScipSymbol {
                        file_path: "src/orig.rs".to_string(),
                        symbol: "app orig/orig_fn().".to_string(),
                        kind: "Function".to_string(),
                        display_name: "orig_fn".to_string(),
                        doc_summary: None,
                    },
                )
                .expect("seed local_only in inode B");
            }
            let c2 = pool.acquire().expect("lazily open c2 on inode B");
            let b_stats = compute_workspace_path_stats_for_pool(&c2, ns, "cloud_llm").expect("b_stats");
            assert!(
                b_stats.indexed_paths_lower.is_empty(),
                "lazy connection on replaced inode B must bypass inode A witness cache and hide local_only path: {:?}",
                b_stats.indexed_paths_lower
            );
            drop(c2);
            drop(c1);
        }

        drop(pool);
        std::fs::remove_dir_all(&dir).expect("clean dir");
    }
}
