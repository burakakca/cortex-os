//! Isolated `~/.cortex/scip-cache/<ws_hash>` `8–10 GiB` LRU Evictor, Lockfile Digest Tracker,
//! `NODE_OPTIONS` Memory Budget Selector, and `10s` Debounce + `Singleflight` Coordinator (`AC-04.2`).

use serde::{Deserialize, Serialize};
use std::any::Any;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Hard upper bound (`10 GiB`) across `~/.cortex/scip-cache/` triggering LRU eviction (§6.3).
pub const SCIP_CACHE_HIGH_WATERMARK_BYTES: u64 = 10 * 1024 * 1024 * 1024;

/// Post-eviction target size (`8 GiB`) for `~/.cortex/scip-cache/` (§6.3, `AC-04.2`).
pub const SCIP_CACHE_TARGET_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Default `10s` debounce window suppressing redundant back-to-back SCIP indexer runs (`AC-04.2`).
pub const SCIP_DEBOUNCE_WINDOW: Duration = Duration::from_secs(10);

/// Hard timeout (`180s`) for external `rust-analyzer scip` / `scip-typescript` child processes (§7.2).
pub const SCIP_INDEX_TIMEOUT_SECS: u64 = 180;

/// Host RAM threshold (`16 GiB`) selecting `8192` MB vs `4096` MB V8 old-space budget (§7.2).
pub const SCIP_RAM_16GIB_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// Dependency lockfiles hashed to avoid re-cloning shadow worktree dependencies when unchanged (§7.1).
pub const TRACKED_LOCKFILES: &[&str] = &[
    "Cargo.lock",
    "pnpm-lock.yaml",
    "package-lock.json",
    "yarn.lock",
    "bun.lockb",
    "poetry.lock",
    "uv.lock",
    "go.sum",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipWorkspaceCachePaths {
    pub ws_hash: String,
    pub ws_cache_dir: PathBuf,
    /// Passed as `CARGO_TARGET_DIR` to `rust-analyzer scip` so live workspace `target/` is never locked.
    pub target_dir: PathBuf,
    pub shadow_worktree_dir: PathBuf,
    pub lockfile_digest_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipCachePruneReport {
    pub initial_bytes: u64,
    pub final_bytes: u64,
    pub evicted_ws_hashes: Vec<String>,
    pub remaining_ws_hashes: Vec<String>,
}

/// Compute a deterministic 32-hex-char `blake3` workspace identifier (`<ws_hash>`) over the
/// canonicalized workspace root path.
pub fn compute_workspace_scip_hash(workspace_root: &Path) -> String {
    let canonical = fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"CORTEX_SCIP_WS_HASH_V33\0");
    hasher.update(canonical.to_string_lossy().as_bytes());
    let full_hex = hasher.finalize().to_hex();
    full_hex[..32].to_string()
}

/// Resolve `~/.cortex/scip-cache/<ws_hash>/{target, shadow, lockfiles.blake3}` paths without I/O.
pub fn resolve_workspace_scip_cache_paths(
    cache_root: &Path,
    workspace_root: &Path,
) -> ScipWorkspaceCachePaths {
    let ws_hash = compute_workspace_scip_hash(workspace_root);
    let ws_cache_dir = cache_root.join(&ws_hash);
    ScipWorkspaceCachePaths {
        ws_hash,
        target_dir: ws_cache_dir.join("target"),
        shadow_worktree_dir: ws_cache_dir.join("shadow"),
        lockfile_digest_path: ws_cache_dir.join("lockfiles.blake3"),
        ws_cache_dir,
    }
}

fn ensure_dir_0700_nofollow(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("refusing symlinked SCIP cache directory: {}", dir.display()),
                ));
            }
            if !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("SCIP cache path is not a directory: {}", dir.display()),
                ));
            }
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(dir)
        }
        Err(e) => Err(e),
    }
}

/// Create and stamp `~/.cortex/scip-cache/<ws_hash>/target` (`0o700`, symlink-safe) so `CARGO_TARGET_DIR`
/// never contends with the developer's active workspace `target/` directory.
pub fn ensure_workspace_scip_cache_dirs(
    cache_root: &Path,
    workspace_root: &Path,
) -> io::Result<ScipWorkspaceCachePaths> {
    ensure_dir_0700_nofollow(cache_root)?;
    let paths = resolve_workspace_scip_cache_paths(cache_root, workspace_root);
    ensure_dir_0700_nofollow(&paths.ws_cache_dir)?;
    ensure_dir_0700_nofollow(&paths.target_dir)?;

    // Stamp `.last_used` inside `<ws_hash>` so LRU tracks genuine SCIP activity across filesystems
    // mounted with `noatime`.
    let stamp_path = paths.ws_cache_dir.join(".last_used");
    let mut opts = OpenOptions::new();
    opts.write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW);
    let mut stamp = opts.open(&stamp_path)?;
    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    writeln!(stamp, "{now_ns}")?;
    stamp.sync_data()?;

    Ok(paths)
}

/// Recursively compute total regular-file bytes inside `dir` without following symlinks.
pub fn scan_directory_bytes(dir: &Path) -> io::Result<u64> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    if meta.file_type().is_symlink() {
        return Ok(0);
    }
    if meta.is_file() {
        return Ok(meta.len());
    }
    if !meta.is_dir() {
        return Ok(0);
    }

    let mut total: u64 = 0;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let entries = match fs::read_dir(&cur) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        for entry_res in entries {
            let entry = entry_res?;
            let ft = entry.file_type()?;
            if ft.is_symlink() {
                continue;
            }
            if ft.is_file() {
                total = total.saturating_add(entry.metadata()?.len());
            } else if ft.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    Ok(total)
}

fn entry_last_active_time(ws_dir: &Path) -> SystemTime {
    let stamp = ws_dir.join(".last_used");
    if let Ok(m) = fs::symlink_metadata(&stamp) {
        if !m.file_type().is_symlink() {
            if let Ok(t) = m.modified() {
                return t;
            }
        }
    }
    let target_dir = ws_dir.join("target");
    let dir_time = fs::symlink_metadata(ws_dir)
        .and_then(|m| m.modified())
        .unwrap_or(UNIX_EPOCH);
    let target_time = fs::symlink_metadata(&target_dir)
        .and_then(|m| m.modified())
        .unwrap_or(UNIX_EPOCH);
    dir_time.max(target_time)
}

/// Enforce the `high_watermark_bytes -> target_watermark_bytes` LRU budget across `cache_root`
/// (`~/.cortex/scip-cache/`), evicting oldest `<ws_hash>` subdirectories via `fs::remove_dir_all`
/// until total size drops to `<= target_watermark_bytes`.
pub fn prune_scip_cache_with_limits(
    cache_root: &Path,
    high_watermark_bytes: u64,
    target_watermark_bytes: u64,
    protected_ws_hash: Option<&str>,
) -> io::Result<ScipCachePruneReport> {
    match fs::symlink_metadata(cache_root) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(ScipCachePruneReport {
                initial_bytes: 0,
                final_bytes: 0,
                evicted_ws_hashes: Vec::new(),
                remaining_ws_hashes: Vec::new(),
            });
        }
        Err(e) => return Err(e),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SCIP cache_root must be a real directory",
                ));
            }
        }
    }

    #[derive(Debug)]
    struct CacheBucket {
        ws_hash: String,
        path: PathBuf,
        bytes: u64,
        last_active: SystemTime,
    }

    let mut buckets = Vec::new();
    let mut initial_bytes: u64 = 0;

    for entry_res in fs::read_dir(cache_root)? {
        let entry = entry_res?;
        let ft = entry.file_type()?;
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        let ws_hash = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        let bytes = scan_directory_bytes(&path)?;
        let last_active = entry_last_active_time(&path);
        initial_bytes = initial_bytes.saturating_add(bytes);
        buckets.push(CacheBucket {
            ws_hash,
            path,
            bytes,
            last_active,
        });
    }

    // Oldest (`last_active` ASC, then `ws_hash` ASC for determinism) evicted first.
    buckets.sort_by(|a, b| {
        a.last_active
            .cmp(&b.last_active)
            .then_with(|| a.ws_hash.cmp(&b.ws_hash))
    });

    let mut current_bytes = initial_bytes;
    let mut evicted_ws_hashes = Vec::new();
    let mut remaining_ws_hashes = Vec::new();

    if current_bytes <= high_watermark_bytes {
        for b in buckets {
            remaining_ws_hashes.push(b.ws_hash);
        }
        return Ok(ScipCachePruneReport {
            initial_bytes,
            final_bytes: current_bytes,
            evicted_ws_hashes,
            remaining_ws_hashes,
        });
    }

    let target = target_watermark_bytes.min(high_watermark_bytes);

    for b in buckets {
        let is_protected = protected_ws_hash.is_some_and(|p| p == b.ws_hash);
        if current_bytes > target && !is_protected {
            fs::remove_dir_all(&b.path)?;
            current_bytes = current_bytes.saturating_sub(b.bytes);
            evicted_ws_hashes.push(b.ws_hash);
        } else {
            remaining_ws_hashes.push(b.ws_hash);
        }
    }

    Ok(ScipCachePruneReport {
        initial_bytes,
        final_bytes: current_bytes,
        evicted_ws_hashes,
        remaining_ws_hashes,
    })
}

/// Default production LRU cache pruner enforcing `> 10 GiB -> <= 8 GiB` on `~/.cortex/scip-cache/`.
pub fn prune_scip_cache_lru(
    cache_root: &Path,
    protected_ws_hash: Option<&str>,
) -> io::Result<ScipCachePruneReport> {
    prune_scip_cache_with_limits(
        cache_root,
        SCIP_CACHE_HIGH_WATERMARK_BYTES,
        SCIP_CACHE_TARGET_BYTES,
        protected_ws_hash,
    )
}

// ============================================================================
// Lockfile Digest Tracker (§7.1)
// ============================================================================

/// Compute a deterministic `blake3` hex digest over all present [`TRACKED_LOCKFILES`] in
/// `workspace_root` using `O_RDONLY | O_NOFOLLOW`.
pub fn compute_lockfiles_digest(workspace_root: &Path) -> io::Result<String> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"CORTEX_LOCKFILES_V33\0");

    for &rel_name in TRACKED_LOCKFILES {
        let candidate = workspace_root.join(rel_name);
        let mut opts = OpenOptions::new();
        opts.read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        match opts.open(&candidate) {
            Ok(mut file) => {
                let meta = file.metadata()?;
                if !meta.file_type().is_file() {
                    continue;
                }
                hasher.update(rel_name.as_bytes());
                hasher.update(b"\0");
                let mut buf = [0u8; 16 * 1024];
                loop {
                    let n = file.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                }
                hasher.update(b"\xff");
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            // Symlinked lockfiles (`ELOOP`) are skipped rather than followed outside workspace.
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => continue,
            Err(e) => return Err(e),
        }
    }

    Ok(hasher.finalize().to_hex().to_string())
}

/// Check whether workspace dependency lockfiles changed relative to `<ws_cache_dir>/lockfiles.blake3`.
/// Returns `(needs_dependency_refresh, current_digest)`.
pub fn check_lockfiles_changed(
    workspace_root: &Path,
    ws_cache_dir: &Path,
) -> io::Result<(bool, String)> {
    let current = compute_lockfiles_digest(workspace_root)?;
    let digest_path = ws_cache_dir.join("lockfiles.blake3");
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    match opts.open(&digest_path) {
        Ok(mut f) => {
            let mut prev = String::new();
            (&mut f).take(256).read_to_string(&mut prev)?;
            Ok((prev.trim() != current, current))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok((true, current)),
        Err(e) => Err(e),
    }
}

/// Persist the latest `lockfiles.blake3` digest inside `ws_cache_dir` via atomic temp-write + `rename`.
pub fn record_cached_lockfiles_digest(ws_cache_dir: &Path, digest: &str) -> io::Result<()> {
    ensure_dir_0700_nofollow(ws_cache_dir)?;
    let tmp_path = ws_cache_dir.join("lockfiles.blake3.tmp");
    let final_path = ws_cache_dir.join("lockfiles.blake3");

    let mut opts = OpenOptions::new();
    opts.write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW);
    let mut file: File = opts.open(&tmp_path)?;
    writeln!(file, "{}", digest.trim())?;
    file.sync_all()?;
    drop(file);

    fs::rename(&tmp_path, &final_path)
}

// ============================================================================
// `NODE_OPTIONS` Memory Budget & Host RAM Helper (§7.2)
// ============================================================================

/// Select V8 heap limit flag passed to `scip-typescript` child process:
/// - `>= 16 GiB` host RAM -> `"--max-old-space-size=8192"`
/// - `< 16 GiB` host RAM  -> `"--max-old-space-size=4096"`
#[inline]
pub fn select_scip_node_options(total_ram_bytes: u64) -> &'static str {
    if total_ram_bytes >= SCIP_RAM_16GIB_BYTES {
        "--max-old-space-size=8192"
    } else {
        "--max-old-space-size=4096"
    }
}

/// Detect physical host RAM in bytes using OS sysctl/sysconf, defaulting fail-safe to `8 GiB`
/// (`--max-old-space-size=4096`) if unavailable.
pub fn detect_host_total_ram_bytes() -> u64 {
    #[cfg(target_os = "macos")]
    {
        let mut memsize: u64 = 0;
        let mut len = std::mem::size_of::<u64>();
        let name = b"hw.memsize\0";
        // SAFETY: `name` is NUL-terminated static bytes and `memsize`/`len` point to valid stack locals.
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr().cast::<libc::c_char>(),
                (&mut memsize as *mut u64).cast::<libc::c_void>(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 && memsize > 0 {
            return memsize;
        }
    }

    #[cfg(unix)]
    {
        // SAFETY: `sysconf` with standard POSIX constants is thread-safe and has no pointer args.
        let pages = unsafe { libc::sysconf(libc::_SC_PHYS_PAGES) };
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if pages > 0 && page_size > 0 {
            return (pages as u64).saturating_mul(page_size as u64);
        }
    }

    8 * 1024 * 1024 * 1024
}

// ============================================================================
// `10s` Debounce + Per-Workspace `Singleflight` Coordinator (`AC-04.2`)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SingleflightRole {
    /// Caller ran the underlying SCIP indexer as leader.
    Leader,
    /// Caller arrived while leader was running and shared the leader's result.
    CoalescedFollower,
    /// Caller arrived within the `10s` debounce window after a recent successful run.
    DebouncedCached,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SingleflightOutcome<T> {
    pub value: T,
    pub role: SingleflightRole,
}

struct InFlightCall {
    done: Mutex<Option<Result<Arc<dyn Any + Send + Sync>, String>>>,
    cvar: Condvar,
}

struct CompletedEntry {
    finished_at: Instant,
    value: Arc<dyn Any + Send + Sync>,
}

struct CoordinatorInner {
    in_flight: HashMap<String, Arc<InFlightCall>>,
    completed: HashMap<String, CompletedEntry>,
}

/// Thread-safe per-`<ws_hash>` SCIP `singleflight` + `10s` debounce coordinator ensuring
/// rapid file-save storms or concurrent `cortex index` triggers never spawn duplicate
/// `rust-analyzer` / `scip-typescript` processes on the same workspace.
#[derive(Clone)]
pub struct ScipSingleflightCoordinator {
    debounce_window: Duration,
    inner: Arc<Mutex<CoordinatorInner>>,
}

impl Default for ScipSingleflightCoordinator {
    fn default() -> Self {
        Self::new(SCIP_DEBOUNCE_WINDOW)
    }
}

impl ScipSingleflightCoordinator {
    pub fn new(debounce_window: Duration) -> Self {
        Self {
            debounce_window,
            inner: Arc::new(Mutex::new(CoordinatorInner {
                in_flight: HashMap::new(),
                completed: HashMap::new(),
            })),
        }
    }

    pub fn debounce_window(&self) -> Duration {
        self.debounce_window
    }

    /// Coalesce concurrent executions for `ws_hash` onto a single leader and suppress redundant
    /// re-runs inside `self.debounce_window` unless `force_bypass_debounce == true`.
    pub fn execute_singleflight<T, F>(
        &self,
        ws_hash: &str,
        force_bypass_debounce: bool,
        leader_fn: F,
    ) -> Result<SingleflightOutcome<T>, String>
    where
        T: Clone + Send + Sync + 'static,
        F: FnOnce() -> Result<T, String>,
    {
        enum Action<T> {
            ReturnCached(T),
            Follow(Arc<InFlightCall>),
            Lead(Arc<InFlightCall>),
        }

        let action = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(active) = guard.in_flight.get(ws_hash) {
                Action::Follow(Arc::clone(active))
            } else if !force_bypass_debounce && !self.debounce_window.is_zero() {
                let now = Instant::now();
                if let Some(prev) = guard.completed.get(ws_hash) {
                    if now.duration_since(prev.finished_at) < self.debounce_window {
                        if let Some(typed) = prev.value.downcast_ref::<T>() {
                            Action::ReturnCached(typed.clone())
                        } else {
                            let call = Arc::new(InFlightCall {
                                done: Mutex::new(None),
                                cvar: Condvar::new(),
                            });
                            guard.in_flight.insert(ws_hash.to_string(), Arc::clone(&call));
                            Action::Lead(call)
                        }
                    } else {
                        let call = Arc::new(InFlightCall {
                            done: Mutex::new(None),
                            cvar: Condvar::new(),
                        });
                        guard.in_flight.insert(ws_hash.to_string(), Arc::clone(&call));
                        Action::Lead(call)
                    }
                } else {
                    let call = Arc::new(InFlightCall {
                        done: Mutex::new(None),
                        cvar: Condvar::new(),
                    });
                    guard.in_flight.insert(ws_hash.to_string(), Arc::clone(&call));
                    Action::Lead(call)
                }
            } else {
                let call = Arc::new(InFlightCall {
                    done: Mutex::new(None),
                    cvar: Condvar::new(),
                });
                guard.in_flight.insert(ws_hash.to_string(), Arc::clone(&call));
                Action::Lead(call)
            }
        };

        match action {
            Action::ReturnCached(value) => Ok(SingleflightOutcome {
                value,
                role: SingleflightRole::DebouncedCached,
            }),
            Action::Follow(call) => {
                let mut done_guard = call.done.lock().unwrap_or_else(|e| e.into_inner());
                while done_guard.is_none() {
                    done_guard = call.cvar.wait(done_guard).unwrap_or_else(|e| e.into_inner());
                }
                match done_guard.as_ref().expect("leader populated result") {
                    Ok(any_arc) => {
                        let typed = any_arc
                            .downcast_ref::<T>()
                            .ok_or_else(|| "singleflight result type mismatch".to_string())?;
                        Ok(SingleflightOutcome {
                            value: typed.clone(),
                            role: SingleflightRole::CoalescedFollower,
                        })
                    }
                    Err(err_msg) => Err(err_msg.clone()),
                }
            }
            Action::Lead(call) => {
                struct PanicCleanup<'a> {
                    inner: &'a Mutex<CoordinatorInner>,
                    ws_hash: String,
                    call: Arc<InFlightCall>,
                    disarmed: bool,
                }
                impl Drop for PanicCleanup<'_> {
                    fn drop(&mut self) {
                        if !self.disarmed {
                            if let Ok(mut g) = self.inner.lock() {
                                g.in_flight.remove(&self.ws_hash);
                            }
                            if let Ok(mut dg) = self.call.done.lock() {
                                *dg = Some(Err("singleflight leader panicked".to_string()));
                                self.call.cvar.notify_all();
                            }
                        }
                    }
                }

                let mut guard_cleanup = PanicCleanup {
                    inner: &self.inner,
                    ws_hash: ws_hash.to_string(),
                    call: Arc::clone(&call),
                    disarmed: false,
                };

                let res = leader_fn();

                let stored_res: Result<Arc<dyn Any + Send + Sync>, String> = match &res {
                    Ok(val) => Ok(Arc::new(val.clone())),
                    Err(e) => Err(e.clone()),
                };

                {
                    let mut coord = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    coord.in_flight.remove(ws_hash);
                    if let Ok(any_val) = &stored_res {
                        coord.completed.insert(
                            ws_hash.to_string(),
                            CompletedEntry {
                                finished_at: Instant::now(),
                                value: Arc::clone(any_val),
                            },
                        );
                    }
                }

                {
                    let mut dg = call.done.lock().unwrap_or_else(|e| e.into_inner());
                    *dg = Some(stored_res);
                    call.cvar.notify_all();
                }
                guard_cleanup.disarmed = true;

                res.map(|value| SingleflightOutcome {
                    value,
                    role: SingleflightRole::Leader,
                })
            }
        }
    }
}
