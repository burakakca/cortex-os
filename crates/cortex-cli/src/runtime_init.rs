//! Zero-`unsafe` runtime initialization, `2 MiB` explicit thread stacks,
//! subcommand-gated lazy resource initialization, and in-process AST smoke verification.
//!
//! Process environment variables are never mutated at runtime to preserve POSIX
//! multi-threaded safety under Rust 2024.

#![forbid(unsafe_code)]

pub use cortex_core::db::{
    effective_runtime_capability, enforce_ml_model_load_allowed, enforce_sqlite_open_allowed,
    enter_scoped_runtime_capability, process_runtime_capability, set_process_runtime_capability,
    RuntimeCapabilityTier, ScopedRuntimeCapabilityGuard,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::thread;

#[cfg(all(target_os = "linux", target_env = "musl"))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Returns `true` when the triple-target neural embedding runtime (`embed-runtime` feature)
/// is compiled into this binary (`false` for `--no-default-features` slim CI builds).
#[inline]
pub const fn is_neural_embed_runtime_compiled() -> bool {
    cfg!(feature = "embed-runtime")
}

/// Explicit `2 MiB` worker thread stack size complementing musl ELF `PT_GNU_STACK`.
pub const THREAD_STACK_BYTES: usize = 2 * 1024 * 1024;

static RAYON_INIT: OnceLock<()> = OnceLock::new();
static RAYON_INIT_GUARD: Mutex<()> = Mutex::new(());

/// Initialize the global Rayon thread pool with explicit `2 MiB` stacks.
/// Idempotent across repeated calls within the same process.
pub fn init_cortex_runtimes(cpu_budget: usize) -> Result<(), String> {
    if RAYON_INIT.get().is_some() {
        return Ok(());
    }
    let _guard = RAYON_INIT_GUARD
        .lock()
        .map_err(|_| "rayon init mutex poisoned".to_string())?;
    if RAYON_INIT.get().is_some() {
        return Ok(());
    }
    let threads = cpu_budget.max(1);
    if let Err(e) = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .stack_size(THREAD_STACK_BYTES)
        .thread_name(|idx| format!("cortex-rayon-{idx}"))
        .build_global()
        && !e.to_string().contains("already been initialized")
    {
        return Err(format!("failed to initialize global rayon pool: {e}"));
    }
    let _ = RAYON_INIT.set(());
    Ok(())
}

/// Resolve the default Rayon compute thread budget without oversubscribing small CI hosts:
/// explicit CLI override -> `RAYON_NUM_THREADS` -> host `available_parallelism().clamp(1, 8)`.
pub fn resolve_compute_thread_budget(explicit: Option<usize>) -> usize {
    if let Some(n) = explicit.filter(|&n| n > 0) {
        return n.clamp(1, 32);
    }
    if let Ok(raw) = std::env::var("RAYON_NUM_THREADS")
        && let Ok(parsed) = raw.trim().parse::<usize>()
        && parsed > 0
    {
        return parsed.clamp(1, 32);
    }
    thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(2)
        .clamp(1, 8)
}

/// Compute the bounded Tokio blocking-pool thread cap (`worker_threads.max(4) * 4`)
/// for offloaded RPCs while reserving headroom for lightweight `HELLO`/`Status`/`Shutdown`
/// handshakes alongside semaphore-bounded heavy compute calls.
#[inline]
pub const fn max_tokio_blocking_threads(worker_threads: usize) -> usize {
    let base = if worker_threads > 4 {
        worker_threads
    } else {
        4
    };
    base.saturating_mul(4)
}

/// Build the Tokio multi-threaded runtime with explicit `2 MiB` thread stacks and
/// bounded blocking threads (`worker_threads.max(4) * 4`).
pub fn build_tokio_runtime(worker_threads: usize) -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads.max(1))
        .max_blocking_threads(max_tokio_blocking_threads(worker_threads))
        .thread_stack_size(THREAD_STACK_BYTES)
        .thread_name("cortex-tokio")
        .enable_all()
        .build()
}

/// Build a lightweight single-thread Tokio runtime for short-lived hook/client IPC round-trips
/// without allocating extra worker threads or `2 MiB` thread stacks.
pub fn build_current_thread_tokio_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

/// Zero-`unsafe` bounded concurrency semaphore limiting simultaneous neural forward passes
/// so concurrent daemon RPCs do not thrash BLAS/GCD and CPU caches.
pub struct InferencePermitPool {
    state: Mutex<usize>,
    cvar: Condvar,
}

pub struct InferencePermitGuard<'a> {
    pool: &'a InferencePermitPool,
}

impl Drop for InferencePermitGuard<'_> {
    fn drop(&mut self) {
        let mut avail = self.pool.state.lock().unwrap_or_else(|e| e.into_inner());
        *avail = avail.saturating_add(1);
        self.pool.cvar.notify_one();
    }
}

impl InferencePermitPool {
    pub fn for_host_parallelism() -> Self {
        let cores = thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(2);
        let permits = if cores >= 6 { 3 } else { 2 };
        Self {
            state: Mutex::new(permits),
            cvar: Condvar::new(),
        }
    }

    pub fn acquire(&self) -> InferencePermitGuard<'_> {
        let mut avail = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while *avail == 0 {
            avail = self.cvar.wait(avail).unwrap_or_else(|e| e.into_inner());
        }
        *avail -= 1;
        InferencePermitGuard { pool: self }
    }
}

/// Leaf lock tracker allowing background neural work (`TranscriptIngestWorker` and startup
/// warmup) to yield cleanly between units of work whenever foreground RPCs are active.
#[derive(Default)]
pub struct ForegroundActivityTracker {
    active_count: Mutex<usize>,
    cvar: Condvar,
}

pub struct ForegroundActivityGuard<'a> {
    tracker: &'a ForegroundActivityTracker,
}

impl Drop for ForegroundActivityGuard<'_> {
    fn drop(&mut self) {
        let mut count = self
            .tracker
            .active_count
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *count = count.saturating_sub(1);
        if *count == 0 {
            self.tracker.cvar.notify_all();
        }
    }
}

impl ForegroundActivityTracker {
    pub fn enter(&self) -> ForegroundActivityGuard<'_> {
        let mut count = self.active_count.lock().unwrap_or_else(|e| e.into_inner());
        *count = count.saturating_add(1);
        ForegroundActivityGuard { tracker: self }
    }

    pub fn notify_all(&self) {
        let _guard = self.active_count.lock().unwrap_or_else(|e| e.into_inner());
        self.cvar.notify_all();
    }

    pub fn wait_while_busy(
        &self,
        max_wait: std::time::Duration,
        stop: Option<&std::sync::atomic::AtomicBool>,
    ) {
        if stop.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire)) {
            return;
        }
        let deadline = std::time::Instant::now() + max_wait;
        let mut count = self.active_count.lock().unwrap_or_else(|e| e.into_inner());
        while *count > 0 {
            if stop.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire)) {
                break;
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                break;
            }
            let (next_count, wait_res) = self
                .cvar
                .wait_timeout(count, deadline.saturating_duration_since(now))
                .unwrap_or_else(|e| e.into_inner());
            count = next_count;
            if wait_res.timed_out() {
                break;
            }
        }
    }
}

/// Spawn a dedicated OS worker thread (e.g. SQLite writer or file watcher) with a `2 MiB` stack.
pub fn spawn_cortex_worker<F, T>(name: &str, f: F) -> std::io::Result<thread::JoinHandle<T>>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    thread::Builder::new()
        .name(name.to_string())
        .stack_size(THREAD_STACK_BYTES)
        .spawn(f)
}

/// Canonical SentencePiece-to-XLM-RoBERTa Fairseq `+1` token ID mapping and active target
/// quantization profile tag (re-exported from `cortex_core::tensor` SSOT).
pub use cortex_core::tensor::{active_quant_profile_id, sp_to_xlmr_token_id};

/// Three-tier initialization policy governing whether a CLI subcommand is allowed to open
/// `cortex.sqlite` / `cortex_code.sqlite` (`SqlitePool`) or load ML embedding model weights
/// (`ADR-0006` §2, `M2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandInitPolicy {
    /// Strictly zero `SqlitePool` opens AND zero ML model weight loads (`< 15 ms` hooks,
    /// `< 120 MB` CI RSS): `ci-check`, `synthesize-rule`, `doctor`, `calibrate`, `rules lint`,
    /// `rules pack verify`, `adr lint`/`audit`/`add`/`veto`/`stamp` (without `--db`),
    /// `toolchain`, `spec`, `devcontainer`, `service`, `version`, and tool/prompt hooks.
    StatelessZeroDb,
    /// SQLite read/write allowed, strictly zero ML model weight loads: `upgrade`, `grant`,
    /// `audit`, `stats`, `tui --snapshot|--json`, `adr site`, and `mcp-stdio`.
    SqliteOnlyZeroModel,
    /// Full SQLite + lazy single-load (`OnceLock`) neural embedding worker on explicit `2 MiB`
    /// worker stacks (`serve`, `eval`, `consolidate`, `recall`, `status`, `init`, `bootstrap`,
    /// `decide`, `approve`, `reject`, `export-rule`, `sync`, `outbox`, `critic`, `scip`, `orchestrate`).
    LazyStatefulAllowed,
}

impl CommandInitPolicy {
    #[inline]
    pub const fn capability_tier(self) -> RuntimeCapabilityTier {
        match self {
            Self::StatelessZeroDb => RuntimeCapabilityTier::StatelessZeroDb,
            Self::SqliteOnlyZeroModel => RuntimeCapabilityTier::SqliteOnlyZeroModel,
            Self::LazyStatefulAllowed => RuntimeCapabilityTier::LazyStatefulAllowed,
        }
    }

    #[inline]
    pub const fn allows_sqlite(self) -> bool {
        !matches!(self, Self::StatelessZeroDb)
    }

    #[inline]
    pub const fn allows_ml_models(self) -> bool {
        matches!(self, Self::LazyStatefulAllowed)
    }

    #[inline]
    pub const fn allows_heavy_resources(self) -> bool {
        self.allows_ml_models()
    }
}

/// Subcommand-gated `OnceLock` resource container paired with the active `AtomicU8` runtime
/// capability guard (`cortex_core::db::RuntimeCapabilityTier`) ensuring `StatelessZeroDb`
/// commands open `0` `SqlitePool` connections and load `0` ML weights, while
/// `SqliteOnlyZeroModel` commands load `0` ML weights.
pub struct SubcommandLazyResource<T> {
    policy: CommandInitPolicy,
    cell: OnceLock<T>,
    init_calls: AtomicUsize,
    init_lock: Mutex<()>,
}

impl<T> SubcommandLazyResource<T> {
    pub const fn new(policy: CommandInitPolicy) -> Self {
        Self {
            policy,
            cell: OnceLock::new(),
            init_calls: AtomicUsize::new(0),
            init_lock: Mutex::new(()),
        }
    }

    /// Return the configured 3-tier [`CommandInitPolicy`] for this subcommand.
    #[inline]
    pub const fn policy(&self) -> CommandInitPolicy {
        self.policy
    }

    /// Activate this policy as the process-wide `AtomicU8` runtime capability guard
    /// checked inside `SqlitePool::open*` and `neural_embed::resolve_workspace_embedder*`.
    #[inline]
    pub fn activate_process_policy(&self) {
        set_process_runtime_capability(self.policy.capability_tier());
    }

    /// Activate this policy for the current thread only (RAII guard for parallel unit tests).
    #[inline]
    pub fn enter_scoped_policy(&self) -> ScopedRuntimeCapabilityGuard {
        enter_scoped_runtime_capability(self.policy.capability_tier())
    }

    #[inline]
    pub fn is_initialized(&self) -> bool {
        self.cell.get().is_some()
    }

    #[inline]
    pub fn init_call_count(&self) -> usize {
        self.init_calls.load(Ordering::SeqCst)
    }

    pub fn get_or_try_init<F>(&self, init: F) -> Result<&T, String>
    where
        F: FnOnce() -> Result<T, String>,
    {
        if !self.policy.allows_ml_models() {
            return Err(format!(
                "RUNTIME_POLICY_VIOLATION: {} policy forbids initializing heavy ML/stateful resources",
                self.policy.capability_tier().as_str()
            ));
        }
        enforce_ml_model_load_allowed("SubcommandLazyResource::get_or_try_init")?;
        if let Some(val) = self.cell.get() {
            return Ok(val);
        }
        let _guard = self
            .init_lock
            .lock()
            .map_err(|_| "lazy resource mutex poisoned".to_string())?;
        if let Some(val) = self.cell.get() {
            return Ok(val);
        }
        self.init_calls.fetch_add(1, Ordering::SeqCst);
        let created = init()?;
        let _ = self.cell.set(created);
        self.cell
            .get()
            .ok_or_else(|| "OnceLock failed to store initialized resource".to_string())
    }
}

/// Verify in-process `ast-grep-core` + `ast-grep-language` execution without spawning
/// any external subprocess (`DOC-02` smoke gate).
pub fn verify_in_process_ast_engine() -> Result<usize, String> {
    use ast_grep_language::{Language, SupportLang};

    let snippet = "fn guard_route() { let token = verify_session(); }";
    let grep = SupportLang::Rust.ast_grep(snippet);
    let matches = grep
        .root()
        .find_all("let $VAR = $CALL()")
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        return Err(format!(
            "unexpected in-process ast-grep match count: expected 1, got {}",
            matches.len()
        ));
    }
    Ok(matches.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fairseq_token_mapping_preserves_special_and_shifted_ids() {
        assert_eq!(sp_to_xlmr_token_id(0), 3);
        assert_eq!(sp_to_xlmr_token_id(1), 0);
        assert_eq!(sp_to_xlmr_token_id(2), 2);
        assert_eq!(sp_to_xlmr_token_id(3), 4);
        assert_eq!(sp_to_xlmr_token_id(249_999), 250_000);
    }

    #[test]
    fn stateless_gate_touches_zero_heavy_resources() {
        let stateless: SubcommandLazyResource<u64> =
            SubcommandLazyResource::new(CommandInitPolicy::StatelessZeroDb);
        assert!(!stateless.is_initialized());
        assert_eq!(stateless.init_call_count(), 0);
        assert!(!stateless.policy().allows_sqlite());
        assert!(!stateless.policy().allows_ml_models());

        let err = stateless
            .get_or_try_init(|| Ok(99))
            .expect_err("StatelessZeroDb gate must reject heavy init");
        assert!(err.contains("forbids"));
        assert!(!stateless.is_initialized());
        assert_eq!(stateless.init_call_count(), 0);

        let sqlite_only: SubcommandLazyResource<u64> =
            SubcommandLazyResource::new(CommandInitPolicy::SqliteOnlyZeroModel);
        assert!(sqlite_only.policy().allows_sqlite());
        assert!(!sqlite_only.policy().allows_ml_models());
        let err_sql = sqlite_only
            .get_or_try_init(|| Ok(77))
            .expect_err("SqliteOnlyZeroModel gate must reject ML init");
        assert!(err_sql.contains("forbids"));
        assert_eq!(sqlite_only.init_call_count(), 0);
    }

    #[test]
    fn m2_runtime_guard_rejects_sqlite_and_ml_under_stateless_and_ml_under_sqlite_only() {
        use crate::neural_embed::{
            resolve_workspace_embedder, resolve_workspace_embedder_detailed,
            EmbedderResolveOptions, EmbedderSelectionMode,
        };
        use std::path::PathBuf;

        let emb_opts = EmbedderResolveOptions::for_cortex_home(
            PathBuf::from("/tmp/cx-m2-nonexistent"),
            EmbedderSelectionMode::Deterministic,
        );

        // 1. StatelessZeroDb blocks BOTH SqlitePool opens AND embedder resolution.
        {
            let gate = SubcommandLazyResource::<()>::new(CommandInitPolicy::StatelessZeroDb);
            let _scoped = gate.enter_scoped_policy();
            let db_err = cortex_core::SqlitePool::open_cortex_in_memory(1)
                .err()
                .expect("StatelessZeroDb must block SqlitePool::open_cortex_in_memory");
            assert!(db_err.to_string().contains("RUNTIME_POLICY_VIOLATION"));

            let ml_err = resolve_workspace_embedder(&emb_opts)
                .err()
                .expect("StatelessZeroDb must block resolve_workspace_embedder");
            assert!(ml_err.contains("RUNTIME_POLICY_VIOLATION"));

            let detailed_err = resolve_workspace_embedder_detailed(&emb_opts)
                .err()
                .expect("StatelessZeroDb must block resolve_workspace_embedder_detailed");
            assert!(detailed_err.contains("RUNTIME_POLICY_VIOLATION"));
        }

        // 2. SqliteOnlyZeroModel allows SqlitePool opens, blocks embedder resolution.
        {
            let gate = SubcommandLazyResource::<()>::new(CommandInitPolicy::SqliteOnlyZeroModel);
            let _scoped = gate.enter_scoped_policy();
            assert!(cortex_core::SqlitePool::open_cortex_in_memory(1).is_ok());

            let ml_err = resolve_workspace_embedder(&emb_opts)
                .err()
                .expect("SqliteOnlyZeroModel must block resolve_workspace_embedder");
            assert!(ml_err.contains("RUNTIME_POLICY_VIOLATION"));
        }

        // 3. LazyStatefulAllowed permits both SqlitePool and embedder resolution.
        {
            let gate = SubcommandLazyResource::<()>::new(CommandInitPolicy::LazyStatefulAllowed);
            let _scoped = gate.enter_scoped_policy();
            assert!(cortex_core::SqlitePool::open_cortex_in_memory(1).is_ok());
            assert!(resolve_workspace_embedder_detailed(&emb_opts).is_ok());
        }
    }

    #[test]
    fn stateful_gate_initializes_lazily_once() {
        let stateful: SubcommandLazyResource<String> =
            SubcommandLazyResource::new(CommandInitPolicy::LazyStatefulAllowed);
        assert!(!stateful.is_initialized());
        assert_eq!(stateful.init_call_count(), 0);

        let v1 = stateful
            .get_or_try_init(|| Ok("engine-ready".to_string()))
            .expect("first lazy init must succeed");
        assert_eq!(v1, "engine-ready");
        assert_eq!(stateful.init_call_count(), 1);

        let v2 = stateful
            .get_or_try_init(|| Ok("should-not-run".to_string()))
            .expect("second read must reuse OnceLock");
        assert_eq!(v2, "engine-ready");
        assert_eq!(stateful.init_call_count(), 1);
    }

    #[test]
    fn worker_and_tokio_runtime_use_2mib_stacks() {
        init_cortex_runtimes(2).expect("rayon pool init");
        let handle = spawn_cortex_worker("cortex-test-worker", || 40usize + 2)
            .expect("spawn worker with 2 MiB stack");
        assert_eq!(handle.join().expect("join worker"), 42);

        let rt = build_tokio_runtime(2).expect("build tokio runtime");
        let out = rt.block_on(async { 7usize * 6 });
        assert_eq!(out, 42);
    }

    #[test]
    fn tokio_runtime_bounds_max_blocking_threads() {
        use std::sync::{Arc, Condvar, Mutex};
        use std::time::Duration;

        assert_eq!(max_tokio_blocking_threads(0), 16);
        assert_eq!(max_tokio_blocking_threads(1), 16);
        assert_eq!(max_tokio_blocking_threads(2), 16);
        assert_eq!(max_tokio_blocking_threads(4), 16);
        assert_eq!(max_tokio_blocking_threads(6), 24);

        let cap = max_tokio_blocking_threads(2);
        let rt = build_tokio_runtime(2).expect("build tokio runtime");
        rt.block_on(async move {
            let gate = Arc::new((Mutex::new(false), Condvar::new()));
            let (entered_tx, entered_rx) = std::sync::mpsc::channel::<usize>();
            let mut handles = Vec::with_capacity(cap + 1);

            for idx in 0..cap {
                let gate_c = Arc::clone(&gate);
                let tx = entered_tx.clone();
                handles.push(tokio::task::spawn_blocking(move || {
                    let _ = tx.send(idx);
                    let (lock, cvar) = &*gate_c;
                    let mut released = lock.lock().expect("gate lock");
                    while !*released {
                        let (guard, timeout) = cvar
                            .wait_timeout(released, Duration::from_secs(3))
                            .expect("gate wait");
                        released = guard;
                        if timeout.timed_out() {
                            break;
                        }
                    }
                }));
            }

            for _ in 0..cap {
                entered_rx
                    .recv_timeout(Duration::from_secs(2))
                    .expect("all capped blocking threads must run concurrently");
            }

            let overflow_started = Arc::new(AtomicUsize::new(0));
            let overflow_c = Arc::clone(&overflow_started);
            handles.push(tokio::task::spawn_blocking(move || {
                overflow_c.fetch_add(1, Ordering::SeqCst);
            }));

            tokio::time::sleep(Duration::from_millis(30)).await;
            assert_eq!(
                overflow_started.load(Ordering::SeqCst),
                0,
                "9th blocking task must wait while all {cap} blocking threads are busy"
            );

            {
                let (lock, cvar) = &*gate;
                *lock.lock().expect("release lock") = true;
                cvar.notify_all();
            }

            for handle in handles {
                handle.await.expect("blocking task join");
            }
            assert_eq!(overflow_started.load(Ordering::SeqCst), 1);
        });
    }

    #[test]
    fn in_process_ast_engine_smoke_passes() {
        let count = verify_in_process_ast_engine().expect("in-process ast-grep must succeed");
        assert_eq!(count, 1);
    }
}
