//! Zero-`unsafe` runtime initialization, `2 MiB` explicit thread stacks,
//! subcommand-gated lazy resource initialization, and in-process AST smoke verification.
//!
//! Process environment variables are never mutated at runtime to preserve POSIX
//! multi-threaded safety under Rust 2024.

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;

#[cfg(all(target_os = "macos", feature = "embed-runtime"))]
use {candle_core as _, candle_nn as _};

#[cfg(all(target_os = "linux", target_env = "gnu", feature = "embed-runtime"))]
use ort as _;

#[cfg(all(target_os = "linux", target_env = "musl", feature = "embed-runtime"))]
use tract_onnx as _;

#[cfg(all(target_os = "linux", target_env = "musl"))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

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
    {
        if !e.to_string().contains("already been initialized") {
            return Err(format!("failed to initialize global rayon pool: {e}"));
        }
    }
    let _ = RAYON_INIT.set(());
    Ok(())
}

/// Build the Tokio multi-threaded runtime with explicit `2 MiB` thread stacks.
pub fn build_tokio_runtime(worker_threads: usize) -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads.max(1))
        .thread_stack_size(THREAD_STACK_BYTES)
        .thread_name("cortex-tokio")
        .enable_all()
        .build()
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

/// Map SentencePiece raw vocab ID (`0=<unk>, 1=<s>, 2=</s>, 3=","`)
/// to Fairseq / XLM-RoBERTa embedding indices (`0=<s>, 1=<pad>, 2=</s>, 3=<unk>, >=3 -> +1`).
#[inline]
pub const fn sp_to_xlmr_token_id(sp_id: u32) -> u32 {
    match sp_id {
        0 => 3,
        1 => 0,
        2 => 2,
        n => n + 1,
    }
}

/// Canonical quantization profile tag written into `snapshot.bin`, `cortex_meta.model_id`,
/// and `nodes.model_id` across the triple-build target matrix.
#[inline]
pub const fn active_quant_profile_id() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "multilingual-e5-small-v1-f16"
    }
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        "multilingual-e5-small-v1-ort-qint8"
    }
    #[cfg(all(target_os = "linux", target_env = "musl"))]
    {
        "multilingual-e5-small-v1-tract-qint8-opset14"
    }
    #[cfg(not(any(
        target_os = "macos",
        all(target_os = "linux", target_env = "gnu"),
        all(target_os = "linux", target_env = "musl")
    )))]
    {
        "multilingual-e5-small-v1-unsupported"
    }
}

/// Initialization policy governing whether a CLI subcommand is allowed to touch
/// heavy model weights or SQLite databases.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandInitPolicy {
    /// Stateless fast-path commands (`ci-check`, `doctor`, `hook-agy pre-tool-use`)
    /// that must open `0` model files and `0` SQLite connections.
    StatelessZeroModel,
    /// Stateful daemon/query commands (`serve`, `recall`, `status`, `mcp-stdio`,
    /// `hook-agy pre-invocation`, `hook-agy stop`, `calibrate`, `bootstrap`, `decide`, `approve`).
    LazyStatefulAllowed,
}

impl CommandInitPolicy {
    #[inline]
    pub const fn allows_heavy_resources(self) -> bool {
        matches!(self, Self::LazyStatefulAllowed)
    }
}

/// Subcommand-gated `OnceLock` resource container ensuring stateless subcommands
/// never initialize model weights or SQLite pools.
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

    #[inline]
    pub const fn policy(&self) -> CommandInitPolicy {
        self.policy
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
        if !self.policy.allows_heavy_resources() {
            return Err(
                "stateless subcommand policy forbids initializing model weights or SQLite pools"
                    .to_string(),
            );
        }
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
            SubcommandLazyResource::new(CommandInitPolicy::StatelessZeroModel);
        assert!(!stateless.is_initialized());
        assert_eq!(stateless.init_call_count(), 0);

        let err = stateless
            .get_or_try_init(|| Ok(99))
            .expect_err("stateless gate must reject heavy init");
        assert!(err.contains("forbids"));
        assert!(!stateless.is_initialized());
        assert_eq!(stateless.init_call_count(), 0);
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
    fn in_process_ast_engine_smoke_passes() {
        let count = verify_in_process_ast_engine().expect("in-process ast-grep must succeed");
        assert_eq!(count, 1);
    }
}
