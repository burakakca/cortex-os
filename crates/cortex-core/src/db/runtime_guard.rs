//! Process-wide + thread-local `AtomicU8` runtime capability guard (`ADR-0006` §2, `M2`, `DF-07`).
//!
//! Enforces the 3-tier `CommandInitPolicy` mechanically inside `SqlitePool::open*`
//! (`cortex.sqlite` and `cortex_code.sqlite`) and neural embedder initialization so:
//! - `StatelessZeroDb` fails closed on ANY `SqlitePool` (`cortex.sqlite` / `cortex_code.sqlite`)
//!   open or ML model weight load, while intentionally keeping `EventsStore::open*`
//!   (`events.sqlite`) outside this guard so `PreToolUse` Tier-2 grant consumption can persist
//!   fail-closed `audit_ledger` entries (`M7`, `DF-07`),
//! - `SqliteOnlyZeroModel` permits `SqlitePool` read/write while failing closed on ML weight loads,
//! - `LazyStatefulAllowed` permits both `SqlitePool` and lazy single-load neural runtimes.

#![forbid(unsafe_code)]

use std::cell::Cell;
use std::io;
use std::sync::atomic::{AtomicU8, Ordering};

const CAP_STATELESS_ZERO_DB: u8 = 0;
const CAP_SQLITE_ONLY_ZERO_MODEL: u8 = 1;
const CAP_LAZY_STATEFUL_ALLOWED: u8 = 2;
const CAP_THREAD_INHERIT: u8 = u8::MAX;

static PROCESS_RUNTIME_CAPABILITY: AtomicU8 = AtomicU8::new(CAP_LAZY_STATEFUL_ALLOWED);

thread_local! {
    static THREAD_RUNTIME_CAPABILITY: Cell<u8> = const { Cell::new(CAP_THREAD_INHERIT) };
}

/// Active runtime resource capability tier checked by SQLite and ML initialization paths (`M2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum RuntimeCapabilityTier {
    /// Strictly 0 SQLite opens and 0 ML model weight loads.
    StatelessZeroDb = CAP_STATELESS_ZERO_DB,
    /// SQLite read/write allowed; strictly 0 ML model weight loads.
    SqliteOnlyZeroModel = CAP_SQLITE_ONLY_ZERO_MODEL,
    /// Full SQLite + lazy single-load neural embedding runtime allowed.
    LazyStatefulAllowed = CAP_LAZY_STATEFUL_ALLOWED,
}

impl RuntimeCapabilityTier {
    #[inline]
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            CAP_STATELESS_ZERO_DB => Self::StatelessZeroDb,
            CAP_SQLITE_ONLY_ZERO_MODEL => Self::SqliteOnlyZeroModel,
            _ => Self::LazyStatefulAllowed,
        }
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StatelessZeroDb => "StatelessZeroDb",
            Self::SqliteOnlyZeroModel => "SqliteOnlyZeroModel",
            Self::LazyStatefulAllowed => "LazyStatefulAllowed",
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
}

/// Install the process-wide runtime capability tier (invoked once by CLI `main.rs` before dispatch).
#[inline]
pub fn set_process_runtime_capability(tier: RuntimeCapabilityTier) {
    PROCESS_RUNTIME_CAPABILITY.store(tier as u8, Ordering::Release);
}

/// Read the active process-wide runtime capability tier without thread-local narrowing.
#[inline]
pub fn process_runtime_capability() -> RuntimeCapabilityTier {
    RuntimeCapabilityTier::from_u8(PROCESS_RUNTIME_CAPABILITY.load(Ordering::Acquire))
}

/// Compute the effective runtime capability tier for the calling thread.
///
/// A thread-local scope may tighten (narrow) the process capability tier (e.g. inside isolated
/// parallel unit tests), but can never weaken a stricter process-wide policy.
#[inline]
pub fn effective_runtime_capability() -> RuntimeCapabilityTier {
    let proc_raw = PROCESS_RUNTIME_CAPABILITY.load(Ordering::Acquire);
    let thread_raw = THREAD_RUNTIME_CAPABILITY.with(Cell::get);
    RuntimeCapabilityTier::from_u8(proc_raw.min(thread_raw))
}

/// RAII guard restricting the calling thread's runtime capability tier until dropped.
pub struct ScopedRuntimeCapabilityGuard {
    prev_raw: u8,
}

impl Drop for ScopedRuntimeCapabilityGuard {
    fn drop(&mut self) {
        THREAD_RUNTIME_CAPABILITY.with(|c| c.set(self.prev_raw));
    }
}

/// Enter a thread-scoped runtime capability tier (restored automatically on `Drop`, even on panic).
pub fn enter_scoped_runtime_capability(
    tier: RuntimeCapabilityTier,
) -> ScopedRuntimeCapabilityGuard {
    let prev_raw = THREAD_RUNTIME_CAPABILITY.with(|c| c.replace(tier as u8));
    ScopedRuntimeCapabilityGuard { prev_raw }
}

/// Fail closed with `PermissionDenied` if the active runtime policy forbids opening `SqlitePool`
/// (`cortex.sqlite` / `cortex_code.sqlite`; `EventsStore` `events.sqlite` is intentionally outside
/// this guard per `ADR-0006` §2 / `DF-07`).
#[inline]
pub fn enforce_sqlite_open_allowed(target_label: &str) -> rusqlite::Result<()> {
    let tier = effective_runtime_capability();
    if tier.allows_sqlite() {
        return Ok(());
    }
    let msg = format!(
        "RUNTIME_POLICY_VIOLATION: {} forbids opening SQLite ({target_label})",
        tier.as_str()
    );
    Err(rusqlite::Error::ToSqlConversionFailure(Box::new(
        io::Error::new(io::ErrorKind::PermissionDenied, msg),
    )))
}

/// Fail closed if the active runtime policy forbids loading ML embedding model weights.
#[inline]
pub fn enforce_ml_model_load_allowed(target_label: &str) -> Result<(), String> {
    let tier = effective_runtime_capability();
    if tier.allows_ml_models() {
        return Ok(());
    }
    Err(format!(
        "RUNTIME_POLICY_VIOLATION: {} forbids loading ML model weights ({target_label})",
        tier.as_str()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::SqlitePool;

    #[test]
    fn m2_stateless_zero_db_blocks_sqlite_and_ml_while_sqlite_only_allows_db_only() {
        assert_eq!(
            effective_runtime_capability(),
            RuntimeCapabilityTier::LazyStatefulAllowed
        );
        assert!(enforce_sqlite_open_allowed("test").is_ok());
        assert!(enforce_ml_model_load_allowed("test").is_ok());

        {
            let _guard = enter_scoped_runtime_capability(RuntimeCapabilityTier::StatelessZeroDb);
            assert_eq!(
                effective_runtime_capability(),
                RuntimeCapabilityTier::StatelessZeroDb
            );
            let err_cortex = SqlitePool::open_cortex_in_memory(1)
                .err()
                .expect("StatelessZeroDb must reject SqlitePool::open_cortex_in_memory");
            assert!(err_cortex.to_string().contains("RUNTIME_POLICY_VIOLATION"));

            let err_code = SqlitePool::open_code_in_memory(1)
                .err()
                .expect("StatelessZeroDb must reject SqlitePool::open_code_in_memory");
            assert!(err_code.to_string().contains("RUNTIME_POLICY_VIOLATION"));

            let tmp_db = std::env::temp_dir().join(format!(
                "cx-m2-stateless-blocked-{}.sqlite",
                std::process::id()
            ));
            let err_file = SqlitePool::open_cortex(&tmp_db, 1)
                .err()
                .expect("StatelessZeroDb must reject file-backed SqlitePool::open_cortex");
            assert!(err_file.to_string().contains("RUNTIME_POLICY_VIOLATION"));
            assert!(!tmp_db.exists(), "StatelessZeroDb must never create SQLite file on disk");

            let err_ml = enforce_ml_model_load_allowed("e5-small")
                .expect_err("StatelessZeroDb must reject ML model loads");
            assert!(err_ml.contains("RUNTIME_POLICY_VIOLATION"));
            assert!(err_ml.contains("StatelessZeroDb"));
        }

        // Restored cleanly after drop.
        assert_eq!(
            effective_runtime_capability(),
            RuntimeCapabilityTier::LazyStatefulAllowed
        );

        {
            let _guard =
                enter_scoped_runtime_capability(RuntimeCapabilityTier::SqliteOnlyZeroModel);
            assert_eq!(
                effective_runtime_capability(),
                RuntimeCapabilityTier::SqliteOnlyZeroModel
            );
            assert!(SqlitePool::open_cortex_in_memory(1).is_ok());
            assert!(SqlitePool::open_code_in_memory(1).is_ok());

            let err_ml = enforce_ml_model_load_allowed("e5-small")
                .expect_err("SqliteOnlyZeroModel must reject ML model loads");
            assert!(err_ml.contains("RUNTIME_POLICY_VIOLATION"));
            assert!(err_ml.contains("SqliteOnlyZeroModel"));
        }

        assert_eq!(
            effective_runtime_capability(),
            RuntimeCapabilityTier::LazyStatefulAllowed
        );
    }
}
