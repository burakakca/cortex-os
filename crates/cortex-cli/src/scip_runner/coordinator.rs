//! Per-Workspace `singleflight` + `10s` Debounce Coordinator & Git HEAD Resolver (`AC-04.2`).

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
struct FlightEntry<T: Clone> {
    in_flight: bool,
    last_completed: Option<(Instant, T)>,
}

struct InFlightGuard<'a, T: Clone + Send + 'static> {
    coord: &'a WorkspaceScipCoordinator<T>,
    key: PathBuf,
    armed: bool,
}

impl<T: Clone + Send + 'static> Drop for InFlightGuard<'_, T> {
    fn drop(&mut self) {
        if self.armed {
            let mut map = self
                .coord
                .table
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = map.get_mut(&self.key) {
                entry.in_flight = false;
            }
            self.coord.cvar.notify_all();
        }
    }
}

/// Per-workspace `singleflight` + `10s` debounce coordinator (`§4.1`, `§6.2`, `AC-04.2`).
pub struct WorkspaceScipCoordinator<T: Clone + Send + 'static> {
    debounce_window: Duration,
    table: Mutex<HashMap<PathBuf, FlightEntry<T>>>,
    cvar: Condvar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlightResolution {
    ExecutedLeader,
    DeduplicatedSingleflight,
    DebouncedCached,
}

impl<T: Clone + Send + 'static> WorkspaceScipCoordinator<T> {
    pub fn new(debounce_window: Duration) -> Self {
        Self {
            debounce_window,
            table: Mutex::new(HashMap::new()),
            cvar: Condvar::new(),
        }
    }

    /// Execute `leader_fn` at most once concurrently per `canon_workspace` (`singleflight`),
    /// and reuse the last successful output within `debounce_window` unless `force` is `true`.
    pub fn execute_or_coalesce<F>(
        &self,
        canon_workspace: &Path,
        force: bool,
        should_cache: fn(&T) -> bool,
        leader_fn: F,
    ) -> Result<(T, FlightResolution), String>
    where
        F: FnOnce() -> Result<T, String>,
    {
        self.execute_or_coalesce_with_shutdown(
            canon_workspace,
            force,
            None,
            should_cache,
            leader_fn,
        )
    }

    /// Shutdown-aware variant of [`Self::execute_or_coalesce`] that wakes waiting followers
    /// promptly when `shutdown_flag` flips `true` and guarantees panic-safe `in_flight` reset.
    pub fn execute_or_coalesce_with_shutdown<F>(
        &self,
        canon_workspace: &Path,
        force: bool,
        shutdown_flag: Option<&AtomicBool>,
        should_cache: fn(&T) -> bool,
        leader_fn: F,
    ) -> Result<(T, FlightResolution), String>
    where
        F: FnOnce() -> Result<T, String>,
    {
        if shutdown_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
            return Err("SCIP coordinator aborted: daemon shutting down".to_string());
        }
        let key = canon_workspace.to_path_buf();
        let mut map = self
            .table
            .lock()
            .map_err(|_| "SCIP singleflight mutex poisoned".to_string())?;

        if map.get(&key).is_some_and(|e| e.in_flight) {
            let prev_ts = map
                .get(&key)
                .and_then(|e| e.last_completed.as_ref().map(|(t, _)| *t));
            while map.get(&key).is_some_and(|e| e.in_flight) {
                if shutdown_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
                    return Err("SCIP coordinator aborted: daemon shutting down".to_string());
                }
                let (next_map, _) = self
                    .cvar
                    .wait_timeout(map, Duration::from_millis(50))
                    .map_err(|_| "SCIP singleflight condvar poisoned".to_string())?;
                map = next_map;
            }
            if shutdown_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
                return Err("SCIP coordinator aborted: daemon shutting down".to_string());
            }
            if let Some((done_at, val)) = map.get(&key).and_then(|e| e.last_completed.clone())
                && prev_ts != Some(done_at)
            {
                return Ok((val, FlightResolution::DeduplicatedSingleflight));
            }
        }

        if !force
            && let Some((done_at, val)) = map.get(&key).and_then(|e| e.last_completed.clone())
            && done_at.elapsed() < self.debounce_window
        {
            return Ok((val, FlightResolution::DebouncedCached));
        }

        map.entry(key.clone())
            .and_modify(|e| e.in_flight = true)
            .or_insert(FlightEntry {
                in_flight: true,
                last_completed: None,
            });
        drop(map);

        let mut guard = InFlightGuard {
            coord: self,
            key: key.clone(),
            armed: true,
        };
        let result = leader_fn();

        let mut map_after = self
            .table
            .lock()
            .map_err(|_| "SCIP singleflight mutex poisoned".to_string())?;
        if let Some(entry) = map_after.get_mut(&key) {
            entry.in_flight = false;
            if let Ok(ref ok_val) = result
                && should_cache(ok_val)
            {
                entry.last_completed = Some((Instant::now(), ok_val.clone()));
            }
        }
        guard.armed = false;
        self.cvar.notify_all();
        drop(map_after);

        result.map(|v| (v, FlightResolution::ExecutedLeader))
    }
}

/// Resolve `HEAD` commit SHA in `workspace_root` (falling back to `"working-tree"` if unborn).
pub fn resolve_git_head_sha(workspace_root: &Path) -> String {
    if let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(workspace_root)
        .args(["rev-parse", "HEAD"])
        .output()
        && out.status.success()
    {
        let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !sha.is_empty() {
            return sha;
        }
    }
    "working-tree".to_string()
}
