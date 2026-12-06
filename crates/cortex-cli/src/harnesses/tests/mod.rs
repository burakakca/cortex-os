//! Unit tests for the 6-harness governance architecture (`D3`, `D4`, `D12`, `D13`, `GAP-02/03/07/09`).

#![forbid(unsafe_code)]

mod adr0017_delegation;
mod adr0020_tiers_and_ro_shell;
mod adr0022_cli_governance;
mod bootstrap_and_parity;
mod path_and_suppression;
mod shell_guard;
mod stateless_and_stop;
mod wave1_security_and_isolation;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static HARNESS_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

pub(super) fn temp_test_dir(tag: &str) -> PathBuf {
    let id = HARNESS_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("cx-hmod-{tag}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

pub(super) fn stateless_marker_dirs() -> Vec<PathBuf> {
    let euid = crate::ipc::current_euid();
    let env_dir = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    [
        env_dir("CORTEX_HOME").map(|p| p.join("run").join("dedup")),
        env_dir("HOME").map(|p| p.join(".cortex").join("run").join("dedup")),
        env_dir("XDG_RUNTIME_DIR").map(|p| p.join("cortex-dedup")),
        Some(std::env::temp_dir().join(format!("cortex-dedup-{euid}"))),
        Some(std::env::temp_dir()),
    ]
    .into_iter()
    .flatten()
    .collect()
}

pub(super) fn stateless_scope_prefix(ws: &Path, session: &str) -> String {
    let canonical_ws = fs::canonicalize(ws).unwrap_or_else(|_| ws.to_path_buf());
    let mut h = blake3::Hasher::new();
    h.update(canonical_ws.to_string_lossy().as_bytes());
    h.update(b"\0");
    h.update(session.as_bytes());
    if let Some(trace) = std::env::var("CORTEX_ORIGIN_TRACE_ID")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        h.update(b"\0");
        h.update(trace.as_bytes());
    }
    h.finalize().to_hex().as_str()[..24].to_string()
}

pub(super) fn cleanup_stateless_markers(ws: &Path, sessions: &[&str]) {
    let dirs = stateless_marker_dirs();
    for session in sessions {
        let prefix = stateless_scope_prefix(ws, session);
        for dir in &dirs {
            let _ = fs::remove_file(dir.join(format!("cortex-stateless-ctx-{prefix}.seen")));
            let _ = fs::remove_file(dir.join(format!("cortex-offline-notice-{prefix}.seen")));
        }
    }
}