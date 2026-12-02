//! Daemon-mediated secret-protected SCIP OS sandbox runner (`AC-04.2`, `MP-V33-04`, `#34`, `#70`).

#![forbid(unsafe_code)]

mod assets;
mod coordinator;
mod dirs;
mod embedded_profiles;
mod exec;
pub(crate) mod os_proc;
mod pipeline;
mod process;
mod worktree;

#[cfg(test)]
mod tests;

use std::time::Duration;

pub const DEFAULT_SCIP_TIMEOUT: Duration = Duration::from_secs(180);
pub const MIN_SCIP_TIMEOUT_SECS: u64 = 1;
pub const MAX_SCIP_TIMEOUT_SECS: u64 = 1800;
pub const DEFAULT_DEBOUNCE_WINDOW: Duration = Duration::from_secs(10);

pub use assets::{materialize_trusted_sandbox_assets, verify_scip_regular_file_within_root};
pub use coordinator::{FlightResolution, WorkspaceScipCoordinator, resolve_git_head_sha};
pub use dirs::{
    CanonicalScipDirs, ProjectMarkerKind, compute_workspace_lockfile_digest,
    compute_workspace_scip_hash, default_indexer_shell_cmd, detect_project_marker,
};
pub use embedded_profiles::{EMBEDDED_LINUX_SANDBOX_SCRIPT, EMBEDDED_MACOS_SEATBELT_PROFILE};
pub use exec::{
    SandboxExecOutcome, SandboxExecParams, execute_linux_sandbox_scip,
    execute_macos_seatbelt_scip, execute_platform_sandboxed_scip,
};
pub use pipeline::{ScipPipelineContext, run_full_scip_pipeline};
pub use process::{
    detect_host_total_memory_bytes, enforce_ci_ephemeral_gate, recommended_node_options,
};
pub use worktree::stage_shadow_worktree;
