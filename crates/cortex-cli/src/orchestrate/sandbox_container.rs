//! Dagger `container-use` (`.container-use/environment.json`) Trusted Base Loader & `0400`
//! Staging (`EP-06`, `AC-06.1`, `#66`).
//!
//! Strictly reads `.container-use/environment.json` from committed Git `<task_base>` (`git show`),
//! NEVER falling back to untracked or modified working-tree files.

#![forbid(unsafe_code)]

use super::runners::OrchestrateRunnerKind;
use super::sandbox_srt::StagedReadOnlyFile;
use crate::doctor::validate_container_use_env_json_str;
use crate::exit_codes::{CORTEX_ERR_SANDBOX_UNAVAILABLE, POLICY_TAMPER_DETECTED};
use std::path::Path;
use std::process::Command;

/// Embedded canonical `.container-use/environment.json` with full 5-harness, `policy.lock.json`,
/// nested `.cortex`, and `/home/agent/{.gemini,.config/opencode,.pi}` read-only lockdown (`#66`).
///
/// Compiled directly from the single canonical on-disk source via `include_str!`.
pub const CANONICAL_CONTAINER_USE_ENV_JSON: &str =
    include_str!("../../../../.container-use/environment.json");

pub(crate) fn load_trusted_container_use_env_bytes(
    workspace: &Path,
    task_base_oid: &str,
) -> Result<Vec<u8>, (u8, String)> {
    let spec = format!("{task_base_oid}:.container-use/environment.json");
    let show = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args(["show", &spec])
        .output()
        .map_err(|e| {
            (
                CORTEX_ERR_SANDBOX_UNAVAILABLE,
                format!("CORTEX_ERR_SANDBOX_UNAVAILABLE: failed invoking `git show {spec}`: {e}"),
            )
        })?;
    if !show.status.success() {
        return Err((
            CORTEX_ERR_SANDBOX_UNAVAILABLE,
            format!(
                "CORTEX_ERR_SANDBOX_UNAVAILABLE: committed `.container-use/environment.json` missing at `{spec}` (working-tree fallback forbidden)"
            ),
        ));
    }
    let raw_json = String::from_utf8(show.stdout).map_err(|_| {
        (
            POLICY_TAMPER_DETECTED,
            "POLICY_TAMPER_DETECTED: non-UTF-8 `.container-use/environment.json`".to_string(),
        )
    })?;

    validate_container_use_env_json_str(&raw_json).map_err(|e| {
        (
            POLICY_TAMPER_DETECTED,
            format!("POLICY_TAMPER_DETECTED: {e}"),
        )
    })?;
    Ok(raw_json.into_bytes())
}

pub(crate) fn stage_container_use_env_if_needed(
    runner_kind: OrchestrateRunnerKind,
    workspace: &Path,
    task_base_oid: &str,
    canon_run_dir: &Path,
) -> Result<Option<StagedReadOnlyFile>, (u8, String)> {
    if runner_kind != OrchestrateRunnerKind::ContainerUse {
        return Ok(None);
    }
    let cu_bytes = load_trusted_container_use_env_bytes(workspace, task_base_oid)?;
    let staged =
        StagedReadOnlyFile::stage_0400_in_run_dir(canon_run_dir, "cortex-cu-env", &cu_bytes)?;
    Ok(Some(staged))
}
