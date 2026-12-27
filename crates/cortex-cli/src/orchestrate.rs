//! `cortex orchestrate`: Thin Meta-Harness over External `srt` / `container-use` Isolation
//! (`EP-06`, `AC-06.1`, `AC-06.2`, `MP-V33-01`, `EXO-V33-04`, `QA-Gate` `#L107`, `D12`, `D13`).
//!
//! Architecture & Security Invariants:
//! 1. **Zero Homemade VMM:** Delegates process/filesystem/network isolation to Anthropic `srt`
//!    (`profiles/.srt-settings.json`) or Dagger `container-use` (`.container-use/environment.json`),
//!    with `direct-test` available for deterministic host-side state-machine integration tests.
//! 2. **Immutable `0400` Policy Staging Outside Worktree & `/tmp` (`5`-Harness Matrix):** Loads
//!    `profiles/.srt-settings.json` from trusted `<task_base>` Git object blob when present, enforces
//!    `denyRead` and `denyWrite` protection across all 5 agent harnesses (`.agents`, `.claude`, `.cursor`,
//!    `.opencode`, `opencode.json`, `opencode.jsonc`, `.pi`, plus `.gemini`, `~/.config/opencode`,
//!    and `~/.pi`), stages an immutable `0400` regular file (`O_NOFOLLOW`) inside `0700`
//!    `<cortex_home>/run/` (strictly outside the worktree and never `/tmp`), and re-verifies `O_NOFOLLOW`
//!    ownership, `0400` mode, and `SHA-256` digest before and after EVERY step.
//! 3. **Dirty + Untracked Worktree Snapshot (`GIT_INDEX_FILE`):** Captures both tracked modifications
//!    and untracked files via a temporary `GIT_INDEX_FILE` (`git add -A && git write-tree`) without
//!    mutating `.git/index` (even when `.git` is read-only inside the subagent sandbox).
//! 4. **Pre-Run Ignored `.env*` / Governance Baseline (`QA-Gate` `#L107`):** Records `(rel_path, sha256)`
//!    for any pre-existing `.gitignore`-ignored protected file before Attempt 1 so an untouched local
//!    `.env.local` causes `0` false positives, while any newly added, modified, deleted, or symlinked
//!    ignored `.env*` / `.agents/**` / `.opencode/**` / `.pi/**` file halts immediately with `EXIT 78`.
//! 5. **Zero-Retry Tamper (`78`) & Suppression Bypass (`80`) Halts, Bounded `1 + max_retries` (`81`).**
//! 6. **Subagent Epistemic Quarantine (`origin_trace_id`):** Injects `CORTEX_ORIGIN_TRACE_ID` and
//!    `CORTEX_EPISTEMIC_DEFAULT=PROVISIONAL`; any candidate utterance ingested via `orchestrate` is
//!    quarantined strictly as `PROVISIONAL` + `local_only` and can never self-corroborate to `HUMAN_VERIFIED`.

#![forbid(unsafe_code)]

pub mod agent_presets;
pub mod barrier;
pub mod checkpoint;
pub mod git_snapshot;
pub mod redactor;
pub mod repair_loop;
pub mod runners;
pub mod sandbox_container;
pub mod sandbox_srt;
pub mod sarif_repair;
pub mod secret_proxy;
pub mod session_prepare;
pub mod srt_profile;
pub mod srt_tmpdir;
pub mod worktree;

#[cfg(test)]
mod tests;

pub use checkpoint::{OrchestrateResumeCheckpoint, append_resume_hint_to_cmd};
pub use git_snapshot::snapshot_working_tree_to_oid;
pub use runners::{
    OrchestrateAgentHarness, OrchestrateRunnerKind, build_agy_agent_cmd, build_claude_agent_cmd,
    build_codex_agent_cmd, build_opencode_agent_cmd, build_pi_agent_cmd,
    resolve_orchestrate_agent_cmd, resolve_orchestrate_agent_cmd_and_harness,
};
pub use sandbox_container::CANONICAL_CONTAINER_USE_ENV_JSON;
pub use sandbox_srt::{
    CANONICAL_SRT_SETTINGS_JSON, SrtStagingConfig, StagedSrtSettingsResult,
    build_staged_srt_settings,
};
pub use sarif_repair::{
    MAX_SARIF_REPAIR_BYTES, SarifRepairFinding, format_sarif_repair_feedback,
    format_sarif_repair_feedback_scoped, parse_sarif_findings_for_repair,
};
pub use secret_proxy::{REDACTED_SECRET_PLACEHOLDER, SecretEnvSanitizer};
pub use worktree::IsolatedWorktreeGuard;

use crate::ci_check::CiCheckReport;
use crate::ci_check::adr_attribution::format_rule_adr_attribution_suffix;
use crate::exit_codes::{
    CORTEX_ERR_SANDBOX_UNAVAILABLE, CORTEX_ERR_SHALLOW_REPO, CanonicalExitCode,
};
use crate::xml_envelope::generate_csprng_nonce_128;
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

pub(crate) fn generate_origin_trace_id(explicit: Option<&str>) -> Result<String, (u8, String)> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        if raw.len() > 128
            || raw.bytes().any(|b| {
                !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
            })
        {
            return Err((
                CORTEX_ERR_SHALLOW_REPO,
                format!("invalid `--origin-trace-id` `{raw}`"),
            ));
        }
        return Ok(raw.to_string());
    }
    let nonce = generate_csprng_nonce_128()
        .unwrap_or_else(|_| format!("{:032x}", std::process::id() as u128));
    Ok(format!("orch-trace-{}", &nonce[..24]))
}

#[derive(Debug, Clone)]
pub struct OrchestrateOptions {
    pub workspace: PathBuf,
    pub cortex_home: PathBuf,
    pub runner: String,
    pub agent: Option<String>,
    pub cmd: String,
    pub base: Option<String>,
    pub worktree: bool,
    pub from_sarif: Option<PathBuf>,
    pub resume_trace_id: Option<String>,
    pub redact_secrets: bool,
    pub allow_secret_env: Vec<String>,
    pub base_scip: Option<PathBuf>,
    pub head_scip: Option<PathBuf>,
    pub max_retries: u8,
    pub test_cmd: Option<String>,
    pub srt_bin: Option<PathBuf>,
    pub container_use_bin: Option<PathBuf>,
    pub srt_settings_override: Option<PathBuf>,
    pub origin_trace_id: Option<String>,
    pub db_path: Option<PathBuf>,
    pub candidate_utterances: Vec<String>,
    pub candidate_lang: Option<String>,
    pub json: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrchestrateAttemptRecord {
    pub attempt: u8,
    pub runner_exit_code: i32,
    pub snapshot_tree_oid: String,
    pub ci_exit_code: u8,
    pub test_exit_code: Option<i32>,
    pub outcome: String,
    pub feedback_summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrchestrateReport {
    pub state: String,
    pub exit_code: u8,
    pub runner: String,
    pub origin_trace_id: String,
    pub epistemic_default: String,
    pub task_base_oid: String,
    pub final_tree_oid: Option<String>,
    pub attempts_used: u8,
    pub max_attempts: u8,
    pub staged_srt_settings_sha256: String,
    pub ignored_baseline_count: usize,
    pub tampered_paths: Vec<String>,
    pub bypass_suppressions: Vec<String>,
    pub quarantined_node_uids: Vec<String>,
    pub attempt_history: Vec<OrchestrateAttemptRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_symbol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

impl OrchestrateReport {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn fail(
        runner: &str,
        origin_trace_id: String,
        task_base_oid: String,
        max_attempts: u8,
        staged_sha: String,
        ignored_baseline_count: usize,
        exit_code: u8,
        state: &str,
        message: String,
    ) -> Self {
        let symbol = CanonicalExitCode::from_u8(exit_code)
            .map(|c| c.symbol().to_string())
            .unwrap_or_else(|| state.to_string());
        Self {
            state: state.to_string(),
            exit_code,
            runner: runner.to_string(),
            origin_trace_id,
            epistemic_default: "PROVISIONAL".to_string(),
            task_base_oid,
            final_tree_oid: None,
            attempts_used: 0,
            max_attempts,
            staged_srt_settings_sha256: staged_sha,
            ignored_baseline_count,
            tampered_paths: Vec::new(),
            bypass_suppressions: Vec::new(),
            quarantined_node_uids: Vec::new(),
            attempt_history: Vec::new(),
            error_symbol: Some(symbol),
            error_message: Some(message),
        }
    }
}

pub(crate) fn format_ci_feedback(ci_report: &CiCheckReport, strictly_local: bool) -> String {
    let mut lines = Vec::new();
    if let Some(ref msg) = ci_report.error_message {
        lines.push(msg.clone());
    }
    for v in &ci_report.tier1_blocking_violations {
        let adr_suffix = format_rule_adr_attribution_suffix(
            &ci_report.rule_adr_attributions,
            &v.rule_id,
            strictly_local,
        );
        lines.push(format!(
            "[{} / {}] {}:{}:{}: {}{}",
            v.rule_id, v.severity, v.file_path, v.start_line, v.start_col, v.message, adr_suffix
        ));
    }
    for sv in &ci_report.tier2_blocking_violations {
        let adr_suffix = format_rule_adr_attribution_suffix(
            &ci_report.rule_adr_attributions,
            &sv.rule_id,
            strictly_local,
        );
        lines.push(format!(
            "[{} / {}] {}:{}: {}{}",
            sv.rule_id, sv.severity, sv.entrypoint_file, sv.entrypoint_line, sv.message, adr_suffix
        ));
    }
    if lines.is_empty() {
        format!("ci-check exited with code {}", ci_report.exit_code)
    } else {
        lines.join("\n")
    }
}

/// Quarantine subagent candidate utterances strictly as `PROVISIONAL` + `local_only`
/// tagged with `origin_trace_id` (`AC-06.2`, `EXO-V33-02`: zero auto-promotion to `HUMAN_VERIFIED`).
pub(crate) fn quarantine_subagent_candidates(
    workspace: &Path,
    cortex_home: &Path,
    explicit_db: Option<&Path>,
    origin_trace_id: &str,
    candidates: &[String],
) -> Result<Vec<String>, (u8, String)> {
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    let db_path = match explicit_db {
        Some(p) => p.to_path_buf(),
        None => cortex_home.join("cortex.sqlite"),
    };
    if let Some(parent) = db_path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|e| {
                (
                    CORTEX_ERR_SANDBOX_UNAVAILABLE,
                    format!("failed creating DB parent `{}`: {e}", parent.display()),
                )
            })?;
    }
    let parent_dir = db_path.parent().unwrap_or(cortex_home);
    let code_db = parent_dir.join("cortex_code.sqlite");
    let snap = parent_dir.join("snapshot.bin");
    let snap_key = parent_dir.join("snapshot.key");

    let engine = crate::serve::CortexCoreBackend::open_daemon_engine(
        cortex_home,
        &db_path,
        Some(&code_db),
        Some(&snap),
        Some(&snap_key),
        2,
    )
    .map_err(|e| {
        (
            CORTEX_ERR_SANDBOX_UNAVAILABLE,
            format!("failed opening CortexEngine for subagent quarantine: {e}"),
        )
    })?;

    let canon_ws = fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"cortex-ws-fallback-v3.3:");
    hasher.update(canon_ws.to_string_lossy().as_bytes());
    let hex = hasher.finalize().to_hex();
    let ns = if let Ok((_root, tok_path)) =
        cortex_core::ipc_auth::resolve_cortex_git_token_path(&canon_ws)
    {
        let _ = crate::ipc::ensure_ws_cap_token_at_path(&tok_path);
        crate::ipc::workspace_namespace_from_token_path(&tok_path)
            .unwrap_or_else(|_| format!("ws:{}", &hex.as_str()[..32]))
    } else {
        format!("ws:{}", &hex.as_str()[..32])
    };

    let mut uids = Vec::new();
    for raw_text in candidates {
        let trimmed = raw_text.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut uid_hasher = blake3::Hasher::new();
        uid_hasher.update(b"cortex-subcand-v3.3:");
        uid_hasher.update(ns.as_bytes());
        uid_hasher.update(b":");
        uid_hasher.update(trimmed.as_bytes());
        let uid_hex = uid_hasher.finalize().to_hex();
        let cand_uid = format!("SUBCAND-{}", uid_hex.as_str()[..16].to_ascii_uppercase());

        let existing_opt = engine
            .cortex_pool()
            .acquire()
            .and_then(|conn| cortex_core::db::get_node_by_namespace_and_uid(&conn, &ns, &cand_uid));
        if let Ok(Some(existing)) = existing_opt {
            uids.push(existing.uid);
            continue;
        }

        let now_iso = crate::serve::monotonic_iso8601_utc();
        let mut_id = format!("MUT-SUB-{}", uid_hex.as_str()[16..32].to_ascii_uppercase());
        let title_preview: String = trimmed.chars().take(72).collect();
        let outcome = engine
            .stage_subagent_candidate(&cortex_core::SubagentCandidateRequest {
                uid: &cand_uid,
                namespace: &ns,
                node_type: cortex_core::NodeType::Rule,
                title: &title_preview,
                body: trimmed,
                reversibility: cortex_core::Reversibility::TwoWayDoor,
                requested_epistemic_status: Some(cortex_core::EpistemicStatus::HumanVerified),
                requested_sensitivity: Some(cortex_core::Sensitivity::Shareable),
                origin_trace_id,
                valid_from: &now_iso,
                stage_hitl_promotion_id: Some(&mut_id),
            })
            .map_err(|e| {
                (
                    CORTEX_ERR_SANDBOX_UNAVAILABLE,
                    format!("subagent candidate quarantine failed: {e}"),
                )
            })?;
        uids.push(outcome.node.uid);
    }
    Ok(uids)
}

/// Return the `v3.9.0` deprecation warning for an explicitly supplied `--lang` flag, if any.
pub fn deprecated_lang_flag_warning(subcommand: &str, lang: Option<&str>) -> Option<String> {
    lang.map(|raw| {
        format!(
            "WARNING: `cortex {subcommand} --lang {raw}` is deprecated and ignored in v3.9.0 (scheduled for removal in v4.0.0); U-Gate is language-agnostic."
        )
    })
}

/// Execute the `cortex orchestrate` thin meta-harness loop (`AC-06.1`, `AC-06.2`).
pub fn execute_orchestrate(opts: &OrchestrateOptions) -> OrchestrateReport {
    if let Some(warning) =
        deprecated_lang_flag_warning("orchestrate", opts.candidate_lang.as_deref())
    {
        eprintln!("{warning}");
    }
    repair_loop::run_orchestrate_repair_loop(opts)
}
