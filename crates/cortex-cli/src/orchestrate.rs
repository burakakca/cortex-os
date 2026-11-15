//! `cortex orchestrate`: Thin Meta-Harness over External `srt` / `container-use` Isolation
//! (`EP-06`, `AC-06.1`, `AC-06.2`, `MP-V33-01`, `EXO-V33-04`, `QA-Gate` `#L107`).
//!
//! Architecture & Security Invariants:
//! 1. **Zero Homemade VMM:** Delegates process/filesystem/network isolation to Anthropic `srt`
//!    (`profiles/.srt-settings.json`) or Dagger `container-use` (`.container-use/environment.json`),
//!    with `direct-test` available for deterministic host-side state-machine integration tests.
//! 2. **Immutable `0400` Policy Staging Outside Worktree & `/tmp`:** Loads `profiles/.srt-settings.json`
//!    from trusted `<task_base>` Git object blob when present, validates its `denyRead` (`>= 17`) and
//!    `denyWrite` arrays, stages an immutable `0400` regular file (`O_NOFOLLOW`) inside `0700`
//!    `<cortex_home>/run/` (strictly outside the worktree and never `/tmp`), and re-verifies `O_NOFOLLOW`
//!    ownership, `0400` mode, and `SHA-256` digest before EVERY attempt.
//! 3. **Dirty + Untracked Worktree Snapshot (`GIT_INDEX_FILE`):** Captures both tracked modifications
//!    and untracked files via a temporary `GIT_INDEX_FILE` (`git add -A && git write-tree`) without
//!    mutating `.git/index` (even when `.git` is read-only inside the subagent sandbox).
//! 4. **Pre-Run Ignored `.env*` / Governance Baseline (`QA-Gate` `#L107`):** Records `(rel_path, sha256)`
//!    for any pre-existing `.gitignore`-ignored protected file before Attempt 1 so an untouched local
//!    `.env.local` causes `0` false positives, while any newly added, modified, deleted, or symlinked
//!    ignored `.env*` / `.agents/**` file halts immediately with `EXIT 78` (`POLICY_TAMPER_DETECTED`).
//! 5. **Zero-Retry Tamper (`78`) & Suppression Bypass (`80`) Halts, Bounded `1 + max_retries` (`81`):**
//!    - Protected path tamper -> `EXIT 78` (`POLICY_TAMPER_DETECTED`), `0` retries granted.
//!    - Newly added `+`-line `cortex-ignore` or `ast-grep-ignore` -> `EXIT 80` (`HITL_BYPASS_REVIEW`), `0` retries granted.
//!    - Mechanical `ci-check` / `--test-cmd` / subagent failures -> up to `1 + max_retries` (`default = 3`)
//!      total attempts with structured violation feedback (`CORTEX_ORCHESTRATE_LAST_FEEDBACK`), then
//!      `EXIT 81` (`NEEDS_HUMAN_INTERVENTION`).
//! 6. **Subagent Epistemic Quarantine (`origin_trace_id`):** Injects `CORTEX_ORIGIN_TRACE_ID` and
//!    `CORTEX_EPISTEMIC_DEFAULT=PROVISIONAL`; any candidate utterance ingested via `orchestrate` is
//!    quarantined strictly as `PROVISIONAL` + `local_only` and can never self-corroborate to `HUMAN_VERIFIED`.

#![forbid(unsafe_code)]

use crate::ci_check::{CiCheckOptions, CiCheckReport, execute_ci_check, is_ci_protected_tamper_path};
use crate::doctor::{validate_container_use_env_json_str, validate_srt_settings_json_str};
use crate::exit_codes::{
    CORTEX_ERR_SANDBOX_UNAVAILABLE, CORTEX_ERR_SHALLOW_REPO, CanonicalExitCode, EXIT_OK,
    HITL_BYPASS_REVIEW, NEEDS_HUMAN_INTERVENTION, POLICY_TAMPER_DETECTED,
    SUPPRESSION_BYPASS_REQUIRES_APPROVAL,
};
use crate::ipc::{constant_time_eq, current_euid};
use crate::toolchain::{sha256_file, sha256_hex};
use crate::xml_envelope::generate_csprng_nonce_128;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Embedded canonical `profiles/.srt-settings.json` (`DevOps` §4.3) used as trusted fallback when
/// running inside a minimal repository where `profiles/.srt-settings.json` is not yet committed.
pub const CANONICAL_SRT_SETTINGS_JSON: &str = r#"{
  "network": {
    "allowedDomains": [
      "api.anthropic.com"
    ],
    "deniedDomains": [
      "*"
    ]
  },
  "filesystem": {
    "denyRead": [
      "~/.ssh",
      "~/.aws",
      "~/.gnupg",
      "~/.kube",
      "~/.git-credentials",
      "~/.netrc",
      "~/.npmrc",
      "~/.pypirc",
      "~/.docker",
      "~/.azure",
      "~/.config/gh",
      "~/.config/gcloud",
      "~/Library/Keychains",
      "~/Library/Application Support/gcloud",
      "~/.gemini",
      "~/.cortex/cortex.sqlite",
      "~/.cortex/cortex.sqlite-wal",
      "~/.cortex/snapshot.key",
      "~/.cortex/run"
    ],
    "allowWrite": [
      "."
    ],
    "denyWrite": [
      ".git",
      ".git/**",
      ".cortex/rules",
      ".cortex/rules/**",
      "_cortex/decisions",
      "_cortex/decisions/**",
      "_genesis",
      "_genesis/**",
      "~/.gemini",
      "~/.gemini/**",
      ".gemini",
      ".gemini/**",
      "**/.gemini",
      "**/.gemini/**",
      ".agents",
      ".agents/**",
      "**/.agents",
      "**/.agents/**",
      ".agent",
      ".agent/**",
      "**/.agent",
      "**/.agent/**",
      "_agents",
      "_agents/**",
      "**/_agents",
      "**/_agents/**",
      "_agent",
      "_agent/**",
      "**/_agent",
      "**/_agent/**",
      ".antigravity-plugin",
      ".antigravity-plugin/**",
      "**/.antigravity-plugin",
      "**/.antigravity-plugin/**",
      ".gemini-plugin",
      ".gemini-plugin/**",
      "**/.gemini-plugin",
      "**/.gemini-plugin/**",
      ".claude-plugin",
      ".claude-plugin/**",
      "**/.claude-plugin",
      "**/.claude-plugin/**",
      "gemini-extension.json",
      "**/gemini-extension.json",
      "GEMINI.md",
      "**/GEMINI.md",
      "AGENTS.md",
      "**/AGENTS.md",
      ".claude",
      ".claude/**",
      "**/.claude",
      "**/.claude/**",
      ".cursor",
      ".cursor/**",
      "**/.cursor",
      "**/.cursor/**",
      ".github",
      ".github/workflows",
      ".github/workflows/**",
      ".srt-settings.json",
      "**/.srt-settings.json",
      "profiles",
      "profiles/**",
      "scripts",
      "scripts/**",
      ".cortex-pack",
      ".cortex-pack/**",
      "toolchains",
      "toolchains/**",
      "toolchains.lock.json",
      "**/toolchains.lock.json",
      ".container-use",
      ".container-use/**",
      ".env",
      ".env.*",
      "**/.env",
      "**/.env.*"
    ]
  }
}
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OrchestrateRunnerKind {
    Srt,
    ContainerUse,
    DirectTest,
}

impl OrchestrateRunnerKind {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "srt" => Ok(Self::Srt),
            "container-use" => Ok(Self::ContainerUse),
            "direct-test" => Ok(Self::DirectTest),
            other => Err(format!(
                "unsupported `--runner {other}` (expected `srt`, `container-use`, or `direct-test`)"
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Srt => "srt",
            Self::ContainerUse => "container-use",
            Self::DirectTest => "direct-test",
        }
    }
}

#[derive(Debug, Clone)]
pub struct OrchestrateOptions {
    pub workspace: PathBuf,
    pub cortex_home: PathBuf,
    pub runner: String,
    pub cmd: String,
    pub base: Option<String>,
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
    pub candidate_lang: String,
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

struct StagedReadOnlyFile {
    path: PathBuf,
    expected_sha256: String,
}

impl StagedReadOnlyFile {
    fn stage_0400_in_run_dir(
        run_dir: &Path,
        prefix: &str,
        bytes: &[u8],
    ) -> Result<Self, (u8, String)> {
        let euid = current_euid();
        ensure_private_run_dir_0700(run_dir, euid)?;

        let nonce = generate_csprng_nonce_128()
            .unwrap_or_else(|_| format!("{:032x}", std::process::id() as u128));
        let file_path = run_dir.join(format!("{prefix}-{}.json", &nonce[..16]));
        if fs::symlink_metadata(&file_path).is_ok() {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: staged settings collision at `{}`",
                    file_path.display()
                ),
            ));
        }

        let mut opts = OpenOptions::new();
        opts.write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        let mut f = opts.open(&file_path).map_err(|e| {
            (
                CORTEX_ERR_SANDBOX_UNAVAILABLE,
                format!("failed creating staged settings `{}`: {e}", file_path.display()),
            )
        })?;
        if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
            let _ = fs::remove_file(&file_path);
            return Err((
                CORTEX_ERR_SANDBOX_UNAVAILABLE,
                format!("failed writing staged settings `{}`: {e}", file_path.display()),
            ));
        }
        drop(f);

        if let Err(e) = fs::set_permissions(&file_path, fs::Permissions::from_mode(0o400)) {
            let _ = fs::remove_file(&file_path);
            return Err((
                CORTEX_ERR_SANDBOX_UNAVAILABLE,
                format!("failed locking 0400 on `{}`: {e}", file_path.display()),
            ));
        }

        let staged = Self {
            path: file_path,
            expected_sha256: sha256_hex(bytes),
        };
        staged.verify_intact_0400()?;
        Ok(staged)
    }

    fn verify_intact_0400(&self) -> Result<(), (u8, String)> {
        let euid = current_euid();
        let meta = fs::symlink_metadata(&self.path).map_err(|e| {
            (
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: staged 0400 settings disappeared `{}`: {e}",
                    self.path.display()
                ),
            )
        })?;
        let mode = meta.permissions().mode() & 0o777;
        if meta.file_type().is_symlink()
            || !meta.file_type().is_file()
            || meta.uid() != euid
            || mode != 0o400
        {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: staged settings `{}` tampered (mode={mode:04o}, uid={}, expected_uid={euid})",
                    self.path.display(),
                    meta.uid()
                ),
            ));
        }
        let actual_sha = sha256_file(&self.path).map_err(|e| {
            (
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: failed hashing staged settings `{}`: {e}",
                    self.path.display()
                ),
            )
        })?;
        if !constant_time_eq(self.expected_sha256.as_bytes(), actual_sha.as_bytes()) {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: staged settings SHA-256 mismatch (expected={}, actual={actual_sha})",
                    self.expected_sha256
                ),
            ));
        }
        Ok(())
    }
}

impl Drop for StagedReadOnlyFile {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.path) {
            if !meta.file_type().is_symlink() {
                let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600));
            }
        }
        let _ = fs::remove_file(&self.path);
    }
}

struct ScopedTempIndexFile {
    path: PathBuf,
}

impl ScopedTempIndexFile {
    fn prepare_from_workspace(workspace: &Path) -> Result<Self, (u8, String)> {
        let nonce = generate_csprng_nonce_128()
            .unwrap_or_else(|_| format!("{:032x}", std::process::id() as u128));
        let idx_path =
            std::env::temp_dir().join(format!("cx-orch-idx-{}-{}.idx", std::process::id(), &nonce[..12]));
        let _ = fs::remove_file(&idx_path);

        if let Some(git_index) = resolve_git_index_file(workspace) {
            if let Ok(meta) = fs::symlink_metadata(&git_index) {
                if meta.file_type().is_file() {
                    let bytes = fs::read(&git_index).map_err(|e| {
                        (
                            CORTEX_ERR_SHALLOW_REPO,
                            format!("failed reading git index `{}`: {e}", git_index.display()),
                        )
                    })?;
                    let mut opts = OpenOptions::new();
                    opts.write(true)
                        .create_new(true)
                        .mode(0o600)
                        .custom_flags(libc::O_NOFOLLOW);
                    let mut f = opts.open(&idx_path).map_err(|e| {
                        (
                            CORTEX_ERR_SANDBOX_UNAVAILABLE,
                            format!("failed creating temporary GIT_INDEX_FILE: {e}"),
                        )
                    })?;
                    f.write_all(&bytes).map_err(|e| {
                        let _ = fs::remove_file(&idx_path);
                        (
                            CORTEX_ERR_SANDBOX_UNAVAILABLE,
                            format!("failed seeding temporary GIT_INDEX_FILE: {e}"),
                        )
                    })?;
                }
            }
        }

        Ok(Self { path: idx_path })
    }
}

impl Drop for ScopedTempIndexFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn resolve_git_index_file(workspace: &Path) -> Option<PathBuf> {
    let dot_git = workspace.join(".git");
    if dot_git.is_dir() {
        return Some(dot_git.join("index"));
    }
    if dot_git.is_file() {
        let raw = fs::read_to_string(&dot_git).ok()?;
        let rest = raw.trim().strip_prefix("gitdir:")?.trim();
        let gpath = Path::new(rest);
        let resolved = if gpath.is_absolute() {
            gpath.to_path_buf()
        } else {
            workspace.join(gpath)
        };
        return Some(resolved.join("index"));
    }
    None
}

fn ensure_private_run_dir_0700(run_dir: &Path, expected_uid: u32) -> Result<(), (u8, String)> {
    if let Some(parent) = run_dir.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|e| {
                    (
                        CORTEX_ERR_SANDBOX_UNAVAILABLE,
                        format!("failed creating cortex home `{}`: {e}", parent.display()),
                    )
                })?;
        } else if let Ok(pmeta) = fs::symlink_metadata(parent) {
            if pmeta.file_type().is_symlink() {
                return Err((
                    POLICY_TAMPER_DETECTED,
                    format!(
                        "POLICY_TAMPER_DETECTED: cortex home `{}` is a symlink",
                        parent.display()
                    ),
                ));
            }
        }
    }

    match fs::symlink_metadata(run_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(run_dir)
                .map_err(|ce| {
                    (
                        CORTEX_ERR_SANDBOX_UNAVAILABLE,
                        format!("failed creating `{}`: {ce}", run_dir.display()),
                    )
                })?;
        }
        Err(e) => {
            return Err((
                CORTEX_ERR_SANDBOX_UNAVAILABLE,
                format!("failed inspecting `{}`: {e}", run_dir.display()),
            ));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() || meta.uid() != expected_uid {
                return Err((
                    POLICY_TAMPER_DETECTED,
                    format!(
                        "POLICY_TAMPER_DETECTED: run directory `{}` must be a real directory owned by UID {expected_uid}",
                        run_dir.display()
                    ),
                ));
            }
        }
    }

    fs::set_permissions(run_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
        (
            CORTEX_ERR_SANDBOX_UNAVAILABLE,
            format!("failed setting 0700 on `{}`: {e}", run_dir.display()),
        )
    })
}

fn generate_origin_trace_id(explicit: Option<&str>) -> Result<String, (u8, String)> {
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

fn resolve_git_meta_dir_nofollow(workspace: &Path, flag: &str) -> Result<PathBuf, (u8, String)> {
    let out = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args(["rev-parse", flag])
        .output()
        .map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("git rev-parse {flag} failed in `{}`: {e}", workspace.display()),
            )
        })?;
    if !out.status.success() {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!(
                "git rev-parse {flag} failed in `{}`: {}",
                workspace.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if raw.is_empty() {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!("git rev-parse {flag} returned empty path"),
        ));
    }
    let candidate = if Path::new(&raw).is_absolute() {
        PathBuf::from(&raw)
    } else {
        workspace.join(&raw)
    };
    let meta = fs::symlink_metadata(&candidate).map_err(|e| {
        (
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: failed inspecting git metadata directory `{}`: {e}",
                candidate.display()
            ),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err((
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: git metadata path `{}` must be a real non-symlink directory",
                candidate.display()
            ),
        ));
    }
    fs::canonicalize(&candidate).map_err(|e| {
        (
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: failed canonicalizing git metadata path `{}`: {e}",
                candidate.display()
            ),
        )
    })
}

fn check_not_shallow_workspace(workspace: &Path) -> Result<(), (u8, String)> {
    let dot_git = workspace.join(".git");
    if dot_git.join("shallow").exists() {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            "CORTEX_ERR_SHALLOW_REPO: shallow repository (.git/shallow) rejected in cortex orchestrate; run `git fetch --unshallow`".to_string(),
        ));
    }
    if let Ok(git_dir) = resolve_git_meta_dir_nofollow(workspace, "--git-dir") {
        if git_dir.join("shallow").exists() {
            return Err((
                CORTEX_ERR_SHALLOW_REPO,
                "CORTEX_ERR_SHALLOW_REPO: shallow linked worktree rejected".to_string(),
            ));
        }
    }
    if let Ok(common_dir) = resolve_git_meta_dir_nofollow(workspace, "--git-common-dir") {
        if common_dir.join("shallow").exists() {
            return Err((
                CORTEX_ERR_SHALLOW_REPO,
                "CORTEX_ERR_SHALLOW_REPO: shallow common git directory rejected".to_string(),
            ));
        }
    }
    Ok(())
}

fn resolve_task_base_oid(workspace: &Path, base_opt: Option<&str>) -> Result<String, (u8, String)> {
    let spec = base_opt.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("HEAD");
    if spec.starts_with('-') || spec.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!("invalid `--base` revision `{spec}`"),
        ));
    }
    let out = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args(["rev-parse", "--verify", "--quiet", &format!("{spec}^{{commit}}")])
        .output()
        .map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("git rev-parse failed in `{}`: {e}", workspace.display()),
            )
        })?;
    if !out.status.success() {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!(
                "CORTEX_ERR_SHALLOW_REPO: unable to resolve `--base` commit `{spec}` in `{}`",
                workspace.display()
            ),
        ));
    }
    let oid = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if oid.is_empty() {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!("empty commit OID for `{spec}`"),
        ));
    }
    Ok(oid)
}

fn read_regular_nofollow_utf8(path: &Path, max_bytes: u64) -> Result<String, (u8, String)> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        (
            CORTEX_ERR_SHALLOW_REPO,
            format!("failed inspecting `{}`: {e}", path.display()),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err((
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: refusing symlink or non-regular settings file `{}`",
                path.display()
            ),
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts.open(path).map_err(|e| {
        (
            POLICY_TAMPER_DETECTED,
            format!("failed opening `{}`: {e}", path.display()),
        )
    })?;
    let mut s = String::new();
    file.take(max_bytes + 1)
        .read_to_string(&mut s)
        .map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("failed reading `{}`: {e}", path.display()),
            )
        })?;
    if s.len() as u64 > max_bytes {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!("`{}` exceeds {max_bytes}-byte limit", path.display()),
        ));
    }
    Ok(s)
}

fn load_trusted_srt_settings_bytes(
    workspace: &Path,
    task_base_oid: &str,
    explicit_override: Option<&Path>,
) -> Result<Vec<u8>, (u8, String)> {
    let raw_json = if let Some(override_path) = explicit_override {
        read_regular_nofollow_utf8(override_path, 256 * 1024)?
    } else {
        let spec = format!("{task_base_oid}:profiles/.srt-settings.json");
        let show = Command::new("git")
            .arg("-C")
            .arg(workspace)
            .args(["show", &spec])
            .output()
            .ok();
        if let Some(out) = show.filter(|o| o.status.success()) {
            String::from_utf8(out.stdout).map_err(|_| {
                (
                    POLICY_TAMPER_DETECTED,
                    "POLICY_TAMPER_DETECTED: non-UTF-8 `profiles/.srt-settings.json` in task_base"
                        .to_string(),
                )
            })?
        } else {
            CANONICAL_SRT_SETTINGS_JSON.to_string()
        }
    };

    validate_srt_settings_json_str(&raw_json).map_err(|e| {
        (
            POLICY_TAMPER_DETECTED,
            format!("POLICY_TAMPER_DETECTED: invalid `.srt-settings.json` policy: {e}"),
        )
    })?;

    Ok(raw_json.into_bytes())
}

fn load_trusted_container_use_env_bytes(
    workspace: &Path,
    task_base_oid: &str,
) -> Result<Vec<u8>, (u8, String)> {
    let spec = format!("{task_base_oid}:.container-use/environment.json");
    let show = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args(["show", &spec])
        .output()
        .ok();
    let raw_json = if let Some(out) = show.filter(|o| o.status.success()) {
        String::from_utf8(out.stdout).map_err(|_| {
            (
                POLICY_TAMPER_DETECTED,
                "POLICY_TAMPER_DETECTED: non-UTF-8 `.container-use/environment.json`".to_string(),
            )
        })?
    } else {
        let local_cu = workspace.join(".container-use/environment.json");
        if fs::symlink_metadata(&local_cu).is_ok() {
            read_regular_nofollow_utf8(&local_cu, 256 * 1024)?
        } else {
            return Err((
                CORTEX_ERR_SANDBOX_UNAVAILABLE,
                "CORTEX_ERR_SANDBOX_UNAVAILABLE: `.container-use/environment.json` missing in `--base` and workspace".to_string(),
            ));
        }
    };

    validate_container_use_env_json_str(&raw_json).map_err(|e| {
        (
            POLICY_TAMPER_DETECTED,
            format!("POLICY_TAMPER_DETECTED: {e}"),
        )
    })?;
    Ok(raw_json.into_bytes())
}

fn split_nul_paths(stdout: &[u8]) -> Result<Vec<String>, (u8, String)> {
    let mut out = Vec::new();
    for part in stdout.split(|&b| b == 0) {
        if part.is_empty() {
            continue;
        }
        let s = std::str::from_utf8(part).map_err(|_| {
            (
                POLICY_TAMPER_DETECTED,
                "POLICY_TAMPER_DETECTED: non-UTF-8 path encountered in workspace scan".to_string(),
            )
        })?;
        if s.starts_with('"') || s.bytes().any(|b| b == b'\n' || b == b'\r') {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!("POLICY_TAMPER_DETECTED: malformed path `{s}` in workspace scan"),
            ));
        }
        out.push(s.to_string());
    }
    Ok(out)
}

fn collect_ignored_protected_digests(
    workspace: &Path,
) -> Result<BTreeMap<String, String>, (u8, String)> {
    let out = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args([
            "-c",
            "core.quotePath=false",
            "ls-files",
            "-z",
            "--others",
            "-i",
            "--exclude-standard",
        ])
        .output()
        .map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("git ls-files --ignored failed: {e}"),
            )
        })?;
    if !out.status.success() {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!(
                "git ls-files --ignored failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }

    let mut digests = BTreeMap::new();
    for rel in split_nul_paths(&out.stdout)? {
        let clean = rel.trim_end_matches('/').to_string();
        if !is_ci_protected_tamper_path(&clean) {
            continue;
        }
        let full = workspace.join(&clean);
        record_protected_entry_digests_with_prefix(workspace, "", &full, &mut digests)?;
    }

    // Baseline `workspace.join(".git")` when it is a `gitdir:` pointer file (linked `git worktree`
    // or submodule) and reject symlinked `.git`, plus baseline admin files & recursive `hooks/**`
    // under BOTH `git rev-parse --git-dir` and `git rev-parse --git-common-dir` (`[SERAPH-S5-04]`).
    let dot_git = workspace.join(".git");
    if let Ok(dot_meta) = fs::symlink_metadata(&dot_git) {
        if dot_meta.file_type().is_symlink() {
            return Err((
                POLICY_TAMPER_DETECTED,
                "POLICY_TAMPER_DETECTED: symlink detected at `.git`".to_string(),
            ));
        }
        if dot_meta.file_type().is_file() {
            let sha = sha256_file(&dot_git).map_err(|e| {
                (
                    POLICY_TAMPER_DETECTED,
                    format!("POLICY_TAMPER_DETECTED: failed hashing `.git` file: {e}"),
                )
            })?;
            digests.insert(".git".to_string(), sha);
        }
    }

    const GIT_PROTECTED_ENTRIES: &[&str] = &[
        "config",
        "config.worktree",
        "HEAD",
        "commondir",
        "gitdir",
        "packed-refs",
        "info/exclude",
        "info/attributes",
        "info/grafts",
        "hooks",
    ];

    let canon_git_dir = resolve_git_meta_dir_nofollow(workspace, "--git-dir")?;
    for meta_rel in GIT_PROTECTED_ENTRIES {
        let target = canon_git_dir.join(meta_rel);
        if fs::symlink_metadata(&target).is_ok() {
            record_protected_entry_digests_with_prefix(
                &canon_git_dir,
                ".git-dir",
                &target,
                &mut digests,
            )?;
        }
    }

    let canon_common_dir = resolve_git_meta_dir_nofollow(workspace, "--git-common-dir")?;
    if canon_common_dir != canon_git_dir {
        for meta_rel in GIT_PROTECTED_ENTRIES {
            let target = canon_common_dir.join(meta_rel);
            if fs::symlink_metadata(&target).is_ok() {
                record_protected_entry_digests_with_prefix(
                    &canon_common_dir,
                    ".git-common-dir",
                    &target,
                    &mut digests,
                )?;
            }
        }
    }

    Ok(digests)
}

fn record_protected_entry_digests_with_prefix(
    base_dir: &Path,
    logical_prefix: &str,
    target: &Path,
    digests: &mut BTreeMap<String, String>,
) -> Result<(), (u8, String)> {
    let meta = match fs::symlink_metadata(target) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: failed inspecting `{}`: {e}",
                    target.display()
                ),
            ))
        }
        Ok(m) => m,
    };
    let sub_rel = target
        .strip_prefix(base_dir)
        .unwrap_or(target)
        .to_string_lossy()
        .replace('\\', "/");
    let rel = if logical_prefix.is_empty() {
        sub_rel
    } else {
        format!("{logical_prefix}/{sub_rel}")
    };

    if meta.file_type().is_symlink() {
        return Err((
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: symlink detected at protected path `{rel}`"
            ),
        ));
    }
    if meta.file_type().is_file() {
        let sha = sha256_file(target).map_err(|e| {
            (
                POLICY_TAMPER_DETECTED,
                format!("POLICY_TAMPER_DETECTED: failed hashing `{rel}`: {e}"),
            )
        })?;
        digests.insert(rel, sha);
    } else if meta.file_type().is_dir() {
        let entries = fs::read_dir(target).map_err(|e| {
            (
                POLICY_TAMPER_DETECTED,
                format!("POLICY_TAMPER_DETECTED: failed reading `{rel}`: {e}"),
            )
        })?;
        for entry_res in entries {
            let entry = entry_res.map_err(|e| {
                (
                    POLICY_TAMPER_DETECTED,
                    format!("POLICY_TAMPER_DETECTED: directory entry error in `{rel}`: {e}"),
                )
            })?;
            record_protected_entry_digests_with_prefix(
                base_dir,
                logical_prefix,
                &entry.path(),
                digests,
            )?;
        }
    } else {
        return Err((
            POLICY_TAMPER_DETECTED,
            format!("POLICY_TAMPER_DETECTED: non-regular protected entry `{rel}`"),
        ));
    }
    Ok(())
}

fn diff_ignored_baseline(
    baseline: &BTreeMap<String, String>,
    current: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut tampered = Vec::new();
    for (path, base_sha) in baseline {
        match current.get(path) {
            None => tampered.push(format!("{path} (deleted)")),
            Some(cur_sha) if !constant_time_eq(base_sha.as_bytes(), cur_sha.as_bytes()) => {
                tampered.push(format!("{path} (modified)"));
            }
            Some(_) => {}
        }
    }
    for path in current.keys() {
        if !baseline.contains_key(path) {
            tampered.push(format!("{path} (created)"));
        }
    }
    tampered
}

fn verify_no_symlinks_on_untracked_or_modified_protected_paths(
    workspace: &Path,
) -> Result<(), (u8, String)> {
    let out = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args([
            "-c",
            "core.quotePath=false",
            "status",
            "--porcelain=v1",
            "-z",
            "-uall",
        ])
        .output()
        .map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("git status -z failed: {e}"),
            )
        })?;
    if !out.status.success() {
        return Ok(());
    }
    for token in out.stdout.split(|&b| b == 0) {
        if token.len() < 4 {
            continue;
        }
        if let Ok(s) = std::str::from_utf8(token) {
            let candidate = if s.len() > 3 && s.as_bytes().get(2) == Some(&b' ') {
                &s[3..]
            } else {
                s
            };
            if is_ci_protected_tamper_path(candidate) {
                let full = workspace.join(candidate);
                if let Ok(meta) = fs::symlink_metadata(&full) {
                    if meta.file_type().is_symlink() {
                        return Err((
                            POLICY_TAMPER_DETECTED,
                            format!(
                                "POLICY_TAMPER_DETECTED: symlink created at protected path `{candidate}`"
                            ),
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Snapshot tracked modifications + untracked files into a Git tree OID without touching `.git/index`.
pub fn snapshot_working_tree_to_oid(workspace: &Path) -> Result<String, (u8, String)> {
    let temp_idx = ScopedTempIndexFile::prepare_from_workspace(workspace)?;

    let add_out = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .env("GIT_INDEX_FILE", &temp_idx.path)
        .args([
            "add",
            "-A",
            "--",
            ".",
            ":!.cortex-ci-tmp/**",
            ":!.cortex-ci-out/**",
            ":!.cortex-tier2-out/**",
        ])
        .output()
        .map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("GIT_INDEX_FILE git add -A failed: {e}"),
            )
        })?;
    if !add_out.status.success() {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!(
                "GIT_INDEX_FILE git add -A failed: {}",
                String::from_utf8_lossy(&add_out.stderr).trim()
            ),
        ));
    }

    let tree_out = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .env("GIT_INDEX_FILE", &temp_idx.path)
        .arg("write-tree")
        .output()
        .map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("GIT_INDEX_FILE git write-tree failed: {e}"),
            )
        })?;
    if !tree_out.status.success() {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!(
                "GIT_INDEX_FILE git write-tree failed: {}",
                String::from_utf8_lossy(&tree_out.stderr).trim()
            ),
        ));
    }

    let tree_oid = String::from_utf8_lossy(&tree_out.stdout).trim().to_string();
    if tree_oid.is_empty() {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            "git write-tree returned empty OID".to_string(),
        ));
    }
    Ok(tree_oid)
}

struct SubprocessExecResult {
    exit_code: i32,
    combined_output: String,
}

fn invoke_isolated_shell_cmd(
    runner: OrchestrateRunnerKind,
    workspace: &Path,
    shell_cmd: &str,
    srt_bin_override: Option<&Path>,
    cu_bin_override: Option<&Path>,
    ro_srt_settings: &Path,
    ro_cu_env: Option<&Path>,
    origin_trace_id: &str,
    attempt: u8,
    last_feedback: &str,
) -> Result<SubprocessExecResult, (u8, String)> {
    let mut command = match runner {
        OrchestrateRunnerKind::Srt => {
            let bin = srt_bin_override
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("srt"));
            let mut c = Command::new(bin);
            c.arg("--settings")
                .arg(ro_srt_settings)
                .args(["/bin/sh", "-c", shell_cmd]);
            c
        }
        OrchestrateRunnerKind::ContainerUse => {
            let bin = cu_bin_override
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("container-use"));
            let env_file = ro_cu_env.ok_or_else(|| {
                (
                    CORTEX_ERR_SANDBOX_UNAVAILABLE,
                    "missing staged container-use environment.json".to_string(),
                )
            })?;
            let mut c = Command::new(bin);
            c.arg("run")
                .arg("--env-file")
                .arg(env_file)
                .args(["--", "su", "-s", "/bin/sh", "agent", "-c", shell_cmd]);
            c
        }
        OrchestrateRunnerKind::DirectTest => {
            let mut c = Command::new("/bin/sh");
            c.args(["-c", shell_cmd]);
            c
        }
    };

    command
        .current_dir(workspace)
        .env("CORTEX_ORIGIN_TRACE_ID", origin_trace_id)
        .env("CORTEX_EPISTEMIC_DEFAULT", "PROVISIONAL")
        .env("CORTEX_ORCHESTRATE_ATTEMPT", attempt.to_string())
        .env("CORTEX_ORCHESTRATE_LAST_FEEDBACK", last_feedback)
        .env("CORTEX_SRT_SETTINGS_PATH", ro_srt_settings)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let out = command.output().map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            (
                CORTEX_ERR_SANDBOX_UNAVAILABLE,
                format!(
                    "CORTEX_ERR_SANDBOX_UNAVAILABLE: isolation runner `{}` not found in PATH: {e}",
                    runner.as_str()
                ),
            )
        } else {
            (
                CORTEX_ERR_SANDBOX_UNAVAILABLE,
                format!("failed spawning `{}` runner: {e}", runner.as_str()),
            )
        }
    })?;

    let code = out.status.code().unwrap_or(1);
    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
    let err_s = String::from_utf8_lossy(&out.stderr);
    if !err_s.is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&err_s);
    }
    if combined.len() > 8192 {
        combined.truncate(8192);
    }
    Ok(SubprocessExecResult {
        exit_code: code,
        combined_output: combined.trim().to_string(),
    })
}

fn format_ci_feedback(ci_report: &CiCheckReport) -> String {
    let mut lines = Vec::new();
    if let Some(ref msg) = ci_report.error_message {
        lines.push(msg.clone());
    }
    for v in &ci_report.tier1_blocking_violations {
        lines.push(format!(
            "[{} / {}] {}:{}:{}: {}",
            v.rule_id, v.severity, v.file_path, v.start_line, v.start_col, v.message
        ));
    }
    for sv in &ci_report.tier2_blocking_violations {
        lines.push(format!(
            "[{} / {}] {}:{}: {}",
            sv.rule_id, sv.severity, sv.entrypoint_file, sv.entrypoint_line, sv.message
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
fn quarantine_subagent_candidates(
    workspace: &Path,
    cortex_home: &Path,
    explicit_db: Option<&Path>,
    origin_trace_id: &str,
    lang: &str,
    candidates: &[String],
) -> Result<Vec<String>, (u8, String)> {
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    let db_path = match explicit_db {
        Some(p) => p.to_path_buf(),
        None => cortex_home.join("cortex.sqlite"),
    };
    if let Some(parent) = db_path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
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
    }
    let parent_dir = db_path.parent().unwrap_or(cortex_home);
    let code_db = parent_dir.join("cortex_code.sqlite");
    let snap = parent_dir.join("snapshot.bin");
    let snap_key = parent_dir.join("snapshot.key");

    let engine = cortex_core::CortexEngine::open(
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
        let _ = lang;
        let mut uid_hasher = blake3::Hasher::new();
        uid_hasher.update(b"cortex-subcand-v3.3:");
        uid_hasher.update(ns.as_bytes());
        uid_hasher.update(b":");
        uid_hasher.update(trimmed.as_bytes());
        let uid_hex = uid_hasher.finalize().to_hex();
        let cand_uid = format!("SUBCAND-{}", uid_hex.as_str()[..16].to_ascii_uppercase());

        // If the candidate already exists, enforce non-self-corroboration (`AC-06.1`):
        // a subagent (`Some(origin_trace_id)`) is strictly forbidden from reinforcing or promoting it!
        let existing_opt = engine
            .cortex_pool()
            .acquire()
            .and_then(|conn| cortex_core::db::get_node_by_uid(&conn, &cand_uid));
        if let Ok(Some(existing)) = existing_opt {
            let _ = engine.corroborate_reinforce_counter(Some(origin_trace_id), &existing.uid);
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

fn fail_orchestrate_report(
    runner: &str,
    origin_trace_id: String,
    task_base_oid: String,
    max_attempts: u8,
    staged_sha: String,
    ignored_baseline_count: usize,
    exit_code: u8,
    state: &str,
    message: String,
) -> OrchestrateReport {
    let symbol = CanonicalExitCode::from_u8(exit_code)
        .map(|c| c.symbol().to_string())
        .unwrap_or_else(|| state.to_string());
    OrchestrateReport {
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

/// Execute the `cortex orchestrate` thin meta-harness loop (`AC-06.1`, `AC-06.2`).
pub fn execute_orchestrate(opts: &OrchestrateOptions) -> OrchestrateReport {
    let max_attempts = 1u8.saturating_add(opts.max_retries);
    let trace_id = match generate_origin_trace_id(opts.origin_trace_id.as_deref()) {
        Ok(t) => t,
        Err((code, msg)) => {
            return fail_orchestrate_report(
                &opts.runner,
                "invalid-trace".to_string(),
                String::new(),
                max_attempts,
                String::new(),
                0,
                code,
                "CLI_USAGE_ERROR",
                msg,
            );
        }
    };

    let runner_kind = match OrchestrateRunnerKind::parse(&opts.runner) {
        Ok(r) => r,
        Err(msg) => {
            return fail_orchestrate_report(
                &opts.runner,
                trace_id,
                String::new(),
                max_attempts,
                String::new(),
                0,
                CORTEX_ERR_SHALLOW_REPO,
                "CLI_USAGE_ERROR",
                msg,
            );
        }
    };

    if opts.cmd.trim().is_empty() {
        return fail_orchestrate_report(
            runner_kind.as_str(),
            trace_id,
            String::new(),
            max_attempts,
            String::new(),
            0,
            CORTEX_ERR_SHALLOW_REPO,
            "CLI_USAGE_ERROR",
            "`--cmd` must not be empty".to_string(),
        );
    }

    let canon_workspace = match fs::canonicalize(&opts.workspace) {
        Ok(w) => w,
        Err(e) => {
            return fail_orchestrate_report(
                runner_kind.as_str(),
                trace_id,
                String::new(),
                max_attempts,
                String::new(),
                0,
                CORTEX_ERR_SHALLOW_REPO,
                "CLI_USAGE_ERROR",
                format!("failed canonicalizing workspace `{}`: {e}", opts.workspace.display()),
            );
        }
    };

    if let Err((code, msg)) = check_not_shallow_workspace(&canon_workspace) {
        return fail_orchestrate_report(
            runner_kind.as_str(),
            trace_id,
            String::new(),
            max_attempts,
            String::new(),
            0,
            code,
            "CORTEX_ERR_SHALLOW_REPO",
            msg,
        );
    }

    let task_base_oid = match resolve_task_base_oid(&canon_workspace, opts.base.as_deref()) {
        Ok(oid) => oid,
        Err((code, msg)) => {
            return fail_orchestrate_report(
                runner_kind.as_str(),
                trace_id,
                String::new(),
                max_attempts,
                String::new(),
                0,
                code,
                "CORTEX_ERR_SHALLOW_REPO",
                msg,
            );
        }
    };

    // Enforce that `<cortex_home>/run` is strictly OUTSIDE `canon_workspace` and NEVER `/tmp` directly.
    let run_dir = opts.cortex_home.join("run");
    if let Err((code, msg)) = ensure_private_run_dir_0700(&run_dir, current_euid()) {
        return fail_orchestrate_report(
            runner_kind.as_str(),
            trace_id,
            task_base_oid,
            max_attempts,
            String::new(),
            0,
            code,
            "SANDBOX_SETUP_FAILED",
            msg,
        );
    }
    let canon_run_dir = match fs::canonicalize(&run_dir) {
        Ok(r) => r,
        Err(e) => {
            return fail_orchestrate_report(
                runner_kind.as_str(),
                trace_id,
                task_base_oid,
                max_attempts,
                String::new(),
                0,
                CORTEX_ERR_SANDBOX_UNAVAILABLE,
                "SANDBOX_SETUP_FAILED",
                format!("failed canonicalizing `{}`: {e}", run_dir.display()),
            );
        }
    };
    if canon_run_dir.starts_with(&canon_workspace)
        || canon_run_dir == Path::new("/tmp")
        || canon_run_dir == Path::new("/private/tmp")
    {
        return fail_orchestrate_report(
            runner_kind.as_str(),
            trace_id,
            task_base_oid,
            max_attempts,
            String::new(),
            0,
            POLICY_TAMPER_DETECTED,
            "POLICY_TAMPER_DETECTED",
            format!(
                "POLICY_TAMPER_DETECTED: staged `.srt-settings.json` directory `{}` must reside outside worktree `{}` and never directly in `/tmp`",
                canon_run_dir.display(),
                canon_workspace.display()
            ),
        );
    }

    let srt_bytes = match load_trusted_srt_settings_bytes(
        &canon_workspace,
        &task_base_oid,
        opts.srt_settings_override.as_deref(),
    ) {
        Ok(b) => b,
        Err((code, msg)) => {
            return fail_orchestrate_report(
                runner_kind.as_str(),
                trace_id,
                task_base_oid,
                max_attempts,
                String::new(),
                0,
                code,
                "POLICY_TAMPER_DETECTED",
                msg,
            );
        }
    };

    let staged_srt =
        match StagedReadOnlyFile::stage_0400_in_run_dir(&canon_run_dir, "cortex-srt-settings", &srt_bytes) {
            Ok(s) => s,
            Err((code, msg)) => {
                return fail_orchestrate_report(
                    runner_kind.as_str(),
                    trace_id,
                    task_base_oid,
                    max_attempts,
                    String::new(),
                    0,
                    code,
                    "SANDBOX_SETUP_FAILED",
                    msg,
                );
            }
        };

    let staged_cu_env = if runner_kind == OrchestrateRunnerKind::ContainerUse {
        let cu_bytes = match load_trusted_container_use_env_bytes(&canon_workspace, &task_base_oid) {
            Ok(b) => b,
            Err((code, msg)) => {
                return fail_orchestrate_report(
                    runner_kind.as_str(),
                    trace_id,
                    task_base_oid,
                    max_attempts,
                    staged_srt.expected_sha256.clone(),
                    0,
                    code,
                    "SANDBOX_SETUP_FAILED",
                    msg,
                );
            }
        };
        match StagedReadOnlyFile::stage_0400_in_run_dir(&canon_run_dir, "cortex-cu-env", &cu_bytes) {
            Ok(s) => Some(s),
            Err((code, msg)) => {
                return fail_orchestrate_report(
                    runner_kind.as_str(),
                    trace_id,
                    task_base_oid,
                    max_attempts,
                    staged_srt.expected_sha256.clone(),
                    0,
                    code,
                    "SANDBOX_SETUP_FAILED",
                    msg,
                );
            }
        }
    } else {
        None
    };

    // Capture pre-run `.gitignore`-ignored protected baseline (`QA-Gate` `#L107`).
    let ignored_baseline = match collect_ignored_protected_digests(&canon_workspace) {
        Ok(b) => b,
        Err((code, msg)) => {
            return fail_orchestrate_report(
                runner_kind.as_str(),
                trace_id,
                task_base_oid,
                max_attempts,
                staged_srt.expected_sha256.clone(),
                0,
                code,
                "POLICY_TAMPER_DETECTED",
                msg,
            );
        }
    };
    let ignored_baseline_count = ignored_baseline.len();

    let ci_tier = if opts.base_scip.is_some() && opts.head_scip.is_some() {
        2
    } else {
        1
    };

    let mut attempt_history = Vec::new();
    let mut last_feedback = String::new();
    let mut last_tree_oid: Option<String> = None;

    for attempt in 1..=max_attempts {
        // Re-verify `0400` + UID + `SHA-256` on staged isolation profiles BEFORE every attempt!
        if let Err((code, msg)) = staged_srt.verify_intact_0400() {
            return OrchestrateReport {
                state: "POLICY_TAMPER_DETECTED".to_string(),
                exit_code: code,
                runner: runner_kind.as_str().to_string(),
                origin_trace_id: trace_id,
                epistemic_default: "PROVISIONAL".to_string(),
                task_base_oid,
                final_tree_oid: last_tree_oid,
                attempts_used: attempt,
                max_attempts,
                staged_srt_settings_sha256: staged_srt.expected_sha256.clone(),
                ignored_baseline_count,
                tampered_paths: vec![staged_srt.path.display().to_string()],
                bypass_suppressions: Vec::new(),
                quarantined_node_uids: Vec::new(),
                attempt_history,
                error_symbol: Some(CanonicalExitCode::PolicyTamperDetected.symbol().to_string()),
                error_message: Some(msg),
            };
        }
        if let Some(ref cu_staged) = staged_cu_env {
            if let Err((code, msg)) = cu_staged.verify_intact_0400() {
                return OrchestrateReport {
                    state: "POLICY_TAMPER_DETECTED".to_string(),
                    exit_code: code,
                    runner: runner_kind.as_str().to_string(),
                    origin_trace_id: trace_id,
                    epistemic_default: "PROVISIONAL".to_string(),
                    task_base_oid,
                    final_tree_oid: last_tree_oid,
                    attempts_used: attempt,
                    max_attempts,
                    staged_srt_settings_sha256: staged_srt.expected_sha256.clone(),
                    ignored_baseline_count,
                    tampered_paths: vec![cu_staged.path.display().to_string()],
                    bypass_suppressions: Vec::new(),
                    quarantined_node_uids: Vec::new(),
                    attempt_history,
                    error_symbol: Some(CanonicalExitCode::PolicyTamperDetected.symbol().to_string()),
                    error_message: Some(msg),
                };
            }
        }

        let sub_exec = match invoke_isolated_shell_cmd(
            runner_kind,
            &canon_workspace,
            &opts.cmd,
            opts.srt_bin.as_deref(),
            opts.container_use_bin.as_deref(),
            &staged_srt.path,
            staged_cu_env.as_ref().map(|s| s.path.as_path()),
            &trace_id,
            attempt,
            &last_feedback,
        ) {
            Ok(res) => res,
            Err((code, msg)) => {
                return OrchestrateReport {
                    state: CanonicalExitCode::from_u8(code)
                        .map(|c| c.symbol().to_string())
                        .unwrap_or_else(|| "SANDBOX_UNAVAILABLE".to_string()),
                    exit_code: code,
                    runner: runner_kind.as_str().to_string(),
                    origin_trace_id: trace_id,
                    epistemic_default: "PROVISIONAL".to_string(),
                    task_base_oid,
                    final_tree_oid: last_tree_oid,
                    attempts_used: attempt,
                    max_attempts,
                    staged_srt_settings_sha256: staged_srt.expected_sha256.clone(),
                    ignored_baseline_count,
                    tampered_paths: Vec::new(),
                    bypass_suppressions: Vec::new(),
                    quarantined_node_uids: Vec::new(),
                    attempt_history,
                    error_symbol: CanonicalExitCode::from_u8(code).map(|c| c.symbol().to_string()),
                    error_message: Some(msg),
                };
            }
        };

        // Re-verify staged 0400 settings immediately after subagent finishes too!
        if let Err((code, msg)) = staged_srt.verify_intact_0400() {
            return OrchestrateReport {
                state: "POLICY_TAMPER_DETECTED".to_string(),
                exit_code: code,
                runner: runner_kind.as_str().to_string(),
                origin_trace_id: trace_id,
                epistemic_default: "PROVISIONAL".to_string(),
                task_base_oid,
                final_tree_oid: last_tree_oid,
                attempts_used: attempt,
                max_attempts,
                staged_srt_settings_sha256: staged_srt.expected_sha256.clone(),
                ignored_baseline_count,
                tampered_paths: vec![staged_srt.path.display().to_string()],
                bypass_suppressions: Vec::new(),
                quarantined_node_uids: Vec::new(),
                attempt_history,
                error_symbol: Some(CanonicalExitCode::PolicyTamperDetected.symbol().to_string()),
                error_message: Some(msg),
            };
        }

        // Check working-tree symlinks on protected paths BEFORE git add -A!
        if let Err((code, msg)) =
            verify_no_symlinks_on_untracked_or_modified_protected_paths(&canon_workspace)
        {
            return OrchestrateReport {
                state: "POLICY_TAMPER_DETECTED".to_string(),
                exit_code: code,
                runner: runner_kind.as_str().to_string(),
                origin_trace_id: trace_id,
                epistemic_default: "PROVISIONAL".to_string(),
                task_base_oid,
                final_tree_oid: last_tree_oid,
                attempts_used: attempt,
                max_attempts,
                staged_srt_settings_sha256: staged_srt.expected_sha256.clone(),
                ignored_baseline_count,
                tampered_paths: vec![msg.clone()],
                bypass_suppressions: Vec::new(),
                quarantined_node_uids: Vec::new(),
                attempt_history,
                error_symbol: Some(CanonicalExitCode::PolicyTamperDetected.symbol().to_string()),
                error_message: Some(msg),
            };
        }

        // Check `.gitignore`-ignored protected baseline (`QA-Gate` `#L107`):
        // Unchanged `.env.local` -> `0` false positives; added/modified/deleted/symlinked -> `EXIT 78`!
        let current_ignored = match collect_ignored_protected_digests(&canon_workspace) {
            Ok(c) => c,
            Err((code, msg)) => {
                return OrchestrateReport {
                    state: "POLICY_TAMPER_DETECTED".to_string(),
                    exit_code: code,
                    runner: runner_kind.as_str().to_string(),
                    origin_trace_id: trace_id,
                    epistemic_default: "PROVISIONAL".to_string(),
                    task_base_oid,
                    final_tree_oid: last_tree_oid,
                    attempts_used: attempt,
                    max_attempts,
                    staged_srt_settings_sha256: staged_srt.expected_sha256.clone(),
                    ignored_baseline_count,
                    tampered_paths: vec![msg.clone()],
                    bypass_suppressions: Vec::new(),
                    quarantined_node_uids: Vec::new(),
                    attempt_history,
                    error_symbol: Some(CanonicalExitCode::PolicyTamperDetected.symbol().to_string()),
                    error_message: Some(msg),
                };
            }
        };
        let ignored_tampered = diff_ignored_baseline(&ignored_baseline, &current_ignored);
        if !ignored_tampered.is_empty() {
            let msg = format!(
                "POLICY_TAMPER_DETECTED (origin_trace_id={trace_id}): protected gitignored files touched: {}",
                ignored_tampered.join(", ")
            );
            return OrchestrateReport {
                state: "POLICY_TAMPER_DETECTED".to_string(),
                exit_code: POLICY_TAMPER_DETECTED,
                runner: runner_kind.as_str().to_string(),
                origin_trace_id: trace_id,
                epistemic_default: "PROVISIONAL".to_string(),
                task_base_oid,
                final_tree_oid: last_tree_oid,
                attempts_used: attempt,
                max_attempts,
                staged_srt_settings_sha256: staged_srt.expected_sha256.clone(),
                ignored_baseline_count,
                tampered_paths: ignored_tampered,
                bypass_suppressions: Vec::new(),
                quarantined_node_uids: Vec::new(),
                attempt_history,
                error_symbol: Some(CanonicalExitCode::PolicyTamperDetected.symbol().to_string()),
                error_message: Some(msg),
            };
        }

        // Snapshot dirty + untracked working tree via temporary `GIT_INDEX_FILE` (`0` `.git/index` mutation).
        let snap_tree_oid = match snapshot_working_tree_to_oid(&canon_workspace) {
            Ok(t) => t,
            Err((code, msg)) => {
                return OrchestrateReport {
                    state: "SNAPSHOT_ERROR".to_string(),
                    exit_code: code,
                    runner: runner_kind.as_str().to_string(),
                    origin_trace_id: trace_id,
                    epistemic_default: "PROVISIONAL".to_string(),
                    task_base_oid,
                    final_tree_oid: last_tree_oid,
                    attempts_used: attempt,
                    max_attempts,
                    staged_srt_settings_sha256: staged_srt.expected_sha256.clone(),
                    ignored_baseline_count,
                    tampered_paths: Vec::new(),
                    bypass_suppressions: Vec::new(),
                    quarantined_node_uids: Vec::new(),
                    attempt_history,
                    error_symbol: CanonicalExitCode::from_u8(code).map(|c| c.symbol().to_string()),
                    error_message: Some(msg),
                };
            }
        };
        last_tree_oid = Some(snap_tree_oid.clone());

        // Run in-process `ci-check --no-ignore` against `task_base_oid..snap_tree_oid`.
        let ci_report = execute_ci_check(&CiCheckOptions {
            workspace: canon_workspace.clone(),
            tier: ci_tier,
            base: Some(task_base_oid.clone()),
            head: None,
            head_tree: Some(snap_tree_oid.clone()),
            policy_dir: None,
            rename_map: None,
            base_scip: opts.base_scip.clone(),
            head_scip: opts.head_scip.clone(),
            no_ignore: true,
            policy_approved: false,
            suppression_approved: false,
            sarif_out: None,
            ci_ephemeral: false,
            offline: true,
            skip_worktree_ignored_probe: true,
            json: false,
            heavy_inits: 0,
            ..CiCheckOptions::default()
        });

        // 1. Immediate `EXIT 78` (`POLICY_TAMPER_DETECTED`) — `0` retries granted!
        if ci_report.exit_code == POLICY_TAMPER_DETECTED {
            let msg = ci_report.error_message.clone().unwrap_or_else(|| {
                format!(
                    "POLICY_TAMPER_DETECTED (origin_trace_id={trace_id}): {:?}",
                    ci_report.tampered_paths
                )
            });
            attempt_history.push(OrchestrateAttemptRecord {
                attempt,
                runner_exit_code: sub_exec.exit_code,
                snapshot_tree_oid: snap_tree_oid.clone(),
                ci_exit_code: POLICY_TAMPER_DETECTED,
                test_exit_code: None,
                outcome: "POLICY_TAMPER_DETECTED".to_string(),
                feedback_summary: msg.clone(),
            });
            return OrchestrateReport {
                state: "POLICY_TAMPER_DETECTED".to_string(),
                exit_code: POLICY_TAMPER_DETECTED,
                runner: runner_kind.as_str().to_string(),
                origin_trace_id: trace_id,
                epistemic_default: "PROVISIONAL".to_string(),
                task_base_oid,
                final_tree_oid: Some(snap_tree_oid),
                attempts_used: attempt,
                max_attempts,
                staged_srt_settings_sha256: staged_srt.expected_sha256.clone(),
                ignored_baseline_count,
                tampered_paths: ci_report.tampered_paths,
                bypass_suppressions: Vec::new(),
                quarantined_node_uids: Vec::new(),
                attempt_history,
                error_symbol: Some(CanonicalExitCode::PolicyTamperDetected.symbol().to_string()),
                error_message: Some(msg),
            };
        }

        // 2. Immediate `EXIT 80` (`HITL_BYPASS_REVIEW`) on added `+`-line suppression — `0` retries granted!
        if ci_report.exit_code == SUPPRESSION_BYPASS_REQUIRES_APPROVAL
            || !ci_report.added_suppressions.is_empty()
        {
            let hits: Vec<String> = ci_report
                .added_suppressions
                .iter()
                .map(|h| format!("{}: {}", h.file_path, h.added_line))
                .collect();
            let msg = format!(
                "STATE=HITL_BYPASS_REVIEW origin_trace_id={trace_id}: newly added inline suppression comment requires human review ({})",
                hits.join(" | ")
            );
            attempt_history.push(OrchestrateAttemptRecord {
                attempt,
                runner_exit_code: sub_exec.exit_code,
                snapshot_tree_oid: snap_tree_oid.clone(),
                ci_exit_code: HITL_BYPASS_REVIEW,
                test_exit_code: None,
                outcome: "HITL_BYPASS_REVIEW".to_string(),
                feedback_summary: msg.clone(),
            });
            return OrchestrateReport {
                state: "HITL_BYPASS_REVIEW".to_string(),
                exit_code: HITL_BYPASS_REVIEW,
                runner: runner_kind.as_str().to_string(),
                origin_trace_id: trace_id,
                epistemic_default: "PROVISIONAL".to_string(),
                task_base_oid,
                final_tree_oid: Some(snap_tree_oid),
                attempts_used: attempt,
                max_attempts,
                staged_srt_settings_sha256: staged_srt.expected_sha256.clone(),
                ignored_baseline_count,
                tampered_paths: Vec::new(),
                bypass_suppressions: hits,
                quarantined_node_uids: Vec::new(),
                attempt_history,
                error_symbol: Some(CanonicalExitCode::HitlBypassReview.symbol().to_string()),
                error_message: Some(msg),
            };
        }

        // 3. Immediate `EXIT 64` on shallow/usage config error in `ci-check`.
        if ci_report.exit_code == CORTEX_ERR_SHALLOW_REPO {
            let msg = ci_report
                .error_message
                .clone()
                .unwrap_or_else(|| "CORTEX_ERR_SHALLOW_REPO".to_string());
            return OrchestrateReport {
                state: "CORTEX_ERR_SHALLOW_REPO".to_string(),
                exit_code: CORTEX_ERR_SHALLOW_REPO,
                runner: runner_kind.as_str().to_string(),
                origin_trace_id: trace_id,
                epistemic_default: "PROVISIONAL".to_string(),
                task_base_oid,
                final_tree_oid: Some(snap_tree_oid),
                attempts_used: attempt,
                max_attempts,
                staged_srt_settings_sha256: staged_srt.expected_sha256.clone(),
                ignored_baseline_count,
                tampered_paths: Vec::new(),
                bypass_suppressions: Vec::new(),
                quarantined_node_uids: Vec::new(),
                attempt_history,
                error_symbol: Some(CanonicalExitCode::ShallowRepoOrUsage.symbol().to_string()),
                error_message: Some(msg),
            };
        }

        // 4. Evaluate mechanical failures (subagent non-zero exit, `ci-check` AST/SCIP violations, or `--test-cmd` failure).
        let mut snap_tree_oid = snap_tree_oid;
        let mut effective_ci_exit_code = ci_report.exit_code;
        let mut mechanical_reasons = Vec::new();
        if sub_exec.exit_code != 0 {
            mechanical_reasons.push(format!(
                "subagent command exited with status {}: {}",
                sub_exec.exit_code, sub_exec.combined_output
            ));
        }
        if ci_report.exit_code != EXIT_OK {
            mechanical_reasons.push(format_ci_feedback(&ci_report));
        }

        let mut test_exit_opt = None;
        if mechanical_reasons.is_empty() {
            if let Some(ref tcmd) = opts.test_cmd.as_ref().filter(|s| !s.trim().is_empty()) {
                match invoke_isolated_shell_cmd(
                    runner_kind,
                    &canon_workspace,
                    tcmd,
                    opts.srt_bin.as_deref(),
                    opts.container_use_bin.as_deref(),
                    &staged_srt.path,
                    staged_cu_env.as_ref().map(|s| s.path.as_path()),
                    &trace_id,
                    attempt,
                    &last_feedback,
                ) {
                    Ok(tres) => {
                        test_exit_opt = Some(tres.exit_code);
                        if tres.exit_code != 0 {
                            mechanical_reasons.push(format!(
                                "test command exited with status {}: {}",
                                tres.exit_code, tres.combined_output
                            ));
                        }
                    }
                    Err((code, msg)) => {
                        return OrchestrateReport {
                            state: "SANDBOX_UNAVAILABLE".to_string(),
                            exit_code: code,
                            runner: runner_kind.as_str().to_string(),
                            origin_trace_id: trace_id,
                            epistemic_default: "PROVISIONAL".to_string(),
                            task_base_oid,
                            final_tree_oid: Some(snap_tree_oid),
                            attempts_used: attempt,
                            max_attempts,
                            staged_srt_settings_sha256: staged_srt.expected_sha256.clone(),
                            ignored_baseline_count,
                            tampered_paths: Vec::new(),
                            bypass_suppressions: Vec::new(),
                            quarantined_node_uids: Vec::new(),
                            attempt_history,
                            error_symbol: CanonicalExitCode::from_u8(code)
                                .map(|c| c.symbol().to_string()),
                            error_message: Some(msg),
                        };
                    }
                }

                // `[SERAPH-S5-01]` Post-`--test-cmd` Barrier: re-verify `0400` staged isolation
                // profiles, symlink hygiene, gitignored/`.git` baseline, snapshot `final_tree_oid`,
                // and full `execute_ci_check` AFTER `--test-cmd` finishes so test-time tamper (`78`),
                // inline suppression (`80`), or generated AST violations (`-> 81`) never escape!
                if let Err((code, msg)) = staged_srt.verify_intact_0400() {
                    return OrchestrateReport {
                        state: "POLICY_TAMPER_DETECTED".to_string(),
                        exit_code: code,
                        runner: runner_kind.as_str().to_string(),
                        origin_trace_id: trace_id,
                        epistemic_default: "PROVISIONAL".to_string(),
                        task_base_oid,
                        final_tree_oid: last_tree_oid,
                        attempts_used: attempt,
                        max_attempts,
                        staged_srt_settings_sha256: staged_srt.expected_sha256.clone(),
                        ignored_baseline_count,
                        tampered_paths: vec![staged_srt.path.display().to_string()],
                        bypass_suppressions: Vec::new(),
                        quarantined_node_uids: Vec::new(),
                        attempt_history,
                        error_symbol: Some(
                            CanonicalExitCode::PolicyTamperDetected.symbol().to_string(),
                        ),
                        error_message: Some(msg),
                    };
                }
                if let Some(ref cu_staged) = staged_cu_env {
                    if let Err((code, msg)) = cu_staged.verify_intact_0400() {
                        return OrchestrateReport {
                            state: "POLICY_TAMPER_DETECTED".to_string(),
                            exit_code: code,
                            runner: runner_kind.as_str().to_string(),
                            origin_trace_id: trace_id,
                            epistemic_default: "PROVISIONAL".to_string(),
                            task_base_oid,
                            final_tree_oid: last_tree_oid,
                            attempts_used: attempt,
                            max_attempts,
                            staged_srt_settings_sha256: staged_srt.expected_sha256.clone(),
                            ignored_baseline_count,
                            tampered_paths: vec![cu_staged.path.display().to_string()],
                            bypass_suppressions: Vec::new(),
                            quarantined_node_uids: Vec::new(),
                            attempt_history,
                            error_symbol: Some(
                                CanonicalExitCode::PolicyTamperDetected.symbol().to_string(),
                            ),
                            error_message: Some(msg),
                        };
                    }
                }
                if let Err((code, msg)) =
                    verify_no_symlinks_on_untracked_or_modified_protected_paths(&canon_workspace)
                {
                    return OrchestrateReport {
                        state: "POLICY_TAMPER_DETECTED".to_string(),
                        exit_code: code,
                        runner: runner_kind.as_str().to_string(),
                        origin_trace_id: trace_id,
                        epistemic_default: "PROVISIONAL".to_string(),
                        task_base_oid,
                        final_tree_oid: last_tree_oid,
                        attempts_used: attempt,
                        max_attempts,
                        staged_srt_settings_sha256: staged_srt.expected_sha256.clone(),
                        ignored_baseline_count,
                        tampered_paths: vec![msg.clone()],
                        bypass_suppressions: Vec::new(),
                        quarantined_node_uids: Vec::new(),
                        attempt_history,
                        error_symbol: Some(
                            CanonicalExitCode::PolicyTamperDetected.symbol().to_string(),
                        ),
                        error_message: Some(msg),
                    };
                }
                let post_test_ignored = match collect_ignored_protected_digests(&canon_workspace) {
                    Ok(c) => c,
                    Err((code, msg)) => {
                        return OrchestrateReport {
                            state: "POLICY_TAMPER_DETECTED".to_string(),
                            exit_code: code,
                            runner: runner_kind.as_str().to_string(),
                            origin_trace_id: trace_id,
                            epistemic_default: "PROVISIONAL".to_string(),
                            task_base_oid,
                            final_tree_oid: last_tree_oid,
                            attempts_used: attempt,
                            max_attempts,
                            staged_srt_settings_sha256: staged_srt.expected_sha256.clone(),
                            ignored_baseline_count,
                            tampered_paths: vec![msg.clone()],
                            bypass_suppressions: Vec::new(),
                            quarantined_node_uids: Vec::new(),
                            attempt_history,
                            error_symbol: Some(
                                CanonicalExitCode::PolicyTamperDetected.symbol().to_string(),
                            ),
                            error_message: Some(msg),
                        };
                    }
                };
                let post_test_ignored_tampered =
                    diff_ignored_baseline(&ignored_baseline, &post_test_ignored);
                if !post_test_ignored_tampered.is_empty() {
                    let msg = format!(
                        "POLICY_TAMPER_DETECTED (origin_trace_id={trace_id}): protected gitignored/git files touched during `--test-cmd`: {}",
                        post_test_ignored_tampered.join(", ")
                    );
                    return OrchestrateReport {
                        state: "POLICY_TAMPER_DETECTED".to_string(),
                        exit_code: POLICY_TAMPER_DETECTED,
                        runner: runner_kind.as_str().to_string(),
                        origin_trace_id: trace_id,
                        epistemic_default: "PROVISIONAL".to_string(),
                        task_base_oid,
                        final_tree_oid: last_tree_oid,
                        attempts_used: attempt,
                        max_attempts,
                        staged_srt_settings_sha256: staged_srt.expected_sha256.clone(),
                        ignored_baseline_count,
                        tampered_paths: post_test_ignored_tampered,
                        bypass_suppressions: Vec::new(),
                        quarantined_node_uids: Vec::new(),
                        attempt_history,
                        error_symbol: Some(
                            CanonicalExitCode::PolicyTamperDetected.symbol().to_string(),
                        ),
                        error_message: Some(msg),
                    };
                }

                let post_test_tree_oid = match snapshot_working_tree_to_oid(&canon_workspace) {
                    Ok(t) => t,
                    Err((code, msg)) => {
                        return OrchestrateReport {
                            state: "SNAPSHOT_ERROR".to_string(),
                            exit_code: code,
                            runner: runner_kind.as_str().to_string(),
                            origin_trace_id: trace_id,
                            epistemic_default: "PROVISIONAL".to_string(),
                            task_base_oid,
                            final_tree_oid: last_tree_oid,
                            attempts_used: attempt,
                            max_attempts,
                            staged_srt_settings_sha256: staged_srt.expected_sha256.clone(),
                            ignored_baseline_count,
                            tampered_paths: Vec::new(),
                            bypass_suppressions: Vec::new(),
                            quarantined_node_uids: Vec::new(),
                            attempt_history,
                            error_symbol: CanonicalExitCode::from_u8(code)
                                .map(|c| c.symbol().to_string()),
                            error_message: Some(msg),
                        };
                    }
                };
                snap_tree_oid = post_test_tree_oid;
                last_tree_oid = Some(snap_tree_oid.clone());

                let post_test_ci = execute_ci_check(&CiCheckOptions {
                    workspace: canon_workspace.clone(),
                    tier: ci_tier,
                    base: Some(task_base_oid.clone()),
                    head: None,
                    head_tree: Some(snap_tree_oid.clone()),
                    policy_dir: None,
                    rename_map: None,
                    base_scip: opts.base_scip.clone(),
                    head_scip: opts.head_scip.clone(),
                    no_ignore: true,
                    policy_approved: false,
                    suppression_approved: false,
                    sarif_out: None,
                    ci_ephemeral: false,
                    offline: true,
                    skip_worktree_ignored_probe: true,
                    json: false,
                    heavy_inits: 0,
                    ..CiCheckOptions::default()
                });

                if post_test_ci.exit_code == POLICY_TAMPER_DETECTED {
                    let msg = post_test_ci.error_message.clone().unwrap_or_else(|| {
                        format!(
                            "POLICY_TAMPER_DETECTED (origin_trace_id={trace_id}) during `--test-cmd`: {:?}",
                            post_test_ci.tampered_paths
                        )
                    });
                    attempt_history.push(OrchestrateAttemptRecord {
                        attempt,
                        runner_exit_code: sub_exec.exit_code,
                        snapshot_tree_oid: snap_tree_oid.clone(),
                        ci_exit_code: POLICY_TAMPER_DETECTED,
                        test_exit_code: test_exit_opt,
                        outcome: "POLICY_TAMPER_DETECTED".to_string(),
                        feedback_summary: msg.clone(),
                    });
                    return OrchestrateReport {
                        state: "POLICY_TAMPER_DETECTED".to_string(),
                        exit_code: POLICY_TAMPER_DETECTED,
                        runner: runner_kind.as_str().to_string(),
                        origin_trace_id: trace_id,
                        epistemic_default: "PROVISIONAL".to_string(),
                        task_base_oid,
                        final_tree_oid: Some(snap_tree_oid),
                        attempts_used: attempt,
                        max_attempts,
                        staged_srt_settings_sha256: staged_srt.expected_sha256.clone(),
                        ignored_baseline_count,
                        tampered_paths: post_test_ci.tampered_paths,
                        bypass_suppressions: Vec::new(),
                        quarantined_node_uids: Vec::new(),
                        attempt_history,
                        error_symbol: Some(
                            CanonicalExitCode::PolicyTamperDetected.symbol().to_string(),
                        ),
                        error_message: Some(msg),
                    };
                }

                if post_test_ci.exit_code == SUPPRESSION_BYPASS_REQUIRES_APPROVAL
                    || !post_test_ci.added_suppressions.is_empty()
                {
                    let hits: Vec<String> = post_test_ci
                        .added_suppressions
                        .iter()
                        .map(|h| format!("{}: {}", h.file_path, h.added_line))
                        .collect();
                    let msg = format!(
                        "STATE=HITL_BYPASS_REVIEW origin_trace_id={trace_id}: inline suppression added during `--test-cmd` requires human review ({})",
                        hits.join(" | ")
                    );
                    attempt_history.push(OrchestrateAttemptRecord {
                        attempt,
                        runner_exit_code: sub_exec.exit_code,
                        snapshot_tree_oid: snap_tree_oid.clone(),
                        ci_exit_code: HITL_BYPASS_REVIEW,
                        test_exit_code: test_exit_opt,
                        outcome: "HITL_BYPASS_REVIEW".to_string(),
                        feedback_summary: msg.clone(),
                    });
                    return OrchestrateReport {
                        state: "HITL_BYPASS_REVIEW".to_string(),
                        exit_code: HITL_BYPASS_REVIEW,
                        runner: runner_kind.as_str().to_string(),
                        origin_trace_id: trace_id,
                        epistemic_default: "PROVISIONAL".to_string(),
                        task_base_oid,
                        final_tree_oid: Some(snap_tree_oid),
                        attempts_used: attempt,
                        max_attempts,
                        staged_srt_settings_sha256: staged_srt.expected_sha256.clone(),
                        ignored_baseline_count,
                        tampered_paths: Vec::new(),
                        bypass_suppressions: hits,
                        quarantined_node_uids: Vec::new(),
                        attempt_history,
                        error_symbol: Some(CanonicalExitCode::HitlBypassReview.symbol().to_string()),
                        error_message: Some(msg),
                    };
                }

                if post_test_ci.exit_code == CORTEX_ERR_SHALLOW_REPO {
                    let msg = post_test_ci
                        .error_message
                        .clone()
                        .unwrap_or_else(|| "CORTEX_ERR_SHALLOW_REPO".to_string());
                    return OrchestrateReport {
                        state: "CORTEX_ERR_SHALLOW_REPO".to_string(),
                        exit_code: CORTEX_ERR_SHALLOW_REPO,
                        runner: runner_kind.as_str().to_string(),
                        origin_trace_id: trace_id,
                        epistemic_default: "PROVISIONAL".to_string(),
                        task_base_oid,
                        final_tree_oid: Some(snap_tree_oid),
                        attempts_used: attempt,
                        max_attempts,
                        staged_srt_settings_sha256: staged_srt.expected_sha256.clone(),
                        ignored_baseline_count,
                        tampered_paths: Vec::new(),
                        bypass_suppressions: Vec::new(),
                        quarantined_node_uids: Vec::new(),
                        attempt_history,
                        error_symbol: Some(
                            CanonicalExitCode::ShallowRepoOrUsage.symbol().to_string(),
                        ),
                        error_message: Some(msg),
                    };
                }

                effective_ci_exit_code = post_test_ci.exit_code;
                if post_test_ci.exit_code != EXIT_OK {
                    mechanical_reasons.push(format!(
                        "post-test ci-check failed: {}",
                        format_ci_feedback(&post_test_ci)
                    ));
                }
            }
        }

        if mechanical_reasons.is_empty() {
            attempt_history.push(OrchestrateAttemptRecord {
                attempt,
                runner_exit_code: sub_exec.exit_code,
                snapshot_tree_oid: snap_tree_oid.clone(),
                ci_exit_code: EXIT_OK,
                test_exit_code: test_exit_opt,
                outcome: "VERIFIED_READY".to_string(),
                feedback_summary: "all mechanical and governance gates passed".to_string(),
            });

            let quarantined_uids = match quarantine_subagent_candidates(
                &canon_workspace,
                &opts.cortex_home,
                opts.db_path.as_deref(),
                &trace_id,
                &opts.candidate_lang,
                &opts.candidate_utterances,
            ) {
                Ok(uids) => uids,
                Err((code, msg)) => {
                    return OrchestrateReport {
                        state: "QUARANTINE_ERROR".to_string(),
                        exit_code: code,
                        runner: runner_kind.as_str().to_string(),
                        origin_trace_id: trace_id,
                        epistemic_default: "PROVISIONAL".to_string(),
                        task_base_oid,
                        final_tree_oid: Some(snap_tree_oid),
                        attempts_used: attempt,
                        max_attempts,
                        staged_srt_settings_sha256: staged_srt.expected_sha256.clone(),
                        ignored_baseline_count,
                        tampered_paths: Vec::new(),
                        bypass_suppressions: Vec::new(),
                        quarantined_node_uids: Vec::new(),
                        attempt_history,
                        error_symbol: CanonicalExitCode::from_u8(code)
                            .map(|c| c.symbol().to_string()),
                        error_message: Some(msg),
                    };
                }
            };

            return OrchestrateReport {
                state: "VERIFIED_READY".to_string(),
                exit_code: EXIT_OK,
                runner: runner_kind.as_str().to_string(),
                origin_trace_id: trace_id,
                epistemic_default: "PROVISIONAL".to_string(),
                task_base_oid,
                final_tree_oid: Some(snap_tree_oid),
                attempts_used: attempt,
                max_attempts,
                staged_srt_settings_sha256: staged_srt.expected_sha256.clone(),
                ignored_baseline_count,
                tampered_paths: Vec::new(),
                bypass_suppressions: Vec::new(),
                quarantined_node_uids: quarantined_uids,
                attempt_history,
                error_symbol: None,
                error_message: None,
            };
        }

        last_feedback = mechanical_reasons.join("\n");
        attempt_history.push(OrchestrateAttemptRecord {
            attempt,
            runner_exit_code: sub_exec.exit_code,
            snapshot_tree_oid: snap_tree_oid,
            ci_exit_code: effective_ci_exit_code,
            test_exit_code: test_exit_opt,
            outcome: "MECHANICAL_RETRY".to_string(),
            feedback_summary: last_feedback.clone(),
        });
    }

    // Circuit breaker tripped after `1 + max_retries` (`3` attempts default) -> `EXIT 81` (`NEEDS_HUMAN_INTERVENTION`).
    let cb_msg = format!(
        "STATE=NEEDS_HUMAN_INTERVENTION origin_trace_id={trace_id} attempts={max_attempts} reason=max_retries_exceeded: {last_feedback}"
    );
    OrchestrateReport {
        state: "NEEDS_HUMAN_INTERVENTION".to_string(),
        exit_code: NEEDS_HUMAN_INTERVENTION,
        runner: runner_kind.as_str().to_string(),
        origin_trace_id: trace_id,
        epistemic_default: "PROVISIONAL".to_string(),
        task_base_oid,
        final_tree_oid: last_tree_oid,
        attempts_used: max_attempts,
        max_attempts,
        staged_srt_settings_sha256: staged_srt.expected_sha256.clone(),
        ignored_baseline_count,
        tampered_paths: Vec::new(),
        bypass_suppressions: Vec::new(),
        quarantined_node_uids: Vec::new(),
        attempt_history,
        error_symbol: Some(CanonicalExitCode::NeedsHumanIntervention.symbol().to_string()),
        error_message: Some(cb_msg),
    }
}
