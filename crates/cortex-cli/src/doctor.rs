//! `cortex doctor`: Read-only `DOC-01..DOC-08` preflight environment, sandbox, socket,
//! toolchain checksum, and Antigravity native plugin auditor (`DevOps` §5.6, `#L1859-L1873`).
//!
//! Guarantees:
//! - Strictly `StatelessZeroModel` (`heavy_inits == 0`): touches `0` embedding models and `0` SQLite files.
//! - Strictly read-only: creates `0` files or directories in `workspace`, `$CORTEX_HOME`, or `/tmp`.
//! - Enforces canonical exit codes (`64` shallow/config error, `74` toolchain SHA-256 mismatch,
//!   `77` OS sandbox unavailable, `78` permission/symlink/policy tamper).

#![forbid(unsafe_code)]

use crate::bootstrap::{
    verify_antigravity_plugin_layout, verify_claude_code_layout, verify_cursor_layout,
    verify_gemini_cli_layout,
};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::hook_agy::run_hook_agy_self_test;
use crate::hook_claude::run_hook_claude_self_test;
use crate::hook_cursor::run_hook_cursor_self_test;
use crate::hook_gemini::run_hook_gemini_self_test;
use crate::ipc::{current_euid, resolve_client_egress_mode, resolve_default_socket_path};
use crate::runtime_init::{active_quant_profile_id, verify_in_process_ast_engine};
use crate::toolchain::{load_toolchain_lockfile, verify_installed_toolchains_dir};
use cortex_core::{SCIP_CACHE_HIGH_WATERMARK_BYTES, SCIP_CACHE_TARGET_BYTES};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DoctorCheckResult {
    pub id: String,
    pub title: String,
    pub status: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub status: String,
    pub exit_code: u8,
    pub version: String,
    pub build_version: String,
    pub git_sha: String,
    pub schema_version: String,
    pub profile: String,
    pub ast_grep: String,
    pub fail_closed_egress: String,
    pub doc08_antigravity_plugin: String,
    pub doc08_gemini_cli: String,
    pub doc08_claude_code: String,
    pub doc08_cursor: String,
    pub heavy_inits: usize,
    pub checks: Vec<DoctorCheckResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_symbol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DoctorOptions {
    pub workspace: PathBuf,
    pub cortex_home: PathBuf,
    pub socket_override: Option<PathBuf>,
    pub heavy_inits: usize,
}

/// Canonical `denyRead` secret paths required in `profiles/.srt-settings.json` (`DOC-07`).
const REQUIRED_SRT_DENY_READ: &[&str] = &[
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
    "~/.cortex/run",
];

/// Canonical `denyWrite` governance/plugin/sandbox/script/toolchain/`.env*` paths required in
/// `profiles/.srt-settings.json` (`DOC-07`).
const REQUIRED_SRT_DENY_WRITE: &[&str] = &[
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
    "**/.env.*",
];

/// Validate `profiles/.srt-settings.json` JSON structure (`DOC-07` & `cortex orchestrate`).
pub fn validate_srt_settings_json_str(raw: &str) -> Result<usize, String> {
    let val: Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid .srt-settings.json JSON: {e}"))?;
    let allowed_domains = val
        .pointer("/network/allowedDomains")
        .and_then(Value::as_array)
        .ok_or_else(|| ".srt-settings.json missing `network.allowedDomains` array".to_string())?;
    if allowed_domains.len() > 1
        || !allowed_domains
            .iter()
            .all(|v| v.as_str() == Some("api.anthropic.com"))
    {
        return Err(
            ".srt-settings.json `network.allowedDomains` must be `[]` or `[\"api.anthropic.com\"]`"
                .to_string(),
        );
    }

    let denied_domains = val
        .pointer("/network/deniedDomains")
        .and_then(Value::as_array)
        .ok_or_else(|| ".srt-settings.json missing `network.deniedDomains` array".to_string())?;
    if !denied_domains.iter().any(|v| v.as_str() == Some("*")) {
        return Err(
            ".srt-settings.json `network.deniedDomains` must include wildcard \"*\"".to_string(),
        );
    }

    // Reject any socket/binding/nested-sandbox weakening flags at root, `/network`, or `/filesystem`.
    for ptr in ["/allowUnixSockets", "/network/allowUnixSockets"] {
        if let Some(v) = val.pointer(ptr) {
            if !v.as_array().is_some_and(Vec::is_empty) {
                return Err(format!(
                    ".srt-settings.json `{ptr}` must be `[]` when specified"
                ));
            }
        }
    }
    for ptr in [
        "/allowAllUnixSockets",
        "/network/allowAllUnixSockets",
        "/allowLocalBinding",
        "/network/allowLocalBinding",
        "/enableWeakerNestedSandbox",
        "/filesystem/enableWeakerNestedSandbox",
    ] {
        if let Some(v) = val.pointer(ptr) {
            if v != &Value::Bool(false) {
                return Err(format!(
                    ".srt-settings.json `{ptr}` must be `false` (weakened sandbox forbidden)"
                ));
            }
        }
    }

    let allow_write = val
        .pointer("/filesystem/allowWrite")
        .and_then(Value::as_array)
        .ok_or_else(|| ".srt-settings.json missing `filesystem.allowWrite` array".to_string())?;
    if allow_write.len() != 1 || allow_write[0].as_str() != Some(".") {
        return Err(".srt-settings.json `filesystem.allowWrite` must equal `[\".\"]`".to_string());
    }

    let deny_read = val
        .pointer("/filesystem/denyRead")
        .and_then(Value::as_array)
        .ok_or_else(|| ".srt-settings.json missing `filesystem.denyRead` array".to_string())?;
    for required_secret in REQUIRED_SRT_DENY_READ {
        if !deny_read
            .iter()
            .any(|v| v.as_str() == Some(*required_secret))
        {
            return Err(format!(
                ".srt-settings.json `filesystem.denyRead` missing required entry `{required_secret}`"
            ));
        }
    }

    let deny_write = val
        .pointer("/filesystem/denyWrite")
        .and_then(Value::as_array)
        .ok_or_else(|| ".srt-settings.json missing `filesystem.denyWrite` array".to_string())?;
    for required_ro in REQUIRED_SRT_DENY_WRITE {
        if !deny_write.iter().any(|v| v.as_str() == Some(*required_ro)) {
            return Err(format!(
                ".srt-settings.json `filesystem.denyWrite` missing protected entry `{required_ro}`"
            ));
        }
    }

    Ok(deny_read.len())
}

/// Validate `.container-use/environment.json` structure (`DOC-07` & `cortex orchestrate`).
pub fn validate_container_use_env_json_str(raw: &str) -> Result<(), String> {
    let val: Value = serde_json::from_str(raw)
        .map_err(|e| format!("invalid .container-use/environment.json JSON: {e}"))?;
    if val.get("workdir").and_then(Value::as_str) != Some("/workdir") {
        return Err(
            ".container-use/environment.json `workdir` must equal \"/workdir\"".to_string(),
        );
    }
    let setup_cmds = val
        .get("setup_commands")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ".container-use/environment.json missing `setup_commands` array".to_string()
        })?;
    let setup_joined = setup_cmds
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join("\n");
    if !setup_joined.contains("1000") || !setup_joined.contains("agent") {
        return Err(
            ".container-use/environment.json `setup_commands` must provision non-root UID 1000 `agent`"
                .to_string(),
        );
    }

    let install_cmds = val
        .get("install_commands")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ".container-use/environment.json missing `install_commands` array".to_string()
        })?;
    let install_joined = install_cmds
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join("\n");
    if !install_joined.contains("chmod 0755 /workdir")
        || !install_joined.contains("/home/agent/.gemini")
        || !install_joined.contains("0500")
    {
        return Err(
            ".container-use/environment.json `install_commands` must lock `/workdir` (`0755 root:root`) and `/home/agent/.gemini` (`0500`)"
                .to_string(),
        );
    }
    for required_lock_token in [
        "'.gemini'",
        "GEMINI.md",
        "AGENTS.md",
        "CLAUDE.md",
        ".cortex-pack",
        "*.cortex-pack",
        "toolchains.lock.json",
    ] {
        if !install_joined.contains(required_lock_token) {
            return Err(format!(
                ".container-use/environment.json `install_commands` missing read-only lock coverage for `{required_lock_token}`"
            ));
        }
    }
    Ok(())
}

fn read_regular_nofollow_bounded(path: &Path, max_bytes: u64) -> Result<String, (CanonicalExitCode, String)> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        (
            CanonicalExitCode::ShallowRepoOrUsage,
            format!("lstat `{}` failed: {e}", path.display()),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err((
            CanonicalExitCode::PolicyTamperDetected,
            format!(
                "POLICY_TAMPER_DETECTED: refusing symlink or non-regular file `{}`",
                path.display()
            ),
        ));
    }
    if meta.len() > max_bytes {
        return Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            format!("`{}` exceeds {max_bytes}-byte limit", path.display()),
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts.open(path).map_err(|e| {
        let code = if e.raw_os_error() == Some(libc::ELOOP)
            || e.kind() == io::ErrorKind::PermissionDenied
        {
            CanonicalExitCode::PolicyTamperDetected
        } else {
            CanonicalExitCode::ShallowRepoOrUsage
        };
        (code, format!("open `{}` failed: {e}", path.display()))
    })?;
    let mut out = String::new();
    file.take(max_bytes + 1)
        .read_to_string(&mut out)
        .map_err(|e| {
            (
                CanonicalExitCode::ShallowRepoOrUsage,
                format!("read `{}` failed: {e}", path.display()),
            )
        })?;
    Ok(out)
}

fn find_binary_in_path(bin_name: &str) -> Option<PathBuf> {
    let path_os = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_os) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(bin_name);
        if let Ok(meta) = fs::metadata(&candidate) {
            if meta.is_file() && (meta.permissions().mode() & 0o111) != 0 {
                return Some(candidate);
            }
        }
    }
    None
}

fn parse_git_major_minor(version_stdout: &str) -> Option<(u32, u32)> {
    // e.g. `git version 2.47.1` or `git version 2.39.5 (Apple Git-154)`
    for token in version_stdout.split_whitespace() {
        if token.bytes().next().is_some_and(|b| b.is_ascii_digit()) && token.contains('.') {
            let mut nums = token.split('.');
            let major: u32 = nums.next()?.parse().ok()?;
            let minor_raw = nums.next()?;
            let minor_digits: String = minor_raw
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            let minor: u32 = minor_digits.parse().ok()?;
            return Some((major, minor));
        }
    }
    None
}

fn has_git_shallow_marker(workspace: &Path) -> bool {
    let dot_git = workspace.join(".git");
    if dot_git.join("shallow").exists() {
        return true;
    }
    if dot_git.is_file() {
        if let Ok(raw) = fs::read_to_string(&dot_git) {
            if let Some(rest) = raw.trim().strip_prefix("gitdir:") {
                let gpath = Path::new(rest.trim());
                let resolved = if gpath.is_absolute() {
                    gpath.to_path_buf()
                } else {
                    workspace.join(gpath)
                };
                if resolved.join("shallow").exists() {
                    return true;
                }
                if let Ok(commondir) = fs::read_to_string(resolved.join("commondir")) {
                    let cdir = resolved.join(commondir.trim());
                    if cdir.join("shallow").exists() {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn scan_readonly_dir_bytes(dir: &Path, depth: usize) -> u64 {
    if depth > 6 {
        return 0;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut sum = 0u64;
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.file_type().is_file() {
            sum = sum.saturating_add(meta.len());
        } else if meta.file_type().is_dir() {
            sum = sum.saturating_add(scan_readonly_dir_bytes(&p, depth + 1));
        }
    }
    sum
}

/// Execute the full read-only `DOC-01..DOC-08` audit matrix (`0` files created).
pub fn execute_doctor_checks(opts: &DoctorOptions) -> DoctorReport {
    let euid = current_euid();
    let mut checks = Vec::with_capacity(8);
    let mut first_failure: Option<(CanonicalExitCode, String)> = None;

    let mut record_failure = |code: CanonicalExitCode, msg: String| {
        if first_failure.is_none() {
            first_failure = Some((code, msg));
        }
    };

    // --- DOC-01: Git >= 2.38 & non-shallow repository check ---
    let mut doc01_ok = true;
    let mut doc01_detail = String::new();
    let mut doc01_remediation = None;

    match Command::new("git").arg("--version").output() {
        Ok(out) if out.status.success() => {
            let v_str = String::from_utf8_lossy(&out.stdout).trim().to_string();
            match parse_git_major_minor(&v_str) {
                Some((maj, min)) if maj > 2 || (maj == 2 && min >= 38) => {
                    doc01_detail.push_str(&format!("{v_str} (>= 2.38)"));
                }
                Some((maj, min)) => {
                    doc01_ok = false;
                    let msg = format!(
                        "DOC-01 failed: git {maj}.{min} detected, but git >= 2.38 is required"
                    );
                    doc01_detail = msg.clone();
                    doc01_remediation =
                        Some("Upgrade Git to >= 2.38 (`brew install git` or distro package)".to_string());
                    record_failure(CanonicalExitCode::ShallowRepoOrUsage, msg);
                }
                None => {
                    doc01_detail.push_str(&v_str);
                }
            }
        }
        _ => {
            doc01_ok = false;
            let msg = "DOC-01 failed: `git` binary not found in PATH".to_string();
            doc01_detail = msg.clone();
            doc01_remediation = Some("Install Git >= 2.38".to_string());
            record_failure(CanonicalExitCode::ShallowRepoOrUsage, msg);
        }
    }

    if doc01_ok && has_git_shallow_marker(&opts.workspace) {
        doc01_ok = false;
        let msg = format!(
            "{}: shallow repository detected (.git/shallow present); run `git fetch --unshallow`",
            CanonicalExitCode::ShallowRepoOrUsage.symbol()
        );
        doc01_detail = msg.clone();
        doc01_remediation =
            Some("Run `git fetch --unshallow` (or set `fetch-depth: 0` in CI)".to_string());
        record_failure(CanonicalExitCode::ShallowRepoOrUsage, msg);
    } else if doc01_ok {
        doc01_detail.push_str("; shallow=false");
    }

    checks.push(DoctorCheckResult {
        id: "DOC-01".to_string(),
        title: "Git >= 2.38 & Full History (Non-Shallow)".to_string(),
        status: if doc01_ok { "ok" } else { "failed" }.to_string(),
        detail: doc01_detail,
        remediation: doc01_remediation,
    });

    // --- DOC-02: In-process `ast-grep-core` AST engine smoke check ---
    let mut ast_grep_label = "in_process".to_string();
    match verify_in_process_ast_engine() {
        Ok(matches) => {
            checks.push(DoctorCheckResult {
                id: "DOC-02".to_string(),
                title: "In-Process ast-grep-core AST Engine".to_string(),
                status: "ok".to_string(),
                detail: format!("in-process smoke matched {matches} node(s) (zero external CLI calls)"),
                remediation: None,
            });
        }
        Err(err) => {
            ast_grep_label = "error".to_string();
            let msg = format!("DOC-02 failed: {err}");
            record_failure(CanonicalExitCode::SandboxUnavailable, msg.clone());
            checks.push(DoctorCheckResult {
                id: "DOC-02".to_string(),
                title: "In-Process ast-grep-core AST Engine".to_string(),
                status: "failed".to_string(),
                detail: msg,
                remediation: Some("Rebuild `cortex` with intact `ast-grep-core` crate linkage".to_string()),
            });
        }
    }

    // --- DOC-03: Linux `bwrap` + `OverlayFS` / `fuse-overlayfs` isolation ---
    let linux_script = opts.workspace.join("scripts/cortex-scip-linux-sandbox.sh");
    if let Ok(lmeta) = fs::symlink_metadata(&linux_script) {
        if lmeta.file_type().is_symlink() {
            let msg = format!(
                "POLICY_TAMPER_DETECTED: DOC-03 refusing symlinked `{}`",
                linux_script.display()
            );
            record_failure(CanonicalExitCode::PolicyTamperDetected, msg.clone());
            checks.push(DoctorCheckResult {
                id: "DOC-03".to_string(),
                title: "Linux Bubblewrap + OverlayFS SCIP Sandbox".to_string(),
                status: "failed".to_string(),
                detail: msg,
                remediation: Some("Restore regular `scripts/cortex-scip-linux-sandbox.sh` from trusted base".to_string()),
            });
        } else if cfg!(target_os = "linux") {
            let has_bwrap = find_binary_in_path("bwrap").is_some();
            let has_fuse_ovfs = find_binary_in_path("fuse-overlayfs").is_some();
            let has_kernel_ovfs = fs::read_to_string("/proc/filesystems")
                .map(|s| s.contains("overlay"))
                .unwrap_or(false);
            if has_bwrap && (has_fuse_ovfs || has_kernel_ovfs) {
                checks.push(DoctorCheckResult {
                    id: "DOC-03".to_string(),
                    title: "Linux Bubblewrap + OverlayFS SCIP Sandbox".to_string(),
                    status: "ok".to_string(),
                    detail: format!(
                        "bwrap=present, fuse_overlayfs={has_fuse_ovfs}, kernel_overlay={has_kernel_ovfs}"
                    ),
                    remediation: None,
                });
            } else {
                let msg = format!(
                    "DOC-03 failed: Linux workstation sandbox missing prerequisites (bwrap={has_bwrap}, fuse_overlayfs={has_fuse_ovfs}, kernel_overlay={has_kernel_ovfs})"
                );
                record_failure(CanonicalExitCode::SandboxUnavailable, msg.clone());
                checks.push(DoctorCheckResult {
                    id: "DOC-03".to_string(),
                    title: "Linux Bubblewrap + OverlayFS SCIP Sandbox".to_string(),
                    status: "failed".to_string(),
                    detail: msg,
                    remediation: Some(
                        "Install `bubblewrap` and `fuse-overlayfs` (`apt install bubblewrap fuse-overlayfs`)"
                            .to_string(),
                    ),
                });
            }
        } else {
            checks.push(DoctorCheckResult {
                id: "DOC-03".to_string(),
                title: "Linux Bubblewrap + OverlayFS SCIP Sandbox".to_string(),
                status: "skipped_os".to_string(),
                detail: "non-Linux host (validated regular `scripts/cortex-scip-linux-sandbox.sh`)".to_string(),
                remediation: None,
            });
        }
    } else if cfg!(target_os = "linux") {
        let has_bwrap = find_binary_in_path("bwrap").is_some();
        let has_fuse_ovfs = find_binary_in_path("fuse-overlayfs").is_some();
        let has_kernel_ovfs = fs::read_to_string("/proc/filesystems")
            .map(|s| s.contains("overlay"))
            .unwrap_or(false);
        if has_bwrap && (has_fuse_ovfs || has_kernel_ovfs) {
            checks.push(DoctorCheckResult {
                id: "DOC-03".to_string(),
                title: "Linux Bubblewrap + OverlayFS SCIP Sandbox".to_string(),
                status: "ok".to_string(),
                detail: format!(
                    "bwrap=present, fuse_overlayfs={has_fuse_ovfs}, kernel_overlay={has_kernel_ovfs}"
                ),
                remediation: None,
            });
        } else {
            let msg = "DOC-03 failed: Linux bwrap / overlayfs unavailable".to_string();
            record_failure(CanonicalExitCode::SandboxUnavailable, msg.clone());
            checks.push(DoctorCheckResult {
                id: "DOC-03".to_string(),
                title: "Linux Bubblewrap + OverlayFS SCIP Sandbox".to_string(),
                status: "failed".to_string(),
                detail: msg,
                remediation: Some("Install `bubblewrap` and `fuse-overlayfs`".to_string()),
            });
        }
    } else {
        checks.push(DoctorCheckResult {
            id: "DOC-03".to_string(),
            title: "Linux Bubblewrap + OverlayFS SCIP Sandbox".to_string(),
            status: "skipped_os".to_string(),
            detail: "non-Linux host (uses DOC-04 macOS XNU Seatbelt)".to_string(),
            remediation: None,
        });
    }

    // --- DOC-04: macOS XNU Seatbelt & `0600` `daemon.sock` audit ---
    let mut doc04_ok = true;
    let mut doc04_parts = Vec::new();
    let mut doc04_remediation = None;

    if cfg!(target_os = "macos") {
        if Path::new("/usr/bin/sandbox-exec").is_file() {
            doc04_parts.push("sandbox-exec=present".to_string());
        } else {
            doc04_ok = false;
            let msg = "DOC-04 failed: `/usr/bin/sandbox-exec` missing on macOS host".to_string();
            doc04_parts.push(msg.clone());
            doc04_remediation = Some("Verify macOS system integrity (`/usr/bin/sandbox-exec`)".to_string());
            record_failure(CanonicalExitCode::SandboxUnavailable, msg);
        }
    } else {
        doc04_parts.push("seatbelt=skipped_os".to_string());
    }

    let sb_profile = opts.workspace.join("profiles/scip-macos-seatbelt.sb");
    if sb_profile.exists() || fs::symlink_metadata(&sb_profile).is_ok() {
        match read_regular_nofollow_bounded(&sb_profile, 256 * 1024) {
            Ok(sb_raw) => {
                let has_seatbelt_isolation = sb_raw.contains("(version 1)")
                    && (sb_raw.contains("(deny default)")
                        || (sb_raw.contains("(deny network*)")
                            && sb_raw.contains("(deny file-write*)")
                            && sb_raw.contains("(deny file-read*")));
                if has_seatbelt_isolation {
                    doc04_parts.push("seatbelt_profile=verified".to_string());
                } else {
                    doc04_ok = false;
                    let msg = "DOC-04 failed: `profiles/scip-macos-seatbelt.sb` missing `(version 1)` or mandatory `(deny network*)` / `(deny file-write*)` / `(deny file-read*` rules".to_string();
                    doc04_parts.push(msg.clone());
                    doc04_remediation =
                        Some("Restore canonical `profiles/scip-macos-seatbelt.sb`".to_string());
                    record_failure(CanonicalExitCode::PolicyTamperDetected, msg);
                }
            }
            Err((code, msg)) => {
                doc04_ok = false;
                doc04_parts.push(msg.clone());
                doc04_remediation =
                    Some("Restore regular non-symlink `profiles/scip-macos-seatbelt.sb`".to_string());
                record_failure(code, msg);
            }
        }
    }

    let sock_path = opts
        .socket_override
        .clone()
        .unwrap_or_else(|| {
            if std::env::var_os("CORTEX_SOCKET_PATH").is_some() {
                resolve_default_socket_path()
            } else {
                opts.cortex_home.join("run").join("daemon.sock")
            }
        });

    match fs::symlink_metadata(&sock_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            doc04_parts.push("daemon_sock=absent_ready_for_0600_bind".to_string());
        }
        Err(e) => {
            doc04_ok = false;
            let msg = format!("DOC-04 failed inspecting `{}`: {e}", sock_path.display());
            doc04_parts.push(msg.clone());
            record_failure(CanonicalExitCode::PolicyTamperDetected, msg);
        }
        Ok(smeta) => {
            let mode = smeta.permissions().mode() & 0o777;
            if smeta.file_type().is_symlink()
                || !smeta.file_type().is_socket()
                || smeta.uid() != euid
                || (mode & 0o077) != 0
            {
                doc04_ok = false;
                let msg = format!(
                    "POLICY_TAMPER_DETECTED: DOC-04 `{}` must be a 0600 Unix domain socket owned by UID {} (mode={:04o}, uid={}, is_socket={})",
                    sock_path.display(),
                    euid,
                    mode,
                    smeta.uid(),
                    smeta.file_type().is_socket()
                );
                doc04_parts.push(msg.clone());
                doc04_remediation = Some(format!(
                    "Stop `cortex serve`, remove stale/insecure `{}`, and restart `cortex serve` (`0600`)",
                    sock_path.display()
                ));
                record_failure(CanonicalExitCode::PolicyTamperDetected, msg);
            } else {
                doc04_parts.push(format!("daemon_sock=0600_verified(mode={mode:04o})"));
            }
        }
    }

    checks.push(DoctorCheckResult {
        id: "DOC-04".to_string(),
        title: "macOS XNU Seatbelt & 0600 UDS Socket Security".to_string(),
        status: if doc04_ok { "ok" } else { "failed" }.to_string(),
        detail: doc04_parts.join("; "),
        remediation: doc04_remediation,
    });

    // --- DOC-05: SCIP `8–10 GiB` LRU cache, `node >= 16`, & `~/.cortex/toolchains/` `SHA-256` ---
    let mut doc05_ok = true;
    let mut doc05_parts = Vec::new();
    let mut doc05_remediation = None;

    let scip_cache_dir = opts.cortex_home.join("scip-cache");
    match fs::symlink_metadata(&scip_cache_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            doc05_parts.push(format!(
                "scip_cache=0B(target={}GiB,high={}GiB)",
                SCIP_CACHE_TARGET_BYTES / (1024 * 1024 * 1024),
                SCIP_CACHE_HIGH_WATERMARK_BYTES / (1024 * 1024 * 1024)
            ));
        }
        Err(e) => {
            doc05_ok = false;
            let msg = format!("DOC-05 failed lstat `{}`: {e}", scip_cache_dir.display());
            doc05_parts.push(msg.clone());
            record_failure(CanonicalExitCode::PolicyTamperDetected, msg);
        }
        Ok(cmeta) => {
            let mode = cmeta.permissions().mode() & 0o777;
            if cmeta.file_type().is_symlink()
                || !cmeta.file_type().is_dir()
                || cmeta.uid() != euid
                || (mode & 0o022) != 0
            {
                doc05_ok = false;
                let msg = format!(
                    "POLICY_TAMPER_DETECTED: DOC-05 `{}` has unsafe type/owner/mode ({:04o})",
                    scip_cache_dir.display(),
                    mode
                );
                doc05_parts.push(msg.clone());
                doc05_remediation = Some(format!("chmod 0700 `{}`", scip_cache_dir.display()));
                record_failure(CanonicalExitCode::PolicyTamperDetected, msg);
            } else {
                let bytes = scan_readonly_dir_bytes(&scip_cache_dir, 0);
                doc05_parts.push(format!(
                    "scip_cache_bytes={bytes}(high_watermark={SCIP_CACHE_HIGH_WATERMARK_BYTES})"
                ));
            }
        }
    }

    if let Ok(nout) = Command::new("node").arg("--version").output() {
        if nout.status.success() {
            let nv = String::from_utf8_lossy(&nout.stdout).trim().to_string();
            let major_opt: Option<u32> = nv
                .trim_start_matches('v')
                .split('.')
                .next()
                .and_then(|s| s.parse().ok());
            if let Some(maj) = major_opt {
                if maj < 16 {
                    doc05_ok = false;
                    let msg = format!("DOC-05 failed: node {nv} < v16 minimum for SCIP TypeScript/Python");
                    doc05_parts.push(msg.clone());
                    doc05_remediation = Some("Upgrade Node.js to >= 18 LTS".to_string());
                    record_failure(CanonicalExitCode::ShallowRepoOrUsage, msg);
                } else {
                    doc05_parts.push(format!("node={nv}"));
                }
            }
        } else {
            doc05_parts.push("node=not_configured".to_string());
        }
    } else {
        doc05_parts.push("node=not_in_path".to_string());
    }

    let lockfile_path = opts.workspace.join("toolchains.lock.json");
    if fs::symlink_metadata(&lockfile_path).is_ok() {
        match load_toolchain_lockfile(&lockfile_path) {
            Ok(lock) => {
                doc05_parts.push(format!("lockfile_tools={}", lock.tools.len()));
            }
            Err(err) => {
                doc05_ok = false;
                let code = err.exit_code();
                let msg = format!("DOC-05 lockfile error: {err}");
                doc05_parts.push(msg.clone());
                doc05_remediation = Some("Fix `toolchains.lock.json` JSON syntax".to_string());
                record_failure(code, msg);
            }
        }
    }

    let toolchains_dir = opts.cortex_home.join("toolchains");
    match verify_installed_toolchains_dir(&toolchains_dir) {
        Ok(verified_count) => {
            doc05_parts.push(format!("verified_toolchains={verified_count}"));
        }
        Err(err) => {
            doc05_ok = false;
            let code = err.exit_code();
            let msg = format!("DOC-05 toolchain integrity failure: {err}");
            doc05_parts.push(msg.clone());
            doc05_remediation = Some(
                "Re-install pinned toolchains via `cortex toolchain install <tool>` (`toolchains.lock.json`)"
                    .to_string(),
            );
            record_failure(code, msg);
        }
    }

    checks.push(DoctorCheckResult {
        id: "DOC-05".to_string(),
        title: "SCIP 8-10 GiB Cache, Node Runtime & Toolchain SHA-256".to_string(),
        status: if doc05_ok { "ok" } else { "failed" }.to_string(),
        detail: doc05_parts.join("; "),
        remediation: doc05_remediation,
    });

    // --- DOC-06: `0600` `snapshot.key` (`32B`) & `0700` `~/.cortex/run/` permissions ---
    let mut doc06_ok = true;
    let mut doc06_parts = Vec::new();
    let mut doc06_remediation = None;

    if let Ok(hmeta) = fs::symlink_metadata(&opts.cortex_home) {
        if hmeta.file_type().is_symlink() || !hmeta.file_type().is_dir() || hmeta.uid() != euid {
            doc06_ok = false;
            let msg = format!(
                "POLICY_TAMPER_DETECTED: DOC-06 `{}` must be a real directory owned by UID {euid}",
                opts.cortex_home.display()
            );
            doc06_parts.push(msg.clone());
            doc06_remediation = Some(format!(
                "Ensure `{}` is a private 0700 directory owned by current user",
                opts.cortex_home.display()
            ));
            record_failure(CanonicalExitCode::PolicyTamperDetected, msg);
        }
    }

    let snap_key_path = opts.cortex_home.join("snapshot.key");
    match fs::symlink_metadata(&snap_key_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            doc06_parts.push("snapshot_key=absent_lazy_init".to_string());
        }
        Err(e) => {
            doc06_ok = false;
            let msg = format!("DOC-06 lstat `{}` failed: {e}", snap_key_path.display());
            doc06_parts.push(msg.clone());
            record_failure(CanonicalExitCode::PolicyTamperDetected, msg);
        }
        Ok(kmeta) => {
            let mode = kmeta.permissions().mode() & 0o777;
            if kmeta.file_type().is_symlink()
                || !kmeta.file_type().is_file()
                || kmeta.uid() != euid
                || (mode & 0o077) != 0
                || kmeta.len() != 32
            {
                doc06_ok = false;
                let msg = format!(
                    "POLICY_TAMPER_DETECTED: DOC-06 `{}` must be a 32-byte 0600 regular file owned by UID {} (mode={:04o}, len={}, uid={})",
                    snap_key_path.display(),
                    euid,
                    mode,
                    kmeta.len(),
                    kmeta.uid()
                );
                doc06_parts.push(msg.clone());
                doc06_remediation = Some(format!(
                    "chmod 0600 `{}` (or remove corrupt key so CortexEngine regenerates a 32-byte 0600 key)",
                    snap_key_path.display()
                ));
                record_failure(CanonicalExitCode::PolicyTamperDetected, msg);
            } else {
                doc06_parts.push(format!("snapshot_key=0600_32B_verified(mode={mode:04o})"));
            }
        }
    }

    let run_dir = opts.cortex_home.join("run");
    match fs::symlink_metadata(&run_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            doc06_parts.push("run_dir=absent_lazy_init".to_string());
        }
        Err(e) => {
            doc06_ok = false;
            let msg = format!("DOC-06 lstat `{}` failed: {e}", run_dir.display());
            doc06_parts.push(msg.clone());
            record_failure(CanonicalExitCode::PolicyTamperDetected, msg);
        }
        Ok(rmeta) => {
            let mode = rmeta.permissions().mode() & 0o777;
            if rmeta.file_type().is_symlink()
                || !rmeta.file_type().is_dir()
                || rmeta.uid() != euid
                || (mode & 0o077) != 0
            {
                doc06_ok = false;
                let msg = format!(
                    "POLICY_TAMPER_DETECTED: DOC-06 `{}` must be a 0700 directory owned by UID {} (mode={:04o}, uid={})",
                    run_dir.display(),
                    euid,
                    mode,
                    rmeta.uid()
                );
                doc06_parts.push(msg.clone());
                doc06_remediation = Some(format!("chmod 0700 `{}`", run_dir.display()));
                record_failure(CanonicalExitCode::PolicyTamperDetected, msg);
            } else {
                doc06_parts.push(format!("run_dir=0700_verified(mode={mode:04o})"));
            }
        }
    }

    checks.push(DoctorCheckResult {
        id: "DOC-06".to_string(),
        title: "0600 snapshot.key (32B) & 0700 ~/.cortex/run Directory".to_string(),
        status: if doc06_ok { "ok" } else { "failed" }.to_string(),
        detail: doc06_parts.join("; "),
        remediation: doc06_remediation,
    });

    // --- DOC-07: `srt` `profiles/.srt-settings.json` & `container-use` `.container-use/environment.json` ---
    let mut doc07_ok = true;
    let mut doc07_parts = Vec::new();
    let mut doc07_remediation = None;

    let srt_profile_path = opts.workspace.join("profiles/.srt-settings.json");
    if fs::symlink_metadata(&srt_profile_path).is_ok() {
        match read_regular_nofollow_bounded(&srt_profile_path, 256 * 1024) {
            Ok(raw) => match validate_srt_settings_json_str(&raw) {
                Ok(deny_read_count) => {
                    doc07_parts.push(format!("srt_profile=verified(denyRead={deny_read_count})"));
                }
                Err(err) => {
                    doc07_ok = false;
                    let msg = format!("POLICY_TAMPER_DETECTED: DOC-07 {err}");
                    doc07_parts.push(msg.clone());
                    doc07_remediation =
                        Some("Restore canonical `profiles/.srt-settings.json`".to_string());
                    record_failure(CanonicalExitCode::PolicyTamperDetected, msg);
                }
            },
            Err((code, msg)) => {
                doc07_ok = false;
                doc07_parts.push(msg.clone());
                doc07_remediation =
                    Some("Restore regular non-symlink `profiles/.srt-settings.json`".to_string());
                record_failure(code, msg);
            }
        }
    } else {
        doc07_parts.push("srt_profile=embedded_fallback".to_string());
    }

    let cu_env_path = opts.workspace.join(".container-use/environment.json");
    if fs::symlink_metadata(&cu_env_path).is_ok() {
        match read_regular_nofollow_bounded(&cu_env_path, 256 * 1024) {
            Ok(raw) => match validate_container_use_env_json_str(&raw) {
                Ok(()) => {
                    doc07_parts.push("container_use_env=verified(uid=1000,workdir=0755)".to_string());
                }
                Err(err) => {
                    doc07_ok = false;
                    let msg = format!("POLICY_TAMPER_DETECTED: DOC-07 {err}");
                    doc07_parts.push(msg.clone());
                    doc07_remediation =
                        Some("Restore canonical `.container-use/environment.json`".to_string());
                    record_failure(CanonicalExitCode::PolicyTamperDetected, msg);
                }
            },
            Err((code, msg)) => {
                doc07_ok = false;
                doc07_parts.push(msg.clone());
                doc07_remediation = Some(
                    "Restore regular non-symlink `.container-use/environment.json`".to_string(),
                );
                record_failure(code, msg);
            }
        }
    } else {
        doc07_parts.push("container_use_env=absent".to_string());
    }

    let has_srt_bin = find_binary_in_path("srt").is_some();
    let has_cu_bin = find_binary_in_path("container-use").is_some();
    doc07_parts.push(format!("runners(srt={has_srt_bin},container_use={has_cu_bin})"));

    checks.push(DoctorCheckResult {
        id: "DOC-07".to_string(),
        title: "Subagent Isolation Profiles (srt & container-use)".to_string(),
        status: if doc07_ok { "ok" } else { "failed" }.to_string(),
        detail: doc07_parts.join("; "),
        remediation: doc07_remediation,
    });

    // --- DOC-08: Multi-Harness Layouts (`antigravity | gemini | claude | cursor`), fail-closed `"cloud_llm"`, & Hook Self-Tests ---
    let mut doc08_ok = true;
    let mut doc08_parts = Vec::new();
    let mut doc08_remediation = None;
    let doc08_plugin_state;
    let doc08_gemini_state;
    let doc08_claude_state;
    let doc08_cursor_state;

    let default_egress = resolve_client_egress_mode(None, false).to_string();
    let unverified_local_egress = resolve_client_egress_mode(Some("strictly_local"), false);
    let unknown_egress = resolve_client_egress_mode(Some("invalid_mode"), true);
    if default_egress != "cloud_llm"
        || unverified_local_egress != "cloud_llm"
        || unknown_egress != "cloud_llm"
    {
        doc08_ok = false;
        let msg = "DOC-08 failed: fail-closed egress fallback did not resolve to `cloud_llm`".to_string();
        doc08_parts.push(msg.clone());
        record_failure(CanonicalExitCode::PolicyTamperDetected, msg);
    } else {
        doc08_parts.push("fail_closed_egress=cloud_llm".to_string());
    }

    if let Err(err) = run_hook_agy_self_test() {
        doc08_ok = false;
        let msg = format!("DOC-08 hook-agy self-test failed: {err}");
        doc08_parts.push(msg.clone());
        doc08_remediation = Some("Run `cortex hook-agy --self-test` and inspect runtime integrity".to_string());
        record_failure(CanonicalExitCode::PolicyTamperDetected, msg);
    } else {
        doc08_parts.push("hook_agy_self_test=ok".to_string());
    }

    if let Err(err) = run_hook_gemini_self_test() {
        doc08_ok = false;
        let msg = format!("DOC-08 hook-gemini self-test failed: {err}");
        doc08_parts.push(msg.clone());
        doc08_remediation =
            Some("Run `cortex hook-gemini --self-test` and inspect runtime integrity".to_string());
        record_failure(CanonicalExitCode::PolicyTamperDetected, msg);
    } else {
        doc08_parts.push("hook_gemini_self_test=ok".to_string());
    }

    if let Err(err) = run_hook_claude_self_test() {
        doc08_ok = false;
        let msg = format!("DOC-08 hook-claude self-test failed: {err}");
        doc08_parts.push(msg.clone());
        doc08_remediation =
            Some("Run `cortex hook-claude --self-test` and inspect runtime integrity".to_string());
        record_failure(CanonicalExitCode::PolicyTamperDetected, msg);
    } else {
        doc08_parts.push("hook_claude_self_test=ok".to_string());
    }

    if let Err(err) = run_hook_cursor_self_test() {
        doc08_ok = false;
        let msg = format!("DOC-08 hook-cursor self-test failed: {err}");
        doc08_parts.push(msg.clone());
        doc08_remediation =
            Some("Run `cortex hook-cursor --self-test` and inspect runtime integrity".to_string());
        record_failure(CanonicalExitCode::PolicyTamperDetected, msg);
    } else {
        doc08_parts.push("hook_cursor_self_test=ok".to_string());
    }

    match verify_antigravity_plugin_layout(&opts.workspace) {
        Ok(true) => {
            doc08_plugin_state = "verified".to_string();
            doc08_parts.push("antigravity_plugin=verified".to_string());
        }
        Ok(false) => {
            doc08_plugin_state = "absent".to_string();
            doc08_parts.push("antigravity_plugin=absent".to_string());
        }
        Err(err) => {
            doc08_ok = false;
            doc08_plugin_state = "invalid".to_string();
            let code = if err.contains("POLICY_TAMPER_DETECTED") {
                CanonicalExitCode::PolicyTamperDetected
            } else {
                CanonicalExitCode::ShallowRepoOrUsage
            };
            doc08_parts.push(err.clone());
            doc08_remediation = Some(
                "Run `cortex bootstrap --target antigravity` (ensure `hooks.json` is at `.agents/plugins/cortex-os/hooks.json`, never `hooks/hooks.json`)"
                    .to_string(),
            );
            record_failure(code, err);
        }
    }

    match verify_gemini_cli_layout(&opts.workspace) {
        Ok(true) => {
            doc08_gemini_state = "verified".to_string();
            doc08_parts.push("gemini_cli=verified".to_string());
        }
        Ok(false) => {
            doc08_gemini_state = "absent".to_string();
            doc08_parts.push("gemini_cli=absent".to_string());
        }
        Err(err) => {
            doc08_ok = false;
            doc08_gemini_state = "invalid".to_string();
            let code = if err.contains("POLICY_TAMPER_DETECTED") {
                CanonicalExitCode::PolicyTamperDetected
            } else {
                CanonicalExitCode::ShallowRepoOrUsage
            };
            doc08_parts.push(err.clone());
            doc08_remediation = Some(
                "Run `cortex bootstrap --target gemini` and ensure `.gemini/settings.json` & `.gemini/extensions/cortex-os/` are regular non-symlink files"
                    .to_string(),
            );
            record_failure(code, err);
        }
    }

    match verify_claude_code_layout(&opts.workspace) {
        Ok(true) => {
            doc08_claude_state = "verified".to_string();
            doc08_parts.push("claude_code=verified".to_string());
        }
        Ok(false) => {
            doc08_claude_state = "absent".to_string();
            doc08_parts.push("claude_code=absent".to_string());
        }
        Err(err) => {
            doc08_ok = false;
            doc08_claude_state = "invalid".to_string();
            let code = if err.contains("POLICY_TAMPER_DETECTED") {
                CanonicalExitCode::PolicyTamperDetected
            } else {
                CanonicalExitCode::ShallowRepoOrUsage
            };
            doc08_parts.push(err.clone());
            doc08_remediation = Some(
                "Run `cortex bootstrap --target claude` and ensure `.mcp.json` & `.claude/settings.json` are regular non-symlink files"
                    .to_string(),
            );
            record_failure(code, err);
        }
    }

    match verify_cursor_layout(&opts.workspace) {
        Ok(true) => {
            doc08_cursor_state = "verified".to_string();
            doc08_parts.push("cursor=verified".to_string());
        }
        Ok(false) => {
            doc08_cursor_state = "absent".to_string();
            doc08_parts.push("cursor=absent".to_string());
        }
        Err(err) => {
            doc08_ok = false;
            doc08_cursor_state = "invalid".to_string();
            let code = if err.contains("POLICY_TAMPER_DETECTED") {
                CanonicalExitCode::PolicyTamperDetected
            } else {
                CanonicalExitCode::ShallowRepoOrUsage
            };
            doc08_parts.push(err.clone());
            doc08_remediation = Some(
                "Run `cortex bootstrap --target cursor` and ensure `.cursor/mcp.json`, `.cursor/hooks.json`, & `.cursor/rules/cortex-os.mdc` are regular non-symlink files"
                    .to_string(),
            );
            record_failure(code, err);
        }
    }

    checks.push(DoctorCheckResult {
        id: "DOC-08".to_string(),
        title: "Multi-Harness Native Layouts, Egress Fail-Closed & Hook Self-Tests".to_string(),
        status: if doc08_ok { "ok" } else { "failed" }.to_string(),
        detail: doc08_parts.join("; "),
        remediation: doc08_remediation,
    });

    if let Some((fail_code, fail_msg)) = first_failure {
        DoctorReport {
            status: "failed".to_string(),
            exit_code: fail_code.code(),
            version: crate::CORTEX_CLI_VERSION.to_string(),
            build_version: crate::CORTEX_BUILD_VERSION.to_string(),
            git_sha: crate::CORTEX_GIT_SHA.to_string(),
            schema_version: cortex_core::CORTEX_SCHEMA_VERSION.to_string(),
            profile: active_quant_profile_id().to_string(),
            ast_grep: ast_grep_label,
            fail_closed_egress: default_egress,
            doc08_antigravity_plugin: doc08_plugin_state,
            doc08_gemini_cli: doc08_gemini_state,
            doc08_claude_code: doc08_claude_state,
            doc08_cursor: doc08_cursor_state,
            heavy_inits: opts.heavy_inits,
            checks,
            error_symbol: Some(fail_code.symbol().to_string()),
            error_message: Some(fail_msg),
        }
    } else {
        DoctorReport {
            status: "ok".to_string(),
            exit_code: EXIT_OK,
            version: crate::CORTEX_CLI_VERSION.to_string(),
            build_version: crate::CORTEX_BUILD_VERSION.to_string(),
            git_sha: crate::CORTEX_GIT_SHA.to_string(),
            schema_version: cortex_core::CORTEX_SCHEMA_VERSION.to_string(),
            profile: active_quant_profile_id().to_string(),
            ast_grep: ast_grep_label,
            fail_closed_egress: default_egress,
            doc08_antigravity_plugin: doc08_plugin_state,
            doc08_gemini_cli: doc08_gemini_state,
            doc08_claude_code: doc08_claude_state,
            doc08_cursor: doc08_cursor_state,
            heavy_inits: opts.heavy_inits,
            checks,
            error_symbol: None,
            error_message: None,
        }
    }
}
