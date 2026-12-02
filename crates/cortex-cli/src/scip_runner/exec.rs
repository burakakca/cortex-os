//! Platform-Native SCIP Sandbox Execution (`sandbox-exec` Seatbelt & Linux `bwrap`) with
//! Strict Child-Environment Allowlist (`#34`).

#![forbid(unsafe_code)]

use super::dirs::{
    CanonicalScipDirs, ProjectMarkerKind, default_indexer_shell_cmd, detect_project_marker,
};
use super::process::{
    enforce_ci_ephemeral_gate, outcome_err, recommended_node_options, run_command_with_timeout,
};
use crate::exit_codes::CanonicalExitCode;
use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

/// Minimal non-secret baseline environment keys forwarded into SCIP sandbox processes (`#34`).
const SAFE_SCIP_MACOS_ENV_KEYS: &[&str] = &[
    "USER", "LOGNAME", "SHELL", "TERM", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "NO_COLOR",
    "COLORTERM", "CARGO_HOME", "RUSTUP_HOME", "RUST_LOG",
];

const SAFE_SCIP_LINUX_ENV_KEYS: &[&str] = &[
    "PATH", "USER", "LOGNAME", "TERM", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "CARGO_HOME",
    "RUSTUP_HOME", "PNPM_HOME", "CORTEX_SCIP_IMAGE",
];

#[derive(Debug, Clone)]
pub struct SandboxExecParams {
    pub dirs: CanonicalScipDirs,
    pub seatbelt_profile_path: PathBuf,
    pub linux_sandbox_script_path: PathBuf,
    pub custom_cmd: Option<String>,
    pub offline: bool,
    pub ci_ephemeral: bool,
    pub ci_env_is_true: bool,
    pub timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct SandboxExecOutcome {
    pub exit_code: u8,
    pub canonical_error: Option<CanonicalExitCode>,
    pub stdout: String,
    pub stderr: String,
    pub node_options: String,
    pub scip_output_path: PathBuf,
    pub timed_out: bool,
}

pub(crate) fn derive_canonical_cortex_home(dirs: &CanonicalScipDirs) -> PathBuf {
    let derived = dirs
        .canon_worktree
        .parent()
        .filter(|p| p.file_name().and_then(|n| n.to_str()) == Some("scip-worktrees"))
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or_else(|| dirs.canon_home.join(".cortex"));
    fs::canonicalize(&derived).unwrap_or(derived)
}

fn apply_minimal_allowlist_env(cmd: &mut Command, allow_keys: &[&str]) {
    cmd.env_clear();
    for key in allow_keys {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
}

fn path_is_within_any(candidate: &Path, roots: &[&Path]) -> bool {
    roots.iter().any(|root| candidate.starts_with(root))
}

fn canonical_ancestor_within_any(candidate: &Path, roots: &[&Path]) -> bool {
    let mut cur = Some(candidate);
    while let Some(p) = cur {
        if let Ok(canon) = fs::canonicalize(p) {
            return path_is_within_any(&canon, roots);
        }
        cur = p.parent();
    }
    false
}

fn path_ends_with_mise_shims_ci(path: &Path) -> bool {
    let mut rev = path.components().rev();
    match (rev.next(), rev.next()) {
        (Some(Component::Normal(last)), Some(Component::Normal(prev))) => {
            last.to_string_lossy().eq_ignore_ascii_case("shims")
                && prev.to_string_lossy().eq_ignore_ascii_case("mise")
        }
        _ => false,
    }
}

fn path_starts_with_ci(path: &Path, prefix: &Path) -> bool {
    let mut p_it = path.components();
    for pre in prefix.components() {
        let Some(cur) = p_it.next() else {
            return false;
        };
        match (cur, pre) {
            (Component::Normal(a), Component::Normal(b))
                if a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy()) => {}
            (a, b) if a == b => {}
            _ => return false,
        }
    }
    true
}

fn collect_mise_data_shims_dirs() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(raw) = std::env::var_os("MISE_DATA_DIR").filter(|v| !v.is_empty()) {
        let dir = PathBuf::from(raw).join("shims");
        if let Ok(canon) = fs::canonicalize(&dir) {
            out.push(canon);
        }
        out.push(dir);
    }
    out
}

fn is_mise_shims_path(candidate: &Path, mise_shims_dirs: &[PathBuf]) -> bool {
    if path_ends_with_mise_shims_ci(candidate)
        || mise_shims_dirs.iter().any(|d| path_starts_with_ci(candidate, d))
    {
        return true;
    }
    fs::canonicalize(candidate).is_ok_and(|canon| {
        path_ends_with_mise_shims_ci(&canon)
            || mise_shims_dirs.iter().any(|d| path_starts_with_ci(&canon, d))
    })
}

/// Strip empty segments, relative entries, parent-traversal segments, `.../mise/shims`
/// directories, and any directory inside `canon_workspace` or `canon_worktree` from host `PATH`
/// before invoking macOS `sandbox-exec` (`ADR-0012`).
pub(crate) fn sanitize_macos_sandbox_path(
    raw_path: &str,
    canon_workspace: &Path,
    canon_worktree: &Path,
) -> String {
    let resolved_ws = fs::canonicalize(canon_workspace).ok();
    let resolved_wt = fs::canonicalize(canon_worktree).ok();
    let mut roots: Vec<&Path> = vec![canon_workspace, canon_worktree];
    if let Some(ref p) = resolved_ws {
        roots.push(p.as_path());
    }
    if let Some(ref p) = resolved_wt {
        roots.push(p.as_path());
    }
    let mise_shims_dirs = collect_mise_data_shims_dirs();

    let mut kept = Vec::new();
    for segment in raw_path.split(':') {
        if segment.is_empty() {
            continue;
        }
        let candidate = Path::new(segment);
        if !candidate.is_absolute()
            || candidate.components().any(|c| matches!(c, Component::ParentDir))
            || path_is_within_any(candidate, &roots)
            || is_mise_shims_path(candidate, &mise_shims_dirs)
        {
            continue;
        }
        let resolves_inside_workspace = match fs::canonicalize(candidate) {
            Ok(canon_candidate) => path_is_within_any(&canon_candidate, &roots),
            Err(_) => canonical_ancestor_within_any(candidate, &roots),
        };
        if resolves_inside_workspace {
            continue;
        }
        kept.push(segment);
    }
    kept.join(":")
}

/// Sanitize inherited host `PATH` and append deduplicated, verified macOS ecosystem bin dirs
/// (non-symlink, non-workspace) plus zero-subprocess `mise/installs/{node,python,go,pnpm}/latest/bin`
/// fallbacks so `launchd` minimal `PATH` resolves indexers safely without executing `mise` shims.
pub(crate) fn build_macos_sandbox_path(
    raw_path: &str,
    canon_home: &Path,
    canon_cargo_home: &Path,
    canon_workspace: &Path,
    canon_worktree: &Path,
) -> String {
    let resolved_ws = fs::canonicalize(canon_workspace).ok();
    let resolved_wt = fs::canonicalize(canon_worktree).ok();
    let mut roots: Vec<&Path> = vec![canon_workspace, canon_worktree];
    if let Some(ref p) = resolved_ws {
        roots.push(p.as_path());
    }
    if let Some(ref p) = resolved_wt {
        roots.push(p.as_path());
    }
    let mise_shims_dirs = collect_mise_data_shims_dirs();
    let mut kept: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for seg in sanitize_macos_sandbox_path(raw_path, canon_workspace, canon_worktree)
        .split(':')
        .filter(|s| !s.is_empty())
    {
        if seen.insert(seg.to_string()) {
            if let Ok(c) = fs::canonicalize(seg) {
                seen.insert(c.to_string_lossy().into_owned());
            }
            kept.push(seg.to_string());
        }
    }

    let std_fallbacks = [
        canon_cargo_home.join("bin"),
        canon_home.join(".cargo/bin"),
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/usr/local/bin"),
        PathBuf::from("/usr/local/go/bin"),
        canon_home.join(".local/bin"),
        canon_home.join("go/bin"),
        canon_home.join("Library/pnpm"),
        canon_home.join(".npm-global/bin"),
        canon_home.join(".volta/bin"),
    ];
    for dir in &std_fallbacks {
        if !dir.is_absolute()
            || dir.components().any(|c| matches!(c, Component::ParentDir))
            || path_is_within_any(dir, &roots)
            || is_mise_shims_path(dir, &mise_shims_dirs)
        {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(dir) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let Ok(canon) = fs::canonicalize(dir) else {
            continue;
        };
        if path_is_within_any(&canon, &roots) || is_mise_shims_path(&canon, &mise_shims_dirs) {
            continue;
        }
        let canon_str = canon.to_string_lossy().into_owned();
        if seen.insert(canon_str.clone()) {
            kept.push(canon_str);
        }
    }

    let mise_installs = canon_home.join(".local/share/mise/installs");
    if let Ok(im) = fs::symlink_metadata(&mise_installs)
        && !im.file_type().is_symlink()
        && im.is_dir()
        && let Ok(canon_installs) = fs::canonicalize(&mise_installs)
        && !path_is_within_any(&canon_installs, &roots)
    {
        for tool in ["node", "python", "go", "pnpm"] {
            let bin_dir = canon_installs.join(tool).join("latest").join("bin");
            let Ok(bm) = fs::symlink_metadata(&bin_dir) else {
                continue;
            };
            if bm.file_type().is_symlink() || !bm.is_dir() {
                continue;
            }
            let Ok(canon_bin) = fs::canonicalize(&bin_dir) else {
                continue;
            };
            if !canon_bin.starts_with(&canon_installs) || path_is_within_any(&canon_bin, &roots) {
                continue;
            }
            let s = canon_bin.to_string_lossy().into_owned();
            if seen.insert(s.clone()) {
                kept.push(s);
            }
        }
    }

    if kept.is_empty() {
        "/usr/bin:/bin:/usr/sbin:/sbin".to_string()
    } else {
        kept.join(":")
    }
}

/// Append a single-line ecosystem install hint for default (non-custom) SCIP sandbox runs when
/// the indexer binary is missing (`exit 127`) or `rustup`'s `rust-analyzer` proxy reports an
/// uninstalled component (`ADR-0012`).
pub(crate) fn attach_missing_indexer_hint(
    mut outcome: SandboxExecOutcome,
    params: &SandboxExecParams,
) -> SandboxExecOutcome {
    let has_custom_cmd = params
        .custom_cmd
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    if !has_custom_cmd
        && !outcome.stderr.contains("Hint: install ")
        && let Some(marker) = detect_project_marker(&params.dirs.canon_workspace)
            .or_else(|| detect_project_marker(&params.dirs.canon_worktree))
    {
        let is_rustup_missing_ra = outcome.exit_code != 0
            && marker == ProjectMarkerKind::Cargo
            && (outcome.stderr.contains("Unknown binary 'rust-analyzer'")
                || (outcome.stderr.contains("rust-analyzer")
                    && outcome.stderr.contains("not installed")));
        if outcome.exit_code == 127 || is_rustup_missing_ra {
            if !outcome.stderr.is_empty() && !outcome.stderr.ends_with('\n') {
                outcome.stderr.push('\n');
            }
            outcome.stderr.push_str(&format!(
                "Hint: install {} via: {}",
                marker.indexer_binary(),
                marker.ecosystem_install_hint()
            ));
        }
    }
    outcome
}

/// Execute SCIP indexing inside the platform-native secret-protected OS sandbox.
pub fn execute_platform_sandboxed_scip(params: &SandboxExecParams) -> SandboxExecOutcome {
    execute_platform_sandboxed_scip_with_shutdown(params, None)
}

pub(crate) fn execute_platform_sandboxed_scip_with_shutdown(
    params: &SandboxExecParams,
    shutdown_flag: Option<&AtomicBool>,
) -> SandboxExecOutcome {
    if let Err((code, msg)) = enforce_ci_ephemeral_gate(
        params.ci_ephemeral,
        params.offline,
        params.ci_env_is_true,
    ) {
        return outcome_err(
            code,
            msg,
            recommended_node_options().to_string(),
            params.dirs.scip_output_path.clone(),
        );
    }

    #[cfg(target_os = "macos")]
    {
        execute_macos_seatbelt_scip_with_shutdown(params, shutdown_flag)
    }
    #[cfg(target_os = "linux")]
    {
        execute_linux_sandbox_scip_with_shutdown(params, shutdown_flag)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = shutdown_flag;
        outcome_err(
            CanonicalExitCode::SandboxUnavailable,
            "CORTEX_ERR_SANDBOX_UNAVAILABLE: unsupported operating system for SCIP sandbox"
                .to_string(),
            recommended_node_options().to_string(),
            params.dirs.scip_output_path.clone(),
        )
    }
}

/// Execute `/usr/bin/sandbox-exec` with canonicalized `-D` parameters (`HOME`, `CORTEX_HOME`,
/// `SCIP_WORKTREE_DIR`, `SCIP_TARGET_DIR`, `SCIP_TMP_DIR`) and `env_clear()` allowlist (`#34`).
pub fn execute_macos_seatbelt_scip(params: &SandboxExecParams) -> SandboxExecOutcome {
    execute_macos_seatbelt_scip_with_shutdown(params, None)
}

pub(crate) fn execute_macos_seatbelt_scip_with_shutdown(
    params: &SandboxExecParams,
    shutdown_flag: Option<&AtomicBool>,
) -> SandboxExecOutcome {
    let node_options = recommended_node_options().to_string();
    let sandbox_bin = Path::new("/usr/bin/sandbox-exec");
    if !sandbox_bin.is_file() {
        return outcome_err(
            CanonicalExitCode::SandboxUnavailable,
            "CORTEX_ERR_SANDBOX_UNAVAILABLE: /usr/bin/sandbox-exec is missing on this macOS host"
                .to_string(),
            node_options,
            params.dirs.scip_output_path.clone(),
        );
    }

    let canon_profile = match fs::canonicalize(&params.seatbelt_profile_path) {
        Ok(p) if p.is_file() => p,
        Ok(p) => {
            return outcome_err(
                CanonicalExitCode::SandboxUnavailable,
                format!(
                    "CORTEX_ERR_SANDBOX_UNAVAILABLE: Seatbelt profile is not a regular file: {}",
                    p.display()
                ),
                node_options,
                params.dirs.scip_output_path.clone(),
            );
        }
        Err(e) => {
            return outcome_err(
                CanonicalExitCode::SandboxUnavailable,
                format!(
                    "CORTEX_ERR_SANDBOX_UNAVAILABLE: Seatbelt profile '{}' cannot be canonicalized: {e}",
                    params.seatbelt_profile_path.display()
                ),
                node_options,
                params.dirs.scip_output_path.clone(),
            );
        }
    };

    let run_cmd = match params.custom_cmd.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(custom) => custom.to_string(),
        None => match detect_project_marker(&params.dirs.canon_worktree) {
            Some(marker) => default_indexer_shell_cmd(marker, &params.dirs.scip_output_path),
            None => {
                let code = CanonicalExitCode::NoProjectMarker;
                return outcome_err(
                    code,
                    format!(
                        "{}: no Cargo.toml, tsconfig.json, pyproject.toml, or go.mod in {}",
                        code.symbol(),
                        params.dirs.canon_worktree.display()
                    ),
                    node_options,
                    params.dirs.scip_output_path.clone(),
                );
            }
        },
    };

    let canon_cortex_home = derive_canonical_cortex_home(&params.dirs);
    let raw_cargo_home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| params.dirs.canon_home.join(".cargo"));
    let canon_cargo_home = fs::canonicalize(&raw_cargo_home).unwrap_or(raw_cargo_home);
    let inherited_path =
        std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin:/usr/sbin:/sbin".to_string());
    let effective_path = build_macos_sandbox_path(
        &inherited_path,
        &params.dirs.canon_home,
        &canon_cargo_home,
        &params.dirs.canon_workspace,
        &params.dirs.canon_worktree,
    );

    let xdg_config = params.dirs.canon_tmp.join("xdg-config");
    let xdg_cache = params.dirs.canon_tmp.join("xdg-cache");
    let xdg_state = params.dirs.canon_tmp.join("xdg-state");
    for xdg_dir in [&xdg_config, &xdg_cache, &xdg_state] {
        let _ = fs::DirBuilder::new().recursive(true).mode(0o700).create(xdg_dir);
    }

    let mut cmd = Command::new(sandbox_bin);
    apply_minimal_allowlist_env(&mut cmd, SAFE_SCIP_MACOS_ENV_KEYS);
    cmd.arg("-f")
        .arg(&canon_profile)
        .arg("-D")
        .arg(format!("HOME={}", params.dirs.canon_home.display()))
        .arg("-D")
        .arg(format!("CORTEX_HOME={}", canon_cortex_home.display()))
        .arg("-D")
        .arg(format!("CARGO_HOME_DIR={}", canon_cargo_home.display()))
        .arg("-D")
        .arg(format!(
            "ORIG_WORKSPACE_DIR={}",
            params.dirs.canon_workspace.display()
        ))
        .arg("-D")
        .arg(format!("SCIP_WORKTREE_DIR={}", params.dirs.canon_worktree.display()))
        .arg("-D")
        .arg(format!("SCIP_TARGET_DIR={}", params.dirs.canon_target.display()))
        .arg("-D")
        .arg(format!("SCIP_TMP_DIR={}", params.dirs.canon_tmp.display()))
        .arg("/bin/sh")
        .arg("-c")
        .arg(&run_cmd)
        .current_dir(&params.dirs.canon_worktree)
        .env("HOME", &params.dirs.canon_home)
        .env("CORTEX_HOME", &canon_cortex_home)
        .env("SCIP_WORKTREE_DIR", &params.dirs.canon_worktree)
        .env("SCIP_TARGET_DIR", &params.dirs.canon_target)
        .env("SCIP_TMP_DIR", &params.dirs.canon_tmp)
        .env("SCIP_OUT_FILE", &params.dirs.scip_output_path)
        .env("CARGO_TARGET_DIR", &params.dirs.canon_target)
        .env("TMPDIR", &params.dirs.canon_tmp)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_CACHE_HOME", &xdg_cache)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("GOCACHE", params.dirs.canon_tmp.join("go-build"))
        .env("GOPROXY", "off")
        .env("GOTOOLCHAIN", "local")
        .env("NODE_OPTIONS", &node_options)
        .env("CARGO_NET_OFFLINE", "true")
        .env("PATH", &effective_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let outcome = run_command_with_timeout(
        cmd,
        params.timeout,
        node_options,
        params.dirs.scip_output_path.clone(),
        true,
        shutdown_flag,
    );
    attach_missing_indexer_hint(outcome, params)
}

/// Execute Linux `bwrap` + `fuse-overlayfs` SCIP sandbox wrapper with `env_clear()` allowlist (`#34`).
pub fn execute_linux_sandbox_scip(params: &SandboxExecParams) -> SandboxExecOutcome {
    execute_linux_sandbox_scip_with_shutdown(params, None)
}

pub(crate) fn execute_linux_sandbox_scip_with_shutdown(
    params: &SandboxExecParams,
    shutdown_flag: Option<&AtomicBool>,
) -> SandboxExecOutcome {
    let node_options = recommended_node_options().to_string();
    if let Err((code, msg)) = enforce_ci_ephemeral_gate(
        params.ci_ephemeral,
        params.offline,
        params.ci_env_is_true,
    ) {
        return outcome_err(code, msg, node_options, params.dirs.scip_output_path.clone());
    }

    let canon_script = match fs::canonicalize(&params.linux_sandbox_script_path) {
        Ok(p) if p.is_file() => p,
        _ => {
            return outcome_err(
                CanonicalExitCode::SandboxUnavailable,
                format!(
                    "CORTEX_ERR_SANDBOX_UNAVAILABLE: Linux sandbox script missing: {}",
                    params.linux_sandbox_script_path.display()
                ),
                node_options,
                params.dirs.scip_output_path.clone(),
            );
        }
    };

    let canon_cortex_home = derive_canonical_cortex_home(&params.dirs);
    let mut cmd = Command::new("/bin/bash");
    apply_minimal_allowlist_env(&mut cmd, SAFE_SCIP_LINUX_ENV_KEYS);
    cmd.arg(&canon_script)
        .arg("--worktree")
        .arg(&params.dirs.canon_worktree)
        .arg("--scip-out")
        .arg(&params.dirs.scip_output_path)
        .arg("--target-cache")
        .arg(&params.dirs.canon_target);

    if params.offline {
        cmd.arg("--offline");
    }
    if params.ci_ephemeral {
        cmd.arg("--ci-ephemeral");
    }
    if let Some(custom) = params.custom_cmd.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        cmd.arg("--cmd").arg(custom);
    }

    cmd.current_dir(&params.dirs.canon_worktree)
        .env("HOME", &params.dirs.canon_home)
        .env("CORTEX_HOME", &canon_cortex_home)
        .env("ORIG_WORKSPACE_DIR", &params.dirs.canon_workspace)
        .env("TMPDIR", &params.dirs.canon_tmp)
        .env("NODE_OPTIONS", &node_options)
        .env("CI", if params.ci_env_is_true { "true" } else { "false" })
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // H4: Detach controlling session (`setsid`) to prevent TIOCSTI injection even before `bwrap --new-session`.
    let outcome = run_command_with_timeout(
        cmd,
        params.timeout,
        node_options,
        params.dirs.scip_output_path.clone(),
        true,
        shutdown_flag,
    );
    attach_missing_indexer_hint(outcome, params)
}
