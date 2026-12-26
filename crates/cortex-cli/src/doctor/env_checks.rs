//! `DOC-01..DOC-07` host environment, AST engine, OS sandbox, `0600` UDS socket,
//! and subagent isolation profile checks.

#![forbid(unsafe_code)]

use crate::doctor::daemon_probe::{
    DaemonProbeOutcome, format_daemon_probe_outcome, probe_daemon_readonly,
};
use crate::doctor::sandbox_profiles::read_regular_nofollow_bounded;
pub use crate::doctor::sandbox_profiles::{
    validate_container_use_env_json_str, validate_srt_settings_json_str,
};
use crate::doctor::storage_checks::run_storage_and_toolchain_checks_doc05_doc06;
use crate::doctor::{DoctorCheckResult, DoctorOptions};
use crate::exit_codes::CanonicalExitCode;
use crate::ipc::resolve_default_socket_path;
use crate::runtime_init::verify_in_process_ast_engine;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const RUSTUP_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Locate an executable regular file named `bin_name` across absolute `PATH` segments only
/// (skipping empty and relative segments such as `.` or `./...`).
pub(crate) fn find_binary_in_absolute_path_var(
    bin_name: &str,
    path_os: &std::ffi::OsStr,
) -> Option<PathBuf> {
    if bin_name.is_empty() || bin_name.contains(['/', '\\', '\0']) {
        return None;
    }
    for dir in std::env::split_paths(path_os) {
        if dir.as_os_str().is_empty() || !dir.is_absolute() {
            continue;
        }
        let candidate = dir.join(bin_name);
        if let Ok(meta) = fs::metadata(&candidate)
            && meta.is_file()
            && (meta.permissions().mode() & 0o111) != 0
        {
            return Some(candidate);
        }
    }
    None
}

/// Locate an executable regular file named `bin_name` across absolute `PATH` segments only.
pub fn find_binary_in_absolute_path(bin_name: &str) -> Option<PathBuf> {
    let path_os = std::env::var_os("PATH")?;
    find_binary_in_absolute_path_var(bin_name, &path_os)
}

/// Locate an executable regular file named `bin_name` across `PATH` (skipping empty and
/// relative segments such as `.` or `./...`).
pub fn find_binary_in_path(bin_name: &str) -> Option<PathBuf> {
    find_binary_in_absolute_path(bin_name)
}

fn path_resolves_within(candidate: &Path, roots: &[&Path]) -> bool {
    if roots.iter().any(|r| candidate.starts_with(r)) {
        return true;
    }
    if let Ok(canon) = fs::canonicalize(candidate) {
        return roots.iter().any(|r| canon.starts_with(r));
    }
    let mut cur = candidate.parent();
    while let Some(p) = cur {
        if let Ok(canon) = fs::canonicalize(p) {
            return roots.iter().any(|r| canon.starts_with(r));
        }
        cur = p.parent();
    }
    false
}

fn has_mise_shims_segment(path: &Path) -> bool {
    let mut prev_mise = false;
    for comp in path.components() {
        if let Component::Normal(s) = comp {
            let cur = s.to_string_lossy();
            if prev_mise && cur.eq_ignore_ascii_case("shims") {
                return true;
            }
            prev_mise = cur.eq_ignore_ascii_case("mise");
        } else {
            prev_mise = false;
        }
    }
    false
}

pub(crate) fn collect_mise_shims_roots(mise_data_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut mise_shims_roots = Vec::new();
    if let Some(mdata) = mise_data_dir.filter(|p| !p.as_os_str().is_empty()) {
        let shims = mdata.join("shims");
        if let Ok(canon_shims) = fs::canonicalize(&shims) {
            mise_shims_roots.push(canon_shims);
        }
        mise_shims_roots.push(shims);
    }
    mise_shims_roots
}

pub(crate) fn is_mise_shims_dir(dir: &Path, mise_shims_roots: &[PathBuf]) -> bool {
    let matches_roots = |p: &Path| {
        let p_norm = p.to_string_lossy();
        let pb = p_norm.trim_end_matches('/').as_bytes();
        mise_shims_roots.iter().any(|r| {
            let r_norm = r.to_string_lossy();
            let rb = r_norm.trim_end_matches('/').as_bytes();
            !rb.is_empty()
                && (pb.eq_ignore_ascii_case(rb)
                    || (pb.get(rb.len()) == Some(&b'/')
                        && pb[..rb.len()].eq_ignore_ascii_case(rb)))
        })
    };
    has_mise_shims_segment(dir)
        || matches_roots(dir)
        || fs::canonicalize(dir)
            .ok()
            .is_some_and(|canon| has_mise_shims_segment(&canon) || matches_roots(&canon))
}

fn detect_rustup_proxy(candidate: &Path) -> Option<PathBuf> {
    let lmeta = fs::symlink_metadata(candidate).ok()?;
    let sibling = candidate.parent().map(|p| p.join("rustup"));
    if lmeta.file_type().is_symlink() {
        let is_rustup_name = |p: &Path| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("rustup"))
        };
        let target_is_rustup = fs::read_link(candidate).is_ok_and(|t| is_rustup_name(&t));
        let canon_opt = fs::canonicalize(candidate).ok();
        let canon_is_rustup = canon_opt.as_deref().is_some_and(is_rustup_name);
        if target_is_rustup || canon_is_rustup {
            if let Some(ref sib) = sibling
                && fs::metadata(sib)
                    .is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
            {
                return Some(sib.clone());
            }
            return Some(canon_opt.unwrap_or_else(|| candidate.to_path_buf()));
        }
        return None;
    }
    if let (Ok(cmeta), Some(sib)) = (fs::metadata(candidate), sibling)
        && let Ok(rmeta) = fs::symlink_metadata(&sib)
        && rmeta.file_type().is_file()
        && cmeta.dev() == rmeta.dev()
        && cmeta.ino() == rmeta.ino()
    {
        return Some(sib);
    }
    None
}

pub(crate) fn run_cmd_bounded(mut cmd: Command, timeout: Duration) -> Option<(bool, String)> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().ok()?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut out = String::new();
                if let Some(mut stdout) = child.stdout.take() {
                    let _ = stdout.read_to_string(&mut out);
                }
                return Some((status.success(), out));
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

fn parse_workspace_rust_toolchain_channel(workspace: &Path) -> Option<String> {
    let parse_toml_channel = |raw: &str| -> Option<String> {
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("channel")
                && let Some(val_part) = rest.trim_start().strip_prefix('=')
            {
                let val_part = val_part.trim_start();
                if let Some(&quote) = val_part.as_bytes().first()
                    && (quote == b'"' || quote == b'\'')
                    && let Some(end) = val_part[1..].find(quote as char)
                {
                    let ch = val_part[1..1 + end].trim();
                    if !ch.is_empty() {
                        return Some(ch.to_string());
                    }
                }
            }
        }
        None
    };
    let start = fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    for dir in start.ancestors().take(32) {
        let toml_path = dir.join("rust-toolchain.toml");
        if fs::symlink_metadata(&toml_path).is_ok() {
            return read_regular_nofollow_bounded(&toml_path, 64 * 1024)
                .ok()
                .and_then(|raw| parse_toml_channel(&raw));
        }
        let legacy_path = dir.join("rust-toolchain");
        if fs::symlink_metadata(&legacy_path).is_ok() {
            let raw = read_regular_nofollow_bounded(&legacy_path, 64 * 1024).ok()?;
            return parse_toml_channel(&raw).or_else(|| {
                raw.lines()
                    .map(str::trim)
                    .find(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('['))
                    .map(str::to_string)
            });
        }
    }
    None
}

fn line_has_toolchain_tag(rest: &str, tag: &str) -> bool {
    let inner = rest
        .trim()
        .trim_start_matches('(')
        .trim_end_matches(')');
    inner.split(',').any(|part| part.trim() == tag)
}

fn resolve_installed_toolchain(installed_list: &str, pinned_channel: Option<&str>) -> Option<String> {
    if let Some(ch) = pinned_channel
        && Path::new(ch).is_absolute()
    {
        return Path::new(ch).is_dir().then(|| ch.to_string());
    }
    let entries: Vec<(&str, &str)> = installed_list
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("no installed toolchains") {
                return None;
            }
            let tok = trimmed.split_whitespace().next()?;
            let rest = trimmed[tok.len()..].trim();
            Some((tok, rest))
        })
        .collect();

    if let Some(ch) = pinned_channel {
        if let Some((tok, _)) = entries.iter().find(|(tok, _)| *tok == ch) {
            return Some((*tok).to_string());
        }
        let prefix = format!("{ch}-");
        if let Some((tok, _)) = entries.iter().find(|(tok, rest)| {
            tok.starts_with(&prefix)
                && (line_has_toolchain_tag(rest, "active")
                    || line_has_toolchain_tag(rest, "default"))
        }) {
            return Some((*tok).to_string());
        }
        return entries
            .iter()
            .find(|(tok, _)| tok.starts_with(&prefix))
            .map(|(tok, _)| (*tok).to_string());
    }

    entries
        .iter()
        .find(|(_, rest)| line_has_toolchain_tag(rest, "default"))
        .map(|(tok, _)| (*tok).to_string())
}

fn probe_rustup_rust_analyzer(
    rustup_bin: &Path,
    workspace: &Path,
    env_rustup_toolchain: Option<&str>,
) -> bool {
    let mut list_cmd = Command::new(rustup_bin);
    list_cmd.args(["toolchain", "list"]);
    let Some((true, list_out)) = run_cmd_bounded(list_cmd, RUSTUP_PROBE_TIMEOUT) else {
        return false;
    };
    let pinned_channel = env_rustup_toolchain
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
        .or_else(|| parse_workspace_rust_toolchain_channel(workspace));
    let Some(resolved_tc) = resolve_installed_toolchain(&list_out, pinned_channel.as_deref())
    else {
        return false;
    };
    // Passing `--toolchain <resolved_tc>` bypasses `rust-toolchain.toml` component auto-install
    // so read-only `cortex doctor` never downloads missing components into `~/.rustup`.
    let mut which_cmd = Command::new(rustup_bin);
    which_cmd.args(["which", "--toolchain", &resolved_tc, "rust-analyzer"]);
    run_cmd_bounded(which_cmd, RUSTUP_PROBE_TIMEOUT)
        .is_some_and(|(ok, out)| ok && !out.trim().is_empty())
}

fn find_binary_in_sanitized_path_inner(
    bin_name: &str,
    path_os: &std::ffi::OsStr,
    workspace: &Path,
    mise_data_dir: Option<&Path>,
    env_rustup_toolchain: Option<&str>,
) -> Option<PathBuf> {
    if bin_name.is_empty() || bin_name.contains(['/', '\\', '\0']) {
        return None;
    }
    let canon_ws = fs::canonicalize(workspace).ok();
    let mut ws_roots: Vec<&Path> = vec![workspace];
    if let Some(ref c) = canon_ws {
        ws_roots.push(c.as_path());
    }
    let mise_shims_roots = collect_mise_shims_roots(mise_data_dir);
    for dir in std::env::split_paths(path_os) {
        if dir.as_os_str().is_empty()
            || !dir.is_absolute()
            || dir.components().any(|c| matches!(c, Component::ParentDir))
            || path_resolves_within(&dir, &ws_roots)
            || is_mise_shims_dir(&dir, &mise_shims_roots)
        {
            continue;
        }
        let candidate = dir.join(bin_name);
        if path_resolves_within(&candidate, &ws_roots) {
            continue;
        }
        let Ok(meta) = fs::metadata(&candidate) else {
            continue;
        };
        if !meta.is_file() || (meta.permissions().mode() & 0o111) == 0 {
            continue;
        }
        if bin_name == "rust-analyzer"
            && let Some(rustup_bin) = detect_rustup_proxy(&candidate)
            && !probe_rustup_rust_analyzer(&rustup_bin, workspace, env_rustup_toolchain)
        {
            continue;
        }
        return Some(candidate);
    }
    None
}

/// Locate an executable SCIP indexer across sanitized absolute host `PATH` segments (`ADR-0012`),
/// rejecting empty/relative/`..`, `mise/shims`, and workspace-contained directories, and verifying
/// `rustup` proxy shims for `rust-analyzer` with a bounded read-only probe.
pub(crate) fn find_binary_in_sanitized_path_var(
    bin_name: &str,
    path_os: &std::ffi::OsStr,
    workspace: &Path,
) -> Option<PathBuf> {
    let mise_data = std::env::var_os("MISE_DATA_DIR").map(PathBuf::from);
    let env_tc = std::env::var("RUSTUP_TOOLCHAIN").ok();
    find_binary_in_sanitized_path_inner(
        bin_name,
        path_os,
        workspace,
        mise_data.as_deref(),
        env_tc.as_deref(),
    )
}

/// Locate an executable SCIP indexer on sanitized host `PATH` relative to `workspace`.
pub(crate) fn find_binary_in_sanitized_path(bin_name: &str, workspace: &Path) -> Option<PathBuf> {
    let path_os = std::env::var_os("PATH")?;
    find_binary_in_sanitized_path_var(bin_name, &path_os, workspace)
}

fn parse_git_major_minor(version_stdout: &str) -> Option<(u32, u32)> {
    for token in version_stdout.split_whitespace() {
        if token.bytes().next().is_some_and(|b| b.is_ascii_digit()) && token.contains('.') {
            let mut nums = token.split('.');
            let major: u32 = nums.next()?.parse().ok()?;
            let minor_digits: String = nums
                .next()?
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            return Some((major, minor_digits.parse().ok()?));
        }
    }
    None
}

fn has_git_shallow_marker(workspace: &Path) -> bool {
    let dot_git = workspace.join(".git");
    if dot_git.join("shallow").exists() {
        return true;
    }
    if dot_git.is_file()
        && let Ok(raw) = fs::read_to_string(&dot_git)
        && let Some(rest) = raw.trim().strip_prefix("gitdir:")
    {
        let gpath = Path::new(rest.trim());
        let resolved = if gpath.is_absolute() {
            gpath.to_path_buf()
        } else {
            workspace.join(gpath)
        };
        if resolved.join("shallow").exists() {
            return true;
        }
        if let Ok(commondir) = fs::read_to_string(resolved.join("commondir"))
            && resolved.join(commondir.trim()).join("shallow").exists()
        {
            return true;
        }
    }
    false
}

fn run_doc01_to_doc03_checks(
    opts: &DoctorOptions,
    checks: &mut Vec<DoctorCheckResult>,
    first_failure: &mut Option<(CanonicalExitCode, String)>,
) -> String {
    let mut record = |code: CanonicalExitCode, msg: String| {
        crate::doctor::record_doctor_failure(first_failure, code, msg);
    };

    // --- DOC-01: Git >= 2.38 & non-shallow repository ---
    let mut doc01_ok = true;
    let mut doc01_detail = String::new();
    let mut doc01_rem = None;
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
                    doc01_rem = Some(
                        "Upgrade Git to >= 2.38 (`brew install git` or distro package)".to_string(),
                    );
                    record(CanonicalExitCode::ShallowRepoOrUsage, msg);
                }
                None => doc01_detail.push_str(&v_str),
            }
        }
        _ => {
            doc01_ok = false;
            let msg = "DOC-01 failed: `git` binary not found in PATH".to_string();
            doc01_detail = msg.clone();
            doc01_rem = Some("Install Git >= 2.38".to_string());
            record(CanonicalExitCode::ShallowRepoOrUsage, msg);
        }
    }
    if doc01_ok && has_git_shallow_marker(&opts.workspace) {
        doc01_ok = false;
        let msg = format!(
            "{}: shallow repository detected (.git/shallow present); run `git fetch --unshallow`",
            CanonicalExitCode::ShallowRepoOrUsage.symbol()
        );
        doc01_detail = msg.clone();
        doc01_rem =
            Some("Run `git fetch --unshallow` (or set `fetch-depth: 0` in CI)".to_string());
        record(CanonicalExitCode::ShallowRepoOrUsage, msg);
    } else if doc01_ok {
        doc01_detail.push_str("; shallow=false");
    }
    checks.push(DoctorCheckResult {
        id: "DOC-01".to_string(),
        title: "Git >= 2.38 & Full History (Non-Shallow)".to_string(),
        status: if doc01_ok { "ok" } else { "failed" }.to_string(),
        detail: doc01_detail,
        remediation: doc01_rem,
    });

    // --- DOC-02: In-process `ast-grep-core` AST engine ---
    let mut ast_grep_label = "in_process".to_string();
    match verify_in_process_ast_engine() {
        Ok(matches) => checks.push(DoctorCheckResult {
            id: "DOC-02".to_string(),
            title: "In-Process ast-grep-core AST Engine".to_string(),
            status: "ok".to_string(),
            detail: format!("in-process smoke matched {matches} node(s) (zero external CLI calls)"),
            remediation: None,
        }),
        Err(err) => {
            ast_grep_label = "error".to_string();
            let msg = format!("DOC-02 failed: {err}");
            record(CanonicalExitCode::SandboxUnavailable, msg.clone());
            checks.push(DoctorCheckResult {
                id: "DOC-02".to_string(),
                title: "In-Process ast-grep-core AST Engine".to_string(),
                status: "failed".to_string(),
                detail: msg,
                remediation: Some(
                    "Rebuild `cortex` with intact `ast-grep-core` crate linkage".to_string(),
                ),
            });
        }
    }

    // --- DOC-03: Linux `bwrap` + `OverlayFS` / `fuse-overlayfs` ---
    let linux_script = opts.workspace.join("scripts/cortex-scip-linux-sandbox.sh");
    let script_is_symlink = fs::symlink_metadata(&linux_script)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    if script_is_symlink {
        let msg = format!(
            "POLICY_TAMPER_DETECTED: DOC-03 refusing symlinked `{}`",
            linux_script.display()
        );
        record(CanonicalExitCode::PolicyTamperDetected, msg.clone());
        checks.push(DoctorCheckResult {
            id: "DOC-03".to_string(),
            title: "Linux Bubblewrap + OverlayFS SCIP Sandbox".to_string(),
            status: "failed".to_string(),
            detail: msg,
            remediation: Some("Restore regular `scripts/cortex-scip-linux-sandbox.sh`".to_string()),
        });
    } else if cfg!(target_os = "linux") {
        let has_bwrap = find_binary_in_path("bwrap").is_some();
        let has_fuse = find_binary_in_path("fuse-overlayfs").is_some();
        let has_kovfs = fs::read_to_string("/proc/filesystems")
            .map(|s| s.contains("overlay"))
            .unwrap_or(false);
        if has_bwrap && (has_fuse || has_kovfs) {
            checks.push(DoctorCheckResult {
                id: "DOC-03".to_string(),
                title: "Linux Bubblewrap + OverlayFS SCIP Sandbox".to_string(),
                status: "ok".to_string(),
                detail: format!(
                    "bwrap=present, fuse_overlayfs={has_fuse}, kernel_overlay={has_kovfs}"
                ),
                remediation: None,
            });
        } else {
            let msg = format!(
                "DOC-03 failed: Linux sandbox missing prerequisites (bwrap={has_bwrap}, fuse_overlayfs={has_fuse}, kernel_overlay={has_kovfs})"
            );
            record(CanonicalExitCode::SandboxUnavailable, msg.clone());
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

    ast_grep_label
}

fn run_doc04_seatbelt_and_uds_check(
    opts: &DoctorOptions,
    euid: u32,
    checks: &mut Vec<DoctorCheckResult>,
    first_failure: &mut Option<(CanonicalExitCode, String)>,
) {
    let mut record = |code: CanonicalExitCode, msg: String| {
        crate::doctor::record_doctor_failure(first_failure, code, msg);
    };
    let mut doc04_ok = true;
    let mut doc04_parts = Vec::new();
    let mut doc04_rem = None;
    if cfg!(target_os = "macos") {
        if Path::new("/usr/bin/sandbox-exec").is_file() {
            doc04_parts.push("sandbox-exec=present".to_string());
        } else {
            doc04_ok = false;
            let msg = "DOC-04 failed: `/usr/bin/sandbox-exec` missing on macOS host".to_string();
            doc04_parts.push(msg.clone());
            doc04_rem =
                Some("Verify macOS system integrity (`/usr/bin/sandbox-exec`)".to_string());
            record(CanonicalExitCode::SandboxUnavailable, msg);
        }
    } else {
        doc04_parts.push("seatbelt=skipped_os".to_string());
    }
    let sb_profile = opts.workspace.join("profiles/scip-macos-seatbelt.sb");
    if sb_profile.exists() || fs::symlink_metadata(&sb_profile).is_ok() {
        match read_regular_nofollow_bounded(&sb_profile, 256 * 1024) {
            Ok(sb_raw) => {
                let ok_sb = sb_raw.contains("(version 1)")
                    && (sb_raw.contains("(deny default)")
                        || (sb_raw.contains("(deny network*)")
                            && sb_raw.contains("(deny file-write*)")
                            && sb_raw.contains("(deny file-read*")));
                if ok_sb {
                    doc04_parts.push("seatbelt_profile=verified".to_string());
                } else {
                    doc04_ok = false;
                    let msg = "DOC-04 failed: `profiles/scip-macos-seatbelt.sb` missing mandatory deny rules".to_string();
                    doc04_parts.push(msg.clone());
                    doc04_rem =
                        Some("Restore canonical `profiles/scip-macos-seatbelt.sb`".to_string());
                    record(CanonicalExitCode::PolicyTamperDetected, msg);
                }
            }
            Err((code, msg)) => {
                doc04_ok = false;
                doc04_parts.push(msg.clone());
                doc04_rem = Some(
                    "Restore regular non-symlink `profiles/scip-macos-seatbelt.sb`".to_string(),
                );
                record(code, msg);
            }
        }
    }
    let sock_path = opts.socket_override.clone().unwrap_or_else(|| {
        if std::env::var_os("CORTEX_SOCKET_PATH").is_some() {
            resolve_default_socket_path()
        } else {
            opts.cortex_home.join("run/daemon.sock")
        }
    });
    let mut doc04_sandbox_restricted = false;
    let mut doc04_warn = false;
    match fs::symlink_metadata(&sock_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            doc04_parts.push("daemon_sock=absent_ready_for_0600_bind".to_string());
            doc04_parts.push("daemon_listening=false".to_string());
            if doc04_rem.is_none() {
                doc04_rem = Some(
                    "Daemon is not running; start with `cortex serve` or `cortex service restart`."
                        .to_string(),
                );
            }
        }
        Err(e) if crate::doctor::is_os_sandbox_eperm_io(&e) => {
            doc04_sandbox_restricted = true;
            let msg = format!(
                "SANDBOX_EPERM: DOC-04 cannot inspect `{}` under OS sandbox: {e}",
                sock_path.display()
            );
            doc04_parts.push(msg.clone());
            if doc04_rem.is_none() {
                doc04_rem = Some(crate::doctor::SANDBOX_EPERM_REMEDIATION.to_string());
            }
            record(CanonicalExitCode::SandboxUnavailable, msg);
        }
        Err(e) => {
            doc04_ok = false;
            let msg = format!("DOC-04 failed inspecting `{}`: {e}", sock_path.display());
            doc04_parts.push(msg.clone());
            record(CanonicalExitCode::PolicyTamperDetected, msg);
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
                    "POLICY_TAMPER_DETECTED: DOC-04 `{}` must be a 0600 Unix domain socket owned by UID {euid} (mode={mode:04o})",
                    sock_path.display()
                );
                doc04_parts.push(msg.clone());
                doc04_rem = Some(format!(
                    "Remove insecure `{}` and restart `cortex serve`",
                    sock_path.display()
                ));
                record(CanonicalExitCode::PolicyTamperDetected, msg);
            } else {
                doc04_parts.push(format!("daemon_sock=0600_verified(mode={mode:04o})"));
                let probe = probe_daemon_readonly(&sock_path, &opts.workspace, &opts.cortex_home);
                if matches!(probe, DaemonProbeOutcome::SandboxEperm) {
                    doc04_sandbox_restricted = true;
                }
                let (probe_detail, probe_warn, probe_rem) = format_daemon_probe_outcome(&probe);
                doc04_parts.push(probe_detail);
                if probe_warn {
                    doc04_warn = true;
                }
                if doc04_rem.is_none() {
                    doc04_rem = probe_rem;
                }
            }
        }
    }
    checks.push(DoctorCheckResult {
        id: "DOC-04".to_string(),
        title: "macOS XNU Seatbelt & 0600 UDS Socket Security".to_string(),
        status: if !doc04_ok {
            "failed"
        } else if doc04_sandbox_restricted {
            "sandbox_restricted"
        } else if doc04_warn {
            "warn"
        } else {
            "ok"
        }
        .to_string(),
        detail: doc04_parts.join("; "),
        remediation: doc04_rem,
    });
}

pub(crate) fn run_env_checks_doc01_to_doc06(
    opts: &DoctorOptions,
    euid: u32,
    checks: &mut Vec<DoctorCheckResult>,
    first_failure: &mut Option<(CanonicalExitCode, String)>,
) -> String {
    let ast_grep_label = run_doc01_to_doc03_checks(opts, checks, first_failure);
    run_doc04_seatbelt_and_uds_check(opts, euid, checks, first_failure);
    run_storage_and_toolchain_checks_doc05_doc06(opts, euid, checks, first_failure);
    ast_grep_label
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    #[test]
    fn doc05_find_binary_in_absolute_path_skips_empty_and_relative_segments() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let root = std::env::temp_dir().join(format!(
            "cx-env-path-{}-{}",
            std::process::id(),
            &nonce[..12]
        ));
        let abs_dir = root.join("abs-bin");
        fs::create_dir_all(&abs_dir).expect("create abs dir");

        let bin_name = "fake-scip-indexer";
        let abs_bin = abs_dir.join(bin_name);
        fs::write(&abs_bin, "#!/bin/sh\nexit 0\n").expect("write abs bin");
        fs::set_permissions(&abs_bin, fs::Permissions::from_mode(0o644)).expect("chmod 0644");

        // Non-executable file in absolute dir is ignored.
        let path_nonexec = OsString::from(format!(":.:./node_modules/.bin:relative/dir:{}", abs_dir.display()));
        assert_eq!(find_binary_in_absolute_path_var(bin_name, &path_nonexec), None);

        // Relative-only PATH segments are strictly skipped.
        let rel_only = OsString::from(":.:./node_modules/.bin:relative/dir");
        assert_eq!(find_binary_in_absolute_path_var(bin_name, &rel_only), None);

        // Executable regular file in absolute dir is discovered while skipping leading empty/relative entries.
        fs::set_permissions(&abs_bin, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
        assert_eq!(
            find_binary_in_absolute_path_var(bin_name, &path_nonexec),
            Some(abs_bin)
        );

        let _ = fs::remove_dir_all(&root);
    }

    fn write_exec(path: &Path, body: &str) {
        fs::write(path, body).expect("write executable");
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
    }

    #[test]
    fn doc05_sanitized_path_rejects_workspace_parent_traversal_and_mise_shims() {
        use std::os::unix::fs::symlink;

        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let root = std::env::temp_dir().join(format!(
            "cx-env-sanitized-{}-{}",
            std::process::id(),
            &nonce[..12]
        ));
        let ws = root.join("workspace");
        let ws_bin = ws.join("bin");
        let mise_shims = root.join("share").join("mise").join("shims");
        let mise_upper = root.join("opt").join("MISE").join("SHIMS");
        let mise_link = root.join("linked-shims");
        let custom_mise = root.join("custom-tool-data");
        let custom_shims = custom_mise.join("shims");
        let host_bin = root.join("host-bin");
        let sym_host_bin = root.join("sym-host-bin");
        for d in [&ws_bin, &mise_shims, &mise_upper, &custom_shims, &host_bin, &sym_host_bin] {
            fs::create_dir_all(d).expect("mkdir");
        }
        symlink(&mise_shims, &mise_link).expect("symlink mise shims");

        // Decoys inside rejected directories + symlink inside host dir pointing back into workspace.
        let ws_decoy = ws_bin.join("rust-analyzer");
        write_exec(&ws_decoy, "#!/bin/sh\nexit 0\n");
        symlink(&ws_decoy, sym_host_bin.join("rust-analyzer")).expect("symlink ws decoy");
        for d in [&mise_shims, &mise_upper, &custom_shims] {
            write_exec(&d.join("rust-analyzer"), "#!/bin/sh\nexit 0\n");
        }

        // Non-proxy stub binary whose body would fail if executed — must return `Some` without spawning!
        let valid_stub = host_bin.join("rust-analyzer");
        write_exec(&valid_stub, "NOT_A_VALID_EXECUTABLE_NEVER_SPAWNED");

        let traversal_dir = ws.join("..").join("host-bin");
        let rejected_only = OsString::from(format!(
            ":.:./bin:{}:{}:{}/:{}:{}:{}:{}",
            ws_bin.display(),
            traversal_dir.display(),
            mise_shims.display(),
            mise_upper.display(),
            mise_link.display(),
            custom_shims.display(),
            sym_host_bin.display(),
        ));
        assert_eq!(
            find_binary_in_sanitized_path_inner(
                "rust-analyzer",
                &rejected_only,
                &ws,
                Some(&custom_mise),
                None,
            ),
            None
        );

        let with_valid = OsString::from(format!(
            "{}:{}",
            rejected_only.to_string_lossy(),
            host_bin.display()
        ));
        assert_eq!(
            find_binary_in_sanitized_path_inner(
                "rust-analyzer",
                &with_valid,
                &ws,
                Some(&custom_mise),
                None,
            ),
            Some(valid_stub)
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn doc05_rustup_proxy_symlink_hardlink_and_zero_download_guard() {
        use std::os::unix::fs::symlink;

        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let root = std::env::temp_dir().join(format!(
            "cx-env-rustup-{}-{}",
            std::process::id(),
            &nonce[..12]
        ));
        let ws = root.join("workspace");
        let fail_sym_dir = root.join("fail-sym");
        let ok_sym_dir = root.join("ok-sym");
        let fail_hl_dir = root.join("fail-hl");
        let ok_hl_dir = root.join("ok-hl");
        let fallback_dir = root.join("fallback-bin");
        for d in [&ws, &fail_sym_dir, &ok_sym_dir, &fail_hl_dir, &ok_hl_dir, &fallback_dir] {
            fs::create_dir_all(d).expect("mkdir");
        }

        let fail_rustup_script = "#!/bin/sh\nif [ \"$1\" = \"toolchain\" ] && [ \"$2\" = \"list\" ]; then\n  echo 'stable-test (active, default)'\n  exit 0\nfi\nexit 1\n";
        let ok_rustup_script = "#!/bin/sh\nif [ \"$1\" = \"toolchain\" ] && [ \"$2\" = \"list\" ]; then\n  echo 'stable-test (active, default)'\n  echo '1.100.0-test (active)'\n  exit 0\nfi\nif [ \"$1\" = \"which\" ] && [ \"$2\" = \"--toolchain\" ] && [ \"$3\" = \"stable-test\" ] && [ \"$4\" = \"rust-analyzer\" ]; then\n  echo '/fake/toolchains/stable-test/bin/rust-analyzer'\n  exit 0\nfi\nexit 1\n";

        // 1. Symlink proxy exiting 1 -> absent (None), and falls through to later valid PATH dir.
        write_exec(&fail_sym_dir.join("rustup"), fail_rustup_script);
        symlink("rustup", fail_sym_dir.join("rust-analyzer")).expect("symlink fail rustup");
        assert_eq!(
            find_binary_in_sanitized_path_inner("rust-analyzer", fail_sym_dir.as_os_str(), &ws, None, None),
            None
        );
        let fallback_ra = fallback_dir.join("rust-analyzer");
        write_exec(&fallback_ra, "NON_PROXY_FALLBACK");
        let fallthrough = OsString::from(format!("{}:{}", fail_sym_dir.display(), fallback_dir.display()));
        assert_eq!(
            find_binary_in_sanitized_path_inner("rust-analyzer", &fallthrough, &ws, None, None),
            Some(fallback_ra)
        );

        // 2. Symlink proxy exiting 0 with `--toolchain <default>` -> present (Some).
        write_exec(&ok_sym_dir.join("rustup"), ok_rustup_script);
        let ok_sym_ra = ok_sym_dir.join("rust-analyzer");
        symlink("rustup", &ok_sym_ra).expect("symlink ok rustup");
        assert_eq!(
            find_binary_in_sanitized_path_inner("rust-analyzer", ok_sym_dir.as_os_str(), &ws, None, None),
            Some(ok_sym_ra)
        );

        // 3. Hardlink proxy exiting 1 -> absent (None); hardlink proxy exiting 0 -> present (Some).
        let fail_hl_rustup = fail_hl_dir.join("rustup");
        write_exec(&fail_hl_rustup, fail_rustup_script);
        fs::hard_link(&fail_hl_rustup, fail_hl_dir.join("rust-analyzer")).expect("hardlink fail rustup");
        assert_eq!(
            find_binary_in_sanitized_path_inner("rust-analyzer", fail_hl_dir.as_os_str(), &ws, None, None),
            None
        );

        let ok_hl_rustup = ok_hl_dir.join("rustup");
        write_exec(&ok_hl_rustup, ok_rustup_script);
        let ok_hl_ra = ok_hl_dir.join("rust-analyzer");
        fs::hard_link(&ok_hl_rustup, &ok_hl_ra).expect("hardlink ok rustup");
        assert_eq!(
            find_binary_in_sanitized_path_inner("rust-analyzer", ok_hl_dir.as_os_str(), &ws, None, None),
            Some(ok_hl_ra)
        );

        // 4. Unpinned workspace with NO `(default)` toolchain skips `rustup which` (returns None).
        let no_def_dir = root.join("no-default-rustup");
        fs::create_dir_all(&no_def_dir).expect("mkdir no-def");
        let sentinel = root.join("which-was-called");
        let no_def_script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"toolchain\" ] && [ \"$2\" = \"list\" ]; then\n  echo '1.100.0-test'\n  exit 0\nfi\ntouch '{}'\nexit 0\n",
            sentinel.display()
        );
        write_exec(&no_def_dir.join("rustup"), &no_def_script);
        symlink("rustup", no_def_dir.join("rust-analyzer")).expect("symlink no-def");
        assert_eq!(
            find_binary_in_sanitized_path_inner("rust-analyzer", no_def_dir.as_os_str(), &ws, None, None),
            None
        );
        assert!(
            !sentinel.exists(),
            "rustup which must not run when unpinned host has no default toolchain"
        );

        // 5. Ancestor `rust-toolchain.toml` is discovered from nested subdir and passed via `--toolchain`.
        let nested_ws = ws.join("crates").join("subcrate");
        fs::create_dir_all(&nested_ws).expect("mkdir nested_ws");
        fs::write(
            ws.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.100.0\"\ncomponents = [\"rustfmt\", \"clippy\", \"rust-analyzer\"]\n",
        )
        .expect("write pinned rust-toolchain.toml");
        let pinned_dir = root.join("pinned-rustup");
        fs::create_dir_all(&pinned_dir).expect("mkdir pinned");
        let pinned_script = "#!/bin/sh\nif [ \"$1\" = \"toolchain\" ] && [ \"$2\" = \"list\" ]; then\n  echo 'stable-test (default)'\n  echo '1.100.0-aarch64-apple-darwin (active)'\n  exit 0\nfi\nif [ \"$1\" = \"which\" ] && [ \"$2\" = \"--toolchain\" ] && [ \"$3\" = \"1.100.0-aarch64-apple-darwin\" ] && [ \"$4\" = \"rust-analyzer\" ]; then\n  echo '/fake/toolchains/1.100.0-aarch64-apple-darwin/bin/rust-analyzer'\n  exit 0\nfi\nexit 1\n";
        write_exec(&pinned_dir.join("rustup"), pinned_script);
        let pinned_ra = pinned_dir.join("rust-analyzer");
        symlink("rustup", &pinned_ra).expect("symlink pinned");
        assert_eq!(
            find_binary_in_sanitized_path_inner("rust-analyzer", pinned_dir.as_os_str(), &nested_ws, None, None),
            Some(pinned_ra)
        );

        // 6. Uninstalled ancestor `rust-toolchain.toml` channel skips `rustup which` (zero downloads).
        let guard_dir = root.join("guard-rustup");
        fs::create_dir_all(&guard_dir).expect("mkdir guard");
        let guard_script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"toolchain\" ] && [ \"$2\" = \"list\" ]; then\n  echo '1.100.0-test (default)'\n  exit 0\nfi\ntouch '{}'\nexit 0\n",
            sentinel.display()
        );
        write_exec(&guard_dir.join("rustup"), &guard_script);
        symlink("rustup", guard_dir.join("rust-analyzer")).expect("symlink guard");
        fs::write(
            ws.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"9.99.0\"\ncomponents = [\"rust-analyzer\"]\n",
        )
        .expect("write uninstalled rust-toolchain.toml");
        assert_eq!(
            find_binary_in_sanitized_path_inner("rust-analyzer", guard_dir.as_os_str(), &nested_ws, None, None),
            None
        );
        assert!(
            !sentinel.exists(),
            "rustup which must not run when ancestor rust-toolchain.toml channel is uninstalled"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
