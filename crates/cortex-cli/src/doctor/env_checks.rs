//! `DOC-01..DOC-07` host environment, AST engine, OS sandbox, `0600` UDS socket,
//! and subagent isolation profile checks.

#![forbid(unsafe_code)]

use crate::doctor::sandbox_profiles::{read_regular_nofollow_bounded, run_doc07_isolation_check};
pub use crate::doctor::sandbox_profiles::{
    validate_container_use_env_json_str, validate_srt_settings_json_str,
};
use crate::doctor::storage_checks::run_storage_and_toolchain_checks_doc05_doc06;
use crate::doctor::{DoctorCheckResult, DoctorOptions};
use crate::exit_codes::CanonicalExitCode;
use crate::ipc::resolve_default_socket_path;
use crate::runtime_init::verify_in_process_ast_engine;
use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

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

pub(crate) fn run_env_checks_doc01_to_doc07(
    opts: &DoctorOptions,
    euid: u32,
    checks: &mut Vec<DoctorCheckResult>,
    first_failure: &mut Option<(CanonicalExitCode, String)>,
) -> String {
    let mut record = |code: CanonicalExitCode, msg: String| {
        if first_failure.is_none() {
            *first_failure = Some((code, msg));
        }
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

    // --- DOC-04: macOS XNU Seatbelt & `0600` `daemon.sock` ---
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
    match fs::symlink_metadata(&sock_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            doc04_parts.push("daemon_sock=absent_ready_for_0600_bind".to_string());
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
            }
        }
    }
    checks.push(DoctorCheckResult {
        id: "DOC-04".to_string(),
        title: "macOS XNU Seatbelt & 0600 UDS Socket Security".to_string(),
        status: if doc04_ok { "ok" } else { "failed" }.to_string(),
        detail: doc04_parts.join("; "),
        remediation: doc04_rem,
    });

    // --- DOC-05 & DOC-06 ---
    run_storage_and_toolchain_checks_doc05_doc06(opts, euid, checks, first_failure);

    // --- DOC-07: Subagent isolation profiles ---
    let has_srt_bin = find_binary_in_path("srt").is_some();
    let has_cu_bin = find_binary_in_path("container-use").is_some();
    checks.push(run_doc07_isolation_check(
        opts,
        has_srt_bin,
        has_cu_bin,
        first_failure,
    ));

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
}
