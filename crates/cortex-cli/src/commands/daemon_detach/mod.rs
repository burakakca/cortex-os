//! Hardened human `/dev/tty` detached session daemon launcher and stopper
//! (`cortex serve --detach [--replace] [--json]` and `cortex serve --stop [--json]`).
//!
//! Spawns `cortex serve` inside a new POSIX session (`setsid(2)`) with a scrubbed environment,
//! owner-only `0700` directories, and `0600` `O_NOFOLLOW` log files while preserving the caller's
//! interactive terminal/IDE session lineage on macOS (avoiding repeated TCC `CDHash` folder
//! prompts across unsigned local rebuilds without weakening workspace verification).

#![forbid(unsafe_code)]

mod paths_env;
mod proc_units;

pub use paths_env::{
    absolutize_cli_path_no_parent_dir, build_detached_child_args, build_scrubbed_detached_env,
    open_private_log_file_nofollow, preflight_validate_detach_paths, sanitize_tty_summary,
    validate_serve_mode_flags,
};
pub use proc_units::{is_os_service_managing_socket, is_verified_cortex_proc_info};

use paths_env::{ensure_owned_private_dir_0700, ensure_private_parent_dir_0700};
use proc_units::{
    SignalAttempt, send_sigterm_to_verified_cortex_pid, wait_peer_and_socket_stopped,
};

use super::common::{resolve_home_dir_opt, try_resolve_cortex_home_dir};
use super::service_cmd::ServicePlatform;
use super::service_lifecycle::{
    SERVICE_SOCKET_POLL_INTERVAL, SERVICE_START_SOCKET_POLL_TIMEOUT, is_same_socket_peer,
    is_socket_listening, poll_socket_listening_until, probe_socket_peer_identity,
    resolve_service_bin, try_graceful_uds_shutdown, verify_socket_path_safe,
};
use crate::cli::ServeArgs;
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::ipc::peer_process::ensure_human_non_subagent_process;
use crate::ipc::resolve_default_socket_path;
use crate::tty_challenge::verify_human_pin_for_action;
use cortex_core::fs_safe::verify_no_symlink_chain_full;
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

const DETACHED_STOP_POLL_TIMEOUT: Duration = Duration::from_secs(8);
const TIMEOUT_REAP_GRACE: Duration = Duration::from_millis(1500);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetachedStopOutcome {
    pub was_running: bool,
    pub daemon_listening: bool,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_pid: Option<u32>,
    pub socket_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetachedStartOutcome {
    pub pid: u32,
    pub daemon_listening: bool,
    pub replaced_previous: bool,
    pub socket_path: PathBuf,
    pub cortex_home: PathBuf,
    pub stdout_log: PathBuf,
    pub stderr_log: PathBuf,
}

/// Gracefully stop a standalone/detached `cortex serve` daemon listening on `socket_path`
/// (PIN-free; caller MUST have verified human non-subagent ancestry and `/dev/tty` PIN first).
///
/// Prefers authenticated UDS `IpcRequest::Shutdown`. If `HELLO` fails (for example due to
/// `BUILD_HASH_MISMATCH` after rebuilding the binary), falls back to sending `SIGTERM` to the
/// kernel-authenticated `cortex` listener PID so `cortex serve` still runs its graceful WAL and
/// snapshot flush handler, waiting for full process exit so `BoundSocketGuard` releases its lock.
pub fn stop_detached_daemon_verified(
    socket_path: &Path,
    workspace_dir: Option<&Path>,
) -> Result<DetachedStopOutcome, String> {
    let cwd = std::env::current_dir()
        .map_err(|e| format!("failed resolving current working directory: {e}"))?;
    stop_detached_daemon_verified_in_cwd(socket_path, workspace_dir, &cwd)
}

/// Same as [`stop_detached_daemon_verified`], resolving any relative `socket_path` against `cwd`.
pub fn stop_detached_daemon_verified_in_cwd(
    socket_path: &Path,
    workspace_dir: Option<&Path>,
    cwd: &Path,
) -> Result<DetachedStopOutcome, String> {
    let socket_path = absolutize_cli_path_no_parent_dir(socket_path, cwd)?;
    verify_socket_path_safe(&socket_path)?;

    let initial_peer = probe_socket_peer_identity(&socket_path);
    if initial_peer.is_none() && !is_socket_listening(&socket_path) {
        return Ok(DetachedStopOutcome {
            was_running: false,
            daemon_listening: false,
            method: "already_stopped".to_string(),
            stopped_pid: None,
            socket_path,
        });
    }

    // 1. Primary path: authenticated UDS graceful shutdown RPC.
    let mut graceful_wait_elapsed = false;
    if try_graceful_uds_shutdown(&socket_path, workspace_dir.or(Some(cwd))).unwrap_or(false) {
        graceful_wait_elapsed = true;
        let stopped_cleanly = wait_peer_and_socket_stopped(
            &socket_path,
            initial_peer,
            DETACHED_STOP_POLL_TIMEOUT,
            SERVICE_SOCKET_POLL_INTERVAL,
        );
        if stopped_cleanly {
            let method = if graceful_wait_elapsed {
                "graceful_uds_shutdown"
            } else {
                "exited_during_stop"
            };
            return Ok(DetachedStopOutcome {
                was_running: true,
                daemon_listening: false,
                method: method.to_string(),
                stopped_pid: initial_peer.map(|p| p.pid),
                socket_path,
            });
        }
    }

    // 2. Fallback path (e.g., stale binary `BUILD_HASH_MISMATCH` or non-repo CWD):
    //    re-verify kernel peer credentials on `socket_path` and send `SIGTERM` strictly to a
    //    verified same-EUID `cortex` executable.
    let Some(cur_peer) = probe_socket_peer_identity(&socket_path) else {
        if !graceful_wait_elapsed && initial_peer.is_none() && is_socket_listening(&socket_path) {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: refusing to stop daemon socket `{}` whose peer credentials cannot be verified for current UID",
                socket_path.display()
            ));
        }
        let remaining_wait = if graceful_wait_elapsed {
            Duration::from_millis(50)
        } else {
            DETACHED_STOP_POLL_TIMEOUT
        };
        let stopped_cleanly = wait_peer_and_socket_stopped(
            &socket_path,
            initial_peer,
            remaining_wait,
            SERVICE_SOCKET_POLL_INTERVAL,
        );
        if stopped_cleanly {
            let method = if graceful_wait_elapsed {
                "graceful_uds_shutdown"
            } else {
                "exited_during_stop"
            };
            return Ok(DetachedStopOutcome {
                was_running: true,
                daemon_listening: false,
                method: method.to_string(),
                stopped_pid: initial_peer.map(|p| p.pid),
                socket_path,
            });
        }
        if !is_socket_listening(&socket_path) {
            return Err(format!(
                "daemon socket `{}` closed, but previous process PID {:?} did not exit within {}s",
                socket_path.display(),
                initial_peer.map(|p| p.pid),
                DETACHED_STOP_POLL_TIMEOUT.as_secs()
            ));
        }
        return Err(format!(
            "POLICY_TAMPER_DETECTED: refusing to stop daemon socket `{}` whose peer credentials cannot be verified for current UID",
            socket_path.display()
        ));
    };
    if let Some(orig) = initial_peer
        && !is_same_socket_peer(cur_peer, orig)
    {
        return Err(format!(
            "daemon listener on `{}` changed identity during stop (PID {} -> {}); retry `cortex serve --stop`",
            socket_path.display(),
            orig.pid,
            cur_peer.pid
        ));
    }

    let method = match send_sigterm_to_verified_cortex_pid(cur_peer.pid, cur_peer.start_time_token)?
    {
        SignalAttempt::Sent => "verified_peer_sigterm",
        SignalAttempt::AlreadyExited => "exited_during_stop",
    };
    let stopped_cleanly = wait_peer_and_socket_stopped(
        &socket_path,
        Some(cur_peer),
        DETACHED_STOP_POLL_TIMEOUT,
        SERVICE_SOCKET_POLL_INTERVAL,
    );
    let still_listening = !stopped_cleanly
        || poll_socket_listening_until(
            &socket_path,
            false,
            Duration::from_millis(50),
            SERVICE_SOCKET_POLL_INTERVAL,
        );
    Ok(DetachedStopOutcome {
        was_running: true,
        daemon_listening: still_listening,
        method: method.to_string(),
        stopped_pid: Some(cur_peer.pid),
        socket_path,
    })
}

fn reap_timed_out_child(
    child: &mut std::process::Child,
    child_pid: u32,
    child_start_time: Option<u64>,
) {
    let _ = send_sigterm_to_verified_cortex_pid(child_pid, child_start_time);
    let grace_deadline = Instant::now() + TIMEOUT_REAP_GRACE;
    while Instant::now() < grace_deadline {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        std::thread::sleep(SERVICE_SOCKET_POLL_INTERVAL);
    }
    // `setsid(2)` placed the child in its own process group (`pgid == child_pid`).
    cortex_sys::proc::kill_process_group_sigkill(child_pid);
    let _ = child.wait();
}

/// Spawn a detached, env-scrubbed `cortex serve` daemon in a new POSIX session (`setsid(2)`)
/// and wait until the exact spawned child PID binds `socket_path` (PIN-free; caller MUST have
/// verified human non-subagent ancestry and `/dev/tty` PIN first).
pub fn spawn_detached_daemon_verified(
    args: &ServeArgs,
    cortex_home: &Path,
    socket_path: &Path,
    verified_bin: &Path,
    parent_env: &[(OsString, OsString)],
    replaced_previous: bool,
) -> Result<DetachedStartOutcome, String> {
    let cwd = std::env::current_dir()
        .map_err(|e| format!("failed resolving current working directory: {e}"))?;
    spawn_detached_daemon_verified_in_cwd(
        args,
        cortex_home,
        socket_path,
        verified_bin,
        parent_env,
        replaced_previous,
        &cwd,
    )
}

/// Same as [`spawn_detached_daemon_verified`], resolving any relative paths against `cwd`.
pub fn spawn_detached_daemon_verified_in_cwd(
    args: &ServeArgs,
    cortex_home: &Path,
    socket_path: &Path,
    verified_bin: &Path,
    parent_env: &[(OsString, OsString)],
    replaced_previous: bool,
    cwd: &Path,
) -> Result<DetachedStartOutcome, String> {
    let (cortex_home, socket_path, abs_db, abs_code_db) =
        preflight_validate_detach_paths(args, cortex_home, socket_path, cwd)?;

    if is_socket_listening(&socket_path) {
        return Err(format!(
            "daemon socket `{}` is already listening; pass `--replace` to restart it or `--stop` to stop it first",
            socket_path.display()
        ));
    }

    ensure_owned_private_dir_0700(&cortex_home, "cortex home")?;
    let run_dir = cortex_home.join("run");
    ensure_owned_private_dir_0700(&run_dir, "run")?;
    ensure_private_parent_dir_0700(&socket_path, "daemon socket")?;
    if let Some(ref db) = abs_db {
        ensure_private_parent_dir_0700(db, "database path")?;
    }
    if let Some(ref code_db) = abs_code_db {
        ensure_private_parent_dir_0700(code_db, "code database path")?;
    }

    let stdout_log = run_dir.join("serve.stdout.log");
    let stderr_log = run_dir.join("serve.stderr.log");
    let stdout_file = open_private_log_file_nofollow(&stdout_log)?;
    let stderr_file = open_private_log_file_nofollow(&stderr_log)?;

    let child_env = build_scrubbed_detached_env(&cortex_home, &socket_path, cwd, parent_env)?;
    let child_args = build_detached_child_args(
        args,
        &socket_path,
        abs_db.as_deref(),
        abs_code_db.as_deref(),
    );

    let mut cmd = Command::new(verified_bin);
    cmd.args(&child_args)
        .current_dir(&cortex_home)
        .env_clear()
        .envs(child_env)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file));
    cortex_sys::proc::configure_isolated_process_group(&mut cmd, true);

    let mut child = cmd.spawn().map_err(|e| {
        format!(
            "failed spawning detached `cortex serve` binary `{}`: {e}",
            verified_bin.display()
        )
    })?;
    let child_pid = child.id();
    let child_start_time = cortex_sys::proc::read_proc_info(child_pid)
        .ok()
        .and_then(|info| info.start_time_token);

    let deadline = Instant::now() + SERVICE_START_SOCKET_POLL_TIMEOUT;
    loop {
        if let Some(cur) = probe_socket_peer_identity(&socket_path)
            && cur.pid == child_pid
        {
            return Ok(DetachedStartOutcome {
                pid: child_pid,
                daemon_listening: true,
                replaced_previous,
                socket_path,
                cortex_home,
                stdout_log,
                stderr_log,
            });
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                return Err(format!(
                    "detached `cortex serve` (PID {child_pid}) exited early with {status}; inspect `{}`",
                    stderr_log.display()
                ));
            }
            Ok(None) => {}
            Err(e) => {
                return Err(format!(
                    "failed polling detached `cortex serve` (PID {child_pid}): {e}"
                ));
            }
        }
        if Instant::now() >= deadline {
            reap_timed_out_child(&mut child, child_pid, child_start_time);
            return Err(format!(
                "detached `cortex serve` (PID {child_pid}) did not bind `{}` within {}s (terminated and reaped); inspect `{}`",
                socket_path.display(),
                SERVICE_START_SOCKET_POLL_TIMEOUT.as_secs(),
                stderr_log.display()
            ));
        }
        std::thread::sleep(SERVICE_SOCKET_POLL_INTERVAL);
    }
}

/// CLI entrypoint for `cortex serve --detach [--replace] [--json]` and `cortex serve --stop [--json]`.
pub fn run_serve_detach_or_stop_cli(args: ServeArgs) -> ExitCode {
    if let Err(msg) = validate_serve_mode_flags(&args) {
        eprintln!("cortex serve error: {msg}");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }

    let action_label = if args.stop {
        "cortex serve --stop"
    } else if args.replace {
        "cortex serve --detach --replace"
    } else {
        "cortex serve --detach"
    };

    // 1. Always enforce non-subagent human ancestry and physical `/dev/tty` 4-digit PIN BEFORE
    //    probing user-supplied filesystem paths or live daemon state (prevents pre-TTY oracles
    //    and avoids touching the default SQLite path on stateless/isolated invocations).
    if let Err(msg) = ensure_human_non_subagent_process(action_label) {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    let raw_summary = args
        .socket
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "default daemon socket".to_string());
    let safe_summary = sanitize_tty_summary(&raw_summary);
    if let Err(msg) = verify_human_pin_for_action(action_label, &safe_summary) {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    // 2. Absolutize and verify all paths post-PIN.
    let cwd = match std::env::current_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("cortex serve error: failed resolving current working directory: {e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };
    let raw_cortex_home = match try_resolve_cortex_home_dir() {
        Ok(h) => h,
        Err(msg) => {
            eprintln!("cortex serve error: {msg}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };
    let cortex_home = match absolutize_cli_path_no_parent_dir(&raw_cortex_home, &cwd) {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    if let Err(msg) = verify_no_symlink_chain_full(&cortex_home) {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    let raw_socket_path = args
        .socket
        .clone()
        .unwrap_or_else(resolve_default_socket_path);
    let socket_path = match absolutize_cli_path_no_parent_dir(&raw_socket_path, &cwd) {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    if let Err(msg) = verify_socket_path_safe(&socket_path) {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    // 3. Refuse colliding with an active OS-managed service (`launchd` / `systemd --user`).
    let platform = ServicePlatform::current();
    let uid = crate::ipc::current_euid();
    let home_dir = resolve_home_dir_opt()
        .and_then(|h| absolutize_cli_path_no_parent_dir(&h, &cwd).ok());
    if is_os_service_managing_socket(
        platform,
        home_dir.as_deref(),
        &cortex_home,
        &socket_path,
        uid,
    ) {
        eprintln!(
            "{action_label}: OS background service is actively managing `{}`; use `cortex service restart|stop` (or run `cortex service uninstall` first to switch to detached session mode)",
            socket_path.display()
        );
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }

    if args.stop {
        return match stop_detached_daemon_verified_in_cwd(&socket_path, None, &cwd) {
            Ok(outcome) => {
                let exit_code = if outcome.daemon_listening {
                    CanonicalExitCode::IpcProtocolError.code()
                } else {
                    EXIT_OK
                };
                if args.json {
                    if let Ok(s) = serde_json::to_string_pretty(&outcome) {
                        println!("{s}");
                    }
                } else if !outcome.was_running {
                    println!(
                        "cortex serve --stop: already stopped (socket={})",
                        outcome.socket_path.display()
                    );
                } else if outcome.daemon_listening {
                    eprintln!(
                        "cortex serve --stop: FAILED (daemon socket `{}` is still listening after {})",
                        outcome.socket_path.display(),
                        outcome.method
                    );
                } else {
                    println!(
                        "cortex serve --stop: OK (method={}, pid={}, socket={})",
                        outcome.method,
                        outcome
                            .stopped_pid
                            .map(|p| p.to_string())
                            .unwrap_or_else(|| "unknown".to_string()),
                        outcome.socket_path.display()
                    );
                }
                ExitCode::from(exit_code)
            }
            Err(err) => {
                eprintln!("cortex serve --stop failed: {err}");
                if err.contains("POLICY_TAMPER_DETECTED") {
                    ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
                } else {
                    ExitCode::from(CanonicalExitCode::IpcProtocolError)
                }
            }
        };
    }

    // `--detach` (with optional `--replace`)
    // Preflight-validate all target paths, env, and binary BEFORE `--replace` stops any live daemon.
    if let Err(msg) = preflight_validate_detach_paths(&args, &cortex_home, &socket_path, &cwd) {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    let parent_env: Vec<(OsString, OsString)> = std::env::vars_os().collect();
    if let Err(msg) = build_scrubbed_detached_env(&cortex_home, &socket_path, &cwd, &parent_env) {
        eprintln!("cortex serve error: {msg}");
        return if msg.contains("POLICY_TAMPER_DETECTED") {
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
        } else {
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        };
    }
    let verified_bin = match resolve_service_bin(None) {
        Ok(b) => b,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };

    let mut replaced_previous = false;
    if args.replace && is_socket_listening(&socket_path) {
        match stop_detached_daemon_verified_in_cwd(&socket_path, None, &cwd) {
            Ok(stop_out) if !stop_out.daemon_listening => {
                replaced_previous = stop_out.was_running;
            }
            Ok(stop_out) => {
                eprintln!(
                    "cortex serve --detach --replace failed: previous daemon on `{}` did not stop (method={})",
                    stop_out.socket_path.display(),
                    stop_out.method
                );
                return ExitCode::from(CanonicalExitCode::IpcProtocolError);
            }
            Err(err) => {
                eprintln!("cortex serve --detach --replace failed stopping previous daemon: {err}");
                return if err.contains("POLICY_TAMPER_DETECTED") {
                    ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
                } else {
                    ExitCode::from(CanonicalExitCode::IpcProtocolError)
                };
            }
        }
    }

    match spawn_detached_daemon_verified_in_cwd(
        &args,
        &cortex_home,
        &socket_path,
        &verified_bin,
        &parent_env,
        replaced_previous,
        &cwd,
    ) {
        Ok(outcome) => {
            if args.json {
                if let Ok(s) = serde_json::to_string_pretty(&outcome) {
                    println!("{s}");
                }
            } else {
                println!(
                    "cortex serve --detach: OK (pid={}, replaced={}, socket={}, stderr_log={})",
                    outcome.pid,
                    outcome.replaced_previous,
                    outcome.socket_path.display(),
                    outcome.stderr_log.display()
                );
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => {
            eprintln!("cortex serve --detach failed: {err}");
            if err.contains("POLICY_TAMPER_DETECTED") {
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
            } else if err.contains("already listening") {
                ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
            } else {
                ExitCode::from(CanonicalExitCode::IpcProtocolError)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::proc_units::{
        parse_linux_proc_stat_state, parse_macos_plist_socket_paths,
        parse_systemd_unit_socket_paths, resolve_system_kill_bin, strip_linux_deleted_suffix,
    };
    use super::*;
    use cortex_sys::proc::ProcInfo;
    use std::ffi::OsStr;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn base_serve_args() -> ServeArgs {
        ServeArgs {
            socket: None,
            launchd_socket: None,
            systemd_notify: false,
            db: None,
            code_db: None,
            workers: None,
            compute_threads: None,
            verify_local_endpoint: false,
            detach: false,
            stop: false,
            replace: false,
            json: false,
        }
    }

    #[test]
    fn validate_serve_mode_flags_enforces_mutual_exclusions_and_worker_bounds() {
        assert!(validate_serve_mode_flags(&base_serve_args()).is_ok());

        let mut detach_ok = base_serve_args();
        detach_ok.detach = true;
        detach_ok.replace = true;
        detach_ok.json = true;
        detach_ok.workers = Some(4);
        assert!(validate_serve_mode_flags(&detach_ok).is_ok());

        let mut stop_ok = base_serve_args();
        stop_ok.stop = true;
        stop_ok.json = true;
        assert!(validate_serve_mode_flags(&stop_ok).is_ok());

        let mut zero_workers = base_serve_args();
        zero_workers.workers = Some(0);
        assert!(validate_serve_mode_flags(&zero_workers).is_err());

        let mut both = base_serve_args();
        both.detach = true;
        both.stop = true;
        assert!(validate_serve_mode_flags(&both).is_err());

        let mut replace_only = base_serve_args();
        replace_only.replace = true;
        assert!(validate_serve_mode_flags(&replace_only).is_err());

        let mut json_only = base_serve_args();
        json_only.json = true;
        assert!(validate_serve_mode_flags(&json_only).is_err());

        let mut detach_launchd = base_serve_args();
        detach_launchd.detach = true;
        detach_launchd.launchd_socket = Some("Listeners".to_string());
        assert!(validate_serve_mode_flags(&detach_launchd).is_err());

        let mut detach_systemd = base_serve_args();
        detach_systemd.detach = true;
        detach_systemd.systemd_notify = true;
        assert!(validate_serve_mode_flags(&detach_systemd).is_err());

        let mut stop_db = base_serve_args();
        stop_db.stop = true;
        stop_db.db = Some(PathBuf::from("/tmp/x.sqlite"));
        assert!(validate_serve_mode_flags(&stop_db).is_err());

        let mut stop_workers = base_serve_args();
        stop_workers.stop = true;
        stop_workers.workers = Some(4);
        assert!(validate_serve_mode_flags(&stop_workers).is_err());
    }

    #[test]
    fn absolutize_and_sanitize_reject_traversal_and_control_sequences() {
        let cwd = Path::new("/Users/dev/work");
        assert_eq!(
            absolutize_cli_path_no_parent_dir(Path::new("./dev.sock"), cwd).unwrap(),
            PathBuf::from("/Users/dev/work/dev.sock")
        );
        assert_eq!(
            absolutize_cli_path_no_parent_dir(Path::new("sub/./db.sqlite"), cwd).unwrap(),
            PathBuf::from("/Users/dev/work/sub/db.sqlite")
        );
        assert!(absolutize_cli_path_no_parent_dir(Path::new("../escape.sock"), cwd).is_err());
        assert!(absolutize_cli_path_no_parent_dir(Path::new(""), cwd).is_err());

        let dirty = "/tmp/\x1b[31mFAKE\r\nPIN\u{202E}sock";
        let clean = sanitize_tty_summary(dirty);
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\r'));
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\u{202E}'));
    }

    #[test]
    fn build_scrubbed_detached_env_strips_secrets_egress_linker_and_origin_trace() {
        let cwd = Path::new("/Users/dev/work");
        let parent = vec![
            (OsString::from("HOME"), OsString::from("./rel-home")),
            (OsString::from("PATH"), OsString::from("/usr/bin:/bin")),
            (OsString::from("CORTEX_EMBEDDER"), OsString::from("deterministic")),
            (OsString::from("CORTEX_EGRESS_MODE"), OsString::from("strictly_local")),
            (OsString::from("CORTEX_ORIGIN_TRACE_ID"), OsString::from("subagent-trace")),
            (OsString::from("DYLD_INSERT_LIBRARIES"), OsString::from("/tmp/evil.dylib")),
            (OsString::from("LD_PRELOAD"), OsString::from("/tmp/evil.so")),
            (OsString::from("ANTHROPIC_API_KEY"), OsString::from("sk-secret")),
            (OsString::from("HTTPS_PROXY"), OsString::from("http://127.0.0.1:9999")),
            (OsString::from("TMPDIR"), OsString::from("./rel-tmp")),
        ];
        let ch = Path::new("/Users/dev/.cortex");
        let sock = Path::new("/Users/dev/.cortex/run/daemon.sock");
        let scrubbed = build_scrubbed_detached_env(ch, sock, cwd, &parent).expect("scrubbed env");
        let keys: Vec<String> = scrubbed
            .iter()
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        assert!(scrubbed.iter().any(|(k, v)| {
            k == OsStr::new("HOME") && v == OsStr::new("/Users/dev/work/rel-home")
        }));
        assert!(keys.contains(&"CORTEX_HOME".to_string()));
        assert!(keys.contains(&"CORTEX_SOCKET_PATH".to_string()));
        assert!(keys.contains(&"CORTEX_EMBEDDER".to_string()));
        assert!(scrubbed.iter().any(|(k, v)| {
            k == OsStr::new("TMPDIR") && v == OsStr::new("/Users/dev/work/rel-tmp")
        }));
        for forbidden in [
            "CORTEX_EGRESS_MODE",
            "CORTEX_ORIGIN_TRACE_ID",
            "DYLD_INSERT_LIBRARIES",
            "LD_PRELOAD",
            "ANTHROPIC_API_KEY",
            "HTTPS_PROXY",
        ] {
            assert!(
                !keys.contains(&forbidden.to_string()),
                "forbidden env key `{forbidden}` leaked into detached child env: {keys:?}"
            );
        }

        // Invalid CORTEX_EMBEDDER must fail closed.
        let bad_parent = vec![(OsString::from("CORTEX_EMBEDDER"), OsString::from("bogus"))];
        assert!(build_scrubbed_detached_env(ch, sock, cwd, &bad_parent).is_err());
    }

    #[test]
    fn build_detached_child_args_omits_control_flags_and_preserves_runtime_flags() {
        let mut args = base_serve_args();
        args.detach = true;
        args.replace = true;
        args.json = true;
        args.workers = Some(4);
        args.compute_threads = Some(2);
        args.verify_local_endpoint = true;

        let built: Vec<String> = build_detached_child_args(
            &args,
            Path::new("/Users/dev/.cortex/run/s.sock"),
            Some(Path::new("/Users/dev/.cortex/a.sqlite")),
            Some(Path::new("/Users/dev/.cortex/b.sqlite")),
        )
        .into_iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
        assert_eq!(built[0], "serve");
        assert!(
            built
                .windows(2)
                .any(|w| w == ["--socket", "/Users/dev/.cortex/run/s.sock"])
        );
        assert!(built.windows(2).any(|w| w == ["--workers", "4"]));
        assert!(built.windows(2).any(|w| w == ["--compute-threads", "2"]));
        assert!(built.contains(&"--verify-local-endpoint".to_string()));
        for omitted in [
            "--detach",
            "--stop",
            "--replace",
            "--json",
            "--launchd-socket",
            "--systemd-notify",
        ] {
            assert!(!built.contains(&omitted.to_string()), "must omit `{omitted}`");
        }
    }

    #[test]
    fn is_verified_cortex_proc_info_fails_closed_on_missing_exe_and_handles_linux_deleted() {
        let good = ProcInfo {
            pid: 4242,
            ppid: 1,
            pgid: 4242,
            sid: 4242,
            uid: 501,
            exe_path: Some("/Users/dev/.cargo/bin/cortex".to_string()),
            comm: Some("cortex".to_string()),
            has_controlling_tty: false,
            start_time_token: Some(12345),
        };
        assert!(is_verified_cortex_proc_info(&good, 501));
        assert!(!is_verified_cortex_proc_info(&good, 502));

        let mut pid1 = good.clone();
        pid1.pid = 1;
        assert!(!is_verified_cortex_proc_info(&pid1, 501));

        let mut wrong_exe = good.clone();
        wrong_exe.exe_path = Some("/usr/bin/python3".to_string());
        assert!(!is_verified_cortex_proc_info(&wrong_exe, 501));

        // Absent exe_path MUST fail closed even when `comm == "cortex"` (prevents prctl spoofing).
        let mut comm_only = good.clone();
        comm_only.exe_path = None;
        assert!(!is_verified_cortex_proc_info(&comm_only, 501));

        // Linux `/proc/<pid>/exe` `" (deleted)"` helper strips exactly one suffix.
        assert_eq!(
            strip_linux_deleted_suffix("/home/dev/.local/bin/cortex (deleted)"),
            "/home/dev/.local/bin/cortex"
        );
        assert_eq!(
            strip_linux_deleted_suffix("/home/dev/.local/bin/other (deleted)"),
            "/home/dev/.local/bin/other"
        );
    }

    #[test]
    fn open_private_log_file_nofollow_enforces_0600_hardlink_and_symlink_guards() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let root = PathBuf::from(format!(
            "/tmp/cx-detach-log-{}-{}",
            std::process::id(),
            &nonce[..8]
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("mkdir root");

        let log = root.join("run/serve.stderr.log");
        let f = open_private_log_file_nofollow(&log).expect("open private log");
        let mode = f.metadata().expect("stat log").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let dir_mode = fs::metadata(root.join("run"))
            .expect("stat run dir")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        drop(f);

        // Hardlinked log target (`nlink > 1`) must fail closed.
        let hardlink = root.join("run/hardlink.log");
        fs::hard_link(&log, &hardlink).expect("hard link log");
        let hl_err = open_private_log_file_nofollow(&log).unwrap_err();
        assert!(hl_err.contains("POLICY_TAMPER_DETECTED"), "err={hl_err}");
        let _ = fs::remove_file(&hardlink);

        // Symlinked log target must fail closed.
        let decoy = root.join("decoy.log");
        fs::write(&decoy, b"").expect("write decoy");
        let link = root.join("run/symlink.log");
        std::os::unix::fs::symlink(&decoy, &link).expect("symlink log");
        let err = open_private_log_file_nofollow(&link).unwrap_err();
        assert!(err.contains("POLICY_TAMPER_DETECTED"), "err={err}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn unit_socket_parsers_extract_macos_and_linux_custom_socket_paths() {
        let plist = super::super::service_cmd::render_macos_launchd_plist(
            Path::new("/Users/dev/.cargo/bin/cortex"),
            Path::new("/Users/dev/.cortex-custom"),
            Path::new("/Users/dev/.cortex-custom/run/custom.sock"),
        );
        let mac_socks = parse_macos_plist_socket_paths(&plist);
        assert!(mac_socks.contains(&PathBuf::from("/Users/dev/.cortex-custom/run/custom.sock")));
        assert!(mac_socks.contains(&PathBuf::from("/Users/dev/.cortex-custom/run/daemon.sock")));

        let inline_plist = r#"<plist><dict>
            <key>ProgramArguments</key>
            <array>
                <string>/usr/local/bin/cortex</string>
                <string>serve</string>
                <string>--socket=/Users/dev/custom/inline.sock</string>
            </array>
        </dict></plist>"#;
        assert_eq!(
            parse_macos_plist_socket_paths(inline_plist),
            vec![PathBuf::from("/Users/dev/custom/inline.sock")]
        );

        let home = Path::new("/home/alice");
        let (sock_u, svc_u) = super::super::service_cmd::render_linux_systemd_units(
            Path::new("/home/alice/.local/bin/cortex"),
            Path::new("%h/.cortex-alt"),
            Path::new("%h/.cortex-alt/run/alt.sock"),
        );
        let lin_socks = parse_systemd_unit_socket_paths(Some(&sock_u), Some(&svc_u), home);
        assert!(lin_socks.contains(&PathBuf::from("/home/alice/.cortex-alt/run/alt.sock")));
        assert!(lin_socks.contains(&PathBuf::from("/home/alice/.cortex-alt/run/daemon.sock")));
    }

    #[test]
    fn resolve_system_kill_bin_succeeds_on_host_os() {
        let kb = resolve_system_kill_bin().expect("system kill binary");
        assert!(kb == Path::new("/bin/kill") || kb == Path::new("/usr/bin/kill"));
    }

    #[test]
    fn parse_linux_proc_stat_state_handles_zombie_dead_sleeping_and_nested_parens() {
        assert_eq!(
            parse_linux_proc_stat_state("1234 (cortex) Z 1000 1234 1234 0 -1"),
            Some('Z')
        );
        assert_eq!(
            parse_linux_proc_stat_state("1234 (my (weird) proc) X 1000 1234 1234 0 -1"),
            Some('X')
        );
        assert_eq!(
            parse_linux_proc_stat_state("1234 (cortex) S 1 1234 1234 0 -1"),
            Some('S')
        );
        assert_eq!(parse_linux_proc_stat_state("malformed"), None);
    }

    #[test]
    fn ensure_owned_private_dir_0700_tightens_0755_rejects_sticky_untouched_and_dev_shm() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let root = PathBuf::from(format!(
            "/tmp/cx-owned-dir-{}-{}",
            std::process::id(),
            &nonce[..8]
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("mkdir root");

        // 1. Existing 0o755 EUID-owned dir is tightened to 0o700 via descriptor fchmod.
        let loose = root.join("loose");
        fs::create_dir(&loose).expect("mkdir loose");
        fs::set_permissions(&loose, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
        ensure_owned_private_dir_0700(&loose, "test").expect("tighten 0755 to 0700");
        assert_eq!(
            fs::metadata(&loose).expect("stat loose").permissions().mode() & 0o7777,
            0o700
        );

        // 2. Existing EUID-owned sticky dir (0o1700) is rejected with POLICY_TAMPER_DETECTED and
        //    its sticky bit stays untouched (proving path-based chmod did not strip it first).
        let sticky = root.join("sticky");
        fs::create_dir(&sticky).expect("mkdir sticky");
        fs::set_permissions(&sticky, fs::Permissions::from_mode(0o1700)).expect("chmod 01700");
        let sticky_err = ensure_owned_private_dir_0700(&sticky, "sticky").unwrap_err();
        assert!(sticky_err.contains("POLICY_TAMPER_DETECTED"), "err={sticky_err}");
        assert_eq!(
            fs::metadata(&sticky).expect("stat sticky").permissions().mode() & 0o7777,
            0o1700,
            "rejected sticky directory must not be modified"
        );

        // 3. Preflight also rejects sticky directory BEFORE `--replace` stops any daemon.
        let mut pre_args = base_serve_args();
        pre_args.detach = true;
        pre_args.replace = true;
        pre_args.db = Some(sticky.join("cortex.sqlite"));
        let pre_err = preflight_validate_detach_paths(
            &pre_args,
            &loose,
            &loose.join("run/daemon.sock"),
            &root,
        )
        .unwrap_err();
        assert!(pre_err.contains("POLICY_TAMPER_DETECTED"), "err={pre_err}");

        // 4. World-shared `/dev/shm` is rejected fail-closed.
        let shm_err = ensure_owned_private_dir_0700(Path::new("/dev/shm"), "shm").unwrap_err();
        assert!(shm_err.contains("POLICY_TAMPER_DETECTED"), "err={shm_err}");

        let _ = fs::remove_dir_all(&root);
    }
}
