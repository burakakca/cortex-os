//! Integration tests for hardened detached daemon lifecycle (`cortex serve --detach`,
//! `cortex serve --stop`, `cortex serve --detach --replace`), symlink tamper refusal on
//! `cortex service --socket` and `serve --detach`, headless no-TTY gating, relative path
//! absolutization, environment scrubbing, POSIX `setsid` session detachment, and race-free
//! `--replace` / verified peer `SIGTERM` graceful shutdown.

#![deny(unsafe_op_in_unsafe_fn)]

#[path = "common/pty_helper.rs"]
mod pty_helper;

use cortex_cli::cli::ServeArgs;
use cortex_cli::commands::daemon_detach::{
    preflight_validate_detach_paths, spawn_detached_daemon_verified,
    spawn_detached_daemon_verified_in_cwd, stop_detached_daemon_verified,
    stop_detached_daemon_verified_in_cwd,
};
use cortex_cli::commands::service_lifecycle::probe_socket_peer_identity;
use cortex_cli::exit_codes::{CanonicalExitCode, POLICY_TAMPER_DETECTED};
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

fn cortex_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cortex"))
}

fn short_tmp_root(tag: &str) -> PathBuf {
    let nonce = cortex_cli::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let root = PathBuf::from(format!("/tmp/cx-{tag}-{}-{}", std::process::id(), &nonce[..8]));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("mkdir tmp root");
    root
}

struct DaemonCleanupGuard {
    socket_path: PathBuf,
    root: PathBuf,
}

impl Drop for DaemonCleanupGuard {
    fn drop(&mut self) {
        let _ = stop_detached_daemon_verified(&self.socket_path, None);
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn default_detach_args(socket: PathBuf) -> ServeArgs {
    ServeArgs {
        socket: Some(socket),
        launchd_socket: None,
        systemd_notify: false,
        db: None,
        code_db: None,
        workers: Some(1),
        compute_threads: Some(1),
        verify_local_endpoint: false,
        detach: true,
        stop: false,
        replace: false,
        json: false,
    }
}

fn poisoned_env_for(home: &Path) -> Vec<(OsString, OsString)> {
    vec![
        (OsString::from("HOME"), home.as_os_str().to_os_string()),
        (
            OsString::from("PATH"),
            std::env::var_os("PATH").unwrap_or_else(|| OsString::from("/usr/bin:/bin")),
        ),
        (
            OsString::from("CORTEX_EMBEDDER"),
            OsString::from("deterministic"),
        ),
        (
            OsString::from("CORTEX_EGRESS_MODE"),
            OsString::from("strictly_local"),
        ),
        (
            OsString::from("CORTEX_DISABLE_LOCAL_METRICS"),
            OsString::from("1"),
        ),
        (
            OsString::from("CORTEX_ORIGIN_TRACE_ID"),
            OsString::from("must-not-leak-trace"),
        ),
        (
            OsString::from("DYLD_INSERT_LIBRARIES"),
            OsString::from("/tmp/must-not-leak.dylib"),
        ),
        (
            OsString::from("LD_PRELOAD"),
            OsString::from("/tmp/must-not-leak.so"),
        ),
        (
            OsString::from("ANTHROPIC_API_KEY"),
            OsString::from("sk-ant-must-not-leak"),
        ),
        (
            OsString::from("HTTPS_PROXY"),
            OsString::from("http://127.0.0.1:9999"),
        ),
    ]
}

#[test]
fn serve_detach_and_stop_cli_enforce_flags_headless_tty_subagent_and_tamper_gates() {
    let root = short_tmp_root("detach-gates");
    let ch = root.join("ch");
    let home = root.join("home");
    fs::create_dir_all(&ch).expect("mkdir ch");
    fs::create_dir_all(&home).expect("mkdir home");

    // 1. Mutually exclusive and invalid flag combinations fail fast with EXIT 64.
    let bad_flag_sets: &[&[&str]] = &[
        &["serve", "--detach", "--stop"],
        &["serve", "--replace"],
        &["serve", "--json"],
        &["serve", "--detach", "--systemd-notify"],
        &["serve", "--detach", "--launchd-socket", "Listeners"],
        &["serve", "--stop", "--db", "/tmp/unused.sqlite"],
        &["serve", "--stop", "--workers", "4"],
        &["serve", "--detach", "--workers", "0"],
        &["serve", "--stop", "--verify-local-endpoint"],
    ];
    for args in bad_flag_sets {
        let out = Command::new(cortex_bin())
            .args(*args)
            .env("HOME", &home)
            .env("CORTEX_HOME", &ch)
            .env_remove("CORTEX_ORIGIN_TRACE_ID")
            .output()
            .expect("run invalid serve flags");
        assert_eq!(
            out.status.code(),
            Some(CanonicalExitCode::ShallowRepoOrUsage.code() as i32),
            "expected EXIT 64 for `{args:?}`, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. Subagent trace ID fails closed with EXIT 78 on both --detach and --stop.
    for args in [&["serve", "--detach"][..], &["serve", "--stop"][..]] {
        let out = Command::new(cortex_bin())
            .args(args)
            .env("HOME", &home)
            .env("CORTEX_HOME", &ch)
            .env("CORTEX_ORIGIN_TRACE_ID", "subagent-detach-guard")
            .output()
            .expect("run subagent serve detach/stop");
        assert_eq!(
            out.status.code(),
            Some(POLICY_TAMPER_DETECTED as i32),
            "expected EXIT 78 for subagent `{args:?}`, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 3. True headless no-TTY invocation (without CORTEX_ORIGIN_TRACE_ID) fails closed with EXIT 78
    //    before probing any filesystem path or daemon state.
    for args in [&["serve", "--detach"][..], &["serve", "--stop"][..]] {
        let mut cmd = Command::new(cortex_bin());
        cmd.args(args)
            .env("HOME", &home)
            .env("CORTEX_HOME", &ch)
            .env_remove("CORTEX_ORIGIN_TRACE_ID");
        let out = pty_helper::run_headless_no_tty(&mut cmd);
        assert_eq!(
            out.status.code(),
            Some(POLICY_TAMPER_DETECTED as i32),
            "headless `{args:?}` must fail closed with EXIT 78, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 4. Direct symlink & regular-file tamper tests on `spawn_detached_daemon_verified` and
    //    `stop_detached_daemon_verified` (exercising tamper guards directly without subagent mask).
    let decoy = root.join("decoy.file");
    fs::write(&decoy, b"not-a-socket").expect("write decoy");
    let sym_sock = root.join("sym.sock");
    std::os::unix::fs::symlink(&decoy, &sym_sock).expect("symlink sock");
    let sym_home = root.join("sym-home");
    std::os::unix::fs::symlink(&ch, &sym_home).expect("symlink home");
    let sym_db = root.join("sym.sqlite");
    std::os::unix::fs::symlink(&decoy, &sym_db).expect("symlink db");
    let env = poisoned_env_for(&home);

    for bad_sock in [&decoy, &sym_sock] {
        let args = default_detach_args(bad_sock.clone());
        let err = spawn_detached_daemon_verified(&args, &ch, bad_sock, &cortex_bin(), &env, false)
            .expect_err("bad socket must fail closed");
        assert!(err.contains("POLICY_TAMPER_DETECTED"), "err={err}");

        let stop_err = stop_detached_daemon_verified(bad_sock, None)
            .expect_err("stop on bad socket must fail closed");
        assert!(stop_err.contains("POLICY_TAMPER_DETECTED"), "err={stop_err}");
    }

    let ok_sock = ch.join("run/daemon.sock");
    let sym_home_err = spawn_detached_daemon_verified(
        &default_detach_args(ok_sock.clone()),
        &sym_home,
        &ok_sock,
        &cortex_bin(),
        &env,
        false,
    )
    .expect_err("symlinked cortex_home must fail closed");
    assert!(
        sym_home_err.contains("POLICY_TAMPER_DETECTED"),
        "err={sym_home_err}"
    );

    let mut sym_db_args = default_detach_args(ok_sock.clone());
    sym_db_args.db = Some(sym_db.clone());
    let sym_db_err =
        spawn_detached_daemon_verified(&sym_db_args, &ch, &ok_sock, &cortex_bin(), &env, false)
            .expect_err("symlinked --db must fail closed");
    assert!(
        sym_db_err.contains("POLICY_TAMPER_DETECTED"),
        "err={sym_db_err}"
    );

    let mut world_tmp_db_args = default_detach_args(ok_sock.clone());
    world_tmp_db_args.db = Some(PathBuf::from("/tmp/cortex-world-tmp-refuse.sqlite"));
    let world_err = spawn_detached_daemon_verified(
        &world_tmp_db_args,
        &ch,
        &ok_sock,
        &cortex_bin(),
        &env,
        false,
    )
    .expect_err("DB directly inside /tmp must fail closed");
    assert!(
        world_err.contains("POLICY_TAMPER_DETECTED"),
        "err={world_err}"
    );

    // 5. `cortex service start|stop|restart --dry-run --socket <symlink-or-regular-file>` -> EXIT 78.
    for action in ["start", "stop", "restart"] {
        for bad_sock in [&decoy, &sym_sock] {
            let out = Command::new(cortex_bin())
                .args(["service", action, "--dry-run", "--cortex-home"])
                .arg(&ch)
                .args(["--socket"])
                .arg(bad_sock)
                .env("HOME", &home)
                .env_remove("CORTEX_ORIGIN_TRACE_ID")
                .output()
                .expect("run service dry-run with bad socket");
            assert_eq!(
                out.status.code(),
                Some(POLICY_TAMPER_DETECTED as i32),
                "service {action} --dry-run --socket {} must fail closed with EXIT 78, stderr={}",
                bad_sock.display(),
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn detached_daemon_spawns_isolated_scrubbed_session_replaces_without_flock_race_and_stops() {
    let root = short_tmp_root("detach-e2e");
    let ch = root.join("ch");
    let home = root.join("home");
    let sock = ch.join("run/daemon.sock");
    let custom_db = root.join("custom-db/cortex.sqlite");
    fs::create_dir_all(&home).expect("mkdir home");
    let _guard = DaemonCleanupGuard {
        socket_path: sock.clone(),
        root: root.clone(),
    };

    let mut args = default_detach_args(sock.clone());
    args.db = Some(custom_db.clone());
    let poisoned_env = poisoned_env_for(&home);

    let started = spawn_detached_daemon_verified(
        &args,
        &ch,
        &sock,
        &cortex_bin(),
        &poisoned_env,
        false,
    )
    .expect("spawn detached cortex serve");
    assert!(started.daemon_listening);
    assert!(started.pid > 1);
    assert!(!started.replaced_previous);

    // 1. Verify kernel-authenticated UDS listener PID matches spawned child.
    let live_peer = probe_socket_peer_identity(&sock).expect("live detached peer identity");
    assert_eq!(live_peer.pid, started.pid);

    // 2. Verify POSIX session detachment (`setsid`: sid == pid, no controlling TTY) and 0700/0600 modes.
    let proc_info = cortex_sys::proc::read_proc_info(started.pid).expect("read child proc_info");
    assert_eq!(
        proc_info.sid, started.pid,
        "detached daemon must be its own session leader"
    );
    assert!(
        !proc_info.has_controlling_tty,
        "detached daemon must have no controlling TTY"
    );
    assert_eq!(
        fs::metadata(ch.join("run"))
            .expect("stat run dir")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(custom_db.parent().unwrap())
            .expect("stat custom db parent dir")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&started.stdout_log)
            .expect("stat stdout log")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&started.stderr_log)
            .expect("stat stderr log")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    // 3. Verify OS process environment contains zero leaked secrets, egress overrides, linker
    //    overrides, or origin trace IDs.
    let child_env =
        cortex_sys::proc::read_proc_environ(started.pid, 256 * 1024).expect("read child environ");
    for forbidden in [
        "CORTEX_EGRESS_MODE",
        "CORTEX_ORIGIN_TRACE_ID",
        "DYLD_INSERT_LIBRARIES",
        "LD_PRELOAD",
        "ANTHROPIC_API_KEY",
        "HTTPS_PROXY",
    ] {
        assert!(
            !child_env.iter().any(|(k, _)| k == forbidden),
            "forbidden env `{forbidden}` leaked into detached daemon: {child_env:?}"
        );
    }
    assert!(
        child_env
            .iter()
            .any(|(k, v)| k == "CORTEX_HOME" && Path::new(v) == ch.as_path()),
        "CORTEX_HOME missing in detached daemon env"
    );

    // 4. Attempting to spawn a second detached daemon on the same live socket fails fast.
    let dup_err = spawn_detached_daemon_verified(
        &args,
        &ch,
        &sock,
        &cortex_bin(),
        &poisoned_env,
        false,
    )
    .expect_err("duplicate detached spawn must refuse active socket");
    assert!(
        dup_err.contains("already listening"),
        "expected already listening error, got: {dup_err}"
    );

    // 5. Preflight rejects invalid `--db` BEFORE `--replace` would stop the live daemon.
    let mut bad_replace_args = args.clone();
    bad_replace_args.replace = true;
    bad_replace_args.db = Some(PathBuf::from("../escape.sqlite"));
    let preflight_err = preflight_validate_detach_paths(
        &bad_replace_args,
        &ch,
        &sock,
        &std::env::current_dir().expect("cwd"),
    )
    .expect_err("invalid --db must fail preflight before stopping active daemon");
    assert!(
        preflight_err.contains("POLICY_TAMPER_DETECTED"),
        "err={preflight_err}"
    );
    assert_eq!(
        probe_socket_peer_identity(&sock).map(|p| p.pid),
        Some(started.pid),
        "live daemon must remain undisturbed when preflight fails"
    );

    // 6. Simulate `--detach --replace`: stop first daemon (waiting for full process exit + flock
    //    release) and immediately spawn replacement without hitting `AddrInUse` lock contention.
    let stopped_first =
        stop_detached_daemon_verified(&sock, None).expect("stop first detached daemon cleanly");
    assert!(stopped_first.was_running);
    assert!(!stopped_first.daemon_listening);
    assert_eq!(stopped_first.stopped_pid, Some(started.pid));
    assert_eq!(stopped_first.method, "verified_peer_sigterm");

    let replaced = spawn_detached_daemon_verified(
        &args,
        &ch,
        &sock,
        &cortex_bin(),
        &poisoned_env,
        true,
    )
    .expect("replacement detached spawn must succeed immediately with zero flock race");
    assert!(replaced.daemon_listening);
    assert!(replaced.replaced_previous);
    assert_ne!(replaced.pid, started.pid);
    assert_eq!(
        probe_socket_peer_identity(&sock).map(|p| p.pid),
        Some(replaced.pid)
    );

    // 7. Stop replacement daemon cleanly and verify idempotent second stop.
    let stopped_second =
        stop_detached_daemon_verified(&sock, None).expect("stop replacement daemon cleanly");
    assert!(stopped_second.was_running);
    assert!(!stopped_second.daemon_listening);
    assert_eq!(stopped_second.stopped_pid, Some(replaced.pid));
    assert_eq!(probe_socket_peer_identity(&sock), None);

    let stopped_again =
        stop_detached_daemon_verified(&sock, None).expect("idempotent second stop");
    assert!(!stopped_again.was_running);
    assert!(!stopped_again.daemon_listening);
    assert_eq!(stopped_again.method, "already_stopped");

    // 8. Relative path end-to-end: spawn & stop with relative `cortex_home`, `socket`, and `--db`
    //    (resolved once against caller CWD before child switches CWD to `cortex_home`).
    let rel_base = Path::new("rel-ch");
    let rel_sock = Path::new("rel-ch/run/rel.sock");
    let rel_db = Path::new("rel-db/rel.sqlite");
    let abs_rel_sock = root.join(rel_sock);
    let _rel_guard = DaemonCleanupGuard {
        socket_path: abs_rel_sock.clone(),
        root: root.join("rel-ch"),
    };
    let mut rel_args = default_detach_args(rel_sock.to_path_buf());
    rel_args.db = Some(rel_db.to_path_buf());
    let rel_started = spawn_detached_daemon_verified_in_cwd(
        &rel_args,
        rel_base,
        rel_sock,
        &cortex_bin(),
        &poisoned_env,
        false,
        &root,
    )
    .expect("spawn detached daemon with relative paths");
    assert!(rel_started.daemon_listening);
    assert!(rel_started.socket_path.is_absolute());
    assert!(rel_started.cortex_home.is_absolute());
    assert_eq!(rel_started.socket_path, abs_rel_sock);
    assert!(
        root.join(rel_db).exists(),
        "relative --db must resolve against caller cwd, not child cortex_home"
    );
    assert!(
        !root.join("rel-ch").join(rel_db).exists(),
        "relative --db must not be created nested inside child cortex_home"
    );
    let rel_stopped = stop_detached_daemon_verified_in_cwd(rel_sock, None, &root)
        .expect("stop relative-path detached daemon");
    assert!(rel_stopped.was_running);
    assert!(!rel_stopped.daemon_listening);
    assert_eq!(rel_stopped.stopped_pid, Some(rel_started.pid));
}
