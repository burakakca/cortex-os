//! Release 3B Wave 1C (`v3.10.0`) integration tests covering:
//! 1. `cortex upgrade --restart-service` (`--dry-run`, `--adopt --restart-service` `EXIT 64`,
//!    macOS plist + Linux systemd unit-binary inspection & mismatch warning, symlink tamper
//!    refusal, standalone daemon pre-PIN refusal, live UDS `HELLO` mismatch probe, and
//!    success-only restart gating).
//! 2. `CORTEX_EMBEDDER=auto|neural|deterministic` single SSOT (CLI wins over env, invalid env
//!    `EXIT 64`, `HELLO` known-prefix acceptance + bogus rejection, `HelloAck.active_model_id`
//!    and `DaemonStatusResponse.embedder_mode`, DB-thrash guard, `cortex_meta` model ID alignment,
//!    and `cortex status` / `cortex doctor` `"passive U-Gate disabled (non-neural)"` with `0` ML inits).

#![forbid(unsafe_code)]

use cortex_cli::commands::common::check_local_cli_embedder_db_thrash;
use cortex_cli::commands::daemon::{build_status_json_value, format_status_embedder_line};
use cortex_cli::commands::service_cmd::{
    ServicePlatform, build_service_units, inspect_installed_service_bin,
    parse_macos_plist_program_bin, parse_systemd_exec_start_bin, render_linux_systemd_units,
    render_macos_launchd_plist, service_unit_bin_differs_from_current,
};
use cortex_cli::commands::service_lifecycle::{
    classify_hello_mismatch_code, probe_daemon_hello_mismatch,
};
use cortex_cli::commands::upgrade_cmd::{
    inspect_upgrade_restart_plan, should_restart_service_after_upgrade,
    validate_upgrade_restart_pre_pin,
};
use cortex_cli::exit_codes::{CanonicalExitCode, EXIT_OK};
use cortex_cli::ipc::{
    ClientConnectOptions, DaemonStatusResponse, HelloFrame, IpcClient, PROTOCOL_VERSION,
    SCHEMA_VERSION, bind_unix_socket_0600, compute_binary_build_hash,
};
use cortex_cli::neural_embed::artifacts::detect_expected_local_model_id_for_mode;
use cortex_cli::neural_embed::{
    EmbedderSelectionMode, PASSIVE_UGATE_DISABLED_NOTICE, is_known_cortex_model_id,
    is_neural_e5_model_id, passive_ugate_notice_for_model_id,
    resolve_embedder_selection_mode_from_raw,
};
use cortex_cli::runtime_init::build_tokio_runtime;
use cortex_cli::serve::{
    CortexCoreBackend, DaemonConfig, DaemonState, serve_with_listener, validate_hello_frame,
};
use cortex_cli::upgrade::{UpgradeError, WorkspaceDriftStatus};
use cortex_core::{
    CortexEngine, DeterministicEmbedder, MODEL_ID_CANDLE_F16, MODEL_ID_DETERMINISTIC,
    MODEL_ID_ORT_QINT8, MODEL_ID_PREAD_TABLE, MODEL_ID_TRACT_QINT8, active_quant_profile_id,
};
use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

fn cortex_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cortex"))
}

fn short_tmp_root(tag: &str) -> PathBuf {
    let nonce = cortex_cli::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let root = PathBuf::from(format!("/tmp/cx-{tag}-{}-{}", std::process::id(), &nonce[..8]));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("mkdir root");
    root
}

fn init_git_repo(dir: &Path) {
    fs::create_dir_all(dir).expect("mkdir repo");
    assert!(
        Command::new("git")
            .current_dir(dir)
            .args(["init", "-q"])
            .status()
            .expect("git init")
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(dir)
            .args(["config", "user.email", "test@cortex.local"])
            .status()
            .expect("git config email")
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(dir)
            .args(["config", "user.name", "Cortex Test"])
            .status()
            .expect("git config name")
            .success()
    );
    fs::write(dir.join("README.md"), "# test\n").expect("write readme");
    assert!(
        Command::new("git")
            .current_dir(dir)
            .args(["add", "README.md"])
            .status()
            .expect("git add")
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(dir)
            .args(["commit", "-q", "-m", "init"])
            .status()
            .expect("git commit")
            .success()
    );
}

fn wait_for_uds_ready(sock: &Path) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if std::os::unix::net::UnixStream::connect(sock).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    panic!("daemon socket `{}` never became ready", sock.display());
}

#[test]
fn upgrade_restart_service_flag_and_dry_run_matrix() {
    let root = short_tmp_root("v310-dry");
    let ws = root.join("ws");
    let ch = root.join("ch");
    let home = root.join("home");
    let sock = ch.join("run/daemon.sock");
    init_git_repo(&ws);
    fs::create_dir_all(&ch).expect("mkdir ch");
    fs::create_dir_all(&home).expect("mkdir home");
    fs::set_permissions(&ch, fs::Permissions::from_mode(0o700)).expect("chmod ch");

    // 1. `--adopt --restart-service` rejected fast with EXIT 64 (`ShallowRepoOrUsage`).
    let adopt_clash = Command::new(cortex_bin())
        .args(["upgrade", "--adopt", "--restart-service", "--dry-run", "--workspace"])
        .arg(&ws)
        .args(["--cortex-home"])
        .arg(&ch)
        .env("HOME", &home)
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .output()
        .expect("run upgrade --adopt --restart-service");
    assert_eq!(
        adopt_clash.status.code(),
        Some(CanonicalExitCode::ShallowRepoOrUsage.code() as i32),
        "stderr={}",
        String::from_utf8_lossy(&adopt_clash.stderr)
    );
    assert!(String::from_utf8_lossy(&adopt_clash.stderr).contains("--restart-service"));

    // 2. Subagent shell is still blocked with EXIT 78 on `--restart-service --dry-run`.
    let sub_dry = Command::new(cortex_bin())
        .args(["upgrade", "--dry-run", "--restart-service", "--workspace"])
        .arg(&ws)
        .args(["--cortex-home"])
        .arg(&ch)
        .env("HOME", &home)
        .env("CORTEX_ORIGIN_TRACE_ID", "agent-sub-310")
        .output()
        .expect("run subagent upgrade --restart-service --dry-run");
    assert_eq!(
        sub_dry.status.code(),
        Some(CanonicalExitCode::PolicyTamperDetected.code() as i32)
    );

    // 3. `--dry-run --restart-service --json` with no installed service writes 0 files and emits plan.
    let dry_no_svc = Command::new(cortex_bin())
        .args(["upgrade", "--dry-run", "--restart-service", "--json", "--workspace"])
        .arg(&ws)
        .args(["--cortex-home"])
        .arg(&ch)
        .args(["--socket"])
        .arg(&sock)
        .env("HOME", &home)
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .output()
        .expect("run upgrade --dry-run --restart-service --json");
    assert_eq!(
        dry_no_svc.status.code(),
        Some(EXIT_OK as i32),
        "stderr={}",
        String::from_utf8_lossy(&dry_no_svc.stderr)
    );
    let parsed: Value = serde_json::from_slice(&dry_no_svc.stdout).expect("valid dry-run json");
    assert_eq!(parsed["restart_service"]["enabled"], true);
    assert_eq!(parsed["restart_service"]["service_installed"], false);
    assert_eq!(parsed["restart_service"]["daemon_listening"], false);
    assert_eq!(parsed["restart_service"]["standalone_daemon_detected"], false);
    assert_eq!(parsed["restart_service"]["unit_bin_mismatch"], false);

    // 4. Installed OS unit pointing to a DIFFERENT binary path surfaces `unit_bin_mismatch=true`.
    let platform = ServicePlatform::current();
    let old_bin = root.join("old-bin/cortex");
    let units = build_service_units(platform, &home, &old_bin, &ch, &sock);
    for u in &units {
        if let Some(parent) = u.path.parent() {
            fs::create_dir_all(parent).expect("mkdir unit parent");
        }
        fs::write(&u.path, &u.content).expect("write service unit");
    }
    let dry_mismatch = Command::new(cortex_bin())
        .args(["upgrade", "--dry-run", "--restart-service", "--json", "--workspace"])
        .arg(&ws)
        .args(["--cortex-home"])
        .arg(&ch)
        .args(["--socket"])
        .arg(&sock)
        .env("HOME", &home)
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .output()
        .expect("run dry-run with unit mismatch");
    assert_eq!(
        dry_mismatch.status.code(),
        Some(EXIT_OK as i32),
        "stderr={}",
        String::from_utf8_lossy(&dry_mismatch.stderr)
    );
    let parsed_mm: Value =
        serde_json::from_slice(&dry_mismatch.stdout).expect("valid mismatch json");
    assert_eq!(parsed_mm["restart_service"]["service_installed"], true);
    assert_eq!(parsed_mm["restart_service"]["unit_bin_mismatch"], true);
    let warn = parsed_mm["restart_service"]["unit_bin_warning"]
        .as_str()
        .unwrap_or("");
    assert!(warn.contains("cortex service install"), "warn={warn}");

    // 5. Symlinked unit file fails closed with `POLICY_TAMPER_DETECTED` (`EXIT 78`).
    let first_unit = &units[0].path;
    let decoy = root.join("decoy.unit");
    fs::write(&decoy, "decoy").expect("write decoy");
    fs::remove_file(first_unit).expect("rm unit");
    std::os::unix::fs::symlink(&decoy, first_unit).expect("symlink unit");
    let sym_out = Command::new(cortex_bin())
        .args(["upgrade", "--dry-run", "--restart-service", "--workspace"])
        .arg(&ws)
        .args(["--cortex-home"])
        .arg(&ch)
        .args(["--socket"])
        .arg(&sock)
        .env("HOME", &home)
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .output()
        .expect("run dry-run with symlinked unit");
    assert_eq!(
        sym_out.status.code(),
        Some(CanonicalExitCode::PolicyTamperDetected.code() as i32),
        "stderr={}",
        String::from_utf8_lossy(&sym_out.stderr)
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn upgrade_restart_service_unit_parsers_standalone_hello_and_rollback_policy() {
    let root = short_tmp_root("v310-svc");
    let ws = root.join("ws");
    let ch = root.join("ch");
    let home = root.join("home");
    init_git_repo(&ws);
    fs::create_dir_all(&ch).expect("mkdir ch");
    fs::create_dir_all(&home).expect("mkdir home");

    // 1. macOS launchd plist parser (rendered + XML entities + malformed).
    let mac_bin = Path::new("/opt/My & Tools/cortex");
    let plist_xml = render_macos_launchd_plist(mac_bin, &ch, &ch.join("run/daemon.sock"));
    assert_eq!(
        parse_macos_plist_program_bin(&plist_xml),
        Some(mac_bin.to_path_buf())
    );
    assert_eq!(parse_macos_plist_program_bin("<plist></plist>"), None);

    // 2. Linux systemd unit parser (rendered + quoted spaces + prefixes + reset lines).
    let lin_bin = Path::new("/usr/local/bin/cortex");
    let (_sock_u, svc_u) = render_linux_systemd_units(lin_bin, &ch, &ch.join("run/daemon.sock"));
    assert_eq!(
        parse_systemd_exec_start_bin(&svc_u),
        Some(lin_bin.to_path_buf())
    );
    let quoted_unit = "\
[Service]
# comment
ExecStart=
ExecStart=-\"/opt/my tools/cortex\" serve --systemd-notify
";
    assert_eq!(
        parse_systemd_exec_start_bin(quoted_unit),
        Some(PathBuf::from("/opt/my tools/cortex"))
    );

    // 3. `inspect_installed_service_bin` rejects oversized (> 64 KiB) unit file & checks mismatch.
    let huge_plist = root.join("huge.plist");
    fs::write(&huge_plist, vec![b'a'; 70 * 1024]).expect("write huge plist");
    let huge_err = inspect_installed_service_bin(ServicePlatform::MacOsLaunchd, &[huge_plist])
        .expect_err("oversized unit must fail closed");
    assert!(huge_err.contains("POLICY_TAMPER_DETECTED"), "err={huge_err}");
    assert!(service_unit_bin_differs_from_current(
        Path::new("/usr/local/bin/cortex-old"),
        Path::new("/usr/local/bin/cortex-new"),
    ));
    assert!(!service_unit_bin_differs_from_current(
        Path::new("/usr/local/bin/cortex"),
        Path::new("/usr/local/bin/cortex"),
    ));

    // 4. `classify_hello_mismatch_code` + live UDS `probe_daemon_hello_mismatch` (`BUILD_HASH_MISMATCH` & `VERSION_MISMATCH`).
    assert_eq!(
        classify_hello_mismatch_code("HELLO rejected (BUILD_HASH_MISMATCH): digest mismatch"),
        Some("BUILD_HASH_MISMATCH".to_string())
    );
    assert_eq!(
        classify_hello_mismatch_code("HELLO rejected (VERSION_MISMATCH): old daemon"),
        Some("VERSION_MISMATCH".to_string())
    );
    assert_eq!(
        classify_hello_mismatch_code("HELLO rejected (SCHEMA_VERSION_MISMATCH): v2 vs v3"),
        Some("SCHEMA_VERSION_MISMATCH".to_string())
    );
    assert_eq!(classify_hello_mismatch_code("WS_CAP_TOKEN_INVALID"), None);

    let sock = root.join("probe.sock");
    let db_path = root.join("probe.sqlite");
    let det_engine = Arc::new(
        CortexEngine::open_with_embedder(
            &db_path,
            None,
            None,
            None,
            2,
            Arc::new(DeterministicEmbedder::new(MODEL_ID_DETERMINISTIC)),
        )
        .expect("open det engine"),
    );
    let mismatched_state = Arc::new(DaemonState::with_cortex_engine(
        DaemonConfig {
            socket_path: sock.clone(),
            expected_build_hash: "0000000000000000000000000000000000000000000000000000000000000000"
                .to_string(),
            ..DaemonConfig::default()
        },
        det_engine,
    ));
    let rt = build_tokio_runtime(2).expect("rt");
    let listener = rt.block_on(async { bind_unix_socket_0600(&sock).expect("bind probe sock") });
    let st_bg = Arc::clone(&mismatched_state);
    let srv_handle = std::thread::spawn(move || {
        rt.block_on(async move {
            let _ = serve_with_listener(listener, st_bg).await;
        });
    });
    wait_for_uds_ready(&sock);

    let probe = probe_daemon_hello_mismatch(&sock, &ws);
    assert!(probe.daemon_listening);
    assert!(!probe.hello_ok);
    assert_eq!(
        probe.mismatch_code.as_deref(),
        Some("BUILD_HASH_MISMATCH"),
        "probe={probe:?}"
    );
    mismatched_state.shutdown_flag.store(true, Ordering::SeqCst);
    srv_handle.join().expect("probe server stopped");
    let _ = fs::remove_file(&sock);

    // 5. Standalone daemon without installed service unit fails fast BEFORE `/dev/tty` PIN.
    let standalone_sock = root.join("standalone.sock");
    let _standalone_listener = UnixListener::bind(&standalone_sock).expect("bind standalone sock");
    let plan = inspect_upgrade_restart_plan(
        ServicePlatform::current(),
        &home,
        &ch,
        &standalone_sock,
        &ws,
        false,
        None,
    )
    .expect("inspect restart plan");
    assert!(plan.daemon_listening);
    assert!(!plan.service_installed);
    assert!(plan.standalone_daemon_detected);
    let pre_err = validate_upgrade_restart_pre_pin(&plan, &standalone_sock)
        .expect_err("standalone daemon must fail fast before PIN");
    assert!(matches!(pre_err, UpgradeError::DaemonActive(_)));
    assert!(pre_err.to_string().contains("standalone"));

    let cli_standalone = Command::new(cortex_bin())
        .args(["upgrade", "--restart-service", "--workspace"])
        .arg(&ws)
        .args(["--cortex-home"])
        .arg(&ch)
        .args(["--socket"])
        .arg(&standalone_sock)
        .env("HOME", &home)
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .output()
        .expect("run mutating upgrade --restart-service against standalone daemon");
    assert_eq!(
        cli_standalone.status.code(),
        Some(CanonicalExitCode::IpcProtocolError.code() as i32),
        "expected fail-fast BEFORE TTY PIN; stderr={}",
        String::from_utf8_lossy(&cli_standalone.stderr)
    );
    assert!(String::from_utf8_lossy(&cli_standalone.stderr).contains("standalone"));

    // 6. Restart-after-upgrade policy: ONLY restart if we stopped the service AND apply/rollback succeeded.
    assert!(should_restart_service_after_upgrade(true, true));
    assert!(!should_restart_service_after_upgrade(true, false));
    assert!(!should_restart_service_after_upgrade(false, true));
    assert!(!should_restart_service_after_upgrade(false, false));

    let _ = fs::remove_dir_all(&root);
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn cortex_embedder_ssot_precedence_hello_and_db_thrash_guard() {
    let root = short_tmp_root("v310-emb");
    let ws = root.join("ws");
    let ch = root.join("ch");
    init_git_repo(&ws);
    fs::create_dir_all(&ch).expect("mkdir ch");
    let _ = cortex_core::ipc_auth::ensure_ws_cap_token(&ws).expect("ws_cap");

    // 1. SSOT resolution precedence: explicit CLI > CORTEX_EMBEDDER > Auto.
    assert_eq!(
        resolve_embedder_selection_mode_from_raw(
            Some(EmbedderSelectionMode::Deterministic),
            Some("neural")
        )
        .unwrap(),
        EmbedderSelectionMode::Deterministic
    );
    assert_eq!(
        resolve_embedder_selection_mode_from_raw(
            Some(EmbedderSelectionMode::Neural),
            Some("invalid-env-value")
        )
        .unwrap(),
        EmbedderSelectionMode::Neural
    );
    assert_eq!(
        resolve_embedder_selection_mode_from_raw(None, None).unwrap(),
        EmbedderSelectionMode::Auto
    );
    assert_eq!(
        resolve_embedder_selection_mode_from_raw(None, Some("   ")).unwrap(),
        EmbedderSelectionMode::Auto
    );
    assert_eq!(
        resolve_embedder_selection_mode_from_raw(None, Some("DeTeRmInIsTiC")).unwrap(),
        EmbedderSelectionMode::Deterministic
    );
    assert_eq!(
        resolve_embedder_selection_mode_from_raw(None, Some("NEURAL")).unwrap(),
        EmbedderSelectionMode::Neural
    );
    let bad_env = resolve_embedder_selection_mode_from_raw(None, Some("quantum"))
        .expect_err("invalid CORTEX_EMBEDDER must fail");
    assert!(bad_env.contains("CORTEX_EMBEDDER"), "err={bad_env}");

    // 2. Zero-I/O mode probe & known-model / neural predicates.
    assert_eq!(
        detect_expected_local_model_id_for_mode(&ch, EmbedderSelectionMode::Deterministic),
        MODEL_ID_DETERMINISTIC
    );
    assert_eq!(
        detect_expected_local_model_id_for_mode(&ch, EmbedderSelectionMode::Neural),
        active_quant_profile_id()
    );
    assert_eq!(
        detect_expected_local_model_id_for_mode(&ch, EmbedderSelectionMode::Auto),
        MODEL_ID_DETERMINISTIC
    );
    for known in [
        MODEL_ID_CANDLE_F16,
        MODEL_ID_ORT_QINT8,
        MODEL_ID_TRACT_QINT8,
        MODEL_ID_PREAD_TABLE,
        MODEL_ID_DETERMINISTIC,
        "multilingual-e5-small-v1-future-q4",
    ] {
        assert!(is_known_cortex_model_id(known), "should accept `{known}`");
    }
    for bogus in ["", "evil-model", "multilingual-e5-small-v1-", "multilingual-e5-small-v1-a b"] {
        assert!(!is_known_cortex_model_id(bogus), "should reject `{bogus}`");
    }
    assert!(is_neural_e5_model_id(MODEL_ID_CANDLE_F16));
    assert!(is_neural_e5_model_id(MODEL_ID_ORT_QINT8));
    assert!(is_neural_e5_model_id(MODEL_ID_TRACT_QINT8));
    assert!(!is_neural_e5_model_id(MODEL_ID_PREAD_TABLE));
    assert!(!is_neural_e5_model_id(MODEL_ID_DETERMINISTIC));
    assert_eq!(
        passive_ugate_notice_for_model_id(MODEL_ID_DETERMINISTIC),
        Some(PASSIVE_UGATE_DISABLED_NOTICE)
    );
    assert_eq!(passive_ugate_notice_for_model_id(MODEL_ID_CANDLE_F16), None);

    // 3. `HELLO` known-prefix acceptance + bogus rejection + `HelloAck.active_model_id` + `DaemonStatusResponse.embedder_mode`.
    let db_path = root.join("daemon.sqlite");
    let sock = root.join("daemon.sock");
    let engine = Arc::new(
        CortexEngine::open_with_embedder(
            &db_path,
            None,
            None,
            None,
            2,
            Arc::new(DeterministicEmbedder::new(MODEL_ID_DETERMINISTIC)),
        )
        .expect("open deterministic engine"),
    );
    // Verify `cortex_meta` records `MODEL_ID_DETERMINISTIC` (aligned with `outbox_cmd` fix).
    {
        let conn = engine.cortex_pool().acquire().expect("conn");
        let meta = cortex_core::db::read_cortex_meta(&conn).expect("meta");
        assert_eq!(meta.model_id, MODEL_ID_DETERMINISTIC);
    }
    let backend = Arc::new(
        CortexCoreBackend::new(Arc::clone(&engine))
            .with_cortex_home(&ch)
            .with_embedder_mode(EmbedderSelectionMode::Deterministic),
    );
    let state = Arc::new(DaemonState::new(
        DaemonConfig {
            socket_path: sock.clone(),
            ..DaemonConfig::default()
        },
        backend,
        Arc::new(cortex_core::ipc_auth::resolve_cortex_git_token_path),
    ));

    let (canon_ws, tok_path) =
        cortex_core::ipc_auth::resolve_cortex_git_token_path(&ws).expect("git token");
    let token = cortex_cli::ipc::read_ws_cap_token_file(&tok_path).expect("read token");
    let make_hello = |model_id: &str| HelloFrame {
        version: PROTOCOL_VERSION.to_string(),
        build_hash: compute_binary_build_hash().to_string(),
        schema_version: SCHEMA_VERSION.to_string(),
        model_id: model_id.to_string(),
        canonical_workspace_root: canon_ws.to_string_lossy().into_owned(),
        ws_cap_token: token.clone(),
        egress_mode: Some("cloud_llm".to_string()),
        origin_trace_id: None,
    };

    // Daemon is deterministic, yet accepts neural / pread / deterministic known model IDs in HELLO.
    assert!(validate_hello_frame(&make_hello(MODEL_ID_CANDLE_F16), &state).is_ok());
    assert!(validate_hello_frame(&make_hello(MODEL_ID_ORT_QINT8), &state).is_ok());
    assert!(validate_hello_frame(&make_hello(MODEL_ID_PREAD_TABLE), &state).is_ok());
    assert!(validate_hello_frame(&make_hello(MODEL_ID_DETERMINISTIC), &state).is_ok());
    let (err_code, _) = validate_hello_frame(&make_hello("untrusted-bogus-model"), &state)
        .expect_err("bogus model_id must fail HELLO");
    assert_eq!(err_code, "MODEL_ID_MISMATCH");

    // Live UDS round-trip verifies `HelloAck.active_model_id` and `DaemonStatusResponse.embedder_mode`.
    let rt = build_tokio_runtime(2).expect("rt");
    let listener = rt.block_on(async { bind_unix_socket_0600(&sock).expect("bind") });
    let st_bg = Arc::clone(&state);
    let srv = std::thread::spawn(move || {
        rt.block_on(async move {
            let _ = serve_with_listener(listener, st_bg).await;
        });
    });
    wait_for_uds_ready(&sock);

    let cli_rt = build_tokio_runtime(1).expect("cli rt");
    let (ack_model, status_resp) = cli_rt.block_on(async {
        let mut client = IpcClient::connect(&ClientConnectOptions {
            socket_path: sock.clone(),
            workspace_dir: ws.clone(),
            requested_egress_mode: None,
            local_endpoint_verified: false,
            origin_trace_id: None,
            timeout: Duration::from_secs(2),
        })
        .await
        .expect("connect to deterministic daemon");
        let ack_model = client.hello_ack().active_model_id.clone();
        let st = client.status().await.expect("status rpc");
        (ack_model, st)
    });
    assert_eq!(ack_model.as_deref(), Some(MODEL_ID_DETERMINISTIC));
    assert_eq!(status_resp.model_id, MODEL_ID_DETERMINISTIC);
    assert_eq!(status_resp.embedder_mode.as_deref(), Some("deterministic"));

    state.shutdown_flag.store(true, Ordering::SeqCst);
    srv.join().expect("daemon exited");

    // 4. DB-thrash guard (`ADR-0006:74`).
    let thrash_err = check_local_cli_embedder_db_thrash(
        true,
        true,
        true,
        Some(MODEL_ID_CANDLE_F16),
        MODEL_ID_DETERMINISTIC,
        &sock,
    )
    .expect_err("must refuse default DB thrash while live daemon uses different model");
    assert!(thrash_err.contains("DB_THRASH_GUARD"), "err={thrash_err}");
    // Explicit `--db` (`is_default_db=false`), offline daemon, no env override, or matching model all pass.
    assert!(
        check_local_cli_embedder_db_thrash(
            false,
            true,
            true,
            Some(MODEL_ID_CANDLE_F16),
            MODEL_ID_DETERMINISTIC,
            &sock,
        )
        .is_ok()
    );
    assert!(
        check_local_cli_embedder_db_thrash(
            true,
            true,
            false,
            Some(MODEL_ID_CANDLE_F16),
            MODEL_ID_DETERMINISTIC,
            &sock,
        )
        .is_ok()
    );
    assert!(
        check_local_cli_embedder_db_thrash(
            true,
            false,
            true,
            Some(MODEL_ID_CANDLE_F16),
            MODEL_ID_DETERMINISTIC,
            &sock,
        )
        .is_ok()
    );
    assert!(
        check_local_cli_embedder_db_thrash(
            true,
            true,
            true,
            Some(MODEL_ID_DETERMINISTIC),
            MODEL_ID_DETERMINISTIC,
            &sock,
        )
        .is_ok()
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cortex_embedder_cli_exit64_and_doctor_status_ugate_visibility() {
    let root = short_tmp_root("v310-cli");
    let ws = root.join("ws");
    let ch = root.join("ch");
    init_git_repo(&ws);
    fs::create_dir_all(&ch).expect("mkdir ch");
    fs::set_permissions(&ch, fs::Permissions::from_mode(0o700)).expect("chmod ch");

    // 1. Invalid `CORTEX_EMBEDDER` fails with `EXIT 64` across CLI entrypoints.
    let exit64 = Some(CanonicalExitCode::ShallowRepoOrUsage.code() as i32);

    let eval_bad = Command::new(cortex_bin())
        .args(["eval"])
        .env("CORTEX_EMBEDDER", "bogus_mode")
        .output()
        .expect("run eval with invalid CORTEX_EMBEDDER");
    assert_eq!(eval_bad.status.code(), exit64);
    assert!(String::from_utf8_lossy(&eval_bad.stderr).contains("CORTEX_EMBEDDER"));

    let status_bad = Command::new(cortex_bin())
        .args(["status", "--workspace"])
        .arg(&ws)
        .env("CORTEX_EMBEDDER", "bogus_mode")
        .output()
        .expect("run status with invalid CORTEX_EMBEDDER");
    assert_eq!(status_bad.status.code(), exit64);

    let serve_bad = Command::new(cortex_bin())
        .args(["serve", "--socket"])
        .arg(root.join("never.sock"))
        .env("CORTEX_HOME", &ch)
        .env("CORTEX_EMBEDDER", "bogus_mode")
        .output()
        .expect("run serve with invalid CORTEX_EMBEDDER");
    assert_eq!(serve_bad.status.code(), exit64);

    let cons_bad = Command::new(cortex_bin())
        .args(["consolidate", "--workspace"])
        .arg(&ws)
        .args(["--db"])
        .arg(ch.join("cortex.sqlite"))
        .env("CORTEX_HOME", &ch)
        .env("CORTEX_EMBEDDER", "bogus_mode")
        .output()
        .expect("run consolidate with invalid CORTEX_EMBEDDER");
    assert_eq!(cons_bad.status.code(), exit64);
    assert!(String::from_utf8_lossy(&cons_bad.stderr).contains("CORTEX_EMBEDDER"));

    let doc_bad = Command::new(cortex_bin())
        .args(["doctor", "--workspace"])
        .arg(&ws)
        .args(["--cortex-home"])
        .arg(&ch)
        .arg("--json")
        .env("CORTEX_EMBEDDER", "bogus_mode")
        .output()
        .expect("run doctor with invalid CORTEX_EMBEDDER");
    assert_eq!(doc_bad.status.code(), exit64);
    let bad_doc_json: Value = serde_json::from_slice(&doc_bad.stdout).expect("doctor bad json");
    assert_eq!(bad_doc_json["heavy_inits"], 0);

    // 2. `cortex doctor` under `CORTEX_EMBEDDER=deterministic` stays zero-ML (`heavy_inits == 0`)
    //    and explicitly reports `"passive U-Gate disabled (non-neural)"` (`ADR-0008:63`).
    let doc_det_json_out = Command::new(cortex_bin())
        .args(["doctor", "--workspace"])
        .arg(&ws)
        .args(["--cortex-home"])
        .arg(&ch)
        .arg("--json")
        .env("CORTEX_EMBEDDER", "deterministic")
        .output()
        .expect("run doctor deterministic json");
    assert_eq!(
        doc_det_json_out.status.code(),
        Some(EXIT_OK as i32),
        "stderr={}",
        String::from_utf8_lossy(&doc_det_json_out.stderr)
    );
    let doc_json: Value = serde_json::from_slice(&doc_det_json_out.stdout).expect("doctor json");
    assert_eq!(doc_json["heavy_inits"], 0);
    assert_eq!(doc_json["embedder_mode"], "deterministic");
    assert_eq!(doc_json["effective_model_id"], MODEL_ID_DETERMINISTIC);
    assert_eq!(
        doc_json["passive_ugate_notice"],
        PASSIVE_UGATE_DISABLED_NOTICE
    );
    let doc05_detail = doc_json["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|c| c["id"] == "DOC-05")
        .and_then(|c| c["detail"].as_str())
        .unwrap_or("");
    assert!(
        doc05_detail.contains(PASSIVE_UGATE_DISABLED_NOTICE),
        "doc05_detail={doc05_detail}"
    );

    let doc_det_text = Command::new(cortex_bin())
        .args(["doctor", "--workspace"])
        .arg(&ws)
        .args(["--cortex-home"])
        .arg(&ch)
        .env("CORTEX_EMBEDDER", "deterministic")
        .output()
        .expect("run doctor deterministic text");
    assert_eq!(doc_det_text.status.code(), Some(EXIT_OK as i32));
    let doc_stdout = String::from_utf8_lossy(&doc_det_text.stdout);
    assert!(doc_stdout.contains("embedder_mode=deterministic"), "stdout={doc_stdout}");
    assert!(
        doc_stdout.contains(PASSIVE_UGATE_DISABLED_NOTICE),
        "stdout={doc_stdout}"
    );

    // 3. `cortex status` JSON + text visibility for non-neural vs neural (`ADR-0008:63`).
    let det_status = DaemonStatusResponse {
        version: "3.10.0".to_string(),
        build_version: "3.10.0".to_string(),
        git_sha: "abc1234".to_string(),
        protocol_version: PROTOCOL_VERSION.to_string(),
        schema_version: SCHEMA_VERSION.to_string(),
        model_id: MODEL_ID_DETERMINISTIC.to_string(),
        embedder_mode: Some("deterministic".to_string()),
        effective_egress_mode: "cloud_llm".to_string(),
        bound_namespace: "ws:test".to_string(),
        uptime_secs: 10,
        active_nodes: 2,
    };
    let det_json =
        build_status_json_value(&det_status, &WorkspaceDriftStatus::NotCortexWorkspace, &[]);
    assert_eq!(det_json["embedder_mode"], "deterministic");
    assert_eq!(det_json["effective_model_id"], MODEL_ID_DETERMINISTIC);
    assert_eq!(det_json["passive_ugate_active"], false);
    assert_eq!(det_json["passive_ugate_notice"], PASSIVE_UGATE_DISABLED_NOTICE);
    let det_line = format_status_embedder_line("deterministic", MODEL_ID_DETERMINISTIC);
    assert!(det_line.contains(PASSIVE_UGATE_DISABLED_NOTICE), "line={det_line}");

    let neural_status = DaemonStatusResponse {
        model_id: MODEL_ID_CANDLE_F16.to_string(),
        embedder_mode: Some("neural".to_string()),
        ..det_status
    };
    let neural_json =
        build_status_json_value(&neural_status, &WorkspaceDriftStatus::NotCortexWorkspace, &[]);
    assert_eq!(neural_json["passive_ugate_active"], true);
    assert!(neural_json.get("passive_ugate_notice").is_none());
    let neural_line = format_status_embedder_line("neural", MODEL_ID_CANDLE_F16);
    assert!(!neural_line.contains(PASSIVE_UGATE_DISABLED_NOTICE), "line={neural_line}");

    let _ = fs::remove_dir_all(&root);
}
