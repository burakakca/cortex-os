//! Read-only non-blocking UDS `HELLO` liveness, `build_hash`, and active embedder probe
//! for `DOC-04` (`DF-314-31`). Strictly `0` file writes and `800ms` bounded timeout.

#![forbid(unsafe_code)]

use crate::commands::service_lifecycle::classify_hello_mismatch_code;
use crate::ipc::{
    HelloFrame, IpcClient, PROTOCOL_VERSION, SCHEMA_VERSION, compute_binary_build_hash,
    read_ws_cap_token_file, resolve_client_egress_mode,
};
use crate::neural_embed::{artifacts::detect_expected_local_model_id, is_neural_e5_model_id};
use crate::runtime_init::{THREAD_STACK_BYTES, build_current_thread_tokio_runtime};
use cortex_core::MODEL_ID_DETERMINISTIC;
use std::{
    fs, io,
    os::unix::fs::FileTypeExt,
    path::{Path, PathBuf},
    time::Duration,
};

/// Bounded timeout for the read-only `DOC-04` UDS `HELLO` handshake probe.
pub(crate) const DAEMON_HELLO_PROBE_TIMEOUT: Duration = Duration::from_millis(800);

/// Algebraic outcome of probing a verified `0600` `daemon.sock` endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DaemonProbeOutcome {
    Live(Option<String>),
    UnauthenticatedLive,
    Mismatch(String),
    HandshakeNote(bool, String),
    StaleSocket,
    Timeout,
    SandboxEperm,
}

fn is_workspace_auth_rejection(msg: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "WS_CAP_TOKEN_",
        "GIT_TOKEN_RESOLVE_FAILED",
        "WORKSPACE_",
        "NAMESPACE_DERIVATION_FAILED",
    ];
    PREFIXES.iter().any(|p| msg.contains(p))
}

fn classify_handshake_error(err: &io::Error, unauth_fallback: bool) -> DaemonProbeOutcome {
    if matches!(
        err.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused | io::ErrorKind::NotConnected
    ) {
        return DaemonProbeOutcome::StaleSocket;
    }
    if crate::doctor::is_os_sandbox_eperm_io(err) {
        return DaemonProbeOutcome::SandboxEperm;
    }
    if err.kind() == io::ErrorKind::TimedOut {
        return DaemonProbeOutcome::Timeout;
    }
    let msg = err.to_string();
    let mismatch = classify_hello_mismatch_code(&msg).or_else(|| {
        msg.contains("MODEL_ID_MISMATCH")
            .then(|| "MODEL_ID_MISMATCH".into())
    });
    if let Some(code) = mismatch {
        return DaemonProbeOutcome::Mismatch(code);
    }
    if unauth_fallback && is_workspace_auth_rejection(&msg) {
        return DaemonProbeOutcome::UnauthenticatedLive;
    }
    let hash_ok = is_workspace_auth_rejection(&msg)
        || msg.contains("POLICY_TAMPER_DETECTED")
        || msg.contains("POLICY_EGRESS_DENIED");
    DaemonProbeOutcome::HandshakeNote(hash_ok, msg)
}

async fn probe_daemon_hello_async(
    socket_path: PathBuf,
    hello: HelloFrame,
    unauth_fallback: bool,
) -> DaemonProbeOutcome {
    match IpcClient::connect_with_custom_hello(&socket_path, hello, DAEMON_HELLO_PROBE_TIMEOUT)
        .await
    {
        Ok(client) => DaemonProbeOutcome::Live(client.hello_ack().active_model_id.clone()),
        Err(err) => classify_handshake_error(&err, unauth_fallback),
    }
}

/// Perform a strictly read-only UDS `HELLO` probe (`800ms` timeout, zero file writes).
pub(crate) fn probe_daemon_readonly(
    socket_path: &Path,
    workspace: &Path,
    cortex_home: &Path,
) -> DaemonProbeOutcome {
    let is_sock = fs::symlink_metadata(socket_path)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_socket());
    if !is_sock {
        return DaemonProbeOutcome::StaleSocket;
    }
    let ws_auth = cortex_core::ipc_auth::resolve_cortex_git_token_path(workspace)
        .ok()
        .and_then(|(root, tok_path)| read_ws_cap_token_file(&tok_path).ok().map(|t| (root, t)));
    let unauth_fallback = ws_auth.is_none();
    let (ws_root, ws_cap_token) =
        ws_auth.unwrap_or_else(|| (workspace.to_path_buf(), String::new()));
    let egress =
        resolve_client_egress_mode(std::env::var("CORTEX_EGRESS_MODE").ok().as_deref(), false);
    let hello = HelloFrame {
        version: PROTOCOL_VERSION.into(),
        build_hash: compute_binary_build_hash().into(),
        schema_version: SCHEMA_VERSION.into(),
        model_id: detect_expected_local_model_id(cortex_home).into(),
        canonical_workspace_root: ws_root.to_string_lossy().into_owned(),
        ws_cap_token,
        egress_mode: Some(egress.into()),
        origin_trace_id: None,
    };
    let sock = socket_path.to_path_buf();
    let run = move || match build_current_thread_tokio_runtime() {
        Ok(rt) => rt.block_on(probe_daemon_hello_async(sock, hello, unauth_fallback)),
        Err(_) => DaemonProbeOutcome::HandshakeNote(false, "tokio_runtime_unavailable".into()),
    };
    if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::Builder::new()
            .name("cortex-doc04-probe".into())
            .stack_size(THREAD_STACK_BYTES)
            .spawn(run)
            .ok()
            .and_then(|h| h.join().ok())
            .unwrap_or(DaemonProbeOutcome::StaleSocket)
    } else {
        run()
    }
}

/// Format structured `DOC-04` diagnostic detail, advisory warning flag, and remediation hint.
pub(crate) fn format_daemon_probe_outcome(
    outcome: &DaemonProbeOutcome,
) -> (String, bool, Option<String>) {
    const LIVE: &str = "daemon_listening=true; build_hash_match=true";
    const RESTART: &str = "Run `cortex service restart` or start `cortex serve`.";
    const MISMATCH: &str = "Daemon binary differs from CLI (`BUILD_HASH_MISMATCH`); run `cortex service restart` (and reload any long-lived IDE MCP server `cortex mcp-stdio`).";
    const FALLBACK: &str = "Daemon is running non-neural/deterministic fallback; install pinned weights via `cortex toolchain install multilingual-e5-small` and run `cortex service restart`.";

    let ok = |detail: String| (detail, false, None);
    let warn = |detail: String, remediation: String| (detail, true, Some(remediation));
    match outcome {
        DaemonProbeOutcome::StaleSocket => warn(
            "daemon_listening=false(stale_socket)".into(),
            format!("Stale `daemon.sock` detected. {RESTART}"),
        ),
        DaemonProbeOutcome::Timeout => warn(
            "daemon_listening=false(probe_timeout)".into(),
            format!("Daemon HELLO probe timed out. {RESTART}"),
        ),
        DaemonProbeOutcome::SandboxEperm => (
            "daemon_listening=unknown(sandbox_eperm)".into(),
            false,
            Some(crate::doctor::SANDBOX_EPERM_REMEDIATION.into()),
        ),
        DaemonProbeOutcome::UnauthenticatedLive => ok(format!(
            "{LIVE}; active_model_id=unavailable(workspace_not_yet_authenticated)"
        )),
        DaemonProbeOutcome::Mismatch(code) if code == "BUILD_HASH_MISMATCH" => warn(
            "daemon_listening=true; build_hash_match=false(BUILD_HASH_MISMATCH)".into(),
            MISMATCH.into(),
        ),
        DaemonProbeOutcome::Mismatch(code) => warn(
            format!("daemon_listening=true; hello_mismatch={code}"),
            format!("Daemon HELLO mismatch (`{code}`). {RESTART}"),
        ),
        DaemonProbeOutcome::HandshakeNote(hash_ok, note) => {
            let prefix = if *hash_ok {
                LIVE
            } else {
                "daemon_listening=true"
            };
            warn(
                format!("{prefix}; daemon_hello_note={note}"),
                RESTART.into(),
            )
        }
        DaemonProbeOutcome::Live(None) => ok(LIVE.into()),
        DaemonProbeOutcome::Live(Some(model_id)) if is_neural_e5_model_id(model_id) => {
            ok(format!("{LIVE}; active_model_id={model_id}"))
        }
        DaemonProbeOutcome::Live(Some(model_id)) => {
            let fallback_kind = if model_id == MODEL_ID_DETERMINISTIC {
                "deterministic_fallback"
            } else {
                "non_neural_fallback"
            };
            warn(
                format!(
                    "{LIVE}; active_model_id={model_id}({fallback_kind}; passive U-Gate disabled)"
                ),
                FALLBACK.into(),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{
        FramedUdsConn, HelloAck, IpcRequest, IpcResponse, bind_unix_socket_0600,
        ensure_ws_cap_token_at_path,
    };
    use cortex_core::MODEL_ID_CANDLE_F16;
    use std::os::unix::fs::DirBuilderExt;
    use std::process::Command;

    fn short_test_root(prefix: &str) -> PathBuf {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128()
            .unwrap_or_else(|_| "abcdef12".to_string());
        let sys_tmp = std::env::temp_dir();
        let base = if sys_tmp.to_string_lossy().len() <= 55 {
            sys_tmp
        } else if Path::new("/tmp").is_dir() {
            PathBuf::from("/tmp")
        } else {
            sys_tmp
        };
        let root = base.join(format!("{prefix}-{}-{}", std::process::id(), &nonce[..8]));
        let _ = fs::remove_dir_all(&root);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&root)
            .expect("mkdir short_test_root");
        root
    }

    #[test]
    fn format_daemon_probe_outcome_covers_live_neural_deterministic_mismatch_and_stale() {
        let neural = DaemonProbeOutcome::Live(Some(MODEL_ID_CANDLE_F16.to_string()));
        let (detail, warn, rem) = format_daemon_probe_outcome(&neural);
        assert!(!warn);
        assert!(rem.is_none());
        assert!(detail.contains("daemon_listening=true"), "{detail}");
        assert!(detail.contains("build_hash_match=true"), "{detail}");
        assert!(
            detail.contains(&format!("active_model_id={MODEL_ID_CANDLE_F16}")),
            "{detail}"
        );

        let det = DaemonProbeOutcome::Live(Some(MODEL_ID_DETERMINISTIC.to_string()));
        let (det_detail, det_warn, det_rem) = format_daemon_probe_outcome(&det);
        assert!(det_warn);
        assert!(
            det_detail.contains("deterministic_fallback"),
            "{det_detail}"
        );
        assert!(
            det_rem.as_deref().is_some_and(|r| {
                r.contains("cortex toolchain install") && r.contains("cortex service restart")
            }),
            "{det_rem:?}"
        );

        let mismatch_err = io::Error::new(
            io::ErrorKind::PermissionDenied,
            "HELLO rejected (BUILD_HASH_MISMATCH): stale daemon digest",
        );
        let mismatch = classify_handshake_error(&mismatch_err, false);
        let (mm_detail, mm_warn, mm_rem) = format_daemon_probe_outcome(&mismatch);
        assert!(mm_warn);
        assert!(
            mm_detail.contains("build_hash_match=false(BUILD_HASH_MISMATCH)"),
            "{mm_detail}"
        );
        assert!(
            mm_rem
                .as_deref()
                .is_some_and(|r| r.contains("cortex service restart")),
            "{mm_rem:?}"
        );

        let (st_detail, st_warn, st_rem) =
            format_daemon_probe_outcome(&DaemonProbeOutcome::StaleSocket);
        assert!(st_warn);
        assert!(st_detail.contains("stale_socket"), "{st_detail}");
        assert!(
            st_rem.as_deref().is_some_and(|r| {
                r.contains("cortex service restart") && r.contains("cortex serve")
            }),
            "{st_rem:?}"
        );
    }

    #[test]
    fn live_uds_probe_surfaces_active_model_mismatch_and_stale_without_creating_ws_files() {
        let root = short_test_root("cx-dp");
        let ws = root.join("ws");
        let cortex_home = root.join("ch");
        let run_dir = cortex_home.join("run");
        fs::create_dir_all(&ws).expect("mkdir ws");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&run_dir)
            .expect("mkdir run");
        assert!(
            Command::new("git")
                .args(["init", "-q"])
                .current_dir(&ws)
                .status()
                .expect("git init")
                .success()
        );

        // 1. Stale unbound socket inode -> StaleSocket, zero ws writes, socket preserved.
        let stale_sock = run_dir.join("stale.sock");
        {
            let rt = crate::runtime_init::build_current_thread_tokio_runtime().expect("rt");
            rt.block_on(async {
                let listener = bind_unix_socket_0600(&stale_sock).expect("bind stale");
                drop(listener);
            });
        }
        assert_eq!(
            probe_daemon_readonly(&stale_sock, &ws, &cortex_home),
            DaemonProbeOutcome::StaleSocket
        );
        assert!(stale_sock.exists(), "probe must never unlink stale socket");
        assert!(
            !ws.join(".git/cortex").exists(),
            "probe must never create .git/cortex"
        );

        // 2. Live mock daemon returning BUILD_HASH_MISMATCH on unauthenticated workspace (still 0 ws writes!).
        let mismatch_sock = run_dir.join("mm.sock");
        let rt = crate::runtime_init::build_tokio_runtime(1).expect("rt");
        let server_sock = mismatch_sock.clone();
        let mm_handle = rt.spawn(async move {
            let listener = bind_unix_socket_0600(&server_sock).expect("bind mm");
            let (stream, _) = listener.accept().await.expect("accept");
            let mut conn = FramedUdsConn::new(stream);
            let _ = conn.recv_frame::<IpcRequest>().await;
            let ack = HelloAck {
                ok: false,
                effective_egress_mode: "cloud_llm".to_string(),
                bound_namespace: String::new(),
                error_code: Some("BUILD_HASH_MISMATCH".to_string()),
                message: Some("daemon digest differs".to_string()),
                active_model_id: None,
            };
            let _ = conn.send_frame(&IpcResponse::Hello(ack)).await;
        });
        for _ in 0..40 {
            if fs::symlink_metadata(&mismatch_sock).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            probe_daemon_readonly(&mismatch_sock, &ws, &cortex_home),
            DaemonProbeOutcome::Mismatch("BUILD_HASH_MISMATCH".to_string())
        );
        rt.block_on(mm_handle).expect("mm server join");
        assert!(
            !ws.join(".git/cortex").exists(),
            "unauthenticated HELLO probe must create 0 workspace files"
        );

        // 3. Authenticated live mock daemon returning deterministic active_model_id -> detected cleanly.
        let tok_path = ws.join(".git/cortex/ws_cap.token");
        let _ = ensure_ws_cap_token_at_path(&tok_path).expect("seed token");
        let live_sock = run_dir.join("live.sock");
        let server_live = live_sock.clone();
        let live_handle = rt.spawn(async move {
            let listener = bind_unix_socket_0600(&server_live).expect("bind live");
            let (stream, _) = listener.accept().await.expect("accept live");
            let mut conn = FramedUdsConn::new(stream);
            let _ = conn.recv_frame::<IpcRequest>().await;
            let ack = HelloAck {
                ok: true,
                effective_egress_mode: "cloud_llm".to_string(),
                bound_namespace: "ws:test".to_string(),
                error_code: None,
                message: None,
                active_model_id: Some(MODEL_ID_DETERMINISTIC.to_string()),
            };
            let _ = conn.send_frame(&IpcResponse::Hello(ack)).await;
        });
        for _ in 0..40 {
            if fs::symlink_metadata(&live_sock).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            probe_daemon_readonly(&live_sock, &ws, &cortex_home),
            DaemonProbeOutcome::Live(Some(MODEL_ID_DETERMINISTIC.to_string()))
        );
        rt.block_on(live_handle).expect("live server join");

        let _ = fs::remove_dir_all(&root);
    }
}
