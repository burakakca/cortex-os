//! Daemon (`serve`), `recall`, `status`, `mcp-stdio`, `doctor`, and `toolchain` CLI handlers.

#![forbid(unsafe_code)]

use super::common::{
    ensure_private_dir, resolve_cortex_home_dir, resolve_workspace_namespace,
    resolve_workspace_or_cwd,
};
use crate::cli::{
    DoctorArgs, McpStdioArgs, RecallArgs, ServeArgs, StatusArgs, ToolchainArgs, ToolchainSubcommand,
};
use crate::doctor::{execute_doctor_checks, DoctorOptions};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::grants::{audit_grants_store_readonly, current_unix_secs, list_pending_requests};
use crate::ipc::{resolve_default_socket_path, ClientConnectOptions, IpcClient};
use crate::mcp_stdio::{run_mcp_stdio_loop, McpBridgeConfig};
use crate::runtime_init::{build_tokio_runtime, CommandInitPolicy, SubcommandLazyResource};
use crate::serve::{
    acquire_daemon_listener, serve_with_listener, CortexCoreBackend, DaemonConfig, DaemonState,
};
use crate::model_install::{
    EMBEDDED_TOOLCHAINS_LOCK_JSON, ModelInstallOptions, ModelLockSource, install_model_artifacts,
    load_model_lockfile_nofollow, parse_model_lockfile_str, validate_safe_model_id,
};
use crate::toolchain::{install_toolchain_artifact, load_toolchain_lockfile, ToolchainInstallOptions};
use cortex_core::grants::{
    GrantDuration, GrantStatus, is_grant_currently_valid, is_standing_grant_overdue,
};
use cortex_core::ipc_auth::{ensure_ws_cap_token, resolve_cortex_git_token_path};
use cortex_core::EventsStore;
use serde::{Deserialize, Serialize};
use std::io;
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

pub fn run_doctor_cli(args: DoctorArgs, heavy_gate: &SubcommandLazyResource<()>) -> ExitCode {
    debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroDb);
    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let cortex_home = args.cortex_home.unwrap_or_else(resolve_cortex_home_dir);
    let report = execute_doctor_checks(&DoctorOptions {
        workspace: ws,
        cortex_home,
        socket_override: args.socket,
        heavy_inits: heavy_gate.init_call_count(),
    });
    if args.json {
        if let Ok(compact) = serde_json::to_string(&report) {
            println!("{compact}");
        }
        if report.exit_code != EXIT_OK
            && let Some(ref msg) = report.error_message
        {
            eprintln!("{msg}");
        }
    } else {
        for chk in &report.checks {
            println!("[{}] {} ({}): {}", chk.id, chk.title, chk.status, chk.detail);
            if let Some(ref rem) = chk.remediation {
                eprintln!("  remediation: {rem}");
            }
        }
        if report.exit_code == EXIT_OK {
            println!("{}", report.format_ok_summary_line());
        } else if let Some(ref msg) = report.error_message {
            eprintln!("cortex doctor: FAILED — {msg}");
        }
    }
    ExitCode::from(report.exit_code)
}

pub fn run_mcp_stdio_cli(args: McpStdioArgs, heavy_gate: &SubcommandLazyResource<()>) -> ExitCode {
    debug_assert_eq!(heavy_gate.init_call_count(), 0);
    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let rt = match build_tokio_runtime(1) {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("failed to build mcp-stdio tokio runtime: {e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };

    let cfg = McpBridgeConfig {
        socket_path: args.socket.unwrap_or_else(resolve_default_socket_path),
        workspace_dir: ws,
        env_egress_mode: std::env::var("CORTEX_EGRESS_MODE").ok(),
        local_endpoint_verified: args.verify_local_endpoint,
        env_origin_trace_id: crate::ipc::peer_process::inspect_current_process_origin_trace(),
        rpc_timeout: Duration::from_secs(5),
    };

    let res = rt.block_on(async move {
        let stdin = io::stdin();
        let stdout = io::stdout();
        run_mcp_stdio_loop(stdin.lock(), stdout.lock(), &cfg).await
    });

    debug_assert_eq!(heavy_gate.init_call_count(), 0);
    match res {
        Ok(()) => ExitCode::from(EXIT_OK),
        Err(e) => {
            eprintln!("cortex mcp-stdio error: {e}");
            ExitCode::from(CanonicalExitCode::IpcProtocolError)
        }
    }
}

pub fn run_serve_cli(args: ServeArgs) -> ExitCode {
    let rt = match build_tokio_runtime(args.workers) {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("failed to build tokio runtime: {e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };

    let cortex_home = resolve_cortex_home_dir();
    if let Err(e) = ensure_private_dir(&cortex_home) {
        eprintln!("failed to initialize {}: {e}", cortex_home.display());
        return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
    }

    let db_path = args.db.unwrap_or_else(|| cortex_home.join("cortex.sqlite"));
    let code_db_path = args
        .code_db
        .unwrap_or_else(|| cortex_home.join("cortex_code.sqlite"));
    let snapshot_path = db_path
        .parent()
        .map(|p| p.join("snapshot.bin"))
        .unwrap_or_else(|| cortex_home.join("snapshot.bin"));
    let snapshot_key_path = db_path
        .parent()
        .map(|p| p.join("snapshot.key"))
        .unwrap_or_else(|| cortex_home.join("snapshot.key"));

    let embedder_mode = match crate::neural_embed::resolve_embedder_selection_mode(None) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("cortex serve error: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    let engine = match CortexCoreBackend::open_daemon_engine(
        &cortex_home,
        &db_path,
        Some(&code_db_path),
        Some(&snapshot_path),
        Some(&snapshot_key_path),
        args.workers.max(4),
    ) {
        Ok(eng) => Arc::new(eng),
        Err(e) => {
            eprintln!("failed to open CortexEngine: {e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };

    if let Ok(cwd) = std::env::current_dir() {
        let _ = ensure_ws_cap_token(&cwd);
        let _ = engine.reload_constitution_from_workspace(&cwd);
    }

    let queue_path = cortex_home.join("queue").join("events.jsonl");
    if std::fs::symlink_metadata(&queue_path).is_ok()
        && let Ok(store) = EventsStore::open(&cortex_home.join("events.sqlite"))
    {
        let _ = store.ingest_jsonl_queue(&queue_path);
    }

    let socket_path = args.socket.unwrap_or_else(resolve_default_socket_path);
    let cfg = DaemonConfig {
        socket_path,
        launchd_socket_name: args.launchd_socket,
        systemd_notify: args.systemd_notify,
        local_endpoint_verified: args.verify_local_endpoint,
        ..DaemonConfig::default()
    };

    let backend = Arc::new(
        CortexCoreBackend::new(engine)
            .with_cortex_home(&cortex_home)
            .with_embedder_mode(embedder_mode),
    );
    let state = Arc::new(DaemonState::new(
        cfg.clone(),
        backend,
        Arc::new(resolve_cortex_git_token_path),
    ));

    let res = rt.block_on(async move {
        let listener = acquire_daemon_listener(&cfg)?;
        let shutdown_sigint = Arc::clone(&state.shutdown_flag);
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                shutdown_sigint.store(true, Ordering::SeqCst);
            }
        });
        #[cfg(unix)]
        {
            let shutdown_sigterm = Arc::clone(&state.shutdown_flag);
            tokio::spawn(async move {
                if let Ok(mut sigterm) =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    && sigterm.recv().await.is_some()
                {
                    shutdown_sigterm.store(true, Ordering::SeqCst);
                }
            });
        }
        serve_with_listener(listener, state).await
    });

    match res {
        Ok(()) => ExitCode::from(EXIT_OK),
        Err(e) => {
            eprintln!("cortex serve failed: {e}");
            ExitCode::from(CanonicalExitCode::IpcProtocolError)
        }
    }
}

pub fn run_recall_cli(args: RecallArgs) -> ExitCode {
    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let rt = match build_tokio_runtime(2) {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("failed to build tokio runtime: {e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };

    let opts = ClientConnectOptions {
        socket_path: args.socket.unwrap_or_else(resolve_default_socket_path),
        workspace_dir: ws,
        requested_egress_mode: std::env::var("CORTEX_EGRESS_MODE").ok(),
        local_endpoint_verified: args.verify_local_endpoint,
        origin_trace_id: crate::ipc::peer_process::inspect_current_process_origin_trace(),
        timeout: Duration::from_secs(5),
    };

    let res = rt.block_on(async move {
        let mut client =
            IpcClient::connect_and_handshake(&opts, resolve_cortex_git_token_path).await?;
        client
            .recall_context_with_paths(
                args.query,
                args.namespace,
                args.token_budget,
                None,
                args.active_paths,
            )
            .await
    });

    match res {
        Ok(out) => {
            if args.json {
                match serde_json::to_string_pretty(&out) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("json serialization error: {e}");
                        return ExitCode::from(CanonicalExitCode::IpcProtocolError);
                    }
                }
            } else {
                println!("{}", out.xml_context);
            }
            ExitCode::from(EXIT_OK)
        }
        Err(e) => {
            eprintln!("cortex recall error: {e}");
            ExitCode::from(CanonicalExitCode::IpcProtocolError)
        }
    }
}

/// Read-only flat-file summary of scoped access grants surfaced in `cortex status` (`ADR-0002`, `DOC-12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveGrantsStatusSummary {
    pub status: String,
    pub active: usize,
    pub standing: usize,
    pub overdue_standing: usize,
    pub pending: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Summarize active, standing, overdue-standing, and pending grants strictly from the verified
/// flat-file projection under `$CORTEX_HOME/grants/` (`0` SQLite opens, `0` writes).
pub fn summarize_workspace_active_grants(
    workspace: &Path,
    cortex_home: &Path,
    now_unix: u64,
) -> ActiveGrantsStatusSummary {
    let grants_dir = cortex_home.join("grants");
    let ws_ns = resolve_workspace_namespace(workspace, None);
    let snap_res = audit_grants_store_readonly(&grants_dir, &ws_ns);
    let snap_opt = match snap_res {
        Ok(None) => {
            return ActiveGrantsStatusSummary {
                status: "ok".to_string(),
                active: 0,
                standing: 0,
                overdue_standing: 0,
                pending: 0,
                detail: None,
            };
        }
        Ok(Some(s)) => s,
        Err(e) => {
            return ActiveGrantsStatusSummary {
                status: "tampered".to_string(),
                active: 0,
                standing: 0,
                overdue_standing: 0,
                pending: 0,
                detail: Some(format!("GRANT_STORE_TAMPERED: {e}")),
            };
        }
    };

    let pending = match list_pending_requests(&grants_dir, &ws_ns, now_unix) {
        Ok(list) => list.len(),
        Err(e) => {
            return ActiveGrantsStatusSummary {
                status: "tampered".to_string(),
                active: 0,
                standing: 0,
                overdue_standing: 0,
                pending: 0,
                detail: Some(format!("GRANT_STORE_TAMPERED: {e}")),
            };
        }
    };

    let (mut active, mut standing, mut overdue_standing) = (0usize, 0usize, 0usize);
    if let Some(snap) = snap_opt {
        for g in &snap.grants {
            if g.status != GrantStatus::Active {
                continue;
            }
            if matches!(g.duration, GrantDuration::Standing { .. }) {
                standing += 1;
                if is_standing_grant_overdue(g, now_unix) {
                    overdue_standing += 1;
                } else if is_grant_currently_valid(g, now_unix, None) {
                    active += 1;
                }
            } else {
                let sid_opt = match &g.duration {
                    GrantDuration::Session { session_id, .. } => Some(session_id.as_str()),
                    _ => None,
                };
                if is_grant_currently_valid(g, now_unix, sid_opt) {
                    active += 1;
                }
            }
        }
    }

    let status = if standing > 0 { "warn" } else { "ok" }.to_string();
    ActiveGrantsStatusSummary {
        status,
        active,
        standing,
        overdue_standing,
        pending,
        detail: None,
    }
}

/// Build the enriched JSON object for `cortex status --json` combining daemon health,
/// `template_drift`, and `pending_provisional_adrs`.
pub fn build_status_json_value(
    st: &crate::ipc::DaemonStatusResponse,
    template_drift: &crate::upgrade::WorkspaceDriftStatus,
    pending_provisional_adrs: &[crate::upgrade::PendingProvisionalAdr],
) -> serde_json::Value {
    let mut val = serde_json::to_value(st).unwrap_or_else(|_| serde_json::json!({}));
    if let Some(obj) = val.as_object_mut() {
        let mode_str = st.embedder_mode.as_deref().unwrap_or("auto");
        obj.entry("embedder_mode".to_string())
            .or_insert_with(|| serde_json::Value::String(mode_str.to_string()));
        obj.insert(
            "effective_model_id".to_string(),
            serde_json::Value::String(st.model_id.clone()),
        );
        obj.insert(
            "passive_ugate_active".to_string(),
            serde_json::Value::Bool(crate::neural_embed::is_neural_e5_model_id(&st.model_id)),
        );
        if let Some(notice) = crate::neural_embed::passive_ugate_notice_for_model_id(&st.model_id) {
            obj.insert(
                "passive_ugate_notice".to_string(),
                serde_json::Value::String(notice.to_string()),
            );
        }
        if let Ok(drift_val) = serde_json::to_value(template_drift) {
            obj.insert("template_drift".to_string(), drift_val);
        }
        if let Ok(adrs_val) = serde_json::to_value(pending_provisional_adrs) {
            obj.insert("pending_provisional_adrs".to_string(), adrs_val);
        }
    }
    val
}

/// Build the full JSON object for `cortex status --json` including `active_grants` summary.
pub fn build_status_json_value_with_grants(
    st: &crate::ipc::DaemonStatusResponse,
    template_drift: &crate::upgrade::WorkspaceDriftStatus,
    pending_provisional_adrs: &[crate::upgrade::PendingProvisionalAdr],
    active_grants: &ActiveGrantsStatusSummary,
) -> serde_json::Value {
    let mut val = build_status_json_value(st, template_drift, pending_provisional_adrs);
    if let Some(obj) = val.as_object_mut()
        && let Ok(grants_val) = serde_json::to_value(active_grants)
    {
        obj.insert("active_grants".to_string(), grants_val);
    }
    val
}

/// Format the concise `active_grants` summary line for human `cortex status` text output.
pub fn format_status_grants_line(summary: &ActiveGrantsStatusSummary) -> String {
    if let Some(ref detail) = summary.detail {
        format!("active_grants: {} ({detail})", summary.status)
    } else if summary.overdue_standing > 0 {
        format!(
            "active_grants: warn (active={}, standing={}, overdue_standing={}, pending={}; run `cortex grant list` and `cortex grant review <ID>`)",
            summary.active, summary.standing, summary.overdue_standing, summary.pending
        )
    } else if summary.standing > 0 {
        format!(
            "active_grants: warn (active={}, standing={}, overdue_standing=0, pending={}; run `cortex doctor` or `cortex grant list` to audit standing grants)",
            summary.active, summary.standing, summary.pending
        )
    } else {
        format!(
            "active_grants: ok (active={}, standing=0, overdue_standing=0, pending={})",
            summary.active, summary.pending
        )
    }
}

/// Format passive workspace drift & pending provisional ADR lines for `cortex status` text output.
pub fn format_status_workspace_lines(
    template_drift: &crate::upgrade::WorkspaceDriftStatus,
    pending_provisional_adrs: &[crate::upgrade::PendingProvisionalAdr],
) -> Vec<String> {
    let mut lines = Vec::new();
    match template_drift {
        crate::upgrade::WorkspaceDriftStatus::UpToDate {
            version,
            managed_count,
        } => {
            lines.push(format!(
                "template_drift: up_to_date (version={version}, managed_files={managed_count})"
            ));
        }
        crate::upgrade::WorkspaceDriftStatus::NotCortexWorkspace => {
            lines.push("template_drift: none (no managed templates)".to_string());
        }
        crate::upgrade::WorkspaceDriftStatus::LegacyUnmanaged { .. } => {
            lines.push(
                "template_drift: warn (legacy workspace lacks .cortex/managed.lock.json; run `cortex upgrade --adopt --dry-run`)"
                    .to_string(),
            );
        }
        crate::upgrade::WorkspaceDriftStatus::Drifted {
            from_version,
            to_version,
            semver_delta,
            drifted_files,
            ..
        } => {
            lines.push(format!(
                "template_drift: warn (delta={}, {} -> {}, drifted_files={}; run `cortex upgrade --dry-run`)",
                semver_delta.as_str(),
                from_version,
                to_version,
                drifted_files.len()
            ));
        }
        crate::upgrade::WorkspaceDriftStatus::TamperedOrMalformed { detail } => {
            lines.push(format!("template_drift: failed ({detail})"));
        }
    }
    if !pending_provisional_adrs.is_empty() {
        lines.push(format!(
            "pending_provisional_adrs: {} unsealed ADR(s)",
            pending_provisional_adrs.len()
        ));
        for adr in pending_provisional_adrs {
            lines.push(format!(
                "  - {} ({}): run `git add {} && cortex adr stamp --staged` and commit afterwards",
                adr.path, adr.reason, adr.path
            ));
        }
    }
    lines
}

/// Format the concise embedder & passive U-Gate status line for `cortex status` (`ADR-0008:63`).
pub fn format_status_embedder_line(embedder_mode: &str, model_id: &str) -> String {
    if let Some(notice) = crate::neural_embed::passive_ugate_notice_for_model_id(model_id) {
        format!("embedder: mode={embedder_mode} model={model_id} ({notice})")
    } else {
        format!("embedder: mode={embedder_mode} model={model_id} (passive U-Gate active)")
    }
}

pub fn run_status_cli(args: StatusArgs) -> ExitCode {
    let env_embedder_mode = match crate::neural_embed::resolve_embedder_selection_mode(None) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("cortex status error: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let rt = match build_tokio_runtime(2) {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("failed to build tokio runtime: {e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };

    let cortex_home = resolve_cortex_home_dir();
    let template_drift = crate::upgrade::summarize_workspace_drift_with_cortex_home(
        &ws,
        Some(&cortex_home),
        None,
    );
    let pending_provisional_adrs = crate::upgrade::scan_pending_provisional_adrs_nofollow(&ws);
    let active_grants =
        summarize_workspace_active_grants(&ws, &cortex_home, current_unix_secs());
    let opts = ClientConnectOptions {
        socket_path: args.socket.unwrap_or_else(resolve_default_socket_path),
        workspace_dir: ws,
        requested_egress_mode: std::env::var("CORTEX_EGRESS_MODE").ok(),
        local_endpoint_verified: false,
        origin_trace_id: None,
        timeout: Duration::from_secs(5),
    };

    let res = rt.block_on(async move {
        let mut client =
            IpcClient::connect_and_handshake(&opts, resolve_cortex_git_token_path).await?;
        client.status().await
    });

    match res {
        Ok(st) => {
            if args.json {
                let val = build_status_json_value_with_grants(
                    &st,
                    &template_drift,
                    &pending_provisional_adrs,
                    &active_grants,
                );
                if let Ok(s) = serde_json::to_string_pretty(&val) {
                    println!("{s}");
                }
            } else {
                let effective_mode = st
                    .embedder_mode
                    .as_deref()
                    .unwrap_or_else(|| env_embedder_mode.as_str());
                println!(
                    "cortex serve: version={} build={} git_sha={} schema={} model={} embedder_mode={} egress={} namespace={} active_nodes={} uptime={}s",
                    st.version,
                    st.build_version,
                    st.git_sha,
                    st.schema_version,
                    st.model_id,
                    effective_mode,
                    st.effective_egress_mode,
                    st.bound_namespace,
                    st.active_nodes,
                    st.uptime_secs
                );
                println!("{}", format_status_embedder_line(effective_mode, &st.model_id));
                for line in format_status_workspace_lines(&template_drift, &pending_provisional_adrs) {
                    println!("{line}");
                }
                println!("{}", format_status_grants_line(&active_grants));
            }
            ExitCode::from(EXIT_OK)
        }
        Err(e) => {
            let expected_model =
                crate::neural_embed::artifacts::detect_expected_local_model_id_for_mode(
                    &cortex_home,
                    env_embedder_mode,
                );
            eprintln!(
                "cortex status error: {e}. Run 'cortex serve' or 'cortex service install' to start the local daemon. ({})",
                format_status_embedder_line(env_embedder_mode.as_str(), expected_model)
            );
            ExitCode::from(CanonicalExitCode::IpcProtocolError)
        }
    }
}

fn route_single_toolchain_target(
    name: &str,
    lockfile: Option<&Path>,
    from_dir_present: bool,
    default_scip_lock: &Path,
) -> Result<bool, ExitCode> {
    if (name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.bytes().any(|b| b == 0)
        || name.starts_with('.'))
        && let Err(err) = validate_safe_model_id(name)
    {
        eprintln!("{err}");
        return Err(ExitCode::from(err.exit_code()));
    }
    if let Some(custom_lf) = lockfile {
        let mlock = load_model_lockfile_nofollow(custom_lf).map_err(|err| {
            eprintln!("{err}");
            ExitCode::from(err.exit_code())
        })?;
        return Ok(mlock.models.contains_key(name) || from_dir_present);
    }
    if parse_model_lockfile_str(EMBEDDED_TOOLCHAINS_LOCK_JSON, "embedded toolchains.lock.json")
        .is_ok_and(|m| m.models.contains_key(name))
        || from_dir_present
    {
        return Ok(true);
    }
    let in_scip = load_toolchain_lockfile(default_scip_lock).is_ok_and(|l| l.tools.contains_key(name))
        || serde_json::from_str::<crate::toolchain::ToolchainLockfile>(EMBEDDED_TOOLCHAINS_LOCK_JSON)
            .is_ok_and(|l| l.tools.contains_key(name));
    Ok(!in_scip && name == crate::neural_embed::artifacts::DEFAULT_MODEL_SUBDIR)
}

pub fn run_toolchain_cli(tc: ToolchainArgs) -> ExitCode {
    if let Err(msg) =
        crate::ipc::peer_process::ensure_human_non_subagent_process("cortex toolchain install")
    {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    let ToolchainSubcommand::Install {
        tool, all, include_models, lockfile, platform, archive, from_dir, dest_root, json,
    } = tc.action;
    let default_scip_lock = std::path::PathBuf::from("toolchains.lock.json");
    let (mut tool_names, mut model_names) = (Vec::new(), Vec::new());

    match (tool, all) {
        (Some(name), false) => match route_single_toolchain_target(&name, lockfile.as_deref(), from_dir.is_some(), &default_scip_lock) {
            Ok(true) => model_names.push(name),
            Ok(false) => tool_names.push(name),
            Err(code) => return code,
        },
        (None, true) => {
            let scip_lf = lockfile.as_ref().unwrap_or(&default_scip_lock);
            match load_toolchain_lockfile(scip_lf) {
                Ok(lock) => tool_names.extend(lock.tools.keys().cloned()),
                Err(err) => { eprintln!("{err}"); return ExitCode::from(err.exit_code()); }
            }
            if include_models {
                let mlock_res = match lockfile.as_deref() {
                    Some(p) => load_model_lockfile_nofollow(p),
                    None => parse_model_lockfile_str(EMBEDDED_TOOLCHAINS_LOCK_JSON, "embedded toolchains.lock.json"),
                };
                match mlock_res {
                    Ok(mlock) => model_names.extend(mlock.models.keys().cloned()),
                    Err(err) => { eprintln!("{err}"); return ExitCode::from(err.exit_code()); }
                }
            }
        }
        _ => {
            eprintln!("cortex toolchain install requires `<tool>` or `--all` (not both)");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    }

    if !model_names.is_empty() && archive.is_some() {
        eprintln!("cortex toolchain install: `--archive` is unsupported for models; use `--from-dir <DIR>`");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }
    if !tool_names.is_empty() && model_names.is_empty() && from_dir.is_some() {
        eprintln!("cortex toolchain install: `--from-dir` is only supported for model installs");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }
    if !model_names.is_empty()
        && let Some(ref custom_lf) = lockfile
        && let Err(msg) = crate::tty_challenge::verify_human_tty_presence_for_db(
            "cortex toolchain install --lockfile",
            &format!("model={} lockfile={}", model_names.join(","), custom_lf.display()),
            None,
            false,
        )
    {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    let scip_lockfile = lockfile.clone().unwrap_or(default_scip_lock);
    let mut receipts: Vec<serde_json::Value> = Vec::new();
    for t_name in tool_names {
        let opts = ToolchainInstallOptions {
            tool: t_name,
            lockfile_path: scip_lockfile.clone(),
            platform_override: platform.clone(),
            archive_override: archive.clone(),
            dest_root_override: dest_root.clone(),
        };
        match install_toolchain_artifact(&opts) {
            Ok(r) => {
                if !json {
                    println!("OK: Verified {} v{} ({}) sha256={} into {}", r.tool, r.version, r.platform, r.sha256, r.installed_dir.display());
                }
                if let Ok(v) = serde_json::to_value(&r) { receipts.push(v); }
            }
            Err(err) => { eprintln!("{err}"); return ExitCode::from(err.exit_code()); }
        }
    }
    let model_lock_source = lockfile.map_or(ModelLockSource::Embedded, ModelLockSource::File);
    for m_name in model_names {
        let opts = ModelInstallOptions {
            model_id: m_name,
            lock_source: model_lock_source.clone(),
            platform_override: platform.clone(),
            from_dir: from_dir.clone(),
            cortex_home_override: None,
            dest_root_override: dest_root.clone(),
        };
        match install_model_artifacts(&opts) {
            Ok(r) => {
                if !json {
                    println!("OK: Verified model {} v{} ({}) into {} ({} artifact(s))", r.model_id, r.version, r.target, r.installed_dir.display(), r.artifacts.len());
                }
                if let Ok(v) = serde_json::to_value(&r) { receipts.push(v); }
            }
            Err(err) => { eprintln!("{err}"); return ExitCode::from(err.exit_code()); }
        }
    }
    if json {
        let rendered = if receipts.len() == 1 { serde_json::to_string_pretty(&receipts[0]) } else { serde_json::to_string_pretty(&receipts) };
        if let Ok(s) = rendered { println!("{s}"); }
    }
    ExitCode::from(EXIT_OK)
}
