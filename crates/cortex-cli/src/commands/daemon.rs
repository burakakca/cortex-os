//! Daemon (`serve`), `recall`, `status`, `mcp-stdio`, `doctor`, and `toolchain` CLI handlers.

#![forbid(unsafe_code)]

use super::common::{
    compute_workspace_namespace_readonly, emit_cli_json_error, ensure_private_dir,
    resolve_cortex_home_dir, resolve_workspace_or_cwd, try_resolve_cortex_home_dir,
};
use crate::cli::{
    DoctorArgs, McpStdioArgs, RecallArgs, ServeArgs, StatusArgs, ToolchainArgs, ToolchainSubcommand,
};
use crate::doctor::render::{render_doctor_plain, render_doctor_tty};
use crate::doctor::{DoctorOptions, execute_doctor_checks_for_groups};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::grants::{audit_grants_store_readonly, current_unix_secs, list_pending_requests};
use crate::ipc::{resolve_default_socket_path, ClientConnectOptions, IpcClient};
use crate::mcp_stdio::{run_mcp_stdio_loop, McpBridgeConfig};
use crate::runtime_init::{build_tokio_runtime, CommandInitPolicy, SubcommandLazyResource};
use crate::serve::{
    acquire_daemon_listener_guarded, serve_with_listener, CortexCoreBackend, DaemonConfig,
    DaemonState,
};
use crate::model_install::{
    EMBEDDED_TOOLCHAINS_LOCK_JSON, ModelInstallOptions, ModelLockSource, install_model_artifacts,
    load_model_lockfile_nofollow, parse_model_lockfile_str, validate_safe_model_id,
};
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
    if args.only.len() > 8 {
        let msg = format!(
            "cortex doctor: `--only` accepts at most 8 comma-separated group values (got {})",
            args.only.len()
        );
        if args.json {
            emit_cli_json_error(
                CanonicalExitCode::ShallowRepoOrUsage,
                Some("DOCTOR_ONLY_TOO_MANY_ITEMS"),
                &msg,
            );
        }
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }
    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            if args.json {
                emit_cli_json_error(
                    CanonicalExitCode::ShallowRepoOrUsage,
                    Some("WORKSPACE_RESOLVE_ERROR"),
                    &e,
                );
            }
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let cortex_home = args.cortex_home.unwrap_or_else(resolve_cortex_home_dir);
    let report = execute_doctor_checks_for_groups(
        &DoctorOptions {
            workspace: ws,
            cortex_home,
            socket_override: args.socket,
            heavy_inits: heavy_gate.init_call_count(),
        },
        &args.only,
    );
    if args.json {
        crate::fmt::print_json(&report);
        if report.exit_code != EXIT_OK
            && let Some(ref msg) = report.error_message
        {
            eprintln!("{msg}");
        }
    } else {
        let mode = crate::fmt::OutputMode::detect_stdout();
        if mode.is_tty {
            render_doctor_tty(&report, args.verbose, mode);
        } else {
            render_doctor_plain(&report);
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
    let rt = match crate::runtime_init::build_current_thread_tokio_runtime() {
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
        env_origin_trace_id: crate::ipc::peer_process::inspect_current_process_tier_c_origin_trace(),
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
    let workers = args.workers.unwrap_or(2);
    if workers == 0 {
        eprintln!("cortex serve error: `--workers` must be >= 1");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }
    let rt = match build_tokio_runtime(workers) {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("failed to build tokio runtime: {e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };

    let Ok(cortex_home) = try_resolve_cortex_home_dir().and_then(|h| {
        ensure_private_dir(&h).map_err(|e| format!("failed to initialize {}: {e}", h.display())).map(|()| h)
    }).inspect_err(|e| eprintln!("{e}")) else {
        return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
    };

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
        workers.max(4),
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
    if let Ok(cwd) = std::env::current_dir() { backend.maybe_sync_startup_workspace(&cwd); }
    let state = Arc::new(DaemonState::new(
        cfg.clone(),
        backend,
        Arc::new(resolve_cortex_git_token_path),
    ));

    let mut socket_guard = None;
    let res = rt.block_on(async {
        let (listener, guard) = acquire_daemon_listener_guarded(&cfg)?;
        socket_guard = guard;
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
    rt.shutdown_timeout(Duration::from_secs(3));
    drop(socket_guard);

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
    let rt = match crate::runtime_init::build_current_thread_tokio_runtime() {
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
        origin_trace_id: crate::ipc::peer_process::inspect_current_process_tier_c_origin_trace(),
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
                match crate::fmt::format_json_stdout(&out) {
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
            let msg = format!("cortex recall error: {e}");
            if args.json {
                let code = crate::commands::service_lifecycle::classify_hello_mismatch_code(&msg);
                emit_cli_json_error(CanonicalExitCode::IpcProtocolError, code.as_deref(), &msg);
            } else {
                eprintln!("{msg}");
            }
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
    let ws_ns = compute_workspace_namespace_readonly(workspace);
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
            customized_files,
        } => {
            if customized_files.is_empty() {
                lines.push(format!(
                    "template_drift: up_to_date (version={version}, managed_files={managed_count})"
                ));
            } else {
                lines.push(format!(
                    "template_drift: up_to_date (version={version}, managed_files={managed_count}, customized_files={} [{}])",
                    customized_files.len(),
                    customized_files.join(", ")
                ));
            }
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

fn format_tty_drift_summary(template_drift: &crate::upgrade::WorkspaceDriftStatus) -> String {
    match template_drift {
        crate::upgrade::WorkspaceDriftStatus::UpToDate {
            version,
            managed_count,
            customized_files,
        } => {
            if customized_files.is_empty() {
                format!("up_to_date (v{version}, {managed_count} files)")
            } else {
                format!(
                    "up_to_date (v{version}, {managed_count} files, {} customized)",
                    customized_files.len()
                )
            }
        }
        crate::upgrade::WorkspaceDriftStatus::NotCortexWorkspace => "none".to_string(),
        crate::upgrade::WorkspaceDriftStatus::LegacyUnmanaged { .. } => {
            "warn (legacy; run `cortex upgrade --adopt --dry-run`)".to_string()
        }
        crate::upgrade::WorkspaceDriftStatus::Drifted {
            from_version,
            to_version,
            drifted_files,
            ..
        } => {
            let (from_safe, _) = crate::tui::escape_for_terminal_review(from_version);
            format!(
                "warn ({from_safe} -> {to_version}, {} drifted; run `cortex upgrade --dry-run`)",
                drifted_files.len()
            )
        }
        crate::upgrade::WorkspaceDriftStatus::TamperedOrMalformed { detail } => {
            let (safe, _) = crate::tui::escape_for_terminal_review(detail);
            format!("failed ({safe})")
        }
    }
}

/// Render compact aligned TTY status block while keeping non-TTY pinned line formatting intact.
pub fn format_status_tty_block(
    st: &crate::ipc::DaemonStatusResponse,
    effective_mode: &str,
    template_drift: &crate::upgrade::WorkspaceDriftStatus,
    pending_provisional_adrs: &[crate::upgrade::PendingProvisionalAdr],
    active_grants: &ActiveGrantsStatusSummary,
    mode: &crate::fmt::OutputMode,
) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let is_tampered = active_grants.status == "tampered"
        || matches!(
            template_drift,
            crate::upgrade::WorkspaceDriftStatus::TamperedOrMalformed { .. }
        );
    let is_warn = matches!(
        template_drift,
        crate::upgrade::WorkspaceDriftStatus::LegacyUnmanaged { .. }
            | crate::upgrade::WorkspaceDriftStatus::Drifted { .. }
    ) || !pending_provisional_adrs.is_empty()
        || active_grants.pending > 0
        || active_grants.overdue_standing > 0
        || active_grants.standing > 0;
    let badge = if is_tampered {
        mode.badge(crate::fmt::Badge::Fail)
    } else if is_warn {
        mode.badge(crate::fmt::Badge::Warn)
    } else {
        mode.badge(crate::fmt::Badge::Ok)
    };
    let _ = writeln!(
        out,
        "{badge} {} (v{}, uptime={}s)",
        mode.bold("cortex serve running"),
        st.version,
        st.uptime_secs
    );
    let drift_summary = format_tty_drift_summary(template_drift);
    let ugate = crate::neural_embed::passive_ugate_notice_for_model_id(&st.model_id)
        .unwrap_or("passive U-Gate active");
    let (ns_safe, _) = crate::tui::escape_for_terminal_review(&st.bound_namespace);
    let grants_val = if let Some(ref detail) = active_grants.detail {
        let (safe_detail, _) = crate::tui::escape_for_terminal_review(detail);
        format!(
            "{} (active={}, standing={}, overdue={}, pending={}; {safe_detail})",
            active_grants.status,
            active_grants.active,
            active_grants.standing,
            active_grants.overdue_standing,
            active_grants.pending
        )
    } else {
        format!(
            "{} (active={}, standing={}, overdue={}, pending={})",
            active_grants.status,
            active_grants.active,
            active_grants.standing,
            active_grants.overdue_standing,
            active_grants.pending
        )
    };
    let rows = [
        (
            "Daemon",
            format!(
                "build={}  schema={}  git={}",
                st.build_version, st.schema_version, st.git_sha
            ),
        ),
        (
            "Runtime",
            format!(
                "model={}  mode={}  egress={}  ({ugate})",
                st.model_id, effective_mode, st.effective_egress_mode
            ),
        ),
        (
            "Workspace",
            format!(
                "namespace={ns_safe}  active_nodes={}  templates={drift_summary}",
                st.active_nodes
            ),
        ),
        ("Grants", grants_val),
        (
            "Queues",
            format!(
                "provisional_adrs={}, pending_grants={}, overdue_grants={} (run `cortex inbox` for HITL/shadow)",
                pending_provisional_adrs.len(),
                active_grants.pending,
                active_grants.overdue_standing
            ),
        ),
    ];
    for (label, value) in &rows {
        let padded = format!("{label:<10}");
        let _ = writeln!(out, "  {} {value}", mode.cyan(&padded));
    }
    for adr in pending_provisional_adrs.iter().take(3) {
        let (path_safe, _) = crate::tui::escape_for_terminal_review(&adr.path);
        let (reason_safe, _) = crate::tui::escape_for_terminal_review(&adr.reason);
        let _ = writeln!(out, "  {} {path_safe} ({reason_safe})", mode.dim("ADR:"));
    }
    if pending_provisional_adrs.len() > 3 {
        let _ = writeln!(
            out,
            "  {}",
            mode.dim(&format!(
                "... and {} more unsealed ADR(s)",
                pending_provisional_adrs.len() - 3
            ))
        );
    }
    if active_grants.status == "tampered" {
        let _ = writeln!(
            out,
            "  {}",
            mode.red("Run `cortex doctor --only governance` to inspect grant store tamper.")
        );
    } else if !pending_provisional_adrs.is_empty()
        || active_grants.pending > 0
        || active_grants.overdue_standing > 0
    {
        let _ = writeln!(
            out,
            "  {}",
            mode.dim("Run `cortex inbox` in your terminal to inspect all pending items.")
        );
    }
    out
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
    let rt = match crate::runtime_init::build_current_thread_tokio_runtime() {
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
                crate::fmt::print_json(&val);
            } else {
                let effective_mode = st
                    .embedder_mode
                    .as_deref()
                    .unwrap_or_else(|| env_embedder_mode.as_str());
                let mode = crate::fmt::OutputMode::detect_stdout();
                if mode.is_tty {
                    print!(
                        "{}",
                        format_status_tty_block(
                            &st,
                            effective_mode,
                            &template_drift,
                            &pending_provisional_adrs,
                            &active_grants,
                            &mode
                        )
                    );
                } else {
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
            }
            ExitCode::from(EXIT_OK)
        }
        Err(e) => {
            let expected_model =
                crate::neural_embed::artifacts::detect_expected_local_model_id_for_mode(
                    &cortex_home,
                    env_embedder_mode,
                );
            let err_str = e.to_string();
            let code = crate::commands::service_lifecycle::classify_hello_mismatch_code(&err_str);
            let emb = format_status_embedder_line(env_embedder_mode.as_str(), expected_model);
            let msg = if code.is_some() {
                format!("cortex status error: {err_str} ({emb})")
            } else {
                format!(
                    "cortex status error: {err_str}. Run 'cortex serve' or 'cortex service install' to start the local daemon. ({emb})"
                )
            };
            if args.json {
                emit_cli_json_error(CanonicalExitCode::IpcProtocolError, code.as_deref(), &msg);
            } else {
                eprintln!("{msg}");
            }
            ExitCode::from(CanonicalExitCode::IpcProtocolError)
        }
    }
}

pub fn run_toolchain_cli(tc: ToolchainArgs) -> ExitCode {
    if let Err(msg) =
        crate::ipc::peer_process::ensure_human_non_subagent_process("cortex toolchain install")
    {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    let ToolchainSubcommand::Install {
        tool,
        all,
        include_models: _,
        lockfile,
        platform,
        archive,
        from_dir,
        dest_root,
        json,
    } = tc.action;

    let single_name = match (tool, all) {
        (Some(name), false) => Some(name),
        (None, true) => None,
        _ => {
            eprintln!("cortex toolchain install requires `<MODEL_ID>` or `--all` (not both)");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    let mut model_names = Vec::new();
    if let Some(name) = single_name {
        if let Err(err) = validate_safe_model_id(&name) {
            eprintln!("{err}");
            return ExitCode::from(err.exit_code());
        }
        if let Some(kind) = crate::scip_runner::ProjectMarkerKind::from_indexer_binary(&name) {
            eprintln!(
                "cortex toolchain install: `{name}` is a SCIP language indexer managed via its native ecosystem; install with: {}",
                kind.ecosystem_install_hint()
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
        model_names.push(name);
    }

    if archive.is_some() {
        eprintln!(
            "cortex toolchain install: `--archive` is no longer supported; use `--from-dir <DIR>` for offline model installs or ecosystem installers for SCIP indexers"
        );
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }

    if all {
        let mlock_res = match lockfile.as_deref() {
            Some(p) => load_model_lockfile_nofollow(p),
            None => parse_model_lockfile_str(
                EMBEDDED_TOOLCHAINS_LOCK_JSON,
                "embedded toolchains.lock.json",
            ),
        };
        match mlock_res {
            Ok(mlock) => model_names.extend(mlock.models.keys().cloned()),
            Err(err) => {
                eprintln!("{err}");
                return ExitCode::from(err.exit_code());
            }
        }
        if model_names.is_empty() {
            eprintln!("cortex toolchain install: no models declared in lockfile");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    }

    if let Some(ref custom_lf) = lockfile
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

    let model_lock_source = lockfile.map_or(ModelLockSource::Embedded, ModelLockSource::File);
    let mut receipts: Vec<serde_json::Value> = Vec::new();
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
                    println!(
                        "OK: Verified model {} v{} ({}) into {} ({} artifact(s))",
                        r.model_id,
                        r.version,
                        r.target,
                        r.installed_dir.display(),
                        r.artifacts.len()
                    );
                }
                if let Ok(v) = serde_json::to_value(&r) {
                    receipts.push(v);
                }
            }
            Err(err) => {
                eprintln!("{err}");
                return ExitCode::from(err.exit_code());
            }
        }
    }
    if json {
        if receipts.len() == 1 {
            crate::fmt::print_json(&receipts[0]);
        } else {
            crate::fmt::print_json(&receipts);
        }
    }
    ExitCode::from(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_status_tty_block_renders_aligned_fields_and_neutralizes_ansi() {
        let st = crate::ipc::DaemonStatusResponse {
            version: "3.22.0".to_string(),
            build_version: "3.22.0".to_string(),
            git_sha: "abc1234".to_string(),
            protocol_version: "1".to_string(),
            schema_version: "3.6.0".to_string(),
            model_id: "multilingual-e5-small-q8".to_string(),
            embedder_mode: Some("auto".to_string()),
            effective_egress_mode: "LOCAL_ONLY".to_string(),
            bound_namespace: "repo\x1b[31m-ns".to_string(),
            uptime_secs: 42,
            active_nodes: 7,
        };
        let drift = crate::upgrade::WorkspaceDriftStatus::UpToDate {
            version: "3.22.0".to_string(),
            managed_count: 18,
            customized_files: Vec::new(),
        };
        let grants = ActiveGrantsStatusSummary {
            status: "warn".to_string(),
            active: 1,
            standing: 1,
            overdue_standing: 1,
            pending: 2,
            detail: None,
        };
        let rendered = format_status_tty_block(
            &st,
            "auto",
            &drift,
            &[],
            &grants,
            &crate::fmt::OutputMode::plain(),
        );
        assert!(rendered.contains("cortex serve running (v3.22.0, uptime=42s)"));
        assert!(rendered.contains("Daemon"));
        assert!(rendered.contains("Runtime"));
        assert!(rendered.contains("Grants"));
        assert!(rendered.contains("Queues"));
        assert!(rendered.contains("Run `cortex inbox` in your terminal"));
        assert!(!rendered.contains('\x1b'));
        assert!(rendered.contains("<U+001B>"));

        // Color TTY pads label BEFORE applying ANSI escapes and surfaces tampered grant detail.
        let tampered_grants = ActiveGrantsStatusSummary {
            status: "tampered".to_string(),
            active: 0,
            standing: 0,
            overdue_standing: 0,
            pending: 0,
            detail: Some("GRANT_STORE_TAMPERED: bad MAC".to_string()),
        };
        let color_mode = crate::fmt::OutputMode {
            is_tty: true,
            color: true,
            rich: true,
            width: 100,
        };
        let colored = format_status_tty_block(
            &st,
            "auto",
            &drift,
            &[],
            &tampered_grants,
            &color_mode,
        );
        assert!(colored.contains("\x1b[36mDaemon    \x1b[0m"));
        assert!(colored.contains("GRANT_STORE_TAMPERED: bad MAC"));
        assert!(colored.contains("cortex doctor --only governance"));
    }
}
