//! Authenticated UDS RPC request dispatcher enforcing subagent/peer privilege gates (`#15`, `#61`)
//! and workspace namespace BOLA boundaries (`#14`, `#16`).

#![forbid(unsafe_code)]

use crate::cli::parse_scip_sensitivity_arg;
use crate::ipc::peer_process::{
    PeerCredentials, UNPRIVILEGED_PEER_TRACE, verify_privileged_human_peer,
};
use crate::ipc::{resolve_authorized_namespace, DaemonStatusResponse, IpcRequest, IpcResponse};
use crate::runtime_init::active_quant_profile_id;
use crate::scip_runner::DEFAULT_SCIP_TIMEOUT;
use crate::serve::rpc_handlers::{execute_recall_context, execute_request_access};
use crate::serve::{AuthenticatedSession, DaemonState};
use cortex_core::Sensitivity;
use std::sync::atomic::Ordering;
use std::sync::Arc;

fn err_resp(code: &str, message: impl Into<String>) -> IpcResponse {
    IpcResponse::Error {
        code: code.to_string(),
        message: message.into(),
    }
}

fn require_session_gate(
    allowed: bool,
    sess: &AuthenticatedSession,
    peer_creds: &PeerCredentials,
    op_label: &str,
) -> Option<IpcResponse> {
    if !allowed {
        return Some(err_resp(
            "PERMISSION_DENIED",
            format!(
                "SelfCorroborationForbidden: {op_label} is forbidden for subagent or unverified peer sessions"
            ),
        ));
    }
    if let Err(msg) = verify_privileged_human_peer(peer_creds, sess.origin_trace_id.as_deref()) {
        return Some(err_resp("PERMISSION_DENIED", msg));
    }
    None
}

fn require_verified_human_session(
    sess: &AuthenticatedSession,
    peer_creds: &PeerCredentials,
    op_label: &str,
) -> Option<IpcResponse> {
    require_session_gate(sess.allows_tier_a_human_admin(), sess, peer_creds, op_label)
}

fn require_tier_c_provisional_session(
    sess: &AuthenticatedSession,
    peer_creds: &PeerCredentials,
    op_label: &str,
) -> Option<IpcResponse> {
    require_session_gate(
        sess.allows_tier_c_provisional_input(),
        sess,
        peer_creds,
        op_label,
    )
}

fn fallback_unprivileged_trace(allowed: bool, sess: &AuthenticatedSession) -> Option<&str> {
    if allowed {
        None
    } else {
        Some(
            sess.origin_trace_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(UNPRIVILEGED_PEER_TRACE),
        )
    }
}

/// Dispatch one authenticated `IpcRequest`, returning `(response, close_connection)`.
pub(crate) fn dispatch_authenticated_request(
    sess: &AuthenticatedSession,
    peer_creds: &PeerCredentials,
    req: IpcRequest,
    state: &DaemonState,
) -> (IpcResponse, bool) {
    let mut sess_live_storage;
    let sess = if sess.effective_egress_mode == "strictly_local"
        && !state.config.local_endpoint_verified
        && !crate::ipc::verify_local_endpoint_from_config(&sess.canonical_workspace_root)
    {
        sess_live_storage = sess.clone();
        sess_live_storage.effective_egress_mode = "cloud_llm";
        &sess_live_storage
    } else {
        sess
    };

    match req {
        IpcRequest::Hello(_) => (
            err_resp("DUPLICATE_HELLO", "HELLO already completed on this connection"),
            true,
        ),
        IpcRequest::RecallContext(r) => match execute_recall_context(&r, sess, state) {
            Ok(ok) => (IpcResponse::RecallContext(ok), false),
            Err((code, message)) => (IpcResponse::Error { code, message }, false),
        },
        IpcRequest::SteelmanChallenge(r) => {
            if r.draft_adr_path.is_some()
                && let Err(msg) = crate::mcp_stdio::steelman_args::check_draft_peer_ancestry_allowed(
                    &sess.peer_tier,
                    sess.origin_trace_id.as_deref(),
                )
            {
                return (err_resp("PERMISSION_DENIED", msg), false);
            }
            let resp = match resolve_authorized_namespace(&sess.bound_namespace, r.namespace.as_deref()) {
                Ok(auth_ns) => match state.backend.steelman_challenge(
                    &sess.canonical_workspace_root,
                    &auth_ns,
                    sess.effective_egress_mode,
                    &r,
                ) {
                    Ok(ok) => IpcResponse::SteelmanChallenge(ok),
                    Err(message) => {
                        let code = if message.starts_with("POLICY_TAMPER_DETECTED") {
                            "POLICY_TAMPER_DETECTED"
                        } else if message.starts_with("POLICY_EGRESS_DENIED") {
                            "POLICY_EGRESS_DENIED"
                        } else if message.starts_with("PERMISSION_DENIED") {
                            "PERMISSION_DENIED"
                        } else if message.starts_with("NAMESPACE_BOLA_DENIED") {
                            "NAMESPACE_BOLA_DENIED"
                        } else if message.starts_with("ADR_LINT_FAILED") {
                            "ADR_LINT_FAILED"
                        } else if message.starts_with("INVALID_PARAMS") {
                            "INVALID_PARAMS"
                        } else if message.starts_with("INVALID_REQUEST") {
                            "INVALID_REQUEST"
                        } else {
                            "STEELMAN_BACKEND_ERROR"
                        };
                        err_resp(code, message)
                    }
                },
                Err(msg) => err_resp("NAMESPACE_BOLA_DENIED", msg),
            };
            (resp, false)
        }
        IpcRequest::TeachRule(r) => {
            if let Some(denied) = require_tier_c_provisional_session(sess, peer_creds, "cortex_teach_rule") {
                return (denied, false);
            }
            let resp = match resolve_authorized_namespace(&sess.bound_namespace, r.namespace.as_deref()) {
                Ok(auth_ns) => match state.backend.teach_rule(
                    &sess.canonical_workspace_root,
                    &auth_ns,
                    sess.effective_egress_mode,
                    sess.origin_trace_id.as_deref(),
                    &r,
                ) {
                    Ok(ok) => IpcResponse::TeachRule(ok),
                    Err(message) => {
                        let code = if message.starts_with("POLICY_TAMPER_DETECTED") {
                            "POLICY_TAMPER_DETECTED"
                        } else if message.starts_with("POLICY_EGRESS_DENIED") {
                            "POLICY_EGRESS_DENIED"
                        } else if message.contains("PermissionDenied") || message.contains("PERMISSION_DENIED") {
                            "PERMISSION_DENIED"
                        } else {
                            "TEACH_RULE_BACKEND_ERROR"
                        };
                        err_resp(code, message)
                    }
                },
                Err(msg) => err_resp("NAMESPACE_BOLA_DENIED", msg),
            };
            (resp, false)
        }
        IpcRequest::SocraticExplain(r) => {
            let resp = match resolve_authorized_namespace(&sess.bound_namespace, r.namespace.as_deref()) {
                Ok(auth_ns) => match state.backend.socratic_explain(
                    &sess.canonical_workspace_root,
                    &auth_ns,
                    sess.effective_egress_mode,
                    &r,
                ) {
                    Ok(ok) => IpcResponse::SocraticExplain(ok),
                    Err(message) => {
                        let code = if message.starts_with("POLICY_TAMPER_DETECTED") {
                            "POLICY_TAMPER_DETECTED"
                        } else if message.starts_with("POLICY_EGRESS_DENIED") {
                            "POLICY_EGRESS_DENIED"
                        } else if message.starts_with("INVALID_REQUEST") {
                            "INVALID_REQUEST"
                        } else {
                            "SOCRATIC_BACKEND_ERROR"
                        };
                        err_resp(code, message)
                    }
                },
                Err(msg) => err_resp("NAMESPACE_BOLA_DENIED", msg),
            };
            (resp, false)
        }
        IpcRequest::RequestAccess(r) => {
            if let Some(denied) = require_tier_c_provisional_session(sess, peer_creds, "cortex_request_access") {
                return (denied, false);
            }
            match execute_request_access(&r, sess, state) {
                Ok(ok) => (IpcResponse::RequestAccess(ok), false),
                Err((code, message)) => (IpcResponse::Error { code, message }, false),
            }
        }
        IpcRequest::IngestTranscript(r) => {
            let effective_ingest_trace =
                fallback_unprivileged_trace(sess.allows_tier_c_provisional_input(), sess);
            let resp = match resolve_authorized_namespace(&sess.bound_namespace, r.namespace.as_deref()) {
                Ok(auth_ns) => match state.backend.ingest_transcript(
                    &sess.canonical_workspace_root,
                    &auth_ns,
                    effective_ingest_trace,
                    &r,
                ) {
                    Ok(ok) => IpcResponse::IngestTranscript(ok),
                    Err(message) => err_resp("INGEST_TRANSCRIPT_ERROR", message),
                },
                Err(msg) => err_resp("NAMESPACE_BOLA_DENIED", msg),
            };
            (resp, false)
        }
        IpcRequest::RunScip(r) => {
            if r.custom_cmd.is_some()
                && let Some(denied) = require_verified_human_session(sess, peer_creds, "run_scip(custom_cmd)")
            {
                return (denied, false);
            }
            if r.timeout_secs.is_some_and(|s| s > DEFAULT_SCIP_TIMEOUT.as_secs())
                && let Some(denied) = require_verified_human_session(sess, peer_creds, "run_scip(timeout>180s)")
            {
                return (denied, false);
            }
            if let Some(ref raw_sens) = r.sensitivity {
                match parse_scip_sensitivity_arg(raw_sens) {
                    Ok(Sensitivity::LocalOnly) => {}
                    Ok(_) => {
                        if let Some(denied) =
                            require_verified_human_session(sess, peer_creds, "run_scip(sensitivity)")
                        {
                            return (denied, false);
                        }
                    }
                    Err(msg) => return (err_resp("INVALID_REQUEST", msg), false),
                }
            }
            let scip_trace =
                fallback_unprivileged_trace(sess.allows_tier_a_human_admin(), sess);
            let resp = match resolve_authorized_namespace(&sess.bound_namespace, r.namespace.as_deref()) {
                Ok(auth_ns) => {
                    let run_res = match state.backend.as_cortex_backend() {
                        Some(cb) => cb.exec_run_scip_with_shutdown(
                            &sess.canonical_workspace_root,
                            &auth_ns,
                            scip_trace,
                            &r,
                            Some(Arc::clone(&state.shutdown_flag)),
                        ),
                        None => state.backend.run_scip(
                            &sess.canonical_workspace_root,
                            &auth_ns,
                            scip_trace,
                            &r,
                        ),
                    };
                    match run_res {
                        Ok(ok) => IpcResponse::RunScip(ok),
                        Err(message) => {
                            let code = if message.starts_with("POLICY_TAMPER_DETECTED") {
                                "POLICY_TAMPER_DETECTED"
                            } else if message.starts_with("INVALID_REQUEST") {
                                "INVALID_REQUEST"
                            } else if message.contains("PermissionDenied") || message.contains("PERMISSION_DENIED") {
                                "PERMISSION_DENIED"
                            } else {
                                "RUN_SCIP_BACKEND_ERROR"
                            };
                            err_resp(code, message)
                        }
                    }
                }
                Err(msg) => err_resp("NAMESPACE_BOLA_DENIED", msg),
            };
            (resp, false)
        }
        IpcRequest::AdrHealth(r) => {
            let resp = match crate::mcp_stdio::adr_health_args::validate_exact_workspace_namespace(
                &sess.bound_namespace,
                r.namespace.as_deref(),
            ) {
                Ok(()) => match state.backend.adr_health(
                    &sess.canonical_workspace_root,
                    &sess.bound_namespace,
                    sess.effective_egress_mode,
                    &r,
                ) {
                    Ok(ok) => IpcResponse::AdrHealth(ok),
                    Err(message) => {
                        let code = if message.starts_with("POLICY_TAMPER_DETECTED") {
                            "POLICY_TAMPER_DETECTED"
                        } else if message.starts_with("POLICY_EGRESS_DENIED") {
                            "POLICY_EGRESS_DENIED"
                        } else if message.starts_with("NAMESPACE_BOLA_DENIED") {
                            "NAMESPACE_BOLA_DENIED"
                        } else if message.starts_with("CLI_USAGE_ERROR") {
                            "CLI_USAGE_ERROR"
                        } else {
                            "ADR_HEALTH_BACKEND_ERROR"
                        };
                        err_resp(code, message)
                    }
                },
                Err((code, msg)) => err_resp(code, msg),
            };
            (resp, false)
        }
        IpcRequest::Status => {
            if let Some(cb) = state.backend.as_cortex_backend() {
                let _ = cb.sync_verified_workspace_constitution(
                    &sess.canonical_workspace_root,
                    &sess.bound_namespace,
                );
            }
            let active_nodes = state.backend.active_node_count(&sess.bound_namespace).unwrap_or(0);
            let live_model_id: &str = match state.backend.as_cortex_backend() {
                Some(backend) => backend.active_model_id(),
                None => active_quant_profile_id(),
            };
            let embedder_mode = state
                .backend
                .as_cortex_backend()
                .map(|b| b.embedder_mode().as_str().to_string());
            let resp = IpcResponse::Status(DaemonStatusResponse {
                version: crate::CORTEX_CLI_VERSION.to_string(),
                build_version: crate::CORTEX_BUILD_VERSION.to_string(),
                git_sha: crate::CORTEX_GIT_SHA.to_string(),
                protocol_version: state.config.expected_version.clone(),
                schema_version: cortex_core::CORTEX_SCHEMA_VERSION.to_string(),
                model_id: live_model_id.to_string(),
                embedder_mode,
                effective_egress_mode: sess.effective_egress_mode.to_string(),
                bound_namespace: sess.bound_namespace.clone(),
                uptime_secs: state.started_at.elapsed().as_secs(),
                active_nodes,
            });
            (resp, false)
        }
        IpcRequest::Shutdown => {
            if let Some(denied) = require_verified_human_session(sess, peer_creds, "shutdown") {
                return (denied, false);
            }
            state.shutdown_flag.store(true, Ordering::SeqCst);
            (IpcResponse::ShuttingDown, true)
        }
    }
}

#[cfg(test)]
#[path = "tests/dispatch.rs"]
mod tests;
