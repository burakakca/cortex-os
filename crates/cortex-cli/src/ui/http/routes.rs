//! Authenticated GET/POST HTTP route handlers for `cortex ui` (`#8`, `#9`, `#10`, `#14`).

#![forbid(unsafe_code)]

use super::parser::{write_http_response, write_json_err};
use super::routes_extra::{
    handle_get_adr_health, handle_get_grants, handle_get_policy, handle_get_shadow,
    handle_get_webauthn_credentials,
};
use super::{get_or_open_backend, UiSharedState};
use crate::ipc::current_euid;
use crate::serve::rpc_admin::{
    handle_promote_challenge_with_backend, handle_promote_commit_with_backend,
    handle_promote_reject_with_backend, PromoteCallerContext, PromoteChallengeRequest,
    PromoteCommitRequest,
};
use crate::ui::assets::{APP_JS, INDEX_HTML};
use cortex_admin::AdminReadStore;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use tokio::net::TcpStream;

#[derive(Debug, Deserialize)]
struct UiRejectBody {
    mutation_id: String,
    challenge_hex: String,
    reviewer_id: String,
    auth_kind: String,
    proof_payload: String,
    reason: String,
}

fn parse_json_or_400<T: DeserializeOwned>(
    body: &[u8],
) -> Result<T, (u16, &'static str, &'static str, &'static str)> {
    serde_json::from_slice::<T>(body)
        .map_err(|_| (400, "Bad Request", "BAD_JSON", "invalid request JSON"))
}

async fn write_rpc_result<T: serde::Serialize>(
    stream: &mut TcpStream,
    res: Result<T, (String, String)>,
) {
    match res {
        Ok(val) => {
            let bytes = serde_json::to_vec(&val).unwrap_or_default();
            write_http_response(stream, 200, "OK", "application/json", &bytes).await;
        }
        Err((code, msg)) => {
            let (st, reason) = if code.contains("AUTH")
                || code.contains("WEBAUTHN")
                || code.contains("PERMISSION")
                || code.contains("BOLA")
                || code.contains("MISMATCH")
                || code.contains("TAMPER")
                || code.contains("CRYPTO")
            {
                (403, "Forbidden")
            } else {
                (400, "Bad Request")
            };
            write_json_err(stream, st, reason, &code, &msg).await;
        }
    }
}

pub(crate) async fn handle_get_route(stream: &mut TcpStream, path: &str, shared: &UiSharedState) {
    if path == "/" {
        write_http_response(
            stream,
            200,
            "OK",
            "text/html; charset=utf-8",
            INDEX_HTML.as_bytes(),
        )
        .await;
        return;
    }
    if path == "/app.js" {
        write_http_response(
            stream,
            200,
            "OK",
            "application/javascript; charset=utf-8",
            APP_JS.as_bytes(),
        )
        .await;
        return;
    }
    match path {
        "/api/grants" => {
            handle_get_grants(stream, shared).await;
            return;
        }
        "/api/adr-health" => {
            handle_get_adr_health(stream, shared).await;
            return;
        }
        "/api/policy" => {
            handle_get_policy(stream, shared).await;
            return;
        }
        "/api/webauthn/credentials" => {
            handle_get_webauthn_credentials(stream, shared).await;
            return;
        }
        _ => {}
    }
    // Reject unknown routes (such as unauthenticated browser `GET /favicon.ico`) BEFORE touching
    // SQLite so unknown paths never trigger DB opens or leak filesystem error strings.
    if !matches!(
        path,
        "/api/shadow"
            | "/api/overview"
            | "/api/hitl"
            | "/api/nodes"
            | "/api/rules"
            | "/api/events"
            | "/api/finops"
    ) {
        write_json_err(stream, 404, "Not Found", "NOT_FOUND", "unknown route").await;
        return;
    }
    let store = match AdminReadStore::open_wal_safe(
        &shared.config.cortex_db_path,
        shared.config.events_db_path.as_deref(),
        Some(&shared.config.workspace_root),
        current_euid(),
        false,
    ) {
        Ok(s) => s,
        Err(e) => {
            let msg = e.to_string();
            let (st, reason, code) = if msg.contains("POLICY_TAMPER_DETECTED") {
                (403, "Forbidden", "POLICY_TAMPER_DETECTED")
            } else {
                (500, "Internal Server Error", "ADMIN_STORE_ERROR")
            };
            write_json_err(stream, st, reason, code, &msg).await;
            return;
        }
    };
    if path == "/api/shadow" {
        handle_get_shadow(stream, &store, shared).await;
        return;
    }
    let ns = Some(shared.authorized_namespace.as_str());
    let redact_local = !shared.config.local_endpoint_verified;
    let json_res: anyhow::Result<Vec<u8>> = match path {
        "/api/overview" => store
            .overview_for_namespace_scoped(ns, shared.config.local_endpoint_verified)
            .and_then(|v| Ok(serde_json::to_vec(&v)?)),
        "/api/hitl" => store
            .list_pending_hitl_for_namespace(ns, 200)
            .and_then(|mut v| {
                if redact_local {
                    crate::serve::rpc_admin::redact_local_only_pending_hitl_items(&store, &mut v);
                }
                Ok(serde_json::to_vec(&v)?)
            }),
        "/api/nodes" => store
            .list_nodes_scoped(ns, None, None, redact_local, 200)
            .and_then(|v| Ok(serde_json::to_vec(&v)?)),
        "/api/rules" => store
            .list_rules_scoped(shared.config.local_endpoint_verified)
            .and_then(|v| Ok(serde_json::to_vec(&v)?)),
        "/api/events" => store
            .list_governance_events_for_namespace(ns, 100)
            .and_then(|events| Ok((events, store.violation_heatmap_for_namespace(ns, 30, 50)?)))
            .and_then(|(events, heatmap)| {
                Ok(serde_json::to_vec(&serde_json::json!({
                    "events": events,
                    "heatmap": heatmap,
                }))?)
            }),
        "/api/finops" => store
            .finops_report_for_namespace(ns, 30)
            .and_then(|v| Ok(serde_json::to_vec(&v)?)),
        _ => {
            write_json_err(stream, 404, "Not Found", "NOT_FOUND", "unknown route").await;
            return;
        }
    };
    match json_res {
        Ok(bytes) => write_http_response(stream, 200, "OK", "application/json", &bytes).await,
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("POLICY_TAMPER_DETECTED") {
                write_json_err(stream, 403, "Forbidden", "POLICY_TAMPER_DETECTED", &msg).await;
            } else {
                write_json_err(stream, 500, "Internal Server Error", "QUERY_ERROR", &msg).await;
            }
        }
    }
}

pub(crate) async fn handle_post_route(
    stream: &mut TcpStream,
    path: &str,
    body: &[u8],
    shared: &UiSharedState,
) {
    let backend = match get_or_open_backend(shared) {
        Ok(b) => b,
        Err(e) => {
            write_json_err(stream, 500, "Internal Server Error", "BACKEND_ERROR", &e).await;
            return;
        }
    };
    let origin_127 = format!("http://127.0.0.1:{}", shared.bound_port);
    let origin_loc = format!("http://localhost:{}", shared.bound_port);
    let origin_v6 = format!("http://[::1]:{}", shared.bound_port);
    let origins = [origin_127.as_str(), origin_loc.as_str(), origin_v6.as_str()];
    let wa_store = shared.config.webauthn_store_path.as_deref();
    // Explicitly bind to authenticated HTTP UI session (NEVER fabricate `Some(std::process::id())`, `#8`).
    let caller = PromoteCallerContext::HttpUiSession {
        csrf_verified: true,
        origin_trace_id: None,
        has_controlling_tty: shared.has_controlling_tty,
    };

    match path {
        "/api/hitl/challenge" => match parse_json_or_400::<PromoteChallengeRequest>(body) {
            Ok(req) => {
                let res = handle_promote_challenge_with_backend(
                    &backend,
                    &shared.config.workspace_root,
                    &shared.authorized_namespace,
                    caller,
                    &shared.challenges,
                    &req,
                );
                write_rpc_result(stream, res).await;
            }
            Err((s, r, c, m)) => write_json_err(stream, s, r, c, m).await,
        },
        "/api/hitl/promote" => match parse_json_or_400::<PromoteCommitRequest>(body) {
            Ok(req) => {
                let res = handle_promote_commit_with_backend(
                    &backend,
                    &shared.config.workspace_root,
                    &shared.authorized_namespace,
                    caller,
                    &shared.challenges,
                    wa_store,
                    &origins,
                    &req,
                );
                write_rpc_result(stream, res).await;
            }
            Err((s, r, c, m)) => write_json_err(stream, s, r, c, m).await,
        },
        "/api/hitl/reject" => match parse_json_or_400::<UiRejectBody>(body) {
            Ok(req) => {
                let commit_req = PromoteCommitRequest {
                    mutation_id: req.mutation_id,
                    challenge_hex: req.challenge_hex,
                    reviewer_id: req.reviewer_id,
                    auth_kind: req.auth_kind,
                    proof_payload: req.proof_payload,
                    target_sensitivity: None,
                    note: None,
                };
                let res = handle_promote_reject_with_backend(
                    &backend,
                    &shared.config.workspace_root,
                    &shared.authorized_namespace,
                    caller,
                    &shared.challenges,
                    wa_store,
                    &origins,
                    &commit_req,
                    &req.reason,
                );
                write_rpc_result(stream, res).await;
            }
            Err((s, r, c, m)) => write_json_err(stream, s, r, c, m).await,
        },
        _ => write_json_err(stream, 404, "Not Found", "NOT_FOUND", "unknown POST route").await,
    }
}
