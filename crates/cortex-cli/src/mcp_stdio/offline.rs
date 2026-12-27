//! Read-only stateless offline fallback for MCP Exocortex tools (`DF-314-27`).
//!
//! Runs strictly on `HookConnectError::DaemonOffline` (never `AuthOrProtocol`), keeping
//! `SqliteOnlyZeroModel` (zero on-disk SQLite opens, zero neural models), fail-closed
//! `verify_policy_lock_nofollow` (`ADR-0003`), strict egress walls, and explicit
//! `offline_stateless: true` advisories.

#![forbid(unsafe_code)]

use super::adr_health_args::{
    HostPathSanitizeCtx, adr_health_tool_ok, finalize_adr_health_response,
    sanitize_host_paths_for_cloud_llm, validate_exact_workspace_namespace,
};
use super::dispatch::tool_ok;
use super::framing::jsonrpc_err;
use super::steelman_args::{check_draft_peer_ancestry_allowed, map_draft_adr_error_to_jsonrpc};
use super::{
    JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_PARAMS, JSONRPC_PERMISSION_DENIED, McpBridgeConfig,
    extract_recall_xml_nonce, finalize_offline_json_reply, format_offline_socratic_response,
    format_offline_steelman_response, strip_active_grants_xml_section,
};
use crate::commands::common::compute_workspace_namespace_readonly;
use crate::harnesses::stateless_fallback::{
    STATELESS_POLICY_TAMPER_BANNER, build_stateless_offline_xml_fallback_with_origin,
};
use crate::ipc::peer_process::{
    PeerAncestryTier, classify_peer_ancestry_tier, inspect_current_process_ancestry,
};
use crate::ipc::{
    AdrHealthRequest, AdrHealthResponse, SocraticRequest, SteelmanRequest, current_euid,
    resolve_authorized_namespace, resolve_client_egress_mode, verify_local_endpoint_from_config,
};
use crate::quality_metrics::inspect_recall_xml_metrics;
use cortex_core::adr_health::{
    AdrHealthConfig, AdrHealthError, DEFAULT_CHURN_COMMIT_THRESHOLD, DEFAULT_CHURN_MIN_AGE_DAYS,
    DEFAULT_MAX_GIT_LOG_COMMITS, evaluate_adr_health,
};
use cortex_core::exocortex_steelman_draft::load_and_validate_draft_adr;
use cortex_core::{
    Constitution, CortexPack, DeterministicEmbedder, QueryLruCache, RcuIndex, Reversibility,
    SocraticExplainRequest, SqlitePool, SteelmanChallengeOptions,
    SteelmanRequest as CoreSteelmanRequest, check_egress_allowed, check_required_axioms,
    enrich_steelman_with_packs_scoped_bounded, execute_socratic_explain,
    execute_steelman_challenge_with_options, load_packs_from_dir_nofollow,
    verify_policy_lock_nofollow,
};
use serde_json::{Value, json};
use std::io;
use std::path::PathBuf;
use std::time::Instant;

pub const OFFLINE_RECALL_ADVISORY: &str = "Daemon offline: serving verified stateless Git/constitution snapshot only (0 SQLite/SCIP/neural recall). Run `cortex serve` or `cortex service install` for full hybrid recall.";
pub const OFFLINE_STEELMAN_ADVISORY: &str = "Daemon offline: serving stateless constitution/pack Steelman challenge only (0 SQLite/SCIP/neural precedent recall). Run `cortex serve` or `cortex service install` for full precedent-grounded review.";
pub const OFFLINE_SOCRATIC_ADVISORY: &str = "Daemon offline: serving stateless constitution Socratic bridge only (0 SQLite/SCIP/neural symbol or ADR recall). Run `cortex serve` or `cortex service install` for full grounded explanations.";
pub const OFFLINE_ADR_HEALTH_ADVISORY: &str = "Daemon offline: serving stateless zero-DB ADR health audit only (0 SQLite sync, CONFLICTS_WITH, SCIP symbol drift, or solo `_cortex/adr_lifecycle.json` pin verification; solo ledger deprecations/contests remain unverified and may report `ADR_LIFECYCLE_UNPINNED`). Run `cortex serve` or `cortex service install` for full daemon-backed checks.";

struct OfflineContext {
    canon_ws_root: PathBuf,
    constitution: Constitution,
    constitution_on_disk: bool,
    repo_path_policy: cortex_core::RepoPathPolicy,
    packs: Vec<CortexPack>,
    authorized_ns: String,
    effective_egress: &'static str,
}

fn offline_denied(id: Value, code: &str, msg: impl Into<String>) -> Value {
    let raw = msg.into();
    let full = if raw.starts_with(code) {
        raw
    } else {
        format!("{code}: {raw}")
    };
    jsonrpc_err(
        id,
        JSONRPC_PERMISSION_DENIED,
        full,
        Some(json!({ "code": code, "offline_stateless": true })),
    )
}

fn prepare_offline_context(
    id: &Value,
    cfg: &McpBridgeConfig,
    requested_ns: Option<&str>,
    load_packs: bool,
) -> Result<OfflineContext, Value> {
    let tamper = |msg: String| offline_denied(id.clone(), "POLICY_TAMPER_DETECTED", msg);
    cortex_core::verify_no_symlink_chain_full(&cfg.workspace_dir).map_err(&tamper)?;
    let canon_ws_root = std::fs::canonicalize(&cfg.workspace_dir)
        .map_err(|e| tamper(format!("workspace_dir canonicalization failed: {e}")))?;
    let ws = canon_ws_root.as_path();

    let live_local_verified =
        cfg.local_endpoint_verified || verify_local_endpoint_from_config(ws);
    let effective_egress =
        resolve_client_egress_mode(cfg.env_egress_mode.as_deref(), live_local_verified);

    // ADR-0003: propagate every `verify_policy_lock_nofollow` error fail-closed.
    let lock_opt = match verify_policy_lock_nofollow(ws) {
        Ok(lock) => lock,
        Err(err) => return Err(tamper(err)),
    };
    let (constitution, constitution_on_disk) = Constitution::load_from_workspace(ws)
        .map_err(|e| tamper(format!("constitution load failed: {e}")))?;

    if let Some(ref lock) = lock_opt {
        if let Err(err) = check_egress_allowed(&lock.effective_controls, effective_egress) {
            let code = if err.starts_with("POLICY_TAMPER_DETECTED") {
                "POLICY_TAMPER_DETECTED"
            } else {
                "POLICY_EGRESS_DENIED"
            };
            return Err(offline_denied(id.clone(), code, err));
        }
        if let Some(ref floor) = lock.parent_controls_floor
            && let Err(err) = check_egress_allowed(floor, effective_egress)
        {
            let code = if err.starts_with("POLICY_TAMPER_DETECTED") {
                "POLICY_TAMPER_DETECTED"
            } else {
                "POLICY_EGRESS_DENIED"
            };
            return Err(offline_denied(id.clone(), code, err));
        }
        if !constitution_on_disk && lock.constitution_blake3.is_some() {
            return Err(tamper(
                "locked `_genesis/constitution.yaml` missing".to_string(),
            ));
        }
        let violations = check_required_axioms(&lock.effective_controls, &constitution);
        if !violations.is_empty() {
            return Err(tamper(violations.join("; ")));
        }
    }

    let packs = if load_packs {
        load_packs_from_dir_nofollow(&ws.join(".cortex-pack")).map_err(|e| tamper(e.to_string()))?
    } else {
        Vec::new()
    };
    let bound_ns = compute_workspace_namespace_readonly(ws);
    let authorized_ns = resolve_authorized_namespace(&bound_ns, requested_ns)
        .map_err(|msg| offline_denied(id.clone(), "NAMESPACE_BOLA_DENIED", msg))?;

    let repo_path_policy = lock_opt
        .as_ref()
        .and_then(|l| cortex_core::RepoPathPolicy::from_controls(&l.effective_controls).ok())
        .unwrap_or_else(cortex_core::RepoPathPolicy::empty);

    Ok(OfflineContext {
        canon_ws_root,
        constitution,
        constitution_on_disk,
        repo_path_policy,
        packs,
        authorized_ns,
        effective_egress,
    })
}

/// Stateless offline fallback for `recall_context` (`DF-314-27`); preserves the standard
/// `cortex serve` / `cortex service install` error whenever no verified snapshot matches.
pub(crate) fn offline_recall_context(
    id: Value,
    query: &str,
    namespace: Option<&str>,
    effective_trace: Option<&str>,
    cfg: &McpBridgeConfig,
    offline_err: &io::Error,
) -> Value {
    let started = Instant::now();
    let ctx = match prepare_offline_context(&id, cfg, namespace, false) {
        Ok(c) => c,
        Err(reply) => return reply,
    };
    let offline_fallback_err = |req_id: Value| super::daemon_offline_jsonrpc_err(req_id, offline_err);
    let Some(raw_xml) = build_stateless_offline_xml_fallback_with_origin(
        &cfg.workspace_dir,
        query,
        effective_trace,
    ) else {
        return offline_fallback_err(id);
    };
    if raw_xml.contains(STATELESS_POLICY_TAMPER_BANNER)
        || raw_xml.contains("POLICY_TAMPER_DETECTED")
    {
        return offline_denied(
            id,
            "POLICY_TAMPER_DETECTED",
            "workspace policy verification failed",
        );
    }

    finalize_offline_recall_xml_reply(id, raw_xml, effective_trace, &ctx, offline_err, started)
}

fn finalize_offline_recall_xml_reply(
    id: Value,
    raw_xml: String,
    effective_trace: Option<&str>,
    ctx: &OfflineContext,
    offline_err: &io::Error,
    started: Instant,
) -> Value {
    let offline_fallback_err = |req_id: Value| super::daemon_offline_jsonrpc_err(req_id, offline_err);
    let is_unverified_ancestry = effective_trace
        .is_some_and(crate::ipc::peer_process::is_reserved_internal_trace_prefix);
    let xml = if is_unverified_ancestry {
        strip_active_grants_xml_section(&raw_xml)
    } else {
        raw_xml
    };
    let (matched_nodes, revoked_count, code_symbols_count, _, _) = inspect_recall_xml_metrics(&xml);
    let active_grants_count = xml.matches("<grant ").count();
    if matched_nodes == 0 && active_grants_count == 0 {
        return offline_fallback_err(id);
    }
    tool_ok(
        id,
        format!("{xml}\n[{OFFLINE_RECALL_ADVISORY}]"),
        json!({
            "offline_stateless": true,
            "offline_advisory": OFFLINE_RECALL_ADVISORY,
            "nonce": extract_recall_xml_nonce(&xml),
            "effective_egress_mode": ctx.effective_egress,
            "bound_namespace": ctx.authorized_ns,
            "matched_nodes": matched_nodes,
            "revoked_count": revoked_count,
            "code_symbols_count": code_symbols_count,
            "active_grants_count": active_grants_count,
            "total_latency_us": started.elapsed().as_micros() as u64,
            "code_db_latency_us": 0,
            "code_db_timed_out": false,
            "scip_aug_us": 0,
            "scip_aug_timed_out": false,
            "cache_hit": false,
            "chatter_abstained": false
        }),
    )
}

/// Stateless offline fallback for `cortex_steelman_challenge`, reusing confined
/// `draft_adr_path` validation, `execute_steelman_challenge_with_options`, and `.cortex-pack`
/// enrichment with zero disk SQLite opens, zero subprocesses, and zero neural models.
pub(crate) fn offline_steelman_challenge(
    id: Value,
    req: SteelmanRequest,
    effective_trace: Option<&str>,
    cfg: &McpBridgeConfig,
) -> Value {
    let inspection = inspect_current_process_ancestry();
    let peer_tier = classify_peer_ancestry_tier(&inspection);
    offline_steelman_challenge_with_peer_tier(id, req, effective_trace, &peer_tier, cfg)
}

/// Deterministic peer-tier entrypoint for offline `cortex_steelman_challenge` enabling hermetic
/// tests and eval probes without depending on host container process ancestry.
pub(crate) fn offline_steelman_challenge_with_peer_tier(
    id: Value,
    req: SteelmanRequest,
    effective_trace: Option<&str>,
    peer_tier: &PeerAncestryTier,
    cfg: &McpBridgeConfig,
) -> Value {
    if req.draft_adr_path.is_some()
        && let Err(msg) = check_draft_peer_ancestry_allowed(peer_tier, effective_trace)
    {
        return offline_denied(id, "PERMISSION_DENIED", msg);
    }
    let ctx = match prepare_offline_context(&id, cfg, req.namespace.as_deref(), true) {
        Ok(c) => c,
        Err(reply) => return reply,
    };
    let validated_draft = match req.draft_adr_path.as_deref() {
        Some(raw_path) => match load_and_validate_draft_adr(
            &ctx.canon_ws_root,
            raw_path,
            ctx.effective_egress,
            current_euid(),
            &ctx.repo_path_policy,
        ) {
            Ok(draft) => Some(draft),
            Err(err) => return map_draft_adr_error_to_jsonrpc(id, err, true),
        },
        None => None,
    };
    let mut effective_rev = req
        .reversibility
        .parse()
        .unwrap_or(Reversibility::OneWayDoor);
    if validated_draft
        .as_ref()
        .is_some_and(|d| d.declared_reversibility == Some(Reversibility::OneWayDoor))
    {
        effective_rev = Reversibility::OneWayDoor;
    }

    let out = match (|| -> rusqlite::Result<_> {
        let core_req = CoreSteelmanRequest {
            decision_summary: &req.decision_summary,
            reversibility: effective_rev,
            namespace: &ctx.authorized_ns,
            egress_mode: ctx.effective_egress,
        };
        let mem_pool = SqlitePool::open_cortex_in_memory(1)?;
        let now_iso = crate::serve::monotonic_iso8601_utc();
        let mut resp = execute_steelman_challenge_with_options(
            &mem_pool,
            None,
            &RcuIndex::new(cortex_core::active_quant_profile_id()),
            &DeterministicEmbedder::default(),
            None,
            &QueryLruCache::new(4),
            &ctx.constitution,
            &core_req,
            &SteelmanChallengeOptions {
                changed_files: &req.changed_files,
                now_iso_opt: Some(now_iso.as_str()),
                draft: validated_draft.as_ref(),
                drift_ctx: None,
                prebuilt_drift: None,
                live_snapshot_for_draft: false,
            },
        )?;
        enrich_steelman_with_packs_scoped_bounded(
            &mut resp,
            &ctx.packs,
            None,
            &ctx.constitution,
            &req.changed_files,
            &ctx.authorized_ns,
            ctx.effective_egress,
            Some(Instant::now() + cortex_core::DEFAULT_STEELMAN_SCIP_DEADLINE),
        )?;
        let draft_globs: &[String] = validated_draft
            .as_ref()
            .map(|d| d.path_globs.as_slice())
            .unwrap_or(&[]);
        cortex_core::exocortex_risk_lenses::apply_repo_policy_protected_path_lens_with_globs(
            &mut resp,
            &req.changed_files,
            draft_globs,
            ctx.effective_egress,
            &ctx.repo_path_policy,
        );
        Ok(resp)
    })() {
        Ok(resp) => resp,
        Err(e) => {
            return jsonrpc_err(
                id,
                JSONRPC_INTERNAL_ERROR,
                format!("offline cortex_steelman_challenge failed: {e}"),
                Some(json!({ "offline_stateless": true })),
            );
        }
    };

    let suggested_adr_uid = match cortex_core::scan_workspace_adr_uids_nofollow(&ctx.canon_ws_root) {
        Ok(occupied) => {
            let (yyyymmdd, _) = cortex_core::current_utc_yyyymmdd_and_iso_date();
            cortex_core::generate_collision_safe_adr_uid_with(&yyyymmdd, |cand| {
                Ok(occupied.contains(&cand.to_ascii_uppercase()))
            })
            .ok()
        }
        Err(cortex_core::AdrScanError::Tamper(msg)) => {
            return jsonrpc_err(
                id,
                JSONRPC_PERMISSION_DENIED,
                msg,
                Some(json!({ "code": "POLICY_TAMPER_DETECTED", "offline_stateless": true })),
            );
        }
        Err(cortex_core::AdrScanError::LimitOrIo(_)) => None,
    };

    let resp = format_offline_steelman_response(out, suggested_adr_uid);
    finalize_offline_json_reply(
        id,
        &resp,
        OFFLINE_STEELMAN_ADVISORY,
        ctx.effective_egress,
        ctx.constitution_on_disk,
        &resp.counter_thesis,
    )
}

/// Stateless offline fallback for `cortex_socratic_explain` (`DF-314-27`), reusing
/// `execute_socratic_explain(None, ...)` directly with zero SQLite DB opens and zero models.
pub(crate) fn offline_socratic_explain(
    id: Value,
    req: SocraticRequest,
    cfg: &McpBridgeConfig,
) -> Value {
    let concept = req.concept.trim();
    if concept.is_empty() {
        return jsonrpc_err(
            id,
            JSONRPC_INVALID_PARAMS,
            "cortex_socratic_explain requires a non-empty `concept`",
            None,
        );
    }
    let ctx = match prepare_offline_context(&id, cfg, req.namespace.as_deref(), false) {
        Ok(c) => c,
        Err(reply) => return reply,
    };
    let core_req = SocraticExplainRequest {
        concept,
        scip_symbol_opt: req.scip_symbol_opt.as_deref(),
        namespace: &ctx.authorized_ns,
        egress_mode: ctx.effective_egress,
    };
    let out = match execute_socratic_explain(None, &ctx.constitution, &core_req) {
        Ok(resp) => resp,
        Err(e) => {
            return jsonrpc_err(
                id,
                JSONRPC_INTERNAL_ERROR,
                format!("offline cortex_socratic_explain failed: {e}"),
                Some(json!({ "offline_stateless": true })),
            );
        }
    };
    let resp = format_offline_socratic_response(out);
    finalize_offline_json_reply(
        id,
        &resp,
        OFFLINE_SOCRATIC_ADVISORY,
        ctx.effective_egress,
        ctx.constitution_on_disk,
        &resp.synthesis_prompt,
    )
}

/// Stateless zero-DB offline fallback for `cortex_adr_health` (`ADR-20261223-98F827`):
/// executes strictly on `HookConnectError::DaemonOffline` with `0` SQLite opens and `0`
/// `$CORTEX_HOME` reads (`db_path: None`, `code_db_path: None`, `cortex_home: None`).
pub(crate) fn offline_adr_health(id: Value, req: AdrHealthRequest, cfg: &McpBridgeConfig) -> Value {
    let started = Instant::now();
    let ch_env = std::env::var_os("CORTEX_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let ctx = match prepare_offline_context(&id, cfg, None, false) {
        Ok(c) => c,
        Err(mut reply) => {
            if cfg.effective_egress_mode() != "strictly_local"
                && let Some(msg) = reply.pointer("/error/message").and_then(Value::as_str)
            {
                let clean = sanitize_host_paths_for_cloud_llm(
                    msg,
                    HostPathSanitizeCtx {
                        cortex_home: ch_env.as_deref(),
                        workspace: Some(&cfg.workspace_dir),
                        ..Default::default()
                    },
                );
                if let Some(slot) = reply.pointer_mut("/error/message") {
                    *slot = Value::String(clean);
                }
            }
            return reply;
        }
    };
    let is_cloud_llm = ctx.effective_egress != "strictly_local";
    let sanitize_ctx = HostPathSanitizeCtx {
        cortex_home: ch_env.as_deref(),
        workspace: Some(&ctx.canon_ws_root),
        ..Default::default()
    };
    let sanitize_err = |msg: String| -> String {
        if is_cloud_llm {
            sanitize_host_paths_for_cloud_llm(&msg, sanitize_ctx)
        } else {
            msg
        }
    };

    if let Err((code, msg)) =
        validate_exact_workspace_namespace(&ctx.authorized_ns, req.namespace.as_deref())
    {
        let rpc_code = if code == "CLI_USAGE_ERROR" {
            JSONRPC_INVALID_PARAMS
        } else {
            JSONRPC_PERMISSION_DENIED
        };
        return jsonrpc_err(
            id,
            rpc_code,
            sanitize_err(msg),
            Some(json!({ "code": code, "offline_stateless": true })),
        );
    }

    let health_cfg = AdrHealthConfig {
        workspace: ctx.canon_ws_root.clone(),
        namespace: ctx.authorized_ns.clone(),
        db_path: None,
        code_db_path: None,
        cortex_home: None,
        effective_egress: ctx.effective_egress.to_string(),
        now_iso: crate::serve::monotonic_iso8601_utc(),
        expected_euid: current_euid(),
        strict: req.strict,
        allow_shm_create: false,
        churn_min_age_days: DEFAULT_CHURN_MIN_AGE_DAYS,
        churn_commit_threshold: DEFAULT_CHURN_COMMIT_THRESHOLD,
        max_git_log_commits: DEFAULT_MAX_GIT_LOG_COMMITS,
        vanilla: false,
        adr_dir_override: None,
    };

    let report = match evaluate_adr_health(&health_cfg) {
        Ok(r) => r,
        Err(AdrHealthError::Tamper(msg)) => {
            return offline_denied(id, "POLICY_TAMPER_DETECTED", sanitize_err(msg));
        }
        Err(AdrHealthError::UsageOrLimit(msg)) => {
            return jsonrpc_err(
                id,
                JSONRPC_INVALID_PARAMS,
                format!("CLI_USAGE_ERROR: {}", sanitize_err(msg)),
                Some(json!({ "code": "CLI_USAGE_ERROR", "offline_stateless": true })),
            );
        }
    };

    let resp = AdrHealthResponse {
        report,
        effective_egress_mode: ctx.effective_egress.to_string(),
        bound_namespace: ctx.authorized_ns,
        findings_truncated: false,
        total_findings_before_cap: 0,
        offline_stateless: true,
        offline_advisory: Some(OFFLINE_ADR_HEALTH_ADVISORY.to_string()),
        total_latency_us: started.elapsed().as_micros() as u64,
    };
    let finalized = finalize_adr_health_response(resp, is_cloud_llm, sanitize_ctx);
    adr_health_tool_ok(id, &finalized)
}

#[cfg(test)]
#[path = "tests/offline.rs"]
mod tests;
