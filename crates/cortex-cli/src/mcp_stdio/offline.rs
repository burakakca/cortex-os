//! Read-only stateless offline fallback for MCP Exocortex tools (`DF-314-27`).
//!
//! Runs strictly on `HookConnectError::DaemonOffline` (never `AuthOrProtocol`), keeping
//! `SqliteOnlyZeroModel` (zero on-disk SQLite opens, zero neural models), fail-closed
//! `verify_policy_lock_nofollow` (`ADR-0003`), strict egress walls, and explicit
//! `offline_stateless: true` advisories.

#![forbid(unsafe_code)]

use super::dispatch::tool_ok;
use super::framing::jsonrpc_err;
use super::{
    JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_PARAMS, JSONRPC_PERMISSION_DENIED, McpBridgeConfig,
    extract_recall_xml_nonce, finalize_offline_json_reply,
    format_offline_socratic_response, format_offline_steelman_response,
    strip_active_grants_xml_section,
};
use crate::commands::common::compute_workspace_namespace_readonly;
use crate::harnesses::stateless_fallback::{
    STATELESS_POLICY_TAMPER_BANNER, build_stateless_offline_xml_fallback_with_origin,
};
use crate::ipc::{SocraticRequest, SteelmanRequest, resolve_authorized_namespace};
use crate::quality_metrics::inspect_recall_xml_metrics;
use cortex_core::{
    Constitution, CortexPack, DeterministicEmbedder, QueryLruCache, RcuIndex, Reversibility,
    SocraticExplainRequest, SqlitePool, SteelmanRequest as CoreSteelmanRequest,
    check_egress_allowed, check_required_axioms, enrich_steelman_with_packs_scoped_bounded,
    execute_socratic_explain, execute_steelman_challenge_for_paths, load_packs_from_dir_nofollow,
    verify_policy_lock_nofollow,
};
use serde_json::{Value, json};
use std::io;
use std::time::Instant;

pub const OFFLINE_RECALL_ADVISORY: &str = "Daemon offline: serving verified stateless Git/constitution snapshot only (0 SQLite/SCIP/neural recall). Run `cortex serve` or `cortex service install` for full hybrid recall.";
pub const OFFLINE_STEELMAN_ADVISORY: &str = "Daemon offline: serving stateless constitution/pack Steelman challenge only (0 SQLite/SCIP/neural precedent recall). Run `cortex serve` or `cortex service install` for full precedent-grounded review.";
pub const OFFLINE_SOCRATIC_ADVISORY: &str = "Daemon offline: serving stateless constitution Socratic bridge only (0 SQLite/SCIP/neural symbol or ADR recall). Run `cortex serve` or `cortex service install` for full grounded explanations.";

struct OfflineContext {
    constitution: Constitution,
    constitution_on_disk: bool,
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
    let ws = &cfg.workspace_dir;
    let effective_egress = cfg.effective_egress_mode();
    let tamper = |msg: String| offline_denied(id.clone(), "POLICY_TAMPER_DETECTED", msg);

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
        .map_err(|msg| offline_denied(id.clone(), "PermissionDenied", msg))?;

    Ok(OfflineContext {
        constitution,
        constitution_on_disk,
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
            "cache_hit": false,
            "chatter_abstained": false
        }),
    )
}

/// Stateless offline fallback for `cortex_steelman_challenge` (`DF-314-27`), reusing
/// `execute_steelman_challenge_for_paths` and `.cortex-pack` enrichment with zero disk SQLite/models.
pub(crate) fn offline_steelman_challenge(
    id: Value,
    req: SteelmanRequest,
    cfg: &McpBridgeConfig,
) -> Value {
    let ctx = match prepare_offline_context(&id, cfg, req.namespace.as_deref(), true) {
        Ok(c) => c,
        Err(reply) => return reply,
    };
    let out = match (|| -> rusqlite::Result<_> {
        let core_req = CoreSteelmanRequest {
            decision_summary: &req.decision_summary,
            reversibility: req
                .reversibility
                .parse()
                .unwrap_or(Reversibility::OneWayDoor),
            namespace: &ctx.authorized_ns,
            egress_mode: ctx.effective_egress,
        };
        let mem_pool = SqlitePool::open_cortex_in_memory(1)?;
        let mut resp = execute_steelman_challenge_for_paths(
            &mem_pool,
            None,
            &RcuIndex::new(cortex_core::active_quant_profile_id()),
            &DeterministicEmbedder::default(),
            &QueryLruCache::new(4),
            &ctx.constitution,
            &core_req,
            &req.changed_files,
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

    let suggested_adr_uid = match cortex_core::scan_workspace_adr_uids_nofollow(&cfg.workspace_dir) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adr::stamp_markdown_document_with_sig;
    use crate::mcp_stdio::handle_mcp_request;
    use crate::runtime_init::{CommandInitPolicy, SubcommandLazyResource, build_tokio_runtime};
    use cortex_core::{
        PolicyControls, PolicyTemplateKind, build_constitution_from_template, compute_policy_lock,
        write_policy_lock_nofollow,
    };
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::time::Duration;

    fn fresh_ws(prefix: &str) -> (PathBuf, PathBuf) {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let root = std::env::temp_dir().join(format!("cx-mcp-off-{prefix}-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&root);
        let ws = root.join("ws");
        fs::create_dir_all(&ws).unwrap();
        (root, ws)
    }

    fn offline_cfg(
        root: &Path,
        ws: &Path,
        env_egress: Option<&str>,
        verified: bool,
    ) -> McpBridgeConfig {
        McpBridgeConfig {
            socket_path: root.join("missing-daemon.sock"),
            workspace_dir: ws.to_path_buf(),
            env_egress_mode: env_egress.map(ToOwned::to_owned),
            local_endpoint_verified: verified,
            env_origin_trace_id: None,
            rpc_timeout: Duration::from_secs(1),
        }
    }

    #[test]
    fn df314_27_daemon_offline_fallback_and_cloud_llm_privacy_wall() {
        let (root, ws) = fresh_ws("fallback");
        let mut c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("off-mcp"));
        c.axioms[0].statement =
            "Never use raw SQL string concatenation at payment and authentication boundaries."
                .to_string();
        c.write_to_workspace_nofollow(&ws).unwrap();

        // Seed both a signed `shareable` ADR and a signed `local_only` ADR to prove `cloud_llm`
        // privacy wall blocks `local_only` ADRs in offline `recall_context`.
        fs::create_dir_all(ws.join("docs/adr")).unwrap();
        let kp = root.join("maint_ed25519");
        assert!(
            Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(&kp)
                .status()
                .expect("ssh-keygen")
                .success()
        );
        let pubkey = fs::read_to_string(kp.with_extension("pub"))
            .unwrap()
            .trim()
            .to_string();
        fs::write(
            ws.join("_genesis/maintainers.toml"),
            format!(
                "quorum_two_way_door = 1\nquorum_one_way_door = 1\n\n[[maintainers]]\nid = \"alice\"\nrole = \"architect\"\npubkey = \"{pubkey}\"\n"
            ),
        )
        .unwrap();
        let (pub_adr, _, _) = stamp_markdown_document_with_sig(
            "---\nuid: ADR-OFF-SHARE\ntitle: Payment Idempotency Keys\nreversibility: two_way_door\nsensitivity: shareable\n---\n\nRequire idempotency keys on payment retries.\n",
            "docs/adr/ADR-OFF-SHARE.md",
            "2026-12-01T00:00:00Z",
            Some("alice"),
            Some(&kp),
        )
        .unwrap();
        fs::write(ws.join("docs/adr/ADR-OFF-SHARE.md"), pub_adr).unwrap();
        let (loc_adr, _, _) = stamp_markdown_document_with_sig(
            "---\nuid: ADR-OFF-LOCAL\ntitle: Payment Local Secret Key\nreversibility: two_way_door\nsensitivity: local_only\n---\n\nPRIVATE_LOCAL_PAYMENT_SECRET_MUST_NOT_LEAK.\n",
            "docs/adr/ADR-OFF-LOCAL.md",
            "2026-12-01T00:00:00Z",
            Some("alice"),
            Some(&kp),
        )
        .unwrap();
        fs::write(ws.join("docs/adr/ADR-OFF-LOCAL.md"), loc_adr).unwrap();

        let rt = build_tokio_runtime(1).expect("tokio rt");
        let gate = SubcommandLazyResource::<()>::new(CommandInitPolicy::SqliteOnlyZeroModel);
        let _scoped = gate.enter_scoped_policy();
        let cfg = offline_cfg(&root, &ws, Some("strictly_local"), false);

        // 1. `recall_context` falls back cleanly with `offline_stateless: true`, advisory text,
        //    signed `shareable` ADR included, and `local_only` ADR strictly excluded.
        let recall_reply = rt
            .block_on(handle_mcp_request(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "recall_context",
                        "arguments": { "query": "payment idempotency SQL authentication" }
                    }
                }),
                &cfg,
            ))
            .expect("recall reply");
        assert!(
            recall_reply.get("error").is_none(),
            "unexpected error: {recall_reply}"
        );
        let rsc = recall_reply.pointer("/result/structuredContent").unwrap();
        assert_eq!(rsc["offline_stateless"], json!(true));
        assert_eq!(rsc["effective_egress_mode"], json!("cloud_llm"));
        assert!(rsc["matched_nodes"].as_u64().unwrap_or(0) >= 1);
        let rtext = recall_reply
            .pointer("/result/content/0/text")
            .unwrap()
            .as_str()
            .unwrap();
        assert!(rtext.contains("daemon offline"));
        assert!(rtext.contains("ADR-OFF-SHARE"));
        assert!(!rtext.contains("ADR-OFF-LOCAL"));
        assert!(!rtext.contains("PRIVATE_LOCAL_PAYMENT_SECRET_MUST_NOT_LEAK"));

        // 2. `cortex_steelman_challenge` falls back with `offline_stateless: true`, preserves
        //    `DF-314-24` escalation on matched `one_way_door` axiom, and writes 0 disk SQLite DBs.
        let steelman_reply = rt
            .block_on(handle_mcp_request(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "cortex_steelman_challenge",
                        "arguments": {
                            "decision_summary": "Build raw SQL string concatenation query at payment authentication boundary",
                            "reversibility": "two_way_door"
                        }
                    }
                }),
                &cfg,
            ))
            .expect("steelman reply");
        assert!(
            steelman_reply.get("error").is_none(),
            "unexpected error: {steelman_reply}"
        );
        let ssc = steelman_reply.pointer("/result/structuredContent").unwrap();
        assert_eq!(ssc["offline_stateless"], json!(true));
        assert_eq!(ssc["effective_egress_mode"], json!("cloud_llm"));
        assert_eq!(ssc["requires_checklist_coverage"], json!(true));
        assert!(
            ssc["offline_advisory"]
                .as_str()
                .unwrap()
                .contains("cortex serve")
        );
        assert!(!ws.join("cortex.sqlite").exists());

        // 3. `cortex_socratic_explain` falls back cleanly with zero SQLite opens & `offline_stateless: true`.
        let socratic_reply = rt
            .block_on(handle_mcp_request(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "cortex_socratic_explain",
                        "arguments": { "concept": "Rust lock-free atomic ordering" }
                    }
                }),
                &cfg,
            ))
            .expect("socratic reply");
        assert!(
            socratic_reply.get("error").is_none(),
            "unexpected error: {socratic_reply}"
        );
        let soc = socratic_reply.pointer("/result/structuredContent").unwrap();
        assert_eq!(soc["offline_stateless"], json!(true));
        assert_eq!(soc["effective_egress_mode"], json!("cloud_llm"));
        assert_eq!(soc["is_active_growth_topic"], json!(true));
        assert_eq!(soc["guiding_questions"].as_array().unwrap().len(), 3);

        // 4. `policy.lock.json` with `egress_mode = "strictly_local"` MUST deny `cloud_llm` offline
        //    and permit verified `strictly_local` (`local_endpoint_verified = true`).
        let mut strict_controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        strict_controls.egress_mode = "strictly_local".to_string();
        let lock = compute_policy_lock(&ws, &strict_controls, &[]).expect("compute lock");
        write_policy_lock_nofollow(&ws, &lock).unwrap();

        for (tool, args) in [
            (
                "recall_context",
                json!({ "query": "SQL payment authentication" }),
            ),
            (
                "cortex_steelman_challenge",
                json!({ "decision_summary": "SQL auth", "reversibility": "one_way_door" }),
            ),
            (
                "cortex_socratic_explain",
                json!({ "concept": "Rust systems" }),
            ),
        ] {
            let denied = rt
                .block_on(handle_mcp_request(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": { "name": tool, "arguments": args }
                    }),
                    &cfg,
                ))
                .expect("egress denied reply");
            assert_eq!(
                denied["error"]["code"], JSONRPC_PERMISSION_DENIED,
                "{tool} must fail closed under cloud_llm when policy.lock.json requires strictly_local: {denied}"
            );
            assert_eq!(
                denied["error"]["data"]["code"],
                json!("POLICY_EGRESS_DENIED")
            );
        }

        let verified_local_cfg = offline_cfg(&root, &ws, Some("strictly_local"), true);
        let allowed = rt
            .block_on(handle_mcp_request(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "cortex_socratic_explain",
                        "arguments": { "concept": "Rust systems" }
                    }
                }),
                &verified_local_cfg,
            ))
            .expect("verified local reply");
        assert!(
            allowed.get("error").is_none(),
            "verified strictly_local must succeed: {allowed}"
        );
        assert_eq!(
            allowed.pointer("/result/structuredContent/effective_egress_mode"),
            Some(&json!("strictly_local"))
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn df314_27_empty_workspace_recall_preserves_daemon_start_error_and_teach_stays_daemon_only() {
        let (root, ws) = fresh_ws("empty");
        let rt = build_tokio_runtime(1).expect("tokio rt");
        let cfg = offline_cfg(&root, &ws, None, false);

        let recall_err = rt
            .block_on(handle_mcp_request(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": { "name": "recall_context", "arguments": { "query": "architecture" } }
                }),
                &cfg,
            ))
            .expect("empty recall reply");
        assert_eq!(recall_err["error"]["code"], JSONRPC_INTERNAL_ERROR);
        let msg = recall_err["error"]["message"].as_str().unwrap_or("");
        assert!(msg.contains("cortex serve"), "msg={msg}");
        assert!(msg.contains("cortex service install"), "msg={msg}");

        // `cortex_teach_rule` NEVER falls back offline even when constitution exists.
        let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("teach-off"));
        c.write_to_workspace_nofollow(&ws).unwrap();
        let teach_err = rt
            .block_on(handle_mcp_request(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "cortex_teach_rule",
                        "arguments": { "title": "Bound SQL", "body": "Always bind params." }
                    }
                }),
                &cfg,
            ))
            .expect("teach offline reply");
        assert_eq!(teach_err["error"]["code"], JSONRPC_INTERNAL_ERROR);
        assert!(
            teach_err["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("UDS daemon connection failed")
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn df314_27_tampered_policy_lock_fails_closed_across_all_offline_tools() {
        let (root, ws) = fresh_ws("tamper");
        let mut c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("tamper"));
        c.axioms[0].statement = "UNIQUE_TAMPER_GUARD_AXIOM_NEVER_LEAK".to_string();
        c.write_to_workspace_nofollow(&ws).unwrap();

        let lock = compute_policy_lock(
            &ws,
            &PolicyControls::from_template(PolicyTemplateKind::Balanced),
            &[],
        )
        .expect("compute lock");
        write_policy_lock_nofollow(&ws, &lock).unwrap();

        // Tamper `_genesis/constitution.yaml` after lock sealing so `verify_policy_lock_nofollow` fails!
        fs::write(
            ws.join("_genesis/constitution.yaml"),
            format!("{}\n# tampered\n", c.to_yaml_string()),
        )
        .unwrap();

        let rt = build_tokio_runtime(1).expect("tokio rt");
        let cfg = offline_cfg(&root, &ws, None, false);
        for (tool, args) in [
            (
                "recall_context",
                json!({ "query": "UNIQUE_TAMPER_GUARD_AXIOM_NEVER_LEAK" }),
            ),
            (
                "cortex_steelman_challenge",
                json!({
                    "decision_summary": "UNIQUE_TAMPER_GUARD_AXIOM_NEVER_LEAK",
                    "reversibility": "one_way_door"
                }),
            ),
            (
                "cortex_socratic_explain",
                json!({ "concept": "UNIQUE_TAMPER_GUARD_AXIOM_NEVER_LEAK" }),
            ),
        ] {
            let reply = rt
                .block_on(handle_mcp_request(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 20,
                        "method": "tools/call",
                        "params": { "name": tool, "arguments": args }
                    }),
                    &cfg,
                ))
                .expect("tamper reply");
            assert_eq!(
                reply["error"]["code"], JSONRPC_PERMISSION_DENIED,
                "{tool} must fail closed on tampered policy.lock.json: {reply}"
            );
            assert_eq!(
                reply["error"]["data"]["code"],
                json!("POLICY_TAMPER_DETECTED")
            );
            let raw = reply.to_string();
            assert!(
                !raw.contains("UNIQUE_TAMPER_GUARD_AXIOM_NEVER_LEAK"),
                "{tool} leaked tampered axiom text: {raw}"
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn df314_27_offline_rejects_cross_namespace_bola_override() {
        let (root, ws) = fresh_ws("bola");
        let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("bola"));
        c.write_to_workspace_nofollow(&ws).unwrap();

        let rt = build_tokio_runtime(1).expect("tokio rt");
        let cfg = offline_cfg(&root, &ws, None, false);
        for (tool, args) in [
            (
                "recall_context",
                json!({ "query": "SQL payment", "namespace": "ws:foreign-tenant" }),
            ),
            (
                "cortex_steelman_challenge",
                json!({
                    "decision_summary": "SQL payment",
                    "reversibility": "one_way_door",
                    "namespace": "ws:foreign-tenant"
                }),
            ),
            (
                "cortex_socratic_explain",
                json!({ "concept": "Rust systems", "namespace": "ws:foreign-tenant" }),
            ),
        ] {
            let reply = rt
                .block_on(handle_mcp_request(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 30,
                        "method": "tools/call",
                        "params": { "name": tool, "arguments": args }
                    }),
                    &cfg,
                ))
                .expect("bola reply");
            assert_eq!(
                reply["error"]["code"], JSONRPC_PERMISSION_DENIED,
                "{tool} must reject foreign namespace BOLA offline: {reply}"
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn offline_recall_strips_grants_on_reserved_internal_prefixes() {
        let (root, ws) = fresh_ws("reserved-prefix");
        let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("respref"));
        c.write_to_workspace_nofollow(&ws).unwrap();

        let rt = build_tokio_runtime(1).expect("tokio rt");
        let cfg = offline_cfg(&root, &ws, None, false);
        for reserved in [
            "__unverified_ancestry__:spoof",
            "__reauth__:REAUTH-9999",
            "__reauth_sub__:REAUTH-9999:sub",
        ] {
            let reply = rt
                .block_on(handle_mcp_request(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 31,
                        "method": "tools/call",
                        "params": {
                            "_meta": { "origin_trace_id": reserved },
                            "name": "recall_context",
                            "arguments": { "query": "SQL payment" }
                        }
                    }),
                    &cfg,
                ))
                .expect("offline recall reply");
            assert_eq!(
                reply["result"]["structuredContent"]["active_grants_count"], 0,
                "reserved prefix {reserved} must emit 0 active_grants offline: {reply}"
            );
            let txt = reply["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or_default();
            assert!(
                !txt.contains("<active_grants>"),
                "reserved prefix {reserved} must strip <active_grants> offline: {txt}"
            );
        }

        let _ = fs::remove_dir_all(&root);
    }
}
