//! Unit tests for stateless offline MCP Exocortex fallbacks and reserved-prefix grant stripping.

#![forbid(unsafe_code)]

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

    // 2. `cortex_steelman_challenge` falls back with `offline_stateless: true` and writes 0 disk DBs.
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
fn offline_recall_strips_seeded_active_grants_on_reserved_internal_prefixes() {
    let (root, ws) = fresh_ws("reserved-prefix");
    let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("respref"));
    c.write_to_workspace_nofollow(&ws).unwrap();

    // Non-vacuous proof: build an offline recall XML envelope containing a real `<active_grants>`
    // block (`GRT-OFF-RES-1`) and verify `finalize_offline_recall_xml_reply` preserves it on a
    // non-reserved trace while stripping `<active_grants>` to 0 on ALL three reserved prefixes.
    let seeded_xml = concat!(
        "<cortex_context_deadbeef01234567>\n",
        "<active_decisions>\n",
        "  <node uid=\"AX-001\" type=\"AXIOM\" reversibility=\"one_way_door\">Bound SQL</node>\n",
        "</active_decisions>\n",
        "<active_grants>\n",
        "  <grant id=\"GRT-OFF-RES-1\" tier=\"tier2_grantable\" capability=\"read\" target=\".github/workflows\" />\n",
        "</active_grants>\n",
        "</cortex_context_deadbeef01234567>"
    );
    let cfg = offline_cfg(&root, &ws, None, false);
    let ctx = prepare_offline_context(&json!(31), &cfg, None, false).expect("offline ctx");
    let offline_err = io::Error::new(io::ErrorKind::NotFound, "offline");

    let unstripped = finalize_offline_recall_xml_reply(
        json!(31),
        seeded_xml.to_string(),
        Some("sub-normal"),
        &ctx,
        &offline_err,
        Instant::now(),
    );
    assert_eq!(
        unstripped["result"]["structuredContent"]["active_grants_count"], 1,
        "non-reserved trace must retain seeded grant in response formatting: {unstripped}"
    );
    assert!(
        unstripped["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .contains("GRT-OFF-RES-1")
    );

    for reserved in [
        "__unverified_ancestry__:spoof",
        "__reauth__:REAUTH-9999",
        "__reauth_sub__:REAUTH-9999:sub",
    ] {
        let stripped = finalize_offline_recall_xml_reply(
            json!(32),
            seeded_xml.to_string(),
            Some(reserved),
            &ctx,
            &offline_err,
            Instant::now(),
        );
        assert_eq!(
            stripped["result"]["structuredContent"]["active_grants_count"], 0,
            "reserved prefix {reserved} must strip seeded active_grants to 0: {stripped}"
        );
        let txt = stripped["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default();
        assert!(
            !txt.contains("<active_grants>") && !txt.contains("GRT-OFF-RES-1"),
            "reserved prefix {reserved} leaked seeded active_grants: {txt}"
        );
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn reserved_internal_prefix_downgrades_even_when_env_origin_trace_is_set() {
    let (root, ws) = fresh_ws("reserved-env-subagent");
    let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("resenv"));
    c.write_to_workspace_nofollow(&ws).unwrap();

    // `QuarantinedSubagent` (`CORTEX_ORIGIN_TRACE_ID = "orch-subagent-1"`) spoofing any reserved
    // internal prefix in `_meta.origin_trace_id` or `arguments.origin_trace_id` MUST downgrade to
    // `__unverified_ancestry__:reserved_client_trace` instead of keeping `orch-subagent-1`.
    let mut cfg = offline_cfg(&root, &ws, None, false);
    cfg.env_origin_trace_id = Some("orch-subagent-1".to_string());
    let expected = "__unverified_ancestry__:reserved_client_trace";

    for reserved in [
        "__unverified_ancestry__:spoof",
        "__reauth__:REAUTH-1",
        "__reauth_sub__:REAUTH-1:sub",
    ] {
        let from_meta = crate::mcp_stdio::resolve_request_origin_trace_id(
            &cfg,
            &json!({ "_meta": { "origin_trace_id": reserved } }),
            &json!({}),
        )
        .expect("reserved _meta trace resolves to downgrade sentinel");
        assert_eq!(
            from_meta.as_deref(),
            Some(expected),
            "reserved _meta `{reserved}` must override env trace"
        );
        assert_eq!(
            cfg.effective_origin_trace_id(from_meta.as_deref())
                .as_deref(),
            Some(expected),
            "second-hop effective_origin_trace_id must stay idempotent on reserved downgrade"
        );

        let from_args = crate::mcp_stdio::resolve_request_origin_trace_id(
            &cfg,
            &json!({}),
            &json!({ "origin_trace_id": reserved }),
        )
        .expect("reserved args trace resolves to downgrade sentinel");
        assert_eq!(
            from_args.as_deref(),
            Some(expected),
            "reserved args `{reserved}` must override env trace"
        );

        assert_eq!(
            cfg.effective_origin_trace_id(Some(reserved)).as_deref(),
            Some(expected),
            "effective_origin_trace_id must preserve reserved downgrade under env trace"
        );
    }

    // Non-reserved client trace still respects env precedence (`orch-subagent-1`).
    assert_eq!(
        crate::mcp_stdio::resolve_request_origin_trace_id(
            &cfg,
            &json!({ "_meta": { "origin_trace_id": "benign-sub" } }),
            &json!({}),
        )
        .unwrap()
        .as_deref(),
        Some("orch-subagent-1")
    );
    assert_eq!(
        cfg.effective_origin_trace_id(Some("benign-sub")).as_deref(),
        Some("orch-subagent-1")
    );

    // Startup `Unverified { reason }` trace in env takes OS-first precedence and stays idempotent
    // across both `resolve_request_origin_trace_id` and second-hop `effective_origin_trace_id`,
    // even when client `_meta` supplies a reserved prefix (`__reauth__:REAUTH-1`).
    let unverified_startup = "__unverified_ancestry__:hop1_reparent";
    cfg.env_origin_trace_id = Some(unverified_startup.to_string());
    for params in [
        json!({}),
        json!({ "_meta": { "origin_trace_id": "benign-sub" } }),
        json!({ "_meta": { "origin_trace_id": "__reauth__:REAUTH-1" } }),
    ] {
        let resolved = crate::mcp_stdio::resolve_request_origin_trace_id(&cfg, &params, &json!({}))
            .expect("unverified startup env trace resolves cleanly");
        assert_eq!(resolved.as_deref(), Some(unverified_startup));
        assert_eq!(
            cfg.effective_origin_trace_id(resolved.as_deref())
                .as_deref(),
            Some(unverified_startup)
        );
    }
    assert_eq!(
        cfg.effective_origin_trace_id(None).as_deref(),
        Some(unverified_startup)
    );
    assert_eq!(
        cfg.effective_origin_trace_id(Some("__reauth__:REAUTH-1"))
            .as_deref(),
        Some(unverified_startup)
    );

    // Forged non-unverified reserved prefix in env downgrades idempotently to `reserved_client_trace`.
    cfg.env_origin_trace_id = Some("__reauth__:REAUTH-1".to_string());
    let forged_resolved =
        crate::mcp_stdio::resolve_request_origin_trace_id(&cfg, &json!({}), &json!({})).unwrap();
    assert_eq!(forged_resolved.as_deref(), Some(expected));
    assert_eq!(
        cfg.effective_origin_trace_id(forged_resolved.as_deref())
            .as_deref(),
        Some(expected)
    );
    assert_eq!(
        cfg.effective_origin_trace_id(None).as_deref(),
        Some(expected)
    );

    let _ = fs::remove_dir_all(&root);
}
