//! Integration tests for CORTEX-OS v3.9.0 (`ADR-0009` §3) Phase 2B:
//! - CLI `cortex approve <MUTATION_ID> [--supersede <UID>]` argument parsing
//! - Daemon admin RPC `handle_admin_pending_hitl` fail-closed `local_only` redaction of
//!   `related_candidates_json` when `effective_egress_mode != "strictly_local"` vs full preservation
//!   when `effective_egress_mode == "strictly_local"`
//! - Daemon admin RPC `handle_promote_commit` atomic `SUPERSEDES` promotion, live `RcuIndex`
//!   tombstoning, `AuditLedgerStore` `supersedes_uid` recording, and strict `CONSTITUTIONAL` immunity
//! - `cortex-admin` DTO & `tui::views` rendering of `supersedes_uid` & `related_candidates_json`

#![forbid(unsafe_code)]

use clap::Parser;
use cortex_admin::AdminReadStore;
use cortex_cli::cli::{AdrSubcommand, Cli, Commands};
use cortex_cli::commands::common::resolve_workspace_namespace;
use cortex_cli::harnesses::patch_shell_scan::detect_forbidden_governance_shell_bypass;
use cortex_cli::runtime_init::CommandInitPolicy;
use cortex_cli::serve::rpc_admin::{
    handle_admin_pending_hitl, handle_promote_commit, ChallengeCallerBinding,
    PromoteChallengeStore, PromoteCommitRequest,
};
use cortex_cli::serve::{AuthenticatedSession, DaemonConfig, DaemonState};
use cortex_cli::tui::run_tui_snapshot_for_namespace;
use cortex_cli::tui::views::{
    build_snapshot_payload_for_namespace, render_interactive_frame, TuiAppState, TuiTab,
};
use cortex_core::db::nodes::{
    get_node_by_namespace_and_uid, insert_node_attested, request_hitl_mutation_for_namespace_v5,
};
use cortex_core::db::list_active_edges;
use cortex_core::{
    ApprovalAttestation, AuditLedgerStore, CortexEngine, EdgeRelation, EpistemicStatus, HitlAction,
    HumanDecideRequest, NewNode, NodeType, RelatedRuleCandidate, Reversibility, Sensitivity,
    StageStatus, TeachRuleOptions, TeachRuleRequest,
};
use std::fs;
use std::sync::Arc;

#[test]
fn cli_approve_parses_optional_supersede_flag() {
    let parsed_with = Cli::try_parse_from([
        "cortex",
        "approve",
        "HITL-TEACH-1234",
        "--supersede",
        "RULE-OLD-TIMEOUT",
        "--sensitivity",
        "shareable",
        "--json",
    ])
    .expect("parse approve with --supersede");
    match parsed_with.command {
        Some(Commands::Approve(args)) => {
            assert_eq!(args.mutation_id, "HITL-TEACH-1234");
            assert_eq!(args.supersede.as_deref(), Some("RULE-OLD-TIMEOUT"));
            assert_eq!(args.sensitivity, "shareable");
            assert!(args.json);
        }
        other => panic!("expected Approve command, got {other:?}"),
    }

    let parsed_without = Cli::try_parse_from(["cortex", "approve", "HITL-TEACH-1234"])
        .expect("parse approve without --supersede");
    match parsed_without.command {
        Some(Commands::Approve(args)) => {
            assert_eq!(args.mutation_id, "HITL-TEACH-1234");
            assert_eq!(args.supersede, None);
            assert_eq!(args.sensitivity, "local_only");
        }
        other => panic!("expected Approve command, got {other:?}"),
    }
}

#[test]
fn admin_rpc_egress_redacts_local_only_candidates_and_preserves_in_strictly_local_plus_tui_views() {
    let dir = std::env::temp_dir().join(format!("cx_v390_redaction_it_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    fs::create_dir_all(&ws).expect("mkdir ws");
    let db_path = dir.join("cortex.sqlite");
    let events_db = dir.join("events.sqlite");
    let _ = cortex_core::EventsStore::open(&events_db).expect("hermetic events.sqlite");
    let engine = Arc::new(CortexEngine::open(&db_path, None, None, None, 2).expect("open engine"));
    let ns = "ws:v390-egress-it";
    let att = ApprovalAttestation::TtyPin {
        reviewer_id: "lead-dev".to_string(),
        pin_nonce_hash: "aa".repeat(32),
    };

    {
        let conn = engine.cortex_pool().acquire().expect("conn");
        insert_node_attested(
            &conn,
            &NewNode {
                uid: "RULE-PUB-1".into(),
                namespace: ns.into(),
                node_type: NodeType::Rule,
                title: "Public API rate limit 100rps".into(),
                body: "Shareable rate limit policy.".into(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                valid_from: "2026-11-01T00:00:00Z".into(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-01T00:00:00Z".into(),
            },
            &att,
        )
        .expect("seed shareable rule");
        insert_node_attested(
            &conn,
            &NewNode {
                uid: "RULE-SECRET-1".into(),
                namespace: ns.into(),
                node_type: NodeType::Rule,
                title: "TOP_SECRET_LOCAL_ONLY_VAULT_TOKEN_RULE".into(),
                body: "Never leave workstation.".into(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: None,
                valid_from: "2026-11-01T00:01:00Z".into(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-01T00:01:00Z".into(),
            },
            &att,
        )
        .expect("seed local_only rule");

        // Shareable pending target with mixed related_candidates_json.
        let share_target = insert_node_attested(
            &conn,
            &NewNode {
                uid: "RULE-PUB-2".into(),
                namespace: ns.into(),
                node_type: NodeType::Rule,
                title: "Public API rate limit 200rps".into(),
                body: "Raise rate limit to 200rps.".into(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::Provisional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                valid_from: "2026-11-02T00:00:00Z".into(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-02T00:00:00Z".into(),
            },
            &ApprovalAttestation::Provisional,
        )
        .expect("seed shareable pending target");

        let mixed = serde_json::to_string(&vec![
            RelatedRuleCandidate {
                uid: "RULE-PUB-1".into(),
                title: "Public API rate limit 100rps".into(),
                cosine: 0.93,
            },
            RelatedRuleCandidate {
                uid: "RULE-SECRET-1".into(),
                title: "TOP_SECRET_LOCAL_ONLY_VAULT_TOKEN_RULE".into(),
                cosine: 0.87,
            },
        ])
        .unwrap();
        request_hitl_mutation_for_namespace_v5(
            &conn,
            "HITL-EGRESS-SHARE",
            ns,
            &share_target.uid,
            share_target.rev_seq,
            HitlAction::PromoteTeachRule,
            "mcp-agent",
            "Raise rate limit",
            "2026-11-02T00:01:00Z",
            Some("RULE-PUB-1"),
            Some(&mixed),
        )
        .expect("stage shareable hitl");

        // Local-only pending target with shareable candidate -> entire related_candidates_json cleared on non-local.
        let local_target = insert_node_attested(
            &conn,
            &NewNode {
                uid: "RULE-LOCAL-PEND".into(),
                namespace: ns.into(),
                node_type: NodeType::Rule,
                title: "PRIVATE_LOCAL_ONLY_PENDING_RULE".into(),
                body: "Private body.".into(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::Provisional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: None,
                valid_from: "2026-11-02T00:02:00Z".into(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-02T00:02:00Z".into(),
            },
            &ApprovalAttestation::Provisional,
        )
        .expect("seed local_only pending target");
        request_hitl_mutation_for_namespace_v5(
            &conn,
            "HITL-EGRESS-LOCAL",
            ns,
            &local_target.uid,
            local_target.rev_seq,
            HitlAction::PromoteTeachRule,
            "mcp-agent",
            "Private reason",
            "2026-11-02T00:03:00Z",
            None,
            Some(&mixed),
        )
        .expect("stage local hitl");
    }

    let daemon_state = DaemonState::with_cortex_engine(DaemonConfig::default(), Arc::clone(&engine));
    let self_pid = Some(std::process::id());
    let local_session = AuthenticatedSession {
        canonical_workspace_root: ws.clone(),
        bound_namespace: ns.to_string(),
        effective_egress_mode: "strictly_local",
        origin_trace_id: None,
        peer_pid: self_pid,
        peer_privilege_verified: true,
        peer_tier: cortex_cli::ipc::peer_process::PeerAncestryTier::VerifiedHumanParent,
    };
    let cloud_session = AuthenticatedSession {
        canonical_workspace_root: ws.clone(),
        bound_namespace: ns.to_string(),
        effective_egress_mode: "cloud_llm",
        origin_trace_id: None,
        peer_pid: self_pid,
        peer_privilege_verified: true,
        peer_tier: cortex_cli::ipc::peer_process::PeerAncestryTier::VerifiedHumanParent,
    };

    // 1. `strictly_local` preserves ALL candidate titles (including local_only).
    let local_items = handle_admin_pending_hitl(&daemon_state, &local_session, 20)
        .expect("handle_admin_pending_hitl strictly_local");
    let local_share = local_items
        .iter()
        .find(|i| i.mutation_id == "HITL-EGRESS-SHARE")
        .expect("shareable item");
    assert_eq!(local_share.supersedes_uid.as_deref(), Some("RULE-PUB-1"));
    assert!(
        local_share
            .related_candidates_json
            .as_deref()
            .unwrap()
            .contains("TOP_SECRET_LOCAL_ONLY_VAULT_TOKEN_RULE"),
        "strictly_local must preserve local_only candidate titles"
    );

    // 2. Non-local (`cloud_llm`) scrubs `local_only` candidate titles from shareable target AND clears
    //    `related_candidates_json` + title + reason completely for `local_only` target!
    let cloud_items = handle_admin_pending_hitl(&daemon_state, &cloud_session, 20)
        .expect("handle_admin_pending_hitl cloud_llm");
    let cloud_share = cloud_items
        .iter()
        .find(|i| i.mutation_id == "HITL-EGRESS-SHARE")
        .expect("shareable item");
    let cloud_rel = cloud_share
        .related_candidates_json
        .as_deref()
        .expect("shareable candidate must survive redaction");
    assert!(!cloud_rel.contains("TOP_SECRET_LOCAL_ONLY_VAULT_TOKEN_RULE"));
    assert!(!cloud_rel.contains("RULE-SECRET-1"));
    assert!(cloud_rel.contains("RULE-PUB-1"));

    let cloud_local = cloud_items
        .iter()
        .find(|i| i.mutation_id == "HITL-EGRESS-LOCAL")
        .expect("local item");
    assert_eq!(cloud_local.target_title, "[REDACTED: local_only]");
    assert_eq!(cloud_local.target_body, "[REDACTED: local_only]");
    assert_eq!(cloud_local.reason, "[REDACTED: local_only]");
    assert!(cloud_local.related_candidates_json.is_none());

    // 3. TUI snapshot & interactive HITL tab surface supersedes_uid and related_candidates_json cleanly.
    let store = AdminReadStore::open(&db_path, None, Some(&ws)).expect("open admin store");
    let ascii = run_tui_snapshot_for_namespace(&store, Some(ns), 30, false).expect("ascii tui");
    assert!(ascii.contains("supersedes=RULE-PUB-1"), "{ascii}");
    assert!(ascii.contains("RULE-PUB-1 (0.93: Public API rate limit 100rps)"), "{ascii}");
    let payload = build_snapshot_payload_for_namespace(&store, Some(ns), 30).expect("payload");
    let frame = render_interactive_frame(
        &TuiAppState {
            active_tab: TuiTab::HitlQueue,
            selected_hitl_idx: 0,
            status_banner: String::new(),
            payload,
        },
        100,
        30,
    );
    assert!(frame.contains("supersedes=RULE-PUB-1"), "{frame}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rpc_promote_commit_supersedes_and_refuses_constitutional_supersession() {
    let dir = std::env::temp_dir().join(format!("cx_v390_rpc_sup_it_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    fs::create_dir_all(&ws).expect("mkdir ws");
    let db_path = dir.join("cortex.sqlite");
    let events_db = dir.join("events.sqlite");
    let engine = Arc::new(CortexEngine::open(&db_path, None, None, None, 2).expect("open engine"));
    let ns = "ws:v390-rpc-sup-it";

    engine
        .sync_constitution_axioms(ns, "2026-11-01T00:00:00Z")
        .expect("sync constitution");
    engine
        .human_decide_attested(
            &HumanDecideRequest {
                uid_opt: Some("RULE-OLD-SQL"),
                node_type: NodeType::Rule,
                title: "Legacy SQLite busy_timeout 1s",
                body: "Use 1s busy_timeout.",
                reversibility: Reversibility::TwoWayDoor,
                sensitivity: Some(Sensitivity::Shareable),
                namespace: ns,
                now_iso: "2026-11-15T00:00:00Z",
                review_horizon_days: 180,
            },
            &ApprovalAttestation::TtyPin {
                reviewer_id: "lead".to_string(),
                pin_nonce_hash: "33".repeat(32),
            },
        )
        .expect("seed verified rule");

    // 1. Legitimate supersession via admin RPC promote commit.
    let staged = engine
        .teach_rule_with_options(
            &TeachRuleRequest {
                uid_opt: Some("RULE-NEW-SQL"),
                title: "Updated SQLite busy_timeout 5s",
                body: "Use 5s busy_timeout.",
                reversibility: Reversibility::TwoWayDoor,
                namespace: ns,
                actor: "mcp-agent",
                origin_trace_id: None,
                now_iso: "2026-11-12T00:00:00Z",
            },
            &TeachRuleOptions {
                supersedes_uid: Some("RULE-OLD-SQL"),
                polarity_hint: Some("revocation"),
            },
        )
        .expect("stage teach rule");

    let daemon_state = DaemonState::with_cortex_engine(DaemonConfig::default(), Arc::clone(&engine));
    let self_pid = Some(std::process::id());
    let session = AuthenticatedSession {
        canonical_workspace_root: ws.clone(),
        bound_namespace: ns.to_string(),
        effective_egress_mode: "strictly_local",
        origin_trace_id: None,
        peer_pid: self_pid,
        peer_privilege_verified: true,
        peer_tier: cortex_cli::ipc::peer_process::PeerAncestryTier::VerifiedHumanParent,
    };
    let challenges = PromoteChallengeStore::new();
    let ch = challenges
        .issue_bound(
            &staged.mutation_id,
            &staged.node.uid,
            staged.node.rev_seq,
            "PROMOTE_TEACH_RULE",
            Sensitivity::Shareable,
            ns,
            ChallengeCallerBinding::UdsPeer(std::process::id()),
            true,
        )
        .expect("issue challenge");

    let resp = handle_promote_commit(
        &daemon_state,
        &session,
        self_pid,
        &challenges,
        None,
        &[],
        &PromoteCommitRequest {
            mutation_id: staged.mutation_id.clone(),
            challenge_hex: ch.challenge_hex,
            reviewer_id: "local_human_tty".into(),
            auth_kind: "tty_pin".into(),
            proof_payload: ch.tty_pin.expect("pin"),
            target_sensitivity: Some("shareable".into()),
            note: Some("approve supersession".into()),
        },
    )
    .expect("RPC promote commit must succeed");
    assert_eq!(resp.status, "applied");

    {
        let conn = engine.cortex_pool().acquire().expect("conn");
        let old = get_node_by_namespace_and_uid(&conn, ns, "RULE-OLD-SQL")
            .unwrap()
            .unwrap();
        let new = get_node_by_namespace_and_uid(&conn, ns, "RULE-NEW-SQL")
            .unwrap()
            .unwrap();
        assert_eq!(old.stage_status, StageStatus::Deprecated);
        assert_eq!(new.epistemic_status, EpistemicStatus::HumanVerified);
        assert!(
            new.valid_from.as_str() > "2026-11-15T00:00:00Z",
            "monotonic apply_ts must exceed MAX(new.valid_from, old.valid_from): {}",
            new.valid_from
        );
        let edges = list_active_edges(&conn).unwrap();
        assert!(edges.iter().any(|e| {
            e.src_uid == "RULE-NEW-SQL"
                && e.dst_uid == "RULE-OLD-SQL"
                && e.relation == EdgeRelation::Supersedes
        }));
    }
    let snap = engine.rcu().load_snapshot();
    assert!(snap.find_live_node_in_namespace(ns, "RULE-NEW-SQL").is_some());
    assert!(snap.find_live_node_in_namespace(ns, "RULE-OLD-SQL").is_none());

    let ledger = AuditLedgerStore::open(&events_db).expect("open ledger");
    assert!(ledger
        .list_entries(10)
        .unwrap()
        .iter()
        .any(|e| e.action == "PROMOTE_APPLIED" && e.detail_json.contains("RULE-OLD-SQL")));

    // 2. Tampered pending mutation pointing `supersedes_uid` at CONSTITUTIONAL `AX-001` fails closed!
    let bad_node = {
        let conn = engine.cortex_pool().acquire().expect("conn");
        let n = insert_node_attested(
            &conn,
            &NewNode {
                uid: "RULE-TRY-CONST".into(),
                namespace: ns.into(),
                node_type: NodeType::Rule,
                title: "Attempt constitutional override".into(),
                body: "Must be rejected.".into(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::Provisional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: None,
                valid_from: "2026-11-16T00:00:00Z".into(),
                origin_trace_id: None,
                review_horizon_days: Some(90),
                created_at: "2026-11-16T00:00:00Z".into(),
            },
            &ApprovalAttestation::Provisional,
        )
        .expect("insert bad node");
        request_hitl_mutation_for_namespace_v5(
            &conn,
            "HITL-TRY-CONST",
            ns,
            &n.uid,
            n.rev_seq,
            HitlAction::PromoteTeachRule,
            "attacker",
            "attempt override AX-001",
            "2026-11-16T00:01:00Z",
            Some("AX-001"),
            None,
        )
        .expect("seed tampered pending row");
        n
    };
    let ch_bad = challenges
        .issue_bound(
            "HITL-TRY-CONST",
            &bad_node.uid,
            bad_node.rev_seq,
            "PROMOTE_TEACH_RULE",
            Sensitivity::LocalOnly,
            ns,
            ChallengeCallerBinding::UdsPeer(std::process::id()),
            true,
        )
        .expect("issue bad challenge");
    let (err_code, err_msg) = handle_promote_commit(
        &daemon_state,
        &session,
        self_pid,
        &challenges,
        None,
        &[],
        &PromoteCommitRequest {
            mutation_id: "HITL-TRY-CONST".into(),
            challenge_hex: ch_bad.challenge_hex,
            reviewer_id: "local_human_tty".into(),
            auth_kind: "tty_pin".into(),
            proof_payload: ch_bad.tty_pin.expect("pin"),
            target_sensitivity: Some("local_only".into()),
            note: None,
        },
    )
    .expect_err("CONSTITUTIONAL supersession via admin RPC must fail closed");
    assert_eq!(err_code, "POLICY_TAMPER_DETECTED", "{err_msg}");
    assert!(err_msg.contains("CONSTITUTIONAL_SUPERSEDES_FORBIDDEN"), "{err_msg}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_adr_revoke_parses_optional_superseded_by_flag_and_stays_agent_blocked() {
    let parsed_with = Cli::try_parse_from([
        "cortex",
        "adr",
        "revoke",
        "ADR-OLD",
        "--reason",
        "replaced by newer contract",
        "--superseded-by",
        "ADR-NEW",
        "--json",
    ])
    .expect("parse adr revoke with --superseded-by");
    assert_eq!(
        parsed_with
            .command
            .as_ref()
            .expect("parsed adr command")
            .init_policy(),
        CommandInitPolicy::StatelessZeroDb
    );
    match parsed_with.command {
        Some(Commands::Adr(adr)) => match adr.action {
            AdrSubcommand::Revoke {
                uid,
                reason,
                superseded_by,
                json,
                ..
            } => {
                assert_eq!(uid.as_deref(), Some("ADR-OLD"));
                assert_eq!(reason.as_deref(), Some("replaced by newer contract"));
                assert_eq!(superseded_by.as_deref(), Some("ADR-NEW"));
                assert!(json);
            }
            other => panic!("expected AdrSubcommand::Revoke, got {other:?}"),
        },
        other => panic!("expected Commands::Adr, got {other:?}"),
    }

    let parsed_without = Cli::try_parse_from([
        "cortex",
        "adr",
        "revoke",
        "ADR-OLD",
        "--reason",
        "retired",
    ])
    .expect("parse adr revoke without --superseded-by");
    match parsed_without.command {
        Some(Commands::Adr(adr)) => match adr.action {
            AdrSubcommand::Revoke {
                uid,
                superseded_by,
                json,
                ..
            } => {
                assert_eq!(uid.as_deref(), Some("ADR-OLD"));
                assert_eq!(superseded_by, None);
                assert!(!json);
            }
            other => panic!("expected AdrSubcommand::Revoke, got {other:?}"),
        },
        other => panic!("expected Commands::Adr, got {other:?}"),
    }

    let bypass_reason = detect_forbidden_governance_shell_bypass(
        "cortex adr revoke ADR-0001 --reason retire --superseded-by ADR-0002",
    )
    .expect("agent shells must stay blocked from invoking `cortex adr revoke --superseded-by`");
    assert!(
        bypass_reason.contains("cortex adr review <UID> --deprecate"),
        "remediation prose must point to canonical adr review --deprecate: {bypass_reason}"
    );

    // Binary invocation without a controlling `/dev/tty` must fail closed (`EXIT 78`) and leave
    // the target node untouched.
    let dir = std::env::temp_dir().join(format!("cx-v390-revoke-headless-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join(".git")).expect("mkdir .git");
    let db = dir.join("cortex.sqlite");
    let ns = resolve_workspace_namespace(&dir, None);
    {
        let engine = CortexEngine::open(&db, None, None, None, 2).expect("open");
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "headless-test".to_string(),
        };
        for uid in ["ADR-OLD", "ADR-NEW"] {
            engine
                .insert_node_attested(
                    &NewNode {
                        uid: uid.to_string(),
                        namespace: ns.clone(),
                        node_type: NodeType::Decision,
                        title: format!("Title {uid}"),
                        body: "Body.".to_string(),
                        reversibility: Reversibility::OneWayDoor,
                        epistemic_status: EpistemicStatus::HumanVerified,
                        stage_status: StageStatus::Active,
                        sensitivity: Some(Sensitivity::Public),
                        model_id: None,
                        valid_from: "2026-01-01T00:00:00Z".to_string(),
                        origin_trace_id: None,
                        review_horizon_days: Some(180),
                        created_at: "2026-01-01T00:00:00Z".to_string(),
                    },
                    &att,
                )
                .expect("seed");
        }
    }
    // 1. Subagent `CORTEX_ORIGIN_TRACE_ID` fails closed (`EXIT 78`) before any TTY/DB mutation.
    let subagent_out = std::process::Command::new(env!("CARGO_BIN_EXE_cortex"))
        .args([
            "adr",
            "revoke",
            "ADR-OLD",
            "--reason",
            "subagent attempt",
            "--superseded-by",
            "ADR-NEW",
            "--workspace",
        ])
        .arg(&dir)
        .arg("--db")
        .arg(&db)
        .env("CORTEX_HOME", &dir)
        .env("CORTEX_EMBEDDER", "deterministic")
        .env("CORTEX_DISABLE_LOCAL_METRICS", "1")
        .env("CORTEX_ORIGIN_TRACE_ID", "subagent-trace-revoke-superseded")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("spawn cortex subagent");
    assert_eq!(
        subagent_out.status.code(),
        Some(78),
        "subagent revoke --superseded-by must exit 78; stderr={}",
        String::from_utf8_lossy(&subagent_out.stderr)
    );

    // 2. Detached no-TTY invocation (`os.setsid()` inside `os.fork()`) must fail closed even when
    // the outer test runner owns a PTY: canonical `adr review --deprecate --superseded-by` exits
    // `78` (`TTY_REQUIRED`), while retired `adr revoke` exits `64` (`CLI_COMMAND_RETIRED` on clean
    // host ancestry) or `78` (in unverified sandbox ancestry), both leaving `ADR-OLD` untouched.
    let spawn_detached = |argv: &[&str]| {
        std::process::Command::new("python3")
            .args([
                "-c",
                "import os, subprocess, sys\npid = os.fork()\nif pid == 0:\n    os.setsid()\n    os._exit(subprocess.call(sys.argv[1:], stdin=subprocess.DEVNULL))\n_, st = os.waitpid(pid, 0)\nsys.exit(os.waitstatus_to_exitcode(st))\n",
                env!("CARGO_BIN_EXE_cortex"),
            ])
            .args(argv)
            .arg("--workspace")
            .arg(&dir)
            .arg("--db")
            .arg(&db)
            .env("CORTEX_HOME", &dir)
            .env("CORTEX_EMBEDDER", "deterministic")
            .env("CORTEX_DISABLE_LOCAL_METRICS", "1")
            .env_remove("CORTEX_ORIGIN_TRACE_ID")
            .output()
            .expect("spawn detached cortex")
    };

    let detached_retired = spawn_detached(&[
        "adr",
        "revoke",
        "ADR-OLD",
        "--reason",
        "headless attempt",
        "--superseded-by",
        "ADR-NEW",
    ]);
    let retired_code = detached_retired.status.code();
    let retired_stderr = String::from_utf8_lossy(&detached_retired.stderr);
    assert!(
        matches!(retired_code, Some(64 | 78)),
        "detached retired adr revoke must exit 64 or 78, got {retired_code:?}; stderr={retired_stderr}"
    );
    if retired_code == Some(64) {
        assert!(
            retired_stderr.contains("cortex adr review ADR-OLD --deprecate"),
            "detached retired adr revoke must emit canonical migration hint: {retired_stderr}"
        );
    }

    let detached_canonical = spawn_detached(&[
        "adr",
        "review",
        "ADR-OLD",
        "--deprecate",
        "--reason",
        "headless attempt",
        "--superseded-by",
        "ADR-NEW",
    ]);
    assert_eq!(
        detached_canonical.status.code(),
        Some(78),
        "headless canonical adr review --deprecate --superseded-by must exit 78; stderr={}",
        String::from_utf8_lossy(&detached_canonical.stderr)
    );
    let engine = CortexEngine::open(&db, None, None, None, 2).expect("reopen");
    let conn = engine.cortex_pool().acquire().expect("conn");
    let old = get_node_by_namespace_and_uid(&conn, &ns, "ADR-OLD")
        .expect("q")
        .expect("present");
    assert_eq!(old.stage_status, StageStatus::Active);
    assert!(list_active_edges(&conn).expect("edges").is_empty());
    let _ = fs::remove_dir_all(&dir);
}
