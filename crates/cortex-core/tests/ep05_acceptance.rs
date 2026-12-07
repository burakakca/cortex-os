//! Sprint 4 (`EP-04` Blind Dual-Agent `ast-grep` Synthesis + `EP-05` Two-Tier Stateless `ci-check`)
//! Acceptance & AppSec Verification Suite (`AC-05.1`, `AC-05.2`, `EXO-V33-03`, `RISK-019-SCIP`).

use cortex_core::{
    BlindAdversarialTestSuite, CortexEngine, MOVED_SYMBOL_WARNING_TAG, ProducerRuleDraft,
    SARIF_SCHEMA_URI, SARIF_VERSION, SCIP_ROLE_DEFINITION, SCIP_ROLE_IMPORT,
    ScipAssertionViolationKind, ScipCallGraph, ScipParsedDocument, ScipParsedIndex,
    ScipParsedOccurrence, ScipParsedSymbol, ScipProtoRelationship, Tier1AstDiffConfig,
    Tier1ChangedFile, build_combined_sarif_log, build_tier1_sarif_log, build_tier2_sarif_log, compute_token_multiset_jaccard, encode_scip_index_protobuf,
    evaluate_scip_assertions_diff, extract_ast_functions_from_source,
    load_ast_rules_from_dir_nofollow, load_scip_assertions_from_dir_nofollow,
    parse_git_rename_map_tsv, parse_support_lang_name, reconcile_tier1_ast_diff,
    render_sarif_json_pretty, scan_files_with_ast_rules_parallel, scan_source_with_ast_rules,
    verify_and_stage_blind_synthesized_rule, verify_blind_dual_agent_synthesis,
    write_sarif_file_nofollow,
};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn make_temp_test_dir(prefix: &str) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cortex_ep05_{prefix}_{}_{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

/// Locked EP-05 / PR-benchmark policy fixtures (`eval/policy-rules`), decoupled from the
/// repository's own live `.cortex/rules` governance policy.
fn policy_rules_fixture_dir() -> PathBuf {
    fs::canonicalize(env!("CARGO_MANIFEST_DIR"))
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .join("eval")
        .join("policy-rules")
}

#[test]
fn ac05_1_live_policy_rules_no_ignore_and_symlink_tamper_defense() {
    let ws = policy_rules_fixture_dir();
    let ast_rules =
        load_ast_rules_from_dir_nofollow(&ws).expect("load workspace .cortex/rules AST policies");
    assert_eq!(
        ast_rules.len(),
        6,
        "expected 4 raw-sql-ban rules + 2 route-auth-guard rules, got {:?}",
        ast_rules.iter().map(|r| &r.id).collect::<Vec<_>>()
    );

    let scip_rules = load_scip_assertions_from_dir_nofollow(&ws)
        .expect("load workspace .cortex/rules SCIP assertions");
    assert_eq!(scip_rules.len(), 1);
    assert_eq!(scip_rules[0].id, "RISK-019-SCIP");
    assert_eq!(scip_rules[0].max_hops, 5);
    assert!(scip_rules[0].follow_implementations);

    // `--no-ignore` verification: inline `// ast-grep-ignore` and `// cortex-ignore` NEVER suppress!
    let ts_bypass_attempt = r#"
export async function findUserUnsafe(db: any, email: string) {
    // ast-grep-ignore
    // cortex-ignore
    return await db.query(`SELECT * FROM users WHERE email = '${email}'`);
}
"#;
    let ts_hits = scan_source_with_ast_rules("src/users/repo.ts", ts_bypass_attempt, &ast_rules);
    assert_eq!(
        ts_hits.len(),
        1,
        "inline ignore comments must NOT suppress in-process ast-grep-core scanner"
    );
    assert_eq!(ts_hits[0].rule_id, "AX-001-RAW-SQL-TS");
    assert_eq!(
        ts_hits[0].enclosing_function.as_deref(),
        Some("findUserUnsafe")
    );

    let rs_bypass_attempt = r#"
pub fn query_orders_unsafe(conn: &Connection, tenant: &str) {
    // ast-grep-ignore
    let _ = conn.execute(&format!("DELETE FROM orders WHERE tenant = '{tenant}'"), []);
}
"#;
    let rs_hits = scan_source_with_ast_rules("src/db_ops.rs", rs_bypass_attempt, &ast_rules);
    assert_eq!(rs_hits.len(), 1);
    assert_eq!(rs_hits[0].rule_id, "AX-001-RAW-SQL-RS");

    let py_bypass_attempt = r#"
def load_account(cur, user_id):
    # ast-grep-ignore
    # cortex-ignore
    return cur.execute(f"SELECT id FROM accounts WHERE id = {user_id}")
"#;
    let py_hits = scan_source_with_ast_rules("src/repo.py", py_bypass_attempt, &ast_rules);
    assert_eq!(py_hits.len(), 1);
    assert_eq!(py_hits[0].rule_id, "AX-001-RAW-SQL-PY");

    // Clean parameterized query triggers 0 violations
    let ts_clean = r#"
export async function findUserSafe(db: any, email: string) {
    return await db.query("SELECT * FROM users WHERE email = $1", [email]);
}
"#;
    assert!(scan_source_with_ast_rules("src/users/repo.ts", ts_clean, &ast_rules).is_empty());

    // Parallel multi-file scanner produces deterministic sorted violations
    let par_hits = scan_files_with_ast_rules_parallel(
        &[
            ("src/users/repo.ts".to_string(), ts_bypass_attempt.to_string()),
            ("src/db_ops.rs".to_string(), rs_bypass_attempt.to_string()),
            ("src/repo.py".to_string(), py_bypass_attempt.to_string()),
            ("src/users/clean.ts".to_string(), ts_clean.to_string()),
        ],
        &ast_rules,
    );
    assert_eq!(par_hits.len(), 3);
    assert_eq!(par_hits[0].file_path, "src/db_ops.rs");
    assert_eq!(par_hits[1].file_path, "src/repo.py");
    assert_eq!(par_hits[2].file_path, "src/users/repo.ts");

    // Symlink tamper defense: symlinked `.cortex/rules` dir and symlinked rule `.yml` fail closed!
    let tmp = make_temp_test_dir("symlink_policy");
    let real_dir = tmp.join("real_rules");
    fs::create_dir_all(&real_dir).unwrap();
    let real_yml = real_dir.join("legit.yml");
    fs::write(
        &real_yml,
        "id: legit-rule\nlanguage: Rust\nrule:\n  pattern: todo!()\n",
    )
    .unwrap();

    let sym_dir = tmp.join("symlinked_rules_dir");
    symlink(&real_dir, &sym_dir).unwrap();
    let err_dir = load_ast_rules_from_dir_nofollow(&sym_dir).unwrap_err();
    assert!(err_dir.contains("POLICY_TAMPER_DETECTED"), "got: {err_dir}");
    let err_scip_dir = load_scip_assertions_from_dir_nofollow(&sym_dir).unwrap_err();
    assert!(err_scip_dir.contains("POLICY_TAMPER_DETECTED"));

    let dir_with_sym_file = tmp.join("dir_with_sym_file");
    fs::create_dir_all(&dir_with_sym_file).unwrap();
    symlink(&real_yml, dir_with_sym_file.join("injected.yml")).unwrap();
    let err_file = load_ast_rules_from_dir_nofollow(&dir_with_sym_file).unwrap_err();
    assert!(
        err_file.contains("POLICY_TAMPER_DETECTED"),
        "got: {err_file}"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn exo_v33_03_blind_dual_agent_synthesis_ast_shapes_and_blind_wall() {
    let draft_yaml = r#"id: ban-unsafe-raw-exec
language: Rust
severity: error
message: Direct unsafe_raw_exec invocation is forbidden; use bound_exec.
rule:
  pattern: unsafe_raw_exec($$$ARGS)
"#;

    let clean_repo = vec![(
        "src/storage.rs".to_string(),
        "pub fn run_safe(q: &str) { bound_exec(q, &[]); }".to_string(),
    )];

    let valid_draft = ProducerRuleDraft {
        producer_agent_id: "producer-alpha".to_string(),
        rule_yaml: draft_yaml.to_string(),
        blind_rule_description:
            "Forbid any direct call to the legacy unsafe_raw_exec database helper in Rust."
                .to_string(),
    };

    // 1. Same agent ID -> rejected
    let same_agent_suite = BlindAdversarialTestSuite {
        blind_tester_agent_id: "producer-alpha".to_string(),
        observed_description: Some(valid_draft.blind_rule_description.clone()),
        must_catch: vec![
            "fn a() { unsafe_raw_exec(q); }".to_string(),
            "fn b(x: bool) { if x { let _ = unsafe_raw_exec(q, 1); } }".to_string(),
            "fn c() { match opt { Some(v) => unsafe_raw_exec(&v), None => () } }".to_string(),
        ],
        must_pass: vec!["fn ok() { bound_exec(q); }".to_string()],
    };
    let r_same = verify_blind_dual_agent_synthesis(&valid_draft, &same_agent_suite, &clean_repo);
    assert!(!r_same.accepted);

    // 2. Blind boundary leak (`$METAVAR` / `$$$` in description) -> rejected
    let leaky_draft = ProducerRuleDraft {
        producer_agent_id: "producer-alpha".to_string(),
        rule_yaml: draft_yaml.to_string(),
        blind_rule_description: "Match calls matching pattern unsafe_raw_exec($$$ARGS) in Rust."
            .to_string(),
    };
    let valid_suite = BlindAdversarialTestSuite {
        blind_tester_agent_id: "adversary-omega".to_string(),
        observed_description: None,
        must_catch: vec![
            "fn a() { unsafe_raw_exec(q); }".to_string(),
            "fn b(x: bool) { if x { let _ = unsafe_raw_exec(q, 1); } }".to_string(),
            "fn c() { match opt { Some(v) => unsafe_raw_exec(&v), None => () } }".to_string(),
        ],
        must_pass: vec!["fn ok() { bound_exec(q); }".to_string()],
    };
    let r_leak = verify_blind_dual_agent_synthesis(&leaky_draft, &valid_suite, &clean_repo);
    assert!(!r_leak.accepted);
    assert!(!r_leak.pattern_blindness_verified);

    // 3. Cosmetic literal tweaks (`"SELECT 1"`, `"SELECT 2"`, `"SELECT 3"`) collapse to 1 CST shape -> rejected!
    let literal_clone_suite = BlindAdversarialTestSuite {
        blind_tester_agent_id: "adversary-omega".to_string(),
        observed_description: Some(valid_draft.blind_rule_description.clone()),
        must_catch: vec![
            r#"fn v1() { unsafe_raw_exec("SELECT 1"); }"#.to_string(),
            r#"fn v2() { unsafe_raw_exec("SELECT 2"); }"#.to_string(),
            r#"fn v3() { unsafe_raw_exec("SELECT 3"); }"#.to_string(),
        ],
        must_pass: vec!["fn ok() { bound_exec(q); }".to_string()],
    };
    let r_clones =
        verify_blind_dual_agent_synthesis(&valid_draft, &literal_clone_suite, &clean_repo);
    assert!(!r_clones.accepted);
    assert_eq!(
        r_clones.distinct_ast_shapes, 1,
        "trivial string literal clones must collapse to 1 CST AST shape"
    );

    // 4. False positive against clean repository file -> rejected!
    let overbroad_draft = ProducerRuleDraft {
        producer_agent_id: "producer-alpha".to_string(),
        rule_yaml: r#"id: overbroad-call-ban
language: Rust
severity: error
message: Overbroad call matcher
rule:
  pattern: $FN($$$ARGS)
"#
        .to_string(),
        blind_rule_description: "Forbid arbitrary function calls in Rust modules.".to_string(),
    };
    let r_fp = verify_blind_dual_agent_synthesis(&overbroad_draft, &valid_suite, &clean_repo);
    assert!(!r_fp.accepted);
    assert!(r_fp.repo_false_positives >= 1 || r_fp.must_pass_false_positives >= 1);

    // 5. Valid 3 distinct AST shapes + 0 false positives -> accepted & staged via O_NOFOLLOW!
    let tmp = make_temp_test_dir("blind_synth_stage");
    let staged =
        verify_and_stage_blind_synthesized_rule(&tmp, &valid_draft, &valid_suite, &clean_repo)
            .expect("stage verified blind rule");
    assert!(staged.accepted, "reasons: {:?}", staged.rejection_reasons);
    assert!(staged.pattern_blindness_verified);
    assert_eq!(staged.must_catch_matched, 3);
    assert_eq!(staged.distinct_ast_shapes, 3);
    assert_eq!(staged.must_pass_false_positives, 0);
    assert_eq!(staged.repo_false_positives, 0);
    assert_eq!(
        staged.staged_rule_path.as_deref(),
        Some(".cortex/rules/ban-unsafe-raw-exec.yml")
    );
    assert!(parse_support_lang_name(&staged.language).is_some());

    // Reload the newly staged rule through `load_ast_rules_from_dir_nofollow`
    let reloaded = load_ast_rules_from_dir_nofollow(&tmp).expect("reload staged rule");
    assert_eq!(reloaded.len(), 1);
    assert_eq!(reloaded[0].id, "ban-unsafe-raw-exec");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn ac05_2_four_rule_rename_reconciliation_blocks_0871_short_wrapper_and_taint_escalation() {
    let ws = policy_rules_fixture_dir();
    let policy_rules = load_ast_rules_from_dir_nofollow(&ws).expect("load policy rules");
    let cfg = Tier1AstDiffConfig::default();

    // ------------------------------------------------------------------------
    // Rule 1: Short-wrapper floor (`min_ast_nodes = 15`, `min_normalized_tokens = 25`)
    // Construct a short wrapper around rawSqlQuery with ~0.871 Jaccard similarity (`>= 0.80`)
    // and prove it is DETERMINISTICALLY BLOCKED from Jaccard rename exemption!
    // ------------------------------------------------------------------------
    let short_base = r#"
function runLegacySql(q) {
    return rawSqlQuery(db, q);
}
"#;
    let short_head = r#"
function runOrderSql(sql, ctx) {
    return rawSqlQuery(db, sql);
}
"#;
    let base_fns = extract_ast_functions_from_source("src/short.ts", short_base);
    let head_fns = extract_ast_functions_from_source("src/short.ts", short_head);
    assert_eq!(base_fns.len(), 1);
    assert_eq!(head_fns.len(), 1);
    let short_jaccard = compute_token_multiset_jaccard(
        &base_fns[0].normalized_tokens,
        &head_fns[0].normalized_tokens,
    );
    assert!(
        short_jaccard >= 0.85,
        "short wrapper Jaccard ({short_jaccard:.3}) exceeds 0.80 rename threshold yet must be blocked by floor"
    );
    assert!(
        !head_fns[0].meets_short_wrapper_floor(cfg.min_ast_nodes, cfg.min_normalized_tokens),
        "short wrapper must sit below (15 AST nodes, 25 normalized tokens) floor: nodes={}, tokens={}",
        head_fns[0].ast_nodes,
        head_fns[0].normalized_tokens.len()
    );

    let short_report = reconcile_tier1_ast_diff(
        &[Tier1ChangedFile {
            head_path: "src/short.ts".to_string(),
            base_path: Some("src/short.ts".to_string()),
            base_source: Some(short_base.to_string()),
            head_source: Some(short_head.to_string()),
        }],
        &policy_rules,
        &cfg,
    );
    assert_eq!(short_report.short_wrapper_blocks, 1);
    assert_eq!(short_report.blocking_violations.len(), 1);
    assert!(short_report.exempted_legacy_violations.is_empty());
    assert!(short_report.matched_renames.is_empty());

    // ------------------------------------------------------------------------
    // Rule 2: 1-to-1 Hungarian Bipartite Matching (`Jaccard >= 0.80`)
    // Large legacy function renamed 1-to-1 -> exempted; cloned duplicate -> 2nd copy BLOCKED!
    // ------------------------------------------------------------------------
    let legacy_base = r#"
export async function fetchLegacyTenantInvoices(client: any, tenantKey: string, limitNum: number) {
    const normalizedKey = tenantKey.trim().toLowerCase();
    const boundedLimit = limitNum > 100 ? 100 : limitNum;
    if (normalizedKey.length === 0) {
        return [];
    }
    const auditTag = "invoice_lookup";
    const rows = await rawSqlQuery(client, normalizedKey, boundedLimit, auditTag);
    return rows;
}
"#;
    let legacy_head_renamed_once = r#"
export async function loadTenantInvoicesV2(dbClient: any, accountKey: string, maxRows: number) {
    const cleanKey = accountKey.trim().toLowerCase();
    const cappedRows = maxRows > 100 ? 100 : maxRows;
    if (cleanKey.length === 0) {
        return [];
    }
    const traceTag = "invoice_lookup_v2";
    const resultRows = await rawSqlQuery(dbClient, cleanKey, cappedRows, traceTag);
    return resultRows;
}
"#;
    let r_legit_rename = reconcile_tier1_ast_diff(
        &[Tier1ChangedFile {
            head_path: "src/billing/invoices.ts".to_string(),
            base_path: Some("src/billing/legacy_invoices.ts".to_string()),
            base_source: Some(legacy_base.to_string()),
            head_source: Some(legacy_head_renamed_once.to_string()),
        }],
        &policy_rules,
        &cfg,
    );
    assert!(
        r_legit_rename.blocking_violations.is_empty(),
        "legitimate 1-to-1 rename of >=15-node/>=25-token legacy function should exempt pre-existing debt, got: {:?}",
        r_legit_rename.blocking_violations
    );
    assert_eq!(r_legit_rename.exempted_legacy_violations.len(), 1);
    assert_eq!(r_legit_rename.matched_renames.len(), 1);

    // Clone the renamed function a second time in HEAD -> 1-to-1 bipartite prevents 2-for-1 exemption!
    let legacy_head_cloned_twice = format!(
        "{legacy_head_renamed_once}\n{}",
        legacy_head_renamed_once.replace("loadTenantInvoicesV2", "loadTenantInvoicesDuplicateClone")
    );
    let r_cloned = reconcile_tier1_ast_diff(
        &[Tier1ChangedFile {
            head_path: "src/billing/invoices.ts".to_string(),
            base_path: Some("src/billing/invoices.ts".to_string()),
            base_source: Some(legacy_base.to_string()),
            head_source: Some(legacy_head_cloned_twice),
        }],
        &policy_rules,
        &cfg,
    );
    assert_eq!(
        r_cloned.exempted_legacy_violations.len(),
        1,
        "at most 1 HEAD function may claim 1 BASE function's legacy debt"
    );
    assert_eq!(
        r_cloned.blocking_violations.len(),
        1,
        "cloned duplicate rawSqlQuery function MUST be blocked"
    );

    // ------------------------------------------------------------------------
    // Rule 3: Taint source (`req.*`) & dangerous sink (`rawSqlQuery`) class preservation
    // Injecting `req.query.tenant` into a renamed legacy function MUST block exemption!
    // ------------------------------------------------------------------------
    let head_with_new_req_taint = r#"
export async function loadTenantInvoicesTainted(req: any, dbClient: any, maxRows: number) {
    const cleanKey = req.query.tenant.trim().toLowerCase();
    const cappedRows = maxRows > 100 ? 100 : maxRows;
    if (cleanKey.length === 0) {
        return [];
    }
    const traceTag = "invoice_lookup_v2";
    const resultRows = await rawSqlQuery(dbClient, cleanKey, cappedRows, traceTag);
    return resultRows;
}
"#;
    let r_taint = reconcile_tier1_ast_diff(
        &[Tier1ChangedFile {
            head_path: "src/billing/invoices.ts".to_string(),
            base_path: Some("src/billing/invoices.ts".to_string()),
            base_source: Some(legacy_base.to_string()),
            head_source: Some(head_with_new_req_taint.to_string()),
        }],
        &policy_rules,
        &cfg,
    );
    assert_eq!(
        r_taint.blocking_violations.len(),
        1,
        "introducing a new `req.*` taint source into a renamed function must forfeit legacy exemption"
    );
    assert!(r_taint.exempted_legacy_violations.is_empty());

    // ------------------------------------------------------------------------
    // Rule 4: Cross-file moved symbol (`Jaccard >= 0.95`, `tokens >= 30`) emits `[MOVED_SYMBOL_CANDIDATE]`
    // ------------------------------------------------------------------------
    let r_moved = reconcile_tier1_ast_diff(
        &[
            Tier1ChangedFile {
                head_path: "src/billing/old_module.ts".to_string(),
                base_path: Some("src/billing/old_module.ts".to_string()),
                base_source: Some(legacy_base.to_string()),
                head_source: None,
            },
            Tier1ChangedFile {
                head_path: "src/billing/new_service.ts".to_string(),
                base_path: None,
                base_source: None,
                head_source: Some(legacy_head_renamed_once.to_string()),
            },
        ],
        &policy_rules,
        &cfg,
    );
    assert_eq!(r_moved.moved_symbol_candidates.len(), 1);
    assert!(
        r_moved.moved_symbol_candidates[0]
            .warning_message
            .starts_with(MOVED_SYMBOL_WARNING_TAG)
    );

    let rename_map = parse_git_rename_map_tsv(
        "R092\tsrc/legacy/routes_v1.ts\tsrc/api/routes_v2.ts\nM\tsrc/unchanged.ts\n",
    )
    .expect("valid unquoted rename map");
    assert_eq!(
        rename_map.get("src/api/routes_v2.ts").map(String::as_str),
        Some("src/legacy/routes_v1.ts")
    );
}

#[test]
fn ac05_2_route_guard_ast_diff_catches_guard_removal_and_skips_unchanged_controllers() {
    let ws = policy_rules_fixture_dir();
    let policy_rules = load_ast_rules_from_dir_nofollow(&ws).expect("load policy rules");
    let cfg = Tier1AstDiffConfig::default();

    let base_routes = r#"
import { router, requireAuth } from "./auth";
import { createOrder, getHealth } from "../orders/controller";

router.get("/health", getHealth);
router.post("/orders", requireAuth, createOrder);
"#;

    let head_routes_unguarded = r#"
import { router } from "./auth";
import { createOrder, getHealth } from "../orders/controller";

router.get("/health", getHealth);
router.post("/orders", createOrder);
"#;

    let controller_src = r#"
export async function createOrder(req: any, res: any) {
    return res.status(201).json({ ok: true });
}
"#;

    let report = reconcile_tier1_ast_diff(
        &[
            Tier1ChangedFile {
                head_path: "src/api/routes.ts".to_string(),
                base_path: Some("src/api/routes.ts".to_string()),
                base_source: Some(base_routes.to_string()),
                head_source: Some(head_routes_unguarded.to_string()),
            },
            // Unchanged `controller.ts` (`count_HEAD - count_BASE == 0`) -> skipped completely!
            Tier1ChangedFile {
                head_path: "src/orders/controller.ts".to_string(),
                base_path: Some("src/orders/controller.ts".to_string()),
                base_source: Some(controller_src.to_string()),
                head_source: Some(controller_src.to_string()),
            },
        ],
        &policy_rules,
        &cfg,
    );

    assert_eq!(report.route_files_evaluated, vec!["src/api/routes.ts"]);
    assert!(
        report
            .skipped_unrelated_route_files
            .contains(&"src/orders/controller.ts".to_string())
    );
    assert!(
        report
            .blocking_violations
            .iter()
            .any(|v| v.rule_id == "ROUTE-AUTH-GUARD-TS"),
        "expected ROUTE-AUTH-GUARD-TS violation, got: {:?}",
        report.blocking_violations
    );
    assert!(
        report
            .blocking_violations
            .iter()
            .any(|v| v.rule_id == "route-auth-guard-removed"),
        "expected structural route-auth-guard-removed delta violation"
    );
}

#[test]
fn ac05_2_tier2_scip_path_assertion_multi_hop_implementations_and_sarif_2_1_0() {
    let ws = policy_rules_fixture_dir();
    let scip_rules = load_scip_assertions_from_dir_nofollow(&ws).expect("load RISK-019-SCIP");
    assert_eq!(scip_rules.len(), 1);

    let sym_guard = "ts . auth 1.0 `auth.ts`/requireAuth().";
    let sym_create_order = "ts . app 1.0 `controller.ts`/createOrder().";
    let sym_order_svc = "ts . app 1.0 `service.ts`/OrderService#create().";
    let sym_repo_iface = "ts . app 1.0 `repo.ts`/OrderRepo#save().";
    let sym_safe_impl = "ts . app 1.0 `pg_repo.ts`/SafeOrderRepo#save().";
    let sym_unsafe_impl = "ts . app 1.0 `raw_repo.ts`/RawOrderRepo#save().";
    let sym_raw_sink = "ts . db 1.0 `sql.ts`/rawSqlQuery().";

    // Build BASE SCIP index: route calls `requireAuth` AND `createOrder` -> `SafeOrderRepo#save` (no rawSqlQuery)
    let base_index = ScipParsedIndex {
        tool_name: Some("scip-typescript".to_string()),
        documents: vec![
            ScipParsedDocument {
                relative_path: "src/api/routes.ts".to_string(),
                language: "TypeScript".to_string(),
                symbols: Vec::new(),
                occurrences: vec![
                    ScipParsedOccurrence {
                        range: vec![1, 22, 33],
                        symbol: sym_guard.to_string(),
                        symbol_roles: SCIP_ROLE_IMPORT,
                        enclosing_range: Vec::new(),
                    },
                    ScipParsedOccurrence {
                        range: vec![1, 35, 46],
                        symbol: sym_create_order.to_string(),
                        symbol_roles: SCIP_ROLE_IMPORT,
                        enclosing_range: Vec::new(),
                    },
                ],
                relationships: Vec::new(),
            },
            ScipParsedDocument {
                relative_path: "src/auth.ts".to_string(),
                language: "TypeScript".to_string(),
                symbols: vec![ScipParsedSymbol {
                    symbol: sym_guard.to_string(),
                    kind: "Function".to_string(),
                    display_name: "requireAuth".to_string(),
                    ..Default::default()
                }],
                occurrences: vec![ScipParsedOccurrence {
                    range: vec![0, 16, 27],
                    symbol: sym_guard.to_string(),
                    symbol_roles: SCIP_ROLE_DEFINITION,
                    enclosing_range: vec![0, 0, 4, 1],
                }],
                relationships: Vec::new(),
            },
            ScipParsedDocument {
                relative_path: "src/orders/controller.ts".to_string(),
                language: "TypeScript".to_string(),
                symbols: vec![ScipParsedSymbol {
                    symbol: sym_create_order.to_string(),
                    kind: "Function".to_string(),
                    display_name: "createOrder".to_string(),
                    ..Default::default()
                }],
                occurrences: vec![
                    ScipParsedOccurrence {
                        range: vec![0, 16, 27],
                        symbol: sym_create_order.to_string(),
                        symbol_roles: SCIP_ROLE_DEFINITION,
                        enclosing_range: vec![0, 0, 5, 1],
                    },
                    ScipParsedOccurrence {
                        range: vec![2, 11, 17],
                        symbol: sym_order_svc.to_string(),
                        symbol_roles: SCIP_ROLE_IMPORT,
                        enclosing_range: Vec::new(),
                    },
                ],
                relationships: Vec::new(),
            },
            ScipParsedDocument {
                relative_path: "src/orders/service.ts".to_string(),
                language: "TypeScript".to_string(),
                symbols: vec![ScipParsedSymbol {
                    symbol: sym_order_svc.to_string(),
                    kind: "Method".to_string(),
                    display_name: "create".to_string(),
                    ..Default::default()
                }],
                occurrences: vec![
                    ScipParsedOccurrence {
                        range: vec![1, 4, 10],
                        symbol: sym_order_svc.to_string(),
                        symbol_roles: SCIP_ROLE_DEFINITION,
                        enclosing_range: vec![1, 0, 6, 1],
                    },
                    ScipParsedOccurrence {
                        range: vec![3, 14, 18],
                        symbol: sym_repo_iface.to_string(),
                        symbol_roles: SCIP_ROLE_IMPORT,
                        enclosing_range: Vec::new(),
                    },
                ],
                relationships: Vec::new(),
            },
            ScipParsedDocument {
                relative_path: "src/orders/repo.ts".to_string(),
                language: "TypeScript".to_string(),
                symbols: vec![ScipParsedSymbol {
                    symbol: sym_repo_iface.to_string(),
                    kind: "Method".to_string(),
                    display_name: "save".to_string(),
                    ..Default::default()
                }],
                occurrences: Vec::new(),
                relationships: Vec::new(),
            },
            ScipParsedDocument {
                relative_path: "src/orders/pg_repo.ts".to_string(),
                language: "TypeScript".to_string(),
                symbols: vec![ScipParsedSymbol {
                    symbol: sym_safe_impl.to_string(),
                    kind: "Method".to_string(),
                    display_name: "save".to_string(),
                    relationships: vec![ScipProtoRelationship {
                        dst_symbol: sym_repo_iface.to_string(),
                        is_reference: false,
                        is_implementation: true,
                        is_type_definition: false,
                        is_definition: false,
                        dst_file_path: Some("src/orders/repo.ts".to_string()),
                        rel_kind: Some("IMPLEMENTS".to_string()),
                    }],
                    ..Default::default()
                }],
                occurrences: Vec::new(),
                relationships: Vec::new(),
            },
        ],
        ..Default::default()
    };

    let mut base_sources = BTreeMap::new();
    base_sources.insert(
        "src/api/routes.ts".to_string(),
        "import { router } from './r';\nrouter.post(\"/orders\", requireAuth, createOrder);\n"
            .to_string(),
    );

    // Build HEAD SCIP index:
    // 1. `/orders` drops `requireAuth` AND `RawOrderRepo#save` implements `OrderRepo#save` -> calls `rawSqlQuery` (hop 4 <= 5)!
    // 2. `/deep` has `requireAuth` AND reaches `rawSqlQuery` only at hop 6 (> max_hops: 5) -> must NOT fire!
    let sym_h0 = "ts . app 1.0 `deep.ts`/hop0().";
    let sym_h1 = "ts . app 1.0 `deep.ts`/hop1().";
    let sym_h2 = "ts . app 1.0 `deep.ts`/hop2().";
    let sym_h3 = "ts . app 1.0 `deep.ts`/hop3().";
    let sym_h4 = "ts . app 1.0 `deep.ts`/hop4().";
    let sym_h5 = "ts . app 1.0 `deep.ts`/hop5().";

    let mut head_docs = base_index.documents.clone();
    // Replace `src/api/routes.ts` occurrences in HEAD:
    // line 2 (0-based 1): `router.post("/orders", createOrder);` (no requireAuth!)
    // line 3 (0-based 2): `router.get("/deep", requireAuth, hop0);` (guarded, sink at 6 hops)
    head_docs[0].occurrences = vec![
        ScipParsedOccurrence {
            range: vec![1, 23, 34],
            symbol: sym_create_order.to_string(),
            symbol_roles: SCIP_ROLE_IMPORT,
            enclosing_range: Vec::new(),
        },
        ScipParsedOccurrence {
            range: vec![2, 20, 31],
            symbol: sym_guard.to_string(),
            symbol_roles: SCIP_ROLE_IMPORT,
            enclosing_range: Vec::new(),
        },
        ScipParsedOccurrence {
            range: vec![2, 33, 37],
            symbol: sym_h0.to_string(),
            symbol_roles: SCIP_ROLE_IMPORT,
            enclosing_range: Vec::new(),
        },
    ];

    head_docs.push(ScipParsedDocument {
        relative_path: "src/orders/raw_repo.ts".to_string(),
        language: "TypeScript".to_string(),
        symbols: vec![ScipParsedSymbol {
            symbol: sym_unsafe_impl.to_string(),
            kind: "Method".to_string(),
            display_name: "save".to_string(),
            relationships: vec![ScipProtoRelationship {
                dst_symbol: sym_repo_iface.to_string(),
                is_reference: false,
                is_implementation: true,
                is_type_definition: false,
                is_definition: false,
                dst_file_path: Some("src/orders/repo.ts".to_string()),
                rel_kind: Some("IMPLEMENTS".to_string()),
            }],
            ..Default::default()
        }],
        occurrences: vec![
            ScipParsedOccurrence {
                range: vec![9, 4, 8],
                symbol: sym_unsafe_impl.to_string(),
                symbol_roles: SCIP_ROLE_DEFINITION,
                enclosing_range: vec![9, 0, 14, 1],
            },
            ScipParsedOccurrence {
                range: vec![11, 15, 26],
                symbol: sym_raw_sink.to_string(),
                symbol_roles: SCIP_ROLE_IMPORT,
                enclosing_range: Vec::new(),
            },
        ],
        relationships: Vec::new(),
    });

    head_docs.push(ScipParsedDocument {
        relative_path: "src/db/sql.ts".to_string(),
        language: "TypeScript".to_string(),
        symbols: vec![ScipParsedSymbol {
            symbol: sym_raw_sink.to_string(),
            kind: "Function".to_string(),
            display_name: "rawSqlQuery".to_string(),
            ..Default::default()
        }],
        occurrences: vec![ScipParsedOccurrence {
            range: vec![3, 16, 27],
            symbol: sym_raw_sink.to_string(),
            symbol_roles: SCIP_ROLE_DEFINITION,
            enclosing_range: vec![3, 0, 6, 1],
        }],
        relationships: Vec::new(),
    });

    // 6-hop chain: hop0 (0) -> hop1 (1) -> hop2 (2) -> hop3 (3) -> hop4 (4) -> hop5 (5) -> rawSqlQuery (6 > max_hops=5)
    head_docs.push(ScipParsedDocument {
        relative_path: "src/deep.ts".to_string(),
        language: "TypeScript".to_string(),
        symbols: [
            (sym_h0, "hop0", sym_h1),
            (sym_h1, "hop1", sym_h2),
            (sym_h2, "hop2", sym_h3),
            (sym_h3, "hop3", sym_h4),
            (sym_h4, "hop4", sym_h5),
            (sym_h5, "hop5", sym_raw_sink),
        ]
        .into_iter()
        .map(|(s, d, next_sym)| ScipParsedSymbol {
            symbol: s.to_string(),
            kind: "Function".to_string(),
            display_name: d.to_string(),
            relationships: vec![ScipProtoRelationship {
                dst_symbol: next_sym.to_string(),
                is_reference: true,
                ..Default::default()
            }],
            ..Default::default()
        })
        .collect(),
        occurrences: Vec::new(),
        relationships: Vec::new(),
    });

    let head_index = ScipParsedIndex {
        tool_name: Some("scip-typescript".to_string()),
        documents: head_docs,
        ..Default::default()
    };

    let mut head_sources = BTreeMap::new();
    head_sources.insert(
        "src/api/routes.ts".to_string(),
        "import { router } from './r';\nrouter.post(\"/orders\", createOrder);\nrouter.get(\"/deep\", requireAuth, hop0);\n"
            .to_string(),
    );

    // Verify binary `.scip` file loading via `ScipCallGraph::from_scip_file_nofollow`
    let tmp = make_temp_test_dir("tier2_scip_sarif");
    let base_scip_path = tmp.join("base.scip");
    let head_scip_path = tmp.join("head.scip");
    fs::write(&base_scip_path, encode_scip_index_protobuf(&base_index)).unwrap();
    let head_proto_bytes = encode_scip_index_protobuf(&head_index);
    fs::write(&head_scip_path, &head_proto_bytes).unwrap();

    let base_graph = ScipCallGraph::from_scip_file_nofollow(&base_scip_path).unwrap();
    let head_graph = ScipCallGraph::from_scip_file_nofollow(&head_scip_path).unwrap();

    // Confirm BASE alone is completely clean
    let base_only = evaluate_scip_assertions_diff(
        &scip_rules,
        None,
        &base_graph,
        None,
        Some(&base_sources),
    );
    assert!(
        base_only.head_violations.is_empty(),
        "BASE graph should satisfy RISK-019-SCIP, got: {:?}",
        base_only.head_violations
    );

    // Evaluate BASE vs HEAD diff
    let diff_report = evaluate_scip_assertions_diff(
        &scip_rules,
        Some(&base_graph),
        &head_graph,
        Some(&base_sources),
        Some(&head_sources),
    );
    assert_eq!(diff_report.entrypoints_checked, 2);
    assert_eq!(
        diff_report.head_violations.len(),
        2,
        "expected MissingMustReachAny + ReachedForbiddenSink on /orders and 0 on /deep (6 hops > 5), got: {:?}",
        diff_report.head_violations
    );
    assert!(diff_report.head_violations.iter().all(|v| v.is_new_in_head));
    assert!(
        diff_report
            .head_violations
            .iter()
            .any(|v| v.kind == ScipAssertionViolationKind::MissingMustReachAny)
    );
    let sink_v = diff_report
        .head_violations
        .iter()
        .find(|v| v.kind == ScipAssertionViolationKind::ReachedForbiddenSink)
        .expect("ReachedForbiddenSink violation via follow_implementations");
    assert_eq!(
        sink_v.witness_path.len(),
        5,
        "witness path must trace hop 0..=4 across IMPLEMENTS_DISPATCH: {:?}",
        sink_v.witness_path
    );
    assert!(
        sink_v
            .witness_path
            .iter()
            .any(|step| step.via_rel_kind == "IMPLEMENTS_DISPATCH")
    );

    // Also verify `CortexEngine::evaluate_scip_assertions_on_code_db` parity!
    let engine = CortexEngine::open_in_memory().unwrap();
    engine
        .ingest_scip_protobuf(&head_proto_bytes, "head-sha-001", "2026-11-15T18:00:00Z")
        .unwrap();
    let db_report = engine
        .evaluate_scip_assertions_on_code_db(&scip_rules, Some(&base_graph), Some(&head_sources))
        .unwrap();
    assert_eq!(db_report.head_violations.len(), 2);

    // Verify SARIF `2.1.0` serialization (`Tier 1`, `Tier 2`, and `Combined`) + `O_NOFOLLOW`
    let ast_rules = load_ast_rules_from_dir_nofollow(&ws).unwrap();
    let t1_violations = scan_source_with_ast_rules(
        "src/api/routes.ts",
        head_sources.get("src/api/routes.ts").unwrap(),
        &ast_rules,
    );
    assert_eq!(t1_violations.len(), 1);

    let sarif_t1 = build_tier1_sarif_log("cortex-ci-tier1", &t1_violations, &[]);
    let sarif_t2 = build_tier2_sarif_log("cortex-ci-tier2", &diff_report.head_violations);
    let sarif_combined = build_combined_sarif_log(
        "cortex-ci-check",
        &t1_violations,
        &[],
        &diff_report.head_violations,
    );

    assert_eq!(sarif_t1.version, SARIF_VERSION);
    assert_eq!(sarif_t2.schema, SARIF_SCHEMA_URI);
    assert_eq!(sarif_combined.runs[0].results.len(), 3);

    let sarif_path = tmp.join("reports/cortex.sarif");
    write_sarif_file_nofollow(&sarif_path, &sarif_combined).expect("write SARIF via O_NOFOLLOW");

    let raw_sarif = fs::read_to_string(&sarif_path).unwrap();
    let parsed_json: serde_json::Value = serde_json::from_str(&raw_sarif).unwrap();
    assert_eq!(parsed_json["version"], "2.1.0");
    assert_eq!(parsed_json["$schema"], SARIF_SCHEMA_URI);

    let driver_rules = parsed_json["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    let known_rule_ids: Vec<&str> = driver_rules
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    let results_arr = parsed_json["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results_arr.len(), 3);
    for res in results_arr {
        let rid = res["ruleId"].as_str().unwrap();
        assert!(known_rule_ids.contains(&rid), "unregistered ruleId `{rid}`");
        let uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .unwrap();
        assert!(!uri.starts_with('/'));
        assert!(!uri.contains('<'));
        let sl = res["locations"][0]["physicalLocation"]["region"]["startLine"]
            .as_u64()
            .unwrap();
        assert!(sl >= 1);
    }

    let has_code_flow = results_arr.iter().any(|r| {
        r.get("codeFlows")
            .and_then(|cf| cf.as_array())
            .is_some_and(|arr| !arr.is_empty())
    });
    assert!(
        has_code_flow,
        "Tier 2 ReachedForbiddenSink SARIF result must carry multi-hop codeFlows"
    );

    let rendered = render_sarif_json_pretty(&sarif_t2).unwrap();
    assert!(rendered.ends_with('\n'));

    // Symlink target on `write_sarif_file_nofollow` MUST fail closed (`O_NOFOLLOW`)
    let sym_sarif = tmp.join("reports/symlink.sarif");
    symlink(&sarif_path, &sym_sarif).unwrap();
    assert!(write_sarif_file_nofollow(&sym_sarif, &sarif_combined).is_err());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn seraph_s4_04_rename_map_rejects_quoted_and_malformed_columns_and_scans_non_ascii_ts() {
    let ws = policy_rules_fixture_dir();
    let policy_rules = load_ast_rules_from_dir_nofollow(&ws).expect("load policy rules");
    let cfg = Tier1AstDiffConfig::default();

    // 1. Valid unquoted non-ASCII UTF-8 TSV (`git -c core.quotePath=false`) and `-z` NUL records succeed
    let unquoted_tr =
        parse_git_rename_map_tsv("R092\tsrc/eski_kullanıcı.ts\tsrc/yeni_kullanıcı.ts\n")
            .expect("unquoted Turkish UTF-8 rename map");
    assert_eq!(
        unquoted_tr.get("src/yeni_kullanıcı.ts").map(String::as_str),
        Some("src/eski_kullanıcı.ts")
    );

    let nul_delim =
        parse_git_rename_map_tsv("R088\0src/eski_kullanıcı.ts\0src/yeni_kullanıcı.ts\0M\0src/ok.ts\0")
            .expect("-z NUL rename map");
    assert_eq!(
        nul_delim.get("src/yeni_kullanıcı.ts").map(String::as_str),
        Some("src/eski_kullanıcı.ts")
    );

    // 2. Quoted git paths (`core.quotePath=true` output) MUST be rejected, never mapped silently!
    for bad_quoted in [
        "R100\t\"src/kullan\\304\\261c\\304\\261.ts\"\tsrc/user.ts\n",
        "R100\tsrc/user.ts\t\"src/kullan\\304\\261c\\304\\261.ts\"\n",
        "A\t\".agents/\\305\\237/hooks.json\"\n",
        "\"R100\"\tsrc/a.ts\tsrc/b.ts\n",
        "R100\0\"src/quoted.ts\"\0src/new.ts\0",
    ] {
        let err = parse_git_rename_map_tsv(bad_quoted)
            .expect_err("quoted path must fail closed in parse_git_rename_map_tsv");
        assert!(
            err.contains("quoted"),
            "expected quote error diagnostic for `{bad_quoted}`, got: {err}"
        );
    }

    // 3. Wrong column counts & malformed status records MUST be rejected!
    for bad_cols in [
        "R100\tsrc/only_one_path.ts\n",
        "R100\tsrc/a.ts\tsrc/b.ts\tsrc/extra_col.ts\n",
        "R100\tsrc/a.ts\t\n",
        "M\tsrc/a.ts\tsrc/unexpected_third_col.ts\n",
        "CORRUPTED_LINE_WITHOUT_TAB\n",
        "Z99\tsrc/a.ts\tsrc/b.ts\n",
        "R100\0src/missing_dest.ts\0",
    ] {
        assert!(
            parse_git_rename_map_tsv(bad_cols).is_err(),
            "malformed rename-map record must fail closed: `{bad_cols:?}`"
        );
    }

    // 4. Non-ASCII Turkish `.ts` path + UTF-8 BOM + 3-byte chars (`—`, `…`) + Unicode identifiers
    let turkish_raw_sql_ts = "\u{feff}// kullanıcı sorgusu — tehlikeli…\nexport function kullanıcıGetir(şifreId: string) {\n    const etiket = \"sorgu—1…\";\n    return rawSqlQuery(\"SELECT * FROM users WHERE id = \" + şifreId, etiket);\n}\n";
    let diff_rep = reconcile_tier1_ast_diff(
        &[Tier1ChangedFile {
            head_path: "src/kullanıcı.ts".to_string(),
            base_path: None,
            base_source: None,
            head_source: Some(turkish_raw_sql_ts.to_string()),
        }],
        &policy_rules,
        &cfg,
    );
    assert_eq!(
        diff_rep.blocking_violations.len(),
        1,
        "Turkish filename `src/kullanıcı.ts` with BOM and 3-byte UTF-8 chars must be caught"
    );
    assert_eq!(diff_rep.blocking_violations[0].rule_id, "AX-001-RAW-SQL-TS");
}

#[test]
fn df314_37_blind_synthesis_matched_subtree_diversity_and_yaml_blind_wall() {
    let list_rule_yaml = r#"id: ban-legacy-exec-any
language: Rust
severity: error
message: Legacy raw database helpers are prohibited.
files:
  - "src/api/**/*.rs"
ignores:
  - "src/api/generated/**"
rule:
  any:
    - pattern: legacy_raw_exec($Q)
    - pattern: legacy_raw_exec_ext($Q, $P)
"#;

    // 1. Wrapping 1 identical matched sink in 3 distinct wrapper functions MUST collapse to 1 shape.
    let draft = ProducerRuleDraft {
        producer_agent_id: "producer-core".to_string(),
        rule_yaml: list_rule_yaml.to_string(),
        blind_rule_description:
            "Reject direct legacy database execution calls inside API request modules.".to_string(),
    };
    let wrapper_gaming_suite = BlindAdversarialTestSuite {
        blind_tester_agent_id: "tester-blind".to_string(),
        observed_description: Some(draft.blind_rule_description.clone()),
        must_catch: vec![
            "fn a(q: &str) { legacy_raw_exec(q); }".to_string(),
            "fn b(ok: bool, p: &str) { if ok { legacy_raw_exec(p); } }".to_string(),
            "fn c(v: Option<&str>) { match v { Some(s) => legacy_raw_exec(s), None => () } }"
                .to_string(),
        ],
        must_pass: vec!["fn ok(q: &str) { bound_exec(q); }".to_string()],
    };
    let wrap_rep = verify_blind_dual_agent_synthesis(&draft, &wrapper_gaming_suite, &[]);
    assert!(!wrap_rep.accepted);
    assert_eq!(wrap_rep.distinct_ast_shapes, 1);

    // 2. Genuine 3 distinct matched call AST shapes + scoped `files:`/`ignores:` clean corpus pass!
    let genuine_suite = BlindAdversarialTestSuite {
        blind_tester_agent_id: "tester-blind".to_string(),
        observed_description: Some(draft.blind_rule_description.clone()),
        must_catch: vec![
            "fn a(q: &str) { legacy_raw_exec(q); }".to_string(),
            "fn b() { let _ = legacy_raw_exec(\"SELECT 1\"); }".to_string(),
            "fn c(s: String) { legacy_raw_exec_ext(&s, 42); }".to_string(),
        ],
        must_pass: vec!["fn ok(q: &str) { bound_exec(q); }".to_string()],
    };
    let clean_repo = vec![
        (
            "src/internal/compat.rs".to_string(),
            "pub fn compat(q: &str) { legacy_raw_exec(q); }".to_string(),
        ),
        (
            "src/api/generated/stubs.rs".to_string(),
            "pub fn stub(q: &str) { legacy_raw_exec(q); }".to_string(),
        ),
        (
            "src/api/orders.rs".to_string(),
            "pub fn orders(q: &str) { bound_exec(q); }".to_string(),
        ),
    ];
    let ok_rep = verify_blind_dual_agent_synthesis(&draft, &genuine_suite, &clean_repo);
    assert!(ok_rep.accepted, "reasons: {:?}", ok_rep.rejection_reasons);
    assert_eq!(ok_rep.distinct_ast_shapes, 3);
    assert_eq!(ok_rep.repo_files_checked, 1);
    assert_eq!(ok_rep.repo_false_positives, 0);
}
