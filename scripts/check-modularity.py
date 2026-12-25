#!/usr/bin/env python3
"""Structural Rust Modularity v2 verifier (ADR-20261225-0DADD2).

Enforces:
  1. Cohesive non-test file ceiling: <= 750 LOC soft warning, <= 1,200 LOC hard ceiling,
     backed by shrink-only `LEGACY_FILE_BASELINES` that auto-retire once <= 1,200 LOC.
  2. Single-owner per-function non-test length ratchet: <= 100 LOC soft warning, <= 150 LOC
     hard ceiling per production `fn`, backed by shrink-only `LEGACY_FN_BASELINES` keyed by
     `<rel_path>::<scope>::<fn_name>` (auto-retiring once <= 150 LOC).
  3. Non-blocking structural advisories: directory fanout (> 16 production `.rs` files) and
     non-root helper `pub(crate)` visibility concentration.
  4. Rust-token-aware `#[cfg(test)]` exclusion and fail-closed lexical symlink checks on
     test-only file discovery.

Supports `--self-test` for deterministic temporary-workspace unit verification.
"""

from __future__ import annotations

import os
import pathlib
import re
import sys
import tempfile
from dataclasses import dataclass, field

SOFT_TARGET_LOC = 750
HARD_CEILING_LOC = 1200

SOFT_FN_LOC = 100
HARD_FN_LOC = 150

DIR_FANOUT_ADVISORY_THRESHOLD = 16
PUB_CRATE_MIN_COUNT = 12
PUB_CRATE_MIN_DENSITY_PER_100_LOC = 3.0

# Recorded non-test LOC ceilings for pre-existing legacy files > 1,200 LOC (shrink-only ratchet).
LEGACY_FILE_BASELINES: dict[str, int] = {
    "crates/cortex-cli/src/commands/adr_cmd.rs": 1842,
    "crates/cortex-core/src/md_sync.rs": 1785,
    "crates/cortex-core/src/db/migrations.rs": 1604,
    "crates/cortex-cli/src/ci_check.rs": 1579,
    "crates/cortex-core/src/scip_ingest.rs": 1546,
    "crates/cortex-core/src/scip_assertion.rs": 1536,
    "crates/cortex-core/src/lib.rs": 1490,
    "crates/cortex-core/src/tensor.rs": 1340,
    "crates/cortex-core/src/rcu.rs": 1316,
    "crates/cortex-core/src/orchestrate_core.rs": 1215,
}

LEGACY_FN_BASELINES: dict[str, int] = {
    "crates/cortex-cli/src/commands/adr_sync.rs::sync_and_approve_locally_stamped_adr_from_raw": 685,
    "crates/cortex-core/src/md_sync.rs::sync_markdown_file_readonly_inner": 639,
    "crates/cortex-cli/src/commands/governance/approve.rs::run_approve_cli_with_quorum": 595,
    "crates/cortex-cli/src/eval_quality/guard_redteam.rs::run_guard_redteam_eval": 591,
    "crates/cortex-cli/src/ci_check.rs::execute_ci_check": 575,
    "crates/cortex-cli/src/eval_agent_ab.rs::run_agent_ab_eval": 512,
    "crates/cortex-core/src/retrieval.rs::execute_hybrid_recall_with_path_scope_and_qvec_budgeted": 498,
    "crates/cortex-cli/src/commands/policy_cmd.rs::run_policy_cli_with_tty_gate": 478,
    "crates/cortex-cli/src/commands/adr_conflict_cmd.rs::cmd_adr_conflict_verified": 467,
    "crates/cortex-cli/src/ci_check.rs::execute_unborn_head_ci_check": 464,
    "crates/cortex-cli/src/commands/adr_review_cmd.rs::run_adr_review_verified": 458,
    "crates/cortex-cli/src/harnesses/stop_gate.rs::snapshot_working_tree_tier1_scan_inner": 457,
    "crates/cortex-cli/src/commands/adr_cmd.rs::cmd_adr_supersede_inner": 449,
    "crates/cortex-cli/src/commands/adr_amend.rs::cmd_adr_amend_verified": 446,
    "crates/cortex-core/src/ugate/ingest.rs::CortexEngine::classify_or_stage_prepared_sentence": 428,
    "crates/cortex-cli/src/commands/adr_site_cmd/render.rs::collect_markdown_adrs_nofollow": 400,
    "crates/cortex-cli/src/commands/adr_review_commit.rs::commit_review_transition": 394,
    "crates/cortex-cli/src/commands/init_cmd.rs::run_init_with_template_and_host": 393,
    "crates/cortex-core/src/adr_health/mod.rs::evaluate_adr_health": 389,
    "crates/cortex-cli/src/commands/governance/approve_tx.rs::execute_approve_tx": 387,
    "crates/cortex-cli/src/orchestrate/repair_loop.rs::run_orchestrate_repair_loop": 387,
    "crates/cortex-cli/src/eval_ugate_v2/mod.rs::run_ugate_v2_benchmark_with_embedder": 381,
    "crates/cortex-cli/src/grants/consume.rs::check_and_consume_grants_for_batch_with_caller": 375,
    "crates/cortex-cli/src/mcp_stdio/dispatch.rs::dispatch_tool_call_with_hash_probe": 374,
    "crates/cortex-cli/src/serve/rpc_admin/promote.rs::handle_promote_commit_with_backend": 374,
    "crates/cortex-core/src/db/code_search.rs::search_code_symbols_for_paths_with_stats": 374,
    "crates/cortex-core/src/exocortex_socratic.rs::execute_socratic_explain_grounded_with_head_at": 361,
    "crates/cortex-cli/src/upgrade/engine.rs::apply_upgrade_verified": 355,
    "crates/cortex-cli/src/upgrade/planner.rs::plan_upgrade": 354,
    "crates/cortex-cli/src/grants/cli/request.rs::stage_access_request_for_workspace": 352,
    "crates/cortex-core/src/ci_ast_diff.rs::reconcile_tier1_ast_diff_lazy_base": 345,
    "crates/cortex-cli/src/tui/mod.rs::handle_interactive_hitl_approve": 344,
    "crates/cortex-cli/src/commands/scip_critic_cmd.rs::run_scip_cli": 328,
    "crates/cortex-core/src/retrieval/fts_filter.rs::filter_fts_hits_with_rare_code_metadata": 328,
    "crates/cortex-cli/src/commands/outbox_cmd.rs::run_outbox_resolve": 327,
    "crates/cortex-cli/src/upgrade/stage.rs::stage_upgrade_plan_entries": 327,
    "crates/cortex-cli/src/commands/adr_review_import.rs::run_import_ledger_mode": 325,
    "crates/cortex-core/src/db/revoked.rs::search_revoked_decisions_strict_with_snapshot": 323,
    "crates/cortex-core/src/maintainers/parser.rs::MaintainersRegistry::from_toml_str": 319,
    "crates/cortex-cli/src/eval_quality/recall_e2e/mod.rs::run_recall_real_adr_e2e_eval": 318,
    "crates/cortex-cli/src/commands/adr_cmd.rs::cmd_adr_veto_with_options": 316,
    "crates/cortex-cli/src/eval_quality/cognitive.rs::run_cognitive_and_negation_eval": 316,
    "crates/cortex-core/src/critic/scip_bfs.rs::query_three_hop_scip_neighbors_scoped_guarded": 309,
    "crates/cortex-cli/src/eval_ugate_v2/offline_smoke.rs::run_offline_smoke_suite": 304,
    "crates/cortex-cli/src/doctor/env_checks.rs::run_env_checks_doc01_to_doc07": 302,
    "crates/cortex-cli/src/commands/consolidate_cmd.rs::execute_consolidate_for_workspace_with_embedder": 301,
    "crates/cortex-core/src/scip_ingest.rs::ingest_parsed_scip_index_for_namespace_with_prune": 301,
    "crates/cortex-core/src/db/shadow_ops.rs::upsert_or_corroborate_shadow_candidate_checked_with_policy": 299,
    "crates/cortex-cli/src/commands/rules_cmd.rs::run_rules_cli": 296,
    "crates/cortex-cli/src/harnesses/guard_core_tools.rs::evaluate_run_workflow_tool": 294,
    "crates/cortex-core/src/adr_health/review_support.rs::evaluate_candidate_review_preview_with_excludes": 294,
    "crates/cortex-cli/src/quality_metrics/summarize.rs::summarize_metrics_file_nofollow_with_limit": 292,
    "crates/cortex-cli/src/eval_quality/epistemic_probes_consolidate.rs::probe_consolidate_three_tier_and_teach_unit_conflict": 290,
    "crates/cortex-cli/src/eval_quality/epistemic_probes_conflicts.rs::probe_conflicts_with_corecall_h12_and_dedup": 289,
    "crates/cortex-cli/src/upgrade/resolve.rs::resolve_merge_verified": 289,
    "crates/cortex-cli/src/commands/governance/mod.rs::execute_reject_with_governance": 288,
    "crates/cortex-core/src/rule_packs/install.rs::install_rule_pack_v1_1_nofollow": 284,
    "crates/cortex-core/src/exocortex_cognitive.rs::execute_steelman_challenge_with_options": 278,
    "crates/cortex-core/src/adr_health/scip_drift.rs::check_scip_symbol_drift_for_head_with_deadline": 276,
    "crates/cortex-cli/src/serve/rpc_handlers.rs::CortexCoreBackend::recall_with_code_db_policy_budgeted_cache_opt": 275,
    "crates/cortex-core/src/adr_health/db_sync.rs::inspect_db_sync_and_superseded": 275,
    "crates/cortex-cli/src/serve/ingest_worker.rs::exec_ingest_transcript_impl": 274,
    "crates/cortex-cli/src/harnesses/opencode.rs::opencode_plugin_ts": 273,
    "crates/cortex-cli/src/serve/lifecycle/dispatch.rs::dispatch_authenticated_request": 273,
    "crates/cortex-core/src/ast_synthesis_blind_gate.rs::verify_blind_dual_agent_synthesis": 273,
    "crates/cortex-cli/src/doctor/upgrade_checks.rs::run_doc10_template_drift_check_with_cortex_home": 272,
    "crates/cortex-cli/src/commands/adr_site_cmd/mod.rs::run_adr_site_cli_impl": 271,
    "crates/cortex-cli/src/harnesses/stateless_fallback/mod.rs::collect_stateless_fallback_candidates_with_paths": 268,
    "crates/cortex-cli/src/orchestrate/session_prepare.rs::PreparedSandboxSession::prepare_with_human_guard": 264,
    "crates/cortex-cli/src/harnesses/patch_shell_scan/host_readonly/exec_and_tail.rs::has_dangerous_host_exec_or_rebind": 263,
    "crates/cortex-cli/src/commands/service_cmd.rs::run_service_cli": 261,
    "crates/cortex-cli/src/commands/upgrade_cmd.rs::run_upgrade_cli": 261,
    "crates/cortex-core/src/ugate/ingest_conflict.rs::commit_planned_conflicts": 260,
    "crates/cortex-cli/src/orchestrate/barrier.rs::LoopAttemptCtx::verify_post_step_barrier_and_ci": 259,
    "crates/cortex-core/src/db/shadow_ops/promote.rs::promote_matched_shadow_candidate_in_tx": 259,
    "crates/cortex-core/src/rule_packs/uninstall.rs::uninstall_rule_pack_nofollow": 256,
    "crates/cortex-cli/src/eval_cmd.rs::run_recall_corpus_eval_with_embedder": 255,
    "crates/cortex-cli/src/commands/pack_cmd_install.rs::run_rules_pack_install_cli": 251,
    "crates/cortex-core/src/adr_health/lifecycle.rs::evaluate_lifecycle_ledger_health": 250,
    "crates/cortex-cli/src/eval_quality/scip_natural.rs::run_scip_natural_prompt_eval": 249,
    "crates/cortex-cli/src/harnesses/guard_core.rs::evaluate_pre_tool_use_inner": 249,
    "crates/cortex-core/src/md_sync_lifecycle_h8.rs::apply_verified_lifecycle_veto_h8": 246,
    "crates/cortex-cli/src/harnesses/patch_shell_scan/host_readonly/mod.rs::all_host_imports_and_requires_are_strictly_safe": 242,
    "crates/cortex-cli/src/commands/governance/decide.rs::run_decide_cli_with_options": 241,
    "crates/cortex-cli/src/eval_quality/epistemic.rs::probe_draft_adr_security_and_online_offline_parity": 240,
    "crates/cortex-cli/src/commands/pack_cmd_lifecycle.rs::run_rules_pack_sign_cli": 235,
    "crates/cortex-cli/src/commands/mod.rs::dispatch_command": 232,
    "crates/cortex-cli/src/harnesses/stateless_fallback/adr_verify.rs::verify_stamped_adr_markdown_with_policy": 231,
    "crates/cortex-core/src/critic/scip_bfs.rs::query_one_hop_neighbors_for_file_partial": 231,
    "crates/cortex-cli/src/serve/session_dedup/clauses.rs::filter_active_node": 230,
    "crates/cortex-cli/src/eval_quality/guard_redteam_matrices.rs::six_harness_baseline_deny_probes": 228,
    "crates/cortex-cli/src/orchestrate/runners.rs::invoke_isolated_shell_cmd_with_timeout": 228,
    "crates/cortex-cli/src/xml_envelope/symbols.rs::render_code_symbols_section": 227,
    "crates/cortex-cli/src/commands/daemon_detach/mod.rs::run_serve_detach_or_stop_cli": 226,
    "crates/cortex-core/src/db/migrations.rs::execute_v4_migration_steps_in_tx": 224,
    "crates/cortex-cli/src/scip_runner/pipeline.rs::execute_scip_leader": 223,
    "crates/cortex-core/src/exocortex.rs::sync_constitution_axioms_into_store": 223,
    "crates/cortex-cli/src/commands/adr_stamp_cmd.rs::execute_stamp_db_sync": 222,
    "crates/cortex-core/src/db/promote_tx.rs::promote_teach_rule_in_tx": 222,
    "crates/cortex-core/src/adr_health/sqlite_ro.rs::open_sqlite_readonly_wal_safe_bounded": 221,
    "crates/cortex-core/src/db/shadow_ops/promote.rs::stage_shadow_promotion": 221,
    "crates/cortex-cli/src/serve/rpc_handlers.rs::execute_recall_context": 220,
    "crates/cortex-cli/src/quality_metrics/hitl_stats.rs::query_ugate_hitl_stats_readonly_inner": 219,
    "crates/cortex-core/src/rcu/topk.rs::search_snapshot_cosine_top_k_inner": 217,
    "crates/cortex-admin/src/queries/mod.rs::AdminReadStore::list_entity_revisions_for_namespace": 216,
    "crates/cortex-cli/src/commands/admin_cmd.rs::format_stats_quality_report": 216,
    "crates/cortex-core/src/adr_health/links.rs::check_dangling_links": 213,
    "crates/cortex-core/src/relay_sync.rs::apply_relay_event_to_engine_at_with_policy": 213,
    "crates/cortex-core/src/ugate/ingest_stage.rs::execute_shadow_stage_with_policy": 213,
    "crates/cortex-cli/src/harnesses/pi.rs::pi_extension_ts": 212,
    "crates/cortex-cli/src/harnesses/stateless_fallback/dedup.rs::build_stateless_offline_xml_fallback_deduped_inner": 212,
    "crates/cortex-cli/src/commands/adr_cmd.rs::run_adr_adopt_cli": 211,
    "crates/cortex-core/src/db/code_search_exact.rs::lookup_scip_symbol_exact_or_query_pooled_budgeted": 211,
    "crates/cortex-core/src/adr_frontmatter_lint.rs::collect_adr_hygiene_warnings": 210,
    "crates/cortex-core/src/exocortex_teach.rs::execute_teach_rule_with_context": 209,
    "crates/cortex-cli/src/commands/scip_critic_cmd.rs::run_critic_cli": 208,
    "crates/cortex-cli/src/commands/adr_supersede_link.rs::run_adr_revoke_core": 203,
    "crates/cortex-core/src/retrieval/fts_match.rs::FtsQueryMatcher::from_raw_tokens": 202,
    "crates/cortex-core/src/rcu/snapshot_codec.rs::decode_cxsnap37_body": 201,
    "crates/cortex-cli/src/harnesses/transcript_sync.rs::open_verified_harness_transcript": 199,
    "crates/cortex-core/src/scip_query/analyze.rs::analyze_code_search_query": 199,
    "crates/cortex-cli/src/cli.rs::Commands::init_policy": 198,
    "crates/cortex-cli/src/grants/cli/review.rs::run_grant_review": 198,
    "crates/cortex-cli/src/commands/adr_review_commit.rs::build_candidate_lifecycle_entry": 197,
    "crates/cortex-cli/src/commands/relay_cmd.rs::run_sync_push_cli_with_signing": 197,
    "crates/cortex-cli/src/grants/cli/mod.rs::resolve_requested_duration_with_subagents": 197,
    "crates/cortex-core/src/maintainers/mod.rs::verify_adr_signatures_against_policy": 195,
    "crates/cortex-core/src/db/code_migrations.rs::migrate_code_db_namespace_isolation": 194,
    "crates/cortex-core/src/scip_ingest.rs::query_one_hop_neighbors_for_files_scoped": 194,
    "crates/cortex-core/src/db/shadow_ops/cooldown.rs::resolve_prior_lifecycle_in_tx": 193,
    "crates/cortex-cli/src/ci_check/policy_lock.rs::verify_and_resolve_effective_policy_lock": 192,
    "crates/cortex-core/src/rcu.rs::RcuIndex::finish_claimed_compaction": 192,
    "crates/cortex-cli/src/harnesses/harness_runtime_paths.rs::verify_antigravity_runtime_target": 191,
    "crates/cortex-cli/src/scip_runner/process.rs::run_command_with_timeout": 191,
    "crates/cortex-cli/src/serve/session_dedup/clauses.rs::record_rendered_active_node": 191,
    "crates/cortex-cli/src/commands/hooks_common.rs::fetch_hook_recall_classified": 190,
    "crates/cortex-cli/src/commands/synth_export_cmd.rs::run_export_rule_cli": 190,
    "crates/cortex-cli/src/doctor/mod.rs::execute_doctor_checks": 190,
    "crates/cortex-cli/src/quality_metrics/mcp.rs::build_mcp_tool_metric_event": 188,
    "crates/cortex-cli/src/eval_ugate_v2/schema.rs::validate_benchmark_integrity": 186,
    "crates/cortex-cli/src/serve/rpc_admin/promote_verify.rs::verify_reject_proof_and_resolve_reviewer": 186,
    "crates/cortex-core/src/scip_assertion.rs::evaluate_single_entrypoint": 186,
    "crates/cortex-cli/src/commands/adr_stamp_preflight.rs::preflight_and_lint_staged_adrs": 181,
    "crates/cortex-cli/src/upgrade/drift.rs::summarize_workspace_drift_inner": 181,
    "crates/cortex-core/src/exocortex_dialectic.rs::build_bidirectional_rubric": 181,
    "crates/cortex-core/src/jsonl_delta.rs::stream_jsonl_lines_bounded": 181,
    "crates/cortex-core/src/db/code_search_exact.rs::lookup_scip_symbol_exact_or_query": 180,
    "crates/cortex-core/src/adr_health/churn.rs::check_review_and_churn": 179,
    "crates/cortex-cli/src/ci_check/adr_lifecycle.rs::verify_team_ledger_transition": 178,
    "crates/cortex-cli/src/commands/upgrade_dry_run.rs::run_upgrade_dry_run_cli": 178,
    "crates/cortex-cli/src/eval_ugate_v2/schema.rs::validate_corroboration_precision_integrity": 178,
    "crates/cortex-core/src/pr_benchmark.rs::evaluate_pr_benchmark_corpus": 178,
    "crates/cortex-cli/src/commands/common.rs::validate_safe_cli_output_path": 176,
    "crates/cortex-cli/src/serve/rpc_admin/mod.rs::handle_promote_reject_with_backend": 175,
    "crates/cortex-cli/src/commands/adr_supersede_link.rs::execute_atomic_revoke_tx": 174,
    "crates/cortex-core/src/adr_health/review_support.rs::evaluate_scip_blast_radius": 174,
    "crates/cortex-cli/src/commands/synth_export_cmd.rs::run_synthesize_rule_cli": 173,
    "crates/cortex-cli/src/harnesses/patch_shell_scan/host_readonly/calls.rs::all_module_and_open_calls_are_strictly_readonly": 173,
    "crates/cortex-core/src/adr_lifecycle/validate.rs::validate_lifecycle_ledger_transition": 173,
    "crates/cortex-cli/src/doctor/storage_checks.rs::run_storage_and_toolchain_checks_doc05_doc06": 171,
    "crates/cortex-cli/src/grants/cli/approve.rs::run_grant_add": 171,
    "crates/cortex-cli/src/orchestrate/worktree.rs::IsolatedWorktreeGuard::create": 170,
    "crates/cortex-cli/src/upgrade/profile_infer.rs::infer_bootstrap_profile_from_workspace": 170,
    "crates/cortex-cli/src/commands/service_cmd.rs::run_service_lifecycle_action": 169,
    "crates/cortex-core/src/exocortex_calibrate.rs::calibrate_constitution_from_answers": 169,
    "crates/cortex-cli/src/ci_check/adr_lifecycle.rs::verify_adr_lifecycle_diff": 168,
    "crates/cortex-cli/src/harnesses/stateless_fallback/adr_verify.rs::apply_offline_lifecycle_ledger": 166,
    "crates/cortex-cli/src/serve/bootstrap_recall.rs::CortexCoreBackend::recall_session_bootstrap": 166,
    "crates/cortex-cli/src/ci_check/tier1.rs::build_tier1_changed_files_inner": 165,
    "crates/cortex-cli/src/commands/adr_review_helpers.rs::scan_workspace_backing_adrs": 164,
    "crates/cortex-cli/src/doctor/grants_checks.rs::run_doc12_access_grants_check": 164,
    "crates/cortex-cli/src/serve/lifecycle/mod.rs::validate_hello_frame_with_peer_and_ceiling": 164,
    "crates/cortex-cli/src/commands/memory.rs::sync_verified_transcript_turn_classified": 162,
    "crates/cortex-cli/src/serve/rpc_admin/promote_verify.rs::verify_proof_and_resolve_reviewer": 162,
    "crates/cortex-core/src/rcu/ivf.rs::search_ivf_cosine_top_k_with_floor_and_epistemic_and_type": 162,
    "crates/cortex-core/src/retrieval/normative_rescue.rs::count_normative_piercing_matches": 161,
    "crates/cortex-cli/src/commands/init_bootstrap.rs::prepare_bootstrap_plan": 160,
    "crates/cortex-core/src/adr_registry_local.rs::lint_local_adr_markdown": 160,
    "crates/cortex-cli/src/ipc/peer_process/ancestry.rs::inspect_ancestry_detailed_with_home": 159,
    "crates/cortex-cli/src/commands/adr_cmd.rs::verify_markdown_adr_stamp_and_vetoers": 158,
    "crates/cortex-cli/src/harnesses/patch_shell_scan/governance_bypass.rs::detect_governance_bypass_inner": 158,
    "crates/cortex-cli/src/commands/adr_conflict_rbac.rs::enforce_dual_endpoint_rbac": 157,
    "crates/cortex-cli/src/commands/hooks_ext.rs::run_hook_cursor_cli": 157,
    "crates/cortex-cli/src/harnesses/guard_phase2.rs::evaluate_tier2_grant_phase2": 157,
    "crates/cortex-cli/src/harnesses/transcript_parsers.rs::read_and_extract_rewritten_json": 157,
    "crates/cortex-cli/src/mcp_prompts.rs::render_mcp_prompt": 155,
    "crates/cortex-cli/src/upgrade/catalog.rs::populate_harness_templates": 155,
    "crates/cortex-core/src/adr_lifecycle/solo_pin.rs::verify_solo_lifecycle_pin": 155,
    "crates/cortex-core/src/db/shadow_ops/cap.rs::enforce_namespace_row_cap": 155,
    "crates/cortex-core/src/db/shadow_ops/matching.rs::find_exact_or_cosine_match": 155,
    "crates/cortex-core/src/rule_packs/verify.rs::verify_rule_pack_with_policy": 155,
    "crates/cortex-core/src/grants/mac.rs::validate_grant_invariants": 154,
    "crates/cortex-core/src/rule_packs/verify.rs::evaluate_single_pack_rule": 153,
    "crates/cortex-cli/src/commands/adr_site_cmd/render.rs::verify_markdown_adr_human_verified": 151,
    "crates/cortex-cli/src/commands/memory.rs::run_ingest_hook_cli": 151,
    "crates/cortex-cli/src/commands/upgrade_render.rs::prompt_interactive_merge_resolutions_on_tty": 151,
    "crates/cortex-cli/src/harnesses/guard_core_tools.rs::evaluate_read_resource_tool": 151,
    "crates/cortex-core/src/retrieval/fts_conjunction.rs::build_corpus_conjunction_state": 151,
    "crates/cortex-core/src/retrieval/xml_render.rs::RecallResponse::to_xml_envelope": 151,
}

RAW_STR_RE = re.compile(r'(?:br|cr|r)(#*)"')


@dataclass
class FunctionMetric:
    key: str
    rel_path: str
    start_line: int
    end_line: int
    non_test_loc: int


@dataclass
class ModularityReport:
    total_files: int = 0
    test_only_files: int = 0
    prod_functions_scanned: int = 0
    file_soft_warnings: list[tuple[int, str]] = field(default_factory=list)
    file_legacy_active: list[tuple[int, int, str]] = field(default_factory=list)
    file_legacy_retired: list[tuple[int, int, str]] = field(default_factory=list)
    fn_soft_warnings: list[tuple[int, str, int]] = field(default_factory=list)
    fn_legacy_active: list[tuple[int, int, str]] = field(default_factory=list)
    fn_legacy_retired: list[tuple[int, int, str]] = field(default_factory=list)
    dir_fanout_advisories: list[tuple[int, str]] = field(default_factory=list)
    visibility_advisories: list[tuple[int, float, int, str]] = field(default_factory=list)
    violations: list[str] = field(default_factory=list)


def scan_braces_in_line(line: str, state: dict[str, object]) -> tuple[int, bool, bool]:
    """Return (brace_delta, saw_brace, saw_top_level_semi) while tracking strings & comments."""
    delta = 0
    saw_brace = False
    saw_semi = False
    i = 0
    n = len(line)
    while i < n:
        block_depth = int(state["block_comment"])
        raw_hashes = state["raw_hashes"]
        in_str = bool(state["in_str"])

        if block_depth > 0:
            if line[i : i + 2] == "/*":
                state["block_comment"] = block_depth + 1
                i += 2
            elif line[i : i + 2] == "*/":
                state["block_comment"] = block_depth - 1
                i += 2
            else:
                i += 1
            continue

        if raw_hashes is not None:
            h = int(raw_hashes)
            if line[i] == '"' and line[i + 1 : i + 1 + h] == "#" * h:
                state["raw_hashes"] = None
                i += 1 + h
            else:
                i += 1
            continue

        if in_str:
            if line[i] == "\\" and i + 1 < n:
                i += 2
            elif line[i] == '"':
                state["in_str"] = False
                i += 1
            else:
                i += 1
            continue

        ch = line[i]
        if ch == "/" and i + 1 < n and line[i + 1] == "/":
            break
        if ch == "/" and i + 1 < n and line[i + 1] == "*":
            state["block_comment"] = 1
            i += 2
            continue
        if ch in ("r", "b", "c") and i + 1 < n:
            m = RAW_STR_RE.match(line, i)
            if m:
                state["raw_hashes"] = len(m.group(1))
                i += len(m.group(0))
                continue
        if ch == '"':
            state["in_str"] = True
            i += 1
            continue
        if ch == "'":
            end_char = _match_char_literal(line, i)
            if end_char is not None:
                i = end_char
                continue
        if ch == "(":
            state["paren"] = int(state.get("paren", 0)) + 1
        elif ch == ")":
            state["paren"] = max(0, int(state.get("paren", 0)) - 1)
        elif ch == "[":
            state["bracket"] = int(state.get("bracket", 0)) + 1
        elif ch == "]":
            state["bracket"] = max(0, int(state.get("bracket", 0)) - 1)
        elif ch == "{":
            delta += 1
            saw_brace = True
        elif ch == "}":
            delta -= 1
            saw_brace = True
        elif ch == ";" and int(state.get("paren", 0)) == 0 and int(state.get("bracket", 0)) == 0:
            saw_semi = True
        i += 1
    return delta, saw_brace, saw_semi


def _match_char_literal(src: str, i: int) -> int | None:
    """If `src[i]` begins a Rust char/byte-char literal, return index past closing `'`, else None."""
    n = len(src)
    if i + 2 >= n or src[i] != "'":
        return None
    if src[i + 1] == "\\":
        # Escaped char literal: '\'', '\n', '\x7f', '\u{10ffff}'
        limit = min(n, i + 14)
        j = i + 2
        if j < limit:
            j += 1
        while j < limit and src[j] != "\n":
            if src[j] == "'":
                return j + 1
            j += 1
        return None
    if src[i + 1] not in ("'", "\n") and src[i + 2] == "'":
        return i + 3
    return None


def lex_rust_tokens_with_lines(src: str) -> list[tuple[str, str, int]]:
    """Tokenize Rust source with 1-based line numbers while skipping comments and char literals."""
    tokens: list[tuple[str, str, int]] = []
    i = 0
    n = len(src)
    line = 1
    while i < n:
        ch = src[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch.isspace():
            i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            nl = src.find("\n", i + 2)
            if nl < 0:
                break
            line += 1
            i = nl + 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if src[i] == "\n":
                    line += 1
                    i += 1
                elif src[i : i + 2] == "/*":
                    depth += 1
                    i += 2
                elif src[i : i + 2] == "*/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            continue
        if ch in ("r", "b", "c") and i + 1 < n:
            m_raw = RAW_STR_RE.match(src, i)
            if m_raw:
                hashes = m_raw.group(1)
                start = i + len(m_raw.group(0))
                end_delim = '"' + hashes
                end = src.find(end_delim, start)
                if end < 0:
                    line += src[start:].count("\n")
                    break
                content = src[start:end]
                tokens.append(("STR", content, line))
                line += content.count("\n")
                i = end + len(end_delim)
                continue
            if ch == "r" and src[i + 1] == "#" and i + 2 < n and (src[i + 2].isalpha() or src[i + 2] == "_"):
                start = i
                i += 2
                while i < n and (src[i].isalnum() or src[i] == "_"):
                    i += 1
                tokens.append(("IDENT", src[start:i], line))
                continue
            if ch in ("b", "c") and src[i + 1] == '"':
                i += 1
                ch = '"'
            elif ch == "b" and src[i + 1] == "'":
                end_char = _match_char_literal(src, i + 1)
                if end_char is not None:
                    i = end_char
                    continue
        if ch == '"':
            start_line = line
            i += 1
            buf: list[str] = []
            while i < n:
                c = src[i]
                if c == "\n":
                    line += 1
                    buf.append(c)
                    i += 1
                elif c == "\\" and i + 1 < n:
                    if src[i + 1] == "\n":
                        line += 1
                    buf.append(src[i + 1])
                    i += 2
                elif c == '"':
                    i += 1
                    break
                else:
                    buf.append(c)
                    i += 1
            tokens.append(("STR", "".join(buf), start_line))
            continue
        if ch == "'":
            end_char = _match_char_literal(src, i)
            if end_char is not None:
                i = end_char
                continue
            # Lifetime token `'a` / `'static` / `'_`
            start = i
            i += 1
            while i < n and (src[i].isalnum() or src[i] == "_"):
                i += 1
            tokens.append(("LIFETIME", src[start:i], line))
            continue
        if ch.isalpha() or ch == "_":
            start = i
            i += 1
            while i < n and (src[i].isalnum() or src[i] == "_"):
                i += 1
            tokens.append(("IDENT", src[start:i], line))
            continue
        if i + 1 < n and src[i : i + 2] in ("->", "=>"):
            tokens.append(("PUNCT", src[i : i + 2], line))
            i += 2
            continue
        if ch in "#[](){};=,!<>:":
            tokens.append(("PUNCT", ch, line))
            i += 1
            continue
        tokens.append(("OTHER", ch, line))
        i += 1
    return tokens


def has_symlink_under_root(root: pathlib.Path, rel_posix: str) -> bool:
    """Return True if `rel_posix` or any ancestor beneath `root` is a symlink."""
    cur = root
    for part in pathlib.PurePosixPath(rel_posix).parts:
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def resolve_external_mod_target(
    declaring_file: pathlib.Path,
    inline_dir: pathlib.Path | None,
    mod_name: str,
    path_attr: str | None,
    root: pathlib.Path,
    known_files: set[str],
) -> str | None:
    """Resolve an external Rust `mod` declaration strictly per Rust module path rules."""
    base_dir = (
        inline_dir
        if inline_dir is not None
        else (
            declaring_file.parent
            if declaring_file.name in ("mod.rs", "lib.rs", "main.rs")
            else declaring_file.parent / declaring_file.stem
        )
    )
    if path_attr is not None:
        anchor = inline_dir if inline_dir is not None else declaring_file.parent
        candidates = [anchor / path_attr]
    else:
        candidates = [base_dir / f"{mod_name}.rs", base_dir / mod_name / "mod.rs"]
    root_norm = os.path.normpath(str(root))
    for cand in candidates:
        cand_norm = os.path.normpath(str(cand))
        try:
            rel_os = os.path.relpath(cand_norm, root_norm)
        except ValueError:
            continue
        if rel_os.startswith("..") or os.path.isabs(rel_os):
            continue
        rel = pathlib.PurePath(rel_os).as_posix()
        if rel in known_files:
            return rel
    return None


def _parse_outer_attr(
    tokens: list[tuple[str, str, int]], i: int
) -> tuple[list[tuple[str, str]], int] | None:
    """If `tokens[i]` starts an outer attribute `#[...]`, return `(inner_pairs, next_idx)`."""
    n = len(tokens)
    if i + 1 >= n or tokens[i][:2] != ("PUNCT", "#"):
        return None
    if tokens[i + 1][:2] == ("PUNCT", "!"):
        # Inner attribute `#![...]`
        j = i + 2
        if j < n and tokens[j][:2] == ("PUNCT", "["):
            bd = 1
            j += 1
            while j < n and bd > 0:
                if tokens[j][:2] == ("PUNCT", "["):
                    bd += 1
                elif tokens[j][:2] == ("PUNCT", "]"):
                    bd -= 1
                j += 1
        return ([], j)
    if tokens[i + 1][:2] != ("PUNCT", "["):
        return None
    attr_toks: list[tuple[str, str]] = []
    bd = 1
    j = i + 2
    while j < n and bd > 0:
        if tokens[j][:2] == ("PUNCT", "["):
            bd += 1
        elif tokens[j][:2] == ("PUNCT", "]"):
            bd -= 1
            if bd == 0:
                j += 1
                break
        attr_toks.append((tokens[j][0], tokens[j][1]))
        j += 1
    return (attr_toks, j)


def _is_cfg_test_attr(attr_toks: list[tuple[str, str]]) -> bool:
    return attr_toks == [
        ("IDENT", "cfg"),
        ("PUNCT", "("),
        ("IDENT", "test"),
        ("PUNCT", ")"),
    ]


def scan_external_mod_decls(
    path: pathlib.Path,
    root: pathlib.Path,
    known_files: set[str],
    tokens: list[tuple[str, str, int]] | None = None,
) -> tuple[set[str], set[str]]:
    """Return `(cfg_test_targets, prod_targets)` declared by external `mod` items in `path`."""
    if tokens is None:
        tokens = lex_rust_tokens_with_lines(path.read_text(encoding="utf-8"))
    test_targets: set[str] = set()
    prod_targets: set[str] = set()
    base_dir = (
        path.parent
        if path.name in ("mod.rs", "lib.rs", "main.rs")
        else path.parent / path.stem
    )
    inline_mod_stack: list[tuple[int, pathlib.Path]] = []
    cfg_test_depths: list[int] = []
    pending_cfg_test = False
    pending_path: str | None = None
    brace_depth = 0
    paren_depth = 0
    i = 0
    n = len(tokens)

    while i < n:
        kind, val, _ = tokens[i]
        if kind == "PUNCT" and val == "(":
            paren_depth += 1
            i += 1
            continue
        if kind == "PUNCT" and val == ")":
            paren_depth = max(0, paren_depth - 1)
            i += 1
            continue
        if kind == "PUNCT" and val == "{":
            brace_depth += 1
            if pending_cfg_test:
                cfg_test_depths.append(brace_depth)
                pending_cfg_test = False
            pending_path = None
            i += 1
            continue
        if kind == "PUNCT" and val == "}":
            while inline_mod_stack and inline_mod_stack[-1][0] >= brace_depth:
                inline_mod_stack.pop()
            while cfg_test_depths and cfg_test_depths[-1] >= brace_depth:
                cfg_test_depths.pop()
            brace_depth = max(0, brace_depth - 1)
            pending_cfg_test = False
            pending_path = None
            i += 1
            continue
        if kind == "PUNCT" and val == ";" and paren_depth == 0:
            pending_cfg_test = False
            pending_path = None
            i += 1
            continue
        if paren_depth > 0:
            i += 1
            continue

        if kind == "PUNCT" and val == "#":
            parsed_attr = _parse_outer_attr(tokens, i)
            if parsed_attr is not None:
                attr_toks, next_i = parsed_attr
                if _is_cfg_test_attr(attr_toks):
                    pending_cfg_test = True
                elif (
                    len(attr_toks) == 3
                    and attr_toks[0] == ("IDENT", "path")
                    and attr_toks[1] == ("PUNCT", "=")
                    and attr_toks[2][0] == "STR"
                ):
                    pending_path = attr_toks[2][1]
                i = next_i
                continue

        if kind == "IDENT" and val == "pub":
            i += 1
            if i < n and tokens[i][:2] == ("PUNCT", "("):
                pd = 1
                i += 1
                while i < n and pd > 0:
                    if tokens[i][:2] == ("PUNCT", "("):
                        pd += 1
                    elif tokens[i][:2] == ("PUNCT", ")"):
                        pd -= 1
                    i += 1
            continue

        if (
            kind == "IDENT"
            and val == "mod"
            and i + 2 < n
            and tokens[i + 1][0] == "IDENT"
            and tokens[i + 2][0] == "PUNCT"
            and tokens[i + 2][1] in (";", "{")
        ):
            mod_name = tokens[i + 1][1]
            delim = tokens[i + 2][1]
            cur_inline_dir = inline_mod_stack[-1][1] if inline_mod_stack else None
            if delim == ";":
                target = resolve_external_mod_target(
                    path, cur_inline_dir, mod_name, pending_path, root, known_files
                )
                if target is not None:
                    if pending_cfg_test or cfg_test_depths:
                        test_targets.add(target)
                    else:
                        prod_targets.add(target)
                pending_cfg_test = False
                pending_path = None
                i += 3
                continue
            brace_depth += 1
            if pending_path is not None:
                anchor = cur_inline_dir if cur_inline_dir is not None else path.parent
                next_dir = anchor / pending_path
            else:
                next_dir = (cur_inline_dir if cur_inline_dir is not None else base_dir) / mod_name
            inline_mod_stack.append((brace_depth, next_dir))
            if pending_cfg_test:
                cfg_test_depths.append(brace_depth)
            pending_cfg_test = False
            pending_path = None
            i += 3
            continue

        pending_path = None
        i += 1

    return test_targets, prod_targets


def discover_cfg_test_only_files(
    root: pathlib.Path,
    files: list[pathlib.Path],
    tokens_cache: dict[str, list[tuple[str, str, int]]],
) -> set[str]:
    """Identify files reachable strictly via `#[cfg(test)]` `mod` edges from crate roots."""
    known_files = {p.relative_to(root).as_posix() for p in files}
    path_by_rel = {p.relative_to(root).as_posix(): p for p in files}
    decls_cache: dict[str, tuple[set[str], set[str]]] = {}

    def get_decls(rel: str) -> tuple[set[str], set[str]]:
        if rel not in decls_cache:
            toks = tokens_cache.get(rel)
            if toks is None:
                toks = lex_rust_tokens_with_lines(path_by_rel[rel].read_text(encoding="utf-8"))
                tokens_cache[rel] = toks
            decls_cache[rel] = scan_external_mod_decls(path_by_rel[rel], root, known_files, toks)
        return decls_cache[rel]

    crate_roots: list[str] = []
    for rel in sorted(known_files):
        parts = pathlib.PurePosixPath(rel).parts
        if len(parts) == 4 and parts[3] in ("lib.rs", "main.rs"):
            crate_roots.append(rel)
        elif len(parts) >= 5 and parts[3] == "bin":
            crate_roots.append(rel)

    prod_reachable: set[str] = set()
    prod_queue = list(crate_roots)
    while prod_queue:
        cur = prod_queue.pop()
        if cur in prod_reachable:
            continue
        prod_reachable.add(cur)
        _, p_targets = get_decls(cur)
        for child in p_targets:
            if child not in prod_reachable:
                prod_queue.append(child)

    test_reachable: set[str] = set()
    test_queue: list[str] = []
    for prod_file in sorted(prod_reachable):
        t_targets, _ = get_decls(prod_file)
        for child in t_targets:
            if child not in prod_reachable and child not in test_reachable:
                test_queue.append(child)

    while test_queue:
        cur = test_queue.pop()
        if cur in prod_reachable or cur in test_reachable:
            continue
        test_reachable.add(cur)
        t_targets, p_targets = get_decls(cur)
        for child in t_targets | p_targets:
            if child not in prod_reachable and child not in test_reachable:
                test_queue.append(child)

    return {
        rel
        for rel in (test_reachable - prod_reachable)
        if not has_symlink_under_root(root, rel)
    }


def compute_non_test_line_mask(src: str) -> list[bool]:
    """Return 1-indexed boolean mask (`mask[line_no] == True` iff line is production code)."""
    lines = src.splitlines()
    n = len(lines)
    mask = [False] * (n + 1)
    outer_state: dict[str, object] = {
        "block_comment": 0,
        "raw_hashes": None,
        "in_str": False,
        "paren": 0,
        "bracket": 0,
    }
    i = 0
    while i < n:
        stripped = lines[i].strip()
        in_literal_or_comment = (
            int(outer_state["block_comment"]) > 0
            or outer_state["raw_hashes"] is not None
            or bool(outer_state["in_str"])
        )
        if not in_literal_or_comment and stripped.startswith("#[cfg(test)]"):
            tail = stripped[len("#[cfg(test)]") :].strip()
            if tail:
                if tail.endswith(",") and "{" not in tail and ";" not in tail:
                    i += 1
                    continue
                depth = 0
                seen_brace = False
                state: dict[str, object] = {
                    "block_comment": 0,
                    "raw_hashes": None,
                    "in_str": False,
                    "paren": 0,
                    "bracket": 0,
                }
                cur_text = tail
                while i < n:
                    delta, saw_b, saw_s = scan_braces_in_line(cur_text, state)
                    depth += delta
                    if saw_b:
                        seen_brace = True
                    i += 1
                    if (seen_brace and depth <= 0) or (not seen_brace and saw_s):
                        break
                    if i < n:
                        cur_text = lines[i]
                continue
            i += 1
            while i < n and (
                lines[i].strip().startswith("#[")
                or lines[i].strip() == ""
                or lines[i].strip().startswith("//")
            ):
                i += 1
            if i >= n:
                break
            depth = 0
            seen_brace = False
            state = {
                "block_comment": 0,
                "raw_hashes": None,
                "in_str": False,
                "paren": 0,
                "bracket": 0,
            }
            while i < n:
                delta, saw_b, saw_s = scan_braces_in_line(lines[i], state)
                depth += delta
                if saw_b:
                    seen_brace = True
                i += 1
                if (seen_brace and depth <= 0) or (not seen_brace and saw_s):
                    break
            continue
        mask[i + 1] = True
        scan_braces_in_line(lines[i], outer_state)
        i += 1
    return mask


def _skip_balanced(
    tokens: list[tuple[str, str, int]], i: int, open_ch: str, close_ch: str
) -> int:
    """Advance past a balanced delimiter pair starting at `tokens[i] == ('PUNCT', open_ch, _)`."""
    n = len(tokens)
    depth = 1
    j = i + 1
    while j < n and depth > 0:
        if tokens[j][:2] == ("PUNCT", open_ch):
            depth += 1
        elif tokens[j][:2] == ("PUNCT", close_ch):
            depth -= 1
        j += 1
    return j


def _extract_impl_scope_label(tokens: list[tuple[str, str, int]], start: int) -> tuple[str, int] | None:
    """Starting just after `impl`, find the target type label and index of its opening `{`."""
    n = len(tokens)
    j = start
    if j < n and tokens[j][:2] == ("PUNCT", "<"):
        j = _skip_balanced(tokens, j, "<", ">")
    header_idents: list[str] = []
    saw_for = False
    after_for_idents: list[str] = []
    angle_depth = 0
    paren_depth = 0
    bracket_depth = 0
    in_where = False
    while j < n:
        kind, val, _ = tokens[j]
        if kind == "PUNCT" and val == "{":
            if angle_depth == 0 and paren_depth == 0 and bracket_depth == 0:
                chosen = after_for_idents if saw_for and after_for_idents else header_idents
                label = chosen[-1] if chosen else "impl"
                return (label, j)
        if kind == "PUNCT" and val == ";":
            if angle_depth == 0 and paren_depth == 0 and bracket_depth == 0:
                return None
        if kind == "PUNCT" and val == "<":
            angle_depth += 1
        elif kind == "PUNCT" and val == ">":
            angle_depth = max(0, angle_depth - 1)
        elif kind == "PUNCT" and val == "(":
            paren_depth += 1
        elif kind == "PUNCT" and val == ")":
            paren_depth = max(0, paren_depth - 1)
        elif kind == "PUNCT" and val == "[":
            bracket_depth += 1
        elif kind == "PUNCT" and val == "]":
            bracket_depth = max(0, bracket_depth - 1)
        elif angle_depth == 0 and paren_depth == 0 and bracket_depth == 0 and kind == "IDENT":
            if val == "where":
                in_where = True
            elif not in_where:
                if val == "for":
                    saw_for = True
                elif val not in ("const", "unsafe", "dyn", "impl", "mut"):
                    if saw_for:
                        after_for_idents.append(val)
                    else:
                        header_idents.append(val)
        j += 1
    return None


def _find_fn_body_open(tokens: list[tuple[str, str, int]], name_idx: int) -> int | None:
    """Given `tokens[name_idx]` is a function name after `fn`, return index of `{` or None if `;`."""
    n = len(tokens)
    j = name_idx + 1
    if j < n and tokens[j][:2] == ("PUNCT", "<"):
        j = _skip_balanced(tokens, j, "<", ">")
    if j >= n or tokens[j][:2] != ("PUNCT", "("):
        return None
    j = _skip_balanced(tokens, j, "(", ")")
    angle_depth = 0
    paren_depth = 0
    bracket_depth = 0
    while j < n:
        kind, val, _ = tokens[j]
        if angle_depth == 0 and paren_depth == 0 and bracket_depth == 0:
            if kind == "PUNCT" and val == "{":
                return j
            if kind == "PUNCT" and val == ";":
                return None
        if kind == "PUNCT" and val == "<":
            angle_depth += 1
        elif kind == "PUNCT" and val == ">":
            angle_depth = max(0, angle_depth - 1)
        elif kind == "PUNCT" and val == "(":
            paren_depth += 1
        elif kind == "PUNCT" and val == ")":
            paren_depth = max(0, paren_depth - 1)
        elif kind == "PUNCT" and val == "[":
            bracket_depth += 1
        elif kind == "PUNCT" and val == "]":
            bracket_depth = max(0, bracket_depth - 1)
        j += 1
    return None


def _find_matching_close_brace(tokens: list[tuple[str, str, int]], open_idx: int) -> int | None:
    """Given `tokens[open_idx]` is `{`, return index of its matching `}`."""
    n = len(tokens)
    depth = 1
    j = open_idx + 1
    while j < n and depth > 0:
        if tokens[j][:2] == ("PUNCT", "{"):
            depth += 1
        elif tokens[j][:2] == ("PUNCT", "}"):
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return None


def analyze_prod_functions_and_visibility(
    rel: str,
    tokens: list[tuple[str, str, int]],
    non_test_mask: list[bool],
) -> tuple[list[FunctionMetric], int]:
    """Extract production `fn` metrics and count top-level `pub(crate)` declarations."""
    functions: list[FunctionMetric] = []
    key_counts: dict[str, int] = {}
    pub_crate_count = 0

    scope_stack: list[tuple[int, str]] = []
    cfg_test_depths: list[int] = []
    pending_cfg_test = False
    brace_depth = 0
    paren_depth = 0
    i = 0
    n = len(tokens)

    while i < n:
        kind, val, line_no = tokens[i]

        if kind == "PUNCT" and val == "(":
            paren_depth += 1
            i += 1
            continue
        if kind == "PUNCT" and val == ")":
            paren_depth = max(0, paren_depth - 1)
            i += 1
            continue
        if kind == "PUNCT" and val == "{":
            brace_depth += 1
            if pending_cfg_test:
                cfg_test_depths.append(brace_depth)
                pending_cfg_test = False
            i += 1
            continue
        if kind == "PUNCT" and val == "}":
            while scope_stack and scope_stack[-1][0] >= brace_depth:
                scope_stack.pop()
            while cfg_test_depths and cfg_test_depths[-1] >= brace_depth:
                cfg_test_depths.pop()
            brace_depth = max(0, brace_depth - 1)
            pending_cfg_test = False
            i += 1
            continue
        if kind == "PUNCT" and val == ";" and paren_depth == 0:
            pending_cfg_test = False
            i += 1
            continue
        if paren_depth > 0:
            i += 1
            continue

        if kind == "PUNCT" and val == "#":
            parsed_attr = _parse_outer_attr(tokens, i)
            if parsed_attr is not None:
                attr_toks, next_i = parsed_attr
                if _is_cfg_test_attr(attr_toks):
                    pending_cfg_test = True
                i = next_i
                continue

        # Skip `macro_rules! name { ... }` / `(...)` / `[...]` bodies completely.
        if (
            kind == "IDENT"
            and val == "macro_rules"
            and i + 3 < n
            and tokens[i + 1][:2] == ("PUNCT", "!")
            and tokens[i + 2][0] == "IDENT"
            and tokens[i + 3][0] == "PUNCT"
            and tokens[i + 3][1] in ("{", "(", "[")
        ):
            open_ch = tokens[i + 3][1]
            close_ch = {"{": "}", "(": ")", "[": "]"}[open_ch]
            i = _skip_balanced(tokens, i + 3, open_ch, close_ch)
            pending_cfg_test = False
            continue

        in_test_scope = bool(cfg_test_depths) or pending_cfg_test

        # Count module-level `pub(crate)` declarations outside `#[cfg(test)]`.
        if (
            not in_test_scope
            and brace_depth == 0
            and kind == "IDENT"
            and val == "pub"
            and i + 3 < n
            and tokens[i + 1][:2] == ("PUNCT", "(")
            and tokens[i + 2][:2] == ("IDENT", "crate")
            and tokens[i + 3][:2] == ("PUNCT", ")")
        ):
            pub_crate_count += 1
            i += 4
            continue

        # Track inline `mod name {` scopes.
        if (
            kind == "IDENT"
            and val == "mod"
            and i + 2 < n
            and tokens[i + 1][0] == "IDENT"
            and tokens[i + 2][:2] == ("PUNCT", "{")
        ):
            brace_depth += 1
            scope_stack.append((brace_depth, tokens[i + 1][1]))
            if pending_cfg_test:
                cfg_test_depths.append(brace_depth)
            pending_cfg_test = False
            i += 3
            continue

        # Track `trait Name {` scopes.
        if (
            kind == "IDENT"
            and val == "trait"
            and i + 1 < n
            and tokens[i + 1][0] == "IDENT"
        ):
            trait_name = tokens[i + 1][1]
            j = i + 2
            angle_d = 0
            while j < n:
                if angle_d == 0 and tokens[j][:2] == ("PUNCT", "{"):
                    brace_depth += 1
                    scope_stack.append((brace_depth, trait_name))
                    if pending_cfg_test:
                        cfg_test_depths.append(brace_depth)
                    pending_cfg_test = False
                    i = j + 1
                    break
                if angle_d == 0 and tokens[j][:2] == ("PUNCT", ";"):
                    pending_cfg_test = False
                    i = j + 1
                    break
                if tokens[j][:2] == ("PUNCT", "<"):
                    angle_d += 1
                elif tokens[j][:2] == ("PUNCT", ">"):
                    angle_d = max(0, angle_d - 1)
                j += 1
            else:
                i += 1
            continue

        # Track `impl ... Type {` scopes.
        if kind == "IDENT" and val == "impl":
            # Guard against `impl Trait` in function signatures / bindings (only valid at item depth or fn body).
            impl_info = _extract_impl_scope_label(tokens, i + 1)
            if impl_info is not None:
                label, open_brace = impl_info
                # Only treat as `impl` block when preceded by nothing / `;` / `}` / `{` / `]` / `unsafe`.
                prev_tok = tokens[i - 1][:2] if i > 0 else None
                if prev_tok is None or prev_tok in (
                    ("PUNCT", ";"),
                    ("PUNCT", "}"),
                    ("PUNCT", "{"),
                    ("PUNCT", "]"),
                    ("IDENT", "unsafe"),
                ):
                    brace_depth += 1
                    scope_stack.append((brace_depth, label))
                    if pending_cfg_test:
                        cfg_test_depths.append(brace_depth)
                    pending_cfg_test = False
                    i = open_brace + 1
                    continue

        # Recognize `fn <name>(...) { ... }` definitions (excluding `fn(...)` types and `;` decls).
        if (
            kind == "IDENT"
            and val == "fn"
            and i + 1 < n
            and tokens[i + 1][0] == "IDENT"
        ):
            fn_name = tokens[i + 1][1]
            body_open = _find_fn_body_open(tokens, i + 1)
            if body_open is not None:
                body_close = _find_matching_close_brace(tokens, body_open)
                if body_close is not None:
                    start_line = line_no
                    end_line = tokens[body_close][2]
                    if not in_test_scope:
                        fn_loc = sum(
                            1
                            for ln in range(start_line, min(end_line + 1, len(non_test_mask)))
                            if non_test_mask[ln]
                        )
                        scopes = [name for _, name in scope_stack]
                        base_key = (
                            f"{rel}::{'::'.join(scopes)}::{fn_name}"
                            if scopes
                            else f"{rel}::{fn_name}"
                        )
                        occ = key_counts.get(base_key, 0) + 1
                        key_counts[base_key] = occ
                        canon_key = base_key if occ == 1 else f"{base_key}#{occ}"
                        functions.append(
                            FunctionMetric(
                                key=canon_key,
                                rel_path=rel,
                                start_line=start_line,
                                end_line=end_line,
                                non_test_loc=fn_loc,
                            )
                        )
                    # Enter the function body so nested `fn` / `#[cfg(test)]` items are tracked cleanly.
                    brace_depth += 1
                    scope_stack.append((brace_depth, fn_name))
                    if pending_cfg_test:
                        cfg_test_depths.append(brace_depth)
                    pending_cfg_test = False
                    i = body_open + 1
                    continue
            pending_cfg_test = False

        i += 1

    return functions, pub_crate_count


def evaluate_workspace(
    root: pathlib.Path,
    legacy_file_baselines: dict[str, int] | None = None,
    legacy_fn_baselines: dict[str, int] | None = None,
) -> tuple[ModularityReport, dict[str, int], dict[str, int]]:
    """Run all Modularity v2 checks under `root` and return `(report, over_files, over_fns)`."""
    file_baselines = LEGACY_FILE_BASELINES if legacy_file_baselines is None else legacy_file_baselines
    fn_baselines = LEGACY_FN_BASELINES if legacy_fn_baselines is None else legacy_fn_baselines

    files = sorted(root.glob("crates/*/src/**/*.rs"))
    tokens_cache: dict[str, list[tuple[str, str, int]]] = {}
    cfg_test_only = discover_cfg_test_only_files(root, files, tokens_cache)

    report = ModularityReport(total_files=len(files))
    prod_files_by_dir: dict[str, int] = {}
    observed_file_over: dict[str, int] = {}
    observed_fn_over: dict[str, int] = {}
    seen_fn_keys: set[str] = set()

    for p in files:
        rel = p.relative_to(root).as_posix()
        if rel in cfg_test_only:
            report.test_only_files += 1
            continue

        dir_rel = pathlib.PurePosixPath(rel).parent.as_posix()
        prod_files_by_dir[dir_rel] = prod_files_by_dir.get(dir_rel, 0) + 1

        src = p.read_text(encoding="utf-8")
        non_test_mask = compute_non_test_line_mask(src)
        loc = sum(1 for flag in non_test_mask[1:] if flag)

        if loc > HARD_CEILING_LOC:
            observed_file_over[rel] = loc

        if rel in file_baselines:
            base = file_baselines[rel]
            if loc > base:
                report.violations.append(
                    f"LEGACY_FILE_GROWTH: {rel} grew to {loc} non-test LOC (baseline ceiling {base})"
                )
            elif loc <= HARD_CEILING_LOC:
                report.file_legacy_retired.append((loc, base, rel))
                if loc > SOFT_TARGET_LOC:
                    report.file_soft_warnings.append((loc, rel))
            else:
                report.file_legacy_active.append((loc, base, rel))
        elif loc > HARD_CEILING_LOC:
            report.violations.append(
                f"NEW_FILE_OVER_CEILING: {rel} has {loc} non-test LOC (hard ceiling {HARD_CEILING_LOC})"
            )
        elif loc > SOFT_TARGET_LOC:
            report.file_soft_warnings.append((loc, rel))

        toks = tokens_cache.get(rel)
        if toks is None:
            toks = lex_rust_tokens_with_lines(src)
        fns, pub_crate_count = analyze_prod_functions_and_visibility(rel, toks, non_test_mask)
        report.prod_functions_scanned += len(fns)

        for fm in fns:
            seen_fn_keys.add(fm.key)
            if fm.non_test_loc > HARD_FN_LOC:
                observed_fn_over[fm.key] = fm.non_test_loc

            if fm.key in fn_baselines:
                base = fn_baselines[fm.key]
                if fm.non_test_loc > base:
                    report.violations.append(
                        f"LEGACY_FN_GROWTH: {fm.key} (L{fm.start_line}) grew to "
                        f"{fm.non_test_loc} non-test LOC (baseline ceiling {base})"
                    )
                elif fm.non_test_loc <= HARD_FN_LOC:
                    report.fn_legacy_retired.append((fm.non_test_loc, base, fm.key))
                    if fm.non_test_loc > SOFT_FN_LOC:
                        report.fn_soft_warnings.append((fm.non_test_loc, fm.key, fm.start_line))
                else:
                    report.fn_legacy_active.append((fm.non_test_loc, base, fm.key))
            elif fm.non_test_loc > HARD_FN_LOC:
                report.violations.append(
                    f"NEW_FN_OVER_CEILING: {fm.key} (L{fm.start_line}) has "
                    f"{fm.non_test_loc} non-test LOC (hard ceiling {HARD_FN_LOC})"
                )
            elif fm.non_test_loc > SOFT_FN_LOC:
                report.fn_soft_warnings.append((fm.non_test_loc, fm.key, fm.start_line))

        if p.name not in ("lib.rs", "main.rs", "mod.rs") and pub_crate_count >= PUB_CRATE_MIN_COUNT:
            density = pub_crate_count / max(loc / 100.0, 1.0)
            if density >= PUB_CRATE_MIN_DENSITY_PER_100_LOC:
                report.visibility_advisories.append((pub_crate_count, density, loc, rel))

    for dir_rel, count in sorted(prod_files_by_dir.items()):
        if count > DIR_FANOUT_ADVISORY_THRESHOLD:
            report.dir_fanout_advisories.append((count, dir_rel))

    # Surface retired baselines for deleted/renamed files and functions so shrink-only maps stay tidy.
    seen_prod_files = {
        p.relative_to(root).as_posix()
        for p in files
        if p.relative_to(root).as_posix() not in cfg_test_only
    }
    for rel, base in sorted(file_baselines.items()):
        if rel not in seen_prod_files:
            report.file_legacy_retired.append((0, base, rel))
    for key, base in sorted(fn_baselines.items()):
        if key not in seen_fn_keys:
            report.fn_legacy_retired.append((0, base, key))

    return report, observed_file_over, observed_fn_over


def print_report(report: ModularityReport) -> None:
    prod_files = report.total_files - report.test_only_files
    print(
        f"check-modularity: scanned {report.total_files} Rust source files "
        f"({prod_files} prod, {report.test_only_files} test-only) "
        f"and {report.prod_functions_scanned} prod functions"
    )
    print(
        f"  file policy: soft <= {SOFT_TARGET_LOC} | hard <= {HARD_CEILING_LOC} non-test LOC"
    )
    print(
        f"  fn policy  : soft <= {SOFT_FN_LOC} | hard <= {HARD_FN_LOC} non-test LOC "
        f"(single-owner ratchet)"
    )

    if report.file_soft_warnings:
        print(
            f"  file soft-target warnings ({len(report.file_soft_warnings)} files in "
            f"{SOFT_TARGET_LOC + 1}..={HARD_CEILING_LOC} non-test LOC):"
        )
        for loc, rel in sorted(report.file_soft_warnings, reverse=True)[:15]:
            print(f"    WARN  {loc:4d} LOC  {rel}")
        if len(report.file_soft_warnings) > 15:
            print(f"    ... and {len(report.file_soft_warnings) - 15} more")

    total_file_excess = sum(loc - HARD_CEILING_LOC for loc, _, _ in report.file_legacy_active)
    print(
        f"  legacy file baselines: {len(report.file_legacy_active)} files > {HARD_CEILING_LOC} LOC "
        f"(+{total_file_excess} excess LOC), {len(report.file_legacy_retired)} retired <= {HARD_CEILING_LOC} LOC"
    )
    for loc, base, rel in sorted(report.file_legacy_retired):
        print(f"    RETIRED_FILE  {loc:4d} <= {HARD_CEILING_LOC} (was {base})  {rel}")

    if report.fn_soft_warnings:
        print(
            f"  fn soft-target warnings ({len(report.fn_soft_warnings)} prod functions in "
            f"{SOFT_FN_LOC + 1}..={HARD_FN_LOC} non-test LOC; showing top 10):"
        )
        for loc, key, ln in sorted(report.fn_soft_warnings, reverse=True)[:10]:
            print(f"    WARN  {loc:4d} LOC  {key} (L{ln})")
        if len(report.fn_soft_warnings) > 10:
            print(f"    ... and {len(report.fn_soft_warnings) - 10} more")

    total_fn_excess = sum(loc - HARD_FN_LOC for loc, _, _ in report.fn_legacy_active)
    print(
        f"  legacy fn baselines  : {len(report.fn_legacy_active)} functions > {HARD_FN_LOC} LOC "
        f"(+{total_fn_excess} excess LOC), {len(report.fn_legacy_retired)} retired <= {HARD_FN_LOC} LOC"
    )
    for loc, base, key in sorted(report.fn_legacy_retired):
        print(f"    RETIRED_FN    {loc:4d} <= {HARD_FN_LOC} (was {base})  {key}")

    if report.dir_fanout_advisories:
        print(
            f"  advisory — directory fanout (> {DIR_FANOUT_ADVISORY_THRESHOLD} prod .rs files):"
        )
        for count, dir_rel in sorted(report.dir_fanout_advisories, reverse=True):
            print(f"    ADVISORY  {count:3d} files  {dir_rel}")

    if report.visibility_advisories:
        print(
            f"  advisory — non-root pub(crate) concentration "
            f"(>= {PUB_CRATE_MIN_COUNT} items & >= {PUB_CRATE_MIN_DENSITY_PER_100_LOC:.1f}/100 LOC):"
        )
        for count, density, loc, rel in sorted(report.visibility_advisories, reverse=True):
            print(
                f"    ADVISORY  {count:3d} pub(crate) ({density:.1f}/100 LOC, {loc} LOC)  {rel}"
            )


def _make_fn_lines(name: str, body_lines: int) -> str:
    body = "\n".join(f"    let _v{k} = {k};" for k in range(body_lines))
    return f"pub fn {name}() {{\n{body}\n}}\n"


def run_self_test() -> None:
    """Deterministic unit suite covering Modularity v2 ratchets, retirement, and symlink safety."""
    with tempfile.TemporaryDirectory(prefix="cortex-modularity-test-") as td:
        root = pathlib.Path(td)
        src = root / "crates" / "demo" / "src"
        src.mkdir(parents=True)

        # 1. File cap (750/1200) & shrink-only legacy file baseline + auto-retirement.
        lib_rs = src / "lib.rs"
        lib_rs.write_text(
            "mod big_new;\nmod legacy_ok;\nmod legacy_retired;\nmod fns;\n"
            "#[cfg(test)]\n#[path = \"tests_ext.rs\"]\nmod tests_ext;\n"
            "#[cfg(test)]\nmod sym_test;\n",
            encoding="utf-8",
        )
        # File at 1201 non-test LOC with short functions -> NEW_FILE_OVER_CEILING.
        big_new = src / "big_new.rs"
        big_new.write_text(
            "\n".join(_make_fn_lines(f"f_{i}", 18) for i in range(60)) + "\n" * 62,
            encoding="utf-8",
        )
        legacy_ok = src / "legacy_ok.rs"
        legacy_ok.write_text(
            "\n".join(_make_fn_lines(f"g_{i}", 18) for i in range(62)),
            encoding="utf-8",
        )
        legacy_ok_loc = len(legacy_ok.read_text(encoding="utf-8").splitlines())
        assert legacy_ok_loc > HARD_CEILING_LOC

        legacy_retired = src / "legacy_retired.rs"
        legacy_retired.write_text(_make_fn_lines("small", 10), encoding="utf-8")

        # 2. Per-function 150-LOC ratchet + legacy fn growth + duplicate #[cfg(target_os)] names
        #    + generic Fn(...) -> ... bounds + array impls + raw strings containing #[cfg(test)]
        #    + #[cfg(test)] exclusion (incl. array types) + trait decl / fn-ptr non-body ignoring.
        fns_rs = src / "fns.rs"
        generic_closure_body = "\n".join(f"    let _gc{k} = {k};" for k in range(155))
        wrapper_body = "\n".join(f"        let _wb{k} = {k};" for k in range(155))
        raw_str_fn_body = "\n".join(f"    let _rs{k} = {k};" for k in range(155))
        fns_rs.write_text(
            "pub trait Demo { fn decl_only(&self); }\n"
            "pub type Callback = fn(usize) -> bool;\n"
            "macro_rules! mk { ($x:ident) => { fn $x() { let _a = 1; } }; }\n"
            "pub const FIXTURE: &str = r#\"\n#[cfg(test)]\nmod fake {}\n\"#;\n"
            + f"pub fn raw_str_after_fixture() {{\n{raw_str_fn_body}\n}}\n"
            + f"pub fn generic_closure<F: Fn(&[&str]) -> bool>(_f: F) -> bool {{\n{generic_closure_body}\n    true\n}}\n"
            + "pub struct Wrapper<F>(F);\n"
            + f"impl<F: Fn() -> usize> Wrapper<F> {{\n    pub fn run_wrapped(&self) {{\n{wrapper_body}\n    }}\n}}\n"
            + "impl Demo for [u8; 4] {\n    fn decl_only(&self) {}\n}\n"
            + "pub fn r#match() { let _x = 1; }\n"
            + _make_fn_lines("over_new", 155)
            + _make_fn_lines("legacy_fn_grew", 165)
            + "#[cfg(target_os = \"macos\")]\n"
            + _make_fn_lines("platform_fn", 158)
            + "#[cfg(target_os = \"linux\")]\n"
            + _make_fn_lines("platform_fn", 160)
            + _make_fn_lines("retired_fn", 40)
            + "#[cfg(test)]\nfn test_only_helper(_a: [u8; 4]) {\n"
            + "\n".join(f"    let _t{k} = {k};" for k in range(200))
            + "\n}\n"
            + "#[cfg(test)]\nmod tests {\n    #[test]\n    fn giant_test() {\n"
            + "\n".join(f"        let _u{k} = {k};" for k in range(220))
            + "\n    }\n}\n",
            encoding="utf-8",
        )

        # 3. External #[cfg(test)] #[path = "tests_ext.rs"] -> excluded from prod counts.
        (src / "tests_ext.rs").write_text(_make_fn_lines("huge_ext_test", 250), encoding="utf-8")

        # 4. Symlinked #[cfg(test)] file -> fail-closed: NOT exempted as test-only!
        outside = root / "outside_target.rs"
        outside.write_text(_make_fn_lines("symlinked_giant", 200), encoding="utf-8")
        os.symlink(outside, src / "sym_test.rs")

        # 5. Directory fanout (> 16 prod files) & pub(crate) visibility concentration advisories.
        fan_dir = src / "fanout"
        fan_dir.mkdir()
        for idx in range(17):
            (fan_dir / f"m_{idx}.rs").write_text("pub(crate) const X: usize = 1;\n", encoding="utf-8")
        (src / "leaky_helper.rs").write_text(
            "".join(f"pub(crate) fn h_{i}() {{}}\n" for i in range(14)),
            encoding="utf-8",
        )

        rep, _, _ = evaluate_workspace(
            root,
            legacy_file_baselines={
                "crates/demo/src/legacy_ok.rs": legacy_ok_loc,
                "crates/demo/src/legacy_retired.rs": 1400,
            },
            legacy_fn_baselines={
                "crates/demo/src/fns.rs::legacy_fn_grew": 160,
                "crates/demo/src/fns.rs::platform_fn": 162,
                "crates/demo/src/fns.rs::platform_fn#2": 165,
                "crates/demo/src/fns.rs::retired_fn": 180,
            },
        )

        # Verify expected violations and clean exclusions.
        assert any("NEW_FILE_OVER_CEILING: crates/demo/src/big_new.rs" in v for v in rep.violations), rep.violations
        assert any("NEW_FN_OVER_CEILING: crates/demo/src/fns.rs::over_new" in v for v in rep.violations), rep.violations
        assert any("NEW_FN_OVER_CEILING: crates/demo/src/fns.rs::raw_str_after_fixture" in v for v in rep.violations), rep.violations
        assert any("NEW_FN_OVER_CEILING: crates/demo/src/fns.rs::generic_closure" in v for v in rep.violations), rep.violations
        assert any("NEW_FN_OVER_CEILING: crates/demo/src/fns.rs::Wrapper::run_wrapped" in v for v in rep.violations), rep.violations
        assert any("LEGACY_FN_GROWTH: crates/demo/src/fns.rs::legacy_fn_grew" in v for v in rep.violations), rep.violations
        # Symlinked `sym_test.rs` must fail closed (NOT exempted as test-only) -> triggers NEW_FN_OVER_CEILING!
        assert any("NEW_FN_OVER_CEILING: crates/demo/src/sym_test.rs::symlinked_giant" in v for v in rep.violations), rep.violations
        # Duplicate platform_fn & platform_fn#2 fit within their disambiguated baselines -> 0 violations for them.
        assert not any("platform_fn" in v for v in rep.violations), rep.violations
        # Real #[cfg(test)] items & external non-symlink tests_ext.rs never trigger violations.
        assert not any("test_only_helper" in v or "giant_test" in v or "huge_ext_test" in v for v in rep.violations), rep.violations
        # Retired file & retired fn reported accurately.
        assert any(rel == "crates/demo/src/legacy_retired.rs" for _, _, rel in rep.file_legacy_retired), rep.file_legacy_retired
        assert any(key == "crates/demo/src/fns.rs::retired_fn" for _, _, key in rep.fn_legacy_retired), rep.fn_legacy_retired
        # Non-blocking advisories emitted for fanout (> 16) and pub(crate) concentration.
        assert any(d == "crates/demo/src/fanout" and c == 17 for c, d in rep.dir_fanout_advisories), rep.dir_fanout_advisories
        assert any(r == "crates/demo/src/leaky_helper.rs" and c == 14 for c, _, _, r in rep.visibility_advisories), rep.visibility_advisories

        # 6. Verify legacy file growth fails closed.
        rep2, _, _ = evaluate_workspace(
            root,
            legacy_file_baselines={"crates/demo/src/legacy_ok.rs": legacy_ok_loc - 1},
            legacy_fn_baselines={},
        )
        assert any("LEGACY_FILE_GROWTH: crates/demo/src/legacy_ok.rs" in v for v in rep2.violations), rep2.violations

    print("check-modularity --self-test: OK (all 6 structural invariant suites passed)")


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        run_self_test()
        return 0

    dump_baselines = "--dump-baselines" in argv
    root = pathlib.Path.cwd()
    report, over_files, over_fns = evaluate_workspace(root)

    if dump_baselines:
        print("LEGACY_FILE_BASELINES: dict[str, int] = {")
        for rel, loc in sorted(over_files.items(), key=lambda kv: (-kv[1], kv[0])):
            print(f'    "{rel}": {loc},')
        print("}")
        print()
        print("LEGACY_FN_BASELINES: dict[str, int] = {")
        for key, loc in sorted(over_fns.items(), key=lambda kv: (-kv[1], kv[0])):
            print(f'    "{key}": {loc},')
        print("}")
        return 0

    print_report(report)
    if report.violations:
        print("check-modularity: FAILED", file=sys.stderr)
        for v in report.violations:
            print(f"  ERROR: {v}", file=sys.stderr)
        return 1

    print(
        f"check-modularity: OK (0 new files > {HARD_CEILING_LOC} LOC, "
        f"0 new prod fns > {HARD_FN_LOC} LOC, 0 legacy growth regressions)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
