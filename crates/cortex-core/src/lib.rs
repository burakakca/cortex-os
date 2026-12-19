//! CORTEX-OS `v3.3-FINAL` Core Systems, Storage, Epistemic U-Gate, Exocortex, Stateless CI & Orchestrate Engine (`EP-01`..`EP-06`).
//!
//! Modules:
//! - [`schema`]: Frozen `cortex.sqlite` (§4.3) and `cortex_code.sqlite` (§4.4) DDL + domain models.
//! - [`db`]: Bounded WAL `SqlitePool` enforcing `CONNECTION_INIT_PRAGMAS` on every checkout.
//! - [`tensor`]: Fairseq `+1` `sp_to_xlmr_token_id`, `active_quant_profile_id`, `pread` (`FileExt::read_at`)
//!   `F32`/`F16`/`Q8_0` word embedding tables, attention-masked mean pooling, L2 norm, and parity engine.
//! - [`rcu`]: Lock-free `ArcSwap<ActiveSnapshot>`, `1024`-slot `DeltaOverlay`, `pending_compaction_ops`
//!   race-free compaction, `rowid_id` `PagedAtomicCounter`, keyed `blake3` `snapshot.bin`, and `wal_seq` recovery.
//! - [`retrieval`]: `sanitize_fts5_query`, single-query `FTS5 JOIN` BOLA/quarantine/`egress_mode` isolation,
//!   bounded `2-hop` graph expansion, parameterless `RRF` (`k = 60`), `LRU-4096`, and XML nonce boundary.
//! - [`ipc_auth`]: Hardened `resolve_cortex_git_token_path` (`8` Git topologies), `validate_scip_relative_path`,
//!   fail-closed `resolve_client_egress_mode` (`"cloud_llm"`), and `HELLO` handshake verification.
//! - [`ugate`]: Language-agnostic U-Gate v2 (`ADR-0008`: 5-stage structural prefilter,
//!   compile-time pure-Rust E5 `DecisionHead`, canonical unit extractor, and 4-outcome `UGateV2Decision`).
//! - [`md_sync`]: Dirty-buffer safe `.md` one-way sync (`0` writes to watched `.md`), PR frontmatter quarantine,
//!   and `O_NOFOLLOW` + partial-staging (`git add -p`) guarded `adr stamp --staged`.
//! - [`exocortex`]: `_genesis/constitution.yaml` (`< 50 KB`), `12`-dilemma calibration, `steelman_challenge`,
//!   `teach_rule` (`origin_trace_id` lock + `PROMOTE_TEACH_RULE` HITL), `human_decide`, and `socratic_explain`.
//! - [`scip_ingest`]: Pure-Rust `index.scip` protobuf reader/encoder & JSON ingester (`AC-04.2`, `MF-V32-04`).
//! - [`scip_cache`]: `~/.cortex/scip-cache/<ws_hash>` `8–10 GiB` LRU evictor, lockfile digest tracker,
//!   `NODE_OPTIONS` memory budget selector, and `10s` debounce + `singleflight` coordinator (`AC-04.2`).
//! - [`critic`]: `.cortex-pack` loader, deterministic `<= 2` pack Tag Router, and `3-Hop` Chess Critic
//!   post-filter (`MIN_CRITIC_CONFIDENCE = 0.75`, `AC-04.1`).
//! - [`ast_synthesis`]: In-process `ast-grep-core` `--no-ignore` scanner & Blind Dual-Agent rule synthesis
//!   gate (`EXO-V33-03`, `AC-05.1`).
//! - [`ci_ast_diff`]: 4-Rule AST symbol rename reconciliation (`Jaccard >= 0.80`, Kuhn-Munkres 1-to-1,
//!   short-wrapper floor, taint/sink class preservation, `[MOVED_SYMBOL_CANDIDATE]`) & route-guard diff (`AC-05.2`).
//! - [`scip_assertion`]: `Tier 2` `scip_path_assertion` (`RISK-019-SCIP`) multi-hop (`<= 5`) reachability (`AC-05.2`).
//! - [`sarif`]: OASIS SARIF `2.1.0` report builder with `codeFlows` for `Tier 1` & `Tier 2` (`AC-05.1`, `AC-05.2`).
//! - [`orchestrate_core`]: Subagent `origin_trace_id` `PROVISIONAL` + `local_only` quarantine,
//!   non-self-corroboration enforcement, pure-Rust FIPS 180-4 `SHA-256`, ignored-file baseline +
//!   `GIT_INDEX_FILE` worktree snapshot tamper/suppression guards (`EXIT 78`/`80`), and `max_retries=2`
//!   circuit breaker (`EXIT 81`, `AC-06.1`, `AC-06.2`).
//! - [`pr_benchmark`]: Multi-team `>= 100` PR pilot benchmark evaluator (`14`-day `DISMISSED` survival
//!   window, `FP < 5%`, `100%` tamper/suppression catch rate).

#![forbid(unsafe_code)]

pub mod adr_id;
pub mod adr_registry;
pub mod ast_synthesis;
mod ast_synthesis_blind_gate;
pub mod audit_ledger;
pub mod bpe_budget;
pub mod ci_ast_diff;
pub mod critic;
pub mod db;
pub mod ears_spec;
pub mod exocortex;
pub mod exocortex_calibrate;
pub(crate) mod exocortex_cognitive;
pub(crate) mod exocortex_matching;
pub(crate) mod exocortex_socratic;
pub mod exocortex_teach;
pub mod fs_safe;
pub mod gemini_transcript;
pub mod governance_paths;
pub mod grants;
pub mod ipc_auth;
pub mod jsonl_delta;
pub mod maintainers;
pub mod md_sync;
pub mod orchestrate_core;
pub mod path_globs;
pub mod path_policy_glob;
pub mod policy_ratchet;
pub mod pr_benchmark;
pub mod pread_embedder;
pub mod rcu;
pub mod relay_sync;
pub mod retrieval;
pub mod rule_packs;
pub mod sarif;
pub mod schema;
pub mod schema_v5;
pub mod scip_assertion;
pub mod scip_cache;
pub mod scip_ingest;
pub mod scip_prune;
pub(crate) mod scip_query;
mod scip_stage;
pub mod sha256_verify;
pub mod sp_proto;
pub mod suppression_scan;
pub mod tensor;
pub mod ugate;
pub mod util;
pub mod xml_safe;
pub mod yaml_lite;
pub mod yaml_rule_severity;
pub use adr_id::{
    AdrScanError, MAX_ADR_HEADER_SCAN_BYTES, MAX_ADR_SCAN_DEPTH, MAX_ADR_SCAN_ENTRIES,
    MAX_ADR_UID_GENERATION_ATTEMPTS, adr_stored_body_matches_canonical,
    build_canonical_adr_stored_body, current_utc_yyyymmdd_and_iso_date,
    derive_canonical_adr_fallback_uid, extract_leading_dated_adr_uid_from_stem,
    generate_collision_safe_adr_uid_with, generate_collision_safe_adr_uid_with_rng,
    scan_workspace_adr_uids_nofollow, scan_workspace_adr_uids_nofollow_with_euid,
    validate_utc_yyyymmdd,
};
pub use adr_registry::{
    ADR_LOCKFILE_SCHEMA_VERSION, ADR_WARN_MISSING_SECTION, ADR_WARN_MULTI_PHASE_BLOAT,
    ADR_WARN_STALE_STATUS_PROSE, AdrAuditMismatch, AdrAuditReport, AdrLintFinding, AdrLintReport,
    AdrLintSeverity, AdrLockEntry, AdrLockfile, AdrRegistryError, MAX_ADR_FILE_BYTES,
    MAX_ADR_LOCKFILE_BYTES, audit_adr_lockfile_nofollow, decode_adr_utf8_bounded, is_valid_adr_uid,
    lint_adr_markdown, normalize_external_adr_to_provisional, read_adr_bytes_nofollow,
    write_adr_bytes_atomic_nofollow,
};
pub use ast_synthesis::{
    AstRuleViolation, BlindAdversarialTestSuite, BlindSynthesisGateReport, CompiledAstPolicyRule,
    INVALID_YAML_RULE_SEVERITY, MAX_POLICY_RULE_YAML_BYTES, MIN_BLIND_MUST_CATCH_SHAPES,
    ProducerRuleDraft, collect_yaml_rule_mappings, compute_ast_structural_shape_fingerprint,
    detect_ast_language_from_path, effective_yaml_rule_severity,
    extract_yaml_rule_severities_from_str, is_scip_path_assertion_mapping,
    load_ast_rules_from_dir_nofollow, load_ast_rules_from_yaml_str, parse_support_lang_name,
    scan_files_with_ast_rules_parallel, scan_source_with_ast_rules,
    verify_and_stage_blind_synthesized_rule, verify_blind_dual_agent_synthesis,
};
pub use audit_ledger::{
    AUDIT_ERR_CHAIN_LINK_MISMATCH, AUDIT_ERR_HASH_MISMATCH, AUDIT_ERR_SEQUENCE_GAP,
    AuditLedgerEntry, AuditLedgerInput, AuditLedgerStore, AuditVerifyReport, GENESIS_AUDIT_HASH,
    compute_audit_entry_hash,
};
#[cfg(any(test, feature = "test-support"))]
pub use bpe_budget::estimate_envelope_bpe_tokens;
pub use bpe_budget::{
    DEFAULT_HOOK_TOKEN_BUDGET, DistilledBody, HEX_NONCE_PAIR_TOKENS, distill_decision_body_bytes,
    distill_decision_body_bytes_detailed, distill_decision_body_bytes_detailed_for_query,
    distill_decision_body_bytes_for_query, distill_decision_body_to_token_budget,
    distill_decision_body_to_token_budget_detailed_for_query,
    distill_decision_body_to_token_budget_for_query, distill_stage2_body_bytes,
    distill_stage2_body_bytes_detailed, estimate_bpe_tokens,
    max_utf8_bytes_for_token_budget, strip_bare_bullet_lines, strip_node_metadata_headers,
    truncate_utf8_to_token_budget, truncate_utf8_word_boundary_bytes,
};
pub use ci_ast_diff::{
    DEFAULT_MAX_FANOUT_FILES, DEFAULT_MIN_AST_NODES, DEFAULT_MIN_NORMALIZED_TOKENS,
    ExtractedAstFunction, MAX_BIPARTITE_DIM, MIN_RENAME_JACCARD, MOVED_SYMBOL_MIN_JACCARD,
    MOVED_SYMBOL_MIN_LINES, MOVED_SYMBOL_MIN_SUBSTANTIVE_TOKENS, MOVED_SYMBOL_MIN_TOKENS,
    MOVED_SYMBOL_WARNING_TAG, MatchedFunctionRename, MovedSymbolCandidate,
    ROUTE_GUARD_TARGET_GLOBS, Tier1AstDiffConfig, Tier1AstDiffReport, Tier1ChangedFile,
    compute_token_multiset_jaccard, extract_ast_functions_from_source, is_route_guard_target_path,
    match_renamed_functions_bipartite, normalize_ast_tokens_preserving_taint_sinks,
    parse_git_rename_map_tsv, reconcile_tier1_ast_diff, reconcile_tier1_ast_diff_lazy_base,
};
pub use critic::{
    ALLOWED_CORTEX_PACK_SCHEMA_VERSIONS, ALLOWED_PACK_RULE_SEVERITIES, ChessCriticContext,
    CortexPack, CriticDropReason, CriticEvaluationReport, CriticFilterOutcome, CriticFinding,
    CriticPackError, DEFAULT_STEELMAN_SCIP_DEADLINE, DroppedCriticCandidate, MAX_ACTIVE_PACKS,
    MAX_CRITIC_SCIP_BFS_HOPS, MAX_CRITIC_SCIP_BFS_NODES, MAX_FILE_GLOB_SCORE_PER_PACK,
    MAX_FILE_TAG_SCORE_PER_PACK, MAX_PACK_DIR_DEPTH, MAX_PACK_FILE_BYTES, MAX_PACK_FILES_CAP,
    MAX_PACK_LIST_ITEMS, MAX_PACK_PROSE_LEN, MAX_PACK_RULES, MAX_PACK_TOKEN_LEN,
    MIN_CRITIC_CONFIDENCE, PackRoutingGuards, PackRoutingOutcome, PackRule, RoutedPackSelection,
    ScipThreeHopSummary, SynthesizedCriticRuleDraft, collect_pack_files_recursive_nofollow,
    compute_cortex_pack_canonical_json_and_digest, compute_pack_blake3_digest,
    enrich_steelman_with_packs, enrich_steelman_with_packs_scoped,
    enrich_steelman_with_packs_scoped_bounded, evaluate_chess_critic,
    evaluate_chess_critic_for_namespace, evaluate_chess_critic_scoped, filter_critic_candidates,
    glob_matches_path, is_valid_cortex_pack_id, load_pack_from_file_nofollow,
    load_packs_from_dir_nofollow, parse_and_filter_candidates_json, parse_pack_str,
    query_three_hop_scip_neighbors_scoped, route_packs_for_context,
    route_packs_for_context_with_dropped, synthesize_rule_drafts_from_findings,
    validate_cortex_pack_schema, validate_critic_finding,
};
pub use db::{
    ApprovalAttestation, CodeContextSymbolHit, ConnectionPragmaState,
    DEFAULT_EVENTS_RETENTION_DAYS, DEFAULT_REVOKED_DECISIONS_LIMIT, EventsStore,
    GcMaintenanceReport, GovernanceEventRecord, HitlApprovalRecord, PendingHitlMutationRow,
    PendingMigrationInfo, PooledConnection, PromoteTeachRuleOutcome, PromoteTeachRuleRequest,
    QueuedEventEnvelope, SchemaMigrationRecord, ShadowCandidateRow, ShadowRelatedEvidence,
    ShadowUpsertInput, ShadowUpsertOutcome, SqlitePool, TokenStatsSummary, TokenSurfaceBreakdown,
    TokenUsageEventRecord, append_event_jsonl_line, apply_connection_init_hook,
    apply_pending_migrations, apply_promotion_outcome_to_rcu, backup_sqlite_pre_v5,
    batch_insert_nodes_immediate, batch_insert_nodes_immediate_attested,
    count_hitl_approvals_for_mutation, decode_embedding_q8, encode_embedding_q8,
    ensure_scip_symbols_fts, get_hitl_mutation_row, grant_audit_action, insert_node_attested,
    list_applied_migrations, list_hitl_approvals_for_mutation, list_pending_hitl_mutations,
    list_shadow_candidates, pending_migrations, promote_teach_rule_atomic,
    promote_teach_rule_in_tx, prune_expired_shadow_candidates, query_connection_pragmas,
    record_hitl_approval, reject_hitl_mutation, request_hitl_mutation_for_namespace_v5,
    restore_pre_v5_backup, run_cortex_gc, run_cortex_migrations,
    upsert_or_corroborate_shadow_candidate, upsert_or_corroborate_shadow_candidate_with_stats,
    validate_supersedes_target_in_namespace,
};
pub use ears_spec::{
    EarsPattern, EarsRequirement, parse_ears_spec_markdown, render_provisional_adr_from_ears,
};
pub use exocortex::{
    ActiveGrowthEntry, BlindSpotDimension, CALIBRATION_DILEMMAS, CalibrationDilemma, Constitution,
    ConstitutionAxiom, DEFAULT_TEACH_REVIEW_HORIZON_DAYS,
    DETERMINISTIC_TEACH_RELATED_COSINE_FLOOR, ExpertiseMap, GuardianWatchEntry,
    HumanDecideRequest, IdentityProfile, MAX_CONSTITUTION_BYTES, MasteryEntry,
    NEURAL_TEACH_RELATED_COSINE_FLOOR, RelatedRuleCandidate, SocraticExplainRequest,
    SocraticExplainResponse, SteelmanChallengeResponse, SteelmanRequest, TeachRuleContext,
    TeachRuleError, TeachRuleOptions, TeachRuleOutcome, TeachRuleRequest, TeachRuleResult,
    calibrate_constitution_from_answers, execute_approve_teach_rule,
    execute_approve_teach_rule_with_options, execute_human_decide, execute_human_decide_attested,
    execute_socratic_explain, execute_socratic_explain_grounded,
    execute_socratic_explain_grounded_with_head, execute_steelman_challenge,
    execute_steelman_challenge_for_paths, execute_steelman_challenge_for_paths_with_head,
    execute_teach_rule, execute_teach_rule_with_context,
    execute_teach_rule_with_options, sync_constitution_axioms_into_store, validate_polarity_hint,
};
pub use fs_safe::{
    create_dir_0700_nofollow, create_dir_mode_nofollow, is_macos_os_root_symlink,
    open_read_nofollow, read_bytes_nofollow, read_to_string_nofollow, verify_dir_chain_nofollow,
    verify_no_symlink_chain_full, write_atomic_nofollow_0600, write_atomic_nofollow_mode,
};
pub use gemini_transcript::{
    ALLOWED_GEMINI_HOME_SUBDIRS, GeminiMessageRole, GeminiTranscriptDelta, GeminiTranscriptFormat,
    GeminiTranscriptTurn, MAX_GEMINI_JSONL_DELTA_BYTES, MAX_GEMINI_SESSION_JSON_BYTES,
    MAX_GEMINI_TURN_BATCH_BYTES, MAX_GEMINI_UTTERANCES_PER_SYNC, commit_gemini_transcript_watermark,
    extract_gemini_jsonl_turns, open_verified_gemini_transcript,
    open_verified_transcript_file_nofollow, parse_gemini_session_json_str,
    peek_gemini_transcript_delta_with_watermark, read_gemini_transcript_delta,
    sync_gemini_transcript_with_watermark,
};
pub use governance_paths::{
    CiPathClassification, EPHEMERAL_CI_SCRATCH_DIRS, PROTECTED_ANY_DEPTH_DIRS,
    PROTECTED_FILENAMES_LOWER, PROTECTED_ROOT_DIRS, is_ci_protected_tamper_path,
    is_ci_protected_tamper_path_with_policy, is_ephemeral_ci_scratch_path,
    is_orchestrate_protected_path, is_orchestrate_protected_path_with_policy,
    is_pr_frontmatter_quarantine_md_path, is_protected_rel_segments,
    is_protected_rel_segments_with_policy,
};
pub use grants::{
    ActiveGrant, CLOCK_ROLLBACK_TOLERANCE_SECS, ConsumedOnceReceipt, GRANT_MAC_DOMAIN,
    GRANT_STORE_SCHEMA_VERSION, GitLocalAction, GrantCapability, GrantDuration, GrantStatus,
    GrantStoreSnapshot, GrantTarget, GrantTier, GrantWriteReceipt, MAX_ACTIVE_GRANTS_PER_WS,
    MAX_GRANT_REASON_CHARS, MAX_GRANT_STORE_BYTES, MAX_PENDING_REQUESTS_GLOBAL,
    MAX_PENDING_REQUESTS_PER_WS, MAX_REVOKED_TOMBSTONES, ONCE_GRANT_MAX_IDLE_SECS, OperationKind,
    PENDING_REQUEST_TTL_SECS, PendingGrantRequest, SESSION_GRANT_HARD_CAP_SECS,
    STANDING_REVIEW_DEFAULT_DAYS, STANDING_REVIEW_MAX_DAYS, STANDING_REVIEW_MIN_DAYS,
    SUBAGENT_RO_TTL_MAX_SECS, TIER1B_SECRET_FILENAMES, TIER2B_TTL_MAX_SECS, TTL_GRANT_MAX_SECS,
    TTL_GRANT_MIN_SECS, classify_canonical_path, classify_canonical_path_for_op,
    classify_canonical_path_with_policy, classify_raw_rel_segments,
    classify_raw_rel_segments_for_op, classify_raw_rel_segments_with_policy,
    classify_ws_rel_segments, classify_ws_rel_segments_for_op,
    classify_ws_rel_segments_with_policy, compute_consumed_once_receipt_mac, compute_grant_mac,
    compute_snapshot_mac, compute_write_receipt_mac, contains_forbidden_terminal_chars, eq_path_ci,
    format_unix_to_rfc3339_utc, grant_covers_git_action, grant_covers_path,
    is_forbidden_terminal_char, is_grant_currently_valid, is_protected_ancestor_ws_segments,
    is_protected_ancestor_ws_segments_with_policy, is_valid_harness_session_id,
    normalize_unicode_nfc_path, normalize_unicode_nfc_segment, parse_git_local_actions,
    parse_grant_duration_secs, parse_rfc3339_utc_to_unix, sanitize_grant_reason,
    strip_path_prefix_ci, validate_canonical_target_scope, validate_grant_invariants,
    validate_raw_grant_target, verify_consumed_once_receipt_mac, verify_grant_mac,
    verify_snapshot_mac, verify_write_receipt_mac,
};
pub use ipc_auth::{
    constant_time_eq, ensure_ws_cap_token, read_ws_cap_token, resolve_client_egress_mode,
    resolve_cortex_git_token_path, validate_scip_relative_path,
};
pub use jsonl_delta::{
    DEFAULT_JSONL_READ_CHUNK_BYTES, JsonlLineAction, JsonlStreamOutcome,
    MAX_JSONL_LINE_PARSE_BYTES, MAX_JSONL_SCAN_BYTES_PER_CALL,
    sanitize_transcript_utterance_text, stream_jsonl_lines_bounded,
};
#[cfg(any(test, feature = "test-support"))]
pub use ipc_auth::{HelloHandshake, VerifiedSession, verify_hello_handshake};
pub use maintainers::{
    AdrSignatureAuditResult, AdrSignatureEntry, AdrSignedMetadata, ApprovalPolicy,
    CORTEX_ADR_VETO_SSHSIG_NAMESPACE, CORTEX_HITL_REJECT_SSHSIG_NAMESPACE, CORTEX_SSHSIG_NAMESPACE,
    DecisionScopeTarget, EffectiveApprovalPolicy, GovernanceVerdict, MAX_ADR_SIGNATURES,
    MAX_APPROVAL_POLICIES, MAX_MAINTAINERS_TOML_BYTES, MAX_POLICY_LIST_ITEMS, MaintainerEntry,
    MaintainersRegistry, RULE_PACK_V1_1_SSHSIG_NAMESPACE, SignatureDecision, UNSATISFIABLE_QUORUM,
    adr_frontmatter_bound_digest, canonical_adr_signing_payload,
    canonical_adr_veto_signing_payload, canonical_hitl_reject_signing_payload,
    canonical_rule_pack_v1_1_signing_payload, find_ancestor_maintainers_nofollow, globs_overlap,
    maintainer_scope_covers_target, sign_adr_ssh_keygen, sign_adr_veto_sshsig,
    sign_hitl_reject_sshsig, sign_rule_pack_v1_1_ssh_keygen, verify_adr_signature,
    verify_adr_signatures_against_policy, verify_adr_veto_sshsig, verify_hitl_reject_sshsig,
    verify_rule_pack_v1_1_sshsig,
};
#[cfg(test)]
pub use maintainers::{
    TEST_RING_HITL_REJECT_SIG_PREFIX, TEST_RING_PUBKEY_PREFIX, TEST_RING_RULE_PACK_V1_1_SIG_PREFIX,
    TEST_RING_SIG_PREFIX, TEST_RING_VETO_SIG_PREFIX, format_test_ring_pubkey, sign_adr_test_ring,
    sign_adr_veto_test_ring, sign_hitl_reject_test_ring, sign_rule_pack_v1_1_test_ring,
};
pub use md_sync::{
    AdrStampError, AdrStampOutcome, MarkdownFrontmatter, MdSyncResult, ParsedAdrDocument,
    SupersedesAuthorizationContext, adr_frontmatter_signing_digest, compute_adr_body_blake3,
    parse_markdown_adr, stamp_staged_adr_files, sync_markdown_dir_readonly,
    sync_markdown_dir_readonly_with_audit, sync_markdown_file_readonly,
    sync_markdown_file_readonly_with_audit, sync_supersedes_edges_authorized,
    sync_supersedes_edges_idempotent,
};
pub use orchestrate_core::{
    DEFAULT_ORCHESTRATE_MAX_RETRIES, ORCHESTRATE_EXIT_HITL_BYPASS_REVIEW,
    ORCHESTRATE_EXIT_NEEDS_HUMAN, ORCHESTRATE_EXIT_OK, ORCHESTRATE_EXIT_SUPPRESSION_CI,
    ORCHESTRATE_EXIT_TAMPER, OrchestrateCoreError, SubagentCandidateRequest,
    SubagentQuarantineOutcome, corroborate_and_promote_provisional_node,
    enforce_origin_trace_quarantine_on_node,
    is_env_template_filename, is_markdown_prose_path, is_protected_ci_tamper_path,
    is_protected_orchestrate_path, sha256_bytes, sha256_hex,
    stage_subagent_provisional_candidate, verify_non_self_corroboration,
    verify_sha256_hex_constant_time,
};
#[cfg(any(test, feature = "test-support"))]
pub use orchestrate_core::{
    IgnoredFileFingerprint, IgnoredProtectedBaseline, OrchestrateAttemptEvaluation,
    OrchestrateCircuitBreaker, OrchestrateLoopState, WorktreeSnapshotGuardReport,
    capture_ignored_protected_baseline, diff_ignored_protected_against_baseline,
    evaluate_worktree_snapshot_guards, snapshot_worktree_via_temp_git_index,
};
pub use suppression_scan::{
    AddedSuppressionLine, line_has_inline_suppression_comment, scan_diff_for_added_suppressions,
    scan_git_diff_added_suppressions_with_head, text_has_inline_suppression_comment,
};
pub use path_globs::{
    ExcludedRescueDecision, MAX_RESCUED_EXCLUDED_HITS, PATH_GLOB_EXCLUDED_RESCUE_PENALTY,
    PATH_GLOB_MATCH_BOOST, PathGlobMatch, PathGlobScopeMode, apply_path_globs_boost_only,
    apply_path_globs_filter_and_boost, apply_path_globs_filter_and_boost_with_rescue,
    extract_path_globs_from_text, node_matches_active_paths,
};
pub use path_policy_glob::{
    MAX_PATH_POLICY_PATTERN_BYTES, MAX_PATH_POLICY_PATTERNS, RepoPathPolicy,
    path_policy_glob_matches, path_policy_glob_matches_segments, pattern_subsumes,
    validate_path_policy_pattern, validate_relaxed_default_tier2a_pattern,
};
pub use policy_ratchet::{
    ConstitutionPreset, ExternalHostPolicy, GitLocalWritePolicy, MAX_PERSONAL_PROFILE_BYTES,
    MAX_POLICY_CONTROLS_BYTES, MAX_POLICY_LOCK_BYTES, POLICY_LOCK_FILENAME,
    POLICY_LOCK_LEGACY_SCHEMA_VERSION, POLICY_LOCK_SCHEMA_VERSION, POLICY_LOCK_V1_1_SCHEMA_VERSION,
    POLICY_LOCK_V1_2_SCHEMA_VERSION, PersonalExpertiseOverlay, PersonalProfile, PolicyControls,
    PolicyLockfile, PolicyTemplateKind, UpgradePolicyLockState, build_constitution_from_template,
    build_constitution_from_template_and_preset, check_egress_allowed, check_required_axioms,
    check_rule_severities, compute_policy_lock, compute_policy_lock_with_parent_floor,
    effective_quorum_floor, egress_strictness_rank, egress_strictness_rank_exact,
    find_ancestor_policy_lock_nofollow, load_verified_repo_path_policy_fast,
    merge_personal_profile_into_constitution, merge_policy_ratchet,
    policy_controls_from_template_and_preset, policy_lock_egress_strictly_local,
    resolve_policy_lock_union_egress_strictly_local, rule_severity_rank,
    validate_policy_controls_paths, verify_legacy_v1_policy_lock_for_upgrade,
    verify_policy_lock_canonical_fast, verify_policy_lock_for_upgrade,
    verify_policy_lock_nofollow, verify_policy_lock_str_canonical,
    verify_workspace_target_no_symlink_chain, write_policy_lock_nofollow,
};
pub use pr_benchmark::{
    DEFAULT_DISMISSED_SURVIVAL_DAYS, MAX_PR_BENCHMARK_JSON_BYTES, PrBenchmarkCase,
    PrBenchmarkCorpus, PrBenchmarkFileChange, PrBenchmarkReport, PrBenchmarkScipPair,
    PrBenchmarkThresholds, PrCaseEvaluation, evaluate_pr_benchmark_corpus,
    evaluate_pr_benchmark_corpus_with_rules_dir, evaluate_pr_benchmark_file_nofollow,
    evaluate_single_pr_case, load_pr_benchmark_corpus_nofollow, parse_pr_benchmark_corpus_str,
};
pub use pread_embedder::{
    CORTEX_EMBED_WEIGHTS_ENV, PreadTableEmbedder, load_sp_tokenizer_model_nofollow,
    resolve_default_embedder_for_db_path,
};
pub use rcu::snapshot_codec::read_verified_snapshot_model_id;
pub use rcu::{
    ActiveSnapshot, DELTA_OVERLAY_CAPACITY, DeltaOverlay, IVF_ACTIVATION_THRESHOLD, IndexedEdge,
    IndexedNode, IvfIndex, PagedAtomicCounter, RcuIndex, SNAPSHOT_MAGIC_V33, SNAPSHOT_MAGIC_V34,
    load_or_create_snapshot_key, read_verified_snapshot, recover_rcu_index_from_wal,
    search_ivf_cosine_top_k_with_floor, search_snapshot_cosine_top_k_with_floor,
    write_snapshot_atomic, write_verified_snapshot,
};
#[cfg(any(test, feature = "test-support"))]
pub use rcu::write_legacy_cxsnap33_snapshot;
pub use relay_sync::{
    CONSTITUTIONAL_MUTATION_FORBIDDEN_ERR, DEK_SHREDDED_ERR, E2EE_MAC_MISMATCH_ERR,
    EncryptedPayloadEnvelope, LOCAL_ONLY_EGRESS_FORBIDDEN, LocalDekKeyring, RelayApplyOutcome,
    RelayEventKind, RelayEventPayload, RelayEventSignature, RelaySyncEvent,
    apply_relay_event_to_engine, apply_relay_event_to_engine_at_with_policy,
    apply_relay_event_to_engine_with_policy, build_redacted_tombstone_event,
    canonical_relay_signing_payload, evaluate_relay_event_verdict, export_shareable_event_from_node,
    sign_relay_event_veto_ssh_keygen, verify_relay_event_signatures_partitioned,
};
pub use retrieval::{
    MAX_GRAPH_DEGREE, QUERY_LRU_CAPACITY, QueryLruCache, RRF_K, RecallNodeHit, RecallRequest,
    RecallResponse, RevokedDecisionHit, execute_hybrid_recall, execute_hybrid_recall_for_paths,
    execute_hybrid_recall_with_path_scope, execute_hybrid_recall_with_path_scope_budgeted,
    execute_hybrid_recall_with_path_scope_budgeted_and_head, fts5_joined_search,
    rrf_fuse_ranked_lists, sanitize_fts5_query,
};
pub use rule_packs::{
    BuiltinRulePackSummary, InstalledPackArtifact, MAX_PACK_RECEIPT_BYTES, MAX_RULE_PACK_ADRS,
    MAX_RULE_PACK_BYTES, MAX_RULE_PACK_CRITIC_PACKS, MAX_RULE_PACK_RULES, MAX_RULE_PACK_TAG_LEN,
    MAX_RULE_PACK_TAGS, MAX_RULE_PACK_VERSION_LEN, PACK_ADR_SOURCE_PREFIX, PackAdrEntry,
    PackAstFixture, PackAstRule, PackInstallReceipt, PackUninstallReport, RULE_PACK_SCHEMA_VERSION,
    RULE_PACK_SCHEMA_VERSION_V1, RULE_PACK_SOURCE_BUILTIN, RULE_PACK_SOURCE_EXTERNAL,
    RuleEvalSummary, RulePackError, RulePackInstallOptions, RulePackManifest, RulePackVerifyReport,
    builtin_rule_pack_summaries, canonical_pack_digest, canonical_pack_signing_payload,
    collect_pack_on_disk_rule_ids_nofollow, get_builtin_rule_pack,
    install_rule_pack_provisional_with_options, install_rule_pack_v1_1_nofollow,
    is_safe_leaf_filename, is_valid_builtin_pack_slug, is_valid_pack_id, is_valid_pack_tag,
    is_valid_pack_version, is_valid_rule_slug, list_installed_pack_receipts_nofollow,
    load_rule_pack_nofollow, pack_receipt_path, parse_rule_pack_manifest_str,
    sign_rule_pack_ssh_keygen, uninstall_rule_pack_nofollow, verify_rule_pack,
    verify_rule_pack_str_with_policy, verify_rule_pack_with_policy,
};
#[cfg(test)]
pub use rule_packs::sign_rule_pack_test_ring;
pub use sarif::{
    CORTEX_INFORMATION_URI, CORTEX_SARIF_FINGERPRINT_KEY, CUSTOM_TIER2A_AUDIT_SARIF_RULE_ID,
    MAX_SARIF_SHORT_DESCRIPTION_CHARS, MOVED_SYMBOL_SARIF_RULE_ID, SARIF_SCHEMA_URI,
    SARIF_VERSION, SarifArtifactLocation, SarifCodeFlow, SarifDriver, SarifLocation, SarifLog,
    SarifMessage, SarifMultiformatMessage, SarifPhysicalLocation, SarifRegion,
    SarifReportingConfiguration, SarifReportingDescriptor, SarifResult, SarifRuleMetadata,
    SarifRun, SarifThreadFlow, SarifThreadFlowLocation, SarifTool, build_combined_sarif_log,
    build_combined_sarif_log_with_audit, build_combined_sarif_log_with_metadata,
    build_tier1_sarif_log, build_tier1_sarif_log_with_audit, build_tier2_sarif_log,
    collect_tier1_sarif_rule_metadata, collect_tier2_sarif_rule_metadata,
    decode_sarif_artifact_uri_to_rel_path, is_non_violation_sarif_rule_id,
    normalize_sarif_artifact_uri, normalize_sarif_level, render_sarif_json_pretty,
    write_sarif_file_nofollow,
};
pub use schema::{
    CORTEX_CODE_SQLITE_DDL, CORTEX_SCHEMA_USER_VERSION, CORTEX_SCHEMA_VERSION, CORTEX_SQLITE_DDL,
    CONNECTION_INIT_PRAGMAS, CortexMeta, EdgeRecord, EdgeRelation, EpistemicStatus, HitlAction,
    NewEdge, NewNode, NodeRecord, NodeType, Reversibility, ScipOccurrence, ScipRelationship,
    ScipSymbol, Sensitivity, StageStatus,
};
pub use schema_v5::{
    MAX_RELATED_RULE_CANDIDATES, MIGRATION_005_ADD_RELATED_CANDIDATES_JSON_SQL,
    MIGRATION_005_ADD_SUPERSEDES_UID_SQL, MIGRATION_005_GUARD_VERIFIED_HITL_TRIGGER_DDL,
    SHADOW_CORROBORATION_COSINE_THRESHOLD, SHADOW_MAX_ROWS_PER_NAMESPACE,
    SHADOW_PROMOTE_HIT_THRESHOLD, SHADOW_RULE_CANDIDATES_DDL, SHADOW_TTL_DAYS,
};
pub use scip_assertion::{
    MAX_SCIP_ASSERTION_HOPS, ScipAssertionReport, ScipAssertionViolation,
    ScipAssertionViolationKind, ScipCallGraph, ScipEntrypointSelector, ScipGraphEdge,
    ScipGraphNode, ScipGraphOccurrence, ScipHopStep, ScipPathAssertionRule, ScipSymbolSelector,
    evaluate_scip_assertions_diff, evaluate_scip_assertions_diff_with_changed_files,
    evaluate_scip_assertions_single_graph, load_scip_assertions_from_dir_nofollow,
    load_scip_assertions_from_yaml_str, scip_symbol_matches_glob,
};
pub use scip_cache::{
    MAX_SCIP_LOCKFILE_BYTES, SCIP_CACHE_HIGH_WATERMARK_BYTES, SCIP_CACHE_TARGET_BYTES,
    SCIP_DEBOUNCE_WINDOW, SCIP_INDEX_TIMEOUT_SECS, SCIP_LOCKFILE_DIGEST_DOMAIN,
    SCIP_RAM_16GIB_BYTES, ScipCachePruneReport, ScipWorkspaceCachePaths, TRACKED_LOCKFILES,
    check_lockfiles_changed, compute_workspace_lockfile_digest, compute_workspace_scip_hash,
    ensure_workspace_scip_cache_dirs, prune_scip_cache_with_limits, record_cached_lockfiles_digest,
    resolve_workspace_scip_cache_paths, scan_directory_bytes, select_scip_node_options,
};
pub use scip_ingest::{
    MAX_SCIP_INDEX_BYTES, SCIP_EXTERNAL_FILE_SENTINEL, SCIP_ROLE_DEFINITION, SCIP_ROLE_IMPORT,
    SCIP_ROLE_READ_ACCESS, ScipExplicitRelationship, ScipIngestError, ScipIngestSummary,
    ScipNeighborHit, ScipParsedDocument, ScipParsedIndex, ScipParsedOccurrence, ScipParsedSymbol,
    ScipProtoRelationship, decode_scip_index_protobuf, parse_scip_json_index,
    query_one_hop_neighbors_for_files,
};
pub use db::code_search::{
    search_code_symbols_for_paths, search_code_symbols_for_paths_pooled,
    search_code_symbols_for_paths_pooled_budgeted,
};
pub use db::code_search_store::{SqliteDeadlineGuard, is_sqlite_interrupted};
pub use db::code_search_paths::{resolve_unambiguous_scip_paths_for_pool, resolve_unambiguous_scip_paths_for_query};
pub type CodeSymbolHit = CodeContextSymbolHit;
pub use scip_prune::{
    effective_repo_scip_ceiling, format_compact_scip_relations, format_socratic_code_anchor,
    is_noisy_stdlib_external_relation, is_sensitive_scip_document_path,
    resolve_effective_scip_sensitivity, strip_scip_symbol_prefix, truncate_doc_summary_utf8,
};
#[cfg(any(test, feature = "test-support"))]
pub use scip_ingest::encode_scip_index_protobuf;
pub use sha256_verify::{
    Sha256Hasher, read_file_verified_sha256_nofollow, sha256_file_hex_nofollow,
    verify_file_sha256_nofollow,
};
pub use sp_proto::{
    MAX_SENTENCEPIECE_MODEL_BYTES, SP_PIECE_TYPE_BYTE, SP_PIECE_TYPE_CONTROL,
    SP_PIECE_TYPE_NORMAL, SP_PIECE_TYPE_UNKNOWN, SP_PIECE_TYPE_UNUSED,
    SP_PIECE_TYPE_USER_DEFINED, SpPieceEntry, decode_sentencepiece_model_proto,
    encode_sentencepiece_model_proto,
};
pub use tensor::{
    DeterministicEmbedder, E5_HIDDEN_SIZE, E5_MAX_LENGTH, E5_VOCAB_SIZE, Embedder, EncodedSequence,
    MODEL_ID_CANDLE_F16, MODEL_ID_DETERMINISTIC, MODEL_ID_ORT_QINT8, MODEL_ID_PREAD_TABLE,
    MODEL_ID_TRACT_QINT8, PreadEmbeddingTable, QuantFormat, SpFairseqTokenizer, XLMR_BOS_TOKEN_ID,
    XLMR_EOS_TOKEN_ID, XLMR_PAD_TOKEN_ID, XLMR_UNK_TOKEN_ID, active_quant_profile_id,
    attention_masked_mean_pool, cosine_similarity, format_e5_passage, format_e5_query,
    l2_normalize_in_place, sp_to_xlmr_token_id,
};
#[cfg(any(test, feature = "test-support"))]
pub use tensor::{HfXlmrReferenceTokenizer, QuantParityEngine, TargetQuantBackend};
pub use ugate::{
    CanonicalUnitParam, DECISION_HEAD_INPUT_DIM, DECISION_HEAD_MLP_HIDDEN,
    DECISION_HEAD_NUM_CLASSES, DecisionHead, DecisionHeadModel, DecisionHeadScore, IngestOrigin,
    IntentClass, PROTOTYPE_LOGIT_SCALE_DEFAULT, PrefilterOutcome, T_MARGIN_DEFAULT, T_RULE_DEFAULT,
    UGATE_V2_CONFLICT_THRESHOLD, UGATE_V2_NEAR_VERBATIM_THRESHOLD, UGateCandidateMatch,
    UGateV2Decision, V2_ALPHA_BOOTSTRAP_PROTOTYPES, calibrate_embedder_similarity,
    count_prefilter_surviving_sentences, exact_dedup_hash, extract_canonical_unit_params,
    is_ingestible_transcript_turn, is_user_transcript_turn, normalize_e5_anisotropic_cosine,
    prefilter_sentence, provisional_sentence_dedup_hash, route_ugate_v2,
    split_sentences_for_ingest, strip_structural_non_prose, unit_params_conflict,
};
pub use util::{
    is_http_tchar, next_monotonic_iso, normalize_unicode_lower, strip_file_uri_prefix,
    truncate_utf8_bytes, truncate_utf8_bytes_ellipsis, truncate_utf8_word_boundary,
    write_canonical_json_bytes,
};
pub use xml_safe::{generate_csprng_nonce_hex, xml_escape};

use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Canonical product & binary SemVer SSOT derived directly from `[workspace.package] version`
/// in root `Cargo.toml` (`Axis 1`), intentionally decoupled from [`CORTEX_SCHEMA_VERSION`]
/// (`"3.3.0-FINAL"`, `Axis 2` storage & wire schema contract).
pub const CORTEX_VERSION: &str = env!("CARGO_PKG_VERSION");

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

fn sanitize_stderr_label(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_control()
                || matches!(
                    c,
                    '\u{061C}'
                        | '\u{200E}'..='\u{200F}'
                        | '\u{2028}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                )
            {
                '?'
            } else {
                c
            }
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UGateIngestOutcome {
    pub sentence: String,
    pub decision: UGateV2Decision,
    /// Set when `EscalateConflict` or cross-session `ShadowStage` corroboration stages a Tier-1 `PROVISIONAL` node.
    pub staged_node_uid: Option<String>,
    /// Set when `EscalateConflict` or cross-session `ShadowStage` corroboration creates a Tier-1 `PENDING` HITL mutation.
    pub hitl_mutation_id: Option<String>,
    /// Set when `ShadowStage` evaluates Tier-2 `shadow_rule_candidates`.
    pub shadow_outcome: Option<ShadowUpsertOutcome>,
    /// Set when a non-retryable per-sentence staging constraint failure is isolated so transcript
    /// ingestion can continue advancing the watermark for subsequent sentences.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_error: Option<String>,
    /// Number of active `shadow_rule_candidates` rows skipped during Q8 cosine matching due to
    /// embedding dimension mismatch against the active embedder.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub shadow_q8_decode_skips: usize,
}

/// High-level crash-consistent hybrid memory & Exocortex engine uniting `cortex.sqlite`,
/// optional `cortex_code.sqlite`, `ArcSwap<ActiveSnapshot>` RCU, `QueryLruCache`, `Embedder`,
/// `ArcSwap<DecisionHead>`, and `ArcSwap<Constitution>`.
pub struct CortexEngine {
    cortex_pool: SqlitePool,
    code_pool: Option<SqlitePool>,
    rcu: Arc<RcuIndex>,
    embedder: Arc<dyn Embedder>,
    decision_head: ArcSwap<DecisionHead>,
    cache: QueryLruCache,
    constitution: ArcSwap<Constitution>,
    snapshot_path: Option<PathBuf>,
    snapshot_mac_key: Option<[u8; 32]>,
    shadow_buffer_purged_on_model_change: usize,
}

impl CortexEngine {
    /// Open a persistent file-backed `CortexEngine`, performing keyed `snapshot.bin` verification,
    /// automatic `O_NOFOLLOW` `PreadTableEmbedder` (`word_embeddings.bin` + `tokenizer.model`)
    /// resolution with `DeterministicEmbedder` fallback, and global `wal_seq` forward recovery.
    pub fn open(
        cortex_db_path: &Path,
        code_db_path: Option<&Path>,
        snapshot_path: Option<&Path>,
        snapshot_key_path: Option<&Path>,
        pool_size: usize,
    ) -> anyhow::Result<Self> {
        let embedder = resolve_default_embedder_for_db_path(cortex_db_path);
        Self::open_with_embedder(
            cortex_db_path,
            code_db_path,
            snapshot_path,
            snapshot_key_path,
            pool_size,
            embedder,
        )
    }

    pub fn open_with_embedder(
        cortex_db_path: &Path,
        code_db_path: Option<&Path>,
        snapshot_path: Option<&Path>,
        snapshot_key_path: Option<&Path>,
        pool_size: usize,
        embedder: Arc<dyn Embedder>,
    ) -> anyhow::Result<Self> {
        let cortex_pool = SqlitePool::open_cortex(cortex_db_path, pool_size)?;
        let code_pool = match code_db_path {
            Some(p) => Some(SqlitePool::open_code(p, pool_size)?),
            None => None,
        };
        let mac_key = match snapshot_key_path {
            Some(kp) => Some(load_or_create_snapshot_key(kp)?),
            None => None,
        };

        let (rcu, shadow_buffer_purged_on_model_change) = {
            let conn = cortex_pool.acquire()?;
            let active_model_id = embedder.model_id();
            let meta = db::read_cortex_meta(&conn)?;
            let meta_mismatch = meta.model_id != active_model_id;

            let snap_exists = snapshot_path.is_some_and(Path::exists);
            let snapshot_mismatch = match (snapshot_path, mac_key.as_ref()) {
                (Some(path), Some(key)) if snap_exists => {
                    match read_verified_snapshot_model_id(path, key) {
                        Ok(snap_model_id) => snap_model_id != active_model_id,
                        Err(_) => true,
                    }
                }
                _ => false,
            };

            let mut purged = 0usize;
            if meta_mismatch || snapshot_mismatch {
                // Reject any stale snapshot cleanly and re-embed all active nodes from `cortex.sqlite`
                // using the active embedder so vector spaces are never silently mixed (`H14`, `ADR-0006`).
                let rebuilt = recover_rcu_index_from_wal(&conn, embedder.as_ref(), None, None)?;
                if meta_mismatch {
                    conn.execute_batch("BEGIN IMMEDIATE;")?;
                    let tx_res = (|| -> rusqlite::Result<(usize, String)> {
                        // Re-read `cortex_meta.model_id` inside `BEGIN IMMEDIATE` so concurrent
                        // openers racing on a model upgrade never wipe freshly staged rows written
                        // under the new neural model.
                        let live_model_id: String = conn.query_row(
                            "SELECT model_id FROM cortex_meta WHERE id = 1",
                            [],
                            |r| r.get(0),
                        )?;
                        if live_model_id == active_model_id {
                            return Ok((0, live_model_id));
                        }
                        let deleted = if embedder.is_neural_e5() {
                            conn.execute("DELETE FROM shadow_rule_candidates", [])?
                        } else {
                            0
                        };
                        conn.execute(
                            "UPDATE cortex_meta SET model_id = ?1 WHERE id = 1",
                            rusqlite::params![active_model_id],
                        )?;
                        Ok((deleted, live_model_id))
                    })();
                    match tx_res {
                        Ok((deleted, prev_model_id)) => {
                            if let Err(err) = conn.execute_batch("COMMIT;") {
                                let _ = conn.execute_batch("ROLLBACK;");
                                return Err(err.into());
                            }
                            purged = deleted;
                            if purged > 0 {
                                eprintln!(
                                    "cortex-core: purged {purged} shadow_rule_candidates row(s) after neural model_id change ({} -> {})",
                                    sanitize_stderr_label(&prev_model_id),
                                    sanitize_stderr_label(active_model_id),
                                );
                            }
                        }
                        Err(err) => {
                            let _ = conn.execute_batch("ROLLBACK;");
                            return Err(err.into());
                        }
                    }
                }
                if let (Some(path), Some(key)) = (snapshot_path, mac_key.as_ref()) {
                    let rebuilt_snap = rebuilt.load_snapshot();
                    if snap_exists || rebuilt_snap.active_node_count() > 0 {
                        write_verified_snapshot(path, key, &rebuilt_snap)?;
                    }
                }
                (rebuilt, purged)
            } else {
                (
                    recover_rcu_index_from_wal(&conn, embedder.as_ref(), snapshot_path, mac_key.as_ref())?,
                    0,
                )
            }
        };

        Ok(Self {
            cortex_pool,
            code_pool,
            rcu: Arc::new(rcu),
            embedder,
            decision_head: ArcSwap::from_pointee(DecisionHead::default()),
            cache: QueryLruCache::default(),
            constitution: ArcSwap::from_pointee(Constitution::default_profile()),
            snapshot_path: snapshot_path.map(Path::to_path_buf),
            snapshot_mac_key: mac_key,
            shadow_buffer_purged_on_model_change,
        })
    }

    /// Open an isolated in-memory `CortexEngine` (with both `cortex.sqlite` and `cortex_code.sqlite` pools).
    pub fn open_in_memory() -> rusqlite::Result<Self> {
        Self::open_in_memory_with_embedder(Arc::new(DeterministicEmbedder::default()))
    }

    /// Open an isolated in-memory `CortexEngine` backed by a custom [`Embedder`] (e.g. neural E5 or mock).
    pub fn open_in_memory_with_embedder(embedder: Arc<dyn Embedder>) -> rusqlite::Result<Self> {
        let cortex_pool = SqlitePool::open_cortex_in_memory(4)?;
        let code_pool = Some(SqlitePool::open_code_in_memory(4)?);
        let rcu = {
            let conn = cortex_pool.acquire()?;
            conn.execute(
                "UPDATE cortex_meta SET model_id = ?1 WHERE id = 1",
                rusqlite::params![embedder.model_id()],
            )?;
            recover_rcu_index_from_wal(&conn, embedder.as_ref(), None, None)?
        };
        Ok(Self {
            cortex_pool,
            code_pool,
            rcu: Arc::new(rcu),
            embedder,
            decision_head: ArcSwap::from_pointee(DecisionHead::default()),
            cache: QueryLruCache::default(),
            constitution: ArcSwap::from_pointee(Constitution::default_profile()),
            snapshot_path: None,
            snapshot_mac_key: None,
            shadow_buffer_purged_on_model_change: 0,
        })
    }

    /// Number of `shadow_rule_candidates` rows atomically purged on open because a neural embedder
    /// encountered a `cortex_meta.model_id` change (preventing cross-model Q8 cosine mixing).
    #[inline]
    pub fn shadow_buffer_purged_on_model_change(&self) -> usize {
        self.shadow_buffer_purged_on_model_change
    }

    pub fn cortex_pool(&self) -> &SqlitePool {
        &self.cortex_pool
    }

    pub fn code_pool(&self) -> Option<&SqlitePool> {
        self.code_pool.as_ref()
    }

    pub fn rcu(&self) -> &Arc<RcuIndex> {
        &self.rcu
    }

    pub fn embedder(&self) -> &Arc<dyn Embedder> {
        &self.embedder
    }

    #[inline]
    pub fn decision_head(&self) -> Arc<DecisionHead> {
        self.decision_head.load_full()
    }

    pub fn set_decision_head(&self, head: DecisionHead) {
        self.decision_head.store(Arc::new(head));
        self.cache.clear_recall_responses();
    }

    pub fn cache(&self) -> &QueryLruCache {
        &self.cache
    }

    #[inline]
    pub fn constitution(&self) -> Arc<Constitution> {
        self.constitution.load_full()
    }

    pub fn set_constitution(&self, constitution: Constitution) {
        self.constitution.store(Arc::new(constitution));
    }

    /// Load `_genesis/constitution.yaml` from `workspace_root` (`< 50 KB`, missing-file clean default fallback).
    /// Returns `Ok(true)` if loaded from file, `Ok(false)` if clean default fallback was used.
    pub fn reload_constitution_from_workspace(&self, workspace_root: &Path) -> io::Result<bool> {
        let (loaded, from_disk) = Constitution::load_from_workspace(workspace_root)?;
        self.constitution.store(Arc::new(loaded));
        Ok(from_disk)
    }

    /// Seed/synchronize active `Constitution.axioms` (`AX-*`) into `cortex.sqlite` + `RcuIndex` (`AC-03.1`).
    pub fn sync_constitution_axioms(
        &self,
        namespace: &str,
        valid_from_iso: &str,
    ) -> rusqlite::Result<usize> {
        let c = self.constitution.load_full();
        sync_constitution_axioms_into_store(
            &self.cortex_pool,
            &self.rcu,
            self.embedder.as_ref(),
            namespace,
            &c,
            valid_from_iso,
        )
    }

    /// Insert a `PROVISIONAL` (or `origin_trace_id`-clamped) node into SQLite and synchronously
    /// publish to `DeltaOverlay`. Fails closed for `HUMAN_VERIFIED`/`CONSTITUTIONAL` nodes; use
    /// [`Self::insert_node_attested`] with an explicit [`ApprovalAttestation`].
    pub fn insert_node(&self, new_node: &NewNode) -> rusqlite::Result<NodeRecord> {
        self.insert_node_attested(new_node, &ApprovalAttestation::Provisional)
    }

    /// Insert a node into SQLite with an explicit typed [`ApprovalAttestation`] and synchronously
    /// publish to `DeltaOverlay` (excluding `PROVISIONAL`).
    pub fn insert_node_attested(
        &self,
        new_node: &NewNode,
        attestation: &ApprovalAttestation,
    ) -> rusqlite::Result<NodeRecord> {
        let conn = self.cortex_pool.acquire()?;
        let rec = if new_node.model_id.is_none() {
            let mut stamped = new_node.clone();
            stamped.model_id = Some(self.embedder.model_id().to_string());
            db::insert_node_attested(&conn, &stamped, attestation)?
        } else {
            db::insert_node_attested(&conn, new_node, attestation)?
        };
        let indexed = IndexedNode::from_record(&rec);
        let vec = if indexed.is_live_recallable() {
            self.embedder.embed_passage(&rec.title, &rec.body)
        } else {
            Vec::new()
        };
        self.rcu.upsert_node(Some(&conn), indexed, vec, &rec.updated_at)?;
        Ok(rec)
    }

    /// Approve a HITL mutation and deprecate `(namespace, uid)` atomically, immediately tombstoning
    /// strictly that namespace's node across SQLite and `RcuIndex` (`C4`, `#15`, `#67`).
    pub fn deprecate_node_with_approval_in_namespace(
        &self,
        mutation_id: &str,
        namespace: &str,
        uid: &str,
        actor: &str,
        reason: &str,
        timestamp: &str,
    ) -> rusqlite::Result<NodeRecord> {
        let mut conn = self.cortex_pool.acquire()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let existing = db::get_node_by_namespace_and_uid(&tx, namespace, uid)?
            .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
        if matches!(
            existing.epistemic_status,
            EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional
        ) {
            db::request_hitl_mutation_for_namespace(
                &tx, mutation_id, &existing.namespace, uid, existing.rev_seq,
                HitlAction::Deprecate, actor, reason, timestamp,
            )?;
            db::approve_hitl_mutation(&tx, mutation_id, timestamp)?;
        }
        let updated = db::nodes::deprecate_node_in_namespace(&tx, &existing.namespace, uid, timestamp, reason)?;
        tx.commit()?;
        self.rcu.mark_deprecated_in_namespace(
            Some(&conn), &updated.namespace, &updated.uid, updated.rowid_id,
            updated.wal_seq.max(0) as u64, timestamp,
        )?;
        Ok(updated)
    }

    /// Approve a HITL mutation and deprecate a uniquely owned node atomically (`#15`, `#67`).
    pub fn deprecate_node_with_approval(
        &self,
        mutation_id: &str,
        uid: &str,
        actor: &str,
        reason: &str,
        timestamp: &str,
    ) -> rusqlite::Result<NodeRecord> {
        let conn = self.cortex_pool.acquire()?;
        let mut stmt = conn.prepare("SELECT namespace FROM nodes WHERE uid = ?1 ORDER BY rowid_id ASC LIMIT 2")?;
        let namespaces: Vec<String> = stmt.query_map(rusqlite::params![uid], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        drop(stmt);
        drop(conn);
        let ns = match namespaces.len() {
            0 => return Err(rusqlite::Error::QueryReturnedNoRows),
            1 => namespaces.into_iter().next().unwrap(),
            _ => {
                return Err(rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT_TRIGGER),
                    Some(format!("AMBIGUOUS_UID_NAMESPACE_REQUIRED: uid '{uid}' exists in multiple namespaces")),
                ));
            }
        };
        self.deprecate_node_with_approval_in_namespace(mutation_id, &ns, uid, actor, reason, timestamp)
    }

    pub fn insert_edge(&self, new_edge: &NewEdge) -> rusqlite::Result<EdgeRecord> {
        let conn = self.cortex_pool.acquire()?;
        let rec = db::insert_edge(&conn, new_edge)?;
        self.rcu.apply_edge_mutation(&rec);
        Ok(rec)
    }

    pub fn compact(&self) -> rusqlite::Result<bool> {
        let conn = self.cortex_pool.acquire()?;
        self.rcu.compact(Some(&conn))
    }

    pub fn persist_snapshot(&self) -> io::Result<()> {
        let (Some(path), Some(key)) = (&self.snapshot_path, &self.snapshot_mac_key) else {
            return Ok(());
        };
        let snap = self.rcu.load_snapshot();
        write_snapshot_atomic(path, key, &snap)
    }

    pub fn active_node_count(&self, namespace: &str) -> usize {
        self.rcu.load_snapshot().active_node_count_for_namespace(namespace)
    }

    pub fn recall_context(&self, req: &RecallRequest<'_>) -> rusqlite::Result<RecallResponse> {
        self.recall_context_for_paths(req, &[])
    }

    pub fn recall_context_for_paths(
        &self,
        req: &RecallRequest<'_>,
        active_paths: &[String],
    ) -> rusqlite::Result<RecallResponse> {
        let head = self.decision_head.load_full();
        execute_hybrid_recall_with_path_scope_budgeted_and_head(
            &self.cortex_pool,
            self.code_pool.as_ref(),
            None,
            None,
            &self.rcu,
            self.embedder.as_ref(),
            Some(head.as_ref()),
            &self.cache,
            req,
            active_paths,
            crate::path_globs::PathGlobScopeMode::StrictFilter,
        )
    }

    /// Execute `recall_context` and wrap the result in a `128-bit` CSPRNG `<cortex_context_<nonce>>`
    /// XML boundary with full `& < > " '` escaping.
    pub fn recall_context_xml(
        &self,
        req: &RecallRequest<'_>,
    ) -> rusqlite::Result<(RecallResponse, String)> {
        let resp = self.recall_context(req)?;
        let nonce = generate_csprng_nonce_hex().map_err(|e| {
            rusqlite::Error::ToSqlConversionFailure(Box::new(e))
        })?;
        let xml = resp.to_xml_envelope(&nonce);
        Ok((resp, xml))
    }

    // ========================================================================
    // Sprint 2 (`EP-02` & `EP-03`) High-Level `.md` Sync & Exocortex API
    // (`ingest_ugate_sentence` / `ingest_ugate_text_block` live in `ugate::ingest`)
    // ========================================================================

    fn sibling_events_db_path(&self) -> Option<PathBuf> {
        let conn = self.cortex_pool.acquire().ok()?;
        let mut stmt = conn.prepare("PRAGMA database_list;").ok()?;
        let mut rows = stmt.query([]).ok()?;
        while let Ok(Some(row)) = rows.next() {
            if row.get::<_, String>(1).unwrap_or_default() == "main" {
                let file_path: String = row.get(2).unwrap_or_default();
                let trimmed = file_path.trim();
                if !trimmed.is_empty() {
                    return Path::new(trimmed).parent().map(|p| p.join("events.sqlite"));
                }
            }
        }
        None
    }

    /// Dirty-buffer safe read-only `.md` file sync with PR frontmatter quarantine (`AC-02.3`, `M7`).
    pub fn sync_markdown_file(
        &self,
        md_path: &Path,
        namespace: &str,
        now_iso: &str,
    ) -> anyhow::Result<MdSyncResult> {
        let audit_path = self.sibling_events_db_path();
        self.sync_markdown_file_with_audit(md_path, namespace, now_iso, audit_path.as_deref())
    }

    /// Audit-enabled `.md` file sync appending `audit_ledger` entries on atomic downgrade/veto (`H8`).
    pub fn sync_markdown_file_with_audit(
        &self,
        md_path: &Path,
        namespace: &str,
        now_iso: &str,
        audit_ledger_path: Option<&Path>,
    ) -> anyhow::Result<MdSyncResult> {
        let c = self.constitution.load_full();
        sync_markdown_file_readonly_with_audit(
            md_path, namespace, &c, &self.cortex_pool, &self.rcu, self.embedder.as_ref(), now_iso, audit_ledger_path,
        )
    }

    /// Dirty-buffer safe read-only directory scan for `.md` ADRs (`AC-02.3`, `M7`).
    pub fn sync_markdown_dir(
        &self,
        dir_path: &Path,
        namespace: &str,
        now_iso: &str,
    ) -> anyhow::Result<Vec<MdSyncResult>> {
        let c = self.constitution.load_full();
        let audit_path = self.sibling_events_db_path();
        sync_markdown_dir_readonly_with_audit(
            dir_path, namespace, &c, &self.cortex_pool, &self.rcu, self.embedder.as_ref(), now_iso, audit_path.as_deref(),
        )
    }

    /// `cortex_steelman_challenge` (`AC-03.2`).
    pub fn steelman_challenge(
        &self,
        req: &SteelmanRequest<'_>,
    ) -> rusqlite::Result<SteelmanChallengeResponse> {
        let c = self.constitution.load_full();
        let head = self.decision_head.load_full();
        exocortex_cognitive::execute_steelman_challenge_for_paths_with_head(
            &self.cortex_pool, self.code_pool.as_ref(), &self.rcu, self.embedder.as_ref(),
            Some(head.as_ref()), &self.cache, &c, req, &[],
        )
    }

    /// `cortex_teach_rule` (`AC-03.2`, `ADR-0009` §4): rejects `origin_trace_id.is_some()`, scans
    /// top-3 verified rules via `RcuIndex`, and stages `PROVISIONAL` + `local_only` with zero outbox writes.
    pub fn teach_rule(&self, req: &TeachRuleRequest<'_>) -> Result<TeachRuleResult, TeachRuleError> {
        self.teach_rule_with_options(req, &TeachRuleOptions::default())
    }

    /// `cortex_teach_rule` with optional Schema v5 `supersedes_uid` and `polarity_hint`,
    /// inheriting the loaded constitution's `review_horizon_days` (`DF-314-30`).
    pub fn teach_rule_with_options(
        &self, req: &TeachRuleRequest<'_>, opts: &TeachRuleOptions<'_>,
    ) -> Result<TeachRuleResult, TeachRuleError> {
        let c = self.constitution.load_full();
        let ctx = TeachRuleContext {
            egress_mode: "strictly_local",
            review_horizon_days: Some(c.effective_review_horizon_days()),
        };
        execute_teach_rule_with_context(&self.cortex_pool, &self.rcu, Some(self.embedder.as_ref()), req, opts, &ctx)
    }

    /// `cortex_teach_rule` with explicit egress and review-horizon context (`DF-314-30`).
    pub fn teach_rule_with_context(
        &self, req: &TeachRuleRequest<'_>, opts: &TeachRuleOptions<'_>, ctx: &TeachRuleContext<'_>,
    ) -> Result<TeachRuleResult, TeachRuleError> {
        let effective_horizon = ctx
            .review_horizon_days
            .filter(|&d| d > 0)
            .unwrap_or_else(|| self.constitution.load_full().effective_review_horizon_days());
        let effective_ctx = TeachRuleContext {
            egress_mode: ctx.egress_mode,
            review_horizon_days: Some(effective_horizon),
        };
        execute_teach_rule_with_context(&self.cortex_pool, &self.rcu, Some(self.embedder.as_ref()), req, opts, &effective_ctx)
    }

    /// `cortex approve`: promotes a staged `PROMOTE_TEACH_RULE` node to `HUMAN_VERIFIED` (+ atomic `SUPERSEDES`).
    pub fn approve_teach_rule(&self, mutation_id: &str, now_iso: &str, reason: &str) -> rusqlite::Result<NodeRecord> {
        execute_approve_teach_rule(&self.cortex_pool, &self.rcu, self.embedder.as_ref(), mutation_id, now_iso, reason)
    }

    /// `cortex approve [--supersede <UID>]`: unified atomic `SUPERSEDES` promotion with verified attestation.
    #[allow(clippy::too_many_arguments)]
    pub fn approve_teach_rule_with_options(
        &self, namespace: &str, mutation_id: &str, supersedes_override: Option<&str>,
        target_sensitivity: Option<Sensitivity>, attestation: Option<&ApprovalAttestation>,
        now_iso: &str, reason: &str,
    ) -> rusqlite::Result<PromoteTeachRuleOutcome> {
        execute_approve_teach_rule_with_options(
            &self.cortex_pool, &self.rcu, self.embedder.as_ref(),
            namespace, mutation_id, supersedes_override, target_sensitivity, attestation, now_iso, reason,
        )
    }

    /// `cortex decide`: writes `HUMAN_VERIFIED` directly from local CLI (`AC-03.2`) with an
    /// explicit verified [`ApprovalAttestation`].
    pub fn human_decide_attested(
        &self,
        req: &HumanDecideRequest<'_>,
        attestation: &ApprovalAttestation,
    ) -> rusqlite::Result<NodeRecord> {
        execute_human_decide_attested(
            &self.cortex_pool,
            &self.rcu,
            self.embedder.as_ref(),
            req,
            attestation,
        )
    }

    /// Legacy unattested `human_decide` wrapper (fails closed with `APPROVAL_ATTESTATION_REQUIRED`).
    pub fn human_decide(&self, req: &HumanDecideRequest<'_>) -> rusqlite::Result<NodeRecord> {
        execute_human_decide(&self.cortex_pool, &self.rcu, self.embedder.as_ref(), req)
    }

    /// `cortex_socratic_explain` (`AC-03.3`, `DF-314-25`): grounded ZPD analogy bridging `mastery`,
    /// `active_growth`, workspace ADRs, neural axioms, and `code_db`.
    pub fn socratic_explain(
        &self,
        req: &SocraticExplainRequest<'_>,
    ) -> rusqlite::Result<SocraticExplainResponse> {
        let c = self.constitution.load_full();
        let head = self.decision_head.load_full();
        exocortex_socratic::execute_socratic_explain_grounded_with_head(
            Some(&self.cortex_pool), self.code_pool.as_ref(), Some(&self.rcu),
            Some(self.embedder.as_ref()), Some(head.as_ref()), Some(&self.cache), &c, req,
        )
    }

    /// `cortex_steelman_challenge` enriched with up to `<= 2` routed `.cortex-pack` cartridges (`AC-04.1`, `ADR-0003`).
    pub fn steelman_challenge_with_packs(
        &self,
        req: &SteelmanRequest<'_>,
        packs: &[CortexPack],
        changed_files: &[String],
    ) -> rusqlite::Result<SteelmanChallengeResponse> {
        let c = self.constitution.load_full();
        let head = self.decision_head.load_full();
        let mut resp = exocortex_cognitive::execute_steelman_challenge_for_paths_with_head(
            &self.cortex_pool, None, &self.rcu, self.embedder.as_ref(),
            Some(head.as_ref()), &self.cache, &c, req, changed_files,
        )?;
        enrich_steelman_with_packs_scoped(
            &mut resp,
            packs,
            self.code_pool.as_ref(),
            &c,
            changed_files,
            req.namespace,
            req.egress_mode,
        )?;
        Ok(resp)
    }

    /// Ingest a binary `index.scip` protobuf byte buffer scoped to `namespace` + `sensitivity` (`#11`).
    pub fn ingest_scip_protobuf_for_namespace(
        &self,
        namespace: &str,
        sensitivity: Sensitivity,
        bytes: &[u8],
        commit_sha: &str,
        indexed_at: &str,
    ) -> Result<ScipIngestSummary, ScipIngestError> {
        let pool = self.code_pool.as_ref().ok_or_else(|| {
            ScipIngestError::Io(io::Error::new(
                io::ErrorKind::NotConnected,
                "cortex_code.sqlite pool is not configured on CortexEngine",
            ))
        })?;
        let conn = pool.acquire()?;
        scip_ingest::ingest_scip_protobuf_bytes_for_namespace(
            &conn,
            namespace,
            sensitivity,
            bytes,
            commit_sha,
            indexed_at,
        )
    }

    /// Ingest a binary `index.scip` protobuf byte buffer into `cortex_code.sqlite` (`AC-04.2`, `MF-V32-04`).
    pub fn ingest_scip_protobuf(
        &self,
        bytes: &[u8],
        commit_sha: &str,
        indexed_at: &str,
    ) -> Result<ScipIngestSummary, ScipIngestError> {
        self.ingest_scip_protobuf_for_namespace(
            "",
            Sensitivity::LocalOnly,
            bytes,
            commit_sha,
            indexed_at,
        )
    }

    /// Ingest a JSON SCIP fixture string scoped to `namespace` + `sensitivity` (`#11`).
    pub fn ingest_scip_json_for_namespace(
        &self,
        namespace: &str,
        sensitivity: Sensitivity,
        raw_json: &str,
        commit_sha: &str,
        indexed_at: &str,
    ) -> Result<ScipIngestSummary, ScipIngestError> {
        let pool = self.code_pool.as_ref().ok_or_else(|| {
            ScipIngestError::Io(io::Error::new(
                io::ErrorKind::NotConnected,
                "cortex_code.sqlite pool is not configured on CortexEngine",
            ))
        })?;
        let conn = pool.acquire()?;
        scip_ingest::ingest_scip_json_str_for_namespace(
            &conn,
            namespace,
            sensitivity,
            raw_json,
            commit_sha,
            indexed_at,
        )
    }

    /// Ingest a JSON SCIP fixture string into `cortex_code.sqlite` (`AC-04.2`).
    pub fn ingest_scip_json(
        &self,
        raw_json: &str,
        commit_sha: &str,
        indexed_at: &str,
    ) -> Result<ScipIngestSummary, ScipIngestError> {
        self.ingest_scip_json_for_namespace(
            "",
            Sensitivity::LocalOnly,
            raw_json,
            commit_sha,
            indexed_at,
        )
    }

    /// Read and ingest an `index.scip` or `.json` SCIP artifact via `O_RDONLY | O_NOFOLLOW`
    /// scoped to `namespace` + `sensitivity` (`#11`).
    pub fn ingest_scip_file_for_namespace(
        &self,
        namespace: &str,
        sensitivity: Sensitivity,
        scip_path: &Path,
        commit_sha: &str,
        indexed_at: &str,
    ) -> Result<ScipIngestSummary, ScipIngestError> {
        self.ingest_scip_file_for_namespace_with_prune(
            namespace,
            sensitivity,
            scip_path,
            commit_sha,
            indexed_at,
            false,
        )
    }

    /// Read and ingest an `index.scip` or `.json` SCIP artifact via `O_RDONLY | O_NOFOLLOW`
    /// scoped to `namespace` + `sensitivity`, optionally pruning absent files for full-snapshot
    /// workspace indexes (`prune_absent_files = true`).
    pub fn ingest_scip_file_for_namespace_with_prune(
        &self,
        namespace: &str,
        sensitivity: Sensitivity,
        path: &Path,
        commit_sha: &str,
        now_iso: &str,
        prune_absent_files: bool,
    ) -> Result<ScipIngestSummary, ScipIngestError> {
        let pool = self.code_pool.as_ref().ok_or_else(|| {
            ScipIngestError::Io(io::Error::new(
                io::ErrorKind::NotConnected,
                "cortex_code.sqlite pool is not configured on CortexEngine",
            ))
        })?;
        let conn = pool.acquire()?;
        scip_prune::ingest_scip_file_nofollow_for_namespace_with_prune(
            &conn,
            namespace,
            sensitivity,
            path,
            commit_sha,
            now_iso,
            prune_absent_files,
        )
    }

    /// Read and ingest an `index.scip` or `.json` SCIP artifact via `O_RDONLY | O_NOFOLLOW` (`AC-04.2`).
    pub fn ingest_scip_file(
        &self,
        scip_path: &Path,
        commit_sha: &str,
        indexed_at: &str,
    ) -> Result<ScipIngestSummary, ScipIngestError> {
        self.ingest_scip_file_for_namespace(
            "",
            Sensitivity::LocalOnly,
            scip_path,
            commit_sha,
            indexed_at,
        )
    }

    /// Query 1-hop incoming & outgoing SCIP neighbor files/symbols scoped to `namespace` and
    /// `egress_mode` (`#11`).
    pub fn query_scip_one_hop_neighbors_for_namespace(
        &self,
        namespace: &str,
        egress_mode: &str,
        changed_files: &[String],
        limit: usize,
    ) -> rusqlite::Result<Vec<ScipNeighborHit>> {
        let Some(pool) = self.code_pool.as_ref() else {
            return Ok(Vec::new());
        };
        let conn = pool.acquire()?;
        scip_ingest::query_one_hop_neighbors_for_files_scoped(
            &conn,
            namespace,
            egress_mode,
            changed_files,
            limit,
        )
    }

    /// Query 1-hop incoming & outgoing SCIP neighbor files/symbols for `changed_files` (`<= 15 ms`, `AC-04.1`).
    pub fn query_scip_one_hop_neighbors(
        &self,
        changed_files: &[String],
        limit: usize,
    ) -> rusqlite::Result<Vec<ScipNeighborHit>> {
        self.query_scip_one_hop_neighbors_for_namespace("", "strictly_local", changed_files, limit)
    }

    /// Execute the namespace- and egress-scoped `3-Hop` Chess Critic (`#11`, `AC-04.1`, `M14`).
    pub fn run_chess_critic_for_namespace_with_egress(
        &self,
        namespace: &str,
        egress_mode: &str,
        packs: &[CortexPack],
        changed_files: &[String],
        diff_text: Option<&str>,
        external_candidates: Vec<CriticFinding>,
    ) -> rusqlite::Result<CriticEvaluationReport> {
        let c = self.constitution.load_full();
        evaluate_chess_critic_scoped(ChessCriticContext {
            namespace,
            egress_mode,
            packs,
            code_pool: self.code_pool.as_ref(),
            constitution: &c,
            changed_files,
            diff_text,
            external_candidates,
        })
    }

    /// Execute the namespace-scoped `3-Hop` Chess Critic (`#11`, `AC-04.1`), defaulting fail-closed
    /// to `"cloud_llm"` egress. Prefer [`Self::run_chess_critic_for_namespace_with_egress`] when
    /// an explicit caller `egress_mode` is known.
    pub fn run_chess_critic_for_namespace(
        &self,
        namespace: &str,
        packs: &[CortexPack],
        changed_files: &[String],
        diff_text: Option<&str>,
        external_candidates: Vec<CriticFinding>,
    ) -> rusqlite::Result<CriticEvaluationReport> {
        self.run_chess_critic_for_namespace_with_egress(
            namespace,
            "cloud_llm",
            packs,
            changed_files,
            diff_text,
            external_candidates,
        )
    }

    /// Execute the `3-Hop` Chess Critic (`AC-04.1`) across `packs` (`<= 2` active cartridges)
    /// and apply the deterministic `MIN_CRITIC_CONFIDENCE = 0.75` post-filter.
    pub fn run_chess_critic(
        &self,
        packs: &[CortexPack],
        changed_files: &[String],
        diff_text: Option<&str>,
        external_candidates: Vec<CriticFinding>,
    ) -> rusqlite::Result<CriticEvaluationReport> {
        let c = self.constitution.load_full();
        evaluate_chess_critic(
            packs,
            self.code_pool.as_ref(),
            &c,
            changed_files,
            diff_text,
            external_candidates,
        )
    }

    /// Evaluate `Tier 2` `scip_path_assertion` rules against a specific `namespace` in `cortex_code.sqlite` (`#11`).
    pub fn evaluate_scip_assertions_on_code_db_for_namespace(
        &self,
        namespace: &str,
        rules: &[ScipPathAssertionRule],
        base_graph_opt: Option<&ScipCallGraph>,
        head_sources_opt: Option<&std::collections::BTreeMap<String, String>>,
    ) -> rusqlite::Result<ScipAssertionReport> {
        let Some(pool) = self.code_pool.as_ref() else {
            return Ok(ScipAssertionReport {
                rules_evaluated: rules.len(),
                entrypoints_checked: 0,
                head_violations: Vec::new(),
                base_preexisting_count: 0,
            });
        };
        let conn = pool.acquire()?;
        let head_graph = ScipCallGraph::from_code_db_for_namespace(&conn, namespace)?;
        Ok(evaluate_scip_assertions_diff(
            rules,
            base_graph_opt,
            &head_graph,
            None,
            head_sources_opt,
        ))
    }

    /// Evaluate `Tier 2` `scip_path_assertion` rules directly against `cortex_code.sqlite` (`AC-05.2`).
    pub fn evaluate_scip_assertions_on_code_db(
        &self,
        rules: &[ScipPathAssertionRule],
        base_graph_opt: Option<&ScipCallGraph>,
        head_sources_opt: Option<&std::collections::BTreeMap<String, String>>,
    ) -> rusqlite::Result<ScipAssertionReport> {
        self.evaluate_scip_assertions_on_code_db_for_namespace(
            "",
            rules,
            base_graph_opt,
            head_sources_opt,
        )
    }

    // ========================================================================
    // Sprint 5 (`EP-06`) Subagent Quarantine & Non-Self-Corroboration API
    // ========================================================================

    /// Stage a subagent candidate node (`origin_trace_id` non-empty) strictly as `PROVISIONAL` +
    /// `local_only`, keeping it excluded from live `ActiveSnapshot` / `DeltaOverlay` (`AC-06.1`).
    pub fn stage_subagent_candidate(
        &self,
        req: &SubagentCandidateRequest<'_>,
    ) -> Result<SubagentQuarantineOutcome, OrchestrateCoreError> {
        stage_subagent_provisional_candidate(self, req)
    }

    /// Promote a staged `PROVISIONAL` node to `HUMAN_VERIFIED` ONLY when `actor_origin_trace_id`
    /// is `None` (human/CLI operator), rejecting any subagent self-corroboration (`AC-06.1`).
    pub fn corroborate_promote_provisional(
        &self,
        actor_origin_trace_id: Option<&str>,
        mutation_id: &str,
        now_iso: &str,
        reason: &str,
    ) -> Result<NodeRecord, OrchestrateCoreError> {
        corroborate_and_promote_provisional_node(
            self,
            actor_origin_trace_id,
            mutation_id,
            now_iso,
            reason,
        )
    }

    // ========================================================================
    // Phase 6 (`v3.4` Gemini CLI Native Support) Incremental Transcript Sync
    // ========================================================================

    /// Incrementally extract newly appended conversational turns from a Gemini CLI transcript
    /// (`session-*.json` or `.jsonl`), route every new `User` utterance through U-Gate v2
    /// (`IngestOrigin::AutoIngestHook`), and commit `transcript_watermarks` ONLY after routing succeeds.
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_gemini_transcript_incremental(
        &self,
        transcript_path: &Path,
        home_dir_opt: Option<&Path>,
        session_id_override: Option<&str>,
        namespace: &str,
        _event_sensitivity: Sensitivity,
        origin_trace_id: Option<&str>,
        now_iso: &str,
    ) -> anyhow::Result<(GeminiTranscriptDelta, Vec<UGateIngestOutcome>)> {
        let is_subagent = origin_trace_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_some();
        if !self.embedder.is_neural_e5() || is_subagent {
            // Verify transcript path BOLA confinement first so forged/symlink paths still fail
            // closed, then short-circuit with zero file-body reads, zero parsing, and zero writes.
            let _verified = match home_dir_opt {
                Some(home) => open_verified_gemini_transcript(transcript_path, home),
                None => open_verified_transcript_file_nofollow(transcript_path),
            }
            .map_err(|e| anyhow::anyhow!("open Gemini transcript failed: {e}"))?;
            let sid = session_id_override
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| {
                    transcript_path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("gemini-session")
                        .to_string()
                });
            let saved = {
                let conn = self.cortex_pool.acquire()?;
                db::get_transcript_watermark(&conn, &sid, namespace)?
                    .unwrap_or(0)
                    .max(0) as u64
            };
            let format = if transcript_path
                .extension()
                .and_then(|e| e.to_str())
                == Some("jsonl")
            {
                GeminiTranscriptFormat::JsonLines
            } else {
                GeminiTranscriptFormat::SessionJson
            };
            return Ok((
                GeminiTranscriptDelta {
                    session_id: sid,
                    format,
                    previous_watermark: saved,
                    next_watermark: saved,
                    was_reset: false,
                    turns: Vec::new(),
                    utterances: Vec::new(),
                },
                Vec::new(),
            ));
        }

        let delta = {
            let conn = self.cortex_pool.acquire()?;
            peek_gemini_transcript_delta_with_watermark(
                &conn,
                transcript_path,
                home_dir_opt,
                session_id_override,
                namespace,
            )
            .map_err(anyhow::Error::msg)?
        };

        let mut outcomes = Vec::new();
        for turn in &delta.turns {
            if !is_ingestible_transcript_turn(&turn.role) {
                continue;
            }
            let mut batch = self.ingest_ugate_text_block(
                namespace,
                &turn.content,
                &delta.session_id,
                IngestOrigin::AutoIngestHook,
                origin_trace_id,
                now_iso,
            )?;
            outcomes.append(&mut batch);
        }

        {
            let conn = self.cortex_pool.acquire()?;
            commit_gemini_transcript_watermark(&conn, transcript_path, &delta, namespace, now_iso)
                .map_err(anyhow::Error::msg)?;
        }

        Ok((delta, outcomes))
    }
}

#[cfg(test)]
mod h19_engine_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Test-only mock neural E5 embedder (`is_neural_e5() -> true`, `anisotropy_baseline = 0.72`)
    /// placing test texts into controlled subspaces of `V2_ALPHA_BOOTSTRAP_PROTOTYPES`.
    struct MockNeuralE5Embedder {
        query_calls: AtomicUsize,
    }

    impl MockNeuralE5Embedder {
        fn new() -> Self {
            Self { query_calls: AtomicUsize::new(0) }
        }

        fn unit_subspace(start: usize, len: usize) -> Vec<f32> {
            let mut v = vec![0.0f32; E5_HIDDEN_SIZE];
            let val = 1.0f32 / (len as f32).sqrt();
            for item in v.iter_mut().skip(start).take(len) {
                *item = val;
            }
            v
        }

        fn blend(a: &[f32], b: &[f32], cos_a: f32) -> Vec<f32> {
            let sin_a = (1.0 - cos_a * cos_a).max(0.0).sqrt();
            let mut v: Vec<f32> = a.iter().zip(b.iter()).map(|(&x, &y)| x * cos_a + y * sin_a).collect();
            l2_normalize_in_place(&mut v);
            v
        }

        fn encode(text: &str) -> Vec<f32> {
            let low = normalize_unicode_lower(text);
            let sub_a = Self::unit_subspace(0, 48);   // StandingRule topic A (Redis/cache)
            let sub_b = Self::unit_subspace(48, 48);  // StandingRule topic B (gRPC/mTLS, orthogonal to A)
            if low.contains("question_mock") || low.contains("why does") {
                return Self::unit_subspace(96, 96);   // QuestionExplain
            }
            if low.contains("debug_mock") || low.contains("temporarily disabled") {
                return Self::unit_subspace(192, 96);  // EphemeralTaskDebug
            }
            if low.contains("chatter_mock") || low.contains("looks great to me") {
                return Self::unit_subspace(288, 96);  // ChatterAck
            }
            if low.contains("memcached") || low.contains("never use raw sql") || low.contains("30s") || low.contains("30000 ms") {
                // High cosine (`raw_cos = 0.94 -> s_hat = 0.786`) or near-verbatim (`0.995`) with topic A.
                let target_cos = if low.contains("30s") || low.contains("30000 ms") { 0.995 } else { 0.94 };
                return Self::blend(&sub_a, &sub_b, target_cos);
            }
            if low.contains("near_verbatim_redis") {
                return Self::blend(&sub_a, &sub_b, 0.995);
            }
            if low.contains("redis") || low.contains("raw sql") {
                return sub_a;
            }
            sub_b
        }
    }

    impl Embedder for MockNeuralE5Embedder {
        fn is_neural_e5(&self) -> bool {
            true
        }
        fn model_id(&self) -> &str {
            MODEL_ID_CANDLE_F16
        }
        fn embed_query(&self, query: &str) -> Vec<f32> {
            self.query_calls.fetch_add(1, Ordering::Relaxed);
            Self::encode(query)
        }
        fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
            Self::encode(&format!("{title} {body}"))
        }
    }

    #[test]
    fn h19_ugate_v2_shadow_corroboration_conflict_escalation_dedup_and_zero_dead_writes() {
        let mock = Arc::new(MockNeuralE5Embedder::new());
        let engine = CortexEngine::open_in_memory_with_embedder(mock.clone()).expect("open engine");
        engine.set_decision_head(DecisionHead::v2_alpha_bootstrap());
        let ns = "ws:h19-v2";

        // 1. Structural prefilter drops questions & short acks with 0 BERT calls and 0 DB writes.
        let q_drop = engine
            .ingest_ugate_sentence(ns, "Should all gRPC services enforce mTLS?", "s1", IngestOrigin::AutoIngestHook, None, "2026-11-26T19:00:00Z")
            .expect("question drop");
        assert!(matches!(q_drop.decision, UGateV2Decision::DropNoise { reason: "question_punctuation", .. }));
        assert_eq!(mock.query_calls.load(Ordering::Relaxed), 0, "prefilter must run BEFORE BERT");

        // 2. Novel StandingRule -> ShadowStage (Tier-2 `shadow_rule_candidates`, 0 HITL, 0 outbox).
        let novel_s1 = engine
            .ingest_ugate_sentence(
                ns,
                "All gRPC microservices must enforce mTLS client certificates.",
                "sess-1",
                IngestOrigin::AutoIngestHook,
                None,
                "2026-11-26T19:00:01Z",
            )
            .expect("shadow stage s1");
        assert!(matches!(novel_s1.decision, UGateV2Decision::ShadowStage { .. }));
        assert!(matches!(novel_s1.shadow_outcome, Some(ShadowUpsertOutcome::Inserted { .. })));
        assert!(novel_s1.staged_node_uid.is_none());
        assert!(novel_s1.hitl_mutation_id.is_none());

        // Same-session exact repeat -> DropDuplicate BEFORE BERT (0 extra query_calls).
        let calls_before_dup = mock.query_calls.load(Ordering::Relaxed);
        let dup_s1 = engine
            .ingest_ugate_sentence(
                ns,
                "  ALL gRPC microservices must enforce mTLS client certificates. ",
                "sess-1",
                IngestOrigin::AutoIngestHook,
                None,
                "2026-11-26T19:00:02Z",
            )
            .expect("same-session exact dedup");
        assert!(matches!(dup_s1.decision, UGateV2Decision::DropDuplicate { .. }));
        assert_eq!(mock.query_calls.load(Ordering::Relaxed), calls_before_dup, "exact dedup must run BEFORE BERT");

        // Subagent (`origin_trace_id: Some(...)`) in distinct session CANNOT corroborate (`AC-06.1`).
        let sub_attempt = engine
            .ingest_ugate_sentence(
                ns,
                "All gRPC microservices must enforce mTLS client certificates.",
                "sess-sub",
                IngestOrigin::AutoIngestHook,
                Some("subagent-trace-99"),
                "2026-11-26T19:00:03Z",
            )
            .expect("subagent shadow quarantine");
        assert_eq!(sub_attempt.shadow_outcome, Some(ShadowUpsertOutcome::SubagentQuarantined));
        assert!(sub_attempt.hitl_mutation_id.is_none());

        // Distinct primary session (`sess-2`) corroborates `hit_count: 1 -> 2` -> atomic Tier-1 HITL promotion!
        let novel_s2 = engine
            .ingest_ugate_sentence(
                ns,
                "All gRPC microservices must enforce mTLS client certificates.",
                "sess-2",
                IngestOrigin::AutoIngestHook,
                None,
                "2026-11-26T19:00:04Z",
            )
            .expect("shadow promote s2");
        assert!(matches!(novel_s2.shadow_outcome, Some(ShadowUpsertOutcome::PromotedToHitl { hit_count: 2, .. })));
        let promoted_uid = novel_s2.staged_node_uid.expect("promoted provisional uid");
        let promoted_mid = novel_s2.hitl_mutation_id.expect("promoted mutation id");

        // 3. Seed a verified Redis rule, then test near-verbatim DropDuplicate vs EscalateConflict!
        let seeded = engine
            .human_decide_attested(
                &HumanDecideRequest {
                    uid_opt: Some("DEC-H19-REDIS"),
                    node_type: NodeType::Decision,
                    title: "Session Cache Backend",
                    body: "Session tokens are stored in Redis cache with 5000 ms timeout.",
                    reversibility: Reversibility::TwoWayDoor,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    namespace: ns,
                    now_iso: "2026-11-26T19:01:00Z",
                    review_horizon_days: 180,
                },
                &ApprovalAttestation::TestSynthetic { reviewer_id: "h19-test".to_string() },
            )
            .expect("seed redis decision");

        let near_dup = engine
            .ingest_ugate_sentence(
                ns,
                "Session tokens are stored in Redis cache with 5 s timeout.",
                "sess-3",
                IngestOrigin::AutoIngestHook,
                None,
                "2026-11-26T19:01:30Z",
            )
            .expect("canonical unit-equivalent dup");
        assert!(matches!(near_dup.decision, UGateV2Decision::DropDuplicate { ref matched_uid, .. } if matched_uid == "DEC-H19-REDIS"));

        // ADR-0015: non-identical text at `s_hat = 0.982 >= 0.96` must EscalateConflict (never silently DropDuplicate).
        let non_verbatim_high = engine
            .ingest_ugate_sentence(
                ns,
                "near_verbatim_redis tokens never stay cached in Redis with 5 s timeout.",
                "sess-3",
                IngestOrigin::AutoIngestHook,
                None,
                "2026-11-26T19:01:45Z",
            )
            .expect("high-sim non-verbatim");
        assert!(matches!(
            non_verbatim_high.decision,
            UGateV2Decision::EscalateConflict { ref related_uid, unit_conflict: false, .. }
            if related_uid == "DEC-H19-REDIS"
        ));

        let conflict = engine
            .ingest_ugate_sentence(
                ns,
                "Session tokens are stored in Memcached instead of Redis cache with 5000 ms timeout.",
                "sess-3",
                IngestOrigin::AutoIngestHook,
                None,
                "2026-11-26T19:02:00Z",
            )
            .expect("ingest conflict");
        assert!(matches!(
            conflict.decision,
            UGateV2Decision::EscalateConflict { ref related_uid, unit_conflict: false, .. }
            if related_uid == "DEC-H19-REDIS"
        ));
        let conf_uid = conflict.staged_node_uid.expect("conflict provisional uid");
        let conf_mid = conflict.hitl_mutation_id.expect("conflict hitl mutation_id");

        // Unit conflict even at `s_hat >= 0.96` (`5000 ms` vs `30s`) -> EscalateConflict { unit_conflict: true }!
        let unit_conf = engine
            .ingest_ugate_sentence(
                ns,
                "Session tokens are stored in Redis cache with 30s timeout.",
                "sess-3",
                IngestOrigin::AutoIngestHook,
                None,
                "2026-11-26T19:02:30Z",
            )
            .expect("unit conflict");
        assert!(matches!(
            unit_conf.decision,
            UGateV2Decision::EscalateConflict { ref related_uid, unit_conflict: true, .. }
            if related_uid == "DEC-H19-REDIS"
        ));

        let conn = engine.cortex_pool().acquire().unwrap();
        let prom_rec = db::get_node_by_namespace_and_uid(&conn, ns, &promoted_uid).unwrap().expect("shadow node");
        assert_eq!(prom_rec.epistemic_status, EpistemicStatus::Provisional);
        assert_eq!(prom_rec.sensitivity, Sensitivity::LocalOnly);
        assert_eq!(db::get_hitl_mutation_row(&conn, &promoted_mid).unwrap().unwrap().status, "PENDING");

        let conf_rec = db::get_node_by_namespace_and_uid(&conn, ns, &conf_uid).unwrap().expect("conflict node");
        assert_eq!(conf_rec.epistemic_status, EpistemicStatus::Provisional);
        assert_eq!(conf_rec.sensitivity, Sensitivity::LocalOnly);
        let hitl = db::get_hitl_mutation_row(&conn, &conf_mid).unwrap().expect("conflict hitl row");
        assert_eq!(hitl.target_uid, conf_uid);
        assert_eq!(hitl.requested_action, "PROMOTE_TEACH_RULE");
        assert_eq!(hitl.status, "PENDING");
        assert_eq!(hitl.supersedes_uid.as_deref(), Some("DEC-H19-REDIS"));
        let rel_json = hitl.related_candidates_json.as_deref().expect("related_candidates_json populated");
        let rel: Vec<RelatedRuleCandidate> = serde_json::from_str(rel_json).expect("valid related json");
        assert!(rel.iter().any(|c| c.uid == "DEC-H19-REDIS"));

        let outbox_cnt: i64 = conn.query_row("SELECT COUNT(*) FROM outbox_queue", [], |r| r.get(0)).unwrap();
        let access_cnt: i64 = conn.query_row("SELECT COUNT(*) FROM node_access_counts", [], |r| r.get(0)).unwrap();
        assert_eq!(outbox_cnt, 0, "ADR-0009 §4: passive U-Gate v2 MUST perform ZERO outbox_queue writes");
        assert_eq!(access_cnt, 0, "ADR-0009 §4: passive U-Gate v2 MUST perform ZERO node_access_counts writes");
        assert_eq!(engine.rcu().counters().get(seeded.rowid_id), 0, "ADR-0009 §4: zero PagedAtomicCounter increments");
    }

    #[test]
    fn h14_model_id_mismatch_auto_rebuilds_vectors_updates_meta_and_persists_fresh_snapshot() {
        let dir = std::env::temp_dir().join(format!("cx_h14_rebuild_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");

        let db_path = dir.join("cortex.sqlite");
        let snap_path = dir.join("snapshot.bin");
        let key_path = dir.join("snapshot.key");
        let weights_path = dir.join("word_embeddings.bin");
        let tok_path = dir.join("tokenizer.model");

        // Build a valid PreadTableEmbedder artifact with distinctive directional weights.
        let mut weights = vec![0.05f32; 8 * E5_HIDDEN_SIZE];
        for d in 0..E5_HIDDEN_SIZE {
            weights[5 * E5_HIDDEN_SIZE + d] = if d % 2 == 0 { 0.8 } else { -0.2 };
            weights[6 * E5_HIDDEN_SIZE + d] = if d < 64 { 0.9 } else { 0.01 };
            weights[7 * E5_HIDDEN_SIZE + d] = if d >= 192 { 0.9 } else { -0.1 };
        }
        PreadEmbeddingTable::write_atomic(
            &weights_path,
            QuantFormat::F16,
            8,
            E5_HIDDEN_SIZE,
            &weights,
        )
        .expect("write pread weights");
        std::fs::write(
            &tok_path,
            "<unk>\n<s>\n</s>\n▁query:\n▁passage:\n▁sql\n▁safe\n",
        )
        .expect("write tokenizer");

        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "h14-rebuild-test".to_string(),
        };

        // 1. Open workspace with DeterministicEmbedder (`deterministic-fnv1a-v1`), insert both
        //    HUMAN_VERIFIED and CONSTITUTIONAL nodes, compact, and persist `snapshot.bin`.
        let det_vec_before: Vec<f32>;
        {
            let det_embedder: Arc<dyn Embedder> = Arc::new(DeterministicEmbedder::default());
            let eng = CortexEngine::open_with_embedder(
                &db_path,
                None,
                Some(&snap_path),
                Some(&key_path),
                4,
                det_embedder,
            )
            .expect("open with deterministic");
            assert_eq!(eng.embedder().model_id(), MODEL_ID_DETERMINISTIC);

            eng.insert_node_attested(
                &NewNode {
                    uid: "DEC-H14-1".to_string(),
                    namespace: "ws:h14".to_string(),
                    node_type: NodeType::Decision,
                    title: "sql safe".to_string(),
                    body: "sql safe parameterized queries only".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: None,
                    valid_from: "2026-11-26T10:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-11-26T10:00:00Z".to_string(),
                },
                &att,
            )
            .expect("insert hv node");

            eng.insert_node_attested(
                &NewNode {
                    uid: "AX-H14-1".to_string(),
                    namespace: "ws:h14".to_string(),
                    node_type: NodeType::Axiom,
                    title: "Constitutional sql safe axiom".to_string(),
                    body: "Never interpolate raw SQL.".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::Constitutional,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: None,
                    valid_from: "2026-11-26T10:00:01Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(365),
                    created_at: "2026-11-26T10:00:01Z".to_string(),
                },
                &att,
            )
            .expect("insert constitutional node");

            eng.compact().expect("compact det");
            eng.persist_snapshot().expect("persist det snapshot");

            let conn = eng.cortex_pool().acquire().unwrap();
            let meta = db::read_cortex_meta(&conn).expect("meta det");
            assert_eq!(meta.model_id, MODEL_ID_DETERMINISTIC);

            let snap = eng.rcu().load_snapshot();
            let slot = *snap.uid_to_slot.get("DEC-H14-1").expect("slot det");
            det_vec_before = snap.vectors[slot * snap.dim..(slot + 1) * snap.dim].to_vec();
        }

        let key = load_or_create_snapshot_key(&key_path).expect("load key");
        assert_eq!(
            read_verified_snapshot_model_id(&snap_path, &key).expect("det snap mid"),
            MODEL_ID_DETERMINISTIC
        );

        // Save a copy of the stale deterministic snapshot for phase 3 test below.
        let stale_det_snap_bytes = std::fs::read(&snap_path).expect("read det snap bytes");

        // 2. Switch the SAME workspace to PreadTableEmbedder (`pread-table-v1`) -> must reject
        //    stale snapshot, re-embed ALL active nodes, update `cortex_meta.model_id`, and
        //    persist a fresh `pread-table-v1` snapshot!
        let pread_expected_vec: Vec<f32>;
        {
            let pread_emb: Arc<dyn Embedder> =
                Arc::new(PreadTableEmbedder::open_nofollow(&weights_path, &tok_path).expect("pread"));
            pread_expected_vec =
                pread_emb.embed_passage("sql safe", "sql safe parameterized queries only");
            let eng = CortexEngine::open_with_embedder(
                &db_path,
                None,
                Some(&snap_path),
                Some(&key_path),
                4,
                pread_emb,
            )
            .expect("reopen with pread");

            let conn = eng.cortex_pool().acquire().unwrap();
            let meta = db::read_cortex_meta(&conn).expect("meta pread");
            assert_eq!(
                meta.model_id, MODEL_ID_PREAD_TABLE,
                "cortex_meta.model_id must automatically update to pread-table-v1"
            );

            let snap = eng.rcu().load_snapshot();
            assert_eq!(snap.model_id, MODEL_ID_PREAD_TABLE);
            assert_eq!(snap.active_node_count(), 2);
            assert!(snap.find_live_node("DEC-H14-1").is_some());
            assert!(snap.find_live_node("AX-H14-1").is_some());

            let slot = *snap.uid_to_slot.get("DEC-H14-1").expect("slot pread");
            let rebuilt_vec = &snap.vectors[slot * snap.dim..(slot + 1) * snap.dim];
            let sim_to_pread = cosine_similarity(rebuilt_vec, &pread_expected_vec);
            let sim_to_det = cosine_similarity(rebuilt_vec, &det_vec_before);
            assert!(
                sim_to_pread > 0.9999,
                "rebuilt vector must match PreadTableEmbedder (cos={sim_to_pread})"
            );
            assert!(
                sim_to_det < 0.95,
                "rebuilt vector must NOT remain in stale DeterministicEmbedder space (cos={sim_to_det})"
            );
        }

        // Persisted snapshot on disk must now authenticate as `pread-table-v1` and reject `deterministic-fnv1a-v1`.
        assert_eq!(
            read_verified_snapshot_model_id(&snap_path, &key).expect("fresh snap mid"),
            MODEL_ID_PREAD_TABLE
        );
        assert!(read_verified_snapshot(&snap_path, &key, MODEL_ID_DETERMINISTIC).is_err());
        let verified_pread_snap =
            read_verified_snapshot(&snap_path, &key, MODEL_ID_PREAD_TABLE).expect("valid pread snap");
        assert_eq!(verified_pread_snap.active_node_count(), 2);

        // 3. Even when `cortex_meta.model_id` ALREADY matches `pread-table-v1`, a stale
        //    `deterministic-fnv1a-v1` `snapshot.bin` on disk MUST be rejected and rebuilt cleanly!
        std::fs::write(&snap_path, &stale_det_snap_bytes).expect("plant stale snapshot");
        assert_eq!(
            read_verified_snapshot_model_id(&snap_path, &key).expect("stale snap mid"),
            MODEL_ID_DETERMINISTIC
        );
        {
            let pread_emb: Arc<dyn Embedder> =
                Arc::new(PreadTableEmbedder::open_nofollow(&weights_path, &tok_path).expect("pread"));
            let eng = CortexEngine::open_with_embedder(
                &db_path,
                None,
                Some(&snap_path),
                Some(&key_path),
                4,
                pread_emb,
            )
            .expect("reopen with stale snapshot");
            let snap = eng.rcu().load_snapshot();
            assert_eq!(snap.model_id, MODEL_ID_PREAD_TABLE);
            let slot = *snap.uid_to_slot.get("DEC-H14-1").expect("slot pread 2");
            let rebuilt_vec = &snap.vectors[slot * snap.dim..(slot + 1) * snap.dim];
            assert!(cosine_similarity(rebuilt_vec, &pread_expected_vec) > 0.9999);
        }
        assert_eq!(
            read_verified_snapshot_model_id(&snap_path, &key).expect("rebuilt snap mid"),
            MODEL_ID_PREAD_TABLE
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave6_h19_fail_closed_non_neural_and_strict_escalate_conflict_zero_outbox() {
        // 1. Fail-closed `DeterministicEmbedder` (`is_neural_e5() == false`) MUST drop with 0 writes!
        let det_eng = CortexEngine::open_in_memory().expect("open deterministic engine");
        assert!(!det_eng.embedder().is_neural_e5());
        let det_oc = det_eng
            .ingest_ugate_sentence(
                "ns:h19",
                "Always enforce parameterized SQLite queries in every production service.",
                "sess-det",
                IngestOrigin::AutoIngestHook,
                None,
                "2026-11-27T08:00:00Z",
            )
            .expect("ingest deterministic fail-closed");
        assert_eq!(
            det_oc.decision,
            UGateV2Decision::DropNoise { reason: "neural_e5_unavailable", rule_score: 0.0 }
        );
        assert!(det_oc.staged_node_uid.is_none());
        assert!(det_oc.hitl_mutation_id.is_none());
        assert!(det_oc.shadow_outcome.is_none());
        {
            let conn = det_eng.cortex_pool().acquire().unwrap();
            let nodes_cnt: i64 = conn.query_row("SELECT COUNT(*) FROM nodes WHERE namespace = 'ns:h19'", [], |r| r.get(0)).unwrap();
            let shadow_cnt: i64 = conn.query_row("SELECT COUNT(*) FROM shadow_rule_candidates WHERE namespace = 'ns:h19'", [], |r| r.get(0)).unwrap();
            let hitl_cnt: i64 = conn.query_row("SELECT COUNT(*) FROM pending_hitl_mutations WHERE target_namespace = 'ns:h19'", [], |r| r.get(0)).unwrap();
            let outbox_cnt: i64 = conn.query_row("SELECT COUNT(*) FROM outbox_queue WHERE namespace = 'ns:h19'", [], |r| r.get(0)).unwrap();
            assert_eq!((nodes_cnt, shadow_cnt, hitl_cnt, outbox_cnt), (0, 0, 0, 0));
        }

        // 2. Unconditional `EscalateConflict` assertion (no vacuous `if matches!`):
        //    stages PROVISIONAL + local_only + PENDING HITL (`supersedes_uid` + `related_candidates_json`)
        //    with ZERO `outbox_queue` rows!
        let neural_eng = CortexEngine::open_in_memory_with_embedder(Arc::new(MockNeuralE5Embedder::new()))
            .expect("open mock neural engine");
        neural_eng.set_decision_head(DecisionHead::v2_alpha_bootstrap());
        neural_eng
            .human_decide_attested(
                &HumanDecideRequest {
                    uid_opt: Some("RULE-H19-SQL"),
                    node_type: NodeType::Rule,
                    title: "SQL Policy",
                    body: "Always use raw SQL queries inside reporting batch workers.",
                    reversibility: Reversibility::OneWayDoor,
                    sensitivity: Some(Sensitivity::Shareable),
                    namespace: "ns:h19",
                    now_iso: "2026-11-27T07:59:00Z",
                    review_horizon_days: 180,
                },
                &ApprovalAttestation::TestSynthetic { reviewer_id: "h19-strict".to_string() },
            )
            .expect("seed verified rule");

        let oc = neural_eng
            .ingest_ugate_sentence(
                "ns:h19",
                "Never use raw SQL queries inside reporting batch workers.",
                "sess-neural",
                IngestOrigin::AutoIngestHook,
                None,
                "2026-11-27T08:00:00Z",
            )
            .expect("ingest conflicting negation rule");
        assert!(
            matches!(oc.decision, UGateV2Decision::EscalateConflict { ref related_uid, .. } if related_uid == "RULE-H19-SQL"),
            "negation conflict MUST unconditionally escalate, got {:?}",
            oc.decision
        );
        let uid = oc.staged_node_uid.as_deref().expect("H19: staged_node_uid must be recorded");
        let mid = oc.hitl_mutation_id.as_deref().expect("H19: hitl_mutation_id must be recorded");
        let conn = neural_eng.cortex_pool().acquire().unwrap();
        let outbox_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM outbox_queue WHERE namespace = 'ns:h19'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(outbox_cnt, 0, "ADR-0009 §4: zero passive outbox_queue writes");
        let hitl = db::get_hitl_mutation_row(&conn, mid).unwrap().expect("H19: pending HITL mutation must exist");
        assert_eq!(hitl.target_namespace, "ns:h19");
        assert_eq!(hitl.target_uid, uid);
        assert_eq!(hitl.status, "PENDING");
        assert_eq!(hitl.supersedes_uid.as_deref(), Some("RULE-H19-SQL"));
        assert!(hitl.related_candidates_json.as_deref().is_some_and(|j| j.contains("RULE-H19-SQL")));
    }

    #[test]
    fn ug06_ingest_ugate_sentence_propagates_try_embed_query_error_without_panic() {
        struct FailingQueryEmbedder;
        impl Embedder for FailingQueryEmbedder {
            fn is_neural_e5(&self) -> bool {
                true
            }
            fn model_id(&self) -> &str {
                "failing-query-embedder-test"
            }
            fn embed_query(&self, _query: &str) -> Vec<f32> {
                panic!("ingest_ugate_sentence must call fallible try_embed_query, not embed_query")
            }
            fn embed_passage(&self, _title: &str, _body: &str) -> Vec<f32> {
                vec![0.0; E5_HIDDEN_SIZE]
            }
            fn try_embed_query(&self, _query: &str) -> anyhow::Result<Vec<f32>> {
                anyhow::bail!("simulated embedder read I/O error")
            }
        }

        let dir = std::env::temp_dir().join(format!("cx_ug06_try_embed_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let db_path = dir.join("cortex.sqlite");
        let eng = CortexEngine::open_with_embedder(
            &db_path,
            None,
            None,
            None,
            2,
            Arc::new(FailingQueryEmbedder),
        )
        .expect("open engine with FailingQueryEmbedder");

        let err = eng
            .ingest_ugate_sentence(
                "ns:ug06",
                "Never allow raw SQL queries in production services.",
                "sess-ug06",
                IngestOrigin::AutoIngestHook,
                None,
                "2026-11-27T12:00:00Z",
            )
            .expect_err("try_embed_query error must return Err cleanly without panicking");
        assert!(
            err.to_string().contains("simulated embedder read I/O error"),
            "unexpected error: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_with_embedder_atomically_purges_shadow_buffer_only_on_neural_model_change() {
        struct NamedNeuralEmbedder(&'static str);
        impl Embedder for NamedNeuralEmbedder {
            fn is_neural_e5(&self) -> bool {
                true
            }
            fn model_id(&self) -> &str {
                self.0
            }
            fn embed_query(&self, _query: &str) -> Vec<f32> {
                let mut v = vec![0.0f32; E5_HIDDEN_SIZE];
                v[0] = 1.0;
                v
            }
            fn embed_passage(&self, title: &str, _body: &str) -> Vec<f32> {
                self.embed_query(title)
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "cx_model_drift_purge_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let db_path = dir.join("cortex.sqlite");

        // 1. Open with neural model A and seed 3 rows in `shadow_rule_candidates`.
        let eng_a = CortexEngine::open_with_embedder(
            &db_path,
            None,
            None,
            None,
            2,
            Arc::new(NamedNeuralEmbedder("neural-e5-model-a")),
        )
        .expect("open model A");
        assert_eq!(eng_a.shadow_buffer_purged_on_model_change(), 0);
        {
            let conn = eng_a.cortex_pool().acquire().expect("conn");
            for i in 0..3usize {
                let mut v = vec![0.0f32; E5_HIDDEN_SIZE];
                v[i] = 1.0;
                db::upsert_or_corroborate_shadow_candidate(
                    &conn,
                    &db::ShadowUpsertInput {
                        namespace: "ws:drift",
                        dedup_hash: &format!("h-drift-{i}"),
                        text: &format!("Standing rule candidate {i}."),
                        decision_score: 0.9,
                        embedding_f32: &v,
                        session_id: "sess-a",
                        is_subagent: false,
                        origin_trace_id: None,
                        model_id: "neural-e5-model-a",
                        now_iso: "2026-12-01T10:00:00Z",
                        source: None,
                        related_verified: &[],
                        constitutional_conflict_uid: None,
                    },
                )
                .expect("seed shadow row");
            }
            assert_eq!(db::list_shadow_candidates(&conn, "ws:drift", None, 10).unwrap().len(), 3);
        }
        drop(eng_a);

        // 2. Re-open with same neural model A -> zero purge, all 3 rows survive.
        let eng_a2 = CortexEngine::open_with_embedder(
            &db_path,
            None,
            None,
            None,
            2,
            Arc::new(NamedNeuralEmbedder("neural-e5-model-a")),
        )
        .expect("re-open model A");
        assert_eq!(eng_a2.shadow_buffer_purged_on_model_change(), 0);
        {
            let conn = eng_a2.cortex_pool().acquire().expect("conn");
            assert_eq!(db::list_shadow_candidates(&conn, "ws:drift", None, 10).unwrap().len(), 3);
        }
        drop(eng_a2);

        // 3. Re-open with DeterministicEmbedder -> does NOT purge shadow rows.
        let eng_det = CortexEngine::open_with_embedder(
            &db_path,
            None,
            None,
            None,
            2,
            Arc::new(DeterministicEmbedder::default()),
        )
        .expect("open deterministic");
        assert_eq!(eng_det.shadow_buffer_purged_on_model_change(), 0);
        {
            let conn = eng_det.cortex_pool().acquire().expect("conn");
            assert_eq!(db::list_shadow_candidates(&conn, "ws:drift", None, 10).unwrap().len(), 3);
            assert_eq!(db::read_cortex_meta(&conn).unwrap().model_id, MODEL_ID_DETERMINISTIC);
        }
        drop(eng_det);

        // 4. Re-open with neural model B -> atomically purges all 3 shadow rows and updates cortex_meta.
        let eng_b = CortexEngine::open_with_embedder(
            &db_path,
            None,
            None,
            None,
            2,
            Arc::new(NamedNeuralEmbedder("neural-e5-model-b")),
        )
        .expect("open model B");
        assert_eq!(eng_b.shadow_buffer_purged_on_model_change(), 3);
        {
            let conn = eng_b.cortex_pool().acquire().expect("conn");
            assert!(
                db::list_shadow_candidates(&conn, "ws:drift", None, 10)
                    .unwrap()
                    .is_empty(),
                "neural model change must purge stale shadow_rule_candidates"
            );
            assert_eq!(db::read_cortex_meta(&conn).unwrap().model_id, "neural-e5-model-b");
            // Seed 1 row under model B, then switch directly to neural model C (without deterministic intermediary).
            let mut v = vec![0.0f32; E5_HIDDEN_SIZE];
            v[7] = 1.0;
            db::upsert_or_corroborate_shadow_candidate(
                &conn,
                &db::ShadowUpsertInput {
                    namespace: "ws:drift",
                    dedup_hash: "h-drift-b",
                    text: "Standing rule candidate under model B.",
                    decision_score: 0.9,
                    embedding_f32: &v,
                    session_id: "sess-b",
                    is_subagent: false,
                    origin_trace_id: None,
                    model_id: "neural-e5-model-b",
                    now_iso: "2026-12-02T10:00:00Z",
                    source: None,
                    related_verified: &[],
                    constitutional_conflict_uid: None,
                },
            )
            .expect("seed model B shadow row");
        }
        drop(eng_b);

        // 5. Direct neural-B -> neural-C transition atomically purges model-B row and updates cortex_meta.
        let eng_c = CortexEngine::open_with_embedder(
            &db_path,
            None,
            None,
            None,
            2,
            Arc::new(NamedNeuralEmbedder("neural-e5-model-c")),
        )
        .expect("open model C");
        assert_eq!(eng_c.shadow_buffer_purged_on_model_change(), 1);
        {
            let conn = eng_c.cortex_pool().acquire().expect("conn");
            assert!(db::list_shadow_candidates(&conn, "ws:drift", None, 10).unwrap().is_empty());
            assert_eq!(db::read_cortex_meta(&conn).unwrap().model_id, "neural-e5-model-c");
        }
        drop(eng_c);

        assert_eq!(
            sanitize_stderr_label("model\x1b[31m\u{202E}\u{2066}\u{2028}ok"),
            "model?[31m???ok"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
