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
//! - [`ugate`]: Modular `LanguageProfile` (`TrProfile`, `EnProfile`, `DefaultFallbackProfile`), Step 0 (`1->2->3`),
//!   `6` SOV/SVO polarity edge rules, tech affix strippers, unit normalization, and tiered `J_stem` 4-way router.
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

#![deny(unsafe_op_in_unsafe_fn)]

pub mod adr_registry;
pub mod ast_synthesis;
pub mod audit_ledger;
pub mod bpe_budget;
pub mod ci_ast_diff;
pub mod critic;
pub mod db;
pub mod ears_spec;
pub mod exocortex;
pub mod gemini_transcript;
pub mod governance_paths;
pub mod grants;
pub mod ipc_auth;
pub mod maintainers;
pub mod md_sync;
pub mod orchestrate_core;
pub mod path_globs;
pub mod policy_ratchet;
pub mod pr_benchmark;
pub mod pread_embedder;
pub mod rcu;
pub mod relay_sync;
pub mod retrieval;
pub mod rule_packs;
pub mod sarif;
pub mod schema;
pub mod scip_assertion;
pub mod scip_cache;
pub mod scip_graph_intern;
pub mod scip_ingest;
pub mod suppression_scan;
pub mod tensor;
pub mod ugate;
pub mod yaml_lite;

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
    MAX_POLICY_RULE_YAML_BYTES, MIN_BLIND_MUST_CATCH_SHAPES, ProducerRuleDraft,
    compute_ast_structural_shape_fingerprint, detect_ast_language_from_path,
    load_ast_rules_from_dir_nofollow, load_ast_rules_from_yaml_str, parse_support_lang_name,
    scan_files_with_ast_rules_parallel, scan_source_with_ast_rules,
    verify_and_stage_blind_synthesized_rule, verify_blind_dual_agent_synthesis,
};
pub use audit_ledger::{
    AUDIT_ERR_CHAIN_LINK_MISMATCH, AUDIT_ERR_HASH_MISMATCH, AUDIT_ERR_SEQUENCE_GAP,
    AuditLedgerEntry, AuditLedgerInput, AuditLedgerStore, AuditVerifyReport, GENESIS_AUDIT_HASH,
    compute_audit_entry_hash,
};
pub use bpe_budget::{
    DEFAULT_HOOK_TOKEN_BUDGET, HEX_NONCE_PAIR_TOKENS, estimate_bpe_tokens,
    estimate_envelope_bpe_tokens, max_utf8_bytes_for_token_budget, truncate_utf8_to_token_budget,
};
pub use ci_ast_diff::{
    DEFAULT_MAX_FANOUT_FILES, DEFAULT_MIN_AST_NODES, DEFAULT_MIN_NORMALIZED_TOKENS,
    ExtractedAstFunction, MAX_BIPARTITE_DIM, MIN_RENAME_JACCARD, MOVED_SYMBOL_MIN_JACCARD,
    MOVED_SYMBOL_MIN_TOKENS, MOVED_SYMBOL_WARNING_TAG, MatchedFunctionRename,
    MovedSymbolCandidate, ROUTE_GUARD_TARGET_GLOBS, Tier1AstDiffConfig, Tier1AstDiffReport,
    Tier1ChangedFile, compute_token_multiset_jaccard, extract_ast_functions_from_source,
    is_route_guard_target_path, match_renamed_functions_bipartite,
    normalize_ast_tokens_preserving_taint_sinks, parse_git_rename_map_tsv,
    reconcile_tier1_ast_diff,
};

pub use critic::{
    CortexPack, CriticDropReason, CriticEvaluationReport, CriticFilterOutcome, CriticFinding,
    CriticPackError, DroppedCriticCandidate, MAX_ACTIVE_PACKS, MAX_FILE_GLOB_SCORE_PER_PACK,
    MAX_FILE_TAG_SCORE_PER_PACK, MAX_PACK_FILE_BYTES, MIN_CRITIC_CONFIDENCE, PackRoutingOutcome,
    PackRule, RoutedPackSelection, SynthesizedCriticRuleDraft, compute_pack_blake3_digest,
    enrich_steelman_with_packs, enrich_steelman_with_packs_scoped, evaluate_chess_critic,
    evaluate_chess_critic_for_namespace, filter_critic_candidates, glob_matches_path,
    load_pack_from_file_nofollow, load_packs_from_dir_nofollow, parse_and_filter_candidates_json,
    parse_pack_str, route_packs_for_context, route_packs_for_context_with_dropped,
    synthesize_rule_drafts_from_findings, validate_critic_finding,
};
pub use db::{
    CodeContextSymbolHit, ConnectionPragmaState, DEFAULT_EVENTS_RETENTION_DAYS,
    DEFAULT_REVOKED_DECISIONS_LIMIT, EventsStore, GcMaintenanceReport, GovernanceEventRecord,
    HitlApprovalRecord, PendingHitlMutationRow, PendingMigrationInfo, PooledConnection,
    QueuedEventEnvelope, SchemaMigrationRecord, SqlitePool, TokenStatsSummary,
    TokenSurfaceBreakdown, TokenUsageEventRecord, append_event_jsonl_line,
    apply_connection_init_hook, apply_pending_migrations, batch_insert_nodes_immediate,
    count_hitl_approvals_for_mutation, ensure_scip_symbols_fts, get_hitl_mutation_row,
    grant_audit_action, list_applied_migrations, list_hitl_approvals_for_mutation,
    list_pending_hitl_mutations,
    pending_migrations, query_connection_pragmas, record_hitl_approval, reject_hitl_mutation,
    run_cortex_gc, run_cortex_migrations,
};
pub use ears_spec::{
    EarsPattern, EarsRequirement, parse_ears_spec_markdown, render_provisional_adr_from_ears,
};
pub use exocortex::{
    ActiveGrowthEntry, BlindSpotDimension, CALIBRATION_DILEMMAS, CalibrationDilemma, Constitution,
    ConstitutionAxiom, ExpertiseMap, GuardianWatchEntry, HumanDecideRequest, IdentityProfile,
    MAX_CONSTITUTION_BYTES, MasteryEntry, SocraticExplainRequest, SocraticExplainResponse,
    SteelmanChallengeResponse, SteelmanRequest, TeachRuleError, TeachRuleRequest, TeachRuleResult,
    calibrate_constitution_from_answers, execute_approve_teach_rule, execute_human_decide,
    execute_socratic_explain, execute_steelman_challenge, execute_teach_rule,
    sync_constitution_axioms_into_store,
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
    EPHEMERAL_CI_SCRATCH_DIRS, PROTECTED_ANY_DEPTH_DIRS, PROTECTED_FILENAMES_LOWER,
    PROTECTED_ROOT_DIRS, is_ci_protected_tamper_path, is_ephemeral_ci_scratch_path,
    is_orchestrate_protected_path, is_pr_frontmatter_quarantine_md_path,
    is_protected_rel_segments,
};
pub use grants::{
    ActiveGrant, CLOCK_ROLLBACK_TOLERANCE_SECS, ConsumedOnceReceipt, GRANT_MAC_DOMAIN,
    GRANT_STORE_SCHEMA_VERSION, GitLocalAction, GrantCapability, GrantDuration, GrantStatus,
    GrantStoreSnapshot, GrantTarget, GrantTier, GrantWriteReceipt, MAX_ACTIVE_GRANTS_PER_WS,
    MAX_GRANT_REASON_CHARS, MAX_GRANT_STORE_BYTES, MAX_PENDING_REQUESTS_GLOBAL,
    MAX_PENDING_REQUESTS_PER_WS, MAX_REVOKED_TOMBSTONES, ONCE_GRANT_MAX_IDLE_SECS,
    PENDING_REQUEST_TTL_SECS, PendingGrantRequest, SESSION_GRANT_HARD_CAP_SECS,
    STANDING_REVIEW_DEFAULT_DAYS, STANDING_REVIEW_MAX_DAYS, STANDING_REVIEW_MIN_DAYS,
    TIER2B_TTL_MAX_SECS, TTL_GRANT_DEFAULT_SECS, TTL_GRANT_MAX_SECS, TTL_GRANT_MIN_SECS,
    classify_canonical_path, classify_raw_rel_segments, compute_consumed_once_receipt_mac,
    compute_grant_mac, compute_snapshot_mac, compute_write_receipt_mac,
    contains_forbidden_terminal_chars, eq_path_ci, format_unix_to_rfc3339_utc,
    grant_covers_git_action, grant_covers_path, is_forbidden_terminal_char,
    is_grant_currently_valid, is_valid_harness_session_id, normalize_unicode_nfc_path,
    normalize_unicode_nfc_segment, parse_git_local_actions, parse_grant_duration_secs,
    parse_rfc3339_utc_to_unix, sanitize_grant_reason, strip_path_prefix_ci,
    validate_canonical_target_scope, validate_grant_invariants, validate_raw_grant_target,
    verify_consumed_once_receipt_mac, verify_grant_mac, verify_snapshot_mac,
    verify_write_receipt_mac,
};
pub use ipc_auth::{
    HelloHandshake, VerifiedSession, constant_time_eq, ensure_ws_cap_token, read_ws_cap_token,
    resolve_client_egress_mode, resolve_cortex_git_token_path, validate_scip_relative_path,
    verify_hello_handshake,
};
pub use maintainers::{
    AdrSignatureAuditResult, AdrSignatureEntry, AdrSignedMetadata, ApprovalPolicy,
    CORTEX_ADR_VETO_SSHSIG_NAMESPACE, CORTEX_HITL_REJECT_SSHSIG_NAMESPACE,
    CORTEX_SSHSIG_NAMESPACE, DecisionScopeTarget, EffectiveApprovalPolicy, GovernanceVerdict,
    MAX_ADR_SIGNATURES, MAX_APPROVAL_POLICIES, MAX_MAINTAINERS_TOML_BYTES, MAX_POLICY_LIST_ITEMS,
    MaintainerEntry, MaintainersRegistry, SignatureDecision, UNSATISFIABLE_QUORUM,
    adr_frontmatter_bound_digest, canonical_adr_signing_payload,
    canonical_adr_veto_signing_payload, canonical_hitl_reject_signing_payload,
    find_ancestor_maintainers_nofollow, globs_overlap, maintainer_scope_covers_target,
    sign_adr_ssh_keygen, sign_adr_veto_sshsig, sign_hitl_reject_sshsig, verify_adr_signature,
    verify_adr_signatures_against_policy, verify_adr_veto_sshsig, verify_hitl_reject_sshsig,
};
#[cfg(test)]
pub use maintainers::{
    TEST_RING_HITL_REJECT_SIG_PREFIX, TEST_RING_PUBKEY_PREFIX, TEST_RING_SIG_PREFIX,
    TEST_RING_VETO_SIG_PREFIX, format_test_ring_pubkey, sign_adr_test_ring,
    sign_adr_veto_test_ring, sign_hitl_reject_test_ring,
};
pub use md_sync::{
    AdrStampError, AdrStampOutcome, MarkdownFrontmatter, MdSyncResult, ParsedAdrDocument,
    SupersedesAuthorizationContext, adr_frontmatter_signing_digest, compute_adr_body_blake3,
    parse_markdown_adr, stamp_staged_adr_files, sync_markdown_dir_readonly,
    sync_markdown_file_readonly, sync_supersedes_edges_authorized,
    sync_supersedes_edges_idempotent,
};
pub use orchestrate_core::{
    DEFAULT_ORCHESTRATE_MAX_RETRIES, IgnoredFileFingerprint, IgnoredProtectedBaseline,
    ORCHESTRATE_EXIT_CHECKSUM_MISMATCH, ORCHESTRATE_EXIT_CI_VIOLATION,
    ORCHESTRATE_EXIT_HITL_BYPASS_REVIEW, ORCHESTRATE_EXIT_NEEDS_HUMAN, ORCHESTRATE_EXIT_OK,
    ORCHESTRATE_EXIT_SANDBOX_UNAVAILABLE, ORCHESTRATE_EXIT_SUPPRESSION_CI, ORCHESTRATE_EXIT_TAMPER,
    ORCHESTRATE_EXIT_USAGE, OrchestrateAttemptEvaluation, OrchestrateCircuitBreaker,
    OrchestrateCoreError, OrchestrateLoopState, SubagentCandidateRequest,
    SubagentQuarantineOutcome, WorktreeSnapshotGuardReport, capture_ignored_protected_baseline,
    corroborate_and_promote_provisional_node, corroborate_reinforce_node_counter,
    diff_ignored_protected_against_baseline, enforce_origin_trace_quarantine_on_node,
    evaluate_worktree_snapshot_guards, is_env_template_filename, is_markdown_prose_path,
    is_protected_ci_tamper_path, is_protected_orchestrate_path, sha256_bytes, sha256_hex,
    snapshot_worktree_via_temp_git_index, stage_subagent_provisional_candidate,
    verify_non_self_corroboration, verify_sha256_hex_constant_time,
};
pub use suppression_scan::{
    AddedSuppressionLine, line_has_inline_suppression_comment, scan_diff_for_added_suppressions,
    scan_git_diff_added_suppressions_with_head, text_has_inline_suppression_comment,
};
pub use path_globs::{
    PATH_GLOB_MATCH_BOOST, PathGlobMatch, apply_path_globs_filter_and_boost,
    extract_path_globs_from_text, node_matches_active_paths,
};
pub use policy_ratchet::{
    MAX_PERSONAL_PROFILE_BYTES, MAX_POLICY_CONTROLS_BYTES, MAX_POLICY_LOCK_BYTES,
    POLICY_LOCK_FILENAME, POLICY_LOCK_LEGACY_SCHEMA_VERSION, POLICY_LOCK_SCHEMA_VERSION,
    PersonalExpertiseOverlay, PersonalProfile, PolicyControls, PolicyLockfile, PolicyTemplateKind,
    build_constitution_from_template, check_egress_allowed, check_required_axioms,
    check_rule_severities, compute_policy_lock, effective_quorum_floor, egress_strictness_rank,
    find_ancestor_policy_lock_nofollow, merge_personal_profile_into_constitution,
    merge_policy_ratchet, rule_severity_rank, verify_legacy_v1_policy_lock_for_upgrade,
    verify_policy_lock_nofollow, verify_policy_lock_str_canonical, write_policy_lock_nofollow,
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
pub use rcu::{
    ActiveSnapshot, DELTA_OVERLAY_CAPACITY, DeltaOverlay, IVF_ACTIVATION_THRESHOLD, IndexedEdge,
    IndexedNode, IvfIndex, PagedAtomicCounter, RcuIndex, SNAPSHOT_MAGIC_V33, SNAPSHOT_MAGIC_V34,
    load_or_create_snapshot_key, read_verified_snapshot, recover_rcu_index_from_wal,
    search_ivf_cosine_top_k_with_floor, search_snapshot_cosine_top_k_with_floor,
    write_legacy_cxsnap33_snapshot, write_snapshot_atomic, write_verified_snapshot,
};
pub use relay_sync::{
    DEK_SHREDDED_ERR, E2EE_MAC_MISMATCH_ERR, EncryptedPayloadEnvelope, LOCAL_ONLY_EGRESS_FORBIDDEN,
    LocalDekKeyring, RelayApplyOutcome, RelayEventKind, RelayEventPayload, RelayEventSignature,
    RelaySyncEvent, apply_relay_event_to_engine, apply_relay_event_to_engine_at_with_policy,
    apply_relay_event_to_engine_with_policy, build_redacted_tombstone_event,
    canonical_relay_signing_payload, evaluate_relay_event_verdict, export_shareable_event_from_node,
    sign_relay_event_veto_ssh_keygen, verify_relay_event_signatures,
    verify_relay_event_signatures_partitioned,
};
pub use retrieval::{
    MAX_GRAPH_DEGREE, QUERY_LRU_CAPACITY, QueryLruCache, RRF_K, RecallNodeHit, RecallRequest,
    RecallResponse, RevokedDecisionHit, execute_hybrid_recall, execute_hybrid_recall_for_paths,
    fts5_joined_search, generate_csprng_nonce_hex, rrf_fuse_ranked_lists, sanitize_fts5_query,
    xml_escape,
};
pub use rule_packs::{
    InstalledPackArtifact, MAX_RULE_PACK_BYTES, PackAdrEntry, PackAstFixture, PackAstRule,
    PackInstallReceipt, RULE_PACK_SCHEMA_VERSION, RuleEvalSummary, RulePackError, RulePackManifest,
    RulePackVerifyReport, canonical_pack_signing_payload, install_rule_pack_provisional,
    install_rule_pack_provisional_with_options, install_rule_pack_provisional_with_policy,
    load_rule_pack_nofollow, sign_rule_pack_ssh_keygen, verify_rule_pack,
};
#[cfg(test)]
pub use rule_packs::sign_rule_pack_test_ring;
pub use sarif::{
    CORTEX_INFORMATION_URI, MOVED_SYMBOL_SARIF_RULE_ID, SARIF_SCHEMA_URI, SARIF_VERSION,
    SarifArtifactLocation, SarifCodeFlow, SarifDriver, SarifLocation, SarifLog, SarifMessage,
    SarifPhysicalLocation, SarifRegion, SarifReportingConfiguration, SarifReportingDescriptor,
    SarifResult, SarifRun, SarifThreadFlow, SarifThreadFlowLocation, SarifTool,
    build_combined_sarif_log, build_tier1_sarif_log, build_tier2_sarif_log,
    normalize_sarif_artifact_uri, normalize_sarif_level, render_sarif_json_pretty,
    write_sarif_file_nofollow,
};
pub use schema::{
    CORTEX_CODE_SQLITE_DDL, CORTEX_SCHEMA_VERSION, CORTEX_SQLITE_DDL, CONNECTION_INIT_PRAGMAS,
    CortexMeta, EdgeRecord, EdgeRelation, EpistemicStatus, HitlAction, NewEdge, NewNode,
    NodeRecord, NodeType, Reversibility, ScipOccurrence, ScipRelationship, ScipSymbol, Sensitivity,
    StageStatus,
};
pub use scip_assertion::{
    MAX_SCIP_ASSERTION_HOPS, ScipAssertionReport, ScipAssertionViolation,
    ScipAssertionViolationKind, ScipCallGraph, ScipEntrypointSelector, ScipGraphEdge,
    ScipGraphNode, ScipGraphOccurrence, ScipHopStep, ScipPathAssertionRule, ScipSymbolSelector,
    evaluate_scip_assertions_diff, evaluate_scip_assertions_diff_with_changed_files,
    evaluate_scip_assertions_single_graph, load_scip_assertions_from_dir_nofollow,
    load_scip_assertions_from_yaml_str, scip_symbol_matches_glob,
};
pub use scip_graph_intern::{
    FileId, InternedGraphEdge, InternedOccurrence, InternedScipGraph, StringInterner, SymbolId,
};
pub use scip_cache::{
    SCIP_CACHE_HIGH_WATERMARK_BYTES, SCIP_CACHE_TARGET_BYTES, SCIP_DEBOUNCE_WINDOW,
    SCIP_INDEX_TIMEOUT_SECS, SCIP_RAM_16GIB_BYTES, ScipCachePruneReport,
    ScipSingleflightCoordinator, ScipWorkspaceCachePaths, SingleflightOutcome, SingleflightRole,
    TRACKED_LOCKFILES, check_lockfiles_changed, compute_lockfiles_digest,
    compute_workspace_scip_hash, detect_host_total_ram_bytes, ensure_workspace_scip_cache_dirs,
    prune_scip_cache_lru, prune_scip_cache_with_limits, record_cached_lockfiles_digest,
    resolve_workspace_scip_cache_paths, scan_directory_bytes, select_scip_node_options,
};
pub use scip_ingest::{
    MAX_SCIP_INDEX_BYTES, SCIP_EXTERNAL_FILE_SENTINEL, SCIP_ROLE_DEFINITION, SCIP_ROLE_IMPORT,
    SCIP_ROLE_READ_ACCESS, SCIP_ROLE_WRITE_ACCESS, ScipExplicitRelationship, ScipIngestError,
    ScipIngestSummary, ScipNeighborHit, ScipParsedDocument, ScipParsedIndex, ScipParsedOccurrence,
    ScipParsedSymbol, ScipProtoRelationship, decode_scip_index_protobuf,
    encode_scip_index_protobuf, ingest_parsed_scip_index, ingest_scip_file_nofollow,
    ingest_scip_json_str, ingest_scip_protobuf_bytes, parse_scip_json_index,
    query_one_hop_neighbors_for_files,
};
pub use tensor::{
    DeterministicEmbedder, E5_HIDDEN_SIZE, E5_MAX_LENGTH, E5_VOCAB_SIZE, Embedder,
    HfXlmrReferenceTokenizer, PreadEmbeddingTable, QuantFormat, QuantParityEngine,
    SpFairseqTokenizer, TargetQuantBackend, XLMR_BOS_TOKEN_ID, XLMR_EOS_TOKEN_ID,
    XLMR_MASK_TOKEN_ID, XLMR_PAD_TOKEN_ID, XLMR_UNK_TOKEN_ID, active_quant_profile_id,
    attention_masked_mean_pool, cosine_similarity, l2_normalize_in_place, sp_to_xlmr_token_id,
};
pub use ugate::{
    CanonicalUnitParam, ClausePolarity, DefaultFallbackProfile, EnProfile, IngestOrigin,
    LanguageProfile, PragmaticVerdict, TrProfile, UGateCandidateMatch, UGateRoute,
    calibrate_embedder_similarity, extract_canonical_unit_params, extract_stem_set,
    extract_tech_terms, infer_tr_or_en_iso, jaccard_similarity, normalize_e5_anisotropic_cosine,
    normalize_tr_lower, route_ugate_against_candidates, select_language_profile,
    split_contrastive_propositions, split_sentences_for_ingest,
};

use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Canonical product & binary SemVer SSOT derived directly from `[workspace.package] version`
/// in root `Cargo.toml` (`Axis 1`), intentionally decoupled from [`CORTEX_SCHEMA_VERSION`]
/// (`"3.3.0-FINAL"`, `Axis 2` storage & wire schema contract).
pub const CORTEX_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UGateIngestOutcome {
    pub sentence: String,
    pub iso_code: String,
    pub route: UGateRoute,
    pub outbox_id: Option<String>,
    pub quarantined_uid: Option<String>,
}

/// High-level crash-consistent hybrid memory & Exocortex engine uniting `cortex.sqlite`,
/// optional `cortex_code.sqlite`, `ArcSwap<ActiveSnapshot>` RCU, `QueryLruCache`, `Embedder`,
/// and `ArcSwap<Constitution>`.
pub struct CortexEngine {
    cortex_pool: SqlitePool,
    code_pool: Option<SqlitePool>,
    rcu: Arc<RcuIndex>,
    embedder: Arc<dyn Embedder>,
    cache: QueryLruCache,
    constitution: ArcSwap<Constitution>,
    snapshot_path: Option<PathBuf>,
    snapshot_mac_key: Option<[u8; 32]>,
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

        let rcu = {
            let conn = cortex_pool.acquire()?;
            recover_rcu_index_from_wal(&conn, embedder.as_ref(), snapshot_path, mac_key.as_ref())?
        };

        Ok(Self {
            cortex_pool,
            code_pool,
            rcu: Arc::new(rcu),
            embedder,
            cache: QueryLruCache::default(),
            constitution: ArcSwap::from_pointee(Constitution::default_profile()),
            snapshot_path: snapshot_path.map(Path::to_path_buf),
            snapshot_mac_key: mac_key,
        })
    }

    /// Open an isolated in-memory `CortexEngine` (with both `cortex.sqlite` and `cortex_code.sqlite` pools).
    pub fn open_in_memory() -> rusqlite::Result<Self> {
        let cortex_pool = SqlitePool::open_cortex_in_memory(4)?;
        let code_pool = Some(SqlitePool::open_code_in_memory(4)?);
        let embedder: Arc<dyn Embedder> = Arc::new(DeterministicEmbedder::default());
        let rcu = {
            let conn = cortex_pool.acquire()?;
            recover_rcu_index_from_wal(&conn, embedder.as_ref(), None, None)?
        };
        Ok(Self {
            cortex_pool,
            code_pool,
            rcu: Arc::new(rcu),
            embedder,
            cache: QueryLruCache::default(),
            constitution: ArcSwap::from_pointee(Constitution::default_profile()),
            snapshot_path: None,
            snapshot_mac_key: None,
        })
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

    /// Insert a node into SQLite and synchronously publish to `DeltaOverlay` (excluding `PROVISIONAL`).
    pub fn insert_node(&self, new_node: &NewNode) -> rusqlite::Result<NodeRecord> {
        let conn = self.cortex_pool.acquire()?;
        let rec = db::insert_node(&conn, new_node)?;
        let indexed = IndexedNode::from_record(&rec);
        let vec = if indexed.is_live_recallable() {
            self.embedder.embed_passage(&rec.title, &rec.body)
        } else {
            Vec::new()
        };
        self.rcu.upsert_node(Some(&conn), indexed, vec, &rec.updated_at)?;
        Ok(rec)
    }

    /// Approve a HITL mutation and deprecate a node atomically, immediately tombstoning it
    /// across SQLite, `ActiveSnapshot`, `DeltaOverlay`, and `pending_compaction_ops` (`#15`, `#67`).
    pub fn deprecate_node_with_approval(
        &self,
        mutation_id: &str,
        uid: &str,
        actor: &str,
        reason: &str,
        timestamp: &str,
    ) -> rusqlite::Result<NodeRecord> {
        let mut conn = self.cortex_pool.acquire()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let existing = db::get_node_by_uid(&tx, uid)?
            .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
        if matches!(
            existing.epistemic_status,
            EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional
        ) {
            db::request_hitl_mutation(
                &tx,
                mutation_id,
                uid,
                existing.rev_seq,
                HitlAction::Deprecate,
                actor,
                reason,
                timestamp,
            )?;
            db::approve_hitl_mutation(&tx, mutation_id, timestamp)?;
        }
        let updated = db::deprecate_node(&tx, uid, timestamp, reason)?;
        tx.commit()?;
        self.rcu.mark_deprecated(
            Some(&conn),
            &updated.uid,
            updated.rowid_id,
            updated.wal_seq.max(0) as u64,
            timestamp,
        )?;
        Ok(updated)
    }

    /// Replay any SQLite `nodes` and `edges` mutations with `wal_seq > ActiveSnapshot.last_wal_seq`
    /// into the in-memory `RcuIndex`, advancing `ActiveSnapshot.last_wal_seq` (`#15`).
    pub fn sync_rcu_from_wal(&self) -> rusqlite::Result<usize> {
        let conn = self.cortex_pool.acquire()?;
        let base_wal = self.rcu.load_snapshot().last_wal_seq;
        let mut applied = 0usize;

        for rec in db::list_nodes_since_wal_seq(&conn, base_wal)? {
            let indexed = IndexedNode::from_record(&rec);
            if indexed.is_live_recallable() {
                let vec = self.embedder.embed_passage(&indexed.title, &indexed.body);
                self.rcu.upsert_node(Some(&conn), indexed, vec, &rec.updated_at)?;
            } else {
                self.rcu.mark_deprecated(
                    Some(&conn),
                    &rec.uid,
                    rec.rowid_id,
                    rec.wal_seq.max(0) as u64,
                    &rec.updated_at,
                )?;
            }
            applied += 1;
        }

        for edge_rec in db::list_edges_since_wal_seq(&conn, base_wal)? {
            self.rcu.apply_edge_mutation(&edge_rec);
            applied += 1;
        }

        Ok(applied)
    }

    pub fn insert_edge(&self, new_edge: &NewEdge) -> rusqlite::Result<EdgeRecord> {
        let conn = self.cortex_pool.acquire()?;
        let rec = db::insert_edge(&conn, new_edge)?;
        self.rcu.apply_edge_mutation(&rec);
        Ok(rec)
    }

    pub fn deprecate_edge(
        &self,
        edge_id: &str,
        valid_from: &str,
        reason: &str,
    ) -> rusqlite::Result<EdgeRecord> {
        let conn = self.cortex_pool.acquire()?;
        let rec = db::deprecate_edge(&conn, edge_id, valid_from, reason)?;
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
        execute_hybrid_recall_for_paths(
            &self.cortex_pool,
            self.code_pool.as_ref(),
            &self.rcu,
            self.embedder.as_ref(),
            &self.cache,
            req,
            active_paths,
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
    // Sprint 2 (`EP-02` & `EP-03`) High-Level U-Gate, `.md` Sync & Exocortex API
    // ========================================================================

    /// Route a single candidate sentence through `LanguageProfile` Step 0 (`1->2->3`) and
    /// 4-way U-Gate (`AC-02.1`, `AC-02.2`), persisting `QuarantineProvisional` (`PROVISIONAL`),
    /// `ReinforceOnly` (`PagedAtomicCounter`), or `NoveltyQueue` / `MutationQueue` (`outbox_queue`
    /// with inherited `MAX` sensitivity).
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_ugate_sentence(
        &self,
        namespace: &str,
        sentence: &str,
        iso_code_opt: Option<&str>,
        origin: IngestOrigin,
        event_sensitivity: Sensitivity,
        origin_trace_id: Option<&str>,
        now_iso: &str,
    ) -> rusqlite::Result<UGateIngestOutcome> {
        let iso = iso_code_opt.unwrap_or_else(|| infer_tr_or_en_iso(sentence));
        let qvec = self.embedder.embed_query(sentence);
        let snap = self.rcu.load_snapshot();
        // Query across `strictly_local` internally so sensitivity inheritance sees `local_only` nodes!
        let top_raw = snap.search_cosine_top_k(&qvec, namespace, "strictly_local", 5);
        let floor = self.embedder.anisotropy_baseline();

        let candidates: Vec<UGateCandidateMatch> = top_raw
            .into_iter()
            .map(|(n, raw_cos)| UGateCandidateMatch {
                iso_code: infer_tr_or_en_iso(&n.body).to_string(),
                uid: n.uid,
                rowid_id: n.rowid_id,
                title: n.title,
                body: n.body,
                sensitivity: n.sensitivity,
                s_hat_cos: calibrate_embedder_similarity(raw_cos, floor),
            })
            .collect();

        let route = route_ugate_against_candidates(sentence, iso, origin, &candidates);
        let matched_sens: Vec<Sensitivity> = candidates.iter().map(|c| c.sensitivity).collect();

        let mut outbox_id = None;
        let mut quarantined_uid = None;

        match &route {
            UGateRoute::DropTentative | UGateRoute::DropNoise => {}
            UGateRoute::ReinforceOnly { matched_rowid, .. } => {
                // Non-self-corroboration (`AC-06.1`): subagent outputs carrying a non-empty
                // `origin_trace_id` MUST NOT self-reinforce live node counters.
                let is_subagent_trace = origin_trace_id
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_some();
                if !is_subagent_trace {
                    self.rcu.counters().increment(*matched_rowid);
                }
            }
            UGateRoute::QuarantineProvisional { iso_code, .. } => {
                let nonce = generate_csprng_nonce_hex()
                    .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
                let uid = format!("PROV-{}-{}", iso_code.to_ascii_uppercase(), &nonce[..10]);
                let conn = self.cortex_pool.acquire()?;
                let new_node = NewNode {
                    uid: uid.clone(),
                    namespace: namespace.to_string(),
                    node_type: NodeType::Rule,
                    title: format!("Quarantined ({iso_code}) candidate"),
                    body: sentence.trim().to_string(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::Provisional,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: Some(active_quant_profile_id().to_string()),
                    valid_from: now_iso.to_string(),
                    origin_trace_id: origin_trace_id.map(ToOwned::to_owned),
                    review_horizon_days: Some(180),
                    created_at: now_iso.to_string(),
                };
                let rec = db::insert_node(&conn, &new_node)?;
                self.rcu.upsert_node(
                    Some(&conn),
                    IndexedNode::from_record(&rec),
                    Vec::new(),
                    now_iso,
                )?;
                quarantined_uid = Some(uid);
            }
            UGateRoute::NoveltyQueue { .. } => {
                let nonce = generate_csprng_nonce_hex()
                    .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
                let oid = format!("OUTBOX-NOVEL-{}", &nonce[..12]);
                let payload = serde_json::json!({
                    "sentence": sentence.trim(),
                    "iso_code": iso,
                    "route": route,
                })
                .to_string();
                let conn = self.cortex_pool.acquire()?;
                db::enqueue_outbox_with_inherited_sensitivity(
                    &conn,
                    &oid,
                    namespace,
                    "NOVELTY_QUEUE",
                    &payload,
                    event_sensitivity,
                    &matched_sens,
                    origin_trace_id,
                    now_iso,
                )?;
                outbox_id = Some(oid);
            }
            UGateRoute::MutationQueue { target_uid, reason, .. } => {
                let nonce = generate_csprng_nonce_hex()
                    .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
                let oid = format!("OUTBOX-MUT-{}", &nonce[..12]);
                let payload = serde_json::json!({
                    "sentence": sentence.trim(),
                    "iso_code": iso,
                    "target_uid": target_uid,
                    "reason": reason,
                })
                .to_string();
                let conn = self.cortex_pool.acquire()?;
                db::enqueue_outbox_with_inherited_sensitivity(
                    &conn,
                    &oid,
                    namespace,
                    "MUTATION_QUEUE",
                    &payload,
                    event_sensitivity,
                    &matched_sens,
                    origin_trace_id,
                    now_iso,
                )?;
                outbox_id = Some(oid);
            }
        }

        Ok(UGateIngestOutcome {
            sentence: sentence.trim().to_string(),
            iso_code: select_language_profile(iso).iso_code().to_string(),
            route,
            outbox_id,
            quarantined_uid,
        })
    }

    /// Split a raw transcript/text block into sentences (including contrastive `"ise"` propositions)
    /// and route each through `ingest_ugate_sentence`.
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_ugate_text_block(
        &self,
        namespace: &str,
        raw_block: &str,
        iso_code_opt: Option<&str>,
        origin: IngestOrigin,
        event_sensitivity: Sensitivity,
        origin_trace_id: Option<&str>,
        now_iso: &str,
    ) -> rusqlite::Result<Vec<UGateIngestOutcome>> {
        let sentences = split_sentences_for_ingest(raw_block);
        let mut outcomes = Vec::with_capacity(sentences.len());
        for s in sentences {
            outcomes.push(self.ingest_ugate_sentence(
                namespace,
                &s,
                iso_code_opt,
                origin,
                event_sensitivity,
                origin_trace_id,
                now_iso,
            )?);
        }
        Ok(outcomes)
    }

    /// Dirty-buffer safe read-only `.md` file sync with PR frontmatter quarantine (`AC-02.3`).
    pub fn sync_markdown_file(
        &self,
        md_path: &Path,
        namespace: &str,
        now_iso: &str,
    ) -> anyhow::Result<MdSyncResult> {
        let c = self.constitution.load_full();
        sync_markdown_file_readonly(
            md_path,
            namespace,
            &c,
            &self.cortex_pool,
            &self.rcu,
            self.embedder.as_ref(),
            now_iso,
        )
    }

    /// Dirty-buffer safe read-only directory scan for `.md` ADRs (`AC-02.3`).
    pub fn sync_markdown_dir(
        &self,
        dir_path: &Path,
        namespace: &str,
        now_iso: &str,
    ) -> anyhow::Result<Vec<MdSyncResult>> {
        let c = self.constitution.load_full();
        sync_markdown_dir_readonly(
            dir_path,
            namespace,
            &c,
            &self.cortex_pool,
            &self.rcu,
            self.embedder.as_ref(),
            now_iso,
        )
    }

    /// `cortex_steelman_challenge` (`AC-03.2`).
    pub fn steelman_challenge(
        &self,
        req: &SteelmanRequest<'_>,
    ) -> rusqlite::Result<SteelmanChallengeResponse> {
        let c = self.constitution.load_full();
        execute_steelman_challenge(
            &self.cortex_pool,
            self.code_pool.as_ref(),
            &self.rcu,
            self.embedder.as_ref(),
            &self.cache,
            &c,
            req,
        )
    }

    /// `cortex_teach_rule` (`AC-03.2`): rejects `origin_trace_id.is_some()` with `PermissionDenied`
    /// and stages `PROVISIONAL` + `local_only` + `PROMOTE_TEACH_RULE`.
    pub fn teach_rule(&self, req: &TeachRuleRequest<'_>) -> Result<TeachRuleResult, TeachRuleError> {
        execute_teach_rule(&self.cortex_pool, &self.rcu, req)
    }

    /// `cortex approve`: promotes a staged `PROMOTE_TEACH_RULE` node to `HUMAN_VERIFIED`.
    pub fn approve_teach_rule(
        &self,
        mutation_id: &str,
        now_iso: &str,
        reason: &str,
    ) -> rusqlite::Result<NodeRecord> {
        execute_approve_teach_rule(
            &self.cortex_pool,
            &self.rcu,
            self.embedder.as_ref(),
            mutation_id,
            now_iso,
            reason,
        )
    }

    /// `cortex decide`: writes `HUMAN_VERIFIED` directly from local CLI (`AC-03.2`).
    pub fn human_decide(&self, req: &HumanDecideRequest<'_>) -> rusqlite::Result<NodeRecord> {
        execute_human_decide(&self.cortex_pool, &self.rcu, self.embedder.as_ref(), req)
    }

    /// `cortex_socratic_explain` (`AC-03.3`): ZPD analogy bridging `mastery`, `active_growth`, and `code_db`.
    pub fn socratic_explain(
        &self,
        req: &SocraticExplainRequest<'_>,
    ) -> rusqlite::Result<SocraticExplainResponse> {
        let c = self.constitution.load_full();
        execute_socratic_explain(self.code_pool.as_ref(), &c, req)
    }

    /// `cortex_steelman_challenge` enriched with up to `<= 2` routed `.cortex-pack` cartridges (`AC-04.1`, `ADR-0003`).
    pub fn steelman_challenge_with_packs(
        &self,
        req: &SteelmanRequest<'_>,
        packs: &[CortexPack],
        changed_files: &[String],
    ) -> rusqlite::Result<SteelmanChallengeResponse> {
        let mut resp = self.steelman_challenge(req)?;
        let c = self.constitution.load_full();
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
        let pool = self.code_pool.as_ref().ok_or_else(|| {
            ScipIngestError::Io(io::Error::new(
                io::ErrorKind::NotConnected,
                "cortex_code.sqlite pool is not configured on CortexEngine",
            ))
        })?;
        let conn = pool.acquire()?;
        scip_ingest::ingest_scip_file_nofollow_for_namespace(
            &conn,
            namespace,
            sensitivity,
            scip_path,
            commit_sha,
            indexed_at,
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

    /// Execute the namespace-scoped `3-Hop` Chess Critic (`#11`, `AC-04.1`).
    pub fn run_chess_critic_for_namespace(
        &self,
        namespace: &str,
        packs: &[CortexPack],
        changed_files: &[String],
        diff_text: Option<&str>,
        external_candidates: Vec<CriticFinding>,
    ) -> rusqlite::Result<CriticEvaluationReport> {
        let c = self.constitution.load_full();
        evaluate_chess_critic_for_namespace(
            namespace,
            packs,
            self.code_pool.as_ref(),
            &c,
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

    /// Reinforce a node's `PagedAtomicCounter` ONLY when `actor_origin_trace_id` is `None` (`AC-06.1`).
    pub fn corroborate_reinforce_counter(
        &self,
        actor_origin_trace_id: Option<&str>,
        target_uid: &str,
    ) -> Result<u64, OrchestrateCoreError> {
        corroborate_reinforce_node_counter(self, actor_origin_trace_id, target_uid)
    }

    // ========================================================================
    // Phase 6 (`v3.4` Gemini CLI Native Support) Incremental Transcript Sync
    // ========================================================================

    /// Incrementally extract newly appended conversational turns from a Gemini CLI transcript
    /// (`session-*.json` or `.jsonl`), route every new utterance through the epistemic U-Gate
    /// (`IngestOrigin::AutoIngestHook`), and commit `transcript_watermarks` ONLY after U-Gate
    /// routing succeeds (`0` duplicate ingestion across repeated `after-agent` invocations).
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_gemini_transcript_incremental(
        &self,
        transcript_path: &Path,
        home_dir_opt: Option<&Path>,
        session_id_override: Option<&str>,
        namespace: &str,
        event_sensitivity: Sensitivity,
        origin_trace_id: Option<&str>,
        now_iso: &str,
    ) -> anyhow::Result<(GeminiTranscriptDelta, Vec<UGateIngestOutcome>)> {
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
        for utterance in &delta.utterances {
            let mut batch = self.ingest_ugate_text_block(
                namespace,
                utterance,
                None,
                IngestOrigin::AutoIngestHook,
                event_sensitivity,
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
