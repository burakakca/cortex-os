---
uid: ADR-20261223-63CB25
title: "Active symmetric CONFLICTS_WITH graph, H12 edge_revisions hardening, cortex adr conflict, bounded 1-hop co-recall, and NodeType-aware consolidate contradiction classification"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-23
review_horizon_days: 180
amends:
  - ADR-0004
  - ADR-0006
  - ADR-0009
  - ADR-0022
  - ADR-20261222-2B1AED
  - ADR-20261222-9807F7
  - ADR-20261222-BD73E9
  - ADR-20261223-4A6AF8
assumptions:
  - Active CONFLICTS_WITH edges are scoped as a SQLite and RCU local operational conflict graph while team-wide Git and offline dispute visibility remains on signed _cortex/adr_lifecycle.json contest_status.
  - "Existing SQLite Schema v6 (3.6.0, user_version = 6), CXSNAP37 RCU snapshots, policy.lock.json 1.3, and UDS PROTOCOL_VERSION 3.3.0-FINAL already support EdgeRelation::ConflictsWith without schema or wire migrations."
  - "Under non-local egress (cloud_llm), edge revisions, conflict co-recall, conflict attributes, audit entries, consolidation candidates, and active-ADR unit-conflict hints must never disclose local_only endpoints or prose."
revisit_if:
  - Pure-Rust in-process SSHSIG verification lands in CI and a future ADR introduces Git-tracked multi-sig conflict edges in _cortex/adr_lifecycle.json.
  - Future governance requirements extend CONFLICTS_WITH beyond active HUMAN_VERIFIED Decision ADRs to standing rules or cross-workspace graphs.
path_globs:
  - "crates/cortex-admin/src/queries/**"
  - crates/cortex-core/src/lib.rs
  - "crates/cortex-core/src/db/**"
  - crates/cortex-core/src/rcu.rs
  - "crates/cortex-core/src/rcu/**"
  - "crates/cortex-core/src/md_sync*.rs"
  - crates/cortex-core/src/retrieval.rs
  - "crates/cortex-core/src/retrieval/**"
  - "crates/cortex-core/src/adr_health/**"
  - crates/cortex-core/src/exocortex_dialectic.rs
  - crates/cortex-core/src/exocortex_teach.rs
  - crates/cortex-cli/src/cli.rs
  - crates/cortex-cli/src/cli/args_adr.rs
  - "crates/cortex-cli/src/commands/**"
  - "crates/cortex-cli/src/xml_envelope/**"
  - crates/cortex-cli/src/serve.rs
  - "crates/cortex-cli/src/serve/**"
  - crates/cortex-cli/src/ipc/protocol.rs
  - crates/cortex-cli/src/mcp_stdio/dispatch.rs
  - crates/cortex-cli/src/harnesses/patch_shell_scan/cortex_cli_policy_table.rs
  - "crates/cortex-cli/src/harnesses/stateless_fallback/**"
  - crates/cortex-cli/src/harnesses/gemini_legacy.rs
  - crates/cortex-cli/src/harnesses/skills_templates.rs
  - crates/cortex-cli/src/eval_agent_ab.rs
  - crates/cortex-cli/src/eval_quality.rs
  - "crates/cortex-cli/src/eval_quality/**"
risk_tags:
  - security
  - governance
  - graph
  - epistemic
  - one_way_door
cortex_stamp: ee82bf3b9428aa752764843ea8a95a3941e59a8826ade9ba9e31aa9f943bfd40
stamped_blake3: ee82bf3b9428aa752764843ea8a95a3941e59a8826ade9ba9e31aa9f943bfd40
stamped_at: 2026-12-23T12:25:41.457118000Z
cortex_bound_blake3: 8a40adcbf8f9553e28ffa20f16d9a50c0f2fdfa9036c8a2b4bd7209267f8dd19
---

# ADR-20261223-63CB25: Active Symmetric `CONFLICTS_WITH` Graph, `H12` `edge_revisions` Hardening, `cortex adr conflict`, Bounded 1-Hop Co-Recall, and `NodeType`-Aware `consolidate` Contradiction Classification

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` governance, privacy, and graph-lifecycle contract activating `EdgeRelation::ConflictsWith` as a SQLite + RCU local operational conflict graph (`0` SQLite DDL migrations — `CORTEX_SCHEMA_VERSION = "3.6.0"`, `user_version = 6` frozen; `0` RCU snapshot binary changes — `CXSNAP37` frozen; `0` `policy.lock.json` schema changes — `"1.3"` frozen; `0` UDS protocol breaks — `PROTOCOL_VERSION = "3.3.0-FINAL"` frozen with additive `#[serde(default)]` wire fields; `0` new external crate dependencies; `0` `unsafe` code outside `crates/cortex-sys`; `0` archived release hash mutations in `crates/cortex-cli/assets/historical_template_hashes.json`). Narrowly amends `ADR-0004` (symmetric dual-endpoint `src ∪ dst` RBAC conjunction and veto policy on `cortex adr conflict`), `ADR-0006` (`CommandInitPolicy::SqliteOnlyZeroModel` classification for `AdrSubcommand::Conflict`), `ADR-0009` (atomic `SUPERSEDES` conflict cleanup, `adr_unit_conflict` `related_candidates_json` kind, and `cortex_teach_rule` `adr_unit_conflicts` redaction), `ADR-0022` (`&["adr", "conflict"]` in `MUTATING_FORBIDDEN_CLI_PATHS`), `ADR-20261222-2B1AED` (advisory `ADR_ACTIVE_CONFLICT` finding and shared deterministic unit-conflict helpers), `ADR-20261222-9807F7` (lifecycle deprecation conflict cascades, offline dedup hash schema parity, and tight-budget `last_reviewed` shedding), `ADR-20261222-BD73E9` (`H12` `edge_revisions` parity, `SUPERSEDES > AMENDS > CONFLICTS_WITH` precedence, and unified node-retirement link cascades), and `ADR-20261223-4A6AF8` (Steelman dialectic conflict citations and epistemic robustness eval probes). Git-tracked multi-signature conflict ledgers remain strictly outside this contract; all previously sealed ADRs stay strictly byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `suggested_adr_uid: ADR-20261223-63CB25`, `requires_checklist_coverage: true`, `active_pack_ids: ["rust-governance-kernel"]`, matched axioms `AX-001`, `AX-002`, `AX-003`, `AX-004`, and `AX-005`, matched verified records `ADR-20261222-9807F7` and `ADR-20261222-BD73E9`, and SCIP 1-hop callers `crate` in `crates/cortex-admin/src/lib.rs` and `events` in `crates/cortex-admin/src/queries/events.rs`), followed by a live `draft_adr_path` audit pass over this `PROVISIONAL` document verifying clean lint, zero `unit_params_conflict` findings, and declared `amends:` targets. Every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

SQLite Schema v6 (`"3.6.0"`) and `CXSNAP37` RCU snapshots already define `EdgeRelation::ConflictsWith` (`"CONFLICTS_WITH"`), yet four structural governance, privacy, and epistemic gaps remain:

1. **Pre-Existing `H12` Exposure in `cortex-admin` `edge_revisions`:** `AdminReadStore::list_entity_revisions_for_namespace` filters `adr_amendment_revisions` by joining both endpoint `nodes` rows and enforcing `sensitivity IN ('public', 'shareable')` under `redact_local_only_body = true`, but its `edge_revisions` queries perform neither endpoint sensitivity joins nor redaction. Activating production `CONFLICTS_WITH` writes without closing this gap would expose `local_only` endpoint UIDs and conflict `change_reason` strings via `cortex audit revisions --json`.
2. **Dormant Conflict Graph & Missing Lifecycle / Precedence Rules:** `EdgeRelation::ConflictsWith` has zero production writers, no `/dev/tty` declaration or resolution workflow, no canonical symmetric ordering or cross-tenant `edge_id` isolation, no `SUPERSEDES > AMENDS > CONFLICTS_WITH` precedence rules, no retirement cascade when a conflicting ADR is deprecated/archived/downgraded, and no single-pass `O(E)` edge replay or barrier-clamped `QueryLruCache` invalidation in the daemon WAL sync loop.
3. **Unbounded 2-Hop Traversal, `H12` Budget Starvation & Tight-Budget XML Starvation:** `expand_2hop_neighbors` traverses `CONFLICTS_WITH` out to 2 hops and increments its neighbor degree budget before verifying `is_live_recallable()` and `H12` egress visibility, allowing hidden `local_only` or deprecated edges to starve visible neighbors. Separately, `<node>` rendering can starve tight `160–240`-token budgets down to `0` active nodes when optional attributes (`valid_from`, `last_reviewed`, long `amended_by`, `conflicts_with`) inflate header overhead before Stage-2 distillation runs.
4. **Coarse `cortex consolidate` Pairwise Detection & Missing `cortex_teach_rule` ADR Unit Checks:** `cortex consolidate` embeds full bodies irrespective of `NodeType` and stages any high-cosine pair as `HitlAction::Deprecate` under `--stage`, risking unsafe deprecation of polarity-flipped or parameter-conflicting decisions across overlapping or disjoint `path_globs`. Meanwhile, `cortex_teach_rule` checks overlapping axioms and similar standing rules, but does not alert agents or `/dev/tty` `cortex approve` reviewers when a newly taught rule contradicts physical-unit constraints (`ms` / `B`) in an active verified ADR.

## Decision

### 1. Explicit SQLite + RCU Local Scope & Mandatory `H12` `cortex-admin` `edge_revisions` Hardening

1. **Local Operational Conflict Graph Scope:**
   - Scope `EdgeRelation::ConflictsWith` strictly as a **SQLite + RCU local operational conflict graph** using existing `edges` and `edge_revisions` tables (`CORTEX_SCHEMA_VERSION = "3.6.0"`, `user_version = 6`) and `CXSNAP37` (`EdgeRelation::ConflictsWith => 2`).
   - Keep zero-DB `stateless_fallback` honest: offline fallback does not open SQLite and keeps `RecallNodeItem.conflicts_with` empty while hashing `conflicts_with` in `stateless_fallback/dedup_hash.rs` for 4-site dedup schema symmetry. Team-wide Git and offline dispute visibility remains on signed `_cortex/adr_lifecycle.json` `contest_status: "contested"` via `cortex adr review --contest`.
2. **`AdminReadStore::list_entity_revisions_for_namespace` `H12` Hardening (`crates/cortex-admin`):**
   - Harden both namespace-scoped (`ns_opt.is_some()`) and unscoped (`ns_opt.is_none()`) `edge_revisions` SQL branches with `LEFT JOIN nodes s ON s.namespace = e.namespace AND s.uid = e.src_uid` and `LEFT JOIN nodes d ON d.namespace = e.namespace AND d.uid = e.dst_uid`.
   - Evaluate the fail-closed `H12` predicate `(?4 = 0 OR (e.edge_id IS NOT NULL AND s.sensitivity IN ('public', 'shareable') AND d.sensitivity IN ('public', 'shareable')))` **before** `--entity-id` matching so probing a known `local_only`-incident `edge_id` (or orphaned revision row) returns zero rows under `redact_local_only_body = true` (zero existence oracle, zero UID/`change_reason` leak).
   - Compute effective `sensitivity` (`local_only` > `shareable` > `public`, defaulting missing endpoints fail-closed to `local_only`) on every returned edge revision.

### 2. Canonical Symmetric `CONFLICTS_WITH` Lifecycle, Precedence & Unified Retirement Cascade

1. **Canonical Exact-Case Storage & Cross-Tenant Isolation (`db/conflicts_ops.rs`):**
   - Validate UIDs with `is_valid_adr_uid` (`ADR-20261215-2C9408`, repo-agnostic per `ADR-0010`) and reject self-conflicts (`uid_a.eq_ignore_ascii_case(uid_b)`).
   - Resolve endpoints case-insensitively within `namespace` (failing closed on `> 1` case-variants) and perform a case-insensitive cross-namespace BOLA check returning `NAMESPACE_BOLA_DENIED` (`EXIT 78`) on foreign-namespace hits.
   - Order exact stored `NodeRecord.uid` values by `(uid.to_ascii_uppercase(), uid)` -> `(canon_src, canon_dst)` so exact-case SQLite endpoint triggers and RCU adjacency maps remain consistent.
   - Derive a deterministic 64-bit namespace-scoped identifier `EDGE-CONFLICTS-{blake3(namespace)[..16]}-{min_upper}-{max_upper}` (with secondary full-namespace+pair hash disambiguation if a foreign namespace ever owns the primary key), and require `AND namespace = ?` on every `UPDATE edges` statement.
2. **Endpoint Eligibility & Transactional State Transitions:**
   - `--declare` requires BOTH endpoints to be `StageStatus::Active`, `EpistemicStatus::HumanVerified` (rejecting `Provisional` and `Constitutional`), and `NodeType::Decision` (rejecting `Axiom`, `Rule`, `Convention`, `Gotcha`, and `AntiPattern`), and rejects any endpoint marked deprecated in a verified `_cortex/adr_lifecycle.json`.
   - `--resolve` permits resolving an active `CONFLICTS_WITH` edge even if one or both endpoints were later deprecated or downgraded (repairability), returning `EXIT 64` (`NO_ACTIVE_CONFLICT_EDGE`) if no active edge exists in `namespace`.
   - Declaring an already-active pair is an idempotent no-op with zero WAL churn. All `ACTIVE <-> DEPRECATED` transitions advance `valid_from` via `next_monotonic_iso` (honoring `trg_edges_monotonic_valid_from` and archiving revisions via `trg_edges_archive_revision`, which clears `edges.change_reason = NULL` after archiving).
3. **Cross-Relation Precedence (`SUPERSEDES > AMENDS > CONFLICTS_WITH`):**
   - Declaring `CONFLICTS_WITH` fails closed against any active `SUPERSEDES` edge (`CONFLICTS_WITH_SUPERSEDES_COLLISION`) or active `adr_amendments` row (`CONFLICTS_WITH_AMENDS_COLLISION`).
   - All `SUPERSEDES` insertion paths (`md_sync_edges`, `md_sync_lifecycle`, `adr_supersede_link`, `promote_tx`) soft-deprecate any active `CONFLICTS_WITH` edge between `(src, dst)` and replay those deprecations to RCU.
   - Git-canonical `amends:` synchronization (`md_sync_edges`) soft-deprecates conflicting SQLite-local `CONFLICTS_WITH` edges so local operational state never blocks sealed Git canon; interactive `/dev/tty` `cortex adr amend` (strictly when syncing SQLite, preserving `StatelessZeroDb` on file-only `--file`) rejects active `CONFLICTS_WITH` pairs with `AMENDS_CONFLICTS_WITH_COLLISION`.
4. **Unified Node-Retirement Cascade & Atomic Single-Publish RCU Eviction (`rcu/conflicts.rs`):**
   - Provide a shared transactional helper `soft_deprecate_incident_epistemic_links_for_node_in_tx` soft-deprecating BOTH `adr_amendments` and active `CONFLICTS_WITH` edges across every verified-node deprecation, downgrade, veto, and archival path (`db/nodes`, `db/promote_tx`, `md_sync`, `md_sync_lifecycle`, `md_sync_lifecycle_h8` including already-deprecated targets, `adr_cmd`, `adr_supersede_link` + `adr_review_commit`, `adr_sync_guard`, `approve_tx` `DEPRECATE`/`ARCHIVE`, and `rpc_admin/promote_verify` `DEPRECATE`/`ARCHIVE`).
   - Combine amendment/meta eviction and incident `CONFLICTS_WITH` removal into one atomic shallow `ActiveSnapshot` publish under `RcuIndex`'s coordinator lock on both `mark_deprecated_inner` and non-live `upsert_node` (eliminating any transient stale-conflict publish window).
   - Add single-pass `O(E)` batch `RcuIndex::apply_edge_mutations(&[EdgeRecord]) -> bool`, prevent `synced_wal_atomic` regression (`committed_head.max(snap.last_wal_seq)`), and invoke `QueryLruCache::clear_recall_responses()` whenever `record_visible_wal` is barrier-clamped during compaction (both in `serve.rs::sync_external_sqlite_wal` and in-process daemon promotion RPCs).

### 3. Human `/dev/tty` `cortex adr conflict` CLI & Symmetric Dual-Endpoint `ADR-0004` RBAC

1. **CLI Policy & Zero-Model Capability Tier (`ADR-0022`, `ADR-0006`):**
   - Add `cortex adr conflict <UID_A> <UID_B> (--declare | --resolve) --reason <TEXT> [--signer <HANDLE> --sign-key <KEY>] [--workspace <DIR>] [--db <PATH>] [--json]` with a required mutually-exclusive Clap `ArgGroup` and zero subcommand/flag aliases.
   - Register `&["adr", "conflict"]` in `MUTATING_FORBIDDEN_CLI_PATHS` (`ADR-0022`) and classify `AdrSubcommand::Conflict` under `CommandInitPolicy::SqliteOnlyZeroModel` (`ADR-0006`), mechanically prohibiting ML weight loads while permitting lightweight `SqlitePool::open_cortex(db_path, 1)` + `PRAGMA wal_checkpoint(PASSIVE)` + `notify_running_daemon_wal_sync` (strictly when `--db` is omitted, zero `snapshot.bin` write race).
2. **Hardened Execution, Backing-MD TOCTOU & Symmetric Dual-Endpoint RBAC (`ADR-0004`):**
   - Enforce `ensure_human_non_subagent_process`, non-empty `--reason` (`<= 512` chars, zero control characters), `verify_policy_lock_nofollow`, `MaintainersRegistry`, `scan_workspace_backing_adrs` (covering `docs/adr/` and `_cortex/decisions/` with `O_NOFOLLOW` and `ADR_DUPLICATE_UID` checks), `HumanTty::acquire_for_db`, lossless `<U+XXXX>` review card + CSPRNG PIN, post-PIN `verify_governance_and_db_unchanged_post_pin` + backing-MD `raw_blake3` re-verification + `-wal`/`-shm` non-symlink checks, and `guard_default_db_migration_while_daemon_active`.
   - Evaluate two independent symmetric `ADR-0004` scopes (`scope_a` and `scope_b`), each enriched with its own backing Markdown `path_globs`, `risk_tags`, `reversibility`, and constitutional flags (never subtracting recall-only `exclude_path_globs`).
   - Enforce per-node `db_vetoers ∪ md_vetoers` strictly on `--declare`; pass `&[]` for vetoers on `--resolve` (matching `ADR-20261222-9807F7` retirement semantics so vetoed ADRs never deadlock resolution) while enforcing full `scope_a` and `scope_b` quorum and `required_roles`.
   - When the optional team maintainers registry (`maintainers.toml` under `_genesis`) is present, require `--signer` + `--sign-key`, hash a length-prefixed BLAKE3 preimage (`cortex-adr-conflict-v1`) binding `(mode, namespace, canon_src, canon_dst, reason)`, sign and verify that digest under the existing `cortex-adr-v1` SSHSIG namespace keyed to `canon_src` (matching DB-only `cortex adr amend` without introducing a new SSHSIG namespace), and fail closed (`EXIT 78`) if quorum `> 1` cannot be satisfied by a single signer (directing multi-sig team disputes to `cortex adr review --contest` / `--co-sign`). When absent, fail closed if `policy.lock.json` quorum floor exceeds `1`.
   - Record an `"ADR_CONFLICT"` entry in `audit_ledger`; whenever either endpoint is `local_only` or unloaded, omit `target_uid` and redact endpoint UIDs, `edge_id`, and `reason` (`"sensitivity_redacted": true`).

### 4. Bounded 1-Hop Co-Recall, Tight-Budget XML Shedding & Full Surface Parity

1. **1-Hop Graph Isolation & `H12` Pre-Filter Starvation Fix (`retrieval/graph.rs`):**
   - Exclude `EdgeRelation::ConflictsWith` from `expand_2hop_neighbors` (`adj_out` and `adj_in`), and verify `is_live_recallable() && sensitivity.is_allowed_for_egress(effective_egress)` **before** incrementing `out_taken`/`in_taken` so hidden `local_only` or deprecated edges never starve visible neighbors.
   - Add bounded 1-hop `append_conflicting_peer_nodes` (`MAX_CONFLICT_CO_RECALL_PER_SEED = 2`, `MAX_CONFLICT_CO_RECALL_TOTAL = 4`, `CONFLICT_RRF_WEIGHT = 0.25`) scanning both `adj_out` and `adj_in` with strict liveness and `H12` pre-filtering, sorted deterministically by `(peer_canonical_valid_from DESC, edge.wal_seq DESC, peer_uid ASC)`.
2. **Compact UID-Only XML Framing, BPE Accounting & Progressive Shedding (`xml_envelope/`):**
   - Resolve up to `MAX_CONFLICTS_WITH_RESOLVED = 32` sorted `H12`-filtered peer UIDs (keeping 4th+ conflict mutations visible to `SessionDedupCache`) and render UID-only `conflicts_with="..."` capped at `MAX_CONFLICTS_WITH_ITEMS = 3` and `MAX_CONFLICTS_WITH_ATTR_BYTES = 96` post-escape UTF-8 bytes with `" (+N)"` overflow suffix and char-by-char XML-safe truncation (zero overhead when empty).
   - Feed `amended_by` and `conflicts_with` into `BpeSampleCounter` and Stage-1 `header_tokens`.
   - Under tight budgets, progressively shed optional attributes (`Full -> CompactAmendedBy -> DropLastReviewed -> DropValidFrom`, always preserving `conflicts_with`, `contest_status`, and `review_due`) against `active_ceiling` **first** (with Stage-2-aware headroom and fit-failure retry) before expanding into `<code_symbols>` / `<review_reminders>` tail reserve.
3. **Full Consumer Parity:**
   - Mirror `conflicts_with` across `retrieval/xml_render.rs`, `SocraticResponse.related_decisions`, all live `RecallNodeItem` builders (`rpc_handlers`, `bootstrap_recall`), all 4 `SessionDedupCache` hash sites (domain-separated `b"cortex-dedup-conflicts-with-v1\0"`), read-only `cortex adr health` (`AdrHealthSeverity::Warning` `ADR_ACTIVE_CONFLICT` requiring both endpoints visible, live recallable, and neither ledger-deprecated nor superseded on disk), `cortex adr site` (deduplicated sorted bidirectional `"Conflicts with:"` badges in static HTML and inline JS with `H12` exclusion), `adr_review_card` pre-seal previews (explicit `H12` SQL join + `ACTIVE`/`HUMAN_VERIFIED` check), and bi-directional Steelman dialectic (`exocortex_dialectic.rs`).

### 5. `ADR-0008`-Pure `NodeType`-Aware `consolidate` Classification & `cortex_teach_rule` Active-ADR Unit Hints

1. **Language-Agnostic `NodeType`-Aware 3-Tier `cortex consolidate` Classification (`consolidate_conflicts.rs`):**
   - Distill 1 normative vector per verified node (`<= 384` tokens, capped at `MAX_CONSOLIDATE_PAIRWISE_NODES = 1000` with additive `pairwise_truncated: bool`), skipping pairs already linked by active `adr_amendments`, `SUPERSEDES`, or `CONFLICTS_WITH`.
   - Extract normative clauses across all 6 `NodeType` variants without any static natural-language negation or heading denylist (`ADR-0008`): `NodeType::Decision` uses strict normative decision headings falling back to `extract_structured_clauses`; both heading-less `Decision` nodes and non-`Decision` types use `strip_node_metadata_headers` while retaining `title` subject tokens for unit-clause matching.
   - Classify unlinked pairs into 3 deterministic tiers:
     1. **`unit_params_conflict`** (advisory only, never staged under `--stage`): conflicting same-dimension physical units (`ms` / `B`, SI/IEC nominal equivalence preserved) with shared clause subject (`clauses_share_subject`), gated by symmetric brace-expanded `maintainers::globs_overlap` OR capability-calibrated cosine (`>= 0.78` when `embedder.is_neural_e5()`, else `>= 0.24`).
     2. **`duplicate_pair`** (safe to stage `HitlAction::Deprecate` under `--stage`): zero unit conflicts AND identical canonicalized verbatim normative text (NFC + lowercase + collapsed whitespace), identical `node_type`, identical normalized `path_globs`, and identical `exclude_path_globs`. Orient `primary_uid` by `Constitutional > Public > Shareable > LocalOnly` so higher-visibility or constitutional nodes are never proposed for deprecation in favor of a `local_only` copy; forbid `--stage` from staging `DEPRECATE` against `Constitutional` targets OR whenever `primary_uid` is `LocalOnly` and `secondary_uid` is `Public`/`Shareable` (preventing `local_only` UID disclosure through admin pending-HITL reason text).
     3. **`semantic_overlap`** (advisory only, never staged under `--stage`): zero unit conflicts, non-verbatim, cosine `>= threshold` (default `0.85`) — guiding human adjudication via `cortex adr conflict`, `cortex adr review --contest`, or manual supersession.
2. **Active-ADR Unit-Conflict Hints on `cortex_teach_rule` & `/dev/tty` `cortex approve`:**
   - Unconditionally scan live recallable `Active` + `HumanVerified` + `NodeType::Decision` nodes across both `snap.nodes` and `snap.delta` (skipping `exclude_uid` and `supersedes_uid`, capped at `<= 4` deterministic matches sorted by `uid ASC`) whenever a taught rule contains unit-bearing clauses.
   - Persist all local matches (including `local_only`) in `pending_hitl_mutations.related_candidates_json` with real ADR `uid` and governance-critical `kind: "adr_unit_conflict"` (automatically enforcing fail-closed `H12` sensitivity checks in admin RPCs and surfacing pre-PIN warnings in `/dev/tty` `cortex approve`).
   - Return strictly `H12`-filtered entries in additive `TeachRuleResponse.adr_unit_conflicts` (`PROTOCOL_VERSION = "3.3.0-FINAL"` preserved), double-filtered and stripped of `sensitivity` in `redact_teach_rule_response_for_egress`.
3. **Epistemic Robustness Evals & Managed Skills:**
   - Expand `eval_quality` epistemic robustness probes (`7 -> 10`) covering 1-hop `CONFLICTS_WITH` co-recall / `H12` / progressive XML shedding / dedup / RCU eviction, `cortex-admin` `edge_revisions` `H12` redaction, and 3-tier `consolidate` + `cortex_teach_rule` active-ADR unit-conflict hints.
   - Document human `/dev/tty`-only `cortex adr conflict` in `SKILL_CORTEX_ADR_MD` and `SKILL_CORTEX_WORKFLOW_MD` while keeping `CORE_GOVERNANCE_BODY_*`, all four harness rule constants, `CURSOR_ADR_MDC`, 6-line `MCP_SERVER_INSTRUCTIONS`, and archived `historical_template_hashes.json` entries untouched.

## Relationship to Prior ADRs / Amended Clauses

Narrow additive amendments only: YAML `supersedes` is omitted and all previously sealed ADRs stay strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0004`** (§2, §3) | Extends symmetric dual-endpoint `src ∪ dst` domain-scoped RBAC conjunction, length-prefixed `cortex-adr-conflict-v1` preimage signing under existing `cortex-adr-v1` SSHSIG, and `--declare` veto enforcement (`&[]` vetoers on `--resolve`) to `cortex adr conflict`. | Maintainer scopes, `[[approval_policies]]`, multi-sig `cortex_sigs`, `cortex-adr-veto-v1`, and uniform fail-closed rejection of unsigned `/dev/tty` whenever `_genesis/maintainers.toml` exists. |
| **`ADR-0006`** (§2) | Classifies `AdrSubcommand::Conflict` under `CommandInitPolicy::SqliteOnlyZeroModel` (SQLite read/write allowed; zero ML model weight loads). | Triple-target neural runtime, `crates/cortex-sys` FFI isolation, `StatelessZeroDb` tier, and runtime capability guard mechanics. |
| **`ADR-0009`** (§3, §4) | Extends atomic `SUPERSEDES` promotion in `promote_tx` to soft-deprecate conflicting `CONFLICTS_WITH` edges, adds `"adr_unit_conflict"` `ShadowRelatedEvidence` kind to `related_candidates_json`, and adds `H12`-redacted `TeachRuleResponse.adr_unit_conflicts`. | Schema v5 shadow buffer, atomic `promote_teach_rule_atomic`, 2-session corroboration, and `H12` candidate redaction. |
| **`ADR-0022`** (§1, §2) | Registers `&["adr", "conflict"]` in `MUTATING_FORBIDDEN_CLI_PATHS` with zero aliases and recursive Clap DFS parity. | Complete read-only vs. mutating CLI classification table, anti-infer/anti-alias guarantees, and six-harness shell guard enforcement. |
| **`ADR-20261222-2B1AED`** (§2, §3) | Adds read-only `AdrHealthSeverity::Warning` `ADR_ACTIVE_CONFLICT` finding to `cortex adr health` (requiring both endpoints visible, live recallable, and active) and exposes deterministic unit-clause helpers for `consolidate` and `cortex_teach_rule`. | `StatelessZeroDb` `cortex adr health`, advisory `DOC-14`, `DOC-05` SCIP freshness gating, WAL-safe RO SQLite opener, and all existing drift findings. |
| **`ADR-20261222-9807F7`** (§3, §4) | Extends lifecycle deprecation/H8 handlers to cascade-deprecate incident `CONFLICTS_WITH` edges, adds `conflicts_with` to `stateless_fallback/dedup_hash.rs`, permits tight-budget shedding of `last_reviewed` while preserving `contest_status`/`conflicts_with`, and checks verified ledger deprecation on `cortex adr conflict --declare`. | Signed `_cortex/adr_lifecycle.json`, `CXSNAP37`, solo host pins, offline revocation parity, `cortex adr review`, and explicit deferral of agent-written `adr_drift_flags`. |
| **`ADR-20261222-BD73E9`** (§3, §4, §5) | Extends `AdminReadStore::list_entity_revisions_for_namespace` `H12` endpoint sensitivity filtering to `edge_revisions`, establishes `SUPERSEDES > AMENDS > CONFLICTS_WITH` precedence (Git `amends:` overrides SQLite-local `CONFLICTS_WITH`; interactive `adr amend` DB sync rejects active conflicts), allows tight-budget `CompactAmendedBy` (`<= 64 B` UID-only) shedding, clarifies `StrictFilter`/`exclude_path_globs` behavior on 1-hop conflicting peers (dropping excluded peers while retaining `conflicts_with="..."` on the matched seed), and unifies node-retirement link cascades across both `adr_amendments` and `CONFLICTS_WITH`. | YAML 1.2 parser parity, conditional frontmatter digest binding, Schema v6 (`"3.6.0"`), `H12` `amended_by` co-recall, recall-only `exclude_path_globs`, and `cortex adr amend`. |
| **`ADR-20261223-4A6AF8`** (§2, §3) | Extends bi-directional Steelman dialectic (`HitEpistemicSignals` and brief rendering) to treat active `H12`-filtered `conflicts_with` peers as challengeable signals, and expands epistemic robustness eval probes (`7 -> 10`). | Hardened 5-stage `draft_adr_path` trust boundary, bounded zero-`ssh-keygen` drift bridge, `revocation_kind` differentiation, sanitized `governance_events` receipts, and stateless `cortex-adr-adversarial-review` prompt. |

## Alternatives Considered

1. **Store `CONFLICTS_WITH` in `_cortex/adr_lifecycle.json` Immediately (Schema `"1.1"`):** Rejected — containerized CI (`Dockerfile.ci`) currently lacks `openssh-keygen` and team ledger verification ignores `--policy-approved`. Scoping `CONFLICTS_WITH` as a SQLite + RCU local operational conflict graph activates immediate conflict governance with zero schema/CI breakage while keeping team-wide Git disputes on existing `contest_status: "contested"`.
2. **Keep 2-Hop Traversal for `CONFLICTS_WITH` in `expand_2hop_neighbors`:** Rejected — conflicting ADRs often span disparate subsystems, causing transitive 2-hop context pollution and token starvation. Restricting `CONFLICTS_WITH` to bounded 1-hop co-recall (`<= 2/seed`, `<= 4` total, `0.25x` RRF) surfaces direct contradictions without polluting budgets.
3. **Auto-Deprecate High-Cosine Paraphrases or Use a Static Negation Lexicon in `cortex consolidate`:** Rejected (`ADR-0008`, `AX-002`) — static negation word lists violate language-agnostic purity, and auto-staging non-verbatim high-cosine pairs risks deprecating polarity-flipped decisions or disjoint-scope ADRs. Restricting `--stage` auto-deprecation to strict canonicalized verbatim equivalence with matching `node_type`, `path_globs`, and `exclude_path_globs` (oriented `Constitutional > Public > Shareable > LocalOnly`) eliminates polarity-flip and cross-scope hazards mathematically.
4. **Leave `cortex-admin` `edge_revisions` Unfiltered Until a Separate Audit Ticket:** Rejected (`AX-003`) — writing operational conflict reasons and UID-bearing `edge_id`s into `edges` / `edge_revisions` while `cortex audit revisions --json` emits unredacted `edge_revisions` would immediately introduce an `H12` `local_only` exfiltration vector.

## Steelman Coverage

Counter-thesis (`AX-002`, `ADR-20261222-9807F7`, `ADR-20261222-BD73E9`) and every live blind spot (`cortex_steelman_challenge`, `one_way_door`, `ADR-20261223-63CB25`):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: Axiom Tension (AX-002)]` Zero agent self-approval & `PROVISIONAL` quarantine** | `&["adr", "conflict"]` is `MutatingForbidden` (`ADR-0022`) and requires `ensure_human_non_subagent_process`, `/dev/tty` lossless review card + CSPRNG PIN, post-PIN governance + backing-MD `raw_blake3` TOCTOU checks, and symmetric dual-endpoint `ADR-0004` `src ∪ dst` RBAC conjunction. In `cortex consolidate --stage`, `unit_params_conflict` and `semantic_overlap` remain strictly advisory and `Constitutional` targets are never staged for deprecation. |
| **`[2: Secondary Axiom (AX-003)]` Fail-closed `cloud_llm` default & `H12` `local_only` isolation** | `AdminReadStore::list_entity_revisions_for_namespace` filters both `ns_opt.is_some()` and `ns_opt.is_none()` `edge_revisions` branches via endpoint `nodes` sensitivity joins BEFORE `--entity-id` matching; `expand_2hop_neighbors` and 1-hop `append_conflicting_peer_nodes` pre-filter `H12` visibility before counting budgets; `adr_health`, `adr_site_cmd`, `review_support`, `SocraticResponse`, Steelman dialectic, `audit_ledger` `"ADR_CONFLICT"` entries, `consolidate` `duplicate_pair` orientation, and `cortex_teach_rule` `adr_unit_conflicts` (`redact_teach_rule_response_for_egress` + `rpc_admin` real-UID checks) all enforce fail-closed `local_only` isolation. |
| **`[3: Bi-Directional Premise Check (ADR-20261222-9807F7)]` Deferring agent-written drift tables while addressing reality drift** | Upholds `ADR-20261222-9807F7`'s deferral of agent-written `adr_drift_flags` tables and keeps Schema v6 (`"3.6.0"`), `CXSNAP37`, `policy.lock.json` `"1.3"`, and `PROTOCOL_VERSION` frozen. `CONFLICTS_WITH` edges are strictly human `/dev/tty`-authored operational links on the existing `edges` table, while Git-wide disputes remain on `_cortex/adr_lifecycle.json`. |
| **`[Additional Precedent (ADR-20261222-BD73E9)]` Amendment provenance, Git supremacy & `exclude_path_globs`** | Preserves `amends ∩ supersedes == ∅`, grants Git-canonical `amends:` supremacy over SQLite-local `CONFLICTS_WITH` during `md_sync`, gates interactive `AMENDS_CONFLICTS_WITH_COLLISION` checks strictly to DB-syncing `cortex adr amend` (preserving `StatelessZeroDb` on file-only `--file`), keeps `exclude_path_globs` recall-only (never subtracted from `scope_a`/`scope_b`), and matches `adr_amendment_revisions`'s `H12` filter on `edge_revisions`. |
| **`[Matched Axiom (AX-005)]` Concrete production drivers & N-1 compatibility** | Reuses existing `edges`, `edge_revisions`, `CXSNAP37`, `adr_health::conflicts`, and `maintainers::globs_overlap` primitives directly across three concrete operational needs (`cortex-admin` `H12` closure, human `/dev/tty` conflict tracking + 1-hop recall, and `consolidate`/`teach_rule` contradiction safety) with zero speculative abstractions and 100% N-1 compatibility across SQLite, snapshots, UDS wire DTOs, `policy.lock.json`, and archived template hashes. |
| **`[Matched Axioms (AX-001, AX-004)]` & `[rust-governance-kernel]` Symlink/`O_NOFOLLOW`, parameterized SQL, zero `unsafe`, `CommandInitPolicy`, bounded I/O, modularity, and N-1 compatibility** | All new modules enforce `#![forbid(unsafe_code)]`, static parameterized SQL, `O_NOFOLLOW` backing-MD scanning + post-PIN `-wal`/`-shm` non-symlink checks, `CommandInitPolicy::SqliteOnlyZeroModel` on `cortex adr conflict`, zero static stop-word/negation lexicons (`ADR-0008`), bounded 1-hop co-recall (`<= 2/seed`, `<= 4` total) and `consolidate` caps (`<= 1000` nodes, `<= 384` tokens/node), sibling extraction keeping every file below modularity ceilings, and zero schema/snapshot/lockfile/archived-hash breaks. |
| **`[SCIP 1-hop callers]` `crates/cortex-admin/src/lib.rs` & `crates/cortex-admin/src/queries/events.rs`** | `AdminReadStore::list_entity_revisions_for_namespace` retains its exact public signature and `AdminEntityRevisionItem` schema; only the SQL endpoint-sensitivity join and effective `sensitivity` value tighten fail-closed under `redact_local_only_body = true`, keeping all `cortex-admin` callers and `sqlite_table_exists` guards 100% compatible. |

## Consequences

- **Positive:** Operators gain a cryptographically authorized `/dev/tty` workflow to declare and resolve explicit ADR conflicts without breaking sealed Markdown immutability, agents receive bounded 1-hop conflict context and Steelman/Socratic/health/portal warnings without tight-budget starvation or `H12` leaks, `cortex-admin` `edge_revisions` closes a latent `local_only` disclosure vector, `cortex consolidate` eliminates unsafe polarity-flip and cross-scope auto-deprecations, and `cortex_teach_rule` + `/dev/tty` `cortex approve` catch active-ADR unit contradictions before promotion.
- **Negative / Operational Trade-offs:** `CONFLICTS_WITH` edges are workstation SQLite-local until a future Git-tracked conflict ledger lands after pure-Rust SSHSIG CI support (team-wide offline disputes use `cortex adr review --contest`); `cortex adr conflict` in team repos with quorum `> 1` fails closed under a single signer (directing multi-sig disputes to `cortex adr review --contest` / `--co-sign`); `cortex consolidate --stage` no longer auto-stages non-verbatim paraphrases as `DEPRECATE` (intentional safety trade-off); and updating `SKILL_CORTEX_ADR_MD` and `SKILL_CORTEX_WORKFLOW_MD` triggers expected `DOC-10` drift until human `/dev/tty` `cortex upgrade` refreshes managed copies.
