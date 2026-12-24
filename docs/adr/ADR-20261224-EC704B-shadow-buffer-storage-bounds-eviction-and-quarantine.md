---
uid: ADR-20261224-EC704B
title: "Tier-2 shadow_rule_candidates storage schema, per-session and namespace bounds, eviction tiers, 14-day TTL, and AC-06.1 subagent quarantine"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-24
review_horizon_days: 180
path_globs:
  - crates/cortex-core/src/schema_v5.rs
  - crates/cortex-core/src/db/shadow_ops.rs
  - crates/cortex-core/src/db/shadow_ops/cap.rs
  - crates/cortex-core/src/db/shadow_ops/codec.rs
risk_tags:
  - security
  - storage
  - epistemic
  - governance
  - one_way_door
assumptions:
  - "Passive U-Gate v2 corroboration remains split into a transient Tier-2 SQLite buffer (`shadow_rule_candidates`) ahead of Tier-1 `nodes` (`PROVISIONAL`, `local_only`) and `pending_hitl_mutations`."
  - "Verified-transcript session provenance and two-slot distinctness (`ADR-20261219-BF757B`), calibrated query-to-query matching and live-promotion hygiene (`ADR-20261219-DF5688`), 30-day rejection cooldowns (`ADR-20261219-FAACBC`), operator CLI `--show-shadow`/`--dismiss-shadow` controls (`ADR-20261223-44AC36`), and score-ranked per-block burst capping (`ADR-20261223-BF2BA3`) remain active single-axis companion contracts."
revisit_if:
  - "Tier-2 passive corroboration requires additional persistent columns beyond the existing `shadow_rule_candidates` schema, requiring a forward SQLite migration beyond Schema v6 (`3.6.0`)."
  - "Multi-workspace shadow retention workloads empirically outgrow the `256` rows/namespace or `32` uncorroborated rows/session ceilings or `14`-day base TTL."
cortex_stamp: dfdc5799b624fcf2ade2b350e15f0d005fd9654fdf7ad872f3d18508fd9258cd
stamped_blake3: dfdc5799b624fcf2ade2b350e15f0d005fd9654fdf7ad872f3d18508fd9258cd
stamped_at: 2026-12-24T08:19:35.120731000Z
cortex_bound_blake3: ad61bf94931863d42abd8cdab60362149b3c09898b89a90ce9d42abd9002089b
---

# ADR-20261224-EC704B: Tier-2 `shadow_rule_candidates` Storage Schema, Per-Session & Namespace Bounds, Eviction Tiers, `14`-Day TTL & `AC-06.1` Subagent Quarantine

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Pure single-axis `one_way_door` contract-extraction ADR (`0` Rust edits, `0` SQLite schema migrations — Schema v6 `"3.6.0"`, `user_version = 6` in `ADR-20261222-BD73E9` unchanged; `0` `policy.lock.json` or `managed.lock.json` edits; `0` `unsafe` code): extracts and preserves the foundational Tier-2 `shadow_rule_candidates` buffer storage schema, Q8 embedding and strict UTC timestamp codecs, verified-namespace isolation, `32`-row per-session uncorroborated quota and `256`-row per-namespace eviction contract, `14`-day base TTL, and `AC-06.1` subagent quarantine from retired umbrella `ADR-0009` §2 across `4` exact workspace files. Companion ADR `ADR-20261224-10203A` carries `supersedes: [ADR-0009]` and preserves interactive HITL `SUPERSEDES` promotion, `cortex_teach_rule`, and HITL SSOT dispositions. Active single-axis companion ADRs `ADR-20261219-BF757B` (verified-transcript session provenance & two-slot distinctness), `ADR-20261219-DF5688` (calibrated query-to-query matching, 4-way classification, live-promotion predicate & immutable `PENDING` evidence), `ADR-20261219-FAACBC` (atomic archive-on-reject & 30-day rejection cooldown), `ADR-20261223-44AC36` (`consolidate` `--show-shadow` / `--dismiss-shadow` controls), and `ADR-20261223-BF2BA3` (score-ranked per-block burst capping) remain active and untouched without roll-up.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `suggested_adr_uid: ADR-20261224-EC704B`, `requires_checklist_coverage: true`, `guardian_domains: ["Fail-Closed Path Isolation, Symlink Safety & Harness Guardrails (STRICT)", "cartridge:rust-governance-kernel"]`, `active_pack_ids: ["rust-governance-kernel"]`, anchored to `AX-002`, `AX-005`, `ADR-20261223-BF2BA3`, `ADR-20261219-DF5688`, `ADR-20261219-BF757B`, superseded `ADR-0005` -> `ADR-20261223-80D037`), followed by a live `draft_adr_path` pre-seal audit over this `PROVISIONAL` document verifying clean lint, zero unit conflicts, and 50 incoming SCIP callers across 23 external files (including `ConsolidateTxOutput`, `consolidate_cmd`, and `execute_consolidate_for_workspace_with_embedder` in `crates/cortex-cli/src/commands/consolidate_cmd.rs`). Every blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

Umbrella `ADR-0009` coupled SQLite Migration v5 (`"3.5.0-FINAL"`), passive Tier-2 `shadow_rule_candidates` storage bounds, atomic `SUPERSEDES` promotion, and interactive MCP `cortex_teach_rule` behind broad wildcard globs (`crates/cortex-core/src/db/**`, `governance/**`, `rpc_admin/**`, `queries/**`) matching 47 tracked files. Subsequent single-axis ADRs replaced its raw `cos >= 0.88` matching (`ADR-20261219-DF5688`), its `session_id != last_session_id` check (`ADR-20261219-BF757B`), its rejection lifecycle (`ADR-20261219-FAACBC`), its operator CLI inspection/eviction controls (`ADR-20261223-44AC36`), its per-block burst capping (`ADR-20261223-BF2BA3`), and its Schema v5 storage version (`ADR-20261222-BD73E9` Schema v6 `"3.6.0"`).

Because those companion ADRs explicitly rely on — without restating — the foundational Tier-2 table contract, `256` rows/namespace cap, `32` uncorroborated rows/session quota, `(EvictionTier, updated_at, decision_score)` eviction ordering, `14`-day base TTL, Q8/UTC codecs, and `AC-06.1` subagent quarantine, retiring `ADR-0009` via `ADR-20261224-10203A` requires anchoring these four Tier-2 buffer files cleanly in their own single-axis ADR.

## Decision

### 1. Tier-2 `shadow_rule_candidates` Table Schema & Verified-Namespace Isolation (`schema_v5.rs`, `db/shadow_ops.rs`)

- **Table & Index Contract (`SHADOW_RULE_CANDIDATES_DDL`):** `cortex.sqlite` retains the additive Tier-2 corroboration buffer table and namespace/expiry index with zero destructive DDL:
  ```sql
  CREATE TABLE IF NOT EXISTS shadow_rule_candidates (
      candidate_id TEXT PRIMARY KEY,
      namespace TEXT NOT NULL,
      dedup_hash TEXT NOT NULL,
      text TEXT NOT NULL,
      decision_score REAL NOT NULL,
      embedding_q8 BLOB NOT NULL,
      first_session_id TEXT NOT NULL,
      last_session_id TEXT NOT NULL,
      hit_count INTEGER NOT NULL DEFAULT 1 CHECK (hit_count >= 1),
      promoted_mutation_id TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      UNIQUE(namespace, dedup_hash)
  );
  CREATE INDEX IF NOT EXISTS idx_shadow_ns_exp
      ON shadow_rule_candidates(namespace, expires_at);
  ```
- **Fail-Closed Verified-Namespace Isolation (`AX-001`, `ADR-20261223-80D037`):** Every shadow-buffer query and mutation executes strictly parameterized `rusqlite::params!` SQL scoped to verified workspace/session identity (`ws:<blake3>`):
  - **Read-Only-Safe Lookups (`db/shadow_ops.rs`):** `get_shadow_candidate_by_namespace_and_id`, `get_unpromoted_active_shadow_candidate_by_id`, and `list_shadow_candidates` (capping `limit` at `SHADOW_MAX_ROWS_PER_NAMESPACE` and returning empty on `limit == 0`) reject blank namespaces with `NAMESPACE_BOLA_DENIED` and run plain transaction-free `SELECT` statements so `SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON` callers (such as `cortex consolidate --show-shadow` per `ADR-20261223-44AC36` §3) never attempt a write transaction.
  - **Transactional Upserts & Cap Evictions (`db/shadow_ops.rs`, `db/shadow_ops/cap.rs`):** `upsert_or_corroborate_shadow_candidate_checked_with_policy` rejects blank namespaces with `NAMESPACE_BOLA_DENIED` up front and executes matching, cap enforcement (`enforce_namespace_row_cap`), insertion, corroboration, and promotion inside a nested-safe `BEGIN IMMEDIATE` / `SAVEPOINT cortex_shadow_upsert` envelope.
  - **Atomic Expiry Pruning (`db/shadow_ops/live.rs`, re-exported by `db/shadow_ops.rs`):** `prune_expired_shadow_candidates` (governed alongside live-promotion refresh in `ADR-20261219-DF5688` §1 & §3) runs inside a nested-safe `BEGIN IMMEDIATE` / `SAVEPOINT cortex_shadow_prune` envelope, rejects `Some(blank)` namespaces with `NAMESPACE_BOLA_DENIED`, and allows `None` for cross-namespace maintenance sweeps while preserving `m.target_namespace = shadow_rule_candidates.namespace` in its live-`PENDING` refresh predicate.
- **Corroboration Promotion Threshold (`SHADOW_PROMOTE_HIT_THRESHOLD = 2`):** Reaching `hit_count >= 2` across two distinct verified sessions (`ADR-20261219-BF757B`) under calibrated matching (`ADR-20261219-DF5688`) and cooldown rules (`ADR-20261219-FAACBC`) stages a strictly quarantined Tier-1 `nodes` row (`PROVISIONAL`, `local_only`) plus `PENDING` `PROMOTE_TEACH_RULE` mutation in `pending_hitl_mutations` with zero auto-promotion to `HUMAN_VERIFIED` (`AX-002`).

### 2. Strict `AC-06.1` Subagent Quarantine (`db/shadow_ops.rs`)

- **Input Validation Guard:** At the top of `upsert_or_corroborate_shadow_candidate_checked_with_policy`, blank `namespace` fails closed with `NAMESPACE_BOLA_DENIED`, and blank `dedup_hash`, `text`, or `session_id` or non-finite `decision_score` fails closed with `INVALID_SHADOW_CANDIDATE` ahead of quarantine checks, Q8 encoding, UTC canonicalization, or any write transaction.
- **Unconditional Subagent Exclusion:** Immediately after input validation — before any session provenance classification, Q8 encoding, timestamp canonicalization, cap eviction, or SQLite write — any input with `input.is_subagent == true` OR non-empty trimmed `input.origin_trace_id` MUST return `ShadowUpsertOutcome::SubagentQuarantined` immediately (`0` SQLite writes, `0` `hit_count` increments, `0` HITL promotions).

### 3. Per-Session Quota (`32`), Namespace Cap (`256`) & Tiered Eviction Ordering (`schema_v5.rs`, `db/shadow_ops/cap.rs`)

`enforce_namespace_row_cap` enforces both storage ceilings atomically in a single namespace scan, performing **zero deletions** if either ceiling rejects the newcomer (`ShadowUpsertOutcome::SkippedCapFull`):

- **Three-Level `EvictionTier` Classification (lower tier evicted first):**
  1. `EvictionTier::NonLivePromoted` (`0`): row with `promoted_mutation_id IS NOT NULL` that fails `is_shadow_promotion_live` (`ADR-20261219-DF5688` §1 & §3) — unconditionally evictable regardless of timestamp or score so terminal/stale tombstones never starve live candidates.
  2. `EvictionTier::Unpromoted` (`1`): live unpromoted candidate (`promoted_mutation_id IS NULL` with `hit_count < SHADOW_PROMOTE_HIT_THRESHOLD` or unverified sentinel `first_session_id`).
  3. `EvictionTier::Protected` (`2`): live promoted row (`is_shadow_promotion_live == true`) OR verified corroborated unpromoted row (`!is_unverified_shadow_session_id(&first_session_id) && hit_count >= SHADOW_PROMOTE_HIT_THRESHOLD`) — never evicted by cap pressure.
- **Per-Session Uncorroborated Quota (`SHADOW_MAX_UNCORROBORATED_PER_SESSION = 32`):** Counts `EvictionTier::Unpromoted` rows belonging to the incoming `session_id` (grouping all unverified sentinel rows together via `is_unverified_shadow_session_id`, excluding any row currently targeted by `recycling_candidate_id`). When at or above `32`, sorts own rows ascending by `(canon_updated_at, decision_score, candidate_id)` and validates every required eviction slot (`own_indices.len() - 32 + 1`), evicting only when the newcomer strictly outranks each candidate via `newcomer_strictly_outranks_row` on `(canon_now, normalize_score_for_cmp(decision_score))`; otherwise returns `Ok(false)` (`SkippedCapFull`) with zero deletions.
- **Per-Namespace Row Cap (`SHADOW_MAX_ROWS_PER_NAMESPACE = 256`):** Accounts for own-session evictions and in-place row reuse via `recycling_candidate_id` (used for both first-verified adoption of an unverified row and stale-tombstone recycling). When remaining rows are at or above `256`, sorts remaining candidates ascending by `(eviction_tier, canon_updated_at, decision_score, candidate_id)` and validates all required eviction slots (`remaining_after_own - 256 + 1`, aborting with `Ok(false)` if fewer candidates exist): `Protected` aborts with `Ok(false)` (`SkippedCapFull`), `NonLivePromoted` evicts unconditionally, and `Unpromoted` evicts unless the existing row strictly outranks the newcomer via `row_strictly_outranks_newcomer` on `(canon_updated_at, decision_score)`. Preserving recency-first `(canon_updated_at, decision_score)` ordering complements per-block burst capping (`ADR-20261223-BF2BA3`) without letting stale high-score uncorroborated rows pin slots indefinitely.

### 4. `14`-Day Base TTL, `Q8_0` Embedding Codec & Strict UTC Canonicalization (`schema_v5.rs`, `db/shadow_ops/codec.rs`)

- **Base Retention TTL (`SHADOW_TTL_DAYS = 14`):** `compute_shadow_expires_at` sets `expires_at = canon_now + 14 * 86_400` UTC seconds (failing closed on overflow or year `> 9999`). Expired unpromoted and terminal promoted rows are pruned on ingest and `cortex consolidate` via `prune_expired_shadow_candidates` in `db/shadow_ops/live.rs` (re-exported by `db/shadow_ops.rs`), while live-`PENDING` promoted rows refresh `expires_at` atomically per `ADR-20261219-DF5688` §3.
- **Strict UTC Timestamp Canonicalization (`canonicalize_shadow_utc_iso`):** Normalizes timestamps to exact 20-byte `YYYY-MM-DDTHH:MM:SSZ` format so SQLite lexicographic TTL comparisons (`expires_at <= now_iso` / `expires_at > now_iso`) and `cap.rs` comparisons match exact UTC second ordering; rejects non-UTC offsets, empty fractional seconds, non-existent calendar dates, and trailing garbage with `INVALID_TIMESTAMP`.
- **`Q8_0` Embedding Codec (`encode_embedding_q8`, `decode_embedding_q8`):** Quantizes finite `f32` vectors whose length is a non-zero multiple of `Q8_0_BLOCK_ELEMS` (`32`) into `Q8_0_BLOCK_BYTES` blocks (failing closed with `INVALID_EMBEDDING_DIM` / `INVALID_EMBEDDING_VALUES`), and rejects mismatched decode dimensions cleanly with `None`.
- **Deterministic IDs & Framing Hygiene (`deterministic_shadow_id`, `sanitize_reason_flag_value`):** Derives domain-separated `BLAKE3(domain || "\0" || namespace || "\0" || dedup_hash)` identifiers and strips whitespace, control characters, and delimiter tokens (`,`, `)`, `]`, `;`, `=`) from single-token reason metadata flags.

## Alternatives Considered

1. **Roll Up `ADR-20261219-BF757B`, `ADR-20261219-DF5688`, and `ADR-20261219-FAACBC` Into One Large Shadow ADR:** Rejected — those three ADRs are already clean, single-axis, zero-warning contracts explicitly cited by sealed `ADR-20261223-44AC36` and `ADR-20261223-BF2BA3`; rolling them up adds churn and re-creates an umbrella ADR with zero recall gain.
2. **Bundle Passive Shadow Storage Bounds Into `ADR-20261224-10203A` (Interactive HITL `SUPERSEDES` & `cortex_teach_rule`):** Rejected — passive Tier-2 buffer bounds/eviction/codecs (`cap.rs`, `codec.rs`) and interactive HITL promotion/`cortex_teach_rule`/`rpc_admin` belong to distinct execution planes; keeping them split trims shadow-buffer recall blast radius from 47 files to 4 exact files.
3. **Keep `ADR-0009` Active Indefinitely:** Rejected — `ADR-0009` lacks YAML `amended_by` pointers to `BF757B`, `DF5688`, `FAACBC`, and `BD73E9`, injecting contradicted `cos >= 0.88`, `session_id != last_session_id`, and `3.5.0-FINAL` prose across 47 wildcard-matched files.

## Steelman Coverage

Counter-thesis (`AX-002`, `ADR-20261223-BF2BA3`, `ADR-20261219-DF5688`, `ADR-20261219-BF757B`, superseded `ADR-0005` -> `ADR-20261223-80D037`) and all live + `draft_adr_path` audit blind spots (`cortex_steelman_challenge`, `one_way_door`, `Fail-Closed Path Isolation, Symlink Safety & Harness Guardrails (STRICT)`, `rust-governance-kernel` active, plus 50 incoming SCIP callers across 23 external files):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: Axiom Tension (AX-002)]` Zero agent/subagent self-approval** | Drafted strictly `PROVISIONAL` (`0` Rust edits) awaiting human `/dev/tty` sealing. Preserves `AC-06.1` subagent quarantine (`SubagentQuarantined`, `0` writes) and guarantees shadow corroboration stages strictly `PROVISIONAL` + `local_only` Tier-1 items requiring human `/dev/tty` or SSHSIG approval; leaves `ADR-20261219-DF5688`, `ADR-20261219-BF757B`, and `ADR-20261223-BF2BA3` untouched and fully aligned. |
| **`[2: Guardian Scope (STRICT) & AX-001]` Fail-Closed Path Isolation, Symlink Safety & Harness Guardrails** | Pure contract extraction (`0` Rust or hook changes): preserves all harness `PreToolUse`/`Stop` path-isolation and `O_NOFOLLOW` boundaries, keeps `shadow_rule_candidates` strictly bound to verified workspace namespaces (`NAMESPACE_BOLA_DENIED`) with read-only-safe `SELECT` lookups (`--show-shadow` compatibility under `ADR-20261223-44AC36`), and maintains `NonLivePromoted` eviction priority so terminal tombstones cannot starve live candidates (`ADR-20261219-DF5688`). |
| **`[3: Secondary Axiom (AX-005)]` Zero premature abstractions & SQLite N-1 compatibility** | Pure contract extraction with `0` SQLite DDL migrations (Schema v6 `"3.6.0"`, `user_version = 6` unchanged), `0` new tables or columns, `0` `policy.lock.json` or `managed.lock.json` edits, and full N-1 compatibility with existing v5/v6 `shadow_rule_candidates` rows. |
| **`[4: Superseded Architectural Context (ADR-0005 -> ADR-20261223-80D037)]` Namespace isolation alignment** | Aligns directly with `ADR-20261223-80D037` §1: every `shadow_rule_candidates` lookup, list, cap scan, eviction, prune (`Some(blank)` -> `NAMESPACE_BOLA_DENIED`), and upsert enforces verified workspace namespace isolation with `UNIQUE(namespace, dedup_hash)` and zero cross-tenant leakage. |
| **`[rust-governance-kernel #1–#5]` Symlink/SQL fail-closed, anti-self-approval, `cloud_llm` privacy, zero `unsafe`/bounds/modularity & N-1 compatibility** | Pure documentation/governance contract (`0` Rust edits): `#![forbid(unsafe_code)]` across all 4 files (plus `db/shadow_ops/live.rs`), 100% parameterized `rusqlite::params!` SQL (transaction-free `SELECT` reads; nested-safe `BEGIN IMMEDIATE` / `SAVEPOINT` writes), zero `local_only` or raw path egress (session keys stay hashed digests per `ADR-20261219-BF757B`), bounded `<= 256` namespace / `<= 32` per-session scans (`< 0.2 ms`), untouched `CommandInitPolicy` tiers and modularity ceilings, and zero schema/lockfile/manifest/archived-hash breaks. |
| **`[SCIP 1-hop callers & Fanout]` `ConsolidateTxOutput`, `consolidate_cmd`, `execute_consolidate_for_workspace_with_embedder`, `consolidate_shadow`, `init_cortex_schema` (`50` callers across `23` external files)** | Zero Rust types (`ShadowCandidateRow`, `ShadowUpsertInput`, `ShadowUpsertOutcome`), constants (`SHADOW_MAX_ROWS_PER_NAMESPACE`, `SHADOW_MAX_UNCORROBORATED_PER_SESSION`, `SHADOW_TTL_DAYS`), or function signatures change (`0` code edits); all 50 incoming callers across 23 external files (including `consolidate_cmd.rs`, `consolidate_shadow.rs`, and `db.rs`) remain 100% binary and behaviorally compatible. |

## Consequences

- **One-way-door commitments:** Tier-2 `shadow_rule_candidates` schema (`UNIQUE(namespace, dedup_hash)`, `idx_shadow_ns_exp`), verified-namespace isolation (`NAMESPACE_BOLA_DENIED`) with read-only-safe `SELECT` lookups and nested-safe transactional writes, `AC-06.1` subagent quarantine (`is_subagent` or non-empty trimmed `origin_trace_id` -> `SubagentQuarantined`), `32` uncorroborated rows/session quota, `256` active rows/namespace cap with three-tier `(NonLivePromoted < Unpromoted < Protected, canon_updated_at, decision_score)` eviction ordering, `14`-day base TTL, strict 20-byte UTC timestamp canonicalization, and `Q8_0` embedding codec validation remain durable contracts anchored strictly to their 4 implementing files.
- **Recall & governance impact:** Decouples foundational Tier-2 shadow-buffer storage bounds from `ADR-0009`'s 47-file wildcard umbrella while preserving all active single-axis companion ADRs (`BF757B`, `DF5688`, `FAACBC`, `44AC36`, `BF2BA3`) untouched and zero-warning.
- **Verification contract:** Existing unit and integration suites in `crates/cortex-core/src/db/shadow_ops.rs`, `crates/cortex-core/src/db/shadow_ops/live.rs`, `crates/cortex-core/tests/shadow_corroboration_regressions.rs`, and `crates/cortex-core/tests/ep06_sprint5_acceptance.rs` continue enforcing namespace isolation, `AC-06.1` quarantine, `32`/`256` cap eviction tiers, `14`-day TTL canonicalization/pruning, and `Q8_0` codec invariants as blocking CI checks.
