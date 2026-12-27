---
uid: ADR-20261227-E037AA
title: "Buffer-only passive Tier-2 shadow corroboration, zero-model variant clustering, and signal-only cortex inbox"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-27
review_horizon_days: 180
amends:
  - ADR-20261219-DF5688
  - ADR-20261219-FAACBC
  - ADR-20261223-BF2BA3
  - ADR-20261226-DEAFC9
assumptions:
  - "SQLite Schema v6 (`3.6.0`, `PRAGMA user_version = 6`), `CXSNAP38`, `policy.lock.json` (`1.3`), `managed.lock.json`, and UDS `PROTOCOL_VERSION = \"3.3.0-FINAL\"` remain frozen with zero migrations."
  - "Passive `ShadowStage` writes zero Tier-1 `PENDING` rows; explicit commands (`cortex_teach_rule`, `cortex consolidate --stage|--stage-shadow`, `cortex decide`) and passive `EscalateConflict` remain the active staging paths into `pending_hitl_mutations`."
  - "Tier-2 schema/bounds (`256` rows/ns, `32` uncorroborated/session, `14`-day TTL), `AC-06.1` quarantine (`ADR-20261224-EC704B`, with `hit_count >= 2` now marking Tier-2 corroboration/protection rather than passive auto-promotion), verified provenance (`ADR-20261219-BF757B`), and `SqliteOnlyZeroModel` controls (`ADR-20261223-44AC36`) stay in force."
revisit_if:
  - "Passive `EscalateConflict` false positives exceed 1–2 items/week in steady-state use, warranting tighter gating or an optional local NLI cross-encoder (`ADR-20261223-DC0E2E`)."
  - "Workloads require exact session sets beyond two stored slots (`first_session_id`, `last_session_id`) for `hit_count >= 3` variant corroboration."
path_globs:
  - crates/cortex-core/src/adr_health/unit_scan.rs
  - crates/cortex-core/src/db/shadow_ops.rs
  - "crates/cortex-core/src/db/shadow_ops/**"
  - crates/cortex-core/src/ugate/ingest.rs
  - crates/cortex-core/src/ugate/ingest_stage.rs
  - crates/cortex-admin/src/queries/shadow.rs
  - crates/cortex-cli/src/commands/inbox_cmd.rs
  - crates/cortex-cli/src/commands/inbox_scan.rs
  - crates/cortex-cli/src/commands/consolidate_cmd.rs
  - crates/cortex-cli/src/commands/consolidate_shadow.rs
  - crates/cortex-cli/src/commands/consolidate_display.rs
  - crates/cortex-cli/src/serve/ingest_worker.rs
  - "crates/cortex-cli/src/eval_ugate_v2/**"
risk_tags:
  - security
  - epistemic
  - governance
  - cli
  - one_way_door
cortex_stamp: 2566812a55b67681d24fe13c3249c8a38190eeb83544d6f966375d2c7b943814
stamped_blake3: 2566812a55b67681d24fe13c3249c8a38190eeb83544d6f966375d2c7b943814
stamped_at: 2026-12-27T20:41:03.638272000Z
cortex_bound_blake3: 35ce0d4bc2d2124c718761710429b15b27fa74441561efd183555e74c840e976
---

# ADR-20261227-E037AA: Buffer-Only Passive Tier-2 Shadow Corroboration, Zero-Model Variant Clustering, and Signal-Only `cortex inbox`

## Context

Passive U-Gate v2 ingestion previously auto-promoted corroborated Tier-2 `shadow_rule_candidates` (`hit_count >= 2`) into Tier-1 `nodes` (`PROVISIONAL`, `local_only`) and `pending_hitl_mutations`, while `cortex inbox` counted unpromoted `corroborated_shadow` inside `summary.total_actionable`. Recurring workflow prompts cross `hit_count >= 2`, flooding `cortex inbox` without `cortex_teach_rule` or a verified-rule conflict.

Decoupling passive shadow harvesting from Tier-1 `pending_hitl_mutations` restores inbox signal while keeping zero-loss corroboration (`silent_false_corroboration_rate == 0.0`), zero DDL/wire churn, and conflict escalation.

## Decision

1. **Buffer-Only Passive `ShadowStage`:**
   - Passive `ShadowStage` writes only to `shadow_rule_candidates` (`0` Tier-1 `nodes`, `pending_hitl_mutations`, or `RcuIndex` writes). Retiring `ShadowUpsertOutcome::PromotedToHitl` for `CorroboratedVariant { primary_candidate_id, variant_candidate_id, cosine }` makes passive auto-promotion unrepresentable at compile time.
   - **`Exact` / `Verbatim`:** On unpromoted verified rows, distinct-verified-session repeats increment `hit_count += 1` in place (`promoted_mutation_id` stays `NULL`), returning `Corroborated { already_promoted_mutation_id: None, .. }`, even under `ShadowInsertPolicy::CorroborateExistingOnly` (live-promoted `Some(..)`, same-session/unverified `DuplicateSameSession`, and `ADR-20261219-BF757B` §2 `hit_count = 1` adoption stay unchanged).
   - **Zero-loss `Variant`:** Distinct-verified-session paraphrases (`cos >= 0.93`, `!unit_params_conflict`) against an active unpromoted verified row `matched` never mutate `matched.hit_count`, `last_session_id`, or `text`. `CorroborateExistingOnly` yields `SkippedCapFull`. `AllowNovelInsert` transiently guards `matched` from self-eviction at the `256`-row cap (`SkippedCapFull` with zero deletions/TTL refresh if none evictable), inserts/recycles incoming text (`hit_count = 1`), refreshes `matched.expires_at`/`updated_at` post-write, counts toward `UGATE_MAX_SHADOW_INSERTS_PER_BLOCK`, and returns `CorroboratedVariant`. Same-session, unverified, and live-promoted `Variant` hits stay `Inserted` (or `SkippedCapFull`); unrelated later inserts keep halves in `EvictionTier::Unpromoted`.
   - Passive `EscalateConflict` stays in Tier-1 `pending_hitl_mutations` under `ADR-20261225-461687`.

2. **Zero-Model Q8 Variant Clustering (`SqliteOnlyZeroModel`):**
   - `cortex consolidate` (listings/`--show-shadow`), `cortex inbox`, and `cortex-admin` query active unpromoted rows via SQL `promoted_mutation_id IS NULL` inside the `256`-row cap, computing same-namespace `effective_hits` and `variant_siblings` from stored `embedding_q8` (`cos >= 0.93`, `!unit_params_conflict`, both verified/unpromoted, distinct non-empty verified sessions; `variant_siblings` excludes verbatim-equal rows and ranks `(cosine DESC, candidate_id ASC)`). `cortex-admin` clusters full per-namespace slices (`<= 256`, grouped for `None`) before applying `limit` and preserves `redact_local_only`.
   - `effective_hits` adds distinct verified sibling sessions outside `{first_session_id, last_session_id}`. Two slots store 100% of sessions for `hit_count <= 2` (exact at `effective_hits >= 2`; bounded approximation for `hit_count >= 3`).
   - Variant tags hash sibling `first_session_id` (else `last_session_id` on overlap) via `BLAKE3` (`SHADOW-VARIANT:<sibling_candidate_id>:<12hex>`); all DTOs omit raw session IDs and `embedding_q8`.

3. **Explicit `--stage-shadow` Promotion & Blocking Precision Gate:**
   - `cortex consolidate --stage-shadow` is the sole promotion path from `shadow_rule_candidates` to `pending_hitl_mutations` (`actor = 'cortex_consolidate_shadow'`, `PROVISIONAL` + `local_only`, `/dev/tty` or SSHSIG approval required).
   - Staging attaches cap-exempt evidence in order: top `4` `shadow_variant` entries (untruncated text; overflow noted in reason while `--show-shadow` shows all), `prior_rejection`/`prior_deprecation` across primary + top-4 variant texts (neural) and primary/top-sibling dedup hashes (never blocking), single-query SQLite `adr_unit_conflict` across primary + top-4 variant texts (capped at `4`), and top `3` live-`PENDING` `related_pending` siblings (`embedding_q8`, including unit conflicts). Verified and `"constitutional"` entries stay capped at `MAX_RELATED_RULE_CANDIDATES` (`ADR-20261225-7E6822`).
   - Blocking `eval_ugate_v2` precision gates (`report_only: false`) enforce zero passive Tier-1 writes, locked `blind_holdout` (`100%`), `TopicNeighbour` ceilings (`<= 5%` overall, `<= 1/8` per language), `unit_change_corroboration_rate == 0.0`, positive recall (`>= 90%`), and `silent_false_corroboration_rate == 0.0` across Tier-2 storage and explicit staging evidence.

4. **Signal-Only `cortex inbox`:**
   - `InboxSummary.total_actionable` sums `pending_hitl + pending_grants + overdue_standing_grants + provisional_adrs` (excluding `corroborated_shadow`).
   - `InboxSummary.corroborated_shadow`, `single_hit_shadow`, and `InboxReport.corroborated_shadow` stay populated in `--json` (`SqliteOnlyZeroModel`, zero sidecars, N-1 Schema v4 safe). Human stdout replaces the corroborated-shadow block with one dimmed footer pointer to `cortex consolidate --all-shadow` when passive candidates exist.

## Relationship to Prior ADRs / Amended Clauses

Narrow amendment only (no `supersedes`; sealed ADRs stay byte-immutable).

| Prior ADR | Clause Amended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-20261219-DF5688`** (§1–§2, §4) | Passive `ShadowStage` stays buffer-only (`CorroboratedVariant` replaces auto-promotion); `shadow_variant`/`related_pending` attach during `--stage-shadow`; precision gates cover passive corroboration plus staging evidence. | `τ = 0.93`, `unit_params_conflict` exclusion, immutable `PENDING` evidence, `SHADOW-VARIANT:*` non-local scrubbing, live-promotion predicate, live-`PENDING` TTL refresh, and all §4 blocking thresholds. |
| **`ADR-20261219-FAACBC`** (§2–§3) | Retires passive 30-day rejection scans & deprecated auto-re-proposal on `ShadowStage`; `--stage-shadow` scans primary/top-4 variant texts & primary/top-sibling hashes for cap-exempt `prior_rejection`/`prior_deprecation`. | Atomic archive-on-reject (`reject_tx`), `node_revisions` overlay, unified live-promotion recycling, and passive `EscalateConflict` 30-day cooldown (`ADR-20261225-461687`). |
| **`ADR-20261223-BF2BA3`** (§3) | `CorroboratedVariant` counts toward `UGATE_MAX_SHADOW_INSERTS_PER_BLOCK` and yields `SkippedCapFull` under `CorroborateExistingOnly`; `Exact`/`Verbatim` corroboration and verified adoption continue past burst caps. | Structural prefilter hygiene, exact-target-UID `DropDuplicate`, score-ranked deferred ordering, and per-block novel insert budgeting. |
| **`ADR-20261226-DEAFC9`** (§3) | Excludes `corroborated_shadow` from `total_actionable`, replaces the human shadow block with one dimmed footer, and clusters `corroborated_shadow` via Q8 `effective_hits`. | `MutatingForbidden`, subagent `EXIT 78`, `SqliteOnlyZeroModel` zero-sidecar purity, N-1 Schema v4, sanitized DTOs, and exit-code precedence. |

## Alternatives Considered

1. **Tighten Auto-Promotion Heuristics (`two_way_door`):** Rejected — workflow prompts still leak into `pending_hitl_mutations` across sessions.
2. **Add Variant-Link Tables/Columns:** Rejected (`AX-005`) — forces Schema v7 when `<= 256`-row Q8 clustering runs in `< 1.5 ms` with zero DDL/models.
3. **Demote `EscalateConflict`:** Deferred — verified-rule conflicts merit review (`ADR-20261225-461687`); revisit above `1–2/week` FPs.

## Consequences

- Passive `ShadowStage` is buffer-only (`0` Tier-1 writes), `--stage-shadow` is the sole shadow-to-HITL gateway with zero-loss evidence, and `cortex inbox` stays signal-only.
- `Stop`-hook `ShadowStage` drops 64-node neural rejection scans, lowering passive latency while preserving lifecycle context at staging.

## Steelman Coverage

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[AX-005]` N-1 compatibility & zero premature abstractions** | Zero DDL, snapshot, lockfile, or UDS wire migrations (`3.6.0` / `user_version = 6`, `CXSNAP38`, `policy.lock.json` `1.3`, `managed.lock.json`, `3.3.0-FINAL` frozen). Historical `query_shadow_review_outcomes_30d` (`actor = 'shadow_buffer_corroboration'`) and `cortex inbox --json` stay backward-compatible. |
| **`[AX-004]` Zero `unsafe`, zero-model tiers, zero lexicons & Modularity v2** | `#![forbid(unsafe_code)]`, zero static lexicons, `SqliteOnlyZeroModel` preserved on `inbox`/`--show-shadow`/`--all-shadow`, bounded `<= 256` row scans, and all modified/new modules respect `<= 750/1,200` file and `<= 100/150` (or shrink-only legacy) prod fn ceilings (`promote_matched_shadow_candidate_in_tx` retired). |
| **`[ADR-20261223-BF2BA3]` Premise check** | Preserves structural prefilter, exact-UID `DropDuplicate`, and score-ranked per-block burst caps while updating `CorroborateExistingOnly` so novel `Variant` inserts cap to `SkippedCapFull` and existing `Exact`/`Verbatim` repeats still corroborate. |
| **`[AX-001]` Fail-closed SQL, privacy & sidecar boundaries** | Unpromoted queries filter `namespace = ?1 AND promoted_mutation_id IS NULL` in parameterized SQL; `inbox` keeps `open_sqlite_readonly_wal_safe(..., false)` zero-sidecar purity and N-1 Schema v4 `sqlite_table_exists` guards; `SHADOW-VARIANT:*` hashes sessions with `BLAKE3` and all DTOs omit raw session IDs and `embedding_q8`. |
| **`[ADR-0005 -> ADR-20261223-80D037]` Namespace isolation & provenance** | Q8 clustering rejects cross-namespace pairs and unverified sentinels; passive `ShadowStage` writes zero Tier-1 rows; staged rows stay `PROVISIONAL` + `local_only` until `/dev/tty` or SSHSIG approval. |
| **`[Rejected Option: ADR-20261225-7E6822]` Do not make `"constitutional"` cap-exempt** | `build_staged_shadow_evidence_json` keeps `"constitutional"` and verified neighbors strictly capped at `MAX_RELATED_RULE_CANDIDATES`, reserving cap-exemption for `shadow_variant`, `prior_rejection`, `prior_deprecation`, `adr_unit_conflict`, and `related_pending`. |
| **`[SCIP 1-hop caller]` `crates/cortex-admin/src/queries/shadow.rs`** | Preserves `AdminShadowCandidateItem` and `redact_local_only`; loads full active unpromoted namespace slices (`<= 256`, grouped per namespace for `None`) before computing `effective_hits` and applying caller `limit`. |
| **`[SCIP 1-hop dependency]` `SqlitePool` (`crates/cortex-core/src/db.rs`)** | Write transactions remain short atomic `BEGIN IMMEDIATE` / `SAVEPOINT` envelopes with zero model inference inside locks; read-only `inbox`, `--all-shadow`, and `--show-shadow` use `open_sqlite_readonly_wal_safe`. |
| **`[rust-governance-kernel #1–#3]` N-1 compat, anti-self-approval (`AC-06.1`), fail-closed `cloud_llm`** | Archived template hashes and lockfiles remain untouched; `AC-06.1` subagent quarantine and `/dev/tty` + SSHSIG approval gates remain intact; `local_only` shadow targets and `SHADOW-VARIANT:*` entries stay fail-closed scrubbed on non-`strictly_local` endpoints. |
