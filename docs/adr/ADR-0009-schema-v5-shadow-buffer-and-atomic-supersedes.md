---
uid: ADR-0009
title: "SQLite Schema v5, two-tier shadow rule buffer, atomic SUPERSEDES promotion, and MCP cortex_teach_rule primary capture"
epistemic_status: HUMAN_VERIFIED
sensitivity: public
reversibility: one_way_door
path_globs:
  - crates/cortex-core/src/schema.rs
  - "crates/cortex-core/src/db/**"
  - crates/cortex-core/src/exocortex.rs
  - "crates/cortex-cli/src/commands/governance/**"
  - "crates/cortex-cli/src/serve/rpc_admin/**"
  - crates/cortex-cli/src/mcp_stdio/dispatch.rs
  - "crates/cortex-admin/src/queries/**"
risk_tags:
  - security
  - storage
  - schema_migration
  - governance
  - public_api
  - one_way_door
cortex_stamp: a775460e6ec78dd42ed14f09639676841f47e1aaf3bb654d0ea48951a5e9a20d
stamped_blake3: a775460e6ec78dd42ed14f09639676841f47e1aaf3bb654d0ea48951a5e9a20d
stamped_at: 2026-11-27T15:20:48.967847000Z
cortex_bound_blake3: 2efaa29c59584bdc29e9e16b293ce733f3ec531caa23deb7251c578036af916c
---

# ADR-0009: SQLite Schema v5, Two-Tier Shadow Rule Buffer, Atomic `SUPERSEDES` Promotion & MCP `cortex_teach_rule` Primary Capture

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (epistemic_status, stamped_blake3, cortex_sig / cortex_sigs).
- **Scope boundary:** Covers the `one_way_door` Storage Schema v5 and Epistemic Governance Plane for `CORTEX-OS v3.9.0` (`CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5`, extending `ADR-0005`). The ML/U-Gate v2 classification plane (`DecisionHead`, `is_neural_e5()`, `UGateV2Decision`) is governed separately in `ADR-0008`; `two_way_door` bugfixes, CLI `--lang` ergonomics, transcript parsing, eval splits, and modularity refactoring live outside this ADR in the implementation plan.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `requires_checklist_coverage: true`, anchored to `ADR-0005`, `active_pack_ids: ["distributed-sre", "security-stride"]`, `guardian_domains: ["Multi-Tenant Data Privacy, Cryptographic Lifecycle & Compliance (STRICT)", "Inference Token Economics, Cloud Egress & Runaway SaaS Costs (HIGH)", "cartridge:distributed-sre", "cartridge:security-stride"]`, `relevant_axioms: [AX-001 (0.98), AX-002 (0.92), AX-003 (0.95)]`, `prior_failures: [DEC-49AF277CBD37]`). All 9/9 blind spots are answered in [Steelman Coverage](#steelman-coverage).

## Context

Auditing `v3.8.1` (`3.4.0-FINAL`, `ADR-0005`) revealed four irreversible storage and epistemic-governance defects:

1. **Unbuffered Passive HITL Pollution:** Passive transcript hooks write uncorroborated single-session candidates directly into `pending_hitl_mutations`, flooding human review with chat noise.
2. **Broken `SUPERSEDES` Lifecycle:** `pending_hitl_mutations` lacks supersession/similarity metadata, `trg_nodes_guard_verified_hitl` blocks `HUMAN_VERIFIED` deprecation during `PROMOTE_TEACH_RULE`, and all four promotion entry points leave superseded rules `ACTIVE` without `SUPERSEDES` edges or `RcuIndex` tombstones.
3. **Harness Asymmetry in `cortex_teach_rule`:** MCP `cortex_teach_rule` spans 6/6 harnesses (vs 2/6 for `Stop` hooks) yet lacks `supersedes_uid`, `polarity_hint`, and top-3 verified similarity feedback.
4. **Dead State & Split SSOT (`AX-003`):** `node_access_counts` burns write/flush/reload I/O with zero production readers, while `outbox_queue` duplicates HITL items without a worker or UI visibility.

## Decision

### 1. SQLite Migration v5 (`CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5`)

Advance `CORTEX_SCHEMA_VERSION` to **`"3.5.0-FINAL"`** and `PRAGMA user_version` to **`5`**:

1. **Lock Exclusion & Backup:** Refuse migration while `cortex serve` holds the workspace UDS lock. On `user_version < 5`, write a verified `O_NOFOLLOW` `0600` (ancestor-symlink and EUID checked) SQLite Online Backup (`rusqlite::backup::Backup`) to `$CORTEX_HOME/backups/cortex-pre-v5-<utc-ts>.sqlite` and assert `PRAGMA integrity_check = "ok"`.
2. **Atomic Additive DDL & Verification:** Run all Schema v5 DDL and trigger updates in one `BEGIN IMMEDIATE` transaction (`PRAGMA busy_timeout = 5000`, zero `nodes` rebuilds or drops), then immediately verify `PRAGMA foreign_key_check` (`0` violations) and `PRAGMA integrity_check` (`"ok"`).
3. **Rollback & Idempotency:** Auto-restore the pre-v5 backup on any DDL, trigger, FK, or integrity error; startup on `user_version >= 5` is a strict no-op.

### 2. Tier-2 `shadow_rule_candidates` Corroboration Buffer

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

- **Namespace Binding & Bounds (`AX-001`, `AX-002`):** Strictly bound to verified session `namespace` (`ws:<blake3>`); capped at **`256` active rows/namespace** (evicting oldest/lowest-score rows) with a **`14`-day TTL** pruned on ingest and `cortex consolidate`.
- **Cross-Session Corroboration:** Passive `ShadowStage` candidates (`ADR-0008`) scan active same-namespace rows (`embedding_q8`, `< 0.2 ms`). If `cos >= 0.88` and `session_id != last_session_id`, increment `hit_count`; at `hit_count >= 2` (and `promoted_mutation_id IS NULL`), atomically insert Tier-1 `nodes (PROVISIONAL, local_only)` + `pending_hitl_mutations` and stamp `promoted_mutation_id`.
- **Strict `AC-06.1` Subagent Quarantine:** Sessions with `origin_trace_id.is_some()` are strictly forbidden from incrementing `hit_count` or promoting.

### 3. `pending_hitl_mutations` Supersession Metadata, Trigger Contract & Unified Atomic `SUPERSEDES` Promotion

1. **Metadata Columns:** Add nullable `supersedes_uid TEXT` and `related_candidates_json TEXT` (top-3 verified `{uid, title, cosine}` summaries) to `pending_hitl_mutations`.
2. **Trigger & Monotonic Timestamp Contract:** Recreate `trg_nodes_guard_verified_hitl` to authorize `HUMAN_VERIFIED ACTIVE -> DEPRECATED` via an `APPROVED` same-namespace `PROMOTE_TEACH_RULE` where `m.supersedes_uid = OLD.uid` (`m.target_uid != OLD.uid`), while keeping **`CONSTITUTIONAL` nodes strictly immune** (and `PHYSICAL_DELETE_FORBIDDEN` intact). Compute monotonic `apply_ts > MAX(new_node.valid_from, old_node.valid_from)` to satisfy `trg_nodes_monotonic_valid_from`.
3. **Unified Atomic `SUPERSEDES` Promotion:** All four `PROMOTE_TEACH_RULE` entry points — CLI `approve [--supersede]`, TUI/Web UI admin RPC, core `execute_approve_teach_rule`, and legacy `outbox resolve` — share one `BEGIN IMMEDIATE` contract guarded by verified human `ApprovalAttestation` (`ADR-0005` §2.3): validate `target_uid` (`PROVISIONAL`, `rev_seq`, `namespace`) and optional `supersedes_uid` (distinct, same-namespace, `ACTIVE`, `HUMAN_VERIFIED`, non-`CONSTITUTIONAL`); record `hitl_approvals` and mark `APPROVED`; promote `target_uid` to `HUMAN_VERIFIED`; deprecate `supersedes_uid` (`trg_nodes_archive_revision`), insert `(new_uid, old_uid, 'SUPERSEDES', 'ACTIVE')` in `edges`, and enqueue `pending_compaction_ops` (`UPSERT_ACTIVE` + `TOMBSTONE_DEPRECATED`); then update live `RcuIndex` and append `AuditLedgerStore`.
4. **Fail-Closed `local_only` Redaction:** Whenever `effective_egress_mode != "strictly_local"`, redact/clear `related_candidates_json` alongside `target_title` and `reason` for `local_only` (or unreadable) mutations.

### 4. MCP `cortex_teach_rule` 6/6-Harness Primary Capture & Dormant-Table Dispositions (`AX-003`)

1. **6/6-Harness Primary Capture:** Extend `cortex_teach_rule` with optional `supersedes_uid` and `polarity_hint` (`"affirmative" | "negative" | "revocation"`), persist and return top-3 verified `related_candidates`, and preserve strict subagent rejection (`origin_trace_id.is_some()` -> `PermissionDenied`).
2. **Sole HITL SSOT & Dormant Tables:** Freeze `pending_hitl_mutations` as sole HITL SSOT and stop all `outbox_queue` dual-writes. Keep `node_access_counts` and `outbox_queue` dormant in Schema v5 (**zero destructive `DROP TABLE`** in MINOR `v3.9.0`), eliminating 100% of dead writes, flushes, and reloads; defer physical drops to `v4.0.0`.

## Alternatives Considered

1. **Direct passive writes to `pending_hitl_mutations`:** Rejected — single-session chatter floods HITL review and causes approval fatigue.
2. **Separate `PROMOTE_TEACH_RULE` and `DEPRECATE` mutations:** Rejected — leaves contradicting verified rules simultaneously `ACTIVE` across crash/race windows.
3. **Allowing `PROMOTE_TEACH_RULE` to supersede `CONSTITUTIONAL` nodes:** Rejected (`AX-002`, `ADR-0005`) — axioms stay exclusively under L2 Git governance.
4. **Dropping `node_access_counts` and `outbox_queue` in `v3.9.0`:** Rejected — breaks MINOR rollback safety once dead I/O is halted; defer to `v4.0.0`.

## Steelman Coverage

All 9/9 blind spots from the dedicated live `cortex_steelman_challenge` (anchored to `ADR-0005`, `distributed-sre`, `security-stride`, `AX-001`..`AX-003`, `DEC-49AF277CBD37`) are mitigated:

| Blind Spot | Architectural Answer |
| :--- | :--- |
| **`[Core 1 — AX-001]` Irreversibility & rollback under partial failure or retry storms** | Migration v5 refuses active daemon locks, writes a verified `O_NOFOLLOW` `0600` Online Backup (`cortex-pre-v5-*.sqlite`), runs additive DDL in one `BEGIN IMMEDIATE` tx with post-commit `foreign_key_check`/`integrity_check`, and auto-restores on error. Zero dropped tables, monotonic `apply_ts`, and atomic `SUPERSEDES` commits guarantee lossless rollback under crashes or retries. |
| **`[Core 2 — Guardian Watch STRICT & ADR-0005]` Untrusted inputs, BOLA, `local_only` leakage & session-bound auth bypass** | Every shadow, HITL, `cortex_teach_rule`, and `SUPERSEDES` path binds `namespace` solely from verified session claims and rejects cross-namespace, self-UID, or `CONSTITUTIONAL` targets fail-closed. Subagents (`origin_trace_id.is_some()`) are blocked from `cortex_teach_rule` and shadow corroboration (`AC-06.1`), promotions enforce `ApprovalAttestation`, and `related_candidates_json` is redacted whenever `effective_egress_mode != "strictly_local"`. |
| **`[Core 3 — Guardian Watch HIGH, AX-003 & DEC-49AF277CBD37]` `>= 3` proven production use cases & bounded latency/cost** | Grounded in four audited `v3.8.1` failures: HITL queue spam, four promotion paths leaving conflicting rules `ACTIVE`, 2/6-vs-6/6 harness capture asymmetry, and dead `node_access_counts`/`outbox_queue` I/O. Shadow scans (`<= 256` rows, `< 0.2 ms`) and promotions run locally in-process at `$0` remote cost with zero new dependencies. |
| **`[distributed-sre #1]` Downstream stalls at p99: timeout, bounded queue & singleflight** | SQLite enforces `PRAGMA busy_timeout = 5000`, `shadow_rule_candidates` caps at `256` rows/ns (`14`-day TTL), and `cortex_teach_rule` returns a bounded top-3 list with zero external network I/O. Migration refuses concurrent daemon UDS locks while ingest serializes via `transcript_watermarks` and `OnceLock` singleflight init (`ADR-0006`). |
| **`[distributed-sre #2]` N-1 rolling deploy safety: exclusive table lock or in-place column drops** | Schema v5 performs zero `DROP TABLE`, `DROP COLUMN`, or `nodes` rebuilds — only additive DDL and trigger recreation in one sub-ms `BEGIN IMMEDIATE` tx with daemon lock exclusion. Dormant tables keep rollback lossless while pre-`3.5.0` binaries cleanly reject `user_version = 5` writes. |
| **`[distributed-sre #3]` Retry idempotency: worker crash after side-effect commit before ack** | Shadow ingest deduplicates on `UNIQUE(namespace, dedup_hash)`, corroborates only on `session_id != last_session_id`, and stamps `promoted_mutation_id` atomically. Promotion gates on `PROVISIONAL` + `rev_seq` and writes `pending_compaction_ops` in the same tx so `RcuIndex` replay and `AuditLedgerStore` (`UNIQUE(entry_id)`) stay idempotent. |
| **`[security-stride #1]` Session `namespace` (`tenant_id`) solely from verified claims (BOLA)** | All shadow, HITL, `cortex_teach_rule`, admin RPC, and promotion operations read `namespace` exclusively from verified workspace/UDS session claims, rejecting mismatched inputs with `NAMESPACE_BOLA_DENIED`. Queries and triggers scope targets and `supersedes_uid` by `(namespace, uid)`, preventing cross-tenant access. |
| **`[security-stride #2]` Symlink ancestor resolution & `O_NOFOLLOW` on workspace/backup/DB FDs** | Pre-v5 backup/restore, SQLite DB opens, `AuditLedgerStore`, and workspace capability reads validate full ancestor symlink chains, enforce `O_NOFOLLOW`, and verify `0600` mode and EUID ownership. Any symlinked backup directory or target fails closed before migration begins. |
| **`[security-stride #3]` Zero dynamic SQL string concatenation across auth/governance/promotion boundaries** | All Schema v5 DDL and recreated trigger definitions are compile-time static SQL constants. Every runtime query across shadow staging, `cortex_teach_rule`, admin RPC, redaction, and `SUPERSEDES` promotion binds inputs strictly via parameterized `rusqlite` `params![]` with zero string concatenation. |

## Consequences

- **One-way-door commitments:** Schema v5 (`3.5.0-FINAL`, `user_version = 5`), `shadow_rule_candidates` with `AC-06.1` quarantine, `pending_hitl_mutations` supersession columns and `CONSTITUTIONAL`-immune `trg_nodes_guard_verified_hitl`, unified atomic `SUPERSEDES` promotion across all four paths, fail-closed `related_candidates_json` redaction, extended `cortex_teach_rule`, and dormant-table dispositions are durable `v3.9.0+` contracts.
- **Upgrade & compatibility impact:** `v3.9.0+` upgrades `3.4.0-FINAL` automatically with a verified `0600` pre-v5 backup; pre-`3.5.0` binaries reject `user_version = 5` writes, and dormant legacy tables preserve MINOR SemVer until `v4.0.0`.
- **Operational benefits:** Passive noise stays out of HITL queues, approved revisions atomically deprecate superseded rules with `SUPERSEDES` edges and `RcuIndex` tombstones, 6/6 harnesses get conflict-aware `cortex_teach_rule`, and dead counter/outbox write churn drops to zero.
