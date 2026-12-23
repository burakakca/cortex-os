---
uid: ADR-20261223-44AC36
title: "Zero-model cortex consolidate shadow controls (--show-shadow, --dismiss-shadow), unconditional subagent quarantine, and AX-001 SQLite chain defense"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-23
review_horizon_days: 180
amends:
  - ADR-0006
  - ADR-0009
  - ADR-0022
  - ADR-20261219-DF5688
  - ADR-20261219-FAACBC
assumptions:
  - "Existing SQLite Schema v6 (3.6.0, user_version = 6) and policy.lock.json 1.3 remain frozen without DDL or lockfile migrations."
  - All cortex consolidate invocations remain strictly local-terminal-only (MutatingForbidden in ADR-0022) and carry unpromoted user-transcript shadow text alongside Tier-1 local_only nodes.
  - Tier-2 shadow_rule_candidates eviction via --dismiss-shadow is operationally distinct from Tier-1 PHYSICAL_DELETE_FORBIDDEN on nodes/edges and from Tier-1 cortex reject 30-day cooldowns.
revisit_if:
  - "Future operator workflows require a dedicated ReadOnlySafe shadow inspection surface outside cortex consolidate, which must enforce cloud_llm local_only redaction and subagent quarantine."
  - Operators require batch-dismiss limits above MAX_STAGE_SHADOW_IDS or interactive TUI parity for Tier-2 shadow buffer cleanup.
path_globs:
  - crates/cortex-cli/src/cli/args_daemon.rs
  - crates/cortex-cli/src/commands/consolidate_cmd.rs
  - crates/cortex-cli/src/commands/consolidate_display.rs
  - crates/cortex-cli/src/commands/consolidate_shadow.rs
risk_tags:
  - security
  - governance
  - cli
  - one_way_door
cortex_stamp: 3232e9b805fe2b3a3cca7c88dbbd0d9e33c925ca86dee985a9a5158e55f48703
stamped_blake3: 3232e9b805fe2b3a3cca7c88dbbd0d9e33c925ca86dee985a9a5158e55f48703
stamped_at: 2026-12-23T15:57:34.871222000Z
cortex_bound_blake3: 0b268f1e024c009a7c8818f13cc5889996283bba5dcdfefddd6f23aa80e70c4d
---

# ADR-20261223-44AC36: Zero-Model `cortex consolidate` Shadow Controls (`--show-shadow`, `--dismiss-shadow`), Unconditional Subagent Quarantine, and `AX-001` SQLite Chain Defense

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (epistemic_status, stamped_blake3, cortex_sig / cortex_sigs).
- **Scope boundary:** Single-axis `one_way_door` operator-CLI plane contract for `cortex consolidate` Tier-2 shadow buffer inspection, eviction, terminal presentation, and local-boundary enforcement (`0` SQLite DDL migrations — `CORTEX_SCHEMA_VERSION = "3.6.0"`, `user_version = 6` frozen; `0` `policy.lock.json` or `managed.lock.json` edits; `0` new external crate dependencies; `0` `unsafe` code outside `crates/cortex-sys`). Narrowly amends `ADR-0006` §2 (`CommandInitPolicy::SqliteOnlyZeroModel` classification for **both** `--show-shadow` and `--dismiss-shadow`), `ADR-0009` §2 (atomic subagent-blocked Tier-2 `--dismiss-shadow` eviction strictly on active unpromoted rows and grouped shadow display), `ADR-0022` §1–§2 (zero-alias `MutatingForbidden` registration of `--all-shadow`, `--show-shadow`, and `--dismiss-shadow`, reinforced by unconditional binary subagent `EXIT 78` quarantine across all `consolidate` modes), `ADR-20261219-DF5688` §2–§3 (forbidding `--dismiss-shadow` on promoted rows to preserve live-`PENDING` `related_pending` and dedup invariants), and `ADR-20261219-FAACBC` §2 (distinguishing Tier-2 `--dismiss-shadow` eviction with zero cooldown from Tier-1 `cortex reject` 30-day rejection cooldowns). Display preview counts and batch size caps stay `two_way_door` tunables within these invariants. Passive U-Gate v2 ingestion hygiene and burst capping are governed independently by `ADR-20261223-BF2BA3`; all previously sealed ADRs stay strictly byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `suggested_adr_uid: ADR-20261223-44AC36`, `requires_checklist_coverage: true`, `active_pack_ids: ["rust-governance-kernel"]`, axioms `AX-001`, `AX-002`, `AX-004`, `AX-005`, matched verified records `ADR-0022` and `ADR-20261219-FAACBC`, and SCIP 1-hop references on `crates/cortex-cli/src/cli/args_daemon.rs`). Every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

`cortex consolidate` previously rendered up to `256` single-hit (`hits = 1`), 96-character truncated `shadow_rule_candidates` entries flat alongside urgent Tier-1 findings (`unit_params_conflict`, `duplicate_pair`, `expired_review_horizon`, `stale_provisional`) without verified/unverified provenance, full-text inspection, or an atomic way to clear noisy unpromoted rows ahead of the 14-day TTL. Adding inspection and eviction controls exposed three operator-plane security and UX invariants that must be locked down atomically:

1. **Zero-Model Offline Usability (`ADR-0006` §2):** Both inspecting a shadow candidate (`--show-shadow`) and dismissing junk unpromoted shadow candidates (`--dismiss-shadow`) are pure SQLite operations. Routing `--dismiss-shadow` through `LazyStatefulAllowed` forces neural E5 model initialization and an unnecessary $O(N^2)$ pairwise scan over up to `1,000` Tier-1 nodes, breaking offline/model-free (`CORTEX_EMBEDDER=none`) dismissal.
2. **Consistent Binary Subagent Quarantine (`ADR-0022`, `AC-06.1`):** Because every `cortex consolidate` invocation is `MutatingForbidden` in agent shells and outputs private unpromoted user-transcript shadow text alongside Tier-1 `local_only` nodes, restricting binary `CORTEX_ORIGIN_TRACE_ID` (`EXIT 78`) checks to only mutating flags or `--show-shadow` leaves bare `cortex consolidate` and `cortex consolidate --all-shadow --json` open under direct-invocation bypasses.
3. **Full `AX-001` Symlink-Chain & SQLite Sidecar Defense:** Checking only leaf `fs::symlink_metadata` on custom `--db` paths permits symlinked parent directory traversal (`--db /tmp/evil_symlink_dir/cortex.sqlite`) and symlinked `-wal`/`-shm` sidecars.

## Decision

### 1. Zero-Alias `MutatingForbidden` CLI Surface & Dual `SqliteOnlyZeroModel` Fast Paths (`args_daemon.rs`, `consolidate_display.rs`, `consolidate_shadow.rs`)

Amend `ADR-0006` §2 and `ADR-0022` §1–§2 for `ConsolidateArgs`:

- **Zero-Alias Flags & Mutual Exclusion (`args_daemon.rs`):** Add `--all-shadow`, `--show-shadow <CANDIDATE_ID>`, and `--dismiss-shadow <CANDIDATE_ID>...` (repeatable or comma-separated, bounded to `MAX_STAGE_SHADOW_IDS` = `16` IDs/run as a `two_way_door` tunable) with zero Clap aliases. Declare **both** `--show-shadow` and `--dismiss-shadow` mutually exclusive with `--stage`, `--stage-shadow`, `--all-shadow`, `--threshold`, and each other (enforced both declaratively in Clap and defensively in `run_consolidate_cli_args_with_context`). Every `cortex consolidate` invocation remains `MutatingForbidden` in agent shells (`ADR-0022`).
- **Dual `CommandInitPolicy::SqliteOnlyZeroModel` Tier (`ADR-0006` §2):** Classify `Commands::Consolidate(args) if args.show_shadow.is_some() || !args.dismiss_shadow.is_empty()` under `CommandInitPolicy::SqliteOnlyZeroModel`. Neither `--show-shadow` nor `--dismiss-shadow` may invoke `resolve_embedder_selection_mode`, load neural model weights, or scan Tier-1 `nodes` — keeping both sub-millisecond and offline-safe even when model weights are absent or `CORTEX_EMBEDDER=none`.

### 2. Unconditional Binary Subagent Quarantine & Full `AX-001` SQLite Chain Defense (`consolidate_display.rs`)

- **Unconditional Subagent `EXIT 78` Guard:** At the top of `run_consolidate_cli_args_with_context`, unconditionally check `inspect_current_process_origin_trace()` / `CORTEX_ORIGIN_TRACE_ID` and fail closed with `POLICY_TAMPER_DETECTED` (`EXIT 78`) across **every** `cortex consolidate` mode — bare dry-run, `--all-shadow`, `--show-shadow`, `--dismiss-shadow`, `--stage`, and `--stage-shadow` — ahead of usage validation (`> 16`, empty/duplicate IDs, threshold), DB path checks, SQLite opens, and model loading.
- **Full Root-to-Leaf `--db` Symlink-Chain, EUID & Sidecar Validation (`check_db_path_safe`):** Reject empty paths, NUL bytes, and `..` (`Component::ParentDir`) traversal up front; fail closed if `current_dir()` fails on a relative path; verify the full ancestor-to-leaf component chain via `cortex_core::fs_safe::verify_no_symlink_chain_full` (preserving macOS OS root symlinks `/tmp`, `/var`, `/etc` while rejecting any user symlinked parent/grandparent directory or `ELOOP`); require the leaf DB to be an existing regular non-symlink file owned by the current EUID; and inspect SQLite `-wal`, `-shm`, and `-journal` sidecars via `fs::symlink_metadata` (rejecting any symlink, non-regular file such as a FIFO, foreign EUID, or non-`NotFound` stat failure). All tamper conditions — including `POLICY_TAMPER_DETECTED` errors propagated from `guard_default_db_migration_while_daemon_active` — fail closed with `POLICY_TAMPER_DETECTED` (`EXIT 78`, emitting `"error": "POLICY_TAMPER_DETECTED"` in `--json`).

### 3. Read-Only `--show-shadow`, Atomic Tier-2 `--dismiss-shadow` Eviction & Grouped Terminal-Safe Stdout (`consolidate_shadow.rs`, `consolidate_display.rs`, `consolidate_cmd.rs`)

Amend `ADR-0009` §2, `ADR-20261219-DF5688` §2–§3, and `ADR-20261219-FAACBC` §2:

- **Strictly Read-Only `--show-shadow <CANDIDATE_ID>`:** Validate non-empty ID before disk I/O, derive namespace via `compute_workspace_namespace_readonly` (zero workspace token writes), open SQLite via `SqlitePool::open_cortex_readonly` (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`, zero schema migrations or SQL writes), return identical `"unknown or out-of-namespace"` diagnostics for missing and foreign-namespace IDs (zero BOLA oracle), report expired same-namespace rows with `expired: true`, escape all untrusted fields through `escape_for_terminal_review`, and omit raw `first_session_id`, `last_session_id`, and `embedding_q8` in both human and `--json` views.
- **Fast Atomic Tier-2 `--dismiss-shadow <CANDIDATE_ID>...` Eviction (`execute_dismiss_shadow_for_workspace`):** Validate IDs (`<= 16`, non-empty, unique) before disk I/O, derive namespace via `compute_workspace_namespace_readonly`, guard active daemon migrations via `guard_default_db_migration_while_daemon_active`, open SQLite via `SqlitePool::open_cortex(db_path, 1)`, and inside one `BEGIN IMMEDIATE` transaction:
  1. Validate **every** requested ID in verified `namespace` as active (`expires_at > canon_now`) and strictly unpromoted (`promoted_mutation_id IS NULL`) **before** any deletion or TTL pruning (failing atomically with zero writes on unknown, foreign, expired, or already-promoted IDs — preserving live-`PENDING` `related_pending` and exact-repeat dedup invariants in `ADR-20261219-DF5688` §2–§3).
  2. Execute parameterized `DELETE FROM shadow_rule_candidates WHERE candidate_id = ?1 AND namespace = ?2 AND promoted_mutation_id IS NULL` asserting `changed == 1` per row (rolling back all-or-nothing on mismatch).
  3. Run `prune_expired_shadow_candidates`, count remaining `shadow_active` and `shadow_unpromoted`, commit, execute `PRAGMA wal_checkpoint(PASSIVE)`, and emit a dedicated `DismissShadowReport` (`ok`, `dry_run: false`, `dismissed_shadow_ids`, `shadow_pruned`, `shadow_active`, `shadow_unpromoted`, `now_iso`) with terminal-escaped human stdout.
  4. Explicitly: `--dismiss-shadow` performs Tier-2 buffer eviction (distinct from Tier-1 `PHYSICAL_DELETE_FORBIDDEN` on `nodes`/`edges`/`adr_amendments`), writes `0` `pending_hitl_mutations` and `0` `audit_ledger` rows, and triggers zero rejection cooldown (`ADR-20261219-FAACBC` §2 — dismissed sentences may re-enter `shadow_rule_candidates` on future transcripts unless filtered or rejected via Tier-1 `cortex reject`).
- **Grouped Terminal-Safe Human Stdout & Additive JSON Parity (`consolidate_display.rs`, `consolidate_cmd.rs`):** In standard `cortex consolidate` human output, render Tier-1 consolidation findings ahead of the Tier-2 shadow buffer, highlight `hits >= 2` candidates first, surface `verified`/`unverified` provenance via `is_unverified_shadow_session_id`, collapse excess `hits == 1` rows beyond `DEFAULT_SHADOW_PREVIEW_LIMIT` (initial default `5`, `two_way_door` tunable) unless `--all-shadow` is passed, and pass every untrusted field through `escape_for_terminal_review`. Preserve all candidates in `--json` with strictly additive `shadow_hits` and `shadow_verified` fields on `ConsolidateCandidate`.

## Relationship to Prior ADRs / Amended Clauses

Narrow amendment only: YAML `supersedes` is omitted and all previously sealed ADRs stay strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0006`** (§2) | Classifies **both** `cortex consolidate --show-shadow` and `cortex consolidate --dismiss-shadow` under `CommandInitPolicy::SqliteOnlyZeroModel` (`0` ML weight loads, `0` embedder initialization, `0` Tier-1 node scans). | Triple-target `multilingual-e5-small` runtime, `StatelessZeroDb` hooks, `crates/cortex-sys` FFI isolation, `LazyStatefulAllowed` for full `consolidate` analysis/`--stage`/`--stage-shadow`. |
| **`ADR-0009`** (§2) | Adds grouped Tier-1/Tier-2 shadow stdout rendering, read-only `--show-shadow`, and fast atomic subagent-blocked `--dismiss-shadow` Tier-2 eviction strictly on active unpromoted rows (`promoted_mutation_id IS NULL`, `<= 16`/run, `0` HITL/`audit_ledger` writes). | `256` rows/ns cap, `32` uncorroborated/session quota, `14`-day TTL, `AC-06.1` subagent quarantine, `pending_hitl_mutations` sole HITL SSOT, Tier-1 `PHYSICAL_DELETE_FORBIDDEN`, atomic `SUPERSEDES`. |
| **`ADR-0022`** (§1–§2) | Registers zero-alias `--all-shadow`, `--show-shadow`, and `--dismiss-shadow` flags on `consolidate` as `MutatingForbidden` in agent shells and reinforces all `consolidate` modes with unconditional binary subagent `EXIT 78` quarantine. | Clap-derived exhaustive leaf classification, `ReadOnlySafe` allowlist discipline, fail-closed mutating CLI blocks. |
| **`ADR-20261219-DF5688`** (§2–§3) | Unconditionally forbids `--dismiss-shadow` on any promoted row (`promoted_mutation_id IS NOT NULL`) so live-`PENDING` `related_pending` sibling linking and exact-repeat suppression stay intact. | Calibrated query-to-query `τ`, 4-way match classification, immutable `PENDING` evidence, live-promotion predicate, `cap.rs` eviction tiers, blocking precision gate. |
| **`ADR-20261219-FAACBC`** (§2) | Explicitly distinguishes Tier-2 `--dismiss-shadow` eviction (zero rejection cooldown, zero `audit_ledger` entries) from Tier-1 `cortex reject` (30-day passive rejection cooldown). | Atomic HITL archive-on-reject, pre-tx/in-tx `node_revisions` overlay, 30-day passive rejection cooldown, unblocked manual `--stage-shadow` with prior-rejection evidence. |

## Alternatives Considered

1. **Running `--dismiss-shadow` Under `LazyStatefulAllowed` Inside Full Consolidation:** Rejected (`ADR-0006` §2, `AX-004`) — needlessly loads E5 model weights and runs $O(N^2)$ pairwise scanning over up to `1,000` nodes just to delete Tier-2 shadow rows, and breaks when weights are absent or `CORTEX_EMBEDDER=none`.
2. **Restricting Binary Subagent `EXIT 78` Checks to Mutating Flags & `--show-shadow` Only:** Rejected (`ADR-0022`, `AC-06.1`) — leaves bare `cortex consolidate` and `--all-shadow --json` inconsistent under direct-invocation bypasses, exposing up to `256` unpromoted shadow excerpts plus Tier-1 `local_only` nodes; moving the guard unconditionally to the top of `run_consolidate_cli_args_with_context` closes the gap uniformly.
3. **Validating Only Leaf `fs::symlink_metadata` on `--db`:** Rejected (`AX-001`) — misses symlinked parent directory paths and symlinked `-wal`/`-shm` sidecars; reusing `verify_no_symlink_chain_full` + sidecar checks delivers full root-to-leaf tamper defense.
4. **Recording Tier-1 30-Day Cooldowns or `audit_ledger` Rows on `--dismiss-shadow`:** Rejected (`ADR-0009` §2, `ADR-20261219-FAACBC`) — Tier-2 uncorroborated shadow rows are transient pre-HITL drafts, not human-rejected Tier-1 rules; conflating buffer cleanup with Tier-1 rejection would suppress future corroborated rules silently.

## Steelman Coverage

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: AX-002]` Zero agent/subagent self-approval & `PROVISIONAL` quarantine** | `ADR-20261223-44AC36` stays `PROVISIONAL` until human `/dev/tty` sealing; all new `consolidate` flags declare zero aliases and stay `MutatingForbidden` (`ADR-0022`); unconditional binary `CORTEX_ORIGIN_TRACE_ID` quarantine blocks **every** `consolidate` mode (bare, `--all-shadow`, `--show-shadow`, `--dismiss-shadow`, `--stage`, `--stage-shadow`) with `EXIT 78` before usage checks, DB opens, or model loading. |
| **`[2: AX-004]` `CommandInitPolicy`, zero `unsafe`, bounded work & modularity** | Both `--show-shadow` and `--dismiss-shadow` route to `CommandInitPolicy::SqliteOnlyZeroModel` (zero ML weight loads, zero $O(N^2)$ Tier-1 scans); all files enforce `#![forbid(unsafe_code)]`; batch dismiss is bounded to `<= 16` IDs/run; extraction into `consolidate_display.rs` keeps every touched file within `check-modularity`'s `<= 800` non-test LOC ceiling. |
| **`[3: ADR-20261219-FAACBC]` Compatibility with manual `--stage-shadow` & 30-day rejection cooldown** | `--stage-shadow` remains completely unchanged (capped at `16`, unblocked by passive 30-day cooldown, attaching out-of-lock `prior_rejection` / `prior_deprecation` evidence); `--dismiss-shadow` is mutually exclusive with `--stage-shadow`, refuses promoted rows (`promoted_mutation_id IS NULL`), and never mutates `pending_hitl_mutations`, `nodes`, or rejection cooldown state. |
| **`[Bi-Directional Premise Check: ADR-20261223-63CB25]` `SqliteOnlyZeroModel` parity & `NodeType`-aware contradiction classification** | Upholds `ADR-20261223-63CB25`'s `SqliteOnlyZeroModel` pattern (matching `adr conflict` in `dispatch_command` without initializing `heavy_gate`) and keeps `NodeType`-aware 3-tier contradiction classification (`unit_params_conflict`, `duplicate_pair`, `semantic_overlap`) and `CONFLICTS_WITH` skip-pair logic strictly intact. |
| **`[rust-governance-kernel #1]` Symlink ancestor chains, `O_NOFOLLOW`, EUID & parameterized SQL** | `check_db_path_safe` rejects empty/NUL/`..` paths, enforces full root-to-leaf `verify_no_symlink_chain_full` on resolved `--db` paths, validates leaf regular-file + EUID ownership, and checks `-wal`/`-shm`/`-journal` sidecars for symlinks, non-regular files (FIFOs), and foreign EUID (`POLICY_TAMPER_DETECTED`, `EXIT 78`, also preserving `POLICY_TAMPER_DETECTED` from active-daemon guards); all SQL uses parameterized `rusqlite` `params![]` queries with `changed == 1` atomic rollback assertions. |
| **`[rust-governance-kernel #3]` Zero `local_only`, transcript, or session-ID leakage** | Zero cloud egress; unconditional subagent `EXIT 78` keeps all `consolidate` output strictly local-terminal-only; `--show-shadow` omits raw `first_session_id`, `last_session_id`, and `embedding_q8` and returns identical missing/foreign errors (zero BOLA oracle); all terminal output escapes untrusted strings via `escape_for_terminal_review`. |
| **`[rust-governance-kernel #5]` N-1 compatibility & SCIP 1-hop `args_daemon.rs` dependencies** | `0` SQLite DDL migrations (`3.6.0`, `user_version = 6`), `0` `policy.lock.json` (`1.3`) or `managed.lock.json` edits; `ConsolidateCandidate` additions (`shadow_hits`, `shadow_verified`) use `#[serde(default, skip_serializing_if = "Option::is_none")]`; `ServiceArgs`/`UpgradeArgs` re-exports in `args_daemon.rs` and `docs/features-and-cli-guide.md` pass `docs-ssot-check.py`. |

## Consequences

- **One-way-door commitments:** `cortex consolidate --show-shadow` and `cortex consolidate --dismiss-shadow` are strictly `CommandInitPolicy::SqliteOnlyZeroModel`, mutually exclusive with each other and with `--stage`/`--stage-shadow`/`--all-shadow`/`--threshold`, and zero-alias `MutatingForbidden` (`ADR-0022`); every `cortex consolidate` invocation enforces unconditional binary subagent quarantine (`EXIT 78`) and full root-to-leaf `--db` symlink-chain, `..`/EUID, and `-wal`/`-shm`/`-journal` sidecar validation (`AX-001`); `--show-shadow` stays strictly `SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON` with zero BOLA oracle and no raw session IDs or embedding blobs; and `--dismiss-shadow` atomically deletes strictly active unpromoted Tier-2 rows (`promoted_mutation_id IS NULL`) with zero HITL/`audit_ledger` writes and zero rejection cooldown. Preview (`5`) and batch (`16`) limits remain `two_way_door` tunables.
- **Verification contract:** Permanent CLI and integration tests verify (1) `SqliteOnlyZeroModel` classification, scoped runtime guard enforcement, and mutual exclusion for both `--show-shadow` and `--dismiss-shadow`, (2) unconditional subagent `EXIT 78` across bare, `--all-shadow`, `--show-shadow`, `--dismiss-shadow`, `--stage`, and `--stage-shadow`, (3) full tamper rejection on leaf `--db` symlinks, symlinked parent directories, `..` traversal, and symlinked `-wal`/`-journal` sidecars, (4) zero-model `--dismiss-shadow` execution without installed weights and atomic rollback on expired/promoted/foreign/unknown IDs, and (5) grouped terminal-escaped stdout and `ADR-0022` zero-alias `MutatingForbidden` enforcement.
