---
uid: ADR-0013
title: "Governed SCIP egress sensitivity via Tier-1 constitution ceiling, tightening-only CLI flag, and instant read-time revocation"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-02
review_horizon_days: 180
path_globs:
  - _genesis/constitution.yaml
  - crates/cortex-core/src/exocortex.rs
  - crates/cortex-core/src/scip_ingest.rs
  - crates/cortex-core/src/scip_prune.rs
  - crates/cortex-core/src/policy_ratchet/controls.rs
  - crates/cortex-cli/src/cli/args_analysis.rs
  - crates/cortex-cli/src/ipc/protocol.rs
  - crates/cortex-cli/src/serve/lifecycle/dispatch.rs
  - crates/cortex-cli/src/serve/rpc_handlers.rs
  - crates/cortex-cli/src/serve/backend_ops.rs
  - crates/cortex-cli/src/commands/scip_critic_cmd.rs
risk_tags:
  - security
  - privacy
  - egress
  - governance
  - one_way_door
cortex_stamp: d7bbceae031181462afd69223ff054452a3819f367553623d7b75811a287fc72
stamped_blake3: d7bbceae031181462afd69223ff054452a3819f367553623d7b75811a287fc72
stamped_at: 2026-12-01T22:59:34.630043000Z
cortex_bound_blake3: dca7b001ffdddc6eee193e9b393d70a19f0f1ba59a9f9ed2668579c7ca7f58d5
---

# ADR-0013: Governed SCIP Egress Sensitivity via Tier-1 Constitution Ceiling, Tightening-Only CLI Flag & Instant Read-Time Revocation

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` SCIP egress-sensitivity governance contract (`0` SQLite schema migrations — `CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5` unchanged; `0` `policy.lock.json` schema changes — `schema_version = "1.2"` unchanged): (1) declaring an optional repository-level SCIP sensitivity ceiling (`scip_sensitivity`) in Tier-1 `_genesis/constitution.yaml` (defaulting fail-closed to `local_only` and unconditionally overridden to `local_only` whenever `policy.lock.json` locks `egress_mode = "strictly_local"`); (2) exposing a tightening-only `--sensitivity` CLI/IPC parameter gated by three-layer subagent quarantine; (3) enforcing per-document secret-path `LocalOnly` clamping during SCIP ingestion; and (4) enforcing instant read-time SCIP suppression when a repository's ceiling is tightened back to `local_only`. Reversible `two_way_door` refinements (such as `<code_symbols>` XML and Socratic docstring truncation, BM25 FTS5 ranking or additive lookup indexes, progressive-disclosure skill template updates, and living documentation updates) stay **outside** `ADR-0013`. Sealed `ADR-0001`..`ADR-0012` stay strictly byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `distributed-sre` + `finops-llm` active, anchored to `AX-001`, `AX-002`, `AX-003`, `ADR-0011`, `DEC-49AF277CBD37`); every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

`cortex_code.sqlite` already stores per-symbol egress sensitivity (`scip_symbols.sensitivity TEXT NOT NULL DEFAULT 'local_only' CHECK (sensitivity IN ('public','shareable','local_only'))`) and defines the monotonic `Sensitivity` lattice (`Public < Shareable < LocalOnly`, with `Sensitivity::inherit_max` returning the stricter bound and `Sensitivity::is_allowed_for_egress` permitting `Public` and `Shareable` under `cloud_llm` while restricting `LocalOnly` strictly to verified `strictly_local` sessions). Every SCIP reader (`code_search`, `scip_ingest`, `critic`, `retrieval`, `exocortex`) already honors this lattice.

Despite that storage and query contract, all three CLI and daemon ingestion paths (`exec_run_scip_with_shutdown`, `cortex scip index --direct`, and `cortex scip ingest`) currently hardcode `Sensitivity::LocalOnly` with no governed opt-in path. Meanwhile, client harnesses and MCP sessions fail closed to `cloud_llm` unless both `CORTEX_EGRESS_MODE=strictly_local` and a verified loopback local endpoint are active. This creates four structural problems:

1. **Zero SCIP Utility in Governed `cloud_llm` Harnesses:** Even on open-source public repositories or internal teams explicitly authorized to send code symbols to cloud LLMs, `recall_context` (`<code_symbols>`), `cortex_socratic_explain` (`code_anchors`), and `cortex_steelman_challenge` (1-hop/3-hop neighborhood cartridge routing) silently return `0` SCIP symbols.
2. **No Tier-1 Repository Policy Ceiling:** Adding an unconstrained CLI `--sensitivity` flag alone would create silent drift (any unflagged refresh resetting symbols back to `local_only`) and bypass repository-level governance review and `policy.lock.json` sealing.
3. **Manual `scip ingest` Secret-Path Exposure:** Unlike `cortex scip index` (whose shadow worktree excludes `.git`, `.cortex`, `.agents`, and `.env*`), `cortex scip ingest --scip-file` reads externally produced SCIP artifacts where `validate_scip_relative_path` only blocks path traversal, absolute paths, backslashes, and NUL bytes — allowing symbols or docstrings from sensitive files to be tagged non-`local_only` if not clamped per document.
4. **Stale-Row Revocation Window on Downgrade:** If a repository previously indexed as `shareable` or `public` later tightens policy back to `local_only`, previously ingested rows in `cortex_code.sqlite` would continue serving to `cloud_llm` until a full re-index completes unless read-time enforcement immediately gates them.

## Decision

### 1. Tier-1 Repository SCIP Sensitivity Ceiling (`_genesis/constitution.yaml` & `policy.lock.json` Floor)

- **Additive Fail-Closed Constitution Field:** Add an optional top-level field `scip_sensitivity: Option<Sensitivity>` (`local_only | shareable | public`) to `Constitution` (`crates/cortex-core/src/exocortex.rs`), annotated with `#[serde(default, skip_serializing_if = "Option::is_none")]`.
  - **Fail-Closed Default:** When `scip_sensitivity` is omitted or `_genesis/constitution.yaml` is absent, the repository ceiling resolves strictly to `Sensitivity::LocalOnly`. Existing private repositories require zero action and stay `local_only`.
  - **Zero Digest Churn:** Omitting `None` via `skip_serializing_if` guarantees `Constitution::canonical_blake3()` stays byte-identical for every existing `_genesis/constitution.yaml` without the key, preserving `ADR-0005` attestations and `policy.lock.json` `constitution_blake3` pins.
  - **Tier-1 Tamper Resistance & Upgrade Safety:** Because `_genesis/constitution.yaml` is Tier-1 `NON_GRANTABLE_INVARIANT` (`ADR-0002`, `ADR-0010`), agents can never edit it; when `policy.lock.json` (`schema_version = "1.2"`) is present, `constitution_blake3` cryptographically seals it; and `KeyManagedConstitution` (`ADR-0001`) preserves user-declared top-level keys verbatim across `cortex upgrade`.
- **`policy.lock.json` `strictly_local` Floor (Zero Lockfile Schema Bump):** Compute `effective_repo_scip_ceiling(constitution, policy_lock_opt) -> Sensitivity` fail-closed:
  - Whenever a verified `policy.lock.json` locks `effective_controls.egress_mode == "strictly_local"`, the effective SCIP ceiling is unconditionally forced to `Sensitivity::LocalOnly` regardless of `_genesis/constitution.yaml`.
  - Otherwise, the ceiling equals `constitution.scip_sensitivity.unwrap_or(Sensitivity::LocalOnly)`.
  - Keeping `PolicyControls` unchanged preserves `policy.lock.json` `schema_version = "1.2"` (`ADR-0011`) with zero lockfile migration or anti-smuggling key churn.
- **No Personal Profile Override (`ADR-0003`):** L4 `$CORTEX_HOME/profile.yaml` (`PersonalProfile`) MUST never accept or override `scip_sensitivity`, preserving the strict Enforcement vs. Cognitive boundary.

### 2. Tightening-Only CLI `--sensitivity` & Three-Layer Subagent Quarantine

- **CLI & IPC Surface:** Add optional `--sensitivity <local-only|shareable|public>` (`local_only` also accepted via `Sensitivity::from_str`) to `ScipCommonOpts` (`cortex scip index|ingest`) and `#[serde(default, skip_serializing_if = "Option::is_none")] pub sensitivity: Option<Sensitivity>` to `RunScipRequest`.
- **Monotonic Ceiling Enforcement (Never Relax Above Ceiling):**
  - When `--sensitivity` is omitted, ingestion uses `effective = repo_ceiling`.
  - When `--sensitivity` is provided, compare against `repo_ceiling` under `Public < Shareable < LocalOnly`:
    - If `requested < repo_ceiling` (attempting to relax above the repository ceiling, including requesting `shareable` or `public` when no `_genesis/constitution.yaml` opt-in exists), **fail closed** with `EXIT 78` (`POLICY_TAMPER_DETECTED`) on local CLI or `PERMISSION_DENIED` over UDS IPC.
    - If `requested >= repo_ceiling` (equal or stricter, e.g., tightening a `shareable` repository to `local_only` for one run), proceed with `effective = requested.inherit_max(repo_ceiling)`.
- **Three-Layer Subagent Quarantine:**
  1. **UDS Dispatch Gate (`serve/lifecycle/dispatch.rs`):** Any `RunScipRequest` specifying `sensitivity.is_some_and(|s| s != Sensitivity::LocalOnly)` MUST pass `require_verified_human_session` (requiring both absent `origin_trace_id` and OS-verified `peer_privilege_verified`, matching `custom_cmd` and `timeout > 180s`).
  2. **Daemon Backend Resolution (`serve/backend_ops.rs`):** Always derive `repo_ceiling` from the stat-fingerprint-verified workspace bundle (`load_verified_workspace_bundle` via `O_NOFOLLOW` + `policy.lock.json` check), never from untrusted client fields; reject any `requested < repo_ceiling` with `PERMISSION_DENIED`.
  3. **Local CLI Gate (`commands/scip_critic_cmd.rs`):** Both `cortex scip ingest` and `cortex scip index --direct` verify `_genesis/constitution.yaml` and any `policy.lock.json` via `O_NOFOLLOW`, reject `requested < repo_ceiling` with `EXIT 78`, and reject explicit non-`LocalOnly` `--sensitivity` whenever `ensure_human_non_subagent_process` detects subagent ancestry.

### 3. Per-Document Secret-Path `LocalOnly` Clamping at Ingestion

- During `scip_ingest` (`ingest_parsed_scip_index_for_namespace_with_prune`), evaluate every validated document `relative_path` against a case-insensitive component and filename classifier `is_sensitive_scip_document_path(rel_path)` covering:
  - Secret, governance, and harness directories (at any depth): `.git`, `.cortex`, `.agents`, `.agent`, `_agents`, `_agent`, `.claude`, `.cursor`, `.opencode`, `.pi`, `.gemini`, `.ssh`, `.aws`, `.gnupg`, `.kube`, `.docker`, `.azure`.
  - Secret and credential filenames: `.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `id_rsa*`, `id_ed25519*`, `.netrc`, `.npmrc`, `.pypirc`, `credentials`, `credentials.toml`, `ws_cap.token`, `snapshot.key`, `grants.key`, `dek_keyring.json`.
- For any matching document, clamp per-document sensitivity unconditionally to `Sensitivity::LocalOnly` (`doc_sensitivity = effective.inherit_max(Sensitivity::LocalOnly)`). Secret-path symbols and docstrings can therefore never become visible under `cloud_llm`, even when ingested manually via `cortex scip ingest --scip-file`.

### 4. Instant Zero-Window Read-Time Downgrade Enforcement

- **Read-Time Ceiling Suppression:** On every daemon SCIP read path (`serve/rpc_handlers.rs` for `recall_context`, `serve/backend_ops.rs` for `cortex_steelman_challenge` and `cortex_socratic_explain`), evaluate `repo_ceiling = effective_repo_scip_ceiling(constitution, policy_lock_opt)` from the stat-fingerprint-cached verified workspace bundle.
  - Whenever `effective_egress_mode != "strictly_local"` AND `repo_ceiling == Sensitivity::LocalOnly`, suppress `cortex_code.sqlite` reads immediately (passing `code_pool_opt = None` / skipping code DB lookup).
  - Because `retrieval.rs` keys `QueryLruCache` on `code_db_stamp: Option<CodeDbCacheStamp>`, suppressing `code_pool_opt` flips `code_db_stamp` from `Some(...)` to `None`, guaranteeing **instant zero-window revocation** on the very next call the moment an operator reverts `_genesis/constitution.yaml` to `local_only` (or locks `policy.lock.json` to `strictly_local`) — without waiting for re-indexing, without breaking mixed-sensitivity unit tests, and eliminating unnecessary `cortex_code.sqlite` stamp scans on private repositories under `cloud_llm`.
- **Write-Time Convergence:** Full-snapshot `cortex scip index` (`prune_absent_files = req.custom_cmd.is_none()`) atomically overwrites present files' `sensitivity` (`ON CONFLICT ... DO UPDATE SET sensitivity = excluded.sensitivity`) and prunes deleted files (`scip_prune`), converging the stored rows to the tightened ceiling on the next index run.

## Relationship to Prior ADRs / Amended Clauses

Narrow additive contract only: YAML `supersedes` is omitted and sealed `ADR-0001`..`ADR-0012` stay strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0001`** (§1) | Documents `scip_sensitivity` as a user-owned optional top-level key in `_genesis/constitution.yaml` preserved verbatim by `KeyManagedConstitution` across `cortex upgrade`. | Non-destructive `cortex upgrade`, backup/rollback journal, `DOC-10` / `DOC-11`. |
| **`ADR-0002`** (§1, §4) | Extends subagent quarantine (`require_verified_human_session` + `ensure_human_non_subagent_process`) to `RunScipRequest.sensitivity` and CLI `--sensitivity` relaxation attempts. | Tier-1 `NON_GRANTABLE_INVARIANT` protection over `_genesis/**` and `policy.lock.json`; subagent non-inheritance of grants. |
| **`ADR-0003`** (§1, §3, §4) | Couples `PolicyControls.egress_mode = "strictly_local"` as a fail-closed override forcing `repo_ceiling = LocalOnly` and enforces read-time SCIP suppression under `cloud_llm` when `repo_ceiling = LocalOnly`. | `HELLO` `POLICY_EGRESS_DENIED` on `strictly_local` lock; `local_only` SCIP redaction in `code_search` & `enrich_steelman_with_packs_scoped`; strict L4 `PersonalProfile` (`profile.yaml`) cognitive-only boundary. |
| **`ADR-0005`** (§1.3, §2.2) | Uses `#[serde(default, skip_serializing_if = "Option::is_none")]` on `Constitution.scip_sensitivity` so `Constitution::canonical_blake3()` and `policy.lock.json.constitution_blake3` stay byte-identical when omitted. | Namespace-keyed `scip_meta`; cryptographic constitution sealing; `strictly_local` relay egress wall. |
| **`ADR-0009`** (§3.4) | Preserves `local_only` redaction whenever `effective_egress_mode != "strictly_local"`, adding per-document secret-path `LocalOnly` clamping during SCIP ingest. | Zero `local_only` leakage outside verified `strictly_local` sessions. |
| **`ADR-0011`** (§1, §4) | Explicitly anchors repository SCIP sensitivity policy in `_genesis/constitution.yaml` (sealed by `constitution_blake3`) rather than bumping `policy.lock.json` from `"1.2"` to `"1.3"`. | Frozen `policy.lock.json` `schema_version = "1.2"`, `V1_2_SMUGGLE_KEYS` anti-smuggling rules, monotonic glob-subsumption ratchet. |
| **`ADR-0012`** (§2) | Governs ingested `scip_symbols.sensitivity` classification and egress visibility on top of ecosystem-delegated SCIP indexing. | Model-only `toolchains.lock.json`, offline macOS Seatbelt `(deny network*)` and Linux Bubblewrap `--unshare-net` sandboxes, sanitized `PATH`. |

## Alternatives Considered

1. **CLI `--sensitivity` Flag Only (Option A):** Rejected — lacks a Git-reviewed Tier-1 repository ceiling, invites silent regression to `local_only` whenever an operator or refresh job omits the flag, and provides no mechanism for instant revocation without full re-indexing.
2. **Tier-1 `_genesis/constitution.yaml` Field Only Without CLI Flag (Option B):** Rejected — prevents a human operator from temporarily tightening a single `cortex scip index` or `cortex scip ingest` run to `local_only` without modifying a Tier-1 governance file.
3. **Adding `min_scip_sensitivity` to `PolicyControls` (`policy.lock.json` `v1.3`):** Rejected (`AX-001`, `AX-003`, `ADR-0011`) — forces a breaking `policy.lock.json` schema bump (`1.2` -> `1.3`), anti-smuggling key expansion, and CI image churn while providing no protection to solo repositories that do not maintain `policy.lock.json`; `_genesis/constitution.yaml` is already Tier-1 in all repositories and cryptographically sealed via `constitution_blake3` whenever `policy.lock.json` exists.
4. **User-Local Override in `$CORTEX_HOME/profile.yaml` (`PersonalProfile`):** Rejected (`ADR-0003`) — violates the Enforcement vs. Cognitive split by letting an unversioned machine-local preference relax repository privacy policy.
5. **Changing the Global Default of `scip_symbols.sensitivity` to `shareable`:** Rejected (`AX-002`, `STRICT` privacy guardian) — silently exposes proprietary source symbols to cloud LLMs on every existing private repository.

## Steelman Coverage

Counter-thesis (`AX-001`, `ADR-0011`, `DEC-49AF277CBD37`) and all nine blind spots (`cortex_steelman_challenge`, `one_way_door`, `distributed-sre` + `finops-llm` active):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` `AX-001`, `ADR-0011`, `DEC-49AF277CBD37`** | A `policy.lock.json`-only alternative cannot govern solo repositories without `policy.lock.json` and would force a `v1.2` -> `v1.3` lockfile migration. Anchoring the ceiling in Tier-1 `_genesis/constitution.yaml` (already sealed by `policy.lock.json` `v1.2` `constitution_blake3` when present) achieves instant, bounded rollback (deleting one YAML line revokes `cloud_llm` SCIP visibility on the very next RPC with `0` schema migrations), while keeping reversible rendering, ranking, skill, and doc improvements outside `ADR-0013` (zero `DEC-49AF277CBD37` umbrella drift). |
| **`[1: Irreversibility & Failure Blast Radius]` (`AX-001`)** | `0` SQLite schema migrations (`3.5.0-FINAL`, `user_version = 5`), `0` `policy.lock.json` schema bumps (`1.2`), and `0` new crate dependencies. Rolling back requires only removing `scip_sensitivity` from `_genesis/constitution.yaml`, which immediately suppresses `cloud_llm` SCIP reads via stat-fingerprint cache invalidation with zero data corruption or partial-migration lock-in. |
| **`[2: Security, Multi-Tenant Isolation & Compliance]` (`STRICT` + `ADR-0011`)** | Every SCIP query stays bound to the session's cryptographic workspace namespace (`ws:<blake3>`); `policy.lock.json` `egress_mode = "strictly_local"` overrides `_genesis/constitution.yaml`; three-layer subagent quarantine prevents untrusted agents from relaxing sensitivity; per-document secret-path clamping forces `.env*`/`.git`/credential files to `LocalOnly` even on manual `scip ingest`; and read-time suppression prevents stale `shareable` rows from leaking after a downgrade. |
| **`[3: Premature Abstraction & Operational Economics]` (`AX-003` + `HIGH` + `DEC-49AF277CBD37`)** | Backed by three concrete production deployment profiles: (1) open-source public repositories (`public`/`shareable`) using cloud-LLM harnesses; (2) internal multi-repo engineering teams explicitly opting into `shareable` code graphs under enterprise cloud LLM agreements; and (3) regulated/private repositories keeping default `local_only` (which additionally skip `cortex_code.sqlite` stamp scans under `cloud_llm`, reducing P95 hook latency). Reuses the existing `Sensitivity` enum and `scip_symbols.sensitivity` column with zero new abstractions. |
| **`[distributed-sre #1]` Downstream stalls at p99** | SCIP indexing remains bounded by `WorkspaceScipCoordinator` singleflight + 10s debounce, configurable clamped `--timeout` (`DEFAULT_SCIP_TIMEOUT = 180s`, human max `1800s`, subagent cap `180s`), `run_blocking_safe` worker offloading, and `shutdown_flag` process-group termination; read-time ceiling checks reuse the in-memory stat-fingerprint policy cache (`O(1)` hit path). |
| **`[distributed-sre #2]` N-1 rolling deploy safety** | `0` SQLite schema migrations (`scip_symbols.sensitivity` and `CHECK` constraint already exist in `3.5.0-FINAL`), `0` `policy.lock.json` schema changes (`v1.2`), `#[serde(default, skip_serializing_if = "Option::is_none")]` on both `Constitution.scip_sensitivity` and `RunScipRequest.sensitivity` ensures full wire and disk forward/backward compatibility across N-1 deployments. |
| **`[distributed-sre #3]` Retry idempotency** | SCIP ingestion executes inside an atomic SQLite transaction with `ON CONFLICT ... DO UPDATE SET sensitivity = excluded.sensitivity` and full-snapshot absent-file pruning (`scip_prune`), making retries idempotent and monotonically convergent; read-time ceiling suppression prevents transient partial retries from leaking symbols during a downgrade. |
| **`[finops-llm #1]` Worst-case token multiplier** | Bounded cartridge cap (`MAX_ACTIVE_PACKS <= 2`), bounded retry cap (`max_retries = 2`), strict `limit = 8` on `search_code_symbols` and `lookup_scip_symbol_exact_or_query`, and strict `<code_symbols>` tail-budget reserve (`~15%` in `xml_envelope.rs`) prevent unbounded prompt expansion when SCIP symbols become visible under `cloud_llm`. |
| **`[finops-llm #2]` Fail-closed `cloud_llm` egress** | Unverified environment variables never unlock `local_only` data; omitted `scip_sensitivity` defaults fail-closed to `local_only`; `policy.lock.json` `strictly_local` floor overrides `_genesis/constitution.yaml`; three-layer subagent quarantine blocks escalation; and per-document secret-path clamping forces sensitive paths to `LocalOnly`. |
| **`[finops-llm #3]` Billing/metering idempotency under network timeouts** | SCIP sensitivity resolution, ingestion, clamping, and read-time suppression perform `0` cloud LLM or metered network API calls; SCIP sandboxes remain strictly offline (`(deny network*)` on macOS, `--unshare-net` on Linux). |

## Consequences

- **One-way-door commitments:** Repository opt-in to non-`local_only` SCIP visibility under `cloud_llm` is governed strictly by Tier-1 `_genesis/constitution.yaml` (`scip_sensitivity`, defaulting to `local_only` and overridden to `local_only` by `policy.lock.json` `egress_mode = "strictly_local"`); CLI `--sensitivity` is tightening-only and subagent-quarantined; sensitive document paths are unconditionally clamped to `LocalOnly` during SCIP ingestion; and read-time ceiling checks enforce instant zero-window revocation whenever policy is tightened to `local_only`.
- **Clean adoption path for open-source and internal repositories:** Once sealed, an operator opting a repository such as `cortex-os` into `cloud_llm` SCIP visibility adds `scip_sensitivity: shareable` (or `public`) to `_genesis/constitution.yaml` and refreshes the SCIP index — unlocking `<code_symbols>` in `recall_context`, `code_anchors` in `cortex_socratic_explain`, and SCIP neighborhood cartridge routing in `cortex_steelman_challenge` across all cloud-LLM harnesses while every unconfigured private repository remains fail-closed `local_only`.
