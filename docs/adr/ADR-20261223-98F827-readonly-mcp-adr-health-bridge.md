---
uid: ADR-20261223-98F827
title: "Read-only daemon-backed MCP `cortex_adr_health` bridge over additive UDS IPC with fail-closed `H12` isolation and six-harness anti-spoofing"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-23
review_horizon_days: 180
amends:
  - ADR-0014
  - ADR-20261222-2B1AED
  - ADR-20261222-9807F7
  - ADR-20261223-63CB25
assumptions:
  - "Sandboxed coding agents cannot access `$CORTEX_HOME` (`cortex.sqlite`, `cortex_code.sqlite`, solo lifecycle pins, or `run/daemon.sock`) directly from agent shells, whereas host-spawned `cortex mcp-stdio` reaches `cortex serve` over the authenticated `0600` UDS transport."
  - "Existing SQLite Schema v6 (`3.6.0`, `user_version = 6`), `CXSNAP37` snapshots, `policy.lock.json` `1.3`, and UDS `PROTOCOL_VERSION = \"3.3.0-FINAL\"` remain frozen with strictly additive `IpcRequest` / `IpcResponse` variants."
  - "Under non-local egress (`cloud_llm`), `cortex_adr_health` never discloses `local_only` ADR identities, paths, or prose, per-symbol `local_only` SCIP existence oracles, `local_only`-incident conflicts, or raw host directory paths (preserving aggregate `local_only_skipped_adrs` counts and aggregate `LocalOnlySkipped` / `PartialLocalOnlySkipped` status per `ADR-20261222-2B1AED`)."
revisit_if:
  - "MCP `resources/read` achieves universal first-class model invocation parity across all six supported coding harnesses and replaces tool-based read-only health polling."
  - "A future ADR introduces an asynchronous background health cache inside `cortex serve` for repositories exceeding `100,000` tracked files where on-demand `git ls-files` exceeds the UDS RPC timeout."
path_globs:
  - crates/cortex-cli/src/ipc/protocol.rs
  - crates/cortex-cli/src/ipc/client.rs
  - crates/cortex-cli/src/serve.rs
  - crates/cortex-cli/src/serve/adr_health_ops.rs
  - crates/cortex-cli/src/serve/lifecycle/mod.rs
  - crates/cortex-cli/src/serve/lifecycle/dispatch.rs
  - crates/cortex-cli/src/serve/rpc_handlers.rs
  - crates/cortex-cli/src/mcp_stdio/manifest.rs
  - crates/cortex-cli/src/mcp_stdio/adr_health_args.rs
  - crates/cortex-cli/src/mcp_stdio/dispatch.rs
  - crates/cortex-cli/src/mcp_stdio/offline.rs
  - crates/cortex-cli/src/mcp_stdio/mod.rs
  - crates/cortex-cli/src/harnesses/patch_shell_scan/first_party_mcp.rs
  - crates/cortex-cli/src/harnesses/patch_shell_scan/payload_and_patch.rs
  - crates/cortex-cli/src/mcp_prompts.rs
  - crates/cortex-cli/src/harnesses/skills_templates.rs
risk_tags:
  - security
  - governance
  - ipc
  - mcp
  - adr_health
  - one_way_door
cortex_stamp: 3fa1d3b14c1fee8df818096a236b1b13a96845824c3cc45ee9180daf5fb4194b
stamped_blake3: 3fa1d3b14c1fee8df818096a236b1b13a96845824c3cc45ee9180daf5fb4194b
stamped_at: 2026-12-23T18:06:32.073193000Z
cortex_bound_blake3: f08d023c530cde201185804cb3a0ca64ad41626fb4a616e59c24454bb5491dd7
---

# ADR-20261223-98F827: Read-Only Daemon-Backed MCP `cortex_adr_health` Bridge Over Additive UDS IPC

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` MCP and UDS IPC trust-boundary contract exposing a 6th read-only Exocortex MCP tool (`cortex_adr_health`) backed by `cortex serve` (`0` SQLite DDL migrations — `CORTEX_SCHEMA_VERSION = "3.6.0"`, `user_version = 6` frozen; `0` RCU snapshot format changes — `CXSNAP37` frozen; `0` `policy.lock.json` schema changes — `"1.3"` frozen; `0` UDS protocol breaks — `PROTOCOL_VERSION = "3.3.0-FINAL"` frozen with additive `IpcRequest::AdrHealth` / `IpcResponse::AdrHealth`; `0` `ADR-0022` CLI allowlist changes — CLI `cortex adr health` remains strictly `StatelessZeroDb`; `0` new external crate dependencies; `0` `unsafe` code outside `crates/cortex-sys`; `0` archived release hash mutations in `crates/cortex-cli/assets/historical_template_hashes.json`). Narrowly amends `ADR-0014` (six-harness `PreToolUse` first-party MCP allowlist and anti-spoofing for `cortex_adr_health`), `ADR-20261222-2B1AED` (daemon-backed MCP bridge and bounded transport truncation metadata alongside unchanged `StatelessZeroDb` CLI `cortex adr health`), `ADR-20261222-9807F7` (surfacing verified solo lifecycle pin and ledger checks to sandboxed MCP agents via `cortex serve`), and `ADR-20261223-63CB25` (surfacing active `H12`-filtered `ADR_ACTIVE_CONFLICT` findings to sandboxed MCP agents via `cortex serve`). All previously sealed ADRs stay strictly byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `suggested_adr_uid: ADR-20261223-98F827`, `requires_checklist_coverage: true`, `active_pack_ids: ["rust-governance-kernel"]`, matched axioms `AX-001`, `AX-002`, `AX-003`, `AX-005`, matched verified records `ADR-20261223-63CB25`, `ADR-20261223-4A6AF8`, and `ADR-20261222-9807F7`, and SCIP 1-hop callers `build_status_json_value` and `build_status_json_value_with_grants` in `crates/cortex-cli/src/commands/daemon.rs`), followed by a live `draft_adr_path` audit pass and an unprimed adversarial ADR review verifying zero lint errors, zero `unit_params_conflict` findings, exact symbol/signature parity, all 4 declared `amends:` targets active, and downstream fanout (`29` callers across `10` files including `extract_non_empty_recall_xml` in `crates/cortex-cli/src/commands/hooks_common.rs`). Every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

`ADR-20261222-2B1AED` introduced agent-callable `cortex adr health [--strict] [--json]` as a `StatelessZeroDb` CLI command that gracefully degrades `$CORTEX_HOME` OS sandbox `EPERM` errors into advisory `sandbox_restricted` status. Subsequent contracts (`ADR-20261222-9807F7`, `ADR-20261223-63CB25`) expanded `evaluate_adr_health` with verified solo lifecycle pin validation, SQLite sync/supersession checks, active `CONFLICTS_WITH` checks, and `DOC-05` fresh SCIP symbol drift detection.

In practice, sandboxed coding agents executing `cortex adr health` from their terminal sandbox are unconditionally denied access to `$CORTEX_HOME` by both OS sandboxing and Tier-1B host-secret rules:

1. **Half-Blind Terminal Audits:** Sandboxed shell runs always report `db_sync_status: "sandbox_restricted"`, `scip_status: "sandbox_restricted"`, and `lifecycle pin sandbox_restricted`, silently losing `ADR_SYNC_DRIFT`, `ADR_ACTIVE_SUPERSEDED`, `ADR_ACTIVE_CONFLICT`, `ADR_DRIFTED_SYMBOLS`, and solo lifecycle pin verification.
2. **CLI UDS Fallback Cannot Cross the Shell Sandbox:** Because the daemon socket lives under `$CORTEX_HOME` (`run/daemon.sock`), adding a UDS fallback inside CLI `cortex adr health` fails with the identical `EPERM` inside sandboxed shells while needlessly coupling `StatelessZeroDb` CLI invocations to daemon availability.
3. **Host-Spawned `mcp-stdio` Already Crosses the Boundary:** `cortex mcp-stdio` is spawned by the IDE/harness host outside the terminal sandbox and communicates with `cortex serve` over authenticated `0600` UDS with fail-closed `HELLO` egress negotiation and `ws_cap.token` workspace binding. Exposing a read-only, zero-path-argument MCP tool (`cortex_adr_health`) unlocks the full `ADR-20261222-2B1AED` / `ADR-20261222-9807F7` / `ADR-20261223-63CB25` health engine for sandboxed agents without weakening `$CORTEX_HOME` Tier-1B isolation.

## Decision

### 1. Additive UDS IPC Contract & Timeout Discipline (`ipc/protocol.rs`, `ipc/client.rs`)

1. **Zero-Break Wire Extension (`PROTOCOL_VERSION = "3.3.0-FINAL"`):**
   - Preserve `PROTOCOL_VERSION = "3.3.0-FINAL"` and leave all existing `IpcRequest`, `IpcResponse`, `DaemonStatusResponse`, and `RecallContextResponse` fields byte-compatible so `build_status_json_value` and `build_status_json_value_with_grants` (`crates/cortex-cli/src/commands/daemon.rs`) and `extract_non_empty_recall_xml` (`crates/cortex-cli/src/commands/hooks_common.rs`) experience zero contract drift.
   - Add `IpcRequest::AdrHealth(AdrHealthRequest)` (`"op": "adr_health"`) with strictly two optional fields:
     - `#[serde(default)] pub strict: bool`
     - `#[serde(default, skip_serializing_if = "Option::is_none")] pub namespace: Option<String>`
   - Strictly omit any `workspace`, `db`, `code_db`, or filesystem path fields from `AdrHealthRequest` so callers can never probe arbitrary host paths or external SQLite stores (`AX-001`, `AX-003`).
   - Add `IpcResponse::AdrHealth(AdrHealthResponse)` carrying:
     - `pub report: cortex_core::AdrHealthReport` (canonical summary + findings DTO, preserving full untruncated `summary` counts and `ok` boolean)
     - `pub effective_egress_mode: String`
     - `pub bound_namespace: String`
     - `#[serde(default)] pub findings_truncated: bool`
     - `#[serde(default)] pub total_findings_before_cap: usize`
     - `#[serde(default)] pub offline_stateless: bool`
     - `#[serde(default, skip_serializing_if = "Option::is_none")] pub offline_advisory: Option<String>` (matching existing offline MCP tools' `offline_advisory` key)
     - `#[serde(default)] pub total_latency_us: u64`
   - Add `IpcClient::adr_health(&mut self, req: AdrHealthRequest) -> io::Result<AdrHealthResponse>` in `crates/cortex-cli/src/ipc/client.rs` using a dedicated bounded read deadline `self.timeout.max(Duration::from_secs(15))` (matching `IpcClient::run_scip`) so `git ls-files` / `git log` / RO SQLite checks never trip the default `5 s` RPC timeout.
2. **N-1 Daemon & Non-Retry-On-Timeout Discipline:**
   - Real `N-1` daemons fail closed during UDS `HELLO` via `BUILD_HASH_MISMATCH` (`HookConnectError::AuthOrProtocol` with `stale_side` diagnostics; never degrading to `offline_adr_health`). If an unknown `"adr_health"` op reaches a same-hash legacy listener that closes the stream (`io::ErrorKind::UnexpectedEof`), fail closed as a transport/protocol error rather than `DaemonOffline`.
   - In `mcp_stdio`, never retry `cortex_adr_health` on `io::ErrorKind::TimedOut` (preventing double-execution storms holding multiple daemon `heavy_rpc_semaphore` permits); retry a pooled connection strictly on pre-response stale-socket errors (`BrokenPipe`, `ConnectionReset`, `UnexpectedEof`).

### 2. Hardened Daemon Execution, Zero-Sidecar RO SQLite & Bounded Framing (`serve.rs`, `serve/adr_health_ops.rs`, `serve/lifecycle/`)

1. **Non-Blocking Heavy-RPC Isolation & Modularity (`serve.rs`, `serve/adr_health_ops.rs`, `serve/lifecycle/`):**
   - Add `fn adr_health(...)` to `RecallBackend` in `crates/cortex-cli/src/serve.rs` with a default `Err(...)` implementation so test mocks (such as `BlockingGateBackend`) remain unbroken.
   - Classify `IpcRequest::AdrHealth(_)` in `is_heavy_compute_rpc` (`serve/lifecycle/mod.rs`) so `serve/lifecycle/dispatch.rs` executes it off the async reactor via `tokio::task::spawn_blocking` gated by `state.heavy_rpc_semaphore`, preserving `< 10 ms` `IpcRequest::Status` latency (`run_blocking_safe` is used only for direct synchronous entrypoints).
   - Isolate implementation in sibling module `crates/cortex-cli/src/serve/adr_health_ops.rs` (`<= 300` non-test LOC), adding `0` LOC to `commands/daemon.rs`, `crates/cortex-core/src/db.rs`, and `crates/cortex-core/src/lib.rs`.
2. **Fail-Closed Policy, Exact-Workspace Namespace & DB Resolution (`serve/adr_health_ops.rs`):**
   - **Exact Workspace Namespace Only:** Because `docs/adr/` and `scip_meta` are workspace-root-scoped, restrict `req.namespace` strictly to `None`, `Some("")`, or an exact match to `session.bound_namespace`. Reject foreign namespaces with `NAMESPACE_BOLA_DENIED` (`-32001`) and reject `<bound_ns>::<sub>` sub-namespaces with `CLI_USAGE_ERROR` (`-32602`, eliminating false `ADR_SYNC_DRIFT` and `NotIndexed` SCIP states).
   - **Policy & Egress Gate:** Verify workspace integrity and egress lock via `load_verified_workspace_bundle_full(&session.canonical_workspace_root, Some(&session.effective_egress_mode), false)` (which enforces `O_NOFOLLOW` `policy.lock.json`, internal `check_lock_egress_allowed_str`, and required constitutional axioms) before invoking `evaluate_adr_health`.
   - **Zero-LOC-Growth DB Path Resolution:** Resolve file-backed `db_path` and `code_db_path` directly inside `serve/adr_health_ops.rs` via `PRAGMA database_list` (`main` entry) on `self.engine.cortex_pool()` and `self.engine.code_pool()` (yielding `None` for `:memory:` pools and honoring custom `--db` / `--code-db` daemon flags without adding fields to `CortexCoreBackend` or `CortexEngine`).
   - **Zero-Sidecar RO SQLite (`allow_shm_create: false`):** Pass `workspace: session.canonical_workspace_root.clone()`, `cortex_home: Some(self.resolve_effective_cortex_home())`, `effective_egress: session.effective_egress_mode.clone()`, `expected_euid: current_euid()`, `strict: req.strict`, and `allow_shm_create: false`. Do not call `sync_external_sqlite_wal()` (zero `RcuIndex` lock contention); live daemon WAL frames remain readable whenever `-shm` exists, non-WAL DBs use `?mode=ro&immutable=1`, and a `-wal`-without-`-shm` edge degrades cleanly to `Unreadable` with strictly `0` sidecars created.
3. **Comprehensive `cloud_llm` Host-Path Sanitization & Deterministic Payload Cap:**
   - Under `cloud_llm` (both daemon and offline), run a shared `sanitize_host_paths_for_cloud_llm` helper across **every** diagnostic text surface (`report.summary.db_detail`, `report.summary.scip_detail`, every `report.findings[*].message` including `SoloPinOutcome::Tamper`, and `AdrHealthError` strings). Resolve candidate host prefixes via `home_dir_override` -> `HOME` env -> `cortex_sys::uid::home_dir_for_uid(current_euid())` (handling macOS `launchd` where `HOME` is unset) plus canonicalized variants, replacing longest-prefix-first (`$CORTEX_HOME`, `canonical_workspace_root` -> `$WORKSPACE`, `$HOME`).
   - Cap every individual finding `message` and `summary.{db_detail,scip_detail}` UTF-8-safely to `<= 2 KiB` (`truncate_utf8_bytes_ellipsis`), then cap `report.findings` to `MAX_MCP_ADR_HEALTH_FINDINGS = 128` and the full serialized `IpcResponse::AdrHealth` JSON frame to `<= 256 KiB` (well below `MAX_IPC_FRAME_BYTES = 1 MiB`, keeping MCP stdout JSON-RPC lines bounded even with both `content[0].text` and `structuredContent`). Because findings sort by `(severity, code, path, uid, related_uid, message)` and each message is `<= 2 KiB`, at least `1` highest-severity finding is guaranteed to fit whenever `total_findings_before_cap > 0`, while preserving exact untruncated `report.summary` counts and `report.ok`.
4. **Canonical Daemon Error Codes (`serve/lifecycle/dispatch.rs`):**
   - Emit anchored `IpcResponse::Error { code, message }` codes: `POLICY_TAMPER_DETECTED` (`AdrHealthError::Tamper` or lockfile/symlink tamper), `POLICY_EGRESS_DENIED` (egress lock violation), `NAMESPACE_BOLA_DENIED` (foreign namespace), `CLI_USAGE_ERROR` (`AdrHealthError::UsageOrLimit` or invalid sub-namespace), and `ADR_HEALTH_BACKEND_ERROR` (unexpected internal failure).

### 3. Read-Only 6th MCP Tool Surface & Zero-DB Offline Fallback (`mcp_stdio/`)

1. **Strict Schema Manifest, Helper Module & Anchored Error Mapping (`manifest.rs`, `adr_health_args.rs`, `dispatch.rs`):**
   - Add `"cortex_adr_health"` to `mcp_tools_manifest()` with `"required": []`, `"additionalProperties": false`, and strictly two optional properties: `"strict"` (`boolean`, default `false`) and `"namespace"` (`string`).
   - Extract argument parsing, truncation/sanitization helpers, and anchored `(<CODE>)` JSON-RPC error mapping into dedicated `crates/cortex-cli/src/mcp_stdio/adr_health_args.rs` (mirroring `steelman_args.rs`, keeping `mcp_stdio/dispatch.rs` well under the `800` LOC hard ceiling):
     - Enforce `validate_allowed_argument_keys(args, &["strict", "namespace"], "cortex_adr_health")` and explicit JSON type checks (`-32602` on wrong types).
     - Map anchored codes symmetrically across online and offline paths: `POLICY_TAMPER_DETECTED` / `POLICY_EGRESS_DENIED` / `NAMESPACE_BOLA_DENIED` -> `-32001` (`JSONRPC_PERMISSION_DENIED`); `CLI_USAGE_ERROR` / `INVALID_PARAMS` -> `-32602` (`JSONRPC_INVALID_PARAMS`); `ADR_HEALTH_BACKEND_ERROR` -> `-32603` (`JSONRPC_INTERNAL_ERROR`).
   - **Subagent & Peer-Ancestry Eligibility:** Align with `recall_context` and `cortex_socratic_explain` as a strictly read-only epistemic tool permitting primary, subagent, and unverified/reauth sessions (`origin_trace_id` allowed), since it accepts zero host paths, performs zero writes, stages zero HITL/grant records, and enforces full `H12` `cloud_llm` redaction.
2. **Stateless Zero-DB Offline Fallback (`mcp_stdio/offline.rs`):**
   - Trigger `offline_adr_health` strictly on `HookConnectError::DaemonOffline` (never on `AuthOrProtocol` or `BUILD_HASH_MISMATCH`).
   - Run `prepare_offline_context` (fail-closed `verify_no_symlink_chain_full`, `verify_policy_lock_nofollow`, `check_egress_allowed`, `check_required_axioms`) and enforce the identical exact-workspace namespace guard (`None | Some("") | Some(bound_ns)`).
   - Execute `evaluate_adr_health` strictly with `db_path: None`, `code_db_path: None`, `cortex_home: None`, `allow_shm_create: false` (`0` on-disk SQLite opens, `0` `$CORTEX_HOME` reads — preserving `offline.rs`'s `SqliteOnlyZeroModel` zero-DB invariant), apply `sanitize_host_paths_for_cloud_llm` and the `<= 128` findings / `<= 256 KiB` cap, and return `offline_stateless: true` with `offline_advisory: Some(OFFLINE_ADR_HEALTH_ADVISORY)`.
   - **Explicit Solo Lifecycle Pin Offline Caveat:** Because `cortex_home: None` avoids touching `$CORTEX_HOME` offline, solo repositories with `_cortex/adr_lifecycle.json` cannot verify host-local pins offline (`ADR_LIFECYCLE_UNPINNED` advisory; solo ledger deprecations/contests remain unverified until `cortex serve` runs). `OFFLINE_ADR_HEALTH_ADVISORY` states this explicitly so callers never mistake offline active-ADR results for daemon-verified solo lifecycle state.

### 4. Six-Harness `PreToolUse` First-Party Allowlist & Managed Docs (`harnesses/`, `mcp_prompts.rs`)

1. **First-Party Anti-Spoofing (`first_party_mcp.rs`, `payload_and_patch.rs`):**
   - Add `FirstPartyMcpTool::AdrHealth` mapping `"cortex_adr_health"` with `is_read_only_epistemic() == true` and `ADR_HEALTH_SCALAR_KEYS = &["strict", "namespace"]` (zero array or filesystem-target keys; `payload_and_patch.rs` already handles `is_read_only_epistemic()` generically).
   - Preserve exact `ADR-0014` six-harness anti-spoofing semantics: non-first-party servers spoofing `cortex_adr_health` lose the first-party read-only exemption (`resolve_first_party_cortex_mcp_tool` returns `None`), so any smuggled path/shell/content argument or tampered `policy.lock.json` fails closed, while verified first-party calls with strictly allowed scalar keys pass through cleanly.
2. **CLI Preservation & Managed Template Ceilings:**
   - Keep CLI `cortex adr health [--strict] [--json]` (`ADR-20261222-2B1AED`) strictly `StatelessZeroDb` with zero daemon dependency and zero changes to `ADR-0022` `READ_ONLY_SAFE_SPECS`.
   - Update progressive-disclosure skills (`SKILL_CORTEX_ADR_MD`, `SKILL_CORTEX_WORKFLOW_MD`, `SKILL_CORTEX_DIAGNOSTICS_MD`, staying `<= 24 KiB` per skill with zero internal tracking IDs) and `mcp_prompts.rs` to recommend MCP `cortex_adr_health` for full daemon-backed checks alongside CLI `cortex adr health`, while keeping `CORE_GOVERNANCE_BODY_*`, all four harness rule constants, `CURSOR_ADR_MDC`, 6-line `MCP_SERVER_INSTRUCTIONS`, and archived `historical_template_hashes.json` entries untouched.

## Relationship to Prior ADRs / Amended Clauses

Narrow additive amendments only: YAML `supersedes` is omitted and all previously sealed ADRs stay strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0014`** (§1, §2) | Registers `FirstPartyMcpTool::AdrHealth` (`"cortex_adr_health"`) with `ADR_HEALTH_SCALAR_KEYS = &["strict", "namespace"]` and `is_read_only_epistemic() == true` in six-harness `PreToolUse` first-party MCP allowlisting and anti-spoofing. | Six-harness `PreToolUse` boundary hardening, non-first-party exemption withholding on spoofed servers, `additionalProperties: false` key checking, Tier-2B secret-sweep defense, and shell/script inspection. |
| **`ADR-20261222-2B1AED`** (§1, §2, §3) | Adds daemon-backed read-only MCP tool `cortex_adr_health` over additive UDS IPC (with zero-DB offline fallback, `cloud_llm` host-path sanitization, and bounded transport truncation metadata) so sandboxed agents receive full DB, SCIP, and lifecycle-pin parity alongside CLI `cortex adr health`. | `StatelessZeroDb` CLI `cortex adr health [--strict] [--json]`, `ADR-0022` `READ_ONLY_SAFE_SPECS`, advisory zero-sidecar `DOC-14`, `O_NOFOLLOW` traversal, `DOC-05` SCIP freshness gating, and `H12` `local_only` redaction. |
| **`ADR-20261222-9807F7`** (§3, §4) | Exposes daemon-verified solo lifecycle pins and `_cortex/adr_lifecycle.json` ledger findings (`ADR_CONTESTED`, `ADR_LIFECYCLE_INVALID`, `ADR_LIFECYCLE_UNPINNED`) to sandboxed MCP agents via `cortex_adr_health` without exposing `$CORTEX_HOME` to agent shells (and documents solo pin unverified state under zero-DB offline fallback). | Signed `_cortex/adr_lifecycle.json`, `CXSNAP37`, solo host pins inside Tier-1B `$CORTEX_HOME`, human `/dev/tty`-only `cortex adr review`, offline revocation parity, and deferral of agent-written `adr_drift_flags`. |
| **`ADR-20261223-63CB25`** (§4.3) | Exposes active `H12`-filtered `ADR_ACTIVE_CONFLICT` findings to sandboxed MCP agents via `cortex_adr_health` while keeping `CONFLICTS_WITH` scoped as a SQLite + RCU local operational conflict graph and preserving `PROTOCOL_VERSION = "3.3.0-FINAL"`. | Symmetric `CONFLICTS_WITH` lifecycle, `H12` `edge_revisions` hardening, `/dev/tty`-only `cortex adr conflict`, bounded 1-hop co-recall, and `consolidate` 3-tier classification. |

## Alternatives Considered

1. **Add a Transparent UDS Socket Fallback Inside CLI `cortex adr health`:** Rejected (`AX-001`, `ADR-20261222-2B1AED`) — the UDS socket resides inside Tier-1B `$CORTEX_HOME` (`run/daemon.sock`), so sandboxed agent shells hit the exact same OS `EPERM` when attempting to connect, while introducing unwanted daemon coupling into `StatelessZeroDb` human/CI CLI runs.
2. **Expose Health Exclusively as an MCP Resource (`resources/read` `cortex://adr/health`):** Rejected (`AX-005`) — `cortex mcp-stdio` currently implements only `tools` and `prompts` (zero `resources` capability), and MCP resource invocation support is uneven across the six supported harnesses, whereas an explicit read-only MCP tool works deterministically across every harness and integrates cleanly with existing `first_party_mcp.rs` anti-spoofing and `quality_metrics`.
3. **Weaken the OS Sandbox to Grant Agent Shells Read Access to `$CORTEX_HOME`:** Rejected (`AX-001`, `AX-003`) — exposes host secrets (`snapshot.key`, `dek_keyring.json`, `grants.key`, `ws_cap.token`, `local_only` SQLite rows, and private transcripts) directly to untrusted agent shell processes.

## Steelman Coverage

Counter-thesis (`AX-001`, `ADR-20261223-63CB25`, `ADR-20261223-4A6AF8`) and every live blind spot (`cortex_steelman_challenge`, `one_way_door`, `ADR-20261223-98F827`):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: Axiom Tension (AX-001)]` Fail-closed IPC, `PreToolUse`, `O_NOFOLLOW`, and SQL boundaries** | `AdrHealthRequest` accepts zero filesystem or DB paths (`strict` and exact-workspace `namespace` only, `additionalProperties: false`); daemon derives `session.canonical_workspace_root` from the `ws_cap.token`-authenticated session and DB paths via `PRAGMA database_list`; `load_verified_workspace_bundle_full` verifies `policy.lock.json` with `O_NOFOLLOW` fail-closed; `evaluate_adr_health` enforces `O_NOFOLLOW | O_NONBLOCK`, `fstat`/EUID checks, and static parameterized SQL; `first_party_mcp.rs` withholds first-party read-only exemption on spoofed servers and smuggled keys across all 6 harnesses. |
| **`[2: Secondary Axiom (AX-002)]` Zero agent self-approval or governance mutation around `adr`** | `cortex_adr_health` is strictly read-only (`allow_shm_create: false`, `PRAGMA query_only = ON`, `0` workspace/DB/lockfile/sidecar writes) and never seals, amends, contests, deprecates, or approves ADRs, rules, or grants. All mutating `cortex adr` commands remain human `/dev/tty`-only. |
| **`[3: Bi-Directional Premise Check (ADR-20261223-63CB25)]` Uphold local operational `CONFLICTS_WITH` scope and `H12` isolation** | Upholds every `ADR-20261223-63CB25` premise: `CONFLICTS_WITH` stays SQLite + RCU local, `PROTOCOL_VERSION = "3.3.0-FINAL"` stays frozen, and `ADR_ACTIVE_CONFLICT` findings surfaced through `cortex_adr_health` enforce full dual-endpoint `H12` visibility under `cloud_llm` (zero `local_only` endpoint UID or prose disclosure). |
| **`[rust-governance-kernel #1]` Symlink ancestor chains, `O_NOFOLLOW | O_NONBLOCK`, `fstat`/UID & parameterized SQL** | Enforced end-to-end across `prepare_offline_context` (`verify_no_symlink_chain_full`), `load_verified_workspace_bundle_full`, `evaluate_adr_health`'s `O_NOFOLLOW` workspace/DB/WAL/SHM checks, and static parameterized SQLite queries with zero string interpolation. |
| **`[rust-governance-kernel #2]` Zero agent/subagent self-approval without `/dev/tty` or `SSHSIG`** | Read-only epistemic tool only; mutating governance workflows remain unconditionally gated on physical `/dev/tty` PIN attestation and maintainer `SSHSIG`. |
| **`[rust-governance-kernel #3]` Fail-closed `cloud_llm` default & `local_only` isolation** | Negotiated fail-closed during `HELLO` (and re-verified offline via `resolve_client_egress_mode`); `local_only` ADR identities/paths/prose, per-symbol `local_only` SCIP existence (`PartialLocalOnlySkipped`), `local_only`-incident `CONFLICTS_WITH`/`SUPERSEDES` links, and raw `$CORTEX_HOME`/`$WORKSPACE`/`$HOME` prefixes across `db_detail`, `scip_detail`, `findings[*].message`, and `AdrHealthError` strings (including `launchd` unset-`HOME` via `home_dir_for_uid`) are sanitized under `cloud_llm`. |
| **`[rust-governance-kernel #4]` Zero `unsafe`, `CommandInitPolicy`, bounded I/O/queues & `<= 500/800` LOC modularity** | `#![forbid(unsafe_code)]`; CLI `cortex adr health` stays `StatelessZeroDb`; `mcp_stdio` stays `SqliteOnlyZeroModel` (`0` ML weights, `0` DB opens offline); daemon offloads `AdrHealth` via `is_heavy_compute_rpc` + `tokio::task::spawn_blocking` under `heavy_rpc_semaphore` protecting `< 10 ms` `Status` SLO; `15 s` read timeout with zero retry on `TimedOut`; per-message `<= 2 KiB` and frame `<= 256 KiB` / `<= 128` findings caps stay safely under `MAX_IPC_FRAME_BYTES`; new `serve/adr_health_ops.rs` and `mcp_stdio/adr_health_args.rs` keep `commands/daemon.rs`, `db.rs`, `lib.rs`, and `mcp_stdio/dispatch.rs` strictly within non-test LOC ceilings. |
| **`[rust-governance-kernel #5]` N-1 compatibility across schemas, lockfiles, manifests & archived hashes** | Zero SQLite migrations (`3.6.0`), zero `CXSNAP37`/`policy.lock.json`/`managed.lock.json` changes, zero archived `historical_template_hashes.json` mutations, and strictly additive `IpcRequest`/`IpcResponse` variants under `PROTOCOL_VERSION = "3.3.0-FINAL"`. |
| **`[SCIP 1-hop callers: build_status_json_value & build_status_json_value_with_grants]` (`commands/daemon.rs`) & `[High SCIP Caller Fanout]` (`29` callers / `10` files)** | `DaemonStatusResponse`, `RecallContextResponse` (used by `extract_non_empty_recall_xml` in `commands/hooks_common.rs`), and all existing `IpcRequest`/`IpcResponse` variants remain completely unchanged; adding sibling enum variants `IpcRequest::AdrHealth` / `IpcResponse::AdrHealth` preserves 100% binary and JSON compatibility across all 29 downstream callers. |
| **`[Bi-Directional Premise Check (ADR-20261223-4A6AF8 & ADR-20261222-9807F7)]` Uphold zero-write drift boundary & `draft_adr_path` latency budget** | Upholds `ADR-20261222-9807F7`'s explicit deferral of agent-written `adr_drift_flags` tables (this bridge is strictly read-only with zero DB writes) and leaves `ADR-20261223-4A6AF8`'s `exec_steelman` bounded drift bridge untouched (never invoking full `evaluate_adr_health` inside Steelman). |

## Consequences

- **One-way-door commitments:**
  1. `PROTOCOL_VERSION = "3.3.0-FINAL"` gains additive read-only `IpcRequest::AdrHealth(AdrHealthRequest)` and `IpcResponse::AdrHealth(AdrHealthResponse)` (`IpcClient::adr_health -> io::Result<AdrHealthResponse>`, `>= 15 s` read timeout, no retry on `TimedOut`, `offline_advisory` field parity), accepting zero filesystem/DB paths and only exact workspace `namespace`, with `<= 2 KiB` per-message capping and `<= 128` findings / `<= 256 KiB` wire-frame truncation preserving untruncated `summary` and `ok`.
  2. `mcp_tools_manifest()` expands from 5 to 6 Exocortex tools with read-only `"cortex_adr_health"` (`strict`, `namespace`, `additionalProperties: false`, helper logic in `mcp_stdio/adr_health_args.rs`), registered as `FirstPartyMcpTool::AdrHealth` (`is_read_only_epistemic() == true`) across all six harnesses' `PreToolUse` first-party allowlists.
  3. `cortex serve` resolves DB paths via `PRAGMA database_list` (`0` LOC growth in `commands/daemon.rs`/`db.rs`/`lib.rs`), executes `AdrHealth` under `is_heavy_compute_rpc` (`tokio::task::spawn_blocking` + `heavy_rpc_semaphore`) with `allow_shm_create: false`, fail-closed `policy.lock.json`/namespace/egress checks, and full `cloud_llm` host-path sanitization across `db_detail`, `scip_detail`, `findings[*].message`, and `AdrHealthError` (online and offline); `mcp_stdio` degrades strictly on `DaemonOffline` to zero-DB `evaluate_adr_health` (`offline_stateless: true`, explicit solo-pin offline caveat), while CLI `cortex adr health` stays strictly `StatelessZeroDb`.
- **Verification contract:** Verify via unit and integration suites: (1) UDS roundtrip (`IpcClient::adr_health`), `PRAGMA database_list` custom `--db`/`--code-db` + `:memory:` resolution, N-1 `BUILD_HASH_MISMATCH` and `UnexpectedEof` non-fallback handling, `offload_classifier` 7-heavy-RPC + `Status < 10 ms` concurrency, non-retry on `TimedOut`, and `<= 2 KiB` / `<= 128` findings / `<= 256 KiB` truncation preserving `>= 1` finding, `summary`, and `ok`; (2) `H12` fail-closed negative tests covering `local_only` ADRs, `local_only` SCIP (`PartialLocalOnlySkipped`), `local_only`-incident `CONFLICTS_WITH`, `NAMESPACE_BOLA_DENIED` (foreign namespace) vs. `CLI_USAGE_ERROR` (`<bound_ns>::sub`), `POLICY_TAMPER_DETECTED`, `POLICY_EGRESS_DENIED`, `sanitize_host_paths_for_cloud_llm` across `db_detail`/`scip_detail`/`findings[*].message`/`AdrHealthError` (including unset `HOME`), and `0` sidecar files created (`allow_shm_create: false`, including WAL-without-SHM degradation); (3) MCP 6-tool manifest parity (`mcp_stdio/mod.rs`), `tools/call` validation (`additionalProperties: false`, type checks, anchored code mapping, subagent `origin_trace_id` allow, `DaemonOffline` zero-DB fallback including solo-pin `ADR_LIFECYCLE_UNPINNED` caveat vs. `AuthOrProtocol` fail-closed); (4) six-harness `PreToolUse` positive allow and non-first-party spoofed-server / smuggled-key denial tests in `path_and_suppression.rs`; and (5) `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --locked`, `--no-default-features`, `check-historical-hashes`, `docs-ssot-check`, and `check-modularity`.
