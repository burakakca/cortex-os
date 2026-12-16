---
uid: ADR-20261215-927F01
title: "Interactive harness hook, bootstrap recall IPC, and Category B MCP config boundaries for Claude Code, Cursor, and Pi"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-15
review_horizon_days: 180
path_globs:
  - crates/cortex-cli/src/cli.rs
  - crates/cortex-cli/src/cli/args_hooks.rs
  - crates/cortex-cli/src/commands/common.rs
  - crates/cortex-cli/src/commands/hooks_ext.rs
  - crates/cortex-cli/src/commands/hooks_common.rs
  - crates/cortex-cli/src/doctor/mcp_scan.rs
  - crates/cortex-cli/src/harnesses/claude.rs
  - crates/cortex-cli/src/harnesses/cursor.rs
  - crates/cortex-cli/src/harnesses/pi.rs
  - crates/cortex-cli/src/harnesses/guard_core.rs
  - crates/cortex-cli/src/harnesses/patch_shell_scan/payload_and_patch.rs
  - crates/cortex-cli/src/harnesses/skills_templates.rs
  - crates/cortex-cli/src/harnesses/stateless_fallback/mod.rs
  - crates/cortex-cli/src/ipc/protocol.rs
  - crates/cortex-cli/src/ipc/client.rs
  - crates/cortex-cli/src/serve/rpc_handlers.rs
  - crates/cortex-cli/src/upgrade/catalog.rs
  - crates/cortex-cli/src/upgrade/validators/harness_json.rs
risk_tags:
  - security
  - governance
  - ipc
  - harness
  - one_way_door
cortex_stamp: 845c98bd990c52a83268883bbaddcfa404b9f582c2539e7a17334e3b83b787cf
stamped_blake3: 845c98bd990c52a83268883bbaddcfa404b9f582c2539e7a17334e3b83b787cf
stamped_at: 2026-12-15T22:45:34.698935000Z
cortex_bound_blake3: b356e6fc6b058197b546463cd00dfe2bc695e652133c621e541b27085f739fbd
---

# ADR-20261215-927F01: Interactive Harness Hook, Bootstrap Recall IPC, and Category B MCP Config Boundaries

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` contract for interactive harness hook wire semantics, daemon bootstrap-recall IPC, and Category B MCP configuration allowlists across `--target claude`, `--target cursor`, and `--target pi` (`0` SQLite schema migrations — `CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5` unchanged; `0` `policy.lock.json` schema changes — `schema_version = "1.3"` unchanged; `0` `managed.lock.json` schema changes — `manifest_schema = 1` unchanged; `0` modifications to archived `"3.21.0"` entries in `crates/cortex-cli/assets/historical_template_hashes.json`; `0` lines added to `crates/cortex-cli/src/commands/daemon.rs`; `0` `unsafe` code outside `crates/cortex-sys`). Headless `cortex orchestrate` approval and tool-scope boundaries are governed separately by `ADR-20261215-0EC2C9`, and reversible `two_way_door` implementation fixes (such as Cursor `Shell` `working_directory` alias extraction and Pi extension `spawnSync` `cwd` propagation) remain outside this `one_way_door` contract. All sealed ADRs in `docs/adr/` stay strictly byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `requires_checklist_coverage: true`, anchored to `AX-001`, `AX-005`, `ADR-0016`, `ADR-0018`, `Unsafe FFI Boundary, Deterministic Runtime Tiers & N-1 Schema Compatibility`, `rust-governance-kernel`, and SCIP neighbors `bootstrap.rs` and `build.rs`); every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

Interactive hook and MCP audits against upstream Claude Code, Cursor, and Pi Coding Agent specifications surfaced five irreversible trust-boundary and wire-protocol defects relative to Antigravity parity:

1. **Claude Code `PreToolUse` Auto-Approval & Missing Fail-Closed Coverage:**
   - `evaluate_claude_pre_tool_use_json` and the `--oss-contributor` fallback wrapper emit `"permissionDecision": "allow"` on benign calls, overriding Claude Code's native interactive user confirmation prompts whenever `PreToolUse` does not deny.
   - `CLAUDE_PRE_TOOL_MATCHER` and `CLAUDE_REQUIRED_MATCHERS` omit `PowerShell` and `Workflow`, and the `PreToolUse` command hook entry lacks `"onFailure": "block"` fail-closed protection.
2. **Cursor MCP Deadlock and Third-Party Server Spoofing:**
   - `normalize_cursor_pre_tool_use_payload` drops top-level `mcp_server_name`, while `resolve_first_party_cortex_mcp_tool` trusts bare tool names and omits `MCP:<server>:<tool>` / `MCP:<tool>` parsing. Legitimate first-party Cursor MCP calls deadlock while a malicious third-party server exposing a `cortex_request_access` tool name can claim the first-party early-return bypass.
3. **Cursor `.cursor/mcp.json` Workspace Resolution:**
   - `.cursor/mcp.json` omits `["mcp-stdio", "--workspace", "${workspaceFolder}"]`, strict Category B and `doctor` validators reject it, and `resolve_workspace_or_cwd` lacks literal `"${workspaceFolder}"` fallback when an editor does not expand the token.
4. **Cursor `beforeReadFile` Coverage and `sessionStart` Bootstrap Recall Latency:**
   - Cursor lacks a fail-closed `beforeReadFile` hook. Naively buffering large legitimate files (`> 512 KiB`) trips `MAX_HOOK_STDIN_BYTES` and false-denies, while global `~/.cursor/rules/**` `type: "rule"` attachments (Tier-1B under `ADR-0020`) would false-deny normal workspace reads unless scoped out of attachment inspection.
   - `beforeSubmitPrompt` invokes UDS/stateless recall on every user prompt instead of running `< 1 ms` zero-RPC while Cursor lacks a `sessionStart` bootstrap recall hook.
5. **Pi `.pi/mcp.json` Direct Exposure Validation:**
   - `.pi/mcp.json` omits `"exposure": "direct"` and a bounded `"description"`, and Category B / layout validators lack a dedicated strict allowlist for Pi-specific MCP metadata fields.

## Decision

### 1. Claude Code (`--target claude`) Pass-Through Delegation, Matchers & `"onFailure": "block"`

1. **Non-Overriding Pass-Through (`harnesses/claude.rs`):**
   - Return `{}` (`json!({})`, exit `0`) on benign `evaluate_claude_pre_tool_use_json` pass-throughs and `"{}"` in the `--oss-contributor` fallback wrapper so Claude Code preserves its native permission prompts rather than auto-approving tools. Keep the existing `"permissionDecision": "deny"` envelope and malformed stdin fail-closed fallback unchanged.
2. **Explicit Required Matcher & `"onFailure": "block"` (`harnesses/claude.rs`, `upgrade/validators/harness_json.rs`):**
   - Set `CLAUDE_PRE_TOOL_MATCHER` and `CLAUDE_REQUIRED_MATCHERS` to `"Bash|PowerShell|Edit|Write|MultiEdit|NotebookEdit|Read|Grep|Glob|LS|Agent|Task|Workflow|WebFetch|WebSearch|mcp__.*"`, avoiding `"*"` so prose tools carrying `content` fields (`TodoWrite`, `AskUserQuestion`) remain outside the hook matcher.
   - Emit `"onFailure": "block"` on the `PreToolUse` command hook entry (remaining safe under `--oss-contributor` because the wrapper exits `0` with `{}` when `cortex` is absent) and permit optional `"onFailure"` (`"block"`) in strict `.claude/settings.json` Category B validation (`harness_json.rs`).
   - Enforce fail-closed denial on `PowerShell` payloads referencing `.env`, mutating `cortex` CLI commands, or inline suppression comment directives.

### 2. Cursor (`--target cursor`) MCP Anti-Spoofing, `.cursor/mcp.json`, Streaming `beforeReadFile` & `sessionStart` IPC

1. **Out-of-Band `mcp_server_name` Verification (`cursor.rs`, `guard_core.rs`, `payload_and_patch.rs`):**
   - Preserve top-level `mcp_server_name` (`mcp_server_name` / `server_name` / `serverName`) in `normalize_cursor_pre_tool_use_payload` outside `tool_input` so `additionalProperties: false` schema checks stay intact.
   - Extract `mcp_server_name: Option<&str>` out-of-band in `guard_core.rs` and thread it into `collect_file_targets_and_contents_with_cmds` and `resolve_first_party_cortex_mcp_tool`.
   - Hard-reject non-first-party servers first: if `mcp_server_name` is `Some(srv)` and `!is_first_party_cortex_server(srv)`, return `None` before matching bare names, `MCP:`, `mcp__`, or `mcp_`.
   - Recognize `MCP:<server>:<tool>` (verifying `is_first_party_cortex_server(server)` and exact consistency with `mcp_server_name` if supplied). Recognize two-segment `MCP:<tool>` with `mcp_server_name == None` strictly for `ReadOnlyEpistemic` (which still runs full target/content scanning), while requiring verified first-party server identity before granting the `RequestAccess` / `TeachRule` early-return bypass.
2. **Strict `.cursor/mcp.json` `${workspaceFolder}` Allowlist & CWD Fallback (`cursor.rs`, `commands/common.rs`, `skills_templates.rs`, `doctor/mcp_scan.rs`, `upgrade/catalog.rs`, `upgrade/validators/harness_json.rs`):**
   - Add `cursor_mcp_json_with_options(opts)` / `cursor_mcp_json()` emitting `"args": ["mcp-stdio", "--workspace", "${workspaceFolder}"]` for `.cursor/mcp.json` across bootstrap and upgrade catalogs.
   - In `commands/common.rs::resolve_workspace_or_cwd` (`0` lines added to `commands/daemon.rs`), fall back cleanly to `std::env::current_dir()` when explicit `--workspace` is empty or literal unexpanded `"${workspaceFolder}"`.
   - Permit strictly exact `["mcp-stdio"]` (N-1 compatibility) or exact `["mcp-stdio", "--workspace", "${workspaceFolder}"]` exclusively for `.cursor/mcp.json` across `skills_templates.rs`, `doctor/mcp_scan.rs`, and `harness_json.rs` (rejecting arbitrary `--workspace <path>` arguments).
3. **Fail-Closed `beforeReadFile` With Bounded `O(1)` Streaming Stdin Extraction (`cli/args_hooks.rs`, `cli.rs`, `cursor.rs`, `commands/hooks_ext.rs`, `harness_json.rs`):**
   - Add `HookCursorEvent::BeforeReadFile` (`before-read-file`) under `CommandInitPolicy::StatelessZeroDb` (`ADR-0006` §2) and register `"beforeReadFile": [{ "command": before_read_file, "timeout": 5, "failClosed": true }]` in `cursor_hooks_json_with_options`.
   - Implement a dedicated `O(1)`-memory streaming JSON metadata extractor (`serde_json::Deserializer` + custom `Visitor` skipping `"content"` fields under a bounded `32 MiB` stream cap) so large legitimate workspace reads (`> 512 KiB`) neither exhaust memory nor false-deny via `MAX_HOOK_STDIN_BYTES`.
   - Evaluate top-level `file_path` and `"type": "file"` (or untyped) `attachments` (`file_path` and `filePath`) as read-only `FsRead`, skipping `"type": "rule"` attachments so global `~/.cursor/rules/**` (Tier-1B under `ADR-0020`) never false-deny normal workspace reads. Emit strictly `{"permission":"allow"}` or `{"permission":"deny","user_message": msg}` per Cursor's hook schema.
4. **`sessionStart` Bootstrap Recall IPC & `< 1 ms` Zero-RPC `beforeSubmitPrompt` (`cli/args_hooks.rs`, `cli.rs`, `cursor.rs`, `commands/hooks_ext.rs`, `stateless_fallback/mod.rs`, `ipc/protocol.rs`, `ipc/client.rs`, `serve/rpc_handlers.rs`):**
   - Add `HookCursorEvent::SessionStart` (`session-start`) under `CommandInitPolicy::StatelessZeroDb` and register `"sessionStart": [{ "command": session_start, "timeout": 5 }]` in `cursor_hooks_json_with_options`, updating `verify_cursor_hooks_json_val` and `harness_json.rs`.
   - Convert `HookCursorEvent::BeforePrompt` into a `< 1 ms` zero-RPC handler resolving workspace, recording `record_stop_ignored_baseline_if_absent`, emitting at most one drift stderr notice, and outputting `{"continue":true}`.
   - Add language-agnostic bootstrap recall for `HookCursorEvent::SessionStart` (returning verified constitutional axioms, standing workflow rules, active grants, and revoked warnings within the `1200`-token hook budget while enforcing `strictly_local` egress walls) via `bootstrap_mode = true` in `stateless_fallback/mod.rs` and an additive N-1-safe `#[serde(default)] pub session_bootstrap: bool` field on `RecallContextRequest` (`ipc/protocol.rs`), emitting `{"additional_context": ctx}` or `{}`.

### 3. Pi Coding Agent (`--target pi`) Direct MCP Exposure Validation

1. **Direct Exposure & Strict `.pi/mcp.json` Category B Validator (`harnesses/pi.rs`, `upgrade/validators/harness_json.rs`):**
   - Emit `"exposure": "direct"` and `"description": "CORTEX-OS verified architectural memory, Steelman/Socratic reasoning, rule staging, and Tier-2 access grants."` in `pi_mcp_json_with_options`.
   - Enforce a dedicated strict `.pi/mcp.json` validator in `harness_json.rs` permitting solely `["command", "args", "env", "exposure", "description"]` with `exposure == "direct"` and a clean bounded `description` verified against poisoning and bidi controls, mirrored in `verify_pi_layout`.

## Relationship to Prior ADRs / Amended Clauses

Narrow amendment only: YAML `supersedes` is omitted and all sealed ADRs stay strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0014`** (§1, §3) | Extends Claude `PreToolUse` matchers (`PowerShell`, `Workflow`), converts pass-throughs to `{}`, adds Cursor out-of-band `mcp_server_name` anti-spoofing + `MCP:<server>:<tool>` gating and `beforeReadFile` streaming read inspection. | Cross-harness `PreToolUse` boundary hardening, zero-I/O `guard.search.secret-sweep`, single-file TS fast-path parity, `UNSAFE_READ_TOKENS` lockstep, and Antigravity runtime allowlists. |
| **`ADR-0016`** (§1) | Adds additive `#[serde(default)] pub session_bootstrap: bool` on `RecallContextRequest` for `HookCursorEvent::SessionStart` while moving Cursor `beforeSubmitPrompt` to `< 1 ms` zero-RPC baseline capture. | Harness-scoped `IngestTranscriptRequest`, workspace-bound `$HOME` transcript BOLA confinement, `User`-only parsing, silent offline `Stop` sync, and `CommandInitPolicy`. |
| **`ADR-0018`** (§3) | Extends Category B strict JSON allowlists in `harness_json.rs` for `.claude/settings.json` (`"onFailure": "block"`), `.cursor/hooks.json` (`beforeReadFile`, `sessionStart`), `.cursor/mcp.json` (`["mcp-stdio", "--workspace", "${workspaceFolder}"]`), and `.pi/mcp.json` (`exposure`, `description`). | Default-deny 3-category customization policy, single-open pure-buffer validation, `managed.lock.json` `manifest_schema: 1`, `local_prefs.json` `pin_bin` verification, and N-1 compatibility. |
| **`ADR-0020`** (§1) | Scopes Cursor `beforeReadFile` `"type": "rule"` attachment skipping strictly to `attachments` so global `~/.cursor/rules/**` (Tier-1B) do not false-deny normal workspace reads, while always evaluating top-level `file_path` and `"type": "file"` attachments. | Universal 4-tier `Tier × Operation` path matrix (`1A`/`1B`/`1C`/`2A`/`2B`/`3`), symlink `raw_tier.max_precedence(canonical_tier)`, and `external_host_policy`. |

## Alternatives Considered

1. **Widening Claude `PreToolUse` Matcher to `"*"`:** Rejected — hooks prose-heavy planning/UI tools (`TodoWrite`, `AskUserQuestion`) carrying `content` fields, increasing subprocess latency and false-positive surface when an explicit required tool matcher covers `PowerShell` and `Workflow` cleanly.
2. **Raising Global `MAX_HOOK_STDIN_BYTES` to `32 MiB` Across All Hooks:** Rejected (`AX-004` bounded memory) — buffering `32 MiB` into `serde_json::Value` across every hook increases peak RSS and latency; a dedicated streaming `Deserializer` + `Visitor` skipping `"content"` preserves `O(1)` memory exclusively for Cursor `beforeReadFile`.
3. **Permitting Arbitrary `--workspace <PATH>` Arguments in Standard MCP Configs:** Rejected (`ADR-0018` §3, `DOC-09`) — allowing arbitrary `--workspace` overrides in `mcp.json` invites workspace-confusion BOLA; restricting `"args": ["mcp-stdio", "--workspace", "${workspaceFolder}"]` strictly to `.cursor/mcp.json` closes arbitrary path redirection while handling unexpanded `${workspaceFolder}` cleanly in `resolve_workspace_or_cwd`.
4. **Adding a Separate Daemon IPC RPC Method for Cursor `sessionStart`:** Rejected (`AX-005` simplicity & N-1 compatibility) — adding a `#[serde(default)] pub session_bootstrap: bool` flag on `RecallContextRequest` reuses the existing workspace-bound recall pipeline, egress wall, and token budgeting without breaking older daemon or CLI binaries.

## Steelman Coverage

Counter-thesis (`AX-001`, `ADR-0016`, `ADR-0018`, `Unsafe FFI Boundary, Deterministic Runtime Tiers & N-1 Schema Compatibility`, `rust-governance-kernel`) and all blind spots from live `cortex_steelman_challenge`:

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` `AX-001` (`ipc`, `pretooluse`)** | Every change strengthens fail-closed boundaries: Claude pass-through `{}` stops overriding native interactive user confirmations and adds `"onFailure": "block"` + `PowerShell`/`Workflow` coverage; Cursor out-of-band `mcp_server_name` hard-rejection closes third-party bypass spoofing before first-party matching; `beforeReadFile` adds a `failClosed: true` read guard with bounded `32 MiB` `O(1)` streaming parsing; and `RecallContextRequest.session_bootstrap` is additive (`#[serde(default)]`) inside existing BOLA/egress gates. |
| **`[1: Axiom Tension (AX-001)]` Fail-closed IPC, `O_NOFOLLOW`, SQL & `PreToolUse` invariants** | Layout, MCP, and hook verifiers retain `O_NOFOLLOW | O_NONBLOCK` and `fstat`/UID checks; malformed or oversized (`> 32 MiB`) `beforeReadFile` stdin fails closed with `{"permission":"deny","user_message":...}`; `beforeReadFile` never skips top-level `file_path` or `"type": "file"` attachments (`"type": "rule"` skipping applies solely within `attachments`); and `session_bootstrap` executes parameterized SQL within existing workspace namespace binding. |
| **`[2: Guardian Scope (HIGH)]` Deterministic runtime tiers, FFI safety & `ADR-0016` IPC contract** | `HookCursorEvent::{BeforeReadFile, SessionStart}` are strictly bound to `CommandInitPolicy::StatelessZeroDb` (`0` SQLite opens, `0` ML model loads, `0` unsafe FFI). Existing `ADR-0016` `IngestTranscriptRequest` and `Stop`-hook transcript contracts remain untouched, while `RecallContextRequest.session_bootstrap` defaults to `false` for full N-1 wire compatibility. |
| **`[3: Secondary Precedent (ADR-0018)]` Category B validation, `managed.lock.json` & archived hashes** | Category B JSON validators stay pure-buffer single-open default-deny allowlists with zero arbitrary path or key widening; `managed.lock.json` (`manifest_schema: 1`) is unchanged; and all `52` archived `"3.21.0"` entries in `crates/cortex-cli/assets/historical_template_hashes.json` remain byte-immutable so `cortex upgrade` performs zero-conflict `SAFE_TEMPLATE_UPDATE`. |
| **`[rust-governance-kernel #1]` Symlink ancestor chains, `O_NOFOLLOW`, UID & parameterized SQL** | All `verify_*_layout`, `verify_mcp_config_value_strict`, and `DOC-08`/`DOC-09` MCP scans preserve ancestor symlink rejection and `O_NOFOLLOW`; zero dynamic SQL is introduced across daemon or stateless recall paths. |
| **`[rust-governance-kernel #2]` No agent/subagent self-approval without `/dev/tty` or `SSHSIG`** | Claude `PreToolUse` `{}` eliminates accidental auto-approval of user tool confirmations; Cursor `RequestAccess` and `TeachRule` bypasses stay strictly limited to staging `PROVISIONAL` requests/rules (never promoting or approving) and now require verified first-party server identity. |
| **`[rust-governance-kernel #3]` Fail-closed `cloud_llm` default & `local_only` isolation** | `HookCursorEvent::SessionStart` bootstrap recall enforces the identical `strictly_local` policy gate, `enforce_epistemic_and_egress_wall_with_visibility`, and `cloud_llm` `local_only` filter across both daemon RPC (`execute_recall_context`) and `stateless_fallback/mod.rs` (`bootstrap_mode`). |
| **`[rust-governance-kernel #4]` Zero `unsafe`, `CommandInitPolicy`, bounded I/O & modularity** | Enforces `#![forbid(unsafe_code)]`; registers both new Cursor hook subcommands in `CommandInitPolicy::StatelessZeroDb`; bounds `beforeReadFile` stdin via a `32 MiB` `O(1)` streaming reader; adds `0` LOC to `commands/daemon.rs`; keeps `doctor/mcp_scan.rs` and `payload_and_patch.rs` `<= 800` non-test LOC; and keeps any extracted helper modules `<= 500` non-test LOC. |
| **`[rust-governance-kernel #5]` N-1 compatibility across schemas, lockfiles, manifests & hashes** | Zero SQLite (`3.5.0-FINAL`, `user_version = 5`), `policy.lock.json` (`1.3`), or `managed.lock.json` (`manifest_schema: 1`) changes; `RecallContextRequest.session_bootstrap` uses `#[serde(default)]`; `.cursor/mcp.json` accepts legacy `["mcp-stdio"]` alongside `["mcp-stdio", "--workspace", "${workspaceFolder}"]`; and archived `"3.21.0"` template hashes remain untouched. |
| **`[SCIP 1-hop caller: bootstrap.rs]` Public builder and verifier re-exports** | Existing `bootstrap.rs` re-exports (`claude_settings_json*`, `cursor_hooks_json*`, `pi_mcp_json*`, `canonical_mcp_config_json*`, `verify_*_layout`) keep compatible signatures; `cursor_mcp_json*` is purely additive for `.cursor/mcp.json` emission. |
| **`[SCIP 1-hop dependency: build.rs]` Build-time invariants in `cli.rs`** | Adding `HookCursorEvent::{BeforeReadFile, SessionStart}` to `CommandInitPolicy::StatelessZeroDb` in `cli.rs` preserves all `build.rs` compile-time build hash and embedded asset invariants unchanged. |

## Consequences

- **One-way-door commitments:**
  1. `RecallContextRequest` (`ipc/protocol.rs`) adds `#[serde(default)] pub session_bootstrap: bool` with N-1 wire compatibility for `HookCursorEvent::SessionStart` bootstrap recall.
  2. `HookCursorEvent::{BeforeReadFile, SessionStart}` are bound to `CommandInitPolicy::StatelessZeroDb`, with `beforeReadFile` enforcing a `32 MiB` `O(1)` streaming stdin cap (`{"permission":"allow"}` / `{"permission":"deny","user_message":...}`) and scoping `"type": "rule"` exemptions strictly to `attachments`.
  3. Claude `PreToolUse` pass-through emits `{}` (never `"allow"`), requires `PowerShell|Workflow` in its explicit matcher, and emits `"onFailure": "block"` (permitted in strict `.claude/settings.json` validation).
  4. Cursor `preToolUse` enforces out-of-band `mcp_server_name` rejection before first-party matching/bypass, `.cursor/mcp.json` allows strictly `["mcp-stdio"]` or `["mcp-stdio", "--workspace", "${workspaceFolder}"]` (with literal `"${workspaceFolder}"` CWD fallback in `commands/common.rs`), and `.pi/mcp.json` enforces `"exposure": "direct"` and clean bounded `"description"`.
- **Verification contract:** `cargo test --workspace --locked`, `cargo clippy --workspace --all-targets -- -D warnings`, `mise run check-modularity`, `mise run check-historical-hashes`, `python3 scripts/docs-ssot-check.py`, `cortex eval` offline smoke (including `guard_redteam`), and temp-repo `cortex bootstrap --target all`, `cortex doctor --json` (`DOC-08`/`DOC-09`), simulated stdin hook tests (`> 1 MiB` benign file on Cursor `beforeReadFile`), and `3.21.0 -> current` `cortex upgrade --dry-run` (`0 CONFLICT_NEEDS_MERGE`) must pass.
