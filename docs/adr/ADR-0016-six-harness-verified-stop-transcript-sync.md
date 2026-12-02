---
uid: ADR-0016
title: "Six-harness verified, workspace-bound passive Stop-hook transcript synchronization and harness-scoped IPC contract"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-02
review_horizon_days: 180
path_globs:
  - crates/cortex-cli/src/commands/hooks.rs
  - crates/cortex-cli/src/commands/hooks_ext.rs
  - crates/cortex-cli/src/commands/hooks_common.rs
  - crates/cortex-cli/src/commands/memory.rs
  - crates/cortex-cli/src/harnesses/agy_transcript.rs
  - crates/cortex-cli/src/harnesses/opencode.rs
  - crates/cortex-cli/src/harnesses/pi.rs
  - crates/cortex-cli/src/ipc/protocol.rs
  - crates/cortex-cli/src/serve/backend_ops.rs
  - crates/cortex-cli/src/upgrade/historical_hashes.rs
risk_tags:
  - security
  - privacy
  - governance
  - ipc
  - one_way_door
cortex_stamp: c5c901a50b1f292788dcc592932882fc800f5c992ba82b1fd21584a13a71d228
stamped_blake3: c5c901a50b1f292788dcc592932882fc800f5c992ba82b1fd21584a13a71d228
stamped_at: 2026-12-02T12:06:32.732019000Z
cortex_bound_blake3: d6db91e006d153413ba6032c5b8844c5b8ddd1e486ddc317af136ed0fd8e906a
---

# ADR-0016: Six-Harness Verified, Workspace-Bound Passive `Stop`-Hook Transcript Synchronization & Harness-Scoped IPC Contract

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` passive `Stop`-hook transcript ingestion and `$HOME` trust-boundary contract (`0` SQLite schema migrations — `CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5` unchanged; `0` `policy.lock.json` schema changes — `schema_version = "1.2"` unchanged): (1) adding a backward-compatible harness discriminator (`harness`) to `IngestTranscriptRequest` and enforcing strict single-harness server-side verification in `serve/backend_ops.rs`; (2) extending verified `O_NOFOLLOW | O_NONBLOCK` passive `Stop`-hook transcript synchronization from 2/6 harnesses (`Antigravity`, `Gemini CLI`) to all 6/6 harnesses (`Claude Code`, `Cursor`, `OpenCode`, `Pi`) with **workspace/session-slug BOLA binding** (preventing cross-repository transcript poisoning); (3) implementing format-accurate, human-`User`-only parsers and watermarking (filtering embedded `tool_result`/`isMeta` blocks out of Claude `user` records and using message-index watermarking for rewritten JSON transcripts vs. byte-offset watermarking for append-only JSONL); (4) updating OpenCode and Pi plugin `stop` payloads with complete `v3.12.0` upgrade hashes; and (5) enforcing silent non-blocking daemon-offline skip during `Stop` hooks (never loading SQLite/E5 in-process during `Stop`) alongside `Embedder::is_neural_e5()` and `AC-06.1` subagent quarantine. Cross-harness `PreToolUse` boundaries are governed in **`ADR-0014`**; negation-safe U-Gate v2 `DropDuplicate` routing is governed in **`ADR-0015`**. Sealed `ADR-0001`..`ADR-0013` stay strictly byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `security-stride` + `finops-llm` active, anchored to `AX-001`, `AX-002`, `AX-003`, `ADR-0005`, `DEC-49AF277CBD37`); every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

Cross-harness lifecycle auditing across all six first-class harnesses (`Antigravity`, `Gemini CLI`, `Claude Code`, `Cursor`, `OpenCode`, and `Pi`) exposed four structural gaps in passive `Stop`-hook rule harvesting (`ADR-0008`, `ADR-0009`):

1. **2/6 Passive `Stop`-Hook Parity Gap & Missing Plugin Plumbing:** Only `hook-agy stop` and `hook-gemini after-agent` currently call `maybe_sync_transcript_turn`. `hook-claude stop`, `hook-cursor stop`, `hook-opencode stop`, and `hook-pi stop` run only Tier-1 working-tree checks and discard transcript state, and neither `.opencode/plugins/cortex-os.ts` nor `.pi/extensions/cortex-os.ts` forwards a session transcript path in its `stop` payload.
2. **Missing Harness Discriminator on Daemon IPC & Offline Fallback Stall:** `IngestTranscriptRequest` (`crates/cortex-cli/src/ipc/protocol.rs`) carries `{ conversation_id, transcript_path, namespace }` with no harness discriminator, and both `memory.rs::sync_verified_transcript_turn` and `serve/backend_ops.rs::exec_ingest_transcript` currently try Antigravity and fall back to Gemini regardless of caller harness — rejecting Claude/Cursor/OpenCode/Pi paths with `PermissionDenied` while lacking true cross-harness isolation. Moreover, when `cortex serve` is offline, `sync_verified_transcript_turn` falls through to `open_local_cli_engine`, loading SQLite and neural embeddings in-process inside a latency-sensitive `Stop` hook.
3. **Cross-Workspace Memory Poisoning (`BOLA`) Under Shared `$HOME` Transcript Roots:** Host directories such as `~/.claude/projects/`, `~/.cursor/projects/`, `~/.local/share/opencode/storage/`, and `~/.pi/agent/sessions/` store transcripts for *every* repository on the workstation, and `open_verified_antigravity_transcript` currently permits any depth `>= 3` `.jsonl` beneath `~/.gemini/antigravity/`. Confining `transcript_path` only to a top-level `$HOME` harness directory without binding `<project>` / `<conversationId>` / session `cwd` metadata to the authenticated workspace lets a misrouted or forged path from Repository B poison Repository A's `ws:<blake3>` namespace.
4. **Heterogeneous Transcript Formats & Tool-Result Injection Risk:** Real harness transcripts are not uniform flat JSONL: Claude Code emits nested `message.content[]` arrays and embeds untrusted `tool_result` blocks inside `"type": "user"` records; Pi emits nested `{"type":"message","message":{"role":"user","content":[...]}}` records; Cursor emits rewritten `.json` as well as `.jsonl` transcripts where raw byte-offset watermarks corrupt on rewrite; and OpenCode stores sharded session JSON metadata/parts rather than a single append-only `.jsonl`.

## Decision

### 1. Harness-Scoped IPC Contract, Server-Side Enforcement & Silent Daemon-Offline Degradation

- **Backward-Compatible Additive IPC Field (`ipc/protocol.rs`):** Add `#[serde(default, skip_serializing_if = "Option::is_none")] pub harness: Option<String>` (`"antigravity" | "gemini-legacy" | "claude" | "cursor" | "opencode" | "pi"`) to `IngestTranscriptRequest`. Zero breaking wire changes for N-1 clients.
- **Explicit Single-Harness Dispatch (`hooks.rs`, `hooks_ext.rs`, `hooks_common.rs`, `memory.rs`, `serve/backend_ops.rs`):**
  - Thread explicit `HarnessId` from each harness `Stop` handler (`hook-agy stop`, `hook-gemini after-agent`, `hook-claude stop`, `hook-cursor stop`, `hook-opencode stop`, `hook-pi stop`) through `maybe_sync_transcript_turn` -> `sync_verified_transcript_turn` -> `IngestTranscriptRequest.harness` -> `exec_ingest_transcript`.
  - Eliminate cross-harness opener waterfalls: when `harness` is present, both client pre-check and daemon `exec_ingest_transcript` verify `transcript_path` strictly against that single harness's confined root and parser. When `harness` is omitted by an N-1 legacy client, restrict fallback strictly to pre-existing Antigravity/Gemini verification (never widening legacy clients to new `$HOME` directories).
- **Silent Non-Blocking Daemon-Offline Skip During `Stop`:** During `Stop` hooks (`maybe_sync_transcript_turn`), enforce a strict `2 s` UDS RPC timeout and **silently skip passive transcript sync whenever `cortex serve` is offline, unreachable, or times out** — never falling back to `open_local_cli_engine` (SQLite/E5 in-process initialization) inside a `Stop` hook so Tier-1 working-tree `Stop` enforcement stays fast and non-blocking. Direct local DB ingestion remains available solely for explicit `cortex ingest-hook --transcript --db` CLI invocations.

### 2. Per-Harness `$HOME` Confinement & Workspace/Session BOLA Binding

Every harness opener enforces component-by-component `lstat` symlink rejection, `O_NOFOLLOW | O_NONBLOCK`, `meta.is_file() && meta.uid() == current_euid()`, canonical containment, **zero cross-harness access**, and **strict workspace/session ownership binding** against the authenticated `workspace_root` (from `ws_cap.token` / UDS `HELLO`) and verified session ID:

| Harness (`HarnessId`) | Strictly Confined `$HOME` Transcript Root *(Trusted `cortex` CLI/Daemon Opener ONLY)* | Mandatory Workspace / Session BOLA Binding |
| :--- | :--- | :--- |
| **`Antigravity`** | `~/.gemini/{antigravity,antigravity-cli,antigravity-ide,antigravity-acp}/brain/<verified_conversationId>/.system_generated/logs/*.jsonl` | `<verified_conversationId>` MUST match the verified hook `conversationId`; legacy depth-3 paths outside `brain/<conversationId>/.system_generated/logs/` are rejected. |
| **`Gemini CLI`** | `~/.gemini/tmp/<project>/chats/*.{json,jsonl}` *(unchanged top-level exclusion of `oauth_creds.json`, `settings.json`, `extensions/**`)* | Verify embedded session `projectRoot`/`cwd` metadata matches canonical `workspace_root` whenever present. |
| **`Claude Code`** | `~/.claude/projects/<project_slug>/*.jsonl` | `<project_slug>` MUST match canonical encoded `workspace_root`, and any embedded record `cwd` MUST resolve to canonical `workspace_root`. |
| **`Cursor`** | `~/.cursor/projects/<project_slug>/agent-transcripts/**.{jsonl,json}` | `<project_slug>` MUST match canonical encoded `workspace_root`. |
| **`Pi`** | `~/.pi/agent/sessions/<project_slug>/*.jsonl` | `<project_slug>` (and session header `cwd` metadata when present) MUST match canonical `workspace_root`. |
| **`OpenCode`** | `~/.local/share/opencode/storage/**.{json,jsonl}` | Verify session metadata `directory`/`worktree` matches canonical `workspace_root`; fail closed silently if OpenCode uses a non-file backend (e.g., SQLite) or omits `transcript_path`. |

- **Harness-Specific `<project_slug>` Matching & macOS Path Normalization:** `<project_slug>` BOLA checks MUST apply each harness's exact slug encoding (e.g., Claude Code leading `-`, Cursor without leading `-`, Pi `--<encoded>--`) against **both** raw and canonical `workspace_root` (accounting for macOS `/var`↔`/private/var`, `/tmp`↔`/private/tmp`, and APFS case-insensitivity via `eq_path_ci`) so legitimate macOS sessions are never falsely rejected while cross-repository slugs remain strictly denied.
- **Agent Trust Boundary Preserved (`ADR-0005` §4 & `ADR-0010`):** Only the trusted `cortex` CLI/daemon transcript opener reads these `$HOME` paths during `Stop`; agents remain strictly Tier-1 Read+Write denied on `~/.pi/**`, `~/.gemini/{config/**,settings.json,oauth*}`, and `~/.config/opencode/**`.

### 3. Per-Harness Human-`User`-Only Parsing, Format-Aware Watermarking & Plugin Plumbing

- **Strict Human-`User`-Only Extraction (Anti-Injection):** Every harness parser extracts strictly human-authored natural-language user utterances and drops `Assistant`, `Model`, `Tool`, `System`, thought blocks, and synthetic/meta envelopes before U-Gate v2:
  - **`Claude Code`:** Parse nested `message.role == "user"` strings or `content[]` block arrays, keeping strictly `{ "type": "text" }` blocks while **unconditionally dropping** any record or block containing `tool_result`, `isMeta: true`, `isSidechain: true`, or injected command/system wrappers (`<command-message>`, `<local-command-stdout>`).
  - **`Pi`:** Parse `type == "message"` records where `message.role == "user"`, extracting strictly `{ "type": "text" }` blocks and dropping `toolResult`, assistant, tool, and custom records.
  - **`Cursor` & `OpenCode`:** Extract explicit `role == "user"` text parts only, dropping assistant replies, tool calls/results, system prompts, and file/diff attachments.
  - **`Antigravity` & `Gemini CLI`:** Retain existing strict `User`-only filters (`agy_transcript.rs`, `gemini_transcript.rs`).
- **Format-Accurate Bounded Watermarking (`0` Schema Changes):**
  - Append-only `.jsonl` transcripts (`Antigravity`, `Claude Code`, `Pi`, JSONL `Cursor`/`Gemini`) use newline-aligned incremental byte-offset watermarks capped at `MAX_STOP_SYNC_BYTES` (`64 KiB`) and `MAX_UTTERANCES_PER_SYNC` (`128`), never advancing past partial trailing EOF lines and resetting cleanly on truncation (`file_len < saved_watermark`).
  - Rewritten structured `.json` transcripts (`Gemini` `session-*.json`, JSON `Cursor`/`OpenCode`) use bounded document reads (`<= 8 MiB`) with deterministic `1:1` message-index watermarking in the existing `transcript_watermarks.byte_offset` column (matching `gemini_transcript.rs`), preventing duplicate ingestion or skipped turns on in-place JSON rewrites.
- **Re-Entry, Session-ID & Epistemic Quarantine Gates:**
  - Skip passive transcript sync on `stop_hook_active == true` or non-completed/loop-retry stops (`Cursor` `status != "completed"` / `loop_count > 0`) to avoid redundant RPCs.
  - Require a verified non-sentinel `session_id` (`is_valid_harness_session_id`) for `shadow_rule_candidates` cross-session corroboration (`ADR-0009` §2) so missing session IDs never falsely corroborate across harnesses.
  - Remain strictly gated behind `Embedder::is_neural_e5()` (`ADR-0008` §3), `AC-06.1` subagent quarantine (`origin_trace_id.is_some()`), `ADR-0015` negation-safe `DropDuplicate`, and `Sensitivity::LocalOnly` staging (`ADR-0009`).
- **OpenCode & Pi Plugin Wiring (`opencode.rs`, `pi.rs`, `historical_hashes.rs`):** Update `.pi/extensions/cortex-os.ts` (`agent_end` forwarding `transcript_path: ctx?.sessionManager?.getSessionFile?.() ?? ""`) and `.opencode/plugins/cortex-os.ts` (`session.idle` forwarding any host-exposed session `transcript_path`), archiving verbatim `v3.12.0` default and `--oss-contributor` hashes in `HISTORICAL_V312_HASHES` (`ADR-0001`).

## Relationship to Prior ADRs / Amended Clauses

Narrow amendment only: YAML `supersedes` is omitted and sealed `ADR-0001`..`ADR-0013` stay strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0009`** (§2–§3) | Extends verified passive `Stop`-hook transcript ingestion from 2/6 harnesses (`Antigravity`, `Gemini CLI`) to 6/6 harnesses (`Claude Code`, `Cursor`, `OpenCode`, `Pi`) feeding the existing Schema v5 shadow buffer and HITL conflict queue via harness-scoped `IngestTranscriptRequest`. | Frozen Schema v5 (`3.5.0-FINAL`, `user_version = 5`), `shadow_rule_candidates` (`256/ns`, `14d` TTL), `PROMOTE_TEACH_RULE` HITL quarantine, atomic `SUPERSEDES`, fail-closed `local_only` redaction, primary `cortex_teach_rule` capture. |
| **`ADR-0005`** (§4) | Applies harness-isolated, workspace-bound `$HOME` confinement (`O_NOFOLLOW | O_NONBLOCK`, EUID, zero cross-harness leakage) to trusted `Stop`-hook transcript openers across all six harnesses while tightening Antigravity's opener to `brain/<conversationId>/.system_generated/logs/*.jsonl`. | Layered OS peer ancestry, `PreToolUse` per-harness runtime path allowlists (agents remain Tier-1 denied on `~/.pi/**`, `~/.gemini/{config/**,settings.json,oauth*}`, `~/.config/opencode/**`), `ApprovalAttestation`, `AuditLedgerStore`. |
| **`ADR-0001`** (§2–§4) | Archives prior `v3.12.0` OpenCode and Pi plugin template hashes (default + `--oss-contributor`) in `HISTORICAL_V312_HASHES` for `100% SAFE_TEMPLATE_UPDATE`. | Ownership manifest, non-destructive `cortex upgrade`, out-of-tree backups, `DOC-10`, `DOC-11`. |

## Alternatives Considered

1. **Allowing Any Path Under `~/.claude/projects/**` or `~/.cursor/projects/**` Without Workspace Binding:** Rejected (`STRICT` privacy guardian, `AX-002`) — permits cross-repository BOLA memory poisoning where transcripts from an unrelated repository on the same workstation are ingested into the active workspace namespace.
2. **Leaving `IngestTranscriptRequest` Without a `harness` Field and Trying All 6 Openers in a Waterfall:** Rejected (`ADR-0005` §4) — prevents the daemon from enforcing zero cross-harness transcript access and lets a forged request from one harness probe another harness's `$HOME` directory.
3. **Falling Back to Local In-Process SQLite / E5 Loading When `cortex serve` Is Offline During `Stop`:** Rejected (`AX-001`, `AX-003`) — stalls interactive `Stop` hooks with DB contention and model initialization; passive harvesting is a secondary safety net (`ADR-0009`) and must fail silent when the daemon is offline.
4. **Reusing Flat Top-Level JSONL Extraction & Byte-Offset Watermarks Across All Six Harnesses:** Rejected — drops real nested Claude/Pi user turns, risks ingesting Claude `tool_result` blocks embedded inside `"type": "user"` records as human rules, and corrupts watermarks on rewritten JSON transcripts.
5. **Bundling U-Gate `DropDuplicate` Negation Logic or `PreToolUse` Hardening Here:** Rejected (`DEC-49AF277CBD37`) — violates single-axis atomic scope; those commitments live separately in **`ADR-0014`** and **`ADR-0015`**.

## Steelman Coverage

Counter-thesis (`AX-001`, `ADR-0005`, `DEC-49AF277CBD37`) and all nine live blind spots (`cortex_steelman_challenge`, `one_way_door`, `security-stride` + `finops-llm` active):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` `AX-001`, `ADR-0005`, `DEC-49AF277CBD37`** | Keeping passive `Stop` sync at 2/6 harnesses leaves four first-class harnesses with uneven passive safety-net coverage and leaves existing `agy -> gemini` waterfall and missing `conversationId` binding unhardened. Isolating this contract into `ADR-0016` (separate from `ADR-0014` `PreToolUse` and `ADR-0015` U-Gate `DropDuplicate`) with `0` schema migrations, backward-compatible `IngestTranscriptRequest.harness`, workspace-bound openers, and silent offline skip bounds blast radius cleanly and avoids umbrella drift. |
| **`[1: Irreversibility & Failure Blast Radius]` (`AX-001`)** | `0` SQLite schema migrations (`3.5.0-FINAL`, `user_version = 5`), `0` `policy.lock.json` changes (`1.2`), and `0` destructive writes. Passive sync writes strictly quarantined `PROVISIONAL` / `local_only` rows (`shadow_rule_candidates` capped at `256/ns` / `14d` TTL, or pending HITL records requiring human `/dev/tty` approval), enforces `2 s` IPC timeouts, skips silently when the daemon is offline, and uses atomic watermark commits + `BLAKE3` exact dedup so retries are idempotent and rollback requires zero data repair. |
| **`[2: Security, Multi-Tenant Isolation & Compliance]` (`STRICT` + `ADR-0005`)** | Every opener binds both `$HOME` harness root (zero cross-harness access via `IngestTranscriptRequest.harness`) AND canonical `workspace_root` / `conversationId` (zero cross-repo BOLA poisoning). Parsers drop non-`User` turns and Claude `tool_result`/`isMeta` blocks before U-Gate, `Embedder::is_neural_e5()` and `AC-06.1` subagent quarantine stay enforced, all staged rows stay `local_only`, and agents remain Tier-1 denied on `~/.pi/**`, `~/.gemini/{config/**,settings.json,oauth*}`, and `~/.config/opencode/**`. |
| **`[3: Premature Abstraction & Operational Economics]` (`AX-003` + `HIGH` + `DEC-49AF277CBD37`)** | Grounded in 4 concrete supported harnesses (`Claude Code`, `Cursor`, `OpenCode`, `Pi`) lacking passive `Stop` parity plus 2 existing harnesses (`Antigravity`, `Gemini CLI`) needing strict harness/workspace binding. Reuses the existing `transcript_watermarks` table, `sync_verified_transcript_turn` UDS path, and local E5 runtime (`0` new crate dependencies, `$0` cloud token cost, `0` in-process DB/model loads during offline `Stop`). |
| **`[security-stride #1]` BOLA / verified `tenant_id`** | Namespace (`ws:<blake3>`) is derived exclusively from the authenticated workspace `ws_cap.token` / UDS `HELLO` — never from transcript contents or untrusted JSON fields — and every harness opener verifies that `<project_slug>` / `<conversationId>` / session `cwd` matches the authenticated workspace before reading a single turn. |
| **`[security-stride #2]` Symlink resolution & `O_NOFOLLOW`** | Every harness opener rejects `..`/`.` traversal, walks every ancestor directory component with `lstat` verifying non-symlink + directory + EUID ownership, opens the leaf strictly with `O_NOFOLLOW | O_NONBLOCK`, verifies `meta.is_file() && meta.uid() == current_euid()`, and verifies canonical containment beneath that specific harness's `$HOME` transcript root. |
| **`[security-stride #3]` Zero dynamic SQL** | `0` dynamic SQL queries are added; all `transcript_watermarks`, `shadow_rule_candidates`, and `pending_hitl_mutations` reads/writes reuse existing static parameterized `rusqlite` statements in `cortex-core`. |
| **`[finops-llm #1]` Worst-case token multiplier (`MAX_ACTIVE_PACKS <= 2`, `max_retries = 2`)** | Passive `Stop`-hook transcript sync executes **0 remote LLM calls**, **0 prompt-pack expansions**, and **0 LLM retries** (`0x` token multiplier); `MAX_ACTIVE_PACKS = 2` and `max_retries = 2` remain unchanged (`ADR-0006`, `ADR-0008`). |
| **`[finops-llm #2]` Fail-closed `cloud_llm` egress & unverified env vars** | All transcript parsing, E5 embedding, U-Gate v2 routing, and shadow/HITL staging execute 100% locally in the daemon with `0` outbound network calls, `0` env-var egress overrides (`AX-002`), and all newly staged records pinned to `Sensitivity::LocalOnly` (`ADR-0009` §3.4 redaction). |
| **`[finops-llm #3]` Billing/metering idempotency under network timeouts** | **N/A — zero remote API or metered billing calls:** Local `Stop`-hook UDS sync performs zero external network or metered SaaS calls, and watermark + `BLAKE3` deduplication guarantees timeout retries never duplicate local state. |

## Consequences

- **One-way-door commitments:** `IngestTranscriptRequest` carries an additive harness discriminator enforced server-side in `serve/backend_ops.rs`; all six harnesses share strict harness-isolated, workspace-bound, `O_NOFOLLOW | O_NONBLOCK` + EUID-verified passive `Stop`-hook transcript openers with format-accurate human-`User`-only parsers (filtering Claude `tool_result`/`isMeta` envelopes) and format-appropriate watermarks; `Stop` hooks skip passive sync silently when `cortex serve` is offline; and `Embedder::is_neural_e5()`, `AC-06.1` subagent quarantine, and `ADR-0015` negation safety govern every ingested turn.
- **Upgrade & verification contract:** Updated OpenCode and Pi plugin templates archive verbatim `v3.12.0` default and `--oss-contributor` hashes in `HISTORICAL_V312_HASHES` (`100% SAFE_TEMPLATE_UPDATE`), and a 6x6 cross-harness + cross-workspace BOLA + Claude `tool_result`-injection test matrix verifies fail-closed isolation across both CLI and daemon `exec_ingest_transcript` paths.
