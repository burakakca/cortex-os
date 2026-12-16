---
uid: ADR-20261215-0EC2C9
title: Headless cortex orchestrate subagent approval and tool-scope boundaries for Pi and Claude Code
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-15
review_horizon_days: 180
path_globs:
  - crates/cortex-cli/src/orchestrate/agent_presets.rs
  - crates/cortex-cli/src/orchestrate/session_prepare.rs
  - crates/cortex-cli/src/orchestrate/runners.rs
risk_tags:
  - security
  - governance
  - orchestrate
  - isolation
  - one_way_door
cortex_stamp: 3a981365c3f6f98f74cca482d9e897b8a1ec803ed55e32bd5c6133f4b703e8bf
stamped_blake3: 3a981365c3f6f98f74cca482d9e897b8a1ec803ed55e32bd5c6133f4b703e8bf
stamped_at: 2026-12-15T22:45:34.698935000Z
cortex_bound_blake3: 00263bdc2ff744d6216a9e8380ac9c96a34b5fa90ed6658f34e7035b03f5e138
---

# ADR-20261215-0EC2C9: Headless `cortex orchestrate` Subagent Approval and Tool-Scope Boundaries

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` contract for headless `cortex orchestrate` agent command construction and repository-pinned `.pi/` trust gating across `--agent pi` and `--agent claude` (`0` SQLite schema migrations; `0` `policy.lock.json` or `managed.lock.json` schema changes; `0` changes to `srt` `network.allowedDomains` allowlists, zero-egress `--test-cmd`, `task_base ∪ caller_workspace` `strictly_local` supremacy, or `/dev/tty` human approval gates; `0` `unsafe` code outside `crates/cortex-sys`). Interactive harness hooks, daemon bootstrap recall IPC, and Category B MCP config allowlists are governed separately by `ADR-20261215-927F01`. All sealed ADRs in `docs/adr/` stay strictly byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `requires_checklist_coverage: true`, anchored to `AX-002`, `AX-003`, `ADR-0026`, `ADR-0031`, `rust-governance-kernel`, and SCIP callers `RuntimeForHarness` and `SrtAllowedDomainsMode` in `doctor/srt_domains.rs`); every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

Headless execution of subagents under `cortex orchestrate` requires non-interactive command flags that neither stall waiting on TTY prompts nor grant untrusted extensions or over-broad tools inside an isolated worktree:

1. **Unverified Pi Extension Execution Risk (`--agent pi`):**
   - Running `pi -p <prompt>` without an explicit approval mode leaves headless Pi sessions ambiguous with respect to `.pi/` extension and MCP loading.
   - Passing `--approve` unconditionally in a repository worktree allows an attacker or dirty working tree to plant unreviewed code under `.pi/extensions/**` or tamper with `.pi/mcp.json` and execute it automatically during headless orchestration.
2. **Implicit Headless Tool Scope (`--agent claude`):**
   - `OrchestrateAgentHarness::Claude` invokes `claude -p <prompt> --output-format json` without explicit non-interactive permission mode (`--permission-mode dontAsk`) or an explicit tool allowlist (`--allowedTools`), leaving headless runs dependent on ambient local Claude CLI defaults rather than a deterministic CORTEX-OS-scoped toolset.

## Decision

### 1. Repository-Pinned `task_base_oid` Gating for `cortex orchestrate --agent pi`

1. **Absence Fallback (`session_prepare.rs`, `agent_presets.rs`):**
   - When `resolved_agent == Some(OrchestrateAgentHarness::Pi)` and `.pi/` is absent from the prepared worktree, emit `pi --no-approve -p {quoted_prompt}` so headless execution proceeds without approving repository-local Pi extensions or MCP configs.
2. **Fail-Closed `task_base_oid` Verification Before `--approve` (`session_prepare.rs`, `agent_presets.rs`):**
   - When `resolved_agent == Some(OrchestrateAgentHarness::Pi)` and `.pi/` is present, `session_prepare.rs` must verify all three conditions before permitting `pi --approve -p {quoted_prompt}`:
     1. `verify_pi_layout` passes on the prepared worktree (rejecting symlink chains, unsafe permissions, or malformed layout).
     2. `verify_mcp_config_value_strict` passes on `.pi/mcp.json` (enforcing strict Category B keys, `exposure == "direct"`, and clean poisoning/bidi-free metadata).
     3. `.pi/mcp.json` and every file under `.pi/extensions/**` in the worktree match their exact Git blob contents committed at `task_base_oid`, with zero untracked, modified, or extra files under `.pi/extensions/**`.
   - Any layout violation, MCP poisoning finding, modified `.pi/mcp.json`, or unverified/extra file under `.pi/extensions/**` must fail closed immediately with `POLICY_TAMPER_DETECTED` (`EXIT 78`) before spawning the agent process.
   - Keep `--approve` / `--no-approve` strictly before `-p {quoted_prompt}` so Pi CLI flag parsing and prompt quoting remain deterministic.

### 2. Explicit Non-Interactive Permission Mode & Tool Allowlist for `cortex orchestrate --agent claude`

1. **Deterministic Headless Tool Scope (`agent_presets.rs`):**
   - Update `OrchestrateAgentHarness::Claude` command construction to emit:
     `claude -p {quoted_prompt} --output-format json --permission-mode dontAsk --allowedTools "Bash,Edit,Write,MultiEdit,NotebookEdit,Read,Grep,Glob,LS,Agent,Task,PowerShell,mcp__cortex-os__*"`
   - Keep all added flags strictly after `-p {quoted_prompt}` so positional prompt handling and `--resume <sid>` continuation semantics remain intact.
   - Maintain `.claude/settings.json` `PreToolUse` (`"onFailure": "block"`) and `Stop` hooks as the active enforcement boundary inside the headless Claude session; `--allowedTools` scopes which tool names Claude may invoke without interactive TTY prompts while `PreToolUse` retains full fail-closed veto power over every invocation.

## Relationship to Prior ADRs / Amended Clauses

Narrow amendment only: YAML `supersedes` is omitted and all sealed ADRs stay strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0026`** (§1–§2) | Extends headless `cortex orchestrate` agent preset command construction with explicit Claude `--permission-mode dontAsk --allowedTools ...` and `task_base_oid`-gated Pi `--approve` / `--no-approve` verification in `session_prepare.rs`. | Curated per-runner `srt` `network.allowedDomains` allowlists, zero-egress `0400` `--test-cmd` isolation, exact `--resume` trace binding, and `task_base ∪ caller_workspace` `strictly_local` fail-closed override. |
| **`ADR-0031`** (§1) | Preserves runner preset dispatch parity across Claude Code, OpenCode, and Pi headless sessions without altering OpenCode Zen allowlist or session-share controls. | `opencode.ai` curated SRT allowlist entry and unconditional `OPENCODE_DISABLE_SHARE=1` child environment pinning. |

## Alternatives Considered

1. **Enabling `pi --approve` Unconditionally in `cortex orchestrate --agent pi`:** Rejected (`AX-001`, `AX-002`) — an untrusted workspace or dirty working tree could inject malicious `.pi/extensions/*.ts` scripts or poisoned `.pi/mcp.json` servers that execute automatically on session start. Gating `--approve` on `verify_pi_layout`, `verify_mcp_config_value_strict`, and exact `task_base_oid` blob parity fails closed (`EXIT 78`) on unverified extensions while cleanly passing `--no-approve` when `.pi/` is absent.
2. **Always Passing `pi --no-approve` Even When Verified `.pi/` Is Committed:** Rejected — disables CORTEX-OS's own verified `.pi/extensions/cortex-os.ts` governance hook and `.pi/mcp.json` server during headless orchestration, degrading parity with Claude Code and Cursor.
3. **Using `--dangerously-skip-permissions` for Headless `cortex orchestrate --agent claude`:** Rejected (`AX-001`, `AX-002`) — bypasses Claude Code's permission layer indiscriminately instead of scoping execution via `--permission-mode dontAsk` and an explicit `--allowedTools` list backed by fail-closed `PreToolUse` hooks.

## Steelman Coverage

Counter-thesis (`AX-002`, `AX-003`, `ADR-0026`, `ADR-0031`, `rust-governance-kernel`) and all blind spots from live `cortex_steelman_challenge`:

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` `AX-002` (`adr`, no agent self-approval)** | Neither `pi --approve` nor Claude `--permission-mode dontAsk --allowedTools ...` grants any authority to approve `PROVISIONAL` promotions, sealed ADRs, `policy.lock.json` edits, or access grants. All human `/dev/tty` and `SSHSIG` gates (`cortex approve`, `decide`, `adr stamp`, `grant approve`) remain unconditionally denied to headless subagents, and Pi's `--approve` only loads `.pi/` artifacts already committed at `task_base_oid` and verified against `verify_pi_layout` + `verify_mcp_config_value_strict`. |
| **`[1: Axiom Tension (AX-002)]` Subagents cannot self-approve governance or inject extensions** | Even if a subagent or caller writes a new extension under `.pi/extensions/**` or edits `.pi/mcp.json`, `session_prepare.rs` verifies every `.pi/extensions/**` file and `.pi/mcp.json` against the immutable Git `task_base_oid` tree and fails closed (`POLICY_TAMPER_DETECTED` / `EXIT 78`) before process launch. Inside Claude headless runs, `--allowedTools` restricts MCP tools to `mcp__cortex-os__*` while `PreToolUse` blocks mutating governance CLI commands and Tier-1 paths. |
| **`[2: Secondary Axiom (AX-003)]` `strictly_local` supremacy and host secret isolation** | `ADR-0026`'s `task_base ∪ caller_workspace` `strictly_local` override, zero-egress `--test-cmd` sandbox, `cloud_llm` default-deny egress wall, and Tier-1B host secret denial (`~/.cortex/**`, `.env*`, `~/.pi/**`) are untouched; `pi --approve` and Claude `--allowedTools` operate strictly inside the prepared SRT/workspace sandbox. |
| **`[3: Secondary Precedent (ADR-0026)]` Zero-egress `--test-cmd` & exact `--resume` trace binding** | Placing Claude's `--permission-mode dontAsk --allowedTools ...` strictly after `-p {quoted_prompt}` and Pi's `--approve` / `--no-approve` strictly before `-p {quoted_prompt}` leaves `--resume` session-ID capture, trace binding, and zero-egress `--test-cmd` execution completely unchanged. |
| **`[rust-governance-kernel #1]` Symlink ancestor chains, `O_NOFOLLOW`, UID & parameterized SQL** | `session_prepare.rs` relies on `verify_pi_layout` (`O_NOFOLLOW` + ancestor symlink checks) and Git `task_base_oid` blob/tree verification without shell interpolation or dynamic SQL; symlinked `.pi/` entries or extra extension files fail closed with `EXIT 78`. |
| **`[rust-governance-kernel #2]` No agent/subagent self-approval without `/dev/tty` or `SSHSIG`** | Headless flags never bypass `/dev/tty` or `SSHSIG` approval paths; any attempt to invoke mutating `cortex` governance subcommands or tamper with Tier-1 governance files inside the headless run remains blocked by `PreToolUse` and host policy gates. |
| **`[rust-governance-kernel #3]` Fail-closed `cloud_llm` default & `local_only` isolation** | Headless orchestrate sessions inherit the workspace's fail-closed `cloud_llm` and `strictly_local` enforcement unchanged; zero `local_only` memory, SCIP symbols, or transcripts cross egress boundaries. |
| **`[rust-governance-kernel #4]` Zero `unsafe`, `CommandInitPolicy`, bounded I/O & modularity** | Zero `unsafe` code; `session_prepare.rs` bounds `.pi/` tree traversal to committed `task_base_oid` entries and bounded file reads; all modified `orchestrate/*.rs` modules stay well within the `<= 500/800` non-test LOC modularity limits. |
| **`[rust-governance-kernel #5]` N-1 compatibility across schemas, lockfiles, manifests & hashes** | Zero SQLite, `policy.lock.json`, `managed.lock.json`, or `historical_template_hashes.json` changes; existing `orchestrate` CLI flags, `--resume` state, and SRT runner manifests remain N-1 compatible. |
| **`[SCIP 1-hop callers: RuntimeForHarness, SrtAllowedDomainsMode]` (`doctor/srt_domains.rs`)** | `OrchestrateAgentHarness` variants, `RuntimeForHarness`, and `SrtAllowedDomainsMode` public types and SRT domain resolution semantics in `agent_presets.rs` remain fully preserved for `doctor/srt_domains.rs` callers. |

## Consequences

- **One-way-door commitments:**
  1. `cortex orchestrate --agent pi` emits `pi --no-approve -p {quoted_prompt}` when `.pi/` is absent, and only emits `pi --approve -p {quoted_prompt}` after `verify_pi_layout`, `verify_mcp_config_value_strict`, and exact `task_base_oid` blob verification of `.pi/mcp.json` and every file under `.pi/extensions/**` succeed — failing closed with `POLICY_TAMPER_DETECTED` (`EXIT 78`) on tamper or unverified extra extensions.
  2. `cortex orchestrate --agent claude` emits `claude -p {quoted_prompt} --output-format json --permission-mode dontAsk --allowedTools "Bash,Edit,Write,MultiEdit,NotebookEdit,Read,Grep,Glob,LS,Agent,Task,PowerShell,mcp__cortex-os__*"` with added flags strictly after `-p {quoted_prompt}`.
- **Verification contract:** Unit and integration tests in `orchestrate/tests.rs` (including preset assertion updates and an adversarial tamper test rejecting an attacker-added `.pi/extensions/evil.ts` with `POLICY_TAMPER_DETECTED` / `EXIT 78`), `cargo test --workspace --locked`, `cargo clippy --workspace --all-targets -- -D warnings`, and `mise run check-modularity` must pass.
