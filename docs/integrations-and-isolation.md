# CORTEX-OS Integrations, CI Governance, and Isolation Guide

- **Document Scope:** 5 First-Class Agent Harnesses (**Google Antigravity**, **Claude Code**, **Cursor**, **OpenCode**, **Pi Coding Agent**), Gemini CLI Retirement & `--target gemini-legacy`, 6-Harness Owning-Harness-Only Internal Runtime Path Policy (`ADR-0005` §4, `ADR-0014` §1), `ADR-0014` Execution/Search-Sweep/OpenCode+Pi Single-File Parity & `ADR-0017` Capability-Scoped Antigravity Research Delegation, `strictly_local` Prompt-Hook Notice (`H7`), Live `active_paths` Forwarding & Unified 6-Harness `Stop` Diagnostics + Workspace-Bound Transcript Sync (`ADR-0016`), Managed `.git/hooks` (`--git-hooks`), Non-Destructive `cortex upgrade --restart-service`, GitHub Actions `cortex ci-check` (Tier 1 & Sharded Tier 2 `RISK-019-SCIP`), `SCIP` OS Sandboxes & Devcontainer Templates, `cortex orchestrate` Meta-Harness, `cortex service` & Self-Hosted Services (`cortex relay serve`, `cortex ui`), `DOC-01..DOC-13` Doctor Matrix, and §6.1 Troubleshooting & Recovery
- **Version & Schema SSOT:** See [Versioning & Release Architecture](./versioning-and-release-architecture.md#2-two-axis-versioning-single-source-of-truth).
- **Navigation:** [Home (`README.md`)](../README.md) | [Docs Index & ADR Registry](./README.md#sealed-architecture-decision-records) | [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md) | [Security Hardening](./security-hardening-and-trust-boundaries.md) | [Architecture](./architecture-and-internals.md) | [Features & CLI Reference](./features-and-cli-guide.md) | [Epistemic Acceptance Gates](./epistemic-acceptance-gates.md) | [Versioning](./versioning-and-release-architecture.md)

---

## 1. Five First-Class Agent & IDE Harnesses (`cortex bootstrap`)

`cortex bootstrap --target <antigravity|claude|cursor|opencode|pi|all|gemini-legacy>` generates schema-exact configuration files with `O_NOFOLLOW` symlink protection, a repo-agnostic universal root `AGENTS.md` (all rendered templates strictly `<= 2400 B`; `DOC-08` hard ceiling `< 24 KB`), and **3 progressive-disclosure `SKILL.md` bundles** (`cortex-workflow`, `cortex-adr-and-decisions`, `cortex-diagnostics`).

> [!IMPORTANT]
> **Google Antigravity Naming & Consumer Gemini CLI Retirement (June 18, 2026):**
> **Google Antigravity** (`agy` CLI · Antigravity IDE · Antigravity 2.0 — powered by Gemini models) is the unified first-class Google platform (`--target antigravity` -> `.agents/plugins/cortex-os/`). Consumer Gemini CLI was retired on **June 18, 2026**. Classic enterprise and Vertex AI Gemini CLI setups remain supported via isolated `--target gemini-legacy` (excluded from `--target all`).

### Bootstrap Options & Hook Security Guarantees
- **`--pin-bin [PATH]`:** Pins the active `cortex` executable automatically when passed bare (`--pin-bin`), or an explicit `/.../cortex` binary path, in MCP and hook configs when `cortex` is not installed globally on `PATH`.
- **`--oss-contributor`:** Applied on `cortex bootstrap --oss-contributor` (and `cortex init --oss-contributor`) to emit zero-friction contributor hook wrappers compatible with offline `Stateless Read-Only` fallback and `DeterministicEmbedder` (not a flag on `cortex hook-*`).
- **`--profile lean`:** Disables proactive Socratic prompting directives (default profile keeps proactive Socratic coaching ON).
- **`--git-hooks` & `--force-git-hooks` (`GAP-05`, `harnesses/git_hooks.rs`):** Writes managed `0755` `.git/hooks/pre-commit` (`exec cortex ci-check --tier 1 --no-ignore`) and `.git/hooks/pre-push` (`cortex adr audit || true` + `exec cortex ci-check --tier 1 --no-ignore`) via `O_NOFOLLOW`, stamped with `# CORTEX-OS MANAGED HOOK`. Pre-flight checks both targets before writing and refuses to overwrite any existing custom hook lacking `# CORTEX-OS MANAGED HOOK` unless `--force-git-hooks` is explicitly passed.
- **`strictly_local` Prompt-Hook Notice (`H7`), Offline/Mismatch Daemon Notice (`GAP-08`) & Fail-Closed Auth (`H12`):** When `policy.lock.json` locks `egress_mode = "strictly_local"` on an unverified cloud LLM host harness (local endpoints verified strictly via `0600` EUID-owned `O_NOFOLLOW` config with zero ambient env-var trust), prompt hooks return `EXIT 0` with zero private context and a CSPRNG-delimited `<policy_notice mode="strictly_local" egress="suppressed">strictly_local: cloud egress suppressed; local governance guards remain active</policy_notice>` envelope. Prompt hooks fall back to `build_stateless_offline_xml_fallback_deduped` (`[CORTEX-OS: daemon offline — stateless Git snapshot active]`, deduplicated via `0700` HMAC-authenticated `.seen` markers with a `30`-minute TTL; emitting a loud tamper banner with zero workspace injection if `policy.lock.json` or `_genesis/maintainers.toml` fails offline verification, `H12`) when the daemon socket is missing, when `UnixStream::connect` returns `NotFound`/`ConnectionRefused`, or on an anchored `HELLO rejected (<code>):` mismatch (`BUILD_HASH_MISMATCH` / `VERSION_MISMATCH` — attaching `<policy_notice code="<code>" mode="stateless_fallback">` and emitting a session-deduped 1-line `stderr` notice while keeping `outcome_kind = "ipc_error_or_timeout"` for telemetry alerts)—never on other online authentication/protocol failures or `500 ms` IPC timeouts. If no on-disk snapshot exists yet, initialized workspaces (`_genesis`, `_cortex`, `.cortex`, or `docs/adr`) emit `[CORTEX-OS WARNING: cortex serve offline — memory recall skipped; using stateless hooks only]` at most once per `(workspace, session)`, leaving bare uninitialized repositories silent (`{}`).
- **Live `active_paths` Forwarding Across All 6 Harnesses (`ADR-0003`, `commands/hooks_payload.rs` via `hooks_common.rs`):** Every harness prompt hook (`PreInvocation`, `UserPromptSubmit`, `beforeSubmitPrompt`, `pre-invocation`, `before_agent_start`, `BeforeAgent`) invokes `extract_hook_active_paths` to extract up to `MAX_HOOK_ACTIVE_PATHS = 16` bounded workspace-relative paths from payload fields (`active_paths`/`activePaths`, `open_files`/`openFiles`, `edited_files`/`editedFiles`, `changed_files`/`changedFiles`, `files`, `active_file`/`current_file`/`file_path`/`target_file`/`path`, and `tool_input` path keys, rejecting `..` traversal and out-of-workspace paths) and forwards them over UDS to `cortex serve` for non-destructive query-aware `path_globs` scoping (`1.25x` boost on matched paths, explicit UID bypass, and up to `2` normatively pierced `0.65x` rescues).
- **`PreToolUse` Execution, Read-Tool, Search-Sweep & Delegation Matchers (`ADR-0014` & `ADR-0017`):** Live `PreToolUse` / `BeforeTool` / `beforeMCPExecution` / `ctx.tool.hook("execute.before")` / `tool_call` matchers cover write, shell, execution/delegation (`run_workflow`, `manage_task`, `read_resource`, `invoke_subagent`, `define_subagent`, `send_message`, `schedule`, `swarm` in Antigravity), MCP, and **read/search tools** (`read_file`, `view_file`, `view_file_outline`, `view_code_item`, `grep_search`, `find_by_name`, `list_dir` in Antigravity; `Read`, `Grep`, `Glob`, `LS` in Claude Code; `read_file`, `read_many_files`, `grep_search`, `glob`, `list_directory` in Gemini Legacy; single-file-only `READ_ONLY_TOOLS` + full `ADR-0010` SSOT `UNSAFE_READ_TOKENS` in OpenCode/Pi; fail-closed `preToolUse` in Cursor). Enforcement delegates to the single 4-tier path SSOT, hardened shell/glob/ancestor & flag-safe `find -not`/`!` scanner, zero-I/O `guard.search.secret-sweep`, `ADR-0017` capability-scoped delegation guard (closed-world Antigravity read-only `research` exemption, strict ASCII `define_subagent` anti-shadowing, `policy.lock.json` tamper parity, bounded universal string-leaf scanning), secret read+write wall, bounded `git switch -c` allowlist, strict literal-flag brokered `cortex scip [index]` (`--offline`, `--force`, `--json` only), and full dynamic `Commands` bypass guards documented in [Security Hardening](./security-hardening-and-trust-boundaries.md), layered with `< 0.2 ms` `policy.lock.json` v1.2 custom write/exec rules (see [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md)) and strict **6-harness owning-harness-only internal runtime boundaries** (§1.7).
- **Unified 6-Harness `Stop` Diagnostics, Workspace-Bound Transcript Sync (`ADR-0016`), `HEAD ∪ worktree` Policy Union & Layer 5 Telemetry (`ADR-0010`, `ADR-0011`):** All six harnesses share `format_tier1_stop_reason` with `--no-renames` tamper diffing, evaluate `RepoPathPolicy::strictest_union` across `HEAD:policy.lock.json` and worktree `policy.lock.json` (logical-AND relaxations so agents cannot weaken path rules mid-turn), enumerate gitignored candidates via a two-phase `--directory` + `:(literal)<dir>` scan pruning exact-case real root `target/` unless protected by custom policy globs or symlinked, flag protected `*.cortex-merge` conflict sidecars (ASCII case-insensitive), forward workspace-bound passive transcripts to `cortex serve` over UDS (`ADR-0016`, silent 2s daemon-offline skip), record Layer 5 `stop` telemetry into local `$CORTEX_HOME/metrics.jsonl`, and instruct agents not to edit Tier-1 files directly when human `/dev/tty` patches or merge sidecars are present.

---

### 1.1 Google Antigravity (`agy` CLI, Antigravity IDE, Antigravity 2.0)

```bash
cortex bootstrap --target antigravity
```

Generated layout (`.agents/plugins/cortex-os/`):
1. **`.agents/plugins/cortex-os/plugin.json`:** Plugin manifest (`name: "cortex-os"`, `version: "<version>"`, `suggestedPrompts`).
2. **`.agents/plugins/cortex-os/mcp_config.json`:** `mcpServers.cortex-os` (`command: "cortex"`, `args: ["mcp-stdio"]`, `env: {"CORTEX_EGRESS_MODE": "cloud_llm"}`).
3. **`.agents/plugins/cortex-os/hooks.json`:** Placed directly at plugin root (timeouts in **seconds**):
   - `PreInvocation` (`timeout: 5`) -> `cortex hook-agy pre-invocation` *(forwards live `active_paths` up to `16` workspace-relative paths; includes deferred post-recall unchanged-step `~0.3 ms` fast-path skip keyed by `prompt_hash:paths_hash:epoch_key` with immediate `.seen` unlink on compaction reset/epoch change)*
   - `PreToolUse` (`matcher: "run_command|run_workflow|manage_task|read_resource|invoke_subagent|define_subagent|send_message|schedule|swarm|edit_file|write_file|replace_file_content|multi_replace_file_content|apply_patch|read_file|view_file|view_file_outline|view_code_item|grep_search|find_by_name|list_dir|call_mcp_tool|mcp__.*|mcp_.*"`, `timeout: 5`) -> `cortex hook-agy pre-tool-use`
   - `Stop` (`timeout: 20`) -> `cortex hook-agy stop`
4. **`.agents/plugins/cortex-os/rules/AGENTS.md`:** Plain Markdown governance rules (rendered template `<= 2400 B`; `DOC-08` hard ceiling `< 24 KB`, no YAML frontmatter).
5. **`.agents/plugins/cortex-os/skills/cortex-{workflow,adr-and-decisions,diagnostics}/SKILL.md`:** Progressive-disclosure skill bundles.

#### `cortex hook-agy` Contracts & Security Fixes (`GAP-03`, `DF-01a`–`DF-01e`, `H5`, `ADR-0005` §4)
- **Commit `.agents/` to `HEAD`:** `agy` discovers workspace plugins from Git-tracked `.agents/`; uncommitted `.agents/` files trigger `EXIT 78` in `Stop` (`ci-check --base HEAD`).
- **Fail-Closed `pre-tool-use` (`GAP-03`):** Live `evaluate_antigravity_pre_tool_strict` resolves workspace roots from `stdin.cwd` -> `workspacePaths[0]` and fails closed (`deny`) if both are missing.
- **Minimal `protojson` Wire Decision (`commands/hooks.rs`):** `cortex hook-agy pre-tool-use` emits a strictly minimal JSON envelope `{"decision":"allow"|"deny","reason"?: "..."}` (`AntigravityPreToolWireDecision`), omitting extra top-level diagnostic keys (`rule_id`, `matched_token`) that Antigravity's strict `protojson` unmarshaler rejects while keeping `[rule=<rule_id>]` embedded inside `reason`.
- **Owning-Harness Internal Runtime Path Policy (`H5`, `DF-01a`–`DF-01e`, `harness_runtime_paths.rs`):** Strictly when `harness == HarnessId::Antigravity` (verified via `O_NOFOLLOW | O_NONBLOCK`, component-by-component `lstat` symlink rejection, EUID ownership, canonical containment, and **non-shell file tools only** — zero `run_command` exemptions):
  - **Read + Write + List:** `$HOME/.gemini/antigravity/brain/<conversationId>/**` *(excluding `.system_generated/**` by default)* and `.system_generated/swarm/plan.json`.
  - **Read-Only:** `.system_generated/steps/<digits>/output.txt`, `.system_generated/tasks/<slug>.log` (`ADR-0014` §1; writes remain Tier-1 denied), `$HOME/.gemini/antigravity/mcp/<server>/{<tool>.json,instructions.md}`, and read-only skill dirs.
  - **Unconditionally Tier-1 Denied (Read & Write):** `$HOME/.gemini/config/**` *(excl. read-only skills)*, `$HOME/.gemini/settings.json`, `$HOME/.gemini/oauth*`, `.system_generated/logs/**` writes, cross-conversation `brain/<other-id>/**`, `$HOME/.gemini/antigravity-cli/**`, `$HOME/.cortex/**`, and workspace `.agents/**` / `.gemini/**`.
- **Capability-Scoped Research Delegation (`ADR-0017`):** Under `HarnessId::Antigravity`, closed-world `invoke_subagent(TypeName="research", Workspace="inherit" | omitted/null)` calls discussing governance docs or CLI rules are allowed without false `PreToolUse` denials; `send_message`, `schedule`, `swarm`, `define_subagent`, and `run_workflow` remain scanned across all string leaves (for follow-up research turns mentioning governance CLI commands or suppression syntax, launch a fresh `invoke_subagent(TypeName="research")` rather than `send_message`).
- **`stop` (`ADR-0016` §2):** Reads `.jsonl` transcripts strictly under `~/.gemini/{antigravity,antigravity-cli,antigravity-ide,antigravity-acp}/brain/<verified_conversationId>/.system_generated/logs/*.jsonl` via `O_NOFOLLOW | O_NONBLOCK` + `fstat` (`<= 64 KiB`/turn, silent 2s skip if daemon offline), then runs a single-turn `Tier 1` check over temporary `GIT_INDEX_FILE`.

---

### 1.2 Claude Code (`--target claude`)

```bash
cortex bootstrap --target claude
```

Generated layout:
- **`.mcp.json`:** Project-scoped `mcpServers.cortex-os` (`cortex mcp-stdio`, `CORTEX_EGRESS_MODE: "cloud_llm"`).
- **`.claude/settings.json`:** Timeouts in **seconds** for `UserPromptSubmit` (`5s` -> `cortex hook-claude user-prompt-submit`, forwarding live `active_paths`), `PreToolUse` (`5s`, `matcher: "Bash|Edit|Write|MultiEdit|NotebookEdit|Read|Grep|Glob|LS|mcp__.*"` -> `cortex hook-claude pre-tool-use`), and `Stop` (`20s` -> `cortex hook-claude stop`, including `ADR-0016` workspace-bound `~/.claude/projects/<project_slug>/*.jsonl` passive transcript sync filtering `tool_result`/`isMeta`/`isSidechain`).
- **`.claude/CLAUDE.md`** and **`.claude/skills/cortex-{workflow,adr-and-decisions,diagnostics}/SKILL.md`**.

---

### 1.3 Cursor (`--target cursor`)

```bash
cortex bootstrap --target cursor
```

Generated layout:
- **`.cursor/mcp.json`:** `mcpServers.cortex-os` (`cortex mcp-stdio`).
- **`.cursor/hooks.json`:** Schema `"version": 1` with `beforeSubmitPrompt` (`timeout: 5` -> `cortex hook-cursor before-prompt`, forwarding live `active_paths`), `beforeShellExecution` (`timeout: 5`, `failClosed: true` -> `cortex hook-cursor before-shell`), `beforeMCPExecution` (`timeout: 5`, `failClosed: true` -> `cortex hook-cursor pre-tool-use`), `preToolUse` (`timeout: 5`, `failClosed: true` -> `cortex hook-cursor pre-tool-use`), and `stop` (`timeout: 20`, `loop_limit: 1` -> `cortex hook-cursor stop`, including `ADR-0016` workspace-bound `~/.cursor/projects/<project_slug>/agent-transcripts/**.{jsonl,json}` sync, skipped when `status != "completed"` or `loop_count > 0`).
- **`.cursor/rules/cortex-os.mdc`:** Workspace-wide governance rules with MDC YAML frontmatter (`description`, `alwaysApply: true`).
- **`.cursor/rules/cortex-adr.mdc`:** Path-scoped MDC rule (`alwaysApply: false`, `globs: ["docs/adr/**/*.md", "*routes*", "**/route.*"]`) guiding `PROVISIONAL` ADR authoring, `cortex_steelman_challenge` checks on `one_way_door` decisions, and session/tenant route-guard invariants.
- **`.cursor/skills/cortex-{workflow,adr-and-decisions,diagnostics}/SKILL.md`:** Progressive-disclosure skill bundles verified by `DOC-08`.

---

### 1.4 OpenCode (`--target opencode`)

```bash
cortex bootstrap --target opencode
```

Generated layout:
- **`opencode.json`:** Uses `"$schema": "https://opencode.ai/config.json"`, registers `"mcp": { "cortex-os": { "type": "local", "command": ["cortex", "mcp-stdio"], "environment": { "CORTEX_EGRESS_MODE": "cloud_llm" } } }`, and loads `"plugin": ["./.opencode/plugins/cortex-os.ts"]`.
- **`.opencode/plugins/cortex-os.ts`:** OpenCode v2 TypeScript plugin exporting `{ id: "cortex-os", async setup(ctx) }` that bridges `ctx.tool.hook("execute.before")` to `cortex hook-opencode pre-tool-use` (forwarding verified `session_id`, narrowing `READ_ONLY_TOOLS` strictly to single-file reads `read`/`read_file`/`view_file` with non-empty path validation, percent/homoglyph rejection, and full `ADR-0010` SSOT `UNSAFE_READ_TOKENS` parity per `ADR-0014` §3), plus `ctx.session.hook("prompt")` / `ctx.session.hook("context")` (`pre-invocation`, injecting `SystemPart` `{ type: "text", text }` with live `active_paths`) and `ctx.session.hook("experimental.idle")` (`stop`, resuming via `ctx.session.synthetic` and forwarding `transcript_path` for `ADR-0016` workspace-bound `~/.local/share/opencode/storage/**.{json,jsonl}` sync).
- **`.opencode/skills/cortex-{workflow,adr-and-decisions,diagnostics}/SKILL.md`:** Progressive-disclosure skill bundles.
- **Protected Paths:** `opencode.json`, `opencode.jsonc`, `.opencode/**`, and `~/.config/opencode` are locked against agent tampering (`EXIT 78`).

---

### 1.5 Pi Coding Agent (`--target pi`)

```bash
cortex bootstrap --target pi
```

Generated layout:
- **`.pi/mcp.json`:** `cortex-os` `mcp-stdio` entry with `CORTEX_EGRESS_MODE = "cloud_llm"`.
- **`.pi/extensions/cortex-os.ts`:** Pi extension registering `pi.on("before_agent_start")` (`cortex hook-pi before-agent`, forwarding live `active_paths`), `pi.on("tool_call")` gating `bash`/`write`/`edit`/`read`/MCP calls (`cortex hook-pi pre-tool-use`, forwarding verified `session_id`, narrowing `READ_ONLY_TOOLS` strictly to single-file reads `read`/`read_file`/`view_file` with full `ADR-0010` SSOT `UNSAFE_READ_TOKENS` parity per `ADR-0014` §3), and `pi.on("agent_end")` (`cortex hook-pi stop`, forwarding `ctx?.sessionManager?.getSessionFile?.()` for `ADR-0016` workspace-bound `~/.pi/agent/sessions/<project_slug>/*.jsonl` sync).
- **`.pi/skills/cortex-{workflow,adr-and-decisions,diagnostics}/SKILL.md`:** Progressive-disclosure skill bundles.
- **Protected Paths:** `.pi/**` and `~/.pi` are protected against unauthorized agent writes (`EXIT 78`).

---

### 1.6 Enterprise Gemini Legacy (`--target gemini-legacy`)

For enterprise or Vertex AI deployments still operating the classic `@google/gemini-cli` runtime retired on consumer channels on June 18, 2026:

```bash
cortex bootstrap --target gemini-legacy
```

Produces non-duplicated `.gemini/settings.json` (with **millisecond** timeouts `5000` / `20000` for `BeforeAgent` forwarding live `active_paths`, `BeforeTool` with `matcher: "run_shell_command|write_file|replace|edit_file|patch|read_file|read_many_files|grep_search|glob|list_directory|mcp__.*|mcp_.*"`, and `AfterAgent` with `ADR-0016` workspace `projectRoot`/`cwd` binding on `~/.gemini/tmp/<project>/chats/*.{json,jsonl}` + silent daemon-offline skip), `.gemini/GEMINI.md`, and `.gemini/extensions/cortex-os/`, preserving `gemini_transcript.rs` credential isolation (blocking `~/.gemini/oauth_creds.json` and `~/.gemini/google_accounts.json`). Excluded from `--target all`.

---

### 1.7 6-Harness Owning-Harness-Only Internal Runtime Path Policy (`H5`, `DF-01`, `ADR-0005` §4)

`crates/cortex-cli/src/harnesses/harness_runtime_paths.rs` scopes every internal `$HOME` runtime path exemption strictly to the **owning `HarnessId`** (verified via `O_NOFOLLOW | O_NONBLOCK`, component-by-component `lstat` symlink rejection, EUID ownership, canonical containment, and non-shell file tools only; verified by a 6x6 cross-harness isolation test matrix):

| Harness (`HarnessId`) | Owning-Harness Internal Runtime Allowlist | Always Tier-1 Denied *(Read & Write, All Harnesses)* |
| :--- | :--- | :--- |
| **`Antigravity`** | **Read+Write+List:** `$HOME/.gemini/antigravity/brain/<convId>/**` *(excl. `.system_generated/**`)* & `.system_generated/swarm/plan.json`. **Read-Only:** `.system_generated/steps/<digits>/output.txt`, `.system_generated/tasks/<slug>.log` (`ADR-0014` §1), `mcp/<server>/{<tool>.json,instructions.md}`, skills. | `$HOME/.gemini/config/**` *(excl. read-only skills)*, `settings.json`, `oauth*`, `.system_generated/logs/**` writes (and daemon-only `Stop` transcript roots per `ADR-0016`), cross-conversation `brain/<other>/**`, workspace `.agents/**` & `.gemini/**`. |
| **`Claude`** | **Read-Only:** `$HOME/.claude/skills/**`, `$HOME/.claude/projects/<project>/tool-results/**`. **Read+Write:** `$HOME/.claude/plans/<plan>.md`. | `$HOME/.claude/settings*.json`, `hooks/**`, `.credentials*`, `CLAUDE.md`, workspace `.claude/**`. |
| **`Cursor`** | **Read-Only:** `$HOME/.cursor/skills/**`, `$HOME/.cursor/projects/<project>/agent-tools/**`, `$HOME/.cursor/projects/<project>/mcps/**/*.json`. | `$HOME/.cursor/hooks.json`, `mcp.json`, `cli-config.json`, workspace `.cursor/**`. |
| **`Gemini`** *(CLI)* | **Read-Only:** `$HOME/.gemini/skills/**`, scoped `$HOME/.gemini/tmp/<hash>/**`. | `$HOME/.gemini/settings.json`, `oauth_creds.json`, `GEMINI.md`, `antigravity/**`, workspace `.gemini/**`. |
| **`OpenCode`** | **Read-Only:** `$HOME/.config/opencode/skills/**`. | `$HOME/.config/opencode/opencode.json*`, plugins, auth/credentials, workspace `.opencode/**`. |
| **`Pi`** | **Read-Only:** `$HOME/.pi/agent/skills/**`. | `$HOME/.pi/agent/extensions/**`, `settings.json`, auth/credentials, workspace `.pi/**`. |

Cross-harness access (such as `Claude` reading Antigravity `brain/` or `Cursor` `agent-tools/`) is unconditionally denied (`TIER1_CORTEX_INVARIANT`, `EXIT 78`).

---

## 2. GitHub Actions & Two-Tier PR Governance (`cortex ci-check`)

CORTEX-OS currently runs three GitHub Actions workflows across CI governance, Rust verification, and tagged releases:

| Workflow | Triggers | Active Jobs & Runners |
| :--- | :--- | :--- |
| **`.github/workflows/cortex-ci.yml`** *(Tier-1 protected)* | `pull_request` (`opened`, `synchronize`, `reopened`, `labeled`, `unlabeled` — non-`cortex:` labels isolated via `noop-label` and skipped), `push` (`main`), `workflow_dispatch` (`run_tier2_scip`) | Clean 2-job canonical gate pinned to **`ubuntu-24.04`**: `tier1-ast-gate` (`< 120 MB` RSS via immutable `@sha256:` `vars.CORTEX_CI_IMAGE`, SARIF upload) and opt-in `tier2-scip-deep-gate` (gated by PR label `cortex:tier2-scip` or `workflow_dispatch` `run_tier2_scip`, `NODE_OPTIONS=--max-old-space-size=5120`, `@sha256:` `vars.CORTEX_SCIP_IMAGE` + `vars.CORTEX_CI_IMAGE`). |
| **`.github/workflows/rust-ci.yml`** | `push` (`main`), `pull_request` (`opened`, `synchronize`, `reopened`), `workflow_dispatch` (`run_macos`, `run_neural_parity`) | 6-job Rust/docs/modularity pipeline (`CARGO_INCREMENTAL=0`, `Swatinem/rust-cache@v2.9.3`): `changes` (`ubuntu-slim`, `--no-renames` blobless path filter; docs-only PRs skip Rust jobs, excluding `docs/adr/` & harness configs); `docs-ssot-check` (`ubuntu-slim`, `scripts/docs-ssot-check.py`); `modularity-and-unsafe` (`ubuntu-slim`, `mise.toml` `check-modularity` + zero-`unsafe` check outside `crates/cortex-sys`); `rust-linux-gnu` (`ubuntu-24.04`: Rust `1.100.0`, clippy `-D warnings`, slim `--no-default-features` check, `cargo test --workspace --locked`, debug build on PR / release on `main`+dispatch, `offline_smoke` eval, `CORTEX_BIN` `version-check`, isolated `cortex doctor --json`); `rust-linux-musl` (`ubuntu-24.04`: `musl-tools`, full + slim musl checks, `neural_embed` tests, `offline_smoke` eval); and `rust-macos` (`macos-15`, gated to `main`, `workflow_dispatch` `run_macos`, macOS-sensitive PR paths, or PR labels `ci:macos`/`ci:neural-parity`: clippy + slim check, ADR-0005 root privdrop tests, `offline_smoke` eval + `version-check` + `doctor`, plus opt-in real-weight `multilingual-e5-small` `neural_semantic` parity via `ci:neural-parity` or `run_neural_parity`). |
| **`.github/workflows/release.yml`** | `push` (`tags: v*`), `workflow_dispatch` (`push_ci_image`, `skip_binaries`), concurrency `release-${{ github.ref }}` | 4-job release pipeline (`--profile dist`, `CARGO_INCREMENTAL=0`, `Swatinem/rust-cache@v2.9.3`): `build-linux` (`ubuntu-24.04`, `x86_64-unknown-linux-gnu` + `$ORIGIN` `RUNPATH` check), `build-macos` (`macos-15`, consolidated `aarch64-apple-darwin` + cross-compiled `x86_64-apple-darwin` with `MACOSX_DEPLOYMENT_TARGET=11.0` & `lipo -archs` check), `publish-release` (`ubuntu-slim`, `SHA256SUMS.txt` + GitHub Release upload), and `publish-ci-image` (`ubuntu-24.04`, `Dockerfile.ci` `--platform linux/amd64 --target runtime` with GHCR `:buildcache` -> `ghcr.io/<owner>/cortex-ci:<tag>-musl`, auto-updating `vars.CORTEX_CI_IMAGE` on `v*` tags via optional `secrets.CORTEX_VARS_TOKEN` or printing a `gh variable set` one-liner; see [Versioning & Release Architecture](./versioning-and-release-architecture.md)). |

`.github/workflows/cortex-ci.yml` executes stateless PR validation (`StatelessZeroDb`, `< 120 MB` RSS):

### 2.1 Partial Clone (`blob:none`) & Credential Hygiene
- `http.<url>.extraheader` credentials are stripped before containerized execution.
- Only changed `base`/`head` objects are hydrated under `--filter=blob:none`; shallow clones fail early with `EXIT 64` (`CORTEX_ERR_SHALLOW_REPO`).

### 2.2 `CI Gate Tier 1`: `git cat-file --batch`, `policy.lock.json` v1.1/v1.2, Suppression Gate & Rename Reconciliation
1. **`GitBatchBlobReader` (`git ls-tree -r -z` + persistent `git cat-file --batch`):** Reads all recursive `.cortex/rules/**` (`.yml`/`.yaml`) and changed/entrypoint source blobs in `2` Git subprocesses total (eliminating `O(N)` subprocess spawns on large rule sets), paired with `rayon` parallel AST evaluation.
2. **Trusted `--base` Policy Loading & `policy.lock.json` v1.1/v1.2 Ratchet (`EXIT 78`):** Rules load strictly from `--policy-dir` or `git show <base>:<path>`, never the untrusted PR worktree. When `policy.lock.json` is present, `ci-check` verifies `BLAKE3` digests, base-to-head monotonic strictness (`policy.lock.json.sigs` + `parent_controls_floor`), and all `13/13` `PolicyControls`, returning `EXIT 78` on unauthorized protected-path edits unless `--policy-approved` is set (see [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md) for full `policy.lock.json` v1.2 controls, `vars.CORTEX_CI_IMAGE` rollout order, and ratchet rules, and [Security Hardening](./security-hardening-and-trust-boundaries.md) for the exact 4-tier protected path SSOT).
3. **Zero Inline Suppressions (`EXIT 79`):** Scans net-new `+` lines for `// cortex-ignore` or `// ast-grep-ignore` (`--suppression-approved` required; pure `.md`/`.markdown` files exempt).
4. **`4`-Rule Kuhn-Munkres `AST` Rename Reconciliation (`0.871` Short-Wrapper Guard):** Exempts moved/renamed legacy code (`git diff -M70% --diff-filter=R`) only when all four conditions hold:
   - Normalized AST token Jaccard similarity **`>= 0.80`**,
   - **`min_ast_nodes >= 15`**,
   - **`min_normalized_tokens >= 25`**,
   - Optimal `1:1` bipartite **Kuhn-Munkres** match.
5. **Route-Guard AST Diff:** Bounded by `--max-fanout-files 200` (with language-aware `#` stripping preserving Rust `r#"..."#` and JS/TS `this.#db`, `.tsx`/`.jsx` dispatch, and brand-new unauthenticated route detection, `H16`).

### 2.3 `CI Gate Tier 2`: `RISK-019-SCIP` Reachability, Sharded Graphs & `SARIF 2.1.0`
- Runs on demand in `.github/workflows/cortex-ci.yml` (`tier2-scip-deep-gate` on `ubuntu-24.04`, `NODE_OPTIONS=--max-old-space-size=5120`) strictly when a pull request carries the `cortex:tier2-scip` label or via `workflow_dispatch` with `run_tier2_scip: true` (requiring an immutable `@sha256:` `vars.CORTEX_SCIP_IMAGE` pin).
- Diffs `--base-scip` (plus optional repeatable `--base-scip-shard`) and `--head-scip` (plus optional repeatable `--head-scip-shard`), running strictly `StatelessZeroDb` (`ADR-0006`) and enforcing the `256 MiB` `MAX_SCIP_INDEX_BYTES` guard across protobuf `.scip` and `.json` artifacts (`.sqlite`/`.sqlite3`/`.db` extensions and SQLite magic headers are rejected with `EXIT 64`) with `CALLS`-only BFS (`H17`) to detect newly introduced unauthenticated paths (`<= 5` hops) from public entrypoints to sensitive sinks (`RISK-019-SCIP`), exporting `SARIF 2.1.0` via `O_NOFOLLOW`.

---

## 3. Secret-Protected `SCIP` OS Sandboxes (`scip_runner/`, `ADR-0012`) & Devcontainer Templates

SCIP language indexers are delegated to native ecosystem package managers on sanitized host `PATH` (`toolchains.lock.json` is strictly model-only per `ADR-0012`; invoking `cortex toolchain install <indexer>` exits `64` with the matching 1-line hint, and any default non-custom `cortex scip` run exiting `127` — or a `rustup` `rust-analyzer` proxy exiting non-zero on an uninstalled component — appends the same hint to `stderr`):

| Project Marker | Indexer Binary | Ecosystem Install Command |
| :--- | :--- | :--- |
| `Cargo.toml` | `rust-analyzer` | `rustup component add rust-analyzer` |
| `tsconfig.json` | `scip-typescript` | `npm install -g @sourcegraph/scip-typescript` |
| `pyproject.toml` | `scip-python` | `npm install -g @sourcegraph/scip-python` |
| `go.mod` | `scip-go` | `go install github.com/sourcegraph/scip-go/cmd/scip-go@latest` |

| Operating System | Isolation Mechanism & Profile | Network, `PATH` & Secret Protection | Failure / Fallback |
| :--- | :--- | :--- | :--- |
| **macOS** | `launchd` `cortex serve` **Mode A** + `/usr/bin/sandbox-exec` (`profiles/scip-macos-seatbelt.sb`, single-source embedded via `include_str!` in `scip_runner/embedded_profiles.rs`) | `(deny default)`, `(deny network*)`, `(deny file-write*)` outside workspace/cache/tmp, `(deny file-read*)` across `17–19`+ secret/credential/history paths (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.cortex`, `~/.gemini`, `~/.cargo/credentials*`, `~/.zsh_history`, Keychains, APFS case-insensitive `.env*`), `Command::env_clear()` minimal non-secret allowlist, **mandatory `PATH` sanitization + safe fallback resolution** (`sanitize_macos_sandbox_path` strips empty segments, relative entries `.` / `./node_modules/.bin`, `.../mise/shims` case-insensitively plus `$MISE_DATA_DIR/shims`, and any workspace/worktree path; `build_macos_sandbox_path` appends deduplicated non-symlink, non-workspace ecosystem bin dirs `$CARGO_HOME/bin`, `~/.cargo/bin`, `/opt/homebrew/bin`, `/usr/local/bin`, `/usr/local/go/bin`, `~/.local/bin`, `~/go/bin`, `~/Library/pnpm`, `~/.npm-global/bin`, `~/.volta/bin` plus canonicalized `mise/installs/{node,python,go,pnpm}/latest/bin` strictly inside `mise/installs`), ephemeral `0700` `XDG_{CONFIG,CACHE,STATE}_HOME` inside `$SCIP_TMP_DIR` (preserving `XDG_DATA_HOME`), unconditional `CARGO_NET_OFFLINE=true`, `GOPROXY=off`, and `GOTOOLCHAIN=local`, writable `GOCACHE` in `$SCIP_TMP_DIR/go-build`, byte-compare mtime-preserving `sync_dir_nofollow` & manifest-aware `is_build_target_dir` (retaining nested Rust `src/target/` modules while excluding build `target/` dirs), `.cortex/toolchains` removed, and read-only ecosystem prefixes permitted (`~/go/bin`, `~/Library/pnpm`, `~/.npm-global`, `~/.local/bin`, `~/.local/share/pipx`, `~/.volta`, `~/.fnm`). | Nested Seatbelt returns `EXIT 71` (`XNU_NESTED_SEATBELT`); route via `cortex serve` Mode A. Default (non-`--cmd`) indexers exiting `0` without producing `index.scip` fail closed (`sandbox_failed`, exit `1`), matching Linux parity. Cold-build timeouts return `EXIT 77` (`timed_out: true`) while preserving compiled deps in `SCIP_TARGET_DIR` (re-run with `--timeout <SECS>`). |
| **Linux** | `bwrap` (Bubblewrap) + `OverlayFS` / `fuse-overlayfs` (`scripts/cortex-scip-linux-sandbox.sh`, single-source embedded via `include_str!` in `scip_runner/embedded_profiles.rs`, synced with `.dockerignore` & `Dockerfile.ci`) | `--unshare-net`, `--clearenv` / `Command::env_clear()` minimal non-secret allowlist, read-only `/workspace` binds (`H4`), masked secret paths, ephemeral `OverlayFS` `upperdir` keeping source tree clean, `.cortex/toolchains` (`TOOLCHAINS_RO` / `/opt/cortex-toolchains`) removed, verified non-symlink (`[ -d ... ] && [ ! -L ... ]`) read-only binds mounted **after** `--tmpfs /home` strictly into isolated `/opt/cortex-*` targets (`$HOME/go/bin` -> `/opt/cortex-go-bin`, `$HOME/.local/bin` -> `/opt/cortex-local-bin`, `$HOME/go/pkg` -> `/opt/cortex-gomodcache` with `GOMODCACHE=/opt/cortex-gomodcache`), `/opt/cortex-go-bin`, `/opt/cortex-local-bin`, and `/usr/local/go/bin` (when present non-symlink) prepended to `SAFE_SANDBOX_PATH`, and `GOCACHE=/tmp/go-build` inside private tmpfs. | Missing `bwrap` / `OverlayFS` returns `EXIT 77` (`CORTEX_ERR_SANDBOX_UNAVAILABLE`); automatic `CORTEX_SCIP_IMAGE` container fallback activates only in CI when `bwrap`/`fuse-overlayfs` fail **and** `CI=true` with `--ci-ephemeral --offline` (`Dockerfile.ci` target `scip-toolchains` ships Rust `rust-analyzer` only and is built manually rather than via `release.yml`). |

- **`8–10 GiB` LRU Cache & `Singleflight`:** `~/.cortex/scip-cache` trims to `8 GiB` above `10 GiB` with `10s` per-workspace debounce and `singleflight` locking.
- **Model-Only Lockfile Integrity (`toolchains.lock.json`, `ADR-0012`):** `toolchains.lock.json` pins strictly neural embedding models verified via `SHA-256` (`EXIT 74` on mismatch; see [Architecture & Internal Mechanics](./architecture-and-internals.md) and [Features & Full CLI Reference](./features-and-cli-guide.md)), while SCIP indexers run directly from sanitized host ecosystem prefixes inside the sandboxes above.
- **Non-Root SCIP Devcontainer (`cortex devcontainer init`):** Emits `.devcontainer/devcontainer.json` and `.devcontainer/Dockerfile.scip` (`UID 1000` user `cortex`, `CORTEX_EGRESS_MODE=strictly_local`, `CORTEX_SCIP_OFFLINE=1`, and a read-only `.cortex` bind mount).

---

## 4. `cortex orchestrate` Meta-Harness & Sandbox State Machine

```mermaid
stateDiagram-v2
    [*] --> PreSnapshot: "1. Baseline Snapshot (.env* & Worktree SHA-256 + Optional --worktree / --resume)"
    PreSnapshot --> StageSandbox: "0400 srt Settings (~/.cortex/run) or container-use UID 1000 + --redact-secrets"
    StageSandbox --> RunSubagent: "Execute Subagent (agy / claude / codex / opencode run / pi -p)"
    RunSubagent --> QuarantineUtterances: "Candidate Utterances -> PROVISIONAL + local_only"
    QuarantineUtterances --> GitIndexGate: "Temp GIT_INDEX_FILE Snapshot + Tier 1 ci-check (+ --from-sarif)"

    GitIndexGate --> Exit78: "Protected Path / .env* / Symlink Tamper"
    GitIndexGate --> Exit80: "New // cortex-ignore or // ast-grep-ignore"
    GitIndexGate --> RunTests: "Tier 1 (+ Optional Tier 2 SCIP) Clean"

    RunTests --> Exit0: "Tests Pass (EXIT 0)"
    GitIndexGate --> RetryCheck: "Mechanical AST Violation"
    RunTests --> RetryCheck: "Test Failure"

    RetryCheck --> StageSandbox: "Attempt < (1 + max_retries) -> Save 0600 Checkpoint & Retry with Feedback"
    RetryCheck --> Exit81: "Retry Budget Exhausted -> Circuit Breaker Open"
```

Key guarantees:
- **`0400` Read-Only `srt` Staging & `policy.lock.json` v1.2 Quarantine (`ADR-0011`):** `profiles/.srt-settings.json` (protecting `.env*`, `.agents/`, `.claude/`, `.cursor/`, `.opencode/`, `opencode.json*`, `.pi/`, `~/.config/opencode`, `~/.pi`, `.github/**`, and exact CORTEX files) is staged `0400` into `0700` `~/.cortex/run/`. Any repo-custom `protected_paths_tier1` and `protected_paths_tier2a` globs from `base ∪ worktree` `policy.lock.json` are dynamically injected into `srt` `denyWrite`, and `orchestrate/barrier.rs` aborts with `EXIT 78` if a subagent modifies any custom Tier-2A path even when `ci_block_custom_tier2a == false`.
- **`container-use` `UID 1000` Enforcement:** Rootless `UID 1000` (`agent`) over `0755` `/workdir`.
- **5-Harness Runner Presets:** Native presets for `agy`, `claude`, `codex`, `opencode run "<task>" --format json`, and `pi -p "<task>"`, plus arbitrary `--cmd` strings.
- **Detached Worktree Isolation (`--worktree`) & SARIF Repair Seeding (`--from-sarif`):** `--worktree` executes subagent turns inside a temporary detached `git worktree` (cleaned up via RAII `IsolatedWorktreeGuard` on exit) for conflict-free parallel runs; `--from-sarif <PATH>` seeds Attempt 1 repair feedback directly from an OASIS `SARIF 2.1.0` report.
- **Default-On Allowlist Secret Proxy (`--redact-secrets` ON by default & `--allow-secret-env`, `orchestrate/secret_proxy.rs` & `redactor.rs`):** `SecretEnvSanitizer` starts child subagent processes from `Command::env_clear()`, forwarding only `SAFE_SYSTEM_KEYS` plus explicit `--allow-secret-env <KEY>` overrides. Both captured secret values and well-known high-entropy token patterns are replaced with `[REDACTED_SECRET]` across bounded, UTF-8-safe output and repair feedback buffers.
- **Warm Checkpoint Continuation (`--resume <TRACE_ID>`, `OrchestrateResumeCheckpoint`):** Persists atomic `0600` `O_NOFOLLOW` checkpoints at `<cortex_home>/run/resume-<trace_id>.json` (`<= 256 KiB`, EUID-verified) and automatically appends `--resume <session_id>` for warm `claude`, `gemini`, or `agy` CLI invocations.
- **Gitignored `.env*` & Non-Self-Corroboration:** Snapshots `(path, sha256)` across worktree and `--git-common-dir` before execution, and injects `CORTEX_ORIGIN_TRACE_ID` so subagent utterances remain strictly `PROVISIONAL` + `local_only`.

---

## 5. OS Socket Activation (`launchd` & `systemd --user`), `cortex service` Lifecycle & Self-Hosted Endpoints

- **macOS `launchd` (`services/com.cortex.serve.plist` / `cortex service install`):** Installs `~/Library/LaunchAgents/com.cortex.serve.plist` self-binding `~/.cortex/run/daemon.sock` (`0600`, no `<Sockets>` / `--launchd-socket`) under the user's UID (`RunAtLoad=true`, `KeepAlive`, `Umask=0077`).
- **Linux `systemd --user` (`services/cortex-serve.socket` + `services/cortex-serve.service` / `cortex service install`):** Installs `cortex-serve.socket` + `cortex-serve.service`, opening `%h/.cortex/run/daemon.sock` (`SocketMode=0600`, `DirectoryMode=0700`) and starting `cortex serve --systemd-notify` with `Type=notify` and `UMask=0077` *(note: `MI_PURGE_DELAY=0` is set in `Dockerfile.ci` and `cortex-ci.yml` for musl container CI runs, not in `cortex-serve.service`)*.
- **Daemon Lifecycle Control (`cortex service start|stop|restart|status|uninstall`):** Manage the installed background daemon directly without reinstalling units (`StatelessZeroDb`; non-`--dry-run` mutating invocations enforce human non-subagent + `/dev/tty` guards and block agent shells with `EXIT 78`; pass `--dry-run --json` on `install`/`uninstall`/`start`/`stop`/`restart` to preview planned OS commands with zero side effects):
  - **Graceful UDS Shutdown:** `cortex service stop` first sends `IpcRequest::Shutdown` over the authenticated `0600` UDS socket (allowing a clean SQLite WAL checkpoint and snapshot flush) before invoking the OS stop command.
  - **macOS (`launchd`):** `stop` runs `launchctl bootout gui/<uid> <plist>` and polls until the UDS socket closes (`SERVICE_SOCKET_POLL_TIMEOUT = 2s`); `start` runs `launchctl bootstrap` (or `launchctl kickstart -k` if loaded) and polls up to `8s` (`SERVICE_START_SOCKET_POLL_TIMEOUT = 8s`) until `daemon_listening` is true; `restart` performs clean `bootout` -> settle (`2s`) -> `bootstrap`/`kickstart` -> startup wait (`8s`).
  - **Linux (`systemd --user`):** Runs `systemctl --user start|stop|restart cortex-serve.socket cortex-serve.service` (sharing the `8s` `SERVICE_START_SOCKET_POLL_TIMEOUT` startup socket readiness wait and `2s` stop poll timeout).
  - **Upgrades (`DF-12` & `--restart-service`):** `cortex upgrade` fails fast before the `/dev/tty` PIN prompt if `cortex serve` is actively listening. For installed background services, run **`cortex upgrade --restart-service`** (executes under a single `/dev/tty` PIN with 0-side-effect `--dry-run`, `O_NOFOLLOW` bounded `<= 64 KiB` service-unit binary inspection, read-only UDS `HELLO` mismatch probing, pre-PIN standalone daemon refusal, major-upgrade confirmation before stopping the daemon, and success-only restart), or run the manual sequence `cortex service stop` -> `cortex upgrade` -> `cortex service start` (see [Features & CLI Reference](./features-and-cli-guide.md) for all `cortex service` / `cortex upgrade` flags).
- **Loopback-Only Web Admin Console (`cortex ui`) & Self-Hosted Team Relay (`cortex relay serve`):** Per our **Local-First & Open-Core Architectural Principle**, CORTEX-OS includes zero multi-tenant SaaS billing, external IdP/OIDC login, or commercial SaaS dependencies. `cortex ui` binds strictly to loopback (`127.0.0.1:7733` by default), authenticates all `GET`/`POST /api/*` routes with a memory-only `X-Cortex-CSRF`/Bearer token, enforces DNS-rebinding `Host`/`Origin` + `64`-connection / `64 KiB` / `5s` bounds, and gates HITL mutations with bound WebAuthn Level 2 P-256 UV or `/dev/tty` PIN. `cortex relay serve` binds to loopback (`127.0.0.1:7744` by default) unless explicitly started with `--allow-non-loopback` and project tokens via `0600` non-symlink `--token-file` or `CORTEX_RELAY_TOKENS` (non-loopback `cortex sync` clients require `https://`).

---

## 6. `cortex doctor` (`DOC-01..DOC-13`) Read-Only Preflight Matrix

`cortex doctor --json` inspects thirteen subsystem checks (`StatelessZeroDb`, `heavy_inits == 0`) without creating files:

| Check ID | Audited Subsystem | Typical Exit Code | Remediation |
| :---: | :--- | :---: | :--- |
| **`DOC-01`** | `Git >= 2.38 & Full History (Non-Shallow)` | `64` | Upgrade Git `>= 2.38`; run `git fetch --unshallow` (or `fetch-depth: 0` in CI). |
| **`DOC-02`** | `In-Process ast-grep-core AST Engine` | `77` | Check `cortex --version --ast-grep`; reinstall the canonical binary (see [Product Overview & Getting Started](./product-overview-and-getting-started.md)). |
| **`DOC-03`** | `Linux Bubblewrap + OverlayFS SCIP Sandbox` | `77` / `78` | Install `bubblewrap` and `fuse-overlayfs`; ensure `scripts/cortex-scip-linux-sandbox.sh` is not a symlink. |
| **`DOC-04`** | `macOS XNU Seatbelt & 0600 UDS Socket Security` | `77` / `78` | Verify `/usr/bin/sandbox-exec` and `profiles/scip-macos-seatbelt.sb`; remove stale non-`0600` `daemon.sock` and restart `cortex serve`. |
| **`DOC-05`** | `SCIP 8-10 GiB Cache, Node Runtime, Lockfile Models, Host SCIP Indexer, CORTEX_EMBEDDER & Model SHA-256 (ADR-0012)` | `64` / `74` / `78` | Run `chmod 0700 ~/.cortex/scip-cache`, ensure `Node.js >= 18 LTS`, validate workspace model-only `toolchains.lock.json` (`lockfile_models=<N>`, symlink -> `EXIT 78`, invalid JSON -> `EXIT 64`), report project-matched host indexer availability via workspace-sanitized `PATH` (stripping relative/workspace/`mise/shims` dirs + zero-download `rustup` proxy probe checking `rustup toolchain list` and `rustup which --toolchain <resolved_tc> rust-analyzer` with 2s timeout so broken `rustup` shims report `absent` instead of false-positive `present`; `scip_indexer=<bin>:present\|absent (install: <hint>)\|none`, always advisory `EXIT 0`), verify `$CORTEX_HOME/models/` (`verified_models`, `EXIT 74`/`78`) via `cortex toolchain install multilingual-e5-small`, and validate `CORTEX_EMBEDDER=auto\|neural\|deterministic` (`EXIT 64` on invalid values; surfaces `passive U-Gate disabled (non-neural)` when non-neural with `heavy_inits == 0`). |
| **`DOC-06`** | `0600 snapshot.key (32B) & 0700 ~/.cortex/run Directory` | `78` | Fix `chmod 0600 ~/.cortex/snapshot.key` (`32`-byte regular file) and `chmod 0700 ~/.cortex/run`. |
| **`DOC-07`** | `Subagent Isolation Profiles (srt & container-use)` | `78` | Verify `profiles/.srt-settings.json` and `.container-use/environment.json` are regular files preserving canonical `denyRead`/`denyWrite`/`UID 1000`. |
| **`DOC-08`** | `6-Harness Layouts, PATH Binary & Hook Self-Tests` | `64` / `78` | Verify `cortex` is on `PATH` (or pinned via `--pin-bin`), verify expanded `ADR-0014` Antigravity `PreToolUse` matchers (`AGY_REQUIRED_MATCHERS`), run `cortex hook-{agy,claude,cursor,opencode,pi} --self-test`, and re-run `cortex bootstrap --target <harness>` on drifted layouts (`<= 2400 B` templates). |
| **`DOC-09`** | `MCP Config Integrity, Rug-Pull Pinning & Tool-Poisoning Scan` | `78` | Audits `mcp_config.json`, `.mcp.json`, `.cursor/mcp.json`, `.gemini/settings.json`, `opencode.json`, `opencode.jsonc` (comment-stripped), and `.pi/mcp.json` via `O_NOFOLLOW`; checks `<cortex_home>/mcp_pins.json` `BLAKE3` pin digests, validates first-party `cortex mcp-stdio` specs, and flags prompt injection, Bidi/zero-width obfuscation, floating package runners, and secret-exfiltration payloads. |
| **`DOC-10`** | `Managed Template Drift, Same-Version Updates & Pending PROVISIONAL ADRs` | `0` *(warn)* | Compares `.cortex/managed.lock.json` and current binary canonical templates (detecting both cross-version drift and same-version `SAFE_TEMPLATE_UPDATE` availability, N-1 binary warning when workspace > binary, and passive reminder for unstamped `PROVISIONAL` ADRs in `docs/adr/`; run `cortex upgrade --dry-run && cortex upgrade --restart-service`). |
| **`DOC-11`** | `PATH Shadowing & Duplicate cortex Binaries` | `0` *(warn)* | Scans `PATH` for shadowed/duplicate `cortex` executables with mismatched versions so hooks and interactive shells invoke the same binary. |
| **`DOC-12`** | `Scoped Access Grants Audit (ADR-0002)` | `0` *(warn)* / `78` *(tamper)* | Audits `$CORTEX_HOME/grants/` (`0700`/`0600` permissions), `grants.key` `BLAKE3_keyed` MAC integrity, expired or overdue standing (`--permanent`, `> 90d`) grants, and `HEAD`-bound `Stop` receipts. |
| **`DOC-13`** | `Policy Ratchet Lockfile v1.1/v1.2 & Required Axioms (ADR-0003 & ADR-0011)` | `78` | Verifies `policy.lock.json` `schema_version: "1.1" \| "1.2"` (`O_NOFOLLOW`, `constitution_blake3`, recursive `rules_blake3`, `maintainers_blake3`, `packs_blake3`, `parent_controls_floor`, custom path-tier counts, 5-key v1.2 anti-smuggling), parse-validates `_genesis/maintainers.toml`, and checks `required_axiom_ids` against `_genesis/constitution.yaml`. Run `cortex upgrade` for legacy `1.0` lockfiles, or `cortex policy verify` / `cortex policy reseal` / `cortex init --write-policy-lock` after intentional edits. |

### 6.1 Troubleshooting & Recovery

Run these human `/dev/tty` recovery procedures when `cortex doctor`, harness hooks, or daemon upgrades report a fault:

| Symptom / Fault | Likely Cause | Human `/dev/tty` Recovery Steps |
| :--- | :--- | :--- |
| **Hook exit `127` (`cortex: command not found`) or `DOC-11` `PATH` shadowing warning** | Hooks invoke a stale duplicate `cortex` binary on `PATH` (e.g., `/usr/local/bin/cortex` shadowing `~/.cargo/bin/cortex`), or `~/.cargo/bin` is missing from non-interactive harness `PATH`. | 1. Inspect duplicates with `which -a cortex` and `cortex doctor --json`.<br>2. Install a single canonical binary (see [Product Overview & Getting Started](./product-overview-and-getting-started.md)) and remove stale duplicates from `PATH`.<br>3. If your IDE strips `~/.cargo/bin` from `PATH`, run `cortex bootstrap --target <harness> --pin-bin` and commit updated configs. |
| **`cortex serve` offline / `[CORTEX-OS: daemon offline — stateless Git snapshot active]` or UDS `HELLO` / `BUILD_HASH_MISMATCH` (`EXIT 76`)** | Background service is stopped, binary was upgraded while an older daemon or long-lived IDE MCP server (`cortex mcp-stdio`) stayed loaded, or `~/.cortex/run/daemon.sock` is stale/non-`0600` (`DOC-04`/`DOC-06`). | 1. Check `cortex service status --json` and `cortex status --json` (emits structured JSON on exit `76` with daemon/client versions without redundant daemon-start suffixes; on anchored `HELLO rejected (<code>):` mismatch, prompt hooks emit a session-deduped 1-line `stderr` notice and degrade gracefully to stateless Git snapshot fallback with `<policy_notice code="<code>" mode="stateless_fallback">`).<br>2. If installed as a background service, run `cortex service start` (or `cortex service restart` after upgrading/rebuilding the binary) **and** reload long-lived IDE MCP servers (`cortex mcp-stdio`) so client and daemon digests match.<br>3. If a stale socket blocks startup, verify `chmod 0700 ~/.cortex/run`, remove only a dead `~/.cortex/run/daemon.sock`, and re-run `cortex service start`. |
| **SCIP cold-build timeout (`EXIT 77`, `timed_out: true`) or `0` SCIP symbols visible in `cloud_llm` harnesses (`ADR-0013`)** | Cold Rust/C++/proc-macro builds exceeded the default `180s` SCIP timeout, or the repository has not explicitly opted out of fail-closed `local_only` SCIP visibility for `cloud_llm` sessions. | 1. On cold-build timeout (`status: "timed_out"`), re-run with a larger budget such as `cortex scip index --timeout 600` (human max `1800s`; already-compiled dependencies persist in `SCIP_TARGET_DIR`).<br>2. To expose SCIP symbols to `cloud_llm` harnesses (`recall_context`, `cortex_socratic_explain`, `cortex_steelman_challenge`) on an authorized repository, add `scip_sensitivity: shareable` (or `public`) to Tier-1 `_genesis/constitution.yaml` (re-seal `policy.lock.json` if present; never overrides `egress_mode: strictly_local`) and re-run `cortex scip index`.<br>3. To revoke `cloud_llm` SCIP visibility immediately, remove `scip_sensitivity` or set it back to `local_only` in `_genesis/constitution.yaml` (takes effect on the very next daemon RPC). |
| **Unexpected embedder mode, `EXIT 64` on `CORTEX_EMBEDDER`, or `passive U-Gate disabled (non-neural)`** | Invalid `CORTEX_EMBEDDER` env value, missing verified weights under `$CORTEX_HOME/models/multilingual-e5-small/`, or mismatched `CORTEX_EMBEDDER` override against default `cortex.sqlite` while `cortex serve` is running (DB-thrash guard). | 1. Set `CORTEX_EMBEDDER` strictly to `auto`, `neural`, or `deterministic` (unset to default to `auto`; see [Features & CLI Reference](./features-and-cli-guide.md)).<br>2. To enable full neural recall & passive U-Gate v2 (`Embedder::is_neural_e5() == true`), run `cortex toolchain install multilingual-e5-small` and verify `DOC-05` reports `verified_models=1`.<br>3. Never switch `CORTEX_EMBEDDER` against a live daemon's default DB without restarting (`cortex service restart`) or passing an isolated `--db` path. |
| **`Stop` hook flags `*.cortex-merge` sidecar or `cortex upgrade` fails while daemon is active** | `cortex upgrade` detected user-modified templates and emitted `<file>.cortex-merge` (`ADR-0001`/`ADR-0010`), or `cortex serve` was still listening during upgrade (`DF-12`). | 1. Preview changes safely with `cortex upgrade --dry-run`.<br>2. Run **`cortex upgrade --restart-service`** (stops installed service, applies upgrades under one `/dev/tty` PIN, and restarts only on success; for foreground daemons, stop `cortex serve` manually first).<br>3. Merge any `*.cortex-merge` diffs into the target template in `/dev/tty`, delete the `*.cortex-merge` sidecar(s), commit updated files, and verify `cortex doctor`. To revert byte-identically, run `cortex upgrade --rollback --restart-service`. |
| **Recovering SQLite state from a pre-migration Online Backup (`Migration v4` / `Migration v5`)** | An interrupted schema migration or operator rollback requires restoring `$CORTEX_HOME/cortex.sqlite` to its pre-migration snapshot (`$CORTEX_HOME/backups/cortex-pre-v5-<utc-ts>.sqlite` or `cortex-pre-v4-<utc-ts>.sqlite`, `0600` `O_NOFOLLOW`). | 1. Stop the daemon first: `cortex service stop` (confirm `daemon_listening=false`).<br>2. Inspect available backups under `$CORTEX_HOME/backups/` and verify `sqlite3 <backup> 'PRAGMA integrity_check;'` returns `ok`.<br>3. Copy the verified backup over `$CORTEX_HOME/cortex.sqlite` (`chmod 0600`), remove any stale `cortex.sqlite-wal` / `cortex.sqlite-shm` and `snapshot.bin` files so RCU rebuilds cleanly, then run `cortex service start` and `cortex doctor`. |
| **Layer 5 quality telemetry alerts (`cortex stats quality --json`) or `ADR-0017` `send_message` denial on research follow-ups** | Local `$CORTEX_HOME/metrics.jsonl` detected `> 5%` non-skipped `PreInvocation` IPC error/timeout rate, `0` MCP calls, `> 50%` active truncation, `> 20%` `PreToolUse` denials, `> 100 ms` recall p95, `> 500 ms` `Stop` hook p95, `> 5%` MCP tool errors, or an agent sent governance CLI text via `send_message` instead of a fresh read-only `research` subagent. | 1. Inspect `cortex stats quality --json` (strictly local, `0` cloud egress; disable via `CORTEX_DISABLE_LOCAL_METRICS=1`).<br>2. On high IPC errors, verify `cortex status --json` and restart via `cortex service restart`.<br>3. Per `ADR-0017`, `send_message` stays scanned across all string leaves; for follow-up research turns mentioning governance commands or suppression directives, launch a fresh `invoke_subagent(TypeName="research", Workspace="inherit")`. |
