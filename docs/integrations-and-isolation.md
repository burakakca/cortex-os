# CORTEX-OS Integrations, CI Governance, and Isolation Guide

- **Document Scope:** 5 First-Class Agent Harnesses (**Google Antigravity**, **Claude Code**, **Cursor**, **OpenCode**, **Pi Coding Agent**), Gemini CLI Retirement & `--target gemini-legacy`, Universal `AGENTS.md` + 3 `SKILL.md` Bundles, GitHub Actions `cortex ci-check` (`git cat-file --batch` Tier 1 & Tier 2 `RISK-019-SCIP`), `SCIP` OS Sandboxes, `cortex orchestrate` Meta-Harness, Socket Activation, and `DOC-01..DOC-09` Diagnostics
- **Product / Schema Version:** `v3.4.1` (`schema=3.3.0-FINAL`)
- **Navigation:** [Home (`README.md`)](../README.md) | [Architecture](./architecture-and-internals.md) | [Features & CLI Reference](./features-and-cli-guide.md) | [Epistemic Acceptance Gates](./epistemic-acceptance-gates.md) | [Versioning](./versioning-and-release-architecture.md)

---

## 1. Five First-Class Agent & IDE Harnesses (`cortex bootstrap`)

`cortex bootstrap --target <antigravity|claude|cursor|opencode|pi|all|gemini-legacy>` generates schema-exact configuration files with `O_NOFOLLOW` symlink protection, a universal root `AGENTS.md` (`<= 2.4 KB`), and **3 progressive-disclosure `SKILL.md` bundles** (`cortex-workflow`, `cortex-adr-and-decisions`, `cortex-diagnostics`).

> [!IMPORTANT]
> **Google Antigravity Naming & Consumer Gemini CLI Retirement (June 18, 2026):**
> **Google Antigravity** (`agy` CLI · Antigravity IDE · Antigravity 2.0 — powered by Gemini models) is the unified first-class Google platform (`--target antigravity` -> `.agents/plugins/cortex-os/`). Consumer Gemini CLI was retired on **June 18, 2026**. Classic enterprise and Vertex AI Gemini CLI setups remain supported via isolated `--target gemini-legacy` (excluded from `--target all`).

### Bootstrap Options & Hook Security Guarantees
- **`--pin-bin <PATH>`:** Pins an explicit `/.../cortex` binary path in MCP and hook configs when `cortex` is not installed globally on `PATH`.
- **`--oss-contributor`:** Emits zero-friction contributor hook wrappers compatible with offline `Stateless Read-Only` fallback and `DeterministicEmbedder`.
- **`--profile lean`:** Disables proactive Socratic prompting directives (default profile keeps proactive Socratic coaching ON).
- **Agent Bypass Prevention (`GAP-02` & `GAP-07`):** Live `PreToolUse` / `tool.execute.before` / `tool_call` shell scanners immediately reject (`POLICY_TAMPER_DETECTED`) agent invocations of mutating governance subcommands (`cortex approve`, `cortex decide`, `cortex adr`, `cortex init`, `cortex bootstrap`) and GitHub label bypasses (`gh pr edit` / `gh issue edit` / `curl` carrying `cortex:policy-approved` or `cortex:suppression-approved`), instructing the agent not to attempt workarounds and to ask the human user to run commands at their terminal.

---

### 1.1 Google Antigravity (`agy` CLI, Antigravity IDE, Antigravity 2.0)

```bash
cortex bootstrap --target antigravity
```

Generated layout (`.agents/plugins/cortex-os/`):
1. **`.agents/plugins/cortex-os/plugin.json`:** Plugin manifest (`name: "cortex-os"`, `version: "3.4.1"`, `suggestedPrompts`).
2. **`.agents/plugins/cortex-os/mcp_config.json`:** `mcpServers.cortex-os` (`command: "cortex"`, `args: ["mcp-stdio"]`, `env: {"CORTEX_EGRESS_MODE": "cloud_llm"}`).
3. **`.agents/plugins/cortex-os/hooks.json`:** Placed directly at plugin root (timeouts in **seconds**):
   - `PreInvocation` (`timeout: 5`) -> `cortex hook-agy pre-invocation`
   - `PreToolUse` (`matcher: "run_command|edit_file|write_file"`, `timeout: 5`) -> `cortex hook-agy pre-tool-use`
   - `Stop` (`timeout: 20`) -> `cortex hook-agy stop`
4. **`.agents/plugins/cortex-os/rules/AGENTS.md`:** Plain Markdown governance rules (`< 24 KB`, no YAML frontmatter).
5. **`.agents/plugins/cortex-os/skills/cortex-{workflow,adr-and-decisions,diagnostics}/SKILL.md`:** Progressive-disclosure skill bundles.

#### `cortex hook-agy` Contracts & Security Fixes (`GAP-03`, `GAP-09`)
- **Commit `.agents/` to `HEAD`:** `agy` discovers workspace plugins from Git-tracked `.agents/`; uncommitted `.agents/` files trigger `EXIT 78` in `Stop` (`ci-check --base HEAD`).
- **Fail-Closed `pre-tool-use` (`GAP-03`):** Live `evaluate_antigravity_pre_tool_strict` resolves workspace roots from `stdin.cwd` -> `workspacePaths[0]` and fails closed (`deny`) if both are missing.
- **Artifact Directory Allowance (`GAP-09`):** When `payload.artifactDirectoryPath` canonicalizes (`O_NOFOLLOW`) to `$HOME/.gemini/antigravity/brain/<uuid>` matching `payload.conversationId`, `write_file`/`edit_file` are allowed strictly inside that conversation's artifact directory **excluding `.system_generated/**`**. `~/.gemini/config/**`, `~/.gemini/antigravity-cli/**`, `~/.gemini/extensions/**`, and `~/.cortex/**` remain strictly blocked.
- **`stop`:** Reads `.jsonl` transcripts under `~/.gemini/{antigravity,antigravity-cli,antigravity-ide,antigravity-acp}/` via `O_NOFOLLOW | O_NONBLOCK` + `fstat` (`<= 64 KiB`/turn), then runs a single-turn `Tier 1` check over temporary `GIT_INDEX_FILE`.

---

### 1.2 Claude Code (`--target claude`)

```bash
cortex bootstrap --target claude
```

Generated layout:
- **`.mcp.json`:** Project-scoped `mcpServers.cortex-os` (`cortex mcp-stdio`, `CORTEX_EGRESS_MODE: "cloud_llm"`).
- **`.claude/settings.json`:** Timeouts in **seconds** for `UserPromptSubmit` (`5s` -> `cortex hook-claude user-prompt-submit`), `PreToolUse` (`5s`, `Bash|Edit|Write|MultiEdit|NotebookEdit` -> `cortex hook-claude pre-tool-use`), and `Stop` (`20s` -> `cortex hook-claude stop`).
- **`.claude/CLAUDE.md`** and **`.claude/skills/cortex-{workflow,adr-and-decisions,diagnostics}/SKILL.md`**.

---

### 1.3 Cursor (`--target cursor`)

```bash
cortex bootstrap --target cursor
```

Generated layout:
- **`.cursor/mcp.json`:** `mcpServers.cortex-os` (`cortex mcp-stdio`).
- **`.cursor/hooks.json`:** Schema `"version": 1` with `beforeShellExecution` (`timeout: 5`, `failClosed: true` -> `cortex hook-cursor before-shell`) and `stop` (`timeout: 20`, `loop_limit: 1` -> `cortex hook-cursor stop`).
- **`.cursor/rules/cortex-os.mdc`:** Workspace rules with MDC YAML frontmatter (`description`, `alwaysApply: true`).

---

### 1.4 OpenCode (`--target opencode`)

```bash
cortex bootstrap --target opencode
```

Generated layout:
- **`opencode.json`:** Uses `"$schema": "https://opencode.ai/config.json"`, registers `"mcp": { "cortex-os": { "type": "local", "command": ["cortex", "mcp-stdio"], "environment": { "CORTEX_EGRESS_MODE": "cloud_llm" } } }`, and loads `"plugin": ["./.opencode/plugins/cortex-os.ts"]`.
- **`.opencode/plugins/cortex-os.ts`:** TypeScript plugin bridging `tool.execute.before` to `cortex hook-opencode pre-tool-use`, plus session start (`pre-invocation`) and completion (`stop`) hooks.
- **`.opencode/skills/cortex-{workflow,adr-and-decisions,diagnostics}/SKILL.md`:** Progressive-disclosure skill bundles.
- **Protected Paths:** `opencode.json`, `opencode.jsonc`, `.opencode/**`, and `~/.config/opencode` are locked against agent tampering (`EXIT 78`).

---

### 1.5 Pi Coding Agent (`--target pi`)

```bash
cortex bootstrap --target pi
```

Generated layout:
- **`.pi/mcp.json`:** `cortex-os` `mcp-stdio` entry with `CORTEX_EGRESS_MODE = "cloud_llm"`.
- **`.pi/extensions/cortex-os.ts`:** Pi extension registering `pi.on("before_agent_start")` (`cortex hook-pi before-agent`), `pi.on("tool_call")` gating `bash`/`write`/`edit`/MCP calls (`cortex hook-pi pre-tool-use`), and `pi.on("agent_end")` (`cortex hook-pi stop`).
- **`.pi/skills/cortex-{workflow,adr-and-decisions,diagnostics}/SKILL.md`:** Progressive-disclosure skill bundles.
- **Protected Paths:** `.pi/**` and `~/.pi` are protected against unauthorized agent writes (`EXIT 78`).

---

### 1.6 Enterprise Gemini Legacy (`--target gemini-legacy`)

For enterprise or Vertex AI deployments still operating the classic `@google/gemini-cli` runtime retired on consumer channels on June 18, 2026:

```bash
cortex bootstrap --target gemini-legacy
```

Produces non-duplicated `.gemini/settings.json` (with **millisecond** timeouts `5000` / `20000` for `BeforeAgent`, `BeforeTool`, `AfterAgent`), `.gemini/GEMINI.md`, and `.gemini/extensions/cortex-os/`, preserving `gemini_transcript.rs` credential isolation (blocking `~/.gemini/oauth_creds.json` and `~/.gemini/google_accounts.json`). Excluded from `--target all`.

---

## 2. GitHub Actions & Two-Tier PR Governance (`cortex ci-check`)

`.github/workflows/cortex-ci.yml` executes stateless PR validation (`StatelessZeroModel`, `< 120 MB` RSS):

### 2.1 Partial Clone (`blob:none`) & Credential Hygiene
- `http.<url>.extraheader` credentials are stripped before containerized execution.
- Only changed `base`/`head` objects are hydrated under `--filter=blob:none`; shallow clones fail early with `EXIT 64` (`CORTEX_ERR_SHALLOW_REPO`).

### 2.2 `Tier 1`: `git cat-file --batch`, Policy Lock, Suppression Gate & Rename Reconciliation
1. **`GitBatchBlobReader` (`git ls-tree -r -z` + persistent `git cat-file --batch`):** Reads all `.cortex/rules/*.yml` and changed/entrypoint source blobs in `2` Git subprocesses total (eliminating `O(N)` subprocess spawns on large rule sets), paired with `rayon` parallel AST evaluation.
2. **Trusted `--base` Policy Loading (`EXIT 78`):** Rules load from `--policy-dir` or `git show <base>:<path>`, never the untrusted PR worktree. Modifying any protected governance, plugin (`.agents/`, `.claude/`, `.cursor/`, `.opencode/`, `opencode.json`, `.pi/`), sandbox, workflow, or `.env*` path without `--policy-approved` returns `EXIT 78`.
3. **Zero Inline Suppressions (`EXIT 79`):** Scans net-new `+` lines for `// cortex-ignore` or `// ast-grep-ignore` (`--suppression-approved` required; pure `.md`/`.markdown` files exempt).
4. **`4`-Rule Kuhn-Munkres `AST` Rename Reconciliation (`0.871` Short-Wrapper Guard):** Exempts moved/renamed legacy code (`git diff -M70% --diff-filter=R`) only when all four conditions hold:
   - Normalized AST token Jaccard similarity **`>= 0.80`**,
   - **`min_ast_nodes >= 15`**,
   - **`min_normalized_tokens >= 25`**,
   - Optimal `1:1` bipartite **Kuhn-Munkres** match.
5. **Route-Guard AST Diff:** Bounded by `--max-fanout-files 200`.

### 2.3 `Tier 2`: `RISK-019-SCIP` Reachability & `SARIF 2.1.0`
- Diffs `--base-scip` and `--head-scip` (enforcing the `256 MiB` `MAX_SCIP_INDEX_BYTES` guard across both protobuf `.scip` and `.json` inputs) to detect newly introduced unauthenticated paths (`<= 5` hops) from public entrypoints to sensitive sinks (`RISK-019-SCIP`), exporting `SARIF 2.1.0` via `O_NOFOLLOW`.

---

## 3. Secret-Protected `SCIP` OS Sandboxes (`scip_runner.rs`)

| Operating System | Isolation Mechanism & Profile | Network & Secret Protection | Failure / Fallback |
| :--- | :--- | :--- | :--- |
| **macOS** | `launchd` `cortex serve` **Mode A** + `/usr/bin/sandbox-exec` (`profiles/scip-macos-seatbelt.sb`) | `(deny network*)`, `(deny file-write*)` outside workspace, `(deny file-read*)` across `17` secret paths (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.gemini`, Keychains, `.env*`). | Nested Seatbelt returns `EXIT 71` (`XNU_NESTED_SEATBELT`); route via `cortex serve` Mode A. |
| **Linux** | `bwrap` (Bubblewrap) + `OverlayFS` / `fuse-overlayfs` (`scripts/cortex-scip-linux-sandbox.sh`) | `--unshare-net`, masked secret paths, ephemeral `OverlayFS` `upperdir` keeping source tree clean. | Missing `bwrap` / `OverlayFS` returns `EXIT 77` (`CORTEX_ERR_SANDBOX_UNAVAILABLE`). |

- **`8–10 GiB` LRU Cache & `Singleflight`:** `~/.cortex/scip-cache` trims to `8 GiB` above `10 GiB` with `10s` per-workspace debounce and `singleflight` locking.
- **Toolchain Integrity (`toolchains.lock.json`):** Verified via `SHA-256` (`EXIT 74` on mismatch).

---

## 4. `cortex orchestrate` Meta-Harness & Sandbox State Machine

```mermaid
stateDiagram-v2
    [*] --> PreSnapshot: "1. Baseline Snapshot (.env* & Worktree SHA-256)"
    PreSnapshot --> StageSandbox: "0400 srt Settings (~/.cortex/run) or container-use UID 1000"
    StageSandbox --> RunSubagent: "Execute Subagent (agy / claude / codex / opencode run / pi -p)"
    RunSubagent --> QuarantineUtterances: "Candidate Utterances -> PROVISIONAL + local_only"
    QuarantineUtterances --> GitIndexGate: "Temp GIT_INDEX_FILE Snapshot + Tier 1 ci-check"

    GitIndexGate --> Exit78: "Protected Path / .env* / Symlink Tamper"
    GitIndexGate --> Exit80: "New // cortex-ignore or // ast-grep-ignore"
    GitIndexGate --> RunTests: "Tier 1 (+ Optional Tier 2 SCIP) Clean"

    RunTests --> Exit0: "Tests Pass (EXIT 0)"
    GitIndexGate --> RetryCheck: "Mechanical AST Violation"
    RunTests --> RetryCheck: "Test Failure"

    RetryCheck --> StageSandbox: "Attempt < (1 + max_retries) -> Retry with Feedback"
    RetryCheck --> Exit81: "Retry Budget Exhausted -> Circuit Breaker Open"
```

Key guarantees:
- **`0400` Read-Only `srt` Staging:** `profiles/.srt-settings.json` (protecting `.env*`, `.agents/`, `.claude/`, `.cursor/`, `.opencode/`, `opencode.json`, `.pi/`, `~/.config/opencode`, `~/.pi`, etc.) is staged `0400` into `0700` `~/.cortex/run/`.
- **`container-use` `UID 1000` Enforcement:** Rootless `UID 1000` (`agent`) over `0755` `/workdir`.
- **5-Harness Runner Presets:** Native presets for `agy`, `claude`, `codex`, `opencode run "<task>" --format json`, and `pi -p "<task>"`, plus arbitrary `--cmd` strings.
- **Gitignored `.env*` & Non-Self-Corroboration:** Snapshots `(path, sha256)` across worktree and `--git-common-dir` before execution, and injects `CORTEX_ORIGIN_TRACE_ID` so subagent utterances remain strictly `PROVISIONAL` + `local_only`.

---

## 5. OS Socket Activation (`launchd` & `systemd --user`)

- **macOS `launchd` (`services/com.cortex.serve.plist`):** Binds `~/.cortex/run/daemon.sock` with `SockPathMode = 384` (`0600`) and invokes `cortex serve --launchd-socket Listeners`.
- **Linux `systemd --user` (`services/cortex.socket` + `services/cortex.service`):** Opens `%h/.cortex/run/daemon.sock` (`SocketMode=0600`, `DirectoryMode=0700`) and starts `cortex serve --systemd-notify` with `Type=notify` and `MI_PURGE_DELAY=0`.

---

## 6. `cortex doctor` (`DOC-01..DOC-09`) Read-Only Preflight Matrix

`cortex doctor --json` inspects nine subsystem checks (`StatelessZeroModel`, `heavy_inits == 0`) without creating files:

| Check ID | Audited Subsystem | Typical Exit Code | Remediation |
| :---: | :--- | :---: | :--- |
| **`DOC-01`** | `Git >= 2.38 & Full History (Non-Shallow)` | `64` | Upgrade Git `>= 2.38`; run `git fetch --unshallow` (or `fetch-depth: 0` in CI). |
| **`DOC-02`** | `In-Process ast-grep-core AST Engine` | `77` | Check `cortex --version --ast-grep`; rebuild via `mise exec -- cargo build --release`. |
| **`DOC-03`** | `Linux Bubblewrap + OverlayFS SCIP Sandbox` | `77` / `78` | Install `bubblewrap` and `fuse-overlayfs`; ensure `scripts/cortex-scip-linux-sandbox.sh` is not a symlink. |
| **`DOC-04`** | `macOS XNU Seatbelt & 0600 UDS Socket Security` | `77` / `78` | Verify `/usr/bin/sandbox-exec` and `profiles/scip-macos-seatbelt.sb`; remove stale non-`0600` `daemon.sock` and restart `cortex serve`. |
| **`DOC-05`** | `SCIP 8-10 GiB Cache, Node Runtime & Toolchain SHA-256` | `64` / `74` / `78` | Run `chmod 0700 ~/.cortex/scip-cache`, ensure `Node.js >= 18 LTS`, and verify `cortex toolchain install --all`. |
| **`DOC-06`** | `0600 snapshot.key (32B) & 0700 ~/.cortex/run Directory` | `78` | Fix `chmod 0600 ~/.cortex/snapshot.key` (`32`-byte regular file) and `chmod 0700 ~/.cortex/run`. |
| **`DOC-07`** | `Subagent Isolation Profiles (srt & container-use)` | `78` | Verify `profiles/.srt-settings.json` and `.container-use/environment.json` are regular files preserving canonical `denyRead`/`denyWrite`/`UID 1000`. |
| **`DOC-08`** | `5-Harness Layouts, PATH Binary & Hook Self-Tests` | `64` / `78` | Verify `cortex` is on `PATH` (or pinned via `--pin-bin`), run `cortex hook-{agy,claude,cursor,opencode,pi} --self-test`, and re-run `cortex bootstrap --target <harness>` on drifted layouts. |
| **`DOC-09`** | `MCP Config Integrity & Tool-Poisoning Scan` | `78` | Audits `mcp_config.json`, `.mcp.json`, `opencode.json`, and `.pi/mcp.json` via `O_NOFOLLOW`, computes deterministic `BLAKE3` pin digests, and flags prompt-injection or tool-poisoning payloads in third-party MCP definitions. |
