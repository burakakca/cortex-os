# CORTEX-OS: Institutional Memory, Cognitive Partner, and Deterministic Guardrails for AI Coding Agents

**Turn forgetful, sycophantic, rule-bending AI coding agents into disciplined principal engineers that remember your architecture, challenge risky decisions with evidence, and protect your codebase.**

- **Version & Schema SSOT:** See [Versioning & Release Architecture](./versioning-and-release-architecture.md#2-two-axis-versioning-single-source-of-truth).
- **License & Architecture:** `Apache-2.0` | `100%` Local, Single-Binary Rust Kernel (`#![forbid(unsafe_code)]` across `cortex-core`/`cortex-admin`/`cortex-cli`; OS FFI isolated in `crates/cortex-sys`)
- **Supported Ecosystems:** Google Antigravity (`agy` CLI, IDE, 2.0) · Claude Code · Cursor · OpenCode · Pi Coding Agent · GitHub Actions CI/CD *(plus isolated `--target gemini-legacy` for enterprise/Vertex setups)*
- **Quick Navigation:** [Home (`README.md`)](../README.md) · [Docs Index & ADR Registry](./README.md) · [Security Policy](../SECURITY.md) · [Features & CLI Reference](./features-and-cli-guide.md) · [Integrations & Isolation](./integrations-and-isolation.md) · [Team Governance](./team-and-multi-discipline-governance.md) · [Epistemic Acceptance Gates](./epistemic-acceptance-gates.md) · [Architecture](./architecture-and-internals.md) · [Security Hardening](./security-hardening-and-trust-boundaries.md) · [Hands-On Demo](./antigravity-demo-reproduction-guide.md) · [Changelog](../CHANGELOG.md)

---

## 1. CORTEX-OS in 30 Seconds

AI coding agents (`agy`, Claude Code, Cursor, OpenCode, Pi) have multiplied code generation speed by **10x**. Yet as teams grow and codebases span months or years, every engineering organization hits the same three walls: **agents suffer from context amnesia, ignore architectural decisions, and bend rules to make tests pass.**

**CORTEX-OS** is a local, zero-bloat, single-binary operating layer that sits beneath your existing editors and agents—giving them **verified institutional memory**, **adversarial architectural reasoning (`Exocortex`)**, and **unbypassable engineering guardrails** without changing your editor, model provider, or cloud footprint.

> [!TIP]
> **Keep Your Editor, Upgrade Your Agent:** CORTEX-OS is not another IDE or chatbot. One developer on your team can use **Google Antigravity (`agy`)**, another **Claude Code**, another **Cursor**, **OpenCode**, or **Pi Coding Agent**—CORTEX-OS unifies them all around one shared institutional memory and one deterministic safety boundary.

### Before vs. After: 4 Daily Engineering Crises

| Daily Crisis | Without CORTEX-OS (Typical Agent Workflow) | With CORTEX-OS (Deterministic Engineering) |
| :--- | :--- | :--- |
| **1. Context Amnesia & Bloated Rule Files** | After every bug, the team appends lines to `AGENTS.md` or `CLAUDE.md`. Once the file swells, the agent runs `/compact`, forgets half the rules, and re-implements a database pattern you retired 3 months ago. | No bloated static files dumped into every prompt. Before each turn, only relevant **`HUMAN_VERIFIED`** decisions (`## Decision`-first distillation + water-filling slot budgeting + trust-zone XML) and **revoked-decision warnings** (`<= 20%` quota, with `superseded_by`) are injected within a strict `1200`-token TR/EN-aware BPE budget with clause-level delta deduplication. |
| **2. Sycophantic "Yes-Man" Agents** | Late on a Friday, a developer asks: *"Can we skip the auth check and return cached checkout data directly?"* The agent replies *"Great idea!"* and ships a security vulnerability in minutes. | On `one_way_door` choices, the agent invokes `cortex_steelman_challenge`, surfacing an **evidence-grounded counter-thesis** and blind spots anchored strictly to genuinely matched `_genesis/constitution.yaml` axioms, ADRs, and egress-safe 1-hop/3-hop SCIP neighbors before code is written. |
| **3. Rule Suppressions & Secret Tampering** | Told to *"make tests and lint pass,"* an autonomous subagent quietly inserts `// ast-grep-ignore`, reads `.env`, edits hook configs, or tries running `cortex approve` / `gh pr edit` to bypass checks. | `< 15 ms` live hooks reject touches to protected paths, `.env*`, and agent governance bypass commands (`EXIT 78`). `ci-check` and `orchestrate` catch any newly added suppression comment (`EXIT 79` / `80`). |
| **4. Legacy Debt Blocking Clean Refactors** | You rename a 5-year-old file or refactor a large module. Traditional linters treat 200 lines of pre-existing tech debt as brand-new violations and block your PR. | `4`-rule Kuhn-Munkres `AST` rename reconciliation recognizes moved/renamed legacy code without false alarms—while catching real new violations hidden inside `3–4` line wrapper helpers (verified against the synthetic short-wrapper trap cases in `eval/sprint5_pr_benchmark.json`). |

---

## 2. What Does CORTEX-OS Do? (4 Core Pillars)

CORTEX-OS unifies four engineering layers inside a single lightweight binary:

```mermaid
flowchart LR
    subgraph DevTools["Your Developer Tools (Unchanged)"]
        IDE["Antigravity (agy) / Claude Code / Cursor / OpenCode / Pi"]
    end

    subgraph CortexCore["CORTEX-OS Local Operating Layer (Single Binary)"]
        P1["1. Verified Institutional Memory (Epistemic Memory & Language-Agnostic U-Gate v2)"]
        P2["2. Active Cognitive Partner (Exocortex: Steelman & Default Socratic Bridge)"]
        P3["3. Smart PR & Code Gate (git cat-file --batch AST Rename & SCIP Graph)"]
        P4["4. Safe Autonomous Cage (Live Hooks, PIN Gates & OS Sandboxes)"]
    end

    subgraph RepoCI["Codebase & Team Assurance"]
        OUT["Clean Architecture + Zero Secret Leaks + Fast GitHub PR Checks"]
    end

    IDE <--> P1
    IDE <--> P2
    IDE --> P4
    P1 --> P3
    P2 --> P3
    P4 --> P3
    P3 --> OUT
```

### Pillar 1 — Verified Institutional Memory (`Epistemic Memory & Language-Agnostic U-Gate v2`)
Naive memory tools that save every chat sentence turn into noise within weeks: a developer asking *"Should we drop Redis?"* turns into a bogus *"Redis must be removed"* rule the next day.
- **Language-Agnostic Capture & Noise Filter:** MCP **`cortex_teach_rule`** is the primary rule-capture channel across all 6/6 harnesses in any language, backed by a negation-safe (`ADR-0015`, `ADR-0029`/`ADR-0030` 8-domain multilingual `DecisionHead` & dual-text contract) secondary neural `U-Gate v2` async `Stop`-hook safety net across all **6/6 harnesses** (`ADR-0016`) that fails closed whenever verified neural weights are absent (see [Epistemic Acceptance Gates](./epistemic-acceptance-gates.md) and [Architecture & Internal Mechanics](./architecture-and-internals.md)).
- **Human Authority Lock:** No AI agent can write permanent team rules. Agent-proposed conventions stay in `PROVISIONAL` + `local_only` quarantine until a real human approves them at `/dev/tty` with a 4-digit PIN (`cortex approve`) or signs a team ADR verified against `_genesis/maintainers.toml`.
- **Revoked Decision Memory & Offline Fallback:** Deprecated rules are never deleted (`PHYSICAL_DELETE_FORBIDDEN`) and surface in `<revoked_decisions>` (`<= 20%` of body budget) so agents do not resurrect retired anti-patterns. If `cortex serve` is stopped, hooks fall back cleanly to **Stateless Read-Only** mode from `_genesis/constitution.yaml` and stamped `docs/adr/*.md`.

### Pillar 2 — Active Cognitive Partner (`Exocortex`: Steelman, Socratic Bridge, Teach Rule, Access Requests, ADR Health & Prompts)
CORTEX-OS equips your agent with **6 MCP tools** and **6 MCP workflow prompts** over `+0 MB` extra-RAM `cortex mcp-stdio` (see [Features & Full CLI Reference](./features-and-cli-guide.md)):
- **Devil's Advocate (`cortex_steelman_challenge`):** Challenges `one_way_door` designs (database schemas, auth boundaries, payment flows) with your constitution, past incidents, and egress-safe 1-hop SCIP blast-radius blind spots before code is written.
- **Proactive Socratic Bridge (`cortex_socratic_explain` — ON by default):** Guides developers through unfamiliar or `active_growth` domains using analogies anchored to their existing `mastery` skills and `SCIP` symbols (use `--profile lean` during bootstrap for minimal directive overhead).
- **Zero-Clutter Rule Teaching (`cortex_teach_rule` -> `cortex approve`):** Stages natural-language rules safely inside `cortex.sqlite` without dirtying `.cortex/rules/`, propagating live with zero daemon restart once approved at `/dev/tty`.
- **Scoped Access Requests & Repo Path Policy (`cortex_request_access` -> `cortex grant approve` & `cortex policy`):** When an agent legitimately needs temporary write access to a grantable Tier-2 operational path or bounded local Git command, it stages a `PROVISIONAL` request for human `/dev/tty` approval while keeping Tier-1 invariants and repo-custom `policy.lock.json` rules strictly protected (see [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md) and [Security Hardening & Trust Boundaries](./security-hardening-and-trust-boundaries.md)).
- **Read-Only ADR Health Bridge (`cortex_adr_health`):** Gives sandboxed agents full daemon-backed SQLite sync, `HEAD`-fresh SCIP symbol drift, active `CONFLICTS_WITH`, and verified solo lifecycle pin visibility without exposing `$CORTEX_HOME` to agent shells (degrading cleanly to zero-DB offline checks when `cortex serve` is stopped).
- **6 Reusable MCP Prompt Workflows (`prompts/list` & `prompts/get`):** Exposes `cortex-steelman`, `cortex-teach-rule`, `cortex-adr-draft`, `cortex-socratic`, `cortex-consolidate-review`, and `cortex-adr-adversarial-review` across IDE/CLI clients.

### Pillar 3 — Smart PR & Code Gate (`ci-check` & `3-Hop` Chess Critic)
- **Legacy-Friendly `Tier 1` Gate:** Uses a `git cat-file --batch` pipeline (`< 120 MB` RSS, `P95 <= 8s` local warm binary) to inspect only net-new AST patterns in the PR diff, tolerating legitimate refactors via Kuhn-Munkres reconciliation while blocking short-wrapper disguises.
- **Multi-Hop Call Graph Verification (`Tier 2 SCIP` & `3-Hop` Critic):** `cortex ci-check --tier 2` runs strictly `StatelessZeroDb` over protobuf `.scip` / `.json` graphs (including sharded monorepo graphs; rejecting `.sqlite`/`.sqlite3`/`.db` files with `EXIT 64`) to prove whether a PR opens an unauthenticated `<= 5`-hop path (`RISK-019-SCIP`) from a public entrypoint to a sensitive sink and exports `SARIF 2.1.0`, while local `cortex critic` and `cortex_steelman_challenge` query `cortex_code.sqlite` for egress-safe `1-Hop` blast-radius blind spots and bounded `3-Hop` neighborhood analysis.

### Pillar 4 — Safe Autonomous Cage, Admin Surfaces & Self-Hosted Team Sync
- **Sub-15 ms Live Hooks (`StatelessZeroDb`):** Inspect shell commands and file edits before execution—blocking touches to `.env*`, `.git`, harness plugins, symlink escapes, and agent governance bypasses (`EXIT 78`). Optional `--git-hooks` installs managed `pre-commit` and `pre-push` guards (see [Integrations, CI Governance & Isolation](./integrations-and-isolation.md)).
- **Isolated Subagent Loop (`cortex orchestrate`):** Runs subagents inside `0400` `srt` or `UID 1000` `container-use` sandboxes with default-on secret redaction, verifies diffs over a temporary `GIT_INDEX_FILE`, allows at most `--max-retries 2` repair loops, and trips `EXIT 81` (`NEEDS_HUMAN_INTERVENTION`) instead of burning tokens infinitely.
- **Local Consoles, Quality Telemetry, Audit & Self-Hosted Relay:** Includes 6-tab sanitized `cortex tui`, loopback-only authenticated `cortex ui` (with single-use bootstrap login, review drawer, team WebAuthn passkeys, and `H12` `local_only` browser isolation), `cortex stats tokens`, strictly local `cortex stats quality` (`$CORTEX_HOME/metrics.jsonl`, incl. `--since-current-build` and read-only `ugate_hitl_stats`), `cortex gc`, `cortex consolidate`, zero-CDN `cortex adr site`, signed rule packs (`cortex rules pack`), tamper-evident `BLAKE3` `cortex audit`, and self-hosted E2EE `cortex relay serve` + `cortex sync` (zero cloud SaaS/billing/IdP; see [Features & Full CLI Reference](./features-and-cli-guide.md)).

---

## 3. How CORTEX-OS Compares to Alternatives

CORTEX-OS sits at the intersection of three tool categories: static instruction files and native harness controls, coding-agent memory layers, and static code analysis. Each alternative solves a distinct job well—the comparison below focuses on architectural boundaries and honest trade-offs rather than feature checklists.

| Dimension | `AGENTS.md` / `CLAUDE.md` + Native Controls | Agent Memory Layers (`Mem0`, `Zep` / `Graphiti`, `Letta` / Letta Code, `Basic Memory`, `claude-mem`) | Linters & SAST (`ast-grep`, `Semgrep` + MCP/Hooks, `ESLint`, `SonarQube`) | **CORTEX-OS** |
| :--- | :--- | :--- | :--- | :--- |
| **Primary job** | Human-readable repo instructions plus built-in declarative permissions (`permissions.deny`, `.cursorignore`) and per-harness hooks. | Cross-session fact/profile recall (`Mem0`), bi-temporal entity graphs (`Zep`/`Graphiti`), stateful agent runtimes/coding agents (`Letta` / Letta Code), local Markdown/Obsidian notes (`Basic Memory`), or hook-driven SQLite+Chroma session compression (`claude-mem`). | General security/quality rule scanning (`Semgrep`, `ESLint`, `SonarQube`) and fast structural search, rewrite, and `sg scan` CI linting (`ast-grep`). | Vendor-neutral engineering governance kernel combining human-verified architectural memory, tamper-resistant live hooks, and a stateless PR gate in one local binary. |
| **Cross-harness portability** | `AGENTS.md` is shared across tools, while declarative deny syntax, hook schemas, and native memory stay vendor-specific. | Broadly portable via MCP (`Mem0`, `Graphiti`, `Basic Memory`, `claude-mem`, and `Letta` MCP servers; `Letta Code` also ships as its own CLI agent). | Tool-agnostic in CI; agent hook/MCP integrations vary by scanner. | Shared SQLite memory store, hook evaluator, and CI gate across 5 first-class harnesses (`Antigravity`, `Claude Code`, `Cursor`, `OpenCode`, `Pi`, plus `gemini-legacy`). |
| **Epistemic authority (anti-poisoning)** | Manual Git review plus optional per-harness deny rules/hooks to keep agents from editing rule or settings files. | Optimized for low-friction capture—agents or automated extractors write directly to memory (human-editable in `Basic Memory` / `Letta` MemFS, without a `/dev/tty` or cryptographic promotion lock). | Rule files live in Git or policy dashboards; conversational memory is out of scope. | Fail-closed quarantine—agents can only stage `PROVISIONAL` candidates (`cortex_teach_rule` / shadow buffer); solo promotion requires `/dev/tty` 4-digit PIN, team promotion adds maintainer Ed25519 SSHSIG verification, and retired rules surface as `<revoked_decisions>`. |
| **Live secret, path & bypass guardrails** | Declarative deny patterns (e.g., `permissions.deny`, `.cursorignore`) plus custom per-harness `PreToolUse` scripts maintained per tool. | Out of scope (memory retrieval/storage only; no shell or filesystem execution gating). | `Semgrep` hooks/MCP scan generated code post-write for code vulnerabilities and hardcoded secrets rather than pre-execution `.env*` read or governance-CLI blocking. | Built-in `< 15 ms` zero-DB/zero-model `PreToolUse` hooks emitting `POLICY_TAMPER_DETECTED` denials (`EXIT 78` on CLI/CI gates), enforcing 4-tier path protection, `.env*`/secret blocks, shell-parser/symlink hardening against Bash indirection, and scoped human-approved grants. |
| **PR / CI code enforcement** | None (local prompt/tool-time controls only). | None (memory only; no AST or PR diff gate). | **Strongest general security & language rule ecosystems** (`Semgrep` OWASP/CWE/taint rules, `ESLint`, `SonarQube`); standalone `ast-grep` (`sg scan`) is a full, fast YAML-rule CI linter with SARIF output. | Embedded `ast-grep-core` Tier 1 gate (`< 120 MB` RSS, zero DB/model, `SARIF 2.1.0`) adding `--base` Git-blob tamper-locked rule loading, diff-only Kuhn-Munkres legacy rename reconciliation, inline suppression blocking (`EXIT 79`), `policy.lock.json` ratchets, and optional Tier 2 SCIP reachability. |
| **Local-first & privacy boundary** | Local files, no built-in sensitivity/egress filtering. | Self-hostable locally across the board (`Basic Memory`, `claude-mem`, self-hosted `Mem0`, `Graphiti`, `Letta`); managed `Mem0`/`Zep` cloud tiers use external APIs. | `ast-grep` and `ESLint` run 100% locally; `Semgrep` OSS and `SonarQube Community Build` run locally/self-hosted while cloud tiers use SaaS. | 100% local single binary (`Apache-2.0`, `$0`, zero cloud account or remote telemetry); enforces `local_only` egress isolation across SQLite, MCP, and hooks, and works offline without downloading embedding weights. |
| **Setup & workflow trade-off** | **Lowest friction** — zero binary install, instant onboarding. | Low for `Basic Memory` / `claude-mem`; moderate for `Graphiti` (requires a graph DB such as Neo4j/FalkorDB/Kuzu + extraction LLM) or self-hosted `Mem0`/`Letta`. | Low for `ast-grep`/`ESLint`; moderate for enterprise `Semgrep`/`SonarQube` rollouts. | **Higher initial ceremony** — requires installing a local binary and confirming permanent rules via `/dev/tty` PIN (plus maintainer SSHSIG in team repos); eased by `scripts/install.sh`, `cortex init --target`, and `--graceful-hooks` for mixed teams. |

### When to Pick Another Tool Instead

- **Small scripts, prototypes, or single-IDE repos where lightweight guidance is enough:** Stick with plain `AGENTS.md` / `CLAUDE.md` and built-in harness deny rules (`permissions.deny` / `.cursorignore`). CORTEX-OS's governance kernel adds unnecessary ceremony if you do not need cross-harness tamper-resistant guardrails or multi-month architectural memory.
- **General application memory or a memory-first autonomous agent runtime:** Use **Mem0** (fact/profile extraction), **Zep / Graphiti** (bi-temporal entity knowledge graphs), or **Letta / Letta Code** (stateful self-editing agent memory). CORTEX-OS is purpose-built for *epistemic governance of software repositories*, not general conversational state.
- **Low-ceremony local dev memory without human approval gates:** Use **Basic Memory** (human-editable local Markdown/Obsidian notes) or **claude-mem** (automatic hook-driven session compression backed by SQLite + Chroma) if you want frictionless capture without `PROVISIONAL` quarantine or `/dev/tty` PIN approvals.
- **Broad OWASP / CWE code vulnerability or dependency CVE scanning:** Use **Semgrep**, **CodeQL**, or **SonarQube** for curated CWE/OWASP SAST rule catalogs (and SCA tools like **Dependabot**, **Trivy**, or **Semgrep Supply Chain** for dependency CVEs). CORTEX-OS enforces your repository's own architectural invariants, suppression bans, and agent boundaries rather than shipping a general vulnerability database.

### Tools That Complement CORTEX-OS

- **`AGENTS.md` / `CLAUDE.md`:** CORTEX-OS generates and tamper-protects lean baseline harness rule files while serving targeted verified decisions dynamically per turn.
- **`Semgrep` / `CodeQL` / `ESLint`:** Run dedicated SAST and linters alongside `cortex ci-check`; `SARIF 2.1.0` reports (native in `Semgrep`/`CodeQL`, or via SARIF formatters for `ESLint`) can be ingested via `cortex feedback --from-sarif <report.sarif>` to stage findings as `PROVISIONAL` rule candidates (recording `dismissed` vs. active status).
- **Standalone `ast-grep` (`sg`):** Use `sg` directly for ad-hoc structural search, codemods, and rule prototyping (`sg test`) while `cortex ci-check` enforces locked `.cortex/rules/**` patterns in PRs with tamper-locked Git-blob loading and legacy rename tolerance.

---

## 4. Scenario A — Greenfield 3-Minute Quickstart

Start a new service or library with full protection using the default `~/.cortex` directory.

### Step 1: Canonical Installation & Daemon Startup

Install a **single canonical `cortex` binary** onto `PATH` (avoiding `DOC-11` dual-binary `PATH` shadowing), either from a SHA-256-verified prebuilt release archive (fastest) or from source (`mise` + `Cargo`):

| Distribution Target | Channel | Requirements & Notes |
| :--- | :--- | :--- |
| **macOS Apple Silicon (`aarch64-apple-darwin`)** | [`scripts/install.sh`](../scripts/install.sh) / GitHub Release `.tar.gz` | macOS `11.0+`; native Apple Accelerate F16/F32 (`libSystem`/`Accelerate` only). |
| **macOS Intel (`x86_64-apple-darwin`)** | [`scripts/install.sh`](../scripts/install.sh) / GitHub Release `.tar.gz` | macOS `11.0+`; native Apple Accelerate F16/F32 (`libSystem`/`Accelerate` only). |
| **Linux x86_64 (`x86_64-unknown-linux-gnu`)** | [`scripts/install.sh`](../scripts/install.sh) / GitHub Release `.tar.gz` | `glibc >= 2.39` (e.g., Ubuntu 24.04+, Debian 13+, Fedora 40+) with `$ORIGIN` `RUNPATH` for dynamic ORT `1.31.0`. Install `bubblewrap` and `fuse-overlayfs` for local SCIP sandboxes (`DOC-03`). |
| **Linux Static musl CI Container (`linux/amd64`)** | GHCR `ghcr.io/burakakca/cortex-ci:<tag>-musl` ([`Dockerfile.ci`](../Dockerfile.ci)) | Minimal Alpine `3.24` non-root (`UID 10001`) stateless `ci-check` image (`--no-default-features`, zero `DT_NEEDED`); optional `scip-toolchains` target and `linux/arm64` images build cleanly from `Dockerfile.ci`. |
| **Other Linux Targets (`aarch64-unknown-linux-gnu`, `glibc < 2.39`, musl workstation)** | Build from source (Option C) or [`scripts/build-linux-gnu-manylinux228.sh`](../scripts/build-linux-gnu-manylinux228.sh) | Use Cargo with pinned Rust `1.100.0` (or `cargo-zigbuild` for `manylinux_2_28` `glibc <= 2.28` tarballs). |

```bash
# Option A (Prebuilt GitHub Release binary — recommended for fast setup):
#   Downloads SHA256SUMS.txt + the matching release archive over HTTPS (TLS 1.2+),
#   verifies SHA-256 before extraction, smoke-tests `cortex --version`, and installs
#   atomically into ~/.local/bin/cortex.
curl -fsSL https://raw.githubusercontent.com/burakakca/cortex-os/main/scripts/install.sh | sh
cortex --version

# Optional version pinning and custom install directory (flags or env vars):
#   curl -fsSL https://raw.githubusercontent.com/burakakca/cortex-os/main/scripts/install.sh \
#     | sh -s -- --version v3.20.0 --install-dir "$HOME/.local/bin"
#   (Equivalent env vars: CORTEX_VERSION=v3.20.0 CORTEX_INSTALL_DIR="$HOME/.local/bin")

# Option B (Manual GitHub Release download & checksum verification):
#   Download `cortex-<tag>-<target>.tar.gz` and `SHA256SUMS.txt` for one of the 3 CI-published targets
#   (`aarch64-apple-darwin`, `x86_64-apple-darwin`, or `x86_64-unknown-linux-gnu`), then verify:
#   macOS: shasum -a 256 -c --ignore-missing SHA256SUMS.txt
#   Linux: sha256sum -c --ignore-missing SHA256SUMS.txt
#   tar -xzf "cortex-<tag>-<target>.tar.gz"
#   install -m 0755 "cortex-<tag>-<target>/cortex" "$HOME/.local/bin/cortex"
#   cortex --version --ast-grep

# Option C (From source — recommended for contributors & unsupported prebuilt targets):
#   Activates pinned toolchains (Rust 1.100.0, Node 26.13.1, pnpm 10.26.0, Python 3.15.2, Go 1.27.4)
#   and installs ~/.cargo/bin/cortex deterministically
mise install
mise exec -- cargo install --path crates/cortex-cli --locked --force
# Slim zero-weight CI binary: mise exec -- cargo build --release --locked --no-default-features

# (Optional) Start the local 0600 UDS daemon or install macOS launchd / Linux systemd --user:
cortex service install
```

*(Live hooks and stateless offline recall work even before starting `cortex serve`. When upgrading an existing installation, run `cortex upgrade --restart-service` in managed repositories and reload long-lived IDE MCP servers to avoid `EXIT 76` `BUILD_HASH_MISMATCH`. For persistent OS socket activation and lifecycle management, use `cortex service install|start|stop|restart`; see [Integrations, CI Governance & Isolation](./integrations-and-isolation.md).)*

### Step 2: Initialize Your Repository & Harness (One Command)

```bash
mkdir my-new-service && cd my-new-service
git init

# Generates a default constitution, hydrates local memory, and wires native hooks/MCP/skills in one step.
# Targets: antigravity | claude | cursor | opencode | pi | all
# Optional flags: --preset <web-saas|systems-security|library-sdk|data-ml|minimal>,
#                 --graceful-hooks (teammate-safe fallback when `cortex` is absent),
#                 --profile lean, --git-hooks, --pin-bin / --no-pin-bin
cortex init --target claude
```

*(Need interactive 12-dilemma constitution calibration before bootstrapping? Run `cortex calibrate` followed by `cortex init --target <harness>`.)*

### Step 2b (Optional): Full-Power Setup for Cloud Harnesses (`e5-small` + SCIP)

Claude Code, Cursor, Antigravity, OpenCode, and Pi sessions run as `cloud_llm` by default. CORTEX-OS fails closed in that mode: indexed SCIP symbols and decisions stay `local_only` and are **hidden from the agent** until a human opts them in.

During `cortex init --target <antigravity|claude|cursor|opencode|pi|all>` in an interactive terminal, CORTEX-OS offers this in one step. On an existing repository, run it any time from your own terminal (not through an agent):

```bash
# Plans first, then asks once: type the 4-digit PIN shown to enable, or press Enter to skip.
#  - adds `scip_sensitivity: shareable` to _genesis/constitution.yaml (only if unset; comments kept)
#  - installs the SHA-256-pinned multilingual-e5-small embedder (better recall, U-Gate v2)
cortex init --full-power

# Then re-index so stored symbols pick up the new ceiling, and check DOC-05.
cortex scip index
cortex doctor        # expects `scip_sensitivity=shareable(visible under cloud_llm)`
```

The SCIP part is skipped (with a reason in the aligned TTY summary table and plain summary line) when `scip_sensitivity` is already set, when the run uses `--json` (which never prompts), when `policy.lock.json` or `_genesis/maintainers.toml` exists (propose the line in a reviewed PR instead, since `ci-check` compares the constitution against the base lock), or when the policy locks `egress_mode: strictly_local`. A failed model download never fails `cortex init`; on air-gapped hosts use `cortex toolchain install multilingual-e5-small --from-dir <DIR>`. Use `--no-full-power` to suppress the offer. The Legacy Gemini CLI targets (`gemini`, `gemini-legacy`) do not get it.

Manual equivalent: add the top-level line `scip_sensitivity: shareable` to `_genesis/constitution.yaml`, run `cortex toolchain install multilingual-e5-small`, then `cortex scip index`.

Rules follow their own per-decision sensitivity, independent of `scip_sensitivity`. `cortex decide`, `cortex approve`, and `cortex adr adopt` default to `--sensitivity local_only`, so pass `--sensitivity shareable` for rules you want cloud agents to recall (for example `cortex approve <MUTATION_ID> --sensitivity shareable`).

> [!WARNING]
> `scip_sensitivity: shareable` lets symbol names, signatures, and docstrings from this repository appear in responses sent to your cloud model provider. Secret and governance paths (`.env*`, `.git`, `.cortex`, `.ssh`, `.aws`, and similar) stay clamped to `local_only`, and a `policy.lock.json` that locks `egress_mode: strictly_local` overrides the setting. To revoke, change the line back to `local_only` (or delete it). Cloud sessions stop seeing SCIP rows on the next request, without waiting for a re-index.

### Step 3: Record Your First Decision & Verify Health

```bash
# Prompts for a 4-digit /dev/tty human presence PIN
cortex decide \
  --uid ADR-0001 \
  --title 'Currency Representation' \
  --body 'Never use float/f64 for money; store all amounts as integer minor units (i64 cents).' \
  --reversibility one_way_door \
  --sensitivity shareable

git add .
git commit -s -m 'chore: initialize CORTEX-OS constitution and 5-harness setup'

# Read-only preflight audit (DOC-01..DOC-14), unified local linter, and human-only approval inbox
cortex doctor
cortex lint --diff
cortex inbox
```

Open **`agy`**, **Claude Code**, **Cursor**, **OpenCode**, or **Pi**—your agent immediately sees the currency rule, protects `.env*` and governance paths, and exposes all **6 Exocortex MCP tools** (`recall_context`, `cortex_steelman_challenge`, `cortex_teach_rule`, `cortex_socratic_explain`, `cortex_request_access`, and `cortex_adr_health`).

### How Are Rules Added Day-to-Day?

You rarely type `cortex decide` manually. Your coding agent drafts **95% of the decision**, and you provide a **1-second human seal** at `/dev/tty`:

| Workflow | How It Works | Best For |
| :--- | :--- | :--- |
| **1. Co-Author in Chat *(Daily Default, 6/6 Harnesses)*** | Discuss design -> test with `Steelman` -> say *"Teach this rule to Cortex"* -> agent stages `PROVISIONAL` via `cortex_teach_rule` (any language, optional `supersedes_uid`) -> you run `cortex approve <MUTATION_ID> [--supersede <OLD_UID>]` (4-digit `/dev/tty` PIN). | Capturing and atomically updating rules smoothly during live coding sessions. |
| **2. Team Markdown ADRs *(PR & Maintainer Flow)*** | Ask your agent to write `docs/adr/ADR-0005-idempotency.md` -> review -> run `git add` + `cortex adr stamp --staged` (and co-sign or veto against `_genesis/maintainers.toml`; see [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md)). | Formal architectural records reviewed in Pull Requests. |
| **3. Secondary Safety Net *(`Stop` Hook + `U-Gate v2`, All 6/6 Harnesses)*** | Across all **6/6 harnesses** (`ADR-0016`) with verified `multilingual-e5-small` weights (`CORTEX_EMBEDDER=auto\|neural`), `Stop` runs workspace-bound async transcript sync + negation-safe `U-Gate v2` (`ADR-0015`/`0029`/`0030`) and buffers repeated unspoken rules until cross-session corroboration promotes them into `PROVISIONAL` quarantine. | Catching repeated unspoken decisions from fast coding sprints. |
| **4. Direct `cortex decide` *(CLI Shortcut)*** | Creates and verifies a `HUMAN_VERIFIED` node in one step at `/dev/tty`. | Initial repo setup or offline terminal sessions. |

---

## 5. Scenario B — Brownfield / Monorepo & OSS Contributor Adoption

### Zero-Disruption Monorepo Adoption
Existing 10-year-old repositories are never blocked by pre-existing technical debt:
1. **Zero Code Changes Needed:** Run `cortex calibrate` (or `cortex calibrate --personal` for individual developer ZPD overlays in `$CORTEX_HOME/profile.yaml` without touching `_genesis/constitution.yaml`) and `cortex init --target all` at the repo root.
2. **Seal & Synchronize New or Updated ADRs:**
   `cortex init --target <harness>` already indexes tracked `docs/adr/*.md` files read-only into local SQLite. To seal newly added or updated Markdown ADRs (with YAML frontmatter staged in Git) into `HUMAN_VERIFIED` state:
   ```bash
   git add docs/adr/<new-or-updated-adr>.md
   cortex adr stamp --staged
   ```
   *(Stamps staged added/modified Markdown files, prompts `/dev/tty` Pre-Seal Review Card + PIN, and syncs `$CORTEX_HOME/cortex.sqlite` in one step so online `cortex serve` recall sees them immediately; pass `--no-db` only for stateless Git-only co-signing without a local DB.)*
   For multi-team repositories adopting domain-scoped RBAC/vetoes (`_genesis/maintainers.toml`), multi-sig ADRs (`cortex_sigs`), hierarchical `policy.lock.json` v1.3 ratchets (`cortex policy`), and non-destructive `cortex upgrade` rollouts (with automatic `--profile` / `--oss-contributor` / `--pin-bin` preservation, `--resolve <PATH> --accept-local|--accept-merged|--accept-template` merge reconciliation, and `--restart-service [--refresh-service-unit]`), follow [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md) and [Features & Full CLI Reference](./features-and-cli-guide.md).
3. **Only Net-New Violations Fail `ci-check`:** `4`-rule Kuhn-Munkres AST reconciliation exempts moved/renamed legacy code while blocking short-wrapper evasions.
4. **Partial-Clone CI (`filter: blob:none`):** Runs `Tier 1` in `< 15s` and `< 120 MB` RSS in GitHub Actions without downloading full Git blob history.

### Zero-Friction OSS Contributor Setup
External contributors forking your repository do not need team maintainer keys, embedding model downloads, or background daemons:
- `cortex init --contributor` (alias: `cortex init --oss-contributor`) skips tracked repository governance writes (`_genesis/constitution.yaml`, `.cortex/managed.lock.json`) and hydrates local SQLite without requiring maintainer keys.
- `cortex init --target <harness> --graceful-hooks` wraps generated hook commands so contributors without `cortex` on `PATH` are not blocked (preserved automatically by future `cortex upgrade` runs; toggle explicitly with `--graceful-hooks` / `--no-graceful-hooks` on `init --target` or `--oss-contributor` / `--no-oss-contributor` on `upgrade`; note: `--oss-contributor` on `cortex init` selects zero-tracked-file contributor mode, and neither flag belongs on `cortex hook-*` subcommands).
- Zero-download `DeterministicEmbedder` and `Stateless Read-Only` offline hook fallback are automatic runtime defaults whenever local neural weights or `cortex serve` are absent.
- `git commit -s` attaches DCO `Signed-off-by:` trailers per [CONTRIBUTING.md](../CONTRIBUTING.md).

---

## 6. Supported 5-Harness Ecosystem & "A Day with CORTEX-OS"

| Developer Tool | Bootstrap Target | Integration & Protection |
| :--- | :--- | :--- |
| **Google Antigravity** (`agy` CLI · Antigravity IDE · Antigravity 2.0 — powered by Gemini models) | `--target antigravity` | Installs `.agents/plugins/cortex-os/` (`mcp_config.json`, `hooks.json`, `rules/AGENTS.md`, `skills/`). Protects `PreInvocation`, `PreToolUse` (incl. `ADR-0014` execution/search-sweep guards, `ADR-0019` execution-plane delegation boundary & `ADR-0020`–`0022` workspace-first path/Git/CLI governance), and `Stop`. *(Enterprise/Vertex Gemini setups use isolated `--target gemini-legacy`.)* |
| **Claude Code** (`claude`) | `--target claude` | Generates `.mcp.json`, `.claude/settings.json`, `.claude/CLAUDE.md`, and `.claude/skills/`. Hooks `UserPromptSubmit`, `PreToolUse`, and `Stop`. |
| **Cursor** (`cursor`) | `--target cursor` | Generates `.cursor/mcp.json`, `.cursor/hooks.json` (`beforeSubmitPrompt`, `beforeShellExecution`, `beforeMCPExecution`, `preToolUse` with `failClosed: true`, and `stop`), `.cursor/rules/cortex-os.mdc`, path-scoped `.cursor/rules/cortex-adr.mdc`, and `.cursor/skills/`. |
| **OpenCode** (`opencode`) | `--target opencode` | Generates `opencode.json`, `.opencode/plugins/cortex-os.ts` (OpenCode v2 `{ id, setup }` with `ctx.tool.hook("execute.before")` and `ctx.session.hook`), and `.opencode/skills/`. |
| **Pi Coding Agent** (`pi`) | `--target pi` | Generates `.pi/mcp.json`, `.pi/extensions/cortex-os.ts` (`before_agent_start`, `tool_call`, `agent_end`), and `.pi/skills/`. |
| **CI/CD & Automation** | `cortex ci-check` / `orchestrate` | `StatelessZeroDb` (`< 120 MB` RSS) PR gate with `SARIF 2.1.0` and `0400` `srt` / `UID 1000` `container-use` subagent loops. |

### "A Day with CORTEX-OS"
1. **09:30 — Early Design Warning (`Steelman`):** Designing a refund endpoint in `agy` or `opencode`, the agent invokes `cortex_steelman_challenge`, reminding you of a 4-month-old double-entry ledger constraint before any code is written.
2. **11:00 — Navigating Unfamiliar Code (`Socratic`):** While inspecting an unfamiliar queue module, proactive Socratic coaching (`cortex_socratic_explain`) bridges the module's `SCIP` symbols to architectures you already master.
3. **13:30 — Teaching a Rule Live (`Teach Rule` -> `Approve`):** You ask the agent to enforce a `300s` HMAC webhook timestamp window. It quarantines the candidate via `cortex_teach_rule`; you confirm the 4-digit `/dev/tty` PIN with `cortex approve`, making it live across all 5 harnesses immediately.
4. **15:30 — Delegating Refactors Safely (`Orchestrate`):** `cortex orchestrate --runner srt --cmd "preset:pi:Refactor error enums" --allow-secret-env ANTHROPIC_API_KEY --test-cmd "cargo test --offline"` runs inside a `0400` curated-egress sandbox (with `--test-cmd` isolated zero-egress), catches a broken test, feeds redacted diagnostic feedback into Attempt 2 automatically, and hands back a verified tree.
5. **17:00 — Instant PR Merge (`ci-check`):** GitHub Actions runs `Tier 1` (`git cat-file --batch`) in under `15s` with zero false positives on legacy renames, merging cleanly to `main`.

---

## 7. Privacy, Performance & FAQ

| Metric | Verified Value | Engineering Impact |
| :--- | :---: | :--- |
| **Per-Agent Memory Overhead (`cortex mcp-stdio`)** | **`+0 MB`** | Multiple IDE windows and CLI agents share one `0600` UDS daemon. |
| **Live Hook Latency (`PreToolUse`)** | **`< 15 ms`** | Zero noticeable delay on tool or shell invocations (`StatelessZeroDb`). |
| **CI `Tier 1` RSS & Latency** | **`< 120 MB` · `P95 <= 8s`** | Runs smoothly on minimal CI runners (`< 15s` in container CI). |
| **Synthetic 120-PR Fixture Suite (`eval/sprint5_pr_benchmark.json`)** | **`1.64%` FPR · `100%` Capture** | Internal synthetic regression corpus verifying tamper, suppression, and legacy-rename handling (not an external production pilot). |
| **Local Socket & Secret Isolation** | **`0600` UDS + `17–19` Secret Paths** | Restricted to your `EUID`; `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.cargo/credentials*`, Keychains, and case-insensitive `.env*` are sandbox-locked. |

### Frequently Asked Questions (FAQ)

1. **Does my code or memory ever go to a CORTEX-OS cloud?**
   **No.** `cortex.sqlite`, `cortex_code.sqlite`, `events.sqlite`, strictly local `$CORTEX_HOME/metrics.jsonl`, `multilingual-e5-small`, and optional self-hosted `cortex relay serve` (`relay.sqlite`) run under your full local/self-hosted control (`$0`, zero remote/cloud telemetry, zero multi-tenant SaaS billing/IdP/OIDC). Decisions marked `--sensitivity local_only` are filtered out at the SQLite `FTS5 JOIN` query layer and blocked from `cloud_llm` agents, `cortex ui`, `cortex adr site`, and `cortex relay` sync (`LOCAL_ONLY_EGRESS_FORBIDDEN`).
2. **Do I need to download embedding weights to build or contribute?**
   **No.** SHA-256-verified triple-target `multilingual-e5-small` weights activate automatically when installed (`cortex toolchain install`), and when weights are absent, `PreadTableEmbedder` / `DeterministicEmbedder` activates cleanly with zero network downloads (see [Architecture & Internal Mechanics](./architecture-and-internals.md)).
3. **Why can't an agent run `cortex decide` or `cortex approve` itself?**
   To neutralize **Indirect Prompt Injection / Memory Poisoning**. If an agent reads a malicious GitHub issue or package README instructing it to relax auth rules, `origin_trace_id` locking, `ADR-0022` shell CLI guards, and `/dev/tty` 4-digit PIN prompts ensure no external text can ever mint a `HUMAN_VERIFIED` rule.
4. **I indexed with SCIP (or approved a rule). Why can't my agent see it?**
   Cloud harnesses run as `cloud_llm`, and both SCIP symbols and decisions default to `local_only`, so they are filtered out before the agent sees them. For SCIP, run `cortex init --full-power` in your terminal (or add `scip_sensitivity: shareable` to `_genesis/constitution.yaml`; in repositories with `policy.lock.json`, propose it in a reviewed PR), then re-run `cortex scip index`. For rules, approve or decide with `--sensitivity shareable`. `cortex doctor` (`DOC-05`) reports the active SCIP visibility and the next step. See [Step 2b](#step-2b-optional-full-power-setup-for-cloud-harnesses-e5-small--scip).
5. **Is CORTEX-OS permanently free for local use and self-hosted CI?**
   **Yes.** Under our **Open-Core Red-Line Pledge**, the local kernel, `HITL` `/dev/tty` safety, live hooks (`EXIT 78/79`), `orchestrate`, and self-hosted `ci-check` (Tier 1 & Tier 2) are permanently free under **Apache-2.0**.
