# CORTEX-OS: Institutional Memory, Cognitive Partner, and Deterministic Guardrails for AI Coding Agents

**Turn forgetful, sycophantic, rule-bending AI coding agents into disciplined principal engineers that remember your architecture, challenge risky decisions with evidence, and protect your codebase.**

- **Version & Schema SSOT:** See [Versioning & Release Architecture](./versioning-and-release-architecture.md#2-two-axis-versioning-single-source-of-truth).
- **License & Footprint:** `Apache-2.0` · 100% local, single-binary Rust tool (no cloud account, no remote telemetry)
- **Supported AI Coding Tools:** Google Antigravity (`agy`) · Claude Code · Cursor · OpenCode · Pi Coding Agent · GitHub Actions CI/CD *(plus isolated `--target gemini-legacy` for enterprise/Vertex setups)*
- **Quick Navigation:** [Home (`README.md`)](../README.md) · [How CORTEX-OS Works](./how-cortex-os-works.md) · [Everyday Workflows](./everyday-workflows.md) · [Docs Index](./README.md) · [CLI Reference](./features-and-cli-guide.md) · [Hands-On Demo](./antigravity-demo-reproduction-guide.md)

> [!NOTE]
> **Want the 5-minute conceptual tour first?** Read [How CORTEX-OS Works](./how-cortex-os-works.md) (mental model, what lives in Git vs. `~/.cortex/`, why PIN approval exists, and plain-English glossary).

---

## 1. CORTEX-OS in 30 Seconds

AI coding agents (`agy`, Claude Code, Cursor, OpenCode, Pi) have multiplied code generation speed by **10x**. Yet as teams grow and codebases span months or years, every engineering organization hits the same three walls: **agents suffer from context amnesia, ignore architectural decisions, and bend rules to make tests pass.**

**CORTEX-OS** is a local, zero-bloat, single-binary operating layer that sits beneath your existing editors and agents—giving them **verified institutional memory**, **evidence-backed architectural challenges**, and **unbypassable engineering guardrails** without changing your editor, model provider, or cloud footprint.

> [!TIP]
> **Keep Your Editor, Upgrade Your Agent:** CORTEX-OS is not another IDE or chatbot. One developer on your team can use **Google Antigravity (`agy`)**, another **Claude Code**, another **Cursor**, **OpenCode**, or **Pi Coding Agent**—CORTEX-OS unifies them all around one shared institutional memory and one deterministic safety boundary.

### Before vs. After: 4 Daily Engineering Crises

| Daily Crisis | Without CORTEX-OS (Typical Agent Workflow) | With CORTEX-OS (Deterministic Engineering) |
| :--- | :--- | :--- |
| **1. Context Amnesia & Bloated Rule Files** | After every bug, the team appends lines to `AGENTS.md` or `CLAUDE.md`. Once the file swells, the agent runs `/compact`, forgets half the rules, and re-implements a database pattern you retired 3 months ago. | No bloated static files dumped into every prompt. Before each turn, only relevant human-verified decisions and retired-pattern warnings (`superseded_by`) are injected within a strict token budget and deduplicated across turns (see [Architecture & Internal Mechanics](./architecture-and-internals.md)). |
| **2. Sycophantic "Yes-Man" Agents** | Late on a Friday, a developer asks: *"Can we skip the auth check and return cached checkout data directly?"* The agent replies *"Great idea!"* and ships a security vulnerability in minutes. | Before irreversible architecture, schema, or auth changes, the agent invokes `cortex_steelman_challenge`, surfacing an **evidence-grounded counter-thesis** and blind spots anchored to matched constitutional axioms, ADRs, previously rejected alternatives, and affected code symbols before code is written. |
| **3. Rule Suppressions & Secret Tampering** | Told to *"make tests and lint pass,"* an autonomous subagent quietly inserts `// ast-grep-ignore`, reads `.env`, edits hook configs, or tries running `cortex approve` / `gh pr edit` to bypass checks. | `< 15 ms` live hooks block touches to protected paths, `.env*`, and agent governance bypass commands before execution. `cortex ci-check` and `cortex orchestrate` reject any net-new inline suppression comment. |
| **4. Legacy Debt Blocking Clean Refactors** | You rename a 5-year-old file or refactor a large module. Traditional linters treat 200 lines of pre-existing tech debt as brand-new violations and block your PR. | Diff-aware AST rename matching recognizes moved or renamed legacy code without false alarms—while catching real new violations hidden inside small wrapper helpers (see [Architecture & Internal Mechanics](./architecture-and-internals.md)). |

---

## 2. What Does CORTEX-OS Do? (4 Core Pillars)

CORTEX-OS unifies four engineering layers inside a single lightweight binary:

```mermaid
flowchart LR
    subgraph DevTools["Your Developer Tools (Unchanged)"]
        IDE["Antigravity (agy) / Claude Code / Cursor / OpenCode / Pi"]
    end

    subgraph CortexCore["CORTEX-OS Local Operating Layer (Single Binary)"]
        P1["1. Verified Institutional Memory (Human-Approved Decisions & Revoked Warnings)"]
        P2["2. Active Cognitive Partner (Steelman, Socratic Bridge & ADR Health)"]
        P3["3. Executable ADRs & Stateless PR Gate (enforces:, AST Rename & SCIP Graph)"]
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

### Pillar 1 — Verified Institutional Memory
Naive memory tools that save every chat sentence turn into noise within weeks: a developer asking *"Should we drop Redis?"* turns into a bogus *"Redis must be removed"* rule the next day.
- **Language-Agnostic Capture & Noise Filter:** MCP **`cortex_teach_rule`** is the primary rule-capture channel across all supported harnesses in any language, backed by an optional negation-safe neural safety net on `Stop` hooks that requires verified local weights and cross-session corroboration before staging anything (see [Epistemic Acceptance Gates](./epistemic-acceptance-gates.md) and [Architecture & Internal Mechanics](./architecture-and-internals.md)).
- **Human Authority Lock:** No AI agent can write permanent team rules. Agent-proposed conventions stay quarantined in `PROVISIONAL` (`local_only`) state until a human approves them at the terminal with a 4-digit PIN (`cortex approve`) or signs a team ADR verified against `_genesis/maintainers.toml`.
- **Revoked Decision Memory & Offline Fallback:** Deprecated rules are never physically deleted and continue surfacing as retired-pattern warnings so agents do not resurrect anti-patterns. If `cortex serve` is stopped, hooks fall back cleanly to stateless read-only mode using `_genesis/constitution.yaml` and stamped `docs/adr/*.md`.

### Pillar 2 — Active Cognitive Partner (Steelman, Socratic Bridge, Teach Rule, Access Requests, ADR Health & Prompts)
CORTEX-OS equips your agent with **6 MCP tools** and **6 reusable MCP workflow prompts** over a `+0 MB` extra-RAM `cortex mcp-stdio` bridge (see [Features & Full CLI Reference](./features-and-cli-guide.md)):
- **Devil's Advocate (`cortex_steelman_challenge`):** Challenges irreversible designs (database schemas, auth boundaries, payment flows) with your constitution, active ADRs, previously rejected options, and egress-safe code-graph blast-radius blind spots before code is written.
- **Proactive Socratic Bridge (`cortex_socratic_explain` — ON by default):** Guides developers through unfamiliar domains using analogies anchored to their existing skills and indexed code symbols (pass `--profile lean` during `cortex init` for minimal directive overhead).
- **Zero-Clutter Rule Teaching (`cortex_teach_rule` -> `cortex approve`):** Stages natural-language rules safely inside local SQLite without dirtying `.cortex/rules/`, propagating live with zero daemon restart once approved in your terminal.
- **Scoped Access Requests & Repo Path Policy (`cortex_request_access` -> `cortex grant approve` & `cortex policy`):** When an agent legitimately needs temporary write access to a grantable operational path or bounded local Git command, it stages a request for human terminal approval while keeping core invariants and custom `policy.lock.json` rules protected (see [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md) and [Security Hardening & Trust Boundaries](./security-hardening-and-trust-boundaries.md)).
- **Read-Only ADR Health Bridge (`cortex_adr_health`):** Gives sandboxed agents full daemon-backed SQLite sync, `HEAD`-fresh SCIP symbol drift, active conflict checks, enforcement badges, and verified lifecycle visibility without exposing `$CORTEX_HOME` to agent shells (degrading cleanly to zero-DB offline checks when `cortex serve` is stopped).
- **6 Reusable MCP Prompt Workflows (`prompts/list` & `prompts/get`):** Exposes `cortex-steelman`, `cortex-teach-rule`, `cortex-adr-draft`, `cortex-socratic`, `cortex-consolidate-review`, and `cortex-adr-adversarial-review` across IDE/CLI clients.

### Pillar 3 — Executable ADRs & Smart PR Gate (`enforces:`, `adr site` & `ci-check`)
- **Executable ADR Linkage (`enforces:`):** Declare `enforces: [ADR-UID]` in `.cortex/rules/*.yml` to bind AST and SCIP rules directly to their governing ADRs. Enforced ADRs show **`Enforced in CI`** or **`Advisory`** badges in `cortex adr site`, `cortex adr health`, and `cortex ui` (with rule links visible in both `cortex ui` and `cortex tui`), and `cortex ci-check` attributes every PR violation to its governing ADR in terminal logs and `SARIF 2.1.0` reports.
- **Legacy-Friendly `Tier 1` Gate:** Uses a streaming `git cat-file --batch` pipeline (`< 120 MB` RSS, `P95 <= 8s` local warm binary) to inspect only net-new AST patterns in the PR diff, tolerating legitimate refactors via diff-aware rename matching while blocking short-wrapper disguises and inline suppression comments.
- **Multi-Hop Call Graph Verification (`Tier 2 SCIP` & `cortex critic`):** `cortex ci-check --tier 2` runs zero-DB over protobuf `.scip` / `.json` graphs (including sharded monorepo graphs) to prove whether a PR opens an unauthenticated multi-hop path from a public entrypoint to a sensitive sink and exports `SARIF 2.1.0`, while local `cortex critic` and `cortex_steelman_challenge` query `cortex_code.sqlite` for egress-safe neighborhood analysis.

### Pillar 4 — Safe Autonomous Cage, Admin Surfaces & Self-Hosted Team Sync
- **Sub-15 ms Live Hooks (Zero DB / Zero Model):** Inspect shell commands and file edits before execution—blocking touches to `.env*`, `.git`, harness plugins, symlink escapes, and agent governance bypasses. Optional `--git-hooks` installs managed `pre-commit` and `pre-push` guards (see [Integrations, CI Governance & Isolation](./integrations-and-isolation.md)).
- **Isolated Subagent Loop (`cortex orchestrate`):** Runs subagents inside OS sandboxes (`srt` or `container-use`) with default-on secret redaction, verifies diffs against a clean temporary index, allows at most `--max-retries 2` repair loops, and stops cleanly for human intervention instead of burning tokens infinitely.
- **Local Consoles, Quality Telemetry, Audit & Self-Hosted Relay:** Includes a 6-tab sanitized `cortex tui`, loopback-only authenticated `cortex ui` (with single-use bootstrap login, review drawer, enforcement badges, team WebAuthn passkeys, and fail-closed `local_only` browser isolation), `cortex stats tokens`, strictly local `cortex stats quality`, `cortex gc`, `cortex consolidate`, zero-CDN `cortex adr site`, signed rule packs (`cortex rules pack`), tamper-evident `BLAKE3` `cortex audit`, and self-hosted encrypted `cortex relay serve` + `cortex sync` (zero cloud SaaS/billing/IdP; see [Features & Full CLI Reference](./features-and-cli-guide.md)).

---

## 3. How CORTEX-OS Compares to Alternatives

CORTEX-OS sits at the intersection of three tool categories: static instruction files and native harness controls, coding-agent memory layers, and static code analysis. Each alternative solves a distinct job well—the comparison below focuses on architectural boundaries and honest trade-offs rather than feature checklists.

| Dimension | `AGENTS.md` / `CLAUDE.md` + Native Controls | Agent Memory Layers (`Mem0`, `Zep` / `Graphiti`, `Letta` / Letta Code, `Basic Memory`, `claude-mem`) | Linters & SAST (`ast-grep`, `Semgrep` + MCP/Hooks, `ESLint`, `SonarQube`) | **CORTEX-OS** |
| :--- | :--- | :--- | :--- | :--- |
| **Primary job** | Human-readable repo instructions plus built-in declarative permissions (`permissions.deny`, `.cursorignore`) and per-harness hooks. | Cross-session fact/profile recall (`Mem0`), bi-temporal entity graphs (`Zep`/`Graphiti`), stateful agent runtimes/coding agents (`Letta` / Letta Code), local Markdown/Obsidian notes (`Basic Memory`), or hook-driven SQLite+Chroma session compression (`claude-mem`). | General security/quality rule scanning (`Semgrep`, `ESLint`, `SonarQube`) and fast structural search, rewrite, and `sg scan` CI linting (`ast-grep`). | Vendor-neutral engineering governance kernel combining human-verified architectural memory, tamper-resistant live hooks, and a stateless PR gate in one local binary. |
| **Cross-harness portability** | `AGENTS.md` is shared across tools, while declarative deny syntax, hook schemas, and native memory stay vendor-specific. | Broadly portable via MCP (`Mem0`, `Graphiti`, `Basic Memory`, `claude-mem`, and `Letta` MCP servers; `Letta Code` also ships as its own CLI agent). | Tool-agnostic in CI; agent hook/MCP integrations vary by scanner. | Shared SQLite memory store, hook evaluator, and CI gate across 5 first-class harnesses (`Antigravity`, `Claude Code`, `Cursor`, `OpenCode`, `Pi`, plus `gemini-legacy`). |
| **Epistemic authority (anti-poisoning)** | Manual Git review plus optional per-harness deny rules/hooks to keep agents from editing rule or settings files. | Optimized for low-friction capture—agents or automated extractors write directly to memory (human-editable in `Basic Memory` / `Letta` MemFS, without a `/dev/tty` or cryptographic promotion lock). | Rule files live in Git or policy dashboards; conversational memory is out of scope. | Fail-closed quarantine—agents can only stage `PROVISIONAL` candidates (`cortex_teach_rule` / shadow buffer); solo promotion requires `/dev/tty` 4-digit PIN, team promotion adds maintainer Ed25519 SSHSIG verification, and retired rules surface as `<revoked_decisions>`. |
| **Live secret, path & bypass guardrails** | Declarative deny patterns (e.g., `permissions.deny`, `.cursorignore`) plus custom per-harness `PreToolUse` scripts maintained per tool. | Out of scope (memory retrieval/storage only; no shell or filesystem execution gating). | `Semgrep` hooks/MCP scan generated code post-write for code vulnerabilities and hardcoded secrets rather than pre-execution `.env*` read or governance-CLI blocking. | Built-in `< 15 ms` zero-DB/zero-model pre-execution hooks enforcing 4-tier path protection, `.env*`/secret blocks, shell-parser/symlink hardening against Bash indirection, and scoped human-approved grants. |
| **PR / CI code enforcement** | None (local prompt/tool-time controls only). | None (memory only; no AST or PR diff gate). | **Strongest general security & language rule ecosystems** (`Semgrep` OWASP/CWE/taint rules, `ESLint`, `SonarQube`); standalone `ast-grep` (`sg scan`) is a full, fast YAML-rule CI linter with SARIF output. | Embedded `ast-grep-core` Tier 1 gate (`< 120 MB` RSS, zero DB/model, `SARIF 2.1.0`) adding `--base` Git-blob tamper-locked rule loading, diff-only legacy rename reconciliation, governing-ADR attribution (`enforces:`), inline suppression blocking, `policy.lock.json` ratchets, and optional Tier 2 SCIP reachability. |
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

## 4. Scenario A — Starting a New Repository (3-Minute Quickstart)

Start a new service or library with full protection using the default `~/.cortex` directory.

### Step 1: Canonical Installation & Daemon Startup

Install a single `cortex` binary onto your `PATH` using the SHA-256-verified release installer (macOS Apple Silicon/Intel and Linux `x86_64`):

```bash
curl -fsSL https://raw.githubusercontent.com/burakakca/cortex-os/main/scripts/install.sh | sh
cortex --version

# Optional: install the shared background daemon (macOS launchd / Linux systemd --user)
cortex service install
```

*(Live hooks and offline recall work immediately without starting the background daemon. When upgrading later, run `cortex upgrade --restart-service` inside managed repositories.)*

<details>
<summary>Other install options: supported platforms, manual SHA-256 download, version pinning &amp; building from source</summary>

| Distribution Target | Channel | Requirements & Notes |
| :--- | :--- | :--- |
| **macOS Apple Silicon (`aarch64-apple-darwin`)** | [`scripts/install.sh`](../scripts/install.sh) / GitHub Release `.tar.gz` | macOS `11.0+`; native Apple Accelerate F16/F32 (`libSystem`/`Accelerate` only). |
| **macOS Intel (`x86_64-apple-darwin`)** | [`scripts/install.sh`](../scripts/install.sh) / GitHub Release `.tar.gz` | macOS `11.0+`; native Apple Accelerate F16/F32 (`libSystem`/`Accelerate` only). |
| **Linux x86_64 (`x86_64-unknown-linux-gnu`)** | [`scripts/install.sh`](../scripts/install.sh) / GitHub Release `.tar.gz` | `glibc >= 2.39` (Ubuntu 24.04+, Debian 13+, Fedora 40+) with `$ORIGIN` `RUNPATH` for dynamic ORT `1.31.0`. Install `bubblewrap` and `fuse-overlayfs` for local SCIP sandboxes (`DOC-03`). |
| **Linux Static musl CI Container (`linux/amd64`)** | GHCR `ghcr.io/burakakca/cortex-ci:<tag>-musl` ([`Dockerfile.ci`](../Dockerfile.ci)) | Minimal Alpine `3.24` non-root (`UID 10001`) stateless `ci-check` image (`--no-default-features`, zero `DT_NEEDED`); optional `scip-toolchains` target and `linux/arm64` images build cleanly from `Dockerfile.ci`. |
| **Other Linux Targets (`aarch64-unknown-linux-gnu`, `glibc < 2.39`, musl workstation)** | Build from source below or [`scripts/build-linux-gnu-manylinux228.sh`](../scripts/build-linux-gnu-manylinux228.sh) | Use Cargo with pinned Rust `1.100.0` (or `cargo-zigbuild` for `manylinux_2_28` `glibc <= 2.28` tarballs). |

```bash
# Version pinning & custom install directory:
curl -fsSL https://raw.githubusercontent.com/burakakca/cortex-os/main/scripts/install.sh \
  | sh -s -- --version v3.23.0 --install-dir "$HOME/.local/bin"

# Manual GitHub Release download & SHA-256 verification:
#   macOS: shasum -a 256 -c --ignore-missing SHA256SUMS.txt
#   Linux: sha256sum -c --ignore-missing SHA256SUMS.txt
#   tar -xzf "cortex-<tag>-<target>.tar.gz"
#   install -m 0755 "cortex-<tag>-<target>/cortex" "$HOME/.local/bin/cortex"
#   cortex --version --ast-grep

# Build from source (for contributors & unsupported prebuilt targets):
mise install
mise exec -- cargo install --path crates/cortex-cli --locked --force
# Slim zero-weight CI binary: mise exec -- cargo build --release --locked --no-default-features
```

*(Keep a single canonical `cortex` binary on `PATH` to avoid `DOC-11` shadowing; reload long-lived IDE MCP servers after upgrades to prevent `EXIT 76` `BUILD_HASH_MISMATCH`. See [Integrations, CI Governance & Isolation](./integrations-and-isolation.md) for daemon lifecycle details.)*

</details>

### Step 2: Initialize Your Repository & Coding Tool (One Command)

```bash
mkdir my-new-service && cd my-new-service
git init

# Generates a default constitution, local memory DB, and native hooks/MCP/skills in one step.
# Targets: antigravity | claude | cursor | opencode | pi | all
# Optional flags: --preset <web-saas|systems-security|library-sdk|data-ml|minimal>,
#                 --graceful-hooks (teammate-safe fallback when `cortex` is absent),
#                 --profile lean, --git-hooks, --pin-bin / --no-pin-bin
cortex init --target claude
```

*(Want interactive 12-dilemma constitution calibration before initializing? Run `cortex calibrate` followed by `cortex init --target <tool>`.)*

### Step 3: Record Your First Decision & Verify Health

```bash
# Prompts for a 4-digit terminal PIN so AI agents can never self-approve rules
cortex decide \
  --uid ADR-0001 \
  --title 'Currency Representation' \
  --body 'Never use float/f64 for money; store all amounts as integer minor units (i64 cents).' \
  --reversibility one_way_door \
  --sensitivity shareable

git add .
git commit -s -m 'chore: initialize CORTEX-OS constitution and AI tool setup'

# Check setup health, lint your repo, and review pending approvals
cortex doctor
cortex lint --diff
cortex inbox
```

Open **`agy`**, **Claude Code**, **Cursor**, **OpenCode**, or **Pi**—your agent immediately sees the currency rule, protects `.env*` and governance paths, and exposes all **6 MCP tools** (`recall_context`, `cortex_steelman_challenge`, `cortex_teach_rule`, `cortex_socratic_explain`, `cortex_request_access`, and `cortex_adr_health`).

<a id="step-2b-optional-full-power-setup-for-cloud-harnesses-e5-small--scip"></a>
### Step 4 (Optional): Enable Local Semantic Search & Code Graph for Cloud Agents

Claude Code, Cursor, Antigravity, OpenCode, and Pi send prompts to cloud model providers by default. CORTEX-OS fails closed for privacy: indexed code symbols (SCIP) and new decisions stay `local_only` and are **hidden from cloud agents** until you explicitly opt them in.

During interactive `cortex init`, CORTEX-OS offers to enable this in one step. On an existing repository, run it any time from your terminal:

```bash
# Plans first, then asks once: type the 4-digit PIN shown to enable, or press Enter to skip.
#  - adds `scip_sensitivity: shareable` to _genesis/constitution.yaml (only if unset)
#  - installs the SHA-256-pinned local multilingual-e5-small embedding model (runs on CPU)
cortex init --full-power

# Index your codebase symbols and verify visibility
cortex scip index
cortex doctor        # expects `scip_sensitivity=shareable(visible under cloud_llm)`
```

<details>
<summary>Details: skip conditions, air-gapped installs, manual equivalent &amp; per-rule sensitivity</summary>

- The SCIP part is skipped (with a clear reason in the summary) when `scip_sensitivity` is already set, when `--json` is passed, when `policy.lock.json` or `_genesis/maintainers.toml` exists (propose the change in a reviewed PR instead), or when the policy locks `egress_mode: strictly_local`.
- A failed model download never fails `cortex init`; on air-gapped hosts use `cortex toolchain install multilingual-e5-small --from-dir <DIR>`. Pass `--no-full-power` to skip the prompt. Legacy Gemini CLI targets (`gemini`, `gemini-legacy`) do not show it.
- **Manual equivalent:** Add `scip_sensitivity: shareable` to `_genesis/constitution.yaml`, run `cortex toolchain install multilingual-e5-small`, then `cortex scip index`.
- **Per-rule sensitivity:** `cortex decide`, `cortex approve`, and `cortex adr adopt` default to `--sensitivity local_only`; pass `--sensitivity shareable` for rules you want cloud agents to recall.

</details>

> [!WARNING]
> `scip_sensitivity: shareable` lets symbol names, signatures, and docstrings from this repository appear in responses sent to your cloud model provider. Secret and governance paths (`.env*`, `.git`, `.cortex`, `.ssh`, `.aws`, and similar) stay clamped to `local_only`, and a `policy.lock.json` that locks `egress_mode: strictly_local` overrides the setting. To revoke, change the line back to `local_only` (or delete it). Cloud sessions stop seeing SCIP rows on the next request, without waiting for a re-index.

### How Are Rules Added Day-to-Day?

You rarely type `cortex decide` manually. Your coding agent drafts **95% of the decision**, and you provide a **1-second human seal** in your terminal (see [Everyday Workflows](./everyday-workflows.md)):

| Workflow | How It Works | Best For |
| :--- | :--- | :--- |
| **1. Co-Author in Chat *(Daily Default)*** | Discuss design -> test with `Steelman` -> say *"Teach this rule to Cortex"* -> agent stages `PROVISIONAL` via `cortex_teach_rule` (any language, optional `supersedes_uid`) -> you run `cortex approve <MUTATION_ID> [--supersede <OLD_UID>]` (4-digit terminal PIN). | Capturing and atomically updating rules smoothly during live coding sessions. |
| **2. Team Markdown ADRs *(PR & Maintainer Flow)*** | Scaffold with `cortex adr new <slug>` (or ask your agent to draft `docs/adr/ADR-*.md`) -> review -> run `git add` + `cortex adr stamp --staged` (and co-sign or veto against `_genesis/maintainers.toml`; see [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md)). | Formal architectural records reviewed in Pull Requests and linked to CI rules via `enforces:`. |
| **3. Secondary Safety Net *(`Stop` Hook)*** | When the local `multilingual-e5-small` model is installed, `Stop` hooks run background transcript checks and a negation-safe filter, buffering repeated unspoken conventions until cross-session corroboration stages them into `PROVISIONAL` quarantine (see [Epistemic Acceptance Gates](./epistemic-acceptance-gates.md)). | Catching repeated unspoken decisions from fast coding sprints. |
| **4. Direct `cortex decide` *(CLI Shortcut)*** | Creates and verifies a `HUMAN_VERIFIED` rule in one step in your terminal. | Initial repo setup or offline terminal sessions. |

---

## 5. Scenario B — Existing Repositories, Monorepos & OSS Contributors

### Zero-Disruption Adoption on Existing Repos
Existing 10-year-old repositories are never blocked by pre-existing technical debt—start with zero repo writes and opt in rung by rung:
1. **Start Zero-Write on Existing ADRs (Rung 1):** Already have standard Markdown ADRs (Nygard or MADR format in `docs/decisions/`, `doc/adr/`, `doc/architecture/decisions/`, or `docs/adr/`)? Run a read-only audit and build an offline portal before initializing anything:
   ```bash
   cortex adr health --vanilla
   cortex adr site --vanilla --out ./adr-portal
   ```
2. **Initialize & Import When Ready (Rung 2):** Run `cortex calibrate` (or `cortex calibrate --personal` for individual developer overlays in `$CORTEX_HOME/profile.yaml` without touching `_genesis/constitution.yaml`) and `cortex init --target all` at the repo root. Stage existing vanilla ADRs into `docs/adr/` with `cortex adr import --sensitivity shareable`, then seal them:
   ```bash
   git add docs/adr/<new-or-updated-adr>.md
   cortex adr stamp --staged
   ```
   *(Stamps staged added/modified Markdown files, prompts the terminal Pre-Seal Review Card + PIN, and syncs local memory in one step; pass `--no-db` only for stateless Git-only co-signing. For multi-team RBAC, multi-sig ADRs, `policy.lock.json` ratchets, and managed `cortex upgrade` rollouts, see [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md) and [Features & Full CLI Reference](./features-and-cli-guide.md).)*
3. **Only Net-New Violations Fail `ci-check` (Rung 3):** Link rules to governing ADRs with `enforces: [ADR-UID]` for `Enforced in CI` portal badges and ADR-attributed `SARIF 2.1.0` PR failures. Diff-aware AST rename reconciliation exempts moved or renamed legacy code while blocking short-wrapper evasions.
4. **Partial-Clone CI (`filter: blob:none`):** Runs `Tier 1` in `< 15s` and `< 120 MB` RSS in GitHub Actions without downloading full Git blob history.

### Zero-Friction OSS Contributor Setup
External contributors forking your repository do not need team maintainer keys, embedding model downloads, or background daemons:
- `cortex init --contributor` skips tracked repository governance writes (`_genesis/constitution.yaml`, `.cortex/managed.lock.json`) and hydrates local SQLite without requiring maintainer keys.
- `cortex init --target <tool> --graceful-hooks` wraps generated hook commands so teammates without `cortex` on `PATH` are never blocked (preserved across `cortex upgrade`; see [Features & Full CLI Reference](./features-and-cli-guide.md) for toggle flags).
- Zero-download deterministic matching and stateless offline hook fallback activate automatically whenever local embedding weights or `cortex serve` are absent.
- `git commit -s` attaches DCO `Signed-off-by:` trailers per [CONTRIBUTING.md](../CONTRIBUTING.md).

---

## 6. Supported AI Coding Tools & "A Day with CORTEX-OS"

| Developer Tool | Init Target | Integration & Protection |
| :--- | :--- | :--- |
| **Google Antigravity** (`agy` CLI · Antigravity IDE · Antigravity 2.0 — powered by Gemini models) | `--target antigravity` | Installs `.agents/plugins/cortex-os/` (`mcp_config.json`, `hooks.json`, `rules/AGENTS.md`, `skills/`). Protects `PreInvocation`, `PreToolUse` (execution, search-sweep, delegation, and workspace-first path/Git/CLI governance), and `Stop` (see [Integrations & Isolation](./integrations-and-isolation.md)). *(Enterprise/Vertex Gemini setups use isolated `--target gemini-legacy`.)* |
| **Claude Code** (`claude`) | `--target claude` | Generates `.mcp.json`, `.claude/settings.json`, `.claude/CLAUDE.md`, and `.claude/skills/`. Hooks `UserPromptSubmit`, `PreToolUse`, and `Stop`. |
| **Cursor** (`cursor`) | `--target cursor` | Generates `.cursor/mcp.json`, `.cursor/hooks.json` (`beforeSubmitPrompt`, `beforeShellExecution`, `beforeMCPExecution`, `preToolUse` with `failClosed: true`, and `stop`), `.cursor/rules/cortex-os.mdc`, path-scoped `.cursor/rules/cortex-adr.mdc`, and `.cursor/skills/`. |
| **OpenCode** (`opencode`) | `--target opencode` | Generates `opencode.json`, `.opencode/plugins/cortex-os.ts` (OpenCode v2 `{ id, setup }` with `ctx.tool.hook("execute.before")` and `ctx.session.hook`), and `.opencode/skills/`. |
| **Pi Coding Agent** (`pi`) | `--target pi` | Generates `.pi/mcp.json`, `.pi/extensions/cortex-os.ts` (`before_agent_start`, `tool_call`, `agent_end`), and `.pi/skills/`. |
| **CI/CD & Automation** | `cortex ci-check` / `orchestrate` | Fast zero-DB PR gate (`< 120 MB` memory, `SARIF 2.1.0`) and OS-sandboxed (`srt` / `container-use`) subagent repair loops. |

### "A Day with CORTEX-OS"
1. **09:30 — Early Design Warning (`Steelman`):** Designing a refund endpoint in `agy` or `opencode`, the agent invokes `cortex_steelman_challenge`, reminding you of a 4-month-old double-entry ledger constraint before any code is written.
2. **11:00 — Navigating Unfamiliar Code (`Socratic`):** While inspecting an unfamiliar queue module, proactive Socratic coaching (`cortex_socratic_explain`) bridges the module's `SCIP` symbols to architectures you already master.
3. **13:30 — Teaching a Rule Live (`Teach Rule` -> `Approve`):** You ask the agent to enforce a `300s` HMAC webhook timestamp window. It quarantines the candidate via `cortex_teach_rule`; you confirm the 4-digit terminal PIN with `cortex approve`, making it live across all 5 tools immediately.
4. **15:30 — Delegating Refactors Safely (`Orchestrate`):** `cortex orchestrate --runner srt --cmd "preset:pi:Refactor error enums" --allow-secret-env ANTHROPIC_API_KEY --test-cmd "cargo test --offline"` runs inside an OS sandbox (with `--test-cmd` isolated offline), catches a broken test, feeds redacted diagnostic feedback into Attempt 2 automatically, and hands back a verified tree.
5. **17:00 — Instant PR Merge (`ci-check`):** GitHub Actions runs `Tier 1` in under `15s` with zero false positives on legacy renames, merging cleanly to `main`.

---

## 7. Privacy, Performance & FAQ

| Metric | Verified Value | Engineering Impact |
| :--- | :---: | :--- |
| **Per-Agent Memory Overhead (`cortex mcp-stdio`)** | **`+0 MB`** | Multiple IDE windows and CLI agents share one local background daemon. |
| **Live Hook Latency (`PreToolUse`)** | **`< 15 ms`** | Zero noticeable delay on tool or shell invocations (no DB or model loaded). |
| **CI `Tier 1` Memory & Latency** | **`< 120 MB` · `P95 <= 8s`** | Runs smoothly on minimal CI runners (`< 15s` in container CI). |
| **Synthetic 120-PR Fixture Suite (`eval/sprint5_pr_benchmark.json`)** | **`1.64%` FPR · `100%` Capture** | Internal synthetic regression corpus verifying tamper, suppression, and legacy-rename handling (not an external production pilot). |
| **Local Socket & Secret Isolation** | **`0600` UDS + `17–19` Secret Paths** | Restricted to your user ID; `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.cargo/credentials*`, Keychains, and case-insensitive `.env*` are sandbox-locked. |

### Frequently Asked Questions (FAQ)

1. **Does my code or memory ever go to a CORTEX-OS cloud?**
   **No.** Everything—your SQLite memory store, optional code-symbol index, audit log, local embedding model, and optional self-hosted `cortex relay serve`—stays on your workstation or your own infrastructure (`$0`, zero remote telemetry, no SaaS account). Decisions marked `local_only` are filtered out before query results ever reach cloud coding agents, the local web console, the static portal, or relay sync.
2. **Do I need to download embedding weights or have a GPU to use CORTEX-OS?**
   **No.** CORTEX-OS works out of the box with zero model downloads using deterministic search and offline hooks. If you want stronger semantic recall, the optional CPU-only `multilingual-e5-small` model installs via `cortex toolchain install multilingual-e5-small` (see [Architecture & Internal Mechanics](./architecture-and-internals.md)).
3. **Why can't an agent run `cortex decide` or `cortex approve` itself?**
   To prevent **Indirect Prompt Injection / Memory Poisoning**. If an agent reads a malicious GitHub issue or package README instructing it to relax auth rules, hook blocks and mandatory 4-digit terminal PIN prompts ensure untrusted text can never approve a permanent rule.
4. **I indexed with SCIP (or approved a rule). Why can't my agent see it?**
   Cloud coding tools default to strict privacy: both SCIP symbols and new decisions start as `local_only` and are hidden until you opt them in. For SCIP, run `cortex init --full-power` in your terminal (or add `scip_sensitivity: shareable` to `_genesis/constitution.yaml`, then re-run `cortex scip index`). For rules, approve or decide with `--sensitivity shareable`. `cortex doctor` reports your current visibility and next step. See [Step 4 (Optional)](#step-4-optional-enable-local-semantic-search--code-graph-for-cloud-agents).
5. **Is CORTEX-OS permanently free for local use and self-hosted CI?**
   **Yes.** Under our **Open-Core Red-Line Pledge**, the local kernel, terminal approval safety, live hooks, `cortex orchestrate`, self-hosted `ci-check` (Tier 1 & Tier 2), and self-hosted `Cortex Relay` are permanently free under **Apache-2.0**.
