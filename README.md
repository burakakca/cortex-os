# CORTEX-OS

**Local guardrails, verified architectural memory, and a fast PR gate for AI coding agents — shared across Claude Code, Cursor, Google Antigravity, OpenCode, and Pi.**

### What is CORTEX-OS?

AI coding agents write code fast, but they forget your team's architectural decisions when chat history compacts, copy deprecated patterns already in your repo, peek at `.env` secrets, or slip lint-ignore comments (like `// ast-grep-ignore`) into a PR to make checks green.

**CORTEX-OS** is a free, open-source (`Apache-2.0`) single local binary that sits alongside the AI coding tools you already use—with no cloud account, no new editor, and no remote telemetry. It does three things:

```mermaid
flowchart LR
    DEV["Your AI Coding Tool (Claude / Cursor / Antigravity / OpenCode / Pi)"]
    subgraph CORTEX["CORTEX-OS (Single Local Binary)"]
        M["1. Verified Memory — injects relevant ADRs & retired warnings"]
        G["2. Live Guardrails — blocks .env reads, config edits & self-approval"]
        C["3. Stateless PR Gate — blocks new rule breaks & lint suppressions"]
    end
    DEV <--> M
    DEV --> G
    M --> C
```

1. **Remembers your architecture:** Injects only the human-approved decisions (Architecture Decision Records and rules) relevant to the files you are editing, and warns agents away from retired patterns.
2. **Protects your workspace before tools run:** Fast (`< 15 ms`) local hooks block secret reads (`.env*`), prevent edits to safety configs, and stop agents from approving their own rules—humans confirm permanent rules with a quick 4-digit terminal PIN.
3. **Enforces decisions in Pull Requests:** A fast CI gate (`cortex ci-check`) catches net-new rule breaks and lint suppressions, links failures back to the governing ADR, and tolerates old legacy code you merely moved or renamed.

*New to CORTEX-OS? Browse the **[Live Demo ADR Portal](https://burakakca.github.io/cortex-os/)** (plus the zero-write [vanilla preview](https://burakakca.github.io/cortex-os/vanilla/)) built from [`examples/ts-payments-api/`](examples/ts-payments-api/), take the 5-minute conceptual tour in [How CORTEX-OS Works](docs/how-it-works.md), or jump into [Everyday Workflows](docs/everyday-workflows.md).*

---

## Why `AGENTS.md` Alone Fails

| Failure Mode | Plain `AGENTS.md` / `CLAUDE.md` | With CORTEX-OS |
| :--- | :--- | :--- |
| **Post-`/compact` amnesia & retired patterns** | Long sessions drop rules from context; agents copy legacy patterns you deprecated months ago. | Relevant human-verified decisions and retired-pattern warnings are injected into each turn within a bounded token budget—and agents can never self-approve permanent rules. |
| **`.env` reads & rule/hook tampering** | Told to "make tests pass," an agent reads `.env`, edits hook configs, or tries running approval commands itself. | `< 15 ms` stateless pre-execution hooks block secret reads, protected governance edits, and agent self-approval before the tool runs. |
| **Silent lint suppressions & refactor noise in CI** | Agents add `// ast-grep-ignore` to pass CI, while strict linters fail PRs over moved legacy code. | Stateless `cortex ci-check` blocks net-new inline suppressions and policy tampering, attributes every failure to its governing ADR, and tolerates moved or renamed legacy code in diffs. |
| **Mixed-agent teams** | Native memory and permissions stay locked inside one vendor's IDE or CLI. | One shared local memory store, hook contract, and PR gate across **Claude Code**, **Cursor**, **Google Antigravity**, **OpenCode**, and **Pi**. |

*Comparing with `Mem0`, `Zep`/`Graphiti`, `Letta`, `Basic Memory`, `claude-mem`, `Semgrep`, `ast-grep`, or native hooks? See [How CORTEX-OS Compares to Alternatives](docs/getting-started.md#2-how-cortex-os-compares-to-alternatives) (including when **not** to use CORTEX-OS).*

---

## Quick Start: Progressive Adoption (4 Rungs)

Install a SHA-256-verified release binary for macOS (`arm64` / `x86_64`) or Linux (`x86_64` glibc) using [`scripts/install.sh`](scripts/install.sh):

```bash
curl -fsSL https://raw.githubusercontent.com/burakakca/cortex-os/main/scripts/install.sh | sh
```

*(Building from source or checking supported platforms? See [Getting Started](docs/getting-started.md#step-1-canonical-installation--daemon-startup) and [Contributing](CONTRIBUTING.md). Run `cortex --help` for the 10 everyday core commands, or `cortex --help --all` for all 36 commands.)*

### Rung 1 — Zero-Write ADR Drift Check (`30 sec`, zero config)

Already keep standard Markdown Architecture Decision Records (Nygard or MADR format in `docs/adr/`, `docs/decisions/`, `doc/adr/`, `doc/architecture/decisions/`, `docs/architecture-decisions/`, `docs/architecture/decisions/`, `docs/decision_records/`, or `adr/`)? Audit them immediately with **zero repo writes and zero database setup**:

```bash
# Find broken file references, dead path globs, broken links, duplicate numbers, and status drift
cortex adr health --vanilla

# Build a self-contained static HTML portal to browse your ADRs offline
cortex adr site --vanilla --out ./adr-portal
```

### Rung 2 — AI-Active Memory & Live Guardrails (`2 min`)

Connect hooks, MCP tools (Model Context Protocol), and local verified memory to your AI coding tool (`claude`, `cursor`, `antigravity`, `opencode`, `pi`, or `all`):

```bash
# Creates a starter project constitution, local memory DB, and native hooks/MCP config
cortex init --target claude

# Optional: import existing ADRs into docs/adr/ and seal them with a 4-digit terminal PIN
# (PIN confirmation ensures an AI agent can never self-approve permanent rules)
cortex adr import --sensitivity shareable
git add docs/adr && cortex adr stamp --staged
```

> [!TIP]
> **Piloting in a shared repo?** Pass `--graceful-hooks` so hooks degrade cleanly for teammates who don't have `cortex` installed yet. **No Markdown ADRs yet?** Record rules directly from chat or `cortex decide`, and review pending approvals in `cortex inbox` (see [Everyday Workflows](docs/everyday-workflows.md)).

### Rung 3 — Executable ADRs in CI (5-Line GitHub Action)

Link any structural code rule in `.cortex/rules/*.yml` to the ADR it enforces via `enforces: [ADR-UID]`. Enforced ADRs show **`Enforced in CI`** badges in `cortex adr site`, `cortex adr health`, and `cortex ui` (with rule links visible in both `cortex ui` and `cortex tui`), and PR failures cite the governing ADR in terminal logs and GitHub Code Scanning (`SARIF 2.1.0`):

```yaml
# .github/workflows/cortex-pr-gate.yml (uses root action.yml)
- uses: actions/checkout@v5
  with: { fetch-depth: 0, filter: blob:none }
- uses: burakakca/cortex-os@v3.24.0
  with:
    upload-sarif: "true"
```

```yaml
# .cortex/rules/no-float-money.yml
id: NO-FLOAT-FOR-MONEY
language: TypeScript
severity: error
sensitivity: public
epistemic_status: HUMAN_VERIFIED
enforces: ["ADR-0001"]   # Links this CI rule back to ADR-0001
message: "Store currency as integer minor units (cents), never floating-point numbers."
rule:
  pattern: "parseFloat($AMOUNT)"
```

```bash
# Fast local check on ADRs, rules, policy lock, and uncommitted changes
cortex lint --diff

# Fast PR check (no database or AI model needed) with GitHub SARIF output
cortex ci-check --tier 1 --base HEAD~1 --head HEAD --sarif-out results.sarif
```

*(See [`action.yml`](action.yml) and [CI Governance & Team Setup](docs/ci-and-teams.md#2-pull-request-gate-in-github-actions-cortex-ci-check) for container `image` mode on `ubuntu-22.04`, SARIF permissions, and custom runner workflows.)*

### Rung 4 — Growing to a Team (Optional)

Start solo with zero extra ceremony. When your team scales, opt into folder-scoped maintainer approvals, locked policy baselines that can't be silently weakened, and self-hosted encrypted team sync—in the same local binary.

<details>
<summary>Technical details: team cryptography, policy locks, and sync</summary>

- **Maintainer RBAC & Multi-Sig Quorum:** Domain-scoped approval rules, vetoes, and Ed25519 SSHSIG multi-sig verification configured in `_genesis/maintainers.toml`.
- **Policy Ratchets:** Monotonic `policy.lock.json` checksums preventing weakened rule severities or path protections in PRs.
- **Self-Hosted Sync:** End-to-end encrypted `cortex relay serve` + `cortex sync` with zero third-party cloud account. See [CI Governance & Team Setup](docs/ci-and-teams.md).

</details>

---

## See It in Action (Real Non-Rust OSS Audits & TypeScript Showcase)

### 1. Zero-Write Audits Across 5 Real Non-Rust OSS Repositories

Running bare `cortex adr health --vanilla` and `cortex adr site --vanilla` (zero `--dir` flags, zero config, zero repo writes) across 5 open-source repositories spanning **Java, TypeScript, Go, and Python**:

| Repository | Stack | Auto-Discovered Dir | Real ADRs | Real Upstream Bugs Caught | False Positives | Explicit Statuses Parsed |
| :--- | :--- | :--- | ---: | :--- | ---: | ---: |
| `JabRef/jabref` | Java (MADR) | `docs/decisions` | 88 | 0 | 0 | 9 / 9 |
| `mozilla/fxa` | TypeScript | `docs/adr` | 54 | **3** (duplicate `0028` prefix, malformed nested links in `0033`, scheme-less `c4model.com` in `0034`) | 0 | 46 / 46 |
| `backstage/backstage` | TypeScript (CNCF) | `docs/architecture-decisions` | 15 | 0 | 0 | — *(status-free template)* |
| `dapr/dapr` | Go (CNCF) | `docs/decision_records` | 24 | **1** (dead relative link `./architecture/ARC-004-http-server.md` in `decision_records.md`) | 0 | 23 / 23 |
| `aws/aws-sdk-pandas` | Python (AWS) | `adr` | 9 | 0 | 0 | 9 / 9 |
| **Total** | **4 languages** | **5 / 5 zero-flag** | **190** | **4 verified upstream bugs** | **0** | **87 / 87** |

### 2. Live Demo Portal & TypeScript Executable ADR Showcase (`examples/ts-payments-api/`)

Browse the **[Live Static ADR Demo Portal](https://burakakca.github.io/cortex-os/)** (with `Enforced in CI` badges, constitution axioms, and live `Depends on` graph edges—plus the zero-write **[vanilla unsealed preview](https://burakakca.github.io/cortex-os/vanilla/)**) generated directly from [`examples/ts-payments-api/`](examples/ts-payments-api/). The example includes 3 ADRs (`ADR-0001` integer cents, `ADR-0002` parameterized SQL, `ADR-0003` charge idempotency depending on `ADR-0001`), 2 AST CI rules, a 5-line GitHub Action workflow, and a reproducible [`demo.tape`](examples/ts-payments-api/demo.tape) script.

<details>
<summary>View TypeScript showcase output: <code>cortex ci-check --tier 1</code> blocking a float regression with <code>ADR-0001</code> attribution &amp; static portal generation</summary>

**1. PR gate blocking a `parseFloat` regression with governing-ADR attribution (`cortex ci-check --tier 1`):**

```text
Tier 1 AST & route-guard gate blocked 1 violation(s)
  - [NO-FLOAT-FOR-MONEY / error] src/routes/charges.ts:62:21: ADR-0001 violation: Represent money as integer minor units (cents), never parseFloat or floating-point parsing. [enforces: ADR-0001 ("Represent all monetary amounts as integer minor units (cents)", docs/adr/0001-integer-minor-units-for-money.md)]
```

Passing `--sarif-out results.sarif` (or `upload-sarif: "true"` in [`action.yml`](action.yml)) attaches a `Governing ADRs` section and `properties.enforcedAdrs` metadata to every triggered rule for GitHub Code Scanning.

**2. Offline static ADR portal with `Enforced in CI` badges & `Depends on` edges (`cortex adr site --out ./adr-portal`):**

```text
cortex adr site: generated 3 ADR(s), 3 axiom(s), 2 rule(s) -> ./adr-portal
```

`ADR-0001` and `ADR-0002` display **`Enforced in CI`** badges linked to `NO-FLOAT-FOR-MONEY` and `NO-RAW-SQL-INTERPOLATION`, while `ADR-0003` renders a live **`Depends on: ADR-0001`** graph edge alongside the project constitution axioms.

</details>

---

## What Runs Locally vs. in CI

| Layer | What It Does | Footprint |
| :--- | :--- | :--- |
| **Live Guardrail Hooks** | Blocks `.env*` / secret reads, protected config edits, and agent self-approval commands before execution. | `< 15 ms`, zero DB opens, zero ML weights |
| **Verified Memory & MCP Tools** | Injects relevant human-verified decisions and retired-pattern warnings; quarantines agent-proposed rules until terminal PIN or maintainer approval; challenges risky designs against your constitution, ADRs, rejected options, and code graph. | One lightweight shared daemon across all open editors/agents (with automatic offline fallback) |
| **Stateless PR Gate (`cortex ci-check`)** | Enforces `.cortex/rules/**` structural code rules (AST), tolerates moved/renamed legacy code, blocks inline suppressions and policy weakening, emits governing-ADR `SARIF 2.1.0` reports, and supports optional call-graph reachability checks. | `< 120 MB` memory in CI, zero DB / zero model required for Tier 1 |
| **Optional Local Tools** | Sandboxed subagent runner (`orchestrate`), code-graph indexing (`scip`), audit log (`audit`), terminal & local web consoles (`tui`, `ui`), signed rule packs, static ADR portal (`adr site`), and self-hosted encrypted team sync (`relay`, `sync`). | All optional; single binary (`Apache-2.0`) |

Hooks and offline recall work immediately without a background daemon. To enable the shared daemon and optional local semantic embeddings, run `cortex service install` and `cortex toolchain install multilingual-e5-small`.

---

## Open-Core Red-Line Pledge

> **The local kernel, human-in-the-loop terminal safety, live hooks, `cortex orchestrate`, self-hosted CI `cortex ci-check` (Tier 1 & Tier 2), and self-hosted `Cortex Relay` (`relay` + `sync`) are permanently free under `Apache-2.0` (`$0`, zero cloud account, zero remote telemetry).**

Your codebase, SQLite memory, and code symbol graphs stay on your workstation and your own infrastructure. Multi-tenant SaaS billing, external IdP/OIDC login, and commercial SaaS hosting are permanently excluded from the CORTEX-OS core and relay binary.

---

## Documentation

### User Guides
- **[How CORTEX-OS Works](docs/how-it-works.md):** Plain-English 5-minute tour—mental model, what lives in Git vs. `~/.cortex/` (including the planned single `.cortex/` v4 layout), why PIN approval exists, and glossary.
- **[Getting Started](docs/getting-started.md):** Tool comparison matrix, installation, onboarding for new and existing repositories, contributor mode, and FAQ.
- **[Everyday Workflows](docs/everyday-workflows.md):** Short copy-paste recipes for teaching rules, sealing ADRs, adding CI rules, handling blocked hooks, and upgrading.
- **[CI Governance & Team Setup](docs/ci-and-teams.md):** Editor/agent setup, GitHub Actions PR gate, executable ADRs, multi-sig maintainer approvals, policy locks, and everyday troubleshooting.

### Reference, Internals & Architecture
- **[Documentation Index & Sealed ADR Registry](docs/README.md):** Full map of every guide, v4 roadmap, and the complete sealed ADR registry.
- **[Features & Full CLI Reference](docs/internals/features-and-cli-guide.md):** Complete reference for all 46 CLI commands (36 visible via `cortex --help --all` + 10 hidden/internal), flags, exit codes, and MCP tools/prompts.
- **[v4 Single `.cortex/` Directory Roadmap](docs/internals/v4-single-cortex-directory-roadmap.md):** Backward-compatible consolidation plan for `_genesis/`, `_cortex/`, `.cortex/`, `.cortex-pack/`, and `policy.lock.json`.
- **[Architecture & Internals](docs/internals/architecture-and-internals.md) · [Security Hardening](docs/internals/security-hardening-and-trust-boundaries.md) · [Epistemic Acceptance Gates](docs/internals/epistemic-acceptance-gates.md) · [Integrations & Isolation](docs/internals/integrations-and-isolation.md) · [Team Governance Specs](docs/internals/team-and-multi-discipline-governance.md)**
- **[Versioning & Release Architecture](docs/internals/versioning-and-release-architecture.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security Policy](SECURITY.md) · [License](LICENSE)**
