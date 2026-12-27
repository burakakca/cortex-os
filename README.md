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

*New to CORTEX-OS? Start with the 5-minute conceptual tour in [How CORTEX-OS Works](docs/how-cortex-os-works.md) or copy-paste recipes in [Everyday Workflows](docs/everyday-workflows.md).*

---

## Why `AGENTS.md` Alone Fails

| Failure Mode | Plain `AGENTS.md` / `CLAUDE.md` | With CORTEX-OS |
| :--- | :--- | :--- |
| **Post-`/compact` amnesia & retired patterns** | Long sessions drop rules from context; agents copy legacy patterns you deprecated months ago. | Relevant human-verified decisions and retired-pattern warnings are injected into each turn within a bounded token budget—and agents can never self-approve permanent rules. |
| **`.env` reads & rule/hook tampering** | Told to "make tests pass," an agent reads `.env`, edits hook configs, or tries running approval commands itself. | `< 15 ms` stateless pre-execution hooks block secret reads, protected governance edits, and agent self-approval before the tool runs. |
| **Silent lint suppressions & refactor noise in CI** | Agents add `// ast-grep-ignore` to pass CI, while strict linters fail PRs over moved legacy code. | Stateless `cortex ci-check` blocks net-new inline suppressions and policy tampering, attributes every failure to its governing ADR, and tolerates moved or renamed legacy code in diffs. |
| **Mixed-agent teams** | Native memory and permissions stay locked inside one vendor's IDE or CLI. | One shared local memory store, hook contract, and PR gate across **Claude Code**, **Cursor**, **Google Antigravity**, **OpenCode**, and **Pi**. |

*Comparing with `Mem0`, `Zep`/`Graphiti`, `Letta`, `Basic Memory`, `claude-mem`, `Semgrep`, `ast-grep`, or native hooks? See [How CORTEX-OS Compares to Alternatives](docs/product-overview-and-getting-started.md#3-how-cortex-os-compares-to-alternatives) (including when **not** to use CORTEX-OS).*

---

## Quick Start: Progressive Adoption (4 Rungs)

Install a SHA-256-verified release binary for macOS (`arm64` / `x86_64`) or Linux (`x86_64` glibc) using [`scripts/install.sh`](scripts/install.sh):

```bash
curl -fsSL https://raw.githubusercontent.com/burakakca/cortex-os/main/scripts/install.sh | sh
```

*(Building from source or checking supported platforms? See [Getting Started](docs/product-overview-and-getting-started.md#step-1-canonical-installation--daemon-startup) and [Contributing](CONTRIBUTING.md).)*

### Rung 1 — Zero-Write ADR Drift Check (`30 sec`, zero config)

Already keep standard Markdown Architecture Decision Records (Nygard or MADR format in `docs/decisions/`, `doc/adr/`, `doc/architecture/decisions/`, or `docs/adr/`)? Audit them immediately with **zero repo writes and zero database setup**:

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

### Rung 3 — Executable ADRs in CI

Link any structural code rule in `.cortex/rules/*.yml` to the ADR it enforces via `enforces: [ADR-UID]`. Enforced ADRs show **`Enforced in CI`** badges in `cortex adr site`, `cortex adr health`, and `cortex ui` (with rule links visible in both `cortex ui` and `cortex tui`), and PR failures cite the governing ADR in terminal logs and GitHub Code Scanning (`SARIF 2.1.0`):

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

### Rung 4 — Growing to a Team (Optional)

Start solo with zero extra ceremony. When your team scales, opt into folder-scoped maintainer approvals, locked policy baselines that can't be silently weakened, and self-hosted encrypted team sync—in the same local binary.

<details>
<summary>Technical details: team cryptography, policy locks, and sync</summary>

- **Maintainer RBAC & Multi-Sig Quorum:** Domain-scoped approval rules, vetoes, and Ed25519 SSHSIG multi-sig verification configured in `_genesis/maintainers.toml`.
- **Policy Ratchets:** Monotonic `policy.lock.json` checksums preventing weakened rule severities or path protections in PRs.
- **Self-Hosted Sync:** End-to-end encrypted `cortex relay serve` + `cortex sync` with zero third-party cloud account. See [Team & Multi-Discipline Governance](docs/team-and-multi-discipline-governance.md).

</details>

---

## See It in Action (Real Output on This Repo)

CORTEX-OS runs on its own repository—auditing 70 ADRs, marking 10 with **`Enforced in CI`** badges, and attributing CI rule violations directly back to their governing ADR.

<details>
<summary>View terminal showcase: <code>cortex adr health</code>, <code>cortex adr site</code>, and ADR-attributed <code>cortex ci-check</code></summary>

**1. Audit ADR health and CI enforcement coverage (`cortex adr health`):**

```text
cortex adr health: WARN (files=70, active_sealed=66, provisional=0, retired=4, enforced_in_ci=10, advisory_enforced=0, errors=0, warnings=8, db=checked, scip=fresh)
  - [WARN] [ADR_BROKEN_FILE_CITATION] ADR-0012 (docs/adr/ADR-0012-...md): broken file citation(s) in normative decision section: scripts/cortex-toolchain-install.sh
  - [WARN] [ADR_CHURN_STALE] ADR-0006 (docs/adr/ADR-0006-...md): high scoped churn since 2026-11-27 (88 non-merge commits in 30d; threshold=25)
  - [WARN] [ADR_DEAD_PATH_GLOBS] ADR-0011 (docs/adr/ADR-0011-...md): path_globs match 0 workspace files: crates/cortex-core/src/path_policy_glob.rs
```

**2. Generate the offline portal with `Enforced in CI` badges (`cortex adr site --out ./adr-portal`):**

```text
cortex adr site: generated 66 ADR(s), 5 axiom(s), 16 rule(s) -> ./adr-portal
```

Each enforced ADR displays an **`Enforced in CI`** (or **`Advisory`**) badge linked to the rules verifying it—matching the ADR Health view in `cortex ui`, with rule links visible in both `cortex ui` and `cortex tui`.

**3. Example PR block with governing-ADR attribution (`cortex ci-check --tier 1`):**

```text
  - [ADR-0011-NO-REGEX-IN-PATH-POLICY-GLOB / error] crates/cortex-core/src/path_policy_glob/mod.rs:42:9: ADR-0011 violation: `path_policy_glob` must remain bounded linear DP with zero `Regex::new` / regex backtracking. [enforces: ADR-0011 ("User-configurable repository path policy (PolicyControls v1.2), glob-subsumption ratchet, cortex policy CLI, and bounded git switch -c", docs/adr/ADR-0011-user-configurable-repo-path-policy-and-ratchet.md)]
```

Passing `--sarif-out results.sarif` attaches a `Governing ADRs` section and `properties.enforcedAdrs` metadata to every triggered rule for GitHub Code Scanning.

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

### Start Here
- **[How CORTEX-OS Works](docs/how-cortex-os-works.md):** Plain-English 5-minute tour—mental model, what lives in Git vs. `~/.cortex/`, why PIN approval exists, and glossary.
- **[Product Overview & Getting Started](docs/product-overview-and-getting-started.md):** Tool comparison matrix, installation, onboarding for new and existing repositories, contributor mode, and FAQ.
- **[Everyday Workflows](docs/everyday-workflows.md):** Short copy-paste recipes for teaching rules, sealing ADRs, adding CI rules, handling blocked hooks, and upgrading.
- **[Hands-On Antigravity Demo Lab](docs/antigravity-demo-reproduction-guide.md):** Step-by-step sample microservice lab exercising every layer end-to-end.

### Reference & Team Setup
- **[Documentation Index & Sealed ADR Registry](docs/README.md):** Full tiered map of every guide and the complete sealed ADR registry.
- **[Features & Full CLI Reference](docs/features-and-cli-guide.md):** Complete reference for all 46 CLI commands, flags, exit codes, and MCP tools/prompts.
- **[Integrations, CI Governance & Isolation](docs/integrations-and-isolation.md):** Editor/agent setup, GitHub Actions CI, sandboxes, `cortex service`, `cortex doctor`, and troubleshooting.
- **[Team & Multi-Discipline Governance](docs/team-and-multi-discipline-governance.md):** Multi-sig ADRs, domain RBAC, vetoes, and locked policy baselines for teams.

### Deep Internals, Security & Releases
- **[Epistemic Acceptance Gates](docs/epistemic-acceptance-gates.md):** Trust tiers, human approval verification, passive capture filtering, and evaluation benchmarks.
- **[Architecture & Internal Mechanics](docs/architecture-and-internals.md):** Under-the-hood storage schemas, lock-free memory index, local embeddings, hybrid retrieval, and encrypted relay.
- **[Security Hardening & Trust Boundaries](docs/security-hardening-and-trust-boundaries.md):** Threat model, memory-safety isolation, and 4-tier path protection mechanics.
- **[Versioning & Release Architecture](docs/versioning-and-release-architecture.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security Policy](SECURITY.md) · [License](LICENSE)**
