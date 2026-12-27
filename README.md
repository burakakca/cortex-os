# CORTEX-OS

**Local guardrails, verified architectural memory, and a stateless PR gate for AI coding agents — across Claude Code, Cursor, Google Antigravity, OpenCode, and Pi.**

Static `AGENTS.md` and `CLAUDE.md` files are suggestions: agents forget them after `/compact`, copy retired patterns already in your repo, read `.env` files, edit their own hook configs, or slip `// ast-grep-ignore` into a PR to make checks green. **CORTEX-OS** is a single local Apache-2.0 Rust binary that enforces those boundaries deterministically across every agent harness your team uses, with zero cloud account and zero remote telemetry.

---

## Why `AGENTS.md` Alone Fails

| Failure Mode | Plain `AGENTS.md` / `CLAUDE.md` | With CORTEX-OS |
| :--- | :--- | :--- |
| **Post-`/compact` amnesia & retired patterns** | Long sessions drop rules from context; agents copy legacy patterns you deprecated months ago. | Relevant human-verified decisions and revoked-decision warnings are injected into each prompt within a bounded token budget — and agents can never self-approve new rules. |
| **`.env` reads & rule/hook tampering** | Told to "make tests pass," an agent inspects `.env`, edits hook configs, or tries running governance commands itself. | `< 15 ms` stateless `PreToolUse` hooks reject secret reads, protected governance edits, and agent self-approval before the tool executes (`POLICY_TAMPER_DETECTED`; `EXIT 78` on CLI/CI tamper checks). |
| **Silent lint suppressions & refactor noise in CI** | Agents add `// ast-grep-ignore` to pass CI, while strict linters fail PRs over moved legacy code. | Stateless `cortex ci-check` blocks net-new inline suppressions (`EXIT 79`) and policy tampering while tolerating moved/renamed legacy code in diffs. |
| **Mixed-agent teams** | Native memory and permissions stay locked inside one vendor's IDE or CLI. | One shared local memory store, hook contract, and PR gate across **Claude Code**, **Cursor**, **Google Antigravity**, **OpenCode**, and **Pi**. |

*Comparing with `Mem0`, `Zep`/`Graphiti`, `Letta`, `Basic Memory`, `claude-mem`, `Semgrep`, `ast-grep`, or native hooks? See [How CORTEX-OS Compares to Alternatives](docs/product-overview-and-getting-started.md#3-how-cortex-os-compares-to-alternatives) (including when **not** to use CORTEX-OS).*

---

## Quick Start

### 1. Install the Prebuilt Binary

Install a SHA-256-verified release binary for macOS (`arm64` / `x86_64`) or Linux (`x86_64` glibc) using [`scripts/install.sh`](scripts/install.sh):

```bash
curl -fsSL https://raw.githubusercontent.com/burakakca/cortex-os/main/scripts/install.sh | sh
```

*(Prefer building from source or checking supported targets? See [Getting Started](docs/product-overview-and-getting-started.md#step-1-canonical-installation--daemon-startup) and [Contributing](CONTRIBUTING.md).)*

### 2. Initialize Your Repository (One Command)

Pick the harness you use (`claude`, `cursor`, `antigravity`, `opencode`, `pi`, or `all`):

```bash
# Sets up a default constitution, local memory DB, and native hooks/MCP config in one step
cortex init --target claude
```

> [!TIP]
> **Piloting in a shared team repo?** Pass `--graceful-hooks` (`cortex init --target claude --graceful-hooks`) so generated hooks degrade cleanly for teammates who do not have `cortex` on `PATH` yet. Add `--preset <web-saas|systems-security|library-sdk|data-ml|minimal>` to tailor the starter constitution to your repo archetype.

### 3. Record a Verified Rule or Run the Stateless PR Gate

```bash
# Record an architectural decision (requires local /dev/tty 4-digit human presence PIN)
cortex decide \
  --uid ADR-0001 \
  --title 'Currency Representation' \
  --body 'Never use float/f64 for money; store all amounts as integer minor units (i64 cents).' \
  --reversibility one_way_door \
  --sensitivity shareable

# Review every pending rule, grant, provisional ADR, and corroborated shadow candidate in one view
cortex inbox

# Run the fast unified local linter (ADRs, rules, policy, working-tree diff)
cortex lint --diff

# Run the zero-DB, zero-model Tier 1 PR check on local commits or in GitHub Actions
cortex ci-check --tier 1 --base HEAD~1 --head HEAD
```

Hooks and stateless offline recall work immediately without a background daemon. To enable the shared background daemon and optional local neural embeddings, run `cortex service install` and `cortex toolchain install multilingual-e5-small`.

---

## What Runs Locally vs. in CI

| Layer | What It Does | Footprint |
| :--- | :--- | :--- |
| **Live Harness Hooks** | Blocks `.env*` / secret reads, protected governance tampering, and agent bypass commands across `PreToolUse` and `Stop`. | `< 15 ms`, zero DB opens, zero ML weights |
| **Verified Memory & MCP Exocortex** | Injects relevant `HUMAN_VERIFIED` decisions and revoked warnings; quarantines agent-proposed rules (`cortex_teach_rule`) until human `/dev/tty` PIN or maintainer SSHSIG approval; challenges `one_way_door` changes (`cortex_steelman_challenge`). | Shared `0600` local UDS daemon (`+0 MB` per agent bridge) with automatic stateless offline fallback |
| **Stateless PR Gate (`cortex ci-check`)** | Enforces `.cortex/rules/**` AST rules (with legacy rename reconciliation), zero inline suppressions, `policy.lock.json` ratchets, governing-ADR `SARIF 2.1.0` attribution, and optional Tier 2 SCIP reachability. | `< 120 MB` RSS in CI, zero DB / zero model required for Tier 1 |
| **Optional Local Tools** | Isolated subagent runner (`cortex orchestrate`), SCIP code-graph indexing (`cortex scip`), local audit ledger (`cortex audit`), TUI/Web consoles (`tui`, `ui`), signed rule packs, and self-hosted E2EE `Cortex Relay` (`relay`, `sync`). | All optional; single binary (`Apache-2.0`) |

---

## Open-Core Red-Line Pledge

> **The local kernel, human-in-the-loop `/dev/tty` safety, live hooks, `cortex orchestrate`, self-hosted CI `cortex ci-check` (Tier 1 & Tier 2), and self-hosted `Cortex Relay` (`relay` + `sync`) are permanently free under `Apache-2.0` (`$0`, zero cloud account, zero remote telemetry).**

Your codebase, SQLite memory, and SCIP symbol graphs stay on your workstation and your own infrastructure. Multi-tenant SaaS billing, external IdP/OIDC login, and commercial SaaS hosting are permanently excluded from the CORTEX-OS core and relay binary.

---

## Documentation

- **[Product Introduction & Getting Started](docs/product-overview-and-getting-started.md):** Tool comparison matrix, Greenfield/Brownfield onboarding, OSS contributor mode, and FAQ.
- **[Documentation Index & Sealed ADR Registry](docs/README.md):** Full reading order, single-source-of-truth ownership table, and canonical `ADR-0001..ADR-20261227-84F0B9` index.
- **[Features & Full CLI Reference](docs/features-and-cli-guide.md):** Complete CLI subcommand and flag reference (all 46 commands, grouped 5-section `--help`), runtime capability tiers, exit codes, and MCP tools/prompts.
- **[Integrations, CI Governance & Isolation](docs/integrations-and-isolation.md):** Harness layouts, GitHub Actions CI setup, SCIP sandboxes, `orchestrate`, `cortex service`, `DOC-01..DOC-14`, and troubleshooting.
- **[Team & Multi-Discipline Governance](docs/team-and-multi-discipline-governance.md):** Enforcement vs. personal cognitive planes, `policy.lock.json`, maintainer RBAC/vetoes, and multi-sig ADRs.
- **[Epistemic Acceptance Gates](docs/epistemic-acceptance-gates.md):** Epistemic trust hierarchy, `/dev/tty` PIN & SSHSIG quorum, `U-Gate v2`, and evaluation suites.
- **[Architecture & Internal Mechanics](docs/architecture-and-internals.md):** SQLite schemas, lock-free RCU (`CXSNAP38`), neural backends, hybrid retrieval, and E2EE relay internals.
- **[Security Hardening & Trust Boundaries](docs/security-hardening-and-trust-boundaries.md):** Threat model, `#![forbid(unsafe_code)]` FFI isolation (`crates/cortex-sys`), and 4-tier path policy.
- **[Versioning & Release Architecture](docs/versioning-and-release-architecture.md) · [Changelog](CHANGELOG.md):** Canonical product/schema versions, build provenance, and release pipeline.
- **[Hands-On Antigravity Demo Lab](docs/antigravity-demo-reproduction-guide.md) · [Contributing](CONTRIBUTING.md) · [Security Policy](SECURITY.md) · [License](LICENSE)**
