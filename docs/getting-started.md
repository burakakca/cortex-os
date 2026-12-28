# Getting Started with CORTEX-OS

**Install CORTEX-OS in under a minute, see how it compares to alternatives, and adopt it progressively on a new or existing repository.**

- **Version & Schema SSOT:** See [Versioning & Release Architecture](./internals/versioning-and-release-architecture.md#2-two-axis-versioning-single-source-of-truth).
- **License & Footprint:** `Apache-2.0` · 100% local, single-binary Rust tool (no cloud account, no remote telemetry)
- **Supported AI Coding Tools:** Google Antigravity (`agy`) · Claude Code · Cursor · OpenCode · Pi Coding Agent · GitHub Actions CI/CD *(plus isolated `--target gemini-legacy` for enterprise/Vertex setups)*
- **Navigation:** [Home (`README.md`)](../README.md) · [How It Works](./how-it-works.md) · [Everyday Workflows](./everyday-workflows.md) · [CI & Teams](./ci-and-teams.md) · [Docs Index](./README.md)

> [!NOTE]
> **Want the 5-minute conceptual tour first?** Read [How CORTEX-OS Works](./how-it-works.md) for the mental model, file layout, and plain-English glossary.

---

## 1. CORTEX-OS in 30 Seconds

AI coding agents write code fast, but on multi-month repositories teams hit the same three walls: **context amnesia**, **sycophantic rule-bending**, and **lint suppression or secret leaks**.

**CORTEX-OS** is a single local binary that sits beneath the editors and coding tools you already use. One teammate can use **Google Antigravity (`agy`)**, another **Claude Code**, another **Cursor**, **OpenCode**, or **Pi**—all sharing one verified architectural memory, one set of live guardrails, and one stateless Pull Request gate.

### Before vs. After: 4 Daily Engineering Problems

| Daily Problem | Without CORTEX-OS | With CORTEX-OS |
| :--- | :--- | :--- |
| **1. Post-`/compact` amnesia & bloated rule files** | Rules pile up in `AGENTS.md` / `CLAUDE.md` until long sessions compact them away and agents copy patterns you deprecated months ago. | Before each turn, only the relevant human-verified decisions and retired-pattern warnings are injected within a bounded token budget. |
| **2. Sycophantic "yes-man" agents** | Ask an agent to bypass an auth check or add a shortcut on a Friday afternoon and it happily ships the regression. | Before irreversible architecture, schema, or auth changes, `cortex_steelman_challenge` surfaces an evidence-backed counter-thesis anchored to your constitution, ADRs, previously rejected options, and code graph. |
| **3. Rule suppressions & `.env` reads** | Told to "make checks pass," an agent quietly adds `// ast-grep-ignore`, inspects `.env`, edits hook configs, or attempts self-approval. | `< 15 ms` live hooks block secret reads, config tampering, and self-approval before tools run; `cortex ci-check` blocks net-new inline suppressions in PRs. |
| **4. Legacy debt blocking clean refactors** | Moving or renaming an old file triggers hundreds of false linter failures for pre-existing code. | Diff-aware AST rename matching recognizes moved or renamed legacy code while catching real new violations—even inside small wrapper helpers. |

---

## 2. How CORTEX-OS Compares to Alternatives

CORTEX-OS sits at the intersection of static instruction files, agent memory layers, and static code analysis. Here are the real architectural boundaries and trade-offs:

| Dimension | `AGENTS.md` / `CLAUDE.md` + Native Controls | Agent Memory Layers (`Mem0`, `Zep` / `Graphiti`, `Letta`, `Basic Memory`, `claude-mem`) | Linters & SAST (`ast-grep`, `Semgrep`, `ESLint`, `SonarQube`) | **CORTEX-OS** |
| :--- | :--- | :--- | :--- | :--- |
| **Primary job** | Human-readable repo instructions plus built-in vendor permissions (`permissions.deny`, `.cursorignore`) and per-tool hooks. | Cross-session fact/profile recall (`Mem0`), temporal entity graphs (`Zep`/`Graphiti`), stateful agent runtimes (`Letta`), local Markdown notes (`Basic Memory`), or automatic session compression (`claude-mem`). | Broad security/quality scanning (`Semgrep`, `ESLint`, `SonarQube`) and fast structural search/linting (`ast-grep`). | Vendor-neutral engineering governance kernel combining human-verified architectural memory, tamper-resistant live hooks, and a stateless PR gate in one local binary. |
| **Cross-tool portability** | `AGENTS.md` is portable, while deny rules, hook formats, and native memory stay vendor-specific. | Broadly portable via MCP (`Mem0`, `Graphiti`, `Basic Memory`, `claude-mem`, `Letta`). | Tool-agnostic in CI; agent integrations vary by scanner. | One shared SQLite memory store, hook contract, and PR gate across **Antigravity**, **Claude Code**, **Cursor**, **OpenCode**, and **Pi**. |
| **Anti-poisoning authority** | Manual Git review plus per-tool deny patterns. | Optimized for low-friction capture—agents or extractors write directly to memory without a terminal PIN or cryptographic promotion lock. | Rule files live in Git or policy dashboards; chat memory is out of scope. | Fail-closed quarantine—agents can only stage `PROVISIONAL` candidates; solo promotion requires a 4-digit terminal PIN, team repos add maintainer SSH signatures, and retired rules stay visible as warnings. |
| **Pre-execution guardrails** | Declarative deny patterns and custom per-tool scripts. | Out of scope (memory only). | Scans generated code post-write rather than pre-execution `.env*` reads or governance-CLI blocking. | Built-in `< 15 ms` hooks blocking secret reads, protected governance edits, shell indirection, and agent self-approval, with scoped human-approved temporary grants. |
| **PR / CI enforcement** | None. | None. | **Strongest general security & language rule catalogs** (`Semgrep`, `ESLint`, `SonarQube`); `ast-grep` is a full standalone structural linter. | Embedded structural PR gate (`< 120 MB` memory, zero DB/model, `SARIF 2.1.0`) with tamper-locked base-branch rule loading, legacy rename tolerance, governing-ADR attribution (`enforces:`), inline suppression blocking, and optional call-graph reachability. |
| **Privacy & local-first** | Local files; no built-in egress filtering. | Self-hostable locally; managed cloud tiers use external APIs. | `ast-grep` and `ESLint` run 100% locally; `Semgrep` / `SonarQube` offer OSS and cloud tiers. | 100% local single binary (`Apache-2.0`, `$0`, zero cloud account or remote telemetry) with fail-closed `local_only` isolation and offline operation without downloading weights. |
| **Setup trade-off** | **Lowest friction** — zero binary install. | Low for `Basic Memory` / `claude-mem`; moderate for graph DB or self-hosted stacks. | Low for `ast-grep` / `ESLint`; moderate for enterprise SAST rollouts. | **Higher initial ceremony** — requires installing a local binary and confirming permanent rules with a terminal PIN; eased by `scripts/install.sh`, `cortex init --target`, and `--graceful-hooks`. |

### When to Pick Another Tool Instead

- **Small scripts, throwaway prototypes, or single-IDE repos:** Plain `AGENTS.md` / `CLAUDE.md` and native permissions (`permissions.deny`, `.cursorignore`) are lighter and faster to set up.
- **General conversational or application memory:** Use **Mem0**, **Zep / Graphiti**, or **Letta** for general agent memory outside software-repository governance.
- **Frictionless local dev notes without approval gates:** Use **Basic Memory** or **claude-mem** if you prefer automatic capture without quarantine or terminal PIN approvals.
- **General OWASP / CWE vulnerability or dependency CVE scanning:** Keep using **Semgrep**, **CodeQL**, **SonarQube**, **Dependabot**, or **Trivy** alongside CORTEX-OS; you can even feed their `SARIF 2.1.0` output into `cortex feedback --from-sarif` to stage custom rules.

---

## 3. Starting a New Repository (3-Minute Quickstart)

### Step 1: Canonical Installation & Daemon Startup

Install a SHA-256-verified release binary for macOS (`arm64` / `x86_64`) or Linux (`x86_64`) using [`scripts/install.sh`](../scripts/install.sh):

```bash
curl -fsSL https://raw.githubusercontent.com/burakakca/cortex-os/main/scripts/install.sh | sh
cortex --version

# See the 10 everyday core commands (or run `cortex --help --all` for all 36 commands)
cortex --help

# Optional: install the shared background daemon (macOS launchd / Linux systemd --user)
cortex service install
```

*(Live hooks and offline recall work immediately even without starting the background daemon. When upgrading later, run `cortex upgrade --restart-service` inside managed repositories.)*

<details>
<summary>Other install options: supported platforms, manual SHA-256 download, version pinning &amp; building from source</summary>

| Distribution Target | Channel | Requirements & Notes |
| :--- | :--- | :--- |
| **macOS Apple Silicon (`aarch64-apple-darwin`)** | [`scripts/install.sh`](../scripts/install.sh) / GitHub Release `.tar.gz` | macOS `11.0+`; native Apple Accelerate support. |
| **macOS Intel (`x86_64-apple-darwin`)** | [`scripts/install.sh`](../scripts/install.sh) / GitHub Release `.tar.gz` | macOS `11.0+`; native Apple Accelerate support. |
| **Linux x86_64 (`x86_64-unknown-linux-gnu`)** | [`scripts/install.sh`](../scripts/install.sh) / GitHub Release `.tar.gz` | `glibc >= 2.39` (Ubuntu 24.04+, Debian 13+, Fedora 40+). Install `bubblewrap` and `fuse-overlayfs` if you plan to run local SCIP code-graph sandboxes. |
| **Linux Static musl CI Container (`linux/amd64`)** | GHCR `ghcr.io/burakakca/cortex-ci:<tag>-musl` ([`Dockerfile.ci`](../Dockerfile.ci)) | Minimal non-root stateless `ci-check` container for GitHub Actions and other CI systems. |
| **Other Linux targets (`arm64`, older `glibc`, musl workstation)** | Build from source below | Use Cargo with the pinned Rust toolchain in `rust-toolchain.toml`. |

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
```

*(Keep a single `cortex` binary on your `PATH` so interactive shells and editor hooks invoke the same version; reload open IDE windows after upgrades so their MCP servers pick up the new binary.)*

</details>

### Step 2: Initialize Your Repository & Coding Tool

```bash
mkdir my-new-service && cd my-new-service
git init

# Creates a starter constitution, local memory DB, and native hooks/MCP config in one step.
# Targets: antigravity | claude | cursor | opencode | pi | all
# Optional: --preset <web-saas|systems-security|library-sdk|data-ml|minimal>,
#           --graceful-hooks (safe for teammates without cortex installed),
#           --profile lean, --git-hooks, --pin-bin
cortex init --target claude
```

### Step 3: Record Your First Decision & Verify Health

```bash
# Prompts for a 4-digit terminal PIN so AI agents can never self-approve permanent rules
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

Open **Antigravity (`agy`)**, **Claude Code**, **Cursor**, **OpenCode**, or **Pi**—your agent immediately recalls your currency rule, blocks `.env*` and governance config tampering, and exposes all 6 MCP tools (`recall_context`, `cortex_steelman_challenge`, `cortex_teach_rule`, `cortex_socratic_explain`, `cortex_request_access`, and `cortex_adr_health`).

### Step 4 (Optional): Enable Local Semantic Search & Code Graph for Cloud Agents

Cloud coding tools send prompts to external LLM providers by default. For privacy, CORTEX-OS keeps newly indexed code symbols (SCIP) and new decisions `local_only`—hidden from cloud agents—until you explicitly opt them in.

Interactive `cortex init` offers to set this up once. On an existing repository, run it any time in your terminal:

```bash
# Adds `scip_sensitivity: shareable` to _genesis/constitution.yaml (after 4-digit PIN)
# and installs the SHA-256-pinned local multilingual-e5-small embedding model (runs on CPU).
cortex init --full-power

# Index your codebase symbols and verify visibility
cortex scip index
cortex doctor
```

> [!WARNING]
> Setting `scip_sensitivity: shareable` allows symbol names, signatures, and docstrings from this repository to appear in responses sent to your cloud model provider. Secret and governance paths (`.env*`, `.git`, `.cortex`, `.ssh`, `.aws`, etc.) remain strictly local, and a team policy locking `egress_mode: strictly_local` always overrides it. Remove the line (or set it back to `local_only`) to revoke cloud visibility on the very next turn.

---

## 4. Existing Repositories & OSS Contributors

Existing repositories are never blocked by pre-existing technical debt—adopt CORTEX-OS one rung at a time:

1. **Try zero-write on existing ADRs first:** If you already keep Nygard or MADR Markdown ADRs (`docs/adr/`, `docs/decisions/`, `doc/adr/`, `doc/architecture/decisions/`, `docs/architecture-decisions/`, `docs/architecture/decisions/`, `docs/decision_records/`, or `adr/`), audit them read-only before running `cortex init`:
   ```bash
   cortex adr health --vanilla
   cortex adr site --vanilla --out ./adr-portal
   ```
2. **Initialize and import when ready:** Run `cortex init --target <your-tool>`, stage your existing ADRs into `docs/adr/`, and seal them in your terminal:
   ```bash
   cortex adr import --sensitivity shareable
   git add docs/adr && cortex adr stamp --staged
   ```
3. **Only net-new violations fail CI:** Link rules in `.cortex/rules/*.yml` to ADRs with `enforces: [ADR-UID]` and run `cortex ci-check --tier 1` in CI. Moved or renamed legacy code is tolerated automatically.
4. **Zero-friction OSS contributors:** External contributors do not need maintainer keys, model downloads, or a background daemon:
   - `cortex init --contributor` hydrates local memory without modifying tracked governance files.
   - `cortex init --target <tool> --graceful-hooks` wraps generated hook commands so teammates without `cortex` installed are never blocked.

---

## 5. Supported AI Coding Tools

| AI Coding Tool | Init Target | What `cortex init` Sets Up |
| :--- | :--- | :--- |
| **Google Antigravity** (`agy` CLI / IDE / 2.0) | `--target antigravity` | `.agents/plugins/cortex-os/` (`mcp_config.json`, `hooks.json`, `rules/AGENTS.md`, `skills/`) |
| **Claude Code** | `--target claude` | `.mcp.json`, `.claude/settings.json`, `.claude/CLAUDE.md`, `.claude/skills/` |
| **Cursor** | `--target cursor` | `.cursor/mcp.json`, `.cursor/hooks.json`, `.cursor/rules/cortex-os.mdc`, `.cursor/rules/cortex-adr.mdc`, `.cursor/skills/` |
| **OpenCode** | `--target opencode` | `opencode.json`, `.opencode/plugins/cortex-os.ts`, `.opencode/skills/` |
| **Pi Coding Agent** | `--target pi` | `.pi/mcp.json`, `.pi/extensions/cortex-os.ts`, `.pi/skills/` |
| **GitHub Actions / CI** | `cortex ci-check` | Fast stateless PR gate (`< 120 MB` memory, zero DB/model required) with `SARIF 2.1.0` output |

*(Enterprise/Vertex setups still using classic Gemini CLI can pass `--target gemini-legacy`.)*

---

## 6. Frequently Asked Questions (FAQ)

1. **Does my code or memory ever go to a CORTEX-OS cloud?**
   **No.** Your SQLite memory store, optional code-symbol index, audit log, local embedding model, and optional self-hosted `cortex relay serve` stay strictly on your workstation or your own infrastructure (`$0`, zero remote telemetry, no SaaS account).
2. **Do I need to download embedding weights or have a GPU?**
   **No.** CORTEX-OS works out of the box with zero model downloads using deterministic search and offline hooks. The optional CPU-only `multilingual-e5-small` model installs via `cortex init --full-power` or `cortex toolchain install multilingual-e5-small`.
3. **Why can't an agent run `cortex decide` or `cortex approve` itself?**
   To prevent **indirect prompt injection / memory poisoning**. If an agent reads a hostile GitHub issue or package README trying to weaken your auth rules, pre-execution hooks and the 4-digit terminal PIN ensure untrusted text can never approve a permanent rule.
4. **I approved a rule or indexed with SCIP—why can't my cloud agent see it?**
   Both new rules and SCIP indexes default to `local_only` for privacy. Approve rules with `--sensitivity shareable` (or run `cortex init --full-power` for SCIP), and verify with `cortex doctor`.
5. **Where do I find all commands and options?**
   Run `cortex --help` for the 10 everyday core commands, `cortex --help --all` for all 36 commands grouped by area, or `cortex <command> --help` for command-specific flags.

---

## Next Steps

- **Copy-paste daily recipes:** [Everyday Workflows](./everyday-workflows.md)
- **GitHub Actions CI, team approvals & troubleshooting:** [CI & Teams](./ci-and-teams.md)
- **Full CLI reference & deep internal specs:** [Documentation Index](./README.md)
