# CORTEX-OS 4-Layer Versioning and Release Engineering Architecture

- **Document Scope:** Two-Axis Single Source of Truth (`Two-Axis SSOT`), `build.rs` Compile-Time Git Provenance, English `cliff.toml` Conventional Commits Rules, Active `mise.toml` + `scripts/docs-ssot-check.py` Release, Anti-Drift Docs SSOT & Modularity Workflow (`version-check`, `docs-ssot-check`, `next-version`, `release-prep`, `check-modularity`), and Optional Manual `release-plz.toml` / `release.toml` Configs
- **Product / Schema Version:** `v3.10.1` (`CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5`, `policy.lock.json` `schema_version = "1.2"`)
- **Navigation:** [Home (`README.md`)](../README.md) · [Docs Index & ADR Registry](./README.md#sealed-architecture-decision-records) · [Changelog](../CHANGELOG.md) · [Security Hardening](./security-hardening-and-trust-boundaries.md) · [Product Overview](./product-overview-and-getting-started.md) · [Features & CLI Reference](./features-and-cli-guide.md)

---

## 1. Why a 4-Layer Architecture? (The Engineering Problem Solved)

In growing Rust workspaces, maintaining version numbers manually across source code, plugin templates, CI outputs, and documentation causes three recurring failures:

1. **Version Drift:** Root `Cargo.toml` stays at `3.3.0` while hardcoded constants read `"3.3.0-FINAL"` and commits refer to `v3.4`, making it impossible to trace which exact commit produced a binary in the field.
2. **Coupling Storage Schema to Product Releases:** Bumping the database schema version on every CLI feature (`MINOR`) or bugfix (`PATCH`) unnecessarily invalidates users' local `cortex.sqlite` and `snapshot.bin` files.
3. **Untagged Provenance:** Without a compile-time link between Git tags (`v3.3.0`, `v3.4.0`, `v3.4.1`, `v3.5.0`, `v3.6.0`, `v3.7.0`, `v3.7.1`, `v3.8.0`, `v3.8.1`, `v3.9.0`, `v3.9.1`, `v3.10.0`) and binary metadata, `cortex doctor --json` cannot tell whether a binary came from a clean release tag or a dirty development tree.

CORTEX-OS resolves this permanently with a **Two-Axis Single Source of Truth (`Two-Axis SSOT`)** and a **4-Layer Release Engineering Pipeline** (with 4 workspace crates: `crates/cortex-sys`, `crates/cortex-core`, `crates/cortex-admin`, `crates/cortex-cli`).

```mermaid
flowchart TD
    subgraph SSOT["Single Sources of Truth (SSOT)"]
        CARGO["Root Cargo.toml ([workspace.package].version = 3.10.0; 4 crates incl. cortex-sys)"]
        GIT["Git Graph (.git/HEAD + Annotated v* Tags)"]
        SCHEMA["schema.rs (CORTEX_SCHEMA_VERSION = 3.5.0-FINAL, user_version = 5) + lockfile.rs (policy v1.2)"]
    end

    subgraph L1["Layer 1: Compile-Time Provenance (crates/cortex-cli/build.rs)"]
        ENVPKG["env!(CARGO_PKG_VERSION) -> CORTEX_VERSION, CLI, MCP, Plugins, SARIF"]
        ENVGIT["CORTEX_BUILD_VERSION + CORTEX_GIT_SHA -> --version, doctor, status"]
    end

    subgraph L2["Layer 2: Conventional Commits & Changelog (English cliff.toml)"]
        CLIFF["git-cliff Rules (feat->MINOR, fix/perf/security->PATCH, !->MAJOR)"]
        CHLOG["CHANGELOG.md (Keep a Changelog 1.1.0 + SemVer 2.0.0)"]
    end

    subgraph L3["Layer 3: Active Local Release SSOT, Anti-Drift Docs & Modularity Gate (mise.toml)"]
        VCHK["mise run version-check (4-Crate + CHANGELOG + Dynamic Schema + Plugin + Binary Parity)"]
        DCHK["mise run docs-ssot-check (scripts/docs-ssot-check.py: 6-Gate 2-File SSOT, Links, Sole ADR Registry, CLI & Manifests)"]
        MCHK["mise run check-modularity (Non-Test LOC <= 500 Soft / <= 800 Hard Ratchet)"]
        NVER["mise run next-version (Read-Only SemVer Calculator)"]
        RPREP["mise run release-prep (Test + Bump Cargo/2 SSOT Docs/Dockerfile/CHANGELOG + Doctor + Tag)"]
    end

    subgraph L4["Layer 4: Optional Manual Release Tooling (release-plz.toml & release.toml)"]
        SEMCHK["Internal Crates publish=false / semver_check=false (ADR-0011: CLI & Wire SemVer)"]
        RELPR["Optional Manual release-plz / cargo-release (unwired from .github/workflows/release.yml)"]
    end

    CARGO --> ENVPKG
    GIT --> ENVGIT
    SCHEMA --> ENVGIT
    GIT --> CLIFF --> CHLOG
    ENVPKG & ENVGIT --> VCHK
    CARGO & SCHEMA & CHLOG --> DCHK
    GIT --> NVER --> RPREP
    RPREP --> DCHK
    CARGO --> SEMCHK --> RELPR
    CHLOG --> RELPR
```

---

## 2. Two-Axis Versioning (Single Source of Truth)

CORTEX-OS strictly separates **product release versioning** from **storage/wire schema versioning**:

| Version Axis | Canonical Source | Live `v3.10.0` Value | Propagated Surfaces | When It Changes |
| :--- | :--- | :---: | :--- | :--- |
| **Axis 1: Product & Binary Version (`SemVer`)** | Root `Cargo.toml` (`[workspace.package].version`, inherited via `version.workspace = true` across `cortex-sys`, `cortex-core`, `cortex-admin`, `cortex-cli`) | **`3.10.0`** | `CORTEX_VERSION`, `cortex --version`, `cortex doctor --json` (`version`), `cortex status --json` (`version`), `mcp-stdio` (`serverInfo.version`), `.agents/.../plugin.json`, `Dockerfile.ci` (`ARG CORTEX_VERSION`), `gemini-extension.json`, `SARIF 2.1.0` (`driver.version`) | Every official `PATCH` (`fix`/`perf`/`security`), `MINOR` (`feat`), or `MAJOR` (`BREAKING CHANGE`) release via `mise run release-prep`. |
| **Axis 1b: Build Provenance** | `crates/cortex-cli/build.rs` + `.git/` | **`3.10.0`** *(on tag)* or **`3.10.0+g<sha>[.dirty]`** | `cortex --version` (`build=...`), `cortex doctor --json` (`build_version`, `git_sha`), `cortex status --json` (`build_version`, `git_sha`) | Automatically updates on every Git commit, `git tag -a`, or dirty worktree build. |
| **Axis 2: Storage, Lockfile & Wire Schema** | `crates/cortex-core/src/schema.rs`, `policy_ratchet/lockfile.rs` & `serve.rs` | **`3.5.0-FINAL`** *(`user_version = 5` per `ADR-0009`; `policy.lock.json` `schema_version = "1.2"` per `ADR-0011`; model-only `toolchains.lock.json` `schema_version = "3.8.0"` per `ADR-0007`/`ADR-0012`)* | `CORTEX_SCHEMA_VERSION`, `CORTEX_SCHEMA_USER_VERSION`, `POLICY_LOCK_SCHEMA_VERSION`, `PROTOCOL_VERSION`, `SCHEMA_VERSION`, `cortex_meta.schema_version`, `CXSNAP35`/`CXSNAP34`/`CXSNAP33`/`CXEMB33` headers, compile-time embedded model-only `toolchains.lock.json` trust root | **Only** when an ADR-approved SQLite schema migration (such as `ADR-0005` Migration v4 or `ADR-0009` Migration v5), `0600` UDS wire migration, or lockfile schema bump (`ADR-0007` `"3.8.0"`, `ADR-0011` `"1.2"`) is required. `v3.9.1`, `v3.10.0`, `v3.10.1`, and `ADR-0012` ship with `0` SQLite migrations (`3.5.0-FINAL` frozen). |

> [!IMPORTANT]
> **Safe Binary & Migration v4 -> v5 Upgrade Guarantee (`ADR-0005` §1 & `ADR-0009`):** Upgrading across `3.3.0 -> 3.4.0 -> 3.4.1 -> 3.5.0 -> 3.6.0 -> 3.7.0 -> 3.7.1 -> 3.8.0 -> 3.8.1 -> 3.9.0 -> 3.9.1 -> 3.10.0` preserves all existing user data:
> - **Historical Migration v4 (`v3.8.0`, `ADR-0005` §1):** Opening a `3.3.0-FINAL` (`user_version < 4`) `cortex.sqlite` creates a verified `0600` `O_NOFOLLOW` SQLite Online Backup (`$CORTEX_HOME/backups/cortex-pre-v4-<utc-ts>.sqlite`), checks `PRAGMA integrity_check = ok`, and applies Migration v4 (`UNIQUE(namespace, uid)`, per-namespace `scip_meta`, `PRAGMA auto_vacuum = INCREMENTAL`) inside one atomic `BEGIN IMMEDIATE` transaction—automatically restoring the pre-v4 backup on any error (with explicit `restore_pre_v4_backup` recovery).
> - **Migration v5 (`v3.9.0+`, `ADR-0009`):** Opening a `3.4.0-FINAL` (`user_version = 4`) `cortex.sqlite` refuses active `daemon.sock` locks, creates a verified `0600` `O_NOFOLLOW` Online Backup (`$CORTEX_HOME/backups/cortex-pre-v5-<utc-ts>.sqlite`), and applies strictly additive DDL (`shadow_rule_candidates`, `pending_hitl_mutations.{supersedes_uid, related_candidates_json}`, atomic `SUPERSEDES` trigger update; `node_access_counts` & `outbox_queue` kept dormant until `v4.0.0`) inside one `BEGIN IMMEDIATE` transaction—auto-restoring on error (`restore_pre_v5_backup`). Pre-`3.5.0` binaries fail cleanly with an upgrade notice instead of corrupting a `user_version = 5` database.

---

## 3. How the 4 Layers Work

### 3.1 Layer 1 — `crates/cortex-cli/build.rs` Compile-Time Provenance

`crates/cortex-cli/build.rs` enforces `#![forbid(unsafe_code)]`, **zero external build dependencies**, and **zero environment mutation**:

- **`CORTEX_GIT_SHA`:** Embeds `git rev-parse --short=10 HEAD` (falling back cleanly to `"nogit"` in source tarballs or `Dockerfile.ci` builds without `.git`).
- **`CORTEX_BUILD_VERSION`:**
  - Exact clean `v3.10.0` tag build: **`3.10.0`**.
  - Post-tag development commits or dirty worktree: **`3.10.0+g<sha>`** or **`3.10.0+g<sha>.dirty`**.
- **Zero-Overhead Incremental Rerun:** Registers `cargo:rerun-if-changed` strictly on `.git/HEAD`, the resolved branch ref (`refs/heads/...`), `.git/packed-refs`, and `.git/refs/tags`.

Verification commands:

```bash
cortex --version --ast-grep
# -> cortex 3.10.0 (build=3.10.0, schema=3.5.0-FINAL, profile=multilingual-e5-small-v1-candle-f16, ast-grep-core=in-process-ok, smoke_matches=1)

cortex doctor --json
# -> {"status":"ok","exit_code":0,"version":"3.10.0","build_version":"3.10.0","git_sha":"...","schema_version":"3.5.0-FINAL",...}
```

---

### 3.2 Layer 2 — English `cliff.toml` & Conventional Commits SemVer Rules

Root [`cliff.toml`](../cliff.toml) (100% English per `P12`; invoked manually via `git cliff -c cliff.toml --unreleased`, while `mise run release-prep` is the active local release SSOT) deterministically maps Git history into SemVer increments and [`CHANGELOG.md`](../CHANGELOG.md) sections:

| Commit Prefix / Footer | SemVer Impact | `CHANGELOG.md` Section | Example Commit Subject |
| :--- | :---: | :--- | :--- |
| `<type>!:` or `BREAKING CHANGE:` in body | **MAJOR** (`X.0.0`) | `Breaking Changes` | `feat(ipc)!: require v4 binary handshake frame` |
| `security:` / `sec:` / `fix(sec):` | **PATCH** (`3.10.X`) | `Security` | `security(sandbox): block nested symlink escape` |
| `feat:` / `feat(<scope>):` | **MINOR** (`3.X.0`) | `Added` | `feat(policy): add policy.lock.json v1.2 and cortex policy CLI` |
| `fix:` / `perf:` | **PATCH** (`3.10.X`) | `Fixed & Performance` | `fix(rcu): preserve overflow writes in DeltaOverlay compaction` |
| `refactor:` | None (`0`) | `Changed` | `refactor(core): split policy_ratchet into focused submodules` |
| `docs:` | None (`0`) | `Documentation` | `docs(ssot): enforce 2-file version SSOT and sole ADR registry` |
| `test:` / `ci:` / `build:` / `chore:` | None (`0`) | *(Skipped)* | `chore(release): v3.10.0` *(auto-skipped to avoid loops)* |

---

### 3.3 Layer 3 — Active Release, Anti-Drift Docs SSOT & Modularity Workflow (`mise.toml`)

[`mise.toml`](../mise.toml) is the **active single source of truth** for local release engineering, documentation anti-drift enforcement, and workspace quality gates across all **4 workspace crates** (`crates/cortex-sys`, `crates/cortex-core`, `crates/cortex-admin`, `crates/cortex-cli`):

1. **`mise run version-check` (Dynamic Multi-Surface Parity Gate):** Verifies that all 4 workspace crate manifests (`crates/cortex-{sys,core,admin,cli}/Cargo.toml`) inherit `version.workspace = true`, that `Cargo.toml`, `Cargo.lock` (`cortex-sys` + `cortex-core` + `cortex-admin` + `cortex-cli`), `.agents/plugins/cortex-os/plugin.json`, and the top numbered `## [X.Y.Z]` header in `CHANGELOG.md` match identically, dynamically parses `CORTEX_SCHEMA_VERSION` (`^\d+\.\d+\.\d+-FINAL$`) and `CORTEX_SCHEMA_USER_VERSION` (`>= 5`) from `crates/cortex-core/src/schema.rs`, and verifies `./target/release/cortex --version` matches both axes.
2. **`mise run docs-ssot-check` (`scripts/docs-ssot-check.py`, `< 1s`, Zero Rust Build):** Invokes pure Python 3 stdlib verifier [`scripts/docs-ssot-check.py`](../scripts/docs-ssot-check.py) (which reads live SSOT dynamically from `Cargo.toml`, `crates/cortex-core/src/schema.rs`, `crates/cortex-core/src/policy_ratchet/lockfile.rs`, sealed `HUMAN_VERIFIED` `docs/adr/ADR-*.md`, and `crates/cortex-cli/src/cli.rs`), failing closed with `file:line` diagnostics across 6 deterministic anti-drift gates:
   - **Gate 1 (`G1-BANNER`) — Strict 2-File Version Banner SSOT + Anti-Sprawl:** Exactly **2** files (`README.md` and `docs/versioning-and-release-architecture.md`) carry the live `- **Product / Schema Version:**` banner in lines 1–25 (with no stale `in preparation` line). All other living docs (`CONTRIBUTING.md`, `docs/README.md`, and all other non-ADR `docs/*.md`) are forbidden from repeating `**Product / Schema Version:**` in lines 1–25 and must instead link here via `- **Version & Schema SSOT:**`.
   - **Gate 2 (`G2-LINKS`) — Relative Link & Anchor Integrity:** Every relative Markdown link `[text](target)` and GitHub-slugified `#anchor` outside fenced code blocks and inline code spans across root `*.md` and non-ADR `docs/*.md` resolves to a real file and heading.
   - **Gate 3 (`G3-CHANGELOG`) — `CHANGELOG.md` Hygiene:** Top `## [X.Y.Z]` matches `Cargo.toml`, no stale `## [Unreleased]` heading targets `<= ws_ver`, and the top 25 lines match live schema & `user_version`.
   - **Gate 4 (`G4-CLI`) — Top-Level CLI Subcommand Parity:** Every `pub enum Commands` variant in `crates/cortex-cli/src/cli.rs` is documented in `docs/features-and-cli-guide.md`.
   - **Gate 5 (`G5-ADRS`) — Sole ADR Registry Parity:** Every `HUMAN_VERIFIED` `docs/adr/ADR-*.md` is linked in **`docs/README.md`** (the sole canonical ADR registry at [`docs/README.md#sealed-architecture-decision-records`](./README.md#sealed-architecture-decision-records)), and `README.md` links to `docs/README.md` without duplicating the full ADR table.
   - **Gate 6 (`G6-MANIFESTS`) — Manifest Version Coherence:** All `ARG CORTEX_VERSION` occurrences and `COPY toolchains.lock.json` in `Dockerfile.ci`, `.agents/plugins/cortex-os/plugin.json`, `.cortex/managed.lock.json` (`managed_version`, when present), and `mise.toml:1` align cleanly with `Cargo.toml`.
3. **`mise run check-modularity` (Idiomatic Rust Non-Test LOC Ratchet):** Scans every `.rs` source file across `crates/*/src/**/*.rs` (excluding `#[cfg(test)]` blocks, sibling `tests.rs`, and `tests/` modules), warning above the `500` non-test LOC soft target and failing closed if any newly created `.rs` file exceeds the `800` non-test LOC hard ceiling or any ratcheted legacy monolith grows beyond its baseline.
4. **`mise run next-version` (Read-Only SemVer Calculator):** Analyzes Conventional Commits since the latest `v*` tag without mutating any file.
5. **`mise run release-prep [auto|patch|minor|major]` (Atomic Local Release Runner):**
   1. Verifies clean Git working tree (`git status --porcelain`).
   2. Computes target SemVer and runs `cargo test --workspace`.
   3. Updates root `Cargo.toml` and `Cargo.lock` across all 4 crates (`cortex-sys`, `cortex-core`, `cortex-admin`, `cortex-cli`).
   4. Atomically synchronizes the canonical `- **Product / Schema Version:**` banner in **only the 2 SSOT docs** (`README.md` and `docs/versioning-and-release-architecture.md`), updates `Dockerfile.ci` `ARG CORTEX_VERSION`, updates the `CHANGELOG.md` Two-Axis intro, and prepends `## [X.Y.Z] - YYYY-MM-DD` to `CHANGELOG.md` (never mutating Tier-1 `.agents/plugins/cortex-os/plugin.json` outside `cortex upgrade`).
   5. Runs `cargo build --release`, verifies `cortex doctor --json` exits `0`, commits `chore(release): vX.Y.Z`, and creates annotated tag `vX.Y.Z`.
   6. Rebuilds `./target/release/cortex` on the tagged `HEAD` for clean `build=X.Y.Z` provenance and prints the post-release `/dev/tty` finish steps: install the canonical binary (see [Product Overview & Getting Started](./product-overview-and-getting-started.md)), run `cortex upgrade --restart-service` to atomically update `.agents/plugins/cortex-os/plugin.json` and `.cortex/managed.lock.json`, commit & move tag `vX.Y.Z` onto the upgrade commit if templates changed, and confirm `mise run docs-ssot-check && mise run version-check`.

---

### 3.4 Layer 4 — Optional Manual Release Configs (`release-plz.toml` & `release.toml`)

> [!NOTE]
> Neither [`release-plz.toml`](../release-plz.toml) nor [`release.toml`](../release.toml) is wired into `.github/workflows/release.yml` (which builds and publishes artifacts from tagged releases created by `mise run release-prep`). Both files are kept aligned with the 4-crate workspace strictly for optional manual `release-plz` or `cargo-release` invocations.

- **[`release-plz.toml`](../release-plz.toml):** Locks `cortex-sys`, `cortex-core`, `cortex-admin`, and `cortex-cli` in `version_group = "cortex-os"` with `publish = false` on the three internal workspace library crates (`crates/cortex-{sys,core,admin}/Cargo.toml`) and `semver_check = false` workspace-wide (`ADR-0011`), documenting that SemVer stability guarantees apply strictly to the distributed `cortex` CLI binary and on-disk/wire contracts (`policy.lock.json`, SQLite schema, SARIF, MCP/JSON-RPC, exit codes) rather than unpublished internal Rust crate structs. Uses `changelog_config = "cliff.toml"` and `git_tag_name = "v{{ version }}"`.
- **[`release.toml`](../release.toml):** Mirrors `shared-version = true`, `tag-name = "v{{version}}"`, `publish = false`, `push = false`, and `allow-branch = ["main"]` for optional manual `cargo release` workflows.
