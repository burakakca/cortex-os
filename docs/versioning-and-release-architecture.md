# CORTEX-OS 4-Layer Versioning and Release Engineering Architecture

- **Document Scope:** Two-Axis Single Source of Truth (`Two-Axis SSOT`), `build.rs` Compile-Time Git Provenance, `cliff.toml` Conventional Commits Rules, `release-plz.toml` + `cargo-semver-checks` Automation, `mise` Release Tasks, and GitHub Actions `release-plz.yml` Template
- **Product / Schema Version:** `v3.7.0` (`CORTEX_SCHEMA_VERSION = "3.3.0-FINAL"`)
- **Navigation:** [Home (`README.md`)](../README.md) · [Changelog](../CHANGELOG.md) · [Security Hardening](./security-hardening-and-trust-boundaries.md) · [Product Overview](./product-overview-and-getting-started.md) · [Features & CLI Reference](./features-and-cli-guide.md)

---

## 1. Why a 4-Layer Architecture? (The Engineering Problem Solved)

In growing Rust workspaces, maintaining version numbers manually across source code, plugin templates, CI outputs, and documentation causes three recurring failures:

1. **Version Drift:** Root `Cargo.toml` stays at `3.3.0` while hardcoded constants read `"3.3.0-FINAL"` and commits refer to `v3.4`, making it impossible to trace which exact commit produced a binary in the field.
2. **Coupling Storage Schema to Product Releases:** Bumping the database schema version on every CLI feature (`MINOR`) or bugfix (`PATCH`) unnecessarily invalidates users' local `cortex.sqlite` and `snapshot.bin` files.
3. **Untagged Provenance:** Without a compile-time link between Git tags (`v3.3.0`, `v3.4.0`, `v3.4.1`, `v3.5.0`, `v3.6.0`, `v3.7.0`) and binary metadata, `cortex doctor --json` cannot tell whether a binary came from a clean release tag or a dirty development tree.

CORTEX-OS resolves this permanently with a **Two-Axis Single Source of Truth (`Two-Axis SSOT`)** and a **4-Layer Release Engineering Pipeline**.

```mermaid
flowchart TD
    subgraph SSOT["Single Sources of Truth (SSOT)"]
        CARGO["Root Cargo.toml ([workspace.package].version = 3.7.0)"]
        GIT["Git Graph (.git/HEAD + Annotated v* Tags)"]
        SCHEMA["schema.rs (CORTEX_SCHEMA_VERSION = 3.3.0-FINAL)"]
    end

    subgraph L1["Layer 1: Compile-Time Provenance (crates/cortex-cli/build.rs)"]
        ENVPKG["env!(CARGO_PKG_VERSION) -> CORTEX_VERSION, CLI, MCP, Plugins, SARIF"]
        ENVGIT["CORTEX_BUILD_VERSION + CORTEX_GIT_SHA -> --version, doctor, status"]
    end

    subgraph L2["Layer 2: Conventional Commits & Changelog (cliff.toml)"]
        CLIFF["git-cliff Rules (feat->MINOR, fix/perf->PATCH, !->MAJOR)"]
        CHLOG["CHANGELOG.md (Keep a Changelog 1.1.0 + SemVer 2.0.0)"]
    end

    subgraph L3["Layer 3: CI Release-PR & API Breaking Gate (release-plz.toml)"]
        SEMCHK["cargo-semver-checks (cortex-core AST API Compatibility Check)"]
        RELPR["Atomic version_group = cortex-os Release PR + vX.Y.Z Tag"]
    end

    subgraph L4["Layer 4: Local Developer Automation (mise.toml + release.toml)"]
        VCHK["mise run version-check (5-Surface Version Parity Gate)"]
        NVER["mise run next-version (Read-Only SemVer Calculator)"]
        RPREP["mise run release-prep (Test + Bump + Changelog + Tag + Clean Binary)"]
    end

    CARGO --> ENVPKG
    GIT --> ENVGIT
    SCHEMA --> ENVGIT
    GIT --> CLIFF --> CHLOG
    CARGO --> SEMCHK --> RELPR
    CHLOG --> RELPR
    ENVPKG & ENVGIT --> VCHK
    GIT --> NVER --> RPREP
```

---

## 2. Two-Axis Single Source of Truth Contract (`Two-Axis SSOT`)

CORTEX-OS strictly separates **product release versioning** from **storage/wire schema versioning**:

| Version Axis | Canonical Source | Current Value | Propagated Surfaces | When It Changes |
| :--- | :--- | :---: | :--- | :--- |
| **Axis 1: Product & Binary Version (`SemVer`)** | Root `Cargo.toml` (`[workspace.package].version`) | **`3.7.0`** | `CORTEX_VERSION`, `cortex --version`, `cortex doctor --json` (`version`), `cortex status --json` (`version`), `mcp-stdio` (`serverInfo.version`), `.agents/.../plugin.json`, `gemini-extension.json`, `SARIF 2.1.0` (`driver.version`) | Every official `PATCH` (`fix`/`perf`), `MINOR` (`feat`), or `MAJOR` (`BREAKING CHANGE`) release. |
| **Axis 1b: Build Provenance** | `crates/cortex-cli/build.rs` + `.git/` | **`3.7.0`** *(on tag)* or **`3.7.0+g<sha>[.dirty]`** | `cortex --version` (`build=...`), `cortex doctor --json` (`build_version`, `git_sha`), `cortex status --json` (`build_version`, `git_sha`) | Automatically updates on every Git commit, `git tag -a`, or dirty worktree build. |
| **Axis 2: Storage & Wire Schema** | `crates/cortex-core/src/schema.rs` & `serve.rs` | **`3.3.0-FINAL`** *(lockfile `3.3.0`)* | `CORTEX_SCHEMA_VERSION`, `PROTOCOL_VERSION`, `SCHEMA_VERSION`, `cortex_meta.schema_version`, `CXSNAP34`/`CXSNAP33`/`CXEMB33` headers, `toolchains.lock.json` | **Only** when a backward-incompatible SQLite schema or `0600` UDS wire migration is required. |

> [!IMPORTANT]
> **Zero-Breakage Binary Upgrade Guarantee:** Because Axis 2 (`3.3.0-FINAL`) stays decoupled (with idempotent additive `schema_migrations` `v1`/`v2`/`v3` and `cortex_code.sqlite` namespace upgrades), upgrading `cortex` across `3.3.0 -> 3.4.0 -> 3.4.1 -> 3.5.0 -> 3.6.0 -> 3.7.0` (alongside non-destructive `cortex upgrade` for workspace templates) works seamlessly with existing `$CORTEX_HOME/cortex.sqlite`, `cortex_code.sqlite`, `events.sqlite` (including `audit_ledger` and access grants), `relay.sqlite`, and `snapshot.bin` files with zero data loss.

---

## 3. How the 4 Layers Work

### 3.1 Layer 1 — `crates/cortex-cli/build.rs` Compile-Time Provenance

`crates/cortex-cli/build.rs` enforces `#![forbid(unsafe_code)]`, **zero external build dependencies**, and **zero environment mutation**:

- **`CORTEX_GIT_SHA`:** Embeds `git rev-parse --short=10 HEAD` (falling back cleanly to `"nogit"` in source tarballs or `Dockerfile.ci` builds without `.git`).
- **`CORTEX_BUILD_VERSION`:**
  - Exact clean `v3.7.0` tag build: **`3.7.0`**.
  - Post-tag development commits or dirty worktree: **`3.7.0+g<sha>`** or **`3.7.0+g<sha>.dirty`**.
- **Zero-Overhead Incremental Rerun:** Registers `cargo:rerun-if-changed` strictly on `.git/HEAD`, the resolved branch ref (`refs/heads/...`), `.git/packed-refs`, and `.git/refs/tags`.

Verification commands:

```bash
cortex --version --ast-grep
# -> cortex 3.7.0 (build=3.7.0, schema=3.3.0-FINAL, profile=multilingual-e5-small-v1-f16, ast-grep-core=in-process-ok, smoke_matches=1)

cortex doctor --json
# -> {"status":"ok","exit_code":0,"version":"3.7.0","build_version":"3.7.0","git_sha":"...","schema_version":"3.3.0-FINAL",...}
```

---

### 3.2 Layer 2 — `cliff.toml` & Conventional Commits SemVer Rules

Root [`cliff.toml`](../cliff.toml) deterministically maps Git history into SemVer increments and [`CHANGELOG.md`](../CHANGELOG.md) sections:

| Commit Prefix / Footer | SemVer Impact | `CHANGELOG.md` Section | Example Commit Subject |
| :--- | :---: | :--- | :--- |
| `<type>!:` or `BREAKING CHANGE:` in body | **MAJOR** (`X.0.0`) | `Breaking` | `feat(ipc)!: require v4 binary handshake frame` |
| `feat:` / `feat(<scope>):` | **MINOR** (`3.X.0`) | `Added` | `feat(bootstrap): add OpenCode and Pi harnesses` |
| `fix:` / `perf:` | **PATCH** (`3.7.X`) | `Fixed` | `fix(cli): sync external wal_seq live in cortex serve` |
| `security:` / `sec:` / `fix(sec):` | **PATCH** (`3.7.X`) | `Security` | `security(sandbox): block nested symlink escape` |
| `refactor:` | None (`0`) | `Changed` | `refactor(core): decompose db.rs into focused submodules` |
| `docs:` | None (`0`) | `Documentation` | `docs(guide): add brownfield monorepo onboarding` |
| `test:` / `ci:` / `build:` / `chore:` | None (`0`) | *(Skipped)* | `chore(release): v3.7.0` *(auto-skipped to avoid loops)* |

---

### 3.3 Layer 3 — `release-plz.toml` & CI Release-PR Automation

Root [`release-plz.toml`](../release-plz.toml) manages `cortex-core`, `cortex-admin`, and `cortex-cli` atomically:
- **`version_group = "cortex-os"`:** Keeps `cortex-core`, `cortex-admin`, and `cortex-cli` locked to `[workspace.package].version`.
- **AST-Level API Breaking Gate (`semver_check = true`):** `cargo-semver-checks` catches accidental `pub` API breakage in library crates `cortex-core` and `cortex-admin` before tagging a `PATCH`/`MINOR` release (`cortex-cli` sets `semver_check = false` as a binary crate).
- **Unified Tagging (`git_tag_name = "v{{ version }}"`):** Emits clean workspace tags (`v3.7.0`).

#### GitHub Actions Workflow Template (`.github/workflows/release-plz.yml`)

> [!NOTE]
> `.github/workflows/**` is protected by `POLICY_TAMPER_DETECTED` (`EXIT 78`). When adding `.github/workflows/release-plz.yml`, request human review and apply the `cortex:policy-approved` label (`--policy-approved`) to the PR.

```yaml
# Template path: .github/workflows/release-plz.yml
name: CORTEX-OS Release-PR & Tag Automation

on:
  push:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: write
  pull-requests: write

concurrency:
  group: release-plz-${{ github.ref }}
  cancel-in-progress: false

jobs:
  release-plz-pr:
    name: "Update Release PR (SemVer + cargo-semver-checks + CHANGELOG.md)"
    runs-on: ubuntu-latest
    if: ${{ github.repository_owner != '' }}
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: dtolnay/rust-toolchain@stable
      - uses: taiki-e/install-action@cargo-semver-checks
      - name: Run release-plz release-pr
        uses: release-plz/action@v0.5
        with:
          command: release-pr
          config: release-plz.toml
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
          CARGO_REGISTRY_TOKEN: ${{ secrets.CARGO_REGISTRY_TOKEN }}

  release-plz-tag:
    name: "Tag Merged Release Commit (vX.Y.Z)"
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: dtolnay/rust-toolchain@stable
      - name: Run release-plz release
        uses: release-plz/action@v0.5
        with:
          command: release
          config: release-plz.toml
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

---

### 3.4 Layer 4 — Local Developer Tasks (`mise.toml` & `release.toml`)

[`mise.toml`](../mise.toml) provides three deterministic local release tasks:

1. **`mise run version-check` (5-Surface Parity Gate):** Verifies exact match across `Cargo.toml`, `Cargo.lock` (`cortex-core` + `cortex-admin` + `cortex-cli`), top numbered `## [X.Y.Z]` header in `CHANGELOG.md`, `CORTEX_SCHEMA_VERSION` (`3.3.0-FINAL`), and `./target/release/cortex --version`.
2. **`mise run next-version` (Read-Only SemVer Calculator):** Analyzes Conventional Commits since the latest `v*` tag without mutating any file.
3. **`mise run release-prep [auto|patch|minor|major]` (Atomic Local Release Runner):**
   1. Verifies clean Git working tree (`git status --porcelain`).
   2. Computes target SemVer and runs `cargo test --workspace`.
   3. Updates root `Cargo.toml` and `Cargo.lock`.
   4. Prepends `## [X.Y.Z] - YYYY-MM-DD` to `CHANGELOG.md`.
   5. Runs `cargo build --release` and `cortex doctor --json`.
   6. Commits `chore(release): vX.Y.Z` and creates annotated tag `vX.Y.Z`.
   7. Rebuilds `./target/release/cortex` on the tagged `HEAD` for clean `build=X.Y.Z` provenance.
