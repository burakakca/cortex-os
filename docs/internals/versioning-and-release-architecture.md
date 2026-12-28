# CORTEX-OS 4-Layer Versioning and Release Engineering Architecture

> [!NOTE]
> **Who this is for:** Maintainers and contributors running local CI tasks (`mise`), checking anti-drift SSOT gates, or cutting binary and container releases. End users looking to install or use CORTEX-OS should start with [Getting Started](../getting-started.md).

- **Product / Schema Version:** `v3.24.0` (`CORTEX_SCHEMA_VERSION = "3.6.0"`, `user_version = 6`, `policy.lock.json` `schema_version = "1.3"`)
- **Navigation:** [Home (`README.md`)](../../README.md) · [Docs Index](../README.md) · [Changelog](../../CHANGELOG.md) · [Contributing](../../CONTRIBUTING.md) · [Security Hardening](./security-hardening-and-trust-boundaries.md) · [CLI Reference](./features-and-cli-guide.md)

---

## 1. Why a 4-Layer Architecture? (The Engineering Problem Solved)

In growing Rust workspaces, maintaining version numbers manually across source code, plugin templates, CI outputs, and documentation causes three recurring failures:

1. **Version Drift:** Root `Cargo.toml` stays at an older `X.Y.0` while hardcoded constants read `"X.Y.0-FINAL"` and commits refer to `vX.(Y+1)`, making it impossible to trace which exact commit produced a binary in the field.
2. **Coupling Storage Schema to Product Releases:** Bumping the database schema version on every CLI feature (`MINOR`) or bugfix (`PATCH`) unnecessarily invalidates users' local `cortex.sqlite` and `snapshot.bin` files.
3. **Untagged Provenance:** Without a compile-time link between annotated `vX.Y.Z` Git release tags and binary metadata, `cortex doctor --json` cannot tell whether a binary came from a clean release tag or a dirty development tree.

CORTEX-OS resolves this permanently with a **Two-Axis Single Source of Truth (`Two-Axis SSOT`)** and a **4-Layer Release Engineering Pipeline** (with 4 workspace crates: `crates/cortex-sys`, `crates/cortex-core`, `crates/cortex-admin`, `crates/cortex-cli`).

```mermaid
flowchart TD
    subgraph SSOT["Single Sources of Truth (SSOT)"]
        CARGO["Root Cargo.toml ([workspace.package].version; 4 crates incl. cortex-sys)"]
        GIT["Git Graph (.git/HEAD + Annotated v* Tags)"]
        SCHEMA["schema.rs (CORTEX_SCHEMA_VERSION = 3.6.0, user_version = 6) + lockfile.rs (policy v1.3 + N-1 compat) + ipc.rs"]
    end

    subgraph L1["Layer 1: Compile-Time Provenance (crates/cortex-cli/build.rs)"]
        ENVPKG["env!(CARGO_PKG_VERSION) -> CORTEX_VERSION, CLI, MCP, Plugins, SARIF"]
        ENVGIT["CORTEX_BUILD_VERSION + CORTEX_GIT_SHA -> --version, doctor, status"]
    end

    subgraph L2["Layer 2: Conventional Commits & Changelog (English cliff.toml)"]
        CLIFF["git-cliff Rules (feat->MINOR, fix/perf/security->PATCH, !->MAJOR)"]
        CHLOG["CHANGELOG.md (Keep a Changelog 1.1.0 + SemVer 2.0.0)"]
    end

    subgraph L3["Layer 3: Active Local CI, Release SSOT, Anti-Drift Docs & Modularity Gate (mise.toml)"]
        CILOC["mise run ci-fast / test / ci-full / ci-docker / ci-linux-gnu / release-dry-run / target-prune"]
        VCHK["mise run version-check (4-Crate + CHANGELOG + Dynamic Schema + Plugin + Binary / CORTEX_BIN Parity)"]
        DCHK["mise run docs-ssot-check (scripts/docs-ssot-check.py: 7-Gate Single-File Version SSOT, Links, Sole ADR Registry, CLI, Manifests & User-Doc Hygiene)"]
        HCHK["mise run check-historical-hashes (scripts/check-historical-hashes.py: Sorted JSON Catalog & Tag Coverage)"]
        MCHK["mise run check-modularity (scripts/check-modularity.py: 750/1200 File LOC, 100/150 Prod Fn LOC, Advisories & Self-Test)"]
        NVER["mise run next-version (Read-Only SemVer Calculator)"]
        RPREP["mise run release-prep (Preflight + Bump Cargo/Version SSOT Doc/Dockerfile/CHANGELOG + Build; 0 Commits/Tags)"]
        RFIN["mise run release-finalize (7/7 Docs SSOT + Historical Hashes + 0 *.cortex-merge + Single DCO Commit & Tag + Clean Rebuild)"]
    end

    subgraph L4["Layer 4: GitHub Release Workflow & Optional Manual Configs"]
        RELWF[".github/workflows/release.yml (3 Target Tarballs + SHA256SUMS + linux/amd64 cortex-ci GHCR)"]
        SEMCHK["Internal Crates publish=false / semver_check=false (ADR-0011: CLI & Wire SemVer)"]
        RELPR["Optional Manual release-plz.toml / release.toml (unwired from release.yml)"]
    end

    CARGO --> ENVPKG
    GIT --> ENVGIT
    SCHEMA --> ENVGIT
    GIT --> CLIFF --> CHLOG
    ENVPKG & ENVGIT --> VCHK
    CARGO & SCHEMA & CHLOG --> DCHK
    DCHK & HCHK & MCHK & VCHK --> CILOC
    GIT --> NVER --> RPREP --> RFIN
    RFIN --> DCHK
    RFIN --> HCHK
    RFIN --> RELWF
    CARGO --> SEMCHK --> RELPR
    CHLOG --> RELPR
```

---

## 2. Two-Axis Versioning (Single Source of Truth)

CORTEX-OS strictly separates **product release versioning** from **storage/wire schema versioning**:

| Version Axis | Canonical Source | Live Value *(see Banner Above)* | Propagated Surfaces | When It Changes |
| :--- | :--- | :---: | :--- | :--- |
| **Axis 1: Product & Binary Version (`SemVer`)** | Root `Cargo.toml` (`[workspace.package].version`, inherited via `version.workspace = true` across `cortex-sys`, `cortex-core`, `cortex-admin`, `cortex-cli`) | **`<workspace-version>`** *(banner line 4)* | `CORTEX_VERSION`, `cortex --version`, `cortex doctor --json` (`version`), `cortex status --json` (`version`), `mcp-stdio` (`serverInfo.version`), `.agents/.../plugin.json`, `Dockerfile.ci` (`ARG CORTEX_VERSION`), `gemini-extension.json`, `SARIF 2.1.0` (`driver.version`) | Every official `PATCH` (`fix`/`perf`/`security`), `MINOR` (`feat`), or `MAJOR` (`BREAKING CHANGE`) release via `mise run release-prep`. |
| **Axis 1b: Build Provenance** | `crates/cortex-cli/build.rs` + `.git/` | **`X.Y.Z`** *(on clean tag)* or **`X.Y.Z+g<sha>[.dirty]`** | `cortex --version` (`build=...`), `cortex doctor --json` (`build_version`, `git_sha`), `cortex status --json` (`build_version`, `git_sha`) | Automatically updates on every Git commit, `git tag -a`, or dirty worktree build. |
| **Axis 2: Storage, Lockfile & Wire Schema** | `crates/cortex-core/src/schema.rs`, `crates/cortex-core/src/policy_ratchet/lockfile.rs` & `crates/cortex-cli/src/ipc.rs` | **`3.6.0`** *(`user_version = 6` per `ADR-20261222-BD73E9`; `PROTOCOL_VERSION = "3.3.0-FINAL"`; `policy.lock.json` `schema_version = "1.3"` per `ADR-0020`/`ADR-0021` with N-1 backward verification; model-only `toolchains.lock.json` `schema_version = "3.8.0"` per `ADR-0007`/`ADR-0012`)* | `CORTEX_SCHEMA_VERSION`, `CORTEX_SCHEMA_USER_VERSION`, `POLICY_LOCK_SCHEMA_VERSION`, `PROTOCOL_VERSION`, `SCHEMA_VERSION`, `cortex_meta.schema_version`, `CXSNAP38` / `CXEMB33` headers, compile-time embedded model-only `toolchains.lock.json` trust root | **Only** when an ADR-approved SQLite schema migration (`ADR-20261222-BD73E9` Migration v6, `ADR-0009` Migration v5), RCU snapshot magic bump (`ADR-20261226-475637` `CXSNAP38`), `0600` UDS wire migration, or lockfile schema bump (`ADR-0007` `"3.8.0"`, `ADR-0020`/`ADR-0021` additive `"1.3"` adding `external_host_policy` and `git_local_write_policy` while preserving N-1 lockfile verification) is required. `ADR-0012..ADR-20261222-2B1AED` shipped with `0` SQLite migrations; `ADR-20261222-BD73E9` advances strictly additively to clean SemVer `CORTEX_SCHEMA_VERSION = "3.6.0"` / `user_version = 6` (retiring the legacy `"-FINAL"` suffix on storage schema versions) while preserving `manifest_schema: 1` and `prefs_schema: 1`. |

> [!IMPORTANT]
> **Safe Binary & Migration v6 Upgrade Guarantee (`ADR-20261222-BD73E9`):** Upgrading to the current release (`CORTEX_SCHEMA_VERSION = "3.6.0"`, `user_version = 6`) from prior `3.x` workspaces preserves all existing user data:
> - Opening an older (`user_version < 6`) `cortex.sqlite` refuses active `daemon.sock` locks (`MIGRATION_DAEMON_ACTIVE` across all default-DB CLI entrypoints; run `cortex upgrade --restart-service`), creates a verified `0600` `O_NOFOLLOW` SQLite Online Backup (`$CORTEX_HOME/backups/cortex-pre-v6-<utc-ts>.sqlite`), asserts `PRAGMA integrity_check = ok`, and applies strictly additive Migration v6 DDL (`adr_amendments`, `adr_amendment_revisions`, `adr_epistemic_meta`, append-only/no-delete/WAL-sequence triggers; zero `DROP TABLE` or `edges` rebuilds) inside one `BEGIN IMMEDIATE` transaction — auto-restoring the pre-migration backup on any error (`restore_pre_v6_backup`). Legacy `CXSNAP35`..`CXSNAP37` snapshots rebuild deterministically to `CXSNAP38` from SQLite (persisting all 8 `IndexedEpistemicMeta` fields and `NodeType::Decision` Decision-first vectors with `0` additional SQLite schema migrations and `0` `shadow_rule_candidates` purges per `ADR-20261226-475637`), and older binaries reading a `user_version = 6` database fail closed cleanly with an upgrade notice (`UNSUPPORTED_FUTURE_SCHEMA`).

---

## 3. How the 4 Layers Work

### 3.1 Layer 1 — `crates/cortex-cli/build.rs` Compile-Time Provenance

`crates/cortex-cli/build.rs` enforces `#![forbid(unsafe_code)]`, **zero external build dependencies**, and **zero environment mutation**:

- **`CORTEX_GIT_SHA`:** Embeds `git rev-parse --short=10 HEAD` (falling back cleanly to `"nogit"` in source tarballs or `Dockerfile.ci` builds without `.git`).
- **`CORTEX_GIT_DESCRIBE`:** Runs `git describe --tags --match v[0-9]* --always --dirty` so non-release asset tags (such as `models-e5-small-v1`) never pollute build provenance or exact-tag detection.
- **`CORTEX_BUILD_VERSION`:**
  - Exact clean `vX.Y.Z` tag build: **`X.Y.Z`**.
  - Post-tag development commits or dirty worktree: **`X.Y.Z+g<sha>`** or **`X.Y.Z+g<sha>.dirty`**.
- **Zero-Overhead Incremental Rerun:** Registers `cargo:rerun-if-changed` strictly on `<git_dir>/HEAD`, `<git_dir>/index`, the resolved symbolic branch ref (`refs/heads/...`), `<common_dir>/packed-refs`, and `<common_dir>/refs/tags` (supporting both standard `.git/` directories and linked `git worktree` `.git` `gitdir:`/`commondir` files), keeping `--dirty` build provenance accurate on staging/commit/tag changes without watching the full workspace.

Verification commands:

```bash
cortex --version --ast-grep
# -> cortex <version> (build=<version>, schema=3.6.0, profile=multilingual-e5-small-v1-candle-f16, ast-grep-core=in-process-ok, smoke_matches=1)

cortex doctor --json
# -> {"status":"ok","exit_code":0,"version":"<version>","build_version":"<version>","git_sha":"...","schema_version":"3.6.0",...}
```

---

### 3.2 Layer 2 — English `cliff.toml` & Conventional Commits SemVer Rules

Root [`cliff.toml`](../../cliff.toml) (100% English; invoked manually via `git cliff -c cliff.toml --unreleased`, while `mise run release-prep` is the active local release SSOT) deterministically maps Git history into SemVer increments and [`CHANGELOG.md`](../../CHANGELOG.md) sections:

| Commit Prefix / Footer | SemVer Impact | `CHANGELOG.md` Section | Example Commit Subject |
| :--- | :---: | :--- | :--- |
| `<type>!:` or `BREAKING CHANGE:` in body | **MAJOR** (`X.0.0`) | `Breaking Changes` | `feat(ipc)!: require v4 binary handshake frame` |
| `security:` / `sec:` / `fix(sec):` | **PATCH** (`X.Y.Z`) | `Security` | `security(sandbox): block nested symlink escape` |
| `feat:` / `feat(<scope>):` | **MINOR** (`X.Y.0`) | `Added` | `feat(policy): add policy.lock.json v1.3 and cortex policy CLI` |
| `fix:` / `perf:` | **PATCH** (`X.Y.Z`) | `Fixed` *(`mise run release-prep`)* / `Fixed & Performance` *(optional `cliff.toml`)* | `fix(rcu): preserve overflow writes in DeltaOverlay compaction` |
| `refactor:` | None (`0`) | `Changed` | `refactor(core): split policy_ratchet into focused submodules` |
| `docs:` | None (`0`) | `Documentation` | `docs(ssot): enforce single-file version SSOT and sole ADR registry` |
| `test:` / `ci:` / `build:` / `chore:` | None (`0`) | *(Skipped)* | `chore(release): vX.Y.Z` *(auto-skipped to avoid loops)* |

---

### 3.3 Layer 3 — Active Local CI, Release SSOT, Anti-Drift Docs & Modularity Workflow (`mise.toml`)

[`mise.toml`](../../mise.toml) is the **active single source of truth** for local CI verification, release engineering, documentation anti-drift enforcement, and workspace quality gates across all **4 workspace crates** (`crates/cortex-sys`, `crates/cortex-core`, `crates/cortex-admin`, `crates/cortex-cli`):

1. **`mise run ci-fast`, `mise run test` & `mise run ci-full` (Local CI Parity Gates):**
   - **`mise run ci-fast`:** Runs `docs-ssot-check`, `check-historical-hashes`, `check-modularity` (including `--self-test`), generalized zero-`unsafe` discovery across `crates/*/src` excluding `crates/cortex-sys`, workspace + slim (`-p cortex-cli --no-default-features`) checks, `cargo clippy --workspace --all-targets --locked -- -D warnings` (enforcing `[workspace.lints.clippy] cognitive_complexity = "warn"` with `clippy.toml` threshold `35`), and `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` (also available standalone as `mise run doc-check`).
   - **`mise run test`:** Runs the workspace test suite with `CORTEX_DISABLE_LOCAL_METRICS=1` (isolating live `~/.cortex/metrics.jsonl`), using `cargo-nextest` when installed and falling back cleanly to `cargo test --workspace --locked`.
   - **`mise run ci-full`:** Full local parity combining `ci-fast`, workspace tests, offline `cortex eval --embedder auto --json` (defaults to `--suite all` covering legacy + 6-layer quality suites in `offline_smoke` mode), isolated-`CORTEX_HOME` `cortex doctor --json`, and `version-check`.
   - **`mise run ci-docker`** & **`mise run ci-linux-gnu`:** Builds `Dockerfile.ci` locally (copying all compile-time `include_str!` workspace assets explicitly through the default-deny `.dockerignore`) and executes a hardened `--network=none --read-only` smoke check, or runs Linux GNU clippy/test parity inside Docker.
   - **`mise run build-linux-onnx-assets`:** Runs [`scripts/build-linux-onnx-assets.sh`](../../scripts/build-linux-onnx-assets.sh) in Docker to produce and verify pinned Linux GNU (`ort`) and Linux musl (`tract-onnx`) ONNX/ORT assets.
   - **`mise run release-dry-run`:** Stages the local release tarball (`COPYFILE_DISABLE=1`) and `SHA256SUMS.txt`, verifies checksums, extracts and smoke-tests `--version --ast-grep`, and verifies isolated `doctor` and `version-check` without mutating Git commits or tags.
   - **`mise run target-prune`:** Inspects and prunes stale `target/` build artifacts.
2. **`mise run version-check` (Dynamic Multi-Surface Parity Gate):** Verifies that all 4 workspace crate manifests (`crates/cortex-{sys,core,admin,cli}/Cargo.toml`) inherit `version.workspace = true`, that `Cargo.toml`, `Cargo.lock` (`cortex-sys` + `cortex-core` + `cortex-admin` + `cortex-cli`), `.agents/plugins/cortex-os/plugin.json`, and the top numbered `## [X.Y.Z]` header in `CHANGELOG.md` match identically, dynamically parses `CORTEX_SCHEMA_VERSION` (`^\d+\.\d+\.\d+$`) and `CORTEX_SCHEMA_USER_VERSION` (`>= 5`) from `crates/cortex-core/src/schema.rs`, and verifies binary `--version` matches both axes. Supports `CORTEX_BIN=<path>` override (e.g., `./target/debug/cortex`) and auto-builds `./target/release/cortex` (`--package cortex-cli --bin cortex`) if absent (`CORTEX_NO_BUILD=1` opt-out).
3. **`mise run docs-ssot-check` (`scripts/docs-ssot-check.py`, `< 1s`, Zero Rust Build):** Invokes pure Python 3 stdlib verifier [`scripts/docs-ssot-check.py`](../../scripts/docs-ssot-check.py) (which reads live SSOT dynamically from `Cargo.toml`, `crates/cortex-core/src/schema.rs`, `crates/cortex-core/src/policy_ratchet/lockfile.rs`, sealed `HUMAN_VERIFIED` `docs/adr/ADR-*.md`, and `crates/cortex-cli/src/cli.rs`), failing closed with `file:line` diagnostics across 7 deterministic anti-drift gates:
   - **Gate 1 (`G1-BANNER`) — Strict Single-File Version Banner SSOT + Anti-Sprawl:** Only `docs/internals/versioning-and-release-architecture.md` carries the live `- **Product / Schema Version:**` banner in lines 1–25 (with no stale `in preparation` line). `README.md` is forbidden from repeating `**Product / Schema Version:**` anywhere in non-fenced content and links here cleanly; all other living docs (`CONTRIBUTING.md`, `docs/README.md`, top-level `docs/*.md`, and all other `docs/internals/*.md`) are forbidden from repeating `**Product / Schema Version:**` and must carry `- **Version & Schema SSOT:**` pointing here in lines 1–25.
   - **Gate 2 (`G2-LINKS`) — Relative Link & Anchor Integrity:** Every relative Markdown link `[text](target)` and GitHub-slugified `#anchor` outside fenced code blocks and inline code spans across `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, top-level `docs/*.md`, and `docs/internals/*.md` resolves to a real file and heading *(while `CHANGELOG.md` is validated separately by `G3-CHANGELOG`)*.
   - **Gate 3 (`G3-CHANGELOG`) — `CHANGELOG.md` Hygiene:** Top `## [X.Y.Z]` matches `Cargo.toml`, no stale `## [Unreleased]` heading targets `<= ws_ver`, and the top 25 lines match live schema & `user_version`.
   - **Gate 4 (`G4-CLI`) — Top-Level CLI Subcommand Parity:** Every `pub enum Commands` variant in `crates/cortex-cli/src/cli.rs` is documented in `docs/internals/features-and-cli-guide.md`.
   - **Gate 5 (`G5-ADRS`) — Sole ADR Registry Parity:** Every `HUMAN_VERIFIED` `docs/adr/ADR-*.md` is linked in **`docs/README.md`** (the sole canonical ADR registry at [`docs/README.md#sealed-architecture-decision-records`](../README.md#sealed-architecture-decision-records)), and `README.md` links to `docs/README.md` without duplicating the full ADR table.
   - **Gate 6 (`G6-MANIFESTS`) — Full Manifest, Toolchain, Sidecar & `include_str!` Asset Coherence:** Verifies all `ARG CORTEX_VERSION` occurrences, `# CORTEX-OS vX.Y.Z` header / `# export VERSION="vX.Y.Z"` example comments, and explicit `COPY` lines for all 6 compile-time `include_str!` workspace assets (`toolchains.lock.json`, `profiles/scip-macos-seatbelt.sb`, `scripts/cortex-scip-linux-sandbox.sh`, `profiles/.srt-settings.json`, `.container-use/environment.json`, `.github/workflows/cortex-ci.yml`) in `Dockerfile.ci`; verifies pinned Rust toolchain channel parity from `rust-toolchain.toml` across `mise.toml`, `Dockerfile.ci`, `.github/workflows/rust-ci.yml`, and `.github/workflows/release.yml`; verifies `.agents/plugins/cortex-os/plugin.json`, `mise.toml:1`, and **every** entry's `managed_version` (plus top-level `cortex_version`) in `.cortex/managed.lock.json` match `Cargo.toml` identically; and fails closed if any uncommitted `*.cortex-merge` sidecar exists anywhere in the repository.
   - **Gate 7 (`G7-USER-DOC-HYGIENE`) — Top-Level User-Doc Structure & Hygiene:** Enforces that top-level `docs/*.md` stays strictly limited to `README.md` plus the 4 crisp user guides (`how-it-works.md`, `getting-started.md`, `everyday-workflows.md`, `ci-and-teams.md`), and forbids internal tracking codes and Rust source filenames in `README.md` and the 4 user guides.
4. **`mise run check-historical-hashes` (`scripts/check-historical-hashes.py`, `< 1s`) & `mise run archive-template-hashes` (`scripts/archive-template-hashes.py`):** Verifies the compile-time JSON data catalog [`crates/cortex-cli/assets/historical_template_hashes.json`](../../crates/cortex-cli/assets/historical_template_hashes.json) (loaded once via `include_str!` + `OnceLock` in `historical_hashes.rs`, archiving all prior releases through the current release in `Cargo.toml` with optional `"profile"` tags so `profile_infer.rs` derives fallback lean/socratic and oss/default hashes dynamically from JSON with zero manual `HISTORICAL_V*` Rust constants) for strictly ascending SemVer keys, deterministic `(path, sha256)` sorting, strict lowercase 64-hex SHA-256 digests, consistent profile tags on multi-variant profile paths, zero duplicate rows, and full coverage of prior release tags and live `.cortex/managed.lock.json` templates. `scripts/archive-template-hashes.py` deterministically extracts all canonical `FullTemplate` rows via `upgrade::catalog::tests::emit_current_version_template_hashes_json` and is wired into `mise run release-prep` (auto-archiving any missing `latest_tag` and the new release version) and `mise run release-finalize` (`--check --version <ws_ver>`). Under `ADR-0023`, untracked workstation-local `.git/hooks/*` scripts are excluded from Git-tracked `.cortex/managed.lock.json` (while legacy manifest entries are tolerated read-only when absent and pruned idempotently on `cortex upgrade`, preserving `manifest_schema: 1`, `prefs_schema: 1`, and reconciled Category B/C customizations across re-running `cortex init --target` — reset customized files via `cortex upgrade --resolve <PATH> --accept-template`).
5. **`mise run check-modularity` (`scripts/check-modularity.py`, Structural Rust Modularity v2 — `ADR-20261225-0DADD2`):** Runs deterministic self-tests (`--self-test`) and scans every `.rs` source file across `crates/*/src/**/*.rs` (excluding inline `#[cfg(test)]` items and non-symlink files reachable strictly via `#[cfg(test)]` `mod` edges from crate roots, including `#[path = "..."]` test modules), enforcing: (a) cohesive non-test file limits (`<= 750` soft warning, `<= 1,200` hard ceiling, auto-retiring shrink-only `LEGACY_FILE_BASELINES`); (b) single-owner per-function non-test length limits (`<= 100` soft warning, `<= 150` hard ceiling, auto-retiring shrink-only `LEGACY_FN_BASELINES`); and (c) non-blocking directory fanout (`> 16` production `.rs` files) and non-root `pub(crate)` visibility advisories, paired with compiler-enforced `clippy::cognitive_complexity` (`35`) in `Cargo.toml` + `clippy.toml`.
6. **`mise run next-version` (Read-Only SemVer Calculator):** Analyzes Conventional Commits since the latest `v*` tag without mutating any file.
7. **`mise run release-prep [auto|patch|minor|major] [--dry-run]` (Stage 1 — Local Bump & Build; Zero Premature Commits/Tags):**
   1. Verifies clean Git working tree (`git status --porcelain`; warns and continues read-only under `--dry-run`) and refuses to overwrite an existing `vX.Y.Z` tag.
   2. Computes target SemVer and runs pre-release gates (`docs-ssot-check`, `check-historical-hashes`, `check-modularity`, zero-`unsafe` check outside `crates/cortex-sys`, slim `-p cortex-cli --no-default-features` check, `clippy -D warnings`, `rustdoc -D warnings`, and `cargo test --workspace --locked`), exiting with a planned-mutation preview when `--dry-run` is passed.
   3. Updates root `Cargo.toml` and refreshes `Cargo.lock` (`cargo check --workspace --offline`) across all 4 crates (`cortex-sys`, `cortex-core`, `cortex-admin`, `cortex-cli`).
   4. Atomically synchronizes the canonical `- **Product / Schema Version:**` banner in the sole version-SSOT doc (`docs/internals/versioning-and-release-architecture.md`), updates `Dockerfile.ci` (`ARG CORTEX_VERSION`, `# CORTEX-OS vX.Y.Z` header, and `# export VERSION="vX.Y.Z"`), updates the `CHANGELOG.md` Two-Axis intro, prepends `## [X.Y.Z] - YYYY-MM-DD` to `CHANGELOG.md`, and runs `scripts/archive-template-hashes.py` to archive both any missing prior tag and the new release version in `crates/cortex-cli/assets/historical_template_hashes.json` (never mutating Tier-1 `.agents/plugins/cortex-os/plugin.json` outside `cortex upgrade`, and creating **0 commits and 0 tags**).
   5. Builds `./target/release/cortex` (`CARGO_INCREMENTAL=0`) and prints the human `/dev/tty` handoff: install the canonical binary (`cargo install --path crates/cortex-cli --locked --force`), run `cortex upgrade --restart-service` (plus `--resolve` if any merge sidecars appear) to converge all managed templates and `.cortex/managed.lock.json`, and then run `mise run release-finalize`.
8. **`mise run release-finalize [--dry-run]` (Stage 2 — Single DCO Commit, Single Annotated Tag & Clean Provenance Rebuild):**
   1. Refuses if tag `vX.Y.Z` already exists (**zero `git tag -f`**) or if unexpected untracked files or any `*.cortex-merge` sidecars exist.
   2. Verifies **7/7** `docs-ssot-check` (confirming every `.cortex/managed.lock.json` entry and `plugin.json` converged to `ws_ver`), `scripts/archive-template-hashes.py --check --version <ws_ver>`, `check-historical-hashes`, and `check-modularity`.
   3. Creates **one** DCO commit (`chore(release): vX.Y.Z`) and **one** annotated tag `vX.Y.Z`.
   4. Rebuilds `./target/release/cortex` cleanly (`CARGO_INCREMENTAL=0`) directly on the tagged `HEAD` so `CORTEX_BUILD_VERSION` (`build=X.Y.Z`, zero `.dirty`) and `CORTEX_GIT_SHA` match the annotated tag identically, verifies isolated-`CORTEX_HOME` `cortex doctor --json` (`git_sha == git rev-parse --short=10 HEAD`), and confirms `mise run version-check`.

---

### 3.4 Layer 4 — GitHub Release Pipeline (`.github/workflows/release.yml`) & Optional Manual Configs

`.github/workflows/release.yml` runs on pushed `v*` tags and `workflow_dispatch` (`push_ci_image`, `skip_binaries`) with `concurrency: release-${{ github.ref }}`, `CARGO_INCREMENTAL=0`, and `Swatinem/rust-cache@v2.9.3` across four jobs:

| Job | Runner | Published Output & Guarantees |
| :--- | :--- | :--- |
| **`build-linux`** | `ubuntu-24.04` (`timeout: 30m`) | On `v*` tags, verifies tag matches `Cargo.toml`; builds `x86_64-unknown-linux-gnu` with `--profile dist --locked` (stripped, thin LTO), verifies `$ORIGIN` `RUNPATH` via `readelf -d`, runs `--version --ast-grep` (asserting clean `build=<ver>,` on tagged builds), packages `cortex-<tag>-x86_64-unknown-linux-gnu.tar.gz`, and uploads artifact `dist-x86_64-unknown-linux-gnu` (`retention-days: 1`). |
| **`build-macos`** | `macos-15` (`timeout: 60m`) | Consolidated single macOS runner structured as three supply-chain-isolated stages uploading artifact `dist-macos` (`retention-days: 1`):<br>**Build & pre-sign verification (zero Apple signing secrets in env):** Verifies tag-vs-`Cargo.toml` parity on `v*` tags; builds native `aarch64-apple-darwin` and cross-compiled `x86_64-apple-darwin` sequentially with `--profile dist --locked`, `MACOSX_DEPLOYMENT_TARGET=11.0`, dynamic `SDKROOT`, and target-scoped `CFLAGS`/`CXXFLAGS`; verifies `lipo -archs`, `otool -L` system-only dylib links, `otool -P` embedded `__TEXT,__info_plist` (`CFBundleIdentifier = com.cortex.serve`), and pre-sign `arm64` `--version --ast-grep` (clean `build=<ver>,` on tags).<br>**Dedicated signing & notarization (`macos_signing`, inline inside `.github/workflows/release.yml`):** Sole stage receiving the 6 GitHub Actions secrets (`APPLE_DEVELOPER_ID_CERT_P12_B64`, `APPLE_DEVELOPER_ID_CERT_PASSWORD`, `APPLE_SIGNING_IDENTITY`, `APPLE_NOTARY_KEY_P8_B64`, `APPLE_NOTARY_KEY_ID`, `APPLE_NOTARY_ISSUER_ID`) plus optional repository variable `vars.CORTEX_MACOS_REQUIRE_SIGNING`. Fails closed on partial secrets (`1..5` of `6`) or when `vars.CORTEX_MACOS_REQUIRE_SIGNING=true` with missing secrets (never ships half-configured un-notarized Developer ID binaries). When all 6 secrets are set, imports the PKCS#12 certificate into an isolated `0700` temporary keychain (`-T /usr/bin/codesign`, masked CSPRNG password, unconditional `EXIT` cleanup), signs both `aarch64-apple-darwin` and `x86_64-apple-darwin` with Hardened Runtime + Apple timestamp (`--options runtime --timestamp --identifier com.cortex.serve`), verifies `codesign --verify --strict` + `codesign -dvvv`, destroys the temporary keychain before contacting Apple, and notarizes both bare Mach-O binaries together via `xcrun notarytool submit --wait` (verifying `status == "Accepted"`, retrying `notarytool log` to tolerate Apple log-propagation lag, and failing closed unless `ticketContents` matches each signed binary's `CDHash` for both `aarch64-apple-darwin` (`arm64`) and `x86_64-apple-darwin` (`x86_64`) in Apple CloudKit — bare Mach-O executables do not use `stapler`). When `0` secrets are set (and `vars.CORTEX_MACOS_REQUIRE_SIGNING` is not `true`), pre-binds embedded `__TEXT,__info_plist` via `/usr/bin/codesign --force --sign -` and verifies `Identifier=com.cortex.serve` + `Info.plist entries=`.<br>**Post-sign verification & packaging (zero secrets in env):** Fails closed on empty/unexpected `SIGNING_MODE`, re-verifies `codesign --verify --strict` + `codesign -dvvv` (failing closed on `Timestamp=none` in Developer ID mode), runs `./target/aarch64-apple-darwin/dist/cortex --version --ast-grep` to prove Hardened Runtime compatibility, and packages `COPYFILE_DISABLE=1` tarballs. |
| **`publish-release`** | `ubuntu-slim` (`needs: [build-linux, build-macos]`, `timeout: 10m`) | Downloads all 3 target archives (zero repo checkout), asserts exactly 3 `.tar.gz` archives exist, generates deterministic `LC_ALL=C sha256sum` -> `SHA256SUMS.txt` and self-checks `sha256sum -c`, uploads `release-checksums` (`retention-days: 7`), and creates/uploads the GitHub Release on `refs/tags/v*` (automatically passing `--prerelease` for `v*-*` tags so pre-releases never hijack `/releases/latest/download/SHA256SUMS.txt` used by `scripts/install.sh`). |
| **`publish-ci-image`** | `ubuntu-24.04` (`timeout: 30m`) | Verifies tag-vs-`Cargo.toml` parity on `v*` tags, builds [`Dockerfile.ci`](../../Dockerfile.ci) (`--platform linux/amd64 --target runtime` — default slim `--profile dist --no-default-features` static musl `cortex` on Alpine 3.24, verifying `PT_GNU_STACK`, zero `PT_INTERP`/`DT_NEEDED`, and `/usr/local/bin/cortex --version --ast-grep` before pushing) using GHCR registry cache (`type=registry,ref=${IMAGE_REPO}:buildcache,mode=max,ignore-error=true`, keeping the 10 GB GHA cache free for Rust), pushes `ghcr.io/<owner>/cortex-ci:<tag>-musl`, validates the immutable `@sha256:<64-hex>` digest, and on strict stable `refs/tags/vX.Y.Z` tags automatically updates `vars.CORTEX_CI_IMAGE` (via explicit `--repo`) when optional secret `CORTEX_VARS_TOKEN` (repo-scoped fine-grained PAT with `Variables: Read and write`) is set — or emits a ready-to-run `gh variable set CORTEX_CI_IMAGE` one-liner in `$GITHUB_STEP_SUMMARY`. *(Optional `Dockerfile.ci` target `scip-toolchains` and multi-arch `linux/arm64` builds are manual, not built by `release.yml`.)* |

#### Pre-Push Maintainer CD Verification Checklist

Before pushing a new release tag (`git push origin main && git push origin vX.Y.Z`), verify every distribution path locally:

1. **Workspace gates & `scripts/install.sh` suite:** `mise run ci-full` (includes `docs-ssot-check`, `check-historical-hashes`, `check-modularity`, zero-`unsafe`, slim `--no-default-features` check, `clippy -D warnings`, `rustdoc -D warnings`, full workspace tests including offline `scripts/install.sh` tests, `offline_smoke` eval, isolated `doctor`, and `version-check`).
2. **Release archive & checksum smoke test:** `mise run release-dry-run` (verifies `--profile dist`, tarball extraction, `SHA256SUMS.txt`, `--version --ast-grep`, and `doctor` with zero Git mutations).
3. **Container & Linux parity:** `mise run ci-docker` (builds `Dockerfile.ci` `runtime` and runs the hardened `--network=none --read-only --memory=192m` `ci-check --tier 1` smoke test) and `mise run ci-linux-gnu` (runs full Linux GNU clippy/test/`eval`/`doctor`/`ci-check` parity in `ubuntu:24.04`).
4. **Two-stage tagged release:** Run `mise run release-prep` -> `cargo install --path crates/cortex-cli --locked --force` -> `/dev/tty` `cortex upgrade --restart-service` -> `mise run release-finalize` -> `git push origin main && git push origin vX.Y.Z`.
5. **Post-release verification:** Confirm `.github/workflows/release.yml` publishes all 3 tarballs + `SHA256SUMS.txt` and `ghcr.io/<owner>/cortex-ci:vX.Y.Z-musl`, verify the macOS signing & notarization summary in `$GITHUB_STEP_SUMMARY` (Developer ID Application signed + Apple notarized when secrets are configured, or ad-hoc `Info.plist`-bound otherwise), and ensure `vars.CORTEX_CI_IMAGE` is rotated (automatically via `CORTEX_VARS_TOKEN` or via the emitted `gh variable set` command) whenever `ci-check` rules or policy logic changed.

> [!NOTE]
> Neither [`release-plz.toml`](../../release-plz.toml) nor [`release.toml`](../../release.toml) is wired into `.github/workflows/release.yml` (which builds and publishes artifacts from tagged releases created by `mise run release-prep` -> `mise run release-finalize`). Both files are kept aligned with the 4-crate workspace strictly for optional manual `release-plz` or `cargo-release` invocations.

- **[`release-plz.toml`](../../release-plz.toml):** Locks `cortex-sys`, `cortex-core`, `cortex-admin`, and `cortex-cli` in `version_group = "cortex-os"` with `publish = false` on the three internal workspace library crates (`crates/cortex-{sys,core,admin}/Cargo.toml`) and `semver_check = false` workspace-wide (`ADR-0011`), documenting that SemVer stability guarantees apply strictly to the distributed `cortex` CLI binary and on-disk/wire contracts (`policy.lock.json`, SQLite schema, SARIF, MCP/JSON-RPC, exit codes) rather than unpublished internal Rust crate structs. Uses `changelog_config = "cliff.toml"` and `git_tag_name = "v{{ version }}"`.
- **[`release.toml`](../../release.toml):** Mirrors `shared-version = true`, `tag-name = "v{{version}}"`, `publish = false`, `push = false`, and `allow-branch = ["main"]` for optional manual `cargo release` workflows.
