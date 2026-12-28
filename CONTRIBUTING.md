# Contributing to CORTEX-OS

- **Version & Schema SSOT:** See [Versioning & Release Architecture](docs/internals/versioning-and-release-architecture.md#2-two-axis-versioning-single-source-of-truth).

Thank you for your interest in contributing to **CORTEX-OS**. All contributions are licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE)) and must adhere to the project's deterministic engineering, epistemic governance, and security invariants. For vulnerability reporting, see [SECURITY.md](SECURITY.md).

---

## 1. Developer Certificate of Origin (DCO)

Every commit submitted to CORTEX-OS **must** include a Developer Certificate of Origin (`DCO`) sign-off line (`Signed-off-by:`). By adding this line, you certify that you wrote or otherwise have the right to submit the contribution under the Apache-2.0 license.

Use `git commit -s` when committing:

```bash
git commit -s -m "fix(cli): preserve UTF-8 char boundaries in revoked context truncation"
```

DCO sign-off is a repository contributor policy expected on pull requests (not currently enforced by an automated GitHub Actions workflow).

---

## 2. Contributor Workflow & Local Verification Gates

External OSS contributors can fork, build, test, and pass PR governance gates with **zero cloud accounts, zero embedding model downloads, and zero daemon setup**. For full installation, daemon, and onboarding walkthroughs, see [Getting Started](docs/getting-started.md).

### 2.1 Pinned Toolchains & OSS Contributor Workspace

```bash
# 1. Activate pinned toolchains (Rust 1.100.0 + rustfmt/clippy/rust-analyzer via rust-toolchain.toml, Node 26.13.1, pnpm 10.26.0, Python 3.15.2, Go 1.27.4)
mise install

# 2. Run the full workspace test suite and lint checks
mise exec -- cargo test --workspace --locked
mise exec -- cargo clippy --workspace --all-targets --locked -- -D warnings

# 3. Optional: initialize a zero-download contributor workspace / agent hooks
cortex init --contributor
cortex init --target <harness> --graceful-hooks
```

`cortex init --contributor` (alias: `--oss-contributor`) skips tracked repository governance writes (`_genesis/constitution.yaml`, `.cortex/managed.lock.json`) and hydrates local SQLite without requiring maintainer keys, while `cortex init --target <harness> --graceful-hooks` wraps generated hooks so contributors without `cortex` on `PATH` are not blocked (never a flag on `cortex hook-*` subcommands). Zero-download `DeterministicEmbedder` (`offline_smoke` eval profile, passive U-Gate closed) and `Stateless Read-Only` offline hook fallback are automatic runtime defaults whenever neural weights or `cortex serve` are absent.

**Contributor Dogfooding Hygiene:** When testing local builds of `cortex` while dogfooding CORTEX-OS in this repository, isolate dev state with `--cortex-home /tmp/cortex-dev` (e.g., `./target/debug/cortex scip index --direct --offline --cortex-home /tmp/cortex-dev`) so local runs never touch your live `~/.cortex` database or daemon socket. After reinstalling the canonical binary (`cargo install --path crates/cortex-cli --locked --force`), run `cortex service restart` in `/dev/tty` **and** reload long-lived IDE MCP servers (`cortex mcp-stdio`) to avoid `EXIT 76` `BUILD_HASH_MISMATCH`; after updating embedded skill/rule templates, sync on-disk Tier-1 managed files via `/dev/tty` `cortex upgrade --dry-run --restart-service` followed by `cortex upgrade --restart-service`.

### 2.2 Required Pre-PR Gates & Local CI Tasks (`mise.toml`)

Before opening a pull request, run the local `mise` CI parity tasks alongside the stateless Tier 1 PR gate:

```bash
# Fast local CI gate: docs-ssot-check, check-modularity, zero-unsafe grep outside crates/cortex-sys,
# workspace + slim (`-p cortex-cli --no-default-features`) check, clippy (`-D warnings`), and rustdoc (`-D warnings`)
mise run ci-fast

# Workspace test suite (uses `cargo-nextest` when installed, else `cargo test --workspace --locked`)
mise run test

# Full local CI parity: ci-fast + tests + offline `cortex eval --embedder auto` smoke +
# isolated `CORTEX_HOME` `cortex doctor --json` + `version-check`
mise run ci-full

# Stateless Zero-DB Tier 1 PR gate (< 120 MB RSS, zero SQLite/model loads)
cortex ci-check --tier 1 --base origin/main --head HEAD --no-ignore --json
```

Additional standalone `mise` tasks available locally:

- **`mise run docs-ssot-check`**, **`mise run check-historical-hashes`**, & **`mise run check-modularity`:** Zero-build living-docs SSOT verifier (`scripts/docs-ssot-check.py`), historical template hash catalog verifier (`scripts/check-historical-hashes.py`), and Structural Rust Modularity v2 verifier (`scripts/check-modularity.py`, including `--self-test`).
- **`mise run doc-check`:** Runs `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` to ensure zero broken or private intra-doc links across workspace crates.
- **`mise run version-check`:** Verifies Two-Axis SemVer parity across Cargo manifests, `Cargo.lock`, `CHANGELOG.md`, `plugin.json`, schema constants, and binary `--version`. Supports `CORTEX_BIN=<path>` override (e.g., `./target/debug/cortex`) and auto-builds `./target/release/cortex` (`--package cortex-cli --bin cortex`) if absent (`CORTEX_NO_BUILD=1` to opt out).
- **`mise run ci-docker`** & **`mise run ci-linux-gnu`:** Local `Dockerfile.ci` build & hardened `--network=none --read-only` smoke test, plus Linux GNU Docker clippy/test parity.
- **`mise run build-linux-onnx-assets`:** Reproducible Docker builder for pinned Linux GNU (`ort`) and Linux musl (`tract-onnx`) ONNX/ORT neural assets (`scripts/build-linux-onnx-assets.sh`).
- **`mise run release-dry-run`:** Stages the local release tarball + `SHA256SUMS.txt` without Git mutations.
- **`mise run target-prune`:** Inspects and prunes stale `target/` build artifacts.

In GitHub Actions (`.github/workflows/rust-ci.yml`, 7 jobs), docs-only PRs (excluding `docs/adr/` and harness/plugin configs) run only `docs-ssot-check`, code PRs run Linux GNU (`ubuntu-24.04`, incl. `cortex ci-check --tier 1`), Linux musl (`ubuntu-24.04`), and `modularity-and-unsafe` (`ubuntu-slim`), `rust-macos` (`macos-15`) runs on `main`, macOS-sensitive path changes, or PR labels `ci:macos` / `ci:neural-parity`, and opt-in `neural-cross-target-parity` (`ubuntu-slim`) verifies real-weight triple-target cosine & `DecisionHead` parity on `ci:neural-parity` / `run_neural_parity` (with `.github/workflows/cortex-ci.yml` running the stateless Tier 1 AST gate on `ubuntu-24.04`).

---

## 3. Contributor Engineering & Governance Invariants

1. **Human-in-the-Loop (`HITL`) & Epistemic Authority:** AI agents cannot mint `HUMAN_VERIFIED` or `CONSTITUTIONAL` decisions, bypass `/dev/tty` PIN/SSHSIG quorum gates, or invoke mutating governance CLI commands (`approve`, `reject`, `decide`, `calibrate`, `adr`, `grant`, `policy`, `init`, `bootstrap`, `upgrade`, `service`, `rules pack install`, `consolidate --stage`, `sync push|shred`) or GitHub label bypasses. See [Epistemic Acceptance Gates](docs/internals/epistemic-acceptance-gates.md) for the trust hierarchy, 6/6-harness primary `cortex_teach_rule` vs. secondary `U-Gate v2` rules, and `cortex eval` acceptance criteria.
2. **Protected Governance Paths (`EXIT 78`):** Live hooks and `cortex ci-check` enforce the universal 4-tier `Tier × Operation` Deny-Overrides-Allow path model (`TIER1_CORTEX_INVARIANT`, `TIER0_MANAGED_TEMPLATE`, `TIER2_GRANTABLE`, `TIER2_SENSITIVE_BREAK_GLASS`, plus Tier-3 `external_host_policy`) and `policy.lock.json` `v1.3` custom path tiers; legitimate PR changes to protected paths require maintainer review (`.github/CODEOWNERS`) and `cortex:policy-approved`. For exact protected path lists, Protected-Ancestor Guards, and bypass hardening, see [Security Hardening & Trust Boundaries](docs/internals/security-hardening-and-trust-boundaries.md).
3. **Zero Inline Suppressions (`EXIT 79` / `EXIT 80`):** Adding `// cortex-ignore` or `// ast-grep-ignore` in new diff lines (`+` lines) is blocked (`EXIT 79` in `ci-check`, `EXIT 80` in `orchestrate`; pure `.md`/`.markdown` files are exempt). Fix the underlying violation instead of suppressing it.
4. **Structural Rust Modularity v2 ([ADR-20261225-0DADD2](docs/adr/ADR-20261225-0DADD2-structural-rust-modularity-v2.md), `mise run check-modularity` & `clippy.toml`):** Structural discipline combines compiler-enforced cognitive complexity with module-graph-aware non-test ratchets (excluding inline `#[cfg(test)]` items and non-symlink files reachable strictly via `#[cfg(test)]` `mod` edges from crate roots, including `#[path = "..."]` test modules):
   - **Compiler-Enforced Cognitive Complexity:** Root `Cargo.toml` wires `[workspace.lints.clippy] cognitive_complexity = "warn"` (inherited via `[lints] workspace = true`) with workspace-root `clippy.toml` (`cognitive-complexity-threshold = 35`), enforced under `cargo clippy --workspace --all-targets --locked -- -D warnings` with zero production `#[allow(clippy::cognitive_complexity)]` suppressions.
   - **Cohesive Non-Test File Ceiling:** `<= 750` non-test LOC soft review warning and `<= 1,200` non-test LOC hard ceiling per `.rs` file (`scripts/check-modularity.py`); pre-existing legacy monoliths above `1,200` LOC are ratcheted shrink-only and auto-retire once `<= 1,200` LOC.
   - **Single-Owner Per-Function Non-Test Length Ratchet:** `<= 100` non-test LOC soft warning and `<= 150` non-test LOC hard ceiling per production `fn` item, backed by shrink-only `LEGACY_FN_BASELINES` in `scripts/check-modularity.py` (auto-retiring once `<= 150` LOC; `clippy::too_many_lines` is intentionally left disabled so function-length ratcheting has a single owner without inline suppression sprawl).
   - **Directory Fanout & Visibility Advisories:** `check-modularity` emits non-blocking advisories for module directories exceeding `16` production `.rs` files or non-root helper files exporting disproportionate `pub(crate)` surface, discouraging artificial horizontal shredding.
   - **Heavy Unit Test Suites (`> 300` LOC) & Typed Parameter Structs:** Extract heavy unit tests into a sibling `tests.rs` or `tests/` submodule, and replace `clippy::too_many_arguments` (`7`) with cohesive typed option/context structs (`FooOptions` / `FooContext`).
5. **Memory Safety (`#![forbid(unsafe_code)]`) & Internal-Crate SemVer:** Every workspace crate discovered under `crates/*/src` outside audited `crates/cortex-sys` compiles under `#![forbid(unsafe_code)]` with automatic CI zero-`unsafe` verification ([ADR-0006](docs/adr/ADR-0006-triple-target-neural-runtime-and-cortex-sys.md), amended by [ADR-20261225-0DADD2](docs/adr/ADR-20261225-0DADD2-structural-rust-modularity-v2.md)); all OS-FFI `unsafe` calls live exclusively inside `crates/cortex-sys` with mandatory `// SAFETY:` proofs. Internal crates (`cortex-sys`, `cortex-core`, `cortex-admin`) are `publish = false` / `semver_check = false` ([ADR-0011](docs/adr/ADR-0011-user-configurable-repo-path-policy-and-ratchet.md)); SemVer stability applies to the `cortex` CLI binary and on-disk/wire contracts.
6. **Storage, `U-Gate v2` & Policy Schema Discipline:** Preserve compatibility with SQLite `Migration v6` (`CORTEX_SCHEMA_VERSION = "3.6.0"`, `user_version = 6`, zero destructive `DROP TABLE`), language-agnostic `U-Gate v2` (`0` static per-language lexicon files, compile-time pure-Rust `DecisionHead`, default-deny `Embedder::is_neural_e5()`), and `policy.lock.json` `v1.3` unless accompanied by an approved `one_way_door` ADR and atomic verified rollback migration. See [Architecture & Internal Mechanics](docs/internals/architecture-and-internals.md) and [Team & Multi-Discipline Governance](docs/internals/team-and-multi-discipline-governance.md).

---

## 4. Commit & Pull Request Checklist

- **Conventional Commits:** Use `feat:`, `fix:`, `perf:`, `security:`, `refactor:`, `docs:`, `test:`, or `chore:` prefixes (parsed by English `cliff.toml` and `mise run next-version`).
- **Tests & 100% English Documentation:** Every behavior change must include deterministic unit/integration tests and update the single canonical owning guide in English (see [SSOT Ownership Matrix](docs/README.md#canonical-ssot-ownership-matrix)).
- **PR Checklist:**
  - [ ] All commits signed off (`git commit -s` / `Signed-off-by:`)
  - [ ] `mise run ci-fast` passes (`docs-ssot-check`, `check-modularity`, zero `unsafe` outside `crates/cortex-sys`, workspace + slim `--no-default-features` check, `clippy -D warnings`, and `rustdoc -D warnings`)
  - [ ] `mise run test` passes (or full `mise run ci-full`, covering workspace tests, offline `cortex eval --embedder auto`, isolated `cortex doctor --json`, and `version-check`)
  - [ ] `cortex ci-check --tier 1 --base origin/main --head HEAD --no-ignore` exits `0`
  - [ ] `mise run version-check` passes (supports `CORTEX_BIN` override or auto-builds `./target/release/cortex` when absent)
