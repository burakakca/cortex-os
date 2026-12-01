# Contributing to CORTEX-OS

- **Version & Schema SSOT:** See [Versioning & Release Architecture](docs/versioning-and-release-architecture.md#2-two-axis-versioning-single-source-of-truth).

Thank you for your interest in contributing to **CORTEX-OS**. All contributions are licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE)) and must adhere to the project's deterministic engineering, epistemic governance, and security invariants. For vulnerability reporting, see [SECURITY.md](SECURITY.md).

---

## 1. Developer Certificate of Origin (DCO)

Every commit submitted to CORTEX-OS **must** include a Developer Certificate of Origin (`DCO`) sign-off line (`Signed-off-by:`). By adding this line, you certify that you wrote or otherwise have the right to submit the contribution under the Apache-2.0 license.

Use `git commit -s` when committing:

```bash
git commit -s -m "fix(cli): preserve UTF-8 char boundaries in revoked context truncation"
```

Pull requests without DCO sign-off on all commits will be rejected by CI.

---

## 2. Contributor Workflow & Local Verification Gates

External OSS contributors can fork, build, test, and pass PR governance gates with **zero cloud accounts, zero embedding model downloads, and zero daemon setup**. For full installation, daemon, and onboarding walkthroughs, see [Product Introduction & Getting Started](docs/product-overview-and-getting-started.md).

### 2.1 Pinned Toolchains & OSS Contributor Workspace

```bash
# 1. Activate pinned toolchains (Rust 1.100.0, Node 26.13.1, pnpm 10.26.0, Python 3.15.2, Go 1.27.4)
mise install

# 2. Run the full workspace test suite and lint checks
mise exec -- cargo test --workspace --locked
mise exec -- cargo clippy --workspace --all-targets --locked -- -D warnings

# 3. Optional: initialize a zero-download contributor workspace / agent hooks
cortex init --contributor
cortex bootstrap --target <harness> --oss-contributor
```

`--oss-contributor` applies to `cortex init` (alias for `--contributor`) and `cortex bootstrap` — never `cortex hook-*` subcommands — and activates the zero-download `DeterministicEmbedder` fallback (`offline_smoke` eval profile, passive U-Gate closed) plus `Stateless Read-Only` context fallback.

### 2.2 Required Pre-PR Gates

Before opening a pull request, run the exact stateless PR, SemVer, living-docs SSOT, and modularity gates executed in CI:

```bash
# Stateless Zero-DB Tier 1 PR gate (< 120 MB RSS, zero SQLite/model loads)
cortex ci-check --tier 1 --base origin/main --head HEAD --no-ignore --json

# Two-Axis version parity, living-docs anti-drift SSOT check, and Rust modularity ratchet
mise run version-check
mise run docs-ssot-check
mise run check-modularity
```

---

## 3. Contributor Engineering & Governance Invariants

1. **Human-in-the-Loop (`HITL`) & Epistemic Authority:** AI agents cannot mint `HUMAN_VERIFIED` or `CONSTITUTIONAL` decisions, bypass `/dev/tty` PIN/SSHSIG quorum gates, or invoke mutating governance CLI commands (`approve`, `reject`, `decide`, `calibrate`, `adr`, `grant`, `policy`, `init`, `bootstrap`, `upgrade`, `service`, `rules pack install`, `consolidate --stage`, `sync push|shred`) or GitHub label bypasses. See [Epistemic Acceptance Gates](docs/epistemic-acceptance-gates.md) for the trust hierarchy, 6/6-harness primary `cortex_teach_rule` vs. secondary `U-Gate v2` rules, and `cortex eval` acceptance criteria.
2. **Protected Governance Paths (`EXIT 78`):** Live hooks and `cortex ci-check` enforce the universal 4-tier Deny-Overrides-Allow path model (`TIER1_CORTEX_INVARIANT`, `TIER0_MANAGED_TEMPLATE`, `TIER2_GRANTABLE`, `TIER2_SENSITIVE_BREAK_GLASS`) and `policy.lock.json` v1.2 custom path tiers; legitimate PR changes to protected paths require maintainer review (`.github/CODEOWNERS`) and `cortex:policy-approved`. For exact protected path lists, Protected-Ancestor Guards, and bypass hardening, see [Security Hardening & Trust Boundaries](docs/security-hardening-and-trust-boundaries.md).
3. **Zero Inline Suppressions (`EXIT 79` / `EXIT 80`):** Adding `// cortex-ignore` or `// ast-grep-ignore` in new diff lines (`+` lines) is blocked (`EXIT 79` in `ci-check`, `EXIT 80` in `orchestrate`; pure `.md`/`.markdown` files are exempt). Fix the underlying violation instead of suppressing it.
4. **Idiomatic Rust Deep-Module Modularity Ratchet (`mise run check-modularity`):** Modularity is measured strictly by **non-test production LOC** (excluding inline `#[cfg(test)]` blocks, sibling `tests.rs`, and `tests/` modules):
   - **Soft Target:** `<= 500` non-test LOC per `.rs` file.
   - **Hard Review Ceiling:** `<= 800` non-test LOC for every newly created `.rs` file (exceptions require an explicit top-of-file rationale for cohesive state tables or grammar maps); pre-existing legacy monoliths are ratcheted and may only shrink.
   - **Heavy Unit Test Suites (`> 300` LOC):** Extract into a sibling `tests.rs` or `tests/` submodule.
   - **Typed Parameter Structs:** Replace `clippy::too_many_arguments` with cohesive typed option/context structs (`FooOptions` / `FooContext`).
5. **Memory Safety (`#![forbid(unsafe_code)]`) & Internal-Crate SemVer:** `crates/cortex-core`, `crates/cortex-admin`, and `crates/cortex-cli` compile under `#![forbid(unsafe_code)]`; all OS-FFI `unsafe` calls live exclusively inside audited `crates/cortex-sys` with mandatory `// SAFETY:` proofs ([ADR-0006](docs/adr/ADR-0006-triple-target-neural-runtime-and-cortex-sys.md)). Internal crates (`cortex-sys`, `cortex-core`, `cortex-admin`) are `publish = false` / `semver_check = false` ([ADR-0011](docs/adr/ADR-0011-user-configurable-repo-path-policy-and-ratchet.md)); SemVer stability applies to the `cortex` CLI binary and on-disk/wire contracts.
6. **Storage, `U-Gate v2` & Policy Schema Discipline:** Preserve compatibility with SQLite `Migration v5` (`CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5`, zero destructive `DROP TABLE`), language-agnostic `U-Gate v2` (`0` static per-language lexicon files, compile-time pure-Rust `DecisionHead`, default-deny `Embedder::is_neural_e5()`), and `policy.lock.json` v1.2 unless accompanied by an approved `one_way_door` ADR and atomic verified rollback migration. See [Architecture & Internal Mechanics](docs/architecture-and-internals.md) and [Team & Multi-Discipline Governance](docs/team-and-multi-discipline-governance.md).

---

## 4. Commit & Pull Request Checklist

- **Conventional Commits:** Use `feat:`, `fix:`, `perf:`, `security:`, `refactor:`, `docs:`, `test:`, or `chore:` prefixes (parsed by English `cliff.toml` and `mise run next-version`).
- **Tests & 100% English Documentation:** Every behavior change must include deterministic unit/integration tests and update the single canonical owning guide in English (see [SSOT Ownership Matrix](docs/README.md#canonical-ssot-ownership-matrix)).
- **PR Checklist:**
  - [ ] All commits signed off (`git commit -s` / `Signed-off-by:`)
  - [ ] `mise exec -- cargo test --workspace --locked` passes
  - [ ] `mise exec -- cargo clippy --workspace --all-targets --locked -- -D warnings` passes with `0` warnings and `0` `unsafe` outside `crates/cortex-sys`
  - [ ] `cortex ci-check --tier 1 --base origin/main --head HEAD --no-ignore` exits `0`
  - [ ] `mise run check-modularity` passes (new `.rs` files `<= 800` non-test LOC, zero legacy monolith growth)
  - [ ] `mise run docs-ssot-check` passes (2-file version SSOT, zero broken links/anchors, `CHANGELOG.md`, 44 CLI subcommands & sole ADR registry parity)
  - [ ] `mise run version-check` passes (when modifying versioned surfaces or building release binaries)
