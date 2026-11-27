# Contributing to CORTEX-OS

Thank you for your interest in contributing to **CORTEX-OS**. All contributions are licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE)) and must adhere to the project's deterministic engineering, epistemic governance, and security invariants.

---

## 1. Developer Certificate of Origin (DCO)

Every commit submitted to CORTEX-OS **must** include a Developer Certificate of Origin (`DCO`) sign-off line (`Signed-off-by:`). By adding this line, you certify that you wrote or otherwise have the right to submit the contribution under the Apache-2.0 license.

Use `git commit -s` when committing:

```bash
git commit -s -m "fix(cli): preserve UTF-8 char boundaries in revoked context truncation"
```

Your commit footer will look like:

```text
Signed-off-by: Your Name <you@example.com>
```

Pull requests without DCO sign-off on all commits will be rejected by CI.

---

## 2. Zero-Friction Contributor Setup

CORTEX-OS is designed so external OSS contributors can fork, build, test, and pass PR governance gates with **zero cloud accounts, zero embedding model downloads, and zero daemon setup**.

### 2.1 Pinned Toolchain Setup (`mise`)

1. Install the exact pinned workspace toolchains (`Rust 1.100.0`, `Node 26.13.1`, `pnpm 10.26.0`, `Python 3.15.2`, `Go 1.27.4`):

   ```bash
   mise install
   ```

2. Run the full workspace test suite (`cortex-sys` + `cortex-core` + `cortex-admin` + `cortex-cli`):

   ```bash
   mise exec -- cargo test --workspace
   ```

3. Build the release binary (or slim zero-model binary via `--no-default-features`):

   ```bash
   mise exec -- cargo build --release
   ```

### 2.2 Contributor Bootstrap (`--contributor` & `--oss-contributor`)

If you use an AI coding agent (**Google Antigravity**, **Claude Code**, **Cursor**, **OpenCode**, or **Pi Coding Agent**) while contributing to this repository:

- Initialize a lightweight local contributor workspace without requiring team maintainer keys or cloud endpoints (`--oss-contributor` is an alias for `--contributor` on `cortex init`):

  ```bash
  cortex init --contributor
  ```

- When wiring agent hooks into a repository for OSS contributors, pass `--oss-contributor` to **`cortex bootstrap`** (`cortex bootstrap --target <harness> --oss-contributor`; note that `--oss-contributor` applies to `init` and `bootstrap`, **not** `cortex hook-*` subcommands). Generated hook commands serve constitutional rules and governance protection without requiring pre-installed embedding weights (`DeterministicEmbedder` zero-download fallback activates automatically — returning `Embedder::is_neural_e5() == false` so passive `Stop`-hook harvesting fails closed with zero noise — while `Stateless Read-Only` mode serves `_genesis/constitution.yaml` + stamped ADRs directly when `cortex serve` is offline, and `cortex eval --embedder deterministic` / weightless `--embedder auto` runs the zero-download **`offline_smoke`** gate profile).

### 2.3 Stateless Zero-DB CI Gate (`StatelessZeroDb`) & Modularity Ratchet

Before opening a pull request, run the exact stateless PR gate that CI executes (`< 120 MB` RSS, zero SQLite opens and zero ML weight loads):

```bash
cortex ci-check --tier 1 --base origin/main --head HEAD --no-ignore --json
```

Verify Two-Axis SemVer parity (`Cargo.toml`, `Cargo.lock` across `cortex-sys`/`cortex-core`/`cortex-admin`/`cortex-cli`, `CHANGELOG.md`, `CORTEX_SCHEMA_VERSION`, and the compiled binary) and run the idiomatic Rust modularity ratchet:

```bash
mise run version-check
mise run check-modularity
```

---

## 3. AI Coding Agent Governance Rules

CORTEX-OS enforces strict deterministic boundaries on both human contributors and AI coding agents:

1. **Human-in-the-Loop (`HITL`) Epistemic Authority (`PROVISIONAL` -> `HUMAN_VERIFIED`):**
   - AI agents cannot self-approve architectural decisions or elevate nodes to `HUMAN_VERIFIED` or `CONSTITUTIONAL` (enforced by SQLite `Migration v2..v5` `INSERT` + residual-column `UPDATE` triggers, `CONSTITUTIONAL`-immune `trg_nodes_guard_verified_hitl`, mandatory typed `ApprovalAttestation` in `db::nodes::insert_node`, and layered OS peer ancestry validation via `cortex-sys::proc` per [ADR-0005](docs/adr/ADR-0005-schema-v4-strict-governance-and-layered-ancestry.md) & [ADR-0009](docs/adr/ADR-0009-schema-v5-shadow-buffer-and-atomic-supersedes.md)).
   - **Primary vs. Passive Rule Capture (`ADR-0008` & `ADR-0009`):** MCP **`cortex_teach_rule`** (with optional `supersedes_uid`, `polarity_hint`, and top-3 verified `related_candidates`) is the **primary rule-capture channel across all 6/6 harnesses** (`Antigravity`, `Claude`, `Cursor`, `Gemini CLI`, `OpenCode`, `Pi`) in any language, staging candidates as `PROVISIONAL` + `local_only` in `pending_hitl_mutations` (the sole HITL SSOT). Passive `Stop`-hook transcript harvesting acts only as a **secondary safety net on supported harnesses** — buffered through Tier-2 `shadow_rule_candidates` (`256` rows/ns, `14`-day TTL, strict `AC-06.1` subagent quarantine) and failing closed whenever genuine `multilingual-e5-small` (`Embedder::is_neural_e5()`) is absent. `cortex decide` / `approve` / `adr adopt` default to `--sensitivity local_only`.
   - Promoting or modifying verified decisions (including atomic `SUPERSEDES` replacement via `cortex approve --supersede <UID>`) — or granting scoped Tier-2 operational access via **`cortex grant`** (`approve`, `add`, `review`, `list`, `revoke`, `prune` per [ADR-0002](docs/adr/ADR-0002-scoped-access-grants.md)) — requires a local human at a real physical terminal (`/dev/tty` with zero production test bypasses) completing the 4-digit CSPRNG PIN challenge via `cortex approve` (supporting Ed25519 SSHSIG `--sig`/`--sign-key` & M-of-N raise-only quorum), `cortex reject`, `cortex decide`, `cortex calibrate`, `cortex grant`, or `cortex adr`.
   - Agents are blocked at the hook layer from running mutating governance subcommands (`cortex approve`, `cortex reject`, `cortex decide`, `cortex calibrate`, `cortex adr`, `cortex grant`, `cortex init`, `cortex bootstrap`, `cortex upgrade`, `cortex service`, `cortex rules pack install`, `cortex consolidate --stage`, `cortex sync push|shred`) or attempting GitHub label bypasses (`gh pr edit` with `cortex:policy-approved` / `cortex:suppression-approved`). Agents needing legitimate Tier-2 operational access stage a `PROVISIONAL` request via MCP `cortex_request_access` for human `/dev/tty` `cortex grant approve`.
   - Rule packs require active maintainer signatures by default (`cortex rules pack verify|install`; use `--allow-unsigned` only when explicitly opting into unsigned local packs). See [Security Hardening & Trust Boundaries](docs/security-hardening-and-trust-boundaries.md).

2. **Protected Governance Paths (`EXIT 78` — `POLICY_TAMPER_DETECTED`):**
   - Modifying protected governance, constitution, harness plugin, sandbox profile, workflow, or secret paths triggers `EXIT 78` in both live hooks (`< 15 ms`) and `cortex ci-check`.
   - **Access Tier 1 (Unconditionally Non-Grantable Invariants under `ADR-0002`):** `/_genesis/`, `/.cortex/`, `/_cortex/`, `/.cortex-pack/`, `/.agents/`, `/.claude/`, `/.cursor/`, `/.opencode/`, `/.pi/`, `/.gemini/`, `/profiles/`, `/toolchains.lock.json`, `/policy.lock.json`, `/AGENTS.md`, `/opencode.json`, `scripts/cortex-scip-linux-sandbox.sh`, and `.github/workflows/cortex-ci.yml`. Operational repo paths (`.github/workflows/*` excl. `cortex-ci.yml`, non-managed `scripts/*`) are Tier-2A grantable locally via `cortex grant`, while `.env*` secrets require Tier-2B ephemeral single-file break-glass (see [.github/CODEOWNERS](.github/CODEOWNERS)).
   - Legitimate PR changes to protected paths require explicit maintainer review (`@burakakca`) and the `cortex:policy-approved` PR gate flag/label.

3. **Zero Inline Suppressions (`EXIT 79` / `EXIT 80`):**
   - Adding `// cortex-ignore` or `// ast-grep-ignore` in new diff lines (`+` lines) is blocked (`EXIT 79` in `ci-check`, `EXIT 80` in `orchestrate`). Fix the underlying violation instead of suppressing it. (Pure `.md` / `.markdown` documentation files are exempt from `EXIT 79` false positives.)

4. **Idiomatic Rust Deep-Module Standard, `#![forbid(unsafe_code)]`, U-Gate v2 & Schema v5 Discipline (`ADR-0005`, `ADR-0006`, `ADR-0008` & `ADR-0009`):**
   - **Non-Test Production LOC Ratchet (`mise run check-modularity`):** Measure modularity strictly by **non-test production LOC** (excluding inline `#[cfg(test)]` blocks, sibling `tests.rs`, and `tests/` modules) so thorough unit testing is encouraged rather than penalized:
     - **Soft Target:** `<= 500` non-test LOC per `.rs` file.
     - **Hard Review Ceiling:** `<= 800` non-test LOC for every newly created `.rs` file (exceptions require an explicit top-of-file rationale for cohesive state tables or grammar maps); pre-existing legacy monoliths are ratcheted and may only shrink.
     - **Heavy Unit Test Suites (`> 300` LOC):** Extract into a sibling `tests.rs` or `tests/` submodule.
     - **Typed Parameter Structs:** Replace `clippy::too_many_arguments` with cohesive typed option/context structs (`FooOptions` / `FooContext`) rather than growing shallow pass-through wrappers.
   - **Compiler-Enforced Memory Safety (`#![forbid(unsafe_code)]` & `crates/cortex-sys`, [ADR-0006](docs/adr/ADR-0006-triple-target-neural-runtime-and-cortex-sys.md)):** `crates/cortex-core`, `crates/cortex-admin`, and `crates/cortex-cli` compile under `#![forbid(unsafe_code)]` with **zero `unsafe` blocks**. All OS-FFI `unsafe` calls (`uid`, `uds`, `proc`, `tty`) live exclusively inside audited `crates/cortex-sys` (`#![deny(unsafe_op_in_unsafe_fn)]`, mandatory `// SAFETY:` proofs, zero parser/SQL/network/ML logic).
   - **Storage Schema Discipline (`Migration v5`, [ADR-0005](docs/adr/ADR-0005-schema-v4-strict-governance-and-layered-ancestry.md) & [ADR-0009](docs/adr/ADR-0009-schema-v5-shadow-buffer-and-atomic-supersedes.md)):** Preserve full compatibility with **`CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`** (`PRAGMA user_version = 5`, building on v4's composite `UNIQUE(namespace, uid)`, per-namespace `scip_meta`, and `PRAGMA auto_vacuum = INCREMENTAL` with Tier-2 `shadow_rule_candidates`, `pending_hitl_mutations.{supersedes_uid,related_candidates_json}`, `CONSTITUTIONAL`-immune `trg_nodes_guard_verified_hitl`, 4-path unified atomic `SUPERSEDES`, and dormant `node_access_counts`/`outbox_queue` with zero destructive `DROP TABLE` in MINOR `v3.9.0`) unless an approved `one_way_door` ADR and atomic verified backup/rollback migration accompany the change.

---

## 4. Commit & Pull Request Guidelines

- **Conventional Commits:** Use `feat:`, `fix:`, `perf:`, `security:`, `refactor:`, `docs:`, `test:`, or `chore:` prefixes (parsed by English `cliff.toml` and `mise run next-version`).
- **Tests, Language-Agnostic U-Gate v2 & Documentation:** New behavior must include deterministic unit/integration tests and updated English documentation (`100%` English across code, errors, CLI output, and docs). Preserve the **language-agnostic U-Gate v2** invariants inside `crates/cortex-core/src/ugate/` ([ADR-0008](docs/adr/ADR-0008-language-agnostic-ugate-e5-decision-head.md)): **`0` static per-language lexicon files**, universal Unicode NFC + `.to_lowercase()` prefiltering (`util::normalize_unicode_lower`), compile-time embedded pure-Rust `DecisionHead` (`#![forbid(unsafe_code)]`, `0` external weight files), and default-deny `Embedder::is_neural_e5()`.
- **PR Checklist:**
  - [ ] All commits signed off (`git commit -s` / `Signed-off-by:`)
  - [ ] `mise exec -- cargo test --workspace` passes
  - [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes with `0` warnings and `0` `unsafe` outside `crates/cortex-sys`
  - [ ] `cortex ci-check --tier 1 --base origin/main --head HEAD --no-ignore` exits `0`
  - [ ] `mise run check-modularity` passes (new `.rs` files `<= 800` non-test LOC, zero legacy monolith growth)
  - [ ] `mise run version-check` passes (when modifying versioned surfaces or building release binaries)
