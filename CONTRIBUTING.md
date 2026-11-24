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

2. Run the full workspace test suite:

   ```bash
   mise exec -- cargo test --workspace
   ```

3. Build the release binary:

   ```bash
   mise exec -- cargo build --release
   ```

### 2.2 Contributor Bootstrap (`--contributor` & `--oss-contributor`)

If you use an AI coding agent (**Google Antigravity**, **Claude Code**, **Cursor**, **OpenCode**, or **Pi Coding Agent**) while contributing to this repository:

- Initialize a lightweight local contributor workspace without requiring team maintainer keys or cloud endpoints:

  ```bash
  cortex init --contributor
  ```

- When wiring agent hooks into a repository for OSS contributors, use the `--oss-contributor` hook mode so agents receive constitutional rules and governance protection without requiring pre-installed embedding weights (`DeterministicEmbedder` zero-download fallback activates automatically, and `Stateless Read-Only` mode serves `_genesis/constitution.yaml` + stamped ADRs directly when `cortex serve` is offline).

### 2.3 Stateless Zero-Model CI Gate (`StatelessZeroModel`)

Before opening a pull request, run the exact stateless PR gate that CI executes (`< 120 MB` RSS, zero SQLite/model initialization):

```bash
cortex ci-check --tier 1 --base origin/main --head HEAD --no-ignore --json
```

And verify Two-Axis SemVer parity across `Cargo.toml`, `Cargo.lock`, `CHANGELOG.md`, `CORTEX_SCHEMA_VERSION`, and the compiled binary:

```bash
mise run version-check
```

---

## 3. AI Coding Agent Governance Rules

CORTEX-OS enforces strict deterministic boundaries on both human contributors and AI coding agents:

1. **Human-in-the-Loop (`HITL`) Epistemic Authority (`PROVISIONAL` -> `HUMAN_VERIFIED`):**
   - AI agents cannot self-approve architectural decisions or elevate nodes to `HUMAN_VERIFIED` or `CONSTITUTIONAL` (enforced by SQLite `Migration v2` `INSERT` + `UPDATE` triggers and OS peer ancestry `CORTEX_ORIGIN_TRACE_ID` inspection).
   - Agent-proposed rules (`cortex_teach_rule`) and transcript captures are quarantined as `PROVISIONAL` + `local_only`, and `cortex decide` / `approve` / `adr adopt` default to `--sensitivity local_only`.
   - Promoting or modifying verified decisions requires a local human at a real physical terminal (`/dev/tty` with zero production test bypasses) completing the 4-digit CSPRNG PIN challenge via `cortex approve` (supporting Ed25519 SSHSIG `--sig`/`--sign-key` & M-of-N raise-only quorum), `cortex reject`, `cortex decide`, `cortex calibrate`, or `cortex adr`.
   - Agents are blocked at the hook layer from running mutating governance subcommands (`cortex approve`, `cortex reject`, `cortex decide`, `cortex calibrate`, `cortex adr`, `cortex init`, `cortex bootstrap`, `cortex upgrade`, `cortex service`, `cortex rules pack install`, `cortex consolidate --stage`, `cortex sync push|shred`) or attempting GitHub label bypasses (`gh pr edit` with `cortex:policy-approved` / `cortex:suppression-approved`).
   - Rule packs require active maintainer signatures by default (`cortex rules pack verify|install`; use `--allow-unsigned` only when explicitly opting into unsigned local packs). See [Security Hardening & Trust Boundaries](docs/security-hardening-and-trust-boundaries.md).

2. **Protected Governance Paths (`EXIT 78` — `POLICY_TAMPER_DETECTED`):**
   - Modifying protected governance, constitution, harness plugin, sandbox profile, workflow, or secret paths triggers `EXIT 78` in both live hooks (`< 15 ms`) and `cortex ci-check`.
   - Protected paths include `/_genesis/`, `/.cortex/`, `/_cortex/`, `/.cortex-pack/`, `/.agents/`, `/.claude/`, `/.cursor/`, `/.opencode/`, `/.pi/`, `/.gemini/`, `/profiles/`, `/scripts/`, `/.github/workflows/`, `/toolchains.lock.json`, `/AGENTS.md`, `/opencode.json`, and `.env*` (see [.github/CODEOWNERS](.github/CODEOWNERS)).
   - Legitimate changes to protected paths require explicit maintainer review (`@burakakca`) and the `cortex:policy-approved` PR gate flag/label.

3. **Zero Inline Suppressions (`EXIT 79` / `EXIT 80`):**
   - Adding `// cortex-ignore` or `// ast-grep-ignore` in new diff lines (`+` lines) is blocked (`EXIT 79` in `ci-check`, `EXIT 80` in `orchestrate`). Fix the underlying violation instead of suppressing it. (Pure `.md` / `.markdown` documentation files are exempt from `EXIT 79` false positives.)

4. **Modular Architecture Rule (`<= 400` LOC & `#![forbid(unsafe_code)]`):**
   - Keep Rust source files focused and modular (**`<= 400` lines of code per file**). Split large concerns into clean submodules (`mod.rs` + cohesive domain files) rather than growing monolithic files.
   - Maintain `#![forbid(unsafe_code)]` across `crates/cortex-cli` and avoid `unsafe` in `crates/cortex-core` unless strictly required and explicitly justified.
   - Preserve 100% backward compatibility with `CORTEX_SCHEMA_VERSION = "3.3.0-FINAL"` unless an approved schema migration is part of the change.

---

## 4. Commit & Pull Request Guidelines

- **Conventional Commits:** Use `feat:`, `fix:`, `perf:`, `security:`, `refactor:`, `docs:`, `test:`, or `chore:` prefixes (parsed by `cliff.toml` and `mise run next-version`).
- **Tests & Documentation:** New behavior must include deterministic unit/integration tests and updated English documentation (`100%` English across code, errors, CLI output, and docs; keep Turkish morphological lexicons inside `ugate.rs` intact).
- **PR Checklist:**
  - [ ] All commits signed off (`git commit -s` / `Signed-off-by:`)
  - [ ] `mise exec -- cargo test --workspace` passes
  - [ ] `cortex ci-check --tier 1 --base origin/main --head HEAD --no-ignore` exits `0`
  - [ ] `mise run version-check` passes (when modifying versioned surfaces or building release binaries)
  - [ ] New or edited Rust modules adhere to `<= 400` LOC modularity
