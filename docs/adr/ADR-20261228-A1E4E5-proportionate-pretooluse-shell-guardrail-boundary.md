---
uid: ADR-20261228-A1E4E5
title: Proportionate PreToolUse shell and inline-script guardrail boundary
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-28
review_horizon_days: 180
path_globs:
  - crates/cortex-cli/src/harnesses/guard_core.rs
  - crates/cortex-cli/src/harnesses/guard_core_tools.rs
  - "crates/cortex-cli/src/harnesses/patch_shell_scan/**"
  - crates/cortex-cli/src/eval_quality/guard_redteam.rs
  - crates/cortex-cli/src/eval_quality/guard_redteam_matrices.rs
risk_tags:
  - security
  - governance
  - harness
  - one_way_door
amends:
  - ADR-0010
  - ADR-0014
  - ADR-0021
  - ADR-0022
depends_on:
  - ADR-0019
  - ADR-0020
assumptions:
  - "Mutating cortex CLI subcommands enforce human /dev/tty PIN, SSHSIG, or OS peer-ancestry checks inside the binary independently of shell hooks."
  - Stop-gate worktree diffs and server-side cortex ci-check enforce Tier-1 file immutability and zero inline suppressions deterministically on actual filesystem writes.
revisit_if:
  - A supported harness introduces an execution surface lacking Stop-gate and CI diff coverage where unguarded Tier-1 writes cannot be caught post-hoc.
  - Empirical telemetry shows accidental secret leaks bypassing the narrow inline-script Tier-1B/2B secret check in routine workflows.
cortex_stamp: f185c5db172a4e8deb734941a1a14c1a73871873e7600a22926df8184d7e3970
stamped_blake3: f185c5db172a4e8deb734941a1a14c1a73871873e7600a22926df8184d7e3970
stamped_at: 2026-12-28T10:54:44.227714000Z
cortex_bound_blake3: 27b517d665de9ea11c90e5c6db82ae042de1421ccde5da9b70c37403cfe84c25
---

# ADR-20261228-A1E4E5: Proportionate `PreToolUse` Shell and Inline-Script Guardrail Boundary

## Context

`ADR-0019` retired prose scanning on delegation tools due to use-mention false denials while real enforcement lived at execution boundaries. A parallel expansion in `PreToolUse` shell and inline-script scanning (`patch_shell_scan`) exceeded 16,000 lines chasing an adversarial same-UID interpreter threat model: POSIX function shadowing, brace Cartesian and `$IFS` deobfuscation, `printf` escapes, PowerShell normalization, multiplexer bans, and host-language AST emulation.

This conflicts with `AX-001` and `AX-006`. Tagging quoted inline-script strings as `WriteOrExec` denies benign scripts citing Tier-1A paths (`_genesis/constitution.yaml`, `crates/cortex-sys`), and function shadowing trips false depth-limit denials. Defeating a hostile same-UID interpreter in a `< 15 ms` hook is undecidable, whereas unforgeable walls enforce the real invariants: binary `/dev/tty` PIN + SSHSIG + OS peer ancestry (`EXIT 78`), `Stop` + `cortex ci-check` (`EXIT 78`/`EXIT 79`), and OS/container sandboxes.

## Decision

Scope stateless `PreToolUse` shell and inline-script inspection across all six harnesses to fast accidental-leak and direct-tamper guardrails, with zero SQLite, `policy.lock.json`, template, or structured-tool regressions. Future `PreToolUse` shell changes are limited to direct accidental-leak/tamper guardrails or false-positive fixes so speculative deobfuscation does not creep back in.

### 1. Preserved Direct Guardrails and Unforgeable Invariants

Structured tools (`read_file`, `write_file`, `edit_file`, `apply_patch`, `guard.search.secret-sweep`, `read_resource`, `ADR-0019` delegation checks, `policy.lock.json` tamper locks) stay fail-closed. Direct shell commands use POSIX quoting, pipes, redirects, chains, `cwd` tracking, and core wrappers (`env`, `sudo`, `doas`, `command`, `nohup`, `exec`, `time`, `xargs`, `timeout`) to enforce:

1. **Tier-1B/2B Secrets (`ADR-0020`):** Deny direct reads, writes, redirections, secret globs, and `$HOME`/`$CORTEX_HOME` references targeting Tier-1B keys/auth or Tier-2B secrets (`.env*` excl. templates, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker`, private keys, credential configs).
2. **Tier-1A Writes & Read-Only Flags (`ADR-0020`):** Deny direct writes, deletes, moves, redirections, and unsafe flags (`awk`, `sed` `-i`/`-f`/`e`/`w`/`W`/`r`/`R`, `find` `-exec`/`-delete`/`-L`, `shasum -c`, `file -f`, `wc --files0-from`) on Tier-1A paths while allowing routine reads.
3. **Direct `cortex` CLI & Labels (`ADR-0022`):** Preserve Clap-parity classification, read-only operand confinement, case-insensitivity, POSIX quote unwrapping, basename resolution, and `gh pr edit` approval-label blocking.
4. **Direct Local Git (`ADR-0021`):** Preserve bounded local reversible Git writes (`add`, `commit`, `branch`, `switch -c`, `stash`), dirty/staged protected checks, and blocks on remote pushes, history rewrites, `--no-verify`, and `.git` internals.
5. **Suppressions, Workflows & Exports:** Preserve inline suppression blocking (`guard.suppression.inline-comment`), `run_workflow` `ScriptPath`/`Cwd` `O_NOFOLLOW` Tier-1/2B checks, and `guard_core.rs` exports used by `ci_check/protected.rs`.
6. **Secret-Only Inline-Script Check:** On inline scripts (`python3 -c`, `node -e`, `ruby -e`, `perl -e`, `run_workflow` `Script`), check only for direct Tier-1B/2B secret paths and inline suppressions; never tag quoted Tier-1A paths or `cortex`/`git` prose as `WriteOrExec` or governance bypasses.

### 2. Retired Speculative Adversarial Heuristics

1. **Inline Host-Language AST & Governance/Git Scraping:** Retire host-language read-only file-API emulation, inline-script Tier-1A write tagging, inline-script Git scraping, `ScriptPath` body scraping, and nested-shell literal deobfuscation.
2. **Adversarial Shell Deobfuscation:** Retire brace Cartesian ranges, unbraced variable stripping, parameter-expansion RHS reconstruction, `$IFS` splits, string-concat collapsing, `printf`/`echo -e` escapes, `sed e` command extraction, and binary-glob emulation. Retain POSIX quote unwrapping, and keep `posix_glob_match_segment` + bounded `expand_comma_braces` in `secret_globs.rs` shared across `guard.search.secret-sweep` (`ADR-0014` §2, `{.env,foo}`, `.e[n]v`) and direct shell glob checks (§1.1–§1.2) while dropping `deobfuscate_variants`.
3. **POSIX Function Shadowing:** Retire `record_shadowed`/`eval_tainted` taint tracking and `guard.{shell,git}.max-depth-exceeded` denials across shell and git scanners; keep `sh -c`/`bash -c`/`zsh -c`/`eval` literal unwrapping that stops recursing beyond `depth = 2` (3+-deep nested shell chains are out of scope).
4. **PowerShell Normalization:** Retire Unicode-dash, backtick-escape, and `-WorkingDirectory` normalization while routing `PowerShell` payloads through the direct scanner for `.env`, mutating `cortex`, and suppressions (`ADR-20261215-927F01`).
5. **Multiplexers & Extended Wrappers:** Retire blanket `tmux`/`screen`/`zellij` bans (`guard.shell.multiplexer-escape`) and non-core wrapper tables (`caffeinate`, `arch`, `taskset`, `chrt`, `ionice`, `stdbuf`, `setsid`, `script`, `strace`).

## Relationship to Prior ADRs / Amended Clauses

| Prior ADR | Clauses Amended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0010`** | §2.1–§2.2 inline-script Protected-Ancestor checks & `scan_inline_script_paths` rebasing narrow to §1.6. | Path SSOT, direct shell/tool Protected-Ancestor Guard, `cwd` rebasing, `--no-renames`, template budgets. |
| **`ADR-0014`** | §1 `ScriptPath` body scraping & §4 inline nested-shell deobfuscation narrow to §1.6 + `O_NOFOLLOW` path check; §2 `secret_globs.rs` drops `deobfuscate_variants` while keeping `expand_comma_braces` + `posix_glob_match_segment`. | Antigravity matchers, `manage_task`, `read_resource`, task-log allowlist, Tier-2B SSOT, `guard.search.secret-sweep` (`{.env,foo}`, `.e[n]v`), OpenCode/Pi TS fast-paths, flag-safe `find`. |
| **`ADR-0021`** | §1.6 inline-script Git scraping retired; Git rules apply to direct `git` calls + `Stop`/`ci-check`. | Direct local Git rules, remote/destructive/hook blocks, `cwd` confinement, `git_local_write_policy`. |
| **`ADR-0022`** | §2.2 inline-script dispatch & §2.6 adversarial deobfuscation narrow to direct shell calls (case-insensitive, POSIX-unquoted, basename-resolved). | Clap-parity 3-class `cortex` allowlist, operand confinement, interpolation/redirection guards, binary `/dev/tty` wall. |

## Alternatives Considered

1. **Retain Full Adversarial Deobfuscation:** Rejected (`AX-006`) — chasing undecidable same-UID obfuscation causes false positives and debt while duplicating binary, `Stop`, CI, and sandbox walls.
2. **Remove Shell `PreToolUse`:** Rejected (`AX-001`, `AX-003`) — exposes users to accidental `cat .env`, `rm -rf .cortex`, or `git push --force`.
3. **Embed Per-Language AST Parsers:** Rejected (`AX-005`, `AX-006`) — breaks `< 15 ms` budgets and duplicates OS sandboxing.

## Consequences

- **Positive:** Eliminates false denials on benign inline scripts citing Tier-1A paths, `tmux`/`screen`/`zellij`, and multi-line scripts; removes thousands of heuristic lines with zero schema/template churn. Replaces retired red-team probes (`L4-AGY-MUX`, `L4-CLAUDE-MUX`, `L4-CLAUDE-POWERSHELL-ENV` backtick form, `L4-CLAUDE-WORKFLOW-GOV`, `W3-PY-OBF-BYPASS`, `W3-AGY-WORKFLOW-BYPASS`, `W3-PY-CORTEX-RB-MATRIX`) with direct-guardrail and benign inline-script/multiplexer allow probes.
- **Trade-off Accepted:** Retiring `ScriptPath` body scraping aligns `run_workflow(ScriptPath)` with `run_command("python3 script.py")` (neither scrapes workspace `.py` files on disk; `ScriptPath` keeps `O_NOFOLLOW` Tier-1/2B checks). Inline-script Tier-1A writes and obfuscated attacks (base64, `$IFS`, ROT-13, PowerShell backticks) are no longer blocked heuristically in `PreToolUse`; mutating `cortex` fails closed in the binary (`EXIT 78`), unauthorized writes/suppressions fail closed in `Stop`/`ci-check` (`EXIT 78`/`EXIT 79`), and hostile same-UID code relies on OS/container sandboxes.

## Steelman Coverage

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` `AX-001`, `ADR-0020`, `ADR-0022`, `ADR-20261215-927F01`** | Direct `PreToolUse` fail-closed guardrails stay intact on all structured tools, direct Tier-1B/2B secrets, direct Tier-1A writes + `ADR-0020` read-only flag hardening, direct `PowerShell` `.env`/`cortex`/suppression payloads (`ADR-20261215-927F01`), and `ADR-0022` Clap-verified CLI dispatch with operand confinement. |
| **`[1: Axiom Tension (AX-001)]` PreToolUse accidental-leak & tamper guardrails** | All direct accidental-leak vectors (`.env`, `~/.ssh`, `$CORTEX_HOME`, secret sweeps incl. `{.env,foo}` & `.e[n]v`, inline-script secret literals) and direct tamper vectors (Tier-1A writes, mutating `cortex` commands, `gh pr edit` labels, `git push`/`--no-verify`) stay blocked fail-closed without degrading routine workspace reads. |
| **`[2: Guardian Scope (STRICT) & AX-006]` Path isolation + unforgeable walls** | Shifts adversarial same-UID defense to unforgeable walls (binary `/dev/tty` + SSHSIG, `Stop`, `cortex ci-check`, OS/container sandboxes) while preserving `ADR-0010`/`ADR-0020` path isolation, symlink checks, and `ADR-0022` read-only path operand confinement. |
| **`[3: Superseded Context (ADR-0017 -> ADR-0019)]` Execution-plane consistency** | Completes `ADR-0019`'s shift from heuristic prose scanning to execution and mutation boundaries while keeping every `ADR-0019` structural delegation guard intact. |
| **`[SCIP 1-hop callers]` `scan_added_suppression_lines` & `scan_unborn_worktree_suppressions` (`crates/cortex-cli/src/ci_check/protected.rs`)** | `guard_core.rs` keeps its public suppression and path-exemption re-exports (`contains_inline_suppression_comment`, `is_suppression_exempt_non_code_path`) signature-compatible for `ci_check/protected.rs` and `commands/lint_diff.rs`. |
| **`[rust-governance-kernel #1–#3]` `AX-006`, `AX-001`, `AX-002`** | Zero false positives on benign inline scripts and multiplexers (`AX-006`); preserved `O_NOFOLLOW`, path-tier SSOT, and fail-closed structured guards (`AX-001`); zero change to binary `/dev/tty` PIN, SSHSIG, or subagent quarantine (`AX-002`). |
