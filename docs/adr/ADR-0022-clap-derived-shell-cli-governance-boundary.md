---
uid: ADR-0022
title: Clap-derived multi-level shell CLI governance boundary permitting verified read-only inspection subcommands
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-06
review_horizon_days: 180
path_globs:
  - crates/cortex-cli/src/cli.rs
  - crates/cortex-cli/src/harnesses/patch_shell_scan/governance_bypass.rs
  - crates/cortex-cli/src/harnesses/patch_shell_scan/governance_bypass_rules.rs
  - crates/cortex-cli/src/harnesses/patch_shell_scan/host_readonly/exec_and_tail.rs
  - crates/cortex-cli/src/harnesses/patch_shell_scan/protected_targets.rs
  - crates/cortex-cli/src/commands/audit_pack_cmd.rs
  - crates/cortex-cli/src/commands/scip_critic_cmd.rs
  - crates/cortex-cli/src/ci_check/protected.rs
  - "crates/cortex-cli/src/harnesses/tests/**"
  - crates/cortex-cli/src/eval_quality/guard_redteam.rs
risk_tags:
  - security
  - governance
  - cli
  - one_way_door
cortex_stamp: adad687f13a0f91432f052153fd294ee42cde25171f8f8b12c0d00094f0bfb8c
stamped_blake3: adad687f13a0f91432f052153fd294ee42cde25171f8f8b12c0d00094f0bfb8c
stamped_at: 2026-12-06T10:39:59.837082000Z
cortex_bound_blake3: 0faaaeafeb5478efd276dd95199c8015ee4207c0ccf24f94a3ebff881fb1716c
---

# ADR-0022: Clap-Derived Multi-Level Shell CLI Governance Boundary Permitting Verified Read-Only Inspection Subcommands

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` shell execution-plane CLI-classification contract (`0` SQLite schema migrations — `CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5` unchanged; `0` `policy.lock.json` schema changes; `0` weakening of binary `/dev/tty` PIN enforcement): replaces flat top-level command-name blocking (`cortex adr`, `cortex rules`, etc.) inside shell `PreToolUse` governance-bypass detection with structural multi-level subcommand dispatch verified by a dynamic CI Clap `Cli::command()` parity test, permitting verified read-only `StatelessZeroDb` inspection subcommands (`adr lint`, `adr audit`, `rules lint`, `rules pack verify`, alongside existing read-only diagnostics) in agent shell invocations while keeping every mutating, stateful, or policy-sensitive governance subcommand strictly denied in both `PreToolUse` and the `cortex` binary. Delegation prose boundaries are governed in **`ADR-0019`**; path tiers are governed in **`ADR-0020`**; local Git writes are governed in **`ADR-0021`**. Sealed `ADR-0001`..`ADR-0018` stay strictly byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, anchored to `AX-001`, `AX-002`, `ADR-0017`, `ADR-0018`, `DEC-49AF277CBD37`); every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

Under `ADR-0014` and `ADR-0017`, `PreToolUse` shell scanning (`governance_bypass.rs` and `governance_bypass_rules.rs`) blocked top-level `cortex` subcommands such as `adr` and `rules` unconditionally as flat strings, even though those command groups contain purely read-only, zero-write `StatelessZeroDb` verification linters (`cortex adr lint`, `cortex adr audit`, `cortex rules lint`, `cortex rules pack verify`) that agents legitimately need — and that workspace skills recommend running — to validate drafted `PROVISIONAL` ADRs and AST rule YAML files.

Simultaneously, flat single-level command-name lists drift whenever nested subcommands (`cortex rules pack verify` vs. `cortex rules pack install`) or global CLI flags (`cortex --json adr lint` vs. `cortex --db /tmp/x adr stamp`) evolve. Replacing flat name matching with structural multi-level subcommand classification tied directly to Clap's `Cli::command()` tree eliminates false denials on read-only linters while failing closed by construction on every mutating or unknown subcommand.

## Decision

### 1. Structural Multi-Level Command Classification With CI Clap Parity (`governance_bypass.rs` & `governance_bypass_rules.rs`)

Classify every `cortex` CLI subcommand tree explicitly into three exhaustive, mutually disjoint security classes — **strictly verified by a CI unit test that walks every subcommand and nested sub-subcommand of `Cli::command()`** so any newly added CLI subcommand fails tests until explicitly classified:

| Class | Exact Verified Subcommands & Per-Command Constraints | Shell `PreToolUse` Policy | Binary Runtime Policy |
| :--- | :--- | :--- | :--- |
| **`ReadOnlySafe` (Verified Read-Only Inspection & Diagnostics)** | **Pure `StatelessZeroDb` linters & helpers:** `help`, `doctor`, `ci-check` (strictly forbidding `--sarif-out`, `--policy-approved`, `--suppression-approved`, `--policy-dir`, `--rename-map`, `--base-scip*`, `--head-scip*`), `adr lint` (workspace-confined paths only), `adr audit` (default workspace lockfile/dir only; `--lockfile`/`--dest-dir` forbidden), `rules lint` (default workspace `.cortex/rules` only; `--rules-dir` forbidden), `rules pack verify` (workspace-confined pack path only).<br>**Read-only diagnostic/query commands (`SqliteOnlyZeroModel` / `LazyStatefulAllowed`):** `stats quality` (forbidding `--metrics-file`), `status`, `recall` (forbidding `--verify-local-endpoint`), `eval` (forbidding `--*-corpus`), `audit verify` (ONLY after hardening `AuditLedgerStore` to `SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`, forbidding `--events-db`), `audit revisions` (ONLY after redacting `title_or_relation` and `change_reason` alongside `body_or_weight` on `local_only` rows), `critic` (ONLY after defaulting `egress_mode` fail-closed to `"cloud_llm"`, forbidding `--synthesize-rule` and `--packs-dir`), and `scip index` (strictly limited to `--offline`/`--force`/`--json` with zero pre-subcommand override flags). *(Note: `stats tokens` remains excluded unless its runtime `ensure_human_non_subagent_process` gate is explicitly lifted alongside `--db`/`--events-db`/`--workspace` bans.)* | **ALLOW** in agent shell commands iff (a) zero shell variable/command interpolation (`$`, backticks, subshells) and zero **file redirections** (`> file`, `>> file`, `>&3`; benign `2>&1` and `2>/dev/null` remain allowed), (b) zero forbidden path/DB/socket/egress override flags (`--db`, `--events-db`, `--code-db`, `--socket`, `--cortex-home`, `--workspace`, `--sarif-out`, `--metrics-file`, `--packs-dir`, `--verify-local-endpoint`, `--*-corpus`, `--rules-dir`, `--dest-dir`, `--lockfile`), and (c) every positional path operand passes `ADR-0020` read-only confinement (Tier-1A allowed, Tier-1B/1C/2B denied); fail closed otherwise. | `StatelessZeroDb` linters never open SQLite or write workspace/lockfile state; `ci-check` hardens `write_sarif_checked` via `validate_safe_cli_output_path`; `audit verify` opens `events.sqlite` strictly read-only; `audit revisions` redacts all `local_only` fields; `critic` fails closed to `"cloud_llm"`. |
| **`MutatingForbidden` (Human `/dev/tty` or Privileged Lifecycle)** | `approve`, `decide`, `reject`, `grant` (all subcommands), `policy` (all subcommands), `init`, `bootstrap`, `upgrade`, `service`, `calibrate`, `toolchain`, `outbox`, `serve`, `relay`, `orchestrate`, `tui`, `devcontainer`, `mcp-stdio`, `hook-*`, `synthesize-rule`, `export-rule`, `feedback`, `ui`, `sync`, `gc`, `ingest-hook`, `consolidate`, `stats tokens`, `adr stamp`, `adr veto`, `adr supersede`, `adr adopt`, `adr revoke`, `adr add`, `adr update`, `adr site`, `rules pack install`, `spec to-adr`, `audit export`, `critic --synthesize-rule`, `scip ingest`, and `scip` with privileged/override options (`--direct`, `--custom-cmd`, `--scip-file`, `--sensitivity`, `--timeout`, `--code-db`, `--workspace`, `--cortex-home`, `--profile`, `--linux-sandbox-script`, `--socket`). | **DENY unconditionally** (`guard.shell.governance-bypass`, Tier-1 non-grantable) across all shell, workflow, inline-script, and PTY-input tools (`run_command`, `Bash`, `beforeShellExecution`, `run_workflow`, `manage_task(send_input)`). | Enforces `ensure_human_non_subagent_process` and physical `/dev/tty` 4-digit PIN where applicable (`EXIT 78`). |
| **`UnknownOrAmbiguous` (Fail-Closed Default)** | Any unrecognized subcommand, unrecognized nested sub-action under `adr`/`rules`/`spec`/`audit`/`scip`, bare invocation with dynamic shell expansion (`$VAR`, `$(...)`, backticks), or obfuscated flag smuggling | **DENY fail-closed** (`guard.shell.governance-bypass`). | Fail-closed CLI parse error or `EXIT 78`. |

### 2. Multi-Level Flag-Skipping Dispatch, Path Confinement & Hardened Shell Parsing

To prevent flag smuggling, error-oracle secret leaks, and shell-vs-script classifier drift:

1. **Strict Pre-Subcommand & CLI Flag Predicates (`is_cli_flag`):** Because top-level `Cli` declares strictly boolean flags (`-V`, `--version`, `--ast-grep`, `-h`, `--help`) and zero value-taking global flags, reject any unrecognized flag appearing before `<top>` fail-closed. Recognize a token as a CLI flag only when `tok.len() >= 2 && tok.starts_with('-') && tok != "--"` with an ASCII alphanumeric character after `-`/`--`; standalone `"-"` or `"--"` terminates option scanning immediately.
2. **Unified Multi-Level Sub-Action & Per-Command Flag Allowlist:** Share **one** unified multi-level classifier across both `governance_bypass.rs` (shell commands) and `governance_bypass_rules.rs` (inline scripts) resolving up to 3 command levels (`<top> [<sub1> [<sub2>]]`), checking every non-flag token against known subcommands first (`ADR-0017` §4.3) and validating per-command flags against the §1 `ReadOnlySafe` allowlist (rejecting path/DB/socket/egress overrides and `--sarif-out`/`--policy-approved`/`--suppression-approved`).
3. **Interpolation & File-Redirection Guard:** Any `$`, `$(`, backtick, or **file redirection** (`has_file_redir`: `> file`, `>> file`, `>&3`) attached to a `cortex` invocation inside a shell command fails closed (`guard.shell.governance-bypass`), while preserving benign stderr merges (`2>&1`, `2>/dev/null`) so routine diagnostic commands do not false-fail.
4. **Read-Only Path Operand Confinement (`protected_targets.rs` Alignment):** When a shell invocation classifies as `ReadOnlySafe`, evaluate its positional path operands (such as `cortex adr lint docs/adr/ADR-0019.md` or `cortex rules pack verify pack.yml`) under `ADR-0020` **read-only** path-tier semantics (Tier-1A workspace files allowed, Tier-1B/1C/2B secret/system files strictly denied — preventing secret error-oracle leaks via `serde_yaml` parse diagnostics while avoiding false Tier-1 Write blocks on workspace `.cortex/rules` or `_cortex/adr.lock`).
5. **Recursive Clap Parity & Anti-Alias CI Lock:** Keep `is_forbidden_or_conditional_cortex_subcmd` (used by `host_readonly/exec_and_tail.rs`) synchronized with every conditional top-level command group (`adr`, `rules`, `scip`, `critic`, `spec`, `audit`, `stats`). The CI Clap parity test MUST traverse all nested subcommand trees recursively AND assert `!cmd.is_infer_subcommands_set()`, `!cmd.is_infer_long_args_set()`, and zero Clap subcommand aliases (`sub.get_all_aliases().next().is_none()`) so abbreviated or aliased invocations can never bypass dispatch.
6. **Unchanged Execution-Plane Case-Insensitivity & Binary Wall:** Real shell scanning remains fully ASCII case-insensitive and deobfuscated (`CORTEX approve`, `c""ortex rules pack install`, `/usr/local/bin/cortex adr stamp` all remain blocked), and the `cortex` binary retains independent `/dev/tty` + OS peer-ancestry enforcement (`EXIT 78`) on every mutating subcommand regardless of hook state.

## Relationship to Prior ADRs / Amended Clauses

Narrow amendment only: YAML `supersedes` is omitted and sealed `ADR-0001`..`ADR-0018` stay strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0014`** (§1, §4) | Narrows shell `PreToolUse` governance-CLI blocking on `adr` and `rules` from flat top-level command names to structural multi-level subcommand dispatch, permitting verified `StatelessZeroDb` linters (`adr lint`, `adr audit`, `rules lint`, `rules pack verify`) while keeping every mutating sub-action fail-closed denied. | Full shell/workflow/PTY execution-plane scanning, GitHub approval-label blocking (`guard.shell.github-label-bypass`), host-language `InlineScript` inspection, `O_NOFOLLOW` workflow script verification. |
| **`ADR-0017`** (§4.2) | Extends §4.2's Clap `Commands` parity test from top-level variants to recursive multi-level subcommand trees (`adr/*`, `rules/pack/*`, `spec/*`, `audit/*`, `scip/*`) and moves `rules` & `adr` into multi-level conditional dispatch on the shell execution plane (while `ADR-0019` retires prose scanning on delegation tools). | Check-first subcommand dispatch before flag-value skipping, complete Clap `Commands` coverage invariant, zero-drift parity enforcement in CI, and independent binary `/dev/tty` defense-in-depth. |
| **`ADR-0005`** (§3–§4) | Preserved with zero weakening: every mutating `adr` (`stamp`, `veto`, `supersede`, `adopt`, `revoke`, `add`, `update`) and `rules pack install` subcommand continues enforcing `ensure_human_non_subagent_process` and `/dev/tty` attestation. | Layered OS peer ancestry, `ApprovalAttestation`, `AuditLedgerStore`, and cross-harness isolation. |

## Alternatives Considered

1. **Keep `adr` and `rules` Blanket-Blocked in Shell `PreToolUse` and Remove Them From Agent Skills:** Rejected — prevents agents from verifying their own drafted `PROVISIONAL` ADRs (`cortex adr lint`) or verifying AST rules (`cortex rules lint`, `cortex rules pack verify`), forcing humans to manually run trivial read-only linters and increasing low-quality drafts.
2. **Expose Read-Only Linters Exclusively as New MCP Tools Instead of Allowing CLI Execution:** Rejected (`AX-003` Rule-of-Three) — duplicates existing `StatelessZeroDb` CLI commands across the MCP transport layer, adds daemon availability coupling (`MCP` fails when `cortex serve` is stopped), and still breaks standard terminal workflows and documented skill instructions.
3. **Use a Denylist of Known Mutating Sub-Actions Under `adr` and `rules`:** Rejected (security fail-open risk) — any future mutating subcommand added to `AdrSubcommand` or `RulesSubcommand` would silently be allowed by default. An explicit `ReadOnlySafe` allowlist + fail-closed `UnknownOrAmbiguous` default + recursive CI Clap parity test guarantees fail-closed coverage on every future CLI addition.

## Steelman Coverage

Counter-thesis (`AX-001`, `AX-002`, `ADR-0017`, `ADR-0018`, `DEC-49AF277CBD37`) and all three live blind spots (`cortex_steelman_challenge`, `one_way_door`):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` `AX-002`, `ADR-0017`, `ADR-0018`, `DEC-49AF277CBD37`** | Permitting strictly verified `StatelessZeroDb` read-only linters (`adr lint`, `adr audit`, `rules lint`, `rules pack verify`) introduces zero governance-state mutation surface: none of those subcommands open SQLite read-write, alter `docs/adr/`, `.cortex/rules/`, `policy.lock.json`, or `managed.lock.json`, and every mutating sub-action plus any unknown subcommand remains fail-closed denied in both `PreToolUse` and the binary. |
| **`[1: Axiom Tension (AX-002)]` Verified read-only context without privilege creep** | Read-only subcommands are allowlisted explicitly (never denylisted), verified recursively against `Cli::command()` in CI, strictly reject shell variable/command expansion (`$`, backticks) and file redirections, and separate zero-write `StatelessZeroDb` linters (`adr lint`, `adr audit`, `rules lint`, `rules pack verify`, `doctor`, `ci-check`) from read-only diagnostics (`status`, `stats quality`, `recall`, `eval`, `audit verify`, `audit revisions`) with zero governance-state mutation. |
| **`[2: Secondary Axiom (AX-001)]` Explicit boundary enforcement & fail-closed default** | Multi-level flag-skipping dispatch checks subcommands before consuming flag values, rejects standalone `"-"`/`"--"` smuggling, keeps `is_forbidden_or_conditional_cortex_subcmd` synchronized with `host_readonly`, and retains independent binary `/dev/tty` + 4-digit PIN checks as a second hard wall. |
| **`[3: Revoked Precedent (DEC-49AF277CBD37)]` Zero drift between CLI surface and enforcement plane** | Recursive Clap `Cli::command()` parity testing ensures the enforcement plane can never drift silently behind new CLI subcommands, avoiding the policy-wiring omissions that motivated revoking `DEC-49AF277CBD37`. |

## Consequences

- **One-way-door commitments:** Shell `PreToolUse` governance-CLI detection adopts a Clap-parity-verified multi-level allowlist for verified `StatelessZeroDb` read-only subcommands (`adr lint`, `adr audit`, `rules lint`, `rules pack verify`), while failing closed on every mutating, stateful, dynamic/interpolated, or unknown subcommand across all 6 harnesses and preserving independent binary `/dev/tty` enforcement.
- **Verification contract:** Expand the Clap parity test to traverse all nested subcommand trees recursively (asserting `!is_infer_subcommands_set()`, `!is_infer_long_args_set()`, and zero aliases), verify unified shell + inline-script dispatch, and add positive/negative red-team tests covering `cortex adr lint docs/adr/ADR-0019.md`, `cortex adr audit`, `cortex rules lint`, `cortex rules pack verify pack.yml`, `cortex scip --json 2>&1` (ALLOW) vs. `cortex adr stamp`, `cortex adr veto`, `cortex rules pack install`, `cortex --json rules --workspace /tmp pack --allow-unsigned install foo.pack`, `cortex ci-check --sarif-out /tmp/x.sarif`, `cortex ci-check --policy-approved`, `cortex adr lint ~/.ssh/id_rsa`, `cortex rules pack verify .env`, `cortex recall --verify-local-endpoint`, `cortex audit verify --events-db /tmp/e.db`, `cortex stats tokens`, `cortex adr $SUB`, `cortex rules pack verify > /tmp/x`, and `cortex adr unknown-subcmd` (DENY).
