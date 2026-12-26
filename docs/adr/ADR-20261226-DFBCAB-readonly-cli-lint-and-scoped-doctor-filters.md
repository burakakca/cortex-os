---
uid: ADR-20261226-DFBCAB
title: "Agent-callable read-only cortex lint and scoped cortex doctor filters (--only, --verbose)"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-26
review_horizon_days: 180
amends:
  - ADR-0022
  - ADR-0006
assumptions:
  - "Existing SQLite Schema v6 (`3.6.0`, `PRAGMA user_version = 6`), `CXSNAP37`, `policy.lock.json` (`1.3`), `managed.lock.json`, and UDS `PROTOCOL_VERSION` remain frozen with zero migrations."
  - "`consolidate`, `grant`, `policy`, and `service` remain unconditionally `MutatingForbidden` in agent shells (`ADR-0022`), and any future human-only queue subcommand (such as an operator inbox) is governed by its own standalone ADR."
  - "`cortex doctor` (`DOC-05`) retains full disk-artifact SHA-256 verification on by default whenever `DOC-05` runs (no `--deep` integrity-skip flag)."
revisit_if:
  - "`cortex lint` requires positional path arguments or cross-repository lockfile comparison, which would require explicit `ADR-0020` read-only path confinement rules."
  - "Additional `cortex doctor` diagnostic checks (`DOC-15+`) are introduced and must be assigned to the closed `--only` group partition."
path_globs:
  - crates/cortex-cli/src/cli.rs
  - crates/cortex-cli/src/cli/args_daemon.rs
  - crates/cortex-cli/src/commands/mod.rs
  - crates/cortex-cli/src/commands/daemon.rs
  - crates/cortex-cli/src/doctor/mod.rs
  - crates/cortex-cli/src/doctor/env_checks.rs
  - crates/cortex-cli/src/doctor/harness_checks.rs
  - crates/cortex-cli/src/doctor/upgrade_checks.rs
  - crates/cortex-cli/src/harnesses/patch_shell_scan/cortex_cli_policy.rs
  - crates/cortex-cli/src/harnesses/patch_shell_scan/cortex_cli_policy_table.rs
  - crates/cortex-cli/src/harnesses/patch_shell_scan/cortex_cli_policy_confinement.rs
  - crates/cortex-cli/src/harnesses/tests/adr0022_cli_governance.rs
risk_tags:
  - security
  - governance
  - cli
  - one_way_door
cortex_stamp: 1eabd86cec9504f0000cca25c519fc6cdd202b56f9c4a8abd34e9076cdade799
stamped_blake3: 1eabd86cec9504f0000cca25c519fc6cdd202b56f9c4a8abd34e9076cdade799
stamped_at: 2026-12-26T07:49:43.303800000Z
cortex_bound_blake3: 42f93049d6dc9a0d6ec0dc9df8e881356c2ae970a6122c37beec0933b60a19b5
---

# ADR-20261226-DFBCAB: Agent-Callable Read-Only `cortex lint` and Scoped `cortex doctor` Filters (`--only`, `--verbose`)

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` read-only CLI-governance amendment to `ADR-0022` (§1–§2) and `ADR-0006` (§2) (`0` SQLite DDL migrations — `CORTEX_SCHEMA_VERSION = "3.6.0"`, `PRAGMA user_version = 6` unchanged; `0` `policy.lock.json` or `managed.lock.json` schema changes; `0` new Cargo dependencies; `0` `unsafe` code outside `crates/cortex-sys`; `0` relaxation of `consolidate`, `grant`, `policy`, or `service` agent-shell quarantine; `0` edits to sealed `ADR-0022`, `ADR-0006`, or any other sealed ADR). Hardware-accelerated `SHA-256` inside `cortex-core::sha256_verify` is governed separately in `ADR-20261226-5F1F4E`. Presentation layout details (table alignment, TTY colors, grouped `--help` prose) remain `two_way_door` ergonomics outside this contract.
- **Steelman:** Confirmed via live `cortex_steelman_challenge` (`draft_adr_path` audit) anchored to `AX-001`..`AX-005`, `ADR-0006`, `ADR-0022`, `ADR-20261222-2B1AED`, `ADR-20261223-44AC36`, `ADR-20261223-812C58`, and `cartridge:rust-governance-kernel`, plus two independent adversarial review passes. Every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

Under `ADR-0022`, `READ_ONLY_SAFE_SPECS` locks the exact set of read-only `cortex` subcommands and flags callable from coding-agent shells while failing closed on any unclassified subcommand or flag. Two operational gaps remain across read-only workspace verification and diagnostics:

1. **Fragmented Read-Only Verification & No Safe Policy-Lock Check:** Coding agents currently invoke four to six separate CLI calls (`cortex adr lint`, `cortex rules lint`, `cortex adr health`, and `cortex ci-check`) to validate workspace ADRs, AST rules, and uncommitted diffs, and have no safe way to verify workspace `policy.lock.json` integrity because `cortex policy verify` stays `MutatingForbidden` (its `--parent-policy` flag acts as an arbitrary external-file read oracle).
2. **Unfiltered `cortex doctor` Invocation Surface:** `READ_ONLY_SAFE_SPECS` permits `cortex doctor` only with `--json` and `-h`/`--help`, forcing every diagnostic query to run all fourteen checks (`DOC-01`..`DOC-14`) without a domain filter (`--only`) or a `--verbose` detail flag on interactive terminals.

## Decision

### 1. Agent-Callable Unified Read-Only `cortex lint` (`ADR-0022`, `ADR-0006`)

Register a new top-level `cortex lint` subcommand with zero Clap aliases and zero short flags (`!is_infer_subcommands_set()`, `!is_infer_long_args_set()`):

- **Runtime Capability Tier (`ADR-0006` §2):** Classify `Commands::Lint` strictly under `CommandInitPolicy::StatelessZeroDb` (`0` `SqlitePool` opens, `0` ML model weight loads, `0` workspace/lockfile/SQLite writes).
- **Exact `READ_ONLY_SAFE_SPECS` & Inline-Confinement Contract (`cortex_cli_policy_table.rs`, `cortex_cli_policy.rs`, `cortex_cli_policy_confinement.rs`):**
  - Path: `&["lint"]`
  - Allowed boolean flags: `&["--health", "--diff", "--strict", "--all", "--json", "-h", "--help"]`
  - Allowed value flags: `&["--only"]`
  - Positional policy: `PositionalPolicy::None` (zero positional operands — eliminates arbitrary filesystem path probing)
  - `disallow_pre_flags`: `false`
  - Synchronize `cortex_args_look_mutating` (`cortex_cli_policy.rs`) to include `"lint"` in its `UnknownOrAmbiguous` guard arm so unresolved dynamic invocations such as `$(which cortex) lint --workspace /etc` fail closed.
  - Scope the `--files`/`--diff`/`--candidates-json` operand confinement loop inside `check_cortex_inline_subtokens` (`cortex_cli_policy_confinement.rs`) strictly to invocations whose first non-flag subcommand token is `"critic"` (matching `classify_cortex_cmd_for_scan`), preventing boolean `cortex lint --diff` from colliding with value-taking `cortex critic --diff` inside inline wrappers.
- **Strict `--only` Domain Allowlist, Parser Parity & Mutual Exclusion:**
  - Declare `--only` in Clap with `#[arg(long = "only", value_delimiter = ',')]` using single-token default `num_args = 1` (never greedy `num_args = 1..`, preventing Clap vs. `PreToolUse` positional-argument divergence) and a strict lowercase `ValueEnum` (`ignore_case = false`) over `{adr, rules, policy, health, diff}`.
  - Mirror identical validation in `validate_readonly_leaf_args` (`cortex_cli_policy.rs`) for both `--only=<VAL>` and `--only <VAL>`, bounding **total parsed comma-separated values across all `--only` flags to `<= 8`** symmetrically in both Clap (`args.only.len() <= 8` -> `EXIT 64`) and `validate_readonly_leaf_args` (`total_items <= 8` -> `UnknownOrAmbiguous`, simultaneously capping both flag repetitions and single-token comma fanout): reject empty values, leading/trailing/consecutive commas (`adr,`, `,adr`, `adr,,rules`), whitespace, uppercase/mixed case (`ADR`), flag-prefixed tokens, or unknown domain names fail-closed. Valid repeated lowercase values deduplicate idempotently in canonical domain order.
  - Default `cortex lint` (no scope flags) checks `adr`, `rules`, and `policy`. `--health` adds `health`; `--diff` adds `diff`; `--all` runs all five domains (`adr`, `rules`, `policy`, `health`, `diff`) and is idempotent with `--health`/`--diff`. `--only` is mutually exclusive with `--all`, `--health`, and `--diff`, enforced symmetrically in both Clap (`conflicts_with_all`) and `validate_readonly_leaf_args`.
- **Forbidden Flags & Domain Security Boundaries:**
  - Human-only Clap flags `--workspace` and `--db` (for explicit `--health` DB inspection) MUST remain strictly absent from `READ_ONLY_SAFE_SPECS` (denied in agent shells, inline scripts, workflows, and PTY input).
  - `LintArgs` MUST NOT declare `--cortex-home`, `--parent-policy`, `--policy-approved`, `--suppression-approved`, `--sarif-out`, `--rules-dir`, `--lockfile`, or `--base`.
  - **`policy` domain & workspace tamper floor:** Runs strictly workspace-confined `verify_policy_lock_nofollow`, required-axiom verification against `_genesis/constitution.yaml`, and `parent_controls_floor` ratchet validation. An absent `policy.lock.json` is non-error (`present: false`, `EXIT 0`); a symlinked, tampered, axiom-violating, or floor-downgraded lockfile fails closed with `POLICY_TAMPER_DETECTED` (`EXIT 78`). Even when `--only` omits `policy` (e.g. `--only rules` or `--only diff`), `cortex lint` runs `verify_policy_lock_nofollow` fail-closed (`EXIT 78`) on a symlinked or tampered `policy.lock.json` so domain filtering can never mask workspace policy tampering (`AX-001`).
  - **`health` domain:** Delegates to `adr_health` under fail-closed `"cloud_llm"` egress isolation (`ADR-20261222-2B1AED` §3.1: redacts `local_only` and unparseable ADRs, creates zero SQLite sidecars, degrades OS sandbox `EPERM` on `$CORTEX_HOME` cleanly to advisory `sandbox_restricted`).
  - **`diff` domain:** Runs read-only local working-tree AST and inline-suppression lint loading rules strictly from live workspace `.cortex/rules/**` (enforcing `verify_no_symlink_chain_full` + `O_NOFOLLOW | O_NONBLOCK`, failing closed `EXIT 78` on symlinked rule directories/files). Candidate files are collected from staged and unstaged tracked changes (`git diff HEAD --name-only -z`, falling back to empty tree `4b825dc642cb6eb9a060e54bf8d69288fbee4904` when `HEAD` is unborn) plus untracked non-ignored files (`git ls-files --others --exclude-standard -z`), strictly excluding `.gitignore`-ignored paths; shallow clones succeed (no merge-base needed), and non-Git workspaces fail cleanly with `EXIT 64`. Git executes with `-c core.quotePath=false`, `GIT_OPTIONAL_LOCKS=0`, `GIT_TERMINAL_PROMPT=0`, bounded output capture, and zero `.git` / `GIT_INDEX_FILE` writes. Every candidate path is pre-filtered through `grants::tiers` read-tier secret exclusion and `.git` segment exclusion **before** `lstat`/`open`, and opened via `O_NOFOLLOW | O_NONBLOCK` regular-file bounded reads (never following workspace symlinks as an AST error oracle). `cortex lint --diff` is strictly a local linter and NEVER weakens or replaces tamper-locked `cortex ci-check --base <REF>`.
- **Empty Directories, `--strict`, Output Contract & Exit-Code Precedence:**
  - Absent `docs/adr/` or `.cortex/rules/` directories are non-error (`present: false`, `0` files checked -> `EXIT 0`, matching `adr health` and `rules lint`).
  - `--strict` promotes warnings to `EXIT 1` uniformly across all executed domains (`adr`, `rules`, `health`, `diff`).
  - `--json` emits `{ ok, strict, summary, checks, diagnostics }` (compact when piped, pretty on TTY) on evaluation and additive `{ ok: false, status: "error", exit_code, error_code, message }` on fail-closed tamper (`EXIT 78`) or usage (`EXIT 64`) errors.
  - Deterministic exit-code precedence: `EXIT 78` (`POLICY_TAMPER_DETECTED`) `>` `EXIT 1` (lint error or warning under `--strict`) `>` `EXIT 64` (usage/invalid workspace/bounded cap breach) `>` `EXIT 0`.

### 2. Scoped `cortex doctor` Filters (`--only`, `--verbose`) & Preserved Tamper Preemption (`ADR-0022`)

Extend `DoctorArgs` and the `&["doctor"]` entry in `READ_ONLY_SAFE_SPECS` with zero Clap aliases and zero short flags:

- **Exact `READ_ONLY_SAFE_SPECS` Extension (`cortex_cli_policy_table.rs` & `cortex_cli_policy.rs`):**
  - Allowed boolean flags: `&["--json", "--verbose", "-h", "--help"]`
  - Allowed value flags: `&["--only"]`
  - Positional policy: `PositionalPolicy::None`
  - Human-only flags `--workspace`, `--cortex-home`, and `--socket` remain strictly absent from `READ_ONLY_SAFE_SPECS` (denied in agent shells).
- **Closed `--only` Group Allowlist, Parser Parity & Exact `DOC-01`..`DOC-14` Partition:**
  - Declare `--only` in Clap with `#[arg(long = "only", value_delimiter = ',')]`, single-token `num_args = 1`, and strict lowercase `ValueEnum` (`ignore_case = false`) over `{env, harness, governance, adr}`, mirrored identically in `validate_readonly_leaf_args` (supporting `--only=<VAL>` and `--only <VAL>`, symmetrically capping total parsed comma-separated values across all `--only` flags at `<= 8` in both Clap and `PreToolUse`, rejecting empty/comma-malformed/whitespace/uppercase/flag-prefixed/unknown values fail-closed, and deduplicating valid repeats idempotently):

| `--only` Group | Covered `cortex doctor` Checks |
| :--- | :--- |
| **`env`** | `DOC-01` (Git & Non-Shallow), `DOC-02` (`ast-grep-core`), `DOC-03` (Linux Bwrap/OverlayFS), `DOC-04` (macOS Seatbelt & `0600` UDS), `DOC-05` (SCIP Cache, Node Runtime & Model/Toolchain SHA-256), `DOC-06` (`0600` `snapshot.key` & `0700` `run/`), `DOC-11` (PATH Binary Shadowing) |
| **`harness`** | `DOC-07` (Subagent Profiles), `DOC-08` (Harness Layouts, PATH, Egress & Self-Tests), `DOC-09` (MCP BLAKE3 Pinning & Tool-Poisoning Scan), `DOC-10` (Workspace Template Version & Drift) |
| **`governance`** | `DOC-12` (Scoped Access Grants Audit), `DOC-13` (Policy Ratchet Lockfile & Required Axioms) |
| **`adr`** | `DOC-14` (Advisory ADR Reality-Drift Health) |

  - Default `cortex doctor` (when `--only` is omitted) runs all fourteen checks (`DOC-01`..`DOC-14`) including full `DOC-05` disk-artifact SHA-256 verification.
  - When `--only` is passed, `DoctorReport.checks` contains strictly the selected checks in canonical `DOC-01`..`DOC-14` order, every non-selected top-level summary status field serializes as `"skipped"` (never `"ok"`, preventing false-green JSON signals), and an additive `#[serde(default, skip_serializing_if = "Vec::is_empty")] only_groups: Vec<String>` field records the canonical selected groups (omitted on default full runs for N-1 JSON compatibility).
- **`--verbose` Privacy & Parallel Reduction Invariants:**
  - `--verbose` expands already-computed `DoctorCheckResult.detail` diagnostic fields on TTY; it MUST NEVER read or emit `local_only` memory/ADR bodies, secret file contents, Tier-2B break-glass grant paths, or session tokens (`AX-003`).
  - Parallel execution of independent check groups MUST preserve `CommandInitPolicy::StatelessZeroDb` (`0` files/sidecars created), spawn scoped worker threads with explicit `2 MiB` stacks (`THREAD_STACK_BYTES` for `linux-musl`), and reduce `first_failure` deterministically in canonical `DOC-01`..`DOC-14` order — including within inner check recorders (`env_checks.rs`, `harness_checks.rs`, and `storage_checks.rs`, not only between top-level groups) — so any `EXIT 78` (`PolicyTamperDetected`) verdict from any executed check preempts non-tamper failures (`EXIT 64`/`74`/`77`).

## Relationship to Prior ADRs / Amended Clauses

Narrow additive amendment only: YAML `supersedes` is omitted and all previously sealed ADRs stay strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0022`** (§1, §2) | Adds `&["lint"]` (`--health`, `--diff`, `--only`, `--strict`, `--all`, `--json`, `-h`, `--help`, `PositionalPolicy::None`; `--workspace`/`--db` human-only) and extends `&["doctor"]` with `--only` and `--verbose` in `READ_ONLY_SAFE_SPECS` (both `--only` values validated against closed lowercase allowlists in Clap and `validate_readonly_leaf_args`); scopes inline `--diff` confinement strictly to `"critic"`; adds `"lint"` to `cortex_args_look_mutating`. | Recursive `Cli::command()` DFS parity lock, `!is_infer_subcommands_set()`, `!is_infer_long_args_set()`, zero Clap aliases, file-redirection/dynamic-expansion blocks, `ADR-0020` RO path confinement, and `MutatingForbidden` quarantine on `consolidate`, `grant`, `policy`, `service`, and all mutating commands. |
| **`ADR-0006`** (§2) | Classifies `Commands::Lint` under `CommandInitPolicy::StatelessZeroDb` (`0` `SqlitePool` opens, `0` ML model weight loads, `0` writes). | Triple-target neural runtime, three-tier capability guard enforcement, `EventsStore` audit boundary, and `#![forbid(unsafe_code)]` across all crates outside `crates/cortex-sys`. |

## Alternatives Considered

1. **Expose `cortex policy verify`, `cortex grant list`, or `cortex consolidate` in `READ_ONLY_SAFE_SPECS`:** Rejected (`AX-003`, `ADR-20261223-812C58`, `ADR-20261223-44AC36`) — `policy verify --parent-policy` acts as an arbitrary external-file read oracle; `grant list` discloses Tier-2B secret paths and session IDs; `consolidate` exposes raw unpromoted user transcripts and `local_only` rules. Providing a single workspace-confined, `cloud_llm`-redacted `cortex lint` satisfies agent verification without widening secret/privacy blast radius.
2. **Allow `--only` to Skip `policy.lock.json` Tamper Verification or Accept Unvalidated Strings in `PreToolUse`:** Rejected (`AX-001`, `ADR-0022`) — allowing `--only rules` to ignore a symlinked/tampered `policy.lock.json` weakens workspace tamper enforcement, and permitting arbitrary `--only` strings in `validate_readonly_leaf_args` creates flag-smuggling surface. Closed lowercase allowlist validation in both Clap and `PreToolUse` fails closed uniformly.
3. **Leave Omitted `DoctorReport` Summary Fields as `"ok"` Under `cortex doctor --only`:** Rejected (`AX-001`) — reporting `"ok"` for unexecuted security checks (`DOC-09`, `DOC-12`, `DOC-13`) creates false-green automation signals; serializing unexecuted fields as `"skipped"` plus additive `only_groups` makes partial runs unambiguous while keeping full runs N-1 compatible.

## Steelman Coverage

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: Axiom Tension (AX-001)]` Flag smuggling, path/error oracles, symlink traversal, and tamper preemption** | `cortex lint` enforces `PositionalPolicy::None`, bans `--workspace`/`--db`/`--parent-policy`/`--policy-approved`/`--suppression-approved`/`--sarif-out`/`--cortex-home` in `READ_ONLY_SAFE_SPECS`, validates `--only` values (`num_args = 1`, strict lowercase allowlist, comma-malformation & `<= 8` total-value cap) identically in Clap and `validate_readonly_leaf_args`, scopes inline `--diff` confinement strictly to `"critic"`, checks `verify_policy_lock_nofollow` fail-closed even under `--only rules`/`--only diff`, pre-filters `.gitignore` + secrets + `.git` before `lstat`/`open` in `--diff`, and elevates `EXIT 78` above `EXIT 1`/`EXIT 64`/`EXIT 0`. `cortex doctor --only` validates groups fail-closed, marks unexecuted JSON summary fields `"skipped"` (never `"ok"`), and preserves canonical `DOC-01`..`DOC-14` `EXIT 78` preemption across every executed check (both within inner check recorders and across parallel groups). |
| **`[2: Axiom Tension (AX-002)]` Zero agent/subagent self-approval or governance mutation** | `cortex lint` and `cortex doctor` are strictly `StatelessZeroDb` read-only (`0` writes, `0` promotions, `0` bypass flags). `consolidate`, `grant`, `policy`, `service`, and all mutating commands remain unconditionally `MutatingForbidden` in `ADR-0022`. |
| **`[3: Axiom Tension (AX-003)]` Fail-closed `cloud_llm` isolation and zero secret leakage** | `cortex lint --health` inherits `ADR-20261222-2B1AED` §3.1 fail-closed `"cloud_llm"` redaction; `cortex lint --diff` excludes `.gitignore`-ignored and Tier-1B/2B secret paths before opening files; `cortex doctor --verbose` never prints `local_only` payloads or secret paths. |
| **`[4: Axiom Tension (AX-004)]` Zero `unsafe`, `StatelessZeroDb`, `linux-musl` stacks & modularity** | Zero `unsafe` code, zero new Cargo dependencies, `StatelessZeroDb` enforced on both `lint` and `doctor`, explicit `2 MiB` `THREAD_STACK_BYTES` worker stacks on parallel `doctor` groups for `linux-musl`, and Structural Rust Modularity v2 compliance across all touched files. |
| **`[5: Precedent Parity (ADR-0022, ADR-20261222-2B1AED)]` Zero drift across Clap DFS & inline scripts** | Recursive `Cli::command()` parity tests in `adr0022_cli_governance.rs` mechanically enforce exhaustive classification, zero aliases, and `!infer_subcommands`/`!infer_long_args` for `lint` and `doctor`; `cortex_args_look_mutating` includes `"lint"` alongside `"doctor"`; `check_cortex_inline_subtokens` scopes `--diff` value checks strictly to `"critic"`. |

## Consequences

- **One-way-door commitments:**
  1. `cortex lint` (`StatelessZeroDb`) and `cortex doctor --only/--verbose` (`StatelessZeroDb`) are registered in `ADR-0022` `READ_ONLY_SAFE_SPECS` with strict lowercase `--only` allowlists (`num_args = 1`, comma-delimited, `<= 8` total parsed values) validated identically in Clap and `PreToolUse`, `PositionalPolicy::None`, zero Clap aliases, `"critic"`-scoped inline `--diff` confinement, and strict prohibition of path/DB/bypass override flags in agent shells.
  2. `cortex doctor --only` partitions `DOC-01`..`DOC-14` disjointly across `{env, harness, governance, adr}`, serializes unexecuted summary fields as `"skipped"` (never `"ok"`), emits additive `only_groups` only on filtered runs, and preserves canonical `DOC-01`..`DOC-14` `EXIT 78` tamper preemption across both inner recorders and parallel execution under `THREAD_STACK_BYTES`.
- **Verification contract:** Permanent unit and integration tests lock:
  1. Recursive `Cli::command()` Clap parity, zero aliases, and `PreToolUse` shell + host-language inline-script positive/negative red-team matrices for `cortex lint` (allowing `--health`, `--diff`, `--only adr,rules`, `--only=health`, `--strict`, `--all`, `--json`, nested `bash -c 'cortex lint --diff --json'`, and host-language inline `python3 -c "import subprocess; subprocess.run(['cortex', 'lint', '--diff', '--json'])"`; denying `--workspace`, `--db`, `--only ../bad`, `--only adr,`, `--only ADR`, `> 8` total `--only` items, `--only adr --all`, positional args, redirections, `$VAR`, and `$(which cortex) lint --workspace /etc`) and `cortex doctor` (allowing `--verbose`, `--only env,governance`, `--json`; denying `--only unknown`, `--only env,`, `> 8` total `--only` items, `--workspace`, `--cortex-home`, `--socket`).
  2. `cortex lint` `StatelessZeroDb` enforcement, exit-code precedence (`78 > 1 > 64 > 0`), fail-closed `policy.lock.json` tamper checks under `--only`, `cloud_llm` `local_only` redaction under `--health`, and `--diff` secret/symlink/unborn-`HEAD`/shallow/non-Git handling.
  3. `cortex doctor` parallel group execution under `THREAD_STACK_BYTES`, canonical `DOC-01`..`DOC-14` `EXIT 78` tamper preemption, `--only` disjoint group coverage + `"skipped"` JSON summary fields + additive `only_groups`, zero-files-created purity, and default `DOC-05` full SHA-256 verification.
