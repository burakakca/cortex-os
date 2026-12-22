---
uid: ADR-20261222-2B1AED
title: "Agent-callable read-only ADR reality-drift audit (`cortex adr health`) and advisory doctor check (`DOC-14`)"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-22
review_horizon_days: 180
path_globs:
  - "crates/cortex-core/src/adr_health/**"
  - crates/cortex-core/src/bpe_budget.rs
  - crates/cortex-core/src/bpe_budget/clause_extract.rs
  - crates/cortex-core/src/bpe_budget/sentence.rs
  - crates/cortex-core/src/scip_query/mod.rs
  - crates/cortex-core/src/ugate/units.rs
  - crates/cortex-core/src/lib.rs
  - crates/cortex-cli/src/commands/mod.rs
  - crates/cortex-cli/src/commands/adr_health_cmd.rs
  - crates/cortex-cli/src/commands/adr_cmd.rs
  - crates/cortex-cli/src/doctor/adr_health_checks.rs
  - crates/cortex-cli/src/doctor/mod.rs
  - crates/cortex-cli/src/cli.rs
  - crates/cortex-cli/src/cli/args_governance.rs
  - crates/cortex-cli/src/harnesses/patch_shell_scan/cortex_cli_policy_table.rs
  - crates/cortex-cli/src/harnesses/patch_shell_scan/cortex_cli_policy.rs
  - crates/cortex-cli/src/harnesses/skills_templates.rs
  - crates/cortex-cli/src/harnesses/git_hooks.rs
  - crates/cortex-cli/src/mcp_prompts.rs
risk_tags:
  - governance
  - security
  - cli
  - adr_health
  - one_way_door
cortex_stamp: 6bb23878923a9f13d8e2abe783a4dc2ec77469038716f4380e2c462f149e846a
stamped_blake3: 6bb23878923a9f13d8e2abe783a4dc2ec77469038716f4380e2c462f149e846a
stamped_at: 2026-12-22T16:12:50.787496000Z
cortex_bound_blake3: 445e07c3be6a871a34c3bc46859c4d73c8f008f48c7a82c11dcca25688f791fb
---

# ADR-20261222-2B1AED: Agent-Callable Read-Only ADR Reality-Drift Audit (`cortex adr health`) and Advisory Doctor Check (`DOC-14`)

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` narrow amendment to `ADR-0022` (`READ_ONLY_SAFE_SPECS`) and additive extension to `ADR-0006` (`StatelessZeroDb`) and `cortex doctor` (`DOC-14`) (`0` SQLite schema migrations — `CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5` unchanged; `0` `policy.lock.json` schema changes; `0` signed ADR frontmatter format changes; `0` new external crate dependencies; `0` `unsafe` code outside `crates/cortex-sys`): adds `cortex adr health [--strict] [--json]` as an agent-callable `ReadOnlySafe` `StatelessZeroDb` subcommand (with human-only `--workspace` and `--db` Clap options forbidden in agent shells and zero Clap aliases), defines its fail-closed `O_NOFOLLOW`, WAL-safe read-only SQLite, fail-closed `local_only` egress isolation, `DOC-05` SCIP-freshness-gated, `ADR-0008`/`ADR-0010`-compliant codebase-reality drift engine, and surfaces an advisory zero-sidecar `DOC-14` check in `cortex doctor`. All previously sealed ADRs stay strictly byte-immutable. Future additive ADR metadata (`amends:`, `exclude_path_globs:`, signed lifecycle-ledger reaffirmation/revocation) and additional drift finding codes may extend the read-only engine without amending this CLI boundary contract.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `requires_checklist_coverage: true`, anchored to `AX-001`, `AX-002`, `AX-003`, `AX-004`, `AX-005`, `ADR-0018`, `ADR-0022`, `rust-governance-kernel` cartridge invariants, and SCIP 1-hop callers `classify_cortex_cli_tokens` and `cortex_args_look_mutating`); every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

Cryptographic sealing (`stamped_blake3`, `cortex_bound_blake3`, M-of-N SSHSIG quorum) proves who approved an ADR and guarantees the Markdown file has not been tampered with, but does not verify whether a sealed ADR remains aligned with live repository reality over time:

1. **Silent codebase drift:** Files targeted by an ADR's `path_globs` or cited inside normative decision clauses can be moved, renamed, or deleted while the sealed ADR remains `ACTIVE` in `docs/adr/` and `cortex.sqlite`, causing stale architectural guidance without warning.
2. **Unchecked SCIP symbol drift, churn staleness & clause conflicts:** Functions and types named in normative decision clauses can disappear after refactors, high-churn subsystems can outgrow aged decisions, SQLite decision state can drift from on-disk sealed ADRs, and active ADRs with overlapping `path_globs` can specify conflicting physical duration or byte-size constraints.
3. **Agent shell boundary under `ADR-0022`:** `ADR-0022` enforces an exhaustive, Clap-parity-locked allowlist (`READ_ONLY_SAFE_SPECS`) for agent-callable read-only `cortex` subcommands while failing closed on any unclassified subcommand. Exposing deterministic, zero-write ADR reality auditing (`cortex adr health`) to coding agents across all six harnesses requires an explicit narrow `ADR-0022` contract bounding its exact agent-callable flags, concurrent WAL-safe read-only SQLite behavior, `O_NOFOLLOW` traversal safety, and fail-closed `local_only` privacy guarantees.

## Decision

### 1. Narrow `ADR-0022` `READ_ONLY_SAFE_SPECS` Contract for `cortex adr health`

1. **Clap Surface & Zero Aliases (`AdrSubcommand::Health`):** Add `Health { --strict, --workspace, --db, --json }` under `AdrSubcommand` with zero subcommand aliases and zero flag aliases, preserving `!is_infer_subcommands_set()` and `!is_infer_long_args_set()` across `Cli::command()`.
2. **Strict Agent Shell Allowlist (`READ_ONLY_SAFE_SPECS`):** Register `&["adr", "health"]` in `READ_ONLY_SAFE_SPECS` permitting strictly boolean flags `&["--json", "--strict", "-h", "--help"]`, zero value-taking flags, and `PositionalPolicy::None`. Human-operator flags `--workspace` and `--db` remain Clap-only and strictly forbidden in agent shells, inline scripts, workflows, and PTY input across all six harnesses, alongside any positional arguments, option terminators (`--`, `-`), file redirections, or shell expansions.
3. **`StatelessZeroDb` Capability Tier (`ADR-0006`):** Classify `AdrSubcommand::Health` under `CommandInitPolicy::StatelessZeroDb` (`0` `SqlitePool` opens, `0` ML model weight loads, `0` workspace/governance writes). All mutating `cortex adr` subcommands (`stamp`, `veto`, `supersede`, `adopt`, `revoke`, `add`, `update`, `site`) remain `MutatingForbidden`.
4. **Canonical Exit Codes & Structured Output:**
   - `EXIT 0`: zero errors and (unless `--strict` is set) warnings are non-blocking.
   - `EXIT 1`: one or more integrity errors (`ADR_BROKEN_STAMP`, `ADR_DUPLICATE_UID`), or one or more warnings when `--strict` is passed.
   - `EXIT 78` (`POLICY_TAMPER_DETECTED`): symlink, non-regular entry, foreign EUID ownership, or tampered `policy.lock.json` / `_genesis/maintainers.toml` / SQLite / WAL / SHM artifact.
   - `EXIT 64`: invalid workspace/usage error or bounded scan cap breach.
   - `--json` emits structured `{ ok, strict, summary, findings }` on evaluation and `{ ok: false, error, message }` on fail-closed tamper/usage errors.

### 2. Fail-Closed Traversal, Concurrent WAL-Safe Read-Only SQLite & Sandbox `EPERM` Boundaries

1. **Bounded `O_NOFOLLOW` Workspace & ADR Scanning:** Allow parent OS/mount symlinks strictly above the resolved workspace root while rejecting a symlinked workspace root and every symlink, non-regular file (FIFO/socket/device), or foreign-EUID entry inside `docs/adr/` or `_cortex/decisions/`. Support standard `.git` directories, linked `git worktree` `.git` regular files, nested repositories, and non-Git workspaces. Enforce bounded directory depth, entry counts, and the `64 KiB` per-ADR ceiling (reporting oversized ADR files as `ADR_BROKEN_STAMP` rather than aborting the scan) alongside concurrent-stdout-draining bounded Git subprocesses (zero pipe deadlock, `GIT_OPTIONAL_LOCKS=0`, `GIT_TERMINAL_PROMPT=0`).
2. **Concurrent WAL-Safe Read-Only SQLite Opener:** Open `cortex.sqlite` and `cortex_code.sqlite` strictly via `rusqlite::Connection::open_with_flags` (never `SqlitePool::open`), resolving relative paths first and checking `<db>`, `<db>-wal` (built via `OsString`), and `<db>-shm` for symlinks, regular-file type, and current-EUID ownership:
   - Use RFC-3986 percent-encoded `file:///<path>?mode=ro&immutable=1` (`0` sidecars created) **strictly when both `<db>-wal` and `<db>-shm` are absent** on disk (never when `<db>-wal` exists, even at `0` bytes, so concurrent daemon writes never risk `SQLITE_CORRUPT` or stale reads).
   - When `<db>-wal` or `<db>-shm` exists: `cortex adr health` opens `SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NO_MUTEX` with `PRAGMA query_only = ON` so live WAL frames are read cleanly (degrading read-only directory `SQLITE_READONLY`/`SQLITE_CANTOPEN` cleanly to `unreadable`); `cortex doctor` `DOC-14` strictly forbids creating `-shm` sidecars (opening a WAL database only when `-shm` already exists and otherwise reporting `unreadable` cleanly), preserving `cortex doctor`'s zero-files-created invariant.
3. **OS Sandbox `EPERM` Isolation:** Route OS sandbox `EPERM` (`Operation not permitted`, `os error 1`) on `$CORTEX_HOME` databases or governance lockfiles cleanly to `sandbox_restricted` advisory state — strictly non-fatal and never misclassified as `EXIT 78` tamper.

### 3. Deterministic, Polyglot, Fail-Closed `local_only`-Isolated Reality-Drift Engine

1. **Fail-Closed `local_only` Egress Isolation & Secret Filtering:** Default `effective_egress` fail-closed to `"cloud_llm"` via `resolve_client_egress_mode` unless a verified `0600` local endpoint configuration proves `"strictly_local"`. Filter all tracked and cited workspace paths through `grants::tiers` read-tier secret exclusion and `.git` segment exclusion before any filesystem probe so `.env*`, keys, `.git/**`, and Tier-1B/2B secrets never appear in probes or reports. Treat omitted or unknown ADR `sensitivity` fail-closed identically to `local_only` (matching `md_sync` and `nodes` schema defaults). Under `"cloud_llm"`:
   - Skip `local_only` (and omitted-sensitivity) on-disk ADRs from drift, link, and conflict analysis (counting them in summary metadata), exclude them from `ADR_DANGLING_LINK` target sets, redact `uid`, `related_uid`, and raw parse/error text on `local_only` or unparseable ADRs (including oversized files) to finding codes plus safe relative paths only, and omit both `uid` and any `local_only` file path whenever a `local_only` ADR collides in `ADR_DUPLICATE_UID`.
   - Filter SQLite `nodes` queries with `sensitivity != 'local_only'`, require **both** `src_uid` and `dst_uid` to be cloud-visible before emitting `ADR_ACTIVE_SUPERSEDED`, and never echo SQLite node body or title text in findings.
   - Gate `ADR_DRIFTED_SYMBOLS` strictly on `DOC-05` `scip_meta.commit_sha == HEAD` freshness (emitting explicit `stale_skipped` with `0` symbol findings when behind `HEAD`) and skip symbol drift cleanly (`local_only_skipped` / `partial_local_only_skipped`) whenever `local_only` SCIP symbols are hidden under `"cloud_llm"`, eliminating both file-clamping false positives and per-symbol existence oracles.
2. **Multi-Ecosystem Purity (`ADR-0008` & `ADR-0010`):** Zero static natural-language keyword/stop-word/brand lexicons and zero repository- or language-specific hardcoding. Accept any valid `^[A-Z][A-Z0-9_-]{1,63}$` UID. Evaluate:
   - Structural integrity (`ADR_BROKEN_STAMP` via `lint_local_adr_markdown`, `ADR_DUPLICATE_UID`, `ADR_DANGLING_LINK`),
   - Active sealed ADR reality drift (skipping unsealed `PROVISIONAL` drafts and superseded/deprecated ADRs): `ADR_DEAD_PATH_GLOBS` (against regular Git blobs `100644`/`100755`, normalizing trailing `/` and bounded brace expansions), `ADR_BROKEN_FILE_CITATION` (full `<= 64 KiB` normative decision-section polyglot backticked citations anchored to workspace tracked directories), `ADR_DRIFTED_SYMBOLS` (`DOC-05` freshness-gated, bounded indexed SCIP symbol lookup without loading the full table into memory, SCIP descriptor normalization, and workspace-anchored symbol selection), `ADR_REVIEW_DUE` (exact UTC civil-day arithmetic), `ADR_CHURN_STALE` (single bounded UTC non-merge `git log` with truncation/shallow visibility), `ADR_SYNC_DRIFT` and `ADR_ACTIVE_SUPERSEDED` (canonical stored-body parity), and deterministic `ADR_UNIT_PARAM_CONFLICT` (normative decision-only clauses, original-cased unit-span blanking, language-agnostic subject-overlap gate, and strictly disjoint same-dimension `unit_params_conflict` checks with SI/IEC nominal equivalence).

### 4. Advisory `DOC-14` Check in `cortex doctor` & Template Synchronization

1. **Strictly Advisory `DOC-14` (`adr_health`):** Add an additive (`#[serde(default)]`) `DOC-14` ADR-health summary field and check entry to `DoctorReport`, emitting strictly `"ok"` or `"warn"` (never altering `doctor`'s exit code, reporting `"ok"` when `docs/adr/` is absent, and creating strictly `0` files or sidecars).
2. **Template & Skill Synchronization (`ADR-0001`, `ADR-0018`):** Synchronize managed governance rules, progressive-disclosure skills, Cursor ADR `.mdc`, MCP prompts, and living docs within existing managed-template byte ceilings (`<= 2.4 KB` rules, `<= 2048 B` Cursor `.mdc`, zero internal tracking IDs) while keeping already-archived release hashes verbatim and immutable in `historical_template_hashes.json`.

## Relationship to Prior ADRs / Amended Clauses

Narrow additive amendment only: YAML `supersedes` is omitted and all previously sealed ADRs stay strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0022`** (§1, §2) | Adds `&["adr", "health"]` (`--json`, `--strict`, `-h`, `--help`, `PositionalPolicy::None`, zero aliases; human-only `--workspace`/`--db` forbidden in agent shells) to `READ_ONLY_SAFE_SPECS`. | Recursive Clap `Cli::command()` DFS parity lock, `!infer_subcommands`/`!infer_long_args`, zero aliases, file-redirection/dynamic-expansion blocks, `ADR-0020` RO path confinement, and `MutatingForbidden` classification for all mutating `cortex adr` subcommands. |
| **`ADR-0006`** (§2) | Classifies `AdrSubcommand::Health` under `CommandInitPolicy::StatelessZeroDb` (`0` `SqlitePool` opens, `0` ML model loads, `0` writes). | Three-tier runtime capability guard (`StatelessZeroDb`, `SqliteOnlyZeroModel`, `LazyStatefulAllowed`), `#![forbid(unsafe_code)]` outside `crates/cortex-sys`, and triple-target runtime isolation. |
| **`ADR-0008` / `ADR-0010`** | Enforces zero static NL lexicons and repo-agnostic polyglot file/SCIP/UID handling across `cortex-core::adr_health`. | Language-agnostic U-Gate/retrieval purity, 4-tier deny-overrides-allow path classifier, and zero host/repo hardcoding. |
| **`ADR-0018`** (§3, §5) | Extends `cortex doctor` with strictly advisory, zero-sidecar `DOC-14` (`adr_health`) and keeps updated Category C skill/rule templates within byte ceilings without mutating archived release hashes. | `SAFE_TEMPLATE_UPDATE` historical hash lifecycle, `DOC-10..DOC-13` semantics, fail-closed conditional DB backup, and read-only zero-sidecar inspection. |

## Alternatives Considered

1. **Keep `cortex adr health` Human-Only (`MutatingForbidden`) Indefinitely:** Rejected — prevents agents from verifying whether existing sealed ADRs have drifted from live code before drafting new ADRs or proposing refactors, forcing manual human copy-paste of read-only drift diagnostics.
2. **Require `cortex serve` / Neural E5 Embeddings Inside `cortex adr health`:** Rejected (`ADR-0006`, `AX-004`) — breaks `StatelessZeroDb` (`< 15 ms` zero-model discipline), couples local drift inspection to daemon availability, and complicates offline/CI execution. Semantic similarity scanning stays in `cortex consolidate`.
3. **Allow `--workspace` or `--db` Flags on `cortex adr health` in Agent Shells:** Rejected (`ADR-0022`, `AX-001`, `AX-003`) — exposes host filesystem and external SQLite files as read/error oracles from agent shells. Restricting agent invocations to `--json`, `--strict`, `-h`, `--help` with `PositionalPolicy::None` confines inspection strictly to the active workspace and default read-only store.

## Steelman Coverage

Counter-thesis (`AX-001`, `ADR-0018`, `ADR-0022`) and every live blind spot (`cortex_steelman_challenge`, `one_way_door`):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: Axiom Tension (AX-001)]` Symlink/NOFOLLOW, `fstat`/UID, parameterized SQL, and fail-closed boundaries** | `cortex-core::adr_health` verifies `docs/adr/` and `_cortex/decisions/` downward from the canonical workspace root with `symlink_metadata`, `O_NOFOLLOW | O_NONBLOCK`, `fstat` regular-file + current-EUID checks, bounded depth/entry/byte caps, and rejects symlinked/foreign-UID `<db>`, `<db>-wal`, and `<db>-shm` files fail-closed (`EXIT 78`). Read-only SQLite uses `?mode=ro&immutable=1` strictly when both `-wal` and `-shm` are absent (avoiding live-daemon WAL corruption). Every SQLite query is a static parameterized literal (zero `format!` SQL). OS sandbox `EPERM` degrades cleanly to advisory `sandbox_restricted` rather than weakening tamper checks on symlinks/ELOOP/UID mismatches. |
| **`[2: Secondary Axiom (AX-002)]` Zero agent self-approval or governance mutation** | `cortex adr health` and `DOC-14` are strictly read-only (`StatelessZeroDb`, `PRAGMA query_only = ON`, `0` workspace/lockfile/SQLite writes) and never promote `PROVISIONAL` ADRs, mutate sealed canon, or approve rules/grants. Every mutating `cortex adr` subcommand remains `MutatingForbidden` in `ADR-0022` and gated on `/dev/tty` + maintainer SSHSIG. |
| **`[3: Secondary Precedent (ADR-0022)]` Strict flag/positional boundary & zero smuggling** | `&["adr", "health"]` in `READ_ONLY_SAFE_SPECS` permits strictly boolean `--json`, `--strict`, `-h`, `--help`, zero value flags, `PositionalPolicy::None`, and zero Clap aliases; `--workspace`, `--db`, positional operands, `--`, `-`, file redirections, dynamic expansions, and abbreviated flags/subcommands fail closed across all six harnesses and are locked by the recursive `Cli::command()` Clap parity test. |
| **`[rust-governance-kernel]` Fail-closed `cloud_llm` privacy, zero `unsafe`, modularity & N-1 compatibility** | Defaults fail-closed to `"cloud_llm"` via `resolve_client_egress_mode` and treats omitted/unknown `sensitivity` as `local_only`; filters secrets via `grants::tiers` + `.git` exclusion before any FS stat; redacts `local_only` and unparseable ADRs under `"cloud_llm"` (including `ADR_DUPLICATE_UID` paths/UIDs and `ADR_DANGLING_LINK` sets), requires both `src_uid` and `dst_uid` cloud-visible on `SUPERSEDES` checks, and skips SCIP symbol checks cleanly (`local_only_skipped` / `partial_local_only_skipped`) whenever `local_only` SCIP rows are hidden. Enforces `#![forbid(unsafe_code)]`, `StatelessZeroDb`, bounded concurrent-drain subprocess I/O, modular `<= 500` LOC target files (`<= 800` hard cap, zero growth on tight monoliths), `0` SQLite/`policy.lock.json` schema changes, and untouched archived release hashes in `historical_template_hashes.json`. |
| **`[SCIP 1-hop callers]` `classify_cortex_cli_tokens` & `cortex_args_look_mutating` (`cortex_cli_policy.rs`)** | `CONDITIONAL_TOP_LEVEL_CORTEX_SUBCOMMANDS` already includes `"adr"`; `classify_cortex_cli_tokens` resolves `["adr", "health"]` directly through `find_ro_spec` and `validate_readonly_leaf_args` enforcing boolean-only flags and `PositionalPolicy::None`, while `cortex_args_look_mutating` continues treating any `UnknownOrAmbiguous` `adr` invocation (such as `adr health --db ...` or `adr stamp`) as fail-closed mutating with zero signature breakage. |

## Consequences

- **One-way-door commitments:** `cortex adr health` is registered in `ADR-0022` `READ_ONLY_SAFE_SPECS` under `CommandInitPolicy::StatelessZeroDb` permitting strictly `--json`, `--strict`, `-h`, `--help` with `PositionalPolicy::None` and zero Clap aliases (forbidding `--workspace`/`--db` in agent shells); `cortex-core::adr_health` enforces `O_NOFOLLOW`/EUID bounds, concurrent WAL-safe read-only SQLite (with `?mode=ro&immutable=1` strictly when both `-wal` and `-shm` are absent, and zero sidecar creation in `DOC-14`), fail-closed `local_only` egress isolation (treating omitted/unknown `sensitivity` as `local_only`), `DOC-05` `commit_sha == HEAD` SCIP gating with bounded indexed lookups, and `ADR-0008`/`ADR-0010` language/ecosystem purity; and `cortex doctor` adds strictly advisory `DOC-14` (`"ok" | "warn"`).
- **Verification contract:** Verify via unit and integration suites: (1) recursive `ADR-0022` Clap parity + 6-harness ALLOW/DENY + live `hook-agy pre-tool-use` probes allowing `cortex adr health [--json] [--strict]` while rejecting `--workspace`, `--db`, positional args, redirections, and dynamic expansions; (2) `StatelessZeroDb` (`heavy_inits == 0`), `0` sidecars on absent `-wal`/`-shm` and `DOC-14` (including `0`-byte or uncheckpointed `-wal` without `-shm`), live WAL frame visibility on `adr health`, and `EXIT 78` fail-closed behavior on symlink/foreign-EUID tamper across `docs/adr/`, `<db>`, `<db>-wal`, and `<db>-shm`; (3) fail-closed `local_only` and omitted-sensitivity redaction/oracle negative tests across `ADR_BROKEN_STAMP`, `ADR_DUPLICATE_UID`, `ADR_DANGLING_LINK`, `ADR_SYNC_DRIFT`, `ADR_ACTIVE_SUPERSEDED`, and `ADR_DRIFTED_SYMBOLS` under unset and spoofed `CORTEX_EGRESS_MODE=strictly_local`; (4) polyglot positive/negative coverage for all 11 finding codes (`ADR_BROKEN_STAMP`, `ADR_DUPLICATE_UID`, `ADR_SYNC_DRIFT`, `ADR_DANGLING_LINK`, `ADR_ACTIVE_SUPERSEDED`, `ADR_DEAD_PATH_GLOBS`, `ADR_BROKEN_FILE_CITATION`, `ADR_DRIFTED_SYMBOLS` fresh vs. `stale_skipped`, `ADR_REVIEW_DUE`, `ADR_CHURN_STALE`, `ADR_UNIT_PARAM_CONFLICT`); and (5) `DOC-14` advisory `"ok"`/`"warn"` `EXIT 0` behavior, managed template byte ceilings, `check-historical-hashes`, `docs-ssot-check`, and `check-modularity`.
