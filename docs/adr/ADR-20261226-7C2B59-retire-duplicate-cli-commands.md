---
uid: ADR-20261226-7C2B59
title: "Retire duplicate CLI commands (bootstrap, adr revoke, critic --synthesize-rule) behind StatelessZeroDb migration stubs"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-26
review_horizon_days: 180
amends:
  - ADR-0022
  - ADR-0006
  - ADR-20261222-9807F7
assumptions:
  - "SQLite Schema v6 (`3.6.0`, `PRAGMA user_version = 6`), `CXSNAP37`, `policy.lock.json` (`1.3`), `managed.lock.json`, and UDS `PROTOCOL_VERSION` remain frozen with zero migrations."
  - "All non-duplicate niche commands (`orchestrate`, `relay`, `sync`, `eval`, `gc`, `spec`, `devcontainer`, `feedback`, `toolchain`, `critic`, `export-rule`) remain intact and visible in `cortex --help`."
  - "`cortex serve --detach/--replace/--stop` and `cortex service` solve distinct runtime models (ad-hoc POSIX `setsid` sessions preserving macOS interactive Terminal/IDE TCC `CDHash` lineage with full daemon runtime flags vs. persistent OS-supervised `launchd`/`systemd --user` units) and are therefore both retained."
  - "Hidden migration stubs exist solely for fail-closed `EXIT 78` agent-shell quarantine and actionable `EXIT 64` human migration hints without silently executing legacy code paths or introducing Clap aliases."
revisit_if:
  - "A major release removes the hidden migration-hint stubs entirely; any removal MUST keep retired command names blocked in `PreToolUse` (`cortex_args_look_mutating` and `classify_cortex_cli_tokens` `UnknownOrAmbiguous`) without weakening `ADR-0022`."
  - "macOS TCC stops attributing unsigned `launchd` binaries separately from interactive terminal sessions or `cortex service` gains a unified detached backend without duplicating daemon runtime flags."
path_globs:
  - crates/cortex-cli/src/cli.rs
  - crates/cortex-cli/src/cli/args_hooks.rs
  - crates/cortex-cli/src/cli/args_adr.rs
  - crates/cortex-cli/src/cli/args_analysis.rs
  - crates/cortex-cli/src/cli/args_daemon.rs
  - crates/cortex-cli/src/cli/help.rs
  - crates/cortex-cli/src/commands/mod.rs
  - crates/cortex-cli/src/commands/init_bootstrap.rs
  - crates/cortex-cli/src/commands/adr_cmd.rs
  - crates/cortex-cli/src/commands/adr_review_cmd.rs
  - crates/cortex-cli/src/commands/adr_review_commit.rs
  - crates/cortex-cli/src/commands/adr_review_import.rs
  - crates/cortex-cli/src/commands/adr_supersede_link.rs
  - crates/cortex-cli/src/commands/scip_critic_cmd.rs
  - crates/cortex-cli/src/harnesses/patch_shell_scan/cortex_cli_policy.rs
  - crates/cortex-cli/src/harnesses/patch_shell_scan/cortex_cli_policy_table.rs
  - crates/cortex-cli/src/harnesses/patch_shell_scan/governance_bypass_rules.rs
  - crates/cortex-cli/src/harnesses/guard_core_denials.rs
  - crates/cortex-cli/src/fmt/json.rs
  - crates/cortex-cli/src/harnesses/tests/adr0022_cli_governance.rs
risk_tags:
  - security
  - governance
  - cli
  - one_way_door
cortex_stamp: 74ed917c417c0847996bc7364156a5efa7a81d849dc0df02cb8baecdb47568b8
stamped_blake3: 74ed917c417c0847996bc7364156a5efa7a81d849dc0df02cb8baecdb47568b8
stamped_at: 2026-12-26T12:12:15.854816000Z
cortex_bound_blake3: 6bf1f62ecd0fd503a2d063feaaa969a0747e70edd87b8ec549ea938aa4cf95fa
---

# ADR-20261226-7C2B59: Retire Duplicate CLI Commands (`bootstrap`, `adr revoke`, `critic --synthesize-rule`) Behind `StatelessZeroDb` Migration Stubs

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` CLI-retirement and `ADR-0022` governance-boundary amendment to `ADR-0022` (§1–§2), `ADR-0006` (§2), and `ADR-20261222-9807F7` (`0` SQLite DDL migrations, `0` lockfile schema changes, `0` new external Cargo dependencies, `0` `unsafe` code outside `crates/cortex-sys`, `0` silent Clap aliases, `0` weakening of `PreToolUse` `EXIT 78` blocks, `0` edits to sealed ADRs). Non-duplicate niche commands and detached daemon controls (`cortex serve --detach/--replace/--stop` alongside `cortex service`) stay intact.
- **Steelman:** Anchored to `AX-001`..`AX-005`, `ADR-0004`, `ADR-0006`, `ADR-0018`, `ADR-0022`, `ADR-0023`, `ADR-0024`, `ADR-20261222-9807F7`, `ADR-20261224-1C58C2`, `ADR-20261226-DFBCAB`, and `ADR-20261226-DEAFC9`, verified via `cortex adr lint`, `cortex adr health`, and independent unprimed adversarial security review prior to human `/dev/tty` sealing.

## Context

Three duplicate CLI entrypoints accumulated alongside canonical commands that subsume them:

1. **`cortex bootstrap` vs. `cortex init --target <harness>`:** `cortex init --target <harness>` already unifies repository init, harness materialization (`--target`, `--profile`, `--git-hooks`, `--force-git-hooks`, `--graceful-hooks`/`--no-graceful-hooks`, `--pin-bin`/`--no-pin-bin`, `--cortex-home`, `--workspace`, `--db`, `--json`), `ADR-0018` profile inheritance, `ADR-0023` local Git hooks, `ADR-0024` constitution/ratchet checks, and `ADR-20261224-1C58C2` Full-Power Setup. Keeping `bootstrap` perpetuates a flag collision (`--oss-contributor` wraps hooks on `bootstrap`, but selects zero-tracked-file contributor sync conflicting with `--target` on `init`) and contradictory remediation hints.
2. **`cortex adr revoke` vs. `cortex adr review <UID> --deprecate`:** `ADR-20261222-9807F7` established `cortex adr review <UID> --deprecate` with solo + team M-of-N SSHSIG quorum, `_cortex/adr_lifecycle.json`, pre-PIN review cards, and post-PIN TOCTOU checks. Retiring `adr revoke` requires first closing four parity gaps on `cortex adr review`: (a) team `quorum >= 2` deprecation of non-Git-ledger nodes (`local_only`, SQLite-only `DEC-*`/`RULE-*`, adopted external ADRs) which currently deadlocks without `PENDING` `HitlAction::Deprecate` staging, (b) `ADR-0004` `old_floor.max(by_floor)` quorum conjunction and pre-PIN replacement validation for `--superseded-by`, (c) lock-verified SQLite-only review/deprecation of adopted unstamped `_cortex/decisions/` ADRs without letting untrusted frontmatter spoof scope or title, and (d) zero-write pre-PIN foreign-namespace BOLA (`EXIT 78`), shared-DB collision safety, and `--json` error parity.
3. **`cortex critic --synthesize-rule` vs. `cortex synthesize-rule`:** `cortex synthesize-rule` is a dedicated `StatelessZeroDb`, `MutatingForbidden` command accepting both nested `{draft, suite}` and flat `DualAgentRuleBundle` envelopes plus direct flags. Keeping `--synthesize-rule` on `cortex critic` attaches a workspace-writing flag to a `ReadOnlySafe` diagnostic command.
4. **`cortex serve --detach/--replace/--stop` vs. `cortex service` (Retained — Not a Duplicate):** `cortex service` manages persistent OS-supervised units (`launchd` / `systemd --user`) without runtime `--db`/`--code-db`/`--workers`/`--compute-threads`/`--verify-local-endpoint` flags. On macOS, unsigned `launchd` binaries lose interactive Terminal/IDE TCC attribution and re-trigger folder prompts across local rebuilds inside `~/Documents`, `~/Desktop`, and `~/Downloads`. `cortex serve --detach/--replace/--stop` spawns an ad-hoc `setsid(2)` session preserving interactive TCC lineage, supports all runtime overrides, and refuses colliding with an active OS service. Bridging detached flags onto `cortex service start` would duplicate five runtime flags and blur the mutual-exclusion boundary. Both surfaces remain intact with explicit Clap `help_heading` sections.

## Decision

### 1. Canonical Replacements, Intentional Differences & Retention Boundary

| Surface | Disposition | Canonical Replacement | Mapping & Intentional Differences |
| :--- | :--- | :--- | :--- |
| **`cortex bootstrap`** | **Retired** (hidden `StatelessZeroDb` stub) | `cortex init --target <harness>` | `--oss-contributor` -> `--graceful-hooks`; `--no-oss-contributor` -> `--no-graceful-hooks`; `--force` -> `cortex upgrade --resolve <PATH> --accept-template`. `--oss-contributor` on `init` remains zero-tracked-file contributor mode conflicting with `--target`. Intentional differences: `init --target` syncs `$CORTEX_HOME/cortex.sqlite`, checks `check_not_shallow_repo`, and requires `--write-policy-lock` if `policy.lock.json` exists without `_genesis/constitution.yaml` (`ADR-0024` §3.3). |
| **`cortex adr revoke`** | **Retired** (hidden `StatelessZeroDb` stub) | `cortex adr review <UID> --deprecate [--kind <KIND>] [--superseded-by <UID>] [--reason <TEXT>] [--signer <ID> --sign-key <KEY>]` | Requires all four parity fixes in §4 first. Intentional differences: rejects `PROVISIONAL` nodes (use `cortex reject`), requires `<UID>` (not `.md` path), and rejects bare repeat `--deprecate` on already-`DEPRECATED` ADRs (`EXIT 64` per `ADR-20261222-9807F7` immutability). |
| **`cortex critic --synthesize-rule`** | **Retired** (hidden `StatelessZeroDb` flag stub) | `cortex synthesize-rule --bundle <PATH>` | Supports flat `DualAgentRuleBundle` and nested `{draft, suite}` envelopes under `StatelessZeroDb`/`MutatingForbidden`, retaining full `policy.lock.json` rule-severity tamper enforcement (`EXIT 78`). |
| **`cortex serve --detach/--replace/--stop`** | **Kept intact** (non-duplicate) | Distinct from `cortex service` | Retained for macOS interactive TCC `CDHash` lineage and custom-runtime ad-hoc detached sessions; clarified via Clap `help_heading` sections on `ServeArgs` (`args_daemon.rs`). |

Core internal helpers (`prepare_bootstrap_plan`, `execute_bootstrap_plan`, `execute_atomic_revoke_tx`, `execute_blind_rule_synthesis_gate`) stay intact for canonical callers.

### 2. Zero Silent Clap Aliases, Hidden Help & `ADR-0022` `PreToolUse` Parity

- **Zero Silent Clap Aliases (`ADR-0022` §2.5):** Never add Clap subcommand aliases, flag aliases, short flags (beyond `-h`/`--help`), `infer_subcommands`, `infer_long_args`, or `allow_hyphen_values` catch-alls. Keep hidden-stub and `ServeArgs` docstrings free of banned tracking tokens (`cli/help.rs`).
- **Hidden From Help Surfaces (`cli.rs`, `args_adr.rs`, `args_analysis.rs`, `cli/help.rs`):**
  - Mark `Commands::Bootstrap(BootstrapArgs)` and `AdrSubcommand::Revoke { .. }` with `#[command(hide = true)]`, and `CriticArgs.synthesize_rule` with `#[arg(long = "synthesize-rule", hide = true)]`.
  - Remove `"bootstrap"` from `SUBCOMMAND_HELP_GROUPS` so `cortex --help`, `cortex adr --help`, and `cortex critic --help` show strictly canonical commands while keeping `SUBCOMMAND_HELP_GROUPS` CI parity green. Document retired stubs in a migration table in `docs/features-and-cli-guide.md` so `scripts/docs-ssot-check.py` `G4-CLI` stays coherent with `pub enum Commands`.
  - Make stub operands optional (`BootstrapArgs.target: Option<BootstrapTarget>`; `AdrSubcommand::Revoke { uid: Option<String>, reason: Option<String>, .. }`) so bare or partial legacy invocations always reach the migration error hint.
- **Unchanged Fail-Closed `PreToolUse` `EXIT 78` Blocking (`cortex_cli_policy_table.rs`, `cortex_cli_policy.rs`):**
  - Keep `&["bootstrap"]` and `&["adr", "revoke"]` unconditionally in `MUTATING_FORBIDDEN_CLI_PATHS` (never in `READ_ONLY_SAFE_SPECS`), blocking shell, wrapped, case-folded, inline-script, workflow, PTY, dynamic `$(...)` (`cortex_args_look_mutating`), and `--help` invocations (`guard.shell.governance-bypass`, `EXIT 78`).
  - Keep `--synthesize-rule` absent from `READ_ONLY_SAFE_SPECS` for `critic`, blocking `--synthesize-rule <PATH>`, `--synthesize-rule=<PATH>`, `--synthesize-rule --help`, inline scripts, and dynamic invocations (`EXIT 78`).
- **Closed-Set Canonicalized Handoffs & Anti-Spoofing (`guard_core_denials.rs`, `governance_bypass_rules.rs`, `fmt/json.rs`):**
  - Share one closed-set canonicalizer across `guard_core_denials.rs` (`human_callable_cortex_command`), `governance_bypass_rules.rs` (`mutating_cortex_hit` remediation clause), and `fmt/json.rs` (`extract_recommended_human_command`) so neither `recommended_human_command` nor `PreToolUse` `reason` ever suggests a retired command:
    - `cortex bootstrap` -> `cortex init --target <harness>`
    - `cortex adr revoke` -> `cortex adr review <UID> --deprecate`
    - `cortex critic --synthesize-rule`, `cortex critic (--synthesize-rule)`, or prefix `cortex critic (--synthesize-rule=` (stripping any untrusted `=...` value) -> `cortex synthesize-rule --bundle <PATH>`
  - Harden `fmt/json.rs` (`extract_recommended_human_command`) against untrusted trace/ancestry spoofing: extract from `FoundTrace` strictly via `rsplit_once("cannot invoke \`")` (preventing `CORTEX_ORIGIN_TRACE_ID` prefix injection) and from `Unverified` strictly via `split_once("ancestry for \`")` (preventing trailing process `comm`/`exe_path` injection), then validate strictly against the closed set of human-callable `MUTATING_FORBIDDEN_CLI_PATHS` commands (excluding hidden plumbing commands) plus the retired-command canonicalizer, returning `None` otherwise.
  - Retain retired names in agent **prohibition lists** ("Never invoke...") as defense-in-depth, while updating all stale human **remediation hints** (`upgrade/planner.rs`, `upgrade/resolve.rs`, `quality_metrics/summarize.rs`, `doctor`, `inbox`, living docs/skills) to canonical commands only.

### 3. `StatelessZeroDb` Policy, Execution Order & `--json` Error Schema (`ADR-0006` §2)

- **Strict `StatelessZeroDb` Classification (`cli.rs`, `commands/mod.rs`):**
  - Classify `Commands::Bootstrap(_)`, `AdrSubcommand::Revoke { .. }`, and `Commands::Critic(args) if args.synthesize_rule.is_some()` strictly under `CommandInitPolicy::StatelessZeroDb` (`0` SQLite opens, `0` ML model loads, `0` disk reads/writes, `0` `/dev/tty` prompts).
  - Align `commands/mod.rs` dispatch gate assertions (`Commands::Bootstrap` asserts `StatelessZeroDb` without `get_or_try_init`; `Commands::Critic(args)` asserts `StatelessZeroDb` when `args.synthesize_rule.is_some()` and `SqliteOnlyZeroModel` otherwise).
  - In `run_critic_cli`, intercept `args.synthesize_rule.is_some()` **first** before workspace resolution, shallow-repo checks, `policy.lock.json` reads, `.cortex-pack` loads, or `cortex_code.sqlite` opens (`policy.lock.json` rule-severity checks for synthesis live strictly on canonical `cortex synthesize-rule`).
- **Two-Stage Stub Execution:**
  1. **Binary Subagent Quarantine First (`EXIT 78`):** Call `ensure_human_non_subagent_process(<retired_label>)` before any hint construction. Detected `CORTEX_ORIGIN_TRACE_ID` or `Unverified` ancestry fails closed with `POLICY_TAMPER_DETECTED` (`EXIT 78`), emitting standardized `--json` error fields (`ok: false`, `status: "error"`, `exit_code: 78`, `error_code: "POLICY_TAMPER_DETECTED"`, `requires_human_tty: true`, `blocked_by: "subagent_quarantine"`, closed-set canonical `recommended_human_command`) plus `stderr` mirror when `--json` is set.
  2. **Explicit Human Migration Error (`EXIT 64`):** Verified non-subagent humans exit `64` (`ShallowRepoOrUsage`) with zero writes:
     - Human text (`stderr`): single-line sanitized (`escape_for_terminal_review`) message naming the retired command and canonical replacement (noting `--oss-contributor` -> `--graceful-hooks`, `--no-oss-contributor` -> `--no-graceful-hooks`, `--force` -> `cortex upgrade --resolve <PATH> --accept-template`).
     - `--json` (`stdout`, mirroring plain text to `stderr`) via `emit_cli_json_error_with_fields`: `"ok": false`, `"status": "error"`, `"exit_code": 64`, `"error_code": "CLI_COMMAND_RETIRED"`, `"message"`, `"retired_command"`, `"recommended_human_command"`.
- **Hint Sanitization & Anti-Flag-Confusion (`AX-001`, `AX-003`):**
  - Format typed enum flags strictly via canonical `as_str()` (adding `BootstrapProfile::as_str()` alongside `BootstrapTarget::as_str()`); render bare `--pin-bin` when `pin_bin` equals `"auto"`.
  - Interpolate UIDs (`<UID>`, `--superseded-by`) only when passing `is_valid_adr_uid` (else `<UID>` / `<REPLACEMENT_UID>`).
  - Single-quote (`'` -> `'\''`) path/reason operands ONLY when non-empty, printable (zero control/ANSI/bidi/invisible chars), NOT starting with `'-'` (preventing Clap flag misparsing after shell unquoting), and length-bounded (`<= 256` chars paths, `<= 120` chars reasons); otherwise fall back to safe placeholders (`<PATH>`, `<REASON>`, `<BUNDLE_PATH>`).

### 4. `cortex adr review` Pre-Retirement Parity Closure (`ADR-20261222-9807F7`, `ADR-0004`)

1. **Lock-Verified SQLite-Only Review/Deprecation of Adopted `_cortex/decisions/` ADRs (`adr_review_cmd.rs`):** When a backing file under normalized prefix `_cortex/decisions/` has `target_bound_digest.is_none()`, `epistemic_status != Some(EpistemicStatus::HumanVerified)` (rejecting forged unstamped `HUMAN_VERIFIED` files), and SQLite holds a matching `HUMAN_VERIFIED` node in the workspace namespace: verify `_cortex/adr.lock` fail-closed (`EXIT 78`, including file `BLAKE3` match via `AdrLockfile::load_nofollow`) whenever `_cortex/adr.lock` exists; classify `eligible_for_git_ledger = false` for `--deprecate`, `--reaffirm`, `--contest`, and `--resolve-contest` (keeping `--co-sign` strictly Git-ledger-only); derive `DecisionScopeTarget`/`is_high_risk` as the **strictest union** of SQLite `NodeRecord` and backing scope (never letting unstamped frontmatter weaken scope/quorum); and render the `/dev/tty` review-card `title` strictly from the verified SQLite `NodeRecord.title`. Unstamped `docs/adr/` drafts remain rejected (`EXIT 64`).
2. **Zero-Write Pre-PIN Foreign-Namespace BOLA, Shared-DB Collision Fix & `--json` Error Parity (`adr_review_cmd.rs`, `adr_review_import.rs`, `adr_review_commit.rs`):** Check foreign-namespace BOLA strictly read-only inside `read_ro_node_and_meta` using `compute_workspace_namespace_readonly` + `is_namespace_within_boundary(&ro_ns, &foreign.namespace)` (`0` `.git/cortex/ws_cap.token` writes; preserving `open_sqlite_readonly_wal_safe` `Tamper` -> `EXIT 78` and `SandboxRestricted|Unreadable` -> `EXIT 75`). Skip foreign-namespace BOLA whenever `backing_opt.is_some()` both pre-PIN and post-PIN (using namespace-scoped `get_node_by_namespace_and_uid` in `adr_review_commit.rs` when `backing_opt.is_some()`), avoiding false BOLA collisions across workspaces sharing `$CORTEX_HOME/cortex.sqlite`. Route BOTH `ensure_human_non_subagent_process` and `run_adr_review_verified` errors in `cmd_adr_review_inner` through `emit_cli_error(params.emit_json, code, None, &msg, true)`.
3. **Team `quorum >= 2` SQLite-Only Deprecation Staging (`adr_review_cmd.rs`, `adr_review_commit.rs`):** When `mode == ReviewMode::Deprecate`, `_genesis/maintainers.toml` is active, `!eligible_for_git_ledger`, and a valid eligible signer has `1 < effective_min_quorum` (zero active vetoes, satisfiable policy): forbid `--superseded-by` (`EXIT 78` pointing to `cortex approve --sign-key` + `cortex adr supersede`), confirm `/dev/tty` PIN + post-PIN TOCTOU + verify `--sign-key` matches `--signer`'s registered pubkey, stage a `PENDING` `HitlAction::Deprecate` row in `pending_hitl_mutations`, append `ADR_REVIEW_DEPRECATE_STAGED` to `audit_ledger`, and return `EXIT 0` with `status: "quorum_pending"`, `mutation_id`, and `required_quorum` for M-of-N `cortex approve <MUT_ID> --sign-key <KEY>`.
4. **`ADR-0004` Quorum-Floor Conjunction & Pre-PIN Validation for `--superseded-by` (`adr_review_cmd.rs`):** Validate `--superseded-by <BY_UID>` pre-PIN across both Git-ledger and SQLite-only targets (exists in namespace, non-foreign, active, `HUMAN_VERIFIED`/`CONSTITUTIONAL`, `Decision`/`Axiom` for `Decision` targets, acyclic `SUPERSEDES` graph) and enforce `old_floor.max(by_floor)` against `policy.lock.json` (plus strictest scope/quorum conjunction in team mode).

## Relationship to Prior ADRs / Amended Clauses

Narrow additive amendment only: YAML `supersedes` is omitted and all previously sealed ADRs stay byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0022`** (§1, §2) | Hides retired duplicates (`bootstrap`, `adr revoke`, `critic --synthesize-rule`) from `--help` while retaining `&["bootstrap"]` and `&["adr", "revoke"]` in `MUTATING_FORBIDDEN_CLI_PATHS` and omitting `--synthesize-rule` from `READ_ONLY_SAFE_SPECS`; enforces closed-set canonicalization across `PreToolUse` `recommended_human_command`, `mutating_cortex_hit` prose, and `fmt/json.rs`. | Recursive `Cli::command()` DFS parity lock, `!is_infer_subcommands_set()`, `!is_infer_long_args_set()`, zero Clap aliases, redirection/dynamic blocks, `ADR-0020` RO confinement, and fail-closed `EXIT 78` mutating blocks. |
| **`ADR-0006`** (§2) | Reclassifies hidden migration stubs (`Commands::Bootstrap`, `AdrSubcommand::Revoke`, `Commands::Critic` with `--synthesize-rule`) to `CommandInitPolicy::StatelessZeroDb` and aligns `commands/mod.rs` runtime gate assertions. | Triple-target neural runtime, three-tier capability guard enforcement, `EventsStore` audit boundary, and `#![forbid(unsafe_code)]` outside `crates/cortex-sys`. |
| **`ADR-20261222-9807F7`** (§3, §4) | Retires legacy `cortex adr revoke` in favor of `cortex adr review <UID> --deprecate` and closes the four §4 parity gaps on `cortex adr review`. | Signed `_cortex/adr_lifecycle.json` ledger `"1.0"`, `cortex-adr-lifecycle-v1` SSHSIG quorum, solo host pins, `CXSNAP37`, `H12` redaction, post-deprecation immutability, and zero-alias `MutatingForbidden` contract. |

## Alternatives Considered

1. **Silent Clap Aliases (`alias = "bootstrap"`, `alias = "revoke"`):** Rejected (`ADR-0022` §2.5) — breaks the zero-alias anti-bypass CI lock, masks conflicting `--oss-contributor` semantics between `bootstrap` and `init`, and leaves legacy names propagating indefinitely.
2. **Hard-Remove Retired Commands From Clap Immediately:** Rejected (`AX-004`) — gives upgrading humans opaque parse errors with zero flag-rename guidance (`--oss-contributor` -> `--graceful-hooks`) and risks dropping `"bootstrap"` from `MUTATING_FORBIDDEN_CLI_PATHS` / `cortex_args_look_mutating`. Hidden `StatelessZeroDb` stubs give instant zero-write guidance while keeping 100% `ADR-0022` `EXIT 78` parity.
3. **Retire or Bridge `cortex serve --detach/--replace/--stop` Into `cortex service start --detached`:** Rejected — retiring breaks macOS unsigned-rebuild TCC lineage under `~/Documents`/`~/Desktop`/`~/Downloads`, while bridging duplicates five runtime flags onto `ServiceSubcommand::Start` and blurs OS-managed vs. ad-hoc session isolation.

## Steelman Coverage

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: AX-001]` Weakening `PreToolUse` `EXIT 78`, leaking side effects, or spoofing `recommended_human_command`** | `&["bootstrap"]` and `&["adr", "revoke"]` stay in `MUTATING_FORBIDDEN_CLI_PATHS`; `--synthesize-rule` stays absent from `READ_ONLY_SAFE_SPECS`; `cortex_args_look_mutating` catches dynamic `$(...)`. All three stubs run `StatelessZeroDb` (`0` DB/model/disk I/O), execute `ensure_human_non_subagent_process` FIRST (`EXIT 78`), and exit `64` for verified humans. `fmt/json.rs` parses strictly via `rsplit_once("cannot invoke \`")` / `split_once("ancestry for \`")` through a closed allowlist, blocking `CORTEX_ORIGIN_TRACE_ID` and `Unverified` spoofing. |
| **`[2: AX-002]` Terminal spoofing, Clap flag confusion, or contradictory `PreToolUse` `reason` prose** | One closed-set canonicalizer backs `guard_core_denials.rs`, `governance_bypass_rules.rs` (`mutating_cortex_hit`), and `fmt/json.rs`, matching exact and `=`-prefixed `--synthesize-rule=` tokens without reflecting untrusted operands. Hint builders validate UIDs via `is_valid_adr_uid`, reject leading-`'-'` or control/bidi/invisible operands back to safe placeholders, format bare `--pin-bin`, single-quote bounded printable operands, and escape `stderr` via `escape_for_terminal_review`. |
| **`[3: AX-003]` Team `quorum >= 2` deadlock, `--superseded-by` floor bypass, untrusted `_cortex/decisions/` frontmatter, or BOLA side-effects** | §4 closes all four gaps: team `quorum >= 2` SQLite-only deprecation stages `PENDING` `HitlAction::Deprecate` (`quorum_pending`); `--superseded-by` enforces `old_floor.max(by_floor)` + pre-PIN validation; adopted unstamped `_cortex/decisions/` ADRs verify `_cortex/adr.lock` when present, reject forged unstamped `HUMAN_VERIFIED` files, and use strictest-union scope + SQLite `title`; pre-PIN BOLA is strictly zero-write (`compute_workspace_namespace_readonly` + `is_namespace_within_boundary`) and skips false collisions on workspace-backed ADRs. |
| **`[4: AX-004, AX-005]` Clap DFS drift, `commands/mod.rs` debug-assert panics, or Modularity v2 breaches** | Zero aliases/short flags/`allow_hyphen_values` preserve `ADR-0022` recursive DFS/anti-infer CI locks; `commands/mod.rs` aligns gate assertions for `Bootstrap` and conditional `Critic`; removing `"bootstrap"` from `SUBCOMMAND_HELP_GROUPS` preserves exact visible-help parity; retiring duplicate handlers reduces prod LOC within Modularity v2 limits. |
| **`[5: Precedents ADR-0018, ADR-0023, ADR-20261222-9807F7]` Preserving `init --target` parity and macOS TCC daemon ergonomics** | `cortex init --target <harness>` preserves `ADR-0018` profile inheritance, `--pin-bin`/`--no-pin-bin`, `--graceful-hooks`/`--no-graceful-hooks`, and `ADR-0023` local `--git-hooks`; `cortex serve --detach/--replace/--stop` stays intact alongside `cortex service`. |

## Consequences

- **One-way-door commitments:**
  1. `cortex bootstrap`, `cortex adr revoke`, and `cortex critic --synthesize-rule` retire into hidden (`hide = true`), zero-alias `StatelessZeroDb` migration stubs failing closed `EXIT 78` in agent shells (`PreToolUse` + binary quarantine) and exiting `64` (`CLI_COMMAND_RETIRED` + sanitized `recommended_human_command`) for verified humans with `0` SQLite/model/disk I/O.
  2. `guard_core_denials.rs`, `governance_bypass_rules.rs`, `fmt/json.rs` (hardened via closed-set allowlisting against `CORTEX_ORIGIN_TRACE_ID`/`Unverified` spoofing), `upgrade`, `quality_metrics`, `doctor`, `inbox`, and living docs/skills emit strictly canonical replacements.
  3. `cortex adr review` closes all four §4 parity gaps, and `cortex serve --detach/--replace/--stop` remains intact alongside `cortex service`.
- **Verification contract:** Permanent unit and integration tests verify:
  1. Recursive `Cli::command()` DFS parity, zero Clap aliases, `!infer_subcommands`, `!infer_long_args`, `SUBCOMMAND_HELP_GROUPS` visible parity (excluding `"bootstrap"`, keeping all 11 niche commands and `serve`/`service`), and `StatelessZeroDb` + `commands/mod.rs` gate parity on all three retired stubs.
  2. `PreToolUse` `EXIT 78` (`guard.shell.governance-bypass`) blocking across shell, wrapped, inline-script, dynamic, and `--help` invocations of `bootstrap`, `adr revoke`, and `critic --synthesize-rule` (incl. `--synthesize-rule=b.json`), with canonicalized `recommended_human_command` and `reason` prose.
  3. Binary stub behavior: `EXIT 78` under `CORTEX_ORIGIN_TRACE_ID` (incl. spoofing payloads containing `"cannot invoke \`cortex approve\`"`) and `Unverified` ancestry; `EXIT 64` (`CLI_COMMAND_RETIRED`, `retired_command`, sanitized `recommended_human_command`) for verified humans (text + `--json`); control/bidi/leading-hyphen sanitization; bare `--pin-bin`; and `0` files/DBs created.
  4. `cortex adr review --deprecate` parity across solo, team `quorum >= 2` SQLite-only `PENDING` staging (`quorum_pending`), team M-of-N SSHSIG Git-ledger deprecation, `--superseded-by` `old_floor.max(by_floor)` conjunction, lock-verified adopted `_cortex/decisions/` ADRs (rejecting forged unstamped `HUMAN_VERIFIED` or tampered `_cortex/adr.lock`), zero-write pre-PIN foreign-namespace BOLA (`EXIT 78`) without shared-DB false collisions, and `--json` error envelopes, plus migrated integration suites.
