---
uid: ADR-0021
title: Workspace-default local reversible Git writes with opt-in PolicyControls v1.3 lock
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-06
review_horizon_days: 180
path_globs:
  - crates/cortex-core/src/policy_ratchet/controls.rs
  - crates/cortex-core/src/policy_ratchet/lockfile.rs
  - crates/cortex-cli/src/harnesses/guard_core.rs
  - crates/cortex-cli/src/harnesses/patch_shell_scan/git_local.rs
  - crates/cortex-cli/src/harnesses/patch_shell_scan/git_local_inline.rs
  - crates/cortex-cli/src/commands/policy_cmd.rs
  - crates/cortex-cli/src/commands/policy_cmd_ops.rs
  - crates/cortex-cli/src/commands/init_cmd.rs
  - crates/cortex-cli/src/upgrade/policy_reseal.rs
  - crates/cortex-cli/src/ci_check/policy_lock.rs
risk_tags:
  - security
  - governance
  - policy_lock
  - one_way_door
cortex_stamp: fbfa079a1ac16b26a1bf0d8da9bfcc6ee3c48d8da4ec86db038f48ffcd1e4c2b
stamped_blake3: fbfa079a1ac16b26a1bf0d8da9bfcc6ee3c48d8da4ec86db038f48ffcd1e4c2b
stamped_at: 2026-12-06T10:39:59.837082000Z
cortex_bound_blake3: 943eb3d3c794d78a87fb8a05db77fc6971654970984d4d43f3cd221077a2b640
---

# ADR-0021: Workspace-Default Local Reversible Git Writes With Opt-In `PolicyControls` v1.3 Lock

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` Git-action governance contract (`0` SQLite schema migrations — `CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5` unchanged; additive N-1-safe `policy.lock.json` `schema_version = "1.3"` field `git_local_write_policy` preserving byte-identical `"1.1"` and `"1.2"` canonical hashing and legacy strict semantics): moves strictly bounded local reversible Git writes (`add` on Normal Workspace paths, `commit`, `branch`, flag-free `switch -c` / `switch --create`, `stash`) into Normal Workspace allowed-by-default posture when unlocked or configured as `"workspace_allowed"`, while preserving all destructive, remote, `.git`-internal, and Tier-1 staging blocks and providing an explicit opt-in monotonic `"grant_required"` lock in `PolicyControls` v1.3. Delegation boundaries are governed in **`ADR-0019`**; path tiers are governed in **`ADR-0020`**; shell governance CLI subcommands are governed in **`ADR-0022`**. Sealed `ADR-0001`..`ADR-0018` stay strictly byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `distributed-sre` active, anchored to `ADR-0010`, `ADR-0011`, `ADR-0018`); every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

Under `ADR-0002` and `ADR-0011`, every local Git write (`git add`, `git commit`, `git branch`, flag-free `git switch -c <branch>`, `git stash`) required an explicit human `/dev/tty` `cortex grant approve` grant even inside unlocked solo and developer workspaces. In daily engineering workflows, requiring out-of-band `/dev/tty` grant approval simply to stage a Normal Workspace source file, cut a feature branch, stash work-in-progress, or create a local commit interrupts developer flow without protecting against remote exfiltration or history destruction — while teams that genuinely want agent commits gated can opt into a locked policy explicitly.

Moving strictly bounded local reversible Git writes into Normal Workspace allowed-by-default posture while keeping destructive, remote, hook-mutating, and Tier-1-staging Git operations unconditionally guarded aligns default ergonomics with workspace-first sovereignty without weakening strict enterprise policies.

## Decision

### 1. Bounded Local Reversible Git Writes Allowed by Default (`git_local.rs`, `git_local_inline.rs` & `guard_core.rs`)

Define the strictly bounded set of **Local Reversible Git Writes** (`GitLocalAction` from `ADR-0002` + `ADR-0011`), hardening `git_local.rs` and `git_local_inline.rs` against flag-swallowing, magic-pathspec, indirect-file, stash-wipe, and out-of-workspace `cd` exploits:

1. **`git add` (Normal Workspace Targets Only):** Staging Normal Workspace paths (and explicitly granted Tier-2A paths when a valid grant exists). Unconditionally reject Git magic pathspecs (`:/*`, `:(*`) and indirect pathspec files (`--pathspec-from-file`, `--pathspec-from-file=*`, `--pathspec-file-nul`). Staging any Tier-1 path, Tier-2B secret, or ungranted Tier-2A path remains **strictly denied** — including implicit wildcard sweeps (`git add -A`, `git add .`, `git add -u`) or directory operands, enforced via a bounded fail-closed `git status --porcelain=v1 -z -uall` check verifying zero dirty/untracked Tier-1, Tier-2B, or ungranted Tier-2A files would be staged.
2. **`git commit` (Clean Index, No File/Editor Exfil, No History Rewrite & No Hook Bypass):** Creating a local commit via `-m`/`--message` or `--allow-empty-message` over already-permitted staged files, strictly rejecting `--no-verify` / `-n`, `--amend` / `--fixup` / `--squash`, `-F` / `--file`, `-t` / `--template`, `-e` / `--edit`, `-c` / `--reedit-message`, `-C` / `--reuse-message`, `--interactive`, `--patch` / `-p`, `--pathspec-from-file*`, Git magic pathspecs, and global `-c` / `--config` overrides. Enforce a bounded fail-closed `git diff --cached --name-only -z` check so commits fail closed whenever any Tier-1, Tier-2B, or ungranted Tier-2A path is staged; auto-staging commits (`git commit -a` / `--all`) and explicit pathspec/directory commits MUST additionally enforce the dirty-protected-file worktree check.
3. **`git branch` (Non-Destructive Create/List Only):** Listing or creating local branches. Tighten `git_local.rs` so destructive or branch-renaming/deleting flags (`-D`, `-d`, `--delete`, `-f`, `--force`, `-M`, `-m`, `--move`, `-C`, `-c`, `--copy`) are excluded from `"workspace_allowed"` autonomy (preserving unconditional blocks on `-D`, `-M`, `-C`, `-f`).
4. **`git switch -c <branch>` / `git switch --create <branch>` (`ADR-0011` Flag-Free Contract Preserved):** Creating a single new branch at current `HEAD` with one valid branch name, preserving `ADR-0011`'s exact rejection of `--force`, `-C`, `--orphan`, `--discard-changes`, `--track`, chained `-c`, global `-c`/`--git-dir`/`--work-tree` overrides, and switching onto existing branches (`git switch <existing>` / `git checkout -b` remain non-allowed so `HEAD` OID never silently drifts underneath `Stop`-gate diff baselines).
5. **`git stash` (Explicit Sub-Action Allowlist — `list`/`show`/`push`/`save` Only):** Replace wildcard catch-all matching in `git_local.rs` with an **explicit sub-action allowlist**: read-only `list` and `show`, and write `push`, `save`, or bare `stash` ONLY. Unconditionally block `drop`, `pop`, `apply`, `clear`, `branch`, `store`, `create`, `-a` / `--all` (which deletes gitignored `.env*`, private keys, and `*.cortex-merge` sidecars from the working tree), `-u` / `--include-untracked`, `-p` / `--patch`, `--pathspec-from-file*`, and Git magic pathspecs; fail closed whenever any dirty tracked Tier-1 or ungranted Tier-2A file exists unless explicit Normal Workspace pathspecs follow `--`.
6. **Parser & Cross-ADR Confinement Hardening (`git_local.rs` & `git_local_inline.rs`):**
   - **Optional-Value Flag Protection:** Optional-value Git flags (`commit -u`/`--untracked-files`, `branch --merged`/`--no-merged`/`--contains`/`--no-contains`/`--points-at`/`--abbrev`) MUST NEVER consume a subsequent `-*` token via `expect_val` (accept `=` form only or break `expect_val` on any `-*` token), preventing flag-swallowing bypasses such as `git commit -u --no-verify` or `git branch --merged -D main`.
   - **Workspace `cwd` Confinement (`ADR-0020` `hands_off` Compatibility):** Thread `ShellCwdState` (`cd`/`pushd`/`env -C`/`args.cwd`) into `evaluate_git_local_write_command` so mutating `git` fails closed whenever effective `cwd` is outside `ws_root` or tainted (blocking `cd ~/other_repo && git commit` even when `external_host_policy = "hands_off"`).
   - **Full Inline Token Scanning:** Remove the 24-token truncation cap in `git_local_inline.rs` so padded dummy flags cannot push `--output` or `--ext-diff` past inspection.

When `git_local_write_policy` resolves to `"workspace_allowed"`, these strictly hardened §1 actions succeed without requiring a `cortex grant approve` token.

### 2. Unconditionally Guarded Git Operations & Env-Var RCE Defenses (Always Protected Regardless of Posture)

Every high-blast-radius, irreversible, remote, editor/pager RCE, or governance-tampering Git operation remains strictly blocked outside Normal Workspace autonomy:

- **Remote & Network-Boundary Git Operations:** `git push`, `git remote add|set-url|remove`, `git fetch --force`, `git pull` (mutating working tree/HEAD), `git submodule` mutations.
- **History-Destructive & Working-Tree-Wiping Operations:** `git reset --hard`, `git clean`, `git rebase`, `git cherry-pick`, `git filter-branch`, `git filter-repo`, `git reflog expire`, `git gc --prune=now`, `git branch -D`, `git tag -d`, `git checkout -- <path>`, `git restore` targeting protected paths, `git worktree`, `git notes`, `git apply`, `git am`, `git merge`.
- **`.git` Internals, Hook Tampering & Env-Var RCE:** Any direct write to `.git/hooks/*`, `.git/config`, `.git/info/**`, `git config` mutations (such as `core.hooksPath`, `core.fsmonitor`, `core.sshCommand`), `--no-verify` / `-c core.hooksPath=...`, `-p`/`--paginate`, `--textconv`, or dangerous Git execution/config environment variables (`GIT_EDITOR`, `GIT_SEQUENCE_EDITOR`, `GIT_PAGER`, `PAGER`, `EDITOR`, `VISUAL`, `GIT_ATTR_SOURCE`, `GIT_DISCOVERY_ACROSS_FILESYSTEM`, `GIT_CEILING_DIRECTORIES`, `GIT_CONFIG_*`) remain **Tier-1 Non-Grantable (`EXIT 78`)**.
- **Tampered `policy.lock.json` (`ADR-0011` §3):** Whenever `policy.lock.json` fails cryptographic verification, ALL mutating Git writes fail closed with `guard.policy.lock-tampered`.

### 3. Additive `policy.lock.json` `schema_version = "1.3"` Control (`git_local_write_policy`)

Add an opt-in monotonic control to `PolicyControls` (`crates/cortex-core/src/policy_ratchet/controls.rs` & `lockfile.rs`):

- **Control Field:** `git_local_write_policy: Option<GitLocalWritePolicy>` with canonical lowercase values:
  - `"workspace_allowed"` *(default when no `policy.lock.json` exists, in `PolicyControls::minimal_solo_baseline`, and serialized explicitly as `Some("workspace_allowed")` in `Balanced` / `Startup` v1.3 templates)* — permits strictly bounded §1 local reversible Git writes without a grant.
  - `"grant_required"` *(default for `Strict` template and fail-closed resolution for absent `None` in legacy `"1.1"`/`"1.2"` lockfiles)* — requires an explicit `/dev/tty` `GitLocalWrite` scoped grant (`ADR-0002` + `ADR-0011`), matching prior behavior.
- **N-1 Compatibility, Fail-Closed `None` Semantics & Monotonic Ratchet:**
  1. Freeze `CanonicalPolicyControlsV1_2` and retain `POLICY_LOCK_V1_2_SCHEMA_VERSION = "1.2"` across `lockfile.rs`, `upgrade/backup.rs`, `UpgradePolicyLockState`, `ci_check/policy_lock.rs`, and `doctor/mod.rs` (`DOC-13`) so existing `"1.1"` and `"1.2"` lockfiles verify byte-identically.
  2. Mandate `effective_git_local_write_policy()` where **`None` ALWAYS resolves fail-closed to `"grant_required"`** across runtime evaluation, `merge_policy_ratchet`, `collect_ratchet_downgrades`, and `parent_controls_floor` — and during `upgrade` Step 4b or `cortex policy reseal` from `"1.0"`/`"1.1"`/`"1.2"` to `"1.3"`, explicitly materialize absent fields as `Some("grant_required")` in both `effective_controls` and `parent_controls_floor`.
  3. Include `"git_local_write_policy"` in `V1_3_SMUGGLE_KEYS`, rejecting it across **`root`, `effective_controls`, AND `parent_controls_floor`** inside raw `"1.0"`, `"1.1"`, or `"1.2"` JSON payloads (`EXIT 78`).
  4. Enforce monotonic ratchet ordering (`workspace_allowed < grant_required`) against `parent_controls_floor`: tightening is always permitted; relaxing from `"grant_required"` to `"workspace_allowed"` requires human `/dev/tty` 4-digit PIN via `cortex policy git-local-write <workspace-allowed|grant-required>` (and optional `cortex init --git-local-write <MODE>`) and fails closed if disallowed by `parent_controls_floor`. Return `git_local_write_policy` from `load_verified_repo_path_policy_fast` alongside `RepoPathPolicy` (`< 0.2 ms`).

## Relationship to Prior ADRs / Amended Clauses

Narrow amendment only: YAML `supersedes` is omitted and sealed `ADR-0001`..`ADR-0018` stay strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0002`** (§2) | Moves bounded `GitLocalAction` (`add`, `commit`, `branch`, `switch -c`, `stash`) from default Tier-2A grant-required into Normal Workspace allowed-by-default (`git_local_write_policy = "workspace_allowed"`) while retaining `"grant_required"` as an opt-in lock. | `GitLocalWrite` grant capability type, TTL/session grant store, subagent zero-grant-consumption invariant, Tier-1 non-grantable `.git/hooks/*` and `git config` protection. |
| **`ADR-0011`** (§1, §3, §4) | Adds `git_local_write_policy` to additive `PolicyControls` v1.3 alongside `ADR-0020`'s `external_host_policy`, preserving `"1.1"`/`"1.2"` canonical hashing and strict legacy fallback. | Exact flag-free `git switch -c <branch>` grammar and unsafe-flag rejections (`--force`, `-C`, `--orphan`, `--discard-changes`, `--track`, chained `-c`, global overrides), `parent_controls_floor` 2-step monotonicity, `/dev/tty` 4-digit PIN on weakening. |
| **`ADR-0010`** (§2, §4) | Preserves `Stop` Step 1 `--no-renames` tamper detection and `HEAD` OID baseline stability (no silent `git switch <existing>` or `git checkout -b`). | Universal path SSOT, Protected-Ancestor Guard, `*.cortex-merge` detection, template byte budgets. |
| **`ADR-0018`** (§3) | Preserves Category A non-customizable `.git/hooks/*` protections and strict rejection of `--no-verify` / `core.hooksPath` overrides on `git commit`. | `managed.lock.json` `manifest_schema: 1`, Category A/B/C boundaries, verified offline 3-way merge bases, raw-JSON executable-key anti-smuggling. |

## Alternatives Considered

1. **Keep All Local Git Writes Requiring `/dev/tty` Grants by Default:** Rejected — creates constant friction on routine developer workflows (`git add`, `git commit`, `git switch -c`, `git stash`) even in unlocked solo workspaces, while teams requiring commit gating can explicitly enable `"grant_required"` in `policy.lock.json`.
2. **Allow All `git` Commands Inside Workspace Including `git push`, `git reset --hard`, and `git checkout`:** Rejected (`AX-001`, `ADR-0011`) — remote pushes, history rewrites, working-tree wipes, and arbitrary `HEAD` switches carry irreversible external or baseline-tampering blast radius and must stay guarded.
3. **Allow `git add .` Unconditionally Without Checking Dirty Tier-1/Tier-2B Files:** Rejected (`ADR-0002`, `ADR-0010`) — staging a modified `.env` or tampered `_genesis/constitution.yaml` via wildcard `git add` would let secrets or unapproved policy edits enter commits silently; wildcard staging must fail closed whenever protected files are dirty or untracked.

## Steelman Coverage

Counter-thesis (`ADR-0011`, `ADR-0018`) and all six live blind spots (`cortex_steelman_challenge`, `one_way_door`, `distributed-sre` active):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` `ADR-0011` & `ADR-0018` contract preservation** | Every normative guard in `ADR-0011` (flag-free `git switch -c`, rejected unsafe/global flags, `HEAD` OID baseline invariance, monotonic `parent_controls_floor`, `/dev/tty` PIN on weakening) and `ADR-0018` (`.git/hooks/*` immutability, zero `--no-verify` bypass, raw-JSON anti-smuggling) remains strictly enforced; legacy `"1.1"`/`"1.2"` locked repos keep `"grant_required"` automatically. |
| **`[1: Active Record Alignment (ADR-0011)]` Preserving `git switch -c` & ratchet invariants** | Flag-free `git switch -c <branch>` keeps the exact single-branch, zero-unsafe-flag parser (`ADR-0011` §4); `git switch <existing>` and `git checkout -b` remain disallowed so `HEAD` OID never drifts silently. `git_local_write_policy` enforces strict monotonic rank (`workspace_allowed < grant_required`) under `parent_controls_floor`. |
| **`[2: Precedent Boundary (ADR-0018)]` Compatibility with `managed.lock.json` & raw-JSON anti-smuggling** | `ADR-0018`'s `manifest_schema: 1`, `ManagedMode`, Category A/B/C validators, and `.git/hooks/*` immutability are untouched; `git commit` unconditionally blocks `--no-verify`/`-n` and `-c core.hooksPath=...` so managed pre-commit hooks cannot be skipped, and `V1_3_SMUGGLE_KEYS` mirrors `ADR-0011`/`ADR-0018`'s raw-JSON anti-smuggling discipline. |
| **`[3: Secondary Precedent (ADR-0010)]` Template & Stop-gate parity** | Rule templates and `cortex-workflow/SKILL.md` updates stay within `ADR-0010`'s `<= 2300` / `<= 2400` byte budgets and `historical_template_hashes.json` archive discipline; `Stop` Step 1 `--no-renames` tamper checks and `*.cortex-merge` detection remain unchanged. |
| **`[distributed-sre #1]` Downstream stalls at p99 / latency SLA** | `evaluate_git_local_write_command` operates synchronously in-memory on parsed command tokens (plus bounded status check only when wildcard `git add` requires dirty-protected verification), preserving `< 15 ms` `PreToolUse` latency with zero network calls. |
| **`[distributed-sre #2]` N-1 rolling deploy safety** | `0` SQLite schema migrations (`3.5.0-FINAL`); frozen `CanonicalPolicyControlsV1` / `CanonicalPolicyControlsV1_2` preserve byte-identical `"1.1"` and `"1.2"` verification; `"1.3"` is purely additive. |
| **`[distributed-sre #3]` Retry idempotency** | Stateless `PreToolUse` classification over `(parsed_git_cmd, policy_lock)` is pure and deterministic; repeated checks yield identical decisions. |

## Consequences

- **One-way-door commitments:** Strictly bounded local reversible Git writes (`add` on Normal Workspace paths, `commit` without `--no-verify`, non-destructive `branch`, flag-free `switch -c`, non-destructive `stash`) are permitted by default when no `policy.lock.json` locks them, while remote, destructive, `.git`-internal, and Tier-1-staging Git operations remain strictly blocked and `"grant_required"` remains available via monotonic `PolicyControls` v1.3 (`git_local_write_policy`).
- **Trade-off accepted:** In unlocked workspaces (`workspace_allowed`), an agent can create local commits and local feature branches without prompting the human for a `/dev/tty` grant (all local commits remain reversible via local Git and cannot be pushed remotely or bypass managed hooks); repositories wanting pre-commit human approval gates enable `git_local_write_policy: "grant_required"` (or use `Strict` template / legacy `"1.1"`/`"1.2"` lockfiles).
- **Verification contract:** Add unit and integration tests covering (a) allowed bounded `git add`/`commit -m`/`branch`/`switch -c`/`stash push|list|show` in default unlocked and v1.3 `"workspace_allowed"` repos, (b) unconditional denial of `git push`, `reset --hard`, `clean`, `branch -D/-d/-m/-c`, `commit --no-verify/--amend/-F/-t/-e/-p`, `git commit -u --no-verify` and `git branch --merged -D main` (optional-value `expect_val` exploit regressions), `--pathspec-from-file*`, Git magic pathspecs (`:/`, `:(top)`), `stash drop/pop/apply/branch/store/create/-a/-u`, `GIT_PAGER`/`GIT_EDITOR`/`--textconv`, `cd ~/other_repo && git commit` (out-of-workspace `ShellCwdState`), `> 24`-flag inline git commands, and `git add`/`commit -a` over dirty or staged Tier-1/Tier-2B paths, (c) preserved `"grant_required"` enforcement on legacy `"1.1"`/`"1.2"` lockfiles and `Strict` v1.3 lockfiles, and (d) monotonic `parent_controls_floor`, `minimal_solo_baseline`, reseal materialization, and `V1_3_SMUGGLE_KEYS` across `root`/`effective_controls`/`parent_controls_floor`.
