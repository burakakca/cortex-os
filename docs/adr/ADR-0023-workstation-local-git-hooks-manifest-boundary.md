---
uid: ADR-0023
title: Workstation-local Git hooks outside Git-tracked managed.lock.json with legacy migration and worktree safety
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-06
review_horizon_days: 180
path_globs:
  - crates/cortex-cli/src/bootstrap.rs
  - crates/cortex-cli/src/harnesses/git_hooks.rs
  - crates/cortex-cli/src/upgrade/adopt.rs
  - crates/cortex-cli/src/upgrade/catalog.rs
  - crates/cortex-cli/src/upgrade/drift.rs
  - crates/cortex-cli/src/upgrade/manifest.rs
  - crates/cortex-cli/src/upgrade/manifest_io.rs
  - crates/cortex-cli/src/upgrade/planner.rs
  - crates/cortex-cli/src/upgrade/stage.rs
  - crates/cortex-cli/tests/v314_adr0018_upgrade_lifecycle.rs
risk_tags:
  - security
  - governance
  - upgrade
  - git-hooks
  - one_way_door
cortex_stamp: 1231110f87a2494880b0966f76c802a04fcf96b1408859ee76ac729f8b56c8f0
stamped_blake3: 1231110f87a2494880b0966f76c802a04fcf96b1408859ee76ac729f8b56c8f0
stamped_at: 2026-12-06T16:56:56.482849000Z
cortex_bound_blake3: 9dcf3f1796572ee3e926d64a0896edfbc65d245f11db2ed8293441e943ab94e3
---

# ADR-0023: Workstation-Local Git Hooks Outside Git-Tracked `managed.lock.json` With Legacy Migration and Worktree Safety

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` managed-manifest ownership amendment (`0` SQLite schema migrations — `CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5` unchanged; `manifest_schema: 1` and `prefs_schema: 1` preserved with zero breaking field changes): excludes untracked, workstation-local Git hooks (`.git/hooks/pre-commit`, `.git/hooks/pre-push`) from Git-tracked `.cortex/managed.lock.json`, reconciles locally installed managed hooks independently via their on-disk `# CORTEX-OS MANAGED HOOK` marker, provides N-1-safe migration for legacy manifests that already recorded `.git/hooks/*` entries, and resolves linked `git worktree` hook directories safely without following symlinks. Sealed `ADR-0001`..`ADR-0022` stay strictly byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, anchored to `ADR-0018`, `ADR-0005`, `DEC-49AF277CBD37`, and `distributed-sre` reliability invariants); every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

Git never tracks or checks out files inside `.git/hooks/`. Under `ADR-0001` §1 and `ADR-0018` §3, `cortex bootstrap --git-hooks` and `cortex upgrade --adopt` recorded `.git/hooks/pre-commit` and `.git/hooks/pre-push` inside the Git-tracked repository manifest `.cortex/managed.lock.json`.

Recording workstation-local files inside a repository-tracked lockfile produces the exact same cross-machine contradiction that `ADR-0018` §2 eliminated for `--pin-bin`:

1. **Immediate Tier-1 `Stop` failure on clean repos:** Running `cortex bootstrap --git-hooks` on an already-bootstrapped repository mutates tracked `.cortex/managed.lock.json`; until committed, every agent turn fails the `Stop` gate with `[POLICY_TAMPER_DETECTED] .cortex/managed.lock.json`.
2. **Permanent `(missing)` drift on fresh clones, teammates, and CI runners:** Once `.git/hooks/*` entries are committed in `.cortex/managed.lock.json`, every fresh clone, teammate checkout, and CI checkout running `cortex doctor` (`DOC-10`) lacks `.git/hooks/pre-commit` and `.git/hooks/pre-push` on disk, permanently flagging false `(missing)` template drift.
3. **Linked `git worktree` breakage:** In linked worktrees, `<workspace>/.git` is a regular file containing `gitdir: <path>` rather than a directory, so naive `<workspace>/.git/hooks/*` joins fail directory verification instead of locating the repository's hooks directory safely.

Meanwhile, the upgrade catalog already detects locally installed CORTEX-managed hooks directly on disk via the `# CORTEX-OS MANAGED HOOK` header marker without relying on `.cortex/managed.lock.json` membership.

## Decision

### 1. Exclude `.git/hooks/*` From Git-Tracked `.cortex/managed.lock.json`

1. **Never record `.git/hooks/*` in `.cortex/managed.lock.json`:** `bootstrap`, `upgrade --adopt`, and `upgrade` manifest staging MUST omit `.git/hooks/pre-commit`, `.git/hooks/pre-push`, and any `.git/hooks/*` path from `.cortex/managed.lock.json` (`entries`). Running `cortex bootstrap --git-hooks` on an already-bootstrapped repository MUST leave `.cortex/managed.lock.json` untouched so `git status` remains clean.
2. **Preserve `manifest_schema: 1` and `prefs_schema: 1`:** Do not bump `manifest_schema` or `prefs_schema` and do not require tracking hook hashes in `$CORTEX_HOME/upgrades/<ws_stem>/local_prefs.json`; on-disk `# CORTEX-OS MANAGED HOOK` markers remain the single source of truth for whether a workstation opted into managed Git hooks.
3. **Retain Tier-1 & Category A Defense-in-Depth:** `.git/hooks/*` remains strictly non-grantable Tier-1 (`ADR-0002` / `ADR-0020`) in `PreToolUse` and `Stop`, and remains explicitly classified as Category A (`--accept-local` and `--accept-merged` unconditionally forbidden, `EXIT 78`) in `ManagedLockManifest::validate()` and upgrade validators whenever legacy manifests still contain `.git/hooks/*` entries.

### 2. Marker-Driven Local Git Hook Lifecycle During `cortex upgrade`

1. **Automatic upgrade of locally installed managed hooks:** When a local hook file exists and contains `# CORTEX-OS MANAGED HOOK` (verified via `O_NOFOLLOW | O_NONBLOCK`, regular file, size-bounded), `cortex upgrade` continues to detect drift against the embedded canonical hook template (`pre-commit`, `pre-push`) and upgrades it atomically without mutating `.cortex/managed.lock.json`.
2. **Foreign custom hook protection:** When a local hook file exists *without* `# CORTEX-OS MANAGED HOOK`, `cortex upgrade` and `cortex bootstrap --git-hooks` MUST continue refusing to overwrite it unless the human operator explicitly passes `--force-git-hooks` in `/dev/tty`.
3. **Opt-in absence stays clean:** When a workstation, fresh clone, or CI runner has no `.git/hooks/pre-commit` or `.git/hooks/pre-push` installed on disk, `cortex doctor` (`DOC-10`) and `cortex upgrade` treat their absence as clean (zero missing-file drift, zero unsolicited hook installation).

### 3. N-1-Safe Legacy Manifest Compatibility & Migration

Repositories bootstrapped by prior releases (`<= v3.15.0`) already have committed `.cortex/managed.lock.json` files containing `.git/hooks/pre-commit` and `.git/hooks/pre-push` entries:

1. **Read-only tolerance (`DOC-10` & `drift`):** When inspecting a legacy `.cortex/managed.lock.json` that still lists `.git/hooks/*` entries:
   - Missing on-disk `.git/hooks/*` files MUST NOT be reported as `(missing)` drift (avoiding false `DOC-10` warnings on fresh clones and CI runners before the repository next runs `cortex upgrade`).
   - Present on-disk managed hooks (`# CORTEX-OS MANAGED HOOK`) whose digest differs from the current canonical template continue to surface local hook drift normally; symlinked or tampered `.git/hooks/*` targets continue to fail closed (`POLICY_TAMPER_DETECTED`, `EXIT 78`).
   - Any legacy manifest containing `customization` metadata on a `.git/hooks/*` entry continues to be rejected fail-closed by `ManagedLockManifest::validate()` (`EXIT 78`).
2. **Idempotent pruning on `cortex upgrade`:** Running `cortex upgrade` on a workspace whose `.cortex/managed.lock.json` contains legacy `.git/hooks/*` entries cleanly prunes those entries when writing the updated manifest while preserving all other tracked entries, `bootstrap_profile`, and Category B/C `customization` metadata. Re-running `cortex upgrade` after partial failure or crash is strictly idempotent.

### 4. Symlink-Free Linked `git worktree` Hooks Directory Resolution

1. Resolve the effective hooks directory for `.git/hooks/*` installation and upgrade safely without following symlinks:
   - In a standard repository where `<workspace>/.git` is a real directory (`lstat` non-symlink), target `<workspace>/.git/hooks`.
   - In a linked worktree where `<workspace>/.git` is a regular non-symlink file starting with `gitdir:`, parse the referenced worktree gitdir and optional `commondir` strictly via regular-file `O_NOFOLLOW | O_NONBLOCK` reads, reject path traversal / symlinked `hooks` directories fail-closed (`EXIT 78`), and resolve the repository common `hooks` directory safely.
   - Never honor arbitrary untrusted `core.hooksPath` values pointing outside verified repository directories during automated writes.

## Relationship to Prior ADRs / Amended Clauses

Narrow amendment only: YAML `supersedes` is omitted and sealed `ADR-0001`..`ADR-0022` stay strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0001`** (§1) | Narrows `.cortex/managed.lock.json` membership strictly to Git-trackable workspace templates; excludes untracked host-local `.git/hooks/*` files from `entries` while keeping marker-driven local hook upgrades. | `manifest_schema: 1`, atomic temp-file + `rename` writes, offline zero-network upgrades, historical SHA-256 catalog, and `--adopt` / `--check` semantics for all tracked templates. |
| **`ADR-0018`** (Scope, §1, §2, §3) | Removes `.git/hooks/pre-commit` and `.git/hooks/pre-push` from Git-tracked `.cortex/managed.lock.json` entries (extending §2's workstation-locality principle to Git hooks), adds legacy-manifest `(missing)` tolerance and idempotent pruning on `cortex upgrade`, and clarifies marker-driven local upgrades. | `manifest_schema: 1` `bootstrap_profile` & `customization` persistence, `prefs_schema: 1` `local_prefs.json` for `--pin-bin`, Category A/B/C validators (retaining `.git/hooks/*` as Category A defense-in-depth on legacy manifests), offline 3-way merge base integrity, and conditional DB backup. |
| **`ADR-0002` / `ADR-0005` / `ADR-0020`** | Preserved with zero weakening: `.git/hooks/*` remains Tier-1 write-denied to agents, `O_NOFOLLOW | O_NONBLOCK` applies to all hook reads/writes, and zero SQLite schema or `policy.lock.json` changes are introduced. | Full 4-Tier path policy, symlink containment, `AuditLedgerStore`, and human `/dev/tty` boundaries. |

## Alternatives Considered

1. **Track `.git/hooks/*` Hashes Inside `$CORTEX_HOME/upgrades/<ws_stem>/local_prefs.json`:** Rejected — duplicates state that the `# CORTEX-OS MANAGED HOOK` on-disk marker and live SHA-256 comparison against the embedded template already provide deterministically, adds stale cross-workstation state cleanup edge cases, and requires extending `local_prefs.json` unnecessarily.
2. **Keep `.git/hooks/*` in `.cortex/managed.lock.json` and Suppress Only `(missing)` in `DOC-10`:** Rejected — leaves `cortex bootstrap --git-hooks` mutating tracked `.cortex/managed.lock.json` on clean repos (causing immediate Tier-1 `Stop` blocks and noisy Git diffs whenever a developer opts into local Git hooks) and still couples team Git history to individual workstation hook choices.
3. **Replace `.git/hooks/*` With a Tracked Directory via `git config core.hooksPath`:** Rejected — mutating repository Git config (`core.hooksPath`) breaks developers using Husky, Lefthook, pre-commit, or custom local hooks and expands the mutating surface beyond CORTEX's opt-in `--git-hooks` boundary.

## Steelman Coverage

Counter-thesis (`ADR-0018`, `ADR-0005`, `DEC-49AF277CBD37`) and all live blind spots (`cortex_steelman_challenge`, `one_way_door`):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: Active Record Alignment (ADR-0018)]`** | Every normative `ADR-0018` invariant remains intact: `manifest_schema: 1`, `bootstrap_profile`, `customization`, Category A/B/C validators, offline 3-way merge bases, and conditional DB backup are untouched. Excluding untracked `.git/hooks/*` from `.cortex/managed.lock.json` completes `ADR-0018` §2's workstation-locality principle (matching `--pin-bin`) while retaining Category A `--accept-local`/`--accept-merged` denial on legacy manifests and preserving marker-based local hook upgrades. |
| **`[2: Precedent Boundary (ADR-0005)]`** | Zero SQLite schema, `CommandInitPolicy`, `md_sync`, or peer-ancestry coupling: hook installation and upgrade remain strictly `/dev/tty` human lifecycle operations (`bootstrap` / `upgrade`), and agent `PreToolUse`/`Stop` guards keep `.git/hooks/*` strictly Tier-1 write-denied with `O_NOFOLLOW` verification. |
| **`[3: Revoked Precedent (DEC-49AF277CBD37)]`** | Eliminates drift between documented lifecycle contracts and runtime enforcement: fresh clones, CI runners, and local workstations agree deterministically on `.cortex/managed.lock.json` state, and every enforcement plane (`drift`, `DOC-10`, `planner`, `stage`, `catalog`, `manifest_io`) shares one single helper predicate (`is_workstation_local_git_hook_path`). |
| **`[distributed-sre]` Bounded latency / stalls** | Hook discovery, marker inspection, and `gitdir`/`commondir` parsing execute strictly locally with bounded regular-file `O_NOFOLLOW | O_NONBLOCK` reads (no network calls, no external `git` subprocess spawns required on the `DOC-10` hot path, preserving `DOC-12` zero-write / bounded-time guarantees). |
| **`[distributed-sre]` N-1 rolling upgrade safety** | Zero schema bump (`manifest_schema: 1`, `prefs_schema: 1`): older committed manifests containing `.git/hooks/*` load cleanly without false `(missing)` drift, and `cortex upgrade` prunes legacy hook keys atomically via temp-file + `rename` with zero exclusive DB locks or destructive in-place mutations. |
| **`[distributed-sre]` Crash / retry idempotency** | Updating locally installed hooks and pruning legacy `.git/hooks/*` entries from `.cortex/managed.lock.json` are both idempotent atomic-rename operations; re-running `cortex upgrade` or `cortex bootstrap --git-hooks` after an interrupted write converges to the exact same final state without clobbering foreign hooks or Category B/C customizations. |

## Consequences

- **One-way-door commitments:** `.cortex/managed.lock.json` tracks exclusively Git-trackable workspace templates; `.git/hooks/*` files are permanently workstation-local and upgraded via on-disk `# CORTEX-OS MANAGED HOOK` marker detection. Legacy manifests containing `.git/hooks/*` entries remain accepted without false `(missing)` drift and are cleanly pruned upon `cortex upgrade`, while Category A and Tier-1 tamper protections remain strictly enforced.
- **Verification contract:** Verify via unit and integration tests that: (1) `cortex bootstrap --git-hooks` installs managed hooks without adding `.git/hooks/*` to `.cortex/managed.lock.json` and leaves an already-bootstrapped manifest untouched; (2) fresh clones lacking `.git/hooks/*` pass `DOC-10` with zero drift even against legacy manifests containing `.git/hooks/*` entries; (3) `cortex upgrade` prunes legacy `.git/hooks/*` entries from `.cortex/managed.lock.json`, upgrades locally installed `# CORTEX-OS MANAGED HOOK` scripts in-place, and refuses to overwrite foreign custom hooks without `--force-git-hooks`; (4) symlinked `.git/hooks/*` and legacy manifests attaching `customization` to `.git/hooks/*` fail closed (`EXIT 78`); and (5) linked `git worktree` `.git`-file layouts resolve the common hooks directory safely without following symlinks.
