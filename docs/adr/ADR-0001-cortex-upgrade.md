---
uid: ADR-0001
title: Non-destructive workspace upgrade (cortex upgrade) with ownership manifest and drift notice
epistemic_status: HUMAN_VERIFIED
sensitivity: public
reversibility: one_way_door
cortex_stamp: 6ba1481e6c5252fcd7713d8ae6a11bf8487ded3fa4bc66f9eee0a6a0498ba6ce
stamped_blake3: 6ba1481e6c5252fcd7713d8ae6a11bf8487ded3fa4bc66f9eee0a6a0498ba6ce
stamped_at: 2026-11-26T13:02:21.858189000Z
cortex_bound_blake3: 26d9207365377a3656a68093dea87790ea78a004e4e640b229ef641700564565
---

# ADR-0001: Non-destructive workspace upgrade (`cortex upgrade`)

- **Status:** Approved via human `/dev/tty` decision `DEC-40EE15A55178` (2026-11-24); pending `cortex adr stamp --staged`.
- **Target release:** v3.6.0
- **Steelman:** `cortex_steelman_challenge` run 2026-11-24 13:57 (+03:00). Every blind spot it raised is answered in [Steelman coverage](#steelman-coverage).

## Context

Each `cortex-os` release ships Cortex-managed templates: governance under `_genesis/`, `.cortex/`, `.agents/`, the five harness directories, `profiles/`, `.container-use/`, `scripts/` and `.github/workflows/`. Today a release has no tracked boundary between those templates and user data, and the workspace does not record which template version it holds. The v3.5.0 security audit (`run-3`) shows the cost of that gap. Four confirmed findings (#19, #29, #33, #44) exist only because on-disk sandbox profiles drifted from the canonical constants compiled into the binary, and a human had to sync them by hand (Track B, `816f70a`).

## Decision

1. **Ownership manifest.** `cortex calibrate`/`bootstrap` and `cortex upgrade` write a committed `.cortex/managed.lock.json` (`manifest_schema: 1`). It lists every Cortex-managed file with `path`, `managed_version` (semver of the binary that wrote it) and `template_hash` (SHA-256 of the exact bytes written).
   - **User data:** any path that is not in the manifest. Cortex never overwrites user data. This explicitly covers user axioms in `constitution.yaml`, `_cortex/decisions/`, `docs/adr/`, user `.cortex/rules/*.yml`, `maintainers.yaml` and `cortex.sqlite`.
   - **Mixed files:** `constitution.yaml` is managed per key. Only the template keys are hashed; user axioms are carried over verbatim.
2. **Base templates are embedded.** The binary embeds the templates of its own version. It also embeds the hashes of every earlier shipped version, which lets it check whether a file is pristine. The 3-way merge base is the recorded `template_hash` matched against the embedded history; Cortex never fetches anything over the network.
3. **`cortex upgrade` (TTY-only, human-approved).**
   - Refuses with `EXIT 78` unless stdin and stdout are a real `/dev/tty` and the caller is not in an agent or subagent ancestry. This reuses the existing HITL gate.
   - `--dry-run` classifies every path and writes nothing:
     - `SAFE_TEMPLATE_UPDATE`: on-disk hash equals the recorded `template_hash`.
     - `ADDITIVE_SCHEMA_MIGRATION`: a forward-only SQLite migration.
     - `USER_DATA_PRESERVED`: the path is not in the manifest, or is a user key of a mixed file.
     - `CONFLICT_NEEDS_MERGE`: the user edited a managed file. The merge result is written next to it as `<file>.cortex-merge`; the original is never overwritten.
   - **Apply sequence:**
     1. Write a verified backup to `.cortex/backups/<from>-<to>-<ts>/` (mode `0700`, gitignored). Files are copied, fsynced and recorded with their hashes; SQLite is copied with the online backup API.
     2. Stage the new files in `.cortex/upgrade-staging/`.
     3. Rename each file atomically into place.
     4. Run the SQLite migrations in one `BEGIN IMMEDIATE` transaction with an explicit `busy_timeout`.
     5. Rewrite the manifest last.
   - **Major upgrades** require the user to type the target version as confirmation.
   - **`--rollback`** restores the newest verified backup, after checking its hashes first.
   - **On exit**, the command prints the exact `git add`/`git commit` lines for the protected files it changed, so the agent `Stop` hook does not raise `POLICY_TAMPER_DETECTED` later.
4. **Drift notice.**
   - New `DOC-10` (template drift): compares the binary version with the manifest's minimum `managed_version` and reports the gap as major, minor or patch, plus any manifest hash mismatch.
   - `cortex status` shows the same line.
   - The `PreInvocation` hook emits one passive line per session, deduplicated by session id, that suggests `cortex upgrade --dry-run`. It never blocks.
5. **Binary shadowing.** New `DOC-11`: resolves every `cortex` on `PATH`, deduplicates the entries by canonical path, runs `--version` on each, and warns when more than one distinct binary or version is found. Duplicate `PATH` entries for the same file are not a warning.

## Alternatives considered

- **Re-run `cortex init --force`.** Simple and reversible, but it overwrites user edits and cannot tell drift from customisation. Rejected.
- **Print a diff and let the human copy files.** This is exactly how the v3.5.0 drift happened (Track B). It is error-prone and cannot be checked by `doctor`. Rejected.
- **A generic migration framework (plugins, remote catalogues).** Rejected under AX-003; see the use cases below.

## Steelman coverage

| Blind spot | Answer |
|---|---|
| Rollback without corruption under partial failure or retries (AX-001) | Every apply has an idempotency key: `upgrade_id = sha256(from, to, manifest_hash)`, recorded in `.cortex/upgrade-staging/journal.json`. A crash at any step is resumed or rolled back from the journal. The backup is verified before the first write, and the manifest is written last, so a partial apply is always detectable. Each SQLite step takes the lock with an explicit `busy_timeout` and runs in a single transaction. Upgrade refuses to run while `cortex serve` holds the socket, which isolates it from the running daemon. |
| N-1 rolling safety / exclusive locks / dropped columns | Migrations are additive only: new tables, new nullable columns, new indexes. No `DROP` or in-place type changes. An older binary on an upgraded workspace refuses with a clear "upgrade your binary" message instead of writing. |
| Replay after crash between commit and ack | Each step is idempotent: a file whose hash already equals the target is skipped, and a migration is applied only if the SQLite `user_version` is below its number. |
| Multi-tenant isolation, `local_only` leaks, session-bound auth | No network I/O. Backups may contain `local_only` rows, so they are `0700`, gitignored and checked by `doctor`. Workspace identity comes from the signed constitution `project_id`, never from CLI flags or environment variables. |
| Premature abstraction: three concrete use cases (AX-003) | (1) Protected profile drift (`run-3` #19, #29, #33, #44). (2) Harness hook and manifest sync (commit `f0fd9f5`). (3) Forward SQLite schema migrations (schema `3.3.0-FINAL`). The design stays specific to Cortex-managed files; it is not a general framework. |
| Token, egress and metering cost | Upgrade uses no LLM and makes no network calls. Cost is O(managed files) hashing. The `PreInvocation` notice is one line per session. |

## Consequences

- The manifest format and the ownership boundary are the one-way parts of this decision; everything else is a reversible implementation choice. `manifest_schema` is versioned so the format can change later.
- `.cortex/managed.lock.json` is a protected, committed file. A new workspace gets it at `calibrate`/`bootstrap` time. An existing v3.5 workspace gets it from a first `cortex upgrade --adopt`, which hashes the current files against the embedded v3.5.0 history.

## Human sealing

```sh
cortex decide --title "ADR-0001 Non-destructive cortex upgrade" --body "Ownership manifest + TTY-only cortex upgrade with dry-run classes, verified backup, journal, rollback; DOC-10 drift and DOC-11 PATH shadowing." --reversibility one_way_door --sensitivity shareable
git add docs/adr/ADR-0001-cortex-upgrade.md && cortex adr stamp --staged
```

## Post-v3.7.1 Implementation Amendment

*(Additive clarification preserving the sealed historical ADR text above verbatim; awaits human `/dev/tty` re-stamping via `git add docs/adr/ADR-0001-cortex-upgrade.md && cortex adr stamp --staged`.)*

1. **Maintainer registry filename:** The canonical repository maintainer keyring filename is `_genesis/maintainers.toml` (not `maintainers.yaml` as noted in Decision §1). It remains strictly classified as `USER_DATA_PRESERVED` and is never overwritten by `cortex upgrade`.
2. **Out-of-tree upgrade backups and staging (`v3.7.1`):** Verified `0700` backups and crash-recovery journals moved out-of-tree from `<workspace>/.cortex/backups/` and `<workspace>/.cortex/upgrade-staging/` to `$CORTEX_HOME/upgrades/<ws_stem>/{backups,staging/journal.json}` (`O_NOFOLLOW`, EUID-owned) so upgrades never leave untracked files under `.cortex/**` that trigger `Stop` hook `POLICY_TAMPER_DETECTED`. `cortex upgrade --rollback` and backup security audits check `$CORTEX_HOME/upgrades/<ws_stem>/backups/` first while preserving read-only fallback for legacy `<workspace>/.cortex/backups/`.
3. **`policy.lock.json` v1.0→v1.1 upgrade migration (`ADR-0003`):** Intact legacy `policy.lock.json` (`schema_version: "1.0"`) lockfiles are classified by `cortex upgrade --dry-run` as `ADDITIVE_SCHEMA_MIGRATION` (`AdditiveSchemaMigration`), backed up prior to mutation, migrated in place to `schema_version: "1.1"` (preserving `effective_controls` and `hierarchy` verbatim while adding `maintainers_blake3` and `packs_blake3`), and restored byte-identically on `cortex upgrade --rollback`.
