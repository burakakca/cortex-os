---
uid: ADR-20261224-1C58C2
title: "Opt-in cortex init Full-Power Setup for modern harness targets: PIN-confirmed shareable SCIP ceiling and pinned e5-small install"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-24
review_horizon_days: 180
amends:
  - ADR-0013
  - ADR-0024
assumptions:
  - "Every modern harness target (`antigravity`/`agy`, `claude`, `cursor`, `opencode`, `pi`, `all`) runs its MCP sessions as `cloud_llm` unless `CORTEX_EGRESS_MODE=strictly_local` and a verified loopback endpoint are both active, so an unset `scip_sensitivity` hides SCIP symbols from all of them by default."
  - "`cortex init` already runs only in a verified human, non-subagent process and is `MutatingForbidden` for agent shells, workflows, inline scripts, and PTY input under ADR-0022."
  - "`cortex toolchain install multilingual-e5-small` stays SHA-256 pinned via the embedded `toolchains.lock.json`, writes to `$CORTEX_HOME/models/multilingual-e5-small`, and loads zero weights."
revisit_if:
  - "A per-harness egress mode lets some targets run strictly_local by default, which would make the SCIP offer moot for those targets."
  - "Rule promotion defaults (`cortex approve`, `cortex decide`, `cortex adr adopt`) change away from `local_only`."
  - "ci-check gains a sanctioned single-maintainer reseal path, which would allow the SCIP part in repositories with `policy.lock.json`."
path_globs:
  - crates/cortex-cli/src/commands/init_cmd.rs
  - crates/cortex-cli/src/commands/init_full_power.rs
  - "crates/cortex-cli/src/commands/init_full_power/**"
  - crates/cortex-cli/src/commands/init_full_power_tests.rs
  - crates/cortex-cli/src/commands/mod.rs
  - crates/cortex-cli/src/cli/args_governance.rs
  - crates/cortex-cli/src/tty_challenge.rs
  - crates/cortex-cli/src/doctor/scip_checks.rs
  - crates/cortex-core/src/exocortex.rs
  - crates/cortex-core/src/exocortex_calibrate.rs
risk_tags:
  - security
  - privacy
  - egress
  - one_way_door
cortex_stamp: c08fa5587f1318cf6f0e4ccab3774677193b208b661bd92f1a6367cdc4b523b7
stamped_blake3: c08fa5587f1318cf6f0e4ccab3774677193b208b661bd92f1a6367cdc4b523b7
stamped_at: 2026-12-24T14:30:23.544680000Z
cortex_bound_blake3: 5683031b2e8ade150eeb07461639fe5afed6e14c6086201d35153604692293bb
---

# ADR-20261224-1C58C2: Opt-In `cortex init` Full-Power Setup for Modern Harness Targets

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Narrow `one_way_door` amendment to `ADR-0013` and `ADR-0024`. It adds a second, human-only, PIN-confirmed writer that can relax an **unset** repository SCIP ceiling to `shareable` in solo, unlocked repositories, bundles that with an optional pinned model install, and adds one advisory hint to `DOC-05`. It adds `0` SQLite migrations, `0` `policy.lock.json` schema changes, `0` `Constitution` schema changes (the `scip_sensitivity` field already exists), `0` managed template changes, `0` Legacy Gemini CLI changes, and `0` `unsafe` code. Living documentation for the equivalent manual steps is `two_way_door` and stays outside this ADR, as `ADR-0013` already scopes living docs out. Sealed `ADR-0013` and `ADR-0024` stay byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `requires_checklist_coverage: true`) on both the decision summary and this draft, plus an independent adversarial review against the code. Each blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

`ADR-0013` makes repository SCIP visibility under `cloud_llm` a Tier-1 opt-in through `_genesis/constitution.yaml` (`scip_sensitivity`). Today the only way to opt in is to hand-edit that file and re-index. Every modern harness target runs as `cloud_llm` by default, so a fresh `cortex init --target <harness>` followed by `cortex scip index` produces an index the agent cannot see. Separately, `multilingual-e5-small` weights are not installed by default, which degrades recall and disables the neural `U-Gate v2` path in the `Stop` hook.

The recurring support question is: *"I indexed with SCIP (or approved a rule), so why can't the agent see it?"* It usually comes up weeks after the first `cortex init`, so a step that only exists in first-time setup misses most of the people who need it. The SCIP half of the question is a setup gap. The rule half is a different mechanism (per-node sensitivity, where `cortex approve` / `cortex decide` / `cortex adr adopt` default to `local_only`), and this ADR does not change it.

## Decision

### 1. Harness Coverage

| Target | Session egress default | Full-Power Setup |
| :--- | :--- | :--- |
| `antigravity` (alias `agy`) | `cloud_llm` | Offered |
| `claude` | `cloud_llm` | Offered |
| `cursor` | `cloud_llm` | Offered |
| `opencode` | `cloud_llm` (strictly_local only with verified local endpoint) | Offered |
| `pi` | `cloud_llm` (strictly_local only with verified local endpoint) | Offered |
| `all` (modern harnesses) | Union of the above | Offered once |
| `gemini`, `gemini-legacy` | n/a | **Excluded.** No offer; `--full-power` with these targets is a usage error (`EXIT 64`) pointing to `--target antigravity`. The deprecated Legacy Gemini CLI harness is frozen pending removal and gets no new features. |

The disclosure notes that sessions already verified as `strictly_local` (for example OpenCode or Pi pointed at a local model with `CORTEX_EGRESS_MODE=strictly_local`) can already see `local_only` data and can skip the SCIP part.

### 2. Entry Points

1. **`cortex init --target <modern harness>`** shows the offer when it applies (§3) and the session is interactive.
2. **`cortex init --full-power`** (no `--target` required) runs the step on an existing repository without writing any harness files. It goes through the normal `cortex init` path (constitution load, policy-lock verification, SQLite sync) plus the step.
3. **`--no-full-power`** suppresses the offer. `--full-power` and `--no-full-power` conflict with each other and with `--contributor` / `--oss-contributor`. Runs that write to a custom constitution path skip the step.

### 3. Planning and Confirmation (Zero Writes Before the Answer)

Planning and the prompt run after argument, policy, profile, and bootstrap-plan validation and **before any workspace write**, so declining or aborting (Ctrl-C) leaves no trace. The plan has two independent parts, each either *offered* or *skipped with a reason*.

- **SCIP part** is offered only when all of these hold:
  1. A constitution exists on disk, or this run generates one from a template or the default fallback.
  2. `scip_sensitivity` is unset, **and** the text has no top-level `scip_sensitivity` key with an empty or `null` value and no misspelled variant (such as `scip-sensitivity`). An explicit `local_only`, `shareable`, or `public` is never changed, and the step never introduces `public`. When this run rewrites an existing file from a template, an explicit value in that file is carried over to the new document and nothing is offered.
  3. `policy.lock.json` does **not** exist. `ci-check` requires the working-tree constitution to match the base lock's raw-bytes `constitution_blake3` unless a verified downgrade approval (maintainer quorum or solo `--policy-approved`), or `--policy-approved` with a working-tree `policy.lock.json`, is present, so a local reseal would fail CI. Locked repositories get a hint to propose the change in a reviewed PR, the `strictly_local` reason when the verified lock's effective controls or `parent_controls_floor` lock `strictly_local`, or a `failed verification` reason when the lock or its `egress_mode` does not verify. This also closes any `--force-reset-policy` path around a `strictly_local` lock.
  4. `_genesis/maintainers.toml` does not exist. Together with rule 3 this mirrors the `cortex calibrate` team-marker guard.
  5. The controls this run computes (from `--write-policy-lock`, `--template`, `--preset`, or `--parent-policy`) do not lock `egress_mode=strictly_local`. The check uses the exact canonical egress ranks from `ADR-0026`, so anything other than the canonical `cloud_llm` fails closed.
  6. A verified human `/dev/tty` can be opened, and the run is not `--json`. A `--json` run never prompts, so it never relaxes SCIP visibility, even with `--full-power`; it reports `skipped` with a hint to re-run without `--json`.
- **Model part** is offered only when the binary has `embed-runtime`, `CORTEX_EMBEDDER` is not `deterministic`, `CORTEX_NEURAL_MODEL_DIR` is unset (otherwise the installer's destination would not be used), and the target files are not already present under `$CORTEX_HOME/models/multilingual-e5-small`. Presence is a metadata-only probe and is reported as `present`, not "verified".

Offer rules:

1. With no flags, the offer appears only when stdin and stdout are terminals and `--json` is absent. The interactivity decision is injected through a host interface, so library code and unit tests never derive it from `isatty`.
2. **SCIP part confirmation is a CSPRNG 4-digit PIN** read from `/dev/tty` (never stdin), matching other human-presence gates that relax egress. Enter skips; a mismatch declines; an answer longer than the read cap is drained to its newline and treated as no answer, so it cannot leak into a later prompt. A single PIN covers both parts.
3. **Model-only offers** use a plain `[y/N]` on `/dev/tty`, since a pinned download is not a governance action.
4. **`--full-power`** skips the offer gate but not the PIN. Without `/dev/tty`, or with `--json`, the SCIP part is skipped; the model part runs without a prompt because the flag is the consent.

The disclosure shows the escaped canonical repository path, lists only the parts that apply, says what becomes visible to the model provider after `cortex scip index` (symbol names, signatures, docstrings) and what always stays `local_only` (secret and governance paths), and explains how to revoke.

### 4. SCIP Ceiling Write

1. **After the PIN, re-check everything:** re-read the constitution text (nofollow) and the existence of `policy.lock.json` and `_genesis/maintainers.toml`. Any difference from the plan-time snapshot, or a non-tamper read error, skips the SCIP part without writing; a tamper error (`PermissionDenied`, such as a symlinked `_genesis/`) exits `78`.
2. **Constitution generated in this run:** set `scip_sensitivity = shareable` on the template document before it is rendered and written (or carry over the replaced file's explicit value, per §3), so there is exactly one write and the managed-file record matches the final bytes.
3. **Existing operator file:** append one top-level `scip_sensitivity: shareable` line (adding a trailing newline first if missing, matching the file's LF/CRLF style) instead of re-rendering, so comments and ordering survive. A file whose root mapping does not start at column 0 is refused with a manual-edit hint, because its top-level keys could not be checked for duplicates.
4. **Verify before writing:** the candidate must parse with `Constitution::from_yaml_str` to exactly the original document with only `scip_sensitivity = Some(Shareable)` changed, **and** parse with `serde_yaml` (used by `cortex upgrade`) as a single document whose `scip_sensitivity` is `shareable`. Any mismatch writes nothing and prints a manual-edit hint.
5. Write through a new additive cortex-core writer that takes pre-rendered YAML and shares the hardened path of the existing constitution writer (ancestor symlink-chain check, EUID ownership checks, the constitution size cap, `O_NOFOLLOW | O_NONBLOCK` CSPRNG temp file, atomic rename, directory fsync), after the same `managed.lock.json` version guard other init writes use. A matching nofollow raw-text reader is factored out of `Constitution::load_from_workspace`.
6. **Ordering and rollback for an existing file:** the append lands after every pre-write check and any template step, immediately before `cortex init` loads the constitution for axiom checks, SQLite sync, and any new `policy.lock.json`, so every later step sees the final document. The original and written bytes are kept in memory, and the original is restored if `cortex init` fails before the change is committed, but only while the file still holds exactly the written bytes and no `policy.lock.json` has appeared; otherwise a warning asks the operator to review the line. The change is committed immediately after a `policy.lock.json` written in the same run has sealed it (so a later failure cannot leave the lock and constitution out of sync), and otherwise once the whole run, including bootstrap, has succeeded. A template-generated constitution is not rolled back by this step; the template write already replaces any prior file, exactly as it does without Full-Power Setup.
7. `cortex scip index` is never run automatically; it is printed as the next step.

### 5. Model Install (Non-Fatal)

1. Runs after bootstrap succeeds. Calls the pinned installer in-process (the same code path as `cortex toolchain install multilingual-e5-small`) with the embedded lockfile, honoring `--cortex-home`.
2. Failure (offline host, checksum mismatch, a missing Linux ORT dylib source, disk) prints the error and the `--from-dir` air-gapped remediation and does **not** change the `cortex init` exit status. The existing installer already guarantees no partial artifacts.

### 6. Output

1. One summary line: `full-power: scip=<written|kept:<value>|declined|skipped:<reason>> e5=<installed|present|declined|failed:<reason>|skipped:<reason>>`. `--json` gains a `full_power` object with `scip` and `e5`. Internal in-flight states never reach the output; anything not applied is reported as `skipped`.
2. Next steps, printed only when relevant: `cortex scip index` after a write; `cortex service restart` after an install (a daemon using a different `CORTEX_HOME` is out of scope); and, when SCIP is now `shareable`/`public` and no `strictly_local` floor applies, a reminder that rules need `--sensitivity shareable` to be visible to cloud agents.

### 7. `DOC-05` Hint

When `DOC-05` reports `scip_sensitivity=local_only(default; ...)`, the optional remediation depends on state: with a verified `policy.lock.json` or `_genesis/maintainers.toml` it points to a reviewed PR; with a constitution on disk it names `cortex init --full-power` (keeping the manual edit as the alternative); with no constitution it names `cortex init --target <harness> --full-power`. The explicit-`local_only` and `strictly_local` branches are unchanged. A verified `policy.lock.json` whose `parent_controls_floor` is `strictly_local` (or invalid) while its `effective_controls` are looser is reported as a `warn` with a regenerate-the-lock remediation; the visibility line keeps reporting what the `ADR-0013` read-time ceiling actually does, which follows `effective_controls`. `cortex doctor` stays read-only and `EXIT 0` for this check.

### 8. Visibility and Module Changes

- The existing controlling-terminal opener (`O_RDWR | O_NOFOLLOW`, character-device check) becomes crate-visible so the step reuses it.
- A new `commands/init_full_power` module (planning, confirmation, write, rollback) with child modules for the terminal/probe/installer host, the disclosure and summary, and the YAML append, all within the repository's modularity ceilings. `init_cmd.rs` only wires it in and gains an injectable host entry point for tests.

### 9. Out of Scope

- Promotion defaults for `cortex approve`, `cortex decide`, and `cortex adr adopt`.
- Managed skill templates and harness rule files (no template hash changes).
- Repositories with `policy.lock.json` or `_genesis/maintainers.toml` (handled by a reviewed PR).
- The Legacy Gemini CLI targets.
- Persisting a "declined" answer. Re-running `cortex init --target` offers again.

## Relationship to Prior ADRs / Amended Clauses

Narrow amendment only. YAML `supersedes` is omitted.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0013`** | Adds a human-only, PIN-confirmed `cortex init` writer for `scip_sensitivity: shareable`, used only when the field is unset in a repository with no `policy.lock.json`, no `_genesis/maintainers.toml`, and no `strictly_local` controls. Adds a `DOC-05` hint naming it. | Fail-closed `local_only` default, `strictly_local` lock floor, tightening-only `--sensitivity`, three-layer subagent quarantine, secret-path `LocalOnly` clamping, and instant read-time revocation. |
| **`ADR-0024`** | Reuses the §4.2 hardened writer path for pre-rendered YAML and mirrors the `cortex calibrate` team-marker guard (`policy.lock.json`, `_genesis/maintainers.toml`), which is stricter than the §3.3 clobber-before-fail rule. | Preset and template preservation, `PersonalProfile` rejecting `scip_sensitivity`, and calibrate's preservation of `scip_sensitivity`. |

## Alternatives Considered

1. **Documentation only (manual setup procedure):** Lowest risk and shipped regardless. It is still a multi-tool, two-file procedure that users miss.
2. **Offer only during first-time `--target` setup:** Rejected. Most people hit the problem after setup. `cortex init --full-power` plus the `DOC-05` hint reaches them where they look.
3. **A new top-level command (for example `cortex power-up`):** Rejected for now. It would need a new `MutatingForbidden` entry and Clap DFS parity updates for little gain over a flag on an already-forbidden command.
4. **Default `scip_sensitivity: shareable` for cloud targets:** Rejected. It silently inverts `AX-003`.
5. **Write `public`:** Rejected. `shareable` is enough for cloud recall; `public` also widens `cortex adr site` and relay exposure.
6. **Plain `y/N` for the SCIP part, or reading stdin:** Rejected. Relaxing egress uses the same `/dev/tty` PIN gate as other egress-relaxing human actions, and stdin can be piped.
7. **Re-render the constitution via `to_yaml_string`:** Rejected. It drops operator comments and reorders keys.
8. **Let `--full-power` bypass the PIN for scripts:** Rejected. Automation can opt in through a reviewed commit to `_genesis/constitution.yaml`.
9. **Allow the SCIP part with `--write-policy-lock` in locked repositories:** Rejected. `ci-check` would reject the resealed constitution without a verified downgrade approval, and combining it with `--force-reset-policy` could drop a `strictly_local` lock.
10. **Include the Legacy Gemini CLI targets:** Rejected. That harness is frozen pending removal.

## Steelman Coverage

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[AX-002]` Agents must not self-approve constitutional changes** | `cortex init` stays `MutatingForbidden` for agents (ADR-0022) and runs its human, non-subagent ancestry check first. The SCIP write additionally requires a CSPRNG PIN on `/dev/tty` (ancestry re-verified on every exchange), never stdin, and `--full-power` does not bypass it. This ADR stays `PROVISIONAL` until a human seals it. |
| **`[AX-003]` & `[ADR-0013]` Fail-closed `cloud_llm` and SCIP isolation** | Default is skip. Only an unset field is filled; explicit `local_only` is never relaxed; only `shareable` is written. Any `policy.lock.json` skips the write (so `--force-reset-policy` cannot drop a `strictly_local` lock), and computed controls that are `strictly_local` or not exactly `cloud_llm` skip it too. The read-time ceiling, secret-path clamping, and read-time revocation are unchanged. |
| **Team governance and CI (`ADR-0024`, `ci-check` lock verification)** | `policy.lock.json` or `_genesis/maintainers.toml` present means no write, only a PR hint, so no local reseal can diverge from the base lock that `ci-check` enforces. |
| **TOCTOU while the human answers** | Plan-time snapshot (constitution text, lock and maintainers existence) is re-read after the PIN; any drift skips the write. |
| **Partial failure after the write** | An existing constitution is restored from in-memory bytes if `cortex init` fails before commit, and only while it still holds exactly the written bytes with no `policy.lock.json` present; commit happens right after a same-run `policy.lock.json` is written, or after the whole run succeeds. |
| **`[ADR-0005` → `ADR-20261223-80D037]` Namespace isolation, peer ancestry, harness path boundaries** | No SQLite schema or namespace change. SCIP rows stay keyed by workspace namespace, and the existing per-namespace read-time ceiling decides visibility. Peer ancestry is checked by `cortex init` and again on each `/dev/tty` exchange. No harness runtime path is touched. |
| **`[ADR-0002` → `ADR-20261223-812C58]` Grant model** | No grant, grant tier, or path tier is added or consulted. |
| **`[rust-governance-kernel]` Symlink and nofollow I/O** | Reads via the factored nofollow reader (regular file, EUID, size cap); writes via the shared hardened core writer. `PermissionDenied` maps to `EXIT 78` as for other init writes. |
| **`[rust-governance-kernel]` Lock and digest consistency, N-1** | No lock exists when the SCIP part runs; a lock created in the same run (`--write-policy-lock` on an unlocked repo) is computed from the final bytes. Declining leaves the constitution bytes untouched. No schema bump. |
| **`[rust-governance-kernel]` Init tiers and modularity** | New modules stay within the repository's modularity ceilings. The install loads no weights, so the init command's runtime tier is unchanged. |
| **`[SCIP 1-hop callers]` `init_bootstrap.rs` tests** | Existing tests use the system host, which under `cfg(test)` is never interactive, never opens `/dev/tty`, and never downloads, so their assertions stay unchanged. New tests drive every branch through an injected fake host; the end-to-end `cortex init` tests need a verified human terminal, like the existing init tests. |
| **YAML pitfalls (`yaml_lite` vs `serde_yaml`)** | Empty/`null` and misspelled keys are detected at plan time, before any prompt. The append is validated by both parsers and by exact document equality. |
| **`[AX-005]` No premature abstraction, N-1 compatibility** | The only new abstraction is one host interface with exactly two implementations (the real terminal/installer and the test fake), needed to keep `/dev/tty` and network out of unit tests. No SQLite, `policy.lock.json`, `managed.lock.json`, or template format changes; living docs change in the same commit. |
| **`[ADR-0018]` `managed.lock.json` bootstrap profile and reconciliation** | Bootstrap profile inheritance is untouched. A constitution generated in this run is recorded from its final (stamped) bytes, as before; an existing operator constitution is not newly recorded, and the managed constitution digest covers only `version`, so `cortex upgrade` reconciliation and `DOC-10` are unaffected. |

## Consequences

- **One-way-door commitments:** A human-run `cortex init` (with a modern `--target`, or with `--full-power` alone) may, after a `/dev/tty` PIN, set `scip_sensitivity: shareable` on an unset Tier-1 constitution field in a repository with no `policy.lock.json`, no `_genesis/maintainers.toml`, and no `strictly_local` controls, and may install pinned `multilingual-e5-small` weights. It never overwrites an explicit value (including when a template rewrites the file, where the replaced file's explicit value, even `public`, is carried over unchanged), never introduces `public`, never relaxes anything in a `--json` run, never re-renders an operator file, never touches Legacy Gemini CLI targets, and never fails `cortex init` because the model install failed.
- **Verification contract:** Tests cover (unit level through an injected host unless noted): (1) non-interactive runs and `--json` (including `--full-power --json`) never prompt or relax SCIP; (2) a confirmed PIN on an existing file appends `shareable`, keeps comments, and changes nothing else; (3) end to end, a confirmed PIN on a generated constitution stamps it and `DOC-10` stays clean; (4) Enter or a mismatched PIN writes nothing; (5) explicit values are kept, including across a template rewrite (also for `public`); (6) `policy.lock.json` (sealed, `strictly_local`, or unverified), `_genesis/maintainers.toml`, and `strictly_local` or unknown controls skip without prompting; (7) empty/`null`/misspelled keys, an indented root mapping, multi-document YAML, and an unparseable constitution write nothing; (8) workspace drift after the PIN writes nothing and a symlinked `_genesis/` is tamper; (9) an uncommitted write is restored on drop, a committed one is kept, and neither a file changed after the write nor a newly appeared `policy.lock.json` is clobbered; an overlong `/dev/tty` answer is drained and declined; (10) install failure is reported as `e5=failed:*` without failing the run, and no in-flight state reaches the output; (11) end to end, `--full-power` without `--target` writes no harness files and returns `EXIT 0` when the install fails; (12) flag conflicts with `--contributor` / `--no-full-power`, and end to end, `--full-power` with `gemini`/`gemini-legacy` exits `64` and those targets never get the offer; (13) `DOC-05` hints vary with lock, maintainers, and constitution presence, a `strictly_local` lock and explicit `local_only` get no hint, and an inconsistent `parent_controls_floor` is flagged. End-to-end `cortex init` tests need a verified human terminal, like the existing init tests; the JSON and human summary rendering is covered at unit level.
