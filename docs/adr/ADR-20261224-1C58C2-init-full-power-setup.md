---
uid: ADR-20261224-1C58C2
title: "Opt-in cortex init Full-Power Setup: single /dev/tty confirmation for shareable SCIP ceiling and pinned e5-small install"
node_type: DECISION
reversibility: one_way_door
epistemic_status: PROVISIONAL
sensitivity: public
valid_from: 2026-12-24
review_horizon_days: 180
amends:
  - ADR-0013
  - ADR-0024
assumptions:
  - "Operators running `cortex init --target <cloud harness>` usually expect the agent to see indexed SCIP symbols, and a missing `scip_sensitivity` is the most common reason it cannot."
  - "`cortex init` already runs only in a verified human, non-subagent process and is `MutatingForbidden` for agent shells under ADR-0022."
  - "`cortex toolchain install multilingual-e5-small` stays SHA-256 pinned via the embedded `toolchains.lock.json`."
revisit_if:
  - "A per-harness egress mode lets a cloud target run strictly_local by default, which would make the opt-in moot."
  - "Rule promotion defaults change away from `local_only`, which would widen the visibility gap this step does not cover."
path_globs:
  - crates/cortex-cli/src/commands/init_cmd.rs
  - crates/cortex-cli/src/commands/init_full_power.rs
  - crates/cortex-cli/src/cli/args_governance.rs
  - crates/cortex-cli/src/model_install.rs
  - docs/product-overview-and-getting-started.md
risk_tags:
  - security
  - privacy
  - egress
  - one_way_door
---

# ADR-20261224-1C58C2: Opt-In `cortex init` Full-Power Setup

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Narrow `one_way_door` amendment to `ADR-0013`. It adds a second, human-only writer that can relax the repository SCIP ceiling from the implicit `local_only` default to `shareable`, and it bundles that write with a pinned model install. It adds `0` SQLite migrations, `0` `policy.lock.json` schema changes, `0` `Constitution` schema changes (the `scip_sensitivity` field already exists), and `0` `unsafe` code. Living documentation for the equivalent manual steps (`docs/product-overview-and-getting-started.md`, Step 2b and FAQ) is `two_way_door` and stays outside this ADR, as `ADR-0013` already scopes living docs out. Sealed `ADR-0013` stays byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `requires_checklist_coverage: true`, anchored to `AX-002`, `AX-003`, `ADR-0024`, `ADR-0002` → `ADR-20261223-812C58`, the `rust-governance-kernel` pack, and SCIP 1-hop callers in `init_bootstrap.rs`). Each blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

`ADR-0013` makes repository SCIP visibility under `cloud_llm` a Tier-1 opt-in through `_genesis/constitution.yaml` (`scip_sensitivity`). The only way to opt in today is to hand-edit that file, reseal `policy.lock.json` if one exists, and re-index. All five cloud harness targets (`antigravity`, `claude`, `cursor`, `opencode`, `pi`) run as `cloud_llm`, so a fresh `cortex init --target claude` followed by `cortex scip index` produces an index the agent cannot see. Separately, `multilingual-e5-small` weights are not installed by default, which degrades recall and disables the neural `U-Gate v2` path in the `Stop` hook.

The recurring support question is: *"I indexed with SCIP (or approved a rule), so why can't the agent see it?"* The SCIP half of that question is a setup gap. The rule half is a different mechanism: per-node sensitivity, where `cortex approve` / `cortex decide` default to `local_only`. This ADR does not change it.

## Decision

### 1. Surface and Trigger

1. Add `--full-power` and `--no-full-power` (mutually exclusive) to `InitArgs`. Both require `--target` and conflict with `--contributor` / `--oss-contributor`.
2. The step runs only after the existing bootstrap succeeds, and only when `--target` is a cloud harness (`antigravity`, `claude`, `cursor`, `opencode`, `pi`, `all`; `gemini-legacy` included).
3. Interactive offer: when neither flag is passed, `--json` is absent, and `/dev/tty` can be opened, print a short disclosure (what becomes visible to the cloud provider, what stays clamped, how to revoke, download size) and read a single `y/N` answer from `/dev/tty`. Default is **No**. stdin is never read, so piped input cannot answer the prompt.
4. Non-interactive: `--full-power` pre-answers Yes. It is still subject to the same `ensure_human_non_subagent_process` gate that `cortex init` already enforces. With no flag and no TTY (CI, `--json`, tests), the step is skipped and prints a one-line hint pointing to Step 2b.

### 2. SCIP Ceiling Write (Tighten-Safe, Never Clobbering)

1. Write `scip_sensitivity: shareable` only when the on-disk constitution has `scip_sensitivity` unset. An explicit `local_only`, `shareable`, or `public` is never changed. `public` is never written by this step.
2. Refuse the write (skip with a warning, exit status unchanged) when a verified `policy.lock.json` locks `egress_mode = "strictly_local"`, because `effective_repo_scip_ceiling` would force `local_only` anyway and the write would only mislead.
3. When `policy.lock.json` exists, the write requires `--write-policy-lock` in the same invocation, and the lock is recomputed **after** the constitution write so `constitution_blake3` stays consistent. Without it, skip the write and print the `cortex policy reseal` remediation. This mirrors the `ADR-0024` §3.3 clobber-before-fail guard.
4. Write through the existing `Constitution::write_to_workspace_nofollow` path (ancestor `ensure_real_dir`, CSPRNG temp file, `O_NOFOLLOW | O_NONBLOCK`, atomic rename), preserve every other field, and record the path in `.cortex/managed.lock.json` like other generated files. Any read or write failure skips the step without partial writes.
5. Do not run `cortex scip index` automatically. Print it as the next step, because indexing can take minutes and runs language toolchains.

### 3. Model Install (Non-Fatal)

1. Call `install_model_artifacts` in-process for `multilingual-e5-small` with the embedded lockfile, honoring `--cortex-home`. Do not shell out.
2. Installation failure (offline host, checksum mismatch, disk) prints the error and the `--from-dir` air-gapped remediation, and does **not** change the `cortex init` exit status. A checksum mismatch never leaves partial artifacts, because the existing installer already guarantees that.
3. The SCIP write and the model install are independent. Either can succeed without the other, and the summary line reports both outcomes (`full_power: scip_sensitivity=<written|kept:<value>|skipped:<reason>>, e5=<installed|present|failed:<reason>>`). `--json` gains the same two fields.

### 4. Rule Visibility Is Out of Scope

The step does not change promotion defaults for `cortex approve`, `cortex decide`, or `cortex adr adopt`. The disclosure and summary state that rules need `--sensitivity shareable` to be visible to cloud agents.

## Relationship to Prior ADRs / Amended Clauses

Narrow amendment only. YAML `supersedes` is omitted.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0013`** | Adds a human-only `cortex init` writer for `scip_sensitivity: shareable`, gated by a `/dev/tty` confirmation or explicit `--full-power`, used only when the field is unset. | Fail-closed `local_only` default, `strictly_local` lock floor, tightening-only `--sensitivity`, three-layer subagent quarantine, secret-path `LocalOnly` clamping, and instant read-time revocation. |
| **`ADR-0024`** (§3.3) | Applies the same clobber-before-fail rule to the new constitution write: no write while `policy.lock.json` exists without `--write-policy-lock`. | Preset and template preservation, `PersonalProfile` rejecting `scip_sensitivity`, and calibrate's preservation of `scip_sensitivity`. |

## Alternatives Considered

1. **Documentation only (manual Step 2b):** Lowest risk and shipped regardless. It is still a three-tool, two-file procedure that users miss, which is the failure this ADR targets.
2. **Default `scip_sensitivity: shareable` in the auto-generated constitution for cloud targets:** Rejected. It silently inverts `AX-003`, which requires a fail-closed default.
3. **Write `public`:** Rejected. `shareable` is enough for cloud recall. `public` additionally allows `cortex adr site` and relay exposure that the user did not ask for.
4. **Read confirmation from stdin:** Rejected. Agents and scripts can pipe `y`. `/dev/tty` matches every other human-presence gate.
5. **Auto-run `cortex scip index`:** Rejected for now. It is long-running and toolchain-dependent, and it is cleaner as an explicit next step.

## Steelman Coverage

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: AX-002]` Agents must not self-approve constitutional changes** | `cortex init` stays `MutatingForbidden` for agent shells (ADR-0022) and calls `ensure_human_non_subagent_process` before any work. The offer reads only from `/dev/tty`, never stdin. `--full-power` gives no extra capability beyond what a human `cortex init --preset …` already has, since that also writes `_genesis/constitution.yaml` without a prompt. This ADR stays `PROVISIONAL` until sealed by a human. |
| **`[2: AX-003]` Fail-closed `cloud_llm` and SCIP isolation** | Default answer is No. Absent TTY or flag means skip. Only an unset field is filled, so explicit `local_only` is never relaxed. Only `shareable` is written, never `public`. The `strictly_local` lock floor wins and the write is skipped. Secret-path clamping and read-time revocation are unchanged. The disclosure names exactly what becomes visible. |
| **`[3: ADR-0002` → `ADR-20261223-812C58]` Grant model evolution** | No grant, grant tier, or path tier is added or consulted. The write goes through the same human-only constitution path as `--preset` / `--template`. |
| **`[rust-governance-kernel]` Symlink and nofollow I/O** | Reuses `write_to_workspace_nofollow` and `read_nofollow_utf8_with_tamper_code`. Any `PermissionDenied` maps to `EXIT 78` like existing init writes. |
| **`[rust-governance-kernel]` Lock and digest consistency, N-1** | The lock is recomputed after the constitution write in the same invocation, or the write is skipped. `scip_sensitivity` is `skip_serializing_if = None`, so repositories that decline keep byte-identical `canonical_blake3`. There is no schema bump. |
| **`[rust-governance-kernel]` Init tiers, modularity** | Logic lives in a new `commands/init_full_power.rs` (under 500 non-test LOC) so `init_cmd.rs` does not grow past its ceiling. The model install loads no weights (it verifies and copies artifacts only), so `CommandInitPolicy` for `Init` is unchanged. |
| **`[SCIP 1-hop callers]` `init_bootstrap.rs` init tests** | Tests run without a TTY and without `--full-power`, so the step is skipped and existing assertions on constitution bytes, `managed.lock.json`, and DOC-10 stay unchanged. New tests inject a confirmation closure (same pattern as `cmd_adr_review_inner`) to cover the Yes, No, explicit-`local_only`, `strictly_local`, lock-without-`--write-policy-lock`, and install-failure paths. |

## Consequences

- **One-way-door commitments:** A human-run `cortex init --target <cloud harness>` may, after an explicit `/dev/tty` Yes or `--full-power`, write `scip_sensitivity: shareable` to an unset Tier-1 constitution field and install pinned `multilingual-e5-small` weights. It never overwrites an explicit value, never writes `public`, never bypasses the `strictly_local` floor or the `policy.lock.json` reseal requirement, and never fails `cortex init` because the model install failed.
- **Verification contract:** Unit and integration tests cover: (1) no TTY and no flag means zero constitution changes; (2) Yes writes `shareable` and preserves all other fields; (3) explicit `local_only` is kept; (4) a `strictly_local` lock skips the write; (5) an existing lock without `--write-policy-lock` skips the write with remediation, while with it the lock verifies after the write; (6) install failure returns `EXIT 0` with `e5=failed:*`; (7) `--full-power` under a subagent process fails with `EXIT 78` before any write; (8) `--full-power` conflicts with `--contributor` and requires `--target`.
