---
uid: ADR-0011
title: "User-configurable repository path policy (PolicyControls v1.2), glob-subsumption ratchet, cortex policy CLI, and bounded git switch -c"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-01
review_horizon_days: 180
path_globs:
  - "crates/cortex-core/src/policy_ratchet/**"
  - crates/cortex-core/src/path_policy_glob.rs
  - "crates/cortex-core/src/grants/**"
  - crates/cortex-core/src/governance_paths.rs
  - "crates/cortex-cli/src/harnesses/**"
  - "crates/cortex-cli/src/ci_check/**"
  - crates/cortex-cli/src/ci_check.rs
  - crates/cortex-cli/src/commands/policy_cmd.rs
  - "crates/cortex-cli/src/orchestrate/**"
  - ".github/workflows/**"
risk_tags:
  - security
  - governance
  - one_way_door
cortex_stamp: cfb26a155bcae45c71328aaf256ea27b37ad13472c5691c881992dbef0bbf2f4
stamped_blake3: cfb26a155bcae45c71328aaf256ea27b37ad13472c5691c881992dbef0bbf2f4
stamped_at: 2026-12-01T10:37:31.131904000Z
cortex_bound_blake3: c900c121631a9bc1b12a908975895df166240d0f60dc6b92d7d852ceaf3af482
---

# ADR-0011: User-Configurable Repository Path Policy (`PolicyControls v1.2`), Glob-Subsumption Ratchet, `cortex policy` CLI & Bounded `git switch -c`

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` contract for `v3.10.0` (`MINOR`, `0` SQLite migrations — `3.5.0-FINAL` frozen): `policy.lock.json` `schema_version: "1.2"` (`4` additive `PolicyControls` fields + `parent_controls_floor`), bounded glob-subsumption ratchet, three-plane enforcement, human-only `/dev/tty` `cortex policy` CLI, flag-free `git switch -c` (`GitLocalAction::Branch`), and internal-crate SemVer policy. Operational ergonomics (`cortex upgrade --restart-service`, `CORTEX_EMBEDDER=auto|neural|deterministic`) stay **outside** `ADR-0011` as `two_way_door` refinements honoring `ADR-0006` and `ADR-0008` (avoiding `DEC-49AF277CBD37` umbrella drift). Sealed `ADR-0001`..`ADR-0010` stay byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `security-stride` + `distributed-sre` active, anchored to `AX-001`, `AX-002`, `AX-003`, `ADR-0010`, `DEC-49AF277CBD37`); see [Steelman Coverage](#steelman-coverage).

## Context

`ADR-0010` unified enforcement onto one exact CORTEX path SSOT (`cortex-core::grants::tiers`). Production repos still need three capabilities static defaults cannot provide: (1) locking domain crown jewels (`infra/prod/**`, `billing/**`, `migrations/**`, `Dockerfile`) as Tier-1 or Tier-2A without editing Rust constants or forging markers; (2) relaxing non-`cortex-ci.yml` `.github/workflows/**` paths under `policy.lock.json`'s monotonic ratchet; and (3) a human-only `/dev/tty` `cortex policy` CLI plus flag-free `git switch -c <branch>` under `GitLocalAction::Branch`.

## Decision

### 1. `policy.lock.json` `schema_version: "1.2"`, `PolicyControls` & `parent_controls_floor`

| Field | Type & Serde | Contract |
| :--- | :--- | :--- |
| `PolicyControls.protected_paths_tier1` | `BTreeSet<String>`, `skip_serializing_if = "BTreeSet::is_empty"` | Repo-custom non-grantable Tier-1 globs (`EXIT 78`, `NON_GRANTABLE_INVARIANT`). |
| `PolicyControls.protected_paths_tier2a` | `BTreeSet<String>`, `skip_serializing_if = "BTreeSet::is_empty"` | Repo-custom grantable Tier-2A globs (`TIER2_GRANTABLE`, `ADR-0002` grant). |
| `PolicyControls.relaxed_default_tier2a_paths` | `BTreeSet<String>`, `skip_serializing_if = "BTreeSet::is_empty"` | `.github/workflows/**` subset (excl. `cortex-ci.yml` & Layer-1) relaxed to `NormalWorkspace`. |
| `PolicyControls.ci_block_custom_tier2a` | `bool`, `skip_serializing_if = "is_false"` (`false`) | `false`: SARIF `note` (`CORTEX-CUSTOM-TIER2A-AUDIT`); `true`: `EXIT 78`. |
| `PolicyLockfile.parent_controls_floor` | `Option<PolicyControls>`, `skip_serializing_if = "Option::is_none"` | Recorded monotonic ancestor floor preventing silent stripping on reseal or PR edits. |

- **Canonical Hashing & Anti-Smuggling:** `lock_blake3` dispatches on `schema_version`: `"1.1"` hashes 9 fields byte-identically; `"1.2"` hashes 13 fields + `parent_controls_floor` (default-empty controls serialize to the exact 9 v1.1 keys). Runtime accepts `"1.1" | "1.2"` only (`"1.0"` rejected `EXIT 78` per `ADR-0003 §3`; upgrade-only in `verify_policy_lock_for_upgrade`). Raw-JSON pre-inspection rejects any `"1.0"`/`"1.1"` lockfile containing any of the 5 v1.2 keys (`EXIT 78`). `cortex upgrade` backup/resume accepts `"1.1" | "1.2"`, leaves intact `"1.1"` untouched when no sealed artifact changes, and preserves `parent_controls_floor` via `compute_policy_lock_with_parent_floor` on reseal.

### 2. Bounded Glob Engine (`path_policy_glob`), Precedence & Subsumption Ratchet

`crates/cortex-core/src/path_policy_glob.rs` (`0` new deps) unifies `critic`'s `O(|P| * |S|)` iterative DP matcher and `maintainers/policy`'s bottom-up subsumption DP:

- **Bounds, Grammar & Unicode:** Max `128` patterns/field, `256` B/pattern; wildcards limited strictly to intra-segment `*` and full-segment `**` (`dir/**` matches `dir` and `dir/...`). Rejects empty, edge whitespace, leading/trailing `/`, `./`, `//`, `\`, Windows drive/UNC, `..`, trailing `.`, NUL/control/Bidi, `%2e`/`%2f`/`%5c`/`%00`, `?`/`[`/`{`, embedded `**`, and post-collapse universal globs (`*`, `**`, `**/*`, `*/**`, `*/*`). Matching uses pure-Rust Latin/Turkish NFC (`normalize_unicode_nfc_path`, zero ICU) + ASCII-CI, failing closed on fullwidth, slash/dot, and Cyrillic-mixed homoglyphs. `relaxed_default_tier2a_paths` requires `[".github", "workflows", ...]` (`len >= 3`) and rejects `cortex-ci.yml` (ASCII-CI) or any Tier-1 segment.
- **6-Layer Precedence & Ancestor Reconciliation:** `1. TIER1_CORTEX_INVARIANT (ADR-0010)` > `2. TIER0_MANAGED_TEMPLATE` > `3. TIER2_SENSITIVE_BREAK_GLASS` > `4. protected_paths_tier1` > `5. protected_paths_tier2a` > `6. Default .github/workflows/** \ relaxed_default_tier2a_paths` > `NormalWorkspace`. The write/destructive-only Protected-Ancestor Guard (`ADR-0010 §2`) protects **strict proper ancestors** (`segs.len() < prefix.len()`) of `TIER1_EXACT_WS_PATHS`, `.github`, and custom Tier-1/2A paths (e.g. `mv infra infra_bak` for `infra/prod/**`) as Tier-1, while a custom Tier-2A root such as `migrations` for `protected_paths_tier2a: ["migrations/**"]` (no Tier-1 child inside) stays **`TIER2_GRANTABLE`** for recursive grants.
- **Monotonic Ratchet (`merge_policy_ratchet`):** With sound, reflexive `pattern_subsumes(broader, narrower)`: parent Tier-1 subsumed by child Tier-1; parent Tier-2A subsumed by child Tier-1 ∪ Tier-2A (Tier-2A -> Tier-1 tightens); **inverted** for relaxations (child relaxations subsumed by parent); `parent.ci_block_custom_tier2a && !child.ci_block_custom_tier2a` downgrades. **2-step `parent_controls_floor` defense:** `ci-check` enforces `base.parent_controls_floor -> cand.parent_controls_floor` monotonicity and `merge_policy_ratchet(floor, &cand.effective_controls)`.

### 3. Three-Plane Enforcement Wiring (`PreToolUse`/Grants/MCP, `Stop`, `ci-check` & `orchestrate`)

1. **`PreToolUse`, Grants & MCP (`< 0.2 ms`):** `load_verified_repo_path_policy_fast(ws_root)` runs `verify_workspace_target_no_symlink_chain` + `O_NOFOLLOW` + canonical `lock_blake3` check (zero tree walk; preserves `< 15 ms` SLA). Tampered/symlinked `policy.lock.json` denies write/exec (`EXIT 78`) while keeping read-only inspection of non-secret workspace files open. `RepoPathPolicy` wires **strictly** into write/exec paths (`is_protected_governance_path_ctx`, Stage-1 shell/leaf/glob scanners covering bare custom targets `Dockerfile`, `rm -rf billing`, `mv infra infra_bak`, `rm -f Docker*`, inline scripts, and `classify_target_for_workspace_with_policy`) — **never** `is_secret_or_external_path_ctx` (custom code stays readable; Tier-2B stays read+write denied). Offline MCP, daemon UDS `cortex_request_access`, and `cortex grant` load verified policy fail-closed.
2. **`Stop` (`HEAD ∪ worktree` `strictest_union`):** Loads `HEAD:policy.lock.json` via `GitBatchBlobReader` + worktree fast loader (fail-closed on either error, incl. unborn `HEAD`). `strictest_union` stores `relaxed_default_tier2a_groups: Vec<BTreeSet<String>>` so `is_relaxed(p)` evaluates exact logical AND (`groups.iter().all(...)`). Threaded into Step 1, Step 2, `is_tier2_stop_exempt` -> `has_valid_stop_receipt_or_grant_with_policy`, and `record_stop_ignored_baseline_if_absent`.
3. **`ci-check`, SARIF, Solo-vs-Team & `orchestrate`:** Loads `--policy-dir/policy.lock.json` via `O_NOFOLLOW`, falling back strictly on `NotFound` to `<effective_base>:policy.lock.json` (same for `maintainers.toml`). **Unrelaxed workflow precedence:** evaluates `is_default_tier2a_workflow && !policy.is_relaxed` as hard-tamper (`EXIT 78`) **before** custom Tier-2A SARIF `note` (`CORTEX-CUSTOM-TIER2A-AUDIT`); `cortex-ci.yml` narrows its bash pre-step to exact `.github/workflows/cortex-ci.yml`. Solo mode activates **only** on `GitTreeBlobOutcome::Missing` for `_genesis/maintainers.toml` (symlink/non-regular/corrupt -> `EXIT 78`); team repos enforce Ed25519 SSHSIG quorum via `policy.lock.json.sigs`, while solo repos still require `--policy-approved` (`cortex:policy-approved`) on downgrades (`SOLO_REPO_RATCHET_DOWNGRADE_APPROVED` warning). `orchestrate` enforces `base ∪ worktree` policy, injects custom Tier-1/2A into SRT `denyWrite`, blocks `.github/**` for subagents, aborts `barrier` (`EXIT 78`) on any `custom_tier2a_audit_paths` hit, and `validate_safe_cli_output_path` honors verified policy.

### 4. Human-Only `/dev/tty` `cortex policy` CLI, `git switch -c` & Crate SemVer

- **`cortex policy` (`StatelessZeroDb`, Agent-Isolated, 4-Digit `/dev/tty` PIN):** `Commands::Policy` (`show`, `verify [--parent-policy <PATH>]`, `protect add|remove`, `relax-default add|remove`, `ci-block-tier2a on|off`, `reseal`, `sign`) is excluded from `READ_ONLY_CORTEX_SUBCOMMANDS`, runs `ensure_human_non_subagent_process("cortex policy")` on every subcommand, and requires a **4-digit `/dev/tty` PIN** on weakening ops (`protect remove`, `relax-default add`, `ci-block-tier2a off`). Initial creation inspects `constitution_on_disk` (`required_axiom_ids = {}` when absent on disk; `quorum_one_way_door = 1` when `maintainers.toml` absent else `reg.quorum_one_way_door.max(1)`; `rule_severities = {}`, `max_fanout_files = 200`, `min_ast_nodes = 15`, `min_normalized_tokens = 25`, `allow_inline_suppressions = false`, `egress_mode = "cloud_llm"`). `--sign-key` binds `(base -> candidate)` against `HEAD:policy.lock.json` (or `--base <REF>`, fallback pre-mutation disk lockfile) and appends deduplicated entries to `policy.lock.json.sigs`. `cortex init --write-policy-lock` preserves verified `effective_controls` + `parent_controls_floor` unless `--template` or `--force-reset-policy` is passed. `MCP_SERVER_INSTRUCTIONS`, `skills_templates.rs` (`v3.9.1` hashes snapshotted; `<= 2400 B`), and `DOC-13` add `|policy`.
- **Flag-Free `git switch -c <branch>`:** Allowed under `GitLocalAction::Branch` (`ADR-0002`) for one valid branch name, rejecting unsafe flags (`--force`, `-C`, `--orphan`, `--discard-changes`, `--track`, chained `-c`, global overrides); `HEAD` OID stays unchanged, preserving `Stop` receipts.
- **Internal Crate SemVer Contract:** Mark `cortex-sys`, `cortex-core`, and `cortex-admin` `publish = false` in their `Cargo.toml`s and set `semver_check = false` in `release-plz.toml` (only the `cortex` CLI binary and on-disk/wire contracts carry SemVer guarantees), preserving `UpgradePolicyLockState`'s 2 variants (`CurrentV1_1` + `is_v1_2()`) and existing public signatures via additive `*_with_policy` / `*_with_parent_floor` APIs.

## Relationship to Prior ADRs / Amended Clauses

Narrow amendment only: YAML `supersedes` is omitted and sealed `ADR-0001`..`ADR-0010` stay byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0002`** (§1, §4) | Layers `PolicyControls v1.2` custom Tier-1/2A & relaxed workflows onto Layer 4/5; adds flag-free `git switch -c` to `GitLocalAction::Branch`. | Tier-1/0 floor, Tier-2B break-glass, `TIER2_GRANTABLE`, grant crypto, `Stop` receipts, grant-blind `ci-check`, subagent quarantine, `DOC-12`. |
| **`ADR-0003`** (§3) | Evolves `policy.lock.json` to `"1.2"` (`4` fields + `parent_controls_floor`); keeps `"1.1"` byte-identical and `"1.0"` rejected at runtime. | Enforcement vs. Cognitive split, `PersonalProfile`, 9/9 controls, `path_globs`/`active_paths`/`changed_files`, `MAX_ACTIVE_PACKS = 2`. |
| **`ADR-0004`** (§3) | Extends team-vs-solo boundary to `ci-check` ratchet downgrades & `policy.lock.json.sigs` (fail-closed on corrupt/symlinked `maintainers.toml`; `--policy-approved` in solo mode). | Domain-scoped RBAC, veto precedence, `cortex_sigs`, uniform quorum-1 closure across CLI, daemon, TUI, and sync. |
| **`ADR-0010`** (§1–§3) | Layers verified per-repo policy atop universal SSOT; reconciles strict proper-ancestor Tier-1 guards vs. `TIER2_GRANTABLE` custom Tier-2A roots. | `23` `TIER1_FILENAMES`, `6` `TIER1_EXACT_WS_PATHS`, zero generic-dir defaults, zero repo-marker backdoors, `--no-renames`, 6-harness `Stop`, `<= 2400 B` templates. |

## Alternatives Considered

1. **Static `ADR-0010` defaults or unsealed `.cortex/paths.toml`:** Rejected — cannot lock crown jewels or prevent unratcheted self-weakening.
2. **Parallel `PolicyControlsV1_2`/`PolicyLockfileV1_2` structs:** Rejected (`AX-003`) — duplicates ratchet logic on unpublished crates.
3. **Full regex or OPA/Cedar DSL:** Rejected (`AX-003`) — ReDoS risk on `< 15 ms` hot path and undecidable subsumption.
4. **Bundle `--restart-service` & `CORTEX_EMBEDDER`:** Rejected — violates single-axis scope (`DEC-49AF277CBD37`); kept outside `ADR-0011` (`ADR-0006`/`ADR-0008`).

## Steelman Coverage

Counter-thesis (`AX-001`, `ADR-0010`, `DEC-49AF277CBD37`) and all nine blind spots (`cortex_steelman_challenge`, `one_way_door`, `security-stride` + `distributed-sre` active):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` `AX-001`, `ADR-0010`, `DEC-49AF277CBD37`** | `ADR-0010` locks universal invariants only; repos need tamper-evident locks (`infra/prod/**`, `billing/**`, `migrations/**`) & audited workflow relaxation without editing Rust constants or forging markers, keeping `--restart-service`/`CORTEX_EMBEDDER` outside `ADR-0011`. |
| **`[1: Irreversibility & Blast Radius]` (`AX-001`)** | `0` SQLite migrations (`3.5.0-FINAL`); byte-identical `v1.1` `lock_blake3`; `skip_serializing_if` empty/false preserves 9-key JSON; `"1.0"` rejected at runtime (`ADR-0003 §3`); raw-JSON anti-smuggling rejects all 5 v1.2 keys in `"1.0"`/`"1.1"`; clean revert to `v1.1`. |
| **`[2: Security, Multi-Tenant & Compliance]` (`STRICT` + `ADR-0010`)** | Layer 1 unconditionally outranks user controls (incl. `cortex-ci.yml`); write/exec-only `RepoPathPolicy` wiring (never `is_secret_or_external_path_ctx`, keeping Tier-2B read+write denied); `orchestrate` quarantine (`barrier` `EXIT 78` on custom Tier-2A, `.github/**` blocked, SRT `denyWrite`); `"policy"` excluded from `READ_ONLY_CORTEX_SUBCOMMANDS` + `ensure_human_non_subagent_process` + 4-digit `/dev/tty` PIN on weakening ops. |
| **`[3: Premature Abstraction & Economics]` (`AX-003` + `DEC-49AF277CBD37`)** | `>= 3` proven use cases (fintech `billing/**`+`migrations/**`, IaC `infra/prod/**`+`terraform/**`, workflow relaxation); reuses `critic` DP + `maintainers/policy` subsumption + `policy.lock.json` (`0` new deps); `< 0.2 ms` fast loader (`< 15 ms` SLA); `<= 2400 B` template cap. |
| **`[security-stride #1]` BOLA / verified `tenant_id`** | Zero changes to `ws:<blake3>` or session-claim auth; `policy.lock.json` binds strictly to `ws_root` (or `effective_base`), rejecting untrusted overrides. |
| **`[security-stride #2]` Symlink resolution & `O_NOFOLLOW`** | Fast loader uses `verify_workspace_target_no_symlink_chain` + `O_NOFOLLOW`; `ci-check` reads `--policy-dir/policy.lock.json` via `O_NOFOLLOW` (fallback on `NotFound` to `<effective_base>:policy.lock.json`) & fails closed `EXIT 78` on symlinked/non-regular `maintainers.toml` (solo only on `Missing`); `Stop` enforces `HEAD ∪ worktree` `strictest_union` + ignored baseline; Stage-1 scanners enforce bare custom targets (`Dockerfile`, `billing/**`) & strict proper ancestors (`mv infra infra_bak`). |
| **`[security-stride #3]` Zero dynamic SQL** | `0` SQL queries added/modified; `cortex policy` is `CommandInitPolicy::StatelessZeroDb` (zero DB/ML init). |
| **`[distributed-sre #1]` Downstream p99 stalls** | Bounded glob engine (`<= 128` patterns/field, `<= 256` B/pattern, `O(|P| * |S|)` DP — zero ReDoS); single local `O_NOFOLLOW` read (`< 0.2 ms`, zero network I/O or tree walk). |
| **`[distributed-sre #2]` N-1 rolling deploy safety** | `0` SQLite locks/drops; `v1.1` repos run untouched under `v3.10.0`; repos adopting `"1.2"` must upgrade pinned `CORTEX_CI_IMAGE` to `v3.10.0+` before committing a `v1.2` lockfile (`v3.9.x` rejects `"1.2"` fail-closed). |
| **`[distributed-sre #3]` Retry idempotency** | Atomic `write_policy_lock_nofollow` temp+`fsync`+rename; `upgrade` accepts `"1.1" | "1.2"` on resume & preserves `parent_controls_floor`; `policy.lock.json.sigs` deduplicates per-`(base, candidate)` co-signatures against `HEAD`/`--base`. |

## Consequences

- **One-way-door commitments:** `policy.lock.json` `"1.2"` canonical layout, raw-JSON anti-smuggling, monotonic glob-subsumption ratchet (incl. inverted relaxations and 2-step `parent_controls_floor` defense), 6-layer read-allowed/write-denied precedence across 3 planes, human-only `/dev/tty` `cortex policy` with 4-digit PIN on weakening ops, bounded flag-free `git switch -c`, and internal-crate `publish = false` SemVer policy.
- **Compatibility & rollout:** Ships as `v3.10.0` (`MINOR`, `0` DB migrations, byte-identical `v1.1` compatibility, solo-safe defaults); repos adopting `"1.2"` must pin `CORTEX_CI_IMAGE` to `v3.10.0+` before committing a `v1.2` lockfile.
