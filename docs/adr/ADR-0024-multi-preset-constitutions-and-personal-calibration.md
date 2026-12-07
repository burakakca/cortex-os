---
uid: ADR-0024
title: "Orthogonal multi-preset constitutions, PolicyControls reconciliation, and decoupled personal ZPD calibration"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-07
review_horizon_days: 180
path_globs:
  - crates/cortex-core/src/exocortex.rs
  - crates/cortex-core/src/exocortex_calibrate.rs
  - crates/cortex-core/src/policy_ratchet/mod.rs
  - crates/cortex-core/src/policy_ratchet/controls.rs
  - crates/cortex-core/src/policy_ratchet/profile.rs
  - crates/cortex-core/src/policy_ratchet/presets.rs
  - crates/cortex-core/src/policy_ratchet/lockfile.rs
  - crates/cortex-cli/src/calibrate.rs
  - crates/cortex-cli/src/calibrate_personal.rs
  - crates/cortex-cli/src/commands/mod.rs
  - crates/cortex-cli/src/commands/init_cmd.rs
  - crates/cortex-cli/src/commands/policy_cmd.rs
  - crates/cortex-cli/src/commands/policy_cmd_ops.rs
  - crates/cortex-cli/src/commands/governance/mod.rs
  - crates/cortex-cli/src/commands/governance/calibrate_cmd.rs
  - crates/cortex-cli/src/cli.rs
  - crates/cortex-cli/src/cli/args_governance.rs
risk_tags:
  - security
  - governance
  - policy-ratchet
  - constitution
  - one_way_door
cortex_stamp: 57b643da7177ce80a3de6aabb35a76805dc35acbef8436c1c2bfc07c7e431c0e
stamped_blake3: 57b643da7177ce80a3de6aabb35a76805dc35acbef8436c1c2bfc07c7e431c0e
stamped_at: 2026-12-07T08:53:11.810423000Z
cortex_bound_blake3: 9fdf455c3a9e753c0c1c9f100cb2bfe7fd5dc8057cdb1d240fd9b3dc96c08e4c
---

# ADR-0024: Orthogonal Multi-Preset Constitutions, `PolicyControls` Reconciliation, and Decoupled Personal ZPD Calibration

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` governance-bootstrap and policy-reconciliation contract (`0` SQLite schema migrations — `CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5` unchanged; `policy.lock.json` remains `schema_version = "1.3"` with full N-1 `"1.1"`/`"1.2"`/`"1.3"` compatibility; `Constitution` remains `version: "3.3"`): introduces orthogonal `--template strict|balanced|startup` × `--preset web-saas|systems-security|library-sdk|data-ml|minimal` constitution generation and `PolicyControls` reconciliation while preserving `web-saas` as `Constitution::default_profile()`, enforcing monotonic ratchet checks against existing lockfiles and parent floors, and decoupling `cortex calibrate --personal` from the 12-dilemma repository calibration matrix. Rule-pack schema/lifecycle evolution is governed separately in **`ADR-0025`**; SRT sandbox egress allowlists are governed separately in **`ADR-0026`**. Sealed `ADR-0001`..`ADR-0023` remain strictly byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, anchored to `AX-005`, `ADR-0011`, `ADR-0018`, `DEC-49AF277CBD37`, and `rust-governance-kernel` cartridge invariants); every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

`cortex init --template strict|balanced|startup` previously coupled governance strictness directly to a single hardcoded multi-tenant SaaS constitution (`web-saas` payment/OIDC/`tenant_id` axioms and guardians). Systems libraries, security kernels, ML pipelines, and blank-slate repositories had to either accept mismatched SaaS axioms or manually edit `_genesis/constitution.yaml` and reconcile `PolicyControls::required_axiom_ids` to avoid `POLICY_AXIOM_MISSING` failures under `policy.lock.json`.

Simultaneously, `cortex calibrate --personal` still forced developers through the 12-dilemma repository constitution matrix — silently discarding 8 normative repository dilemmas while restricting personal profiles to hardcoded domain lists and a binary language toggle — even though `ADR-0003` established strict separation between the repository Enforcement Plane (`_genesis/constitution.yaml`, sealed by `policy.lock.json`) and the personal Cognitive Plane (`$CORTEX_HOME/profile.yaml`).

Separating strictness (`--template`) from domain archetype (`--preset`) and decoupling personal Zone-of-Proximal-Development (ZPD) calibration eliminates domain mismatch and silent dilemma loss without weakening the monotonic policy ratchet or breaking N-1 digests.

## Decision

### 1. Orthogonal `--template` × `--preset` Matrix

Separate repository initialization into two orthogonal axes:

1. **Governance Rigor Axis (`--template strict|balanced|startup`, defaulting to `balanced` when `--preset` is supplied alone):**
   - Owns all operational `PolicyControls` bounds (`max_fanout_files`, `min_ast_nodes`, `min_normalized_tokens`, `quorum_two_way_door`, `quorum_one_way_door`, `allow_inline_suppressions`, `egress_mode`, `protected_paths_tier2a` [`{"scripts/**"}` for `strict`, `{}` otherwise], `external_host_policy`, and `git_local_write_policy`).
   - Modulates domain axiom posture uniformly across non-minimal presets:
     - `balanced`: `3` domain axioms (`AX-001`..`AX-003`), all `one_way_door`, `180`-day review horizon, preset base weights and guardian severities.
     - `startup`: `90`-day review horizon; `AX-001` remains `one_way_door`; `AX-002`..`AX-003` relax to `two_way_door`; secondary `HIGH` guardians relax to `MODERATE`.
     - `strict`: all domain axioms `one_way_door` with `90`-day review horizon and elevated weights (capped at `0.99`), all `guardian_watch` entries elevated to `STRICT`, and appends strict governance axiom `AX-004` (`one_way_door`, `90`-day horizon).
2. **Domain Archetype Axis (`--preset web-saas|systems-security|library-sdk|data-ml|minimal`):**
   - Owns repository-neutral `identity.profile`, domain-specific `expertise_map.guardian_watch`, and starter `axioms` (`AX-001`..`AX-003` in English default). All `5` explicit presets emit `mastery: []` and `active_growth: []` so workstation-personal ZPD data lives strictly in `$CORTEX_HOME/profile.yaml`, while legacy `Constitution::default_profile()` and `build_constitution_from_template(kind, project_id)` (when `--preset` is omitted) retain their existing byte-compatible fields with `preset: None`:
     - `web-saas`: multi-tenant payment/auth idempotency and parameterized SQL, open-protocol identity/tenant isolation, Rule of Three; privacy/crypto/compliance (`STRICT`) and cloud egress/token economics (`HIGH`) guardians.
     - `systems-security`: fail-closed I/O and symlink-free path isolation, minimal audited `unsafe`/FFI and constant-time crypto, N-1 wire/storage compatibility and Rule of Three; memory safety/FFI/symlink isolation (`STRICT`) and cryptographic/privilege/supply-chain (`STRICT`) guardians.
     - `library-sdk`: SemVer public API and wire-contract stability, minimal deterministic zero-global-state interfaces, transitive dependency/license/attack-surface discipline; public API SemVer (`STRICT`) and transitive dependency/supply-chain (`HIGH`) guardians.
     - `data-ml`: deterministic dataset/model digests and zero PII/secret leakage, reproducible offline eval benchmarks and schema validation, bounded compute/memory/egress and idempotent checkpoints; PII/provenance/model integrity (`STRICT`) and compute budgets/schema drift (`HIGH`) guardians.
     - `minimal`: blank-slate governance (`mastery: []`, `active_growth: []`, `guardian_watch: []`, `axioms: []`, including under `strict` so operators supply their own axioms without inheriting unrelated templates).

### 2. Canonical `ConstitutionPreset` Encoding, Byte-Stability & Zero Legacy Churn

1. **Single Canonical `kebab-case` Wire & Digest Representation:** Lock `ConstitutionPreset` to `#[serde(rename_all = "kebab-case")]` (`"web-saas"`, `"systems-security"`, `"library-sdk"`, `"data-ml"`, `"minimal"`) uniformly across Serde JSON (`Constitution::canonical_blake3()`), `_genesis/constitution.yaml` (serialized as a quoted scalar only when `Some`, omitted when `None`; `yaml_lite` accepts both quoted and unquoted canonical kebab-case values and rejects empty or unknown values fail-closed), CLI arguments, and `policy.lock.json` `hierarchy` entries (`"preset:<kebab-name>"`).
2. **Optional `preset` Field With `None` Default & Byte-Identical `default_profile()`:** Add `#[serde(default, skip_serializing_if = "Option::is_none")] pub preset: Option<ConstitutionPreset>` to `Constitution` (`version: "3.3"` unchanged). `Constitution::default_profile()` MUST retain `web-saas` content with `preset: None` so:
   - `Constitution::default_profile().canonical_blake3()` remains 100% byte-identical for all existing tests and attestations.
   - `cortex upgrade` (`KeyManagedConstitution` key merge) does NOT inject a new top-level `preset:` key into existing workspaces' `_genesis/constitution.yaml` and never triggers spurious `policy.lock.json` `constitution_blake3` drift.
3. **Legacy Constructors & `cortex calibrate --project` Preset Preservation:** `PolicyControls::from_template(kind)`, `build_constitution_from_template(kind, project_id)`, and `calibrate_constitution_from_answers` (12 project dilemmas) remain intact for backward compatibility. `ConstitutionDoc` in project calibration MUST include `#[serde(default, skip_serializing_if = "Option::is_none")] pub preset: Option<ConstitutionPreset>`. In `preserve_existing_team_fields`:
   - Always preserve `project_id` and `scip_sensitivity` (even when `--reset-axioms` is passed), and preserve `existing.preset` whenever `--reset-axioms` is not passed.
   - When `!reset_axioms && existing.preset == Some(ConstitutionPreset::Minimal)`, preserve empty `axioms: []` and `guardian_watch: []` verbatim rather than injecting default `web-saas` axioms or guardians.
   - When `--reset-axioms` is passed on a non-`web-saas` preset (replacing repository axioms with 12-dilemma `web-saas` axioms), clear `preset = None` so `_genesis/constitution.yaml` never carries a contradictory `preset:` tag.

### 3. Reconciled `PolicyControls` Matrix & Monotonic Ratchet Enforcement

1. **Zero `policy.lock.json` Schema Bump (`schema_version = "1.3"`):** Keep `policy.lock.json` at `schema_version = "1.3"` (`15` `PolicyControls` fields unchanged, preserving N-1 `"1.1"`/`"1.2"`/`"1.3"` canonical hashing and anti-smuggling guards). Record the selected preset as `"preset:<kebab-name>"` in `hierarchy` when explicitly selected; `_genesis/constitution.yaml`'s `preset` field is already cryptographically bound by `constitution_blake3`.
2. **Reconciled Controls (`PolicyControls::from_template_and_preset`):**
   - `required_axiom_ids`: `{AX-001}` (`startup`), `{AX-001..AX-003}` (`balanced`), `{AX-001..AX-004}` (`strict`) for `None` or any non-minimal domain preset; **`{}`** across all 3 templates for `Some(Minimal)` so `--template strict --preset minimal --write-policy-lock` satisfies `check_required_axioms` while enforcing strict operational bounds.
   - `rule_severities`: **`{}`** across all `15` `(template, preset)` combinations (enforceable AST/SCIP rules are installed explicitly via rule packs, never assumed absent on disk).
   - `protected_paths_tier1`: **`{}`** across all `15` combinations (avoids phantom repository-layout globs and cross-preset ratchet conflicts; repository-specific Tier-1 paths are added explicitly via `cortex policy protect`).
3. **Strict Monotonicity, Floor Preservation & Anti-Drift Guards:**
   - For every fixed preset `P`, `Startup(P) <= Balanced(P) <= Strict(P)` monotonically under `merge_policy_ratchet`.
   - For every fixed template `T`, `Minimal(T) <= DomainPreset(T)` monotonically; relaxing any control against an existing `policy.lock.json` fails closed with `POLICY_RATCHET_VIOLATION` (`EXIT 78`) unless explicit `--force-reset-policy` is supplied (and in team repositories with `_genesis/maintainers.toml`, policy relaxations remain subject to maintainer co-signing via `cortex policy sign` enforced by `cortex ci-check`).
   - **Unconditional `--parent-policy` Enforcement:** Explicit `--parent-policy` represents an organization/L1 floor and MUST ALWAYS be enforced monotonically even when `--force-reset-policy` is supplied — `--force-reset-policy` resets only the workspace's own prior `policy.lock.json`, never an explicit `--parent-policy`.
   - **Upfront Clobber-Before-Fail Prevention in `cortex init`:** Whenever `policy.lock.json` exists on disk (checked via `symlink_metadata`/verification; exempting `--contributor` and explicit custom constitution-output override paths) and `--template` or `--preset` is supplied **without** `--write-policy-lock`, refuse upfront **before** mutating `_genesis/constitution.yaml` — regardless of whether `--force-reset-policy` is set.
   - **`parent_controls_floor` Preservation & v1.3 Materialization in `cortex init --write-policy-lock`:** When `policy.lock.json` already exists and `--force-reset-policy` is absent, verify it via `verify_policy_lock_nofollow` (failing closed `EXIT 78` on tamper, symlink, or unsupported schema), call `materialize_v1_3_defaults()` on both `existing.effective_controls` and `existing.parent_controls_floor` if `schema_version != "1.3"`, ratchet `candidate` against BOTH `existing.effective_controls` AND `existing.parent_controls_floor` (and ratchet any existing floor against explicit `--parent-policy` if supplied), and persist the resulting `parent_controls_floor` so tightening a locked repository never silently strips its floor.
   - **Default Reconciliation Without Flags:** When `cortex init --write-policy-lock` runs with no preserved lockfile and neither `--template` nor `--preset`, reconcile default `Balanced` controls against on-disk `constitution.preset` (so a `minimal` workspace initializes `required_axiom_ids = {}` cleanly rather than failing `POLICY_AXIOM_MISSING`).
   - **`cortex policy --init-baseline` Parity:** Reconcile `startup|balanced|strict` baselines via `PolicyControls::from_template_and_preset(kind, constitution_on_disk.then_some(constitution.preset).flatten())`, restrict `PolicyInitBaseline::Minimal` auto-populated `required_axiom_ids` strictly to `Reversibility::OneWayDoor` axioms (so unlocked `startup` constitutions with `two_way_door` `AX-002..AX-003` do not fail `POLICY_AXIOM_REVERSIBILITY_DOWNGRADED`), and run `verify_workspace_axioms_for_controls` whenever a new lockfile is created.

### 4. Decoupled Personal ZPD Calibration (`cortex calibrate --personal`)

1. **Dedicated 5-Question Personal Wizard, Non-Interactive Flags & Exact Conflict Matrix:**
   - Interactive `cortex calibrate --personal` (when neither `--defaults`, `--answers`, nor explicit personal flags are passed) runs a dedicated 5-question personal ZPD flow covering strictly: (1) role/profile title, (2) primary language tag, (3) preserve English technical terms toggle, (4) `mastery` domains (`domain[:LEVEL]`), and (5) `active_growth` domains (`domain[:TARGET_LEVEL]`) — zero project axiom, `guardian_watch`, quorum, or review-horizon questions.
   - Add deterministic non-interactive flags on `calibrate` (`--profile`, `--lang`, `--no-preserve-english-terms`, repeatable `--mastery`, repeatable `--growth`) valid strictly with `--personal`.
   - **Strict Conflict Matrix:** Reject fail-closed (`CLI_USAGE_ERROR`): (a) `--personal` combined with any of `--project`, `--force`, `--reset-axioms`, or `--db`; (b) any personal-only flag (`--profile`, `--lang`, `--no-preserve-english-terms`, `--mastery`, `--growth`) without `--personal` or combined with `--answers` or `--defaults`.
   - **Deterministic Partial-Flag & `domain[:LEVEL]` Semantics:** When one or more personal flags are passed non-interactively, load any existing verified `$CORTEX_HOME/profile.yaml` as the base (falling back to neutral defaults when absent) and update only the supplied fields so `--personal --lang tr` never wipes prior `mastery`/`active_growth` entries. Parse `<DOMAIN[:LEVEL]>` using `rsplit_once(':')` (defaulting omitted levels to `"SENIOR_PLUS"` for `--mastery` and `"ARCHITECT"` for `--growth`, rejecting empty domain/level tokens, control bytes, or oversized inputs fail-closed).
   - Preserve `cortex calibrate --personal --defaults` and legacy programmatic APIs for backward compatibility.
2. **Strict Plane Isolation, Hardened Writers & `StatelessZeroDb`:**
   - `cortex calibrate --personal` writes strictly to `$CORTEX_HOME/profile.yaml` (`0700` directory / `0600` file), validated via `PersonalProfile` with `#[serde(deny_unknown_fields)]` rejecting `axioms`, `guardian_watch`, `preset`, `project_id`, `scip_sensitivity`, or unknown keys.
   - Harden both `write_personal_profile_yaml` and `Constitution::write_to_workspace_nofollow` to enforce `O_NOFOLLOW | O_NONBLOCK`, `create_new` CSPRNG temp naming with atomic rename, full ancestor symlink-chain verification, and EUID ownership verification on target directories and files.
   - Never require a Git workspace or valid `cwd` when `--cortex-home` is explicitly set (display `<cortex_home>/profile.yaml` as the `/dev/tty` PIN attestation target), enforce `CommandInitPolicy::StatelessZeroDb` whenever `personal` is set (`a.db.is_some() && !a.personal` for DB mode), and never mutate `_genesis/constitution.yaml`, `.cortex/managed.lock.json`, or `policy.lock.json`.
3. **`ADR-0022` Clap Parity:** All new options are strictly flags on existing `MutatingForbidden` leaf commands (`init` and `calibrate`), introducing zero new subcommands under `init`/`calibrate`, zero root `Cli` flags, and zero Clap aliases.

## Relationship to Prior ADRs / Amended Clauses

Narrow amendment only: YAML `supersedes` is omitted and sealed `ADR-0001`..`ADR-0023` remain strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0003`** (Enforcement vs. Cognitive Plane) | Extends personal-profile separation by decoupling `cortex calibrate --personal` from the 12-dilemma repository matrix into a dedicated personal ZPD flow targeting strictly `$CORTEX_HOME/profile.yaml`. | `PersonalProfile` `deny_unknown_fields` rejection of `guardian_watch`/`axioms`, per-request runtime overlay without mutating shared `ArcSwap<Constitution>`, and strict Enforcement Plane precedence. |
| **`ADR-0011` / `ADR-0020` / `ADR-0021`** (`PolicyControls` v1.2/v1.3 & Ratchet) | Adds `PolicyControls::from_template_and_preset` reconciling `required_axiom_ids` for `minimal` while keeping `policy.lock.json` at `schema_version = "1.3"`, empty `rule_severities`/`protected_paths_tier1`, and monotonic ratchet + `parent_controls_floor` preservation on existing lockfiles. | Exact 15-field `PolicyControls` v1.3 canonical digest, N-1 `"1.1"`/`"1.2"` verification and anti-smuggling guards, `check_required_axioms` statement/reversibility floors, `external_host_policy`, and `git_local_write_policy`. |
| **`ADR-0018`** (`KeyManagedConstitution` Upgrade Lifecycle) | Preserves `preset: None` in `Constitution::default_profile()` so existing workspaces experience zero unsolicited `preset:` key injection during `cortex upgrade`. | Category A protection on `_genesis/constitution.yaml`, `manifest_schema: 1`, `prefs_schema: 1`, and verified `policy.lock.json` reseal pipeline. |
| **`ADR-0022`** (Clap-Derived Shell CLI Boundary) | Keeps `init` and `calibrate` as `MutatingForbidden` leaf commands with flags-only extensions (zero new subcommands, zero aliases). | Exhaustive recursive Clap `Cli::command()` parity check, zero alias/inference invariant, and binary `/dev/tty` enforcement. |

## Alternatives Considered

1. **Bump `policy.lock.json` to `schema_version = "1.4"` With a Dedicated `preset` Field in `PolicyControls`:** Rejected (`AX-005`) — adds another lockfile schema version, canonical hash path, and anti-smuggling key set without security benefit, because `_genesis/constitution.yaml` is already sealed by `constitution_blake3` and `required_axiom_ids` already expresses the enforcement contract directly.
2. **Pre-Populate `rule_severities` or `protected_paths_tier1` Per Preset:** Rejected — locking AST rule IDs that are not yet installed in `.cortex/rules/` or hardcoding repository-specific path globs causes immediate `POLICY_RULE_MISSING` failures and phantom Tier-1 path blocks on heterogeneous repositories.
3. **Add `cortex calibrate personal` as a Nested Subcommand:** Rejected — turns `calibrate` from a leaf into a subcommand group, breaking existing `cortex calibrate --personal` scripts and unnecessarily expanding the `ADR-0022` CLI dispatch surface.

## Steelman Coverage

Counter-thesis (`AX-005`, `ADR-0011`, `ADR-0018`, `DEC-49AF277CBD37`) and all live blind spots (`cortex_steelman_challenge`, `one_way_door`):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: Axiom Tension (AX-005)]` Zero premature abstraction & N-1 compatibility** | The 5 presets correspond directly to concrete repository archetypes (`web-saas`, `systems-security`, `library-sdk`, `data-ml`, `minimal`) with canonical `kebab-case` encoding and zero schema version bump (`policy.lock.json` stays `"1.3"`, `Constitution` stays `"3.3"`, SQLite stays `user_version = 5`, `default_profile().canonical_blake3()` stays byte-identical). |
| **`[2: Guardian Scope (STRICT)]` Human-only authority, cryptography & policy ratchet** | Explicit `--parent-policy` is enforced unconditionally even under `--force-reset-policy`; `init --write-policy-lock` verifies existing lockfiles, materializes v1.3 defaults on both `effective_controls` and `parent_controls_floor`, ratchets against both, and persists `parent_controls_floor`; mutating `_genesis/constitution.yaml` without `--write-policy-lock` against an active lockfile is refused upfront regardless of `--force-reset-policy`; team relaxations require `cortex policy sign` verified in `cortex ci-check`. |
| **`[3: Revoked Precedent (DEC-49AF277CBD37)]` Strict Enforcement vs. Cognitive Plane separation** | `cortex calibrate --personal` is structurally isolated from the Enforcement Plane: `PersonalProfile` uses `#[serde(deny_unknown_fields)]` to reject `axioms`, `guardian_watch`, `preset`, `project_id`, and `scip_sensitivity`, writes only `$CORTEX_HOME/profile.yaml`, rejects project-mutation flags fail-closed, and preserves `StatelessZeroDb`. |
| **`[rust-governance-kernel]` Symlink safety, `O_NOFOLLOW`, human authority, egress, zero-`unsafe`, modularity, N-1** | Both `write_personal_profile_yaml` and `Constitution::write_to_workspace_nofollow` are hardened with `O_NOFOLLOW | O_NONBLOCK`, `create_new` CSPRNG atomic rename, ancestor symlink-chain, and EUID checks; `init`/`calibrate` stay `MutatingForbidden` for agents; `egress_mode` stays fail-closed (`strict` -> `strictly_local`, `balanced`/`startup` -> `cloud_llm`); zero `unsafe` code; preset and personal calibration modules keep all new files within modularity ceilings and shrink legacy monoliths. |

## Consequences

- **One-way-door commitments:** `ConstitutionPreset` (`web-saas`, `systems-security`, `library-sdk`, `data-ml`, `minimal`, canonical `kebab-case`) is orthogonal to `PolicyTemplateKind` (`strict`, `balanced`, `startup`); `Constitution::default_profile()` remains `web-saas` with `preset: None`; all 5 presets emit empty `mastery`/`active_growth`; `PolicyControls::from_template_and_preset` sets `required_axiom_ids = {}` exclusively for `minimal` while keeping `rule_severities = {}`, `protected_paths_tier1 = {}`, unconditional `--parent-policy` enforcement, `parent_controls_floor` preservation, and monotonic ratchet checks across all `15` combinations; `calibrate --personal` targets strictly `$CORTEX_HOME/profile.yaml` decoupled from the 12-dilemma repository matrix.
- **Verification contract:** Verify via unit and integration tests: (1) all `15` `(template, preset)` combinations generate valid constitutions passing `check_required_axioms` and `kebab-case` `yaml_lite`/`serde_yaml`/`canonical_blake3` round-trips; (2) `Startup(P) <= Balanced(P) <= Strict(P)` and `Minimal(T) <= DomainPreset(T)` ratchet monotonicity holds, downgrading an existing lockfile to `minimal` fails closed (`EXIT 78`), `parent_controls_floor` is preserved across `init --template/--preset --write-policy-lock`, explicit `--parent-policy` cannot be bypassed by `--force-reset-policy`, and `--template`/`--preset` without `--write-policy-lock` refuses upfront before mutating `_genesis/constitution.yaml`; (3) `Constitution::default_profile().canonical_blake3()` and `cortex upgrade` key-merge remain byte-identical, `calibrate --project` preserves `minimal`'s empty axioms/guardians without `--reset-axioms` and clears `preset` on `--reset-axioms`, and `policy --init-baseline` works cleanly on both `minimal` and `startup` constitutions; (4) `calibrate --personal` works interactively (5-question wizard) and non-interactively (`--profile`/`--lang`/`--mastery`/`--growth` preserving unmodified fields) outside a Git repo with `0600` atomic `O_NOFOLLOW | O_NONBLOCK` + EUID checks, enforces the full flag-conflict matrix, and leaves `_genesis/constitution.yaml` untouched; and (5) recursive `ADR-0022` Clap parity passes with zero drift.
