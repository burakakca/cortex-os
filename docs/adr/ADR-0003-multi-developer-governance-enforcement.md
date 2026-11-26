---
uid: ADR-0003
title: Multi-developer governance enforcement, personal ZPD separation, and live context wiring
epistemic_status: HUMAN_VERIFIED
sensitivity: public
reversibility: one_way_door
cortex_stamp: 4d3c23585e99fa266a38f9a05040878643fae10432aa32358aae5e17295f1e1d
stamped_blake3: 4d3c23585e99fa266a38f9a05040878643fae10432aa32358aae5e17295f1e1d
stamped_at: 2026-11-26T09:03:50.083556000Z
---

# ADR-0003: Multi-Developer Governance Enforcement, Personal ZPD Separation & Live Context Wiring

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `cortex_stamp`, `stamped_at`).
- **Target rollout:** Incremental 3-phase delivery after human approval (`Phase 1 / P0` -> verify -> `Phase 2 / P1` -> verify -> `Phase 3 / Docs`).
- **Steelman:** `cortex_steelman_challenge` run 2026-11-26 11:58 (+03:00), anchored to `DEC-40EE15A55178` (`ADR-0001`) and `DEC-6D43A71FF8FB` (`ADR-0002`), with cartridges `security-stride` and `finops-llm` active. Every blind spot raised is answered in [Steelman coverage](#steelman-coverage).

## Context

An adversarial codebase and documentation audit of `CORTEX-OS` (`v3.7.1`) exposed a structural gap between the multi-developer governance building blocks already present in `crates/cortex-core` and their actual runtime enforcement:

1. **Blurred Normative vs. Pedagogical Planes (`constitution.yaml` vs. `profile.yaml`):**
   - `PersonalProfile` (`~/.cortex/profile.yaml`) is loaded only inside `cortex init` (`commands/init_cmd.rs:159-177`) into an ephemeral engine that syncs only `axioms` (untouched by the overlay) and exits. Live MCP calls (`serve/backend_ops.rs:50,159`) and `stateless_fallback` never load it; `load_default_home_nofollow` ignores `CORTEX_HOME`; and `merge_personal_profile_into_constitution` (`policy_ratchet.rs:615-617`) allows a workstation-local profile to replace repository `guardian_watch` red lines.
2. **Policy Ratchet Enforcement Illusion (`policy.lock.json`):**
   - `PolicyControls` defines 9 monotonic controls (`policy_ratchet.rs:71-81`), but 6 of 9 (`egress_mode`, `quorum_two_way_door`, `quorum_one_way_door`, `allow_inline_suppressions`, `rule_severities`, `required_axiom_ids`) have zero runtime readers.
   - `verify_policy_lock_nofollow` runs only in `cortex init` and `cortex ci-check` (skipped on unborn HEAD and bypassed on unverified base fallback), never in `cortex serve`, `approve`, `decide`, `critic`, `doctor`, or harness `stop_gate`.
   - `snapshot_workspace_policy_digests` seals `_genesis/constitution.yaml` and `.cortex/rules/**`, omitting `_genesis/maintainers.toml` and `.cortex-pack/*.pack`.
3. **Broken Live Context-Driven Activation (`path_globs`, `active_paths`, `changed_files`, `.cortex-pack`):**
   - `md_sync.rs` strips YAML frontmatter before storing `nodes.body` (`MarkdownFrontmatter` omits `path_globs`), causing frontmatter-scoped ADRs to degrade silently to `Unscoped`.
   - MCP `recall_context` (`additionalProperties: false`) omits `active_paths`, and all 6 harness hooks pass hardcoded `Vec::new()` (`hooks_common.rs:253`).
   - `exec_steelman` passes `&[]` for `changed_files` to `enrich_steelman_with_packs`, and `critic.rs:1052` invokes unscoped `query_one_hop_neighbors_for_files` (`namespace = ""`), returning 0 rows on `ws:<32-hex>` workspaces.
   - `route_packs_for_context` awards unbounded `+40` per changed file vs. `+12` for a `STRICT` `guardian_watch` domain and truncates silently at `MAX_ACTIVE_PACKS = 2` with no `dropped_packs` telemetry, enabling multi-file PRs to evict `STRICT` security cartridges.
4. **Multi-Team Authority, Calibration & Socratic Gaps (Phase 2 / P1):**
   - `_genesis/maintainers.toml` `role` is unused metadata; flat M-of-N quorum allows non-security/non-DBA maintainers to approve high-risk domain ADRs; scalar `cortex_sig` deadlocks Git ADRs when `quorum >= 2`; quorum-1 unsigned TTY fallbacks diverge across `approve`, `decide`, `adr_sync`, `tui`, `promote_verify`, and `stateless_fallback`.
   - Two divergent 12-dilemma calibration engines exist (`calibrate.rs` vs. `exocortex.rs`), `execute_socratic_explain` forces `is_active_growth_topic = true` whenever `active_growth` is non-empty and uses only `.first()`, `sync_constitution_axioms_into_store` skips updated `AX-*` axioms, and `.cortex/rules/**` recursion differs across CLI subcommands.

## Decision

### 1. Target Layered Model: Enforcement Plane vs. Cognitive Plane + Orthogonal RBAC Axis

`CORTEX-OS` strictly separates **normative governance** (monotonic ratchet, Git/lockfile-verified, shared by all team members) from **personal cognitive scaffolding** (workstation-local, strictly non-authoritative), plus an **orthogonal approval-authority axis**:

| Plane / Layer | Artifacts | Scope & Ratchet Rule |
| :--- | :--- | :--- |
| **L1 — Org Policy Floor** *(Enforcement)* | `org-policy.yaml` (`--parent-policy`) | Immutable floor for all 9 `PolicyControls`, mandatory `required_axiom_ids`, and org baseline. Child layers can only tighten. |
| **L2 — Project Governance Root** *(Enforcement)* | `_genesis/constitution.yaml` *(project axioms + `guardian_watch`)*, `_genesis/maintainers.toml`, `policy.lock.json` (`schema_version: "1.1"`) | Repo-wide shared invariants sealed by `BLAKE3` (`constitution`, `.cortex/rules/**`, `maintainers.toml`, `.cortex-pack/*.pack`) and verified fail-closed across runtime and CI. |
| **L3 — Service / Bounded Context** *(Enforcement — deferred to P2, optional)* | `services/<svc>/.cortex/service.yaml` | Zero files in single-service repos; deferred under `AX-003` until multi-service monorepo consumers require sub-namespaces and multi-root SCIP. |
| **L4 — Discipline & Boundary Context** *(Enforcement & Context)* | `.cortex/rules/**`, `.cortex-pack/*.pack`, `path_globs`-scoped `docs/adr/*.md` (covering interface seams: `proto/**`, `openapi/**`, `migrations/**`, `infra/**`) | Context-driven activation via live `active_paths`, `changed_files`, and workspace-scoped SCIP 1-hop neighbors. Hard pack ceiling stays `MAX_ACTIVE_PACKS = 2` with a non-evictable `STRICT` Security slot and `dropped_packs` reporting. |
| **L5 — Personal Cognitive ZPD** *(Pedagogical — strictly non-authoritative)* | `$CORTEX_HOME/profile.yaml` *(fallback `~/.cortex/profile.yaml`, `<= 32 KiB`, `O_NOFOLLOW`)* | Carries **only** `version`, `identity`, and `expertise_map.{mastery, active_growth}`. Structurally **forbids** `guardian_watch`, `axioms`, `project_id`, and `PolicyControls`. Never committed to Git; merged read-only per request in `cortex serve`. |
| **Orthogonal Axis — Domain-Scoped RBAC & Veto** *(Phase 2 / P1)* | `_genesis/maintainers.toml` (`scopes`, `[[approval_policies]]`) + multi-sig ADR `cortex_sigs` | Backward-compatible extension enforcing domain-scoped `min_quorum`, `required_roles`, and `veto_roles` across `approve`, `decide`, `promote`, `md_sync`, `rule_packs`, and `relay_sync`. |

---

### 2. Phase 1 (P0) — Runtime Ratchet Enforcement & Live Context Wiring

Phase 1 delivers all P0 trust-boundary fixes with zero breaking impact on single-developer repos that do not use `policy.lock.json` and zero digest breakage on existing sealed ADRs (`ADR-0001`, `ADR-0002`):

1. **Non-Authoritative `PersonalProfile` & Live `cortex serve` Overlay:**
   - Replace `PersonalProfile.expertise_map: Option<ExpertiseMap>` with a strict `PersonalExpertiseOverlay { mastery, active_growth }` annotated with `#[serde(deny_unknown_fields)]` (and `#[serde(deny_unknown_fields)]` on `PersonalProfile`), so any attempt to put `guardian_watch`, `axioms`, or `project_id` in `profile.yaml` fails closed immediately on load.
   - Resolve `profile.yaml` from `$CORTEX_HOME/profile.yaml` first, falling back to `$HOME/.cortex/profile.yaml` (matching `CortexCoreBackend::resolve_effective_cortex_home`), enforcing `O_NOFOLLOW`, UID/regular-file checks, and `<= 32 KiB` cap. Surface symlink/tamper/parse errors fail-closed instead of `.ok().flatten()`.
   - Merge `PersonalProfile` live per request inside `serve/backend_ops.rs` (`exec_socratic` and `exec_steelman`) onto the workspace-loaded `Constitution` clone without mutating shared `ArcSwap<Constitution>` (`#100`), preserving `+0 MB` steady-state RAM.

2. **`policy.lock.json` `schema_version: "1.1"` & 9/9 `PolicyControls` Enforcement:**
   - Bump `POLICY_LOCK_SCHEMA_VERSION` to `"1.1"` and extend `PolicyLockfile` / `CanonicalLockPayload` with:
     - `maintainers_blake3: Option<String>` (`_genesis/maintainers.toml`, `O_NOFOLLOW`, `<= 64 KiB`), and
     - `packs_blake3: BTreeMap<String, String>` (`.cortex-pack/*.pack`, `O_NOFOLLOW`, `<= 512 KiB` per file).
   - Reject `"1.0"` or mismatched lockfiles fail-closed with `POLICY_LOCK_SCHEMA_MISMATCH` / `POLICY_TAMPER_DETECTED` (`EXIT 78`) and clear remediation (`cortex init --write-policy-lock`). Workspaces without `policy.lock.json` continue running with zero extra friction.
   - Change `compute_policy_lock` to return `Result<PolicyLockfile, String>` so `snapshot_workspace_policy_digests` tamper/symlink errors are never swallowed via `.unwrap_or(...)`.
   - Enforce `verify_policy_lock_nofollow` fail-closed (`EXIT 78`) across:
     - `cortex serve` (`HELLO` / workspace session validation and per-workspace Exocortex ops),
     - `cortex ci-check` (including unborn-HEAD protection and verifying `lock_blake3` on `base_policy_lock`),
     - `cortex approve`, `cortex decide`, `cortex critic`, and `cortex doctor` (new drift/tamper check).
   - Wire **all 9 `PolicyControls`** whenever a verified `policy.lock.json` is active:
     1. `min_ast_nodes`, `min_normalized_tokens`, `max_fanout_files` -> `ci-check` Tier 1 and `stop_gate` AST diff reconciliation.
     2. `egress_mode` -> `cortex serve` `HELLO` / RPC dispatch: if locked to `strictly_local`, reject `cloud_llm` sessions fail-closed (`PermissionDenied`).
     3. `quorum_two_way_door`, `quorum_one_way_door` -> monotonic floor (`max(lock_quorum, maintainers_quorum)`) in `approve`, `decide`, `promote`, `md_sync`, and `relay_sync`.
     4. `allow_inline_suppressions` -> if `false`, reject `--suppression-approved` bypass in `ci-check`.
     5. `rule_severities` -> verify every locked `rule_id` exists in loaded `.cortex/rules/**` with severity rank `>=` locked floor in `ci-check` and `rules lint`.
     6. `required_axiom_ids` -> verify every locked `AX-*` ID is present in `_genesis/constitution.yaml` in `init`, `ci-check`, `serve`, and `doctor`.

3. **Live `path_globs`, `active_paths`, and `changed_files` Wiring:**
   - Extend `MarkdownFrontmatter` (`md_sync.rs`) with `#[serde(default)] pub path_globs: Vec<String>` (supporting both inline `[a, b]` and YAML block bullet lists). Persist non-empty `path_globs` deterministically in the synced node payload (and/or dedicated `path_globs` extraction in `md_sync`) so `path_globs::apply_path_globs_filter_and_boost` filters out-of-scope ADRs and applies the `1.25x` boost without needing manual duplication in prose body.
   - Extend `AdrSignedMetadata` (`maintainers.rs`, `md_sync.rs`) with `#[serde(default, skip_serializing_if = "Vec::is_empty")] pub path_globs: Vec<String>`. Because `path_globs` is omitted from the canonical signing JSON whenever empty, **existing sealed ADRs (`ADR-0001`, `ADR-0002`) remain 100% cryptographically valid without re-stamping**, while any newly stamped ADR declaring `path_globs` binds its scope into `cortex_sig`.
   - Extend MCP `recall_context` (`inputSchema` + `RecallRequest` IPC) with optional `active_paths: Vec<String>` (bounded, validated relative/canonical paths; backward-compatible with older clients). Update `hooks_common.rs` and harness hook extractors to forward known active/edited workspace file paths instead of hardcoded `Vec::new()`.
   - Extend MCP `cortex_steelman_challenge` (`inputSchema` + `SteelmanRequest` IPC) with optional `changed_files: Vec<String>` and pass it to `enrich_steelman_with_packs` (`serve/backend_ops.rs`).
   - Fix `enrich_steelman_with_packs` (`critic.rs`) to accept `(namespace, egress_mode)` and call `query_one_hop_neighbors_for_files_scoped(conn, namespace, egress_mode, changed_files, 32)` instead of the unscoped `""` / `"strictly_local"` helper, closing both the 0-hit bug and potential `cloud_llm` sensitivity leakage.

4. **Hardened `.cortex-pack` Tag Router (Strict `MAX_ACTIVE_PACKS = 2` Preserved):**
   - Preserve the frozen `AC-04.1` / `finops-llm` ceiling **`MAX_ACTIVE_PACKS = 2`** (at most 2 active cartridges total, never 3).
   - Cap per-pack changed-file contributions (`MAX_FILE_GLOB_SCORE_PER_PACK = 80`, `MAX_FILE_TAG_SCORE_PER_PACK = 36`) so touching many files in one directory cannot score-flood out security/DB cartridges.
   - **Non-evictable `STRICT` Security/Compliance Slot:** Any matched pack (`total_score > 0`, and `concrete_score > 0` whenever explicit context exists) that aligns with a `STRICT` `guardian_watch` domain is classified as a protected guardian pack. The highest-ranked protected pack is guaranteed Slot 1 inside `MAX_ACTIVE_PACKS = 2`; remaining slot(s) go to the highest-ranked remaining candidates (`score DESC, priority DESC, pack_id ASC`).
   - Add `#[serde(default)] pub dropped_packs: Vec<RoutedPackSelection>` to `CriticEvaluationReport` (and `dropped_pack_ids: Vec<String>` to `SteelmanChallengeResponse` / `SteelmanResponse`) so overflow beyond 2 active packs is always explicitly visible to operators and agents.

---

### 3. Phase 2 (P1) — Multi-Team RBAC/Veto, Calibration Unification, Socratic Accuracy & Rule Parity

Implemented and verified in a separate second increment after Phase 1 passes all gates:

1. **Domain-Scoped Approval Policies & Multi-Sig Git ADRs (`maintainers.rs`, `md_sync.rs`, `adr_cmd.rs`):**
   - Backward-compatible `scopes = [...]` on `[[maintainers]]` and `[[approval_policies]]` (`name`, `path_globs`, `risk_tags`, `min_quorum`, `required_roles`, `veto_roles`) in `_genesis/maintainers.toml`.
   - Support `cortex_sigs: [...]` multi-signature arrays alongside legacy scalar `cortex_sig` so Git ADRs work cleanly when `quorum_one_way_door >= 2`.
   - Eliminate unsigned quorum-1 TTY fallbacks in `decide.rs`, `adr_sync.rs`, `tui/mod.rs`, `promote_verify.rs`, and enforce `effective_quorum` in `stateless_fallback/mod.rs`.
2. **Calibration Unification & Team Constitution Guard (`calibrate.rs`, `exocortex.rs`):**
   - Consolidate the two split-brain 12-dilemma engines into a single canonical definition; fix no-op `DIL-10`/`DIL-11` mappings and `project_id` preservation.
   - Add `cortex calibrate --personal` (writes `$CORTEX_HOME/profile.yaml` only) and require explicit `--project --force` before overwriting an existing team `_genesis/constitution.yaml` when `maintainers.toml` or `policy.lock.json` exists.
3. **Socratic ZPD Accuracy & Live Axiom Sync (`exocortex.rs`):**
   - Remove the `|| !constitution.expertise_map.active_growth.is_empty()` bug so `is_active_growth_topic` reflects real concept-to-growth overlap; select best-matching `mastery` / `active_growth` entries rather than `.first()`; honor `primary_language` (`tr`/`en`).
   - Fix `sync_constitution_axioms_into_store` to update existing `AX-*` nodes when statement, reversibility, or `review_horizon_days` changes in `_genesis/constitution.yaml`.
4. **Recursive `.cortex/rules/**` Parity:**
   - Align `rules lint`, `adr site`, and `cortex-admin` with the recursive directory traversal already used by `ci_check` and `policy_ratchet`.

---

### 4. Phase 3 — Documentation Architecture & Drift Cleanup

Implemented in a separate final increment after Phase 1 and Phase 2 pass all tests:

- Author `docs/team-and-multi-discipline-governance.md` documenting the layered model, Enforcement vs. Cognitive plane separation, multi-discipline context-driven activation, `.cortex-pack` vs. `RulePackManifest` distinction, and all 6 canonical annotated schemas (`--parent-policy`, `policy.lock.json` v1.1, `_genesis/constitution.yaml`, `_genesis/maintainers.toml`, `.cortex-pack`/`RulePackManifest`, `$CORTEX_HOME/profile.yaml` + `path_globs` ADR).
- Fix all 10 verified doc-vs-code drifts across `README.md`, `CHANGELOG.md`, `docs/*.md`, and status/amendment notes on `ADR-0001`/`ADR-0002`.

## Alternatives Considered

- **Expanding `MAX_ACTIVE_PACKS` from `2` to `3` (`1` Security + `2` Discipline):** Evaluated and **rejected** after `cortex_steelman_challenge` (`finops-llm` cartridge) flagged the `<= 2` worst-case token multiplier invariant (`AC-04.1`). Reserving Slot 1 inside the strict `<= 2` cap plus `dropped_packs` visibility achieves security non-eviction with zero token-budget inflation.
- **Adding a dedicated `.cortex/contracts.yaml` polyglot seam DSL in Phase 1:** Deferred under `AX-003` (Rule of Three). Fixing live `active_paths`/`changed_files` + `md_sync` frontmatter `path_globs` already covers cross-boundary interface paths (`proto/**`, `openapi/**`, `migrations/**`, `infra/**`) using existing primitives.
- **Allowing personal `profile.yaml` to append `guardian_watch` entries:** Rejected to maintain an unambiguous zero-overlap trust boundary between the Enforcement Plane (Git/lockfile-sealed) and the Cognitive Plane (unsealed local file).

## Steelman Coverage

All 9 blind spots raised by `cortex_steelman_challenge` (2026-11-26 11:58 +03:00, anchored to `DEC-40EE15A55178` / `ADR-0001` with `security-stride` and `finops-llm`) are explicitly addressed:

| Blind Spot | Architectural Answer |
| :--- | :--- |
| **`[1: Irreversibility & Failure Blast Radius]`** (`AX-001` rollback without data corruption or schema lock-in) | `cortex.sqlite` (`3.3.0-FINAL`) schema requires zero destructive migrations. `policy.lock.json` is explicitly versioned (`schema_version: "1.1"`) and atomically written (`O_NOFOLLOW` temp + `fsync` + `rename`); rollback is a clean Git revert + `cortex init --write-policy-lock`. `AdrSignedMetadata.path_globs` uses `skip_serializing_if = "Vec::is_empty"`, preserving 100% digest compatibility with existing sealed ADRs (`ADR-0001`, `ADR-0002`). MCP extensions (`active_paths`, `changed_files`) are strictly optional/additive. |
| **`[2: Security, Multi-Tenant Isolation & Compliance]`** | `PersonalProfile` structurally forbids `guardian_watch` and `axioms` (`#[serde(deny_unknown_fields)]`), preventing workstation-local weakening of compliance rules. `policy.lock.json` `egress_mode = "strictly_local"` is enforced fail-closed in `cortex serve` `HELLO`, blocking `cloud_llm` exfiltration of `local_only` state. `enrich_steelman_with_packs` switches from unscoped `""`/`"strictly_local"` to verified `(authorized_namespace, effective_egress_mode)`. |
| **`[3: Premature Abstraction & Operational Economics]`** (`AX-003` 3 concrete production use cases) | Grounded in 3 verified concrete failure classes audited in this repo: (a) multi-developer ZPD isolation without mutating shared `_genesis/constitution.yaml`, (b) runtime enforcement of already-defined `PolicyControls` and `policy.lock.json` across `serve`/`ci-check`/`approve`, and (c) live `path_globs`/`changed_files` wiring for existing `path_globs.rs` and `.cortex-pack/*.pack` engines. Monorepo `service.yaml` (L3) and `contracts.yaml` are explicitly deferred under `AX-003`. Per-request `profile.yaml` (`<= 32 KiB`) and lockfile checks add `< 1 ms` latency and `+0 MB` steady-state RAM. |
| **`[security-stride]` `tenant_id` / workspace binding (BOLA)** | `authorized_namespace` (`ws:<32-hex>`) continues to derive strictly from canonical `<common_git_dir>/cortex/ws_cap.token` (or canonical non-git root digest) during UDS `HELLO` — never from `profile.yaml`, unsigned `constitution.yaml` `project_id`, or LLM-controlled `active_paths`/`changed_files`. `enrich_steelman_with_packs` now binds SCIP 1-hop queries to this verified `authorized_namespace`. |
| **`[security-stride]` Symlink ancestor resolution & `O_NOFOLLOW`** | Every new file open (`$CORTEX_HOME/profile.yaml`, `_genesis/maintainers.toml`, `.cortex-pack/*.pack`, `policy.lock.json`) uses `verify_no_symlink_chain` + `O_RDONLY \| O_NOFOLLOW \| O_NONBLOCK`, strict regular-file + byte-cap checks, and fail-closed error propagation (removing `.ok().flatten()` error swallowing in `init_cmd.rs`). |
| **`[security-stride]` Zero dynamic SQL string concatenation** | All SQLite operations (`query_one_hop_neighbors_for_files_scoped`, `md_sync`, `sync_constitution_axioms_into_store`) use strictly parameterized `rusqlite::params!`; zero dynamic SQL concatenation is introduced. |
| **`[finops-llm]` Worst-case token multiplier (`<= 2` active packs, `max_retries = 2`)** | Hard ceiling stays strictly **`MAX_ACTIVE_PACKS = 2`** (unchanged) and `max_retries = 2` is untouched. Security non-eviction reserves Slot 1 *inside* the 2-pack cap rather than adding a 3rd pack, preventing any token-multiplier increase while surfacing overflow via compact `dropped_packs` metadata. |
| **`[finops-llm]` Fail-closed `cloud_llm` egress** | `PolicyControls.egress_mode` is now enforced in `cortex serve`: when `policy.lock.json` locks `strictly_local`, any `cloud_llm` session or unverified env override fails closed with `PermissionDenied`. `enrich_steelman_with_packs` propagates the session's `effective_egress_mode` into `cortex_code.sqlite` SCIP neighbor queries so `local_only` code symbols never leak into `cloud_llm` steelman responses. |
| **`[finops-llm]` Idempotency under failures** | `policy.lock.json` and `profile.yaml` writes remain atomic (`O_NOFOLLOW` temp + `fsync` + `rename`); `sync_constitution_axioms_into_store` (Phase 2) performs idempotent content-hash/field-diff upserts keyed by `AX-*` UID with zero duplicate rows; zero external metered API or LLM calls are added. |

## Consequences & Verification Gates

- **Zero solo-developer regression:** Workspaces without `policy.lock.json` or `_genesis/maintainers.toml` keep exact current zero-friction behavior, while gaining working live `$CORTEX_HOME/profile.yaml` and `path_globs` / `changed_files` context wiring.
- **Step-by-step verification gate:**
  - **Phase 1 Gate:** Full `cargo test --workspace` + dedicated regression tests for `PersonalProfile` `guardian_watch` rejection & live `serve` merge, `policy.lock.json` v1.1 digest sealing & 9/9 `PolicyControls` enforcement, `md_sync` frontmatter `path_globs` preservation with `ADR-0001`/`ADR-0002` digest stability, MCP/hook `active_paths` & `changed_files`, SCIP namespace/egress scoping in `enrich_steelman_with_packs`, and `STRICT` Security pack non-eviction + `dropped_packs`.
  - **Phase 2 Gate:** Full `cargo test --workspace` + domain-scoped RBAC/veto, multi-sig `cortex_sigs`, quorum-1 consistency, unified `calibrate --personal`, `socratic_explain`, axiom sync, and recursive rules parity tests.
  - **Phase 3 Gate:** `docs/team-and-multi-discipline-governance.md` + 10-point doc-drift remediation verified against live CLI/MCP schemas and tests.

## Human Sealing

```sh
cortex decide --title "ADR-0003 Multi-developer governance enforcement, personal ZPD separation, and live context wiring" --body "Strict Enforcement Plane (L1-L4) vs non-authoritative Cognitive Plane (L5 $CORTEX_HOME/profile.yaml without guardian_watch), policy.lock.json v1.1 sealing maintainers.toml and .cortex-pack with 9/9 PolicyControls enforced fail-closed across serve/ci-check/approve/decide/critic/doctor, live md_sync path_globs and MCP/hook active_paths + changed_files with SCIP namespace/egress scoping, strict MAX_ACTIVE_PACKS=2 with non-evictable STRICT Security slot + dropped_packs, and Phase 2 domain-scoped RBAC/multi-sig/calibrate/socratic parity." --reversibility one_way_door --sensitivity shareable
git add docs/adr/ADR-0003-multi-developer-governance-enforcement.md && cortex adr stamp --staged
git add docs/adr/ADR-0003-multi-developer-governance-enforcement.md && git commit -m "docs(adr): seal ADR-0003 multi-developer governance enforcement"
```
