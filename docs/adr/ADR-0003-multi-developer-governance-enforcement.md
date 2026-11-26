---
uid: ADR-0003
title: Enforcement vs. personal ZPD separation, policy.lock.json v1.1, and live context-scoped governance
epistemic_status: HUMAN_VERIFIED
sensitivity: public
reversibility: one_way_door
cortex_stamp: 8df7bab908759957b763e12d8ec3bbee29fe55697debd49d5759812f812e328d
stamped_blake3: 8df7bab908759957b763e12d8ec3bbee29fe55697debd49d5759812f812e328d
stamped_at: 2026-11-26T09:19:52.105700000Z
---

# ADR-0003: Enforcement vs. Personal ZPD Separation, `policy.lock.json` v1.1 & Live Context-Scoped Governance

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `cortex_stamp`, `stamped_at`).
- **Scope boundary:** Covers the normative vs. personal trust boundary, `policy.lock.json` `schema_version: "1.1"` runtime enforcement, live `path_globs`/`active_paths`/`changed_files` context wiring, and `.cortex-pack` router invariants. Domain-scoped RBAC / multi-sig ADR approval (`maintainers.toml`) is intentionally deferred to a separate atomic ADR (`ADR-0004`); `two_way_door` bugfixes and documentation tasks remain outside this ADR.
- **Steelman:** `cortex_steelman_challenge` run 2026-11-26 11:58 (+03:00), anchored to `DEC-40EE15A55178` (`ADR-0001`) and `DEC-6D43A71FF8FB` (`ADR-0002`), with cartridges `security-stride` and `finops-llm` active. Every blind spot raised is answered in [Steelman coverage](#steelman-coverage).

## Context

An adversarial codebase audit of `CORTEX-OS` (`v3.7.1`) exposed three coupled trust-boundary and wiring failures in multi-developer workspaces:

1. **Blurred Normative vs. Pedagogical Planes (`constitution.yaml` vs. `profile.yaml`):**
   - `PersonalProfile` (`~/.cortex/profile.yaml`) is loaded only inside `cortex init` (`commands/init_cmd.rs:159-177`) into an ephemeral engine that syncs only `axioms` (untouched by the overlay) and exits. Live MCP calls (`serve/backend_ops.rs:50,159`) and `stateless_fallback` never load it; `load_default_home_nofollow` ignores `CORTEX_HOME`; `init_cmd.rs:171` silently swallows symlink/tamper errors via `.ok().flatten()`; and `merge_personal_profile_into_constitution` (`policy_ratchet.rs:615-617`) lets a workstation-local profile overwrite repository `guardian_watch` red lines.
2. **Policy Ratchet Enforcement Illusion (`policy.lock.json`):**
   - `PolicyControls` defines 9 monotonic controls (`policy_ratchet.rs:71-81`), yet 6 of 9 (`egress_mode`, `quorum_two_way_door`, `quorum_one_way_door`, `allow_inline_suppressions`, `rule_severities`, `required_axiom_ids`) have zero runtime readers.
   - `verify_policy_lock_nofollow` runs only in `cortex init` and `cortex ci-check` (skipped on unborn `HEAD` and bypassed on unverified base fallback), never in `cortex serve`, `approve`, `decide`, `critic`, `doctor`, or harness `stop_gate`.
   - `snapshot_workspace_policy_digests` seals `_genesis/constitution.yaml` and `.cortex/rules/**`, omitting `_genesis/maintainers.toml` and `.cortex-pack/*.pack`.
3. **Broken Live Context-Driven Activation (`path_globs`, `active_paths`, `changed_files`, `.cortex-pack`):**
   - `md_sync.rs` strips YAML frontmatter before storing `nodes.body` (`MarkdownFrontmatter` omits `path_globs`), causing frontmatter-scoped ADRs to degrade silently to `Unscoped`.
   - MCP `recall_context` (`additionalProperties: false`) omits `active_paths`, and all 6 harness hooks pass hardcoded `Vec::new()` (`hooks_common.rs:253`).
   - `exec_steelman` passes `&[]` for `changed_files` to `enrich_steelman_with_packs`, and `critic.rs:1052` calls unscoped `query_one_hop_neighbors_for_files` (`namespace = ""`), returning `0` hits on `ws:<32-hex>` workspaces.
   - `route_packs_for_context` awards unbounded `+40` per changed file vs. `+12` for a `STRICT` `guardian_watch` domain and truncates silently at `MAX_ACTIVE_PACKS = 2` with no `dropped_packs` visibility, letting multi-file PRs evict `STRICT` security cartridges.

## Decision

### 1. Strict Enforcement Plane vs. Non-Authoritative Personal Cognitive Plane

`CORTEX-OS` separates **normative governance** (monotonic ratchet, Git/lockfile-verified, shared across all contributors) from **personal cognitive scaffolding** (workstation-local, strictly non-authoritative):

| Plane / Layer | Artifacts | Scope & Ratchet Invariant |
| :--- | :--- | :--- |
| **L1 — Org Policy Floor** *(Enforcement)* | `org-policy.yaml` (`--parent-policy`) | Immutable monotonic floor for all 9 `PolicyControls` and mandatory `required_axiom_ids`. Child layers may only tighten. |
| **L2 — Project Governance Root** *(Enforcement)* | `_genesis/constitution.yaml` *(project axioms + `guardian_watch`)*, `_genesis/maintainers.toml`, `policy.lock.json` (`schema_version: "1.1"`) | Repo-wide shared invariants sealed by `BLAKE3` (`constitution`, `.cortex/rules/**`, `maintainers.toml`, `.cortex-pack/*.pack`) and verified fail-closed across runtime and CI. |
| **L3 — Discipline & Boundary Context** *(Enforcement & Context)* | `.cortex/rules/**`, `.cortex-pack/*.pack`, `path_globs`-scoped `docs/adr/*.md` (covering interface seams such as `proto/**`, `openapi/**`, `migrations/**`, `infra/**`) | Context-driven activation via live `active_paths`, `changed_files`, and workspace-scoped SCIP 1-hop neighbors. Hard pack ceiling remains `MAX_ACTIVE_PACKS = 2` with a non-evictable `STRICT` Security slot and `dropped_packs` reporting. |
| **L4 — Personal Cognitive ZPD** *(Pedagogical — non-authoritative)* | `$CORTEX_HOME/profile.yaml` *(fallback `~/.cortex/profile.yaml`, `<= 32 KiB`, `O_NOFOLLOW`)* | Carries **only** `version`, `identity`, and `expertise_map.{mastery, active_growth}`. Structurally **forbids** `guardian_watch`, `axioms`, `project_id`, and `PolicyControls`. Never committed to Git; merged read-only per request in `cortex serve`. |

*(Optional monorepo per-service overrides and domain-scoped maintainer RBAC/multi-sig ADRs are explicitly outside this ADR and governed separately under `AX-003`.)*

### 2. Non-Authoritative `PersonalProfile` & Live `cortex serve` Overlay

- Replace `PersonalProfile.expertise_map: Option<ExpertiseMap>` with a dedicated `PersonalExpertiseOverlay { mastery, active_growth }` annotated with `#[serde(deny_unknown_fields)]` (and `#[serde(deny_unknown_fields)]` on `PersonalProfile`), so any `profile.yaml` attempting to declare `guardian_watch`, `axioms`, or `project_id` fails closed immediately on load.
- Resolve `profile.yaml` from `$CORTEX_HOME/profile.yaml` first, falling back to `$HOME/.cortex/profile.yaml` (matching `CortexCoreBackend::resolve_effective_cortex_home`), enforcing `verify_no_symlink_chain` + `O_NOFOLLOW`, UID/regular-file checks, and `<= 32 KiB` cap. Propagate symlink/tamper/parse errors fail-closed instead of swallowing them with `.ok().flatten()`.
- Overlay `PersonalProfile` live per request inside `serve/backend_ops.rs` (`exec_socratic` and `exec_steelman`) onto the workspace-loaded `Constitution` clone without mutating shared `ArcSwap<Constitution>` (`#100`), preserving `+0 MB` steady-state RAM and leaving repo `axioms` and `guardian_watch` immutable.

### 3. `policy.lock.json` `schema_version: "1.1"` & 9/9 `PolicyControls` Runtime Enforcement

- Bump `POLICY_LOCK_SCHEMA_VERSION` from `"1.0"` to `"1.1"` and extend `PolicyLockfile` / `CanonicalLockPayload` with:
  - `maintainers_blake3: Option<String>` (`_genesis/maintainers.toml`, `O_NOFOLLOW`, `<= 64 KiB`), and
  - `packs_blake3: BTreeMap<String, String>` (`.cortex-pack/*.pack`, `O_NOFOLLOW`, `<= 512 KiB` per file).
- Reject `"1.0"` or mismatched lockfiles fail-closed (`EXIT 78`, `POLICY_TAMPER_DETECTED`) with clear remediation (`cortex init --write-policy-lock`). Workspaces with **no** `policy.lock.json` keep zero-friction solo behavior.
- Return `Result<PolicyLockfile, String>` from `compute_policy_lock` so `snapshot_workspace_policy_digests` symlink/tamper errors are never swallowed via `.unwrap_or(...)`.
- Enforce `verify_policy_lock_nofollow` fail-closed (`EXIT 78`) across `cortex serve` (`HELLO` / per-workspace Exocortex ops), `cortex ci-check` (including unborn-`HEAD` handling and verifying `lock_blake3` on `base_policy_lock`), `cortex approve`, `cortex decide`, `cortex critic`, and `cortex doctor`.
- Enforce **all 9 `PolicyControls`** whenever a verified `policy.lock.json` is present:
  1. `min_ast_nodes`, `min_normalized_tokens`, `max_fanout_files` -> `ci-check` Tier 1 and `stop_gate` AST diff reconciliation.
  2. `egress_mode` -> `cortex serve` `HELLO` / RPC dispatch: if locked to `strictly_local`, reject `cloud_llm` sessions fail-closed (`PermissionDenied`).
  3. `quorum_two_way_door`, `quorum_one_way_door` -> monotonic floor (`max(lock_quorum, maintainers_quorum)`) in `approve`, `decide`, `promote`, `md_sync`, and `relay_sync`.
  4. `allow_inline_suppressions` -> if `false`, reject `--suppression-approved` bypass in `ci-check`.
  5. `rule_severities` -> verify every locked `rule_id` exists in loaded `.cortex/rules/**` with severity rank `>=` locked floor in `ci-check` and `rules lint`.
  6. `required_axiom_ids` -> verify every locked `AX-*` ID is present in `_genesis/constitution.yaml` in `init`, `ci-check`, `serve`, and `doctor`.

### 4. Live `path_globs`, `active_paths`, and `changed_files` Context Wiring

- Extend `MarkdownFrontmatter` (`md_sync.rs`) with `#[serde(default)] pub path_globs: Vec<String>` (inline `[a, b]` and YAML block lists) and preserve non-empty `path_globs` into the synced node representation so `path_globs::apply_path_globs_filter_and_boost` filters out-of-scope ADRs and applies the `1.25x` boost without requiring manual duplication in prose body.
- Extend `AdrSignedMetadata` (`maintainers.rs`, `md_sync.rs`) with `#[serde(default, skip_serializing_if = "Vec::is_empty")] pub path_globs: Vec<String>`. Omitting empty `path_globs` from the canonical signing payload preserves **100% cryptographic compatibility with already-sealed `ADR-0001` and `ADR-0002`**, while binding scope into `cortex_sig` for any ADR that declares `path_globs`.
- Add optional `active_paths: Vec<String>` to MCP `recall_context` (`inputSchema` + `RecallRequest` IPC, backward-compatible) and forward known active/edited workspace file paths from harness hooks (`hooks_common.rs`) instead of hardcoded `Vec::new()`.
- Add optional `changed_files: Vec<String>` to MCP `cortex_steelman_challenge` (`inputSchema` + `SteelmanRequest` IPC) and pass it into `enrich_steelman_with_packs` (`serve/backend_ops.rs`).
- Update `enrich_steelman_with_packs` (`critic.rs`) to accept `(namespace, egress_mode)` and call `query_one_hop_neighbors_for_files_scoped(conn, namespace, egress_mode, changed_files, 32)` instead of the unscoped `""` / `"strictly_local"` helper.

### 5. Hardened `.cortex-pack` Router Under Strict `MAX_ACTIVE_PACKS = 2`

- Preserve the frozen `AC-04.1` / `finops-llm` ceiling **`MAX_ACTIVE_PACKS = 2`** (at most 2 active cartridges total, never 3).
- Cap per-pack changed-file contributions (`MAX_FILE_GLOB_SCORE_PER_PACK = 80`, `MAX_FILE_TAG_SCORE_PER_PACK = 36`) so touching many files in one directory cannot score-flood out security/DB cartridges.
- **Non-evictable `STRICT` Security/Compliance Slot:** Any matched pack (`total_score > 0`, with `concrete_score > 0` whenever explicit context exists) aligned with a `STRICT` `guardian_watch` domain is treated as a protected guardian pack. The highest-ranked protected pack is guaranteed Slot 1 inside `MAX_ACTIVE_PACKS = 2`; remaining slot(s) go to the highest-ranked remaining candidates (`score DESC, priority DESC, pack_id ASC`).
- Add `#[serde(default)] pub dropped_packs: Vec<RoutedPackSelection>` to `CriticEvaluationReport` (and `dropped_pack_ids: Vec<String>` to `SteelmanChallengeResponse` / `SteelmanResponse`) so overflow above 2 packs is always explicitly reported.

## Alternatives Considered

- **Expanding `MAX_ACTIVE_PACKS` from `2` to `3` (`1` Security + `2` Discipline):** Rejected after `cortex_steelman_challenge` (`finops-llm`) flagged the frozen `<= 2` worst-case token multiplier invariant (`AC-04.1`). Reserving Slot 1 inside the strict `<= 2` cap plus `dropped_packs` telemetry guarantees security non-eviction with zero token-budget inflation.
- **Introducing a `.cortex/contracts.yaml` polyglot seam DSL:** Deferred under `AX-003` (Rule of Three). Live `active_paths`/`changed_files` plus `md_sync` frontmatter `path_globs` already cover interface seam paths (`proto/**`, `openapi/**`, `migrations/**`, `infra/**`) using existing primitives.
- **Allowing personal `profile.yaml` to append `guardian_watch` entries:** Rejected to preserve a zero-overlap trust boundary between the Enforcement Plane (Git/lockfile-sealed) and the Cognitive Plane (unsealed workstation file).
- **Bundling domain-scoped maintainer RBAC / multi-sig ADRs (`maintainers.toml`) into `ADR-0003`:** Rejected during review to keep `ADR-0003` atomic and independently supersedable; RBAC and multi-sig ADRs will be governed by a dedicated `ADR-0004`.

## Steelman Coverage

All 9 blind spots raised by `cortex_steelman_challenge` (2026-11-26 11:58 +03:00, anchored to `DEC-40EE15A55178` / `ADR-0001` with `security-stride` and `finops-llm`) are addressed directly:

| Blind Spot | Architectural Answer |
| :--- | :--- |
| **`[1: Irreversibility & Failure Blast Radius]`** (`AX-001` rollback without data corruption or schema lock-in) | `cortex.sqlite` (`3.3.0-FINAL`) requires zero destructive migrations. `policy.lock.json` is explicitly versioned (`schema_version: "1.1"`) and atomically written (`O_NOFOLLOW` temp + `fsync` + `rename`); rollback is a clean Git revert + `cortex init --write-policy-lock`. `AdrSignedMetadata.path_globs` uses `skip_serializing_if = "Vec::is_empty"`, preserving 100% digest compatibility with existing sealed ADRs (`ADR-0001`, `ADR-0002`). MCP extensions (`active_paths`, `changed_files`) are optional and backward-compatible. |
| **`[2: Security, Multi-Tenant Isolation & Compliance]`** | `PersonalProfile` structurally forbids `guardian_watch` and `axioms` (`#[serde(deny_unknown_fields)]`), preventing workstation-local weakening of compliance rules. `policy.lock.json` `egress_mode = "strictly_local"` is enforced fail-closed in `cortex serve` `HELLO`, blocking `cloud_llm` exfiltration of `local_only` state. `enrich_steelman_with_packs` switches from unscoped `""`/`"strictly_local"` to verified `(authorized_namespace, effective_egress_mode)`. |
| **`[3: Premature Abstraction & Operational Economics]`** (`AX-003` 3 concrete production use cases) | Proven by 3 concrete audited failure classes: (a) multi-developer ZPD isolation without mutating shared `_genesis/constitution.yaml`, (b) runtime enforcement of already-defined `PolicyControls` and `policy.lock.json` across `serve`/`ci-check`/`approve`, and (c) live `path_globs`/`changed_files` wiring for existing `path_globs.rs` and `.cortex-pack/*.pack` engines. Monorepo `service.yaml` and `contracts.yaml` are deferred under `AX-003`. Per-request `profile.yaml` (`<= 32 KiB`) and lockfile checks add `< 1 ms` latency and `+0 MB` steady-state RAM. |
| **`[security-stride]` `tenant_id` / workspace binding (BOLA)** | `authorized_namespace` (`ws:<32-hex>`) derives strictly from canonical `<common_git_dir>/cortex/ws_cap.token` (or canonical non-git root digest) during UDS `HELLO` — never from `profile.yaml`, unsigned `constitution.yaml` `project_id`, or LLM-controlled `active_paths`/`changed_files`. `enrich_steelman_with_packs` binds SCIP 1-hop queries strictly to this verified `authorized_namespace`. |
| **`[security-stride]` Symlink ancestor resolution & `O_NOFOLLOW`** | Every file open (`$CORTEX_HOME/profile.yaml`, `_genesis/maintainers.toml`, `.cortex-pack/*.pack`, `policy.lock.json`) uses `verify_no_symlink_chain` + `O_RDONLY \| O_NOFOLLOW \| O_NONBLOCK`, strict regular-file + byte-cap checks, and fail-closed error propagation (removing `.ok().flatten()` error swallowing in `init_cmd.rs`). |
| **`[security-stride]` Zero dynamic SQL string concatenation** | All SQLite operations (`query_one_hop_neighbors_for_files_scoped`, `md_sync`) use strictly parameterized `rusqlite::params!`; zero dynamic SQL concatenation is introduced. |
| **`[finops-llm]` Worst-case token multiplier (`<= 2` active packs, `max_retries = 2`)** | Hard ceiling stays strictly **`MAX_ACTIVE_PACKS = 2`** and `max_retries = 2` is untouched. Security non-eviction reserves Slot 1 *inside* the 2-pack ceiling rather than adding a 3rd pack, preventing any token-multiplier increase while surfacing overflow via compact `dropped_packs` metadata. |
| **`[finops-llm]` Fail-closed `cloud_llm` egress** | `PolicyControls.egress_mode` is enforced fail-closed in `cortex serve`: when `policy.lock.json` locks `strictly_local`, any `cloud_llm` session or unverified env override fails with `PermissionDenied`. `enrich_steelman_with_packs` propagates `effective_egress_mode` into `cortex_code.sqlite` SCIP neighbor queries so `local_only` code symbols never leak into `cloud_llm` steelman responses. |
| **`[finops-llm]` Idempotency under failures** | `policy.lock.json` and `profile.yaml` writes remain atomic (`O_NOFOLLOW` temp + `fsync` + `rename`); zero external metered API or LLM calls are added. |

## Consequences

- **One-way-door commitments:** The strict split between Enforcement Plane and non-authoritative `PersonalProfile` (`deny_unknown_fields`), `policy.lock.json` `schema_version: "1.1"` canonical digest layout, conditional `path_globs` binding in `AdrSignedMetadata`, and optional MCP `active_paths` / `changed_files` fields are durable contracts.
- **Zero solo-developer regression:** Workspaces without `policy.lock.json` or `_genesis/maintainers.toml` retain zero-friction behavior while gaining live `$CORTEX_HOME/profile.yaml` and `path_globs` / `changed_files` support.
- **Lockfile migration note:** Existing workspaces using `policy.lock.json` v1.0 must re-seal once via `cortex init --write-policy-lock` after upgrading.

## Human Sealing

```sh
git add docs/adr/ADR-0003-multi-developer-governance-enforcement.md && cortex adr stamp --staged
git add docs/adr/ADR-0003-multi-developer-governance-enforcement.md && git commit -m 'docs(adr): seal atomic ADR-0003 governance enforcement and live context wiring'
```
