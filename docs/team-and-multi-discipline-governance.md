# CORTEX-OS Team & Multi-Discipline Governance Guide

- **Document Scope:** Layered Governance Model (Enforcement Plane L1–L3 vs. Cognitive Plane L4 + Orthogonal `ADR-0004` RBAC Axis), Orthogonal `--template` × `--preset` Reconciliation & Decoupled Personal ZPD (`ADR-0024`), Solo vs. Team Operational Matrix, All 6 Canonical Live-Verified Schemas (`org-policy.yaml`, `policy.lock.json` `v1.3` with `15` `PolicyControls`, `parent_controls_floor` & Glob-Subsumption Ratchet, `_genesis/constitution.yaml`, `_genesis/maintainers.toml`, Hardened `.cortex-pack/**.pack` vs. `RulePackManifest` `v1.1` [`ADR-0025`], `$CORTEX_HOME/profile.yaml` & Multi-Sig Git ADRs), Uniform Quorum-1 / Unsigned-`/dev/tty` Closure Across All 10 Surfaces, Multi-Discipline Context-Driven Activation Playbook, and `cortex-os` Self-Dogfooding Reference
- **Version & Schema SSOT:** See [Versioning & Release Architecture](./versioning-and-release-architecture.md#2-two-axis-versioning-single-source-of-truth).
- **Governing ADRs:** See the canonical [Sealed Architecture Decision Records (`ADR-0001..ADR-20261226-64B33E`)](./README.md#sealed-architecture-decision-records).
- **Navigation:** [Home (`README.md`)](../README.md) · [Product Overview](./product-overview-and-getting-started.md) · [Architecture](./architecture-and-internals.md) · [Features & CLI Reference](./features-and-cli-guide.md) · [Security Hardening](./security-hardening-and-trust-boundaries.md) · [Integrations & Isolation](./integrations-and-isolation.md) · [Epistemic Acceptance Gates](./epistemic-acceptance-gates.md) · [Versioning](./versioning-and-release-architecture.md)

---

## 1. Layered Governance Model (4+1 Planes + Orthogonal RBAC Axis)

CORTEX-OS enforces a strict architectural separation between **normative governance** (monotonic ratchet, Git-committed, `BLAKE3`-sealed, shared identically across all contributors and CI) and **personal cognitive scaffolding** (workstation-local, strictly pedagogical, structurally incapable of weakening compliance boundaries). Orthogonal to those four layers sits the **`ADR-0004` Authority Axis**, which governs *who* may approve, co-sign, supersede, or veto changes within specific path scopes and risk domains.

```mermaid
flowchart TD
    subgraph EnforcementPlane["Enforcement Plane (Normative, Monotonic Ratchet, Git & BLAKE3 Sealed)"]
        L1["L1 Org Policy Floor: org-policy.yaml (--parent-policy, 15 PolicyControls, <= 64 KiB)"]
        L2["L2 Project Governance Root: _genesis/constitution.yaml + _genesis/maintainers.toml + policy.lock.json v1.3 (N-1 compat)"]
        L3["L3 Discipline & Boundary Context: .cortex/rules/** + .cortex-pack/*.pack + path_globs ADRs"]
        L1 -->|"merge_policy_ratchet + parent_controls_floor (tighten-only)"| L2
        L2 -->|"BLAKE3 lockfile digests (rules_blake3, packs_blake3)"| L3
    end

    subgraph CognitivePlane["Cognitive Plane (Pedagogical, Workstation-Local, Non-Authoritative)"]
        L4["L4 Personal Cognitive ZPD: $CORTEX_HOME/profile.yaml (0600, <= 32 KiB, O_NOFOLLOW, EUID check)"]
    end

    subgraph AuthorityAxis["Orthogonal Authority Axis (ADR-0004)"]
        RBAC["Domain-Scoped RBAC & Veto Evaluator: scopes + approval_policies + cortex_sigs (<= 64)"]
    end

    subgraph RuntimeGates["Deterministic Runtime & CI Verification Boundary"]
        SERVE["cortex serve (HELLO egress gate + per-request read-only ZPD overlay)"]
        HOOK["PreToolUse / Grants / MCP (< 0.2 ms RepoPathPolicy) & Stop (HEAD ∪ worktree)"]
        CI["cortex ci-check (Tier 1/2 + parent_controls_floor + SARIF) & orchestrate & rules lint"]
        HITL["All 10 Governance Surfaces + Human-Only cortex policy (Uniform Quorum-1 Closure)"]
        DOCTOR["cortex doctor (DOC-01..DOC-13)"]
    end

    L2 --> SERVE
    L3 --> SERVE
    L4 -.->|"Read-only per-request overlay (zero ArcSwap mutation, +0 MB RAM)"| SERVE
    L2 --> HOOK
    L2 --> CI
    L3 --> CI
    L2 --> DOCTOR
    RBAC --> HITL
    L2 --> HITL
```

### 1.1 Plane & Layer Specification

| Plane / Axis | Layer | Canonical Artifacts | Hard Bounds & Safety Guarantees | Mutability & Ratchet Invariant |
| :--- | :--- | :--- | :--- | :--- |
| **Enforcement Plane** *(Normative)* | **L1 — Org Policy Floor** | `org-policy.yaml` (or JSON) supplied via `cortex init --parent-policy <PATH>` or `cortex policy ... --parent-policy <PATH>` | `<= 64 KiB` (`MAX_POLICY_CONTROLS_BYTES`), `O_NOFOLLOW \| O_NONBLOCK`, YAML/JSON; `<= 128` path patterns/field (`<= 256` B/pattern) | Immutable organizational baseline over all **15 `PolicyControls`** (`ADR-0003`, `ADR-0011`, `ADR-0020`, `ADR-0021` bounded glob-subsumption + posture ratchet). Persisted in `PolicyLockfile.parent_controls_floor`; child layers may **only tighten** (relaxations use inverted logical-AND subsumption), and any relaxation fails closed (`POLICY_RATCHET_VIOLATION`, `EXIT 78`). |
| **Enforcement Plane** *(Normative)* | **L2 — Project Governance Root** | `_genesis/constitution.yaml`, `_genesis/maintainers.toml`, `policy.lock.json` (`schema_version: "1.3"`, byte-identical `"1.1"`/`"1.2"` parity; `"1.0"` `EXIT 78`) | `constitution.yaml <= 50 KiB` (EUID check); `maintainers.toml <= 64 KiB` (`.git` root only); `policy.lock.json <= 256 KiB` (`O_NOFOLLOW`, constant-time `BLAKE3`, `V1_2_SMUGGLE_KEYS` + `V1_3_SMUGGLE_KEYS` raw-JSON anti-smuggling) | Git-committed shared project red lines (`axioms`, `guardian_watch`), maintainer allowlist, and cryptographic lockfile sealing `constitution`, `.cortex/rules/**`, `maintainers.toml`, `.cortex-pack/*.pack`, custom path tiers, v1.3 external-host/local-Git posture, and `parent_controls_floor`. Verified fail-closed (`EXIT 78`) across `serve`, `ci-check`, `PreToolUse`/Grants/MCP (`< 0.2 ms`), `Stop` (`HEAD ∪ worktree`), `orchestrate`, `policy`, `approve`, `decide`, `reject`, `adr`, `critic`, `rules lint`, `init`, and `doctor` (`DOC-13`). |
| **Enforcement & Context Plane** *(Normative)* | **L3 — Discipline & Boundary Context** | Recursive `.cortex/rules/**` (`.yml`/`.yaml`), `.cortex-pack/*.pack`, `path_globs`-scoped `docs/adr/*.md` (including interface seams `proto/**`, `openapi/**`, `migrations/**`, `infra/**`) | Rules recursion depth `<= 8`, `<= 256 KiB`/rule, `<= 512` files in `rules lint`; `.pack <= 512 KiB`/file, `MAX_ACTIVE_PACKS = 2` with non-evictable Slot 1 `STRICT` guardian slot + `dropped_packs`; SCIP 1-hop `limit = 32` | Context-driven activation via live `active_paths` (MCP `recall_context` max `32`, harness `PreInvocation` hooks max `16`, non-destructive query-aware `path_globs` scoping: `1.25x` RRF boost + explicit UID bypass + up to `2` normatively pierced `0.65x` rescues) and `changed_files` (MCP `cortex_steelman_challenge` max `64`, `cortex critic`). |
| **Cognitive Plane** *(Pedagogical)* | **L4 — Personal Cognitive ZPD** | `$CORTEX_HOME/profile.yaml` (fallback `$HOME/.cortex/profile.yaml`) | `0700` dir / `0600` file, `<= 32 KiB` (`MAX_PERSONAL_PROFILE_BYTES`), full ancestor `verify_no_symlink_chain` + `O_NOFOLLOW \| O_NONBLOCK`, owner EUID check (`meta.uid() == current_euid()`) | Strictly non-authoritative and never committed to Git. `#[serde(deny_unknown_fields)]` structurally **forbids** `guardian_watch`, `axioms`, `project_id`, and `PolicyControls`. Overlaid **read-only per request** onto a cloned `Constitution` inside `cortex serve` (`exec_socratic`, `exec_steelman`) without mutating shared `ArcSwap<Constitution>`. |
| **Orthogonal Authority Axis** *(RBAC & Multi-Sig)* | **`ADR-0004` Authority Plane** | `[[maintainers]].scopes`, `[[approval_policies]]`, multi-sig `cortex_sigs` in `docs/adr/*.md`, `policy.lock.json.sigs`, signed `hitl_approvals` rows in SQLite `3.5.0-FINAL` (Migration v5, building on v4) | `<= 64` policies, `<= 64` items per list, `<= 64` signatures per ADR (`MAX_ADR_SIGNATURES`), `10s` `ssh-keygen` timeout, trusted `/usr/bin/ssh-keygen` or `/bin/ssh-keygen` only | Single source-of-truth evaluator (`MaintainersRegistry::evaluate_effective_policy` / `evaluate_decision_signatures`): symmetric glob overlap, asymmetric maintainer scope containment, most-restrictive union + `policy.lock.json` floor, domain-separated vetoes (`cortex-adr-veto-v1`, `cortex-hitl-reject-v1`) and ratchet signatures (`cortex-policy-ratchet-v1`), deny-overrides-allow veto precedence, atomic `md_sync` downgrade (`H8`), mandatory typed `ApprovalAttestation` (`H13`), and uniform quorum-1 / unsigned-`/dev/tty` closure across all 10 surfaces + `ci-check` team-vs-solo ratchet downgrades (`ADR-0011`). |

### 1.2 Uniform Quorum-1 / Unsigned-`/dev/tty` Closure Across All 10 Governance Surfaces

`ADR-0004` eliminates every asymmetric quorum-1 bypass across the entire codebase under one non-negotiable invariant:

- **When `_genesis/maintainers.toml` is PRESENT:** Unsigned `/dev/tty` PIN confirmation (`local_human_tty` / `tty_pin_verified`) **NEVER** authorizes approval, decision promotion, rejection/veto, ADR adoption/revocation/supersession, or offline recall — **even when effective quorum is `1`**. Every governance action requires cryptographic maintainer signature(s) (`Ed25519`/`ECDSA` `SSHSIG` or `WebAuthn`) evaluated through the shared RBAC/policy/veto evaluator against trusted UTC `now_iso` and `policy.lock.json`.
- **When `_genesis/maintainers.toml` is ABSENT (Solo Mode):** Unsigned `/dev/tty` PIN confirmation is permitted **if and only if** `policy.lock.json` effective quorum floor `<= 1` (and no `required_roles` exist). If `policy.lock.json` locks quorum `>= 2` without `_genesis/maintainers.toml`, promotion fails closed (`EXIT 78`).

| # | Governance Surface | Implementation Path | Enforcement Behavior Under `ADR-0004` |
| :-: | :--- | :--- | :--- |
| **1** | `cortex approve` | `crates/cortex-cli/src/commands/governance/{approve.rs, approve_tx.rs}` | Refuses unsigned `/dev/tty` (`UNAUTHORIZED_REVIEWER`, `EXIT 78`) when `maintainers.toml` exists; verifies `cortex-hitl-approve-v1` SSHSIG, checks pre-existing vetoes, scope eligibility, `required_roles`, and `max(lock_quorum, --quorum, policy.min_quorum)` inside `BEGIN IMMEDIATE`. |
| **2** | `cortex decide` | `crates/cortex-cli/src/commands/governance/decide.rs` | Refuses unsigned `/dev/tty` at quorum 1 when `maintainers.toml` exists; accepts `--signer` + `--sign-key`/`--sig`/`--sig-file` under `cortex-hitl-decide-v1` for single-sig quorum-1 decisions; directs quorum `>= 2` decisions to multi-sig Git ADRs. |
| **3** | `cortex reject` | `crates/cortex-cli/src/commands/governance/mod.rs` | Refuses unsigned `/dev/tty` when `maintainers.toml` exists; verifies domain-separated `cortex-hitl-reject-v1` SSHSIG bound to `(mutation_id, target_uid, content_blake3, reviewer_id)` (overlaying archived `node_revisions` onto immutable live fields for idempotent pre-signed veto replay per `ADR-20261219-FAACBC`), enforces `is_authorized_vetoer` (`veto_roles` or scope-eligible maintainer), and atomically writes `maintainer_veto_sshsig`, `REJECTED`, and `PROVISIONAL -> ARCHIVED` via namespace-verified `reject_hitl_mutation_in_namespace`. |
| **4** | `cortex adr stamp --staged` (`adr_sync`) | `crates/cortex-cli/src/commands/adr_sync.rs` | Verifies `policy.lock.json` + multi-sig `cortex_sigs` over `adr_frontmatter_signing_digest` (body + bound metadata, never raw `body.trim()`); refuses unsigned `/dev/tty` fallback when `maintainers.toml` exists; gates `SUPERSEDES` edges on `sync_supersedes_edges_authorized`. |
| **5** | `cortex adr adopt` / `revoke` / `supersede` | `crates/cortex-cli/src/commands/adr_cmd.rs` | Enforces `policy.lock.json` floor + `NodeType::Axiom`/`risk_tags` scope; with `maintainers.toml`, `adopt`/`revoke` stage `PENDING` HITL mutations (never auto-applying unsigned) and `supersede` requires verified maintainer signatures over `src_node ∪ dst_node`. |
| **6** | `md_sync` (Read-Only Markdown Sync) | `crates/cortex-core/src/md_sync.rs` | Verifies multi-sig `cortex_sigs` + legacy `cortex_sig` against `maintainers.toml` + `policy.lock.json` at trusted `now_iso`; atomically downgrades vetoed, modified, revoked, or under-quorum `HUMAN_VERIFIED` ADRs back to `PROVISIONAL`/`DEPRECATED` in SQLite and `RcuIndex` (`H8`); enforces cross-domain `src_node` AND `dst_node` RBAC conjunction on `SUPERSEDES` edges. |
| **7** | `cortex tui` (Interactive Approval / Rejection) | `crates/cortex-cli/src/tui/{mod.rs, actions.rs}` | Enforces `policy.lock.json` floor and refuses unsigned `/dev/tty` approve/reject when `maintainers.toml` exists; supports `[s]` `local_only`/`shareable` sensitivity selection in solo mode and counts only verified cryptographic `hitl_approvals` rows. |
| **8** | `cortex serve` & `cortex ui` RPC Promotion / Rejection | `crates/cortex-cli/src/serve/rpc_admin/{promote_verify.rs, mod.rs}`, `crates/cortex-cli/src/ui/http/{routes.rs, bootstrap.rs}` | Rejects unsigned `tty_pin` when `maintainers.toml` exists (even at quorum 1); authenticates browser API traffic via memory-only CSRF token or single-use 60s `POST /api/auth/bootstrap` nonce (`ADR-20261226-64B33E`), exposes team `webauthn` passkey confirmation (with `SSHSIG` CLI fallback) in the inline review modal, and verifies `webauthn` or `sshsig` reviewer identity strictly against `maintainers.toml` scopes, `required_roles`, and `veto_roles` (recording `webauthn_veto` / `maintainer_veto_sshsig`, atomically archiving rejected `PROVISIONAL` targets via `reject_hitl_mutation_in_namespace`, and reporting committed `stage_status = "ARCHIVED"`). |
| **9** | Stateless Offline Hook Fallback | `crates/cortex-cli/src/harnesses/stateless_fallback/mod.rs` | Verifies `policy.lock.json` + multi-sig `cortex_sigs` + veto precedence at trusted `now_iso` over `adr_frontmatter_signing_digest`; never surfaces vetoed, unsigned, or insufficient-quorum ADRs into `<cortex_context_<nonce>>` (and emits a loud tamper banner with zero workspace injection on policy-lock tamper, `H12`). |
| **10** | `cortex adr site` & `Cortex Relay` Sync | `crates/cortex-cli/src/commands/adr_site_cmd/render.rs`, `crates/cortex-core/src/relay_sync.rs` | `adr site` enforces `policy.lock.json` floor and multi-sig/veto verification before rendering verified status; `relay_sync` enforces `policy.lock.json` quorum floor + `strictly_local` egress, unconditionally rejects remote mutations on local `CONSTITUTIONAL`/`Axiom` nodes (`ConstitutionalMutationForbidden`, `H9`), and verifies RBAC scope/roles and domain-separated `cortex-adr-veto-v1` vetoes (`cortex sync push\|shred --signer --sign-key [--veto]`). |

---

## 2. Solo Developer vs. Team / Multi-Discipline Mode Matrix

CORTEX-OS scales seamlessly from zero-friction solo workstations to multi-discipline enterprise repositories on `CORTEX_SCHEMA_VERSION = "3.6.0"` (`Migration v6`, `user_version = 6`, enforcing composite `UNIQUE(namespace, uid)` isolation) without requiring external policy servers.

| Capability / Behavior | Solo Developer Mode (`_genesis/maintainers.toml` absent, no quorum `>= 2` lock) | Locked Solo / Regulated Floor (`_genesis/maintainers.toml` absent, `policy.lock.json` quorum `>= 2`) | Team / Multi-Discipline Mode (`_genesis/maintainers.toml` present + `policy.lock.json` v1.3) | Lockout State (`maintainers.toml` present, `0` active keys at `now_iso`) |
| :--- | :--- | :--- | :--- | :--- |
| **`cortex calibrate` (no flags)** | Writes `_genesis/constitution.yaml` (`0644`, `<= 50 KiB`), preserving existing `project_id`, `scip_sensitivity`, `axioms`, and `guardian_watch` if present. | **Refused (`EXIT 78`)** because `policy.lock.json` exists. Prompts user to run `cortex calibrate --personal` or `--project --force`. | **Refused (`EXIT 78`)** because `_genesis/maintainers.toml` and/or `policy.lock.json` exist. | **Refused (`EXIT 78`)**. |
| **`cortex calibrate --personal`** *(decoupled 5-question ZPD wizard / partial flags, `ADR-0024`)* | Writes `$CORTEX_HOME/profile.yaml` (`0700` dir / `0600` file, `<= 32 KiB`, zero `guardian_watch`/`axioms`/`preset`/`project_id`/`scip_sensitivity`, always `StatelessZeroDb`, works outside Git repos). | Succeeds; writes personal `$CORTEX_HOME/profile.yaml` without touching `_genesis/constitution.yaml`. | **Recommended per-developer onboarding command.** Writes workstation-local `$CORTEX_HOME/profile.yaml` without modifying Git-tracked files. | Succeeds (personal ZPD only; non-normative). |
| **`cortex calibrate --project --force`** | Updates `_genesis/constitution.yaml` (preserving existing `project_id`, `scip_sensitivity`, `preset` [incl. `minimal`'s empty `axioms`/`guardian_watch`], `axioms`, and `guardian_watch` unless `--reset-axioms` is passed, which clears `preset = None`). | Updates `_genesis/constitution.yaml` (must re-seal `policy.lock.json` via `cortex policy reseal` or `cortex init --write-policy-lock` afterward). | Explicitly overrides team guard for maintainers updating shared `_genesis/constitution.yaml` (still preserves `project_id`, `scip_sensitivity`, `preset`, `axioms`, `guardian_watch` unless `--reset-axioms`; requires re-sealing `policy.lock.json`). | Updates file if human TTY present, but governance mutations remain locked until an active maintainer key is restored. |
| **`cortex init --contributor`** (`--oss-contributor`) | Zero tracked-file modifications; syncs existing axioms & ADRs locally. | Zero tracked-file modifications; validates `policy.lock.json` v1.3 + `required_axiom_ids` fail-closed. | Zero tracked-file modifications, zero maintainer keys required; validates `policy.lock.json` v1.3 & loads read-only `$CORTEX_HOME/profile.yaml`. | Fails closed (`EXIT 78`) if `policy.lock.json` or `maintainers.toml` is invalid/drifted. |
| **`cortex policy`** *(human-only `/dev/tty`, `ADR-0011`/`0020`/`0021`)* | Mints first `policy.lock.json` v1.3 from `PolicyControls::minimal_solo_baseline` (`quorum_one_way_door = 1`, `external_host_policy = "hands_off"`, `git_local_write_policy = "workspace_allowed"`); weakening ops (`protect remove`, `relax-default add`, `ci-block-tier2a off`, `external-host` / `git-local-write` relaxations) require 4-digit `/dev/tty` PIN; CI downgrades require `--policy-approved`. | Enforces `parent_controls_floor` + 4-digit `/dev/tty` PIN on weakening ops; `cortex policy reseal` / `init --write-policy-lock` preserve verified controls & floor unless `--force-reset-policy`. | Weakening ops enforce 4-digit `/dev/tty` PIN, `parent_controls_floor` monotonicity, and team Ed25519 SSHSIG quorum via `cortex policy sign` (`policy.lock.json.sigs`) in `ci-check`; blocked in all agent shells (`EXIT 78`). | `show`/`verify` read-only; ratchet downgrade ratification fails closed (`EXIT 78`, `UNSATISFIABLE_QUORUM`). |
| **`cortex decide` (`/dev/tty`)** | Permitted with `/dev/tty` 4-digit CSPRNG PIN (`local_human_tty`); default `--sensitivity local_only`. | **Refused (`QUORUM_REQUIRED`, `EXIT 78`)** for decisions where `effective_quorum_floor >= 2`. | Unsigned `/dev/tty` **FORBIDDEN (`EXIT 78`)** even at quorum 1. Permitted for quorum-1 decisions ONLY with `--signer` + `--sign-key`/`--sig`/`--sig-file` (`cortex-hitl-decide-v1`). Quorum `>= 2` must use multi-sig Git ADRs. | **Refused (`EXIT 78`, `UNSATISFIABLE_QUORUM`)**. |
| **`cortex approve` / `cortex reject`** | Permitted via `/dev/tty` 4-digit PIN (quorum 1; supports `--supersede <UID>` atomic replacement per `ADR-0009`). | **Refused (`EXIT 78`)** whenever `effective_quorum_floor > 1`. | Requires active, scope-eligible maintainer `SSHSIG` (`cortex-hitl-approve-v1` / `cortex-hitl-reject-v1`) or `WebAuthn`; `approve` stays `quorum_pending` until `effective_min_quorum` AND all `required_roles` are met; any `veto_roles` rejection blocks unconditionally. | **Refused (`EXIT 78`, `UNSATISFIABLE_QUORUM`)**. |
| **`cortex adr stamp --staged`** | Syncs `$CORTEX_HOME/cortex.sqlite` (or custom `--db <PATH>`) by default after `/dev/tty` Pre-Seal Review Card + PIN, stamping `epistemic_status: HUMAN_VERIFIED`, `cortex_stamp`, `stamped_blake3`, `stamped_at`, `cortex_bound_blake3` (`O_NOFOLLOW`, partial-staging guarded, DB-before-Markdown commit ordering; fails closed `ADR_UID_COLLISION:` `EXIT 64` on modified collisions/case-variants/`DEPRECATED`/`ARCHIVED` unless human-only `--allow-restamp` is passed for an active `HUMAN_VERIFIED` ADR; preserves `path_globs`/`risk_tags` trailers). Pass `--no-db` strictly for stateless Markdown-only stamping (`StatelessZeroDb`, `0` SQLite opens, `0` `.git/cortex/` writes; rejects `--signer`/`--sign-key` when `maintainers.toml` is absent). | **Refused (`POLICY_TAMPER_DETECTED`, `EXIT 78`)** in **both** default DB-sync and `--no-db` modes before stamping any file whenever `effective_quorum_floor > 1` applies (`one_way_door`, `node_type: AXIOM`, `risk_tags: [constitutional]`, `RestampHumanVerified`, or existing high-risk DB records; unchanged `two_way_door` `Decision` recovery stays permitted when `quorum_two_way_door == 1` per `ADR-20261225-4142C7`). | Add `--signer <ID> --sign-key <KEY>` (paired active maintainer) to append/upsert into `cortex_sigs`. Additional maintainers re-run on the same content to co-sign; any body/bound-metadata edit clears stale signatures atomically (modified sealed ADRs require `--allow-restamp` uniformly in both default and `--no-db` modes; colliding drafts fail closed `EXIT 64` without premature `H8` downgrade unless `--allow-restamp` is passed, which still enforces full quorum & `H8`). Unsigned drafts lacking `--signer` + `--sign-key` and lacking any current-digest verified `Approve` SSHSIG fail closed pre-TTY (`EXIT 78`, `ADR-20261225-4142C7`); default DB sync accepts already-signed (`1/N` or `N/N`) or newly signed staged ADRs and stages `PROVISIONAL` (`PendingQuorum`) until quorum is met; `--no-db` always requires `--signer` + `--sign-key` (`EXIT 78` if omitted). | **Refused (`EXIT 78`)** upfront across both default DB-sync and `--no-db` modes (`ensure_registry_has_active_maintainers`). |
| **`cortex adr veto` / `adr supersede` / `adr amend` / `adr conflict`** | `adr veto` **refused (`EXIT 78`)** (requires `maintainers.toml` + `veto_roles`); `adr supersede`, non-deprecating `adr amend`, and SQLite-local operational `adr conflict --declare\|--resolve` work in solo mode if `lock_floor <= 1` (`adr amend` keeps `OLD_UID` `ACTIVE`, re-stamps solo `cortex_bound_blake3`, and enforces `amends ∩ supersedes == ∅` and no active `CONFLICTS_WITH`; `adr conflict` never modifies sealed ADR files; `exclude_path_globs` is strictly recall-only and NEVER narrows `DecisionScopeTarget`). | `adr veto` refused; `adr supersede` / `adr amend` / `adr conflict` DB sync refused if `lock_floor > 1`. | `adr veto` records domain-separated `cortex-adr-veto-v1` (`decision: veto`) for active, scope-eligible `veto_roles`; `adr supersede`, `adr amend`, and `adr conflict` enforce `src_node ∪ dst_node` cross-domain RBAC conjunction with real SQLite + Markdown `verified_vetoers` (`adr conflict --resolve` bypasses vetoers so conflicts can be cleared), reject `CONSTITUTIONAL` targets, verify backing-MD TOCTOU on `adr conflict`, commit DB before writing `--file` on `adr amend`, and transactionally soft-deprecate incident amendments and `CONFLICTS_WITH` edges (`src_uid OR dst_uid`) on every deprecation, archive, veto, supersession, or `H8` downgrade path. | **Refused (`EXIT 78`)**. |

> [!IMPORTANT]
> **Zero Silent Downgrade on Total Key Revocation:** When `_genesis/maintainers.toml` is present and every registered maintainer key has passed its `revoked_after` cutoff at trusted UTC `now_iso`, `MaintainersRegistry::effective_quorum` returns `UNSATISFIABLE_QUORUM` (`usize::MAX`). CORTEX-OS never falls back to solo unsigned `/dev/tty` approval.

---

## 3. All 6 Canonical Annotated Schemas & Copy-Paste Examples

Every field name, enum value, size cap, and CLI flag below is verified directly against the live Rust parsers (`crates/cortex-core` and `crates/cortex-cli`).

### 3.1 Schema 1 — Org Policy Floor (`org-policy.yaml` / `--parent-policy`, `PolicyControls` v1.3)

Parsed by `PolicyControls::load_from_path_nofollow` (`crates/cortex-core/src/policy_ratchet/controls.rs`). Accepts YAML or JSON (`<= 64 KiB`, `O_NOFOLLOW | O_NONBLOCK`). All **15** fields have `#[serde(default)]` falling back to `PolicyTemplateKind::Balanced` when omitted (`protected_paths_*` and `relaxed_default_tier2a_paths` allow `<= 128` patterns/field, `<= 256` B/pattern, validated by `crates/cortex-core/src/path_policy_glob.rs`).

```yaml
# /etc/cortex/org-policy.yaml (L1 Org Policy Floor — passed via `--parent-policy`)
# Cap: <= 64 KiB (MAX_POLICY_CONTROLS_BYTES), regular non-symlink file (O_NOFOLLOW)

# 1. Max route-guard / AST diff files evaluated before failing closed (Ratchet: child <= parent)
max_fanout_files: 64

# 2. Min AST nodes required before Jaccard >= 0.80 rename exemption (Ratchet: child >= parent)
min_ast_nodes: 20

# 3. Min normalized tokens required before Jaccard >= 0.80 rename exemption (Ratchet: child >= parent)
min_normalized_tokens: 30

# 4. Minimum human approval quorum floor for `two_way_door` changes (Ratchet: child >= parent)
quorum_two_way_door: 1

# 5. Minimum human approval quorum floor for `one_way_door` / `Axiom` / `Constitutional` (Ratchet: child >= parent)
quorum_one_way_door: 2

# 6. Whether `--suppression-approved` may allow new inline suppression comments (Ratchet: false cannot become true)
allow_inline_suppressions: false

# 7. Minimum egress isolation floor: `strictly_local` (rank 2) > `cloud_llm` (rank 1)
egress_mode: "cloud_llm"

# 8. Minimum severity floor per live `.cortex/rules/**` rule ID:
#    `block`|`error` (rank 3) > `warn`|`warning` (rank 2) > `info`|`note`|`hint` (rank 1) > `off`|`none`|`disabled` (rank 0)
#    Ratchet: child cannot drop or downgrade any parent rule_id (always reference real IDs in `.cortex/rules/**`)
rule_severities:
  AX-001-RAW-SQL-RS: "block"
  AX-001-RAW-SQL-TS: "block"

# 9. Mandatory constitutional axiom IDs required in `_genesis/constitution.yaml` (Ratchet: parent ⊆ child)
required_axiom_ids:
  - "AX-001"
  - "AX-002"
  - "AX-003"

# 10. Repo-custom non-grantable Tier-1 write-protected globs (ADR-0011; Ratchet: child Tier-1 subsumes parent Tier-1)
protected_paths_tier1:
  - "infra/prod/**"
  - "Dockerfile"

# 11. Repo-custom grantable Tier-2A write-protected globs (ADR-0011; Ratchet: child Tier-1 ∪ Tier-2A subsumes parent Tier-2A)
protected_paths_tier2a:
  - "billing/**"
  - "migrations/**"

# 12. Optional `.github/workflows/**` subset (excl. `cortex-ci.yml` & Tier-1) relaxed to `NormalWorkspace`
#     (ADR-0011; Inverted Ratchet: parent must subsume every child relaxation)
relaxed_default_tier2a_paths: []

# 13. Whether `cortex ci-check` hard-blocks (`EXIT 78`) custom Tier-2A hits vs. emitting SARIF `note`
#     (`CORTEX-CUSTOM-TIER2A-AUDIT`; Ratchet: true cannot relax to false)
ci_block_custom_tier2a: false

# 14. Tier-3 external non-secret host path posture (ADR-0020; Ratchet: `strict_grant_required` (2) > `readonly_allowed` (1) > `hands_off` (0))
external_host_policy: "hands_off"

# 15. Bounded local reversible Git write posture (ADR-0021; Ratchet: `grant_required` (1) > `workspace_allowed` (0))
git_local_write_policy: "workspace_allowed"
```

#### Built-in Template Presets (`cortex init --template <strict|balanced|startup>`) & Solo Baseline

| `PolicyControls` Field | Ratchet Direction (`parent -> child`) | `strict` | `balanced` *(default)* | `startup` |
| :--- | :--- | :--- | :--- | :--- |
| `max_fanout_files` | `child <= parent` *(lower is stricter)* | `16` | `200` (`DEFAULT_MAX_FANOUT_FILES`) | `500` |
| `min_ast_nodes` | `child >= parent` *(higher is stricter)* | `25` | `15` (`DEFAULT_MIN_AST_NODES`) | `6` |
| `min_normalized_tokens` | `child >= parent` *(higher is stricter)* | `40` | `25` (`DEFAULT_MIN_NORMALIZED_TOKENS`) | `10` |
| `quorum_two_way_door` | `child >= parent` | `2` | `1` | `1` |
| `quorum_one_way_door` | `child >= parent` | `2` | `2` | `1` |
| `allow_inline_suppressions` | `false` cannot relax to `true` | `false` | `false` | `true` |
| `egress_mode` | `strictly_local` (2) `>=` `cloud_llm` (1) | `"strictly_local"` | `"cloud_llm"` | `"cloud_llm"` |
| `rule_severities` | Child must retain all parent keys at `rank >= parent` | `{}` *(pin live IDs via org/repo policy)* | `{}` *(pin live IDs via org/repo policy)* | `{}` |
| `required_axiom_ids` | `parent ⊆ child` (set superset) | `AX-001`, `AX-002`, `AX-003`, `AX-004` | `AX-001`, `AX-002`, `AX-003` | `AX-001` |
| `protected_paths_tier1` | Child Tier-1 subsumes every parent Tier-1 glob | `[]` | `[]` | `[]` |
| `protected_paths_tier2a` | Child Tier-1 `∪` Tier-2A subsumes every parent Tier-2A glob | `["scripts/**"]` | `[]` | `[]` |
| `relaxed_default_tier2a_paths` | **Inverted:** parent subsumes every child relaxation glob | `[]` | `[]` | `[]` |
| `ci_block_custom_tier2a` | `true` cannot relax to `false` | `false` | `false` | `false` |
| `external_host_policy` | `strict_grant_required` (2) `>=` `readonly_allowed` (1) `>=` `hands_off` (0) | `"strict_grant_required"` | `"hands_off"` | `"hands_off"` |
| `git_local_write_policy` | `grant_required` (1) `>=` `workspace_allowed` (0) | `"grant_required"` | `"workspace_allowed"` | `"workspace_allowed"` |

*(Built-in templates intentionally emit empty `rule_severities: {}` and `protected_paths_tier1: {}` across all `15` `(template, preset)` combinations so they never hardcode dead rule IDs or phantom repo-layout globs. Solo repositories creating their first lockfile via `cortex policy` without `--init-baseline` start from `PolicyControls::minimal_solo_baseline` — `max_fanout_files: 200`, `min_ast_nodes: 15`, `min_normalized_tokens: 25`, `quorum_two_way_door: 1`, `quorum_one_way_door: 1` when `maintainers.toml` is absent, `allow_inline_suppressions: false`, `egress_mode: "cloud_llm"`, `rule_severities: {}`, `required_axiom_ids` seeded strictly from `OneWayDoor` axioms if `_genesis/constitution.yaml` is present on disk, `external_host_policy: "hands_off"`, and `git_local_write_policy: "workspace_allowed"` — avoiding unexpected `Strict` lockouts.)*

#### Orthogonal `--template` × `--preset` `PolicyControls` Reconciliation (`ADR-0024`)

`cortex init` separates **governance rigor** (`--template strict|balanced|startup`, defaulting to `balanced` when `--preset` is supplied alone) from **domain archetype** (`--preset web-saas|systems-security|library-sdk|data-ml|minimal`, canonical `kebab-case`) while keeping `policy.lock.json` at `schema_version = "1.3"` (`0` schema bumps) and `Constitution::default_profile()` byte-identical (`web-saas`, `preset: None`, zero unsolicited `preset:` churn during `cortex upgrade`):

- **5 Explicit Presets:** `web-saas`, `systems-security`, `library-sdk`, `data-ml`, and `minimal` (blank-slate: `guardian_watch: []`, `axioms: []`, even under `strict`). All 5 explicit presets emit `mastery: []` and `active_growth: []` so workstation-personal ZPD stays strictly in `$CORTEX_HOME/profile.yaml`.
- **Reconciled `PolicyControls::from_template_and_preset`:** Sets `required_axiom_ids` to `{AX-001}` (`startup`), `{AX-001..AX-003}` (`balanced`), or `{AX-001..AX-004}` (`strict`) for domain presets and `None`, and **`{}`** across all 3 templates for `minimal` (recording `"preset:<kebab-name>"` in `policy.lock.json.hierarchy` when explicitly selected). `rule_severities` and `protected_paths_tier1` remain `{}` across all `15` combinations.
- **Monotonic Ratchet & Floor Guards:** `Startup(P) <= Balanced(P) <= Strict(P)` and `Minimal(T) <= DomainPreset(T)` hold monotonically under `merge_policy_ratchet`. Downgrading an existing lockfile (e.g., to `minimal`) fails closed (`POLICY_RATCHET_VIOLATION`, `EXIT 78`) unless `--force-reset-policy` is supplied (team relaxations remain subject to `cortex policy sign`). Explicit `--parent-policy` is enforced **unconditionally** even under `--force-reset-policy`; passing `--template` or `--preset` without `--write-policy-lock` when `policy.lock.json` exists fails closed upfront **before** mutating `_genesis/constitution.yaml`; `init --write-policy-lock` materializes v1.3 defaults on legacy lockfiles, ratchets against both `effective_controls` and `parent_controls_floor`, and preserves `parent_controls_floor`; and `cortex policy --init-baseline` reconciles against on-disk `constitution.preset` (`PolicyInitBaseline::Minimal` auto-populates strictly `OneWayDoor` axioms).

#### 15/15 `PolicyControls` Runtime, Hook & CI Enforcement Matrix

| Control(s) | Live Enforcement Points | Failure Mode & Exit Code |
| :--- | :--- | :--- |
| `max_fanout_files`, `min_ast_nodes`, `min_normalized_tokens` | `cortex ci-check --tier 1` (`ci_check.rs`) and `Stop` hook Tier 1 snapshot AST diff (`ci_check/tier1.rs`) tighten `diff_cfg` monotonically from `policy.lock.json`. | Blocks PR (`EXIT 1`, `TIER1_AST_POLICY_VIOLATION` / `ROUTE_FANOUT_LIMIT_EXCEEDED`) or triggers `Stop` hook 1-turn remediation. |
| `egress_mode` | `cortex serve` UDS `HELLO` handshake (`serve/lifecycle/mod.rs`), prompt hooks (`H7`), and per-request Exocortex backend (`serve/backend_ops.rs`) via `check_egress_allowed`. | Rejects `cloud_llm` session when locked to `strictly_local` (`POLICY_EGRESS_DENIED` / `PermissionDenied`). |
| `quorum_two_way_door`, `quorum_one_way_door` | `effective_quorum_floor` enforced across `approve`, `decide`, `reject`, `adr stamp` (both default DB-sync and `--no-db`), `adr adopt/revoke/veto/supersede`, `md_sync`, `tui`, `serve` `promote_verify`, `stateless_fallback`, `adr site`, and `relay_sync`. | Refuses under-quorum or unsigned promotions (`QUORUM_REQUIRED` / `POLICY_TAMPER_DETECTED`, `EXIT 78`). |
| `allow_inline_suppressions` | `cortex ci-check` suppression diff gate (`ci_check.rs`). When `false`, even `--suppression-approved` (`cortex:suppression-approved`) is rejected. | Fails PR (`EXIT 79`, `SUPPRESSION_BYPASS_REQUIRES_APPROVAL`). |
| `rule_severities` | `cortex ci-check --tier 1` (unborn-`HEAD`, diff, and `HEAD ∪ worktree` snapshot via `apply_locked_ast_rule_severities` + `check_rule_severities`), Tier-2 SCIP rules, `cortex rules lint` (`commands/rules_cmd.rs`), and the shared read-only `.cortex/rules/**` inventory powering `adr site`, `adr health`, and `cortex-admin` (`ADR-20261226-029805`). | Fails on missing or downgraded rule (`POLICY_RULE_MISSING` / `POLICY_RULE_DOWNGRADED`: `EXIT 78` in `ci-check`, `EXIT 1` in `rules lint`) and elevates advisory rules to blocking (`Enforced in CI`) if locked at `error`/`block` (never elevating invalid/unranked YAML severities). |
| `required_axiom_ids` | `cortex init` (`init_cmd.rs`), `cortex ci-check` (including unborn `HEAD`), `cortex serve` `HELLO` & Exocortex ops, `cortex policy verify`, and `cortex doctor` `DOC-13` (`doctor/mod.rs`) via `check_required_axioms`. | Fails closed (`POLICY_AXIOM_MISSING` / `POLICY_TAMPER_DETECTED`, `EXIT 78`). |
| `protected_paths_tier1`, `protected_paths_tier2a`, `relaxed_default_tier2a_paths` | `< 0.2 ms` `load_verified_repo_path_policy_fast` across `PreToolUse` / `Grants` / MCP (write/exec-only, never blocking reads; `ADR-0017` §1 also enforces fail-closed `guard.policy.lock-tampered` on mutating delegation/scheduling/swarm calls, leaving only verified Antigravity read-only `research` open for diagnostics), `Stop` (`HEAD ∪ worktree` `strictest_union`), `ci-check` (base lockfile + 2-step `parent_controls_floor`), and `orchestrate` (SRT `denyWrite` + `barrier.rs`). | Custom Tier-1: `EXIT 78` (`NON_GRANTABLE_INVARIANT`); custom Tier-2A: `ACCESS_GRANT_REQUIRED` (`ADR-0002` grant in `PreToolUse`), `EXIT 78` in `orchestrate/barrier.rs`; unrelaxed `.github/workflows/**`: `EXIT 78` in `ci-check` before custom Tier-2A audit. |
| `ci_block_custom_tier2a` | `cortex ci-check --tier 1` (`ci_check.rs`) on changes matching `protected_paths_tier2a` (while `orchestrate/barrier.rs` always blocks subagent custom Tier-2A writes with `EXIT 78`). | `false`: emits SARIF `note` (`CORTEX-CUSTOM-TIER2A-AUDIT`, `EXIT 0`); `true`: blocks PR (`EXIT 78` without `--policy-approved`). |
| `external_host_policy` (`ADR-0020`) | `< 0.2 ms` `load_verified_repo_path_policy_fast` in `PreToolUse`, `Stop` (`strictest_union`), `ci-check`, and `doctor` (`DOC-13`). Absent `None` in legacy `"1.1"`/`"1.2"` resolves fail-closed to `"strict_grant_required"`. | `hands_off` defers non-secret Tier-3 host paths to OS/IDE sandbox; `readonly_allowed` requires `ADR-0002` grant on writes; `strict_grant_required` requires grant on both reads and writes (`EXIT 78` without grant). |
| `git_local_write_policy` (`ADR-0021`) | `< 0.2 ms` `load_verified_repo_path_policy_fast` in `PreToolUse` (`git_local.rs` / `git_local_inline.rs`), `Stop` (`strictest_union`), `ci-check`, and `doctor` (`DOC-13`). Absent `None` in legacy `"1.1"`/`"1.2"` resolves fail-closed to `"grant_required"`. | `workspace_allowed` permits bounded local reversible `git add\|commit -m\|branch\|switch -c\|stash` in-workspace; `grant_required` gates local Git writes on an `ADR-0002` grant (`EXIT 78` without grant). |

Seal an org floor into a workspace lockfile in `/dev/tty` (subsequent `cortex init --write-policy-lock` runs preserve verified `effective_controls` and `parent_controls_floor` unless `--template` or `--force-reset-policy` is explicitly passed):

```sh
cortex init --template balanced --parent-policy '/etc/cortex/org-policy.yaml' --write-policy-lock
```

---

### 3.2 Schema 2 — `policy.lock.json` (`schema_version: "1.3"`, `"1.2"` & `"1.1"` Compatibility)

Generated by `compute_policy_lock` / `compute_policy_lock_with_parent_floor` and verified by `verify_policy_lock_nofollow` & `load_verified_repo_path_policy_fast` (`crates/cortex-core/src/policy_ratchet/lockfile.rs`). Stored at `<workspace_root>/policy.lock.json` (`0644`, `<= 256 KiB`, atomic `O_NOFOLLOW` temp + `fsync` + `rename`).

```json
{
  "schema_version": "1.3",
  "effective_controls": {
    "max_fanout_files": 64,
    "min_ast_nodes": 20,
    "min_normalized_tokens": 30,
    "quorum_two_way_door": 1,
    "quorum_one_way_door": 2,
    "allow_inline_suppressions": false,
    "egress_mode": "cloud_llm",
    "rule_severities": {
      "AX-001-RAW-SQL-RS": "block",
      "AX-001-RAW-SQL-TS": "block"
    },
    "required_axiom_ids": [
      "AX-001",
      "AX-002",
      "AX-003"
    ],
    "protected_paths_tier1": [
      "Dockerfile",
      "infra/prod/**"
    ],
    "protected_paths_tier2a": [
      "billing/**",
      "migrations/**"
    ],
    "external_host_policy": "hands_off",
    "git_local_write_policy": "workspace_allowed"
  },
  "hierarchy": [
    "parent:/etc/cortex/org-policy.yaml",
    "template:balanced"
  ],
  "constitution_blake3": "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
  "rules_blake3": {
    "raw-sql-ban.yml": "1111111111111111111111111111111111111111111111111111111111111111",
    "security/scip-auth-reachability.yaml": "2222222222222222222222222222222222222222222222222222222222222222"
  },
  "maintainers_blake3": "3333333333333333333333333333333333333333333333333333333333333333",
  "packs_blake3": {
    "security-auth.pack": "4444444444444444444444444444444444444444444444444444444444444444"
  },
  "parent_controls_floor": {
    "max_fanout_files": 64,
    "min_ast_nodes": 20,
    "min_normalized_tokens": 30,
    "quorum_two_way_door": 1,
    "quorum_one_way_door": 2,
    "allow_inline_suppressions": false,
    "egress_mode": "cloud_llm",
    "rule_severities": {
      "AX-001-RAW-SQL-RS": "block",
      "AX-001-RAW-SQL-TS": "block"
    },
    "required_axiom_ids": [
      "AX-001",
      "AX-002",
      "AX-003"
    ],
    "protected_paths_tier1": [
      "Dockerfile",
      "infra/prod/**"
    ],
    "protected_paths_tier2a": [
      "billing/**",
      "migrations/**"
    ],
    "external_host_policy": "hands_off",
    "git_local_write_policy": "workspace_allowed"
  },
  "lock_blake3": "5555555555555555555555555555555555555555555555555555555555555555"
}
```

#### Field Semantics, 6-Layer Precedence & Security Checks (`ADR-0003`, `ADR-0010`, `ADR-0011`, `ADR-0020`, `ADR-0021`)

- `schema_version`: Runtime accepts **`"1.1"`** (byte-identical 9-field canonical digest parity), **`"1.2"`** (byte-identical frozen 13-field `CanonicalPolicyControlsV1_2` + optional `parent_controls_floor`), and **`"1.3"`** (15-field `PolicyControls` adding `external_host_policy` and `git_local_write_policy`, omitting empty sets and `ci_block_custom_tier2a: false`). Absent `None` v1.3 posture fields in `"1.1"`/`"1.2"` resolve fail-closed to `strict_grant_required` / `grant_required`. Legacy **`"1.0"`** lockfiles are rejected fail-closed at runtime with `POLICY_TAMPER_DETECTED` (`EXIT 78`, upgrade-only via `cortex upgrade`).
- **Raw-JSON Anti-Smuggling (`V1_2_SMUGGLE_KEYS` & `V1_3_SMUGGLE_KEYS`):** Pre-deserialization inspection rejects any `"1.0"` or `"1.1"` lockfile containing the 5 v1.2 keys (`protected_paths_tier1`, `protected_paths_tier2a`, `relaxed_default_tier2a_paths`, `ci_block_custom_tier2a`, `parent_controls_floor`), and rejects any `"1.0"`–`"1.2"` lockfile containing the 2 v1.3 keys (`external_host_policy`, `git_local_write_policy`) across `root`, `effective_controls`, and `parent_controls_floor` (`EXIT 78`).
- `parent_controls_floor`: Optional persisted monotonic ancestor baseline (`--parent-policy`). Defeats 2-step solo or team ratchet weakening across upgrades, `cortex policy reseal`, `cortex init --write-policy-lock`, and PR diffs (`ci-check` verifies both `base.parent_controls_floor -> head.parent_controls_floor` monotonicity and `merge_policy_ratchet(floor, &head.effective_controls)`).
- `constitution_blake3`, `rules_blake3`, `maintainers_blake3`, `packs_blake3`: `BLAKE3` digests over `_genesis/constitution.yaml` (`<= 50 KiB`), recursive `.cortex/rules/**` (depth `<= 8`, `<= 256 KiB`/file), parse-validated `_genesis/maintainers.toml` (`<= 64 KiB`), and `.cortex-pack/*.pack` (`<= 512 KiB`/file), all `O_NOFOLLOW`.
- **6-Layer Path Precedence (`ADR-0010`, `ADR-0011`, `ADR-0020`):** Effective write/exec evaluation order is: `1. TIER1_CORTEX_INVARIANT` (built-in exact CORTEX SSOT + write-only Protected-Ancestor Guard; see [Security Hardening](./security-hardening-and-trust-boundaries.md)) > `2. TIER0_MANAGED_TEMPLATE` > `3. TIER2_SENSITIVE_BREAK_GLASS` > `4. protected_paths_tier1` > `5. protected_paths_tier2a` > `6. Default .github/workflows/** \ relaxed_default_tier2a_paths` > `NormalWorkspace` (with non-secret external host paths governed by Tier-3 `external_host_policy`).
- `lock_blake3`: Constant-time verified canonical `BLAKE3` dispatching on `schema_version` (`CanonicalLockPayloadV1_1` for `"1.1"`, `CanonicalLockPayloadV1_2` for `"1.2"`, `CanonicalLockPayloadV1_3` for `"1.3"`).
- **Preflight Verification (`DOC-13`):** `cortex doctor` validates `policy.lock.json` `"1.1"`/`"1.2"`/`"1.3"` integrity, active `external_host_policy` & `git_local_write_policy` posture, `required_axiom_ids`, `parent_controls_floor`, and custom path-tier counts fail-closed (`EXIT 78`; see [Integrations & Isolation](./integrations-and-isolation.md)).

> [!IMPORTANT]
> **Mandatory `CORTEX_CI_IMAGE` Rollout Order (`ADR-0020`, `ADR-0021`):** Always upgrade your pinned `vars.CORTEX_CI_IMAGE` in GitHub Actions to a current release image before committing a **`v1.3`** `policy.lock.json`. Earlier CI images reject newer lockfile schema versions fail-closed with `EXIT 78`.

#### Managing `policy.lock.json`, Legacy `1.0` Migration & Bounded `git switch -c`
- **Human-Only `cortex policy` CLI (`ADR-0011`, `ADR-0020`, `ADR-0021`):** Every `cortex policy` subcommand (`show`, `verify`, `reseal`, `protect`, `relax-default`, `ci-block-tier2a`, `external-host`, `git-local-write`, `sign`) runs as `StatelessZeroDb`, blocks agent/subagent shells (`EXIT 78`), enforces a physical 4-digit `/dev/tty` CSPRNG PIN on weakening operations (`protect remove`, `relax-default add`, `ci-block-tier2a off`, `external-host` / `git-local-write` relaxations), and supports team Ed25519 SSHSIG ratchet co-signing into `policy.lock.json.sigs`. For complete flags and command examples, see [Features & CLI Reference](./features-and-cli-guide.md); for `GitLocalAction::Branch` flag-free `git switch -c <branch>` bounds, see [Security Hardening](./security-hardening-and-trust-boundaries.md).
- **Non-Destructive Legacy `1.0` Lockfile Migration (`cortex upgrade`):** Intact legacy `schema_version: "1.0"` lockfiles migrate non-destructively via `cortex upgrade --dry-run` / `cortex upgrade --restart-service` (`ADDITIVE_SCHEMA_MIGRATION`), preserving verified `effective_controls`, `hierarchy`, and `parent_controls_floor` verbatim while sealing `maintainers_blake3` and `packs_blake3` with `SHA-256`-verified out-of-tree rollback under `$CORTEX_HOME/upgrades/<ws_stem>/` (see [Integrations & Isolation](./integrations-and-isolation.md) for daemon-coordinated upgrade & recovery procedures).

---

### 3.3 Schema 3 — `_genesis/constitution.yaml` (`Constitution`)

Parsed by `Constitution::from_yaml_str` / `Constitution::load_from_workspace` (`crates/cortex-core/src/exocortex.rs:32-374`). Strictly `<= 50 KiB` (`MAX_CONSTITUTION_BYTES`), `O_NOFOLLOW | O_NONBLOCK`, owner EUID check (`meta.uid() == geteuid()`).

```yaml
# _genesis/constitution.yaml (L2 Project Governance Root — committed to Git)
version: "3.3"
project_id: "acme-payments-platform"   # Metadata only; NEVER trusted for BOLA namespace binding
# Optional SCIP egress sensitivity ceiling (`ADR-0013`): "local_only" (default when omitted) | "shareable" | "public"
# Sealed by `policy.lock.json` `constitution_blake3`; overridden to `local_only` if `policy.lock.json` locks `egress_mode: "strictly_local"`.
# scip_sensitivity: "shareable"

identity:
  profile: "Distributed Payments, Zero-Trust Auth & Polyglot API Platform"
  primary_language: "en"               # "en" or "tr" (DIL-09: A = "en", B = "tr")
  preserve_english_terms: true         # default: true

expertise_map:
  # Repo-wide default baseline; individual developers override mastery & active_growth
  # via workstation-local `$CORTEX_HOME/profile.yaml` (`cortex calibrate --personal`).
  mastery:
    - domain: "Frontend Architecture, State Machines, TypeScript & Modern UI Systems"
      level: "SENIOR_PLUS"
    - domain: "Container Orchestration, Observability, CI/CD & Zero-Trust IAM"
      level: "SENIOR_PLUS"
  active_growth:
    - domain: "Neuro-Symbolic Agentic Systems, Rust Systems Programming & Protocol Design"
      target_level: "ARCHITECT"
  # Normative compliance red lines — ALWAYS sourced from Git `_genesis/constitution.yaml`.
  # Personal profiles are structurally forbidden from declaring or altering `guardian_watch`.
  guardian_watch:
    - domain: "Multi-Tenant Data Privacy, Cryptographic Lifecycle & Compliance"
      sensitivity: "STRICT"            # STRICT triggers Slot-1 non-evictable `.cortex-pack` protection
    - domain: "Inference Token Economics, Cloud Egress & Runaway SaaS Costs"
      sensitivity: "HIGH"

axioms:
  - id: "AX-001"
    statement: "Distributed side effects must enforce idempotency keys, explicit timeouts, and fault isolation; raw SQL string concatenation at payment and auth boundaries is forbidden."
    reversibility: "one_way_door"      # "one_way_door" | "two_way_door"
    weight: 0.98                       # default: 0.90
    review_horizon_days: 180           # default: 180
  - id: "AX-002"
    # Guides user applications built with CORTEX-OS (CORTEX-OS core/relay itself remains strictly local-first & zero-OIDC/IdP)
    statement: "Prefer open protocols (MCP, OIDC, OpenTelemetry) over black-box dependencies; read tenant_id strictly from verified session context."
    reversibility: "one_way_door"
    weight: 0.92
    review_horizon_days: 180
  - id: "AX-003"
    statement: "Do not introduce premature abstractions or generic frameworks before proving three concrete production use cases."
    reversibility: "one_way_door"
    weight: 0.95
    review_horizon_days: 180
```

#### Key Operational Invariants

- **Axiom Drift Sync (`sync_constitution_axioms_into_store`):** On `cortex init` / `cortex init --target <harness> --db` (and constitution reloads), CORTEX-OS idempotently seeds and synchronizes every entry in `constitution.axioms` into `cortex.sqlite` and `RcuIndex` as `NodeType::Axiom` / `EpistemicStatus::Constitutional`. If `title` (`Constitutional Axiom <id> (weight=<w>)`), `body`, `reversibility`, `review_horizon_days`, or `epistemic_status` changed in `_genesis/constitution.yaml`, it applies an atomic `SAVEPOINT` update backed by a `MODIFY_CONSTITUTIONAL` `constitution_sync` anchor; unchanged axioms are a zero-write no-op.
- **Namespace Security (BOLA Defense):** `project_id` is informational only. The daemon's `authorized_namespace` (`ws:<32-hex>`) is derived strictly from `<common_git_dir>/cortex/ws_cap.token` (or canonical non-git root digest) during UDS `HELLO`.
- **SCIP Egress Sensitivity Ceiling (`scip_sensitivity`, `ADR-0013`):** Optional top-level `scip_sensitivity` (`local_only` | `shareable` | `public`) defaults fail-closed to `local_only` when omitted (and omits `None` from `Constitution::canonical_blake3()`, preserving existing digests). Because `_genesis/constitution.yaml` is Tier-1 `NON_GRANTABLE_INVARIANT` and sealed by `policy.lock.json` `constitution_blake3`, agents cannot alter it; whenever `policy.lock.json` locks `egress_mode: "strictly_local"`, the effective SCIP ceiling is unconditionally overridden to `local_only`. CLI `--sensitivity` may only tighten (`requested >= repo_ceiling`), never relax, and reverting `scip_sensitivity` back to `local_only` (or removing the key) revokes `cloud_llm` SCIP reads immediately on the next daemon RPC.
- **Optional `preset` Archetype Tag & Hardened Atomic Writer (`ADR-0024`):** Optional top-level `preset` (`"web-saas"` | `"systems-security"` | `"library-sdk"` | `"data-ml"` | `"minimal"`, canonical `kebab-case`) is omitted when `None` so `Constitution::default_profile().canonical_blake3()` stays 100% byte-identical and `cortex upgrade` (`KeyManagedConstitution`) never injects an unsolicited `preset:` key into existing workspaces. `Constitution::write_to_workspace_nofollow` enforces `O_NOFOLLOW | O_NONBLOCK`, `create_new` CSPRNG atomic rename, full ancestor symlink-chain checks, and EUID ownership verification.
- **Why Personal ZPD Lives in `$CORTEX_HOME/profile.yaml`:** Editing `_genesis/constitution.yaml` per developer causes Git merge conflicts, drifts `constitution_blake3` in `policy.lock.json`, and mixes personal learning preferences with team red lines (`PersonalProfile` uses `#[serde(deny_unknown_fields)]` and never accepts `preset`, `scip_sensitivity`, `guardian_watch`, `axioms`, or `project_id`). Team members run `cortex calibrate --personal` (decoupled 5-question ZPD wizard / partial flags) instead; maintainers updating shared defaults run `cortex calibrate --project --force` (which preserves `project_id`, `scip_sensitivity`, `preset` [incl. `minimal`'s empty axioms/guardians unless `--reset-axioms`], `axioms`, and `guardian_watch`) and re-seal via `cortex policy reseal` or `cortex init --write-policy-lock`.

---

### 3.4 Schema 4 — `_genesis/maintainers.toml` (`MaintainersRegistry`, `ADR-0004`)

Parsed by the zero-dependency strict-allowlist parser `MaintainersRegistry::from_toml_str` (`crates/cortex-core/src/maintainers/`), loaded strictly from the enclosing `.git` root (`find_ancestor_maintainers_nofollow`, never from untrusted nested subdirectories).

```toml
# _genesis/maintainers.toml (L2 Governance Root + Orthogonal ADR-0004 RBAC Authority)
# Top-level allowlist ONLY: `version`, `quorum_two_way_door`, `quorum_one_way_door`
# Cap: <= 64 KiB (MAX_MAINTAINERS_TOML_BYTES), O_NOFOLLOW | O_NONBLOCK
version = "1"
quorum_two_way_door = 1
quorum_one_way_door = 2

# ---------------------------------------------------------------------------
# [[maintainers]] — Active & Revoked Cryptographic Maintainer Principals
# ---------------------------------------------------------------------------
[[maintainers]]
id = "alice-sec"
name = "Alice (Security Lead)"
role = "security"
pubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleAliceSecurityKeyMaterial000000000001"
scopes = ["crates/auth/**", "infra/**", "migrations/**", "proto/auth/**"]

[[maintainers]]
id = "bob-arch"
name = "Bob (Principal Architect)"
role = "architect"
pubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleBobArchitectKeyMaterial0000000000002"
# Omitted `scopes` => repository-wide global scope (`["**"]`).
# NOTE: Explicit `scopes = []` is FORBIDDEN (fails closed at parse time).

[[maintainers]]
id = "carol-be"
name = "Carol (Backend Lead)"
role = "backend"
pubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleCarolBackendKeyMaterial0000000000003"
scopes = ["crates/payments/**", "crates/auth/**", "proto/**", "openapi/**", "migrations/**"]

[[maintainers]]
id = "dave-fe"
name = "Dave (Frontend Lead)"
role = "frontend"
pubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleDaveFrontendKeyMaterial000000000004"
scopes = ["apps/web/**", "apps/mobile/**", "openapi/**"]

[[maintainers]]
id = "eve-former"
name = "Eve (Rotated Key)"
role = "security"
pubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleEveRotatedKeyMaterial00000000000005"
revoked_after = "2026-06-30"   # Normalized to 2026-06-30T23:59:59Z; checked against trusted UTC `now_iso`

# ---------------------------------------------------------------------------
# [[approval_policies]] — Domain & Risk-Scoped Approval / Veto Gates (<= 64)
# ---------------------------------------------------------------------------
[[approval_policies]]
name = "auth-and-security-boundary"
path_globs = ["crates/auth/**", "infra/**", "migrations/**"]
risk_tags = ["security", "one_way_door"]
min_quorum = 2
required_roles = ["security"]
veto_roles = ["security", "architect"]

[[approval_policies]]
name = "polyglot-api-seams"
path_globs = ["proto/**", "openapi/**"]
risk_tags = ["api-contract", "one_way_door"]
min_quorum = 2
required_roles = ["backend"]
veto_roles = ["architect", "security"]

[[approval_policies]]
name = "frontend-ui-changes"
path_globs = ["apps/web/**", "apps/mobile/**"]
min_quorum = 1
required_roles = ["frontend"]
veto_roles = ["architect"]
```

#### Strict Parser Allowlist, Key Types & Resource Caps

| Constraint | Exact Enforced Limit / Rule (`crates/cortex-core/src/maintainers/`) |
| :--- | :--- |
| **File & Table Bounds** | `MAX_MAINTAINERS_TOML_BYTES = 64 KiB`; `MAX_APPROVAL_POLICIES = 64`; `MAX_POLICY_LIST_ITEMS = 64` (per `scopes`, `path_globs`, `risk_tags`, `required_roles`, `veto_roles`); `MAX_ADR_SIGNATURES = 64` per ADR. |
| **Strict Key Allowlists** | Only `[[maintainers]]` and `[[approval_policies]]` tables allowed. Top-level keys allowlisted strictly to `version`, `quorum_two_way_door` (`>= 1`), `quorum_one_way_door` (`>= 1`). Deprecated `quorum = 2`, typos, duplicate keys, duplicate `id`s, duplicate policy `name`s, `min_quorum = 0`, and explicit empty `scopes = []` fail closed immediately. |
| **Allowed OpenSSH Key Types** | `ssh-ed25519`, `sk-ssh-ed25519@openssh.com`, `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`, `sk-ecdsa-sha2-nistp256@openssh.com` (base64 blob `<= 4096` chars; trailing comments stripped; control chars & OpenSSH options rejected). |
| **Glob & Token Validation** | Rejects blank entries, NUL/control characters, backslashes `\`, `..` traversal segments, and degenerate `"/"`, `"."`, `"./"`. Maintainer `id`: `1..=128` ASCII `[A-Za-z0-9._@-]`. |
| **Trusted `ssh-keygen` Resolution** | Resolved exclusively from `/usr/bin/ssh-keygen` or `/bin/ssh-keygen` (root-owned, executable, not group/world writable, scrubbed `PATH=/usr/bin:/bin`); `10s` per-verification timeout (`SSH_KEYGEN_VERIFY_TIMEOUT`); unknown/revoked/ineligible/duplicate signers pre-filtered *before* spawning `ssh-keygen`. |

#### Anti-Bypass Evaluation Rules (`evaluate_effective_policy` / `evaluate_decision_signatures`)

1. **Unscoped Targets Match All Path-Scoped Policies:** If a decision or ADR omits `path_globs` (empty `target_paths`), it matches **every** path-scoped `[[approval_policies]]` entry and requires global maintainers (omitted `scopes` or `"**"`). Contributors cannot dodge `auth-and-security-boundary` by leaving `path_globs` blank.
2. **Symmetric Glob Overlap (`globs_overlap(policy_glob, target_glob)`):** Policy matching succeeds whenever *any* concrete path matches both globs (e.g., an ADR widened to `crates/**` or `**` still overlaps `crates/auth/**` and triggers `auth-and-security-boundary`).
3. **Asymmetric Maintainer Scope Containment (`glob_subsumes(scope_glob, target_glob)`):** For a scoped maintainer to be eligible, **every** target glob must be strictly subsumed by at least one of the maintainer's scopes ($L(\text{target}) \subseteq L(\text{scope})$). A maintainer scoped to `crates/auth/jwt/**` cannot approve an ADR scoped to `crates/auth/**` or `**`.
4. **Implicit Risk Tags & Most-Restrictive Policy Union:** Target `risk_tags` are automatically augmented with `"one_way_door"` (or `"two_way_door"`) and `"constitutional"` (when applicable). Across all matching policies $M$:
   - `effective_min_quorum = max(base_quorum, policy_lock_quorum_floor, max_{P in M} P.min_quorum)`
   - `effective_required_roles = ⋃_{P in M} P.required_roles`
   - `effective_veto_roles = ⋃_{P in M} P.veto_roles`
5. **Deny-Overrides-Allow Veto Precedence:** Any single cryptographically verified veto (using `cortex-adr-veto-v1` or `cortex-hitl-reject-v1`) from an active, scope-eligible maintainer in `effective_veto_roles` yields `GovernanceVerdict::Vetoed` and **unconditionally blocks** acceptance regardless of how many approvals exist.
6. **Distinct-Signer Deduplication & Fail-Closed Unsatisfiability:** Approvals and vetoes are deduplicated strictly by cryptographically verified `maintainer_id` (`BTreeSet<String>`), evaluated against trusted UTC `now_iso` (never trusting frontmatter `signed_at`/`stamped_at`). If active scope-eligible maintainers cannot satisfy `effective_min_quorum` or all `required_roles`, evaluation returns `GovernanceVerdict::Denied` with `UNSATISFIABLE_QUORUM` or `MISSING_REQUIRED_ROLE`.

---

### 3.5 Schema 5 — Hardened `.cortex-pack/**.pack` (`CortexPack`) vs. `RulePackManifest` v1.1 (`cortex rules pack`, `ADR-0025`)

CORTEX-OS maintains a clean separation between runtime critic cartridges and acceptance-tested rule/ADR/cartridge installer bundles (while allowing `RulePackManifest` v1.1 to optionally deliver validated `CortexPack` cartridges atomically alongside AST rules and quarantined ADRs):

| Dimension | `.cortex-pack/**.pack` (`CortexPack`) | `RulePackManifest` v1.1 / v1.0 (`cortex rules pack list\|verify\|install\|uninstall\|sign`) |
| :--- | :--- | :--- |
| **Source Modules** | `crates/cortex-core/src/critic/{schema.rs, guards.rs, pack_loader.rs, routing.rs, enrich.rs}` (`CortexPack`, `PackRule`, `PackRoutingGuards`) | `crates/cortex-core/src/rule_packs/{mod.rs, parser.rs, signing.rs, verify.rs, install.rs, uninstall.rs, receipts.rs, builtins/}` (`RulePackManifest`, `PackAstRule`, `PackAdrEntry`) |
| **Purpose** | **Runtime Critic & Steelman Domain Cartridges:** Injects domain blind spots and deterministic 3-Hop Chess Critic templates into `cortex_steelman_challenge` and `cortex critic` (`0` matched rules => `0` findings; zero unconditional `critic_rules[0]` fallback). | **Portable Rule, ADR & Cartridge Distribution Bundle:** Bundles `ast-grep` YAML rules (`must_catch`/`must_pass`), quarantined ADRs, and optional v1.1 `critic_packs` for atomic `StatelessZeroDb` installation (plus 4 curated offline `--builtin` bundles: `sql-injection-guard`, `security-basics`, `distributed-resilience`, `finops-llm-guard`). |
| **Location & Receipts** | Committed in `<workspace>/.cortex-pack/**.pack` (YAML or JSON; aligned bounded recursive `O_NOFOLLOW` traversal across `io.rs`, `critic`, and `serve/backend_ops_policy.rs`: `MAX_PACK_DIR_DEPTH = 8`, `MAX_PACK_FILES_CAP = 512`, rejecting any symlink at every depth). | External `.yaml`/`.json` or compiled `--builtin` bundle installed by a human operator into `.cortex/rules/`, `_cortex/decisions/` (synced to `_cortex/adr.lock` with `source = "pack:<pack_id>@<version>"`), and optional `.cortex-pack/<id>.pack`; persists atomic per-pack receipts at `_cortex/packs/<pack_id>.receipt.json` (mirrored to `_cortex/pack-receipt.json` for N-1 compatibility; all registered as `USER_DATA_PRESERVED` in `cortex upgrade`). |
| **Integrity & Auth** | Strict `#[serde(deny_unknown_fields)]`, `schema_version` (`"3.3.0"`\|`"3.4.0"`), finite non-`-0.0` `confidence` in `0.0..=1.0`, explicit `severity` allowlist (`critical\|high\|medium\|low\|info`), canonical `blake3` digest (N-1 identical when optional `routing_guards` omitted), case-insensitive duplicate `pack_id` rejected fail-closed (`EXIT 78`), **+** sealed in `policy.lock.json` `packs_blake3`. | Strict `#[serde(deny_unknown_fields)]`, exact `schema_version` `"1.0"` or `"1.1"` (v1.0 raw-key check rejects `tags`/`critic_packs` even when `[]`), fallible hashing. **v1.1:** domain-separated `BLAKE3("cortex-rule-pack-v1.1\0" \|\| canonical_json)` + SSHSIG namespace `cortex-rule-pack-v1.1`; **v1.0:** byte-identical `BLAKE3("cortex-rule-pack-v1\0" \|\| ...)` + `cortex-adr-v1`. Required by default for external packs (`--allow-unsigned` explicit opt-out); `--builtin` compiled into trusted binary (still requires `/dev/tty` PIN when `maintainers.toml` is active or `--force` is passed). |
| **Hard Caps & Invariants** | `MAX_PACK_FILE_BYTES = 512 KiB`; **`MAX_ACTIVE_PACKS = 2`** hard ceiling; Slot 1 reserved for highest-ranked matched **`STRICT` Security/Compliance** guardian pack; per-pack flood caps (`80`/`36`); optional declarative `routing_guards` (`exclude_path_globs`, `exclude_context_keywords`, `ambiguous_keywords`, `require_any_signal` — activating only when `file_glob_score == 0`, all changed files or empty-file hint match exclusion, and zero `require_any_signal` tokens match); `MIN_CRITIC_CONFIDENCE = 0.75`; overflow surfaced in `dropped_packs` / `dropped_pack_ids`. | `MAX_RULE_PACK_BYTES = 512 KiB`; `<= 256 KiB`/rule; unified omitted-severity SSOT (`hint` rank `1` for AST, `block` rank `3` for SCIP); pre-write overwrite guard across `.cortex/rules/`, `_cortex/decisions/`, `_cortex/adr.lock` cross-source UIDs, and `.cortex-pack/` (with pre-overwrite rollback under `--force` + `/dev/tty` PIN); custom `--rules-dir`/`--adr-dir` forbidden when `policy.lock.json` is active; `adr stamp --staged` refuses in-place stamping on `_cortex/adr.lock`-tracked `_cortex/decisions/*` (`EXIT 78` — promote via copy/adapt into `docs/adr/ADR-XXXX-<slug>.md` with a local UID); `uninstall` checks receipt leaf paths, cross-pack ownership, and on-disk YAML rule IDs against locked `rule_severities` (`EXIT 78`) and deletes empty `_cortex/adr.lock`. |

#### Format A — Annotated `.cortex-pack/security-auth.pack` (`CortexPack`)

```yaml
# .cortex-pack/security-auth.pack (Runtime 3-Hop Critic & Steelman Cartridge)
# Sealed by BOTH its canonical `blake3` field AND `policy.lock.json::packs_blake3`
schema_version: "3.3.0"
pack_id: "security-auth"
version: "1.0.0"
title: "Zero-Trust Auth & Multi-Tenant Security Cartridge"
description: "Detects tenant isolation regressions, token validation gaps, and SQL boundary hazards."
priority: 100
domain_tags:
  - "security"
  - "auth"
  - "tenant"
  - "jwt"
guardian_domains:
  # Matching a `STRICT` entry in `_genesis/constitution.yaml` qualifies this pack
  # for the non-evictable Slot 1 inside `MAX_ACTIVE_PACKS = 2`!
  - "Multi-Tenant Data Privacy, Cryptographic Lifecycle & Compliance"
path_globs:
  - "crates/auth/**"
  - "migrations/**"
  - "proto/auth/**"
symbol_keywords:
  - "verify_jwt"
  - "tenant_id"
  - "session_claims"
axiom_refs:
  - "AX-001"
  - "AX-002"
blind_spots:
  - "Verify tenant_id derives strictly from verified session claims, never request headers or body."
  - "Verify key rotation keeps N-1 signature verification active during rolling deploys."
hop_templates: []
critic_rules:
  - id: "SEC-AUTH-001"
    title: "Unscoped tenant lookup across auth boundary"
    severity: "high"
    match_path_globs:
      - "crates/auth/**"
    match_keywords:
      - "tenant_id"
      - "x-tenant-id"
    match_symbols:
      - "resolve_tenant"
    hop_1_trigger: "Auth handler reads tenant identifier from client-controlled header or query param."
    hop_2_propagation: "Downstream repository queries bind attacker-controlled tenant_id into SQL WHERE clauses."
    hop_3_blast_radius: "Cross-tenant BOLA data exposure across all workspaces sharing the database."
    falsifiable_if: "All tenant_id lookups read exclusively from verified JWT/UDS session claims with unit test coverage."
    confidence: 0.92                     # Must be finite and >= 0.75 (MIN_CRITIC_CONFIDENCE)
    axiom_refs:
      - "AX-002"
# Canonical BLAKE3 over sorted JSON view with `blake3` removed (verified fail-closed on load)
blake3: "<64-hex-canonical-blake3-digest>"
```

#### Format B — Annotated `ts-zero-trust-pack.yaml` (`RulePackManifest` `v1.1`)

```yaml
# ts-zero-trust-pack.yaml (Signed Acceptance-Tested AST Rule, ADR & Optional Critic Installer Manifest)
schema_version: "1.1"
pack_id: "ts-zero-trust-pack"
version: "1.2.0"
description: "Signed TypeScript eval() guard and quarantined ADR cartridge."
tags:
  - "typescript"
  - "security"
signer_id: "alice-sec"
signature: |-
  -----BEGIN SSH SIGNATURE-----
  U1NIU0lH...
  -----END SSH SIGNATURE-----
rules:
  - id: "no-eval-call"
    language: "TypeScript"               # TypeScript | Tsx | JavaScript | Rust | Python | Go
    yaml: |
      id: no-eval-call
      language: TypeScript
      severity: error
      message: "Dynamic eval() execution is forbidden."
      rule:
        pattern: eval($$$ARGS)
    must_catch:
      - path: "src/unsafe_a.ts"
        content: "export const run = (s: string) => eval(s);\n"
    must_pass:
      - path: "src/safe_a.ts"
        content: "export const safeEval = (s: string) => JSON.parse(s);\n"
adrs:
  - uid: "ADR-0101"
    filename: "ADR-0101.md"
    markdown: |
      ---
      uid: ADR-0101
      title: "Forbid Dynamic eval() in TypeScript Services"
      epistemic_status: PROVISIONAL
      reversibility: one_way_door
      sensitivity: shareable
      path_globs:
        - "apps/web/**"
      ---

      # ADR-0101: Forbid Dynamic eval() in TypeScript Services

      - **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `cortex_stamp`, `stamped_at`, `cortex_sigs`).

      ## Context
      Dynamic `eval()` execution turns untrusted payloads into arbitrary code execution.

      ## Decision
      All request payloads must be parsed via typed schemas (`JSON.parse` + schema validation); `eval()` is banned across `apps/web/**`.

      ## Alternatives Considered
      Allowlisting specific `eval()` call sites was rejected due to injection bypass risk.

      ## Consequences
      Eliminates dynamic code-evaluation vectors across web services.

      ## Steelman Coverage
      Schema validators cover all dynamic parsing use cases with zero runtime code generation.
```

Verify, install, list, sign, or uninstall a `RulePackManifest` in `/dev/tty` (all 5 subcommands run `StatelessZeroDb`; signature verification is **on by default** for external packs):

```sh
# 1. Inspect curated offline built-in starter bundles and installed workspace packs
cortex rules pack list --builtin --installed --json

# 2. Verify a built-in starter bundle or external signed RulePackManifest v1.1 pack
cortex rules pack verify --builtin sql-injection-guard --json
cortex rules pack verify 'packs/ts-zero-trust-pack.yaml' --json

# 3. Install rules into `.cortex/rules/`, quarantine ADRs in `_cortex/decisions/` + `_cortex/adr.lock`,
#    materialize optional `.cortex-pack/*.pack`, and write `_cortex/packs/<pack_id>.receipt.json`
cortex rules pack install --builtin sql-injection-guard
cortex rules pack install 'packs/ts-zero-trust-pack.yaml'

# 4. Re-seal policy.lock.json (when locked) and commit Tier-1 pack writes; promote quarantined pack ADRs
#    without collision by copying/adapting into `docs/adr/ADR-XXXX-<slug>.md` with a local UID + `adr stamp --staged`
#    (in-place `adr stamp --staged` on `_cortex/adr.lock`-tracked `_cortex/decisions/*` fails closed EXIT 78)
cortex policy reseal

# 5. Sign a verified RulePackManifest v1.1 pack or safely uninstall an installed pack (/dev/tty PIN)
cortex rules pack sign 'packs/ts-zero-trust-pack.yaml' --signer alice-sec --sign-key ~/.ssh/id_ed25519
cortex rules pack uninstall sql-injection-guard
```

---

### 3.6 Schema 6 — `$CORTEX_HOME/profile.yaml` (`PersonalProfile`) & Multi-Sig `docs/adr/ADR-XXXX-*.md`

#### 3.6.1 Personal Cognitive ZPD Profile (`$CORTEX_HOME/profile.yaml`, Decoupled in `ADR-0024`)

Parsed by `PersonalProfile::load_default_home_nofollow` (`crates/cortex-core/src/policy_ratchet/profile.rs`) and written by `crates/cortex-cli/src/calibrate_personal.rs` / `calibrate_personal_io.rs`. Resolves `$CORTEX_HOME/profile.yaml` first, falling back to `$HOME/.cortex/profile.yaml`. Enforces `0700` dir, `0600` file, `<= 32 KiB` (`MAX_PERSONAL_PROFILE_BYTES`), full ancestor `verify_no_symlink_chain` + `O_NOFOLLOW | O_NONBLOCK`, `create_new` CSPRNG atomic rename, owner EUID check, and strict `#[serde(deny_unknown_fields)]` (rejecting `guardian_watch`, `axioms`, `preset`, `project_id`, `scip_sensitivity`, or unknown keys).

```yaml
# $CORTEX_HOME/profile.yaml (L4 Personal Cognitive ZPD — workstation-local, NEVER committed to Git)
# Permissions: 0600 inside 0700 dir | Cap: <= 32 KiB | Structurally FORBIDS: guardian_watch, axioms, preset, project_id, scip_sensitivity, PolicyControls
version: "3.3"
identity:
  profile: "Senior Frontend & TypeScript Engineer ramping up on Rust & Distributed Auth"
  primary_language: "en"               # BCP-47 tag (e.g., "en", "tr") — personal Socratic explanation language
  preserve_english_terms: true
expertise_map:
  mastery:
    - domain: "Frontend Architecture, State Machines, TypeScript & Modern UI Systems"
      level: "SENIOR_PLUS"
  active_growth:
    - domain: "Neuro-Symbolic Agentic Systems, Rust Systems Programming & Protocol Design"
      target_level: "ARCHITECT"
    - domain: "Container Orchestration, Observability, CI/CD & Zero-Trust IAM"
      target_level: "SENIOR_PLUS"
```

Generate or refresh your personal profile in `/dev/tty` via the decoupled 5-question personal wizard or partial non-interactive flags (always `StatelessZeroDb`, safe inside team-governed repos, and works outside Git repositories when `--cortex-home` is set):

```sh
# Dedicated 5-question interactive personal ZPD wizard (zero repository constitution questions or writes)
cortex calibrate --personal

# Deterministic partial-flag update (loads existing verified profile.yaml and updates only supplied fields)
cortex calibrate --personal --lang tr --mastery 'TypeScript & UI Systems:SENIOR_PLUS' --growth 'Rust Systems:ARCHITECT'

# Explicit directory override with defaults (useful for isolated profiles or testing outside a Git repo)
cortex calibrate --personal --defaults --cortex-home '/tmp/my-cortex-home'
```

#### 3.6.2 Multi-Signature Git ADR (`docs/adr/ADR-XXXX-*.md`)

Parsed by `parse_markdown_adr` (`crates/cortex-core/src/md_sync.rs:62-97`) and rendered in `yaml_lite`-compatible YAML block sequences (never flow maps) by `stamp_markdown_document_with_sig` and `veto_markdown_document` (`crates/cortex-cli/src/adr.rs:484-900`).

```markdown
---
uid: ADR-0010
title: "Rotate JWT Signing Keys via Dual-Window JWKS"
node_type: DECISION
epistemic_status: HUMAN_VERIFIED
sensitivity: shareable
reversibility: one_way_door
valid_from: 2026-11-26T12:00:00Z
review_horizon_days: 180
path_globs:
  - "crates/auth/**"
  - "proto/auth/**"
risk_tags:
  - security
  - api-contract
supersedes:
  - ADR-0005
cortex_stamp: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
stamped_blake3: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
stamped_at: 2026-11-26T12:05:00Z
cortex_bound_blake3: 4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a
cortex_sigs:
  - signer: alice-sec
    decision: approve
    sig: |-
      -----BEGIN SSH SIGNATURE-----
      U1NIU0lH...alice-approve-signature...
      -----END SSH SIGNATURE-----
    signed_at: 2026-11-26T12:05:00Z
  - signer: bob-arch
    decision: approve
    sig: |-
      -----BEGIN SSH SIGNATURE-----
      U1NIU0lH...bob-approve-signature...
      -----END SSH SIGNATURE-----
    signed_at: 2026-11-26T12:08:00Z
---

# ADR-0010: Rotate JWT Signing Keys via Dual-Window JWKS

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `cortex_stamp`, `stamped_at`, `cortex_sigs`).
- **Scope boundary:** Covers asymmetric JWT signing key rotation across `crates/auth/**` and `proto/auth/**`.

## Context

Static signing keys prevent zero-downtime rotation during rolling deployments and widen key compromise blast radius.

## Decision

Publish active and N-1 verification keys via JWKS with a 24-hour overlap window and strict `kid` verification in `crates/auth/**`.

## Alternatives Considered

Immediate single-key cutover was rejected because it invalidates in-flight sessions during N-1 rolling deploys.

## Consequences

All auth verifiers must support multi-key lookup by `kid`; key rotation becomes a zero-downtime routine operation.

## Steelman Coverage

- **Irreversibility & Rollback:** Additive `kid` lookup keeps N-1 tokens valid during rollback.
- **Multi-Tenant Security:** `tenant_id` remains bound strictly to verified JWT claims (`AX-002`).
- **Operational Economics:** JWKS cache is bounded in-memory with zero per-request network calls.
```

> [!NOTE]
> **Bound Digest & Backward Compatibility:** `cortex_bound_blake3` (`adr_frontmatter_bound_digest` with domain tag `cortex-adr-frontmatter-v2`) binds `stamped_blake3`, `title`, `node_type`, `reversibility`, `sensitivity`, plus **conditionally** (only when non-empty) `path_globs`, `risk_tags`, and sorted/deduplicated `supersedes`. Legacy single-sig `cortex_sig` / `cortex_signer` fields remain fully supported, and already-sealed unscoped ADRs stay 100% digest-stable. Editing body text or any bound frontmatter attribute automatically clears stale signatures on the next `cortex adr stamp` / `veto` / `supersede`.
>
> **Veto Entry Shape in `cortex_sigs`:** Running `cortex adr veto` upserts an entry with `decision: veto`, a `cortex-adr-veto-v1` SSHSIG in `sig: |-`, `signed_at:`, and optional `reason:`. It does **not** upgrade a `PROVISIONAL` ADR to `HUMAN_VERIFIED`.

#### Domain-Separated Cryptographic Namespaces (`ADR-0004`)

| Namespace (`ssh-keygen -Y sign -n`) | Canonical Signed Payload | Used By |
| :--- | :--- | :--- |
| `cortex-adr-v1` | `cortex-adr-v1\nuid:<UID>\nstamped_blake3:<BOUND_DIGEST>\n` (or length-prefixed `cortex-adr-conflict-v1` preimage for `adr conflict`) | Git ADR approval (`cortex adr stamp`), legacy v1.0 `RulePackManifest` signing (`pack_id` + canonical pack digest), `cortex adr supersede` / `cortex adr amend` / `cortex adr conflict` direct DB signing, `Cortex Relay` approvals |
| `cortex-rule-pack-v1.1` | `cortex-rule-pack-v1.1\npack_id:<trimmed_pack_id>\ncanonical_digest:<64-hex-lower>\n` | `RulePackManifest` v1.1 signing & verification (`cortex rules pack sign\|verify\|install`, `ADR-0025` — domain-separated from v1.0 and ADR signatures) |
| `cortex-adr-veto-v1` | `cortex-adr-veto-v1\nuid:<UID>\nstamped_blake3:<BOUND_DIGEST>\n` | Git ADR veto (`cortex adr veto`) and `Cortex Relay` veto (`cortex sync push\|shred --veto`) — cannot be replayed as an approval |
| `cortex-adr-lifecycle-v1` | Length-prefixed `cortex-adr-lifecycle-v1\nschema_version=...\nledger_id=...\nuid=...\nentry_revision=...\ntarget_bound_digest=...\nstatus=...\nlast_reviewed_at=...\ncontest_status=...\ncontest_reason=...\nrevocation_kind=...\nsuperseded_by=...\nreason=...\nupdated_at=...\n` | Signed Git ADR lifecycle ledger transitions (`_cortex/adr_lifecycle.json`, `cortex adr review --reaffirm\|--contest\|--resolve-contest\|--deprecate\|--co-sign`, `ADR-20261222-9807F7`) |
| `cortex-hitl-approve-v1` | `cortex-hitl-approve-v1\n<mutation_id>\n<target_uid>\n<target_rev_seq>\n<action>` | SQLite HITL approval (`cortex approve --sign-key\|--sig`, `serve` `promote_commit`) |
| `cortex-hitl-decide-v1` | `cortex-hitl-decide-v1\nuid:<UID>\nnamespace:<NS>\ncontent_blake3:<BLAKE3>\n` | Direct SQLite human decision (`cortex decide --signer --sign-key\|--sig\|--sig-file`) |
| `cortex-hitl-reject-v1` | `cortex-hitl-reject-v1\nmutation_id:<ID>\ntarget_uid:<UID>\ncontent_blake3:<BLAKE3>\nreviewer_id:<ID>\n` | SQLite HITL rejection/veto (`cortex reject --signer --sign-key\|--sig\|--sig-file`, `serve` `promote_reject`) — persisted in existing `hitl_approvals` (`channel = 'maintainer_veto_sshsig'` or `'webauthn_veto'`) with zero SQLite migrations |
| `cortex-policy-ratchet-v1` | Canonical `(base_lock_blake3 -> candidate_lock_blake3)` payload (`ci_check/policy_lock.rs`) | Team `policy.lock.json` ratchet downgrade co-signatures stored in `policy.lock.json.sigs` (`cortex policy sign --base <REF> --sign-key <KEY>`, `ADR-0003` & `ADR-0011`) |

#### 3.6.3 Signed Git ADR Lifecycle Ledger (`_cortex/adr_lifecycle.json`, `ADR-20261222-9807F7`)

To keep revocations, reaffirmations, and contests durable across fresh clones and SQLite rebuilds without modifying byte-immutable sealed ADR files, repositories track lifecycle state in `_cortex/adr_lifecycle.json` (`schema_version: "1.0"`, immutable 128-bit hex `ledger_id`, ledger-level monotonic `revision: u64`, and per-UID entries carrying `revision`, `target_bound_digest`, `status`, `revocation_kind`, `superseded_by`, `last_reviewed_at`, `contest_status`, `contest_reason`, `reason`, `updated_at`, and `signatures`):

- **Team Quorum & `ADR-0004` Scope Evaluation:** When `_genesis/maintainers.toml` is present, every lifecycle transition requires domain-separated **`cortex-adr-lifecycle-v1`** M-of-N SSHSIG signatures evaluated against the target ADR's `ADR-0004` `DecisionScopeTarget` (unioning `base ∪ head` target ADR scopes in `ci-check`; `exclude_path_globs` never narrows RBAC) and `policy.lock.json` quorum floors. Post-deprecation entries are locked (`deprecated` cannot transition back to `active` or mutate metadata; only an initial `superseded_by: None -> Some` attachment is permitted).
- **M-of-N Co-Signing Choreography & `pre-commit` Interaction:** When quorum `>= 2`, Maintainer 1 runs `cortex adr review <UID> ... --signer alice --sign-key ~/.ssh/alice_ed25519`, which writes `_cortex/adr_lifecycle.json` with `1/N` signatures and emits `AWAITING_CO_SIGNERS` (deferring SQLite commit until quorum is met). Local `pre-commit` (`cortex ci-check --tier 1 --no-ignore`, where `effective_base == head_oid && !head_is_tree`) validates structural monotonicity and individual signer authenticity for pending `1/N` signatures so Maintainer 1 can commit and open a PR; Maintainer 2 checks out the PR branch and runs stateless `cortex adr review <UID> --co-sign --signer bob --sign-key ~/.ssh/bob_ed25519` (`StatelessZeroDb` without `--db`), preserving `revision` and `updated_at` while appending their signature. PR CI (`cortex ci-check --base <BASE> --head <HEAD>`) and `--head <TREE_OID>` always require full M-of-N quorum, verify blobs strictly from Git objects (ignoring `/workspace`), and fail closed `EXIT 78` unconditionally on tampering, deletion, or rollback regardless of `--policy-approved`.
- **Containerized `cortex-ci.yml` Prerequisite:** Host macOS and Linux `cortex ci-check` verify `cortex-adr-lifecycle-v1` immediately via `/usr/bin/ssh-keygen`. Because the default slim `Dockerfile.ci` Alpine container intentionally omits `openssh-keygen` and runs `--read-only --user 1001`, team repositories adopting `_cortex/adr_lifecycle.json` under containerized `cortex-ci.yml` require pure-Rust SSHSIG verification and `CORTEX_CI_IMAGE` rotation (repositories without `_cortex/adr_lifecycle.json` remain unaffected).
- **Solo Repositories (No `_genesis/maintainers.toml`):** Trust is anchored locally in a `0600` host-local keyed-MAC pin under `$CORTEX_HOME/lifecycle_pins/` (zero `policy.lock.json` schema bump). Passive `md_sync` and `stateless_fallback` never auto-trust unpinned working-tree edits; on a fresh clone, run `/dev/tty` `cortex adr review --import-ledger` to inspect and pin the repository's ledger.
- **SQLite-Local Operational `CONFLICTS_WITH` vs. Git-Tracked `contested` (`ADR-20261223-63CB25`):** Pairwise `CONFLICTS_WITH` links managed via `cortex adr conflict <UID_A> <UID_B> --declare|--resolve` live strictly in local SQLite (`edges`) and `RcuIndex` (`CXSNAP38`) so operators can flag active contradictions between two sealed ADRs without modifying immutable Markdown files or leaking `local_only` links into Git. For durable cross-team disputes that must survive fresh clones and require multi-sig resolution in Git, record `contest_status: "contested"` via `cortex adr review <UID> --contest`.

#### Canonical `/dev/tty` Lifecycle Commands

Always single-quote (`'...'`) shell strings containing `$VAR` (such as `'$CORTEX_HOME'`) or `--title` / `--body` / `--reason` / `-m` arguments so `zsh` never expands variables or backticks accidentally, and always pass `--uid ADR-XXXX` on `cortex decide` so SQLite UIDs match Markdown frontmatter:

```sh
# 1. Lint ADRs before sealing (`[ERROR]` exits 1; hygiene `[WARN]` for missing sections, multi-phase bloat,
#    or stale hardcoded provisional-status prose exits 0)
cortex adr lint docs/adr

# 2. Record a direct SQLite quorum-1 two_way_door decision
#    (pass --uid ADR-XXXX; add --signer & --sign-key when maintainers.toml exists;
#     quorum >= 2 one_way_door decisions use multi-sig Git ADRs in Step 3)
cortex decide \
  --uid ADR-0011 \
  --title 'ADR-0011 Bound JWKS Cache Refresh Interval to 5 Minutes' \
  --body 'Cap in-memory JWKS cache TTL at 5 minutes for crates/auth/** and keep $CORTEX_HOME/profile.yaml local-only.' \
  --reversibility two_way_door \
  --sensitivity shareable \
  --signer alice-sec \
  --sign-key ~/.ssh/alice_ed25519

# 3. Multi-sig Git ADR co-signing (partial-staging protected via `git diff` vs `git diff --cached`)
# Syncs `$CORTEX_HOME/cortex.sqlite` by default after `/dev/tty` review; add `--no-db` for stateless
# Git-only PR co-signing without a local DB (`StatelessZeroDb`, `0` SQLite opens).
# Maintainer 1 (Security Lead) stamps & signs (stages PROVISIONAL in SQLite until quorum is met):
git add docs/adr/ADR-0010-jwt-key-rotation.md
cortex adr stamp --staged --signer alice-sec --sign-key ~/.ssh/alice_ed25519
git add docs/adr/ADR-0010-jwt-key-rotation.md

# Maintainer 2 (Principal Architect) co-signs the exact same staged ADR (preserves alice-sec, upserts bob-arch, promotes to HUMAN_VERIFIED):
cortex adr stamp --staged --signer bob-arch --sign-key ~/.ssh/bob_ed25519
git add docs/adr/ADR-0010-jwt-key-rotation.md
git commit -m 'docs(adr): seal multi-sig ADR-0010 dual-window JWKS rotation'

# 4. Domain-separated Git ADR veto (`cortex-adr-veto-v1`; deny-overrides-allow)
cortex adr veto --staged \
  --signer alice-sec \
  --sign-key ~/.ssh/alice_ed25519 \
  --reason 'Missing kid rollback window proof for N-1 rolling deploys'
# Or target an explicit file without `--staged`:
cortex adr veto docs/adr/ADR-0010-jwt-key-rotation.md \
  --signer alice-sec \
  --sign-key ~/.ssh/alice_ed25519 \
  --reason 'Missing kid rollback window proof for N-1 rolling deploys'

# 5. Record ADR supersession in frontmatter and/or SQLite (enforces cross-domain RBAC conjunction)
cortex adr supersede ADR-0005 --by ADR-0010 \
  --file docs/adr/ADR-0010-jwt-key-rotation.md \
  --signer alice-sec \
  --sign-key ~/.ssh/alice_ed25519

# 6. Approve or cryptographically veto a pending SQLite HITL mutation (`cortex_teach_rule` / `adr adopt` / `adr review --deprecate`)
cortex approve HITL-TEACH-0123456789ab \
  --reviewer alice-sec \
  --sign-key ~/.ssh/alice_ed25519 \
  --sensitivity shareable

cortex reject HITL-TEACH-0123456789ab \
  --signer alice-sec \
  --sign-key ~/.ssh/alice_ed25519 \
  --reason 'Relaxes tenant_id verification in crates/auth/**'

# 7. Sign or veto Cortex Relay sync events (HTTPS required for non-loopback URLs)
cortex sync push \
  --relay 'https://relay.internal.example' \
  --project-id 'acme-payments-platform' \
  --signer alice-sec \
  --sign-key ~/.ssh/alice_ed25519
```

---

## 4. Multi-Discipline Context-Driven Activation Playbook

This end-to-end playbook walks a cross-functional repository (**Backend + Security + Frontend/Mobile + Infra**) from initial setup through live context activation, cross-domain supersession, and Day-2 upgrades.

### 4.1 Cross-Functional Repository Layout

```text
acme-platform/
├── _genesis/
│   ├── constitution.yaml                 # L2: Shared axioms (AX-001..AX-003) & guardian_watch (STRICT/HIGH)
│   └── maintainers.toml                  # L2 + ADR-0004: Scoped leads + [[approval_policies]]
├── policy.lock.json                      # L2: schema_version "1.3" sealing constitution, rules/**, maintainers, packs, path tiers & posture
├── .cortex/
│   ├── managed.lock.json                 # ADR-0001/0018/0023: Cortex-managed template ownership manifest (excl. .git/hooks/*)
│   └── rules/                            # L3: Recursive ast-grep & SCIP rules (depth <= 8, <= 512 files)
│       ├── raw-sql-ban.yml               # Live AX-001-RAW-SQL-{TS,JS,RS,PY,GO} rules
│       ├── security/
│       │   └── scip-auth-reachability.yaml
│       ├── frontend/
│       │   └── no-dangerously-set-inner-html.yaml
│       └── infra/
│           └── forbid-wildcard-iam.yaml
├── .cortex-pack/                         # L3: Runtime 3-Hop Critic & Steelman cartridges (MAX_ACTIVE_PACKS = 2)
│   ├── security-auth.pack                # STRICT guardian_watch match -> non-evictable Slot 1
│   ├── distributed-sre.pack              # Backend / migrations / retry reliability
│   └── frontend-state.pack               # UI state machines & accessibility boundaries
└── docs/
    └── adr/                              # L3: Path-scoped domain & interface-seam ADRs
        ├── ADR-0005-legacy-hmac-tokens.md        # path_globs: ["crates/auth/**"]
        ├── ADR-0010-jwt-key-rotation.md          # path_globs: ["crates/auth/**", "proto/auth/**"]
        ├── ADR-0011-openapi-error-envelope.md    # path_globs: ["openapi/**", "apps/web/**", "crates/payments/**"]
        └── ADR-0012-zero-downtime-migrations.md  # path_globs: ["migrations/**", "infra/**"]
```

*(Personal cognitive profiles live strictly outside Git at `$CORTEX_HOME/profile.yaml`, fallback `~/.cortex/profile.yaml`.)*

### 4.2 Step 1 — Establish Org Floor, Recursive Discipline Rules & `policy.lock.json` v1.3

1. Organize discipline rules into subdirectories under `.cortex/rules/<discipline>/*.yaml`. Both `cortex rules lint`, `cortex ci-check`, `policy.lock.json` (`rules_blake3`), and the shared read-only rule inventory (`adr site`, `adr health`, `cortex-admin`) walk `.cortex/rules/**` recursively up to depth `8` (`<= 256 KiB`/file, `<= 512` files, `O_NOFOLLOW` + EUID checks rejecting any symlink). Rules and wrappers may declare optional `enforces: [ADR-UID]` (`<= 32` `is_valid_adr_uid` targets; child overrides wrapper or clears with `[]`; stripped before `ast-grep-config`) to link enforcement to immutable ADRs, alongside explicit `sensitivity: public | shareable` and `epistemic_status: HUMAN_VERIFIED` metadata required for fail-closed `H12`/`H8` portal and cloud-LLM health visibility (`ADR-20261226-029805`).
2. Validate rules, ratchet against the org policy floor, optionally pin repo-specific crown-jewel paths (`cortex policy protect add`), seal `policy.lock.json` v1.3, and verify all 13 doctor gates:

```sh
cortex rules lint --json
cortex init --template balanced --parent-policy '/etc/cortex/org-policy.yaml' --write-policy-lock
cortex policy protect add 'infra/prod/**' --tier 1
cortex policy protect add 'migrations/**' --tier 2a
cortex policy verify --parent-policy '/etc/cortex/org-policy.yaml'
cortex doctor
```

### 4.3 Step 2 — Onboard Contributors Across Disciplines Without Git Churn

Each engineer onboards with zero tracked-file diffs and calibrates their own cognitive ZPD locally:

```sh
# 1. Read-only workspace pre-sync (zero tracked-file modifications, zero maintainer keys needed)
cortex init --contributor

# 2. Calibrate personal ZPD overlay in `$CORTEX_HOME/profile.yaml` (`0600`, <= 32 KiB)
cortex calibrate --personal
```

When Carol (Backend/Rust mastery, Frontend growth) and Dave (Frontend mastery, Rust/Security growth) query `cortex_socratic_explain` against the same running `cortex serve` daemon:
- `cortex serve` loads `_genesis/constitution.yaml`, verifies `policy.lock.json` v1.3 (`egress_mode` + `required_axiom_ids`), and overlays each developer's workstation-local `$CORTEX_HOME/profile.yaml` read-only onto a per-request clone.
- Carol gets direct mastery bridges on Rust and Socratic analogies on UI state machines; Dave gets direct mastery bridges on TypeScript/UI and Socratic analogies on Rust/auth — while both remain bound by identical repository `axioms` and `guardian_watch` red lines.

### 4.4 Step 3 — Live Context-Driven Activation (`active_paths`, `changed_files`, SCIP 1-Hop & `MAX_ACTIVE_PACKS = 2`)

1. **Automatic Harness `PreInvocation` Path Extraction:** Across all 6 harnesses (Antigravity, Claude Code, Cursor, OpenCode, Pi, Gemini Legacy), `extract_hook_active_paths` (`crates/cortex-cli/src/commands/hooks_payload.rs`, re-exported via `hooks_common.rs`) extracts up to `16` normalized workspace-relative paths strictly from structured hook payload fields (`active_paths`, `open_files`, `edited_files`, `changed_files`, `active_file`, `file_path`, `tool_input.file_path`, etc.) and forwards them to `cortex serve`.
2. **Non-Destructive Query-Aware Scoped Recall & `1.25x` RRF Boost (`recall_context` / `cortex recall`):**
   - Pass `active_paths` (up to `32` items in MCP `recall_context`, or repeatable `--active-path` in `cortex recall`) to activate `StrictFilter` scoping; when omitted, `cortex serve` authoritatively extracts up to `16` `O_NOFOLLOW`-verified workspace-relative paths from prompt prose (augmented by unambiguous SCIP file-leaf matches) in `BoostOnly` mode, applying the `1.25x` Tier-1 boost to matched ADRs without excluding other scoped ADRs.
   - `apply_path_globs_filter_and_boost_with_rescue` (`path_globs.rs` + `retrieval.rs`) applies two-tier non-destructive query-aware scoping:
     - **Tier 1 — Matched (`PathGlobMatch::Matched`):** Multiplies `rrf_score` by **`1.25x`** (`PATH_GLOB_MATCH_BOOST`) and ranks matched path-scoped ADRs strictly ahead of all Tier 2 items, surfacing discipline and interface-seam ADRs (`proto/**`, `openapi/**`, `migrations/**`, `infra/**`) to the top.
     - **Tier 2 — Explicit-UID Rescue, Unscoped & Pierced Rescue:** Explicitly UID-cited out-of-scope hits (`RescueExplicitUid`, bypassing exclusion on both active and revoked decisions) rank ahead of `Unscoped` repo-wide ADRs/axioms (`1.0x`) and at most `MAX_RESCUED_EXCLUDED_HITS = 2` strongly normatively pierced out-of-scope hits (`RescuePierced`, penalized `0.65x`, competing with `Unscoped` by `rrf_score DESC` with `Unscoped` winning ties).
     - **Excluded (`PathGlobMatch::Excluded`, `StrictFilter` only):** Under explicit `active_paths` (`StrictFilter`), all other non-matching discipline ADRs are filtered out across active and revoked decisions (e.g., unrelated `apps/mobile/**` ADRs never pollute a `migrations/**` backend edit).
3. **Workspace-Scoped SCIP 1-Hop + Hardened `.cortex-pack` Routing (`cortex_steelman_challenge` / `cortex critic`):**
   - When an agent calls MCP `cortex_steelman_challenge` with `changed_files` (up to `64` items) — or an operator runs `cortex critic --files ...` / `--diff origin/main...HEAD` — CORTEX-OS queries `cortex_code.sqlite` via `query_one_hop_neighbors_for_files_scoped(conn, authorized_namespace, effective_egress_mode, changed_files, 32)`. MCP `cortex_steelman_challenge` also forwards `changed_files` into `execute_steelman_challenge_for_paths` so directly touched ADRs receive the `1.25x` boost while strongly pierced cross-domain ADRs stay anchored alongside them, and `critic/enrich.rs` surfaces up to `2` egress-safe **1-hop SCIP blast-radius blind spots** (`[SCIP 1-hop caller]` / `[SCIP 1-hop dependency]`) alongside `.cortex-pack` matches.
   - Workspace-scoped SCIP 1-hop neighbors (`limit = 32`) ensure a change in `crates/payments/src/checkout.rs` that calls `crates/auth/src/jwt.rs::verify_jwt` automatically activates `security-auth.pack` even when no file under `crates/auth/**` was directly edited — while respecting `(authorized_namespace, effective_egress_mode)` and the repository's `ADR-0013` `_genesis/constitution.yaml` `scip_sensitivity` ceiling (default `local_only`; overridden to `local_only` whenever `policy.lock.json` locks `egress_mode: "strictly_local"`) so `local_only` symbols never leak into `cloud_llm` sessions.
   - **Flood-Resistant, Non-Evictable `STRICT` Security Slot (`MAX_ACTIVE_PACKS = 2`):** Per-pack changed-file scores are capped at `MAX_FILE_GLOB_SCORE_PER_PACK = 80` (`2 x 40`) and `MAX_FILE_TAG_SCORE_PER_PACK = 36` (`2 x 18`). Even if a PR touches 25 frontend and backend files, a matched `STRICT` `guardian_watch` pack (`security-auth.pack`) is guaranteed **Slot 1** inside the frozen `MAX_ACTIVE_PACKS = 2` budget; any 3rd+ matched pack is explicitly surfaced in `dropped_pack_ids` (`cortex_steelman_challenge`) and `dropped_packs` (`cortex critic`).

```sh
# Test live path-scoped recall against an interface seam (`proto/auth/**` + `openapi/**`)
cortex recall 'JWT key rotation and API error envelope' \
  --active-path 'proto/auth/v1/session.proto' \
  --active-path 'openapi/payments.yaml' \
  --token-budget 1200 \
  --json

# Run 3-Hop Chess Critic with workspace-scoped SCIP 1-hop neighbors and dropped_packs visibility
cortex critic \
  --files 'apps/web/src/checkout.tsx,crates/payments/src/charge.rs,crates/auth/src/jwt.rs' \
  --json
```

### 4.5 Step 4 — Cross-Domain Co-Signing, Interface-Seam Veto & Cross-Domain `SUPERSEDES`

Suppose a PR modifies an interface seam spanning `proto/auth/v1/session.proto` and `migrations/20261126_add_kid.sql` and introduces `ADR-0010` superseding `ADR-0005`:

1. **Policy Union:** `ADR-0010` overlaps both `auth-and-security-boundary` (`required_roles = ["security"]`, `veto_roles = ["security", "architect"]`, `min_quorum = 2`) and `polyglot-api-seams` (`required_roles = ["backend"]`, `veto_roles = ["architect", "security"]`, `min_quorum = 2`). Effective policy requires **`>= 2` active scope-eligible approvers covering BOTH `security` AND `backend` roles** (or global `architect` + domain leads).
2. **Cross-Domain `SUPERSEDES` Conjunction (`src_node` AND `dst_node`):**
   - `sync_supersedes_edges_authorized` (`md_sync.rs:483-582`), `adr_sync.rs`, and `cortex adr supersede` (`adr_cmd.rs:893-1371`) evaluate RBAC across **BOTH** `src_node` (`ADR-0010`) **AND** `dst_node` (`ADR-0005`), preserving empty-glob global semantics if either node is unscoped and elevating `NodeType::Axiom` / `Constitutional` / `OneWayDoor` targets to high-risk.
   - **Blocked privilege escalation:** If Dave (`role = "frontend"`, `scopes = ["apps/web/**", "apps/mobile/**", "openapi/**"]`) drafts a frontend ADR with `supersedes: [ADR-0005]` and signs it alone, `md_sync` and `cortex adr supersede` fail closed and refuse to create `EDGE-SUPERSEDES-...` because Dave lacks scope and `security` role authority over `ADR-0005` (`crates/auth/**`).
   - **Tamper-proof `supersedes` binding:** Because sorted, deduplicated `supersedes` entries are conditionally bound into `cortex_bound_blake3`, appending `supersedes: [ADR-0005]` after signing invalidates existing `cortex_sigs`; running `cortex adr supersede` with `--file` atomically clears stale signatures unless re-signed.
   - **Authorized cross-domain co-signing:** When Alice (`security`) and Carol (`backend`) co-sign `ADR-0010` (covering both `src_node` and `dst_node` scopes and required roles, with zero verified vetoes), `md_sync` / `cortex adr stamp --staged` / `cortex adr supersede` idempotently creates `EdgeRelation::Supersedes` in SQLite and `RcuIndex`.

### 4.6 Step 5 — Day-2 Upgrades, Daemon Lifecycle & CI Gates

When renewing the `cortex` binary or rolling out template updates, run `cortex doctor`, preview with `cortex upgrade --dry-run --restart-service`, apply with `cortex upgrade --restart-service` (preserves user data, ADRs, and `parent_controls_floor` under one `/dev/tty` PIN), commit updated templates, and verify locally via `cortex ci-check --tier 1 --base origin/main --json`. For full `cortex service` / `cortex upgrade` flags and `DOC-01..DOC-13` troubleshooting, see [Features & CLI Reference](./features-and-cli-guide.md) and [Integrations & Isolation](./integrations-and-isolation.md#61-troubleshooting--recovery).

### 4.7 Reference Profile — `cortex-os` Self-Dogfooding Layout

`cortex-os` itself dogfoods this exact layered solo-governance architecture (replacing generic SaaS starter examples with Rust governance-kernel invariants while keeping the generic SaaS cartridges isolated under `tests/fixtures/` for integration tests and demos):

- **L2 Constitution (`_genesis/constitution.yaml`, `version: "3.3"`, `scip_sensitivity: public`):** Defines five core axioms (`AX-001` Fail-Closed / Symlink-Free Boundary, `AX-002` Human-Only Authority & Quarantine, `AX-003` Zero-Leakage Egress, `AX-004` Bounded / Zero-Unsafe Deterministic Core, `AX-005` Minimal Abstraction & N-1 Compatibility) paired with four `guardian_watch` domains (three `STRICT` security/authority/egress domains + one `HIGH` FFI/runtime/N-1 compatibility domain).
- **L3 Tier-1 AST Rules (`.cortex/rules/`, `16` live `error` rules across `2` files):**
  - `.cortex/rules/raw-sql-ban.yml`: `AX-001-RAW-SQL-TS` (TS/TSX), `AX-001-RAW-SQL-JS` (JS/JSX), `AX-001-RAW-SQL-RS` (`$SQL`-scoped `any: [pattern, has]` avoiding parameterized `rusqlite` FPs), `AX-001-RAW-SQL-PY`, and `AX-001-RAW-SQL-GO`.
  - `.cortex/rules/repo-dogfood-adrs.yml`: `ADR-0002-NO-TMP-CORTEX-FALLBACK`, `ADR-0003-NO-POLICY-LOCK-ERROR-SWALLOW`, `ADR-0005-NO-FORGED-HITL-OR-SWALLOWED-AUDIT`, `ADR-0006-NO-MMAP-OR-PROCESS-ENV-MUTATION`, `ADR-0007-NO-CWD-TOOLCHAINS-LOCKFILE`, `ADR-0010-NO-CORTEX-OS-REPO-BACKDOOR`, `ADR-0011-NO-REGEX-IN-PATH-POLICY-GLOB`, `ADR-0014-HARNESS-SCOPED-PRETOOLUSE`, `ADR-0014-NO-READ-DIR-IN-GUARD-CORE`, `ADR-0016-NO-LOCAL-ENGINE-IN-HOOKS-STOP`, and `ADR-0018-NO-LS-TREE-LONG-IN-UPGRADE`.
- **L3 Runtime Critic Cartridge (`.cortex-pack/rust-governance-kernel.pack`):** Single deduplicated cartridge (`pack_id: "rust-governance-kernel"`, `RGK-001..RGK-005`) covering `crates/cortex-{core,cli,sys,admin}/**` and aligned with all 4 `guardian_watch` domains & `AX-001..AX-005`.
- **Category C Root `AGENTS.md` & Solo `policy.lock.json` v1.3:** Reconciled via `/dev/tty` `cortex upgrade --resolve AGENTS.md --accept-local` (`< 24 KiB`, preserving all canonical governance directives plus crate-boundary/modularity/branching guidance) and sealed via `policy.lock.json` v1.3 (`external_host_policy: "hands_off"`, `git_local_write_policy: "workspace_allowed"`, `protected_paths_tier1: ["crates/cortex-core/src/ugate/decision_head*.f16", "crates/cortex-sys/**"]`, `required_axiom_ids: ["AX-001".."AX-005"]`, explicit live `rule_severities` with zero dead IDs, `/policy.lock.json` in `.github/CODEOWNERS`, and `cortex ci-check --tier 1` in `.github/workflows/rust-ci.yml`).

---

## 5. Governance Exit Codes

Governance failures fail closed across CLI, hooks, and CI—most notably **`EXIT 78`** (`POLICY_TAMPER_DETECTED`: policy lock tamper/drift/5-key smuggling, `POLICY_RATCHET_VIOLATION` / `parent_controls_floor` downgrade, `ci_block_custom_tier2a: true` hit, missing `required_axiom_ids`, unsigned `/dev/tty` when `maintainers.toml` is active, `QUORUM_REQUIRED`/`VETOED_BY_MAINTAINER`, or agent-shell `cortex policy` attempts) and **`EXIT 79`** (`SUPPRESSION_BYPASS_REQUIRES_APPROVAL`, unconditionally blocked when `allow_inline_suppressions: false`). For the complete canonical exit code table (`0`, `1`, `64`, `74`, `76`, `77`, `78`, `79`, `80`, `81`), see [Features & CLI Reference](./features-and-cli-guide.md).
