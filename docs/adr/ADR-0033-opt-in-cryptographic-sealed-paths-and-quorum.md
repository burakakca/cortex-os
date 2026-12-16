---
uid: ADR-0033
title: "Opt-in cryptographic sealed paths (policy.lock.json v1.4), decoupled sealed-file SSHSIG quorum, and unified PolicyLockSealedSurface"
node_type: DECISION
reversibility: one_way_door
epistemic_status: PROVISIONAL
sensitivity: public
valid_from: 2026-12-15
review_horizon_days: 180
path_globs:
  - "crates/cortex-core/src/policy_ratchet/**"
  - crates/cortex-core/src/grants/tiers.rs
  - crates/cortex-cli/src/ci_check.rs
  - crates/cortex-cli/src/ci_check/policy_lock.rs
  - crates/cortex-cli/src/ci_check/sealed_paths.rs
  - crates/cortex-cli/src/ci_check/tier1.rs
  - crates/cortex-cli/src/harnesses/stop_gate.rs
  - crates/cortex-cli/src/serve/backend_ops_policy.rs
  - "crates/cortex-cli/src/upgrade/**"
  - crates/cortex-cli/src/cli/args_policy.rs
  - "crates/cortex-cli/src/commands/policy_cmd*.rs"
  - crates/cortex-cli/src/commands/init_cmd.rs
  - crates/cortex-cli/src/doctor/mod.rs
risk_tags:
  - security
  - cryptography
  - ci_cd
  - schema
  - supply_chain
  - governance
  - one_way_door
---

# ADR-0033: Opt-In Cryptographic Sealed Paths (`policy.lock.json` v1.4), Decoupled Sealed-File SSHSIG Quorum, and Unified `PolicyLockSealedSurface`

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` opt-in cryptographic file-sealing schema and quorum contract (`0` SQLite schema migrations — `CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5` unchanged; additive N-1-safe `policy.lock.json` `schema_version = "1.4"` preserving frozen `"1.1"`, `"1.2"`, and `"1.3"` canonical digests byte-identically; `0` `unsafe` code outside `crates/cortex-sys`; `0` cloud/IdP servers): builds directly on **`ADR-0032`**'s pure-Rust SSHSIG verifier and commit-endpoint purity, narrowly amending `ADR-0003`, `ADR-0004`, `ADR-0011`, `ADR-0018`, `ADR-0020`, `ADR-0021`, and `ADR-0027` to provide opt-in `BLAKE3` sealing of bounded high-assurance repository paths (`.github/workflows/**`, `.github/actions/**`, `Dockerfile.ci`, release scripts, non-GitHub CI pipelines, or prod infrastructure manifests) with decoupled anti-replay M-of-N maintainer quorum enforcement in stateless `cortex ci-check`. All previously sealed ADRs stay strictly byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `requires_checklist_coverage: true`, anchored to `AX-001`, `AX-002`, `AX-004`, `AX-005`, `ADR-0018`, `ADR-0027`, guardian domain `Human-Only Epistemic Authority, Cryptography & Policy Ratchet (STRICT)`, `rust-governance-kernel`, and SCIP callers in `crates/cortex-cli/src/calibrate.rs`) plus independent adversarial security review; every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

Even with `ADR-0032` hardening SSHSIG verification and policy-lock integrity, CI/CD pipeline definitions and high-impact build/release manifests remain vulnerable to single-credential compromise in team repositories:

1. **Label-Only CI Protection on Pipelines & Build Manifests:** Non-`cortex-ci.yml` `.github/workflows/**` and custom Tier-1/Tier-2A paths currently pass `cortex ci-check` whenever `--policy-approved` is set (`cortex:policy-approved` PR label or automatic `push` to `main`), allowing a single stolen PAT with write access to backdoor `.github/workflows/release.yml`, `.github/actions/**`, `Dockerfile.ci`, or `scripts/release.sh` without multi-maintainer cryptographic sign-off.
2. **Transitive Supply-Chain Scope & Replay/Churn Traps:** Restricting sealing solely to `.github/workflows/**` leaves local composite actions (`.github/actions/**`), `Dockerfile.ci`, release scripts, and non-GitHub CI (`.gitlab-ci.yml`, `.buildkite/**`) unsealed. Conversely, signing full `policy.lock.json` digests for routine sealed-file updates causes unrelated `.cortex/rules/**` merges on `main` to invalidate open workflow PR signatures and break `on: push`, while omitting a monotonic revision counter enables historical ping-pong replay (`V1 -> V2 -> V1 -> replay V2`).
3. **RBAC & Lifecycle Friction:** Hardcoding `DecisionScopeTarget.path_globs = ["policy.lock.json"]` bypasses domain-scoped `[[approval_policies]]` (`required_roles`, `min_quorum`, `veto_roles`); overlapping `relaxed_default_tier2a_paths` or granting Tier-2A writes on sealed files causes `Stop` hook deadlocks; `cortex serve` caching and `cortex upgrade` reseal must track sealed paths cleanly; and enforcing full M-of-N quorum in local `.git/hooks/pre-commit` before an author can push a branch to collect co-signers drives developers to `git commit --no-verify`.

## Decision

### 1. Additive N-1-Safe `policy.lock.json` Schema `"1.4"` (Strictly Opt-In)

Bump `POLICY_LOCK_SCHEMA_VERSION` from `"1.3"` to `"1.4"` while keeping `effective_controls.sealed_paths` **empty by default** in every built-in template (`minimal_solo_baseline`, `Startup`, `Balanced`, `Strict`) so solo developers and non-adopting teams experience zero ceremony:

- **`effective_controls.sealed_paths: BTreeSet<String>`:**
  - Validated by pure-Rust zero-regex `validate_sealed_path_pattern` (bounded to `<= 64` patterns): requires a concrete top-level directory or root filename (rejects bare `**`, `*`, `..`, NUL/control chars, leading/trailing slashes), forbids Tier-2B secret patterns (`.env`, `.env.*`), `.git/**`, `.cortex/**`, `_cortex/**`, `_genesis/**`, `.cortex-pack/**`, `policy.lock.json`, and `policy.lock.json.sig*` (preventing circular digests and secret hashing), and explicitly allows `.github/workflows/cortex-ci.yml`, `.github/workflows/**`, `.github/actions/**`, `Dockerfile.ci`, `scripts/**`, `.gitlab-ci.yml`, and similar concrete paths.
  - `validate_policy_controls_paths` rejects any symmetric overlap between `sealed_paths` and `relaxed_default_tier2a_paths`.
  - `merge_policy_ratchet` enforces monotonic subsumption: every parent `sealed_paths` pattern MUST be subsumed by child `sealed_paths` (removing or narrowing any pattern is a policy weakening requiring interactive `/dev/tty` 4-digit CSPRNG PIN locally and M-of-N maintainer quorum in team CI).
- **Top-Level `sealed_files_blake3: BTreeMap<String, String>` & `sealed_files_revision: u64`:**
  - `sealed_files_blake3` maps each matched regular file's Unicode-NFC POSIX relative path to its lowercase 64-hex `BLAKE3` digest under strict fail-closed caps (`MAX_SEALED_FILES = 256`, `MAX_SEALED_FILE_BYTES = 1 MiB`, `MAX_SEALED_DIR_DEPTH = 8`). Both local disk traversal (`O_NOFOLLOW`) and Git tree snapshotting reject any symlink (`120000`), gitlink/submodule (`160000`), or Unicode-NFC / ASCII-case-insensitive filename collision inside scanned prefixes.
  - `verify_policy_lock_str_canonical` rejects non-empty `sealed_files_blake3` when `sealed_paths` is empty, rejects any key outside `sealed_paths`, and requires strict 64-char lowercase hex values.
  - `sealed_files_revision` starts at `0` (omitted in `"1.0"`..`"1.3"`) and increments via `checked_add(1)` whenever `sealed_files_blake3` or `sealed_paths` mutates in `"1.4"` (no-op `reseal` remains idempotent).
- **Frozen N-1 Compatibility & Anti-Smuggling:**
  - Freeze `CanonicalPolicyControlsV1_3` (15 keys) and `CanonicalLockPayloadV1_3` byte-identically; reject `V1_4_SMUGGLE_KEYS = ["sealed_paths", "sealed_files_blake3", "sealed_files_revision"]` across root, `effective_controls`, and `parent_controls_floor` in `"1.0"`..`"1.3"`.
  - Preserve `POLICY_LOCK_V1_3_SCHEMA_VERSION` across `UpgradePolicyLockState` and `upgrade/backup.rs`, and narrow `materialize_v1_3_defaults()` guards explicitly to `matches!(ver, "1.0" | "1.1" | "1.2")`.

### 2. Decoupled Sealed-File Quorum (`cortex-sealed-files-v1`), Anti-Replay & Dynamic RBAC

In team repositories (`_genesis/maintainers.toml` present at base / `--policy-dir`), stateless `cortex ci-check` enforces sealed-path integrity **unconditionally, ignoring `--policy-approved`**:

- **Commit-Endpoint Git-Blob Verification:** In commit-to-commit diff mode (`!head_is_tree && effective_base != head_oid`), snapshot both `effective_base` and `head_oid` trees strictly from Git objects via `GitBatchBlobReader` across concrete `PolicyLockSealedSurface::dir_prefixes()`, verifying `effective_base` blobs against `base_lock.sealed_files_blake3` and `head_oid` blobs against `head_lock.sealed_files_blake3`.
- **Two Domain-Separated Quorum Namespaces (Stored in Tier-1 `policy.lock.json.sigs`, Capped at `64` Total Blocks):**
  1. **Non-weakening sealed-file content updates** (`merge_policy_ratchet(base, cand)` succeeds, `cand.sealed_files_revision > base.sealed_files_revision`, and any file matching `base.sealed_paths` was added, modified, deleted, or renamed): verified under namespace **`cortex-sealed-files-v1`** over a canonical UTF-8 payload binding `constitution_blake3`, `sealed_paths_blake3`, `base_rev`, `cand_rev`, `base_sealed_blake3`, and `cand_sealed_blake3`. Unrelated `.cortex/rules/**` or `.cortex-pack/**` merges on `main` and multi-commit `on: push` batches do not invalidate open sealed-file signatures, while `cand_rev > base_rev` permanently defeats `V1 -> V2 -> V1 -> replay V2` attacks.
  2. **Control weakening or unsealing** (removing/narrowing `sealed_paths` or weakening any `PolicyControls` field): requires full **`cortex-policy-ratchet-v1`** quorum over `(base_lock_blake3 -> cand_lock_blake3)` (and forbids `cand_rev < base_rev`).
- **Dynamic Maintainer RBAC (`DecisionScopeTarget`):** Populate `path_globs` with `policy.lock.json` plus every changed, added, deleted, renamed, or newly unsealed sealed path/pattern, and `risk_tags` with `["constitutional", "supply_chain"]` (adding `"ci_workflow"` whenever any `.github/workflows/**` path is affected). Domain-scoped `[[approval_policies]]` (`required_roles`, `min_quorum`, `veto_roles`) therefore govern both sealed-file edits and attempts to unseal them; signers must hold global scope or explicit scopes covering all target paths (fail closed).
- **Solo Repositories:** Without `_genesis/maintainers.toml`, `sealed_files_blake3` integrity is still enforced locally and in CI, and updates require only human `/dev/tty` `cortex policy reseal` (zero SSHSIG ceremony).

### 3. Unified `PolicyLockSealedSurface` SSOT, Runtime Integration & Developer Ergonomics

Centralize sealed-path prefix extraction, matching, and `O_NOFOLLOW` hashing in `crates/cortex-core/src/policy_ratchet/sealed_paths.rs` (`PolicyLockSealedSurface`) consumed uniformly across all subsystems (zero overhead when `sealed_paths` is empty):

- **`PreToolUse` Tier-1 Write Auto-Promotion (`< 0.2 ms`):** `RepoPathPolicy` compiles `sealed_paths` in memory (zero workflow disk walk in `verify_policy_lock_canonical_fast`) and promotes matching paths to `GrantTier::Tier1CortexInvariant` for write operations ahead of Tier-2A and `relaxed_default_tier2a_paths`, while preserving read-only inspection (`ADR-0020`, `ADR-0027`).
- **`cortex serve`, `Stop`, `cortex upgrade` & `DOC-13`:** `WorkspacePolicyFingerprint` stats `PolicyLockSealedSurface::dir_prefixes()` via `O_NOFOLLOW` so edits invalidate cached policy state immediately; `Stop` verifies `HEAD` sealed blobs when `sealed_paths` is non-empty; `cortex upgrade` dynamically checks `existing_lock.effective_controls.sealed_paths` during planning, post-apply reseal, and crash-resume recovery (leaving static `is_policy_lock_sealed_path_norm` unchanged so non-adopters keep Category B `cortex-ci.yml` customization); `DOC-13` and `policy show`/`verify` report `sealed_paths`, `sealed_files`, `sealed_files_revision`, and `"1.4"`.
- **Human-Only `/dev/tty` CLI & Local `pre-commit` Choreography:**
  - Add `cortex policy seal add|remove <pattern> [--allow-unmatched] [--sign-key <PATH>] [--base <REF>] ...`: `add` fails closed on zero disk matches unless `--allow-unmatched`, emits a sibling-workflow warning for patterns narrower than `.github/workflows/**`, and statically scans sealed GitHub workflow YAMLs to hint about referenced local `./.github/actions/`, `./scripts/`, `Dockerfile*`, and local `workflow_call` targets; `remove` requires the interactive `/dev/tty` 4-digit CSPRNG PIN.
  - Extend `cortex policy reseal` with `--sign-key <PATH>` and `--base <REF>` and `cortex policy sign` with `--prune-stale`, printing a focused diff summary (`uses:` / `permissions:` / `run:` highlights for YAML workflows + control deltas) before signing so maintainers never blind-sign piggybacked changes.
  - In local worktree `pre-commit` (`effective_base == head_oid && !head_is_tree && policy_dir.is_none()`): always fail closed `EXIT 78` on drifted/unresealed files, corrupted/missing lockfile, control weakening without quorum, or `0` verified signatures; for cleanly resealed, non-weakening sealed-file updates in a multi-maintainer repo (`required_quorum > 1`) with `>= 1` verified author signature, emit an explicit `AWAITING_CO_SIGNERS` warning so the author can commit without `--no-verify` while remote PR CI enforces the full M-of-N quorum.

## Relationship to Prior ADRs / Amended Clauses

Narrow amendment only: YAML `supersedes` is omitted and all previously sealed ADRs stay strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0003`** | Extends `policy.lock.json` from `"1.3"` to additive `"1.4"` (`sealed_paths`, `sealed_files_blake3`, `sealed_files_revision`) and enforces unconditional team-repo quorum on sealed-file deltas ignoring `--policy-approved`. | Frozen `"1.1"`/`"1.2"`/`"1.3"` lockfiles, monotonic ratchet, `parent_controls_floor`, solo-vs-team rule. |
| **`ADR-0004`** | Adds domain-separated `cortex-sealed-files-v1` namespace and populates dynamic `DecisionScopeTarget` with changed/unsealed sealed paths and `"supply_chain"` / `"ci_workflow"` risk tags. | `_genesis/maintainers.toml` schema, RBAC evaluation semantics, veto precedence, `MAX_ADR_SIGNATURES = 64`. |
| **`ADR-0011`** | Adds `cortex policy seal`, auto-promotes `sealed_paths` to Tier-1 write-denied ahead of Tier-2A/`relax-default`, forbids overlap with `relaxed_default_tier2a_paths`, and extends `reseal`/`sign`. | Custom Tier-1/Tier-2A path policies, glob-subsumption ratchet, `< 0.2 ms` `PreToolUse` fast path, `/dev/tty` PIN gate. |
| **`ADR-0018`** | Dynamically includes `existing_lock.effective_controls.sealed_paths` in upgrade planning, post-apply reseal, and crash-resume recovery while keeping static `is_policy_lock_sealed_path_norm` unchanged. | Three-category customization matrix, Category B `cortex-ci.yml` customization for non-adopters, verified offline 3-way merge bases. |
| **`ADR-0020` / `ADR-0021` / `ADR-0027`** | Freezes `CanonicalPolicyControlsV1_3` / `CanonicalLockPayloadV1_3` byte-identically and preserves read-only inspection on write-denied `sealed_paths`. | Workspace-first path tiers, symlink-laundering defense, local reversible Git defaults, read-only subagent grant rules. |

## Alternatives Considered

1. **Restricting Sealing Strictly to `.github/workflows/**` (`sealed_workflows`):** Rejected. Leaves local composite actions (`.github/actions/**`), `Dockerfile.ci`, release scripts, and non-GitHub CI pipelines (`.gitlab-ci.yml`, `.buildkite/**`) unsealed, forcing future schema churn for identical `BLAKE3` + SSHSIG mechanics. Bounded `sealed_paths` solves all three concrete production use cases with one SSOT module.
2. **Signing Full `policy.lock.json` Digests (`cortex-policy-ratchet-v1`) for All Sealed-File Edits:** Rejected. Causes routine `.cortex/rules/**` or `.cortex-pack/**` merges on `main` to invalidate open workflow PR signatures and break `on: push` multi-commit batches. Decoupled `cortex-sealed-files-v1` isolates content signatures from unrelated policy churn while keeping weakening/unsealing bound to full `cortex-policy-ratchet-v1`.
3. **Auto-Exempting Dependabot / Renovate Workflow PRs:** Rejected (`STRICT` security). Compromised upstream GitHub Actions tags/releases are a primary CI/CD supply-chain attack vector; automated dependency PRs must receive explicit human review via the single-command `cortex policy reseal --base origin/main --sign-key <key>` flow (paired with grouped weekly Dependabot PRs).
4. **Custom 3FA / TOTP / WebAuthn IdP Server Inside CORTEX-OS:** Rejected (`AX-003`). Hardware FIDO2 OpenSSH keys (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`) already deliver offline touch + PIN verification with zero external server custody.

## Steelman Coverage

All counter-theses and blind spots from live `cortex_steelman_challenge` (`one_way_door`) and independent adversarial security review are addressed:

- **`AX-005` (Three Concrete Use Cases, Zero Premature Abstraction & N-1 Compatibility):** `sealed_paths` serves three concrete production use cases using a single `BTreeMap<String, String>` digest and `PolicyLockSealedSurface` module — (1) GitHub Actions workflows (`.github/workflows/**`), (2) local composite actions and build/release manifests (`.github/actions/**`, `Dockerfile.ci`, `scripts/release*.sh`), and (3) non-GitHub CI and production IaC manifests (`.gitlab-ci.yml`, `.buildkite/**`, Terraform/Helm prod configs). SQLite stays at `3.5.0-FINAL` (`0` migrations), `"1.1"`..`"1.3"` digests stay frozen byte-identically, and CORTEX-OS's own root `policy.lock.json` stays `"1.3"` until after `CORTEX_CI_IMAGE` rotates to a `v1.4`-capable release.
- **`AX-001` & `AX-002` (Fail-Closed Symlinks, Zero Agent Self-Approval, Guardian STRICT Domain):** Local walks enforce `O_NOFOLLOW` + ancestor verification; Git snapshots reject `120000` symlinks and `160000` gitlinks; NFC/case collisions fail closed; Tier-2B secrets and self-sealing paths are rejected; agents cannot write sealed files or `.sigs` (Tier-1) and cannot bypass team CI quorum via `--policy-approved`.
- **`ADR-0018` & `ADR-0027` Compatibility:** Static `is_policy_lock_sealed_path_norm` remains unchanged so non-adopters preserve Category B customization; sealed paths are write-denied (`Tier1CortexInvariant`) while remaining readable for read-only analysis and `ADR-0027` read-only workflows.
- **`AX-004` (Safety, Zero-DB Tiers, Bounded I/O & Modularity):** `#![forbid(unsafe_code)]`, zero regex (`ADR-0011-NO-REGEX-IN-PATH-POLICY-GLOB`), zero `git ls-tree -l` in `upgrade/`, hard caps (`64` patterns, `256` files, `1 MiB`/file, depth `8`, `64` signatures), `< 0.2 ms` `PreToolUse` zero-walk hot path, and extraction of `canonical.rs`, `sealed_paths.rs`, and `ci_check/sealed_paths.rs` keep every file `<= 800` non-test LOC.
- **SCIP 1-Hop Callers (`crates/cortex-cli/src/calibrate.rs`):** `detect_team_governance_markers` checks lockfile existence via `symlink_metadata` only and `calibrate` remains fully compatible across `"1.1"`..`"1.4"`.
- **Honest Threat Boundary:** `sealed_paths` cryptographically protects matched in-repo definitions against single-PAT, label-forgery, direct-push, and replay compromise; it complements (and does not replace) commit-SHA-pinned external actions, GitHub Deployment Environments for release secrets, and GitHub Branch Protection (`Require status checks`, `Require branches to be up to date before merging`, admin enforcement).

## Consequences

- **Positive:**
  - Teams gain offline, zero-server, M-of-N (including hardware FIDO2 `sk-*`) cryptographic protection over CI/CD pipelines, local composite actions, Dockerfiles, and release scripts with zero solo-developer overhead.
  - Decoupled `cortex-sealed-files-v1` eliminates signature churn from unrelated `.cortex/rules/**` merges on `main` while `sealed_files_revision` permanently blocks ping-pong replay.
  - Unified `PolicyLockSealedSurface` prevents drift across `PreToolUse`, `Stop`, `ci-check`, `serve`, `upgrade`, and `doctor`.
- **Trade-offs & Costs:**
  - Upgrading an existing `"1.3"` lockfile to `"1.4"` requires updating `vars.CORTEX_CI_IMAGE` to a `v1.4`-aware release first (two-stage rollout; older `v3.20.x` containers reject `"1.4"`).
  - Teams sealing `.github/workflows/**` must review, reseal, and co-sign Dependabot/Renovate workflow PRs (mitigated by grouped weekly Dependabot PRs and 1-command `cortex policy reseal --base origin/main --sign-key <key>` with focused YAML security diff).
  - Multi-maintainer repos sealing files should enable GitHub Branch Protection `"Require branches to be up to date before merging"` when two concurrent PRs edit overlapping sealed files.
