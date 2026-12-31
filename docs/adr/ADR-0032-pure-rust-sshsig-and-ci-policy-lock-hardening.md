---
uid: ADR-0032
title: "Pure-Rust in-process SSHSIG verification, unconditional team policy-lock CI integrity, commit-endpoint purity, and Tier-1 signature sidecar protection"
node_type: DECISION
reversibility: one_way_door
epistemic_status: PROVISIONAL
sensitivity: public
valid_from: 2026-12-15
review_horizon_days: 180
path_globs:
  - Cargo.toml
  - crates/cortex-core/Cargo.toml
  - "crates/cortex-core/src/maintainers/**"
  - crates/cortex-core/src/grants/tiers.rs
  - crates/cortex-core/src/governance_paths.rs
  - crates/cortex-cli/src/commands/governance/sig_verify.rs
  - crates/cortex-cli/src/ci_check.rs
  - crates/cortex-cli/src/ci_check/policy_lock.rs
  - Dockerfile.ci
  - mise.toml
risk_tags:
  - security
  - cryptography
  - ci_cd
  - governance
  - one_way_door
---

# ADR-0032: Pure-Rust In-Process SSHSIG Verification, Unconditional Team Policy-Lock CI Integrity, Commit-Endpoint Purity, and Tier-1 Signature Sidecar Protection

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` cryptographic verification and stateless CI trust-boundary hardening contract (`0` SQLite schema migrations — `CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5` unchanged; `0` `policy.lock.json` schema changes — `schema_version = "1.3"` unchanged; `0` `unsafe` code outside `crates/cortex-sys`; `0` C/OpenSSL FFI; `0` edits to Tier-1 `.github/workflows/cortex-ci.yml`): narrowly amends `ADR-0003`, `ADR-0004`, and `ADR-0011` along four coupled security invariants — (1) replacing `ssh-keygen -Y verify` verification subprocesses with pure-Rust in-process SSHSIG verification across all six supported OpenSSH key types including hardware FIDO2 `sk-*` keys, (2) failing closed unconditionally in team repositories when `policy.lock.json` is deleted or corrupted even under `--policy-approved`, (3) enforcing commit-endpoint purity in commit-to-commit `cortex ci-check` without evaluating synthetic working-tree merge commits, and (4) classifying `policy.lock.json.sigs` and `policy.lock.json.sig` as Tier-1 write-denied paths with fail-closed loading and a 64-signature cap. Opt-in cryptographic path sealing (`policy.lock.json` v1.4) is governed separately in **`ADR-0033`**. All previously sealed ADRs stay strictly byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `requires_checklist_coverage: true`, anchored to `AX-002`, `ADR-0011`, `ADR-0021`, `rust-governance-kernel` invariants, and SCIP callers in `crates/cortex-cli/src/adr.rs`) plus independent adversarial security review; every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

Auditing CORTEX-OS's stateless CI and SSHSIG verification boundary against the hardened `cortex-ci` container uncovered four critical defects that affect existing team repositories (`_genesis/maintainers.toml` present) today:

1. **Permanent Container SSHSIG Failure (`Dockerfile.ci` + `cortex-ci.yml`):** The minimal Alpine `cortex-ci` runtime image omits `openssh-keygen`, and even adding `openssh-keygen` fails unconditionally inside `cortex-ci.yml`'s hardened container execution (`--network=none --read-only --cap-drop=ALL --user "$(id -u):$(id -g)"`) because GitHub Actions UID `1001` does not exist in Alpine `/etc/passwd`, causing OpenSSH `ssh-keygen`'s early `getpwuid(getuid())` lookup to abort with exit code `255` before verifying any signature. Subprocess-per-signature verification also creates a CPU/timeout DoS vector on multi-block signature files.
2. **Team-Repo `--policy-approved` Lockfile Deletion & Corruption Bypass:** In `cortex ci-check`, when `head_oid:policy.lock.json` is deleted or corrupted, candidate lockfile parsing yields `None`, causing the maintainer quorum loop to be skipped while `--policy-approved` swallows both `workspace_lock_err` and `tampered_paths` (and on unborn `HEAD` swallows lockfile read errors altogether). A single compromised PAT applying `cortex:policy-approved` or pushing directly to `main` can delete `policy.lock.json` and exit `0`.
3. **Synthetic Merge-Commit Divergence (`refs/pull/N/merge` vs `HEAD^2`):** GitHub Actions checks out a synthetic merge commit into `/workspace` while passing `HEAD^2` as `--head`. Evaluating `/workspace`'s `active_policy_lock` against `base_policy_lock` during commit-to-commit CI triggers false-positive `EXIT 78` failures on unrelated open PRs whenever `main` legitimately updates a locked policy artifact, while failing to bind verification strictly to the Git commit endpoints (`effective_base` and `head_oid`).
4. **Unprotected & Uncapped Signature Sidecars:** `policy.lock.json.sigs` and `policy.lock.json.sig` are missing from Tier-1 path protection (`TIER1_FILENAMES`, `PROTECTED_FILENAMES_LOWER`), allowing AI agents to overwrite or stuff them during sessions, and `ci-check` parses them without enforcing `MAX_ADR_SIGNATURES` (`64`) or failing closed on symlink/non-regular/oversize errors.

## Decision

### 1. Pure-Rust In-Process SSHSIG Verification

Replace all `ssh-keygen -Y verify` verification subprocesses across `crates/cortex-core/src/maintainers/` and `crates/cortex-cli/src/commands/governance/sig_verify.rs` with a single deterministic pure-Rust verifier module (`crates/cortex-core/src/maintainers/sshsig_verify.rs`) backed by RustCrypto `ssh-key` (`#![forbid(unsafe_code)]`, zero OpenSSL, zero C FFI, statically linked on `linux-musl` passing `Dockerfile.ci`'s `PT_INTERP` and `DT_NEEDED` gates):

- **Full Algorithm & FIDO2 Parity:** Verify all six algorithms in `ALLOWED_SSH_KEY_TYPES`: `ssh-ed25519`, `sk-ssh-ed25519@openssh.com`, `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`, and `sk-ecdsa-sha2-nistp256@openssh.com`.
- **Fail-Closed Wire Validation:** Validate `SSHSIG` version `1` magic header, exact `namespace` equality, allowed hash algorithm (`sha256` or `sha512`), exact public key equality against active non-revoked maintainer entries in `_genesis/maintainers.toml`, and for `sk-*` FIDO2 keys strictly enforce the OpenSSH `PROTOCOL.u2f` `user_presence` flag (`flags & 0x01 != 0`).
- **Zero-Subprocess Verify, Native Workstation Sign:** Verification executes wholly in memory with zero subprocesses, zero `/etc/passwd` lookups, and zero `/tmp` scratch directories. Human workstation signing (`cortex adr stamp`, `cortex adr veto`, `cortex policy sign`) continues to invoke verified system `/usr/bin/ssh-keygen -Y sign` so hardware FIDO2 tokens, `ssh-agent`, and passphrase-protected private keys remain native and CORTEX never touches private key material.
- **Container E2E Gate:** Extend `mise.toml`'s `ci-docker` verification to test SSHSIG verification inside the hardened `cortex-ci` Alpine container under `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true --user 1001:127 --tmpfs /tmp:rw,noexec,nosuid,size=64m`.

### 2. Unconditional Team-Repo Policy-Lock Integrity (Ignoring `--policy-approved`)

Preserve `ADR-0011`'s solo-vs-team boundary strictly (solo mode activates solely when `_genesis/maintainers.toml` is `GitTreeBlobOutcome::Missing` at base / `--policy-dir`):

- Whenever `_genesis/maintainers.toml` is present at base (team repository) AND a valid `base_policy_lock` exists, deleting or corrupting `policy.lock.json` in `head_oid` (or in the working tree during local/unborn `HEAD` checks) MUST fail closed with `EXIT 78` (`POLICY_TAMPER_DETECTED`) **unconditionally, ignoring `--policy-approved`**.
- On unborn `HEAD` (`execute_unborn_head_ci_check`), when `_genesis/maintainers.toml` is present, lockfile read/canonical verification failures MUST NOT be swallowed when `--policy-approved` is set.
- Solo repositories without `_genesis/maintainers.toml` retain existing `ADR-0003`/`ADR-0011` behavior unchanged.

### 3. Commit-Endpoint Purity in Commit-to-Commit `cortex ci-check`

In commit-to-commit diff mode (`!head_is_tree && effective_base != head_oid`):

- Evaluate policy lockfiles strictly between `effective_base` (or verified `--policy-dir`) and `head_oid` Git tree objects via `GitBatchBlobReader`.
- Do **not** compare `/workspace`'s `active_policy_lock` against `base_policy_lock` during commit-to-commit CI, eliminating false positives from GitHub's synthetic `refs/pull/<N>/merge` checkout when `main` advances underneath an open unrelated PR.
- Retain working-tree `active_policy_lock` enforcement strictly for local/snapshot modes (`effective_base == head_oid || head_is_tree`).

### 4. Tier-1 Protection, Fail-Closed Loading & 64-Signature Cap for Policy Signature Sidecars

- Add `"policy.lock.json.sigs"` and `"policy.lock.json.sig"` to `TIER1_FILENAMES` (`crates/cortex-core/src/grants/tiers.rs`) and `PROTECTED_FILENAMES_LOWER` (`crates/cortex-core/src/governance_paths.rs`) so AI agents and subagents can never modify, truncate, or stuff signature sidecars (write-denied, non-grantable; read-only inspection preserved).
- Enforce a hard upper bound of `MAX_POLICY_LOCK_SIGNATURES = 64` (matching `MAX_ADR_SIGNATURES`) before verifying any block in `policy.lock.json.sigs` or `policy.lock.json.sig`.
- Fail closed (`EXIT 78`, `POLICY_TAMPER_DETECTED`) whenever `policy.lock.json.sigs` or `policy.lock.json.sig` is a symlink (`120000`), submodule/gitlink (`160000`), non-regular object, invalid UTF-8, or exceeds `MAX_POLICY_SIGS_BYTES` — never silently discarding sidecar errors with `.ok()`.

## Relationship to Prior ADRs / Amended Clauses

Narrow amendment only: YAML `supersedes` is omitted and all previously sealed ADRs stay strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0003`** | Closes the team-repo `--policy-approved` lockfile deletion/corruption bypass (including unborn `HEAD`), enforces commit-endpoint purity in commit-to-commit CI, and adds Tier-1 protection + 64-signature cap for `policy.lock.json.sigs`/`.sig`. | `policy.lock.json` `v1.1`/`v1.2`/`v1.3` canonical formats and digests, monotonic `PolicyControls` ratchet, solo-vs-team boundary, `parent_controls_floor`. |
| **`ADR-0004`** | Replaces `ssh-keygen -Y verify` verification subprocesses with pure-Rust in-process SSHSIG verification across all six `ALLOWED_SSH_KEY_TYPES` (enforcing `sk-*` `user_presence` flag `0x01`) while keeping workstation `ssh-keygen -Y sign` for signing. | `_genesis/maintainers.toml` registry schema, RBAC `[[approval_policies]]`, veto precedence, `MAX_ADR_SIGNATURES = 64`, domain-separated namespaces (`cortex-adr-v1`, `cortex-adr-veto-v1`, `cortex-hitl-reject-v1`, `cortex-rule-pack-v1.1`). |
| **`ADR-0011`** | Extends universal Tier-1 filenames with `policy.lock.json.sigs` and `policy.lock.json.sig` and aligns `ci-check` team-repo fail-closed lockfile verification. | `PolicyControls` `v1.2`/`v1.3` path policies, glob-subsumption ratchet, `< 0.2 ms` `PreToolUse` fast path, `/dev/tty` `cortex policy` CLI, `GitTreeBlobOutcome::Missing` solo activation rule. |

## Alternatives Considered

1. **Installing `openssh-keygen` in Alpine `Dockerfile.ci`:** Rejected. OpenSSH `ssh-keygen` aborts via `getpwuid(getuid())` under `cortex-ci.yml`'s `--read-only --user "$(id -u):$(id -g)"` on GitHub Actions UID `1001`, adds ~4 MB of `openssh-keygen` + `libcrypto3` OpenSSL dependency to the minimal runtime image, and preserves subprocess-fork DoS surface.
2. **Mounting host `/etc/passwd` or dropping `--user` in `.github/workflows/cortex-ci.yml`:** Rejected. Requires mutating Tier-1 `cortex-ci.yml` across every adopting repository, breaks on macOS Docker Desktop where host UID `501` does not exist in the Linux VM's `/etc/passwd`, and weakens container UID isolation.
3. **Bundling `policy.lock.json` v1.4 sealed paths into this ADR:** Rejected (`DEC-49AF277CBD37`). Pure-Rust SSHSIG and CI lockfile hardening require zero schema bump and zero container rollout ordering, whereas opt-in cryptographic path sealing (`v1.4`) is an independent `one_way_door` schema contract governed in **`ADR-0033`**.

## Steelman Coverage

All counter-theses and blind spots from live `cortex_steelman_challenge` (`one_way_door`) and independent adversarial security review are addressed:

- **`AX-002` (Zero Agent/Subagent Self-Approval):** Agents cannot modify `policy.lock.json.sigs`/`.sig` (Tier-1 write-denied) or bypass team lockfile verification via deletion, corruption, or `--policy-approved`. Pure-Rust verification strictly enforces cryptographic validity against active base `_genesis/maintainers.toml` keys without trusting any agent-controlled environment or `PATH`.
- **`ADR-0011` & `ADR-0021` (Solo-vs-Team & N-1 Compatibility):** Solo mode remains strictly conditioned on `GitTreeBlobOutcome::Missing` for `_genesis/maintainers.toml`. `policy.lock.json` `schema_version` stays `"1.3"`, all `"1.1"`/`"1.2"`/`"1.3"` canonical digests remain byte-identical, SQLite stays at `3.5.0-FINAL` (`0` migrations), and `managed.lock.json` / archived templates remain untouched.
- **Symlink Chains, `O_NOFOLLOW`, Fail-Closed Sidecars, and `cloud_llm` Wall:** Local reads enforce `O_NOFOLLOW` + ancestor symlink verification; Git reads reject `120000` symlinks and `160000` gitlinks; sidecar errors never degrade to `None`; `cloud_llm` / `local_only` boundaries are completely untouched.
- **Memory Safety, Zero-DB Tiers, Bounded I/O & Modularity:** `sshsig_verify.rs` enforces `#![forbid(unsafe_code)]`, zero DB/model initialization (`StatelessZeroDb`), `MAX_POLICY_LOCK_SIGNATURES = 64`, `MAX_POLICY_SIGS_BYTES` caps, and extracts verification cleanly so every modified and new file remains `<= 800` non-test LOC.
- **SCIP 1-Hop Caller Parity (`crates/cortex-cli/src/adr.rs`):** `adr` and `compute_adr_veto_signature` retain exact function signatures and canonical payload contracts across `verify_adr_signature`, `verify_adr_veto_sshsig`, `verify_hitl_reject_sshsig`, and `verify_rule_pack_v1_1_sshsig`, cross-tested against real `ssh-keygen -Y sign` vectors.

## Consequences

- **Positive:**
  - SSHSIG verification (ADRs, vetoes, RulePacks, and `policy.lock.json.sigs`) works reliably inside hardened `--network=none --read-only --user $(id -u):$(id -g)` CI containers with zero OpenSSL and zero `cortex-ci.yml` changes.
  - Eliminates team-repo `--policy-approved` lockfile deletion bypass, synthetic merge-commit false positives, signature sidecar tampering, and subprocess-fork verification DoS.
  - Simplifies `maintainers/sigs.rs` and `sig_verify.rs` by removing verification temp-dir and subprocess timeout plumbing.
- **Trade-offs & Costs:**
  - Adds pure-Rust RustCrypto `ssh-key` and algorithm crates (`ed25519`, `p256`, `p384`, `p521`) to `Cargo.lock` (~200–350 KB stripped binary delta, strictly smaller than Alpine's ~4 MB `openssh-keygen` + `libcrypto3` and with zero C FFI).
  - Pure-Rust `sk-*` FIDO2 verification must maintain strict compatibility with OpenSSH `PROTOCOL.u2f` wire encoding and `user_presence` bit semantics via regression vectors in unit tests.
