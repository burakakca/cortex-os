---
uid: ADR-20261225-0DADD2
title: "Structural Rust Modularity v2: compiler complexity lints, module-graph ceilings, and generalized zero-unsafe discovery"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-25
review_horizon_days: 180
amends:
  - ADR-0006
assumptions:
  - "Flat per-file non-test line ceilings (`<= 500` soft / `<= 800` hard) incentivize artificial horizontal file splitting that widens `pub(crate)` visibility and scatters cohesive Rust state machines across sibling fragments."
  - "Compiler-backed `clippy::cognitive_complexity` wired via `[workspace.lints.clippy]` and `clippy.toml` plus a single-owner `check-modularity` v2 per-function non-test length ratchet govern complexity more accurately than raw file line counts alone."
  - "Generalizing CI zero-`unsafe` discovery to `crates/*/src` excluding `crates/cortex-sys` keeps `#![forbid(unsafe_code)]` enforcement automatic as the workspace evolves."
revisit_if:
  - "Internal `cortex-core` module cycles (`policy_ratchet <-> exocortex`, `scip_prune <-> db`, `scip_ingest <-> retrieval`, `scip_assertion <-> critic`) are broken and a dedicated single-axis ADR evaluates extracting zero-ML leaf crates (`cortex-policy`, `cortex-scip`) alongside SSOT, Tier-1 pack/rule glob, and `ADR-0011` §4 release configuration updates."
  - "Empirical CI diagnostics indicate the `cognitive-complexity-threshold` (`35`) or cohesive non-test file ceiling (`750` soft / `1,200` hard) permits excessive module bloat or causes chronic false positives."
path_globs:
  - Cargo.toml
  - crates/cortex-sys/Cargo.toml
  - crates/cortex-core/Cargo.toml
  - crates/cortex-admin/Cargo.toml
  - crates/cortex-cli/Cargo.toml
  - mise.toml
  - .github/workflows/rust-ci.yml
  - _genesis/constitution.yaml
  - .cortex-pack/rust-governance-kernel.pack
  - CONTRIBUTING.md
  - docs/versioning-and-release-architecture.md
risk_tags:
  - architecture
  - governance
  - modularity
  - security
  - one_way_door
cortex_stamp: c73805797ff0100a6c0ec4c04bd08a3a0736b6c3f43c5fa7dde97036f563b590
stamped_blake3: c73805797ff0100a6c0ec4c04bd08a3a0736b6c3f43c5fa7dde97036f563b590
stamped_at: 2026-12-25T19:46:02.575717000Z
cortex_bound_blake3: e4c4ee05d1db6b0b1d2a7bea8f07b0993a4a0f1fe73f81a67aa0bb0bc7b57061
---

# ADR-20261225-0DADD2: Structural Rust Modularity v2 — Compiler Complexity Lints, Module-Graph Ceilings & Generalized Zero-`unsafe` Discovery

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` Rust workspace modularity governance contract replacing the flat `500/800` non-test LOC file ceiling (`0` SQLite schema migrations — `CORTEX_SCHEMA_VERSION = "3.6.0"`, `PRAGMA user_version = 6` unchanged; `0` `CXSNAP37`, UDS `PROTOCOL_VERSION`, `managed.lock.json`, or archived template hash changes; `0` new external third-party crates; `0` new workspace crates in this ADR; `0` `unsafe` outside `crates/cortex-sys`; `0` edits to sealed `HUMAN_VERIFIED` ADRs). Narrowly amends `ADR-0006` §3 where zero-`unsafe` CI checks enumerate crate source directories. Implementation requires human `/dev/tty` sealing of this ADR, human `/dev/tty` approval of the replacement standing rule superseding `RULE-A113991F79C5`, scoped human authorization for Tier-2A `.github/workflows/rust-ci.yml`, and human `/dev/tty` edits to Tier-1 `crates/cortex-sys/Cargo.toml` (`protected_paths_tier1`), `_genesis/constitution.yaml` (`AX-004`), `.cortex-pack/rust-governance-kernel.pack`, and `policy.lock.json` (`constitution_blake3` + `packs_blake3`).
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `suggested_adr_uid: ADR-20261225-0DADD2`, `active_pack_ids: ["rust-governance-kernel"]`, anchored to `AX-002`, `AX-003`, `AX-004`, `ADR-0006`, `ADR-0008` -> `ADR-20261223-DC0E2E`, `ADR-20261223-63CB25`, `ADR-0029`, and `ADR-0002` -> `ADR-20261223-812C58`, including `LENS-PROTECTED-PATH` on Tier-1 `crates/cortex-sys/Cargo.toml`, `_genesis/constitution.yaml`, `.cortex-pack/rust-governance-kernel.pack`, and Tier-2A `.github/workflows/rust-ci.yml`). Answered in [Steelman Coverage](#steelman-coverage).

## Context

The repository currently enforces a flat per-file non-test line ceiling (`<= 500` soft warning, `<= 800` hard error, plus an allowlist of legacy baselines) via `mise.toml` (`check-modularity`), `AX-004`, `.cortex-pack/rust-governance-kernel.pack`, and standing rule `RULE-A113991F79C5`. Operational evidence across `546` production Rust source files exposes three structural failure modes of a flat 800-LOC wall:

1. **Boundary distortion instead of deeper modules:** `190` production Rust files cluster tightly in the `501..=800` band (dozens sitting at `790..=800` LOC). Adding a 10-line security invariant or edge-case guard repeatedly forces mechanical horizontal slicing of cohesive state machines across sibling files, widening private helpers to `pub(super)`/`pub(crate)` and fragmenting invariants without reducing real complexity.
2. **Blindness to function-level complexity:** A 795-line file containing a single 450-line deeply nested function passes `check-modularity`, while a clean 850-line cohesive module with fifteen 40-line functions and tight private encapsulation fails CI. Relying solely on `clippy.toml` thresholds without enabling allow-by-default lints in `[workspace.lints.clippy]` would be a silent no-op because `clippy::cognitive_complexity` (`nursery`) and `clippy::too_many_lines` (`pedantic`) are `allow` by default on pinned Rust `1.100.0`.
3. **Hardcoded crate enumeration in zero-`unsafe` verification:** `mise.toml` (`ci-fast` and `release-prep`) and `.github/workflows/rust-ci.yml` hardcode `crates/cortex-core/src crates/cortex-admin/src crates/cortex-cli/src` rather than discovering `crates/*/src` excluding `crates/cortex-sys`.

## Decision

Adopt a three-pillar **Structural Rust Modularity v2** contract replacing the flat `500/800` non-test file ceiling with compiler-enforced cognitive complexity, module-graph-aware `check-modularity` v2 ratchets, and generalized zero-`unsafe` workspace checks:

### 1. Compiler-Enforced Cognitive Complexity (`[workspace.lints.clippy]` + `clippy.toml`)

Wire real compiler enforcement directly into Cargo workspace lint configuration so `cargo clippy --workspace --all-targets --locked -- -D warnings` actively enforces structural control-flow hygiene:
- Add `[workspace.lints.clippy]` to root `Cargo.toml` setting `cognitive_complexity = "warn"` (promoting the allow-by-default nursery lint to active CI enforcement under `-D warnings`).
- Add `[lints] workspace = true` to every workspace member crate (`crates/cortex-core/Cargo.toml`, `crates/cortex-admin/Cargo.toml`, `crates/cortex-cli/Cargo.toml`, plus Tier-1 `crates/cortex-sys/Cargo.toml` applied by the human operator).
- Add a workspace-root `clippy.toml` setting `cognitive-complexity-threshold = 35` while preserving Clippy's built-in default `too_many_arguments` (`warn`, threshold `7`) to encourage typed request/context structs at seams.
- Do **not** enable `clippy::too_many_lines` in `[workspace.lints.clippy]` or set `too-many-lines-threshold` in `clippy.toml`: Clippy lacks an external shrink-only legacy baseline map, so enabling `too_many_lines` under `-D warnings` would either contradict `check-modularity` v2 or force `#[allow(clippy::too_many_lines)]` attribute sprawl across legacy functions. Per-function non-test length is owned exclusively by `check-modularity` v2 below.

### 2. Module-Graph-Aware `check-modularity` v2 (`mise.toml`)

Evolve the Rust-token-aware `check-modularity` task in `mise.toml` from a flat `500/800` file line wall into a cohesive structural gate while retaining Rust-token test-item stripping and fail-closed lexical symlink checks:
- **Cohesive non-test file ceiling:** Raise the soft review warning from `500` to `750` non-test LOC and the hard per-file ceiling from `800` to `1,200` non-test LOC, giving cohesive single-responsibility modules room for thorough security invariants and error handling without forced horizontal fragmentation.
- **Single-owner per-function non-test length ratchet:** Enforce `<= 100` non-test LOC soft warning and `<= 150` non-test LOC hard ceiling per production `fn` item, backed by an explicit shrink-only `LEGACY_FN_BASELINES` map (keyed by canonical `<path>::<fn_signature_or_name>`) matching the file-baseline retirement model so legacy large functions cannot grow and auto-retire once decomposed to `<= 150` non-test LOC without inline Clippy suppressions.
- **Directory fanout and visibility advisory:** Emit non-blocking advisories when a single module directory accumulates excessive sibling fragments (`> 16` production `.rs` files) or when a non-root helper file exports disproportionate `pub(crate)` surface relative to its size, discouraging horizontal shredding.
- **Shrink-only legacy file baselines:** Automatically retire any `LEGACY_BASELINES` file entry once its non-test LOC drops to `<= 1,200` and preserve zero-growth enforcement on remaining files above `1,200` LOC.

### 3. Generalized Zero-`unsafe` Discovery & Human-Resealed Governance

- **Generalized zero-`unsafe` check (`ADR-0006` §3 amendment):** Replace hardcoded `crates/cortex-core/src crates/cortex-admin/src crates/cortex-cli/src` lists in `mise.toml` (`ci-fast`, `release-prep`) and `.github/workflows/rust-ci.yml` with dynamic discovery across all `crates/*/src` directories excluding `crates/cortex-sys`, guaranteeing every workspace crate inherits `#![forbid(unsafe_code)]` CI verification automatically.
- **Human-gated governance reseal sequence:** Because modularity ceilings live in Tier-1 governance files and a standing rule, implementation proceeds strictly after human approval in order:
  1. Human `/dev/tty` sealing of this ADR (`ADR-20261225-0DADD2`).
  2. Human `/dev/tty` approval of the replacement standing rule superseding `RULE-A113991F79C5`.
  3. Implementation of `[workspace.lints.clippy]`, `[lints] workspace = true` across writable crates (`cortex-core`, `cortex-admin`, `cortex-cli`), `clippy.toml`, `check-modularity` v2 (`mise.toml`), and generalized zero-`unsafe` discovery (with Tier-2A `.github/workflows/rust-ci.yml` edited via scoped human grant or human terminal), plus refactoring any existing functions exceeding `cognitive-complexity-threshold = 35` so `-D warnings` passes with zero blanket suppressions.
  4. Human `/dev/tty` updates to Tier-1 `crates/cortex-sys/Cargo.toml` (`[lints] workspace = true`, protected by `policy.lock.json` `protected_paths_tier1`), `AX-004` in `_genesis/constitution.yaml`, and the modularity rule in `.cortex-pack/rust-governance-kernel.pack`, followed by human `/dev/tty` resealing of `policy.lock.json` (`constitution_blake3` and `packs_blake3`), and documentation updates in `CONTRIBUTING.md` and `docs/versioning-and-release-architecture.md`.

## Relationship to Prior ADRs / Amended Clauses

Narrow additive amendment only: YAML `supersedes` is omitted and all sealed ADRs stay byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0006`** (§3) | Generalizes CI zero-`unsafe` verification in `mise.toml` and `.github/workflows/rust-ci.yml` from hardcoded `crates/cortex-core/src`, `crates/cortex-admin/src`, and `crates/cortex-cli/src` paths to automatic discovery over `crates/*/src` excluding `crates/cortex-sys`. | Triple-target neural runtime parity (`>= 0.992`), three-tier `CommandInitPolicy` (`StatelessZeroDb`, `SqliteOnlyZeroModel`, `LazyStatefulAllowed`), `#![forbid(unsafe_code)]` outside `crates/cortex-sys`, `#![deny(unsafe_op_in_unsafe_fn)]` inside `crates/cortex-sys`, and `--no-default-features` buildability. |

## Alternatives Considered

1. **Retain the flat `500/800` non-test LOC ceiling indefinitely:** Rejected — forces mechanical horizontal splitting of cohesive state machines near 790–800 LOC, widens `pub(crate)` visibility surfaces, and fails to detect deeply nested 400-line functions inside 795-line files.
2. **Enforce `clippy::too_many_lines` in `[workspace.lints.clippy]` alongside `check-modularity` v2:** Rejected — duplicates per-function line checks with conflicting mechanisms; Clippy lacks an external shrink-only legacy ratchet map and would force inline `#[allow(clippy::too_many_lines)]` attributes across legacy functions, contradicting the zero-suppression principle.
3. **Bundle workspace crate extraction (`cortex-policy`, `cortex-scip`) into this ADR:** Rejected — violates single-axis atomic ADR scope. `crates/cortex-core/Cargo.toml` already has zero ML dependencies (`candle`/`ort`/`tract` live strictly in `crates/cortex-cli/Cargo.toml` under `embed-runtime`), and extracting `cortex-policy` or `cortex-scip` requires first breaking verified internal cycles inside `cortex-core` (`policy_ratchet <-> exocortex`, `scip_prune <-> db`, `scip_ingest <-> retrieval`, `scip_assertion <-> critic`) and coordinating `scripts/docs-ssot-check.py`, `mise.toml` `POLICY_LOCK_SCHEMA_VERSION` regexes, `.cortex/rules/repo-dogfood-adrs.yml` (`ADR-0011-NO-REGEX-IN-PATH-POLICY-GLOB`), `.cortex-pack/rust-governance-kernel.pack` path globs, `.github/workflows/rust-ci.yml` `macos_exact`, and `ADR-0011` §4 (`release-plz.toml`). Crate extraction is deferred to a dedicated future ADR.
4. **Drop mechanical modularity checks and rely solely on manual code review:** Rejected — removes automated backpressure against multi-thousand-line monoliths and weakens CI predictability for human and AI contributors.

## Steelman Coverage

Counter-thesis (`AX-002`, `AX-003`, `AX-004`, `ADR-0006`, `ADR-20261223-63CB25`, `ADR-0029`, `ADR-0002` -> `ADR-20261223-812C58`) and live blind spots (`cortex_steelman_challenge`, `one_way_door`):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: AX-002]` Zero agent/subagent self-approval** | This ADR stays `PROVISIONAL` and zero code, `Cargo.toml`, `mise.toml`, workflow, or Tier-1 governance files are modified until a human seals this ADR, approves the replacement rule, grants Tier-2A workflow access (or applies it directly), and reseals `policy.lock.json` via `/dev/tty`. |
| **`[LENS-PROTECTED-PATH]` Tier-1 (`crates/cortex-sys/Cargo.toml`, `_genesis/constitution.yaml`, `.cortex-pack/rust-governance-kernel.pack`) and Tier-2A (`.github/workflows/rust-ci.yml`) targets** | Tier-1 updates (`crates/cortex-sys/Cargo.toml` under `protected_paths_tier1`, `AX-004` ceiling text in `_genesis/constitution.yaml`, `.cortex-pack/rust-governance-kernel.pack`) and `policy.lock.json` resealing (`constitution_blake3` + `packs_blake3`) are performed strictly by the human operator via `/dev/tty` — never by an agent. Tier-2A `.github/workflows/rust-ci.yml` receives only the narrow zero-`unsafe` crate-discovery generalization under an explicit human-approved scoped grant (`cortex_request_access` + `cortex grant approve`) or human terminal edit. |
| **`[3: Superseded Context (ADR-0008 -> ADR-20261223-DC0E2E)]` Language-agnostic runtime parity** | Preserves `AX-004`'s zero static stop-word lexicon rule and the language-agnostic `ADR-20261223-DC0E2E` runtime contract untouched; modularity changes affect only compile-time Clippy/CI structure checks. |
| **`[2: AX-003]` SCIP egress and `local_only` isolation** | Modularity thresholds and Clippy complexity lints perform zero runtime egress changes; `local_only` isolation, `cloud_llm` redaction, and subagent quarantine remain untouched. |
| **`[3: ADR-0002 -> ADR-20261223-812C58]` 4-tier path/grant boundary preservation** | Preserves the 4-tier `Tier x Operation` path SSOT, `RepoPathPolicy`, and all sealed-ADR `path_globs` byte-identically without moving any production files. |
| **`[AX-004]` & `[rust-governance-kernel #4]` Zero `unsafe`, `CommandInitPolicy`, bounded I/O & modularity** | Strengthens `AX-004` by adding real compiler-enforced `clippy::cognitive_complexity`, a single-owner `150`-LOC per-function shrink-only ratchet, and automatic zero-`unsafe` discovery across all `crates/*/src` except `crates/cortex-sys`, while preserving `CommandInitPolicy` tiers and `--no-default-features` buildability. |
| **`[rust-governance-kernel #1]` Symlink / `O_NOFOLLOW` / `fstat` / parameterized SQL** | Zero changes to runtime filesystem/SQL paths; `check-modularity` v2 preserves fail-closed lexical symlink detection on test-only file discovery. |
| **`[rust-governance-kernel #2]` Anti-self-approval without `/dev/tty` or `SSHSIG`** | All governance transitions (ADR seal, standing rule approval, Tier-2A workflow grant, Tier-1 constitution/pack update, and `policy.lock.json` reseal) remain strictly human-gated. |
| **`[rust-governance-kernel #3]` Fail-closed `cloud_llm` & zero `local_only` leaks** | Zero runtime egress impact; `strictly_local` and `cloud_llm` controls remain unchanged. |
| **`[rust-governance-kernel #5]` N-1 compatibility across schemas, lockfiles & archived hashes** | Zero SQLite, `CXSNAP37`, `policy.lock.json` schema-version, `managed.lock.json`, or `historical_template_hashes.json` changes; zero file moves ensure zero `ADR_DEAD_PATH_GLOBS`. |

## Consequences

- **One-way-door commitments:** Workspace modularity moves from a flat `500/800` non-test LOC file ceiling to a three-pillar structural contract: (1) `[workspace.lints.clippy]` (`cognitive_complexity = "warn"`) inherited via `[lints] workspace = true` across all workspace crates with workspace-root `clippy.toml` (`cognitive-complexity-threshold = 35`, built-in `too_many_arguments = 7`); (2) module-graph-aware `check-modularity` v2 (`750` soft / `1,200` hard cohesive non-test file ceiling, single-owner `100` soft / `150` hard per-function non-test length shrink-only ratchet, directory fanout `> 16` and `pub(crate)` visibility advisories, auto-retiring shrink-only legacy baselines); and (3) generalized zero-`unsafe` CI discovery across `crates/*/src` excluding `crates/cortex-sys`, paired with human-resealed `AX-004`, `.cortex-pack/rust-governance-kernel.pack`, `policy.lock.json`, and superseding standing rule.
- **Verification contract:** Upon human approval, verify via: (1) `cargo clippy --workspace --all-targets --locked -- -D warnings` passing with `[workspace.lints.clippy]` `cognitive_complexity = "warn"` active and zero blanket `#[allow]` suppressions; (2) `check-modularity` v2 passing with zero violations plus automated self-tests covering the `150`-LOC function-length ratchet, baseline auto-retirement, and symlink-safe test discovery; (3) `cargo check -p cortex-cli --no-default-features --locked` and `cargo test --workspace --locked` green; (4) generalized zero-`unsafe` check covering all `crates/*/src` outside `crates/cortex-sys`; (5) `cortex adr health --strict` reporting zero `ADR_DEAD_PATH_GLOBS`; and (6) `docs-ssot-check` and `check-historical-hashes` green.
