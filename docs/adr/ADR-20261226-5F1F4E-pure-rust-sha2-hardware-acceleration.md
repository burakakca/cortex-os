---
uid: ADR-20261226-5F1F4E
title: Pure-Rust hardware-accelerated sha2 (0.11) inside cortex-core::sha256_verify preserving default DOC-05 full verification
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-26
review_horizon_days: 180
amends:
  - ADR-0007
assumptions:
  - "Every workspace crate outside `crates/cortex-sys` continues enforcing `#![forbid(unsafe_code)]`, and `linux-musl` builds continue compiling with zero C/C++ or external gas assembly FFI."
  - "`cortex doctor` (`DOC-05`), `model_install`, `toolchain`, `neural_embed`, and `pread_embedder` continue sharing `cortex-core::sha256_verify` as the sole FIPS 180-4 SHA-256 verification SSOT."
  - "Workspace `Cargo.lock` already pins `cpufeatures 0.3` and builds on Rust Edition 2024 (`rust-version = 1.100`)."
revisit_if:
  - Rust standard library stabilizes a native hardware-accelerated FIPS 180-4 SHA-256 primitive.
  - A future security advisory or upstream crate change requires switching the pure-Rust SHA-256 backend or pinning a newer major version.
path_globs:
  - Cargo.toml
  - crates/cortex-core/Cargo.toml
  - crates/cortex-core/src/sha256_verify.rs
  - crates/cortex-core/src/orchestrate_core.rs
  - crates/cortex-cli/src/doctor/storage_checks.rs
  - crates/cortex-cli/src/neural_embed/artifacts.rs
risk_tags:
  - security
  - supply_chain
  - ml_runtime
  - one_way_door
cortex_stamp: 1cbe25d8c449cb21cd70e422172f8c772a27d4b86a1de2515191d8c158d64a88
stamped_blake3: 1cbe25d8c449cb21cd70e422172f8c772a27d4b86a1de2515191d8c158d64a88
stamped_at: 2026-12-26T07:49:43.303800000Z
cortex_bound_blake3: 74ea81f836c3e9c647d0271f9cf5e680f70f29a767dd779f9581c97c3567109f
---

# ADR-20261226-5F1F4E: Pure-Rust Hardware-Accelerated `sha2` (`0.11`) Inside `cortex-core::sha256_verify` Preserving Default `DOC-05` Full Verification

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` cryptographic-verifier dependency amendment to `ADR-0007` (§1) (`0` SQLite DDL migrations — `CORTEX_SCHEMA_VERSION = "3.6.0"`, `PRAGMA user_version = 6` unchanged; `0` `policy.lock.json`, `toolchains.lock.json`, or `managed.lock.json` schema changes; `0` CLI flag changes; `0` `unsafe` code outside `crates/cortex-sys`; `0` weakening of `DOC-05` full default SHA-256 verification; `0` edits to sealed `ADR-0007`, `ADR-0006`, or any other sealed ADR). Permits solely the pure-Rust `sha2` (`0.11`, `default-features = false`) crate behind `cortex-core::sha256_verify::Sha256Hasher` while keeping `crates/cortex-core/src/orchestrate_core.rs` scalar `sha256_hex` intact as the independent differential test oracle.
- **Steelman:** Confirmed via live `cortex_steelman_challenge` (`draft_adr_path` audit) anchored to `AX-001`, `AX-004`, `AX-005`, `ADR-0006`, `ADR-0007`, `ADR-20261225-0DADD2`, and `cartridge:rust-governance-kernel`, verified against upstream RustCrypto `sha2` (`0.10.9` vs. `0.11.3`) primary sources and hardened by two independent adversarial review passes. Every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

`ADR-0007` (§1 and §4.4) consolidated FIPS 180-4 SHA-256 verification onto `crates/cortex-core/src/sha256_verify.rs` under a zero-new-Cargo-dependency constraint and required `cortex doctor` (`DOC-05`) to verify pinned disk artifacts (`model.safetensors`, `model_qint8.onnx`, `model_unfused_qint8.onnx`, `sentencepiece.bpe.model`, `libonnxruntime.so`) against `sha256.manifest` and `toolchains.lock.json` on every default run.

Because `sha256_verify.rs` currently runs scalar software compression in pure Rust, hashing ~230 MiB of pinned neural weights on every `cortex doctor` invocation dominates wall-clock latency (~0.8–1.5 s per run). Skipping disk SHA-256 verification by default (e.g. behind an opt-in `--deep` flag) would silently violate `ADR-0007` §4.4 and allow single-bit disk tampering (`EXIT 74`) to go undetected. Replacing only the inner compression engine with audited pure-Rust `sha2` (`0.11`, `default-features = false`) delivers 5x–8x hardware-accelerated hashing across Apple Silicon (`darwin-arm64`), `x86_64`, Linux GNU, and static `linux-musl` while keeping full default `DOC-05` verification unconditionally enabled.

## Decision

Narrowly amend `ADR-0007` §1's zero-new-dependency rule strictly for `crates/cortex-core/src/sha256_verify.rs`:

1. **Pure-Rust `sha2 0.11` Dependency & Zero-FFI Feature Lock (`Cargo.toml`, `crates/cortex-core/Cargo.toml`):**
   - Pin `sha2 = { version = "0.11", default-features = false }` in `[workspace.dependencies]` and inherit it strictly in `crates/cortex-core/Cargo.toml`.
   - `sha2 0.11` (`edition = "2024"`, `rust-version = "1.88"`) has zero `asm`/`sha2-asm`/`cc` external assembly or C FFI features, omits unnecessary `oid`/`der` transitive bloat under `default-features = false`, reuses workspace `Cargo.lock`'s existing `cpufeatures 0.3` dependency, and uses runtime `cpufeatures` detection to dispatch pure-Rust `core::arch` hardware SHA-NI (`x86`/`x86_64`) and ARMv8 Cryptography Extensions (`aarch64` `vsha256*` intrinsics) with a portable scalar fallback on CPUs lacking SHA extensions across `darwin`, `linux-gnu`, and static `linux-musl`.
2. **Exact Public API, `#![forbid(unsafe_code)]`, and Zero-TOCTOU Preservation (`crates/cortex-core/src/sha256_verify.rs`):**
   - Preserve `#![forbid(unsafe_code)]` across `cortex-core`, `cortex-admin`, and `cortex-cli` (`0` `unsafe` code added to any workspace crate; `crates/cortex-sys` remains unchanged).
   - Preserve the exact public API and trait contract of `cortex_core::sha256_verify`: `Sha256Hasher` (`#[derive(Debug, Clone)]`, `Default`, `O(1)` stack memory, `new`/`update`/`finalize`/`finalize_hex`), `sha256_file_hex_nofollow`, `verify_file_sha256_nofollow`, and `read_file_verified_sha256_nofollow`.
   - Preserve `O_NOFOLLOW | O_NONBLOCK` regular-file opening, `64 KiB` streaming chunk reads, `constant_time_eq` digest verification, and fail-closed `REPLACE_WITH_SHA256` placeholder rejection.
   - Keep `crates/cortex-core/src/orchestrate_core.rs`'s independent scalar `sha256_hex` untouched so existing differential tests continue cross-checking `Sha256Hasher` against an independent reference implementation.
3. **Unconditional Default `DOC-05` Full SHA-256 Verification (`ADR-0007` §4.4):**
   - `crates/cortex-cli/src/doctor/storage_checks.rs` (`DOC-05`) MUST continue performing full disk-artifact SHA-256 verification on every default `cortex doctor` run (no `--deep` opt-in bypass flag that skips integrity hashing by default).

## Relationship to Prior ADRs / Amended Clauses

Narrow additive amendment only: YAML `supersedes` is omitted and sealed `ADR-0007` stays strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0007`** (§1) | Narrows §1's zero-new-dependency constraint solely to allow pure-Rust `sha2` (`0.11`, `default-features = false`, zero C/gas FFI) behind `cortex-core::sha256_verify::Sha256Hasher`. | Full default `DOC-05` disk-artifact SHA-256 verification (§4.4), embedded `toolchains.lock.json` trust root (§2), per-model lockfile isolation, `O_NOFOLLOW | O_NONBLOCK` atomic staging, `("1.31.0", "api-31")` ORT lockstep ABI, `#![forbid(unsafe_code)]` outside `crates/cortex-sys`, and zero-C++-FFI `linux-musl` portability. |

## Alternatives Considered

1. **Skip Full Model SHA-256 by Default in `DOC-05` Behind a `--deep` Flag:** Rejected (`ADR-0007` §4.4, `AX-001`) — silently weakens default `cortex doctor` integrity checking so 1-bit disk tampering of pinned weights or `libonnxruntime.so` goes undetected until an operator remembers to pass `--deep`.
2. **Pin `sha2 0.10.x` (With `features = ["std"]` or `features = ["asm"]`):** Rejected (`ADR-0006`, `ADR-0007`, `AX-004`) — in `sha2 0.10.x`, `aarch64` hardware acceleration is gated behind `feature = "asm"`, so `features = ["std"]` silently falls back to scalar software on Apple Silicon and Linux ARM64, while enabling `asm` pulls `sha2-asm` + `cc` C/gas FFI and duplicates `cpufeatures 0.2` alongside `0.3` already in `Cargo.lock`. `sha2 0.11` (`default-features = false`) delivers pure-Rust `core::arch` hardware acceleration on both `x86_64` and `aarch64` with zero `asm` FFI and zero duplicate `cpufeatures`.
3. **Write Hand-Rolled `core::arch` SHA-NI / ARMv8 Intrinsics Inside `crates/cortex-sys`:** Rejected (`AX-004`, `AX-005`) — expands the workspace `unsafe` TCB in `crates/cortex-sys` (which is strictly scoped to minimal POSIX/OS syscalls) with bespoke cryptographic intrinsics when RustCrypto `sha2 0.11` is already audited, maintained, and FIPS 180-4 compliant.

## Steelman Coverage

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: Axiom Tension (AX-001)]` Cryptographic tamper fidelity & supply-chain surface** | Full default `DOC-05` disk SHA-256 verification (`EXIT 74` on 1-bit tamper) remains unconditionally enabled. Supply-chain delta is minimal, strictly pure-Rust, and pinned via `--locked` `Cargo.lock` (`sha2 0.11` + `digest 0.11` and its pure-Rust trait crates `crypto-common`/`block-buffer`/`hybrid-array`, reusing workspace `Cargo.lock`'s existing `cpufeatures 0.3` and `cfg-if 1`, with zero `const-oid`/`oid`/`der`/`sha2-asm`/`cc` edges under `sha2`). `O_NOFOLLOW | O_NONBLOCK`, `64 KiB` streaming chunks, `constant_time_eq`, and `REPLACE_WITH_SHA256` rejection remain untouched. |
| **`[2: Axiom Tension (AX-004)]` Zero workspace `unsafe`, `StatelessZeroDb` & `linux-musl` portability** | `#![forbid(unsafe_code)]` stays mechanically enforced across `cortex-core`, `cortex-admin`, and `cortex-cli`; `crates/cortex-sys` adds `0` `unsafe` blocks; `sha2 0.11` (`default-features = false`) uses zero C/gas assembly FFI, compiles cleanly on static `linux-musl` and `--no-default-features` slim builds, and keeps `Sha256Hasher` at `O(1)` stack memory with `StatelessZeroDb` intact. |
| **`[3: Axiom Tension (AX-005)]` Rule-of-Three justification & N-1 compatibility** | `cortex-core::sha256_verify` already serves five concrete production consumers (`DOC-05`, `model_install`, `toolchain`, `neural_embed/artifacts`, and `pread_embedder`) across three distribution targets (`darwin`, `linux-gnu`, `linux-musl`). Public API, `toolchains.lock.json`, `sha256.manifest`, and `orchestrate_core::sha256_hex` differential tests remain 100% N-1 compatible. |

## Consequences

- **One-way-door commitments:** Workspace `Cargo.toml` and `crates/cortex-core/Cargo.toml` pin `sha2 = { version = "0.11", default-features = false }` (zero `asm`/C FFI) solely behind `cortex-core::sha256_verify::Sha256Hasher`, preserving `#![forbid(unsafe_code)]` outside `crates/cortex-sys`, `read_file_verified_sha256_nofollow` zero-TOCTOU semantics, and full default `DOC-05` disk SHA-256 verification.
- **Verification contract:** Permanent tests verify FIPS 180-4 NIST test vectors, multi-chunk streaming equivalence, differential parity against `orchestrate_core::sha256_hex`, `O_NOFOLLOW` symlink/placeholder rejection, `DOC-05` 1-bit disk tamper detection (`EXIT 74`), `cargo check -p cortex-cli --no-default-features --locked`, zero `unsafe` outside `crates/cortex-sys`, and `Cargo.lock` containment (zero `sha2-asm`/`cc`/`const-oid`/`der` in `sha2`'s dependency closure, and zero `sha2-asm` or duplicate `cpufeatures 0.2` in `Cargo.lock`).
