---
uid: ADR-0006
title: "Triple-target neural multilingual-e5-small runtime, StatelessZeroDb capability guard, and crates/cortex-sys FFI isolation"
epistemic_status: HUMAN_VERIFIED
sensitivity: public
reversibility: one_way_door
path_globs:
  - Cargo.toml
  - "crates/cortex-sys/**"
  - crates/cortex-core/src/tensor.rs
  - crates/cortex-core/src/pread_embedder.rs
  - crates/cortex-core/src/rcu.rs
  - crates/cortex-cli/Cargo.toml
  - crates/cortex-cli/src/lib.rs
  - crates/cortex-cli/src/runtime_init.rs
  - "crates/cortex-cli/src/neural_embed/**"
  - crates/cortex-cli/src/eval_cmd.rs
  - "crates/cortex-cli/src/ipc/**"
  - crates/cortex-cli/src/tui/term.rs
  - crates/cortex-cli/src/scip_runner/os_proc.rs
risk_tags:
  - security
  - ml_runtime
  - memory_safety
  - supply_chain
  - one_way_door
cortex_stamp: 57182cc8214c7b4b69471480be68450df26e2950a9b9ce3a6d2a14ed74b25104
stamped_blake3: 57182cc8214c7b4b69471480be68450df26e2950a9b9ce3a6d2a14ed74b25104
stamped_at: 2026-11-27T08:53:20.720640000Z
cortex_bound_blake3: c8d23add39eac2359b4d48d58ea18cd6f2cd44330f892641aeae7a798ccccd5e
---

# ADR-0006: Triple-Target Neural `multilingual-e5-small` Runtime, `StatelessZeroDb` Capability Guard & `crates/cortex-sys` FFI Isolation

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `cortex_stamp`, `stamped_at`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Covers two tightly coupled `one_way_door` runtime and crate-architecture commitments for `v3.8.0`: (1) the real triple-target local neural `intfloat/multilingual-e5-small` embedding runtime (macOS `candle-core`/`candle-nn` Accelerate, Linux GNU `ort` QInt8 `load-dynamic`, Linux musl `tract-onnx` QInt8), pure-Rust `SpFairseqTokenizer`, strict `toolchains.lock.json` SHA-256 verification, backend-qualified `model_id` vector-space isolation, `f32_to_f16_bits` / RCU compaction safety, and the 3-tier runtime capability guard (`StatelessZeroDb` / `SqliteOnlyZeroModel` / `LazyStatefulAllowed`); and (2) isolating all OS-FFI `unsafe` code (`40` `unsafe` blocks; `42` total `unsafe` items including `1` `unsafe extern "C"` and `1` private `unsafe fn`) into an audited workspace crate (`crates/cortex-sys`) so `cortex-core`, `cortex-admin`, and `cortex-cli` mechanically enforce `#![forbid(unsafe_code)]`. SQLite Migration v4, strict governance contracts, layered OS peer ancestry, and per-harness path boundaries are governed separately in `ADR-0005`.
- **Steelman:** `cortex_steelman_challenge` Challenge 3 (triple-target neural runtime, RCU compaction, hot-path latency/RSS, weight integrity) and Challenge 2 (`crates/cortex-sys` FFI trust boundary) run against the `v3.7.1` (`be4e094`) audit snapshot, anchored to `ADR-0001`..`ADR-0004` with cartridges `security-stride`, `distributed-sre`, and `finops-llm` active. Every blind spot raised is answered directly in [Steelman Coverage](#steelman-coverage).

## Context

An adversarial codebase audit of `CORTEX-OS` (`v3.7.1`, `commit be4e094`) revealed three structural runtime, supply-chain, and memory-safety gaps between documented guarantees and compiled binaries:

1. **Unimplemented Triple-Target Neural Inference & Unverified Model Artifacts (`C5`, `H14`, `H15`, `C3`):**
   - `crates/cortex-cli/src/runtime_init.rs:13-20` links `candle_core as _`, `candle_nn as _`, `ort as _`, and `tract_onnx as _` solely as unused imports; no live neural `multilingual-e5-small` forward pass executes on macOS, Linux GNU, or Linux musl.
   - `crates/cortex-core/src/pread_embedder.rs` loads model and tokenizer files without verifying pinned SHA-256 digests in `toolchains.lock.json`, and silently degrades on read errors to constant vector `[1.0, 0.0, ...]` (`L258-262`). Meanwhile, `crates/cortex-cli/src/eval_cmd.rs:298, 388-399` executes deterministic hash-only embeddings without distinguishing backend identity in evaluation reports.
   - `crates/cortex-core/src/tensor.rs:132-138` applies an unbiased exponent threshold (`next_exp > 15`) to biased `next_exp = unbiased + 16` inside `f32_to_f16_bits`, producing IEEE-754 infinity/`NaN` on mantissa carry during `Q8_0` quantization.
   - `crates/cortex-core/src/schema.rs:30` hardcodes `cortex_meta.model_id = 'multilingual-e5-small-v1-ort-qint8'` independent of the active backend, risking silent cross-backend vector-space mixing when switching targets or falling back to deterministic/pread embedders.
   - `crates/cortex-core/src/rcu.rs:342-370, 588-687, 920-950` drops live writes silently on the 1025th `DeltaOverlay` write and during compaction overflow, threatening data integrity during full neural re-embedding rebuilds.
2. **Unenforced `StatelessZeroModel` Runtime Guard (`M2`):**
   - `CommandInitPolicy::StatelessZeroModel` (`crates/cortex-cli/src/runtime_init.rs:121-128`) is currently checked only against a dummy unit `SubcommandLazyResource<()>` counter (`main.rs:70`), allowing seven commands classified as stateless to open SQLite without triggering a runtime guard error.
3. **False `#![forbid(unsafe_code)]` Guarantee in `cortex-cli` (`H20`):**
   - `README.md:6`, `CONTRIBUTING.md:100`, and `crates/cortex-cli/src/lib.rs:1` advertise `#![forbid(unsafe_code)]`, while `crates/cortex-cli/src/lib.rs:7` actually compiles under `#![deny(unsafe_op_in_unsafe_fn)]` and embeds **32 `unsafe` blocks** across six production files: `ipc.rs` (1), `ipc/transport.rs` (13), `ipc/peer_process/mod.rs` (4), `ipc/peer_process/ancestry.rs` (4), `tui/term.rs` (7), and `scip_runner/os_proc.rs` (3).

## Decision

### 1. Real Triple-Target Neural `multilingual-e5-small` Runtime

Replace the placeholder imports in `runtime_init.rs` with a lazy-loaded, SHA-256-verified neural embedding subsystem implementing `cortex_core::Embedder` (`384`-dimensional L2-normalized `f32` vectors, hard `512`-token sequence cap, attention-masked mean pooling):

| Target / Build Mode | Backend Crate & Execution Contract | Artifact Format & Crash-Safety Rule | Immutable `model_id` |
| :--- | :--- | :--- | :--- |
| **macOS (`aarch64` / `x86_64`)** | `candle-core` + `candle-nn` (`accelerate` BLAS on `Device::Cpu`), full 12-layer HuggingFace `BertModel` encoder (`hidden = 384`, `heads = 12`, `intermediate = 1536`, `vocab_size = 250037`, `max_position_embeddings = 512`, `type_vocab_size = 2`, `layer_norm_eps = 1e-12`, 0-based `position_ids = 0..seq_len`, `"bert."` / unprefixed safetensors keys, GELU) | Safetensors (`F16`/`F32`) loaded strictly via `O_NOFOLLOW` `File::read` + `candle_core::safetensors::load_buffer` (**zero `mmap`**, preserving `P3` crash safety) | `multilingual-e5-small-v1-candle-f16` |
| **Linux GNU (`manylinux`)** | `ort` (`load-dynamic`, `ndarray`), initialized via `ort::init_from(verified_dylib_path)` with bounded intra-op threads (`<= 4`) | QInt8 opset-14 ONNX graph + SHA-256-verified `libonnxruntime.so` opened via `O_NOFOLLOW` | `multilingual-e5-small-v1-ort-qint8` |
| **Linux musl (`0` C++ FFI)** | `tract-onnx` pure-Rust inference (`model_for_read` -> `into_optimized()` -> `into_runnable()`, binding ONNX inputs strictly by tensor name `input_ids`/`attention_mask`/`token_type_ids`) | Unfused INT8 opset 13–14 ONNX graph opened via `O_NOFOLLOW` | `multilingual-e5-small-v1-tract-qint8` |
| **Slim / Table Fallback** | `PreadTableEmbedder` (`FileExt::read_at`, returning `Result<Vec<f32>>` instead of silent `[1.0, 0.0, ...]`) | SHA-256-verified `word_embeddings.bin` + `sentencepiece.bpe.model` | `pread-table-v1` |
| **Zero-Weight / `--no-default-features`** | `DeterministicEmbedder` (offline CI smoke / slim binary without `embed-runtime` weights) | Zero external weight files | `deterministic-fnv1a-v1` |

1. **Shared Pure-Rust `SpFairseqTokenizer`:**
   - Complete the pure-Rust SentencePiece `ModelProto` loader (`sentencepiece.bpe.model`, `O_NOFOLLOW`, `<= 16 MiB` cap) with exact Fairseq `+1` offset mapping (`<s>=0`, `<pad>=1`, `</s>=2`, `<unk>=3`, `<mask>=250001`, `sp >= 3 -> sp + 1`) paired with the HuggingFace `intfloat/multilingual-e5-small` `BertModel` encoder (`vocab_size = 250037`, `max_position_embeddings = 512`, `type_vocab_size = 2`, `layer_norm_eps = 1e-12`, 0-based `position_ids = 0..seq_len`, no `+2` RoBERTa position offset), mandatory E5 asymmetric prefixes (`"query: "` for retrieval queries, `"passage: "` for indexed nodes), hard `512`-token truncation, and exact attention-mask generation.
2. **Strict `toolchains.lock.json` SHA-256 Verification (`H14`):**
   - Before loading any weight tensor (`.safetensors`, `.onnx`), `sentencepiece.bpe.model`, `word_embeddings.bin`, or Linux GNU `libonnxruntime.so`, open Tier-1 `toolchains.lock.json` via `O_NOFOLLOW`, stream-hash the target artifact opened via `O_NOFOLLOW | O_NONBLOCK`, and **fail closed** on any SHA-256 mismatch, symlink, or permission violation. Never silently degrade to degenerate constant vectors on tamper or I/O failure.
3. **Backend-Qualified `model_id`, Math Soundness & Overflow-Safe Re-Embedding (`H14`, `H15`, `C3`):**
   - Seed `cortex_meta.model_id` dynamically from the active embedder's `model_id()` instead of hardcoding `'multilingual-e5-small-v1-ort-qint8'`.
   - Whenever `snapshot.bin` or `cortex_meta.model_id` differs from the active embedder's `model_id()` at startup, automatically trigger a clean full re-embedding rebuild from canonical `cortex.sqlite` rows so vector spaces from distinct backends or quantization profiles are never mixed.
   - Fix `f32_to_f16_bits` (`tensor.rs:134`) from `next_exp > 15` to **`next_exp > 30`** so `Q8_0` quantization emits zero `NaN`/`Inf` across `[-65504.0, 65504.0]`.
   - Pair neural rebuilds with overflow-safe RCU `DeltaOverlay` compaction (`C3`: preserve `(node, vector)` ownership into `coord.pending_ops` before advancing `last_wal_seq` and merge directly into the unbounded compacted base slice) so full re-embeddings drop zero nodes.
4. **Cross-Target Parity (`>= 0.992`) & Honest `cortex eval`:**
   - Enforce a CI parity gate requiring pairwise cosine similarity **`>= 0.992`** across macOS (`candle-core` Accelerate), Linux GNU (`ort` QInt8), and Linux musl (`tract-onnx` QInt8) on a bilingual English + Turkish evaluation corpus.
   - Extend `cortex eval` with `--embedder auto|neural|deterministic`: `auto` selects the verified neural backend whenever weights are installed, and every output JSON/report explicitly prints `model_id`, latency p50/p95, MRR@5, and Recall@5 so deterministic smoke runs are never misrepresented as neural metrics.

### 2. Three-Tier Runtime Capability Guard (`StatelessZeroDb`)

Replace the dummy unit `SubcommandLazyResource<()>` counter (`main.rs:70`) with an active runtime capability guard (`AtomicU8` process policy + thread-local narrowing guard checked directly inside `SqlitePool::open*` for `cortex.sqlite`/`cortex_code.sqlite` and inside neural embedder initialization, returning hard runtime `Err(RUNTIME_POLICY_VIOLATION)`):

| Runtime Policy Tier | Permitted Resources | Subcommands Covered | Latency / RSS SLA |
| :--- | :--- | :--- | :--- |
| **`StatelessZeroDb`** | **0 `SqlitePool` opens (`cortex.sqlite`/`cortex_code.sqlite`), 0 ML model weight loads** | `ci-check`, `doctor`, `calibrate`, `rules lint`, `adr lint`/`audit`/`stamp` *(without `--db`)*, `toolchain`, `spec`, `devcontainer`, `service`, and all tool/prompt hooks (`hook-* pre-tool-use`/`before-tool`/`before-shell`, `pre-invocation`/`user-prompt-submit`/`before-prompt`/`before-agent`, `--self-test`) | `< 15 ms` hooks, `< 120 MB` CI RSS |
| **`SqliteOnlyZeroModel`** | `SqlitePool` read/write allowed; **0 ML model weight loads** | `upgrade`, `grant`, `audit`, `stats`, `tui --snapshot`/`--json`, `adr site`, offline `mcp-stdio` (`cortex_request_access`) | Zero tensor allocation |
| **`LazyStatefulAllowed`** | Full `SqlitePool` + lazy single-load (`OnceLock`) neural embedding worker on explicit `2 MiB` worker stacks (`THREAD_STACK_BYTES`) | `serve`, `eval`, `consolidate`, `recall`, `status`, `init`, `bootstrap`, `decide`, `approve`, `reject`, `adr veto`, `sync`, `export-rule`, `outbox`, `critic`, `scip`, `orchestrate` | Bounded daemon RAM; lazy 1x init |

- **`EventsStore` Audit Boundary (`DF-07`):** `enforce_sqlite_open_allowed` is scoped strictly to `SqlitePool::open*` (`cortex.sqlite` and `cortex_code.sqlite`), intentionally leaving `EventsStore::open*` (`events.sqlite`) outside the guard. Normal `StatelessZeroDb` hooks remain strictly zero-DB (`< 15 ms`), while rare `PreToolUse` Tier-2 grant consumptions can still persist fail-closed `BLAKE3` `audit_ledger` entries into `events.sqlite` (`M7`) without triggering `RUNTIME_POLICY_VIOLATION`.

### 3. Isolating All 40 OS-FFI `unsafe` Blocks Into `crates/cortex-sys`

1. **Dedicated Audited FFI Crate (`crates/cortex-sys`):**
   - Add `crates/cortex-sys` to the workspace `Cargo.toml` members as the **exclusive** crate permitted to execute POSIX/OS FFI `unsafe` calls.
   - Compile `crates/cortex-sys` with `#![deny(unsafe_op_in_unsafe_fn)]` and mandate an immediately preceding `// SAFETY:` invariant comment on every `unsafe` block. `crates/cortex-sys` contains zero SQLite, JSON, YAML, network, or ML parsing logic.
   - Expose four minimal, safe, strongly typed modules absorbing the 32 `unsafe` blocks previously scattered across `cortex-cli` (`ipc.rs`, `ipc/transport.rs`, `ipc/peer_process/{mod,ancestry}.rs`, `tui/term.rs`, `scip_runner/os_proc.rs`) plus layered-ancestry `ProcInfo` and socket-activation helpers into **40 audited `unsafe` blocks** (`proc.rs`: 12, `tty.rs`: 7, `uid.rs`: 1, `uds.rs`: 20 — `42` total `unsafe` items including `1` `unsafe extern "C"` and `1` private `unsafe fn adopt_inherited_unix_listener`):
     - `cortex_sys::uid`: `current_euid() -> u32` (deduplicating three separate implementations across `cortex-core`, `cortex-cli`, and `gemini_transcript.rs`).
     - `cortex_sys::uds`: `peer_credentials(fd) -> io::Result<PeerCreds>` (`LOCAL_PEERCRED`/`LOCAL_PEERPID` on macOS, `SO_PEERCRED` on Linux).
     - `cortex_sys::proc`: `read_proc_info(pid) -> io::Result<ProcInfo>` (`pid`, `ppid`, `pgid`, `sid`, `uid`, `exe_path`, `has_controlling_tty`), `read_proc_environ(pid) -> io::Result<Vec<(String, String)>>` (`KERN_PROCARGS2` on macOS, `/proc/<pid>/environ` on Linux), and `spawn_process_group` / `kill_process_group` / `setsid` helpers.
     - `cortex_sys::tty`: `RawTerminalGuard` (`tcgetattr`/`tcsetattr` RAII terminal restoration on `Drop`) and `terminal_size(fd)`.
2. **Mechanical `#![forbid(unsafe_code)]` Across All Core, Admin & CLI Crates:**
   - Upgrade `crates/cortex-cli/src/lib.rs:7` from `#![deny(unsafe_op_in_unsafe_fn)]` to **`#![forbid(unsafe_code)]`**, establishing genuine compiler-enforced `#![forbid(unsafe_code)]` across `cortex-core`, `cortex-admin`, and `cortex-cli` (verified in CI: zero `unsafe` code hits outside `crates/cortex-sys`).

## Alternatives Considered

1. **Standardizing on a single C++ ONNX Runtime (`ort`) across all three targets:** Rejected — static Linux musl container builds cannot cleanly link `libonnxruntime.so` without defeating the zero-C++-FFI portability guarantee, and macOS binaries benefit from native Accelerate BLAS via `candle-core` without dynamic shared-library distribution issues.
2. **Keeping hash-only `DeterministicEmbedder` / `PreadTableEmbedder` and removing neural crates:** Rejected — forfeits real bilingual EN+TR semantic retrieval quality and fails `AC-01.1` cross-target semantic recall goals.
3. **Memory-mapping (`mmap`) `.safetensors` or `.onnx` weight files for faster startup:** Rejected — violates `P3` zero-`mmap` crash safety (`SIGBUS` on file truncation or volume unmount); bounded `O_NOFOLLOW` `File::read` + `load_buffer` enables streaming SHA-256 verification prior to deserialization with zero `SIGBUS` exposure.
4. **Retaining `unsafe` blocks inside `cortex-cli` with module-level `#[allow(unsafe_code)]`:** Rejected — Rust's `#![forbid(unsafe_code)]` cannot be overridden by inner attributes, so retaining any FFI block in `cortex-cli` forces weakening the entire CLI crate root to `#![deny(...)]`, diluting security audit boundaries and contradicting published safety claims.

## Steelman Coverage

Every blind spot raised by `cortex_steelman_challenge` Challenge 3 (triple-target neural runtime, RCU compaction, hot-path latency/RSS, weight integrity) and Challenge 2 (`crates/cortex-sys` FFI trust boundary), anchored to `ADR-0001`..`ADR-0004` with `security-stride`, `distributed-sre`, and `finops-llm` active, is explicitly mitigated:

| Blind Spot | Architectural Answer |
| :--- | :--- |
| **`[Challenge 3 — AX-001 / finops-llm]` Latency & RSS regression on hot paths (`< 15 ms` hooks, `< 120 MB` CI RSS)** | Enforced mechanically by the 3-tier runtime capability guard: `StatelessZeroDb` commands (`PreToolUse`, prompt hooks `pre-invocation`/`user-prompt-submit`/`before-prompt`/`before-agent`, `ci-check`, `doctor`, `calibrate`, `rules lint`) fail immediately if any code path attempts to open `SqlitePool` (`cortex.sqlite`/`cortex_code.sqlite`) or initialize model weights (loading **0 bytes** of weights and preserving `< 15 ms` hook latency and `< 120 MB` CI RSS, while leaving `EventsStore::open*` available for rare `PreToolUse` Tier-2 grant `audit_ledger` persistence per `DF-07`). `LazyStatefulAllowed` commands initialize the neural worker lazily once via `OnceLock` with bounded intra-op threads (`<= 4`) and explicit `2 MiB` stacks (`THREAD_STACK_BYTES`). |
| **`[Challenge 3 — AX-001 / security-stride]` Model weight corruption, supply-chain tampering & silent vector-space corruption on backend switch** | Every weight file (`.safetensors`, `.onnx`), `sentencepiece.bpe.model`, `word_embeddings.bin`, and Linux GNU `libonnxruntime.so` is opened with `O_NOFOLLOW | O_NONBLOCK`, verified against pinned SHA-256 digests in Tier-1 `toolchains.lock.json` *before* tensor loading, and fails closed on mismatch (zero silent degradation to `[1.0, 0.0, ...]`). Distinct backend-qualified `model_id` tags force a clean full re-embedding rebuild from `cortex.sqlite` on any backend switch, backed by fixed `f32_to_f16_bits` (`next_exp > 30`) and overflow-safe RCU compaction (`C3`). |
| **`[Challenge 3 — finops-llm]` Token/retry amplification (`MAX_ACTIVE_PACKS = 2`, `max_retries = 2`) & fail-closed `cloud_llm` egress** | Neural inference is 100% local in-process with zero metered API calls, zero network I/O, a hard `512`-token sequence cap, and unchanged `MAX_ACTIVE_PACKS = 2` and `max_retries = 2` bounds. Fail-closed `egress_mode` enforcement across hooks (`H7`) and `sync push` (`H9`) guarantees local embeddings and `local_only` passages never leak to remote cloud endpoints. |
| **`[Challenge 3 — AX-001]` Irreversibility & rollback without data corruption** | Canonical memory records live in `cortex.sqlite` strictly decoupled from derived vector snapshots (`snapshot.bin`). Rolling back or building slim binaries (`--no-default-features`) cleanly transitions `model_id` to `deterministic-fnv1a-v1` or `pread-table-v1` and deterministically regenerates `snapshot.bin` with zero database corruption or schema lock-in. |
| **`[Challenge 2 — AX-002 / security-stride]` OS-FFI memory-safety blast radius (`crates/cortex-sys`)** | Isolating all 40 OS-FFI `unsafe` blocks (`42` total `unsafe` items including `1` `unsafe extern "C"` and `1` private `unsafe fn`) inside `crates/cortex-sys` (`#![deny(unsafe_op_in_unsafe_fn)]`, mandatory `// SAFETY:` invariants, RAII `RawTerminalGuard`, zero untrusted parser/network/SQL code inside the crate) bounds the entire `unsafe` trusted computing base while allowing `cortex-core`, `cortex-admin`, and `cortex-cli` to enforce genuine `#![forbid(unsafe_code)]`. |
| **`[AX-003]` Premature abstraction & operational economics** | Driven by three concrete production distribution targets already required by CORTEX-OS (macOS Apple Silicon/Intel Accelerate, Linux GNU manylinux, Linux musl static containers) plus the audited OS-FFI `unsafe` blocks previously scattered across six `cortex-cli` modules (now 40 isolated `unsafe` blocks inside `crates/cortex-sys`) that broke `#![forbid(unsafe_code)]`. All three backends share one `cortex_core::Embedder` trait and one pure-Rust `SpFairseqTokenizer` with zero extraneous abstraction layers. |

## Consequences

- **One-way-door commitments:** The triple-target backend matrix (`candle-core` Accelerate, `ort` `load-dynamic`, `tract-onnx`), backend-qualified `model_id` invalidation contract, `toolchains.lock.json` SHA-256 pre-load gate, 3-tier `StatelessZeroDb` runtime guard, and `crates/cortex-sys` workspace boundary are durable architectural commitments.
- **Slim binary & offline compatibility:** `cargo check -p cortex-cli --no-default-features` continues compiling a zero-model slim binary using `DeterministicEmbedder` (`deterministic-fnv1a-v1`), while full builds gracefully verify and run native local neural embeddings whenever pinned weights are installed.
- **Documentation & CI alignment:** `README.md`, `CONTRIBUTING.md`, and CI workflows explicitly verify `#![forbid(unsafe_code)]` across `cortex-core`, `cortex-admin`, and `cortex-cli`, zero `unsafe` outside `crates/cortex-sys`, and `>= 0.992` pairwise cosine parity across all three target platforms.

## Human Sealing

```sh
git add docs/adr/ADR-0006-triple-target-neural-runtime-and-cortex-sys.md && cortex adr stamp --staged
git add docs/adr/ADR-0006-triple-target-neural-runtime-and-cortex-sys.md && git commit -m 'docs(adr): seal ADR-0006 triple-target neural runtime, StatelessZeroDb guard, and cortex-sys isolation'
```
