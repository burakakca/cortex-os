---
uid: ADR-0007
title: "Pinned model installer, embedded lockfile trust root, and lockstep ORT 1.31.0/api-31 ABI alignment"
epistemic_status: HUMAN_VERIFIED
sensitivity: public
reversibility: one_way_door
path_globs:
  - toolchains.lock.json
  - crates/cortex-cli/Cargo.toml
  - crates/cortex-cli/src/lib.rs
  - crates/cortex-cli/src/model_install.rs
  - crates/cortex-cli/src/toolchain.rs
  - crates/cortex-cli/src/cli/args_daemon.rs
  - crates/cortex-cli/src/commands/daemon.rs
  - crates/cortex-cli/src/commands/scip_eval.rs
  - crates/cortex-cli/src/neural_embed/artifacts.rs
  - crates/cortex-cli/src/neural_embed/mod.rs
  - crates/cortex-cli/src/doctor/storage_checks.rs
  - crates/cortex-cli/src/harnesses/skills_templates.rs
  - crates/cortex-cli/src/upgrade/historical_hashes.rs
  - crates/cortex-cli/src/upgrade/catalog.rs
  - scripts/cortex-toolchain-install.sh
  - scripts/build-linux-gnu-manylinux228.sh
  - .github/workflows/cortex-ci.yml
risk_tags:
  - security
  - supply_chain
  - ml_runtime
  - governance
  - one_way_door
cortex_stamp: 7c56c8f67155f3565b71e002ef7c486005ee923535d879ee249202f2c086debd
stamped_blake3: 7c56c8f67155f3565b71e002ef7c486005ee923535d879ee249202f2c086debd
stamped_at: 2026-11-27T12:37:43.105556000Z
cortex_bound_blake3: feec15fa22fab0cbcaddc8015a628bb04e95dcf332d48abbd9795cf20a6f11cd
---

# ADR-0007: Pinned Model Installer, Embedded Lockfile Trust Root & Lockstep ORT `1.31.0`/`api-31` ABI Alignment

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (epistemic_status, cortex_stamp, stamped_at, cortex_sig / cortex_sigs).
- **Scope boundary:** Covers the `one_way_door` supply-chain, trust-root, CLI-surface, and native ABI commitments for `v3.8.1` (`CORTEX_SCHEMA_VERSION = "3.4.0-FINAL"`, `user_version = 4` unchanged; PATCH release using only `fix:`/`security:`/`refactor:`/`docs:`/`test:` commits so `v3.9.0` / `ADR-0008` remains clean for `06-ugate-v2`): (1) extending the single existing `cortex toolchain install <model_id>` CLI surface with generic `<model_id>` and air-gapped `--from-dir` support; (2) establishing the compile-time embedded `toolchains.lock.json` trust root, per-model lockfile isolation (never mutating global `$CORTEX_HOME/toolchains.lock.json`), CWD lockfile removal, subagent quarantine, and `/dev/tty` PIN gating on custom `--lockfile` overrides; (3) lockstep `ort 2.0.0-rc.15` / `ort-sys` ONNX Runtime `("1.31.0", "api-31")` ABI alignment and arch-qualified multi-platform `toolchains.lock.json` `v3.8.0` schema; and (4) hardened TLS 1.3 transport, atomic `O_NOFOLLOW` staging, runtime/`DOC-05` verification, canonical `EXIT 74`/`78` mapping, single-SSOT hygiene, and offline-first CI with opt-in real neural parity. Sealed `ADR-0006` (`crates/cortex-sys`, triple-target neural runtime, `StatelessZeroDb`) and `crates/cortex-cli/src/eval_cmd.rs` (`723/800` non-test LOC) remain untouched.
- **Steelman:** Live `cortex_steelman_challenge` executed against the `v3.8.0` (`12fe109`) baseline after resolving `DF-10` (`reversibility: one_way_door`, `active_pack_ids: ["finops-llm"]`, `requires_checklist_coverage: true`, `relevant_axioms: [AX-001, AX-002, AX-003]`, `prior_failures: [DEC-49AF277CBD37]`, `active_decisions: [ADR-0006]`). Every core, pack, and supply-chain blind spot is explicitly answered in [Steelman Coverage](#steelman-coverage).

## Context

Post-`v3.8.0` (`commit 12fe109`) live dogfooding (`DF-11`) and an audited inspection of the neural embedding and toolchain layers uncovered five structural defects preventing operators from securely installing and verifying real `intfloat/multilingual-e5-small` weights:

1. **Unfulfilled CLI & Documentation Contract:** `crates/cortex-cli/src/cli.rs:134` and `docs/features-and-cli-guide.md:188` advertise `cortex toolchain install` for signed `multilingual-e5-small` weights, yet `ToolchainLockfile` (`crates/cortex-cli/src/toolchain.rs:259-264`) parses only `tools` (archive installs under `$CORTEX_HOME/toolchains/<name>/<ver>/`) and ignores `models`. Meanwhile, `scripts/cortex-toolchain-install.sh:65-73,89-96,117-118` added a partial `models` lookup expecting single per-platform archives under `$CORTEX_HOME/toolchains/`, whereas `crates/cortex-cli/src/neural_embed/artifacts.rs:122-130,219-227,362-369` expects 2–3 flat filename-keyed artifacts inside `$CORTEX_HOME/models/multilingual-e5-small/`.
2. **Cross-Repo Lockfile Poisoning (`dlopen` RCE) & Untrusted CWD Fallback:** `crates/cortex-cli/src/neural_embed/artifacts.rs:149` falls back to untrusted CWD `./toolchains.lock.json`. Equally dangerous, synchronizing a repository's `./toolchains.lock.json` into global `$CORTEX_HOME/toolchains.lock.json` (`grants/tiers.rs:18,49`) would allow a malicious cloned repository to inject an attacker-controlled SHA-256 digest and trigger arbitrary native code execution (`dlopen` RCE) via `ort::init_from(libonnxruntime.so)` on Linux GNU across every repository on the host.
3. **Silent `ORT_API_VERSION = 17` Bug & `1.20.1` ABI Mismatch:** Primary-source verification of `Cargo.lock:1496-1514`, `ort 2.0.0-rc.15`, and `ort-sys 2.0.0-rc.15` (`ort-sys/src/version.rs`, `ort/src/lib.rs:80,149-178`, `ort-sys/build/download/dist.tsv:1-21`) proved two compounding ABI defects:
   - `crates/cortex-cli/Cargo.toml:46-47` enables `default-features = false, features = ["ndarray", "load-dynamic"]` with **zero `api-*` feature**, silently compiling `ort-sys` with `ORT_API_VERSION = 17` (`MINOR_VERSION = 17`) instead of `ort 2.0.0-rc.15`'s native `api-31` (`1.31.0`), emitting compatibility warnings on `1.18+` and failing to enforce the intended minimum runtime ABI.
   - `scripts/build-linux-gnu-manylinux228.sh:13` hardcodes `ORT_VERSION="${ORT_VERSION:-1.20.1}"` (API 20), which fails closed (`LoadError::BadVersion: expected >= 1.31.x, got 1.20.1`) under native `api-31`.
4. **Unpinned Repository Lockfile & Defective Legacy Draft:** Repository `toolchains.lock.json:1-64` remains on `"schema_version": "3.3.0"` with no `models` block and placeholder `REPLACE_WITH_SHA256_*` digests for the four SCIP tools. Additionally, legacy Patch 4 (`target/plan/tier1-operator-patches.md:360-405`) contains four verified security/correctness defects: floating `/resolve/main/` HuggingFace URLs, AVX-512-only `onnx/model_qint8_avx512_vnni.onnx`, fused ORT-only `onnx/model_O4.onnx` for `tract-onnx`, and an un-qualified x64-only `libonnxruntime.so` `.tgz` entry whose sibling symlink `libonnxruntime.so -> libonnxruntime.so.<ver>` triggers `toolchain.rs:869-875` Tar-Slip denial (`EXIT 78`).
5. **Runtime, Doctor, Exit-Code, Template & CI Gaps:** `artifacts.rs:420-421` reads a flat `"libonnxruntime.so"` key and `artifacts.rs:445-488` omits `libonnxruntime.so` checks from `detect_expected_local_model_id` on Linux GNU; `commands/scip_eval.rs:217-220` does not map checksum/tamper failures to canonical `EXIT 74`/`78`; `cortex doctor` (`DOC-05`) lacks read-only model integrity verification; `harnesses/skills_templates.rs:128` misclassifies `toolchains.lock.json` and `profiles/**` as `TIER2_GRANTABLE` contradicting `grants/tiers.rs:39,49`; and `.github/workflows/cortex-ci.yml:265-322` runs `eval --embedder auto` without weights, silently falling back to `DeterministicEmbedder` without measuring `ADR-0006`'s `>= 0.992` real-weight parity.

## Decision

### 1. Single CLI Surface & Generic `<model_id>` Architecture (`AX-003`)

Extend the single existing **`cortex toolchain install <NAME>`** CLI surface (`crates/cortex-cli/src/cli/args_daemon.rs`, `crates/cortex-cli/src/commands/daemon.rs`) rather than adding a second top-level `cortex model install` command:

- **CLI Flags & Compatibility:**
  - `--lockfile <PATH>`: becomes `Option<PathBuf>`. When omitted, **model** installs resolve from the compile-time embedded trust root (`EMBEDDED_TOOLCHAINS_LOCK_JSON`), while **SCIP tool** installs preserve their existing `./toolchains.lock.json` default.
  - `--from-dir <DIR>`: `Option<PathBuf>` supporting offline / air-gapped multi-file model installation (reads required flat files from `<DIR>` via `O_NOFOLLOW` and verifies every 64-hex SHA-256 against the lockfile; mutually exclusive with `--archive`).
  - `--all`: preserves existing behavior iterating only `lock.tools` so unpinned SCIP placeholders never unexpectedly collide; adding explicit opt-in `--include-models` includes `lock.models`.
- **Modularity & Zero-Bloat Invariants:**
  - **0 new Cargo dependencies**, `#![forbid(unsafe_code)]` preserved across `cortex-core`, `cortex-admin`, and `cortex-cli`, and `CommandInitPolicy::StatelessZeroDb` (`cli.rs:154`) preserved (`0` `SqlitePool` opens, `0` tensor loads).
  - Deduplicate `crates/cortex-cli/src/toolchain.rs:20-221` (~200 LOC duplicate SHA-256 implementation) onto the `cortex_core::sha256_verify::{Sha256Hasher, sha256_file_hex_nofollow}` SSOT, shrinking `toolchain.rs` from `1339/1339` to `~1140` non-test LOC.
  - Isolate model installation logic in a new module **`crates/cortex-cli/src/model_install.rs`** (`<= 450` non-test LOC, exported via `crates/cortex-cli/src/lib.rs`).
  - Keep **`crates/cortex-cli/src/eval_cmd.rs` completely untouched** (`723/800` non-test LOC preserved cleanly for `06-ugate-v2` / `ADR-0008`).
- **Generic `<model_id>` & Target Triple Matrix:**
  - Look up `lock.models.get(model_id)` and install into `$CORTEX_HOME/models/<model_id>/`, serving `multilingual-e5-small` immediately and future models (such as the optional P2 NLI cross-encoder noted in `06-ugate-v2`) without schema or installer rewrites.
  - Dispatch explicitly on `(target_os, target_env, target_arch)` (avoiding `toolchain.rs:231-257`'s `gnu`/`musl`-blind `current_platform_key`):

| Target Triple `(os, env, arch)` | Required Lockfile Artifacts | Installed Filenames under `$CORTEX_HOME/models/<model_id>/` |
| :--- | :--- | :--- |
| `darwin-arm64`, `darwin-x86_64` | `model.safetensors`, `sentencepiece.bpe.model` | `model.safetensors`, `sentencepiece.bpe.model` |
| `linux-gnu-x86_64` | `model_qint8.onnx`, `sentencepiece.bpe.model`, `libonnxruntime.so:linux-gnu-x86_64` | `model_qint8.onnx`, `sentencepiece.bpe.model`, `libonnxruntime.so` |
| `linux-gnu-arm64` | `model_qint8.onnx`, `sentencepiece.bpe.model`, `libonnxruntime.so:linux-gnu-arm64` | `model_qint8.onnx`, `sentencepiece.bpe.model`, `libonnxruntime.so` |
| `linux-musl-x86_64`, `linux-musl-arm64` | `model_unfused_qint8.onnx`, `sentencepiece.bpe.model` | `model_unfused_qint8.onnx`, `sentencepiece.bpe.model` |

  - Per `artifacts.rs:44-50`, `neural_embed/mod.rs:84-98` (`XlmrConfig::multilingual_e5_small()`), and `sp_proto.rs:108-110`, `config.json` and `tokenizer.json` are neither required nor downloaded at runtime.

### 2. Embedded Lockfile Trust Root & Cross-Repo Poisoning Prevention

1. **Compile-Time Embedded Default Trust Root:** Define `pub const EMBEDDED_TOOLCHAINS_LOCK_JSON: &str = include_str!("../../../toolchains.lock.json");` inside `model_install.rs`. Invoking `cortex toolchain install multilingual-e5-small` without `--lockfile` works identically from any directory with zero CWD trust exposure.
2. **Per-Model Lockfile Isolation (Global Lockfile Immutability):** Every successful model install writes **only** per-model `0600` `$CORTEX_HOME/models/<model_id>/toolchains.lock.json` (scoped strictly to that model's pinned artifacts) and `0600` `$CORTEX_HOME/models/<model_id>/sha256.manifest`. The installer **MUST NEVER** create, overwrite, or synchronize global `$CORTEX_HOME/toolchains.lock.json`.
3. **Removal of Untrusted CWD Lockfile Fallback:** Delete `PathBuf::from("toolchains.lock.json")` from `crates/cortex-cli/src/neural_embed/artifacts.rs:149`. Canonical runtime lockfile resolution order becomes strictly:
   `opts.lockfile_path` -> `CORTEX_TOOLCHAINS_LOCKFILE` -> `<model_dir>/toolchains.lock.json` -> `<cortex_home>/toolchains.lock.json`.
4. **Human Operator & Subagent Boundaries:**
   - Guard the entry of `run_toolchain_cli` (`commands/daemon.rs:574-640`) with **`ensure_human_non_subagent_process("cortex toolchain install")`** — rejecting any process carrying `CORTEX_ORIGIN_TRACE_ID` or agent/subagent ancestry with `EXIT 78`.
   - Whenever a **model** install passes a custom `--lockfile <PATH>` overriding the embedded trust root (critical on Linux GNU where `libonnxruntime.so` is loaded via `dlopen`), mandate a physical `/dev/tty` 4-digit PIN via **`tty_challenge::verify_human_tty_presence_for_db`** (`tty_challenge.rs:118`; non-TTY fails closed with `EXIT 78`), leaving existing SCIP `--lockfile` tool tests unaffected.

### 3. Lockstep ORT ABI `("1.31.0", "api-31")` & Pinned `toolchains.lock.json` `v3.8.0` Schema

1. **Lockstep `("1.31.0", "api-31")` Alignment:**
   - **`crates/cortex-cli/Cargo.toml:47`:** Pin `"api-31"` explicitly:
     `ort = { version = "2.0.0-rc.15", default-features = false, features = ["ndarray", "load-dynamic", "api-31"], optional = true }`.
     This closes the silent `ORT_API_VERSION = 17` compilation bug, matches `ort 2.0.0-rc.15` / `ort-sys 2.0.0-rc.15`'s native `1.31.0` target (`Ordering::Equal`, zero runtime compat warnings), accepts future `1.31.z` patches silently and `1.32.x+` upgrades via `GetApi(31)`, and fails closed (`LoadError::BadVersion`) on stale `< 1.31` shared libraries. Because `ort_backend.rs:41-190` uses only base `api-17` symbols, stepping down to a lower lockstep pair `(1.<M>.<P>, api-<M>)` remains trivial if an operator's `glibc` check ever warrants it.
   - **`scripts/build-linux-gnu-manylinux228.sh:13`:** Bump `ORT_VERSION="${ORT_VERSION:-1.31.0}"` (from `1.20.1`). Prior to stamping `toolchains.lock.json`, the human operator MUST verify `objdump -T libonnxruntime.so | grep -E 'GLIBC_2\.(29|3[0-9]|4[0-9])'` returns empty output on both `linux-gnu-x86_64` and `linux-gnu-arm64` binaries (`manylinux_2_28` ceiling). *(If `1.31.1` is published on the chosen official channel, `1.31.1` carries identical `ORT_API_VERSION = 31` and Linux CPU runtime behavior.)*
2. **Arch-Qualified ORT Keys & Resilient Archive/Raw-Dylib Schema:**
   - Key Linux GNU ORT entries as `libonnxruntime.so:linux-gnu-x86_64` and `libonnxruntime.so:linux-gnu-arm64` in `toolchains.lock.json` (`"schema_version": "3.8.0"`). In `artifacts.rs:420-421`, check the arch-qualified key first and fall back to flat `"libonnxruntime.so"` only for backward compatibility with existing single-host/unit fixtures.
   - Support **optional** `archive_sha256` + `extract_member` on model artifacts so both compressed `.tgz` single-member regular-file extraction and direct raw `.so` downloads are supported without adding ZIP/NuGet crates:
     - **Primary URL source (if `github.com/microsoft/onnxruntime/releases` is reachable):** Official Microsoft GitHub Release `.tgz` (`onnxruntime-linux-{x64,aarch64}-1.31.0.tgz`) with `archive_sha256`, `extract_member: "onnxruntime-linux-{x64,aarch64}-1.31.0/lib/libonnxruntime.so.1.31.0"`, and extracted `.so` `sha256`.
     - **Canonical fallback (handling the Nov 2026 `github.com/microsoft/onnxruntime` 404 incident):** Human operator downloads the official Microsoft-signed NuGet package `Microsoft.ML.OnnxRuntime 1.31.0` (`api.nuget.org`), verifies the NuGet signature and `objdump -T` (`glibc <= 2.28`), extracts `runtimes/linux-{x64,arm64}/native/libonnxruntime.so`, and publishes them as immutable versioned release assets alongside the quantized ONNX weights on `https://github.com/cortex-os/cortex-os/releases/download/<IMMUTABLE_ASSET_TAG>/`, pinned by exact 64-hex `sha256`.
     - **Explicitly forbidden sources:** `cdn.pyke.io` (`dist.tsv` `.tar.lzma2` archives ship static `.a` libs, not `.so` dylibs), arbitrary third-party mirrors, and legacy Patch 4 (`tier1-operator-patches.md:360-405`).
3. **Immutable Weight Pinning & Preserved SCIP Placeholders (Zero Fabricated Hashes):**
   - Preserve the 4 SCIP tools' `REPLACE_WITH_SHA256_*` placeholders (`scip-typescript`, `scip-python`, `scip-go`, `rust-analyzer`) so existing fail-closed `EXIT 74` integration tests (`ep04:742-758`, `ep06:1223-1247`) stay green.
   - All HuggingFace weight URLs (`model.safetensors`, `sentencepiece.bpe.model`) MUST pin an immutable **40-character hex commit SHA** (`/resolve/<40_HEX_HF_COMMIT_SHA>/...`), never `/resolve/main/`.
   - Both quantized ONNX exports — portable `model_qint8.onnx` (opset-14, non-AVX-512) for `ort` and unfused `model_unfused_qint8.onnx` (opset 13–14, named inputs `input_ids`/`attention_mask`/`token_type_ids`) for `tract-onnx 0.21.10` — MUST pass **`>= 0.992` pairwise cosine similarity** vs macOS `candle-core` (`ADR-0006`) on the bilingual EN+TR corpus before their 64-hex SHA-256 digests and immutable release URLs are stamped into Tier-1 `toolchains.lock.json`. No SHA-256 digest or commit SHA is fabricated in this ADR; all live hashes are computed and stamped by the human operator via verified artifacts prior to release.

### 4. Hardened Transport, Atomic Staging, Runtime/`DOC-05`, Exit Codes & Single-SSOT Hygiene

1. **Hardened Transport (`pub(crate) fetch_artifact_to_temp` in `toolchain.rs`):**
   - Replace hardcoded `/usr/bin/curl` with portable `PATH` `curl` discovery + `/usr/bin/curl` fallback (resolving Alpine/musl containers lacking `/usr/bin/curl`, returning a clear `SandboxUnavailable` error if absent).
   - Enforce `--fail --silent --show-error --location --proto =https --proto-redir =https --tlsv1.3 --connect-timeout 30 --max-time 600 --max-filesize <cap>` (`512 MiB` weights, `16 MiB` SentencePiece, `128 MiB` ORT archive).
   - Support local `file://` (`O_NOFOLLOW` regular file) and `--from-dir <DIR>` (`O_NOFOLLOW`, zero network).
2. **Safe Single-Member `.tgz` Extraction & Atomic Staging (`model_install.rs`):**
   - Verify `.tgz` `archive_sha256` fail-closed (`EXIT 74`); inspect `tar -tvzf` to confirm the exact `extract_member` is a regular file (`-`) with zero path traversal (`..`, absolute, `\`, `\0`) and zero link/device type; extract solely that member via `tar -xOzf` into an `O_NOFOLLOW` `0600` temp file (bounded by `max_bytes`, ignoring sibling symlinks without weakening Tar-Slip); re-verify the extracted `.so` `sha256` using constant-time equality (`EXIT 74`).
   - Run `cortex_core::fs_safe::verify_no_symlink_chain_full` on `$CORTEX_HOME` and `$CORTEX_HOME/models`; stage inside a fresh `0700` `.stage-<model_id>-<nonce>` directory guarded by an RAII `Drop` cleaner; write `0600` artifacts + `sha256.manifest` + model-scoped `toolchains.lock.json`; atomically `rename` into `$CORTEX_HOME/models/<model_id>/` using a reversible `.old-<nonce>` swap backup.
3. **Runtime Verification, Actionable Errors & Canonical Exit Codes:**
   - Harden `neural_embed/artifacts.rs:158-303` with `verify_no_symlink_chain_full`, EUID ownership, and `0700` dir / `0600` file permission checks on `$CORTEX_HOME`, `$CORTEX_HOME/models`, `<model_dir>`, and all lockfile/weight files (`POLICY_TAMPER_DETECTED`).
   - Update `detect_expected_local_model_id` (`artifacts.rs:445-488`) on Linux GNU to verify regular-file presence of `libonnxruntime.so` alongside `model_qint8.onnx` and `sentencepiece.bpe.model`.
   - Emit actionable missing-weight guidance in `neural_embed/mod.rs:455-461`: `Run: cortex toolchain install multilingual-e5-small (or for air-gapped hosts: cortex toolchain install multilingual-e5-small --from-dir <DIR>)`.
   - Map `CORTEX_ERR_CHECKSUM_MISMATCH` -> **`EXIT 74`** (`CanonicalExitCode::ChecksumMismatch`), `POLICY_TAMPER_DETECTED` -> **`EXIT 78`** (`CanonicalExitCode::PolicyTamperDetected`), and other usage/missing errors -> `EXIT 64` in `commands/scip_eval.rs:217-220` (without editing `eval_cmd.rs`).
4. **Read-Only `cortex doctor` `DOC-05` (`doctor/storage_checks.rs:129-159`):**
   - Strictly read-only, `StatelessZeroDb` (`0` file mutations, `0` SQLite opens, `0` tensor loads).
   - If `$CORTEX_HOME/models/` is absent or empty, report `models=absent (deterministic fallback)` and return **`EXIT 0`** (preserving offline-first defaults).
   - When present, iterate every `<model_id>` directory: verify `verify_no_symlink_chain_full`, `0700`/`0600` permissions, EUID ownership, and zero unlisted extra files (**`EXIT 78`** on tamper/unlisted); verify `<model_dir>/sha256.manifest` and `<model_dir>/toolchains.lock.json` SHA-256 pins against disk artifacts (**`EXIT 74`** on missing/placeholder/mismatch).
5. **Single-SSOT Hygiene & Offline-First CI:**
   - Remove the broken `models` archive branch in `scripts/cortex-toolchain-install.sh:65-73` (or delegate directly to `exec cortex toolchain install "$TOOL_NAME" --lockfile "$LOCK_FILE"`) so Rust `cortex toolchain install` is the sole SSOT for models while keeping SCIP bash tests intact.
   - Align `harnesses/skills_templates.rs:128` with `grants/tiers.rs:39,49` by moving `toolchains.lock.json` and `profiles/**` from `TIER2_GRANTABLE` to `TIER1_CORTEX_INVARIANT`, and record the verbatim `v3.8.0` template digests in `HISTORICAL_V380_HASHES` (`upgrade/historical_hashes.rs` + `upgrade/catalog.rs`) so `v3.8.0 -> v3.8.1` upgrades pass `SAFE_TEMPLATE_UPDATE` / `DOC-10`.
   - Keep default PR/fork CI in `.github/workflows/cortex-ci.yml:265-322` 100% offline (`--embedder auto` + `--no-default-features` slim check), adding an opt-in (`workflow_dispatch` `run_neural_parity`) / release-branch cached step running `cortex toolchain install multilingual-e5-small` -> `cortex doctor --json` -> `cortex eval --embedder neural --json` across all three targets to enforce `>= 0.992` parity.

## Alternatives Considered

1. **Adding a separate `cortex model install` top-level command:** Rejected (`AX-003`) — fragments the CLI surface already documented in `cli.rs:134`, `docs/features-and-cli-guide.md:188`, `ADR-0006` `StatelessZeroDb` table, and `governance_bypass.rs:26`, introducing duplicate policy and maintenance drift.
2. **Synchronizing repo `./toolchains.lock.json` into global `$CORTEX_HOME/toolchains.lock.json`:** Rejected (Critical security risk) — turns any untrusted cloned repository into a cross-repo `libonnxruntime.so` `dlopen` RCE vector against all repositories on the machine. Per-model `<model_dir>/toolchains.lock.json` paired with the compile-time embedded trust root eliminates this blast radius entirely.
3. **Keeping silent `ORT_API_VERSION = 17` or staying on `ORT_VERSION=1.20.1`:** Rejected — omitting `api-*` silently mismatches `ort 2.0.0-rc.15`'s native `1.31.0` contract, emits runtime compatibility warnings, fails to block stale `< 1.31` shared libraries, and leaves `build-linux-gnu-manylinux228.sh:13` (`1.20.1`) out of lockstep with the resolved crate ABI.
4. **Copying legacy Patch 4 (`target/plan/tier1-operator-patches.md:360-405`) or fetching from `cdn.pyke.io` / third-party mirrors:** Rejected — Patch 4 has 4 verified defects (floating `/resolve/main/` URLs, AVX-512-only ONNX, fused `O4` ONNX incompatible with `tract-onnx`, and flat x64-only `.tgz` symlink collision); `cdn.pyke.io` (`dist.tsv`) distributes static `.a` libs incompatible with `load-dynamic`; and third-party mirrors violate provenance.
5. **Requiring live network model downloads during default PR/fork CI:** Rejected (`AX-002`) — breaks offline-first builds, introduces external flakiness for OSS forks, and is cleanly avoided by keeping PR CI offline (`--embedder auto`) while gating live neural parity behind opt-in `workflow_dispatch` / release-branch cached runs.

## Steelman Coverage

Every blind spot returned by live `cortex_steelman_challenge` (`one_way_door`, `active_pack_ids: ["finops-llm"]`, `relevant_axioms: [AX-001, AX-002, AX-003]`, `prior_failures: [DEC-49AF277CBD37]`, `active_decisions: [ADR-0006]`) and the v3.8.1 implementation plan is explicitly mitigated:

| Blind Spot | Architectural Answer |
| :--- | :--- |
| **`[Core 1 — AX-001]` Irreversibility, partial network/storage failure & retry storms (rollback without corruption or schema lock-in)** | Downloads enforce bounded `curl` limits (`--connect-timeout 30 --max-time 600 --max-filesize <cap>`) with zero unbounded retry loops. Every install stages into a fresh `0700` `.stage-<model_id>-<nonce>` directory protected by an RAII `Drop` cleaner; any download, extraction, or SHA-256 error (`EXIT 74`) leaves zero partial state. Atomic `rename` swap via `.old-<nonce>` preserves the prior healthy installation if the swap fails. `CORTEX_SCHEMA_VERSION = "3.4.0-FINAL"` (`user_version = 4`) is unchanged, and removing `$CORTEX_HOME/models/<model_id>/` cleanly reverts runtime embedding to `DeterministicEmbedder` (`ADR-0006`) with zero DB corruption. |
| **`[Core 2 — Guardian Watch: Multi-Tenant Privacy & Crypto Lifecycle]` Cross-repo lockfile poisoning (`dlopen` RCE), CWD hijacking, symlink/Tar-Slip, subagent boundary & `local_only` isolation** | Default trust root is compile-time embedded (`include_str!("../../../toolchains.lock.json")`); global `$CORTEX_HOME/toolchains.lock.json` is never written or synced; untrusted CWD `./toolchains.lock.json` (`artifacts.rs:149`) is deleted. Every install writes only per-model `0600` `<model_dir>/toolchains.lock.json` + `sha256.manifest`. Full-chain `verify_no_symlink_chain_full` + `O_NOFOLLOW` + EUID + `0700`/`0600` checks run at install, runtime load, and `DOC-05`. ORT `.tgz` extraction verifies `archive_sha256`, confirms the single `extract_member` is a traversal-free regular file via `tar -tvzf`, extracts via `tar -xOzf`, and re-verifies extracted `.so` `sha256`. `run_toolchain_cli` blocks agents/subagents (`ensure_human_non_subagent_process`, `EXIT 78`) and enforces a physical `/dev/tty` 4-digit PIN (`tty_challenge.rs:118`) on custom `--lockfile` model overrides. Zero `local_only` data is ever read or transmitted. |
| **`[Core 3 — AX-003 & DEC-49AF277CBD37]` Premature abstraction, operational economics & latency/RSS discipline** | Zero new top-level CLI subcommands, zero new Cargo crates, ~200 LOC duplicate SHA-256 removed from `toolchain.rs` onto `cortex_core::sha256_verify`, broken bash `models` copy eliminated from `scripts/cortex-toolchain-install.sh`, and `eval_cmd.rs` (`723/800`) left untouched. Generic `<model_id>` lookup (`lock.models.get(id)`) is directly justified by `multilingual-e5-small` across 3 production target triples (`darwin`, `linux-gnu`, `linux-musl`) plus the planned optional P2 NLI cross-encoder in `06-ugate-v2`. Both `cortex toolchain install` and `cortex doctor` (`DOC-05`) remain strictly `StatelessZeroDb` (`0` DB opens, `0` tensor loads, `< 15 ms` hooks unaffected). |
| **`[finops-llm #1]` `MAX_ACTIVE_PACKS <= 2` and `max_retries = 2` worst-case token multiplier** | Model installation and `DOC-05` verification are strictly local/offline operator CLI workflows (`StatelessZeroDb`) making **0 LLM calls**, **0 prompt-pack expansions**, and **0 LLM retries**. `MAX_ACTIVE_PACKS = 2` and `max_retries = 2` remain unchanged with a 0x token multiplier impact. |
| **`[finops-llm #2]` Fail-closed `cloud_llm` egress / unverified env vars leaking `local_only` context** | The installer only downloads public, pinned weight/runtime URLs over strict TLS 1.3 (`--proto =https --proto-redir =https --tlsv1.3`) — or performs zero network I/O under `--from-dir` / `file://` — and never reads SQLite, workspace source files, or `local_only` records. Runtime `CORTEX_TOOLCHAINS_LOCKFILE` and `egress_mode` enforcement remain fail-closed (`H7`, `H9`, `ADR-0006`). |
| **`[finops-llm #3]` Billing/metering idempotency under network timeouts** | Zero metered cloud or LLM API calls exist in this workflow. Network fetches are idempotent staged writes bounded by `--connect-timeout 30 --max-time 600 --max-filesize <cap>`, RAII `.stage-<model_id>-<nonce>` cleanup, and atomic `rename` swap, so timeout retries cannot corrupt state or amplify billing. |
| **`[Plan §3 Faz 0]` ORT ABI mismatch (`1.31.0`/`api-31` vs `1.20.1` vs silent `api-17`), multi-arch `libonnxruntime.so` collision & `.tgz` symlink** | Explicitly locks `Cargo.toml:47` to `"api-31"`, `build-linux-gnu-manylinux228.sh:13` to `1.31.0` (verified `glibc <= 2.28` before stamp), and arch-qualified keys `libonnxruntime.so:linux-gnu-{x86_64,arm64}`. Single-member regular extraction safely skips sibling `.tgz` symlinks without weakening Tar-Slip, and optional `archive_sha256`/`extract_member` accommodates both Microsoft GitHub `.tgz` releases and official Microsoft-signed NuGet-derived `.so` assets mirrored under immutable release tags. |
| **`[Plan §3 Faz 0]` Offline-first, air-gapped `--from-dir`, PR CI offline guarantee & rejection of legacy Patch 4** | Air-gapped hosts install deterministically via `--from-dir <DIR>` or `file://` with full SHA-256 verification and zero network access; `DOC-05` returns `EXIT 0` (`models=absent`) when weights are absent; default PR/fork CI stays 100% offline (`--embedder auto`); and all 4 defects of legacy Patch 4 (floating `/resolve/main/`, AVX-512 ONNX, fused `O4` ONNX, flat x64-only `.tgz`) are explicitly banned. |

## Consequences

- **One-way-door security & schema commitments:** The compile-time embedded default trust root, per-model `<model_dir>/toolchains.lock.json` isolation (global `$CORTEX_HOME/toolchains.lock.json` immutability), removal of CWD `./toolchains.lock.json`, subagent `EXIT 78` + `/dev/tty` PIN custom-lockfile gate, lockstep `("1.31.0", "api-31")` ORT ABI contract, and arch-qualified `toolchains.lock.json` `v3.8.0` schema are durable commitments for `v3.8.1+`.
- **Clean handoff to `v3.9.0` / `ADR-0008` (`06-ugate-v2`):** Leaving `eval_cmd.rs` (`723/800`) untouched, keeping `CORTEX_SCHEMA_VERSION = "3.4.0-FINAL"`, preserving PATCH SemVer (`v3.8.1`), and shipping a working `cortex toolchain install multilingual-e5-small` + `cortex eval --embedder neural` unblocks real neural calibration in `06-ugate-v2` with zero conflict.
- **Tier-1 operator boundary (`ADR-0002`):** Updates to Tier-1 protected files (`toolchains.lock.json` with live operator-verified 40-hex HF commit SHA and 64-hex SHA-256 digests, `scripts/cortex-toolchain-install.sh`, `scripts/build-linux-gnu-manylinux228.sh`, `.github/workflows/cortex-ci.yml`, and upgraded `.agents/**` templates) are delivered as reviewed operator patches and applied/stamped by the human operator in `/dev/tty` (with `--policy-approved` in CI).

## Human Sealing

Note: `_genesis/maintainers.toml` is not present in this repository, so interactive `/dev/tty` sealing requires no `--signer` / `--sign-key` flags:

```sh
git add docs/adr/ADR-0007-pinned-model-installer-and-lockfile-trust-root.md && cortex adr stamp --staged
git add docs/adr/ADR-0007-pinned-model-installer-and-lockfile-trust-root.md && git commit -m 'docs(adr): seal ADR-0007 pinned model installer and lockfile trust root'
```
