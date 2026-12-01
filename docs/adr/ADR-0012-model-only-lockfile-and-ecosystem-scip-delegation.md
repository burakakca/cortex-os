---
uid: ADR-0012
title: "Model-only toolchains.lock.json, ecosystem SCIP indexer delegation, and hardened OS sandbox contracts"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-01
review_horizon_days: 180
path_globs:
  - toolchains.lock.json
  - crates/cortex-cli/src/toolchain.rs
  - crates/cortex-cli/src/model_install.rs
  - crates/cortex-cli/src/commands/daemon.rs
  - crates/cortex-cli/src/cli/args_daemon.rs
  - "crates/cortex-cli/src/scip_runner/**"
  - crates/cortex-cli/src/doctor/storage_checks.rs
  - crates/cortex-cli/src/upgrade/historical_hashes.rs
  - crates/cortex-cli/src/upgrade/catalog.rs
  - profiles/scip-macos-seatbelt.sb
  - scripts/cortex-scip-linux-sandbox.sh
  - scripts/cortex-toolchain-install.sh
risk_tags:
  - security
  - supply_chain
  - sandbox
  - governance
  - one_way_door
cortex_stamp: e2224c11b0954b62f8eec4f7931894332d10716aeaff8b83ed71952e34ba9105
stamped_blake3: e2224c11b0954b62f8eec4f7931894332d10716aeaff8b83ed71952e34ba9105
stamped_at: 2026-12-01T15:14:24.080760000Z
cortex_bound_blake3: 8f5bb5f00c3a7e65c5c30aaef932fbade2f9e5a0ff90a0a7e1e42f4edc912117
---

# ADR-0012: Model-Only `toolchains.lock.json`, Ecosystem SCIP Indexer Delegation & Hardened OS Sandbox Contracts

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` supply-chain and SCIP sandbox contract (`0` SQLite migrations — `CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5` unchanged; `0` `policy.lock.json` schema changes): (1) narrowing `toolchains.lock.json` and `cortex toolchain install` strictly to pinned neural model artifacts; (2) retiring `scripts/cortex-toolchain-install.sh` while permanently reserving its filename in Tier-1 deny-lists; (3) delegating SCIP language indexers (`rust-analyzer`, `scip-typescript`, `scip-python`, `scip-go`) to ecosystem-managed host binaries inside hardened macOS Seatbelt and Linux Bubblewrap sandboxes; and (4) aligning read-only `DOC-05` diagnostics and `cortex upgrade` historical template hashes. Reversible operational refinements (such as daemon startup socket poll timeouts) stay **outside** `ADR-0012` as `two_way_door` changes. Sealed `ADR-0001`..`ADR-0011` stay strictly byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `security-stride` + `finops-llm` active, anchored to `AX-001`, `AX-002`, `AX-003`, `ADR-0010`, `DEC-49AF277CBD37`); every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

`ADR-0007` established the compile-time embedded `toolchains.lock.json` trust root and Rust-native `model_install` for `multilingual-e5-small`, while temporarily retaining four unpinned SCIP `tools` entries (`scip-typescript`, `scip-python`, `scip-go`, `rust-analyzer`) and the legacy `scripts/cortex-toolchain-install.sh` wrapper. Live operation exposed four structural defects in maintaining a bespoke SCIP binary installer inside CORTEX-OS:

1. **Unpinned Dead Code & False CLI Surface:** All four SCIP `tools` entries in `toolchains.lock.json` remain unpinned placeholders (`REPLACE_WITH_SHA256_*`), yet over 900 LOC of archive/checksum SCIP installation machinery in `toolchain.rs`, `commands/daemon.rs`, and `scripts/cortex-toolchain-install.sh` remain maintained solely to fail closed (`EXIT 74`) on placeholder digests.
2. **Ecosystem Package Manager Ownership:** Developers install and version language indexers via native toolchain managers (`rustup`, `npm`, `pipx`, `go install`) matching their project's compiler/runtime ABI; mirroring four fast-moving language ecosystems inside CORTEX-OS lockfiles adds supply-chain churn with zero benefit over native managers.
3. **Sandbox Path Gaps & Host `PATH` Exposure:** Removing `$CORTEX_HOME/toolchains` from the SCIP sandbox path without sanitizing macOS Seatbelt `PATH` or mounting ecosystem binary/cache directories cleanly inside Seatbelt and Bubblewrap exposes workspace-relative `PATH` hijacking on macOS and runtime failures (`GOCACHE`, `/usr/local/go/bin`, `$HOME/go/bin`, `$HOME/.local/bin`, `--tmpfs /home` mount shadowing) on both platforms.
4. **Model Directory Isolation & Diagnostic Clarity:** Mixing legacy `PreadTableEmbedder` files into `$CORTEX_HOME/models/multilingual-e5-small/` collides with neural artifact discovery and `DOC-05` unlisted-file tamper checks (`EXIT 78`). Meanwhile `DOC-05` reports stale `verified_toolchains` state instead of `lockfile_models` and project-matched `scip_indexer` availability.

## Decision

### 1. Model-Only `toolchains.lock.json` & `cortex toolchain install` Contract

- **Model-Only Lockfile Schema:** Remove `install_root` and the top-level `tools` block from `toolchains.lock.json`, leaving `schema_version` and `models` as the sole schema contract. Retain all platform artifact rows under `models.multilingual-e5-small` (pinned 64-hex macOS artifacts plus Linux `model_qint8.onnx`, `model_unfused_qint8.onnx`, and arch-qualified `libonnxruntime.so:linux-gnu-{x86_64,arm64}` entries). Any unpinned Linux entries remain explicit `REPLACE_WITH_*` placeholders until immutable public release assets pass triple-target cosine parity (`>= 0.992`), preserving fail-closed `EXIT 74` (`CORTEX_ERR_CHECKSUM_MISMATCH`) rather than degrading to `EXIT 64`.
- **Single Model-Focused CLI Surface (`StatelessZeroDb`):**
  - `cortex toolchain install <MODEL_ID>` installs pinned model artifacts from the compile-time embedded trust root (or `/dev/tty` PIN-gated `--lockfile` / offline `--from-dir`).
  - `cortex toolchain install --all` installs all model IDs declared in the active lockfile (retaining `--include-models` as a hidden backward-compatible no-op alias).
  - Passing a known SCIP indexer binary name (`rust-analyzer`, `scip-typescript`, `scip-python`, `scip-go`) or legacy `--archive` fails cleanly with **`EXIT 64`** and a single-line ecosystem installation hint (keeping `--archive` hidden with `from_dir` conflict enforcement for CLI compatibility).
  - Subagent quarantine (`ensure_human_non_subagent_process`, `EXIT 78`) and `/dev/tty` 4-digit PIN gating on custom `--lockfile` remain strictly unchanged.
- **Legacy `scripts/cortex-toolchain-install.sh` Retirement & Permanent Tier-1 Reservation:** Delete `scripts/cortex-toolchain-install.sh` from the repository, while **keeping `"cortex-toolchain-install.sh"` permanently reserved** in `cortex-core::grants::tiers` (`TIER1_FILENAMES`, `TIER1_EXACT_WS_PATHS`) and all defense-in-depth deny-lists so agents can never recreate the deleted script and `ADR-0010` exact-count invariants remain unbroken.
- **Strict Separation of `PreadTableEmbedder` from `$CORTEX_HOME/models/<model_id>/`:** Keep `PreadTableEmbedder` weights strictly out of `$CORTEX_HOME/models/multilingual-e5-small/` (continuing to resolve only via `CORTEX_EMBED_WEIGHTS_PATH` or legacy read-only `$CORTEX_HOME/toolchains/multilingual-e5-small/`) so `discover_neural_artifacts` and `DOC-05` strict unlisted-file tamper detection (`EXIT 78`) never collide.

### 2. Ecosystem SCIP Indexer Delegation & Hardened OS Sandbox Contracts

- **Ecosystem Delegation & Actionable Missing-Indexer Diagnostics:** Retain the four canonical project markers (`Cargo.toml` -> `rust-analyzer`, `tsconfig.json` -> `scip-typescript`, `pyproject.toml` -> `scip-python`, `go.mod` -> `scip-go`). Remove `$CORTEX_HOME/toolchains` `PATH` injection (`build_toolchains_path`) and attach a single-line ecosystem install hint whenever a default (non-custom) sandboxed SCIP invocation exits with code `127` on either macOS or Linux.
- **macOS Seatbelt Hardening (`profiles/scip-macos-seatbelt.sb` & `scip_runner/exec.rs`):**
  - **Mandatory `PATH` Sanitization:** Before spawning `sandbox-exec` with `current_dir(canon_worktree)`, strip empty segments, relative entries (`.`, `./node_modules/.bin`), and any directory residing inside `canon_workspace` or `canon_worktree` from `PATH`, preventing untrusted repositories from hijacking host SCIP binaries to poison `index.scip` or persistent `SCIP_TARGET_DIR`.
  - **Writable Go Build Cache Isolation:** Set `GOCACHE` inside the ephemeral sandbox temp directory (`$SCIP_TMP_DIR/go-build`) so `scip-go` executes cleanly under `(deny default)`.
  - **Read-Only Ecosystem Prefixes:** Remove `.cortex/toolchains` / `$CORTEX_HOME/toolchains` read-only allows; permit read-only execution/reads from standard ecosystem prefixes (`~/go/bin`, `~/Library/pnpm`, `~/.npm-global`, `~/.local/bin`, `~/.local/share/pipx`, `~/.volta`, `~/.fnm`) while keeping all secret paths (`~/.ssh`, `~/.aws`, `~/.cortex`, `~/.gemini`, `.env*`) strictly denied.
- **Linux Bubblewrap Hardening (`scripts/cortex-scip-linux-sandbox.sh`):**
  - Remove `TOOLCHAINS_RO` and `/opt/cortex-toolchains`.
  - After `--tmpfs /home`, mount verified non-symlink (`[ -d ... ] && [ ! -L ... ]`) host directories strictly into isolated `/opt/cortex-*` targets (`$HOME/go/bin` -> `/opt/cortex-go-bin`, `$HOME/.local/bin` -> `/opt/cortex-local-bin`, `$HOME/go/pkg` -> `/opt/cortex-gomodcache` with `GOMODCACHE=/opt/cortex-gomodcache`), prepend `/opt/cortex-go-bin`, `/opt/cortex-local-bin`, and `/usr/local/go/bin` (when present) to `SAFE_SANDBOX_PATH`, and set `GOCACHE=/tmp/go-build` inside the private tmpfs. Retain `CORTEX_SCIP_IMAGE` container fallback for Linux indexers whose relative-symlink layouts live outside system prefixes.
  - Maintain strict byte-for-byte parity between `scip_runner/embedded_profiles.rs` and on-disk Tier-1 sandbox profiles.

### 3. Read-Only `DOC-05` Diagnostics & Non-Destructive `cortex upgrade` Continuity

- **`DOC-05` Read-Only Contract (`StatelessZeroDb`):** Remove legacy `verified_toolchains` directory scanning; validate workspace `toolchains.lock.json` (when present) via `load_model_lockfile_nofollow` (`lockfile_models=<N>`, symlink -> `EXIT 78`, malformed JSON -> `EXIT 64`), report project-matched `scip_indexer=<bin>:present|absent (install: <hint>)|none` using sanitized absolute `PATH` lookup (always `EXIT 0`), and preserve `verify_installed_models_dir` (`verified_models`, `EXIT 74`/`78`) and `CORTEX_EMBEDDER` telemetry unchanged.
- **Zero-Conflict Template Upgrade Continuity (`ADR-0001`):** Snapshot verbatim prior-release SHA-256 hashes for both SCIP sandbox templates (`profiles/scip-macos-seatbelt.sb`, `scripts/cortex-scip-linux-sandbox.sh`) and `.agents/plugins/cortex-os/plugin.json` into `upgrade/historical_hashes.rs` and `upgrade/catalog.rs` so existing workspaces upgrade cleanly with `SAFE_TEMPLATE_UPDATE` (`0 CONFLICT_NEEDS_MERGE`).

## Relationship to Prior ADRs / Amended Clauses

Narrow amendment only: YAML `supersedes` is omitted and sealed `ADR-0001`..`ADR-0011` stay strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0007`** (§1, §3.3, §4.5) | Retires SCIP `tools` & `install_root` from `toolchains.lock.json`, changes `cortex toolchain install --all` to install lockfile models (SCIP names / `--archive` -> `EXIT 64` + ecosystem hint; hidden `--include-models` alias), deletes `scripts/cortex-toolchain-install.sh`, and updates `DOC-05` from `verified_toolchains` to `lockfile_models` + `scip_indexer`. | Compile-time embedded `toolchains.lock.json` trust root, per-model `<model_dir>/toolchains.lock.json` isolation, CWD lockfile removal, subagent `EXIT 78`, `/dev/tty` 4-digit PIN on custom `--lockfile`, lockstep ORT `("1.31.0", "api-31")` ABI, hardened TLS 1.3 & `--from-dir` staging, `>= 0.992` parity floor, `EXIT 74`/`78` mapping. |
| **`ADR-0010`** (§1) | Deletes `scripts/cortex-toolchain-install.sh` on disk while **keeping** `"cortex-toolchain-install.sh"` permanently reserved in `TIER1_FILENAMES` / `TIER1_EXACT_WS_PATHS`. | All `23` `TIER1_FILENAMES`, `6` `TIER1_EXACT_WS_PATHS`, Protected-Ancestor Guard, zero generic-dir locks, 6-harness `Stop` & `<= 2400 B` templates. |
| **`ADR-0001`** (§2) | Adds prior-release verbatim sandbox & plugin manifest hashes to `upgrade/historical_hashes.rs` / `upgrade/catalog.rs`. | Non-destructive `cortex upgrade`, backup/rollback journal, `DOC-10` / `DOC-11`. |

## Alternatives Considered

1. **Pinning and mirroring all four SCIP indexers inside `toolchains.lock.json`:** Rejected (`AX-003`) — forces CORTEX-OS to track four independent language release cadences and ABI matrices (Rust, Node, Python, Go) while duplicating native package managers developers already run.
2. **Omitting unpinned Linux model rows from `toolchains.lock.json` while public Linux release assets are deferred:** Rejected — degrades Linux `cortex toolchain install` from `EXIT 74` (`ChecksumMismatch`) to `EXIT 64` (`InvalidUsage`) and drops the documented multi-arch schema contract.
3. **Moving `PreadTableEmbedder` files into `$CORTEX_HOME/models/multilingual-e5-small/`:** Rejected — fails closed in `discover_neural_artifacts` (incomplete neural weights when `tokenizer.model` is present without `.safetensors`/`.onnx`) and triggers `DOC-05` `EXIT 78` (`unlisted file`).
4. **Removing `"cortex-toolchain-install.sh"` from `TIER1_FILENAMES`:** Rejected — weakens defense-in-depth against script recreation and ripples unnecessarily across `ADR-0010` enforcement surfaces.

## Steelman Coverage

Counter-thesis (`AX-001`, `ADR-0010`, `DEC-49AF277CBD37`) and all nine blind spots (`cortex_steelman_challenge`, `one_way_door`, `security-stride` + `finops-llm` active):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` `AX-001`, `ADR-0010`, `DEC-49AF277CBD37`** | Keeping dead SCIP installer code fails `AX-003`; retiring it shrinks `toolchain.rs` below soft modularity bounds with `0` DB migrations while leaving `ADR-0010`'s `23` `TIER1_FILENAMES` / `6` `TIER1_EXACT_WS_PATHS` untouched and keeping reversible `two_way_door` socket-timeout tuning outside `ADR-0012` (zero umbrella drift). |
| **`[1: Irreversibility & Failure Blast Radius]` (`AX-001`)** | `0` SQLite schema changes (`3.5.0-FINAL`, `user_version = 5`), `0` `policy.lock.json` changes, `0` new dependencies; hidden `--include-models` & `--archive` flags preserve CLI parser compatibility; prior sandbox/plugin hashes allow clean `cortex upgrade` rollback; retaining Linux `REPLACE_WITH_*` rows preserves fail-closed `EXIT 74` until public Linux release assets exist. |
| **`[2: Security, Multi-Tenant & Compliance]` (`STRICT` + `ADR-0010`)** | macOS Seatbelt `PATH` sanitization strips relative and workspace/worktree segments before `sandbox-exec`, blocking repo-local binary hijacking; Linux `bwrap` mounts only verified non-symlink dirs (`! -L`) into `/opt/cortex-*` after `--tmpfs /home` under `--unshare-net`; `GOCACHE` stays confined to ephemeral temp dirs; `cortex-toolchain-install.sh` remains permanently Tier-1 reserved; zero `local_only` data is read or transmitted. |
| **`[3: Premature Abstraction & Economics]` (`AX-003` + `DEC-49AF277CBD37`)** | Net deletion of ~1,200 LOC of dead SCIP installer code and a broken bash wrapper, backed by four real ecosystem indexers (`rust-analyzer`, `scip-typescript`, `scip-python`, `scip-go`); `toolchain.rs` exits `LEGACY_BASELINES`; both `cortex toolchain install` and `DOC-05` remain strictly `StatelessZeroDb` (`0` DB opens, `0` tensor loads, `< 15 ms` hooks unaffected). |
| **`[security-stride #1]` BOLA / verified `tenant_id`** | Zero changes to workspace namespace (`ws:<blake3>`) isolation, UDS peer ancestry, or session-claim auth; SCIP execution stays confined to its isolated per-workspace worktree and cache. |
| **`[security-stride #2]` Symlink resolution & `O_NOFOLLOW`** | Model lockfile reads (`load_model_lockfile_nofollow`), `DOC-05`, and model staging enforce `verify_no_symlink_chain_full` + `O_NOFOLLOW`; Linux `bwrap` explicitly checks `[ ! -L ... ]` before `--ro-bind`ing host binary/cache directories; macOS Seatbelt `PATH` sanitization rejects relative and in-workspace paths. |
| **`[security-stride #3]` Zero dynamic SQL** | `0` SQL queries added or modified (`StatelessZeroDb` across `toolchain install` and `DOC-05`). |
| **`[finops-llm #1]` `MAX_ACTIVE_PACKS <= 2` & `max_retries = 2`** | Strictly local operator CLI and OS sandbox contracts with `0` LLM calls, `0` prompt-pack expansions, and `0` LLM retries (`0x` token multiplier). |
| **`[finops-llm #2]` Fail-closed `cloud_llm` egress / unverified env vars** | SCIP sandboxes run strictly offline (`--unshare-net` on Linux, `(deny network*)` on macOS) and never read `local_only` records; model installs honor strict TLS 1.3 or offline `--from-dir` with fail-closed SHA-256 verification. |
| **`[finops-llm #3]` Billing/metering idempotency under network timeouts** | Zero metered cloud/LLM API calls; model downloads remain bounded by `curl` timeouts/caps with RAII `.stage-*` cleanup and atomic swap (`ADR-0007`). |

## Consequences

- **One-way-door commitments:** `toolchains.lock.json` is permanently model-only (`tools` and `install_root` retired); SCIP indexers are ecosystem-managed on sanitized host `PATH` inside hardened macOS Seatbelt and Linux Bubblewrap sandboxes; `scripts/cortex-toolchain-install.sh` is deleted on disk while permanently reserved in Tier-1 deny-lists; `PreadTableEmbedder` stays outside `$CORTEX_HOME/models/<model_id>/`; and `DOC-05` reports `lockfile_models` + `scip_indexer` (`EXIT 0`) alongside `verified_models`.
- **Clean deferred handoff for Linux release pins:** Keeping the four Linux model `REPLACE_WITH_*` entries preserves `ADR-0007` fail-closed `EXIT 74` semantics while the repository is private; once immutable public release assets pass `>= 0.992` parity across all three targets, replacing those four entries and enabling tag-triggered three-target CI requires zero further CLI or architectural changes.
