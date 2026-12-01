# Changelog

All notable changes in this project are documented in accordance with [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html). For architectural details on the 4-layer release pipeline, see [Versioning and Release Engineering](docs/versioning-and-release-architecture.md).

## Two-Axis Single Source of Truth (`Two-Axis SSOT`) Policy

1. **Axis 1 — Product and Binary Version (`SemVer` — `3.7.1`, preparing `3.8.0` below):**
   - Defined solely in `[workspace.package].version` in root `Cargo.toml` and propagated at compile time via `env!("CARGO_PKG_VERSION")` and `crates/cortex-cli/build.rs` (`CORTEX_BUILD_VERSION`, `CORTEX_GIT_SHA`, `CORTEX_GIT_DESCRIBE`) to all CLI, MCP (`serverInfo.version`), native agent plugins (`plugin.json`, `gemini-extension.json`), `SARIF 2.1.0` (`driver.version`), and `doctor` / `status` surfaces.
   - Advances via Conventional Commits: `feat` -> **MINOR** (`3.x.0`), `fix` / `perf` / `security` -> **PATCH** (`3.x.y`), `BREAKING CHANGE` or `!:` -> **MAJOR** (`x.0.0`).
2. **Axis 2 — Decoupled Storage and Wire Schema Contract (`CORTEX_SCHEMA_VERSION = "3.4.0-FINAL"`, Migration v4):**
   - `CORTEX_SCHEMA_VERSION` (`cortex.sqlite` `user_version = 4` / `cortex_code.sqlite`), `PROTOCOL_VERSION` (`0600` UDS IPC), `CXSNAP34` / `CXSNAP33` / `CXEMB33` binary headers, and `toolchains.lock.json` (`schema_version = "3.8.0"`) are intentionally decoupled from the product version.
   - Upgrading from `3.3.0-FINAL` to `3.4.0-FINAL` (`ADR-0005` §1) runs automatically with a verified `0600` `O_NOFOLLOW` SQLite Online Backup (`$CORTEX_HOME/backups/cortex-pre-v4-<utc-ts>.sqlite`), `PRAGMA integrity_check`, atomic rollback on failure, and `restore_pre_v4_backup` recovery.

---

## [Unreleased] — Target `v3.8.0`

### Added
- **Dedicated FFI Crate `crates/cortex-sys` & Genuine `#![forbid(unsafe_code)]` (`ADR-0006` §3, `H20`):**
  - Isolated all 40 OS-FFI `unsafe` blocks (`uid`, `uds`, `proc`, `tty` with RAII `RawTerminalGuard`; `42` total `unsafe` items incl. `1` `unsafe extern "C"` and `1` private `unsafe fn`) into audited `crates/cortex-sys` (`#![deny(unsafe_op_in_unsafe_fn)]`, mandatory `// SAFETY:` proofs), enabling compiler-enforced `#![forbid(unsafe_code)]` across `cortex-core`, `cortex-admin`, and `cortex-cli` (0 `unsafe` outside `crates/cortex-sys`).
- **Real Triple-Target Neural `multilingual-e5-small` Runtime (`ADR-0006` §1, `C5`, `H14`):**
  - Implemented in-process 12-layer HuggingFace `BertModel` (`vocab_size=250037`, `max_position_embeddings=512`, `type_vocab_size=2`, `layer_norm_eps=1e-12`, 0-based `position_ids`, `"bert."`/unprefixed keys) inference across macOS (`candle-core` + `candle-nn` Accelerate, zero-`mmap` `File::read` + `safetensors::load_buffer`, `multilingual-e5-small-v1-candle-f16`), Linux GNU (`ort` `load-dynamic` QInt8 + verified `libonnxruntime.so`, `multilingual-e5-small-v1-ort-qint8`), and Linux musl (pure-Rust `tract-onnx` QInt8 with named ONNX input binding, `0` C++ FFI, `multilingual-e5-small-v1-tract-qint8`), alongside pure-Rust `SpFairseqTokenizer` (`sp_proto.rs`), FIPS 180-4 `O_NOFOLLOW` SHA-256 verification against Tier-1 `toolchains.lock.json` (`sha256_verify.rs`), backend-qualified `MODEL_ID_*` automatic full-corpus re-embedding on mismatch, and `cortex eval --embedder <auto|neural|deterministic>` reporting active `model_id`, `embedder_kind`, and latency p50/p95.
- **SQLite Migration v4 Namespace Isolation (`ADR-0005` §1, `C4`, `L11`):**
  - Upgraded `cortex.sqlite` to `CORTEX_SCHEMA_VERSION = "3.4.0-FINAL"` (`PRAGMA user_version = 4`) with composite `UNIQUE(namespace, uid)`, `(namespace, uid)`-scoped `node_revisions` / `pending_hitl_mutations` / triggers, `PRAGMA auto_vacuum = INCREMENTAL`, verified `0600` pre-v4 Online Backup + rollback, per-namespace `cortex_code.sqlite::scip_meta(namespace TEXT PRIMARY KEY)`, and workspace-scoped `exocortex.rs` & `consolidate_cmd.rs`.
- **Three-Tier `CommandInitPolicy` Runtime Capability Guard (`ADR-0006` §2, `M2`):**
  - Replaced the placeholder unit counter with an active `AtomicU8` runtime guard enforcing `StatelessZeroDb` (0 SQLite opens, 0 ML loads), `SqliteOnlyZeroModel` (SQLite allowed, 0 ML loads), and `LazyStatefulAllowed`.
- **Blind EN/TR Adversarial `U-Gate` Holdout & Overhaul (`H19`, `#94`):**
  - Modularized `crates/cortex-core/src/ugate/` (`mod.rs`, `tr.rs`, `en.rs`, `units.rs`, `route.rs`), wired bilingual Stage 4 `QuarantineProvisional`, transcript code-block/quote pre-filtering + `Assistant`-turn gating + content-hash `PROVISIONAL` deduplication, decimal-aware unit canonicalization (`0.5 s == 500 ms`, `1.5 GiB == 1536 MiB`), E5-small cross-lingual Tier-2 reinforcement + low-overlap `NoveltyQueue` fallback, and `eval/sprint4_ugate_adversarial.json` (`70` cases + `10` unit probes + `4` prefilter probes + `32` E5-small routing pairs; `FP = 0.00%, FN = 0.00%`).
- **Idiomatic Rust Modularity Ratchet & Admin Observability (`L1`, `DC-6`):**
  - Added `mise run check-modularity` enforcing the non-test production LOC standard (`<= 500` soft target, `<= 800` hard ceiling for new `.rs` files, zero growth on ratcheted legacy monoliths), split `maintainers/`, `grants/`, `grants/cli/`, and `ugate/`, exposed `node_revisions`/`edge_revisions` read-only history and FinOps `budget_utilization_pct` in `cortex-admin`, and drafted `ADR-0005` & `ADR-0006`.

### Security
- **Layered OS Peer Ancestry Quarantine (`ADR-0005` §3, `C2`):** Closed multi-hop clean-env PID-1 reparenting bypasses via `cortex-sys::proc` per-hop `read_proc_environ` + `ProcInfo` trusted session-root validation and detached `setsid` orphan rejection (zero ambient env-var overrides).
- **6-Harness Owning-Harness-Only Internal Runtime Path Policy (`ADR-0005` §4, `H5`, `DF-01a`–`DF-01e`):** Added `harness_runtime_paths.rs` with strict per-`HarnessId` isolation verified by a 6x6 cross-harness matrix (`Antigravity`, `Claude`, `Cursor`, `Gemini CLI`, `OpenCode`, `Pi`; `O_NOFOLLOW | O_NONBLOCK`, EUID, canonical containment, non-shell tools only), fixing Antigravity self-blocking on `brain/<convId>/**`, `output.txt`, `swarm/plan.json`, and lazy `mcp/*.json` while denying cross-harness reads and Tier-1 configs/credentials.
- **Shell Lexer, Suppression & Sandbox Hardening (`C1`, `H1–H4`, `M9–M13`):** Closed `<(...)`/`>(...)` process substitution (`C1`), `git_local.rs` wrapper/herestring/pipe/inline-script bypasses (`H1`), workspace-root sweeps & quoted heredocs (`H2`), Go/JS/TS comment parsing in `suppression_scan.rs` (`H3`), Linux `bwrap` read-only `/workspace` binds (`H4`), APFS case-insensitive `.env*` & `~/.cargo/credentials*` macOS Seatbelt bans (`M13-APFS`), `/tmp/**` orchestrate rejection (`M11`), and `cortex ui` async `flock` + pinned `openssl` (`M13`).
- **Strict Governance Contracts (`ADR-0005` §2, `H6–H13`, `M3–M7`):**
  - Enforced mandatory typed `ApprovalAttestation` in `db::nodes::insert_node` (eliminating unsigned `'cortex_engine_verified'` synthesis, `H13`).
  - Wired atomic `md_sync` `HUMAN_VERIFIED -> PROVISIONAL/DEPRECATED` downgrade + immediate `RcuIndex` update on veto, edit, revocation, or under-quorum (`H8`).
  - Blocked remote `relay_sync` mutations targeting local `CONSTITUTIONAL`/`Axiom` nodes (`ConstitutionalMutationForbidden`), enforced `strictly_local` egress on `sync push|shred`, and moved local DEK shredding strictly post-`200 OK` (`H9`).
  - Wired `AuditLedgerStore::append_entry` end-to-end across all HITL, ADR, and grant lifecycle transitions (`M7`), hardened `ci-check` base `policy.lock.json` ratchets (`H6`), added `0600` config-verified `strictly_local` prompt-hook notice semantics (`H7`), loud tamper banners in `stateless_fallback` (`H12`), and monotonic v1.1 `policy.lock.json` re-sealing in `cortex upgrade` (`H10`).

### Changed
- **Overflow-Safe RCU `DeltaOverlay`, Bounded 3-Hop SCIP Critic & Steelman Latency (`C3`, `H15–H17`, `DF-02a`):** Preserved `(node, vector)` ownership into `pending_ops` on `DeltaOverlay` saturation (`0` dropped writes across 2,500+ bursts), fixed `f32_to_f16_bits` (`next_exp > 30`), restored `node_access_counts` at startup, enforced `CALLS`-only SCIP BFS (`MAX_CRITIC_SCIP_BFS_HOPS = 3`, `MAX_CRITIC_SCIP_BFS_NODES = 64`, `150 ms` deadline), and added stat-validated lock/pack caching cutting warm `cortex_steelman_challenge` latency from 31–40s to `< 1 ms`.
- **MCP, CLI, Service & Release Hygiene (`H21`, `M15`, `L2`, `L3`, `DC-1`..`DC-6`):** Enforced runtime `additionalProperties: false` and explicit `reversibility` across MCP tools, populated `active_grants_count` on `recall_context` and `active_pack_ids`/`pack_blind_spots` on `SteelmanResponse`, added `CanonicalExitCode::CiViolation(1)`, enforced `Node.js >= 18 LTS` in `DOC-05`, wired graceful UDS `IpcRequest::Shutdown` on `cortex service stop`, fixed `services/com.cortex.serve.plist` parity, translated `cliff.toml` to English, consolidated `O_NOFOLLOW` I/O into `cortex_core::fs_safe`, and reconciled all 12 documentation files as a single SSOT.

### Removed
- Removed 3 unimplemented dead CLI flags (`ci-check --worktree`, `ci-check --from-sarif`, `status --active-path`), 9 unwired `Admin*`/`Promote*` UDS RPC stubs, 52 confirmed-dead symbols, 4 unused non-ML dependencies (`arc-swap`/`ast-grep-core` in `cortex-cli`, `blake3`/`serde_json` in `cortex-admin`), `ci-slim` dummy feature, and all `use ... as _;` dummy crate discards; gated ~1,490 LOC of test-only helpers behind `test-support`.

---

## [3.10.0] - 2026-12-01

### Added
- feat(governance): add PolicyControls v1.2, glob ratchet, cortex policy CLI, bounded git switch -c, upgrade --restart-service, and CORTEX_EMBEDDER (ADR-0011) (`b3544b9`)

### Documentation
- docs(adr): seal ADR-0011 user-configurable repo path policy and ratchet (`ea593eb`)

## [3.9.1] - 2026-12-01

### Fixed
- fix(governance): unify CORTEX path SSOT, zero-collision defaults, bypass hardening, and 6-harness Stop/template parity (ADR-0010) (`584f3cb`)

### Documentation
- docs(adr): seal ADR-0010 exact CORTEX path SSOT and zero-collision defaults (`55dff6a`)

## [3.9.0] - 2026-11-27

### Added
- feat(cli): wire 4-path SUPERSEDES, fail-closed redaction, MCP cortex_teach_rule, shadow consolidate, and 6-language eval (`03b8740`)
- feat(core): implement language-agnostic U-Gate v2, calibrated E5 DecisionHead, Schema v5, and atomic SUPERSEDES (ADR-0008, ADR-0009) (`a34a69e`)

### Documentation
- docs(v3.9.0): align README, CONTRIBUTING, architecture, CLI, and epistemic gates with ADR-0008 and ADR-0009 (`3f642f0`)
- docs(adr): seal ADR-0008 (U-Gate v2 ML plane) and ADR-0009 (Schema v5 & atomic SUPERSEDES) (`39543d0`)

## [3.8.1] - 2026-11-27

### Security
- security(runtime): harden artifact lockfile trust root, DOC-05 model audit, and exit codes (`11a1994`)

### Fixed
- fix(ci): pin v4 action SHAs and scope tag neural parity to pinned macOS target (`faa8cba`)
- fix(ci): add opt-in cached neural parity workflow while keeping PR CI offline (`692c7a9`)
- fix(toolchain): pin multilingual-e5-small macOS HF commit and SHA-256 digests in lockfile v3.8.0 (`8a04363`)
- fix(scripts): align ORT 1.31.0 and delegate model installs to cortex CLI (`c6802ff`)
- fix(toolchain): handle stock macOS LibreSSL curl exit-4 on --tlsv1.3 (DF-13) (`97e2350`)
- fix(toolchain): add pinned neural model installer, SHA-256 dedup, and ORT api-31 lockstep (`c3d2b5d`)
- fix(hooks): exempt first-party CORTEX-OS MCP prose and toolSummary from path guard (DF-10) (`0e6088f`)

### Documentation
- docs(v3.8.1): document ADR-0007 model installer, DOC-05, and lockstep ORT 1.31.0 (`66f75c2`)
- docs(adr): seal ADR-0007 pinned model installer and lockfile trust root (`89fcb51`)

## [3.8.0] - 2026-11-27

### Security
- security(governance): enforce attested writes, fail-closed sync/veto, audit ledger, and upgrade v1.1 (`2a0facf`)
- security(isolation): harden shell lexer, peer ancestry, sandboxes, and 6-harness guards (`c05546c`)

### Added
- feat(neural): implement triple-target multilingual-e5-small runtime and neural eval (`9465597`)
- feat(core): add schema v4 namespace isolation, race-free RCU, 3-hop SCIP critic, and modular ugate (`8e81fda`)
- feat(governance): implement ADR-0003, ADR-0004, personal ZPD, and DF-01..DF-13 (`5c2a0be`)

### Changed
- refactor(sys): isolate OS FFI in cortex-sys and enforce forbid(unsafe_code) (`c350267`)

### Documentation
- docs: synchronize architecture, security, CLI, and release guides for v3.8 (`9630d43`)
- docs(adr): add and stamp ADR-0005 and ADR-0006 for v3.8 architecture (`ae41e91`)
- docs(governance): add team/multi-discipline guide and fix 10 live doc drifts (`ebaa641`)
- docs(adr): amend and re-stamp ADR-0001 post-v3.7.1 paths (`d3c088e`)
- docs(adr): seal ADR-0004 (`b93b7b2`)
- docs(adr): seal atomic ADR-0003 governance enforcement and live context wiring (`9f7bcb8`)
- docs(adr): seal ADR-0003 multi-developer governance enforcement (`1d98f3a`)
- docs(demo): update Antigravity reproduction guide for v3.7.1 (`10740d7`)

## [3.7.1] - 2026-11-24

### Fixed
- **Out-of-Tree `cortex upgrade` Backups & Staging (`$CORTEX_HOME/upgrades/<ws_stem>/`):**
  - Moved `cortex upgrade` verified backups (`<upgrade_state_dir>/backups/<backup_id>/`) and staging/journal state (`<upgrade_state_dir>/staging/journal.json`) out of the git repository into a private `0700` EUID-owned `O_NOFOLLOW` per-workspace directory under `$CORTEX_HOME/upgrades/<ws_stem>/` (derived with the exact same canonical workspace scope key as `grants/store.rs`), preventing untracked `.cortex/**` artifacts from triggering `Stop` hook `[POLICY_TAMPER_DETECTED]`.
  - Preserved backward-compatible read-only rollback fallback: `list_backup_ids`, `resolve_backup_dir`, and `restore_verified_backup` check `$CORTEX_HOME/upgrades/<ws_stem>/backups/` first and fall back to legacy `<workspace>/.cortex/backups/` when present, while `verify_backups_dir_security` audits both locations (`0700` + EUID + non-symlink).
  - Added `.cortex/backups/` and `.cortex/upgrade-staging/` to `.gitignore` as belt-and-suspenders hygiene for older binaries.
- **`DOC-10` `managed_version` Convergence & `HISTORICAL_V370_HASHES`:**
  - Fixed `apply_upgrade_verified` so every catalog entry whose on-disk hash already matches `tpl.template_hash` (including unchanged templates across releases and `KeyManagedConstitution` with `changed: false`) advances `ManagedEntry.managed_version` to `to_version`, eliminating stale `DOC-10` `drifted_files=0` warnings after a clean upgrade.
  - Allowed `cortex upgrade` to converge `.cortex/managed.lock.json` cleanly when all templates already match `to_version` but `manifest.min_managed_version() < to_version`.
  - Added `HISTORICAL_V370_HASHES` (`.agents/plugins/cortex-os/plugin.json`) wired into `match_historical_template` and `historical_template_records` so `v3.7.0 -> v3.7.1` upgrades classify `plugin.json` as `SAFE_TEMPLATE_UPDATE`.

---

## [3.7.0] - 2026-11-24

### Added
- **Scoped Human-Approved Access Grants (`ADR-0002`):**
  - Added `cortex grant` CLI (`approve`, `add`, `list`, `revoke`, `review`, `prune`) and MCP tool **`cortex_request_access`** implementing a deterministic **4-Tier Deny-Overrides-Allow** access model:
    - **Tier 0 (`TIER0_MANAGED_TEMPLATE`):** Cortex-managed workspace templates (`AGENTS.md`, `profiles/.srt-settings.json`, `.container-use/environment.json`, etc.) remain non-grantable to agents and are managed exclusively via human `/dev/tty` `cortex upgrade`.
    - **Tier 1 (`TIER1_CORTEX_INVARIANT`):** Core CORTEX invariants (`_genesis/**`, `.cortex/**`, `_cortex/**`, `.agents/**`, `.claude/**`, `.cursor/**`, `.opencode/**`, `.pi/**`, `.gemini/**`, `$CORTEX_HOME/**`, `toolchains.lock.json`, `profiles/**`, `.container-use/**`, `scripts/cortex-scip-linux-sandbox.sh`, `.github/workflows/cortex-ci.yml`) are strictly non-grantable.
    - **Tier 2A (`TIER2_GRANTABLE`):** Operational repo paths (repo-specific `.github/workflows/*` excluding `cortex-ci.yml`, non-managed `scripts/*` excluding `cortex-scip-linux-sandbox.sh`, non-secret external host paths) support single-file and `--recursive` folder grants plus bounded `GitLocalWrite` operations (`add`, `commit`, `branch`, `stash`).
    - **Tier 2B (`TIER2_SENSITIVE_BREAK_GLASS`):** Non-CORTEX user secrets and persistence targets (`.env*`, `~/.ssh/*`, `~/.aws/*`, shell rc files) remain default-denied and enforce 5 explicit break-glass guardrails (single-file only, non-recursive, short ephemeral TTL, never `--permanent`, and mandatory `--ack-secret-risk`).
  - Built hybrid `events.sqlite` + `$CORTEX_HOME/grants/` (`0700` dir / `0600` files) storage authenticated by `BLAKE3_keyed` MAC (`grants.key`), serialized with `epoch.lock`, atomic `O_CREAT|O_EXCL` + `flock` `--once` consumption, and `HEAD`-bound `Stop` receipts.
  - Added `--permanent` standing grants with 2-step `/dev/tty` confirmation, Ed25519 SSHSIG signature support, and `<= 90d` review horizon enforcement (`cortex grant review`).
  - Added **`DOC-12`** (Scoped Access Grants Audit) to `cortex doctor` (`DOC-01..DOC-12`) and active grant summaries to `cortex status`.
  - Added `<active_grants>` XML envelope injection in `PreInvocation` with online/offline grant delta deduplication and strict subagent quarantine (`CORTEX_ORIGIN_TRACE_ID` blocked from minting or approving grants).
- **Template Updates & `v3.6.0` Historical Upgrade Catalog:**
  - Added `grant` to the prohibited agent CLI list and concise MCP `cortex_request_access` guidance across all 6 harness rule templates (strictly `<= 2.4 KB`), updated `cortex-workflow` with the `ADR-0002` 4-Tier model, and updated `cortex-diagnostics` for `DOC-01..DOC-12`.
  - Embedded verbatim `HISTORICAL_V360_HASHES` in `crates/cortex-cli/src/upgrade/catalog.rs` (including Antigravity plugin, root/harness rules, updated `SKILL.md` bundles, `.opencode/plugins/cortex-os.ts`, and `.pi/extensions/cortex-os.ts`) so pristine `v3.6.0 -> v3.7.0` `cortex upgrade` upgrades cleanly as `SAFE_TEMPLATE_UPDATE`.

### Security
- **Adversarial Coverage (`TM-01..TM-34`) & Multi-Hit Shell Scanning:**
  - Closed and verified all 34 red-team threat scenarios (`TM-01..TM-34`) for `ADR-0002` across `v37_adr0002_access_grants`, `v37_p1_access_grants`, and `v37_p2a_standing_git_doc12` integration suites.
  - Upgraded the `PreToolUse` shell scanner to collect bounded multi-hit `Vec<ShellTargetHit>` (up to 64 hits, fail-closed overflow rule `guard.shell.max-targets-exceeded`), rejecting link creation, `eval`, inline scripts, obfuscated globs, and nested depth escapes from grant bypasses.
  - Synchronized `UNSAFE_READ_TOKENS` across OpenCode (`.opencode/plugins/cortex-os.ts`) and Pi (`.pi/extensions/cortex-os.ts`) templates to include `.git` and `grants.key`.

### Fixed
- **Cross-Harness `session_id` Forwarding & Cursor `StatelessZeroModel` Policy:**
  - Wired verified `session_id` forwarding through `cursor`, `opencode`, and `pi` hook payloads for session-scoped grants and deduplication.
  - Corrected `HookCursorEvent::PreToolUse` to run under `StatelessZeroModel` (`heavy_inits == 0`), matching all other harness `PreToolUse` bridges.
- **Workspace CI/CD & Rust `1.100.0` Hardening:**
  - Resolved all 98 pre-existing workspace clippy warnings so `cargo +1.100.0 clippy --workspace --all-targets -- -D warnings` exits `0`.
  - Enhanced `Dockerfile.ci` with multi-arch + SCIP toolchain support, aligned `mise.toml` (`release-prep` in English + `v3.7.0`), and prepared repo-specific CI/release workflow patches (`rust-ci.yml`, `release.yml`).

---

## [3.6.0] - 2026-11-24

### Added
- **Non-Destructive Workspace Upgrade & Service Lifecycle (Phase 2 — `ADR-0001`):**
  - Added `cortex upgrade` (`--dry-run`, `--adopt`, `--rollback [BACKUP_ID]`, `--confirm-major <VER>`, `--skip-db`, `--json`) backed by `.cortex/managed.lock.json` (`O_NOFOLLOW` atomic writes, `0700` verified pre-upgrade backup snapshots + SQLite backup + recovery journal, 3-way merge with `.cortex-merge` sidecars on local customization conflicts, and key-level `_genesis/constitution.yaml` preservation).
  - Embedded historical `v3.5.0` SHA-256 template hashes in `upgrade/catalog.rs` so pristine `v3.5.0 -> v3.6.0` upgrades classify unmodified templates as `SAFE_TEMPLATE_UPDATE` while strictly preserving User Data paths (`_cortex/decisions/**`, `docs/adr/**`, `.cortex/rules/**`, `maintainers.toml`, SQLite DBs) as `USER_DATA_PRESERVED`.
  - Added `cortex doctor` checks **`DOC-10`** (managed template drift, version skew, N-1 binary compatibility notice, and passive reminder for unsealed `PROVISIONAL` ADRs in `docs/adr/` — also surfaced in `cortex status`) and **`DOC-11`** (`PATH` shadowing detection for duplicate `cortex` binaries).
  - Added `cortex service install|uninstall|status` for persistent OS-native background daemon activation (macOS `launchd` LaunchAgent & Linux `systemd --user` unit).
- **Governance Template & `one_way_door` Hard-Stop Hardening:**
  - Hardened all always-loaded harness rules (`CORE_GOVERNANCE_BODY_SOCRATIC`, `CORE_GOVERNANCE_BODY_LEAN`, `ANTIGRAVITY_AGENTS_MD`, `CLAUDE_RULES_MD`, `CURSOR_RULES_MDC`, `GEMINI_RULES_MD`, strictly `<= 2.4 KB`) to require drafting a `PROVISIONAL` ADR in `docs/adr/` when applicable and waiting for explicit human approval before coding, and added `upgrade|service` to the prohibited agent CLI list.
  - Updated `SKILL.md` bundles: `cortex-adr-and-decisions` (added **Hard Stop Before Coding (`one_way_door` Gate)** and immediate vs. deferred `/dev/tty` sealing guidance) and `cortex-diagnostics` (`DOC-01..DOC-11`, `cortex service install`, `cortex upgrade --dry-run`, `DOC-11` `PATH` shadowing).

### Security
- **Phase 1 — 47-Record `run-3` Security Audit Closure:**
  - **HITL, Quorum, SSHSIG, Namespace & Markdown Sync (`v36/t1-hitl`, `v36/t1-namespace`, `v36/t1-schema-hooks`):** Closed residual verified-HITL SQLite trigger gaps, enforced atomic hook/override writes, scoped `outbox resolve` namespace and removed unsigned `project_id` hijacking, enforced maintainer quorum and workspace namespace binding, pinned trusted `ssh-keygen` binary discovery, and hardened signed ADR frontmatter verification.
  - **Subagent Quarantine, Ancestry, Cache, MCP, Relay & `yaml_lite` (`v36/t2-ipc`):** Hardened IPC peer PID ancestry inspection, subagent quarantine enforcement, admin console & cache boundaries, MCP tool-call validation, `Cortex Relay` framing/auth, `yaml_lite` strict parsing, and `ci-check` verification.
  - **PreToolUse Read-Matchers, Shell/Patch/Path & Suppression Bypass Closure (`v36/t3a-guard`):** Extended `PreToolUse` matchers across all harnesses to cover read tools targeting protected secret files, hardened shell/patch/path resolution against obfuscation and symlink traversal, and closed inline-suppression scanner bypasses without introducing false positives.
  - **Orchestrate, CI Gates & OS Sandbox Isolation (`v36/t3b-sandbox`):** Hardened macOS Seatbelt SCIP profile (`(deny default)` allowlist + `setsid` session isolation + `CARGO_HOME` isolation), Linux `bwrap` sandbox script, `container-use` environment, `profiles/.srt-settings.json`, CI workflow gates, and secret redaction across `cortex orchestrate`.

### Fixed
- **Phase 3 — Agent UX & Friction Elimination (`v36/p3-ux-friction`):**
  - Separated safe read-only skill/validator commands from mutating governance actions so read-only diagnostics and inspection workflows do not trigger false denials.
  - Eliminated false positives on benign multi-line `python3 -c` commands in `PreToolUse` shell inspection while keeping secret-read and protected-path tamper blocks intact.
  - Made `PreInvocation` session deduplication compaction-aware so context resets or compactions re-inject required architectural rules cleanly without dropping active constraints.
  - Made `init_cortex_runtimes` idempotent when the global `rayon` thread pool is already initialized.
  - Switched macOS peer-ancestry metadata lookup to `PROC_PIDT_SHORTBSDINFO` so human login shells under setuid-root `/usr/bin/login` cross the verified root boundary cleanly without `EPERM` while keeping all fail-closed ancestry checks intact.
  - Bound macOS `cortex service install` `LaunchAgent` UDS sockets directly under the user's UID (`RunAtLoad`, `KeepAlive`, `Umask=0077`) with `launchctl bootout` teardown waiting so `LOCAL_PEERCRED` matches user EUID and reinstalls avoid `EIO (5)`.

---

## [3.5.0] - 2026-11-24

### Added
- **5-Harness Ecosystem (`D13`) & Google Antigravity Alignment (`D12`):**
  - Expanded first-class harness matrix to **Google Antigravity** (`agy` CLI / IDE / 2.0), **Claude Code**, **Cursor**, **OpenCode** (`opencode.json`, `.opencode/plugins/cortex-os.ts`, `cortex hook-opencode`), and **Pi Coding Agent** (`.pi/mcp.json`, `.pi/extensions/cortex-os.ts`, `cortex hook-pi`), alongside universal root `AGENTS.md` and 3 progressive-disclosure `SKILL.md` bundles (`cortex-workflow`, `cortex-adr-and-decisions`, `cortex-diagnostics`).
  - Documented the June 18, 2026 retirement of consumer Gemini CLI in favor of **Google Antigravity**, moving enterprise/Vertex Gemini CLI support to isolated `--target gemini-legacy` (excluded from `--target all`).
  - Added `before-prompt` and `pre-tool-use` subcommands to `cortex hook-cursor` (wired to Cursor `beforeSubmitPrompt`, `beforeMCPExecution`, and `preToolUse` with `failClosed: true`).
- **Human Presence, Ed25519 SSHSIG Quorum & Team ADR Governance (`D1`, `D2`):**
  - Added mandatory physical `/dev/tty` 4-digit CSPRNG human presence PIN enforcement on `approve`, `reject`, `decide`, `calibrate`, and `adr`, rejecting automated subagent sessions (`CORTEX_ORIGIN_TRACE_ID`).
  - Added Ed25519 SSHSIG `--sig` / `--sign-key` reviewer authentication on `cortex approve`, raise-only M-of-N distinct human reviewer quorum (`approve --quorum` / `_genesis/maintainers.toml`), and team governance workflows (`adr adopt`, `adr revoke`, `export-rule`, `rules lint`, `feedback`).
  - Added zero-friction OSS contributor setup (`cortex init --contributor`, `--oss-contributor` hook mode, `DCO` `Signed-off-by:` in [CONTRIBUTING.md](CONTRIBUTING.md), [LICENSE](LICENSE), and [.github/CODEOWNERS](.github/CODEOWNERS)).
- **Token Economics, Memory & Performance (`D3`, `D4`, `D5`, `D10`):**
  - `1200`-token TR/EN-aware BPE hook budget with post-budget `(session_id, uid, wal_seq)` delta deduplication (`SessionDedupCache` & stateless offline `0700` `.seen` HMAC markers), `<= 20%` query-relevant `<revoked_decisions>` quota, and `Stateless Read-Only` offline fallback when `cortex serve` is offline.
  - Proactive `Socratic` coaching enabled by default (`--profile lean` optional), compact MCP JSON payloads, and MCP `initialize` `instructions`.
  - `CXSNAP34` compact binary snapshots (backward-compatible with `CXSNAP33`), bounded min-heap `topk` cosine search, `git cat-file --batch` Tier 1 pipeline, `scip_symbols_fts`, separate `events.sqlite` queue (`EventsStore`), and signed `multilingual-e5-small` weights with zero-download `DeterministicEmbedder` fallback.
- **Phase P1 — Admin Consoles, Team Governance & Monorepo Devflow:**
  - Added read-only `cortex-admin` query crate powering 4-tab `cortex tui` (`--snapshot`/`--json`), loopback-only `cortex ui` (`127.0.0.1:7733` with bound WebAuthn Level 2 P-256 UV & `/dev/tty` PIN), FinOps telemetry (`cortex stats tokens`), and bounded `events.sqlite` retention cleanup (`cortex gc`, `PRAGMA incremental_vacuum`).
  - Added `cortex reject`, `policy.lock.json` monotonic strictness ratchet (`cortex init --template|--parent-policy|--write-policy-lock`) + `~/.cortex/profile.yaml` ZPD overlay, and external ADR lockfile registry (`cortex adr add|lint|update|audit`, `PROVISIONAL` quarantine).
  - Added `path_globs`-aware hybrid recall (`--active-path`, `1.25x` RRF boost), `cortex spec to-adr` (EARS Markdown parser), `cortex devcontainer init` (`UID 1000` `strictly_local` SCIP templates), detached `git worktree` orchestration (`--worktree`), OASIS `SARIF 2.1.0` repair seeding (`--from-sarif`), sharded Tier 2 SCIP graph merging (`--base-scip-shard`/`--head-scip-shard`), `IvfIndex` clustering (`IVF_ACTIVATION_THRESHOLD = 10,000`), bounded `1024`-dim Kuhn-Munkres pre-filtering, and additive `schema_migrations` (`v1` & `v2`) preserving `CORTEX_SCHEMA_VERSION = "3.3.0-FINAL"`.
- **Phase P2 — Self-Hosted Cortex Relay, Hash-Chained Audit, Cartridges & Ecosystem (Local + Self-Hosted per `AX-003`):**
  - Added loopback-first HTTP/1.1 self-hosted team relay (`cortex relay serve`, `relay.sqlite` WAL + `IMMEDIATE`, constant-time Bearer auth, `1 MiB` body cap, `--token-file` `0600` non-symlink loader & `CORTEX_RELAY_TOKENS` env var) and `cortex sync push|pull|shred` with pure-Rust `BLAKE3` XOF + Encrypt-then-MAC E2EE envelopes, `0600` local DEK crypto-shredding (`RedactedTombstone` with maintainer signatures), strict `Sensitivity::LocalOnly` egress/ingress wall, M-of-N maintainer signatures, split-brain `<uid>::conflict::<8hex>` quarantine, and local re-embedding.
  - Added tamper-evident `BLAKE3` hash-chained `audit_ledger` inside `events.sqlite` with `cortex audit verify|export` (`O_NOFOLLOW` JSONL export, `EXIT 78` on tamper) and signed acceptance-tested rule/ADR cartridges (`cortex rules pack verify|install`, `<= 512 KiB`, in-process `ast-grep` fixture verification, `PROVISIONAL` ADR quarantine, signature required by default with explicit `--allow-unsigned` opt-in).
  - Added zero-CDN static HTML/JSON ADR portal (`cortex adr site`), offline maintenance (`cortex consolidate --stage`), `cortex orchestrate` secret proxy (`--redact-secrets` ON by default, `--allow-secret-env`) and `0600` checkpoints (`--resume`), managed `.git/hooks` (`bootstrap --git-hooks|--force-git-hooks`), MCP `prompts/list` & `prompts/get` (5 workflow prompts), Claude `SubagentStop` *(correction: Claude Code hooks configure `UserPromptSubmit`, `PreToolUse`, and `Stop` only; `SubagentStop` was never wired and is explicitly asserted absent by `harnesses/tests/bootstrap_and_parity.rs`)*, Cursor `.cursor/rules/cortex-adr.mdc`, and `GAP-08` once-per-session offline warning for initialized workspaces.
  - Added [Security Hardening & Trust Boundaries](docs/security-hardening-and-trust-boundaries.md) documenting the complete v3.5.0 security architecture.
  - Kept multi-tenant SaaS billing, external IdP/OIDC login, and commercial SaaS hosting excluded per Constitutional Axiom `AX-003`.

### Changed
- **Fail-Closed Sensitivity Defaults:** `cortex decide`, `cortex approve`, and `cortex adr adopt` now default `--sensitivity` to `local_only` (requiring explicit `--sensitivity shareable` or `public` for `cloud_llm` / team egress).
- **Default-On Secret Proxy in `cortex orchestrate`:** `--redact-secrets` is now enabled by default using a strict child-environment allowlist (`Command::env_clear()` + baseline system keys + repeatable `--allow-secret-env`).
- **Signature-Required Rule Packs by Default:** `cortex rules pack verify` and `install` now enforce `_genesis/maintainers.toml` signature verification by default; unsigned packs require explicit `--allow-unsigned`.
- **Relay Token Provisioning:** Deprecated passing bearer secrets on CLI argv (`--token`) in `cortex relay serve` in favor of `0600` non-symlink `--token-file` or `CORTEX_RELAY_TOKENS`.

### Security
- **Track A — Hook Shell Lexer, Path Policy, Suppression Scanner & Failover Hardening:**
  - Hardened `PreToolUse` shell lexer and command classifier (`harnesses/patch_shell_scan/`): locale/ANSI-C string quoting (`$'...'`, `$"..."`), heredoc `CR` normalization, `>&<file>` redirect parsing, GNU `sed -i` mutation detection, shell function shadowing detection, `(...)`/`{...}` subshell & group pipe propagation, wrapper command-position detection, XDG/`$HOME` env resolution, `-p1` unified patch target extraction, and payload deobfuscation.
  - Enforced two-tier secret path read-protection (covering `.env*` excluding templates, `.git/cortex/ws_cap.token`, `snapshot.key`, `dek_keyring.json`, `webauthn_creds.json`, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker`, `.netrc`, `.npmrc`, `.git-credentials`, `.pypirc`, `~<user>/`) distinct from workspace governance write-protection.
  - Replaced naive substring suppression checks with a comment-aware inline suppression scanner (`crates/cortex-core/src/suppression_scan.rs`) recognizing single-line (`//`, `#`, `--`) and nested/multi-line (`/* ... */`, `<!-- ... -->`) comments while sparing string literals, CLI flags, and URI schemes, backed by `-U0` Git `<head_ref>` blob context checks (`<= 4 MiB`).
  - Hardened CSPRNG / keyed-`BLAKE3` 128-bit XML envelope nonces and fail-closed online auth/timeout behavior (falling back to stateless offline recall only on missing socket / `NotFound` / `ConnectionRefused`).
  - Blocked agent shell invocations of mutating `cortex` commands and `gh pr edit` label bypasses (`GAP-02` / `GAP-07`), enforced fail-closed Antigravity `pre-tool-use` on missing workspace paths (`GAP-03`), and scoped the artifact-directory exception strictly to the active conversation directory excluding `.system_generated/**` (`GAP-09`).
- **Track B — Principal Separation, HITL Quorum, IPC/DB/UI/Relay/Sandbox & Supply-Chain Hardening:**
  - Enforced mandatory physical `/dev/tty` (`O_RDWR | O_NOFOLLOW`) PIN verification across production builds with zero test/environment bypasses.
  - Added SQLite `Migration v2` (`trg_nodes_guard_verified_insert` + hardened `trg_nodes_guard_verified_hitl`) guarding both raw verified `INSERT`s and `UPDATE`s across `namespace`, `node_type`, `rev_seq`, `title`, `body`, `reversibility`, `sensitivity`, `stage_status`, and `epistemic_status`.
  - Added kernel peer PID extraction and OS ancestor environment inspection (`CORTEX_ORIGIN_TRACE_ID` via Linux `/proc` and macOS `sysctl` `KERN_PROCARGS2`, up to `8` ancestor hops, fail-closed on `Unverified`) plus cryptographic `ws:<blake3>` workspace namespace binding over `0600` UDS.
  - Migrated `cortex_code.sqlite` (`code_migrations.rs`, idempotent `SAVEPOINT`) to composite `(namespace, file_path, symbol)` PK/FK isolation and fail-closed `sensitivity DEFAULT 'local_only'` egress filtering.
  - Hardened `cortex ui` with authenticated `GET` & `POST /api/*` via memory-only `X-Cortex-CSRF`/Bearer tokens, `64`-connection cap, `64 KiB` request cap, `5s` deadline, duplicate-header `400` rejection, DNS-rebinding `Host`/`Origin` checks, and strict CSP/CORP/Referrer-Policy headers; hardened `cortex tui` with ANSI CSI/OSC/DCS/APC/PM/SOS and Unicode Bidi/control sanitization.
  - Hardened `Cortex Relay` and `cortex sync` with mandatory `https://` for non-loopback hosts (`RELAY_CLEARTEXT_FORBIDDEN`), strict HTTP/1.1 framing & CRLF/smuggling checks, quorumed `RedactedTombstone` signatures, and `0600` non-symlink `--token-file` / `CORTEX_RELAY_TOKENS`.
  - Hardened `cortex orchestrate` with default-on `Command::env_clear()` allowlist secret redaction, high-entropy token redaction, and bounded UTF-8-safe output/feedback buffers; hardened `cortex scip` sandboxes with `--clearenv` minimal allowlist environments.
  - Expanded 6-harness MCP & Cursor `PreToolUse` matchers (`mcp__.*`, `mcp_.*`, `apply_patch`, `replace_file_content`, Cursor `beforeMCPExecution` / `preToolUse`) with recursive tool-payload extraction and `O_NOFOLLOW` ancestor directory checks across I/O paths.
  - Enforced fail-closed supply-chain verification across CI `Tier 1`/`Tier 2`, `policy.lock.json`, `DOC-05`, `DOC-09` (`mcp_pins.json` rug-pull pinning, `opencode.jsonc` comment stripping, Bidi/tool-poisoning checks), `rules pack`, and `adr audit`.

### Fixed
- **Post-Budget `PreInvocation` Deduplication (`SessionDedupCache` & Stateless `.seen`):** Moved session delta deduplication after BPE token-budget selection and scoped state by `(session_id, bound_namespace, effective_egress_mode, origin_trace_id)` so budget-evicted nodes are never suppressed on subsequent turns and offline fallback no longer repeats identical envelopes across turns.
- **Modular 6-Harness Parity:** Unified hook session extraction, stdin framing, and offline fallback across Antigravity, Claude Code, Cursor, OpenCode, Pi, and Gemini Legacy while keeping all Rust modules focused and modular.

---

## [3.4.1] - 2026-11-16

### Added
- **4-Layer Versioning and Release Engineering Architecture:**
  - **Layer 1 (`crates/cortex-cli/build.rs`):** `#![forbid(unsafe_code)]` zero-dependency compile-time Git provenance stamping (`CORTEX_GIT_SHA`, `CORTEX_GIT_DESCRIBE`, `CORTEX_BUILD_VERSION`), surfaced in `cortex --version [--ast-grep]`, `cortex doctor --json`, and `cortex status --json`.
  - **Layer 2 (`cliff.toml`):** `git-cliff` Conventional Commits parser and Keep-a-Changelog generator template.
  - **Layer 3 (`release-plz.toml`):** Atomic `version_group = "cortex-os"` Release-PR configuration with `cargo-semver-checks` AST API breaking-change gate on `cortex-core`.
  - **Layer 4 (`release.toml` + `mise.toml` Tasks):** `cargo-release` config and local `mise run version-check`, `mise run next-version`, and `mise run release-prep` automation tasks.
- **Public and Team Onboarding Guides:**
  - Added `docs/product-overview-and-getting-started.md` covering tool comparisons, `Greenfield` / `Brownfield` adoption roadmaps, human-agent co-authoring (`95%` agent draft + `1s` human seal), and Indirect Prompt Injection FAQs (`0f6de05`, `afdb969`).
  - Added `docs/versioning-and-release-architecture.md` documenting the 4-layer versioning architecture and GitHub Actions `release-plz.yml` template.
- **Version Parity Regression Tests (`111/111` Workspace Tests):** Added `version_two_axis_ssot_core_and_sarif_driver_parity` in `cortex-core` and `version_ssot_and_schema_contract_parity` in `cortex-cli`.

### Fixed
- **Zero-Conflict Quarantine for `cortex_teach_rule` and Live `wal_seq` RCU Sync (`2636701`):**
  - Prevented `cortex_teach_rule` from writing draft files into protected `.cortex/rules/` (`draft_rule_path: null`; candidates stage strictly in `cortex.sqlite`) so `Stop` / `ci-check` gates do not trigger `EXIT 78` (`POLICY_TAMPER_DETECTED`).
  - Added `--sensitivity <shareable|local_only|public>` to `cortex approve <MUTATION_ID>` (defaulting to `shareable` on `PROMOTE_TEACH_RULE`).
  - Added live `wal_seq` catch-up in `cortex serve` so external CLI mutations (`cortex approve`, `cortex decide`) immediately sync into `ArcSwap<ActiveSnapshot>` with zero daemon restart.
- **SSOT Version Alignment:** Synchronized root `Cargo.toml`, `CORTEX_VERSION`, MCP `serverInfo.version`, `plugin.json`, `gemini-extension.json`, `SARIF` driver metadata, and documentation.

---

## [3.4.0] - 2026-11-16

### Added
- **Multi-Harness Agent Lifecycle Bridges (`3e8be27`):**
  - `cortex bootstrap --target <antigravity|gemini|claude|cursor|all>` generating `O_NOFOLLOW`-protected layouts for Google Antigravity, Gemini CLI, Claude Code, and Cursor.
  - Added `cortex hook-gemini`, `cortex hook-claude`, and `cortex hook-cursor` event bridges with `--self-test` smoke checks.
  - Added `gemini_transcript.rs` denying credential paths (`~/.gemini/oauth_creds.json`) at the kernel level while tracking `session-*.json` (`1:1` array index) and `.jsonl` (`64 KiB` byte offset) transcripts via `transcript_watermarks`.
  - Extended `cortex doctor` `DOC-08` to audit all agent harness layouts read-only.
- **Hands-On Lab and Engineering Guides (`3e8be27`, `24271ab`, `13bf877`):**
  - Published `docs/architecture-and-internals.md`, `docs/features-and-cli-guide.md`, `docs/integrations-and-isolation.md`, and `docs/antigravity-demo-reproduction-guide.md`.

### Changed
- **Markdown Documentation Suppression Exemption (`3e8be27`):** Exempted pure `.md` / `.markdown` files (not scanned by `ast-grep`) from `EXIT 79` false positives on documentation examples.

---

## [3.3.0] - 2026-11-15

### Added
- **Sprint 1 (`EP-01` — `20a5daa`): Dual-SQLite, Lock-Free RCU, and `0600` UDS Kernel:**
  - `cortex.sqlite` + `cortex_code.sqlite` `4 PRAGMA` `WAL` schema with `trg_nodes_guard_verified_hitl` and `PHYSICAL_DELETE_FORBIDDEN` triggers.
  - `ArcSwap<ActiveSnapshot>` + `1024`-slot `DeltaOverlay` lock-free `RCU` memory and `CXSNAP33` keyed `BLAKE3` MAC snapshot recovery.
  - Pure-Rust SentencePiece Fairseq `+1` `multilingual-e5-small` `pread` embedder (`F16` / `QInt8`), single-query `FTS5 BM25 + 2-Hop Graph + RRF (k=60)` hybrid retrieval, and `128-bit CSPRNG` XML envelopes.
- **Sprint 2 (`EP-02` & `EP-03` — `46f4c03`): Bilingual `U-Gate`, ADR Stamping, and `+0 MB` MCP Exocortex:**
  - Bilingual Turkish/English `LanguageProfile` `U-Gate` (`6` polarity rules + tiered `J_stem`), `cortex calibrate` (`DIL-01..DIL-12`), `cortex decide`, `cortex approve`, and `cortex adr stamp --staged`.
  - Zero-extra-RAM `cortex mcp-stdio` bridge (`recall_context`, `cortex_steelman_challenge`, `cortex_teach_rule`, `cortex_socratic_explain`) and `cortex hook-agy`.
- **Sprint 3 (`EP-04` — `3dd7a87`): Secret-Protected `SCIP` Sandboxes and `3-Hop` Chess Critic:**
  - Network-isolated, secret-protected `cortex scip` indexing under macOS `Seatbelt Mode A` and Linux `bwrap + OverlayFS`.
  - `.cortex-pack` domain cartridges and `cortex critic` gated on `falsifiable_if` and `confidence >= 0.75`.
- **Sprint 4 (`EP-04` & `EP-05` — `70c90a4`): Blind Dual-Agent Synthesis and Two-Tier `cortex ci-check`:**
  - `cortex synthesize-rule` Blind Dual-Agent in-process `ast-grep-core` rule synthesis gate.
  - Stateless (`< 120 MB` RSS) `cortex ci-check`: `Tier 1` policy-tamper lock (`EXIT 78`), suppression gate (`EXIT 79`), `4`-rule Kuhn-Munkres AST rename reconciliation (`0.871` short-wrapper guard), and `Tier 2` `RISK-019-SCIP` (`<= 5` hops) + `SARIF 2.1.0`.
- **Sprint 5 (`EP-06` — `5354759`): `cortex orchestrate`, `cortex doctor`, and `120`-PR Benchmark Gate:**
  - Closed-loop subagent runner over `0400` `srt` and `UID 1000` `container-use` (`EXIT 0 / 78 / 80 / 81`).
  - Read-only `cortex doctor` (`DOC-01..DOC-08`), `SHA-256`-pinned `cortex toolchain install` (`EXIT 74`), and `120`-PR pilot validation (`1.64%` FPR via `cortex eval`).
