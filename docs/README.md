# CORTEX-OS Documentation Index

- **Version & Schema SSOT:** See [Versioning & Release Architecture](./versioning-and-release-architecture.md#2-two-axis-versioning-single-source-of-truth).
- **Quick Links:** [Repository Home (`README.md`)](../README.md) · [Contributing](../CONTRIBUTING.md) · [Changelog](../CHANGELOG.md) · [Security Policy](../SECURITY.md)

---

## Reading Order & Living Guides

| # | Guide | Focus |
| :-: | :--- | :--- |
| 1 | [Product Introduction & Getting Started](./product-overview-and-getting-started.md) | 30-second overview, 4 pillars, tool comparison matrix, canonical installation, 3-minute Greenfield & Brownfield quickstarts, FAQ. |
| 2 | [Hands-On Antigravity (`agy`) Demo Lab](./antigravity-demo-reproduction-guide.md) | Reproducible 9-experiment microservice lab covering MCP tools, hooks, grants, `ci-check`, `critic`, `orchestrate`, and `upgrade`. |
| 3 | [Features & Full CLI Reference](./features-and-cli-guide.md) | 3-tier `CommandInitPolicy`, all 44 CLI commands (incl. `serve --compute-threads`, `init --preset`, decoupled `calibrate --personal`, `adr revoke --superseded-by`, `grant reauth-session`, `rules pack list\|verify\|install\|uninstall\|sign` `--builtin`, `orchestrate --agent`, `eval --suite` & `stats quality --since-current-build`), flags & env vars (`CORTEX_EMBEDDER`, `CORTEX_LOCAL_METRICS`), exit codes, 5 MCP tools & prompts, `DIL-01..12`. |
| 4 | [Integrations, CI Governance & Isolation](./integrations-and-isolation.md) | 5 first-class harnesses (+ `--target gemini-legacy`), `ADR-0014`/`0016`/`0017`/`0019` hook & async transcript contracts, GitHub Actions `ci-check` & 7-job `rust-ci`, SCIP OS sandboxes, `orchestrate` (`ADR-0026`/`0031` curated per-runner SRT allowlists), `cortex service`, `DOC-01..DOC-13`, and Troubleshooting & Recovery runbook. |
| 5 | [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md) | Enforcement vs. Personal Cognitive Planes (`ADR-0024` orthogonal `--template` × `--preset` & decoupled `calibrate --personal`), `policy.lock.json` `v1.3` (`15` `PolicyControls` & `parent_controls_floor`), `_genesis/maintainers.toml` RBAC/vetoes, multi-sig ADRs (`cortex_sigs`), `RulePackManifest` `v1.1` & `.cortex-pack` hardening (`ADR-0025`), and all 6 annotated schemas. |
| 6 | [Epistemic Acceptance Gates](./epistemic-acceptance-gates.md) | Trust tiers, HITL `/dev/tty` PIN/SSHSIG quorum, negation-safe U-Gate v2 (`ADR-0015`/`0029`/`0030` 8-domain multilingual `DecisionHead` & dual-text contract), 6/6-harness async `Stop` sync (`ADR-0016`), and the 6-Layer `cortex eval --suite all` + opt-in blind LLM A/B gates. |
| 7 | [Architecture & Internal Mechanics](./architecture-and-internals.md) | Dual-SQLite (`Migration v5`) + `events.sqlite` + `relay.sqlite` schemas, `RCU` (`CXSNAP35` + `IVF`), triple-target `multilingual-e5-small`, hybrid retrieval (water-filling distillation, cross-lingual vector standout gating, selective FTS conjunction, SCIP witness/warmup & clause dedup), grounded cognitive assemblers (incl. 1-hop SCIP blast-radius blind spots), U-Gate v2 internals & coalesced async ingest worker, Layer 5 local telemetry, `Cortex Relay` E2EE, `RulePackManifest` `v1.1` / `critic/` (`ADR-0025`), and `RepoPathPolicy`. |
| 8 | [Security Hardening & Trust Boundaries](./security-hardening-and-trust-boundaries.md) | Threat model, `crates/cortex-sys` `#![forbid(unsafe_code)]`, 4-Tier path SSOT (`23` filenames / `6` exact paths, `ADR-0002`/`0010`–`0022`), layered peer ancestry & 4-state `GrantCallerIdentity` (`ADR-0005`/`0027`), 6-harness boundaries, `ADR-0019`/`0022` delegation & CLI hardening, `ADR-0025`/`0026`/`0027`/`0031` pack, SRT egress & subagent RO / orphan reauth isolation, and fail-closed CI/sandbox gates. |
| 9 | [4-Layer Versioning & Release Architecture](./versioning-and-release-architecture.md) | Two-Axis SSOT (`Cargo.toml` SemVer vs. `CORTEX_SCHEMA_VERSION`), internal-crate `publish = false`, `build.rs` provenance, `mise` release & `scripts/docs-ssot-check.py` anti-drift gates. |

---

## Canonical SSOT Ownership Matrix

To prevent documentation drift, each cross-cutting topic has **one canonical owner**; other guides keep 1–2 sentence summaries and link here:

| Topic | Single Canonical Owner |
| :--- | :--- |
| **Product Version, Schema Version & Release Tasks** | [Versioning & Release Architecture](./versioning-and-release-architecture.md#2-two-axis-versioning-single-source-of-truth) |
| **Installation, Quick Start & Onboarding** | [Product Introduction & Getting Started](./product-overview-and-getting-started.md) |
| **CLI Subcommands (all 44), Flags, Exit Codes, Env Vars (`CORTEX_EMBEDDER`) & MCP** | [Features & Full CLI Reference](./features-and-cli-guide.md) |
| **Storage Schemas (v5), RCU, Daemon, Neural Runtime & U-Gate v2 Internals** | [Architecture & Internal Mechanics](./architecture-and-internals.md) |
| **Harness Layouts, CI/Sandboxes, `DOC-01..DOC-13` Matrix & Troubleshooting** | [Integrations, CI Governance & Isolation](./integrations-and-isolation.md) |
| **Threat Model, 4-Tier Path SSOT (`23` Filenames / `6` Exact Paths) & Bypass Hardening** | [Security Hardening & Trust Boundaries](./security-hardening-and-trust-boundaries.md) |
| **`policy.lock.json` v1.3 (`15` Controls), `parent_controls_floor` & Team Schemas** | [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md) |
| **Epistemic Trust Tiers, U-Gate v2 Policy & Quantitative Eval Acceptance Gates** | [Epistemic Acceptance Gates](./epistemic-acceptance-gates.md) |
| **Contributor DCO, Modularity Ratchet & PR Gates** | [Contributing Guide](../CONTRIBUTING.md) |
| **Complete Sealed ADR Registry (`ADR-0001..ADR-20261215-0EC2C9`)** | [Sealed Architecture Decision Records](#sealed-architecture-decision-records) *(below)* |

---

## Sealed Architecture Decision Records

Sealed `HUMAN_VERIFIED` ADRs in `docs/adr/` are strictly append-only and byte-immutable (`stamped_blake3` / `cortex_bound_blake3`). This table is the **sole** canonical ADR registry across all living documentation.

| UID | Release | Decision Contract |
| :--- | :---: | :--- |
| [ADR-0001](./adr/ADR-0001-cortex-upgrade.md) | `v3.5.0` | Non-destructive `cortex upgrade`, `.cortex/managed.lock.json` ownership manifest & out-of-tree backups |
| [ADR-0002](./adr/ADR-0002-scoped-access-grants.md) | `v3.7.0` | Scoped human-approved access grants (`cortex grant`) & 4-tier deny-overrides-allow model |
| [ADR-0003](./adr/ADR-0003-multi-developer-governance-enforcement.md) | `v3.7.1` | Enforcement vs. personal ZPD separation, `policy.lock.json` v1.1 & context-scoped governance |
| [ADR-0004](./adr/ADR-0004-domain-scoped-maintainer-rbac-and-multisig-adrs.md) | `v3.7.1` | Domain-scoped maintainer RBAC, veto policies, multi-sig Git ADRs (`cortex_sigs`) & uniform quorum-1 closure |
| [ADR-0005](./adr/ADR-0005-schema-v4-strict-governance-and-layered-ancestry.md) | `v3.8.0` | SQLite Migration v4 (`UNIQUE(namespace, uid)`), strict governance contracts, layered OS peer ancestry & 6-harness boundaries |
| [ADR-0006](./adr/ADR-0006-triple-target-neural-runtime-and-cortex-sys.md) | `v3.8.0` | Triple-target neural `multilingual-e5-small` runtime, `StatelessZeroDb` capability guard & `crates/cortex-sys` FFI isolation |
| [ADR-0007](./adr/ADR-0007-pinned-model-installer-and-lockfile-trust-root.md) | `v3.8.1` | Pinned model installer (`model_install.rs`), embedded `toolchains.lock.json` trust root & ORT `1.31.0`/`api-31` alignment |
| [ADR-0008](./adr/ADR-0008-language-agnostic-ugate-e5-decision-head.md) | `v3.9.0` | Language-agnostic U-Gate v2 (`0` static language files), compile-time pure-Rust `DecisionHead` & `Embedder::is_neural_e5()` gate |
| [ADR-0009](./adr/ADR-0009-schema-v5-shadow-buffer-and-atomic-supersedes.md) | `v3.9.0` | SQLite Schema v5 (`3.5.0-FINAL`), Tier-2 `shadow_rule_candidates`, 4-path atomic `SUPERSEDES` & 6/6-harness `cortex_teach_rule` |
| [ADR-0010](./adr/ADR-0010-exact-cortex-path-ssot-and-zero-collision-defaults.md) | `v3.9.1` | Universal `cortex-core` path SSOT (`23` filenames, `6` exact paths), zero generic-dir collisions & bypass/Stop/template parity |
| [ADR-0011](./adr/ADR-0011-user-configurable-repo-path-policy-and-ratchet.md) | `v3.10.0` | User-configurable repo path policy (`policy.lock.json` v1.2, `parent_controls_floor`), `cortex policy` CLI, bounded `git switch -c` & internal-crate `publish = false` |
| [ADR-0012](./adr/ADR-0012-model-only-lockfile-and-ecosystem-scip-delegation.md) | `v3.11.0` | Model-only `toolchains.lock.json`, ecosystem SCIP indexer delegation, hardened macOS Seatbelt / Linux `bwrap` sandboxes, `DOC-05` alignment & permanent Tier-1 reservation of retired `scripts/cortex-toolchain-install.sh` |
| [ADR-0013](./adr/ADR-0013-governed-scip-egress-sensitivity.md) | `v3.11.2` | Governed SCIP egress sensitivity (`scip_sensitivity` Tier-1 constitution ceiling, `policy.lock.json` `strictly_local` floor, tightening-only `--sensitivity` + 3-layer subagent quarantine, secret-path `LocalOnly` clamping & instant read-time revocation) |
| [ADR-0014](./adr/ADR-0014-cross-harness-pretooluse-boundary-hardening.md) | `v3.13.0` | Cross-harness `PreToolUse` execution-boundary hardening (`run_workflow`, delegation/schedule tools), SSOT secret-sweep defense (`guard.search.secret-sweep`), single-file TypeScript fast-path parity & read-only precision |
| [ADR-0015](./adr/ADR-0015-ugate-negation-safe-drop-duplicate.md) | `v3.13.0` | Negation-safe U-Gate v2 `DropDuplicate` contract requiring canonical unit-normalized verbatim equivalence |
| [ADR-0016](./adr/ADR-0016-six-harness-verified-stop-transcript-sync.md) | `v3.13.0` | Six-harness verified, workspace-bound passive `Stop`-hook transcript synchronization & harness-scoped IPC contract |
| [ADR-0017](./adr/ADR-0017-capability-scoped-readonly-research-delegation.md) | `v3.13.0` | Harness-scoped delegation hardening (`HarnessId::Antigravity` isolation, `policy.lock.json` tamper parity), closed-world read-only `research` exemption, strict ASCII `define_subagent` anti-shadowing & universal delegation prompt-scanner parity |
| [ADR-0018](./adr/ADR-0018-managed-lock-profile-and-customization-lifecycle.md) | `v3.14.0` | N-1-safe `.cortex/managed.lock.json` `bootstrap_profile` persistence, tiered default-deny customization reconciliation (`--resolve`), strictly offline path-filtered 3-way merge bases & fail-closed conditional SQLite backup |
| [ADR-0019](./adr/ADR-0019-execution-plane-delegation-boundary.md) | `v3.15.0` | Execution-plane delegation boundary retiring natural-language prose scanning on delegation tools while preserving structural anti-shadowing, alias-conflict & tamper-lock guards |
| [ADR-0020](./adr/ADR-0020-workspace-first-path-tier-architecture.md) | `v3.15.0` | Workspace-first 4-tier `Tier × Operation` path architecture separating CORTEX kernel (1A/1B/1C), user secrets (2B), and opt-in Tier-3 external host controls (`policy.lock.json` v1.3 `external_host_policy`) |
| [ADR-0021](./adr/ADR-0021-workspace-default-local-reversible-git.md) | `v3.15.0` | Workspace-default bounded local reversible Git writes (`add`/`commit`/`branch`/`switch -c`/`stash`) with hardened parser/worktree checks and opt-in `policy.lock.json` v1.3 `git_local_write_policy` lock |
| [ADR-0022](./adr/ADR-0022-clap-derived-shell-cli-governance-boundary.md) | `v3.15.0` | Clap-derived multi-level shell CLI governance boundary permitting verified read-only `StatelessZeroDb` inspection subcommands while preserving fail-closed mutating CLI blocks |
| [ADR-0023](./adr/ADR-0023-workstation-local-git-hooks-manifest-boundary.md) | `v3.15.0` | Workstation-local `.git/hooks/*` excluded from Git-tracked `.cortex/managed.lock.json`, marker-driven local upgrades, N-1 legacy manifest tolerance/pruning & symlink-free linked `git worktree` hook resolution *(narrows `ADR-0001` / `ADR-0018`)* |
| [ADR-0024](./adr/ADR-0024-multi-preset-constitutions-and-personal-calibration.md) | `v3.18.0` | Orthogonal `--template` × `--preset` constitutions (`web-saas`/`systems-security`/`library-sdk`/`data-ml`/`minimal`), reconciled `PolicyControls` & decoupled `calibrate --personal` |
| [ADR-0025](./adr/ADR-0025-rule-pack-manifest-v1-1-and-pack-lifecycle.md) | `v3.18.0` | `RulePackManifest` v1.1 (`cortex-rule-pack-v1.1` SSHSIG, v1.0 N-1 byte-identical), atomic multi-pack receipts & `_cortex/adr.lock` sync, curated offline `--builtin` bundles, `list\|uninstall\|sign` (`StatelessZeroDb`) & `.cortex-pack` hardening |
| [ADR-0026](./adr/ADR-0026-curated-per-runner-srt-egress-allowlist.md) | `v3.18.0` | Closed 5-runner curated SRT `network.allowedDomains` allowlists, real-`srt` `deniedDomains: []`, `_cortex/**` sandbox parity, zero-egress `--test-cmd` & pre-`--worktree` `strictly_local` union |
| [ADR-0027](./adr/ADR-0027-subagent-readonly-grants-and-orphan-parent-reauth.md) | `v3.20.0` | Opt-in read-only Tier-2A subagent grants (`allow_subagents`, `<= 2h`, `b"allow_subagents:1\0"` N-1 MAC), `ProcInfo::start_time_token` (0 new `unsafe`), `/dev/tty` `cortex grant reauth-session` anti-rollback orphan parent attestations, 4-state `GrantCallerIdentity` & 3-state `<active_grants>` filtering |
| [ADR-0029](./adr/ADR-0029-decision-head-active-recall-boundary-and-parity.md) | `v3.20.0` | `DecisionHead` active-recall fail-safe boundary (SCIP skip only, never silencing active/revoked decisions), embedded BLAKE3 weight pin & provenance sidecar, repo-local `policy.lock.json` Tier-1 protection & two-tier `libm`-free / triple-target numeric parity *(narrows `ADR-0008` §2 & extends `ADR-0006` §1.4)* |
| [ADR-0030](./adr/ADR-0030-ugate-similarity-calibration-dual-text-and-unit-boundary.md) | `v3.20.0` | Normative `s_hat` anisotropy calibration (`0.72` floor) & uniform `256`-token query cap, `cleaned` vs. `raw_display` dual-text passive contract (zero-arg callables, exact `O(N)` span memoization, UAX #29 graphemes on `cleaned`, expanded Unicode terminators) & bounded physical unit-alias boundary *(narrows `ADR-0008` §1/§4 & `ADR-0015` §1)* |
| [ADR-0031](./adr/ADR-0031-opencode-zen-srt-egress-amendment.md) | `v3.20.2` | Narrow OpenCode Zen SRT egress allowlist amendment adding exact FQDN `opencode.ai` exclusively to `OPENCODE_CURATED_SRT_ALLOWED_DOMAINS` (`7` -> `8`-host curated union, excluding `opncd.ai`/`api.opencode.ai`/`models.dev`) and unconditionally pinning `OPENCODE_DISABLE_SHARE=1` across primary and `--test-cmd` invocations whenever `OpenCode` or `opencode.ai` is active *(narrows `ADR-0026` §1)* |
| [ADR-20261215-2C9408](./adr/ADR-20261215-2C9408-collision-safe-adr-identity-and-stamp-guard.md) | `v3.21.0` | Collision-safe CSPRNG ADR identity (`ADR-YYYYMMDD-<6HEX>`), automatic `suggested_adr_uid` provisioning in online/offline `cortex_steelman_challenge`, read-only `StatelessZeroDb` `cortex adr new-id` (`ADR-0022` `ReadOnlySafe`), and fail-closed `ADR_UID_COLLISION:` guard + single-connection transactional `adr_sync` with `--allow-restamp` & canonical `path_globs`/`risk_tags` trailer preservation |
| [ADR-20261215-927F01](./adr/ADR-20261215-927F01-interactive-harness-hooks-mcp-and-bootstrap-ipc.md) | `v3.21.0` | Interactive harness hook, bootstrap recall IPC (`RecallContextRequest.session_bootstrap`), and Category B MCP config boundaries across Claude Code (`{}` pass-through, `PowerShell`/`Workflow` matcher, `"onFailure": "block"`), Cursor (out-of-band `mcp_server_name` anti-spoofing, `.cursor/mcp.json` `${workspaceFolder}`, streaming `O(1)` `beforeReadFile`, `sessionStart` bootstrap recall & `< 1 ms` zero-RPC `beforeSubmitPrompt`), and Pi (`.pi/mcp.json` `"exposure": "direct"` & clean bounded `"description"`) *(narrows `ADR-0014`, `ADR-0016`, `ADR-0018`, `ADR-0020`)* |
| [ADR-20261215-0EC2C9](./adr/ADR-20261215-0EC2C9-headless-orchestrate-approval-and-tool-scope.md) | `v3.21.0` | Headless `cortex orchestrate` non-interactive approval and tool-scope boundaries for `--agent claude` (`--permission-mode dontAsk --allowedTools`) and `--agent pi` (verified-tree `--approve` vs `--no-approve` gating) *(narrows `ADR-0026`)* |
