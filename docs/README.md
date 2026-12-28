# CORTEX-OS Documentation Index

- **Version & Schema SSOT:** See [Versioning & Release Architecture](./internals/versioning-and-release-architecture.md#2-two-axis-versioning-single-source-of-truth).
- **Quick Links:** [Repository Home (`README.md`)](../README.md) · [How It Works](./how-it-works.md) · [Getting Started](./getting-started.md) · [Everyday Workflows](./everyday-workflows.md) · [CI & Teams](./ci-and-teams.md) · [Contributing](../CONTRIBUTING.md) · [Changelog](../CHANGELOG.md) · [Security Policy](../SECURITY.md)

---

## 1. User Guides

Start here—four crisp, plain-English guides with zero internal jargon:

| Guide | What You'll Learn |
| :--- | :--- |
| [How CORTEX-OS Works](./how-it-works.md) | 5-minute plain-English tour: core mental model, what lives in Git vs. `~/.cortex/`, why PIN approval exists, and glossary. |
| [Getting Started](./getting-started.md) | Tool comparison matrix (including when *not* to use CORTEX-OS), installation, 3-minute quickstarts for new and existing repos, and FAQ. |
| [Everyday Workflows](./everyday-workflows.md) | Short copy-paste recipes for teaching rules, writing & sealing ADRs, linking CI rules, handling blocked hooks, and upgrading. |
| [CI Governance & Team Setup](./ci-and-teams.md) | Wiring all 5 AI coding tools, GitHub Actions PR gate with SARIF, policy locks, maintainer SSH keys & multi-sig ADRs, self-hosted sync, and troubleshooting. |

---

## 2. Full Reference, Labs & Roadmap (`docs/internals/`)

Exhaustive CLI/MCP manuals, schemas, hands-on workshops, and planned v4 architecture:

| Reference | What It Covers |
| :--- | :--- |
| [Features & Full CLI Reference](./internals/features-and-cli-guide.md) | Complete reference for all 46 CLI commands (10 core in `cortex --help`, 36 visible in `cortex --help --all`, plus 10 hidden/internal), flags, environment variables, exit codes, and MCP tools/prompts. |
| [Integrations, CI Governance & Isolation](./internals/integrations-and-isolation.md) | Low-level harness layouts, OS sandbox profiles, background daemon lifecycle, full diagnostic matrix, and recovery procedures. |
| [Team & Multi-Discipline Governance](./internals/team-and-multi-discipline-governance.md) | Org/repo policy locks (`policy.lock.json`), maintainer RBAC, vetoes, multi-sig ADRs, and all 6 annotated YAML/TOML schemas. |
| [v4 Single `.cortex/` Directory Roadmap](./internals/v4-single-cortex-directory-roadmap.md) | Backward-compatible consolidation plan merging `_genesis/`, `_cortex/`, `.cortex/`, `.cortex-pack/`, and `policy.lock.json` into one `.cortex/` directory. |
| [Hands-On Antigravity (`agy`) Demo Lab](./internals/antigravity-demo-reproduction-guide.md) | End-to-end sample microservice workshop exercising hooks, MCP tools, grants, `ci-check`, `orchestrate`, and `upgrade` *(30–45 min hands-on)*. |

---

## 3. Deep Internals, Security & Releases (`docs/internals/`)

Written for security reviewers, architects, and contributors working on the Rust codebase:

| Specification | What It Covers |
| :--- | :--- |
| [Epistemic Acceptance Gates](./internals/epistemic-acceptance-gates.md) | Trust tiers (`PROVISIONAL` → `HUMAN_VERIFIED` → `CONSTITUTIONAL`), human PIN/SSHSIG verification, passive capture filtering, and evaluation suites. |
| [Architecture & Internal Mechanics](./internals/architecture-and-internals.md) | Under-the-hood SQLite schemas, lock-free RCU memory snapshots, local embeddings, hybrid retrieval, and encrypted relay internals. |
| [Security Hardening & Trust Boundaries](./internals/security-hardening-and-trust-boundaries.md) | Threat model, `#![forbid(unsafe_code)]` FFI isolation (`crates/cortex-sys`), 4-tier path protection, shell lexer, and sandbox hardening. |
| [Versioning & Release Architecture](./internals/versioning-and-release-architecture.md) | Two-axis product/schema versioning, compile-time build provenance, local CI tasks, and release pipeline. |

---

<a id="canonical-ssot-ownership-matrix"></a>
<details>
<summary><strong>Maintainer Reference: Canonical SSOT Ownership Matrix</strong></summary>

To prevent documentation drift, each cross-cutting topic has **one canonical owner**; other guides keep 1–2 sentence summaries and link here:

| Topic | Single Canonical Owner |
| :--- | :--- |
| **Mental Model, Core Concepts, File Layout & Glossary** | [How CORTEX-OS Works](./how-it-works.md) |
| **Installation, Quick Start, Comparisons & Onboarding** | [Getting Started](./getting-started.md) |
| **Daily Task Recipes & Copy-Paste Workflows** | [Everyday Workflows](./everyday-workflows.md) |
| **User-Facing CI, Tool Setup, Team Rollout & Troubleshooting** | [CI Governance & Team Setup](./ci-and-teams.md) |
| **Product Version, Schema Version & Release Tasks** | [Versioning & Release Architecture](./internals/versioning-and-release-architecture.md#2-two-axis-versioning-single-source-of-truth) |
| **CLI Subcommands (all 46), Flags, Exit Codes, Env Vars & MCP** | [Features & Full CLI Reference](./internals/features-and-cli-guide.md) |
| **Storage Schemas (v6), RCU, Daemon, Neural Runtime & Passive Filtering Internals** | [Architecture & Internal Mechanics](./internals/architecture-and-internals.md) |
| **Detailed Harness Layouts, CI/Sandboxes & Diagnostic Matrix** | [Integrations, CI Governance & Isolation](./internals/integrations-and-isolation.md) |
| **Threat Model, 4-Tier Path SSOT & Bypass Hardening** | [Security Hardening & Trust Boundaries](./internals/security-hardening-and-trust-boundaries.md) |
| **Policy Lockfile Internals, Org Floors & Team Schemas** | [Team & Multi-Discipline Governance](./internals/team-and-multi-discipline-governance.md) |
| **Epistemic Trust Tiers, Passive Policy & Quantitative Eval Gates** | [Epistemic Acceptance Gates](./internals/epistemic-acceptance-gates.md) |
| **Single `.cortex/` Root Directory Consolidation Plan (v4)** | [v4 Single `.cortex/` Directory Roadmap](./internals/v4-single-cortex-directory-roadmap.md) |
| **Contributor DCO, Modularity Ratchet & PR Gates** | [Contributing Guide](../CONTRIBUTING.md) |
| **Complete Sealed ADR Registry (`ADR-0001..ADR-20261228-286FA6`)** | [Sealed Architecture Decision Records](#sealed-architecture-decision-records) *(below)* |

</details>

---

## Sealed Architecture Decision Records

Sealed `HUMAN_VERIFIED` ADRs in `docs/adr/` document every major architectural decision in CORTEX-OS itself and are strictly append-only and cryptographically immutable (`stamped_blake3` / `cortex_bound_blake3`). This section is the **sole** canonical ADR registry across all living documentation.

<details>
<summary><strong>Browse all 73 sealed ADRs (ADR-0001 .. ADR-20261228-286FA6)</strong></summary>

| UID | Release | Summary |
| :--- | :---: | :--- |
| [ADR-0001](./adr/ADR-0001-cortex-upgrade.md) | `v3.5.0` | Non-destructive `cortex upgrade`, `.cortex/managed.lock.json` ownership manifest & out-of-tree backups |
| [ADR-0002](./adr/ADR-0002-scoped-access-grants.md) | `v3.7.0` | Scoped human-approved access grants (`cortex grant`) & 4-tier deny-overrides-allow model *(superseded by `ADR-20261223-812C58`)* |
| [ADR-0003](./adr/ADR-0003-multi-developer-governance-enforcement.md) | `v3.7.1` | Enforcement vs. personal cognitive separation, `policy.lock.json` v1.1 & live context-scoped governance |
| [ADR-0004](./adr/ADR-0004-domain-scoped-maintainer-rbac-and-multisig-adrs.md) | `v3.7.1` | Domain-scoped maintainer RBAC, veto policies, multi-sig Git ADRs (`cortex_sigs`) & uniform quorum-1 closure |
| [ADR-0005](./adr/ADR-0005-schema-v4-strict-governance-and-layered-ancestry.md) | `v3.8.0` | SQLite Migration v4 namespace isolation, layered OS peer ancestry & 6-harness boundaries *(superseded by `ADR-20261223-80D037`; companions `ADR-20261223-169E42`, `ADR-20261223-6C3FEB`)* |
| [ADR-0006](./adr/ADR-0006-triple-target-neural-runtime-and-cortex-sys.md) | `v3.8.0` | Triple-target neural `multilingual-e5-small` runtime, `StatelessZeroDb` capability guard & `crates/cortex-sys` FFI isolation |
| [ADR-0007](./adr/ADR-0007-pinned-model-installer-and-lockfile-trust-root.md) | `v3.8.1` | Pinned model installer, embedded `toolchains.lock.json` trust root & ORT `1.31.0`/`api-31` alignment |
| [ADR-0008](./adr/ADR-0008-language-agnostic-ugate-e5-decision-head.md) | `v3.9.0` | Language-agnostic U-Gate v2 (`0` static language files), pure-Rust `DecisionHead` & neural capability gate *(superseded by `ADR-20261223-DC0E2E`)* |
| [ADR-0009](./adr/ADR-0009-schema-v5-shadow-buffer-and-atomic-supersedes.md) | `v3.9.0` | SQLite Schema v5 shadow buffer, 4-path atomic `SUPERSEDES` & 6/6-harness `cortex_teach_rule` *(superseded by `ADR-20261224-10203A`; companion `ADR-20261224-EC704B`)* |
| [ADR-0010](./adr/ADR-0010-exact-cortex-path-ssot-and-zero-collision-defaults.md) | `v3.9.1` | Universal `cortex-core` protected-path SSOT (`23` filenames, `6` exact paths) & zero generic-dir collisions |
| [ADR-0011](./adr/ADR-0011-user-configurable-repo-path-policy-and-ratchet.md) | `v3.10.0` | User-configurable repository path policy (`policy.lock.json` v1.2), glob-subsumption ratchet & `cortex policy` CLI |
| [ADR-0012](./adr/ADR-0012-model-only-lockfile-and-ecosystem-scip-delegation.md) | `v3.11.0` | Model-only `toolchains.lock.json`, ecosystem SCIP indexer delegation & hardened macOS/Linux SCIP sandboxes |
| [ADR-0013](./adr/ADR-0013-governed-scip-egress-sensitivity.md) | `v3.11.2` | Governed SCIP egress sensitivity (`scip_sensitivity` ceiling, `strictly_local` floor & instant read-time revocation) |
| [ADR-0014](./adr/ADR-0014-cross-harness-pretooluse-boundary-hardening.md) | `v3.13.0` | Cross-harness `PreToolUse` execution-boundary hardening, secret-sweep defense & read-only fast-path parity |
| [ADR-0015](./adr/ADR-0015-ugate-negation-safe-drop-duplicate.md) | `v3.13.0` | Negation-safe U-Gate v2 `DropDuplicate` requiring canonical unit-normalized verbatim equivalence |
| [ADR-0016](./adr/ADR-0016-six-harness-verified-stop-transcript-sync.md) | `v3.13.0` | Six-harness verified, workspace-bound passive `Stop`-hook transcript sync & harness-scoped IPC |
| [ADR-0017](./adr/ADR-0017-capability-scoped-readonly-research-delegation.md) | `v3.13.0` | Capability-scoped read-only research delegation & `define_subagent` anti-shadowing *(superseded by `ADR-0019`)* |
| [ADR-0018](./adr/ADR-0018-managed-lock-profile-and-customization-lifecycle.md) | `v3.14.0` | N-1-safe `.cortex/managed.lock.json` profile persistence, `--resolve` customization merges & offline 3-way merge bases |
| [ADR-0019](./adr/ADR-0019-execution-plane-delegation-boundary.md) | `v3.15.0` | Execution-plane delegation boundary retiring prose scanning on delegation tools while keeping structural guards |
| [ADR-0020](./adr/ADR-0020-workspace-first-path-tier-architecture.md) | `v3.15.0` | Workspace-first 4-tier `Tier × Operation` path architecture (`1A/1B/1C`, `2A/2B`, opt-in Tier-3 external host policy) |
| [ADR-0021](./adr/ADR-0021-workspace-default-local-reversible-git.md) | `v3.15.0` | Workspace-default bounded local reversible Git writes (`add`/`commit`/`branch`/`switch -c`/`stash`) & policy lock |
| [ADR-0022](./adr/ADR-0022-clap-derived-shell-cli-governance-boundary.md) | `v3.15.0` | Clap-derived shell CLI governance boundary allowing verified read-only `StatelessZeroDb` commands while blocking mutations |
| [ADR-0023](./adr/ADR-0023-workstation-local-git-hooks-manifest-boundary.md) | `v3.15.0` | Workstation-local `.git/hooks/*` excluded from Git-tracked `.cortex/managed.lock.json` with worktree-safe upgrades |
| [ADR-0024](./adr/ADR-0024-multi-preset-constitutions-and-personal-calibration.md) | `v3.18.0` | Orthogonal `--template` × `--preset` constitutions (`web-saas`/`systems-security`/etc.) & decoupled `calibrate --personal` |
| [ADR-0025](./adr/ADR-0025-rule-pack-manifest-v1-1-and-pack-lifecycle.md) | `v3.18.0` | `RulePackManifest` v1.1 SSHSIG signing, atomic pack receipts, curated `--builtin` bundles & `.cortex-pack` hardening |
| [ADR-0026](./adr/ADR-0026-curated-per-runner-srt-egress-allowlist.md) | `v3.18.0` | Closed 5-runner curated SRT network egress allowlists, zero-egress `--test-cmd` & `strictly_local` union |
| [ADR-0027](./adr/ADR-0027-subagent-readonly-grants-and-orphan-parent-reauth.md) | `v3.20.0` | Opt-in read-only Tier-2A subagent grants (`<= 2h`), start-time-pinned PID-1 orphan parent re-authentication & 4-state caller classification |
| [ADR-0029](./adr/ADR-0029-decision-head-active-recall-boundary-and-parity.md) | `v3.20.0` | `DecisionHead` active-recall fail-safe boundary (SCIP skip only), embedded BLAKE3 weight pin & triple-target parity |
| [ADR-0030](./adr/ADR-0030-ugate-similarity-calibration-dual-text-and-unit-boundary.md) | `v3.20.0` | Normative `s_hat` calibration, `cleaned` vs. `raw_display` dual-text passive contract & physical unit-alias boundary |
| [ADR-0031](./adr/ADR-0031-opencode-zen-srt-egress-amendment.md) | `v3.20.2` | Narrow OpenCode Zen SRT allowlist amendment (`opencode.ai`) with unconditional `OPENCODE_DISABLE_SHARE=1` |
| [ADR-20261215-2C9408](./adr/ADR-20261215-2C9408-collision-safe-adr-identity-and-stamp-guard.md) | `v3.21.0` | Collision-safe CSPRNG ADR IDs (`ADR-YYYYMMDD-<6HEX>`), read-only `cortex adr new-id` & stamp collision guard |
| [ADR-20261215-927F01](./adr/ADR-20261215-927F01-interactive-harness-hooks-mcp-and-bootstrap-ipc.md) | `v3.21.0` | Interactive harness hook parity, session bootstrap recall IPC & anti-spoofing MCP config across Claude, Cursor & Pi |
| [ADR-20261215-0EC2C9](./adr/ADR-20261215-0EC2C9-headless-orchestrate-approval-and-tool-scope.md) | `v3.21.0` | Headless `cortex orchestrate` non-interactive approval and tool-scope boundaries for `--agent claude` and `--agent pi` |
| [ADR-20261219-BF757B](./adr/ADR-20261219-BF757B-verified-transcript-session-provenance.md) | `v3.23.0` | Typed `IngestOrigin` verified-transcript provenance, canonical session collapsing & two-slot distinctness |
| [ADR-20261219-DF5688](./adr/ADR-20261219-DF5688-shadow-corroboration-precision.md) | `v3.23.0` | Calibrated Tier-2 shadow corroboration (`τ = 0.93`), 4-way match classification & unclipped `shadow_variant` review evidence |
| [ADR-20261219-FAACBC](./adr/ADR-20261219-FAACBC-hitl-archive-on-reject-and-reproposal-cooldown.md) | `v3.23.0` | Atomic HITL archive-on-reject (`PROVISIONAL -> ARCHIVED`) & deadlock-free 30-day passive re-proposal cooldown |
| [ADR-20261222-29EB87](./adr/ADR-20261222-29EB87-tiered-peer-ancestry-trust-and-reauth-hello.md) | `v3.23.0` | Decoupled 3-tier OS peer ancestry trust, live daemon reauth alignment & POSIX `getpwuid_r` home resolution |
| [ADR-20261222-2B1AED](./adr/ADR-20261222-2B1AED-readonly-adr-health-and-reality-drift-contract.md) | `v3.23.0` | Agent-callable `ReadOnlySafe` `cortex adr health`, advisory `DOC-14` check & deterministic codebase-reality drift detection |
| [ADR-20261222-BD73E9](./adr/ADR-20261222-BD73E9-epistemic-adr-frontmatter-amendments-and-schema-v6.md) | `v3.23.0` | YAML 1.2 `yaml_lite` parity, conditionally bound epistemic ADR frontmatter (`amends`, `exclude_path_globs`), Schema v6 & `cortex adr amend` |
| [ADR-20261222-9807F7](./adr/ADR-20261222-9807F7-signed-adr-lifecycle-ledger-and-review.md) | `v3.23.0` | Signed Git ADR lifecycle ledger (`_cortex/adr_lifecycle.json`), solo host-local MAC pin, offline revocation parity & `cortex adr review` |
| [ADR-20261223-4A6AF8](./adr/ADR-20261223-4A6AF8-bidirectional-steelman-and-draft-adr-boundary.md) | `v3.23.0` | Bi-directional Steelman dialectic, confined `PROVISIONAL` `draft_adr_path` audit & `cortex-adr-adversarial-review` MCP prompt |
| [ADR-20261223-63CB25](./adr/ADR-20261223-63CB25-active-conflicts-graph-h12-revisions-and-consolidate-clauses.md) | `v3.23.0` | Active `CONFLICTS_WITH` graph (`cortex adr conflict`), `edge_revisions` `H12` redaction & 3-tier `cortex consolidate` classification |
| [ADR-20261223-BF2BA3](./adr/ADR-20261223-BF2BA3-ugate-v2-structural-hygiene-exact-uid-dedup-and-burst-cap.md) | `v3.23.0` | U-Gate v2 structural prefiltering hygiene, exact-UID `DropDuplicate` authorization & per-block shadow burst cap (`8`) |
| [ADR-20261223-44AC36](./adr/ADR-20261223-44AC36-consolidate-zero-model-shadow-controls-and-subagent-quarantine.md) | `v3.23.0` | Zero-model `cortex consolidate --show-shadow` / `--dismiss-shadow` fast paths & unconditional binary subagent quarantine |
| [ADR-20261223-98F827](./adr/ADR-20261223-98F827-readonly-mcp-adr-health-bridge.md) | `v3.23.0` | Read-only daemon-backed 6th MCP tool (`cortex_adr_health`) over additive UDS IPC with offline fallback & `H12` sanitization |
| [ADR-20261223-80D037](./adr/ADR-20261223-80D037-namespace-isolated-storage-and-epistemic-provenance.md) | `v3.23.0` | Namespace-isolated SQLite authority, atomic veto downgrade, relay constitutional immunity & typed `ApprovalAttestation` *(supersedes `ADR-0005`)* |
| [ADR-20261223-169E42](./adr/ADR-20261223-169E42-tier-a-pid1-trusted-session-roots.md) | `v3.23.0` | Tier-A PID-1 trusted session root allowlist, multiplexer exclusion & `O_NOFOLLOW` trusted-root checks *(extracted from `ADR-0005`)* |
| [ADR-20261223-6C3FEB](./adr/ADR-20261223-6C3FEB-per-harness-internal-runtime-path-isolation.md) | `v3.23.0` | 6×6 per-harness internal `$HOME` runtime path isolation with `O_NOFOLLOW`, EUID & secret carve-outs *(extracted from `ADR-0005`)* |
| [ADR-20261223-812C58](./adr/ADR-20261223-812C58-scoped-access-grants-engine-and-lifecycle.md) | `v3.23.0` | Scoped access grants engine, `BLAKE3_keyed` MAC workstation store, two-phase enforcement & `DOC-12` audit *(supersedes `ADR-0002`)* |
| [ADR-20261223-DC0E2E](./adr/ADR-20261223-DC0E2E-ugate-v2-foundation-and-neural-e5-gate.md) | `v3.23.0` | Language-agnostic U-Gate v2 foundation (`0` static lexicons), abugida-aware prefilter & `is_neural_e5()` gate *(supersedes `ADR-0008`)* |
| [ADR-20261224-10203A](./adr/ADR-20261224-10203A-atomic-supersedes-promotion-teach-rule-and-hitl-ssot.md) | `v3.23.0` | Unified atomic `PROMOTE_TEACH_RULE` + `SUPERSEDES` transaction, `H12` redaction & sole HITL SSOT *(supersedes `ADR-0009`)* |
| [ADR-20261224-EC704B](./adr/ADR-20261224-EC704B-shadow-buffer-storage-bounds-eviction-and-quarantine.md) | `v3.23.0` | Tier-2 `shadow_rule_candidates` schema, Q8 embeddings, 3-level eviction bounds, 14-day TTL & subagent quarantine *(extracted from `ADR-0009`)* |
| [ADR-20261224-1C58C2](./adr/ADR-20261224-1C58C2-init-full-power-setup.md) | `v3.23.0` | Opt-in `cortex init --full-power` setup: PIN-confirmed `scip_sensitivity: shareable` & pinned `multilingual-e5-small` install |
| [ADR-20261225-3CBE7C](./adr/ADR-20261225-3CBE7C-adr-stamp-default-db-sync-and-stateless-no-db.md) | `v3.23.0` | Default DB-synced `cortex adr stamp --staged` (DB-before-Markdown commit) & pure stateless `--no-db` co-signing mode |
| [ADR-20261225-7E6822](./adr/ADR-20261225-7E6822-ugate-decision-isolation-and-rule-supersedes-guard.md) | `v3.23.0` | Isolate sealed `Decision`/`Axiom` ADRs from passive U-Gate conflicts & enforce `DECISION_SUPERSEDES_FORBIDDEN` on rule promotions |
| [ADR-20261225-461687](./adr/ADR-20261225-461687-ugate-conflict-cooldown-and-burst-cap.md) | `v3.23.0` | Passive U-Gate v2 `EscalateConflict` 30-day rejection cooldown & zero-partial-write per-block conflict cap (`4`) |
| [ADR-20261225-3DE7CC](./adr/ADR-20261225-3DE7CC-scip-ceiling-parent-controls-floor-parity.md) | `v3.23.0` | Fail-closed `policy.lock.json` `parent_controls_floor` parity across all SCIP sensitivity ceiling callers & `DOC-05` |
| [ADR-20261225-4142C7](./adr/ADR-20261225-4142C7-adr-stamp-solo-quorum-and-team-unsigned-guard.md) | `v3.23.0` | Risk-aligned unchanged-ADR quorum checks & pre-TTY rejection of unsigned team drafts in DB-sync `adr stamp` |
| [ADR-20261225-0DADD2](./adr/ADR-20261225-0DADD2-structural-rust-modularity-v2.md) | `v3.23.0` | Structural Rust Modularity v2: clippy cognitive complexity (`35`), cohesive `750/1,200` file caps & per-function shrink-only ratchet |
| [ADR-20261226-DFBCAB](./adr/ADR-20261226-DFBCAB-readonly-cli-lint-and-scoped-doctor-filters.md) | `v3.23.0` | Agent-callable `StatelessZeroDb` `cortex lint` (`--health`, `--diff`, `--only`) & scoped `cortex doctor --only\|--verbose` filters |
| [ADR-20261226-5F1F4E](./adr/ADR-20261226-5F1F4E-pure-rust-sha2-hardware-acceleration.md) | `v3.23.0` | Pure-Rust hardware-accelerated `sha2` (`0.11`, zero `unsafe`/asm) behind `Sha256Hasher` & unconditional `DOC-05` verification |
| [ADR-20261226-DEAFC9](./adr/ADR-20261226-DEAFC9-human-only-readonly-cortex-inbox.md) | `v3.23.0` | Human-only read-only `cortex inbox` (`SqliteOnlyZeroModel`, zero sidecars, unified pending HITL/grants/drafts/shadow view) |
| [ADR-20261226-64B33E](./adr/ADR-20261226-64B33E-loopback-ui-single-use-bootstrap-nonce.md) | `v3.23.0` | Loopback `cortex ui` single-use 60s `#bootstrap=` nonce exchange, 3-strike lockout & preserved `H12` browser isolation |
| [ADR-20261226-7C2B59](./adr/ADR-20261226-7C2B59-retire-duplicate-cli-commands.md) | `v3.23.0` | Retire duplicate CLI commands (`bootstrap`, `adr revoke`, `critic --synthesize-rule`) behind hidden stubs & grouped `--help` |
| [ADR-20261226-475637](./adr/ADR-20261226-475637-cxsnap38-decision-passage-indexing.md) | `v3.23.0` | `CXSNAP38` snapshot magic bump with `## Decision`-first balanced ADR passage indexing & thread-safe atomic snapshot writes |
| [ADR-20261226-BA394F](./adr/ADR-20261226-BA394F-adr-authoring-ergonomics-and-safe-depends-on.md) | `v3.23.0` | Human-only `cortex adr new`, read-only `adr new-id --template`, safe outbound 1-hop `depends_on:`, `8 KiB` draft cap & `spec to-adr` safety |
| [ADR-20261226-029805](./adr/ADR-20261226-029805-bidirectional-rule-enforces-and-enforcement-badges.md) | `v3.23.0` | Rule-side `enforces:` schema, unified rule severity/visibility inventory, `Enforced in CI`/`Advisory` badges & 4 rule-link drift checks |
| [ADR-20261227-23206D](./adr/ADR-20261227-23206D-ci-check-sarif-adr-attribution.md) | `v3.23.0` | Hardened `cortex ci-check` `SARIF 2.1.0` & JSON governing-ADR attribution verified lazily from `<effective_base>` with `H12` suppression |
| [ADR-20261227-EB62D3](./adr/ADR-20261227-EB62D3-direct-snap-rejected-options-and-draft-depends-on.md) | `v3.23.0` | Direct-snapshot rejected-option Steelman recall (bypassing distillation, DF/IDF-gated) & Stage-5 draft `depends_on:` audit parity |
| [ADR-20261227-84F0B9](./adr/ADR-20261227-84F0B9-zero-write-vanilla-adr-onboarding-and-import.md) | `v3.23.0` | Zero-write `--vanilla` ADR health/portal onboarding for existing Nygard/MADR repos, confined `--dir` & human-only `cortex adr import` |
| [ADR-20261227-E037AA](./adr/ADR-20261227-E037AA-buffer-only-passive-shadow-and-inbox-signal.md) | `v3.23.0` | Buffer-only passive Tier-2 shadow corroboration (`0` passive Tier-1 writes), zero-model Q8 clustering, explicit `--stage-shadow` & quiet `cortex inbox` footer |
| [ADR-20261228-A1E4E5](./adr/ADR-20261228-A1E4E5-proportionate-pretooluse-shell-guardrail-boundary.md) | `v3.23.0` | Proportionate `PreToolUse` shell and inline-script guardrail boundary retiring speculative adversarial WAF heuristics while preserving direct guardrails |
| [ADR-20261228-286FA6](./adr/ADR-20261228-286FA6-vanilla-adr-discovery-boilerplate-and-parser-amendment.md) | `v3.23.0` | Vanilla ADR 8-path opt-in auto-discovery, zero-FP boilerplate template filter, annotated date/status parser refinements & `UNSPECIFIED` stage label |

</details>
