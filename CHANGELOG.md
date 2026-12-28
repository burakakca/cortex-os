# Changelog

All notable changes in this project are documented in accordance with [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html). For architectural details on the 4-layer release pipeline, see [Versioning and Release Engineering](docs/versioning-and-release-architecture.md).

## Two-Axis Single Source of Truth (`Two-Axis SSOT`) Policy

1. **Axis 1 — Product and Binary Version (`SemVer` — `v3.24.0`):**
   - Defined solely in `[workspace.package].version` in root `Cargo.toml` and propagated at compile time via `env!("CARGO_PKG_VERSION")` and `crates/cortex-cli/build.rs` (`CORTEX_BUILD_VERSION`, `CORTEX_GIT_SHA`, `CORTEX_GIT_DESCRIBE`) to all CLI, MCP (`serverInfo.version`), native agent plugins (`plugin.json`, `gemini-extension.json`), `SARIF 2.1.0` (`driver.version`), and `doctor` / `status` surfaces. Internal workspace crates (`cortex-sys`, `cortex-core`, `cortex-admin`) are `publish = false` (`ADR-0011`).
   - Advances via Conventional Commits: `feat` -> **MINOR** (`3.x.0`), `fix` / `perf` / `security` -> **PATCH** (`3.x.y`), `BREAKING CHANGE` or `!:` -> **MAJOR** (`x.0.0`).
2. **Axis 2 — Decoupled Storage and Wire Schema Contract (`CORTEX_SCHEMA_VERSION = "3.6.0"`, Migration v6 / `user_version = 6`):**
   - `CORTEX_SCHEMA_VERSION` (`cortex.sqlite` `user_version = 6` / `cortex_code.sqlite`), `policy.lock.json` (`schema_version = "1.3"`, preserving N-1 verification compatibility), `PROTOCOL_VERSION` (`0600` UDS IPC), `CXSNAP37` / `CXEMB33` binary headers, and `toolchains.lock.json` (`schema_version = "3.8.0"`) are intentionally decoupled from the product version.
   - Upgrading older (`user_version < 6`) databases to `3.6.0` (`ADR-20261222-BD73E9`) runs automatically with a verified `0600` `O_NOFOLLOW` SQLite Online Backup (`$CORTEX_HOME/backups/cortex-pre-v6-<utc-ts>.sqlite`), `PRAGMA integrity_check`, atomic rollback on failure, and `restore_pre_v6_backup` recovery.

---

## [3.24.0] - 2026-12-28

### Added
- feat(frontdoor): add composite GitHub Action, TypeScript payments showcase, and OSS proof README (`8e6d6f1`)
- feat(harnesses): add typed PreToolUse DenialKind guidance and secret key-extension glob hardening (`d87f79d`)
- feat(cli): add two-tier root --help with --all full view (`843f21a`)
- feat(ugate): decouple passive shadow buffer from HITL inbox (ADR-20261227-E037AA) (`3062f5a`)
- feat(retrieval): add bounded multi-clause decomposition with per-clause OOD and SCIP chatter isolation (`7467778`)
- feat(retrieval,scip): harden stale/unindexed SCIP precision, .git/HEAD cache, and CacheKey coherence (`434ab25`)
- feat(retrieval): calibrate stratified short-node hubness and acyclic FTS/vector corroboration (`94e7206`)
- feat(ui,tui): render rule enforces links and H12-scoped ADR enforcement badges (`6d8a0a8`)
- feat(core,cli): add zero-write vanilla ADR onboarding, --dir confinement, and cortex adr import (ADR-20261227-84F0B9) (`5156284`)
- feat(core,cli): add direct-snapshot rejected-option Steelman recall and draft depends_on parity (ADR-20261227-EB62D3) (`d93c67c`)
- feat(ci): add hardened SARIF and JSON governing-ADR attribution (ADR-20261227-23206D) (`5fc911d`)
- feat(adr): add bidirectional rule enforces schema and H11/H12-safe enforcement badges (`8bbf698`)
- feat(adr,core,cli): add adr new, safe outbound depends_on, 8 KiB draft cap, and spec to-adr hardening (ADR-20261226-BA394F) (`cf9c0b5`)
- feat(retrieval): upgrade snapshot codec to CXSNAP38 with Decision-first passage indexing (`9069e78`)

### Fixed
- fix(vanilla-adr): expand auto-discovery, zero-FP template filter, and status/date parsing (ADR-20261228-286FA6) (`1871f45`)
- fix(ugate): strip host settings envelopes, CLI telemetry, and authorized UID citations (`c073f93`)

### Changed
- refactor(harnesses): implement proportionate PreToolUse shell guardrail boundary (ADR-20261228-A1E4E5) (`17ad47a`)
- refactor(adr,ci,mcp): extract shared stamped-ADR verifier and harden rule, overview, and MCP health boundaries (`b9ae5dc`)
- refactor(harnesses,mcp): tighten core skills, full rule lifecycle, pointer-first Cursor .mdc, and MCP prompts (`832435b`)

### Documentation
- docs(adr): seal ADR-20261228-286FA6 (`9d21ce1`)
- docs(adr): seal ADR-20261228-A1E4E5 (`7b605cb`)
- docs(rustdoc): fix intra-doc links, clean module headers, and add doc-check gate (`15c31a0`)
- docs: consolidate user guides, move internals, and add v4 .cortex roadmap (`f05837c`)
- docs: polish front-door positioning and layer human-first guides (`a9ee930`)
- docs(adr): seal ADR-20261227-84F0B9 (`2c52d82`)
- docs(adr): seal ADR-20261227-EB62D3 (`83602b1`)

## [3.23.0] - 2026-12-26

### Security
- fix(security,stop,init): harden ancestry/grant/dedup guards, Stop concurrency, and full-power init (`023c84d`)

### Added
- feat(cli,core): retire duplicate CLI commands behind StatelessZeroDb stubs (ADR-20261226-7C2B59) (`c9de464`)
- feat(cli,admin): upgrade cortex tui/ui consoles, bootstrap nonce, and init summary (`228d76b`)
- feat(cli): add grouped --help, cortex inbox, TTY status, and harness handoffs (`08f9144`)
- feat(cli,core): add ReviewCard, cortex lint, parallel doctor/sha2, and RO consolidate (`26c4baa`)
- feat(cli,core): add shared fmt/JSON contract, fix 6 CLI bugs, and zero-ADR perf wins (`157b6ad`)
- feat(modularity,ci): enforce Structural Rust Modularity v2 and generalized zero-unsafe boundary (ADR-20261225-0DADD2) (`a45ad61`)
- feat(modularity,ci): enforce Structural Rust Modularity v2 and generalized zero-unsafe boundary (ADR-20261225-0DADD2) (`01f1f8d`)
- feat(ugate): enforce 30-day rejection cooldown, two-stage conflict burst cap, and suppression accounting (ADR-20261225-461687) (`0c6f4d7`)
- feat(ugate,promote): isolate Decision/Axiom ADRs in passive U-Gate and forbid non-Decision SUPERSEDES (ADR-20261225-7E6822) (`d2005ba`)
- feat(mcp,scip): bound non-recall SCIP queries and add zero-distortion degradation telemetry (`4041218`)
- feat(telemetry): add observed span, exact cap detection, windowed HITL stats, and Stop noop clarity (`95dcff3`)
- feat(adr): default cortex adr stamp --staged to DB sync and add pure --no-db (ADR-20261225-3CBE7C) (`c4ba62e`)
- feat(init): opt-in Full-Power Setup (PIN-confirmed shareable SCIP + pinned e5-small) (`79e411e`)
- feat(mcp): implement read-only daemon-backed cortex_adr_health bridge (ADR-20261223-98F827) (`936ce24`)
- feat(consolidate): zero-model --show-shadow/--dismiss-shadow, subagent quarantine, and grouped stdout (`4d1ea6b`)
- feat(ugate): structural prefilter hygiene, exact-UID dedup, and per-block shadow burst cap (`12bf0c1`)
- feat(conflicts): active CONFLICTS_WITH graph, H12 edge_revisions, adr conflict & consolidate clauses (`f24ea2e`)
- feat(steelman): bi-directional dialectic, confined draft_adr_path, Socratic epistemic tags & epistemic evals (`6b11025`)
- feat(adr): signed Git lifecycle ledger, CXSNAP37 snapshots, offline parity & adr review (`9b2cb2e`)
- feat(adr): epistemic frontmatter, additive schema v6 (3.6.0), H12 recall parity & adr amend (`544bd5a`)
- feat(adr): add pre-seal review cards, blocking pre-stamp lint, axiom coherence, and repo-grounded risk lenses (`0f3347d`)
- feat(adr): add read-only cortex adr health and advisory DOC-14 check (`016fd14`)
- feat(ancestry): implement decoupled 3-tier peer ancestry trust and live daemon reauth alignment (`9e439cc`)
- feat(sys): add authoritative getpwuid_r home_dir_for_uid helper (`595af0e`)
- feat(macos): add Developer ID release signing, launchd kickstart, and detached serve (`e2edf44`)
- feat(governance): atomically archive rejected HITL targets and enforce 30-day shadow re-proposal cooldown (`8e55fa0`)
- feat(shadow): calibrate corroboration precision, live-promotion hygiene, unclipped evidence, and blocking eval gate (`9673eba`)
- feat(shadow): enforce verified-transcript session provenance, adoption, and two-slot distinctness (`f976a7b`)
- feat(shadow): surface HV and constitutional review evidence, metadata flags, and pre-PIN constitutional warning (`dcc8626`)
- feat(eval): add report-only corroboration precision suite, E5 histogram dump, and 30d review telemetry (`c37e6a0`)
- feat(hitl): render lossless review evidence before PIN with TOCTOU binding (`d36ecc9`)

### Fixed
- fix(doctor): ignore mise shim proxies in DOC-11 PATH shadowing check (`153188e`)
- fix(ugate,retrieval,rcu): tighten U-Gate/promote isolation, FTS/revoked recall, and RCU top-k/IVF (`33ce34f`)
- fix(adr): align ExistingHumanVerifiedUnchanged quorum to node risk and reject unsigned team stamps (ADR-20261225-4142C7) (`8c37197`)
- fix(scip,drift): enforce parent_controls_floor SCIP ceiling parity and bounded drift timeouts (ADR-20261225-3DE7CC) (`175b1c1`)
- perf(stop): overlap Stop transcript sync and Tier-1 snapshot stages with fail-closed zero-AST and exempt-diff skips (`93b5c98`)
- fix(scip): preserve total_changes on busy drop, time pre-stamp wait, and tighten guard/cache telemetry (`fa9dfb9`)
- perf(scip): fix FTS5 join inversion, bound lock waits, prewarm on HELLO, and add SCIP telemetry (`1fa1852`)
- fix(adr-health): exempt historical evolved amends and resolve polyglot module splits (`c4c09b0`)
- fix(adr-health): filter optional governance citations, add bloat/glob-fanout lints, and anchor SCIP probes (`b1928f5`)
- fix(ugate): strip compaction/metadata transcript envelopes and structural CLI echo lines (`b4e1c15`)
- fix(adr-health): tighten SCIP impl-descriptor and owner precision (`aafebd9`)
- fix(epistemic): harden recall recency, relation-aware graph, local adr lint, veto recall, and steelman freshness (`e3e9a34`)
- fix(ancestry): harden MCP reserved-prefix downgrade, trim fallback traces, and expand live VC tests (`bea2fe1`)
- fix(ancestry): resolve review findings, extract test modules, and complete VC coverage (`4e200be`)
- fix(scip,xml,dedup): fix XML text escaping, SCIP doc/relation formatting, FTS5 diacritics, and symbol dedup (`ddec2d6`)
- fix(transcript,telemetry,scip): accept Antigravity USER_EXPLICIT turns and harden quality telemetry (`14c4f2b`)
- fix(db): roll back open transactions and discard poisoned handles on pooled connection drop (`b1608e4`)
- fix(shadow): harden buffer quotas, provisional dedup, async subagent guard, model-drift purge, and Q8 skip telemetry (`e7dcb41`)
- fix(consolidate): replace bulk shadow staging with explicit --stage-shadow on shared promotion helper (`39cc514`)
- fix(shadow): make promotion idempotent with generation slots and ingest fault isolation (`8e99306`)

### Changed
- refactor(modularity): reduce production cognitive complexity to <= 35 across workspace (`5e4afd8`)
- refactor(ancestry): deduplicate reserved-trace sentinel, simplify peer tier match, and preserve Unverified startup reasons (`e091481`)
- refactor: split shadow corroboration, review evidence, and ingest worker modules for check-modularity (`b3c4f11`)

### Documentation
- docs(adr): seal ADR-20261226-7C2B59 (`1e90022`)
- docs(adr): seal ADR-20261226-64B33E (`5c94479`)
- docs(adr): seal ADR-20261226-DEAFC9 (`4496c33`)
- docs(adr): seal ADR-20261226-DFBCAB and ADR-20261226-5F1F4E (`2ff1a6d`)
- docs(living): sync modularity v2, SCIP ceiling parity, and team ADR stamp governance docs (`4558c81`)
- docs(adr): seal ADR-20261225-3DE7CC, ADR-20261225-4142C7, and ADR-20261225-0DADD2 (`ca033b2`)
- docs(living): register ADR-20261225-7E6822 and ADR-20261225-461687, sync SCIP/telemetry/U-Gate/Stop living docs, and gate test-only re-export (`66e1e55`)
- docs(adr): seal ADR-20261225-461687 (`0079f9e`)
- docs(adr): seal ADR-20261225-7E6822 (`4a8db7e`)
- docs(readme): register ADR-20261224-10203A and ADR-20261224-EC704B; mark ADR-0009 superseded (`0a5e9d8`)
- docs(adr): draft provisional ADR for cortex init full-power setup (`a605cf8`)
- docs: add optional full-power setup step and SCIP/rule visibility FAQ (`75fe236`)
- docs(adr): supersede ADR-0009 with focused ADR-20261224-10203A and ADR-20261224-EC704B (`1ff87d9`)
- docs(adr): supersede ADR-0008 with focused ADR-20261223-DC0E2E (`8dbae0a`)
- docs(adr): supersede unscoped ADR-0002 with focused ADR-20261223-812C58 (`c4dae3a`)
- docs(adr): record ADR-0005 supersession in lifecycle ledger (`abf8ce5`)
- docs(adr): decompose and supersede ADR-0005 into three atomic ADRs (`e860834`)
- docs(adr): deprecate ADR-0017 via lifecycle ledger (superseded by ADR-0019) (`e69f1cf`)
- docs(adr): seal ADR-20261223-98F827 (`a8b1c97`)
- docs(adr): seal ADR-20261223-BF2BA3 and ADR-20261223-44AC36 (`896bf17`)
- docs(adr): seal ADR-20261223-63CB25 (`62fc901`)
- docs(adr): seal ADR-20261223-4A6AF8 (`b395713`)
- docs(adr): seal ADR-20261222-9807F7 (`b113b26`)
- docs(adr): seal ADR-20261222-2B1AED (`9eea9cd`)
- docs(adr): seal ADR-20261222-29EB87 (`718893e`)
- docs(adr): seal ADR-20261219-BF757B, ADR-20261219-DF5688, and ADR-20261219-FAACBC (`f63e06b`)
- docs: sync shadow corroboration, pre-PIN review evidence, and pool rollback behavior (`b056800`)

## [3.22.0] - 2026-12-16

### Added
- feat(harnesses): interactive hooks, MCP parity, and sessionStart bootstrap recall (ADR-20261215-927F01) (`4037d59`)

### Documentation
- docs(adr): seal ADR-20261215-927F01 and ADR-20261215-0EC2C9 (`f13e7cc`)

## [3.21.0] - 2026-12-15

### Added
- feat(adr): collision-safe ADR identity, new-id CLI, and stamp collision guard (`77f34c3`)

### Fixed
- fix(orchestrate): harden srt isolation, feedback framing, and ADR-0031 OpenCode Zen egress (`81052cf`)

### Documentation
- docs(adr): seal ADR-20261215-2C9408 (`fb79ecb`)

## [3.20.1] - 2026-12-15

### Fixed
- fix(ci,ipc,sarif): harden UDS flock release, AST matcher, and SARIF 2.1.0 output (`4e9e962`)

## [3.20.0] - 2026-12-15

### Added
- feat(cli,install): add verified install.sh, one-command cortex init --target, and lean CLI help (`35ce94e`)
- feat(ugate,retrieval): seal ADR-0029/ADR-0030, Option A SCIP boundary, and 8-domain multilingual DecisionHead (`5cf5018`)
- feat(retrieval,scip): unify Unicode NFC/diacritics, colon lead-ins, SCIP display_name DF, and snake_case morphology (`dd2d40b`)
- feat(cli): add --superseded-by atomic supersession linking to cortex adr revoke (`1bc508f`)
- feat(recall): corpus-IDF FTS ranking, SCIP diversity dedup, strict revoked gating, and prose path boosting (`46be8cf`)
- feat(recall): water-filling slot budgeting, compact XML framing, and syntax-aware BPE calibration (`af9606e`)
- feat(ci): add Docker Linux ONNX/ORT asset builder, parity harness, and staged CI patches (`75ad391`)
- feat(grants): implement ADR-0027 subagent RO grants and orphan parent reauth (`24adc61`)
- feat(sys): populate ProcInfo start_time_token for ADR-0027 (`f969adf`)

### Fixed
- fix(cd,install): harden release workflow, install.sh, build provenance, and distribution docs (`6d2e314`)
- fix(deps): upgrade candle, tract-onnx, serde, and pin-project-lite (`c202630`)
- fix(retrieval,scip,daemon): harden SCIP budgeting, cross-lingual standout, dedup, and cognitive grounding (`f999a01`)
- fix(retrieval,daemon): eliminate cold path_stats_cache timeouts, harden FTS conjunction, and recover stale UDS sockets (`d731dac`)
- perf(daemon,stop): optimize recall/Stop latency, async transcript sync, and quality telemetry (`b958928`)
- fix(recall): harden DF-ratio ranking, SCIP coherence, and pool-cached skip-scans (`d5c51a9`)
- fix(recall): self-identifying symbol headers, whole-relation packing, revoked sentence condensation, and distillation hygiene (Wave 1) (`5c61606`)
- fix(meta): point repository URLs to burakakca/cortex-os (`edecf95`)

### Documentation
- docs: rewrite README front door, add honest tool comparison, and align SSOT/benchmark docs (`e015167`)
- docs: align living docs with latest implementation and validated versions (`2616f49`)
- docs: update living guides for recall and revoke changes and clean comments (`c7e41c5`)
- docs: sync living docs for pinned Linux ONNX assets and 7-job rust-ci (`57f946a`)
- docs(adr): seal ADR-0027 (`d44e25e`)

## [3.19.1] - 2026-12-07

### Fixed
- fix(ci): resolve Linux clippy/arm64 ORT test and macOS git maintenance race, add ci-linux-gnu task (`a3ed89a`)

## [3.19.0] - 2026-12-07

### Added
- feat(dedup): track rendered ADR clause digests for delta emission (DF-317-05) (`1921c78`)
- feat(scip): prioritize primary kinds, balance compound recall, refine stats quality (DF-317-04) (`69abfd7`)

### Fixed
- fix(scip): guard ubiquitous brand tokens on symbol segments (DF-317-03) (`ce4911f`)

### Documentation
- docs: sync living docs for Wave F SCIP ranking, advisories, and clause dedup (`c502389`)

## [3.18.0] - 2026-12-07

### Added
- feat(wave-e): merge presets, RulePackManifest v1.1, curated SRT egress, and UX polish (`dd84cb1`)
- feat(srt,ux,doctor): implement ADR-0026 SRT allowlists, DF-314-17 advisories, DF-317-01, and DF-314-05 (`0a51761`)
- feat(packs,critic): implement ADR-0025 RulePackManifest v1.1, builtins, and critic hardening (`0c4e8dc`)
- feat(presets,cli): implement ADR-0024 multi-preset calibration and DF-317-02 help parity (`df5aa7b`)

### Documentation
- docs(wave-e): sync ADR-0024..0026 registry and living guides (`76b17b1`)
- docs(adr): seal ADR-0024, ADR-0025, and ADR-0026 for Wave E (`34f1dd3`)

## [3.17.0] - 2026-12-07

### Added
- feat(wave-d): ship retrieval, cognitive, AST, harness, doctor, and eval engine fixes (`e1b5231`)

## [3.16.0] - 2026-12-06

### Added
- feat(governance): implement Wave B (ADR-0023, fixtures, upgrade lifecycle, constitution sync, Tier-1 severity) (`c7b208d`)

### Fixed
- fix(ipc): keep post-connect peer UID errors strictly AuthOrProtocol (`6dd665b`)

## [3.15.0] - 2026-12-06

### Added
- feat(governance): implement Wave A (ADR-0019..0022, shell/stop/latency/telemetry) (`9d8356c`)

### Fixed
- fix(opencode): migrate cortex-os plugin template to OpenCode v2 API (`9523961`)

### Documentation
- docs(adr): seal ADR-0019..ADR-0022 workspace-first governance boundaries (`a6f7152`)

## [3.14.1] - 2026-12-03

### Fixed
- fix(hooks,recall,guard): harden hook liveness, query-guided recall distillation, and closed-world host guard (`d367d57`)

## [3.14.0] - 2026-12-03

### Added
- feat(upgrade): Wave 2 template SSOT, hash catalog, retention, retirement, and unit refresh (`9977efa`)
- feat(upgrade): implement ADR-0018 manifest profile, customization lifecycle, and conditional DB backups (`311399e`)

### Documentation
- docs(adr): seal ADR-0018 managed.lock.json profile and customization lifecycle (`e825b56`)

## [3.13.0] - 2026-12-02

### Added
- feat(quality): implement ADR-0017 delegation guard, P0-P2 retrieval/SCIP/cognitive/eval hardening, and DF-Q1..Q20 fixes (`3ba1371`)
- feat(wave4): grounded cognitive assemblers, DF-N/O/P fixes, critic cleanup, and Layer 6 agent A/B eval (`db94e57`)
- feat(wave3): implement ADR-0014/0015/0016 hardening and upgrade managed templates (`cfe7fcb`)
- feat(eval): Wave 2 6-layer eval harness, local quality telemetry & DF-I/J/L/M fixes (`a0b6d99`)
- feat(retrieval): Wave 1 ADR distillation, SCIP precision & Antigravity step fast-path (`f7a222e`)

### Documentation
- docs(ssot): update living documentation for ADR-0014..0017, 6-layer eval suite, and v3.13.0 (`f5f5a9b`)
- docs(adr): seal ADR-0017 capability-scoped read-only research delegation (`7b369fe`)
- docs(adr): seal ADR-0014, ADR-0015, and ADR-0016 (`6730a1c`)

## [3.12.0] - 2026-12-02

### Added
- feat(scip): harden macOS Seatbelt/launchd/DOC-05, add governed SCIP egress sensitivity (ADR-0013), and update skills & docs (`46dcfcb`)

### Fixed
- fix(scip): harden language-agnostic SCIP recall precision, U-Gate ChatterAck, cross-language sandbox, safe PreToolUse scip, include_str profiles, and living docs (`61354a8`)
- fix(scip): add U-Gate ChatterAck & language-agnostic FTS gating, cross-language macOS/Go/TS/Python hardening, safe PreToolUse scip, and include_str profiles (`c74bc27`)

## [3.11.2] - 2026-12-01

### Changed
- Maintenance and release preparation for v3.11.2.

## [3.11.1] - 2026-12-01

### Fixed
- fix(ci): use readelf static-PIE check in Dockerfile.ci and harden GitHub workflows for Node 24 (`434e48c`)

## [3.11.0] - 2026-12-01

### Added
- feat(toolchain): simplify toolchains.lock.json to models, delegate SCIP to hardened sandboxes, and align DOC-05/skills (ADR-0012) (`00855f6`)

### Fixed
- fix(ci): preserve safe vendor symlinks on Linux and mirror macOS root privdrop in Rust CI (`e6a06c6`)
- fix(linux): trust exact GHA hosted-compute-agent PID-1 root and fail-closed non-socket UDS paths (`6a18db6`)
- fix(ci): resolve Linux cfg dead_code, unused import, and TMPDIR=/tmp test collisions (`069bad2`)
- fix(neural): align ort 2.0.0-rc.15 ValueRef fallback lifetime on Linux GNU (`49c8292`)

### Documentation
- docs(adr): seal ADR-0012 (`f9d9ac3`)

## [3.10.1] - 2026-12-01

### Security
- fix(security): harden YAML/ADR digest NUL checks, dst risk_tags RBAC, RCU namespace isolation (CXSNAP35), and MCP hook allowlist (`6c30722`)

### Documentation
- docs(ssot): reconcile and deduplicate living docs for v3.10.0 with docs-ssot-check gate (`1867f56`)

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
