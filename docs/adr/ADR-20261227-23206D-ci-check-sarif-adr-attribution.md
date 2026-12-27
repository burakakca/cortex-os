---
uid: ADR-20261227-23206D
title: Hardened ci-check SARIF and JSON ADR attribution with base-object verification and H12 suppression
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-27
review_horizon_days: 180
amends:
  - ADR-0003
  - ADR-0026
  - ADR-20261222-9807F7
  - ADR-20261226-029805
assumptions:
  - "SQLite Schema v6 (`3.6.0`, `user_version = 6`), `CXSNAP38`, `policy.lock.json` (`1.3`), UDS `PROTOCOL_VERSION`, managed harness templates, and all previously sealed `HUMAN_VERIFIED` ADRs remain unchanged."
  - "Existing SARIF `partialFingerprints[\"cortex/v1\"]`, `AstRuleViolation`, and `ScipAssertionViolation` schemas remain bit-compatible so Code Scanning alerts do not churn."
  - "`cortex ci-check` stays strictly `StatelessZeroModel` / `StatelessZeroDb` without reading `$CORTEX_HOME` solo pins or untrusted `HEAD` worktree ADRs."
revisit_if:
  - "Pure-Rust in-process SSHSIG verification lands in containerized CI (`Dockerfile.ci`), enabling team-repository ADR title/path enrichment inside `--network=none` containers without host `openssh-keygen`."
  - "SARIF consumers require multi-repository or clause-level ADR attribution beyond rule-scoped `{ uid, title?, path? }` descriptors."
path_globs:
  - crates/cortex-core/src/lib.rs
  - crates/cortex-core/src/sarif.rs
  - "crates/cortex-core/src/sarif/**"
  - crates/cortex-core/src/adr_verify.rs
  - crates/cortex-cli/src/ci_check.rs
  - "crates/cortex-cli/src/ci_check/**"
  - crates/cortex-cli/src/commands/scip_eval.rs
  - crates/cortex-cli/src/orchestrate.rs
  - crates/cortex-cli/src/orchestrate/barrier.rs
  - crates/cortex-cli/src/orchestrate/repair_loop.rs
  - crates/cortex-cli/src/orchestrate/sarif_repair.rs
risk_tags:
  - governance
  - security
  - ci
  - sarif
  - privacy
  - one_way_door
cortex_stamp: 0d612d4dc15a1813ae48812bda4c7000deb63177f1294fa58995cd70e67b1b8a
stamped_blake3: 0d612d4dc15a1813ae48812bda4c7000deb63177f1294fa58995cd70e67b1b8a
stamped_at: 2026-12-27T08:15:53.857448000Z
cortex_bound_blake3: 5e4f92526ac6a536694936fbfa727c0501284d47ab6880733ce338be1deb479a
---

# ADR-20261227-23206D: Hardened `ci-check` SARIF and JSON ADR Attribution With Base-Object Verification and `H12` Suppression

## Context

Rule-side `enforces:` links drive `Enforced in CI` badges in `adr site` and `adr health`, yet `ci-check` SARIF `2.1.0`, `CiCheckReport`, CLI stderr, and `orchestrate` feedback omit the governing ADRs behind triggered rules. Trusting PR `HEAD` or unverified Markdown would allow title spoofing, Markdown/bidi injection into Code Scanning or repair prompts, retired-ADR resurrection, or `local_only` leaks.

## Decision

1. **Additive SARIF `2.1.0` and `CiCheckReport` Contract:**
   - Keep `AstRuleViolation`, `ScipAssertionViolation`, and `partialFingerprints["cortex/v1"]` unchanged.
   - Define `SarifAdrAttribution { uid, title?, path? }` in `crates/cortex-core/src/sarif.rs` (omitting `None` fields) and attach `enforced_adrs` on `SarifRuleMetadata`, unioning and deduplicating `enforces:` (`<= 32` UIDs) across duplicate `rule.id`s.
   - Emit optional OASIS SARIF `2.1.0` `properties.enforcedAdrs` on `SarifReportingDescriptor` (omitting `properties` when empty) and append a `Governing ADRs` block to `help.text` and `help.markdown` for Tier 1 and Tier 2 descriptors. Strip ASCII control (`< 0x20`, `0x7F`) and Unicode bidi/zero-width chars from both titles and paths, bound title length, escape Markdown syntax (`\`, `[`, `]`, `(`, `)`, `<`, `>`, `` ` ``, `*`, `_`, `#`, `|`, `!`, `~`), and render repo-relative paths via `md_inline_code` (never hyperlinks).
   - Add optional `rule_adr_attributions: BTreeMap<String, Vec<SarifAdrAttribution>>` on `CiCheckReport` (omitted when empty), populated whenever Tier 1 (blocking/advisory) or Tier 2 (blocking) violations occur—including `sarif_out: None` (`orchestrate` barriers)—so SARIF, JSON, CLI stderr, and `format_ci_feedback` match.
   - Extract SARIF emission and lazy attribution into a sibling module under `crates/cortex-cli/src/ci_check/` so `crates/cortex-cli/src/ci_check.rs` and its entrypoints shrink within modularity ceilings.

2. **Lazy `<effective_base>` Verification, Monotonic Ledger Exclusion, `supersedes:` RBAC, and `AX-*` Resolution:**
   - Resolve governing ADRs lazily via `GitBatchBlobReader` only when triggered rules declare `enforces:`. Even with `--policy-dir`, read `<effective_base>:docs/adr/**` and `<effective_base>:_cortex/adr_lifecycle.json` from Git objects (never PR `HEAD` or `/workspace`), keeping `--policy-dir` authoritative (`NotFound`-only fallback to `<effective_base>`, with `symlink_metadata` + `O_NOFOLLOW` on `<policy_dir>/_genesis` and files) for `_genesis/maintainers.toml`, `_genesis/constitution.yaml`, and `policy.lock.json`.
   - Scan `<effective_base>:docs/adr/**` via the hardened enumerator (rejecting symlinks, non-regular modes, depth `> 8`, count `> 512`), cap per-ADR reads at `MAX_ADR_FILE_BYTES`, exclude `_cortex/decisions/`, and verify each ADR via `verify_stamped_adr_readonly`.
   - Enrich `{ title, path }` (frontmatter `title:`, else first `# ` H1, never duplicating `uid`) only for unique-UID (across all base `docs/adr/**` files including `derive_canonical_adr_fallback_uid` and raw frontmatter `uid:` on parse errors), non-constitutional (`!is_constitutional`, never shadowing `AX-*`/constitution IDs), sealed `HUMAN_VERIFIED`, explicit `public | shareable` ADRs passing solo `UnverifiedSolo { stamp: Some(_) }` or team `Approved` verification. Exclude targets deprecated in `<effective_base>:_cortex/adr_lifecycle.json` or superseded by any verified non-vetoed sealed `public | shareable` base ADR (preserving multi-hop chains, ignoring self-supersession, keeping axioms non-supersedable, and enforcing `ADR-0004` `src ∪ dst` RBAC in team repos). Any unverified, tampered, `PROVISIONAL`, vetoed, retired, duplicate-UID, `local_only`/omitted-sensitivity, or symlink/read-degraded target degrades fail-closed to UID-only (`title: None, path: None`)—preserving blocking exits and zero `H12` oracle.
   - Use `<effective_base>:_cortex/adr_lifecycle.json` solely for monotonic exclusion (never promotion): corrupt, symlinked, oversize, or case-colliding ledgers degrade all `docs/adr/` attribution to UID-only; in team and solo CI, any valid base `status == deprecated` entry suppresses its UID to UID-only (preventing key-rotation resurrection without solo `$CORTEX_HOME` pins).
   - Resolve `AX-*` strictly against verified `--policy-dir` / `<effective_base>:_genesis/constitution.yaml`—never synthesizing `Constitution::default_profile()`, failing closed on non-`NotFound` `--policy-dir` errors, duplicate axiom IDs, or `constitution_blake3` mismatch/absence when a verified base lockfile exists—emitting bounded summaries with path `"_genesis/constitution.yaml"` and UID-only otherwise.

3. **`H12`, `strictly_local`, Unborn-`HEAD`, and `orchestrate` Parity:**
   - Guard Tier 1 and Tier 2 unborn-`HEAD` paths to emit UID-only with zero worktree `docs/adr/` reads.
   - Evaluate `policy_lock_egress_strictly_local` (`effective_controls` + `parent_controls_floor`) across `base`, `head`, `effective`, and `active` locks; if any lock requires `strictly_local`, any lock verification/parse error occurred (even under `--policy-approved`), or `CORTEX_EGRESS_MODE=strictly_local` is set, suppress all ADR and axiom titles/paths to UID-only without reading `docs/adr/`.
   - Propagate `session.strictly_local` (`task_base ∪ caller_workspace ∪ worktree`) into `orchestrate` post-step CI evaluation/`format_ci_feedback` and `orchestrate/sarif_repair.rs` (`--from-sarif`). On `--from-sarif` ingress, resolve `properties.enforcedAdrs` per `run` (`ruleIndex` consistent with `ruleId`, else `ruleId`, `<= 32`), validate UIDs and repo-relative paths (`docs/adr/...` or `_genesis/constitution.yaml`, zero `..`/leading `/`/`\`/schemes/control/bidi chars), sanitize titles identically to emission, keep 1-arg `format_sarif_repair_feedback` fail-closed (UID-only), and strip titles/paths in `format_sarif_repair_feedback_scoped` when `strictly_local` holds.

## Relationship to Prior ADRs / Amended Clauses

| Prior ADR | Amended Clause | Clauses Remaining in Force |
| :--- | :--- | :--- |
| `ADR-0003` | Adds lazy `<effective_base>` attribution to `ci-check` SARIF/JSON and `strictly_local` suppression. | Lockfile `1.1`–`1.3`, `rules_blake3`, ratchet checks, offline `ci-check`. |
| `ADR-0026` | Extends `strictly_local` suppression to `ci-check`, `format_ci_feedback`, and `orchestrate --from-sarif`. | Curated SRT allowlists, `0400` staging, zero-egress `--test-cmd`, `--resume`. |
| `ADR-20261222-9807F7` | Defines stateless CI exclusion via `<effective_base>:_cortex/adr_lifecycle.json` (key-rotation-safe monotonic deprecation). | Ledger `"1.0"`, anti-rollback CI checks, host-local solo pins, `adr review`. |
| `ADR-20261226-029805` | Projects rule-side `enforces:` into `ci-check` SARIF, `CiCheckReport`, CLI stderr, and `orchestrate`. | Rule `enforces:` validation, unified ranker, `H11`/`H12` portal badges, `adr health`. |

## Alternatives Considered

- **Read `docs/adr/` From PR `HEAD` or `/workspace`:** Rejected—untrusted PRs could forge titles, inject Markdown, or bypass `--policy-dir`.
- **Render ADR Paths as Markdown Links:** Rejected—relative links break across viewers and risk injection; inline code is inert.
- **Scrape `help.markdown` in `--from-sarif`:** Rejected—brittle across producers; OASIS `properties.enforcedAdrs` provides typed entries.

## Consequences

- **Positive:** Triggered CI rules surface verified ADRs and axioms in Code Scanning, JSON, CLI stderr, and `orchestrate` repair loops without fingerprint churn or breaking offline `--policy-dir` CI.
- **Trade-offs:** Unsealed, retired, superseded, `local_only`, unborn-`HEAD`, lock-error, or `strictly_local` targets emit UID-only attribution; team repos in containerized `Dockerfile.ci` (no `openssh-keygen`) degrade fail-closed to UID-only until pure-Rust SSHSIG lands; `properties.enforcedAdrs` appears only on rules declaring `enforces:`.

## Steelman Coverage

- **`AX-002` (Human Authority & Quarantine):** `PROVISIONAL`, tampered, unsigned/under-quorum/vetoed, `_cortex/decisions/` pack ADRs, constitutional-shadowing Markdown, and PR `HEAD`/worktree files are never trusted or enriched; attribution reads strictly verified `<effective_base>` Git objects and `--policy-dir` roots, emitting UID-only on unborn `HEAD` or failed verification.
- **`AX-003` (`strictly_local` & `H12` `local_only` Isolation):** ADRs with `local_only` or omitted `sensitivity:` degrade identically to missing/unverified ADRs (UID-only, zero title/path leak and zero existence oracle). `policy_lock_egress_strictly_local` across `base`/`head`/`effective`/`active` locks, lockfile errors (even under `--policy-approved`), and `CORTEX_EGRESS_MODE=strictly_local` suppress enrichment fail-closed; `session.strictly_local` enforces UID-only parity in both `format_ci_feedback` and `orchestrate/sarif_repair.rs`.
- **`ADR-0002` → `ADR-20261223-812C58` (Superseded Context):** Two-pass base verification excludes both base-ledger `deprecated` targets (immune to historical key-rotation resurrection) and targets of verified non-vetoed sealed `public | shareable` `supersedes:` declarations (enforcing `ADR-0004` `src ∪ dst` RBAC in team repos and multi-hop chain closure while blocking unsealed or `local_only` suppression oracles).
- **`AX-001` & SCIP 1-Hop Callers (`ci_check/protected.rs`, `write_sarif_checked`):** Preserves `SarifLog`, `write_sarif_file_nofollow`, `write_sarif_checked`, `AstRuleViolation`, `ScipAssertionViolation`, and `cortex/v1` fingerprints; uses hardened symlink-rejecting Git tree enumeration, `O_NOFOLLOW` on `--policy-dir/_genesis`, `MAX_ADR_FILE_BYTES`, duplicate-UID rejection, control/bidi stripping, Markdown escaping, and inline-code paths.
- **`rust-governance-kernel` N-1 & Modularity:** Preserves SQLite Schema v6, `CXSNAP38`, `policy.lock.json` `1.3`, `managed.lock.json`, archived template hashes, `--locked` dependencies, `#![forbid(unsafe_code)]`, and `StatelessZeroModel`/`StatelessZeroDb` while shrinking maxed-out `ci_check.rs` via sibling extraction.
