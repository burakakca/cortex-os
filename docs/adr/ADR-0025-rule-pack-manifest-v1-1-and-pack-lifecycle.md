---
uid: ADR-0025
title: "RulePackManifest v1.1, atomic multi-pack lifecycle, curated built-in bundles, and critic cartridge hardening"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-07
review_horizon_days: 180
path_globs:
  - "crates/cortex-core/src/rule_packs/**"
  - crates/cortex-core/src/rule_packs.rs
  - "crates/cortex-core/src/maintainers/**"
  - crates/cortex-core/src/adr_registry.rs
  - crates/cortex-core/src/ast_synthesis.rs
  - crates/cortex-core/src/scip_assertion.rs
  - crates/cortex-core/src/critic.rs
  - "crates/cortex-core/src/critic/**"
  - crates/cortex-core/src/policy_ratchet/io.rs
  - crates/cortex-cli/src/cli.rs
  - crates/cortex-cli/src/cli/args_governance.rs
  - crates/cortex-cli/src/cli/args_rules.rs
  - crates/cortex-cli/src/adr.rs
  - crates/cortex-cli/src/commands/adr_cmd.rs
  - crates/cortex-cli/src/rule_synth_gate.rs
  - crates/cortex-cli/src/commands/audit_pack_cmd.rs
  - crates/cortex-cli/src/commands/pack_cmd.rs
  - crates/cortex-cli/src/commands/rules_cmd.rs
  - crates/cortex-cli/src/commands/adr_registry_cmd.rs
  - crates/cortex-cli/src/commands/scip_critic_cmd.rs
  - crates/cortex-cli/src/serve/backend_ops_policy.rs
  - crates/cortex-cli/src/upgrade/catalog.rs
  - crates/cortex-cli/src/upgrade/preflight.rs
  - crates/cortex-cli/src/harnesses/patch_shell_scan/cortex_cli_policy.rs
  - crates/cortex-cli/src/harnesses/patch_shell_scan/cortex_cli_policy_table.rs
risk_tags:
  - security
  - governance
  - rule-packs
  - cryptography
  - cli
  - one_way_door
cortex_stamp: e11913d1bb8faa923ccfc8d42776ac32d7268a4806884c079634cc97b82b9b78
stamped_blake3: e11913d1bb8faa923ccfc8d42776ac32d7268a4806884c079634cc97b82b9b78
stamped_at: 2026-12-07T08:53:11.810423000Z
cortex_bound_blake3: ecd8ee5511eb597c142579419423af0b87d9060e5186f4cb14efbd9320f9260d
---

# ADR-0025: `RulePackManifest` v1.1, Atomic Multi-Pack Lifecycle, Curated Built-In Bundles, and Critic Cartridge Hardening

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` rule-pack and critic-cartridge schema, cryptographic signing, and lifecycle contract (`0` SQLite schema migrations — `CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5` unchanged; `policy.lock.json` remains `schema_version = "1.3"`; flat top-level `.cortex-pack/*.pack` BLAKE3 digests without optional `routing_guards` remain 100% N-1 identical; v1.0 `CanonicalPackSigningView` SSHSIG signatures remain 100% byte-identical): upgrades `RulePackManifest` to v1.1 with strict schema validation and optional bundled `critic_packs`, fixes the 4-way pack install/receipt/overwrite/severity fracture, adds curated offline `--builtin` starter bundles and `rules pack list|uninstall|sign` with `ADR-0022` Clap parity, and hardens `.cortex-pack` cartridge loading, policy caching, and routing. Multi-preset constitution reconciliation is governed in **`ADR-0024`**; SRT sandbox egress allowlists and `_cortex/**` sandbox write-denial parity are governed in **`ADR-0026`**. Sealed `ADR-0001`..`ADR-0023` remain strictly byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, anchored to `AX-002`, `ADR-0018`, `ADR-0022`, `DEC-49AF277CBD37`, and `rust-governance-kernel` cartridge invariants); every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

CORTEX-OS's pack ecosystem previously suffered from structural defects across both `RulePackManifest` (enforceable AST/SCIP rule + ADR bundles) and `.cortex-pack/*.pack` (domain critic cartridges):

1. **Four-way `RulePackManifest` install fracture:** Installing a pack wrote a single `_cortex/pack-receipt.json` (silently overwriting prior pack provenance), omitted overwrite guards on `_cortex/decisions/<uid>.md`, wrote `_cortex/decisions/<uid>.md` without updating `_cortex/adr.lock` (immediately breaking `cortex adr audit` and managed `pre-push` hooks), labeled live `.cortex/rules/*.yml` enforcement rules as `PROVISIONAL` while giving no `policy.lock.json` reseal guidance, and left pack ADRs in `PROVISIONAL` + `local_only` limbo while preflight hints suggested stamping inside `_cortex/decisions/` (which itself fails `cortex adr audit`).
2. **Omitted-severity drift & unvalidated manifests:** Omitted `severity:` in YAML rules resolved differently across `ast-grep` compilation (`hint`/`note`, rank `1`), `rules lint` (`error`, rank `3`), `rule_synth_gate` (`hint` even for `scip_path_assertion`), and `rules pack install` (`warning`, rank `2`, single-doc YAML only) — allowing a pack to slip past locked `policy.lock.json` severity floors. Neither `RulePackManifest` nor `CortexPack` validated `schema_version` or rejected unknown fields (`deny_unknown_fields`).
3. **Missing lifecycle CLI & starter value:** Zero curated starter bundles shipped out-of-the-box (`--builtin`), and `cortex rules pack` lacked `list`, `uninstall`, and `sign`.
4. **`.cortex-pack` cartridge & cache defects:** `critic` embedded a hardcoded pack-ID-specific routing workaround, emitted `critic_rules[0]` unconditionally even on zero matches, permitted duplicate `pack_id` across files to hijack both `MAX_ACTIVE_PACKS = 2` slots, and diverged on `.cortex-pack` directory recursion across flat walkers (`policy_ratchet/io.rs`, `critic`, `serve/backend_ops_policy.rs`) versus recursive upgrade validators.

## Decision

### 1. `RulePackManifest` v1.1 Schema & Domain-Separated Signature Compatibility

1. **Strict Schema Validation (`"1.0"` and `"1.1"` Only):** Enforce `#[serde(deny_unknown_fields)]` across `RulePackManifest`, `PackAstRule`, `PackAstFixture`, and `PackAdrEntry`. Match `schema_version` strictly as exact `"1.0"` or `"1.1"` (no whitespace trimming; unknown versions fail closed). Enforce strict `pack.version` ASCII charset (`[A-Za-z0-9._+-]`, bounded length, rejecting `@`/whitespace/control bytes), case-insensitive uniqueness across rule IDs and ADR UIDs (preventing macOS/APFS case collisions), and require at least one artifact across `rules`, `adrs`, or `critic_packs` (permitting critic-only v1.1 packs).
2. **Additive v1.1 Fields & Bundled `CortexPack` Integrity:** Add optional fields `#[serde(default, skip_serializing_if = "Vec::is_empty")]`:
   - `tags: Vec<String>` (bounded lowercase metadata tags)
   - `critic_packs: Vec<CortexPack>` (optional bundled `.cortex-pack` cartridges validated against the hardened §4 `CortexPack` contract; drop `Eq` on `RulePackManifest` since `CortexPack` contains validated finite `f64` confidence scores).
   - If a bundled `CortexPack` includes `blake3`, `verify_rule_pack` MUST verify it matches the cartridge's canonical digest fail-closed. Upon install, materialize canonical JSON with freshly computed `blake3` to `.cortex-pack/<pack_id>.pack` and re-verify via `parse_pack_str(..., true)` before committing.
3. **Exact v1.0 Signature Preservation, Fallible Hashing & Anti-Smuggling:**
   - Validate all §1 and §4 invariants (including rejecting `NaN`, `+/-Inf`, and `-0.0` floats in `CortexPack` before canonical JSON serialization) and make `canonical_pack_signing_payload` fallible (`Result`, removing silent `.unwrap_or_default()` serialization fallbacks).
   - When `schema_version == "1.0"`: inspect raw parsed YAML/JSON keys and reject presence of `tags` or `critic_packs` fail-closed — even when explicitly empty `[]` (anti-smuggling). Compute canonical digest via `blake3(b"cortex-rule-pack-v1\0" || serde_json::to_vec(&CanonicalPackSigningViewV1))` and verify/sign SSHSIG under namespace `cortex-adr-v1` (stdin payload `"cortex-adr-v1\nuid:<id>\nstamped_blake3:<64-hex-lower>\n"`), preserving 100% byte-identical verification for every existing v1.0 signature.
   - When `schema_version == "1.1"`: compute canonical digest via domain-separated `blake3(b"cortex-rule-pack-v1.1\0" || serde_json::to_vec(&CanonicalPackSigningViewV1_1))` binding `schema_version`, `pack_id`, `version`, `description`, `tags`, `rules`, `adrs`, and `critic_packs`, and sign/verify SSHSIG under dedicated namespace `cortex-rule-pack-v1.1` over exact canonical UTF-8 stdin framing `"cortex-rule-pack-v1.1\npack_id:<trimmed_pack_id>\ncanonical_digest:<64-hex-lower>\n"` (preventing cross-version signature replay and wire-format ambiguity).

### 2. Atomic Multi-Pack Lifecycle, `_cortex/adr.lock` Reconciliation & Unified Severity SSOT

1. **Multi-Pack Provenance Receipts & Receipt-Poisoning Defense:**
   - Persist per-pack receipts atomically (`O_NOFOLLOW`) at `_cortex/packs/<pack_id>.receipt.json` preserving N-1 `canonical_digest` alongside `pack_id`, `version`, `schema_version`, `source_kind` (`"external"` | `"builtin"`), `installed_rules` (explicitly recording live `.cortex/rules/<id>.yml` enforcement status — never mislabeling active AST rules as `PROVISIONAL`), `installed_adrs` (`_cortex/decisions/<uid>.md` `PROVISIONAL` quarantine paths and digests), and `#[serde(default)] installed_critic_packs` (`.cortex-pack/<id>.pack` paths and digests).
   - Atomically mirror the most recent receipt to `_cortex/pack-receipt.json` for N-1 read compatibility, and register `_cortex/packs/`, `_cortex/pack-receipt.json`, `_cortex/adr.lock`, and `.cortex-pack/` as user-data paths preserved during `cortex upgrade`.
   - **Untrusted-Receipt Defense:** `uninstall` MUST validate every receipt `rel_filename` as a single safe leaf filename inside its fixed root (`.cortex/rules/`, `_cortex/decisions/`, `.cortex-pack/` — never allowing `..`, `/`, or absolute paths), enforce `verify_no_symlink_chain` + regular-file `symlink_metadata` even under `--force`, and parse actual on-disk YAML rule IDs against `policy.lock.json` `rule_severities` rather than trusting receipt rule IDs alone. In coordination with **`ADR-0026`**, SRT and `container-use` sandboxes extend `denyWrite` from `_cortex/decisions/**` to `_cortex` and `_cortex/**`.
2. **Pre-Write Overwrite Guard, Custom-Dir Bounds & `--force` Rollback Atomicity:**
   - Forbid custom `--rules-dir` or `--adr-dir` overrides outside canonical `.cortex/rules` / `_cortex/decisions` whenever `policy.lock.json` is present (preventing lockfile/audit desync), and skip workspace `_cortex/adr.lock` / receipt mutation when a caller installs into isolated custom directories on an unlocked workspace.
   - Before writing any artifact, validate every destination via `O_NOFOLLOW | O_NONBLOCK` and refuse unforced overwrites across `.cortex/rules/<id>.{yml,yaml}`, `_cortex/decisions/<uid>.md`, existing `_cortex/adr.lock` entries owned by another source, and `.cortex-pack/<id>.pack` unless `--force` (with human `/dev/tty` PIN attestation) is supplied.
   - Capture in-memory pre-overwrite snapshots for `--force` updates and roll back both newly created and overwritten artifacts if any mid-install write fails.
3. **`_cortex/adr.lock`, `PROVISIONAL` Quarantine & Collision-Free Promotion:**
   - Atomically upsert pack-installed ADRs into `_cortex/adr.lock` with `source = "pack:<pack_id>@<version>"` and exact normalized `PROVISIONAL` content BLAKE3, keeping `cortex adr audit` and managed `pre-push` hooks green without weakening `adr_registry` or `md_sync` quarantine invariants.
   - Reserve the `pack:` source prefix in `cortex adr add` (preventing local-directory spoofing or unforced overwrite of `pack:`-owned UIDs), update `ADR_LOCKFILE_MISSING_HINT`, and have `cortex adr update` skip `pack:`-sourced entries cleanly during bulk refresh (guiding explicit `--uid` updates to `cortex rules pack install --force`).
   - **Collision-Free Promotion & Stamping Guard:** Direct human operators (in install `next_steps` and `upgrade/preflight.rs`) to promote quarantined pack ADRs by copying and adapting them into `docs/adr/ADR-XXXX-<slug>.md` with a repository-local UID (keeping `_cortex/decisions/<uid>.md` intact in `_cortex/adr.lock` so `cortex adr audit`, `pre-push`, and `md_sync` never collide or downgrade) and sealing via `cortex adr stamp --staged`. Harden `cortex adr stamp --staged` (including mapping `POLICY_TAMPER_DETECTED` / `PermissionDenied` errors in `commands/adr_cmd.rs` to `EXIT 78` instead of `EXIT 64`) to refuse stamping `_cortex/decisions/*` files tracked in `_cortex/adr.lock` fail-closed (`EXIT 78`), and update `upgrade/preflight.rs` so `_cortex/adr.lock`-tracked quarantined ADRs never emit bogus in-place stamp hints.
   - **Clean Empty-Lockfile Removal on `uninstall`:** When `uninstall` removes owned UIDs from `_cortex/adr.lock` and zero entries remain (with zero `.md` files remaining in `_cortex/decisions/`), delete `_cortex/adr.lock` cleanly so `pre-push` (`cortex adr audit`) never fails on an empty lockfile with an absent decisions directory.
4. **`policy.lock.json` Lock Semantics, Reseal/Commit Guidance & Unified Severity Default SSOT:**
   - **Explicit Lockfile Semantics:** Keep strict `verify_policy_lock_nofollow` on `rules pack install` (in locked repositories, successive pack installs require `cortex policy reseal` between installs; unlocked repositories install multiple packs directly). On `rules pack uninstall`, validate canonical lockfile integrity/structure/controls (`load_canonical_lock_for_reseal`) and fail closed (`EXIT 78`) if any uninstalled rule ID is pinned in `effective_controls.rule_severities` (while tolerating un-resealed `rules_blake3`/`packs_blake3` drift so a human can cleanly roll back an un-resealed install).
   - Never auto-reseal `policy.lock.json` silently: emit `policy_lock_reseal_required: true` with `cortex policy reseal` guidance when `policy.lock.json` exists, plus Tier-1 git-commit next-step guidance (`git add` + `git commit`) so subsequent agent `Stop` hooks do not flag uncommitted Tier-1 pack writes as tamper.
   - **Single SSOT Omitted-Severity Helper (`effective_yaml_rule_severity`):** Share one helper across `cortex rules lint`, `cortex rules pack install`, `rule_synth_gate`, and `ast_synthesis`/`scip_assertion` across multi-document YAML and `rules: [...]` sequences (aligning `scip_assertion.rs` with `rules_cmd.rs` on `rules: [...]`): `None | Null` defaults to `"hint"` (rank `1`) for Tier-1 AST rules and `"block"` (rank `3`) for Tier-2 `scip_path_assertion` rules; empty, whitespace-only, or non-string severity values fail closed.

### 3. Curated Offline `--builtin` Starter Bundles & `list|uninstall|sign` CLI (`ADR-0022` Parity)

1. **Curated Offline `--builtin` Starter Bundles:**
   - Compile curated, self-verified v1.1 starter packs directly into `cortex-core` (`source_kind: "builtin"`), including:
     - `sql-injection-guard`: polyglot hardened raw-SQL AST rules covering TS/TSX, JS/JSX, Rust, Python, and Go with positive/negative fixtures and a `shareable` starter ADR (keeping benchmark fixtures under `eval/policy-rules/` byte-immutable).
     - `security-basics`, `distributed-resilience`, and `finops-llm-guard`: polyglot starter rules, hardened `CortexPack` cartridges, and starter ADRs.
   - Built-in packs bypass external SSHSIG signature checks because they are compiled into the trusted binary and verified by unit tests, while continuing to enforce `ensure_human_non_subagent_process`, `/dev/tty` PIN attestation whenever `_genesis/maintainers.toml` is active OR `--force` is supplied, `policy.lock.json` severity floors, `PROVISIONAL` ADR quarantine + `_cortex/adr.lock` sync, and `policy reseal` / commit guidance.
2. **Lifecycle CLI Subcommands, `CommandInitPolicy` & `ADR-0022` Classification:**
   - All five `cortex rules pack` subcommands (`list`, `verify`, `install`, `uninstall`, `sign`) enforce **`CommandInitPolicy::StatelessZeroDb`** (never opening SQLite or loading embedder models).
   - `cortex rules pack list [--builtin] [--installed] [--json]`: **`ReadOnlySafe`**; Clap accepts `--workspace` for consistency with other linters, while `ADR-0022` `READ_ONLY_SAFE_SPECS` permits strictly boolean flags (`--builtin`, `--installed`, `--json`, `-h`, `--help`), zero positional arguments, and forbids `--workspace` in agent shells.
   - `cortex rules pack verify [<PACK> | --builtin <ID>] [--json]`: **`ReadOnlySafe`**; `pack: Option<PathBuf>` and `--builtin <ID>` are mutually exclusive (`conflicts_with`/`required_unless_present`, `--builtin` conflicts with `--require-signature`/`--allow-unsigned`). Both Clap and `cortex_cli_policy.rs` validate `--builtin <ID>` as a strict ASCII lowercase slug (`[a-z0-9-]`) and forbid combining positional `<PACK>` with `--builtin`, preserving `ADR-0020` read-only workspace path confinement on file paths.
   - `cortex rules pack install [<PACK> | --builtin <ID>]`, `cortex rules pack uninstall <PACK_ID>`, and `cortex rules pack sign <PACK> --signer <HANDLE> --sign-key <SSH_KEY> [--out <PATH>]`: **`MutatingForbidden`** (`ensure_human_non_subagent_process`).
     - `uninstall`: requires `/dev/tty` PIN; fails closed (`EXIT 78`) if any on-disk rule ID owned by the pack is pinned in `policy.lock.json` `rule_severities`; checks cross-pack ownership (`adr.lock` `source.starts_with("pack:<pack_id>@")` and peer receipts under `_cortex/packs/`) before removing shared targets; verifies BLAKE3 digests unless `--force`; refreshes or removes `_cortex/pack-receipt.json` if it pointed at the uninstalled pack; prunes owned `_cortex/adr.lock` entries (deleting `_cortex/adr.lock` if empty and `_cortex/decisions/` has no `.md` files).
     - `sign`: runs `verify_rule_pack` (without signature requirement) pre-sign, validates active signer & SSH key against `_genesis/maintainers.toml` when present, canonicalizes trimmed `pack_id`, signs using `cortex-rule-pack-v1.1` (for `"1.1"`) or `cortex-adr-v1` (for `"1.0"`), and writes atomically via `O_NOFOLLOW | O_NONBLOCK`.

### 4. `.cortex-pack` Cartridge & Policy-Cache Hardening

1. **Declarative `routing_guards`:** Replace hardcoded pack-ID routing heuristics in `critic` with an optional `routing_guards: Option<PackRoutingGuards>` field (`exclude_path_globs`, `exclude_context_keywords`, `ambiguous_keywords`, `require_any_signal`, all count/length-bounded) annotated `#[serde(default, skip_serializing_if = "Option::is_none")]` so existing `.pack` files without `routing_guards` retain 100% N-1 identical BLAKE3 digests. Exact semantics:
   - Guard suppression activates **only** when `file_glob_score == 0`, an exclusion context holds (`(!changed_files.is_empty() && all changed_files match exclude_path_globs) || (changed_files.is_empty() && hint matches exclude_context_keywords)`), and **no** `require_any_signal` token matches across `changed_files`, `hint`, or `one_hop_neighbors`.
   - When active, skip matching against `ambiguous_keywords` during keyword scoring (or suppress keyword-only routing of the pack when `ambiguous_keywords` is empty); direct `path_globs` matches (`file_glob_score > 0`) and mixed PRs touching non-excluded files remain unaffected.
   - Existing legacy `finops-llm.pack` cartridges must migrate to populate `routing_guards` to retain local-ML suppression.
2. **Zero Unconditional Fallback:** Remove unconditional `critic_rules[0]` emission when zero rules match changed files (`0` matches => `0` findings).
3. **Fail-Closed Duplicate `pack_id` Rejection (`EXIT 78`):** Add a tamper-mapped `CriticPackError::DuplicatePackId` (`EXIT 78` in `scip_critic_cmd.rs`, not `EXIT 64`) rejecting case-insensitive duplicate `pack_id` across `.cortex-pack/` files during directory load, and perform case-insensitive deduplication and lookup in pack routing and enrichment.
4. **Strict `CortexPack` Schema Validation:** Enforce `#[serde(deny_unknown_fields)]`, valid `pack_id` slug, allowed `schema_version` (`"3.3.0"` | `"3.4.0"`), finite non-negative-zero `confidence` in `0.0..=1.0`, explicit `PackRule.severity` allowlist (`"critical" | "high" | "medium" | "low" | "info"`), bounded rule/glob/keyword counts, and unique rule IDs within `critic_rules` and within `hop_templates` separately.
5. **Aligned Bounded Recursive `.cortex-pack` Traversal & Daemon Cache Parity:** Align all three divergent flat walkers — `policy_ratchet/io.rs` (`packs_blake3`), `critic` pack loading, and `serve/backend_ops_policy.rs` (`compute_workspace_policy_fingerprint`, flipping `.cortex-pack` stat fingerprinting to `recursive = true`) — with upgrade validators using one bounded recursive `O_NOFOLLOW` traversal (`MAX_PACK_DIR_DEPTH = 8`, `MAX_PACK_FILES_CAP = 512`, rejecting any symlink — including non-`.pack` symlinks — at every depth). Relative keys preserve exact flat filenames for existing top-level `.pack` files; repositories with pre-existing nested `.cortex-pack/<sub>/*.pack` files require a one-time `cortex policy reseal` upon upgrade.

## Relationship to Prior ADRs / Amended Clauses

Narrow amendment only: YAML `supersedes` is omitted and sealed `ADR-0001`..`ADR-0023` remain strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0004`** (Signed Rule Packs & External ADR Registry) | Extends `RulePackManifest` from `"1.0"` to `"1.1"` with domain-separated `cortex-rule-pack-v1.1` signing, multi-pack receipts, `_cortex/adr.lock` integration (`pack:` prefix reservation), and curated `--builtin` bundles (preserving `/dev/tty` PIN when `maintainers.toml` is present) while keeping v1.0 signatures byte-identical. | SSHSIG signer authorization via `_genesis/maintainers.toml`, `PROVISIONAL` quarantine on imported ADRs, fail-closed `adr audit` integrity checks, and domain RBAC / multi-sig ADR stamping. |
| **`ADR-0003` / `ADR-0011`** (`policy.lock.json` `packs_blake3`, Daemon Cache & Severity Floors) | Aligns `.cortex-pack` traversal across `io.rs`, `critic`, and `serve/backend_ops_policy.rs` to bounded recursive `O_NOFOLLOW` walking and unifies omitted YAML rule severity defaults across all linters, installers, and synthesis gates. | `MAX_ACTIVE_PACKS = 2`, `MIN_CRITIC_CONFIDENCE = 0.75`, monotonic `rule_severities` floors, `policy.lock.json` `schema_version = "1.3"`, and human-only `cortex policy reseal`. |
| **`ADR-0022`** (Clap-Derived Shell CLI Boundary) | Classifies `rules pack list` and `rules pack verify --builtin <SLUG>` as `ReadOnlySafe` (`StatelessZeroDb`), and `rules pack install`, `rules pack uninstall`, and `rules pack sign` as `MutatingForbidden` (`StatelessZeroDb`), verified recursively against `Cli::command()`. | Exhaustive recursive Clap parity, zero aliases/inference, `ADR-0020` read-only path confinement on positional operands, and binary `/dev/tty` enforcement. |

## Alternatives Considered

1. **Merge `.cortex-pack` Cartridges Into Standalone AST YAML Files:** Rejected — conflates deterministic Tier-1 AST/SCIP enforcement (`ci-check`/`Stop`) with advisory domain review/steelman lenses (`critic`/`steelman`). Allowing `RulePackManifest` v1.1 to optionally bundle `CortexPack` files preserves the clean 3-layer separation while letting one verified pack deliver both layers atomically.
2. **Auto-Promote Pack ADRs to `HUMAN_VERIFIED` or Auto-Reseal `policy.lock.json` During `rules pack install`:** Rejected (`AX-002`) — breaks human-only epistemic authority and silently alters cryptographic policy locks; keeping pack ADRs quarantined in `_cortex/decisions/` (tracked in `_cortex/adr.lock`) and requiring explicit promotion into `docs/adr/` + `cortex adr stamp` and `cortex policy reseal` preserves verifiable human consent.
3. **Reuse `b"cortex-rule-pack-v1\0"` and `cortex-adr-v1` Signing Domain for v1.1 Manifests:** Rejected — risks cross-version signing ambiguity between v1.0 and v1.1 structures; distinct `b"cortex-rule-pack-v1.1\0"` + `cortex-rule-pack-v1.1` SSHSIG domain separation with raw-key v1.0 smuggling rejection keeps v1.0 signatures immutable and v1.1 unambiguous.

## Steelman Coverage

Counter-thesis (`AX-002`, `ADR-0018`, `ADR-0022`, `DEC-49AF277CBD37`) and all live blind spots (`cortex_steelman_challenge`, `one_way_door`):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: Axiom Tension (AX-002)]` Human-only epistemic authority & `PROVISIONAL` quarantine** | Pack-installed ADRs remain strictly `PROVISIONAL` inside `_cortex/decisions/`, tracked in `_cortex/adr.lock`, and `adr stamp --staged` refuses in-place stamping on `_cortex/adr.lock`-tracked `_cortex/decisions/` files (`EXIT 78`); `install`, `uninstall`, and `sign` remain `MutatingForbidden` human `/dev/tty` operations (with `/dev/tty` PIN on `uninstall`, `--force`, `--allow-unsigned`, and `--builtin` under `maintainers.toml`); `policy.lock.json` is never auto-resealed silently and `uninstall` checks on-disk YAML rule IDs against locked `rule_severities` (`EXIT 78`). |
| **`[2: Guardian Scope (HIGH)]` Deterministic runtime tiers, N-1 compatibility & `ADR-0022` parity** | All 5 `rules pack` subcommands enforce `StatelessZeroDb`; `list` and `verify` stay `ReadOnlySafe` with strict `--builtin` slug validation, mutual exclusion against positional `<PACK>`, and `ADR-0020` positional path confinement; v1.0 `CanonicalPackSigningView` signatures, existing `.pack` BLAKE3 digests without `routing_guards`, and `canonical_digest` in `_cortex/pack-receipt.json` remain 100% N-1 compatible. |
| **`[3: Revoked Precedent (DEC-49AF277CBD37)]` Zero enforcement-plane drift** | Unifying omitted-severity resolution across `rules_cmd`, `pack_cmd`, `rule_synth_gate`, `ast_synthesis`, and `scip_assertion`; aligning recursive `O_NOFOLLOW` `.cortex-pack` traversal across `io.rs`, `critic`, and `serve/backend_ops_policy.rs`; rejecting duplicate `pack_id` with `EXIT 78`; validating receipt leaf filenames and extending sandbox `denyWrite` to `_cortex/**`; and enforcing recursive Clap parity eliminate silent bypasses between CLI, daemon cache, lockfile, and runtime. |
| **`[rust-governance-kernel]` Symlink safety, egress, zero-`unsafe`, modularity, N-1** | Every pack read/write/uninstall uses `O_NOFOLLOW | O_NONBLOCK`, ancestor symlink-chain verification, and bounded depth/file/byte caps; built-in starter packs work 100% offline with zero network egress and `shareable` ADR metadata; zero `unsafe` code; splitting `rule_packs/`, `critic/`, `pack_cmd.rs`, `args_rules.rs`, and `cortex_cli_policy_table.rs` keeps every new file within modularity ceilings and shrinks `critic.rs` with zero growth on `adr_registry.rs` or `md_sync.rs`. |

## Consequences

- **One-way-door commitments:** `RulePackManifest` accepts strictly exact `"1.0"` (exact v1.0 digest & `cortex-adr-v1` SSHSIG, raw-key rejection of `tags`/`critic_packs` even when `[]`) and `"1.1"` (`b"cortex-rule-pack-v1.1\0"` digest & `cortex-rule-pack-v1.1` SSHSIG over `"cortex-rule-pack-v1.1\npack_id:<trimmed_pack_id>\ncanonical_digest:<64-hex-lower>\n"` covering `tags` + validated `critic_packs`) with `#[serde(deny_unknown_fields)]` and fallible canonical hashing; per-pack receipts live under `_cortex/packs/<pack_id>.receipt.json` (mirrored to `_cortex/pack-receipt.json` with leaf-only path validation on `uninstall`); pack ADRs reconcile atomically with `_cortex/adr.lock` (`pack:` prefix reserved, in-place stamping on `_cortex/adr.lock`-tracked `_cortex/decisions/` files blocked with `EXIT 78`); omitted rule severity resolves via one SSOT helper across all 5 rule sites; all 5 `rules pack` subcommands run `StatelessZeroDb` with `list|verify` `ReadOnlySafe` and `install|uninstall|sign` `MutatingForbidden`; and `.cortex-pack` enforces declarative `routing_guards`, zero unconditional fallback, `EXIT 78` duplicate `pack_id`, and aligned bounded recursive `O_NOFOLLOW` loading including `cortex serve`'s policy fingerprint cache.
- **Verification contract:** Verify via unit and integration tests: (1) existing v1.0 signed packs verify byte-identically, smuggling empty or non-empty `tags`/`critic_packs` into `"1.0"` fails closed, and NaN/`+/-Inf`/`-0.0` floats fail closed before hashing; (2) installing two packs (unlocked, or with `cortex policy reseal` between installs when locked) preserves both `_cortex/packs/<id>.receipt.json` files, passes `cortex adr audit`, guards `_cortex/decisions/<uid>.md` and `.cortex-pack/<id>.pack` against unforced overwrite (with `--force` rollback on write failure), blocks in-place `adr stamp` on `_cortex/adr.lock`-tracked `_cortex/decisions/` files (`EXIT 78`), and surfaces `policy_lock_reseal_required` + git-commit guidance; (3) `uninstall` rejects path-traversal receipts, parses on-disk rule YAML against `policy.lock.json` `rule_severities` (`EXIT 78`), rolls back un-resealed installs cleanly, respects cross-pack ownership, updates/cleans `_cortex/pack-receipt.json`, and removes empty `_cortex/adr.lock`; (4) all built-in starter packs pass `verify_rule_pack` (including 5-language TS/TSX/JS/JSX/Rust/Python/Go `sql-injection-guard` fixtures) while `eval/policy-rules/raw-sql-ban.yml` stays untouched; (5) omitted/null/blank/non-string `severity:` resolves identically across `rules lint`, `rules pack install`, `rule_synth_gate`, `ast_synthesis`, and `scip_assertion` (including `rules: [...]`); (6) duplicate `pack_id` returns `EXIT 78`, zero-match critic emits `0` findings, `routing_guards` mixed-PR vs all-excluded behavior passes, and nested `.cortex-pack/sub/*.pack` tamper invalidates `cortex serve`'s policy cache; and (7) recursive `ADR-0022` Clap parity + `--builtin` slug confinement pass cleanly.
