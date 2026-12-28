# v4 Roadmap: Single `.cortex/` Repository Root Directory

**Consolidating `_genesis/`, `_cortex/`, `.cortex/`, `.cortex-pack/`, and `policy.lock.json` into one `.cortex/` directory with backward-compatible reads and zero weakening of tamper or cryptographic guarantees.**

- **Version & Schema SSOT:** See [Versioning & Release Architecture](./versioning-and-release-architecture.md#2-two-axis-versioning-single-source-of-truth).
- **Navigation:** [Home (`README.md`)](../../README.md) · [Docs Index](../README.md) · [How It Works](../how-it-works.md) · [CI & Teams](../ci-and-teams.md) · [Architecture](./architecture-and-internals.md) · [Security Hardening](./security-hardening-and-trust-boundaries.md)

> [!IMPORTANT]
> **Roadmap Status (Pre-ADR Design Plan):** This document specifies the target architecture, security invariants, codebase impact, and release-milestone rollout for v4. No on-disk layout migration happens in `v3.23.x`. Before implementing the `v3.24` resolver layer or `policy.lock.json` v2.0, every `one_way_door` schema/trust change must go through `cortex_steelman_challenge` and a human-sealed ADR in `docs/adr/`.

---

## 1. Why Consolidate Into One `.cortex/` Directory?

Today, a fully enabled CORTEX-OS team repository can create up to **five** separate CORTEX-owned entries at the repository root:

1. `_genesis/` (`constitution.yaml`, `maintainers.toml`)
2. `_cortex/` (`adr_lifecycle.json`, `adr.lock`, `decisions/*.md`, `packs/*.receipt.json`)
3. `.cortex/` (`rules/*.yml`, `managed.lock.json`)
4. `.cortex-pack/` (`*.pack` domain critic cartridges)
5. `policy.lock.json` *(plus optional `policy.lock.json.sig` / `policy.lock.json.sigs`)*

Consolidating all CORTEX-owned repository governance state under **one `.cortex/` directory** eliminates root-directory clutter—the #1 aesthetic objection developers raise against governance tools—while also simplifying path protection because `.cortex/**` is already an unconditional Tier-1 protected tree across hooks, `ci-check`, and every OS sandbox profile.

### What Intentionally Stays Outside `.cortex/`

| Location | Why It Stays Separate |
| :--- | :--- |
| **`docs/adr/*.md`** | Human-authored Architecture Decision Records belong alongside project documentation where engineers browse and link them naturally. |
| **Host-mandated tool configs** (`.claude/`, `.cursor/`, `.agents/`, `.opencode/`, `.pi/`, `.mcp.json`, `opencode.json`, `AGENTS.md`, `.github/workflows/cortex-ci.yml`) | File locations are fixed by the upstream IDE, CLI agent, or GitHub Actions runtime. |
| **`~/.cortex/`** (`$CORTEX_HOME`) | Workstation-local SQLite databases, embeddings, grants, audit logs, and personal profiles—never committed to Git. |

---

## 2. Target v4 `.cortex/` Layout & Legacy Path Mapping

Notice one critical disambiguation: in v3, `.cortex-pack/*.pack` holds **domain critic cartridges** (hashed in `policy.lock.json::packs_blake3`), while `_cortex/packs/<pack_id>.receipt.json` holds **`ADR-0025` rule-pack install receipts**. The v4 layout assigns **distinct subdirectories** so they can never collide:

| Legacy v3 Path | Target v4 Path | Artifact Role |
| :--- | :--- | :--- |
| `_genesis/constitution.yaml` | `.cortex/constitution.yaml` | Repository constitution, axioms, guardian watch, SCIP sensitivity |
| `_genesis/maintainers.toml` | `.cortex/maintainers.toml` | Team maintainer SSH public keys, roles, scopes, approval/veto policies |
| `policy.lock.json` *(+ `.sig` / `.sigs`)* | `.cortex/policy.lock.json` *(+ `.sig` / `.sigs`)* | Monotonic policy ratchet & cryptographic digests (`schema_version: "2.0"`) |
| `.cortex/managed.lock.json` | `.cortex/managed.lock.json` | Unchanged — template ownership & 3-way merge manifest (`ADR-0001` / `ADR-0018`) |
| `_cortex/adr_lifecycle.json` | `.cortex/adr_lifecycle.json` | Signed Git ADR lifecycle ledger (`ADR-20261222-9807F7`) |
| `_cortex/adr.lock` | `.cortex/adr.lock` | Adopted external/pack ADR BLAKE3 lockfile |
| `.cortex/rules/*.yml` | `.cortex/rules/*.yml` | Unchanged — executable Tier 1 AST & Tier 2 SCIP rules |
| `.cortex-pack/*.pack` | `.cortex/critic-packs/*.pack` | Tag-routed domain critic cartridges (`ADR-0025`) |
| `_cortex/packs/<pack_id>.receipt.json` *(and legacy `_cortex/pack-receipt.json`)* | `.cortex/pack-receipts/<pack_id>.receipt.json` | Atomic rule-pack provenance receipts (`ADR-0025`) |
| `_cortex/decisions/*.md` | `.cortex/decisions/*.md` | Quarantined pack-installed / adopted ADR Markdown files |

```text
.cortex/
├── constitution.yaml
├── maintainers.toml
├── policy.lock.json
├── managed.lock.json
├── adr_lifecycle.json
├── adr.lock
├── rules/
│   └── *.yml
├── critic-packs/
│   └── *.pack
├── pack-receipts/
│   └── <pack_id>.receipt.json
└── decisions/
    └── *.md
```

---

## 3. Codebase Blast Radius Inventory

Hardcoded governance paths are currently spread across both Rust crates and non-Rust policy/CI/sandbox artifacts:

| Surface | Current Footprint | Key Subsystems |
| :--- | :---: | :--- |
| **`_genesis/`** | **185 `.rs` files** | `exocortex.rs`, `calibrate.rs`, `maintainers/`, `policy_ratchet/`, `ci_check/policy_lock.rs`, `ci_check/adr_lifecycle*.rs`, `adr_health/`, `doctor/`, `upgrade/`, `stateless_fallback/` |
| **`_cortex/`** | **340 `.rs` files** | `adr_lifecycle/`, `adr_registry.rs`, `adr/lock_guard.rs`, `rule_packs/{install,receipts,uninstall}.rs`, `md_sync.rs`, `ci_check/{mod,adr_lifecycle,adr_lifecycle_git,protected}.rs`, `governance_paths.rs` |
| **`policy.lock.json`** | **163 `.rs` files** | `policy_ratchet/{lockfile,io,controls}.rs`, `ci_check/policy_lock.rs`, `commands/policy_cmd.rs`, `doctor/`, `harnesses/`, `orchestrate/` |
| **`.cortex-pack/`** | **56 `.rs` files** | `critic/pack_loader.rs`, `policy_ratchet/io.rs`, `rule_packs/{install_fs,uninstall}.rs`, `governance_paths.rs` |
| **`.cortex/managed.lock.json` & `.cortex/rules/`** | **44+ `.rs` files** | `upgrade/`, `ast_synthesis.rs`, `yaml_rule_severity/`, `ci_check/tier1.rs` |
| **Non-Rust CI, Sandboxes & Templates** | **7+ files** | `.github/workflows/cortex-ci.yml` (`:(icase)_cortex/decisions/**/*.md`), `profiles/.srt-settings.json`, `profiles/scip-macos-seatbelt.sb`, `.container-use/environment.json`, `crates/cortex-core/src/adr_health/citations.rs` (`OPTIONAL_CORTEX_GOVERNANCE_ARTIFACTS`), embedded harness templates (`AGENTS.md`, skills), `scripts/docs-ssot-check.py` |

Centralizing path resolution behind **one `RepoLayoutResolver` module in `cortex-core`** is therefore a strict prerequisite before changing any default write path.

---

## 4. Non-Negotiable Security & Compatibility Invariants

### 4.1 Backward-Compatible Dual-Read With Fail-Closed Split-Brain Detection
To prevent shadow-policy or shadow-maintainer smuggling during the transition window, `RepoLayoutResolver` enforces **strict singleton exclusivity**:
- For every singleton governance artifact (`constitution.yaml`, `maintainers.toml`, `policy.lock.json`, `policy.lock.json.sig`, `policy.lock.json.sigs`, `adr_lifecycle.json`, `adr.lock`):
  - If **only** the v4 `.cortex/<file>` path exists -> resolve v4.
  - If **only** the legacy v3 path exists -> resolve legacy (backward-compatible read).
  - If **both** paths exist simultaneously (or either is a symlink/non-regular file) -> **fail closed with `EXIT 78` (`POLICY_TAMPER_DETECTED: SPLIT_BRAIN_GOVERNANCE_LAYOUT`)**. Never silently prefer one over the other.
- For directory collections (`critic-packs/` vs. `.cortex-pack/`, `pack-receipts/` vs. `_cortex/packs/`, `decisions/` vs. `_cortex/decisions/`):
  - When `policy.lock.json` declares `layout_version: 2`, any legacy `_genesis/`, `_cortex/`, `.cortex-pack/`, or root `policy.lock.json` artifact present in the same tree fails closed (`EXIT 78`).
  - In unlocked or legacy `v1.x` repositories, dual-presence across old and new collection directories likewise fails closed (`EXIT 78`) unless explicitly operating inside the atomic migration command.
- Every probe inside `RepoLayoutResolver` preserves full `O_NOFOLLOW | O_NONBLOCK`, parent symlink-chain verification, and ASCII case-insensitive / NFC segment parity (matching `ADR-0010` and `ADR-0020`).

### 4.2 Cryptographic & Schema Continuity
Several core cryptographic primitives already hash **raw file bytes rather than relative paths**, simplifying migration:
- **Survives relocation byte-identically:**
  - `policy_ratchet/io.rs`: `constitution_blake3` and `maintainers_blake3` hash content bytes only.
  - `adr_lifecycle/sigs.rs::canonical_adr_lifecycle_signing_payload` and `adr_lifecycle/solo_pin.rs::compute_solo_pin_mac`: bind lifecycle entry content (`ledger_blake3`, `revision`, and canonical workspace root `canon_ws_root`), not the literal path `_cortex/adr_lifecycle.json`. Existing team SSHSIG signatures and solo host pins remain valid after moving `_cortex/adr_lifecycle.json` -> `.cortex/adr_lifecycle.json`.
- **Requires explicit v4 schema handling:**
  - **`policy.lock.json` v2.0:** Add `schema_version: "2.0"` with explicit `layout_version: 2`, keeping full N-1 read/verify compatibility for `"1.1"`, `"1.2"`, and `"1.3"` lockfiles (and keeping `V1_2_SMUGGLE_KEYS` / `V1_3_SMUGGLE_KEYS` anti-smuggling intact). Keep `packs_blake3` keyed by packs-root-relative POSIX path (`strip_prefix(root_dir)` in `collect_pack_files_recursive_nofollow`) so cartridge digests stay stable across `.cortex-pack/` -> `.cortex/critic-packs/`.
  - **`.cortex/managed.lock.json` (`ADR-0018`):** Currently keys `"_genesis/constitution.yaml"`. Layout migration atomically rewrites that entry key to `".cortex/constitution.yaml"` (preserving customization metadata and 3-way merge bases), and `historical_template_hashes.json` / `archive-template-hashes.py` records both v3 and v4 template path keys.
  - **`ADR-0025` rule-pack receipts (`rule_packs/uninstall.rs`):** Existing receipts record relative filenames scoped to fixed roots (`.cortex/rules/`, `_cortex/decisions/`, `.cortex-pack/`). `uninstall` must map legacy receipt roots cleanly to `.cortex/decisions/` and `.cortex/critic-packs/` when running in a v4 layout while keeping single-segment leaf filename validation (`no ..`, `no /`) and symlink checks unchanged.

### 4.3 `cortex ci-check` Migration-PR Semantics
In the PR that migrates a repository from v3 to v4, `<effective_base>` uses the v3 layout while `<head>` uses the v4 layout. Currently `crates/cortex-cli/src/ci_check/policy_lock.rs` hardcodes `_genesis/constitution.yaml` in `verify_working_tree_constitution_matches_base_lock`, root `policy.lock.json.{sig,sigs}`, and `path_globs = ["policy.lock.json"]` for ratchet quorum scoping.

Under the v4 `ci-check` contract:
1. Resolve `<effective_base>` layout and `<head>` layout independently via `RepoLayoutResolver` over `GitBatchBlobReader` (failing closed if either tree is split-brain).
2. A v3-to-v4 migration PR (`base_layout == V3 && head_layout == V4`):
   - Requires explicit `--policy-approved` (protected governance path change, `EXIT 78` otherwise).
   - Evaluates **monotonic policy ratchet preservation across layouts** (`base_v3.effective_controls <= head_v4.effective_controls`, `parent_controls_floor` preserved, zero weakened rule severities or removed required axioms).
   - Verifies that legacy root `policy.lock.json` and `_genesis/` were cleanly moved rather than leaving a split-brain tree or dropping `_genesis/maintainers.toml` silently.
   - Evaluates team ratchet signature quorum (`policy.lock.json.sigs` at base or `.cortex/policy.lock.json.sigs` at head) against a unified scope covering both `policy.lock.json` and `.cortex/policy.lock.json`.
3. A reverse v4-to-v3 downgrade PR is rejected fail-closed unless explicitly ratified with `--policy-approved` and full team ratchet quorum (preventing accidental layout rollback).
4. `.github/workflows/cortex-ci.yml` updates its staged/diff ADR pathspec from `:(icase)_cortex/decisions/**/*.md` to cover `:(icase)_cortex/decisions/**/*.md`, `:(icase).cortex/decisions/**/*.md`, and `:(icase)docs/adr/**/*.md`.

### 4.4 Path Protection & Sandbox Simplification (Permanent Legacy Guards)
- **Unified v4 protection:** `.cortex` is already listed in `TIER1_ANY_DEPTH_DIRS` (`crates/cortex-core/src/grants/tiers.rs`), `profiles/.srt-settings.json`, `profiles/scip-macos-seatbelt.sb`, and `.container-use/environment.json`. Every relocated file inside `.cortex/` inherits Tier-1 write-denial automatically.
- **Permanent legacy protection:** `_genesis`, `_cortex`, `.cortex-pack`, and `policy.lock.json` **must remain permanently** in `TIER1_ANY_DEPTH_DIRS` / `TIER1_FILENAMES` and sandbox profiles throughout `v4.x` so agents can never plant legacy-path shadow files in a v4 repo or tamper with un-migrated v3 repos.
- **PR frontmatter quarantine parity:** Extend `governance_paths::is_pr_frontmatter_quarantine_md_path` and `collect_staged_md_files` to recognize `.cortex/decisions/**/*.md` alongside legacy `_cortex/decisions/**/*.md` and `docs/adr/**/*.md`.

---

## 5. Release-Milestone Rollout (`v3.24` -> `v4.0` -> `v4.x`)

### Milestone `v3.24` — Centralized Dual-Read Resolver (Zero Breaking Changes)
- **Prerequisite:** Run `cortex_steelman_challenge` and seal a `one_way_door` ADR defining `RepoLayoutResolver`, split-brain `EXIT 78` rules, and `policy.lock.json` v2.0.
- Introduce `crates/cortex-core/src/repo_layout.rs` (`RepoLayoutResolver`) and route all `_genesis/`, `_cortex/`, `.cortex-pack/`, and `policy.lock.json` lookups across `cortex-core` and `cortex-cli` through it.
- Enforce fail-closed split-brain detection across hooks, `serve`, `ci-check`, `doctor`, `lint`, `adr`, `policy`, `rules pack`, and `upgrade`.
- Keep `cortex init` defaulting to the v3 layout so existing tooling and CI images remain 100% compatible; optionally offer `cortex init --layout v4` behind an explicit opt-in flag for early validation.
- Update `adr_health/citations.rs` (`OPTIONAL_CORTEX_GOVERNANCE_ARTIFACTS`) and `governance_paths.rs` to recognize both layouts.

### Milestone `v4.0` — Default Single `.cortex/` Layout + Assisted Migration
- Switch `cortex init` default layout for new repositories to single `.cortex/`.
- Keep full backward-compatible dual-read active for all existing v3 repositories (zero forced breakage on binary upgrade).
- Ship human-only (`/dev/tty` 4-digit PIN, plus team SSHSIG quorum when `maintainers.toml` is locked) **`cortex upgrade --migrate-layout`** with `--dry-run` preview:
  1. Verifies clean Git worktree, zero split-brain files, and valid existing `policy.lock.json` / `managed.lock.json` / `adr.lock`.
  2. Writes an out-of-tree pre-migration backup under `$CORTEX_HOME/upgrades/` (preserving `cortex upgrade --rollback`).
  3. Moves `_genesis/*`, `_cortex/*`, `.cortex-pack/*`, and `policy.lock.json*` into `.cortex/` atomically (`O_NOFOLLOW`, preserving Git rename history).
  4. Rewrites `.cortex/managed.lock.json` entry keys, migrates pack receipts cleanly, and reseals `.cortex/policy.lock.json` as `schema_version: "2.0"` (`layout_version: 2`).
  5. Refreshes embedded harness rules/skills (`AGENTS.md`, skills) and `cortex-ci.yml` to cite `.cortex/` paths, then verifies `cortex doctor` + `cortex lint --health`.
- Surface a non-blocking advisory in `cortex doctor` on v3 repos explaining the optional `cortex upgrade --migrate-layout` path.

### Milestone `v4.x` — Legacy Write Sunset, Permanent Read & Tamper Retention
- Remove legacy v3 write paths from `init`, `calibrate`, `policy`, `rules pack install`, and `adr review` once adoption stabilizes.
- Retain backward-compatible **read-only** support for v3 layouts indefinitely in `ci-check` (for historical `--base` commits) and read-only inspection commands.
- Retain `_genesis/`, `_cortex/`, `.cortex-pack/`, and root `policy.lock.json` **permanently** in Tier-1 path protection and sandbox deny-lists.

---

## 6. Verification Checklist (For Future Implementation PRs)

- [ ] Dual-read unit & integration matrix covering pure v3 repo, pure v4 repo, and every singleton/collection split-brain combination (`EXIT 78`).
- [ ] Cryptographic continuity tests proving existing v3 `adr_lifecycle.json` SSHSIGs, solo pins, and `constitution_blake3` / `maintainers_blake3` digests verify cleanly after relocation.
- [ ] `cortex ci-check --tier 1` migration-PR tests (`--base` v3 -> `--head` v4): blocks without `--policy-approved`, blocks on any control weakening or silent deletion of `maintainers.toml`, passes when monotonic + approved.
- [ ] `cortex upgrade --migrate-layout --dry-run`, live migration, and `--rollback` round-trip tests (solo + team locked repos + installed `ADR-0025` rule packs + critic cartridges).
- [ ] Sandbox & `PreToolUse` red-team tests confirming `.cortex/**` and all legacy paths remain unconditionally Tier-1 write-denied across all 6 harnesses, `srt`, Seatbelt, `bwrap`, and `container-use`.
