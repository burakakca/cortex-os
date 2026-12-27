---
uid: ADR-20261227-84F0B9
title: "Zero-write vanilla Nygard/MADR onboarding, isolated MADR fallback, H12-gated --vanilla/--dir, and cortex adr import"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-27
review_horizon_days: 180
amends:
  - ADR-0022
  - ADR-20261215-2C9408
  - ADR-20261222-2B1AED
  - ADR-20261222-BD73E9
path_globs:
  - crates/cortex-core/src/adr_dir_scan.rs
  - crates/cortex-core/src/adr_vanilla.rs
  - "crates/cortex-core/src/adr_health/**"
  - crates/cortex-core/src/adr_id.rs
  - crates/cortex-core/src/yaml_lite.rs
  - crates/cortex-core/src/md_sync.rs
  - crates/cortex-cli/src/adr.rs
  - crates/cortex-cli/src/cli.rs
  - crates/cortex-cli/src/cli/args_adr.rs
  - crates/cortex-cli/src/commands/adr_cmd.rs
  - crates/cortex-cli/src/commands/adr_health_cmd.rs
  - crates/cortex-cli/src/commands/adr_import.rs
  - crates/cortex-cli/src/commands/adr_registry_cmd.rs
  - "crates/cortex-cli/src/commands/adr_site_cmd/**"
  - crates/cortex-cli/src/harnesses/patch_shell_scan/cortex_cli_policy_table.rs
risk_tags:
  - governance
  - security
  - privacy
  - cli
  - one_way_door
assumptions:
  - "SQLite Schema v6 (3.6.0, user_version = 6), CXSNAP38, policy.lock.json (1.3), and MCP cortex_adr_health wire schemas remain unchanged."
  - Initialized workspaces keep docs/adr/ as canonical storage and preserve fail-closed H12 sensitivity and H11 anti-forgery.
revisit_if:
  - "Teams require non-docs/adr/ canonical storage inside ci-check, stateless fallback, or daemon recall rather than staging into docs/adr/ via cortex adr import."
  - Agent workflows require a workspace-confined --dir option on cortex adr lint beyond the existing positional path argument.
cortex_stamp: dc43fcb63b3c030aaee73699ef24683cb6493d2ed0e82bce257f21d428feb6e8
stamped_blake3: dc43fcb63b3c030aaee73699ef24683cb6493d2ed0e82bce257f21d428feb6e8
stamped_at: 2026-12-27T11:39:20.008307000Z
cortex_bound_blake3: 8f688f5ec260d7f882e3f7be9f7b4a39d6bb3608998343b258a1567f707e901f
---

# ADR-20261227-84F0B9: Zero-Write Vanilla Nygard/MADR Onboarding & `cortex adr import`

## Context

Existing repos store Nygard/`adr-tools`/MADR 2–4 ADRs under `docs/decisions/`, `doc/adr/`, `doc/architecture/decisions/`, or `docs/adr/` with non-YAML-1.2 MADR 4.0 tokens (`@alice`, `{YYYY-MM-DD}`, `status:` links). Uninitialized `adr health`/`adr site` currently probe `$CORTEX_HOME`, write `.git/cortex/ws_cap.token`, fabricate `AX-001..AX-003`, create `--out` early, and default `--out` to `target/cortex-portal`; unsealed ADRs emit no drift checks while relaxing omitted sensitivity globally enables agent `H12` exfiltration; long stems exceed 64-char `is_valid_adr_uid`; and `collect_staged_md_files` grabs unrelated `.md` files (`README.md`).

## Decision

### 1. Shared Recursive `O_NOFOLLOW` ADR Resolver & Scanner

Extract one `#![forbid(unsafe_code)]` resolver/scanner in `cortex-core` for `adr health`, `adr site`, `adr lint`, and `adr import`:

- **Scoped auto-discovery:** Probing `docs/adr`, `docs/decisions`, `doc/adr`, `doc/architecture/decisions` (first existing non-symlink dir) applies strictly to `adr health --vanilla`, `adr site --vanilla`, `adr import` (no `--dir`), and `adr lint` (no `[PATH]`/`--dir`). Non-vanilla `adr health` (`DOC-14`, `cortex_adr_health`, `lint --health`, `ui`) and `adr site` without `--dir` stay on `docs/adr/`.
- **Confined `--dir` (`AX-001`):** Reject empty, NUL, `\`, `..`, `--dir .`, workspace escapes (top-down prefix match, no pre-confinement `canonicalize`), `.git/**`/secrets (`grants::tiers`), symlinks, non-regular files, and foreign EUIDs (`EXIT 78`; missing non-symlink `EXIT 64`). Cap depth `<= 4`, entries `<= 512`, files `<= 64 KiB`.
- **Boilerplate skip:** After regular-file/EUID checks (never single-file `adr lint <FILE>`), skip `README.md`, `index.md`, `adr-template.md` lacking CORTEX keys (`uid`, `epistemic_status`, `stamped_blake3`, `cortex_stamp`, `cortex_bound_blake3`, `cortex_sig`, `cortex_sigs`); skip `> 64 KiB` `---`-prefixed files only if closed (`---`/`...`) within `<= 4 KiB` with zero CORTEX keys.

### 2. Zero-Write Uninitialized & `--vanilla` Execution

Add zero-alias `--dir <PATH>` to `adr health`, `adr site`, `adr lint` (conflicts with optional `[PATH]`), plus `--vanilla` (conflicts with `--db`) to `adr health`, `adr site`:

- **`adr health`:** Under `--vanilla`, or omitted `--db` in uninitialized repos (no `_genesis`, `.cortex`, `_cortex`, `policy.lock.json`, `<common_git_dir>/cortex/ws_cap.token`), set `db_path`/`code_db_path`/`cortex_home` to `None` and `allow_shm_create: false` (`0` workspace/`.git`/`$CORTEX_HOME` touches).
- **`adr site`:** Use `compute_workspace_namespace_readonly`, emit `axioms: []` if `_genesis/constitution.yaml` is absent, default `--out` to `cortex-portal`, defer `--out` creation until validation/rendering pass, and skip default SQLite/`$CORTEX_HOME` pins under `--vanilla` (`StatelessZeroDb`) or uninitialized repos without `--db`. Always enforce `policy.lock.json`, locked axioms, and `maintainers.toml` (`EXIT 78`). Under `--vanilla`, exclude `local_only` and CORTEX `PROVISIONAL` drafts, strictly verify CORTEX-sealed files (`public|shareable`), and render unsealed vanilla ADRs as `VANILLA_UNVERIFIED` / `unclassified` (`H11` safe; non-vanilla `--dir` keeps `UNVERIFIED_STAMP_ONLY` on `docs/adr/`).

### 3. `H12` Boundary & `ADR-0022` Classification

- **Exclude `--vanilla`/`--dir` from `READ_ONLY_SAFE_SPECS`:** Keep agent allowlists at `adr health [--json] [--strict]` and `adr lint [confined-path] [--json]`, and MCP `cortex_adr_health` at `{ strict, namespace }` (zero new default wire keys). Agent `--vanilla`/`--dir` calls fail closed (`EXIT 78`), blocking `H12` exfiltration while permitting human/CI runs without TTY heuristics.
- **Defense-in-depth:** Explicit `local_only` stays excluded in `adr site --vanilla` and redacted under `!strictly_local` in `adr health --vanilla`; secret/`.git` filtering stays unconditional.
- **`MutatingForbidden` `adr import`:** Add `&["adr", "import"]` to `MUTATING_FORBIDDEN_CLI_PATHS` (`StatelessZeroDb`, `ensure_human_non_subagent_process`, `EXIT 78`).

### 4. Strict YAML 1.2 Isolation & Vanilla Drift Checks

- **Strict `yaml_lite`:** Preserve YAML 1.2 (`ADR-20261222-BD73E9`). Isolate MADR 4.0 fallback (`@handle`, `{YYYY-MM-DD}`, `status:` links) and Nygard/MADR 2–3 parsing (`# Title`, `-`/`*`/bold `Date:`/`Status:`, `## Status`, retirement lines `Superseded by`/`Deprecated`/`Rejected` overriding `Accepted`) in an unsealed vanilla parser. Raw frontmatter inspection honors BOM/CRLF/`---`/`...`, fails closed on unclosed `---`, and marks any non-`public|shareable` `sensitivity` (quoted, commented, block-scalar, duplicate) as `explicit_local_only`.
- **Vanilla checks (`adr health --vanilla`):** Keep Trojan-Source, prompt-injection, 64 KiB, and sealed-tamper checks without missing-UID noise. On active vanilla ADRs, emit `ADR_VANILLA_DUPLICATE_PREFIX` (1..6 sequential digits excl. ISO dates, per dir, `H12`-filtered), `ADR_VANILLA_BROKEN_RELATIVE_LINK` (fence/backtick-aware, skipping schemes/secrets, `O_NOFOLLOW`), `ADR_VANILLA_STATUS_DRIFT`, `ADR_VANILLA_INVALID_DATE` (`YYYY-MM-DD`/RFC 3339), whole-body `ADR_BROKEN_FILE_CITATION`, and `ADR_DEAD_PATH_GLOBS`; omit `ADR_REVIEW_DUE`. Add `vanilla_mode`, `vanilla_adrs`, `resolved_adr_dir` to `AdrHealthSummary` (omitted by default).

### 5. `cortex adr import`, Bounded Fallback UIDs & Staged `.md` Scope

- **`cortex adr import --sensitivity <local_only|shareable|public> [--dir <PATH>] [--dry-run] [--workspace <DIR>] [--json]`:** Requires `--sensitivity`, rejects `_cortex/**`/`.cortex/**`/`_genesis/**` `--dir` (`EXIT 78`), keeps `local_only` monotonically, skips sealed, staged `PROVISIONAL`, and retired/rejected files, pre-validates all candidates in memory (lint, `<= 64 KiB`, strict `yaml_lite`, unique UIDs excl. self path in-place, pre-write dest checks, stripped stamps/sigs), and writes preserving filenames into `docs/adr/` (`create_new | O_NOFOLLOW` externally; atomic `O_NOFOLLOW` rename in-place).
- **Bounded `derive_canonical_adr_fallback_uid`:** Keep `<= 64`-char outputs bit-identical; truncate longer stems to `<= 55` ASCII chars + `'-'` + 8-hex uppercase `BLAKE3(stem)` (`<= 64` chars, `is_valid_adr_uid`).
- **Reconciled `collect_staged_md_files`:** Share one case-insensitive `cortex-core` predicate across `md_sync.rs` and `adr.rs` limiting `--staged` to `docs/adr/`, `_cortex/decisions/`, `adr/` (`.md`/`.markdown` in `verify_safe_relative_md_path`), skipping boilerplate before partial-staging checks.

## Relationship to Prior ADRs / Amended Clauses

| Prior ADR | Clause Amended | Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0022`** | `["adr", "import"]` `MutatingForbidden`, exclude `--vanilla`/`--dir`, optional `adr lint [PATH]`. | Clap parity, `!infer_*`, zero aliases, `ADR-0020`. |
| **`ADR-20261215-2C9408`** | Bounded fallback UIDs (`<= 55 + '-' + 8-hex`); scoped `collect_staged_md_files`. | `ADR-YYYYMMDD-<6HEX>`, `ADR_UID_COLLISION:`, `--allow-restamp`. |
| **`ADR-20261222-2B1AED`** | `--vanilla`/`--dir`, uninitialized skip, vanilla drift codes, additive summary. | `READ_ONLY_SAFE_SPECS`, `StatelessZeroDb`, `H12`, `DOC-14`. |
| **`ADR-20261222-BD73E9`** | Isolated MADR fallback; zero synthetic axioms/`.git/` writes; `--out cortex-portal`. | Strict YAML 1.2 `yaml_lite`, Schema v6, digest binding. |

## Alternatives Considered

1. **Auto-enable vanilla mode:** Rejected (`H12`) — agent exfiltration.
2. **Relax `yaml_lite` globally:** Rejected (`ADR-20261222-BD73E9`) — breaks YAML 1.2 parity.
3. **Auto-discover outside `docs/adr/` in non-vanilla modes:** Rejected (`ADR-20261226-029805`) — breaks `DOC-14`/MCP/`H11`.
4. **Stage retired/rejected ADRs:** Rejected (`AX-002`) — resurrects dead decisions.

## Consequences

These flags (`--vanilla`, `--dir`, optional `adr lint [PATH]`, `--out cortex-portal`), `MutatingForbidden` `adr import`, `READ_ONLY_SAFE_SPECS`/MCP exclusions, strict `yaml_lite`, bounded fallback UIDs, and scoped `collect_staged_md_files` become durable contracts with zero schema, `CXSNAP38`, `policy.lock.json`, or MCP wire changes.

## Steelman Coverage

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: Axiom Tension (AX-001)]` Symlinks, `O_NOFOLLOW`, `fstat`/UID, parameterized SQL, fail-closed boundaries** | Shared `cortex-core` ADR resolver/scanner enforces top-down prefix confinement (no pre-confinement `canonicalize`), ancestor/leaf `symlink_metadata`, `O_NOFOLLOW \| O_NONBLOCK`, `fstat` regular-file + current-EUID checks, `--dir .`/`\`/`..` rejection, secret/`.git` exclusion before every FS stat, and depth/entry/64 KiB caps (`EXIT 78` on tamper). `--vanilla` still enforces `policy.lock.json`, locked axioms, and `_genesis/maintainers.toml`, opens zero SQLite handles, defers `--out` creation until after checks pass, and leaves parameterized SQL unchanged. |
| **`[2: Axiom Tension (AX-002)]` Prevent agent self-approval or `PROVISIONAL` escalation** | `cortex adr import` is `MutatingForbidden` (`ADR-0022`) and guarded by `ensure_human_non_subagent_process`, rejects `_cortex/**`/`.cortex/**`/`_genesis/**` `--dir`, writes strictly `epistemic_status: PROVISIONAL` with untrusted stamps/sigs stripped, skips sealed and retired/rejected files (honoring `adr-tools` `Superseded by` override), and requires `/dev/tty cortex adr stamp --staged` to seal. `adr site --vanilla` excludes `PROVISIONAL` drafts, verifies sealed files strictly, and labels unsealed vanilla docs `VANILLA_UNVERIFIED`. |
| **`[3: Superseded Precedent (ADR-0005 -> ADR-20261223-80D037)]` Namespace isolation, OS peer ancestry, harness boundaries** | `adr site` replaces mutating `resolve_workspace_namespace` with `compute_workspace_namespace_readonly`, preserving exact `ws:<blake3>` isolation with zero `.git/cortex/` writes. `adr import` enforces layered peer-ancestry checks, and `--vanilla`/`--dir` exclusion from `READ_ONLY_SAFE_SPECS` preserves six-harness isolation. |
| **`[Bi-Directional Premise Check (ADR-20261222-2B1AED)]` & `[Precedents (ADR-20261226-DEAFC9, ADR-20261222-BD73E9, ADR-20261226-BA394F, ADR-20261226-029805, ADR-0018)]`** | Upholds `ADR-20261222-2B1AED`'s `READ_ONLY_SAFE_SPECS`, WAL-safe RO SQLite, `H12` isolation, and `DOC-14` premises (its single drifted SCIP symbol `SqlitePool::open` was previously replaced by `open_cortex`/`open_code` without weakening read-only SQLite invariants). Uninitialized/`--vanilla` runs create zero `-shm`, `.git/cortex/`, or `$CORTEX_HOME` pin sidecars; `yaml_lite` keeps strict YAML 1.2 parity; fail-closed raw frontmatter scanning blocks `sensitivity: local_only` smuggling and `adr import` preserves `local_only` monotonically; non-vanilla `adr site`/`adr health` stay strictly on `docs/adr/` (`ADR-20261226-029805` `H11`/`enforces:` parity); this ADR stays under the `8 KiB` core body budget. |
| **`[SCIP High Fanout & 1-Hop Callers/Deps]` `cortex-admin/src/queries/mod.rs`, `adr_conflict_cmd.rs`, `adr_review_card.rs`, `axiom_coherence.rs`, `AdrReadFailure`** | Additive fields on `AdrHealthConfig` and `AdrHealthSummary` update all 20 in-workspace struct literals cleanly while keeping `evaluate_adr_health`, `check_constitution_axiom_coherence`, `ActiveConflictPreviewItem`, `run_adr_lint_impl`, `run_adr_site_cli_impl`, and `cortex-admin` `queries` imports (`is_os_sandbox_eperm_*` / `open_sqlite_readonly_wal_safe`) signature-compatible; `check_constitution_axiom_coherence` sees empty `constitution_axioms` when `_genesis/constitution.yaml` is absent. |
| **`[AX-004 & rust-governance-kernel]` `#![forbid(unsafe_code)]`, `CommandInitPolicy`, bounded I/O, Structural Modularity v2** | All new modules (`adr_dir_scan.rs`, `adr_vanilla.rs`, `adr_health/vanilla.rs`, `adr_site_cmd/vanilla.rs`, `adr_import.rs`) enforce `#![forbid(unsafe_code)]`, `<= 100`-LOC functions, and `StatelessZeroDb` tiers (`adr health`, `adr lint`, `adr import`, `adr site --vanilla`). Extracting shared scanner/vanilla helpers shrinks `collect_workspace_context` (`147/150`), `evaluate_adr_health` (`389/389`), `run_adr_site_cli_impl` (`271/271`), `collect_markdown_adrs_nofollow` (`400/400`), and `run_adr_lint_impl` (`128/150`) while keeping `adr_cmd.rs <= 1842` and `md_sync.rs <= 1785`. |
