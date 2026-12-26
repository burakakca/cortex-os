---
uid: ADR-20261226-BA394F
title: "Human ADR scaffolding, read-only agent template rendering, safe outbound depends_on links, and PROVISIONAL draft size hygiene"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-26
review_horizon_days: 180
amends:
  - ADR-0022
  - ADR-20261215-2C9408
  - ADR-20261222-BD73E9
  - ADR-20261223-63CB25
assumptions:
  - "SQLite Schema v6 (`3.6.0`, `user_version = 6`), `CXSNAP38`, `policy.lock.json` (`1.3`), and archived managed template hashes stay frozen because `edges` and the snapshot codec already support `DEPENDS_ON`."
  - "All 65 sealed `HUMAN_VERIFIED` ADRs remain byte-immutable with bit-identical `stamped_blake3` and `cortex_bound_blake3` digests."
  - "Declaring an outbound `depends_on:` edge does not mutate or narrow the target ADR's authority scope."
revisit_if:
  - A dedicated bounded dependency-query command requires multi-hop traversal outside recall hot paths.
  - "Team repositories require `src ∪ dst` maintainer quorum on `depends_on:` targets rather than `src`-only authority."
path_globs:
  - crates/cortex-core/src/fs_safe.rs
  - crates/cortex-core/src/lib.rs
  - crates/cortex-core/src/retrieval/graph.rs
  - "crates/cortex-core/src/md_sync*.rs"
  - crates/cortex-core/src/maintainers/sigs.rs
  - crates/cortex-core/src/adr_frontmatter_lint.rs
  - crates/cortex-core/src/adr_registry.rs
  - crates/cortex-core/src/adr_registry_local.rs
  - "crates/cortex-core/src/adr_health/**"
  - crates/cortex-core/src/db/conflicts_ops.rs
  - crates/cortex-core/src/rcu/conflicts.rs
  - crates/cortex-core/src/exocortex_steelman_draft.rs
  - crates/cortex-core/src/ears_spec.rs
  - crates/cortex-core/src/bpe_budget/passage.rs
  - crates/cortex-cli/src/cli.rs
  - crates/cortex-cli/src/cli/args_adr.rs
  - crates/cortex-cli/src/cli/args_governance.rs
  - crates/cortex-cli/src/adr/frontmatter_ops.rs
  - crates/cortex-cli/src/commands/mod.rs
  - crates/cortex-cli/src/commands/adr_registry_cmd.rs
  - "crates/cortex-cli/src/commands/adr_*.rs"
  - "crates/cortex-cli/src/commands/adr_site_cmd/**"
  - crates/cortex-cli/src/commands/lint_cmd.rs
  - crates/cortex-cli/src/commands/spec_cmd.rs
  - crates/cortex-cli/src/harnesses/patch_shell_scan/cortex_cli_policy_table.rs
  - crates/cortex-cli/src/harnesses/patch_shell_scan/cortex_cli_policy.rs
risk_tags:
  - governance
  - security
  - cli
  - retrieval
  - one_way_door
cortex_stamp: e5a461e016b8f391ea4be947689e31a3c3b9a2c6118f63f7e7fe10b03f635edc
stamped_blake3: e5a461e016b8f391ea4be947689e31a3c3b9a2c6118f63f7e7fe10b03f635edc
stamped_at: 2026-12-26T18:58:53.605393000Z
cortex_bound_blake3: 919ef9f12e73cc8938aeaddc06aa405533a0a1a81d15f6f81ededaeee57594f4
---

# ADR-20261226-BA394F: Human ADR Scaffolding, Read-Only Agent Templates, Safe Outbound `depends_on:` Links, and `PROVISIONAL` Draft Size Hygiene

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).

## Context

Authoring `PROVISIONAL` ADRs today requires hand-writing YAML or risking `cortex spec to-adr`'s silent file overwrite, while agents lack a read-only template honoring `ADR-0022` leaf disjointness. Although SQLite `edges` and `CXSNAP38` already define `DEPENDS_ON`, frontmatter cannot bind `depends_on:` and graph expansion traverses it bidirectionally across two hops—risking hub fan-in flooding and inbound poisoning. Meanwhile, the `32 KiB` whole-file size warning fails to curb bloated drafts, penalizes `cortex_sigs` blocks, and never appears on the `/dev/tty` Pre-Seal Review Card.

## Decision

1. **Human Scaffolding, Read-Only Templates, and `spec to-adr` Hardening:**
   - Add human-only `cortex adr new <slug> [--preset standard|lightweight] [--title <TEXT>] [--sensitivity shareable|public|local_only] [--workspace <DIR>] [--json]` (`StatelessZeroDb`, `ADR-0022` `MutatingForbidden`, zero aliases/short flags, no `--stdout`). Defaults: `--preset standard` (`one_way_door` + `## Steelman Coverage`; `lightweight` sets `two_way_door`, omits Steelman, keeps all four MADR headings) and `--sensitivity shareable` (blank starter holds no secrets). Enforce subagent quarantine (`EXIT 78`), kebab-case `<slug>` (`1..=64`), control/bidi-free `--title`, symlink-free `docs/adr`, `ADR-YYYYMMDD-<6HEX>` UIDs, pre-write lint, and exclusive `create_new` + `O_NOFOLLOW | O_NONBLOCK` (`0644`) writes.
   - Extend `ReadOnlySafe` `cortex adr new-id` with single-value `--template <standard|lightweight>` (case-sensitive, zero aliases/writes, `sensitivity: shareable`), enforced with closed-set validation and duplicate-flag rejection; bare `new-id` stays byte-identical.
   - Harden `MutatingForbidden` `cortex spec to-adr` with symlink-free directory creation, exclusive `create_new` + `O_NOFOLLOW` writes, default `ADR-YYYYMMDD-<6HEX>` UIDs, strict `--uid` validation, explicit `--sensitivity` defaulting fail-closed to `local_only`, YAML-safe frontmatter `path_globs`, and no duplicate body `path_globs`.

2. **Outbound 1-Hop `DEPENDS_ON` and Bound `depends_on:` Frontmatter:**
   - Restrict `DEPENDS_ON` in graph expansion to **outbound 1-hop only**: exclude from inbound traversal, follow outgoing edges solely at `hop == 0`, and never re-enqueue neighbors reached exclusively via `DEPENDS_ON` (preserving hop-2 expansion via sibling `GOVERNED_BY`/`DERIVES_FROM` edges). Offline recall leaves `depends_on:` non-expanded.
   - Bind optional `depends_on:` conditionally (sorted, deduped) after `verified_by` in the signed digest (bit-identical across all 65 sealed ADRs). Wire into solo tamper guards, SQLite stamp collision diffing (`[] -> [UID]` counts as modified; deprecated targets ignored during unchanged co-signs), multi-file `adr stamp` Pass-2 sync, `/dev/tty` review cards, and `H12`-filtered `adr site` badges (including `CONSTITUTIONAL` axioms in SQLite and Markdown-only modes).
   - Store frontmatter edges as `EDGE-FM-DEPENDS-ON-<ns16>-<SRC>-<DST>` (cross-namespace PK disambiguated) under `src`-only RBAC, active same-namespace `Decision | Axiom` (`HUMAN_VERIFIED | CONSTITUTIONAL`) targets, two-pass sync, cycle refusal, monotonic `valid_from` reactivation, and soft-deprecation on removal, `SUPERSEDES` precedence (including `adr supersede`), and incident retirement across SQLite and RCU eviction.
   - Enforce blocking `INVALID_DEPENDS_ON_UID`, `SELF_DEPENDENCY_FORBIDDEN`, `DEPENDS_ON_SUPERSEDES_CONFLICT`, and cross-file/preflight `ADR_DEPENDS_ON_CYCLE`, plus `adr health` dangling, deprecated/provisional-target, and `H12`-filtered cycle checks (`local_only` excluded before cycle construction under `!strictly_local`).

3. **`8 KiB` `PROVISIONAL`-Only Core Body Cap and Review-Card Surfacing:**
   - Scope non-blocking `ADR_BODY_SIZE_BLOAT` strictly to non-sealed ADRs whose body excluding YAML frontmatter and fence-aware H2 `## Steelman...` sections (resuming on later H1/H2 sections) exceeds `8 KiB` (`8,192` B), grandfathering sealed `HUMAN_VERIFIED` ADRs and `cortex_sigs` blocks while keeping the `64 KiB` hard cap unchanged.
   - Add `PROVISIONAL`-only `ADR_DRAFT_CODE_BLOCK_BLOAT` and `ADR_DRAFT_FILE_INVENTORY_BLOAT` (source-path bullets only), map all three to zero-prose static Steelman hints, and surface bounded warnings lossless-escaped on `/dev/tty` review cards and `--no-db` stderr.

## Relationship to Prior ADRs / Amended Clauses

| Prior ADR | Amended Clause | Clauses Remaining in Force |
| :--- | :--- | :--- |
| `ADR-0022` | Adds `&["adr", "new"]` (`MutatingForbidden`) and `--template` on `ReadOnlySafe` `&["adr", "new-id"]`. | Clap DFS parity, zero aliases, leaf disjointness, redirection blocks, `spec to-adr`. |
| `ADR-20261215-2C9408` | Adds `--template` on `adr new-id` and `depends_on:` to stamp collision diffing. | `ADR-YYYYMMDD-<6HEX>`, `O_NOFOLLOW` scan, `ADR_UID_COLLISION:`, `--allow-restamp`. |
| `ADR-20261222-BD73E9` | Binds `depends_on:` after `verified_by`, extends solo guards, sets `src`-only RBAC. | Schema v6, `yaml_lite`, `amends:` `src ∪ dst` RBAC, `exclude_path_globs`, `H12` `amended_by`. |
| `ADR-20261223-63CB25` | Restricts `DEPENDS_ON` to outbound 1-hop recall and adds it to retirement cascades. | `CONFLICTS_WITH`, `adr conflict`, `H12` `edge_revisions`, Context-excluded `consolidate`. |

## Alternatives Considered

- **Add `--stdout` to `cortex adr new`:** Rejected—breaks `ADR-0022` leaf disjointness.
- **Bidirectional 2-Hop `DEPENDS_ON` + `src ∪ dst` RBAC:** Rejected—hub fan-in flooding and unnecessary cross-team signing friction when outbound-only traversal blocks inbound poisoning.
- **Whole-File or Sealed-ADR `8 KiB` Warning:** Rejected—penalizes `cortex_sigs`/Steelman blocks and creates noise on 65 sealed ADRs.

## Consequences

- **Positive:** Non-overwriting scaffolding, safe agent templates, bounded 1-hop `depends_on:` recall without digest drift, pre-seal draft visibility, hardened `spec to-adr`.
- **Trade-offs:** Transitive `DEPENDS_ON` chains do not auto-expand at hop 2; `spec to-adr` needs explicit `--sensitivity shareable|public` for cloud-LLM draft audit; `32 KiB` draft tests move to `8 KiB` core body.

## Steelman Coverage

- **`AX-002` (Zero Agent Self-Approval):** `cortex adr new` and `cortex spec to-adr` stay `MutatingForbidden` with unconditional subagent quarantine (`EXIT 78`) and emit strictly `PROVISIONAL`; `cortex adr new-id --template` performs zero writes and accepts strictly one `"standard"` or `"lightweight"` flag.
- **`AX-001` (Fail-Closed FS, SQL & Tamper Boundaries):** Writes enforce symlink-free directory creation, `create_new` + `O_NOFOLLOW | O_NONBLOCK`, EUID checks, and post-open `fstat`; all `DEPENDS_ON` SQL uses static parameterized queries scoped by `namespace` with monotonic `valid_from`. Stripping `cortex_bound_blake3` while `depends_on:` remains present trips all four verification surfaces (SQLite sync, stamp sync, local lint, and static portal), while stripping both `depends_on:` and `cortex_bound_blake3` trips SQLite-backed Markdown and stamp sync.
- **`ADR-0002` → `ADR-20261223-812C58` (Scoped Grants Evolution):** `cortex adr new` and `cortex spec to-adr` remain non-grantable `MutatingForbidden` leaves outside agent execution.
- **`H12` Privacy Wall (`cloud_llm` Default):** Graph expansion, `adr health` (excluding `local_only` before cycle construction), and `adr site` filter `local_only` targets fail-closed; `spec to-adr` defaults to `local_only`; Steelman draft audit emits strictly static zero-prose hints; `/dev/tty` review cards lossless-escape every warning.
- **`AX-004` & SCIP 1-Hop Callers (`args_adr.rs` → `cli.rs`, `fs_safe.rs` → `cortex-admin`):** Zero `unsafe` outside `crates/cortex-sys`; `cortex adr new` runs as `StatelessZeroDb`; exclusive file-creation support in `fs_safe.rs` is strictly additive; new code lives in fresh modules and extracted helpers honoring Structural Rust Modularity v2 ceilings.
