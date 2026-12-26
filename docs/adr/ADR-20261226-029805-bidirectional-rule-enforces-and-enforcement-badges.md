---
uid: ADR-20261226-029805
title: "Bidirectional rule enforces schema, unified severity resolution, H11/H12-safe portal badges, and ADR enforcement health"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-26
review_horizon_days: 180
amends:
  - ADR-0003
  - ADR-0025
  - ADR-20261222-BD73E9
  - ADR-20261226-BA394F
assumptions:
  - "SQLite Schema v6 (`3.6.0`, `user_version = 6`), `CXSNAP38`, `policy.lock.json` (`1.3`), and managed harness templates remain unchanged."
  - "All existing sealed `HUMAN_VERIFIED` ADRs remain byte-immutable with bit-identical `stamped_blake3` and `cortex_bound_blake3` digests."
  - "Built-in starter packs omit `enforces:` so `canonical_pack_digest` and `_cortex/decisions/` `PROVISIONAL` quarantine remain unchanged."
revisit_if:
  - Rule-to-ADR links require clause-level scoping or versioned ranges beyond flat UID lists.
  - "`policy.lock.json` adds a dedicated cryptographic rule-to-ADR attestation map separate from `rules_blake3`."
path_globs:
  - crates/cortex-core/src/yaml_rule_severity.rs
  - "crates/cortex-core/src/yaml_rule_severity/**"
  - crates/cortex-core/src/ast_synthesis.rs
  - crates/cortex-core/src/ast_synthesis_blind_gate.rs
  - crates/cortex-core/src/scip_assertion.rs
  - crates/cortex-core/src/rule_packs/verify.rs
  - "crates/cortex-core/src/adr_health/**"
  - crates/cortex-admin/src/dto.rs
  - crates/cortex-admin/src/queries/mod.rs
  - crates/cortex-cli/src/commands/rules_cmd.rs
  - crates/cortex-cli/src/ci_check/tier1_clean.rs
  - "crates/cortex-cli/src/commands/adr_site_cmd/**"
  - crates/cortex-cli/src/commands/adr_health_cmd.rs
  - crates/cortex-cli/src/commands/lint_cmd.rs
  - crates/cortex-cli/src/commands/synth_export_cmd.rs
  - crates/cortex-cli/src/mcp_stdio/adr_health_args.rs
  - crates/cortex-cli/src/ui/http/routes.rs
  - ".cortex/rules/**"
risk_tags:
  - governance
  - security
  - rules
  - portal
  - one_way_door
cortex_stamp: b18209aac680ab724d4dae71fb4a625ac2be68c3a47e74039c7e50154129f478
stamped_blake3: b18209aac680ab724d4dae71fb4a625ac2be68c3a47e74039c7e50154129f478
stamped_at: 2026-12-26T20:23:33.095271000Z
cortex_bound_blake3: a7e4c3cbacef47c6dadfe4989fa277bbbf321ab7237ae9c52a0a8a2384fae3d2
---

# ADR-20261226-029805: Bidirectional Rule `enforces:` Schema, Unified Severity Resolution, `H11`/`H12`-Safe Portal Badges, and ADR Enforcement Health

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).

## Context

Sealed ADRs may list `verified_by:` rule IDs, yet editing a sealed ADR invalidates its digest. Meanwhile, `.cortex/rules/*.yml` has no canonical field linking rules to ADRs, three `.cortex/rules/**` readers duplicate `H12` filtering with stale `"warning"` defaults instead of `effective_yaml_rule_severity` plus `policy.lock.json` overrides, `cortex export-rule` omits metadata, and stateless solo portals drop stamped solo ADRs instead of badging them as unverified.

## Decision

1. **Canonical Rule-Side `enforces:` Schema Across All Parsers:**
   - Support optional `enforces:` on standalone rules, wrappers (`rules: [...]`), and child rules: omitted/`null`, a single string, or a sequence (`<= 32` distinct UIDs). Validate every UID fail-closed via `is_valid_adr_uid`, sort and deduplicate, and inherit wrapper `enforces:` onto children unless overridden (including `[]` to clear).
   - Strip CORTEX governance keys (`enforces`, `sensitivity`, `epistemic_status`, `status`, `axiom_ref`, `tier`, plus `severity: null`) before `ast-grep-config` (including TSX clones), and assign normalized `enforces` onto `ScipPathAssertionRule` post-deserialization.
   - Enforce fail-closed `enforces:` validation across every rule parser and validator (`ast_synthesis`, `ast_synthesis_blind_gate`, `rule_packs/verify`, `scip_assertion`, both `rules_cmd` lint loops without short-circuiting sibling locked rules, `ci_check/tier1_clean`, and the shared read-only inventory), exposing `enforces: Vec<String>` on compiled AST/SCIP rules and `AdminRuleItem` (omitted when empty). Keep built-in starter packs free of `enforces:`.

2. **Unified Severity Resolution, Lockfile Overrides, and Fail-Closed `H12`/`H8` Visibility:**
   - Consolidate read-only `.cortex/rules/**/*.{yml,yaml}` scanning into one `cortex-core` helper enforcing `O_NOFOLLOW`, EUID checks, depth `<= 8`, cap `<= 512`, `256 KiB` per-file cap, and typed error propagation (preserving tamper refusal across `cortex-admin` overview/HTTP `403`, `adr site` `EXIT 78`, and `adr health` sandbox degradation).
   - Replace `"warning"` defaults in `adr site`, `adr health`, and `cortex-admin` with `effective_yaml_rule_severity` (`"hint"` AST, `"block"` SCIP) ranked via one canonical ranker (`error|block|critical|high|deny` = `3` **`Enforced in CI`**; `warning|warn` = `2` and `info|hint|note` = `1` **`Advisory`**; `off|none|disabled` = `0` **none**; unranked strings fail closed without lockfile promotion), tightened monotonically by verified `policy.lock.json` `rule_severities`; blocking overrides advisory across duplicate/multi-rule links.
   - Preserve fail-closed `H12`/`H8` visibility (`ADR-20261222-BD73E9` §4.3): under non-`strictly_local` egress or public portals, rules without explicit or inherited `sensitivity: public | shareable` AND `epistemic_status | status: HUMAN_VERIFIED | CONSTITUTIONAL` stay hidden. `cortex export-rule` scaffolds emit `epistemic_status: PROVISIONAL` inheriting only the source node's verified `sensitivity:`. Annotate repository `.cortex/rules/*.yml` explicitly (preserving locked rule IDs and targeting active superseding ADRs) via `/dev/tty` reseal.

3. **`H11`-Safe `UNVERIFIED_STAMP_ONLY` Solo Portals and `adr health` Enforcement Diagnostics:**
   - Preserve `H11` anti-forgery in `adr site`: never grant `HUMAN_VERIFIED`, `CONSTITUTIONAL`, or `AI-Active` from unverified solo Markdown; keep unstamped solo Markdown excluded and tampered stamps `Denied`. For `docs/adr/` solo Markdown (never `_cortex/decisions/`, no `maintainers.toml`, lock quorum `<= 1`, no signatures) with a valid `stamped_blake3` (and valid `cortex_bound_blake3` when epistemic fields exist) absent from SQLite, emit `epistemic_status: "UNVERIFIED_STAMP_ONLY"`, `stage_status: "UNVERIFIED"` with zero unverified Markdown graph edges and monotonic `_cortex/adr_lifecycle.json` deprecation suppression; replace case-insensitively with verified SQLite `HUMAN_VERIFIED` (`source: "sqlite"`) when present.
   - Emit `Enforced in CI` and `Advisory` badges on non-`VETOED` ADRs in `adr site` (static HTML and inline JS, plus rule `Enforces:` tags) and in additive `AdrHealthReport.enforcement_badges` plus `AdrHealthSummary.{enforced_in_ci_adrs, advisory_enforced_adrs}` (counting all pre-truncation `enforcement_badges` entries across active sealed ADRs, active DB-only verified decisions when DB-checked, and enforced constitutional axioms; bounded strictly `<= 256 KiB` in MCP even when `findings.len() <= 1`).
   - Treat `enforces:` as canonical and add four `Warning` `adr health` findings: `RULE_DANGLING_ADR_LINK` (checked strictly against egress-visible active sealed ADRs, verified DB decisions, and constitutional axioms—zero `H12` oracle on `local_only`; offline unchecked DB checks `ADR-*`/`AX-*`), `RULE_ENFORCES_RETIRED_ADR` (visible retired targets), `RULE_ENFORCES_PROVISIONAL_ADR` (visible unsealed, vetoed, broken, or unadopted `_cortex/decisions/` targets not verified in SQLite), and `ADR_VERIFIED_BY_MISMATCH` (active sealed ADRs whose `verified_by:` rule has no active matching visible rule enforcing that ADR).

## Relationship to Prior ADRs / Amended Clauses

| Prior ADR | Amended Clause | Clauses Remaining in Force |
| :--- | :--- | :--- |
| `ADR-0003` | Applies `policy.lock.json` `rule_severities` tightening to read-only rule inventories (`adr site`, `adr health`, `cortex-admin`). | Lockfile schema `1.3`, `rules_blake3`, ratchet rules, `ci-check` / `rules lint` checks. |
| `ADR-0025` | Adds `enforces:` validation/stripping across all rule parsers and restores `effective_yaml_rule_severity` parity. | `RulePackManifest` v1.1, built-in packs, `_cortex/decisions/` quarantine, `canonical_pack_digest`. |
| `ADR-20261222-BD73E9` | Unifies `.cortex/rules/**` `H12` inventory, adds `adr health` enforcement badges/findings and `verified_by:` checks, and emits `PROVISIONAL` + inherited `sensitivity:` in `export-rule`. | Fail-closed `H12`/`H8` visibility defaults, Schema v6, `yaml_lite`, `amends:` RBAC, `verified_by:` signing. |
| `ADR-20261226-BA394F` | Renders validly stamped `docs/adr/` solo Markdown absent from SQLite as `UNVERIFIED_STAMP_ONLY` (`stage_status: UNVERIFIED`) with enforcement badges. | `adr new`, `adr new-id --template`, outbound 1-hop `depends_on:`, `8 KiB` draft cap, `spec to-adr`. |

## Alternatives Considered

- **Auto-Expose Omitted-Metadata Rules in `policy.lock.json`:** Rejected—weakens `ADR-20261222-BD73E9` §4.3 fail-closed `H12`/`H8` isolation.
- **Keep ADR-Side `verified_by:` Canonical:** Rejected—attaching rules would force re-sealing immutable ADRs.
- **Grant `HUMAN_VERIFIED` to Stamped Solo Markdown Without SQLite:** Rejected—unkeyed `stamped_blake3` hashes are forgeable (`H11`).

## Consequences

- **Positive:** Rules bind to immutable ADRs without re-sealing, `adr site` and `adr health --json` expose accurate `Enforced in CI`/`Advisory` coverage, stale links surface automatically, and 3-way scanner drift disappears.
- **Trade-offs:** Rule files require explicit `sensitivity: public | shareable` and `epistemic_status: HUMAN_VERIFIED` (plus `/dev/tty` reseal) for public portals and cloud health; active sealed ADRs whose `verified_by:` omits matching `enforces:` emit advisory warnings.

## Steelman Coverage

- **`AX-002` & Protected Tier-1 Paths (`.cortex/rules/**`):** Agent-authored ADRs and `export-rule` scaffolds stay `PROVISIONAL`; `.cortex/rules/**` and `policy.lock.json` remain Tier-1 human-only (operators apply annotations and run `/dev/tty cortex policy reseal`); built-in packs stay quarantined without `enforces:`; `UnverifiedSolo` never grants `HUMAN_VERIFIED` or emits `_cortex/decisions/`.
- **`AX-001` (Fail-Closed Validation & FS Boundaries):** `enforces:` validates every UID via `is_valid_adr_uid` (`<= 32`) and fails closed across all parsers; unranked severities fail closed without lockfile elevation; the shared `.cortex/rules/**` inventory enforces `O_NOFOLLOW`, EUID checks, depth `<= 8`, cap `<= 512`, `256 KiB` file cap, and tamper propagation (`403`/`EXIT 78`); zero `PreToolUse`/`Stop`/`ci-check` or parameterized-SQL checks are relaxed.
- **`ADR-0025` & SCIP 1-Hop Callers (`yaml_rule_severity.rs`):** New `enforces:` and inventory submodules are strictly additive under `yaml_rule_severity`, preserving existing helper signatures and built-in pack digests while restoring `effective_yaml_rule_severity` parity.
- **`ADR-20261222-9807F7` (Lifecycle Ledger Parity):** Verified team SSHSIG and host-local solo keyed-MAC pins remain unchanged for `HUMAN_VERIFIED` and SQLite rows; unpinned solo-ledger deprecation applies strictly monotonically to suppress `UNVERIFIED_STAMP_ONLY` stateless solo entries without mutating `blocked_uids` or applying `Active` badges.
- **`ADR-0002` → `ADR-20261223-812C58` & `H12` Privacy Wall:** Repository rules keep locked IDs (`rule_severities` ratchet) while targeting active superseding ADRs (`ADR-20261223-812C58`, `ADR-20261223-80D037`), and `RULE_ENFORCES_RETIRED_ADR` flags retired targets. Under `cloud_llm`, `local_only` and omitted-metadata rules stay hidden, link diagnostics check only egress-visible sets (zero `local_only` oracle), `finalize_adr_health_response` bounds `enforcement_badges` within `256 KiB`, and zero `unsafe` exists outside `crates/cortex-sys`.
