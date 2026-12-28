---
uid: ADR-20261228-286FA6
title: "Vanilla ADR auto-discovery expansion, zero-FP boilerplate skip, and Nygard/MADR parser refinements"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-28
review_horizon_days: 180
amends:
  - ADR-20261227-84F0B9
path_globs:
  - crates/cortex-core/src/adr_dir_scan.rs
  - crates/cortex-core/src/adr_vanilla.rs
  - crates/cortex-cli/src/commands/adr_health_cmd.rs
  - "crates/cortex-cli/src/commands/adr_site_cmd/**"
risk_tags:
  - governance
  - security
  - privacy
  - cli
  - one_way_door
assumptions:
  - "SQLite Schema v6 (3.6.0, user_version = 6), CXSNAP38, policy.lock.json (1.3), strict YAML 1.2 yaml_lite, READ_ONLY_SAFE_SPECS, MUTATING_FORBIDDEN_CLI_PATHS, and MCP cortex_adr_health wire schemas remain unchanged."
  - "Non-vanilla adr health, adr site, DOC-14, and MCP cortex_adr_health stay pinned to canonical docs/adr/ with H11 anti-forgery and H12 local_only isolation unchanged."
revisit_if:
  - Additional mainstream ADR directory conventions justify expanding opt-in auto-discovery.
  - Category-prefixed or non-hyphenated filename schemes require duplicate prefix detection.
cortex_stamp: 8cc448e6c63710d908198dba1fcb9c0accfff830b540f386c73ae22ac13524d0
stamped_blake3: 8cc448e6c63710d908198dba1fcb9c0accfff830b540f386c73ae22ac13524d0
stamped_at: 2026-12-28T15:14:46.774736000Z
cortex_bound_blake3: f81185660cea4cdbe024199774bec1c4fdde2dbe43d93a2f6281bf3a6abd690f
---

# ADR-20261228-286FA6: Vanilla ADR Auto-Discovery, Boilerplate Filter & Parser Refinements

## Context

`ADR-20261227-84F0B9` established zero-write vanilla Nygard/MADR onboarding. External non-Rust OSS audits exposed four narrow gaps in §1 and §4: mainstream OSS ADR directories miss the initial four-path probe list; common unnumbered and zero-numbered template files emit false-positive warnings while blanket `*-template` matching would drop real numbered ADRs; annotated ISO dates, compound `;` status clauses, `partially superseded by`, line-1 `## ` titles, and lifecycle synonyms are misparsed; and `VanillaAdrStatus::Unknown` renders `UNVERIFIED` alongside `VANILLA_UNVERIFIED`.

## Decision

Amends §1 and §4 of `ADR-20261227-84F0B9` (empty-dir CLI hints and root `--help` copy remain `two_way_door` presentation details).

### 1. Auto-Discovery & Zero-FP Boilerplate Filter (Amends §1)

- **8-path `ADR_AUTO_DISCOVERY_DIRS`:** Append `docs/architecture-decisions`, `docs/architecture/decisions`, `docs/decision_records`, and `adr` (last) after `docs/adr`, `docs/decisions`, `doc/adr`, `doc/architecture/decisions`, preserving prior precedence. Probing stays opt-in (`--vanilla`, `adr import` without `--dir`, `adr lint` without path/`--dir`) via `O_NOFOLLOW`/EUID checks (`is_canonical_docs_adr` true solely for `docs/adr`); non-vanilla `adr health`/`adr site`/`DOC-14`/MCP stay pinned to `docs/adr`.
- **Zero-FP `is_boilerplate_adr_leaf`:** Require `.md`/`.markdown` and match only: (a) exact lowercase stems `readme`, `index`, `template`, `adr-template`, `adr_template`, `madr-template`, `madr_template`, `decision-template`, `decision_template`, `record-template`, `record_template`; or (b) optional `adr` + optional `-`/`_` + non-empty all-`0`/`n`/`x` prefix + `-`/`_` + (`template`|`adr-template`|`adr_template`|`madr-template`|`madr_template`). Blanket `*-template`/`*_template` wildcards are forbidden so numbered ADRs and index docs (`decision_records`) stay scanned. All callers keep fail-closed `!has_cortex_frontmatter_markers`.

### 2. Dates, Status/Metadata Parsing & `UNSPECIFIED` Label (Amends §4)

- **Annotated ISO dates (`parse_strict_vanilla_date`):** After strict `YYYY-MM-DD` (or RFC 3339 with valid timezone) validation, allow trailing annotations only after `,`, space, tab, `(`, or `<!--`; reject invalid dates, bad timestamps, attached digits/`-`/`/`, and `[YYYY-MM-DD]`/`{YYYY-MM-DD}`.
- **Status & line-1 `## ` parsing:** Strip ASCII keywords with boundary checks (no hardcoded byte offsets) and split `;` only at paren/bracket depth `0`. Unwrap balanced trailing `(...)` after `accepted`/`approved`/`implemented`/`partially implemented` so leading `supersedes` adds `supersedes_refs` (keeps `Accepted`) and leading `(partially )?super[sc]eded by` adds `superseded_by_refs` (`Superseded`). Match `partially super[sc]eded[ by]` before `partially implemented` as `Superseded`, skipping bare 4-digit years (`1900..=2100`) unless prefixed with `ADR-`/`ADR `/ `#`. Map `proposal`/`placeholder` -> `Proposed`; `implemented`/`partially implemented` -> `Accepted`; `active`/`final` -> `Accepted` only on concise tails (empty, `.`, `(...)`, or date-prefixed). Treat a line-1 `## ` heading (excluding known ADR sections) as title without closing top metadata, recognizing `### Status` and exiting top metadata on other `### ` headings.
- **Stage label:** Map `VanillaAdrStatus::Unknown::as_stage_status()` to `"UNSPECIFIED"` while keeping `VANILLA_UNVERIFIED` (`H11`) and non-vanilla `"UNVERIFIED_STAMP_ONLY"` unchanged.

## Relationship to Prior ADRs / Amended Clauses

| Prior ADR | Clause Amended | Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-20261227-84F0B9`** | §1 (8-path auto-discovery; zero-FP boilerplate stems) and §4 (annotated dates, compound/lifecycle/line-1-`##` status parsing, `Unknown` -> `UNSPECIFIED`). | Non-vanilla `docs/adr/` pinning, `O_NOFOLLOW`/EUID/64 KiB bounds, `!has_cortex_frontmatter_markers`, `READ_ONLY_SAFE_SPECS`/MCP exclusions, `MutatingForbidden` `adr import`, strict `yaml_lite`, `H11`/`H12`. |

## Alternatives Considered

1. **Blanket `*-template`/`*_template` skip:** Rejected — drops numbered ADRs about templates.
2. **Substring ISO date extraction:** Rejected — masks bad timestamps and placeholders.
3. **Unconditional `active`/`final`:** Rejected — misclassifies prose (`"Final decision pending"`).
4. **Non-vanilla auto-discovery:** Rejected (`H11`/`H12`) — breaks canonical `docs/adr/` checks.

## Consequences

Opt-in discovery covers four additional OSS conventions with invariant precedence, templates stop emitting false positives without weakening frontmatter guards, and status-free vanilla portals render `UNSPECIFIED` with zero schema, lockfile, or MCP changes.

## Steelman Coverage

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[1: Axiom Tension (AX-001)]` Fail-closed security boundaries, `O_NOFOLLOW`, EUID, secret isolation** | All 8 auto-discovery candidates pass through `verify_dir_segments_nofollow` (`symlink_metadata`, symlink/non-dir `EXIT 78`, EUID), pre-`lstat` `.git`/secret filtering, 64 KiB/depth/entry bounds, and fail-closed `!has_cortex_frontmatter_markers` (including unclosed `---` and 4 KiB peeks). |
| **`[2: Axiom Tension (AX-002)]` No agent self-approval of sealed ADRs, promotions, lockfiles, or grants** | Scope is strictly unsealed vanilla scanning, date/status parsing, and stage labeling; `adr import` stays `MutatingForbidden`, `PROVISIONAL` drafts stay excluded from `adr site --vanilla`, sealed ADRs require verified stamps/SSHSIG, and this draft awaits human `/dev/tty` sealing. |
| **`[3: Bi-Directional Premise Check (ADR-20261227-84F0B9)]` & `[Rejected Option: Auto-enable vanilla mode]`** | Upholds `ADR-20261227-84F0B9`: `--vanilla`/`--dir` stay excluded from `READ_ONLY_SAFE_SPECS` and MCP `cortex_adr_health` (zero auto-enabled vanilla mode or `H12` exfiltration), strict `yaml_lite` stays untouched, and `is_canonical_docs_adr` stays true solely for `docs/adr`. |
| **`[Bi-Directional Premise Checks (ADR-20261226-029805, ADR-20261226-BA394F)]` `H11`/`enforces:` parity & draft hygiene** | Non-vanilla `adr site`/`adr health` stay pinned to `docs/adr/`, solo-stamped ADRs keep `UNVERIFIED_STAMP_ONLY`, `enforces:` badges/inventory stay untouched, and this draft stays well within the `<= 8 KiB` core body cap with collision-checked UID `ADR-20261228-286FA6`. |
| **`[rust-governance-kernel]` `#![forbid(unsafe_code)]`, `CommandInitPolicy`, bounded I/O, `cloud_llm`/`local_only` isolation** | Modified modules retain `#![forbid(unsafe_code)]`, `StatelessZeroDb` zero-DB/zero-model paths, bounded reads, fail-closed `cloud_llm` defaults, and unconditional `local_only` exclusion/redaction. |
