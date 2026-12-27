---
uid: ADR-20261227-EB62D3
title: Direct-snapshot rejected-option Steelman recall and Stage-5 draft depends_on audit parity
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-27
review_horizon_days: 180
amends:
  - ADR-20261223-4A6AF8
  - ADR-20261226-BA394F
assumptions:
  - "SQLite v6 (`3.6.0`), `CXSNAP38`, `policy.lock.json` (`1.3`), UDS `PROTOCOL_VERSION` (`3.3.0-FINAL`), `SteelmanResponse` wire fields, managed templates, and all sealed `HUMAN_VERIFIED` ADRs stay unchanged."
  - "`ActiveSnapshot.adj_in` stores strictly `StageStatus::Active` edges, and `ActiveSnapshot` retains full raw ADR bodies prior to Stage-1 distillation."
  - "Warm daemon `cortex_steelman_challenge` stays `< 500 ms` via bounded in-memory scanning with zero extra SQLite or subprocess I/O."
revisit_if:
  - "Offline stateless Steelman hydrates verified Git Markdown ADRs into an ephemeral snapshot rather than an empty `RcuIndex`."
  - Empirical evaluation shows pure-paraphrase or cross-lingual rejected options require dedicated per-option vectors.
path_globs:
  - crates/cortex-core/src/exocortex_rejected_options.rs
  - crates/cortex-core/src/exocortex_cognitive.rs
  - crates/cortex-core/src/exocortex_matching.rs
  - crates/cortex-core/src/exocortex_steelman_draft.rs
  - crates/cortex-core/src/lib.rs
  - crates/cortex-cli/src/serve/steelman_ops.rs
risk_tags:
  - governance
  - security
  - privacy
  - epistemic
  - one_way_door
cortex_stamp: 433778ac74794271eb1c9eb269ce534767df764fa05e0cb71da74756cb95179b
stamped_blake3: 433778ac74794271eb1c9eb269ce534767df764fa05e0cb71da74756cb95179b
stamped_at: 2026-12-27T09:42:39.591037000Z
cortex_bound_blake3: c6c2833c76be6a3e6e7372ec5c1045da3a889ad49851e1177a0f03bb42b01ddc
---

# ADR-20261227-EB62D3: Direct-Snapshot Rejected-Option Steelman Recall and Stage-5 Draft `depends_on:` Audit Parity

## Context

`cortex_steelman_challenge` recalls active ADRs through `StrictFilter` path scoping and Stage-1 distillation, stripping `RecallNodeHit.body` to `## Decision` clauses and hiding rejected alternatives recorded in other modules. Meanwhile, Stage-5 `draft_adr_path` auditing resolves `amends:` and `supersedes:` against live RCU state but omits `depends_on:` targets added by `ADR-20261226-BA394F`. Reading raw `ActiveSnapshot` bodies outside `StrictFilter` must preserve `H12` `local_only` isolation, delta masking, fail-closed `SUPERSEDES` suppression, precision gating, and bounded sanitized output.

## Decision

1. **Direct-Snapshot Scanning, Single-Snapshot Sharing & Fail-Closed `H12` Invariants:**
   - Isolate rejected-option scanning in `#![forbid(unsafe_code)]` `crates/cortex-core/src/exocortex_rejected_options.rs`, and extract an inline helper from `execute_steelman_challenge_with_options` so it shrinks below its modularity ceiling.
   - Load `Arc<ActiveSnapshot>` once per Steelman call, sharing it across `WorkspaceTermDf` and rejected-option scanning. Reuse `collect_live_namespace_nodes` (reverse `snap.delta.iter_active()` before active `snap.nodes`) so `uid` deduplication precedes liveness and `H12` checks—ensuring delta downgrades to `local_only` or retirements mask stale base slots.
   - Filter to `Decision | Axiom` (`namespace`-matched, `Active`, `HumanVerified | Constitutional`, egress-allowed via `normalize_retrieval_egress`), skip the draft's `uid` (case-insensitively), sort by `(canonical valid_from DESC, wal_seq DESC, uid ASC)`, and cap at `<= 512` nodes and `<= 32` options per ADR. Empty offline snapshots return empty with zero I/O.
   - Exclude zombie-active ADRs via one fail-closed helper shared with Stage-5 `depends_on:`: suppress `target` iff `snap.adj_in.get(&target.uid)` holds a same-namespace `Supersedes` edge (non-self) whose `src_uid` resolves to a live recallable, egress-allowed node in `snap`. Non-live (deprecated/vetoed) or `local_only`-hidden superseders never suppress visible targets under `cloud_llm`.

2. **Fence-Aware Parsing, Non-Rejected Exclusion, Label-Anchored DF/IDF Gating & Bi-Directional Framing:**
   - Parse outside fenced code blocks under case-insensitive alternatives/options H2s (`Alternatives[ Considered]`, `Rejected Alternatives|Options`, `Options|Considered Options`, `Pros and Cons[ of the Options]`), supporting `1.`, `-`/`*` (indented continuations, bold `.` or `:` labels, `Rejected—`, trailing `Rejected.`), and MADR `### Option` subsections; stop on trailing stored `path_globs:`/`risk_tags:` lines.
   - Extract `Chosen option:` outside fences (normalizing quotes, bold, backticks, brackets, `, because`/`—` tails, `Option N:` prefixes) and exclude matches. Deduplicate per ADR preferring `Pros and Cons` over `Considered Options`, skipping `* Good/Neutral, because` under generic `### Option N` headings. Exclude chosen/selected/adopted/shipped label tags and opening non-rejected shipped verdicts (`shipped regardless`, `also shipped` without an explicit rejection verdict, preserving `ADR-20261224-1C58C2`)—never substring-scanning rationale prose. Require an explicit rejection marker under neutral `Considered Options`/`Pros and Cons` when `Chosen option:` is absent.
   - Match `decision_summary` + `draft.sanitized_heading` (never the 320-token draft body) against the **option label** (using the first non-Good/Neutral summary line only for generic `### Option N` headings) to avoid rationale-inversion false positives.
   - Apply `H12`-filtered workspace DF across **all** token classes (extending `WorkspaceTermDf` to `>= 2`-char tokens and tracking compound flags/identifiers like `--allow-domain`/`snake_case`): drop non-code terms at `df/N > 0.30` and code/acronym terms at `df/N > 0.40` for `N >= 10` (`> 0.50` for `6 <= N < 10`, blocking `SQLite`/`JSON`/`CLI`/`local_only` spam), plus single-pass `O(|O|*|Q|)` option DF (`>= 40%` for `>= 8` options, `>= 60%` for `5..=7`, `100%` for `3..=4`). Require `>= 2` discriminative tokens (with coverage or domain-term corroboration) and, for `N >= 6`, normalized smooth IDF `mean((ln((N+1)/(df.max(1)+1)) / ln((N+1)/2)).clamp(0.0, 1.0)) >= 0.60`. Keep `<= 1` match per ADR.
   - Query `snap.node_lifecycle_for(..., opts.now_iso_opt)` and frame `CONTESTED`/`REVIEW_DUE` matches bi-directionally. Sanitize `uid`, label, and rationale (stripping control, bidi, zero-width, `\u{00AD}`, XML, backticks), pre-budget label truncation so fixed framing and trailing prompts never clip or overflow, and cap at **`<= 2` items (`<= 180` chars each)**.

3. **Additive Field, Priority Slotting & Stage-5 `depends_on:` Parity:**
   - Add optional `rejected_option_blind_spots: Vec<String>` (`serde(default)`) to `SteelmanChallengeResponse` without altering `SteelmanResponse` wire schema, `requires_explicit_rationale`, `counter_thesis`, `blind_spot_rubric`, or `risk_lens_blind_spots`.
   - Slot `rejected_option_blind_spots` in `map_steelman_challenge_to_response` (`MAX_STEELMAN_BLIND_SPOTS = 10`) strictly **after `drift_blind_spots` and before `scip_impact_blind_spots` and `pack_blind_spots`**.
   - Add sanitized `depends_on` (`<= 4` targets, `<= 64` chars) to `ValidatedDraftAdr` and resolve targets in an extracted Stage-5 helper against live `snap` (skipped offline) via canonical `node.uid`. Require active `Decision | Axiom` targets without visible incoming `SUPERSEDES`, run bounded `H12`-filtered BFS (`<= 64` nodes) over `snap.adj_out` (`DependsOn`) for live restamp drafts, order target defects ahead of resolved reminders within `MAX_DRAFT_AUDIT_BLIND_SPOTS = 4`, collapse missing and `local_only` targets to one neutral message (zero oracle), and keep `depends_on:` targets eligible for `unit_params_conflict`.

## Relationship to Prior ADRs / Amended Clauses

| Prior ADR | Amended Clause | Clauses Remaining in Force |
| :--- | :--- | :--- |
| `ADR-20261223-4A6AF8` | Adds `rejected_option_blind_spots` after `drift_blind_spots` and extends Stage-5 auditing to `depends_on:` with defect-first ordering. | 5-stage `draft_adr_path` confinement, `risk_lens_blind_spots` isolation, bi-directional rubric, `revocation_kind`, drift bridge, `governance_events`, online/offline parity. |
| `ADR-20261226-BA394F` | Mirrors active `Decision | Axiom` and `DependsOn` cycle checks in Stage-5 draft auditing. | `adr new`, `adr new-id --template`, outbound 1-hop `DEPENDS_ON`, `cortex_bound_blake3`, `8 KiB` draft cap, `spec to-adr`. |

## Alternatives Considered

- **Read From `RecallNodeHit.body`:** Rejected—Stage-1 distillation strips alternatives and `StrictFilter` hides cross-module ADRs.
- **Per-Option Vectors (`CXSNAP` Bump):** Rejected—adds startup latency, shifts `VectorBgStats`, and churns snapshots before measuring lexical IDF recall.
- **Exempt Code/Acronyms From DF:** Rejected—`SQLite`, `JSON`, `CLI`, and `local_only` appear in `75–99%` of ADRs and would spam proposals.
- **Match Rationale Prose or 320-Token Draft Bodies:** Rejected—cites chosen invariants and unchanged modules, causing false positives.

## Consequences

- **Positive:** Cross-module rejected options and pre-seal `depends_on:` defects surface deterministically within wire budgets and `< 500 ms` warm latency without schema, snapshot, or template churn.
- **Trade-offs:** Pure paraphrases without label overlap do not fire; unstaged cross-draft `depends_on:` cycles stay verified by `adr lint`, `adr_stamp_preflight`, and `md_sync_depends`; offline empty-RCU Steelman emits zero rejected-option warnings.

## Steelman Coverage

- **`AX-003` (`H12` `local_only` / `cloud_llm` Isolation):** `collect_live_namespace_nodes` masks delta downgrades before egress checks; workspace/option DF and Stage-5 `DependsOn` BFS exclude `local_only` nodes under `cloud_llm`; `SUPERSEDES` suppression requires a live egress-allowed `src_uid`; Stage-5 collapses missing and `local_only` targets to one neutral message (zero oracle).
- **`AX-002` (Zero Agent Self-Approval & `PROVISIONAL` Quarantine):** Scans strictly `Active` `HumanVerified | Constitutional` nodes; excludes `PROVISIONAL`/retired nodes; Stage 5 stays read-only; this ADR stays `PROVISIONAL` pending human `/dev/tty` sealing.
- **`AX-004` & `rust-governance-kernel` (Zero `unsafe`, Zero Static Stop-Word Lexicons, Bounded Compute, Modularity):** `#![forbid(unsafe_code)]`; uses corpus DF/IDF rather than language-specific stop-word lexicons; caps scans (`<= 512` nodes, `<= 32` options/ADR, `<= 64` BFS nodes, `O(|O|*|Q|)` DF); extracts `exocortex_rejected_options.rs` and shrinks `execute_steelman_challenge_with_options` below `278` LOC (`lib.rs <= 1490`, all new fns `<= 100` LOC).
- **`ADR-20261223-4A6AF8`, `ADR-20261223-63CB25` & `ADR-20261226-475637` Parity:** Preserves `SteelmanResponse` wire schema, `risk_lens_blind_spots` isolation, `counter_thesis`/`blind_spot_rubric` Jaccard (`<= 0.35`), `TwoWayDoor` escalation invariants, online/offline mapper parity, `CONFLICTS_WITH` boundaries, and `CXSNAP38` Decision-first passage indexing.
