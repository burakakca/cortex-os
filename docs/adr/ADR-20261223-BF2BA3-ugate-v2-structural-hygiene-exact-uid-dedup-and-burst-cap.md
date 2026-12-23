---
uid: ADR-20261223-BF2BA3
title: "Language-agnostic U-Gate v2 structural hygiene, strict exact-UID DropDuplicate authorization, and score-ranked per-block shadow burst capping"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-23
review_horizon_days: 180
amends:
  - ADR-0009
  - ADR-0015
  - ADR-0030
  - ADR-20261219-BF757B
  - ADR-20261219-DF5688
  - ADR-20261219-FAACBC
assumptions:
  - "Existing SQLite Schema v6 (3.6.0, user_version = 6), policy.lock.json 1.3, and compile-time embedded decision_head_mlp.f16 weights remain frozen without DDL or weight migrations."
  - "Passive U-Gate v2 prefiltering and exact-UID deduplication must remain strictly language-agnostic with zero static natural-language stop-word, negation, or intent lexicons."
  - Existing cap.rs timestamp-then-score eviction order and verified-transcript corroboration semantics remain intact.
revisit_if:
  - Empirical production telemetry justifies recalibrating decision_head_mlp.f16 under ADR-0029 with repo-agnostic imperative task/plan and CLI-output negatives across all seen languages.
  - Observed transcript distributions require tuning the per-block novel shadow insertion budget or frontmatter scan cap.
path_globs:
  - crates/cortex-core/src/ugate/prefilter.rs
  - crates/cortex-core/src/ugate/prefilter_spans.rs
  - crates/cortex-core/src/ugate/prefilter_structural.rs
  - crates/cortex-core/src/ugate/ingest.rs
  - crates/cortex-core/src/ugate/ingest_stage.rs
  - crates/cortex-core/src/ugate/route.rs
  - crates/cortex-core/src/db/shadow_ops.rs
  - crates/cortex-core/src/db/shadow_ops/promote.rs
risk_tags:
  - security
  - epistemic
  - governance
  - multilingual
  - one_way_door
cortex_stamp: d296d09a61b3ad9e3e66b5dd5877a353e274e676dcc9efb68b98fdcc399d7e28
stamped_blake3: d296d09a61b3ad9e3e66b5dd5877a353e274e676dcc9efb68b98fdcc399d7e28
stamped_at: 2026-12-23T15:57:34.871222000Z
cortex_bound_blake3: 253f90e321d89feee6ed4c33418bd0d91e64d6fe3e3a75cc73df0411a3367493
---

# ADR-20261223-BF2BA3: Language-Agnostic U-Gate v2 Structural Hygiene, Strict Exact-UID `DropDuplicate` Authorization, and Score-Ranked Per-Block Shadow Burst Capping

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (epistemic_status, stamped_blake3, cortex_sig / cortex_sigs).
- **Scope boundary:** Single-axis `one_way_door` passive U-Gate v2 ingestion-plane contract in `cortex-core` (`0` SQLite DDL migrations — `CORTEX_SCHEMA_VERSION = "3.6.0"`, `user_version = 6` frozen; `0` `policy.lock.json` or `managed.lock.json` edits; `0` `decision_head_mlp.f16` or benchmark corpus edits; `0` new external crate dependencies; `0` static natural-language lexicons; `0` `unsafe` code outside `crates/cortex-sys`). Narrowly amends `ADR-0009` §2 (score-ranked per-block novel shadow insertion budgeting), `ADR-0015` §1 (strict exact-target-UID bracketed prefix authorization on `DropDuplicate`), `ADR-0030` §2 (expanded structural non-prose filtering, leading Markdown prefix convergence in `raw_display` and `exact_dedup_hash`, `O(N)` matched-paren splitting, Rust code-punctuation guards, and line-level paired bold stripping strictly in `cleaned`), and `ADR-20261219-DF5688` §1–§2 / `ADR-20261219-BF757B` §2 / `ADR-20261219-FAACBC` §2 (`ShadowInsertPolicy::CorroborateExistingOnly` preserving existing-row corroboration and verified adoption past per-block burst caps while capping `Variant` independent-insert fallbacks to `SkippedCapFull`). Numeric burst/scan caps stay `two_way_door` tunables within these invariants. Operator CLI `cortex consolidate` shadow controls are governed independently by `ADR-20261223-44AC36`; future `DecisionHead` weight recalibration remains separately governed under `ADR-0029`; all previously sealed ADRs stay strictly byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `suggested_adr_uid: ADR-20261223-BF2BA3`, `requires_checklist_coverage: true`, `active_pack_ids: ["rust-governance-kernel"]`, axioms `AX-001`..`AX-005`, precedents `ADR-0015`, `ADR-0030`, `ADR-20261219-DF5688`, `ADR-20261219-FAACBC`, and SCIP 1-hop callers in `crates/cortex-cli/src/eval_cmd_ugate.rs`, `crates/cortex-cli/src/commands/memory.rs`, and `crates/cortex-admin/src/queries/tests.rs`), audited via `draft_adr_path` and an independent unprimed adversarial review. Every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

Production passive transcript ingestion surfaced four tightly coupled structural noise, deduplication, and burst-flooding defects inside `cortex-core`'s U-Gate v2 and Tier-2 `shadow_rule_candidates` ingestion pipeline:

1. **Mid-Token & Mid-Parenthetical Sentence Fragmentation (`prefilter.rs`):** Unconditional splitting on ASCII `!` and `?` slices Rust attributes (`#![forbid(unsafe_code)]`), macros (`panic!()`, `include_bytes! (...)`), operators (`!=`, `!flag`), try-operator chains (`foo()?`), and URL query strings into broken shards, while lacking matched-parenthesis tracking slices parenthetical periods (`(see note.)`) mid-clause.
2. **Structural Non-Prose Leakage & Markdown Noise (`prefilter.rs`, `prefilter_spans.rs`):** Stage 2 filters fenced code blocks, diffs, JSON, and stack traces, yet admits Markdown ATX headings (`### ...`), standalone colon-terminated headers/labels (`Changes not staged for commit:`, `**Section:**`, fullwidth `手順：`), pasted YAML frontmatter blocks (`---` ... `---`), structured ASCII metadata lines (`amends: ADR-0004; ADR-0005`), and dangling leading Markdown list/blockquote markers (`- `, `* `, `1. `, `> `), while unstripped paired `**...**` bold markers distort `cleaned` symbol density and split symmetry.
3. **Prefixed-UID Echo & Hex-UID Unit Poisoning (`ingest.rs`, `ingest_stage.rs`, `route.rs`):** Pasted constitutional axioms and verified rules prefixed with leading Markdown bullets and bracketed UIDs (`- [AX-001]: ...`, `- [RULE-C77718D8B48C]: ...`) fail verbatim equality against `node.body` — leaking `CONSTITUTIONAL` axioms into `shadow_rule_candidates` and falsely escalating `HUMAN_VERIFIED` rules into Tier-1 `EscalateConflict`. Additionally, hex-suffixed UIDs (`RULE-C77718D8B48C`, `ADR-20261219-BF757B`) contain digit-letter sequences (`77718D`, `8B`, `757B`) that `units.rs` tokenizes as physical durations/bytes if unit extraction runs over the unstripped UID prefix.
4. **Multi-Section Plan-Dump Flooding (`ingest.rs`, `db/shadow_ops.rs`):** A single pasted multi-section implementation spec with dozens of imperative bullets can consume the entire per-session uncorroborated quota (`SHADOW_MAX_UNCORROBORATED_PER_SESSION = 32`) in one turn and evict earlier single-hit standing rules under `cap.rs`'s timestamp-first eviction contract.

## Decision

### 1. Language-Agnostic Structural Filtering, `O(N)` Matched-Paren Splitting & Symmetric Dual-Text Bold Hygiene (`prefilter_structural.rs`, `prefilter_spans.rs`, `prefilter.rs`)

Extend `ADR-0030` §2's structural prefilter without adding any static natural-language stop-word, intent, or negation lexicons (`ADR-0008` §1):

- **Exact `O(N)` Per-Line Matched-Paren Mask & Code-Punctuation Guards:** Compute per-line matched parenthesis intervals in exact `O(N)` time via a difference array with separate ASCII `(...)` and fullwidth `（...）` stacks (skipping backtick/quote spans and single-quoted `'('`/`')'` literals) so only genuinely matched parenthetical spans suppress sentence boundaries and unmatched parens never disable splitting for the rest of a line. Require trailing boundaries (`EOL`, whitespace, closing wrappers, or closing bold `**` at whitespace/EOL) for ASCII `!` and `?` (preserving unconditional non-ASCII Unicode terminators), exclude `']'` from `?` boundaries, guard char literals (`'!'`, `'?'`), guard Rust macro bangs (`macro_rules!` or `!` before `(`/`[`/`{`/`,`/`;`), and guard Rust try-operators (`)?` / `]?` before lowercase or operator continuations).
- **Line-Granularity Structural Non-Prose Stripping (`strip_structural_lines`):** Evaluate whole-line ATX heading (`#{1,6}` + ASCII space/tab), diff/JSON/stack, and bounded YAML frontmatter (`---` ... `---`, bounded to `<= 127` interior lines / `128` lines inclusive of the closing `---` as a `two_way_door` scan cap, requiring lowercase YAML keys, allowing `- ` list items strictly under preceding empty-value keys, and requiring either `>= 2` lowercase keys or `1` lowercase key with an empty/structured-ASCII value so prose between Markdown horizontal rules survives) filters at line granularity — never applying line-start list/blockquote/colon-label filters to mid-line inline-fence fragments. Drop standalone colon-terminated headers/labels (ending in ASCII `:` or fullwidth `：` after optional `*`/`_` emphasis closers) and structured ASCII metadata lines (`<key>: <val>`) **strictly when** every delimited token in `<val>` is strictly ASCII and structurally non-prose (numeric/date/semver, YAML literals `true`/`false`/`null`/`~`, ASCII paths/globs with interior `.`, `/`, or `*`, snake_case identifiers, or uppercase-with-digit / all-caps-hyphenated UIDs — preserving `Note: ...`, `error_handling: ...`, Title-Case hyphenated prose, and non-space CJK/Thai/Lao/Khmer/Myanmar/Tibetan standing rules).
- **Leading Markdown Prefix Normalization & `ADR-0030` §2 `raw_display` Convergence:** Strip leading blockquote (`> `) markers (re-checking structural filters after unquoting) and at most one list marker (unordered bullet with optional `[ ]`/`[x]`/`[X]` task checkbox or line-leading `1. ` / `1) ` ordered marker, never touching signed numbers `-5`, pointers `*ptr`, or bold openers `**`) across **both `raw_display` and `cleaned`**. This narrowly amends `ADR-0030` §2 so Markdown-prefixed inputs converge to the same `raw_display` and `exact_dedup_hash` as unprefixed prose, while unprefixed prose, inline backticks, double quotes, paired `**...**` bold markers, and `/**` globs stay 100% byte-identical in `raw_display` and `exact_dedup_hash`. Pre-upgrade `shadow_rule_candidates` rows stored with leading Markdown prefixes safely fall back to `Variant` on Q8 cosine match and age out within the shadow TTL without regressing `silent_false_corroboration_rate == 0.0`.
- **Line-Level Paired Bold Stripping Strictly in `cleaned`:** Compute paired `**...**` bold masks in exact `O(N)` time on the pre-split line outside backticks/quotes — guarding both opening and closing `**` against `/` (`/**` globs) and preserving trailing inner glob `*` — and apply bold stripping strictly when building `cleaned` so multi-sentence bold blocks stay symmetric between `split_sentences_for_ingest` and `split_raw_sentences_for_ingest` while `raw_display` retains literals and globs verbatim.

### 2. Strict Exact-Target-UID Bracketed Prefix Authorization on `DropDuplicate` (`prefilter_structural.rs`, `ingest.rs`, `ingest_stage.rs`, `route.rs`)

Narrowly amend `ADR-0015` §1 and `ADR-0030` §2 to recognize pasted live governance records prefixed with their own bracketed UID tag (`[UID]: ...`, `[UID] ...`, `[UID]：...`, `**[UID]:** ...`, `**[UID]**: ...`, `**[UID]：**...`, `**[UID]**：...`, or `**[UID]** ...`):

- **Strict Target-UID Authorization Invariant (`is_authorized_uid_prefix_for_target`):** A parsed bracketed tag (`[A-Za-z][A-Za-z0-9_-]{1,63}` containing `'-'`) is authorized **if and only if** `tag_uid.eq_ignore_ascii_case(target_uid)`. Unrelated digit- or unit-bearing wildcard tags and semantic/scope/negation tags (`[anti-pattern]:`, `[non-prod]:`, `[do-not]:`, `[dev-only]:`, `[not-v2]:`, `[v1-only]:`) MUST NEVER be authorized against a non-matching node, preserving `ADR-0015` §1's negation and unit-conflict fail-safe unconditionally.
- **Unified Three-Site Application & Hex-UID Unit Isolation:**
  1. **Stage 5 O(1) Exact Dedup (`ingest.rs`):** When raw `find_live_exact_body_duplicate` misses on namespace-scoped live recallable nodes (`HUMAN_VERIFIED` / `CONSTITUTIONAL`), perform one secondary namespace-scoped lookup on the stripped remainder and return `DropDuplicate` strictly when `is_authorized_uid_prefix_for_target(tag_uid, &matched_uid)` holds (zero neural passes).
  2. **Post-Embed `CONSTITUTIONAL` (`top_const`) & `HUMAN_VERIFIED` (`route_ugate_v2`):** Share `is_unit_normalized_verbatim_match_for_uid` across both paths, and when `tag_uid.eq_ignore_ascii_case(&cand.uid)` holds, extract canonical physical units strictly from the stripped remainder so hex UIDs (`RULE-C77718D8B48C`, `ADR-20261219-BF757B`) never inject spurious duration/byte unit conflicts into `route_ugate_v2`. Polarity flips and unit changes on the stripped body still fail verbatim equivalence and fail safe to `EscalateConflict`.

### 3. Score-Ranked Per-Block Novel Shadow Insertion Budget Preserving Corroboration (`ingest.rs`, `ingest_stage.rs`, `db/shadow_ops.rs`, `db/shadow_ops/promote.rs`)

Amend `ADR-0009` §2's passive block ingestion (and narrowly bound `ADR-20261219-DF5688` §1–§2, `ADR-20261219-BF757B` §2, and `ADR-20261219-FAACBC` §2 `Variant` independent-insert fallbacks past the per-block burst cap) while leaving `cap.rs`'s timestamp-then-score eviction contract intact:

- **Per-Block Burst Cap Contract (`UGATE_MAX_SHADOW_INSERTS_PER_BLOCK`, initial default `8`):** The durable architectural commitment is a score-ranked per-block novel-insert budget in `ingest_ugate_text_block_with_guard` (the numeric default `8` remains a `two_way_door` tunable). Blocks with at most the budget in prefilter-surviving sentences run the existing sequential fast path unchanged. Larger blocks classify all sentences first — executing `DropNoise`, `DropDuplicate`, and `EscalateConflict` immediately (honoring cooperative `abort_flag` and `yield_for_foreground`) — and defer `ShadowStage` persistence.
- **Score-Ranked `ShadowInsertPolicy::CorroborateExistingOnly`:** Sort deferred `ShadowStage` tasks deterministically by `(rule_score DESC, original_index ASC)` and persist under `ShadowInsertPolicy::AllowNovelInsert` until the per-block novel-insert budget (`ShadowUpsertOutcome::Inserted`) is reached; switch remaining lower-score tasks to `ShadowInsertPolicy::CorroborateExistingOnly`. Under `CorroborateExistingOnly`, existing-row matches (`DuplicateSameSession`, `Corroborated`, `PromotedToHitl`, and in-place verified adoption of unverified `Exact`/`Verbatim` rows) proceed normally while novel `INSERT`s, stale-tombstone recycles, and `Variant` independent-insert fallbacks (including same-session, unverified, cooldown-suppressed, and post-promotion/already-verified `Variant` fallbacks, preserving `promote.rs`'s existing `promoted_mutation_id` backfill without mutating `hit_count` or `text`) return `ShadowUpsertOutcome::SkippedCapFull`. Outcomes return in original sentence order; single-sentence `ingest_ugate_sentence` stays unchanged.

## Relationship to Prior ADRs / Amended Clauses

Narrow amendment only: YAML `supersedes` is omitted and all previously sealed ADRs stay strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0009`** (§2) | Adds score-ranked per-block novel shadow insertion budgeting in passive text-block ingestion. | `256` rows/ns cap, `32` uncorroborated/session quota, `14`-day TTL, `AC-06.1` subagent quarantine, `pending_hitl_mutations` sole HITL SSOT, `PHYSICAL_DELETE_FORBIDDEN`, atomic `SUPERSEDES`. |
| **`ADR-0015`** (§1) | Authorizes leading bracketed `[UID]:` prefix stripping during `DropDuplicate` matching and unit extraction **strictly when `tag_uid.eq_ignore_ascii_case(target_uid)`**, preventing hex-UID unit poisoning while rejecting all non-matching/semantic/scope/unit tags. | Canonical unit-normalized verbatim equivalence requirement, zero raw-cosine silent drops, zero static negation lexicons, Rule-of-Three NLI gate. |
| **`ADR-0030`** (§2) | Extends Stage-2 structural non-prose stripping (ATX headings, colon-terminated labels, bounded YAML frontmatter, strictly ASCII structured metadata), converges leading Markdown list/blockquote prefixes in `raw_display` and `exact_dedup_hash` with unprefixed prose (keeping unprefixed prose/backticks/quotes/globs byte-identical), adds `O(N)` matched-paren splitting and code-punctuation guards, and applies line-level paired bold stripping strictly in `cleaned`. | `s_hat` calibration (`0.72` floor), asymmetric `query:`/`passage:` polarity, `E5_QUERY_MAX_SEQ_LEN = 256`, exact `O(N)` span memoization, UAX #29 graphemes on `cleaned`, bounded physical unit-alias table. |
| **`ADR-20261219-BF757B`** (§2) | Under `CorroborateExistingOnly` past the per-block burst cap, unverified incoming and first-verified `Variant` fallbacks return `SkippedCapFull` instead of inserting new rows, while in-place `Exact`/`Verbatim` first-verified adoption continues normally. | Verified-transcript `IngestOrigin` session keys, SSOT sentinel classifier, unverified insert-only rule, two-slot `{first_session_id, last_session_id}` distinctness. |
| **`ADR-20261219-DF5688`** (§1–§2) | Adds internal `ShadowInsertPolicy::CorroborateExistingOnly` preserving existing-row corroboration/verified adoption past per-block burst caps while capping `Variant` independent-insert fallbacks (preserving `promote.rs`'s `promoted_mutation_id` backfill without mutating `hit_count`/`text`). | Calibrated query-to-query `τ`, 4-way match classification, immutable `PENDING` evidence, live-promotion predicate, `cap.rs` eviction tiers, blocking precision gate. |
| **`ADR-20261219-FAACBC`** (§2) | Clarifies that cooldown-suppressed `Variant` fallbacks cap to `SkippedCapFull` past the per-block burst cap under `CorroborateExistingOnly`. | Atomic HITL archive-on-reject, pre-tx/in-tx `node_revisions` overlay, 30-day passive rejection cooldown, unblocked manual `--stage-shadow` with prior-rejection evidence. |

## Alternatives Considered

1. **Authorizing Any Digit-Bearing Bracketed Tag (`tag_uid.bytes().any(|b| b.is_ascii_digit())`) for `DropDuplicate`:** Rejected (`ADR-0015` §1) — permits non-matching tags such as `[timeout-5s]:`, `[anti-pattern-1]:`, `[not-v2]:`, or `[v1-only]:` to strip unit or polarity modifiers against an unrelated verified rule and silently return `DropDuplicate`. Strict `tag_uid.eq_ignore_ascii_case(target_uid)` closes the bypass completely.
2. **Changing `cap.rs` Eviction Order from `(updated_at, decision_score)` to Score-First:** Rejected (`ADR-0009` §2, `ADR-20261219-DF5688`) — breaks established recency-eviction contracts and lets stale high-score uncorroborated rows pin session slots indefinitely; per-block score-ranked burst budgeting solves single-paste flooding without modifying `cap.rs`.
3. **Dropping Sentences Past the Per-Block Cap Without Checking Existing Shadow Rows:** Rejected (`ADR-20261219-DF5688` §1) — silently drops genuine cross-session corroborations (`PromotedToHitl`) and verified adoptions in long turns; `ShadowInsertPolicy::CorroborateExistingOnly` preserves corroboration at `< 0.2 ms` per scan while blocking novel inserts.
4. **Dropping Generic `key: value` Lines or Unconditional `snake_case:` Keys in the Prefilter:** Rejected (`ADR-0008` §1) — false-drops genuine prefixed standing rules (`Note: Always ...`, `error_handling: Never ...`, `Policy: Fail-Closed ...`) and non-space CJK/Thai rules containing versions or slashes.

## Steelman Coverage

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[AX-004]` Zero static lexicons, zero `unsafe`, bounded scans & modularity** | Every touched and newly added module (`prefilter_structural.rs`) enforces `#![forbid(unsafe_code)]`, adds `0` static natural-language stop-word/negation/intent lexicons, bounds frontmatter scanning (`<= 127` interior lines), paren/bold masks (`O(N)` per line), and per-block novel shadow inserts, honors cooperative `abort_flag`/`yield_for_foreground`, and stays within `check-modularity`'s `<= 800` non-test LOC ceiling. |
| **`[AX-001]` Fail-closed UID/SQL boundaries** | `is_authorized_uid_prefix_for_target` enforces strict case-insensitive `tag_uid == target_uid` matching (closing non-matching digit-bearing tag bypasses); all Stage-5 and shadow lookups remain namespace-scoped and parameterized with zero SQL interpolation. |
| **`[AX-002]` Subagent quarantine & zero self-approval** | `ADR-20261223-BF2BA3` stays `PROVISIONAL` until human `/dev/tty` sealing; `AC-06.1` subagent quarantine stays intact inside the burst path (`SubagentQuarantined`, `0` writes); promoted shadow nodes stay `PROVISIONAL` + `local_only`. |
| **`[ADR-0030]` `raw_display` identity & `exact_dedup_hash` N-1 transition** | Leading Markdown blockquote/list-marker stripping intentionally converges bulleted/quoted inputs to the same `raw_display` and `exact_dedup_hash` as unprefixed prose while keeping unprefixed prose, backticks, double quotes, paired `**...**` bold markers, and `/**` globs 100% byte-identical; pre-upgrade shadow rows stored with leading bullets safely classify as `Variant` on Q8 cosine match and age out within the shadow TTL. |
| **`[ADR-20261219-DF5688]` Corroboration precision & verified adoption** | Under `ShadowInsertPolicy::CorroborateExistingOnly`, existing-row `DuplicateSameSession`, `Corroborated`, `PromotedToHitl`, and in-place verified adoption (`ADR-20261219-BF757B` §2) remain intact while `Variant` independent-insert fallbacks return `SkippedCapFull` (preserving `promote.rs`'s `promoted_mutation_id` backfill without mutating `hit_count` or `text`); `cap.rs` eviction tiers and `eval/ugate_v2_corroboration_precision.json` stay untouched. |
| **`[rust-governance-kernel]` N-1 compatibility & SCIP 1-hop callers (`eval_cmd_ugate.rs`, `commands/memory.rs`, `cortex-admin/src/queries/tests.rs`)** | `0` SQLite DDL migrations (`3.6.0`, `user_version = 6`), `0` `policy.lock.json` (`1.3`) or `decision_head_mlp.f16` edits; all `eval/sprint2_ugate_corpus.json` and `eval/ugate_v2_*` benchmark corpora preserve prefilter/routing outcomes; `commands/memory.rs` and `serve/ingest_worker.rs` already treat `ShadowUpsertOutcome::SkippedCapFull` as non-accepted; `UGATE_MAX_SHADOW_INSERTS_PER_BLOCK` re-export is strictly additive. |

## Consequences

- **One-way-door commitments:** Passive U-Gate v2 prefiltering drops structural Markdown headings, colon-terminated labels, bounded YAML frontmatter, and strictly ASCII structured metadata while converging leading Markdown prefixes in `raw_display`/`exact_dedup_hash` and preserving multilingual prose, code punctuation, matched parens, and inline globs; `DropDuplicate` authorizes bracketed `[UID]:` prefixes strictly on exact case-insensitive `tag_uid == target_uid` matching without weakening `ADR-0015` §1; and multi-sentence block ingestion enforces a score-ranked per-block novel shadow insertion budget (`UGATE_MAX_SHADOW_INSERTS_PER_BLOCK`, initial default `8`) while preserving corroboration and verified adoption via `CorroborateExistingOnly`. Numeric caps (`8`, `127`) remain `two_way_door` tunables within those invariants.
- **Verification contract:** Permanent unit and integration tests verify (1) code-punctuation, matched-paren, whole-line inline-fence, multi-sentence bold, and multilingual structural-metadata invariants, (2) strict exact-UID `DropDuplicate` authorization with zero hex-UID unit poisoning and zero bypass on non-matching/semantic/unit tags, and (3) score-ranked per-block burst capping with preserved cross-session `PromotedToHitl`, in-place verified adoption, `Variant` `SkippedCapFull`, subagent quarantine, and cooperative abort.
