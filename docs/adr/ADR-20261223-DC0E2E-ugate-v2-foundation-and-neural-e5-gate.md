---
uid: ADR-20261223-DC0E2E
title: "Language-agnostic U-Gate v2 foundation, abugida-aware prefilter, default-deny is_neural_e5 gate, and four-outcome routing contract"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-23
review_horizon_days: 180
supersedes:
  - ADR-0008
path_globs:
  - crates/cortex-core/src/tensor.rs
  - crates/cortex-core/src/ugate/mod.rs
  - crates/cortex-core/src/ugate/prefilter.rs
  - crates/cortex-core/src/ugate/route.rs
  - crates/cortex-core/src/ugate/ingest.rs
risk_tags:
  - security
  - ml_runtime
  - epistemic
  - multilingual
  - one_way_door
assumptions:
  - "Compile-time embedded `DecisionHead` active-recall boundaries, BLAKE3 weight provenance, and two-tier triple-target numeric parity remain governed by `ADR-0029`."
  - "Negation-safe `DropDuplicate` verbatim equivalence (`ADR-0015`), `s_hat` calibration / dual-text representation / bounded `units.rs` aliases (`ADR-0030`), and structural Markdown/exact-UID hygiene + per-block burst capping (`ADR-20261223-BF2BA3`) remain active single-axis companion contracts."
revisit_if:
  - "At least 3 production workspaces empirically observe `EscalateConflict` false-positive rates above `10%`, satisfying the Rule-of-Three threshold to evaluate an optional local NLI cross-encoder."
  - "A replacement embedding architecture supersedes `intfloat/multilingual-e5-small` across `ADR-0006`'s triple-target neural runtime."
cortex_stamp: 25b161531988dd7d4a6da5d263273faf4cc803777c645d6720b27e2f55aa3520
stamped_blake3: 25b161531988dd7d4a6da5d263273faf4cc803777c645d6720b27e2f55aa3520
stamped_at: 2026-12-23T21:06:37.412330000Z
cortex_bound_blake3: d5ef784069efea3ad87afd628c4ff47673d95baae89720a15b1ddaab2671c1cc
---

# ADR-20261223-DC0E2E: Language-Agnostic U-Gate v2 Foundation, Abugida-Aware Prefilter, Default-Deny `is_neural_e5` Gate & Four-Outcome Routing Contract

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Pure single-axis `one_way_door` contract-extraction ADR superseding `ADR-0008` (`0` Rust edits, `0` SQLite schema migrations, `0` `policy.lock.json` changes, `0` embedded weight edits, `0` static natural-language lexicons): preserves the durable foundational commitments of passive U-Gate v2 across `5` exact files (dropping `crates/cortex-core/src/lib.rs` and `crates/cortex-cli/src/neural_embed/**` from `path_globs`) — the permanent ban on static natural-language stop-word/negation/intent lexicons, the universal language-agnostic prefilter foundation (including the previously undocumented non-space abugida length gate), the default-deny `Embedder::is_neural_e5()` capability gate with fail-closed passive shutdown, the passive `DecisionHead` `StandingRule` margin-gate contract, the four-outcome `UGateV2Decision` taxonomy banning silent `ReinforceOnly` with independent `CONSTITUTIONAL` handling, and the Rule-of-Three P2 NLI gate. Retires `ADR-0008`'s contradicted raw-cosine `s_hat >= 0.96` `DropDuplicate` short-circuit (replaced by `ADR-0015` and `ADR-20261223-BF2BA3`) and end-to-end "bit-exact" / passive-only `DecisionHead` claim (replaced by `ADR-0029`); leaves active single-axis companion ADRs `ADR-0015`, `ADR-0029`, `ADR-0030`, and `ADR-20261223-BF2BA3` untouched and intact.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `suggested_adr_uid: ADR-20261223-DC0E2E`, `rust-governance-kernel` active, anchored to `AX-001`, `AX-002`, `AX-004`, `ADR-0006`, `ADR-0030`, and 158 incoming SCIP callers across 50 external files); every blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

`ADR-0008` launched language-agnostic U-Gate v2 by deleting static Turkish/English language profiles (`tr.rs`, `en.rs`, `LanguageProfile`), adding `Embedder::is_neural_e5()`, and defining `UGateV2Decision`. Subsequent single-axis ADRs replaced or refined three of its core claims:

1. `ADR-0015` banned `ADR-0008` §4's raw-cosine `s_hat >= 0.96` `DropDuplicate` short-circuit (which silently dropped single-word negation reversals) in favor of canonical unit-normalized verbatim equivalence, later extended with exact-target-UID prefix authorization in `ADR-20261223-BF2BA3`.
2. `ADR-0029` replaced `ADR-0008` §2's end-to-end "bit-exact" cross-platform `DecisionHead` claim and passive-only framing with a two-tier kernel-determinism + bounded triple-target parity contract, compile-time BLAKE3 weight provenance, and fail-safe SCIP-only active-recall abstention.
3. `ADR-0030` formalized `s_hat` anisotropy calibration (`0.72` floor), `E5_QUERY_MAX_SEQ_LEN = 256`, the `cleaned`/`raw_display` dual-text contract, and `units.rs`'s bounded physical unit normalizer, while `prefilter.rs` also added a non-space abugida length gate (Thai, Lao, Tibetan, Myanmar, Khmer) not documented in `ADR-0008`.

Because `ADR-0008` predates YAML `amends:` frontmatter and also listed high-traffic `crates/cortex-core/src/lib.rs` in `path_globs`, leaving it active injects contradicted routing and determinism clauses alongside newer ADRs. Superseding `ADR-0008` alone — while preserving active single-axis companion ADRs `ADR-0015`, `ADR-0029`, `ADR-0030`, and `ADR-20261223-BF2BA3` (keeping zero-warning `ADR-0015`, `ADR-0030`, and `ADR-20261223-BF2BA3` untouched) — eliminates recall contradictions and drops `lib.rs` fanout without re-creating an umbrella ADR or breaking `ADR-20261223-BF2BA3`'s `amends:` references.

## Decision

### 1. Permanent Ban on Static Natural-Language Lexicons & Universal Prefilter Foundation (`prefilter.rs`)

- **Zero Static Natural-Language Lexicons:** Static per-language stop-word lists, sentiment/intent trigger word lists, and natural-language negation lexicons (`tr.rs`, `en.rs`, `LanguageProfile`, `DefaultFallbackProfile`) remain permanently prohibited (`0` files) across `ugate`, `retrieval`, and `scip_prune`. All ~100 `multilingual-e5-small` languages share one pipeline; only the bounded ASCII-numeric-paired physical duration/byte unit normalizer in `units.rs` (`ADR-0030` §3) is permitted.
- **Universal 5-Stage Prefilter Foundation (`< 1 ms`, `0` neural passes):**
  1. **Stage 1 (`is_ingestible_transcript_turn`):** Restrict passive transcript harvesting strictly to `GeminiMessageRole::User` turns (`GeminiMessageRole::Assistant` and `GeminiMessageRole::Skipped(_)` — covering tool, system, thought-only, and unknown roles — are dropped).
  2. **Stage 2–3 (Structural Non-Prose Stripping & Unicode Splitting):** Strip block-level non-prose (fenced code blocks, unified diffs, JSON payloads, stack traces) and split on Unicode sentence terminators (preserving decimals and technical abbreviations via `is_abbreviation_dot` / `is_technical_sentence_abbreviation`) under `ADR-0030` §2's `cleaned` vs. `raw_display` dual-text split and `ADR-20261223-BF2BA3` §1's structural Markdown/metadata hygiene.
  3. **Stage 4 (`prefilter_prepared_sentence` on `cleaned`):** Drop empty/non-prose strings, question punctuation evaluated prior to NFC (`?`, `？`, `؟`, raw Greek `;` `U+037E`, `፧`, and mid-word Armenian `՞`), high symbol/code density (`non_ws > 0 && symbols * 100 > non_ws * 35`, i.e., `> 35%`, excluding Unicode combining marks via `is_combining_mark` and Tibetan tsheg separators `་`/`༌`), and script-aware short acknowledgments:
     - **CJK / Kana / Hangul** (`cjk >= 4 || (cjk > 0 && cjk * 2 >= non_ws)`): requires `alnum >= 8` (else `short_ack_cjk`);
     - **Non-space abugida scripts** (`is_non_space_abugida`: Thai `U+0E00..=0E7F`, Lao `U+0E80..=0EFF`, Tibetan `U+0F00..=0FFF`, Myanmar `U+1000..=109F`, Khmer `U+1780..=17FF`, when `abugida >= 8 || (abugida > 0 && abugida * 2 >= non_ws)`): exempt from the whitespace word-count check while enforcing `>= 20` UAX #29 graphemes AND `>= 12` alphanumeric characters (else `short_ack`);
     - **Space-delimited scripts:** enforces `>= 20` UAX #29 graphemes AND `>= 4` alphanumeric whitespace tokens (else `short_ack`).
  4. **Stage 5 (`exact_dedup_hash`):** Compute namespace-bound exact deduplication keys `BLAKE3(namespace || "\0" || normalize_unicode_lower(raw_display))` (`O(1)` against live RCU snapshot + bounded non-rejected `PROVISIONAL` / active `shadow_rule_candidates` checks in `ingest.rs`, plus `ADR-20261223-BF2BA3` §2 exact-target-UID prefix dedup) prior to any neural pass.

### 2. Default-Deny `Embedder::is_neural_e5()` Capability Gate (`tensor.rs`, `ingest.rs`)

- **Default-Deny Trait Contract:** `cortex_core::Embedder` (`crates/cortex-core/src/tensor.rs`) MUST define `fn is_neural_e5(&self) -> bool { false }` fail-closed by default:
  - Return **`true` exclusively** for genuine 12-layer contextual `multilingual-e5-small` neural backends (`MODEL_ID_CANDLE_F16`, `MODEL_ID_ORT_QINT8`, `MODEL_ID_TRACT_QINT8`, mirrored by `is_neural_e5_model_id`).
  - Remain **`false`** (inheriting the default-deny trait method, never overridden to `true`) for both `DeterministicEmbedder` (`MODEL_ID_DETERMINISTIC = "deterministic-fnv1a-v1"`) and `PreadTableEmbedder` (`MODEL_ID_PREAD_TABLE = "pread-table-v1"`), whose vector geometry mismatches E5-calibrated decision-head boundaries.
- **Fail-Closed Passive Shutdown (`ingest.rs`):** Whenever `!self.embedder.is_neural_e5()` (e.g., `--no-default-features` slim builds, absent model weights, or `pread` fallback), passive U-Gate v2 ingestion MUST fail closed immediately with `UGateV2Decision::DropNoise { reason: "neural_e5_unavailable", rule_score: 0.0 }` (`0` SQLite/shadow writes, `0` HITL noise), while active human/agent rule capture (`cortex_teach_rule`, `ADR-0009`) continues unaffected.

### 3. Four-Outcome `UGateV2Decision` Contract, Ban on Silent `ReinforceOnly`, Independent `CONSTITUTIONAL` Dedup & Rule-of-Three NLI Gate (`route.rs`, `ingest.rs`)

`crates/cortex-core/src/ugate/route.rs` defines the four-outcome `UGateV2Decision` contract (`UGATE_V2_CONFLICT_THRESHOLD = 0.65`, with `UGATE_V2_NEAR_VERBATIM_THRESHOLD = 0.96` retained strictly as a diagnostic constant per `ADR-0015`, never a raw-cosine drop short-circuit):

| `UGateV2Decision` | Normative Trigger Condition | Downstream (`ADR-0009`) |
| :--- | :--- | :--- |
| **`DropNoise { reason, rule_score }`** | Prefilter drop OR `!embedder.is_neural_e5()` OR `DecisionHead::admits_standing_rule` returns `false` | `0` writes |
| **`DropDuplicate { matched_uid, s_hat }`** | Stage-5 exact `BLAKE3` match OR (`s_hat >= 0.65` AND canonical unit-normalized verbatim equivalence against the single winning top candidate per `ADR-0015` §1 + `ADR-20261223-BF2BA3` §2, or against a `CONSTITUTIONAL` axiom in `ingest.rs`) | `0` writes |
| **`ShadowStage { rule_score }`** | Passes `DecisionHead` & top-5 `HUMAN_VERIFIED` `max(s_hat) < 0.65` | Tier-2 `shadow_rule_candidates` (with `ADR-20261223-BF2BA3` §3 burst cap) |
| **`EscalateConflict { related_uid, s_hat, unit_conflict, rule_score }`** | Passes `DecisionHead` & top-5 `HUMAN_VERIFIED` `s_hat >= 0.65` with phrasing or unit divergence | Tier-1 HITL conflict review |

- **Passive `StandingRule` Margin-Gate Contract (`DecisionHead::admits_standing_rule`):** Admit `StandingRule` strictly when `best_class == IntentClass::StandingRule`, `rule_prob >= t_rule`, and `margin = rule_prob - max(other_3) >= t_margin` (with `(t_rule, t_margin)` calibrated strictly on held-out real-E5 validation embeddings; weight provenance, active-recall SCIP-only abstention, and two-tier numeric parity remain governed by `ADR-0029`).
- **Permanent Ban on Silent `ReinforceOnly`:** Any non-verbatim high-similarity match (`s_hat >= 0.65`, including `s_hat >= 0.96` polarity reversals or unit divergences) MUST fail safe to `EscalateConflict` to neutralize bi-encoder negation blindness across all languages.
- **Independent `CONSTITUTIONAL` Search, Verbatim Drop & Advisory Conflict Evidence (`ingest.rs`):** Passive ingestion queries `HUMAN_VERIFIED` (top `5`) and `CONSTITUTIONAL` (top `3`) independently via `search_cosine_top_k_by_epistemic` so neither epistemic class starves the other. Verbatim restatements of a `CONSTITUTIONAL` axiom at `s_hat >= 0.65` (`is_unit_normalized_verbatim_match_for_uid`) drop cleanly as `DropDuplicate` outside `route_ugate_v2`. Non-verbatim `CONSTITUTIONAL` matches at `s_hat >= 0.65` record `constitutional_conflict_uid` strictly as advisory reviewer context — pinning the axiom (`kind = "constitutional"`) in `related_candidates_json` via `merge_related_review_evidence` and appending `, constitutional_conflict=<uid>` to the HITL review reason on both `EscalateConflict` and promoted `ShadowStage` rows — without ever passing a `CONSTITUTIONAL` UID into `route_ugate_v2` or attaching it as `supersedes_uid` (`ADR-0009`, `ADR-20261223-80D037`).
- **Rule-of-Three P2 NLI Gate (`AX-005`):** Passive U-Gate v2 operates strictly on the single local `multilingual-e5-small` model (`ADR-0006`) plus compile-time embedded `DecisionHead` (`ADR-0029`, `0` external weight files). Introducing any optional second local NLI cross-encoder requires empirical telemetry from `>= 3` production workspaces observing `EscalateConflict` false-positive rates `> 10%`.

## Relationship to Superseded ADR

Full supersession of `ADR-0008` (`supersedes: [ADR-0008]`); `ADR-0008` remains byte-immutable on disk as historical record.

| Prior ADR | Supersession Disposition |
| :--- | :--- |
| **`ADR-0008`** | **Fully superseded:** Preserves §1 zero-lexicon rule and universal prefilter foundation (adding live non-space abugida length gates), §3 default-deny `Embedder::is_neural_e5()` gate and fail-closed passive shutdown, and §4 four-outcome `UGateV2Decision` + ban on silent `ReinforceOnly` + Rule-of-Three NLI gate under `5` exact files (dropping `crates/cortex-core/src/lib.rs` and `neural_embed/**`). Retires contradicted §4 raw-cosine `s_hat >= 0.96` `DropDuplicate` (now owned by `ADR-0015` + `ADR-20261223-BF2BA3`) and §2 end-to-end "bit-exact" / passive-only `DecisionHead` claims (now owned by `ADR-0029`), while keeping `ADR-0015`, `ADR-0029`, `ADR-0030`, and `ADR-20261223-BF2BA3` active and untouched. |

## Alternatives Considered

1. **Supersede `ADR-0008`, `ADR-0015`, and `ADR-0030` Together Into One Large U-Gate ADR:** Rejected — `ADR-0015` and `ADR-0030` are already clean, single-axis, zero-warning ADRs explicitly referenced in sealed `ADR-20261223-BF2BA3`'s YAML `amends:` list; superseding them would re-create an umbrella ADR and trigger two permanent `ADR_DANGLING_LINK` warnings on sealed `ADR-20261223-BF2BA3`.
2. **Leave `ADR-0008` Active Indefinitely:** Rejected — `ADR-0008` lacks `amended_by` links from `ADR-0015`/`ADR-0029`/`ADR-0030`, grabs `crates/cortex-core/src/lib.rs` on unrelated recalls, and injects banned `s_hat >= 0.96` raw-cosine `DropDuplicate` and false end-to-end "bit-exact" prose into agent context.
3. **Allow `PreadTableEmbedder` Through `is_neural_e5()`:** Rejected — static subword averages mismatch contextual 12-layer E5 geometry; default-deny `false` guarantees zero silent degradation on slim/unweighted installs.

## Steelman Coverage

Counter-thesis (`AX-002`, `ADR-0030`, `ADR-0006`) and all live blind spots (`cortex_steelman_challenge`, `one_way_door`, `rust-governance-kernel` active, plus 158 incoming SCIP callers across 50 external files):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: Axiom Tension (AX-002)]` Anti-self-approval across ADRs and passive outputs** | Drafted strictly `PROVISIONAL` (`0` code edits) awaiting human `/dev/tty` sealing (`cortex adr stamp` + `cortex adr supersede`). Passive U-Gate v2 outputs remain quarantined (`PROVISIONAL` / `local_only` / `AC-06.1` subagent quarantine), and `CONSTITUTIONAL` nodes are strictly excluded from `EscalateConflict` / `supersedes_uid` paths. |
| **`[2: Secondary Axiom (AX-001)]` Fail-closed UID, namespace & parameterized SQL boundaries** | Stage-5 `exact_dedup_hash` binds strictly to verified session `namespace`, `ingest.rs` uses strictly parameterized `rusqlite::params!` with zero SQL interpolation, `is_authorized_uid_prefix_for_target` enforces exact target-UID matching (`ADR-20261223-BF2BA3`), and `!is_neural_e5()` fails closed with `0` writes. |
| **`[3: Bi-Directional Premise Check (ADR-0030)]` Full coherence with `ADR-0030` & `ADR-20261223-BF2BA3`** | Upholds every `ADR-0030` and `ADR-20261223-BF2BA3` premise verbatim: preserves `is_neural_e5()` exclusion of `PreadTableEmbedder` (`0.25`) and `DeterministicEmbedder` (`0.0`), delegates `s_hat` (`0.72` floor), `E5_QUERY_MAX_SEQ_LEN = 256`, dual-text `cleaned`/`raw_display`, and `units.rs` cleanly to `ADR-0030`, and delegates structural Markdown/metadata hygiene and burst capping to `ADR-20261223-BF2BA3`. |
| **`[rust-governance-kernel #1–#5]` Symlink/SQL fail-closed, anti-self-approval, `cloud_llm` privacy, zero `unsafe`/modularity, N-1 compatibility** | Pure contract-extraction ADR (`0` Rust edits): `#![forbid(unsafe_code)]` across `cortex-core`, `100%` local in-process execution (`0` cloud egress or remote LLM tokens, `local_only` staging), `StatelessZeroDb` hooks untouched, `0` SQLite/lockfile/manifest/weight changes, and `0` LOC growth. |
| **`[SCIP 1-hop callers & Fanout]` `crates/cortex-cli/src/commands/adr_cmd.rs` (`run_adr_adopt_cli`), `crates/cortex-cli/src/commands/adr_review_commit.rs` (`commit_review_transition`) & 158 callers across 50 files** | Zero Rust traits, signatures, constants, or serialization formats change (`0` code edits); all 158 incoming callers of `tensor.rs` and `ugate/` retain 100% binary and behavioral compatibility. |

## Consequences

- **One-way-door commitments:** Zero static natural-language stop-word/negation/intent lexicons, universal 5-stage prefilter with `User`-only turn gating, decimal/abbreviation-preserving Unicode splitting, script-aware length gates (including Thai/Lao/Tibetan/Myanmar/Khmer non-space abugida `>= 20` graphemes & `>= 12` alnum chars), `> 35%` symbol-density cap, and namespace-bound exact `BLAKE3` dedup, default-deny `Embedder::is_neural_e5()` with fail-closed passive shutdown, passive `DecisionHead` `StandingRule` `(t_rule, t_margin)` margin gate, four-outcome `UGateV2Decision` banning silent `ReinforceOnly`, independent `CONSTITUTIONAL` verbatim dedup and advisory-only conflict evidence excluded from `supersedes_uid`, and the Rule-of-Three P2 NLI gate (`>= 3` workspaces at `> 10%` FP).
- **Recall & health impact:** Drops `crates/cortex-core/src/lib.rs` and `crates/cortex-cli/src/neural_embed/**` from `path_globs` (focused strictly on `5` exact files), retires contradicted `ADR-0008` §2/§4 prose, clears `ADR-0008`'s `ADR_SYNC_DRIFT` warning, and introduces zero `ADR_DANGLING_LINK` warnings while keeping `ADR-0015`, `ADR-0029`, `ADR-0030`, and `ADR-20261223-BF2BA3` intact and active.
- **Verification contract:** Existing unit and integration suites in `crates/cortex-core/src/ugate/tests.rs`, `crates/cortex-core/src/ugate/ingest.rs`, `crates/cortex-cli/src/eval_ugate_v2/`, and `crates/cortex-core/src/tensor.rs` continue enforcing every prefilter, abugida, `is_neural_e5()`, negation-safe routing, and `CONSTITUTIONAL` isolation invariant as blocking CI checks.
