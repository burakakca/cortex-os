---
uid: ADR-0015
title: Negation-safe U-Gate v2 DropDuplicate contract requiring canonical unit-normalized verbatim equivalence
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-02
review_horizon_days: 180
path_globs:
  - "crates/cortex-core/src/ugate/**"
risk_tags:
  - security
  - ml_runtime
  - epistemic
  - governance
  - one_way_door
cortex_stamp: 9914778526315e921c5b584947d04b4c2daa734a1b7578ab7f7203852bbd72c0
stamped_blake3: 9914778526315e921c5b584947d04b4c2daa734a1b7578ab7f7203852bbd72c0
stamped_at: 2026-12-02T12:06:32.732019000Z
cortex_bound_blake3: d53b90eb89b37a24390b3e6ef08f959196d4d9b24c7aecb09d877a6f990464b2
---

# ADR-0015: Negation-Safe U-Gate v2 `DropDuplicate` Contract Requiring Canonical Unit-Normalized Verbatim Equivalence

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` ML epistemic-routing contract (`0` SQLite schema migrations — `CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5` unchanged; `0` `policy.lock.json` schema changes — `schema_version = "1.2"` unchanged; `0` new external model weights; `0` static natural-language negation or stop-word lexicons): narrowing `UGateV2Decision::DropDuplicate` (`ADR-0008` §4) in `crates/cortex-core/src/ugate/` so raw calibrated cosine similarity `s_hat >= 0.96` alone **never** silently drops a non-identical candidate — requiring canonical unit-normalized verbatim equivalence (preserving all negation and comparison operators while trimming only benign trailing sentence-terminal periods) and routing every non-identical high-similarity pair (`s_hat >= 0.65`, including single-word polarity reversals in any language) to fail-safe `EscalateConflict`. Cross-harness `PreToolUse` security boundaries are governed in **`ADR-0014`**; six-harness passive `Stop`-hook transcript synchronization is governed separately in **`ADR-0016`**. Sealed `ADR-0001`..`ADR-0013` stay strictly byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `distributed-sre` active, anchored to `AX-001`, `AX-002`, `AX-003`, `ADR-0008`, `DEC-49AF277CBD37`); every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

Multilingual adversarial stress testing of `route_ugate_v2` (`crates/cortex-core/src/ugate/route.rs`) surfaced two structural weaknesses in `ADR-0008` §4's `DropDuplicate` contract:

1. **Bi-Encoder Negation-Flip Bypass at `s_hat >= 0.96`:** `ADR-0008` §4 banned silent `ReinforceOnly` specifically to neutralize bi-encoder negation blindness, yet permitted `route_ugate_v2` to return `UGateV2Decision::DropDuplicate` whenever `top.s_hat_cos >= UGATE_V2_NEAR_VERBATIM_THRESHOLD` (`0.96`) and `!unit_conflict` — bypassing canonical textual comparison altogether. Because contextual bi-encoders such as `intfloat/multilingual-e5-small` map single-word polarity reversals (e.g., *"Always enable mTLS..."* vs. *"Never enable mTLS..."* across EN, TR, DE, FR, JA, ZH, and other languages) into the `s_hat >= 0.96` band, every high-similarity negation reversal silently drops as a duplicate instead of escalating to Tier-1 HITL `EscalateConflict`.
2. **Benign Terminal-Period & Title/Body Mismatch in Verbatim Equivalence:** In `crates/cortex-core/src/ugate/units.rs` (`canonicalize_units_for_verbatim_eq` -> `normalize_unicode_lower`), trailing sentence-terminal periods (`.` / `。`) are not trimmed, causing exact restatements differing solely by a trailing period (e.g., `"Always enforce mTLS."` vs. `"Always enforce mTLS"`) to fail verbatim equality. Additionally, `route_ugate_v2` checks `unit_params_conflict` against `format!("{}. {}", cand.title, cand.body)` while checking verbatim equivalence strictly against `top.body` alone.

## Decision

### 1. Negation-Safe `DropDuplicate` Trigger Contract (`crates/cortex-core/src/ugate/route.rs`)

Amend `ADR-0008` §4's `DropDuplicate` trigger condition while preserving `ADR-0008` §1's ban on static natural-language negation or stop-word lexicons:

| `UGateV2Decision` | Amended Trigger Condition | Downstream (`ADR-0009`) |
| :--- | :--- | :--- |
| **`DropNoise { reason, rule_score }`** | Prefilter drop OR `!is_neural_e5()` OR `DecisionHead` below `(T_rule, T_margin)` | `0` writes |
| **`DropDuplicate { matched_uid, s_hat }`** | Exact `BLAKE3` hash match OR (`s_hat >= 0.65` AND `!unit_conflict` AND canonical unit-normalized verbatim equivalence against the top candidate `top`) | `0` writes |
| **`ShadowStage { rule_score }`** | Passes `DecisionHead` & top-5 verified match `max(s_hat) < 0.65` | Tier-2 shadow buffer |
| **`EscalateConflict { related_uid, s_hat, unit_conflict, rule_score }`** | Passes `DecisionHead` & top-5 verified match `s_hat >= 0.65` where canonical unit-normalized text differs OR `unit_conflict == true` (including all `s_hat >= 0.96` non-identical rewrites and single-word polarity reversals in any language) | Tier-1 HITL conflict review |

- **Top-Candidate Comparison & Title/Body Consistency:** Evaluate verbatim equivalence strictly against the single winning top-similarity candidate `top` (so a negation of `top` can never be masked by a secondary lower-ranked candidate). Consider `sentence` verbatim-equivalent to `top` iff `canonicalize_units_for_verbatim_eq(sentence)` equals `canonicalize_units_for_verbatim_eq(&top.body)` (or, when `top.title` is non-empty, equals `canonicalize_units_for_verbatim_eq(&format!("{}. {}", top.title, top.body))`, or equals `canonicalize_units_for_verbatim_eq(&top.title)` when `top.body` is empty).
- **Operator-Safe Terminal-Period Normalization (`crates/cortex-core/src/ugate/units.rs`):** Extend `canonicalize_units_for_verbatim_eq` so that, after canonical duration/byte unit substitution (`"5 s"` == `"5000 ms"`), Unicode NFC lowercasing, and whitespace collapsing, it trims **strictly benign trailing sentence-terminal periods** (`.` and CJK `。`) while **preserving all intra-sentence tokens and every negation/comparison/punctuation operator** (`!`, `！`, `?`, `!=`, `=`, `<`, `>`, `-`, quotes). True restatements differing only in case, Unicode NFC form, whitespace, trailing period, or equivalent numeric units drop cleanly as `DropDuplicate`; any lexical substitution, insertion, operator change, or polarity reversal in any of the ~100 E5 languages fails safe to `EscalateConflict`.
- **Public Constant Retention:** Retain `pub const UGATE_V2_NEAR_VERBATIM_THRESHOLD: f32 = 0.96` as a documented diagnostic/telemetry threshold to preserve public crate API compatibility while removing its silent `DropDuplicate` short-circuit in `route_ugate_v2`.
- **Rule-of-Three NLI Gate & Empirical FP Telemetry Intact:** Any future second-model NLI cross-encoder remains gated behind `ADR-0008` §4's `AX-003` Rule-of-Three threshold (`>= 3` production workspaces observing `EscalateConflict` FP `> 10%`). Pair blocking CI negation-conflict recall gates (`100%` escalation recall, `0` silent drops on multilingual single-word polarity reversals at `s_hat >= 0.96`) with real-E5 benign paraphrase escalation telemetry so the `> 10%` Rule-of-Three trigger is measured empirically rather than assumed.

## Relationship to Prior ADRs / Amended Clauses

Narrow amendment only: YAML `supersedes` is omitted and sealed `ADR-0001`..`ADR-0013` stay strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0008`** (§4) | Tightens `UGateV2Decision::DropDuplicate` to require canonical unit-normalized verbatim equivalence (`canonicalize_units_for_verbatim_eq` with operator-safe trailing-period trimming) instead of raw `s_hat >= 0.96`, routing every non-identical high-similarity pair (`s_hat >= 0.65`) to fail-safe `EscalateConflict`. | Zero static natural-language negation/stop-word lexicons (§1), universal 5-stage prefilter (§1), compile-time pure-Rust `DecisionHead` (§2), default-deny `Embedder::is_neural_e5()` gate (§3), Rule-of-Three P2 NLI gate (§4). |
| **`ADR-0009`** (§2–§3) | Downstream Tier-1 HITL conflict review receives every non-identical `s_hat >= 0.96` candidate previously swallowed by `DropDuplicate`, preserving human `/dev/tty` review and atomic `SUPERSEDES` governance. | Frozen Schema v5 (`3.5.0-FINAL`, `user_version = 5`), `shadow_rule_candidates` (`256/ns`, `14d` TTL), `PROMOTE_TEACH_RULE` HITL quarantine, atomic `SUPERSEDES`, fail-closed `local_only` redaction, primary `cortex_teach_rule` capture. |

## Alternatives Considered

1. **Adding a Multilingual Negation Word List (`not`, `never`, `asla`, `değil`, `nicht`, `jamais`, `ない`, `不`):** Rejected (`ADR-0008` §1, `AX-003`) — re-introduces brittle per-language lexicons that miss morphological negation, antonym flips (`allow`/`forbid`, `enable`/`disable`), code-switching, and ~90 remaining E5 languages.
2. **Stripping All Punctuation in `canonicalize_units_for_verbatim_eq`:** Rejected (`STRICT` epistemic safety) — stripping operators such as `!`, `!=`, `<`, `>`, or `-` would equate polar-opposite technical rules (`"x != 0"` vs. `"x = 0"`, `"< 5 s"` vs. `"> 5 s"`). Trimming strictly trailing sentence-terminal periods (`.` / `。`) avoids benign period churn while keeping all operators intact.
3. **Bundling a Local NLI Cross-Encoder (`~120 MB`) Now:** Rejected (`ADR-0008` §4, `AX-003`) — violates the Rule-of-Three threshold before production workspaces empirically observe `EscalateConflict` FP `> 10%`, and doubles model download/RAM footprint.
4. **Bundling Six-Harness Passive `Stop`-Hook Transcript Sync or `PreToolUse` Hardening Here:** Rejected (`DEC-49AF277CBD37`) — violates single-axis atomic scope; `PreToolUse` boundaries belong in **`ADR-0014`** and six-harness `$HOME` transcript sync belongs in **`ADR-0016`**.

## Steelman Coverage

Counter-thesis (`AX-001`, `ADR-0008`, `DEC-49AF277CBD37`) and all six live blind spots (`cortex_steelman_challenge`, `one_way_door`, `distributed-sre` active):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` `AX-001`, `ADR-0008`, `DEC-49AF277CBD37`** | Leaving `ADR-0008` §4 unamended lets 100% of single-word polarity reversals scoring `s_hat >= 0.96` vanish silently into `DropDuplicate`, directly undermining `ADR-0008`'s own bi-encoder negation-blindness guarantee. Tightening `DropDuplicate` in pure Rust (`route.rs` / `units.rs`) closes the defect with `0` schema migrations, `0` new models, `0` lexicons, and single-axis scope (splitting `PreToolUse` into `ADR-0014` and `Stop`-hook transcript sync into `ADR-0016`). |
| **`[1: Irreversibility & Failure Blast Radius]` (`AX-001`)** | `route_ugate_v2` and `canonicalize_units_for_verbatim_eq` are pure, deterministic, `#![forbid(unsafe_code)]` functions with `0` SQLite migrations (`3.5.0-FINAL`), `0` external weights, and `0` destructive writes. Escalated candidates land solely in quarantined `PROVISIONAL` / `local_only` `pending_hitl_mutations` awaiting human `/dev/tty` approval; rollback is a pure code revert with zero data corruption or schema lock-in. |
| **`[2: Security, Multi-Tenant Isolation & Compliance]` (`STRICT` + `ADR-0008`)** | Exact dedup and candidate matching remain strictly scoped to the verified workspace namespace (`ws:<blake3>`), `Embedder::is_neural_e5()` stays default-deny, `AC-06.1` subagent quarantine stays intact, all escalated candidates remain `local_only` (`ADR-0009` §3.4 redaction), and `0` cloud egress or external network calls occur. |
| **`[3: Premature Abstraction & Operational Economics]` (`AX-003` + `HIGH` + `DEC-49AF277CBD37`)** | Proven across 6 languages (EN, TR, DE, FR, JA, ZH) spanning lexical negation, morphological negation, and antonym flips. Reuses the existing `canonicalize_units_for_verbatim_eq` helper and single local E5 model (`0` new dependencies, `< 0.05 ms` CPU overhead in `route_ugate_v2`, `$0` remote token cost), keeping any NLI cross-encoder gated behind `ADR-0008` §4's Rule-of-Three telemetry threshold. |
| **`[distributed-sre #1]` Downstream stalls at p99** | `route_ugate_v2` executes synchronously in-process in `< 0.05 ms` over at most `top-5` verified candidates with zero network calls, zero locks, and zero unbounded queues. |
| **`[distributed-sre #2]` N-1 rolling deploy safety** | `0` SQLite schema migrations (`3.5.0-FINAL`, `user_version = 5`), `0` exclusive table locks, `0` IPC wire-protocol changes, and `UGATE_V2_NEAR_VERBATIM_THRESHOLD` stays exported for full crate API compatibility. |
| **`[distributed-sre #3]` Retry idempotency** | `route_ugate_v2` is a pure function; downstream persistence deduplicates exact replays via `BLAKE3(namespace || "\0" || normalized_text)` and `pending_hitl_mutations` idempotency (`has_pending_hitl_mutation_for_namespace`), ensuring repeated invocations never duplicate HITL rows. |

## Consequences

- **One-way-door commitments:** `UGateV2Decision::DropDuplicate` requires canonical unit-normalized verbatim equivalence (with operator-safe trailing-period trimming and consistent `top` candidate `body`/`title` matching), unconditionally closing the `s_hat >= 0.96` bi-encoder negation-flip blind spot across all languages with zero static natural-language negation lexicons while preserving `ADR-0008` §4's Rule-of-Three NLI gate.
- **Verification contract:** Multilingual polarity-reversal tests at `s_hat >= 0.96` enforce `100%` conflict-escalation recall and `0` silent `DropDuplicate` drops as a blocking CI regression gate, paired with benign-restatement and real-E5 paraphrase escalation telemetry to monitor the `> 10%` NLI Rule-of-Three threshold.
