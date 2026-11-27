---
uid: ADR-0008
title: "Language-agnostic U-Gate v2, compile-time pure-Rust E5 decision head, and is_neural_e5 capability gate"
epistemic_status: HUMAN_VERIFIED
sensitivity: public
reversibility: one_way_door
path_globs:
  - "crates/cortex-core/src/ugate/**"
  - crates/cortex-core/src/tensor.rs
  - crates/cortex-core/src/lib.rs
  - "crates/cortex-cli/src/neural_embed/**"
risk_tags:
  - security
  - ml_runtime
  - public_api
  - one_way_door
cortex_stamp: aa6e1c2d95d3abb159a66a622ce5c2ab9cd2e35dcec818b6990d1fc7f09d71bd
stamped_blake3: aa6e1c2d95d3abb159a66a622ce5c2ab9cd2e35dcec818b6990d1fc7f09d71bd
stamped_at: 2026-11-27T15:20:48.967847000Z
cortex_bound_blake3: f189485dcdf8c0cdc2ce20e45b77b5f7df7cc028ff988b5a16d3e6df6fb09e8b
---

# ADR-0008: Language-Agnostic U-Gate v2, Compile-Time Pure-Rust E5 Decision Head & `is_neural_e5` Capability Gate

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (epistemic_status, stamped_blake3, cortex_sig / cortex_sigs).
- **Scope boundary:** Governs the four `one_way_door` ML and passive-classification commitments for `v3.9.0` U-Gate v2: deleting static per-language lexicons for a single-model universal prefilter, compiling a pure-Rust `DecisionHead` at build time (`0` external weights), enforcing a default-deny `Embedder::is_neural_e5()` allowlist, and adopting the four-outcome `UGateV2Decision` contract with fail-safe `EscalateConflict` + a Rule-of-Three P2 NLI gate. Schema v5, shadow storage, atomic `SUPERSEDES`, and MCP `cortex_teach_rule` are governed in **`ADR-0009`**; `two_way_door` bugfixes, CLI ergonomics, and eval splits live in the `v3.9.0` implementation plan. Sealed `ADR-0006` and `ADR-0007` stay intact.
- **Steelman:** Dedicated live `cortex_steelman_challenge` executed via the `cortex-os` MCP daemon for `ADR-0008` (`one_way_door`, `requires_checklist_coverage: true`, `active_pack_ids: ["finops-llm"]`, `guardian_domains: ["Multi-Tenant Data Privacy, Cryptographic Lifecycle & Compliance (STRICT)", "Inference Token Economics, Cloud Egress & Runaway SaaS Costs (HIGH)", "cartridge:finops-llm"]`, `relevant_axioms: [AX-001 (0.98), AX-003 (0.95), AX-002 (0.92)]`, `prior_failures: [DEC-49AF277CBD37]`, `active_decisions: [ADR-0006]`). All 6/6 blind spots plus ML safety risks are answered in [Steelman Coverage](#steelman-coverage).

## Context

`ADR-0006` provides a verified local triple-target `multilingual-e5-small` runtime (~100 languages), yet passive rule classification in `crates/cortex-core/src/ugate/` still relies on pre-neural heuristics that cause three structural failures:

1. **Static TR/EN Lexicon Lock-In:** `ugate` maintains static Turkish/English lexicons (`tr.rs`, `en.rs`, `LanguageProfile`) while leaving `DefaultFallbackProfile` unreachable in production, causing non-TR/EN languages (DE, FR, ES, JA, ZH, KO, RU, AR) and code-switched prose to drop silently or invert polarity.
2. **Unchecked Vector-Space Mismatch:** `cortex_core::Embedder` exposes no capability discriminator between genuine 12-layer contextual E5 backends and lightweight fallbacks (`DeterministicEmbedder` FNV-1a hashes and `PreadTableEmbedder` static subword averages), allowing non-E5 vectors to misdrive an E5-calibrated classifier.
3. **Bi-Encoder Negation Blindness:** Bi-encoders like `multilingual-e5-small` score polar opposites (*"Always use raw SQL"* vs *"Never use raw SQL"*) with high cosine similarity, making silent `ReinforceOnly` absorption unsafe without fail-safe conflict escalation.

## Decision

### 1. Zero Static Per-Language Lexicons & Universal Structural Prefilter

Delete `tr.rs`, `en.rs`, `LanguageProfile`, and `DefaultFallbackProfile` (**`0` static language files**). All ~100 languages share one pipeline over the single local `multilingual-e5-small` model (`ADR-0006`), preceded by a language-agnostic structural prefilter (`< 1 ms`, `0` neural passes):

1. Restrict passive harvesting strictly to `User` turns (`Assistant`/`Tool`/`System` turns are dropped).
2. Strip fenced code blocks, diff hunks, JSON/stack traces, quotes, and multi-token shell backticks while preserving inline identifiers.
3. Split on universal Unicode terminators (`.`, `!`, `?`, CJK `。`/`？`/`！`, Arabic `؟`) while preserving decimals and abbreviations.
4. Drop structural non-rules: questions (`?`/`？`/`؟`), short acks (`< 20` graphemes, or `< 4` non-CJK tokens / `< 8` CJK chars), and `> 35%` symbol/code density.
5. Run exact deduplication (`< 0.1 ms`) via `BLAKE3(namespace || "\0" || normalized_text)` using Unicode NFC + `.to_lowercase()` before any neural pass.

### 2. Compile-Time Embedded Pure-Rust `DecisionHead`

Classify surviving utterances using the single `384`-dim L2-normalized `multilingual-e5-small` vector already produced for memory search (zero extra local transformers):

- **Single `DecisionHead` Interface:** Implemented in pure Rust (`crates/cortex-core/src/ugate/decision_head.rs`, `#![forbid(unsafe_code)]`, `< 0.05 ms` CPU, bit-exact across macOS / Linux GNU / Linux musl), progressing from bootstrap anchor prototypes (`4 × 384` `f32` = `6 KB` across `StandingRule`, `QuestionExplain`, `EphemeralTaskDebug`, `ChatterAck`) to a calibrated MLP probe (`384 -> 64 (ReLU) -> 4 (Softmax)`, `~25–99 KB`).
- **Locked Supply-Chain Contract (`const` / `include_bytes!`):** Weights compile directly into `ugate/decision_head.rs`. **Zero external `.bin` weight files** and **zero `toolchains.lock.json` edits** preserve offline execution, avoid `ADR-0007` `DOC-05` unlisted-file `EXIT 78` tamper conflicts, and maintain one-way `cortex-cli -> cortex-core` layering.
- **Margin Gate:** Admit `StandingRule` only when `prob(StandingRule) >= T_rule` and `prob(StandingRule) - max(other_3) >= T_margin`, calibrated strictly on held-out real-E5 validation embeddings.

### 3. Default-Deny `Embedder::is_neural_e5()` Capability Gate

Add `fn is_neural_e5(&self) -> bool { false }` to `cortex_core::Embedder` (`crates/cortex-core/src/tensor.rs`):

- Return **`true` exclusively** for genuine 12-layer E5 backends (`MODEL_ID_CANDLE_F16`, `MODEL_ID_ORT_QINT8`, `MODEL_ID_TRACT_QINT8` under `crates/cortex-cli/src/neural_embed/`).
- Return **`false` explicitly** for both `deterministic-fnv1a-v1` (`DeterministicEmbedder`) **and** `pread-table-v1` (`PreadTableEmbedder`).
- **Fail-Closed Passive Shutdown:** Whenever `!embedder.is_neural_e5()` (slim `--no-default-features` builds, absent weights, or `pread` fallback), passive `Stop`-hook harvesting fails closed (`0` writes, `0` HITL noise) while active rule capture continues unaffected (`ADR-0009`).

### 4. Four-Outcome `UGateV2Decision`, Negation Fail-Safe & Rule-of-Three NLI Gate

| `UGateV2Decision` | Trigger Condition | Downstream (`ADR-0009`) |
| :--- | :--- | :--- |
| **`DropNoise { reason, rule_score }`** | Prefilter drop OR `DecisionHead` below `(T_rule, T_margin)` | `0` writes |
| **`DropDuplicate { matched_uid, s_hat }`** | Exact BLAKE3 OR near-verbatim (`s_hat >= 0.96` & compatible `units.rs`) | `0` writes |
| **`ShadowStage { rule_score }`** | Passes `DecisionHead` & top-5 verified match `max(s_hat) < 0.65` | Tier-2 shadow buffer |
| **`EscalateConflict { related_uid, s_hat, unit_conflict, rule_score }`** | Passes `DecisionHead` & top-5 verified match `s_hat >= 0.65` with phrasing or unit divergence | Tier-1 HITL conflict review |

- **Ban on Silent `ReinforceOnly`:** Any non-verbatim high-similarity match (`0.65 <= s_hat < 0.96` or canonical unit conflict) **must** fail safe to **`EscalateConflict`** to neutralize bi-encoder negation blindness.
- **`AX-003` Rule-of-Three P2 NLI Gate:** Zero second transformer in `v3.9.0`; an optional QInt8 NLI cross-encoder (`~120 MB` via `ADR-0007`) requires `>= 3` production workspaces observing `EscalateConflict` FP `> 10%`.

## Alternatives Considered

1. **Adding static language profiles (`de.rs`, `fr.rs`, `ja.rs`, `zh.rs`):** Rejected (`AX-003`) — unbounded maintenance, code-switching fragility, and duplication of `multilingual-e5-small`.
2. **Bundling a second local NLI cross-encoder (`~120 MB`) in `v3.9.0`:** Rejected (`AX-003` Rule-of-Three) — doubles weight footprint before production telemetry proves `EscalateConflict` exceeds 10% FP across `>= 3` workspaces.
3. **Shipping `DecisionHead` as an external `.bin` in `$CORTEX_HOME/models/`:** Rejected — triggers `ADR-0007` `DOC-05` `EXIT 78` tamper alerts, churns `toolchains.lock.json`, and inverts `cortex-core` -> `cortex-cli` layering.
4. **Allowing `PreadTableEmbedder` (`pread-table-v1`) through `is_neural_e5()`:** Rejected — static subword averages mismatch contextual E5 geometry; default-deny `false` fails closed safely.

## Steelman Coverage

All 6/6 blind spots from live `cortex_steelman_challenge` (`one_way_door`, `requires_checklist_coverage: true`, `active_pack_ids: ["finops-llm"]`, `AX-001 (0.98)`, `AX-003 (0.95)`, `AX-002 (0.92)`, `DEC-49AF277CBD37`, `ADR-0006`) plus ML safety invariants are mitigated:

| Blind Spot | Architectural Answer |
| :--- | :--- |
| **`[Core 1 — AX-001]` Irreversibility & rollback under partial failure or retry storms** | `DecisionHead` and the prefilter are stateless pure-Rust functions with zero mutable model state or network I/O. Removing weights cleanly sets `is_neural_e5() == false` (fail-closed passive shutdown) with zero DB corruption; storage rollback lives in `ADR-0009`. |
| **`[Core 2 — Guardian Watch STRICT & ADR-0006]` Security, multi-tenant isolation & compliance** | Exact dedup keys bind strictly to verified session `namespace` (`BLAKE3(namespace || "\0" || text)`), `User`-only filtering drops untrusted turns pre-BERT, and `decision_head.rs` enforces `#![forbid(unsafe_code)]` with zero external files (`ADR-0006` `StatelessZeroDb`/`O_NOFOLLOW` intact; storage/HITL isolation in `ADR-0009`). |
| **`[Core 3 — Guardian Watch HIGH, AX-003 & DEC-49AF277CBD37]` `>= 3` production use cases & bounded latency/cost** | Proven across 6+ languages (EN, TR, DE, FR, JA, ZH) while deleting `tr.rs`/`en.rs` (`0` language files) and gating any 2nd transformer behind Rule-of-Three. `StatelessZeroDb` hooks stay `< 15 ms` (`0` weights), prefilter `< 1 ms`, `DecisionHead` `< 0.05 ms`, single E5 pass `< 80 ms` p95, remote cost `$0`. |
| **`[finops-llm #1]` Worst-case token multiplier (`MAX_ACTIVE_PACKS <= 2`, `max_retries = 2`)** | Passive U-Gate v2 executes **0 remote LLM calls**, **0 prompt-pack expansions**, and **0 LLM retries** (`0x` multiplier); `MAX_ACTIVE_PACKS = 2` and `max_retries = 2` remain unchanged (`ADR-0006`). |
| **`[finops-llm #2]` Fail-closed `cloud_llm` egress & unverified env vars leaking `local_only`** | All prefiltering, E5 embedding, and `DecisionHead` inference run **100% locally in-process** with zero outbound calls and zero env-var overrides (`AX-002`); `ADR-0006` fail-closed `egress_mode` stays enforced. |
| **`[finops-llm #3]` Billing/metering idempotency under network timeouts** | **N/A — zero remote API or billing calls:** Local `multilingual-e5-small` (`ADR-0006`) and compile-time `DecisionHead` perform zero network I/O or metered external calls. |
| **`[ML Safety]` Negation blindness, `pread-table-v1` geometry & `DOC-05` integrity** | Banning silent `ReinforceOnly` escalates every non-verbatim match (`0.65 <= s_hat < 0.96` or unit conflict) to fail-safe `EscalateConflict`. Default-deny `is_neural_e5()` excludes `deterministic-fnv1a-v1` and `pread-table-v1`, while compile-time `const`/`include_bytes!` leaves `$CORTEX_HOME/models/` untouched (`0` `DOC-05` conflicts). |

## Consequences

- **One-way-door commitments:** Zero static language lexicons (`tr.rs`, `en.rs`, `LanguageProfile` deleted), compile-time pure-Rust `DecisionHead` (`0` external weight files, `#![forbid(unsafe_code)]`), default-deny `Embedder::is_neural_e5()` excluding `deterministic-fnv1a-v1` and `pread-table-v1`, four-outcome `UGateV2Decision` with fail-safe `EscalateConflict` (banning silent `ReinforceOnly`), and the Rule-of-Three P2 NLI gate.
- **Slim & offline behavior:** Builds without neural weights (`--no-default-features`, absent weights, or `pread` fallback) fail closed cleanly on passive harvesting (`0` writes) without affecting active `ADR-0009` capture or `ADR-0006` `StatelessZeroDb` hooks (`< 15 ms`).
- **Operational benefits:** All ~100 `multilingual-e5-small` languages receive uniform passive rule classification and conflict escalation with zero per-language maintenance, zero extra model downloads, and bit-exact cross-platform decision-head execution.
