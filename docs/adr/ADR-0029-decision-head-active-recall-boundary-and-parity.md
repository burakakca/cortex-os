---
uid: ADR-0029
title: "DecisionHead active-recall fail-safe boundary, embedded weight provenance, and bounded triple-target numeric parity"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-14
review_horizon_days: 180
path_globs:
  - crates/cortex-core/src/lib.rs
  - crates/cortex-core/src/retrieval.rs
  - crates/cortex-core/src/retrieval/normative_rescue.rs
  - crates/cortex-core/src/retrieval/cache.rs
  - crates/cortex-core/src/exocortex_cognitive.rs
  - crates/cortex-core/src/exocortex_socratic.rs
  - crates/cortex-core/src/ugate/decision_head.rs
  - crates/cortex-core/src/ugate/decision_head_mlp.f16
  - crates/cortex-core/src/ugate/decision_head_mlp.provenance.json
  - crates/cortex-cli/src/serve/rpc_handlers.rs
  - crates/cortex-cli/src/eval_ugate_v2.rs
  - "crates/cortex-cli/src/eval_ugate_v2/**"
  - crates/cortex-cli/tests/neural_parity_dump.rs
  - eval/ugate_v2_multilingual_benchmark.json
  - .github/workflows/rust-ci.yml
risk_tags:
  - security
  - ml_runtime
  - governance
  - supply_chain
  - one_way_door
cortex_stamp: 54bc34133d56d7d07fe5b39cf79b9d7f6d32a4c8e2d74138849b56f2d2d69961
stamped_blake3: 54bc34133d56d7d07fe5b39cf79b9d7f6d32a4c8e2d74138849b56f2d2d69961
stamped_at: 2026-12-13T22:47:10.919236000Z
cortex_bound_blake3: 4802c6fcd5ce781c2e6f82f0a098fd1135aea1a4889714cbee2693e1a1d27d12
---

# ADR-0029: `DecisionHead` Active-Recall Fail-Safe Boundary, Embedded Weight Provenance, and Bounded Triple-Target Numeric Parity

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` trust-root, active-recall safety, and cross-target numeric parity contract (`0` SQLite schema migrations — `CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5` unchanged; `0` `policy.lock.json` schema changes — `schema_version = "1.3"` unchanged; `0` new external runtime weight downloads; `0` `unsafe` code outside `crates/cortex-sys`; `0` static natural-language lexicons): narrowly amends `ADR-0008` §2 and extends `ADR-0006` §1.4 along three coupled commitments — (1) confining `DecisionHead` `ChatterAck` abstention on the active `recall_context` hot path strictly to skipping `cortex_code.sqlite` SCIP lookup so a compact classifier can never silence `<active_decisions>` or `<revoked_decisions>`, (2) binding compile-time embedded `decision_head_mlp.f16` weights to an audited BLAKE3 digest pin, committed machine-verifiable provenance metadata, and repository-local `policy.lock.json` Tier-1 write protection (`ADR-0011`), and (3) replacing `ADR-0008` §2's end-to-end "bit-exact" claim with a two-tier pure-Rust kernel determinism plus bounded triple-target (`candle-f16`, `ort-qint8`, `tract-qint8`) classification parity contract evaluated across both seen and unseen languages. Passive U-Gate similarity calibration, dual-text representation, and `units.rs` boundaries are governed separately in **`ADR-0030`**. All previously sealed ADRs stay strictly byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `requires_checklist_coverage: true`, anchored to `AX-001`..`AX-005`, `ADR-0006`, `ADR-0008`, `ADR-0013`, `ADR-0015`, `DEC-49AF277CBD37`, and `rust-governance-kernel` cartridge invariants); every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

Auditing `ADR-0008` §2 against active retrieval and triple-target neural execution surfaced three irreversible trust and correctness gaps:

1. **Ungoverned Fail-Open Governance Suppression in Active Recall:** `ADR-0008` scoped `DecisionHead` to passive transcript rule classification, yet `execute_hybrid_recall` invokes `DecisionHead::v2_calibrated_mlp()` on live `recall_context`, `cortex_steelman_challenge`, and `cortex_socratic_explain` calls. Whenever `ChatterAck` scores above fixed floors (`SCIP_CHATTER_PROB_FLOOR = 0.50`, `SCIP_CHATTER_MARGIN_FLOOR = 0.20`), recall short-circuits and returns empty `<active_decisions>`, empty `<revoked_decisions>`, and empty `<code_symbols>`, bypassing `CortexEngine::decision_head` on both `CortexEngine` and live daemon `CortexCoreBackend` paths and risking silent suppression of mandatory governance records across ~94 `multilingual-e5-small` languages unseen during training.
2. **Unpinned Opaque Binary Weights Without Provenance:** `decision_head_mlp.f16` (~49 KB, embedded via `include_bytes!`) has no compile-time BLAKE3 digest verification, no committed provenance metadata linking weights to corpus splits, seed, embedder `model_id`, and unseen-language metrics, and no repository-level write protection preventing silent binary weight tampering during automated edits.
3. **False End-to-End "Bit-Exact" Cross-Target Guarantee:** `ADR-0008` §2 claims `DecisionHead` is bit-exact across macOS, Linux GNU, and Linux musl. In practice, softmax invokes platform `libm::expf`, and upstream `multilingual-e5-small` embeddings differ across `candle-f16`, `ort-qint8`, and `tract-qint8` within `ADR-0006` §1.4's `>= 0.992` cosine parity envelope (`||u - v||_2 <= 0.1265`), making end-to-end bit-exactness physically impossible while leaving cross-target classification agreement and unseen-language generalization unverified.

## Decision

### 1. Fail-Safe Active-Recall Boundary (`DecisionHead` Skips SCIP Only)

Confine `should_skip_scip_for_chatter_with_head` on the active retrieval hot path (`crates/cortex-core/src/retrieval.rs`, `crates/cortex-core/src/retrieval/normative_rescue.rs`) strictly to **skipping `cortex_code.sqlite` SCIP code-symbol lookup**:

- **Zero Governance Suppression:** `<active_decisions>` and `<revoked_decisions>` MUST always execute normally and remain governed exclusively by calibrated neural cosine, corpus lower-median hubness, and corpus-IDF FTS floors across `recall_context`, `cortex_steelman_challenge`, and `cortex_socratic_explain`.
- **Fail-Open SCIP Guard:** SCIP symbol lookup is skipped only when `embedder.is_neural_e5()` is `true`, `active_paths` contains no meaningful paths, `!query_has_code_shaped_token(query)`, the query embedding is finite with dimension `384`, and `DecisionHead` classifies `ChatterAck` at or above `SCIP_CHATTER_PROB_FLOOR` (`0.50`) with margin at or above `SCIP_CHATTER_MARGIN_FLOOR` (`0.20`) — retaining both constants in `normative_rescue.rs` without expanding the `.f16` binary header.
- **Exact `chatter_abstained` Signal:** Set `RecallResponse::chatter_abstained` to `true` if and only if confident chatter detection triggered **and** both `active_hits` and `revoked_decisions` are empty, so initial-turn standing workflow rule injection (`crates/cortex-cli/src/serve/rpc_handlers.rs`) suppresses noise on genuine conversational acknowledgments without ever suppressing matched governance records.
- **Engine & Daemon Head Wiring + Cache Isolation:** Thread `ArcSwap<DecisionHead>` (`CortexEngine::decision_head`) through `CortexEngine::recall_context_for_paths`, `CortexEngine::steelman_challenge`, `CortexEngine::socratic_explain`, and the live daemon `CortexCoreBackend` recall handler (`crates/cortex-cli/src/serve/rpc_handlers.rs`) while retaining backward-compatible defaults on free retrieval functions. Invalidate cached recall responses in `QueryLruCache` (`clear_recall_responses`, keeping passage embedding caches warm) whenever `CortexEngine::set_decision_head` swaps the active head.

### 2. Compile-Time Weight Integrity Pin, Provenance Record & Repository Policy Protection

Keep `DecisionHead` weights strictly compile-time embedded (`0` external weight files, `0` `toolchains.lock.json` churn, `#![forbid(unsafe_code)]`) while closing binary supply-chain blind spots:

- **Pinned BLAKE3 Digest:** Export `DECISION_HEAD_MLP_F16_BLAKE3` in `crates/cortex-core/src/ugate/decision_head.rs` and verify `blake3::hash(DECISION_HEAD_MLP_F16_BYTES)` once during `CALIBRATED_MLP_CACHE` initialization (fail-closed on mismatch, negligible one-time initialization overhead, zero per-inference overhead) and in blocking unit tests.
- **Machine-Verifiable Provenance Sidecar:** Commit `crates/cortex-core/src/ugate/decision_head_mlp.provenance.json` alongside the binary weights recording `weights_blake3`, byte length, architecture shape, calibrated thresholds `(t_rule, t_margin)`, canonical `train_val_splits_blake3` (hashing strictly training and validation splits so expanding blind holdouts never churns calibration digests), informational `benchmark_file_blake3`, RNG seeds, calibration embedder `model_id`, and held-out seen/unseen-language metrics. Blocking workspace tests MUST assert that `decision_head_mlp.provenance.json` matches `DECISION_HEAD_MLP_F16_BLAKE3`, `DECISION_HEAD_MLP_F16_BYTES.len()`, decoded header shape and thresholds, and live canonical `train_val_splits_blake3` from `eval/ugate_v2_multilingual_benchmark.json`.
- **Repo-Agnostic Tier-1 Preservation:** Protect embedded weight artifacts (`crates/cortex-core/src/ugate/decision_head*.f16`) against automated agent modification strictly via repository-local `policy.lock.json` (`protected_paths_tier1` per `ADR-0011`, applied by a human operator via `/dev/tty` `cortex policy protect add 'crates/cortex-core/src/ugate/decision_head*.f16' --tier 1`), preserving `ADR-0010` and `ADR-0020`'s universal repo-agnostic Tier-1 path SSOT with zero repository-specific paths hardcoded into `crates/cortex-core/src/grants/tiers.rs`. Future human `/dev/tty` recalibrations intentionally satisfy CI tamper checks via `cortex:policy-approved` (`ADR-0011` §3).

### 3. Two-Tier Numeric & Cross-Target Parity Contract + Unseen-Language Generalization

Amend `ADR-0008` §2's numeric guarantee into an honest, mechanically verified two-tier contract:

1. **Tier A — Bit-Exact Pure-Rust `DecisionHead` Kernel (Identical Inputs):** Replace platform `libm::expf` inside `DecisionHead::score` with a pure-Rust IEEE-754 range-reduced non-positive exponential (`exp_nonpos_f32`, `<= 1 ULP` error, `0` `libm` calls, `0` `unsafe`, zero `f32::mul_add`) and explicit left-to-right sequential IEEE-754 `f32` dot-product accumulation (`+`, `-`, `*`, `/` only, zero `f32::mul_add`) so identical `384`-dim input vectors produce bit-identical probabilities across macOS ARM64, Linux GNU, and Linux musl.
2. **Tier B — Bounded End-to-End Triple-Target Neural Parity (`candle-f16` vs. `ort-qint8` vs. `tract-qint8`):** Extend `crates/cortex-cli/tests/neural_parity_dump.rs` to emit both the existing `73` recall cosine fixtures and a deterministic multilingual U-Gate classification slice (`>= 96` samples spanning all `4` `IntentClass`es across seen and unseen languages) scored with `DecisionHead::v2_calibrated_mlp()`. Extend `.github/workflows/rust-ci.yml`'s `neural-cross-target-parity` gate to enforce `ADR-0006` embedding cosine `>= 0.992` alongside pairwise triple-target `DecisionHead` parity over the classification slice: `>= 95%` `StandingRule` admission agreement, mean per-class probability delta `<= 0.05`, and `p95` per-class probability delta `<= 0.15` (recording worst-case delta and any borderline disagreements in `parity-report.json`).
3. **Domain-General Multi-Discipline Corpus, Unseen-Language Holdout & Flexible Embedded Head Architecture:** Keep training, validation, and holdout splits strictly domain-general and repo-agnostic across balanced software engineering disciplines (security/auth, backend/APIs, databases/caching, frontend/UI/mobile, DevOps/infra/SRE, testing/QA, code style/type safety, and Git/workflow/data-ML) using both formal and conversational developer phrasing plus same-domain hard negatives. Extend `eval/ugate_v2_multilingual_benchmark.json` with a strictly disjoint `unseen_language_holdout` (`es`, `ko`, `ru`, `ar` — zero language or text overlap with `train`/`val`/`blind_holdout`, enforced by blocking integrity tests and never used for training or threshold selection). Authorize `crates/cortex-core/src/ugate/decision_head_mlp.f16` (`from_f16_bytes` / `DecisionHead::v2_calibrated_mlp`) to encode and ship whichever architecture wins empirical cross-domain and unseen-language evaluation — either a compact variable-width MLP (`1..=64` hidden units) or a regularized linear classifier (`384 -> 4`, via versioned header / `hidden = 0` and additive `DecisionHeadModel` variants permitted for internal `publish = false` crates under `ADR-0011` §4) — while preserving `DECISION_HEAD_MLP_HIDDEN = 64`, `from_static_mlp`, and `from_mlp` constructor signatures unchanged.

## Relationship to Prior ADRs / Amended Clauses

Narrow amendment only: YAML `supersedes` is omitted and all previously sealed ADRs stay strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0008`** (§2) | Replaces end-to-end "bit-exact" claim with Two-Tier parity (bit-exact `libm`-free / `mul_add`-free kernel on identical inputs + bounded triple-target classification/probability parity), adds compile-time BLAKE3 weight pinning + provenance verification, authorizes compact variable-width MLP (`1..=64`) or linear (`384 -> 4`) encoding inside the embedded `.f16` artifact, and restricts active-recall `ChatterAck` abstention strictly to SCIP lookup. | Compile-time embedded pure-Rust `DecisionHead` (`0` external weights, `#![forbid(unsafe_code)]`, `< 0.05 ms` target / `< 0.1 ms` release CI gate), default-deny `Embedder::is_neural_e5()` gate (§3), zero static natural-language lexicons (§1), Rule-of-Three P2 NLI gate (§4). |
| **`ADR-0006`** (§1.4) | Extends the opt-in triple-target parity gate (`candle-f16`, `ort-qint8`, `tract-qint8`) from embedding cosine `>= 0.992` to also verify end-to-end `DecisionHead` classification agreement (`>= 95%`) and mean/`p95` probability bounds over a dedicated multilingual classification slice. | Triple-target local `multilingual-e5-small` runtime, `StatelessZeroDb` capability guard, `crates/cortex-sys` FFI isolation, `toolchains.lock.json` SHA-256 verification. |
| **`ADR-0011`** (§1–§4) | Uses repository-local `policy.lock.json` (`protected_paths_tier1`) via human `/dev/tty` `cortex policy protect add` to write-protect embedded weight artifacts without adding repository-specific entries to universal Tier-1 constants. | `policy.lock.json` schema (`1.1`/`1.2`/`1.3`) monotonic ratchet, `parent_controls_floor`, human-only `/dev/tty` `cortex policy` CLI, internal-crate `publish = false`, and `ADR-0010`/`ADR-0020` universal path SSOT. |
| **`ADR-0015`** (§1) | Preserves negation-safe `DropDuplicate` verbatim equivalence unchanged while ensuring active recall can never be silently muted by `DecisionHead`. | Canonical unit-normalized verbatim equivalence for `DropDuplicate` and fail-safe `EscalateConflict` across all languages. |

## Alternatives Considered

1. **Retaining Total Active-Recall Abstention Behind Calibrated `(T_chatter, T_chatter_margin)` Thresholds:** Rejected (`STRICT` fail-safe governance) — no compact 4-class classifier trained on 6 languages can mathematically guarantee `0%` false abstention across ~94 unseen E5 languages and adversarial short directives. Leaving `<active_decisions>` and `<revoked_decisions>` under calibrated cosine/FTS floors eliminates silent governance suppression for `< 1 ms` uncached overhead.
2. **Hardcoding `decision_head_mlp.f16` into Universal `TIER1_EXACT_WS_PATHS` (`grants/tiers.rs`):** Rejected (`ADR-0010`, `ADR-0020`) — breaks the universal repo-agnostic path SSOT invariant; `ADR-0011`'s repo-local `policy.lock.json` `protected_paths_tier1` provides identical non-grantable `EXIT 78` write protection cleanly.
3. **Leaving Platform `libm::expf` Unchanged or Shipping External `.bin` Weights:** Rejected — platform `libm` violates identical-vector determinism across macOS/GNU/musl, while external `.bin` weights trigger `ADR-0007` `DOC-05` unlisted-file conflicts and invert crate layering.
4. **Enforcing Unqualified Worst-Case `<= 0.10` Probability Delta Across FP16 and QInt8:** Rejected — at `ADR-0006`'s `0.992` cosine floor (`||u - v||_2 = 0.1265`), a single borderline sample near `p = 0.50` legitimately shifts by `0.15–0.30`; aggregate (`mean <= 0.05`, `p95 <= 0.15`, `>= 95%` admission agreement) bounds catch real cross-target drift without flaky CI cliffs.
5. **Bundling Passive Similarity Calibration (`s_hat`) and `units.rs` Scope Here:** Rejected (`DEC-49AF277CBD37`) — violates single-axis atomic ADR discipline; those passive-ingestion contracts live separately in **`ADR-0030`**.

## Steelman Coverage

Counter-thesis and all blind spots from live `cortex_steelman_challenge` (`one_way_door`, `requires_checklist_coverage: true`, `AX-001`..`AX-005`, `ADR-0006`, `ADR-0008`, `ADR-0013`, `ADR-0015`, `DEC-49AF277CBD37`, `rust-governance-kernel`):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: AX-004]` `#![forbid(unsafe_code)]`, runtime tiers, zero static stop-words, bounded I/O & modularity** | `decision_head.rs`, `retrieval.rs`, and `normative_rescue.rs` enforce `#![forbid(unsafe_code)]`, preserve `CommandInitPolicy` `StatelessZeroDb` tiers (`0` weights loaded in hooks/guard/doctor), add `0` static stop-word/negation lexicons, perform `0` network I/O, incur only negligible one-time BLAKE3 verification during `OnceLock` init, and keep `DecisionHead` and evaluation modules within the `<= 500/800` non-test LOC modularity ratchet. |
| **`[2: Guardian STRICT]` Human-Only Epistemic Authority, Cryptography & Policy Ratchet** | Removing `DecisionHead`'s total-recall kill switch closes a silent fail-open bypass of `HUMAN_VERIFIED` and `CONSTITUTIONAL` decisions. Compile-time BLAKE3 pinning (`DECISION_HEAD_MLP_F16_BLAKE3`), blocking provenance verification, and human `/dev/tty` `policy.lock.json` `protected_paths_tier1` protection ensure opaque binary weights cannot be tampered with by agents or unreviewed diffs. |
| **`[3: DEC-49AF277CBD37]` Avoiding umbrella drift** | Scoped strictly to `DecisionHead` active-recall boundary, weight provenance, and numeric parity; passive `s_hat` calibration, dual-text contract, and `units.rs` boundaries are split into atomic **`ADR-0030`**, and reversible prefilter bugfixes remain ordinary code changes outside ADR scope. |
| **`[rust-governance-kernel #1]` Symlink safety, `O_NOFOLLOW`, UID checks & parameterized SQL** | Introduces `0` new filesystem opens on hot paths (weights remain `include_bytes!`), `0` SQL string interpolation, and keeps all existing `O_NOFOLLOW` / `fstat` / parameterized SQL boundaries untouched. |
| **`[rust-governance-kernel #2]` No agent self-approval of promotions, ADRs, lockfiles, or grants** | `ADR-0029` stays `PROVISIONAL` until human `/dev/tty` sealing; `policy.lock.json` mutations run strictly via human `/dev/tty` `cortex policy`; any CI workflow edit requires explicit human `cortex grant approve`; calibrated weights require human `/dev/tty` execution against host-verified E5 weights. |
| **`[rust-governance-kernel #3]` Fail-closed `cloud_llm` egress & `local_only` isolation** | Narrowing chatter skip to SCIP only runs existing namespace + `egress_mode` + `local_only` filters unchanged across active, revoked, and SCIP channels; zero outbound network calls occur. |
| **`[rust-governance-kernel #4]` Zero `unsafe`, runtime tiers, bounded budgets & modularity** | Pure-Rust IEEE-754 `exp_nonpos_f32` and BLAKE3 verification use `0` `unsafe`, preserve `StatelessZeroDb`, preserve token/LRU budgets (`QueryLruCache::clear_recall_responses` clears response entries only), and maintain `<= 500/800` non-test LOC modularity across core and evaluation modules. |
| **`[rust-governance-kernel #5]` N-1 compatibility across SQLite, `policy.lock.json`, manifests & docs SSOT** | `0` SQLite schema changes (`3.5.0-FINAL`, `user_version = 5`), `0` `policy.lock.json` schema changes (`1.3`), preserved `DECISION_HEAD_MLP_HIDDEN` / `from_static_mlp` / `from_mlp` / free recall constructors (with additive internal `DecisionHeadModel` variants under `ADR-0011` §4 `publish = false`), and canonical registration in the sole ADR registry `docs/README.md`. |

## Consequences

- **One-way-door commitments:** `DecisionHead` `ChatterAck` detection on active retrieval is restricted strictly to SCIP code-symbol skipping (never silencing `<active_decisions>` or `<revoked_decisions>`); `decision_head_mlp.f16` carries compile-time BLAKE3 digest verification, blocking provenance metadata checks, and repository-local `policy.lock.json` Tier-1 protection; `ADR-0008` §2's numeric guarantee becomes a verifiable two-tier contract (`libm`-free / `mul_add`-free bit-exact kernel on identical inputs plus bounded triple-target classification agreement and mean/`p95` probability parity across seen and unseen languages).
- **Operational benefits:** Eliminates silent fail-open governance suppression across ~100 languages, closes opaque binary weight-tampering risk without violating universal repo-agnostic Tier-1 path invariants, honors `CortexEngine::set_decision_head` across both engine and live daemon paths with clean cache invalidation, and aligns documented numeric parity claims with physical FP16/QInt8 runtime behavior.
- **Verification contract:** Blocking unit/integration tests verify (1) Option A preserves active and revoked recall when a head scores `ChatterAck` while skipping SCIP and keeping `chatter_abstained` true only on empty hits, (2) `CortexEngine::set_decision_head` invalidates cached recall responses, (3) `DECISION_HEAD_MLP_F16_BLAKE3`, `decision_head_mlp.provenance.json`, and canonical `train_val_splits_blake3` match with disjoint `unseen_language_holdout`, (4) `exp_nonpos_f32` matches `f64::exp` within `<= 1 ULP` with bit-identical scoring, and (5) opt-in triple-target CI parity enforces cosine `>= 0.992`, `>= 95%` admission agreement, mean delta `<= 0.05`, and `p95` delta `<= 0.15`.
