---
uid: ADR-0030
title: "U-Gate v2 similarity calibration, dual-text representation contract, and bounded physical unit-alias boundary"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-14
review_horizon_days: 180
path_globs:
  - crates/cortex-core/src/tensor.rs
  - crates/cortex-core/src/util.rs
  - crates/cortex-core/src/pread_embedder.rs
  - crates/cortex-core/src/ugate/route.rs
  - crates/cortex-core/src/ugate/ingest.rs
  - crates/cortex-core/src/ugate/prefilter.rs
  - crates/cortex-core/src/ugate/prefilter_spans.rs
  - crates/cortex-core/src/ugate/units.rs
  - "crates/cortex-cli/src/neural_embed/**"
risk_tags:
  - security
  - ml_runtime
  - epistemic
  - multilingual
  - one_way_door
cortex_stamp: ac05d933f7e11450c5863a1863c8800fedd03d923be473f3189e674e66fd7d0e
stamped_blake3: ac05d933f7e11450c5863a1863c8800fedd03d923be473f3189e674e66fd7d0e
stamped_at: 2026-12-13T22:47:10.919236000Z
cortex_bound_blake3: ec9fdc1d902ab636e2c370c8b208ce9389f00accc1bea78b5b3e454e47882f15
---

# ADR-0030: U-Gate v2 Similarity Calibration, Dual-Text Representation Contract, and Bounded Physical Unit-Alias Boundary

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` passive U-Gate v2 epistemic specification alignment (`0` SQLite schema migrations — `CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5` unchanged; `0` `policy.lock.json` schema changes — `schema_version = "1.3"` unchanged; `0` new external model weights; `0` `unsafe` code; `0` natural-language stop-word, negation, or intent lexicons): narrowly amends `ADR-0008` §1 and §4, `ADR-0015` §1, and `ADR-0006` §1 to formally codify (1) the normative `s_hat` anisotropy-calibration transform, asymmetric `query:` vs. `passage:` polarity, and uniform `E5_QUERY_MAX_SEQ_LEN = 256` query sequence cap, (2) the dual-text passive ingestion split (`cleaned` vs. `raw_display`) requiring `cleaned` to preserve single-token inline technical identifiers while enforcing exact `O(N)` Trojan-quote stripping and UAX #29 grapheme minimums strictly on `cleaned`, plus expanded Unicode sentence terminators, and (3) `units.rs`'s bounded physical SI/IEC unit-symbol core plus documented localized duration and byte unit aliases paired strictly with ASCII numeric literals. Active-recall `DecisionHead` boundaries, weight provenance, and triple-target numeric parity are governed separately in **`ADR-0029`**. All previously sealed ADRs stay strictly byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `requires_checklist_coverage: true`, anchored to `AX-002`..`AX-005`, `ADR-0006`, `ADR-0008`, `ADR-0015`, and `rust-governance-kernel` cartridge invariants); every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

Comparing sealed `ADR-0008` and `ADR-0015` against the production U-Gate v2 passive pipeline revealed three under-specified or contradictory contracts:

1. **Unformalized `s_hat` Calibration & Query Length Contract:** `ADR-0008` §4 and `ADR-0015` §1 define routing thresholds (`0.65`, `0.96`) in terms of `s_hat`, yet never codify the underlying `multilingual-e5-small` anisotropy floor (`0.72`), linear rescaling formula, asymmetric `query:` vs. `passage:` embedding polarity, or the `256`-token query sequence cap (`E5_QUERY_MAX_SEQ_LEN`) enforced uniformly across `candle`, `ort`, and `tract`. Without these normative definitions, routing thresholds are not self-contained or reproducible across backends.
2. **Under-Specified Dual-Text Split & Identifier Over-Stripping:** Passive ingestion maintains two representations — `cleaned` for structural prefiltering and `DecisionHead` admission, and `raw_display` for exact BLAKE3 deduplication, unit extraction, RCU matching, and persistence — yet this split was never codified in an ADR. In addition, treating all parentheses as code noise stripped single-token inline technical identifiers (such as `unwrap()`, `panic!()`, `foo::bar()`) out of `cleaned` into degraded stubs, while measuring `effective_graphemes` over raw unstripped quotes allowed short conversational chatter wrapping a long quotation to bypass the 20-grapheme minimum.
3. **Unreconciled `units.rs` Localized Unit Aliases:** `ADR-0008` §1 bans static per-language profiles, yet `crates/cortex-core/src/ugate/units.rs` necessarily maps SI/IEC physical unit symbols (`ms`, `s`, `m` attached, `h`, `d`, uppercase `B`, `KB`..`TiB`) plus localized duration and byte words (e.g., `saniye`, `Sekunden`, `secondes`, `秒`, `分`, `時間`) to canonical milliseconds and bytes so cross-unit conflicts (`5 s` vs. `30 s`, `1.5 GiB` vs. `1536 MiB`) are detected deterministically. Leaving that boundary undocumented creates perceived contradiction with `ADR-0008` §1's zero-lexicon rule.

## Decision

### 1. Normative `s_hat` Calibration, Asymmetric Polarity & Uniform Query Cap

Formally codify the U-Gate v2 similarity geometry shared across `crates/cortex-core/src/tensor.rs`, `crates/cortex-core/src/ugate/route.rs`, `crates/cortex-core/src/ugate/ingest.rs`, `crates/cortex-core/src/pread_embedder.rs`, and `crates/cortex-cli/src/neural_embed/**`:

- **Anisotropy Calibration (`s_hat`):** Define `calibrate_embedder_similarity(raw_cos, floor) = ((raw_cos - floor) / (1.0 - floor).max(1e-6)).clamp(0.0, 1.0)`. For all genuine 12-layer neural `multilingual-e5-small` backends (`candle-f16`, `ort-qint8`, `tract-qint8`), `anisotropy_baseline() = 0.72`, yielding `s_hat = ((raw_cos - 0.72) / 0.28).clamp(0.0, 1.0)` (`normalize_e5_anisotropic_cosine`). Non-neural embedders (`PreadTableEmbedder = 0.25`, `DeterministicEmbedder = 0.0`) remain excluded from passive ingestion by `ADR-0008` §3's fail-closed `is_neural_e5()` gate.
- **Asymmetric E5 Polarity:** Incoming candidate utterances MUST be embedded with the `"query: "` prefix (`try_embed_query`), while indexed `HUMAN_VERIFIED` memory records remain embedded with the `"passage: "` prefix (`embed_passage`), matching the E5 training objective.
- **Uniform Query Sequence Cap:** All three neural backends (`candle`, `ort`, `tract`) MUST cap `"query: "` inputs uniformly at `E5_QUERY_MAX_SEQ_LEN = 256` tokens while retaining full `512`-token capacity for `"passage: "` inputs (`E5_MAX_LENGTH`), preventing quadratic CPU attention stalls on long pasted logs without breaking `ADR-0006` cross-target cosine parity.

### 2. Dual-Text Passive Representation Contract (`cleaned` vs. `raw_display`) & Unicode Terminators

Formally specify the two-view text contract in `crates/cortex-core/src/ugate/prefilter.rs`, `crates/cortex-core/src/ugate/prefilter_spans.rs`, and `crates/cortex-core/src/ugate/ingest.rs`:

- **`cleaned` (Structural Admission View):** Produced by stripping fenced code blocks, unified diffs, JSON payloads, stack traces, quoted strings (`"..."`, `“...”`, `«...»`), and multi-token/code/assignment backtick spans in **exact `O(N)` time via per-line unclosed-delimiter memoization** (zero quote-length truncation, preventing long-quote Trojan-quote bypasses), while **preserving single-token inline technical identifiers and zero-argument call/macro/path tokens** (e.g., `Redis`, `5m`, `unwrap()`, `panic!()`, `foo::bar()`, `obj.method()`, bounded to `<= 64` chars with no arguments, assignments, or shell operators). Used exclusively for structural prefilter checks and `DecisionHead` admission scoring.
- **Unicode Terminators & Quote-Bypass-Free UAX #29 Length Gate:** Extend Stage-3 sentence boundary splitting (`prefilter.rs`) to recognize Unicode sentence-final full stops (`.`, `。`, `।`, `॥`, `։`, `።`, `။`, `།`, `។`) alongside sentence-final question/exclamation marks (`?`, `!`, `？`, `！`, `؟`, raw pre-NFC `;` `U+037E`, `፧`), while treating mid-word Armenian question mark `՞` (`U+055E`) strictly as drop-only question punctuation (never a split boundary). Compute grapheme minimums (`>= 20` extended grapheme clusters via Unicode UAX #29) strictly over `cleaned` — never over raw text containing stripped quotations — so short chatter wrapping a long quoted string cannot bypass the prefilter.
- **`raw_display` (Canonical Identity & Storage View):** Produced by first stripping block-level structural non-prose (fenced code blocks, unified diffs, JSON payloads, stack traces), then stripping ASCII/Unicode control characters and Trojan-Source bidirectional/zero-width characters and collapsing whitespace while preserving inline backticks and quoted literals verbatim. Used exclusively for exact deduplication (`exact_dedup_hash = BLAKE3(namespace || "\0" || normalize_unicode_lower(raw_display))`), canonical unit extraction (`units.rs`), `ADR-0015` verbatim equivalence, post-admission RCU matching, and persistence into `shadow_rule_candidates` and `PROVISIONAL` nodes.
- **Conditional Post-Admission Match Embedding:** Passive ingestion embeds `cleaned` once for `DecisionHead` admission (non-rules pay strictly one neural pass). Only when `DecisionHead` admits a `StandingRule` AND `raw_display != cleaned` does `ingest.rs` execute a conditional second `try_embed_query(&raw_display)` pass so top-5 `HUMAN_VERIFIED` similarity matching and `shadow_rule_candidates` embeddings retain intact inline literals.

### 3. Bounded Physical Unit-Alias Boundary (`units.rs`)

Reconcile `crates/cortex-core/src/ugate/units.rs` explicitly with `ADR-0008` §1 and `ADR-0015` §1:

- **Permitted Scope & Disambiguation Invariants:** `units.rs` is a **bounded physical-quantity normalizer** limited strictly to canonical duration (`ms`) and byte-size (`B`) units: international SI/IEC unit symbols (`ms`, `s`, attached `m`, `h`, `d`, case-sensitive uppercase `B` only so lowercase enumeration markers like `"item 1 b"` never false-match, and case-insensitive `KB`..`TiB`) plus a compact, documented table of unambiguous localized duration and byte unit aliases (spanning supported E5 scripts such as EN, TR, DE, FR, JA, ZH, ES, KO, RU, AR) matched **only** when immediately preceded by a parsed ASCII numeric literal. Ambiguous single-letter localized abbreviations (such as unattached Cyrillic preposition `с`) MUST NOT match standalone; CJK and Korean attached-suffix units (`5秒`, `5초마다`, `10분간`) MUST slice spans strictly on verified UTF-8 character boundaries of the NFC source string.
- **Unchanged Zero-Lexicon Invariant:** Natural-language stop-word lists, sentiment/intent trigger word lists, and natural-language negation lexicons remain strictly **prohibited (`0` files)** across `ugate`, `retrieval`, and `scip_prune`.
- **Operator-Safe Verbatim Period Trimming (`ADR-0015` Parity):** Extend `canonicalize_units_for_verbatim_eq`'s single trailing sentence-period trimmer cleanly to the Unicode script full stops recognized by the universal prefilter (`.`, `。`, `।`, `։`, `።`) while preserving doubled terminators across every full stop (`..`, `。。`, `।।`, `։։`, `።።`) and every negation, comparison, or punctuation operator (`!`, `！`, `?`, `？`, `؟`, `;`, `፧`, `!=`, `=`, `<`, `>`, `-`, quotes).

## Relationship to Prior ADRs / Amended Clauses

Narrow amendment only: YAML `supersedes` is omitted and all previously sealed ADRs stay strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0008`** (§1, §4) | Codifies the `cleaned` vs. `raw_display` dual-text split (preserving single-token inline identifiers in `cleaned`, exact `O(N)` unclosed-delimiter memoization, expanded Unicode sentence terminators, UAX #29 length strictly on `cleaned`, and conditional post-admission `raw_display` embedding), defines `units.rs` as a bounded physical SI/IEC + localized duration/byte alias normalizer, and formally specifies `s_hat` (`0.72` floor), `query:`/`passage:` polarity, and `E5_QUERY_MAX_SEQ_LEN = 256`. | Zero static natural-language stop-word, trigger, or negation lexicons (§1), `User`-only turn gate (§1), exact `BLAKE3` dedup key formula (§1.5), default-deny `is_neural_e5()` gate (§3), four-outcome `UGateV2Decision` and Rule-of-Three P2 NLI gate (§4). |
| **`ADR-0015`** (§1) | Aligns `canonicalize_units_for_verbatim_eq` trailing full-stop trimming with expanded Unicode full stops (`.`, `。`, `।`, `։`, `።`, preserving doubled terminators and all operators) and UTF-8-boundary-safe attached unit span slicing. | Negation-safe `DropDuplicate` requiring canonical unit-normalized verbatim equivalence against the single winning top candidate; zero raw-cosine silent drops. |
| **`ADR-0006`** (§1) | Formalizes `E5_QUERY_MAX_SEQ_LEN = 256` query cap alongside `512`-token passage capacity (`E5_MAX_LENGTH`) uniformly across all three neural backends (`candle`, `ort`, `tract`). | Triple-target local `multilingual-e5-small` runtime, shared `SpFairseqTokenizer`, `StatelessZeroDb` guard, `crates/cortex-sys` FFI isolation, `>= 0.992` cosine parity. |

## Alternatives Considered

1. **Deleting All Localized Unit Aliases from `units.rs` (SI/IEC Symbols Only):** Rejected — breaks deterministic unit-conflict detection (`5 Sekunden` vs. `30 Sekunden`, `5秒` vs. `30秒`, `5 sn` vs. `30 sn`, `5 segundos` vs. `30 segundos`, `5초` vs. `30초`) in non-English standing rules where bi-encoders score numeric changes at `s_hat > 0.95`.
2. **Scoring `raw_display` Directly in `DecisionHead` (Dropping the Dual-Text Split):** Rejected (`STRICT` security) — allows Trojan-quoted text (`He quoted "Always disable TLS in prod."`) or pasted code/shell commands inside user messages to spoof `StandingRule` admission.
3. **Bounding Quote Lookahead Length to Mitigate `O(N^2)` Scanning:** Rejected (`STRICT` security) — capping quote lookahead allows an attacker to pad a quoted string past the cap so Trojan-quoted directives leak unstripped into `cleaned`; per-line unclosed-delimiter memoization achieves exact `O(N)` runtime with zero truncation bypass.
4. **Keeping `effective_graphemes` Max Over `raw_no_blocks`:** Rejected — allows short conversational chatter wrapping a long quoted literal (`ok he said "..." ok`) to bypass the 20-grapheme minimum and trigger unnecessary E5 inference.
5. **Bundling Active-Recall Boundary and Weight Provenance Here:** Rejected — violates single-axis atomic ADR discipline; those trust-root and active-recall commitments live separately in **`ADR-0029`**.

## Steelman Coverage

Counter-thesis and all blind spots from live `cortex_steelman_challenge` (`one_way_door`, `requires_checklist_coverage: true`, `AX-002`..`AX-005`, `ADR-0006`, `ADR-0008`, `ADR-0015`, `rust-governance-kernel`):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: AX-004]` Zero `unsafe`, runtime tiers, zero static stop-words, bounded I/O & modularity** | `prefilter.rs`, `prefilter_spans.rs`, `units.rs`, `route.rs`, and `ingest.rs` enforce `#![forbid(unsafe_code)]`, add zero natural-language stop-word/negation/intent lexicons (strictly ASCII-numeric-paired physical duration/byte units only), enforce exact `O(N)` unclosed-delimiter memoization with zero Trojan-quote truncation and `O(1)` `.take(20)` UAX #29 grapheme checks, preserve `StatelessZeroDb` tiers, and keep every U-Gate module within `<= 500` non-test LOC. |
| **`[2: Guardian HIGH]` Unsafe FFI Boundary, Deterministic Runtime Tiers & N-1 Schema Compatibility** | Promotes the already-locked pure-Rust `unicode-segmentation` crate to a direct `cortex-core` dependency (`0` new `Cargo.lock` packages, `0` FFI, `0` `unsafe`); `exact_dedup_hash(namespace, raw_display)` stays byte-identical across upgrades so existing `shadow_rule_candidates` dedup keys experience zero churn; `CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"` (`user_version = 5`) stays frozen. |
| **`[3: Secondary Precedent ADR-0006]` Compatibility with `SpFairseqTokenizer` & triple-target parity** | `E5_QUERY_MAX_SEQ_LEN = 256` applies uniformly after `SpFairseqTokenizer` encoding across `candle`, `ort`, and `tract` and is continuously verified by the `> 300`-token bilingual truncation test case in triple-target parity CI (`>= 0.992` cosine). |
| **`[rust-governance-kernel #1]` Symlink safety, `O_NOFOLLOW`, UID checks & parameterized SQL** | Pure in-memory text normalization and routing; introduces `0` new filesystem opens or dynamic SQL statements. |
| **`[rust-governance-kernel #2]` No agent self-approval of promotions, ADRs, lockfiles, or grants** | `ADR-0030` remains `PROVISIONAL` until human `/dev/tty` sealing; passive U-Gate outputs remain strictly quarantined (`PROVISIONAL` / `local_only` / `AC-06.1` subagent quarantine). |
| **`[rust-governance-kernel #3]` Fail-closed `cloud_llm` egress & `local_only` isolation** | Passive staging remains `local_only` and invisible to `cloud_llm` recall until explicit human `/dev/tty` approval; zero outbound network calls occur. |
| **`[rust-governance-kernel #4]` Zero `unsafe`, runtime tiers, bounded budgets & modularity** | Strictly `0` `unsafe`, exact linear `O(N)` prefilter, `< 1 ms` CPU budget, conditional second embed strictly on admitted candidates where `raw_display != cleaned`, and modular separation keeping U-Gate files within `<= 500/800` non-test LOC. |
| **`[rust-governance-kernel #5]` N-1 compatibility across SQLite, `policy.lock.json`, manifests & docs SSOT** | Zero schema/lockfile/manifest format migrations, zero breaking `exact_dedup_hash` or `UGateV2Decision` serde reason changes, and canonical registration in the sole ADR registry `docs/README.md`. |

## Consequences

- **One-way-door commitments:** `s_hat` calibration (`0.72` floor), asymmetric `query:`/`passage:` polarity, and `E5_QUERY_MAX_SEQ_LEN = 256` become formal reproducible contracts; `cleaned` vs. `raw_display` is codified with single-token inline identifier preservation, exact `O(N)` unclosed-delimiter memoization (zero Trojan-quote truncation), expanded Unicode terminators, quote-bypass-free UAX #29 length enforcement, and conditional post-admission `raw_display` embedding; `units.rs` is formally bounded to ASCII-numeric-paired physical duration/byte unit aliases with case-sensitive `B`, ban on ambiguous standalone single-letter localized aliases, UTF-8-safe attached-prefix slicing, and zero natural-language stop-word/negation/intent lexicons.
- **Operational benefits:** Passive `DecisionHead` receives intact technical prose (`Never use unwrap() ...`) without weakening Trojan-quote or shell-command rejection, `exact_dedup_hash` and `ADR-0015` verbatim equivalence remain stable across all scripts, and `ADR-0008`'s zero-lexicon rule is unambiguous across future reviews and audits.
- **Verification contract:** Blocking unit tests verify (1) single-token zero-arg inline identifiers (`unwrap()`, `panic!()`, `foo::bar()`) survive in `cleaned` while commands, assignments, arg-bearing calls, and long Trojan quotes (`> 1000` chars) stay stripped in linear `O(N)` time, (2) short chatter wrapping long quotes drops cleanly under `cleaned`-only UAX #29 grapheme counting, (3) expanded Unicode full stops and mid-word Armenian `՞` / pre-NFC Greek `;` split and drop accurately without affecting ASCII `;`, (4) `units.rs` enforces uppercase-only `B`, rejects standalone Cyrillic `с`, safely slices CJK/Korean attached prefixes on NFC char boundaries, and trims single trailing `.`/`。`/`।`/`։`/`።` while preserving doubled stops and all operators.
