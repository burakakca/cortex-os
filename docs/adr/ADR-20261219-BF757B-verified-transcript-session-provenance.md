---
uid: ADR-20261219-BF757B
title: "Verified-transcript corroboration session provenance, unverified insert-only adoption, and two-slot distinctness"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-19
review_horizon_days: 180
path_globs:
  - crates/cortex-core/src/lib.rs
  - crates/cortex-core/src/db.rs
  - crates/cortex-core/src/grants/mod.rs
  - crates/cortex-core/src/ugate/mod.rs
  - crates/cortex-core/src/ugate/ingest.rs
  - crates/cortex-core/src/ugate/ingest_gemini.rs
  - "crates/cortex-core/src/db/shadow_ops*"
  - "crates/cortex-core/src/db/shadow_ops/**"
  - crates/cortex-cli/src/harnesses/agy_transcript.rs
  - crates/cortex-cli/src/harnesses/transcript_sync.rs
  - crates/cortex-cli/src/harnesses/transcript_parsers.rs
  - crates/cortex-cli/src/serve/ingest_worker.rs
  - crates/cortex-cli/src/commands/hooks_payload.rs
  - crates/cortex-cli/src/commands/memory.rs
  - crates/cortex-cli/src/commands/outbox_cmd.rs
  - "crates/cortex-cli/src/eval_ugate_v2/**"
risk_tags:
  - security
  - epistemic
  - governance
  - transcripts
  - one_way_door
cortex_stamp: 98d17a68df2df5e5d66faa784cafab50168b67046cf2aecf6dec3cb9ab94d212
stamped_blake3: 98d17a68df2df5e5d66faa784cafab50168b67046cf2aecf6dec3cb9ab94d212
stamped_at: 2026-12-20T10:13:51.256466000Z
cortex_bound_blake3: b438974b65bf49df83293086c26c891f53b0e83f864d56c4749942279201df66
---

# ADR-20261219-BF757B: Verified-Transcript Corroboration Session Provenance, Unverified Insert-Only Adoption, and Two-Slot Distinctness

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (epistemic_status, stamped_blake3, cortex_sig / cortex_sigs).
- **Scope boundary:** Single-axis `one_way_door` passive corroboration session-provenance and distinct-session counting contract (`0` SQLite DDL migrations — `CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5` frozen; `0` IPC wire-protocol breaking changes; `0` `policy.lock.json` or `managed.lock.json` schema changes; `0` `unsafe` code): narrowly amends `ADR-0009` §2 and extends `ADR-0016` §1–§3 so cross-session corroboration in `shadow_rule_candidates` trusts strictly verified, workspace/conversation-bound transcript sessions across active harnesses (`Antigravity`, `Claude Code`, `Cursor`, `OpenCode`, `Pi`) keyed by case-canonical path digests and enforces two-slot `{first_session_id, last_session_id}` distinctness. Deprecated Legacy Gemini CLI paths (distinct from Google Antigravity under `~/.gemini/antigravity*`) are left unmodified pending separate full removal and fail closed to unverified insert-only provenance (`IngestOrigin::CliText`) so they can never mint verified corroboration sessions. Corroboration similarity threshold, match classification, live-promotion semantics, and immutable pending evidence are governed separately in **`ADR-20261219-DF5688`**; atomic HITL archive-on-reject and 30-day rejection cooldown governance are governed separately in **`ADR-20261219-FAACBC`**. All previously sealed ADRs in `docs/adr/` stay strictly byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `suggested_adr_uid: ADR-20261219-BF757B`, `requires_checklist_coverage: true`, `active_pack_ids: ["rust-governance-kernel"]`, `relevant_axioms: [AX-001 (0.99), AX-005 (0.94)]`, matched verified records `ADR-0016` and `ADR-0005`, and SCIP 1-hop callers in `crates/cortex-cli/src/commands/outbox_cmd.rs` referencing `ugate/mod.rs`). Every counter-thesis and all 10/10 blind spots are answered in [Steelman Coverage](#steelman-coverage).

## Context

Auditing Tier-2 `shadow_rule_candidates` session accounting (`ADR-0009` §2) across all passive ingestion entry points revealed three session-integrity defects:

1. **Caller-Asserted Session Spoofing & Fallback Collapse:** `ingest_ugate_sentence` accepts an untrusted `session_id: &str` with a single-variant `IngestOrigin::AutoIngestHook`. Invoking `cortex ingest-hook --text "..." --conversation-id s1` followed by `--conversation-id s2` allows any caller to forge cross-session corroboration without an authentic harness transcript, while fallback strings (`default-session`, `cli-ingest-text`, `cli-ingest-session`, `gemini-session`) collide across unrelated sessions and multiple drifted sentinel validators disagree on sentinel sets.
2. **Case-Variation, Multi-File, and Deprecated-Path Transcript Key Splitting:** Hashing raw caller-supplied path casing on case-insensitive filesystems (macOS APFS / Windows), hashing individual log/part filenames inside multi-file session directories (Antigravity `logs/*.jsonl`, Cursor `agent-transcripts/<session>/**`, OpenCode sharded `storage/**`), or granting verified corroboration provenance to deprecated Legacy Gemini CLI paths lets one conversation mint multiple distinct session keys or cross workspace boundaries.
3. **Ping-Pong `hit_count` Inflation:** `upsert_or_corroborate_shadow_candidate` compares the incoming `session_id` solely against `last_session_id` (leaving `first_session_id` unread), so two sessions alternating `A -> B -> A -> B -> A` inflate `hit_count` to `5` despite only two distinct sessions ever occurring — distorting review evidence and undermining distinct-session invariants.

## Decision

### 1. Typed `IngestOrigin` Session Provenance, Case-Safe Canonical `transcript_key` Helper & Active-Harness BOLA (`ugate/mod.rs`, `harnesses/transcript_sync.rs`, `harnesses/agy_transcript.rs`, `serve/ingest_worker.rs`, `commands/memory.rs`)

Replace single-variant `IngestOrigin::AutoIngestHook` with explicit provenance variants carrying verified session identity in memory (`Clone`, no wire-format break):

- **`IngestOrigin::VerifiedTranscript { transcript_key: String }`:** Constructed **exclusively** for active first-class verified harnesses (`Antigravity`, `Claude Code`, `Cursor`, `OpenCode`, `Pi`) after `O_NOFOLLOW | O_NONBLOCK`, ancestor-symlink, regular-file `fstat`/EUID, and harness `$HOME` + workspace/conversation BOLA verification (`ADR-0016` §1–§3), using one **shared `cortex-core` canonical key helper** across `serve/ingest_worker.rs` and `commands/memory.rs`:
  - **TOCTOU-Safe, Platform-Canonical Path Normalization (Anti-APFS/NTFS Case Forgery):** Derive the canonical path strictly from the verified opened descriptor/confined path without introducing a second TOCTOU open, normalizing platform root symlinks (such as macOS `/var` <-> `/private/var` and `/tmp` <-> `/private/tmp`), applying Unicode NFC normalization, and applying Unicode case-folding (`.to_lowercase()` after NFC on case-insensitive macOS APFS / Windows NTFS filesystems) **before** computing a domain-separated truncated `BLAKE3` digest. Varying caller-supplied ASCII or Unicode path casing (`abc.jsonl` vs. `Abc.jsonl`, `Café.jsonl` vs. `café.jsonl` on macOS APFS) MUST always yield the identical `transcript_key`, and raw `$HOME` paths or caller-supplied `conversation_id` strings are never persisted in `shadow_rule_candidates`.
  - **Multi-File Single-Conversation Canonicalization (`ADR-0016` §2):** Collapse multi-file transcript layouts belonging to one conversation to a single conversation-scoped canonical target before hashing:
    - **Antigravity (distinct from Legacy Gemini CLI):** Always collapse any verified path under `<home>/.gemini/{antigravity,antigravity-cli,antigravity-ide,antigravity-acp}/brain/<convId>/.system_generated/logs/*.jsonl` to its canonical `brain/<convId>` conversation directory (case-folded on case-insensitive filesystems) across both `HarnessId::Antigravity` and `LegacyAgy` entry points so log-file rotation within one conversation can never forge a second session.
    - **Cursor:** Collapse nested multi-file paths under `<home>/.cursor/projects/<project_slug>/agent-transcripts/<session_dir>/**` to the canonical `<session_dir>` conversation directory (while retaining canonical file path for flat top-level session files) so rotated/subagent transcript files inside one session cannot split keys.
    - **OpenCode:** Canonicalize `storage/session/(<project_id>/)?<session_id>.{json,jsonl}` and `storage/message/<session_id>/**` under `<home>/.local/share/opencode/storage/` to `<session_id>` (scoped to the canonical storage root). For `storage/part/<msg_id>/<part_id>.json` (or any other `storage/**` layout whose path segments lack `<session_id>`), either derive the canonical session key strictly from a verified non-sentinel embedded `sessionID` read from the already-opened JSON document or fail closed to unverified insert-only `IngestOrigin::CliText` — never hashing per-message `<msg_id>` or part shard filenames.
  - **Deprecated Legacy Gemini CLI Fail-Closed Isolation (Zero Legacy-Gemini Rework):** Deprecated Legacy Gemini CLI paths (`HarnessId::GeminiLegacy`, `LegacyGemini`, and `ugate/ingest_gemini.rs` — strictly distinct from Google Antigravity under `~/.gemini/antigravity*`) are scheduled for separate full removal and MUST NEVER mint `IngestOrigin::VerifiedTranscript`; they fail closed to unverified insert-only `IngestOrigin::CliText` (mechanically updating the `IngestOrigin` enum variant without modifying `gemini_transcript.rs` or `harnesses/gemini_legacy.rs`). Additionally, in `serve/ingest_worker.rs` and `commands/memory.rs`, reject Antigravity-surface paths (`antigravity`, `antigravity-cli`, `antigravity-ide`, `antigravity-acp`) before attempting the `LegacyGemini` fallback so a foreign Antigravity path rejected by `open_verified_antigravity_transcript_for_conversation_with_path` cannot fall through even to `CliText` `EscalateConflict` while Legacy Gemini awaits removal.
- **`IngestOrigin::CliText`:** Constructed by `cortex ingest-hook --text` (`commands/memory.rs`), deprecated Legacy Gemini CLI paths (`HarnessId::GeminiLegacy` / `ingest_gemini.rs`), and any unconfined or non-BOLA-verified fallback path.
- **`IngestOrigin::Eval`:** Reserved strictly for offline/neural benchmark runners (`eval_ugate_v2`) and unit/integration tests; treats a valid non-empty, non-sentinel caller `session_id` as a verified synthetic session key for reproducible evaluation, and is NEVER constructed on production CLI or daemon ingest paths.

### 2. Explicit Origin Precedence, Single SSOT Sentinel Classifier, Unverified Insert-Only Rule & `Exact`/`Verbatim`-Only Adoption (`grants/mod.rs`, `db/shadow_ops.rs`, `ugate/ingest.rs`)

- **Strict Provenance Precedence (No Caller `session_id` Override of Verified Transcripts):** Resolve the effective session key strictly from `IngestOrigin` first:
  1. `IngestOrigin::VerifiedTranscript { transcript_key }` ALWAYS uses `transcript_key` as a verified session key and **ignores** the caller `session_id` parameter (so CLI invocations such as `cortex ingest-hook --transcript <path>` without `--conversation-id` are never misclassified as unverified by a fallback `conversation_id`).
  2. `IngestOrigin::CliText` ALWAYS resolves to the shared unverified sentinel `"unverified:cli-text"` and **ignores** caller-supplied `session_id`.
  3. `IngestOrigin::Eval` uses `session_id` as verified iff it passes the shared SSOT non-sentinel validator; otherwise degrades to unverified `"unverified:cli-text"`.
- **Single `cortex-core` SSOT Unverified/Sentinel Classifier:** Consolidate harness session-ID sentinel checks across `crates/cortex-core/src/grants/mod.rs`, `crates/cortex-cli/src/harnesses/transcript_sync.rs`, `crates/cortex-cli/src/commands/hooks_payload.rs`, and `crates/cortex-core/src/db/shadow_ops` onto one `cortex-core` classifier recognizing empty/control/wildcard strings, `unverified:*`, `*-default-session`, and legacy/placeholder fallback identifiers (including `default`, `default-session`, `cli-ingest-text`, `cli-ingest-session`, `gemini-session`, `none`, `null`, `undefined`, `unknown`, ASCII case-insensitive) as unverified — including when inspecting pre-upgrade SQLite rows.
- **Insert-Only Guarantee & `Variant` Alignment (`ADR-20261219-DF5688` §1):**
  - Unverified origins **may insert** a novel shadow candidate tagged with `"unverified:cli-text"` (`first_session_id = "unverified:cli-text"`, `last_session_id = "unverified:cli-text"`, `hit_count = 1`), sharing the per-session uncorroborated quota (`SHADOW_MAX_UNCORROBORATED_PER_SESSION = 32`), but **never increment `hit_count`, never count as a distinct session, and never trigger promotion**.
  - When an unverified incoming utterance matches an existing active row on **`Exact` or `Verbatim`**, return `ShadowUpsertOutcome::DuplicateSameSession` (a non-incrementing suppression not counted as `accepted_count` by `ingest_worker.rs` or `memory.rs`).
  - When an unverified incoming utterance matches an existing active row as a non-verbatim **`Variant`**, per `ADR-20261219-DF5688` §1's zero-loss invariant, never silently absorb or increment the existing row; insert the incoming text as its own independent unverified row (`first = "unverified:cli-text", last = "unverified:cli-text", hit_count = 1`, bounded by the shared unverified quota).
- **`Exact`/`Verbatim`-Only First-Verified Adoption (Zero Variant Loss & Zero Shadowing):** Per `ADR-20261219-DF5688` §1 candidate-selection precedence, unverified rows are ranked below verified unpromoted rows for `Verbatim` matching and are **excluded** from `Variant` selection so an unverified seed can never shadow a verified sibling row. When a row whose `first_session_id` is classified as unverified (including pre-upgrade legacy fallback rows) is matched by its **first** `VerifiedTranscript { transcript_key: A }` utterance:
  - If the match is **`Exact` or `Verbatim`**: adopt `first_session_id = A` and `last_session_id = A` while **explicitly setting `hit_count = 1`** (clamping any pre-upgrade unverified row with `hit_count >= 2` and updating `updated_at` and `expires_at`), guaranteeing that **two strictly distinct verified transcript sessions (`A`, `B`)** are always required to promote even after a `CliText` or pre-upgrade unverified seed.
  - If the match is a non-verbatim **`Variant`**: MUST NOT adopt the unverified row; instead insert session `A`'s utterance as its own independent verified row (`first = A, last = A, hit_count = 1`).

### 3. Two-Slot Distinct-Session Enforcement & Non-Live-Aware `shadow_dup` Without DDL (`db/shadow_ops.rs`, `ugate/ingest.rs`)

- **Distinct-Session Corroboration Predicate:** Corroborate an existing verified unpromoted row ONLY when the incoming verified `session` satisfies **`session ∉ {first_session_id, last_session_id}`** (never altering `first_session_id` after initial verified assignment, and updating `last_session_id = session`).
- **Pre-Embed `shadow_dup` Alignment With Non-Live Recycling (`ugate/ingest.rs`):** Compute the effective session provenance from `IngestOrigin` before the pre-embed `shadow_dup` lookup, and short-circuit `DropDuplicate` ONLY when:
  1. `promoted_mutation_id` is **live** per the shared live-promotion predicate (`ADR-20261219-DF5688` §1); **OR**
  2. `promoted_mutation_id IS NULL` **AND** (`eff_sess` is unverified OR `eff_sess == first_session_id || eff_sess == last_session_id`).
  Non-live/terminal promoted rows (`REJECTED`, `EXPIRED`, `APPROVED -> DEPRECATED`, stale-`rev_seq` `PENDING`, or absent target) MUST **never** short-circuit `shadow_dup`, ensuring `db/shadow_ops.rs` recycles them atomically into fresh `hit_count = 1` rows (`ADR-20261219-FAACBC` §3) even when revisited by original sessions `A` or `B`.
- **Zero-DDL Distinctness Invariant:** Starting from verified `(first = A, last = A, hit_count = 1)`:
  - Hit `2` requires `B ∉ {A, A}` (`B != A`) -> `(A, B, 2)` (`2` strictly distinct verified sessions).
  - Hit `3` (e.g., if a verbatim repeat occurred during a rejection cooldown before re-proposing, or for accurate multi-session review telemetry) requires `C ∉ {A, B}` (`C != A && C != B`) -> `(A, C, 3)` (`3` strictly distinct verified sessions).
  Thus two-session promotion and three-session distinctness both hold mathematically with zero SQLite DDL changes, eliminating `A -> B -> A -> B` `hit_count` inflation.

## Relationship to Prior ADRs / Amended Clauses

Narrow amendment only: YAML `supersedes` is omitted and all previously sealed ADRs stay strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0009`** (§2) | Replaces caller-asserted `session_id` and `session_id != last_session_id` checks in `shadow_rule_candidates` with typed `IngestOrigin` verified-transcript session keys, unified SSOT sentinel classification, unverified insert-only + `Exact`/`Verbatim`-only adoption, and `{first_session_id, last_session_id}` two-slot distinctness. | Frozen SQLite Schema v5 (`3.5.0-FINAL`, `user_version = 5`), `256` rows/ns cap, `14`-day TTL, `AC-06.1` subagent quarantine, `pending_hitl_mutations` sole HITL SSOT (§4.2), atomic `SUPERSEDES` (§3.3). |
| **`ADR-0016`** (§1–§3) | Uses the shared verified, `O_NOFOLLOW` BOLA-confined, platform-case-canonicalized path hash (collapsing multi-file Antigravity/Cursor/OpenCode single-session layouts) as `IngestOrigin::VerifiedTranscript { transcript_key }` for active harnesses (`Antigravity`, `Claude Code`, `Cursor`, `OpenCode`, `Pi`), while downgrading deprecated Legacy Gemini CLI paths to unverified insert-only `CliText` pending separate full removal. | Verified `Stop`-hook transcript sync, zero cross-harness opener waterfalls on omitted `harness`, `O(1)` streaming JSONL watermarks, non-neural fail-closed zero-write short-circuit. |
| **`ADR-0005`** (§1, §4) | Preserves workspace-scoped namespace isolation (§1) and per-harness `$HOME` `O_NOFOLLOW` symlink containment (§4) before minting verified session provenance (failing closed to unverified insert-only on deprecated or unconfined paths). | SQLite Migration v4/v5 namespace isolation (§1), `ApprovalAttestation` enforcement (§2), layered OS peer ancestry (§3), per-harness internal path boundaries (§4). |

## Alternatives Considered

1. **Trusting Caller-Supplied `--conversation-id` With Validation Regex Only:** Rejected (`AX-001`) — a well-formed synthetic UUID passed to `cortex ingest-hook --text --conversation-id <uuid>` still allows trivial single-command cross-session spoofing without any verified harness transcript.
2. **Hashing Unfolded Caller Path Casing (`canon_home.join(&rel)` Without Case-Folding):** Rejected (`AX-001`) — on case-insensitive macOS APFS / Windows filesystems, varying ASCII casing (`abc.jsonl` vs. `Abc.jsonl`) with different `conversation_id`s reads the same transcript file from offset `0` and mints distinct `transcript_key`s, defeating multi-session corroboration.
3. **Investing New BOLA Engineering Into Deprecated Legacy Gemini CLI (`gemini_transcript.rs`):** Rejected (`AX-005`) — Legacy Gemini CLI (distinct from Google Antigravity under `~/.gemini/antigravity*`) is slated for full removal in a dedicated cleanup; failing it closed to unverified insert-only `CliText` closes every corroboration bypass immediately with zero churn to deprecated Legacy Gemini code and zero coupling when it is removed.
4. **Blocking `cortex ingest-hook --text` From Inserting Shadow Candidates Altogether:** Rejected — legitimate human manual seeding via `--text` remains useful when harmlessly quarantined at `hit_count = 1` (capped at `32` via shared sentinel) and unable to count as a verified session or promote without two subsequent distinct verified transcript sessions.
5. **Adding a `sessions_json` Column via SQLite Schema v6 Migration:** Rejected (`AX-005`) — unnecessary schema migration; the existing `(first_session_id, last_session_id)` two-slot columns already guarantee exact distinctness up to `3` distinct sessions with zero DDL changes.
6. **Bundling Corroboration Threshold Calibration or Archive-on-Reject Here:** Rejected — violates single-axis atomic ADR discipline; those axes live separately in **`ADR-20261219-DF5688`** and **`ADR-20261219-FAACBC`**.

## Steelman Coverage

Counter-thesis (`AX-001`, `ADR-0016`, `ADR-0005`) and all 10/10 live blind spots (`cortex_steelman_challenge`, `one_way_door`, `rust-governance-kernel` active, plus 2 SCIP 1-hop callers):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` `AX-001`, `ADR-0016`, `ADR-0005`** | Deriving `transcript_key` strictly via one shared `cortex-core` helper after `O_NOFOLLOW \| O_NONBLOCK` + ancestor-symlink + workspace/conversation BOLA verification across active harnesses (`Antigravity`, `Claude Code`, `Cursor`, `OpenCode`, `Pi`, with platform case-folding and multi-file session collapsing) directly reinforces `AX-001`, `ADR-0005` §4, and `ADR-0016`; deprecated Legacy Gemini CLI and unconfined paths fail closed to unverified insert-only `CliText`, and zero cross-harness opener waterfalls are introduced. |
| **`[1: Axiom Tension (AX-001)]` Fail-closed `O_NOFOLLOW` / BOLA confinement** | `VerifiedTranscript { transcript_key }` is minted only from already-opened verified active-harness handles (`Antigravity`, `Claude Code`, `Cursor`, `OpenCode`, `Pi`) without a second TOCTOU open, and applies Unicode NFC + platform case-folding before hashing so APFS case variation cannot forge sessions; any symlink, EUID mismatch, or out-of-root/out-of-workspace path aborts fail-closed before ingestion. |
| **`[2: Secondary Axiom (AX-005)]` Zero SQLite DDL & N-1 compatibility** | Zero SQLite DDL (`CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5` frozen); two-slot distinctness reuses existing `first_session_id` and `last_session_id` columns; legacy fallback strings in pre-upgrade rows are recognized by the single SSOT sentinel classifier; deprecated Legacy Gemini code stays untouched pending separate removal. |
| **`[3: Secondary Precedent (ADR-0016)]` Zero cross-harness opener waterfalls** | When `harness` is omitted by an N-1 legacy IPC client, `open_verified_server_transcript` remains strictly restricted to pre-existing openers (`ADR-0016` §1) while `LegacyGemini` never mints `VerifiedTranscript`; `transcript_key` hashing consumes only the canonical path/directory returned by the already-selected active harness opener and never widens `$HOME` search roots. |
| **`[rust-governance-kernel #1]` Symlink/O_NOFOLLOW/fstat & parameterized SQL** | Every active transcript opener enforces `O_NOFOLLOW \| O_NONBLOCK`, ancestor-symlink rejection, and `fstat` regular-file + EUID checks before returning the canonical path; every SQL lookup in `shadow_ops` and `ugate/ingest.rs` remains 100% parameterized. |
| **`[rust-governance-kernel #2]` No agent/subagent self-approval** | Removing `CliText` corroboration authority, closing APFS case-variation key-splitting, and denying verified provenance to deprecated `LegacyGemini` paths closes agent corroboration spoofing vectors; `AC-06.1` subagent quarantine remains enforced ahead of session checks, and promoted rows stay `PROVISIONAL` + `local_only`. |
| **`[rust-governance-kernel #3]` `cloud_llm` default & zero `local_only` leak** | `transcript_key` stores strictly a truncated one-way `BLAKE3` digest — never raw `$HOME` transcript file paths — preventing local filesystem path leakage in SQLite, review evidence, or telemetry. |
| **`[rust-governance-kernel #4]` Zero `unsafe`, `CommandInitPolicy`, bounded I/O, modularity** | All touched files retain `#![forbid(unsafe_code)]`; hashing canonical path bytes is `O(path_len)` with zero extra disk I/O; `StatelessZeroDb` commands are unaffected; and `serve/ingest_worker.rs`, `commands/memory.rs`, and `db/shadow_ops/**` stay within `check-modularity` non-test LOC ceilings. |
| **`[rust-governance-kernel #5]` N-1 compatibility across SQLite, policy & manifests** | Existing v5 SQLite databases need zero migration; pre-upgrade legacy fallback rows are recognized by the SSOT sentinel classifier; pre-upgrade Stop-hook rows storing raw `conversation_id` transition cleanly within the `<= 14`-day TTL window; `policy.lock.json` v1.1/v1.2/v1.3, `managed.lock.json`, and archived template hashes are untouched. |
| **`[SCIP 1-hop caller #1]` `h19_outbox_resolve_stages_promotes_with_hitl_and_enforces_attestation_governance` (`outbox_cmd.rs`)** | Unit test calling `ingest_ugate_sentence` via `ugate::IngestOrigin` updates cleanly from `IngestOrigin::AutoIngestHook` to `IngestOrigin::Eval` with identical test semantics and zero production `outbox_cmd` behavioral regression. |
| **`[SCIP 1-hop caller #2]` `h19_tests` (`outbox_cmd.rs`)** | Test module import `use cortex_core::IngestOrigin` remains valid at the exact crate root re-export path (non-`Copy` enum passed by value/clone). |

## Consequences

- **One-way-door commitments:** Passive shadow corroboration exclusively trusts `IngestOrigin::VerifiedTranscript { transcript_key }` derived via one shared `cortex-core` helper from `O_NOFOLLOW` + `$HOME`/workspace/conversation BOLA-confined transcript paths across active harnesses (`Antigravity` under `~/.gemini/antigravity*`, `Claude Code`, `Cursor`, `OpenCode`, `Pi`) — platform-case-canonicalized against APFS case forgery and collapsing multi-file Antigravity/Cursor/OpenCode single-session layouts — while failing deprecated Legacy Gemini CLI paths closed to unverified insert-only `CliText` without modifying `gemini_transcript.rs` or `harnesses/gemini_legacy.rs`, establishing strict `IngestOrigin`-first precedence and one SSOT sentinel classifier, restricting `CliText`/sentinel sessions to unverified insert-only with `Exact`/`Verbatim`-only first-verified adoption (`DuplicateSameSession` on exact/verbatim no-op; independent row on `Variant`), reserving `IngestOrigin::Eval` strictly for benchmarks/tests, and enforcing two-slot `{first_session_id, last_session_id}` distinctness with non-live-aware `shadow_dup` short-circuiting and zero SQLite DDL changes (`3.5.0-FINAL`, `user_version = 5`).
- **Verification contract:** Unit and integration regression tests verify that `CliText` / `--conversation-id` spoofing never increments or promotes, that macOS/APFS ASCII and Unicode path-casing variants (`abc.jsonl` vs. `Abc.jsonl`, `Café.jsonl` vs. `café.jsonl`) yield one identical `transcript_key`, that `VerifiedTranscript` ignores fallback `conversation_id` strings (e.g., `--transcript` without `--conversation-id`), that `Exact`/`Verbatim` first-verified adoption resets `hit_count = 1` (including on pre-upgrade `hit_count >= 2` unverified rows) and requires two distinct verified sessions while `Variant` hits insert independent rows without shadowing verified siblings, that Antigravity (`~/.gemini/antigravity*`), Cursor, and OpenCode (`session`/`message` + embedded-`sessionID` or fail-closed `part`) multi-file turns share one `transcript_key` without hashing per-message `<msg_id>`, that deprecated Legacy Gemini CLI paths fail closed to unverified insert-only `CliText` (and never accept rejected Antigravity paths via fallback), that non-live promoted rows never trigger pre-embed `shadow_dup` for sessions `A`/`B`, and that `A -> B -> A -> B` ping-pong never advances `hit_count` beyond `2`.
