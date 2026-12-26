---
uid: ADR-20261226-475637
title: "CXSNAP38 vector snapshot format, thread-safe atomic writes, and Decision-first passage indexing"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-26
review_horizon_days: 180
amends:
  - ADR-20261222-9807F7
assumptions:
  - "SQLite `nodes` remains the sole authoritative store of node text and metadata (`snapshot.bin` is a derived, deterministically rebuildable RCU cache)."
  - "The local `multilingual-e5-small` passage encoder remains capped at 512 SentencePiece tokens per vector while retaining existing `MODEL_ID_*` identifiers and `DecisionHead` provenance."
  - "Existing `NodeType::Rule`, `NodeType::Axiom`, `U-Gate` v2, triple-target neural parity, and Context-excluded `cortex consolidate` contracts remain unchanged."
revisit_if:
  - "Empirical real-corpus recall measurements after `CXSNAP38` show a residual tail-recall gap that justifies calibrated multi-vector chunk indexing without breaching OOD abstention margins or daemon startup bounds."
  - A future embedding runtime increases passage sequence capacity beyond 512 tokens or changes vector dimensionality.
path_globs:
  - crates/cortex-core/src/rcu/snapshot_codec.rs
  - crates/cortex-core/src/rcu.rs
  - "crates/cortex-core/src/bpe_budget/**"
  - crates/cortex-core/src/lib.rs
  - crates/cortex-core/src/md_sync.rs
  - crates/cortex-core/src/retrieval/cache.rs
  - crates/cortex-core/src/retrieval/fts_filter.rs
  - crates/cortex-cli/src/commands/adr_sync.rs
  - crates/cortex-cli/src/serve.rs
risk_tags:
  - storage
  - retrieval
  - security
  - ml_runtime
  - one_way_door
cortex_stamp: 9f8c7395a4662690d4b43cfbc4969f164fc4697c16e2f4d97a973304447e70a7
stamped_blake3: 9f8c7395a4662690d4b43cfbc4969f164fc4697c16e2f4d97a973304447e70a7
stamped_at: 2026-12-26T17:21:55.576228000Z
cortex_bound_blake3: ea47e399c61e8b76fef56ec8e8e02f998621701182ae0dfa48341533fda9c29d
---

# ADR-20261226-475637: `CXSNAP38` Vector Snapshot Format, Thread-Safe Atomic Writes, and Decision-First Passage Indexing

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).

## Context

`ADR-20261222-9807F7` standardized persisted RCU vector snapshots on `CXSNAP37`. Under `CXSNAP37`, every live `NodeType::Decision` ADR is embedded by passing its raw title and body prefix directly to the 512-token `multilingual-e5-small` passage encoder. On real multi-kilobyte ADRs, frontmatter trailers, boilerplate bullets, and long `## Context` narratives routinely consume the entire 512-token window before `## Decision` begins—causing conceptual English and non-English queries targeting normative decision clauses to miss or abstain in dense retrieval.

Separately, atomic snapshot persistence currently writes to a single fixed `.tmp` sibling path with truncation enabled, creating an intra-process race hazard when concurrent daemon tasks persist snapshots simultaneously.

## Decision

1. **Bump RCU Snapshot Magic to `CXSNAP38` Without Changing `MODEL_ID_*`:**
   - Advance the binary snapshot magic from `CXSNAP37` to `CXSNAP38` with keyed `BLAKE3` MAC domain separation bound to `CXSNAP38`, preserving the existing serialized payload layout and epistemic metadata fields.
   - Reject legacy `CXSNAP33`–`CXSNAP37` files fail-closed as format mismatches so engine startup deterministically rebuilds active node vectors from SQLite and rewrites `snapshot.bin` as `CXSNAP38`.
   - Keep `cortex_meta.model_id` and all `MODEL_ID_*` identifiers unchanged so the `CXSNAP37` → `CXSNAP38` upgrade triggers **zero** `shadow_rule_candidates` purges and preserves U-Gate `DecisionHead` provenance and wire handshakes.

2. **Single-Source `NodeType::Decision`-Only Decision-First Passage Contract:**
   - Apply Decision-first passage construction exclusively to `NodeType::Decision` nodes across every production and evaluation indexing surface (including revoked-decision semantic filtering cache keys).
   - For structured `NodeType::Decision` bodies, strip metadata trailers, non-normative boilerplate bullets, markdown tables/rules, and non-normative sections (`## Consequences`, `## Relationship to Prior ADRs`, `## Alternatives Considered`, `## Steelman Coverage`, `## Human Sealing`); place normative `## Decision` prose (across all recognized decision heading variants) first inside the 512-token passage budget, followed by a concise `## Context` slice in the remaining budget. Plain heading-less `Decision` bodies pass through unchanged.
   - Leave all non-`Decision` node types (`Rule`, `Axiom`, `Convention`, `Gotcha`, `AntiPattern`), raw passage formatting, U-Gate calibration, and triple-target parity vectors unchanged.
   - Preserve `ADR-20261223-63CB25`'s Context-excluded consolidation invariant: `cortex consolidate` continues skipping cached `Decision` snapshot vectors and embeds its normative-only text without duplicating the title.

3. **Thread-Safe Fail-Closed Atomic Snapshot Persistence:**
   - Replace the shared `.tmp` snapshot staging filename with a process- and counter-unique sibling filename created strictly with `create_new`, `0600` permissions, and `O_NOFOLLOW`, followed by `sync_all`, atomic rename, parent directory `fsync`, and best-effort cleanup on failure.

## Relationship to Prior ADRs / Amended Clauses

| Prior ADR | Amended Clause | Clauses Remaining in Force |
| :--- | :--- | :--- |
| `ADR-20261222-9807F7` | Advances RCU snapshot magic from `CXSNAP37` to `CXSNAP38` for `NodeType::Decision` passage re-embedding and hardens atomic temp-file creation. | Signed `_cortex/adr_lifecycle.json` ledger schema, M-of-N SSHSIG verification, solo host-local keyed-MAC pins, epistemic snapshot payload fields, offline revocation parity, and `cortex adr review` contracts remain unchanged. |

## Alternatives Considered

- **Multi-Vector Chunk Indexing in `RcuIndex`:** *Pro:* Preserves full dense coverage of long multi-kilobyte ADRs without discarding tail clauses. *Con (Rejected for now):* Splitting ADRs into 5–8 chunks under MaxSim shifts cosine background distributions on OOD prompts that already sit within `0.0012` of the `0.84` neural floor, multiplies CPU-only cold-rebuild time past the 8-second daemon startup socket bound, and requires deep `RcuIndex`/IVF/cache deduplication changes without first measuring residual gaps under single-vector Decision-first indexing.
- **Bumping `MODEL_ID_*` to Force Re-Embedding:** *Pro:* Reuses the existing `meta_mismatch` startup rebuild path with zero snapshot magic changes. *Con (Rejected):* Changing `model_id` triggers `shadow_rule_candidates` deletion on startup and breaks embedder backend classification, IPC handshakes, and `DecisionHead` provenance parity.
- **Mutating Global Raw Passage Formatting:** *Pro:* Requires touching only one low-level formatter instead of threading `NodeType` across indexing call sites. *Con (Rejected):* Altering the low-level passage formatter would corrupt short `Rule`/`Axiom` nodes, U-Gate v2 calibration fixtures, and cross-target neural parity vectors.

## Consequences

- **Positive:** Active `NodeType::Decision` ADRs expose their normative clauses inside the 512-token E5 window across English and non-English queries; existing workspaces self-upgrade on first startup with zero SQLite DDL migrations and zero `shadow_rule_candidates` loss; concurrent snapshot writers cannot collide on `.tmp`.
- **Trade-offs & Risks:** First startup after upgrading re-embeds active nodes once from SQLite; because Decision vectors shift background similarity statistics (`median`, `mad`, `q75`), OOD abstention margins must be re-verified empirically against the real-corpus benchmark before acceptance.

## Steelman Coverage

- **`AX-005` (Rule of Three & N-1 Compatibility):** Reuses the existing `snapshot_mismatch` SQLite-rebuild path rather than introducing a new multi-vector index or SQLite schema version (`3.6.0` / `user_version = 6` unchanged); legacy `CXSNAP37` files upgrade automatically with zero manual migration and zero `shadow_rule_candidates` purge.
- **`AX-001` & SCIP 1-Hop `ipc_auth` Invariants:** Atomic snapshot writes strictly tighten symlink defense (`create_new` + `O_NOFOLLOW` + `0600`), while keyed MAC verification continues relying on constant-time comparison and OS CSPRNG key generation without relaxing any read-side length, symlink, or authentication check.
- **`ADR-20261223-80D037` Provenance & `H12` Isolation:** Namespace isolation, `local_only` fail-closed egress filtering, and `PROVISIONAL` quarantine remain enforced identically; revoked-decision embedding cache keys also bind `node_type` to prevent cross-type reuse.
- **Runtime Governance (`#![forbid(unsafe_code)]`, Modularity, Zero Self-Approval):** Implementation adds zero `unsafe` code outside `crates/cortex-sys`, isolates the passage builder in its own module respecting Structural Rust Modularity v2 bounds, and keeps this ADR `PROVISIONAL` until human `/dev/tty` sealing.
