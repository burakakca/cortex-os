---
uid: ADR-20261223-80D037
title: "Namespace-isolated SQLite authority, atomic veto downgrade, relay constitutional immunity, typed ApprovalAttestation, and hash-chained AuditLedgerStore"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-23
review_horizon_days: 180
supersedes:
  - ADR-0005
path_globs:
  - crates/cortex-core/src/schema.rs
  - crates/cortex-core/src/db/nodes.rs
  - crates/cortex-core/src/md_sync.rs
  - crates/cortex-core/src/relay_sync.rs
  - crates/cortex-core/src/audit_ledger.rs
  - crates/cortex-core/src/db/events_store.rs
  - crates/cortex-core/src/scip_ingest.rs
  - crates/cortex-cli/src/commands/relay_cmd.rs
risk_tags:
  - security
  - storage
  - governance
  - one_way_door
assumptions:
  - "Multiple local repositories continue sharing a single host `$CORTEX_HOME/cortex.sqlite`, `cortex_code.sqlite`, and `events.sqlite` partitioned strictly by verified workspace namespace."
  - "Constitutional axioms remain governed exclusively by local L2 Git `_genesis/constitution.yaml` sealed under `policy.lock.json`, never mutated by remote relay peers."
revisit_if:
  - Storage moves from shared multi-workspace SQLite databases to strictly per-workspace isolated database files.
  - Remote relay synchronization adopts a separate signed constitutional-federation protocol outside local L2 Git.
cortex_stamp: 90a30bcd4a6238db503ec9e448bac7b3bb568771d45853f855f62cd97b534fac
stamped_blake3: 90a30bcd4a6238db503ec9e448bac7b3bb568771d45853f855f62cd97b534fac
stamped_at: 2026-12-23T20:22:37.860845000Z
cortex_bound_blake3: 932fc52be66ea7ec6593378d7fc32bd020baccb6e2d520a80b8b447122bc6bdd
---

# ADR-20261223-80D037: Namespace-Isolated SQLite Authority, Atomic Veto Downgrade, Relay Constitutional Immunity, Typed `ApprovalAttestation` & Hash-Chained `AuditLedgerStore`

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Pure single-axis `one_way_door` contract-extraction ADR superseding `ADR-0005` (`0` Rust edits, `0` SQLite schema migrations, `0` `policy.lock.json` changes, `0` managed template changes): extracts and preserves the durable storage-isolation and epistemic-provenance invariants of `ADR-0005` across `8` exact workspace files (replacing `ADR-0005`'s 111-file wildcard umbrella). Historical Migration v4 upgrade steps are retired (superseded by Schema v5 in `ADR-0009` and Schema v6 in `ADR-20261222-BD73E9`); Tier-A PID-1 trusted session roots and 6x6 per-harness runtime path isolation are extracted into their own dedicated single-axis companion ADRs (`ADR-20261223-169E42` and `ADR-20261223-6C3FEB`).
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `suggested_adr_uid: ADR-20261223-80D037`, `rust-governance-kernel` active, anchored to `AX-002`, `AX-003`, `ADR-0005`, `ADR-20261222-9807F7`, and 74 incoming SCIP callers across 17 external files); every blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

`ADR-0005` bundled four distinct subsystems — SQLite Migration v4, epistemic storage governance, layered OS peer ancestry, and 6-harness internal runtime path boundaries — behind broad wildcard globs (`crates/cortex-core/src/db/**`, `crates/cortex-cli/src/harnesses/**`, `crates/cortex-cli/src/ipc/peer_process/**`) matching over a hundred tracked files. Over subsequent architectural iterations, its Migration v4 upgrade mechanics were superseded by Schema v5 (`ADR-0009`) and Schema v6 (`ADR-20261222-BD73E9`), its `tmux`/`screen` PID-1 allowlist wording drifted out of sync with `trusted_roots.rs`, its blanket `profiles/**` path note was narrowed by `ADR-0010` and `ADR-0020`, and its prose accumulated stale audit identifiers and a removed file citation (`grants/cli_cmd.rs`).

Retiring `ADR-0005` without re-anchoring its surviving storage and epistemic authority guarantees would leave critical invariants undocumented: neither `ADR-0009` nor `ADR-20261222-BD73E9` restates composite `UNIQUE(namespace, uid)` on `nodes` or namespace-keyed `scip_meta`, while `ADR-20261222-BD73E9` and `ADR-20261222-9807F7` explicitly rely on `ADR-0005`'s atomic `H8` veto/tamper downgrade anchor. Extracting these tightly coupled storage and epistemic authority contracts into a focused 8-file ADR eliminates umbrella recall noise while preserving every live invariant verbatim.

## Decision

### 1. Multi-Workspace Namespace Isolation & Incremental Storage Hygiene (`schema.rs`, `scip_ingest.rs`)

- **Composite Workspace-Scoped Identity:** `cortex.sqlite::nodes` MUST enforce composite **`UNIQUE(namespace, uid)`** rather than global `UNIQUE(uid)` so distinct workspaces sharing `$CORTEX_HOME/cortex.sqlite` never collide on human-readable axiom or ADR identifiers (e.g., `AX-001`, `ADR-0001`). Dependent foreign keys, indexes, `nodes_fts`, `edges`, `node_revisions`, `pending_hitl_mutations`, `hitl_approvals`, and triggers (`trg_nodes_prevent_physical_delete`, `trg_nodes_guard_verified_insert`, `trg_nodes_guard_verified_hitl`, `trg_nodes_monotonic_valid_from`, `trg_nodes_archive_revision`) remain strictly scoped by `(namespace, uid)`.
- **Incremental Page Reclamation & Namespace-Scoped Lookups (`db.rs`, `db/maintenance.rs`, `db/nodes.rs`):** `cortex.sqlite` retains `PRAGMA auto_vacuum = INCREMENTAL` so periodic maintenance can reclaim pages without full exclusive lock rebuilds. All node and pending-HITL lookups MUST remain namespace-scoped (`get_node_by_namespace_and_uid`), and pending-mutation deduplication MUST use indexed `(target_namespace, target_uid, status)` queries (`has_pending_hitl_mutation_for_namespace`) with no arbitrary row-count cap.
- **Per-Namespace SCIP Metadata (`cortex_code.sqlite`, `schema.rs`, `scip_stage.rs`, `db/code_search_store.rs`):** `scip_meta` MUST remain keyed by **`namespace TEXT PRIMARY KEY NOT NULL`** (`namespace`, `scip_version`, `commit_sha`, `indexed_at`) rather than a singleton row so indexing one repository never overwrites another repository's commit SHA or freshness state. Every storage read/write binds `namespace` exclusively from the verified workspace/session identity (`ws:<blake3>`), never from untrusted client fields.

### 2. Atomic `md_sync` Downgrade on Veto, Tamper, Quorum Loss, or Signer Revocation (`md_sync.rs`)

- Whenever `md_sync` evaluates a Markdown ADR whose existing SQLite row is `HUMAN_VERIFIED` and the file is cryptographically vetoed (`cortex-adr-veto-v1`), edited post-stamp (digest or bound-digest mismatch), fails policy/quorum requirements, or depends on a signer revoked at trusted UTC `now_iso`:
  - Execute an atomic `BEGIN IMMEDIATE` transaction on `cortex.sqlite` recording `pending_hitl_mutations` (`HitlAction::Demote`, plus `HitlAction::Deprecate` on verified veto) and `hitl_approvals`, downgrading the `nodes` row (`HUMAN_VERIFIED -> PROVISIONAL`, and marking stage `DEPRECATED` with `revocation_kind = "vetoed_security"` when backed by a verified `cortex-adr-veto-v1` signature), and soft-deprecating incident epistemic links — followed immediately post-commit by direct live `RcuIndex` eviction (`mark_deprecated_in_namespace`) and `events.sqlite::audit_ledger` recording when an audit ledger path is configured (`H8` atomic downgrade contract).
- `trg_nodes_guard_verified_hitl` authorizes verified downgrade/veto transitions backed by recorded downgrade/veto provenance while preserving `PHYSICAL_DELETE_FORBIDDEN`.
- Verified-vetoed ADRs remain strictly `PROVISIONAL + DEPRECATED` and are never re-promoted to `HUMAN_VERIFIED` during subsequent syncs (aligned with `ADR-20261222-9807F7`).

### 3. `relay_sync` Constitutional Immunity, `strictly_local` Egress Gate & Post-ACK Shred (`relay_sync.rs`, `relay_cmd.rs`)

- **Constitutional Immunity:** `relay_sync` MUST unconditionally reject any inbound remote relay event targeting a local `EpistemicStatus::Constitutional` node or declaring `NodeType::Axiom` with `CONSTITUTIONAL_MUTATION_FORBIDDEN_ERR`. Constitutional axioms are owned exclusively by local L2 Git `_genesis/constitution.yaml` sealed under `policy.lock.json`, never by remote relay peers.
- **Fail-Closed Egress Enforcement:** `cortex sync push`, `cortex sync pull`, and `cortex sync shred` (`crates/cortex-cli/src/commands/relay_cmd.rs`) MUST verify `policy.lock.json` via `verify_policy_lock_nofollow` and fail closed (`EXIT 78`) whenever effective `egress_mode == "strictly_local"` and the configured relay endpoint is non-loopback.
- **Crash-Safe Post-ACK Crypto-Shredding:** `cortex sync shred` MUST invoke local `shred_dek` strictly *after* receiving a confirmed `2xx` (`200 OK`) acknowledgment from the remote relay so transient network or auth failures never destroy local key material prior to remote propagation.

### 4. Mandatory Typed `ApprovalAttestation` for Verified Inserts (`db/nodes.rs`)

- `crates/cortex-core/src/db/nodes.rs` MUST NEVER synthesize unsigned `'cortex_engine_verified'` or `'tty_pin_verified'` rows implicitly.
- `insert_node` delegates strictly to `insert_node_attested(..., &ApprovalAttestation::Provisional)` and fails closed (`APPROVAL_ATTESTATION_REQUIRED`) before touching SQLite whenever a caller attempts to insert a `HUMAN_VERIFIED` or `CONSTITUTIONAL` node without explicit non-`Provisional` provenance.
- `insert_node_attested` accepts only explicit typed `ApprovalAttestation` variants (`Provisional`, `TtyPin`, `SshSig`, `WebAuthn`, `RelayQuorum`, `ConstitutionGenesis`, and `#[cfg(any(test, feature = "test-support"))] TestSynthetic`), validating non-empty, NUL-free provenance fields, clamping any non-empty `origin_trace_id` to `PROVISIONAL` + `local_only` with zero `hitl_approvals` rows, and acquiring `BEGIN IMMEDIATE` (or nested `SAVEPOINT`) so WAL lock contention honors `PRAGMA busy_timeout`.

### 5. End-to-End Hash-Chained `AuditLedgerStore` & Grant Upsert Parity (`audit_ledger.rs`, `db/events_store.rs`)

- Every HITL promotion/rejection, ADR stamp/veto/supersede/amend/review/downgrade (excluding file-only `StatelessZeroDb` `cortex adr review --co-sign` without `--db` per `ADR-20261222-9807F7`), and grant lifecycle transition (`GRANT_*`, `BREAK_GLASS_GRANT_*`) MUST append a NUL-free, non-empty, `BLAKE3` hash-chained record into `events.sqlite::audit_ledger` via `AuditLedgerStore::append_entry` or `append_entry_on_conn` (including `EventsStore::record_grant_audit_entry`), enforcing full root-to-leaf ancestor symlink verification (`verify_no_symlink_chain_full` + `create_dir_0700_nofollow`) on SQLite opens (plus `O_NOFOLLOW | O_NONBLOCK` / `O_NOFOLLOW` on JSONL queue and export file I/O) and never silently swallowing persistence errors.
- `EventsStore` grant `ON CONFLICT(grant_id) DO UPDATE` upserts MUST refresh `duration_json`, `status`, `reason`, `approved_by`, expiry/revocation/use columns, and `mac_hex` together so persisted grant MACs never drift after `grant review` or lifecycle updates.

## Relationship to Superseded ADR

Full supersession of `ADR-0005` (`supersedes: [ADR-0005]`); `ADR-0005` remains byte-immutable on disk as historical record.

| Prior ADR | Supersession Disposition |
| :--- | :--- |
| **`ADR-0005`** | **Fully superseded:** §1 durable namespace isolation and §2.1–§2.4 epistemic/relay/attestation/audit contracts are preserved here under `8` exact `path_globs`; §1 Migration v4 upgrade steps are retired (superseded by `ADR-0009` v5 and `ADR-20261222-BD73E9` v6); §3 Tier-A PID-1 trusted session roots are extracted cleanly into `ADR-20261223-169E42`; §4 6x6 per-harness runtime path isolation is extracted cleanly into `ADR-20261223-6C3FEB`. |

## Alternatives Considered

1. **Leave `ADR-0005` Active Indefinitely:** Rejected — keeps a 111-file wildcard umbrella active across `db/**`, `harnesses/**`, and `peer_process/**`, injecting stale Migration v4, obsolete `tmux`/`screen` allowlist text, and dead `grants/cli_cmd.rs` citations into unrelated agent recalls.
2. **Extract Only `relay_sync`, `ApprovalAttestation`, and `AuditLedgerStore` (§2.2–§2.4) and Drop §1 & §2.1:** Rejected — leaves `UNIQUE(namespace, uid)`, `scip_meta(namespace)`, and `md_sync` atomic `H8` downgrade with zero active ADR anchor, directly weakening recall guardrails relied upon by `ADR-20261222-BD73E9` and `ADR-20261222-9807F7`.
3. **Deprecate `ADR-0005` in `_cortex/adr_lifecycle.json` Instead of Frontmatter `supersedes:`:** Rejected — sealed `ADR-20261222-9807F7` lists `ADR-0005` in YAML `amends:`, so lifecycle-ledger deprecation triggers a permanent `ADR_DANGLING_LINK` warning on an immutable sealed ADR, whereas frontmatter `supersedes: [ADR-0005]` followed by human `cortex adr supersede` completes cleanly with zero dangling-link warnings.

## Steelman Coverage

Counter-thesis (`AX-002`, `ADR-0005`, `ADR-20261222-9807F7`) and all live blind spots (`cortex_steelman_challenge`, `one_way_door`, `rust-governance-kernel` active, plus 74 incoming SCIP callers across 17 external files):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: Axiom Tension (AX-002)]` Anti-self-approval across ADRs and promotions** | This ADR is drafted strictly `PROVISIONAL` (`0` code edits) and takes effect only after human `/dev/tty` sealing (`cortex adr stamp --staged --db` + `cortex adr supersede`). All surviving `AX-002` invariants (`ApprovalAttestation`, `md_sync` atomic `H8` downgrade, `relay_sync` constitutional immunity, and `AuditLedgerStore` provenance) are preserved with zero weakening. |
| **`[2: Secondary Axiom (AX-003)]` Fail-closed `cloud_llm` default, SCIP & secret isolation** | `scip_meta` stays strictly namespace-keyed (`namespace TEXT PRIMARY KEY`), `insert_node_attested` preserves SQLite `DEFAULT 'local_only'` and `origin_trace_id` clamping, and `relay_cmd.rs` enforces `strictly_local` fail-closed against non-loopback relays. Zero cloud egress or `local_only` disclosure changes are introduced. |
| **`[3: Bi-Directional Premise Check (ADR-0005)]` Uphold surviving premises while retiring drifted umbrella clauses** | Upholds every still-live storage and epistemic premise of `ADR-0005` (§1 core namespace isolation + §2.1–§2.4), while retiring obsolete Migration v4 mechanics, dead `grants/cli_cmd.rs`, stale `tmux`/`screen` text, and blanket `profiles/**` wording into cleanly decomposed single-axis ADRs (`ADR-20261223-169E42`, `ADR-20261223-6C3FEB`). |
| **`[rust-governance-kernel #1]` Symlink / `O_NOFOLLOW` / `fstat` / parameterized SQL** | Preserves `verify_policy_lock_nofollow`, full root-to-leaf ancestor symlink verification (`verify_no_symlink_chain_full` + `create_dir_0700_nofollow`) in `AuditLedgerStore::open` and `EventsStore::open` plus `O_NOFOLLOW | O_NONBLOCK` on JSONL queue/export I/O, and strictly parameterized `rusqlite::params!` SQL across all 8 files (`0` SQL changes). |
| **`[rust-governance-kernel #2]` Anti-self-approval without `/dev/tty` or `SSHSIG`** | `insert_node` / `insert_node_attested` fail closed (`APPROVAL_ATTESTATION_REQUIRED`) on non-`PROVISIONAL` inserts without typed `ApprovalAttestation`; `md_sync` immediately downgrades tampered or vetoed ADRs. |
| **`[rust-governance-kernel #3]` `cloud_llm` default & zero `local_only` leaks** | `relay_sync` rejects inbound `local_only` events and enforces `strictly_local` egress on `push`/`pull`/`shred`; `insert_node_attested` clamps quarantined writes to `local_only` and honors SQLite's fail-closed default. |
| **`[rust-governance-kernel #4]` Zero `unsafe`, `CommandInitPolicy`, bounded I/O & modularity** | Pure documentation/governance contract (`0` Rust changes): `#![forbid(unsafe_code)]`, `CommandInitPolicy`, bounded I/O, and modularity limits remain untouched. |
| **`[rust-governance-kernel #5]` N-1 compatibility across SQLite, lockfiles & manifests** | `0` SQLite DDL migrations (Schema v6 `"3.6.0"` unchanged), `0` `policy.lock.json` changes (`"1.3"` unchanged), `0` `managed.lock.json` or historical template hash changes, and sealed `ADR-0005` remains byte-immutable. |
| **`[SCIP 1-hop callers & Fanout]` `crates/cortex-admin/src/queries/tests.rs` & 74 callers across 17 external files** | Zero Rust types, function signatures, or SQL schemas change (`0` code edits); `dc6_revision_history_reads_node_and_edge_revisions_with_namespace_and_redaction` and `readonly_store_enforces_query_only_namespace_scoping_and_local_only_redaction` continue passing with identical namespace-scoping and `H12` redaction contracts. |

## Consequences

- **One-way-door commitments:** Multi-workspace composite `UNIQUE(namespace, uid)` on `nodes`, namespace-keyed `scip_meta`, `PRAGMA auto_vacuum = INCREMENTAL`, uncapped namespace-scoped pending-HITL dedup (`has_pending_hitl_mutation_for_namespace`), atomic `md_sync` veto/tamper/revocation downgrade with live `RcuIndex` eviction, `relay_sync` `CONSTITUTIONAL`/`Axiom` immunity + `strictly_local` egress gate (`push`/`pull`/`shred`) + post-`2xx` (`200 OK`) local DEK shredding, mandatory typed `ApprovalAttestation` on verified `nodes` inserts, and unbroken `BLAKE3` `AuditLedgerStore` + `EventsStore` grant MAC persistence remain durable architectural invariants anchored strictly to their 8 implementing files.
- **Recall & governance impact:** Shrinks the storage/epistemic recall footprint from `ADR-0005`'s 111 wildcard-matched files to 8 exact files, removing cross-domain recall contamination across `harnesses/**` and `peer_process/**` while preserving every live invariant with zero code churn.
- **Verification contract:** Existing unit and integration suites across `schema.rs`, `db/nodes.rs`, `md_sync.rs`, `relay_sync.rs`, `relay_cmd.rs`, `audit_ledger.rs`, `db/events_store.rs`, `scip_ingest.rs`, and `crates/cortex-admin/src/queries/tests.rs` continue enforcing every invariant as blocking CI checks, and `cortex adr lint` + `cortex adr health` verify zero broken citations, zero dead globs, and zero dangling links post-seal.
