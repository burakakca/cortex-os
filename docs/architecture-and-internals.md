# CORTEX-OS Architecture and Internal Mechanics

- **Document Scope:** Internal Data Structures, Dual-SQLite + `events.sqlite` + `relay.sqlite` Schema, Tamper-Evident `BLAKE3` `audit_ledger`, Lock-Free `RCU` Memory Engine (`CXEMB33` / `CXSNAP34` + `IVF`), Hybrid Retrieval (`1200`-token TR/EN BPE Budget, `path_globs` `1.25x` Boost & Delta Dedup), Bilingual `U-Gate`, `policy.lock.json` Strictness Ratchet, Self-Hosted `Cortex Relay` E2EE Sync & DEK Crypto-Shredding, Signed Rule/ADR Cartridges, and Maintainer-Verified ADR Sync
- **Product / Schema Version:** `v3.7.1` (`CORTEX_SCHEMA_VERSION = "3.3.0-FINAL"` — `crates/cortex-core`, `crates/cortex-admin` & `crates/cortex-cli`)
- **Navigation:** [Home (`README.md`)](../README.md) | [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md) | [Security Hardening](./security-hardening-and-trust-boundaries.md) | [Features & CLI Reference](./features-and-cli-guide.md) | [Integrations & Isolation](./integrations-and-isolation.md) | [Epistemic Acceptance Gates](./epistemic-acceptance-gates.md) | [Versioning](./versioning-and-release-architecture.md)

---

## 1. Architectural Design Principles & `AX-003` Boundaries

CORTEX-OS is engineered around five strict invariants to guarantee deterministic latency, zero memory leaks, and cryptographic/epistemic integrity on developer workstations and CI runners:

1. **Single Binary, Dual Runtime Policy (`CommandInitPolicy`):** One `cortex` executable powers both the stateful memory daemon (`LazyStatefulAllowed`) and `< 15 ms` live hooks / `< 120 MB` RSS CI gates (`StatelessZeroModel`, `heavy_inits == 0`).
2. **Physical Database Separation:** Durable architectural memory (`cortex.sqlite`), high-churn reproducible `SCIP` code graphs (`cortex_code.sqlite`), high-frequency telemetry and tamper-evident `BLAKE3` audit logs (`events.sqlite`), and self-hosted team sync streams (`relay.sqlite`) live in physically separate SQLite files.
3. **Zero-Lock Read Path (`Lock-Free RCU`):** Prompt-triggered `recall_context` queries never contend on a `Mutex` or `RwLock` with background writes or compaction.
4. **Zero `mmap` (`pread` Tensor Reads):** Instead of `mmap` (which risks `SIGBUS` under truncation or concurrent replacement), tensor weights are read deterministically via offset-based `pread` (`FileExt::read_at`), with a zero-download `DeterministicEmbedder` fallback.
5. **Fail-Closed Epistemic, Privacy & `AX-003` Boundaries:** Subagent outputs cannot self-promote (`origin_trace_id` quarantine + `/dev/tty` 4-digit PIN or WebAuthn UV), unverified clients default strictly to `"cloud_llm"` egress mode, and per Constitutional Axiom **`AX-003`**, multi-tenant SaaS billing, external IdP/OIDC login, and commercial SaaS hosting remain excluded from the local core and self-hosted `Cortex Relay`.

---

## 2. Dual-SQLite + `events.sqlite` Storage, `4 PRAGMA` Contract & Triggers

The stateful core (`crates/cortex-core/src/schema.rs` and `src/db/`) preserves full backward compatibility on `CORTEX_SCHEMA_VERSION = "3.3.0-FINAL"` while applying idempotent additive migrations via `schema_migrations`.

### 2.1 Mandatory Per-Connection `4 PRAGMA` & `WAL` Hook

Every `rusqlite::Connection` created or pooled executes `apply_connection_init_hook` (`CONNECTION_INIT_PRAGMAS`) before any query:

| PRAGMA Setting | Required Value | Engineering Rationale |
| :--- | :--- | :--- |
| `journal_mode` | `WAL` | Prevents concurrent readers from blocking the single writer and preserves atomic rollback/replay. |
| `foreign_keys` | `ON` (`1`) | Enforces referential integrity across `edges`, revisions, and HITL approval tables per connection. |
| `recursive_triggers` | `OFF` (`0`) | Deterministically prevents infinite recursion across archive and `wal_seq` triggers. |
| `synchronous` | `NORMAL` | Balances full `WAL` durability with throughput; `SIGKILL` recovery completes via `snapshot.bin + wal_seq`. |
| `busy_timeout` | `5000` (`ms`) | Applies bounded backoff up to `5s` on transient write contention instead of immediate `SQLITE_BUSY`. |

### 2.2 `cortex.sqlite` Cognitive Graph Tables

| Table / Virtual Table | Primary Key | Role & Schema Constraints (`schema.rs` / `db/migrations.rs`) |
| :--- | :--- | :--- |
| `cortex_meta` | `id INTEGER` (`CHECK (id = 1)`) | Singleton metadata: `schema_version` (`3.3.0-FINAL`), `model_id`, monotonic `next_wal_seq`, `snapshot_epoch`. |
| `nodes` | `rowid_id INTEGER` (`uid TEXT UNIQUE`) | Cognitive nodes (`namespace`, `node_type` `DECISION\|RULE\|AXIOM\|CONVENTION\|GOTCHA\|ANTI_PATTERN`, `stage_status` `ACTIVE\|DEPRECATED\|ARCHIVED`, `epistemic_status` `PROVISIONAL\|HUMAN_VERIFIED\|CONSTITUTIONAL`, `reversibility` `one_way_door\|two_way_door`, `sensitivity` `public\|shareable\|local_only`, `model_id`, `rev_seq`, `wal_seq`, `origin_trace_id`, `review_horizon_days`). Dense `384d` vectors stay in `ActiveSnapshot` / `snapshot.bin`, not SQLite `BLOB`s. |
| `node_revisions` | `(node_uid, rev_seq)` | Archives prior versions (`valid_from` / `valid_until` with `CHECK (valid_until > valid_from)`) on `AFTER UPDATE`. |
| `nodes_fts` | Virtual (`FTS5`) | `content='nodes'`, `content_rowid='rowid_id'`, `tokenize='unicode61 remove_diacritics 2'` indexing `uid`, `namespace`, `title`, `body`. |
| `edges` | `edge_id TEXT` | Directed graph edges (`src_uid`, `dst_uid`, `relation` `SUPERSEDES\|DEPENDS_ON\|CONFLICTS_WITH\|DERIVES_FROM\|GOVERNED_BY`, `weight`, `stage_status`, `rev_seq`, `wal_seq`). |
| `edge_revisions` | `(edge_id, rev_seq)` | Audit trail of `edges` updates archived at `AFTER UPDATE`. |
| `pending_hitl_mutations` | `mutation_id TEXT` | Queued HITL actions (`PROMOTE_TEACH_RULE`, `DEPRECATE`, `ARCHIVE`, `DEMOTE`, `MODIFY_CONSTITUTIONAL`) awaiting `/dev/tty` `cortex approve`. |
| `hitl_approvals` | `id INTEGER` (`UNIQUE(mutation_id, reviewer_id)`) | Additive `schema_migrations` (`v1`) ledger recording multi-reviewer/channel attestations (`channel`, `signature`, `approved_at`), including signed HITL vetoes (`maintainer_veto_sshsig` / `webauthn_veto` per `ADR-0004`, zero SQLite `v4` migration required). |
| `pending_compaction_ops` | `op_seq INTEGER` | Buffers live mutations (`UPSERT_ACTIVE\|TOMBSTONE_DEPRECATED`) arriving during background `RCU` snapshot compaction. |
| `node_access_counts` | `rowid_id INTEGER` | Durable backing store for lock-free `PagedAtomicCounter` access frequencies. |
| `outbox_queue` | `outbox_id TEXT` | Transactional queue for `NOVELTY_QUEUE`, `MUTATION_QUEUE`, and `RULE_CANDIDATE` events. |
| `transcript_watermarks` | `(conversation_id, namespace)` | Incremental byte/index watermarks (`byte_offset >= 0`) for `.jsonl` and `session-*.json` transcripts. |
| `schema_migrations` | `version INTEGER` | Tracks idempotent additive schema upgrades (`v1` `hitl_approvals`, `v2` `harden_nodes_hitl_triggers`, `v3` `guard_verified_hitl_residual_columns`; `crates/cortex-core/src/db/migrations.rs:372-388`) without breaking `CORTEX_SCHEMA_VERSION = "3.3.0-FINAL"`. |

### 2.3 `cortex_code.sqlite` SCIP Graph, Namespace Isolation & `scip_symbols_fts`

- **`scip_meta` (`id = 1`):** `scip_version`, indexed `commit_sha`, and `indexed_at`.
- **`scip_symbols` (`PRIMARY KEY (namespace, file_path, symbol)`):** Workspace-isolated `namespace`, workspace-relative `file_path` (enforcing `CHECK` guards against `..`, leading `/`, `\`, and `NUL`), canonical `symbol`, `kind`, `display_name`, `doc_summary`, and fail-closed `sensitivity DEFAULT 'local_only'` (pre-namespace databases are upgraded atomically via an idempotent `SAVEPOINT` migration in `db/code_migrations.rs`).
- **`scip_symbols_fts` (`FTS5`):** Virtual full-text index (`symbol`, `display_name`, `file_path`, `tokenize='unicode61'`) synchronized on symbol upsert so `1M`-symbol repositories resolve symbol lookups without full-table `LIKE '%tok%'` scans while enforcing namespace and egress filtering.
- **`scip_relationships` & `scip_occurrences`:** Namespace-scoped (`namespace` composite FKs) `CALLS`, `IMPLEMENTS`, `REFERENCES`, `TYPE_DEF`, `EXPORTS` edges and line/column ranges queried by `Tier 2` `RISK-019-SCIP` and the `3-Hop` Chess Critic.

### 2.4 Separate `events.sqlite` Queue (`EventsStore`) & `BLAKE3` Hash-Chained `audit_ledger`

To keep high-frequency hook telemetry, token usage accounting, and compliance auditing from contending with `cortex.sqlite` cognitive transactions (and keeping `cortex.sqlite` schema `3.3.0-FINAL` untouched), `db/events_store.rs` and `audit_ledger.rs` manage an isolated `events.sqlite` database (`PRAGMA journal_mode = WAL`, `PRAGMA auto_vacuum = INCREMENTAL`, `TransactionBehavior::Immediate`):
- **`governance_events` & `token_usage_events`:** `StatelessZeroModel` hooks append compact JSONL lines (`append_event_jsonl_line`) without opening SQLite; `cortex serve` ingests them asynchronously via `ingest_jsonl_queue`. Supports windowed reporting (`cortex stats tokens`, `query_token_stats(days)`) and bounded retention cleanup (`cortex gc`, `gc_older_than_days(90)` + `incremental_vacuum`).
- **Tamper-Evident `BLAKE3` Hash-Chained `audit_ledger` (`audit_ledger.rs`):** Append-only ledger (`seq INTEGER PRIMARY KEY AUTOINCREMENT`, `entry_id`, `actor`, `action`, `target_uid`, `namespace`, `detail_json`, `prev_hash`, `entry_hash`, `created_at`) anchored at `GENESIS_AUDIT_HASH` (`"0".repeat(64)` for `seq == 1`). Every row's `entry_hash` is computed via `BLAKE3` over `"cortex-audit-ledger-v1\0"` and NUL-delimited fields linking `prev_hash`. `cortex audit verify` checks contiguous `seq = 1..N`, `sqlite_sequence` high-water marks (`SEQUENCE_GAP`), constant-time `prev_hash` links (`CHAIN_LINK_MISMATCH`), and `entry_hash` digests (`HASH_MISMATCH`), returning `EXIT 78` on any tampering; `cortex audit export --out <PATH>` verifies the chain before writing `0600` SIEM-ready JSONL via `O_NOFOLLOW`.

### 2.5 Orthogonal SQLite Integrity Triggers (`Migration v2 & v3`)

1. **Physical Delete Prohibition (`PHYSICAL_DELETE_FORBIDDEN`):** Any `DELETE FROM nodes` or `DELETE FROM edges` aborts immediately; lifecycle moves strictly via `ACTIVE -> DEPRECATED | ARCHIVED`.
2. **Verified Insert Guard (`trg_nodes_guard_verified_insert` — `Migration v2`):** Any `BEFORE INSERT ON nodes` with `epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')` aborts (`HITL_APPROVAL_REQUIRED`) unless `hitl_approvals` contains a verified `INSERT:<uid>` attestation from `tty_pin_verified`, `webauthn_verified`, `maintainer_sshsig`, `constitution_seed`, or `relay_quorum_verified`.
3. **Revision-Bound HITL Update Lock (`trg_nodes_guard_verified_hitl` — `Migration v2` & `v3`):** `Migration v3` (`guard_verified_hitl_residual_columns`) expands the `Migration v2` trigger to guard `BEFORE UPDATE OF uid, namespace, node_type, rev_seq, wal_seq, title, body, reversibility, sensitivity, stage_status, epistemic_status, model_id, valid_from, valid_until, origin_trace_id, review_horizon_days ON nodes` (closing every residual column tamper and `sensitivity`-narrowing gap on `HUMAN_VERIFIED` / `CONSTITUTIONAL` nodes). Only `trg_nodes_archive_revision` `rev_seq`/`wal_seq` bumps, insert-time `wal_seq` assignment, and single-use `APPROVED` `pending_hitl_mutations` rows matching `(OLD.uid, OLD.rev_seq, requested_action)` pass. Because `trg_nodes_archive_revision` increments `rev_seq`, every approval is single-use.
4. **Monotonic `valid_from` (`NON_MONOTONIC_VALID_FROM`)** and **Automatic `wal_seq` Assignment** on insert/update.
5. **FTS5 Synchronization (`trg_nodes_fts_ai`, `trg_nodes_fts_au`)** keeping `nodes_fts` consistent with `nodes`.

---

## 3. Lock-Free `RCU` Memory Engine & `CXSNAP34` Recovery Protocol

`crates/cortex-core/src/rcu/` implements a non-blocking Read-Copy-Update (`RCU`) layer:

```mermaid
flowchart LR
    subgraph Writers["Write & Compaction Path"]
        MUT["SQLite WAL Mutation (wal_seq increment)"]
        DOV["DeltaOverlay (1024 Slots + AtomicU64x16 Bitmask)"]
        PCO["pending_compaction_ops Log"]
        CMP["Background Compaction + Microsecond Publish Lock"]
        SNP["snapshot.bin (CXSNAP34 Binary + Keyed BLAKE3 MAC)"]
    end

    subgraph Readers["Lock-Free Read Path (0 Mutex)"]
        ASW["ArcSwap ActiveSnapshot"]
        PAC["PagedAtomicCounter (4096 x AtomicU32 / Page)"]
        HEAP["Bounded Min-Heap top_k (Zero Full-Vector Clone)"]
        QRY["recall_context / Hybrid Search"]
    end

    MUT --> DOV & PCO
    DOV & ASW --> HEAP --> QRY
    QRY --> PAC
    PCO --> CMP --> ASW & SNP
```

- **`ArcSwap<ActiveSnapshot>` & `DeltaOverlay` (`1024` Slots):** Hot writes between compactions land in a fixed `1024`-slot ring tracked by `[AtomicU64; 16]`; highest sequence number wins per node, and full saturation triggers automatic compaction.
- **Zero-Leakage Compaction (`Deprecated-Leakage == 0.00`):** Pending diffs recorded in `pending_compaction_ops` during snapshot construction are applied under a microsecond publish lock right before `ArcSwap::store`.
- **Bounded Min-Heap `top_k` (`rcu/topk.rs`) & `IVF` Acceleration (`IVF_ACTIVATION_THRESHOLD = 10,000`):** `search_cosine_top_k` and `search_cosine_top_k_with_floor` evaluate cosine similarity using a bounded `BinaryHeap` of `(score, idx)`, cloning only the final `top_k` winners instead of cloning and sorting every vector in memory, and automatically activate `IvfIndex` cluster pruning when an `ActiveSnapshot` reaches `10,000` nodes.
- **`CXSNAP34` Compact Binary Snapshot (`rcu/snapshot_codec.rs`):** `write_verified_snapshot` writes a compact **`CXSNAP34`** binary frame authenticated with a `32`-byte keyed `BLAKE3` MAC (`~/.cortex/snapshot.key`, `0600`), while `read_verified_snapshot` transparently reads both `CXSNAP34` binary and legacy `CXSNAP33` JSON snapshots, then forward-replays `wal_seq > snapshot_wal_seq` rows from SQLite `WAL`.

---

## 4. Zero-`mmap` `multilingual-e5-small` (`384d`) & Fallback Embedder

`crates/cortex-core/src/tensor.rs` supports bilingual (`EN` / `TR`) semantic similarity using `intfloat/multilingual-e5-small` (`384` dimensions, `250,037` vocabulary, `512` max tokens):

- **Fairseq `+1` Token Mapping & Task Prefixes:** `sp_id == 0 -> 3 (<unk>)`, `1 -> 0 (<s>)`, `2 -> 2 (</s>)`, `sp_id >= 3 -> sp_id + 1` (reserving `<pad> = 1`). Queries prefix `"query: "`, passages prefix `"passage: "`, followed by attention-masked mean pooling and `L2` normalization.
- **`CXEMB33\0` `pread` Format & Quantization:** Reads `F32`, pure-Rust `IEEE 754 binary16` (`F16`), or symmetric `Q8_0` (`34`-byte blocks) via `FileExt::read_at` (`pread`) with anisotropy calibration:
  $$\text{calibrated\_cos}(u, v) = \max\left(0.0,\; \frac{\cos(u, v) - 0.72}{0.28}\right)$$
  guaranteeing `>= 0.992` cosine parity across macOS `F16`, Linux GNU ORT `QInt8`, and Linux `musl` `tract` `QInt8`.
- **Signed Weights & Zero-Download `DeterministicEmbedder` Fallback:** `CortexEngine::open` checks `CORTEX_EMBED_WEIGHTS_PATH` or `<db_parent>/toolchains/multilingual-e5-small/` (`word_embeddings.bin` + `tokenizer.model`, verified via `O_NOFOLLOW` and `toolchains.lock.json` `SHA-256`). If weights are absent, it falls back cleanly to `DeterministicEmbedder` with zero network downloads.

---

## 5. Hybrid Retrieval, `1200`-Token TR/EN BPE Budget & Delta Dedup

When an agent calls `recall_context` or triggers a prompt hook (`PreInvocation`, `UserPromptSubmit`, `before_agent_start`), `crates/cortex-core/src/retrieval.rs`, `bpe_budget.rs`, and `xml_envelope.rs` run a deterministic pipeline:

```mermaid
sequenceDiagram
    participant Client as "Agent Hook / mcp-stdio"
    participant UDS as "cortex serve (0600 UDS) or Offline Fallback"
    participant FTS as "SQLite FTS5 + BOLA/Egress JOIN"
    participant RCU as "RCU 384d + 2-Hop Graph + RRF + BPE Budget"

    Client->>UDS: "HELLO (ws_cap.token + CORTEX_EGRESS_MODE + session_id)"
    UDS->>UDS: "EUID Match + Constant-Time Token + Fail-Closed Egress (cloud_llm)"
    Client->>UDS: "RecallRequest (query, token_budget=1200)"
    UDS->>FTS: "sanitize_fts5_query + Single-Query JOIN + search_revoked_decisions_relevant"
    FTS-->>UDS: "BM25 Active Candidates + Query-Relevant Revoked Candidates"
    UDS->>RCU: "Min-Heap top_k + 2-Hop (max_degree=32) + RRF(k=60) + (session_id, uid, wal_seq) Dedup"
    RCU-->>UDS: "<= 20% Revoked Quota + >= 65% Active Quota within 1200 TR/EN BPE Tokens"
    UDS-->>Client: "128-bit OsRng Nonce XML Envelope (Full XML Entity Escaping)"
```

Key retrieval guarantees:
1. **`0600` UDS Auth, OS Peer Ancestry & Single-Query `BOLA` / `egress_mode` Isolation:** `LOCAL_PEERCRED`/`LOCAL_PEERPID` (macOS) and `SO_PEERCRED` (Linux) enforce `peer_uid == geteuid()` and inspect up to `8` peer ancestor environments (`/proc/<pid>/environ` or `sysctl` `KERN_PROCARGS2`, `<= 256 KiB`) for `CORTEX_ORIGIN_TRACE_ID` (failing closed on `Unverified`). Constant-time `.git/cortex/ws_cap.token` locks the client to a cryptographic `ws:<blake3>` workspace namespace, and `WHERE` clauses filter `namespace`, `ACTIVE`, `HUMAN_VERIFIED`/`CONSTITUTIONAL`, and `sensitivity` inside SQLite. Unless a verified local endpoint explicitly declares `strictly_local`, `local_only` nodes (and `local_only` SCIP symbols in `cortex_code.sqlite`) never leave the daemon.
2. **Live `path_globs` Filtering, `active_paths` Forwarding & `1.25x` RRF Boost (`path_globs.rs`, `md_sync.rs`, `ADR-0003`):** `md_sync.rs` preserves frontmatter `path_globs` (inline arrays or YAML block sequences) directly into synced nodes so interface-seam ADRs (`proto/**`, `openapi/**`, `migrations/**`, `infra/**`) stay scoped without manual prose duplication. Both MCP `recall_context` (`active_paths`, `maxItems: 32`), CLI `cortex recall --active-path`, and all 6 harness `PreInvocation` hooks (`hooks_common.rs::extract_hook_active_paths`, `MAX_HOOK_ACTIVE_PATHS = 16`) forward workspace-relative paths to `cortex serve`; matching nodes receive a multiplicative `PATH_GLOB_MATCH_BOOST = 1.25` RRF boost, non-matching scoped nodes are excluded (`PathGlobMatch::Excluded`), and unscoped global axioms/ADRs remain eligible unchanged.
3. **Per-Request `$CORTEX_HOME/profile.yaml` ZPD Overlay & Hardened `.cortex-pack` Router (`ADR-0003`):**
   - **Personal Cognitive Plane Overlay (`+0 MB` steady-state RAM):** `serve/backend_ops.rs` resolves `$CORTEX_HOME/profile.yaml` (fallback `~/.cortex/profile.yaml`, `<= 32 KiB`, `verify_no_symlink_chain` + `O_NOFOLLOW | O_NONBLOCK`, owner EUID check) per request during `exec_socratic` and `exec_steelman`, overlaying personal `identity`, `mastery`, and `active_growth` onto a workspace `Constitution` clone without mutating shared `ArcSwap<Constitution>`. `PersonalProfile` uses `#[serde(deny_unknown_fields)]` to reject `guardian_watch`, `axioms`, and `project_id` fail-closed.
   - **Non-Evictable `STRICT` Security Cartridge Slot & Workspace-Scoped SCIP 1-Hop (`critic.rs`):** `cortex_steelman_challenge` accepts `changed_files` (`maxItems: 64`) and calls `enrich_steelman_with_packs` using `query_one_hop_neighbors_for_files_scoped(conn, authorized_namespace, effective_egress_mode, changed_files, 32)` (strictly bound to workspace namespace and egress mode). Pack routing keeps strict **`MAX_ACTIVE_PACKS = 2`**, caps per-pack file score contributions (`MAX_FILE_GLOB_SCORE_PER_PACK = 80`, `MAX_FILE_TAG_SCORE_PER_PACK = 36`), guarantees Slot 1 for the highest-ranked matched pack aligned with a `STRICT` `guardian_watch` domain, and reports any overflow above 2 packs explicitly in `dropped_packs` / `dropped_pack_ids`.
4. **TR/EN-Aware BPE Token Budget (`DEFAULT_HOOK_TOKEN_BUDGET = 1200`):** `bpe_budget.rs` accounts for agglutinative Turkish UTF-8 token density (`ceil(ascii / 4.0) + ceil(non_ascii_chars * 1.35)` plus `40` tokens for nonce tag overhead), preventing silent prompt truncation on Turkish and mixed EN/TR decisions.
5. **Post-Budget Session `(session_id, uid, wal_seq)` Delta Deduplication (`serve/session_dedup.rs` & `stateless_fallback/dedup.rs`):** Applied **after** BPE budget selection so budget-evicted items are never falsely suppressed on later turns. `SessionDedupCache` (capped at `512` sessions / `512` items per session) scopes dedup state and deterministic 128-bit `BLAKE3_keyed` XML nonces by `(session_id, bound_namespace, effective_egress_mode, origin_trace_id)`; stateless offline hooks maintain `0700` HMAC-authenticated `.seen` markers (`30`-minute TTL, `O_NOFOLLOW | O_NONBLOCK`).
6. **Anti-Starvation `<revoked_decisions>` Quota (`<= 20%`):** `search_revoked_decisions_relevant` queries `nodes_fts` for `DEPRECATED` nodes matching the current prompt first (backfilling recent ones up to `4` items), and `xml_envelope.rs` caps `<revoked_decisions>` at `<= 20%` of the body budget (truncating individual revoked bodies at UTF-8 boundaries `<= 240` bytes) so `<active_decisions>` always receives `>= 65%` of the budget.
7. **Fail-Closed Online Auth/Timeout vs. Stateless Read-Only Offline Fallback (`commands/hooks_common.rs`, `stateless_fallback/`, `GAP-08`):** Prompt hooks fall back to stateless offline Git snapshot recall (`_genesis/constitution.yaml` and stamped `docs/adr/*.md` / `_cortex/decisions/*.md` via `O_NOFOLLOW`, verifying `policy.lock.json` and `_genesis/maintainers.toml` RBAC/veto policies fail-closed) **only** when the daemon socket path is missing or `UnixStream::connect` returns `NotFound`/`ConnectionRefused`—never on online authentication failures or `500 ms` IPC timeouts. When offline and no local stamped snapshot exists, initialized workspaces (`_genesis`, `_cortex`, `.cortex`, or `docs/adr`) emit `[CORTEX-OS WARNING: cortex serve offline — memory recall skipped; using stateless hooks only]` at most once per `(workspace, session)` while bare repositories remain silent (`{}`).

---

## 6. Bilingual (`EN` / `TR`) Deterministic `U-Gate` Ingestion

Raw utterances from `ingest-hook`, `Stop` transcript sync, or `orchestrate` pass through `crates/cortex-core/src/ugate.rs`:

1. **Turkish Unicode Correctness (`turkish_lowercase`):** Maps `İ -> i` and `I -> ı` deterministically without combining dot artifacts (`i\u{0307}`).
2. **`Step 0` Strict Order (`1 -> 2 -> 3`):**
   - *Step 1 (Questions/Speculation):* `?`, Turkish interrogatives (`mi/mı/mu/mü`), or speculative phrasing (`acaba`, `what if`, `should we`) -> `DropTentative`.
   - *Step 2 (Explicit Mandates/Bans):* `yasak`, `zorunlu`, `asla`, `must not`, `forbidden`, `never` -> `PassToUGate`.
   - *Step 3 (Transient Experiments):* `şimdilik`, `test için`, `for now`, `temporarily` -> `DropTentative`.
3. **`6` SOV / SVO Polarity Rules & Stem Shields:** Contrastive splitting (`"ise"` / `"whereas"`), consequence clipping (`", yoksa"` / `"otherwise"`), conditional `"eğer ... yoksa"` clipping, positive `-sız/-siz` adjective shield (`durumsuz`, `kilitsiz`, `bağımsız`), imperative `-ma/-me` vs. noun shield (`şema`, `okuma`, `yazma`), and `"yerine"` replacement vs. `"yerine getir*"` idiom disambiguation—combined with unit canonicalization (`5s == 5000ms`, `2 MiB == 2097152 B`) and tiered `J_stem` 4-way routing (`NoveltyQueue`, `ReinforceOnly`, `MutationQueue`, `QuarantineProvisional`).

---

## 7. Read-Only Markdown ADR Sync, Domain-Scoped RBAC/Veto (`ADR-0004`) & `policy.lock.json` v1.1 (`ADR-0003`)

`crates/cortex-core/src/md_sync.rs`, `maintainers.rs`, `adr_registry.rs`, and `policy_ratchet.rs` keep `docs/adr/*.md`, `_cortex/decisions/*.md`, recursive `.cortex/rules/**`, and workspace policies synchronized with `cortex.sqlite` (see [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md) for annotated schemas):

- **Maintainer Keyring, Domain-Scoped RBAC & Veto Policies (`_genesis/maintainers.toml`, `ADR-0004`):** Parses `<= 64 KiB` TOML via `O_NOFOLLOW | O_NONBLOCK` with a strict allowlist (top-level keys: `version`, `quorum_two_way_door`, `quorum_one_way_door`; tables: `[[maintainers]]` and `[[approval_policies]]` only; unknown keys/tables fail closed). `[[maintainers]]` accepts optional `scopes` (default `["**"]`, cap `<= 64`) and `revoked_after` (evaluated strictly against trusted wall-clock `now_iso`). `[[approval_policies]]` defines `name`, `path_globs`, `risk_tags`, `min_quorum`, `required_roles`, and `veto_roles` (caps `<= 64`). One shared `cortex-core` evaluator enforces unscoped-matches-all, symmetric glob overlap, asymmetric maintainer scope containment, distinct-signer deduplication, most-restrictive union across matching policies (monotonic ratchet over `policy.lock.json`), deny-overrides-allow veto precedence, and uniform fail-closed rejection of unsigned `/dev/tty` (even at quorum 1) across all 10 governance surfaces whenever `_genesis/maintainers.toml` exists.
- **Multi-Signature Git ADRs (`cortex_sigs`) & Domain-Separated Vetoes:** `md_sync.rs` supports additive YAML block sequence `cortex_sigs` (`{ signer, sig, decision, signed_at?, reason? }`, `MAX_ADR_SIGNATURES = 64` with pre-filtering before invoking `ssh-keygen`) while retaining backward-compatible scalar `cortex_sig`/`cortex_signer`. Non-empty `path_globs`, `risk_tags`, and `supersedes` are conditionally bound into `adr_frontmatter_bound_digest` (preserving 100% bit-for-bit compatibility with sealed `ADR-0001..ADR-0003`). Approve signatures use namespace `cortex-adr-v1`, while vetoes use distinct namespaces (`cortex-adr-veto-v1` for Git ADRs via `cortex adr veto`; `cortex-hitl-reject-v1` for SQLite HITL via `cortex reject`), preventing cross-decision replay. Cross-domain `SUPERSEDES` edges (`cortex adr supersede` / `md_sync`) enforce RBAC conjunction across both source and target ADRs.
- **`cortex adr stamp --staged`:** Opens staged files via `O_NOFOLLOW`, aborts on partial staging (`MM` index vs. worktree mismatch), and stamps canonical digests (and co-signs into `cortex_sigs` idempotently when bound digest is unchanged; clears stale signatures on content or bound-frontmatter edit) after `/dev/tty` human presence verification.
- **External ADR Registry & `PROVISIONAL` Quarantine (`adr_registry.rs`):** `cortex adr add|update|lint|audit` enforces `<= 64 KiB` per ADR, scans for Trojan-Source Bidi/zero-width Unicode controls and prompt-injection patterns (`[ERROR]`) plus non-blocking hygiene checks (`[WARN]`), strips untrusted external stamps/signatures, normalizes imported ADRs unconditionally to `epistemic_status: PROVISIONAL`, and seals `BLAKE3` digests in `_cortex/adr.lock` (`EXIT 78` on tamper).
- **Recursive `.cortex/rules/**` Scanning:** `policy_ratchet.rs`, `commands/rules_cmd.rs`, and `cortex-admin/src/dto.rs` recursively walk `.cortex/rules/**` (`.yml`/`.yaml` case-insensitive, `O_NOFOLLOW`, fail-closed `POLICY_TAMPER_DETECTED` on symlinked dirs/files, bounded depth `<= 8`, file cap `<= 512`, deterministic relative-path sort).
- **Hierarchical Policy Strictness Ratchet & `policy.lock.json` `schema_version: "1.1"` (`policy_ratchet.rs`, `ADR-0003`, `DOC-13`):** `cortex init --template <strict|balanced|startup> --parent-policy <PATH> --write-policy-lock` enforces monotonic `parent -> child` policy inheritance across all **9/9 runtime `PolicyControls`** (`max_fanout_files`, `min_ast_nodes`, `min_normalized_tokens`, `quorum_two_way_door`, `quorum_one_way_door`, `allow_inline_suppressions`, `egress_mode`, `rule_severities`, `required_axiom_ids`) and seals `constitution_blake3` (`_genesis/constitution.yaml`), recursive `rules_blake3` (`.cortex/rules/**`), `maintainers_blake3` (`_genesis/maintainers.toml`, parse-validated), and `packs_blake3` (`.cortex-pack/*.pack`) inside `policy.lock.json` (`schema_version: "1.1"`). `verify_policy_lock_nofollow` runs fail-closed (`EXIT 78`) across `serve`, `ci-check`, `approve`, `decide`, `critic`, `rules lint`, `stop_gate`, and `doctor` (`DOC-13`).

---

## 8. Self-Hosted `Cortex Relay`, E2EE Envelope, DEK Crypto-Shredding & Cartridges (`Phase P2`)

### 8.1 Self-Hosted HTTP/1.1 `Cortex Relay` (`relay/server.rs`, `relay/client.rs` & `relay/http_framing.rs`)
- **Storage & Loopback-First Guard:** Backed by a dedicated `relay.sqlite` (`PRAGMA journal_mode = WAL`, `TransactionBehavior::Immediate`) storing `relay_events` (`UNIQUE (project_id, event_id)`, `CHECK (sensitivity IN ('public', 'shareable'))`) and `relay_shred_notices` (`UNIQUE (project_id, uid, key_id)`). `validate_relay_bind_addr` refuses non-loopback bind hosts unless both `--allow-non-loopback` and at least one non-empty project token (`--token-file` `0600` non-symlink file, `CORTEX_RELAY_TOKENS`, or legacy `--token`) are configured.
- **HTTPS Non-Loopback Enforcement & Strict HTTP/1.1 Framing:** `RelayClient` rejects cleartext `http://` URLs for any non-loopback host (`RELAY_CLEARTEXT_FORBIDDEN`) and enforces strict CRLF/control-character and header-smuggling checks across URLs, tokens, `project_id`s, and HTTP/1.1 responses (`16 KiB` header cap, `1 MiB` request body cap, `4 MiB` response cap, `10s` socket timeouts). Authenticates `Authorization: Bearer <token>` (or `X-Cortex-Relay-Token`) per `project_id` via `constant_time_eq` and exposes `GET /health`, `POST /v1/projects/<id>/events`, `GET /v1/projects/<id>/events?since=<seq>&limit=<1..500>`, and `POST /v1/projects/<id>/shred`.

### 8.2 Pure-Rust `BLAKE3` E2EE, DEK Crypto-Shredding & Split-Brain Quarantine (`relay_sync.rs`)
- **`local_only` Egress & Ingress Wall (`LOCAL_ONLY_EGRESS_FORBIDDEN`):** Nodes with `sensitivity = local_only` are blocked at `export_shareable_event_from_node`, rejected by `cortex relay serve` (`HTTP 400`), and rejected on `apply_relay_event_to_engine` (both outer event metadata and decrypted inner payload).
- **Pure-Rust `BLAKE3` XOF + Encrypt-then-MAC (`EncryptedPayloadEnvelope`):** Derives separate 256-bit encryption and MAC subkeys via `blake3::derive_key` bound to `aad = "cortex-e2ee-v1|<project_id>|<event_id>|<key_id>"`, encrypts with a `24`-byte OS CSPRNG nonce and keyed `BLAKE3` XOF keystream, and authenticates `(aad, nonce, ciphertext)` with a keyed `BLAKE3` MAC verified in constant time (`E2EE_MAC_MISMATCH`).
- **`0600` Local DEK Keyring & Quorumed Cryptographic Shredding (`LocalDekKeyring`):** Stores 256-bit Data Encryption Keys in `~/.cortex/dek_keyring.json` (`0600`, `O_NOFOLLOW`, `<= 512 KiB`). `cortex sync shred` irreversibly removes `key_id` from the local keyring (`DEK_SHREDDED`) and publishes a signed/quorumed `RedactedTombstone` (`RelayEventKind::RedactedTombstone`) so peers verify shred authority and deprecate the node cleanly without needing the shredded key.
- **M-of-N Signature Verification, Split-Brain Conflict Branching & Local Re-Embedding:** Inbound events verify `content_blake3` and M-of-N maintainer signatures (`RELAY_SIGNING_NAMESPACE = "cortex-relay-v1"`) against `_genesis/maintainers.toml`. If a remote event conflicts with a local node (`existing.rev_seq >= event.rev_seq` with differing `content_blake3`, or an unverified update targets a `HUMAN_VERIFIED`/`CONSTITUTIONAL` node), CORTEX-OS never performs silent Last-Write-Wins (LWW); instead it branches the incoming payload into `<uid>::conflict::<8hex>` as `PROVISIONAL` and enqueues a `PromoteTeachRule` item in `pending_hitl_mutations`. Accepted nodes are freshly re-embedded locally (`engine.embedder().embed_passage`) into `RcuIndex`.

### 8.3 Signed Acceptance-Tested Rule & ADR Cartridges (`rule_packs.rs`)
- **Stateless Verification (`cortex rules pack verify`):** Loads `.yml`/`.json` `RulePackManifest` cartridges via `O_NOFOLLOW` (`MAX_RULE_PACK_BYTES = 512 KiB`), computes canonical `BLAKE3` signing digests (`"cortex-rule-pack-v1\0"`), **requires verified active maintainer signatures against `_genesis/maintainers.toml` by default** (explicit `--allow-unsigned` required to opt out), compiles every `PackAstRule` in-process via `ast-grep-core` (`100%` `must_catch` match rate and `0` false positives across `must_pass` fixtures), and lints bundled ADRs via `lint_adr_markdown`.
- **Quarantined Installation (`cortex rules pack install`):** Blocked in subagent sessions (`CORTEX_ORIGIN_TRACE_ID` set -> `EXIT 78`). Enforces signature verification by default (`--allow-unsigned` opt-in), atomically writes verified rules to `.cortex/rules/<id>.yml`, normalizes all bundled ADRs to `epistemic_status: PROVISIONAL` under `_cortex/decisions/<UID>.md` (stripping external stamps/signatures), and records `_cortex/pack-receipt.json` via `O_NOFOLLOW`. For full `v3.7.1` security invariants, see [Security Hardening & Trust Boundaries](./security-hardening-and-trust-boundaries.md).

---

## 9. Non-Destructive Workspace Upgrades (`cortex upgrade`) & Managed Lockfile (`ADR-0001`)

- **Managed Manifest & User Data Boundary (`.cortex/managed.lock.json`):** Tracks SHA-256 digests and `ManagedMode` (`FullTemplate` vs. `KeyManagedConstitution`) for Cortex-managed workspace templates (`upgrade/catalog.rs`, `upgrade/manifest.rs`). User Data paths (`_cortex/decisions/**`, `docs/adr/**`, `.cortex/rules/**`, `_genesis/maintainers.toml`, SQLite DBs) are strictly classified as `USER_DATA_PRESERVED` and never overwritten.
- **Atomic Backup, 3-Way Merge, `policy.lock.json` v1.0→v1.1 & Rollback (`upgrade/engine.rs`, `upgrade/merge.rs`):** Before prompting for the `/dev/tty` PIN, `cortex upgrade` fails fast if `cortex serve` is actively listening on its UDS socket (advising `cortex service stop` -> `cortex upgrade` -> `cortex service start`). It then snapshots modified files and SQLite databases out-of-tree into a `0700` `O_NOFOLLOW` per-workspace backup directory (`$CORTEX_HOME/upgrades/<ws_stem>/backups/`) with an out-of-tree recovery journal (`$CORTEX_HOME/upgrades/<ws_stem>/staging/journal.json`), keeping `<repo>/.cortex/` clean of untracked artifacts. Unmodified templates matching embedded historical hashes (`v3.5.0`, `v3.6.0`, and `v3.7.0`) upgrade cleanly (`SAFE_TEMPLATE_UPDATE`) and up-to-date entries advance `managed_version` in lockstep; intact legacy `policy.lock.json` (`1.0`) lockfiles migrate cleanly as `ADDITIVE_SCHEMA_MIGRATION` to `1.1` (preserving `effective_controls` and `hierarchy` verbatim); locally customized templates run 3-way merge with `.cortex-merge` sidecars on conflicts, while `_genesis/constitution.yaml` merges only managed keys while preserving user axioms. Any upgrade can be reverted byte-identically via `cortex upgrade --rollback [ID]` (with read-only fallback to legacy `.cortex/backups/`).

---

## 10. Scoped Human-Approved Access Grants (`ADR-0002`, `crates/cortex-cli/src/grants/`)

- **4-Tier Deny-Overrides-Allow Classifier:** Evaluates every `PreToolUse` file, patch, and bounded multi-hit shell target (`Vec<ShellTargetHit>`, `<= 64` hits) against `TIER0_MANAGED_TEMPLATE`, `TIER1_CORTEX_INVARIANT`, `TIER2_GRANTABLE` (single-file, `--recursive` folder, and bounded `GitLocalWrite` covering exact actions `add`, `commit`, `branch`, `stash`), and `TIER2_SENSITIVE_BREAK_GLASS` (5 explicit single-file ephemeral break-glass guardrails).
- **Hybrid Storage & Atomic Consumption:** Combines durable audit/lifecycle tracking in `events.sqlite` with fast `StatelessZeroModel` snapshots under `$CORTEX_HOME/grants/` (`0700` dir / `0600` files) authenticated via `BLAKE3_keyed` MAC (`grants.key`), serialized by `epoch.lock`, with atomic `O_CREAT|O_EXCL` + `flock` single-use `--once` consumption and `HEAD`-bound `Stop` receipts.
- **`<active_grants>` XML Injection & Dedup:** `PreInvocation` injects active grants into `<active_grants>` within the `1200`-token XML envelope with online/offline delta deduplication while keeping subagent sessions (`CORTEX_ORIGIN_TRACE_ID`) quarantined from minting or approving grants.
