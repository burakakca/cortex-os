# CORTEX-OS Architecture and Internal Mechanics

- **Document Scope:** Internal Data Structures, Dual-SQLite + `events.sqlite` Schema, Lock-Free `RCU` Memory Engine, `CXEMB33` / `CXSNAP34` Binary Protocols, Hybrid Retrieval (`1200`-token TR/EN BPE Budget & Delta Dedup), Bilingual `U-Gate` Ingestion Pipeline, and Maintainer-Verified ADR Sync
- **Product / Schema Version:** `v3.4.1` (`CORTEX_SCHEMA_VERSION = "3.3.0-FINAL"` — `crates/cortex-core` & `crates/cortex-cli`)
- **Navigation:** [Home (`README.md`)](../README.md) | [Features & CLI Reference](./features-and-cli-guide.md) | [Integrations & Isolation](./integrations-and-isolation.md) | [Epistemic Acceptance Gates](./epistemic-acceptance-gates.md) | [Versioning](./versioning-and-release-architecture.md)

---

## 1. Architectural Design Principles & `AX-003` Boundaries

CORTEX-OS is engineered around five strict invariants to guarantee deterministic latency, zero memory leaks, and cryptographic/epistemic integrity on developer workstations and CI runners:

1. **Single Binary, Dual Runtime Policy (`CommandInitPolicy`):** One `cortex` executable powers both the stateful memory daemon (`LazyStatefulAllowed`) and `< 15 ms` live hooks / `< 120 MB` RSS CI gates (`StatelessZeroModel`, `heavy_inits == 0`).
2. **Physical Database Separation:** Durable architectural memory (`cortex.sqlite`), high-churn reproducible `SCIP` code graphs (`cortex_code.sqlite`), and high-frequency telemetry/governance logs (`events.sqlite`) live in physically separate SQLite files.
3. **Zero-Lock Read Path (`Lock-Free RCU`):** Prompt-triggered `recall_context` queries never contend on a `Mutex` or `RwLock` with background writes or compaction.
4. **Zero `mmap` (`pread` Tensor Reads):** Instead of `mmap` (which risks `SIGBUS` under truncation or concurrent replacement), tensor weights are read deterministically via offset-based `pread` (`FileExt::read_at`), with a zero-download `DeterministicEmbedder` fallback.
5. **Fail-Closed Epistemic & Privacy Boundaries:** Subagent outputs cannot self-promote (`origin_trace_id` quarantine + `/dev/tty` 4-digit PIN), and unverified clients default strictly to `"cloud_llm"` egress mode.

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
| `hitl_approvals` | `id INTEGER` (`UNIQUE(mutation_id, reviewer_id)`) | Additive `schema_migrations` (`v1`) ledger recording multi-reviewer/channel attestations (`channel`, `signature`, `approved_at`). |
| `pending_compaction_ops` | `op_seq INTEGER` | Buffers live mutations (`UPSERT_ACTIVE\|TOMBSTONE_DEPRECATED`) arriving during background `RCU` snapshot compaction. |
| `node_access_counts` | `rowid_id INTEGER` | Durable backing store for lock-free `PagedAtomicCounter` access frequencies. |
| `outbox_queue` | `outbox_id TEXT` | Transactional queue for `NOVELTY_QUEUE`, `MUTATION_QUEUE`, and `RULE_CANDIDATE` events. |
| `transcript_watermarks` | `(conversation_id, namespace)` | Incremental byte/index watermarks (`byte_offset >= 0`) for `.jsonl` and `session-*.json` transcripts. |
| `schema_migrations` | `version INTEGER` | Tracks idempotent additive schema upgrades without breaking `CORTEX_SCHEMA_VERSION = "3.3.0-FINAL"`. |

### 2.3 `cortex_code.sqlite` SCIP Graph & `scip_symbols_fts`

- **`scip_meta` (`id = 1`):** `scip_version`, indexed `commit_sha`, and `indexed_at`.
- **`scip_symbols` (`PRIMARY KEY (file_path, symbol)`):** Workspace-relative `file_path` (enforcing `CHECK` guards against `..`, leading `/`, `\`, and `NUL`), canonical `symbol`, `kind`, `display_name`, and `doc_summary`.
- **`scip_symbols_fts` (`FTS5`):** Virtual full-text index (`symbol`, `display_name`, `file_path`, `tokenize='unicode61'`) synchronized on symbol upsert so `1M`-symbol repositories resolve symbol lookups without full-table `LIKE '%tok%'` scans.
- **`scip_relationships` & `scip_occurrences`:** `CALLS`, `IMPLEMENTS`, `REFERENCES`, `TYPE_DEF`, `EXPORTS` edges and line/column ranges queried by `Tier 2` `RISK-019-SCIP` and the `3-Hop` Chess Critic.

### 2.4 Separate `events.sqlite` Queue (`EventsStore`)

To keep high-frequency hook telemetry and token usage accounting from contending with `cortex.sqlite` cognitive transactions, `db/events_store.rs` manages an isolated `events.sqlite` database using `TransactionBehavior::Immediate`:
- Stores `governance_events` and `token_usage_events`.
- `StatelessZeroModel` hooks append compact JSONL lines (`append_event_jsonl_line`) without opening SQLite; `cortex serve` ingests them asynchronously via `ingest_jsonl_queue`.
- Supports windowed reporting (`query_token_stats(days)`) and bounded retention cleanup (`gc_older_than_days(90)` + `incremental_vacuum`).

### 2.5 Orthogonal SQLite Integrity Triggers

1. **Physical Delete Prohibition (`PHYSICAL_DELETE_FORBIDDEN`):** Any `DELETE FROM nodes` or `DELETE FROM edges` aborts immediately; lifecycle moves strictly via `ACTIVE -> DEPRECATED | ARCHIVED`.
2. **Revision-Bound HITL Lock (`trg_nodes_guard_verified_hitl`):** Any update to `HUMAN_VERIFIED` or `CONSTITUTIONAL` rows requires an `APPROVED` record in `pending_hitl_mutations` matching `target_uid = OLD.uid` and **`target_rev_seq = OLD.rev_seq`**. Because `trg_nodes_archive_revision` increments `rev_seq`, every approval is single-use.
3. **Monotonic `valid_from` (`NON_MONOTONIC_VALID_FROM`)** and **Automatic `wal_seq` Assignment** on insert/update.
4. **FTS5 Synchronization (`trg_nodes_fts_ai`, `trg_nodes_fts_au`)** keeping `nodes_fts` consistent with `nodes`.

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
- **Bounded Min-Heap `top_k` (`rcu/topk.rs`):** `search_cosine_top_k` and `search_cosine_top_k_with_floor` evaluate cosine similarity using a bounded `BinaryHeap` of `(score, idx)`, cloning only the final `top_k` winners instead of cloning and sorting every vector in memory.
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
1. **`0600` UDS Auth & Single-Query `BOLA` / `egress_mode` Isolation:** `LOCAL_PEERCRED` / `SO_PEERCRED` enforces `peer_uid == geteuid()`, constant-time `.git/cortex/ws_cap.token` locks the client to `ws:<32hex>`, and `WHERE` clauses filter `namespace`, `ACTIVE`, `HUMAN_VERIFIED`/`CONSTITUTIONAL`, and `sensitivity` inside the SQLite query. Unless a verified local endpoint explicitly declares `strictly_local`, `local_only` nodes never leave the daemon.
2. **TR/EN-Aware BPE Token Budget (`DEFAULT_HOOK_TOKEN_BUDGET = 1200`):** `bpe_budget.rs` accounts for agglutinative Turkish UTF-8 token density (`ceil(ascii / 4.0) + ceil(non_ascii_chars * 1.35)` plus `40` tokens for nonce tag overhead), preventing silent prompt truncation on Turkish and mixed EN/TR decisions.
3. **Session `(session_id, uid, wal_seq)` Delta Deduplication:** Within an active agent session, already-injected decisions at the same `wal_seq` are deduplicated so long sessions do not pay redundant context tokens turn after turn, while immediately re-injecting any decision whose `wal_seq` updates.
4. **Anti-Starvation `<revoked_decisions>` Quota (`<= 20%`):** `search_revoked_decisions_relevant` queries `nodes_fts` for `DEPRECATED` nodes matching the current prompt first (backfilling recent ones up to `4` items), and `xml_envelope.rs` caps `<revoked_decisions>` at `<= 20%` of the body budget (truncating individual revoked bodies at UTF-8 boundaries `<= 240` bytes) so `<active_decisions>` always receives `>= 65%` of the budget.
5. **Stateless Read-Only Offline Fallback (`stateless_fallback.rs`):** If `cortex serve` is offline, prompt hooks read `_genesis/constitution.yaml` and stamped `docs/adr/*.md` directly via `O_NOFOLLOW` (zero SQLite), emitting a compact `<cortex_context_<nonce>>` envelope prefixed with `[CORTEX-OS: daemon offline — stateless Git snapshot active]`.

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

## 7. Read-Only Markdown ADR Sync & Maintainer Verification

`crates/cortex-core/src/md_sync.rs` and `maintainers.rs` keep `docs/adr/*.md` synchronized with `cortex.sqlite`:

- **Maintainer Keyring (`_genesis/maintainers.toml`):** Parses active `[[maintainers]]` (`id`, `name`, `role`, `ssh-ed25519` `pubkey`, optional `revoked_after`).
- **Cryptographic Team Verification (`cortex_sig`):** In `sync_markdown_file_readonly`, if an ADR carries a valid `stamped_blake3` and `cortex_sig` (`SSHSIG` verified via `ssh-keygen -Y verify` against an active maintainer key in `_genesis/maintainers.toml`), it is accepted as `HUMAN_VERIFIED` without downgrading; unverified or external PR changes automatically downgrade to `PROVISIONAL`.
- **`cortex adr stamp --staged`:** Opens staged files via `O_NOFOLLOW`, aborts on partial staging (`MM` index vs. worktree mismatch), and stamps canonical `SHA-256` / `BLAKE3` frontmatter digests atomically after `/dev/tty` human presence verification.
