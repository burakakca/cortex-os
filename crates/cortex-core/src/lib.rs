//! CORTEX-OS `v3.3-FINAL` Core Systems & Storage Engine (`EP-01`).
//!
//! Modules:
//! - [`schema`]: Frozen `cortex.sqlite` (§4.3) and `cortex_code.sqlite` (§4.4) DDL + domain models.
//! - [`db`]: Bounded WAL `SqlitePool` enforcing `CONNECTION_INIT_PRAGMAS` on every checkout.
//! - [`tensor`]: Fairseq `+1` `sp_to_xlmr_token_id`, `active_quant_profile_id`, `pread` (`FileExt::read_at`)
//!   `F32`/`F16`/`Q8_0` word embedding tables, attention-masked mean pooling, L2 norm, and parity engine.
//! - [`rcu`]: Lock-free `ArcSwap<ActiveSnapshot>`, `1024`-slot `DeltaOverlay`, `pending_compaction_ops`
//!   race-free compaction, `rowid_id` `PagedAtomicCounter`, keyed `blake3` `snapshot.bin`, and `wal_seq` recovery.
//! - [`retrieval`]: `sanitize_fts5_query`, single-query `FTS5 JOIN` BOLA/quarantine/`egress_mode` isolation,
//!   bounded `2-hop` graph expansion, parameterless `RRF` (`k = 60`), `LRU-4096`, and XML nonce boundary.
//! - [`ipc_auth`]: Hardened `resolve_cortex_git_token_path` (`8` Git topologies), `validate_scip_relative_path`,
//!   fail-closed `resolve_client_egress_mode` (`"cloud_llm"`), and `HELLO` handshake verification.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod db;
pub mod ipc_auth;
pub mod rcu;
pub mod retrieval;
pub mod schema;
pub mod tensor;

pub use db::{
    CodeContextSymbolHit, ConnectionPragmaState, PooledConnection, SqlitePool,
    apply_connection_init_hook, query_connection_pragmas,
};
pub use ipc_auth::{
    HelloHandshake, VerifiedSession, constant_time_eq, ensure_ws_cap_token, read_ws_cap_token,
    resolve_client_egress_mode, resolve_cortex_git_token_path, validate_scip_relative_path,
    verify_hello_handshake,
};
pub use rcu::{
    ActiveSnapshot, DELTA_OVERLAY_CAPACITY, DeltaOverlay, IndexedEdge, IndexedNode,
    PagedAtomicCounter, RcuIndex, load_or_create_snapshot_key, read_verified_snapshot,
    recover_rcu_index_from_wal, write_snapshot_atomic,
};
pub use retrieval::{
    MAX_GRAPH_DEGREE, QUERY_LRU_CAPACITY, QueryLruCache, RRF_K, RecallNodeHit, RecallRequest,
    RecallResponse, RevokedDecisionHit, execute_hybrid_recall, fts5_joined_search,
    generate_csprng_nonce_hex, rrf_fuse_ranked_lists, sanitize_fts5_query, xml_escape,
};
pub use schema::{
    CORTEX_CODE_SQLITE_DDL, CORTEX_SCHEMA_VERSION, CORTEX_SQLITE_DDL, CONNECTION_INIT_PRAGMAS,
    CortexMeta, EdgeRecord, EdgeRelation, EpistemicStatus, HitlAction, NewEdge, NewNode,
    NodeRecord, NodeType, Reversibility, ScipOccurrence, ScipRelationship, ScipSymbol, Sensitivity,
    StageStatus,
};
pub use tensor::{
    DeterministicEmbedder, E5_HIDDEN_SIZE, E5_MAX_LENGTH, E5_VOCAB_SIZE, Embedder,
    HfXlmrReferenceTokenizer, PreadEmbeddingTable, QuantFormat, QuantParityEngine,
    SpFairseqTokenizer, TargetQuantBackend, XLMR_BOS_TOKEN_ID, XLMR_EOS_TOKEN_ID,
    XLMR_MASK_TOKEN_ID, XLMR_PAD_TOKEN_ID, XLMR_UNK_TOKEN_ID, active_quant_profile_id,
    attention_masked_mean_pool, cosine_similarity, l2_normalize_in_place, sp_to_xlmr_token_id,
};

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const CORTEX_VERSION: &str = "3.3.0-FINAL";

/// High-level crash-consistent hybrid memory engine uniting `cortex.sqlite`, optional
/// `cortex_code.sqlite`, `ArcSwap<ActiveSnapshot>` RCU, `QueryLruCache`, and `Embedder`.
pub struct CortexEngine {
    cortex_pool: SqlitePool,
    code_pool: Option<SqlitePool>,
    rcu: Arc<RcuIndex>,
    embedder: Arc<dyn Embedder>,
    cache: QueryLruCache,
    snapshot_path: Option<PathBuf>,
    snapshot_mac_key: Option<[u8; 32]>,
}

impl CortexEngine {
    /// Open a persistent file-backed `CortexEngine`, performing keyed `snapshot.bin` verification
    /// and global `wal_seq` forward recovery across `nodes` and `edges`.
    pub fn open(
        cortex_db_path: &Path,
        code_db_path: Option<&Path>,
        snapshot_path: Option<&Path>,
        snapshot_key_path: Option<&Path>,
        pool_size: usize,
    ) -> anyhow::Result<Self> {
        Self::open_with_embedder(
            cortex_db_path,
            code_db_path,
            snapshot_path,
            snapshot_key_path,
            pool_size,
            Arc::new(DeterministicEmbedder::default()),
        )
    }

    pub fn open_with_embedder(
        cortex_db_path: &Path,
        code_db_path: Option<&Path>,
        snapshot_path: Option<&Path>,
        snapshot_key_path: Option<&Path>,
        pool_size: usize,
        embedder: Arc<dyn Embedder>,
    ) -> anyhow::Result<Self> {
        let cortex_pool = SqlitePool::open_cortex(cortex_db_path, pool_size)?;
        let code_pool = match code_db_path {
            Some(p) => Some(SqlitePool::open_code(p, pool_size)?),
            None => None,
        };
        let mac_key = match snapshot_key_path {
            Some(kp) => Some(load_or_create_snapshot_key(kp)?),
            None => None,
        };

        let rcu = {
            let conn = cortex_pool.acquire()?;
            recover_rcu_index_from_wal(&conn, embedder.as_ref(), snapshot_path, mac_key.as_ref())?
        };

        Ok(Self {
            cortex_pool,
            code_pool,
            rcu: Arc::new(rcu),
            embedder,
            cache: QueryLruCache::default(),
            snapshot_path: snapshot_path.map(Path::to_path_buf),
            snapshot_mac_key: mac_key,
        })
    }

    /// Open an isolated in-memory `CortexEngine` (with both `cortex.sqlite` and `cortex_code.sqlite` pools).
    pub fn open_in_memory() -> rusqlite::Result<Self> {
        let cortex_pool = SqlitePool::open_cortex_in_memory(4)?;
        let code_pool = Some(SqlitePool::open_code_in_memory(4)?);
        let embedder: Arc<dyn Embedder> = Arc::new(DeterministicEmbedder::default());
        let rcu = {
            let conn = cortex_pool.acquire()?;
            recover_rcu_index_from_wal(&conn, embedder.as_ref(), None, None)?
        };
        Ok(Self {
            cortex_pool,
            code_pool,
            rcu: Arc::new(rcu),
            embedder,
            cache: QueryLruCache::default(),
            snapshot_path: None,
            snapshot_mac_key: None,
        })
    }

    pub fn cortex_pool(&self) -> &SqlitePool {
        &self.cortex_pool
    }

    pub fn code_pool(&self) -> Option<&SqlitePool> {
        self.code_pool.as_ref()
    }

    pub fn rcu(&self) -> &Arc<RcuIndex> {
        &self.rcu
    }

    pub fn embedder(&self) -> &Arc<dyn Embedder> {
        &self.embedder
    }

    pub fn cache(&self) -> &QueryLruCache {
        &self.cache
    }

    /// Insert a node into SQLite and synchronously publish to `DeltaOverlay` (excluding `PROVISIONAL`).
    pub fn insert_node(&self, new_node: &NewNode) -> rusqlite::Result<NodeRecord> {
        let conn = self.cortex_pool.acquire()?;
        let rec = db::insert_node(&conn, new_node)?;
        let indexed = IndexedNode::from_record(&rec);
        let vec = if indexed.is_live_recallable() {
            self.embedder.embed_passage(&rec.title, &rec.body)
        } else {
            Vec::new()
        };
        self.rcu.upsert_node(Some(&conn), indexed, vec, &rec.updated_at)?;
        Ok(rec)
    }

    /// Approve a HITL mutation and deprecate a node, immediately tombstoning it across SQLite,
    /// `ActiveSnapshot`, `DeltaOverlay`, and `pending_compaction_ops`.
    pub fn deprecate_node_with_approval(
        &self,
        mutation_id: &str,
        uid: &str,
        actor: &str,
        reason: &str,
        timestamp: &str,
    ) -> rusqlite::Result<NodeRecord> {
        let conn = self.cortex_pool.acquire()?;
        let existing = db::get_node_by_uid(&conn, uid)?
            .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
        if matches!(
            existing.epistemic_status,
            EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional
        ) {
            db::request_hitl_mutation(
                &conn,
                mutation_id,
                uid,
                existing.rev_seq,
                HitlAction::Deprecate,
                actor,
                reason,
                timestamp,
            )?;
            db::approve_hitl_mutation(&conn, mutation_id, timestamp)?;
        }
        let updated = db::deprecate_node(&conn, uid, timestamp, reason)?;
        self.rcu.mark_deprecated(
            Some(&conn),
            &updated.uid,
            updated.rowid_id,
            updated.wal_seq.max(0) as u64,
            timestamp,
        )?;
        Ok(updated)
    }

    pub fn insert_edge(&self, new_edge: &NewEdge) -> rusqlite::Result<EdgeRecord> {
        let conn = self.cortex_pool.acquire()?;
        let rec = db::insert_edge(&conn, new_edge)?;
        self.rcu.apply_edge_mutation(&rec);
        Ok(rec)
    }

    pub fn deprecate_edge(
        &self,
        edge_id: &str,
        valid_from: &str,
        reason: &str,
    ) -> rusqlite::Result<EdgeRecord> {
        let conn = self.cortex_pool.acquire()?;
        let rec = db::deprecate_edge(&conn, edge_id, valid_from, reason)?;
        self.rcu.apply_edge_mutation(&rec);
        Ok(rec)
    }

    pub fn compact(&self) -> rusqlite::Result<bool> {
        let conn = self.cortex_pool.acquire()?;
        self.rcu.compact(Some(&conn))
    }

    pub fn persist_snapshot(&self) -> io::Result<()> {
        let (Some(path), Some(key)) = (&self.snapshot_path, &self.snapshot_mac_key) else {
            return Ok(());
        };
        let snap = self.rcu.load_snapshot();
        write_snapshot_atomic(path, key, &snap)
    }

    pub fn active_node_count(&self, namespace: &str) -> usize {
        self.rcu.load_snapshot().active_node_count_for_namespace(namespace)
    }

    pub fn recall_context(&self, req: &RecallRequest<'_>) -> rusqlite::Result<RecallResponse> {
        execute_hybrid_recall(
            &self.cortex_pool,
            self.code_pool.as_ref(),
            &self.rcu,
            self.embedder.as_ref(),
            &self.cache,
            req,
        )
    }

    /// Execute `recall_context` and wrap the result in a `128-bit` CSPRNG `<cortex_context_<nonce>>`
    /// XML boundary with full `& < > " '` escaping.
    pub fn recall_context_xml(
        &self,
        req: &RecallRequest<'_>,
    ) -> rusqlite::Result<(RecallResponse, String)> {
        let resp = self.recall_context(req)?;
        let nonce = generate_csprng_nonce_hex().map_err(|e| {
            rusqlite::Error::ToSqlConversionFailure(Box::new(e))
        })?;
        let xml = resp.to_xml_envelope(&nonce);
        Ok((resp, xml))
    }
}
