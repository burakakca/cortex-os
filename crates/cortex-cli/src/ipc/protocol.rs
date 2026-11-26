//! Wire protocol frames for `0600` UDS IPC between `cortex serve` and CLI/MCP/hook clients.

#![forbid(unsafe_code)]

use crate::serve::rpc_admin::{
    AdminEventsPayload, AdminEventsRequest, AdminNodesRequest, AdminTokenStatsRequest,
    PromoteChallengeRequest, PromoteChallengeResponse, PromoteCommitRequest, PromoteCommitResponse,
    PromoteRejectRequest,
};
use cortex_admin::{
    AdminFinOpsReport, AdminNodeItem, AdminOverviewSnapshot, AdminPendingHitlItem, AdminRuleItem,
};
use serde::{Deserialize, Serialize};

const fn default_token_budget() -> usize {
    2048
}

fn default_one_way_door() -> String {
    "one_way_door".to_string()
}

fn default_two_way_door() -> String {
    "two_way_door".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HelloFrame {
    pub version: String,
    pub build_hash: String,
    pub schema_version: String,
    pub model_id: String,
    pub canonical_workspace_root: String,
    pub ws_cap_token: String,
    #[serde(default)]
    pub egress_mode: Option<String>,
    #[serde(default)]
    pub origin_trace_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HelloAck {
    pub ok: bool,
    pub effective_egress_mode: String,
    pub bound_namespace: String,
    pub error_code: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecallContextRequest {
    pub query: String,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default = "default_token_budget")]
    pub token_budget: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction_epoch: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecallContextResponse {
    pub xml_context: String,
    pub nonce: String,
    pub effective_egress_mode: String,
    pub bound_namespace: String,
    pub matched_nodes: usize,
    pub revoked_count: usize,
    pub code_symbols_count: usize,
    #[serde(default)]
    pub active_grants_count: usize,
    pub total_latency_us: u64,
    pub code_db_latency_us: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DaemonStatusResponse {
    pub version: String,
    pub build_version: String,
    pub git_sha: String,
    pub protocol_version: String,
    pub schema_version: String,
    pub model_id: String,
    pub effective_egress_mode: String,
    pub bound_namespace: String,
    pub uptime_secs: u64,
    pub active_nodes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SteelmanRequest {
    pub decision_summary: String,
    #[serde(default = "default_one_way_door")]
    pub reversibility: String,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SteelmanResponse {
    pub counter_thesis: String,
    pub blind_spots: Vec<String>,
    pub guardian_domains: Vec<String>,
    pub relevant_axioms: Vec<String>,
    pub prior_failures: Vec<String>,
    pub reversibility: String,
    pub requires_checklist_coverage: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dropped_pack_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TeachRuleRequest {
    pub title: String,
    pub body: String,
    #[serde(default = "default_two_way_door")]
    pub reversibility: String,
    #[serde(default)]
    pub namespace: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TeachRuleResponse {
    pub staged_uid: String,
    pub mutation_id: String,
    pub epistemic_status: String,
    pub sensitivity: String,
    pub requested_action: String,
    #[serde(default)]
    pub draft_rule_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SocraticRequest {
    pub concept: String,
    #[serde(default)]
    pub scip_symbol_opt: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SocraticResponse {
    pub concept: String,
    pub target_growth_domain: String,
    pub bridge_mastery_domains: Vec<String>,
    pub guiding_questions: Vec<String>,
    pub code_anchors: Vec<String>,
    pub synthesis_prompt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IngestTranscriptRequest {
    pub conversation_id: String,
    pub transcript_path: String,
    pub delta_text: String,
    pub new_byte_offset: u64,
    pub content_prefix_blake3: String,
    #[serde(default)]
    pub namespace: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IngestTranscriptResponse {
    pub accepted_count: usize,
    pub dropped_count: usize,
    pub watermarked_offset: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunScipRequest {
    #[serde(default)]
    pub force: bool,
    #[serde(default)]
    pub offline: bool,
    #[serde(default)]
    pub ci_ephemeral: bool,
    #[serde(default)]
    pub scip_relative_path: Option<String>,
    #[serde(default)]
    pub custom_cmd: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunScipResponse {
    pub status: String,
    pub exit_code: u8,
    pub deduplicated_singleflight: bool,
    pub debounced_cached: bool,
    pub ingested_symbols: usize,
    pub ingested_relations: usize,
    pub evicted_cache_entries: usize,
    pub cache_bytes_after: u64,
    pub node_options: String,
    pub worktree_dir: String,
    pub target_dir: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RequestAccessRequest {
    pub target: String,
    pub capability: String,
    #[serde(default)]
    pub recursive: bool,
    pub reason: String,
    #[serde(default)]
    pub suggested_duration: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RequestAccessResponse {
    pub status: String,
    pub request_id: String,
    pub tier: String,
    pub capability: String,
    pub canonical_target: String,
    pub recursive: bool,
    pub reason: String,
    pub expires_at: String,
    pub human_command: String,
    pub alternatives: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", content = "payload", rename_all = "snake_case")]
pub enum IpcRequest {
    Hello(HelloFrame),
    RecallContext(RecallContextRequest),
    SteelmanChallenge(SteelmanRequest),
    TeachRule(TeachRuleRequest),
    SocraticExplain(SocraticRequest),
    RequestAccess(RequestAccessRequest),
    IngestTranscript(IngestTranscriptRequest),
    RunScip(RunScipRequest),
    AdminOverview,
    AdminPendingHitl {
        #[serde(default)]
        limit: Option<usize>,
    },
    AdminNodes(AdminNodesRequest),
    AdminRules,
    AdminEvents(AdminEventsRequest),
    AdminTokenStats(AdminTokenStatsRequest),
    PromoteChallenge(PromoteChallengeRequest),
    PromoteCommit(PromoteCommitRequest),
    PromoteReject(PromoteRejectRequest),
    Status,
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum IpcResponse {
    Hello(HelloAck),
    RecallContext(RecallContextResponse),
    SteelmanChallenge(SteelmanResponse),
    TeachRule(TeachRuleResponse),
    SocraticExplain(SocraticResponse),
    RequestAccess(RequestAccessResponse),
    IngestTranscript(IngestTranscriptResponse),
    RunScip(RunScipResponse),
    AdminOverview(AdminOverviewSnapshot),
    AdminPendingHitl(Vec<AdminPendingHitlItem>),
    AdminNodes(Vec<AdminNodeItem>),
    AdminRules(Vec<AdminRuleItem>),
    AdminEvents(AdminEventsPayload),
    AdminTokenStats(AdminFinOpsReport),
    PromoteChallenge(PromoteChallengeResponse),
    PromoteCommit(PromoteCommitResponse),
    Status(DaemonStatusResponse),
    ShuttingDown,
    Error { code: String, message: String },
}
