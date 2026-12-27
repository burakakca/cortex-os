//! Wire protocol frames for `0600` UDS IPC between `cortex serve` and CLI/MCP/hook clients.

#![forbid(unsafe_code)]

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_model_id: Option<String>,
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
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub session_bootstrap: bool,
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
    #[serde(default)]
    pub dedup_suppressed_tokens: u64,
    pub total_latency_us: u64,
    pub code_db_latency_us: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub scip_aug_us: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub scip_aug_timed_out: bool,
    #[serde(default)]
    pub code_db_timed_out: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_db_timeout_cause: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_db_stats_complete: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_db_path_stats_state: Option<String>,
    #[serde(default)]
    pub cache_hit: bool,
    #[serde(default)]
    pub chatter_abstained: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DaemonStatusResponse {
    pub version: String,
    pub build_version: String,
    pub git_sha: String,
    pub protocol_version: String,
    pub schema_version: String,
    pub model_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embedder_mode: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft_adr_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SteelmanResponse {
    pub counter_thesis: String,
    pub blind_spots: Vec<String>,
    pub guardian_domains: Vec<String>,
    #[serde(default)]
    pub active_pack_ids: Vec<String>,
    #[serde(default)]
    pub pack_blind_spots: Vec<String>,
    pub relevant_axioms: Vec<String>,
    pub prior_failures: Vec<String>,
    pub reversibility: String,
    pub requires_checklist_coverage: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dropped_pack_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_adr_uid: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub scip_timed_out: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scip_timeout_cause: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TeachRuleRequest {
    pub title: String,
    pub body: String,
    #[serde(default = "default_two_way_door")]
    pub reversibility: String,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes_uid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub polarity_hint: Option<String>,
}

/// Top-K verified rule similarity hint returned by `cortex_teach_rule` (`ADR-0009` §3.1, §4.1).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RelatedRuleCandidateDto {
    pub uid: String,
    pub title: String,
    pub cosine: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensitivity: Option<String>,
}

/// Active verified ADR physical-unit conflict hint returned by `cortex_teach_rule`
/// (`ADR-20261223-63CB25`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TeachAdrUnitConflictDto {
    pub uid: String,
    pub title: String,
    pub dimension: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensitivity: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TeachRuleResponse {
    pub staged_uid: String,
    pub mutation_id: String,
    pub epistemic_status: String,
    pub sensitivity: String,
    pub requested_action: String,
    #[serde(default)]
    pub draft_rule_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes_uid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub polarity_hint: Option<String>,
    #[serde(default)]
    pub related_candidates: Vec<RelatedRuleCandidateDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overlapping_axioms: Vec<RelatedRuleCandidateDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub adr_unit_conflicts: Vec<TeachAdrUnitConflictDto>,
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
    #[serde(default)]
    pub is_active_growth_topic: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_axioms: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_decisions: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub scip_timed_out: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scip_timeout_cause: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct IngestTranscriptRequest {
    pub conversation_id: String,
    pub transcript_path: String,
    #[serde(default)]
    pub namespace: Option<String>,
    /// Backward-compatible additive harness discriminator (`ADR-0016` §1):
    /// `"antigravity" | "gemini-legacy" | "claude" | "cursor" | "opencode" | "pi"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    /// When `true`, the daemon validates BOLA/delta/prefilter synchronously and returns immediately
    /// after enqueueing surviving sentences onto the coalesced background ingest worker.
    #[serde(default)]
    pub async_ack: bool,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct IngestTranscriptResponse {
    pub accepted_count: usize,
    pub dropped_count: usize,
    pub watermarked_offset: u64,
    #[serde(default)]
    pub queued: bool,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub delta_bytes_scanned: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sync_deferred: bool,
    #[serde(default)]
    pub parsed_utterances: usize,
    #[serde(default)]
    pub parsed_sentences: usize,
    #[serde(default)]
    pub oversized_lines_skipped: usize,
    #[serde(default)]
    pub prefilter_dropped: usize,
    #[serde(default)]
    pub duplicate_dropped: usize,
    #[serde(default)]
    pub neural_unavailable_dropped: usize,
    #[serde(default)]
    pub subagent_quarantined: usize,
    #[serde(default)]
    pub decision_head_dropped: usize,
    #[serde(default)]
    pub shadow_staged: usize,
    #[serde(default)]
    pub escalated_conflict: usize,
    #[serde(default)]
    pub shadow_stage_errors: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub shadow_q8_decode_skips: usize,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensitivity: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunScipResponse {
    pub status: String,
    pub exit_code: u8,
    pub deduplicated_singleflight: bool,
    pub debounced_cached: bool,
    #[serde(default)]
    pub timed_out: bool,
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
    #[serde(default)]
    pub request_subagent_read: bool,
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

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdrHealthRequest {
    #[serde(default)]
    pub strict: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdrHealthResponse {
    pub report: cortex_core::AdrHealthReport,
    pub effective_egress_mode: String,
    pub bound_namespace: String,
    #[serde(default)]
    pub findings_truncated: bool,
    #[serde(default)]
    pub total_findings_before_cap: usize,
    #[serde(default)]
    pub offline_stateless: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline_advisory: Option<String>,
    #[serde(default)]
    pub total_latency_us: u64,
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
    AdrHealth(AdrHealthRequest),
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
    AdrHealth(AdrHealthResponse),
    Status(DaemonStatusResponse),
    ShuttingDown,
    Error { code: String, message: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steelman_request_preserves_n_minus_1_compatibility_with_optional_draft_adr_path() {
        let legacy: SteelmanRequest = serde_json::from_str(
            r#"{"decision_summary":"Migrate auth store","reversibility":"one_way_door"}"#,
        )
        .expect("deserialize legacy SteelmanRequest");
        assert_eq!(legacy.draft_adr_path, None);
        let serialized = serde_json::to_value(&legacy).unwrap();
        assert!(serialized.get("draft_adr_path").is_none());

        let with_draft = SteelmanRequest {
            decision_summary: "Audit draft ADR".to_string(),
            reversibility: "one_way_door".to_string(),
            namespace: Some("ws:demo".to_string()),
            changed_files: vec!["src/auth.rs".to_string()],
            draft_adr_path: Some("docs/adr/ADR-20261223-4A6AF8-draft.md".to_string()),
        };
        let round: SteelmanRequest =
            serde_json::from_str(&serde_json::to_string(&with_draft).unwrap()).unwrap();
        assert_eq!(round, with_draft);
    }

    #[test]
    fn teach_rule_wire_frames_preserve_backwards_compat_and_v5_fields() {
        // Legacy request without `supersedes_uid` / `polarity_hint` deserializes cleanly.
        let legacy_req: TeachRuleRequest = serde_json::from_str(
            r#"{"title":"Use bound SQL","body":"Never interpolate SQL.","reversibility":"one_way_door"}"#,
        )
        .expect("deserialize legacy TeachRuleRequest");
        assert_eq!(legacy_req.supersedes_uid, None);
        assert_eq!(legacy_req.polarity_hint, None);
        let serialized_legacy = serde_json::to_value(&legacy_req).unwrap();
        assert!(serialized_legacy.get("supersedes_uid").is_none());
        assert!(serialized_legacy.get("polarity_hint").is_none());

        // Schema v5 request round-trips `supersedes_uid` + `polarity_hint`.
        let v5_req = TeachRuleRequest {
            title: "Use Postgres".into(),
            body: "Migrate away from MySQL.".into(),
            reversibility: "one_way_door".into(),
            namespace: Some("ws:demo".into()),
            supersedes_uid: Some("RULE-OLD-1".into()),
            polarity_hint: Some("revocation".into()),
        };
        let v5_round: TeachRuleRequest =
            serde_json::from_str(&serde_json::to_string(&v5_req).unwrap()).unwrap();
        assert_eq!(v5_round, v5_req);

        // Legacy response without v5 fields deserializes cleanly with empty `related_candidates`.
        let legacy_resp: TeachRuleResponse = serde_json::from_str(
            r#"{"staged_uid":"RULE-1","mutation_id":"HITL-1","epistemic_status":"PROVISIONAL","sensitivity":"local_only","requested_action":"PROMOTE_TEACH_RULE"}"#,
        )
        .expect("deserialize legacy TeachRuleResponse");
        assert_eq!(legacy_resp.supersedes_uid, None);
        assert_eq!(legacy_resp.polarity_hint, None);
        assert!(legacy_resp.related_candidates.is_empty());
        assert!(legacy_resp.overlapping_axioms.is_empty());

        // Schema v5 response round-trips `related_candidates`, `overlapping_axioms`, `supersedes_uid`, and `polarity_hint`.
        let v5_resp = TeachRuleResponse {
            staged_uid: "RULE-NEW-2".into(),
            mutation_id: "HITL-TEACH-2".into(),
            epistemic_status: "PROVISIONAL".into(),
            sensitivity: "local_only".into(),
            requested_action: "PROMOTE_TEACH_RULE".into(),
            draft_rule_path: None,
            supersedes_uid: Some("RULE-OLD-1".into()),
            polarity_hint: Some("negative".into()),
            related_candidates: vec![RelatedRuleCandidateDto {
                uid: "RULE-OLD-1".into(),
                title: "Legacy MySQL rule".into(),
                cosine: 0.91,
                sensitivity: Some("public".into()),
            }],
            overlapping_axioms: vec![RelatedRuleCandidateDto {
                uid: "AX-001".into(),
                title: "Constitutional Axiom AX-001".into(),
                cosine: 0.88,
                sensitivity: Some("public".into()),
            }],
            adr_unit_conflicts: Vec::new(),
        };
        let v5_resp_round: TeachRuleResponse =
            serde_json::from_str(&serde_json::to_string(&v5_resp).unwrap()).unwrap();
        assert_eq!(v5_resp_round, v5_resp);
    }

    #[test]
    fn socratic_response_preserves_n1_backwards_compat_and_additive_grounded_fields() {
        let legacy: SocraticResponse = serde_json::from_str(
            r#"{"concept":"RCU","target_growth_domain":"Rust (target: ARCHITECT)","bridge_mastery_domains":["TS (SENIOR)"],"guiding_questions":["Q1"],"code_anchors":["sym"],"synthesis_prompt":"bridge"}"#,
        )
        .expect("deserialize legacy SocraticResponse");
        assert!(!legacy.is_active_growth_topic);
        assert!(legacy.related_axioms.is_empty());
        assert!(legacy.related_decisions.is_empty());
        let legacy_val = serde_json::to_value(&legacy).unwrap();
        assert!(legacy_val.get("related_axioms").is_none());
        assert!(legacy_val.get("related_decisions").is_none());

        let grounded = SocraticResponse {
            concept: "Lock-Free RCU".into(),
            target_growth_domain: "Rust (target: ARCHITECT)".into(),
            bridge_mastery_domains: vec!["Systems (SENIOR_PLUS)".into()],
            guiding_questions: vec!["Q1".into(), "Q2".into(), "Q3".into()],
            code_anchors: vec!["RcuIndex".into()],
            synthesis_prompt: "Active-growth bridge".into(),
            is_active_growth_topic: true,
            related_axioms: vec!["[AX-001] Bound SQL".into()],
            related_decisions: vec!["[ADR-0001] RCU snapshots".into()],
            scip_timed_out: false,
            scip_timeout_cause: None,
        };
        let round: SocraticResponse =
            serde_json::from_str(&serde_json::to_string(&grounded).unwrap()).unwrap();
        assert_eq!(round, grounded);
    }

    #[test]
    fn run_scip_wire_frames_preserve_backwards_compat_for_timeout_and_timed_out() {
        let legacy_req: RunScipRequest =
            serde_json::from_str(r#"{"force":true,"offline":true}"#).unwrap();
        assert_eq!(legacy_req.timeout_secs, None);
        assert_eq!(legacy_req.sensitivity, None);
        let serialized_legacy = serde_json::to_value(&legacy_req).unwrap();
        assert!(serialized_legacy.get("timeout_secs").is_none());
        assert!(serialized_legacy.get("sensitivity").is_none());

        let with_timeout = RunScipRequest {
            force: true,
            offline: true,
            timeout_secs: Some(600),
            sensitivity: Some("local_only".to_string()),
            ..Default::default()
        };
        let req_round: RunScipRequest =
            serde_json::from_str(&serde_json::to_string(&with_timeout).unwrap()).unwrap();
        assert_eq!(req_round, with_timeout);

        let legacy_resp: RunScipResponse = serde_json::from_str(
            r#"{"status":"ok","exit_code":0,"deduplicated_singleflight":false,"debounced_cached":false,"ingested_symbols":4,"ingested_relations":2,"evicted_cache_entries":0,"cache_bytes_after":128,"node_options":"","worktree_dir":"/tmp/wt","target_dir":"/tmp/tg","message":"ok"}"#,
        )
        .unwrap();
        assert!(!legacy_resp.timed_out);
    }

    #[test]
    fn request_access_wire_frame_defaults_and_roundtrips_request_subagent_read() {
        let legacy: RequestAccessRequest = serde_json::from_str(
            r#"{"target":".github/workflows/ci.yml","capability":"fs_read","reason":"Audit CI"}"#,
        )
        .expect("deserialize legacy RequestAccessRequest");
        assert!(!legacy.request_subagent_read);

        let hinted = RequestAccessRequest {
            target: ".github/workflows/ci.yml".into(),
            capability: "fs_read".into(),
            recursive: false,
            reason: "Subagent audit".into(),
            suggested_duration: Some("15m".into()),
            session_id: None,
            request_subagent_read: true,
        };
        let round: RequestAccessRequest =
            serde_json::from_str(&serde_json::to_string(&hinted).unwrap()).unwrap();
        assert_eq!(round, hinted);
    }

    #[test]
    fn adr_health_wire_frames_default_and_roundtrip_compatibly() {
        let default_req: AdrHealthRequest = serde_json::from_str("{}").expect("empty req");
        assert!(!default_req.strict);
        assert!(default_req.namespace.is_none());

        let req = IpcRequest::AdrHealth(AdrHealthRequest {
            strict: true,
            namespace: Some("ws:abc123".to_string()),
        });
        let req_json = serde_json::to_string(&req).unwrap();
        assert!(req_json.contains("\"op\":\"adr_health\""), "{req_json}");
        let req_round: IpcRequest = serde_json::from_str(&req_json).unwrap();
        match req_round {
            IpcRequest::AdrHealth(r) => {
                assert!(r.strict);
                assert_eq!(r.namespace.as_deref(), Some("ws:abc123"));
            }
            other => panic!("unexpected variant: {other:?}"),
        }

        let resp = IpcResponse::AdrHealth(AdrHealthResponse {
            report: cortex_core::adr_health::AdrHealthReport {
                ok: true,
                strict: false,
                summary: cortex_core::adr_health::AdrHealthSummary {
                    docs_adr_present: true,
                    total_files: 1,
                    active_sealed_adrs: 1,
                    provisional_adrs: 0,
                    superseded_or_deprecated_adrs: 0,
                    local_only_skipped_adrs: 0,
                    enforced_in_ci_adrs: 0,
                    advisory_enforced_adrs: 0,
                    error_count: 0,
                    warning_count: 0,
                    info_count: 0,
                    db_sync_status: cortex_core::adr_health::DbSyncStatus::Checked,
                    scip_status: cortex_core::adr_health::ScipHealthStatus::Fresh,
                    git_log_truncated: false,
                    shallow_repo: false,
                    scip_detail: None,
                    scip_timed_out: false,
                    scip_timeout_cause: None,
                    db_detail: None,
                    vanilla_mode: false,
                    vanilla_adrs: 0,
                    resolved_adr_dir: None,
                },
                findings: Vec::new(),
                enforcement_badges: Vec::new(),
            },
            effective_egress_mode: "cloud_llm".to_string(),
            bound_namespace: "ws:abc123".to_string(),
            findings_truncated: false,
            total_findings_before_cap: 0,
            offline_stateless: false,
            offline_advisory: None,
            total_latency_us: 42,
        });
        let resp_json = serde_json::to_string(&resp).unwrap();
        assert!(resp_json.contains("\"kind\":\"adr_health\""), "{resp_json}");
        assert!(!resp_json.contains("offline_advisory"), "{resp_json}");
        let resp_round: IpcResponse = serde_json::from_str(&resp_json).unwrap();
        match resp_round {
            IpcResponse::AdrHealth(r) => {
                assert!(r.report.ok);
                assert_eq!(r.effective_egress_mode, "cloud_llm");
                assert_eq!(r.bound_namespace, "ws:abc123");
                assert!(r.offline_advisory.is_none());
            }
            other => panic!("unexpected variant: {other:?}"),
        }
    }
}
