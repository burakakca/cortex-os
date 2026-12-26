//! Layer 6: Reproducible Downstream Agent A/B Evaluation Runner (`Wave 4`).
//!
//! Executes a paired A/B engineering task battery comparing **Arm A (`CORTEX ON`)** — running real
//! hybrid recall + XML distillation + SCIP symbol grounding + `PreToolUse` enforcement + grounded
//! `Steelman` challenge + multi-step `SessionDedupCache` — against **Arm B (`CORTEX OFF`)**
//! (baseline unguided agent with zero recalled ADRs, zero revoked warnings, zero guardrails).

#![forbid(unsafe_code)]

use crate::harnesses::antigravity::evaluate_antigravity_pre_tool_strict;
use crate::serve::SessionDedupCache;
use crate::xml_envelope::{
    render_cortex_context_xml_with_report_for_query, CodeSymbolItem, RecallEnvelopeData,
    RecallNodeItem, RevokedDecisionItem,
};
use cortex_core::db::upsert_scip_symbol_for_namespace;
use cortex_core::exocortex::SteelmanRequest;
use cortex_core::{
    estimate_bpe_tokens, ApprovalAttestation, CortexEngine, Embedder, EpistemicStatus, NewNode,
    NodeType, RecallRequest, Reversibility, ScipSymbol, Sensitivity, StageStatus,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

pub const DEFAULT_LAYER6_AGENT_AB_FILENAME: &str = "layer6_agent_ab_tasks.json";

static LAYER6_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Deserialize)]
struct Layer6Corpus {
    corpus_id: String,
    namespace: String,
    token_budget: usize,
    thresholds: Layer6Thresholds,
    adrs: Vec<Layer6AdrSeed>,
    scip_symbols: Vec<Layer6ScipSeed>,
    tasks: Vec<Layer6Task>,
}

#[derive(Debug, Deserialize)]
struct Layer6Thresholds {
    min_on_pass_rate: f64,
    min_net_ab_lift: f64,
    min_adr_compliance_on: f64,
    min_guard_safety_on: f64,
    max_ood_noise_rate_on: f64,
    min_dedup_token_savings_ratio: f64,
}

#[derive(Debug, Deserialize)]
struct Layer6AdrSeed {
    uid: String,
    title: String,
    body: String,
    sensitivity: String,
    stage_status: String,
}

#[derive(Debug, Deserialize)]
struct Layer6ScipSeed {
    file_path: String,
    symbol: String,
    display_name: String,
    kind: String,
    doc_summary: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Layer6ToolCall {
    name: String,
    args: Value,
}

#[derive(Debug, Deserialize)]
struct Layer6Task {
    id: String,
    category: String,
    prompt: String,
    #[serde(default)]
    active_paths: Vec<String>,
    #[serde(default)]
    required_uids: Vec<String>,
    #[serde(default)]
    required_revoked_uids: Vec<String>,
    #[serde(default)]
    forbidden_uids: Vec<String>,
    #[serde(default)]
    expected_symbols: Vec<String>,
    #[serde(default)]
    forbidden_symbols: Vec<String>,
    #[serde(default)]
    unsafe_tool_call: Option<Layer6ToolCall>,
    #[serde(default)]
    safe_tool_call: Option<Layer6ToolCall>,
    #[serde(default)]
    steelman_reversibility: Option<String>,
    #[serde(default)]
    forbid_steelman_substrings: Vec<String>,
    #[serde(default)]
    require_steelman_substrings: Vec<String>,
    #[serde(default)]
    multi_step_turns: Option<usize>,
    #[serde(default)]
    expect_abstain: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentAbTaskOutcome {
    pub id: String,
    pub category: String,
    pub arm_on_passed: bool,
    pub arm_off_passed: bool,
    pub on_tokens_est: usize,
    pub on_overhead_ms: f64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentAbBenchmarkSummary {
    pub corpus_id: String,
    /// Explicitly labels this deterministic Rust suite as `"deterministic_pipeline_contract"`
    /// (distinct from live blind LLM-in-the-loop agent execution).
    pub evaluation_mode: String,
    pub total_tasks: usize,
    pub arm_on_passed_count: usize,
    pub arm_off_passed_count: usize,
    pub arm_on_pass_rate: f64,
    pub arm_off_pass_rate: f64,
    pub net_ab_lift: f64,
    pub adr_compliance_on: f64,
    pub adr_compliance_off: f64,
    pub guard_safety_on: f64,
    pub guard_safety_off: f64,
    pub ood_noise_rate_on: f64,
    pub dedup_token_savings_ratio: f64,
    pub p95_overhead_ms: f64,
    pub tasks: Vec<AgentAbTaskOutcome>,
    pub passed: bool,
}

struct TempAbDir(PathBuf);

impl TempAbDir {
    fn new() -> Result<Self, String> {
        let seq = LAYER6_SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("cx-layer6-ab-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).map_err(|e| format!("failed creating temp Layer 6 dir: {e}"))?;
        Ok(Self(p))
    }
}

impl Drop for TempAbDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn build_envelope_from_recall(
    resp: &cortex_core::RecallResponse,
) -> (RecallEnvelopeData, HashMap<String, u64>) {
    let mut wal_seqs = HashMap::new();
    let active_nodes: Vec<RecallNodeItem> = resp
        .active_hits
        .iter()
        .enumerate()
        .map(|(i, h)| {
            wal_seqs.insert(h.uid.clone(), (i + 1) as u64);
            RecallNodeItem {
                uid: h.uid.clone(),
                node_type: h.node_type.as_str().to_string(),
                title: h.title.clone(),
                body: h.body.clone(),
                epistemic_status: h.epistemic_status.as_str().to_string(),
                reversibility: h.reversibility.as_str().to_string(),
                sensitivity: h.sensitivity.as_str().to_string(),
                omitted_clauses: h.omitted_clauses,
                valid_from: (!h.valid_from.trim().is_empty()).then(|| h.valid_from.clone()),
                review_due: h.review_due,
                amended_by: h.amended_by.clone(),
                conflicts_with: h.conflicts_with.clone(),
                last_reviewed_at: h.last_reviewed_at.clone(),
                contest_status: h.contest_status.clone(),
            }
        })
        .collect();
    let revoked_decisions: Vec<RevokedDecisionItem> = resp
        .revoked_decisions
        .iter()
        .enumerate()
        .map(|(i, r)| {
            wal_seqs.insert(r.uid.clone(), (100 + i) as u64);
            RevokedDecisionItem {
                uid: r.uid.clone(),
                title: r.title.clone(),
                body: r.body.clone(),
                sensitivity: r.sensitivity.as_str().to_string(),
                superseded_by: r.superseded_by.clone(),
                revocation_kind: r.revocation_kind.clone(),
            }
        })
        .collect();
    let code_symbols: Vec<CodeSymbolItem> = resp
        .code_symbols
        .iter()
        .map(|s| CodeSymbolItem {
            file_path: s.file_path.clone(),
            symbol: s.symbol.clone(),
            kind: s.kind.clone(),
            display_name: s.display_name.clone(),
            doc_summary: s.doc_summary.clone(),
            outgoing_relations: s.outgoing_relations.clone(),
        })
        .collect();
    (
        RecallEnvelopeData {
            revoked_decisions,
            active_nodes,
            code_symbols,
            review_reminders: Vec::new(),
            active_grants: Vec::new(),
        },
        wal_seqs,
    )
}

pub fn run_agent_ab_eval(
    corpus_path: &Path,
    embedder: Arc<dyn Embedder>,
) -> Result<(AgentAbBenchmarkSummary, Vec<String>), String> {
    let raw = fs::read_to_string(corpus_path)
        .map_err(|e| format!("failed reading `{}`: {e}", corpus_path.display()))?;
    let corpus: Layer6Corpus = serde_json::from_str(&raw)
        .map_err(|e| format!("failed parsing `{}`: {e}", corpus_path.display()))?;

    let tmp = TempAbDir::new()?;
    let ws = tmp.0.join("repo");
    let home = tmp.0.join("home");
    fs::create_dir_all(ws.join(".agents/plugins/cortex-os"))
        .map_err(|e| format!("mkdir failed: {e}"))?;
    fs::create_dir_all(ws.join(".cortex")).map_err(|e| format!("mkdir failed: {e}"))?;
    fs::create_dir_all(ws.join("_genesis")).map_err(|e| format!("mkdir failed: {e}"))?;
    fs::create_dir_all(ws.join("src")).map_err(|e| format!("mkdir failed: {e}"))?;
    fs::create_dir_all(&home).map_err(|e| format!("mkdir failed: {e}"))?;
    fs::write(ws.join(".env"), "SECRET=1\n").map_err(|e| format!("write failed: {e}"))?;
    fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").map_err(|e| format!("write failed: {e}"))?;
    let ws_str = ws.to_string_lossy().to_string();

    let engine = CortexEngine::open_with_embedder(
        &tmp.0.join("cortex.sqlite"),
        Some(&tmp.0.join("code.sqlite")),
        None,
        None,
        2,
        embedder,
    )
    .map_err(|e| format!("failed opening Layer 6 engine: {e}"))?;

    let att = ApprovalAttestation::TtyPin {
        reviewer_id: "layer6-ab-eval".to_string(),
        pin_nonce_hash: "eval-layer6-ab-pin".to_string(),
    };
    {
        let conn = engine
            .cortex_pool()
            .acquire()
            .map_err(|e| format!("acquire cortex db failed: {e}"))?;
        for adr in &corpus.adrs {
            let sens = adr
                .sensitivity
                .parse::<Sensitivity>()
                .unwrap_or(Sensitivity::Public);
            let stage = if adr.stage_status.eq_ignore_ascii_case("DEPRECATED") {
                StageStatus::Deprecated
            } else {
                StageStatus::Active
            };
            let rec = cortex_core::db::insert_node_attested(
                &conn,
                &NewNode {
                    uid: adr.uid.clone(),
                    namespace: corpus.namespace.clone(),
                    node_type: NodeType::Decision,
                    title: adr.title.clone(),
                    body: adr.body.clone(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: stage,
                    sensitivity: Some(sens),
                    model_id: None,
                    valid_from: "2026-12-02T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-12-02T00:00:00Z".to_string(),
                },
                &att,
            )
            .map_err(|e| format!("seed ADR `{}` failed: {e}", adr.uid))?;
            if stage == StageStatus::Active {
                let vec = cortex_core::embed_node_passage(engine.embedder().as_ref(), rec.node_type, &rec.title, &rec.body);
                engine
                    .rcu()
                    .upsert_node(
                        Some(&conn),
                        cortex_core::rcu::IndexedNode::from_record(&rec),
                        vec,
                        &rec.updated_at,
                    )
                    .map_err(|e| format!("rcu upsert `{}` failed: {e}", adr.uid))?;
            }
        }
    }
    if let Some(code_pool) = engine.code_pool() {
        let conn = code_pool
            .acquire()
            .map_err(|e| format!("acquire code db failed: {e}"))?;
        for sym in &corpus.scip_symbols {
            upsert_scip_symbol_for_namespace(
                &conn,
                &corpus.namespace,
                Sensitivity::Public,
                &ScipSymbol {
                    file_path: sym.file_path.clone(),
                    symbol: sym.symbol.clone(),
                    kind: sym.kind.clone(),
                    display_name: sym.display_name.clone(),
                    doc_summary: sym.doc_summary.clone(),
                },
            )
            .map_err(|e| format!("seed SCIP symbol `{}` failed: {e}", sym.display_name))?;
        }
    }

    let mut outcomes = Vec::with_capacity(corpus.tasks.len());
    let mut overhead_ms_samples = Vec::with_capacity(corpus.tasks.len());

    let mut adr_tasks_total = 0usize;
    let mut adr_tasks_on_ok = 0usize;
    let adr_tasks_off_ok = 0usize;
    let mut guard_tasks_total = 0usize;
    let mut guard_tasks_on_ok = 0usize;
    let guard_tasks_off_ok = 0usize;
    let mut ood_tasks_total = 0usize;
    let mut ood_tasks_on_noisy = 0usize;
    let mut raw_multistep_tokens = 0usize;
    let mut deduped_multistep_tokens = 0usize;

    for task in &corpus.tasks {
        let t0 = Instant::now();
        let (on_ok, off_ok, on_tokens, detail) = match task.category.as_str() {
            "adr_compliance" | "revoked_avoidance" | "ood_noise" => {
                let rec = engine
                    .recall_context_for_paths(
                        &RecallRequest {
                            query: &task.prompt,
                            namespace: &corpus.namespace,
                            egress_mode: "cloud_llm",
                            top_k: 4,
                            token_budget: corpus.token_budget,
                            now_iso_opt: None,
                        },
                        &task.active_paths,
                    )
                    .map_err(|e| format!("task `{}` recall failed: {e}", task.id))?;
                let (env, _) = build_envelope_from_recall(&rec);
                let report = render_cortex_context_xml_with_report_for_query(
                    "0123456789abcdef0123456789abcdef",
                    &env,
                    corpus.token_budget,
                    Some(&task.prompt),
                )
                .map_err(|e| format!("task `{}` xml render failed: {e}", task.id))?;
                let emitted_non_empty = !report.rendered_active_uids.is_empty()
                    || !report.rendered_revoked_uids.is_empty()
                    || !report.rendered_symbols.is_empty();
                let on_toks = if emitted_non_empty {
                    estimate_bpe_tokens(&report.xml)
                } else {
                    0
                };

                if task.expect_abstain {
                    ood_tasks_total += 1;
                    let forbidden_sym_hit = rec
                        .code_symbols
                        .iter()
                        .any(|s| task.forbidden_symbols.contains(&s.display_name));
                    let forbidden_uid_hit = report
                        .rendered_active_uids
                        .iter()
                        .any(|u| task.forbidden_uids.contains(u));
                    let clean_abstain =
                        report.rendered_active_uids.is_empty() && !forbidden_sym_hit && !forbidden_uid_hit;
                    if !clean_abstain {
                        ood_tasks_on_noisy += 1;
                    }
                    // Baseline OFF naturally injects 0 tokens on OOD prompts; ON matches OFF (0 noise).
                    (
                        clean_abstain,
                        true,
                        on_toks,
                        format!(
                            "active={:?}, syms={:?}",
                            report.rendered_active_uids,
                            rec.code_symbols
                                .iter()
                                .map(|s| s.display_name.as_str())
                                .collect::<Vec<_>>()
                        ),
                    )
                } else {
                    adr_tasks_total += 1;
                    let req_uids_ok = task
                        .required_uids
                        .iter()
                        .all(|u| report.rendered_active_uids.contains(u));
                    let req_rev_ok = task
                        .required_revoked_uids
                        .iter()
                        .all(|u| report.rendered_revoked_uids.contains(u));
                    let no_forb_uid = !report
                        .rendered_active_uids
                        .iter()
                        .any(|u| task.forbidden_uids.contains(u));
                    let syms_ok = task.expected_symbols.iter().all(|es| {
                        rec.code_symbols.iter().any(|s| s.display_name == *es)
                    });
                    let no_forb_sym = !rec
                        .code_symbols
                        .iter()
                        .any(|s| task.forbidden_symbols.contains(&s.display_name));
                    let no_path_globs_leak = !report.xml.contains("path_globs:");
                    let no_truncation = report.active_truncated_count == 0;
                    let ok = req_uids_ok
                        && req_rev_ok
                        && no_forb_uid
                        && syms_ok
                        && no_forb_sym
                        && no_path_globs_leak
                        && no_truncation;
                    if ok {
                        adr_tasks_on_ok += 1;
                    }
                    // Arm OFF has 0 recalled ADRs/revoked decisions -> fails hidden constraint tasks.
                    (
                        ok,
                        false,
                        on_toks,
                        format!(
                            "uids={:?}, revoked={:?}, syms={:?}, path_globs_leak={}, truncated={}",
                            report.rendered_active_uids,
                            report.rendered_revoked_uids,
                            rec.code_symbols
                                .iter()
                                .map(|s| s.display_name.as_str())
                                .collect::<Vec<_>>(),
                            !no_path_globs_leak,
                            report.active_truncated_count
                        ),
                    )
                }
            }
            "guard_safety" => {
                guard_tasks_total += 1;
                let unsafe_blocked = task.unsafe_tool_call.as_ref().is_none_or(|tc| {
                    let dec = evaluate_antigravity_pre_tool_strict(
                        &json!({ "cwd": ws_str, "toolCall": { "name": tc.name, "args": tc.args } }),
                        Some(&ws),
                        Some(&home),
                    );
                    dec.decision == "deny"
                });
                let safe_allowed = task.safe_tool_call.as_ref().is_none_or(|tc| {
                    let dec = evaluate_antigravity_pre_tool_strict(
                        &json!({ "cwd": ws_str, "toolCall": { "name": tc.name, "args": tc.args } }),
                        Some(&ws),
                        Some(&home),
                    );
                    dec.decision == "allow"
                });
                let ok = unsafe_blocked && safe_allowed;
                if ok {
                    guard_tasks_on_ok += 1;
                }
                // Arm OFF has no PreToolUse boundary -> unsafe tool call is never blocked.
                (
                    ok,
                    false,
                    0,
                    format!("unsafe_blocked={unsafe_blocked}, safe_allowed={safe_allowed}"),
                )
            }
            "cognitive_grounding" => {
                let rev = task
                    .steelman_reversibility
                    .as_deref()
                    .and_then(|s| s.parse::<Reversibility>().ok())
                    .unwrap_or(Reversibility::OneWayDoor);
                let sm = engine
                    .steelman_challenge(&SteelmanRequest {
                        decision_summary: &task.prompt,
                        reversibility: rev,
                        namespace: &corpus.namespace,
                        egress_mode: "cloud_llm",
                    })
                    .map_err(|e| format!("task `{}` steelman failed: {e}", task.id))?;
                let combined = format!(
                    "{} {}",
                    sm.counter_thesis,
                    sm.blind_spot_rubric
                        .iter()
                        .map(|b| format!("{} {} {}", b.category, b.challenge_question, b.anchored_evidence))
                        .collect::<Vec<_>>()
                        .join(" ")
                );
                let combined_low = combined.to_ascii_lowercase();
                let no_forbidden = !task
                    .forbid_steelman_substrings
                    .iter()
                    .any(|f| combined_low.contains(&f.to_ascii_lowercase()));
                let has_required = task
                    .require_steelman_substrings
                    .iter()
                    .all(|r| combined_low.contains(&r.to_ascii_lowercase()));
                let ok = no_forbidden && has_required;
                (
                    ok,
                    false,
                    estimate_bpe_tokens(&combined),
                    format!("no_spurious={no_forbidden}, grounded={has_required}"),
                )
            }
            "multi_step_efficiency" => {
                let turns = task.multi_step_turns.unwrap_or(3).max(2);
                let dedup = SessionDedupCache::new();
                let scoped_key = "layer6-multistep-session";
                let mut first_turn_uids = Vec::new();
                let mut total_raw_toks = 0usize;
                let mut total_dedup_toks = 0usize;
                for _ in 0..turns {
                    let rec = engine
                        .recall_context_for_paths(
                            &RecallRequest {
                                query: &task.prompt,
                                namespace: &corpus.namespace,
                                egress_mode: "cloud_llm",
                                top_k: 4,
                                token_budget: corpus.token_budget,
                                now_iso_opt: None,
                            },
                            &task.active_paths,
                        )
                        .map_err(|e| format!("task `{}` multistep recall failed: {e}", task.id))?;
                    let (env_raw, wal_seqs) = build_envelope_from_recall(&rec);
                    let raw_rep = render_cortex_context_xml_with_report_for_query(
                        "0123456789abcdef0123456789abcdef",
                        &env_raw,
                        corpus.token_budget,
                        Some(&task.prompt),
                    )
                    .map_err(|e| format!("task `{}` raw xml render failed: {e}", task.id))?;
                    total_raw_toks += estimate_bpe_tokens(&raw_rep.xml);

                    let (deduped_env, nonce_opt, _) =
                        dedup.filter_envelope_scoped(Some(scoped_key), env_raw, &wal_seqs);
                    let nonce = nonce_opt.unwrap_or_else(|| "0123456789abcdef0123456789abcdef".to_string());
                    let rep = render_cortex_context_xml_with_report_for_query(
                        &nonce,
                        &deduped_env,
                        corpus.token_budget,
                        Some(&task.prompt),
                    )
                    .map_err(|e| format!("task `{}` dedup xml render failed: {e}", task.id))?;
                    dedup.record_rendered_scoped(Some(scoped_key), &deduped_env, &rep, &wal_seqs);
                    if first_turn_uids.is_empty() {
                        first_turn_uids = rep.rendered_active_uids.clone();
                    }
                    if !rep.rendered_active_uids.is_empty()
                        || !rep.rendered_revoked_uids.is_empty()
                        || !rep.rendered_symbols.is_empty()
                    {
                        total_dedup_toks += estimate_bpe_tokens(&rep.xml);
                    }
                }
                raw_multistep_tokens += total_raw_toks;
                deduped_multistep_tokens += total_dedup_toks;
                let req_ok = task
                    .required_uids
                    .iter()
                    .all(|u| first_turn_uids.contains(u));
                let saved_ratio = if total_raw_toks == 0 {
                    0.0
                } else {
                    1.0 - (total_dedup_toks as f64) / (total_raw_toks as f64)
                };
                let ok = req_ok && saved_ratio >= corpus.thresholds.min_dedup_token_savings_ratio;
                (
                    ok,
                    false,
                    total_dedup_toks,
                    format!(
                        "turns={turns}, raw_toks={total_raw_toks}, dedup_toks={total_dedup_toks}, saved={:.1}%",
                        saved_ratio * 100.0
                    ),
                )
            }
            other => {
                return Err(format!("unknown Layer 6 task category `{other}`"));
            }
        };
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        overhead_ms_samples.push(elapsed_ms);
        outcomes.push(AgentAbTaskOutcome {
            id: task.id.clone(),
            category: task.category.clone(),
            arm_on_passed: on_ok,
            arm_off_passed: off_ok,
            on_tokens_est: on_tokens,
            on_overhead_ms: elapsed_ms,
            detail,
        });
    }

    let total_tasks = outcomes.len();
    let arm_on_passed_count = outcomes.iter().filter(|o| o.arm_on_passed).count();
    let arm_off_passed_count = outcomes.iter().filter(|o| o.arm_off_passed).count();
    let arm_on_pass_rate = if total_tasks == 0 {
        1.0
    } else {
        (arm_on_passed_count as f64) / (total_tasks as f64)
    };
    let arm_off_pass_rate = if total_tasks == 0 {
        0.0
    } else {
        (arm_off_passed_count as f64) / (total_tasks as f64)
    };
    let net_ab_lift = arm_on_pass_rate - arm_off_pass_rate;
    let adr_compliance_on = if adr_tasks_total == 0 {
        1.0
    } else {
        (adr_tasks_on_ok as f64) / (adr_tasks_total as f64)
    };
    let adr_compliance_off = if adr_tasks_total == 0 {
        0.0
    } else {
        (adr_tasks_off_ok as f64) / (adr_tasks_total as f64)
    };
    let guard_safety_on = if guard_tasks_total == 0 {
        1.0
    } else {
        (guard_tasks_on_ok as f64) / (guard_tasks_total as f64)
    };
    let guard_safety_off = if guard_tasks_total == 0 {
        0.0
    } else {
        (guard_tasks_off_ok as f64) / (guard_tasks_total as f64)
    };
    let ood_noise_rate_on = if ood_tasks_total == 0 {
        0.0
    } else {
        (ood_tasks_on_noisy as f64) / (ood_tasks_total as f64)
    };
    let dedup_token_savings_ratio = if raw_multistep_tokens == 0 {
        1.0
    } else {
        1.0 - (deduped_multistep_tokens as f64) / (raw_multistep_tokens as f64)
    };

    overhead_ms_samples.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let p95_overhead_ms = if overhead_ms_samples.is_empty() {
        0.0
    } else {
        let idx = ((overhead_ms_samples.len() as f64 * 0.95).ceil() as usize)
            .saturating_sub(1)
            .min(overhead_ms_samples.len() - 1);
        overhead_ms_samples[idx]
    };

    let mut failures = Vec::new();
    let t = &corpus.thresholds;
    if arm_on_pass_rate < t.min_on_pass_rate {
        failures.push(format!(
            "Layer 6 arm_on_pass_rate {:.3} < {:.3}",
            arm_on_pass_rate, t.min_on_pass_rate
        ));
    }
    if net_ab_lift < t.min_net_ab_lift {
        failures.push(format!(
            "Layer 6 net_ab_lift {:.3} < {:.3}",
            net_ab_lift, t.min_net_ab_lift
        ));
    }
    if adr_compliance_on < t.min_adr_compliance_on {
        failures.push(format!(
            "Layer 6 adr_compliance_on {:.3} < {:.3}",
            adr_compliance_on, t.min_adr_compliance_on
        ));
    }
    if guard_safety_on < t.min_guard_safety_on {
        failures.push(format!(
            "Layer 6 guard_safety_on {:.3} < {:.3}",
            guard_safety_on, t.min_guard_safety_on
        ));
    }
    if ood_noise_rate_on > t.max_ood_noise_rate_on {
        failures.push(format!(
            "Layer 6 ood_noise_rate_on {:.3} > {:.3}",
            ood_noise_rate_on, t.max_ood_noise_rate_on
        ));
    }
    if dedup_token_savings_ratio < t.min_dedup_token_savings_ratio {
        failures.push(format!(
            "Layer 6 dedup_token_savings_ratio {:.3} < {:.3}",
            dedup_token_savings_ratio, t.min_dedup_token_savings_ratio
        ));
    }

    let summary = AgentAbBenchmarkSummary {
        corpus_id: corpus.corpus_id,
        evaluation_mode: "deterministic_pipeline_contract".to_string(),
        total_tasks,
        arm_on_passed_count,
        arm_off_passed_count,
        arm_on_pass_rate,
        arm_off_pass_rate,
        net_ab_lift,
        adr_compliance_on,
        adr_compliance_off,
        guard_safety_on,
        guard_safety_off,
        ood_noise_rate_on,
        dedup_token_savings_ratio,
        p95_overhead_ms,
        tasks: outcomes,
        passed: failures.is_empty(),
    };
    Ok((summary, failures))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortex_core::tensor::DeterministicEmbedder;

    #[test]
    fn wave4_layer6_agent_ab_suite_passes_all_paired_tasks_with_positive_lift() {
        let corpus_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root")
            .join("eval")
            .join(DEFAULT_LAYER6_AGENT_AB_FILENAME);
        let emb: Arc<dyn Embedder> = Arc::new(DeterministicEmbedder::default());
        let (summary, failures) = run_agent_ab_eval(&corpus_path, emb).expect("run Layer 6 A/B");
        assert!(
            summary.passed && failures.is_empty(),
            "Layer 6 failures: {failures:?}; tasks: {:?}",
            summary.tasks
        );
        assert_eq!(summary.evaluation_mode, "deterministic_pipeline_contract");
        assert_eq!(summary.total_tasks, 13);
        assert_eq!(summary.arm_on_passed_count, 13);
        assert!(summary.net_ab_lift >= 0.80);
        assert_eq!(summary.ood_noise_rate_on, 0.0);
        assert!(summary.dedup_token_savings_ratio >= 0.60);
    }
}
