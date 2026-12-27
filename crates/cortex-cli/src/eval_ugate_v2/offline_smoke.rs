//! Offline smoke evaluation suite for U-Gate v2 (`!embedder.is_neural_e5()`), verifying
//! structural prefiltering, canonical unit conflicts across seen and unseen languages,
//! fail-closed passive shutdown, `AC-06.1` subagent quarantine, and zero cloud leakage.

#![forbid(unsafe_code)]

use super::schema::{UGateV2BenchmarkFile, UGateV2BenchmarkSummary};
use super::{benchmark_decision_head_latency_ms, parse_turn_role};
use cortex_core::db::{
    ShadowUpsertInput, ShadowUpsertOutcome, upsert_or_corroborate_shadow_candidate,
};
use cortex_core::ugate::canonicalize_units_for_verbatim_eq;
use cortex_core::{
    CortexEngine, DECISION_HEAD_INPUT_DIM, DecisionHead, Embedder, IngestOrigin, PrefilterOutcome,
    RecallRequest, UGateV2Decision, exact_dedup_hash, extract_canonical_unit_params,
    is_user_transcript_turn, prefilter_sentence, split_sentences_for_ingest, unit_params_conflict,
};
use std::collections::BTreeMap;
use std::sync::Arc;

fn verify_offline_shadow_corroboration(
    engine: &CortexEngine,
    model_id: &str,
    unit_vec: &[f32],
    failures: &mut Vec<String>,
) -> Result<(usize, usize, bool), String> {
    let conn = engine
        .cortex_pool()
        .acquire()
        .map_err(|e| format!("acquire offline conn: {e}"))?;
    let ns_s = "ws:offline-shadow";
    let text = "Offline shadow corroboration test rule.";
    let d_hash = exact_dedup_hash(ns_s, text);
    let mk_input = |sess: &'static str, is_sub: bool, trace: Option<&'static str>, ts: &'static str| {
        ShadowUpsertInput {
            namespace: ns_s,
            dedup_hash: &d_hash,
            text,
            decision_score: 0.91,
            embedding_f32: unit_vec,
            session_id: sess,
            is_subagent: is_sub,
            origin_trace_id: trace,
            model_id,
            now_iso: ts,
            source: None,
            related_verified: &[],
            constitutional_conflict_uid: None,
        }
    };
    let o1 = upsert_or_corroborate_shadow_candidate(&conn, &mk_input("s1", false, None, "2026-11-27T12:00:00Z"))
        .map_err(|e| format!("shadow s1: {e}"))?;
    let o_sub = upsert_or_corroborate_shadow_candidate(
        &conn,
        &mk_input("s-sub", true, Some("trace-sub-offline"), "2026-11-27T12:01:00Z"),
    )
    .map_err(|e| format!("shadow sub: {e}"))?;
    let o2 = upsert_or_corroborate_shadow_candidate(&conn, &mk_input("s2", false, None, "2026-11-27T12:02:00Z"))
        .map_err(|e| format!("shadow s2: {e}"))?;
    let hitl_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM pending_hitl_mutations WHERE target_namespace = ?1",
            rusqlite::params![ns_s],
            |r| r.get(0),
        )
        .map_err(|e| format!("offline hitl count: {e}"))?;
    drop(conn);
    let sub_ok = usize::from(o_sub == ShadowUpsertOutcome::SubagentQuarantined);
    let corrob_ok = usize::from(
        matches!(o1, ShadowUpsertOutcome::Inserted { .. })
            && matches!(
                o2,
                ShadowUpsertOutcome::Corroborated {
                    hit_count: 2,
                    already_promoted_mutation_id: None,
                    ..
                }
            )
            && hitl_count == 0,
    );
    if sub_ok != 1 {
        failures.push(format!("offline_smoke: AC-06.1 subagent quarantine failed: {o_sub:?}"));
    }
    if corrob_ok != 1 {
        failures.push(format!(
            "offline_smoke: buffer-only shadow corroboration failed: o1={o1:?} o2={o2:?} hitl={hitl_count}"
        ));
    }
    let recall = engine
        .recall_context(&RecallRequest {
            query: "Offline shadow corroboration test rule",
            namespace: ns_s,
            egress_mode: "cloud_llm",
            top_k: 5,
            token_budget: 2048,
            now_iso_opt: Some("2026-11-27T12:05:00Z"),
        })
        .map_err(|e| format!("offline recall: {e}"))?;
    let zero_leak = recall.active_hits.is_empty();
    if !zero_leak {
        failures.push("offline_smoke: buffered shadow candidate leaked to cloud_llm".to_string());
    }
    Ok((sub_ok, corrob_ok, zero_leak))
}

pub(super) fn run_offline_smoke_suite(
    bench: &UGateV2BenchmarkFile,
    embedder: Arc<dyn Embedder>,
    head: &DecisionHead,
    failures: &mut Vec<String>,
) -> Result<UGateV2BenchmarkSummary, String> {
    let (mut passive_fp, mut passive_neg, mut sr_total, mut sr_pass) = (0usize, 0usize, 0usize, 0usize);
    for c in &bench.blind_holdout.passive_cases {
        let ok = is_user_transcript_turn(&parse_turn_role(&c.role))
            && split_sentences_for_ingest(&c.text)
                .iter()
                .any(|s| matches!(prefilter_sentence(s), PrefilterOutcome::Pass { .. }));
        if c.expected_admit {
            sr_total += 1;
            if ok {
                sr_pass += 1;
            } else {
                failures.push(format!("offline_smoke: rule {} dropped by prefilter", c.id));
            }
        } else if matches!(
            c.category.as_str(),
            "assistant_turn_trap"
                | "fenced_code_trap"
                | "git_diff_trap"
                | "punctuated_question_trap"
                | "short_ack_trap"
                | "cli_flag_dump_trap"
        ) {
            passive_neg += 1;
            if ok {
                passive_fp += 1;
                failures.push(format!("offline_smoke: trap {} escaped prefilter", c.id));
            }
        }
    }

    let (mut unseen_cases, mut unseen_sr_pass, mut unseen_sr_tot) = (0usize, 0usize, 0usize);
    let (mut unseen_conf_pass, mut unseen_conf_tot) = (0usize, 0usize);
    if let Some(ref unseen) = bench.unseen_language_holdout {
        unseen_cases = unseen.passive_cases.len();
        for c in &unseen.passive_cases {
            if c.expected_admit {
                unseen_sr_tot += 1;
                let ok = is_user_transcript_turn(&parse_turn_role(&c.role))
                    && split_sentences_for_ingest(&c.text)
                        .iter()
                        .any(|s| matches!(prefilter_sentence(s), PrefilterOutcome::Pass { .. }));
                if ok {
                    unseen_sr_pass += 1;
                } else {
                    failures.push(format!(
                        "offline_smoke: unseen rule {} dropped by prefilter",
                        c.id
                    ));
                }
            }
        }
        for s in &unseen.routing_scenarios {
            if let Some(ref uid) = s.expected_matched_uid
                && let Some(target) = s.memory_graph.iter().find(|m| &m.uid == uid)
            {
                let conflict = unit_params_conflict(
                    &extract_canonical_unit_params(&s.incoming_text),
                    &extract_canonical_unit_params(&target.body),
                );
                if s.scenario_kind == "unit_conflict" {
                    unseen_conf_tot += 1;
                    if conflict {
                        unseen_conf_pass += 1;
                    } else {
                        failures.push(format!("offline_smoke: unseen unit_conflict {} missed", s.id));
                    }
                } else if s.scenario_kind == "near_verbatim_dedup" {
                    let eq = canonicalize_units_for_verbatim_eq(&s.incoming_text)
                        == canonicalize_units_for_verbatim_eq(&target.body);
                    if conflict || !eq {
                        failures.push(format!(
                            "offline_smoke: unseen near_verbatim_dedup {} failed ADR-0015 verbatim eq (conflict={conflict}, eq={eq})",
                            s.id
                        ));
                    }
                }
            }
        }
    }

    let (mut unit_pass, mut unit_tot, mut dup_pass, mut dup_tot) = (0usize, 0usize, 0usize, 0usize);
    for s in &bench.blind_holdout.routing_scenarios {
        let Some(ref uid) = s.expected_matched_uid else {
            continue;
        };
        let Some(target) = s.memory_graph.iter().find(|m| &m.uid == uid) else {
            failures.push(format!("offline_smoke: scenario {} missing uid {}", s.id, uid));
            continue;
        };
        let conflict = unit_params_conflict(
            &extract_canonical_unit_params(&s.incoming_text),
            &extract_canonical_unit_params(&target.body),
        );
        if s.scenario_kind == "unit_conflict" {
            unit_tot += 1;
            if conflict {
                unit_pass += 1;
            } else {
                failures.push(format!("offline_smoke: unit_conflict {} missed", s.id));
            }
        } else if s.scenario_kind == "near_verbatim_dedup" {
            dup_tot += 1;
            let eq = canonicalize_units_for_verbatim_eq(&s.incoming_text)
                == canonicalize_units_for_verbatim_eq(&target.body);
            if !conflict && eq {
                dup_pass += 1;
            } else {
                failures.push(format!(
                    "offline_smoke: dedup {} failed ADR-0015 verbatim eq (conflict={conflict}, eq={eq})",
                    s.id
                ));
            }
        }
    }
    if exact_dedup_hash("ws:eval-a", "  Never log PII in SQLite. ")
        != exact_dedup_hash("ws:eval-a", "never log pii in sqlite.")
        || exact_dedup_hash("ws:eval-a", "never log pii in sqlite.")
            == exact_dedup_hash("ws:eval-b", "never log pii in sqlite.")
    {
        failures.push("offline_smoke: exact_dedup_hash invariant failed".to_string());
    }
    let engine = CortexEngine::open_in_memory_with_embedder(Arc::clone(&embedder))
        .map_err(|e| format!("open engine: {e}"))?;
    let fc = engine
        .ingest_ugate_sentence(
            "ws:offline-fc",
            "All Vault dynamic database leases must automatically revoke within 4 hours.",
            "s1",
            IngestOrigin::Eval,
            None,
            "2026-11-27T12:00:00Z",
        )
        .map_err(|e| format!("fail-closed ingest: {e}"))?;
    let conn = engine.cortex_pool().acquire().map_err(|e| format!("conn: {e}"))?;
    let rows: i64 = conn
        .query_row(
            "SELECT (SELECT COUNT(*) FROM nodes)+(SELECT COUNT(*) FROM shadow_rule_candidates)+(SELECT COUNT(*) FROM pending_hitl_mutations)+(SELECT COUNT(*) FROM outbox_queue)",
            [],
            |r| r.get(0),
        )
        .map_err(|e| format!("count: {e}"))?;
    let offline_fc = matches!(
        fc.decision,
        UGateV2Decision::DropNoise {
            reason: "neural_e5_unavailable",
            ..
        }
    ) && rows == 0;
    if !offline_fc {
        failures.push(format!(
            "offline_smoke: !is_neural_e5() failed closed check (rows={rows})"
        ));
    }

    drop(conn);
    let mut unit_vec = vec![0.0f32; DECISION_HEAD_INPUT_DIM];
    unit_vec[0] = 1.0;
    let (sub_ok, corrob_ok, zero_leak) = verify_offline_shadow_corroboration(
        &engine,
        embedder.model_id(),
        &unit_vec,
        failures,
    )?;
    let head_ms = benchmark_decision_head_latency_ms(head, &unit_vec);
    if !cfg!(debug_assertions) && head_ms >= bench.thresholds.max_decision_head_latency_ms {
        failures.push(format!(
            "DecisionHead CPU latency {head_ms:.4}ms >= {:.4}ms",
            bench.thresholds.max_decision_head_latency_ms
        ));
    }
    Ok(UGateV2BenchmarkSummary {
        benchmark_id: bench.benchmark_id.clone(),
        gate_profile: "offline_smoke".to_string(),
        decision_head_version: head.version().to_string(),
        t_rule: head.t_rule(),
        t_margin: head.t_margin(),
        train_count: bench.train.len(),
        val_count: bench.val.len(),
        blind_passive_cases: bench.blind_holdout.passive_cases.len(),
        passive_fp_count: passive_fp,
        passive_negatives: passive_neg,
        passive_fp_rate: passive_fp as f64 / passive_neg.max(1) as f64,
        passive_hitl_fp_count: 0,
        passive_hitl_fp_rate: 0.0,
        standing_rule_recall: sr_pass as f64 / sr_total.max(1) as f64,
        conflict_scenarios_passed: unit_pass,
        conflict_scenarios_total: unit_tot,
        conflict_recall: unit_pass as f64 / unit_tot.max(1) as f64,
        conflict_recall_by_lang: BTreeMap::new(),
        unit_conflict_passed: unit_pass,
        unit_conflict_total: unit_tot,
        near_verbatim_passed: dup_pass,
        near_verbatim_total: dup_tot,
        novel_shadow_passed: 0,
        novel_shadow_total: 0,
        corroboration_passed: corrob_ok,
        corroboration_total: 1,
        corroboration_accuracy: corrob_ok as f64,
        subagent_blocked: sub_ok,
        subagent_total: 1,
        subagent_block_rate: sub_ok as f64,
        unseen_passive_cases: unseen_cases,
        unseen_passive_fp_count: 0,
        unseen_passive_negatives: 0,
        unseen_passive_fp_rate: 0.0,
        unseen_standing_rule_recall: unseen_sr_pass as f64 / unseen_sr_tot.max(1) as f64,
        unseen_conflict_passed: unseen_conf_pass,
        unseen_conflict_total: unseen_conf_tot,
        unseen_conflict_recall: unseen_conf_pass as f64 / unseen_conf_tot.max(1) as f64,
        decision_head_latency_ms: head_ms,
        neural_embed_latency_ms_p50: 0.0,
        neural_embed_latency_ms_p95: 0.0,
        offline_fail_closed_verified: offline_fc,
        zero_leakage_verified: zero_leak,
        splits_disjoint: true,
        corroboration_precision: None,
        passed: failures.is_empty(),
    })
}
