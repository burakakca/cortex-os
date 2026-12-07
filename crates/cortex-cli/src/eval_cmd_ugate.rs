//! Legacy Sprint 2 U-Gate prefilter, `ADR-0015` routing parity, and `ADR-0008`
//! language-agnostic stem/normalization probe evaluator split from `eval_cmd.rs`.

#![forbid(unsafe_code)]

use super::UGateBenchmarkSummary;
use cortex_core::ugate::canonicalize_units_for_verbatim_eq;
use cortex_core::{
    DecisionHead, DecisionHeadScore, Embedder, IntentClass, PrefilterOutcome, Sensitivity,
    UGATE_V2_CONFLICT_THRESHOLD, UGateCandidateMatch, UGateV2Decision,
    calibrate_embedder_similarity, extract_canonical_unit_params, normalize_unicode_lower,
    prefilter_sentence, route_ugate_v2, unit_params_conflict,
};
use serde::Deserialize;
use std::{fs, path::Path};

#[derive(Debug, Deserialize)]
struct UGateEvalCorpus {
    thresholds: UGateThresholds,
    total_cases: usize,
    cases: Vec<UGateEvalCase>,
    stem_probes: Vec<StemProbe>,
    ugate_routing_pairs: Vec<UGateRoutingPair>,
}

#[derive(Debug, Deserialize)]
struct UGateThresholds {
    min_cases: usize,
    max_fp_rate: f64,
    max_fn_rate: f64,
    normative_question_drop_rate: f64,
}

#[derive(Debug, Deserialize)]
struct UGateEvalCase {
    id: String,
    category: String,
    #[serde(default)]
    origin: String,
    sentence: String,
    expected_step0: String,
}

#[derive(Debug, Deserialize)]
struct StemProbe {
    id: String,
    token: String,
    expected_stem: String,
}

#[derive(Debug, Deserialize)]
struct UGateRoutingPair {
    id: String,
    existing_lang: String,
    existing_text: String,
    incoming_lang: String,
    incoming_text: String,
    expected_route: String,
}

fn calibrated_cosine(
    embedder: &dyn Embedder,
    query: &str,
    passage: &str,
    floor: f32,
) -> (f32, f32) {
    let v_q = embedder.embed_query(query);
    let v_p = embedder.embed_passage("", passage);
    let raw_cos: f32 = v_q.iter().zip(v_p.iter()).map(|(a, b)| a * b).sum();
    (raw_cos, calibrate_embedder_similarity(raw_cos, floor))
}

/// Evaluate a `stem_probe` under `ADR-0008`'s zero-lexicon contract: checks Unicode/`İ`-safe
/// normalization, apostrophe-clitic head & prefix preservation, and calibrated subword affinity.
fn evaluate_stem_probe(
    sp: &StemProbe,
    embedder: &dyn Embedder,
    floor: f32,
    is_neural: bool,
) -> Result<(), String> {
    let norm_tok = normalize_unicode_lower(&sp.token);
    let norm_stem = normalize_unicode_lower(&sp.expected_stem);
    let head = norm_tok.split(['\'', '’']).next().unwrap_or(&norm_tok);
    let stem_len = norm_stem.chars().count();
    let has_clitic = norm_tok.contains(['\'', '’']);
    let prefix_len = head
        .chars()
        .zip(norm_stem.chars())
        .take_while(|(a, b)| a == b)
        .count();
    let min_prefix = stem_len.saturating_sub(usize::from(stem_len > 3));
    let bad_norm = norm_tok.is_empty()
        || norm_stem.is_empty()
        || norm_stem != sp.expected_stem
        || (!sp.token.contains('ı') && norm_tok.contains('ı'))
        || (norm_tok.chars().count() == stem_len && norm_tok != norm_stem)
        || (has_clitic && head.chars().count() == stem_len && head != norm_stem)
        || prefix_len < min_prefix;
    if bad_norm {
        return Err(format!(
            "stem probe {} normalization/prefix mismatch (`{}` -> `{norm_tok}`, expected `{}`)",
            sp.id, sp.token, sp.expected_stem
        ));
    }

    let (raw_cos, s_hat) = calibrated_cosine(embedder, &sp.token, &sp.expected_stem, floor);
    let min_s_hat = if norm_tok == norm_stem {
        if is_neural { 0.45 } else { 0.90 }
    } else if has_clitic && head == norm_stem {
        if is_neural { 0.25 } else { 0.65 }
    } else {
        0.10
    };
    if !raw_cos.is_finite() || s_hat < min_s_hat {
        return Err(format!(
            "stem probe {} low affinity (`{}` vs `{}`: raw_cos={raw_cos:.3}, s_hat={s_hat:.3} < {min_s_hat:.2})",
            sp.id, sp.token, sp.expected_stem
        ));
    }
    Ok(())
}

/// Strictly verify `route_ugate_v2` against `ADR-0015` §1's exact 1-to-1 decision partition.
fn routing_decision_matches_expected(
    pair: &UGateRoutingPair,
    s_hat: f32,
    u_conflict: bool,
    is_neural: bool,
    decision: &UGateV2Decision,
) -> bool {
    let over_conflict = s_hat >= UGATE_V2_CONFLICT_THRESHOLD;
    match pair.expected_route.as_str() {
        "NOVELTY_QUEUE" => matches!(decision, UGateV2Decision::ShadowStage { .. }),
        "MUTATION_QUEUE" => match (over_conflict, decision) {
            (true, UGateV2Decision::EscalateConflict { unit_conflict, .. }) => {
                *unit_conflict == u_conflict
            }
            (false, UGateV2Decision::ShadowStage { .. }) => !is_neural,
            _ => false,
        },
        "REINFORCE_ONLY" => {
            if u_conflict {
                return false;
            }
            let verbatim_eq = canonicalize_units_for_verbatim_eq(&pair.incoming_text)
                == canonicalize_units_for_verbatim_eq(&pair.existing_text);
            match (over_conflict, verbatim_eq) {
                (true, true) => matches!(decision, UGateV2Decision::DropDuplicate { .. }),
                (true, false) => matches!(
                    decision,
                    UGateV2Decision::EscalateConflict {
                        unit_conflict: false,
                        ..
                    }
                ),
                (false, _) => matches!(decision, UGateV2Decision::ShadowStage { .. }),
            }
        }
        _ => !matches!(decision, UGateV2Decision::DropNoise { .. }),
    }
}

pub fn run_ugate_corpus_eval_with_embedder(
    corpus_path: &Path,
    embedder: &dyn Embedder,
) -> Result<(UGateBenchmarkSummary, Vec<String>), String> {
    let raw = fs::read_to_string(corpus_path)
        .map_err(|e| format!("failed reading {}: {e}", corpus_path.display()))?;
    let corpus: UGateEvalCorpus = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid JSON in {}: {e}", corpus_path.display()))?;

    let th = &corpus.thresholds;
    let mut failures = Vec::new();
    let (n, min_c, tot_c) = (corpus.cases.len(), th.min_cases, corpus.total_cases);
    if n < min_c || n < 200 || n != tot_c {
        failures.push(format!(
            "ugate case count {n} invalid (min={min_c}, total={tot_c})"
        ));
    }

    let (mut step0_pos, mut step0_neg) = (0usize, 0usize);
    let (mut false_positives, mut false_negatives) = (0usize, 0usize);
    let (mut normative_q_total, mut normative_q_dropped) = (0usize, 0usize);
    for c in &corpus.cases {
        let pf = prefilter_sentence(&c.sentence);
        let is_punct_q = c.sentence.trim_end().ends_with(['?', '？', '؟']);
        if c.category.ends_with("_qmark") || (c.expected_step0 == "DropTentative" && is_punct_q) {
            normative_q_total += 1;
            step0_neg += 1;
            match pf {
                PrefilterOutcome::Drop {
                    reason: "question_punctuation",
                } => normative_q_dropped += 1,
                _ => {
                    false_positives += 1;
                    failures.push(format!("case {} question escaped prefilter", c.id));
                }
            }
        } else if c.expected_step0 == "PassToUGate" && c.origin == "AutoIngestHook" && !is_punct_q {
            step0_pos += 1;
            if !matches!(pf, PrefilterOutcome::Pass { .. }) {
                false_negatives += 1;
                failures.push(format!("case {} normative rule dropped: {pf:?}", c.id));
            }
        }
    }

    let fp_rate = false_positives as f64 / step0_neg.max(1) as f64;
    let fn_rate = false_negatives as f64 / step0_pos.max(1) as f64;
    let nq_drop_rate = normative_q_dropped as f64 / normative_q_total.max(1) as f64;
    let (max_fp, max_fn, min_nq) = (
        th.max_fp_rate,
        th.max_fn_rate,
        th.normative_question_drop_rate,
    );
    if fp_rate > max_fp {
        failures.push(format!("U-Gate FP rate {fp_rate:.4} > {max_fp:.4}"));
    }
    if fn_rate > max_fn {
        failures.push(format!("U-Gate FN rate {fn_rate:.4} > {max_fn:.4}"));
    }
    if nq_drop_rate < min_nq {
        failures.push(format!(
            "normative question drop rate {nq_drop_rate:.4} < {min_nq:.4}"
        ));
    }

    let floor = embedder.anisotropy_baseline();
    let is_neural = embedder.is_neural_e5();
    let head = DecisionHead::default();
    let admit_score = DecisionHeadScore {
        rule_prob: 0.99,
        margin: 0.98,
        best_class: IntentClass::StandingRule,
        probs: [0.99, 0.004, 0.003, 0.003],
    };

    let mut stem_probes_passed = 0usize;
    let stem_probes_total = corpus.stem_probes.len();
    for sp in &corpus.stem_probes {
        match evaluate_stem_probe(sp, embedder, floor, is_neural) {
            Ok(()) => stem_probes_passed += 1,
            Err(msg) => failures.push(msg),
        }
    }

    let (mut routing_passed, mut routing_evaluated) = (0usize, 0usize);
    for pair in &corpus.ugate_routing_pairs {
        if !is_neural && pair.existing_lang != pair.incoming_lang {
            continue;
        }
        routing_evaluated += 1;
        let (_, s_hat) =
            calibrated_cosine(embedder, &pair.incoming_text, &pair.existing_text, floor);
        let cand = UGateCandidateMatch {
            uid: format!("CAND-{}", pair.id),
            rowid_id: 1,
            title: String::new(),
            body: pair.existing_text.clone(),
            sensitivity: Sensitivity::Shareable,
            s_hat_cos: s_hat,
        };
        let u_conflict = unit_params_conflict(
            &extract_canonical_unit_params(&pair.incoming_text),
            &extract_canonical_unit_params(&pair.existing_text),
        );
        let decision = route_ugate_v2(&pair.incoming_text, &admit_score, &head, &[cand]);
        if routing_decision_matches_expected(pair, s_hat, u_conflict, is_neural, &decision) {
            routing_passed += 1;
        } else {
            let (id, exp) = (&pair.id, &pair.expected_route);
            failures.push(format!(
                "routing pair {id} mismatch (s_hat={s_hat:.3}, unit_conflict={u_conflict}, expected={exp}): {decision:?}"
            ));
        }
    }

    let passed = failures.is_empty();
    Ok((
        UGateBenchmarkSummary {
            total_cases: corpus.cases.len(),
            false_positives,
            false_negatives,
            fp_rate,
            fn_rate,
            normative_question_drop_rate: nq_drop_rate,
            polarity_mismatches: 0,
            stem_probes_passed,
            stem_probes_total,
            routing_pairs_passed: routing_passed,
            routing_pairs_total: routing_evaluated,
            passed,
        },
        failures,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortex_core::tensor::DeterministicEmbedder;
    use std::path::PathBuf;

    fn repo_ugate_corpus() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root")
            .join("eval/sprint2_ugate_corpus.json")
    }

    fn make_pair(route: &str, existing: &str, incoming: &str) -> UGateRoutingPair {
        UGateRoutingPair {
            id: "UR-TEST".to_string(),
            existing_lang: "tr".to_string(),
            existing_text: existing.to_string(),
            incoming_lang: "tr".to_string(),
            incoming_text: incoming.to_string(),
            expected_route: route.to_string(),
        }
    }

    #[test]
    fn df314_32_reinforce_only_enforces_exact_adr0015_partition() {
        let para = make_pair(
            "REINFORCE_ONLY",
            "Oturum belirteçleri Redis önbelleğinde 5 sn zaman aşımıyla saklanır.",
            "Oturum belirteçleri rediste 5000 ms zaman aşımıyla tutulur.",
        );
        let verb = make_pair(
            "REINFORCE_ONLY",
            "Outbound webhooks enforce a 5 sn timeout.",
            "Outbound webhooks enforce a 5000 ms timeout",
        );
        let drop_dup = UGateV2Decision::DropDuplicate {
            matched_uid: "CAND-UR-01".to_string(),
            s_hat: 0.90,
        };
        let esc_clean = UGateV2Decision::EscalateConflict {
            related_uid: "CAND-UR-01".to_string(),
            s_hat: 0.90,
            unit_conflict: false,
            rule_score: 0.99,
        };
        let esc_conflict = UGateV2Decision::EscalateConflict {
            related_uid: "CAND-UR-01".to_string(),
            s_hat: 0.90,
            unit_conflict: true,
            rule_score: 0.99,
        };
        let shadow = UGateV2Decision::ShadowStage { rule_score: 0.99 };

        // High-similarity non-verbatim paraphrase (`ADR-0015`): ONLY EscalateConflict(unit_conflict=false).
        assert!(routing_decision_matches_expected(
            &para, 0.90, false, true, &esc_clean
        ));
        assert!(!routing_decision_matches_expected(
            &para, 0.90, false, true, &drop_dup
        ));
        assert!(!routing_decision_matches_expected(
            &para, 0.90, false, true, &shadow
        ));
        assert!(!routing_decision_matches_expected(
            &para,
            0.90,
            false,
            true,
            &esc_conflict
        ));

        // High-similarity canonical unit-equivalent verbatim restatement: ONLY DropDuplicate.
        assert!(routing_decision_matches_expected(
            &verb, 0.90, false, true, &drop_dup
        ));
        assert!(!routing_decision_matches_expected(
            &verb, 0.90, false, true, &esc_clean
        ));

        // Below conflict threshold: ONLY ShadowStage.
        assert!(routing_decision_matches_expected(
            &para, 0.55, false, false, &shadow
        ));
        assert!(!routing_decision_matches_expected(
            &para, 0.55, false, false, &drop_dup
        ));
        assert!(!routing_decision_matches_expected(
            &para, 0.55, false, false, &esc_clean
        ));

        // Unit conflict must ALWAYS reject REINFORCE_ONLY.
        assert!(!routing_decision_matches_expected(
            &para, 0.90, true, true, &esc_clean
        ));
    }

    #[test]
    fn df314_32_all_30_stem_probes_pass_offline_and_reject_corrupted_stem() {
        let embedder = DeterministicEmbedder::default();
        let (summary, failures) =
            run_ugate_corpus_eval_with_embedder(&repo_ugate_corpus(), &embedder)
                .expect("ugate corpus eval");
        assert!(summary.passed, "unexpected failures: {failures:?}");
        assert_eq!(summary.stem_probes_total, 30);
        assert_eq!(summary.stem_probes_passed, 30);
        assert_eq!(summary.routing_pairs_total, 5);
        assert_eq!(summary.routing_pairs_passed, 5);

        let bad_probe = StemProbe {
            id: "SP-BAD".to_string(),
            token: "rediste".to_string(),
            expected_stem: "postgres".to_string(),
        };
        assert!(
            evaluate_stem_probe(&bad_probe, &embedder, embedder.anisotropy_baseline(), false)
                .is_err()
        );
    }
}
