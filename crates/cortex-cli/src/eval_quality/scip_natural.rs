//! Layer 2 (`scip`): SCIP protobuf wire-kind fidelity (`EnumMember=12`, `File=16`),
//! natural-prompt precision@3, inline/CamelCase test leakage, `Reference`/`crate` noise rejection,
//! `active_paths` recall, and meta-prompt abstention (`P2.1` / `DF-Q3`, `DF-Q4`, `DF-Q5`, `DF-Q12`).

#![forbid(unsafe_code)]

use cortex_core::db::code_search::search_code_symbols_for_paths;
use cortex_core::db::{SqlitePool, upsert_scip_symbol_for_namespace};
use cortex_core::policy_ratchet::{PolicyControls, PolicyLockfile, PolicyTemplateKind};
use cortex_core::scip_ingest::decode_scip_index_protobuf;
use cortex_core::{
    Constitution, ScipSymbol, Sensitivity, effective_repo_scip_ceiling,
    resolve_effective_scip_sensitivity,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Deserialize)]
struct ScipNaturalCorpus {
    corpus_id: String,
    namespace: String,
    thresholds: ScipNaturalThresholds,
    symbols: Vec<ScipNaturalSymbolSeed>,
    queries: Vec<ScipNaturalQuery>,
}

#[derive(Debug, Deserialize)]
struct ScipNaturalThresholds {
    min_precision_at_3: f64,
    max_test_symbol_leak_rate: f64,
    min_prompt_tail_recall: f64,
    min_abstention_precision: f64,
    #[serde(default = "default_min_active_paths_recall")]
    min_active_paths_recall: f64,
    #[serde(default = "default_min_compound_multi_topic_recall")]
    min_compound_multi_topic_recall: f64,
}

fn default_min_active_paths_recall() -> f64 {
    0.85
}

fn default_min_compound_multi_topic_recall() -> f64 {
    0.85
}

#[derive(Debug, Deserialize)]
struct ScipNaturalSymbolSeed {
    file_path: String,
    symbol: String,
    kind: String,
    display_name: String,
    doc_summary: Option<String>,
    is_test: bool,
}

#[derive(Debug, Deserialize)]
struct ScipNaturalQuery {
    id: String,
    bucket: String,
    query: String,
    #[serde(default)]
    active_paths: Vec<String>,
    #[serde(default)]
    expected_display_names: Vec<String>,
    #[serde(default)]
    forbidden_display_names: Vec<String>,
    #[serde(default)]
    expect_empty: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScipNaturalBenchmarkSummary {
    pub corpus_id: String,
    pub total_queries: usize,
    pub precision_at_3: f64,
    pub test_symbol_leak_rate: f64,
    pub prompt_tail_recall: f64,
    pub abstention_precision: f64,
    pub active_paths_recall: f64,
    #[serde(default)]
    pub compound_multi_topic_recall: f64,
    pub meta_prompt_scip_abstention: f64,
    pub enum_member_kind_accuracy: f64,
    pub reference_noise_hits: usize,
    pub forbidden_symbol_hits: usize,
    #[serde(default)]
    pub default_sensitivity_gating_verified: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
    pub passed: bool,
}

fn pb_push_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn pb_push_len_field(field_no: u32, payload: &[u8], out: &mut Vec<u8>) {
    pb_push_varint(((field_no as u64) << 3) | 2, out);
    pb_push_varint(payload.len() as u64, out);
    out.extend_from_slice(payload);
}

fn pb_push_varint_field(field_no: u32, val: u64, out: &mut Vec<u8>) {
    pb_push_varint((field_no as u64) << 3, out);
    pb_push_varint(val, out);
}

/// Independent raw-wire SCIP protobuf test verifying canonical upstream enum IDs (`12 => EnumMember`,
/// `16 => File`, `17 => Function`) without relying on our own encoder (`DF-Q3`).
fn verify_scip_protobuf_wire_kinds(diagnostics: &mut Vec<String>) -> f64 {
    let cases: &[(&str, &str, u64, &str)] = &[
        (
            "rust-analyzer cargo cortex-cli 3.12.0 harnesses/HookEvent#PreInvocation.",
            "PreInvocation",
            12,
            "EnumMember",
        ),
        (
            "rust-analyzer cargo cortex-cli 3.12.0 xml_envelope/",
            "xml_envelope.rs",
            16,
            "File",
        ),
        (
            "rust-analyzer cargo cortex-cli 3.12.0 xml_envelope/render_cortex_context_xml_with_report().",
            "render_cortex_context_xml_with_report",
            17,
            "Function",
        ),
    ];

    let mut doc_buf = Vec::new();
    pb_push_len_field(1, b"crates/cortex-cli/src/harnesses/mod.rs", &mut doc_buf);
    pb_push_len_field(4, b"rust", &mut doc_buf);
    for (sym, display, kind_id, _) in cases {
        let mut sym_buf = Vec::new();
        pb_push_len_field(1, sym.as_bytes(), &mut sym_buf);
        pb_push_varint_field(5, *kind_id, &mut sym_buf);
        pb_push_len_field(6, display.as_bytes(), &mut sym_buf);
        pb_push_len_field(3, &sym_buf, &mut doc_buf);
    }
    let mut index_buf = Vec::new();
    pb_push_len_field(2, &doc_buf, &mut index_buf);

    let Ok(parsed) = decode_scip_index_protobuf(&index_buf) else {
        diagnostics
            .push("SCIP protobuf wire decode failed on canonical kind roundtrip".to_string());
        return 0.0;
    };
    let Some(doc) = parsed.documents.first() else {
        diagnostics.push("SCIP protobuf wire decode returned 0 documents".to_string());
        return 0.0;
    };
    let mut ok = 0usize;
    for (_, display, kind_id, expected_kind) in cases {
        let found = doc.symbols.iter().find(|s| s.display_name == *display);
        if found.is_some_and(|s| s.kind == *expected_kind) {
            ok += 1;
        } else {
            diagnostics.push(format!(
                "SCIP wire kind mismatch for `{display}` (wire={kind_id}): expected `{expected_kind}`, got {:?}",
                found.map(|s| s.kind.as_str())
            ));
        }
    }
    (ok as f64) / (cases.len() as f64)
}

/// Verify `ADR-0013` / `DF-314-32` SCIP egress sensitivity gating: default `Constitution`
/// (`scip_sensitivity: None`) resolves fail-closed to `LocalOnly` and blocks SCIP leakage under
/// `cloud_llm` (while remaining searchable under `strictly_local`), whereas explicit `Shareable`
/// and `Public` repo ceilings permit `cloud_llm` recall and `strictly_local` lockfiles override all.
fn verify_scip_sensitivity_egress_gating(diagnostics: &mut Vec<String>) -> Result<bool, String> {
    let default_const = Constitution::default_profile();
    let default_ceiling = effective_repo_scip_ceiling(Some(&default_const), None);
    let default_eff = resolve_effective_scip_sensitivity(None, default_ceiling);
    let relax_rejected =
        resolve_effective_scip_sensitivity(Some(Sensitivity::Shareable), default_ceiling).is_err();

    let mut shareable_const = Constitution::default_profile();
    shareable_const.scip_sensitivity = Some(Sensitivity::Shareable);
    let shareable_ceiling = effective_repo_scip_ceiling(Some(&shareable_const), None);
    let shareable_eff = resolve_effective_scip_sensitivity(None, shareable_ceiling);

    let mut public_const = Constitution::default_profile();
    public_const.scip_sensitivity = Some(Sensitivity::Public);
    let public_ceiling = effective_repo_scip_ceiling(Some(&public_const), None);
    let public_eff = resolve_effective_scip_sensitivity(None, public_ceiling);
    let strict_lock = PolicyLockfile {
        schema_version: "1.3".to_string(),
        effective_controls: PolicyControls::from_template(PolicyTemplateKind::Strict),
        hierarchy: vec!["template:strict".to_string()],
        constitution_blake3: None,
        rules_blake3: BTreeMap::new(),
        maintainers_blake3: None,
        packs_blake3: BTreeMap::new(),
        parent_controls_floor: None,
        lock_blake3: "0".repeat(64),
    };
    let floor_strict_lock = PolicyLockfile {
        schema_version: "1.3".to_string(),
        effective_controls: PolicyControls::from_template(PolicyTemplateKind::Balanced),
        hierarchy: vec!["template:balanced".to_string()],
        constitution_blake3: None,
        rules_blake3: BTreeMap::new(),
        maintainers_blake3: None,
        packs_blake3: BTreeMap::new(),
        parent_controls_floor: Some(PolicyControls::from_template(PolicyTemplateKind::Strict)),
        lock_blake3: "0".repeat(64),
    };
    let locked_override = effective_repo_scip_ceiling(Some(&public_const), Some(&strict_lock));
    let floor_override = effective_repo_scip_ceiling(Some(&public_const), Some(&floor_strict_lock));

    let lattice_ok = default_const.scip_sensitivity.is_none()
        && default_ceiling == Sensitivity::LocalOnly
        && default_eff == Ok(Sensitivity::LocalOnly)
        && relax_rejected
        && shareable_eff == Ok(Sensitivity::Shareable)
        && public_eff == Ok(Sensitivity::Public)
        && locked_override == Sensitivity::LocalOnly
        && floor_override == Sensitivity::LocalOnly;
    if !lattice_ok {
        diagnostics.push(format!(
            "SCIP sensitivity lattice mismatch: default={default_ceiling:?}/{default_eff:?}, relax_rejected={relax_rejected}, shareable={shareable_eff:?}, public={public_eff:?}, locked_override={locked_override:?}, floor_override={floor_override:?}"
        ));
        return Ok(false);
    }

    let pool = SqlitePool::open_code_in_memory(2)
        .map_err(|e| format!("failed opening sensitivity code pool: {e}"))?;
    let conn = pool
        .acquire()
        .map_err(|e| format!("failed acquiring sensitivity code conn: {e}"))?;
    let ns = "ws:layer2-scip-sensitivity";
    for (sens, file_path, symbol, display_name) in [
        (
            Sensitivity::LocalOnly,
            "crates/auth/src/token_issuer.rs",
            "rust-analyzer cargo auth 1.0.0 token_issuer/DefaultLocalTokenIssuer().",
            "DefaultLocalTokenIssuer",
        ),
        (
            Sensitivity::Shareable,
            "crates/api/src/router.rs",
            "rust-analyzer cargo api 1.0.0 router/ExplicitShareableRouter().",
            "ExplicitShareableRouter",
        ),
        (
            Sensitivity::Public,
            "crates/core/src/codec.rs",
            "rust-analyzer cargo core 1.0.0 codec/ExplicitPublicCodec().",
            "ExplicitPublicCodec",
        ),
    ] {
        upsert_scip_symbol_for_namespace(
            &conn,
            ns,
            sens,
            &ScipSymbol {
                file_path: file_path.to_string(),
                symbol: symbol.to_string(),
                kind: "Function".to_string(),
                display_name: display_name.to_string(),
                doc_summary: Some(format!("SCIP sensitivity eval probe for {display_name}.")),
            },
        )
        .map_err(|e| format!("failed seeding sensitivity SCIP symbol `{display_name}`: {e}"))?;
    }

    let cloud_local =
        search_code_symbols_for_paths(&conn, ns, "cloud_llm", "DefaultLocalTokenIssuer", &[], 8)
            .map_err(|e| format!("SCIP cloud_llm local_only query failed: {e}"))?;
    let local_local = search_code_symbols_for_paths(
        &conn,
        ns,
        "strictly_local",
        "DefaultLocalTokenIssuer",
        &[],
        8,
    )
    .map_err(|e| format!("SCIP strictly_local local_only query failed: {e}"))?;
    let cloud_shareable =
        search_code_symbols_for_paths(&conn, ns, "cloud_llm", "ExplicitShareableRouter", &[], 8)
            .map_err(|e| format!("SCIP cloud_llm shareable query failed: {e}"))?;
    let cloud_public =
        search_code_symbols_for_paths(&conn, ns, "cloud_llm", "ExplicitPublicCodec", &[], 8)
            .map_err(|e| format!("SCIP cloud_llm public query failed: {e}"))?;

    let ok = cloud_local.is_empty()
        && local_local
            .iter()
            .any(|h| h.display_name == "DefaultLocalTokenIssuer")
        && cloud_shareable
            .iter()
            .any(|h| h.display_name == "ExplicitShareableRouter")
        && cloud_public
            .iter()
            .any(|h| h.display_name == "ExplicitPublicCodec");
    if !ok {
        diagnostics.push(format!(
            "SCIP egress sensitivity check failed: cloud_local={}, local_local={}, cloud_shareable={}, cloud_public={}",
            cloud_local.len(),
            local_local.len(),
            cloud_shareable.len(),
            cloud_public.len()
        ));
    }
    Ok(ok)
}

#[derive(Default)]
struct ScipNonEmptyTallies {
    total_returned_top3: usize,
    relevant_returned_top3: usize,
    tail_total: usize,
    tail_recalled: usize,
    active_paths_total: usize,
    active_paths_recalled: usize,
    compound_total: usize,
    compound_recalled: usize,
}

fn score_non_empty_scip_query(
    query_id: &str,
    bucket: &str,
    has_active_paths: bool,
    expected_display_names: &[String],
    hit_names: &[&str],
    tallies: &mut ScipNonEmptyTallies,
    diagnostics: &mut Vec<String>,
) {
    let exp_set: HashSet<&str> = expected_display_names.iter().map(String::as_str).collect();
    let mut irrelevant = Vec::new();
    for &name in hit_names.iter().take(3) {
        tallies.total_returned_top3 += 1;
        if exp_set.contains(name) {
            tallies.relevant_returned_top3 += 1;
        } else {
            irrelevant.push(name);
        }
    }
    if !irrelevant.is_empty() {
        diagnostics.push(format!(
            "{query_id}: irrelevant top-3={irrelevant:?} (expected={expected_display_names:?}, all={hit_names:?})"
        ));
    }
    let any_top3_relevant = hit_names.iter().take(3).any(|name| exp_set.contains(name));
    if bucket == "prompt_tail" {
        tallies.tail_total += 1;
        if any_top3_relevant {
            tallies.tail_recalled += 1;
        }
    }
    if has_active_paths {
        tallies.active_paths_total += 1;
        if any_top3_relevant {
            tallies.active_paths_recalled += 1;
        }
    }
    if bucket == "compound_multi_topic" {
        tallies.compound_total += 1;
        let top_k = 3usize.max(exp_set.len());
        let top_names: HashSet<&str> = hit_names.iter().take(top_k).copied().collect();
        let mut missing: Vec<&str> = exp_set
            .iter()
            .copied()
            .filter(|name| !top_names.contains(name))
            .collect();
        missing.sort_unstable();
        if !exp_set.is_empty() && missing.is_empty() {
            tallies.compound_recalled += 1;
        } else {
            diagnostics.push(format!(
                "{query_id}: compound_multi_topic missing {missing:?} from top-{top_k} (expected_unique={}, all={hit_names:?})",
                exp_set.len()
            ));
        }
    }
}

pub fn run_scip_natural_prompt_eval(
    corpus_path: &Path,
) -> Result<(ScipNaturalBenchmarkSummary, Vec<String>), String> {
    let raw = fs::read_to_string(corpus_path)
        .map_err(|e| format!("failed reading `{}`: {e}", corpus_path.display()))?;
    let corpus: ScipNaturalCorpus = serde_json::from_str(&raw)
        .map_err(|e| format!("failed parsing `{}`: {e}", corpus_path.display()))?;

    let code_pool = SqlitePool::open_code_in_memory(2)
        .map_err(|e| format!("failed opening in-memory code pool: {e}"))?;
    let conn = code_pool
        .acquire()
        .map_err(|e| format!("failed acquiring code conn: {e}"))?;

    let mut test_symbols: HashSet<String> = HashSet::new();
    for s in &corpus.symbols {
        if s.is_test {
            test_symbols.insert(s.display_name.clone());
        }
        upsert_scip_symbol_for_namespace(
            &conn,
            &corpus.namespace,
            Sensitivity::Public,
            &ScipSymbol {
                file_path: s.file_path.clone(),
                symbol: s.symbol.clone(),
                kind: s.kind.clone(),
                display_name: s.display_name.clone(),
                doc_summary: s.doc_summary.clone(),
            },
        )
        .map_err(|e| format!("failed seeding SCIP symbol `{}`: {e}", s.display_name))?;
    }

    let mut diagnostics: Vec<String> = Vec::new();
    let enum_member_kind_accuracy = verify_scip_protobuf_wire_kinds(&mut diagnostics);
    let default_sensitivity_gating_verified =
        verify_scip_sensitivity_egress_gating(&mut diagnostics)?;

    let mut tallies = ScipNonEmptyTallies::default();
    let mut total_returned_all = 0usize;
    let mut leaked_test_symbols = 0usize;
    let mut abstain_total = 0usize;
    let mut abstain_ok = 0usize;
    let mut meta_ood_total = 0usize;
    let mut meta_ood_ok = 0usize;
    let mut reference_noise_hits = 0usize;
    let mut forbidden_symbol_hits = 0usize;

    for q in &corpus.queries {
        let hits = search_code_symbols_for_paths(
            &conn,
            &corpus.namespace,
            "cloud_llm",
            &q.query,
            &q.active_paths,
            8,
        )
        .map_err(|e| format!("SCIP query `{}` failed: {e}", q.id))?;

        let forb_set: HashSet<&str> = q
            .forbidden_display_names
            .iter()
            .map(String::as_str)
            .collect();

        let hit_names: Vec<&str> = hits.iter().map(|h| h.display_name.as_str()).collect();
        for h in &hits {
            total_returned_all += 1;
            if test_symbols.contains(&h.display_name) {
                leaked_test_symbols += 1;
            }
            if h.kind.eq_ignore_ascii_case("reference") || h.display_name == "crate" {
                reference_noise_hits += 1;
                diagnostics.push(format!(
                    "{}: reference/crate noise `{}` ({}) returned",
                    q.id, h.display_name, h.kind
                ));
            }
            if forb_set.contains(h.display_name.as_str()) {
                forbidden_symbol_hits += 1;
                diagnostics.push(format!(
                    "{}: forbidden symbol `{}` returned (all={hit_names:?})",
                    q.id, h.display_name
                ));
            }
        }

        if q.expect_empty {
            abstain_total += 1;
            if q.bucket == "meta_ood" {
                meta_ood_total += 1;
            }
            if hits.is_empty() {
                abstain_ok += 1;
                if q.bucket == "meta_ood" {
                    meta_ood_ok += 1;
                }
            } else {
                diagnostics.push(format!("{}: expected empty, got {hit_names:?}", q.id));
            }
        } else {
            score_non_empty_scip_query(
                &q.id,
                &q.bucket,
                !q.active_paths.is_empty(),
                &q.expected_display_names,
                &hit_names,
                &mut tallies,
                &mut diagnostics,
            );
        }
    }

    let ScipNonEmptyTallies {
        total_returned_top3,
        relevant_returned_top3,
        tail_total,
        tail_recalled,
        active_paths_total,
        active_paths_recalled,
        compound_total,
        compound_recalled,
    } = tallies;

    let precision_at_3 = if total_returned_top3 == 0 {
        0.0
    } else {
        (relevant_returned_top3 as f64) / (total_returned_top3 as f64)
    };
    let test_symbol_leak_rate = if total_returned_all == 0 {
        0.0
    } else {
        (leaked_test_symbols as f64) / (total_returned_all as f64)
    };
    let prompt_tail_recall = if tail_total == 0 {
        1.0
    } else {
        (tail_recalled as f64) / (tail_total as f64)
    };
    let active_paths_recall = if active_paths_total == 0 {
        1.0
    } else {
        (active_paths_recalled as f64) / (active_paths_total as f64)
    };
    let compound_multi_topic_recall = if compound_total == 0 {
        1.0
    } else {
        (compound_recalled as f64) / (compound_total as f64)
    };
    let abstention_precision = if abstain_total == 0 {
        1.0
    } else {
        (abstain_ok as f64) / (abstain_total as f64)
    };
    let meta_prompt_scip_abstention = if meta_ood_total == 0 {
        1.0
    } else {
        (meta_ood_ok as f64) / (meta_ood_total as f64)
    };

    let mut failures = Vec::new();
    let t = &corpus.thresholds;
    if enum_member_kind_accuracy < 1.0 {
        failures.push(format!(
            "Layer 2 SCIP enum_member_kind_accuracy {:.3} < 1.000",
            enum_member_kind_accuracy
        ));
    }
    if reference_noise_hits > 0 {
        failures.push(format!(
            "Layer 2 SCIP reference_noise_hits {} > 0",
            reference_noise_hits
        ));
    }
    if precision_at_3 < t.min_precision_at_3 {
        failures.push(format!(
            "Layer 2 SCIP precision@3 {:.3} < {:.3}",
            precision_at_3, t.min_precision_at_3
        ));
    }
    if test_symbol_leak_rate > t.max_test_symbol_leak_rate {
        failures.push(format!(
            "Layer 2 SCIP test_symbol_leak_rate {:.3} > {:.3}",
            test_symbol_leak_rate, t.max_test_symbol_leak_rate
        ));
    }
    if prompt_tail_recall < t.min_prompt_tail_recall {
        failures.push(format!(
            "Layer 2 SCIP prompt_tail_recall {:.3} < {:.3}",
            prompt_tail_recall, t.min_prompt_tail_recall
        ));
    }
    if active_paths_recall < t.min_active_paths_recall {
        failures.push(format!(
            "Layer 2 SCIP active_paths_recall {:.3} < {:.3}",
            active_paths_recall, t.min_active_paths_recall
        ));
    }
    if compound_multi_topic_recall < t.min_compound_multi_topic_recall {
        failures.push(format!(
            "Layer 2 SCIP compound_multi_topic_recall {:.3} < {:.3}",
            compound_multi_topic_recall, t.min_compound_multi_topic_recall
        ));
    }
    if abstention_precision < t.min_abstention_precision {
        failures.push(format!(
            "Layer 2 SCIP abstention_precision {:.3} < {:.3}",
            abstention_precision, t.min_abstention_precision
        ));
    }
    if meta_prompt_scip_abstention < 1.0 {
        failures.push(format!(
            "Layer 2 SCIP meta_prompt_scip_abstention {:.3} < 1.000",
            meta_prompt_scip_abstention
        ));
    }
    if forbidden_symbol_hits > 0 {
        failures.push(format!(
            "Layer 2 SCIP forbidden_symbol_hits {} > 0",
            forbidden_symbol_hits
        ));
    }
    if !default_sensitivity_gating_verified {
        failures.push(
            "Layer 2 SCIP default_sensitivity_gating_verified failed (LocalOnly must block cloud_llm while Shareable/Public permit it)"
                .to_string(),
        );
    }

    let summary = ScipNaturalBenchmarkSummary {
        corpus_id: corpus.corpus_id,
        total_queries: corpus.queries.len(),
        precision_at_3,
        test_symbol_leak_rate,
        prompt_tail_recall,
        abstention_precision,
        active_paths_recall,
        compound_multi_topic_recall,
        meta_prompt_scip_abstention,
        enum_member_kind_accuracy,
        reference_noise_hits,
        forbidden_symbol_hits,
        default_sensitivity_gating_verified,
        diagnostics,
        passed: failures.is_empty(),
    };
    Ok((summary, failures))
}
