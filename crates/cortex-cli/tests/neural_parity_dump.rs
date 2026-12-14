//! Opt-in triple-target neural embedding and `DecisionHead` parity dump harness
//! (`ADR-0006` §1.4, `ADR-0029` §3).
//!
//! Runs the compiled `multilingual-e5-small` neural backend (`CandleXlmrEmbedder` on macOS,
//! `OrtXlmrEmbedder` on Linux GNU, `TractXlmrEmbedder` on Linux musl) strictly in
//! `EmbedderSelectionMode::Neural` over:
//! 1. The 73-item bilingual EN+TR recall cosine slice (including the `> 300`-token truncation
//!    check exercising `E5_QUERY_MAX_SEQ_LEN = 256`), and
//! 2. A deterministic 112-item multilingual U-Gate classification slice spanning all 4 intent
//!    categories across 6 seen (`en`, `tr`, `de`, `fr`, `ja`, `zh`) and 4 unseen (`es`, `ko`,
//!    `ru`, `ar`) languages scored with `DecisionHead::v2_calibrated_mlp()`.

#![forbid(unsafe_code)]

use cortex_cli::eval_ugate_v2::{
    DEFAULT_UGATE_V2_BENCHMARK_FILENAME, UGateV2BenchmarkFile, load_ugate_v2_benchmark,
};
use cortex_cli::neural_embed::{
    E5_QUERY_MAX_SEQ_LEN, EmbedderResolveOptions, EmbedderSelectionMode, is_neural_e5_model_id,
    resolve_workspace_embedder_detailed,
};
use cortex_cli::toolchain::sha256_hex;
use cortex_core::ugate::decision_head::DECISION_HEAD_MLP_F16_BLAKE3;
use cortex_core::{
    DECISION_HEAD_NUM_CLASSES, DecisionHead, E5_HIDDEN_SIZE, IntentClass, PrefilterOutcome,
    format_e5_passage, format_e5_query, prefilter_sentence,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const PARITY_SCHEMA_VERSION: u32 = 2;
const EN_QUERY_COUNT: usize = 24;
const TR_QUERY_COUNT: usize = 24;
const EN_PASSAGE_COUNT: usize = 12;
const TR_PASSAGE_COUNT: usize = 12;
const TRUNC_PROBE_ID: &str = "probe-trunc-256";
const TRUNC_MIN_WORDS: usize = 350;
const TOTAL_PROBE_COUNT: usize =
    EN_QUERY_COUNT + TR_QUERY_COUNT + EN_PASSAGE_COUNT + TR_PASSAGE_COUNT + 1;
const UGATE_PARITY_MIN_COUNT: usize = 96;
const UGATE_SEEN_LANGS: [&str; 6] = ["en", "tr", "de", "fr", "ja", "zh"];
const UGATE_UNSEEN_LANGS: [&str; 4] = ["es", "ko", "ru", "ar"];
const UGATE_CATEGORIES: [&str; 4] = [
    "standing_rule",
    "unpunctuated_question",
    "ephemeral_debug",
    "chatter_ack",
];

#[derive(Debug, Deserialize)]
struct CorpusFile {
    seed_nodes: Vec<CorpusSeedNode>,
    queries: Vec<CorpusQuery>,
}

#[derive(Debug, Deserialize)]
struct CorpusSeedNode {
    uid: String,
    title: String,
    body: String,
    stage_status: String,
}

#[derive(Debug, Deserialize)]
struct CorpusQuery {
    id: String,
    lang: String,
    query: String,
    expected_uids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProbeInput {
    Query(String),
    Passage { title: String, body: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParityProbeSpec {
    id: String,
    kind: &'static str,
    lang: &'static str,
    text_sha256: String,
    input: ProbeInput,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParityUgateSpec {
    id: String,
    lang: String,
    split: &'static str,
    category: String,
    text_sha256: String,
    cleaned_text: String,
}

#[derive(Debug, Serialize)]
struct ParityDumpFile {
    schema_version: u32,
    model_id: String,
    embedder_kind: String,
    target_os: &'static str,
    target_arch: &'static str,
    target_env: &'static str,
    probe_count: usize,
    probes: Vec<ParityProbeVector>,
    ugate_head_version: String,
    ugate_head_blake3: &'static str,
    ugate_count: usize,
    ugate_probes: Vec<ParityUgateScore>,
}

#[derive(Debug, Serialize)]
struct ParityProbeVector {
    id: String,
    kind: &'static str,
    lang: &'static str,
    text_sha256: String,
    vector: Vec<f32>,
}

#[derive(Debug, Serialize)]
struct ParityUgateScore {
    id: String,
    lang: String,
    split: &'static str,
    category: String,
    text_sha256: String,
    best_class: &'static str,
    admitted_standing_rule: bool,
    rule_prob: f32,
    margin: f32,
    probs: [f32; DECISION_HEAD_NUM_CLASSES],
}

const fn intent_class_name(cls: IntentClass) -> &'static str {
    match cls {
        IntentClass::StandingRule => "StandingRule",
        IntentClass::QuestionExplain => "QuestionExplain",
        IntentClass::EphemeralTaskDebug => "EphemeralTaskDebug",
        IntentClass::ChatterAck => "ChatterAck",
    }
}

fn default_ugate_benchmark_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root from CARGO_MANIFEST_DIR")
        .join("eval")
        .join(DEFAULT_UGATE_V2_BENCHMARK_FILENAME)
}

fn select_ugate_parity_specs(bench: &UGateV2BenchmarkFile) -> Vec<ParityUgateSpec> {
    let mut out = Vec::new();
    // 48 seen-language samples: 2 per (6 seen langs x 4 intent categories) from blind_holdout.
    for lang in UGATE_SEEN_LANGS {
        for cat in UGATE_CATEGORIES {
            let mut picked = 0usize;
            for c in &bench.blind_holdout.passive_cases {
                if c.lang == lang && c.category == cat && c.role.eq_ignore_ascii_case("user")
                    && let PrefilterOutcome::Pass { cleaned } = prefilter_sentence(&c.text)
                {
                    let canonical = format_e5_query(&cleaned);
                    out.push(ParityUgateSpec {
                        id: format!("ugate-seen-{}", c.id),
                        lang: c.lang.clone(),
                        split: "blind_holdout",
                        category: c.category.clone(),
                        text_sha256: sha256_hex(canonical.as_bytes()),
                        cleaned_text: cleaned,
                    });
                    picked += 1;
                    if picked == 2 {
                        break;
                    }
                }
            }
            assert_eq!(
                picked, 2,
                "expected 2 prefilter-passing blind_holdout samples for ({lang}, {cat})"
            );
        }
    }
    // 64 unseen-language samples: all 16 per (es, ko, ru, ar) from unseen_language_holdout.
    let unseen = bench
        .unseen_language_holdout
        .as_ref()
        .expect("unseen_language_holdout must be present for parity dump");
    for lang in UGATE_UNSEEN_LANGS {
        for cat in UGATE_CATEGORIES {
            let mut picked = 0usize;
            for c in &unseen.passive_cases {
                if c.lang == lang && c.category == cat && c.role.eq_ignore_ascii_case("user")
                    && let PrefilterOutcome::Pass { cleaned } = prefilter_sentence(&c.text)
                {
                    let canonical = format_e5_query(&cleaned);
                    out.push(ParityUgateSpec {
                        id: format!("ugate-unseen-{}", c.id),
                        lang: c.lang.clone(),
                        split: "unseen_language_holdout",
                        category: c.category.clone(),
                        text_sha256: sha256_hex(canonical.as_bytes()),
                        cleaned_text: cleaned,
                    });
                    picked += 1;
                }
            }
            assert_eq!(
                picked, 4,
                "expected 4 prefilter-passing unseen_language_holdout samples for ({lang}, {cat})"
            );
        }
    }
    assert!(out.len() >= UGATE_PARITY_MIN_COUNT);
    out
}

const fn current_target_env() -> &'static str {
    if cfg!(target_env = "gnu") {
        "gnu"
    } else if cfg!(target_env = "musl") {
        "musl"
    } else if cfg!(target_env = "msvc") {
        "msvc"
    } else {
        ""
    }
}

fn default_corpus_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root from CARGO_MANIFEST_DIR")
        .join("eval")
        .join("sprint2_recall_corpus.json")
}

fn required_env_path(name: &str) -> PathBuf {
    let raw = std::env::var_os(name)
        .filter(|val| !val.is_empty())
        .unwrap_or_else(|| panic!("missing required non-empty environment variable `{name}`"));
    assert!(
        !raw.to_string_lossy().trim().is_empty(),
        "environment variable `{name}` must not be whitespace-only"
    );
    PathBuf::from(raw)
}

fn resolve_corpus_path() -> PathBuf {
    match std::env::var_os("CORTEX_PARITY_CORPUS").filter(|val| !val.is_empty()) {
        Some(raw) => {
            assert!(
                !raw.to_string_lossy().trim().is_empty(),
                "environment variable `CORTEX_PARITY_CORPUS` must not be whitespace-only"
            );
            PathBuf::from(raw)
        }
        None => default_corpus_path(),
    }
}

fn load_corpus(path: &Path) -> CorpusFile {
    let raw = fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("failed reading parity corpus `{}`: {err}", path.display()));
    serde_json::from_str(&raw)
        .unwrap_or_else(|err| panic!("failed parsing parity corpus `{}`: {err}", path.display()))
}

fn contains_turkish_diacritic(text: &str) -> bool {
    text.chars().any(|ch| {
        matches!(
            ch,
            'ç' | 'ğ' | 'ı' | 'ö' | 'ş' | 'ü' | 'Ç' | 'Ğ' | 'İ' | 'Ö' | 'Ş' | 'Ü'
        )
    })
}

fn select_parity_probes(corpus: &CorpusFile) -> Vec<ParityProbeSpec> {
    let en_queries: Vec<&CorpusQuery> = corpus
        .queries
        .iter()
        .filter(|query| query.lang.eq_ignore_ascii_case("en") && !query.query.trim().is_empty())
        .collect();
    let tr_queries: Vec<&CorpusQuery> = corpus
        .queries
        .iter()
        .filter(|query| query.lang.eq_ignore_ascii_case("tr") && !query.query.trim().is_empty())
        .collect();

    assert!(
        en_queries.len() >= EN_QUERY_COUNT,
        "corpus has only {} EN queries (need >= {EN_QUERY_COUNT})",
        en_queries.len()
    );
    assert!(
        tr_queries.len() >= TR_QUERY_COUNT,
        "corpus has only {} TR queries (need >= {TR_QUERY_COUNT})",
        tr_queries.len()
    );

    let mut probes = Vec::with_capacity(TOTAL_PROBE_COUNT);

    for query in en_queries.iter().take(EN_QUERY_COUNT) {
        let canonical = format_e5_query(&query.query);
        probes.push(ParityProbeSpec {
            id: format!("query-en-{}", query.id),
            kind: "query",
            lang: "en",
            text_sha256: sha256_hex(canonical.as_bytes()),
            input: ProbeInput::Query(query.query.clone()),
        });
    }

    for query in tr_queries.iter().take(TR_QUERY_COUNT) {
        let canonical = format_e5_query(&query.query);
        probes.push(ParityProbeSpec {
            id: format!("query-tr-{}", query.id),
            kind: "query",
            lang: "tr",
            text_sha256: sha256_hex(canonical.as_bytes()),
            input: ProbeInput::Query(query.query.clone()),
        });
    }

    let active_nodes: Vec<&CorpusSeedNode> = corpus
        .seed_nodes
        .iter()
        .filter(|node| {
            node.stage_status.eq_ignore_ascii_case("ACTIVE")
                && !node.title.trim().is_empty()
                && !node.body.trim().is_empty()
        })
        .collect();
    let active_by_uid: BTreeMap<&str, &CorpusSeedNode> = active_nodes
        .iter()
        .map(|node| (node.uid.as_str(), *node))
        .collect();

    // 12 EN passages: prefer active `seed_nodes` whose body is English; when corpus seed nodes
    // carry English titles + Turkish bodies (as in `sprint2_recall_corpus.json`), pair distinct
    // active English titles with held-out EN queries (`en_queries[24..]`).
    let mut used_en_uids = BTreeSet::new();
    let mut en_passages = Vec::with_capacity(EN_PASSAGE_COUNT);
    for node in &active_nodes {
        if en_passages.len() == EN_PASSAGE_COUNT {
            break;
        }
        if !contains_turkish_diacritic(&node.title)
            && !contains_turkish_diacritic(&node.body)
            && used_en_uids.insert(node.uid.clone())
        {
            let canonical = format_e5_passage(&node.title, &node.body);
            en_passages.push(ParityProbeSpec {
                id: format!("passage-en-{}", node.uid),
                kind: "passage",
                lang: "en",
                text_sha256: sha256_hex(canonical.as_bytes()),
                input: ProbeInput::Passage {
                    title: node.title.clone(),
                    body: node.body.clone(),
                },
            });
        }
    }
    for query in en_queries.iter().skip(EN_QUERY_COUNT) {
        if en_passages.len() == EN_PASSAGE_COUNT {
            break;
        }
        let Some(uid) = query.expected_uids.first().map(String::as_str) else {
            continue;
        };
        let Some(node) = active_by_uid.get(uid).copied() else {
            continue;
        };
        if !contains_turkish_diacritic(&node.title)
            && !contains_turkish_diacritic(&query.query)
            && used_en_uids.insert(node.uid.clone())
        {
            let canonical = format_e5_passage(&node.title, &query.query);
            en_passages.push(ParityProbeSpec {
                id: format!("passage-en-{}", node.uid),
                kind: "passage",
                lang: "en",
                text_sha256: sha256_hex(canonical.as_bytes()),
                input: ProbeInput::Passage {
                    title: node.title.clone(),
                    body: query.query.clone(),
                },
            });
        }
    }
    assert_eq!(
        en_passages.len(),
        EN_PASSAGE_COUNT,
        "corpus yielded {} EN passages (expected {EN_PASSAGE_COUNT})",
        en_passages.len()
    );
    probes.extend(en_passages);

    // 12 TR passages: distinct active `seed_nodes` carrying Turkish prose bodies.
    let mut tr_passages = Vec::with_capacity(TR_PASSAGE_COUNT);
    for node in &active_nodes {
        if tr_passages.len() == TR_PASSAGE_COUNT {
            break;
        }
        if !used_en_uids.contains(&node.uid) && contains_turkish_diacritic(&node.body) {
            let canonical = format_e5_passage(&node.title, &node.body);
            tr_passages.push(ParityProbeSpec {
                id: format!("passage-tr-{}", node.uid),
                kind: "passage",
                lang: "tr",
                text_sha256: sha256_hex(canonical.as_bytes()),
                input: ProbeInput::Passage {
                    title: node.title.clone(),
                    body: node.body.clone(),
                },
            });
        }
    }
    assert_eq!(
        tr_passages.len(),
        TR_PASSAGE_COUNT,
        "corpus yielded {} TR passages (expected {TR_PASSAGE_COUNT})",
        tr_passages.len()
    );
    probes.extend(tr_passages);

    // 1 deterministic >300-token mixed EN+TR query truncation probe verifying uniform
    // `E5_QUERY_MAX_SEQ_LEN = 256` truncation across Candle, ORT, and tract-onnx.
    let start_idx = if en_queries.len() >= 64 && tr_queries.len() >= 64 {
        48
    } else {
        0
    };
    let mut en_cycle = en_queries[start_idx..]
        .iter()
        .chain(en_queries.iter())
        .cycle();
    let mut tr_cycle = tr_queries[start_idx..]
        .iter()
        .chain(tr_queries.iter())
        .cycle();
    let mut trunc_parts = Vec::new();
    let mut trunc_words = 0usize;
    while trunc_parts.len() < 32 || trunc_words < TRUNC_MIN_WORDS {
        let en_q = en_cycle.next().expect("non-empty EN queries");
        let tr_q = tr_cycle.next().expect("non-empty TR queries");
        trunc_words += en_q.query.split_whitespace().count();
        trunc_words += tr_q.query.split_whitespace().count();
        trunc_parts.push(en_q.query.as_str());
        trunc_parts.push(tr_q.query.as_str());
    }
    let trunc_query = trunc_parts.join(" | ");
    let trunc_canonical = format_e5_query(&trunc_query);
    probes.push(ParityProbeSpec {
        id: TRUNC_PROBE_ID.to_string(),
        kind: "query",
        lang: "en+tr",
        text_sha256: sha256_hex(trunc_canonical.as_bytes()),
        input: ProbeInput::Query(trunc_query),
    });

    assert_eq!(probes.len(), TOTAL_PROBE_COUNT);
    probes
}

#[test]
fn neural_parity_probe_selection_is_deterministic_and_bilingual() {
    let corpus = load_corpus(&default_corpus_path());
    let probes_first = select_parity_probes(&corpus);
    let probes_second = select_parity_probes(&corpus);
    assert_eq!(
        probes_first, probes_second,
        "parity probe selection must be strictly deterministic"
    );
    assert_eq!(probes_first.len(), TOTAL_PROBE_COUNT);

    let mut counts: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    let mut unique_ids = BTreeSet::new();
    let mut unique_hashes = BTreeSet::new();
    let mut saw_trunc = false;

    for probe in &probes_first {
        *counts.entry((probe.kind, probe.lang)).or_insert(0) += 1;
        assert!(
            unique_ids.insert(probe.id.as_str()),
            "duplicate parity probe id `{}`",
            probe.id
        );
        assert_eq!(
            probe.text_sha256.len(),
            64,
            "probe `{}` sha256 length must be 64",
            probe.id
        );
        assert!(
            probe
                .text_sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')),
            "probe `{}` text_sha256 must be lowercase hex: {}",
            probe.id,
            probe.text_sha256
        );
        assert!(
            unique_hashes.insert(probe.text_sha256.as_str()),
            "duplicate parity probe canonical input hash for `{}`",
            probe.id
        );

        match (&probe.input, probe.kind, probe.lang) {
            (ProbeInput::Query(text), "query", "tr") => {
                assert!(
                    contains_turkish_diacritic(text),
                    "TR query `{}` should carry Turkish text",
                    probe.id
                );
            }
            (ProbeInput::Query(text), "query", "en") => {
                assert!(
                    !text.trim().is_empty(),
                    "EN query `{}` must be non-empty",
                    probe.id
                );
            }
            (ProbeInput::Passage { title, body }, "passage", "tr") => {
                assert!(
                    !title.trim().is_empty() && contains_turkish_diacritic(body),
                    "TR passage `{}` should carry titled Turkish body",
                    probe.id
                );
            }
            (ProbeInput::Passage { title, body }, "passage", "en") => {
                assert!(
                    !title.trim().is_empty()
                        && !body.trim().is_empty()
                        && !contains_turkish_diacritic(title)
                        && !contains_turkish_diacritic(body),
                    "EN passage `{}` should carry pure English title and body",
                    probe.id
                );
            }
            (ProbeInput::Query(text), "query", "en+tr") => {
                assert_eq!(probe.id, TRUNC_PROBE_ID);
                let words = text.split_whitespace().count();
                let min_words = 300usize.max(E5_QUERY_MAX_SEQ_LEN + 1);
                assert!(
                    words >= min_words,
                    "truncation probe `{}` word count ({words}) must exceed {min_words} tokens (cap={E5_QUERY_MAX_SEQ_LEN})",
                    probe.id
                );
                assert!(
                    contains_turkish_diacritic(text)
                        && text.chars().any(|ch| ch.is_ascii_alphabetic()),
                    "truncation probe `{}` must combine EN and TR text",
                    probe.id
                );
                saw_trunc = true;
            }
            other => panic!(
                "unexpected parity probe shape for `{}`: {other:?}",
                probe.id
            ),
        }
    }

    assert!(saw_trunc, "missing truncation probe `{TRUNC_PROBE_ID}`");
    assert_eq!(counts.get(&("query", "en")), Some(&EN_QUERY_COUNT));
    assert_eq!(counts.get(&("query", "tr")), Some(&TR_QUERY_COUNT));
    assert_eq!(counts.get(&("passage", "en")), Some(&EN_PASSAGE_COUNT));
    assert_eq!(counts.get(&("passage", "tr")), Some(&TR_PASSAGE_COUNT));
    assert_eq!(counts.get(&("query", "en+tr")), Some(&1));
}

#[test]
fn neural_parity_ugate_slice_is_deterministic_and_covers_all_classes_and_unseen_languages() {
    let (bench, _) = load_ugate_v2_benchmark(&default_ugate_benchmark_path())
        .expect("load U-Gate v2 benchmark");
    let first = select_ugate_parity_specs(&bench);
    let second = select_ugate_parity_specs(&bench);
    assert_eq!(first, second, "U-Gate parity slice selection must be deterministic");
    assert_eq!(first.len(), 112);
    assert!(first.len() >= UGATE_PARITY_MIN_COUNT);

    let mut ids = BTreeSet::new();
    let mut hashes = BTreeSet::new();
    let mut by_lang: BTreeMap<&str, usize> = BTreeMap::new();
    let mut by_cat: BTreeMap<&str, usize> = BTreeMap::new();
    for item in &first {
        assert!(ids.insert(item.id.as_str()), "duplicate ugate parity id {}", item.id);
        assert!(
            hashes.insert(item.text_sha256.as_str()),
            "duplicate ugate parity text hash for {}",
            item.id
        );
        *by_lang.entry(item.lang.as_str()).or_insert(0) += 1;
        *by_cat.entry(item.category.as_str()).or_insert(0) += 1;
    }
    for lang in UGATE_SEEN_LANGS {
        assert_eq!(by_lang.get(lang), Some(&8));
    }
    for lang in UGATE_UNSEEN_LANGS {
        assert_eq!(by_lang.get(lang), Some(&16));
    }
    for cat in UGATE_CATEGORIES {
        assert_eq!(by_cat.get(cat), Some(&28));
    }
}

#[test]
#[ignore = "opt-in triple-target neural embedding parity dump (DF-314-18)"]
fn dump_neural_parity_embeddings() {
    let cortex_home = required_env_path("CORTEX_HOME");
    let out_path = required_env_path("CORTEX_PARITY_OUT");
    let corpus_path = resolve_corpus_path();

    let opts = EmbedderResolveOptions::for_cortex_home(cortex_home, EmbedderSelectionMode::Neural);
    let resolved = resolve_workspace_embedder_detailed(&opts).unwrap_or_else(|err| {
        panic!("failed to resolve neural embedder in EmbedderSelectionMode::Neural: {err}")
    });
    let embedder_kind = resolved.kind.as_str();
    assert!(
        resolved.embedder.is_neural_e5()
            && embedder_kind.starts_with("neural_")
            && is_neural_e5_model_id(&resolved.model_id),
        "refusing neural parity dump on non-neural/deterministic fallback: embedder_kind={embedder_kind}, model_id={}",
        resolved.model_id
    );

    let corpus = load_corpus(&corpus_path);
    let specs = select_parity_probes(&corpus);
    let mut rendered_probes = Vec::with_capacity(specs.len());

    for spec in specs {
        let vector =
            match &spec.input {
                ProbeInput::Query(query) => resolved
                    .embedder
                    .try_embed_query(query)
                    .unwrap_or_else(|err| {
                        panic!("try_embed_query failed on probe `{}`: {err}", spec.id)
                    }),
                ProbeInput::Passage { title, body } => resolved
                    .embedder
                    .try_embed_passage(title, body)
                    .unwrap_or_else(|err| {
                        panic!("try_embed_passage failed on probe `{}`: {err}", spec.id)
                    }),
            };

        assert_eq!(
            vector.len(),
            E5_HIDDEN_SIZE,
            "probe `{}` returned dimension {} != {E5_HIDDEN_SIZE}",
            spec.id,
            vector.len()
        );
        assert!(
            vector.iter().all(|val| val.is_finite()),
            "probe `{}` produced non-finite (NaN/Inf) embedding component",
            spec.id
        );
        let norm_sq: f64 = vector
            .iter()
            .map(|&val| f64::from(val) * f64::from(val))
            .sum();
        let norm = norm_sq.sqrt();
        assert!(
            (norm - 1.0).abs() < 1e-4,
            "probe `{}` embedding failed unit L2 norm invariant: ||v||_2 = {norm:.6}",
            spec.id
        );

        rendered_probes.push(ParityProbeVector {
            id: spec.id,
            kind: spec.kind,
            lang: spec.lang,
            text_sha256: spec.text_sha256,
            vector,
        });
    }

    let (ugate_bench, _) = load_ugate_v2_benchmark(&default_ugate_benchmark_path())
        .expect("load U-Gate v2 benchmark for parity dump");
    let ugate_specs = select_ugate_parity_specs(&ugate_bench);
    let head = DecisionHead::v2_calibrated_mlp();
    let mut ugate_probes = Vec::with_capacity(ugate_specs.len());
    for spec in ugate_specs {
        let vec = resolved
            .embedder
            .try_embed_query(&spec.cleaned_text)
            .unwrap_or_else(|err| {
                panic!("try_embed_query failed on U-Gate parity item `{}`: {err}", spec.id)
            });
        let sc = head.score(&vec);
        ugate_probes.push(ParityUgateScore {
            id: spec.id,
            lang: spec.lang,
            split: spec.split,
            category: spec.category,
            text_sha256: spec.text_sha256,
            best_class: intent_class_name(sc.best_class),
            admitted_standing_rule: head.admits_standing_rule(&sc),
            rule_prob: sc.rule_prob,
            margin: sc.margin,
            probs: sc.probs,
        });
    }

    let dump = ParityDumpFile {
        schema_version: PARITY_SCHEMA_VERSION,
        model_id: resolved.model_id,
        embedder_kind: embedder_kind.to_string(),
        target_os: std::env::consts::OS,
        target_arch: std::env::consts::ARCH,
        target_env: current_target_env(),
        probe_count: rendered_probes.len(),
        probes: rendered_probes,
        ugate_head_version: head.version().to_string(),
        ugate_head_blake3: DECISION_HEAD_MLP_F16_BLAKE3,
        ugate_count: ugate_probes.len(),
        ugate_probes,
    };
    assert_eq!(dump.probe_count, TOTAL_PROBE_COUNT);
    assert!(dump.ugate_count >= UGATE_PARITY_MIN_COUNT);

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).unwrap_or_else(|err| {
            panic!(
                "failed creating output parent directory `{}`: {err}",
                parent.display()
            )
        });
    }

    let mut json_body = serde_json::to_string_pretty(&dump)
        .unwrap_or_else(|err| panic!("failed serializing parity dump JSON: {err}"));
    json_body.push('\n');
    fs::write(&out_path, json_body)
        .unwrap_or_else(|err| panic!("failed writing parity dump `{}`: {err}", out_path.display()));

    eprintln!(
        "neural_parity_dump: wrote {} probes (kind={}, model_id={}, target={}-{}-{}) to {}",
        dump.probe_count,
        dump.embedder_kind,
        dump.model_id,
        dump.target_os,
        dump.target_arch,
        if dump.target_env.is_empty() {
            "none"
        } else {
            dump.target_env
        },
        out_path.display()
    );
}
