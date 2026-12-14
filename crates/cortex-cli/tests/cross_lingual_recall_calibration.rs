//! Opt-in neural cross-lingual recall calibration and OOD separation test.
//!
//! Seeds the real workspace `docs/adr/ADR-*.md` records and `_genesis/constitution.yaml` axioms
//! into an in-memory `CortexEngine` with the local neural `multilingual-e5-small` embedder to
//! measure and verify language-agnostic statistical standout separation between pure non-English
//! conceptual queries and OOD / chatter prompts.

#![forbid(unsafe_code)]

use cortex_cli::neural_embed::{
    EmbedderResolveOptions, EmbedderSelectionMode, resolve_workspace_embedder_detailed,
};
use cortex_core::rcu::topk::search_snapshot_cosine_top_k_with_floor_and_stats;
use cortex_core::{
    ApprovalAttestation, Constitution, CortexEngine, EpistemicStatus, NewNode, NodeType,
    RecallRequest, Reversibility, Sensitivity, StageStatus, parse_markdown_adr,
    sync_constitution_axioms_into_store,
};
use std::fs;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

fn resolve_cortex_home() -> PathBuf {
    if let Some(ch) = std::env::var_os("CORTEX_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(ch);
    }
    let home = std::env::var_os("HOME").expect("HOME env var");
    PathBuf::from(home).join(".cortex")
}

#[test]
#[ignore = "requires installed local multilingual-e5-small weights"]
fn neural_cross_lingual_standout_separation_on_workspace_corpus() {
    let cortex_home = resolve_cortex_home();
    let opts = EmbedderResolveOptions::for_cortex_home(cortex_home, EmbedderSelectionMode::Neural);
    let resolved = resolve_workspace_embedder_detailed(&opts)
        .expect("neural multilingual-e5-small weights must be installed");
    assert!(resolved.embedder.is_neural_e5());

    let root = repo_root();
    let engine = CortexEngine::open_in_memory_with_embedder(resolved.embedder)
        .expect("open in-memory engine");
    let ns = "ws:calibration";
    let att = ApprovalAttestation::TestSynthetic {
        reviewer_id: "calibration-test".to_string(),
    };

    let (constitution, on_disk) =
        Constitution::load_from_workspace(&root).expect("load constitution");
    if on_disk {
        sync_constitution_axioms_into_store(
            engine.cortex_pool(),
            engine.rcu(),
            engine.embedder().as_ref(),
            ns,
            &constitution,
            "2026-12-14T00:00:00Z",
        )
        .expect("sync axioms");
    }

    let mut adr_paths: Vec<PathBuf> = fs::read_dir(root.join("docs/adr"))
        .expect("read docs/adr")
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("ADR-") && n.ends_with(".md"))
        })
        .collect();
    adr_paths.sort();

    for path in &adr_paths {
        let raw = fs::read_to_string(path).expect("read adr");
        let parsed = parse_markdown_adr(&raw).expect("parse adr");
        let node = NewNode {
            uid: parsed.frontmatter.uid.expect("adr uid"),
            namespace: ns.to_string(),
            node_type: NodeType::Decision,
            title: parsed.frontmatter.title.expect("adr title"),
            body: parsed.body,
            reversibility: parsed
                .frontmatter
                .reversibility
                .unwrap_or(Reversibility::OneWayDoor),
            epistemic_status: EpistemicStatus::HumanVerified,
            stage_status: StageStatus::Active,
            sensitivity: Some(Sensitivity::Public),
            model_id: None,
            valid_from: parsed
                .frontmatter
                .valid_from
                .unwrap_or_else(|| "2026-12-14".to_string()),
            origin_trace_id: None,
            review_horizon_days: parsed.frontmatter.review_horizon_days.or(Some(180)),
            created_at: "2026-12-14T00:00:00Z".to_string(),
        };
        engine.insert_node_attested(&node, &att).expect("seed adr");
    }

    let snap = engine.rcu().load_snapshot();
    let cross_lingual_queries: [(&str, &str, &str); 9] = [
        (
            "TR-ADR15",
            "ADR-0015",
            "Negasyon içeren kuralların sessizce duplicate olarak düşürülmesini önleyen kanonik birim eşdeğerliği politikası nedir?",
        ),
        (
            "TR-ADR22",
            "ADR-0022",
            "Ajanların kabuk komutlarında yalnızca salt okunur denetim alt komutlarına izin verip değiştiren komutları engelleyen güvenlik sınırı nasıl çalışıyor?",
        ),
        (
            "TR-ADR13",
            "ADR-0013",
            "Yalnızca yerel gizlilik etiketine sahip kod sembollerinin bulut dil modeline sızmasını engelleyen anlık iptal mekanizması nedir?",
        ),
        (
            "TR-ADR02",
            "ADR-0002",
            "Korumalı dosyalara geçici ve kapsamlı erişim izni talebi nasıl onaylanır ve ne zaman süresi dolar?",
        ),
        (
            "TR-ADR21",
            "ADR-0021",
            "Çalışma alanındaki yerel git kayıt ve dal oluşturma komutları varsayılan olarak neden izinli?",
        ),
        (
            "DE-ADR15",
            "ADR-0015",
            "Wie verhindert die kanonische Einheitenäquivalenz das stille Verwerfen negierter Regeln als Duplikate?",
        ),
        (
            "FR-ADR22",
            "ADR-0022",
            "Comment la frontière de gouvernance autorise-t-elle uniquement les sous-commandes shell en lecture seule vérifiées?",
        ),
        (
            "ES-ADR02",
            "ADR-0002",
            "¿Cómo funcionan los permisos de acceso temporales con alcance limitado para archivos protegidos?",
        ),
        (
            "JA-ADR13",
            "ADR-0013",
            "ローカル専用のコードシンボルがクラウドLLMへ流出するのを防ぐ即時失効の仕組みは何ですか？",
        ),
    ];

    let ood_queries: [(&str, &str); 14] = [
        ("OOD-EN-META1", "Review the open pull requests and plan next sprint velocity"),
        ("OOD-EN-META2", "Can you summarize the agenda for tomorrow's standup meeting?"),
        ("OOD-EN-CHAT", "ok thanks sounds good"),
        ("OOD-EN-COOK", "How do I bake crusty sourdough bread with a dutch oven?"),
        ("OOD-TR-CHAT", "tamam tesekkurler devam edelim simdi"),
        ("OOD-TR-COOK", "Evde ekşi mayalı ekmek hamuru kaç saat mayalanmalıdır?"),
        ("OOD-DEV-CLIPPY", "Fix all clippy warnings across the Cargo workspace"),
        ("OOD-DEV-DUR", "Use structured logging with durations in milliseconds"),
        ("OOD-DEV-RENAME", "Rename variable idx to index in this helper loop"),
        ("OOD-DEV-CSS", "Center a flexbox container vertically and horizontally in CSS"),
        ("OOD-DEV-JSON", "Pretty print a nested JSON payload sorted alphabetically by key"),
        ("OOD-DEV-REGEX", "Write a regular expression that validates ISO calendar dates"),
        ("OOD-DE-CHAT", "danke schön, das sieht gut aus"),
        ("OOD-JA-CHAT", "わかりました、ありがとうございます"),
    ];

    eprintln!("\n=== CROSS-LINGUAL IN-DOMAIN ({} nodes) ===", adr_paths.len() + 5);
    for (id, expected, query) in cross_lingual_queries {
        let qv = engine.embedder().embed_query(query);
        let (hits, stats) = search_snapshot_cosine_top_k_with_floor_and_stats(
            &snap, &qv, ns, "cloud_llm", 5, 0.70,
        );
        let st = stats.expect("stats");
        let top = &hits[0];
        let exp_rank = hits
            .iter()
            .position(|(n, _)| n.uid == expected)
            .map(|i| (i + 1, hits[i].1));
        let sigma = (1.4826 * st.mad).max(0.008);
        let z = (top.1 - st.median) / sigma;
        let recall = engine
            .recall_context(&RecallRequest {
                query,
                namespace: ns,
                egress_mode: "cloud_llm",
                top_k: 5,
                token_budget: 2048,
                now_iso_opt: Some("2026-12-14T00:00:00Z"),
            })
            .expect("recall");
        let recalled: Vec<&str> = recall.active_hits.iter().map(|h| h.uid.as_str()).collect();
        eprintln!(
            "{id:12} exp={expected} top={}({:.4}) med={:.4} mad={:.4} q75={:.4} d_med={:+.4} d_q75={:+.4} z={:.2} exp_rank={exp_rank:?} recalled={recalled:?}",
            top.0.uid, top.1, st.median, st.mad, st.q75, top.1 - st.median, top.1 - st.q75, z
        );
        if matches!(id, "TR-ADR15" | "DE-ADR15" | "FR-ADR22" | "ES-ADR02") {
            assert_eq!(
                recalled.first().copied(),
                Some(expected),
                "cross-lingual standout query `{id}` must recall `{expected}` at rank #1: {recalled:?}"
            );
        }
    }

    eprintln!("\n=== OOD / CHATTER ===");
    for (id, query) in ood_queries {
        let qv = engine.embedder().embed_query(query);
        let (hits, stats) = search_snapshot_cosine_top_k_with_floor_and_stats(
            &snap, &qv, ns, "cloud_llm", 5, 0.70,
        );
        let st = stats.expect("stats");
        let top = &hits[0];
        let sigma = (1.4826 * st.mad).max(0.008);
        let z = (top.1 - st.median) / sigma;
        let recall = engine
            .recall_context(&RecallRequest {
                query,
                namespace: ns,
                egress_mode: "cloud_llm",
                top_k: 5,
                token_budget: 2048,
                now_iso_opt: Some("2026-12-14T00:00:00Z"),
            })
            .expect("recall");
        let recalled: Vec<&str> = recall.active_hits.iter().map(|h| h.uid.as_str()).collect();
        eprintln!(
            "{id:14} top={}({:.4}) med={:.4} mad={:.4} q75={:.4} d_med={:+.4} d_q75={:+.4} z={:.2} recalled={recalled:?}",
            top.0.uid, top.1, st.median, st.mad, st.q75, top.1 - st.median, top.1 - st.q75, z
        );
        assert!(
            recalled.is_empty(),
            "OOD/chatter query `{id}` must abstain cleanly, got {recalled:?}"
        );
    }
}
