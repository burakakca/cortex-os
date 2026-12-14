#![forbid(unsafe_code)]

use super::clauses::{clause_digest_for_node, parse_distilled_bullet_clauses};
use super::*;
use crate::xml_envelope::{
    CodeSymbolItem, RecallNodeItem, ReviewReminderItem, RevokedDecisionItem,
    render_cortex_context_xml_with_report_for_query,
};

fn sample_envelope() -> RecallEnvelopeData {
    RecallEnvelopeData {
        active_nodes: vec![RecallNodeItem {
            uid: "DEC-1".into(),
            node_type: "DECISION".into(),
            title: "Title DEC-1".into(),
            body: "Enforce parameterized SQL queries.".into(),
            epistemic_status: "HUMAN_VERIFIED".into(),
            reversibility: "one_way_door".into(),
            sensitivity: "shareable".into(),
            omitted_clauses: 0,
        }],
        revoked_decisions: vec![RevokedDecisionItem {
            uid: "REV-1".into(),
            title: "Legacy raw SQL".into(),
            body: "Superseded due to injection risk.".into(),
            sensitivity: "shareable".into(),
            superseded_by: None,
        }],
        code_symbols: vec![CodeSymbolItem {
            file_path: "src/db.rs".into(),
            symbol: "db::query_safe".into(),
            kind: "Function".into(),
            display_name: "query_safe".into(),
            doc_summary: Some("Runs parameterized SQL".into()),
        }],
        review_reminders: vec![ReviewReminderItem {
            uid: "DEC-1".into(),
            title: "Title DEC-1".into(),
            review_horizon_days: 180,
        }],
        active_grants: vec![],
    }
}

fn assert_clause_counter_invariant(cache: &SessionDedupCache) {
    let guard = cache.inner.lock().unwrap_or_else(|err| err.into_inner());
    for entry in guard.sessions.values() {
        let actual_sum: usize = entry
            .sent_nodes
            .values()
            .map(|state| state.seen_clauses.len())
            .sum();
        assert_eq!(
            entry.total_seen_clauses, actual_sum,
            "total_seen_clauses counter drifted from actual seen_clauses sum"
        );
        assert!(
            entry.total_seen_clauses <= MAX_SEEN_CLAUSES_PER_SESSION,
            "total_seen_clauses ({}) exceeded session cap {}",
            entry.total_seen_clauses,
            MAX_SEEN_CLAUSES_PER_SESSION
        );
        for state in entry.sent_nodes.values() {
            assert!(state.seen_clauses.len() <= MAX_SEEN_CLAUSES_PER_NODE);
            assert!(state.seen_body_tags.len() <= MAX_SEEN_PARTIAL_SLICES_PER_NODE);
            if state.is_full_delivery {
                assert!(state.seen_clauses.is_empty());
            }
        }
    }
}

#[test]
fn session_dedup_suppresses_nodes_revoked_symbols_reminders_and_caps_at_512() {
    let cache = SessionDedupCache::with_boot_secret([0x5Au8; 32]);
    let mut seqs = HashMap::from([("DEC-1".to_string(), 10u64)]);
    let env = sample_envelope();

    // 1. `None` session_id never filters.
    let (none_env, none_nonce, _) = cache.filter_and_record_envelope(None, env.clone(), &seqs);
    assert_eq!(
        (
            none_env.active_nodes.len(),
            none_env.revoked_decisions.len(),
            none_env.code_symbols.len(),
            none_env.review_reminders.len()
        ),
        (1, 1, 1, 1)
    );
    assert!(none_nonce.is_none());

    // 2. Turn 1 emits all sections; Turn 2 suppresses unchanged items across every section.
    let (turn1, nonce1, saved1) =
        cache.filter_and_record_envelope(Some("sess-a"), env.clone(), &seqs);
    assert_eq!(
        (
            turn1.active_nodes.len(),
            turn1.revoked_decisions.len(),
            turn1.code_symbols.len(),
            turn1.review_reminders.len()
        ),
        (1, 1, 1, 1)
    );
    assert_eq!(saved1, 0);
    let (turn2, nonce2, saved2) =
        cache.filter_and_record_envelope(Some("sess-a"), env.clone(), &seqs);
    assert!(
        turn2.active_nodes.is_empty()
            && turn2.revoked_decisions.is_empty()
            && turn2.code_symbols.is_empty()
            && turn2.review_reminders.is_empty()
    );
    assert!(saved2 > 0);
    assert_eq!(nonce1, nonce2);

    // 3. Advancing `wal_seq` re-injects updated `DEC-1` + reminder while keeping unchanged revoked/symbols suppressed.
    seqs.insert("DEC-1".to_string(), 11u64);
    let (turn3, _, _) = cache.filter_and_record_envelope(Some("sess-a"), env.clone(), &seqs);
    assert_eq!(
        (
            turn3.active_nodes.len(),
            turn3.review_reminders.len(),
            turn3.revoked_decisions.len(),
            turn3.code_symbols.len()
        ),
        (1, 1, 0, 0)
    );

    // 4. Updating revoked body or adding a new symbol re-emits only changed/new items.
    let mut updated = env.clone();
    updated.revoked_decisions[0].body = "Superseded by v2 prepared statements.".into();
    updated.code_symbols.push(CodeSymbolItem {
        file_path: "src/db.rs".into(),
        symbol: "db::exec_tx".into(),
        kind: "Function".into(),
        display_name: "exec_tx".into(),
        doc_summary: None,
    });
    let (turn4, _, _) = cache.filter_and_record_envelope(Some("sess-a"), updated, &seqs);
    assert_eq!(
        (
            turn4.active_nodes.len(),
            turn4.review_reminders.len(),
            turn4.revoked_decisions.len(),
            turn4.code_symbols.len()
        ),
        (0, 0, 1, 1)
    );
    assert_eq!(turn4.code_symbols[0].symbol, "db::exec_tx");

    // 5. LRU cap strictly bounds tracked sessions at `<= 512`.
    for idx in 0..530 {
        let _ =
            cache.filter_and_record_envelope(Some(&format!("bulk-sess-{idx}")), env.clone(), &seqs);
    }
    assert_eq!(cache.tracked_session_count(), MAX_SESSION_DEDUP_ENTRIES);
    assert_clause_counter_invariant(&cache);
}

#[test]
fn session_dedup_grants_issuance_suppression_delta_and_compaction_epoch() {
    let cache = SessionDedupCache::with_boot_secret([0xA5u8; 32]);
    let seqs = HashMap::new();
    let grant1 = ActiveGrantItem {
        grant_id: "GRT-DEDUP-01".to_string(),
        tier: "2a".to_string(),
        cap: "fs_write".to_string(),
        scope: ".github/workflows/rust-ci.yml".to_string(),
        mode: "once".to_string(),
        expires_at: Some("2026-11-24T18:00:00Z".to_string()),
        status: "active".to_string(),
        allow_subagents: false,
    };
    let grant2 = ActiveGrantItem {
        grant_id: "GRT-DEDUP-02".to_string(),
        tier: "2a".to_string(),
        cap: "fs_read".to_string(),
        scope: "scripts/check.sh".to_string(),
        mode: "ttl".to_string(),
        expires_at: Some("2026-11-24T19:00:00Z".to_string()),
        status: "active".to_string(),
        allow_subagents: false,
    };

    let key0 = compute_scoped_session_key_with_epoch("sess-grt", "ws:1", "cloud_llm", None, None);
    let key1 = compute_scoped_session_key_with_epoch(
        "sess-grt",
        "ws:1",
        "cloud_llm",
        None,
        Some("count=1"),
    );
    assert_ne!(key0, key1);

    // Turn 1: emits active GRT-DEDUP-01.
    let env1 = RecallEnvelopeData {
        active_grants: vec![grant1.clone()],
        ..RecallEnvelopeData::default()
    };
    let (turn1, nonce1, saved1) =
        cache.filter_and_record_envelope(Some(&key0), env1.clone(), &seqs);
    assert_eq!(turn1.active_grants.len(), 1);
    assert_eq!(turn1.active_grants[0].status, "active");
    assert_eq!(saved1, 0);

    // Turn 2: unchanged active grant suppressed (0 repeated tokens).
    let (turn2, nonce2, saved2) = cache.filter_and_record_envelope(Some(&key0), env1, &seqs);
    assert!(turn2.active_grants.is_empty());
    assert!(saved2 > 0);
    assert_eq!(nonce1, nonce2);

    // Turn 3: GRT-DEDUP-01 consumed/revoked (absent from active list) + GRT-DEDUP-02 issued.
    let mut grant1_consumed = grant1.clone();
    grant1_consumed.status = "consumed".to_string();
    let inactive = HashMap::from([(grant1.grant_id.clone(), grant1_consumed)]);
    let env3 = RecallEnvelopeData {
        active_grants: vec![grant2],
        ..RecallEnvelopeData::default()
    };
    let (turn3, _, _) =
        cache.filter_envelope_scoped_with_grant_deltas(Some(&key0), env3.clone(), &seqs, &inactive);
    let rep3 = crate::xml_envelope::render_cortex_context_xml_with_report(
        nonce1.as_deref().unwrap(),
        &turn3,
        1200,
    )
    .unwrap();
    cache.record_rendered_scoped(Some(&key0), &turn3, &rep3, &seqs);
    assert_eq!(turn3.active_grants.len(), 2);
    assert!(
        turn3
            .active_grants
            .iter()
            .any(|item| item.grant_id == "GRT-DEDUP-01" && item.status == "consumed")
    );
    assert!(
        turn3
            .active_grants
            .iter()
            .any(|item| item.grant_id == "GRT-DEDUP-02" && item.status == "active")
    );

    // Turn 4: both consumed delta and unchanged active grant suppressed!
    let (turn4, _, _) =
        cache.filter_envelope_scoped_with_grant_deltas(Some(&key0), env3.clone(), &seqs, &inactive);
    assert!(turn4.active_grants.is_empty());

    // Turn 5: compaction_epoch increments -> re-emits active GRT-DEDUP-02, omits dead GRT-DEDUP-01!
    let (turn5, nonce5, _) =
        cache.filter_envelope_scoped_with_grant_deltas(Some(&key1), env3, &seqs, &inactive);
    assert_ne!(nonce1, nonce5);
    assert_eq!(turn5.active_grants.len(), 1);
    assert_eq!(turn5.active_grants[0].grant_id, "GRT-DEDUP-02");
    assert_eq!(turn5.active_grants[0].status, "active");

    // Toggling `allow_subagents` invalidates `grant_version_tag` so dedup never serves stale scope.
    let mut toggled = turn5.active_grants[0].clone();
    toggled.allow_subagents = true;
    assert_ne!(
        keys::grant_version_tag(&turn5.active_grants[0]),
        keys::grant_version_tag(&toggled)
    );
}

#[test]
fn step3_b4_partial_distilled_node_emits_newly_pierced_clauses_on_turn2_while_deduping_repeats() {
    let cache = SessionDedupCache::with_boot_secret([0x66u8; 32]);
    let seqs = HashMap::from([("ADR-0006".to_string(), 42u64)]);
    let mk_slice = |body: &str, omitted: usize| RecallEnvelopeData {
        active_nodes: vec![RecallNodeItem {
            uid: "ADR-0006".into(),
            node_type: "DECISION".into(),
            title: "Runtime & FFI Isolation".into(),
            body: body.into(),
            epistemic_status: "HUMAN_VERIFIED".into(),
            reversibility: "one_way_door".into(),
            sensitivity: "public".into(),
            omitted_clauses: omitted,
        }],
        ..RecallEnvelopeData::default()
    };

    let slice1 = mk_slice(
        "- Shared Pure-Rust SpFairseqTokenizer loads SentencePiece.",
        12,
    );
    let slice2 = mk_slice(
        "- Mechanical #![forbid(unsafe_code)] across cortex-core.",
        12,
    );

    // Turn 1: §1 emitted.
    let (turn1, _, _) = cache.filter_and_record_envelope(Some("sess-b4"), slice1.clone(), &seqs);
    assert_eq!(turn1.active_nodes.len(), 1);

    // Turn 2: identical §1 repeat is cleanly deduplicated.
    let (turn2, _, saved2) =
        cache.filter_and_record_envelope(Some("sess-b4"), slice1.clone(), &seqs);
    assert!(
        turn2.active_nodes.is_empty(),
        "identical partial slice must still deduplicate"
    );
    assert!(saved2 > 0);

    // Turn 3: new query pierces previously omitted §3 clauses on the SAME wal_seq -> MUST emit!
    let (turn3, _, _) = cache.filter_and_record_envelope(Some("sess-b4"), slice2.clone(), &seqs);
    assert_eq!(
        turn3.active_nodes.len(),
        1,
        "newly pierced omitted clauses must NOT be suppressed by Turn 1 wal_seq"
    );
    assert!(
        turn3.active_nodes[0]
            .body
            .contains("#![forbid(unsafe_code)]")
    );

    // Turn 4: returning to §1 does not ping-pong because both clauses are remembered.
    let (turn4, _, _) = cache.filter_and_record_envelope(Some("sess-b4"), slice1, &seqs);
    assert!(
        turn4.active_nodes.is_empty(),
        "remembered §1 slice must not ping-pong"
    );

    // Turn 5: WAL seq advances (ADR updated) -> re-emits even for previously seen text.
    let seqs_v2 = HashMap::from([("ADR-0006".to_string(), 43u64)]);
    let (turn5, _, _) = cache.filter_and_record_envelope(Some("sess-b4"), slice2, &seqs_v2);
    assert_eq!(turn5.active_nodes.len(), 1);

    // R2-1: Stage-1 omitted_clauses == 0, but Stage-2 XML budget omits clauses (`rendered_partial_active_uids`):
    // Turn 2 with re-ordered clauses on the SAME wal_seq MUST emit instead of being suppressed!
    let medium_body_turn1 = "\
- Clause 1: Enforce deterministic SHA-256 verification across every model artifact before tensor initialization.\n\
- Clause 2: Bind backend-qualified model_id tags so distinct runtime snapshots never cross-pollinate.\n\
- Clause 3: Isolate all forty POSIX FFI unsafe blocks strictly inside audited crates/cortex-sys wrappers.\n\
- Clause 4: Enforce mechanical #![forbid(unsafe_code)] across cortex-core, cortex-admin, and cortex-cli.\n";
    let medium_body_turn2 = "\
- Clause 4: Enforce mechanical #![forbid(unsafe_code)] across cortex-core, cortex-admin, and cortex-cli.\n\
- Clause 3: Isolate all forty POSIX FFI unsafe blocks strictly inside audited crates/cortex-sys wrappers.\n\
- Clause 1: Enforce deterministic SHA-256 verification across every model artifact before tensor initialization.\n\
- Clause 2: Bind backend-qualified model_id tags so distinct runtime snapshots never cross-pollinate.\n";
    let env_r2_t1 = mk_slice(medium_body_turn1, 0);
    let env_r2_t2 = mk_slice(medium_body_turn2, 0);
    let (filtered1, nonce_r2, _) =
        cache.filter_envelope_scoped(Some("sess-r2-stage2"), env_r2_t1, &seqs);
    let rep1 = render_cortex_context_xml_with_report_for_query(
        nonce_r2.as_deref().unwrap(),
        &filtered1,
        160,
        Some("SHA-256 model"),
    )
    .unwrap();
    assert!(
        rep1.rendered_partial_active_uids.contains("ADR-0006"),
        "Stage-2 tight budget must record ADR-0006 as partially delivered: {:?}",
        rep1
    );
    cache.record_rendered_scoped(Some("sess-r2-stage2"), &filtered1, &rep1, &seqs);

    let (filtered2, _, _) = cache.filter_envelope_scoped(Some("sess-r2-stage2"), env_r2_t2, &seqs);
    assert_eq!(
        filtered2.active_nodes.len(),
        1,
        "R2-1: Stage-2-only partial delivery must NOT suppress Turn 2's re-ordered clauses"
    );
    assert!(filtered2.active_nodes[0].body.starts_with("- Clause 4:"));
    assert_clause_counter_invariant(&cache);
}

#[test]
fn df314_45_has_session_tracks_fresh_vs_active_and_resets_across_compaction_epoch() {
    let cache = SessionDedupCache::with_boot_secret([0x45u8; 32]);
    let seqs = HashMap::from([("DEC-1".to_string(), 1u64)]);
    let key0 = compute_scoped_session_key_with_epoch("sess-df45", "ws:1", "cloud_llm", None, None);
    let key1 = compute_scoped_session_key_with_epoch(
        "sess-df45",
        "ws:1",
        "cloud_llm",
        None,
        Some("epoch=1"),
    );

    assert!(!cache.has_session(None));
    assert!(!cache.has_session(Some("   ")));
    assert!(!cache.has_session(Some(&key0)));

    let _ = cache.filter_and_record_envelope(Some(&key0), sample_envelope(), &seqs);
    assert!(cache.has_session(Some(&key0)));
    assert!(
        !cache.has_session(Some(&key1)),
        "new compaction epoch must appear as fresh session"
    );
}

#[test]
fn df317_05_clause_level_dedup_delta_subset_permutation_condensation_and_caps() {
    // 0. Bullet parser and domain-separated clause digest unit invariants.
    assert_eq!(
        parse_distilled_bullet_clauses("- Clause A\n\n- Clause B"),
        Some(vec!["Clause A", "Clause B"])
    );
    for non_bullet in [
        "",
        "   \n\t ",
        "Plain prose without bullet marker.",
        "## Decision\n- Clause A",
        "- **Lifecycle:** tracked in frontmatter",
        "- **Steelman:** challenged",
        "- **Status:** accepted",
        "- **Scope boundary:** all crates",
        "- **Scope:** core",
        "-   ",
        "Zero-starvation truncated prose...",
    ] {
        assert_eq!(
            parse_distilled_bullet_clauses(non_bullet),
            None,
            "expected None for non-distilled body: {non_bullet:?}"
        );
    }

    let make_node = |uid: &str, title: &str, body: &str, omitted: usize| RecallNodeItem {
        uid: uid.to_string(),
        node_type: "DECISION".to_string(),
        title: title.to_string(),
        body: body.to_string(),
        epistemic_status: "HUMAN_VERIFIED".to_string(),
        reversibility: "one_way_door".to_string(),
        sensitivity: "public".to_string(),
        omitted_clauses: omitted,
    };

    let sample_node = make_node("ADR-0006", "Runtime Isolation", "- Clause", 0);
    let digest_norm_a = clause_digest_for_node(&sample_node, "Enforce   SQL\tparams");
    let digest_norm_b = clause_digest_for_node(&sample_node, "Enforce SQL params");
    assert_eq!(digest_norm_a, digest_norm_b);
    assert!(digest_norm_a > 0);
    assert_ne!(
        clause_digest_for_node(&sample_node, "Güvenlik Çğıİöşü."),
        clause_digest_for_node(&sample_node, "guvenlik CgiIosu.")
    );
    let mut renamed_node = sample_node.clone();
    renamed_node.title = "Renamed Title".to_string();
    assert_ne!(
        clause_digest_for_node(&sample_node, "Enforce SQL params"),
        clause_digest_for_node(&renamed_node, "Enforce SQL params")
    );
    let mut status_changed = sample_node;
    status_changed.epistemic_status = "CONSTITUTIONAL".to_string();
    assert_ne!(
        digest_norm_a,
        clause_digest_for_node(&status_changed, "Enforce SQL params")
    );

    let cache = SessionDedupCache::with_boot_secret([0x31u8; 32]);
    let seqs = HashMap::from([("ADR-0006".to_string(), 42u64)]);
    let c1 = "Clause 1: Enforce deterministic SHA-256 verification across every model artifact.";
    let c2 =
        "Clause 2: Isolate backend model_id caches so runtime snapshots never cross-pollinate.";
    let c3 = "Clause 3: Confine all POSIX FFI unsafe blocks strictly inside crates/cortex-sys.";
    let c4 = "Clause 4: Enforce mechanical forbid(unsafe_code) across core, admin, and cli.";
    let c5 = "Clause 5: Keep PreToolUse hooks strictly StatelessZeroDb with zero SQLite opens.";
    let c6 = "Clause 6: Enforce O_NOFOLLOW across every policy and token file read boundary.";

    let make_adr_env = |clauses: &[&str], omitted: usize, with_reminder: bool| RecallEnvelopeData {
        active_nodes: vec![make_node(
            "ADR-0006",
            "Runtime Isolation",
            &clauses
                .iter()
                .map(|clause| format!("- {clause}"))
                .collect::<Vec<_>>()
                .join("\n"),
            omitted,
        )],
        review_reminders: if with_reminder {
            vec![ReviewReminderItem {
                uid: "ADR-0006".to_string(),
                title: "Runtime Isolation".to_string(),
                review_horizon_days: 180,
            }]
        } else {
            Vec::new()
        },
        ..RecallEnvelopeData::default()
    };

    // 1. Turn 1: Stage-2 renders [C1, C2] out of [C1, C2, C3, C4] (omitted=10) -> C3, C4 NOT seen.
    let key_main =
        compute_scoped_session_key_with_epoch("sess-clause", "ws:alpha", "cloud_llm", None, None);
    let env_t1 = make_adr_env(&[c1, c2, c3, c4], 10, true);
    let (filtered1, nonce1, saved1) = cache.filter_envelope_scoped(Some(&key_main), env_t1, &seqs);
    assert_eq!(saved1, 0);
    let rep1 = render_cortex_context_xml_with_report_for_query(
        nonce1.as_deref().unwrap(),
        &filtered1,
        210,
        Some("SHA-256 model_id"),
    )
    .expect("render turn 1 tight budget");
    let info1 = rep1
        .rendered_active_nodes
        .get("ADR-0006")
        .expect("ADR-0006 rendered info");
    assert_eq!(info1.stage2_omitted_clauses, 2);
    assert_eq!(info1.total_omitted_clauses, 12);
    assert!(info1.rendered_body.contains(c1) && info1.rendered_body.contains(c2));
    assert!(!info1.rendered_body.contains(c3) && !info1.rendered_body.contains(c4));
    cache.record_rendered_scoped(Some(&key_main), &filtered1, &rep1, &seqs);
    assert_clause_counter_invariant(&cache);

    // 2. Turn 2: re-ordered strict subset [C2, C1] -> 0 unseen -> completely suppressed + reminder suppressed.
    let env_t2 = make_adr_env(&[c2, c1], 10, true);
    let (filtered2, nonce2, saved2) = cache.filter_envelope_scoped(Some(&key_main), env_t2, &seqs);
    assert_eq!(nonce1, nonce2);
    assert!(
        filtered2.active_nodes.is_empty(),
        "re-ordered strict subset must be completely suppressed"
    );
    assert!(
        filtered2.review_reminders.is_empty(),
        "suppressed node must suppress its review reminder too"
    );
    assert!(saved2 > 0);

    // 3. Turn 3: overlapping [C2, C5, C1, C6] -> emits compact delta "- C5\n- C6" ONLY,
    //    saved_tokens > 0, omitted_clauses preserved (10).
    let env_t3 = make_adr_env(&[c2, c5, c1, c6], 10, true);
    let (filtered3, _, saved3) = cache.filter_envelope_scoped(Some(&key_main), env_t3, &seqs);
    assert_eq!(filtered3.active_nodes.len(), 1);
    assert_eq!(filtered3.review_reminders.len(), 1);
    assert_eq!(filtered3.active_nodes[0].body, format!("- {c5}\n- {c6}"));
    assert_eq!(filtered3.active_nodes[0].omitted_clauses, 10);
    assert!(saved3 > 0);
    let rep3 = render_cortex_context_xml_with_report_for_query(
        nonce1.as_deref().unwrap(),
        &filtered3,
        600,
        Some("StatelessZeroDb O_NOFOLLOW"),
    )
    .expect("render turn 3 delta");
    cache.record_rendered_scoped(Some(&key_main), &filtered3, &rep3, &seqs);
    assert_clause_counter_invariant(&cache);

    // Verify Stage-2-dropped C3, C4 from Turn 1 were NOT marked seen and emit as compact delta.
    let env_t3b = make_adr_env(&[c3, c1, c4, c5], 10, false);
    let (filtered3b, _, saved3b) = cache.filter_envelope_scoped(Some(&key_main), env_t3b, &seqs);
    assert_eq!(filtered3b.active_nodes.len(), 1);
    assert_eq!(filtered3b.active_nodes[0].body, format!("- {c3}\n- {c4}"));
    assert!(saved3b > 0);

    // 4. R2-1 promotion: Stage-1 omitted=0, Stage-2 drops [C3, C4] on Turn 1;
    //    Turn 2 emits ONLY [C4, C3] and promotes to is_full = true; Turn 3 suppresses in O(1).
    let key_r2 =
        compute_scoped_session_key_with_epoch("sess-r2-promo", "ws:alpha", "cloud_llm", None, None);
    let r2_t1 = make_adr_env(&[c1, c2, c3, c4], 0, false);
    let (r2_f1, r2_n1, _) = cache.filter_envelope_scoped(Some(&key_r2), r2_t1, &seqs);
    let r2_rep1 = render_cortex_context_xml_with_report_for_query(
        r2_n1.as_deref().unwrap(),
        &r2_f1,
        185,
        Some("SHA-256 model_id"),
    )
    .expect("render r2 turn 1");
    assert_eq!(
        r2_rep1.rendered_active_nodes["ADR-0006"].stage2_omitted_clauses,
        2
    );
    cache.record_rendered_scoped(Some(&key_r2), &r2_f1, &r2_rep1, &seqs);

    let r2_t2 = make_adr_env(&[c4, c3, c1, c2], 0, false);
    let (r2_f2, _, r2_saved2) = cache.filter_envelope_scoped(Some(&key_r2), r2_t2, &seqs);
    assert_eq!(r2_f2.active_nodes.len(), 1);
    assert_eq!(r2_f2.active_nodes[0].body, format!("- {c4}\n- {c3}"));
    assert_eq!(r2_f2.active_nodes[0].omitted_clauses, 0);
    assert!(r2_saved2 > 0);
    let r2_rep2 = render_cortex_context_xml_with_report_for_query(
        r2_n1.as_deref().unwrap(),
        &r2_f2,
        185,
        Some("cortex-sys forbid"),
    )
    .expect("render r2 turn 2 delta");
    assert_eq!(
        r2_rep2.rendered_active_nodes["ADR-0006"].total_omitted_clauses,
        0
    );
    cache.record_rendered_scoped(Some(&key_r2), &r2_f2, &r2_rep2, &seqs);
    assert_clause_counter_invariant(&cache);
    {
        let guard = cache.inner.lock().unwrap_or_else(|err| err.into_inner());
        let state = &guard.sessions[&key_r2].sent_nodes["ADR-0006"];
        assert!(
            state.is_full_delivery,
            "lossless Stage-2 delta delivery with omitted=0 must promote to is_full_delivery"
        );
        assert!(state.seen_clauses.is_empty());
        assert_eq!(state.seen_clauses.capacity(), 0);
    }
    let (r2_f3, _, r2_saved3) =
        cache.filter_envelope_scoped(Some(&key_r2), make_adr_env(&[c5], 0, false), &seqs);
    assert!(
        r2_f3.active_nodes.is_empty(),
        "promoted full node must suppress in O(1) at same wal_seq"
    );
    assert!(r2_saved3 > 0);

    // 5. Stage-2 bullet condensation ("Sent 1. Sent 2." -> "Sent 1."):
    //    does NOT mark is_full, does NOT suppress "Sent 2." on Q2, AND does NOT infinite-loop
    //    on an identical tight-budget repeat.
    let key_cond =
        compute_scoped_session_key_with_epoch("sess-cond", "ws:alpha", "cloud_llm", None, None);
    let cond_seqs = HashMap::from([("ADR-COND".to_string(), 7u64)]);
    let sent1 = "Sent 1: Enforce deterministic SHA-256 verification across every model artifact before tensor loading.";
    let sent2 = "Sent 2: Isolate all forty POSIX FFI unsafe blocks strictly inside audited crates/cortex-sys wrappers.";
    let cond_env_t1 = RecallEnvelopeData {
        active_nodes: vec![make_node(
            "ADR-COND",
            "Runtime",
            &format!("- {sent1} {sent2}"),
            0,
        )],
        ..RecallEnvelopeData::default()
    };
    let (cond_f1, cond_n1, _) =
        cache.filter_envelope_scoped(Some(&key_cond), cond_env_t1.clone(), &cond_seqs);
    let cond_rep1 = render_cortex_context_xml_with_report_for_query(
        cond_n1.as_deref().unwrap(),
        &cond_f1,
        175,
        Some("SHA-256 verification"),
    )
    .expect("render condensed single bullet");
    let cond_info = &cond_rep1.rendered_active_nodes["ADR-COND"];
    assert!(!cond_info.truncated);
    assert_eq!(cond_info.stage2_omitted_clauses, 0);
    assert_eq!(cond_info.total_omitted_clauses, 0);
    assert!(cond_info.rendered_body.contains("Sent 1:"));
    assert!(!cond_info.rendered_body.contains("Sent 2:"));
    cache.record_rendered_scoped(Some(&key_cond), &cond_f1, &cond_rep1, &cond_seqs);
    {
        let guard = cache.inner.lock().unwrap_or_else(|err| err.into_inner());
        assert!(
            !guard.sessions[&key_cond].sent_nodes["ADR-COND"].is_full_delivery,
            "Stage-2 bullet condensation must NEVER mark node as is_full_delivery"
        );
    }
    let (cond_repeat, _, cond_saved_rep) =
        cache.filter_envelope_scoped(Some(&key_cond), cond_env_t1, &cond_seqs);
    assert!(
        cond_repeat.active_nodes.is_empty(),
        "identical tight-budget condensed repeat must not infinite-loop"
    );
    assert!(cond_saved_rep > 0);
    let cond_q2 = RecallEnvelopeData {
        active_nodes: vec![make_node("ADR-COND", "Runtime", &format!("- {sent2}"), 0)],
        ..RecallEnvelopeData::default()
    };
    let (cond_f2, _, _) = cache.filter_envelope_scoped(Some(&key_cond), cond_q2, &cond_seqs);
    assert_eq!(
        cond_f2.active_nodes.len(),
        1,
        "Q2 focusing on previously condensed-away Sent 2 must emit cleanly"
    );
    assert!(cond_f2.active_nodes[0].body.contains("Sent 2:"));

    // 6. Non-bullet prose, truncated fallback, wal_seq == 0 mutations, wal_seq invalidation,
    //    compaction_epoch reset, and egress_mode / namespace BOLA isolation.
    let zero_seqs = HashMap::new();
    let key_prose =
        compute_scoped_session_key_with_epoch("sess-prose", "ws:alpha", "cloud_llm", None, None);
    let prose_env = RecallEnvelopeData {
        active_nodes: vec![make_node(
            "ADR-PROSE",
            "Plain Prose",
            "Enforce strict parameterized SQL queries across all handlers without exceptions.",
            0,
        )],
        ..RecallEnvelopeData::default()
    };
    let (p1, _, _) =
        cache.filter_and_record_envelope(Some(&key_prose), prose_env.clone(), &zero_seqs);
    assert_eq!(p1.active_nodes.len(), 1);
    let (p2, _, p2_saved) =
        cache.filter_and_record_envelope(Some(&key_prose), prose_env, &zero_seqs);
    assert!(p2.active_nodes.is_empty() && p2_saved > 0);

    // wal_seq == 0 bullet title change re-emits even with identical clause text.
    let zero_bullet_v1 = RecallEnvelopeData {
        active_nodes: vec![make_node("ADR-ZERO", "Title V1", &format!("- {c1}"), 0)],
        ..RecallEnvelopeData::default()
    };
    let zero_bullet_v2 = RecallEnvelopeData {
        active_nodes: vec![make_node("ADR-ZERO", "Title V2", &format!("- {c1}"), 0)],
        ..RecallEnvelopeData::default()
    };
    let (zb1, _, _) =
        cache.filter_and_record_envelope(Some(&key_prose), zero_bullet_v1, &zero_seqs);
    assert_eq!(zb1.active_nodes.len(), 1);
    let (zb2, _, _) =
        cache.filter_and_record_envelope(Some(&key_prose), zero_bullet_v2, &zero_seqs);
    assert_eq!(zb2.active_nodes.len(), 1);

    // Truncated fallback prose does not mark is_full, yet suppresses identical repeat.
    let trunc_seqs = HashMap::from([("ADR-TRUNC".to_string(), 9u64)]);
    let long_prose = "Enforce deterministic zero-starvation word-boundary truncation across every workspace boundary whenever an oversized prose decision exceeds the remaining envelope byte budget without any intermediate sentence boundary";
    let trunc_env = RecallEnvelopeData {
        active_nodes: vec![make_node("ADR-TRUNC", "Trunc", long_prose, 0)],
        ..RecallEnvelopeData::default()
    };
    let (tr_f1, tr_n1, _) =
        cache.filter_envelope_scoped(Some(&key_prose), trunc_env.clone(), &trunc_seqs);
    let tr_rep1 = render_cortex_context_xml_with_report_for_query(
        tr_n1.as_deref().unwrap(),
        &tr_f1,
        160,
        Some("truncation"),
    )
    .expect("render truncated prose");
    assert!(tr_rep1.rendered_active_nodes["ADR-TRUNC"].truncated);
    cache.record_rendered_scoped(Some(&key_prose), &tr_f1, &tr_rep1, &trunc_seqs);
    {
        let guard = cache.inner.lock().unwrap_or_else(|err| err.into_inner());
        assert!(!guard.sessions[&key_prose].sent_nodes["ADR-TRUNC"].is_full_delivery);
    }
    let (tr_f2, _, tr_saved2) =
        cache.filter_envelope_scoped(Some(&key_prose), trunc_env, &trunc_seqs);
    assert!(tr_f2.active_nodes.is_empty() && tr_saved2 > 0);

    // WAL seq invalidation resets seen_clauses and re-emits previously delivered clauses.
    let seqs_v2 = HashMap::from([("ADR-0006".to_string(), 43u64)]);
    let (wal_f, _, wal_saved) = cache.filter_envelope_scoped(
        Some(&key_main),
        make_adr_env(&[c1, c2], 10, false),
        &seqs_v2,
    );
    assert_eq!(wal_f.active_nodes.len(), 1);
    assert_eq!(wal_saved, 0);

    // Compaction epoch reset & egress/namespace isolation never leak seen clauses across scopes.
    let key_epoch1 = compute_scoped_session_key_with_epoch(
        "sess-clause",
        "ws:alpha",
        "cloud_llm",
        None,
        Some("count=1"),
    );
    let key_local = compute_scoped_session_key_with_epoch(
        "sess-clause",
        "ws:alpha",
        "strictly_local",
        None,
        None,
    );
    let key_other_ns =
        compute_scoped_session_key_with_epoch("sess-clause", "ws:beta", "cloud_llm", None, None);
    for isolated_key in [&key_epoch1, &key_local, &key_other_ns] {
        let (iso_f, iso_n, iso_saved) = cache.filter_envelope_scoped(
            Some(isolated_key),
            make_adr_env(&[c1, c2], 10, false),
            &seqs,
        );
        assert_eq!(iso_f.active_nodes.len(), 1);
        assert_eq!(iso_saved, 0);
        assert_ne!(iso_n, nonce1);
    }

    // 7. Per-node FIFO cap (MAX_SEEN_CLAUSES_PER_NODE = 64).
    let key_node_cap =
        compute_scoped_session_key_with_epoch("sess-node-cap", "ws:cap", "cloud_llm", None, None);
    let cap_seqs = HashMap::from([("ADR-CAP-NODE".to_string(), 1u64)]);
    for clause_idx in 0..(MAX_SEEN_CLAUSES_PER_NODE + 6) {
        let env_cap = RecallEnvelopeData {
            active_nodes: vec![make_node(
                "ADR-CAP-NODE",
                "Large Cap ADR",
                &format!("- Cap clause number {clause_idx} enforces invariant #{clause_idx}."),
                1,
            )],
            ..RecallEnvelopeData::default()
        };
        let (filtered, _, _) =
            cache.filter_and_record_envelope(Some(&key_node_cap), env_cap, &cap_seqs);
        assert_eq!(filtered.active_nodes.len(), 1);
    }
    assert_clause_counter_invariant(&cache);
    {
        let guard = cache.inner.lock().unwrap_or_else(|err| err.into_inner());
        assert_eq!(
            guard.sessions[&key_node_cap].sent_nodes["ADR-CAP-NODE"]
                .seen_clauses
                .len(),
            MAX_SEEN_CLAUSES_PER_NODE
        );
    }
    // Clause 0 was FIFO-evicted so it re-emits; newest clause 69 stays suppressed.
    let (evicted_res, _, _) = cache.filter_envelope_scoped(
        Some(&key_node_cap),
        RecallEnvelopeData {
            active_nodes: vec![make_node(
                "ADR-CAP-NODE",
                "Large Cap ADR",
                "- Cap clause number 0 enforces invariant #0.",
                1,
            )],
            ..RecallEnvelopeData::default()
        },
        &cap_seqs,
    );
    assert_eq!(evicted_res.active_nodes.len(), 1);
    let (retained_res, _, _) = cache.filter_envelope_scoped(
        Some(&key_node_cap),
        RecallEnvelopeData {
            active_nodes: vec![make_node(
                "ADR-CAP-NODE",
                "Large Cap ADR",
                "- Cap clause number 69 enforces invariant #69.",
                1,
            )],
            ..RecallEnvelopeData::default()
        },
        &cap_seqs,
    );
    assert!(retained_res.active_nodes.is_empty());

    // 8. Per-session cap (MAX_SEEN_CLAUSES_PER_SESSION = 2048) resets partial seen_clauses
    //    without losing is_full_delivery on fully delivered nodes.
    let key_sess_cap =
        compute_scoped_session_key_with_epoch("sess-total-cap", "ws:cap", "cloud_llm", None, None);
    let full_seqs = HashMap::from([("ADR-FULL-KEEP".to_string(), 5u64)]);
    let _ = cache.filter_and_record_envelope(
        Some(&key_sess_cap),
        RecallEnvelopeData {
            active_nodes: vec![make_node(
                "ADR-FULL-KEEP",
                "Full Node",
                "Small complete rule.",
                0,
            )],
            ..RecallEnvelopeData::default()
        },
        &full_seqs,
    );
    for node_idx in 0..35usize {
        let uid = format!("ADR-SESS-{node_idx:02}");
        let node_seqs = HashMap::from([(uid.clone(), 1u64)]);
        let bulk_body = (0..MAX_SEEN_CLAUSES_PER_NODE)
            .map(|clause_idx| {
                format!("- Node {node_idx} clause {clause_idx} enforces boundary rule.")
            })
            .collect::<Vec<_>>()
            .join("\n");
        let _ = cache.filter_and_record_envelope(
            Some(&key_sess_cap),
            RecallEnvelopeData {
                active_nodes: vec![make_node(&uid, "Bulk Partial ADR", &bulk_body, 1)],
                ..RecallEnvelopeData::default()
            },
            &node_seqs,
        );
        assert_clause_counter_invariant(&cache);
    }
    // ADR-FULL-KEEP must still be suppressed (is_full_delivery preserved across partial reset).
    let (full_still_suppressed, _, full_saved) = cache.filter_envelope_scoped(
        Some(&key_sess_cap),
        RecallEnvelopeData {
            active_nodes: vec![make_node(
                "ADR-FULL-KEEP",
                "Full Node",
                "Small complete rule.",
                0,
            )],
            ..RecallEnvelopeData::default()
        },
        &full_seqs,
    );
    assert!(full_still_suppressed.active_nodes.is_empty());
    assert!(full_saved > 0);
    assert_clause_counter_invariant(&cache);
}

#[test]
fn relevance_gated_clause_dedup_suppresses_backfill_and_tracks_exact_omitted_clauses() {
    use super::ActiveNodeClauseMeta;
    use crate::xml_envelope::{
        RecallGrantsVisibility, render_cortex_context_xml_with_report_for_query,
    };

    let cache = SessionDedupCache::with_boot_secret([0x71; 32]);
    let key = compute_scoped_session_key_with_epoch(
        "sess-rel-gate",
        "ws:alpha",
        "cloud_llm",
        None,
        None,
    );
    let seqs = HashMap::from([("ADR-0030".to_string(), 19u64)]);
    let empty_grants = HashMap::new();

    let c1 = "Section 1: Calibrate passive cosine s_hat scores against corpus median and MAD.";
    let c2 = "Section 2: Canonicalize unit comparisons inside ugate/units.rs before dedup.";
    let c3 = "Section 3: Preserve dual-text storage separating raw utterance from normalized key.";
    let c4 = "Section 4: Enforce immutable provenance checksums for offline calibration artifacts.";

    let make_env = |clauses: &[&str], omitted: usize| RecallEnvelopeData {
        active_nodes: vec![crate::xml_envelope::RecallNodeItem {
            uid: "ADR-0030".to_string(),
            node_type: "decision".to_string(),
            title: "Similarity Calibration".to_string(),
            body: clauses
                .iter()
                .map(|c| format!("- {c}"))
                .collect::<Vec<_>>()
                .join("\n"),
            epistemic_status: "HUMAN_VERIFIED".to_string(),
            reversibility: "one_way_door".to_string(),
            sensitivity: "shareable".to_string(),
            omitted_clauses: omitted,
        }],
        ..RecallEnvelopeData::default()
    };

    // Turn 1 (first sight): emit matched + round-robin backfill [c1, c2] out of 4 total clauses.
    let meta_t1 = HashMap::from([(
        "ADR-0030".to_string(),
        ActiveNodeClauseMeta {
            matched_bullet_flags: vec![true, false],
            total_clauses: 4,
            explicit_uid_mentioned: true,
            ..ActiveNodeClauseMeta::default()
        },
    )]);
    let (f1, n1, saved1) = cache.filter_envelope_scoped_with_clause_meta(
        Some(&key),
        make_env(&[c1, c2], 2),
        &seqs,
        &meta_t1,
        &empty_grants,
        RecallGrantsVisibility::None,
    );
    assert_eq!(saved1, 0);
    assert_eq!(f1.active_nodes.len(), 1);
    let rep1 = render_cortex_context_xml_with_report_for_query(
        n1.as_deref().unwrap(),
        &f1,
        1200,
        Some("ADR-0030 s_hat"),
    )
    .expect("render turn 1");
    cache.record_rendered_scoped(Some(&key), &f1, &rep1, &seqs);

    // Turn 2 (tangential repeat without explicit UID and zero matched unseen clauses):
    // Stage-1 packs seen c1 + unmatched backfill c3, c4 -> MUST suppress completely!
    let meta_t2 = HashMap::from([(
        "ADR-0030".to_string(),
        ActiveNodeClauseMeta {
            matched_bullet_flags: vec![false, false, false],
            total_clauses: 4,
            explicit_uid_mentioned: false,
            ..ActiveNodeClauseMeta::default()
        },
    )]);
    let (f2, _, saved2) = cache.filter_envelope_scoped_with_clause_meta(
        Some(&key),
        make_env(&[c1, c3, c4], 1),
        &seqs,
        &meta_t2,
        &empty_grants,
        RecallGrantsVisibility::None,
    );
    assert!(
        f2.active_nodes.is_empty(),
        "tangential repeat with only unmatched backfill bullets must be suppressed"
    );
    assert!(saved2 > 0);

    // Turn 3 (same-topic repeat naming UID where the only matched clause c1 was already seen):
    // MUST suppress instead of dumping unrelated backfill c3/c4!
    let meta_t3 = HashMap::from([(
        "ADR-0030".to_string(),
        ActiveNodeClauseMeta {
            matched_bullet_flags: vec![true, false, false],
            total_clauses: 4,
            explicit_uid_mentioned: true,
            ..ActiveNodeClauseMeta::default()
        },
    )]);
    let (f3, _, saved3) = cache.filter_envelope_scoped_with_clause_meta(
        Some(&key),
        make_env(&[c1, c3, c4], 1),
        &seqs,
        &meta_t3,
        &empty_grants,
        RecallGrantsVisibility::None,
    );
    assert!(
        f3.active_nodes.is_empty(),
        "repeat mentioning UID whose only matched clause was already delivered must suppress backfill"
    );
    assert!(saved3 > 0);

    // Turn 4 (genuine drill-down matching c3 while withholding unmatched c4):
    // Even if Stage-1 packed all 4 bullets with omitted_clauses=0, withholding c4 MUST report
    // omitted_clauses == 1 and NEVER prematurely promote is_full_delivery!
    let meta_t4 = HashMap::from([(
        "ADR-0030".to_string(),
        ActiveNodeClauseMeta {
            matched_bullet_flags: vec![false, false, true, false],
            total_clauses: 4,
            explicit_uid_mentioned: false,
            ..ActiveNodeClauseMeta::default()
        },
    )]);
    let (f4, n4, saved4) = cache.filter_envelope_scoped_with_clause_meta(
        Some(&key),
        make_env(&[c1, c2, c3, c4], 0),
        &seqs,
        &meta_t4,
        &empty_grants,
        RecallGrantsVisibility::None,
    );
    assert!(saved4 > 0);
    assert_eq!(f4.active_nodes.len(), 1);
    assert_eq!(f4.active_nodes[0].body, format!("- {c3}"));
    assert_eq!(
        f4.active_nodes[0].omitted_clauses, 1,
        "withheld unseen backfill c4 must stay counted in omitted_clauses"
    );
    let rep4 = render_cortex_context_xml_with_report_for_query(
        n4.as_deref().unwrap(),
        &f4,
        1200,
        Some("dual-text storage"),
    )
    .expect("render turn 4");
    cache.record_rendered_scoped(Some(&key), &f4, &rep4, &seqs);
    {
        let guard = cache.inner.lock().unwrap_or_else(|err| err.into_inner());
        assert!(
            !guard.sessions[&key].sent_nodes["ADR-0030"].is_full_delivery,
            "withholding c4 must not prematurely mark node as is_full_delivery"
        );
    }

    // Turn 5 (open-ended explicit-UID follow-up "tell me more about ADR-0030" with 0 topic matches):
    // Emits the final unseen clause c4 (bounded <= 2), updates omitted_clauses == 0, and promotes
    // to is_full_delivery == true after rendering!
    let meta_t5 = HashMap::from([(
        "ADR-0030".to_string(),
        ActiveNodeClauseMeta {
            matched_bullet_flags: vec![false, false],
            total_clauses: 4,
            explicit_uid_mentioned: true,
            ..ActiveNodeClauseMeta::default()
        },
    )]);
    let (f5, n5, _) = cache.filter_envelope_scoped_with_clause_meta(
        Some(&key),
        make_env(&[c1, c4], 2),
        &seqs,
        &meta_t5,
        &empty_grants,
        RecallGrantsVisibility::None,
    );
    assert_eq!(f5.active_nodes.len(), 1);
    assert_eq!(f5.active_nodes[0].body, format!("- {c4}"));
    assert_eq!(
        f5.active_nodes[0].omitted_clauses, 0,
        "delivering the 4th of 4 clauses must report 0 remaining omitted_clauses"
    );
    let rep5 = render_cortex_context_xml_with_report_for_query(
        n5.as_deref().unwrap(),
        &f5,
        1200,
        Some("tell me more about ADR-0030"),
    )
    .expect("render turn 5");
    cache.record_rendered_scoped(Some(&key), &f5, &rep5, &seqs);
    {
        let guard = cache.inner.lock().unwrap_or_else(|err| err.into_inner());
        assert!(
            guard.sessions[&key].sent_nodes["ADR-0030"].is_full_delivery,
            "delivering all 4 clauses across turns must promote to is_full_delivery"
        );
    }
    assert_clause_counter_invariant(&cache);
}


#[test]
fn stage1_condensation_and_explicit_uid_pagination_never_silence_unseen_clauses() {
    use super::ActiveNodeClauseMeta;
    use crate::xml_envelope::{
        RecallGrantsVisibility, RecallNodeItem, render_cortex_context_xml_with_report_for_query,
    };

    let cache = SessionDedupCache::with_boot_secret([0x72; 32]);
    let key = compute_scoped_session_key_with_epoch(
        "sess-cond-page",
        "ws:alpha",
        "cloud_llm",
        None,
        None,
    );
    let seqs = HashMap::from([("ADR-0022".to_string(), 31u64)]);
    let empty_grants = HashMap::new();

    let s1a = "Clause 0 sentence A enforces clap-derived argv parsing.";
    let s1b = "Clause 0 sentence B forbids dynamic shell interpolation.";
    let c2 = "Clause 1 classifies read-only commands deterministically.";
    let c3 = "Clause 2 blocks mutating governance CLI flags in agent turns.";
    let c4 = "Clause 3 preserves zero-DB startup latency for guard hooks.";

    let make_item = |body: &str, omitted: usize| RecallNodeItem {
        uid: "ADR-0022".to_string(),
        node_type: "decision".to_string(),
        title: "Shell Governance".to_string(),
        body: body.to_string(),
        epistemic_status: "HUMAN_VERIFIED".to_string(),
        reversibility: "one_way_door".to_string(),
        sensitivity: "shareable".to_string(),
        omitted_clauses: omitted,
    };

    // Turn 1: Stage-1 condenses Clause 0 (`s1a`, uncondensed=false) and packs uncondensed Clause 1 (`c2`).
    let item1 = make_item(&format!("- {s1a}\n- {c2}"), 2);
    let mut meta1 = ActiveNodeClauseMeta {
        matched_bullet_flags: vec![true, false],
        total_clauses: 4,
        explicit_uid_mentioned: true,
        bullet_source_indices: vec![0, 1],
        bullet_uncondensed_flags: vec![false, true],
        stage1_incomplete: true,
        fallback_ordered_clauses: Vec::new(),
        uncondensed_orig_idx_by_digest: HashMap::new(),
    };
    meta1.index_uncondensed_digests_for_node(&item1);
    let map1 = HashMap::from([("ADR-0022".to_string(), meta1)]);
    let env1 = RecallEnvelopeData {
        active_nodes: vec![item1],
        ..RecallEnvelopeData::default()
    };
    let (f1, n1, _) = cache.filter_envelope_scoped_with_clause_meta(
        Some(&key),
        env1,
        &seqs,
        &map1,
        &empty_grants,
        RecallGrantsVisibility::None,
    );
    let rep1 = render_cortex_context_xml_with_report_for_query(
        n1.as_deref().unwrap(),
        &f1,
        1200,
        Some("clap"),
    )
    .expect("render t1");
    cache.record_rendered_scoped_with_clause_meta(Some(&key), &f1, &rep1, &seqs, &map1);

    // Turn 2: Stage-1 condenses Clause 0 differently (`s1b`) and packs `c3` (omitting `c4`).
    let item2 = make_item(&format!("- {s1b}\n- {c3}"), 2);
    let mut meta2 = ActiveNodeClauseMeta {
        matched_bullet_flags: vec![true, true],
        total_clauses: 4,
        explicit_uid_mentioned: false,
        bullet_source_indices: vec![0, 2],
        bullet_uncondensed_flags: vec![false, true],
        stage1_incomplete: true,
        fallback_ordered_clauses: Vec::new(),
        uncondensed_orig_idx_by_digest: HashMap::new(),
    };
    meta2.index_uncondensed_digests_for_node(&item2);
    let map2 = HashMap::from([("ADR-0022".to_string(), meta2)]);
    let env2 = RecallEnvelopeData {
        active_nodes: vec![item2],
        ..RecallEnvelopeData::default()
    };
    let (f2, n2, _) = cache.filter_envelope_scoped_with_clause_meta(
        Some(&key),
        env2,
        &seqs,
        &map2,
        &empty_grants,
        RecallGrantsVisibility::None,
    );
    assert_eq!(f2.active_nodes.len(), 1);
    assert!(
        f2.active_nodes[0].omitted_clauses > 0,
        "cross-turn condensed Clause 0 must not falsely drive omitted_clauses to 0"
    );
    let rep2 = render_cortex_context_xml_with_report_for_query(
        n2.as_deref().unwrap(),
        &f2,
        1200,
        Some("interpolation"),
    )
    .expect("render t2");
    cache.record_rendered_scoped_with_clause_meta(Some(&key), &f2, &rep2, &seqs, &map2);
    {
        let guard = cache.inner.lock().unwrap_or_else(|e| e.into_inner());
        assert!(
            !guard.sessions[&key].sent_nodes["ADR-0022"].is_full_delivery,
            "stage1_incomplete / unseen c4 must never promote is_full_delivery"
        );
    }

    // Turn 3: Open-ended explicit-UID follow-up where Stage-1 packs the same leading seen window:
    // `fallback_ordered_clauses` MUST paginate unseen `c4` cleanly instead of deadlocking.
    let item3 = make_item(&format!("- {s1a}\n- {c2}"), 2);
    let mut meta3 = ActiveNodeClauseMeta {
        matched_bullet_flags: vec![false, false],
        total_clauses: 4,
        explicit_uid_mentioned: true,
        bullet_source_indices: vec![0, 1],
        bullet_uncondensed_flags: vec![false, true],
        stage1_incomplete: false,
        fallback_ordered_clauses: vec![
            (0, format!("{s1a} {s1b}")),
            (1, c2.to_string()),
            (2, c3.to_string()),
            (3, c4.to_string()),
        ],
        uncondensed_orig_idx_by_digest: HashMap::new(),
    };
    meta3.index_uncondensed_digests_for_node(&item3);
    let map3 = HashMap::from([("ADR-0022".to_string(), meta3)]);
    let env3 = RecallEnvelopeData {
        active_nodes: vec![item3],
        ..RecallEnvelopeData::default()
    };
    let (f3, _, _) = cache.filter_envelope_scoped_with_clause_meta(
        Some(&key),
        env3,
        &seqs,
        &map3,
        &empty_grants,
        RecallGrantsVisibility::None,
    );
    assert_eq!(f3.active_nodes.len(), 1);
    assert!(
        f3.active_nodes[0].body.contains(c4),
        "explicit-UID follow-up must paginate unseen Clause 3 even when Stage-1 window was seen: {}",
        f3.active_nodes[0].body
    );
}
