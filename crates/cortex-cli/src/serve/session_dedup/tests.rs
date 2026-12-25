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
            ..Default::default()
        }],
        revoked_decisions: vec![RevokedDecisionItem {
            uid: "REV-1".into(),
            title: "Legacy raw SQL".into(),
            body: "Superseded due to injection risk.".into(),
            sensitivity: "shareable".into(),
            superseded_by: None,
            revocation_kind: None,
        }],
        code_symbols: vec![CodeSymbolItem {
            file_path: "src/db.rs".into(),
            symbol: "db::query_safe".into(),
            kind: "Function".into(),
            display_name: "query_safe".into(),
            doc_summary: Some("Runs parameterized SQL".into()),
            ..Default::default()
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
        ..Default::default()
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
            ..Default::default()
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
#[allow(clippy::cognitive_complexity)]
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
        ..Default::default()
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
            ..Default::default()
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
        ..Default::default()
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

#[test]
fn partial_symbol_upgrades_when_budget_opens_settles_when_stagnant_and_tracks_relation_changes() {
    use crate::xml_envelope::render_cortex_context_xml_with_report;

    let cache = SessionDedupCache::with_boot_secret([0x3Cu8; 32]);
    let seqs = HashMap::from([("ADR-BIG".to_string(), 1u64)]);
    let sym = CodeSymbolItem {
        file_path: "crates/cortex-core/src/db/queries.rs".to_string(),
        symbol: "rust-analyzer cargo cortex-core 3.19.0 db/queries/load_overview().".to_string(),
        kind: "Function".to_string(),
        display_name: "load_overview".to_string(),
        doc_summary: Some(
            "Loads verified namespace overview metrics with strict isolation and deterministic ordering."
                .to_string(),
        ),
        outgoing_relations: vec![
            "CALLS -> crates/cortex-core/src/db.rs::rust-analyzer cargo cortex-core 3.19.0 db/SqlitePool#acquire()."
                .to_string(),
        ],
    };
    let big_adr = RecallNodeItem {
        uid: "ADR-BIG".to_string(),
        node_type: "DECISION".to_string(),
        title: "Strict Boundary Invariant".to_string(),
        body: "Enforce fail-closed verification across every workspace boundary and audit ledger."
            .to_string(),
        epistemic_status: "HUMAN_VERIFIED".to_string(),
        reversibility: "one_way_door".to_string(),
        sensitivity: "public".to_string(),
        omitted_clauses: 0,
        ..Default::default()
    };

    // 1. Turn 1: tight budget forces the symbol to render partial/header-only alongside ADR-BIG.
    let key = compute_scoped_session_key("sess-sym-upgrade", "ws:sym", "cloud_llm", None);
    let env1 = RecallEnvelopeData {
        active_nodes: vec![big_adr.clone()],
        code_symbols: vec![sym.clone()],
        ..RecallEnvelopeData::default()
    };
    let (f1, nonce1, _) = cache.filter_envelope_scoped(Some(&key), env1, &seqs);
    let nonce1 = nonce1.expect("nonce1");
    let rep1 = render_cortex_context_xml_with_report(&nonce1, &f1, 210).expect("render tight");
    assert_eq!(rep1.rendered_symbols.len(), 1, "expected partial symbol on Turn 1:\n{}", rep1.xml);
    let sym_key = (sym.file_path.clone(), sym.symbol.clone());
    assert!(
        !rep1.rendered_symbol_states[&sym_key].is_full_delivery,
        "tight budget must mark symbol partial:\n{}",
        rep1.xml
    );
    cache.record_rendered_scoped(Some(&key), &f1, &rep1, &seqs);

    // 2. Turn 2: ADR-BIG is deduped, freeing full budget so the symbol upgrades to full delivery.
    let env2 = RecallEnvelopeData {
        active_nodes: vec![big_adr.clone()],
        code_symbols: vec![sym.clone()],
        ..RecallEnvelopeData::default()
    };
    let (f2, nonce2, _) = cache.filter_envelope_scoped(Some(&key), env2, &seqs);
    assert!(f2.active_nodes.is_empty(), "ADR-BIG should be deduped");
    assert_eq!(
        f2.code_symbols.len(),
        1,
        "previously partial symbol must NOT be suppressed on Turn 2"
    );
    let rep2 = render_cortex_context_xml_with_report(nonce2.as_deref().unwrap(), &f2, 1200)
        .expect("render full");
    assert!(rep2.rendered_symbol_states[&sym_key].is_full_delivery);
    assert!(rep2.xml.contains("CALLS db/SqlitePool::acquire()"));
    cache.record_rendered_scoped(Some(&key), &f2, &rep2, &seqs);

    // 3. Turn 3: unchanged symbol is now suppressed (and saved_tokens counts relations too).
    let env3 = RecallEnvelopeData {
        code_symbols: vec![sym.clone()],
        ..RecallEnvelopeData::default()
    };
    let (f3, _, saved3) = cache.filter_envelope_scoped(Some(&key), env3, &seqs);
    assert!(f3.code_symbols.is_empty());
    assert!(saved3 > 0);

    // 4. Turn 4: updating ONLY `outgoing_relations` invalidates version tag and re-emits symbol.
    let mut updated_rels = sym.clone();
    updated_rels.outgoing_relations = vec![
        "CALLS -> crates/cortex-core/src/auth.rs::rust-analyzer cargo cortex-core 3.19.0 auth/verify_sig()."
            .to_string(),
    ];
    let (f4, _, _) = cache.filter_envelope_scoped(
        Some(&key),
        RecallEnvelopeData {
            code_symbols: vec![updated_rels],
            ..RecallEnvelopeData::default()
        },
        &seqs,
    );
    assert_eq!(
        f4.code_symbols.len(),
        1,
        "updated outgoing_relations must invalidate symbol_version_tag"
    );

    // 5. Updating `kind` or `display_name` also invalidates version tag.
    let mut updated_kind = sym.clone();
    updated_kind.kind = "Method".to_string();
    let (f5, _, _) = cache.filter_envelope_scoped(
        Some(&key),
        RecallEnvelopeData {
            code_symbols: vec![updated_kind],
            ..RecallEnvelopeData::default()
        },
        &seqs,
    );
    assert_eq!(f5.code_symbols.len(), 1);

    // 6. Permanently tiny budget (header-only with no improvement) settles after 2 stagnant retries.
    let key_tiny = compute_scoped_session_key("sess-sym-tiny", "ws:sym", "cloud_llm", None);
    let tiny_sym = CodeSymbolItem {
        file_path: "crates/cortex-core/src/long_module_name.rs".to_string(),
        symbol: "app long_module_name/tiny().".to_string(),
        kind: "Function".to_string(),
        display_name: "tiny".to_string(),
        doc_summary: Some("Long summary that cannot fit under a permanently tiny budget.".to_string()),
        ..Default::default()
    };
    let tiny_key = (tiny_sym.file_path.clone(), tiny_sym.symbol.clone());
    let tiny_env_probe = RecallEnvelopeData {
        code_symbols: vec![tiny_sym.clone()],
        ..RecallEnvelopeData::default()
    };
    let header_only_budget = (90..=180)
        .find(|&b| {
            render_cortex_context_xml_with_report(
                "0123456789abcdef0123456789abcdef",
                &tiny_env_probe,
                b,
            )
            .ok()
            .and_then(|r| r.rendered_symbol_states.get(&tiny_key).copied())
            .is_some_and(|st| st.rendered_summary_bytes == 0 && !st.is_full_delivery)
        })
        .expect("a tight budget that renders tiny_sym header-only must exist");
    for attempt in 0..3 {
        let env = RecallEnvelopeData {
            code_symbols: vec![tiny_sym.clone()],
            ..RecallEnvelopeData::default()
        };
        let (f, nonce_opt, _) = cache.filter_envelope_scoped(Some(&key_tiny), env, &seqs);
        assert_eq!(
            f.code_symbols.len(),
            1,
            "attempt {attempt} should still retry header-only symbol before settling"
        );
        let rep = render_cortex_context_xml_with_report(
            nonce_opt.as_deref().unwrap(),
            &f,
            header_only_budget,
        )
        .expect("render tiny");
        assert_eq!(rep.rendered_symbol_states[&tiny_key].rendered_summary_bytes, 0);
        assert!(!rep.rendered_symbol_states[&tiny_key].is_full_delivery);
        cache.record_rendered_scoped(Some(&key_tiny), &f, &rep, &seqs);
    }
    let (f_settled, _, _) = cache.filter_envelope_scoped(
        Some(&key_tiny),
        RecallEnvelopeData {
            code_symbols: vec![tiny_sym],
            ..RecallEnvelopeData::default()
        },
        &seqs,
    );
    assert!(
        f_settled.code_symbols.is_empty(),
        "stagnant header-only symbol must settle and suppress after 2 unimproved retries"
    );
}

#[test]
fn symbol_dedup_handles_duplicate_turn_entries_relation_progress_and_bounded_saved_tokens() {
    use super::keys::{SymbolDedupState, advance_symbol_dedup_state};
    use crate::xml_envelope::{RenderedSymbolInfo, render_cortex_context_xml_with_report};

    let cache = SessionDedupCache::with_boot_secret([0x4Du8; 32]);
    let seqs = HashMap::new();

    // 1. Duplicate `(file_path, symbol)` entries within one turn must not double-mutate dedup
    //    state or burn stagnant_retries prematurely.
    let key_dup = compute_scoped_session_key("sess-sym-dup", "ws:sym", "cloud_llm", None);
    let partial_sym = CodeSymbolItem {
        file_path: "crates/cortex-core/src/auth.rs".to_string(),
        symbol: "rust-analyzer cargo cortex-core 3.19.0 auth/verify_scope().".to_string(),
        kind: "Function".to_string(),
        display_name: "verify_scope".to_string(),
        doc_summary: Some(
            "Validates workspace auth tokens and super_long_canonical_verification_identifier_name_token with fallback checks across every session and boundary."
                .to_string(),
        ),
        outgoing_relations: vec![
            "CALLS -> src/a.rs::rust-analyzer cargo app 0.1.0 mod/validate_session_scope_boundary_alpha()."
                .to_string(),
            "CALLS -> src/b.rs::rust-analyzer cargo app 0.1.0 mod/enforce_namespace_egress_ceiling_beta()."
                .to_string(),
        ],
    };
    let dup_key = (partial_sym.file_path.clone(), partial_sym.symbol.clone());
    let dup_env = RecallEnvelopeData {
        code_symbols: vec![partial_sym.clone(), partial_sym.clone()],
        ..RecallEnvelopeData::default()
    };
    let partial_budget = (100..=260)
        .find(|&b| {
            render_cortex_context_xml_with_report(
                "0123456789abcdef0123456789abcdef",
                &dup_env,
                b,
            )
            .ok()
            .and_then(|r| r.rendered_symbol_states.get(&dup_key).copied())
            .is_some_and(|st| st.rendered_summary_bytes > 0 && !st.is_full_delivery)
        })
        .expect("a tight budget producing a non-empty partial symbol must exist");

    let (f1, n1, _) = cache.filter_envelope_scoped(Some(&key_dup), dup_env, &seqs);
    let rep1 = render_cortex_context_xml_with_report(n1.as_deref().unwrap(), &f1, partial_budget)
        .expect("render partial duplicate");
    assert!(!rep1.rendered_symbol_states[&dup_key].is_full_delivery);
    cache.record_rendered_scoped(Some(&key_dup), &f1, &rep1, &seqs);
    {
        let guard = cache.inner.lock().unwrap_or_else(|e| e.into_inner());
        let st = guard.sessions[&key_dup].sent_symbols[&dup_key];
        assert_eq!(
            st.stagnant_retries, 0,
            "duplicate symbol in a single turn must not increment stagnant_retries"
        );
    }
    let (f2, n2, _) = cache.filter_envelope_scoped(
        Some(&key_dup),
        RecallEnvelopeData {
            code_symbols: vec![partial_sym.clone()],
            ..RecallEnvelopeData::default()
        },
        &seqs,
    );
    assert_eq!(
        f2.code_symbols.len(),
        1,
        "partial symbol must still retry on Turn 2 to upgrade to full delivery"
    );
    let rep2 = render_cortex_context_xml_with_report(n2.as_deref().unwrap(), &f2, 1200)
        .expect("render full upgrade");
    assert!(rep2.rendered_symbol_states[&dup_key].is_full_delivery);
    assert_eq!(
        rep2.rendered_symbol_states[&dup_key].rendered_relation_count,
        2
    );

    // 2. Gaining a relation counts as monotonic progress even when rendered_summary_bytes drops
    //    slightly (e.g. doc-only 135B -> doc+1 relation 118B), while full delivery never downgrades.
    let ver = 42u64;
    let s1 = advance_symbol_dedup_state(
        None,
        ver,
        RenderedSymbolInfo {
            rendered_summary_bytes: 135,
            rendered_relation_count: 0,
            is_full_delivery: false,
        },
    );
    assert_eq!(s1.stagnant_retries, 0);
    assert!(!s1.should_suppress(ver));

    let s2 = advance_symbol_dedup_state(
        Some(s1),
        ver,
        RenderedSymbolInfo {
            rendered_summary_bytes: 118,
            rendered_relation_count: 1,
            is_full_delivery: false,
        },
    );
    assert_eq!(s2.stagnant_retries, 0);
    assert_eq!(s2.best_rendered_relations, 1);
    assert_eq!(s2.best_rendered_summary_bytes, 118);
    assert!(!s2.should_suppress(ver));

    let s3 = advance_symbol_dedup_state(
        Some(s2),
        ver,
        RenderedSymbolInfo {
            rendered_summary_bytes: 118,
            rendered_relation_count: 1,
            is_full_delivery: false,
        },
    );
    assert_eq!(s3.stagnant_retries, 1);
    assert!(s3.should_suppress(ver));

    let full = advance_symbol_dedup_state(
        Some(s2),
        ver,
        RenderedSymbolInfo {
            rendered_summary_bytes: 148,
            rendered_relation_count: 2,
            is_full_delivery: true,
        },
    );
    let after_partial = advance_symbol_dedup_state(
        Some(full),
        ver,
        RenderedSymbolInfo {
            rendered_summary_bytes: 0,
            rendered_relation_count: 0,
            is_full_delivery: false,
        },
    );
    assert_eq!(
        after_partial,
        SymbolDedupState {
            version_tag: ver,
            is_full_delivery: true,
            best_rendered_relations: 2,
            best_rendered_summary_bytes: 148,
            stagnant_retries: 0,
        }
    );

    // 3. `saved_tokens` for a suppressed symbol reflects the `<= 200`-byte rendered summary, not
    //    the raw multi-kilobyte `doc_summary`.
    let key_tok = compute_scoped_session_key("sess-sym-saved", "ws:sym", "cloud_llm", None);
    let huge_doc_sym = CodeSymbolItem {
        file_path: "crates/cortex-core/src/huge_doc.rs".to_string(),
        symbol: "rust-analyzer cargo cortex-core 3.19.0 huge_doc/run().".to_string(),
        kind: "Function".to_string(),
        display_name: "run".to_string(),
        doc_summary: Some("Detailed documentation sentence explaining module invariants. ".repeat(35)),
        ..Default::default()
    };
    let (h1, hn1, _) = cache.filter_envelope_scoped(
        Some(&key_tok),
        RecallEnvelopeData {
            code_symbols: vec![huge_doc_sym.clone()],
            ..RecallEnvelopeData::default()
        },
        &seqs,
    );
    let hrep1 =
        render_cortex_context_xml_with_report(hn1.as_deref().unwrap(), &h1, 1200).expect("render");
    cache.record_rendered_scoped(Some(&key_tok), &h1, &hrep1, &seqs);
    let (h2, _, saved_tokens) = cache.filter_envelope_scoped(
        Some(&key_tok),
        RecallEnvelopeData {
            code_symbols: vec![huge_doc_sym],
            ..RecallEnvelopeData::default()
        },
        &seqs,
    );
    assert!(h2.code_symbols.is_empty());
    assert!(
        saved_tokens > 0 && saved_tokens <= 120,
        "saved_tokens ({saved_tokens}) must reflect the <= 200B rendered summary, not raw 2000B doc"
    );

    // 4. Exact pre-escape relation counting: generic `<K, V>` relations count as 1 (never split
    //    on escaped `&lt;K, V&gt;`), and prose containing `" | relations: "` never inflates the
    //    doc-only relation count to stall subsequent upgrades.
    let key_gen = compute_scoped_session_key("sess-sym-generic-rel", "ws:sym", "cloud_llm", None);
    let generic_sym = CodeSymbolItem {
        file_path: "crates/cortex-core/src/map.rs".to_string(),
        symbol: "rust-analyzer cargo cortex-core 3.19.0 map/put().".to_string(),
        kind: "Function".to_string(),
        display_name: "put".to_string(),
        doc_summary: Some(
            "Formats doc | relations: a, b, c with long explanation text that clips under tight budget."
                .to_string(),
        ),
        outgoing_relations: vec![
            "CALLS -> src/map.rs::rust-analyzer cargo app 0.1.0 map/impl#[`HashMap<K, V>`]insert()."
                .to_string(),
        ],
    };
    let gen_key = (generic_sym.file_path.clone(), generic_sym.symbol.clone());
    let gen_env = RecallEnvelopeData {
        code_symbols: vec![generic_sym.clone()],
        ..RecallEnvelopeData::default()
    };
    let doc_only_budget = (95..=220)
        .find(|&b| {
            render_cortex_context_xml_with_report(
                "0123456789abcdef0123456789abcdef",
                &gen_env,
                b,
            )
            .ok()
            .and_then(|r| r.rendered_symbol_states.get(&gen_key).copied())
            .is_some_and(|st| st.rendered_summary_bytes > 0 && st.rendered_relation_count == 0 && !st.is_full_delivery)
        })
        .expect("a tight budget rendering doc-only with literal `| relations:` must exist");
    let (g1, gn1, _) = cache.filter_envelope_scoped(Some(&key_gen), gen_env, &seqs);
    let grep1 =
        render_cortex_context_xml_with_report(gn1.as_deref().unwrap(), &g1, doc_only_budget)
            .expect("render doc-only with literal relations text");
    assert_eq!(grep1.rendered_symbol_states[&gen_key].rendered_relation_count, 0);
    cache.record_rendered_scoped(Some(&key_gen), &g1, &grep1, &seqs);

    let (g2, gn2, _) = cache.filter_envelope_scoped(
        Some(&key_gen),
        RecallEnvelopeData {
            code_symbols: vec![generic_sym],
            ..RecallEnvelopeData::default()
        },
        &seqs,
    );
    assert_eq!(g2.code_symbols.len(), 1);
    let grep2 = render_cortex_context_xml_with_report(gn2.as_deref().unwrap(), &g2, 1200)
        .expect("render full generic relation");
    assert_eq!(grep2.rendered_symbol_states[&gen_key].rendered_relation_count, 1);
    assert!(grep2.rendered_symbol_states[&gen_key].is_full_delivery);
}

#[test]
fn review_due_flip_with_unchanged_wal_seq_invalidates_full_delivery_dedup() {
    let cache = SessionDedupCache::with_boot_secret([0x44u8; 32]);
    let key = compute_scoped_session_key("sess-revdue", "ws:revdue", "cloud_llm", None);
    let seqs = HashMap::from([("ADR-REV-DUE".to_string(), 7u64)]);
    let make_env = |review_due: bool| RecallEnvelopeData {
        active_nodes: vec![RecallNodeItem {
            uid: "ADR-REV-DUE".to_string(),
            node_type: "DECISION".to_string(),
            title: "Deterministic Bounds".to_string(),
            body: "Always bound retries.".to_string(),
            epistemic_status: "HUMAN_VERIFIED".to_string(),
            reversibility: "one_way_door".to_string(),
            sensitivity: "public".to_string(),
            omitted_clauses: 0,
            valid_from: Some("2026-01-01T00:00:00Z".to_string()),
            review_due,
            amended_by: Vec::new(),
            conflicts_with: Vec::new(),
            last_reviewed_at: None,
            contest_status: None,
        }],
        ..RecallEnvelopeData::default()
    };

    // Turn 1: full delivery recorded (`is_full_delivery == true`, `review_due == false`).
    let (f1, n1, _) = cache.filter_envelope_scoped(Some(&key), make_env(false), &seqs);
    assert_eq!(f1.active_nodes.len(), 1);
    let r1 = render_cortex_context_xml_with_report_for_query(
        n1.as_deref().unwrap(),
        &f1,
        1200,
        None,
    )
    .unwrap();
    cache.record_rendered_scoped(Some(&key), &f1, &r1, &seqs);

    // Turn 2: identical state suppresses cleanly.
    let (f2, _, saved2) = cache.filter_envelope_scoped(Some(&key), make_env(false), &seqs);
    assert!(f2.active_nodes.is_empty() && saved2 > 0);

    // Turn 3: `review_due` flips `false -> true` with identical `wal_seq` -> MUST re-emit!
    let (f3, n3, _) = cache.filter_envelope_scoped(Some(&key), make_env(true), &seqs);
    assert_eq!(
        f3.active_nodes.len(),
        1,
        "crossing review horizon with unchanged wal_seq must invalidate full-delivery dedup"
    );
    assert!(f3.active_nodes[0].review_due);
    let r3 = render_cortex_context_xml_with_report_for_query(
        n3.as_deref().unwrap(),
        &f3,
        1200,
        None,
    )
    .unwrap();
    assert!(r3.xml.contains("review_due=\"true\""));
    cache.record_rendered_scoped(Some(&key), &f3, &r3, &seqs);

    // Turn 4: repeat with `review_due == true` suppresses again.
    let (f4, _, saved4) = cache.filter_envelope_scoped(Some(&key), make_env(true), &seqs);
    assert!(f4.active_nodes.is_empty() && saved4 > 0);

    // Partial clause-level delivery: flipping `review_due` resets seen clauses cleanly.
    let key_partial = compute_scoped_session_key("sess-revdue-part", "ws:revdue", "cloud_llm", None);
    let make_partial = |review_due: bool| RecallEnvelopeData {
        active_nodes: vec![RecallNodeItem {
            uid: "ADR-REV-DUE".to_string(),
            node_type: "DECISION".to_string(),
            title: "Deterministic Bounds".to_string(),
            body: "- Clause alpha: bound retry backoff.\n- Clause beta: enforce O_NOFOLLOW.".to_string(),
            epistemic_status: "HUMAN_VERIFIED".to_string(),
            reversibility: "one_way_door".to_string(),
            sensitivity: "public".to_string(),
            omitted_clauses: 2,
            valid_from: Some("2026-01-01T00:00:00Z".to_string()),
            review_due,
            amended_by: Vec::new(),
            conflicts_with: Vec::new(),
            last_reviewed_at: None,
            contest_status: None,
        }],
        ..RecallEnvelopeData::default()
    };
    let (p1, pn1, _) = cache.filter_envelope_scoped(Some(&key_partial), make_partial(false), &seqs);
    assert_eq!(p1.active_nodes.len(), 1);
    let pr1 = render_cortex_context_xml_with_report_for_query(
        pn1.as_deref().unwrap(),
        &p1,
        1200,
        None,
    )
    .unwrap();
    cache.record_rendered_scoped(Some(&key_partial), &p1, &pr1, &seqs);

    let (p2, pn2, _) = cache.filter_envelope_scoped(Some(&key_partial), make_partial(true), &seqs);
    assert_eq!(
        p2.active_nodes.len(),
        1,
        "partial clause-level delivery must also invalidate and re-emit on review_due flip"
    );
    let pr2 = render_cortex_context_xml_with_report_for_query(
        pn2.as_deref().unwrap(),
        &p2,
        1200,
        None,
    )
    .unwrap();
    assert!(pr2.xml.contains("review_due=\"true\""));
    assert!(pr2.xml.contains("Clause alpha"));
    cache.record_rendered_scoped(Some(&key_partial), &p2, &pr2, &seqs);
}

#[test]
fn scoped_session_key_is_collision_free_under_embedded_nul_and_optional_field_swaps() {
    let secret = [0x42u8; 32];
    let parent_with_epoch = compute_scoped_session_key_with_epoch(
        "sess-1",
        "ws:repo",
        "cloud_llm",
        None,
        Some("epoch-7"),
    );
    let subagent_nul_spoof = compute_scoped_session_key_with_epoch(
        "sess-1",
        "ws:repo",
        "cloud_llm",
        Some("\0epoch-7"),
        None,
    );
    assert_ne!(
        parent_with_epoch, subagent_nul_spoof,
        "embedded NUL in origin_trace_id must not collide with parent compaction_epoch"
    );
    assert_ne!(
        derive_session_nonce_hex(&secret, &parent_with_epoch),
        derive_session_nonce_hex(&secret, &subagent_nul_spoof),
        "derived XML boundary nonces must stay disjoint across tiers"
    );

    let trace_only = compute_scoped_session_key_with_epoch(
        "sess-1",
        "ws:repo",
        "cloud_llm",
        Some("token"),
        None,
    );
    let epoch_only = compute_scoped_session_key_with_epoch(
        "sess-1",
        "ws:repo",
        "cloud_llm",
        None,
        Some("token"),
    );
    assert_ne!(trace_only, epoch_only);

    let blank_trace = compute_scoped_session_key_with_epoch(
        "sess-1",
        "ws:repo",
        "cloud_llm",
        Some("   "),
        Some("   "),
    );
    let none_trace =
        compute_scoped_session_key_with_epoch("sess-1", "ws:repo", "cloud_llm", None, None);
    assert_eq!(blank_trace, none_trace);
}
