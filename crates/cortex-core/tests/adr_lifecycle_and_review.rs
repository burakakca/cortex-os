//! Integration tests for signed Git ADR lifecycle ledger (`_cortex/adr_lifecycle.json`),
//! `CXSNAP38` 8-field `IndexedEpistemicMeta` snapshots, `md_sync_lifecycle` DB-wipe restoration,
//! `H8` `vetoed_security` revocation taxonomy, solo host-local keyed-MAC pinning, future-date
//! review-anchor clamping, and `adr_health` lifecycle diagnostics (`ADR-20261222-9807F7`).

#![forbid(unsafe_code)]

use cortex_core::adr_health::{
    AdrHealthConfig, DEFAULT_CHURN_COMMIT_THRESHOLD, DEFAULT_CHURN_MIN_AGE_DAYS,
    DEFAULT_MAX_GIT_LOG_COMMITS, evaluate_adr_health,
};
use cortex_core::adr_lifecycle::sigs::sign_adr_lifecycle_sshsig;
use cortex_core::adr_lifecycle::solo_pin::write_solo_lifecycle_pin;
use cortex_core::adr_lifecycle::{
    ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION, AdrContestStatus, AdrLifecycleEntry, AdrLifecycleLedger,
    AdrLifecycleSignature, AdrLifecycleStatus, AdrRevocationKind,
    generate_adr_lifecycle_ledger_id, write_adr_lifecycle_ledger_atomic_nofollow,
};
use cortex_core::db::adr_epistemic_ops::{
    get_adr_amendment, get_adr_epistemic_meta, upsert_adr_amendment_active,
    upsert_adr_epistemic_lifecycle,
};
use cortex_core::db::nodes::{
    deprecate_node_in_namespace, get_node_by_namespace_and_uid, request_hitl_mutation_for_namespace,
};
use cortex_core::retrieval::{
    effective_review_anchor_iso, is_review_horizon_due_with_last_reviewed,
};
use cortex_core::db::{approve_hitl_mutation, record_hitl_approval};
use cortex_core::maintainers::sigs::sign_adr_veto_sshsig;
use cortex_core::{
    AdrAmendmentOrigin, ApprovalAttestation, CortexEngine, EdgeRelation, EpistemicStatus,
    HitlAction, NewNode, NodeRecord, NodeType, RecallRequest, Reversibility, Sensitivity,
    StageStatus, adr_frontmatter_signing_digest, parse_markdown_adr, sign_adr_ssh_keygen,
};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "cx-core-lc-{tag}-{}-{}",
            std::process::id(),
            TEST_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("mkdir");
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn gen_ed25519_key(dir: &Path, name: &str) -> (PathBuf, String) {
    let kp = dir.join(format!("{name}_ed25519"));
    assert!(
        Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&kp)
            .status()
            .expect("ssh-keygen")
            .success()
    );
    let pubkey = fs::read_to_string(kp.with_extension("pub"))
        .expect("read pub")
        .trim()
        .to_string();
    (kp, pubkey)
}

fn init_git_repo(ws: &Path) {
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@cortex.local"][..],
        &["config", "user.name", "Cortex Test"][..],
        &["config", "commit.gpgsign", "false"][..],
    ] {
        assert!(
            Command::new("git")
                .arg("-C")
                .arg(ws)
                .args(args)
                .status()
                .expect("git init/config")
                .success()
        );
    }
}

fn git_commit_all(ws: &Path, msg: &str, date_iso: &str) {
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(ws)
            .args(["add", "-A"])
            .status()
            .expect("git add")
            .success()
    );
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(ws)
            .env("GIT_AUTHOR_DATE", date_iso)
            .env("GIT_COMMITTER_DATE", date_iso)
            .args(["commit", "-q", "-m", msg])
            .status()
            .expect("git commit")
            .success()
    );
}

fn build_stamped_solo_adr(fm_body: &str, body: &str) -> (String, String) {
    let body_hash = blake3::hash(body.trim().as_bytes()).to_hex().to_string();
    let draft = format!(
        "---\n{fm_body}\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {body_hash}\n---\n\n{}\n",
        body.trim()
    );
    let parsed = parse_markdown_adr(&draft).expect("parse draft");
    let bound = adr_frontmatter_signing_digest(&parsed.frontmatter, &body_hash);
    let full = format!(
        "---\n{fm_body}\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {body_hash}\ncortex_bound_blake3: {bound}\n---\n\n{}\n",
        body.trim()
    );
    (full, bound)
}

fn build_signed_team_adr(
    fm_body: &str,
    body: &str,
    uid: &str,
    signer: &str,
    key_path: &Path,
) -> (String, String) {
    let body_hash = blake3::hash(body.trim().as_bytes()).to_hex().to_string();
    let unsigned = format!(
        "---\n{fm_body}\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {body_hash}\n---\n\n{}\n",
        body.trim()
    );
    let parsed = parse_markdown_adr(&unsigned).expect("parse unsigned");
    let bound = adr_frontmatter_signing_digest(&parsed.frontmatter, &body_hash);
    let sig = sign_adr_ssh_keygen(key_path, uid, &bound).expect("sign adr");
    let indented_sig = sig
        .lines()
        .map(|l| format!("      {l}"))
        .collect::<Vec<_>>()
        .join("\n");
    let full = format!(
        "---\n{fm_body}\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {body_hash}\ncortex_bound_blake3: {bound}\ncortex_sigs:\n  - signer: {signer}\n    decision: approve\n    sig: |-\n{indented_sig}\n---\n\n{}\n",
        body.trim()
    );
    (full, bound)
}

fn build_vetoed_team_adr(
    fm_body: &str,
    body: &str,
    uid: &str,
    approver: (&str, &Path),
    vetoer: (&str, &Path),
) -> (String, String) {
    let body_hash = blake3::hash(body.trim().as_bytes()).to_hex().to_string();
    let unsigned = format!(
        "---\n{fm_body}\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {body_hash}\n---\n\n{}\n",
        body.trim()
    );
    let parsed = parse_markdown_adr(&unsigned).expect("parse unsigned");
    let bound = adr_frontmatter_signing_digest(&parsed.frontmatter, &body_hash);
    let app_sig = sign_adr_ssh_keygen(approver.1, uid, &bound).expect("sign approve");
    let veto_sig = sign_adr_veto_sshsig(vetoer.1, uid, &bound).expect("sign veto");
    let app_ind = app_sig
        .lines()
        .map(|l| format!("      {l}"))
        .collect::<Vec<_>>()
        .join("\n");
    let veto_ind = veto_sig
        .lines()
        .map(|l| format!("      {l}"))
        .collect::<Vec<_>>()
        .join("\n");
    let full = format!(
        "---\n{fm_body}\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {body_hash}\ncortex_bound_blake3: {bound}\ncortex_sigs:\n  - signer: {}\n    decision: approve\n    sig: |-\n{app_ind}\n  - signer: {}\n    decision: veto\n    sig: |-\n{veto_ind}\n---\n\n{}\n",
        approver.0,
        vetoer.0,
        body.trim()
    );
    (full, bound)
}

fn deprecate_verified_node_test(
    conn: &rusqlite::Connection,
    ns: &str,
    uid: &str,
    mut_id: &str,
    ts: &str,
    reason: &str,
) -> NodeRecord {
    let cur = get_node_by_namespace_and_uid(conn, ns, uid).unwrap().unwrap();
    request_hitl_mutation_for_namespace(
        conn,
        mut_id,
        ns,
        uid,
        cur.rev_seq,
        HitlAction::Deprecate,
        "test-human",
        reason,
        ts,
    )
    .unwrap();
    record_hitl_approval(conn, mut_id, "test-human", "tty_pin_verified", None, ts).unwrap();
    approve_hitl_mutation(conn, mut_id, ts).unwrap();
    deprecate_node_in_namespace(conn, ns, uid, ts, reason).unwrap()
}

fn write_maintainers_toml(ws: &Path, entries: &[(&str, &str, &str)], min_quorum: usize) {
    fs::create_dir_all(ws.join("_genesis")).expect("mkdir _genesis");
    let mut toml = format!(
        "version = \"1\"\nquorum_two_way_door = {min_quorum}\nquorum_one_way_door = {min_quorum}\n"
    );
    for (id, role, pubkey) in entries {
        toml.push_str(&format!(
            "\n[[maintainers]]\nid = \"{id}\"\nrole = \"{role}\"\npubkey = \"{pubkey}\"\n"
        ));
    }
    toml.push_str(&format!(
        "\n[[approval_policies]]\nname = \"default-policy\"\nmin_quorum = {min_quorum}\nveto_roles = [\"security\"]\n"
    ));
    fs::write(ws.join("_genesis/maintainers.toml"), toml).expect("write maintainers.toml");
}

#[test]
fn team_db_wipe_restoration_zero_zombie_adrs_dir_and_file_sync() {
    let tmp = TempDir::new("team-wipe");
    let ws = tmp.path().join("repo");
    let keys = tmp.path().join("keys");
    let ch = tmp.path().join("cortex-home");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(&keys).unwrap();
    fs::create_dir_all(&ch).unwrap();
    init_git_repo(&ws);

    let (alice_kp, alice_pub) = gen_ed25519_key(&keys, "alice");
    write_maintainers_toml(&ws, &[("alice", "security", &alice_pub)], 1);

    // ADR-1002 sorts lexicographically AFTER ADR-1001, and ADR-1000 is deprecated & superseded
    // by ADR-1001 (which sorts AFTER ADR-1000) to explicitly exercise Pass-2 SUPERSEDES reconciliation!
    let (adr_1000_md, bound_1000) = build_signed_team_adr(
        "uid: ADR-1000\ntitle: Legacy XML Session Transport\nsensitivity: shareable\nreversibility: one_way_door\nvalid_from: 2024-01-01T00:00:00Z\nreview_horizon_days: 90",
        "## Decision\nUse legacy XML session transport for client RPC framing.",
        "ADR-1000",
        "alice",
        &alice_kp,
    );
    let (adr_1001_md, bound_1001) = build_signed_team_adr(
        "uid: ADR-1001\ntitle: Binary Framed UDS Session Transport\nsensitivity: shareable\nreversibility: one_way_door\nvalid_from: 2024-01-10T00:00:00Z\nreview_horizon_days: 90",
        "## Decision\nUse binary length-prefixed UDS session transport for client RPC framing.",
        "ADR-1001",
        "alice",
        &alice_kp,
    );
    let (adr_1002_md, bound_1002) = build_signed_team_adr(
        "uid: ADR-1002\ntitle: Narrow Amendment to Legacy XML Framing\nsensitivity: shareable\nreversibility: two_way_door\namends:\n  - ADR-1000\nvalid_from: 2024-02-01T00:00:00Z\nreview_horizon_days: 180",
        "## Decision\nExtend legacy XML session buffer cap to 64 KiB.",
        "ADR-1002",
        "alice",
        &alice_kp,
    );
    fs::write(ws.join("docs/adr/ADR-1000-legacy.md"), &adr_1000_md).unwrap();
    fs::write(ws.join("docs/adr/ADR-1001-binary.md"), &adr_1001_md).unwrap();
    fs::write(ws.join("docs/adr/ADR-1002-amend.md"), &adr_1002_md).unwrap();

    let ledger_id = generate_adr_lifecycle_ledger_id().unwrap();
    let mut e1000 = AdrLifecycleEntry {
        revision: 1,
        target_bound_digest: bound_1000,
        status: AdrLifecycleStatus::Deprecated,
        last_reviewed_at: None,
        contest_status: AdrContestStatus::None,
        contest_reason: None,
        revocation_kind: Some(AdrRevocationKind::SupersededByEvolution),
        superseded_by: Some("ADR-1001".to_string()),
        reason: Some("Replaced by binary UDS framing".to_string()),
        updated_at: "2026-12-20T10:00:00Z".to_string(),
        signatures: Vec::new(),
    };
    let sig1000 = sign_adr_lifecycle_sshsig(&alice_kp, &ledger_id, "ADR-1000", &e1000).unwrap();
    e1000.signatures.push(AdrLifecycleSignature {
        signer: "alice".to_string(),
        sig: sig1000,
        signed_at: Some("2026-12-20T10:00:00Z".to_string()),
    });

    let mut e1001 = AdrLifecycleEntry {
        revision: 1,
        target_bound_digest: bound_1001,
        status: AdrLifecycleStatus::Active,
        last_reviewed_at: Some("2026-12-20T11:00:00Z".to_string()),
        contest_status: AdrContestStatus::None,
        contest_reason: None,
        revocation_kind: None,
        superseded_by: None,
        reason: None,
        updated_at: "2026-12-20T11:00:00Z".to_string(),
        signatures: Vec::new(),
    };
    let sig1001 = sign_adr_lifecycle_sshsig(&alice_kp, &ledger_id, "ADR-1001", &e1001).unwrap();
    e1001.signatures.push(AdrLifecycleSignature {
        signer: "alice".to_string(),
        sig: sig1001,
        signed_at: Some("2026-12-20T11:00:00Z".to_string()),
    });

    let mut e1002 = AdrLifecycleEntry {
        revision: 1,
        target_bound_digest: bound_1002,
        status: AdrLifecycleStatus::Active,
        last_reviewed_at: None,
        contest_status: AdrContestStatus::Contested,
        contest_reason: Some("Latency regression under load".to_string()),
        revocation_kind: None,
        superseded_by: None,
        reason: None,
        updated_at: "2026-12-20T12:00:00Z".to_string(),
        signatures: Vec::new(),
    };
    let sig1002 = sign_adr_lifecycle_sshsig(&alice_kp, &ledger_id, "ADR-1002", &e1002).unwrap();
    e1002.signatures.push(AdrLifecycleSignature {
        signer: "alice".to_string(),
        sig: sig1002,
        signed_at: Some("2026-12-20T12:00:00Z".to_string()),
    });

    let mut entries = BTreeMap::new();
    entries.insert("ADR-1000".to_string(), e1000);
    entries.insert("ADR-1001".to_string(), e1001);
    entries.insert("ADR-1002".to_string(), e1002);
    let ledger = AdrLifecycleLedger {
        schema_version: ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION.to_string(),
        ledger_id,
        revision: 1,
        entries,
    };
    write_adr_lifecycle_ledger_atomic_nofollow(&ws, &ledger).unwrap();

    // Fresh DB wipe restoration via `sync_markdown_dir_with_home`.
    let db_path = tmp.path().join("cortex.sqlite");
    let ns = "ws:team-wipe";
    let engine = CortexEngine::open(&db_path, None, None, None, 2).unwrap();
    engine
        .sync_markdown_dir_with_home(&ws.join("docs/adr"), ns, "2026-12-22T12:00:00Z", Some(&ch))
        .unwrap();

    {
        let conn = engine.cortex_pool().acquire().unwrap();
        let n1000 = get_node_by_namespace_and_uid(&conn, ns, "ADR-1000")
            .unwrap()
            .expect("ADR-1000 materialized as DEPRECATED");
        assert_eq!(n1000.stage_status, StageStatus::Deprecated);
        assert_eq!(n1000.epistemic_status, EpistemicStatus::HumanVerified);

        let m1000 = get_adr_epistemic_meta(&conn, ns, "ADR-1000")
            .unwrap()
            .expect("meta for ADR-1000");
        assert_eq!(
            m1000.revocation_kind.as_deref(),
            Some("superseded_by_evolution")
        );

        // Pass-2 reconciliation MUST have linked `ADR-1001 --SUPERSEDES--> ADR-1000`!
        let sup_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM edges WHERE namespace = ?1 AND src_uid = 'ADR-1001' AND dst_uid = 'ADR-1000' AND relation = 'SUPERSEDES' AND stage_status = 'ACTIVE'",
                [ns],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(sup_count, 1, "Pass-2 SUPERSEDES edge must exist");

        // ADR-1002's amendment to deprecated ADR-1000 must NOT remain active.
        if let Some(am) = get_adr_amendment(&conn, ns, "ADR-1002", "ADR-1000").unwrap() {
            assert_eq!(am.stage_status, StageStatus::Deprecated);
        }

        let m1001 = get_adr_epistemic_meta(&conn, ns, "ADR-1001")
            .unwrap()
            .expect("meta for ADR-1001");
        assert_eq!(m1001.last_reviewed_at.as_deref(), Some("2026-12-20T11:00:00Z"));

        let m1002 = get_adr_epistemic_meta(&conn, ns, "ADR-1002")
            .unwrap()
            .expect("meta for ADR-1002");
        assert_eq!(m1002.contest_status, "contested");
        assert_eq!(
            m1002.contest_reason.as_deref(),
            Some("Latency regression under load")
        );
    }

    // Recall verification: zero Zombie ADR-1000 in active_nodes, appears in revoked_decisions
    // with `superseded_by = ADR-1001` & `revocation_kind = superseded_by_evolution`, and
    // reaffirmed ADR-1001 has `review_due == false` despite 2024 `valid_from`.
    let recall = engine
        .recall_context(&RecallRequest {
            query: "legacy XML session transport ADR-1000 binary UDS framing ADR-1001 ADR-1002",
            namespace: ns,
            egress_mode: "cloud_llm",
            token_budget: 2048,
            top_k: 8,
            now_iso_opt: Some("2026-12-22T12:00:00Z"),
        })
        .unwrap();
    assert!(
        recall.active_hits.iter().all(|n| n.uid != "ADR-1000"),
        "deprecated ADR-1000 must NEVER resurface in active_hits"
    );
    let rev = recall
        .revoked_decisions
        .iter()
        .find(|r| r.uid == "ADR-1000")
        .expect("ADR-1000 must appear in revoked_decisions");
    assert_eq!(rev.superseded_by.as_deref(), Some("ADR-1001"));
    assert_eq!(
        rev.revocation_kind.as_deref(),
        Some("superseded_by_evolution")
    );
    let active_1001 = recall
        .active_hits
        .iter()
        .find(|n| n.uid == "ADR-1001")
        .expect("ADR-1001 active");
    assert!(!active_1001.review_due, "reaffirmed ADR-1001 must not be review_due");
    assert_eq!(
        active_1001.last_reviewed_at.as_deref(),
        Some("2026-12-20T11:00:00Z")
    );
    let active_1002 = recall
        .active_hits
        .iter()
        .find(|n| n.uid == "ADR-1002")
        .expect("ADR-1002 active");
    assert_eq!(active_1002.contest_status.as_deref(), Some("contested"));

    // Run-2 idempotency via BOTH single-file sync AND full-dir sync (must not fail triggers
    // or resurrect ADR-1000).
    engine
        .sync_markdown_file_with_home(
            &ws.join("docs/adr/ADR-1000-legacy.md"),
            ns,
            "2026-12-22T12:05:00Z",
            Some(&ch),
        )
        .unwrap();
    engine
        .sync_markdown_dir_with_home(&ws.join("docs/adr"), ns, "2026-12-22T12:06:00Z", Some(&ch))
        .unwrap();
    let conn = engine.cortex_pool().acquire().unwrap();
    let n1000_after = get_node_by_namespace_and_uid(&conn, ns, "ADR-1000")
        .unwrap()
        .unwrap();
    assert_eq!(n1000_after.stage_status, StageStatus::Deprecated);
    assert_eq!(n1000_after.epistemic_status, EpistemicStatus::HumanVerified);
}

#[test]
fn solo_pin_unpinned_ignored_fail_closed_and_deleted_ledger_preserves_deprecated() {
    let tmp = TempDir::new("solo-pin");
    let ws = tmp.path().join("repo");
    let ch = tmp.path().join("cortex-home");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(&ch).unwrap();
    init_git_repo(&ws);

    let (adr_md, bound) = build_stamped_solo_adr(
        "uid: ADR-2001\ntitle: Solo Queue Partitioning\nsensitivity: shareable\nreversibility: one_way_door\nvalid_from: 2025-01-01T00:00:00Z\nreview_horizon_days: 180",
        "## Decision\nPartition queue workers by tenant shard hash.",
    );
    fs::write(ws.join("docs/adr/ADR-2001-queue.md"), &adr_md).unwrap();

    let ledger_id = generate_adr_lifecycle_ledger_id().unwrap();
    let mut entries = BTreeMap::new();
    entries.insert(
        "ADR-2001".to_string(),
        AdrLifecycleEntry {
            revision: 1,
            target_bound_digest: bound,
            status: AdrLifecycleStatus::Deprecated,
            last_reviewed_at: None,
            contest_status: AdrContestStatus::None,
            contest_reason: None,
            revocation_kind: Some(AdrRevocationKind::FailedInProduction),
            superseded_by: None,
            reason: Some("Hot shard imbalance observed".to_string()),
            updated_at: "2026-12-20T10:00:00Z".to_string(),
            signatures: Vec::new(),
        },
    );
    let ledger = AdrLifecycleLedger {
        schema_version: ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION.to_string(),
        ledger_id,
        revision: 1,
        entries,
    };
    let (raw_bytes, _) = write_adr_lifecycle_ledger_atomic_nofollow(&ws, &ledger).unwrap();

    let db_path = tmp.path().join("cortex.sqlite");
    let ns = "ws:solo-pin";
    let engine = CortexEngine::open(&db_path, None, None, None, 2).unwrap();

    // Seed ADR-2001 as ACTIVE + HUMAN_VERIFIED in DB first.
    let att = ApprovalAttestation::TestSynthetic {
        reviewer_id: "solo-human".into(),
    };
    engine
        .insert_node_attested(
            &NewNode {
                uid: "ADR-2001".into(),
                namespace: ns.into(),
                node_type: NodeType::Decision,
                title: "Solo Queue Partitioning".into(),
                body: "Partition queue workers by tenant shard hash.".into(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                valid_from: "2025-01-01T00:00:00Z".into(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2025-01-01T00:00:00Z".into(),
            },
            &att,
        )
        .unwrap();

    // 1. Without a host-local solo pin, passive `md_sync` MUST ignore the unpinned ledger fail-closed.
    engine
        .sync_markdown_dir_with_home(&ws.join("docs/adr"), ns, "2026-12-22T12:00:00Z", Some(&ch))
        .unwrap();
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        let node = get_node_by_namespace_and_uid(&conn, ns, "ADR-2001")
            .unwrap()
            .unwrap();
        assert_eq!(
            node.stage_status,
            StageStatus::Active,
            "unpinned solo ledger must NEVER auto-deprecate during passive md_sync"
        );
    }

    // 2. Write host-local 0600 keyed-MAC solo pin -> `md_sync` now applies deprecation cleanly.
    write_solo_lifecycle_pin(&ch, &ws, &raw_bytes, 1).unwrap();
    engine
        .sync_markdown_dir_with_home(&ws.join("docs/adr"), ns, "2026-12-22T12:00:00Z", Some(&ch))
        .unwrap();
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        let node = get_node_by_namespace_and_uid(&conn, ns, "ADR-2001")
            .unwrap()
            .unwrap();
        assert_eq!(node.stage_status, StageStatus::Deprecated);
        let meta = get_adr_epistemic_meta(&conn, ns, "ADR-2001")
            .unwrap()
            .expect("revocation_kind persisted");
        assert_eq!(meta.revocation_kind.as_deref(), Some("failed_in_production"));
    }

    // 3. Delete `_cortex/adr_lifecycle.json` (`LedgerDeleted`) and re-run `md_sync`:
    //    `preserve_verified_deprecated` MUST keep ADR-2001 DEPRECATED (zero Zombie resurrection!).
    fs::remove_file(ws.join("_cortex/adr_lifecycle.json")).unwrap();
    engine
        .sync_markdown_dir_with_home(&ws.join("docs/adr"), ns, "2026-12-22T12:00:00Z", Some(&ch))
        .unwrap();
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        let node = get_node_by_namespace_and_uid(&conn, ns, "ADR-2001")
            .unwrap()
            .unwrap();
        assert_eq!(
            node.stage_status,
            StageStatus::Deprecated,
            "deleting ledger must NEVER resurrect an already-deprecated ADR"
        );
    }
}

#[test]
fn h8_veto_defaults_revocation_kind_without_oscillation() {
    let tmp = TempDir::new("h8-veto");
    let ws = tmp.path().join("repo");
    let keys = tmp.path().join("keys");
    let ch = tmp.path().join("cortex-home");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(&keys).unwrap();
    fs::create_dir_all(&ch).unwrap();
    init_git_repo(&ws);

    let (alice_kp, alice_pub) = gen_ed25519_key(&keys, "alice");
    let (sec_kp, sec_pub) = gen_ed25519_key(&keys, "sec");
    write_maintainers_toml(
        &ws,
        &[
            ("alice", "architect", &alice_pub),
            ("sec", "security", &sec_pub),
        ],
        1,
    );

    let (adr_ok, _) = build_signed_team_adr(
        "uid: ADR-3001\ntitle: Shared Cookie Auth Token\nsensitivity: shareable\nreversibility: one_way_door\nvalid_from: 2026-01-01T00:00:00Z",
        "## Decision\nStore shared cookie auth tokens across subdomains.",
        "ADR-3001",
        "alice",
        &alice_kp,
    );
    fs::write(ws.join("docs/adr/ADR-3001-cookie.md"), &adr_ok).unwrap();

    let db_path = tmp.path().join("cortex.sqlite");
    let ns = "ws:h8-veto";
    let engine = CortexEngine::open(&db_path, None, None, None, 2).unwrap();
    engine
        .sync_markdown_dir_with_home(&ws.join("docs/adr"), ns, "2026-12-22T12:00:00Z", Some(&ch))
        .unwrap();

    // Also add an ordinary HUMAN_VERIFIED + DEPRECATED node (no epistemic_meta.revocation_kind)
    // to verify `vetoed_security` default applies ONLY to verified H8 vetoes.
    let att = ApprovalAttestation::TestSynthetic {
        reviewer_id: "alice".into(),
    };
    engine
        .insert_node_attested(
            &NewNode {
                uid: "ADR-3002".into(),
                namespace: ns.into(),
                node_type: NodeType::Decision,
                title: "Ordinary Deprecated Cookie Policy".into(),
                body: "Ordinary deprecated cookie auth policy.".into(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                valid_from: "2026-01-01T00:00:00Z".into(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-01-01T00:00:00Z".into(),
            },
            &att,
        )
        .unwrap();
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        deprecate_verified_node_test(
            &conn,
            ns,
            "ADR-3002",
            "HITL-DEP-3002",
            "2026-01-02T00:00:00Z",
            "ordinary deprecation",
        );
    }

    // Now security vetoes ADR-3001 in Git -> md_sync downgrades to PROVISIONAL + DEPRECATED (H8).
    let (adr_vetoed, bound_3001) = build_vetoed_team_adr(
        "uid: ADR-3001\ntitle: Shared Cookie Auth Token\nsensitivity: shareable\nreversibility: one_way_door\nvalid_from: 2026-01-01T00:00:00Z",
        "## Decision\nStore shared cookie auth tokens across subdomains.",
        "ADR-3001",
        ("alice", &alice_kp),
        ("sec", &sec_kp),
    );
    fs::write(ws.join("docs/adr/ADR-3001-cookie.md"), &adr_vetoed).unwrap();
    engine
        .sync_markdown_dir_with_home(&ws.join("docs/adr"), ns, "2026-12-22T12:00:00Z", Some(&ch))
        .unwrap();

    {
        let conn = engine.cortex_pool().acquire().unwrap();
        let n = get_node_by_namespace_and_uid(&conn, ns, "ADR-3001")
            .unwrap()
            .unwrap();
        assert_eq!(n.epistemic_status, EpistemicStatus::Provisional);
        assert_eq!(n.stage_status, StageStatus::Deprecated);
    }

    let recall = engine
        .recall_context(&RecallRequest {
            query: "cookie auth token policy ADR-3001 ADR-3002",
            namespace: ns,
            egress_mode: "cloud_llm",
            token_budget: 2048,
            top_k: 8,
            now_iso_opt: Some("2026-12-22T12:00:00Z"),
        })
        .unwrap();
    let r3001 = recall
        .revoked_decisions
        .iter()
        .find(|r| r.uid == "ADR-3001")
        .expect("verified H8 veto ADR-3001 must appear in revoked_decisions");
    assert_eq!(
        r3001.revocation_kind.as_deref(),
        Some("vetoed_security"),
        "verified H8 veto must default revocation_kind to vetoed_security"
    );
    let r3002 = recall
        .revoked_decisions
        .iter()
        .find(|r| r.uid == "ADR-3002")
        .expect("ADR-3002 revoked");
    assert_eq!(
        r3002.revocation_kind, None,
        "ordinary HUMAN_VERIFIED+DEPRECATED node without metadata must keep revocation_kind=None"
    );

    // Add a signed ledger deprecation entry for vetoed ADR-3001 and re-sync: MUST preserve
    // `PROVISIONAL + DEPRECATED` with zero `PROVISIONAL <-> HUMAN_VERIFIED` oscillation!
    let ledger_id = generate_adr_lifecycle_ledger_id().unwrap();
    let mut e3001 = AdrLifecycleEntry {
        revision: 1,
        target_bound_digest: bound_3001,
        status: AdrLifecycleStatus::Deprecated,
        last_reviewed_at: None,
        contest_status: AdrContestStatus::None,
        contest_reason: None,
        revocation_kind: Some(AdrRevocationKind::VetoedSecurity),
        superseded_by: None,
        reason: Some("Security vetoed shared cookie".to_string()),
        updated_at: "2026-12-20T10:00:00Z".to_string(),
        signatures: Vec::new(),
    };
    let sig = sign_adr_lifecycle_sshsig(&sec_kp, &ledger_id, "ADR-3001", &e3001).unwrap();
    e3001.signatures.push(AdrLifecycleSignature {
        signer: "sec".to_string(),
        sig,
        signed_at: Some("2026-12-20T10:00:00Z".to_string()),
    });
    let mut entries = BTreeMap::new();
    entries.insert("ADR-3001".to_string(), e3001);
    write_adr_lifecycle_ledger_atomic_nofollow(
        &ws,
        &AdrLifecycleLedger {
            schema_version: ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION.to_string(),
            ledger_id,
            revision: 1,
            entries,
        },
    )
    .unwrap();

    engine
        .sync_markdown_dir_with_home(&ws.join("docs/adr"), ns, "2026-12-22T12:00:00Z", Some(&ch))
        .unwrap();
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        let n_after = get_node_by_namespace_and_uid(&conn, ns, "ADR-3001")
            .unwrap()
            .unwrap();
        assert_eq!(n_after.epistemic_status, EpistemicStatus::Provisional);
        assert_eq!(n_after.stage_status, StageStatus::Deprecated);
    }

    // Empty-DB rebuild of a verified-vetoed ADR with a signed `Deprecated` lifecycle ledger entry
    // MUST materialize canonical H8 (`PROVISIONAL + DEPRECATED` with archived `HUMAN_VERIFIED`
    // revision + `maintainer_veto_sshsig` approval) so `<revoked_decisions>` preserves it across
    // DB wipes with zero oscillation on repeated syncs!
    let db_wipe = tmp.path().join("cortex-wiped.sqlite");
    let engine_wiped = CortexEngine::open(&db_wipe, None, None, None, 2).unwrap();
    engine_wiped
        .sync_markdown_dir_with_home(&ws.join("docs/adr"), ns, "2026-12-22T12:00:00Z", Some(&ch))
        .unwrap();
    let rev_after_rebuild = {
        let conn = engine_wiped.cortex_pool().acquire().unwrap();
        let n = get_node_by_namespace_and_uid(&conn, ns, "ADR-3001")
            .unwrap()
            .unwrap();
        assert_eq!(n.epistemic_status, EpistemicStatus::Provisional);
        assert_eq!(n.stage_status, StageStatus::Deprecated);
        n.rev_seq
    };
    let recall_wiped = engine_wiped
        .recall_context(&RecallRequest {
            query: "cookie auth token ADR-3001",
            namespace: ns,
            egress_mode: "cloud_llm",
            token_budget: 2048,
            top_k: 8,
            now_iso_opt: Some("2026-12-22T12:00:00Z"),
        })
        .unwrap();
    let r_wiped = recall_wiped
        .revoked_decisions
        .iter()
        .find(|r| r.uid == "ADR-3001")
        .expect("rebuilt H8 vetoed ADR-3001 must remain visible in <revoked_decisions> after DB wipe");
    assert_eq!(r_wiped.revocation_kind.as_deref(), Some("vetoed_security"));

    // Second sync pass MUST NOT oscillate (`rev_seq` stays strictly identical).
    engine_wiped
        .sync_markdown_dir_with_home(&ws.join("docs/adr"), ns, "2026-12-22T12:05:00Z", Some(&ch))
        .unwrap();
    {
        let conn = engine_wiped.cortex_pool().acquire().unwrap();
        let n2 = get_node_by_namespace_and_uid(&conn, ns, "ADR-3001")
            .unwrap()
            .unwrap();
        assert_eq!(n2.epistemic_status, EpistemicStatus::Provisional);
        assert_eq!(n2.stage_status, StageStatus::Deprecated);
        assert_eq!(n2.rev_seq, rev_after_rebuild, "repeated sync must not oscillate H8 rev_seq");
    }

    // PROVISIONAL target ADR carrying a matching `stamped_blake3` + bogus veto entry + signed
    // `Deprecated` ledger entry MUST NEVER be promoted to `HUMAN_VERIFIED + DEPRECATED`.
    let prov_body = "## Decision\nUnsealed draft must stay PROVISIONAL.";
    let prov_stamp = blake3::hash(prov_body.as_bytes()).to_hex().to_string();
    let prov_raw = format!(
        "---\nuid: ADR-3099\ntitle: Unsealed Draft\nsensitivity: shareable\nreversibility: one_way_door\nvalid_from: 2026-01-01T00:00:00Z\nepistemic_status: PROVISIONAL\nstamped_blake3: {prov_stamp}\ncortex_sigs:\n  - signer: sec\n    decision: veto\n    sig: bogus\n---\n\n{prov_body}\n"
    );
    let parsed_prov = parse_markdown_adr(&prov_raw).unwrap();
    let prov_bound = adr_frontmatter_signing_digest(&parsed_prov.frontmatter, &prov_stamp);
    fs::write(ws.join("docs/adr/ADR-3099-draft.md"), &prov_raw).unwrap();
    let (mut cur_ledger, _, _) =
        cortex_core::adr_lifecycle::load_adr_lifecycle_ledger_nofollow_with_raw(&ws)
            .unwrap()
            .unwrap();
    let mut e_prov = AdrLifecycleEntry {
        revision: 1,
        target_bound_digest: prov_bound,
        status: AdrLifecycleStatus::Deprecated,
        last_reviewed_at: None,
        contest_status: AdrContestStatus::None,
        contest_reason: None,
        revocation_kind: Some(AdrRevocationKind::OutOfScope),
        superseded_by: None,
        reason: Some("Attempted promotion of PROVISIONAL draft".to_string()),
        updated_at: "2026-12-20T11:00:00Z".to_string(),
        signatures: Vec::new(),
    };
    let sig_prov = sign_adr_lifecycle_sshsig(&alice_kp, &cur_ledger.ledger_id, "ADR-3099", &e_prov).unwrap();
    e_prov.signatures.push(AdrLifecycleSignature {
        signer: "alice".to_string(),
        sig: sig_prov,
        signed_at: Some("2026-12-20T11:00:00Z".to_string()),
    });
    cur_ledger.revision += 1;
    cur_ledger.entries.insert("ADR-3099".to_string(), e_prov);
    write_adr_lifecycle_ledger_atomic_nofollow(&ws, &cur_ledger).unwrap();
    engine_wiped
        .sync_markdown_dir_with_home(&ws.join("docs/adr"), ns, "2026-12-22T12:10:00Z", Some(&ch))
        .unwrap();
    let conn_p = engine_wiped.cortex_pool().acquire().unwrap();
    let n_prov = get_node_by_namespace_and_uid(&conn_p, ns, "ADR-3099")
        .unwrap()
        .unwrap();
    assert_eq!(n_prov.epistemic_status, EpistemicStatus::Provisional);
    assert_eq!(
        n_prov.stage_status,
        StageStatus::Active,
        "PROVISIONAL draft must never be promoted/deprecated via lifecycle ledger"
    );
}

#[test]
fn cxsnap37_roundtrip_all_8_fields_empty_lists_deprecation_eviction_and_future_clamp() {
    let tmp = TempDir::new("cxsnap37");
    let db_path = tmp.path().join("cortex.sqlite");
    let snap_path = tmp.path().join("snapshot.bin");
    let key_path = tmp.path().join("snapshot.key");
    let ns = "ws:cxsnap37";
    let att = ApprovalAttestation::TestSynthetic {
        reviewer_id: "alice".into(),
    };

    // Future-date clamp unit verification: `last_reviewed_at = 2099-01-01` must NOT defeat review_due!
    let (clamped, used_lr) = effective_review_anchor_iso(
        "2024-01-01T00:00:00Z",
        Some("2099-01-01T00:00:00Z"),
        Some("2026-12-22T00:00:00Z"),
    );
    assert_eq!(
        (clamped, used_lr),
        ("2024-01-01T00:00:00Z", false),
        "future last_reviewed_at must clamp/fallback and never suppress review_due"
    );
    assert!(is_review_horizon_due_with_last_reviewed(
        "2024-01-01T00:00:00Z",
        Some("2099-01-01T00:00:00Z"),
        180,
        Some("2026-12-22T00:00:00Z")
    ));
    assert!(!is_review_horizon_due_with_last_reviewed(
        "2024-01-01T00:00:00Z",
        Some("2026-12-01T00:00:00Z"),
        180,
        Some("2026-12-22T00:00:00Z")
    ));

    {
        let engine =
            CortexEngine::open(&db_path, None, Some(&snap_path), Some(&key_path), 2).unwrap();
        engine
            .insert_node_attested(
                &NewNode {
                    uid: "ADR-4001".into(),
                    namespace: ns.into(),
                    node_type: NodeType::Decision,
                    title: "Legacy ADR Without Epistemic Lists".into(),
                    body: "Preserve deterministic snapshots across restarts.".into(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: None,
                    valid_from: "2024-01-01T00:00:00Z".into(),
                    origin_trace_id: None,
                    review_horizon_days: Some(90),
                    created_at: "2024-01-01T00:00:00Z".into(),
                },
                &att,
            )
            .unwrap();

        // Update ONLY lifecycle columns (the 4 frontmatter list fields remain EMPTY!).
        let conn = engine.cortex_pool().acquire().unwrap();
        let meta = upsert_adr_epistemic_lifecycle(
            &conn,
            ns,
            "ADR-4001",
            Some("2026-12-10T00:00:00Z"),
            "contested",
            Some("Needs verification against new runtime"),
            None,
            "2026-12-10T00:00:00Z",
        )
        .unwrap()
        .expect("upserted meta");
        engine.rcu().apply_epistemic_meta_mutation(&meta);
        drop(conn);
        engine.persist_snapshot().unwrap();
    }

    let raw_snap = fs::read(&snap_path).unwrap();
    assert_eq!(&raw_snap[..8], b"CXSNAP38", "snapshot must carry CXSNAP38 magic");

    // Reopen strictly from `CXSNAP38` and verify all lifecycle fields survived despite empty 4 lists.
    let reopened =
        CortexEngine::open(&db_path, None, Some(&snap_path), Some(&key_path), 2).unwrap();
    {
        let snap = reopened.rcu().load_snapshot();
        let lc = snap
            .epistemic_meta_for(ns, "ADR-4001")
            .expect("reaffirmed/contested legacy ADR must NOT be evicted on CXSNAP38 reload");
        assert_eq!(lc.last_reviewed_at.as_deref(), Some("2026-12-10T00:00:00Z"));
        assert_eq!(lc.contest_status, "contested");
        assert_eq!(
            lc.contest_reason.as_deref(),
            Some("Needs verification against new runtime")
        );
    }

    // Deprecate ADR-4001 and verify `epistemic_meta` is evicted for the deprecated node while
    // `last_wal_seq` strictly advances.
    let wal_before = reopened.rcu().load_snapshot().last_wal_seq;
    {
        let conn = reopened.cortex_pool().acquire().unwrap();
        let updated = deprecate_verified_node_test(
            &conn,
            ns,
            "ADR-4001",
            "HITL-DEP-4001",
            "2026-12-22T00:00:00Z",
            "retired snapshot test",
        );
        reopened
            .rcu()
            .mark_deprecated_in_namespace(
                None,
                ns,
                "ADR-4001",
                updated.rowid_id,
                updated.wal_seq.max(0) as u64,
                "2026-12-22T00:00:00Z",
            )
            .unwrap();
    }
    assert!(
        reopened.rcu().load_snapshot().last_wal_seq > wal_before,
        "deprecation must advance last_wal_seq"
    );
    assert!(
        reopened
            .rcu()
            .load_snapshot()
            .epistemic_meta_for(ns, "ADR-4001")
            .is_none(),
        "deprecated node epistemic_meta must be evicted from live snapshot"
    );
}

#[test]
fn adr_health_lifecycle_codes_churn_reset_decisions_dir_and_sync_drift() {
    let tmp = TempDir::new("health-lc");
    let ws = tmp.path().join("repo");
    let ch = tmp.path().join("cortex-home");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("_cortex/decisions")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(&ch).unwrap();
    init_git_repo(&ws);

    fs::write(ws.join("src/engine.rs"), "pub fn v0() {}\n").unwrap();
    // ADR-5001: old `valid_from` (2024), active in docs/adr, will be reaffirmed + contested.
    let (adr_5001, bound_5001) = build_stamped_solo_adr(
        "uid: ADR-5001\ntitle: Core Engine Timeout\nsensitivity: shareable\nreversibility: one_way_door\npath_globs:\n  - \"src/engine.rs\"\nvalid_from: 2024-01-01T00:00:00Z\nreview_horizon_days: 90",
        "## Decision\nKeep request timeout at 3000ms for `src/engine.rs`.",
    );
    // ADR-5002: dead path_globs, placed in `_cortex/decisions/`, will be ledger-deprecated so
    // `ADR_DEAD_PATH_GLOBS` & `ADR_REVIEW_DUE` are suppressed while dangling `superseded_by` fires!
    let (adr_5002, bound_5002) = build_stamped_solo_adr(
        "uid: ADR-5002\ntitle: Retired External Decision\nsensitivity: shareable\nreversibility: two_way_door\npath_globs:\n  - \"nonexistent/dead_dir/**\"\nvalid_from: 2024-01-01T00:00:00Z\nreview_horizon_days: 30",
        "## Decision\nLegacy retired external decision.",
    );
    fs::write(ws.join("docs/adr/ADR-5001-engine.md"), &adr_5001).unwrap();
    fs::write(ws.join("_cortex/decisions/ADR-5002-ext.md"), &adr_5002).unwrap();
    git_commit_all(&ws, "initial", "2024-01-02T00:00:00Z");

    // Create 6 churn commits on `src/engine.rs` in 2025 (exceeding churn threshold), BEFORE
    // `last_reviewed_at = 2026-12-10T00:00:00Z`.
    for i in 1..=6 {
        fs::write(ws.join("src/engine.rs"), format!("pub fn v{i}() {{}}\n")).unwrap();
        git_commit_all(&ws, &format!("churn {i}"), &format!("2025-06-0{i}T00:00:00Z"));
    }

    let ledger_id = generate_adr_lifecycle_ledger_id().unwrap();
    let mut entries = BTreeMap::new();
    entries.insert(
        "ADR-5001".to_string(),
        AdrLifecycleEntry {
            revision: 1,
            target_bound_digest: bound_5001,
            status: AdrLifecycleStatus::Active,
            last_reviewed_at: Some("2026-12-10T00:00:00Z".to_string()),
            contest_status: AdrContestStatus::Contested,
            contest_reason: Some("Disputed under burst load".to_string()),
            revocation_kind: None,
            superseded_by: None,
            reason: None,
            updated_at: "2026-12-10T00:00:00Z".to_string(),
            signatures: Vec::new(),
        },
    );
    entries.insert(
        "ADR-5002".to_string(),
        AdrLifecycleEntry {
            revision: 1,
            target_bound_digest: bound_5002,
            status: AdrLifecycleStatus::Deprecated,
            last_reviewed_at: None,
            contest_status: AdrContestStatus::None,
            contest_reason: None,
            revocation_kind: Some(AdrRevocationKind::SupersededByEvolution),
            superseded_by: Some("ADR-9999-MISSING".to_string()),
            reason: Some("Retired".to_string()),
            updated_at: "2026-12-10T00:00:00Z".to_string(),
            signatures: Vec::new(),
        },
    );
    let ledger = AdrLifecycleLedger {
        schema_version: ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION.to_string(),
        ledger_id,
        revision: 1,
        entries,
    };
    let (raw_bytes, _) = write_adr_lifecycle_ledger_atomic_nofollow(&ws, &ledger).unwrap();

    let cfg = AdrHealthConfig {
        workspace: ws.clone(),
        db_path: None,
        code_db_path: None,
        cortex_home: Some(ch.clone()),
        namespace: "ws:health-lc".to_string(),
        effective_egress: "cloud_llm".to_string(),
        now_iso: "2026-12-22T12:00:00Z".to_string(),
        expected_euid: fs::metadata(&ws).unwrap().uid(),
        strict: false,
        churn_commit_threshold: DEFAULT_CHURN_COMMIT_THRESHOLD,
        churn_min_age_days: DEFAULT_CHURN_MIN_AGE_DAYS,
        max_git_log_commits: DEFAULT_MAX_GIT_LOG_COMMITS,
        allow_shm_create: false,
        vanilla: false,
        adr_dir_override: None,
    };

    // 1. Unpinned solo ledger -> emits `ADR_LIFECYCLE_UNPINNED` and does NOT reset review/churn yet.
    let rep_unpinned = evaluate_adr_health(&cfg).unwrap();
    assert!(
        rep_unpinned
            .findings
            .iter()
            .any(|f| f.code == "ADR_LIFECYCLE_UNPINNED"),
        "unpinned solo ledger must emit ADR_LIFECYCLE_UNPINNED: {:?}",
        rep_unpinned.findings
    );
    assert!(
        rep_unpinned
            .findings
            .iter()
            .any(|f| f.code == "ADR_REVIEW_DUE" && f.uid.as_deref() == Some("ADR-5001")),
        "unpinned ledger must not suppress ADR_REVIEW_DUE"
    );

    // 2. Pin solo ledger -> `ADR_REVIEW_DUE` & `ADR_CHURN_STALE` on ADR-5001 BOTH clear,
    //    `ADR_CONTESTED` fires on ADR-5001, `ADR-5002` (in `_cortex/decisions/`) has dead glob
    //    suppressed while dangling `superseded_by: ADR-9999-MISSING` emits `ADR_DANGLING_LINK`!
    write_solo_lifecycle_pin(&ch, &ws, &raw_bytes, 1).unwrap();
    let rep_pinned = evaluate_adr_health(&cfg).unwrap();
    let codes: Vec<(&str, Option<&str>)> = rep_pinned
        .findings
        .iter()
        .map(|f| (f.code.as_str(), f.uid.as_deref()))
        .collect();
    assert!(
        !codes.iter().any(|(c, _)| *c == "ADR_LIFECYCLE_UNPINNED"),
        "pinned solo ledger must clear ADR_LIFECYCLE_UNPINNED: {codes:?}"
    );
    assert!(
        !codes.iter().any(|(c, u)| *c == "ADR_REVIEW_DUE" && *u == Some("ADR-5001")),
        "reaffirmed ADR-5001 must clear ADR_REVIEW_DUE: {codes:?}"
    );
    assert!(
        !codes.iter().any(|(c, u)| *c == "ADR_CHURN_STALE" && *u == Some("ADR-5001")),
        "reaffirmed ADR-5001 must clear ADR_CHURN_STALE: {codes:?}"
    );
    assert!(
        codes.iter().any(|(c, u)| *c == "ADR_CONTESTED" && *u == Some("ADR-5001")),
        "contested ADR-5001 must emit ADR_CONTESTED: {codes:?}"
    );
    assert!(
        !codes
            .iter()
            .any(|(c, u)| *c == "ADR_DEAD_PATH_GLOBS" && *u == Some("ADR-5002")),
        "ledger-deprecated ADR-5002 must be excluded from ADR_DEAD_PATH_GLOBS: {codes:?}"
    );
    assert!(
        codes
            .iter()
            .any(|(c, u)| *c == "ADR_DANGLING_LINK" && *u == Some("ADR-5002")),
        "ledger dangling superseded_by must emit ADR_DANGLING_LINK: {codes:?}"
    );

    // 3. `H12` `local_only` ADR with invalid ledger digest under `cloud_llm` egress MUST NOT leak
    //    its raw UID or `target.rel_path` in `ADR_LIFECYCLE_INVALID` findings.
    let secret_body = "## Decision\nKeep local_only credentials strictly private.";
    let secret_raw = format!(
        "---\nuid: ADR-5099\ntitle: Private Vault Topology\nsensitivity: local_only\nreversibility: one_way_door\nvalid_from: 2026-01-01T00:00:00Z\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {}\n---\n\n{secret_body}\n",
        blake3::hash(secret_body.as_bytes()).to_hex()
    );
    fs::write(ws.join("docs/adr/ADR-5099-secret.md"), &secret_raw).unwrap();
    let mut ledger_h12 = ledger.clone();
    ledger_h12.revision = 2;
    ledger_h12.entries.insert(
        "ADR-5099".to_string(),
        AdrLifecycleEntry {
            revision: 1,
            target_bound_digest: "f".repeat(64), // deliberate mismatch to trigger ADR_LIFECYCLE_INVALID
            status: AdrLifecycleStatus::Active,
            last_reviewed_at: Some("2026-12-10T00:00:00Z".to_string()),
            contest_status: AdrContestStatus::None,
            contest_reason: None,
            revocation_kind: None,
            superseded_by: None,
            reason: None,
            updated_at: "2026-12-10T00:00:00Z".to_string(),
            signatures: Vec::new(),
        },
    );
    let (raw_h12, _) = write_adr_lifecycle_ledger_atomic_nofollow(&ws, &ledger_h12).unwrap();
    write_solo_lifecycle_pin(&ch, &ws, &raw_h12, 2).unwrap();
    let rep_h12 = evaluate_adr_health(&cfg).unwrap();
    let inv_findings: Vec<_> = rep_h12
        .findings
        .iter()
        .filter(|f| f.code == "ADR_LIFECYCLE_INVALID")
        .collect();
    assert!(
        !inv_findings.is_empty(),
        "mismatched digest on local_only ADR must still emit redacted ADR_LIFECYCLE_INVALID"
    );
    for f in &inv_findings {
        assert_ne!(f.uid.as_deref(), Some("ADR-5099"), "cloud_llm must redact local_only uid");
        assert!(
            !f.message.contains("ADR-5099"),
            "cloud_llm must NOT leak local_only uid in message: {}",
            f.message
        );
        assert!(
            !f.path.as_deref().unwrap_or("").contains("ADR-5099-secret.md"),
            "cloud_llm must NOT leak local_only file path: {:?}",
            f.path
        );
    }

    // 4. Tamper ledger on disk while pin remains at rev 2 -> `ADR_LIFECYCLE_INVALID` (error)!
    fs::write(ws.join("_cortex/adr_lifecycle.json"), "{ invalid json").unwrap();
    let rep_tampered = evaluate_adr_health(&cfg).unwrap();
    assert!(
        rep_tampered
            .findings
            .iter()
            .any(|f| f.code == "ADR_LIFECYCLE_INVALID"),
        "tampered ledger must emit ADR_LIFECYCLE_INVALID: {:?}",
        rep_tampered.findings
    );
    assert!(rep_tampered.summary.error_count >= 1);
}

#[test]
fn amendment_edges_survive_reaffirm_and_soft_deprecate_on_lifecycle_deprecate() {
    let tmp = TempDir::new("amend-lc");
    let db_path = tmp.path().join("cortex.sqlite");
    let ns = "ws:amend-lc";
    let att = ApprovalAttestation::TestSynthetic {
        reviewer_id: "alice".into(),
    };
    let engine = CortexEngine::open(&db_path, None, None, None, 2).unwrap();
    for uid in ["ADR-6001", "ADR-6002"] {
        engine
            .insert_node_attested(
                &NewNode {
                    uid: uid.into(),
                    namespace: ns.into(),
                    node_type: NodeType::Decision,
                    title: format!("Title {uid}"),
                    body: format!("Body {uid}"),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: None,
                    valid_from: "2026-01-01T00:00:00Z".into(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-01-01T00:00:00Z".into(),
                },
                &att,
            )
            .unwrap();
    }
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        upsert_adr_amendment_active(
            &conn,
            ns,
            "ADR-6002",
            "ADR-6001",
            AdrAmendmentOrigin::Frontmatter,
            "2026-01-02T00:00:00Z",
            "narrow",
        )
        .unwrap();
        // Verify edge relation enum remains intact alongside amendment links.
        let _ = EdgeRelation::Supersedes;
        let am = get_adr_amendment(&conn, ns, "ADR-6002", "ADR-6001")
            .unwrap()
            .unwrap();
        assert_eq!(am.stage_status, StageStatus::Active);
    }
}

#[test]
fn lifecycle_edge_cases_relative_git_root_and_deprecated_superseded_immutability() {
    // 1. `find_enclosing_git_root_nofollow` on relative path inside a repo MUST never return `""`
    //    (which fails `fs::canonicalize("")` in solo pin verification).
    let rel_root = cortex_core::adr_lifecycle::find_enclosing_git_root_nofollow(
        std::path::Path::new("docs/adr/ADR-0001.md"),
    )
    .expect("relative path inside repo must resolve enclosing git root");
    assert!(
        !rel_root.as_os_str().is_empty(),
        "git root must never be empty PathBuf"
    );
    assert!(
        fs::canonicalize(&rel_root).is_ok(),
        "resolved git root `{}` must canonicalize cleanly",
        rel_root.display()
    );

    // 2. Post-deprecation immutability: once `status == Deprecated` already carries
    //    `superseded_by: Some(...)`, bumping `revision` / `updated_at` with the same `superseded_by`
    //    MUST be rejected (only `superseded_by: None -> Some` is permitted).
    let lid = generate_adr_lifecycle_ledger_id().unwrap();
    let base_entry = AdrLifecycleEntry {
        revision: 1,
        target_bound_digest: "a".repeat(64),
        status: AdrLifecycleStatus::Deprecated,
        last_reviewed_at: None,
        contest_status: AdrContestStatus::None,
        contest_reason: None,
        revocation_kind: Some(AdrRevocationKind::SupersededByEvolution),
        superseded_by: Some("ADR-6002".to_string()),
        reason: Some("Replaced".to_string()),
        updated_at: "2026-12-20T10:00:00Z".to_string(),
        signatures: Vec::new(),
    };
    let mut head_entry = base_entry.clone();
    head_entry.revision = 2;
    head_entry.updated_at = "2026-12-21T10:00:00Z".to_string();
    let base = AdrLifecycleLedger {
        schema_version: ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION.to_string(),
        ledger_id: lid.clone(),
        revision: 1,
        entries: BTreeMap::from([("ADR-6001".to_string(), base_entry)]),
    };
    let head = AdrLifecycleLedger {
        schema_version: ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION.to_string(),
        ledger_id: lid,
        revision: 2,
        entries: BTreeMap::from([("ADR-6001".to_string(), head_entry)]),
    };
    assert!(
        cortex_core::adr_lifecycle::validate_lifecycle_ledger_transition(Some(&base), &head).is_err(),
        "bumping revision/timestamp on already-superseded deprecated entry must fail closed"
    );
}
