//! ADR-0003 Phase 1 (P0) Governance Enforcement & Live Context-Scoped Activation Regression Suite.
//!
//! Hermetic, deterministic tests covering every `cortex-core` invariant of `ADR-0003`:
//! 1. `PersonalProfile` strict normative/pedagogical separation (`deny_unknown_fields`, symlink chain,
//!    `O_NOFOLLOW`, `load_for_cortex_home_nofollow`, immutable normative merge).
//! 2. `policy.lock.json` `schema_version = "1.1"` sealing (`constitution`, `rules`, `maintainers`,
//!    `packs`), symlink rejection, drift/tamper detection, legacy `1.0` rejection & upgrade verification,
//!    and 9/9 `PolicyControls` enforcement helpers.
//! 3. Frontmatter `path_globs` preservation in `md_sync`, conditional `AdrSignedMetadata` signing
//!    compatibility (`ADR-0001`/`ADR-0002`), scoped recall (`1.25x` boost / exclusion), and ancestor
//!    `policy.lock.json` quorum floor enforcement in `md_sync`.
//! 4. Hardened `.cortex-pack` router (`MAX_ACTIVE_PACKS = 2`, per-file score capping, non-evictable
//!    Slot 1 `STRICT` guardian pack, `dropped_packs`/`dropped_pack_ids`) and workspace-namespace +
//!    egress-scoped SCIP 1-hop enrichment in `enrich_steelman_with_packs_scoped`.
//! 5. Relay sync locked `PolicyControls` quorum floor enforcement (`apply_relay_event_to_engine_at_with_policy`).

use cortex_core::db::get_node_by_uid;
use cortex_core::maintainers::trusted_ssh_keygen_command;
use cortex_core::md_sync::compute_adr_body_blake3;
use cortex_core::relay_sync::sign_relay_event_ssh_keygen;
use cortex_core::scip_ingest::query_one_hop_neighbors_for_files_scoped;
use cortex_core::yaml_lite::yaml_quote_string;
use cortex_core::{
    ActiveGrowthEntry, AdrSignedMetadata, Constitution, CortexEngine,
    CortexPack, EpistemicStatus, GuardianWatchEntry, IdentityProfile, MAX_ACTIVE_PACKS,
    MAX_FILE_GLOB_SCORE_PER_PACK, MAX_FILE_TAG_SCORE_PER_PACK, MAX_PERSONAL_PROFILE_BYTES,
    MaintainersRegistry, MasteryEntry, NewNode, NodeType, PATH_GLOB_MATCH_BOOST,
    POLICY_LOCK_FILENAME, POLICY_LOCK_LEGACY_SCHEMA_VERSION, POLICY_LOCK_SCHEMA_VERSION, PackRule,
    PersonalExpertiseOverlay, PersonalProfile, PolicyControls, PolicyTemplateKind, RecallRequest,
    RelayApplyOutcome, Reversibility, SCIP_ROLE_DEFINITION, ScipExplicitRelationship,
    ScipParsedDocument, ScipParsedIndex, ScipParsedOccurrence, ScipParsedSymbol, Sensitivity,
    StageStatus, SteelmanRequest, adr_frontmatter_bound_digest, adr_frontmatter_signing_digest,
    apply_relay_event_to_engine_at_with_policy, build_constitution_from_template,
    build_redacted_tombstone_event, check_egress_allowed, check_required_axioms,
    check_rule_severities, compute_policy_lock, effective_quorum_floor, enrich_steelman_with_packs,
    enrich_steelman_with_packs_scoped, evaluate_chess_critic_for_namespace,
    export_shareable_event_from_node, extract_path_globs_from_text,
    merge_personal_profile_into_constitution, parse_markdown_adr, route_packs_for_context,
    route_packs_for_context_with_dropped, sign_adr_ssh_keygen, sync_markdown_file_readonly,
    verify_adr_signature, verify_legacy_v1_policy_lock_for_upgrade, verify_policy_lock_nofollow,
    verify_policy_lock_str_canonical, write_policy_lock_nofollow,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let pid = std::process::id();
        let base = std::env::temp_dir()
            .canonicalize()
            .unwrap_or_else(|_| std::env::temp_dir());
        let path = base.join(format!("cortex_adr0003_p0_{prefix}_{pid}_{ts}_{n}"));
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn gen_ephemeral_ed25519(dir: &Path, name: &str) -> (PathBuf, String) {
    let priv_path = dir.join(name);
    let comment = format!("{name}@cortex.test");
    let status = trusted_ssh_keygen_command()
        .expect("resolve trusted ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", &comment, "-f"])
        .arg(&priv_path)
        .status()
        .expect("spawn ssh-keygen");
    assert!(status.success(), "ssh-keygen failed for {name}");
    let pub_raw = fs::read_to_string(priv_path.with_extension("pub")).expect("read .pub");
    (priv_path, pub_raw.trim().to_string())
}

fn build_pack(
    pack_id: &str,
    priority: u32,
    path_globs: &[&str],
    domain_tags: &[&str],
    guardian_domains: &[&str],
    symbol_keywords: &[&str],
    blind_spots: &[&str],
) -> CortexPack {
    CortexPack {
        schema_version: "3.3.0".to_string(),
        pack_id: pack_id.to_string(),
        version: "1.0.0".to_string(),
        title: format!("Pack {pack_id}"),
        description: format!("Regression test cartridge {pack_id}"),
        priority,
        domain_tags: domain_tags.iter().map(|s| (*s).to_string()).collect(),
        guardian_domains: guardian_domains.iter().map(|s| (*s).to_string()).collect(),
        path_globs: path_globs.iter().map(|s| (*s).to_string()).collect(),
        symbol_keywords: symbol_keywords.iter().map(|s| (*s).to_string()).collect(),
        axiom_refs: Vec::new(),
        blind_spots: blind_spots.iter().map(|s| (*s).to_string()).collect(),
        hop_templates: Vec::new(),
        critic_rules: vec![PackRule {
            id: format!("{pack_id}-rule-1"),
            title: format!("Check {pack_id}"),
            severity: "high".to_string(),
            match_path_globs: path_globs.iter().map(|s| (*s).to_string()).collect(),
            match_keywords: Vec::new(),
            match_symbols: symbol_keywords.iter().map(|s| (*s).to_string()).collect(),
            hop_1_trigger: format!("Change touches {pack_id} boundary"),
            hop_2_propagation: "Boundary invariant propagates across caller graph".to_string(),
            hop_3_blast_radius: "Production regression in protected subsystem".to_string(),
            falsifiable_if: "Invariant holds under automated integration test".to_string(),
            confidence: 0.90,
            axiom_refs: vec!["AX-001".to_string()],
        }],
        routing_guards: None,
        blake3: None,
    }
}

struct SignedAdrDraft<'a> {
    uid: &'a str,
    title: &'a str,
    reversibility: &'a str,
    extra_fm: &'a str,
    body: &'a str,
}

fn write_signed_adr_file(
    path: &Path,
    draft: &SignedAdrDraft<'_>,
    priv_key: &Path,
    signer_id: &str,
) {
    let pre_raw = format!(
        "---\nuid: {uid_q}\ntitle: {title_q}\nreversibility: {rev_q}\nepistemic_status: \"HUMAN_VERIFIED\"\n{extra_fm}---\n\n{body}",
        uid_q = yaml_quote_string(draft.uid),
        title_q = yaml_quote_string(draft.title),
        rev_q = yaml_quote_string(draft.reversibility),
        extra_fm = draft.extra_fm,
        body = draft.body,
    );
    let parsed = parse_markdown_adr(&pre_raw).expect("parse pre-signed ADR");
    let stamp = compute_adr_body_blake3(&pre_raw);
    let bound = adr_frontmatter_signing_digest(&parsed.frontmatter, &stamp);
    let sig = sign_adr_ssh_keygen(priv_key, draft.uid, &bound).expect("sign ADR via ssh-keygen");
    let full_raw = format!(
        "---\nuid: {uid_q}\ntitle: {title_q}\nreversibility: {rev_q}\nepistemic_status: \"HUMAN_VERIFIED\"\n{extra_fm}stamped_blake3: {stamp_q}\ncortex_signer: {signer_q}\ncortex_sig: {sig_q}\n---\n\n{body}",
        uid_q = yaml_quote_string(draft.uid),
        title_q = yaml_quote_string(draft.title),
        rev_q = yaml_quote_string(draft.reversibility),
        extra_fm = draft.extra_fm,
        stamp_q = yaml_quote_string(&stamp),
        signer_q = yaml_quote_string(signer_id),
        sig_q = yaml_quote_string(&sig),
        body = draft.body,
    );
    fs::write(path, full_raw).expect("write signed ADR markdown");
}

// ============================================================================
// 1. PersonalProfile strict separation (`policy_ratchet.rs`)
// ============================================================================

#[test]
fn p0_personal_profile_rejects_normative_and_unknown_fields_fail_closed() {
    let tmp = TempDirGuard::new("profile_deny");

    let rejected_cases = [
        (
            "expertise_map.guardian_watch",
            "version: \"3.3\"\nexpertise_map:\n  guardian_watch:\n    - domain: \"Auth\"\n      sensitivity: \"LOW\"\n",
        ),
        (
            "top-level guardian_watch",
            "version: \"3.3\"\nguardian_watch:\n  - domain: \"Auth\"\n    sensitivity: \"LOW\"\n",
        ),
        (
            "top-level axioms",
            "version: \"3.3\"\naxioms:\n  - id: \"AX-999\"\n    statement: \"Relax checks\"\n    reversibility: \"two_way_door\"\n",
        ),
        ("top-level project_id", "version: \"3.3\"\nproject_id: \"hijacked-tenant\"\n"),
        (
            "unknown top-level field",
            "version: \"3.3\"\negress_mode: \"cloud_llm\"\n",
        ),
        (
            "unknown nested expertise_map field",
            "version: \"3.3\"\nexpertise_map:\n  mastery: []\n  bypass_lock: true\n",
        ),
    ];

    for (label, raw) in rejected_cases {
        let err = PersonalProfile::from_yaml_str(raw)
            .expect_err(&format!("PersonalProfile must reject {label}"));
        assert!(
            err.contains("invalid personal profile.yaml"),
            "unexpected error for {label}: {err}"
        );
    }

    // Oversized profile (> 32 KiB) must fail closed.
    let oversized = format!("version: \"3.3\"\n# {}\n", "a".repeat(MAX_PERSONAL_PROFILE_BYTES + 16));
    let size_err = PersonalProfile::from_yaml_str(&oversized).expect_err("reject oversized profile");
    assert!(size_err.contains("bytes limit"), "unexpected size err: {size_err}");

    // Loading a forbidden profile.yaml from disk via `load_for_cortex_home_nofollow` must return Err
    // (fail-closed), never silently downgrade to Ok(None).
    let home = tmp.path().join("cortex_home");
    fs::create_dir_all(&home).expect("mkdir cortex_home");
    fs::write(
        home.join("profile.yaml"),
        "version: \"3.3\"\nproject_id: \"unauthorized\"\n",
    )
    .expect("write bad profile");
    let io_err = PersonalProfile::load_for_cortex_home_nofollow(&home)
        .expect_err("load_for_cortex_home_nofollow must propagate schema rejection fail-closed");
    assert_eq!(io_err.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn p0_personal_profile_rejects_symlink_file_and_symlink_ancestor_chain() {
    let tmp = TempDirGuard::new("profile_symlink");
    let valid_yaml = "version: \"3.3\"\nidentity:\n  profile: \"Staff Engineer\"\n  primary_language: \"en\"\n  preserve_english_terms: true\n";

    // Absent profile in clean non-symlink dir -> Ok(None).
    let clean_home = tmp.path().join("clean_home");
    fs::create_dir_all(&clean_home).expect("mkdir clean_home");
    assert!(
        PersonalProfile::load_for_cortex_home_nofollow(&clean_home)
            .expect("missing profile returns Ok(None)")
            .is_none()
    );

    // 1. Symlinked leaf `profile.yaml`.
    let real_target = tmp.path().join("real_profile.yaml");
    fs::write(&real_target, valid_yaml).expect("write real profile");
    let leaf_home = tmp.path().join("leaf_symlink_home");
    fs::create_dir_all(&leaf_home).expect("mkdir leaf_home");
    symlink(&real_target, leaf_home.join("profile.yaml")).expect("symlink profile.yaml");
    let leaf_err = PersonalProfile::load_for_cortex_home_nofollow(&leaf_home)
        .expect_err("must reject symlinked profile.yaml");
    assert_eq!(leaf_err.kind(), io::ErrorKind::PermissionDenied);

    // 2. Symlinked parent directory (`<cortex_home>` itself is a symlink).
    let real_home = tmp.path().join("real_home");
    fs::create_dir_all(&real_home).expect("mkdir real_home");
    fs::write(real_home.join("profile.yaml"), valid_yaml).expect("write real_home profile");
    let linked_home = tmp.path().join("linked_home");
    symlink(&real_home, &linked_home).expect("symlink cortex_home");
    let parent_err = PersonalProfile::load_for_cortex_home_nofollow(&linked_home)
        .expect_err("must reject symlinked cortex_home parent dir");
    assert_eq!(parent_err.kind(), io::ErrorKind::PermissionDenied);

    // 3. Symlinked grandparent directory (`<grandparent>/nested/profile.yaml`).
    let real_gp = tmp.path().join("real_gp");
    fs::create_dir_all(real_gp.join("nested")).expect("mkdir real_gp/nested");
    fs::write(real_gp.join("nested/profile.yaml"), valid_yaml).expect("write nested profile");
    let linked_gp = tmp.path().join("linked_gp");
    symlink(&real_gp, &linked_gp).expect("symlink grandparent");
    let gp_err = PersonalProfile::load_for_cortex_home_nofollow(&linked_gp.join("nested"))
        .expect_err("must reject symlinked grandparent dir");
    assert_eq!(gp_err.kind(), io::ErrorKind::PermissionDenied);
}

#[test]
fn p0_personal_profile_loads_for_cortex_home_and_merges_without_touching_normative_fields() {
    let tmp = TempDirGuard::new("profile_merge");
    let cortex_home = tmp.path().join("dev_cortex_home");
    fs::create_dir_all(&cortex_home).expect("mkdir dev_cortex_home");

    let profile_yaml = "\
version: \"9.9-personal\"
identity:
  profile: \"Frontend Specialist Learning Rust\"
  primary_language: \"tr\"
  preserve_english_terms: false
expertise_map:
  mastery:
    - domain: \"React & TypeScript State Machines\"
      level: \"PRINCIPAL\"
  active_growth:
    - domain: \"Rust Async Runtime & SQLite WAL Internals\"
      target_level: \"STAFF\"
";
    fs::write(cortex_home.join("profile.yaml"), profile_yaml).expect("write profile.yaml");

    let loaded = PersonalProfile::load_for_cortex_home_nofollow(&cortex_home)
        .expect("load valid profile.yaml")
        .expect("Some(PersonalProfile)");
    assert_eq!(loaded.version, "9.9-personal");

    let mut repo_const = build_constitution_from_template(PolicyTemplateKind::Strict, Some("acme-core"));
    repo_const.version = "3.3".to_string();
    let expected_guardian = repo_const.expertise_map.guardian_watch.clone();
    let expected_axioms = repo_const.axioms.clone();
    let expected_project_id = repo_const.project_id.clone();
    let expected_version = repo_const.version.clone();

    let merged = merge_personal_profile_into_constitution(&repo_const, &loaded);
    assert_eq!(
        merged.identity,
        IdentityProfile {
            profile: "Frontend Specialist Learning Rust".to_string(),
            primary_language: "tr".to_string(),
            preserve_english_terms: false,
        }
    );
    assert_eq!(
        merged.expertise_map.mastery,
        vec![MasteryEntry {
            domain: "React & TypeScript State Machines".to_string(),
            level: "PRINCIPAL".to_string(),
        }]
    );
    assert_eq!(
        merged.expertise_map.active_growth,
        vec![ActiveGrowthEntry {
            domain: "Rust Async Runtime & SQLite WAL Internals".to_string(),
            target_level: "STAFF".to_string(),
        }]
    );
    // Normative governance fields MUST remain 100% untouched.
    assert_eq!(merged.expertise_map.guardian_watch, expected_guardian);
    assert_eq!(merged.axioms, expected_axioms);
    assert_eq!(merged.project_id, expected_project_id);
    assert_eq!(merged.version, expected_version);

    // Partial personal profile leaves omitted personal fields at repo defaults while keeping normative fields intact.
    let partial = PersonalProfile {
        version: "4.0".to_string(),
        identity: None,
        expertise_map: Some(PersonalExpertiseOverlay {
            mastery: Vec::new(),
            active_growth: vec![ActiveGrowthEntry {
                domain: "Formal Verification".to_string(),
                target_level: "SENIOR".to_string(),
            }],
        }),
    };
    let merged_partial = merge_personal_profile_into_constitution(&repo_const, &partial);
    assert_eq!(merged_partial.identity, repo_const.identity);
    assert_eq!(merged_partial.expertise_map.mastery, repo_const.expertise_map.mastery);
    assert_eq!(merged_partial.expertise_map.active_growth.len(), 1);
    assert_eq!(merged_partial.expertise_map.active_growth[0].domain, "Formal Verification");
    assert_eq!(merged_partial.expertise_map.guardian_watch, expected_guardian);
    assert_eq!(merged_partial.axioms, expected_axioms);
    assert_eq!(merged_partial.project_id, expected_project_id);
    assert_eq!(merged_partial.version, expected_version);
}

// ============================================================================
// 2. `policy.lock.json` v1.1 sealing & 9/9 control helpers (`policy_ratchet.rs`)
// ============================================================================

#[test]
fn p0_policy_lock_v1_1_seals_all_four_artifacts_and_rejects_symlinks() {
    let tmp = TempDirGuard::new("policy_lock_v11");
    let ws = tmp.path().join("workspace");
    fs::create_dir_all(ws.join("_genesis")).expect("mkdir _genesis");
    fs::create_dir_all(ws.join(".cortex/rules/nested")).expect("mkdir .cortex/rules/nested");
    fs::create_dir_all(ws.join(".cortex-pack")).expect("mkdir .cortex-pack");

    let const_bytes = Constitution::default_profile().to_yaml_string();
    let maint_bytes = "[[maintainers]]\nid = \"alice\"\npubkey = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA\"\n";
    let rule_root_bytes = "id: no-raw-sql-concat\nlanguage: TypeScript\nseverity: error\nrule:\n  pattern: $A\n";
    let rule_nested_bytes = "id: require-session-tenant-id\nlanguage: Rust\nseverity: error\nrule:\n  pattern: $B\n";
    let pack_bytes = "{\"pack_id\":\"security-stride\",\"title\":\"Security STRIDE\"}\n";

    fs::write(ws.join("_genesis/constitution.yaml"), &const_bytes).expect("write constitution");
    fs::write(ws.join("_genesis/maintainers.toml"), maint_bytes).expect("write maintainers");
    fs::write(ws.join(".cortex/rules/no-raw-sql.yml"), rule_root_bytes).expect("write root rule");
    fs::write(ws.join(".cortex/rules/nested/tenant.yaml"), rule_nested_bytes).expect("write nested rule");
    fs::write(ws.join(".cortex-pack/security-stride.pack"), pack_bytes).expect("write pack");

    let controls = PolicyControls::from_template(PolicyTemplateKind::Strict);
    let hierarchy = vec!["org-policy.yaml".to_string(), "workspace".to_string()];
    let lock = compute_policy_lock(&ws, &controls, &hierarchy).expect("compute v1.3 lock");

    assert_eq!(lock.schema_version, POLICY_LOCK_SCHEMA_VERSION);
    assert_eq!(lock.schema_version, "1.3");
    assert_eq!(
        lock.constitution_blake3.as_deref(),
        Some(blake3::hash(const_bytes.as_bytes()).to_hex().as_str())
    );
    assert_eq!(
        lock.maintainers_blake3.as_deref(),
        Some(blake3::hash(maint_bytes.as_bytes()).to_hex().as_str())
    );
    assert_eq!(
        lock.rules_blake3.get("no-raw-sql.yml").map(String::as_str),
        Some(blake3::hash(rule_root_bytes.as_bytes()).to_hex().as_str())
    );
    assert_eq!(
        lock.rules_blake3.get("nested/tenant.yaml").map(String::as_str),
        Some(blake3::hash(rule_nested_bytes.as_bytes()).to_hex().as_str())
    );
    assert_eq!(
        lock.packs_blake3.get("security-stride.pack").map(String::as_str),
        Some(blake3::hash(pack_bytes.as_bytes()).to_hex().as_str())
    );

    write_policy_lock_nofollow(&ws, &lock).expect("write policy.lock.json");
    let verified = verify_policy_lock_nofollow(&ws)
        .expect("verify intact lock")
        .expect("Some(PolicyLockfile)");
    assert_eq!(verified, lock);

    // Symlinked `_genesis` directory must fail closed in `compute_policy_lock`.
    let ws_sym_gen = tmp.path().join("ws_sym_gen");
    let ext_gen = tmp.path().join("ext_gen");
    fs::create_dir_all(&ws_sym_gen).expect("mkdir ws_sym_gen");
    fs::create_dir_all(&ext_gen).expect("mkdir ext_gen");
    symlink(&ext_gen, ws_sym_gen.join("_genesis")).expect("symlink _genesis");
    let err_gen = compute_policy_lock(&ws_sym_gen, &controls, &hierarchy)
        .expect_err("must reject symlinked _genesis");
    assert!(err_gen.contains("_genesis") && err_gen.contains("POLICY_TAMPER_DETECTED"), "{err_gen}");

    // Symlinked `.cortex-pack` directory must fail closed in `compute_policy_lock`.
    let ws_sym_pack_dir = tmp.path().join("ws_sym_pack_dir");
    let ext_pack_dir = tmp.path().join("ext_pack_dir");
    fs::create_dir_all(&ws_sym_pack_dir).expect("mkdir ws_sym_pack_dir");
    fs::create_dir_all(&ext_pack_dir).expect("mkdir ext_pack_dir");
    symlink(&ext_pack_dir, ws_sym_pack_dir.join(".cortex-pack")).expect("symlink .cortex-pack");
    let err_pack_dir = compute_policy_lock(&ws_sym_pack_dir, &controls, &hierarchy)
        .expect_err("must reject symlinked .cortex-pack");
    assert!(
        err_pack_dir.contains(".cortex-pack") && err_pack_dir.contains("POLICY_TAMPER_DETECTED"),
        "{err_pack_dir}"
    );

    // Symlinked `.cortex-pack/evil.pack` file must fail closed.
    let ws_sym_pack_file = tmp.path().join("ws_sym_pack_file");
    fs::create_dir_all(ws_sym_pack_file.join(".cortex-pack")).expect("mkdir .cortex-pack");
    let ext_pack = tmp.path().join("external.pack");
    fs::write(&ext_pack, pack_bytes).expect("write external.pack");
    symlink(&ext_pack, ws_sym_pack_file.join(".cortex-pack/evil.pack")).expect("symlink .pack");
    let err_pack_file = compute_policy_lock(&ws_sym_pack_file, &controls, &hierarchy)
        .expect_err("must reject symlinked .pack file");
    assert!(err_pack_file.contains("POLICY_TAMPER_DETECTED"), "{err_pack_file}");

    // Symlinked workspace root must fail closed.
    let ws_link = tmp.path().join("ws_root_link");
    symlink(&ws, &ws_link).expect("symlink workspace root");
    let err_ws = compute_policy_lock(&ws_link, &controls, &hierarchy)
        .expect_err("must reject symlinked workspace root");
    assert!(err_ws.contains("POLICY_TAMPER_DETECTED"), "{err_ws}");
}

#[test]
fn p0_policy_lock_verify_catches_maintainers_and_packs_drift_plus_all_tamper_vectors() {
    let tmp = TempDirGuard::new("policy_lock_drift");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("_genesis")).expect("mkdir _genesis");
    fs::create_dir_all(ws.join(".cortex/rules")).expect("mkdir rules");
    fs::create_dir_all(ws.join(".cortex-pack")).expect("mkdir packs");

    let orig_const = Constitution::default_profile().to_yaml_string();
    let orig_maint = "[[maintainers]]\nid = \"alice\"\npubkey = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA\"\n";
    let orig_rule = "id: no-raw-sql-concat\nlanguage: Rust\nseverity: error\n";
    let orig_pack = "{\"pack_id\":\"security-stride\",\"priority\":90}\n";

    fs::write(ws.join("_genesis/constitution.yaml"), &orig_const).expect("write const");
    fs::write(ws.join("_genesis/maintainers.toml"), orig_maint).expect("write maint");
    fs::write(ws.join(".cortex/rules/sql.yml"), orig_rule).expect("write rule");
    fs::write(ws.join(".cortex-pack/security.pack"), orig_pack).expect("write pack");

    let controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    let lock = compute_policy_lock(&ws, &controls, &[]).expect("compute lock");
    write_policy_lock_nofollow(&ws, &lock).expect("write lock");
    assert!(verify_policy_lock_nofollow(&ws).expect("intact").is_some());

    // 1. Tamper `_genesis/maintainers.toml` (modify content).
    fs::write(
        ws.join("_genesis/maintainers.toml"),
        format!("{orig_maint}[[maintainers]]\nid = \"mallory\"\npubkey = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB\"\n"),
    )
    .expect("tamper maintainers");
    let err_maint = verify_policy_lock_nofollow(&ws).expect_err("must catch maintainers tamper");
    assert!(
        err_maint.contains("POLICY_TAMPER_DETECTED") && err_maint.contains("_genesis/maintainers.toml"),
        "{err_maint}"
    );
    // Deleting `_genesis/maintainers.toml` must also be caught.
    fs::remove_file(ws.join("_genesis/maintainers.toml")).expect("rm maintainers");
    let err_maint_del = verify_policy_lock_nofollow(&ws).expect_err("must catch maintainers deletion");
    assert!(err_maint_del.contains("_genesis/maintainers.toml"), "{err_maint_del}");
    fs::write(ws.join("_genesis/maintainers.toml"), orig_maint).expect("restore maintainers");
    assert!(verify_policy_lock_nofollow(&ws).expect("restored").is_some());

    // 2. Tamper `.cortex-pack/security.pack` (modify content).
    fs::write(
        ws.join(".cortex-pack/security.pack"),
        "{\"pack_id\":\"security-stride\",\"priority\":1}\n",
    )
    .expect("tamper pack");
    let err_pack = verify_policy_lock_nofollow(&ws).expect_err("must catch pack tamper");
    assert!(
        err_pack.contains("POLICY_TAMPER_DETECTED") && err_pack.contains(".cortex-pack"),
        "{err_pack}"
    );
    fs::write(ws.join(".cortex-pack/security.pack"), orig_pack).expect("restore pack");

    // 3. Inject unsealed rogue `.cortex-pack/rogue.pack`.
    fs::write(ws.join(".cortex-pack/rogue.pack"), "{\"pack_id\":\"rogue\"}\n").expect("write rogue");
    let err_rogue = verify_policy_lock_nofollow(&ws).expect_err("must catch rogue pack injection");
    assert!(err_rogue.contains(".cortex-pack"), "{err_rogue}");
    fs::remove_file(ws.join(".cortex-pack/rogue.pack")).expect("rm rogue");
    assert!(verify_policy_lock_nofollow(&ws).expect("clean again").is_some());

    // 4. Tamper `_genesis/constitution.yaml` and `.cortex/rules/sql.yml`.
    fs::write(ws.join("_genesis/constitution.yaml"), format!("{orig_const}\n# drifted\n"))
        .expect("drift const");
    assert!(
        verify_policy_lock_nofollow(&ws)
            .expect_err("catch constitution drift")
            .contains("_genesis/constitution.yaml")
    );
    fs::write(ws.join("_genesis/constitution.yaml"), &orig_const).expect("restore const");

    fs::write(ws.join(".cortex/rules/sql.yml"), "id: no-raw-sql-concat\nseverity: warn\n")
        .expect("drift rule");
    assert!(
        verify_policy_lock_nofollow(&ws)
            .expect_err("catch rules drift")
            .contains(".cortex/rules")
    );
    fs::write(ws.join(".cortex/rules/sql.yml"), orig_rule).expect("restore rule");

    // 5. Tamper `policy.lock.json` `effective_controls` without updating `lock_blake3`.
    let mut tampered_lock = lock.clone();
    tampered_lock.effective_controls.quorum_one_way_door = 1;
    let tampered_raw = serde_json::to_string_pretty(&tampered_lock).expect("serialize tampered");
    let canon_err = verify_policy_lock_str_canonical(&tampered_raw)
        .expect_err("verify_policy_lock_str_canonical must reject BLAKE3 mismatch");
    assert!(canon_err.contains("BLAKE3 mismatch"), "{canon_err}");
}

#[derive(Serialize)]
struct LegacyCanonicalV1<'a> {
    schema_version: &'a str,
    effective_controls: &'a PolicyControls,
    hierarchy: &'a [String],
    constitution_blake3: &'a Option<String>,
    rules_blake3: &'a BTreeMap<String, String>,
}

fn build_legacy_v1_lock_json(
    controls: &PolicyControls,
    hierarchy: &[String],
    constitution_blake3: Option<String>,
    rules_blake3: BTreeMap<String, String>,
) -> String {
    let payload_bytes = serde_json::to_vec(&LegacyCanonicalV1 {
        schema_version: POLICY_LOCK_LEGACY_SCHEMA_VERSION,
        effective_controls: controls,
        hierarchy,
        constitution_blake3: &constitution_blake3,
        rules_blake3: &rules_blake3,
    })
    .expect("serialize v1 canonical payload");
    let lock_blake3 = blake3::hash(&payload_bytes).to_hex().to_string();
    serde_json::json!({
        "schema_version": POLICY_LOCK_LEGACY_SCHEMA_VERSION,
        "effective_controls": controls,
        "hierarchy": hierarchy,
        "constitution_blake3": constitution_blake3,
        "rules_blake3": rules_blake3,
        "lock_blake3": lock_blake3,
    })
    .to_string()
}

#[test]
fn p0_policy_lock_rejects_legacy_v1_0_while_upgrade_helper_validates_v1_0_integrity() {
    let tmp = TempDirGuard::new("policy_lock_v10_upgrade");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("_genesis")).expect("mkdir _genesis");
    fs::create_dir_all(ws.join(".cortex/rules")).expect("mkdir rules");

    let const_raw = Constitution::default_profile().to_yaml_string();
    let rule_raw = "id: no-raw-sql-concat\nlanguage: Rust\nseverity: error\n";
    fs::write(ws.join("_genesis/constitution.yaml"), &const_raw).expect("write const");
    fs::write(ws.join(".cortex/rules/sql.yml"), rule_raw).expect("write rule");

    // Absent lockfile -> Ok(None) for both normal verify and upgrade helper.
    assert!(verify_policy_lock_nofollow(&ws).expect("absent verify").is_none());
    assert!(
        verify_legacy_v1_policy_lock_for_upgrade(&ws)
            .expect("absent upgrade check")
            .is_none()
    );

    let mut controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    controls.external_host_policy = None;
    controls.git_local_write_policy = None;
    let hierarchy = vec!["org-policy.yaml".to_string()];
    let const_hash = Some(blake3::hash(const_raw.as_bytes()).to_hex().to_string());
    let rules_map = BTreeMap::from([(
        "sql.yml".to_string(),
        blake3::hash(rule_raw.as_bytes()).to_hex().to_string(),
    )]);
    let intact_v1 = build_legacy_v1_lock_json(&controls, &hierarchy, const_hash.clone(), rules_map.clone());
    fs::write(ws.join(POLICY_LOCK_FILENAME), &intact_v1).expect("write intact v1.0 lock");

    // Standard `verify_policy_lock_nofollow` and `verify_policy_lock_str_canonical` MUST reject v1.0
    // with clear upgrade remediation guidance.
    let err_runtime = verify_policy_lock_nofollow(&ws).expect_err("reject legacy v1.0 at runtime");
    assert!(
        err_runtime.contains("legacy schema_version")
            && (err_runtime.contains("cortex upgrade") || err_runtime.contains("cortex init --write-policy-lock")),
        "missing upgrade remediation in: {err_runtime}"
    );
    let err_canon = verify_policy_lock_str_canonical(&intact_v1).expect_err("reject v1.0 canonical");
    assert!(err_canon.contains("legacy schema_version"), "{err_canon}");

    // `verify_legacy_v1_policy_lock_for_upgrade` accepts intact v1.0 lockfile.
    let v1_parsed = verify_legacy_v1_policy_lock_for_upgrade(&ws)
        .expect("accept intact v1.0 for upgrade")
        .expect("Some(v1 lock)");
    assert_eq!(v1_parsed.schema_version, "1.0");
    assert_eq!(v1_parsed.effective_controls, controls);

    // Tampered v1.0 `effective_controls` (BLAKE3 mismatch) MUST be rejected.
    let mut tampered_val: serde_json::Value = serde_json::from_str(&intact_v1).expect("parse v1");
    tampered_val["effective_controls"]["allow_inline_suppressions"] = serde_json::Value::Bool(true);
    fs::write(ws.join(POLICY_LOCK_FILENAME), tampered_val.to_string()).expect("write tampered v1");
    let err_tampered_v1 = verify_legacy_v1_policy_lock_for_upgrade(&ws)
        .expect_err("reject tampered v1.0 lock_blake3");
    assert!(
        err_tampered_v1.contains("POLICY_TAMPER_DETECTED") && err_tampered_v1.contains("BLAKE3 mismatch"),
        "{err_tampered_v1}"
    );

    // Restore intact v1.0, then drift `_genesis/constitution.yaml` -> MUST be rejected.
    fs::write(ws.join(POLICY_LOCK_FILENAME), &intact_v1).expect("restore intact v1");
    fs::write(ws.join("_genesis/constitution.yaml"), format!("{const_raw}\n# tamper\n"))
        .expect("drift const");
    let err_const_drift = verify_legacy_v1_policy_lock_for_upgrade(&ws)
        .expect_err("reject drifted constitution against v1.0");
    assert!(err_const_drift.contains("_genesis/constitution.yaml"), "{err_const_drift}");
    fs::write(ws.join("_genesis/constitution.yaml"), &const_raw).expect("restore const");

    // Drift `.cortex/rules/sql.yml` against v1.0 -> MUST be rejected.
    fs::write(ws.join(".cortex/rules/sql.yml"), "id: tampered\n").expect("drift rule");
    let err_rule_drift = verify_legacy_v1_policy_lock_for_upgrade(&ws)
        .expect_err("reject drifted rules against v1.0");
    assert!(err_rule_drift.contains(".cortex/rules"), "{err_rule_drift}");
    fs::write(ws.join(".cortex/rules/sql.yml"), rule_raw).expect("restore rule");

    // Once upgraded to intact v1.1, `verify_legacy_v1_policy_lock_for_upgrade` returns Ok(None),
    // yet STILL catches a tampered v1.1 lockfile fail-closed.
    let v11 = compute_policy_lock(&ws, &controls, &hierarchy).expect("compute v1.1");
    write_policy_lock_nofollow(&ws, &v11).expect("write v1.1");
    assert!(
        verify_legacy_v1_policy_lock_for_upgrade(&ws)
            .expect("intact v1.1 returns Ok(None)")
            .is_none()
    );
    fs::write(ws.join(".cortex/rules/sql.yml"), "id: tampered-v11\n").expect("tamper v1.1 rule");
    assert!(
        verify_legacy_v1_policy_lock_for_upgrade(&ws)
            .expect_err("upgrade helper must never mask tampered v1.1 lock")
            .contains("POLICY_TAMPER_DETECTED")
    );
}

#[test]
fn p0_policy_controls_enforcement_helpers_behave_fail_closed() {
    // 1. `check_egress_allowed`
    let strict = PolicyControls::from_template(PolicyTemplateKind::Strict);
    assert!(check_egress_allowed(&strict, "strictly_local").is_ok());
    let cloud_err = check_egress_allowed(&strict, "cloud_llm").expect_err("strict blocks cloud_llm");
    assert!(cloud_err.contains("POLICY_EGRESS_DENIED"), "{cloud_err}");
    let unknown_err = check_egress_allowed(&strict, "unknown_mode").expect_err("reject unknown egress");
    assert!(unknown_err.contains("POLICY_EGRESS_DENIED"), "{unknown_err}");

    let balanced = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    assert!(check_egress_allowed(&balanced, "cloud_llm").is_ok());
    assert!(check_egress_allowed(&balanced, "strictly_local").is_ok());
    assert!(check_egress_allowed(&balanced, "").is_err());

    let mut bad_locked = balanced.clone();
    bad_locked.egress_mode = "open_internet".to_string();
    let bad_lock_err = check_egress_allowed(&bad_locked, "strictly_local")
        .expect_err("invalid locked egress fails closed");
    assert!(bad_lock_err.contains("POLICY_TAMPER_DETECTED"), "{bad_lock_err}");

    // 2. `effective_quorum_floor`
    assert_eq!(effective_quorum_floor(&balanced, false), 1);
    assert_eq!(effective_quorum_floor(&balanced, true), 2);
    assert_eq!(effective_quorum_floor(&strict, false), 2);
    assert_eq!(effective_quorum_floor(&strict, true), 2);

    let mut inverted = balanced.clone();
    inverted.quorum_two_way_door = 3;
    inverted.quorum_one_way_door = 2;
    assert_eq!(effective_quorum_floor(&inverted, false), 3);
    assert_eq!(effective_quorum_floor(&inverted, true), 3);

    let mut zeroed = balanced.clone();
    zeroed.quorum_two_way_door = 0;
    zeroed.quorum_one_way_door = 0;
    assert_eq!(effective_quorum_floor(&zeroed, false), 1);
    assert_eq!(effective_quorum_floor(&zeroed, true), 1);

    // 3. `check_required_axioms`
    let default_const = Constitution::default_profile(); // AX-001..AX-003
    assert!(check_required_axioms(&balanced, &default_const).is_empty());
    let missing_strict = check_required_axioms(&strict, &default_const); // requires AX-004
    assert_eq!(missing_strict.len(), 1);
    assert!(
        missing_strict[0].contains("POLICY_AXIOM_MISSING") && missing_strict[0].contains("AX-004"),
        "{missing_strict:?}"
    );

    let strict_const = build_constitution_from_template(PolicyTemplateKind::Strict, None);
    assert!(check_required_axioms(&strict, &strict_const).is_empty());

    // 4. `check_rule_severities`
    // Templates start with empty `rule_severities` (no dead/unprovided rule IDs); populate explicitly
    // to verify locked rule-severity enforcement.
    assert!(balanced.rule_severities.is_empty());
    assert!(strict.rule_severities.is_empty());
    let mut strict_rules = strict.clone();
    strict_rules.rule_severities = BTreeMap::from([
        ("no-raw-sql-concat".to_string(), "block".to_string()),
        ("require-session-tenant-id".to_string(), "block".to_string()),
    ]);
    let mut loaded_ok = BTreeMap::from([
        ("no-raw-sql-concat".to_string(), "error".to_string()),
        ("require-session-tenant-id".to_string(), "block".to_string()),
    ]);
    assert!(check_rule_severities(&strict_rules, &loaded_ok).is_empty());

    // Missing required rule.
    loaded_ok.remove("require-session-tenant-id");
    let miss_v = check_rule_severities(&strict_rules, &loaded_ok);
    assert_eq!(miss_v.len(), 1);
    assert!(
        miss_v[0].contains("POLICY_RULE_MISSING") && miss_v[0].contains("require-session-tenant-id"),
        "{miss_v:?}"
    );

    // Downgraded severity (`block` -> `warn`) + invalid severity on another rule.
    let loaded_bad = BTreeMap::from([
        ("no-raw-sql-concat".to_string(), "warn".to_string()),
        ("require-session-tenant-id".to_string(), "unknown_sev".to_string()),
    ]);
    let bad_v = check_rule_severities(&strict_rules, &loaded_bad);
    assert_eq!(bad_v.len(), 2);
    assert!(bad_v.iter().any(|m| m.contains("POLICY_RULE_DOWNGRADED")));
    assert!(bad_v.iter().any(|m| m.contains("POLICY_RULE_SEVERITY_INVALID")));

    // Invalid severity inside locked controls itself fails closed.
    let mut bad_ctrl = strict.clone();
    bad_ctrl.rule_severities = BTreeMap::from([
        ("r-bad".to_string(), "bogus".to_string()),
        ("r-off".to_string(), "off".to_string()),
    ]);
    bad_ctrl.required_axiom_ids = BTreeSet::new();
    let invalid_locked_v = check_rule_severities(&bad_ctrl, &BTreeMap::new());
    assert_eq!(invalid_locked_v.len(), 1);
    assert!(invalid_locked_v[0].contains("POLICY_RULE_SEVERITY_INVALID"));
}

// ============================================================================
// 3. Frontmatter `path_globs` in `md_sync` + conditional `AdrSignedMetadata`
// ============================================================================

#[test]
fn p0_adr_frontmatter_bound_digest_preserves_v2_stability_and_binds_nonempty_path_globs() {
    let stamp = blake3::hash(b"ADR body bytes\n").to_hex().to_string();

    // Independently compute the canonical v2 digest (without any `path_globs` line) to prove
    // 100% bit-for-bit compatibility with already-sealed ADR-0001 / ADR-0002.
    let mut h = blake3::Hasher::new();
    h.update(b"cortex-adr-frontmatter-v2\n");
    for (k, v) in [
        ("stamped_blake3", stamp.as_str()),
        ("title", "Scoped Access Grants"),
        ("node_type", "DECISION"),
        ("reversibility", "one_way_door"),
        ("sensitivity", "public"),
    ] {
        h.update(k.as_bytes());
        h.update(b"=");
        h.update(v.len().to_string().as_bytes());
        h.update(b":");
        h.update(v.as_bytes());
        h.update(b"\n");
    }
    let expected_v2 = h.finalize().to_hex().to_string();

    let empty_meta = AdrSignedMetadata {
        title: "Scoped Access Grants",
        node_type: "DECISION",
        reversibility: "one_way_door",
        sensitivity: "public",
        path_globs: &[],
        ..Default::default()
    };
    assert_eq!(adr_frontmatter_bound_digest(&stamp, &empty_meta), expected_v2);

    // Whitespace-only entries are ignored so empty-equivalent globs also match v2 verbatim.
    let blank_globs = vec!["   ".to_string(), "".to_string()];
    let blank_meta = AdrSignedMetadata {
        path_globs: &blank_globs,
        ..empty_meta
    };
    assert_eq!(adr_frontmatter_bound_digest(&stamp, &blank_meta), expected_v2);

    // Non-empty `path_globs` MUST alter the digest, and mutating them changes it again.
    let auth_globs = vec!["crates/auth/**".to_string()];
    let pay_globs = vec!["crates/payments/**".to_string()];
    let digest_auth = adr_frontmatter_bound_digest(
        &stamp,
        &AdrSignedMetadata {
            path_globs: &auth_globs,
            ..empty_meta
        },
    );
    let digest_pay = adr_frontmatter_bound_digest(
        &stamp,
        &AdrSignedMetadata {
            path_globs: &pay_globs,
            ..empty_meta
        },
    );
    assert_ne!(digest_auth, expected_v2);
    assert_ne!(digest_pay, digest_auth);

    // End-to-end cryptographic `cortex_sig` invalidation when `path_globs` is mutated.
    let tmp = TempDirGuard::new("adr_sig_globs");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("mkdir .git");
    fs::create_dir_all(repo.join("_genesis")).expect("mkdir _genesis");
    fs::create_dir_all(repo.join("docs/adr")).expect("mkdir docs/adr");

    let (alice_priv, alice_pub) = gen_ephemeral_ed25519(tmp.path(), "alice_ed25519");
    let maint_toml = format!(
        "quorum_two_way_door = 1\nquorum_one_way_door = 1\n[[maintainers]]\nid = \"alice\"\nname = \"Alice\"\nrole = \"lead\"\npubkey = \"{alice_pub}\"\n"
    );
    fs::write(repo.join("_genesis/maintainers.toml"), &maint_toml).expect("write maintainers");
    let reg = MaintainersRegistry::from_toml_str(&maint_toml).expect("parse reg");

    let body = "Always bind auth session tokens to verified tenant claims.\n";
    let intact_md = repo.join("docs/adr/010-auth.md");
    write_signed_adr_file(
        &intact_md,
        &SignedAdrDraft {
            uid: "ADR-010",
            title: "Auth Tenant Binding",
            reversibility: "two_way_door",
            extra_fm: "path_globs: [\"crates/auth/**\"]\n",
            body,
        },
        &alice_priv,
        "alice",
    );

    let engine = CortexEngine::open_in_memory().expect("open engine");
    let now = "2026-11-26T12:00:00Z";
    let ok_res = engine
        .sync_markdown_file(&intact_md, "ws:sigtest", now)
        .expect("sync intact scoped ADR");
    assert_eq!(ok_res.effective_epistemic_status, EpistemicStatus::HumanVerified);
    assert!(!ok_res.downgraded_to_provisional);

    // Mutate ONLY `path_globs` while keeping body, stamp, and signature untouched.
    // Sign ADR-011 with original auth globs first, then swap globs to docs.
    let orig_011_md = repo.join("docs/adr/011-mutated.md");
    write_signed_adr_file(
        &orig_011_md,
        &SignedAdrDraft {
            uid: "ADR-011",
            title: "Auth Tenant Binding",
            reversibility: "two_way_door",
            extra_fm: "path_globs: [\"crates/auth/**\"]\n",
            body,
        },
        &alice_priv,
        "alice",
    );
    let raw_011 = fs::read_to_string(&orig_011_md).expect("read 011");
    let tampered_011 = raw_011.replace("crates/auth/**", "crates/docs/**");
    assert_ne!(tampered_011, raw_011);
    fs::write(&orig_011_md, &tampered_011).expect("write tampered 011");

    let parsed_tampered = parse_markdown_adr(&tampered_011).expect("parse tampered");
    let tampered_stamp = parsed_tampered.frontmatter.stamped_blake3.as_deref().expect("stamp");
    let tampered_sig = parsed_tampered.frontmatter.cortex_sig.as_deref().expect("sig");
    let tampered_bound = adr_frontmatter_signing_digest(&parsed_tampered.frontmatter, tampered_stamp);
    assert!(
        verify_adr_signature(&reg, "ADR-011", &tampered_bound, tampered_sig, Some("alice"), now)
            .is_none(),
        "mutating path_globs MUST invalidate cortex_sig"
    );

    let bad_res = engine
        .sync_markdown_file(&orig_011_md, "ws:sigtest", now)
        .expect("sync mutated ADR");
    assert_eq!(bad_res.effective_epistemic_status, EpistemicStatus::Provisional);
    assert!(bad_res.downgraded_to_provisional);
}

#[test]
fn p0_md_sync_preserves_inline_and_block_path_globs_for_scoped_recall() {
    let tmp = TempDirGuard::new("md_sync_globs_recall");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("mkdir .git");
    fs::create_dir_all(repo.join("_genesis")).expect("mkdir _genesis");
    fs::create_dir_all(repo.join("docs/adr")).expect("mkdir docs/adr");

    let (alice_priv, alice_pub) = gen_ephemeral_ed25519(tmp.path(), "alice_recall");
    fs::write(
        repo.join("_genesis/maintainers.toml"),
        format!(
            "quorum_two_way_door = 1\nquorum_one_way_door = 1\n[[maintainers]]\nid = \"alice\"\nname = \"Alice\"\nrole = \"lead\"\npubkey = \"{alice_pub}\"\n"
        ),
    )
    .expect("write maintainers");

    let shared_body = "Enforce deterministic idempotency ledger checkpoint timeout invariant across all handlers.\n";
    let inline_md = repo.join("docs/adr/020-inline.md");
    write_signed_adr_file(
        &inline_md,
        &SignedAdrDraft {
            uid: "ADR-020-INLINE",
            title: "Payments Idempotency Ledger Checkpoint",
            reversibility: "two_way_door",
            extra_fm: "path_globs: [\"crates/payments/**\", \"proto/billing/*.proto\"]\n",
            body: shared_body,
        },
        &alice_priv,
        "alice",
    );

    let block_md = repo.join("docs/adr/021-block.md");
    write_signed_adr_file(
        &block_md,
        &SignedAdrDraft {
            uid: "ADR-021-BLOCK",
            title: "Auth Idempotency Ledger Checkpoint",
            reversibility: "two_way_door",
            extra_fm: "path_globs:\n  - \"crates/auth/**\"\n  - \"migrations/auth/*.sql\"\n",
            body: shared_body,
        },
        &alice_priv,
        "alice",
    );

    let unscoped_md = repo.join("docs/adr/022-unscoped.md");
    write_signed_adr_file(
        &unscoped_md,
        &SignedAdrDraft {
            uid: "ADR-022-UNSCOPED",
            title: "Global Idempotency Ledger Checkpoint",
            reversibility: "two_way_door",
            extra_fm: "",
            body: shared_body,
        },
        &alice_priv,
        "alice",
    );

    let inline_before = fs::read_to_string(&inline_md).expect("read inline before");
    let block_before = fs::read_to_string(&block_md).expect("read block before");

    let engine = CortexEngine::open_in_memory().expect("open engine");
    let constitution = Constitution::default_profile();
    let ns = "ws:11223344556677889900aabbccddeeff";
    let now = "2026-11-26T12:05:00Z";

    let r_inline = sync_markdown_file_readonly(
        &inline_md,
        ns,
        &constitution,
        engine.cortex_pool(),
        engine.rcu(),
        engine.embedder().as_ref(),
        now,
    )
    .expect("sync inline ADR");
    let r_block = sync_markdown_file_readonly(
        &block_md,
        ns,
        &constitution,
        engine.cortex_pool(),
        engine.rcu(),
        engine.embedder().as_ref(),
        now,
    )
    .expect("sync block ADR");
    let r_unscoped = sync_markdown_file_readonly(
        &unscoped_md,
        ns,
        &constitution,
        engine.cortex_pool(),
        engine.rcu(),
        engine.embedder().as_ref(),
        now,
    )
    .expect("sync unscoped ADR");

    // Read-only guarantee: watched `.md` files remain byte-for-byte untouched.
    assert_eq!(fs::read_to_string(&inline_md).expect("inline after"), inline_before);
    assert_eq!(fs::read_to_string(&block_md).expect("block after"), block_before);

    assert_eq!(r_inline.effective_epistemic_status, EpistemicStatus::HumanVerified);
    assert_eq!(r_block.effective_epistemic_status, EpistemicStatus::HumanVerified);
    assert_eq!(r_unscoped.effective_epistemic_status, EpistemicStatus::HumanVerified);

    assert_eq!(
        extract_path_globs_from_text(&r_inline.node.body),
        vec!["crates/payments/**".to_string(), "proto/billing/*.proto".to_string()]
    );
    assert_eq!(
        extract_path_globs_from_text(&r_block.node.body),
        vec!["crates/auth/**".to_string(), "migrations/auth/*.sql".to_string()]
    );
    assert!(extract_path_globs_from_text(&r_unscoped.node.body).is_empty());

    let req = RecallRequest {
        query: "deterministic idempotency ledger checkpoint timeout invariant",
        namespace: ns,
        egress_mode: "strictly_local",
        top_k: 10,
        token_budget: 4096,
        now_iso_opt: Some(now),
    };

    // Baseline unscoped recall returns all 3 ADRs.
    let base_resp = engine.recall_context(&req).expect("baseline recall");
    let base_score = |uid: &str| -> f64 {
        base_resp
            .active_hits
            .iter()
            .find(|h| h.uid == uid)
            .unwrap_or_else(|| panic!("expected {uid} in baseline hits"))
            .rrf_score
    };
    let base_inline = base_score("ADR-020-INLINE");
    let base_block = base_score("ADR-021-BLOCK");
    let base_unscoped = base_score("ADR-022-UNSCOPED");

    // Active path matching inline ADR (`crates/payments/charge.rs`):
    // - ADR-020-INLINE boosted by exact 1.25x
    // - ADR-022-UNSCOPED kept unboosted
    // - ADR-021-BLOCK excluded
    let pay_resp = engine
        .recall_context_for_paths(&req, &["crates/payments/charge.rs".to_string()])
        .expect("payments scoped recall");
    let pay_uids: Vec<&str> = pay_resp.active_hits.iter().map(|h| h.uid.as_str()).collect();
    assert!(pay_uids.contains(&"ADR-020-INLINE"), "got {pay_uids:?}");
    assert!(pay_uids.contains(&"ADR-022-UNSCOPED"), "got {pay_uids:?}");
    assert!(!pay_uids.contains(&"ADR-021-BLOCK"), "mismatched scoped ADR must be excluded: {pay_uids:?}");

    let boosted_inline = pay_resp
        .active_hits
        .iter()
        .find(|h| h.uid == "ADR-020-INLINE")
        .expect("inline hit")
        .rrf_score;
    let kept_unscoped = pay_resp
        .active_hits
        .iter()
        .find(|h| h.uid == "ADR-022-UNSCOPED")
        .expect("unscoped hit")
        .rrf_score;
    assert!(
        (boosted_inline - base_inline * PATH_GLOB_MATCH_BOOST).abs() < 1e-9,
        "expected 1.25x boost: got {boosted_inline}, expected {}",
        base_inline * PATH_GLOB_MATCH_BOOST
    );
    assert!((kept_unscoped - base_unscoped).abs() < 1e-9);

    // Active path matching block-list ADR (`migrations/auth/001.sql`):
    // - ADR-021-BLOCK boosted by exact 1.25x
    // - ADR-022-UNSCOPED kept unboosted
    // - ADR-020-INLINE excluded
    let auth_resp = engine
        .recall_context_for_paths(&req, &["migrations/auth/001.sql".to_string()])
        .expect("auth scoped recall");
    let auth_uids: Vec<&str> = auth_resp.active_hits.iter().map(|h| h.uid.as_str()).collect();
    assert!(auth_uids.contains(&"ADR-021-BLOCK"), "got {auth_uids:?}");
    assert!(auth_uids.contains(&"ADR-022-UNSCOPED"), "got {auth_uids:?}");
    assert!(!auth_uids.contains(&"ADR-020-INLINE"), "got {auth_uids:?}");
    let boosted_block = auth_resp
        .active_hits
        .iter()
        .find(|h| h.uid == "ADR-021-BLOCK")
        .expect("block hit")
        .rrf_score;
    assert!(
        (boosted_block - base_block * PATH_GLOB_MATCH_BOOST).abs() < 1e-9,
        "expected 1.25x boost on block-list ADR: got {boosted_block}, expected {}",
        base_block * PATH_GLOB_MATCH_BOOST
    );
}

#[test]
fn p0_md_sync_honors_ancestor_policy_lock_quorum_floor() {
    let tmp = TempDirGuard::new("md_sync_lock_quorum");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("mkdir .git");
    fs::create_dir_all(repo.join("_genesis")).expect("mkdir _genesis");
    fs::create_dir_all(repo.join("docs/adr")).expect("mkdir docs/adr");

    let (alice_priv, alice_pub) = gen_ephemeral_ed25519(tmp.path(), "alice_quorum");
    // `maintainers.toml` sets quorum = 1 for BOTH one_way_door and two_way_door.
    fs::write(
        repo.join("_genesis/maintainers.toml"),
        format!(
            "quorum_two_way_door = 1\nquorum_one_way_door = 1\n[[maintainers]]\nid = \"alice\"\nname = \"Alice\"\nrole = \"lead\"\npubkey = \"{alice_pub}\"\n"
        ),
    )
    .expect("write maintainers");

    let engine = CortexEngine::open_in_memory().expect("open engine");
    let ns = "ws:quorum-floor-test";
    let now = "2026-11-26T12:10:00Z";

    // Without `policy.lock.json`, single-sig `one_way_door` ADR promotes cleanly via maintainers quorum=1.
    let pre_lock_md = repo.join("docs/adr/030-pre-lock.md");
    write_signed_adr_file(
        &pre_lock_md,
        &SignedAdrDraft {
            uid: "ADR-030",
            title: "Pre-lock One Way Door",
            reversibility: "one_way_door",
            extra_fm: "",
            body: "Before policy.lock.json is present.\n",
        },
        &alice_priv,
        "alice",
    );
    let r_pre = engine
        .sync_markdown_file(&pre_lock_md, ns, now)
        .expect("sync pre-lock OWD");
    assert_eq!(r_pre.effective_epistemic_status, EpistemicStatus::HumanVerified);
    assert!(!r_pre.downgraded_to_provisional);

    // Seal `policy.lock.json` v1.1 with `quorum_one_way_door = 2`, `quorum_two_way_door = 1`.
    let mut controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    controls.quorum_one_way_door = 2;
    controls.quorum_two_way_door = 1;
    let lock = compute_policy_lock(&repo, &controls, &[]).expect("compute lock");
    write_policy_lock_nofollow(&repo, &lock).expect("write lock");

    // Single-sig `one_way_door` ADR MUST be blocked (downgraded to PROVISIONAL) by locked quorum floor = 2!
    let locked_owd_md = repo.join("docs/adr/031-locked-owd.md");
    write_signed_adr_file(
        &locked_owd_md,
        &SignedAdrDraft {
            uid: "ADR-031",
            title: "Locked One Way Door",
            reversibility: "one_way_door",
            extra_fm: "",
            body: "Must require 2-of-N approval under policy.lock.json.\n",
        },
        &alice_priv,
        "alice",
    );
    let r_owd = engine
        .sync_markdown_file(&locked_owd_md, ns, now)
        .expect("sync locked OWD");
    assert_eq!(r_owd.effective_epistemic_status, EpistemicStatus::Provisional);
    assert!(r_owd.downgraded_to_provisional);

    // Single-sig `two_way_door` ADR still passes when locked `quorum_two_way_door = 1`.
    let locked_twd_md = repo.join("docs/adr/032-locked-twd.md");
    write_signed_adr_file(
        &locked_twd_md,
        &SignedAdrDraft {
            uid: "ADR-032",
            title: "Locked Two Way Door",
            reversibility: "two_way_door",
            extra_fm: "",
            body: "Allowed with 1-of-N approval under policy.lock.json.\n",
        },
        &alice_priv,
        "alice",
    );
    let r_twd = engine
        .sync_markdown_file(&locked_twd_md, ns, now)
        .expect("sync locked TWD");
    assert_eq!(r_twd.effective_epistemic_status, EpistemicStatus::HumanVerified);
    assert!(!r_twd.downgraded_to_provisional);

    // Tightening `quorum_two_way_door = 2` blocks single-sig `two_way_door` too.
    controls.quorum_two_way_door = 2;
    let strict_lock = compute_policy_lock(&repo, &controls, &[]).expect("compute strict lock");
    write_policy_lock_nofollow(&repo, &strict_lock).expect("write strict lock");
    let locked_twd2_md = repo.join("docs/adr/033-locked-twd2.md");
    write_signed_adr_file(
        &locked_twd2_md,
        &SignedAdrDraft {
            uid: "ADR-033",
            title: "Strict Two Way Door",
            reversibility: "two_way_door",
            extra_fm: "",
            body: "Blocked when quorum_two_way_door = 2.\n",
        },
        &alice_priv,
        "alice",
    );
    let r_twd2 = engine
        .sync_markdown_file(&locked_twd2_md, ns, now)
        .expect("sync strict TWD");
    assert_eq!(r_twd2.effective_epistemic_status, EpistemicStatus::Provisional);
    assert!(r_twd2.downgraded_to_provisional);

    // Tampered ancestor `policy.lock.json` causes `md_sync` to fail closed with error.
    fs::write(repo.join("_genesis/maintainers.toml"), "# tampered\n").expect("tamper maintainers");
    let err = engine
        .sync_markdown_file(&locked_twd2_md, ns, now)
        .expect_err("md_sync must fail closed on tampered ancestor policy.lock.json");
    assert!(err.to_string().contains("POLICY_TAMPER_DETECTED"), "{err}");
}

// ============================================================================
// 4. Hardened `.cortex-pack` router & scoped SCIP steelman enrichment (`critic.rs`)
// ============================================================================

#[test]
fn p0_pack_router_caps_flood_enforces_max_active_2_and_protects_strict_slot_1() {
    let mut constitution = Constitution::default_profile();
    constitution.expertise_map.guardian_watch = vec![GuardianWatchEntry {
        domain: "Multi-Tenant Data Privacy, Cryptographic Lifecycle & Compliance".to_string(),
        sensitivity: "STRICT".to_string(),
    }];

    // 4 matching packs:
    // - 2 non-strict packs each matching 12 changed files (score capped at MAX_FILE_GLOB_SCORE_PER_PACK = 80).
    // - 1 additional non-strict pack matching 5 changed files (score capped at 80).
    // - 1 STRICT guardian_watch security pack matching ONLY 1 file (`40 + 12 = 52 < 80`).
    // Plus 1 unmatched STRICT pack (`concrete_score = 0`) that must NOT activate.
    let pack_payments = build_pack(
        "pack-payments",
        60,
        &["billing/**"],
        &["billing"],
        &[],
        &[],
        &["Verify payment ledger idempotency"],
    );
    let pack_frontend = build_pack(
        "pack-frontend",
        50,
        &["ui/**"],
        &["ui"],
        &[],
        &[],
        &["Verify UI hydration boundaries"],
    );
    let pack_telemetry = build_pack(
        "pack-telemetry",
        40,
        &["telemetry/**"],
        &["telemetry"],
        &[],
        &[],
        &["Verify trace sampling bounds"],
    );
    let pack_security = build_pack(
        "pack-security-stride",
        10,
        &["auth/**"],
        &["auth"],
        &["Multi-Tenant Data Privacy"],
        &[],
        &["Verify tenant_id binding across all session queries"],
    );
    let pack_strict_unmatched = build_pack(
        "pack-strict-unmatched",
        99,
        &["crypto_hsm/**"],
        &["hsm"],
        &["Cryptographic Lifecycle"],
        &[],
        &["Unrelated HSM blind spot"],
    );

    let packs = vec![
        pack_frontend.clone(),
        pack_payments.clone(),
        pack_telemetry.clone(),
        pack_security.clone(),
        pack_strict_unmatched,
    ];

    let mut changed_files: Vec<String> = Vec::new();
    for i in 1..=12 {
        changed_files.push(format!("ui/component_{i:02}.tsx"));
        changed_files.push(format!("billing/invoice_{i:02}.rs"));
    }
    for i in 1..=5 {
        changed_files.push(format!("telemetry/span_{i:02}.rs"));
    }
    changed_files.push("auth/session.rs".to_string());

    // Direct router verification.
    let outcome = route_packs_for_context_with_dropped(&packs, &changed_files, &[], &constitution, None);
    assert_eq!(outcome.selected.len(), MAX_ACTIVE_PACKS);
    assert_eq!(MAX_ACTIVE_PACKS, 2);
    assert_eq!(outcome.selected[0].pack_id, "pack-security-stride");
    assert_eq!(outcome.selected[0].score, 52); // 40 (1 file) + 12 (STRICT guardian_watch)
    assert_eq!(outcome.selected[1].pack_id, "pack-payments");
    assert_eq!(outcome.selected[1].score, MAX_FILE_GLOB_SCORE_PER_PACK);
    assert_eq!(MAX_FILE_GLOB_SCORE_PER_PACK, 80);

    let dropped_ids: Vec<&str> = outcome.dropped.iter().map(|d| d.pack_id.as_str()).collect();
    assert_eq!(dropped_ids, vec!["pack-frontend", "pack-telemetry"]);
    assert_eq!(outcome.dropped[0].score, MAX_FILE_GLOB_SCORE_PER_PACK);
    assert_eq!(outcome.dropped[1].score, MAX_FILE_GLOB_SCORE_PER_PACK);

    // `route_packs_for_context` matches `outcome.selected` and never exceeds MAX_ACTIVE_PACKS.
    let direct_selected = route_packs_for_context(&packs, &changed_files, &[], &constitution, None);
    assert_eq!(direct_selected, outcome.selected);

    // Verify per-pack file-tag score cap (`MAX_FILE_TAG_SCORE_PER_PACK = 36`) on 10 tag-only files.
    let tag_pack = build_pack("pack-tag-cap", 10, &["nonmatch/**"], &["payments"], &[], &[], &[]);
    let tag_files: Vec<String> = (1..=10).map(|i| format!("misc/payments/file_{i}.rs")).collect();
    let tag_out = route_packs_for_context_with_dropped(&[tag_pack], &tag_files, &[], &constitution, None);
    assert_eq!(tag_out.selected.len(), 1);
    assert_eq!(tag_out.selected[0].score, MAX_FILE_TAG_SCORE_PER_PACK);
    assert_eq!(MAX_FILE_TAG_SCORE_PER_PACK, 36);

    // Verify `CriticEvaluationReport` surfaces `selected_packs` (`<= 2`) and `dropped_packs`.
    let critic_report = evaluate_chess_critic_for_namespace(
        "ws:critic-router",
        &packs,
        None,
        &constitution,
        &changed_files,
        None,
        Vec::new(),
    )
    .expect("evaluate chess critic");
    assert_eq!(critic_report.selected_packs.len(), MAX_ACTIVE_PACKS);
    assert_eq!(critic_report.selected_packs[0].pack_id, "pack-security-stride");
    assert_eq!(critic_report.selected_packs[1].pack_id, "pack-payments");
    let critic_dropped: Vec<&str> = critic_report
        .dropped_packs
        .iter()
        .map(|d| d.pack_id.as_str())
        .collect();
    assert_eq!(critic_dropped, vec!["pack-frontend", "pack-telemetry"]);

    // Verify `SteelmanChallengeResponse` surfaces `active_pack_ids` (`<= 2`) and `dropped_pack_ids`.
    let engine = CortexEngine::open_in_memory().expect("open engine");
    engine.set_constitution(constitution.clone());
    let steelman = engine
        .steelman_challenge_with_packs(
            &SteelmanRequest {
                decision_summary: "Roll out multi-module release",
                reversibility: Reversibility::OneWayDoor,
                namespace: "ws:critic-router",
                egress_mode: "strictly_local",
            },
            &packs,
            &changed_files,
        )
        .expect("steelman with packs");
    assert_eq!(steelman.active_pack_ids, vec!["pack-security-stride", "pack-payments"]);
    assert_eq!(steelman.dropped_pack_ids, vec!["pack-frontend", "pack-telemetry"]);
    assert!(
        steelman
            .pack_blind_spots
            .iter()
            .any(|b| b.contains("[pack-security-stride]"))
    );
    assert!(
        steelman
            .pack_blind_spots
            .iter()
            .all(|b| !b.contains("[pack-frontend]") && !b.contains("[pack-telemetry]"))
    );
}

#[test]
fn p0_enrich_steelman_with_packs_scoped_respects_workspace_namespace_and_egress_mode() {
    let engine = CortexEngine::open_in_memory().expect("open engine");
    let ws_ns = "ws:a1b2c3d4e5f60718293a4b5c6d7e8f90";
    let other_ns = "ws:00000000000000000000000000000001";

    // Shareable SCIP index in `ws_ns`: `src/entrypoint.rs` -> `src/security/jwt.rs::verify_tenant_jwt`.
    let shareable_idx = ScipParsedIndex {
        documents: vec![
            ScipParsedDocument {
                relative_path: "src/entrypoint.rs".to_string(),
                language: "rust".to_string(),
                symbols: vec![ScipParsedSymbol {
                    symbol: "cargo app 0.1.0 entry/dispatch_request().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "dispatch_request".to_string(),
                    ..Default::default()
                }],
                occurrences: vec![ScipParsedOccurrence {
                    range: vec![1, 0, 16],
                    enclosing_range: vec![1, 0, 10, 1],
                    symbol: "cargo app 0.1.0 entry/dispatch_request().".to_string(),
                    symbol_roles: SCIP_ROLE_DEFINITION,
                }],
                relationships: vec![ScipExplicitRelationship {
                    src_symbol: "cargo app 0.1.0 entry/dispatch_request().".to_string(),
                    dst_file_path: Some("src/security/jwt.rs".to_string()),
                    dst_symbol: "cargo app 0.1.0 jwt/verify_tenant_jwt().".to_string(),
                    rel_kind: "CALLS".to_string(),
                }],
            },
            ScipParsedDocument {
                relative_path: "src/security/jwt.rs".to_string(),
                language: "rust".to_string(),
                symbols: vec![ScipParsedSymbol {
                    symbol: "cargo app 0.1.0 jwt/verify_tenant_jwt().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "verify_tenant_jwt".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    // LocalOnly SCIP index in `ws_ns`: `src/secret_entry.rs` -> `src/vault/hsm.rs::decrypt_private_hsm_key`.
    let local_only_idx = ScipParsedIndex {
        documents: vec![
            ScipParsedDocument {
                relative_path: "src/secret_entry.rs".to_string(),
                language: "rust".to_string(),
                symbols: vec![ScipParsedSymbol {
                    symbol: "cargo app 0.1.0 secret/load_vault().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "load_vault".to_string(),
                    ..Default::default()
                }],
                relationships: vec![ScipExplicitRelationship {
                    src_symbol: "cargo app 0.1.0 secret/load_vault().".to_string(),
                    dst_file_path: Some("src/vault/hsm.rs".to_string()),
                    dst_symbol: "cargo app 0.1.0 vault/decrypt_private_hsm_key().".to_string(),
                    rel_kind: "CALLS".to_string(),
                }],
                ..Default::default()
            },
            ScipParsedDocument {
                relative_path: "src/vault/hsm.rs".to_string(),
                language: "rust".to_string(),
                symbols: vec![ScipParsedSymbol {
                    symbol: "cargo app 0.1.0 vault/decrypt_private_hsm_key().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "decrypt_private_hsm_key".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let code_pool = engine.code_pool().expect("code pool");
    {
        let conn = code_pool.acquire().expect("code conn");
        cortex_core::scip_ingest::ingest_parsed_scip_index_for_namespace(
            &conn,
            ws_ns,
            Sensitivity::Shareable,
            &shareable_idx,
            "sha-share",
            "2026-11-26T12:15:00Z",
        )
        .expect("ingest shareable SCIP");
        cortex_core::scip_ingest::ingest_parsed_scip_index_for_namespace(
            &conn,
            ws_ns,
            Sensitivity::LocalOnly,
            &local_only_idx,
            "sha-local",
            "2026-11-26T12:15:01Z",
        )
        .expect("ingest local_only SCIP");

        // Verify raw SCIP 1-hop query behavior directly: `""` returns 0, `ws_ns` returns hits,
        // and `cloud_llm` never returns `local_only` symbols.
        let share_files = vec!["src/entrypoint.rs".to_string()];
        assert!(
            query_one_hop_neighbors_for_files_scoped(&conn, "", "strictly_local", &share_files, 16)
                .expect("empty ns query")
                .is_empty(),
            "empty namespace must return 0 hits for ws:<hash> SCIP data"
        );
        assert!(
            !query_one_hop_neighbors_for_files_scoped(&conn, ws_ns, "cloud_llm", &share_files, 16)
                .expect("ws_ns shareable query")
                .is_empty()
        );

        let local_files = vec!["src/secret_entry.rs".to_string()];
        assert!(
            query_one_hop_neighbors_for_files_scoped(&conn, ws_ns, "cloud_llm", &local_files, 16)
                .expect("cloud_llm local_only query")
                .is_empty(),
            "cloud_llm MUST NOT see local_only SCIP symbols"
        );
        assert!(
            !query_one_hop_neighbors_for_files_scoped(&conn, ws_ns, "strictly_local", &local_files, 16)
                .expect("strictly_local local_only query")
                .is_empty()
        );
    }

    let pack_jwt = build_pack(
        "pack-jwt",
        50,
        &["src/security/**"],
        &["jwt"],
        &[],
        &["verify_tenant_jwt"],
        &["Audit JWT tenant_id claim validation"],
    );
    let pack_hsm = build_pack(
        "pack-hsm",
        50,
        &["src/vault/**"],
        &["hsm"],
        &[],
        &["decrypt_private_hsm_key"],
        &["Audit HSM key-wrapping rotation boundary"],
    );
    let packs = vec![pack_jwt, pack_hsm];
    let constitution = Constitution::default_profile();

    let base_steelman = |egress: &str| {
        engine
            .steelman_challenge(&SteelmanRequest {
                decision_summary: "Refactor handler wiring",
                reversibility: Reversibility::OneWayDoor,
                namespace: ws_ns,
                egress_mode: egress,
            })
            .expect("base steelman")
    };

    // 1. Shareable file: legacy unscoped wrapper (`namespace = ""`) gets 0 SCIP neighbors -> 0 packs.
    let share_changed = vec!["src/entrypoint.rs".to_string()];
    let mut legacy_resp = base_steelman("cloud_llm");
    enrich_steelman_with_packs(
        &mut legacy_resp,
        &packs,
        Some(code_pool),
        &constitution,
        &share_changed,
    )
    .expect("legacy enrich");
    assert!(
        legacy_resp.active_pack_ids.is_empty(),
        "empty namespace must not see ws:<hash> SCIP neighbors: {:?}",
        legacy_resp.active_pack_ids
    );

    // Scoped call with `ws_ns` activates `pack-jwt` via 1-hop SCIP neighbor even under `cloud_llm`.
    let mut ws_resp = base_steelman("cloud_llm");
    enrich_steelman_with_packs_scoped(
        &mut ws_resp,
        &packs,
        Some(code_pool),
        &constitution,
        &share_changed,
        ws_ns,
        "cloud_llm",
    )
    .expect("scoped enrich ws_ns");
    assert_eq!(ws_resp.active_pack_ids, vec!["pack-jwt"]);
    assert!(ws_resp.pack_blind_spots.iter().any(|s| s.contains("[pack-jwt]")));

    // Cross-namespace call (`other_ns`) gets 0 SCIP neighbors -> 0 packs.
    let mut other_ns_resp = base_steelman("strictly_local");
    enrich_steelman_with_packs_scoped(
        &mut other_ns_resp,
        &packs,
        Some(code_pool),
        &constitution,
        &share_changed,
        other_ns,
        "strictly_local",
    )
    .expect("scoped enrich other_ns");
    assert!(other_ns_resp.active_pack_ids.is_empty());

    // 2. LocalOnly file: `cloud_llm` (and unknown egress failing closed) MUST NOT leak `local_only` SCIP symbols.
    let local_changed = vec!["src/secret_entry.rs".to_string()];
    let mut cloud_local_resp = base_steelman("cloud_llm");
    enrich_steelman_with_packs_scoped(
        &mut cloud_local_resp,
        &packs,
        Some(code_pool),
        &constitution,
        &local_changed,
        ws_ns,
        "cloud_llm",
    )
    .expect("cloud_llm enrich on local_only");
    assert!(
        cloud_local_resp.active_pack_ids.is_empty(),
        "cloud_llm must never activate pack via local_only SCIP symbol: {:?}",
        cloud_local_resp.active_pack_ids
    );
    assert!(cloud_local_resp.pack_blind_spots.is_empty());

    let mut unknown_egress_resp = base_steelman("cloud_llm");
    enrich_steelman_with_packs_scoped(
        &mut unknown_egress_resp,
        &packs,
        Some(code_pool),
        &constitution,
        &local_changed,
        ws_ns,
        "unrecognized_egress",
    )
    .expect("unknown egress enrich");
    assert!(
        unknown_egress_resp.active_pack_ids.is_empty(),
        "unknown egress must fail closed to cloud_llm"
    );

    // `strictly_local` sees the `local_only` SCIP neighbor and activates `pack-hsm`.
    let mut strictly_local_resp = base_steelman("strictly_local");
    enrich_steelman_with_packs_scoped(
        &mut strictly_local_resp,
        &packs,
        Some(code_pool),
        &constitution,
        &local_changed,
        ws_ns,
        "strictly_local",
    )
    .expect("strictly_local enrich on local_only");
    assert_eq!(strictly_local_resp.active_pack_ids, vec!["pack-hsm"]);
    assert!(
        strictly_local_resp
            .pack_blind_spots
            .iter()
            .any(|s| s.contains("[pack-hsm]"))
    );
}

// ============================================================================
// 5. Relay sync locked quorum floor (`relay_sync.rs`)
// ============================================================================

#[test]
fn p0_relay_sync_enforces_policy_controls_quorum_floor_above_maintainers_toml() {
    let tmp = TempDirGuard::new("relay_quorum_floor");
    let (alice_priv, alice_pub) = gen_ephemeral_ed25519(tmp.path(), "relay_alice");
    let (bob_priv, bob_pub) = gen_ephemeral_ed25519(tmp.path(), "relay_bob");

    // `maintainers.toml` deliberately sets quorum = 1 for both doors.
    let maint_toml = format!(
        "quorum_two_way_door = 1\nquorum_one_way_door = 1\n\
         [[maintainers]]\nid = \"alice\"\nname = \"Alice\"\nrole = \"lead\"\npubkey = \"{alice_pub}\"\n\n\
         [[maintainers]]\nid = \"bob\"\nname = \"Bob\"\nrole = \"lead\"\npubkey = \"{bob_pub}\"\n"
    );
    let reg = MaintainersRegistry::from_toml_str(&maint_toml).expect("parse maintainers");
    let now = "2026-11-26T12:20:00Z";
    let ns = "ws:relay-quorum-floor";

    // Seed a source engine to export valid shareable `RelaySyncEvent`s.
    let src_engine = CortexEngine::open_in_memory().expect("src engine");
    let test_att = cortex_core::ApprovalAttestation::TestSynthetic {
        reviewer_id: "adr0003-test".to_string(),
    };
    let owd_node = src_engine
        .insert_node_attested(
            &NewNode {
                uid: "ADR-RELAY-OWD".to_string(),
                namespace: ns.to_string(),
                node_type: NodeType::Decision,
                title: "One-Way-Door Storage Engine Contract".to_string(),
                body: "All WAL checkpoints must remain crash-consistent.".to_string(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                valid_from: "2026-11-25T10:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-25T10:00:00Z".to_string(),
            },
            &test_att,
        )
        .expect("insert src owd");

    let twd_node = src_engine
        .insert_node_attested(
            &NewNode {
                uid: "ADR-RELAY-TWD".to_string(),
                namespace: ns.to_string(),
                node_type: NodeType::Decision,
                title: "Two-Way-Door Cache Sizing".to_string(),
                body: "Set query cache capacity to 4096 entries.".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                valid_from: "2026-11-25T10:05:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(90),
                created_at: "2026-11-25T10:05:00Z".to_string(),
            },
            &test_att,
        )
        .expect("insert src twd");

    // 1. Without `PolicyControls`, 1-sig OWD applies as `HumanVerified` because maintainers.toml has quorum=1.
    let mut owd_ev_1sig =
        export_shareable_event_from_node("proj-1", &owd_node, None, None, "2026-11-25T10:00:00Z")
            .expect("export owd");
    owd_ev_1sig.signatures.push(
        sign_relay_event_ssh_keygen(&alice_priv, "alice", &owd_ev_1sig).expect("alice sign owd"),
    );

    let dst_no_lock = CortexEngine::open_in_memory().expect("dst_no_lock");
    let out_no_lock = apply_relay_event_to_engine_at_with_policy(
        &dst_no_lock,
        "proj-1",
        &owd_ev_1sig,
        None,
        Some(&reg),
        None,
        ns,
        now,
    )
    .expect("apply without policy controls");
    assert_eq!(out_no_lock, RelayApplyOutcome::AppliedHumanVerified);

    // 2. With locked `PolicyControls { quorum_one_way_door: 2, quorum_two_way_door: 1 }`:
    //    1-sig OWD MUST be quarantined (`QuarantinedProvisional`), NOT promoted to `HumanVerified`.
    let mut policy = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    policy.quorum_one_way_door = 2;
    policy.quorum_two_way_door = 1;

    let dst_locked = CortexEngine::open_in_memory().expect("dst_locked");
    let out_1sig_locked = apply_relay_event_to_engine_at_with_policy(
        &dst_locked,
        "proj-1",
        &owd_ev_1sig,
        None,
        Some(&reg),
        Some(&policy),
        ns,
        now,
    )
    .expect("apply 1-sig OWD with locked policy");
    assert_eq!(out_1sig_locked, RelayApplyOutcome::QuarantinedProvisional);
    {
        let conn = dst_locked.cortex_pool().acquire().expect("conn");
        let rec = get_node_by_uid(&conn, "ADR-RELAY-OWD")
            .expect("get node")
            .expect("node inserted provisional");
        assert_eq!(rec.epistemic_status, EpistemicStatus::Provisional);
    }

    // Adding second distinct maintainer signature (`bob`) satisfies locked floor=2 -> `AppliedHumanVerified`.
    let mut owd_ev_2sig = owd_ev_1sig.clone();
    owd_ev_2sig.signatures.push(
        sign_relay_event_ssh_keygen(&bob_priv, "bob", &owd_ev_2sig).expect("bob sign owd"),
    );
    let dst_locked_2sig = CortexEngine::open_in_memory().expect("dst_locked_2sig");
    let out_2sig = apply_relay_event_to_engine_at_with_policy(
        &dst_locked_2sig,
        "proj-1",
        &owd_ev_2sig,
        None,
        Some(&reg),
        Some(&policy),
        ns,
        now,
    )
    .expect("apply 2-sig OWD with locked policy");
    assert_eq!(out_2sig, RelayApplyOutcome::AppliedHumanVerified);
    {
        let conn = dst_locked_2sig.cortex_pool().acquire().expect("conn");
        let rec = get_node_by_uid(&conn, "ADR-RELAY-OWD")
            .expect("get node")
            .expect("node verified");
        assert_eq!(rec.epistemic_status, EpistemicStatus::HumanVerified);
    }

    // 3. Locked `quorum_two_way_door = 2` overrides `maintainers.toml` `quorum_two_way_door = 1` too.
    policy.quorum_two_way_door = 2;
    let mut twd_ev_1sig =
        export_shareable_event_from_node("proj-1", &twd_node, None, None, "2026-11-25T10:05:00Z")
            .expect("export twd");
    twd_ev_1sig.signatures.push(
        sign_relay_event_ssh_keygen(&alice_priv, "alice", &twd_ev_1sig).expect("alice sign twd"),
    );
    let out_twd_1sig = apply_relay_event_to_engine_at_with_policy(
        &dst_locked_2sig,
        "proj-1",
        &twd_ev_1sig,
        None,
        Some(&reg),
        Some(&policy),
        ns,
        now,
    )
    .expect("apply 1-sig TWD with strict locked floor");
    assert_eq!(out_twd_1sig, RelayApplyOutcome::QuarantinedProvisional);

    let mut twd_ev_2sig = twd_ev_1sig.clone();
    twd_ev_2sig.signatures.push(
        sign_relay_event_ssh_keygen(&bob_priv, "bob", &twd_ev_2sig).expect("bob sign twd"),
    );
    let dst_twd_2sig = CortexEngine::open_in_memory().expect("dst_twd_2sig");
    let out_twd_2sig = apply_relay_event_to_engine_at_with_policy(
        &dst_twd_2sig,
        "proj-1",
        &twd_ev_2sig,
        None,
        Some(&reg),
        Some(&policy),
        ns,
        now,
    )
    .expect("apply 2-sig TWD with strict locked floor");
    assert_eq!(out_twd_2sig, RelayApplyOutcome::AppliedHumanVerified);

    // 4. `RedactedTombstone` against existing `OneWayDoor` node honors locked quorum floor = 2.
    let mut tomb_1sig =
        build_redacted_tombstone_event("proj-1", "ADR-RELAY-OWD", 2, "dek-1", "2026-11-26T10:00:00Z");
    tomb_1sig.signatures.push(
        sign_relay_event_ssh_keygen(&alice_priv, "alice", &tomb_1sig).expect("alice sign tomb"),
    );
    let out_tomb_1sig = apply_relay_event_to_engine_at_with_policy(
        &dst_locked_2sig,
        "proj-1",
        &tomb_1sig,
        None,
        Some(&reg),
        Some(&policy),
        ns,
        now,
    )
    .expect("apply 1-sig tombstone with locked policy");
    assert_eq!(out_tomb_1sig, RelayApplyOutcome::QuarantinedProvisional);
    {
        let conn = dst_locked_2sig.cortex_pool().acquire().expect("conn");
        assert_eq!(
            get_node_by_uid(&conn, "ADR-RELAY-OWD")
                .expect("lookup")
                .expect("exists")
                .stage_status,
            StageStatus::Active
        );
    }

    let mut tomb_2sig = tomb_1sig;
    tomb_2sig.signatures.push(
        sign_relay_event_ssh_keygen(&bob_priv, "bob", &tomb_2sig).expect("bob sign tomb"),
    );
    let out_tomb_2sig = apply_relay_event_to_engine_at_with_policy(
        &dst_locked_2sig,
        "proj-1",
        &tomb_2sig,
        None,
        Some(&reg),
        Some(&policy),
        ns,
        now,
    )
    .expect("apply 2-sig tombstone with locked policy");
    assert_eq!(out_tomb_2sig, RelayApplyOutcome::RedactedTombstoneApplied);
    {
        let conn = dst_locked_2sig.cortex_pool().acquire().expect("conn");
        assert_eq!(
            get_node_by_uid(&conn, "ADR-RELAY-OWD")
                .expect("lookup")
                .expect("exists")
                .stage_status,
            StageStatus::Deprecated
        );
    }
}
