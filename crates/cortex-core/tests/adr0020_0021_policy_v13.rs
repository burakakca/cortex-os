//! Acceptance tests for `ADR-0020` §3 & `ADR-0021` §3 (`PolicyControls` v1.3,
//! frozen `CanonicalPolicyControlsV1_2` N-1 parity, serde `None` trap defense,
//! `V1_3_SMUGGLE_KEYS` across `root`/`effective_controls`/`parent_controls_floor` in
//! `1.0`/`1.1`/`1.2`, monotonic ratchet, `minimal_solo_baseline`, and `RepoPathPolicy`).

#![forbid(unsafe_code)]

use cortex_core::{
    Constitution, ExternalHostPolicy, GitLocalWritePolicy, POLICY_LOCK_FILENAME,
    POLICY_LOCK_LEGACY_SCHEMA_VERSION, POLICY_LOCK_SCHEMA_VERSION,
    POLICY_LOCK_V1_1_SCHEMA_VERSION, POLICY_LOCK_V1_2_SCHEMA_VERSION, PolicyControls,
    PolicyTemplateKind, RepoPathPolicy, UpgradePolicyLockState, compute_policy_lock,
    compute_policy_lock_with_parent_floor, load_verified_repo_path_policy_fast,
    merge_policy_ratchet, verify_policy_lock_for_upgrade, verify_policy_lock_nofollow,
    verify_policy_lock_str_canonical, write_policy_lock_nofollow,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "cortex-adr20-21-core-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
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

fn bset(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

#[derive(Serialize)]
struct FrozenControls9<'a> {
    max_fanout_files: usize,
    min_ast_nodes: usize,
    min_normalized_tokens: usize,
    quorum_two_way_door: usize,
    quorum_one_way_door: usize,
    allow_inline_suppressions: bool,
    egress_mode: &'a str,
    rule_severities: &'a BTreeMap<String, String>,
    required_axiom_ids: &'a BTreeSet<String>,
}

impl<'a> From<&'a PolicyControls> for FrozenControls9<'a> {
    fn from(c: &'a PolicyControls) -> Self {
        Self {
            max_fanout_files: c.max_fanout_files,
            min_ast_nodes: c.min_ast_nodes,
            min_normalized_tokens: c.min_normalized_tokens,
            quorum_two_way_door: c.quorum_two_way_door,
            quorum_one_way_door: c.quorum_one_way_door,
            allow_inline_suppressions: c.allow_inline_suppressions,
            egress_mode: &c.egress_mode,
            rule_severities: &c.rule_severities,
            required_axiom_ids: &c.required_axiom_ids,
        }
    }
}

fn is_empty_set_ref(set: &&BTreeSet<String>) -> bool {
    set.is_empty()
}

fn is_false_bool(b: &bool) -> bool {
    !*b
}

#[derive(Serialize)]
struct FrozenControls13<'a> {
    max_fanout_files: usize,
    min_ast_nodes: usize,
    min_normalized_tokens: usize,
    quorum_two_way_door: usize,
    quorum_one_way_door: usize,
    allow_inline_suppressions: bool,
    egress_mode: &'a str,
    rule_severities: &'a BTreeMap<String, String>,
    required_axiom_ids: &'a BTreeSet<String>,
    #[serde(skip_serializing_if = "is_empty_set_ref")]
    protected_paths_tier1: &'a BTreeSet<String>,
    #[serde(skip_serializing_if = "is_empty_set_ref")]
    protected_paths_tier2a: &'a BTreeSet<String>,
    #[serde(skip_serializing_if = "is_empty_set_ref")]
    relaxed_default_tier2a_paths: &'a BTreeSet<String>,
    #[serde(skip_serializing_if = "is_false_bool")]
    ci_block_custom_tier2a: bool,
}

impl<'a> From<&'a PolicyControls> for FrozenControls13<'a> {
    fn from(c: &'a PolicyControls) -> Self {
        Self {
            max_fanout_files: c.max_fanout_files,
            min_ast_nodes: c.min_ast_nodes,
            min_normalized_tokens: c.min_normalized_tokens,
            quorum_two_way_door: c.quorum_two_way_door,
            quorum_one_way_door: c.quorum_one_way_door,
            allow_inline_suppressions: c.allow_inline_suppressions,
            egress_mode: &c.egress_mode,
            rule_severities: &c.rule_severities,
            required_axiom_ids: &c.required_axiom_ids,
            protected_paths_tier1: &c.protected_paths_tier1,
            protected_paths_tier2a: &c.protected_paths_tier2a,
            relaxed_default_tier2a_paths: &c.relaxed_default_tier2a_paths,
            ci_block_custom_tier2a: c.ci_block_custom_tier2a,
        }
    }
}

fn build_v1_0_json(
    controls: &PolicyControls,
    hierarchy: &[String],
    constitution_blake3: Option<String>,
) -> String {
    #[derive(Serialize)]
    struct P<'a> {
        schema_version: &'a str,
        effective_controls: FrozenControls9<'a>,
        hierarchy: &'a [String],
        constitution_blake3: &'a Option<String>,
        rules_blake3: BTreeMap<String, String>,
    }
    let bytes = serde_json::to_vec(&P {
        schema_version: POLICY_LOCK_LEGACY_SCHEMA_VERSION,
        effective_controls: FrozenControls9::from(controls),
        hierarchy,
        constitution_blake3: &constitution_blake3,
        rules_blake3: BTreeMap::new(),
    })
    .unwrap();
    let hash = blake3::hash(&bytes).to_hex().to_string();
    json!({
        "schema_version": POLICY_LOCK_LEGACY_SCHEMA_VERSION,
        "effective_controls": FrozenControls9::from(controls),
        "hierarchy": hierarchy,
        "constitution_blake3": constitution_blake3,
        "rules_blake3": {},
        "lock_blake3": hash,
    })
    .to_string()
}

fn build_v1_1_json(
    controls: &PolicyControls,
    hierarchy: &[String],
    constitution_blake3: Option<String>,
) -> String {
    #[derive(Serialize)]
    struct P<'a> {
        schema_version: &'a str,
        effective_controls: FrozenControls9<'a>,
        hierarchy: &'a [String],
        constitution_blake3: &'a Option<String>,
        rules_blake3: BTreeMap<String, String>,
        maintainers_blake3: Option<String>,
        packs_blake3: BTreeMap<String, String>,
    }
    let bytes = serde_json::to_vec(&P {
        schema_version: POLICY_LOCK_V1_1_SCHEMA_VERSION,
        effective_controls: FrozenControls9::from(controls),
        hierarchy,
        constitution_blake3: &constitution_blake3,
        rules_blake3: BTreeMap::new(),
        maintainers_blake3: None,
        packs_blake3: BTreeMap::new(),
    })
    .unwrap();
    let hash = blake3::hash(&bytes).to_hex().to_string();
    json!({
        "schema_version": POLICY_LOCK_V1_1_SCHEMA_VERSION,
        "effective_controls": FrozenControls9::from(controls),
        "hierarchy": hierarchy,
        "constitution_blake3": constitution_blake3,
        "rules_blake3": {},
        "maintainers_blake3": Value::Null,
        "packs_blake3": {},
        "lock_blake3": hash,
    })
    .to_string()
}

fn build_v1_2_json(
    controls: &PolicyControls,
    hierarchy: &[String],
    constitution_blake3: Option<String>,
    parent_floor: Option<&PolicyControls>,
) -> String {
    #[derive(Serialize)]
    struct P<'a> {
        schema_version: &'a str,
        effective_controls: FrozenControls13<'a>,
        hierarchy: &'a [String],
        constitution_blake3: &'a Option<String>,
        rules_blake3: BTreeMap<String, String>,
        maintainers_blake3: Option<String>,
        packs_blake3: BTreeMap<String, String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        parent_controls_floor: Option<FrozenControls13<'a>>,
    }
    let floor_13 = parent_floor.map(FrozenControls13::from);
    let bytes = serde_json::to_vec(&P {
        schema_version: POLICY_LOCK_V1_2_SCHEMA_VERSION,
        effective_controls: FrozenControls13::from(controls),
        hierarchy,
        constitution_blake3: &constitution_blake3,
        rules_blake3: BTreeMap::new(),
        maintainers_blake3: None,
        packs_blake3: BTreeMap::new(),
        parent_controls_floor: parent_floor.map(FrozenControls13::from),
    })
    .unwrap();
    let hash = blake3::hash(&bytes).to_hex().to_string();
    let mut doc = json!({
        "schema_version": POLICY_LOCK_V1_2_SCHEMA_VERSION,
        "effective_controls": FrozenControls13::from(controls),
        "hierarchy": hierarchy,
        "constitution_blake3": constitution_blake3,
        "rules_blake3": {},
        "maintainers_blake3": Value::Null,
        "packs_blake3": {},
        "lock_blake3": hash,
    });
    if let Some(f) = floor_13 {
        doc["parent_controls_floor"] = serde_json::to_value(f).unwrap();
    }
    doc.to_string()
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn v1_3_enums_serde_none_trap_templates_and_minimal_solo_baseline() {
    // 1. Enum rank, ordering, display, FromStr (snake_case + kebab-case), and serde.
    assert!(ExternalHostPolicy::HandsOff < ExternalHostPolicy::ReadonlyAllowed);
    assert!(ExternalHostPolicy::ReadonlyAllowed < ExternalHostPolicy::StrictGrantRequired);
    assert_eq!(ExternalHostPolicy::HandsOff.rank(), 0);
    assert_eq!(ExternalHostPolicy::ReadonlyAllowed.rank(), 1);
    assert_eq!(ExternalHostPolicy::StrictGrantRequired.rank(), 2);
    assert_eq!("hands-off".parse::<ExternalHostPolicy>().unwrap(), ExternalHostPolicy::HandsOff);
    assert_eq!(
        "readonly_allowed".parse::<ExternalHostPolicy>().unwrap(),
        ExternalHostPolicy::ReadonlyAllowed
    );
    assert_eq!(
        "strict-grant-required".parse::<ExternalHostPolicy>().unwrap(),
        ExternalHostPolicy::StrictGrantRequired
    );
    assert!("permissive".parse::<ExternalHostPolicy>().is_err());

    assert!(GitLocalWritePolicy::WorkspaceAllowed < GitLocalWritePolicy::GrantRequired);
    assert_eq!(GitLocalWritePolicy::WorkspaceAllowed.rank(), 0);
    assert_eq!(GitLocalWritePolicy::GrantRequired.rank(), 1);
    assert_eq!(
        "workspace-allowed".parse::<GitLocalWritePolicy>().unwrap(),
        GitLocalWritePolicy::WorkspaceAllowed
    );
    assert_eq!(
        "grant_required".parse::<GitLocalWritePolicy>().unwrap(),
        GitLocalWritePolicy::GrantRequired
    );
    assert!("allow_push".parse::<GitLocalWritePolicy>().is_err());

    // 2. CRITICAL SERDE TRAP #1: struct-level `#[serde(default)]` MUST NOT fill omitted v1.3
    //    fields with `Balanced` (`Some(HandsOff)` / `Some(WorkspaceAllowed)`)!
    let legacy_json = json!({
        "max_fanout_files": 25,
        "min_ast_nodes": 10,
        "min_normalized_tokens": 15,
        "quorum_two_way_door": 1,
        "quorum_one_way_door": 2,
        "allow_inline_suppressions": false,
        "egress_mode": "cloud_llm",
        "rule_severities": {},
        "required_axiom_ids": ["AX-001"]
    })
    .to_string();
    let from_json: PolicyControls = serde_json::from_str(&legacy_json).expect("parse legacy json");
    assert_eq!(from_json.external_host_policy, None);
    assert_eq!(from_json.git_local_write_policy, None);
    assert_eq!(
        from_json.effective_external_host_policy(),
        ExternalHostPolicy::StrictGrantRequired
    );
    assert_eq!(
        from_json.effective_git_local_write_policy(),
        GitLocalWritePolicy::GrantRequired
    );

    let legacy_yaml = "max_fanout_files: 30\negress_mode: cloud_llm\n";
    let from_yaml = PolicyControls::from_yaml_or_json_str(legacy_yaml).expect("parse legacy yaml");
    assert_eq!(from_yaml.external_host_policy, None);
    assert_eq!(from_yaml.git_local_write_policy, None);
    assert_eq!(
        from_yaml.effective_external_host_policy(),
        ExternalHostPolicy::StrictGrantRequired
    );
    assert_eq!(
        from_yaml.effective_git_local_write_policy(),
        GitLocalWritePolicy::GrantRequired
    );

    // 3. `materialize_v1_3_defaults()` fills ONLY `None` with fail-closed values and keeps `Some(...)`.
    let mut materialized = from_yaml.clone();
    materialized.materialize_v1_3_defaults();
    assert_eq!(
        materialized.external_host_policy,
        Some(ExternalHostPolicy::StrictGrantRequired)
    );
    assert_eq!(
        materialized.git_local_write_policy,
        Some(GitLocalWritePolicy::GrantRequired)
    );

    let mut balanced = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    assert_eq!(balanced.external_host_policy, Some(ExternalHostPolicy::HandsOff));
    assert_eq!(
        balanced.git_local_write_policy,
        Some(GitLocalWritePolicy::WorkspaceAllowed)
    );
    balanced.materialize_v1_3_defaults();
    assert_eq!(balanced.external_host_policy, Some(ExternalHostPolicy::HandsOff));
    assert_eq!(
        balanced.git_local_write_policy,
        Some(GitLocalWritePolicy::WorkspaceAllowed)
    );

    // 4. Templates & `minimal_solo_baseline`.
    let strict = PolicyControls::from_template(PolicyTemplateKind::Strict);
    assert_eq!(
        strict.external_host_policy,
        Some(ExternalHostPolicy::StrictGrantRequired)
    );
    assert_eq!(
        strict.git_local_write_policy,
        Some(GitLocalWritePolicy::GrantRequired)
    );

    let startup = PolicyControls::from_template(PolicyTemplateKind::Startup);
    assert_eq!(startup.external_host_policy, Some(ExternalHostPolicy::HandsOff));
    assert_eq!(
        startup.git_local_write_policy,
        Some(GitLocalWritePolicy::WorkspaceAllowed)
    );

    let solo = PolicyControls::minimal_solo_baseline(false, BTreeSet::new(), 1);
    assert_eq!(solo.external_host_policy, Some(ExternalHostPolicy::HandsOff));
    assert_eq!(
        solo.git_local_write_policy,
        Some(GitLocalWritePolicy::WorkspaceAllowed)
    );
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn byte_identical_v1_1_and_v1_2_verification_and_repo_path_policy_invariants() {
    let tmp = TempDirGuard::new("n1_parity");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    let const_raw = Constitution::default_profile().to_yaml_string();
    fs::write(ws.join("_genesis/constitution.yaml"), &const_raw).unwrap();
    let const_hash = Some(blake3::hash(const_raw.as_bytes()).to_hex().to_string());

    // Absent lockfile -> unlocked defaults (`HandsOff` / `WorkspaceAllowed`) and `is_empty() == true`.
    let unlocked = load_verified_repo_path_policy_fast(&ws).expect("absent lock");
    assert!(unlocked.is_empty());
    assert_eq!(unlocked.external_host_policy(), ExternalHostPolicy::HandsOff);
    assert_eq!(
        unlocked.git_local_write_policy(),
        GitLocalWritePolicy::WorkspaceAllowed
    );

    // v1.1 lockfile -> verifies byte-identically, `is_empty() == true`, fail-closed posture!
    let base_ctrl = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    let v11 = build_v1_1_json(&base_ctrl, &["org:v11".to_string()], const_hash.clone());
    fs::write(ws.join(POLICY_LOCK_FILENAME), &v11).unwrap();

    let parsed11 = verify_policy_lock_str_canonical(&v11).expect("v1.1 canonical verify");
    assert_eq!(parsed11.schema_version, POLICY_LOCK_V1_1_SCHEMA_VERSION);
    assert_eq!(parsed11.effective_controls.external_host_policy, None);
    assert_eq!(parsed11.effective_controls.git_local_write_policy, None);
    let fast11 = load_verified_repo_path_policy_fast(&ws).expect("v1.1 fast load");
    assert!(fast11.is_empty());
    assert_eq!(
        fast11.external_host_policy(),
        ExternalHostPolicy::StrictGrantRequired
    );
    assert_eq!(
        fast11.git_local_write_policy(),
        GitLocalWritePolicy::GrantRequired
    );
    let upg11 = verify_policy_lock_for_upgrade(&ws).unwrap().unwrap();
    assert!(!upg11.is_v1_2());
    assert!(!upg11.is_v1_3());

    // v1.2 lockfile (all 13 fields populated + `parent_controls_floor`) -> byte-identical BLAKE3!
    let mut v12_floor = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    v12_floor.protected_paths_tier1 = bset(&["infra/prod/**"]);
    let mut v12_ctrl = v12_floor.clone();
    v12_ctrl.protected_paths_tier2a = bset(&["migrations/**"]);
    v12_ctrl.relaxed_default_tier2a_paths = bset(&[".github/workflows/dev-*.yml"]);
    v12_ctrl.ci_block_custom_tier2a = true;
    let v12 = build_v1_2_json(
        &v12_ctrl,
        &["org:v12".to_string()],
        const_hash.clone(),
        Some(&v12_floor),
    );
    fs::write(ws.join(POLICY_LOCK_FILENAME), &v12).unwrap();

    let parsed12 = verify_policy_lock_str_canonical(&v12).expect("v1.2 canonical verify");
    assert_eq!(parsed12.schema_version, POLICY_LOCK_V1_2_SCHEMA_VERSION);
    assert_eq!(parsed12.effective_controls.external_host_policy, None);
    assert_eq!(parsed12.effective_controls.git_local_write_policy, None);
    assert_eq!(
        parsed12
            .parent_controls_floor
            .as_ref()
            .unwrap()
            .external_host_policy,
        None
    );
    assert_eq!(
        parsed12
            .parent_controls_floor
            .as_ref()
            .unwrap()
            .git_local_write_policy,
        None
    );
    assert!(verify_policy_lock_nofollow(&ws).unwrap().is_some());
    let fast12 = load_verified_repo_path_policy_fast(&ws).expect("v1.2 fast load");
    assert!(!fast12.is_empty());
    assert_eq!(
        fast12.external_host_policy(),
        ExternalHostPolicy::StrictGrantRequired
    );
    assert_eq!(
        fast12.git_local_write_policy(),
        GitLocalWritePolicy::GrantRequired
    );
    let upg12 = verify_policy_lock_for_upgrade(&ws).unwrap().unwrap();
    assert!(matches!(upg12, UpgradePolicyLockState::CurrentV1_1(_)));
    assert!(upg12.is_v1_2());
    assert!(!upg12.is_v1_3());

    // v1.2 lockfile with zero custom path fields still reports `is_empty() == true` + strict posture.
    let v12_plain = build_v1_2_json(&base_ctrl, &[], const_hash, None);
    fs::write(ws.join(POLICY_LOCK_FILENAME), &v12_plain).unwrap();
    let fast12_plain = load_verified_repo_path_policy_fast(&ws).expect("v1.2 plain fast load");
    assert!(fast12_plain.is_empty());
    assert_eq!(
        fast12_plain.external_host_policy(),
        ExternalHostPolicy::StrictGrantRequired
    );
    assert_eq!(
        fast12_plain.git_local_write_policy(),
        GitLocalWritePolicy::GrantRequired
    );

    // v1.3 lockfile seals v1.3 posture fields in BLAKE3 and reports `is_v1_2() && is_v1_3()`.
    let mut v13_ctrl = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    v13_ctrl.external_host_policy = Some(ExternalHostPolicy::ReadonlyAllowed);
    v13_ctrl.git_local_write_policy = Some(GitLocalWritePolicy::WorkspaceAllowed);
    let v13_lock = compute_policy_lock_with_parent_floor(
        &ws,
        &v13_ctrl,
        &["repo:v13".to_string()],
        Some(&base_ctrl),
    )
    .expect("compute v1.3 lock");
    assert_eq!(v13_lock.schema_version, POLICY_LOCK_SCHEMA_VERSION);
    assert_eq!(v13_lock.schema_version, "1.3");
    write_policy_lock_nofollow(&ws, &v13_lock).unwrap();
    let upg13 = verify_policy_lock_for_upgrade(&ws).unwrap().unwrap();
    assert!(upg13.is_v1_2());
    assert!(upg13.is_v1_3());
    let fast13 = load_verified_repo_path_policy_fast(&ws).expect("v1.3 fast load");
    assert!(fast13.is_empty());
    assert_eq!(
        fast13.external_host_policy(),
        ExternalHostPolicy::ReadonlyAllowed
    );
    assert_eq!(
        fast13.git_local_write_policy(),
        GitLocalWritePolicy::WorkspaceAllowed
    );

    // Tampering either v1.3 field in effective_controls or parent_controls_floor fails BLAKE3 check!
    let raw13 = fs::read_to_string(ws.join(POLICY_LOCK_FILENAME)).unwrap();
    for (section, field, bad_val) in [
        ("effective_controls", "external_host_policy", "hands_off"),
        ("effective_controls", "git_local_write_policy", "grant_required"),
        ("parent_controls_floor", "external_host_policy", "strict_grant_required"),
        ("parent_controls_floor", "git_local_write_policy", "grant_required"),
    ] {
        let mut tampered: Value = serde_json::from_str(&raw13).unwrap();
        tampered[section][field] = json!(bad_val);
        let err = verify_policy_lock_str_canonical(&tampered.to_string()).unwrap_err();
        assert!(
            err.contains("BLAKE3 mismatch"),
            "tampering {section}.{field} must fail BLAKE3: {err}"
        );
    }

    // `RepoPathPolicy::strictest_union` combines posture monotonically.
    let u = fast13.strictest_union(&fast12_plain);
    assert_eq!(
        u.external_host_policy(),
        ExternalHostPolicy::StrictGrantRequired
    );
    assert_eq!(
        u.git_local_write_policy(),
        GitLocalWritePolicy::GrantRequired
    );
    let u2 = RepoPathPolicy::empty().strictest_union(&fast13);
    assert_eq!(
        u2.external_host_policy(),
        ExternalHostPolicy::ReadonlyAllowed
    );
    assert_eq!(
        u2.git_local_write_policy(),
        GitLocalWritePolicy::WorkspaceAllowed
    );
}

#[test]
fn v1_3_smuggle_keys_rejected_in_v1_0_v1_1_and_v1_2_across_root_controls_and_floor() {
    let tmp = TempDirGuard::new("v13_smuggle");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();

    let ctrl = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    let v10 = build_v1_0_json(&ctrl, &[], None);
    let v11 = build_v1_1_json(&ctrl, &[], None);
    let v12_with_floor = build_v1_2_json(&ctrl, &[], None, Some(&ctrl));

    let smuggled: &[(&str, Value)] = &[
        ("external_host_policy", json!("hands_off")),
        ("git_local_write_policy", json!("workspace_allowed")),
    ];

    for (key, val) in smuggled {
        // 1. Schema v1.2: root, effective_controls, and parent_controls_floor
        for loc in ["root", "effective_controls", "parent_controls_floor"] {
            let mut doc: Value = serde_json::from_str(&v12_with_floor).unwrap();
            match loc {
                "root" => doc[*key] = val.clone(),
                section => doc[section][*key] = val.clone(),
            }
            let err = verify_policy_lock_str_canonical(&doc.to_string()).unwrap_err();
            assert!(
                err.contains("POLICY_TAMPER_DETECTED") && err.contains(key),
                "v1.2 {loc} smuggle `{key}` must fail closed: {err}"
            );
        }

        // 2. Schema v1.1: root, effective_controls, and parent_controls_floor
        for loc in ["root", "effective_controls", "parent_controls_floor"] {
            let mut doc: Value = serde_json::from_str(&v11).unwrap();
            match loc {
                "root" => doc[*key] = val.clone(),
                "effective_controls" => doc["effective_controls"][*key] = val.clone(),
                "parent_controls_floor" => {
                    doc["parent_controls_floor"] = json!({ (*key): val.clone() });
                }
                _ => unreachable!(),
            }
            let err = verify_policy_lock_str_canonical(&doc.to_string()).unwrap_err();
            assert!(
                err.contains("POLICY_TAMPER_DETECTED") && err.contains(key),
                "v1.1 {loc} smuggle `{key}` must fail closed: {err}"
            );
        }

        // 3. Schema v1.0 (upgrade path): root, effective_controls, and parent_controls_floor
        for loc in ["root", "effective_controls", "parent_controls_floor"] {
            let mut doc: Value = serde_json::from_str(&v10).unwrap();
            match loc {
                "root" => doc[*key] = val.clone(),
                "effective_controls" => doc["effective_controls"][*key] = val.clone(),
                "parent_controls_floor" => {
                    doc["parent_controls_floor"] = json!({ (*key): val.clone() });
                }
                _ => unreachable!(),
            }
            fs::write(ws.join(POLICY_LOCK_FILENAME), doc.to_string()).unwrap();
            let err = verify_policy_lock_for_upgrade(&ws).unwrap_err();
            assert!(
                err.contains("POLICY_TAMPER_DETECTED") && err.contains(key),
                "v1.0 {loc} smuggle `{key}` must fail closed: {err}"
            );
        }
    }
}

#[test]
fn merge_policy_ratchet_enforces_v1_3_monotonicity_and_fail_closed_none_parent() {
    let base = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    let mut ro = base.clone();
    ro.external_host_policy = Some(ExternalHostPolicy::ReadonlyAllowed);
    let mut strict_host = base.clone();
    strict_host.external_host_policy = Some(ExternalHostPolicy::StrictGrantRequired);
    let mut git_locked = base.clone();
    git_locked.git_local_write_policy = Some(GitLocalWritePolicy::GrantRequired);

    // Reflexivity across explicit and `None` controls.
    assert_eq!(merge_policy_ratchet(&base, &base).unwrap(), base);
    assert_eq!(merge_policy_ratchet(&ro, &ro).unwrap(), ro);
    let mut legacy_none = base.clone();
    legacy_none.external_host_policy = None;
    legacy_none.git_local_write_policy = None;
    assert_eq!(
        merge_policy_ratchet(&legacy_none, &legacy_none).unwrap(),
        legacy_none
    );

    // Tightening succeeds.
    assert_eq!(
        merge_policy_ratchet(&base, &ro)
            .unwrap()
            .external_host_policy,
        Some(ExternalHostPolicy::ReadonlyAllowed)
    );
    assert_eq!(
        merge_policy_ratchet(&ro, &strict_host)
            .unwrap()
            .external_host_policy,
        Some(ExternalHostPolicy::StrictGrantRequired)
    );
    assert_eq!(
        merge_policy_ratchet(&base, &git_locked)
            .unwrap()
            .git_local_write_policy,
        Some(GitLocalWritePolicy::GrantRequired)
    );

    // Relaxing fails closed.
    let err_host = merge_policy_ratchet(&strict_host, &ro).unwrap_err();
    assert!(
        err_host.iter().any(|e| e.contains("external_host_policy relaxed")),
        "{err_host:?}"
    );
    let err_host2 = merge_policy_ratchet(&ro, &base).unwrap_err();
    assert!(
        err_host2.iter().any(|e| e.contains("external_host_policy relaxed")),
        "{err_host2:?}"
    );
    let err_git = merge_policy_ratchet(&git_locked, &base).unwrap_err();
    assert!(
        err_git.iter().any(|e| e.contains("git_local_write_policy relaxed")),
        "{err_git:?}"
    );

    // CRITICAL: Legacy parent with `None` fields resolves fail-closed (`StrictGrantRequired` /
    // `GrantRequired`), so `Balanced` child (`HandsOff` / `WorkspaceAllowed`) MUST FAIL!
    let err_legacy = merge_policy_ratchet(&legacy_none, &base).unwrap_err();
    assert!(
        err_legacy
            .iter()
            .any(|e| e.contains("external_host_policy relaxed")),
        "{err_legacy:?}"
    );
    assert!(
        err_legacy
            .iter()
            .any(|e| e.contains("git_local_write_policy relaxed")),
        "{err_legacy:?}"
    );

    // Explicit materialized strict child under legacy `None` parent succeeds cleanly!
    let mut materialized = legacy_none.clone();
    materialized.materialize_v1_3_defaults();
    let ok = merge_policy_ratchet(&legacy_none, &materialized).expect("materialized satisfies None parent");
    assert_eq!(
        ok.external_host_policy,
        Some(ExternalHostPolicy::StrictGrantRequired)
    );
    assert_eq!(
        ok.git_local_write_policy,
        Some(GitLocalWritePolicy::GrantRequired)
    );

    // Compute lock smoke check on workspace.
    let tmp = TempDirGuard::new("compute_v13");
    let lock = compute_policy_lock(tmp.path(), &materialized, &["repo:test".to_string()]).unwrap();
    assert_eq!(lock.schema_version, "1.3");
}
