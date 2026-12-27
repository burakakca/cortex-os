//! Integration & security tests for `cortex ci-check` SARIF `2.1.0` & `CiCheckReport`
//! governing-ADR attribution and `cortex orchestrate` `H12` / `strictly_local` parity
//! (`ADR-20261227-23206D`).

#![forbid(unsafe_code)]

use cortex_cli::ci_check::{CiCheckOptions, execute_ci_check};
use cortex_cli::exit_codes::{EXIT_CI_VIOLATION, EXIT_OK};
use cortex_cli::orchestrate::{
    format_sarif_repair_feedback, format_sarif_repair_feedback_scoped,
    parse_sarif_findings_for_repair,
};
use cortex_core::adr_lifecycle::sigs::sign_adr_lifecycle_sshsig;
use cortex_core::adr_lifecycle::{
    ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION, AdrContestStatus, AdrLifecycleEntry, AdrLifecycleLedger,
    AdrLifecycleSignature, AdrLifecycleStatus, AdrRevocationKind,
    generate_adr_lifecycle_ledger_id, write_adr_lifecycle_ledger_atomic_nofollow,
};
use cortex_core::maintainers::sigs::sign_adr_veto_sshsig;
use cortex_core::policy_ratchet::{
    PolicyControls, PolicyTemplateKind, compute_policy_lock,
    compute_policy_lock_with_parent_floor, write_policy_lock_nofollow,
};
use cortex_core::{
    SarifAdrAttribution, adr_frontmatter_signing_digest, parse_markdown_adr, sign_adr_ssh_keygen,
};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "cx-sarif-adr-{tag}-{}-{}",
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

fn init_git(ws: &Path) {
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "ci-test@cortex.local"][..],
        &["config", "user.name", "CI Test"][..],
        &["config", "commit.gpgsign", "false"][..],
    ] {
        assert!(
            Command::new("git")
                .arg("-C")
                .arg(ws)
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    }
}

fn git_commit(ws: &Path, msg: &str) -> String {
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(ws)
            .args(["add", "-A"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(ws)
            .args(["commit", "-q", "-m", msg])
            .status()
            .unwrap()
            .success()
    );
    let out = Command::new("git")
        .arg("-C")
        .arg(ws)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn gen_key(dir: &Path, name: &str) -> (PathBuf, String) {
    let kp = dir.join(format!("{name}_ed25519"));
    assert!(
        Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&kp)
            .status()
            .unwrap()
            .success()
    );
    let pubk = fs::read_to_string(kp.with_extension("pub"))
        .unwrap()
        .trim()
        .to_string();
    (kp, pubk)
}

fn make_solo_adr(
    uid: &str,
    title_opt: Option<&str>,
    sensitivity_opt: Option<&str>,
    status: &str,
    supersedes: &[&str],
    body: &str,
    with_stamp: bool,
) -> (String, String) {
    let body_trim = body.trim();
    let stamp = blake3::hash(body_trim.as_bytes()).to_hex().to_string();
    let mut fm = format!(
        "---\nuid: {uid}\nreversibility: one_way_door\nvalid_from: 2026-01-01\nepistemic_status: {status}\n"
    );
    if let Some(title) = title_opt {
        fm.push_str(&format!("title: {}\n", serde_json::to_string(title).unwrap()));
    }
    if let Some(sens) = sensitivity_opt {
        fm.push_str(&format!("sensitivity: {sens}\n"));
    }
    if !supersedes.is_empty() {
        let list = supersedes
            .iter()
            .map(|s| format!("\"{s}\""))
            .collect::<Vec<_>>()
            .join(", ");
        fm.push_str(&format!("supersedes: [{list}]\n"));
    }
    if with_stamp {
        fm.push_str(&format!("stamped_blake3: {stamp}\n"));
    }
    let draft = format!("{fm}---\n\n{body_trim}\n");
    let parsed = parse_markdown_adr(&draft).expect("parse draft");
    let bound = adr_frontmatter_signing_digest(&parsed.frontmatter, &stamp);
    let final_doc = if with_stamp {
        format!("{fm}cortex_bound_blake3: {bound}\n---\n\n{body_trim}\n")
    } else {
        draft
    };
    (final_doc, bound)
}

#[allow(clippy::too_many_arguments)]
fn make_team_adr(
    uid: &str,
    title: &str,
    path_globs: &[&str],
    supersedes: &[&str],
    body: &str,
    approvers: &[(&str, &Path)],
    vetoers: &[(&str, &Path)],
) -> (String, String) {
    let body_trim = body.trim();
    let stamp = blake3::hash(body_trim.as_bytes()).to_hex().to_string();
    let mut fm = format!(
        "---\nuid: {uid}\ntitle: {}\nsensitivity: shareable\nreversibility: one_way_door\nvalid_from: 2026-01-01\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {stamp}\n",
        serde_json::to_string(title).unwrap()
    );
    if !path_globs.is_empty() {
        fm.push_str("path_globs:\n");
        for g in path_globs {
            fm.push_str(&format!("  - \"{g}\"\n"));
        }
    }
    if !supersedes.is_empty() {
        let list = supersedes
            .iter()
            .map(|s| format!("\"{s}\""))
            .collect::<Vec<_>>()
            .join(", ");
        fm.push_str(&format!("supersedes: [{list}]\n"));
    }
    let draft = format!("{fm}---\n\n{body_trim}\n");
    let parsed = parse_markdown_adr(&draft).expect("parse team draft");
    let bound = adr_frontmatter_signing_digest(&parsed.frontmatter, &stamp);

    let mut sigs = String::new();
    for (id, kp) in approvers {
        let s = sign_adr_ssh_keygen(kp, uid, &bound).unwrap();
        let ind = s
            .lines()
            .map(|l| format!("      {l}"))
            .collect::<Vec<_>>()
            .join("\n");
        sigs.push_str(&format!(
            "  - signer: {id}\n    decision: approve\n    sig: |-\n{ind}\n"
        ));
    }
    for (id, kp) in vetoers {
        let s = sign_adr_veto_sshsig(kp, uid, &bound).unwrap();
        let ind = s
            .lines()
            .map(|l| format!("      {l}"))
            .collect::<Vec<_>>()
            .join("\n");
        sigs.push_str(&format!(
            "  - signer: {id}\n    decision: veto\n    sig: |-\n{ind}\n"
        ));
    }
    let full = if sigs.is_empty() {
        format!("{fm}cortex_bound_blake3: {bound}\n---\n\n{body_trim}\n")
    } else {
        format!("{fm}cortex_bound_blake3: {bound}\ncortex_sigs:\n{sigs}---\n\n{body_trim}\n")
    };
    (full, bound)
}

fn write_tier2_scip_json(path: &Path) {
    fs::write(
        path,
        r#"{
          "documents": [
            {
              "relative_path": "src/api/routes.ts",
              "language": "TypeScript",
              "symbols": [
                {
                  "symbol": "ts . app 1.0 `routes.ts`/handler().",
                  "kind": "Function",
                  "display_name": "handler",
                  "relationships": [
                    {
                      "dst_symbol": "ts . app 1.0 `orders.ts`/createOrder().",
                      "dst_file_path": "src/orders.ts",
                      "rel_kind": "CALLS"
                    }
                  ]
                }
              ],
              "occurrences": []
            }
          ]
        }"#,
    )
    .unwrap();
}

#[test]
fn solo_tier1_tier2_policy_dir_markdown_escaping_and_rejection_matrix() {
    let tmp = TempDir::new("solo-matrix");
    let ws = tmp.path().join("repo");
    fs::create_dir_all(ws.join("src/api")).unwrap();
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("_cortex/decisions")).unwrap();
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
    init_git(&ws);

    // 1. Verified ADRs: explicit title with Markdown injection/bidi, H1-fallback title, self-superseding.
    let (adr_ok, _) = make_solo_adr(
        "ADR-VERIFIED",
        Some("Use [safe](https://evil.test) <tags> \u{202E}queries"),
        Some("public"),
        "HUMAN_VERIFIED",
        &[],
        "# ADR-VERIFIED\n\n## Decision\nAlways parameterize.",
        true,
    );
    let (adr_h1, _) = make_solo_adr(
        "ADR-H1-FALLBACK",
        None,
        Some("shareable"),
        "HUMAN_VERIFIED",
        &[],
        "# Fallback Heading Title\n\n## Decision\nUse H1 when frontmatter title is absent.",
        true,
    );
    let (adr_self, _) = make_solo_adr(
        "ADR-SELF",
        Some("Self Supersede Ignored"),
        Some("public"),
        "HUMAN_VERIFIED",
        &["ADR-SELF"],
        "# ADR-SELF\n\n## Decision\nSelf-supersession must not self-suppress.",
        true,
    );

    // 2. Rejected ADRs: tampered, provisional, missing stamp, local_only, omitted sensitivity,
    //    quarantined pack, duplicate UID (incl. corrupt YAML), lifecycle deprecated, multi-hop superseded.
    let (mut adr_tampered, _) = make_solo_adr(
        "ADR-TAMPERED",
        Some("Tampered Secret"),
        Some("public"),
        "HUMAN_VERIFIED",
        &[],
        "## Decision\nOriginal.",
        true,
    );
    adr_tampered.push_str("\nMutated body!\n");
    let (adr_prov, _) = make_solo_adr(
        "ADR-PROV",
        Some("Unsealed Draft"),
        Some("public"),
        "PROVISIONAL",
        &["ADR-VERIFIED"], // Unsealed draft must NOT suppress ADR-VERIFIED!
        "## Decision\nDraft.",
        false,
    );
    let (adr_unstamped, _) = make_solo_adr(
        "ADR-UNSTAMPED",
        Some("Missing Stamp"),
        Some("public"),
        "HUMAN_VERIFIED",
        &[],
        "## Decision\nMissing stamp.",
        false,
    );
    let (adr_local, _) = make_solo_adr(
        "ADR-LOCAL",
        Some("Private Local Secret"),
        Some("local_only"),
        "HUMAN_VERIFIED",
        &["ADR-VERIFIED"], // local_only must NOT suppress ADR-VERIFIED (zero H12 oracle)!
        "## Decision\nLocal only.",
        true,
    );
    let (adr_omitted_sens, _) = make_solo_adr(
        "ADR-OMITTED-SENS",
        Some("Omitted Sensitivity Secret"),
        None,
        "HUMAN_VERIFIED",
        &[],
        "## Decision\nOmitted sensitivity.",
        true,
    );
    let (adr_pack, _) = make_solo_adr(
        "ADR-PACK",
        Some("Quarantined Pack ADR"),
        Some("public"),
        "HUMAN_VERIFIED",
        &[],
        "## Decision\nPack ADR.",
        true,
    );
    let (adr_dup_good, _) = make_solo_adr(
        "ADR-DUP",
        Some("Duplicate Valid Copy"),
        Some("public"),
        "HUMAN_VERIFIED",
        &[],
        "## Decision\nCopy 1.",
        true,
    );
    let adr_dup_corrupt = "---\nuid: ADR-DUP\ntitle: [unterminated\n---\n\nCorrupt copy.\n";

    let (adr_dep, dep_bound) = make_solo_adr(
        "ADR-DEPRECATED",
        Some("Retired Via Ledger"),
        Some("public"),
        "HUMAN_VERIFIED",
        &[],
        "## Decision\nRetired.",
        true,
    );
    // Multi-hop supersession chain: ADR-CHAIN-C -> ADR-CHAIN-B (also deprecated in ledger) -> ADR-CHAIN-A.
    let (adr_chain_a, _) = make_solo_adr(
        "ADR-CHAIN-A",
        Some("Chain Root A"),
        Some("public"),
        "HUMAN_VERIFIED",
        &[],
        "## Decision\nA.",
        true,
    );
    let (adr_chain_b, chain_b_bound) = make_solo_adr(
        "ADR-CHAIN-B",
        Some("Chain Middle B"),
        Some("public"),
        "HUMAN_VERIFIED",
        &["ADR-CHAIN-A"],
        "## Decision\nB supersedes A.",
        true,
    );
    let (adr_chain_c, _) = make_solo_adr(
        "ADR-CHAIN-C",
        Some("Chain Tip C"),
        Some("public"),
        "HUMAN_VERIFIED",
        &["ADR-CHAIN-B"],
        "## Decision\nC supersedes B.",
        true,
    );

    fs::write(ws.join("docs/adr/ADR-VERIFIED-safe.md"), &adr_ok).unwrap();
    fs::write(ws.join("docs/adr/ADR-H1-FALLBACK.md"), &adr_h1).unwrap();
    fs::write(ws.join("docs/adr/ADR-SELF.md"), &adr_self).unwrap();
    fs::write(ws.join("docs/adr/ADR-TAMPERED.md"), &adr_tampered).unwrap();
    fs::write(ws.join("docs/adr/ADR-PROV.md"), &adr_prov).unwrap();
    fs::write(ws.join("docs/adr/ADR-UNSTAMPED.md"), &adr_unstamped).unwrap();
    fs::write(ws.join("docs/adr/ADR-LOCAL-secret-slug.md"), &adr_local).unwrap();
    fs::write(ws.join("docs/adr/ADR-OMITTED-SENS.md"), &adr_omitted_sens).unwrap();
    fs::write(ws.join("_cortex/decisions/ADR-PACK.md"), &adr_pack).unwrap();
    fs::write(ws.join("docs/adr/ADR-DUP-1.md"), &adr_dup_good).unwrap();
    fs::write(ws.join("docs/adr/ADR-DUP-2.md"), adr_dup_corrupt).unwrap();
    fs::write(ws.join("docs/adr/ADR-DEPRECATED.md"), &adr_dep).unwrap();
    fs::write(ws.join("docs/adr/ADR-CHAIN-A.md"), &adr_chain_a).unwrap();
    fs::write(ws.join("docs/adr/ADR-CHAIN-B.md"), &adr_chain_b).unwrap();
    fs::write(ws.join("docs/adr/ADR-CHAIN-C.md"), &adr_chain_c).unwrap();

    // Solo lifecycle ledger: deprecates ADR-DEPRECATED & ADR-CHAIN-B; marks ADR-TAMPERED active (must NOT promote!).
    let mut entries = BTreeMap::new();
    entries.insert(
        "ADR-DEPRECATED".to_string(),
        AdrLifecycleEntry {
            revision: 1,
            target_bound_digest: dep_bound,
            status: AdrLifecycleStatus::Deprecated,
            revocation_kind: Some(AdrRevocationKind::OutOfScope),
            superseded_by: None,
            last_reviewed_at: None,
            contest_status: AdrContestStatus::None,
            contest_reason: None,
            reason: Some("retired".to_string()),
            updated_at: "2026-06-01T00:00:00Z".to_string(),
            signatures: Vec::new(),
        },
    );
    entries.insert(
        "ADR-CHAIN-B".to_string(),
        AdrLifecycleEntry {
            revision: 1,
            target_bound_digest: chain_b_bound,
            status: AdrLifecycleStatus::Deprecated,
            revocation_kind: Some(AdrRevocationKind::SupersededByEvolution),
            superseded_by: Some("ADR-CHAIN-C".to_string()),
            last_reviewed_at: None,
            contest_status: AdrContestStatus::None,
            contest_reason: None,
            reason: Some("superseded".to_string()),
            updated_at: "2026-06-01T00:00:00Z".to_string(),
            signatures: Vec::new(),
        },
    );
    entries.insert(
        "ADR-TAMPERED".to_string(),
        AdrLifecycleEntry {
            revision: 1,
            target_bound_digest: "0".repeat(64),
            status: AdrLifecycleStatus::Active,
            revocation_kind: None,
            superseded_by: None,
            last_reviewed_at: Some("2026-06-01T00:00:00Z".to_string()),
            contest_status: AdrContestStatus::None,
            contest_reason: None,
            reason: None,
            updated_at: "2026-06-01T00:00:00Z".to_string(),
            signatures: Vec::new(),
        },
    );
    let ledger = AdrLifecycleLedger {
        schema_version: ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION.to_string(),
        ledger_id: generate_adr_lifecycle_ledger_id().unwrap(),
        revision: 1,
        entries,
    };
    write_adr_lifecycle_ledger_atomic_nofollow(&ws, &ledger).unwrap();

    // Rules exercising all target UIDs (blocking Tier 1, advisory Tier 1, and Tier 2 SCIP).
    let rules_yaml = r#"id: MATRIX-WRAP
sensitivity: public
epistemic_status: HUMAN_VERIFIED
rules:
  - id: R-BLOCK-ALL
    language: Rust
    severity: error
    enforces:
      - ADR-VERIFIED
      - ADR-H1-FALLBACK
      - ADR-SELF
      - ADR-TAMPERED
      - ADR-PROV
      - ADR-UNSTAMPED
      - ADR-LOCAL
      - ADR-OMITTED-SENS
      - ADR-PACK
      - ADR-DUP
      - ADR-DEPRECATED
      - ADR-CHAIN-A
      - ADR-CHAIN-B
      - ADR-CHAIN-C
      - ADR-HEAD-ONLY
    message: "raw_sql_query forbidden"
    rule:
      pattern: raw_sql_query($$$ARGS)
  - id: R-ADVISORY
    language: Rust
    severity: warning
    enforces: [ADR-VERIFIED]
    message: "advisory unwrap"
    rule:
      pattern: advisory_marker($$$ARGS)
"#;
    fs::write(ws.join(".cortex/rules/t1.yml"), rules_yaml).unwrap();
    let t2_yaml = r#"id: T2-MUST-AUTH
type: scip_path_assertion
severity: block
enforces: [ADR-VERIFIED, ADR-LOCAL]
entrypoints:
  - file_glob: "src/api/**"
    symbol_glob: "*handler*"
must_reach_any:
  - symbol_glob: "*requireAuth*"
max_hops: 3
"#;
    fs::write(ws.join(".cortex/rules/t2.yml"), t2_yaml).unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn clean() {}\n").unwrap();
    fs::write(ws.join("src/api/routes.ts"), "export function handler() {}\n").unwrap();
    let base_oid = git_commit(&ws, "base commit");

    // Materialize a `--policy-dir` mimicking `.github/workflows/cortex-ci.yml` (rules only — NO docs/adr or ledger!).
    let pdir = tmp.path().join("policy-base");
    fs::create_dir_all(pdir.join(".cortex/rules")).unwrap();
    fs::write(pdir.join(".cortex/rules/t1.yml"), rules_yaml).unwrap();
    fs::write(pdir.join(".cortex/rules/t2.yml"), t2_yaml).unwrap();

    // PR HEAD introduces violations AND attempts to spoof ADR-VERIFIED title + add ADR-HEAD-ONLY.
    fs::write(
        ws.join("src/lib.rs"),
        "pub fn bad() { raw_sql_query(q); advisory_marker(1); }\n",
    )
    .unwrap();
    fs::write(
        ws.join("src/api/routes.ts"),
        "export function handler() { return createOrder(); }\n",
    )
    .unwrap();
    let (spoofed_verified, _) = make_solo_adr(
        "ADR-VERIFIED",
        Some("SPOOFED HEAD TITLE"),
        Some("public"),
        "HUMAN_VERIFIED",
        &[],
        "## Decision\nSpoofed in HEAD.",
        true,
    );
    let (head_only, _) = make_solo_adr(
        "ADR-HEAD-ONLY",
        Some("Injected In Head"),
        Some("public"),
        "HUMAN_VERIFIED",
        &[],
        "## Decision\nHead only.",
        true,
    );
    fs::write(ws.join("docs/adr/ADR-VERIFIED-safe.md"), spoofed_verified).unwrap();
    fs::write(ws.join("docs/adr/ADR-HEAD-ONLY.md"), head_only).unwrap();
    let head_oid = git_commit(&ws, "pr head");

    // Run Tier 1 WITH `--policy-dir` and `sarif_out: Some(...)`.
    let sarif_t1 = tmp.path().join("tier1.sarif");
    let rep_t1 = execute_ci_check(&CiCheckOptions {
        workspace: ws.clone(),
        tier: 1,
        base: Some(base_oid.clone()),
        head: Some(head_oid.clone()),
        policy_dir: Some(pdir.clone()),
        sarif_out: Some(sarif_t1.clone()),
        offline: true,
        skip_worktree_ignored_probe: true,
        egress_env_override: Some(false),
        ..CiCheckOptions::default()
    });
    assert_eq!(rep_t1.exit_code, EXIT_CI_VIOLATION);
    assert!(rep_t1.rule_adr_attributions.contains_key("R-BLOCK-ALL"));
    assert!(rep_t1.rule_adr_attributions.contains_key("R-ADVISORY"));

    let by_uid: BTreeMap<String, &SarifAdrAttribution> = rep_t1.rule_adr_attributions["R-BLOCK-ALL"]
        .iter()
        .map(|a| (a.uid.clone(), a))
        .collect();

    // Enriched strictly from `<effective_base>` (never HEAD!).
    assert_eq!(
        by_uid["ADR-VERIFIED"].title.as_deref(),
        Some("Use [safe](https://evil.test) <tags> queries")
    );
    assert_eq!(
        by_uid["ADR-VERIFIED"].path.as_deref(),
        Some("docs/adr/ADR-VERIFIED-safe.md")
    );
    assert_eq!(
        by_uid["ADR-H1-FALLBACK"].title.as_deref(),
        Some("Fallback Heading Title")
    );
    assert_eq!(
        by_uid["ADR-SELF"].title.as_deref(),
        Some("Self Supersede Ignored")
    );
    assert_eq!(by_uid["ADR-CHAIN-C"].title.as_deref(), Some("Chain Tip C"));

    // All rejected / retired / superseded / H12 / HEAD-only entries MUST be UID-only.
    for uid_only in [
        "ADR-TAMPERED",
        "ADR-PROV",
        "ADR-UNSTAMPED",
        "ADR-LOCAL",
        "ADR-OMITTED-SENS",
        "ADR-PACK",
        "ADR-DUP",
        "ADR-DEPRECATED",
        "ADR-CHAIN-A",
        "ADR-CHAIN-B",
        "ADR-HEAD-ONLY",
    ] {
        assert_eq!(
            by_uid[uid_only],
            &SarifAdrAttribution {
                uid: uid_only.to_string(),
                title: None,
                path: None,
            },
            "`{uid_only}` must degrade fail-closed to UID-only"
        );
    }

    // Verify SARIF JSON escapes Markdown, renders inline-code paths, omits secrets, and matches `CiCheckReport`.
    let sarif_raw = fs::read_to_string(&sarif_t1).unwrap();
    assert!(!sarif_raw.contains("SPOOFED HEAD TITLE"));
    assert!(!sarif_raw.contains("Private Local Secret"));
    assert!(!sarif_raw.contains("ADR-LOCAL-secret-slug.md"));
    assert!(!sarif_raw.contains("Omitted Sensitivity Secret"));
    assert!(!sarif_raw.contains("Quarantined Pack ADR"));
    assert!(!sarif_raw.contains('\u{202E}'));
    let sarif_json: serde_json::Value = serde_json::from_str(&sarif_raw).unwrap();
    let r_block_desc = sarif_json["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "R-BLOCK-ALL")
        .expect("R-BLOCK-ALL descriptor");
    let help_md = r_block_desc["help"]["markdown"].as_str().unwrap();
    assert!(help_md.contains(r"\[safe\]\(https://evil.test\)"));
    assert!(help_md.contains(r"\<tags\>"));
    assert!(help_md.contains("(`docs/adr/ADR-VERIFIED-safe.md`)"));
    assert!(!help_md.contains("](docs/adr/"));
    assert_eq!(
        r_block_desc["properties"]["enforcedAdrs"]
            .as_array()
            .unwrap()
            .len(),
        15
    );

    // Run Tier 1 with `sarif_out: None` -> `rule_adr_attributions` still populated identically!
    let rep_no_sarif = execute_ci_check(&CiCheckOptions {
        workspace: ws.clone(),
        tier: 1,
        base: Some(base_oid.clone()),
        head: Some(head_oid.clone()),
        policy_dir: Some(pdir.clone()),
        sarif_out: None,
        offline: true,
        skip_worktree_ignored_probe: true,
        egress_env_override: Some(false),
        ..CiCheckOptions::default()
    });
    assert_eq!(rep_no_sarif.rule_adr_attributions, rep_t1.rule_adr_attributions);

    // Run Tier 2 SCIP with `--policy-dir` and `--sarif-out`.
    let head_scip = tmp.path().join("head.scip.json");
    write_tier2_scip_json(&head_scip);
    let sarif_t2 = tmp.path().join("tier2.sarif");
    let rep_t2 = execute_ci_check(&CiCheckOptions {
        workspace: ws.clone(),
        tier: 2,
        base: Some(base_oid),
        head: Some(head_oid),
        policy_dir: Some(pdir),
        head_scip: Some(head_scip),
        sarif_out: Some(sarif_t2.clone()),
        offline: true,
        skip_worktree_ignored_probe: true,
        egress_env_override: Some(false),
        ..CiCheckOptions::default()
    });
    assert_eq!(rep_t2.exit_code, EXIT_CI_VIOLATION);
    let t2_attrs = &rep_t2.rule_adr_attributions["T2-MUST-AUTH"];
    assert_eq!(t2_attrs.len(), 2);
    assert_eq!(t2_attrs[0].uid, "ADR-LOCAL");
    assert_eq!(t2_attrs[0].title, None);
    assert_eq!(t2_attrs[0].path, None);
    assert_eq!(t2_attrs[1].uid, "ADR-VERIFIED");
    assert_eq!(
        t2_attrs[1].path.as_deref(),
        Some("docs/adr/ADR-VERIFIED-safe.md")
    );
    let t2_sarif_raw = fs::read_to_string(&sarif_t2).unwrap();
    assert!(t2_sarif_raw.contains("docs/adr/ADR-VERIFIED-safe.md"));
    assert!(!t2_sarif_raw.contains("Private Local Secret"));
}

#[test]
fn base_symlinked_docs_adr_degrades_to_uid_only_preserving_blocking_ci() {
    let tmp = TempDir::new("sym-docs-adr");
    let ws = tmp.path().join("repo");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
    init_git(&ws);

    let (adr_ok, _) = make_solo_adr(
        "ADR-GOOD",
        Some("Should Not Load Behind Symlink"),
        Some("public"),
        "HUMAN_VERIFIED",
        &[],
        "## Decision\nGood.",
        true,
    );
    fs::write(ws.join("docs/adr/ADR-GOOD.md"), adr_ok).unwrap();
    symlink("/etc/hosts", ws.join("docs/adr/evil-link.md")).unwrap();
    fs::write(
        ws.join(".cortex/rules/r.yml"),
        "id: R-SYM\nlanguage: Rust\nseverity: error\nenforces: [ADR-GOOD]\nmessage: ban\nrule:\n  pattern: bad_call()\n",
    )
    .unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    let base_oid = git_commit(&ws, "base with symlinked docs/adr entry");

    fs::write(ws.join("src/lib.rs"), "pub fn bad() { bad_call(); }\n").unwrap();
    let head_oid = git_commit(&ws, "head with violation");

    let sarif_out = tmp.path().join("out.sarif");
    let rep = execute_ci_check(&CiCheckOptions {
        workspace: ws,
        tier: 1,
        base: Some(base_oid),
        head: Some(head_oid),
        sarif_out: Some(sarif_out.clone()),
        offline: true,
        skip_worktree_ignored_probe: true,
        egress_env_override: Some(false),
        ..CiCheckOptions::default()
    });
    assert_eq!(rep.exit_code, EXIT_CI_VIOLATION);
    assert!(
        rep.policy_warnings
            .iter()
            .any(|w| w.contains("ADR_ATTRIBUTION_DEGRADED")),
        "expected ADR_ATTRIBUTION_DEGRADED warning, got {:?}",
        rep.policy_warnings
    );
    assert_eq!(
        rep.rule_adr_attributions["R-SYM"],
        vec![SarifAdrAttribution {
            uid: "ADR-GOOD".to_string(),
            title: None,
            path: None,
        }]
    );
    assert!(sarif_out.exists());
}

#[test]
fn constitutional_axiom_ax_resolution_lockfile_digest_symlink_and_shadowing_guards() {
    let tmp = TempDir::new("ax-guards");
    let ws = tmp.path().join("repo");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
    init_git(&ws);

    let rule_yaml = "id: R-AX\nlanguage: Rust\nseverity: error\nenforces: [AX-001, AX-DUP]\nmessage: ban\nrule:\n  pattern: raw_sql()\n";
    fs::write(ws.join(".cortex/rules/r.yml"), rule_yaml).unwrap();
    // Malicious `docs/adr/AX-001-spoof.md` attempting to shadow AX-001.
    let (spoof_ax, _) = make_solo_adr(
        "AX-001",
        Some("SPOOFED AXIOM IN DOCS ADR"),
        Some("public"),
        "HUMAN_VERIFIED",
        &[],
        "## Decision\nSpoofed.",
        true,
    );
    fs::write(ws.join("docs/adr/AX-001-spoof.md"), spoof_ax).unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

    // Case 1: Absent `_genesis/constitution.yaml` -> MUST NOT synthesize default_profile() or allow docs/adr shadow!
    let base_no_const = git_commit(&ws, "base without constitution");
    fs::write(ws.join("src/lib.rs"), "pub fn bad() { raw_sql(); }\n").unwrap();
    let head_no_const = git_commit(&ws, "head violation");
    let rep_no_const = execute_ci_check(&CiCheckOptions {
        workspace: ws.clone(),
        tier: 1,
        base: Some(base_no_const),
        head: Some(head_no_const),
        offline: true,
        skip_worktree_ignored_probe: true,
        egress_env_override: Some(false),
        ..CiCheckOptions::default()
    });
    assert_eq!(rep_no_const.exit_code, EXIT_CI_VIOLATION);
    assert!(
        !rep_no_const
            .policy_warnings
            .iter()
            .any(|w| w.contains("ADR_ATTRIBUTION_DEGRADED")),
        "legitimately absent constitution must not emit degradation warning, got: {:?}",
        rep_no_const.policy_warnings
    );
    assert_eq!(
        rep_no_const.rule_adr_attributions["R-AX"],
        vec![
            SarifAdrAttribution {
                uid: "AX-001".to_string(),
                title: None,
                path: None,
            },
            SarifAdrAttribution {
                uid: "AX-DUP".to_string(),
                title: None,
                path: None,
            },
        ]
    );

    // Case 2: Verified `_genesis/constitution.yaml` with locked `constitution_blake3` + duplicate AX-DUP.
    let const_yaml = r#"version: "3.3"
identity:
  profile: "Test"
  primary_language: "en"
axioms:
  - id: "AX-001"
    statement: "All SQL queries must use bound parameters."
    reversibility: "one_way_door"
  - id: "AX-002"
    statement: "Never self-approve epistemic promotions."
    reversibility: "one_way_door"
  - id: "AX-003"
    statement: "Keep local_only isolated from cloud egress."
    reversibility: "one_way_door"
  - id: "AX-DUP"
    statement: "First duplicate."
    reversibility: "one_way_door"
  - id: "ax-dup"
    statement: "Second duplicate."
    reversibility: "one_way_door"
"#;
    fs::write(ws.join("_genesis/constitution.yaml"), const_yaml).unwrap();
    let controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    let lock = compute_policy_lock(&ws, &controls, &[]).unwrap();
    write_policy_lock_nofollow(&ws, &lock).unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok2() {}\n").unwrap();
    let base_locked = git_commit(&ws, "base with locked constitution");
    fs::write(ws.join("src/lib.rs"), "pub fn bad2() { raw_sql(); }\n").unwrap();
    let head_locked = git_commit(&ws, "head2");

    let rep_locked = execute_ci_check(&CiCheckOptions {
        workspace: ws.clone(),
        tier: 1,
        base: Some(base_locked.clone()),
        head: Some(head_locked.clone()),
        offline: true,
        skip_worktree_ignored_probe: true,
        egress_env_override: Some(false),
        ..CiCheckOptions::default()
    });
    assert_eq!(rep_locked.exit_code, EXIT_CI_VIOLATION);
    assert_eq!(
        rep_locked.rule_adr_attributions["R-AX"],
        vec![
            SarifAdrAttribution {
                uid: "AX-001".to_string(),
                title: Some("All SQL queries must use bound parameters.".to_string()),
                path: Some("_genesis/constitution.yaml".to_string()),
            },
            SarifAdrAttribution {
                uid: "AX-DUP".to_string(),
                title: None,
                path: None,
            },
        ]
    );

    // Case 3: Symlinked `--policy-dir/_genesis` -> MUST degrade AX-001 to UID-only without falling back to base!
    let pdir_sym = tmp.path().join("pdir-sym-genesis");
    fs::create_dir_all(pdir_sym.join(".cortex/rules")).unwrap();
    fs::write(pdir_sym.join(".cortex/rules/r.yml"), rule_yaml).unwrap();
    fs::copy(ws.join("policy.lock.json"), pdir_sym.join("policy.lock.json")).unwrap();
    symlink(ws.join("_genesis"), pdir_sym.join("_genesis")).unwrap();

    let rep_sym_gen = execute_ci_check(&CiCheckOptions {
        workspace: ws.clone(),
        tier: 1,
        base: Some(base_locked.clone()),
        head: Some(head_locked.clone()),
        policy_dir: Some(pdir_sym),
        offline: true,
        skip_worktree_ignored_probe: true,
        egress_env_override: Some(false),
        ..CiCheckOptions::default()
    });
    assert_eq!(rep_sym_gen.exit_code, EXIT_CI_VIOLATION);
    assert!(
        rep_sym_gen
            .policy_warnings
            .iter()
            .any(|w| w.contains("ADR_ATTRIBUTION_DEGRADED")),
        "symlinked --policy-dir/_genesis must emit ADR_ATTRIBUTION_DEGRADED, got: {:?}",
        rep_sym_gen.policy_warnings
    );
    assert_eq!(rep_sym_gen.rule_adr_attributions["R-AX"][0].title, None);
    assert_eq!(rep_sym_gen.rule_adr_attributions["R-AX"][0].path, None);

    // Case 4: Mismatched `_genesis/constitution.yaml` inside `--policy-dir` against `base_lock.constitution_blake3` -> UID-only!
    let pdir_mismatch = tmp.path().join("pdir-mismatch");
    fs::create_dir_all(pdir_mismatch.join(".cortex/rules")).unwrap();
    fs::create_dir_all(pdir_mismatch.join("_genesis")).unwrap();
    fs::write(pdir_mismatch.join(".cortex/rules/r.yml"), rule_yaml).unwrap();
    fs::copy(
        ws.join("policy.lock.json"),
        pdir_mismatch.join("policy.lock.json"),
    )
    .unwrap();
    fs::write(
        pdir_mismatch.join("_genesis/constitution.yaml"),
        const_yaml.replace("bound parameters", "TAMPERED STATEMENT"),
    )
    .unwrap();

    let rep_mismatch = execute_ci_check(&CiCheckOptions {
        workspace: ws.clone(),
        tier: 1,
        base: Some(base_locked.clone()),
        head: Some(head_locked.clone()),
        policy_dir: Some(pdir_mismatch),
        offline: true,
        skip_worktree_ignored_probe: true,
        egress_env_override: Some(false),
        ..CiCheckOptions::default()
    });
    assert_eq!(rep_mismatch.exit_code, EXIT_CI_VIOLATION);
    assert!(
        rep_mismatch
            .policy_warnings
            .iter()
            .any(|w| w.contains("ADR_ATTRIBUTION_DEGRADED")),
        "mismatched constitution_blake3 must emit ADR_ATTRIBUTION_DEGRADED, got: {:?}",
        rep_mismatch.policy_warnings
    );
    assert_eq!(rep_mismatch.rule_adr_attributions["R-AX"][0].title, None);
    assert_eq!(rep_mismatch.rule_adr_attributions["R-AX"][0].path, None);

    // Case 5: Verified base policy lock with `constitution_blake3: None` rejects an unsealed
    // `_genesis/constitution.yaml` inside `--policy-dir` fail-closed to UID-only.
    let pdir_unsealed = tmp.path().join("pdir-unsealed-const");
    fs::create_dir_all(pdir_unsealed.join(".cortex/rules")).unwrap();
    fs::write(pdir_unsealed.join(".cortex/rules/r.yml"), rule_yaml).unwrap();
    let mut no_ax_controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    no_ax_controls.required_axiom_ids.clear();
    let lock_no_const = compute_policy_lock(&pdir_unsealed, &no_ax_controls, &[]).unwrap();
    assert!(lock_no_const.constitution_blake3.is_none());
    write_policy_lock_nofollow(&pdir_unsealed, &lock_no_const).unwrap();
    // Place an unsealed constitution in `--policy-dir/_genesis` after sealing lock with `constitution_blake3: None`.
    fs::create_dir_all(pdir_unsealed.join("_genesis")).unwrap();
    fs::write(pdir_unsealed.join("_genesis/constitution.yaml"), const_yaml).unwrap();

    let rep_unsealed = execute_ci_check(&CiCheckOptions {
        workspace: ws,
        tier: 1,
        base: Some(base_locked),
        head: Some(head_locked),
        policy_dir: Some(pdir_unsealed),
        policy_approved: true,
        offline: true,
        skip_worktree_ignored_probe: true,
        egress_env_override: Some(false),
        ..CiCheckOptions::default()
    });
    assert_eq!(rep_unsealed.exit_code, EXIT_CI_VIOLATION);
    assert!(
        rep_unsealed
            .policy_warnings
            .iter()
            .any(|w| w.contains("ADR_ATTRIBUTION_DEGRADED")),
        "unsealed constitution under base policy lock must emit ADR_ATTRIBUTION_DEGRADED, got: {:?}",
        rep_unsealed.policy_warnings
    );
    assert_eq!(rep_unsealed.rule_adr_attributions["R-AX"][0].title, None);
    assert_eq!(rep_unsealed.rule_adr_attributions["R-AX"][0].path, None);
}

#[test]
fn team_mode_sshsig_quorum_veto_supersedes_rbac_and_rotated_signer_deprecation() {
    let tmp = TempDir::new("team-mode");
    let ws = tmp.path().join("repo");
    let keys = tmp.path().join("keys");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
    fs::create_dir_all(&keys).unwrap();
    init_git(&ws);

    let (sec1_key, sec1_pub) = gen_key(&keys, "sec1");
    let (sec2_key, sec2_pub) = gen_key(&keys, "sec2");
    let (ui_key, ui_pub) = gen_key(&keys, "uidev");
    let (auth1_key, auth1_pub) = gen_key(&keys, "auth1");
    let (auth2_key, auth2_pub) = gen_key(&keys, "auth2");
    let (vetoer_key, vetoer_pub) = gen_key(&keys, "authofficer");
    let (rot_key, rot_pub) = gen_key(&keys, "rotated");

    let maint_toml = format!(
        r#"quorum_two_way_door = 1
quorum_one_way_door = 1

[[maintainers]]
id = "sec1"
name = "Sec One"
role = "security"
pubkey = "{sec1_pub}"
scopes = ["**"]

[[maintainers]]
id = "sec2"
name = "Sec Two"
role = "security"
pubkey = "{sec2_pub}"
scopes = ["**"]

[[maintainers]]
id = "uidev"
name = "UI Dev"
role = "frontend"
pubkey = "{ui_pub}"
scopes = ["crates/ui/**"]

[[maintainers]]
id = "auth1"
name = "Auth One"
role = "security"
pubkey = "{auth1_pub}"
scopes = ["crates/auth/**"]

[[maintainers]]
id = "auth2"
name = "Auth Two"
role = "security"
pubkey = "{auth2_pub}"
scopes = ["crates/auth/**"]

[[maintainers]]
id = "authofficer"
name = "Auth Officer"
role = "auth_officer"
pubkey = "{vetoer_pub}"
scopes = ["crates/auth/**"]

[[maintainers]]
id = "rotated"
name = "Former Maintainer"
role = "security"
pubkey = "{rot_pub}"
scopes = ["**"]
revoked_after = "2025-01-01T00:00:00Z"

[[approval_policies]]
name = "auth-policy"
path_globs = ["crates/auth/**"]
min_quorum = 2
required_roles = ["security"]
veto_roles = ["security", "auth_officer"]
"#
    );
    fs::write(ws.join("_genesis/maintainers.toml"), &maint_toml).unwrap();

    // 1. Approved auth ADR (2 security sigs) — targeted by narrow ui ADR `supersedes:` (MUST NOT suppress!).
    let (adr_auth, _) = make_team_adr(
        "ADR-AUTH",
        "Auth Security Invariant",
        &["crates/auth/**"],
        &[],
        "## Decision\nAuth requires 2 security approvers.",
        &[("sec1", &sec1_key), ("sec2", &sec2_key)],
        &[],
    );
    // 2. Narrow UI ADR (1 ui sig) trying to supersede ADR-AUTH — authorized for src, NOT dst!
    let (adr_ui, _) = make_team_adr(
        "ADR-UI-ATTEMPT",
        "UI Scoped ADR",
        &["crates/ui/**"],
        &["ADR-AUTH"],
        "## Decision\nUI change.",
        &[("uidev", &ui_key)],
        &[],
    );
    // 3. Old auth ADR legitimately superseded by new 2-sig security ADR.
    let (adr_auth_old, _) = make_team_adr(
        "ADR-AUTH-OLD",
        "Superseded Auth Old",
        &["crates/auth/**"],
        &[],
        "## Decision\nOld auth.",
        &[("sec1", &sec1_key), ("sec2", &sec2_key)],
        &[],
    );
    let (adr_auth_new, _) = make_team_adr(
        "ADR-AUTH-NEW",
        "New Auth Policy",
        &["crates/auth/**"],
        &["ADR-AUTH-OLD"],
        "## Decision\nReplaces old auth.",
        &[("sec1", &sec1_key), ("sec2", &sec2_key)],
        &[],
    );
    // 4. Unsigned, under-quorum (1/2), and vetoed team ADRs.
    let (adr_unsigned, _) = make_team_adr(
        "ADR-TEAM-UNSIGNED",
        "Unsigned Team",
        &["crates/ui/**"],
        &[],
        "## Decision\nUnsigned.",
        &[],
        &[],
    );
    let (adr_under_quorum, _) = make_team_adr(
        "ADR-TEAM-UNDER-Q",
        "Under Quorum Auth",
        &["crates/auth/**"],
        &[],
        "## Decision\nOnly 1 of 2.",
        &[("sec1", &sec1_key)],
        &[],
    );
    let (adr_vetoed, _) = make_team_adr(
        "ADR-TEAM-VETOED",
        "Vetoed Auth ADR",
        &["crates/auth/**"],
        &[],
        "## Decision\nVetoed.",
        &[("sec1", &sec1_key), ("sec2", &sec2_key)],
        &[("sec1", &sec1_key)],
    );
    // 5. Active-signed ADR deprecated in base ledger by a rotated historical signer (`rotated`).
    let (adr_rot_dep, rot_dep_bound) = make_team_adr(
        "ADR-ROT-DEP",
        "Deprecated By Rotated Signer",
        &["crates/ui/**"],
        &[],
        "## Decision\nDeprecated long ago.",
        &[("sec1", &sec1_key)],
        &[],
    );
    // 6. Cross-domain dst veto on src: `ADR-UI-VETOED-SUP` (`crates/ui/**`) approved by broad
    //    `sec1`+`sec2` AND vetoed by `authofficer` (scoped strictly to `crates/auth/**`).
    //    `authofficer` is ineligible on `crates/ui/**` (so src passes Pass 1), but `dst`
    //    verification MUST honor `authofficer`'s veto and keep `ADR-AUTH-VETO-DST` enriched!
    let (adr_auth_veto_dst, _) = make_team_adr(
        "ADR-AUTH-VETO-DST",
        "Auth Protected By Cross-Domain Veto",
        &["crates/auth/**"],
        &[],
        "## Decision\nAuth invariant protected by auth_officer veto.",
        &[("auth1", &auth1_key), ("auth2", &auth2_key)],
        &[],
    );
    let (adr_ui_vetoed_sup, _) = make_team_adr(
        "ADR-UI-VETOED-SUP",
        "UI Supersession Vetoed By Auth Officer",
        &["crates/ui/**"],
        &["ADR-AUTH-VETO-DST"],
        "## Decision\nAttempt to supersede auth ADR.",
        &[("sec1", &sec1_key), ("sec2", &sec2_key)],
        &[("authofficer", &vetoer_key)],
    );
    // 7. Cross-domain co-signing: `ADR-UI-COSIGN-SUP` (`crates/ui/**`) co-signed by `uidev`
    //    (scoped to `crates/ui/**`) + `auth1` & `auth2` (scoped strictly to `crates/auth/**`).
    //    Pass 2 MUST verify `auth1`+`auth2` against `dst` and suppress `ADR-AUTH-COSIGN-DST`!
    let (adr_auth_cosign_dst, _) = make_team_adr(
        "ADR-AUTH-COSIGN-DST",
        "Auth Retired By Cross-Domain Co-Sign",
        &["crates/auth/**"],
        &[],
        "## Decision\nRetired auth policy.",
        &[("auth1", &auth1_key), ("auth2", &auth2_key)],
        &[],
    );
    let (adr_ui_cosign_sup, _) = make_team_adr(
        "ADR-UI-COSIGN-SUP",
        "UI And Auth Co-Signed Successor",
        &["crates/ui/**"],
        &["ADR-AUTH-COSIGN-DST"],
        "## Decision\nCo-signed replacement.",
        &[("uidev", &ui_key), ("auth1", &auth1_key), ("auth2", &auth2_key)],
        &[],
    );

    fs::write(ws.join("docs/adr/ADR-AUTH.md"), adr_auth).unwrap();
    fs::write(ws.join("docs/adr/ADR-UI-ATTEMPT.md"), adr_ui).unwrap();
    fs::write(ws.join("docs/adr/ADR-AUTH-OLD.md"), adr_auth_old).unwrap();
    fs::write(ws.join("docs/adr/ADR-AUTH-NEW.md"), adr_auth_new).unwrap();
    fs::write(ws.join("docs/adr/ADR-TEAM-UNSIGNED.md"), adr_unsigned).unwrap();
    fs::write(ws.join("docs/adr/ADR-TEAM-UNDER-Q.md"), adr_under_quorum).unwrap();
    fs::write(ws.join("docs/adr/ADR-TEAM-VETOED.md"), adr_vetoed).unwrap();
    fs::write(ws.join("docs/adr/ADR-ROT-DEP.md"), adr_rot_dep).unwrap();
    fs::write(ws.join("docs/adr/ADR-AUTH-VETO-DST.md"), adr_auth_veto_dst).unwrap();
    fs::write(ws.join("docs/adr/ADR-UI-VETOED-SUP.md"), adr_ui_vetoed_sup).unwrap();
    fs::write(ws.join("docs/adr/ADR-AUTH-COSIGN-DST.md"), adr_auth_cosign_dst).unwrap();
    fs::write(ws.join("docs/adr/ADR-UI-COSIGN-SUP.md"), adr_ui_cosign_sup).unwrap();

    let ledger_id = generate_adr_lifecycle_ledger_id().unwrap();
    let mut dep_entry = AdrLifecycleEntry {
        revision: 1,
        target_bound_digest: rot_dep_bound,
        status: AdrLifecycleStatus::Deprecated,
        revocation_kind: Some(AdrRevocationKind::OutOfScope),
        superseded_by: None,
        last_reviewed_at: None,
        contest_status: AdrContestStatus::None,
        contest_reason: None,
        reason: Some("historical retirement".to_string()),
        updated_at: "2024-06-01T00:00:00Z".to_string(),
        signatures: Vec::new(),
    };
    let rot_sig =
        sign_adr_lifecycle_sshsig(&rot_key, &ledger_id, "ADR-ROT-DEP", &dep_entry).unwrap();
    dep_entry.signatures.push(AdrLifecycleSignature {
        signer: "rotated".to_string(),
        sig: rot_sig,
        signed_at: Some("2024-06-01T00:00:00Z".to_string()),
    });
    let mut entries = BTreeMap::new();
    entries.insert("ADR-ROT-DEP".to_string(), dep_entry);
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

    fs::write(
        ws.join(".cortex/rules/team.yml"),
        r#"id: R-TEAM
language: Rust
severity: error
enforces:
  - ADR-AUTH
  - ADR-UI-ATTEMPT
  - ADR-AUTH-OLD
  - ADR-AUTH-NEW
  - ADR-TEAM-UNSIGNED
  - ADR-TEAM-UNDER-Q
  - ADR-TEAM-VETOED
  - ADR-ROT-DEP
  - ADR-AUTH-VETO-DST
  - ADR-UI-VETOED-SUP
  - ADR-AUTH-COSIGN-DST
  - ADR-UI-COSIGN-SUP
message: "team violation"
rule:
  pattern: bad_team_call()
"#,
    )
    .unwrap();
    let team_controls = PolicyControls::minimal_solo_baseline(false, Default::default(), 1);
    let team_lock = compute_policy_lock(&ws, &team_controls, &[]).unwrap();
    assert!(team_lock.maintainers_blake3.is_some());
    write_policy_lock_nofollow(&ws, &team_lock).unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    let base_oid = git_commit(&ws, "team base");

    fs::write(ws.join("src/lib.rs"), "pub fn bad() { bad_team_call(); }\n").unwrap();
    let head_oid = git_commit(&ws, "team head");

    let rep = execute_ci_check(&CiCheckOptions {
        workspace: ws.clone(),
        tier: 1,
        base: Some(base_oid.clone()),
        head: Some(head_oid.clone()),
        offline: true,
        skip_worktree_ignored_probe: true,
        egress_env_override: Some(false),
        ..CiCheckOptions::default()
    });
    assert_eq!(rep.exit_code, EXIT_CI_VIOLATION);
    let by_uid: BTreeMap<String, &SarifAdrAttribution> = rep.rule_adr_attributions["R-TEAM"]
        .iter()
        .map(|a| (a.uid.clone(), a))
        .collect();

    // ADR-AUTH MUST survive cross-domain supersedes attempt from ADR-UI-ATTEMPT!
    assert_eq!(
        by_uid["ADR-AUTH"].title.as_deref(),
        Some("Auth Security Invariant")
    );
    assert_eq!(
        by_uid["ADR-UI-ATTEMPT"].title.as_deref(),
        Some("UI Scoped ADR")
    );
    assert_eq!(
        by_uid["ADR-AUTH-NEW"].title.as_deref(),
        Some("New Auth Policy")
    );
    // Cross-domain dst veto MUST block supersession so ADR-AUTH-VETO-DST stays enriched!
    assert_eq!(
        by_uid["ADR-AUTH-VETO-DST"].title.as_deref(),
        Some("Auth Protected By Cross-Domain Veto")
    );
    assert_eq!(
        by_uid["ADR-UI-VETOED-SUP"].title.as_deref(),
        Some("UI Supersession Vetoed By Auth Officer")
    );
    assert_eq!(
        by_uid["ADR-UI-COSIGN-SUP"].title.as_deref(),
        Some("UI And Auth Co-Signed Successor")
    );
    // Authorized supersedes (incl. cross-domain co-signing), unsigned, under-quorum, vetoed,
    // and rotated-signer base deprecation -> UID-only!
    for uid_only in [
        "ADR-AUTH-OLD",
        "ADR-AUTH-COSIGN-DST",
        "ADR-TEAM-UNSIGNED",
        "ADR-TEAM-UNDER-Q",
        "ADR-TEAM-VETOED",
        "ADR-ROT-DEP",
    ] {
        assert_eq!(
            by_uid[uid_only],
            &SarifAdrAttribution {
                uid: uid_only.to_string(),
                title: None,
                path: None,
            },
            "team `{uid_only}` must degrade to UID-only"
        );
    }

    // Mismatched `_genesis/maintainers.toml` in `--policy-dir` against `base_policy_lock.maintainers_blake3`
    // MUST degrade all `docs/adr/` attribution fail-closed to UID-only!
    let pdir_bad_maint = tmp.path().join("pdir-bad-maint");
    fs::create_dir_all(pdir_bad_maint.join(".cortex/rules")).unwrap();
    fs::create_dir_all(pdir_bad_maint.join("_genesis")).unwrap();
    fs::copy(
        ws.join(".cortex/rules/team.yml"),
        pdir_bad_maint.join(".cortex/rules/team.yml"),
    )
    .unwrap();
    fs::copy(
        ws.join("policy.lock.json"),
        pdir_bad_maint.join("policy.lock.json"),
    )
    .unwrap();
    fs::write(
        pdir_bad_maint.join("_genesis/maintainers.toml"),
        format!("{maint_toml}\n# tampered comment\n"),
    )
    .unwrap();
    let rep_bad_maint = execute_ci_check(&CiCheckOptions {
        workspace: ws,
        tier: 1,
        base: Some(base_oid),
        head: Some(head_oid),
        policy_dir: Some(pdir_bad_maint),
        offline: true,
        skip_worktree_ignored_probe: true,
        egress_env_override: Some(false),
        ..CiCheckOptions::default()
    });
    assert_eq!(rep_bad_maint.exit_code, EXIT_CI_VIOLATION);
    assert!(
        rep_bad_maint
            .policy_warnings
            .iter()
            .any(|w| w.contains("ADR_ATTRIBUTION_DEGRADED")),
        "mismatched maintainers_blake3 must emit degradation warning, got: {:?}",
        rep_bad_maint.policy_warnings
    );
    for attr in &rep_bad_maint.rule_adr_attributions["R-TEAM"] {
        assert_eq!(attr.title, None, "mismatched maintainers must yield UID-only");
        assert_eq!(attr.path, None);
    }
}

#[test]
fn unborn_head_tier1_and_tier2_emit_uid_only_without_reading_worktree_adrs() {
    let tmp = TempDir::new("unborn-head");
    let ws = tmp.path().join("repo");
    fs::create_dir_all(ws.join("src/api")).unwrap();
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
    init_git(&ws); // Unborn HEAD (no commits!)

    let (adr_wt, _) = make_solo_adr(
        "ADR-UNBORN",
        Some("Worktree Secret Title"),
        Some("public"),
        "HUMAN_VERIFIED",
        &[],
        "## Decision\nUnborn worktree ADR.",
        true,
    );
    fs::write(ws.join("docs/adr/ADR-UNBORN.md"), adr_wt).unwrap();
    fs::write(
        ws.join(".cortex/rules/t1.yml"),
        "id: R-UNBORN-T1\nlanguage: Rust\nseverity: error\nenforces: [ADR-UNBORN]\nmessage: ban\nrule:\n  pattern: bad_unborn()\n",
    )
    .unwrap();
    fs::write(
        ws.join(".cortex/rules/t2.yml"),
        "id: R-UNBORN-T2\ntype: scip_path_assertion\nseverity: block\nenforces: [ADR-UNBORN]\nentrypoints:\n  - file_glob: \"src/api/**\"\n    symbol_glob: \"*handler*\"\nmust_reach_any:\n  - symbol_glob: \"*requireAuth*\"\nmax_hops: 3\n",
    )
    .unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn bad() { bad_unborn(); }\n").unwrap();
    fs::write(
        ws.join("src/api/routes.ts"),
        "export function handler() { return createOrder(); }\n",
    )
    .unwrap();

    let sarif_t1 = tmp.path().join("unborn-t1.sarif");
    let rep_t1 = execute_ci_check(&CiCheckOptions {
        workspace: ws.clone(),
        tier: 1,
        sarif_out: Some(sarif_t1.clone()),
        offline: true,
        skip_worktree_ignored_probe: true,
        ..CiCheckOptions::default()
    });
    assert_eq!(rep_t1.exit_code, EXIT_CI_VIOLATION);
    assert_eq!(
        rep_t1.rule_adr_attributions["R-UNBORN-T1"],
        vec![SarifAdrAttribution {
            uid: "ADR-UNBORN".to_string(),
            title: None,
            path: None,
        }]
    );
    assert!(!fs::read_to_string(&sarif_t1).unwrap().contains("Worktree Secret Title"));

    let head_scip = tmp.path().join("head.scip.json");
    write_tier2_scip_json(&head_scip);
    let sarif_t2 = tmp.path().join("unborn-t2.sarif");
    let rep_t2 = execute_ci_check(&CiCheckOptions {
        workspace: ws,
        tier: 2,
        head_scip: Some(head_scip),
        sarif_out: Some(sarif_t2.clone()),
        offline: true,
        skip_worktree_ignored_probe: true,
        ..CiCheckOptions::default()
    });
    assert_eq!(rep_t2.exit_code, EXIT_CI_VIOLATION);
    assert_eq!(
        rep_t2.rule_adr_attributions["R-UNBORN-T2"],
        vec![SarifAdrAttribution {
            uid: "ADR-UNBORN".to_string(),
            title: None,
            path: None,
        }]
    );
    assert!(!fs::read_to_string(&sarif_t2).unwrap().contains("Worktree Secret Title"));
}

#[test]
fn strictly_local_effective_controls_parent_floor_lock_error_and_force_override() {
    let tmp = TempDir::new("strictly-local");
    let ws = tmp.path().join("repo");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
    init_git(&ws);

    let (adr_ok, _) = make_solo_adr(
        "ADR-SL",
        Some("Sensitive Cloud Title"),
        Some("public"),
        "HUMAN_VERIFIED",
        &[],
        "## Decision\nDo not leak under strictly_local.",
        true,
    );
    fs::write(ws.join("docs/adr/ADR-SL.md"), adr_ok).unwrap();
    fs::write(
        ws.join(".cortex/rules/r.yml"),
        "id: R-SL\nlanguage: Rust\nseverity: error\nenforces: [ADR-SL]\nmessage: ban\nrule:\n  pattern: forbidden_sl()\n",
    )
    .unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

    // 1. effective_controls.egress_mode = "strictly_local".
    let mut controls_sl = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    controls_sl.egress_mode = "strictly_local".to_string();
    let lock_sl = compute_policy_lock(&ws, &controls_sl, &[]).unwrap();
    write_policy_lock_nofollow(&ws, &lock_sl).unwrap();
    let base_sl = git_commit(&ws, "base strictly_local");
    fs::write(ws.join("src/lib.rs"), "pub fn bad() { forbidden_sl(); }\n").unwrap();
    let head_sl = git_commit(&ws, "head sl");

    let rep_sl = execute_ci_check(&CiCheckOptions {
        workspace: ws.clone(),
        tier: 1,
        base: Some(base_sl),
        head: Some(head_sl),
        offline: true,
        skip_worktree_ignored_probe: true,
        ..CiCheckOptions::default()
    });
    assert_eq!(rep_sl.exit_code, EXIT_CI_VIOLATION);
    assert_eq!(
        rep_sl.rule_adr_attributions["R-SL"],
        vec![SarifAdrAttribution {
            uid: "ADR-SL".to_string(),
            title: None,
            path: None,
        }]
    );

    // 2. parent_controls_floor.egress_mode = "strictly_local" (computed cleanly via compute_policy_lock_with_parent_floor).
    let mut floor = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    floor.egress_mode = "strictly_local".to_string();
    let mut eff = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    eff.egress_mode = "cloud_llm".to_string();
    let lock_floor = compute_policy_lock_with_parent_floor(&ws, &eff, &[], Some(&floor)).unwrap();
    write_policy_lock_nofollow(&ws, &lock_floor).unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok_floor() {}\n").unwrap();
    let base_floor = git_commit(&ws, "base parent_floor strictly_local");
    fs::write(ws.join("src/lib.rs"), "pub fn bad_floor() { forbidden_sl(); }\n").unwrap();
    let head_floor = git_commit(&ws, "head parent_floor");
    let rep_floor = execute_ci_check(&CiCheckOptions {
        workspace: ws.clone(),
        tier: 1,
        base: Some(base_floor),
        head: Some(head_floor),
        policy_approved: true, // allow effective=cloud_llm vs floor=strictly_local check to reach Tier 1
        offline: true,
        skip_worktree_ignored_probe: true,
        ..CiCheckOptions::default()
    });
    assert_eq!(rep_floor.exit_code, EXIT_CI_VIOLATION);
    assert_eq!(rep_floor.rule_adr_attributions["R-SL"][0].title, None);
    assert_eq!(rep_floor.rule_adr_attributions["R-SL"][0].path, None);

    // 3. cloud_llm base lock vs head_policy_lock tightening to strictly_local under --policy-approved
    //    while worktree stays on cloud_llm (active_policy_lock = cloud_llm).
    let mut controls_cloud = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    controls_cloud.egress_mode = "cloud_llm".to_string();
    let lock_cloud = compute_policy_lock(&ws, &controls_cloud, &[]).unwrap();
    write_policy_lock_nofollow(&ws, &lock_cloud).unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok2() {}\n").unwrap();
    let base_cloud = git_commit(&ws, "base cloud");
    // Commit head tightening to strictly_local, then restore cloud lock in worktree so active_policy_lock = cloud_llm.
    let lock_head_sl = compute_policy_lock(&ws, &controls_sl, &[]).unwrap();
    write_policy_lock_nofollow(&ws, &lock_head_sl).unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn bad_head_sl() { forbidden_sl(); }\n").unwrap();
    let head_tight_sl = git_commit(&ws, "head tightens strictly_local");
    write_policy_lock_nofollow(&ws, &lock_cloud).unwrap();
    let rep_head_sl = execute_ci_check(&CiCheckOptions {
        workspace: ws.clone(),
        tier: 1,
        base: Some(base_cloud.clone()),
        head: Some(head_tight_sl),
        policy_approved: true,
        offline: true,
        skip_worktree_ignored_probe: true,
        ..CiCheckOptions::default()
    });
    assert_eq!(rep_head_sl.exit_code, EXIT_CI_VIOLATION);
    assert_eq!(rep_head_sl.rule_adr_attributions["R-SL"][0].title, None);
    assert_eq!(rep_head_sl.rule_adr_attributions["R-SL"][0].path, None);

    // 4. Clean cloud_llm base/head for force_strictly_local & corrupt-lock --policy-approved checks.
    write_policy_lock_nofollow(&ws, &lock_cloud).unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok3() {}\n").unwrap();
    let base_cloud2 = git_commit(&ws, "base cloud2");
    fs::write(ws.join("src/lib.rs"), "pub fn bad2() { forbidden_sl(); }\n").unwrap();
    let head_cloud = git_commit(&ws, "head cloud");

    // 4a. force_strictly_local = true AND egress_env_override = Some(true) suppress even when repo lock is cloud_llm.
    let rep_force = execute_ci_check(&CiCheckOptions {
        workspace: ws.clone(),
        tier: 1,
        base: Some(base_cloud2.clone()),
        head: Some(head_cloud.clone()),
        force_strictly_local: true,
        egress_env_override: Some(false),
        offline: true,
        skip_worktree_ignored_probe: true,
        ..CiCheckOptions::default()
    });
    assert_eq!(rep_force.exit_code, EXIT_CI_VIOLATION);
    assert_eq!(rep_force.rule_adr_attributions["R-SL"][0].title, None);
    assert_eq!(rep_force.rule_adr_attributions["R-SL"][0].path, None);

    let rep_env_override = execute_ci_check(&CiCheckOptions {
        workspace: ws.clone(),
        tier: 1,
        base: Some(base_cloud2.clone()),
        head: Some(head_cloud.clone()),
        egress_env_override: Some(true),
        offline: true,
        skip_worktree_ignored_probe: true,
        ..CiCheckOptions::default()
    });
    assert_eq!(rep_env_override.exit_code, EXIT_CI_VIOLATION);
    assert_eq!(rep_env_override.rule_adr_attributions["R-SL"][0].title, None);
    assert_eq!(rep_env_override.rule_adr_attributions["R-SL"][0].path, None);

    // 4b. Corrupt workspace `policy.lock.json` bypassed via `--policy-approved` MUST still fail closed to UID-only!
    fs::write(ws.join("policy.lock.json"), "{ corrupt json").unwrap();
    let rep_corrupt_approved = execute_ci_check(&CiCheckOptions {
        workspace: ws,
        tier: 1,
        base: Some(base_cloud2),
        head: Some(head_cloud),
        policy_approved: true,
        egress_env_override: Some(false),
        offline: true,
        skip_worktree_ignored_probe: true,
        ..CiCheckOptions::default()
    });
    assert_eq!(rep_corrupt_approved.exit_code, EXIT_CI_VIOLATION);
    assert_eq!(rep_corrupt_approved.rule_adr_attributions["R-SL"][0].title, None);
    assert_eq!(rep_corrupt_approved.rule_adr_attributions["R-SL"][0].path, None);
}

#[test]
fn sarif_repair_ingress_sanitization_and_cli_stderr_strictly_local_parity() {
    let tmp = TempDir::new("sarif-repair-cli");
    let ws = tmp.path().join("repo");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
    init_git(&ws);

    // 1. Direct unit test of `parse_sarif_findings_for_repair` per-run descriptor join & sanitization.
    let sarif_path = tmp.path().join("external.sarif");
    let sarif_doc = serde_json::json!({
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "test",
                        "rules": [
                            {
                                "id": "R-ORCH",
                                "properties": {
                                    "enforcedAdrs": [
                                        {
                                            "uid": "ADR-ORCH-1",
                                            "title": "Clean\u{202E}\x1b[31m\nTitle",
                                            "path": "docs/adr/ADR-ORCH-1.md"
                                        },
                                        {
                                            "uid": "ADR-BAD-PATH",
                                            "title": "Bad Path Title",
                                            "path": "../../etc/passwd"
                                        },
                                        {
                                            "uid": "not-valid-uid!",
                                            "title": "Dropped",
                                            "path": "docs/adr/bad.md"
                                        }
                                    ]
                                }
                            },
                            {
                                "id": "R-OTHER",
                                "properties": {
                                    "enforcedAdrs": [
                                        {
                                            "uid": "ADR-WRONG-IDX",
                                            "title": "Wrong Rule Index",
                                            "path": "docs/adr/ADR-WRONG-IDX.md"
                                        }
                                    ]
                                }
                            }
                        ]
                    }
                },
                "results": [
                    {
                        "ruleId": "R-ORCH",
                        "ruleIndex": 1,
                        "level": "error",
                        "message": { "text": "mismatched ruleIndex falls back to ruleId" },
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": { "uri": "src/lib.rs" },
                                "region": { "startLine": 3 }
                            }
                        }]
                    }
                ]
            }
        ]
    });
    fs::write(&sarif_path, serde_json::to_string_pretty(&sarif_doc).unwrap()).unwrap();

    let findings = parse_sarif_findings_for_repair(&sarif_path).unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].enforced_adrs.len(), 2);
    assert_eq!(
        findings[0].enforced_adrs[0],
        SarifAdrAttribution {
            uid: "ADR-ORCH-1".to_string(),
            title: Some("Clean[31m Title".to_string()),
            path: Some("docs/adr/ADR-ORCH-1.md".to_string()),
        }
    );
    assert_eq!(findings[0].enforced_adrs[1].path, None);

    // 1-arg public formatter defaults fail-closed to UID-only!
    let fb_default = format_sarif_repair_feedback(&findings);
    assert!(fb_default.contains("[enforces: ADR-ORCH-1; ADR-BAD-PATH]"));
    assert!(!fb_default.contains("docs/adr/ADR-ORCH-1.md"));

    let fb_cloud = format_sarif_repair_feedback_scoped(&findings, false);
    assert!(fb_cloud.contains("ADR-ORCH-1 (\"Clean[31m Title\", docs/adr/ADR-ORCH-1.md)"));
    let fb_strict = format_sarif_repair_feedback_scoped(&findings, true);
    assert_eq!(fb_strict, fb_default);

    // 2. Live CLI binary `cortex ci-check` stderr formatting + `CORTEX_EGRESS_MODE=strictly_local` env override.
    let (adr_orch, _) = make_solo_adr(
        "ADR-ORCH-1",
        Some("Orchestrate Verified ADR Title"),
        Some("public"),
        "HUMAN_VERIFIED",
        &[],
        "## Decision\nBan forbidden_orch.",
        true,
    );
    fs::write(ws.join("docs/adr/ADR-ORCH-1.md"), adr_orch).unwrap();
    fs::write(
        ws.join(".cortex/rules/orch.yml"),
        "id: R-ORCH\nlanguage: Rust\nseverity: error\nenforces: [ADR-ORCH-1]\nmessage: ban orch\nrule:\n  pattern: forbidden_orch()\n",
    )
    .unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    let base_oid = git_commit(&ws, "cli base");
    fs::write(ws.join("src/lib.rs"), "pub fn bad() { forbidden_orch(); }\n").unwrap();
    let head_cli = git_commit(&ws, "cli violation head");
    let bin = env!("CARGO_BIN_EXE_cortex");

    let out_normal = Command::new(bin)
        .args([
            "ci-check",
            "--workspace",
            ws.to_str().unwrap(),
            "--tier",
            "1",
            "--base",
            &base_oid,
            "--head",
            &head_cli,
            "--offline",
            "--skip-worktree-ignored-probe",
        ])
        .env_remove("CORTEX_EGRESS_MODE")
        .output()
        .unwrap();
    assert_eq!(out_normal.status.code(), Some(EXIT_CI_VIOLATION as i32));
    let stderr_normal = String::from_utf8_lossy(&out_normal.stderr);
    assert!(
        stderr_normal.contains(
            "[enforces: ADR-ORCH-1 (\"Orchestrate Verified ADR Title\", docs/adr/ADR-ORCH-1.md)]"
        ),
        "CLI stderr should render enriched ADR attribution, got: {stderr_normal}"
    );

    let out_env_sl = Command::new(bin)
        .args([
            "ci-check",
            "--workspace",
            ws.to_str().unwrap(),
            "--tier",
            "1",
            "--base",
            &base_oid,
            "--head",
            &head_cli,
            "--offline",
            "--skip-worktree-ignored-probe",
        ])
        .env("CORTEX_EGRESS_MODE", "strictly_local")
        .output()
        .unwrap();
    assert_eq!(out_env_sl.status.code(), Some(EXIT_CI_VIOLATION as i32));
    let stderr_sl = String::from_utf8_lossy(&out_env_sl.stderr);
    assert!(
        stderr_sl.contains("[enforces: ADR-ORCH-1]"),
        "CORTEX_EGRESS_MODE=strictly_local CLI stderr should keep UID-only, got: {stderr_sl}"
    );
    assert!(
        !stderr_sl.contains("Orchestrate Verified ADR Title")
            && !stderr_sl.contains("docs/adr/ADR-ORCH-1.md"),
        "CORTEX_EGRESS_MODE=strictly_local CLI stderr must strip title/path, got: {stderr_sl}"
    );

    // 3. Multi-run SARIF isolation, >32 cap, unnamed descriptor rejection, omitted `ruleId` with
    //    `ruleIndex` (incl. non-violation `CORTEX-CUSTOM-TIER2A-AUDIT`), and programmatic
    //    `format_sarif_repair_feedback_scoped` defense-in-depth sanitization.
    let many_adrs: Vec<serde_json::Value> = (1..=35)
        .map(|i| {
            serde_json::json!({
                "uid": format!("ADR-{i:04}"),
                "title": format!("Title {i}"),
                "path": format!("docs/adr/ADR-{i:04}.md")
            })
        })
        .collect();
    let multi_run_sarif = tmp.path().join("multi-run.sarif");
    let multi_doc = serde_json::json!({
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "run-a",
                        "rules": [
                            {
                                "properties": {
                                    "enforcedAdrs": [
                                        { "uid": "ADR-UNNAMED", "title": "Must Not Bind", "path": "docs/adr/ADR-UNNAMED.md" }
                                    ]
                                }
                            },
                            {
                                "id": "SHARED-RULE",
                                "properties": {
                                    "enforcedAdrs": [
                                        { "uid": "ADR-RUN-A", "title": "Run A Title", "path": "docs/adr/ADR-RUN-A.md" }
                                    ]
                                }
                            },
                            {
                                "id": "INDEXED-ONLY",
                                "properties": { "enforcedAdrs": many_adrs }
                            },
                            {
                                "id": "CORTEX-CUSTOM-TIER2A-AUDIT",
                                "properties": {
                                    "enforcedAdrs": [
                                        { "uid": "ADR-SKIP", "title": "Skipped", "path": "docs/adr/ADR-SKIP.md" }
                                    ]
                                }
                            }
                        ]
                    }
                },
                "results": [
                    {
                        "ruleId": "SHARED-RULE",
                        "ruleIndex": 0,
                        "level": "error",
                        "message": { "text": "unnamed descriptor must fall back to by_id" },
                        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/a.rs" }, "region": { "startLine": 1 } } }]
                    },
                    {
                        "ruleIndex": 2,
                        "level": "error",
                        "message": { "text": "omitted ruleId resolved via ruleIndex" },
                        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/b.rs" }, "region": { "startLine": 2 } } }]
                    },
                    {
                        "ruleIndex": 3,
                        "level": "warning",
                        "message": { "text": "non-violation rule resolved via ruleIndex must be skipped" },
                        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/c.rs" }, "region": { "startLine": 3 } } }]
                    }
                ]
            },
            {
                "tool": {
                    "driver": {
                        "name": "run-b",
                        "rules": [
                            {
                                "id": "SHARED-RULE",
                                "properties": {
                                    "enforcedAdrs": [
                                        { "uid": "ADR-RUN-B", "title": "Run B Title", "path": "docs/adr/ADR-RUN-B.md" }
                                    ]
                                }
                            },
                            {
                                "id": "SARIF-RULE",
                                "properties": {
                                    "enforcedAdrs": [
                                        { "uid": "ADR-NO-COLLIDE", "title": "Must Not Bind", "path": "docs/adr/ADR-NO-COLLIDE.md" }
                                    ]
                                }
                            }
                        ]
                    }
                },
                "results": [
                    {
                        "ruleId": "SHARED-RULE",
                        "level": "error",
                        "message": { "text": "isolated run B result" },
                        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/d.rs" }, "region": { "startLine": 4 } } }]
                    },
                    {
                        "level": "error",
                        "message": { "text": "missing ruleId and ruleIndex must not collide with SARIF-RULE descriptor" },
                        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/e.rs" }, "region": { "startLine": 5 } } }]
                    }
                ]
            }
        ]
    });
    fs::write(
        &multi_run_sarif,
        serde_json::to_string_pretty(&multi_doc).unwrap(),
    )
    .unwrap();
    let multi_findings = parse_sarif_findings_for_repair(&multi_run_sarif).unwrap();
    assert_eq!(
        multi_findings.len(),
        4,
        "non-violation ruleIndex result must be skipped"
    );
    assert_eq!(multi_findings[0].rule_id, "SHARED-RULE");
    assert_eq!(multi_findings[0].enforced_adrs.len(), 1);
    assert_eq!(multi_findings[0].enforced_adrs[0].uid, "ADR-RUN-A");
    assert_eq!(multi_findings[1].rule_id, "INDEXED-ONLY");
    assert_eq!(
        multi_findings[1].enforced_adrs.len(),
        32,
        "enforcedAdrs must be capped at 32"
    );
    assert_eq!(multi_findings[2].rule_id, "SHARED-RULE");
    assert_eq!(multi_findings[2].enforced_adrs[0].uid, "ADR-RUN-B");
    assert_eq!(multi_findings[3].rule_id, "SARIF-RULE");
    assert!(
        multi_findings[3].enforced_adrs.is_empty(),
        "synthetic SARIF-RULE fallback must never inherit descriptor named SARIF-RULE"
    );

    // Programmatic `SarifRepairFinding` with unsanitized `enforced_adrs` is sanitized defensively.
    let mut dirty = multi_findings[0].clone();
    dirty.enforced_adrs = vec![
        SarifAdrAttribution {
            uid: "bad uid!".to_string(),
            title: Some("Drop Me".to_string()),
            path: Some("docs/adr/bad.md".to_string()),
        },
        SarifAdrAttribution {
            uid: "ADR-DIRTY-1".to_string(),
            title: Some("Safe\u{202E}\u{E0041}\nTitle".to_string()),
            path: Some("../etc/passwd".to_string()),
        },
    ];
    let dirty_fb = format_sarif_repair_feedback_scoped(&[dirty], false);
    assert!(!dirty_fb.contains("bad uid!"));
    assert!(!dirty_fb.contains("../etc/passwd"));
    assert!(!dirty_fb.contains('\u{202E}') && !dirty_fb.contains('\u{E0041}'));
    assert!(dirty_fb.contains("[enforces: ADR-DIRTY-1 (\"Safe Title\")]"));
}

#[test]
fn base_genesis_symlink_corrupt_duplicate_uid_h1_c_sharp_and_json_omission() {
    let tmp = TempDir::new("edge-hardening");
    let ws = tmp.path().join("repo");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
    init_git(&ws);

    // 1. Corrupt unclosed + `...`-terminated inline-commented frontmatter colliding with valid ADRs,
    //    plus valid H1 fallback `# Support C#` and fenced `# Ignored` heading.
    let (adr_71, _) = make_solo_adr(
        "ADR-0071",
        Some("Valid 71 With Unclosed Dup"),
        Some("public"),
        "HUMAN_VERIFIED",
        &[],
        "## Decision\nBody 71.",
        true,
    );
    let (adr_72, _) = make_solo_adr(
        "ADR-0072",
        Some("Valid 72 With Ellipsis Dup"),
        Some("public"),
        "HUMAN_VERIFIED",
        &[],
        "## Decision\nBody 72.",
        true,
    );
    let (adr_csharp, _) = make_solo_adr(
        "ADR-0073",
        None,
        Some("public"),
        "HUMAN_VERIFIED",
        &[],
        "```md\n# Fake Fenced Heading\n```\n\n    # Indented Code Comment\n\n#\tSupport C# ##\n\n## Decision\nKeep trailing hash.",
        true,
    );
    let (adr_dated_valid, _) = make_solo_adr(
        "ADR-20261227-AAAAAA",
        Some("Dated ADR Colliding With Oversize Sibling"),
        Some("public"),
        "HUMAN_VERIFIED",
        &[],
        "## Decision\nValid dated copy.",
        true,
    );
    fs::write(ws.join("docs/adr/ADR-0071.md"), adr_71).unwrap();
    fs::write(
        ws.join("docs/adr/z-corrupt-unclosed.md"),
        "---\nuid: ADR-0071 # duplicate comment\ntitle: [unclosed\n",
    )
    .unwrap();
    fs::write(ws.join("docs/adr/ADR-0072.md"), adr_72).unwrap();
    fs::write(
        ws.join("docs/adr/z-corrupt-ellipsis.md"),
        "---   \nuid: \"ADR-0072\" # inline comment\ntitle: [broken\n...\n",
    )
    .unwrap();
    fs::write(ws.join("docs/adr/ADR-0073.md"), adr_csharp).unwrap();
    fs::write(
        ws.join("docs/adr/ADR-20261227-AAAAAA-valid.md"),
        adr_dated_valid,
    )
    .unwrap();
    fs::write(
        ws.join("docs/adr/ADR-20261227-AAAAAA-oversize.md"),
        "x".repeat(70 * 1024),
    )
    .unwrap();

    fs::write(
        ws.join(".cortex/rules/edge.yml"),
        r#"id: R-EDGE
language: Rust
severity: error
enforces: [ADR-0071, ADR-0072, ADR-0073, ADR-20261227-AAAAAA]
message: "edge violation"
rule:
  pattern: bad_edge()
"#,
    )
    .unwrap();
    fs::write(
        ws.join(".cortex/rules/no-enforces.yml"),
        r#"id: R-NO-ENFORCES
language: Rust
severity: error
message: "plain violation"
rule:
  pattern: bad_plain()
"#,
    )
    .unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    let base_oid = git_commit(&ws, "edge base");

    // 1a. Clean run omits `rule_adr_attributions` from serialized JSON.
    let clean_rep = execute_ci_check(&CiCheckOptions {
        workspace: ws.clone(),
        tier: 1,
        base: Some(base_oid.clone()),
        head: Some(base_oid.clone()),
        offline: true,
        skip_worktree_ignored_probe: true,
        ..CiCheckOptions::default()
    });
    assert_eq!(clean_rep.exit_code, EXIT_OK);
    let clean_json = serde_json::to_value(&clean_rep).unwrap();
    assert!(clean_json.get("rule_adr_attributions").is_none());

    // 1b. Violation on rule without `enforces:` also omits `rule_adr_attributions` from JSON.
    fs::write(ws.join("src/lib.rs"), "pub fn bad() { bad_plain(); }\n").unwrap();
    let head_plain = git_commit(&ws, "plain violation");
    let plain_rep = execute_ci_check(&CiCheckOptions {
        workspace: ws.clone(),
        tier: 1,
        base: Some(base_oid.clone()),
        head: Some(head_plain),
        offline: true,
        skip_worktree_ignored_probe: true,
        ..CiCheckOptions::default()
    });
    assert_eq!(plain_rep.exit_code, EXIT_CI_VIOLATION);
    let plain_json = serde_json::to_value(&plain_rep).unwrap();
    assert!(plain_json.get("rule_adr_attributions").is_none());

    // 1c. Trigger R-EDGE: ADR-0071 & ADR-0072 MUST degrade to UID-only; ADR-0073 keeps `# Support C#`!
    fs::write(ws.join("src/lib.rs"), "pub fn bad() { bad_edge(); }\n").unwrap();
    let head_edge = git_commit(&ws, "edge violation");
    let edge_rep = execute_ci_check(&CiCheckOptions {
        workspace: ws.clone(),
        tier: 1,
        base: Some(base_oid),
        head: Some(head_edge),
        offline: true,
        skip_worktree_ignored_probe: true,
        egress_env_override: Some(false),
        ..CiCheckOptions::default()
    });
    assert_eq!(edge_rep.exit_code, EXIT_CI_VIOLATION);
    let by_uid: BTreeMap<String, &SarifAdrAttribution> = edge_rep.rule_adr_attributions["R-EDGE"]
        .iter()
        .map(|a| (a.uid.clone(), a))
        .collect();
    assert_eq!(by_uid["ADR-0071"].title, None);
    assert_eq!(by_uid["ADR-0071"].path, None);
    assert_eq!(by_uid["ADR-0072"].title, None);
    assert_eq!(by_uid["ADR-0072"].path, None);
    assert_eq!(by_uid["ADR-20261227-AAAAAA"].title, None);
    assert_eq!(by_uid["ADR-20261227-AAAAAA"].path, None);
    assert_eq!(by_uid["ADR-0073"].title.as_deref(), Some("Support C#"));
    assert_eq!(
        by_uid["ADR-0073"].path.as_deref(),
        Some("docs/adr/ADR-0073.md")
    );

    // 2. Symlinked `<effective_base>:_genesis` MUST NOT downgrade to SoloMissing; degrades ADR-0073 to UID-only!
    fs::create_dir_all(ws.join("outside_gen")).unwrap();
    fs::write(ws.join("outside_gen/keep.txt"), "x").unwrap();
    symlink("outside_gen", ws.join("_genesis")).unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok2() {}\n").unwrap();
    let base_sym_gen = git_commit(&ws, "base with symlink _genesis");
    fs::write(ws.join("src/lib.rs"), "pub fn bad2() { bad_edge(); }\n").unwrap();
    let head_sym_gen = git_commit(&ws, "head with symlink _genesis");

    let sym_rep = execute_ci_check(&CiCheckOptions {
        workspace: ws,
        tier: 1,
        base: Some(base_sym_gen),
        head: Some(head_sym_gen),
        offline: true,
        skip_worktree_ignored_probe: true,
        egress_env_override: Some(false),
        ..CiCheckOptions::default()
    });
    assert_eq!(sym_rep.exit_code, EXIT_CI_VIOLATION);
    assert!(
        sym_rep
            .policy_warnings
            .iter()
            .any(|w| w.contains("ADR_ATTRIBUTION_DEGRADED")),
        "symlinked base _genesis must emit ADR_ATTRIBUTION_DEGRADED, got: {:?}",
        sym_rep.policy_warnings
    );
    for attr in &sym_rep.rule_adr_attributions["R-EDGE"] {
        assert_eq!(attr.title, None, "symlinked _genesis must yield UID-only");
        assert_eq!(attr.path, None);
    }
}
