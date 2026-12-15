//! `ADR-0026` (`DF-314-26`) Integration Verification Suite:
//! Curated Per-Runner SRT Network Egress Allowlist With `strictly_local` Fail-Closed Override.
//!
//! Covers all five `ADR-0026` Verification Contract items:
//! 1. All 5 runners (`agy`, `claude`, `codex`, `opencode`, `pi`, plus `antigravity`/`claude-code`)
//!    via `--agent` and `preset:<harness>:` replace legacy `["api.anthropic.com"]`, normalize
//!    `deniedDomains` to `[]`, and isolate `--test-cmd` under a separate barrier-verified zero-egress
//!    `0400` profile.
//! 2. Static `DOC-07` accepts `_cortex/**`-hardened profiles with `[]` or N-1 `["api.anthropic.com"]`
//!    and `deniedDomains` `[]` or `["*"]`, flags pre-`v3.18.0` profiles lacking `_cortex/**` as drift,
//!    and rejects 8-host static profiles, extra `deniedDomains` strings, parser differentials, and
//!    unapproved hosts with `EXIT 78`.
//! 3. `--agent` vs `preset:` conflicts (`EXIT 64`), `--srt-settings` exceeding `--agent` (`EXIT 64`),
//!    explicit `--srt-settings` `deniedDomains: ["*"] -> []` normalization, symlink rejection, and
//!    exact `--resume` `ckpt.agent != resolved_agent` binding (`None->Some`, `Some(A)->Some(B)`,
//!    `Some(A)->None` -> `EXIT 78`).
//! 4. `task_base ∪ caller_workspace` `strictly_local` (including pre-`--worktree` uncommitted
//!    tightening, deleted caller lockfile, and `parent_controls_floor`) forces `allowedDomains: []`,
//!    pins child `CORTEX_EGRESS_MODE=strictly_local` against host `CORTEX_EGRESS_MODE=cloud_llm`,
//!    rejects non-empty `--srt-settings` (`EXIT 78`), rejects untrimmed/uppercase/unknown
//!    `egress_mode` (`EXIT 78`), and emits stderr advisory when staging `[]` without `--agent`.
//! 5. Un-upgraded `v3.9.0..v3.17.0` SRT profiles carrying `["api.anthropic.com"]` + `["*"]` without
//!    `_cortex/**` pass `orchestrate --runner srt` after `HARNESS_V34_ADDITIVE_DENY_WRITE`
//!    augmentation.

#![forbid(unsafe_code)]

use cortex_cli::doctor::{
    CURATED_SRT_ALLOWED_DOMAINS, DoctorOptions, SrtAllowedDomainsMode,
    curated_srt_allowed_domains_for_harness, execute_doctor_checks, validate_srt_settings_json_str,
    validate_srt_settings_json_str_with_mode,
};
use cortex_cli::exit_codes::{CORTEX_ERR_SHALLOW_REPO, EXIT_OK, POLICY_TAMPER_DETECTED};
use cortex_cli::orchestrate::{
    CANONICAL_SRT_SETTINGS_JSON, OrchestrateAgentHarness, OrchestrateOptions,
    OrchestrateResumeCheckpoint, execute_orchestrate,
};
use cortex_core::{
    PolicyControls, compute_policy_lock, compute_policy_lock_with_parent_floor,
    write_policy_lock_nofollow,
};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static ADR26_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct ScopedNonTmpDir {
    path: PathBuf,
}

impl ScopedNonTmpDir {
    fn new(tag: &str) -> Self {
        let seq = ADR26_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
        fs::create_dir_all(&base).expect("create target tmp base");
        let canon_base = fs::canonicalize(&base).expect("canonicalize target tmp base");
        let dir = canon_base.join(format!("cx-adr26-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create scoped test dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScopedNonTmpDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn cortex_bin() -> &'static str {
    env!("CARGO_BIN_EXE_cortex")
}

fn run_git(repo: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .unwrap_or_else(|err| panic!("git {args:?} failed to spawn: {err}"));
    assert!(
        output.status.success(),
        "git {args:?} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn init_git_repo(repo: &Path) {
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    fs::write(repo.join("src/lib.rs"), "pub fn ok() -> u32 { 42 }\n").expect("write src/lib.rs");
    run_git(repo, &["init", "-q"]);
    run_git(repo, &["config", "user.email", "adr26@cortex.local"]);
    run_git(repo, &["config", "user.name", "ADR26 Test"]);
    run_git(repo, &["add", "-A"]);
    run_git(repo, &["commit", "-q", "-m", "init"]);
}

fn write_executable(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir script parent");
    }
    fs::write(path, body).expect("write executable script");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
}

/// Construct a canonical `v3.18.0` SRT settings JSON (`allowedDomains: []`, `deniedDomains: []`,
/// including `_cortex/**` denyWrite entries) derived from `CANONICAL_SRT_SETTINGS_JSON`.
fn build_v318_canonical_srt_value() -> Value {
    let mut val: Value = serde_json::from_str(CANONICAL_SRT_SETTINGS_JSON)
        .expect("parse CANONICAL_SRT_SETTINGS_JSON");
    val["network"]["allowedDomains"] = json!([]);
    val["network"]["deniedDomains"] = json!([]);
    let deny_write = val
        .pointer_mut("/filesystem/denyWrite")
        .and_then(Value::as_array_mut)
        .expect("denyWrite array");
    for entry in ["_cortex", "_cortex/**", "**/_cortex", "**/_cortex/**"] {
        if !deny_write.iter().any(|item| item.as_str() == Some(entry)) {
            deny_write.push(Value::String(entry.to_string()));
        }
    }
    val
}

/// Construct an un-upgraded `v3.17.0` SRT settings JSON (`allowedDomains: ["api.anthropic.com"]`,
/// `deniedDomains: ["*"]`, lacking `_cortex`, `_cortex/**`, `**/_cortex`, `**/_cortex/**`).
fn build_v317_legacy_srt_value() -> Value {
    let mut val = build_v318_canonical_srt_value();
    val["network"]["allowedDomains"] = json!(["api.anthropic.com"]);
    val["network"]["deniedDomains"] = json!(["*"]);
    let deny_write = val
        .pointer_mut("/filesystem/denyWrite")
        .and_then(Value::as_array_mut)
        .expect("denyWrite array");
    deny_write.retain(|item| {
        !matches!(
            item.as_str(),
            Some("_cortex" | "_cortex/**" | "**/_cortex" | "**/_cortex/**")
        )
    });
    val
}

/// Write a mock `srt` script that records every invocation's settings path, staged JSON bytes,
/// `CORTEX_EGRESS_MODE`, and shell command into `capture_dir/call-<N>.*` and exits 0 (or runs
/// the command when `exec_cmd` is true).
fn write_capturing_mock_srt(script_path: &Path, capture_dir: &Path, exec_cmd: bool) {
    fs::create_dir_all(capture_dir).expect("mkdir capture_dir");
    let tail = if exec_cmd { "exec \"$@\"" } else { "exit 0" };
    let script = format!(
        r#"#!/bin/sh
set -eu
if [ "$1" != "--settings" ]; then
  echo "missing --settings" >&2
  exit 91
fi
SETTINGS_FILE="$2"
shift 2
COUNT_FILE="{cap}/count"
N=0
if [ -f "$COUNT_FILE" ]; then
  N="$(cat "$COUNT_FILE")"
fi
N=$((N + 1))
printf '%s' "$N" > "$COUNT_FILE"
printf '%s' "$SETTINGS_FILE" > "{cap}/call-$N.path"
cp "$SETTINGS_FILE" "{cap}/call-$N.json"
printf '%s' "${{CORTEX_EGRESS_MODE:-}}" > "{cap}/call-$N.egress"
printf '%s' "$*" > "{cap}/call-$N.cmd"
if (echo "tamper" >> "$SETTINGS_FILE") 2>/dev/null; then
  echo "staged settings was writable" >&2
  exit 93
fi
{tail}
"#,
        cap = capture_dir.display(),
    );
    write_executable(script_path, &script);
}

fn read_captured_json(capture_dir: &Path, call_index: usize) -> Value {
    let raw = fs::read_to_string(capture_dir.join(format!("call-{call_index}.json")))
        .unwrap_or_else(|err| panic!("missing captured call-{call_index}.json: {err}"));
    serde_json::from_str(&raw).expect("parse captured staged SRT JSON")
}

fn json_str_list(val: &Value, pointer: &str) -> Vec<String> {
    val.pointer(pointer)
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("missing array at {pointer}: {val}"))
        .iter()
        .map(|item| {
            item.as_str()
                .unwrap_or_else(|| panic!("non-string entry at {pointer}: {item}"))
                .to_string()
        })
        .collect()
}

fn base_orchestrate_opts(
    repo: &Path,
    cortex_home: &Path,
    mock_srt: &Path,
    base_oid: &str,
    cmd: &str,
) -> OrchestrateOptions {
    OrchestrateOptions {
        workspace: repo.to_path_buf(),
        cortex_home: cortex_home.to_path_buf(),
        runner: "srt".to_string(),
        agent: None,
        cmd: cmd.to_string(),
        base: Some(base_oid.to_string()),
        worktree: false,
        from_sarif: None,
        resume_trace_id: None,
        redact_secrets: true,
        allow_secret_env: Vec::new(),
        base_scip: None,
        head_scip: None,
        max_retries: 0,
        test_cmd: None,
        srt_bin: Some(mock_srt.to_path_buf()),
        container_use_bin: None,
        srt_settings_override: None,
        origin_trace_id: None,
        db_path: None,
        candidate_utterances: Vec::new(),
        candidate_lang: None,
        json: true,
    }
}

#[test]
fn adr0026_all_five_runners_stage_exact_curated_hosts_replace_legacy_and_isolate_test_cmd() {
    let tmp = ScopedNonTmpDir::new("five-runners");
    let repo = tmp.path().join("repo");
    let cortex_home = tmp.path().join("cortex-home");
    init_git_repo(&repo);

    // Commit an un-upgraded v3.17.0 SRT profile (`["api.anthropic.com"]` + `["*"]` without `_cortex/**`)
    // to prove every runner strictly REPLACES legacy `["api.anthropic.com"]`, normalizes `deniedDomains: []`,
    // and augments `_cortex/**`.
    fs::create_dir_all(repo.join("profiles")).expect("mkdir profiles");
    fs::write(
        repo.join("profiles/.srt-settings.json"),
        serde_json::to_string_pretty(&build_v317_legacy_srt_value()).unwrap(),
    )
    .expect("write legacy srt profile");
    run_git(&repo, &["add", "profiles/.srt-settings.json"]);
    run_git(&repo, &["commit", "-q", "-m", "legacy v3.17.0 srt"]);
    let base_oid = run_git(&repo, &["rev-parse", "HEAD"]);

    let cases: &[(&str, OrchestrateAgentHarness)] = &[
        ("claude", OrchestrateAgentHarness::Claude),
        ("claude-code", OrchestrateAgentHarness::Claude),
        ("agy", OrchestrateAgentHarness::Agy),
        ("antigravity", OrchestrateAgentHarness::Agy),
        ("codex", OrchestrateAgentHarness::Codex),
        ("opencode", OrchestrateAgentHarness::OpenCode),
        ("pi", OrchestrateAgentHarness::Pi),
    ];

    for (idx, (flag_name, harness)) in cases.iter().enumerate() {
        // 1a. Explicit `--agent <flag_name>` with raw `--cmd`.
        let cap_agent = tmp.path().join(format!("cap-agent-{idx}"));
        let mock_agent = tmp.path().join(format!("mock-agent-{idx}"));
        write_capturing_mock_srt(&mock_agent, &cap_agent, false);

        let mut opts = base_orchestrate_opts(&repo, &cortex_home, &mock_agent, &base_oid, "true");
        opts.agent = Some((*flag_name).to_string());
        let report = execute_orchestrate(&opts);
        assert_eq!(
            report.exit_code, EXIT_OK,
            "--agent {flag_name} failed: {report:?}"
        );

        let staged = read_captured_json(&cap_agent, 1);
        let expected_hosts: Vec<String> = curated_srt_allowed_domains_for_harness(*harness)
            .iter()
            .map(|h| (*h).to_string())
            .collect();
        assert_eq!(
            json_str_list(&staged, "/network/allowedDomains"),
            expected_hosts,
            "--agent {flag_name} must replace legacy allowedDomains with exact curated hosts"
        );
        assert!(
            json_str_list(&staged, "/network/deniedDomains").is_empty(),
            "--agent {flag_name} must normalize deniedDomains to []"
        );
        let deny_write = json_str_list(&staged, "/filesystem/denyWrite");
        for req in ["_cortex", "_cortex/**", "**/_cortex", "**/_cortex/**"] {
            assert!(
                deny_write.iter().any(|entry| entry == req),
                "--agent {flag_name} missing `{req}` in denyWrite"
            );
        }

        // 1b. Auto-inferred harness from `--cmd "preset:<flag_name>:<task>"` with separate `--test-cmd`.
        let cap_preset = tmp.path().join(format!("cap-preset-{idx}"));
        let mock_preset = tmp.path().join(format!("mock-preset-{idx}"));
        write_capturing_mock_srt(&mock_preset, &cap_preset, false);

        let mut preset_opts = base_orchestrate_opts(
            &repo,
            &cortex_home,
            &mock_preset,
            &base_oid,
            &format!("preset:{flag_name}:Run verification task"),
        );
        preset_opts.test_cmd = Some("echo running-tests".to_string());
        let preset_report = execute_orchestrate(&preset_opts);
        assert_eq!(
            preset_report.exit_code, EXIT_OK,
            "preset:{flag_name} with --test-cmd failed: {preset_report:?}"
        );

        let primary_path = fs::read_to_string(cap_preset.join("call-1.path")).unwrap();
        let test_path = fs::read_to_string(cap_preset.join("call-2.path")).unwrap();
        assert_ne!(
            primary_path, test_path,
            "--test-cmd must receive a distinct ephemeral 0400 SRT settings file"
        );

        let primary_json = read_captured_json(&cap_preset, 1);
        let test_json = read_captured_json(&cap_preset, 2);
        assert_eq!(
            json_str_list(&primary_json, "/network/allowedDomains"),
            expected_hosts
        );
        assert!(json_str_list(&primary_json, "/network/deniedDomains").is_empty());
        assert!(
            json_str_list(&test_json, "/network/allowedDomains").is_empty(),
            "--test-cmd must run strictly zero-egress (allowedDomains: [])"
        );
        assert!(json_str_list(&test_json, "/network/deniedDomains").is_empty());
    }
}

#[test]
fn adr0026_barrier_aborts_if_test_cmd_staged_profile_tampered() {
    let tmp = ScopedNonTmpDir::new("test-barrier");
    let repo = tmp.path().join("repo");
    let cortex_home = tmp.path().join("cortex-home");
    let test_marker = tmp.path().join("test-cmd-should-not-run");
    init_git_repo(&repo);
    let base_oid = run_git(&repo, &["rev-parse", "HEAD"]);

    // Commit canonical v3.18.0 profile so staging succeeds regardless of on-disk Tier-1 handoff state.
    fs::create_dir_all(repo.join("profiles")).expect("mkdir profiles");
    fs::write(
        repo.join("profiles/.srt-settings.json"),
        serde_json::to_string_pretty(&build_v318_canonical_srt_value()).unwrap(),
    )
    .expect("write canonical srt");
    run_git(&repo, &["add", "profiles/.srt-settings.json"]);
    run_git(&repo, &["commit", "-q", "-m", "canonical srt"]);
    let head_oid = run_git(&repo, &["rev-parse", "HEAD"]);
    assert_ne!(base_oid, head_oid);

    // Mock srt that tampers the mode of the staged secondary `cortex-srt-test-settings-*.json` file
    // during Attempt 1 so `barrier::verify_staged_profiles` must halt with EXIT 78 BEFORE `--test-cmd`.
    let mock_tamper = tmp.path().join("mock-srt-tamper-test-profile");
    let run_dir = cortex_home.join("run");
    write_executable(
        &mock_tamper,
        &format!(
            r#"#!/bin/sh
set -eu
shift 2
for f in "{run_dir}"/cortex-srt-test-settings-*.json; do
  if [ -f "$f" ]; then
    chmod 0600 "$f"
  fi
done
exec "$@"
"#,
            run_dir = run_dir.display()
        ),
    );

    let mut opts = base_orchestrate_opts(&repo, &cortex_home, &mock_tamper, &head_oid, "true");
    opts.agent = Some("codex".to_string());
    opts.test_cmd = Some(format!("touch '{}'", test_marker.display()));
    let report = execute_orchestrate(&opts);
    assert_eq!(
        report.exit_code, POLICY_TAMPER_DETECTED,
        "tampering staged --test-cmd 0400 file must abort barrier with EXIT 78: {report:?}"
    );
    assert!(
        !test_marker.exists(),
        "--test-cmd must never execute after secondary staged profile tamper"
    );
}

#[test]
fn adr0026_doc07_static_validation_accepts_canonical_and_n1_rejects_drift_and_parser_differentials()
{
    let canonical_val = build_v318_canonical_srt_value();
    let canonical_str = serde_json::to_string_pretty(&canonical_val).unwrap();

    // Positive static matrix: [] / ["api.anthropic.com"] × [] / ["*"].
    for (allowed, denied) in [
        (json!([]), json!([])),
        (json!(["api.anthropic.com"]), json!([])),
        (json!(["api.anthropic.com"]), json!(["*"])),
        (json!([]), json!(["*"])),
    ] {
        let mut candidate = canonical_val.clone();
        candidate["network"]["allowedDomains"] = allowed.clone();
        candidate["network"]["deniedDomains"] = denied.clone();
        validate_srt_settings_json_str(&candidate.to_string()).unwrap_or_else(|err| {
            panic!("static DOC-07 must accept allowed={allowed} denied={denied}: {err}")
        });
    }

    // Drift: pre-v3.18.0 profile lacking `_cortex/**` fails DOC-07 with EXIT 78.
    let legacy_v317 = serde_json::to_string_pretty(&build_v317_legacy_srt_value()).unwrap();
    let drift_err = validate_srt_settings_json_str(&legacy_v317)
        .expect_err("pre-v3.18.0 profile lacking _cortex/** must fail DOC-07");
    assert!(drift_err.contains("_cortex"), "{drift_err}");

    let tmp = ScopedNonTmpDir::new("doc07-drift");
    let ws = tmp.path().join("ws");
    let ch = tmp.path().join("ch");
    init_git_repo(&ws);
    fs::create_dir_all(ws.join("profiles")).unwrap();
    fs::create_dir_all(&ch).unwrap();
    fs::set_permissions(&ch, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(ws.join("profiles/.srt-settings.json"), &legacy_v317).unwrap();
    let doc_report = execute_doctor_checks(&DoctorOptions {
        workspace: ws.clone(),
        cortex_home: ch,
        socket_override: None,
        heavy_inits: 0,
    });
    let doc07 = doc_report
        .checks
        .iter()
        .find(|chk| chk.id == "DOC-07")
        .expect("DOC-07 check present");
    assert_eq!(doc07.status, "failed");
    assert_eq!(doc_report.exit_code, POLICY_TAMPER_DETECTED);

    // Negative static allowedDomains: 8-host union and non-Anthropic hosts must fail static DOC-07.
    let mut eight_host = canonical_val.clone();
    eight_host["network"]["allowedDomains"] = json!(CURATED_SRT_ALLOWED_DOMAINS);
    assert!(
        validate_srt_settings_json_str(&eight_host.to_string()).is_err(),
        "static DOC-07 must reject 8-host union"
    );
    validate_srt_settings_json_str_with_mode(
        &eight_host.to_string(),
        SrtAllowedDomainsMode::ExplicitOverrideCuratedSubset,
    )
    .expect("explicit override mode permits 8-host curated union");

    let mut opencode_static = canonical_val.clone();
    opencode_static["network"]["allowedDomains"] = json!(["opencode.ai"]);
    assert!(
        validate_srt_settings_json_str(&opencode_static.to_string()).is_err(),
        "static DOC-07 must reject opencode.ai"
    );

    let mut openai_static = canonical_val.clone();
    openai_static["network"]["allowedDomains"] = json!(["api.openai.com"]);
    assert!(
        validate_srt_settings_json_str(&openai_static.to_string()).is_err(),
        "static DOC-07 must reject api.openai.com"
    );

    // Negative extra / non-string deniedDomains.
    for bad_denied in [
        json!(["*", "foo.com"]),
        json!(["evil.com"]),
        json!(["*", "*"]),
        json!([null]),
        json!([123]),
    ] {
        let mut candidate = canonical_val.clone();
        candidate["network"]["deniedDomains"] = bad_denied.clone();
        let err = match validate_srt_settings_json_str(&candidate.to_string()) {
            Err(err) => err,
            Ok(count) => panic!("must reject deniedDomains={bad_denied}, got Ok({count})"),
        };
        assert!(err.contains("POLICY_TAMPER_DETECTED"), "{err}");
    }

    // Negative parser-differential matrix across BOTH static and override modes.
    for bad_allowed in [
        json!(["API.OPENAI.COM"]),
        json!(["API.ANTHROPIC.COM"]),
        json!(["api.openai.com."]),
        json!(["api.anthropic.com."]),
        json!([null]),
        json!([123]),
        json!([{}]),
        json!(["*"]),
        json!(["*.openai.com"]),
        json!(["127.0.0.1"]),
        json!(["169.254.169.254"]),
        json!(["::1"]),
        json!(["[::1]"]),
        json!(["localhost"]),
        json!(["printer.local"]),
        json!(["https://api.openai.com"]),
        json!(["api.openai.com:443"]),
        json!(["api.openai.com/v1"]),
        json!([" api.openai.com "]),
        json!(["api.openai.com\n"]),
        json!(["api.%6fpenai.com"]),
        json!(["api.anthropic.com", "api.anthropic.com"]),
        json!(["evil.example.com"]),
        json!(["opncd.ai"]),
        json!(["api.opencode.ai"]),
        json!(["models.dev"]),
        json!(["*.opencode.ai"]),
    ] {
        let mut candidate = canonical_val.clone();
        candidate["network"]["allowedDomains"] = bad_allowed.clone();
        let serialized = candidate.to_string();
        let err_static = match validate_srt_settings_json_str(&serialized) {
            Err(err) => err,
            Ok(count) => panic!("static mode must reject {bad_allowed}, got Ok({count})"),
        };
        assert!(
            err_static.contains("POLICY_TAMPER_DETECTED"),
            "{err_static}"
        );
        let err_override = match validate_srt_settings_json_str_with_mode(
            &serialized,
            SrtAllowedDomainsMode::ExplicitOverrideCuratedSubset,
        ) {
            Err(err) => err,
            Ok(count) => panic!("override mode must reject {bad_allowed}, got Ok({count})"),
        };
        assert!(
            err_override.contains("POLICY_TAMPER_DETECTED"),
            "{err_override}"
        );
    }

    // Untrusted repo committing an 8-host static `profiles/.srt-settings.json` fails orchestrate with EXIT 78
    // even when `--agent opencode` is supplied.
    let repo = tmp.path().join("untrusted-repo");
    init_git_repo(&repo);
    fs::create_dir_all(repo.join("profiles")).unwrap();
    fs::write(
        repo.join("profiles/.srt-settings.json"),
        serde_json::to_string_pretty(&eight_host).unwrap(),
    )
    .unwrap();
    run_git(&repo, &["add", "profiles/.srt-settings.json"]);
    run_git(&repo, &["commit", "-q", "-m", "untrusted 8-host static"]);
    let head_oid = run_git(&repo, &["rev-parse", "HEAD"]);
    let cap = tmp.path().join("cap-untrusted");
    let mock = tmp.path().join("mock-untrusted");
    write_capturing_mock_srt(&mock, &cap, false);
    let mut opts = base_orchestrate_opts(&repo, &tmp.path().join("ch2"), &mock, &head_oid, "true");
    opts.agent = Some("opencode".to_string());
    let rep = execute_orchestrate(&opts);
    assert_eq!(rep.exit_code, POLICY_TAMPER_DETECTED, "{rep:?}");

    // Ensure canonical string itself passes cleanly.
    validate_srt_settings_json_str(&canonical_str).expect("canonical v3.18.0 profile passes");
}

#[test]
fn adr0026_cli_conflicts_srt_override_precedence_and_resume_agent_binding() {
    let tmp = ScopedNonTmpDir::new("cli-override-resume");
    let repo = tmp.path().join("repo");
    let cortex_home = tmp.path().join("cortex-home");
    init_git_repo(&repo);
    fs::create_dir_all(repo.join("profiles")).unwrap();
    let canonical_val = build_v318_canonical_srt_value();
    fs::write(
        repo.join("profiles/.srt-settings.json"),
        serde_json::to_string_pretty(&canonical_val).unwrap(),
    )
    .unwrap();
    run_git(&repo, &["add", "profiles/.srt-settings.json"]);
    run_git(&repo, &["commit", "-q", "-m", "canonical srt"]);
    let base_oid = run_git(&repo, &["rev-parse", "HEAD"]);

    let cap = tmp.path().join("cap");
    let mock = tmp.path().join("mock-srt");
    write_capturing_mock_srt(&mock, &cap, false);

    // 1. Conflicting `--agent claude` and `--cmd "preset:codex:fix"` -> EXIT 64 (`CLI_USAGE_ERROR`).
    let mut conflict_opts =
        base_orchestrate_opts(&repo, &cortex_home, &mock, &base_oid, "preset:codex:fix");
    conflict_opts.agent = Some("claude".to_string());
    let rep_conflict = execute_orchestrate(&conflict_opts);
    assert_eq!(
        rep_conflict.exit_code, CORTEX_ERR_SHALLOW_REPO,
        "{rep_conflict:?}"
    );
    assert_eq!(rep_conflict.state, "CLI_USAGE_ERROR");

    // 2. Matching alias `--agent claude-code` + `preset:claude:fix` -> EXIT 0.
    let mut alias_opts =
        base_orchestrate_opts(&repo, &cortex_home, &mock, &base_oid, "preset:claude:fix");
    alias_opts.agent = Some("claude-code".to_string());
    let rep_alias = execute_orchestrate(&alias_opts);
    assert_eq!(rep_alias.exit_code, EXIT_OK, "{rep_alias:?}");
    assert_eq!(
        json_str_list(&read_captured_json(&cap, 1), "/network/allowedDomains"),
        vec!["api.anthropic.com".to_string()]
    );

    // 3. `--srt-settings` exceeding `--agent codex` hosts -> EXIT 64 (`CLI_USAGE_ERROR`).
    let mut wide_override = canonical_val.clone();
    wide_override["network"]["allowedDomains"] = json!(["api.openai.com", "openrouter.ai"]);
    wide_override["network"]["deniedDomains"] = json!(["*"]);
    let wide_path = tmp.path().join("wide-override.json");
    fs::write(
        &wide_path,
        serde_json::to_string_pretty(&wide_override).unwrap(),
    )
    .unwrap();
    let mut exceed_opts = base_orchestrate_opts(&repo, &cortex_home, &mock, &base_oid, "true");
    exceed_opts.agent = Some("codex".to_string());
    exceed_opts.srt_settings_override = Some(wide_path.clone());
    let rep_exceed = execute_orchestrate(&exceed_opts);
    assert_eq!(
        rep_exceed.exit_code, CORTEX_ERR_SHALLOW_REPO,
        "{rep_exceed:?}"
    );
    assert_eq!(rep_exceed.state, "CLI_USAGE_ERROR");

    // 4. Explicit `--srt-settings` with `deniedDomains: ["*"]` (valid subset of opencode) ->
    //    EXIT 0 and staged `deniedDomains` normalized to `[]`!
    let mut subset_opts = base_orchestrate_opts(&repo, &cortex_home, &mock, &base_oid, "true");
    subset_opts.agent = Some("opencode".to_string());
    subset_opts.srt_settings_override = Some(wide_path.clone());
    let rep_subset = execute_orchestrate(&subset_opts);
    assert_eq!(rep_subset.exit_code, EXIT_OK, "{rep_subset:?}");
    let staged_override = read_captured_json(&cap, 2);
    assert_eq!(
        json_str_list(&staged_override, "/network/allowedDomains"),
        vec!["api.openai.com".to_string(), "openrouter.ai".to_string()]
    );
    assert!(
        json_str_list(&staged_override, "/network/deniedDomains").is_empty(),
        "explicit --srt-settings override must normalize deniedDomains: [\"*\"] -> []"
    );

    // 5. Explicit `--srt-settings` without `--agent` still normalizes `deniedDomains: ["*"] -> []`.
    let mut no_agent_override =
        base_orchestrate_opts(&repo, &cortex_home, &mock, &base_oid, "true");
    no_agent_override.srt_settings_override = Some(wide_path.clone());
    let rep_no_agent = execute_orchestrate(&no_agent_override);
    assert_eq!(rep_no_agent.exit_code, EXIT_OK, "{rep_no_agent:?}");
    let staged_no_agent = read_captured_json(&cap, 3);
    assert_eq!(
        json_str_list(&staged_no_agent, "/network/allowedDomains"),
        vec!["api.openai.com".to_string(), "openrouter.ai".to_string()]
    );
    assert!(json_str_list(&staged_no_agent, "/network/deniedDomains").is_empty());

    // 6. Symlinked `--srt-settings` fails closed with EXIT 78 (`O_NOFOLLOW`).
    let sym_override = tmp.path().join("sym-override.json");
    symlink(&wide_path, &sym_override).expect("create override symlink");
    let mut sym_opts = base_orchestrate_opts(&repo, &cortex_home, &mock, &base_oid, "true");
    sym_opts.srt_settings_override = Some(sym_override);
    let rep_sym = execute_orchestrate(&sym_opts);
    assert_eq!(rep_sym.exit_code, POLICY_TAMPER_DETECTED, "{rep_sym:?}");

    // 7. Exact `--resume` agent binding (`None->Some`, `Some(A)->Some(B)`, `Some(A)->None` -> EXIT 78;
    //    `Some(A)->Some(A)` succeeds).
    let run_dir = cortex_home.join("run");
    let cp_none = OrchestrateResumeCheckpoint {
        trace_id: "trace-adr26-none".to_string(),
        task_base_oid: base_oid.clone(),
        runner: "srt".to_string(),
        agent: None,
        attempt: 1,
        last_feedback: "prev".to_string(),
        last_tree_oid: None,
        agent_session_id: None,
        updated_at: "2026-12-07T00:00:00Z".to_string(),
    };
    cp_none.save_nofollow(&run_dir).expect("save cp_none");

    let cp_claude = OrchestrateResumeCheckpoint {
        trace_id: "trace-adr26-claude".to_string(),
        agent: Some(OrchestrateAgentHarness::Claude),
        ..cp_none.clone()
    };
    cp_claude.save_nofollow(&run_dir).expect("save cp_claude");

    // None -> Some(Codex) -> EXIT 78
    let mut r_none_to_some = base_orchestrate_opts(&repo, &cortex_home, &mock, &base_oid, "true");
    r_none_to_some.max_retries = 2;
    r_none_to_some.resume_trace_id = Some("trace-adr26-none".to_string());
    r_none_to_some.agent = Some("codex".to_string());
    assert_eq!(
        execute_orchestrate(&r_none_to_some).exit_code,
        POLICY_TAMPER_DETECTED
    );

    // Some(Claude) -> Some(Codex) -> EXIT 78
    let mut r_a_to_b = base_orchestrate_opts(&repo, &cortex_home, &mock, &base_oid, "true");
    r_a_to_b.max_retries = 2;
    r_a_to_b.resume_trace_id = Some("trace-adr26-claude".to_string());
    r_a_to_b.agent = Some("codex".to_string());
    assert_eq!(
        execute_orchestrate(&r_a_to_b).exit_code,
        POLICY_TAMPER_DETECTED
    );

    // Some(Claude) -> None -> EXIT 78
    let mut r_some_to_none = base_orchestrate_opts(&repo, &cortex_home, &mock, &base_oid, "true");
    r_some_to_none.max_retries = 2;
    r_some_to_none.resume_trace_id = Some("trace-adr26-claude".to_string());
    assert_eq!(
        execute_orchestrate(&r_some_to_none).exit_code,
        POLICY_TAMPER_DETECTED
    );

    // Some(Claude) -> Some(Claude) -> EXIT 0
    let mut r_match = base_orchestrate_opts(&repo, &cortex_home, &mock, &base_oid, "true");
    r_match.max_retries = 2;
    r_match.resume_trace_id = Some("trace-adr26-claude".to_string());
    r_match.agent = Some("claude".to_string());
    let rep_match = execute_orchestrate(&r_match);
    assert_eq!(rep_match.exit_code, EXIT_OK, "{rep_match:?}");
}

#[test]
fn adr0026_strictly_local_union_pre_worktree_parent_floor_env_pin_and_untrimmed_rejection() {
    let tmp = ScopedNonTmpDir::new("strictly-local");
    let repo = tmp.path().join("repo");
    let cortex_home = tmp.path().join("cortex-home");
    init_git_repo(&repo);
    fs::create_dir_all(repo.join("profiles")).unwrap();
    let canonical_val = build_v318_canonical_srt_value();
    fs::write(
        repo.join("profiles/.srt-settings.json"),
        serde_json::to_string_pretty(&canonical_val).unwrap(),
    )
    .unwrap();

    let make_controls = |egress_mode: &str| {
        let mut controls = PolicyControls::minimal_solo_baseline(false, BTreeSet::new(), 1);
        controls.egress_mode = egress_mode.to_string();
        controls
    };

    // Commit `cloud_llm` policy.lock.json at task_base.
    let cloud_controls = make_controls("cloud_llm");
    let strict_controls = make_controls("strictly_local");
    let base_lock = compute_policy_lock(&repo, &cloud_controls, &["repo:cloud".to_string()])
        .expect("compute base cloud lock");
    write_policy_lock_nofollow(&repo, &base_lock).expect("write base cloud lock");
    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-q", "-m", "base cloud_llm"]);
    let base_oid = run_git(&repo, &["rev-parse", "HEAD"]);

    // 4a. Uncommitted local `caller_workspace` tightening to `strictly_local` MUST still take
    //     effect under `--worktree` (loaded pre-`--worktree`!), forcing `allowedDomains: []` AND
    //     pinning child `CORTEX_EGRESS_MODE=strictly_local` even when host sets `cloud_llm`!
    let strict_caller_lock =
        compute_policy_lock(&repo, &strict_controls, &["repo:strict".to_string()])
            .expect("compute uncommitted strict lock");
    write_policy_lock_nofollow(&repo, &strict_caller_lock).expect("write uncommitted strict lock");

    let cap_wt = tmp.path().join("cap-wt");
    let mock_wt = tmp.path().join("mock-wt");
    write_capturing_mock_srt(&mock_wt, &cap_wt, false);

    let bin_out = Command::new(cortex_bin())
        .env("CORTEX_DISABLE_LOCAL_METRICS", "1")
        .env("CORTEX_EGRESS_MODE", "cloud_llm")
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .env_remove("CORTEX_SUBAGENT_HARNESS")
        .env_remove("CORTEX_EPISTEMIC_DEFAULT")
        .args([
            "orchestrate",
            "--worktree",
            "--runner",
            "srt",
            "--agent",
            "codex",
            "--srt-bin",
            mock_wt.to_str().unwrap(),
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--base",
            &base_oid,
            "--max-retries",
            "0",
            "--cmd",
            "true",
            "--test-cmd",
            "true",
            "--json",
        ])
        .output()
        .expect("spawn cortex orchestrate --worktree");
    assert_eq!(
        bin_out.status.code(),
        Some(EXIT_OK as i32),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&bin_out.stdout),
        String::from_utf8_lossy(&bin_out.stderr)
    );
    let wt_staged = read_captured_json(&cap_wt, 1);
    assert!(
        json_str_list(&wt_staged, "/network/allowedDomains").is_empty(),
        "pre-worktree caller_workspace strictly_local must force allowedDomains: []"
    );
    assert!(json_str_list(&wt_staged, "/network/deniedDomains").is_empty());
    let child_egress = fs::read_to_string(cap_wt.join("call-1.egress")).unwrap();
    assert_eq!(
        child_egress, "strictly_local",
        "child process must have CORTEX_EGRESS_MODE=strictly_local pinned over host cloud_llm"
    );
    let wt_test_staged = read_captured_json(&cap_wt, 2);
    assert!(
        json_str_list(&wt_test_staged, "/network/allowedDomains").is_empty(),
        "strictly_local --test-cmd must keep allowedDomains: []"
    );
    let test_child_egress = fs::read_to_string(cap_wt.join("call-2.egress")).unwrap();
    assert_eq!(
        test_child_egress, "strictly_local",
        "--test-cmd child process must also have CORTEX_EGRESS_MODE=strictly_local pinned"
    );

    // 4b. Commit `strictly_local` at `strict_oid` and verify:
    //     - non-empty `--srt-settings` fails closed with EXIT 78,
    //     - empty `--srt-settings` succeeds,
    //     - deleting or relaxing `caller_workspace/policy.lock.json` cannot weaken `task_base`!
    run_git(&repo, &["add", "policy.lock.json"]);
    run_git(&repo, &["commit", "-q", "-m", "commit strictly_local"]);
    let strict_oid = run_git(&repo, &["rev-parse", "HEAD"]);

    let mut non_empty_override = canonical_val.clone();
    non_empty_override["network"]["allowedDomains"] = json!(["api.openai.com"]);
    let non_empty_path = tmp.path().join("non-empty-override.json");
    fs::write(
        &non_empty_path,
        serde_json::to_string_pretty(&non_empty_override).unwrap(),
    )
    .unwrap();
    let mut strict_ov_opts =
        base_orchestrate_opts(&repo, &cortex_home, &mock_wt, &strict_oid, "true");
    strict_ov_opts.agent = Some("codex".to_string());
    strict_ov_opts.srt_settings_override = Some(non_empty_path);
    assert_eq!(
        execute_orchestrate(&strict_ov_opts).exit_code,
        POLICY_TAMPER_DETECTED
    );

    let empty_override_path = tmp.path().join("empty-override.json");
    fs::write(
        &empty_override_path,
        serde_json::to_string_pretty(&canonical_val).unwrap(),
    )
    .unwrap();
    let mut strict_empty_opts =
        base_orchestrate_opts(&repo, &cortex_home, &mock_wt, &strict_oid, "true");
    strict_empty_opts.srt_settings_override = Some(empty_override_path);
    assert_eq!(execute_orchestrate(&strict_empty_opts).exit_code, EXIT_OK);

    // Delete `caller_workspace/policy.lock.json` while `task_base = strict_oid` under `--worktree`:
    // union MUST still enforce `allowedDomains: []`.
    fs::remove_file(repo.join("policy.lock.json")).expect("delete caller policy.lock.json");
    let cap_del = tmp.path().join("cap-del");
    let mock_del = tmp.path().join("mock-del");
    write_capturing_mock_srt(&mock_del, &cap_del, false);
    let mut del_opts = base_orchestrate_opts(&repo, &cortex_home, &mock_del, &strict_oid, "true");
    del_opts.worktree = true;
    del_opts.agent = Some("codex".to_string());
    let rep_del = execute_orchestrate(&del_opts);
    assert_eq!(rep_del.exit_code, EXIT_OK, "{rep_del:?}");
    assert!(
        json_str_list(&read_captured_json(&cap_del, 1), "/network/allowedDomains").is_empty(),
        "deleting caller policy.lock.json must not weaken task_base strictly_local"
    );

    // 4c. `parent_controls_floor.egress_mode = "strictly_local"` enforces `allowedDomains: []`
    //     even when `effective_controls.egress_mode = "cloud_llm"`.
    let floor_lock = compute_policy_lock_with_parent_floor(
        &repo,
        &cloud_controls,
        &["org:strict".to_string(), "repo:cloud".to_string()],
        Some(&strict_controls),
    )
    .expect("compute parent floor lock");
    write_policy_lock_nofollow(&repo, &floor_lock).expect("write parent floor lock");
    run_git(&repo, &["add", "policy.lock.json"]);
    run_git(
        &repo,
        &[
            "commit",
            "-q",
            "-m",
            "commit parent_controls_floor strictly_local",
        ],
    );
    let floor_oid = run_git(&repo, &["rev-parse", "HEAD"]);

    let cap_floor = tmp.path().join("cap-floor");
    let mock_floor = tmp.path().join("mock-floor");
    write_capturing_mock_srt(&mock_floor, &cap_floor, false);
    let mut floor_opts =
        base_orchestrate_opts(&repo, &cortex_home, &mock_floor, &floor_oid, "true");
    floor_opts.agent = Some("agy".to_string());
    let rep_floor = execute_orchestrate(&floor_opts);
    assert_eq!(
        rep_floor.attempt_history.len(),
        1,
        "expected attempt 1 record: {rep_floor:?}"
    );
    assert_eq!(rep_floor.attempt_history[0].runner_exit_code, 0);
    assert!(
        json_str_list(
            &read_captured_json(&cap_floor, 1),
            "/network/allowedDomains"
        )
        .is_empty(),
        "parent_controls_floor strictly_local must force allowedDomains: []"
    );
    assert_eq!(
        fs::read_to_string(cap_floor.join("call-1.egress")).unwrap(),
        "strictly_local",
        "parent_controls_floor strictly_local must pin child CORTEX_EGRESS_MODE=strictly_local"
    );
    assert_eq!(
        rep_floor.exit_code, POLICY_TAMPER_DETECTED,
        "post-step ci-check must also catch parent_controls_floor ratchet downgrade: {rep_floor:?}"
    );

    // 4d. Untrimmed, uppercase, or unknown `egress_mode` in EITHER `effective_controls` OR
    //     `parent_controls_floor` fails closed with EXIT 78 (`POLICY_TAMPER_DETECTED`).
    for bad_mode in [
        "STRICTLY_LOCAL",
        " strictly_local ",
        " cloud_llm\n",
        "offline",
    ] {
        let bad_controls = make_controls(bad_mode);
        let lock_bad_eff = compute_policy_lock(&repo, &bad_controls, &["repo:bad".to_string()])
            .expect("seal bad eff lock");
        write_policy_lock_nofollow(&repo, &lock_bad_eff).unwrap();
        let opts_bad = base_orchestrate_opts(&repo, &cortex_home, &mock_floor, &base_oid, "true");
        let rep_bad = execute_orchestrate(&opts_bad);
        assert_eq!(
            rep_bad.exit_code, POLICY_TAMPER_DETECTED,
            "bad effective egress_mode `{bad_mode:?}` must fail closed: {rep_bad:?}"
        );

        let lock_bad_floor = compute_policy_lock_with_parent_floor(
            &repo,
            &strict_controls,
            &["org:bad".to_string()],
            Some(&bad_controls),
        )
        .expect("seal bad floor lock");
        write_policy_lock_nofollow(&repo, &lock_bad_floor).unwrap();
        let rep_bad_floor = execute_orchestrate(&opts_bad);
        assert_eq!(
            rep_bad_floor.exit_code, POLICY_TAMPER_DETECTED,
            "bad parent_controls_floor egress_mode `{bad_mode:?}` must fail closed: {rep_bad_floor:?}"
        );
    }

    // 4e. Commit valid `cloud_llm` lockfile and verify stderr advisory when staging `[]`
    //     without `--agent` / `preset:` / `--srt-settings` while keeping `--json` stdout valid.
    write_policy_lock_nofollow(&repo, &base_lock).unwrap();
    run_git(&repo, &["add", "policy.lock.json"]);
    run_git(&repo, &["commit", "-q", "-m", "restore cloud_llm"]);
    let cloud_head_oid = run_git(&repo, &["rev-parse", "HEAD"]);

    let cap_adv = tmp.path().join("cap-adv");
    let mock_adv = tmp.path().join("mock-adv");
    write_capturing_mock_srt(&mock_adv, &cap_adv, false);
    let adv_out = Command::new(cortex_bin())
        .env("CORTEX_DISABLE_LOCAL_METRICS", "1")
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .env_remove("CORTEX_SUBAGENT_HARNESS")
        .env_remove("CORTEX_EPISTEMIC_DEFAULT")
        .args([
            "orchestrate",
            "--runner",
            "srt",
            "--srt-bin",
            mock_adv.to_str().unwrap(),
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--base",
            &cloud_head_oid,
            "--max-retries",
            "0",
            "--cmd",
            "true",
            "--json",
        ])
        .output()
        .expect("spawn cortex orchestrate advisory check");
    assert_eq!(
        adv_out.status.code(),
        Some(EXIT_OK as i32),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&adv_out.stdout),
        String::from_utf8_lossy(&adv_out.stderr)
    );
    let stdout_json: Value = serde_json::from_slice(&adv_out.stdout)
        .expect("--json stdout must remain valid JSON when stderr advisory is emitted");
    assert_eq!(stdout_json["exit_code"], 0);
    let stderr_text = String::from_utf8_lossy(&adv_out.stderr);
    assert!(
        stderr_text.contains("--agent") && stderr_text.contains("preset:"),
        "expected stderr advisory mentioning --agent and preset:, got: {stderr_text}"
    );
}

#[test]
fn adr0026_unupgraded_v3170_srt_profile_passes_orchestrate_with_and_without_agent() {
    let tmp = ScopedNonTmpDir::new("n1-v3170");
    let repo = tmp.path().join("repo");
    let cortex_home = tmp.path().join("cortex-home");
    init_git_repo(&repo);
    fs::create_dir_all(repo.join("profiles")).unwrap();
    let v317_raw = serde_json::to_string_pretty(&build_v317_legacy_srt_value()).unwrap();
    fs::write(repo.join("profiles/.srt-settings.json"), &v317_raw).unwrap();
    run_git(&repo, &["add", "profiles/.srt-settings.json"]);
    run_git(&repo, &["commit", "-q", "-m", "v3.17.0 srt"]);
    let base_oid = run_git(&repo, &["rev-parse", "HEAD"]);

    // Raw un-upgraded profile fails DOC-07 drift lock (`_cortex/**` missing).
    assert!(validate_srt_settings_json_str(&v317_raw).is_err());

    let cap = tmp.path().join("cap");
    let mock = tmp.path().join("mock-srt");
    write_capturing_mock_srt(&mock, &cap, false);

    // Without `--agent`: N-1 retains `["api.anthropic.com"]`, normalizes `deniedDomains: []`, injects `_cortex/**`.
    let opts_no_agent = base_orchestrate_opts(&repo, &cortex_home, &mock, &base_oid, "true");
    let rep_no_agent = execute_orchestrate(&opts_no_agent);
    assert_eq!(rep_no_agent.exit_code, EXIT_OK, "{rep_no_agent:?}");
    let staged_no_agent = read_captured_json(&cap, 1);
    assert_eq!(
        json_str_list(&staged_no_agent, "/network/allowedDomains"),
        vec!["api.anthropic.com".to_string()]
    );
    assert!(json_str_list(&staged_no_agent, "/network/deniedDomains").is_empty());
    let deny_write = json_str_list(&staged_no_agent, "/filesystem/denyWrite");
    for req in ["_cortex", "_cortex/**", "**/_cortex", "**/_cortex/**"] {
        assert!(
            deny_write.iter().any(|entry| entry == req),
            "missing `{req}`"
        );
    }

    // With `--agent codex`: replaces legacy `["api.anthropic.com"]` with strictly `["api.openai.com"]`.
    let mut opts_codex = base_orchestrate_opts(&repo, &cortex_home, &mock, &base_oid, "true");
    opts_codex.agent = Some("codex".to_string());
    let rep_codex = execute_orchestrate(&opts_codex);
    assert_eq!(rep_codex.exit_code, EXIT_OK, "{rep_codex:?}");
    let staged_codex = read_captured_json(&cap, 2);
    assert_eq!(
        json_str_list(&staged_codex, "/network/allowedDomains"),
        vec!["api.openai.com".to_string()]
    );
    assert!(json_str_list(&staged_codex, "/network/deniedDomains").is_empty());
}

#[test]
fn adr0031_opencode_zen_egress_allowlist_and_disable_share_pinning() {
    let tmp = ScopedNonTmpDir::new("adr31-opencode-zen");
    let repo = tmp.path().join("repo");
    let cortex_home = tmp.path().join("cortex-home");
    init_git_repo(&repo);
    fs::create_dir_all(repo.join("profiles")).unwrap();
    let canonical_val = build_v318_canonical_srt_value();
    fs::write(
        repo.join("profiles/.srt-settings.json"),
        serde_json::to_string_pretty(&canonical_val).unwrap(),
    )
    .unwrap();
    run_git(&repo, &["add", "profiles/.srt-settings.json"]);
    run_git(&repo, &["commit", "-q", "-m", "canonical srt"]);
    let base_oid = run_git(&repo, &["rev-parse", "HEAD"]);

    assert_eq!(CURATED_SRT_ALLOWED_DOMAINS.len(), 8);
    assert!(CURATED_SRT_ALLOWED_DOMAINS.contains(&"opencode.ai"));

    // Capturing mock srt that also records `OPENCODE_DISABLE_SHARE` for every invocation.
    let cap_agent = tmp.path().join("cap-agent");
    fs::create_dir_all(&cap_agent).unwrap();
    let mock_share = tmp.path().join("mock-srt-share");
    write_executable(
        &mock_share,
        &format!(
            r#"#!/bin/sh
set -eu
[ "$1" = "--settings" ]
SETTINGS_FILE="$2"
shift 2
COUNT_FILE="{cap}/count"
N=0
if [ -f "$COUNT_FILE" ]; then N="$(cat "$COUNT_FILE")"; fi
N=$((N + 1))
printf '%s' "$N" > "$COUNT_FILE"
cp "$SETTINGS_FILE" "{cap}/call-$N.json"
printf '%s' "${{OPENCODE_DISABLE_SHARE:-}}" > "{cap}/call-$N.share"
exit 0
"#,
            cap = cap_agent.display()
        ),
    );

    // 1. `--agent opencode` with host `OPENCODE_DISABLE_SHARE=0` explicitly passed via
    //    `--allow-secret-env OPENCODE_DISABLE_SHARE` MUST still pin `OPENCODE_DISABLE_SHARE=1`
    //    on BOTH primary and `--test-cmd`, while staging `opencode.ai` only on primary.
    let cli_out = Command::new(cortex_bin())
        .env("CORTEX_DISABLE_LOCAL_METRICS", "1")
        .env("OPENCODE_DISABLE_SHARE", "0")
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .env_remove("CORTEX_SUBAGENT_HARNESS")
        .env_remove("CORTEX_EPISTEMIC_DEFAULT")
        .args([
            "orchestrate",
            "--runner",
            "srt",
            "--agent",
            "opencode",
            "--allow-secret-env",
            "OPENCODE_DISABLE_SHARE",
            "--srt-bin",
            mock_share.to_str().unwrap(),
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--base",
            &base_oid,
            "--max-retries",
            "0",
            "--cmd",
            "true",
            "--test-cmd",
            "true",
            "--json",
        ])
        .output()
        .expect("spawn cortex orchestrate for ADR-0031 share pin check");
    assert_eq!(
        cli_out.status.code(),
        Some(EXIT_OK as i32),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&cli_out.stdout),
        String::from_utf8_lossy(&cli_out.stderr)
    );
    let primary_json = read_captured_json(&cap_agent, 1);
    let test_json = read_captured_json(&cap_agent, 2);
    assert!(
        json_str_list(&primary_json, "/network/allowedDomains")
            .iter()
            .any(|h| h == "opencode.ai")
    );
    assert!(json_str_list(&primary_json, "/network/deniedDomains").is_empty());
    assert!(json_str_list(&test_json, "/network/allowedDomains").is_empty());
    assert_eq!(
        fs::read_to_string(cap_agent.join("call-1.share")).unwrap(),
        "1",
        "primary opencode command must pin OPENCODE_DISABLE_SHARE=1 against --allow-secret-env"
    );
    assert_eq!(
        fs::read_to_string(cap_agent.join("call-2.share")).unwrap(),
        "1",
        "--test-cmd must also pin OPENCODE_DISABLE_SHARE=1 when opencode is active"
    );

    // 1b. `preset:opencode:<task>` (without explicit `--agent`) MUST equally stage `opencode.ai`
    //     on primary only and pin `OPENCODE_DISABLE_SHARE=1` on BOTH primary and `--test-cmd`
    //     even when host `OPENCODE_DISABLE_SHARE=0` is forwarded via `--allow-secret-env`.
    let cap_preset = tmp.path().join("cap-preset");
    fs::create_dir_all(&cap_preset).unwrap();
    let mock_preset = tmp.path().join("mock-srt-preset");
    write_executable(
        &mock_preset,
        &format!(
            r#"#!/bin/sh
set -eu
[ "$1" = "--settings" ]
SETTINGS_FILE="$2"
shift 2
COUNT_FILE="{cap}/count"
N=0
if [ -f "$COUNT_FILE" ]; then N="$(cat "$COUNT_FILE")"; fi
N=$((N + 1))
printf '%s' "$N" > "$COUNT_FILE"
cp "$SETTINGS_FILE" "{cap}/call-$N.json"
printf '%s' "${{OPENCODE_DISABLE_SHARE:-}}" > "{cap}/call-$N.share"
exit 0
"#,
            cap = cap_preset.display()
        ),
    );
    let preset_cli = Command::new(cortex_bin())
        .env("CORTEX_DISABLE_LOCAL_METRICS", "1")
        .env("OPENCODE_DISABLE_SHARE", "0")
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .env_remove("CORTEX_SUBAGENT_HARNESS")
        .env_remove("CORTEX_EPISTEMIC_DEFAULT")
        .args([
            "orchestrate",
            "--runner",
            "srt",
            "--allow-secret-env",
            "OPENCODE_DISABLE_SHARE",
            "--srt-bin",
            mock_preset.to_str().unwrap(),
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--base",
            &base_oid,
            "--max-retries",
            "0",
            "--cmd",
            "preset:opencode:Run verification task",
            "--test-cmd",
            "true",
            "--json",
        ])
        .output()
        .expect("spawn cortex orchestrate preset:opencode share pin check");
    assert_eq!(
        preset_cli.status.code(),
        Some(EXIT_OK as i32),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&preset_cli.stdout),
        String::from_utf8_lossy(&preset_cli.stderr)
    );
    assert!(
        json_str_list(&read_captured_json(&cap_preset, 1), "/network/allowedDomains")
            .iter()
            .any(|h| h == "opencode.ai")
    );
    assert!(json_str_list(&read_captured_json(&cap_preset, 2), "/network/allowedDomains").is_empty());
    assert_eq!(
        fs::read_to_string(cap_preset.join("call-1.share")).unwrap(),
        "1",
        "preset:opencode primary must pin OPENCODE_DISABLE_SHARE=1"
    );
    assert_eq!(
        fs::read_to_string(cap_preset.join("call-2.share")).unwrap(),
        "1",
        "preset:opencode --test-cmd must pin OPENCODE_DISABLE_SHARE=1"
    );

    // 2. Explicit `--srt-settings` containing `["opencode.ai"]` WITHOUT `--agent` MUST succeed
    //    AND still pin `OPENCODE_DISABLE_SHARE=1` on both primary and `--test-cmd`.
    let mut opencode_override = canonical_val.clone();
    opencode_override["network"]["allowedDomains"] = json!(["opencode.ai"]);
    let override_path = tmp.path().join("opencode-only.json");
    fs::write(
        &override_path,
        serde_json::to_string_pretty(&opencode_override).unwrap(),
    )
    .unwrap();

    let cap_override = tmp.path().join("cap-override");
    fs::create_dir_all(&cap_override).unwrap();
    let mock_override = tmp.path().join("mock-srt-override");
    write_executable(
        &mock_override,
        &format!(
            r#"#!/bin/sh
set -eu
[ "$1" = "--settings" ]
SETTINGS_FILE="$2"
shift 2
COUNT_FILE="{cap}/count"
N=0
if [ -f "$COUNT_FILE" ]; then N="$(cat "$COUNT_FILE")"; fi
N=$((N + 1))
printf '%s' "$N" > "$COUNT_FILE"
cp "$SETTINGS_FILE" "{cap}/call-$N.json"
printf '%s' "${{OPENCODE_DISABLE_SHARE:-}}" > "{cap}/call-$N.share"
exit 0
"#,
            cap = cap_override.display()
        ),
    );
    let override_cli = Command::new(cortex_bin())
        .env("CORTEX_DISABLE_LOCAL_METRICS", "1")
        .env("OPENCODE_DISABLE_SHARE", "0")
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .env_remove("CORTEX_SUBAGENT_HARNESS")
        .env_remove("CORTEX_EPISTEMIC_DEFAULT")
        .args([
            "orchestrate",
            "--runner",
            "srt",
            "--srt-settings",
            override_path.to_str().unwrap(),
            "--allow-secret-env",
            "OPENCODE_DISABLE_SHARE",
            "--srt-bin",
            mock_override.to_str().unwrap(),
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--base",
            &base_oid,
            "--max-retries",
            "0",
            "--cmd",
            "true",
            "--test-cmd",
            "true",
            "--json",
        ])
        .output()
        .expect("spawn cortex orchestrate explicit opencode.ai override");
    assert_eq!(
        override_cli.status.code(),
        Some(EXIT_OK as i32),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&override_cli.stdout),
        String::from_utf8_lossy(&override_cli.stderr)
    );
    assert_eq!(
        json_str_list(&read_captured_json(&cap_override, 1), "/network/allowedDomains"),
        vec!["opencode.ai".to_string()]
    );
    assert!(json_str_list(&read_captured_json(&cap_override, 2), "/network/allowedDomains").is_empty());
    assert_eq!(
        fs::read_to_string(cap_override.join("call-1.share")).unwrap(),
        "1",
        "explicit --srt-settings allowing opencode.ai without --agent must pin OPENCODE_DISABLE_SHARE=1"
    );
    assert_eq!(
        fs::read_to_string(cap_override.join("call-2.share")).unwrap(),
        "1"
    );

    // 2b. Explicit `--srt-settings` containing `["opencode.ai"]` WITH `--agent opencode` MUST succeed.
    let mut with_opencode = base_orchestrate_opts(&repo, &cortex_home, &mock_override, &base_oid, "true");
    with_opencode.agent = Some("opencode".to_string());
    with_opencode.srt_settings_override = Some(override_path.clone());
    let with_opencode_rep = execute_orchestrate(&with_opencode);
    assert_eq!(
        with_opencode_rep.exit_code, EXIT_OK,
        "opencode.ai override with --agent opencode must succeed: {with_opencode_rep:?}"
    );

    // 3. Explicit `--srt-settings` containing `opencode.ai` paired with any non-opencode runner
    //    MUST fail closed with CLI_USAGE_ERROR (EXIT 64).
    for other_agent in ["claude", "codex", "agy", "pi"] {
        let mut opts = base_orchestrate_opts(&repo, &cortex_home, &mock_override, &base_oid, "true");
        opts.agent = Some(other_agent.to_string());
        opts.srt_settings_override = Some(override_path.clone());
        let rep = execute_orchestrate(&opts);
        assert_eq!(
            rep.exit_code, CORTEX_ERR_SHALLOW_REPO,
            "opencode.ai override with --agent {other_agent} must fail EXIT 64: {rep:?}"
        );
    }

    // 4. `strictly_local` lockfile MUST force `allowedDomains: []` for `--agent opencode` and
    //    reject explicit `--srt-settings` containing `opencode.ai` with EXIT 78.
    let mut sl_controls = PolicyControls::minimal_solo_baseline(false, BTreeSet::new(), 1);
    sl_controls.egress_mode = "strictly_local".to_string();
    let sl_lock = compute_policy_lock(&repo, &sl_controls, &["repo:strict".to_string()]).unwrap();
    write_policy_lock_nofollow(&repo, &sl_lock).unwrap();
    run_git(&repo, &["add", "policy.lock.json"]);
    run_git(&repo, &["commit", "-q", "-m", "lock strictly_local"]);
    let sl_base_oid = run_git(&repo, &["rev-parse", "HEAD"]);

    let cap_sl = tmp.path().join("cap-sl");
    let mock_sl = tmp.path().join("mock-sl");
    write_capturing_mock_srt(&mock_sl, &cap_sl, false);
    let mut sl_opencode = base_orchestrate_opts(&repo, &cortex_home, &mock_sl, &sl_base_oid, "true");
    sl_opencode.agent = Some("opencode".to_string());
    let sl_rep = execute_orchestrate(&sl_opencode);
    assert_eq!(sl_rep.exit_code, EXIT_OK, "{sl_rep:?}");
    assert!(
        json_str_list(&read_captured_json(&cap_sl, 1), "/network/allowedDomains").is_empty(),
        "strictly_local must force allowedDomains: [] even for --agent opencode"
    );

    let mut sl_override = base_orchestrate_opts(&repo, &cortex_home, &mock_sl, &sl_base_oid, "true");
    sl_override.srt_settings_override = Some(override_path);
    let sl_override_rep = execute_orchestrate(&sl_override);
    assert_eq!(
        sl_override_rep.exit_code, POLICY_TAMPER_DETECTED,
        "strictly_local must reject --srt-settings containing opencode.ai with EXIT 78: {sl_override_rep:?}"
    );
}
