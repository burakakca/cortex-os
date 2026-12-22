//! End-to-end CLI and `cortex doctor` (`DOC-14`) integration tests for `cortex adr health`.

use cortex_cli::exit_codes::{EXIT_CI_VIOLATION, EXIT_OK, POLICY_TAMPER_DETECTED};
use cortex_core::CortexEngine;
use cortex_core::adr_health::{CODE_ADR_BROKEN_STAMP, CODE_ADR_DEAD_PATH_GLOBS};
use cortex_core::md_sync::{adr_frontmatter_signing_digest, compute_adr_body_blake3, parse_markdown_adr};
use cortex_core::schema::Sensitivity;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn cortex_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cortex"))
}

fn scratch(label: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "cortex-cli-adr-health-{label}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn git_ok(ws: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(ws)
        .env("GIT_AUTHOR_NAME", "Tester")
        .env("GIT_AUTHOR_EMAIL", "tester@example.com")
        .env("GIT_COMMITTER_NAME", "Tester")
        .env("GIT_COMMITTER_EMAIL", "tester@example.com")
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn seal_adr(fm: &str, body: &str) -> String {
    let draft = format!("---\n{fm}\n---\n\n{body}\n");
    let parsed = parse_markdown_adr(&draft).unwrap();
    let bh = compute_adr_body_blake3(&draft);
    let bound = adr_frontmatter_signing_digest(&parsed.frontmatter, &bh);
    format!(
        "---\n{fm}\ncortex_stamp: {bh}\nstamped_blake3: {bh}\nstamped_at: 2026-12-01T00:00:00Z\ncortex_bound_blake3: {bound}\n---\n\n{body}\n"
    )
}

#[test]
fn adr_health_cli_exit_codes_json_strict_and_symlink_tamper() {
    let base = scratch("exit-codes");
    let ws = base.join("ws");
    let home = base.join("home");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::write(ws.join("src/main.rs"), "fn main() {}\n").unwrap();

    git_ok(&ws, &["init", "-q"]);
    git_ok(&ws, &["config", "user.name", "Tester"]);
    git_ok(&ws, &["config", "user.email", "tester@example.com"]);

    // 1. Clean repo -> EXIT 0 (both normal and --strict).
    let clean_adr = seal_adr(
        "uid: ADR-20261201-112233\ntitle: \"Main\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\nvalid_from: 2026-12-01\npath_globs:\n  - \"src/main.rs\"",
        "# Main\n\n## Decision\n\nKeep `src/main.rs`.",
    );
    fs::write(ws.join("docs/adr/ADR-20261201-112233-main.md"), clean_adr).unwrap();
    git_ok(&ws, &["add", "."]);
    git_ok(&ws, &["commit", "-m", "clean"]);

    let out_clean = Command::new(cortex_bin())
        .args(["adr", "health", "--strict", "--json", "--workspace"])
        .arg(&ws)
        .env("CORTEX_HOME", &home)
        .output()
        .unwrap();
    assert_eq!(out_clean.status.code(), Some(EXIT_OK as i32));
    let j_clean: Value = serde_json::from_slice(&out_clean.stdout).unwrap();
    assert_eq!(j_clean["ok"], true);
    assert_eq!(j_clean["summary"]["active_sealed_adrs"], 1);
    assert_eq!(j_clean["summary"]["error_count"], 0);
    assert_eq!(j_clean["summary"]["warning_count"], 0);

    // 2. Dead path_glob -> warning: EXIT 0 without --strict, EXIT 1 with --strict.
    let warn_adr = seal_adr(
        "uid: ADR-20261202-445566\ntitle: \"Drifted\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\nvalid_from: 2026-12-01\npath_globs:\n  - \"src/deleted_file.rs\"",
        "# Drifted\n\n## Decision\n\nLegacy file.",
    );
    fs::write(ws.join("docs/adr/ADR-20261202-445566-drifted.md"), warn_adr).unwrap();

    let out_warn = Command::new(cortex_bin())
        .args(["adr", "health", "--json", "--workspace"])
        .arg(&ws)
        .env("CORTEX_HOME", &home)
        .output()
        .unwrap();
    assert_eq!(out_warn.status.code(), Some(EXIT_OK as i32));
    let j_warn: Value = serde_json::from_slice(&out_warn.stdout).unwrap();
    assert_eq!(j_warn["ok"], true);
    assert!(
        j_warn["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == CODE_ADR_DEAD_PATH_GLOBS)
    );

    let out_strict = Command::new(cortex_bin())
        .args(["adr", "health", "--strict", "--json", "--workspace"])
        .arg(&ws)
        .env("CORTEX_HOME", &home)
        .output()
        .unwrap();
    assert_eq!(out_strict.status.code(), Some(EXIT_CI_VIOLATION as i32));
    let j_strict: Value = serde_json::from_slice(&out_strict.stdout).unwrap();
    assert_eq!(j_strict["ok"], false);

    // 3. Broken stamp -> error -> EXIT 1 even without --strict.
    fs::write(
        ws.join("docs/adr/ADR-20261203-778899-bad.md"),
        "---\nuid: ADR-20261203-778899\ntitle: \"Bad\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\nstamped_blake3: deadbeef\n---\n\n## Decision\n\nTampered.\n",
    )
    .unwrap();
    let out_err = Command::new(cortex_bin())
        .args(["adr", "health", "--json", "--workspace"])
        .arg(&ws)
        .env("CORTEX_HOME", &home)
        .output()
        .unwrap();
    assert_eq!(out_err.status.code(), Some(EXIT_CI_VIOLATION as i32));
    let j_err: Value = serde_json::from_slice(&out_err.stdout).unwrap();
    assert_eq!(j_err["ok"], false);
    assert!(
        j_err["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == CODE_ADR_BROKEN_STAMP)
    );

    // 4. Symlink inside docs/adr -> EXIT 78 (POLICY_TAMPER_DETECTED) + structured JSON.
    let outside = base.join("outside.md");
    fs::write(&outside, "# outside\n").unwrap();
    std::os::unix::fs::symlink(&outside, ws.join("docs/adr/sym.md")).unwrap();
    let out_sym = Command::new(cortex_bin())
        .args(["adr", "health", "--json", "--workspace"])
        .arg(&ws)
        .env("CORTEX_HOME", &home)
        .output()
        .unwrap();
    assert_eq!(out_sym.status.code(), Some(POLICY_TAMPER_DETECTED as i32));
    let j_sym: Value = serde_json::from_slice(&out_sym.stdout).unwrap();
    assert_eq!(j_sym["ok"], false);
    assert_eq!(j_sym["error"], "POLICY_TAMPER_DETECTED");

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn adr_health_cli_empty_parent_db_sibling_and_h12_spoofed_egress() {
    let base = scratch("db-sibling-h12");
    let ws = base.join("ws");
    let db_dir = base.join("dbdir");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(&db_dir).unwrap();
    fs::write(ws.join("src/app.rs"), "pub fn ok_fn() {}\n").unwrap();

    let priv_adr = seal_adr(
        "uid: ADR-SECRET-CLI-1\ntitle: \"Private Secret\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: local_only\nvalid_from: 2026-12-01\npath_globs:\n  - \"src/missing_secret.rs\"",
        "# Secret\n\n## Decision\n\nTop secret decision.",
    );
    fs::write(ws.join("docs/adr/ADR-SECRET-CLI-1.md"), priv_adr).unwrap();

    git_ok(&ws, &["init", "-q"]);
    git_ok(&ws, &["config", "user.name", "Tester"]);
    git_ok(&ws, &["config", "user.email", "tester@example.com"]);
    git_ok(&ws, &["add", "."]);
    git_ok(&ws, &["commit", "-m", "seed"]);
    let head = git_ok(&ws, &["rev-parse", "HEAD"]);

    let db_path = db_dir.join("cortex.sqlite");
    let code_db = db_dir.join("cortex_code.sqlite");
    {
        let engine = CortexEngine::open(&db_path, Some(&code_db), None, None, 2).unwrap();
        let ns = cortex_cli::commands::common::compute_workspace_namespace_readonly(&ws);
        let scip_json = r#"{
            "documents": [{
                "relative_path": "src/app.rs",
                "language": "rust",
                "symbols": [{ "symbol": "s/ok_fn().", "kind": "Function", "display_name": "ok_fn" }],
                "relationships": []
            }]
        }"#;
        engine
            .ingest_scip_json_for_namespace(
                &ns,
                Sensitivity::LocalOnly,
                scip_json,
                &head,
                "2026-12-01T00:00:00Z",
            )
            .unwrap();
    }

    // Pass bare `--db cortex.sqlite` from cwd=db_dir (empty parent -> `./cortex_code.sqlite`),
    // with spoofed `CORTEX_EGRESS_MODE=strictly_local` and NO verified `local_endpoint.json`.
    let out = Command::new(cortex_bin())
        .current_dir(&db_dir)
        .args(["adr", "health", "--json", "--workspace"])
        .arg(&ws)
        .args(["--db", "cortex.sqlite"])
        .env("CORTEX_EGRESS_MODE", "strictly_local")
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(EXIT_OK as i32),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("ADR-SECRET-CLI-1"), "must not leak local_only UID: {stdout}");
    let j: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(j["summary"]["local_only_skipped_adrs"], 1);
    assert_eq!(j["summary"]["db_sync_status"], "checked");
    assert_eq!(
        j["summary"]["scip_status"], "local_only_skipped",
        "empty-parent --db must locate sibling ./cortex_code.sqlite and enforce cloud_llm isolation: {j}"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn doctor_doc14_advisory_warn_and_zero_sidecars_with_wal() {
    let base = scratch("doctor-doc14");
    let ws = base.join("ws");
    let ch = base.join("cortex_home");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(&ch).unwrap();

    git_ok(&ws, &["init", "-q"]);
    git_ok(&ws, &["config", "user.name", "Tester"]);
    git_ok(&ws, &["config", "user.email", "tester@example.com"]);
    fs::write(ws.join("README.md"), "# Test\n").unwrap();
    let drifted = seal_adr(
        "uid: ADR-20261201-AABBCC\ntitle: \"Drifted\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\nvalid_from: 2026-12-01\npath_globs:\n  - \"does/not/exist.ts\"",
        "# Drifted\n\n## Decision\n\nDrifted glob.",
    );
    fs::write(ws.join("docs/adr/ADR-20261201-AABBCC-drifted.md"), drifted).unwrap();
    git_ok(&ws, &["add", "."]);
    git_ok(&ws, &["commit", "-m", "init"]);

    // Seed cortex.sqlite + 0-byte cortex.sqlite-wal WITHOUT -shm.
    let db = ch.join("cortex.sqlite");
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute("CREATE TABLE dummy (id INT)", []).unwrap();
    }
    let wal = ch.join("cortex.sqlite-wal");
    let shm = ch.join("cortex.sqlite-shm");
    fs::write(&wal, b"").unwrap();
    assert!(!shm.exists());

    let out = Command::new(cortex_bin())
        .args(["doctor", "--workspace"])
        .arg(&ws)
        .args(["--cortex-home"])
        .arg(&ch)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(EXIT_OK as i32),
        "DOC-14 must stay strictly advisory EXIT 0: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !shm.exists(),
        "cortex doctor DOC-14 MUST NOT create cortex.sqlite-shm sidecar"
    );
    let j: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(j["heavy_inits"], 0);
    assert_eq!(j["doc14_adr_health"], "warn");
    let checks = j["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 14);
    let doc14 = checks.iter().find(|c| c["id"] == "DOC-14").expect("DOC-14");
    assert_eq!(doc14["status"], "warn");
    assert!(
        doc14["detail"].as_str().unwrap().contains(CODE_ADR_DEAD_PATH_GLOBS),
        "expected ADR_DEAD_PATH_GLOBS in DOC-14 detail: {doc14}"
    );

    // Symlink inside docs/adr -> DOC-14 MUST remain strictly advisory (`warn`, EXIT 0) and never fail doctor!
    let outside = base.join("outside.md");
    fs::write(&outside, "# Outside\n").unwrap();
    std::os::unix::fs::symlink(&outside, ws.join("docs/adr/sym-tamper.md")).unwrap();
    let out_sym = Command::new(cortex_bin())
        .args(["doctor", "--workspace"])
        .arg(&ws)
        .args(["--cortex-home"])
        .arg(&ch)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(
        out_sym.status.code(),
        Some(EXIT_OK as i32),
        "DOC-14 must remain strictly advisory EXIT 0 even on symlinked docs/adr: stderr={}",
        String::from_utf8_lossy(&out_sym.stderr)
    );
    let j_sym: Value = serde_json::from_slice(&out_sym.stdout).unwrap();
    assert_eq!(j_sym["doc14_adr_health"], "warn");

    let _ = fs::remove_dir_all(&base);
}
