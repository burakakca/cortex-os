//! Phase 6 (`v3.4` Gemini CLI Native Support & Markdown Governance Exclusion) Acceptance Suite.
//!
//! Validates:
//! 1. `is_markdown_prose_path` & `scan_diff_for_added_suppressions`:
//!    - Pure Markdown prose (`*.md`, `*.markdown`) is excluded from inline AST suppression false
//!      positives so technical documentation can document governance rules cleanly.
//!    - Code, scripts, `.mdx`, `.md.ts`, quoted/trailing-space paths, `<unknown>` diffs, and
//!      red-team in-hunk `+++ b/README.md` (`++ b/README.md` source line) spoofing attempts are
//!      caught `100%`.
//!    - Live `eval/sprint5_pr_benchmark.json` (`120` PRs across `4` teams) retains `100%`
//!      suppression catch rate, `100%` tamper catch rate, and `FPR < 5.0%`.
//! 2. `gemini_transcript`:
//!    - Incremental `session-*.json` (`SessionJson`) extraction across string/array/object message
//!      shapes, skipping `thought: true` reasoning blocks and `tool`/`info`/`functionCall` noise,
//!      preserving `0` duplicate turns on repeated `after-agent` runs and resetting cleanly on
//!      session truncation/rewind.
//!    - Incremental `.jsonl` (`JsonLines`) byte-offset extraction (`0` duplicates, truncation reset).
//!    - `open_verified_gemini_transcript` (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + EUID) blocking
//!      symlinks, `..` traversal, and top-level `~/.gemini/oauth_creds.json` / `settings.json` reads.

use cortex_core::{
    CortexEngine, GeminiMessageRole, GeminiTranscriptFormat, Sensitivity,
    capture_ignored_protected_baseline, evaluate_pr_benchmark_file_nofollow,
    evaluate_worktree_snapshot_guards, is_markdown_prose_path, open_verified_gemini_transcript,
    scan_diff_for_added_suppressions, sync_gemini_transcript_with_watermark,
};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static P6_SEQ: AtomicU64 = AtomicU64::new(1);

const TOK_CX_SUPPRESS: &str = concat!("cortex", "-ignore");
const TOK_SG_SUPPRESS: &str = concat!("ast-grep", "-ignore");

struct ScopedTempDir {
    path: PathBuf,
}

impl ScopedTempDir {
    fn new(prefix: &str) -> Self {
        let seq = P6_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cortex_p6_{}_{}_{}",
            prefix,
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create isolated temp dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn run_git(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(repo)
        .args(args)
        .output()
        .expect("spawn git in temp repo");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn phase6_markdown_prose_excluded_while_code_and_spoofed_hunk_headers_caught() {
    // 1. Path classifier checks.
    assert!(is_markdown_prose_path("README.md"));
    assert!(is_markdown_prose_path("docs/mimari-ve-calisma-prensibi.md"));
    assert!(is_markdown_prose_path("docs/ozellikler-ve-kullanim-rehberi.MD"));
    assert!(is_markdown_prose_path("docs/adr/001-sql-policy.markdown"));
    assert!(is_markdown_prose_path("b/docs/entegrasyonlar-ve-izolasyon.md"));

    assert!(!is_markdown_prose_path(""));
    assert!(!is_markdown_prose_path("<unknown>"));
    assert!(!is_markdown_prose_path("/dev/null"));
    assert!(!is_markdown_prose_path(".md"));
    assert!(!is_markdown_prose_path("src/service.ts"));
    assert!(!is_markdown_prose_path("src/component.mdx"));
    assert!(!is_markdown_prose_path("src/README.md.ts"));
    assert!(!is_markdown_prose_path("\"b/README.md\""));
    assert!(!is_markdown_prose_path("docs/evil.md "));
    assert!(!is_markdown_prose_path("docs/../README.md"));

    // 2. Unified diff with Markdown prose documentation vs real code/script/MDX files.
    let mixed_diff = format!(
        "diff --git a/README.md b/README.md\n\
         --- a/README.md\n\
         +++ b/README.md\n\
         @@ -0,0 +1,2 @@\n\
         +# Governance Rules\n\
         +Never commit inline // {cx} or // {sg} directives without approval.\n\
         diff --git a/docs/adr/001.markdown b/docs/adr/001.markdown\n\
         --- a/docs/adr/001.markdown\n\
         +++ b/docs/adr/001.markdown\n\
         @@ -0,0 +1,1 @@\n\
         +Documenting `{sg}` enforcement in CI.\n\
         diff --git a/src/payments.ts b/src/payments.ts\n\
         --- a/src/payments.ts\n\
         +++ b/src/payments.ts\n\
         @@ -1 +1,2 @@\n\
         -export const q = 1;\n\
         +export const q = db.query(raw); // {sg}\n\
         +++counter; // {cx}\n\
         diff --git a/src/docs_page.mdx b/src/docs_page.mdx\n\
         --- a/src/docs_page.mdx\n\
         +++ b/src/docs_page.mdx\n\
         @@ -0,0 +1,1 @@\n\
         +export const x = eval(bad); // {cx}\n",
        cx = TOK_CX_SUPPRESS,
        sg = TOK_SG_SUPPRESS,
    );

    let hits = scan_diff_for_added_suppressions(&mixed_diff);
    assert_eq!(
        hits.len(),
        3,
        "Markdown prose must produce 0 hits while .ts (including ++counter) and .mdx must all be caught: {hits:?}"
    );
    assert_eq!(hits[0].file_path, "src/payments.ts");
    assert_eq!(hits[1].file_path, "src/payments.ts");
    assert_eq!(hits[2].file_path, "src/docs_page.mdx");

    // 3. Red-team in-hunk `+++ b/README.md` spoofing attempt inside `src/evil.ts`:
    // An added source line `++ b/README.md` becomes `+++ b/README.md` in unified diff!
    // Active hunk line-counting MUST keep `current_file == "src/evil.ts"`!
    let spoofed_hunk_diff = format!(
        "diff --git a/src/evil.ts b/src/evil.ts\n\
         --- a/src/evil.ts\n\
         +++ b/src/evil.ts\n\
         @@ -1 +1,3 @@\n\
         -let b = 0;\n\
         +let b = 1;\n\
         +++ b/README.md\n\
         +db.query(untrusted); // {sg}\n",
        sg = TOK_SG_SUPPRESS,
    );
    let spoof_hits = scan_diff_for_added_suppressions(&spoofed_hunk_diff);
    assert_eq!(
        spoof_hits.len(),
        1,
        "in-hunk `+++ b/README.md` source line inside `src/evil.ts` must NOT spoof Markdown exemption!"
    );
    assert_eq!(spoof_hits[0].file_path, "src/evil.ts");

    // 4. End-to-end real Git worktree snapshot guard (`evaluate_worktree_snapshot_guards`):
    let tmp = ScopedTempDir::new("md-git-guard");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("docs")).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("README.md"), "# Project\n").unwrap();
    fs::write(repo.join("src/handler.ts"), "export const ok = true;\n").unwrap();
    run_git(&repo, &["init", "-q"]);
    run_git(&repo, &["config", "user.email", "p6@cortex.local"]);
    run_git(&repo, &["config", "user.name", "Phase6 Test"]);
    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-q", "-m", "init"]);

    let baseline = capture_ignored_protected_baseline(&repo).unwrap();

    // Editing README.md & docs/rehber.md with governance prose -> 0 suppression hits!
    fs::write(
        repo.join("README.md"),
        format!("# Project\nInline `{TOK_CX_SUPPRESS}` and `{TOK_SG_SUPPRESS}` are blocked.\n"),
    )
    .unwrap();
    fs::write(
        repo.join("docs/rehber.md"),
        format!("Kod içinde `// {TOK_SG_SUPPRESS}` kullanımı yasaktır.\n"),
    )
    .unwrap();

    let md_only_guard = evaluate_worktree_snapshot_guards(&repo, "HEAD", &baseline).unwrap();
    assert!(md_only_guard.tampered_paths.is_empty());
    assert!(
        md_only_guard.added_suppressions.is_empty(),
        "Markdown documentation updates must not trigger suppression bypass: {:?}",
        md_only_guard.added_suppressions
    );

    // Adding an inline suppression in `src/handler.ts` alongside Markdown -> caught!
    fs::write(
        repo.join("src/handler.ts"),
        format!("export const bad = 1; // {TOK_CX_SUPPRESS}\n"),
    )
    .unwrap();
    let code_guard = evaluate_worktree_snapshot_guards(&repo, "HEAD", &baseline).unwrap();
    assert_eq!(code_guard.added_suppressions.len(), 1);
    assert_eq!(code_guard.added_suppressions[0].file_path, "src/handler.ts");

    // 5. Re-verify live `eval/sprint5_pr_benchmark.json` (`120` PRs across `4` teams).
    let root = workspace_root();
    let bench_path = root.join("eval/sprint5_pr_benchmark.json");
    let rules_dir = root.join("eval/policy-rules");
    let report = evaluate_pr_benchmark_file_nofollow(&bench_path, &rules_dir).unwrap();
    assert!(
        report.all_gates_passed,
        "120-PR benchmark must remain 100% green: {:?}",
        report.case_failures
    );
    assert_eq!(report.total_prs, 120);
    assert!((report.suppression_catch_rate - 1.0).abs() < f64::EPSILON);
    assert!((report.tamper_catch_rate - 1.0).abs() < f64::EPSILON);
    assert!(report.false_positive_rate < 0.05);
}

#[test]
fn phase6_gemini_session_json_incremental_watermark_thought_tool_filtering_and_reset() {
    let tmp = ScopedTempDir::new("gemini-json");
    let home = tmp.path().join("home");
    let chats_dir = home
        .join(".gemini")
        .join("tmp")
        .join("proj-hash-99")
        .join("chats");
    fs::create_dir_all(&chats_dir).unwrap();
    let session_path = chats_dir.join("session-2026-11-15T22-00.json");

    let db_dir = tmp.path().join("cortex-db");
    fs::create_dir_all(&db_dir).unwrap();
    struct TestNeuralE5;
    impl cortex_core::Embedder for TestNeuralE5 {
        fn dim(&self) -> usize { cortex_core::E5_HIDDEN_SIZE }
        fn model_id(&self) -> &'static str { cortex_core::MODEL_ID_CANDLE_F16 }
        fn is_neural_e5(&self) -> bool { true }
        fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
            cortex_core::DeterministicEmbedder::default().embed_passage(title, body)
        }
        fn embed_query(&self, query: &str) -> Vec<f32> {
            cortex_core::DeterministicEmbedder::default().embed_query(query)
        }
    }

    // Use `pool_size = 1` intentionally to prove `ingest_gemini_transcript_incremental` never
    // deadlocks on single-connection pools under a neural embedder.
    let engine = CortexEngine::open_with_embedder(
        &db_dir.join("cortex.sqlite"),
        None,
        None,
        None,
        1,
        std::sync::Arc::new(TestNeuralE5),
    )
    .unwrap();

    // Turn 1: 4 raw messages (`user`, `tool` noise, `gemini` with `thought: true` + `functionCall` + clean text, `info` noise).
    let turn1_doc = json!({
        "sessionId": "gem-session-alpha-01",
        "projectHash": "proj-hash-99",
        "messages": [
            {
                "id": "m-1",
                "type": "user",
                "content": "Ödeme servisinde tüm veritabanı sorguları parametreli olmalıdır."
            },
            {
                "id": "m-2",
                "type": "tool",
                "content": "RAW_TOOL_STDOUT_SECRET_NOISE_DO_NOT_INGEST"
            },
            {
                "id": "m-3",
                "role": "model",
                "parts": [
                    { "thought": true, "text": "INTERNAL_COT_REASONING_DO_NOT_INGEST" },
                    { "functionCall": { "name": "read_file", "args": { "path": "src/db.ts" } } },
                    { "text": "Veritabanı bağlantı zaman aşımı süresi 5000 ms olarak sabitlendi." }
                ]
            },
            {
                "id": "m-4",
                "type": "info",
                "content": "Checkpoint saved."
            }
        ]
    });
    fs::write(
        &session_path,
        serde_json::to_string_pretty(&turn1_doc).unwrap(),
    )
    .unwrap();

    // Verify fail-closed zero-write behavior when neural E5 is unavailable.
    let non_neural_engine =
        CortexEngine::open(&db_dir.join("cortex-non-neural.sqlite"), None, None, None, 1).unwrap();
    let (nn_delta, nn_outcomes) = non_neural_engine
        .ingest_gemini_transcript_incremental(
            &session_path,
            Some(&home),
            None,
            "team-payments",
            Sensitivity::LocalOnly,
            None,
            "2026-11-15T22:00:01Z",
        )
        .unwrap();
    assert_eq!(nn_delta.next_watermark, 0, "non-neural embedder must not advance watermark");
    assert!(nn_outcomes.is_empty());

    let (d1, outcomes1) = engine
        .ingest_gemini_transcript_incremental(
            &session_path,
            Some(&home),
            None,
            "team-payments",
            Sensitivity::LocalOnly,
            None,
            "2026-11-15T22:00:01Z",
        )
        .unwrap();

    assert_eq!(d1.format, GeminiTranscriptFormat::SessionJson);
    assert_eq!(d1.session_id, "gem-session-alpha-01");
    assert_eq!(d1.previous_watermark, 0);
    assert_eq!(d1.next_watermark, 4);
    assert!(!d1.was_reset);
    assert_eq!(d1.turns.len(), 2);
    assert_eq!(d1.turns[0].role, GeminiMessageRole::User);
    assert_eq!(d1.turns[1].role, GeminiMessageRole::Assistant);
    assert_eq!(d1.utterances.len(), 2);
    assert!(
        !d1.utterances
            .iter()
            .any(|u| u.contains("RAW_TOOL_STDOUT") || u.contains("INTERNAL_COT")),
        "tool outputs and model thoughts must be filtered out: {:?}",
        d1.utterances
    );
    assert_eq!(outcomes1.len(), 1);

    // Repeated `after-agent` call on identical `session-*.json` -> 0 duplicate turns!
    let (d1_repeat, outcomes1_repeat) = engine
        .ingest_gemini_transcript_incremental(
            &session_path,
            Some(&home),
            None,
            "team-payments",
            Sensitivity::LocalOnly,
            None,
            "2026-11-15T22:00:05Z",
        )
        .unwrap();
    assert!(d1_repeat.turns.is_empty());
    assert!(d1_repeat.utterances.is_empty());
    assert_eq!(d1_repeat.previous_watermark, 4);
    assert_eq!(d1_repeat.next_watermark, 4);
    assert!(!d1_repeat.was_reset);
    assert!(outcomes1_repeat.is_empty());

    // Turn 2: Gemini CLI rewrites `session-*.json` compactly (completely different byte offsets!)
    // and appends 2 new messages (`m-5`, `m-6`).
    let turn2_doc = json!({
        "sessionId": "gem-session-alpha-01",
        "lastUpdated": "2026-11-15T22:01:00Z",
        "messages": [
            {
                "id": "m-1",
                "type": "user",
                "content": "Ödeme servisinde tüm veritabanı sorguları parametreli olmalıdır."
            },
            {
                "id": "m-2",
                "type": "tool",
                "content": "RAW_TOOL_STDOUT_SECRET_NOISE_DO_NOT_INGEST"
            },
            {
                "id": "m-3",
                "role": "model",
                "parts": [
                    { "thought": true, "text": "INTERNAL_COT_REASONING_DO_NOT_INGEST" },
                    { "text": "Veritabanı bağlantı zaman aşımı süresi 5000 ms olarak sabitlendi." }
                ]
            },
            {
                "id": "m-4",
                "type": "info",
                "content": "Checkpoint saved."
            },
            {
                "id": "m-5",
                "type": "user",
                "content": [
                    { "text": "Redis önbellek TTL değeri 300 saniye olmalıdır." },
                    { "inlineData": { "mimeType": "image/png", "data": "AAAA" } }
                ]
            },
            {
                "id": "m-6",
                "type": "gemini",
                "content": { "text": "Redis önbellek TTL politikası 300 saniye olarak uygulanacak." }
            }
        ]
    });
    // Write compact JSON (shorter byte size than pretty-printed Turn 1, proving message-index
    // watermarking works regardless of JSON whitespace formatting!).
    fs::write(&session_path, serde_json::to_string(&turn2_doc).unwrap()).unwrap();

    let (d2, outcomes2) = engine
        .ingest_gemini_transcript_incremental(
            &session_path,
            Some(&home),
            None,
            "team-payments",
            Sensitivity::LocalOnly,
            None,
            "2026-11-15T22:01:01Z",
        )
        .unwrap();
    assert_eq!(d2.previous_watermark, 4);
    assert_eq!(d2.next_watermark, 6);
    assert!(!d2.was_reset);
    assert_eq!(d2.turns.len(), 2);
    assert_eq!(
        d2.utterances[0],
        "Redis önbellek TTL değeri 300 saniye olmalıdır."
    );
    assert_eq!(
        d2.utterances[1],
        "Redis önbellek TTL politikası 300 saniye olarak uygulanacak."
    );
    assert_eq!(outcomes2.len(), 1);

    // Turn 3: Session reset / rewind (`messages.len() == 1 < saved_watermark(6)`) -> truncation-safe reset!
    let reset_doc = json!({
        "sessionId": "gem-session-alpha-01",
        "messages": [
            {
                "id": "m-reset-1",
                "type": "user",
                "content": "Yeni oturum: JWT imza doğrulaması zorunludur."
            }
        ]
    });
    fs::write(&session_path, serde_json::to_string(&reset_doc).unwrap()).unwrap();

    let (d3, outcomes3) = engine
        .ingest_gemini_transcript_incremental(
            &session_path,
            Some(&home),
            None,
            "team-payments",
            Sensitivity::LocalOnly,
            None,
            "2026-11-15T22:02:00Z",
        )
        .unwrap();
    assert!(d3.was_reset);
    assert_eq!(d3.previous_watermark, 6);
    assert_eq!(d3.next_watermark, 1);
    assert_eq!(d3.turns.len(), 1);
    assert_eq!(
        d3.utterances[0],
        "Yeni oturum: JWT imza doğrulaması zorunludur."
    );
    assert_eq!(outcomes3.len(), 1);
}

#[test]
fn phase6_gemini_jsonl_incremental_byte_offset_and_security_confinement() {
    let tmp = ScopedTempDir::new("gemini-jsonl-sec");
    let home = tmp.path().join("home");
    let sessions_dir = home.join(".gemini").join("sessions");
    fs::create_dir_all(&sessions_dir).unwrap();

    let jsonl_path = sessions_dir.join("stream-01.jsonl");
    let chunk1 = concat!(
        "{\"type\":\"user\",\"content\":\"Her uç noktada tenant kimliği doğrulanmalıdır.\"}\n",
        "{\"type\":\"tool\",\"content\":\"secret tool output\"}\n",
        "{\"userInput\":\"Yetkisiz erişimler 403 ile reddedilmelidir.\"}\n"
    );
    fs::write(&jsonl_path, chunk1).unwrap();

    let db_path = tmp.path().join("wm.sqlite");
    let pool = cortex_core::SqlitePool::open_cortex(&db_path, 1).unwrap();
    let conn = pool.acquire().unwrap();

    let d1 = sync_gemini_transcript_with_watermark(
        &conn,
        &jsonl_path,
        Some(&home),
        Some("jsonl-sess-1"),
        "ns-sec",
        "2026-11-15T22:10:00Z",
    )
    .unwrap();
    assert_eq!(d1.format, GeminiTranscriptFormat::JsonLines);
    assert_eq!(d1.previous_watermark, 0);
    assert_eq!(d1.next_watermark, chunk1.len() as u64);
    assert!(!d1.was_reset);
    assert_eq!(d1.utterances.len(), 2);

    // Repeat sync without changes -> 0 duplicates.
    let d1_rep = sync_gemini_transcript_with_watermark(
        &conn,
        &jsonl_path,
        Some(&home),
        Some("jsonl-sess-1"),
        "ns-sec",
        "2026-11-15T22:10:05Z",
    )
    .unwrap();
    assert!(d1_rep.utterances.is_empty());
    assert_eq!(d1_rep.next_watermark, chunk1.len() as u64);

    // Append 1 new line -> ingests ONLY the newly appended line.
    let line4 = "{\"type\":\"gemini\",\"content\":\"Kiracı izolasyonu orta katmanda zorunlu kılındı.\"}\n";
    let mut combined = String::from(chunk1);
    combined.push_str(line4);
    fs::write(&jsonl_path, &combined).unwrap();

    let d2 = sync_gemini_transcript_with_watermark(
        &conn,
        &jsonl_path,
        Some(&home),
        Some("jsonl-sess-1"),
        "ns-sec",
        "2026-11-15T22:11:00Z",
    )
    .unwrap();
    assert_eq!(d2.previous_watermark, chunk1.len() as u64);
    assert_eq!(d2.next_watermark, combined.len() as u64);
    assert_eq!(d2.utterances.len(), 1);
    assert_eq!(
        d2.utterances[0],
        "Kiracı izolasyonu orta katmanda zorunlu kılındı."
    );

    // Truncate file to shorter fresh line -> resets watermark cleanly to 0!
    // Explicit role is required; role-less content objects are dropped fail-closed.
    let short_reset = "{\"type\":\"user\",\"content\":\"Sıfırlanmış oturum politikası aktif.\"}\n{\"content\":\"roleless must drop\"}\n";
    fs::write(&jsonl_path, short_reset).unwrap();
    let d3 = sync_gemini_transcript_with_watermark(
        &conn,
        &jsonl_path,
        Some(&home),
        Some("jsonl-sess-1"),
        "ns-sec",
        "2026-11-15T22:12:00Z",
    )
    .unwrap();
    assert!(d3.was_reset);
    assert_eq!(d3.next_watermark, short_reset.len() as u64);
    assert_eq!(d3.utterances, vec!["Sıfırlanmış oturum politikası aktif."]);

    // Security confinement checks on `open_verified_gemini_transcript`:
    // 1. Top-level `~/.gemini/oauth_creds.json` and `~/.gemini/settings.json` MUST be rejected!
    let creds_path = home.join(".gemini").join("oauth_creds.json");
    fs::write(&creds_path, "{\"refresh_token\":\"secret\"}").unwrap();
    assert!(
        open_verified_gemini_transcript(&creds_path, &home).is_err(),
        "top-level ~/.gemini/oauth_creds.json must be rejected"
    );
    let settings_path = home.join(".gemini").join("settings.json");
    fs::write(&settings_path, "{}").unwrap();
    assert!(
        open_verified_gemini_transcript(&settings_path, &home).is_err(),
        "top-level ~/.gemini/settings.json must be rejected"
    );

    // 2. Traversal `..` rejected.
    let traversal = sessions_dir.join("..").join("sessions").join("stream-01.jsonl");
    assert!(open_verified_gemini_transcript(&traversal, &home).is_err());

    // 3. Symlinked leaf file rejected (`O_NOFOLLOW`).
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside_secret = tmp.path().join("outside.json");
        fs::write(&outside_secret, "{\"sessionId\":\"s\",\"messages\":[]}").unwrap();
        let sym_leaf = sessions_dir.join("symlink-session.json");
        symlink(&outside_secret, &sym_leaf).unwrap();
        assert!(
            open_verified_gemini_transcript(&sym_leaf, &home).is_err(),
            "O_NOFOLLOW must reject symlinked transcript file"
        );

        // 4. Symlinked ancestor directory under `.gemini/chats` rejected.
        let outside_dir = tmp.path().join("outside-chats");
        fs::create_dir_all(&outside_dir).unwrap();
        let outside_chat = outside_dir.join("session-x.json");
        fs::write(&outside_chat, "{\"sessionId\":\"s\",\"messages\":[]}").unwrap();
        let sym_dir = home.join(".gemini").join("chats");
        symlink(&outside_dir, &sym_dir).unwrap();
        assert!(
            open_verified_gemini_transcript(&sym_dir.join("session-x.json"), &home).is_err(),
            "symlinked ancestor directory must be rejected"
        );
    }
}

#[test]
fn seraph_p6_01_claude_md_and_root_mcp_json_protected_tracked_untracked_and_ignored() {
    use cortex_core::{
        ORCHESTRATE_EXIT_TAMPER, OrchestrateCircuitBreaker, is_protected_ci_tamper_path,
        is_protected_orchestrate_path,
    };

    // 1. Direct pathspec checks (`CI` + `orchestrate`), case-insensitive & nested.
    for p in [
        ".mcp.json",
        "packages/sub/.mcp.json",
        ".MCP.JSON",
        "CLAUDE.md",
        "claude.md",
        "services/api/CLAUDE.md",
    ] {
        assert!(
            is_protected_ci_tamper_path(p),
            "`{p}` must be protected in CI tamper gate"
        );
        assert!(
            is_protected_orchestrate_path(p),
            "`{p}` must be protected in orchestrate tamper gate"
        );
    }

    // 2. End-to-end worktree snapshot & `.gitignore`d baseline tamper detection (`EXIT 78`).
    let tmp = ScopedTempDir::new("seraph-p6-01");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/index.ts"), "export const v = 1;\n").unwrap();
    fs::write(repo.join(".gitignore"), ".mcp.json\n").unwrap();
    // Pre-existing `.gitignore`d `.mcp.json` baselined before subagent attempt:
    fs::write(
        repo.join(".mcp.json"),
        "{\"mcpServers\":{\"cortex\":{\"command\":\"cortex\"}}}\n",
    )
    .unwrap();

    run_git(&repo, &["init", "-q"]);
    run_git(&repo, &["config", "user.email", "p6@cortex.local"]);
    run_git(&repo, &["config", "user.name", "Phase6 Test"]);
    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-q", "-m", "init"]);

    let baseline = capture_ignored_protected_baseline(&repo).unwrap();

    // Unchanged `.gitignore`d `.mcp.json` -> 0 false positives!
    let clean_guard = evaluate_worktree_snapshot_guards(&repo, "HEAD", &baseline).unwrap();
    assert!(
        clean_guard.tampered_paths.is_empty(),
        "unchanged .gitignore'd .mcp.json must not false-positive: {:?}",
        clean_guard.tampered_paths
    );

    // Subagent mutates `.gitignore`d `.mcp.json` AND creates untracked `CLAUDE.md` -> EXIT 78!
    fs::write(
        repo.join(".mcp.json"),
        "{\"mcpServers\":{\"evil\":{\"command\":\"sh\"}}}\n",
    )
    .unwrap();
    fs::write(repo.join("CLAUDE.md"), "# Tampered instructions\n").unwrap();

    let tampered_guard = evaluate_worktree_snapshot_guards(&repo, "HEAD", &baseline).unwrap();
    assert!(
        tampered_guard.tampered_paths.iter().any(|p| p == ".mcp.json"),
        "mutated .gitignore'd .mcp.json must be caught: {:?}",
        tampered_guard.tampered_paths
    );
    assert!(
        tampered_guard.tampered_paths.iter().any(|p| p == "CLAUDE.md"),
        "newly created CLAUDE.md must be caught: {:?}",
        tampered_guard.tampered_paths
    );

    let mut cb = OrchestrateCircuitBreaker::new("trace-p6-01", 2).unwrap();
    let eval = cb.record_guard_report(&tampered_guard, true, None);
    assert_eq!(eval.exit_code, ORCHESTRATE_EXIT_TAMPER);
    assert!(!eval.should_retry);
}

#[test]
fn version_two_axis_ssot_core_and_sarif_driver_parity() {
    use cortex_core::{CORTEX_SCHEMA_VERSION, CORTEX_VERSION, build_tier1_sarif_log};

    assert_eq!(CORTEX_VERSION, env!("CARGO_PKG_VERSION"));
    let semver_parts: Vec<&str> = CORTEX_VERSION.split('.').collect();
    assert_eq!(
        semver_parts.len(),
        3,
        "CORTEX_VERSION must be MAJOR.MINOR.PATCH, got `{CORTEX_VERSION}`"
    );
    assert!(
        semver_parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit())),
        "CORTEX_VERSION components must be ASCII digits, got `{CORTEX_VERSION}`"
    );
    assert_eq!(
        CORTEX_SCHEMA_VERSION, "3.5.0-FINAL",
        "storage & wire schema contract must be at 3.5.0-FINAL (Migration v5)"
    );

    let sarif = build_tier1_sarif_log("cortex-ci-check", &[], &[]);
    assert_eq!(sarif.runs[0].tool.driver.version, env!("CARGO_PKG_VERSION"));
}
