//! Regression suite for v3.10.1 security hardening (`[C1]`, `[H3]`, `[C2-guard]`):
//! - `[C1]` Fail-closed rejection of NUL bytes, disallowed ASCII control characters, single-line
//!   frontmatter identifier control chars, and duplicate YAML keys while keeping all 11 sealed
//!   `docs/adr/ADR-0001..ADR-0011` digests 100% bit-for-bit identical.
//! - `[H3]` Persisting canonical frontmatter `risk_tags:` into `nodes.body` during `md_sync` so
//!   `SUPERSEDES` cross-domain RBAC enforces `dst_node` `risk_tags` policies even when the Markdown
//!   body omits any `risk_tags:` header.
//! - `[C2-guard]` Fail-closed rejection of future SQLite schemas (`PRAGMA user_version > current`).

#![forbid(unsafe_code)]

use cortex_core::db;
use cortex_core::yaml_lite::{from_yaml_str, parse_yaml_to_json_value};
use cortex_core::{
    CORTEX_SCHEMA_USER_VERSION, Constitution, DeterministicEmbedder, EdgeRelation, Embedder,
    EpistemicStatus, MarkdownFrontmatter, RcuIndex, SqlitePool, adr_frontmatter_signing_digest,
    apply_pending_migrations, compute_adr_body_blake3, parse_markdown_adr, run_cortex_migrations,
    sign_adr_ssh_keygen, sync_markdown_file_readonly,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cx_v3101_sec_{label}_{}_{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn gen_ephemeral_ed25519(dir: &Path, name: &str) -> (PathBuf, String) {
    let priv_path = dir.join(name);
    let st = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", name, "-f"])
        .arg(&priv_path)
        .status()
        .expect("spawn ssh-keygen");
    assert!(st.success(), "ssh-keygen failed for {name}");
    let pub_raw = fs::read_to_string(priv_path.with_extension("pub")).expect("read .pub");
    (priv_path, pub_raw.trim().to_string())
}

fn indent_yaml_block(pem: &str, spaces: usize) -> String {
    let pad = " ".repeat(spaces);
    pem.lines()
        .map(|l| format!("{pad}{l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

// ============================================================================
// [C1] NUL-Byte Second-Preimage Collision, Control Chars & YAML Duplicate Keys
// ============================================================================

#[test]
fn c1_rejects_nul_byte_collisions_control_chars_and_duplicate_yaml_keys() {
    // 1. Literal NUL bytes in supersedes / path_globs / risk_tags / uid / body fail closed in
    //    both `yaml_lite` and `parse_markdown_adr` (blocks `["ADR-0001\0ADR-0002"]` colliding
    //    with `["ADR-0001", "ADR-0002"]` in `adr_frontmatter_bound_digest`).
    for (label, fm_yaml) in [
        ("literal NUL in supersedes", "uid: ADR-99\nsupersedes: [\"ADR-0001\0ADR-0002\"]\n"),
        ("literal NUL in path_globs", "uid: ADR-99\npath_globs: [\"crates/a/**\0crates/b/**\"]\n"),
        ("literal NUL in risk_tags", "uid: ADR-99\nrisk_tags: [\"security\0governance\"]\n"),
        ("literal NUL in uid", "uid: \"ADR-0001\0EVIL\"\n"),
        ("escaped \\0 in supersedes", "uid: ADR-99\nsupersedes: [\"ADR-0001\\0ADR-0002\"]\n"),
        ("escaped \\x00 in path_globs", "uid: ADR-99\npath_globs: [\"crates/a/**\\x00crates/b/**\"]\n"),
        ("escaped \\u0000 in risk_tags", "uid: ADR-99\nrisk_tags: [\"security\\u0000gov\"]\n"),
        ("escaped \\U00000000 in uid", "uid: \"ADR-0001\\U00000000EVIL\"\n"),
        ("literal ESC 0x1b in scalar", "uid: ADR-99\ntitle: \"Bad\x1b[31mTitle\"\n"),
        ("literal DEL 0x7f in scalar", "uid: ADR-99\ntitle: \"Bad\x7fTitle\"\n"),
        ("escaped \\x1b in scalar", "uid: ADR-99\ntitle: \"Bad\\x1b[31mTitle\"\n"),
        ("escaped \\u007f in scalar", "uid: ADR-99\ntitle: \"Bad\\u007fTitle\"\n"),
        ("escaped \\e in scalar", "uid: ADR-99\ntitle: \"Bad\\eTitle\"\n"),
        ("escaped \\a in scalar", "uid: ADR-99\ntitle: \"Bad\\aTitle\"\n"),
        ("escaped \\b in scalar", "uid: ADR-99\ntitle: \"Bad\\bTitle\"\n"),
    ] {
        assert!(
            parse_yaml_to_json_value(fm_yaml).is_err(),
            "yaml_lite must reject `{label}`"
        );
        let md = format!("---\n{fm_yaml}---\n\nBody.\n");
        assert!(
            parse_markdown_adr(&md).is_err(),
            "parse_markdown_adr must reject `{label}`"
        );
    }

    // 2. Single-line frontmatter identifier fields (`uid`, `path_globs`, `risk_tags`, `supersedes`)
    //    must also reject `\n`, `\r`, and `\t` (via double-quoted escapes or multiline block scalars).
    for (label, fm_yaml) in [
        ("newline escape in uid", "uid: \"ADR-1\\nADR-2\"\n"),
        ("CR escape in uid", "uid: \"ADR-1\\rADR-2\"\n"),
        ("tab escape in uid", "uid: \"ADR-1\\tADR-2\"\n"),
        ("newline escape in path_globs", "uid: ADR-1\npath_globs: [\"crates/a/**\\ncrates/b/**\"]\n"),
        ("CR escape in risk_tags", "uid: ADR-1\nrisk_tags: [\"security\\rgov\"]\n"),
        ("newline escape in supersedes", "uid: ADR-1\nsupersedes: [\"ADR-0001\\nADR-0002\"]\n"),
        ("block scalar newline in supersedes", "uid: ADR-1\nsupersedes: |\n  ADR-0001\n  ADR-0002\n"),
    ] {
        let md = format!("---\n{fm_yaml}---\n\nBody.\n");
        let err = parse_markdown_adr(&md)
            .expect_err(&format!("parse_markdown_adr must reject `{label}`"));
        assert!(
            err.contains("control byte"),
            "expected control byte error for `{label}`, got: {err}"
        );
    }

    // 3. Literal NUL byte in Markdown body fails closed in both `parse_markdown_adr` AND
    //    `sync_markdown_file_readonly` (`read_markdown_readonly_nofollow`).
    let nul_body_md = "---\nuid: ADR-NUL-BODY\ntitle: Clean FM\n---\n\nBody with \0 NUL.\n";
    assert!(parse_markdown_adr(nul_body_md).is_err());

    let tmp = TempDirGuard::new("c1_nul_file");
    let md_path = tmp.path().join("nul-body.md");
    fs::write(&md_path, nul_body_md).expect("write nul md");
    let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
    let emb = DeterministicEmbedder::default();
    let rcu = RcuIndex::new(emb.model_id());
    let constitution = Constitution::default_profile();
    let sync_err = sync_markdown_file_readonly(
        &md_path,
        "ns-c1",
        &constitution,
        &pool,
        &rcu,
        &emb,
        "2026-12-01T12:00:00Z",
    )
    .expect_err("read_markdown_readonly_nofollow must reject NUL byte fail-closed");
    assert!(
        sync_err.to_string().contains("NUL"),
        "expected NUL error, got: {sync_err}"
    );

    // 4. Duplicate YAML mapping keys MUST fail closed across top-level, quoted, nested, and
    //    sequence-item mappings (matching `serde_yaml 0.9`).
    for (label, dup_yaml) in [
        ("duplicate top-level key", "uid: ADR-1\nuid: ADR-2\n"),
        ("duplicate quoted key", "uid: ADR-1\n\"uid\": ADR-2\n"),
        ("duplicate single-quoted key", "uid: ADR-1\n'uid': ADR-2\n"),
        (
            "duplicate nested mapping key",
            "identity:\n  profile: a\n  profile: b\n",
        ),
        (
            "duplicate key in sequence mapping (first + sibling)",
            "cortex_sigs:\n  - signer: alice\n    signer: bob\n    sig: abc\n",
        ),
        (
            "duplicate sibling keys in sequence mapping",
            "cortex_sigs:\n  - signer: alice\n    decision: approve\n    decision: veto\n",
        ),
    ] {
        let err = parse_yaml_to_json_value(dup_yaml)
            .expect_err(&format!("yaml_lite must reject `{label}`"));
        assert!(
            err.contains("duplicate"),
            "expected duplicate-key error for `{label}`, got: {err}"
        );
        let md = format!("---\n{dup_yaml}---\n\nBody.\n");
        assert!(
            parse_markdown_adr(&md).is_err(),
            "parse_markdown_adr must reject `{label}`"
        );
    }

    // 5. Legitimate YAML escapes (`\n`, `\t`, `\u00e9`, `\\0`) continue to parse cleanly.
    let valid_yaml = "title: \"Caf\\u00e9\\tline1\\nline2\\\\0\"\n";
    let parsed_val = parse_yaml_to_json_value(valid_yaml).expect("valid escapes must parse");
    assert_eq!(parsed_val["title"], "Café\tline1\nline2\\0");
}

#[test]
fn c1_all_eleven_sealed_live_adrs_parse_cleanly_with_unchanged_digests() {
    let adr_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/adr");
    let mut adr_files: Vec<PathBuf> = fs::read_dir(&adr_dir)
        .expect("read docs/adr")
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("ADR-") && n.ends_with(".md"))
        })
        .collect();
    adr_files.sort();
    assert!(
        adr_files.len() >= 11,
        "expected at least 11 sealed live ADRs in docs/adr/ (ADR-0001..), found {}: {adr_files:?}",
        adr_files.len()
    );

    let mut verified_bound_count = 0usize;
    for path in &adr_files {
        let raw = fs::read_to_string(path).expect("read live ADR");
        let parsed = parse_markdown_adr(&raw)
            .unwrap_or_else(|e| panic!("live ADR {} must parse cleanly: {e}", path.display()));
        let fm = &parsed.frontmatter;
        let expected_stamp = fm
            .stamped_blake3
            .as_deref()
            .expect("live ADR must have stamped_blake3");
        let computed_raw_hash = compute_adr_body_blake3(&raw);
        let computed_trimmed_hash = blake3::hash(parsed.body.trim().as_bytes())
            .to_hex()
            .to_string();
        assert!(
            computed_trimmed_hash == expected_stamp || computed_raw_hash == expected_stamp,
            "body digest drifted for {} (trimmed={computed_trimmed_hash}, raw={computed_raw_hash}, expected={expected_stamp})",
            path.display()
        );

        let computed_bound = adr_frontmatter_signing_digest(fm, expected_stamp);
        assert_eq!(computed_bound.len(), 64);

        // If the sealed ADR records `cortex_bound_blake3` in YAML frontmatter, assert exact bit-for-bit parity.
        let raw_fm_yaml = parsed
            .raw_frontmatter_yaml
            .as_deref()
            .expect("live ADR must have YAML frontmatter");
        let raw_val = parse_yaml_to_json_value(raw_fm_yaml)
            .unwrap_or_else(|e| panic!("yaml_lite parse failed for {}: {e}", path.display()));
        if let Some(recorded_bound) = raw_val["cortex_bound_blake3"].as_str() {
            assert_eq!(
                computed_bound,
                recorded_bound,
                "bound frontmatter digest drifted for {}",
                path.display()
            );
            verified_bound_count += 1;
        }
    }
    assert!(
        verified_bound_count >= 8,
        "expected at least 8 live ADRs with recorded cortex_bound_blake3, verified {verified_bound_count}"
    );
}

// ============================================================================
// [H3] Live `dst_node` Frontmatter `risk_tags` RBAC Enforcement on SUPERSEDES
// ============================================================================

#[test]
fn h3_dst_node_frontmatter_risk_tags_persisted_into_body_and_enforces_supersedes_rbac() {
    let tmp = TempDirGuard::new("h3_dst_risk_tags");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("mkdir .git");
    fs::create_dir_all(repo.join("_genesis")).expect("mkdir _genesis");
    fs::create_dir_all(repo.join("docs/adr")).expect("mkdir docs/adr");

    let (priv_sec, pub_sec) = gen_ephemeral_ed25519(tmp.path(), "alice_sec");
    let (priv_eng, pub_eng) = gen_ephemeral_ed25519(tmp.path(), "bob_eng");
    fs::write(
        repo.join("_genesis/maintainers.toml"),
        format!(
            "version = \"1\"\n\
             quorum_two_way_door = 1\n\
             quorum_one_way_door = 2\n\
             [[maintainers]]\n\
             id = \"alice-sec\"\n\
             role = \"security\"\n\
             pubkey = \"{pub_sec}\"\n\
             [[maintainers]]\n\
             id = \"bob-eng\"\n\
             role = \"engineer\"\n\
             pubkey = \"{pub_eng}\"\n\
             [[approval_policies]]\n\
             name = \"security-tag-gate\"\n\
             risk_tags = [\"security\"]\n\
             min_quorum = 2\n\
             required_roles = [\"security\"]\n\
             veto_roles = [\"security\"]\n"
        ),
    )
    .expect("write maintainers");

    let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
    let emb = DeterministicEmbedder::default();
    let rcu = RcuIndex::new(emb.model_id());
    let constitution = Constitution::default_profile();
    let now = "2026-12-01T12:00:00Z";

    // 1. Seed `dst_node` (`ADR-SEC-DST`) with YAML frontmatter `risk_tags: ["security"]`,
    //    `reversibility: "two_way_door"`, NO `path_globs`, and NO `risk_tags:` line in body.
    let dst_body = "All session tokens must be bound to device hardware keys.\n";
    let dst_stamp = blake3::hash(dst_body.as_bytes()).to_hex().to_string();
    let dst_fm_yaml = "uid: \"ADR-SEC-DST\"\ntitle: \"Hardware Session Binding\"\nreversibility: \"two_way_door\"\nrisk_tags:\n  - \"security\"\n";
    let dst_fm: MarkdownFrontmatter = from_yaml_str(dst_fm_yaml).expect("parse dst fm");
    let dst_bound = adr_frontmatter_signing_digest(&dst_fm, &dst_stamp);
    let dst_sig_a = sign_adr_ssh_keygen(&priv_sec, "ADR-SEC-DST", &dst_bound).expect("alice sign");
    let dst_sig_b = sign_adr_ssh_keygen(&priv_eng, "ADR-SEC-DST", &dst_bound).expect("bob sign");

    let dst_md = repo.join("docs/adr/001-sec-dst.md");
    fs::write(
        &dst_md,
        format!(
            "---\n{dst_fm_yaml}epistemic_status: \"HUMAN_VERIFIED\"\nstamped_blake3: \"{dst_stamp}\"\ncortex_sigs:\n  - signer: \"alice-sec\"\n    decision: \"approve\"\n    sig: |-\n{}\n  - signer: \"bob-eng\"\n    decision: \"approve\"\n    sig: |-\n{}\n---\n\n{dst_body}",
            indent_yaml_block(&dst_sig_a, 6),
            indent_yaml_block(&dst_sig_b, 6),
        ),
    )
    .expect("write dst md");

    let res_dst =
        sync_markdown_file_readonly(&dst_md, "ns-h3", &constitution, &pool, &rcu, &emb, now)
            .expect("sync dst");
    assert_eq!(res_dst.effective_epistemic_status, EpistemicStatus::HumanVerified);
    assert!(
        res_dst.node.body.contains("risk_tags: [\"security\"]"),
        "frontmatter risk_tags must be persisted into nodes.body, got: {:?}",
        res_dst.node.body
    );
    assert!(
        res_dst
            .node
            .body
            .starts_with("All session tokens must be bound to device hardware keys."),
        "nodes.body must lead with decision prose ahead of metadata trailers, got: {:?}",
        res_dst.node.body
    );

    // 2. Unauthorized `SUPERSEDES`: `bob-eng` alone (role = `engineer`, no `security` role,
    //    quorum 1) signs a `two_way_door` ADR WITHOUT `risk_tags` that declares
    //    `supersedes: ["ADR-SEC-DST"]`. Because `dst_node.body` carries `risk_tags: ["security"]`,
    //    cross-domain RBAC MUST fail closed and create ZERO `SUPERSEDES` edges!
    let unauth_body = "Relax token binding for convenience.\n";
    let unauth_stamp = blake3::hash(unauth_body.as_bytes()).to_hex().to_string();
    let unauth_fm_yaml = "uid: \"ADR-UNAUTH-SRC\"\ntitle: \"Relax Token Binding\"\nreversibility: \"two_way_door\"\nsupersedes:\n  - \"ADR-SEC-DST\"\n";
    let unauth_fm: MarkdownFrontmatter = from_yaml_str(unauth_fm_yaml).expect("parse unauth fm");
    let unauth_bound = adr_frontmatter_signing_digest(&unauth_fm, &unauth_stamp);
    let unauth_sig_b =
        sign_adr_ssh_keygen(&priv_eng, "ADR-UNAUTH-SRC", &unauth_bound).expect("bob sign unauth");

    let unauth_md = repo.join("docs/adr/002-unauth-src.md");
    fs::write(
        &unauth_md,
        format!(
            "---\n{unauth_fm_yaml}epistemic_status: \"HUMAN_VERIFIED\"\nstamped_blake3: \"{unauth_stamp}\"\ncortex_sig: |-\n{}\ncortex_signer: \"bob-eng\"\n---\n\n{unauth_body}",
            indent_yaml_block(&unauth_sig_b, 2),
        ),
    )
    .expect("write unauth md");

    let res_unauth =
        sync_markdown_file_readonly(&unauth_md, "ns-h3", &constitution, &pool, &rcu, &emb, now)
            .expect("sync unauth");
    assert_eq!(res_unauth.effective_epistemic_status, EpistemicStatus::HumanVerified);
    {
        let conn = pool.acquire().expect("conn");
        let edges = db::list_active_edges(&conn).expect("list edges");
        assert!(
            edges.is_empty(),
            "[H3] unauthorized engineer-only ADR MUST NOT supersede security-tagged dst_node; got edges: {edges:?}"
        );
    }

    // 3. Authorized `SUPERSEDES`: co-signed by `alice-sec` (`security`) + `bob-eng` (quorum 2)
    //    satisfies `dst_node`'s `security-tag-gate` policy and creates the `SUPERSEDES` edge!
    let auth_body = "Upgrade hardware token binding to FIDO2 resident keys.\n";
    let auth_stamp = blake3::hash(auth_body.as_bytes()).to_hex().to_string();
    let auth_fm_yaml = "uid: \"ADR-AUTH-SRC\"\ntitle: \"FIDO2 Hardware Binding\"\nreversibility: \"two_way_door\"\nsupersedes:\n  - \"ADR-SEC-DST\"\n";
    let auth_fm: MarkdownFrontmatter = from_yaml_str(auth_fm_yaml).expect("parse auth fm");
    let auth_bound = adr_frontmatter_signing_digest(&auth_fm, &auth_stamp);
    let auth_sig_a =
        sign_adr_ssh_keygen(&priv_sec, "ADR-AUTH-SRC", &auth_bound).expect("alice sign auth");
    let auth_sig_b =
        sign_adr_ssh_keygen(&priv_eng, "ADR-AUTH-SRC", &auth_bound).expect("bob sign auth");

    let auth_md = repo.join("docs/adr/003-auth-src.md");
    fs::write(
        &auth_md,
        format!(
            "---\n{auth_fm_yaml}epistemic_status: \"HUMAN_VERIFIED\"\nstamped_blake3: \"{auth_stamp}\"\ncortex_sigs:\n  - signer: \"alice-sec\"\n    decision: \"approve\"\n    sig: |-\n{}\n  - signer: \"bob-eng\"\n    decision: \"approve\"\n    sig: |-\n{}\n---\n\n{auth_body}",
            indent_yaml_block(&auth_sig_a, 6),
            indent_yaml_block(&auth_sig_b, 6),
        ),
    )
    .expect("write auth md");

    let res_auth =
        sync_markdown_file_readonly(&auth_md, "ns-h3", &constitution, &pool, &rcu, &emb, now)
            .expect("sync auth");
    assert_eq!(res_auth.effective_epistemic_status, EpistemicStatus::HumanVerified);
    {
        let conn = pool.acquire().expect("conn");
        let edges = db::list_active_edges(&conn).expect("list edges");
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].src_uid, "ADR-AUTH-SRC");
        assert_eq!(edges[0].dst_uid, "ADR-SEC-DST");
        assert_eq!(edges[0].relation, EdgeRelation::Supersedes);
    }

    // 4. Body already carrying a `risk_tags:` header must NOT get a duplicate header prepended.
    let existing_header_md = repo.join("docs/adr/004-already-tagged.md");
    fs::write(
        &existing_header_md,
        "---\nuid: \"ADR-BODY-TAGGED\"\ntitle: \"Already Tagged\"\nrisk_tags: [\"security\"]\n---\n\nrisk_tags: [\"security\"]\nBody already declares risk_tags.\n",
    )
    .expect("write already tagged");
    let res_existing = sync_markdown_file_readonly(
        &existing_header_md,
        "ns-h3",
        &constitution,
        &pool,
        &rcu,
        &emb,
        now,
    )
    .expect("sync already tagged");
    assert_eq!(
        res_existing.node.body.matches("risk_tags:").count(),
        1,
        "must not duplicate risk_tags header when already present in body: {:?}",
        res_existing.node.body
    );
}

// ============================================================================
// [C2-guard] Fail-Closed Future Schema Guard (`PRAGMA user_version > current`)
// ============================================================================

#[test]
fn c2_guard_fails_closed_on_future_sqlite_user_version() {
    // 1. In-memory DB upgraded to current schema, then bumped to `PRAGMA user_version = 99`.
    let pool = SqlitePool::open_cortex_in_memory(2).expect("open in-memory cortex pool");
    {
        let conn = pool.acquire().expect("acquire");
        // Current version remains idempotent (`Ok(0)`).
        assert_eq!(
            run_cortex_migrations(&conn).expect("current schema is idempotent"),
            0
        );

        // `user_version = current + 1` must fail closed.
        let next_ver = CORTEX_SCHEMA_USER_VERSION + 1;
        conn.execute_batch(&format!("PRAGMA user_version = {next_ver};"))
            .expect("set user_version = current + 1");
        let err_next = run_cortex_migrations(&conn)
            .expect_err("must fail closed on user_version = current + 1")
            .to_string();
        assert!(
            err_next.contains("UNSUPPORTED_FUTURE_SCHEMA") && err_next.contains(&next_ver.to_string()),
            "unexpected error for user_version={next_ver}: {err_next}"
        );

        // `user_version = 99` must fail closed in both `run_cortex_migrations` and `apply_pending_migrations`.
        conn.execute_batch("PRAGMA user_version = 99;")
            .expect("set user_version = 99");
        let err_99 = run_cortex_migrations(&conn)
            .expect_err("run_cortex_migrations must fail closed on user_version = 99")
            .to_string();
        assert!(
            err_99.contains("UNSUPPORTED_FUTURE_SCHEMA") && err_99.contains("99"),
            "unexpected error for user_version=99: {err_99}"
        );
        let err_pending = apply_pending_migrations(&conn)
            .expect_err("apply_pending_migrations must fail closed on user_version = 99")
            .to_string();
        assert!(
            err_pending.contains("UNSUPPORTED_FUTURE_SCHEMA"),
            "unexpected apply_pending_migrations error: {err_pending}"
        );
    }

    // 2. File-backed DB with `PRAGMA user_version = 99` also fails closed when opened via `SqlitePool::open_cortex`.
    let tmp = TempDirGuard::new("c2_future_db");
    let db_path = tmp.path().join("cortex.sqlite");
    {
        let pool_file = SqlitePool::open_cortex(&db_path, 2).expect("init file db");
        let conn = pool_file.acquire().expect("conn");
        conn.execute_batch("PRAGMA user_version = 99;")
            .expect("bump file db user_version");
    }
    let open_err = SqlitePool::open_cortex(&db_path, 2)
        .err()
        .expect("SqlitePool::open_cortex must fail closed on user_version = 99")
        .to_string();
    assert!(
        open_err.contains("UNSUPPORTED_FUTURE_SCHEMA") && open_err.contains("99"),
        "unexpected open_cortex error: {open_err}"
    );
}
