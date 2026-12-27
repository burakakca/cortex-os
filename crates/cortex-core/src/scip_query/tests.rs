#![forbid(unsafe_code)]

use super::classify::path_core_matches_file_path;
use super::*;

#[test]
fn p11_df_q4_and_df_q12_block_substring_test_leaks_and_3char_preposition_noise() {
    // DF-Q4: `PreInvocation` must NOT leak `preinvocation_dedup_edge_cases_...` from test files!
    let spec_pre = analyze_code_search_query("How does PreInvocation format decisions?", &[]);
    assert!(
        !spec_pre.candidate_passes(
            "crates/cortex-cli/src/harnesses/tests/stateless_and_stop.rs",
            "rust-analyzer cargo cortex-cli 3.12.0 harnesses/tests/stateless_and_stop/preinvocation_dedup_edge_cases_and_truncation_guards().",
            "preinvocation_dedup_edge_cases_and_truncation_guards",
        ),
        "DF-Q4: CamelCase substring must NOT override test-symbol exclusion"
    );
    // Exact test symbol name still passes!
    let spec_exact = analyze_code_search_query(
        "inspect preinvocation_dedup_edge_cases_and_truncation_guards",
        &[],
    );
    assert!(spec_exact.candidate_passes(
        "crates/cortex-cli/src/harnesses/tests/stateless_and_stop.rs",
        "rust-analyzer cargo cortex-cli 3.12.0 harnesses/tests/stateless_and_stop/preinvocation_dedup_edge_cases_and_truncation_guards().",
        "preinvocation_dedup_edge_cases_and_truncation_guards",
    ));

    // DF-Q12: 15-word meta prompt must NOT match `verify_webauthn_for_origins` on `verify` + `for`!
    let meta_spec = analyze_code_search_query(
        "step by step make adversarial plan for each Priority and verify it. also keep update if you catch new dogfoods.",
        &[],
    );
    assert!(
        !meta_spec.tokens.iter().any(|tok| tok == "for"),
        "3-char preposition must be dropped on long prose prompts: {:?}",
        meta_spec.tokens
    );
    assert!(
        !meta_spec.candidate_passes(
            "crates/cortex-cli/src/ui/webauthn.rs",
            "rust-analyzer cargo cortex-cli 3.12.0 ui/webauthn/verify_webauthn_for_origins().",
            "verify_webauthn_for_origins",
        ),
        "DF-Q12: verify + 3-char 'for' must NOT pass multi-word coherence"
    );
}

#[test]
fn df314_03a_mixed_prose_hyphen_path_and_essay_preserve_coherence_and_real_code_recall() {
    let ubiq: HashSet<String> = ["crates", "cortex", "src", "rs", "cli"]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();

    // Live Prompt 1: `'cortex-os'` in conversational prose must NOT leak unrelated symbols.
    let prompt_contributor = analyze_code_search_query(
        "i'm the owner and contributor of this project 'cortex-os' already, do i need to use contributor flag in some point?",
        &[],
    );
    assert!(prompt_contributor.is_mixed_long_prompt);
    assert!(!prompt_contributor.token_allows_prefix("already"));
    assert!(!prompt_contributor.token_allows_prefix("project"));
    assert!(!prompt_contributor.candidate_passes_with_ubiquitous(
        "crates/cortex-cli/src/serve/session_dedup.rs",
        "rust-analyzer cargo cortex-cli 3.14.1 serve/session_dedup/SkipReason#AlreadyEmittedForSession.",
        "AlreadyEmittedForSession",
        &ubiq,
    ));
    assert!(!prompt_contributor.candidate_passes_with_ubiquitous(
        "crates/cortex-cli/src/scip_runner/dirs.rs",
        "rust-analyzer cargo cortex-cli 3.14.1 scip_runner/dirs/ProjectMarkerKind#",
        "ProjectMarkerKind",
        &ubiq,
    ));
    assert!(!prompt_contributor.candidate_passes_with_ubiquitous(
        "crates/cortex-cli/src/scip_runner/dirs.rs",
        "rust-analyzer cargo cortex-cli 3.14.1 scip_runner/dirs/detect_project_marker().",
        "detect_project_marker",
        &ubiq,
    ));

    // Live Prompt 3: `target/track-dogfoods` must NOT prefix-expand `"track"` or `"detailed"`.
    let prompt_target_dir = analyze_code_search_query(
        "create a folder and detailed document inside of target/track-dogfoods",
        &[],
    );
    assert!(prompt_target_dir.is_mixed_long_prompt);
    assert!(!prompt_target_dir.token_allows_prefix("track"));
    assert!(!prompt_target_dir.token_allows_prefix("detailed"));
    assert!(!prompt_target_dir.token_allows_prefix("target"));
    assert!(!prompt_target_dir.candidate_passes_with_ubiquitous(
        "crates/cortex-core/src/scip_cache.rs",
        "rust-analyzer cargo cortex-core 3.14.1 scip_cache/TRACKED_LOCKFILES.",
        "TRACKED_LOCKFILES",
        &ubiq,
    ));
    assert!(!prompt_target_dir.candidate_passes_with_ubiquitous(
        "crates/cortex-cli/src/neural_embed/mod.rs",
        "rust-analyzer cargo cortex-cli 3.14.1 neural_embed/resolve_workspace_embedder_detailed().",
        "resolve_workspace_embedder_detailed",
        &ubiq,
    ));

    // Live Prompt 4: `@target/track-dogfoods/DOGFOOD_TRACKER.md` must NOT leak `target`/`track` symbols.
    let prompt_at_path = analyze_code_search_query(
        "@target/track-dogfoods/DOGFOOD_TRACKER.md if you find any dogfood add here pls",
        &[],
    );
    assert!(prompt_at_path.is_mixed_long_prompt);
    assert!(prompt_at_path.primary_code_tokens.is_empty());
    assert!(!prompt_at_path.token_allows_prefix("target"));
    assert!(!prompt_at_path.token_allows_prefix("track"));
    assert!(!prompt_at_path.candidate_passes_with_ubiquitous(
        "crates/cortex-core/src/tensor.rs",
        "rust-analyzer cargo cortex-core 3.14.1 tensor/TargetQuantBackend#",
        "TargetQuantBackend",
        &ubiq,
    ));
    assert!(!prompt_at_path.candidate_passes_with_ubiquitous(
        "crates/cortex-core/src/scip_cache.rs",
        "rust-analyzer cargo cortex-core 3.14.1 scip_cache/TRACKED_LOCKFILES.",
        "TRACKED_LOCKFILES",
        &ubiq,
    ));

    // Live Prompt 5: long external review essay mentioning `"AGENTS.md"`, `"cortex-cli"`,
    // `"#![forbid(unsafe_code)]"`, and `"OpenCode"` must NOT leak `opencode.rs` symbols.
    let prompt_essay = analyze_code_search_query(
        "A colleague shared this architectural review about local developer tooling and I want your candid perspective. \
         They argue that static instruction files like AGENTS.md drift over time, that packaging rules inside cortex-cli \
         adds friction for solo builders, that enforcing #![forbid(unsafe_code)] matters less than ergonomics, and that \
         multi-harness support across editors like OpenCode complicates maintenance without proving clear value. \
         What do you think about this opinion?",
        &[],
    );
    assert!(prompt_essay.is_mixed_long_prompt);
    assert!(
        !prompt_essay
            .primary_code_tokens
            .iter()
            .any(|tok| tok == "opencode"),
        "bare CamelCase brand mention in long prose essay must not hijack primary_code_tokens: {:?}",
        prompt_essay.primary_code_tokens
    );
    for (sym, disp) in [
        (
            "rust-analyzer cargo cortex-cli 3.14.1 harnesses/opencode/",
            "opencode",
        ),
        (
            "rust-analyzer cargo cortex-cli 3.14.1 harnesses/opencode/verify_opencode_layout().",
            "verify_opencode_layout",
        ),
        (
            "rust-analyzer cargo cortex-cli 3.14.1 harnesses/opencode/opencode_config_json().",
            "opencode_config_json",
        ),
        (
            "rust-analyzer cargo cortex-cli 3.14.1 harnesses/opencode/opencode_plugin_ts().",
            "opencode_plugin_ts",
        ),
        (
            "rust-analyzer cargo cortex-cli 3.14.1 harnesses/opencode/effective_opencode_workspace().",
            "effective_opencode_workspace",
        ),
        (
            "rust-analyzer cargo cortex-cli 3.14.1 harnesses/opencode/format_opencode_stop_output().",
            "format_opencode_stop_output",
        ),
    ] {
        assert!(
            !prompt_essay.candidate_passes_with_ubiquitous(
                "crates/cortex-cli/src/harnesses/opencode.rs",
                sym,
                disp,
                &ubiq,
            ),
            "long review essay must NOT leak `{disp}`"
        );
    }

    // Positive real code queries preserve 100% recall!
    let rcu_query = analyze_code_search_query("how does cortex-core handle RcuIndex", &[]);
    assert!(rcu_query.token_allows_prefix("rcuindex"));
    assert!(!rcu_query.token_allows_prefix("handle"));
    assert!(rcu_query.candidate_passes_with_ubiquitous(
        "crates/cortex-core/src/rcu.rs",
        "rust-analyzer cargo cortex-core 3.14.1 rcu/RcuIndex#",
        "RcuIndex",
        &ubiq,
    ));

    let drift_query =
        analyze_code_search_query("check crates/cortex-cli/src/upgrade/drift.rs", &[]);
    assert!(drift_query.candidate_passes_with_ubiquitous(
        "crates/cortex-cli/src/upgrade/drift.rs",
        "rust-analyzer cargo cortex-cli 3.14.1 upgrade/drift/run_doc10_template_drift_check().",
        "run_doc10_template_drift_check",
        &ubiq,
    ));
    assert!(!drift_query.candidate_passes_with_ubiquitous(
        "services/grpc/limiter.go",
        "scip-go gomod services 1.0.0 grpc/CheckTenantQuota().",
        "CheckTenantQuota",
        &ubiq,
    ));

    let doc10_query = analyze_code_search_query("run_doc10_template_drift_check", &[]);
    assert!(doc10_query.candidate_passes_with_ubiquitous(
        "crates/cortex-cli/src/upgrade/drift.rs",
        "rust-analyzer cargo cortex-cli 3.14.1 upgrade/drift/run_doc10_template_drift_check().",
        "run_doc10_template_drift_check",
        &ubiq,
    ));

    // Mixed prompt with hyphenated compound still passes real prose coherence AND compound matches.
    let mixed_prose = analyze_code_search_query("in cortex-os how does macos seatbelt work", &[]);
    assert!(mixed_prose.candidate_passes_with_ubiquitous(
        "crates/cortex-cli/src/scip_runner/exec.rs",
        "rust-analyzer cargo cortex-cli 3.14.1 scip_runner/exec/execute_macos_seatbelt_scip().",
        "execute_macos_seatbelt_scip",
        &ubiq,
    ));

    let ast_grep_query = analyze_code_search_query("how does ast-grep scan sql rules", &[]);
    assert!(ast_grep_query.candidate_passes_with_ubiquitous(
        "crates/cortex-core/src/ast_synthesis.rs",
        "rust-analyzer cargo cortex-core 3.14.1 ast_synthesis/run_ast_grep_scan().",
        "run_ast_grep_scan",
        &ubiq,
    ));
}

#[test]
fn df314_03b_synthetic_rust_slice_impl_filter_rejects_duplicates_and_keeps_real_items() {
    use crate::scip_prune::is_synthetic_rust_slice_impl_symbol;
    assert!(is_synthetic_rust_slice_impl_symbol(
        "rust-analyzer cargo cortex-cli 3.14.1 scip_runner/dirs/impl#[ProjectMarkerKind]",
        "[ProjectMarkerKind]",
        "TypeAlias",
    ));
    assert!(is_synthetic_rust_slice_impl_symbol(
        "rust-analyzer cargo cortex-cli 3.14.1 serve/impl#[CortexCoreBackend]",
        "[CortexCoreBackend]",
        "TypeAlias",
    ));
    assert!(is_synthetic_rust_slice_impl_symbol(
        "rust-analyzer cargo cortex-cli 3.14.1 scip_runner/dirs/impl#[ProjectMarkerKind]",
        "",
        "",
    ));
    assert!(is_synthetic_rust_slice_impl_symbol(
        "rust-analyzer cargo app 0.1.0 mod/synthetic#",
        "[ProjectMarkerKind]",
        "TypeAlias",
    ));

    // Real types, methods inside generic `impl` blocks, and real `TypeAlias`es stay intact.
    assert!(!is_synthetic_rust_slice_impl_symbol(
        "rust-analyzer cargo cortex-cli 3.14.1 scip_runner/dirs/ProjectMarkerKind#",
        "ProjectMarkerKind",
        "Enum",
    ));
    assert!(!is_synthetic_rust_slice_impl_symbol(
        "rust-analyzer cargo cortex-cli 3.14.1 scip_runner/vec/impl#[`Vec<T, A>`]len().",
        "len",
        "Method",
    ));
    assert!(!is_synthetic_rust_slice_impl_symbol(
        "rust-analyzer cargo cortex-cli 3.14.1 scip_runner/vec/impl#[`Vec<T, A>`]Item#",
        "Item",
        "TypeAlias",
    ));
    assert!(!is_synthetic_rust_slice_impl_symbol(
        "rust-analyzer cargo app 0.1.0 mod/ByteSlice#",
        "ByteSlice",
        "TypeAlias",
    ));
}

#[test]
fn smell_fix_8_zero_alloc_path_boundary_matching_and_overlapping_segments() {
    // Exact, prefix, suffix, middle segment, overlapping middle segment, and extensionless suffix.
    assert!(path_core_matches_file_path(
        "src/auth/jwt.rs",
        "src/auth/jwt.rs"
    ));
    assert!(path_core_matches_file_path(
        "./src\\auth/jwt.rs/",
        "crates/app/src/auth/jwt.rs"
    ));
    assert!(path_core_matches_file_path(
        "crates/app",
        "crates/app/src/lib.rs"
    ));
    assert!(path_core_matches_file_path(
        "src/auth",
        "crates/app/src/auth/jwt.rs"
    ));
    assert!(path_core_matches_file_path("a/a", "ba/a/a/y.rs"));
    assert!(path_core_matches_file_path(
        "src/auth/jwt",
        "crates/app/src/auth/jwt.rs"
    ));

    // Non-boundary substring collisions MUST stay false.
    assert!(!path_core_matches_file_path(
        "auth/jwt.rs",
        "crates/oauth/jwt.rs"
    ));
    assert!(!path_core_matches_file_path(
        "src/auth",
        "crates/src/auth_v2/jwt.rs"
    ));
    assert!(!path_core_matches_file_path(
        "src/auth.rs",
        "src/auth.rs.bak"
    ));
    assert!(!path_core_matches_file_path("", "src/lib.rs"));

    // `unindexed_slash_only_tokens` drops unindexed slash path tokens while preserving indexed ones.
    let indexed = vec!["crates/cortex-core/src/scip_query.rs".to_string()];
    let spec = analyze_code_search_query(
        "check target/track-dogfoods/DOGFOOD.md and crates/cortex-core/src/scip_query.rs",
        &[],
    );
    let dropped = spec.unindexed_slash_only_tokens(&indexed);
    assert!(dropped.contains("target") && dropped.contains("dogfoods"));
    assert!(!dropped.contains("scip_query"));
}

#[test]
fn df317_03_ubiquitous_brand_token_blocked_on_symbol_segments_while_preserving_code_idents() {
    let cortex_ubiq: HashSet<String> = ["crates", "cortex", "cli", "src", "rs"]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
    let acme_ubiq: HashSet<String> = ["apps", "acme", "app", "src"]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
    let empty_ubiq = HashSet::new();

    let common_path = "crates/cortex-cli/src/commands/common.rs";
    let resolve_sym =
        "rust-analyzer cargo cortex-cli 3.17.0 commands/common/resolve_cortex_db_path_no_create().";
    let resolve_disp = "resolve_cortex_db_path_no_create";

    // 1. Direct `count_distinct_matched_query_tokens_with_ubiquitous`:
    // ubiquitous repo/brand token `"cortex"` must not inflate `matched_symbol` / `matched_total`.
    let brand_tokens: Vec<String> = ["cortex", "create", "inside"]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
    assert_eq!(
        count_distinct_matched_query_tokens_with_ubiquitous(
            common_path,
            resolve_sym,
            resolve_disp,
            &brand_tokens,
            false,
            &cortex_ubiq,
        ),
        (1, 1),
        "DF-317-03: ubiquitous 'cortex' must not count toward symbol_segments coherence"
    );

    // Prefix guard symmetry: `"cort"` with `allow_prefix = true` must NOT prefix-match ubiquitous
    // `"cortex"` inside `symbol_segments`.
    let prefix_tokens: Vec<String> = ["cort", "create"]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
    assert_eq!(
        count_distinct_matched_query_tokens_with_ubiquitous(
            common_path,
            resolve_sym,
            resolve_disp,
            &prefix_tokens,
            true,
            &cortex_ubiq,
        ),
        (1, 1),
        "DF-317-03: prefix token 'cort' must not match ubiquitous 'cortex' segment"
    );

    // DF-Q12 invariant: `long_tok_count` stays computed on unfiltered `tokens` so 3-char filler
    // (`"for"`) still stays excluded even when one `>= 4`-char token (`"cortex"`) is ubiquitous.
    let filler_tokens: Vec<String> = ["cortex", "create", "for"]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
    assert_eq!(
        count_distinct_matched_query_tokens_with_ubiquitous(
            "crates/cortex-cli/src/commands/doc.rs",
            "rust-analyzer cargo cortex-cli 3.17.0 commands/doc/create_cortex_for_doc().",
            "create_cortex_for_doc",
            &filler_tokens,
            false,
            &cortex_ubiq,
        ),
        (1, 1),
        "DF-Q12: 3-char filler 'for' must stay suppressed when long_tok_count >= 2"
    );

    // Multi-token genuine prose matches all non-ubiquitous symbol segments.
    let multi_tokens: Vec<String> = ["cortex", "resolve", "path", "create"]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
    assert_eq!(
        count_distinct_matched_query_tokens_with_ubiquitous(
            common_path,
            resolve_sym,
            resolve_disp,
            &multi_tokens,
            false,
            &cortex_ubiq,
        ),
        (3, 3)
    );

    // 2. Negative `candidate_passes_with_ubiquitous` on `cortex-os` and polyglot `acme-app`:
    let mixed_brand_query = analyze_code_search_query(
        "create a doc inside target/track-dogfoods for cortex-os",
        &[],
    );
    assert!(
        !mixed_brand_query.candidate_passes_with_ubiquitous(
            common_path,
            resolve_sym,
            resolve_disp,
            &cortex_ubiq,
        ),
        "DF-317-03: mixed prompt mentioning cortex-os + create must NOT leak resolve_cortex_db_path_no_create"
    );

    let prose_brand_query = analyze_code_search_query("create a doc for cortex codebase", &[]);
    assert!(
        !prose_brand_query.candidate_passes_with_ubiquitous(
            common_path,
            resolve_sym,
            resolve_disp,
            &cortex_ubiq,
        ),
        "DF-317-03: pure prose mentioning cortex + create must NOT leak resolve_cortex_db_path_no_create"
    );

    let acme_brand_query = analyze_code_search_query("create a doc for acme-app", &[]);
    assert!(
        !acme_brand_query.candidate_passes_with_ubiquitous(
            "apps/acme-app/src/db.ts",
            "scip-typescript npm acme-app 1.0.0 src/db.ts/resolve_acme_db_no_create().",
            "resolve_acme_db_no_create",
            &acme_ubiq,
        ),
        "DF-317-03: polyglot ubiquitous brand tokens ('acme', 'app') must guard TS symbol_segments"
    );

    // 3. Positive `candidate_passes_with_ubiquitous` with identical `cortex_ubiq`:
    let exact_ident_query = analyze_code_search_query("resolve_cortex_db_path_no_create", &[]);
    assert!(exact_ident_query.candidate_passes_with_ubiquitous(
        common_path,
        resolve_sym,
        resolve_disp,
        &cortex_ubiq,
    ));

    let mixed_ident_query = analyze_code_search_query(
        "where is resolve_cortex_db_path_no_create called in cortex-cli",
        &[],
    );
    assert!(mixed_ident_query.candidate_passes_with_ubiquitous(
        common_path,
        resolve_sym,
        resolve_disp,
        &cortex_ubiq,
    ));

    // Compound snake_case explicit ident (`cortex_db`) relies on unfiltered `symbol_segments`
    // inside `candidate_segments(...)`: matches `resolve_cortex_db_path_no_create` & `CortexDb`,
    // while strictly rejecting unrelated `db/open_db` lacking `"cortex"`.
    let compound_ident_query =
        analyze_code_search_query("how does cortex-cli open cortex_db without creating", &[]);
    assert!(compound_ident_query.candidate_passes_with_ubiquitous(
        common_path,
        resolve_sym,
        resolve_disp,
        &cortex_ubiq,
    ));
    assert!(compound_ident_query.candidate_passes_with_ubiquitous(
        "crates/cortex-cli/src/db.rs",
        "rust-analyzer cargo cortex-cli 3.17.0 db/CortexDb#",
        "CortexDb",
        &cortex_ubiq,
    ));
    assert!(!compound_ident_query.candidate_passes_with_ubiquitous(
        "crates/cortex-cli/src/db.rs",
        "rust-analyzer cargo cortex-cli 3.17.0 db/open_db().",
        "open_db",
        &cortex_ubiq,
    ));

    // CamelCase explicit ident still matches cleanly even when it starts with `"Cortex"`.
    let camel_query = analyze_code_search_query(
        "how does cortex-cli construct CortexCoreBackend on startup",
        &[],
    );
    assert!(camel_query.candidate_passes_with_ubiquitous(
        "crates/cortex-cli/src/serve/backend.rs",
        "rust-analyzer cargo cortex-cli 3.17.0 serve/backend/CortexCoreBackend#",
        "CortexCoreBackend",
        &cortex_ubiq,
    ));

    // Explicit file path query preserves recall.
    let path_query =
        analyze_code_search_query("inspect crates/cortex-cli/src/commands/common.rs", &[]);
    assert!(path_query.candidate_passes_with_ubiquitous(
        common_path,
        resolve_sym,
        resolve_disp,
        &cortex_ubiq,
    ));

    // Multi-token genuine prose query with >= 2 non-ubiquitous symbol matches still passes.
    let multi_prose_query =
        analyze_code_search_query("in cortex-os how do we resolve db path without create", &[]);
    assert!(multi_prose_query.candidate_passes_with_ubiquitous(
        common_path,
        resolve_sym,
        resolve_disp,
        &cortex_ubiq,
    ));

    // Empty `ubiq` (`< 4` files in workspace) proves 100% corpus-DF-driven (`ADR-0008`) behavior:
    // `"cortex"` is never statically hard-coded as a stop-word.
    assert!(
        prose_brand_query.candidate_passes_with_ubiquitous(
            common_path,
            resolve_sym,
            resolve_disp,
            &empty_ubiq,
        ),
        "ADR-0008: without corpus-DF ubiquitous tokens (< 4 files), 'cortex' must remain active"
    );

    // 4. `camel_code_idents` substring fallback must also skip ubiquitous CamelCase repo brands
    // while preserving exact symbol matches and `< 4`-file workspaces.
    let camel_brand_ubiq: HashSet<String> = ["packages", "acmeapp", "acme", "app", "src"]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
    let camel_brand_query = analyze_code_search_query("create a doc for AcmeApp", &[]);
    assert!(
        !camel_brand_query.candidate_passes_with_ubiquitous(
            "packages/AcmeApp/src/db.ts",
            "scip-typescript npm acme 1.0.0 src/db.ts/createAcmeAppDb().",
            "createAcmeAppDb",
            &camel_brand_ubiq,
        ),
        "DF-317-03: ubiquitous CamelCase brand 'AcmeApp' must not leak createAcmeAppDb via substring fallback"
    );
    assert!(
        camel_brand_query.candidate_passes_with_ubiquitous(
            "packages/AcmeApp/src/app.ts",
            "scip-typescript npm acme 1.0.0 src/app.ts/AcmeApp#",
            "AcmeApp",
            &camel_brand_ubiq,
        ),
        "DF-317-03: exact CamelCase symbol 'AcmeApp' must remain preserved"
    );
    assert!(camel_brand_query.candidate_passes_with_ubiquitous(
        "packages/AcmeApp/src/db.ts",
        "scip-typescript npm acme 1.0.0 src/db.ts/createAcmeAppDb().",
        "createAcmeAppDb",
        &empty_ubiq,
    ));

    // 5. `hyphen_compounds` underscored substring fallback must require at least one non-ubiquitous
    // part so fully ubiquitous crate/repo brands (`acme-app`, `cortex-cli`) do not leak unrelated
    // symbols while preserving explicit `_` idents, non-ubiquitous compounds, and `< 4`-file repos.
    assert!(
        !acme_brand_query.candidate_passes_with_ubiquitous(
            "apps/acme-app/src/db.ts",
            "scip-typescript npm acme-app 1.0.0 src/db.ts/resolve_acme_app_db_no_create().",
            "resolve_acme_app_db_no_create",
            &acme_ubiq,
        ),
        "DF-317-03: fully ubiquitous hyphen compound 'acme-app' must not leak resolve_acme_app_db_no_create"
    );
    assert!(acme_brand_query.candidate_passes_with_ubiquitous(
        "apps/acme-app/src/db.ts",
        "scip-typescript npm acme-app 1.0.0 src/db.ts/resolve_acme_app_db_no_create().",
        "resolve_acme_app_db_no_create",
        &empty_ubiq,
    ));

    let cli_policy_path = "crates/cortex-cli/src/harnesses/patch_shell_scan/cortex_cli_policy.rs";
    let cli_policy_sym = "rust-analyzer cargo cortex-cli 3.17.0 harnesses/patch_shell_scan/cortex_cli_policy/classify_cortex_cli_tokens().";
    let packaging_query = analyze_code_search_query("packaging rules inside cortex-cli", &[]);
    assert!(packaging_query.is_mixed_long_prompt);
    assert!(
        !packaging_query.candidate_passes_with_ubiquitous(
            cli_policy_path,
            cli_policy_sym,
            "classify_cortex_cli_tokens",
            &cortex_ubiq,
        ),
        "DF-317-03: fully ubiquitous hyphen compound 'cortex-cli' must not leak classify_cortex_cli_tokens"
    );

    let explicit_cli_fn_query =
        analyze_code_search_query("where is classify_cortex_cli_tokens defined", &[]);
    assert!(explicit_cli_fn_query.is_mixed_long_prompt);
    assert!(explicit_cli_fn_query.candidate_passes_with_ubiquitous(
        cli_policy_path,
        cli_policy_sym,
        "classify_cortex_cli_tokens",
        &cortex_ubiq,
    ));

    let explicit_cli_mod_query =
        analyze_code_search_query("inspect cortex_cli_policy in cortex-cli", &[]);
    assert!(explicit_cli_mod_query.is_mixed_long_prompt);
    assert!(explicit_cli_mod_query.candidate_passes_with_ubiquitous(
        cli_policy_path,
        cli_policy_sym,
        "classify_cortex_cli_tokens",
        &cortex_ubiq,
    ));

    let ast_grep_query = analyze_code_search_query("how does ast-grep scan sql rules", &[]);
    assert!(ast_grep_query.candidate_passes_with_ubiquitous(
        "crates/cortex-core/src/ast_synthesis.rs",
        "rust-analyzer cargo cortex-core 3.17.0 ast_synthesis/run_ast_grep_scan().",
        "run_ast_grep_scan",
        &cortex_ubiq,
    ));
}

#[test]
fn fix4c_multidot_filename_leading_stem_rejects_unrelated_tail_constants_and_keeps_real_matches() {
    let empty_ubiq: HashSet<String> = HashSet::new();
    let embedded_path = "crates/cortex-cli/src/model_install.rs";
    let embedded_sym =
        "rust-analyzer cargo cortex-cli 3.19.0 model_install/EMBEDDED_TOOLCHAINS_LOCK_JSON.";
    let policy_path = "crates/cortex-cli/src/ci_check/policy_lock.rs";
    let policy_sym =
        "rust-analyzer cargo cortex-cli 3.19.0 ci_check/policy_lock/verify_policy_lock_nofollow().";

    // 1. Short (1–3 word) AND long mixed (>= 4 word) queries mentioning `policy.lock.json`
    //    must reject `EMBEDDED_TOOLCHAINS_LOCK_JSON` while keeping `verify_policy_lock_nofollow`.
    for q in [
        "policy.lock.json",
        "check policy.lock.json",
        "inspect _genesis/constitution.yaml hot-sync edge cases for policy.lock.json gate",
    ] {
        let spec = analyze_code_search_query(q, &[]);
        assert!(
            !spec.candidate_passes_with_ubiquitous(
                embedded_path,
                embedded_sym,
                "EMBEDDED_TOOLCHAINS_LOCK_JSON",
                &empty_ubiq,
            ),
            "query `{q}` must NOT leak EMBEDDED_TOOLCHAINS_LOCK_JSON via lock+json tails"
        );
        assert!(
            spec.candidate_passes_with_ubiquitous(
                policy_path,
                policy_sym,
                "verify_policy_lock_nofollow",
                &empty_ubiq,
            ),
            "query `{q}` must still match verify_policy_lock_nofollow via leading stem `policy`+`lock`"
        );
        // Multi-dot filename flags overfetch/coherence without stripping tokens from FTS.
        assert!(spec.has_multidot_path, "expected multi-dot flag for `{q}`");
        // `SecondaryProse` must NOT inherit `lock`/`json` tails from `policy.lock.json`.
        let sec = spec.secondary_prose_tokens(&[], &HashSet::new(), &spec.tokens);
        assert!(
            !sec.contains(&"lock".to_string()) && !sec.contains(&"json".to_string()),
            "secondary_prose_tokens leaked multi-dot tails for `{q}`: {sec:?}"
        );
    }

    // 2. Positive check: `toolchains.lock.json` DOES match `EMBEDDED_TOOLCHAINS_LOCK_JSON` because
    //    leading stem `toolchains` + `lock` match!
    let tc_spec = analyze_code_search_query("check toolchains.lock.json pinning", &[]);
    assert!(tc_spec.candidate_passes_with_ubiquitous(
        embedded_path,
        embedded_sym,
        "EMBEDDED_TOOLCHAINS_LOCK_JSON",
        &empty_ubiq,
    ));

    // 3. Qualified parent & explicit path helpers for wrapper/impl dedup tie-breaking.
    let qual_spec =
        analyze_code_search_query("inspect SqlitePool::search_revoked_decisions_strict in revoked.rs", &[]);
    assert!(qual_spec.matches_explicit_qualified_parent(
        "rust-analyzer cargo cortex-core 3.19.0 db/impl#[SqlitePool]search_revoked_decisions_strict().",
        "search_revoked_decisions_strict",
    ));
    assert!(!qual_spec.matches_explicit_qualified_parent(
        "rust-analyzer cargo cortex-core 3.19.0 db/revoked/search_revoked_decisions_strict().",
        "search_revoked_decisions_strict",
    ));
    assert!(qual_spec.matches_explicit_path("crates/cortex-core/src/db/revoked.rs"));
    assert!(!qual_spec.matches_explicit_path("crates/cortex-core/src/db.rs"));

    // 4. Multi-dot, chained-member, and qualified-parent boundary regressions:
    //    - Chained member calls (`req.body.parse`, `self.pool.acquire`, `ctx.db.search_revoked_decisions_strict`)
    //      and numeric patch versions (`v3.19.10`, `1.20.30`) must NOT trigger multi-dot filename dropping.
    //    - Short 1-dot config/member queries (`constitution.yaml`) must remain recallable.
    //    - `a.lock.json`, `policy.lock.json:`, ubiquitous `cortex.lock.json`, and short multi-dot +
    //      missing-identifier queries (`policy.lock.json NonExistentGate`) must NOT leak
    //      `EMBEDDED_TOOLCHAINS_LOCK_JSON`.
    //    - `matches_explicit_qualified_parent` must reject substring (`io` in `session`) and leaf-only
    //      (`Config::config` vs `other/config`) collisions while accepting `[Type]method` display names.
    for chained in [
        ("req.body.parse", "src/http.rs", "app http/Body#parse().", "parse"),
        ("self.pool.acquire", "src/db.rs", "app db/SqlitePool#acquire().", "acquire"),
        ("self.pool.exec", "src/db.rs", "app db/SqlitePool#exec().", "exec"),
        ("self.db.open", "src/db.rs", "app db/Db#open().", "open"),
        ("req.body.text", "src/http.rs", "app http/Body#text().", "text"),
        ("req.body.json", "src/http.rs", "app http/Body#json().", "json"),
        (
            "ctx.db.search_revoked_decisions_strict",
            "src/db/revoked.rs",
            "app db/revoked/search_revoked_decisions_strict().",
            "search_revoked_decisions_strict",
        ),
    ] {
        let s = analyze_code_search_query(chained.0, &[]);
        assert!(
            s.tokens.iter().any(|t| t == chained.3),
            "chained call `{}` must retain final method `{}` in FTS tokens: {:?}",
            chained.0,
            chained.3,
            s.tokens
        );
        assert!(
            s.candidate_passes_with_ubiquitous(chained.1, chained.2, chained.3, &empty_ubiq),
            "chained call `{}` must pass candidate coherence",
            chained.0
        );
    }
    for version in ["v3.19.10", "1.20.30"] {
        let s = analyze_code_search_query(version, &[]);
        assert!(
            !s.has_multidot_path,
            "numeric version `{version}` must NOT set has_multidot_path"
        );
    }
    let upper_md = analyze_code_search_query("check POLICY.LOCK.JSON verification gate", &[]);
    assert!(upper_md.has_multidot_path);
    assert!(!upper_md.candidate_passes_with_ubiquitous(
        embedded_path,
        embedded_sym,
        "EMBEDDED_TOOLCHAINS_LOCK_JSON",
        &empty_ubiq,
    ));
    assert!(upper_md.candidate_passes_with_ubiquitous(
        policy_path,
        policy_sym,
        "verify_policy_lock_nofollow",
        &empty_ubiq,
    ));
    let one_dot = analyze_code_search_query("constitution.yaml", &[]);
    assert!(one_dot.candidate_passes_with_ubiquitous(
        "crates/cortex-cli/src/serve.rs",
        "serve/sync_workspace_constitution_with_digest().",
        "sync_workspace_constitution_with_digest",
        &empty_ubiq,
    ));
    let cortex_ubiq: HashSet<String> = ["cortex".to_string()].into_iter().collect();
    for leak_q in [
        "a.lock.json",
        "policy.lock.json: check gate",
        "(policy.lock.json): verify",
        "cortex.lock.json",
        "policy.lock.json NonExistentGate",
        "check policy.lock.json missing_gate",
    ] {
        let s = analyze_code_search_query(leak_q, &[]);
        assert!(
            !s.candidate_passes_with_ubiquitous(
                embedded_path,
                embedded_sym,
                "EMBEDDED_TOOLCHAINS_LOCK_JSON",
                &cortex_ubiq,
            ),
            "multi-dot query `{leak_q}` must NOT leak EMBEDDED_TOOLCHAINS_LOCK_JSON"
        );
    }
    let io_spec = analyze_code_search_query("inspect io::read_exact", &[]);
    assert!(!io_spec.matches_explicit_qualified_parent(
        "rust-analyzer cargo app 1.0 session/impl#[Session]read_exact().",
        "read_exact",
    ));
    let self_leaf_spec = analyze_code_search_query("inspect Config::config", &[]);
    assert!(!self_leaf_spec.matches_explicit_qualified_parent(
        "rust-analyzer cargo app 1.0 other/config().",
        "config",
    ));
    assert!(qual_spec.matches_explicit_qualified_parent(
        "rust-analyzer cargo cortex-core 3.19.0 db/impl#[SqlitePool]search_revoked_decisions_strict().",
        "[SqlitePool]search_revoked_decisions_strict",
    ));

    // Strict file-leaf resolution rejects directory prefixes and >3 ambiguous matches.
    let indexed_files: Vec<String> = [
        "crates/cortex-cli/src/serve.rs",
        "crates/cortex-cli/src/serve/rpc_admin/mod.rs",
        "crates/cortex-cli/src/a/mod.rs",
        "crates/cortex-cli/src/b/mod.rs",
        "crates/cortex-cli/src/c/mod.rs",
    ]
    .into_iter()
    .map(ToOwned::to_owned)
    .collect();
    let dir_spec = analyze_code_search_query("review crates/cortex-cli and src/serve and mod.rs", &[]);
    assert!(
        dir_spec.unambiguous_indexed_file_leaf_targets(&indexed_files).is_empty(),
        "directory prefixes and >3 ambiguous basenames must not resolve as file leaves"
    );
    let leaf_spec = analyze_code_search_query("check serve.rs and rpc_admin/mod.rs", &[]);
    let leaves: Vec<String> = leaf_spec
        .unambiguous_indexed_file_leaf_targets(&indexed_files)
        .into_iter()
        .flat_map(|(_, m)| m)
        .collect();
    assert_eq!(
        leaves,
        vec![
            "crates/cortex-cli/src/serve.rs".to_string(),
            "crates/cortex-cli/src/serve/rpc_admin/mod.rs".to_string(),
        ]
    );
}

#[test]
fn scip_coherence_blocks_cross_field_stitching_and_allows_compound_member_calls() {
    let cortex_ubiq: HashSet<String> = ["crates", "cortex", "src"]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();

    // 1. Cross-field stitching (`scip_only=30` matching `scip` in module path + `only` in leaf)
    //    must be rejected, while `foo_bar <-> FooBar` and exact module-segment matches stay valid.
    let metric_spec = analyze_code_search_query("217 emitted [active=187, scip_only=30]", &[]);
    assert!(
        !metric_spec.candidate_passes_with_ubiquitous(
            "crates/cortex-core/src/scip_query/classify.rs",
            "rust-analyzer cargo cortex-core 3.19.0 scip_query/classify/is_only_double_colon_segment().",
            "is_only_double_colon_segment",
            &cortex_ubiq,
        ),
        "scip_only must not stitch module `scip` with leaf `only`"
    );
    assert!(
        !metric_spec.candidate_passes_with_ubiquitous(
            "crates/cortex-cli/src/doctor/scip_checks.rs",
            "rust-analyzer cargo cortex-cli 3.19.0 doctor/scip_checks/LOCAL_ONLY_OPTIONAL_REMEDIATION.",
            "LOCAL_ONLY_OPTIONAL_REMEDIATION",
            &cortex_ubiq,
        ),
        "scip_only must not stitch module `scip_checks` with leaf `ONLY`"
    );

    let camel_bridge = analyze_code_search_query("where is foo_bar implemented in service", &[]);
    assert!(camel_bridge.candidate_passes_with_ubiquitous(
        "src/service.rs",
        "rust-analyzer cargo app 1.0 service/FooBar#",
        "FooBar",
        &HashSet::new(),
    ));
    let mod_seg = analyze_code_search_query("inspect cortex_cli_policy in config", &[]);
    assert!(mod_seg.candidate_passes_with_ubiquitous(
        "crates/cortex-cli/src/policy.rs",
        "rust-analyzer cargo cortex-cli 3.19.0 cortex_cli_policy/load().",
        "load",
        &cortex_ubiq,
    ));

    // 2. Compound member calls on arbitrary local receivers pass, while multi-dot files & short
    //    generic names remain blocked.
    for (q, path, sym, disp) in [
        (
            "check c.verify_policy_lock_nofollow on startup",
            "crates/cortex-cli/src/policy_lock.rs",
            "rust-analyzer cargo cortex-cli 3.19.0 policy_lock/verify_policy_lock_nofollow().",
            "verify_policy_lock_nofollow",
        ),
        (
            "trace app.handle_admin_overview error handling",
            "crates/cortex-cli/src/serve/rpc_admin/mod.rs",
            "rust-analyzer cargo cortex-cli 3.19.0 serve/rpc_admin/handle_admin_overview().",
            "handle_admin_overview",
        ),
        (
            "inspect svc.settleInvoice failure path",
            "src/billing/service.ts",
            "scip-typescript npm app 1.0 src/billing/service.ts/BillingService#settleInvoice().",
            "settleInvoice",
        ),
    ] {
        let spec = analyze_code_search_query(q, &[]);
        assert!(
            spec.candidate_passes_with_ubiquitous(path, sym, disp, &cortex_ubiq),
            "compound member call `{q}` must match `{disp}`"
        );
    }
    for (q, path, sym, disp) in [
        (
            "inspect foo.open right now",
            "src/store.rs",
            "rust-analyzer cargo app 1.0 store/impl#[Store]open().",
            "open",
        ),
        (
            "inspect foo.Config right now",
            "src/config.rs",
            "rust-analyzer cargo app 1.0 config/Config#",
            "Config",
        ),
        (
            "inspect a.lock.json right now",
            "src/lock.rs",
            "rust-analyzer cargo app 1.0 lock/EMBEDDED_TOOLCHAINS_LOCK_JSON.",
            "EMBEDDED_TOOLCHAINS_LOCK_JSON",
        ),
        (
            "check cortex.sqlite migration flow",
            "src/db.rs",
            "rust-analyzer cargo app 1.0 db/SQLite#",
            "SQLite",
        ),
        (
            "check a.lock.sqlite",
            "src/db.rs",
            "rust-analyzer cargo app 1.0 db/SQLite#",
            "SQLite",
        ),
        (
            "check api.github webhook handler",
            "src/net.rs",
            "rust-analyzer cargo app 1.0 net/GitHub#",
            "GitHub",
        ),
        (
            "inspect foo.BarBaz right now",
            "src/bar.rs",
            "rust-analyzer cargo app 1.0 bar/BarBaz#",
            "BarBaz",
        ),
    ] {
        let spec = analyze_code_search_query(q, &[]);
        assert!(
            !spec.candidate_passes_with_ubiquitous(path, sym, disp, &cortex_ubiq),
            "short/non-compound dotted query `{q}` must not falsely pass `{disp}`"
        );
    }
    // Impl-prefixed snake_case method with 1-char leading segment (`[FsGuard]o_nofollow`) matches.
    let impl_snake = analyze_code_search_query("check o_nofollow enforcement", &[]);
    assert!(impl_snake.candidate_passes_with_ubiquitous(
        "src/fs.rs",
        "rust-analyzer cargo app 1.0 fs/impl#[FsGuard]o_nofollow().",
        "[FsGuard]o_nofollow",
        &HashSet::new(),
    ));

    // 3. Eight-plus word prose prompts reject accidental 2-of-4 or 1-segment collisions while
    //    preserving genuine inflection & majority identifier matches.
    let trap_spec = analyze_code_search_query(
        "verify cortex policy subcommands strictly excluded in shell bypass",
        &[],
    );
    assert!(
        !trap_spec.candidate_passes_with_ubiquitous(
            "crates/cortex-cli/src/policy_lock.rs",
            "rust-analyzer cargo cortex-cli 3.19.0 policy_lock/verify_policy_lock_nofollow().",
            "verify_policy_lock_nofollow",
            &cortex_ubiq,
        ),
        "2-of-4 prose overlap on 9-word prompt must reject verify_policy_lock_nofollow"
    );
    assert!(
        !trap_spec.candidate_passes_with_ubiquitous(
            "crates/cortex-cli/src/verify.rs",
            "rust-analyzer cargo cortex-cli 3.19.0 verify/get_policy().",
            "get_policy",
            &cortex_ubiq,
        ),
        "single-segment own identifier collision must not pass 9-word prose coherence"
    );

    // 4. Unindexed Windows backslash paths must not fall through into dotted member-call
    //    coherence, and backslash trailing test dirs must set `allow_test_symbols`.
    let win_dotted = analyze_code_search_query(
        "check dir\\foo.verify_policy_lock across crates",
        &[],
    );
    assert!(
        !win_dotted.candidate_passes_with_ubiquitous(
            "crates/cortex-cli/src/policy_lock.rs",
            "rust-analyzer cargo cortex-cli 3.19.0 policy_lock/verify_policy_lock().",
            "verify_policy_lock",
            &cortex_ubiq,
        ),
        "unindexed Windows backslash path must not trigger dotted member coherence"
    );
    let win_tests = analyze_code_search_query("inspect peer_process\\tests", &[]);
    assert!(
        win_tests.allow_test_symbols,
        "trailing backslash `\\tests` segment must enable test-symbol intent"
    );

    let inflection_spec = analyze_code_search_query(
        "how does xml envelope rendering handle budget truncation",
        &[],
    );
    assert!(
        inflection_spec.candidate_passes_with_ubiquitous(
            "crates/cortex-cli/src/xml_envelope/mod.rs",
            "rust-analyzer cargo cortex-cli 3.19.0 xml_envelope/render_xml_envelope().",
            "render_xml_envelope",
            &cortex_ubiq,
        ),
        "inflected majority match (`rendering` -> `render`, `envelope`) must pass"
    );
}

#[test]
fn strong_non_hyphen_code_token_distinguishes_code_syntax_from_prose_hyphens_decimals_and_slashes()
{
    for code_query in [
        "check --no-verify flag",
        "check `--no-verify`.",
        "pass (--vanilla) in CI",
        "pass (--vanilla).",
        "run with --config=foo.toml",
        "scan --dir=docs/adr.",
        "inspect sha256_verify helper",
        "call std::env::set_var",
        "edit crates/cortex-core/src/retrieval.rs",
        "check /dev/tty sealing",
        "read docs/adr/ directory",
        "inspect fs_safe.rs",
        "enforce ADR-0001 boundary",
        "verify RcuIndex snapshot",
        "check HTTP/2 framing",
    ] {
        assert!(
            query_has_strong_non_hyphen_code_token(code_query),
            "expected strong non-hyphen code token in `{code_query}`"
        );
    }

    for prose_query in [
        "make a step-by-step plan",
        "follow-up checklist for read-only review",
        "format pi to 3.14 digits",
        "wait...what happened there",
        "support read/write and/or yes/no modes",
        "compare option A / option B or // or ___ or ::",
        "use -- or --- as separator or --1 or --flag- or --flag=",
        "guten Morgen, können wir starten?",
        "OK thanks sounds good",
    ] {
        assert!(
            !query_has_strong_non_hyphen_code_token(prose_query),
            "prose query `{prose_query}` must NOT trigger strong non-hyphen code token"
        );
    }
}

#[test]
fn structural_code_ident_and_explicit_symbol_rules_distinguish_identifiers_from_brands_and_paths() {
    for structural_query in [
        "enum MaintainersLookup",
        "inspect PreInvocation hooks",
        "check PolicyLockVerifier behavior",
        "check PolicyLockV2Verifier behavior",
        "enum Sha256Verifier",
        "inspect Ed25519Keypair signing",
        "configure OAuth2Provider client",
        "check Fts5QueryBuilder escaping",
        "inspect Base64Decoder padding",
        "call settleInvoice directly",
        "inspect duplicate_dropped field",
        "what is MAX_SCIP_QUERY_TOKENS",
        "call SqlitePool::acquire",
        "check ÖdemeİşlemYöneticisi handler",
        "check i\u{0307}AbcDefGhiJkl handler",
    ] {
        let spec = analyze_code_search_query(structural_query, &[]);
        assert!(
            spec.has_structural_code_ident,
            "expected structural code identifier in `{structural_query}`"
        );
    }

    for non_structural_query in [
        "how does GitHub webhook verification work",
        "check SQLite write ahead logging",
        "inspect OpenCode harness plugin",
        "migrate TypeScript and PostgreSQL configs",
        "verify OAuth and OAuth2 token on macOS",
        "how does H12 v2 f16 parity work",
        "check cortex-os step-by-step flow",
        "inspect crates/cortex-core/src/scip_query.rs",
        "check policy.lock.json verification gate",
        "call c.verify_policy_lock_nofollow directly",
        "call svc.settleInvoice directly",
        "bare :: punctuation and ___ underscores",
        // Combining marks must not inflate an 11-base-char single-hump word to >= 12.
        "check i\u{0307}Abcdefghij handler",
    ] {
        let spec = analyze_code_search_query(non_structural_query, &[]);
        assert!(
            !spec.has_structural_code_ident,
            "query `{non_structural_query}` must NOT set has_structural_code_ident"
        );
    }

    // Impl-prefixed inherent methods, qualified `::` parent scoping, and compound dotted members.
    let impl_spec = analyze_code_search_query("check o_nofollow enforcement", &[]);
    assert!(impl_spec.explicitly_names_symbol(
        "rust-analyzer cargo app 1.0 fs/impl#[FsGuard]o_nofollow().",
        "[FsGuard]o_nofollow",
    ));
    let cfg_spec = analyze_code_search_query("inspect Config::config", &[]);
    assert!(cfg_spec.explicitly_names_symbol(
        "rust-analyzer cargo cfg 1.0 config/config().",
        "config",
    ));
    assert!(!cfg_spec.explicitly_names_symbol(
        "rust-analyzer cargo cfg 1.0 other/config().",
        "config",
    ));
    assert!(
        cfg_spec
            .extra_explicit_symbol_tokens()
            .contains(&"config".to_string())
    );
    let pool_spec = analyze_code_search_query("call SqlitePool::acquire", &[]);
    assert!(pool_spec.explicitly_names_symbol(
        "rust-analyzer cargo db 1.0 pool/impl#[SqlitePool]acquire().",
        "[SqlitePool]acquire",
    ));
    assert_eq!(
        pool_spec.double_colon_parent_leaf_pairs(),
        vec![("sqlitepool", "acquire")]
    );
    let dotted_snake = analyze_code_search_query("call c.verify_policy_lock_nofollow", &[]);
    assert!(dotted_snake.explicitly_names_symbol(
        "rust-analyzer cargo cortex-core 1.0 policy/verify_policy_lock_nofollow().",
        "verify_policy_lock_nofollow",
    ));
    assert!(
        dotted_snake
            .extra_explicit_symbol_tokens()
            .contains(&"verify_policy_lock_nofollow".to_string())
    );
    let dotted_camel = analyze_code_search_query("call svc.settleInvoice", &[]);
    assert!(dotted_camel.explicitly_names_symbol(
        "scip-typescript npm pay 1.0 src/`ledger.ts`/settleInvoice().",
        "settleInvoice",
    ));
    assert!(
        dotted_camel
            .extra_explicit_symbol_tokens()
            .contains(&"settleinvoice".to_string())
    );
    let all_caps = analyze_code_search_query("what is TIMEOUT in config", &[]);
    assert!(
        all_caps
            .extra_explicit_symbol_tokens()
            .contains(&"timeout".to_string())
    );
    assert!(all_caps.explicitly_names_symbol("app/config/TIMEOUT.", "TIMEOUT"));
}
