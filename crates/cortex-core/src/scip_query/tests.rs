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
