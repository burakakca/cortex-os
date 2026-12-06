//! Deterministic pre-`ADR-0018` `bootstrap_profile` inference from existing on-disk managed
//! templates (`ADR-0018` §2).
//!
//! Collects votes across all present rule & hook files so conflicting evidence falls back cleanly
//! to `false` (ambiguous), extracts any existing pinned `/.../cortex` path from hook configs when
//! `local_prefs.json` is not yet present, and resolves historical lean/socratic & oss/default
//! digests dynamically from `crates/cortex-cli/assets/historical_template_hashes.json`.

#![forbid(unsafe_code)]

use crate::harnesses::skills_templates::{render_harness_rules_md, render_root_agents_md};
use crate::harnesses::{
    BootstrapOptions, HarnessId, antigravity::antigravity_hooks_json_with_options,
    claude::claude_settings_json_with_options, cursor::cursor_hooks_json_with_options,
    gemini_legacy::gemini_settings_json_with_options, io_safe::serialize_pretty_json,
    opencode::opencode_plugin_ts, pi::pi_extension_ts,
};
use crate::ipc::constant_time_eq;
use crate::upgrade::historical_hashes::historical_profile_entries_for_path;
use crate::upgrade::manifest::BootstrapProfileRecord;
use crate::upgrade::read_regular_bytes_nofollow;
use cortex_core::sha256_hex;
use std::fs;
use std::path::{Path, PathBuf};

const MAX_INFER_READ_BYTES: u64 = 512 * 1024;

fn read_opt_bytes(ws: &Path, rel: &str) -> Option<Vec<u8>> {
    let full = ws.join(rel);
    let meta = fs::symlink_metadata(&full).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    read_regular_bytes_nofollow(&full, MAX_INFER_READ_BYTES).ok()
}

fn read_opt_hash(ws: &Path, rel: &str) -> Option<String> {
    read_opt_bytes(ws, rel).map(|b| sha256_hex(&b))
}

/// Best-effort read-only extraction of an already-pinned `/.../cortex` binary path from on-disk
/// hook configs for pre-amendment inference (never executed; strictly used to render candidate
/// OSS vs default hashes when `local_prefs.json` does not exist yet).
fn extract_pinned_bin_hint_from_hooks(ws: &Path) -> Option<PathBuf> {
    const HOOK_FILES: &[&str] = &[
        ".agents/plugins/cortex-os/hooks.json",
        ".claude/settings.json",
        ".cursor/hooks.json",
        ".gemini/settings.json",
    ];
    for rel in HOOK_FILES {
        let Some(bytes) = read_opt_bytes(ws, rel) else {
            continue;
        };
        let Ok(raw) = std::str::from_utf8(&bytes) else {
            continue;
        };
        for token in raw.split(['"', '\'', ' ']) {
            if token.starts_with('/') && token.ends_with("/cortex") && !token.contains("..") {
                return Some(PathBuf::from(token));
            }
        }
    }
    None
}

/// Resolve collected boolean votes: unanimous `true` -> `true`; unanimous `false` or conflicting
/// (ambiguous) or empty -> `false` (`ADR-0018` §2).
#[inline]
fn resolve_unanimous_votes(saw_true: bool, saw_false: bool) -> bool {
    saw_true && !saw_false
}

/// Deterministically infer `(lean_profile, oss_contributor)` for a pre-`ADR-0018` workspace whose
/// `.cortex/managed.lock.json` lacks `bootstrap_profile`, strictly by comparing existing on-disk
/// managed files against canonical rendered hashes and dynamically indexed historical catalog tags
/// (falling back to `false` when absent/ambiguous).
pub fn infer_bootstrap_profile_from_workspace(
    workspace_root: &Path,
    pin_bin: Option<&Path>,
) -> BootstrapProfileRecord {
    let inferred_pin_hint = if pin_bin.is_none() {
        extract_pinned_bin_hint_from_hooks(workspace_root)
    } else {
        None
    };
    let effective_pin = pin_bin.or(inferred_pin_hint.as_deref());

    let base_opts = |lean: bool, oss: bool| BootstrapOptions {
        pin_bin: effective_pin.map(Path::to_path_buf),
        oss_contributor: oss,
        lean_profile: lean,
        install_git_hooks: false,
        force_git_hooks: false,
        ..BootstrapOptions::default()
    };

    // 1. Collect votes across ALL rule Markdown files for lean vs default (socratic).
    let mut lean_true = false;
    let mut lean_false = false;
    let rule_candidates: &[(&str, Option<HarnessId>)] = &[
        ("AGENTS.md", None),
        (".agents/plugins/cortex-os/rules/AGENTS.md", Some(HarnessId::Antigravity)),
        (".claude/CLAUDE.md", Some(HarnessId::Claude)),
        (".cursor/rules/cortex-os.mdc", Some(HarnessId::Cursor)),
        (".gemini/GEMINI.md", Some(HarnessId::GeminiLegacy)),
    ];
    for &(rel, harness_opt) in rule_candidates {
        let Some(disk_hash) = read_opt_hash(workspace_root, rel) else {
            continue;
        };
        let render = |lean: bool| -> String {
            let o = base_opts(lean, false);
            let body = match harness_opt {
                Some(h) => render_harness_rules_md(h, &o),
                None => render_root_agents_md(&o),
            };
            sha256_hex(body.as_bytes())
        };
        if constant_time_eq(disk_hash.as_bytes(), render(true).as_bytes()) {
            lean_true = true;
            continue;
        }
        if constant_time_eq(disk_hash.as_bytes(), render(false).as_bytes()) {
            lean_false = true;
            continue;
        }
        // Fallback: dynamically recognize historical lean/socratic hashes from the embedded JSON catalog.
        for &(hist_sha, tag) in historical_profile_entries_for_path(rel) {
            if let Some(is_lean) = tag.lean_vote()
                && constant_time_eq(disk_hash.as_bytes(), hist_sha.as_bytes())
            {
                if is_lean {
                    lean_true = true;
                } else {
                    lean_false = true;
                }
                break;
            }
        }
    }

    // 2. Collect votes across ALL hook configs / TS plugins for `--oss-contributor`.
    let mut oss_true = false;
    let mut oss_false = false;
    let hook_checks: Vec<(&str, Option<String>, Option<String>)> = vec![
        (
            ".agents/plugins/cortex-os/hooks.json",
            antigravity_hooks_json_with_options(&base_opts(false, true))
                .ok()
                .and_then(|v| serialize_pretty_json(&v).ok())
                .map(|b| sha256_hex(&b)),
            antigravity_hooks_json_with_options(&base_opts(false, false))
                .ok()
                .and_then(|v| serialize_pretty_json(&v).ok())
                .map(|b| sha256_hex(&b)),
        ),
        (
            ".claude/settings.json",
            claude_settings_json_with_options(&base_opts(false, true))
                .ok()
                .and_then(|v| serialize_pretty_json(&v).ok())
                .map(|b| sha256_hex(&b)),
            claude_settings_json_with_options(&base_opts(false, false))
                .ok()
                .and_then(|v| serialize_pretty_json(&v).ok())
                .map(|b| sha256_hex(&b)),
        ),
        (
            ".cursor/hooks.json",
            cursor_hooks_json_with_options(&base_opts(false, true))
                .ok()
                .and_then(|v| serialize_pretty_json(&v).ok())
                .map(|b| sha256_hex(&b)),
            cursor_hooks_json_with_options(&base_opts(false, false))
                .ok()
                .and_then(|v| serialize_pretty_json(&v).ok())
                .map(|b| sha256_hex(&b)),
        ),
        (
            ".gemini/settings.json",
            gemini_settings_json_with_options(&base_opts(false, true))
                .ok()
                .and_then(|v| serialize_pretty_json(&v).ok())
                .map(|b| sha256_hex(&b)),
            gemini_settings_json_with_options(&base_opts(false, false))
                .ok()
                .and_then(|v| serialize_pretty_json(&v).ok())
                .map(|b| sha256_hex(&b)),
        ),
        (
            ".opencode/plugins/cortex-os.ts",
            opencode_plugin_ts(&base_opts(false, true))
                .ok()
                .map(|s| sha256_hex(s.as_bytes())),
            opencode_plugin_ts(&base_opts(false, false))
                .ok()
                .map(|s| sha256_hex(s.as_bytes())),
        ),
        (
            ".pi/extensions/cortex-os.ts",
            pi_extension_ts(&base_opts(false, true))
                .ok()
                .map(|s| sha256_hex(s.as_bytes())),
            pi_extension_ts(&base_opts(false, false))
                .ok()
                .map(|s| sha256_hex(s.as_bytes())),
        ),
    ];
    for (rel, oss_h, def_h) in hook_checks {
        let Some(disk_hash) = read_opt_hash(workspace_root, rel) else {
            continue;
        };
        if oss_h
            .as_deref()
            .is_some_and(|h| constant_time_eq(disk_hash.as_bytes(), h.as_bytes()))
        {
            oss_true = true;
            continue;
        }
        if def_h
            .as_deref()
            .is_some_and(|h| constant_time_eq(disk_hash.as_bytes(), h.as_bytes()))
        {
            oss_false = true;
            continue;
        }
        // Fallback: dynamically recognize historical oss/default hashes from the embedded JSON catalog.
        for &(hist_sha, tag) in historical_profile_entries_for_path(rel) {
            if let Some(is_oss) = tag.oss_vote()
                && constant_time_eq(disk_hash.as_bytes(), hist_sha.as_bytes())
            {
                if is_oss {
                    oss_true = true;
                } else {
                    oss_false = true;
                }
                break;
            }
        }
    }

    BootstrapProfileRecord {
        lean_profile: resolve_unanimous_votes(lean_true, lean_false),
        oss_contributor: resolve_unanimous_votes(oss_true, oss_false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upgrade::historical_hashes::{
        HistoricalProfileTag, historical_profile_tag, historical_version_tables,
    };
    use crate::upgrade::manifest::parse_semver;
    use std::collections::BTreeMap;

    #[test]
    fn df31428_profile_infer_resolves_historical_variants_dynamically_from_json_catalog() {
        let tables = historical_version_tables();
        let has_entry = |rel: &str, sha: &str| {
            tables
                .iter()
                .any(|t| t.entries.iter().any(|&(p, h)| p == rel && h == sha))
        };

        let rule_paths = [
            "AGENTS.md",
            ".agents/plugins/cortex-os/rules/AGENTS.md",
            ".claude/CLAUDE.md",
            ".cursor/rules/cortex-os.mdc",
            ".gemini/GEMINI.md",
        ];
        for rel in rule_paths {
            let entries = historical_profile_entries_for_path(rel);
            assert!(
                entries.iter().any(|(_, t)| t.lean_vote() == Some(true)),
                "missing historical lean tag for `{rel}` in JSON catalog"
            );
            assert!(
                entries.iter().any(|(_, t)| t.lean_vote() == Some(false)),
                "missing historical socratic tag for `{rel}` in JSON catalog"
            );
            for &(sha, _) in entries {
                assert!(has_entry(rel, sha), "profile tag `{sha}` for `{rel}` missing from catalog");
            }
        }

        let hook_paths = [
            ".agents/plugins/cortex-os/hooks.json",
            ".claude/settings.json",
            ".cursor/hooks.json",
            ".gemini/settings.json",
            ".opencode/plugins/cortex-os.ts",
            ".pi/extensions/cortex-os.ts",
        ];
        for rel in hook_paths {
            let entries = historical_profile_entries_for_path(rel);
            assert!(
                entries.iter().any(|(_, t)| t.oss_vote() == Some(true)),
                "missing historical oss tag for `{rel}` in JSON catalog"
            );
            assert!(
                entries.iter().any(|(_, t)| t.oss_vote() == Some(false)),
                "missing historical default tag for `{rel}` in JSON catalog"
            );
            for &(sha, _) in entries {
                assert!(has_entry(rel, sha), "profile tag `{sha}` for `{rel}` missing from catalog");
            }
        }

        // Verify every multi-variant path in archived releases >= 3.12.0 carries a valid profile tag.
        let min_sv = parse_semver("3.12.0").expect("semver 3.12.0");
        for tbl in tables {
            if parse_semver(tbl.version) < Some(min_sv) {
                continue;
            }
            let mut by_path: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
            for &(rel, sha) in &tbl.entries {
                by_path.entry(rel).or_default().push(sha);
            }
            for (rel, hashes) in by_path {
                if hashes.len() <= 1 {
                    continue;
                }
                for sha in hashes {
                    assert!(
                        historical_profile_tag(rel, sha).is_some(),
                        "v{} multi-variant path `{rel}` ({sha}) missing JSON profile tag",
                        tbl.version
                    );
                }
            }
        }

        // Spot-check key historical pairs (v3.15.0 OpenCode v2 + v3.15.0 & v3.16.0 root AGENTS.md).
        assert_eq!(
            historical_profile_tag(
                ".opencode/plugins/cortex-os.ts",
                "189d63861407470a86e8771a61c596219c157e3e9380a67c13901e3919eb76f9"
            ),
            Some(HistoricalProfileTag::Oss)
        );
        assert_eq!(
            historical_profile_tag(
                ".opencode/plugins/cortex-os.ts",
                "c87c7c3cd987b457bf5aae6d8e93ca8e118081211cd71eb5f5da31ce0db6bc13"
            ),
            Some(HistoricalProfileTag::Default)
        );
        assert_eq!(
            historical_profile_tag(
                "AGENTS.md",
                "777f7fc8afa65c7f895e0280bfc1f97342302add69ca9ab1d586c035cf3cff7a"
            ),
            Some(HistoricalProfileTag::Lean)
        );
        assert_eq!(
            historical_profile_tag(
                "AGENTS.md",
                "e2467ff00475c01a2d3d421cfdbdac02275c21c76e55be77a93c49925ad9377e"
            ),
            Some(HistoricalProfileTag::Socratic)
        );
        assert_eq!(
            historical_profile_tag(
                "AGENTS.md",
                "133ccdaad4829fbeaeb6d4e215f4e3bb086f01f0817ca148c56db6d1bd04fdc1"
            ),
            Some(HistoricalProfileTag::Lean)
        );
        assert_eq!(
            historical_profile_tag(
                "AGENTS.md",
                "06db76ca962b8030d935513b3f3ad2bf06818074a65bdd7d415612d84cbca0c1"
            ),
            Some(HistoricalProfileTag::Socratic)
        );
    }
}
