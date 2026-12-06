//! Deterministic pre-`ADR-0018` `bootstrap_profile` inference from existing on-disk managed
//! templates (`ADR-0018` §2).
//!
//! Collects votes across all present rule & hook files so conflicting evidence falls back cleanly
//! to `false` (ambiguous), extracts any existing pinned `/.../cortex` path from hook configs when
//! `local_prefs.json` is not yet present, and recognizes historical `v3.12.0`..`v3.15.0` lean/OSS hashes.

#![forbid(unsafe_code)]

use crate::harnesses::skills_templates::{render_harness_rules_md, render_root_agents_md};
use crate::harnesses::{
    BootstrapOptions, HarnessId, antigravity::antigravity_hooks_json_with_options,
    claude::claude_settings_json_with_options, cursor::cursor_hooks_json_with_options,
    gemini_legacy::gemini_settings_json_with_options, io_safe::serialize_pretty_json,
    opencode::opencode_plugin_ts, pi::pi_extension_ts,
};
use crate::ipc::constant_time_eq;
use crate::upgrade::manifest::BootstrapProfileRecord;
use crate::upgrade::read_regular_bytes_nofollow;
use cortex_core::sha256_hex;
use std::fs;
use std::path::{Path, PathBuf};

const MAX_INFER_READ_BYTES: u64 = 512 * 1024;

/// Historical `(rel_path, lean_sha256, socratic_sha256)` rule-file digests across `v3.12.0`..`v3.15.0`
/// so profile inference remains accurate after embedded rule templates evolve.
const HIST_RULE_LEAN_SOCRATIC_PAIRS: &[(&str, &str, &str)] = &[
    // v3.13.0..v3.15.0 root AGENTS.md
    (
        "AGENTS.md",
        "777f7fc8afa65c7f895e0280bfc1f97342302add69ca9ab1d586c035cf3cff7a",
        "e2467ff00475c01a2d3d421cfdbdac02275c21c76e55be77a93c49925ad9377e",
    ),
    // v3.12.0 Antigravity rules
    (
        ".agents/plugins/cortex-os/rules/AGENTS.md",
        "14db2f96df7b7942749b16b992b313484d6de6ee7a169d5043a15cbc65374923",
        "a382deff1e48d223ba91765534fb5b29577ee30ac314808e96667f89714d6cec",
    ),
    // v3.13.0..v3.15.0 Antigravity rules
    (
        ".agents/plugins/cortex-os/rules/AGENTS.md",
        "92baceda3ec0190df9678db4f4dd0c439155a43b06eb1711aab0dbc4189d0556",
        "671e7f44460ef5931330e0b9845fbe4e96127125e0d5cccb5bbc0d6800327587",
    ),
    // v3.13.0..v3.15.0 Claude rules
    (
        ".claude/CLAUDE.md",
        "325a7760dcb5b9b1a021d4318fdbf6646aa82024e74980dd67b8ace48ea255ea",
        "8f516b0f1c7bb55d20747cc7ecd2c681b516719957da78ef154fe1cee09218bf",
    ),
    // v3.13.0..v3.15.0 Cursor rules
    (
        ".cursor/rules/cortex-os.mdc",
        "0a31d59f81df2465d339e1f40bb262444d8207a8b3b63ca457228e599c9bece8",
        "53724055dde859592d91a68b1795fdf0dbc8affaae0d82bd0eeb808876badf49",
    ),
    // v3.13.0..v3.15.0 Gemini Legacy rules
    (
        ".gemini/GEMINI.md",
        "848967983299182e178cc191d98d1953f5a6dc744cb81bb3568d93e8d1f0fd7d",
        "04415fc8493abbc637c1b63bd087c291687059711873e913731d25011d1e6be0",
    ),
];

/// Historical `(rel_path, oss_sha256, default_sha256)` hook/plugin digests across `v3.12.0`..`v3.15.0`.
const HIST_HOOK_OSS_DEFAULT_PAIRS: &[(&str, &str, &str)] = &[
    // v3.12.0 Antigravity hooks.json
    (
        ".agents/plugins/cortex-os/hooks.json",
        "a9341beb7138210e261ea8eb1e3534b5005a0741aebb7fe77966265eb676c271",
        "e97aa3f8e8ab00d2309a6d50ebfce829b0564092b000f308c5a690940a16ece0",
    ),
    // v3.12.0 OpenCode v1 plugin
    (
        ".opencode/plugins/cortex-os.ts",
        "9283f86c4d7bfbd3d598d276cd01f5a65e37f337338628b6332667a29370ef6c",
        "463b823cea1a7f66e7b83d09f4f84f0e8b4fea75d7468d5bda3f8793ab3e1891",
    ),
    // v3.13.0..v3.14.1 OpenCode v1 plugin
    (
        ".opencode/plugins/cortex-os.ts",
        "d18a74f9cb10af8d055a1ec2ec26e37239a0eac05edb302111180140c725dfd5",
        "4d76a49d8657e2323585e14e23c7d367225db3981bd685499302dd73a57db64e",
    ),
    // v3.15.0 OpenCode v2 plugin
    (
        ".opencode/plugins/cortex-os.ts",
        "189d63861407470a86e8771a61c596219c157e3e9380a67c13901e3919eb76f9",
        "c87c7c3cd987b457bf5aae6d8e93ca8e118081211cd71eb5f5da31ce0db6bc13",
    ),
    // v3.12.0 Pi extension
    (
        ".pi/extensions/cortex-os.ts",
        "320e549232e2f8f88e689fd62278abc1edc6706389d337e39431b2fa460b856c",
        "7644cbd8eb2617933d74609e5111777f04f935cd62edb5fa14f693b15eb6887e",
    ),
];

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
/// managed files against canonical rendered hashes (falling back to `false` when absent/ambiguous).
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
        // Fallback: recognize historical v3.12.0..v3.15.0 rule hashes across socratic & lean.
        for &(pair_rel, hist_lean, hist_soc) in HIST_RULE_LEAN_SOCRATIC_PAIRS {
            if pair_rel != rel {
                continue;
            }
            if constant_time_eq(disk_hash.as_bytes(), hist_lean.as_bytes()) {
                lean_true = true;
                break;
            } else if constant_time_eq(disk_hash.as_bytes(), hist_soc.as_bytes()) {
                lean_false = true;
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
        for &(pair_rel, hist_oss, hist_def) in HIST_HOOK_OSS_DEFAULT_PAIRS {
            if pair_rel != rel {
                continue;
            }
            if constant_time_eq(disk_hash.as_bytes(), hist_oss.as_bytes()) {
                oss_true = true;
                break;
            } else if constant_time_eq(disk_hash.as_bytes(), hist_def.as_bytes()) {
                oss_false = true;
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
    use crate::upgrade::historical_hashes::historical_version_tables;

    #[test]
    fn df31428_all_profile_infer_fallback_hashes_exist_in_historical_catalog() {
        let tables = historical_version_tables();
        let has_entry = |rel: &str, sha: &str| {
            tables
                .iter()
                .any(|t| t.entries.iter().any(|&(p, h)| p == rel && h == sha))
        };

        for &(rel, lean_sha, soc_sha) in HIST_RULE_LEAN_SOCRATIC_PAIRS {
            assert_ne!(lean_sha, soc_sha, "duplicate lean/socratic hash for {rel}");
            assert!(
                has_entry(rel, lean_sha),
                "stale fallback lean hash `{lean_sha}` for `{rel}` not found in historical_version_tables()"
            );
            assert!(
                has_entry(rel, soc_sha),
                "stale fallback socratic hash `{soc_sha}` for `{rel}` not found in historical_version_tables()"
            );
        }

        for &(rel, oss_sha, def_sha) in HIST_HOOK_OSS_DEFAULT_PAIRS {
            assert_ne!(oss_sha, def_sha, "duplicate oss/default hash for {rel}");
            assert!(
                has_entry(rel, oss_sha),
                "stale fallback oss hash `{oss_sha}` for `{rel}` not found in historical_version_tables()"
            );
            assert!(
                has_entry(rel, def_sha),
                "stale fallback default hash `{def_sha}` for `{rel}` not found in historical_version_tables()"
            );
        }

        // Verify v3.15.0 rule & OpenCode v2 pairs are present.
        for rule_rel in [
            "AGENTS.md",
            ".agents/plugins/cortex-os/rules/AGENTS.md",
            ".claude/CLAUDE.md",
            ".cursor/rules/cortex-os.mdc",
            ".gemini/GEMINI.md",
        ] {
            assert!(
                HIST_RULE_LEAN_SOCRATIC_PAIRS.iter().any(|&(r, _, _)| r == rule_rel),
                "missing rule fallback pair for {rule_rel}"
            );
        }
        assert!(HIST_HOOK_OSS_DEFAULT_PAIRS.iter().any(|&(r, oss, def)| {
            r == ".opencode/plugins/cortex-os.ts"
                && oss == "189d63861407470a86e8771a61c596219c157e3e9380a67c13901e3919eb76f9"
                && def == "c87c7c3cd987b457bf5aae6d8e93ca8e118081211cd71eb5f5da31ce0db6bc13"
        }));
    }
}
