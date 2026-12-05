//! Deterministic pre-`ADR-0018` `bootstrap_profile` inference from existing on-disk managed
//! templates (`ADR-0018` §2).
//!
//! Collects votes across all present rule & hook files so conflicting evidence falls back cleanly
//! to `false` (ambiguous), extracts any existing pinned `/.../cortex` path from hook configs when
//! `local_prefs.json` is not yet present, and recognizes historical `v3.12.0` lean/OSS hashes.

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
        // Fallback: recognize historical v3.12.0 Antigravity rules hashes across socratic & lean.
        if rel == ".agents/plugins/cortex-os/rules/AGENTS.md" {
            if constant_time_eq(
                disk_hash.as_bytes(),
                b"14db2f96df7b7942749b16b992b313484d6de6ee7a169d5043a15cbc65374923",
            ) {
                lean_true = true;
            } else if constant_time_eq(
                disk_hash.as_bytes(),
                b"a382deff1e48d223ba91765534fb5b29577ee30ac314808e96667f89714d6cec",
            ) {
                lean_false = true;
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
        let hist_oss_pairs: &[(&[u8], &[u8])] = match rel {
            ".agents/plugins/cortex-os/hooks.json" => &[(
                b"a9341beb7138210e261ea8eb1e3534b5005a0741aebb7fe77966265eb676c271",
                b"e97aa3f8e8ab00d2309a6d50ebfce829b0564092b000f308c5a690940a16ece0",
            )],
            ".opencode/plugins/cortex-os.ts" => &[
                (
                    b"9283f86c4d7bfbd3d598d276cd01f5a65e37f337338628b6332667a29370ef6c",
                    b"463b823cea1a7f66e7b83d09f4f84f0e8b4fea75d7468d5bda3f8793ab3e1891",
                ),
                (
                    b"d18a74f9cb10af8d055a1ec2ec26e37239a0eac05edb302111180140c725dfd5",
                    b"4d76a49d8657e2323585e14e23c7d367225db3981bd685499302dd73a57db64e",
                ),
            ],
            ".pi/extensions/cortex-os.ts" => &[(
                b"320e549232e2f8f88e689fd62278abc1edc6706389d337e39431b2fa460b856c",
                b"7644cbd8eb2617933d74609e5111777f04f935cd62edb5fa14f693b15eb6887e",
            )],
            _ => &[],
        };
        for &(hist_oss, hist_def) in hist_oss_pairs {
            if constant_time_eq(disk_hash.as_bytes(), hist_oss) {
                oss_true = true;
                break;
            } else if constant_time_eq(disk_hash.as_bytes(), hist_def) {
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
