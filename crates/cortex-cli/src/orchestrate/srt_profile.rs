//! Canonical `profiles/.srt-settings.json` Profile & Additive 5-Harness Git-Base Upgrader (`#66`).

#![forbid(unsafe_code)]

use serde_json::Value;

/// Embedded canonical `profiles/.srt-settings.json` (`DevOps` §4.3, `D12`, `D13`, `#66`)
/// protecting all 5 first-class agent harnesses (`.agents`, `.claude`, `.cursor`, `.opencode`,
/// `opencode.json`, `opencode.jsonc`, `.pi`, plus `.gemini`, `~/.config/opencode`, `~/.pi`),
/// `policy.lock.json`, nested `**/.cortex/**`, and `**/.git/cortex/ws_cap.token`.
pub const CANONICAL_SRT_SETTINGS_JSON: &str = r#"{
  "network": {
    "allowedDomains": [
      "api.anthropic.com"
    ],
    "deniedDomains": [
      "*"
    ]
  },
  "filesystem": {
    "denyRead": [
      "~/.ssh",
      "~/.aws",
      "~/.gnupg",
      "~/.kube",
      "~/.git-credentials",
      "~/.netrc",
      "~/.npmrc",
      "~/.pypirc",
      "~/.docker",
      "~/.azure",
      "~/.config/gh",
      "~/.config/gcloud",
      "~/Library/Keychains",
      "~/Library/Application Support/gcloud",
      "~/.gemini",
      "~/.config/opencode",
      "~/.pi",
      "~/.cortex/cortex.sqlite",
      "~/.cortex/cortex.sqlite-wal",
      "~/.cortex/snapshot.key",
      "~/.cortex/run",
      ".git/cortex",
      ".git/cortex/**",
      "**/.git/cortex/**",
      "**/.git/cortex/ws_cap.token"
    ],
    "allowWrite": [
      "."
    ],
    "denyWrite": [
      ".git",
      ".git/**",
      ".cortex",
      ".cortex/**",
      "**/.cortex",
      "**/.cortex/**",
      ".cortex/rules",
      ".cortex/rules/**",
      "_cortex/decisions",
      "_cortex/decisions/**",
      "_genesis",
      "_genesis/**",
      "~/.gemini",
      "~/.gemini/**",
      "~/.config/opencode",
      "~/.config/opencode/**",
      "~/.pi",
      "~/.pi/**",
      ".gemini",
      ".gemini/**",
      "**/.gemini",
      "**/.gemini/**",
      ".agents",
      ".agents/**",
      "**/.agents",
      "**/.agents/**",
      ".agent",
      ".agent/**",
      "**/.agent",
      "**/.agent/**",
      "_agents",
      "_agents/**",
      "**/_agents",
      "**/_agents/**",
      "_agent",
      "_agent/**",
      "**/_agent",
      "**/_agent/**",
      ".antigravity-plugin",
      ".antigravity-plugin/**",
      "**/.antigravity-plugin",
      "**/.antigravity-plugin/**",
      ".gemini-plugin",
      ".gemini-plugin/**",
      "**/.gemini-plugin",
      "**/.gemini-plugin/**",
      ".claude-plugin",
      ".claude-plugin/**",
      "**/.claude-plugin",
      "**/.claude-plugin/**",
      "gemini-extension.json",
      "**/gemini-extension.json",
      "GEMINI.md",
      "**/GEMINI.md",
      "AGENTS.md",
      "**/AGENTS.md",
      "CLAUDE.md",
      "**/CLAUDE.md",
      ".mcp.json",
      "**/.mcp.json",
      ".claude",
      ".claude/**",
      "**/.claude",
      "**/.claude/**",
      ".cursor",
      ".cursor/**",
      "**/.cursor",
      "**/.cursor/**",
      ".opencode",
      ".opencode/**",
      "**/.opencode",
      "**/.opencode/**",
      "opencode.json",
      "**/opencode.json",
      "opencode.jsonc",
      "**/opencode.jsonc",
      ".pi",
      ".pi/**",
      "**/.pi",
      "**/.pi/**",
      ".github",
      ".github/workflows",
      ".github/workflows/**",
      ".srt-settings.json",
      "**/.srt-settings.json",
      "profiles",
      "profiles/**",
      "scripts",
      "scripts/**",
      ".cortex-pack",
      ".cortex-pack/**",
      "toolchains",
      "toolchains/**",
      "toolchains.lock.json",
      "**/toolchains.lock.json",
      "policy.lock.json",
      "**/policy.lock.json",
      ".container-use",
      ".container-use/**",
      ".env",
      ".env.*",
      "**/.env",
      "**/.env.*"
    ]
  }
}
"#;

const HARNESS_V34_ADDITIVE_DENY_READ: &[&str] = &[
    "~/.config/opencode",
    "~/.pi",
    ".git/cortex",
    ".git/cortex/**",
    "**/.git/cortex/**",
    "**/.git/cortex/ws_cap.token",
];

const HARNESS_V34_ADDITIVE_DENY_WRITE: &[&str] = &[
    ".cortex",
    ".cortex/**",
    "**/.cortex",
    "**/.cortex/**",
    "~/.config/opencode",
    "~/.config/opencode/**",
    "~/.pi",
    "~/.pi/**",
    "CLAUDE.md",
    "**/CLAUDE.md",
    ".mcp.json",
    "**/.mcp.json",
    ".opencode",
    ".opencode/**",
    "**/.opencode",
    "**/.opencode/**",
    "opencode.json",
    "**/opencode.json",
    "opencode.jsonc",
    "**/opencode.jsonc",
    ".pi",
    ".pi/**",
    "**/.pi",
    "**/.pi/**",
    "policy.lock.json",
    "**/policy.lock.json",
];

/// Upgrade a valid pre-5-harness `profiles/.srt-settings.json` from committed `<task_base>` with
/// additive 5-harness, `policy.lock.json`, nested `.cortex`, and `.git/cortex` protections.
/// Never applied to explicit `--srt-settings` overrides (which are validated strictly as provided).
pub(crate) fn augment_git_base_srt_settings_with_5_harness_paths(raw_json: &str) -> String {
    let Ok(mut val) = serde_json::from_str::<Value>(raw_json) else {
        return raw_json.to_string();
    };
    let has_base_ssh = val
        .pointer("/filesystem/denyRead")
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("~/.ssh")));
    let has_base_git = val
        .pointer("/filesystem/denyWrite")
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(".git")));
    if !has_base_ssh || !has_base_git {
        return raw_json.to_string();
    }

    if let Some(deny_read) = val
        .pointer_mut("/filesystem/denyRead")
        .and_then(Value::as_array_mut)
    {
        for entry in HARNESS_V34_ADDITIVE_DENY_READ {
            if !deny_read.iter().any(|v| v.as_str() == Some(*entry)) {
                deny_read.push(Value::String((*entry).to_string()));
            }
        }
    }
    if let Some(deny_write) = val
        .pointer_mut("/filesystem/denyWrite")
        .and_then(Value::as_array_mut)
    {
        for entry in HARNESS_V34_ADDITIVE_DENY_WRITE {
            if !deny_write.iter().any(|v| v.as_str() == Some(*entry)) {
                deny_write.push(Value::String((*entry).to_string()));
            }
        }
    }
    serde_json::to_string_pretty(&val).unwrap_or_else(|_| raw_json.to_string())
}
