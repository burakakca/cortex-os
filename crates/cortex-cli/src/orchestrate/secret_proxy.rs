//! `cortex orchestrate` Secret-Free Environment Proxy (`F9`, `#17`).
//!
//! Enforces a **strict child-environment allowlist** (`Command::env_clear()` + safe baseline keys +
//! explicit `--allow-secret-env` overrides) and redacts captured secrets plus well-known
//! high-entropy credential patterns from child output and structured JSON logs.

#![forbid(unsafe_code)]

pub use super::checkpoint::{OrchestrateResumeCheckpoint, append_resume_hint_to_cmd};

use super::redactor::redact_high_entropy_token_patterns;
use std::collections::BTreeSet;
use std::process::Command;

pub const REDACTED_SECRET_PLACEHOLDER: &str = "[REDACTED_SECRET]";
const MIN_CAPTURED_SECRET_LEN: usize = 6;

const SAFE_SYSTEM_KEYS: &[&str] = &[
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR",
    "TZ", "NO_COLOR", "COLORTERM", "RUST_LOG", "CARGO_HOME", "RUSTUP_HOME", "CORTEX_HOME",
    "CORTEX_ORIGIN_TRACE_ID", "CORTEX_EGRESS_MODE", "CORTEX_EPISTEMIC_DEFAULT",
    "CORTEX_ORCHESTRATE_ATTEMPT", "CORTEX_ORCHESTRATE_LAST_FEEDBACK", "CORTEX_SRT_SETTINGS_PATH",
    "CORTEX_REPAIR_SARIF_FEEDBACK",
];

const SECRET_SUFFIXES: &[&str] = &[
    "_KEY", "_KEYS", "_TOKEN", "_TOKENS", "_SECRET", "_SECRETS", "_PASSWORD", "_PASSWD", "_PWD",
    "_PASS", "_CREDENTIAL", "_CREDENTIALS", "_AUTH", "_COOKIE", "_SESSION", "_DSN", "_PRIVATE",
    "_CERT", "_API",
];

const SECRET_PREFIXES: &[&str] = &[
    "AWS_", "OPENAI_", "ANTHROPIC_", "GEMINI_", "GOOGLE_", "GCP_", "AZURE_", "STRIPE_", "SLACK_",
    "TWILIO_", "SENDGRID_", "DATABASE_", "PG", "MYSQL_", "REDIS_", "MONGO_", "JWT_", "BEARER_",
    "API_", "AUTH_", "CORTEX_RELAY",
];

const SECRET_EXACT_KEYS: &[&str] = &[
    "DATABASE_URL", "REDIS_URL", "MONGODB_URI", "SSH_AUTH_SOCK", "PGPASSWORD", "MYSQL_PWD",
    "GH_TOKEN", "GITHUB_TOKEN", "NPM_TOKEN", "GOOGLE_APPLICATION_CREDENTIALS",
];

const BENIGN_METADATA_PREFIXES: &[&str] = &[
    "CARGO", "RUSTC", "RUSTDOC", "RUSTUP_", "TERM_", "XPC_", "APPLE_", "__CF", "LC_", "XDG_",
    "DYLD_", "LD_", "PKG_CONFIG_", "HOMEBREW_", "NVM_", "PYENV_", "CONDA_", "VSCODE_",
    "ANTIGRAVITY_", "GEMINI_CLI_", "SWARM_", "GIT_AUTHOR_", "GIT_COMMITTER_", "RUNNER_", "ITERM_",
    "GITHUB_",
];

const BENIGN_METADATA_EXACT: &[&str] = &[
    "PWD", "OLDPWD", "SHLVL", "_", "HOST", "HOSTNAME", "OSTYPE", "MACHTYPE", "VENDOR", "ARCH",
    "CPU", "DISPLAY", "EDITOR", "VISUAL", "PAGER", "MANPATH", "INFOPATH", "LSCOLORS", "LS_COLORS",
    "PS1", "PS2", "PROMPT", "ZDOTDIR", "ZSH", "BASH", "CLICOLOR", "CLICOLOR_FORCE", "FORCE_COLOR",
    "CI", "TMP", "TEMP", "COMMAND_MODE", "SECURITYSESSIONID", "LAUNCHD_SOCKET", "OUT_DIR",
    "TARGET", "PROFILE", "OPT_LEVEL", "DEBUG", "NUM_JOBS", "SDKROOT", "DEVELOPER_DIR",
    "VIRTUAL_ENV", "GOPATH", "GOROOT", "JAVA_HOME", "NODE_ENV", "GIT_DIR", "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
];

#[derive(Debug, Clone, Default)]
pub struct SecretEnvSanitizer {
    pub vars_to_remove: Vec<String>,
    pub allowed_keys: Vec<String>,
    allowed_env: Vec<(String, String)>,
    captured_secrets: Vec<String>,
}

impl SecretEnvSanitizer {
    fn is_safe_baseline_key(upper_key: &str) -> bool {
        SAFE_SYSTEM_KEYS.contains(&upper_key)
    }

    fn is_likely_secret_key(upper_key: &str) -> bool {
        SECRET_EXACT_KEYS.contains(&upper_key)
            || SECRET_PREFIXES.iter().any(|p| upper_key.starts_with(p))
            || SECRET_SUFFIXES.iter().any(|s| upper_key.ends_with(s))
            || upper_key.contains("SECRET")
            || upper_key.contains("TOKEN")
            || upper_key.contains("PASSWORD")
            || upper_key.contains("CREDENTIAL")
            || upper_key.contains("API_KEY")
    }

    fn is_benign_metadata_key(upper_key: &str) -> bool {
        BENIGN_METADATA_EXACT.contains(&upper_key)
            || BENIGN_METADATA_PREFIXES.iter().any(|p| upper_key.starts_with(p))
    }

    /// Filter `env_pairs` using a strict allowlist (`SAFE_SYSTEM_KEYS` + explicit `allow_keys`).
    pub fn capture_and_filter_env<I, K, V>(env_pairs: I, allow_keys: &[String]) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let allow_set: BTreeSet<&str> = allow_keys.iter().map(String::as_str).collect();
        let mut vars_to_remove = BTreeSet::new();
        let mut allowed_env = Vec::new();
        let mut secrets_set = BTreeSet::new();

        for (k_raw, v_raw) in env_pairs {
            let key = k_raw.as_ref().trim();
            if key.is_empty() {
                continue;
            }
            let upper = key.to_ascii_uppercase();
            let is_baseline = Self::is_safe_baseline_key(&upper);
            if allow_set.contains(key) || is_baseline {
                allowed_env.push((key.to_string(), v_raw.as_ref().to_string()));
                if !is_baseline {
                    let trimmed_val = v_raw.as_ref().trim();
                    if trimmed_val.len() >= MIN_CAPTURED_SECRET_LEN {
                        secrets_set.insert(trimmed_val.to_string());
                    }
                }
                continue;
            }

            vars_to_remove.insert(key.to_string());
            let trimmed_val = v_raw.as_ref().trim();
            if Self::is_likely_secret_key(&upper) {
                if trimmed_val.len() >= MIN_CAPTURED_SECRET_LEN {
                    secrets_set.insert(trimmed_val.to_string());
                }
            } else if !Self::is_benign_metadata_key(&upper)
                && trimmed_val.len() >= 12
                && !trimmed_val.starts_with('/')
            {
                secrets_set.insert(trimmed_val.to_string());
            }
        }

        let mut captured_secrets: Vec<String> = secrets_set.into_iter().collect();
        captured_secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));

        Self {
            vars_to_remove: vars_to_remove.into_iter().collect(),
            allowed_keys: allow_keys.to_vec(),
            allowed_env,
            captured_secrets,
        }
    }

    /// Capture and filter directly from the current process environment (`std::env::vars()`).
    pub fn from_process_env(allow_keys: &[String]) -> Self {
        Self::capture_and_filter_env(std::env::vars(), allow_keys)
    }

    pub fn captured_secret_count(&self) -> usize {
        self.captured_secrets.len()
    }

    pub fn allowed_env_pairs(&self) -> &[(String, String)] {
        &self.allowed_env
    }

    /// Apply strict allowlist isolation (`env_clear()` + only safe baseline & explicitly allowed keys).
    pub fn apply_to_command(&self, cmd: &mut Command) {
        cmd.env_clear();
        for (key, val) in &self.allowed_env {
            cmd.env(key, val);
        }
    }

    /// Replace every captured secret literal and well-known high-entropy credential pattern in
    /// `text` with `[REDACTED_SECRET]`.
    pub fn redact_secrets_in_text(&self, text: &str) -> String {
        let mut out = text.to_string();
        for secret in &self.captured_secrets {
            if !secret.is_empty() && out.contains(secret.as_str()) {
                out = out.replace(secret.as_str(), REDACTED_SECRET_PLACEHOLDER);
            }
        }
        redact_high_entropy_token_patterns(&out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_secret_env_is_forwarded_and_still_redacted_while_baseline_preserved() {
        let env_pairs = vec![
            ("PATH", "/usr/bin:/bin"),
            ("CUSTOM_DEPLOY_KEY", "DUMMY_DEPLOY_CREDENTIAL_987654321"),
            ("UNALLOWED_SECRET", "SHOULD_BE_REMOVED_AND_REDACTED_123"),
        ];
        let sanitizer = SecretEnvSanitizer::capture_and_filter_env(
            env_pairs,
            &["CUSTOM_DEPLOY_KEY".to_string()],
        );
        // Positive: allowed key and baseline PATH are forwarded to child env.
        assert!(
            sanitizer
                .allowed_env_pairs()
                .iter()
                .any(|(k, v)| k == "CUSTOM_DEPLOY_KEY" && v == "DUMMY_DEPLOY_CREDENTIAL_987654321")
        );
        assert!(
            sanitizer
                .allowed_env_pairs()
                .iter()
                .any(|(k, _)| k == "PATH")
        );
        assert!(sanitizer.vars_to_remove.contains(&"UNALLOWED_SECRET".to_string()));

        // Negative (redaction): allowed secret value MUST still be redacted from logs/checkpoints,
        // while baseline PATH value is NOT spuriously redacted.
        let redacted = sanitizer.redact_secrets_in_text(
            "PATH=/usr/bin:/bin DEPLOY_ERR=DUMMY_DEPLOY_CREDENTIAL_987654321 LEAK=SHOULD_BE_REMOVED_AND_REDACTED_123",
        );
        assert!(!redacted.contains("DUMMY_DEPLOY_CREDENTIAL_987654321"), "got: {redacted}");
        assert!(!redacted.contains("SHOULD_BE_REMOVED_AND_REDACTED_123"), "got: {redacted}");
        assert!(redacted.contains("PATH=/usr/bin:/bin"), "got: {redacted}");
    }

    #[test]
    fn unclosed_truncated_pem_private_key_body_is_redacted_preserving_trailing_logs() {
        let sanitizer = SecretEnvSanitizer::default();
        let unclosed = concat!(
            "before error\n",
            "-----BEGIN RSA PRIVATE KEY-----\n",
            "Proc-Type: 4,ENCRYPTED\n",
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDUMMYKEYBODY999\n",
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQSECONDLINE12345\n",
            "\n",
            "after normal log message\n"
        );
        let redacted = sanitizer.redact_secrets_in_text(unclosed);
        assert!(!redacted.contains("DUMMYKEYBODY999"), "got: {redacted}");
        assert!(!redacted.contains("SECONDLINE12345"), "got: {redacted}");
        assert!(!redacted.contains("Proc-Type"), "got: {redacted}");
        assert!(redacted.contains(REDACTED_SECRET_PLACEHOLDER), "got: {redacted}");
        assert!(redacted.contains("before error"), "got: {redacted}");
        assert!(redacted.contains("after normal log message"), "got: {redacted}");

        // Truncated OpenSSH / single-line inline key without trailing blank line also redacted.
        let truncated_eof = "err:\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB";
        let redacted_eof = sanitizer.redact_secrets_in_text(truncated_eof);
        assert!(!redacted_eof.contains("b3BlbnNzaC1rZXktdjE"), "got: {redacted_eof}");
        assert!(redacted_eof.contains(REDACTED_SECRET_PLACEHOLDER));

        // Positive: non-private-key PEM (public certificate) is NOT mangled.
        let pub_cert = "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n";
        assert_eq!(sanitizer.redact_secrets_in_text(pub_cert), pub_cert);
    }
}
