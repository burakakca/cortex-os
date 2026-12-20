//! Verified-transcript session provenance, platform-case-canonical transcript key derivation,
//! and SSOT unverified-sentinel classification (`ADR-20261219-BF757B`).

#![forbid(unsafe_code)]

use crate::grants::is_valid_harness_session_id;
use serde::{Deserialize, Serialize};
use std::path::{Component, Path};
use unicode_normalization::UnicodeNormalization;

/// Shared unverified sentinel stored in `shadow_rule_candidates.{first_session_id,last_session_id}`
/// for manual `--text`, deprecated Legacy Gemini CLI, and unconfined fallback insertions.
pub const UNVERIFIED_CLI_TEXT_SESSION_ID: &str = "unverified:cli-text";

/// Domain-separation prefix for truncated `BLAKE3` verified transcript session keys (`vt:<24hex>`).
pub const VERIFIED_TRANSCRIPT_KEY_DOMAIN: &str = "cortex-verified-transcript-key-v1";

/// Allowed Google Antigravity surface directories under `<home>/.gemini/`.
pub const ALLOWED_ANTIGRAVITY_TRANSCRIPT_SURFACES: &[&str] = &[
    "antigravity",
    "antigravity-cli",
    "antigravity-ide",
    "antigravity-acp",
];

/// Provenance of a passive U-Gate v2 ingestion request (`ADR-20261219-BF757B` §1–§2).
///
/// Only [`IngestOrigin::VerifiedTranscript`] (on production paths) and [`IngestOrigin::Eval`]
/// (strictly on offline/neural benchmark and test paths with a valid non-sentinel `session_id`)
/// may corroborate or promote candidates in `shadow_rule_candidates`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IngestOrigin {
    /// Authenticated, `O_NOFOLLOW` + `$HOME`/workspace/conversation-BOLA verified transcript.
    VerifiedTranscript { transcript_key: String },
    /// Manual `cortex ingest-hook --text`, deprecated Legacy Gemini CLI, or unconfined fallback.
    CliText,
    /// Offline/neural evaluation runners and automated tests only (never production ingest).
    Eval,
}

impl IngestOrigin {
    /// Stable metadata tag emitted in promotion reasons (`source=<tag>`).
    #[inline]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::VerifiedTranscript { .. } => "verified_transcript",
            Self::CliText => "cli_text",
            Self::Eval => "eval",
        }
    }

    /// Resolve `(effective_session_id, is_verified)` with strict provenance precedence:
    /// - `VerifiedTranscript` uses `transcript_key` and ignores `caller_session_id` (failing
    ///   closed to unverified if `transcript_key` is invalid or sentinel-shaped).
    /// - `CliText` always yields `("unverified:cli-text", false)` and ignores `caller_session_id`.
    /// - `Eval` validates `caller_session_id` via the SSOT harness session-ID classifier.
    pub fn resolve_effective_shadow_session(&self, caller_session_id: &str) -> (String, bool) {
        match self {
            Self::VerifiedTranscript { transcript_key } => {
                if !is_unverified_shadow_session_id(transcript_key) {
                    (transcript_key.trim().to_string(), true)
                } else {
                    (UNVERIFIED_CLI_TEXT_SESSION_ID.to_string(), false)
                }
            }
            Self::CliText => (UNVERIFIED_CLI_TEXT_SESSION_ID.to_string(), false),
            Self::Eval => {
                if !is_unverified_shadow_session_id(caller_session_id) {
                    (caller_session_id.trim().to_string(), true)
                } else {
                    (UNVERIFIED_CLI_TEXT_SESSION_ID.to_string(), false)
                }
            }
        }
    }
}

/// Return `true` iff `session_id` is empty, malformed, sentinel-shaped (`unverified:*`,
/// `*-default-session`, legacy fallback placeholders), or otherwise lacks verified provenance.
///
/// Delegates directly to [`is_valid_harness_session_id`] so every grant, hook, harness, and
/// shadow-buffer caller shares one single source of truth.
#[inline]
pub fn is_unverified_shadow_session_id(session_id: &str) -> bool {
    !is_valid_harness_session_id(session_id)
}

#[inline]
fn default_platform_case_fold() -> bool {
    cfg!(any(target_os = "macos", target_os = "windows"))
}

fn normalize_path_segments_zero_io(raw: &str) -> Option<(bool, Vec<String>)> {
    if raw.is_empty() || raw.chars().any(char::is_control) {
        return None;
    }
    let normalized_sep: std::borrow::Cow<'_, str> = if cfg!(windows) {
        std::borrow::Cow::Owned(raw.replace('\\', "/"))
    } else {
        std::borrow::Cow::Borrowed(raw)
    };
    let is_abs = normalized_sep.starts_with('/');
    let mut segs: Vec<String> = Vec::new();
    for seg in normalized_sep.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return None;
        }
        segs.push(seg.nfc().collect::<String>());
    }
    if segs.is_empty() {
        return None;
    }
    // Normalize macOS `/private/var` <-> `/var` and `/private/tmp` <-> `/tmp` root aliases.
    if is_abs
        && segs.len() >= 2
        && segs[0].eq_ignore_ascii_case("private")
        && (segs[1].eq_ignore_ascii_case("var") || segs[1].eq_ignore_ascii_case("tmp"))
    {
        segs.remove(0);
    }
    Some((is_abs, segs))
}

fn join_segments(is_abs: bool, segs: &[String]) -> String {
    if is_abs {
        format!("/{}", segs.join("/"))
    } else {
        segs.join("/")
    }
}

/// Return `true` iff two session identifiers are canonically equivalent under Unicode NFC and
/// platform case-folding (case-insensitive on macOS/Windows, exact after NFC on Linux).
pub fn canonical_session_ids_equal(a: &str, b: &str) -> bool {
    same_session_id(a, b, default_platform_case_fold())
}

fn same_session_id(a: &str, b: &str, case_fold: bool) -> bool {
    let na: String = a.trim().nfc().collect();
    let nb: String = b.trim().nfc().collect();
    if case_fold {
        na.to_lowercase() == nb.to_lowercase()
    } else {
        na == nb
    }
}

/// Non-trimming path-segment equality under Unicode NFC + optional platform case-folding.
fn same_path_segment(a: &str, b: &str, case_fold: bool) -> bool {
    let na: String = a.nfc().collect();
    let nb: String = b.nfc().collect();
    if case_fold {
        na.to_lowercase() == nb.to_lowercase()
    } else {
        na == nb
    }
}

/// Zero-I/O platform-canonical path equality check normalizing path separators, trailing slashes,
/// `/private/var` <-> `/var` and `/private/tmp` <-> `/tmp` aliases, Unicode NFC, and Unicode
/// case-folding on macOS/Windows filesystems.
pub fn platform_canonical_paths_equal(a: &str, b: &str) -> bool {
    platform_canonical_paths_equal_with_case_fold(a, b, default_platform_case_fold())
}

/// Parameterized core of [`platform_canonical_paths_equal`] for deterministic cross-platform tests.
pub fn platform_canonical_paths_equal_with_case_fold(a: &str, b: &str, case_fold: bool) -> bool {
    let (Some((abs_a, segs_a)), Some((abs_b, segs_b))) = (
        normalize_path_segments_zero_io(a),
        normalize_path_segments_zero_io(b),
    ) else {
        return a == b;
    };
    if abs_a != abs_b || segs_a.len() != segs_b.len() {
        return false;
    }
    let ja = join_segments(abs_a, &segs_a);
    let jb = join_segments(abs_b, &segs_b);
    if case_fold {
        ja.to_lowercase() == jb.to_lowercase()
    } else {
        ja == jb
    }
}

fn extract_lossy_path_segments_for_surface_guard(path: &Path) -> (bool, Vec<String>) {
    let mut is_abs = false;
    let mut segs: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => {
                is_abs = true;
                let s = p.as_os_str().to_string_lossy().nfc().collect::<String>();
                if !s.is_empty() {
                    segs.push(s);
                }
            }
            Component::RootDir => {
                is_abs = true;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                segs.push("..".to_string());
            }
            Component::Normal(os) => {
                let lossy = os.to_string_lossy();
                if !lossy.is_empty() {
                    segs.push(lossy.nfc().collect::<String>());
                }
            }
        }
    }
    if is_abs
        && segs.len() >= 2
        && segs[0].eq_ignore_ascii_case("private")
        && (segs[1].eq_ignore_ascii_case("var") || segs[1].eq_ignore_ascii_case("tmp"))
    {
        segs.remove(0);
    }
    (is_abs, segs)
}

/// Return `true` iff `raw_path` resides beneath a Google Antigravity surface under `.gemini/`
/// (`antigravity`, `antigravity-cli`, `antigravity-ide`, `antigravity-acp`).
///
/// Performs zero filesystem I/O and operates lossily over OS path components so control
/// characters or non-UTF-8 bytes in trailing segments never fail open into Legacy Gemini
/// fallbacks. Strips `home_dir` (normalized for `/private/var`<->`/var`, `/private/tmp`<->`/tmp`,
/// NFC, and platform case-folding) and inspects only the first two relative components when
/// `raw_path` is beneath `home_dir` (preventing false positives when `home_dir` itself sits under
/// a matching directory name).
pub fn is_antigravity_transcript_surface_path(raw_path: &Path, home_dir: &Path) -> bool {
    let (raw_abs, raw_segs) = extract_lossy_path_segments_for_surface_guard(raw_path);
    if raw_segs.is_empty() {
        return false;
    }
    let case_fold = default_platform_case_fold();
    let (home_abs, home_segs) = extract_lossy_path_segments_for_surface_guard(home_dir);
    if !home_segs.is_empty()
        && raw_abs == home_abs
        && raw_segs.len() > home_segs.len()
        && home_segs
            .iter()
            .zip(raw_segs.iter())
            .all(|(h, r)| same_path_segment(h, r, case_fold))
    {
        let rel = &raw_segs[home_segs.len()..];
        return rel.len() >= 2
            && rel[0].eq_ignore_ascii_case(".gemini")
            && ALLOWED_ANTIGRAVITY_TRANSCRIPT_SURFACES
                .iter()
                .any(|s| rel[1].eq_ignore_ascii_case(s));
    }

    raw_segs.windows(2).any(|w| {
        w[0].eq_ignore_ascii_case(".gemini")
            && ALLOWED_ANTIGRAVITY_TRANSCRIPT_SURFACES
                .iter()
                .any(|s| w[1].eq_ignore_ascii_case(s))
    })
}

fn strip_json_or_jsonl_ext(name: &str) -> Option<&str> {
    let low = name.to_ascii_lowercase();
    if low.ends_with(".jsonl") {
        name.get(..name.len() - 6).filter(|s| !s.is_empty())
    } else if low.ends_with(".json") {
        name.get(..name.len() - 5).filter(|s| !s.is_empty())
    } else {
        None
    }
}

fn has_json_or_jsonl_ext(name: &str) -> bool {
    strip_json_or_jsonl_ext(name).is_some()
}

fn has_jsonl_ext(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    low.ends_with(".jsonl") && name.len() > 6
}

/// Active verified harnesses permitted to mint [`IngestOrigin::VerifiedTranscript`] keys
/// (`ADR-20261219-BF757B` §1). Deprecated Legacy Gemini CLI is intentionally excluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifiedTranscriptHarness {
    Antigravity,
    Claude,
    Cursor,
    OpenCode,
    Pi,
}

fn hash_collapsed_transcript_key(collapsed: String, case_fold: bool) -> String {
    let final_key = if case_fold {
        collapsed.to_lowercase()
    } else {
        collapsed
    };
    let mut hasher = blake3::Hasher::new();
    hasher.update(VERIFIED_TRANSCRIPT_KEY_DOMAIN.as_bytes());
    hasher.update(b"\0");
    hasher.update(final_key.as_bytes());
    let hex = hasher.finalize().to_hex();
    format!("vt:{}", &hex.as_str()[..24])
}

fn collapse_opencode_relative(
    storage_root: &str,
    rest: &[String],
    opencode_embedded_session_id: Option<&str>,
    opencode_all_user_utterances_tagged: bool,
    case_fold: bool,
) -> Option<String> {
    if rest.is_empty() || !has_json_or_jsonl_ext(rest.last()?) {
        return None;
    }

    // Any explicitly supplied embedded `sessionID` that is invalid/sentinel (including leading or
    // trailing control chars) MUST fail closed immediately rather than being silently ignored.
    let valid_embedded = match opencode_embedded_session_id {
        Some(raw_emb) => {
            if !is_valid_harness_session_id(raw_emb) {
                return None;
            }
            Some(raw_emb.trim().nfc().collect::<String>())
        }
        None => None,
    };

    let session_id = if rest.len() >= 2 && rest.len() <= 3 && rest[0].eq_ignore_ascii_case("session")
    {
        let stem = strip_json_or_jsonl_ext(rest.last()?)?;
        if stem != stem.trim() || !is_valid_harness_session_id(stem) {
            return None;
        }
        if let Some(ref emb) = valid_embedded
            && !same_session_id(stem, emb, case_fold)
        {
            return None;
        }
        stem.to_string()
    } else if rest.len() >= 3 && rest[0].eq_ignore_ascii_case("message") {
        let dir_sid = rest[1].as_str();
        if dir_sid != dir_sid.trim() || !is_valid_harness_session_id(dir_sid) {
            return None;
        }
        if let Some(ref emb) = valid_embedded
            && !same_session_id(dir_sid, emb, case_fold)
        {
            return None;
        }
        dir_sid.to_string()
    } else {
        // `storage/part/<msg_id>/<part_id>.json` and any other layout lacking `<session_id>` in
        // path segments MUST bind every emitted user utterance to a verified embedded `sessionID`
        // from the opened document or fail closed to `CliText` (`None`).
        if !opencode_all_user_utterances_tagged {
            return None;
        }
        valid_embedded?
    };

    Some(format!("{storage_root}::opencode-session::{session_id}"))
}

/// Derive a deterministic one-way `BLAKE3` verified transcript session key (`vt:<24hex>`)
/// strictly anchored to the calling [`VerifiedTranscriptHarness`] and `canonical_home`.
///
/// Inspecting only `$HOME`-relative segments for the explicit calling harness guarantees that:
/// - nested directory names inside `storage/part/**` or Cursor `agent-transcripts/<session>/**`
///   can never spoof another harness or bypass `storage/part/**` fail-closed enforcement; and
/// - a benign `$HOME` residing beneath a parent directory named `.gemini` never degrades
///   unrelated Claude/Cursor/OpenCode/Pi transcripts.
pub fn derive_verified_transcript_key_for_harness(
    harness: VerifiedTranscriptHarness,
    canonical_home: &Path,
    verified_canonical_path: &Path,
    opencode_embedded_session_id: Option<&str>,
    opencode_all_user_utterances_tagged: bool,
) -> Option<String> {
    derive_verified_transcript_key_for_harness_with_case_fold(
        harness,
        canonical_home,
        verified_canonical_path,
        opencode_embedded_session_id,
        opencode_all_user_utterances_tagged,
        default_platform_case_fold(),
    )
}

/// Deterministic platform-parameterized core of [`derive_verified_transcript_key_for_harness`].
pub fn derive_verified_transcript_key_for_harness_with_case_fold(
    harness: VerifiedTranscriptHarness,
    canonical_home: &Path,
    verified_canonical_path: &Path,
    opencode_embedded_session_id: Option<&str>,
    opencode_all_user_utterances_tagged: bool,
    case_fold: bool,
) -> Option<String> {
    let (home_abs, home_segs) = normalize_path_segments_zero_io(canonical_home.to_str()?)?;
    let (path_abs, path_segs) = normalize_path_segments_zero_io(verified_canonical_path.to_str()?)?;
    if path_abs != home_abs
        || path_segs.len() <= home_segs.len()
        || !home_segs
            .iter()
            .zip(path_segs.iter())
            .all(|(h, p)| same_path_segment(h, p, case_fold))
    {
        return None;
    }

    let home_len = home_segs.len();
    let rel = &path_segs[home_len..];
    let collapsed = match harness {
        VerifiedTranscriptHarness::Antigravity => {
            if rel.len() != 7
                || !rel[0].eq_ignore_ascii_case(".gemini")
                || !ALLOWED_ANTIGRAVITY_TRANSCRIPT_SURFACES
                    .iter()
                    .any(|s| rel[1].eq_ignore_ascii_case(s))
                || !rel[2].eq_ignore_ascii_case("brain")
                || rel[3] != rel[3].trim()
                || !is_valid_harness_session_id(&rel[3])
                || !rel[4].eq_ignore_ascii_case(".system_generated")
                || !rel[5].eq_ignore_ascii_case("logs")
                || !has_jsonl_ext(&rel[6])
            {
                return None;
            }
            join_segments(path_abs, &path_segs[..home_len + 4])
        }
        VerifiedTranscriptHarness::Claude => {
            if rel.len() != 4
                || !rel[0].eq_ignore_ascii_case(".claude")
                || !rel[1].eq_ignore_ascii_case("projects")
                || !has_jsonl_ext(&rel[3])
            {
                return None;
            }
            join_segments(path_abs, &path_segs)
        }
        VerifiedTranscriptHarness::Cursor => {
            if rel.len() < 5
                || !rel[0].eq_ignore_ascii_case(".cursor")
                || !rel[1].eq_ignore_ascii_case("projects")
                || !rel[3].eq_ignore_ascii_case("agent-transcripts")
                || !has_json_or_jsonl_ext(rel.last()?)
            {
                return None;
            }
            if rel.len() >= 6 {
                join_segments(path_abs, &path_segs[..home_len + 5])
            } else {
                join_segments(path_abs, &path_segs)
            }
        }
        VerifiedTranscriptHarness::OpenCode => {
            if rel.len() < 5
                || !rel[0].eq_ignore_ascii_case(".local")
                || !rel[1].eq_ignore_ascii_case("share")
                || !rel[2].eq_ignore_ascii_case("opencode")
                || !rel[3].eq_ignore_ascii_case("storage")
            {
                return None;
            }
            let storage_root = join_segments(path_abs, &path_segs[..home_len + 4]);
            collapse_opencode_relative(
                &storage_root,
                &rel[4..],
                opencode_embedded_session_id,
                opencode_all_user_utterances_tagged,
                case_fold,
            )?
        }
        VerifiedTranscriptHarness::Pi => {
            if rel.len() != 5
                || !rel[0].eq_ignore_ascii_case(".pi")
                || !rel[1].eq_ignore_ascii_case("agent")
                || !rel[2].eq_ignore_ascii_case("sessions")
                || !has_jsonl_ext(&rel[4])
            {
                return None;
            }
            join_segments(path_abs, &path_segs)
        }
    };

    Some(hash_collapsed_transcript_key(collapsed, case_fold))
}

/// Derive a deterministic one-way `BLAKE3` verified transcript session key (`vt:<24hex>`) from
/// an already-opened, `$HOME`/workspace/conversation-BOLA verified canonical path.
///
/// Production harness openers that know both `harness` and `canonical_home` should prefer
/// [`derive_verified_transcript_key_for_harness`]; this path-only wrapper matches strictly the
/// outermost harness root left-to-right.
pub fn derive_verified_transcript_key(
    verified_canonical_path: &Path,
    opencode_embedded_session_id: Option<&str>,
) -> Option<String> {
    derive_verified_transcript_key_with_case_fold(
        verified_canonical_path,
        opencode_embedded_session_id,
        default_platform_case_fold(),
    )
}

/// Deterministic platform-parameterized core of [`derive_verified_transcript_key`].
pub fn derive_verified_transcript_key_with_case_fold(
    verified_canonical_path: &Path,
    opencode_embedded_session_id: Option<&str>,
    case_fold: bool,
) -> Option<String> {
    let raw = verified_canonical_path.to_str()?;
    let (is_abs, segs) = normalize_path_segments_zero_io(raw)?;

    let collapsed = collapse_canonical_transcript_target(
        is_abs,
        &segs,
        opencode_embedded_session_id,
        case_fold,
    )?;

    Some(hash_collapsed_transcript_key(collapsed, case_fold))
}

fn collapse_canonical_transcript_target(
    is_abs: bool,
    segs: &[String],
    opencode_embedded_session_id: Option<&str>,
    case_fold: bool,
) -> Option<String> {
    let len = segs.len();

    // Scan left-to-right so the outermost harness root always governs collapsing and nested
    // attacker-controlled subdirectories can never spoof another harness or override an outer
    // OpenCode `storage/part/**` or Cursor `<session_dir>` boundary.
    for i in 0..len {
        if segs[i].eq_ignore_ascii_case(".gemini") {
            let rel = &segs[i..];
            if rel.len() == 7
                && ALLOWED_ANTIGRAVITY_TRANSCRIPT_SURFACES
                    .iter()
                    .any(|s| rel[1].eq_ignore_ascii_case(s))
                && rel[2].eq_ignore_ascii_case("brain")
                && rel[3] == rel[3].trim()
                && is_valid_harness_session_id(&rel[3])
                && rel[4].eq_ignore_ascii_case(".system_generated")
                && rel[5].eq_ignore_ascii_case("logs")
                && has_jsonl_ext(&rel[6])
            {
                return Some(join_segments(is_abs, &segs[..i + 4]));
            }
            // Fail closed on Legacy Gemini or non-canonical `.gemini/**` paths.
            return None;
        }
        if i + 4 < len
            && segs[i].eq_ignore_ascii_case(".cursor")
            && segs[i + 1].eq_ignore_ascii_case("projects")
            && segs[i + 3].eq_ignore_ascii_case("agent-transcripts")
            && has_json_or_jsonl_ext(&segs[len - 1])
        {
            let rest = &segs[i + 4..];
            if rest.len() >= 2 {
                return Some(join_segments(is_abs, &segs[..i + 5]));
            }
            return Some(join_segments(is_abs, segs));
        }
        if i + 4 < len
            && segs[i].eq_ignore_ascii_case(".local")
            && segs[i + 1].eq_ignore_ascii_case("share")
            && segs[i + 2].eq_ignore_ascii_case("opencode")
            && segs[i + 3].eq_ignore_ascii_case("storage")
        {
            let storage_root = join_segments(is_abs, &segs[..i + 4]);
            return collapse_opencode_relative(
                &storage_root,
                &segs[i + 4..],
                opencode_embedded_session_id,
                true,
                case_fold,
            );
        }
    }

    // Single-file verified harnesses (Claude Code, Pi, etc.): hash normalized canonical path.
    Some(join_segments(is_abs, segs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn antigravity_multi_log_and_apfs_unicode_casing_collapse_to_same_key() {
        let p1 = PathBuf::from(
            "/private/var/tmp/home/.gemini/antigravity/brain/Conv-Café-1/.system_generated/logs/transcript.jsonl",
        );
        let p2 = PathBuf::from(
            "/var/tmp/home/.gemini/antigravity/brain/conv-caf\u{0065}\u{0301}-1/.system_generated/logs/transcript_full.jsonl",
        );
        let k1 = derive_verified_transcript_key_with_case_fold(&p1, None, true).expect("k1");
        let k2 = derive_verified_transcript_key_with_case_fold(&p2, None, true).expect("k2");
        assert!(k1.starts_with("vt:"));
        assert_eq!(k1.len(), 27);
        assert_eq!(k1, k2);
        assert!(!is_unverified_shadow_session_id(&k1));

        let p3 = PathBuf::from(
            "/var/tmp/home/.gemini/antigravity/brain/Conv-Café-2/.system_generated/logs/transcript.jsonl",
        );
        let k3 = derive_verified_transcript_key_with_case_fold(&p3, None, true).expect("k3");
        assert_ne!(k1, k3);

        // Legacy Gemini & non-canonical `.gemini/**` paths fail closed to `None` inside the core helper.
        let legacy_gem = PathBuf::from("/Users/dev/.gemini/tmp/proj/chats/session-1.json");
        let non_canon_agy = PathBuf::from("/Users/dev/.gemini/antigravity/sessions/old.jsonl");
        assert_eq!(
            derive_verified_transcript_key_with_case_fold(&legacy_gem, None, true),
            None
        );
        assert_eq!(
            derive_verified_transcript_key_with_case_fold(&non_canon_agy, None, true),
            None
        );
    }

    #[test]
    fn cursor_nested_subagent_and_flat_sessions_canonicalize_cleanly() {
        let main_log = PathBuf::from(
            "/Users/dev/.cursor/projects/Users-dev-repo/agent-transcripts/sess-uuid-1/sess-uuid-1.jsonl",
        );
        let sub_log = PathBuf::from(
            "/Users/dev/.cursor/projects/Users-dev-repo/agent-transcripts/sess-uuid-1/subagents/child.jsonl",
        );
        let flat_a = PathBuf::from(
            "/Users/dev/.cursor/projects/Users-dev-repo/agent-transcripts/flat-a.json",
        );
        let flat_b = PathBuf::from(
            "/Users/dev/.cursor/projects/Users-dev-repo/agent-transcripts/flat-b.json",
        );
        assert_eq!(
            derive_verified_transcript_key_with_case_fold(&main_log, None, true),
            derive_verified_transcript_key_with_case_fold(&sub_log, None, true)
        );
        assert_ne!(
            derive_verified_transcript_key_with_case_fold(&flat_a, None, true),
            derive_verified_transcript_key_with_case_fold(&flat_b, None, true)
        );
    }

    #[test]
    fn opencode_session_message_and_part_collapse_and_invalid_embedded_sid_fails_closed() {
        let sess_flat = PathBuf::from("/Users/dev/.local/share/opencode/storage/session/ses_42.json");
        let sess_proj =
            PathBuf::from("/Users/dev/.local/share/opencode/storage/session/proj_9/ses_42.json");
        let msg = PathBuf::from("/Users/dev/.local/share/opencode/storage/message/ses_42/msg_1.json");
        let part = PathBuf::from("/Users/dev/.local/share/opencode/storage/part/msg_1/prt_7.json");

        let k_flat = derive_verified_transcript_key_with_case_fold(&sess_flat, None, true).unwrap();
        let k_proj = derive_verified_transcript_key_with_case_fold(&sess_proj, None, true).unwrap();
        let k_msg = derive_verified_transcript_key_with_case_fold(&msg, None, true).unwrap();
        let k_part =
            derive_verified_transcript_key_with_case_fold(&part, Some("ses_42"), true).unwrap();

        assert_eq!(k_flat, k_proj);
        assert_eq!(k_flat, k_msg);
        assert_eq!(k_flat, k_part);

        // `storage/part/**` lacking embedded `sessionID` fails closed to `None`.
        assert_eq!(
            derive_verified_transcript_key_with_case_fold(&part, None, true),
            None
        );
        // Any explicit sentinel/invalid embedded `sessionID` MUST fail closed even on `session`/`message` paths.
        assert_eq!(
            derive_verified_transcript_key_with_case_fold(&part, Some("default-session"), true),
            None
        );
        assert_eq!(
            derive_verified_transcript_key_with_case_fold(&sess_flat, Some("default-session"), true),
            None
        );
        assert_eq!(
            derive_verified_transcript_key_with_case_fold(&msg, Some("default-session"), true),
            None
        );
        // Mismatched embedded `sessionID` vs path `<session_id>` fails closed.
        assert_eq!(
            derive_verified_transcript_key_with_case_fold(&msg, Some("ses_other"), true),
            None
        );
    }

    #[test]
    fn origin_precedence_ssot_sentinels_and_platform_path_equality() {
        let verified = IngestOrigin::VerifiedTranscript {
            transcript_key: "vt:0123456789abcdef01234567".to_string(),
        };
        assert_eq!(
            verified.resolve_effective_shadow_session("cli-ingest-session"),
            ("vt:0123456789abcdef01234567".to_string(), true)
        );
        assert_eq!(
            IngestOrigin::CliText.resolve_effective_shadow_session("real-looking-uuid-1234"),
            (UNVERIFIED_CLI_TEXT_SESSION_ID.to_string(), false)
        );
        assert_eq!(
            IngestOrigin::Eval.resolve_effective_shadow_session("eval-sess-1"),
            ("eval-sess-1".to_string(), true)
        );
        for sentinel in [
            "",
            "unverified:cli-text",
            "default-session",
            "cli-ingest-text",
            "cli-ingest-session",
            "gemini-session",
            "agy-default-session",
            "custom-default-session",
            "default",
            "none",
            "null",
            "undefined",
            "unknown",
            "bad/slash",
            "bad*glob",
            ".",
            "..",
            "conv-1\n",
            "\tconv-1",
            "conv-1\r",
            "conv-1\u{0085}",
        ] {
            assert!(
                is_unverified_shadow_session_id(sentinel),
                "sentinel `{sentinel}` must classify as unverified"
            );
            assert_eq!(
                IngestOrigin::Eval.resolve_effective_shadow_session(sentinel),
                (UNVERIFIED_CLI_TEXT_SESSION_ID.to_string(), false)
            );
        }

        assert!(platform_canonical_paths_equal_with_case_fold(
            "/private/var/tmp/Transcript-Café.jsonl",
            "/var/tmp/transcript-cafe\u{0301}.jsonl",
            true
        ));
        assert!(!platform_canonical_paths_equal_with_case_fold(
            "/var/tmp/Transcript.jsonl",
            "/var/tmp/transcript.jsonl",
            false
        ));
    }

    #[test]
    fn antigravity_surface_guard_is_zero_io_and_ignores_home_dir_prefix() {
        let home = PathBuf::from("/Users/dev");
        for surf in ["antigravity", "Antigravity-CLI", "antigravity-ide", "ANTIGRAVITY-ACP"] {
            let p = home.join(format!(".gemini/{surf}/brain/c1/.system_generated/logs/t.jsonl"));
            assert!(is_antigravity_transcript_surface_path(&p, &home));
        }
        let legacy = home.join(".gemini/tmp/proj/chats/session-1.json");
        assert!(!is_antigravity_transcript_surface_path(&legacy, &home));

        // Even if `home_dir` itself sits under a directory named `.gemini/antigravity`,
        // relative prefix stripping must not false-positive on a non-Antigravity transcript.
        let nested_home = PathBuf::from("/tmp/.gemini/antigravity/sandbox-home");
        let nested_legacy = nested_home.join(".gemini/tmp/proj/chats/session-1.json");
        assert!(!is_antigravity_transcript_surface_path(
            &nested_legacy,
            &nested_home
        ));

        // Control characters in trailing segments MUST still classify as Antigravity (fail closed).
        let ctrl_log = home.join(".gemini/antigravity/brain/conv-victim/.system_generated/logs/t\x07.jsonl");
        let tab_sess = home.join(".gemini/antigravity/sessions/s\t.json");
        let curdir_log = home.join(".gemini/./antigravity/sessions/s.json");
        assert!(is_antigravity_transcript_surface_path(&ctrl_log, &home));
        assert!(is_antigravity_transcript_surface_path(&tab_sess, &home));
        assert!(is_antigravity_transcript_surface_path(&curdir_log, &home));

        #[cfg(unix)]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;
            let non_utf8 = Path::new(OsStr::from_bytes(
                b"/Users/dev/.gemini/antigravity/brain/conv-\xff/.system_generated/logs/t.jsonl",
            ));
            assert!(is_antigravity_transcript_surface_path(non_utf8, &home));
        }
    }

    #[test]
    fn harness_anchored_key_blocks_nested_cross_harness_spoofing_and_supports_gemini_named_home() {
        let home = PathBuf::from("/Users/dev");

        // 1. OpenCode `storage/part/**` containing nested Cursor, Antigravity, or inner OpenCode
        // `storage/session` markers MUST fail closed to `None` when embedded `sessionID` is absent.
        let part_with_cursor = home.join(
            ".local/share/opencode/storage/part/msg_1/.cursor/projects/x/agent-transcripts/flat.json",
        );
        let part_with_agy = home.join(
            ".local/share/opencode/storage/part/msg_1/.gemini/antigravity/brain/conv-fake/.system_generated/logs/x.jsonl",
        );
        let part_with_inner_session = home.join(
            ".local/share/opencode/storage/part/msg_1/.local/share/opencode/storage/session/fake.json",
        );
        for p in [&part_with_cursor, &part_with_agy, &part_with_inner_session] {
            assert_eq!(
                derive_verified_transcript_key_for_harness_with_case_fold(
                    VerifiedTranscriptHarness::OpenCode,
                    &home,
                    p,
                    None,
                    true,
                    true,
                ),
                None,
                "harness-anchored OpenCode part path must fail closed: {}",
                p.display()
            );
            assert_eq!(
                derive_verified_transcript_key_with_case_fold(p, None, true),
                None,
                "path-only outermost OpenCode part path must fail closed: {}",
                p.display()
            );
        }

        // OpenCode `storage/message/ses_1/...` with conflicting embedded `sessionID: ses_2` and a
        // nested `.gemini/antigravity/...` suffix MUST still fail closed on `ses_1 != ses_2`.
        let msg_with_agy = home.join(
            ".local/share/opencode/storage/message/ses_1/.gemini/antigravity/brain/conv-fake/.system_generated/logs/x.jsonl",
        );
        assert_eq!(
            derive_verified_transcript_key_for_harness_with_case_fold(
                VerifiedTranscriptHarness::OpenCode,
                &home,
                &msg_with_agy,
                Some("ses_2"),
                true,
                true,
            ),
            None
        );

        // 2. Cursor nested session with inner `.cursor/...` or `.gemini/...` segments MUST still
        // collapse to the outer `<session_dir>` (`sess-1`).
        let cursor_base =
            home.join(".cursor/projects/slug/agent-transcripts/sess-1/sess-1.jsonl");
        let cursor_nested_cursor = home.join(
            ".cursor/projects/slug/agent-transcripts/sess-1/.cursor/projects/x/agent-transcripts/f.jsonl",
        );
        let cursor_nested_agy = home.join(
            ".cursor/projects/slug/agent-transcripts/sess-1/.gemini/antigravity/brain/x/.system_generated/logs/f.jsonl",
        );
        let k_base = derive_verified_transcript_key_for_harness_with_case_fold(
            VerifiedTranscriptHarness::Cursor,
            &home,
            &cursor_base,
            None,
            true,
            true,
        )
        .unwrap();
        assert_eq!(
            derive_verified_transcript_key_for_harness_with_case_fold(
                VerifiedTranscriptHarness::Cursor,
                &home,
                &cursor_nested_cursor,
                None,
                true,
                true,
            ),
            Some(k_base.clone())
        );
        assert_eq!(
            derive_verified_transcript_key_for_harness_with_case_fold(
                VerifiedTranscriptHarness::Cursor,
                &home,
                &cursor_nested_agy,
                None,
                true,
                true,
            ),
            Some(k_base)
        );

        // 3. A benign `$HOME` residing under a parent `.gemini` directory MUST NOT falsely degrade
        // valid Claude, Cursor, OpenCode, or Pi verified transcripts.
        let gemini_home = PathBuf::from("/tmp/.gemini/antigravity/sandbox-home");
        let claude_p = gemini_home.join(".claude/projects/slug/sess.jsonl");
        let cursor_p = gemini_home.join(".cursor/projects/slug/agent-transcripts/flat.jsonl");
        let opencode_p = gemini_home.join(".local/share/opencode/storage/session/ses_7.json");
        let pi_p = gemini_home.join(".pi/agent/sessions/slug/s1.jsonl");
        for (harness, path) in [
            (VerifiedTranscriptHarness::Claude, &claude_p),
            (VerifiedTranscriptHarness::Cursor, &cursor_p),
            (VerifiedTranscriptHarness::OpenCode, &opencode_p),
            (VerifiedTranscriptHarness::Pi, &pi_p),
        ] {
            let k = derive_verified_transcript_key_for_harness_with_case_fold(
                harness,
                &gemini_home,
                path,
                None,
                true,
                true,
            );
            assert!(
                k.as_deref().is_some_and(|v| v.starts_with("vt:")),
                "harness {harness:?} under `.gemini`-named HOME must derive a verified key"
            );
        }

        // 4. Two-segment `/private/tmp` and `/private/var` roots MUST normalize symmetrically
        // across `canonical_home`, child paths, `platform_canonical_paths_equal`, and surface guard.
        assert!(platform_canonical_paths_equal_with_case_fold(
            "/private/tmp",
            "/tmp",
            true
        ));
        assert!(platform_canonical_paths_equal_with_case_fold(
            "/private/var",
            "/var",
            true
        ));
        let priv_tmp_home = PathBuf::from("/private/tmp");
        let priv_tmp_claude = priv_tmp_home.join(".claude/projects/-tmp-repo/s1.jsonl");
        let k_priv = derive_verified_transcript_key_for_harness_with_case_fold(
            VerifiedTranscriptHarness::Claude,
            &priv_tmp_home,
            &priv_tmp_claude,
            None,
            true,
            true,
        );
        let k_plain = derive_verified_transcript_key_for_harness_with_case_fold(
            VerifiedTranscriptHarness::Claude,
            Path::new("/tmp"),
            Path::new("/tmp/.claude/projects/-tmp-repo/s1.jsonl"),
            None,
            true,
            true,
        );
        assert!(k_priv.is_some());
        assert_eq!(k_priv, k_plain);
        assert!(!is_antigravity_transcript_surface_path(
            Path::new("/private/tmp/.gemini/tmp/proj/chats/s.json"),
            &priv_tmp_home
        ));

        // 5. Home-prefix comparison MUST NOT trim whitespace (sibling `/Users/dev ` != `/Users/dev`),
        // and untrimmed path-derived session/conversation IDs MUST fail closed to prevent key-splitting.
        assert_eq!(
            derive_verified_transcript_key_for_harness_with_case_fold(
                VerifiedTranscriptHarness::Claude,
                &home,
                Path::new("/Users/dev /.claude/projects/slug/s1.jsonl"),
                None,
                true,
                true,
            ),
            None
        );
        assert_eq!(
            derive_verified_transcript_key_for_harness_with_case_fold(
                VerifiedTranscriptHarness::OpenCode,
                &home,
                &home.join(".local/share/opencode/storage/session/ ses_42 .json"),
                Some("ses_42"),
                true,
                true,
            ),
            None
        );
        assert_eq!(
            derive_verified_transcript_key_for_harness_with_case_fold(
                VerifiedTranscriptHarness::OpenCode,
                &home,
                &home.join(".local/share/opencode/storage/message/ ses_42 /msg_1.json"),
                Some("ses_42"),
                true,
                true,
            ),
            None
        );
        assert_eq!(
            derive_verified_transcript_key_for_harness_with_case_fold(
                VerifiedTranscriptHarness::Antigravity,
                &home,
                &home.join(
                    ".gemini/antigravity/brain/ conv-1 /.system_generated/logs/transcript.jsonl"
                ),
                None,
                true,
                true,
            ),
            None
        );

        // 6. `platform_canonical_paths_equal` MUST NOT trim trailing control chars or spaces.
        assert!(!platform_canonical_paths_equal_with_case_fold(
            "/tmp/a.jsonl\n",
            "/tmp/a.jsonl",
            true
        ));
        assert!(!platform_canonical_paths_equal_with_case_fold(
            "/tmp/a.jsonl ",
            "/tmp/a.jsonl",
            true
        ));

        // 7. On Unix, literal backslashes in filenames MUST NOT be split into fake path segments
        // (blocking OpenCode `storage/session\forged.json`, backslash-containing session IDs,
        // Cursor flat-vs-nested collisions, and watermark equality confusion).
        #[cfg(not(windows))]
        {
            assert_eq!(
                derive_verified_transcript_key_for_harness_with_case_fold(
                    VerifiedTranscriptHarness::OpenCode,
                    &home,
                    &home.join(".local/share/opencode/storage/session\\forged-1.json"),
                    None,
                    true,
                    true,
                ),
                None
            );
            assert_eq!(
                derive_verified_transcript_key_for_harness_with_case_fold(
                    VerifiedTranscriptHarness::OpenCode,
                    &home,
                    &home.join(".local/share/opencode/storage/session/x\\ses_1.json"),
                    None,
                    true,
                    true,
                ),
                None
            );
            assert_eq!(
                derive_verified_transcript_key_for_harness_with_case_fold(
                    VerifiedTranscriptHarness::OpenCode,
                    &home,
                    &home.join(".local/share/opencode/storage/message/ses_1\\x/msg.json"),
                    None,
                    true,
                    true,
                ),
                None
            );
            let flat_bs =
                home.join(".cursor/projects/slug/agent-transcripts/sess-1\\a.jsonl");
            let k_flat_bs = derive_verified_transcript_key_for_harness_with_case_fold(
                VerifiedTranscriptHarness::Cursor,
                &home,
                &flat_bs,
                None,
                true,
                true,
            )
            .unwrap();
            assert_ne!(
                k_flat_bs,
                derive_verified_transcript_key_for_harness_with_case_fold(
                    VerifiedTranscriptHarness::Cursor,
                    &home,
                    &cursor_base,
                    None,
                    true,
                    true,
                )
                .unwrap()
            );
            assert!(!platform_canonical_paths_equal_with_case_fold(
                "/tmp/a/b.jsonl",
                "/tmp/a\\b.jsonl",
                true
            ));
        }
    }
}
