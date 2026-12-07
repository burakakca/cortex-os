//! `.cortex-pack` Domain Cartridge Loader, Deterministic Tag Router (`<= 2` Active Packs),
//! and `3-Hop` Chess Critic + Post-Filter (`AC-04.1`, Mimari Plan §6.1–§6.2 & §8).
//!
//! Guarantees:
//! 1. **Bounded Token & Context Budget:** At most [`MAX_ACTIVE_PACKS`] (`2`) `.cortex-pack`
//!    cartridges are activated per evaluation across changed paths, `cortex_code.sqlite` 1-hop
//!    SCIP symbol/file neighbors, and `_genesis/constitution.yaml` `guardian_watch` / `:Axiom` tags.
//! 2. **Strict `3-Hop` Post-Filter (`MIN_CRITIC_CONFIDENCE = 0.75`):** Unconditionally drops any
//!    candidate finding with empty/whitespace `hop_1_trigger`, `hop_2_propagation`,
//!    `hop_3_blast_radius`, `falsifiable_if`, non-finite confidence, or `confidence < 0.75`,
//!    guaranteeing `0` rejected candidates enter output or rule synthesis.

use crate::db::SqlitePool;
use crate::exocortex::Constitution;
use crate::ipc_auth::{constant_time_eq, validate_scip_relative_path};
use crate::scip_ingest::{
    SCIP_EXTERNAL_FILE_SENTINEL, ScipNeighborHit, query_one_hop_neighbors_for_files_scoped,
};
use crate::yaml_lite::{from_yaml_str, yaml_quote_string};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Hard ceiling (`<= 2`) on active `.cortex-pack` cartridges per critic / steelman invocation (`AC-04.1`).
pub const MAX_ACTIVE_PACKS: usize = 2;

/// Cap per-pack changed-file glob score contribution (`2` files × `40`) so multi-file PRs
/// cannot score-flood out `STRICT` Security/Compliance cartridges (`ADR-0003`).
pub const MAX_FILE_GLOB_SCORE_PER_PACK: u32 = 80;

/// Cap per-pack changed-file path-tag score contribution (`2` files × `18`) (`ADR-0003`).
pub const MAX_FILE_TAG_SCORE_PER_PACK: u32 = 36;

/// Minimum confidence threshold (`0.75`) required for a `3-Hop` critic candidate to survive post-filtering.
pub const MIN_CRITIC_CONFIDENCE: f64 = 0.75;

/// Upper bound (`512 KiB`) when reading a `.pack` cartridge file from `.cortex-pack/`.
pub const MAX_PACK_FILE_BYTES: usize = 512 * 1024;

/// Maximum total SCIP neighbor nodes explored across bounded 3-hop BFS (`M14`).
pub const MAX_CRITIC_SCIP_BFS_NODES: usize = 64;

/// Maximum hop depth for bounded Chess Critic SCIP BFS (`1..=3`, `M14`).
pub const MAX_CRITIC_SCIP_BFS_HOPS: u8 = 3;

/// Default SCIP enrichment deadline (`150 ms`) for live steelman responses (`DF-02a`).
pub const DEFAULT_STEELMAN_SCIP_DEADLINE: Duration = Duration::from_millis(150);

#[derive(Debug)]
pub enum CriticPackError {
    Io(io::Error),
    Parse { source_hint: String, reason: String },
    DigestMismatch {
        pack_id: String,
        expected: String,
        actual: String,
    },
    InvalidSchema(String),
}

impl std::fmt::Display for CriticPackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, ".cortex-pack I/O error: {e}"),
            Self::Parse {
                source_hint,
                reason,
            } => write!(f, "failed to parse `{source_hint}`: {reason}"),
            Self::DigestMismatch {
                pack_id,
                expected,
                actual,
            } => write!(
                f,
                "BLAKE3 digest mismatch on pack `{pack_id}`: expected {expected}, computed {actual}"
            ),
            Self::InvalidSchema(msg) => write!(f, "invalid .cortex-pack schema: {msg}"),
        }
    }
}

impl std::error::Error for CriticPackError {}

impl From<io::Error> for CriticPackError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

fn default_pack_schema_version() -> String {
    "3.3.0".to_string()
}

fn default_severity() -> String {
    "high".to_string()
}

fn default_candidate_pack_id() -> String {
    "custom".to_string()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PackRule {
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default = "default_severity")]
    pub severity: String,
    #[serde(default)]
    pub match_path_globs: Vec<String>,
    #[serde(default)]
    pub match_keywords: Vec<String>,
    #[serde(default)]
    pub match_symbols: Vec<String>,
    pub hop_1_trigger: String,
    pub hop_2_propagation: String,
    pub hop_3_blast_radius: String,
    pub falsifiable_if: String,
    pub confidence: f64,
    #[serde(default)]
    pub axiom_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CortexPack {
    #[serde(default = "default_pack_schema_version")]
    pub schema_version: String,
    pub pack_id: String,
    #[serde(default = "default_pack_schema_version")]
    pub version: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub priority: u32,
    #[serde(default)]
    pub domain_tags: Vec<String>,
    #[serde(default)]
    pub guardian_domains: Vec<String>,
    #[serde(default)]
    pub path_globs: Vec<String>,
    #[serde(default)]
    pub symbol_keywords: Vec<String>,
    #[serde(default)]
    pub axiom_refs: Vec<String>,
    #[serde(default)]
    pub blind_spots: Vec<String>,
    #[serde(default)]
    pub hop_templates: Vec<PackRule>,
    #[serde(default)]
    pub critic_rules: Vec<PackRule>,
    #[serde(default, alias = "content_digest")]
    pub blake3: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutedPackSelection {
    pub pack_id: String,
    pub title: String,
    pub priority: u32,
    pub score: u32,
    pub matched_reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CriticFinding {
    #[serde(default)]
    pub rule_id: Option<String>,
    #[serde(default = "default_candidate_pack_id")]
    pub pack_id: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    pub hop_1_trigger: String,
    pub hop_2_propagation: String,
    pub hop_3_blast_radius: String,
    pub falsifiable_if: String,
    pub confidence: f64,
    #[serde(default)]
    pub target_files: Vec<String>,
    #[serde(default)]
    pub axiom_refs: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CriticDropReason {
    EmptyHop1Trigger,
    EmptyHop2Propagation,
    EmptyHop3BlastRadius,
    EmptyFalsifiableIf,
    NonFiniteConfidence,
    ConfidenceBelowThreshold,
}

impl CriticDropReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmptyHop1Trigger => "EMPTY_HOP_1_TRIGGER",
            Self::EmptyHop2Propagation => "EMPTY_HOP_2_PROPAGATION",
            Self::EmptyHop3BlastRadius => "EMPTY_HOP_3_BLAST_RADIUS",
            Self::EmptyFalsifiableIf => "EMPTY_FALSIFIABLE_IF",
            Self::NonFiniteConfidence => "NON_FINITE_CONFIDENCE",
            Self::ConfidenceBelowThreshold => "CONFIDENCE_BELOW_0_75",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DroppedCriticCandidate {
    pub pack_id: String,
    pub rule_id: Option<String>,
    pub confidence: Option<f64>,
    pub reason: CriticDropReason,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CriticFilterOutcome {
    pub accepted: Vec<CriticFinding>,
    pub dropped: Vec<DroppedCriticCandidate>,
    pub dropped_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SynthesizedCriticRuleDraft {
    pub rule_id: String,
    pub pack_id: String,
    pub draft_yaml: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackRoutingOutcome {
    pub selected: Vec<RoutedPackSelection>,
    #[serde(default)]
    pub dropped: Vec<RoutedPackSelection>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipThreeHopSummary {
    pub hop_1: Vec<ScipNeighborHit>,
    pub hop_2: Vec<ScipNeighborHit>,
    pub hop_3: Vec<ScipNeighborHit>,
}

impl ScipThreeHopSummary {
    pub fn all_hits(&self) -> Vec<ScipNeighborHit> {
        let mut all =
            Vec::with_capacity(self.hop_1.len() + self.hop_2.len() + self.hop_3.len());
        all.extend(self.hop_1.iter().cloned());
        all.extend(self.hop_2.iter().cloned());
        all.extend(self.hop_3.iter().cloned());
        all
    }

    pub fn total_len(&self) -> usize {
        self.hop_1.len() + self.hop_2.len() + self.hop_3.len()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CriticEvaluationReport {
    pub selected_packs: Vec<RoutedPackSelection>,
    #[serde(default)]
    pub dropped_packs: Vec<RoutedPackSelection>,
    pub one_hop_neighbors: Vec<ScipNeighborHit>,
    #[serde(default)]
    pub three_hop_neighbors: ScipThreeHopSummary,
    pub accepted_findings: Vec<CriticFinding>,
    pub dropped_candidates: Vec<DroppedCriticCandidate>,
    pub dropped_count: usize,
    pub synthesized_rule_drafts: Vec<SynthesizedCriticRuleDraft>,
}

// ============================================================================
// Canonical BLAKE3 Digest Verification & `.cortex-pack/*.pack` Loader
// ============================================================================

use crate::util::write_canonical_json_bytes;

/// Compute canonical `blake3` hex digest over a `.pack` JSON/YAML [`Value`], stripping top-level
/// `"blake3"` / `"content_digest"` and serializing keys in deterministic `BTreeMap` ASCII order.
pub fn compute_pack_blake3_digest(val: &Value) -> Result<String, CriticPackError> {
    let obj = val
        .as_object()
        .ok_or_else(|| CriticPackError::InvalidSchema("pack root must be an object".to_string()))?;
    let mut cleaned: Map<String, Value> = obj.clone();
    cleaned.remove("blake3");
    cleaned.remove("content_digest");
    let canonical_val = Value::Object(cleaned);
    let mut bytes = Vec::with_capacity(4096);
    write_canonical_json_bytes(&canonical_val, &mut bytes);
    Ok(blake3::hash(&bytes).to_hex().to_string())
}

/// Parse and verify a `.pack` cartridge from UTF-8 JSON or YAML-1.2 text.
/// When `verify_digest` is `true`, requires a non-empty `blake3` digest matching
/// [`compute_pack_blake3_digest`] in constant time (rejecting both tampered and stripped/unsigned packs).
pub fn parse_pack_str(
    raw: &str,
    source_hint: &str,
    verify_digest: bool,
) -> Result<CortexPack, CriticPackError> {
    if raw.len() > MAX_PACK_FILE_BYTES {
        return Err(CriticPackError::InvalidSchema(format!(
            "pack `{source_hint}` exceeds {} bytes limit",
            MAX_PACK_FILE_BYTES
        )));
    }

    let trimmed = raw.trim_start();
    let val: Value = if trimmed.starts_with('{') {
        serde_json::from_str(raw).map_err(|e| CriticPackError::Parse {
            source_hint: source_hint.to_string(),
            reason: e.to_string(),
        })?
    } else {
        from_yaml_str(raw).map_err(|reason| CriticPackError::Parse {
            source_hint: source_hint.to_string(),
            reason,
        })?
    };

    let pack: CortexPack = serde_json::from_value(val.clone()).map_err(|e| CriticPackError::Parse {
        source_hint: source_hint.to_string(),
        reason: e.to_string(),
    })?;

    if pack.pack_id.trim().is_empty() {
        return Err(CriticPackError::InvalidSchema(format!(
            "pack `{source_hint}` has empty `pack_id`"
        )));
    }

    if verify_digest {
        let actual = compute_pack_blake3_digest(&val)?;
        let Some(expected_raw) = pack.blake3.as_deref().map(str::trim).filter(|s| !s.is_empty())
        else {
            return Err(CriticPackError::DigestMismatch {
                pack_id: pack.pack_id.clone(),
                expected: "<missing blake3>".to_string(),
                actual,
            });
        };
        let expected = expected_raw.to_ascii_lowercase();
        if !constant_time_eq(expected.as_bytes(), actual.as_bytes()) {
            return Err(CriticPackError::DigestMismatch {
                pack_id: pack.pack_id.clone(),
                expected,
                actual,
            });
        }
    }

    Ok(pack)
}

/// Read and verify a single `.pack` file using `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`.
pub fn load_pack_from_file_nofollow(path: &Path) -> Result<CortexPack, CriticPackError> {
    crate::rule_packs::verify_no_symlink_chain(path)
        .map_err(|msg| CriticPackError::Io(io::Error::new(io::ErrorKind::PermissionDenied, msg)))?;
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(CriticPackError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("refusing non-regular pack file: {}", path.display()),
        )));
    }
    if meta.len() > MAX_PACK_FILE_BYTES as u64 {
        return Err(CriticPackError::InvalidSchema(format!(
            "pack `{}` exceeds {} bytes limit",
            path.display(),
            MAX_PACK_FILE_BYTES
        )));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize + 1);
    (&mut file)
        .take((MAX_PACK_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_PACK_FILE_BYTES {
        return Err(CriticPackError::InvalidSchema(format!(
            "pack `{}` read exceeded {} bytes limit",
            path.display(),
            MAX_PACK_FILE_BYTES
        )));
    }
    let raw = std::str::from_utf8(&buf).map_err(|_| CriticPackError::Parse {
        source_hint: path.display().to_string(),
        reason: "non-UTF8 pack file".to_string(),
    })?;
    parse_pack_str(raw, &path.display().to_string(), true)
}

/// Load all `.pack` cartridges inside `packs_dir` (e.g. `<workspace>/.cortex-pack`) in deterministic
/// filename order, failing closed on any symlinked directory or entry (`L5`) and returning an empty
/// vector if `packs_dir` is absent.
pub fn load_packs_from_dir_nofollow(packs_dir: &Path) -> Result<Vec<CortexPack>, CriticPackError> {
    crate::rule_packs::verify_no_symlink_chain(packs_dir)
        .map_err(|msg| CriticPackError::Io(io::Error::new(io::ErrorKind::PermissionDenied, msg)))?;
    match fs::symlink_metadata(packs_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(CriticPackError::Io(e)),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CriticPackError::Io(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "POLICY_TAMPER_DETECTED: refusing symlinked .cortex-pack directory",
                )));
            }
            if !meta.is_dir() {
                return Ok(Vec::new());
            }
        }
    }

    let mut paths: Vec<PathBuf> = Vec::new();
    for entry_res in fs::read_dir(packs_dir)? {
        let entry = entry_res?;
        let p = entry.path();
        let meta = fs::symlink_metadata(&p)?;
        if meta.file_type().is_symlink() {
            return Err(CriticPackError::Io(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "POLICY_TAMPER_DETECTED: refusing symlinked entry inside `.cortex-pack`: {}",
                    p.display()
                ),
            )));
        }
        if !meta.file_type().is_file() {
            continue;
        }
        let is_pack = p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("pack"));
        if is_pack {
            paths.push(p);
        }
    }
    paths.sort();

    let mut packs = Vec::with_capacity(paths.len());
    for p in paths {
        packs.push(load_pack_from_file_nofollow(&p)?);
    }
    Ok(packs)
}

// ============================================================================
// Deterministic Glob Matcher & `<= 2` Pack Tag Router (`AC-04.1`)
// ============================================================================

fn segment_wildcard_match_ascii(pattern: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None::<usize>, 0usize);

    while ti < text.len() {
        if pi < pattern.len()
            && (pattern[pi] == b'?' || pattern[pi].eq_ignore_ascii_case(&text[ti]))
        {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
}

fn segment_wildcard_match(pattern_str: &str, text_str: &str) -> bool {
    if pattern_str.is_ascii() && text_str.is_ascii() {
        return segment_wildcard_match_ascii(pattern_str.as_bytes(), text_str.as_bytes());
    }
    let pattern: Vec<char> = pattern_str.chars().collect();
    let text: Vec<char> = text_str.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None::<usize>, 0usize);

    while ti < text.len() {
        if pi < pattern.len()
            && (pattern[pi] == '?'
                || pattern[pi].eq_ignore_ascii_case(&text[ti])
                || pattern[pi].to_lowercase().eq(text[ti].to_lowercase()))
        {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == '*' {
        pi += 1;
    }
    pi == pattern.len()
}

fn match_segments(raw_pat_segs: &[&str], path_segs: &[&str]) -> bool {
    // Collapse consecutive `**` wildcards and evaluate with O(|P| * |S|) iterative DP
    // so adversarial patterns like `"a/**/**/**/**/**/b"` never trigger exponential backtracking.
    let mut pat_segs: Vec<&str> = Vec::with_capacity(raw_pat_segs.len());
    for &seg in raw_pat_segs {
        if seg == "**" && pat_segs.last() == Some(&"**") {
            continue;
        }
        pat_segs.push(seg);
    }

    let m = path_segs.len();
    let mut dp = vec![false; m + 1];
    let mut next = vec![false; m + 1];
    dp[0] = true;

    for pat in pat_segs {
        if pat == "**" {
            next[0] = dp[0];
            for j in 1..=m {
                next[j] = dp[j] || next[j - 1];
            }
        } else {
            next[0] = false;
            for j in 1..=m {
                next[j] = dp[j - 1] && segment_wildcard_match(pat, path_segs[j - 1]);
            }
        }
        std::mem::swap(&mut dp, &mut next);
    }

    dp[m]
}

/// Deterministic slash-normalized path glob matcher supporting `**`, `*`, and `?`.
pub fn glob_matches_path(glob_pattern: &str, raw_path: &str) -> bool {
    let norm_pat = glob_pattern.trim().trim_start_matches("./").trim_matches('/');
    let norm_path = raw_path.trim().trim_start_matches("./").trim_matches('/');
    if norm_pat.is_empty() || norm_path.is_empty() {
        return false;
    }
    let pat_segs: Vec<&str> = norm_pat.split('/').filter(|s| !s.is_empty()).collect();
    let path_segs: Vec<&str> = norm_path.split('/').filter(|s| !s.is_empty()).collect();
    match_segments(&pat_segs, &path_segs)
}

fn normalize_tag_token(s: &str) -> String {
    s.trim().to_ascii_lowercase()
}

fn is_finops_saas_billing_pack(pack: &CortexPack, pack_tags_lower: &[String]) -> bool {
    pack.pack_id.to_ascii_lowercase().contains("finops")
        || pack_tags_lower
            .iter()
            .any(|t| matches!(t.as_str(), "finops" | "saas-cost" | "billing" | "token-economics"))
}

fn is_local_offline_ml_or_manifest_path(path: &str) -> bool {
    let norm = path.trim().trim_start_matches("./").to_ascii_lowercase();
    let file_name = norm.rsplit('/').next().unwrap_or(norm.as_str());
    if matches!(
        file_name,
        "cargo.toml"
            | "cargo.lock"
            | "build.rs"
            | "package.json"
            | "pnpm-lock.yaml"
            | "pyproject.toml"
            | "go.mod"
            | "go.sum"
            | "cmakelists.txt"
    ) {
        return true;
    }
    norm.split(['/', '_', '-', '.']).any(|seg| {
        matches!(
            seg,
            "tensor"
                | "tensors"
                | "embedder"
                | "tokenizer"
                | "quant"
                | "quantize"
                | "quantization"
                | "ivf"
                | "hnsw"
                | "faiss"
                | "onnx"
                | "candle"
                | "tract"
                | "gguf"
                | "safetensors"
                | "rcu"
        )
    })
}

fn is_ambiguous_local_ml_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "embed"
            | "embeddings"
            | "embedding"
            | "model"
            | "models"
            | "token"
            | "tokens"
            | "inference"
    )
}

fn has_explicit_saas_finops_signal(
    hint_lower: &str,
    one_hop_neighbors: &[ScipNeighborHit],
) -> bool {
    const EXPLICIT_TOKENS: &[&str] = &[
        "billing",
        "invoice",
        "charge",
        "charges",
        "stripe",
        "metering",
        "meter",
        "saas",
        "saas-cost",
        "cloud_llm",
        "egress_mode",
        "cloud-egress",
        "max_tokens",
        "token_budget",
        "chat_completion",
        "openai",
        "anthropic",
        "finops",
        "quota",
        "rate_limit",
        "rate-limit",
        "payment",
        "payments",
        "webhook",
        "spend",
        "cost",
        "api_key",
    ];
    const EXPLICIT_PHRASES: &[&str] = &[
        "cloud egress",
        "llm api",
        "paid api",
        "token economics",
        "gemini api",
        "double charge",
        "runaway cost",
    ];
    if EXPLICIT_PHRASES.iter().any(|p| hint_lower.contains(p)) {
        return true;
    }
    if hint_lower
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
        .any(|tok| EXPLICIT_TOKENS.contains(&tok))
    {
        return true;
    }
    one_hop_neighbors.iter().any(|nb| {
        let hay = format!(
            "{} {} {}",
            nb.neighbor_file.to_ascii_lowercase(),
            nb.neighbor_symbol.to_ascii_lowercase(),
            nb.neighbor_display_name.to_ascii_lowercase()
        );
        [
            "billing",
            "payment",
            "charge",
            "invoice",
            "egress_mode",
            "cloud_llm",
            "token_budget",
            "max_tokens",
            "quota",
            "metering",
        ]
        .iter()
        .any(|k| hay.contains(k))
    })
}

/// Match a lowercased domain tag or symbol keyword against `raw`/`lower` (`DF-314-40`).
/// Short tokens (`len <= 4`) require ASCII non-alphanumeric or camelCase boundaries on `raw`
/// so `"catalog"`/`"rapid"`/`"monkey"`/`"walk"` do not false-match `"log"`/`"api"`/`"key"`/`"wal"`;
/// longer tokens (`len >= 5`) preserve `.contains()` so `"embed"` still matches `"embeddings"`.
fn keyword_matches_haystack(raw: &str, lower: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return false;
    }
    if needle_lower.len() >= 5 {
        return lower.contains(needle_lower);
    }
    if raw.len() != lower.len() {
        return false;
    }
    let raw_bytes = raw.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = lower[offset..].find(needle_lower) {
        let start = offset + rel;
        let end = start + needle_lower.len();
        if !raw.is_char_boundary(start) || !raw.is_char_boundary(end) {
            offset = start + lower[start..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        let first = raw_bytes[start];
        let last = raw_bytes[end - 1];
        let prev_ch = raw[..start].chars().next_back();
        let next_ch = raw[end..].chars().next();
        let left_ok = prev_ch.is_none_or(|p| {
            !p.is_alphanumeric()
                || ((p.is_ascii_lowercase() || p.is_ascii_digit()) && first.is_ascii_uppercase())
                || (p.is_ascii_uppercase()
                    && first.is_ascii_uppercase()
                    && raw_bytes.get(start + 1).is_some_and(u8::is_ascii_lowercase))
        });
        let right_ok = next_ch.is_none_or(|n| {
            !n.is_alphanumeric()
                || (last.is_ascii_lowercase() && n.is_ascii_uppercase())
                || (last.is_ascii_uppercase()
                    && n.is_ascii_uppercase()
                    && raw_bytes.get(end + 1).is_some_and(u8::is_ascii_lowercase))
        });
        if left_ok && right_ok {
            return true;
        }
        offset = start + lower[start..].chars().next().map_or(1, char::len_utf8);
    }
    false
}

/// Deterministic Tag Router selecting **at most [`MAX_ACTIVE_PACKS`] (`2`)** `.cortex-pack`
/// cartridges while reserving Slot 1 (inside the strict `<= 2` ceiling) for the highest-ranked
/// matched `STRICT` Security/Compliance guardian pack and surfacing any overflow in `dropped` (`ADR-0003`):
/// 1. Changed relative file paths (`path_globs` & domain segments, capped per pack),
/// 2. `cortex_code.sqlite` 1-hop incoming/outgoing neighbor paths & symbol identifiers,
/// 3. `_genesis/constitution.yaml` `guardian_watch` domains & `:Axiom` references,
/// 4. Optional diff/decision summary keywords.
pub fn route_packs_for_context_with_dropped(
    packs: &[CortexPack],
    changed_files: &[String],
    one_hop_neighbors: &[ScipNeighborHit],
    constitution: &Constitution,
    diff_or_summary_hint: Option<&str>,
) -> PackRoutingOutcome {
    if packs.is_empty() {
        return PackRoutingOutcome {
            selected: Vec::new(),
            dropped: Vec::new(),
        };
    }

    let hint_raw = diff_or_summary_hint.unwrap_or("");
    let hint_lower = hint_raw.to_ascii_lowercase();
    let has_explicit_context =
        !changed_files.is_empty() || !one_hop_neighbors.is_empty() || !hint_lower.trim().is_empty();

    // `(total_score, priority, is_strict_guardian, selection)`
    let mut candidates: Vec<(u32, u32, bool, RoutedPackSelection)> = Vec::new();

    for pack in packs {
        let mut file_glob_score: u32 = 0;
        let mut file_tag_score: u32 = 0;
        let mut concrete_score: u32 = 0;
        let mut constitution_score: u32 = 0;
        let mut is_strict_guardian = false;
        let mut reasons: Vec<String> = Vec::new();

        let pack_tags_lower: Vec<String> = pack
            .domain_tags
            .iter()
            .map(|t| normalize_tag_token(t))
            .filter(|t| !t.is_empty())
            .collect();
        let pack_sym_kw_lower: Vec<String> = pack
            .symbol_keywords
            .iter()
            .map(|k| k.to_ascii_lowercase())
            .filter(|k| !k.is_empty())
            .collect();

        // 1. Changed file path globs & path segments (capped per pack against flooding, `ADR-0003`)
        for cf in changed_files {
            if pack.path_globs.iter().any(|g| glob_matches_path(g, cf)) {
                file_glob_score = file_glob_score
                    .saturating_add(40)
                    .min(MAX_FILE_GLOB_SCORE_PER_PACK);
                reasons.push(format!("changed_path_glob:{cf}"));
            } else {
                let cf_lower = cf.to_ascii_lowercase();
                for tag in &pack_tags_lower {
                    if tag.len() >= 3 && cf_lower.split(['/', '_', '-', '.']).any(|seg| seg == tag) {
                        file_tag_score = file_tag_score
                            .saturating_add(18)
                            .min(MAX_FILE_TAG_SCORE_PER_PACK);
                        reasons.push(format!("changed_path_tag:{cf}:{tag}"));
                        break;
                    }
                }
            }
        }
        concrete_score = concrete_score
            .saturating_add(file_glob_score)
            .saturating_add(file_tag_score);

        let finops_pack = is_finops_saas_billing_pack(pack, &pack_tags_lower);
        let local_ml_files_only = !changed_files.is_empty()
            && changed_files
                .iter()
                .all(|cf| is_local_offline_ml_or_manifest_path(cf));
        let local_ml_hint_only = changed_files.is_empty()
            && [
                "tensor",
                "offline",
                "local model",
                "local embed",
                "candle",
                "tract",
                "onnx",
                "gguf",
                "safetensors",
                "tokenizer",
                "quantiz",
                "hnsw",
                "ivf",
            ]
            .iter()
            .any(|sig| hint_lower.contains(sig));
        let suppress_ambiguous_ml_finops = finops_pack
            && file_glob_score == 0
            && (local_ml_files_only || local_ml_hint_only)
            && !has_explicit_saas_finops_signal(&hint_lower, one_hop_neighbors);

        // 2. `cortex_code.sqlite` 1..=3-hop SCIP symbol & neighbor file matches
        for nb in one_hop_neighbors {
            if nb.neighbor_file != "<external>"
                && pack
                    .path_globs
                    .iter()
                    .any(|g| glob_matches_path(g, &nb.neighbor_file))
            {
                concrete_score = concrete_score.saturating_add(25);
                reasons.push(format!("scip_1hop_file:{}", nb.neighbor_file));
            }

            let sym_haystack_raw = format!(
                "{} {} {}",
                nb.neighbor_symbol, nb.neighbor_display_name, nb.changed_symbol
            );
            let sym_haystack_lower = sym_haystack_raw.to_ascii_lowercase();
            for kw in &pack_sym_kw_lower {
                if suppress_ambiguous_ml_finops && is_ambiguous_local_ml_keyword(kw) {
                    continue;
                }
                if keyword_matches_haystack(&sym_haystack_raw, &sym_haystack_lower, kw.as_str()) {
                    concrete_score = concrete_score.saturating_add(20);
                    reasons.push(format!("scip_1hop_symbol:{kw}"));
                    break;
                }
            }
        }

        // 3. Diff or summary hint keywords
        if !hint_lower.is_empty() {
            for tag in &pack_tags_lower {
                if suppress_ambiguous_ml_finops && is_ambiguous_local_ml_keyword(tag) {
                    continue;
                }
                if tag.len() >= 3 && keyword_matches_haystack(hint_raw, &hint_lower, tag.as_str()) {
                    concrete_score = concrete_score.saturating_add(14);
                    reasons.push(format!("context_tag:{tag}"));
                }
            }
            for kw in &pack_sym_kw_lower {
                if suppress_ambiguous_ml_finops && is_ambiguous_local_ml_keyword(kw) {
                    continue;
                }
                if kw.len() >= 3 && keyword_matches_haystack(hint_raw, &hint_lower, kw.as_str()) {
                    concrete_score = concrete_score.saturating_add(16);
                    reasons.push(format!("context_symbol_kw:{kw}"));
                }
            }
        }

        // 4. `_genesis/constitution.yaml` `guardian_watch` & `:Axiom` alignment
        for gw in &constitution.expertise_map.guardian_watch {
            let gw_trimmed = gw.domain.trim();
            let gw_lower = gw_trimmed.to_ascii_lowercase();
            if gw_lower.is_empty() {
                continue;
            }
            let domain_matches = pack.guardian_domains.iter().any(|gd| {
                let gd_trimmed = gd.trim();
                !gd_trimmed.is_empty()
                    && (gd_trimmed.eq_ignore_ascii_case(gw_trimmed)
                        || gw_lower.contains(&gd_trimmed.to_ascii_lowercase()))
            }) || pack_tags_lower
                .iter()
                .any(|t| t.len() >= 4 && keyword_matches_haystack(gw_trimmed, &gw_lower, t.as_str()));
            if domain_matches {
                let boost = if gw.sensitivity.eq_ignore_ascii_case("STRICT") {
                    is_strict_guardian = true;
                    12
                } else if gw.sensitivity.eq_ignore_ascii_case("HIGH") {
                    8
                } else {
                    5
                };
                constitution_score = constitution_score.saturating_add(boost);
                reasons.push(format!("guardian_watch:{}", gw.domain));
            }
        }

        for ax in &constitution.axioms {
            if pack
                .axiom_refs
                .iter()
                .any(|ar| ar.eq_ignore_ascii_case(&ax.id))
            {
                let boost = ((ax.weight.clamp(0.0, 1.0)) * 6.0).round() as u32;
                constitution_score = constitution_score.saturating_add(boost.max(1));
                reasons.push(format!("axiom_ref:{}", ax.id));
            }
        }

        // When explicit changed files / diff / SCIP hits exist, require `concrete_score > 0`
        // so unrelated packs don't activate solely via shared constitutional axioms.
        let total_score = if has_explicit_context {
            if concrete_score == 0 {
                0
            } else {
                concrete_score.saturating_add(constitution_score)
            }
        } else {
            constitution_score
        };

        if total_score > 0 {
            reasons.dedup();
            candidates.push((
                total_score,
                pack.priority,
                is_strict_guardian,
                RoutedPackSelection {
                    pack_id: pack.pack_id.clone(),
                    title: pack.title.clone(),
                    priority: pack.priority,
                    score: total_score,
                    matched_reasons: reasons,
                },
            ));
        }
    }

    // Deterministic order: `(score DESC, priority DESC, pack_id ASC)`, strictly capped at `<= 2`.
    candidates.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.3.pack_id.cmp(&b.3.pack_id))
    });

    if candidates.len() <= MAX_ACTIVE_PACKS {
        return PackRoutingOutcome {
            selected: candidates.into_iter().map(|(_, _, _, sel)| sel).collect(),
            dropped: Vec::new(),
        };
    }

    // Reserve Slot 1 inside `MAX_ACTIVE_PACKS = 2` for the top-ranked matched `STRICT` guardian
    // pack if it would otherwise be evicted by non-strict packs (`ADR-0003`).
    let top_has_strict = candidates
        .iter()
        .take(MAX_ACTIVE_PACKS)
        .any(|(_, _, is_strict, _)| *is_strict);
    let protected_idx = if top_has_strict {
        None
    } else {
        candidates
            .iter()
            .enumerate()
            .skip(MAX_ACTIVE_PACKS)
            .find_map(|(idx, (_, _, is_strict, _))| is_strict.then_some(idx))
    };

    let mut selected = Vec::with_capacity(MAX_ACTIVE_PACKS);
    let mut dropped = Vec::with_capacity(candidates.len().saturating_sub(MAX_ACTIVE_PACKS));
    if let Some(p_idx) = protected_idx {
        let mut protected_sel: Option<RoutedPackSelection> = None;
        let mut others = Vec::with_capacity(candidates.len().saturating_sub(1));
        for (idx, (_, _, _, sel)) in candidates.into_iter().enumerate() {
            if idx == p_idx {
                protected_sel = Some(sel);
            } else {
                others.push(sel);
            }
        }
        if let Some(ps) = protected_sel {
            selected.push(ps);
        }
        for sel in others {
            if selected.len() < MAX_ACTIVE_PACKS {
                selected.push(sel);
            } else {
                dropped.push(sel);
            }
        }
    } else {
        for (idx, (_, _, _, sel)) in candidates.into_iter().enumerate() {
            if idx < MAX_ACTIVE_PACKS {
                selected.push(sel);
            } else {
                dropped.push(sel);
            }
        }
    }

    PackRoutingOutcome { selected, dropped }
}

/// Deterministic Tag Router selecting **at most [`MAX_ACTIVE_PACKS`] (`2`)** `.cortex-pack`
/// cartridges (delegating to [`route_packs_for_context_with_dropped`]).
pub fn route_packs_for_context(
    packs: &[CortexPack],
    changed_files: &[String],
    one_hop_neighbors: &[ScipNeighborHit],
    constitution: &Constitution,
    diff_or_summary_hint: Option<&str>,
) -> Vec<RoutedPackSelection> {
    route_packs_for_context_with_dropped(
        packs,
        changed_files,
        one_hop_neighbors,
        constitution,
        diff_or_summary_hint,
    )
    .selected
}

// ============================================================================
// Deterministic `3-Hop` Post-Filter (`MIN_CRITIC_CONFIDENCE = 0.75`) & Critic Engine
// ============================================================================

/// Validate a single [`CriticFinding`] against the frozen `AC-04.1` `3-Hop` post-filter contract:
/// - non-empty `hop_1_trigger`, `hop_2_propagation`, `hop_3_blast_radius`, `falsifiable_if`
/// - finite `confidence >= 0.75` ([`MIN_CRITIC_CONFIDENCE`]).
pub fn validate_critic_finding(candidate: &CriticFinding) -> Result<(), CriticDropReason> {
    if candidate.hop_1_trigger.trim().is_empty() {
        return Err(CriticDropReason::EmptyHop1Trigger);
    }
    if candidate.hop_2_propagation.trim().is_empty() {
        return Err(CriticDropReason::EmptyHop2Propagation);
    }
    if candidate.hop_3_blast_radius.trim().is_empty() {
        return Err(CriticDropReason::EmptyHop3BlastRadius);
    }
    if candidate.falsifiable_if.trim().is_empty() {
        return Err(CriticDropReason::EmptyFalsifiableIf);
    }
    if !candidate.confidence.is_finite() {
        return Err(CriticDropReason::NonFiniteConfidence);
    }
    if candidate.confidence < MIN_CRITIC_CONFIDENCE {
        return Err(CriticDropReason::ConfidenceBelowThreshold);
    }
    Ok(())
}

/// Deterministic post-filter unconditionally dropping every candidate with `< 0.75` confidence
/// or missing/whitespace `hop_1_trigger`, `hop_2_propagation`, `hop_3_blast_radius`, or `falsifiable_if`.
pub fn filter_critic_candidates(candidates: Vec<CriticFinding>) -> CriticFilterOutcome {
    let mut accepted = Vec::new();
    let mut dropped = Vec::new();

    for cand in candidates {
        match validate_critic_finding(&cand) {
            Ok(()) => accepted.push(cand),
            Err(reason) => {
                let finite_conf = if cand.confidence.is_finite() {
                    Some(cand.confidence)
                } else {
                    None
                };
                dropped.push(DroppedCriticCandidate {
                    pack_id: cand.pack_id,
                    rule_id: cand.rule_id,
                    confidence: finite_conf,
                    reason,
                });
            }
        }
    }

    let dropped_count = dropped.len();
    CriticFilterOutcome {
        accepted,
        dropped,
        dropped_count,
    }
}

/// Parse an external JSON array (or `{ "candidates": [...] }` wrapper) of [`CriticFinding`]s
/// and apply [`filter_critic_candidates`].
pub fn parse_and_filter_candidates_json(raw_json: &str) -> Result<CriticFilterOutcome, String> {
    let val: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("invalid candidates JSON: {e}"))?;
    let arr_val = if val.is_array() {
        val
    } else if let Some(inner) = val.get("candidates").or_else(|| val.get("findings")) {
        inner.clone()
    } else {
        Value::Array( vec![val] )
    };
    let candidates: Vec<CriticFinding> = serde_json::from_value(arr_val)
        .map_err(|e| format!("invalid CriticFinding schema in JSON: {e}"))?;
    Ok(filter_critic_candidates(candidates))
}

/// Render candidate `PROVISIONAL` rule drafts ONLY from validated findings (re-checking
/// [`validate_critic_finding`] as defense-in-depth so `0` rejected candidates can ever enter
/// rule synthesis).
pub fn synthesize_rule_drafts_from_findings(
    findings: &[CriticFinding],
) -> Vec<SynthesizedCriticRuleDraft> {
    let mut drafts = Vec::new();
    for (idx, f) in findings.iter().enumerate() {
        if validate_critic_finding(f).is_err() {
            continue;
        }
        let rid = f
            .rule_id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("{}-CRITIC-{:03}", f.pack_id, idx + 1));
        let rationale = format!(
            "Hop1: {} -> Hop2: {} -> Hop3: {} | Falsifiable if: {}",
            f.hop_1_trigger.trim(),
            f.hop_2_propagation.trim(),
            f.hop_3_blast_radius.trim(),
            f.falsifiable_if.trim()
        );
        let title = f
            .title
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| f.hop_1_trigger.trim());
        let yaml = format!(
            "# Synthesized from 3-Hop Chess Critic (confidence: {:.2})\n\
             id: {id}\n\
             pack_id: {pack}\n\
             status: \"PROVISIONAL\"\n\
             confidence: {conf:.4}\n\
             message: {msg}\n\
             rationale: {rat}\n",
            f.confidence,
            id = yaml_quote_string(&rid),
            pack = yaml_quote_string(&f.pack_id),
            conf = f.confidence,
            msg = yaml_quote_string(title),
            rat = yaml_quote_string(&rationale),
        );
        drafts.push(SynthesizedCriticRuleDraft {
            rule_id: rid,
            pack_id: f.pack_id.clone(),
            draft_yaml: yaml,
        });
    }
    drafts
}

fn rule_matches_changes(
    rule: &PackRule,
    changed_files: &[String],
    one_hop_neighbors: &[ScipNeighborHit],
    diff_raw: &str,
    diff_lower: &str,
) -> (bool, Vec<String>) {
    let mut matched_targets = Vec::new();

    for cf in changed_files {
        if rule
            .match_path_globs
            .iter()
            .any(|g| glob_matches_path(g, cf))
        {
            matched_targets.push(cf.clone());
        }
    }

    let sym_matched = one_hop_neighbors.iter().any(|nb| {
        let hay_raw = format!(
            "{} {} {}",
            nb.neighbor_symbol, nb.neighbor_display_name, nb.changed_symbol
        );
        let hay_lower = hay_raw.to_ascii_lowercase();
        rule.match_symbols
            .iter()
            .any(|ms| {
                !ms.is_empty()
                    && keyword_matches_haystack(&hay_raw, &hay_lower, &ms.to_ascii_lowercase())
            })
            || rule
                .match_path_globs
                .iter()
                .any(|g| nb.neighbor_file != "<external>" && glob_matches_path(g, &nb.neighbor_file))
    });

    let kw_matched = !diff_lower.is_empty()
        && rule.match_keywords.iter().any(|kw| {
            !kw.is_empty()
                && keyword_matches_haystack(diff_raw, diff_lower, &kw.to_ascii_lowercase())
        });

    if !matched_targets.is_empty() || sym_matched || kw_matched {
        if matched_targets.is_empty() {
            matched_targets.extend(changed_files.iter().take(4).cloned());
        }
        matched_targets.sort();
        matched_targets.dedup();
        (true, matched_targets)
    } else {
        (false, Vec::new())
    }
}

/// Bounded `1..=3`-hop SCIP BFS traversal over `cortex_code.sqlite` (`MAX_NODES = 64`),
/// strictly enforcing `namespace`, normalized `egress_mode`, and an optional wall-clock deadline (`M14`, `DF-02a`).
pub fn query_three_hop_scip_neighbors_scoped(
    conn: &Connection,
    namespace: &str,
    egress_mode: &str,
    changed_files: &[String],
    max_nodes: usize,
    deadline: Option<Instant>,
) -> rusqlite::Result<ScipThreeHopSummary> {
    let cap = max_nodes.min(MAX_CRITIC_SCIP_BFS_NODES);
    if changed_files.is_empty() || cap == 0 {
        return Ok(ScipThreeHopSummary::default());
    }
    if deadline.is_some_and(|dl| Instant::now() >= dl) {
        return Ok(ScipThreeHopSummary::default());
    }

    let effective_egress = crate::retrieval::normalize_retrieval_egress(egress_mode);

    // Deduplicate valid changed files before querying SQLite.
    let mut unique_files: Vec<String> = Vec::with_capacity(changed_files.len());
    let mut seen_files: HashSet<&str> = HashSet::with_capacity(changed_files.len());
    for raw in changed_files {
        let clean = raw.trim().trim_start_matches("./");
        if !clean.is_empty() && validate_scip_relative_path(clean).is_ok() && seen_files.insert(clean) {
            unique_files.push(clean.to_string());
        }
    }
    if unique_files.is_empty() {
        return Ok(ScipThreeHopSummary::default());
    }

    let mut summary = ScipThreeHopSummary::default();
    let mut visited_nodes: HashSet<(String, String)> = HashSet::with_capacity(cap);
    let mut frontier: Vec<(String, String)> = Vec::new();
    let mut frontier_queued: HashSet<(String, String)> = HashSet::new();
    let mut total_discovered = 0usize;

    // Hop 1 (`depth = 1`): query file-level 1-hop neighbors respecting deadline per file.
    for cf in &unique_files {
        if total_discovered >= cap || deadline.is_some_and(|dl| Instant::now() >= dl) {
            break;
        }
        let rem = cap - total_discovered;
        let file_hits = query_one_hop_neighbors_for_files_scoped(
            conn,
            namespace,
            effective_egress,
            std::slice::from_ref(cf),
            rem,
        )?;
        for hit in file_hits {
            visited_nodes.insert((hit.changed_file.clone(), hit.changed_symbol.clone()));
            let target_key = (hit.neighbor_file.clone(), hit.neighbor_symbol.clone());
            if hit.direction == "defined" {
                if total_discovered < cap {
                    summary.hop_1.push(hit);
                    total_discovered += 1;
                }
                continue;
            }
            if visited_nodes.insert(target_key.clone()) {
                if hit.neighbor_file != SCIP_EXTERNAL_FILE_SENTINEL
                    && frontier_queued.insert(target_key.clone())
                {
                    frontier.push(target_key);
                }
                summary.hop_1.push(hit);
                total_discovered += 1;
                if total_discovered >= cap {
                    break;
                }
            }
        }
    }

    if total_discovered >= cap || frontier.is_empty() || deadline.is_some_and(|dl| Instant::now() >= dl)
    {
        return Ok(summary);
    }

    let mut out_stmt = conn.prepare(
        "SELECT r.src_file_path, r.src_symbol, r.dst_file_path, r.dst_symbol,
                COALESCE(dst.display_name, r.dst_symbol) AS dst_display, r.rel_kind
         FROM scip_relationships r
         JOIN scip_symbols src
           ON src.namespace = r.namespace
          AND src.file_path = r.src_file_path
          AND src.symbol = r.src_symbol
         LEFT JOIN scip_symbols dst
           ON dst.namespace = r.namespace
          AND dst.file_path = r.dst_file_path
          AND dst.symbol = r.dst_symbol
         WHERE r.namespace = ?1
           AND r.src_file_path = ?2
           AND r.src_symbol = ?3
           AND (?4 = 'strictly_local' OR (
               src.sensitivity != 'local_only'
               AND (dst.sensitivity IS NULL OR dst.sensitivity != 'local_only')
           ))
         LIMIT ?5",
    )?;

    let mut in_stmt = conn.prepare(
        "SELECT r.dst_file_path, r.dst_symbol, r.src_file_path, r.src_symbol,
                COALESCE(src.display_name, r.src_symbol) AS src_display, r.rel_kind
         FROM scip_relationships r
         JOIN scip_symbols src
           ON src.namespace = r.namespace
          AND src.file_path = r.src_file_path
          AND src.symbol = r.src_symbol
         LEFT JOIN scip_symbols dst
           ON dst.namespace = r.namespace
          AND dst.file_path = r.dst_file_path
          AND dst.symbol = r.dst_symbol
         WHERE r.namespace = ?1
           AND r.dst_file_path = ?2
           AND r.dst_symbol = ?3
           AND (?4 = 'strictly_local' OR (
               src.sensitivity != 'local_only'
               AND (dst.sensitivity IS NULL OR dst.sensitivity != 'local_only')
           ))
         LIMIT ?5",
    )?;

    // Hops 2 and 3 (`depth = 2..=3`): bounded BFS expansion without cycles.
    for depth in 2..=MAX_CRITIC_SCIP_BFS_HOPS {
        if total_discovered >= cap
            || frontier.is_empty()
            || deadline.is_some_and(|dl| Instant::now() >= dl)
        {
            break;
        }
        let mut next_frontier: Vec<(String, String)> = Vec::new();
        let hop_bucket = if depth == 2 {
            &mut summary.hop_2
        } else {
            &mut summary.hop_3
        };

        for (src_file, src_sym) in &frontier {
            if total_discovered >= cap || deadline.is_some_and(|dl| Instant::now() >= dl) {
                break;
            }
            let rem = (cap - total_discovered) as i64;
            let out_rows = out_stmt.query_map(
                params![namespace, src_file, src_sym, effective_egress, rem],
                |r| {
                    Ok(ScipNeighborHit {
                        changed_file: r.get(0)?,
                        changed_symbol: r.get(1)?,
                        neighbor_file: r.get(2)?,
                        neighbor_symbol: r.get(3)?,
                        neighbor_display_name: r.get(4)?,
                        rel_kind: r.get(5)?,
                        direction: "outgoing".to_string(),
                    })
                },
            )?;
            for row in out_rows {
                let hit = row?;
                let target_key = (hit.neighbor_file.clone(), hit.neighbor_symbol.clone());
                if visited_nodes.insert(target_key.clone()) {
                    if hit.neighbor_file != SCIP_EXTERNAL_FILE_SENTINEL
                        && frontier_queued.insert(target_key.clone())
                    {
                        next_frontier.push(target_key);
                    }
                    hop_bucket.push(hit);
                    total_discovered += 1;
                    if total_discovered >= cap {
                        break;
                    }
                }
            }

            if total_discovered >= cap || deadline.is_some_and(|dl| Instant::now() >= dl) {
                break;
            }
            let rem_in = (cap - total_discovered) as i64;
            let in_rows = in_stmt.query_map(
                params![namespace, src_file, src_sym, effective_egress, rem_in],
                |r| {
                    Ok(ScipNeighborHit {
                        changed_file: r.get(0)?,
                        changed_symbol: r.get(1)?,
                        neighbor_file: r.get(2)?,
                        neighbor_symbol: r.get(3)?,
                        neighbor_display_name: r.get(4)?,
                        rel_kind: r.get(5)?,
                        direction: "incoming".to_string(),
                    })
                },
            )?;
            for row in in_rows {
                let hit = row?;
                let target_key = (hit.neighbor_file.clone(), hit.neighbor_symbol.clone());
                if visited_nodes.insert(target_key.clone()) {
                    if hit.neighbor_file != SCIP_EXTERNAL_FILE_SENTINEL
                        && frontier_queued.insert(target_key.clone())
                    {
                        next_frontier.push(target_key);
                    }
                    hop_bucket.push(hit);
                    total_discovered += 1;
                    if total_discovered >= cap {
                        break;
                    }
                }
            }
        }

        frontier = next_frontier;
    }

    Ok(summary)
}

/// Typed context for namespace- and egress-scoped `3-Hop` Chess Critic execution (`M14`).
pub struct ChessCriticContext<'a> {
    pub namespace: &'a str,
    pub egress_mode: &'a str,
    pub packs: &'a [CortexPack],
    pub code_pool: Option<&'a SqlitePool>,
    pub constitution: &'a Constitution,
    pub changed_files: &'a [String],
    pub diff_text: Option<&'a str>,
    pub external_candidates: Vec<CriticFinding>,
}

/// Execute the namespace- and egress-scoped `3-Hop` Chess Critic with real bounded
/// `1..=3`-hop SCIP BFS (`MAX_NODES = 64`) respecting the caller's actual `egress_mode` (`M14`).
pub fn evaluate_chess_critic_scoped(
    ctx: ChessCriticContext<'_>,
) -> rusqlite::Result<CriticEvaluationReport> {
    let three_hop = match ctx.code_pool {
        Some(pool) if !ctx.changed_files.is_empty() => {
            let conn = pool.acquire()?;
            query_three_hop_scip_neighbors_scoped(
                &conn,
                ctx.namespace,
                ctx.egress_mode,
                ctx.changed_files,
                MAX_CRITIC_SCIP_BFS_NODES,
                None,
            )?
        }
        _ => ScipThreeHopSummary::default(),
    };
    evaluate_chess_critic_with_three_hop(
        ctx.packs,
        ctx.constitution,
        ctx.changed_files,
        ctx.diff_text,
        ctx.external_candidates,
        three_hop,
    )
}

/// Namespace-scoped `3-Hop` Chess Critic (`#11`, `AC-04.1`, `M14`) defaulting fail-closed to
/// `"cloud_llm"` egress when the caller does not pass an explicit `egress_mode`.
/// Use [`evaluate_chess_critic_scoped`] to supply an explicit caller `egress_mode`.
pub fn evaluate_chess_critic_for_namespace(
    namespace: &str,
    packs: &[CortexPack],
    code_pool: Option<&SqlitePool>,
    constitution: &Constitution,
    changed_files: &[String],
    diff_text: Option<&str>,
    external_candidates: Vec<CriticFinding>,
) -> rusqlite::Result<CriticEvaluationReport> {
    evaluate_chess_critic_scoped(ChessCriticContext {
        namespace,
        egress_mode: "cloud_llm",
        packs,
        code_pool,
        constitution,
        changed_files,
        diff_text,
        external_candidates,
    })
}

pub fn evaluate_chess_critic(
    packs: &[CortexPack],
    code_pool: Option<&SqlitePool>,
    constitution: &Constitution,
    changed_files: &[String],
    diff_text: Option<&str>,
    external_candidates: Vec<CriticFinding>,
) -> rusqlite::Result<CriticEvaluationReport> {
    evaluate_chess_critic_scoped(ChessCriticContext {
        namespace: "",
        egress_mode: "cloud_llm",
        packs,
        code_pool,
        constitution,
        changed_files,
        diff_text,
        external_candidates,
    })
}

fn evaluate_chess_critic_with_three_hop(
    packs: &[CortexPack],
    constitution: &Constitution,
    changed_files: &[String],
    diff_text: Option<&str>,
    external_candidates: Vec<CriticFinding>,
    three_hop_neighbors: ScipThreeHopSummary,
) -> rusqlite::Result<CriticEvaluationReport> {
    let all_neighbors = three_hop_neighbors.all_hits();
    let routing = route_packs_for_context_with_dropped(
        packs,
        changed_files,
        &all_neighbors,
        constitution,
        diff_text,
    );
    let selected_packs = routing.selected;
    let dropped_packs = routing.dropped;

    let diff_raw = diff_text.unwrap_or("");
    let diff_lower = diff_raw.to_ascii_lowercase();
    let mut raw_candidates: Vec<CriticFinding> = Vec::new();

    for sel in &selected_packs {
        let Some(pack) = packs.iter().find(|p| p.pack_id == sel.pack_id) else {
            continue;
        };

        let mut seen_rule_ids = HashSet::new();
        let all_rules = pack.critic_rules.iter().chain(pack.hop_templates.iter());
        let mut emitted_for_pack = 0usize;

        for rule in all_rules {
            if !seen_rule_ids.insert(rule.id.as_str()) {
                continue;
            }
            let (matched, targets) =
                rule_matches_changes(rule, changed_files, &all_neighbors, diff_raw, &diff_lower);
            if matched {
                emitted_for_pack += 1;
                raw_candidates.push(CriticFinding {
                    rule_id: Some(rule.id.clone()),
                    pack_id: pack.pack_id.clone(),
                    title: if rule.title.is_empty() {
                        None
                    } else {
                        Some(rule.title.clone())
                    },
                    severity: Some(rule.severity.clone()),
                    hop_1_trigger: rule.hop_1_trigger.clone(),
                    hop_2_propagation: rule.hop_2_propagation.clone(),
                    hop_3_blast_radius: rule.hop_3_blast_radius.clone(),
                    falsifiable_if: rule.falsifiable_if.clone(),
                    confidence: rule.confidence,
                    target_files: targets,
                    axiom_refs: if rule.axiom_refs.is_empty() {
                        pack.axiom_refs.clone()
                    } else {
                        rule.axiom_refs.clone()
                    },
                });
            }
        }

        // If the pack itself was strongly routed (e.g., via 1..=3-hop SCIP symbol or domain tag)
        // and no narrower sub-glob matched yet, emit the pack's top rule anchored to changed_files.
        if emitted_for_pack == 0
            && let Some(primary_rule) = pack.critic_rules.first().or_else(|| pack.hop_templates.first())
        {
            raw_candidates.push(CriticFinding {
                rule_id: Some(primary_rule.id.clone()),
                pack_id: pack.pack_id.clone(),
                title: if primary_rule.title.is_empty() {
                    None
                } else {
                    Some(primary_rule.title.clone())
                },
                severity: Some(primary_rule.severity.clone()),
                hop_1_trigger: primary_rule.hop_1_trigger.clone(),
                hop_2_propagation: primary_rule.hop_2_propagation.clone(),
                hop_3_blast_radius: primary_rule.hop_3_blast_radius.clone(),
                falsifiable_if: primary_rule.falsifiable_if.clone(),
                confidence: primary_rule.confidence,
                target_files: changed_files.iter().take(4).cloned().collect(),
                axiom_refs: if primary_rule.axiom_refs.is_empty() {
                    pack.axiom_refs.clone()
                } else {
                    primary_rule.axiom_refs.clone()
                },
            });
        }
    }

    // Append caller-supplied candidate findings so EVERY path goes through the identical 3-Hop filter.
    raw_candidates.extend(external_candidates);

    let filtered = filter_critic_candidates(raw_candidates);
    let synthesized_rule_drafts = synthesize_rule_drafts_from_findings(&filtered.accepted);
    let one_hop_neighbors = three_hop_neighbors.hop_1.clone();

    Ok(CriticEvaluationReport {
        selected_packs,
        dropped_packs,
        one_hop_neighbors,
        three_hop_neighbors,
        accepted_findings: filtered.accepted,
        dropped_candidates: filtered.dropped,
        dropped_count: filtered.dropped_count,
        synthesized_rule_drafts,
    })
}

mod enrich;
pub use enrich::{
    enrich_steelman_with_packs, enrich_steelman_with_packs_scoped,
    enrich_steelman_with_packs_scoped_bounded,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l5_load_packs_from_dir_nofollow_fails_closed_on_symlink_entries_and_ancestors() {
        let base = std::env::temp_dir().join(format!("cx-l5-critic-packs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let packs_dir = base.join("ws/.cortex-pack");
        let outside = base.join("outside");
        fs::create_dir_all(&packs_dir).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let mut base_val = serde_json::json!({
            "pack_id": "sec-guard",
            "title": "Security Guardian",
            "domain_tags": ["security"]
        });
        let digest = compute_pack_blake3_digest(&base_val).expect("digest");
        base_val
            .as_object_mut()
            .unwrap()
            .insert("blake3".to_string(), Value::String(digest));
        let valid_json = serde_json::to_string_pretty(&base_val).unwrap();
        let valid_pack = packs_dir.join("valid.pack");
        fs::write(&valid_pack, &valid_json).unwrap();
        let outside_pack = outside.join("outside.pack");
        fs::write(&outside_pack, &valid_json).unwrap();

        // 1. Clean regular `.pack` directory loads cleanly.
        let loaded = load_packs_from_dir_nofollow(&packs_dir).expect("clean packs load");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].pack_id, "sec-guard");

        // 2. Symlinked `.pack` entry inside `.cortex-pack/` MUST fail closed (never silently skipped!).
        let sym_pack = packs_dir.join("evil.pack");
        std::os::unix::fs::symlink(&outside_pack, &sym_pack).unwrap();
        let err_pack = load_packs_from_dir_nofollow(&packs_dir)
            .expect_err("symlinked .pack inside .cortex-pack must fail closed");
        assert!(
            matches!(&err_pack, CriticPackError::Io(e) if e.kind() == io::ErrorKind::PermissionDenied),
            "expected PermissionDenied, got {err_pack}"
        );
        assert!(err_pack.to_string().contains("POLICY_TAMPER_DETECTED"), "{err_pack}");
        fs::remove_file(&sym_pack).unwrap();

        // 3. Even a non-`.pack` symlink inside `.cortex-pack/` MUST fail closed!
        let sym_other = packs_dir.join("decoy.txt");
        std::os::unix::fs::symlink(&outside_pack, &sym_other).unwrap();
        let err_other = load_packs_from_dir_nofollow(&packs_dir)
            .expect_err("any symlink entry inside .cortex-pack must fail closed");
        assert!(err_other.to_string().contains("POLICY_TAMPER_DETECTED"), "{err_other}");
        fs::remove_file(&sym_other).unwrap();

        // 4. Symlinked grandparent above `.cortex-pack/` MUST fail closed!
        let sym_ws = base.join("sym_ws");
        std::os::unix::fs::symlink(base.join("ws"), &sym_ws).unwrap();
        let err_gp = load_packs_from_dir_nofollow(&sym_ws.join(".cortex-pack"))
            .expect_err("symlinked grandparent above .cortex-pack must fail closed");
        assert!(err_gp.to_string().contains("POLICY_TAMPER_DETECTED"), "{err_gp}");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn m14_empty_guardian_domains_cannot_hijack_slot_1() {
        let mut constitution = Constitution::default_profile();
        constitution.expertise_map.guardian_watch = vec![crate::exocortex::GuardianWatchEntry {
            domain: "Security & Compliance".to_string(),
            sensitivity: "STRICT".to_string(),
        }];

        let pack_a = CortexPack {
            schema_version: "3.3.0".to_string(),
            pack_id: "pack-alpha".to_string(),
            version: "3.3.0".to_string(),
            title: "Alpha".to_string(),
            description: String::new(),
            priority: 50,
            domain_tags: vec!["alpha".to_string()],
            guardian_domains: Vec::new(),
            path_globs: vec!["alpha/**".to_string()],
            symbol_keywords: Vec::new(),
            axiom_refs: Vec::new(),
            blind_spots: Vec::new(),
            hop_templates: Vec::new(),
            critic_rules: Vec::new(),
            blake3: None,
        };
        let pack_b = CortexPack {
            pack_id: "pack-beta".to_string(),
            domain_tags: vec!["beta".to_string()],
            path_globs: vec!["beta/**".to_string()],
            ..pack_a.clone()
        };
        let hijacker = CortexPack {
            pack_id: "pack-empty-guardian".to_string(),
            priority: 10,
            domain_tags: vec!["gamma".to_string()],
            guardian_domains: vec!["".to_string(), "   ".to_string()],
            path_globs: vec!["gamma/**".to_string()],
            ..pack_a.clone()
        };

        let files = vec![
            "alpha/a1.rs".to_string(),
            "alpha/a2.rs".to_string(),
            "beta/b1.rs".to_string(),
            "beta/b2.rs".to_string(),
            "gamma/g1.rs".to_string(),
        ];
        let out = route_packs_for_context_with_dropped(
            &[pack_a, pack_b, hijacker],
            &files,
            &[],
            &constitution,
            None,
        );
        let selected_ids: Vec<&str> = out.selected.iter().map(|s| s.pack_id.as_str()).collect();
        assert_eq!(selected_ids, vec!["pack-alpha", "pack-beta"]);
        assert!(
            !selected_ids.contains(&"pack-empty-guardian"),
            "empty guardian_domains entry must NOT hijack Slot 1"
        );
    }

    #[test]
    fn m14_glob_matcher_adversarial_double_star_runs_under_1ms() {
        let adversarial_pat = "a/**/**/**/**/**/**/**/**/**/**/b";
        let non_matching_path = "a/x/x/x/x/x/x/x/x/x/x/x/x/x/x/x/x/x/x/x/x/c";
        let matching_path = "a/x/x/x/x/x/x/x/x/x/x/x/x/x/x/x/x/x/x/x/x/b";

        // Warm thread allocator once so cold thread-start page faults are excluded.
        assert!(!glob_matches_path("a/**/b", "a/c"));

        let start = Instant::now();
        assert!(!glob_matches_path(adversarial_pat, non_matching_path));
        assert!(glob_matches_path(adversarial_pat, matching_path));
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_millis(1),
            "adversarial double-star glob must finish in < 1ms, took {elapsed:?}"
        );
    }

    #[test]
    fn m14_three_hop_scip_bfs_groups_hops_bounds_64_and_respects_egress_mode() {
        use crate::schema::Sensitivity;
        use crate::scip_ingest::{
            ScipExplicitRelationship, ScipParsedDocument, ScipParsedIndex, ScipParsedSymbol,
            ingest_parsed_scip_index_for_namespace,
        };

        let pool = SqlitePool::open_code_in_memory(2).expect("code pool");
        let conn = pool.acquire().expect("conn");

        // Build a 4-hop chain: f0 -> f1 (hop 1) -> f2 (hop 2) -> f3 (hop 3) -> f4 (beyond hop 3),
        // plus a back-edge f2 -> f1 to verify cycle/visited dedup without creating a shortcut to f3.
        let mk_doc = |file: &str, sym: &str, name: &str, dsts: &[(&str, &str)]| ScipParsedDocument {
            relative_path: file.to_string(),
            language: "rust".to_string(),
            symbols: vec![ScipParsedSymbol {
                symbol: sym.to_string(),
                kind: "Function".to_string(),
                display_name: name.to_string(),
                ..Default::default()
            }],
            relationships: dsts
                .iter()
                .map(|(df, ds)| ScipExplicitRelationship {
                    src_symbol: sym.to_string(),
                    dst_file_path: Some((*df).to_string()),
                    dst_symbol: (*ds).to_string(),
                    rel_kind: "CALLS".to_string(),
                })
                .collect(),
            ..Default::default()
        };

        let shareable_chain = ScipParsedIndex {
            documents: vec![
                mk_doc("src/f0.rs", "sym::f0", "f0", &[("src/f1.rs", "sym::f1")]),
                mk_doc("src/f1.rs", "sym::f1", "f1", &[("src/f2.rs", "sym::f2")]),
                mk_doc(
                    "src/f2.rs",
                    "sym::f2",
                    "f2",
                    &[("src/f3.rs", "sym::f3"), ("src/f1.rs", "sym::f1")],
                ),
                mk_doc("src/f3.rs", "sym::f3", "f3", &[("src/f4.rs", "sym::f4")]),
                mk_doc("src/f4.rs", "sym::f4", "f4", &[]),
            ],
            ..Default::default()
        };
        ingest_parsed_scip_index_for_namespace(
            &conn,
            "ws:bfs",
            Sensitivity::Shareable,
            &shareable_chain,
            "sha-share",
            "2026-11-26T10:00:00Z",
        )
        .expect("ingest shareable chain");

        // LocalOnly chain in same namespace: secret0 -> secret1 (must be invisible to cloud_llm!).
        let local_chain = ScipParsedIndex {
            documents: vec![
                mk_doc(
                    "src/secret0.rs",
                    "sym::s0",
                    "s0",
                    &[("src/vault/secret1.rs", "sym::s1")],
                ),
                mk_doc("src/vault/secret1.rs", "sym::s1", "s1", &[]),
            ],
            ..Default::default()
        };
        ingest_parsed_scip_index_for_namespace(
            &conn,
            "ws:bfs",
            Sensitivity::LocalOnly,
            &local_chain,
            "sha-local",
            "2026-11-26T10:01:00Z",
        )
        .expect("ingest local chain");
        drop(conn);

        let constitution = Constitution::default_profile();
        let report_share = evaluate_chess_critic_scoped(ChessCriticContext {
            namespace: "ws:bfs",
            egress_mode: "cloud_llm",
            packs: &[],
            code_pool: Some(&pool),
            constitution: &constitution,
            changed_files: &["src/f0.rs".to_string()],
            diff_text: None,
            external_candidates: Vec::new(),
        })
        .expect("eval shareable 3-hop");

        assert!(
            report_share
                .three_hop_neighbors
                .hop_1
                .iter()
                .any(|h| h.neighbor_file == "src/f1.rs"),
            "hop_1 must contain src/f1.rs: {:?}",
            report_share.three_hop_neighbors.hop_1
        );
        assert!(
            report_share
                .three_hop_neighbors
                .hop_2
                .iter()
                .any(|h| h.neighbor_file == "src/f2.rs"),
            "hop_2 must contain src/f2.rs: {:?}",
            report_share.three_hop_neighbors.hop_2
        );
        assert!(
            report_share
                .three_hop_neighbors
                .hop_3
                .iter()
                .any(|h| h.neighbor_file == "src/f3.rs"),
            "hop_3 must contain src/f3.rs: {:?}",
            report_share.three_hop_neighbors.hop_3
        );
        assert!(
            !report_share
                .three_hop_neighbors
                .all_hits()
                .iter()
                .any(|h| h.neighbor_file == "src/f4.rs"),
            "hop 4 (src/f4.rs) must NOT be traversed beyond depth 3"
        );
        assert!(report_share.three_hop_neighbors.total_len() <= MAX_CRITIC_SCIP_BFS_NODES);

        // Egress isolation: cloud_llm sees 0 local_only neighbors, strictly_local sees secret1.
        let report_cloud_local = evaluate_chess_critic_scoped(ChessCriticContext {
            namespace: "ws:bfs",
            egress_mode: "cloud_llm",
            packs: &[],
            code_pool: Some(&pool),
            constitution: &constitution,
            changed_files: &["src/secret0.rs".to_string()],
            diff_text: None,
            external_candidates: Vec::new(),
        })
        .expect("eval cloud_llm on local_only");
        assert!(
            report_cloud_local.three_hop_neighbors.all_hits().is_empty(),
            "cloud_llm must NOT expose local_only SCIP neighbors"
        );

        let report_local_ok = evaluate_chess_critic_scoped(ChessCriticContext {
            namespace: "ws:bfs",
            egress_mode: "strictly_local",
            packs: &[],
            code_pool: Some(&pool),
            constitution: &constitution,
            changed_files: &["src/secret0.rs".to_string()],
            diff_text: None,
            external_candidates: Vec::new(),
        })
        .expect("eval strictly_local on local_only");
        assert!(
            report_local_ok
                .three_hop_neighbors
                .hop_1
                .iter()
                .any(|h| h.neighbor_file == "src/vault/secret1.rs")
        );
    }

    #[test]
    fn df02c_local_offline_rust_ml_paths_do_not_false_fire_finops_pack() {
        let finops_pack = CortexPack {
            schema_version: "3.3.0".to_string(),
            pack_id: "finops-llm".to_string(),
            version: "3.3.0".to_string(),
            title: "LLM Token Economics & Billing".to_string(),
            description: String::new(),
            priority: 80,
            domain_tags: vec![
                "finops".to_string(),
                "billing".to_string(),
                "embeddings".to_string(),
                "saas-cost".to_string(),
            ],
            guardian_domains: vec!["Inference Token Economics".to_string()],
            path_globs: vec!["billing/**".to_string(), "llm/**".to_string()],
            symbol_keywords: vec![
                "embed".to_string(),
                "billing".to_string(),
                "cloud_llm".to_string(),
                "token_budget".to_string(),
            ],
            axiom_refs: vec!["AX-003".to_string()],
            blind_spots: vec![
                "Verify billing/metering idempotency under network timeouts.".to_string(),
            ],
            hop_templates: Vec::new(),
            critic_rules: Vec::new(),
            blake3: None,
        };
        let constitution = Constitution::default_profile();

        // 1. Offline local Rust ML/tensor files + embedding summary MUST NOT false-fire finops-llm!
        let offline_files = vec![
            "crates/cortex-cli/Cargo.toml".to_string(),
            "crates/cortex-core/src/tensor.rs".to_string(),
            "crates/cortex-core/src/rcu.rs".to_string(),
            "crates/cortex-core/src/pread_embedder.rs".to_string(),
        ];
        let offline_out = route_packs_for_context_with_dropped(
            std::slice::from_ref(&finops_pack),
            &offline_files,
            &[],
            &constitution,
            Some("Implement offline local multilingual-e5-small embeddings using pread tensor table and candle"),
        );
        assert!(
            offline_out.selected.is_empty(),
            "local offline Rust ML paths must NOT trigger finops-llm SaaS billing pack: {:?}",
            offline_out.selected
        );

        // 2. Genuine FinOps billing path glob MUST still activate finops-llm!
        let billing_out = route_packs_for_context_with_dropped(
            std::slice::from_ref(&finops_pack),
            &["billing/llm_token_meter.rs".to_string()],
            &[],
            &constitution,
            Some("Record usage meter charges"),
        );
        assert_eq!(billing_out.selected.len(), 1);
        assert_eq!(billing_out.selected[0].pack_id, "finops-llm");

        // 3. Explicit cloud_llm / billing / token_budget signal MUST still activate finops-llm!
        let cloud_out = route_packs_for_context_with_dropped(
            std::slice::from_ref(&finops_pack),
            &["crates/cortex-core/src/tensor.rs".to_string()],
            &[],
            &constitution,
            Some("Forward cloud_llm token_budget and billing invoice metering over paid LLM API"),
        );
        assert_eq!(cloud_out.selected.len(), 1);
        assert_eq!(cloud_out.selected[0].pack_id, "finops-llm");
    }

    #[test]
    fn df314_40_short_tag_boundary_matching_and_default_cloud_llm_fail_closed() {
        let m = |raw: &str, needle: &str| {
            keyword_matches_haystack(raw, &raw.to_ascii_lowercase(), needle)
        };

        // 1. Substring false positives on short tags (`len <= 4`) MUST NOT match.
        for (hay, tag) in [
            ("catalog", "log"),
            ("CATALOG", "log"),
            ("CatalogService", "log"),
            ("rapid", "api"),
            ("RAPID", "api"),
            ("monkey", "key"),
            ("MONKEY", "key"),
            ("keyword", "key"),
            ("walk", "wal"),
            ("WALK", "wal"),
            ("walking", "wal"),
            ("author", "auth"),
            ("parabola", "bola"),
            ("misread", "sre"),
            ("bellman", "llm"),
            ("loophole", "loop"),
            ("log2", "log"),
        ] {
            assert!(
                !m(hay, tag),
                "short tag `{tag}` must NOT false-match substring in `{hay}`"
            );
        }

        // 2. Delimiter & camelCase boundaries MUST match short tags, and `len >= 5` keeps `.contains()`.
        for (hay, tag) in [
            ("api_key", "api"),
            ("api_key", "key"),
            ("API_KEY", "api"),
            ("verifyJwtToken", "jwt"),
            ("verifyJWTToken", "jwt"),
            ("rawSqlQuery", "sql"),
            ("SQLQuery", "sql"),
            ("retry_loop", "loop"),
            ("requireAuth", "auth"),
            ("HTTPAuth", "auth"),
            ("cloud_llm", "llm"),
            ("runLlmCall", "llm"),
            ("wal_seq", "wal"),
            ("walSeq", "wal"),
            ("sre_oncall", "sre"),
            ("preventBola", "bola"),
            ("oidc_middleware", "oidc"),
            ("verifyMtlsCert", "mtls"),
            ("computeHmac", "hmac"),
            ("embeddings", "embed"),
        ] {
            assert!(m(hay, tag), "tag `{tag}` must match `{hay}`");
        }

        // 3. End-to-end `route_packs_for_context_with_dropped` rejects substring noise and hits real tokens.
        let short_tag_pack = CortexPack {
            schema_version: "3.3.0".to_string(),
            pack_id: "short-tag-pack".to_string(),
            version: "3.3.0".to_string(),
            title: "Short Tag Security".to_string(),
            description: String::new(),
            priority: 80,
            domain_tags: vec![
                "log".to_string(),
                "api".to_string(),
                "key".to_string(),
                "wal".to_string(),
                "jwt".to_string(),
                "sql".to_string(),
            ],
            guardian_domains: Vec::new(),
            path_globs: Vec::new(),
            symbol_keywords: vec![
                "jwt".to_string(),
                "sql".to_string(),
                "key".to_string(),
                "api".to_string(),
            ],
            axiom_refs: Vec::new(),
            blind_spots: Vec::new(),
            hop_templates: Vec::new(),
            critic_rules: Vec::new(),
            blake3: None,
        };
        let constitution = Constitution::default_profile();
        let noisy_nb = ScipNeighborHit {
            changed_file: "src/shop.rs".to_string(),
            changed_symbol: "shop::walk_catalog".to_string(),
            neighbor_file: "src/zoo.rs".to_string(),
            neighbor_symbol: "zoo::rapid_monkey".to_string(),
            neighbor_display_name: "rapid_monkey".to_string(),
            rel_kind: "CALLS".to_string(),
            direction: "outgoing".to_string(),
        };
        let fp_out = route_packs_for_context_with_dropped(
            std::slice::from_ref(&short_tag_pack),
            &["src/shop.rs".to_string()],
            std::slice::from_ref(&noisy_nb),
            &constitution,
            Some("Update catalog rapid monkey walk handler"),
        );
        assert!(
            fp_out.selected.is_empty(),
            "substring noise must NOT route short-tag pack: {:?}",
            fp_out.selected
        );

        let hit_out = route_packs_for_context_with_dropped(
            std::slice::from_ref(&short_tag_pack),
            &["src/shop.rs".to_string()],
            &[],
            &constitution,
            Some("Call rawSqlQuery with api_key and verifyJwtToken"),
        );
        assert_eq!(hit_out.selected.len(), 1);
        assert_eq!(hit_out.selected[0].pack_id, "short-tag-pack");

        // 4. `rule_matches_changes` enforces the same short-tag boundary check on symbols & keywords.
        let rule = PackRule {
            id: "SHORT-TAG-RULE".to_string(),
            title: "Short tag boundary rule".to_string(),
            severity: "high".to_string(),
            match_path_globs: Vec::new(),
            match_keywords: vec!["log".to_string(), "api".to_string(), "key".to_string(), "wal".to_string()],
            match_symbols: vec!["jwt".to_string(), "sql".to_string(), "api".to_string()],
            hop_1_trigger: "trigger".to_string(),
            hop_2_propagation: "prop".to_string(),
            hop_3_blast_radius: "blast".to_string(),
            falsifiable_if: "falsifiable".to_string(),
            confidence: 0.9,
            axiom_refs: Vec::new(),
        };
        let noisy_diff = "fn walk_catalog() { let rapid_monkey = 1; }";
        let (matched_fp, _) = rule_matches_changes(
            &rule,
            &["src/shop.rs".to_string()],
            std::slice::from_ref(&noisy_nb),
            noisy_diff,
            &noisy_diff.to_ascii_lowercase(),
        );
        assert!(!matched_fp, "rule_matches_changes must not match substring noise");

        let real_diff = "fn handle() { let k = api_key(); verifyJwtToken(k); }";
        let (matched_ok, _) = rule_matches_changes(
            &rule,
            &["src/shop.rs".to_string()],
            &[],
            real_diff,
            &real_diff.to_ascii_lowercase(),
        );
        assert!(matched_ok, "rule_matches_changes must match real delimited/camelCase short tags");

        // 5. Non-ASCII lowercase byte-length expansion (e.g. Turkish `'İ'`) never panics.
        let turkish_raw = "İ_api_key";
        let turkish_unicode_lower = turkish_raw.to_lowercase();
        assert_ne!(turkish_raw.len(), turkish_unicode_lower.len());
        assert!(!keyword_matches_haystack(
            turkish_raw,
            &turkish_unicode_lower,
            "api"
        ));
        assert!(keyword_matches_haystack(
            turkish_raw,
            &turkish_raw.to_ascii_lowercase(),
            "api"
        ));
    }
}
