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
use crate::exocortex::{Constitution, SteelmanChallengeResponse};
use crate::ipc_auth::constant_time_eq;
use crate::scip_ingest::{
    ScipNeighborHit, query_one_hop_neighbors_for_files, query_one_hop_neighbors_for_files_scoped,
};
use crate::yaml_lite::{from_yaml_str, yaml_quote_string};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CriticEvaluationReport {
    pub selected_packs: Vec<RoutedPackSelection>,
    #[serde(default)]
    pub dropped_packs: Vec<RoutedPackSelection>,
    pub one_hop_neighbors: Vec<ScipNeighborHit>,
    pub accepted_findings: Vec<CriticFinding>,
    pub dropped_candidates: Vec<DroppedCriticCandidate>,
    pub dropped_count: usize,
    pub synthesized_rule_drafts: Vec<SynthesizedCriticRuleDraft>,
}

// ============================================================================
// Canonical BLAKE3 Digest Verification & `.cortex-pack/*.pack` Loader
// ============================================================================

fn write_canonical_json_bytes(val: &Value, out: &mut Vec<u8>) {
    match val {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => out.extend_from_slice(n.to_string().as_bytes()),
        Value::String(s) => {
            let encoded = serde_json::to_vec(s).expect("valid JSON string");
            out.extend_from_slice(&encoded);
        }
        Value::Array(arr) => {
            out.push(b'[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json_bytes(item, out);
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            out.push(b'{');
            for (idx, (k, v)) in sorted.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                let key_encoded = serde_json::to_vec(k).expect("valid JSON key");
                out.extend_from_slice(&key_encoded);
                out.push(b':');
                write_canonical_json_bytes(v, out);
            }
            out.push(b'}');
        }
    }
}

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
/// filename order, skipping symlinked entries and returning an empty vector if `packs_dir` is absent.
pub fn load_packs_from_dir_nofollow(packs_dir: &Path) -> Result<Vec<CortexPack>, CriticPackError> {
    match fs::symlink_metadata(packs_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(CriticPackError::Io(e)),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CriticPackError::Io(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing symlinked .cortex-pack directory",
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
        let ft = entry.file_type()?;
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        let p = entry.path();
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

fn segment_wildcard_match(pattern_str: &str, text_str: &str) -> bool {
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

fn match_segments(pat_segs: &[&str], path_segs: &[&str]) -> bool {
    if pat_segs.is_empty() {
        return path_segs.is_empty();
    }
    if pat_segs[0] == "**" {
        // `**` matches 0 segments OR 1+ segments.
        if match_segments(&pat_segs[1..], path_segs) {
            return true;
        }
        if !path_segs.is_empty() {
            return match_segments(pat_segs, &path_segs[1..]);
        }
        return false;
    }
    if path_segs.is_empty() {
        return false;
    }
    if segment_wildcard_match(pat_segs[0], path_segs[0]) {
        return match_segments(&pat_segs[1..], &path_segs[1..]);
    }
    false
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

    let hint_lower = diff_or_summary_hint
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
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

        // 2. `cortex_code.sqlite` 1-hop SCIP symbol & neighbor file matches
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

            let sym_haystack = format!(
                "{} {} {}",
                nb.neighbor_symbol.to_ascii_lowercase(),
                nb.neighbor_display_name.to_ascii_lowercase(),
                nb.changed_symbol.to_ascii_lowercase()
            );
            for kw in &pack_sym_kw_lower {
                if sym_haystack.contains(kw.as_str()) {
                    concrete_score = concrete_score.saturating_add(20);
                    reasons.push(format!("scip_1hop_symbol:{kw}"));
                    break;
                }
            }
        }

        // 3. Diff or summary hint keywords
        if !hint_lower.is_empty() {
            for tag in &pack_tags_lower {
                if tag.len() >= 3 && hint_lower.contains(tag.as_str()) {
                    concrete_score = concrete_score.saturating_add(14);
                    reasons.push(format!("context_tag:{tag}"));
                }
            }
            for kw in &pack_sym_kw_lower {
                if kw.len() >= 3 && hint_lower.contains(kw.as_str()) {
                    concrete_score = concrete_score.saturating_add(16);
                    reasons.push(format!("context_symbol_kw:{kw}"));
                }
            }
        }

        // 4. `_genesis/constitution.yaml` `guardian_watch` & `:Axiom` alignment
        for gw in &constitution.expertise_map.guardian_watch {
            let gw_lower = gw.domain.to_ascii_lowercase();
            let domain_matches = pack
                .guardian_domains
                .iter()
                .any(|gd| gd.eq_ignore_ascii_case(&gw.domain) || gw_lower.contains(&gd.to_ascii_lowercase()))
                || pack_tags_lower
                    .iter()
                    .any(|t| t.len() >= 4 && gw_lower.contains(t.as_str()));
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
        let hay = format!(
            "{} {} {}",
            nb.neighbor_symbol.to_ascii_lowercase(),
            nb.neighbor_display_name.to_ascii_lowercase(),
            nb.changed_symbol.to_ascii_lowercase()
        );
        rule.match_symbols
            .iter()
            .any(|ms| !ms.is_empty() && hay.contains(&ms.to_ascii_lowercase()))
            || rule
                .match_path_globs
                .iter()
                .any(|g| nb.neighbor_file != "<external>" && glob_matches_path(g, &nb.neighbor_file))
    });

    let kw_matched = !diff_lower.is_empty()
        && rule
            .match_keywords
            .iter()
            .any(|kw| !kw.is_empty() && diff_lower.contains(&kw.to_ascii_lowercase()));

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

/// Run the full `3-Hop` Chess Critic pipeline (`AC-04.1`):
/// 1. Queries 1-hop SCIP symbol/file neighbors from `code_pool` (if available),
/// 2. Routes `packs` via [`route_packs_for_context`] (`<= 2` active packs),
/// 3. Generates grounded `3-Hop` candidate findings from active packs' rules/templates + merges
///    any `external_candidates`,
/// 4. Applies [`filter_critic_candidates`] (`confidence >= 0.75` and non-empty `hop_1..3` + `falsifiable_if`),
/// 5. Produces `PROVISIONAL` rule drafts strictly from accepted findings (`0` rejected leakage).
///
/// Namespace-scoped `3-Hop` Chess Critic (`#11`, `AC-04.1`).
pub fn evaluate_chess_critic_for_namespace(
    namespace: &str,
    packs: &[CortexPack],
    code_pool: Option<&SqlitePool>,
    constitution: &Constitution,
    changed_files: &[String],
    diff_text: Option<&str>,
    external_candidates: Vec<CriticFinding>,
) -> rusqlite::Result<CriticEvaluationReport> {
    let one_hop_neighbors = match code_pool {
        Some(pool) if !changed_files.is_empty() => {
            let conn = pool.acquire()?;
            query_one_hop_neighbors_for_files_scoped(
                &conn,
                namespace,
                "strictly_local",
                changed_files,
                32,
            )?
        }
        _ => Vec::new(),
    };
    evaluate_chess_critic_with_neighbors(
        packs,
        constitution,
        changed_files,
        diff_text,
        external_candidates,
        one_hop_neighbors,
    )
}

pub fn evaluate_chess_critic(
    packs: &[CortexPack],
    code_pool: Option<&SqlitePool>,
    constitution: &Constitution,
    changed_files: &[String],
    diff_text: Option<&str>,
    external_candidates: Vec<CriticFinding>,
) -> rusqlite::Result<CriticEvaluationReport> {
    let one_hop_neighbors = match code_pool {
        Some(pool) if !changed_files.is_empty() => {
            let conn = pool.acquire()?;
            query_one_hop_neighbors_for_files(&conn, changed_files, 32)?
        }
        _ => Vec::new(),
    };
    evaluate_chess_critic_with_neighbors(
        packs,
        constitution,
        changed_files,
        diff_text,
        external_candidates,
        one_hop_neighbors,
    )
}

fn evaluate_chess_critic_with_neighbors(
    packs: &[CortexPack],
    constitution: &Constitution,
    changed_files: &[String],
    diff_text: Option<&str>,
    external_candidates: Vec<CriticFinding>,
    one_hop_neighbors: Vec<ScipNeighborHit>,
) -> rusqlite::Result<CriticEvaluationReport> {

    let routing = route_packs_for_context_with_dropped(
        packs,
        changed_files,
        &one_hop_neighbors,
        constitution,
        diff_text,
    );
    let selected_packs = routing.selected;
    let dropped_packs = routing.dropped;

    let diff_lower = diff_text.map(str::to_ascii_lowercase).unwrap_or_default();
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
                rule_matches_changes(rule, changed_files, &one_hop_neighbors, &diff_lower);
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

        // If the pack itself was strongly routed (e.g., via 1-hop SCIP symbol or domain tag)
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

    Ok(CriticEvaluationReport {
        selected_packs,
        dropped_packs,
        one_hop_neighbors,
        accepted_findings: filtered.accepted,
        dropped_candidates: filtered.dropped,
        dropped_count: filtered.dropped_count,
        synthesized_rule_drafts,
    })
}

/// Namespace- and egress-scoped `.cortex-pack` enrichment for [`SteelmanChallengeResponse`] (`ADR-0003`):
/// queries `cortex_code.sqlite` 1-hop SCIP neighbors strictly within `(namespace, egress_mode)`
/// and surfaces both `active_pack_ids` (`<= 2`) and `dropped_pack_ids`.
pub fn enrich_steelman_with_packs_scoped(
    resp: &mut SteelmanChallengeResponse,
    packs: &[CortexPack],
    code_pool: Option<&SqlitePool>,
    constitution: &Constitution,
    changed_files: &[String],
    namespace: &str,
    egress_mode: &str,
) -> rusqlite::Result<()> {
    if packs.is_empty() {
        return Ok(());
    }
    let eff_egress = crate::retrieval::normalize_retrieval_egress(egress_mode);
    let neighbors = match code_pool {
        Some(pool) if !changed_files.is_empty() => {
            let conn = pool.acquire()?;
            query_one_hop_neighbors_for_files_scoped(
                &conn,
                namespace,
                eff_egress,
                changed_files,
                32,
            )?
        }
        _ => Vec::new(),
    };
    let routing = route_packs_for_context_with_dropped(
        packs,
        changed_files,
        &neighbors,
        constitution,
        Some(&resp.decision_summary),
    );
    resp.active_pack_ids = routing.selected.iter().map(|s| s.pack_id.clone()).collect();
    resp.dropped_pack_ids = routing.dropped.iter().map(|s| s.pack_id.clone()).collect();
    let mut blind_spots = Vec::new();
    for sel in &routing.selected {
        if let Some(pack) = packs.iter().find(|p| p.pack_id == sel.pack_id) {
            for bs in &pack.blind_spots {
                blind_spots.push(format!("[{}] {}", pack.pack_id, bs));
            }
        }
    }
    resp.pack_blind_spots = blind_spots;
    Ok(())
}

/// Backward-compatible wrapper around [`enrich_steelman_with_packs_scoped`] using fail-closed
/// `cloud_llm` egress when the caller does not pass an explicit workspace namespace/egress.
pub fn enrich_steelman_with_packs(
    resp: &mut SteelmanChallengeResponse,
    packs: &[CortexPack],
    code_pool: Option<&SqlitePool>,
    constitution: &Constitution,
    changed_files: &[String],
) -> rusqlite::Result<()> {
    enrich_steelman_with_packs_scoped(
        resp,
        packs,
        code_pool,
        constitution,
        changed_files,
        "",
        "cloud_llm",
    )
}
