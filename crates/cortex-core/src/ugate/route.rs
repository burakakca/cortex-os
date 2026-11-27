//! Asymmetric E5 cosine normalization, canonical tech-slot & stem extraction, `J_stem` Jaccard,
//! and deterministic 4-way U-Gate routing (`AC-02.1`, `AC-02.2`) calibrated for both real
//! `multilingual-e5-small` neural embeddings and `DeterministicEmbedder`.

use super::tr::normalize_native_tr_stem;
use super::units::{extract_canonical_unit_params, unit_params_conflict};
use super::{
    ClausePolarity, IngestOrigin, LanguageProfile, PragmaticVerdict, normalize_tr_lower,
    select_language_profile,
};
use crate::schema::Sensitivity;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Remove the `multilingual-e5-small` anisotropy floor (`0.72` -> `0.0`, `1.00` -> `1.0`):
/// `\hat{s}_{cos}(e, n_i) = max(0, (cos(v_e, v_{n_i}) - 0.72) / 0.28)`.
#[inline]
pub fn normalize_e5_anisotropic_cosine(raw_cos: f32) -> f32 {
    ((raw_cos - 0.72) / 0.28).clamp(0.0, 1.0)
}

/// Calibrate raw cosine similarity given an embedder's anisotropy baseline (`0.72` for Transformer
/// neural E5, `0.25` for static-table `PreadTableEmbedder`, `0.0` for `DeterministicEmbedder`).
#[inline]
pub fn calibrate_embedder_similarity(raw_cos: f32, anisotropy_baseline: f32) -> f32 {
    let denom = (1.0 - anisotropy_baseline).max(1e-6);
    ((raw_cos - anisotropy_baseline) / denom).clamp(0.0, 1.0)
}

fn canonicalize_tech_slot(stem: &str) -> Option<&'static str> {
    match stem {
        "redis" => Some("redis"),
        "postgres" | "postgresql" => Some("postgres"),
        "sqlite" | "sqlite3" => Some("sqlite"),
        "mysql" => Some("mysql"),
        "mongodb" | "mongo" => Some("mongodb"),
        "memcached" => Some("memcached"),
        "kafka" => Some("kafka"),
        "rabbitmq" => Some("rabbitmq"),
        "docker" => Some("docker"),
        "kubernetes" | "k8s" => Some("kubernetes"),
        "prometheus" => Some("prometheus"),
        "https" => Some("https"),
        "http" => Some("http"),
        "tls" => Some("tls"),
        "mtls" => Some("mtls"),
        "grpc" => Some("grpc"),
        "rest" => Some("rest"),
        "graphql" => Some("graphql"),
        "jwt" => Some("jwt"),
        "oidc" => Some("oidc"),
        "oauth" | "oauth2" => Some("oauth"),
        "cors" => Some("cors"),
        "aws" => Some("aws"),
        "gcs" => Some("gcs"),
        "rds" => Some("rds"),
        "sqs" => Some("sqs"),
        "sns" => Some("sns"),
        "kms" => Some("kms"),
        "dns" => Some("dns"),
        "webhook" => Some("webhook"),
        "cache" | "önbellek" | "onbellek" => Some("cache"),
        "sql" => Some("sql"),
        "fts5" => Some("fts5"),
        "scip" => Some("scip"),
        "uds" => Some("uds"),
        "mcp" => Some("mcp"),
        "tokio" => Some("tokio"),
        "rayon" => Some("rayon"),
        "blake3" => Some("blake3"),
        "idempotency" => Some("idempotency"),
        "timeout" => Some("timeout"),
        "ttl" => Some("ttl"),
        "wal" => Some("wal"),
        "rcu" => Some("rcu"),
        "bola" => Some("bola"),
        "rbac" => Some("rbac"),
        "nextjs" => Some("nextjs"),
        "nodejs" => Some("nodejs"),
        "nestjs" => Some("nestjs"),
        "express" => Some("express"),
        "serverless" | "sunucusuz" => Some("serverless"),
        "stateless" | "durumsuz" => Some("stateless"),
        _ => None,
    }
}

/// Extract canonical `T_tech` terms from `sentence` using `profile.strip_tech_affixes`.
pub fn extract_tech_terms(sentence: &str, profile: &dyn LanguageProfile) -> BTreeSet<String> {
    let mut tech = BTreeSet::new();
    let lower = normalize_tr_lower(sentence);
    if lower.contains("zaman aşım") || lower.contains("zaman asim") {
        tech.insert("timeout".to_string());
    }
    for raw_tok in sentence.split(|c: char| {
        c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '[' | ']' | '/' | ':')
    }) {
        if raw_tok.is_empty() {
            continue;
        }
        let stripped = profile.strip_tech_affixes(raw_tok);
        if stripped.starts_with("önbelle") || stripped.starts_with("onbelle") {
            tech.insert("cache".to_string());
            continue;
        }
        if let Some(canon) = canonicalize_tech_slot(&stripped) {
            tech.insert(canon.to_string());
        }
    }
    tech
}

/// Extract normalized content-word stems from `sentence` for `J_stem` Jaccard calculation.
pub fn extract_stem_set(sentence: &str, profile: &dyn LanguageProfile) -> BTreeSet<String> {
    const EN_STOPWORDS: &[&str] = &[
        "a", "an", "the", "in", "on", "at", "to", "for", "of", "with", "by", "from", "and", "or",
        "is", "are", "be", "been", "all", "every", "must", "shall", "should", "always",
    ];
    let mut stems = BTreeSet::new();
    for raw_tok in sentence.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                ',' | ';' | '.' | '!' | '?' | '(' | ')' | '[' | ']' | ':' | '"' | '“' | '”'
            )
    }) {
        if raw_tok.is_empty() {
            continue;
        }
        let stripped = profile.strip_tech_affixes(raw_tok);
        if stripped.is_empty() || stripped.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if let Some(canon_tech) = canonicalize_tech_slot(&stripped) {
            stems.insert(canon_tech.to_string());
            continue;
        }
        if profile.iso_code() == "tr" {
            let tr_stem = normalize_native_tr_stem(&stripped);
            if tr_stem.chars().count() >= 3 {
                stems.insert(tr_stem);
            }
        } else if !EN_STOPWORDS.contains(&stripped.as_str()) && stripped.chars().count() >= 3 {
            stems.insert(stripped);
        }
    }
    stems
}

/// Compute Jaccard similarity `|A ∩ B| / |A ∪ B|` (`0.0` if both empty).
pub fn jaccard_similarity(a: &BTreeSet<String>, b: &BTreeSet<String>) -> f32 {
    if a.is_empty() && b.is_empty() {
        return 0.0;
    }
    let inter = a.intersection(b).count();
    let union = a.union(b).count();
    if union == 0 {
        0.0
    } else {
        (inter as f32) / (union as f32)
    }
}

fn has_domain_signal(sentence: &str, stems: &BTreeSet<String>, tech: &BTreeSet<String>) -> bool {
    if !tech.is_empty() {
        return true;
    }
    if stems.len() >= 3 {
        let lower = normalize_tr_lower(sentence);
        const DOMAIN_MARKERS: &[&str] = &[
            "yasak", "zorunlu", "kural", "karar", "mimari", "servis", "sorgu", "veri", "veritaban",
            "oturum", "anahtar", "imza", "güvenlik", "yetki", "kiracı", "hata", "bağlantı", "işlem",
            "bellek", "dosya", "yol", "kuyruk", "sınır", "ortam", "üretim", "dağıtım", "politika",
            "şifrele", "doğrula", "günlük", "aşamalı", "must", "never", "forbidden", "mandatory",
            "enforce", "forbid", "prohibit", "require", "service", "query", "database", "session",
            "key", "auth", "payment", "tenant", "error", "connection", "transaction", "memory",
            "queue", "policy", "schema", "migration", "retry", "lock", "crate", "rust", "unsafe",
            "deploy", "production", "prod", "canary", "rollout", "pipeline", "cluster", "replica",
            "endpoint", "secret", "token", "pii", "sandbox",
        ];
        return DOMAIN_MARKERS.iter().any(|m| lower.contains(m));
    }
    false
}

fn evaluate_candidate_polarity(
    cand_prof: &dyn LanguageProfile,
    title: &str,
    body: &str,
) -> ClausePolarity {
    let title_t = title.trim();
    let body_t = body.trim();
    if title_t.is_empty() {
        return cand_prof.extract_main_clause_polarity(body_t);
    }
    if body_t.is_empty() {
        return cand_prof.extract_main_clause_polarity(title_t);
    }
    let title_pol = cand_prof.extract_main_clause_polarity(title_t);
    let body_pol = cand_prof.extract_main_clause_polarity(body_t);
    match (title_pol, body_pol) {
        (ClausePolarity::MutatingRevocation, _) | (_, ClausePolarity::MutatingRevocation) => {
            ClausePolarity::MutatingRevocation
        }
        (ClausePolarity::Negative, _) | (_, ClausePolarity::Negative) => ClausePolarity::Negative,
        (_, ClausePolarity::UnknownNeutral) => title_pol,
        _ => body_pol,
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct UGateCandidateMatch {
    pub uid: String,
    pub rowid_id: i64,
    pub title: String,
    pub body: String,
    pub iso_code: String,
    pub sensitivity: Sensitivity,
    pub s_hat_cos: f32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum UGateRoute {
    DropTentative,
    DropNoise,
    QuarantineProvisional {
        iso_code: String,
        polarity: ClausePolarity,
    },
    NoveltyQueue {
        polarity: ClausePolarity,
        max_s_hat_cos: f32,
        fills_new_tech_slot: bool,
    },
    ReinforceOnly {
        matched_uid: String,
        matched_rowid: i64,
        s_hat_cos: f32,
        j_stem: f32,
    },
    MutationQueue {
        target_uid: String,
        s_hat_cos: f32,
        j_stem: f32,
        reason: String,
    },
}

/// Deterministic 4-way U-Gate router (§3.3, `AC-02.1`, `AC-02.2`).
pub fn route_ugate_against_candidates(
    sentence: &str,
    iso_code: &str,
    origin: IngestOrigin,
    top_candidates: &[UGateCandidateMatch],
) -> UGateRoute {
    let profile = select_language_profile(iso_code);
    match profile.step0_pragmatic(sentence, origin) {
        PragmaticVerdict::DropTentative => return UGateRoute::DropTentative,
        PragmaticVerdict::QuarantineProvisional => {
            return UGateRoute::QuarantineProvisional {
                iso_code: profile.iso_code().to_string(),
                polarity: profile.extract_main_clause_polarity(sentence),
            };
        }
        PragmaticVerdict::PassToUGate => {}
    }

    let event_polarity = profile.extract_main_clause_polarity(sentence);
    if matches!(origin, IngestOrigin::AutoIngestHook)
        && event_polarity == ClausePolarity::UnknownNeutral
    {
        return UGateRoute::QuarantineProvisional {
            iso_code: profile.iso_code().to_string(),
            polarity: event_polarity,
        };
    }
    let event_tech = extract_tech_terms(sentence, profile.as_ref());
    let event_stems = extract_stem_set(sentence, profile.as_ref());
    let event_units = extract_canonical_unit_params(sentence);

    if !has_domain_signal(sentence, &event_stems, &event_tech) {
        return UGateRoute::DropNoise;
    }

    let max_s_hat = top_candidates
        .iter()
        .fold(0.0f32, |m, c| m.max(c.s_hat_cos));

    let mut existing_tech_union = BTreeSet::new();
    for cand in top_candidates.iter().take(5) {
        let cand_prof = select_language_profile(&cand.iso_code);
        let combined = format!("{}. {}", cand.title, cand.body);
        existing_tech_union.extend(extract_tech_terms(&combined, cand_prof.as_ref()));
    }
    let fills_new_tech_slot = !event_tech.is_empty() && !event_tech.is_subset(&existing_tech_union);

    if top_candidates.is_empty()
        || max_s_hat < 0.35
        || (max_s_hat < 0.45 && fills_new_tech_slot)
    {
        return UGateRoute::NoveltyQueue {
            polarity: event_polarity,
            max_s_hat_cos: max_s_hat,
            fills_new_tech_slot,
        };
    }

    let mut best_cand: Option<(&UGateCandidateMatch, f32, usize, String)> = None;
    let mut any_meaningful_overlap = false;

    for cand in top_candidates.iter().take(5) {
        let cand_prof = select_language_profile(&cand.iso_code);
        let cand_text = format!("{}. {}", cand.title, cand.body);
        let cand_polarity = evaluate_candidate_polarity(cand_prof.as_ref(), &cand.title, &cand.body);
        let cand_tech = extract_tech_terms(&cand_text, cand_prof.as_ref());
        let cand_stems = extract_stem_set(&cand_text, cand_prof.as_ref());
        let cand_units = extract_canonical_unit_params(&cand_text);

        let j_stem = jaccard_similarity(&event_stems, &cand_stems);
        let shared_tech_count = event_tech.intersection(&cand_tech).count();
        let same_lang = profile.iso_code() == cand_prof.iso_code();

        let polarity_matches = event_polarity != ClausePolarity::MutatingRevocation
            && cand_polarity != ClausePolarity::MutatingRevocation
            && event_polarity == cand_polarity;

        let tech_subset = event_tech.is_subset(&cand_tech);
        let units_conflict = unit_params_conflict(&event_units, &cand_units);
        let has_compatible_units =
            !event_units.is_empty() && !cand_units.is_empty() && !units_conflict;

        // Tier-1 (`s_hat >= 0.72`) allows cross-lingual (`!same_lang && shared_tech_count >= 1`).
        // Tier-2 (`0.55 <= s_hat < 0.72`) cross-lingual requires either `>= 2` shared tech concepts,
        // compatible canonical units, or higher semantic alignment (`s_hat >= 0.62`) so sharing
        // a single broad tech word alone (`Redis` pool cap vs `Redis` backups) never falsely
        // collapses unrelated rules into `ReinforceOnly`.
        let tiered_j_ok = if cand.s_hat_cos >= 0.72 {
            if same_lang {
                j_stem >= 0.25
            } else {
                shared_tech_count >= 1
            }
        } else if cand.s_hat_cos >= 0.55 {
            if same_lang {
                j_stem >= 0.45
            } else {
                shared_tech_count >= 2
                    || (shared_tech_count >= 1 && (cand.s_hat_cos >= 0.62 || has_compatible_units))
            }
        } else {
            false
        };

        if polarity_matches && tech_subset && !units_conflict && tiered_j_ok {
            return UGateRoute::ReinforceOnly {
                matched_uid: cand.uid.clone(),
                matched_rowid: cand.rowid_id,
                s_hat_cos: cand.s_hat_cos,
                j_stem,
            };
        }

        let is_low_overlap_mid_sim =
            cand.s_hat_cos < 0.72 && j_stem < 0.15 && shared_tech_count == 0;
        if !is_low_overlap_mid_sim {
            any_meaningful_overlap = true;
        }

        let reason = if !polarity_matches {
            format!("polarity_conflict({event_polarity:?} vs {cand_polarity:?})")
        } else if !tech_subset {
            "tech_slot_swap_or_expansion".to_string()
        } else if units_conflict {
            "canonical_unit_parameter_change".to_string()
        } else {
            format!("insufficient_j_stem({j_stem:.3})")
        };

        let replace = match &best_cand {
            None => true,
            Some((prev, prev_j, prev_st, _)) => {
                let prev_low = prev.s_hat_cos < 0.72 && *prev_j < 0.15 && *prev_st == 0;
                if prev_low && !is_low_overlap_mid_sim {
                    true
                } else if !prev_low && is_low_overlap_mid_sim {
                    false
                } else {
                    cand.s_hat_cos > prev.s_hat_cos
                }
            }
        };
        if replace {
            best_cand = Some((cand, j_stem, shared_tech_count, reason));
        }
    }

    if !any_meaningful_overlap {
        return UGateRoute::NoveltyQueue {
            polarity: event_polarity,
            max_s_hat_cos: max_s_hat,
            fills_new_tech_slot,
        };
    }

    let (top, top_j, _, reason) = best_cand.expect("non-empty candidates");
    UGateRoute::MutationQueue {
        target_uid: top.uid.clone(),
        s_hat_cos: top.s_hat_cos,
        j_stem: top_j,
        reason,
    }
}
