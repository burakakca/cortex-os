//! English [`LanguageProfile`] (`EnProfile`): Step 0 pragmatic filter preserving `_` inside code
//! identifiers, unpunctuated question filtering, negative-inversion Stage 2 precedence, SVO
//! conditional/sanction polarity extraction, and `-s`-protected English tech affix stripping.

use super::{
    ClausePolarity, IngestOrigin, LanguageProfile, PragmaticVerdict, trim_trailing_wrappers,
};

pub struct EnProfile;

fn find_en_leading_conditional_split(lower: &str) -> &str {
    // Edge Rule (e): `If A, B, or C, <main>` — find the closing comma before the main clause.
    let comma_positions: Vec<usize> = lower.match_indices(',').map(|(i, _)| i).collect();
    if comma_positions.is_empty() {
        return lower;
    }
    if comma_positions.len() == 1 {
        return lower[comma_positions[0] + 1..].trim();
    }

    const MAIN_STARTERS: &[&str] = &[
        "we ",
        "you ",
        "it ",
        "they ",
        "the system ",
        "the service ",
        "the server ",
        "the client ",
        "the caller ",
        "the request ",
        "services ",
        "clients ",
        "requests ",
        "queries ",
        "all ",
        "every ",
        "no ",
        "never ",
        "always ",
        "do not ",
        "don't ",
        "must ",
        "shall ",
        "reject ",
        "return ",
        "abort ",
        "deny ",
        "drop ",
        "use ",
        "fallback ",
        "retry ",
        "enforce ",
        "require ",
    ];

    for (idx_pos, &c_pos) in comma_positions.iter().enumerate() {
        let after = lower[c_pos + 1..].trim_start();
        if after.starts_with("or ") || after.starts_with("nor ") || after.starts_with("and ") {
            continue;
        }
        let has_later_or_clause = comma_positions[idx_pos + 1..].iter().any(|&later_c| {
            let later_after = lower[later_c + 1..].trim_start();
            later_after.starts_with("or ") || later_after.starts_with("nor ")
        });
        if has_later_or_clause {
            continue;
        }
        if MAIN_STARTERS.iter().any(|p| after.starts_with(p)) {
            return after;
        }
    }

    let last = *comma_positions.last().unwrap();
    lower[last + 1..].trim()
}

fn tokenize_en_words(lower: &str) -> Vec<&str> {
    lower
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '\'')
        .map(|w| w.trim_matches(|c: char| c == '\'' || c == '_'))
        .filter(|w| !w.is_empty())
        .collect()
}

fn has_uninverted_modal_question(lower: &str, phrase: &str) -> bool {
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find(phrase) {
        let start = search_from + rel;
        let prefix = lower[..start].trim_end();
        let neg_fronted = prefix.ends_with("never")
            || prefix.ends_with("nor")
            || prefix.ends_with("neither")
            || prefix.ends_with("not")
            || prefix.ends_with("circumstances");
        if !neg_fronted {
            return true;
        }
        search_from = start + phrase.len();
    }
    false
}

fn is_en_unpunctuated_question(words: &[&str]) -> bool {
    let Some(&first) = words.first() else {
        return false;
    };
    let second = words.get(1).copied().unwrap_or("");
    if second == "not" {
        return false;
    }
    match first {
        "does" | "did" | "is" | "are" | "was" | "were" | "why" | "how" | "which" | "who" => true,
        // Require an auxiliary/modal verb after `"where"` so declarative conditionals like
        // `"Where applicable, all services must enforce mTLS."` pass Stage 1 cleanly.
        "where" => matches!(
            second,
            "is" | "are" | "was" | "were" | "do" | "does" | "did" | "should" | "can" | "could"
                | "would" | "will" | "shall" | "have" | "has" | "had" | "must"
        ),
        "do" | "have" | "has" | "will" => {
            matches!(second, "we" | "you" | "they" | "i" | "any" | "all" | "our")
        }
        _ => false,
    }
}

impl LanguageProfile for EnProfile {
    fn iso_code(&self) -> &str {
        "en"
    }

    fn step0_pragmatic(&self, sentence: &str, origin: IngestOrigin) -> PragmaticVerdict {
        if !matches!(origin, IngestOrigin::AutoIngestHook) {
            return PragmaticVerdict::PassToUGate;
        }
        let lower = sentence.trim().to_ascii_lowercase();
        let unwrapped = trim_trailing_wrappers(&lower);
        let words = tokenize_en_words(&lower);

        // Stage 1 (FIRST): Explicit & unpunctuated questions / hypothetical inquiries (`DROP_TENTATIVE`).
        // Guard negative-fronted emphatic prohibitions (`"Never shall we..."`) from modal-question match.
        if unwrapped.ends_with('?')
            || is_en_unpunctuated_question(&words)
            || lower.contains("what if")
            || has_uninverted_modal_question(&lower, "should we")
            || has_uninverted_modal_question(&lower, "could we")
            || has_uninverted_modal_question(&lower, "must we")
            || has_uninverted_modal_question(&lower, "can we")
            || lower.contains("can a ")
            || lower.contains("can i ")
            || has_uninverted_modal_question(&lower, "shall we")
            || has_uninverted_modal_question(&lower, "would we")
            || lower.contains("wonder if")
            || lower.contains("wondering if")
            || lower.contains("do you think")
            || lower.contains("how about we")
            || lower.contains("suppose we")
        {
            return PragmaticVerdict::DropTentative;
        }

        // Stage 2 (SECOND): Normative override (`PASS` -> U-Gate).
        // Tokens preserve `_` so identifiers like `must_catch` never falsely match `must`.
        if lower.contains("must not")
            || lower.contains("shall not")
            || lower.contains("do not ")
            || lower.contains("strictly forbidden")
            || lower.contains("is forbidden")
            || lower.contains("are forbidden")
            || lower.contains("is prohibited")
            || lower.contains("are prohibited")
            || lower.contains("mandatory")
            || lower.contains("non-negotiable")
            || words
                .iter()
                .any(|&w| matches!(w, "must" | "never" | "shall" | "forbidden" | "don't"))
        {
            return PragmaticVerdict::PassToUGate;
        }

        // Stage 3 (THIRD): Temporary debugging / local workaround (`DROP_TENTATIVE`).
        if lower.contains("for now")
            || lower.contains("temporarily")
            || lower.contains("just to test")
            || lower.contains("quick hack")
            || lower.contains("quick workaround")
            || lower.contains("temporary workaround")
            || lower.contains("while debugging")
            || lower.contains("just for debugging")
            || lower.contains("for local testing")
        {
            return PragmaticVerdict::DropTentative;
        }

        // Stage 4 (FOURTH): Ambiguous / hedged / counterfactual English statements (`QuarantineProvisional`).
        let is_counterfactual_hypothetical = (lower.starts_with("assuming ")
            || lower.starts_with("if we "))
            && words.contains(&"would");
        if is_counterfactual_hypothetical
            || words.iter().any(|&w| {
                matches!(
                    w,
                    "maybe"
                        | "perhaps"
                        | "possibly"
                        | "probably"
                        | "might"
                        | "unclear"
                        | "unsure"
                        | "presumably"
                        | "tentatively"
                        | "tbd"
                )
            })
            || lower.contains("could be")
            || lower.contains("not sure")
            || lower.contains("not certain")
            || lower.contains("i think")
            || lower.contains("we think")
            || lower.contains("seems like")
            || lower.contains("to be decided")
            || lower.contains("depends on")
        {
            return PragmaticVerdict::QuarantineProvisional;
        }

        PragmaticVerdict::PassToUGate
    }

    fn extract_main_clause_polarity(&self, sentence: &str) -> ClausePolarity {
        let lower = sentence.trim().to_ascii_lowercase();
        let main = if lower.starts_with("if ")
            || lower.starts_with("unless ")
            || lower.starts_with("when ")
            || lower.starts_with("whenever ")
            || lower.starts_with("in case ")
            || lower.starts_with("provided that ")
            || lower.starts_with("even if ")
        {
            find_en_leading_conditional_split(&lower)
        } else if let Some(idx) = lower.find(", otherwise ") {
            &lower[..idx]
        } else if let Some(idx) = lower.find("; otherwise ") {
            &lower[..idx]
        } else if let Some(idx) = (!lower.starts_with("what if ")
            && !lower.contains("wonder if ")
            && !lower.contains("wondering if "))
        .then(|| {
            lower
                .find(" if ")
                .or_else(|| lower.find(" unless "))
                .or_else(|| lower.find(" in case "))
                .or_else(|| lower.find(" provided that "))
        })
        .flatten()
        {
            &lower[..idx]
        } else {
            lower.as_str()
        };

        let main_words = tokenize_en_words(main);

        if main.contains("deprecated")
            || main.contains("revoked")
            || main.contains("instead of")
            || main.contains("replaced by")
            || main.contains("superseded by")
            || main.contains("no longer used")
        {
            return ClausePolarity::MutatingRevocation;
        }

        // Logical double-negation permission (`"It is not forbidden to use Redis."` -> Affirmative).
        if main.contains("not forbidden")
            || main.contains("not prohibited")
            || main.contains("not disallowed")
            || main.contains("not banned")
        {
            return ClausePolarity::Affirmative;
        }

        let starts_bare_no = main_words.first() == Some(&"no") && !main.starts_with("no longer");

        if starts_bare_no
            || main.contains("must not")
            || main.contains("shall not")
            || main.contains("should not")
            || main.contains("do not")
            || main.contains("does not")
            || main.contains("did not")
            || main.contains("will not")
            || main.contains("is not")
            || main.contains("are not")
            || main.contains("not allowed")
            || main.contains("not permitted")
            || main_words.iter().any(|&w| {
                matches!(
                    w,
                    "never"
                        | "forbidden"
                        | "forbid"
                        | "forbids"
                        | "prohibited"
                        | "prohibit"
                        | "prohibits"
                        | "disallowed"
                        | "disallow"
                        | "disallows"
                        | "disabled"
                        | "banned"
                        | "ban"
                        | "bans"
                        | "avoid"
                        | "avoids"
                        | "cannot"
                        | "can't"
                        | "mustn't"
                        | "shouldn't"
                        | "don't"
                        | "doesn't"
                        | "didn't"
                        | "won't"
                        | "isn't"
                        | "aren't"
                )
            })
        {
            ClausePolarity::Negative
        } else {
            ClausePolarity::Affirmative
        }
    }

    fn strip_tech_affixes(&self, token: &str) -> String {
        const PROTECTED_S_STEMS: &[&str] = &[
            "redis",
            "postgres",
            "https",
            "kubernetes",
            "prometheus",
            "cors",
            "aws",
            "gcs",
            "rds",
            "sqs",
            "sns",
            "kms",
            "dns",
            "tls",
            "mtls",
            "nextjs",
            "nodejs",
            "nestjs",
            "express",
            "serverless",
            "stateless",
        ];

        let trimmed = token.trim_matches(|c: char| {
            !c.is_alphanumeric() && c != '\'' && c != '’' && c != '_' && c != '-'
        });
        let lower = trimmed.to_ascii_lowercase();
        let base = lower
            .strip_suffix("'s")
            .or_else(|| lower.strip_suffix("’s"))
            .or_else(|| lower.strip_suffix('\''))
            .or_else(|| lower.strip_suffix('’'))
            .unwrap_or(lower.as_str());

        let base_chars = base.chars().count();
        if base_chars <= 3
            || base.ends_with("ss")
            || base.ends_with("is")
            || base.ends_with("us")
            || PROTECTED_S_STEMS.contains(&base)
        {
            return base.to_string();
        }
        if base_chars > 4
            && let Some(stem) = base.strip_suffix("ies")
        {
            return format!("{stem}y");
        }
        base.strip_suffix('s').unwrap_or(base).to_string()
    }
}
