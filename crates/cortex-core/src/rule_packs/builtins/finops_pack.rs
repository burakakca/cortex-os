//! Built-in `finops-llm-guard` starter bundle: refactored `finops-llm` critic cartridge with
//! declarative `routing_guards` and `shareable` starter ADR (`ADR-0025` §3.1 & §4.1).

#![forbid(unsafe_code)]

use crate::critic::{CortexPack, parse_pack_str};
use crate::rule_packs::{PackAdrEntry, RULE_PACK_SCHEMA_VERSION, RulePackManifest};

const FINOPS_LLM_PACK_JSON: &str = r#"{
  "schema_version": "3.3.0",
  "pack_id": "finops-llm",
  "version": "3.3.0",
  "title": "LLM Token Economics, Egress Governance & Billing Idempotency Cartridge",
  "description": "3-Hop cost and egress critic for bounded agentic loops, fail-closed cloud_llm sensitivity filtering, and idempotent billing mutations.",
  "priority": 80,
  "domain_tags": [
    "finops", "llm", "token-economics", "cloud-egress", "runaway-cost",
    "billing", "payments", "quota", "rate-limit", "context-budget",
    "embeddings", "saas-cost"
  ],
  "guardian_domains": [
    "Inference Token Economics, Cloud Egress & Runaway SaaS Costs"
  ],
  "path_globs": [
    "billing/**", "**/billing/**", "payments/**", "**/payments/**",
    "llm/**", "**/llm/**", "inference/**", "embeddings/**",
    "egress/**", "prompts/**", "quota/**", "metering/**"
  ],
  "symbol_keywords": [
    "egress_mode", "cloud_llm", "token_budget", "max_tokens",
    "billing", "charge", "invoice", "embed", "quota"
  ],
  "axiom_refs": ["AX-001", "AX-002", "AX-003"],
  "blind_spots": [
    "Verify worst-case token multiplier: is active pack count capped at <= 2 and retry count capped at max_retries = 2?",
    "Verify fail-closed cloud_llm egress: can unverified env vars leak local_only context or trigger unbounded cloud calls?",
    "Verify billing/metering idempotency under network timeouts to prevent double charges."
  ],
  "hop_templates": [
    {
      "id": "FINOPS-001",
      "title": "Unbounded Agentic Inference Loop or Context Fan-Out Burn",
      "severity": "critical",
      "match_path_globs": ["llm/**", "**/llm/**", "inference/**", "prompts/**", "quota/**"],
      "match_keywords": ["chat_completion", "generate", "subagent", "prompt", "max_tokens"],
      "match_symbols": ["invoke_model", "run_agent_loop", "stream_completion", "token_budget"],
      "hop_1_trigger": "Model invocation or subagent loop executes without a hard max_tokens ceiling, cartridge cap (<= 2), and max_retries circuit breaker.",
      "hop_2_propagation": "Self-repair or recursive tool calls amplify prompt context linearly per turn across concurrent tenant sessions.",
      "hop_3_blast_radius": "Runaway SaaS inference spend, upstream provider rate-limit exhaustion, and p99 latency collapse across all tenants.",
      "falsifiable_if": "Invocation enforces a deterministic token budget, caps active domain packs at <= 2, and halts after max_retries = 2 (TOTAL_ATTEMPTS = 3).",
      "confidence": 0.88,
      "axiom_refs": ["AX-003"]
    },
    {
      "id": "FINOPS-002",
      "title": "Unfiltered Cloud LLM Egress of Sensitive or High-Volume Context",
      "severity": "critical",
      "match_path_globs": ["egress/**", "llm/**", "embeddings/**", "billing/**", "ai/**"],
      "match_keywords": ["egress_mode", "cloud_llm", "strictly_local", "local_only", "context"],
      "match_symbols": ["resolve_client_egress_mode", "recall_context", "pack_xml_context"],
      "hop_1_trigger": "Context assembly forwards workspace memory or code symbols to an external LLM endpoint without fail-closed cloud_llm filtering.",
      "hop_2_propagation": "Default-open environment parsing or oversized raw file dumps ship local_only nodes and redundant tokens over paid cloud egress.",
      "hop_3_blast_radius": "Confidential local_only architectural notes leak to third-party cloud providers while inflating per-request egress and token costs.",
      "falsifiable_if": "Client defaults fail-closed to cloud_llm unless strictly_local is verified, strips local_only sensitivity rows at SQLite/RRF layer, and bounds context payload size.",
      "confidence": 0.91,
      "axiom_refs": ["AX-002"]
    },
    {
      "id": "FINOPS-003",
      "title": "Non-Idempotent Paid API or Billing Charge Under Network Timeout",
      "severity": "critical",
      "match_path_globs": ["billing/**", "**/billing/**", "payments/**", "**/payments/**", "metering/**"],
      "match_keywords": ["stripe", "charge", "invoice", "capture_payment", "usage_meter"],
      "match_symbols": ["create_charge", "record_usage", "bill_tenant", "payment_webhook"],
      "hop_1_trigger": "Billing or paid third-party API handler triggers a monetary or metered mutation before persisting a deterministic idempotency token.",
      "hop_2_propagation": "Socket timeout after upstream commit causes caller or queue worker to replay the identical charge or metered batch.",
      "hop_3_blast_radius": "Customer double-charging, ledger reconciliation drift, and non-refundable external API cost leakage.",
      "falsifiable_if": "Every billing and paid API call passes a deterministic idempotency_key tied to the transaction ID and enforces explicit request timeouts.",
      "confidence": 0.93,
      "axiom_refs": ["AX-001"]
    }
  ],
  "critic_rules": [
    {
      "id": "FINOPS-001",
      "title": "Unbounded Agentic Inference Loop or Context Fan-Out Burn",
      "severity": "critical",
      "match_path_globs": ["llm/**", "**/llm/**", "inference/**", "prompts/**", "quota/**"],
      "match_keywords": ["chat_completion", "generate", "subagent", "prompt", "max_tokens"],
      "match_symbols": ["invoke_model", "run_agent_loop", "stream_completion", "token_budget"],
      "hop_1_trigger": "Model invocation or subagent loop executes without a hard max_tokens ceiling, cartridge cap (<= 2), and max_retries circuit breaker.",
      "hop_2_propagation": "Self-repair or recursive tool calls amplify prompt context linearly per turn across concurrent tenant sessions.",
      "hop_3_blast_radius": "Runaway SaaS inference spend, upstream provider rate-limit exhaustion, and p99 latency collapse across all tenants.",
      "falsifiable_if": "Invocation enforces a deterministic token budget, caps active domain packs at <= 2, and halts after max_retries = 2 (TOTAL_ATTEMPTS = 3).",
      "confidence": 0.88,
      "axiom_refs": ["AX-003"]
    },
    {
      "id": "FINOPS-002",
      "title": "Unfiltered Cloud LLM Egress of Sensitive or High-Volume Context",
      "severity": "critical",
      "match_path_globs": ["egress/**", "llm/**", "embeddings/**", "billing/**", "ai/**"],
      "match_keywords": ["egress_mode", "cloud_llm", "strictly_local", "local_only", "context"],
      "match_symbols": ["resolve_client_egress_mode", "recall_context", "pack_xml_context"],
      "hop_1_trigger": "Context assembly forwards workspace memory or code symbols to an external LLM endpoint without fail-closed cloud_llm filtering.",
      "hop_2_propagation": "Default-open environment parsing or oversized raw file dumps ship local_only nodes and redundant tokens over paid cloud egress.",
      "hop_3_blast_radius": "Confidential local_only architectural notes leak to third-party cloud providers while inflating per-request egress and token costs.",
      "falsifiable_if": "Client defaults fail-closed to cloud_llm unless strictly_local is verified, strips local_only sensitivity rows at SQLite/RRF layer, and bounds context payload size.",
      "confidence": 0.91,
      "axiom_refs": ["AX-002"]
    },
    {
      "id": "FINOPS-003",
      "title": "Non-Idempotent Paid API or Billing Charge Under Network Timeout",
      "severity": "critical",
      "match_path_globs": ["billing/**", "**/billing/**", "payments/**", "**/payments/**", "metering/**"],
      "match_keywords": ["stripe", "charge", "invoice", "capture_payment", "usage_meter"],
      "match_symbols": ["create_charge", "record_usage", "bill_tenant", "payment_webhook"],
      "hop_1_trigger": "Billing or paid third-party API handler triggers a monetary or metered mutation before persisting a deterministic idempotency token.",
      "hop_2_propagation": "Socket timeout after upstream commit causes caller or queue worker to replay the identical charge or metered batch.",
      "hop_3_blast_radius": "Customer double-charging, ledger reconciliation drift, and non-refundable external API cost leakage.",
      "falsifiable_if": "Every billing and paid API call passes a deterministic idempotency_key tied to the transaction ID and enforces explicit request timeouts.",
      "confidence": 0.93,
      "axiom_refs": ["AX-001"]
    }
  ],
  "routing_guards": {
    "exclude_path_globs": [
      "**/Cargo.toml", "**/Cargo.lock", "**/build.rs", "**/package.json",
      "**/pnpm-lock.yaml", "**/pyproject.toml", "**/go.mod", "**/go.sum",
      "**/CMakeLists.txt", "**/*tensor*", "**/*tensor*/**", "**/*embedder*",
      "**/*tokenizer*", "**/*quant*", "**/*ivf*", "**/*hnsw*", "**/*faiss*",
      "**/*onnx*", "**/*candle*", "**/*tract*", "**/*gguf*",
      "**/*safetensors*", "**/*rcu*", "**/*rcu*/**"
    ],
    "exclude_context_keywords": [
      "tensor", "offline", "local model", "local embed", "candle", "tract",
      "onnx", "gguf", "safetensors", "tokenizer", "quantiz", "hnsw", "ivf"
    ],
    "ambiguous_keywords": [
      "embed", "embeddings", "embedding", "model", "models",
      "token", "tokens", "inference"
    ],
    "require_any_signal": [
      "billing", "invoice", "charge", "charges", "stripe", "metering",
      "meter", "saas", "saas-cost", "cloud_llm", "egress_mode",
      "cloud-egress", "max_tokens", "token_budget", "chat_completion",
      "openai", "anthropic", "finops", "quota", "rate_limit", "rate-limit",
      "payment", "payments", "webhook", "spend", "cost", "api_key",
      "cloud egress", "llm api", "paid api", "token economics",
      "gemini api", "double charge", "runaway cost"
    ]
  },
  "blake3": "2fb2d79dd8dcb13f0218bdd2d0b2a2145551392a6b32ae7d9525428a9dc37eb2"
}"#;

const FINOPS_GUARD_ADR_MD: &str = r#"---
uid: ADR-PACK-FINOPS-001
title: "Bounded Agentic Token Budgets, Cloud Egress Filtering, and Idempotent Billing"
node_type: DECISION
reversibility: two_way_door
epistemic_status: PROVISIONAL
sensitivity: shareable
risk_tags:
  - finops
  - egress
---

# ADR-PACK-FINOPS-001: Bounded Agentic Token Budgets, Cloud Egress Filtering, and Idempotent Billing

## Context

Unbounded LLM retry loops, unfiltered `local_only` context egress, and non-idempotent payment or usage-metering calls cause runaway SaaS inference costs, customer double-charging, and unintended disclosure of local-only workspace notes.

## Decision

Install the `finops-llm` critic cartridge with declarative `routing_guards` so billing, metering, prompt, and cloud-egress changes enforce hard token ceilings, fail-closed `cloud_llm` sensitivity filtering, and deterministic idempotency keys without false-firing on offline local ML code.

## Alternatives Considered

1. **Hardcoding Pack-Specific Routing Exceptions in Core:** Rejected because pack routing rules belong declaratively inside each `.cortex-pack` cartridge under `routing_guards`.
2. **Post-Facto Cloud Billing Alerts Only:** Rejected because delayed billing alerts notify teams only after runaway loops have already exhausted quotas.

## Consequences

- Changes to billing, metering, egress, and cloud inference paths surface 3-hop FinOps blind spots automatically.
- Local offline tensor/embedder code remains noise-free unless an explicit SaaS or cloud-egress signal appears.

## Steelman Coverage

- **Mixed PRs touching both local ML and cloud APIs:** Declarative `routing_guards` only activate when all changed files match exclusion globs and zero explicit FinOps signals exist, so mixed PRs are never suppressed.
"#;

fn builtin_finops_llm_cartridge() -> CortexPack {
    parse_pack_str(FINOPS_LLM_PACK_JSON, "finops-llm.pack", true)
        .expect("builtin finops-llm.pack must verify cleanly")
}

pub(super) fn build_finops_llm_guard_pack() -> RulePackManifest {
    RulePackManifest {
        schema_version: RULE_PACK_SCHEMA_VERSION.to_string(),
        pack_id: "finops-llm-guard".to_string(),
        version: "1.1.0".to_string(),
        description: "LLM FinOps & egress governance starter pack bundling the declarative routing_guards finops-llm critic cartridge and starter ADR.".to_string(),
        tags: vec![
            "finops".to_string(),
            "llm".to_string(),
            "token-economics".to_string(),
            "egress".to_string(),
        ],
        signer_id: None,
        signature: None,
        rules: Vec::new(),
        adrs: vec![PackAdrEntry {
            uid: "ADR-PACK-FINOPS-001".to_string(),
            filename: "ADR-PACK-FINOPS-001.md".to_string(),
            markdown: FINOPS_GUARD_ADR_MD.to_string(),
        }],
        critic_packs: vec![builtin_finops_llm_cartridge()],
    }
}
