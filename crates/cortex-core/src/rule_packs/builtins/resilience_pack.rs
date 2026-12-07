//! Built-in `distributed-resilience` starter bundle: bounded-queue reliability AST rule,
//! bundled hardened `distributed-sre` critic cartridge, and `shareable` starter ADR (`ADR-0025` §3.1).

#![forbid(unsafe_code)]

use crate::critic::{CortexPack, parse_pack_str};
use crate::rule_packs::{
    PackAdrEntry, PackAstFixture, PackAstRule, RULE_PACK_SCHEMA_VERSION, RulePackManifest,
};

const SRE_UNBOUNDED_CHANNEL_RS_YAML: &str = r#"id: "SRE-NO-UNBOUNDED-CHANNEL-RS"
language: "Rust"
severity: "error"
message: "Unbounded in-memory mpsc channels can cause OOM collapse under downstream stalls; use a bounded channel with backpressure."
files:
  - "**/*.rs"
rule:
  any:
    - pattern: "mpsc::unbounded_channel()"
    - pattern: "mpsc::unbounded_channel::<$$$TY>()"
    - pattern: "tokio::sync::mpsc::unbounded_channel()"
    - pattern: "tokio::sync::mpsc::unbounded_channel::<$$$TY>()"
"#;

const DISTRIBUTED_SRE_PACK_JSON: &str = r#"{
  "schema_version": "3.3.0",
  "pack_id": "distributed-sre",
  "version": "3.3.0",
  "title": "Distributed Systems Resilience, Lock-Safe Migrations & IPC Cartridge",
  "description": "3-Hop failure-chain critic for idempotency keys, explicit timeouts, lock-safe SQLite/PostgreSQL migrations, and bounded queues.",
  "priority": 90,
  "domain_tags": [
    "distributed-systems", "sre", "reliability", "migrations", "idempotency",
    "timeout", "retry-storm", "circuit-breaker", "lock-contention", "wal",
    "backpressure", "schema-evolution"
  ],
  "guardian_domains": [
    "Distributed Systems Reliability, Lock-Safe Migrations & Fault Isolation"
  ],
  "path_globs": [
    "migrations/**", "**/migrations/**", "db/**", "**/db/**",
    "sql/**", "queue/**", "worker/**", "webhook/**", "rpc/**",
    "ipc/**", "cache/**", "retry/**"
  ],
  "symbol_keywords": [
    "idempotency_key", "timeout", "retry", "migration", "transaction",
    "busy_timeout", "foreign_keys", "circuit_breaker", "singleflight", "wal_seq"
  ],
  "axiom_refs": ["AX-001", "AX-003"],
  "blind_spots": [
    "Check what happens when downstream stalls at p99: are timeout, bounded queue, and singleflight enforced?",
    "Check N-1 rolling deploy safety: does the schema migration acquire an exclusive table lock or drop columns in-place?",
    "Check retry idempotency: if the worker crashes after side-effect commit but before ack, is replay safe?"
  ],
  "hop_templates": [
    {
      "id": "SRE-001",
      "title": "Missing Idempotency Key and Explicit Timeout on Distributed Side Effect",
      "severity": "critical",
      "match_path_globs": ["webhook/**", "rpc/**", "queue/**", "worker/**", "ipc/**"],
      "match_keywords": ["webhook", "http_post", "send_request", "publish", "dispatch"],
      "match_symbols": ["idempotency_key", "send_webhook", "dispatch_job", "call_remote"],
      "hop_1_trigger": "Outbound network call or queue consumer executes a state-mutating side effect without an explicit timeout and deterministic idempotency_key.",
      "hop_2_propagation": "Transient upstream stall holds worker threads until pool exhaustion, while client retries re-execute unguarded mutations.",
      "hop_3_blast_radius": "Cascading thread-pool starvation across the service mesh combined with duplicate state transitions or double writes.",
      "falsifiable_if": "Outbound client enforces a bounded deadline (e.g. <= 5000 ms) and deduplicates retries via a persistent idempotency_key ledger.",
      "confidence": 0.91,
      "axiom_refs": ["AX-001"]
    },
    {
      "id": "SRE-002",
      "title": "Lock-Amplifying or Non-Reversible Database Schema Migration",
      "severity": "high",
      "match_path_globs": ["migrations/**", "**/migrations/**", "db/**", "**/db/**", "sql/**"],
      "match_keywords": ["alter table", "drop column", "drop table", "vacuum", "migration"],
      "match_symbols": ["run_migrations", "apply_ddl", "schema_upgrade", "wal_checkpoint"],
      "hop_1_trigger": "Migration executes an exclusive table rewrite, destructive column drop, or unbatched backfill on a live hot table.",
      "hop_2_propagation": "Exclusive DDL lock blocks concurrent read/write connections past busy_timeout while rolling deployment still runs N-1 binaries.",
      "hop_3_blast_radius": "Cluster-wide write outage and broken backward compatibility preventing safe rollback of the release.",
      "falsifiable_if": "Migration uses expand-and-contract additive phases verified against N-1 queries or executes on a bounded offline maintenance window.",
      "confidence": 0.89,
      "axiom_refs": ["AX-001"]
    },
    {
      "id": "SRE-003",
      "title": "Unbounded Retry Storm or Unbounded In-Memory Queue Growth",
      "severity": "high",
      "match_path_globs": ["queue/**", "worker/**", "retry/**", "cache/**", "rpc/**"],
      "match_keywords": ["unbounded_channel", "loop", "retry", "fanout", "backoff"],
      "match_symbols": ["retry_loop", "spawn_worker", "mpsc_unbounded", "singleflight"],
      "hop_1_trigger": "Worker retries failed operations immediately or buffers tasks in an unbounded channel without backpressure or singleflight coalescing.",
      "hop_2_propagation": "Partial downstream degradation multiplies request volume exponentially and inflates resident memory beyond container limits.",
      "hop_3_blast_radius": "OOM-killer termination loop across replicas and complete denial of recovery for the recovering downstream dependency.",
      "falsifiable_if": "Queue capacity is strictly bounded, concurrent identical work is deduplicated via singleflight, and retries enforce capped exponential backoff with jitter.",
      "confidence": 0.85,
      "axiom_refs": ["AX-001", "AX-003"]
    }
  ],
  "critic_rules": [
    {
      "id": "SRE-001",
      "title": "Missing Idempotency Key and Explicit Timeout on Distributed Side Effect",
      "severity": "critical",
      "match_path_globs": ["webhook/**", "rpc/**", "queue/**", "worker/**", "ipc/**"],
      "match_keywords": ["webhook", "http_post", "send_request", "publish", "dispatch"],
      "match_symbols": ["idempotency_key", "send_webhook", "dispatch_job", "call_remote"],
      "hop_1_trigger": "Outbound network call or queue consumer executes a state-mutating side effect without an explicit timeout and deterministic idempotency_key.",
      "hop_2_propagation": "Transient upstream stall holds worker threads until pool exhaustion, while client retries re-execute unguarded mutations.",
      "hop_3_blast_radius": "Cascading thread-pool starvation across the service mesh combined with duplicate state transitions or double writes.",
      "falsifiable_if": "Outbound client enforces a bounded deadline (e.g. <= 5000 ms) and deduplicates retries via a persistent idempotency_key ledger.",
      "confidence": 0.91,
      "axiom_refs": ["AX-001"]
    },
    {
      "id": "SRE-002",
      "title": "Lock-Amplifying or Non-Reversible Database Schema Migration",
      "severity": "high",
      "match_path_globs": ["migrations/**", "**/migrations/**", "db/**", "**/db/**", "sql/**"],
      "match_keywords": ["alter table", "drop column", "drop table", "vacuum", "migration"],
      "match_symbols": ["run_migrations", "apply_ddl", "schema_upgrade", "wal_checkpoint"],
      "hop_1_trigger": "Migration executes an exclusive table rewrite, destructive column drop, or unbatched backfill on a live hot table.",
      "hop_2_propagation": "Exclusive DDL lock blocks concurrent read/write connections past busy_timeout while rolling deployment still runs N-1 binaries.",
      "hop_3_blast_radius": "Cluster-wide write outage and broken backward compatibility preventing safe rollback of the release.",
      "falsifiable_if": "Migration uses expand-and-contract additive phases verified against N-1 queries or executes on a bounded offline maintenance window.",
      "confidence": 0.89,
      "axiom_refs": ["AX-001"]
    },
    {
      "id": "SRE-003",
      "title": "Unbounded Retry Storm or Unbounded In-Memory Queue Growth",
      "severity": "high",
      "match_path_globs": ["queue/**", "worker/**", "retry/**", "cache/**", "rpc/**"],
      "match_keywords": ["unbounded_channel", "loop", "retry", "fanout", "backoff"],
      "match_symbols": ["retry_loop", "spawn_worker", "mpsc_unbounded", "singleflight"],
      "hop_1_trigger": "Worker retries failed operations immediately or buffers tasks in an unbounded channel without backpressure or singleflight coalescing.",
      "hop_2_propagation": "Partial downstream degradation multiplies request volume exponentially and inflates resident memory beyond container limits.",
      "hop_3_blast_radius": "OOM-killer termination loop across replicas and complete denial of recovery for the recovering downstream dependency.",
      "falsifiable_if": "Queue capacity is strictly bounded, concurrent identical work is deduplicated via singleflight, and retries enforce capped exponential backoff with jitter.",
      "confidence": 0.85,
      "axiom_refs": ["AX-001", "AX-003"]
    }
  ],
  "blake3": "061ad9f1c3b488afdd88fc5627f014922907eca439111075f95075e38bbe9ee8"
}"#;

const DISTRIBUTED_RESILIENCE_ADR_MD: &str = r#"---
uid: ADR-PACK-SRE-001
title: "Bounded Backpressure Queues, Explicit Deadlines, and Lock-Safe Migrations"
node_type: DECISION
reversibility: two_way_door
epistemic_status: PROVISIONAL
sensitivity: shareable
risk_tags:
  - reliability
  - sre
---

# ADR-PACK-SRE-001: Bounded Backpressure Queues, Explicit Deadlines, and Lock-Safe Migrations

## Context

Unbounded in-memory queues, missing network deadlines, and exclusive DDL locks amplify minor downstream latency spikes into cluster-wide OOM crashes and multi-minute write outages.

## Decision

Forbid `mpsc::unbounded_channel` in Rust worker pipelines via Tier-1 AST enforcement and pair every migration, queue, and RPC change with the `distributed-sre` 3-hop resilience critic cartridge.

## Alternatives Considered

1. **Reactive Autoscaling Only:** Rejected because unbounded queues exhaust container RAM faster than horizontal pod autoscalers can provision healthy replicas.
2. **Manual Runbook Checklists:** Rejected because checklists drift from code changes touching queues, retries, and SQL migrations.

## Consequences

- Producers must choose explicit queue capacities and define backpressure or load-shedding behavior when queues fill.
- Database migrations and outbound RPCs receive automated 3-hop resilience review guidance.

## Steelman Coverage

- **Burst absorption:** Bounded channels sized to measured burst envelopes with explicit metrics provide predictable memory ceilings without hiding consumer stalls.
"#;

fn builtin_distributed_sre_cartridge() -> CortexPack {
    parse_pack_str(DISTRIBUTED_SRE_PACK_JSON, "distributed-sre.pack", true)
        .expect("builtin distributed-sre.pack must verify cleanly")
}

pub(super) fn build_distributed_resilience_pack() -> RulePackManifest {
    RulePackManifest {
        schema_version: RULE_PACK_SCHEMA_VERSION.to_string(),
        pack_id: "distributed-resilience".to_string(),
        version: "1.1.0".to_string(),
        description: "Reliability starter pack enforcing bounded Rust mpsc channels, bundled with the distributed-sre critic cartridge and starter ADR.".to_string(),
        tags: vec![
            "distributed-systems".to_string(),
            "sre".to_string(),
            "reliability".to_string(),
            "backpressure".to_string(),
        ],
        signer_id: None,
        signature: None,
        rules: vec![PackAstRule {
            id: "SRE-NO-UNBOUNDED-CHANNEL-RS".to_string(),
            language: "Rust".to_string(),
            yaml: SRE_UNBOUNDED_CHANNEL_RS_YAML.to_string(),
            must_catch: vec![
                PackAstFixture {
                    path: "src/queue.rs".to_string(),
                    content: "pub fn start() {\n    let (_tx, _rx) = mpsc::unbounded_channel();\n}\n".to_string(),
                },
                PackAstFixture {
                    path: "src/worker.rs".to_string(),
                    content: "pub fn start_typed() {\n    let (_tx, _rx) = tokio::sync::mpsc::unbounded_channel::<String>();\n}\n".to_string(),
                },
            ],
            must_pass: vec![PackAstFixture {
                path: "src/bounded.rs".to_string(),
                content: "pub fn start_bounded() {\n    let (_tx, _rx) = tokio::sync::mpsc::channel::<String>(256);\n}\n".to_string(),
            }],
        }],
        adrs: vec![PackAdrEntry {
            uid: "ADR-PACK-SRE-001".to_string(),
            filename: "ADR-PACK-SRE-001.md".to_string(),
            markdown: DISTRIBUTED_RESILIENCE_ADR_MD.to_string(),
        }],
        critic_packs: vec![builtin_distributed_sre_cartridge()],
    }
}
