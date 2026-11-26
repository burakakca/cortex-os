---
uid: ADR-0004
title: Domain-scoped maintainer RBAC, veto policies, multi-signature Git ADRs, and uniform quorum enforcement
epistemic_status: HUMAN_VERIFIED
sensitivity: public
reversibility: one_way_door
cortex_stamp: 10e061711ab18d8bc4e7eb73e99203587423443d6668ed68d7a41a99ae6b1ecd
stamped_blake3: 10e061711ab18d8bc4e7eb73e99203587423443d6668ed68d7a41a99ae6b1ecd
stamped_at: 2026-11-26T10:18:57.558392000Z
---

# ADR-0004: Domain-Scoped Maintainer RBAC, Veto Policies, Multi-Signature Git ADRs & Uniform Quorum Enforcement

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `cortex_stamp`, `stamped_at`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Covers **only** the `one_way_door` governance authority and cryptographic contract: backward-compatible `scopes` and `[[approval_policies]]` in `_genesis/maintainers.toml`, multi-signature Git ADRs (`cortex_sigs`) with conditional `risk_tags` digest binding, domain-separated veto signatures (`cortex-adr-veto-v1` / `cortex-hitl-reject-v1`) with zero SQLite schema migrations, uniform fail-closed rejection of unsigned `/dev/tty` whenever `_genesis/maintainers.toml` exists (including quorum 1), and `cortex upgrade` compatibility. Non-irreversible (`two_way_door`) improvements (`calibrate`, `socratic_explain`, axiom sync, recursive `.cortex/rules/**`, ADR CLI ergonomics) and documentation updates remain strictly outside this ADR.
- **Steelman:** `cortex_steelman_challenge` run 2026-11-26 13:15 (+03:00), anchored to `ADR-0003` (`HUMAN_VERIFIED`) and prior revoked umbrella `DEC-49AF277CBD37`, with `Multi-Tenant Data Privacy, Cryptographic Lifecycle & Compliance (STRICT)`, `Inference Token Economics (HIGH)`, and `cartridge:distributed-sre` active. Every blind spot raised is answered in [Steelman coverage](#steelman-coverage).

## Context

`ADR-0003` separated the normative Enforcement Plane (L1–L3) from the personal Cognitive Plane (L4), sealed `_genesis/maintainers.toml` and `.cortex-pack/*.pack` under `policy.lock.json` v1.1, and wired live path context across hooks, MCP, and `.cortex-pack` routing. However, an audit of `crates/cortex-core` and `crates/cortex-cli` (`v3.7.1`) identified three structural authority and cryptographic gaps that remain open in multi-developer and multi-discipline repositories:

1. **Flat Maintainer Authority & Missing Domain Veto (`maintainers.rs`):**
   - `MaintainerEntry` (`crates/cortex-core/src/maintainers.rs:147-155`) stores `role` as an unconstrained metadata label with zero path scoping and zero policy enforcement: any active maintainer can approve any domain (e.g., a UI contributor approving `crates/auth/**` or `migrations/**`), and Security/Architecture leads have no cryptographically enforced veto or required-role gate.
   - `from_toml_str` (`maintainers.rs:388-401`) silently ignores unknown top-level keys (a typo such as `quorun_one_way_door = 2` silently degrades quorum).
2. **Single-Signature Ceiling on Git ADRs (`adr.rs`, `md_sync.rs`, `stateless_fallback/mod.rs`):**
   - `cortex adr stamp` (`crates/cortex-cli/src/adr.rs:300-322`) overwrites scalar `cortex_sig` and `cortex_signer`, preventing a second maintainer from co-signing a `one_way_door` ADR in Git.
   - `md_sync.rs:398` and `adr_site_cmd/render.rs:156-169` hard-cap ADR verification at a single signature (`required <= 1`), making quorum `>= 2` Git ADRs unverifiable via `md_sync` or `adr site`.
3. **Inconsistent Quorum-1 / Unsigned `/dev/tty` Enforcement Across Governance Surfaces:**
   - While `commands/governance/approve.rs:214-220` and `approve_tx.rs:92-112` strictly refuse unsigned `/dev/tty` whenever `_genesis/maintainers.toml` is present (even at quorum 1), six peer surfaces diverge fail-open:
     - `commands/governance/decide.rs:89-94` gates only `required > 1`, allowing unsigned `local_human_tty` promotion at quorum 1 even with `maintainers.toml`.
     - `commands/adr_sync.rs:132,228` gates only `required_quorum > 1`, omits `policy.lock.json`, falls back to unsigned `local_human_tty`, and re-hashes `parsed.body.trim()` (`L69`) instead of `stamped_blake3`; `adr_cmd.rs:295-298,482-484` (`adr adopt`/`revoke`) also omit `policy.lock.json`.
     - `tui/mod.rs:109-120,195-238` and `commands/governance/mod.rs:128-225` (`reject`) omit `policy.lock.json`, allow unsigned `local_human_tty` at quorum 1, count raw `hitl_approvals`, and ignore `maintainers.toml` on rejection.
     - `serve/rpc_admin/promote_verify.rs:249-275,290-295` allows unsigned `tty_pin` at quorum 1 with an unauthenticated `req_reviewer` and falls back to raw approval counts; `rpc_admin/mod.rs:254-263` hardcodes `required_quorum = 1` on reject.
     - `harnesses/stateless_fallback/mod.rs:94-153` verifies only a single `cortex_sig` and never checks `effective_quorum` or `policy.lock.json`.
     - `commands/adr_site_cmd/render.rs:156-169` omits `policy.lock.json` quorum floor.

## Decision

### 1. Backward-Compatible Domain-Scoped RBAC & Veto in `_genesis/maintainers.toml`

Extend `_genesis/maintainers.toml` (continuing zero-dependency TOML parsing in `crates/cortex-core/src/maintainers.rs`, `<= 64 KiB`, `O_NOFOLLOW | O_NONBLOCK` from `.git` root) with two additive, opt-in constructs:

1. **Optional `scopes` on `[[maintainers]]`:**
   ```toml
   [[maintainers]]
   id = "alice-sec"
   name = "Alice"
   role = "security"
   pubkey = "ssh-ed25519 AAAA..."
   scopes = ["crates/auth/**", "infra/**", "migrations/**"]
   ```
   - Omitted `scopes` defaults to repository-wide scope (`["**"]`), preserving 100% compatibility with existing `maintainers.toml` files.
   - Explicit empty `scopes = []`, blank entries, `..` traversal segments, NUL bytes, or `> 64` entries per maintainer are rejected fail-closed.

2. **Optional `[[approval_policies]]` tables:**
   ```toml
   [[approval_policies]]
   name = "auth-and-security-boundary"
   path_globs = ["crates/auth/**", "infra/**"]
   risk_tags = ["security", "one_way_door"]
   min_quorum = 2
   required_roles = ["security"]
   veto_roles = ["security", "architect"]
   ```
   - Bounded caps: `<= 64` `[[approval_policies]]` entries; `<= 64` items per `path_globs`, `risk_tags`, `required_roles`, `veto_roles`.
   - Fail-closed parser validation: reject unknown tables (only `[[maintainers]]` and `[[approval_policies]]` permitted), reject unknown keys in top-level (allowlist: `version`, `quorum_two_way_door`, `quorum_one_way_door`), `[[maintainers]]`, and `[[approval_policies]]`, reject duplicate policy `name`s, blank strings, and `min_quorum = 0`.
   - `policy.lock.json` remains `schema_version = "1.1"` (`maintainers_blake3` already hashes raw `_genesis/maintainers.toml` bytes). `compute_policy_lock` and `verify_policy_lock_nofollow` parse-validate `_genesis/maintainers.toml` whenever present so malformed RBAC/policy definitions fail closed before sealing or runtime use.

3. **Single Source-of-Truth Fail-Closed Policy Evaluator (`cortex-core`):**
   All governance surfaces (`md_sync`, `adr_sync`, `adr_cmd`, `approve`, `decide`, `tui`, `promote_verify`, `rpc_admin`, `stateless_fallback`, `adr_site`, `relay_sync`) delegate policy evaluation to one shared evaluator in `crates/cortex-core/src/maintainers.rs`:
   - **Policy matching (anti-bypass):** A policy `P` matches a decision target `(target_paths, target_risk_tags)` iff:
     1. `P.path_globs` is empty **OR** `target_paths` is empty *(unscoped/repo-wide decisions match all path-scoped policies — prevents omitting `path_globs` to dodge a security gate)* **OR** symmetric glob overlap `globs_overlap(p_glob, t_glob)` holds *(prevents widening an ADR to `**` to dodge `crates/auth/**`)*; **AND**
     2. `P.risk_tags` is empty **OR** intersects `target_risk_tags` *(union of explicit `risk_tags` plus implicit `"one_way_door"` / `"two_way_door"` / `"constitutional"` tags derived from metadata)*.
   - **Most-restrictive union across all matching policies `M`:**
     - `effective_min_quorum = base_quorum.max(policy_lock_quorum_floor).max(max_{P in M} P.min_quorum)` *(monotonic ratchet: policies can only tighten `policy.lock.json`, never relax it)*.
     - `effective_required_roles = union_{P in M} P.required_roles`.
     - `effective_veto_roles = union_{P in M} P.veto_roles`.
   - **Asymmetric maintainer scope eligibility & distinct-signer deduplication:**
     - A maintainer `m` is eligible for `target_paths` iff `m` is active at trusted wall-clock `now_iso` (never trusting frontmatter `signed_at`/`stamped_at`) AND either `m.scopes` is omitted/contains `"**"` OR for every `t in target_paths` there exists `s in m.scopes` that covers `t` without `t` being broader than `s` (unscoped global targets require global maintainers).
     - Verified approvals and vetoes are deduplicated strictly by cryptographically verified `maintainer_id` (`BTreeSet<String>`).
     - If active eligible maintainers cannot satisfy `effective_min_quorum` or every role in `effective_required_roles`, evaluation fails closed (`UNSATISFIABLE_QUORUM` / `MISSING_REQUIRED_ROLE`).
   - **Deny-Overrides-Allow Veto Precedence:**
     - Any single cryptographically verified veto from an active, scope-eligible maintainer whose `role` is in `effective_veto_roles` **unconditionally blocks** promotion/acceptance regardless of approval count.

### 2. Multi-Signature Git ADRs (`cortex_sigs`), Conditional `risk_tags` Binding & Domain-Separated Vetoes

1. **Additive YAML Frontmatter (`MarkdownFrontmatter` in `md_sync.rs`):**
   - Add `#[serde(default)] pub cortex_sigs: Vec<AdrSignatureEntry>` and `#[serde(default)] pub risk_tags: Vec<String>`, where `AdrSignatureEntry` contains `{ signer, sig, decision /* approve | veto, default approve */, signed_at?, reason? }`.
   - Retain legacy scalar `cortex_sig` and `cortex_signer` verbatim so all existing single-sig ADRs remain valid without re-stamping.
   - Emit `cortex_sigs` strictly as a YAML block sequence (`- signer: ...`) compatible with zero-dep `yaml_lite` (never flow maps). Cap parsed/verified entries at `MAX_ADR_SIGNATURES = 64` per ADR (pre-filtering unknown/revoked/duplicate signers before invoking `ssh-keygen` to prevent subprocess DoS).

2. **100% Backward-Compatible Bound Digest (`AdrSignedMetadata` in `maintainers.rs`):**
   - Add `pub risk_tags: &'a [String]` (`Default` -> `&[]`) to `AdrSignedMetadata`.
   - Append `risk_tags` inside `adr_frontmatter_bound_digest` **only when non-empty** (identical conditional-binding rule used for `path_globs` in `ADR-0003`), keeping digests for `ADR-0001`, `ADR-0002`, and `ADR-0003` bit-for-bit unchanged while preventing post-signing `risk_tags` tampering on tagged ADRs.

3. **Domain-Separated Cryptographic Payloads & Zero SQLite Schema Migrations:**
   - **Git ADR approve payload** *(unchanged)*: namespace `cortex-adr-v1`, payload `"cortex-adr-v1\nuid:{uid}\nstamped_blake3:{bound_digest}\n"`.
   - **Git ADR veto payload** *(new domain separator)*: namespace `cortex-adr-veto-v1`, payload `"cortex-adr-veto-v1\nuid:{uid}\nstamped_blake3:{bound_digest}\n"` — an approve signature can never be replayed as a veto or vice versa.
   - **HITL SQLite veto payload** *(new domain separator)*: namespace `cortex-hitl-reject-v1`, bound to `(mutation_id, target_uid, content_blake3, reviewer_id)`.
   - **Co-signing & idempotent upsert (`cortex adr stamp` / `cortex adr veto`):** If the ADR's `stamped_blake3` and `bound_digest` are unchanged, co-signing preserves existing verified signatures (retaining or migrating legacy `cortex_sig` without breaking existing signers) and idempotently upserts the caller's entry in `cortex_sigs` keyed by `signer`. If body or bound frontmatter changed, all stale signatures are cleared atomically before stamping.
   - **Zero SQLite migrations (`3.3.0-FINAL` frozen):** Signed HITL vetoes persist in existing `hitl_approvals` (`channel = "maintainer_veto_sshsig"` or `"webauthn_veto"`) and transition `pending_hitl_mutations.status = 'REJECTED'` inside an atomic transaction (`schema.rs:67,81,124`).

### 3. Uniform Quorum-1 / Unsigned `/dev/tty` Closure Across All Surfaces

Establish one non-negotiable invariant across every CLI, daemon, TUI, offline hook, and sync entry point:

| Workspace State | Unsigned `/dev/tty` PIN (`local_human_tty` / `tty_pin`) | Cryptographic Maintainer Signatures (`SSHSIG` / `WebAuthn`) |
| :--- | :--- | :--- |
| **`_genesis/maintainers.toml` PRESENT** | **NEVER** satisfies any quorum (including quorum 1) and **NEVER** authorizes approval, decision promotion, rejection/veto, ADR sync/adopt/revoke, or offline recall. | Required on every path, evaluated through the shared RBAC/policy/veto evaluator against trusted `now_iso` and `policy.lock.json` quorum floor. |
| **`_genesis/maintainers.toml` ABSENT** *(solo dev)* | Permitted **iff** `policy.lock.json` effective quorum floor `<= 1` (and no `required_roles` exist). Fails closed if `policy.lock.json` requires quorum `>= 2`. | N/A |

All divergent call sites (`decide.rs`, `adr_sync.rs`, `adr_cmd.rs`, `tui/mod.rs`, `governance/mod.rs`, `promote_verify.rs`, `rpc_admin/mod.rs`, `stateless_fallback/mod.rs`, `md_sync.rs`, `adr_site_cmd/render.rs`, and `relay_sync.rs`) are unified under this invariant, and `adr_sync.rs` hashes `stamped_blake3` / bound frontmatter digest consistently with `md_sync.rs` instead of re-hashing raw `parsed.body.trim()`.

### 4. `cortex upgrade` & Existing-Workspace Compatibility

- `_genesis/maintainers.toml` and `docs/adr/*.md` remain classified as `USER_DATA_PRESERVED` (`upgrade/catalog.rs:724-740,787-807`); `cortex upgrade` never overwrites or requires re-signing existing ADRs (`ADR-0001`..`ADR-0003`) or legacy `maintainers.toml` files.
- `policy.lock.json` stays `schema_version = "1.1"` (v1.0 workspaces continue upgrading cleanly via Phase 1's `AdditiveSchemaMigration` with backup & rollback).
- Any managed skill/rule template updates documenting `cortex_sigs` or `cortex adr veto` MUST record prior `v3.7.1` template hashes in `upgrade/catalog.rs` so existing workspaces classify cleanly as `SAFE_TEMPLATE_UPDATE`.

## Alternatives Considered

1. **Integrate an external policy DSL (OPA / Cedar / `CODEOWNERS` parser):** Rejected under `AX-003` — adds heavy external dependencies, creates dual-source-of-truth drift with `_genesis/maintainers.toml`, and expands the trusted computing base outside `policy.lock.json` `maintainers_blake3`.
2. **Allow unsigned `/dev/tty` fallback at quorum 1 when `maintainers.toml` exists:** Rejected — creates an asymmetric security cliff where `approve` fails closed while `decide`, `tui`, `adr_sync`, and `promote` allow unauthenticated local bypasses and spoofable `req_reviewer` identities.
3. **Bump `policy.lock.json` to `1.2` or add SQLite `v4` migration tables for vetoes and policy rules:** Rejected — `policy.lock.json` v1.1 already cryptographically binds `_genesis/maintainers.toml` via `maintainers_blake3`, and SQLite `hitl_approvals` + `pending_hitl_mutations.status = 'REJECTED'` already represent signed vetoes with zero table-locking migrations.

## Consequences

- **Positive:** Teams gain real multi-discipline authority boundaries (`scopes`, `required_roles`, `veto_roles`), genuine multi-maintainer Git ADR co-signing (`cortex_sigs`), and zero-bypass cryptographic enforcement across all 10 governance surfaces without breaking solo developers, legacy `maintainers.toml`, sealed `ADR-0001`..`ADR-0003`, `policy.lock.json` v1.1, SQLite `3.3.0-FINAL`, or `cortex upgrade`.
- **Trade-offs:**
  - Teams that commit `_genesis/maintainers.toml` must always present a valid maintainer signature (`--signer` + `--sign-key` or WebAuthn) even for `two_way_door` (quorum-1) actions across `decide`, `tui`, `adr sync`, `reject`, and `promote`.
  - Unscoped repo-wide ADRs (empty `path_globs`) trigger all path-scoped `[[approval_policies]]` and require global maintainers, nudging teams to declare explicit `path_globs` on domain-specific ADRs.
  - Repositories using invalid/typo top-level keys in `_genesis/maintainers.toml` (such as deprecated `quorum = 2`) will now fail closed with an explicit error directing them to `quorum_two_way_door` / `quorum_one_way_door`.

## Steelman Coverage

Every blind spot returned by `cortex_steelman_challenge` (including `cartridge:distributed-sre` and prior failure anchor `DEC-49AF277CBD37`) is explicitly bound:

1. **Irreversibility & Failure Blast Radius (`AX-001`):** Strictly additive schema with zero SQLite migrations (`3.3.0-FINAL`), zero `policy.lock.json` version bump (`1.1`), and bit-for-bit digest stability for `ADR-0001`..`ADR-0003`. Rollback requires only removing opt-in `scopes`/`[[approval_policies]]`/`cortex_sigs` entries with zero database or lockfile corruption. Scope is strictly atomic (`one_way_door` authority contract only), avoiding the multi-phase bundling failure of revoked `DEC-49AF277CBD37`.
2. **Security, Multi-Tenant Isolation & Compliance (`STRICT` Guardian + `ADR-0003`):** Closes all 6 quorum-1 unsigned-TTY bypasses across CLI/TUI/RPC/offline fallback; prevents scope-omission and glob-widening bypasses via unscoped-matches-all + symmetric overlap + asymmetric maintainer containment; separates approve vs. veto cryptographic namespaces (`cortex-adr-v1` vs. `cortex-adr-veto-v1`, `cortex-hitl-reject-v1`); evaluates `revoked_after` strictly against trusted `now_iso`; deduplicates strictly by verified `maintainer_id`; binds `risk_tags` into `adr_frontmatter_bound_digest`.
3. **Premature Abstraction & Operational Economics (`AX-003` + `HIGH` FinOps Guardian):** Grounded in 3 proven production needs (multi-discipline security veto & domain ownership, multi-sig Git ADRs blocked by single-sig overwrite, and 6 audited quorum-1 bypasses). Zero new crates/DSLs; strict resource caps (`64 KiB` TOML, `<= 64` policies/scopes/globs/signatures); zero added LLM tokens on hot recall (`cortex_sigs` stripped from recall body).
4. **Downstream Stalls at p99 (`distributed-sre`):** Pre-filters unknown, revoked, duplicate, and scope-ineligible signers *before* spawning `ssh-keygen -Y verify`; enforces `MAX_ADR_SIGNATURES = 64` and bounded subprocess timeouts so malformed or adversarial ADRs cannot stall `md_sync` or offline hooks.
5. **N-1 Rolling Deploy Safety (`distributed-sre`):** Zero SQLite DDL, zero exclusive table locks, zero column drops. Legacy `maintainers.toml`, `policy.lock.json` v1.1, and single-sig ADRs remain N/N-1 compatible; `cortex upgrade` preserves user governance artifacts and historical template hashes cleanly.
6. **Retry Idempotency (`distributed-sre`):** `cortex adr stamp`/`veto` upserts deterministically by `signer` when bound digest is unchanged (clearing stale signatures atomically on content change); SQLite HITL approval/veto transactions and `relay_sync` deduplicate by verified `maintainer_id` so crash-before-ack retries are strictly idempotent.
