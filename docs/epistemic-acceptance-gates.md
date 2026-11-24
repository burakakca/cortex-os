# CORTEX-OS Epistemic Acceptance Gates & Team ADR Governance

- **Document Scope:** Epistemic Trust Tiers (`PROVISIONAL` -> `HUMAN_VERIFIED` -> `CONSTITUTIONAL`), `/dev/tty` 4-Digit PIN & WebAuthn UV, `ADR-0002` 4-Tier Scoped Access Grants (`cortex grant`), M-of-N Quorum, `policy.lock.json` Strictness Ratchet, `_genesis/maintainers.toml` Ed25519/SSHSIG & External ADR Lock, Signed Rule/ADR Cartridges, Tamper-Evident `BLAKE3` `audit_ledger`, Self-Hosted E2EE Relay Quarantine, Bilingual `U-Gate`, Hook/PR Gates (`EXIT 78/79/80`), `DOC-09..DOC-12`, and `cortex eval` Benchmarks
- **Product / Schema Version:** `v3.7.0` (`schema=3.3.0-FINAL`)
- **Navigation:** [Home (`README.md`)](../README.md) | [Security Hardening](./security-hardening-and-trust-boundaries.md) | [Architecture](./architecture-and-internals.md) | [Features & CLI Reference](./features-and-cli-guide.md) | [Integrations & Isolation](./integrations-and-isolation.md) | [Contributing](../CONTRIBUTING.md)

---

## 1. Epistemic Trust Hierarchy & Non-Self-Corroboration

CORTEX-OS separates *candidate observations* from *authoritative team knowledge* using three epistemic tiers enforced at both the CLI and SQLite `Migration v2` trigger layers:

| Epistemic Status | Who Can Create | Visibility & Egress | Promotion / Mutation Gate |
| :--- | :--- | :--- | :--- |
| **`PROVISIONAL`** | Agents (`cortex_teach_rule`), `Stop` transcript sync (`U-Gate`), unverified external PR ADRs | Quarantined (`local_only` by default) | Requires local human `/dev/tty` PIN (`cortex approve` — defaults to `local_only`, pass `--sensitivity shareable` to share) or valid maintainer `SSHSIG` (`cortex adr adopt`). |
| **`HUMAN_VERIFIED`** | Local human via `/dev/tty` (`cortex decide`, `cortex approve`, `cortex adr stamp --staged`) or verified maintainer signature | Defaults to `local_only`; opt in via `--sensitivity shareable\|public` for recall across all 5 harnesses | Protected by `Migration v2` `trg_nodes_guard_verified_insert` + `trg_nodes_guard_verified_hitl` (`target_rev_seq = OLD.rev_seq` single-use HITL token). |
| **`CONSTITUTIONAL`** | `cortex calibrate` (`_genesis/constitution.yaml`, `DIL-01..12`) | Anchors `cortex_steelman_challenge` and `cortex_socratic_explain` | Requires `MODIFY_CONSTITUTIONAL` HITL approval + protected governance path review (`EXIT 78`). |

### SQLite Structural Guarantees (`Migration v2`)
- **Zero Physical Deletes (`PHYSICAL_DELETE_FORBIDDEN`):** `DELETE FROM nodes` and `DELETE FROM edges` abort at the SQLite trigger layer; obsolete rules transition to `DEPRECATED` and surface in query-relevant `<revoked_decisions>` (`<= 20%` of context budget).
- **Verified `INSERT` & `UPDATE` HITL Guards (`Migration v2`):** `trg_nodes_guard_verified_insert` aborts raw `HUMAN_VERIFIED`/`CONSTITUTIONAL` inserts without a verified `INSERT:<uid>` attestation in `hitl_approvals`, and `trg_nodes_guard_verified_hitl` guards `namespace`, `node_type`, `rev_seq`, `title`, `body`, `reversibility`, `sensitivity`, `stage_status`, and `epistemic_status` updates against unauthorized mutation.
- **OS Peer Ancestry `origin_trace_id` Lock:** Both `McpBridgeConfig::effective_origin_trace_id` and `cortex serve`'s kernel peer-process ancestor walk (`/proc/<pid>/environ` on Linux, `sysctl` `KERN_PROCARGS2` on macOS, up to `8` hops, fail-closed on `Unverified`) bind `CORTEX_ORIGIN_TRACE_ID` so subagents cannot spoof `origin_trace_id: null` to call `cortex_teach_rule` (`-32001`) or elevate nodes.

---

## 2. Mandatory Physical `/dev/tty` 4-Digit Human Presence PIN (`tty_challenge.rs`), Ed25519 SSHSIG & Bound WebAuthn UV (`cortex ui`)

Every mutating human-authority CLI command—`cortex approve`, `cortex reject`, `cortex decide`, `cortex calibrate`, `cortex grant` (`approve`/`add`/`revoke`/`review`/`prune`), and `cortex adr` (`stamp`/`adopt`/`revoke`/`add`)—plus sensitive team/maintenance mutations (`cortex upgrade`, `cortex service install|uninstall`, `cortex rules pack install`, `cortex consolidate --stage`, `cortex sync push|shred`) blocks automated subagent sessions (`CORTEX_ORIGIN_TRACE_ID` non-empty -> `EXIT 78` / error), and local HITL promotion/rejection/grant approval requires physical human presence at a controlling terminal (`/dev/tty`) or hardware-backed WebAuthn user verification (`cortex ui`):

1. **Automated Subagent Rejection (`SelfCorroborationForbidden`):** If `CORTEX_ORIGIN_TRACE_ID` is non-empty in the environment (or detected in peer process ancestry over UDS), mutating approval, calibration, ADR import, rule-pack installation, consolidation staging, and relay push/shred commands abort immediately before opening `/dev/tty`.
2. **Mandatory Physical `/dev/tty` 4-Digit CSPRNG PIN & Zero Production Bypass:** `verify_human_tty_presence_for_db` opens `/dev/tty` strictly as a real character device (`O_RDWR | O_NOFOLLOW`), displays the action label and target summary alongside an unbiased 4-digit CSPRNG PIN from `/dev/urandom`, and compares the response in constant time. **Production binaries contain zero environment-variable or temp-DB test bypasses**; missing `/dev/tty` fails closed with `EXIT 78`.
3. **Ed25519 SSHSIG (`--sig` / `--sign-key`), Bound WebAuthn Level 2 UV & Raise-Only M-of-N Quorum (`hitl_approvals`):** `_genesis/maintainers.toml` (fail-closed `EXIT 78` on symlink/tamper/parse errors) enforces M-of-N distinct human reviewers (`quorum_one_way_door` defaults to `2` when `>= 2` active maintainers exist). `cortex approve` verifies Ed25519 SSHSIG signatures via `--sig` or `--sign-key`, ensures `--quorum <M>` can **only raise** (never lower) repository thresholds, and executes state transitions atomically inside `BEGIN IMMEDIATE`. In `cortex ui` (loopback-only, authenticated `GET/POST /api/*` via memory-only `X-Cortex-CSRF`/Bearer token), mutations accept bound WebAuthn Level 2 P-256 UV assertions or `/dev/tty` PIN. Each distinct approval or `cortex reject --reason` records `channel` (`tty_pin_verified`, `webauthn_verified`, `maintainer_sshsig`) in `hitl_approvals`.

---

## 3. Team ADR Governance & `_genesis/maintainers.toml` Verification

Teams share verified Architectural Decision Records through Git without trusting arbitrary external PR branches:

### 3.1 Maintainer Keyring (`_genesis/maintainers.toml`)
Maintainers register `ssh-ed25519` public keys in `_genesis/maintainers.toml` (`[[maintainers]]` entries with `id`, `name`, `role`, `pubkey`, and optional `revoked_after` timestamp).

### 3.2 `SSHSIG` Verification & Team Workflows
- **`cortex adr stamp --staged`:** Verifies staged `docs/adr/*.md` files (`O_NOFOLLOW` + partial-staging `MM` check) and records canonical `SHA-256` / `BLAKE3` digests.
- **Cryptographic Team Signature (`cortex_sig`):** `sync_markdown_file_readonly` verifies `cortex_sig` (`SSHSIG` via `ssh-keygen -Y verify` over canonical `(uid, stamped_blake3)`) against active keys in `_genesis/maintainers.toml`. Valid maintainer-signed ADRs are accepted directly as `HUMAN_VERIFIED`; unsigned or external PR modifications automatically downgrade to `PROVISIONAL`.
- **Team Lifecycle, Policy Ratchet & Registry Subcommands:**
  - `cortex init --template <strict|balanced|startup> --parent-policy <PATH> --write-policy-lock`: Applies monotonic strictness inheritance (`PolicyControls` ratchet rejecting child relaxations) and seals `_genesis/constitution.yaml` + `.cortex/rules/*.yml` `BLAKE3` digests in `policy.lock.json` (`EXIT 78` on drift).
  - `cortex adr add <SOURCE>`, `cortex adr lint [<PATH>]`, `cortex adr update`, `cortex adr audit`: Imports external/Git ADRs strictly into `PROVISIONAL` quarantine (`<= 64 KiB`, strips untrusted external stamps/signatures), checks for Trojan-Source Bidi controls and prompt injection, and verifies `_cortex/adr.lock` `BLAKE3` digests (`EXIT 78` on tamper).
  - `cortex adr adopt <PATH_OR_UID>`: Adopts a reviewed or maintainer-signed ADR into local `HUMAN_VERIFIED` memory.
  - `cortex adr revoke <UID_OR_PATH> --reason <STR>`: Deprecates an outdated decision cleanly (`ACTIVE -> DEPRECATED`) so agents receive `<revoked_decisions>` warnings instead of resurrecting it.
  - `cortex export-rule <UID>`, `cortex rules lint`, & `cortex rules pack verify|install <PACK>`: Exports shareable rules for Git PR review, validates `.cortex/rules/*.yml` cleanly, and verifies `<= 512 KiB` rule/ADR cartridges (**active maintainer signature required by default**; `--allow-unsigned` opt-in; `100%` `must_catch` + `0` `must_pass` false positives in `ast-grep-core`) while quarantining installed ADRs as `PROVISIONAL` (`CORTEX_ORIGIN_TRACE_ID` blocked with `EXIT 78`).
  - `cortex feedback [<UID>] [--from-sarif <SARIF_PATH>] [--useful|--noisy]`: Captures developer signal in `events.sqlite` or ingests dismissed/flagged `SARIF 2.1.0` findings into `PROVISIONAL` rule candidates via `outbox_queue`.
  - **Self-Hosted Sync, Audit & Consolidation Gates (`P2`):** `cortex audit verify|export` validates the contiguous `BLAKE3` hash chain in `events.sqlite` (`audit_ledger`, `EXIT 78` on gap/tamper; `O_NOFOLLOW` JSONL export); `cortex sync push|pull|shred` requires `https://` for non-loopback relays (`RELAY_CLEARTEXT_FORBIDDEN`), blocks `local_only` egress/ingress (`LOCAL_ONLY_EGRESS_FORBIDDEN`), enforces maintainer M-of-N signatures (including quorumed `RedactedTombstone` shreds), and branches split-brain edits to `<uid>::conflict::<8hex>` (`PROVISIONAL` + `pending_hitl_mutations`); `cortex consolidate` defaults to read-only dry-run and gates `--stage` against subagents (`EXIT 78`).

---

## 4. Bilingual (`EN` / `TR`) `U-Gate` Epistemic Filtering

Before any conversational utterance enters `cortex.sqlite`, `crates/cortex-core/src/ugate.rs` enforces deterministic epistemic filtering:

1. **Strict `Step 0` Gate (`1 -> 2 -> 3`):** Drops questions (`?`, `mi/mı/mu/mü`) and speculation (`acaba`, `what if`, `should we`), fast-tracks explicit mandates/prohibitions (`yasak`, `zorunlu`, `asla`, `must not`, `forbidden`, `never`), and filters transient remarks (`şimdilik`, `for now`, `temporarily`).
2. **6 SOV / SVO Polarity Rules & Unit Canonicalization:** Prevents false polarity inversion on Turkish agglutinative clauses and English subordinate clauses while normalizing units (`5s == 5000ms`, `2 MiB == 2097152 B`).
3. **4-Way `J_stem` Routing:** Routes novel rules to `PROVISIONAL` (`NoveltyQueue`), repeated confirmations to `ReinforceOnly`, contradictions to `MutationQueue` (awaiting `/dev/tty` HITL resolution), and ambiguous sentences to quarantine.

---

## 5. Live Hook, MCP & PR Acceptance Gates

| Gate Layer | Enforcement Mechanism | Outcome on Violation |
| :--- | :--- | :--- |
| **Protected Governance Paths** | POSIX `namei` parent-symlink guard + shell subtoken scanner across `PreToolUse` / `tool.execute.before` / `tool_call` and `ci-check --base` (`/_genesis/`, `/.cortex/`, `/.agents/`, `/.claude/`, `/.cursor/`, `/.opencode/`, `opencode.json`, `/.pi/`, `/profiles/`, `/scripts/`, `/.github/workflows/`, `/toolchains.lock.json`, `/AGENTS.md`, `.env*`) | `EXIT 78` (`POLICY_TAMPER_DETECTED`) unless `--policy-approved` in CI |
| **Agent Bypass Blocking (`GAP-02` / `GAP-07`)** | Shell command scanner rejects agent invocations of `cortex approve`, `cortex decide`, `cortex adr`, `cortex grant`, `cortex init`, `cortex bootstrap`, `cortex upgrade`, `cortex service`, and `gh pr edit` / `curl` carrying `cortex:policy-approved` or `cortex:suppression-approved` | `deny` (`POLICY_TAMPER_DETECTED`) — instructs agent to use MCP `cortex_request_access` for Tier-2 paths or ask the human operator |
| **Scoped Access Grants (`ADR-0002` / `DOC-12`)** | 4-Tier Deny-Overrides-Allow evaluation across `PreToolUse` & `Stop` (`TIER0` managed templates -> `cortex upgrade`, `TIER1` invariants never grantable, `TIER2_GRANTABLE` + `GitLocalWrite`, `TIER2_SENSITIVE_BREAK_GLASS` 5-guardrail single-file ephemeral); `DOC-12` audits `$CORTEX_HOME/grants/` permissions, `BLAKE3_keyed` MAC, overdue `> 90d` standing grants, and `HEAD`-bound `Stop` receipts | `EXIT 78` (`POLICY_TAMPER_DETECTED`) on ungranted access or MAC/permission tamper |
| **Zero Inline Suppressions** | Diff `+`-line scanner blocks `// cortex-ignore` and `// ast-grep-ignore` (pure `.md`/`.markdown` files exempt) | `EXIT 79` (`ci-check`) / `EXIT 80` (`orchestrate`) |
| **MCP Config Integrity (`DOC-09`)** | `O_NOFOLLOW` scan across `mcp_config.json`, `.mcp.json`, `opencode.json`, and `.pi/mcp.json` computing `BLAKE3` pin digests and flagging tool-poisoning / prompt-injection patterns | `DOC-09` failure (`EXIT 78`) |

---

## 6. Quantitative Benchmark Acceptance Gates (`cortex eval`)

Release readiness is continuously gated against three deterministic evaluation suites (`crates/cortex-cli` / `eval/`):

1. **`U-Gate` Precision/Recall Gate:** False Positive Rate `<= 5.0%` and False Negative Rate `<= 5.0%` (`n >= 200` bilingual EN/TR corpus).
2. **Hybrid Retrieval Quality Gate:** `MRR@5 >= 0.80` (`n >= 200` query corpus) with `Deprecated-Leakage == 0.00` and `<revoked_decisions>` bounded to `<= 20%` of the `1200`-token TR/EN BPE budget.
3. **`120`-PR Multi-Team Pilot Gate:** False Positive Rate `<= 5.0%` (**`1.64%` verified**), **`100%`** suppression and policy-tamper capture, and `Tier 1` memory `< 120 MB` RSS (`P95 <= 8s` warm local binary / `< 15s` CI container).
