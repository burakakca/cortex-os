# CORTEX-OS Workspace Governance Rules

Follow these non-negotiable safeguards across Google Antigravity (`agy`), Claude Code, Cursor, OpenCode, Pi, Codex, and all AI coding agents in this repository:

## Cognitive & Epistemic Gates
- **Irreversible (`one_way_door`):** Before arch/schema/auth/trust changes, call `cortex_steelman_challenge`, answer blind spots, draft `PROVISIONAL` ADR in `docs/adr/` (never edit sealed ADRs; see `cortex-adr-and-decisions`), await approval.
- **Unfamiliar Domains (`active_growth`):** Call `cortex_socratic_explain` to bridge `mastery` domains & SCIP symbols.
- **Standing Rules (`cortex_teach_rule`, primary):** Capture rules in any language via `cortex_teach_rule` (`PROVISIONAL`; optional `supersedes_uid`/`polarity_hint`); share `mutation_id` for `/dev/tty` `cortex approve <ID>`. Never claim `HUMAN_VERIFIED`.

## Tamper, Grants & Suppression Boundaries (`EXIT 78`/`79`/`80`)
- **Tier-1 Write-Denied:** `.cortex/**`, `_cortex/**`, `_genesis/**`, `.{agents,claude,cursor,opencode,pi,gemini}/**`, `{AGENTS,CLAUDE,GEMINI}.md`, `.mcp.json`, `opencode.json*`, `.container-use/**`, `toolchains.lock.json`, `policy.lock.json` (+ repo-custom tiers), CORTEX files (`cortex-ci.yml`, `.srt-settings.json`, `scip-macos-seatbelt.sb`, `cortex-*.sh`).
- **Tier-2A & Local Git:** Non-`cortex-ci.yml` `.github/workflows/**` & custom Tier-2A need `cortex_request_access` + `cortex grant approve <ID>`. Local Git (`add|commit|branch|switch -c|stash`) is workspace-allowed unless `policy.lock.json` locks `git_local_write_policy = "grant_required"`.
- **Read+Write-Denied Secrets:** Never read or write `.env*`, `~/.cortex/**`, `~/.gemini/{config/**,settings.json,oauth*}`, `~/.config/opencode/**`, `~/.pi/**`.
- **Zero Suppressions / CLI:** No `// cortex-ignore` / `// ast-grep-ignore`, mutating `cortex approve|decide|reject|adr|grant|policy|init|bootstrap|upgrade|service|calibrate` (RO `adr lint|audit` & `rules lint` OK), or `gh pr edit` labels. Stop on denials; see `cortex-workflow` & `cortex-diagnostics`.

## Repository Boundaries & Verification (`cortex-os`)
- **Branching (`RULE-BRANCH-OFF-MAIN`):** Before multi-file edits or ADR sealing, check the active Git branch; if on `main`, ask the human operator to switch to `feat/<slug>` or `fix/<slug>` first.
- **Read-Only Planning First:** Before non-trivial or multi-file code edits, spawn read-only planner/research agent(s) to inspect exact files, test/fixture dependencies, Tier-1/sealed-ADR boundaries, and mise.toml non-test LOC caps (zero growth on legacy monoliths), and produce a disjoint edit plan before writing.
- **Crate Boundaries & Zero-`unsafe`:** `unsafe` FFI/OS code is restricted strictly to `crates/cortex-sys` (Tier-1 protected in `policy.lock.json`). `crates/cortex-core` (domain kernel, SQLite/RCU/SCIP/Exocortex/AST/policy ratchet), `crates/cortex-admin` (admin query layer), and `crates/cortex-cli` (CLI, 6-harness hooks, `serve` daemon, `ci-check`, `doctor`, `upgrade`, `eval`, embedders) must enforce `#![forbid(unsafe_code)]`.
- **Runtime Tiers & Sealed Artifacts:** Preserve `CommandInitPolicy` (`StatelessZeroDb` / `SqliteOnlyZeroModel` / `LazyStatefulAllowed`), `ADR-0008` zero static stop-word lexicons, N-1 `policy.lock.json`/SQLite/manifest compatibility, byte-immutable sealed `docs/adr/ADR-0001..ADR-0023`, and locked `eval/policy-rules/raw-sql-ban.yml` (`ep05`).
- **Modularity Ratchet:** Run `mise run check-modularity` — new Rust files must stay `<= 800` non-test LOC (`<= 500` soft target) with zero growth on recorded legacy monolith baselines.
- **Build, Test & SSOT Gates:** Run `CORTEX_DISABLE_LOCAL_METRICS=1 cargo test --workspace --locked` (isolates live `~/.cortex/metrics.jsonl`), `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo check -p cortex-cli --no-default-features --locked`, `python3 scripts/docs-ssot-check.py`, `python3 scripts/check-historical-hashes.py`, and `cortex eval --embedder auto --json` (`mise run ci-fast` covers static gates).
