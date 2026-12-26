---
uid: ADR-20261226-64B33E
title: Loopback cortex ui single-use 60-second bootstrap nonce exchange (POST /api/auth/bootstrap)
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-26
review_horizon_days: 180
assumptions:
  - "`cortex ui` remains strictly loopback-bound (`127.0.0.1`, `localhost`, or `::1`), `MutatingForbidden` in agent shells (`ADR-0022`), and subagent-quarantined via `ensure_human_non_subagent_process(\"cortex ui\")`."
  - "`ADR-20261224-10203A` §3 `H12` `local_only` browser isolation (`local_endpoint_verified: false` by default) remains unconditionally in force across all existing HTTP API routes (`/api/hitl`, `/api/nodes`, `/api/rules`); browser DOMs never receive unredacted `local_only` node bodies or pending HITL content."
  - "Possessing `X-Cortex-CSRF` authorizes authenticated read/challenge access to the loopback console only and NEVER by itself authorizes any HITL approval or rejection, which still requires a bound 60-second `PromoteChallengeStore` challenge plus controlling `/dev/tty` 4-digit PIN (solo quorum 1 when `_genesis/maintainers.toml` is absent) or cryptographic WebAuthn Level 2 `UP & UV` / Ed25519 SSHSIG verification (`ADR-0004`)."
revisit_if:
  - "A future multi-tab workflow requires refreshing or re-minting a second one-time login link on operator `/dev/tty` demand without restarting `cortex ui`."
  - "Browser `navigator.credentials.get` WebAuthn approval requires one-click `http://localhost:<port>` bootstrap delivery, which requires evaluating dual-stack `127.0.0.1` + `[::1]` binding against same-host `localhost` port squatting instead of printing numeric `127.0.0.1` / `[::1]`."
  - "A future ADR introduces an explicit opt-in local-only viewing mode for `cortex ui`, which must independently amend `ADR-20261224-10203A` §3 and re-evaluate browser-extension threat boundaries."
path_globs:
  - "crates/cortex-cli/src/ui/http/**"
  - crates/cortex-cli/src/ui/assets.rs
  - crates/cortex-cli/src/ui/mod.rs
risk_tags:
  - security
  - auth
  - privacy
  - one_way_door
cortex_stamp: 9bb7625cf2956f04c4295270dafd77648698a4001e683dd0b9ec7350ab6375b6
stamped_blake3: 9bb7625cf2956f04c4295270dafd77648698a4001e683dd0b9ec7350ab6375b6
stamped_at: 2026-12-26T10:45:24.294463000Z
cortex_bound_blake3: 489eeec0be85b0b2614a444abdbfe994346aacbda16f2f369242d1772b703d89
---

# ADR-20261226-64B33E: Loopback `cortex ui` Single-Use 60-Second Bootstrap Nonce Exchange (`POST /api/auth/bootstrap`)

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` HTTP authentication-exchange contract for the loopback-only `cortex ui` web console (`0` CLI flag additions to `UiArgs` and `0` `ADR-0022` changes; `0` relaxation of `ADR-20261224-10203A` §3 `H12` `local_only` browser redaction; `0` relaxation of `ADR-0004` / WebAuthn / `/dev/tty` PIN HITL approval gates; `0` SQLite DDL migrations, `policy.lock.json` changes, or `managed.lock.json` changes; `0` new external Cargo dependencies; `0` `unsafe` code; `0` edits to sealed ADRs). General web dashboard layout, review drawers, modals, and non-auth dashboard tabs remain `two_way_door` presentation concerns outside this contract.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `suggested_adr_uid: ADR-20261226-64B33E`, `requires_checklist_coverage: true`, `active_pack_ids: ["rust-governance-kernel"]`, anchored to `AX-001`, `AX-002`, `AX-003`, `ADR-20261224-10203A`, `ADR-0001`, superseded `ADR-0002` -> `ADR-20261223-812C58`, and SCIP 1-hop callers `admin_cmd` / `run_ui_cli_impl`), followed by a confined `draft_adr_path` pre-seal audit and an independent unprimed adversarial review prior to human `/dev/tty` sealing. Every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

The loopback `cortex ui` HTTP server authenticates every `/api/*` request with a process-ephemeral 256-bit `X-Cortex-CSRF` token printed exclusively to operator stdout and held in browser JavaScript closure memory (never in HTML, cookies, or Web Storage). While manual copy-paste into the console's token input box is secure, requiring operators to manually copy a 64-character hex secret on every startup creates unnecessary daily friction.

Embedding the reusable `X-Cortex-CSRF` token directly in a clickable URL fragment (`#csrf=<token>`) is **rejected** because browsers persist URL fragments into synced history, tab-restore databases, and extension URL observers *before* client JavaScript executes `history.replaceState(...)`, turning a process-lifetime bearer secret into a durable history artifact.

Exchanging a separate, **single-use, 60-second TTL bootstrap nonce** over `POST /api/auth/bootstrap` eliminates manual copy-paste on initial launch while keeping any captured history URL cryptographically dead immediately after first load (and unconditionally after 60 seconds). Because this carves out one pre-CSRF `/api/*` exchange endpoint, adds browser-isolation headers (`Cross-Origin-Opener-Policy`, `Sec-Fetch-Site` checks on `GET /` and `GET /app.js`), tightens loopback binding, and returns the session `X-Cortex-CSRF` token in an HTTP JSON response body for the first time, it crosses an irreversible (`one_way_door`) authentication trust boundary and must be governed as an explicit sealed contract.

## Decision

### 1. Strict Loopback Binding, Independent CSPRNG Secrets & Stdout-Only Fragment Delivery (`ui/http/mod.rs`)

1. **Exact Loopback Bind Surface (`validate_loopback_bind_addr`):** Restrict bind hosts strictly to `127.0.0.1` (`Ipv4Addr::LOCALHOST`), `localhost` (resolved to `127.0.0.1`), and `::1` / `[::1]` (`Ipv6Addr::LOCALHOST`) — rejecting non-canonical `127.0.0.2..127.255.255.254` addresses so bound sockets, printed URLs, `Host`/`Origin` allowlists, and WebAuthn origin checks stay 100% consistent.
2. **Two Distinct 256-Bit CSPRNG Secrets:** At `start_ui_server`, generate two independent 32-byte (`64` lowercase ASCII hex, `[0-9a-f]{64}`) secrets from `/dev/urandom` opened with `O_NOFOLLOW | O_NONBLOCK`:
   - `csrf_token`: process-ephemeral session token for all authenticated `GET` and `POST /api/*` routes.
   - `bootstrap_nonce`: single-use, 60-second TTL startup exchange nonce held solely in an in-memory `BootstrapNonceStore` (omitting `#[derive(Debug)]` so secret material is never formatted into debug logs). Neither secret is ever persisted to disk, logged to SQLite, or embedded in `GET /` HTML or `GET /app.js`.
3. **Stdout-Only Delivery, Exact Numeric Origin Formatting & Zero Browser Auto-Spawn:** Print the listening origin, a one-time clickable fragment URL `<origin>/#bootstrap=<bootstrap_nonce>`, and the manual fallback `X-Cortex-CSRF` token exclusively to operator stdout:
   - Format IPv4 loopback as `http://127.0.0.1:<port>` and IPv6 loopback accurately with brackets as `http://[::1]:<port>`.
   - Single-stack binds intentionally print exact numeric `127.0.0.1` or `[::1]` (even when invoked with `--host localhost`) to prevent dual-stack same-port `localhost` squatting by another local user on the opposite IP family; operators using browser WebAuthn (`rpId: "localhost"`) navigate to `http://localhost:<port>` and paste `X-Cortex-CSRF` from stdout.
   - `cortex ui` MUST NEVER spawn `open`, `xdg-open`, or any external browser command with `#bootstrap=<nonce>` in process `argv` (preventing `/proc/<pid>/cmdline` / `ps` exposure).
   - The bootstrap nonce MUST be carried strictly in the client-only URL fragment (`#bootstrap=...`), NEVER in a query parameter (`?bootstrap=...`), so it is never transmitted on HTTP `GET /` request lines, proxy logs, or `Referer` headers.

### 2. Sole Pre-CSRF Exemption, Confused-Deputy Isolation & Fail-Closed Pre-Store Request Guards (`ui/http/mod.rs`, `ui/http/parser.rs`, `ui/http/bootstrap.rs`)

1. **Sole Exempt Route (Exact Target Match, Zero Query String, Zero CORS Headers):**
   - The sole pre-CSRF exemption is strictly `method == "POST" && target == "/api/auth/bootstrap"` (exact request-target match with zero query string; `POST /api/auth/bootstrap?anything` does NOT qualify and hits the standard `/api/*` auth gate -> `401`/`403`).
   - Every non-`POST` method (`GET`, `HEAD`, `OPTIONS`, `PUT`, `DELETE`) targeting `/api/auth/bootstrap` (with or without query string) MUST pass through the standard `/api/*` auth gate (`401 UNAUTHORIZED` when token is absent; `403 INVALID_CSRF` when token is invalid) and, when validly authenticated, MUST be intercepted *before* `handle_get_route` to return `405 METHOD_NOT_ALLOWED` without opening `AdminReadStore` or touching `BootstrapNonceStore`.
   - Responses MUST NEVER emit any `Access-Control-Allow-*` CORS headers (`OPTIONS /api/auth/bootstrap` fails closed at `401` with zero CORS headers).
   - Every other `GET /api/*` and `POST /api/*` route continues to enforce constant-time `X-Cortex-CSRF` / `Authorization: Bearer` authentication (`401` missing, `403` invalid).
2. **Cross-Origin Confused-Deputy Isolation on `GET /` & `GET /app.js`:**
   - Emit `Cross-Origin-Opener-Policy: same-origin` on every HTTP response (`write_http_response` and `write_json_err_async`), severing any cross-origin `window.open(...)` `WindowProxy` handle so an untrusted page cannot hold or repeatedly re-navigate a console tab.
   - Whenever `Sec-Fetch-Site` is present on `GET /`, its trimmed ASCII-lowercase value MUST be `"none"` or `"same-origin"` (rejecting `"cross-site"` and `"same-site"` with `403 FORBIDDEN_FETCH_SITE` before returning `INDEX_HTML`), preventing an untrusted website from opening `http://127.0.0.1:<port>/?n#bootstrap=<bogus>` and abusing `APP_JS` as a same-origin deputy to burn bootstrap lockout strikes.
   - Whenever `Sec-Fetch-Site` is present on `GET /app.js`, its trimmed ASCII-lowercase value MUST be `"same-origin"` -> else `403 FORBIDDEN_FETCH_SITE`.
3. **Strict Pre-Store Guard Ordering on `POST /api/auth/bootstrap`:** Before reading, comparing, or mutating `BootstrapNonceStore`, `POST /api/auth/bootstrap` MUST validate every request fail-closed in order (guaranteeing zero cross-origin / cross-port browser DoS-burn; same-host local TCP processes that forge headers are bounded to 3 strikes with zero `csrf_token` disclosure and clean fallback to manual stdout `X-Cortex-CSRF` paste):
   - **Bounded Framing:** Existing `64 KiB` (`MAX_HTTP_REQUEST_BYTES`), `5s` total deadline (`HTTP_TOTAL_REQUEST_DEADLINE`), duplicate-header `400`, bare-CRLF/NUL `400`, and `Transfer-Encoding` `400` parser guards remain mandatory.
   - **Loopback `Host`:** `Host` header MUST match an exact allowed loopback authority + bound port (`127.0.0.1:<port>`, `localhost:<port>`, or `[::1]:<port>`) -> else `403 FORBIDDEN_HOST`.
   - **Exact-Authority Loopback `Origin`:** `Origin` header MUST be present, pass loopback origin validation, and match `format!("http://{host_lower}")` after ASCII trimming and lowercasing (preventing cross-alias mismatches such as `Host: 127.0.0.1:<port>` paired with `Origin: http://localhost:<port>`) -> else `403 FORBIDDEN_ORIGIN`.
   - **Optional `Referer` Consistency:** Because `GET /` sends `Referrer-Policy: no-referrer`, `Referer` may be absent; whenever `Referer` IS present (including an empty value), its trimmed ASCII-lowercased value MUST equal `http://<host_lower>` or start with `http://<host_lower>/` -> else `403 FORBIDDEN_REFERER`.
   - **Optional `Sec-Fetch-Site` Guard:** Whenever `Sec-Fetch-Site` is present, its trimmed ASCII-lowercased value MUST equal `"same-origin"` (rejecting `"cross-site"`, `"same-site"`, `"none"`, or empty values) -> else `403 FORBIDDEN_FETCH_SITE`.
   - **Strict JSON `Content-Type`:** `Content-Type` MUST be present and its media-type essence (`val.split(';').next().map(str::trim)`) MUST equal `"application/json"` via `eq_ignore_ascii_case` (rejecting prefix spoofs such as `application/json-patch`, compound values, or simple-request form media types `text/plain`, `application/x-www-form-urlencoded`, `multipart/form-data`) -> else `415 UNSUPPORTED_MEDIA_TYPE`.
   - **Strict Request Payload:** Deserialize body strictly with `#[serde(deny_unknown_fields)]` into `{ "nonce": String }`, verifying `nonce.len() == 64` and every byte is strictly lowercase ASCII hex (`b'0'..=b'9' | b'a'..=b'f'`, zero trimming, zero uppercase acceptance) -> else `400 BAD_JSON` without consuming a lockout strike.

### 3. Atomic Single-Use Burn, Monotonic 60-Second TTL & 3-Strike Lockout (`ui/http/bootstrap.rs`)

- Store the pending bootstrap state in `Mutex<Option<PendingBootstrapNonce>>` using monotonic `std::time::Instant` (`now.saturating_duration_since(entry.issued_at) >= Duration::from_secs(60)` for deterministic clock-injected testing and wall-clock rollback immunity) with `BOOTSTRAP_NONCE_TTL_SECS = 60` and `BOOTSTRAP_NONCE_MAX_FAILURES = 3`. On a poisoned mutex, fail closed with `403 BOOTSTRAP_NONCE_INVALID`:
  1. If the slot is `None` (already exchanged or locked out) or `now.saturating_duration_since(entry.issued_at) >= Duration::from_secs(60)`, clear the slot to `None` and return `403 Forbidden` with static error code `"BOOTSTRAP_NONCE_INVALID"` and uniform static message `"bootstrap nonce invalid or expired"`.
  2. Compare the submitted nonce bytes against the stored nonce bytes via `constant_time_eq`.
  3. On exact match: **atomically `.take()` (burn immediately)** and return `200 OK` (`Content-Type: application/json`, `Cache-Control: no-store`, `Cross-Origin-Opener-Policy: same-origin`, strict `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cross-Origin-Resource-Policy: same-origin`, `Referrer-Policy: no-referrer`) with body `{"csrf_token":"<64-hex>"}`.
  4. On mismatch: increment `failed_attempts`; once `failed_attempts >= 3`, atomically `.take()` (burn permanently); return the identical `403 Forbidden` (`"BOOTSTRAP_NONCE_INVALID"`, `"bootstrap nonce invalid or expired"`).
- Identical static error codes and messages across empty, expired, mismatched, and 3rd-strike states eliminate timing/state-probing oracles.

### 4. Browser Client Handling & Preserved Trust Boundaries (`ui/assets.rs`, `ui/http/routes.rs`)

- **Immediate Fragment Scrub, Startup Ordering & Closure-Only Storage:** On initial script execution in `APP_JS`, whenever `window.location.hash` begins with `#bootstrap=`, **immediately** scrub the fragment via `window.history.replaceState(null, "", window.location.pathname + window.location.search)` before any network call:
  - If the extracted value does not strictly match `/^#bootstrap=([0-9a-f]{64})$/`, do NOT call `fetch("/api/auth/bootstrap")`; proceed straight to the manual-paste prompt.
  - If valid 64-lowercase-hex, await `fetch("/api/auth/bootstrap", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ nonce }) })` before running initial `render()`.
  - On `200 OK`, store the returned `csrf_token` strictly inside the IIFE closure variable `csrfToken` (zero Web Storage, zero cookies, zero `window` globals) — without clobbering a token if the operator already manually set one before the response arrived.
  - On non-`200` (e.g., reopened from browser history or after `60s`), display a clear status notice prompting the operator to paste `X-Cortex-CSRF` from terminal stdout (with `Enter`-key submission).
- **Zero Weakening of `H12` or HITL Gates:** `UiServerConfig.local_endpoint_verified` stays `false` by default (`ADR-20261224-10203A` §3); no `--show-local-only` flag is added; `local_only` content stays redacted across live HTTP API routes (`/api/hitl`, `/api/nodes`, `/api/rules`); `cortex ui` currently exposes zero HTTP grant-inspection or shadow-buffer routes (any future read-only endpoint addition remains governed independently by `H12` and `ADR-20261223-812C58` / `ADR-20261226-DEAFC9` privacy boundaries); and all HITL mutations remain gated behind bound `PromoteChallengeStore` challenges + controlling `/dev/tty` PIN (solo quorum 1 when `_genesis/maintainers.toml` is absent) or cryptographic WebAuthn `UP & UV` / Ed25519 SSHSIG verification (`ADR-0004`).

## Alternatives Considered

1. **Reusable `#csrf=<token>` URL Fragment:** Rejected (`AX-003`) — browsers record `#fragment` in synced history, session-restore snapshots, and extension listeners before JS `history.replaceState` executes, leaking a reusable process-lifetime credential.
2. **HttpOnly Session Cookie Set by `GET /?bootstrap=<nonce>`:** Rejected — query-string nonces leak via `GET` request lines and `Referer` headers, and cookies automatically attach to cross-site requests unless paired with a secondary CSRF header anyway; returning `csrf_token` into ephemeral JS closure memory preserves explicit `X-Cortex-CSRF` header attachment on every `/api/*` call without persistent cookie storage.
3. **Printing `http://localhost:<port>/#bootstrap=<nonce>` on Single-Stack IPv4/IPv6 Binds:** Rejected (`AX-001`, `AX-003`) — on multi-user or shared hosts, printing `localhost` when bound only to `127.0.0.1:<port>` lets another local process squatting on `[::1]:<port>` intercept IPv6-first `localhost` navigation, read `window.location.hash`, and redeem the nonce against `127.0.0.1:<port>`. Printing the exact bound numeric loopback IP eliminates dual-stack squatting.
4. **Manual Paste Only (No Bootstrap Nonce):** Considered — preserves the zero-exchange model, at the cost of requiring operators to manually select and paste a 64-character hex string every time `cortex ui` starts. A single-use, 60-second, same-origin-locked exchange with `COOP` and `Sec-Fetch-Site` guards eliminates that friction while ensuring browser history holds only an already-burned nonce.

## Steelman Coverage

Counter-thesis (`AX-001`, `AX-002`, `AX-003`, `ADR-20261224-10203A`, `ADR-0001`, superseded `ADR-0002` -> `ADR-20261223-812C58`) and all live + `draft_adr_path` steelman blind spots (`rust-governance-kernel` checklist and SCIP 1-hop callers `admin_cmd` / `run_ui_cli_impl`):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[1: Axiom Tension (AX-001)]` Fail-closed `O_NOFOLLOW | O_NONBLOCK`, exact host/origin/header validation & zero confused-deputy DoS-burn** | `/dev/urandom` reads enforce `O_NOFOLLOW | O_NONBLOCK`; `validate_loopback_bind_addr` restricts binds strictly to `127.0.0.1`, `localhost`, and `::1`; `Cross-Origin-Opener-Policy: same-origin` plus `Sec-Fetch-Site` guards on `GET /` (`none`/`same-origin`), `GET /app.js` (`same-origin`), and `POST /api/auth/bootstrap` (`same-origin`) defeat cross-origin `window.open` confused-deputy strike burning; exact `target == "/api/auth/bootstrap"`, exact `Origin == http://<host_lower>`, strict `Content-Type` essence equality (`application/json`), and strict lowercase 64-hex `deny_unknown_fields` JSON all run before touching `BootstrapNonceStore`. |
| **`[Counter-Thesis]` & `[2: Axiom Tension (AX-002)]` Zero agent/subagent self-approval across ADRs, HITL promotions, and grants** | Drafted strictly `PROVISIONAL` (`0` Rust edits) awaiting human `/dev/tty` sealing. `cortex ui` remains `MutatingForbidden` (`ADR-0022`) and subagent-quarantined (`ensure_human_non_subagent_process("cortex ui")`). Exchanging the bootstrap nonce grants only authenticated UI API visibility — never HITL promotion authority, which still enforces `PromoteChallengeStore` + controlling `/dev/tty` 4-digit PIN (solo quorum 1 when `_genesis/maintainers.toml` is absent) or cryptographic WebAuthn `UP & UV` / Ed25519 SSHSIG (`ADR-0004`, `ADR-20261224-10203A` §2). |
| **`[AX-003]` `H12` `local_only` browser isolation and zero durable secret leaks in HTTP responses** | `UiServerConfig.local_endpoint_verified` stays `false` by default (`ADR-20261224-10203A` §3); no `--show-local-only` flag is added; `csrf_token` is emitted solely in a `Cache-Control: no-store` `200 OK` response to a valid single-use same-origin `POST /api/auth/bootstrap` and held strictly in ephemeral JS closure memory (zero Web Storage, zero cookies, zero browser auto-spawn `argv`). History-captured `#bootstrap=<nonce>` URLs are cryptographically dead immediately after first use and unconditionally after `60s`. |
| **`[3: Superseded Architectural Context (ADR-0002 -> ADR-20261223-812C58)]` Grant-boundary alignment** | Preserves `ADR-20261223-812C58` non-grantable Tier-1 and zero-`/tmp` grant-store boundaries: `cortex ui` performs zero grant mutations and currently exposes zero HTTP grant-inspection routes; this ADR does not authorize exposing grant stores or shadow transcripts over HTTP. |
| **`[rust-governance-kernel #1–#5]` Zero `unsafe`, runtime tiers, modularity, and N-1 compatibility** | `#![forbid(unsafe_code)]` across all UI modules; `0` new external crates; `0` SQLite/lockfile/`managed.lock.json`/template-hash changes (`ADR-0001` N-1 preserved); bootstrap nonce logic lives in a dedicated `crates/cortex-cli/src/ui/http/bootstrap.rs` submodule well within Modularity v2 ceilings (`<= 750` soft file LOC, `<= 100` soft fn LOC, `cognitive_complexity <= 35`). |
| **`[SCIP 1-hop callers]` `admin_cmd` & `run_ui_cli_impl` (`crates/cortex-cli/src/commands/admin_cmd.rs`)** | `UiServerConfig` fields and `start_ui_server` signature remain source-compatible (`bootstrap_nonce` is generated internally by `start_ui_server` and exposed additively on `UiServerHandle`); `run_ui_cli_impl` requires zero breaking config changes while retaining `local_endpoint_verified: false`. |

## Consequences

- **One-way-door commitments:** `POST /api/auth/bootstrap` (exact request target, zero query string) becomes the sole pre-CSRF `/api/*` endpoint on `cortex ui`, strictly governed by loopback `Host` + exact-authority `Origin` + optional `Referer`/`Sec-Fetch-Site: same-origin` + exact `application/json` `Content-Type` + strict lowercase 64-hex `deny_unknown_fields` JSON + constant-time compare + atomic single-use burn + monotonic 60-second TTL + 3-strike permanent lockout + uniform `403 BOOTSTRAP_NONCE_INVALID` + `Cache-Control: no-store` response + `Cross-Origin-Opener-Policy: same-origin` and `GET /` / `GET /app.js` `Sec-Fetch-Site` isolation + exact loopback bind (`127.0.0.1`/`localhost`/`::1`). All other `/api/*` routes (and non-`POST` methods on `/api/auth/bootstrap`) remain unconditionally `X-Cortex-CSRF`-authenticated with zero `Access-Control-Allow-*` headers, `GET /` and `GET /app.js` never embed secrets, `APP_JS` never persists tokens to Web Storage, and `ADR-20261224-10203A` §3 `H12` browser redaction remains strictly intact.
- **Verification contract:** Unit and integration tests in `crates/cortex-cli/src/ui/http/` and `crates/cortex-cli/tests/p1_admin_tui_ui_and_gc.rs` verify: (1) valid single-use `POST /api/auth/bootstrap` returns `csrf_token` with `Cache-Control: no-store`, `Cross-Origin-Opener-Policy: same-origin`, and strict CSP/CORP/Referrer-Policy headers; (2) immediate second replay and concurrent parallel `N`-way race prove exact single-use (`1 × 200`, `N-1 × 403`) with identical static error payload; (3) expiry past `60s` returns identical `403 BOOTSTRAP_NONCE_INVALID`; (4) `3` wrong lowercase 64-hex nonces permanently burn the nonce; (5) missing/mismatched/cross-alias `Origin` (`Host: 127.0.0.1:<port>` + `Origin: http://localhost:<port>`), bad `Host`, foreign or empty `Referer`, `Sec-Fetch-Site: cross-site`/`same-site`/`none`, non-JSON or compound `Content-Type` (`415`), and `400 BAD_JSON` (unknown fields / wrong length / uppercase hex) all fail closed *without* burning a valid nonce; (6) `OPTIONS /api/auth/bootstrap` returns `401` with zero `Access-Control-Allow-*`, `GET /api/auth/bootstrap` returns `401` (missing token), `403` (bad token), and `405` (valid token, without touching SQLite or nonce store), and `POST /api/auth/bootstrap?x=1` returns `401`; (7) `GET /` with `Sec-Fetch-Site: cross-site` and `GET /app.js` with `Sec-Fetch-Site: none` return `403`; (8) `GET /` and `GET /app.js` contain neither `csrf_token` nor `bootstrap_nonce` and zero Web Storage tokens; and (9) `validate_loopback_bind_addr` rejects `127.0.0.2` while IPv6 `[::1]` listening and bootstrap URLs format with bracketed `[::1]`.
