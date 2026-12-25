//! `v3.10.0` & `v3.10.1` -> `v3.11.0` `SAFE_TEMPLATE_UPDATE` drift-guard regression tests
//! (`ADR-0001`, `ADR-0012`).
//!
//! Simulates verbatim `v3.10.0` and `v3.10.1` workspaces covering all 8 snapshotted templates
//! (2 SCIP sandbox profiles, all 5 `cortex-adr-and-decisions/SKILL.md` paths, and rendered
//! `.agents/plugins/cortex-os/plugin.json`) and asserts:
//! 1. `HISTORICAL_V3100_HASHES` and `HISTORICAL_V3101_HASHES` each contain all 8 exact verbatim
//!    digests and `plan_upgrade` yields **0 `CONFLICT_NEEDS_MERGE`** (`100% SAFE_TEMPLATE_UPDATE`
//!    for all changed templates, with `v3.10.1` `plugin.json` counted in `up_to_date_managed_files`
//!    while `CARGO_PKG_VERSION == "3.10.1"`, or `SafeTemplateUpdate` once bumped to `3.11.0`+).
//! 2. `apply_upgrade_verified` produces **0 `*.cortex-merge` sidecars**, writes updated SCIP
//!    sandbox profiles (without `.cortex/toolchains`) and updated single-step `--db` ADR skill
//!    templates, and converges `DOC-10` cleanly to `ok`.
//! 3. Locally edited `v3.10.x` templates still trigger non-destructive `CONFLICT_NEEDS_MERGE`.

#![forbid(unsafe_code)]

use cortex_cli::doctor::upgrade_checks::run_doc10_template_drift_check_with_cortex_home;
use cortex_cli::harnesses::antigravity::antigravity_plugin_json;
use cortex_cli::harnesses::io_safe::serialize_pretty_json;
use cortex_cli::harnesses::skills_templates::SKILL_CORTEX_ADR_MD;
use cortex_cli::scip_runner::{EMBEDDED_LINUX_SANDBOX_SCRIPT, EMBEDDED_MACOS_SEATBELT_PROFILE};
use cortex_cli::upgrade::catalog::{
    CANONICAL_CORTEX_CI_YML, HISTORICAL_V3100_HASHES, HISTORICAL_V3101_HASHES,
    HISTORICAL_V3110_HASHES, historical_template_records, historical_version_tables,
};
use cortex_cli::upgrade::{
    HumanApproval, ManagedEntry, ManagedLockManifest, ManagedMode, UpgradeClass, UpgradeOptions,
    apply_upgrade_verified, match_historical_template, parse_semver, plan_upgrade,
    write_manifest_nofollow,
};
use cortex_core::sha256_hex;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

struct ScopedTempDir {
    path: PathBuf,
}

impl ScopedTempDir {
    fn new(label: &str) -> Self {
        let nonce = cortex_cli::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let path = std::env::temp_dir().join(format!(
            "cx-v311-tpl-{label}-{}-{}",
            std::process::id(),
            &nonce[..12]
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn assert_newest_historical_match(rel: &str, sha: &str, min_version: &str) -> String {
    let extra = BTreeMap::new();
    let matched = match_historical_template(rel, sha, &extra)
        .unwrap_or_else(|| panic!("match_historical_template missed v{min_version} {rel}"));
    let expected_newest = historical_version_tables()
        .iter()
        .find(|tbl| tbl.entries.iter().any(|&(p, h)| p == rel && h == sha))
        .map(|tbl| tbl.version)
        .unwrap_or_else(|| panic!("historical_version_tables missing ({rel}, {sha})"));
    assert_eq!(
        matched.0, expected_newest,
        "match_historical_template({rel}) must resolve newest-first to {expected_newest}"
    );
    let matched_sv = parse_semver(&matched.0)
        .unwrap_or_else(|| panic!("invalid SemVer matched for {rel}: {}", matched.0));
    let min_sv = parse_semver(min_version)
        .unwrap_or_else(|| panic!("invalid min_version: {min_version}"));
    assert!(
        matched_sv >= min_sv,
        "matched version {} for {rel} must be >= {min_version}",
        matched.0
    );
    matched.0
}

const ADR_SKILL_PATHS: [&str; 5] = [
    ".agents/plugins/cortex-os/skills/cortex-adr-and-decisions/SKILL.md",
    ".claude/skills/cortex-adr-and-decisions/SKILL.md",
    ".cursor/skills/cortex-adr-and-decisions/SKILL.md",
    ".opencode/skills/cortex-adr-and-decisions/SKILL.md",
    ".pi/skills/cortex-adr-and-decisions/SKILL.md",
];

const V310_SKILL_CORTEX_ADR_MD: &str = concat!(
    "---\n",
    "name: cortex-adr-and-decisions\n",
    "description: Workflow for irreversible (one_way_door) architectural decisions, running cortex_steelman_challenge, drafting atomic PROVISIONAL ADRs in docs/adr/ without modifying sealed HUMAN_VERIFIED ADRs, distinguishing narrow amendment from full supersession, and preparing human /dev/tty cortex decide and cortex adr stamp/veto/supersede commands.\n",
    "---\n\n",
    "# CORTEX-OS ADR & Architectural Decision Workflow\n\n",
    "## 1. Pre-Decision Recall & Steelman Gate\n",
    "1. Call `recall_context` with the subsystem/topic to inspect active `HUMAN_VERIFIED` / `CONSTITUTIONAL` rules and `<revoked_decisions>`.\n",
    "2. For any `one_way_door` decision (schema, auth, cryptography, public API, multi-tenancy), call `cortex_steelman_challenge` FIRST and address every returned blind spot explicitly.\n\n",
    "## 2. Sealed-ADR Immutability, Atomic Scope & Durable-Contract Hygiene\n",
    "- **Never Modify Sealed `HUMAN_VERIFIED` ADRs:** Already-sealed ADRs (`epistemic_status: HUMAN_VERIFIED` with `stamped_blake3` / `cortex_sig`) are append-only historical records. Never edit a sealed ADR's body or bound frontmatter (`path_globs`, `risk_tags`) to \"update\" it; draft a new `PROVISIONAL` ADR (`docs/adr/ADR-XXXX-<slug>.md`) instead.\n",
    "- **Single-Axis Atomic Scope (`one_way_door` Only):** Scope each ADR to one irreversible (`one_way_door`) decision axis. Never bundle unrelated features, multiple release themes, or reversible (`two_way_door`) tweaks into an umbrella ADR.\n",
    "- **Explicit `path_globs` & `risk_tags`:** Declare targeted `path_globs` in YAML frontmatter (enabling `recall_context`'s `1.25x` path-scope boost and domain-RBAC scoping) alongside accurate `risk_tags` (e.g., `security`, `governance`, `one_way_door`).\n",
    "- **Durable-Contract Principle:** Write ADRs as timeless, repo-agnostic architectural contracts. Omit volatile source line numbers, scratch/plan/board/dogfood IDs, implementation task checklists, and one-off sealing shell commands from ADR body prose.\n",
    "- **Never Write `_cortex/decisions/**`:** Protected by `EXIT 78`. Create `docs/adr/ADR-XXXX-<slug>.md` with `epistemic_status: \"PROVISIONAL\"` in YAML frontmatter. Track sealing status strictly via YAML frontmatter using `- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (epistemic_status, stamped_blake3, cortex_sig / cortex_sigs).` — never hardcode `- **Status:** Provisional` in body prose (`cortex adr lint` flags stale status prose and missing sections as non-blocking `[WARN]` hints).\n",
    "- **Hard Stop Before Coding (`one_way_door` Gate):** After drafting `docs/adr/ADR-XXXX-<slug>.md` (`PROVISIONAL`), **STOP** and obtain explicit human approval before writing implementation code. Unstamped `PROVISIONAL` ADRs are intentionally ignored by stateless recall and `md_sync` until sealed by a human.\n\n",
    "## 3. Full Supersession vs. Narrow Amendment\n",
    "- **Narrow Amendment (Refining Specific Clauses):** When modifying or narrowing specific clauses of prior ADR(s) while keeping the rest of those ADR(s) in force, **omit** `supersedes:` in YAML frontmatter, include a `## Relationship to Prior ADRs / Amended Clauses` table mapping each amended clause vs. clauses remaining in force, and list targeted `path_globs` so `recall_context` boosts the amending ADR.\n",
    "- **Full Supersession (`cortex adr supersede`):** Set `supersedes: [ADR-YYYY]` in frontmatter and record SQLite `SUPERSEDES` edges **ONLY** when retiring/replacing the entire prior ADR (use `cortex adr revoke` only when fully revoking an obsolete ADR):\n",
    "  ```sh\n",
    "  cortex adr supersede ADR-YYYY --by ADR-XXXX --file docs/adr/ADR-XXXX-<slug>.md\n",
    "  ```\n\n",
    "## 4. Git Lifecycle, Multi-Sig Co-Signing (`cortex_sigs`) & Veto\n",
    "- **Immediate Seal (default):** Provide exact single-quoted shell commands with explicit `--uid ADR-XXXX` so SQLite UIDs match Markdown frontmatter and shell backticks/variables never expand (pass `--db <PATH>` for a custom SQLite path, and `--signer <HANDLE> --sign-key <SSH_KEY>` whenever `_genesis/maintainers.toml` is present — unsigned `/dev/tty` never satisfies quorum when `maintainers.toml` exists, even at quorum 1):\n",
    "  ```sh\n",
    "  cortex decide --uid ADR-XXXX --title '<TITLE>' --body '<SUMMARY>' --reversibility one_way_door --sensitivity shareable\n",
    "  git add docs/adr/ADR-XXXX-<slug>.md && cortex adr stamp --staged\n",
    "  git add docs/adr/ADR-XXXX-<slug>.md && git commit -m 'docs(adr): seal ADR-XXXX'\n",
    "  ```\n",
    "  Note: `cortex adr stamp --staged` only inspects staged ADR files and skips untracked or unstaged files.\n",
    "- **Multi-Sig Co-Signing (`cortex_sigs`):** Additional maintainers co-sign an unchanged ADR by running `cortex adr stamp --staged --signer <HANDLE> --sign-key <SSH_KEY>`, which preserves existing valid signatures and idempotently upserts their entry in `cortex_sigs`. Modifying the body or bound frontmatter (`path_globs`, `risk_tags`) atomically clears stale signatures.\n",
    "- **Domain Veto (`cortex adr veto`):** Active, scope-eligible maintainers in an applicable policy's `veto_roles` can record a domain-separated `cortex-adr-veto-v1` veto (deny-overrides-allow):\n",
    "  ```sh\n",
    "  cortex adr veto docs/adr/ADR-XXXX-<slug>.md --signer <HANDLE> --sign-key <SSH_KEY> --reason '<REASON>'\n",
    "  ```\n",
    "- **Deferred Seal:** Only commit an unstamped `PROVISIONAL` ADR when the human explicitly approves deferring `/dev/tty` sealing (e.g., until post-release); `cortex doctor` (`DOC-10`) and `cortex status` will passively remind the human about pending `PROVISIONAL` ADRs.\n"
);

const V3100_ANTIGRAVITY_PLUGIN_JSON: &str = r#"{
  "author": {
    "name": "Matrix Engineering Team"
  },
  "description": "Neuro-Symbolic Exocortex, Hybrid Memory Broker & Stateless PR Governance Kernel for Google Antigravity (`agy` CLI, IDE & 2.0).",
  "displayName": "CORTEX-OS Exocortex & Governance",
  "name": "cortex-os",
  "repository": "https://github.com/cortex-os/cortex-os",
  "suggestedPrompts": [
    "Recall verified architectural decisions before modifying a core module",
    "Run cortex_steelman_challenge on a proposed one-way-door schema change",
    "Explain unfamiliar module invariants with cortex_socratic_explain"
  ],
  "version": "3.10.0"
}
"#;

const V3101_ANTIGRAVITY_PLUGIN_JSON: &str = r#"{
  "author": {
    "name": "Matrix Engineering Team"
  },
  "description": "Neuro-Symbolic Exocortex, Hybrid Memory Broker & Stateless PR Governance Kernel for Google Antigravity (`agy` CLI, IDE & 2.0).",
  "displayName": "CORTEX-OS Exocortex & Governance",
  "name": "cortex-os",
  "repository": "https://github.com/cortex-os/cortex-os",
  "suggestedPrompts": [
    "Recall verified architectural decisions before modifying a core module",
    "Run cortex_steelman_challenge on a proposed one-way-door schema change",
    "Explain unfamiliar module invariants with cortex_socratic_explain"
  ],
  "version": "3.10.1"
}
"#;

const V310_MACOS_SEATBELT_PROFILE: &str = r#";; Embedded canonical macOS Seatbelt SCIP sandbox profile (`#34`, `#43`, `M13-APFS`)
(version 1)
(deny default)

;; 1. Zero network egress during SCIP build.rs / proc-macro / TS / Python / Go indexing
(deny network*)

;; 2. Minimal process, signal, sysctl, IPC, mach, and executable-mapping primitives for compilers
(allow process-exec)
(allow process-fork)
(allow process-info* (target same-sandbox))
(allow signal (target same-sandbox))
(allow sysctl-read)
(allow mach-lookup)
(allow ipc-posix-shm-read-data)
(allow ipc-posix-shm-write-data)
(allow ipc-posix-shm-write-create)
(allow file-read-metadata)
(allow file-map-executable)
(allow file-ioctl
  (literal "/dev/null")
  (literal "/dev/zero")
  (literal "/dev/dtracehelper"))

;; 3. Read-only access to OS/compiler/runtime prefixes and safe toolchain caches (never credentials)
(allow file-read*
  (literal "/")
  (subpath "/System")
  (subpath "/usr")
  (subpath "/bin")
  (subpath "/sbin")
  (subpath "/Library")
  (subpath "/opt")
  (subpath "/private/etc")
  (subpath "/etc")
  (subpath "/private/var/select")
  (subpath "/var/select")
  (subpath "/private/var/db/dyld")
  (subpath "/private/var/db/timezone")
  (subpath "/Applications/Xcode.app")
  (literal "/dev/null")
  (literal "/dev/zero")
  (literal "/dev/random")
  (literal "/dev/urandom")
  (literal "/dev/dtracehelper")
  (literal "/dev/autofs_nowait")
  (subpath "/dev/fd")
  (subpath (string-append (param "HOME") "/.rustup"))
  (subpath (string-append (param "HOME") "/.cargo/registry"))
  (subpath (string-append (param "HOME") "/.cargo/git"))
  (subpath (string-append (param "HOME") "/.cargo/bin"))
  (subpath (string-append (param "CARGO_HOME_DIR") "/registry"))
  (subpath (string-append (param "CARGO_HOME_DIR") "/git"))
  (subpath (string-append (param "CARGO_HOME_DIR") "/bin"))
  (subpath (string-append (param "HOME") "/.local/share/pnpm"))
  (subpath (string-append (param "HOME") "/.local/share/mise"))
  (subpath (string-append (param "HOME") "/.nvm"))
  (subpath (string-append (param "HOME") "/.pyenv"))
  (subpath (string-append (param "HOME") "/go/pkg")))

;; 4. Explicit secret, history, credentials, harness, and original-workspace read ban (APFS case-insensitive)
(deny file-read*
  (subpath (string-append (param "HOME") "/.ssh"))
  (subpath (string-append (param "HOME") "/.aws"))
  (subpath (string-append (param "HOME") "/.gnupg"))
  (subpath (string-append (param "HOME") "/.kube"))
  (subpath (string-append (param "HOME") "/.git-credentials"))
  (subpath (string-append (param "HOME") "/.netrc"))
  (subpath (string-append (param "HOME") "/.npmrc"))
  (subpath (string-append (param "HOME") "/.pypirc"))
  (subpath (string-append (param "HOME") "/.docker"))
  (subpath (string-append (param "HOME") "/.azure"))
  (subpath (string-append (param "HOME") "/.config/gh"))
  (subpath (string-append (param "HOME") "/.config/gcloud"))
  (subpath (string-append (param "HOME") "/Library/Keychains"))
  (subpath (string-append (param "HOME") "/Library/Application Support/gcloud"))
  (subpath (string-append (param "HOME") "/.gemini"))
  (subpath (string-append (param "HOME") "/.config/opencode"))
  (subpath (string-append (param "HOME") "/.pi"))
  (literal (string-append (param "HOME") "/.zsh_history"))
  (literal (string-append (param "HOME") "/.bash_history"))
  (literal (string-append (param "HOME") "/.cargo/credentials"))
  (literal (string-append (param "HOME") "/.cargo/credentials.toml"))
  (literal (string-append (param "HOME") "/.cargo/config"))
  (literal (string-append (param "HOME") "/.cargo/config.toml"))
  (literal (string-append (param "CARGO_HOME_DIR") "/credentials"))
  (literal (string-append (param "CARGO_HOME_DIR") "/credentials.toml"))
  (literal (string-append (param "CARGO_HOME_DIR") "/config"))
  (literal (string-append (param "CARGO_HOME_DIR") "/config.toml"))
  (subpath (string-append (param "HOME") "/.cortex"))
  (subpath (param "CORTEX_HOME"))
  (subpath (param "ORIG_WORKSPACE_DIR"))
  (regex #"/\.[eE][nN][vV]($|\.[^/]+$)")
  (regex #"/\.[gG][iI][tT]/[cC][oO][rR][tT][eE][xX](/|$)")
  (regex #"/\.[cC][oO][rR][tT][eE][xX](/|$)")
  (regex #"/\.[aA][gG][eE][nN][tT][sS](/|$)"))

;; 4b. Read-only access ONLY to SHA-256-verified indexer binaries (does NOT reopen sqlite/key/sock)
(allow file-read*
  (subpath (string-append (param "HOME") "/.cortex/toolchains"))
  (subpath (string-append (param "CORTEX_HOME") "/toolchains")))

;; 5. Re-open read+write strictly on isolated per-workspace SCIP shadow tree, target cache, and tmp dir
(allow file-read* file-write*
  (subpath (param "SCIP_WORKTREE_DIR"))
  (subpath (param "SCIP_TARGET_DIR"))
  (subpath (param "SCIP_TMP_DIR")))

;; 6. Re-enforce case-insensitive .env* / .git / .agents read denial and block /dev/tty write
(deny file-read*
  (regex #"/\.[eE][nN][vV]($|\.[^/]+$)")
  (regex #"/\.[gG][iI][tT](/|$)")
  (regex #"/\.[gG][iI][tT]/[cC][oO][rR][tT][eE][xX](/|$)")
  (regex #"/\.[aA][gG][eE][nN][tT][sS](/|$)"))
(deny file-write*
  (literal "/dev/tty"))

;; 7. Standard non-TTY POSIX character devices needed by rustc / node / go compilers
(allow file-write*
  (literal "/dev/null")
  (literal "/dev/zero")
  (literal "/dev/dtracehelper"))
"#;

const V310_LINUX_SANDBOX_SCRIPT: &str = r#"#!/usr/bin/env bash
# Embedded canonical Linux bwrap SCIP sandbox wrapper (`#34`, `#70`, `H4`)
set -euo pipefail

CI_EPHEMERAL=0
OFFLINE=0
WORKTREE=""
ORIG_WORKSPACE="${ORIG_WORKSPACE_DIR:-}"
CARGO_HOME_RO="${CARGO_HOME:-${HOME:-/root}/.cargo}"
RUSTUP_HOME_RO="${RUSTUP_HOME:-${HOME:-/root}/.rustup}"
PNPM_STORE_RO="${PNPM_HOME:-${HOME:-/root}/.local/share/pnpm/store}"
TARGET_CACHE_RW=""
SCIP_OUT=""
INDEXER_CMD=""

usage() {
  cat >&2 <<'EOF'
Usage: cortex-scip-linux-sandbox.sh --worktree <dir> --scip-out <file> [options]
  --ci-ephemeral          Allow ephemeral offline temp home ONLY when CI=true
  --offline               Pass --offline / --frozen-lockfile to indexers
  --orig-workspace <dir>  Original workspace path masked out of sandbox view
  --cargo-home <dir>      Read-only host cargo registry/git directory
  --pnpm-store <dir>      Read-only host pnpm store directory
  --target-cache <dir>    Isolated persistent LRU target cache (~/.cortex/scip-cache/<ws>/target)
  --cmd <string>          Custom SCIP command (auto-detected if omitted)
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --ci-ephemeral) CI_EPHEMERAL=1; shift ;;
    --offline) OFFLINE=1; shift ;;
    --worktree) WORKTREE="$2"; shift 2 ;;
    --orig-workspace) ORIG_WORKSPACE="$2"; shift 2 ;;
    --cargo-home) CARGO_HOME_RO="$2"; shift 2 ;;
    --pnpm-store) PNPM_STORE_RO="$2"; shift 2 ;;
    --target-cache) TARGET_CACHE_RW="$2"; shift 2 ;;
    --scip-out) SCIP_OUT="$2"; shift 2 ;;
    --cmd) INDEXER_CMD="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage; exit 64 ;;
  esac
done

[ -n "$WORKTREE" ] && [ -d "$WORKTREE" ] || { echo "Invalid --worktree" >&2; exit 64; }
[ -n "$SCIP_OUT" ] || { echo "Missing --scip-out" >&2; exit 64; }

WORKTREE_ABS="$(cd "$WORKTREE" && pwd -P)"
ORIG_WORKSPACE_ABS=""
if [ -n "${ORIG_WORKSPACE}" ] && [ -d "${ORIG_WORKSPACE}" ]; then
  ORIG_WORKSPACE_ABS="$(cd "${ORIG_WORKSPACE}" && pwd -P)"
fi
mkdir -p "$(dirname "$SCIP_OUT")"
SCIP_OUT_ABS="$(cd "$(dirname "$SCIP_OUT")" && pwd -P)/$(basename "$SCIP_OUT")"
if [ -L "${SCIP_OUT_ABS}" ]; then
  echo "POLICY_TAMPER_DETECTED: refusing symlink SCIP output destination ${SCIP_OUT_ABS}" >&2
  exit 78
fi
if [ -n "$TARGET_CACHE_RW" ]; then
  mkdir -p "$TARGET_CACHE_RW"
  TARGET_CACHE_RW="$(cd "$TARGET_CACHE_RW" && pwd -P)"
fi

detect_cmd() {
  if [ -n "$INDEXER_CMD" ]; then
    printf '%s' "$INDEXER_CMD"
  elif [ -f "${WORKTREE_ABS}/Cargo.toml" ]; then
    printf '%s' "rust-analyzer scip . --output /out/index.scip"
  elif [ -f "${WORKTREE_ABS}/tsconfig.json" ]; then
    printf '%s' "scip-typescript index --output /out/index.scip"
  elif [ -f "${WORKTREE_ABS}/pyproject.toml" ]; then
    printf '%s' "scip-python index . --output /out/index.scip"
  elif [ -f "${WORKTREE_ABS}/go.mod" ]; then
    printf '%s' "scip-go --output /out/index.scip"
  else
    echo "CORTEX_ERR_NO_PROJECT_MARKER: No supported Cargo.toml/tsconfig.json/pyproject.toml/go.mod in ${WORKTREE_ABS}" >&2
    exit 65
  fi
}

RUN_CMD="$(detect_cmd)"
RUN_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/cortex-scip-run.XXXXXX")"
OUT_DIR="${RUN_ROOT}/out"
CARGO_REG_UPPER="${RUN_ROOT}/cargo-reg-upper"
CARGO_REG_WORK="${RUN_ROOT}/cargo-reg-work"
CARGO_GIT_UPPER="${RUN_ROOT}/cargo-git-upper"
CARGO_GIT_WORK="${RUN_ROOT}/cargo-git-work"
PNPM_UPPER="${RUN_ROOT}/pnpm-upper"
PNPM_WORK="${RUN_ROOT}/pnpm-work"
PROBE_SRC="${RUN_ROOT}/probe-src"
PROBE_UPPER="${RUN_ROOT}/probe-upper"
PROBE_WORK="${RUN_ROOT}/probe-work"
CARGO_REG_MNT="${RUN_ROOT}/cargo-reg-overlay"
CARGO_GIT_MNT="${RUN_ROOT}/cargo-git-overlay"
PNPM_RO_MNT="${RUN_ROOT}/pnpm-overlay"

cleanup() {
  set +e
  if command -v fusermount3 >/dev/null 2>&1; then
    fusermount3 -u "${CARGO_REG_MNT}" >/dev/null 2>&1 || true
    fusermount3 -u "${CARGO_GIT_MNT}" >/dev/null 2>&1 || true
    fusermount3 -u "${PNPM_RO_MNT}" >/dev/null 2>&1 || true
  fi
  umount "${CARGO_REG_MNT}" >/dev/null 2>&1 || true
  umount "${CARGO_GIT_MNT}" >/dev/null 2>&1 || true
  umount "${PNPM_RO_MNT}" >/dev/null 2>&1 || true
  rm -rf "${RUN_ROOT}"
}
trap cleanup EXIT

mkdir -p "${OUT_DIR}" "${CARGO_REG_UPPER}" "${CARGO_REG_WORK}" "${CARGO_GIT_UPPER}" "${CARGO_GIT_WORK}" \
  "${PNPM_UPPER}" "${PNPM_WORK}" "${PROBE_SRC}" "${PROBE_UPPER}" "${PROBE_WORK}" \
  "${CARGO_REG_MNT}" "${CARGO_GIT_MNT}" "${PNPM_RO_MNT}"

MINIMAL_RO_BINDS=()
add_ro_bind_or_symlink() {
  local p="$1"
  if [ -L "${p}" ]; then
    MINIMAL_RO_BINDS+=(--symlink "$(readlink "${p}")" "${p}")
  elif [ -e "${p}" ]; then
    MINIMAL_RO_BINDS+=(--ro-bind "${p}" "${p}")
  fi
}

build_minimal_ro_binds() {
  MINIMAL_RO_BINDS=()
  for p in /usr /bin /sbin /lib /lib64 /lib32; do
    add_ro_bind_or_symlink "${p}"
  done
  MINIMAL_RO_BINDS+=(--dir /etc)
  for p in \
    /etc/alternatives \
    /etc/ssl \
    /etc/ca-certificates \
    /etc/pki \
    /etc/ld.so.cache \
    /etc/ld.so.conf \
    /etc/ld.so.conf.d \
    /etc/localtime \
    /etc/timezone \
    /etc/hosts \
    /etc/resolv.conf \
    /etc/nsswitch.conf \
    /etc/passwd \
    /etc/group
  do
    if [ -e "${p}" ]; then
      MINIMAL_RO_BINDS+=(--ro-bind "${p}" "${p}")
    fi
  done
  if [ -d /nix/store ]; then
    MINIMAL_RO_BINDS+=(--ro-bind /nix/store /nix/store)
  fi
  for p in /usr/local/go /opt/rust /opt/node /opt/hostedtoolcache; do
    if [ -d "${p}" ]; then
      MINIMAL_RO_BINDS+=(--ro-bind "${p}" "${p}")
    fi
  done
}
build_minimal_ro_binds

add_tmpfs_mask_if_external() {
  local p="$1"
  case "${p}" in
    ""|"/"|"/home"|"/home/"*|"/root"|"/root/"*|"/tmp"|"/tmp/"*) return 0 ;;
    *)
      if [ -d "${p}" ]; then
        EXTRA_MASK_TMPFS+=(--tmpfs "${p}")
      fi
      ;;
  esac
}

build_extra_mask_tmpfs() {
  EXTRA_MASK_TMPFS=()
  add_tmpfs_mask_if_external "${ORIG_WORKSPACE_ABS:-}"
  add_tmpfs_mask_if_external "${HOME:-}"
  add_tmpfs_mask_if_external "${CORTEX_HOME:-}"
  add_tmpfs_mask_if_external "${CARGO_HOME_RO:-}"
  if [ -n "${HOME:-}" ]; then
    add_tmpfs_mask_if_external "${HOME}/.config/opencode"
    add_tmpfs_mask_if_external "${HOME}/.pi"
    add_tmpfs_mask_if_external "${HOME}/.gemini"
    add_tmpfs_mask_if_external "${HOME}/.cortex"
  fi
  if [ -n "${XDG_CONFIG_HOME:-}" ]; then
    add_tmpfs_mask_if_external "${XDG_CONFIG_HOME}/opencode"
  fi
}
build_extra_mask_tmpfs

SAFE_SANDBOX_PATH="/usr/local/bin:/usr/bin:/bin"
if [ -n "${CORTEX_HOME:-}" ] && [ -d "${CORTEX_HOME}/toolchains" ]; then
  TOOLCHAINS_RO="${CORTEX_HOME}/toolchains"
elif [ -n "${HOME:-}" ] && [ -d "${HOME}/.cortex/toolchains" ]; then
  TOOLCHAINS_RO="${HOME}/.cortex/toolchains"
else
  TOOLCHAINS_RO=""
fi

run_bwrap_common() {
  local cache_bind_args=("$@")
  local target_in_sandbox="/tmp/scip-target"
  if [ -n "${TARGET_CACHE_RW}" ]; then
    target_in_sandbox="/scip-target"
  fi
  local toolchains_args=()
  local rustup_env_args=()
  local sandbox_path="${SAFE_SANDBOX_PATH}"
  if [ -d "${CARGO_HOME_RO}/bin" ]; then
    toolchains_args+=(--ro-bind "${CARGO_HOME_RO}/bin" /opt/cortex-cargo-bin)
    sandbox_path="/opt/cortex-cargo-bin:${sandbox_path}"
  fi
  if [ -d "${RUSTUP_HOME_RO}" ]; then
    toolchains_args+=(--ro-bind "${RUSTUP_HOME_RO}" /opt/cortex-rustup)
    rustup_env_args=(--setenv RUSTUP_HOME /opt/cortex-rustup)
  fi
  if [ -n "${TOOLCHAINS_RO}" ]; then
    toolchains_args+=(--ro-bind "${TOOLCHAINS_RO}" /opt/cortex-toolchains)
    sandbox_path="/opt/cortex-toolchains:${sandbox_path}"
  fi

  rm -f "${OUT_DIR}/.sandbox_entered"
  local bwrap_rc=0
  set +e
  bwrap \
    --unshare-all \
    --unshare-net \
    --new-session \
    --die-with-parent \
    --clearenv \
    ${MINIMAL_RO_BINDS[@]+"${MINIMAL_RO_BINDS[@]}"} \
    --tmpfs /home \
    --tmpfs /root \
    --tmpfs /tmp \
    ${EXTRA_MASK_TMPFS[@]+"${EXTRA_MASK_TMPFS[@]}"} \
    --dir /home/cortex \
    --proc /proc \
    --dev /dev \
    --ro-bind "${WORKTREE_ABS}" /workspace \
    ${toolchains_args[@]+"${toolchains_args[@]}"} \
    ${cache_bind_args[@]+"${cache_bind_args[@]}"} \
    --bind "${OUT_DIR}" /out \
    --setenv PATH "${sandbox_path}" \
    --setenv TMPDIR /tmp \
    --setenv LANG "${LANG:-C.UTF-8}" \
    --setenv HOME /home/cortex \
    --setenv CARGO_HOME /home/cortex/.cargo \
    --setenv PNPM_HOME /home/cortex/.local/share/pnpm \
    --setenv CARGO_TARGET_DIR "${target_in_sandbox}" \
    --setenv CARGO_NET_OFFLINE "$([ "$OFFLINE" -eq 1 ] && echo true || echo false)" \
    --setenv NODE_OPTIONS "${NODE_OPTIONS:---max-old-space-size=8192}" \
    ${rustup_env_args[@]+"${rustup_env_args[@]}"} \
    --chdir /workspace \
    /bin/sh -c 'printf "entered\n" > /out/.sandbox_entered && eval "$1"' _ "${RUN_CMD}"
  bwrap_rc=$?
  set -e

  if [ "${bwrap_rc}" -eq 0 ]; then
    return 0
  fi
  if [ -f "${OUT_DIR}/.sandbox_entered" ]; then
    local indexer_rc="${bwrap_rc}"
    if [ "${indexer_rc}" -eq 77 ]; then
      indexer_rc=1
    fi
    echo "CORTEX_SCIP_INDEXER_FAILED: sandbox active; indexer exited with code ${bwrap_rc}" >&2
    exit "${indexer_rc}"
  fi
  return 125
}

run_bwrap_kernel_overlay() {
  command -v bwrap >/dev/null 2>&1 || return 125
  bwrap --unshare-all --unshare-net --new-session --die-with-parent --clearenv \
    ${MINIMAL_RO_BINDS[@]+"${MINIMAL_RO_BINDS[@]}"} \
    --tmpfs /home --dir /home/probe \
    --overlay-src "${PROBE_SRC}" --overlay "${PROBE_UPPER}" "${PROBE_WORK}" /home/probe/ov \
    /bin/true >/dev/null 2>&1 || return 125

  local cache_bind_args=(--dir /home/cortex/.cargo)
  if [ -d "${CARGO_HOME_RO}/registry" ]; then
    cache_bind_args+=(--overlay-src "${CARGO_HOME_RO}/registry" --overlay "${CARGO_REG_UPPER}" "${CARGO_REG_WORK}" /home/cortex/.cargo/registry)
  fi
  if [ -d "${CARGO_HOME_RO}/git" ]; then
    cache_bind_args+=(--overlay-src "${CARGO_HOME_RO}/git" --overlay "${CARGO_GIT_UPPER}" "${CARGO_GIT_WORK}" /home/cortex/.cargo/git)
  fi
  if [ -d "${PNPM_STORE_RO}" ]; then
    cache_bind_args+=(--overlay-src "${PNPM_STORE_RO}" --overlay "${PNPM_UPPER}" "${PNPM_WORK}" /home/cortex/.local/share/pnpm/store)
  fi
  if [ -n "${TARGET_CACHE_RW}" ]; then
    cache_bind_args+=(--bind "${TARGET_CACHE_RW}" /scip-target)
  fi
  run_bwrap_common "${cache_bind_args[@]}"
}

run_fuse_overlay_bwrap() {
  command -v bwrap >/dev/null 2>&1 || return 125
  command -v fuse-overlayfs >/dev/null 2>&1 || return 125
  [ -c /dev/fuse ] || return 125
  [ -r /dev/fuse ] && [ -w /dev/fuse ] || return 125
  bwrap --unshare-all --unshare-net --new-session --die-with-parent --clearenv \
    ${MINIMAL_RO_BINDS[@]+"${MINIMAL_RO_BINDS[@]}"} \
    --tmpfs /home /bin/true >/dev/null 2>&1 || return 125

  local cache_bind_args=(--dir /home/cortex/.cargo)
  if [ -d "${CARGO_HOME_RO}/registry" ]; then
    fuse-overlayfs -o "lowerdir=${CARGO_HOME_RO}/registry,upperdir=${CARGO_REG_UPPER},workdir=${CARGO_REG_WORK}" "${CARGO_REG_MNT}" || return 125
    cache_bind_args+=(--bind "${CARGO_REG_MNT}" /home/cortex/.cargo/registry)
  fi
  if [ -d "${CARGO_HOME_RO}/git" ]; then
    fuse-overlayfs -o "lowerdir=${CARGO_HOME_RO}/git,upperdir=${CARGO_GIT_UPPER},workdir=${CARGO_GIT_WORK}" "${CARGO_GIT_MNT}" || return 125
    cache_bind_args+=(--bind "${CARGO_GIT_MNT}" /home/cortex/.cargo/git)
  fi
  if [ -d "${PNPM_STORE_RO}" ]; then
    fuse-overlayfs -o "lowerdir=${PNPM_STORE_RO},upperdir=${PNPM_UPPER},workdir=${PNPM_WORK}" "${PNPM_RO_MNT}" || return 125
    cache_bind_args+=(--bind "${PNPM_RO_MNT}" /home/cortex/.local/share/pnpm/store)
  fi
  if [ -n "${TARGET_CACHE_RW}" ]; then
    cache_bind_args+=(--bind "${TARGET_CACHE_RW}" /scip-target)
  fi
  run_bwrap_common "${cache_bind_args[@]}"
}

if run_bwrap_kernel_overlay; then
  :
elif run_fuse_overlay_bwrap; then
  :
elif [ "${CI:-false}" = "true" ] && [ "${CI_EPHEMERAL}" -eq 1 ]; then
  if [ "${OFFLINE}" -ne 1 ]; then
    echo "CORTEX_ERR_SANDBOX_UNAVAILABLE: --ci-ephemeral requires --offline" >&2
    exit 77
  fi
  if ! command -v docker >/dev/null 2>&1; then
    echo "CORTEX_ERR_SANDBOX_UNAVAILABLE: docker is required when --ci-ephemeral falls back without bwrap/fuse-overlayfs" >&2
    exit 77
  fi
  EPH_HOME="${RUN_ROOT}/eph-home"
  mkdir -p "${EPH_HOME}/.cargo" "${OUT_DIR}" "${RUN_ROOT}/scip-target"
  if [ -d "${CARGO_HOME_RO}/registry" ]; then
    cp -a "${CARGO_HOME_RO}/registry" "${EPH_HOME}/.cargo/registry"
  fi
  if [ -d "${CARGO_HOME_RO}/git" ]; then
    cp -a "${CARGO_HOME_RO}/git" "${EPH_HOME}/.cargo/git"
  fi
  if [ -d "${PNPM_STORE_RO}" ]; then
    mkdir -p "${EPH_HOME}/.local/share/pnpm"
    cp -a "${PNPM_STORE_RO}" "${EPH_HOME}/.local/share/pnpm/store"
  fi
  EPH_TARGET_DIR="${TARGET_CACHE_RW:-${RUN_ROOT}/scip-target}"
  docker run --rm \
    --network=none \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    --user "$(id -u):$(id -g)" \
    -v "${WORKTREE_ABS}:/workspace:ro" \
    -v "${EPH_HOME}:/home/cortex:rw" \
    -v "${EPH_TARGET_DIR}:/scip-target:rw" \
    -v "${OUT_DIR}:/out:rw" \
    -e HOME=/home/cortex \
    -e CARGO_HOME=/home/cortex/.cargo \
    -e PNPM_HOME=/home/cortex/.local/share/pnpm \
    -e CARGO_TARGET_DIR=/scip-target \
    -e CARGO_NET_OFFLINE=true \
    -e NODE_OPTIONS="${NODE_OPTIONS:---max-old-space-size=8192}" \
    -w /workspace \
    "${CORTEX_SCIP_IMAGE:-ghcr.io/cortex-os/cortex-scip-toolchains:v3.3.0}" \
    /bin/sh -c "${RUN_CMD}"
else
  echo "CORTEX_ERR_SANDBOX_UNAVAILABLE: Both kernel OverlayFS/bwrap and /dev/fuse fuse-overlayfs failed." >&2
  echo "Run 'cortex doctor' for Ubuntu 24.04 AppArmor profile / uidmap setup instructions." >&2
  exit 77
fi

if [ -L "${OUT_DIR}/index.scip" ] || [ ! -f "${OUT_DIR}/index.scip" ]; then
  echo "POLICY_TAMPER_DETECTED: refusing symlink or non-regular SCIP output in sandbox" >&2
  exit 78
fi
if [ -L "${SCIP_OUT_ABS}" ]; then
  echo "POLICY_TAMPER_DETECTED: refusing symlink SCIP destination ${SCIP_OUT_ABS}" >&2
  exit 78
fi
cp -P "${OUT_DIR}/index.scip" "${SCIP_OUT_ABS}"
echo "OK: SCIP artifact written to ${SCIP_OUT_ABS}"
"#;

#[test]
fn v3100_and_v3101_unmodified_templates_classify_as_safe_template_update_without_conflicts() {
    assert_eq!(HISTORICAL_V3100_HASHES.len(), 8);
    assert_eq!(HISTORICAL_V3101_HASHES.len(), 8);

    let seatbelt_sha = sha256_hex(V310_MACOS_SEATBELT_PROFILE.as_bytes());
    let linux_sha = sha256_hex(V310_LINUX_SANDBOX_SCRIPT.as_bytes());
    let adr_sha = sha256_hex(V310_SKILL_CORTEX_ADR_MD.as_bytes());
    let plugin_v3100_sha = sha256_hex(V3100_ANTIGRAVITY_PLUGIN_JSON.as_bytes());
    let plugin_v3101_sha = sha256_hex(V3101_ANTIGRAVITY_PLUGIN_JSON.as_bytes());

    let records = historical_template_records();

    for (ver, table, plugin_sha) in [
        ("3.10.0", HISTORICAL_V3100_HASHES, plugin_v3100_sha.as_str()),
        ("3.10.1", HISTORICAL_V3101_HASHES, plugin_v3101_sha.as_str()),
    ] {
        for (rel, expected_sha) in [
            ("profiles/scip-macos-seatbelt.sb", seatbelt_sha.as_str()),
            ("scripts/cortex-scip-linux-sandbox.sh", linux_sha.as_str()),
            (".agents/plugins/cortex-os/plugin.json", plugin_sha),
        ] {
            assert!(
                table.iter().any(|(p, h)| *p == rel && *h == expected_sha),
                "HISTORICAL_V{ver}_HASHES missing digest ({expected_sha}) for {rel}"
            );
            assert!(
                records
                    .iter()
                    .any(|r| r.rel_path == rel && r.version == ver && r.sha256 == expected_sha),
                "historical_template_records missing v{ver} {rel}"
            );
            let matched_ver = assert_newest_historical_match(rel, expected_sha, ver);
            if rel == ".agents/plugins/cortex-os/plugin.json" {
                assert_eq!(matched_ver, ver);
            }
        }
        for rel in ADR_SKILL_PATHS {
            assert!(
                table.iter().any(|(p, h)| *p == rel && *h == adr_sha),
                "HISTORICAL_V{ver}_HASHES missing ADR skill digest ({adr_sha}) for {rel}"
            );
            assert!(
                records
                    .iter()
                    .any(|r| r.rel_path == rel && r.version == ver && r.sha256 == adr_sha),
                "historical_template_records missing v{ver} {rel}"
            );
        }
    }

    // Current updated templates must differ from their v3.10.0/v3.10.1 digests.
    assert_ne!(sha256_hex(SKILL_CORTEX_ADR_MD.as_bytes()), adr_sha);
    assert_ne!(
        sha256_hex(EMBEDDED_MACOS_SEATBELT_PROFILE.as_bytes()),
        seatbelt_sha
    );
    assert_ne!(
        sha256_hex(EMBEDDED_LINUX_SANDBOX_SCRIPT.as_bytes()),
        linux_sha
    );

    // Verify both unmanaged v3.10.0 and v3.10.1 workspaces plan with 0 conflicts.
    for (from_ver, plugin_json) in [
        ("3.10.0", V3100_ANTIGRAVITY_PLUGIN_JSON),
        ("3.10.1", V3101_ANTIGRAVITY_PLUGIN_JSON),
    ] {
        let tmp = ScopedTempDir::new(if from_ver == "3.10.0" {
            "unmanaged-v3100"
        } else {
            "unmanaged-v3101"
        });
        let ws = tmp.path.join("ws");
        let ch = tmp.path.join("ch");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&ch).unwrap();

        let mut expected_safe: Vec<&str> = vec![
            "profiles/scip-macos-seatbelt.sb",
            "scripts/cortex-scip-linux-sandbox.sh",
        ];
        for (rel, body) in [
            ("profiles/scip-macos-seatbelt.sb", V310_MACOS_SEATBELT_PROFILE),
            ("scripts/cortex-scip-linux-sandbox.sh", V310_LINUX_SANDBOX_SCRIPT),
        ] {
            let full = ws.join(rel);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(&full, body).unwrap();
        }
        for rel in ADR_SKILL_PATHS {
            let full = ws.join(rel);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(&full, V310_SKILL_CORTEX_ADR_MD).unwrap();
            expected_safe.push(rel);
        }

        let plugin_rel = ".agents/plugins/cortex-os/plugin.json";
        let plugin_full = ws.join(plugin_rel);
        fs::create_dir_all(plugin_full.parent().unwrap()).unwrap();
        fs::write(&plugin_full, plugin_json).unwrap();

        let mut opts = UpgradeOptions::new(ws, ch);
        opts.skip_db = true;
        opts.target_version_override = Some("3.11.0".to_string());
        let plan = plan_upgrade(&opts).expect("plan_upgrade must succeed");

        let conflicts: Vec<_> = plan
            .entries
            .iter()
            .filter(|e| e.classification == UpgradeClass::ConflictNeedsMerge)
            .collect();
        assert!(
            conflicts.is_empty(),
            "unmodified v{from_ver} workspace produced false CONFLICT_NEEDS_MERGE: {conflicts:?}"
        );

        for rel in expected_safe {
            let entry = plan
                .entries
                .iter()
                .find(|e| e.path == rel)
                .unwrap_or_else(|| panic!("plan (v{from_ver}) missing {rel}"));
            assert_eq!(
                entry.classification,
                UpgradeClass::SafeTemplateUpdate,
                "v{from_ver} {rel} must classify as SAFE_TEMPLATE_UPDATE, got {:?}",
                entry.classification
            );
        }

        if env!("CARGO_PKG_VERSION") == from_ver {
            assert!(
                !plan.entries.iter().any(|e| e.path == plugin_rel),
                "while CARGO_PKG_VERSION == {from_ver}, plugin.json should be omitted from plan.entries"
            );
            assert!(
                plan.up_to_date_managed_files >= 1,
                "while CARGO_PKG_VERSION == {from_ver}, plugin.json should be counted in up_to_date_managed_files"
            );
        } else {
            let plugin_entry = plan
                .entries
                .iter()
                .find(|e| e.path == plugin_rel)
                .unwrap_or_else(|| panic!("plan (v{from_ver}) missing {plugin_rel}"));
            assert_eq!(
                plugin_entry.classification,
                UpgradeClass::SafeTemplateUpdate,
                "v{from_ver} plugin.json (pkg={}) got {:?}",
                env!("CARGO_PKG_VERSION"),
                plugin_entry.classification
            );
        }
    }
}

#[test]
fn v3100_and_v3101_managed_workspaces_upgrade_and_converge_doc10_while_edited_files_conflict() {
    for (from_ver, plugin_json) in [
        ("3.10.0", V3100_ANTIGRAVITY_PLUGIN_JSON),
        ("3.10.1", V3101_ANTIGRAVITY_PLUGIN_JSON),
    ] {
        let tmp = ScopedTempDir::new(if from_ver == "3.10.0" {
            "managed-v3100"
        } else {
            "managed-v3101"
        });
        let ws = tmp.path.join("ws");
        let ch = tmp.path.join("ch");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&ch).unwrap();

        let plugin_rel = ".agents/plugins/cortex-os/plugin.json";
        let mut seeded: Vec<(&str, &str)> = vec![
            ("profiles/scip-macos-seatbelt.sb", V310_MACOS_SEATBELT_PROFILE),
            ("scripts/cortex-scip-linux-sandbox.sh", V310_LINUX_SANDBOX_SCRIPT),
            (plugin_rel, plugin_json),
        ];
        for rel in ADR_SKILL_PATHS {
            seeded.push((rel, V310_SKILL_CORTEX_ADR_MD));
        }

        let mut manifest = ManagedLockManifest::new(from_ver);
        for (rel, body) in &seeded {
            let full = ws.join(rel);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(&full, body).unwrap();
            manifest.entries.insert(
                (*rel).to_string(),
                ManagedEntry {
                    managed_version: from_ver.to_string(),
                    template_hash: sha256_hex(body.as_bytes()),
                    mode: ManagedMode::FullTemplate,
                    customization: None,
                },
            );
        }
        write_manifest_nofollow(&ws, &manifest).unwrap();

        // 1. Pre-upgrade DOC-10 warns about safe template updates (0 tamper failures).
        let mut fail_before = None;
        let doc10_before = run_doc10_template_drift_check_with_cortex_home(
            &ws,
            Some(&ch),
            Some("3.11.0"),
            &mut fail_before,
        );
        assert!(fail_before.is_none());
        assert_eq!(doc10_before.check.status, "warn");

        // 2. Apply upgrade -> all changed tracked templates update cleanly with 0 *.cortex-merge sidecars.
        let mut opts = UpgradeOptions::new(ws.clone(), ch.clone());
        opts.skip_db = true;
        opts.target_version_override = Some("3.11.0".to_string());
        let report = apply_upgrade_verified(&opts, HumanApproval::verified_tty("tty"))
            .unwrap_or_else(|e| panic!("v{from_ver} -> v3.11.0 apply must succeed: {e}"));
        assert!(
            report.merge_files.is_empty(),
            "unexpected *.cortex-merge sidecars for v{from_ver}: {:?}",
            report.merge_files
        );

        for (rel, _) in &seeded {
            if *rel == plugin_rel && env!("CARGO_PKG_VERSION") == from_ver {
                continue;
            }
            assert!(
                report.updated_files.iter().any(|p| p == rel),
                "expected {rel} in updated_files for v{from_ver}: {:?}",
                report.updated_files
            );
        }

        let upgraded_sb = fs::read_to_string(ws.join("profiles/scip-macos-seatbelt.sb")).unwrap();
        assert_eq!(upgraded_sb, EMBEDDED_MACOS_SEATBELT_PROFILE);
        assert!(!upgraded_sb.contains(".cortex/toolchains"));

        let upgraded_linux =
            fs::read_to_string(ws.join("scripts/cortex-scip-linux-sandbox.sh")).unwrap();
        assert_eq!(upgraded_linux, EMBEDDED_LINUX_SANDBOX_SCRIPT);
        assert!(!upgraded_linux.contains(".cortex/toolchains"));

        for rel in ADR_SKILL_PATHS {
            let upgraded_adr = fs::read_to_string(ws.join(rel)).unwrap();
            assert_eq!(upgraded_adr, SKILL_CORTEX_ADR_MD);
            assert!(upgraded_adr.contains("cortex adr stamp --staged"));
            assert!(upgraded_adr.contains("--no-db"));
            assert!(!upgraded_adr.contains("cortex adr stamp --staged --db ~/.cortex/cortex.sqlite"));
        }

        // 3. Post-upgrade DOC-10 converges cleanly to `ok`.
        let mut fail_after = None;
        let doc10_after = run_doc10_template_drift_check_with_cortex_home(
            &ws,
            Some(&ch),
            Some("3.11.0"),
            &mut fail_after,
        );
        assert!(fail_after.is_none());
        assert_eq!(
            doc10_after.check.status,
            "ok",
            "v{from_ver} post-upgrade DOC-10 detail={}",
            doc10_after.check.detail
        );
    }

    // 4. Non-destructive safety: locally edited v3.10.x templates still yield CONFLICT_NEEDS_MERGE.
    for (label, rel, body) in [
        (
            "edited-adr-skill",
            ".agents/plugins/cortex-os/skills/cortex-adr-and-decisions/SKILL.md",
            format!("{V310_SKILL_CORTEX_ADR_MD}\n## Local Team Note\nCustom edit.\n"),
        ),
        (
            "edited-seatbelt",
            "profiles/scip-macos-seatbelt.sb",
            format!("{V310_MACOS_SEATBELT_PROFILE}\n;; local custom team note\n"),
        ),
        (
            "edited-linux-sandbox",
            "scripts/cortex-scip-linux-sandbox.sh",
            format!("{V310_LINUX_SANDBOX_SCRIPT}\n# local custom team note\n"),
        ),
    ] {
        let edited_tmp = ScopedTempDir::new(label);
        let edited_ws = edited_tmp.path.join("ws");
        let edited_ch = edited_tmp.path.join("ch");
        fs::create_dir_all(&edited_ws).unwrap();
        fs::create_dir_all(&edited_ch).unwrap();
        let edited_path = edited_ws.join(rel);
        fs::create_dir_all(edited_path.parent().unwrap()).unwrap();
        fs::write(&edited_path, body).unwrap();

        let mut edited_opts = UpgradeOptions::new(edited_ws, edited_ch);
        edited_opts.skip_db = true;
        edited_opts.target_version_override = Some("3.11.0".to_string());
        let edited_plan = plan_upgrade(&edited_opts).expect("plan edited workspace");
        let edited_entry = edited_plan
            .entries
            .iter()
            .find(|e| e.path == rel)
            .unwrap_or_else(|| panic!("missing plan entry for edited {rel}"));
        assert_eq!(
            edited_entry.classification,
            UpgradeClass::ConflictNeedsMerge,
            "locally edited {rel} must classify as CONFLICT_NEEDS_MERGE"
        );
    }
}

const V3110_CANONICAL_CORTEX_CI_YML: &str = r#"# File: .github/workflows/cortex-ci.yml
name: CORTEX-OS Architectural & Security CI Gate

on:
  pull_request:
    types: [opened, synchronize, reopened, labeled, unlabeled]
  push:
    branches: [main]
  workflow_dispatch:
    inputs:
      run_tier2_scip:
        description: "Force Tier 2 SCIP cross-file assertion gate"
        required: false
        type: boolean
        default: true

permissions: {}

concurrency:
  group: cortex-ci-${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true

env:
  # Configure immutable @sha256:<64-hex> digest-pinned images via repository variables.
  CORTEX_CI_IMAGE: ${{ vars.CORTEX_CI_IMAGE }}
  CORTEX_SCIP_IMAGE: ${{ vars.CORTEX_SCIP_IMAGE }}
  MI_PURGE_DELAY: "0"

jobs:
  tier1-ast-gate:
    name: "Tier 1: Stateless AST & Policy Tamper Gate (P95 < 15s CI / <= 8s local, <120 MB RSS)"
    runs-on: ubuntu-latest
    timeout-minutes: 5
    permissions:
      contents: read
      pull-requests: read
      security-events: write
    outputs:
      base_sha: ${{ steps.git_endpoints.outputs.base_sha }}
      head_sha: ${{ steps.git_endpoints.outputs.head_sha }}

    steps:
      - name: Checkout full commit graph with blobless filter (PATCH-V33-07)
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          fetch-depth: 0
          filter: blob:none

      - name: Verify non-shallow graph, hydrate endpoints, and scrub Git credentials
        id: git_endpoints
        shell: bash
        run: |
          set -euo pipefail
          GIT_DIR="$(git rev-parse --git-dir)"
          if [ -f "${GIT_DIR}/shallow" ]; then
            echo "::error::CORTEX_ERR_SHALLOW_REPO: shallow clone cannot compute merge-base or renames" >&2
            exit 64
          fi

          if [ "${{ github.event_name }}" = "pull_request" ] && [ -n "${{ github.event.pull_request.base.sha }}" ]; then
            BASE_REF="${{ github.event.pull_request.base.sha }}"
            HEAD_SHA="$(git rev-parse HEAD^2 2>/dev/null || echo "${{ github.event.pull_request.head.sha }}")"
            MERGE_BASE="$(git merge-base "$BASE_REF" "$HEAD_SHA")"
          else
            # Fallback for push events on main / workflow_dispatch
            HEAD_SHA="${{ github.sha }}"
            MERGE_BASE="${{ github.event.before }}"
            if [ -z "$MERGE_BASE" ] || [ "$MERGE_BASE" = "0000000000000000000000000000000000000000" ]; then
              MERGE_BASE="$(git rev-parse "${HEAD_SHA}^1" 2>/dev/null || echo "$HEAD_SHA")"
            fi
          fi

          echo "base_sha=${MERGE_BASE}" >> "$GITHUB_OUTPUT"
          echo "head_sha=${HEAD_SHA}" >> "$GITHUB_OUTPUT"

          mkdir -p .cortex-ci-tmp

          # Hydrate promisor blobs on private repos while Git credentials are active,
          # compute two-endpoint rename map with unquoted UTF-8 paths ([SERAPH-S4-04])
          git -c core.quotePath=false diff -M70% --name-status --diff-filter=R "$MERGE_BASE" "$HEAD_SHA" \
            > .cortex-ci-tmp/rename-map.tsv
          git -c core.quotePath=false diff --name-only "$MERGE_BASE" "$HEAD_SHA" \
            > .cortex-ci-tmp/changed-files.txt

          git archive "$MERGE_BASE" >/dev/null
          git archive "$HEAD_SHA" >/dev/null

          # Materialize clean read-only --base policy tree outside writable workspace (`#11`, `#56`)
          if [ -L .cortex-ci-tmp ] || [ -L .cortex-ci-tmp/base-policy ]; then
            echo "::error::POLICY_TAMPER_DETECTED: symlinked .cortex-ci-tmp directory" >&2
            exit 78
          fi
          chmod -R u+w .cortex-ci-tmp/base-policy 2>/dev/null || true
          rm -rf .cortex-ci-tmp/base-policy
          mkdir -p .cortex-ci-tmp/base-policy
          if git ls-tree -r "$MERGE_BASE" -- .cortex _cortex _genesis .cortex-pack policy.lock.json | grep -Eq '^120000 '; then
            echo "::error::POLICY_TAMPER_DETECTED: symlinked policy entry in MERGE_BASE" >&2
            exit 78
          fi
          for policy_path in .cortex/rules _cortex/decisions _genesis/constitution.yaml _genesis/maintainers.toml .cortex-pack policy.lock.json; do
            if git cat-file -e "${MERGE_BASE}:${policy_path}" 2>/dev/null; then
              git archive "$MERGE_BASE" "$policy_path" | tar --no-same-owner --no-same-permissions -x -C .cortex-ci-tmp/base-policy
            fi
          done
          chmod -R a-w .cortex-ci-tmp/base-policy
          # Immediately scrub persisted GitHub auth headers before any container or PR code runs
          git config --local --unset-all http.https://github.com/.extraheader || true

      - name: Enforce --base Policy Tamper Lock (POLICY_TAMPER_DETECTED)
        shell: bash
        env:
          HAS_POLICY_APPROVAL: ${{ github.event_name == 'pull_request' && contains(github.event.pull_request.labels.*.name, 'cortex:policy-approved') }}
        run: |
          set -euo pipefail
          BASE_SHA="${{ steps.git_endpoints.outputs.base_sha }}"
          HEAD_SHA="${{ steps.git_endpoints.outputs.head_sha }}"

          TAMPER_FILES="$(git -c core.quotePath=false diff --no-renames --name-only "$BASE_SHA" "$HEAD_SHA" -- \
            ':(icase).cortex' ':(icase).cortex/**' ':(icase)**/.cortex' ':(icase)**/.cortex/**' \
            ':(icase)_cortex' ':(icase)_cortex/**' ':(icase)**/_cortex' ':(icase)**/_cortex/**' \
            ':(icase)_genesis' ':(icase)_genesis/**' ':(icase)**/_genesis' ':(icase)**/_genesis/**' \
            ':(icase).agents' ':(icase).agents/**' ':(icase)**/.agents' ':(icase)**/.agents/**' \
            ':(icase).agent' ':(icase).agent/**' ':(icase)**/.agent' ':(icase)**/.agent/**' \
            ':(icase)_agents' ':(icase)_agents/**' ':(icase)**/_agents' ':(icase)**/_agents/**' \
            ':(icase)_agent' ':(icase)_agent/**' ':(icase)**/_agent' ':(icase)**/_agent/**' \
            ':(icase).antigravity-plugin' ':(icase).antigravity-plugin/**' ':(icase)**/.antigravity-plugin' ':(icase)**/.antigravity-plugin/**' \
            ':(icase).gemini-plugin' ':(icase).gemini-plugin/**' ':(icase)**/.gemini-plugin' ':(icase)**/.gemini-plugin/**' \
            ':(icase).claude-plugin' ':(icase).claude-plugin/**' ':(icase)**/.claude-plugin' ':(icase)**/.claude-plugin/**' \
            ':(icase).gemini' ':(icase).gemini/**' ':(icase)**/.gemini' ':(icase)**/.gemini/**' \
            ':(icase)gemini-extension.json' ':(icase)**/gemini-extension.json' \
            ':(icase)GEMINI.md' ':(icase)**/GEMINI.md' \
            ':(icase)AGENTS.md' ':(icase)**/AGENTS.md' \
            ':(icase)CLAUDE.md' ':(icase)**/CLAUDE.md' \
            ':(icase).mcp.json' ':(icase)**/.mcp.json' \
            ':(icase).claude' ':(icase).claude/**' ':(icase)**/.claude' ':(icase)**/.claude/**' \
            ':(icase).cursor' ':(icase).cursor/**' ':(icase)**/.cursor' ':(icase)**/.cursor/**' \
            ':(icase).opencode' ':(icase).opencode/**' ':(icase)**/.opencode' ':(icase)**/.opencode/**' \
            ':(icase)opencode.json' ':(icase)**/opencode.json' \
            ':(icase)opencode.jsonc' ':(icase)**/opencode.jsonc' \
            ':(icase).pi' ':(icase).pi/**' ':(icase)**/.pi' ':(icase)**/.pi/**' \
            ':(icase).github/workflows/cortex-ci.yml' ':(icase)cortex-ci.yml' ':(icase)**/cortex-ci.yml' \
            ':(icase)profiles/.srt-settings.json' ':(icase).srt-settings.json' ':(icase)**/.srt-settings.json' \
            ':(icase)profiles/scip-macos-seatbelt.sb' ':(icase)scip-macos-seatbelt.sb' ':(icase)**/scip-macos-seatbelt.sb' \
            ':(icase)scripts/cortex-scip-linux-sandbox.sh' ':(icase)cortex-scip-linux-sandbox.sh' ':(icase)**/cortex-scip-linux-sandbox.sh' \
            ':(icase)scripts/cortex-orchestrate-guard.sh' ':(icase)cortex-orchestrate-guard.sh' ':(icase)**/cortex-orchestrate-guard.sh' \
            ':(icase)scripts/cortex-toolchain-install.sh' ':(icase)cortex-toolchain-install.sh' ':(icase)**/cortex-toolchain-install.sh' \
            ':(icase).cortex-pack' ':(icase).cortex-pack/**' ':(icase)**/.cortex-pack' ':(icase)**/.cortex-pack/**' ':(icase)*.cortex-pack' ':(icase)**/*.cortex-pack' \
            ':(icase)toolchains.lock.json' ':(icase)**/toolchains.lock.json' \
            ':(icase)policy.lock.json' ':(icase)**/policy.lock.json' \
            ':(icase).container-use' ':(icase).container-use/**' ':(icase)**/.container-use' ':(icase)**/.container-use/**' \
            ':(icase)ws_cap.token' ':(icase)**/ws_cap.token' \
            ':(icase)grants.key' ':(icase)**/grants.key' \
            ':(icase)snapshot.key' ':(icase)**/snapshot.key' \
            ':(icase)dek_keyring.json' ':(icase)**/dek_keyring.json' \
            ':(icase)webauthn_creds.json' ':(icase)**/webauthn_creds.json' \
            ':(icase)com.cortex.serve.plist' ':(icase)**/com.cortex.serve.plist' \
            ':(icase)cortex-serve.socket' ':(icase)**/cortex-serve.socket' \
            ':(icase)cortex-serve.service' ':(icase)**/cortex-serve.service' \
            ':(icase).netrc' ':(icase)**/.netrc' \
            ':(icase).npmrc' ':(icase)**/.npmrc' \
            ':(icase).pypirc' ':(icase)**/.pypirc' \
            ':(icase).git-credentials' ':(icase)**/.git-credentials' \
            ':(icase).cortex-ci-tmp' ':(icase).cortex-ci-tmp/**' \
            ':(icase).cortex-ci-out' ':(icase).cortex-ci-out/**' \
            ':(icase).cortex-tier2-out' ':(icase).cortex-tier2-out/**' \
            ':(icase).env' ':(icase).env.*' ':(icase)**/.env' ':(icase)**/.env.*' \
            ':(exclude,icase).env.example' ':(exclude,icase)**/.env.example' \
            ':(exclude,icase).env.sample' ':(exclude,icase)**/.env.sample' \
            ':(exclude,icase).env.template' ':(exclude,icase)**/.env.template' \
            ':(exclude,icase).env.dist' ':(exclude,icase)**/.env.dist' || true)"

          if [ -n "$TAMPER_FILES" ] && [ "${HAS_POLICY_APPROVAL}" != "true" ]; then
            echo "::error::POLICY_TAMPER_DETECTED: Protected policy/workflow/sandbox paths modified without CODEOWNERS + 'cortex:policy-approved' label:"
            echo "$TAMPER_FILES"
            exit 78
          fi

          # Quarantine unapproved external PR markdown asserting HUMAN_VERIFIED frontmatter (PATCH-V33-08)
          while IFS= read -r -d '' md_file; do
            [ -n "$md_file" ] || continue
            if git show "${HEAD_SHA}:${md_file}" 2>/dev/null | grep -Eq '^epistemic_status:\s*HUMAN_VERIFIED'; then
              if [ "${HAS_POLICY_APPROVAL}" != "true" ]; then
                echo "::warning file=${md_file}::External PR frontmatter HUMAN_VERIFIED downgraded to PROVISIONAL quarantine"
              fi
            fi
          done < <(git -c core.quotePath=false diff -z --name-only "$BASE_SHA" "$HEAD_SHA" -- ':(icase)_cortex/decisions/**/*.md' ':(icase)docs/adr/**/*.md' || true)

      - name: Run Stateless Tier 1 AST Gate (--network=none --read-only, --no-ignore)
        shell: bash
        env:
          HAS_POLICY_APPROVAL: ${{ github.event_name == 'pull_request' && contains(github.event.pull_request.labels.*.name, 'cortex:policy-approved') }}
          HAS_SUPPRESSION_APPROVAL: ${{ github.event_name == 'pull_request' && contains(github.event.pull_request.labels.*.name, 'cortex:suppression-approved') }}
        run: |
          set -euo pipefail
          BASE_SHA="${{ steps.git_endpoints.outputs.base_sha }}"
          HEAD_SHA="${{ steps.git_endpoints.outputs.head_sha }}"
          mkdir -p .cortex-ci-out
          APPROVAL_FLAGS=()
          if [ "${HAS_POLICY_APPROVAL}" = "true" ]; then
            APPROVAL_FLAGS+=(--policy-approved)
          fi
          if [ "${HAS_SUPPRESSION_APPROVAL}" = "true" ]; then
            APPROVAL_FLAGS+=(--suppression-approved)
          fi

          if ! printf '%s' "${CORTEX_CI_IMAGE}" | grep -Eq '^[^[:space:]@]+@sha256:[0-9a-f]{64}$'; then
            echo "::error::CHECKSUM_MISMATCH: CORTEX_CI_IMAGE must be pinned to an immutable @sha256:<64-hex> digest" >&2
            exit 74
          fi

          # Enforce stateless offline analysis: base policies mounted :ro, output owned by runner UID/GID, no network
          docker run --rm \
            --network=none \
            --read-only \
            --cap-drop=ALL \
            --security-opt=no-new-privileges:true \
            --user "$(id -u):$(id -g)" \
            --memory=192m \
            --tmpfs /tmp:rw,noexec,nosuid,size=64m \
            -v "${PWD}:/workspace:ro" \
            -v "${PWD}/.cortex-ci-tmp/base-policy:/policy-base:ro" \
            -v "${PWD}/.cortex-ci-tmp/rename-map.tsv:/run-meta/rename-map.tsv:ro" \
            -v "${PWD}/.cortex-ci-out:/out:rw" \
            -e MI_PURGE_DELAY=0 \
            "${CORTEX_CI_IMAGE}" \
            ci-check \
              --tier 1 \
              --base "$BASE_SHA" \
              --head "$HEAD_SHA" \
              --policy-dir /policy-base \
              --rename-map /run-meta/rename-map.tsv \
              --max-fanout-files 200 \
              --min-ast-nodes 15 \
              --min-normalized-tokens 25 \
              --no-ignore \
              ${APPROVAL_FLAGS[@]+"${APPROVAL_FLAGS[@]}"} \
              --sarif-out /out/cortex-tier1.sarif
      - name: Upload Tier 1 SARIF Results
        if: always() && hashFiles('.cortex-ci-out/cortex-tier1.sarif') != ''
        uses: github/codeql-action/upload-sarif@ce28f5bb42b7a9f2c824e633a3f6ee835bab6858 # v3.29.0
        with:
          sarif_file: .cortex-ci-out/cortex-tier1.sarif
          category: cortex-tier1-ast

  tier2-scip-deep-gate:
    name: "Tier 2: Isolated SCIP Path Assertion Gate (>=16 GB RAM, P95 < 90s)"
    needs: [tier1-ast-gate]
    if: >-
      (github.event_name == 'pull_request' && contains(github.event.pull_request.labels.*.name, 'cortex:tier2-scip')) ||
      (github.event_name == 'workflow_dispatch' && inputs.run_tier2_scip)
    # Must satisfy >= 16 GB RAM requirement for SCIP indexing (PATCH-V33-06)
    runs-on: ubuntu-latest-16core
    timeout-minutes: 20
    permissions:
      contents: read
      pull-requests: read
      security-events: write

    steps:
      - name: Checkout full commit graph with blobless filter
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          fetch-depth: 0
          filter: blob:none

      - name: Materialize detached BASE/HEAD shadow worktrees, trusted BASE sandbox script, scrub credentials & warm caches
        env:
          BASE_SHA: ${{ needs.tier1-ast-gate.outputs.base_sha }}
          HEAD_SHA: ${{ needs.tier1-ast-gate.outputs.head_sha }}
        shell: bash
        run: |
          set -euo pipefail
          TIER2_TMP="${RUNNER_TEMP}/cortex-tier2"
          chmod -R u+w "${TIER2_TMP}/base-policy" 2>/dev/null || true
          rm -rf "${TIER2_TMP}"
          mkdir -p "${TIER2_TMP}"/{base,head,out-base,out-head,cache,base-policy}
          mkdir -p .cortex-tier2-out

          git worktree add --detach "${TIER2_TMP}/base" "$BASE_SHA"
          git worktree add --detach "${TIER2_TMP}/head" "$HEAD_SHA"

          # Materialize base policy and trusted sandbox runner STRICTLY from BASE_SHA (never untrusted PR HEAD)
          if git ls-tree -r "$BASE_SHA" -- .cortex _cortex _genesis .cortex-pack policy.lock.json scripts/cortex-scip-linux-sandbox.sh | grep -Eq '^120000 '; then
            echo "::error::POLICY_TAMPER_DETECTED: symlinked policy or SCIP sandbox script in BASE_SHA" >&2
            exit 78
          fi
          for policy_path in .cortex/rules _cortex/decisions _genesis/constitution.yaml _genesis/maintainers.toml .cortex-pack policy.lock.json; do
            if git cat-file -e "${BASE_SHA}:${policy_path}" 2>/dev/null; then
              git archive "$BASE_SHA" "$policy_path" | tar --no-same-owner --no-same-permissions -x -C "${TIER2_TMP}/base-policy"
            fi
          done
          chmod -R a-w "${TIER2_TMP}/base-policy"
          git show "${BASE_SHA}:scripts/cortex-scip-linux-sandbox.sh" > "${TIER2_TMP}/trusted-scip-sandbox.sh"
          chmod 0700 "${TIER2_TMP}/trusted-scip-sandbox.sh"
          # Immediately scrub persisted GitHub auth headers BEFORE any dependency fetch / build hooks
          git config --local --unset-all http.https://github.com/.extraheader || true

          # Hydrate Rust/Node dependencies into isolated CI cache dirs BEFORE offline SCIP cut
          if [ -f "${TIER2_TMP}/base/Cargo.toml" ]; then
            CARGO_HOME="${TIER2_TMP}/cache/cargo" cargo fetch --locked --manifest-path "${TIER2_TMP}/base/Cargo.toml"
          fi
          if [ -f "${TIER2_TMP}/head/Cargo.toml" ]; then
            CARGO_HOME="${TIER2_TMP}/cache/cargo" cargo fetch --locked --manifest-path "${TIER2_TMP}/head/Cargo.toml"
          fi
          if [ -f "${TIER2_TMP}/head/pnpm-lock.yaml" ]; then
            PNPM_HOME="${TIER2_TMP}/cache/pnpm" pnpm fetch --frozen-lockfile --dir "${TIER2_TMP}/head"
          fi

      - name: Generate BASE & HEAD SCIP artifacts via BASE-pinned isolated sandbox (--ci-ephemeral --offline)
        env:
          CI: "true"
          NODE_OPTIONS: "--max-old-space-size=8192"
        shell: bash
        run: |
          set -euo pipefail
          TIER2_TMP="${RUNNER_TEMP}/cortex-tier2"
          if ! printf '%s' "${CORTEX_SCIP_IMAGE}" | grep -Eq '^[^[:space:]@]+@sha256:[0-9a-f]{64}$'; then
            echo "::error::CHECKSUM_MISMATCH: CORTEX_SCIP_IMAGE must be pinned to an immutable @sha256:<64-hex> digest" >&2
            exit 74
          fi

          "${TIER2_TMP}/trusted-scip-sandbox.sh" \
            --ci-ephemeral \
            --offline \
            --worktree "${TIER2_TMP}/base" \
            --cargo-home "${TIER2_TMP}/cache/cargo" \
            --scip-out "${TIER2_TMP}/out-base/base.scip"

          "${TIER2_TMP}/trusted-scip-sandbox.sh" \
            --ci-ephemeral \
            --offline \
            --worktree "${TIER2_TMP}/head" \
            --cargo-home "${TIER2_TMP}/cache/cargo" \
            --scip-out "${TIER2_TMP}/out-head/head.scip"

      - name: Run Stateless Tier 2 SCIP Gate (--base-scip & --head-scip)
        shell: bash
        env:
          HAS_POLICY_APPROVAL: ${{ github.event_name == 'pull_request' && contains(github.event.pull_request.labels.*.name, 'cortex:policy-approved') }}
          HAS_SUPPRESSION_APPROVAL: ${{ github.event_name == 'pull_request' && contains(github.event.pull_request.labels.*.name, 'cortex:suppression-approved') }}
        run: |
          set -euo pipefail
          BASE_SHA="${{ needs.tier1-ast-gate.outputs.base_sha }}"
          HEAD_SHA="${{ needs.tier1-ast-gate.outputs.head_sha }}"
          TIER2_TMP="${RUNNER_TEMP}/cortex-tier2"
          mkdir -p .cortex-tier2-out
          APPROVAL_FLAGS=()
          if [ "${HAS_POLICY_APPROVAL}" = "true" ]; then
            APPROVAL_FLAGS+=(--policy-approved)
          fi
          if [ "${HAS_SUPPRESSION_APPROVAL}" = "true" ]; then
            APPROVAL_FLAGS+=(--suppression-approved)
          fi

          if ! printf '%s' "${CORTEX_CI_IMAGE}" | grep -Eq '^[^[:space:]@]+@sha256:[0-9a-f]{64}$'; then
            echo "::error::CHECKSUM_MISMATCH: CORTEX_CI_IMAGE must be pinned to an immutable @sha256:<64-hex> digest" >&2
            exit 74
          fi

          docker run --rm \
            --network=none \
            --read-only \
            --cap-drop=ALL \
            --security-opt=no-new-privileges:true \
            --user "$(id -u):$(id -g)" \
            --tmpfs /tmp:rw,noexec,nosuid,size=128m \
            -v "${PWD}:/workspace:ro" \
            -v "${TIER2_TMP}/base-policy:/policy-base:ro" \
            -v "${TIER2_TMP}/out-base/base.scip:/scip/base.scip:ro" \
            -v "${TIER2_TMP}/out-head/head.scip:/scip/head.scip:ro" \
            -v "${PWD}/.cortex-tier2-out:/out:rw" \
            -e MI_PURGE_DELAY=0 \
            "${CORTEX_CI_IMAGE}" \
            ci-check \
              --tier 2 \
              --base "$BASE_SHA" \
              --head "$HEAD_SHA" \
              --policy-dir /policy-base \
              --base-scip /scip/base.scip \
              --head-scip /scip/head.scip \
              --no-ignore \
              ${APPROVAL_FLAGS[@]+"${APPROVAL_FLAGS[@]}"} \
              --sarif-out /out/cortex-tier2.sarif
      - name: Upload Tier 2 SARIF Results
        if: always() && hashFiles('.cortex-tier2-out/cortex-tier2.sarif') != ''
        uses: github/codeql-action/upload-sarif@ce28f5bb42b7a9f2c824e633a3f6ee835bab6858 # v3.29.0
        with:
          sarif_file: .cortex-tier2-out/cortex-tier2.sarif
          category: cortex-tier2-scip
"#;

#[test]
#[allow(clippy::cognitive_complexity)]
fn v3110_cortex_ci_template_upgrades_cleanly_and_new_canonical_yaml_is_valid() {
    assert_eq!(HISTORICAL_V3110_HASHES.len(), 9);

    let v3110_ci_sha = sha256_hex(V3110_CANONICAL_CORTEX_CI_YML.as_bytes());
    assert_eq!(
        v3110_ci_sha,
        "3ff7fd8c42a9753b12a578b6791e6385bc371ae018d9e8bf3b885dbb860ef9c6"
    );
    assert_ne!(sha256_hex(CANONICAL_CORTEX_CI_YML.as_bytes()), v3110_ci_sha);

    // Pinned v3.11.0 SHA-256 digests from `historical_template_hashes.json` (never hash live
    // templates here so later template evolutions do not break historical v3.11.0 coverage tests).
    let seatbelt_v3110_sha = "e05eea24858f12778cb74579b74ecda33a867d2b2c7df4ce95200a91a00542aa";
    let linux_v3110_sha = "41dd0728c4f8b71277d7fa5df1324f4b06557ed29cef6b6dd33f3bc77a47fa95";
    let adr_v3110_sha = "775112bdf428b0fdec60671bc96afecc730215e59286408baa0e5941cc630527";
    let records = historical_template_records();

    for (rel, expected_sha) in [
        (".github/workflows/cortex-ci.yml", v3110_ci_sha.as_str()),
        ("profiles/scip-macos-seatbelt.sb", seatbelt_v3110_sha),
        ("scripts/cortex-scip-linux-sandbox.sh", linux_v3110_sha),
    ] {
        assert!(
            HISTORICAL_V3110_HASHES
                .iter()
                .any(|(p, h)| *p == rel && *h == expected_sha),
            "HISTORICAL_V3110_HASHES missing digest ({expected_sha}) for {rel}"
        );
        assert!(
            records
                .iter()
                .any(|r| r.rel_path == rel && r.version == "3.11.0" && r.sha256 == expected_sha),
            "historical_template_records missing v3.11.0 {rel}"
        );
        let matched_ver = assert_newest_historical_match(rel, expected_sha, "3.11.0");
        if rel == ".github/workflows/cortex-ci.yml" {
            assert_eq!(matched_ver, "3.11.0");
        }
    }
    for rel in ADR_SKILL_PATHS {
        assert!(
            HISTORICAL_V3110_HASHES
                .iter()
                .any(|(p, h)| *p == rel && *h == adr_v3110_sha),
            "HISTORICAL_V3110_HASHES missing ADR skill digest ({adr_v3110_sha}) for {rel}"
        );
    }
    if env!("CARGO_PKG_VERSION") == "3.11.0" {
        let plugin_bytes = serialize_pretty_json(&antigravity_plugin_json()).expect("plugin json");
        let plugin_v3110_sha = sha256_hex(&plugin_bytes);
        assert!(
            HISTORICAL_V3110_HASHES
                .iter()
                .any(|(p, h)| *p == ".agents/plugins/cortex-os/plugin.json" && *h == plugin_v3110_sha),
            "HISTORICAL_V3110_HASHES missing v3.11.0 plugin.json digest ({plugin_v3110_sha})"
        );
    }

    // Validate new CANONICAL_CORTEX_CI_YML parses cleanly as YAML and enforces Node 24 + GHCR + push safety.
    let parsed: serde_yaml::Value =
        serde_yaml::from_str(CANONICAL_CORTEX_CI_YML).expect("CANONICAL_CORTEX_CI_YML valid YAML");
    let jobs = parsed["jobs"].as_mapping().expect("jobs mapping");
    for (job_name, expected_runner) in [
        ("tier1-ast-gate", "${{ vars.CORTEX_TIER1_RUNNER || 'ubuntu-24.04' }}"),
        ("tier2-scip-deep-gate", "${{ vars.CORTEX_TIER2_RUNNER || 'ubuntu-24.04' }}"),
    ] {
        let job = jobs
            .get(serde_yaml::Value::String(job_name.to_string()))
            .unwrap_or_else(|| panic!("missing job {job_name}"));
        assert_eq!(job["runs-on"].as_str(), Some(expected_runner));
        assert_eq!(job["permissions"]["packages"].as_str(), Some("read"));
        let steps = job["steps"].as_sequence().expect("steps sequence");
        for step in steps {
            if let Some(run_block) = step.get("run").and_then(serde_yaml::Value::as_str) {
                assert!(
                    !run_block.contains("${{ secrets."),
                    "secret interpolated directly inside run: in {job_name}"
                );
                assert!(
                    !run_block.contains("${{ vars."),
                    "vars.* interpolated directly inside run: in {job_name}"
                );
            }
        }
    }
    assert!(CANONICAL_CORTEX_CI_YML.contains("actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5"));
    assert!(CANONICAL_CORTEX_CI_YML.contains("github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4"));
    assert!(!CANONICAL_CORTEX_CI_YML.contains("ubuntu-latest-16core"));
    assert!(CANONICAL_CORTEX_CI_YML.contains("git cat-file -e \"${MERGE_BASE}^{commit}\""));
    assert!(CANONICAL_CORTEX_CI_YML.contains("github.ref == 'refs/heads/main' || github.ref == 'refs/heads/master'"));
    assert!(CANONICAL_CORTEX_CI_YML.contains("GHCR_TOKEN: ${{ secrets.GITHUB_TOKEN }}"));
    assert!(CANONICAL_CORTEX_CI_YML.contains("docker login ghcr.io -u \"${GITHUB_ACTOR}\" --password-stdin"));
    assert!(CANONICAL_CORTEX_CI_YML.contains("docker logout ghcr.io"));

    // 1. Unmanaged v3.11.0 workspace with v3.11.0 cortex-ci.yml plans cleanly with 0 conflicts.
    let unmanaged_tmp = ScopedTempDir::new("unmanaged-v3110-ci");
    let unmanaged_ws = unmanaged_tmp.path.join("ws");
    let unmanaged_ch = unmanaged_tmp.path.join("ch");
    fs::create_dir_all(unmanaged_ws.join(".github/workflows")).unwrap();
    fs::create_dir_all(&unmanaged_ch).unwrap();
    let ci_rel = ".github/workflows/cortex-ci.yml";
    fs::write(unmanaged_ws.join(ci_rel), V3110_CANONICAL_CORTEX_CI_YML).unwrap();

    let mut unmanaged_opts = UpgradeOptions::new(unmanaged_ws, unmanaged_ch);
    unmanaged_opts.skip_db = true;
    unmanaged_opts.target_version_override = Some("3.11.1".to_string());
    let unmanaged_plan = plan_upgrade(&unmanaged_opts).expect("plan unmanaged v3.11.0");
    let ci_entry = unmanaged_plan
        .entries
        .iter()
        .find(|e| e.path == ci_rel)
        .expect("plan missing cortex-ci.yml");
    assert_eq!(ci_entry.classification, UpgradeClass::SafeTemplateUpdate);
    assert!(
        !unmanaged_plan
            .entries
            .iter()
            .any(|e| e.classification == UpgradeClass::ConflictNeedsMerge)
    );

    // 2. Managed v3.11.0 workspace upgrades cleanly with 0 sidecars and converges DOC-10 to ok.
    let managed_tmp = ScopedTempDir::new("managed-v3110-ci");
    let managed_ws = managed_tmp.path.join("ws");
    let managed_ch = managed_tmp.path.join("ch");
    fs::create_dir_all(managed_ws.join(".github/workflows")).unwrap();
    fs::create_dir_all(&managed_ch).unwrap();
    fs::write(managed_ws.join(ci_rel), V3110_CANONICAL_CORTEX_CI_YML).unwrap();

    let mut manifest = ManagedLockManifest::new("3.11.0");
    manifest.entries.insert(
        ci_rel.to_string(),
        ManagedEntry {
            managed_version: "3.11.0".to_string(),
            template_hash: v3110_ci_sha,
            mode: ManagedMode::FullTemplate,
            customization: None,
        },
    );
    write_manifest_nofollow(&managed_ws, &manifest).unwrap();

    let mut managed_opts = UpgradeOptions::new(managed_ws.clone(), managed_ch.clone());
    managed_opts.skip_db = true;
    managed_opts.target_version_override = Some("3.11.1".to_string());
    let report = apply_upgrade_verified(&managed_opts, HumanApproval::verified_tty("tty"))
        .expect("v3.11.0 -> v3.11.1 apply must succeed");
    assert!(report.merge_files.is_empty());
    assert!(report.updated_files.iter().any(|p| p == ci_rel));
    assert_eq!(
        fs::read_to_string(managed_ws.join(ci_rel)).unwrap(),
        CANONICAL_CORTEX_CI_YML
    );

    let mut fail_after = None;
    let doc10_after = run_doc10_template_drift_check_with_cortex_home(
        &managed_ws,
        Some(&managed_ch),
        Some("3.11.1"),
        &mut fail_after,
    );
    assert!(fail_after.is_none());
    assert_eq!(
        doc10_after.check.status,
        "ok",
        "post-upgrade DOC-10 detail={}",
        doc10_after.check.detail
    );

    // 3. Locally edited v3.11.0 cortex-ci.yml still triggers non-destructive CONFLICT_NEEDS_MERGE.
    let edited_tmp = ScopedTempDir::new("edited-v3110-ci");
    let edited_ws = edited_tmp.path.join("ws");
    let edited_ch = edited_tmp.path.join("ch");
    fs::create_dir_all(edited_ws.join(".github/workflows")).unwrap();
    fs::create_dir_all(&edited_ch).unwrap();
    fs::write(
        edited_ws.join(ci_rel),
        format!("{V3110_CANONICAL_CORTEX_CI_YML}\n# local team customization\n"),
    )
    .unwrap();
    let mut edited_opts = UpgradeOptions::new(edited_ws, edited_ch);
    edited_opts.skip_db = true;
    edited_opts.target_version_override = Some("3.11.1".to_string());
    let edited_plan = plan_upgrade(&edited_opts).expect("plan edited v3.11.0 ci");
    let edited_ci = edited_plan
        .entries
        .iter()
        .find(|e| e.path == ci_rel)
        .expect("missing edited cortex-ci.yml");
    assert_eq!(edited_ci.classification, UpgradeClass::ConflictNeedsMerge);
}
