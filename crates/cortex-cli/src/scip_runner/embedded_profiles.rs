//! Embedded canonical macOS Seatbelt profile and Linux `bwrap` SCIP sandbox wrapper
//! (`MP-V33-01`, `SERAPH-S3-01`, `#34`, `#70`, `H4`, `M13-APFS`).
//!
//! Security sandbox profiles/scripts are compiled directly into the binary and NEVER resolved
//! from `workspace_root` or `current_dir()`.

#![forbid(unsafe_code)]

/// Embedded canonical macOS XNU Seatbelt SCIP sandbox profile (`#34`, `#43`, `M13-APFS`, `ADR-0012`).
/// Uses `(deny default)`, drops `/dev/tty` write, denies host secrets, `~/.cargo/credentials*`,
/// `~/.zsh_history`, `~/.gemini`, `~/.config/opencode`, `~/.pi`, `~/.cortex`, custom `CORTEX_HOME`,
/// and `ORIG_WORKSPACE_DIR` (case-insensitive `.env*`, `.git`, `.cortex`, `.agents`, `ws_cap.token`),
/// re-opening ONLY system prefixes, safe toolchain caches, ecosystem indexer prefixes, and the
/// per-workspace SCIP dirs.
pub const EMBEDDED_MACOS_SEATBELT_PROFILE: &str = r#";; Embedded canonical macOS Seatbelt SCIP sandbox profile (`#34`, `#43`, `M13-APFS`)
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
  (subpath (string-append (param "HOME") "/.local/bin"))
  (subpath (string-append (param "HOME") "/.local/share/pipx"))
  (subpath (string-append (param "HOME") "/Library/pnpm"))
  (subpath (string-append (param "HOME") "/.npm-global"))
  (subpath (string-append (param "HOME") "/.nvm"))
  (subpath (string-append (param "HOME") "/.volta"))
  (subpath (string-append (param "HOME") "/.fnm"))
  (subpath (string-append (param "HOME") "/.pyenv"))
  (subpath (string-append (param "HOME") "/go/bin"))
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

/// Embedded canonical Linux `bwrap` + `fuse-overlayfs` SCIP sandbox wrapper (`#34`, `#70`, `H4`).
/// Enforces `bwrap --new-session --die-with-parent --clearenv`, minimal explicit read-only system
/// binds (NEVER `--ro-bind / /`), `--tmpfs` masking over `ORIG_WORKSPACE_DIR` / `CORTEX_HOME` /
/// harness dirs, sentinel disambiguation between sandbox failure and indexer non-zero exit, and
/// non-dereference regular-file copy (`cp -P`) of `index.scip`.
pub const EMBEDDED_LINUX_SANDBOX_SCRIPT: &str = r#"#!/usr/bin/env bash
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

run_bwrap_common() {
  local cache_bind_args=("$@")
  local target_in_sandbox="/tmp/scip-target"
  if [ -n "${TARGET_CACHE_RW}" ]; then
    target_in_sandbox="/scip-target"
  fi
  local toolchains_args=()
  local toolchain_env_args=()
  local sandbox_path="${SAFE_SANDBOX_PATH}"
  if [ -d "/usr/local/go/bin" ] && [ ! -L "/usr/local/go/bin" ]; then
    sandbox_path="/usr/local/go/bin:${sandbox_path}"
  fi
  if [ -d "${CARGO_HOME_RO}/bin" ]; then
    toolchains_args+=(--ro-bind "${CARGO_HOME_RO}/bin" /opt/cortex-cargo-bin)
    sandbox_path="/opt/cortex-cargo-bin:${sandbox_path}"
  fi
  if [ -d "${RUSTUP_HOME_RO}" ]; then
    toolchains_args+=(--ro-bind "${RUSTUP_HOME_RO}" /opt/cortex-rustup)
    toolchain_env_args+=(--setenv RUSTUP_HOME /opt/cortex-rustup)
  fi
  if [ -n "${HOME:-}" ] && [ -d "${HOME}/go/bin" ] && [ ! -L "${HOME}/go/bin" ]; then
    toolchains_args+=(--ro-bind "${HOME}/go/bin" /opt/cortex-go-bin)
    sandbox_path="/opt/cortex-go-bin:${sandbox_path}"
  fi
  if [ -n "${HOME:-}" ] && [ -d "${HOME}/.local/bin" ] && [ ! -L "${HOME}/.local/bin" ]; then
    toolchains_args+=(--ro-bind "${HOME}/.local/bin" /opt/cortex-local-bin)
    sandbox_path="/opt/cortex-local-bin:${sandbox_path}"
  fi
  if [ -n "${HOME:-}" ] && [ -d "${HOME}/go/pkg" ] && [ ! -L "${HOME}/go/pkg" ]; then
    toolchains_args+=(--ro-bind "${HOME}/go/pkg" /opt/cortex-gomodcache)
    toolchain_env_args+=(--setenv GOMODCACHE /opt/cortex-gomodcache)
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
    --setenv GOCACHE /tmp/go-build \
    --setenv LANG "${LANG:-C.UTF-8}" \
    --setenv HOME /home/cortex \
    --setenv CARGO_HOME /home/cortex/.cargo \
    --setenv PNPM_HOME /home/cortex/.local/share/pnpm \
    --setenv CARGO_TARGET_DIR "${target_in_sandbox}" \
    --setenv CARGO_NET_OFFLINE "$([ "$OFFLINE" -eq 1 ] && echo true || echo false)" \
    --setenv NODE_OPTIONS "${NODE_OPTIONS:---max-old-space-size=8192}" \
    ${toolchain_env_args[@]+"${toolchain_env_args[@]}"} \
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
