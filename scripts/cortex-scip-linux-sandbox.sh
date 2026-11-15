#!/usr/bin/env bash
# File: scripts/cortex-scip-linux-sandbox.sh
set -euo pipefail

CI_EPHEMERAL=0
OFFLINE=0
WORKTREE=""
CARGO_HOME_RO="${CARGO_HOME:-${HOME:-/root}/.cargo}"
PNPM_STORE_RO="${PNPM_HOME:-${HOME:-/root}/.local/share/pnpm/store}"
TARGET_CACHE_RW=""
SCIP_OUT=""
INDEXER_CMD=""

usage() {
  cat >&2 <<'EOF'
Usage: cortex-scip-linux-sandbox.sh --worktree <dir> --scip-out <file> [options]
  --ci-ephemeral         Allow ephemeral offline temp home ONLY when CI=true
  --offline              Pass --offline / --frozen-lockfile to indexers
  --cargo-home <dir>     Read-only host cargo registry/git directory
  --pnpm-store <dir>     Read-only host pnpm store directory
  --target-cache <dir>   Isolated persistent LRU target cache (~/.cortex/scip-cache/<ws>/target)
  --cmd <string>         Custom SCIP command (auto-detected if omitted)
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --ci-ephemeral) CI_EPHEMERAL=1; shift ;;
    --offline) OFFLINE=1; shift ;;
    --worktree) WORKTREE="$2"; shift 2 ;;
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
mkdir -p "$(dirname "$SCIP_OUT")"
SCIP_OUT_ABS="$(cd "$(dirname "$SCIP_OUT")" && pwd -P)/$(basename "$SCIP_OUT")"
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
CARGO_UPPER="${RUN_ROOT}/cargo-upper"
CARGO_WORK="${RUN_ROOT}/cargo-work"
PNPM_UPPER="${RUN_ROOT}/pnpm-upper"
PNPM_WORK="${RUN_ROOT}/pnpm-work"
PROBE_SRC="${RUN_ROOT}/probe-src"
PROBE_UPPER="${RUN_ROOT}/probe-upper"
PROBE_WORK="${RUN_ROOT}/probe-work"
CACHE_RO_MNT="${RUN_ROOT}/cargo-overlay"
PNPM_RO_MNT="${RUN_ROOT}/pnpm-overlay"

cleanup() {
  set +e
  if command -v fusermount3 >/dev/null 2>&1; then
    fusermount3 -u "${CACHE_RO_MNT}" >/dev/null 2>&1 || true
    fusermount3 -u "${PNPM_RO_MNT}" >/dev/null 2>&1 || true
  fi
  umount "${CACHE_RO_MNT}" >/dev/null 2>&1 || true
  umount "${PNPM_RO_MNT}" >/dev/null 2>&1 || true
  rm -rf "${RUN_ROOT}"
}
trap cleanup EXIT

mkdir -p "${OUT_DIR}" "${CARGO_UPPER}" "${CARGO_WORK}" "${PNPM_UPPER}" "${PNPM_WORK}" \
  "${PROBE_SRC}" "${PROBE_UPPER}" "${PROBE_WORK}" "${CACHE_RO_MNT}" "${PNPM_RO_MNT}"

build_extra_home_tmpfs() {
  EXTRA_HOME_TMPFS=()
  case "${HOME:-}" in
    ""|"/"|"/home"|"/home/"*|"/root"|"/root/"*|"/tmp"|"/tmp/"*) ;;
    *)
      if [ -d "${HOME}" ]; then
        EXTRA_HOME_TMPFS+=(--tmpfs "$HOME")
      fi
      ;;
  esac
}
build_extra_home_tmpfs

# Prefer bwrap + --unshare-net + empty --tmpfs /home & "$HOME" (hides ~/.ssh, ~/.aws, ~/.gemini, ~/.cortex)
run_bwrap_kernel_overlay() {
  command -v bwrap >/dev/null 2>&1 || return 1
  # Verify both unprivileged userns and bwrap --overlay work cleanly in a throwaway probe
  bwrap --unshare-all --unshare-net --ro-bind / / --tmpfs /home \
    --dir /home/probe --overlay-src "${PROBE_SRC}" --overlay "${PROBE_UPPER}" "${PROBE_WORK}" /home/probe/ov \
    /bin/true >/dev/null 2>&1 || return 1

  local cache_bind_args=()
  if [ -d "${CARGO_HOME_RO}" ]; then
    cache_bind_args+=(--overlay-src "${CARGO_HOME_RO}" --overlay "${CARGO_UPPER}" "${CARGO_WORK}" /home/cortex/.cargo)
  fi
  if [ -d "${PNPM_STORE_RO}" ]; then
    cache_bind_args+=(--overlay-src "${PNPM_STORE_RO}" --overlay "${PNPM_UPPER}" "${PNPM_WORK}" /home/cortex/.local/share/pnpm/store)
  fi
  local target_in_sandbox="/tmp/scip-target"
  if [ -n "${TARGET_CACHE_RW}" ]; then
    cache_bind_args+=(--bind "${TARGET_CACHE_RW}" /scip-target)
    target_in_sandbox="/scip-target"
  fi

  bwrap \
    --unshare-all \
    --unshare-net \
    --die-with-parent \
    --ro-bind / / \
    --tmpfs /home \
    --tmpfs /root \
    --tmpfs /tmp \
    ${EXTRA_HOME_TMPFS[@]+"${EXTRA_HOME_TMPFS[@]}"} \
    --dir /home/cortex \
    --proc /proc \
    --dev /dev \
    --ro-bind "${WORKTREE_ABS}" /workspace \
    ${cache_bind_args[@]+"${cache_bind_args[@]}"} \
    --bind "${OUT_DIR}" /out \
    --setenv HOME /home/cortex \
    --setenv CARGO_HOME /home/cortex/.cargo \
    --setenv PNPM_HOME /home/cortex/.local/share/pnpm \
    --setenv CARGO_TARGET_DIR "${target_in_sandbox}" \
    --setenv CARGO_NET_OFFLINE "$([ "$OFFLINE" -eq 1 ] && echo true || echo false)" \
    --setenv NODE_OPTIONS "${NODE_OPTIONS:---max-old-space-size=8192}" \
    --chdir /workspace \
    /bin/sh -c "${RUN_CMD}"
}

run_fuse_overlay_bwrap() {
  command -v bwrap >/dev/null 2>&1 || return 1
  command -v fuse-overlayfs >/dev/null 2>&1 || return 1
  [ -c /dev/fuse ] || return 1
  [ -r /dev/fuse ] && [ -w /dev/fuse ] || return 1

  local cache_bind_args=()
  if [ -d "${CARGO_HOME_RO}" ]; then
    fuse-overlayfs -o "lowerdir=${CARGO_HOME_RO},upperdir=${CARGO_UPPER},workdir=${CARGO_WORK}" "${CACHE_RO_MNT}" || return 1
    cache_bind_args+=(--bind "${CACHE_RO_MNT}" /home/cortex/.cargo)
  fi
  if [ -d "${PNPM_STORE_RO}" ]; then
    fuse-overlayfs -o "lowerdir=${PNPM_STORE_RO},upperdir=${PNPM_UPPER},workdir=${PNPM_WORK}" "${PNPM_RO_MNT}" || return 1
    cache_bind_args+=(--bind "${PNPM_RO_MNT}" /home/cortex/.local/share/pnpm/store)
  fi
  local target_in_sandbox="/tmp/scip-target"
  if [ -n "${TARGET_CACHE_RW}" ]; then
    cache_bind_args+=(--bind "${TARGET_CACHE_RW}" /scip-target)
    target_in_sandbox="/scip-target"
  fi

  bwrap \
    --unshare-all \
    --unshare-net \
    --die-with-parent \
    --ro-bind / / \
    --tmpfs /home \
    --tmpfs /root \
    --tmpfs /tmp \
    ${EXTRA_HOME_TMPFS[@]+"${EXTRA_HOME_TMPFS[@]}"} \
    --dir /home/cortex \
    --proc /proc \
    --dev /dev \
    --ro-bind "${WORKTREE_ABS}" /workspace \
    ${cache_bind_args[@]+"${cache_bind_args[@]}"} \
    --bind "${OUT_DIR}" /out \
    --setenv HOME /home/cortex \
    --setenv CARGO_HOME /home/cortex/.cargo \
    --setenv PNPM_HOME /home/cortex/.local/share/pnpm \
    --setenv CARGO_TARGET_DIR "${target_in_sandbox}" \
    --setenv CARGO_NET_OFFLINE "$([ "$OFFLINE" -eq 1 ] && echo true || echo false)" \
    --setenv NODE_OPTIONS "${NODE_OPTIONS:---max-old-space-size=8192}" \
    --chdir /workspace \
    /bin/sh -c "${RUN_CMD}"
}

if run_bwrap_kernel_overlay; then
  :
elif run_fuse_overlay_bwrap; then
  :
elif [ "${CI:-false}" = "true" ] && [ "${CI_EPHEMERAL}" -eq 1 ]; then
  # Tier-3 fallback inside CI containers where userns overlay & /dev/fuse are blocked:
  # NEVER run untrusted PR indexers bare on the runner VM; enforce offline container isolation.
  if [ "${OFFLINE}" -ne 1 ]; then
    echo "CORTEX_ERR_SANDBOX_UNAVAILABLE: --ci-ephemeral requires --offline to avoid network calls during untrusted SCIP execution" >&2
    exit 77
  fi
  if ! command -v docker >/dev/null 2>&1; then
    echo "CORTEX_ERR_SANDBOX_UNAVAILABLE: docker is required when --ci-ephemeral falls back without bwrap/fuse-overlayfs" >&2
    exit 77
  fi
  EPH_HOME="${RUN_ROOT}/eph-home"
  mkdir -p "${EPH_HOME}" "${OUT_DIR}" "${RUN_ROOT}/scip-target"
  if [ -d "${CARGO_HOME_RO}" ]; then
    cp -a "${CARGO_HOME_RO}" "${EPH_HOME}/.cargo"
  else
    mkdir -p "${EPH_HOME}/.cargo"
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
  # Fail-closed on developer workstations (never risk poisoning host ~/.cargo or ~/.cortex)
  echo "CORTEX_ERR_SANDBOX_UNAVAILABLE: Both kernel OverlayFS/bwrap and /dev/fuse fuse-overlayfs failed." >&2
  echo "Run 'cortex doctor' for Ubuntu 24.04 AppArmor profile / uidmap setup instructions." >&2
  exit 77
fi

cp "${OUT_DIR}/index.scip" "${SCIP_OUT_ABS}"
echo "OK: SCIP artifact written to ${SCIP_OUT_ABS}"
