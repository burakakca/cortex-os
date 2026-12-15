#!/usr/bin/env bash
# File: scripts/build-linux-gnu-manylinux228.sh
set -euo pipefail

ARCH="${1:-x86_64}"
case "$ARCH" in
  x86_64|aarch64) ;;
  *) echo "Unsupported arch: $ARCH (expected x86_64 or aarch64)" >&2; exit 64 ;;
esac

TARGET="${ARCH}-unknown-linux-gnu"
DIST_DIR="${DIST_DIR:-./dist/${TARGET}}"
CARGO_PROFILE="${CARGO_PROFILE:-dist}"
PROFILE_DIR="${CARGO_PROFILE}"
if [ "${PROFILE_DIR}" = "dev" ]; then
  PROFILE_DIR="debug"
fi
# ADR-0007 lockstep ORT ABI alignment: ort 2.0.0-rc.15 / ort-sys (`api-31`, ORT_API_VERSION=31)
ORT_VERSION="${ORT_VERSION:-1.31.0}"

mkdir -p "$DIST_DIR"

# Option A (Preferred): cargo-zigbuild enforcing glibc 2.28 ABI ceiling
CARGO_INCREMENTAL=0 cargo zigbuild \
  --profile "${CARGO_PROFILE}" \
  --locked \
  --target "${TARGET}.2.28" \
  --package cortex-cli \
  --bin cortex

cp "target/${TARGET}/${PROFILE_DIR}/cortex" "${DIST_DIR}/cortex"

# Verify no GLIBC_2.29+ dynamic symbol leaked into the ELF binary
if objdump -T "${DIST_DIR}/cortex" | grep -E 'GLIBC_2\.(29|3[0-9]|4[0-9])' ; then
  echo "ERROR: ELF binary references symbols newer than GLIBC_2.28" >&2
  exit 1
fi

# Verify DT_RUNPATH includes $ORIGIN so libonnxruntime.so loads alongside binary
if ! readelf -d "${DIST_DIR}/cortex" | grep -E "(RUNPATH|RPATH).*\\\$ORIGIN" ; then
  echo "ERROR: Missing \$ORIGIN RUNPATH for portable libonnxruntime.so loading" >&2
  exit 1
fi

# Verify optional sibling libonnxruntime.so also respects the glibc <= 2.28 manylinux_2_28 ceiling (ADR-0007)
ORT_DYLIB_CHECK_PATH="${ORT_DYLIB_CHECK_PATH:-${DIST_DIR}/libonnxruntime.so}"
if [ -f "${ORT_DYLIB_CHECK_PATH}" ] && [ ! -L "${ORT_DYLIB_CHECK_PATH}" ]; then
  if objdump -T "${ORT_DYLIB_CHECK_PATH}" | grep -E 'GLIBC_2\.(29|3[0-9]|4[0-9])' ; then
    echo "ERROR: ${ORT_DYLIB_CHECK_PATH} references symbols newer than GLIBC_2.28" >&2
    exit 1
  fi
fi

echo "OK: ${DIST_DIR}/cortex verified for glibc >= 2.28 with \$ORIGIN RUNPATH (ORT ${ORT_VERSION} api-31 sibling lib)"
