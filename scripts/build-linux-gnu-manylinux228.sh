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
ORT_VERSION="${ORT_VERSION:-1.20.1}"

mkdir -p "$DIST_DIR"

# Option A (Preferred): cargo-zigbuild enforcing glibc 2.28 ABI ceiling
cargo zigbuild --release --target "${TARGET}.2.28" --package cortex-cli --bin cortex

cp "target/${TARGET}/release/cortex" "${DIST_DIR}/cortex"

# Verify no GLIBC_2.29+ dynamic symbol leaked into the ELF binary
if objdump -T "${DIST_DIR}/cortex" | grep -E 'GLIBC_2\.(29|3[0-9]|4[0-9])' ; then
  echo "ERROR: ELF binary references symbols newer than GLIBC_2.28" >&2
  exit 1
fi

# Verify DT_RUNPATH includes $ORIGIN so libonnxruntime.so loads alongside binary
if ! readelf -d "${DIST_DIR}/cortex" | grep -E '(RUNPATH|RPATH).*\$ORIGIN' ; then
  echo "ERROR: Missing \$ORIGIN RUNPATH for portable libonnxruntime.so loading" >&2
  exit 1
fi

echo "OK: ${DIST_DIR}/cortex verified for glibc >= 2.28 with \$ORIGIN RUNPATH (ORT ${ORT_VERSION} sibling lib)"
