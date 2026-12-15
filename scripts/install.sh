#!/bin/sh
# Verified prebuilt release installer for CORTEX-OS.
# Downloads the matching GitHub Release archive + SHA256SUMS.txt, verifies SHA-256
# before extraction, smoke-tests the binary, and atomically installs `cortex`.
set -eu

REPO="burakakca/cortex-os"
RELEASES_BASE="https://github.com/${REPO}/releases"
INSTALL_DIR="${CORTEX_INSTALL_DIR:-}"
REQUESTED_VERSION="${CORTEX_VERSION:-}"

usage() {
    cat <<'EOF'
Usage: install.sh [--version <vX.Y.Z|X.Y.Z>] [--install-dir <DIR>] [-h|--help]

Install a SHA-256-verified prebuilt CORTEX-OS (`cortex`) release binary.

Options:
  --version <VER>      Release version to install (e.g. v3.19.1 or 3.19.1; default: latest)
  --install-dir <DIR>  Target directory for `cortex` (default: ${CORTEX_INSTALL_DIR:-$HOME/.local/bin})
  -h, --help           Show this help message

Environment:
  CORTEX_VERSION       Default release version if --version is omitted
  CORTEX_INSTALL_DIR   Default install directory if --install-dir is omitted
EOF
}

die() {
    printf 'install.sh: error: %s\n' "$1" >&2
    exit 1
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version)
            [ "$#" -ge 2 ] && [ -n "$2" ] || die "--version requires a non-empty value (e.g. v3.19.1)"
            REQUESTED_VERSION="$2"
            shift 2
            ;;
        --version=*)
            REQUESTED_VERSION="${1#--version=}"
            [ -n "$REQUESTED_VERSION" ] || die "--version requires a non-empty value (e.g. v3.19.1)"
            shift
            ;;
        --install-dir)
            [ "$#" -ge 2 ] && [ -n "$2" ] || die "--install-dir requires a non-empty directory path"
            INSTALL_DIR="$2"
            shift 2
            ;;
        --install-dir=*)
            INSTALL_DIR="${1#--install-dir=}"
            [ -n "$INSTALL_DIR" ] || die "--install-dir requires a non-empty directory path"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "unknown option: $1 (run with --help for usage)"
            ;;
    esac
done

if [ -z "$INSTALL_DIR" ]; then
    [ -n "${HOME:-}" ] || die "HOME is unset; pass --install-dir <DIR> or set CORTEX_INSTALL_DIR"
    INSTALL_DIR="${HOME}/.local/bin"
fi
while [ "$INSTALL_DIR" != "/" ]; do
    case "$INSTALL_DIR" in
        */) INSTALL_DIR="${INSTALL_DIR%/}" ;;
        *)  break ;;
    esac
done

if [ -n "$REQUESTED_VERSION" ]; then
    case "$REQUESTED_VERSION" in
        v*) TAG="$REQUESTED_VERSION" ;;
        *)  TAG="v${REQUESTED_VERSION}" ;;
    esac
    if ! printf '%s\n' "$TAG" | LC_ALL=C awk 'NR == 1 && /^v[0-9]+\.[0-9]+\.[0-9]+$/ { ok = 1 } END { exit(NR == 1 && ok ? 0 : 1) }'; then
        die "invalid version '${REQUESTED_VERSION}' (expected SemVer X.Y.Z or vX.Y.Z)"
    fi
else
    TAG=""
fi

has_glibc() {
    if command -v getconf >/dev/null 2>&1 && getconf GNU_LIBC_VERSION >/dev/null 2>&1; then
        return 0
    fi
    if command -v ldd >/dev/null 2>&1 && ldd --version 2>&1 | grep -qiE 'glibc|gnu libc'; then
        return 0
    fi
    return 1
}

detect_target() {
    os="$(uname -s)"
    arch="$(uname -m)"
    case "${os}:${arch}" in
        Darwin:arm64|Darwin:aarch64)
            printf '%s' "aarch64-apple-darwin"
            ;;
        Darwin:x86_64|Darwin:amd64)
            printf '%s' "x86_64-apple-darwin"
            ;;
        Linux:x86_64|Linux:amd64)
            if ! has_glibc && { [ -e /lib/ld-musl-x86_64.so.1 ] || (command -v ldd >/dev/null 2>&1 && ldd --version 2>&1 | grep -qi musl); }; then
                die "musl Linux detected; prebuilt Linux release tarballs target glibc (x86_64-unknown-linux-gnu). Use the cortex-ci container image or build from source (see CONTRIBUTING.md)."
            fi
            printf '%s' "x86_64-unknown-linux-gnu"
            ;;
        *)
            die "no prebuilt release binary for ${os}/${arch}. Build from source with Cargo (see CONTRIBUTING.md)."
            ;;
    esac
}

download_file() {
    url="$1"
    dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --retry 3 --retry-delay 1 -o "$dest" "$url" \
            || die "failed downloading ${url}"
    elif command -v wget >/dev/null 2>&1; then
        wget -q --secure-protocol=TLSv1_2 --https-only -O "$dest" "$url" \
            || die "failed downloading ${url}"
    else
        die "neither curl nor wget is installed; cannot download release artifacts"
    fi
}

compute_sha256() {
    file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" | LC_ALL=C awk '{ print tolower($1) }'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file" | LC_ALL=C awk '{ print tolower($1) }'
    else
        die "neither sha256sum nor shasum is installed; cannot verify archive integrity"
    fi
}

command -v awk >/dev/null 2>&1 || die "awk is required to verify SHA256SUMS.txt"
command -v tar >/dev/null 2>&1 || die "tar is required to extract release archives"
command -v mktemp >/dev/null 2>&1 || die "mktemp is required for atomic installation"

TARGET="$(detect_target)"

TMP_BASE="${TMPDIR:-/tmp}"
while [ "$TMP_BASE" != "/" ]; do
    case "$TMP_BASE" in
        */) TMP_BASE="${TMP_BASE%/}" ;;
        *)  break ;;
    esac
done
TMP_DIR="$(mktemp -d "${TMP_BASE}/cortex-install.XXXXXX")"
chmod 700 "$TMP_DIR"
STAGE_BIN=""

cleanup() {
    if [ -n "$STAGE_BIN" ] && [ -e "$STAGE_BIN" ]; then
        rm -f "$STAGE_BIN"
    fi
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT
trap 'cleanup; exit 129' HUP
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

SUMS_FILE="${TMP_DIR}/SHA256SUMS.txt"
if [ -n "$TAG" ]; then
    SUMS_URL="${RELEASES_BASE}/download/${TAG}/SHA256SUMS.txt"
else
    SUMS_URL="${RELEASES_BASE}/latest/download/SHA256SUMS.txt"
fi

printf 'Downloading checksums from %s...\n' "$SUMS_URL"
download_file "$SUMS_URL" "$SUMS_FILE"

if [ -n "$TAG" ]; then
    ARCHIVE="cortex-${TAG}-${TARGET}.tar.gz"
    MATCH_LINE="$(LC_ALL=C awk -v arch="$ARCHIVE" '
        { sub(/\r$/, "") }
        NF == 2 {
            sum = tolower($1)
            name = $2
            sub(/^\*/, "", name)
            if (name == arch) {
                if (length(sum) != 64 || sum !~ /^[0-9a-f]+$/) exit 2
                count++
                line = sum " " name
            }
        }
        END {
            if (count != 1) exit 1
            print line
        }
    ' "$SUMS_FILE")" || die "could not find a unique valid SHA-256 entry for ${ARCHIVE} in SHA256SUMS.txt"
else
    MATCH_LINE="$(LC_ALL=C awk -v suffix="-${TARGET}.tar.gz" '
        { sub(/\r$/, "") }
        NF == 2 {
            sum = tolower($1)
            name = $2
            sub(/^\*/, "", name)
            if (substr(name, 1, 8) == "cortex-v" && length(name) > length(suffix) + 8 && substr(name, length(name) - length(suffix) + 1) == suffix) {
                tag = substr(name, 8, length(name) - 7 - length(suffix))
                if (tag ~ /^v[0-9]+\.[0-9]+\.[0-9]+$/) {
                    if (length(sum) != 64 || sum !~ /^[0-9a-f]+$/) exit 2
                    count++
                    line = sum " " name " " tag
                }
            }
        }
        END {
            if (count != 1) exit 1
            print line
        }
    ' "$SUMS_FILE")" || die "could not resolve a unique latest archive for ${TARGET} from SHA256SUMS.txt"
    ARCHIVE="$(printf '%s\n' "$MATCH_LINE" | LC_ALL=C awk '{ print $2 }')"
    TAG="$(printf '%s\n' "$MATCH_LINE" | LC_ALL=C awk '{ print $3 }')"
fi

EXPECTED_SHA="$(printf '%s\n' "$MATCH_LINE" | LC_ALL=C awk '{ print $1 }')"
ARCHIVE_URL="${RELEASES_BASE}/download/${TAG}/${ARCHIVE}"
ARCHIVE_FILE="${TMP_DIR}/${ARCHIVE}"

printf 'Downloading %s...\n' "$ARCHIVE_URL"
download_file "$ARCHIVE_URL" "$ARCHIVE_FILE"

ACTUAL_SHA="$(compute_sha256 "$ARCHIVE_FILE")"
if ! printf '%s\n' "$ACTUAL_SHA" | LC_ALL=C awk 'NR == 1 && length($0) == 64 && $0 ~ /^[0-9a-f]+$/ { ok = 1 } END { exit(NR == 1 && ok ? 0 : 1) }'; then
    die "computed SHA-256 digest is malformed: '${ACTUAL_SHA}'"
fi
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
    die "SHA-256 mismatch for ${ARCHIVE} (expected ${EXPECTED_SHA}, got ${ACTUAL_SHA})"
fi
printf 'Verified SHA-256: %s\n' "$ACTUAL_SHA"

tar -xzf "$ARCHIVE_FILE" -C "$TMP_DIR" "cortex-${TAG}-${TARGET}/cortex" || die "failed extracting cortex binary from ${ARCHIVE}"

EXTRACTED_BIN="${TMP_DIR}/cortex-${TAG}-${TARGET}/cortex"
if [ ! -f "$EXTRACTED_BIN" ] || [ -L "$EXTRACTED_BIN" ]; then
    die "expected regular binary missing inside archive: cortex-${TAG}-${TARGET}/cortex"
fi
chmod 0755 "$EXTRACTED_BIN"

if ! VERSION_OUT="$("$EXTRACTED_BIN" --version 2>&1)"; then
    printf 'install.sh: extracted binary failed smoke test:\n%s\n' "$VERSION_OUT" >&2
    die "binary is incompatible with this host (on Linux, prebuilt tarballs require glibc >= 2.39; build from source per CONTRIBUTING.md)"
fi

if [ -L "$INSTALL_DIR" ]; then
    die "refusing symlinked install directory: ${INSTALL_DIR}"
fi
mkdir -p "$INSTALL_DIR"
if [ ! -d "$INSTALL_DIR" ] || [ -L "$INSTALL_DIR" ]; then
    die "install target is not a real directory: ${INSTALL_DIR}"
fi
INSTALL_DIR="$(cd "$INSTALL_DIR" && pwd -P)"

DEST_BIN="${INSTALL_DIR}/cortex"
if [ -L "$DEST_BIN" ]; then
    die "refusing to overwrite symlinked binary: ${DEST_BIN}"
fi
if [ -d "$DEST_BIN" ] || { [ -e "$DEST_BIN" ] && [ ! -f "$DEST_BIN" ]; }; then
    die "refusing to overwrite non-regular install target: ${DEST_BIN}"
fi
WAS_INSTALLED=0
if [ -f "$DEST_BIN" ]; then
    WAS_INSTALLED=1
fi

STAGE_BIN="$(mktemp "${INSTALL_DIR}/.cortex.install.XXXXXX")"
cp "$EXTRACTED_BIN" "$STAGE_BIN"
chmod 0755 "$STAGE_BIN"
if [ -L "$DEST_BIN" ] || [ -d "$DEST_BIN" ] || { [ -e "$DEST_BIN" ] && [ ! -f "$DEST_BIN" ]; }; then
    die "refusing to overwrite non-regular or symlinked install target: ${DEST_BIN}"
fi
mv -f "$STAGE_BIN" "$DEST_BIN"
STAGE_BIN=""

printf 'Installed %s -> %s\n' "$VERSION_OUT" "$DEST_BIN"

on_path=0
other_bins=""
seen_other_bins=""
if [ -n "${PATH:-}" ]; then
    remaining="${PATH}:"
    while [ -n "$remaining" ]; do
        p="${remaining%%:*}"
        remaining="${remaining#*:}"
        [ -n "$p" ] || p="."
        while [ "$p" != "/" ]; do
            case "$p" in
                */) p="${p%/}" ;;
                *)  break ;;
            esac
        done
        p_canon="$(cd "$p" 2>/dev/null && pwd -P || printf '%s' "$p")"
        if [ "$p" = "$INSTALL_DIR" ] || [ "$p_canon" = "$INSTALL_DIR" ]; then
            on_path=1
            continue
        fi
        cand="${p}/cortex"
        cand_canon="${p_canon}/cortex"
        if [ -f "$cand" ] && [ -x "$cand" ] && [ "$cand_canon" != "$DEST_BIN" ]; then
            case ":${seen_other_bins}:" in
                *":${cand_canon}:"*)
                    continue
                    ;;
            esac
            seen_other_bins="${seen_other_bins:+${seen_other_bins}:}${cand_canon}"
            if [ -n "$other_bins" ]; then
                other_bins="${other_bins}, ${cand}"
            else
                other_bins="$cand"
            fi
        fi
    done
fi

if [ "$on_path" -ne 1 ]; then
    printf '\nNote: %s is not on your PATH. Add it to your shell profile:\n' "$INSTALL_DIR"
    printf '  export PATH="%s:%s"\n' "$INSTALL_DIR" "\$PATH"
fi

if [ -n "$other_bins" ]; then
    printf '\nWarning: another cortex binary exists on PATH: %s\n' "$other_bins" >&2
    printf 'Remove duplicates or adjust PATH so cortex resolves solely to %s (avoids DOC-11 shadowing).\n' "$DEST_BIN" >&2
fi

if [ "$WAS_INSTALLED" -eq 1 ]; then
    printf "\nNote: upgraded existing installation; run 'cortex upgrade --restart-service' in managed repositories and reload IDE MCP servers.\n"
fi
