#!/usr/bin/env bash
# File: scripts/cortex-toolchain-install.sh
# Fail-closed SHA-256 toolchain installer (MF-V32-05, DOC-05 compatible):
#   EXIT 74 (CORTEX_ERR_CHECKSUM_MISMATCH) on unpinned/placeholder or mismatched SHA-256
#   EXIT 78 (POLICY_TAMPER_DETECTED) on symlinked paths or unsafe/symlink tar members
#   EXIT 64 on invalid usage / unknown tool or platform
set -euo pipefail

if [ -n "${1:-}" ]; then
  LOCK_FILE="$1"
elif [ -f "toolchains.lock.json" ]; then
  LOCK_FILE="toolchains.lock.json"
else
  LOCK_FILE="toolchains/toolchains.lock.json"
fi

if [ -z "${2:-}" ]; then
  echo "CORTEX_ERR_SHALLOW_REPO: tool name required (scip-typescript|scip-python|scip-go|rust-analyzer)" >&2
  exit 64
fi
TOOL_NAME="$2"
PLATFORM="${3:-$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m | sed 's/aarch64/arm64/')}"
CORTEX_HOME_DIR="${CORTEX_HOME:-${HOME}/.cortex}"
TOOLCHAINS_ROOT="${CORTEX_HOME_DIR}/toolchains"

if [ -x /usr/bin/python3 ]; then
  PYTHON_BIN="/usr/bin/python3"
else
  PYTHON_BIN="python3"
fi

if [ -L "$LOCK_FILE" ]; then
  echo "POLICY_TAMPER_DETECTED: refusing symlinked lockfile: $LOCK_FILE" >&2
  exit 78
fi
if [ ! -f "$LOCK_FILE" ]; then
  echo "CORTEX_ERR_SHALLOW_REPO: lockfile not found: $LOCK_FILE" >&2
  exit 64
fi

META_RC=0
META_RAW="$("$PYTHON_BIN" - "$LOCK_FILE" "$TOOL_NAME" "$PLATFORM" <<'PYEOF'
import json, re, sys

lock_path, tool, plat = sys.argv[1:4]
if (
    not tool
    or len(tool) > 64
    or tool.startswith("-")
    or ".." in tool
    or "/" in tool
    or "\\" in tool
    or not re.fullmatch(r"[A-Za-z0-9_-]+", tool)
):
    sys.stderr.write(f"CORTEX_ERR_SHALLOW_REPO: invalid tool identifier '{tool}'\n")
    sys.exit(64)

try:
    with open(lock_path, "r", encoding="utf-8") as f:
        data = json.load(f)
except Exception as exc:
    sys.stderr.write(f"CORTEX_ERR_SHALLOW_REPO: invalid JSON in {lock_path}: {exc}\n")
    sys.exit(64)

tools = data.get("tools")
models = data.get("models")
if isinstance(tools, dict) and tool in tools:
    entry = tools[tool]
elif isinstance(models, dict) and tool in models:
    # ADR-0007 (AX-003): Rust `cortex toolchain install` is the single SSOT for
    # multi-file `$CORTEX_HOME/models/<model_id>/` installs (never `$CORTEX_HOME/toolchains/`).
    print("DELEGATE_MODEL")
    sys.exit(0)
else:
    sys.stderr.write(f"CORTEX_ERR_SHALLOW_REPO: unknown tool/model '{tool}' in {lock_path}\n")
    sys.exit(64)
version = str(entry.get("version", "")).strip()
if (
    not version
    or len(version) > 64
    or version in (".", "..")
    or version.startswith(".")
    or version.startswith("-")
    or ".." in version
    or "/" in version
    or "\\" in version
    or not re.fullmatch(r"[A-Za-z0-9._+-]+", version)
):
    sys.stderr.write(f"CORTEX_ERR_SHALLOW_REPO: invalid tool version '{version}' in {lock_path}\n")
    sys.exit(64)

artifacts = entry.get("artifacts")
if not isinstance(artifacts, dict) or plat not in artifacts:
    sys.stderr.write(f"CORTEX_ERR_SHALLOW_REPO: platform '{plat}' not defined for '{tool}' in {lock_path}\n")
    sys.exit(64)

art = artifacts[plat]
url = str(art.get("url", "")).strip()
sha_raw = str(art.get("sha256", "")).strip()
if not re.fullmatch(r"[0-9A-Fa-f]{64}", sha_raw):
    sys.stderr.write(
        f"CORTEX_ERR_CHECKSUM_MISMATCH: toolchain={tool} ({plat}) expected={sha_raw} actual=UNPINNED_OR_PLACEHOLDER_MANIFEST_DIGEST\n"
    )
    sys.exit(74)

print(version)
print(url)
print(sha_raw.lower())
PYEOF
)" || META_RC=$?

if [ "$META_RC" -ne 0 ]; then
  exit "$META_RC"
fi

if [ "$META_RAW" = "DELEGATE_MODEL" ]; then
  CORTEX_BIN="${CORTEX_BIN:-$(command -v cortex 2>/dev/null || true)}"
  if [ -z "$CORTEX_BIN" ]; then
    echo "CORTEX_ERR_SHALLOW_REPO: model '${TOOL_NAME}' must be installed via 'cortex toolchain install ${TOOL_NAME} --lockfile ${LOCK_FILE}' (cortex binary not found in PATH)" >&2
    exit 64
  fi
  DELEGATE_ARGS=("toolchain" "install" "$TOOL_NAME" "--lockfile" "$LOCK_FILE")
  if [ -n "${3:-}" ]; then
    DELEGATE_ARGS+=("--platform" "$3")
  fi
  if [ -n "${CORTEX_DEST_ROOT:-}" ]; then
    DELEGATE_ARGS+=("--dest-root" "$CORTEX_DEST_ROOT")
  fi
  exec "$CORTEX_BIN" "${DELEGATE_ARGS[@]}"
fi

TOOL_VERSION="$(printf '%s\n' "$META_RAW" | sed -n '1p')"
URL="$(printf '%s\n' "$META_RAW" | sed -n '2p')"
EXPECTED_SHA256="$(printf '%s\n' "$META_RAW" | sed -n '3p')"

TOOL_PARENT_DIR="${TOOLCHAINS_ROOT}/${TOOL_NAME}"
VERSION_DIR="${TOOL_PARENT_DIR}/${TOOL_VERSION}"

TMP_ARCHIVE="$(mktemp "${TMPDIR:-/tmp}/cortex-tc.XXXXXX")"
trap 'rm -f "$TMP_ARCHIVE"' EXIT

if [[ "$URL" == file://* ]]; then
  LOCAL_SRC="${URL#file://}"
  if [ -L "$LOCAL_SRC" ]; then
    echo "POLICY_TAMPER_DETECTED: refusing symlinked local archive: $LOCAL_SRC" >&2
    exit 78
  fi
  if [ ! -f "$LOCAL_SRC" ]; then
    echo "CORTEX_ERR_SHALLOW_REPO: local archive not found: $LOCAL_SRC" >&2
    exit 64
  fi
  cp "$LOCAL_SRC" "$TMP_ARCHIVE"
elif [[ "$URL" == https://* ]]; then
  curl --fail --silent --show-error --location --proto '=https' --tlsv1.3 "$URL" -o "$TMP_ARCHIVE" || exit 77
else
  echo "CORTEX_ERR_SHALLOW_REPO: refusing insecure non-HTTPS toolchain URL: $URL" >&2
  exit 64
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA256="$(sha256sum "$TMP_ARCHIVE" | awk '{print $1}')"
else
  ACTUAL_SHA256="$(shasum -a 256 "$TMP_ARCHIVE" | awk '{print $1}')"
fi
ACTUAL_SHA256="$(printf '%s' "$ACTUAL_SHA256" | tr '[:upper:]' '[:lower:]')"

if [ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]; then
  echo "CORTEX_ERR_CHECKSUM_MISMATCH: expected=${EXPECTED_SHA256} actual=${ACTUAL_SHA256}" >&2
  exit 74
fi

for p in "$CORTEX_HOME_DIR" "$TOOLCHAINS_ROOT" "$TOOL_PARENT_DIR" "$VERSION_DIR"; do
  if [ -L "$p" ]; then
    echo "POLICY_TAMPER_DETECTED: refusing symlinked toolchain directory: $p" >&2
    exit 78
  fi
done

if [[ "$URL" == *.tar.gz ]] || [[ "$URL" == *.tgz ]]; then
  TAR_CHECK_RC=0
  "$PYTHON_BIN" - "$TMP_ARCHIVE" <<'PYEOF' || TAR_CHECK_RC=$?
import sys, tarfile

archive_path = sys.argv[1]
try:
    tf = tarfile.open(archive_path, "r:gz")
except Exception as exc:
    sys.stderr.write(f"CORTEX_ERR_SHALLOW_REPO: invalid tar.gz archive '{archive_path}': {exc}\n")
    sys.exit(64)

with tf:
    for m in tf.getmembers():
        name = m.name
        if (
            not name
            or name.startswith("/")
            or name.startswith("\\")
            or "\\" in name
            or "\x00" in name
            or any(seg == ".." for seg in name.split("/"))
        ):
            sys.stderr.write(f"POLICY_TAMPER_DETECTED: unsafe tar archive member path '{name}' rejected (Tar-Slip guard)\n")
            sys.exit(78)
        if m.issym() or m.islnk() or m.ischr() or m.isblk() or m.isfifo() or m.isdev():
            sys.stderr.write(f"POLICY_TAMPER_DETECTED: tar archive contains forbidden link or device entry: '{name}'\n")
            sys.exit(78)
PYEOF
  if [ "$TAR_CHECK_RC" -ne 0 ]; then
    exit "$TAR_CHECK_RC"
  fi
fi

mkdir -p -m 0700 "$CORTEX_HOME_DIR" "$TOOLCHAINS_ROOT" "$TOOL_PARENT_DIR"
chmod 0700 "$TOOLCHAINS_ROOT" "$TOOL_PARENT_DIR"
if [ -d "$VERSION_DIR" ] && [ ! -L "$VERSION_DIR" ]; then
  rm -rf "$VERSION_DIR"
fi
mkdir -m 0700 "$VERSION_DIR"
chmod 0700 "$VERSION_DIR"

case "$URL" in
  *.tar.gz|*.tgz)
    tar --no-same-owner --no-same-permissions -xzf "$TMP_ARCHIVE" -C "$VERSION_DIR"
    ;;
  *.gz)
    gzip -dc "$TMP_ARCHIVE" > "${VERSION_DIR}/${TOOL_NAME}"
    chmod 0700 "${VERSION_DIR}/${TOOL_NAME}"
    ;;
  *)
    cp "$TMP_ARCHIVE" "${VERSION_DIR}/${TOOL_NAME}"
    chmod 0700 "${VERSION_DIR}/${TOOL_NAME}"
    ;;
esac

# Harden extracted tree permissions (0700 dirs & bins, 0600 regular files) and write 0600 sha256.manifest (DOC-05)
MANIFEST_RC=0
"$PYTHON_BIN" - "$VERSION_DIR" "$TOOL_NAME" "$TOOL_VERSION" "$PLATFORM" "$ACTUAL_SHA256" <<'PYEOF' || MANIFEST_RC=$?
import hashlib, json, os, stat, sys

version_dir, tool_name, version, platform, archive_sha256 = sys.argv[1:6]
os.chmod(version_dir, 0o700)

files_map = {}

for root, dirs, files in os.walk(version_dir, topdown=True, followlinks=False):
    dirs.sort()
    files.sort()
    for d in dirs:
        dp = os.path.join(root, d)
        st = os.lstat(dp)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            sys.stderr.write(f"POLICY_TAMPER_DETECTED: symlink or non-directory inside toolchain dir: {dp}\n")
            sys.exit(78)
        os.chmod(dp, 0o700)
    for fn in files:
        fp = os.path.join(root, fn)
        st = os.lstat(fp)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            sys.stderr.write(f"POLICY_TAMPER_DETECTED: symlink or non-regular file inside toolchain dir: {fp}\n")
            sys.exit(78)
        rel = os.path.relpath(fp, version_dir).replace("\\", "/")
        if rel == "sha256.manifest":
            continue
        old_mode = stat.S_IMODE(st.st_mode)
        target_mode = 0o700 if ((old_mode & 0o111) != 0 or fn == tool_name) else 0o600
        os.chmod(fp, target_mode)
        h = hashlib.sha256()
        with open(fp, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        files_map[rel] = h.hexdigest()

manifest_obj = {
    "tool": tool_name,
    "version": version,
    "platform": platform,
    "archive_sha256": archive_sha256,
    "files": dict(sorted(files_map.items())),
}
manifest_bytes = (json.dumps(manifest_obj, indent=2) + "\n").encode("utf-8")
manifest_path = os.path.join(version_dir, "sha256.manifest")
flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
fd = os.open(manifest_path, flags, 0o600)
try:
    os.write(fd, manifest_bytes)
    os.fsync(fd)
finally:
    os.close(fd)
os.chmod(manifest_path, 0o600)
PYEOF

if [ "$MANIFEST_RC" -ne 0 ]; then
  rm -rf "$VERSION_DIR"
  exit "$MANIFEST_RC"
fi

echo "OK: Verified ${TOOL_NAME}@${TOOL_VERSION} (${PLATFORM}) sha256=${EXPECTED_SHA256} into ${VERSION_DIR}"
