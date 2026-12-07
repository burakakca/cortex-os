#!/usr/bin/env bash
# File: scripts/build-linux-onnx-assets.sh
#
# Reproducible Dockerized Linux ONNX/ORT asset builder, triple-target neural
# parity verifier (>= 0.992 cosine per ADR-0006), and Tier-1/Tier-2A patch
# stager for Stage G2 (DF-314-18 + DF-314-32).
#
# Governance guarantees:
# - NEVER mutates Tier-1 (`toolchains.lock.json`), Tier-2A
#   (`.github/workflows/rust-ci.yml`), or any tracked `.rs` file.
# - Stages ready-to-apply outputs, unified diff patches, and exact `/dev/tty`
#   human release instructions under `--out-dir` (default: target/linux-onnx-release).
# - Strictly forbids `cdn.pyke.io` static `.a` ORT archives; acquires ORT 1.31.0
#   (`api-31`) only from official Microsoft GitHub `.tgz` releases or
#   Microsoft-signed NuGet `.nupkg` packages, auditing BOTH x86_64 and aarch64
#   shared objects against the `GLIBC_2.28` (`manylinux_2_28`) symbol ceiling.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# Pinned HuggingFace upstream commit & SHA-256 trust anchors (ADR-0007 / toolchains.lock.json).
readonly HF_REPO="intfloat/multilingual-e5-small"
readonly HF_COMMIT="614241f622f53c4eeff9890bdc4f31cfecc418b3"
readonly HF_BASE_URL="https://huggingface.co/${HF_REPO}/resolve/${HF_COMMIT}"
readonly EXPECTED_SAFETENSORS_SHA256="1a55775f53449dac10a2bcbc312469fac40b96d53198c407081a831f81c98477"
readonly EXPECTED_TOKENIZER_SHA256="cfc8146abe2a0488e9e2a0c56de7952f7c11ab059eca145a0a727afce0db2865"

# Hard size caps matching crates/cortex-cli/src/model_install.rs.
readonly MAX_WEIGHTS_BYTES=536870912
readonly MAX_TOKENIZER_BYTES=16777216
readonly MAX_ORT_BYTES=134217728
readonly PARITY_COSINE_MIN="0.992"

# Defaults (overridable via CLI flags).
ASSET_TAG="models-e5-small-v1"
REPO_SLUG=""
ORT_VERSION="1.31.0"
ORT_SOURCE="auto"
ORT_FROM_DIR=""
LINUX_PLATFORM="auto"
OUT_DIR="target/linux-onnx-release"
SKIP_MACOS=0
MACOS_VECTORS_IN=""
SKIP_RUST_VERIFY=0
STAGE_PATCHES_ONLY=0

# Runtime state populated across phases.
ORT_LOCK_MODE="github_tgz"
ORT_X64_TGZ_SHA256=""
ORT_ARM64_TGZ_SHA256=""
ORT_X64_SO_SHA256=""
ORT_ARM64_SO_SHA256=""
QINT8_ONNX_SHA256=""
UNFUSED_ONNX_SHA256=""
WORK_TMP=""

usage() {
  cat <<'EOF'
Usage: scripts/build-linux-onnx-assets.sh [OPTIONS]

Build, audit (GLIBC <= 2.28), verify (>= 0.992 triple-target cosine parity),
and stage Linux ONNX/ORT release assets, pinned toolchains.lock.json, and CI/test
patches for `intfloat/multilingual-e5-small` (ADR-0006 / ADR-0007 / DF-314-18).

Options:
  --asset-tag <TAG>           Immutable GitHub Release tag for ONNX/ORT assets
                              (default: models-e5-small-v1)
  --repo <OWNER/REPO>         Target GitHub repository for asset download URLs
                              (default: auto-detected from git remote origin,
                               fallback: burakakca/cortex-os)
  --ort-version <VER>         ONNX Runtime version matching ort `api-31`
                              (default: 1.31.0)
  --ort-source <MODE>         ORT acquisition source: auto | github | nuget
                              (default: auto — official Microsoft GitHub .tgz
                               first, clean fallback to Microsoft-signed NuGet
                               .nupkg on 404; cdn.pyke.io is strictly forbidden)
  --ort-from-dir <DIR>        Optional pre-downloaded local ORT .tgz/.nupkg/.so dir
  --linux-platform <PLAT>     Docker platform for Linux Rust verification:
                              auto | linux/amd64 | linux/arm64 | both
                              (default: auto = host Docker arch; objdump -T
                               ALWAYS audits BOTH x86_64 and aarch64 .so libs)
  --out-dir <DIR>             Output directory for staged release bundle
                              (default: target/linux-onnx-release)
  --skip-macos                Skip host macOS Candle verification
  --macos-vectors <JSON>      Reuse precomputed macOS Candle vectors JSON
  --skip-rust-verify          Run export + ORT audit + Python parity + lockfile
                              and patch staging only (skip Rust Docker builds)
  --stage-patches-only        Generate ONLY rust-ci-linux-neural-parity.patch,
                              scip-checks-post-df314-18.patch, and
                              HUMAN_RELEASE_INSTRUCTIONS.md offline (zero Docker
                              or network required)
  -h, --help                  Show this help and exit
EOF
}

log() {
  printf '[build-linux-onnx-assets] %s\n' "$*"
}

die() {
  printf '[build-linux-onnx-assets] ERROR: %s\n' "$*" >&2
  exit 1
}

cleanup() {
  if [ -n "${WORK_TMP:-}" ] && [ -d "${WORK_TMP}" ]; then
    rm -rf "${WORK_TMP}"
  fi
}
trap cleanup EXIT

detect_repo_slug() {
  local raw=""
  raw="$(git -C "${REPO_ROOT}" remote get-url origin 2>/dev/null || true)"
  if [ -z "${raw}" ]; then
    printf '%s\n' "burakakca/cortex-os"
    return
  fi
  python3 - "${raw}" <<'PY'
import re, sys
url = sys.argv[1].strip()
m = re.search(r"github\.com[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$", url)
print(m.group(1) if m else "burakakca/cortex-os")
PY
}

sha256_file() {
  local path="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${path}" | awk '{print tolower($1)}'
  else
    shasum -a 256 "${path}" | awk '{print tolower($1)}'
  fi
}

file_size_bytes() {
  python3 -c 'import os, sys; print(os.path.getsize(sys.argv[1]))' "$1"
}

resolve_abs_path() {
  python3 -c 'import pathlib, sys; print(pathlib.Path(sys.argv[1]).expanduser().resolve())' "$1"
}

require_cmd() {
  local cmd="$1"
  command -v "${cmd}" >/dev/null 2>&1 || die "required command '${cmd}' not found in PATH"
}

require_docker() {
  require_cmd docker
  docker info >/dev/null 2>&1 || die "Docker daemon is not reachable (start Docker Desktop / OrbStack / Colima first)"
}

validate_inputs() {
  if [ -z "${ASSET_TAG}" ] || [[ "${ASSET_TAG}" =~ [[:space:]/] ]] || [[ "${ASSET_TAG}" == *".."* ]] || [[ "${ASSET_TAG}" == *"REPLACE_WITH_"* ]]; then
    die "invalid --asset-tag '${ASSET_TAG}' (must be an immutable non-empty tag without whitespace, '/', '..', or placeholders)"
  fi
  if ! [[ "${REPO_SLUG}" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
    die "invalid --repo '${REPO_SLUG}' (expected OWNER/REPO)"
  fi
  if ! [[ "${ORT_VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9]+)?$ ]]; then
    die "invalid --ort-version '${ORT_VERSION}'"
  fi
  case "${ORT_SOURCE}" in
    auto|github|nuget) ;;
    *) die "invalid --ort-source '${ORT_SOURCE}' (expected auto|github|nuget)" ;;
  esac
  case "${LINUX_PLATFORM}" in
    auto|linux/amd64|linux/arm64|both) ;;
    *) die "invalid --linux-platform '${LINUX_PLATFORM}' (expected auto|linux/amd64|linux/arm64|both)" ;;
  esac
  if [ -n "${ORT_FROM_DIR}" ]; then
    [ -d "${ORT_FROM_DIR}" ] || die "--ort-from-dir '${ORT_FROM_DIR}' does not exist or is not a directory"
    ORT_FROM_DIR="$(resolve_abs_path "${ORT_FROM_DIR}")"
  fi
  if [ -n "${MACOS_VECTORS_IN}" ]; then
    [ -f "${MACOS_VECTORS_IN}" ] || die "--macos-vectors '${MACOS_VECTORS_IN}' does not exist"
    MACOS_VECTORS_IN="$(resolve_abs_path "${MACOS_VECTORS_IN}")"
  fi
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --asset-tag)
        [ "$#" -ge 2 ] || die "--asset-tag requires a value"
        ASSET_TAG="$2"; shift 2 ;;
      --repo)
        [ "$#" -ge 2 ] || die "--repo requires a value"
        REPO_SLUG="$2"; shift 2 ;;
      --ort-version)
        [ "$#" -ge 2 ] || die "--ort-version requires a value"
        ORT_VERSION="$2"; shift 2 ;;
      --ort-source)
        [ "$#" -ge 2 ] || die "--ort-source requires a value"
        ORT_SOURCE="$2"; shift 2 ;;
      --ort-from-dir)
        [ "$#" -ge 2 ] || die "--ort-from-dir requires a value"
        ORT_FROM_DIR="$2"; shift 2 ;;
      --linux-platform)
        [ "$#" -ge 2 ] || die "--linux-platform requires a value"
        LINUX_PLATFORM="$2"; shift 2 ;;
      --out-dir)
        [ "$#" -ge 2 ] || die "--out-dir requires a value"
        OUT_DIR="$2"; shift 2 ;;
      --skip-macos)
        SKIP_MACOS=1; shift ;;
      --macos-vectors)
        [ "$#" -ge 2 ] || die "--macos-vectors requires a value"
        MACOS_VECTORS_IN="$2"; shift 2 ;;
      --skip-rust-verify)
        SKIP_RUST_VERIFY=1; shift ;;
      --stage-patches-only)
        STAGE_PATCHES_ONLY=1; shift ;;
      -h|--help)
        usage; exit 0 ;;
      *)
        printf 'ERROR: unknown option: %s\n\n' "$1" >&2
        usage >&2
        exit 64 ;;
    esac
  done

  if [ -z "${REPO_SLUG}" ]; then
    REPO_SLUG="$(detect_repo_slug)"
  fi
  validate_inputs
  mkdir -p "${OUT_DIR}"
  OUT_DIR="$(resolve_abs_path "${OUT_DIR}")"
}

detect_host_docker_platform() {
  local raw_arch=""
  raw_arch="$(docker info --format '{{.Architecture}}' 2>/dev/null || uname -m)"
  case "${raw_arch}" in
    x86_64|amd64) printf '%s\n' "linux/amd64" ;;
    aarch64|arm64) printf '%s\n' "linux/arm64" ;;
    *) die "unsupported Docker host architecture '${raw_arch}'" ;;
  esac
}

rust_toolchain_channel() {
  python3 - "${REPO_ROOT}/rust-toolchain.toml" <<'PY'
import pathlib, sys, tomllib
data = tomllib.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
print(data["toolchain"]["channel"])
PY
}

# ---------------------------------------------------------------------------
# Phase 1: Pinned HuggingFace Fetch & Hard SHA-256 Gate
# ---------------------------------------------------------------------------
fetch_pinned_hf_file() {
  local filename="$1"
  local expected_sha="$2"
  local max_bytes="$3"
  local dest="${HF_CACHE_DIR}/${filename}"
  local host_cortex_home="${CORTEX_HOME:-${HOME}/.cortex}"
  local host_model_file="${host_cortex_home}/models/multilingual-e5-small/${filename}"

  if [ -f "${dest}" ] && [ ! -L "${dest}" ]; then
    if [ -n "${expected_sha}" ]; then
      local cur_sha
      cur_sha="$(sha256_file "${dest}")"
      if [ "${cur_sha}" = "${expected_sha}" ]; then
        log "Phase 1: cache hit (SHA-256 verified) ${dest}"
        return 0
      fi
      log "Phase 1: cached ${filename} SHA-256 mismatch (${cur_sha}); re-fetching"
      rm -f "${dest}"
    else
      log "Phase 1: cache hit ${dest}"
      return 0
    fi
  fi

  if [ -n "${expected_sha}" ] && [ -f "${host_model_file}" ] && [ ! -L "${host_model_file}" ]; then
    local host_sha
    host_sha="$(sha256_file "${host_model_file}")"
    if [ "${host_sha}" = "${expected_sha}" ]; then
      log "Phase 1: reusing verified host artifact ${host_model_file}"
      cp "${host_model_file}" "${dest}.part"
      mv -f "${dest}.part" "${dest}"
      return 0
    fi
  fi

  local url="${HF_BASE_URL}/${filename}"
  log "Phase 1: downloading ${url}"
  curl -fSL --proto '=https' --proto-redir '=https' --tlsv1.2 \
    --connect-timeout 30 --max-time 600 --max-filesize "${max_bytes}" \
    --retry 3 --retry-delay 2 \
    -o "${dest}.part" "${url}"

  local sz
  sz="$(file_size_bytes "${dest}.part")"
  if [ "${sz}" -le 0 ] || [ "${sz}" -gt "${max_bytes}" ]; then
    rm -f "${dest}.part"
    die "downloaded ${filename} size ${sz} outside (0, ${max_bytes}]"
  fi

  if [ -n "${expected_sha}" ]; then
    local actual_sha
    actual_sha="$(sha256_file "${dest}.part")"
    if [ "${actual_sha}" != "${expected_sha}" ]; then
      rm -f "${dest}.part"
      die "SHA-256 mismatch for ${filename}: expected ${expected_sha}, got ${actual_sha}"
    fi
  fi
  mv -f "${dest}.part" "${dest}"
}

run_phase1_hf_fetch() {
  log "=== Phase 1: Pinned HF Fetch & Hard SHA-256 Gate (${HF_COMMIT}) ==="
  require_cmd curl
  mkdir -p "${HF_CACHE_DIR}"

  fetch_pinned_hf_file "model.safetensors" "${EXPECTED_SAFETENSORS_SHA256}" "${MAX_WEIGHTS_BYTES}"
  fetch_pinned_hf_file "sentencepiece.bpe.model" "${EXPECTED_TOKENIZER_SHA256}" "${MAX_TOKENIZER_BYTES}"
  fetch_pinned_hf_file "config.json" "" 1048576

  # Hard-verify exact digests & config.json architecture invariants.
  local actual_st actual_tok
  actual_st="$(sha256_file "${HF_CACHE_DIR}/model.safetensors")"
  actual_tok="$(sha256_file "${HF_CACHE_DIR}/sentencepiece.bpe.model")"
  [ "${actual_st}" = "${EXPECTED_SAFETENSORS_SHA256}" ] || die "model.safetensors SHA-256 gate failed (${actual_st})"
  [ "${actual_tok}" = "${EXPECTED_TOKENIZER_SHA256}" ] || die "sentencepiece.bpe.model SHA-256 gate failed (${actual_tok})"

  python3 - "${HF_CACHE_DIR}/config.json" <<'PY'
import json, pathlib, sys
cfg = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
expected = {
    "model_type": "bert",
    "vocab_size": 250037,
    "hidden_size": 384,
    "num_hidden_layers": 12,
    "num_attention_heads": 12,
    "intermediate_size": 1536,
    "max_position_embeddings": 512,
    "type_vocab_size": 2,
}
for k, v in expected.items():
    if cfg.get(k) != v:
        sys.exit(f"ERROR: HF config.json mismatch for {k}: got {cfg.get(k)!r}, expected {v!r}")
print("Phase 1: HF config.json verified (BertModel 12L/384H/250037V)")
PY
}

# ---------------------------------------------------------------------------
# Phase 2: Cached Docker Python ONNX Exporter & Quantizer
# ---------------------------------------------------------------------------
ensure_onnx_exporter_image() {
  local platform="$1"
  local arch_tag
  arch_tag="$(printf '%s' "${platform}" | tr '/:' '--')"
  EXPORTER_IMAGE="cortex-onnx-exporter:py312-${arch_tag}"

  if [ "${CORTEX_ONNX_EXPORTER_REBUILD:-0}" = "1" ] || ! docker image inspect "${EXPORTER_IMAGE}" >/dev/null 2>&1; then
    log "Phase 2: building cached Python 3.12 ONNX exporter image (${EXPORTER_IMAGE}, ${platform})..."
    DOCKER_BUILDKIT=1 docker build \
      --platform "${platform}" \
      -t "${EXPORTER_IMAGE}" \
      - <<'DOCKERFILE'
FROM python:3.12-slim
ENV DEBIAN_FRONTEND=noninteractive \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN set -eux; \
    arch="$(uname -m)"; \
    if [ "${arch}" = "x86_64" ]; then \
      pip install --no-cache-dir --index-url https://download.pytorch.org/whl/cpu "torch>=2.5,<3"; \
    else \
      pip install --no-cache-dir "torch>=2.5,<3"; \
    fi; \
    pip install --no-cache-dir \
      "transformers>=4.46,<5" \
      "safetensors>=0.4.5" \
      "onnx>=1.16,<2" \
      "onnxruntime>=1.19" \
      "sentencepiece>=0.2.0" \
      "numpy>=1.26,<3"
DOCKERFILE
  else
    log "Phase 2: reusing cached exporter image ${EXPORTER_IMAGE}"
  fi
}

run_phase2_onnx_export() {
  log "=== Phase 2: Cached Docker Python ONNX Export & Quantization ==="
  local host_plat
  host_plat="$(detect_host_docker_platform)"
  ensure_onnx_exporter_image "${host_plat}"

  local export_stage="${WORK_TMP}/onnx-export"
  mkdir -p "${export_stage}"

  cat > "${export_stage}/export_e5_onnx.py" <<'PY'
from __future__ import annotations

import hashlib
import inspect
import json
import math
import os
import pathlib
import sys
from collections import Counter

import numpy as np
import onnx
from onnx import TensorProto, helper, numpy_helper
import onnxruntime as ort
from onnxruntime.quantization import QuantType, quantize_dynamic
import sentencepiece as spm
import torch
from transformers import BertConfig, BertModel

MAX_WEIGHTS_BYTES = 512 * 1024 * 1024
E5_QUERY_MAX_SEQ_LEN = 256
E5_PASSAGE_MAX_SEQ_LEN = 512
MIN_COSINE_GATE = 0.992


class E5LastHiddenStateWrapper(torch.nn.Module):
    def __init__(self, bert: BertModel) -> None:
        super().__init__()
        self.bert = bert

    def forward(
        self,
        input_ids: torch.Tensor,
        attention_mask: torch.Tensor,
        token_type_ids: torch.Tensor,
    ) -> torch.Tensor:
        out = self.bert(
            input_ids=input_ids,
            attention_mask=attention_mask,
            token_type_ids=token_type_ids,
            return_dict=True,
        )
        return out.last_hidden_state


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def fairseq_encode(
    sp: spm.SentencePieceProcessor, text: str, max_len: int
) -> tuple[list[int], list[int]]:
    # Matches crates/cortex-core/src/tokenizer.rs (SpFairseqTokenizer):
    # <s>=0, <pad>=1, </s>=2, <unk>=3, normal SentencePiece id -> id + 1.
    sp_unk = sp.unk_id()
    sp_bos = sp.bos_id()
    sp_eos = sp.eos_id()
    raw_ids = sp.encode(text, out_type=int)
    mapped: list[int] = [0]
    body_budget = max(0, max_len - 2)
    for sid in raw_ids[:body_budget]:
        if sid == sp_unk:
            mapped.append(3)
        elif sid == sp_bos:
            mapped.append(0)
        elif sid == sp_eos:
            mapped.append(2)
        else:
            mapped.append(sid + 1)
    mapped.append(2)
    mask = [1] * len(mapped)
    return mapped, mask


def masked_mean_pool_and_l2_norm(hidden: np.ndarray, mask: list[int]) -> np.ndarray:
    # hidden: [1, seq_len, 384] float32
    h = hidden[0].astype(np.float64)
    m = np.asarray(mask, dtype=np.float64)[:, None]
    pooled = (h * m).sum(axis=0) / max(1.0, float(m.sum()))
    norm = math.sqrt(float(np.dot(pooled, pooled)))
    if not math.isfinite(norm) or norm <= 0.0:
        raise RuntimeError(f"invalid embedding L2 norm: {norm}")
    return (pooled / norm).astype(np.float64)


def cosine_f64(a: np.ndarray, b: np.ndarray) -> float:
    denom = math.sqrt(float(np.dot(a, a))) * math.sqrt(float(np.dot(b, b)))
    if denom <= 0.0:
        return 0.0
    return float(np.dot(a, b) / denom)


def compact_word_embeddings_f16_post_gather(model: onnx.ModelProto) -> int:
    """Convert 250037x384 word_embeddings initializer to FLOAT16 and insert Cast(FLOAT)
    immediately after Gather so runtime RSS & disk shrink by ~192 MiB with ~0 cosine loss
    (matching macOS Candle native F16 lookup)."""
    init_map = {init.name: init for init in model.graph.initializer}
    consumer_count: Counter[str] = Counter()
    for node in model.graph.node:
        for inp in node.input:
            consumer_count[inp] += 1

    rewritten = 0
    new_nodes: list[onnx.NodeProto] = []
    for node in model.graph.node:
        if node.op_type == "Gather" and len(node.input) >= 2:
            w_name = node.input[0]
            init = init_map.get(w_name)
            if (
                init is not None
                and init.data_type == TensorProto.FLOAT
                and list(init.dims) == [250037, 384]
                and consumer_count[w_name] == 1
            ):
                arr_f32 = numpy_helper.to_array(init)
                arr_f16 = arr_f32.astype(np.float16)
                new_init = numpy_helper.from_array(arr_f16, name=w_name)
                init.CopyFrom(new_init)

                orig_out = node.output[0]
                f16_out = f"{orig_out}__f16_lookup"
                gather_node = onnx.NodeProto()
                gather_node.CopyFrom(node)
                gather_node.output[0] = f16_out
                cast_node = helper.make_node(
                    "Cast",
                    inputs=[f16_out],
                    outputs=[orig_out],
                    name=f"{node.name or 'word_emb_gather'}_cast_f32",
                    to=TensorProto.FLOAT,
                )
                new_nodes.append(gather_node)
                new_nodes.append(cast_node)
                rewritten += 1
                continue
        new_nodes.append(node)

    del model.graph.node[:]
    model.graph.node.extend(new_nodes)
    return rewritten


def build_unfused_qint8_for_tract(fp32_model: onnx.ModelProto) -> tuple[onnx.ModelProto, dict[str, int]]:
    """Construct opset-14 unfused weight-only per-channel INT8 ONNX for tract-onnx 0.21.10:
    - ZERO DynamicQuantizeLinear, ZERO MatMulInteger, ZERO com.microsoft.* ops.
    - All encoder MatMul/Gemm 2D linear projections use:
        INT8 weight -> Cast(FLOAT) -> Mul(per_channel_scale_f32) -> MatMul/Gemm.
    - Word embeddings (250037x384) dequantize AFTER Gather:
        Gather(emb_i8, ids) -> Cast(FLOAT) -> Mul(Gather(row_scale_f32, ids))
      preventing tract into_optimized() from constant-folding the vocab table back to 384 MiB F32.
    """
    model = onnx.ModelProto()
    model.CopyFrom(fp32_model)

    init_map = {init.name: init for init in model.graph.initializer}
    consumer_count: Counter[str] = Counter()
    for node in model.graph.node:
        for inp in node.input:
            consumer_count[inp] += 1

    new_initializers: list[onnx.TensorProto] = []
    removed_initializers: set[str] = set()
    dequant_cache: dict[str, str] = {}
    new_nodes: list[onnx.NodeProto] = []
    stats = {"linear_quantized": 0, "word_emb_quantized": 0}

    for node in model.graph.node:
        # 1. Post-Gather per-row INT8 word_embeddings compaction.
        if node.op_type == "Gather" and len(node.input) >= 2:
            w_name = node.input[0]
            init = init_map.get(w_name)
            if (
                init is not None
                and init.data_type == TensorProto.FLOAT
                and list(init.dims) == [250037, 384]
                and consumer_count[w_name] == 1
            ):
                arr = numpy_helper.to_array(init).astype(np.float32)
                max_abs = np.max(np.abs(arr), axis=1, keepdims=True)
                row_scale = np.where(max_abs > 0.0, max_abs / 127.0, 1.0).astype(np.float32)
                emb_i8 = np.clip(np.rint(arr / row_scale), -127.0, 127.0).astype(np.int8)

                emb_i8_name = f"{w_name}__i8"
                scale_name = f"{w_name}__row_scale"
                new_initializers.append(numpy_helper.from_array(emb_i8, name=emb_i8_name))
                new_initializers.append(numpy_helper.from_array(row_scale, name=scale_name))
                removed_initializers.add(w_name)

                idx_inp = node.input[1]
                orig_out = node.output[0]
                axis_attr = 0
                for attr in node.attribute:
                    if attr.name == "axis":
                        axis_attr = int(attr.i)

                tok_i8 = f"{orig_out}__i8"
                tok_f32 = f"{orig_out}__f32"
                tok_scale = f"{orig_out}__scale"
                base = node.name or "word_emb_gather"

                new_nodes.append(
                    helper.make_node("Gather", [emb_i8_name, idx_inp], [tok_i8], name=f"{base}_i8", axis=axis_attr)
                )
                new_nodes.append(
                    helper.make_node("Cast", [tok_i8], [tok_f32], name=f"{base}_cast", to=TensorProto.FLOAT)
                )
                new_nodes.append(
                    helper.make_node("Gather", [scale_name, idx_inp], [tok_scale], name=f"{base}_scale", axis=axis_attr)
                )
                new_nodes.append(
                    helper.make_node("Mul", [tok_f32, tok_scale], [orig_out], name=f"{base}_dequant")
                )
                stats["word_emb_quantized"] += 1
                continue

        # 2. Encoder linear projections (MatMul / Gemm with constant 2D FLOAT weight B).
        if node.op_type in ("MatMul", "Gemm") and len(node.input) >= 2:
            w_name = node.input[1]
            init = init_map.get(w_name)
            if (
                init is not None
                and init.data_type == TensorProto.FLOAT
                and len(init.dims) == 2
                and int(init.dims[0]) * int(init.dims[1]) >= 384 * 384
            ):
                if w_name not in dequant_cache:
                    arr = numpy_helper.to_array(init).astype(np.float32)
                    trans_b = 0
                    if node.op_type == "Gemm":
                        for attr in node.attribute:
                            if attr.name == "transB":
                                trans_b = int(attr.i)
                    # Per-output-channel symmetric scale.
                    reduce_axis = 1 if trans_b == 1 else 0
                    max_abs = np.max(np.abs(arr), axis=reduce_axis, keepdims=True)
                    scale = np.where(max_abs > 0.0, max_abs / 127.0, 1.0).astype(np.float32)
                    w_i8 = np.clip(np.rint(arr / scale), -127.0, 127.0).astype(np.int8)

                    w_i8_name = f"{w_name}__i8"
                    w_scale_name = f"{w_name}__scale"
                    w_cast_name = f"{w_name}__cast_f32"
                    w_deq_name = f"{w_name}__dequant_f32"

                    new_initializers.append(numpy_helper.from_array(w_i8, name=w_i8_name))
                    new_initializers.append(numpy_helper.from_array(scale, name=w_scale_name))
                    removed_initializers.add(w_name)

                    base = node.name or f"lin_{stats['linear_quantized']}"
                    new_nodes.append(
                        helper.make_node("Cast", [w_i8_name], [w_cast_name], name=f"{base}_w_cast", to=TensorProto.FLOAT)
                    )
                    new_nodes.append(
                        helper.make_node("Mul", [w_cast_name, w_scale_name], [w_deq_name], name=f"{base}_w_mul")
                    )
                    dequant_cache[w_name] = w_deq_name
                    stats["linear_quantized"] += 1

                rewired = onnx.NodeProto()
                rewired.CopyFrom(node)
                rewired.input[1] = dequant_cache[w_name]
                new_nodes.append(rewired)
                continue

        new_nodes.append(node)

    kept_inits = [init for init in model.graph.initializer if init.name not in removed_initializers]
    del model.graph.initializer[:]
    model.graph.initializer.extend(kept_inits)
    model.graph.initializer.extend(new_initializers)

    del model.graph.node[:]
    model.graph.node.extend(new_nodes)
    return model, stats


def audit_onnx_contract(
    path: pathlib.Path, *, forbid_quant_ops: bool, label: str
) -> dict[str, object]:
    size = path.stat().st_size
    if size <= 0 or size >= MAX_WEIGHTS_BYTES:
        raise RuntimeError(f"{label}: size {size} exceeds < {MAX_WEIGHTS_BYTES} cap")
    onnx.checker.check_model(str(path))
    model = onnx.load(str(path), load_external_data=False)

    opsets = {op.domain: op.version for op in model.opset_import}
    default_opset = opsets.get("", opsets.get("ai.onnx", 0))
    if default_opset not in (13, 14):
        raise RuntimeError(f"{label}: expected opset 13 or 14, found {opsets}")
    for dom in opsets:
        if dom not in ("", "ai.onnx"):
            raise RuntimeError(f"{label}: forbidden custom opset domain {dom!r} in {opsets}")

    inputs = [(i.name, i.type.tensor_type.elem_type) for i in model.graph.input]
    expected_inputs = [
        ("input_ids", TensorProto.INT64),
        ("attention_mask", TensorProto.INT64),
        ("token_type_ids", TensorProto.INT64),
    ]
    if inputs != expected_inputs:
        raise RuntimeError(f"{label}: input contract mismatch: got {inputs}, expected {expected_inputs}")

    outputs = [(o.name, o.type.tensor_type.elem_type) for o in model.graph.output]
    expected_outputs = [("last_hidden_state", TensorProto.FLOAT)]
    if outputs != expected_outputs:
        raise RuntimeError(f"{label}: output contract mismatch: got {outputs}, expected {expected_outputs}")

    op_counts: Counter[str] = Counter()
    for node in model.graph.node:
        if node.domain not in ("", "ai.onnx"):
            raise RuntimeError(f"{label}: forbidden node domain {node.domain!r} on {node.op_type}")
        op_counts[node.op_type] += 1

    if forbid_quant_ops:
        forbidden = {"DynamicQuantizeLinear", "MatMulInteger", "QLinearMatMul", "DequantizeLinear", "QuantizeLinear"}
        found = sorted(forbidden.intersection(op_counts.keys()))
        if found:
            raise RuntimeError(f"{label}: forbidden tract ops present: {found}")

    return {
        "path": path.name,
        "size_bytes": size,
        "sha256": sha256_file(path),
        "opsets": opsets,
        "node_count": len(model.graph.node),
        "op_histogram": dict(sorted(op_counts.items())),
    }


def select_fast_probes(corpus_path: pathlib.Path) -> list[tuple[str, str, str, int]]:
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    en_q = [q for q in corpus["queries"] if q.get("lang") == "en"][:8]
    tr_q = [q for q in corpus["queries"] if q.get("lang") == "tr"][:8]
    probes: list[tuple[str, str, str, int]] = []
    for q in en_q + tr_q:
        probes.append((q["id"], q["lang"], f"query: {q['query']}", E5_QUERY_MAX_SEQ_LEN))
    for n in corpus["seed_nodes"][:4]:
        title = n.get("title", "").strip()
        body = n.get("body", "").strip()
        text = f"passage: {title}\n{body}" if title else f"passage: {body}"
        probes.append((n["uid"], "mixed", text, E5_PASSAGE_MAX_SEQ_LEN))
    long_body = ("rust sql auth guard ödeme kimlik doğrulama idempotency timeout " * 45).strip()
    probes.append(("probe-trunc-256", "en+tr", f"query: {long_body}", E5_QUERY_MAX_SEQ_LEN))
    return probes


def main() -> None:
    hf_dir = pathlib.Path(sys.argv[1])
    out_dir = pathlib.Path(sys.argv[2])
    corpus_path = pathlib.Path(sys.argv[3])
    out_dir.mkdir(parents=True, exist_ok=True)

    print(
        f"Exporter stack: python={sys.version.split()[0]} torch={torch.__version__} "
        f"onnx={onnx.__version__} ort={ort.__version__} numpy={np.__version__}"
    )

    cfg = BertConfig.from_pretrained(str(hf_dir), local_files_only=True)
    bert = BertModel.from_pretrained(
        str(hf_dir),
        config=cfg,
        local_files_only=True,
        attn_implementation="eager",
        torch_dtype=torch.float32,
    )
    bert.eval()
    wrapper = E5LastHiddenStateWrapper(bert).eval()

    fp32_path = out_dir / "model_fp32.onnx"
    qint8_raw_path = out_dir / "model_qint8_raw.onnx"
    qint8_path = out_dir / "model_qint8.onnx"
    unfused_path = out_dir / "model_unfused_qint8.onnx"

    dummy_ids = torch.tensor([[0, 35, 1024, 512, 2]], dtype=torch.int64)
    dummy_mask = torch.ones_like(dummy_ids, dtype=torch.int64)
    dummy_types = torch.zeros_like(dummy_ids, dtype=torch.int64)

    export_kwargs: dict[str, object] = {
        "input_names": ["input_ids", "attention_mask", "token_type_ids"],
        "output_names": ["last_hidden_state"],
        "dynamic_axes": {
            "input_ids": {0: "batch", 1: "seq_len"},
            "attention_mask": {0: "batch", 1: "seq_len"},
            "token_type_ids": {0: "batch", 1: "seq_len"},
            "last_hidden_state": {0: "batch", 1: "seq_len"},
        },
        "opset_version": 14,
        "do_constant_folding": True,
    }
    if "dynamo" in inspect.signature(torch.onnx.export).parameters:
        export_kwargs["dynamo"] = False

    print("Exporting base FP32 opset-14 ONNX...")
    with torch.no_grad():
        torch.onnx.export(
            wrapper,
            (dummy_ids, dummy_mask, dummy_types),
            str(fp32_path),
            **export_kwargs,
        )
    fp32_audit = audit_onnx_contract(fp32_path, forbid_quant_ops=True, label="model_fp32.onnx")
    print(f"FP32 ONNX OK: {fp32_audit['size_bytes'] / (1024 * 1024):.1f} MiB, {fp32_audit['node_count']} nodes")

    # 1. Linux GNU ORT portable dynamic QInt8 + F16 post-Gather word_embeddings compaction.
    print("Quantizing model_qint8.onnx (Linux GNU ORT, opset-14 portable non-AVX-512)...")
    reduce_range = os.environ.get("CORTEX_ORT_REDUCE_RANGE", "0").strip().lower() in ("1", "true", "yes")
    quantize_dynamic(
        model_input=str(fp32_path),
        model_output=str(qint8_raw_path),
        weight_type=QuantType.QInt8,
        per_channel=True,
        reduce_range=reduce_range,
        op_types_to_quantize=["MatMul", "Gemm"],
        extra_options={
            "MatMulConstBOnly": True,
            "DefaultTensorType": TensorProto.FLOAT,
        },
    )
    qint8_model = onnx.load(str(qint8_raw_path), load_external_data=False)
    rewritten_emb_ort = compact_word_embeddings_f16_post_gather(qint8_model)
    if rewritten_emb_ort != 1:
        raise RuntimeError(f"expected 1 word_embeddings Gather node in model_qint8.onnx, found {rewritten_emb_ort}")
    onnx.save(qint8_model, str(qint8_path))
    qint8_raw_path.unlink(missing_ok=True)
    qint8_audit = audit_onnx_contract(qint8_path, forbid_quant_ops=False, label="model_qint8.onnx")
    print(f"model_qint8.onnx OK: {qint8_audit['size_bytes'] / (1024 * 1024):.1f} MiB, sha256={qint8_audit['sha256']}")

    # 2. Linux musl tract-onnx 0.21.10 unfused weight-only INT8 (0 DynamicQuantizeLinear / MatMulInteger).
    print("Building model_unfused_qint8.onnx (Linux musl tract-onnx 0.21.10, opset-14 unfused)...")
    fp32_model = onnx.load(str(fp32_path), load_external_data=False)
    unfused_model, unfused_stats = build_unfused_qint8_for_tract(fp32_model)
    if unfused_stats["word_emb_quantized"] != 1 or unfused_stats["linear_quantized"] < 72:
        raise RuntimeError(f"unexpected unfused quantization counts: {unfused_stats}")
    onnx.save(unfused_model, str(unfused_path))
    unfused_audit = audit_onnx_contract(unfused_path, forbid_quant_ops=True, label="model_unfused_qint8.onnx")
    print(
        f"model_unfused_qint8.onnx OK: {unfused_audit['size_bytes'] / (1024 * 1024):.1f} MiB, "
        f"linear={unfused_stats['linear_quantized']}, sha256={unfused_audit['sha256']}"
    )

    # 3. Fast fail-fast Python cosine verification across EN+TR probes before Rust Docker builds.
    print(f"Running fast fail-fast Python cosine check (threshold >= {MIN_COSINE_GATE})...")
    sp = spm.SentencePieceProcessor()
    sp.load(str(hf_dir / "sentencepiece.bpe.model"))
    probes = select_fast_probes(corpus_path)

    sess_opts = ort.SessionOptions()
    sess_opts.intra_op_num_threads = 4
    sess_opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    sess_qint8 = ort.InferenceSession(str(qint8_path), sess_options=sess_opts, providers=["CPUExecutionProvider"])
    sess_unfused = ort.InferenceSession(str(unfused_path), sess_options=sess_opts, providers=["CPUExecutionProvider"])

    pairs: dict[str, list[tuple[str, float]]] = {
        "pytorch_fp32_vs_model_qint8": [],
        "pytorch_fp32_vs_model_unfused_qint8": [],
        "model_qint8_vs_model_unfused_qint8": [],
    }
    with torch.no_grad():
        for pid, _lang, text, max_len in probes:
            ids, mask = fairseq_encode(sp, text, max_len)
            ids_np = np.asarray([ids], dtype=np.int64)
            mask_np = np.asarray([mask], dtype=np.int64)
            types_np = np.zeros_like(ids_np, dtype=np.int64)

            pt_hidden = wrapper(
                torch.from_numpy(ids_np),
                torch.from_numpy(mask_np),
                torch.from_numpy(types_np),
            ).numpy()
            feed = {"input_ids": ids_np, "attention_mask": mask_np, "token_type_ids": types_np}
            ort_hidden = sess_qint8.run(["last_hidden_state"], feed)[0]
            unf_hidden = sess_unfused.run(["last_hidden_state"], feed)[0]

            v_pt = masked_mean_pool_and_l2_norm(pt_hidden, mask)
            v_ort = masked_mean_pool_and_l2_norm(ort_hidden, mask)
            v_unf = masked_mean_pool_and_l2_norm(unf_hidden, mask)

            pairs["pytorch_fp32_vs_model_qint8"].append((pid, cosine_f64(v_pt, v_ort)))
            pairs["pytorch_fp32_vs_model_unfused_qint8"].append((pid, cosine_f64(v_pt, v_unf)))
            pairs["model_qint8_vs_model_unfused_qint8"].append((pid, cosine_f64(v_ort, v_unf)))

    summary: dict[str, object] = {
        "probe_count": len(probes),
        "threshold": MIN_COSINE_GATE,
        "reduce_range": reduce_range,
        "models": {
            "model_qint8.onnx": qint8_audit,
            "model_unfused_qint8.onnx": unfused_audit,
        },
        "unfused_stats": unfused_stats,
        "pairs": {},
    }
    failed = False
    for pair_name, scores in pairs.items():
        worst_id, min_cos = min(scores, key=lambda x: x[1])
        mean_cos = sum(s for _, s in scores) / len(scores)
        summary["pairs"][pair_name] = {
            "min_cosine": round(min_cos, 6),
            "mean_cosine": round(mean_cos, 6),
            "worst_probe_id": worst_id,
            "passed": min_cos >= MIN_COSINE_GATE,
        }
        print(f"  {pair_name}: min={min_cos:.6f} (worst={worst_id}), mean={mean_cos:.6f}")
        if min_cos < MIN_COSINE_GATE:
            failed = True

    fp32_path.unlink(missing_ok=True)
    (out_dir / "python-export-parity.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    if failed:
        sys.exit(f"ERROR: Python fail-fast cosine gate failed (< {MIN_COSINE_GATE})")
    print("Phase 2: Python fail-fast parity PASSED")


if __name__ == "__main__":
    main()
PY

  docker run --rm --init \
    --platform "${host_plat}" \
    -v "${HF_CACHE_DIR}:/hf-in:ro" \
    -v "${REPO_ROOT}/eval/sprint2_recall_corpus.json:/corpus/sprint2_recall_corpus.json:ro" \
    -v "${export_stage}:/work:rw" \
    -e "CORTEX_ORT_REDUCE_RANGE=${CORTEX_ORT_REDUCE_RANGE:-0}" \
    "${EXPORTER_IMAGE}" \
    python3 /work/export_e5_onnx.py /hf-in /work/out /corpus/sprint2_recall_corpus.json

  mkdir -p "${OUT_DIR}/assets"
  cp "${export_stage}/out/model_qint8.onnx" "${OUT_DIR}/assets/multilingual-e5-small-model_qint8.onnx"
  cp "${export_stage}/out/model_unfused_qint8.onnx" "${OUT_DIR}/assets/multilingual-e5-small-model_unfused_qint8.onnx"
  cp "${export_stage}/out/python-export-parity.json" "${OUT_DIR}/python-export-parity.json"

  QINT8_ONNX_SHA256="$(sha256_file "${OUT_DIR}/assets/multilingual-e5-small-model_qint8.onnx")"
  UNFUSED_ONNX_SHA256="$(sha256_file "${OUT_DIR}/assets/multilingual-e5-small-model_unfused_qint8.onnx")"
  log "Phase 2: model_qint8.onnx SHA-256 = ${QINT8_ONNX_SHA256}"
  log "Phase 2: model_unfused_qint8.onnx SHA-256 = ${UNFUSED_ONNX_SHA256}"
}

# ---------------------------------------------------------------------------
# Phase 3: ORT 1.31.0 (api-31) Linux x86_64 & arm64 Acquisition & ELF Audit
# ---------------------------------------------------------------------------
forbid_pyke_url() {
  local url="$1"
  if printf '%s' "${url}" | grep -qi 'cdn\.pyke\.io'; then
    die "POLICY VIOLATION: cdn.pyke.io ORT archives are strictly forbidden (static .a incompatible with load-dynamic)"
  fi
}

extract_verified_tgz_member() {
  local tgz_path="$1"
  local member="$2"
  local dest_so="$3"

  # Mirror crates/cortex-cli/src/model_install.rs:237-256 strictly.
  python3 - "${tgz_path}" "${member}" <<'PY'
import subprocess, sys
tgz, member = sys.argv[1], sys.argv[2]
proc = subprocess.run(["tar", "-tvzf", tgz], capture_output=True, text=True, check=True)
matches = 0
for raw in proc.stdout.splitlines():
    line = raw.rstrip("\r")
    if not line:
        continue
    is_link = (" -> " in line) or (" link to " in line)
    lhs = line.split(" -> ", 1)[0].split(" link to ", 1)[0]
    parts = lhs.split()
    if parts and parts[-1] == member:
        if is_link or not line.startswith("-"):
            sys.exit(f"ERROR: archive member `{member}` is not a regular file: `{line}`")
        matches += 1
if matches != 1:
    sys.exit(f"ERROR: expected exactly 1 regular member `{member}` in `{tgz}`, found {matches}")
PY

  local tgz_sz
  tgz_sz="$(file_size_bytes "${tgz_path}")"
  if [ "${tgz_sz}" -le 0 ] || [ "${tgz_sz}" -gt "${MAX_ORT_BYTES}" ]; then
    die "ORT archive ${tgz_path} size ${tgz_sz} exceeds <= ${MAX_ORT_BYTES} cap (model_install.rs)"
  fi

  tar -xOzf "${tgz_path}" "${member}" > "${dest_so}.part"
  local sz
  sz="$(file_size_bytes "${dest_so}.part")"
  if [ "${sz}" -le 0 ] || [ "${sz}" -gt "${MAX_ORT_BYTES}" ]; then
    rm -f "${dest_so}.part"
    die "extracted ${member} size ${sz} exceeds <= ${MAX_ORT_BYTES} cap"
  fi
  mv -f "${dest_so}.part" "${dest_so}"
}

try_download_github_ort_tgz() {
  local gh_arch="$1"
  local dest_tgz="$2"
  local url="https://github.com/microsoft/onnxruntime/releases/download/v${ORT_VERSION}/onnxruntime-linux-${gh_arch}-${ORT_VERSION}.tgz"
  forbid_pyke_url "${url}"

  if [ -f "${dest_tgz}" ] && [ ! -L "${dest_tgz}" ]; then
    log "Phase 3: reusing cached GitHub ORT archive ${dest_tgz}"
    return 0
  fi

  log "Phase 3: probing official Microsoft GitHub release ${url}"
  local http_code
  http_code="$(curl -sSL --proto '=https' --proto-redir '=https' --tlsv1.2 \
    --connect-timeout 30 --max-time 600 --max-filesize "${MAX_ORT_BYTES}" \
    --retry 2 --retry-delay 2 \
    -w '%{http_code}' -o "${dest_tgz}.part" "${url}" || printf '000')"
  if [ "${http_code}" = "200" ]; then
    mv -f "${dest_tgz}.part" "${dest_tgz}"
    return 0
  fi
  rm -f "${dest_tgz}.part"
  log "Phase 3: GitHub release returned HTTP ${http_code} for ${url}"
  return 1
}

acquire_ort_from_nuget() {
  local nupkg_path="$1"
  local x64_so_out="$2"
  local arm64_so_out="$3"

  if [ ! -f "${nupkg_path}" ]; then
    local ver_lower
    ver_lower="$(printf '%s' "${ORT_VERSION}" | tr '[:upper:]' '[:lower:]')"
    local nuget_url="https://api.nuget.org/v3-flatcontainer/microsoft.ml.onnxruntime/${ver_lower}/microsoft.ml.onnxruntime.${ver_lower}.nupkg"
    forbid_pyke_url "${nuget_url}"
    log "Phase 3: downloading official Microsoft-signed NuGet package ${nuget_url}"
    curl -fSL --proto '=https' --proto-redir '=https' --tlsv1.2 \
      --connect-timeout 30 --max-time 600 --max-filesize "$((MAX_ORT_BYTES * 4))" \
      --retry 3 --retry-delay 2 \
      -o "${nupkg_path}.part" "${nuget_url}"
    mv -f "${nupkg_path}.part" "${nupkg_path}"
  else
    log "Phase 3: using local NuGet package ${nupkg_path}"
  fi

  require_cmd openssl
  local p7s_tmp="${WORK_TMP}/nuget-signature.p7s"
  python3 - "${nupkg_path}" "${p7s_tmp}" "${x64_so_out}" "${arm64_so_out}" "${MAX_ORT_BYTES}" <<'PY'
import pathlib, stat, sys, zipfile

nupkg, p7s_out, x64_out, arm64_out, max_bytes = (
    pathlib.Path(sys.argv[1]),
    pathlib.Path(sys.argv[2]),
    pathlib.Path(sys.argv[3]),
    pathlib.Path(sys.argv[4]),
    int(sys.argv[5]),
)
required = {
    ".signature.p7s": p7s_out,
    "runtimes/linux-x64/native/libonnxruntime.so": x64_out,
    "runtimes/linux-arm64/native/libonnxruntime.so": arm64_out,
}
with zipfile.ZipFile(nupkg, "r") as zf:
    names = set(zf.namelist())
    for member, dest in required.items():
        if member not in names:
            sys.exit(f"ERROR: NuGet package `{nupkg}` missing required member `{member}`")
        info = zf.getinfo(member)
        mode = info.external_attr >> 16
        if stat.S_ISLNK(mode):
            sys.exit(f"ERROR: refusing symlinked NuGet member `{member}`")
        if info.file_size <= 0 or info.file_size >= max_bytes:
            sys.exit(f"ERROR: NuGet member `{member}` size {info.file_size} outside (0, {max_bytes})")
        data = zf.read(info)
        if len(data) != info.file_size:
            sys.exit(f"ERROR: NuGet member `{member}` truncated read")
        dest.write_bytes(data)
print(f"Phase 3: extracted .signature.p7s and Linux x64/arm64 libonnxruntime.so from {nupkg.name}")
PY

  # Verify NuGet package signature: prefer full cryptographic `dotnet nuget verify` when
  # available; otherwise perform structural PKCS#7/CMS validation and signer CN check.
  if command -v dotnet >/dev/null 2>&1; then
    dotnet nuget verify --all "${nupkg_path}" \
      || die "dotnet nuget verify failed for ${nupkg_path}"
    log "Phase 3: verified Microsoft NuGet signature via dotnet nuget verify"
  else
    local cert_out
    cert_out="$(openssl pkcs7 -inform DER -in "${p7s_tmp}" -print_certs -noout)" \
      || die "NuGet .signature.p7s failed OpenSSL PKCS#7 DER structural check"
    openssl cms -verify -inform DER -in "${p7s_tmp}" -noverify -out /dev/null >/dev/null 2>&1 \
      || die "NuGet .signature.p7s failed OpenSSL CMS signature structure check"
    if ! printf '%s' "${cert_out}" | grep -qi 'Microsoft'; then
      die "NuGet .signature.p7s signer certificates do not reference Microsoft:\n${cert_out}"
    fi
    log "Phase 3: checked NuGet .signature.p7s CMS structure & Microsoft signer (install dotnet SDK for full NuGet chain verification)"
  fi
}

audit_ort_elf_glibc_ceiling() {
  local x64_so="$1"
  local arm64_so="$2"
  local auditor_img="cortex-elf-auditor:ubuntu2404"

  if ! docker image inspect "${auditor_img}" >/dev/null 2>&1; then
    log "Phase 3: building cached Ubuntu 24.04 binutils-multiarch ELF auditor (${auditor_img})..."
    DOCKER_BUILDKIT=1 docker build -t "${auditor_img}" - <<'DOCKERFILE'
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      binutils-multiarch \
      file \
    && rm -rf /var/lib/apt/lists/*
DOCKERFILE
  fi

  local audit_dir="${WORK_TMP}/ort-elf-audit"
  mkdir -p "${audit_dir}"
  cp "${x64_so}" "${audit_dir}/libonnxruntime-x86_64.so"
  cp "${arm64_so}" "${audit_dir}/libonnxruntime-arm64.so"

  log "Phase 3: auditing BOTH x86_64 and aarch64 libonnxruntime.so against GLIBC <= 2.28 (manylinux_2_28)..."
  docker run --rm --init \
    -v "${audit_dir}:/audit:ro" \
    -e "MAX_ORT_BYTES=${MAX_ORT_BYTES}" \
    "${auditor_img}" \
    bash -euo pipefail -s <<'AUDIT_SH'
set -euo pipefail
check_so() {
  local path="$1"
  local expected_machine="$2"
  local label="$3"

  local sz
  sz="$(stat -c '%s' "${path}")"
  if [ "${sz}" -le 0 ] || [ "${sz}" -ge "${MAX_ORT_BYTES}" ]; then
    echo "ERROR: ${label} size ${sz} outside (0, ${MAX_ORT_BYTES})" >&2
    exit 1
  fi

  local hdr
  hdr="$(readelf -h "${path}")"
  if ! printf '%s\n' "${hdr}" | grep -q "Machine:.*${expected_machine}"; then
    echo "ERROR: ${label} ELF machine mismatch (expected '${expected_machine}'):" >&2
    printf '%s\n' "${hdr}" | grep -E 'Class:|Machine:|Type:' >&2
    exit 1
  fi

  local dyn_syms
  dyn_syms="$(objdump -T "${path}")"
  if [ -z "${dyn_syms}" ]; then
    echo "ERROR: ${label} objdump -T returned empty dynamic symbol table" >&2
    exit 1
  fi

  local bad_syms
  bad_syms="$(printf '%s\n' "${dyn_syms}" | grep -E 'GLIBC_2\.(29|3[0-9]|4[0-9])|GLIBC_3\.' || true)"
  if [ -n "${bad_syms}" ]; then
    echo "ERROR: ${label} violates manylinux_2_28 (GLIBC <= 2.28) ceiling:" >&2
    printf '%s\n' "${bad_syms}" | head -n 30 >&2
    exit 1
  fi

  local max_glibc
  max_glibc="$(printf '%s\n' "${dyn_syms}" | grep -oE 'GLIBC_[0-9]+\.[0-9]+' | sort -uV | tail -n 1 || true)"
  if [ -z "${max_glibc}" ]; then
    echo "ERROR: ${label} missing expected GLIBC symbol versions in objdump -T output" >&2
    exit 1
  fi
  echo "OK ${label}: arch=${expected_machine}, size=${sz} bytes (< ${MAX_ORT_BYTES}), max_glibc=${max_glibc}"
}

check_so /audit/libonnxruntime-x86_64.so "Advanced Micro Devices X86-64" "libonnxruntime.so:linux-gnu-x86_64"
check_so /audit/libonnxruntime-arm64.so  "AArch64"                        "libonnxruntime.so:linux-gnu-arm64"
AUDIT_SH
}

run_phase3_ort_acquire_and_audit() {
  log "=== Phase 3: ORT ${ORT_VERSION} (api-31) Linux x86_64 & arm64 Acquisition & GLIBC Audit ==="
  mkdir -p "${ORT_CACHE_DIR}" "${WORK_TMP}/ort"

  local x64_tgz="${ORT_CACHE_DIR}/onnxruntime-linux-x64-${ORT_VERSION}.tgz"
  local arm64_tgz="${ORT_CACHE_DIR}/onnxruntime-linux-aarch64-${ORT_VERSION}.tgz"
  local x64_member="onnxruntime-linux-x64-${ORT_VERSION}/lib/libonnxruntime.so.${ORT_VERSION}"
  local arm64_member="onnxruntime-linux-aarch64-${ORT_VERSION}/lib/libonnxruntime.so.${ORT_VERSION}"
  ORT_X64_SO_PATH="${WORK_TMP}/ort/libonnxruntime-linux-gnu-x86_64.so"
  ORT_ARM64_SO_PATH="${WORK_TMP}/ort/libonnxruntime-linux-gnu-arm64.so"

  if [ -n "${ORT_FROM_DIR}" ]; then
    local local_x64_tgz="${ORT_FROM_DIR}/onnxruntime-linux-x64-${ORT_VERSION}.tgz"
    local local_arm64_tgz="${ORT_FROM_DIR}/onnxruntime-linux-aarch64-${ORT_VERSION}.tgz"
    local local_nupkg_lc="${ORT_FROM_DIR}/microsoft.ml.onnxruntime.${ORT_VERSION}.nupkg"
    local local_nupkg_mc="${ORT_FROM_DIR}/Microsoft.ML.OnnxRuntime.${ORT_VERSION}.nupkg"
    local local_x64_so="${ORT_FROM_DIR}/multilingual-e5-small-libonnxruntime-${ORT_VERSION}-linux-gnu-x86_64.so"
    local local_arm64_so="${ORT_FROM_DIR}/multilingual-e5-small-libonnxruntime-${ORT_VERSION}-linux-gnu-arm64.so"
    local alt_x64_so="${ORT_FROM_DIR}/libonnxruntime-linux-gnu-x86_64.so"
    local alt_arm64_so="${ORT_FROM_DIR}/libonnxruntime-linux-gnu-arm64.so"

    if [ -f "${local_x64_tgz}" ] && [ -f "${local_arm64_tgz}" ]; then
      ORT_LOCK_MODE="github_tgz"
      ORT_X64_TGZ_SHA256="$(sha256_file "${local_x64_tgz}")"
      ORT_ARM64_TGZ_SHA256="$(sha256_file "${local_arm64_tgz}")"
      extract_verified_tgz_member "${local_x64_tgz}" "${x64_member}" "${ORT_X64_SO_PATH}"
      extract_verified_tgz_member "${local_arm64_tgz}" "${arm64_member}" "${ORT_ARM64_SO_PATH}"
    elif [ -f "${local_nupkg_lc}" ]; then
      ORT_LOCK_MODE="nuget_so"
      acquire_ort_from_nuget "${local_nupkg_lc}" "${ORT_X64_SO_PATH}" "${ORT_ARM64_SO_PATH}"
    elif [ -f "${local_nupkg_mc}" ]; then
      ORT_LOCK_MODE="nuget_so"
      acquire_ort_from_nuget "${local_nupkg_mc}" "${ORT_X64_SO_PATH}" "${ORT_ARM64_SO_PATH}"
    elif [ -f "${local_x64_so}" ] && [ -f "${local_arm64_so}" ]; then
      ORT_LOCK_MODE="raw_so"
      cp "${local_x64_so}" "${ORT_X64_SO_PATH}"
      cp "${local_arm64_so}" "${ORT_ARM64_SO_PATH}"
    elif [ -f "${alt_x64_so}" ] && [ -f "${alt_arm64_so}" ]; then
      ORT_LOCK_MODE="raw_so"
      cp "${alt_x64_so}" "${ORT_X64_SO_PATH}"
      cp "${alt_arm64_so}" "${ORT_ARM64_SO_PATH}"
    else
      die "--ort-from-dir '${ORT_FROM_DIR}' did not contain matching ORT ${ORT_VERSION} .tgz, .nupkg, or x86_64+arm64 .so files"
    fi
  elif [ "${ORT_SOURCE}" = "nuget" ]; then
    ORT_LOCK_MODE="nuget_so"
    acquire_ort_from_nuget "${ORT_CACHE_DIR}/microsoft.ml.onnxruntime.${ORT_VERSION}.nupkg" "${ORT_X64_SO_PATH}" "${ORT_ARM64_SO_PATH}"
  else
    local gh_ok=1
    if ! try_download_github_ort_tgz "x64" "${x64_tgz}"; then gh_ok=0; fi
    if [ "${gh_ok}" -eq 1 ] && ! try_download_github_ort_tgz "aarch64" "${arm64_tgz}"; then gh_ok=0; fi

    if [ "${gh_ok}" -eq 1 ]; then
      ORT_LOCK_MODE="github_tgz"
      ORT_X64_TGZ_SHA256="$(sha256_file "${x64_tgz}")"
      ORT_ARM64_TGZ_SHA256="$(sha256_file "${arm64_tgz}")"
      extract_verified_tgz_member "${x64_tgz}" "${x64_member}" "${ORT_X64_SO_PATH}"
      extract_verified_tgz_member "${arm64_tgz}" "${arm64_member}" "${ORT_ARM64_SO_PATH}"
    elif [ "${ORT_SOURCE}" = "github" ]; then
      die "official Microsoft GitHub release for ORT v${ORT_VERSION} unavailable and --ort-source=github forbade NuGet fallback"
    else
      log "Phase 3: falling back to official Microsoft-signed NuGet package for ORT ${ORT_VERSION}"
      ORT_LOCK_MODE="nuget_so"
      acquire_ort_from_nuget "${ORT_CACHE_DIR}/microsoft.ml.onnxruntime.${ORT_VERSION}.nupkg" "${ORT_X64_SO_PATH}" "${ORT_ARM64_SO_PATH}"
    fi
  fi

  audit_ort_elf_glibc_ceiling "${ORT_X64_SO_PATH}" "${ORT_ARM64_SO_PATH}"

  ORT_X64_SO_SHA256="$(sha256_file "${ORT_X64_SO_PATH}")"
  ORT_ARM64_SO_SHA256="$(sha256_file "${ORT_ARM64_SO_PATH}")"

  rm -f "${OUT_DIR}"/assets/multilingual-e5-small-libonnxruntime-*.so
  if [ "${ORT_LOCK_MODE}" != "github_tgz" ]; then
    mkdir -p "${OUT_DIR}/assets"
    cp "${ORT_X64_SO_PATH}" "${OUT_DIR}/assets/multilingual-e5-small-libonnxruntime-${ORT_VERSION}-linux-gnu-x86_64.so"
    cp "${ORT_ARM64_SO_PATH}" "${OUT_DIR}/assets/multilingual-e5-small-libonnxruntime-${ORT_VERSION}-linux-gnu-arm64.so"
  fi

  log "Phase 3: ORT mode=${ORT_LOCK_MODE}"
  log "Phase 3: libonnxruntime.so:linux-gnu-x86_64 SHA-256 = ${ORT_X64_SO_SHA256}"
  log "Phase 3: libonnxruntime.so:linux-gnu-arm64  SHA-256 = ${ORT_ARM64_SO_SHA256}"
}

# ---------------------------------------------------------------------------
# Phase 4: End-to-End Real Compiled Binary Verification
# ---------------------------------------------------------------------------
stage_private_model_dir() {
  local cortex_home="$1"
  local target_kind="$2" # macos | linux-gnu-x86_64 | linux-gnu-arm64 | linux-musl
  local weights_src="$3"
  local weights_name="$4"
  local tok_src="$5"
  local ort_src="${6:-}"

  local models_dir="${cortex_home}/models"
  local model_dir="${models_dir}/multilingual-e5-small"
  rm -rf "${model_dir}"
  mkdir -p -m 0700 "${cortex_home}" "${models_dir}" "${model_dir}"
  chmod 0700 "${cortex_home}" "${models_dir}" "${model_dir}"

  cp "${weights_src}" "${model_dir}/${weights_name}"
  cp "${tok_src}" "${model_dir}/sentencepiece.bpe.model"
  chmod 0600 "${model_dir}/${weights_name}" "${model_dir}/sentencepiece.bpe.model"

  local ort_key=""
  if [ -n "${ort_src}" ]; then
    cp "${ort_src}" "${model_dir}/libonnxruntime.so"
    chmod 0600 "${model_dir}/libonnxruntime.so"
    ort_key="libonnxruntime.so:${target_kind}"
  fi

  python3 - "${model_dir}" "${weights_name}" "${ort_key}" <<'PY'
import hashlib, json, os, pathlib, sys

model_dir = pathlib.Path(sys.argv[1])
weights_name = sys.argv[2]
ort_key = sys.argv[3]

def sha256_path(p: pathlib.Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

files = [weights_name, "sentencepiece.bpe.model"]
if ort_key:
    files.append("libonnxruntime.so")
files.sort()

manifest_lines = []
artifacts = {}
for fname in files:
    digest = sha256_path(model_dir / fname)
    manifest_lines.append(f"{digest}  {fname}\n")
    lock_key = ort_key if fname == "libonnxruntime.so" else fname
    artifacts[lock_key] = {
        "url": f"https://localhost.invalid/staged/{fname}",
        "sha256": digest,
        "max_bytes": 134217728 if fname == "libonnxruntime.so" else (16777216 if fname.endswith(".model") else 536870912),
    }

manifest_path = model_dir / "sha256.manifest"
manifest_path.write_text("".join(manifest_lines), encoding="utf-8")
os.chmod(manifest_path, 0o600)

lock_obj = {
    "schema_version": "3.8.0",
    "models": {
        "multilingual-e5-small": {
            "version": "1.0.0",
            "artifacts": dict(sorted(artifacts.items())),
        }
    },
}
lock_path = model_dir / "toolchains.lock.json"
lock_path.write_text(json.dumps(lock_obj, indent=2) + "\n", encoding="utf-8")
os.chmod(lock_path, 0o600)
PY
}

verify_doctor_and_eval_json() {
  local doctor_json="$1"
  local eval_json="$2"
  local expected_kind="$3"
  local expected_model_id="$4"

  python3 - "${doctor_json}" "${eval_json}" "${expected_kind}" "${expected_model_id}" <<'PY'
import json, pathlib, sys
doc = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
ev = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
exp_kind, exp_model = sys.argv[3], sys.argv[4]

if doc.get("exit_code") != 0:
    sys.exit(f"ERROR: cortex doctor exit_code={doc.get('exit_code')} (expected 0): {doc}")
doc05 = next((c for c in doc.get("checks", []) if c.get("id") == "DOC-05"), {})
detail = str(doc05.get("detail", ""))
if "verified_models=1" not in detail:
    sys.exit(f"ERROR: DOC-05 missing verified_models=1: {doc05}")

if ev.get("embedder_kind") != exp_kind:
    sys.exit(f"ERROR: expected embedder_kind={exp_kind!r}, got {ev.get('embedder_kind')!r}")
if ev.get("model_id") != exp_model:
    sys.exit(f"ERROR: expected model_id={exp_model!r}, got {ev.get('model_id')!r}")
if ev.get("gate_profile") != "neural_semantic":
    sys.exit(f"ERROR: expected gate_profile='neural_semantic', got {ev.get('gate_profile')!r}")
if ev.get("all_gates_passed") is not True:
    sys.exit(f"ERROR: neural_semantic eval failed: {ev.get('failures')}")
print(f"OK verified doctor (DOC-05 verified_models=1) + eval ({exp_kind} / {exp_model} / neural_semantic)")
PY
}

run_phase4_macos_candle() {
  if [ -n "${MACOS_VECTORS_IN}" ]; then
    log "Phase 4a: reusing precomputed macOS Candle vectors from ${MACOS_VECTORS_IN}"
    cp "${MACOS_VECTORS_IN}" "${OUT_DIR}/vectors-macos-candle.json"
    return 0
  fi
  if [ "${SKIP_MACOS}" -eq 1 ]; then
    log "Phase 4a: skipping macOS Candle verification (--skip-macos)"
    return 0
  fi
  if [ "$(uname -s)" != "Darwin" ]; then
    die "host OS is $(uname -s), not macOS; pass --macos-vectors <JSON> or --skip-macos"
  fi

  log "Phase 4a: verifying real compiled macOS Candle binary + dumping parity vectors..."
  require_cmd cargo
  local cortex_bin="${REPO_ROOT}/target/release/cortex"
  (cd "${REPO_ROOT}" && CARGO_INCREMENTAL=0 cargo build --release --locked --package cortex-cli --bin cortex)

  local macos_home="${WORK_TMP}/cortex-home-macos"
  stage_private_model_dir "${macos_home}" "macos" \
    "${HF_CACHE_DIR}/model.safetensors" "model.safetensors" \
    "${HF_CACHE_DIR}/sentencepiece.bpe.model" ""

  (
    cd "${REPO_ROOT}"
    CORTEX_DISABLE_LOCAL_METRICS=1 "${cortex_bin}" doctor \
      --workspace "${REPO_ROOT}" --cortex-home "${macos_home}" --json \
      > "${WORK_TMP}/doctor-macos-candle.json"

    CORTEX_DISABLE_LOCAL_METRICS=1 CORTEX_HOME="${macos_home}" "${cortex_bin}" eval \
      --embedder neural --json \
      > "${OUT_DIR}/eval-macos-candle.json"
  )

  verify_doctor_and_eval_json \
    "${WORK_TMP}/doctor-macos-candle.json" \
    "${OUT_DIR}/eval-macos-candle.json" \
    "neural_candle" \
    "multilingual-e5-small-v1-candle-f16"

  (
    cd "${REPO_ROOT}"
    CORTEX_DISABLE_LOCAL_METRICS=1 \
    CARGO_INCREMENTAL=0 \
    CORTEX_HOME="${macos_home}" \
    CORTEX_PARITY_OUT="${OUT_DIR}/vectors-macos-candle.json" \
      cargo test --release --locked -p cortex-cli --test neural_parity_dump -- --ignored --nocapture
  )
}

ensure_linux_gnu_image() {
  local platform="$1"
  local rust_tc="$2"
  local arch_tag
  arch_tag="$(printf '%s' "${platform}" | tr '/:' '--')"
  GNU_IMAGE="cortex-ci-linux-gnu:rust-${rust_tc}-${arch_tag}"

  if [ "${CORTEX_LINUX_GNU_REBUILD:-0}" = "1" ] || ! docker image inspect "${GNU_IMAGE}" >/dev/null 2>&1; then
    log "Phase 4b: building cached Ubuntu 24.04 + Rust ${rust_tc} GNU image (${GNU_IMAGE}, ${platform})..."
    DOCKER_BUILDKIT=1 docker build \
      --platform "${platform}" \
      --build-arg "RUST_TOOLCHAIN=${rust_tc}" \
      -t "${GNU_IMAGE}" \
      - <<'DOCKERFILE'
FROM ubuntu:24.04
ARG RUST_TOOLCHAIN
ENV DEBIAN_FRONTEND=noninteractive \
    RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential \
      pkg-config \
      ca-certificates \
      curl \
      git \
      openssh-client \
      python3 \
      bubblewrap \
      fuse-overlayfs \
    && rm -rf /var/lib/apt/lists/* \
    && curl -sSf https://sh.rustup.rs | sh -s -- -y \
         --no-modify-path \
         --default-toolchain "${RUST_TOOLCHAIN}" \
         --profile minimal \
         --component clippy \
    && mkdir -p /usr/local/cargo/registry /usr/local/cargo/git /var/tmp/cortex-tmp \
    && chown -R ubuntu:ubuntu /usr/local/cargo /usr/local/rustup /var/tmp/cortex-tmp
DOCKERFILE
  else
    log "Phase 4b: reusing cached image ${GNU_IMAGE}"
  fi
}

ensure_linux_musl_image() {
  local platform="$1"
  local rust_tc="$2"
  local rust_arch="$3"
  local arch_tag
  arch_tag="$(printf '%s' "${platform}" | tr '/:' '--')"
  MUSL_IMAGE="cortex-ci-linux-musl:rust-${rust_tc}-${arch_tag}"

  if [ "${CORTEX_LINUX_MUSL_REBUILD:-0}" = "1" ] || ! docker image inspect "${MUSL_IMAGE}" >/dev/null 2>&1; then
    log "Phase 4c: building cached Ubuntu 24.04 + musl-tools + Rust ${rust_tc} (${rust_arch}-unknown-linux-musl) image (${MUSL_IMAGE})..."
    DOCKER_BUILDKIT=1 docker build \
      --platform "${platform}" \
      --build-arg "RUST_TOOLCHAIN=${rust_tc}" \
      --build-arg "MUSL_TARGET=${rust_arch}-unknown-linux-musl" \
      -t "${MUSL_IMAGE}" \
      - <<'DOCKERFILE'
FROM ubuntu:24.04
ARG RUST_TOOLCHAIN
ARG MUSL_TARGET
ENV DEBIAN_FRONTEND=noninteractive \
    RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential \
      pkg-config \
      ca-certificates \
      curl \
      git \
      openssh-client \
      python3 \
      bubblewrap \
      fuse-overlayfs \
      musl-tools \
    && rm -rf /var/lib/apt/lists/* \
    && curl -sSf https://sh.rustup.rs | sh -s -- -y \
         --no-modify-path \
         --default-toolchain "${RUST_TOOLCHAIN}" \
         --profile minimal \
    && rustup target add --toolchain "${RUST_TOOLCHAIN}" "${MUSL_TARGET}" \
    && mkdir -p /usr/local/cargo/registry /usr/local/cargo/git /var/tmp/cortex-tmp \
    && chown -R ubuntu:ubuntu /usr/local/cargo /usr/local/rustup /var/tmp/cortex-tmp
DOCKERFILE
  else
    log "Phase 4c: reusing cached image ${MUSL_IMAGE}"
  fi
}

run_linux_gnu_verify_for_platform() {
  local platform="$1"
  local rust_tc="$2"
  local is_primary="$3"
  local ort_arch rust_arch arch_tag
  case "${platform}" in
    linux/amd64) ort_arch="x86_64"; rust_arch="x86_64" ;;
    linux/arm64) ort_arch="arm64";  rust_arch="aarch64" ;;
    *) die "unsupported Linux platform '${platform}'" ;;
  esac
  arch_tag="$(printf '%s' "${platform}" | tr '/:' '--')"
  ensure_linux_gnu_image "${platform}" "${rust_tc}"

  local assets_in="${WORK_TMP}/linux-gnu-in-${ort_arch}"
  local host_out="${WORK_TMP}/linux-gnu-out-${ort_arch}"
  mkdir -p "${assets_in}" "${host_out}"
  cp "${OUT_DIR}/assets/multilingual-e5-small-model_qint8.onnx" "${assets_in}/model_qint8.onnx"
  cp "${HF_CACHE_DIR}/sentencepiece.bpe.model" "${assets_in}/sentencepiece.bpe.model"
  if [ "${ort_arch}" = "x86_64" ]; then
    cp "${ORT_X64_SO_PATH}" "${assets_in}/libonnxruntime.so"
  else
    cp "${ORT_ARM64_SO_PATH}" "${assets_in}/libonnxruntime.so"
  fi

  local target_vol="cortex-ci-linux-gnu-target-${arch_tag}"
  log "Phase 4b: running Linux GNU ORT release build + doctor + neural eval + parity dump (${platform})..."
  docker run --rm -i --init \
    --platform "${platform}" \
    -v "${REPO_ROOT}:/workspace:ro" \
    -v "${target_vol}:/workspace/target" \
    -v "cortex-ci-linux-gnu-cargo-registry:/usr/local/cargo/registry" \
    -v "cortex-ci-linux-gnu-cargo-git:/usr/local/cargo/git" \
    -v "${assets_in}:/assets-in:ro" \
    -v "${host_out}:/out-host:rw" \
    -w /workspace \
    -e "RUST_TOOLCHAIN=${rust_tc}" \
    -e "ORT_ARCH=${ort_arch}" \
    "${GNU_IMAGE}" \
    bash -euo pipefail -s <<'CONTAINER_ROOT'
set -euo pipefail
chown ubuntu:ubuntu /workspace/target /usr/local/cargo/registry /usr/local/cargo/git
TMP_RUN="/var/tmp/cortex-tmp/g2-gnu-$$"
mkdir -p -m 0700 "${TMP_RUN}"
chown ubuntu:ubuntu "${TMP_RUN}"
trap 'rm -rf "${TMP_RUN}"' EXIT

runuser -u ubuntu -- env \
  HOME=/home/ubuntu \
  RUSTUP_HOME=/usr/local/rustup \
  CARGO_HOME=/usr/local/cargo \
  RUSTUP_TOOLCHAIN="${RUST_TOOLCHAIN}" \
  PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  TMPDIR="${TMP_RUN}" \
  CARGO_INCREMENTAL=0 \
  CARGO_TERM_COLOR=always \
  RUST_BACKTRACE=1 \
  CORTEX_DISABLE_LOCAL_METRICS=1 \
  ORT_ARCH="${ORT_ARCH}" \
  bash -euo pipefail -s <<'CONTAINER_USER'
set -euo pipefail
cd /workspace
git config --global --add safe.directory /workspace

CORTEX_HOME="${TMPDIR}/cortex-home"
MODEL_DIR="${CORTEX_HOME}/models/multilingual-e5-small"
mkdir -p -m 0700 "${CORTEX_HOME}" "${CORTEX_HOME}/models" "${MODEL_DIR}"
chmod 0700 "${CORTEX_HOME}" "${CORTEX_HOME}/models" "${MODEL_DIR}"

cp /assets-in/model_qint8.onnx "${MODEL_DIR}/model_qint8.onnx"
cp /assets-in/sentencepiece.bpe.model "${MODEL_DIR}/sentencepiece.bpe.model"
cp /assets-in/libonnxruntime.so "${MODEL_DIR}/libonnxruntime.so"
chmod 0600 "${MODEL_DIR}/model_qint8.onnx" "${MODEL_DIR}/sentencepiece.bpe.model" "${MODEL_DIR}/libonnxruntime.so"

python3 - "${MODEL_DIR}" "${ORT_ARCH}" <<'PY'
import hashlib, json, os, pathlib, sys
model_dir = pathlib.Path(sys.argv[1])
ort_arch = sys.argv[2]
def sha(p: pathlib.Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for b in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()
files = ["libonnxruntime.so", "model_qint8.onnx", "sentencepiece.bpe.model"]
manifest, artifacts = [], {}
for f in sorted(files):
    d = sha(model_dir / f)
    manifest.append(f"{d}  {f}\n")
    k = f"libonnxruntime.so:linux-gnu-{ort_arch}" if f == "libonnxruntime.so" else f
    artifacts[k] = {
        "url": f"https://localhost.invalid/staged/{f}",
        "sha256": d,
        "max_bytes": 134217728 if f == "libonnxruntime.so" else (16777216 if f.endswith(".model") else 536870912),
    }
(model_dir / "sha256.manifest").write_text("".join(manifest), encoding="utf-8")
os.chmod(model_dir / "sha256.manifest", 0o600)
lock = {
    "schema_version": "3.8.0",
    "models": {"multilingual-e5-small": {"version": "1.0.0", "artifacts": dict(sorted(artifacts.items()))}},
}
(model_dir / "toolchains.lock.json").write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
os.chmod(model_dir / "toolchains.lock.json", 0o600)
PY

cargo build --release --locked --package cortex-cli --bin cortex
./target/release/cortex doctor --workspace /workspace --cortex-home "${CORTEX_HOME}" --json > "${TMPDIR}/doctor.json"
CORTEX_HOME="${CORTEX_HOME}" ./target/release/cortex eval --embedder neural --json > "${TMPDIR}/eval.json"
CORTEX_HOME="${CORTEX_HOME}" CORTEX_PARITY_OUT="${TMPDIR}/vectors.json" \
  cargo test --release --locked -p cortex-cli --test neural_parity_dump -- --ignored --nocapture
CONTAINER_USER

cp "${TMP_RUN}/doctor.json" /out-host/doctor.json
cp "${TMP_RUN}/eval.json" /out-host/eval.json
cp "${TMP_RUN}/vectors.json" /out-host/vectors.json
CONTAINER_ROOT

  verify_doctor_and_eval_json \
    "${host_out}/doctor.json" \
    "${host_out}/eval.json" \
    "neural_ort" \
    "multilingual-e5-small-v1-ort-qint8"

  cp "${host_out}/eval.json" "${OUT_DIR}/eval-linux-gnu-ort-${ort_arch}.json"
  cp "${host_out}/vectors.json" "${OUT_DIR}/vectors-linux-gnu-ort-${ort_arch}.json"
  if [ "${is_primary}" = "1" ]; then
    cp "${host_out}/eval.json" "${OUT_DIR}/eval-linux-gnu-ort.json"
    cp "${host_out}/vectors.json" "${OUT_DIR}/vectors-linux-gnu-ort.json"
  fi
}

run_linux_musl_verify_for_platform() {
  local platform="$1"
  local rust_tc="$2"
  local is_primary="$3"
  local ort_arch rust_arch arch_tag
  case "${platform}" in
    linux/amd64) ort_arch="x86_64"; rust_arch="x86_64" ;;
    linux/arm64) ort_arch="arm64";  rust_arch="aarch64" ;;
    *) die "unsupported Linux platform '${platform}'" ;;
  esac
  arch_tag="$(printf '%s' "${platform}" | tr '/:' '--')"
  ensure_linux_musl_image "${platform}" "${rust_tc}" "${rust_arch}"

  local assets_in="${WORK_TMP}/linux-musl-in-${ort_arch}"
  local host_out="${WORK_TMP}/linux-musl-out-${ort_arch}"
  mkdir -p "${assets_in}" "${host_out}"
  cp "${OUT_DIR}/assets/multilingual-e5-small-model_unfused_qint8.onnx" "${assets_in}/model_unfused_qint8.onnx"
  cp "${HF_CACHE_DIR}/sentencepiece.bpe.model" "${assets_in}/sentencepiece.bpe.model"

  local target_vol="cortex-ci-linux-musl-target-${arch_tag}"
  log "Phase 4c: running Linux musl tract-onnx release build + doctor + neural eval + parity dump (${platform})..."
  docker run --rm -i --init \
    --platform "${platform}" \
    -v "${REPO_ROOT}:/workspace:ro" \
    -v "${target_vol}:/workspace/target" \
    -v "cortex-ci-linux-gnu-cargo-registry:/usr/local/cargo/registry" \
    -v "cortex-ci-linux-gnu-cargo-git:/usr/local/cargo/git" \
    -v "${assets_in}:/assets-in:ro" \
    -v "${host_out}:/out-host:rw" \
    -w /workspace \
    -e "RUST_TOOLCHAIN=${rust_tc}" \
    -e "RUST_ARCH=${rust_arch}" \
    "${MUSL_IMAGE}" \
    bash -euo pipefail -s <<'CONTAINER_ROOT'
set -euo pipefail
chown ubuntu:ubuntu /workspace/target /usr/local/cargo/registry /usr/local/cargo/git
TMP_RUN="/var/tmp/cortex-tmp/g2-musl-$$"
mkdir -p -m 0700 "${TMP_RUN}"
chown ubuntu:ubuntu "${TMP_RUN}"
trap 'rm -rf "${TMP_RUN}"' EXIT

runuser -u ubuntu -- env \
  HOME=/home/ubuntu \
  RUSTUP_HOME=/usr/local/rustup \
  CARGO_HOME=/usr/local/cargo \
  RUSTUP_TOOLCHAIN="${RUST_TOOLCHAIN}" \
  PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  TMPDIR="${TMP_RUN}" \
  CARGO_INCREMENTAL=0 \
  CARGO_TERM_COLOR=always \
  RUST_BACKTRACE=1 \
  CORTEX_DISABLE_LOCAL_METRICS=1 \
  RUST_ARCH="${RUST_ARCH}" \
  CC_x86_64_unknown_linux_musl=musl-gcc \
  CC_aarch64_unknown_linux_musl=musl-gcc \
  bash -euo pipefail -s <<'CONTAINER_USER'
set -euo pipefail
cd /workspace
git config --global --add safe.directory /workspace

MUSL_TARGET="${RUST_ARCH}-unknown-linux-musl"
CORTEX_HOME="${TMPDIR}/cortex-home"
MODEL_DIR="${CORTEX_HOME}/models/multilingual-e5-small"
mkdir -p -m 0700 "${CORTEX_HOME}" "${CORTEX_HOME}/models" "${MODEL_DIR}"
chmod 0700 "${CORTEX_HOME}" "${CORTEX_HOME}/models" "${MODEL_DIR}"

cp /assets-in/model_unfused_qint8.onnx "${MODEL_DIR}/model_unfused_qint8.onnx"
cp /assets-in/sentencepiece.bpe.model "${MODEL_DIR}/sentencepiece.bpe.model"
chmod 0600 "${MODEL_DIR}/model_unfused_qint8.onnx" "${MODEL_DIR}/sentencepiece.bpe.model"

python3 - "${MODEL_DIR}" <<'PY'
import hashlib, json, os, pathlib, sys
model_dir = pathlib.Path(sys.argv[1])
def sha(p: pathlib.Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for b in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()
files = ["model_unfused_qint8.onnx", "sentencepiece.bpe.model"]
manifest, artifacts = [], {}
for f in sorted(files):
    d = sha(model_dir / f)
    manifest.append(f"{d}  {f}\n")
    artifacts[f] = {
        "url": f"https://localhost.invalid/staged/{f}",
        "sha256": d,
        "max_bytes": 16777216 if f.endswith(".model") else 536870912,
    }
(model_dir / "sha256.manifest").write_text("".join(manifest), encoding="utf-8")
os.chmod(model_dir / "sha256.manifest", 0o600)
lock = {
    "schema_version": "3.8.0",
    "models": {"multilingual-e5-small": {"version": "1.0.0", "artifacts": dict(sorted(artifacts.items()))}},
}
(model_dir / "toolchains.lock.json").write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
os.chmod(model_dir / "toolchains.lock.json", 0o600)
PY

cargo build --release --locked --target "${MUSL_TARGET}" --package cortex-cli --bin cortex
BIN="./target/${MUSL_TARGET}/release/cortex"
"${BIN}" doctor --workspace /workspace --cortex-home "${CORTEX_HOME}" --json > "${TMPDIR}/doctor.json"
CORTEX_HOME="${CORTEX_HOME}" "${BIN}" eval --embedder neural --json > "${TMPDIR}/eval.json"
CORTEX_HOME="${CORTEX_HOME}" CORTEX_PARITY_OUT="${TMPDIR}/vectors.json" \
  cargo test --release --locked --target "${MUSL_TARGET}" -p cortex-cli --test neural_parity_dump -- --ignored --nocapture
CONTAINER_USER

cp "${TMP_RUN}/doctor.json" /out-host/doctor.json
cp "${TMP_RUN}/eval.json" /out-host/eval.json
cp "${TMP_RUN}/vectors.json" /out-host/vectors.json
CONTAINER_ROOT

  verify_doctor_and_eval_json \
    "${host_out}/doctor.json" \
    "${host_out}/eval.json" \
    "neural_tract" \
    "multilingual-e5-small-v1-tract-qint8"

  cp "${host_out}/eval.json" "${OUT_DIR}/eval-linux-musl-tract-${ort_arch}.json"
  cp "${host_out}/vectors.json" "${OUT_DIR}/vectors-linux-musl-tract-${ort_arch}.json"
  if [ "${is_primary}" = "1" ]; then
    cp "${host_out}/eval.json" "${OUT_DIR}/eval-linux-musl-tract.json"
    cp "${host_out}/vectors.json" "${OUT_DIR}/vectors-linux-musl-tract.json"
  fi
}

run_phase4_rust_verify() {
  if [ "${SKIP_RUST_VERIFY}" -eq 1 ]; then
    log "=== Phase 4: Skipped (--skip-rust-verify) ==="
    return 0
  fi

  log "=== Phase 4: End-to-End Real Compiled Binary Verification ==="
  local rust_tc
  rust_tc="$(rust_toolchain_channel)"
  run_phase4_macos_candle

  local platforms=()
  case "${LINUX_PLATFORM}" in
    auto) platforms=("$(detect_host_docker_platform)") ;;
    linux/amd64|linux/arm64) platforms=("${LINUX_PLATFORM}") ;;
    both) platforms=("linux/amd64" "linux/arm64") ;;
  esac

  local idx=0
  for plat in "${platforms[@]}"; do
    local is_primary=0
    if [ "${idx}" -eq 0 ]; then is_primary=1; fi
    run_linux_gnu_verify_for_platform "${plat}" "${rust_tc}" "${is_primary}"
    run_linux_musl_verify_for_platform "${plat}" "${rust_tc}" "${is_primary}"
    idx=$((idx + 1))
  done
}

# ---------------------------------------------------------------------------
# Phase 5: Pairwise Cosine Gate (>= 0.992), Lockfile, SHA256SUMS, & Patches
# ---------------------------------------------------------------------------
run_phase5_cosine_gate() {
  if [ "${SKIP_RUST_VERIFY}" -eq 1 ]; then
    log "Phase 5a: skipping Rust triple-target cosine gate (--skip-rust-verify)"
    return 0
  fi

  log "=== Phase 5a: Triple-Target Pairwise Cosine Gate (>= ${PARITY_COSINE_MIN}) ==="
  python3 - "${OUT_DIR}" "${PARITY_COSINE_MIN}" <<'PY'
from __future__ import annotations

import itertools
import json
import math
import pathlib
import sys

out_dir = pathlib.Path(sys.argv[1])
threshold = float(sys.argv[2])

candidates = [
    ("candle", out_dir / "vectors-macos-candle.json"),
    ("ort", out_dir / "vectors-linux-gnu-ort.json"),
    ("tract", out_dir / "vectors-linux-musl-tract.json"),
]
# Also include explicit per-arch dumps when --linux-platform both ran.
for arch in ("x86_64", "arm64"):
    for kind, prefix in (("ort", "vectors-linux-gnu-ort"), ("tract", "vectors-linux-musl-tract")):
        p = out_dir / f"{prefix}-{arch}.json"
        if p.is_file():
            candidates.append((f"{kind}-{arch}", p))

loaded: list[tuple[str, dict]] = []
seen_hashes: set[str] = set()
for label, path in candidates:
    if path.is_file():
        raw_bytes = path.read_bytes()
        digest = __import__("hashlib").sha256(raw_bytes).hexdigest()
        # Keep primary labels and distinct arch dumps without duplicating identical primary file.
        if label in ("candle", "ort", "tract") or digest not in seen_hashes:
            data = json.loads(raw_bytes.decode("utf-8"))
            loaded.append((label, data))
            seen_hashes.add(digest)

if len(loaded) < 2:
    sys.exit(f"ERROR: need at least 2 vector dumps to verify cross-target parity, found {[l for l, _ in loaded]}")

def cosine_f64(a: list[float], b: list[float]) -> float:
    if len(a) != 384 or len(b) != 384:
        raise ValueError(f"expected 384-dim vectors, got {len(a)} vs {len(b)}")
    dot = 0.0
    na = 0.0
    nb = 0.0
    for x, y in zip(a, b):
        fx, fy = float(x), float(y)
        if not (math.isfinite(fx) and math.isfinite(fy)):
            raise ValueError("non-finite element in vector")
        dot += fx * fy
        na += fx * fx
        nb += fy * fy
    denom = math.sqrt(na) * math.sqrt(nb)
    return dot / denom if denom > 0.0 else 0.0

pair_results = {}
overall_min = 1.0
overall_passed = True

for (la, da), (lb, db) in itertools.combinations(loaded, 2):
    # Skip redundant self-pairs like (ort, ort-x86_64) when files match byte-for-byte.
    pa = da.get("probes", [])
    pb = db.get("probes", [])
    if len(pa) != len(pb) or not pa:
        sys.exit(f"ERROR: probe count mismatch between {la} ({len(pa)}) and {lb} ({len(pb)})")

    scores: list[tuple[str, float]] = []
    for item_a, item_b in zip(pa, pb):
        if item_a["id"] != item_b["id"] or item_a["text_sha256"] != item_b["text_sha256"]:
            sys.exit(
                f"ERROR: probe mismatch between {la} and {lb}: "
                f"{item_a['id']}/{item_a['text_sha256']} != {item_b['id']}/{item_b['text_sha256']}"
            )
        cos = cosine_f64(item_a["vector"], item_b["vector"])
        scores.append((item_a["id"], cos))

    sorted_scores = sorted(s for _, s in scores)
    worst_id, min_cos = min(scores, key=lambda x: x[1])
    mean_cos = sum(sorted_scores) / len(sorted_scores)
    p05_idx = max(0, int(0.05 * (len(sorted_scores) - 1)))
    p05_cos = sorted_scores[p05_idx]
    passed = min_cos >= threshold
    overall_min = min(overall_min, min_cos)
    overall_passed = overall_passed and passed

    key = f"{la}_vs_{lb}"
    pair_results[key] = {
        "model_a": da.get("model_id"),
        "model_b": db.get("model_id"),
        "probe_count": len(scores),
        "min_cosine": round(min_cos, 6),
        "p05_cosine": round(p05_cos, 6),
        "mean_cosine": round(mean_cos, 6),
        "worst_probe_id": worst_id,
        "threshold": threshold,
        "passed": passed,
    }
    print(f"  {key}: min={min_cos:.6f} (worst={worst_id}) p05={p05_cos:.6f} mean={mean_cos:.6f} passed={passed}")

report = {
    "schema_version": 1,
    "threshold": threshold,
    "targets": [
        {
            "label": label,
            "model_id": data.get("model_id"),
            "embedder_kind": data.get("embedder_kind"),
            "target_os": data.get("target_os"),
            "target_arch": data.get("target_arch"),
            "target_env": data.get("target_env"),
            "probe_count": len(data.get("probes", [])),
        }
        for label, data in loaded
    ],
    "overall_min_cosine": round(overall_min, 6),
    "passed": overall_passed,
    "pairs": pair_results,
}
(out_dir / "parity-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
if not overall_passed:
    sys.exit(f"ERROR: triple-target cosine parity gate FAILED (overall_min={overall_min:.6f} < {threshold})")
print(f"Phase 5a: ALL pairwise cosine gates PASSED (overall_min={overall_min:.6f} >= {threshold})")
PY
}

generate_lockfile_and_checksums() {
  log "=== Phase 5b: Generating SHA256SUMS.txt & Ready-to-Apply toolchains.lock.json ==="
  python3 - \
    "${OUT_DIR}" \
    "${REPO_SLUG}" \
    "${ASSET_TAG}" \
    "${ORT_VERSION}" \
    "${ORT_LOCK_MODE}" \
    "${QINT8_ONNX_SHA256}" \
    "${UNFUSED_ONNX_SHA256}" \
    "${ORT_X64_SO_SHA256}" \
    "${ORT_ARM64_SO_SHA256}" \
    "${ORT_X64_TGZ_SHA256}" \
    "${ORT_ARM64_TGZ_SHA256}" \
    "${HF_BASE_URL}" \
    "${EXPECTED_SAFETENSORS_SHA256}" \
    "${EXPECTED_TOKENIZER_SHA256}" <<'PY'
from __future__ import annotations

import hashlib
import json
import pathlib
import re
import sys

(
    out_dir_s,
    repo_slug,
    asset_tag,
    ort_version,
    ort_mode,
    qint8_sha,
    unfused_sha,
    ort_x64_so_sha,
    ort_arm64_so_sha,
    ort_x64_tgz_sha,
    ort_arm64_tgz_sha,
    hf_base,
    safetensors_sha,
    tokenizer_sha,
) = sys.argv[1:]

out_dir = pathlib.Path(out_dir_s)
assets_dir = out_dir / "assets"

def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

# 1. Write canonical SHA256SUMS.txt for all staged release assets.
sum_lines: list[str] = []
for p in sorted(assets_dir.iterdir()):
    if p.is_file() and not p.is_symlink():
        sum_lines.append(f"{sha256_file(p)}  {p.name}\n")
if not sum_lines:
    sys.exit(f"ERROR: no asset files found in {assets_dir}")
(out_dir / "SHA256SUMS.txt").write_text("".join(sum_lines), encoding="utf-8")

# 2. Build ready-to-apply Tier-1 toolchains.lock.json (0 REPLACE_WITH_* placeholders).
release_base = f"https://github.com/{repo_slug}/releases/download/{asset_tag}"
artifacts: dict[str, dict[str, object]] = {
    "model.safetensors": {
        "url": f"{hf_base}/model.safetensors",
        "sha256": safetensors_sha,
        "max_bytes": 536870912,
    },
    "sentencepiece.bpe.model": {
        "url": f"{hf_base}/sentencepiece.bpe.model",
        "sha256": tokenizer_sha,
        "max_bytes": 16777216,
    },
    "model_qint8.onnx": {
        "url": f"{release_base}/multilingual-e5-small-model_qint8.onnx",
        "sha256": qint8_sha,
        "max_bytes": 536870912,
    },
    "model_unfused_qint8.onnx": {
        "url": f"{release_base}/multilingual-e5-small-model_unfused_qint8.onnx",
        "sha256": unfused_sha,
        "max_bytes": 536870912,
    },
}

if ort_mode == "github_tgz":
    artifacts["libonnxruntime.so:linux-gnu-x86_64"] = {
        "url": f"https://github.com/microsoft/onnxruntime/releases/download/v{ort_version}/onnxruntime-linux-x64-{ort_version}.tgz",
        "archive_sha256": ort_x64_tgz_sha,
        "extract_member": f"onnxruntime-linux-x64-{ort_version}/lib/libonnxruntime.so.{ort_version}",
        "sha256": ort_x64_so_sha,
        "max_bytes": 134217728,
    }
    artifacts["libonnxruntime.so:linux-gnu-arm64"] = {
        "url": f"https://github.com/microsoft/onnxruntime/releases/download/v{ort_version}/onnxruntime-linux-aarch64-{ort_version}.tgz",
        "archive_sha256": ort_arm64_tgz_sha,
        "extract_member": f"onnxruntime-linux-aarch64-{ort_version}/lib/libonnxruntime.so.{ort_version}",
        "sha256": ort_arm64_so_sha,
        "max_bytes": 134217728,
    }
else:
    # NuGet / raw .so fallback: strictly OMIT archive_sha256 & extract_member (all-or-nothing rule).
    artifacts["libonnxruntime.so:linux-gnu-x86_64"] = {
        "url": f"{release_base}/multilingual-e5-small-libonnxruntime-{ort_version}-linux-gnu-x86_64.so",
        "sha256": ort_x64_so_sha,
        "max_bytes": 134217728,
    }
    artifacts["libonnxruntime.so:linux-gnu-arm64"] = {
        "url": f"{release_base}/multilingual-e5-small-libonnxruntime-{ort_version}-linux-gnu-arm64.so",
        "sha256": ort_arm64_so_sha,
        "max_bytes": 134217728,
    }

lock_doc = {
    "schema_version": "3.8.0",
    "models": {
        "multilingual-e5-small": {
            "version": "1.0.0",
            "artifacts": artifacts,
        }
    },
}
rendered = json.dumps(lock_doc, indent=2) + "\n"
if "REPLACE_WITH_" in rendered:
    sys.exit("ERROR: generated toolchains.lock.json still contains REPLACE_WITH_* placeholder")

hex64 = re.compile(r"^[0-9a-f]{64}$")
for name, pin in artifacts.items():
    if not hex64.match(str(pin["sha256"])):
        sys.exit(f"ERROR: invalid sha256 for {name}: {pin['sha256']!r}")
    has_arch = "archive_sha256" in pin
    has_mem = "extract_member" in pin
    if has_arch != has_mem:
        sys.exit(f"ERROR: incomplete archive_sha256/extract_member pair on {name}")
    if has_arch and not hex64.match(str(pin["archive_sha256"])):
        sys.exit(f"ERROR: invalid archive_sha256 for {name}: {pin['archive_sha256']!r}")
    if "cdn.pyke.io" in str(pin["url"]).lower():
        sys.exit(f"ERROR: forbidden cdn.pyke.io URL in {name}")

(out_dir / "toolchains.lock.json").write_text(rendered, encoding="utf-8")
print(f"Phase 5b: wrote {out_dir / 'SHA256SUMS.txt'} and {out_dir / 'toolchains.lock.json'} (0 placeholders)")
PY
}

generate_staged_patches_and_instructions() {
  log "=== Phase 5c: Staging Unified Diff Patches & HUMAN_RELEASE_INSTRUCTIONS.md ==="
  python3 - \
    "${REPO_ROOT}" \
    "${OUT_DIR}" \
    "${REPO_SLUG}" \
    "${ASSET_TAG}" \
    "${ORT_VERSION}" \
    "${ORT_LOCK_MODE}" <<'PY'
from __future__ import annotations

import difflib
import pathlib
import sys

repo_root = pathlib.Path(sys.argv[1])
out_dir = pathlib.Path(sys.argv[2])
repo_slug = sys.argv[3]
asset_tag = sys.argv[4]
ort_version = sys.argv[5]
ort_mode = sys.argv[6]

def replace_once(text: str, old: str, new: str, label: str) -> str:
    count = text.count(old)
    if count != 1:
        sys.exit(
            f"ERROR: dynamic patch generator anchor `{label}` matched {count} times (expected exactly 1)"
        )
    return text.replace(old, new, 1)

def make_git_patch(rel_path: str, before: str, after: str) -> str:
    diff_lines = list(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=f"a/{rel_path}",
            tofile=f"b/{rel_path}",
            n=3,
        )
    )
    if not diff_lines:
        sys.exit(f"ERROR: generated empty diff for {rel_path}")
    return f"diff --git a/{rel_path} b/{rel_path}\n" + "".join(diff_lines)

# ---------------------------------------------------------------------------
# 1. Staged Tier-2A patch: .github/workflows/rust-ci.yml
# ---------------------------------------------------------------------------
rust_ci_rel = ".github/workflows/rust-ci.yml"
rust_ci_orig = (repo_root / rust_ci_rel).read_text(encoding="utf-8")
rust_ci_new = rust_ci_orig

rust_ci_new = replace_once(
    rust_ci_new,
    '        description: "Run cached real-weight multilingual-e5-small neural parity gate on macOS (>= 0.992 cosine)"\n',
    '        description: "Run cached real-weight multilingual-e5-small neural parity gate on macOS, Linux GNU, and Linux musl (>= 0.992 cosine)"\n',
    "rust-ci.yml workflow_dispatch.inputs.run_neural_parity.description",
)

rust_ci_new = replace_once(
    rust_ci_new,
    r"""      - name: Build cortex binary (debug on PR, release on main/dispatch)
        id: build_bin
        shell: bash
        run: |
          set -euo pipefail
          if [ "${GITHUB_EVENT_NAME}" = "pull_request" ]; then
            cargo build --locked --package cortex-cli --bin cortex
            echo "cortex_bin=./target/debug/cortex" >> "${GITHUB_OUTPUT}"
          else
            cargo build --release --locked --package cortex-cli --bin cortex
            echo "cortex_bin=./target/release/cortex" >> "${GITHUB_OUTPUT}"
          fi
""",
    r"""      - name: Build cortex binary (debug on PR, release on main/dispatch/neural parity)
        id: build_bin
        shell: bash
        env:
          NEED_RELEASE: ${{ github.event_name != 'pull_request' || needs.changes.outputs.neural_parity == 'true' }}
        run: |
          set -euo pipefail
          if [ "${NEED_RELEASE}" = "true" ]; then
            cargo build --release --locked --package cortex-cli --bin cortex
            echo "cortex_bin=./target/release/cortex" >> "${GITHUB_OUTPUT}"
          else
            cargo build --locked --package cortex-cli --bin cortex
            echo "cortex_bin=./target/debug/cortex" >> "${GITHUB_OUTPUT}"
          fi
""",
    "rust-ci.yml rust-linux-gnu build_bin",
)

rust_ci_new = replace_once(
    rust_ci_new,
    r"""              sys.exit(rc or int(rep.get("exit_code") or 1))
          PY

  rust-linux-musl:
""",
    r"""              sys.exit(rc or int(rep.get("exit_code") or 1))
          PY

      - name: Cache verified multilingual-e5-small weights (opt-in neural parity)
        if: needs.changes.outputs.neural_parity == 'true'
        uses: actions/cache@caa296126883cff596d87d8935842f9db880ef25 # v5
        with:
          path: ${{ runner.temp }}/cortex-home/models/multilingual-e5-small
          key: cortex-e5-small-linux-gnu-x86_64-${{ hashFiles('toolchains.lock.json') }}

      - name: Install verified weights, verify DOC-05, run real --embedder neural eval & dump parity vectors
        if: needs.changes.outputs.neural_parity == 'true'
        shell: bash
        env:
          CORTEX_HOME: ${{ runner.temp }}/cortex-home
          CORTEX_BIN: ${{ steps.build_bin.outputs.cortex_bin }}
          CORTEX_DISABLE_LOCAL_METRICS: "1"
        run: |
          set -euo pipefail
          mkdir -p -m 0700 "${CORTEX_HOME}"
          chmod 0700 "${CORTEX_HOME}"
          MODEL_DIR="${CORTEX_HOME}/models/multilingual-e5-small"
          if [ -d "${MODEL_DIR}" ]; then
            chmod 0700 "${CORTEX_HOME}/models" "${MODEL_DIR}"
            find "${MODEL_DIR}" -maxdepth 1 -type f -exec chmod 0600 {} +
          fi
          if [ ! -f "${MODEL_DIR}/sha256.manifest" ]; then
            "${CORTEX_BIN}" toolchain install multilingual-e5-small
          fi
          "${CORTEX_BIN}" doctor --cortex-home "${CORTEX_HOME}" --json > "${TMPDIR}/doctor-neural-linux-gnu.json"
          "${CORTEX_BIN}" eval --embedder neural --json > "${TMPDIR}/eval-neural-linux-gnu.json"
          python3 - "${TMPDIR}/doctor-neural-linux-gnu.json" "${TMPDIR}/eval-neural-linux-gnu.json" <<'PY'
          import json, sys
          doc = json.loads(open(sys.argv[1], encoding="utf-8").read())
          ev = json.loads(open(sys.argv[2], encoding="utf-8").read())
          assert doc.get("exit_code") == 0, f"doctor failed: {doc}"
          doc05 = next((c for c in doc.get("checks", []) if c.get("id") == "DOC-05"), {})
          assert "verified_models=1" in doc05.get("detail", ""), f"DOC-05 missing verified_models=1: {doc05}"
          assert ev.get("embedder_kind") == "neural_ort", f"expected neural_ort, got {ev.get('embedder_kind')!r}"
          assert ev.get("all_gates_passed") is True, f"neural_semantic eval failed: {ev.get('failures')}"
          assert ev.get("gate_profile") == "neural_semantic", f"expected neural_semantic, got {ev.get('gate_profile')!r}"
          print(f"OK neural eval verified: model_id={ev.get('model_id')} embedder_kind={ev.get('embedder_kind')}")
          PY
          CORTEX_PARITY_OUT="${TMPDIR}/vectors-neural-linux-gnu-ort.json" \
            cargo test --release --locked -p cortex-cli --test neural_parity_dump -- --ignored --nocapture

      - name: Upload real neural eval artifact (Linux GNU ORT)
        if: needs.changes.outputs.neural_parity == 'true'
        uses: actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f # v6
        with:
          name: eval-neural-linux-gnu-ort
          path: ${{ runner.temp }}/cortex-tmp/eval-neural-linux-gnu.json
          retention-days: 7

      - name: Upload real neural parity vectors (Linux GNU ORT)
        if: needs.changes.outputs.neural_parity == 'true'
        uses: actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f # v6
        with:
          name: vectors-neural-linux-gnu-ort
          path: ${{ runner.temp }}/cortex-tmp/vectors-neural-linux-gnu-ort.json
          retention-days: 7

  rust-linux-musl:
""",
    "rust-ci.yml rust-linux-gnu neural_parity steps",
)

rust_ci_new = replace_once(
    rust_ci_new,
    r"""  rust-linux-musl:
    name: "Rust 1.100.0 (ubuntu-24.04, musl + tract)"
    needs: [changes]
    if: needs.changes.outputs.rust == 'true'
    runs-on: ubuntu-24.04
    timeout-minutes: 30
    permissions:
      contents: read

    steps:
      - name: Checkout repository
        uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5
        with:
          fetch-depth: 1""",
    r"""  rust-linux-musl:
    name: "Rust 1.100.0 (ubuntu-24.04, musl + tract)"
    needs: [changes]
    if: needs.changes.outputs.rust == 'true'
    runs-on: ubuntu-24.04
    timeout-minutes: 30
    permissions:
      contents: read

    steps:
      - name: Checkout repository (non-shallow for DOC-01)
        uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5
        with:
          fetch-depth: 0""",
    "rust-ci.yml rust-linux-musl checkout fetch-depth=0 for DOC-01",
)

rust_ci_new = replace_once(
    rust_ci_new,
    r"""          print(f"OK offline_smoke eval verified: model_id={ev.get('model_id')} embedder_kind={ev.get('embedder_kind')}")
          PY

  rust-macos:
""",
    r"""          print(f"OK offline_smoke eval verified: model_id={ev.get('model_id')} embedder_kind={ev.get('embedder_kind')}")
          PY

      - name: Cache verified multilingual-e5-small weights (opt-in neural parity)
        if: needs.changes.outputs.neural_parity == 'true'
        uses: actions/cache@caa296126883cff596d87d8935842f9db880ef25 # v5
        with:
          path: ${{ runner.temp }}/cortex-home/models/multilingual-e5-small
          key: cortex-e5-small-linux-musl-x86_64-${{ hashFiles('toolchains.lock.json') }}

      - name: Build release musl binary, install verified weights, verify DOC-05 & run real --embedder neural parity
        if: needs.changes.outputs.neural_parity == 'true'
        shell: bash
        env:
          CORTEX_HOME: ${{ runner.temp }}/cortex-home
          CORTEX_DISABLE_LOCAL_METRICS: "1"
        run: |
          set -euo pipefail
          cargo build --release --locked --target x86_64-unknown-linux-musl --package cortex-cli --bin cortex
          CORTEX_BIN="./target/x86_64-unknown-linux-musl/release/cortex"
          mkdir -p -m 0700 "${CORTEX_HOME}"
          chmod 0700 "${CORTEX_HOME}"
          MODEL_DIR="${CORTEX_HOME}/models/multilingual-e5-small"
          if [ -d "${MODEL_DIR}" ]; then
            chmod 0700 "${CORTEX_HOME}/models" "${MODEL_DIR}"
            find "${MODEL_DIR}" -maxdepth 1 -type f -exec chmod 0600 {} +
          fi
          if [ ! -f "${MODEL_DIR}/sha256.manifest" ]; then
            "${CORTEX_BIN}" toolchain install multilingual-e5-small
          fi
          "${CORTEX_BIN}" doctor --cortex-home "${CORTEX_HOME}" --json > "${TMPDIR}/doctor-neural-linux-musl.json"
          "${CORTEX_BIN}" eval --embedder neural --json > "${TMPDIR}/eval-neural-linux-musl.json"
          python3 - "${TMPDIR}/doctor-neural-linux-musl.json" "${TMPDIR}/eval-neural-linux-musl.json" <<'PY'
          import json, sys
          doc = json.loads(open(sys.argv[1], encoding="utf-8").read())
          ev = json.loads(open(sys.argv[2], encoding="utf-8").read())
          assert doc.get("exit_code") == 0, f"doctor failed: {doc}"
          doc05 = next((c for c in doc.get("checks", []) if c.get("id") == "DOC-05"), {})
          assert "verified_models=1" in doc05.get("detail", ""), f"DOC-05 missing verified_models=1: {doc05}"
          assert ev.get("embedder_kind") == "neural_tract", f"expected neural_tract, got {ev.get('embedder_kind')!r}"
          assert ev.get("all_gates_passed") is True, f"neural_semantic eval failed: {ev.get('failures')}"
          assert ev.get("gate_profile") == "neural_semantic", f"expected neural_semantic, got {ev.get('gate_profile')!r}"
          print(f"OK neural eval verified: model_id={ev.get('model_id')} embedder_kind={ev.get('embedder_kind')}")
          PY
          CORTEX_PARITY_OUT="${TMPDIR}/vectors-neural-linux-musl-tract.json" \
            cargo test --release --locked --target x86_64-unknown-linux-musl -p cortex-cli --test neural_parity_dump -- --ignored --nocapture

      - name: Upload real neural eval artifact (Linux musl tract)
        if: needs.changes.outputs.neural_parity == 'true'
        uses: actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f # v6
        with:
          name: eval-neural-linux-musl-tract
          path: ${{ runner.temp }}/cortex-tmp/eval-neural-linux-musl.json
          retention-days: 7

      - name: Upload real neural parity vectors (Linux musl tract)
        if: needs.changes.outputs.neural_parity == 'true'
        uses: actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f # v6
        with:
          name: vectors-neural-linux-musl-tract
          path: ${{ runner.temp }}/cortex-tmp/vectors-neural-linux-musl-tract.json
          retention-days: 7

  rust-macos:
""",
    "rust-ci.yml rust-linux-musl neural_parity steps",
)

rust_ci_new = replace_once(
    rust_ci_new,
    r"""          print(f"OK neural eval verified: model_id={ev.get('model_id')} embedder_kind={kind} gate_profile={ev.get('gate_profile')}")
          PY

      - name: Upload real neural eval artifact
        if: needs.changes.outputs.neural_parity == 'true'
        uses: actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f # v6
        with:
          name: eval-neural-macos-arm64-candle
          path: ${{ runner.temp }}/cortex-tmp/eval-neural-macos.json
          retention-days: 7""",
    r"""          print(f"OK neural eval verified: model_id={ev.get('model_id')} embedder_kind={kind} gate_profile={ev.get('gate_profile')}")
          PY
          CORTEX_DISABLE_LOCAL_METRICS=1 CORTEX_PARITY_OUT="${TMPDIR}/vectors-neural-macos-candle.json" \
            cargo test --release --locked -p cortex-cli --test neural_parity_dump -- --ignored --nocapture

      - name: Upload real neural eval artifact
        if: needs.changes.outputs.neural_parity == 'true'
        uses: actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f # v6
        with:
          name: eval-neural-macos-arm64-candle
          path: ${{ runner.temp }}/cortex-tmp/eval-neural-macos.json
          retention-days: 7

      - name: Upload real neural parity vectors (macOS Candle)
        if: needs.changes.outputs.neural_parity == 'true'
        uses: actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f # v6
        with:
          name: vectors-neural-macos-candle
          path: ${{ runner.temp }}/cortex-tmp/vectors-neural-macos-candle.json
          retention-days: 7

  neural-cross-target-parity:
    name: "Triple-Target Neural Cosine Parity (>= 0.992)"
    needs: [changes, rust-linux-gnu, rust-linux-musl, rust-macos]
    if: needs.changes.outputs.rust == 'true' && needs.changes.outputs.neural_parity == 'true'
    runs-on: ubuntu-slim
    timeout-minutes: 5
    permissions:
      contents: read

    steps:
      - name: Download macOS Candle parity vectors
        uses: actions/download-artifact@37930b1c2abaa49bbe596cd826c3c89aef350131 # v7
        with:
          name: vectors-neural-macos-candle
          path: vectors

      - name: Download Linux GNU ORT parity vectors
        uses: actions/download-artifact@37930b1c2abaa49bbe596cd826c3c89aef350131 # v7
        with:
          name: vectors-neural-linux-gnu-ort
          path: vectors

      - name: Download Linux musl tract parity vectors
        uses: actions/download-artifact@37930b1c2abaa49bbe596cd826c3c89aef350131 # v7
        with:
          name: vectors-neural-linux-musl-tract
          path: vectors

      - name: Verify pairwise cosine similarity >= 0.992 across Candle, ORT, and tract
        shell: bash
        run: |
          set -euo pipefail
          python3 - <<'PY'
          import itertools, json, math, pathlib, sys

          threshold = 0.992
          targets = [
              ("candle", json.loads(pathlib.Path("vectors/vectors-neural-macos-candle.json").read_text(encoding="utf-8"))),
              ("ort", json.loads(pathlib.Path("vectors/vectors-neural-linux-gnu-ort.json").read_text(encoding="utf-8"))),
              ("tract", json.loads(pathlib.Path("vectors/vectors-neural-linux-musl-tract.json").read_text(encoding="utf-8"))),
          ]

          def cos_f64(a, b):
              assert len(a) == 384 and len(b) == 384, f"unexpected dim {len(a)}/{len(b)}"
              dot = sum(float(x) * float(y) for x, y in zip(a, b))
              na = math.sqrt(sum(float(x) * float(x) for x in a))
              nb = math.sqrt(sum(float(y) * float(y) for y in b))
              return dot / (na * nb)

          report = {"threshold": threshold, "pairs": {}, "passed": True}
          for (la, da), (lb, db) in itertools.combinations(targets, 2):
              pa, pb = da["probes"], db["probes"]
              assert len(pa) == len(pb) and len(pa) > 0, f"probe count mismatch {la}/{lb}"
              scores = []
              for ia, ib in zip(pa, pb):
                  assert ia["id"] == ib["id"] and ia["text_sha256"] == ib["text_sha256"], (
                      f"probe mismatch {la}/{lb}: {ia['id']} vs {ib['id']}"
                  )
                  scores.append((ia["id"], cos_f64(ia["vector"], ib["vector"])))
              worst_id, min_cos = min(scores, key=lambda x: x[1])
              mean_cos = sum(s for _, s in scores) / len(scores)
              passed = min_cos >= threshold
              report["passed"] = report["passed"] and passed
              report["pairs"][f"{la}_vs_{lb}"] = {
                  "probe_count": len(scores),
                  "min_cosine": round(min_cos, 6),
                  "mean_cosine": round(mean_cos, 6),
                  "worst_probe_id": worst_id,
                  "passed": passed,
              }
              print(f"{la}_vs_{lb}: min={min_cos:.6f} (worst={worst_id}) mean={mean_cos:.6f} passed={passed}")

          pathlib.Path("parity-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
          if not report["passed"]:
              sys.exit("ERROR: cross-target neural cosine parity failed (< 0.992)")
          PY

      - name: Upload triple-target neural parity report
        uses: actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f # v6
        with:
          name: neural-cross-target-parity-report
          path: parity-report.json
          retention-days: 7""",
    "rust-ci.yml rust-macos parity vectors + neural-cross-target-parity job",
)

rust_ci_patch = make_git_patch(rust_ci_rel, rust_ci_orig, rust_ci_new)
(out_dir / "rust-ci-linux-neural-parity.patch").write_text(rust_ci_patch, encoding="utf-8")

# ---------------------------------------------------------------------------
# 2. Staged post-DF-314-18 unit test ratchet patch: scip_checks.rs
# ---------------------------------------------------------------------------
scip_rel = "crates/cortex-cli/src/doctor/scip_checks.rs"
scip_orig = (repo_root / scip_rel).read_text(encoding="utf-8")
scip_new = scip_orig

old_test_1 = r"""    #[test]
    fn doc05_embedded_lockfile_placeholder_detector_flags_unpinned_linux_targets() {
        let lock = parse_model_lockfile_str(EMBEDDED_TOOLCHAINS_LOCK_JSON, "embedded")
            .expect("parse embedded lockfile");
        assert!(
            find_active_target_lockfile_placeholders(&lock, "darwin-arm64").is_empty(),
            "darwin-arm64 pins should be verified 64-hex digests"
        );
        let linux_hits = find_active_target_lockfile_placeholders(&lock, "linux-gnu-x86_64");
        assert!(
            !linux_hits.is_empty(),
            "linux-gnu-x86_64 currently has REPLACE_WITH_* placeholders prior to DF-314-18"
        );
    }
"""

new_test_1 = r"""    const SYNTHETIC_UNPINNED_LINUX_LOCK_JSON: &str = r#"{
  "schema_version": "3.8.0",
  "models": {
    "multilingual-e5-small": {
      "version": "1.0.0",
      "artifacts": {
        "model.safetensors": {
          "url": "https://huggingface.co/intfloat/multilingual-e5-small/resolve/614241f622f53c4eeff9890bdc4f31cfecc418b3/model.safetensors",
          "sha256": "1a55775f53449dac10a2bcbc312469fac40b96d53198c407081a831f81c98477",
          "max_bytes": 536870912
        },
        "sentencepiece.bpe.model": {
          "url": "https://huggingface.co/intfloat/multilingual-e5-small/resolve/614241f622f53c4eeff9890bdc4f31cfecc418b3/sentencepiece.bpe.model",
          "sha256": "cfc8146abe2a0488e9e2a0c56de7952f7c11ab059eca145a0a727afce0db2865",
          "max_bytes": 16777216
        },
        "model_qint8.onnx": {
          "url": "https://github.com/cortex-os/cortex-os/releases/download/REPLACE_WITH_IMMUTABLE_ASSET_TAG/multilingual-e5-small-model_qint8.onnx",
          "sha256": "REPLACE_WITH_SHA256_E5_SMALL_ORT_PORTABLE_QINT8_ONNX",
          "max_bytes": 536870912
        },
        "model_unfused_qint8.onnx": {
          "url": "https://github.com/cortex-os/cortex-os/releases/download/REPLACE_WITH_IMMUTABLE_ASSET_TAG/multilingual-e5-small-model_unfused_qint8.onnx",
          "sha256": "REPLACE_WITH_SHA256_E5_SMALL_TRACT_UNFUSED_QINT8_ONNX",
          "max_bytes": 536870912
        },
        "libonnxruntime.so:linux-gnu-x86_64": {
          "url": "https://github.com/microsoft/onnxruntime/releases/download/v1.31.0/onnxruntime-linux-x64-1.31.0.tgz",
          "archive_sha256": "REPLACE_WITH_SHA256_ORT_1_31_0_LINUX_X64_TGZ",
          "extract_member": "onnxruntime-linux-x64-1.31.0/lib/libonnxruntime.so.1.31.0",
          "sha256": "REPLACE_WITH_SHA256_ORT_1_31_0_LINUX_X64_SO",
          "max_bytes": 134217728
        },
        "libonnxruntime.so:linux-gnu-arm64": {
          "url": "https://github.com/microsoft/onnxruntime/releases/download/v1.31.0/onnxruntime-linux-aarch64-1.31.0.tgz",
          "archive_sha256": "REPLACE_WITH_SHA256_ORT_1_31_0_LINUX_AARCH64_TGZ",
          "extract_member": "onnxruntime-linux-aarch64-1.31.0/lib/libonnxruntime.so.1.31.0",
          "sha256": "REPLACE_WITH_SHA256_ORT_1_31_0_LINUX_AARCH64_SO",
          "max_bytes": 134217728
        }
      }
    }
  }
}"#;

    #[test]
    fn doc05_embedded_lockfile_has_zero_placeholders_and_detector_flags_synthetic_unpinned() {
        let embedded = parse_model_lockfile_str(EMBEDDED_TOOLCHAINS_LOCK_JSON, "embedded")
            .expect("parse embedded lockfile");
        for target in [
            "darwin-arm64",
            "darwin-x86_64",
            "linux-gnu-x86_64",
            "linux-gnu-arm64",
            "linux-musl-x86_64",
            "linux-musl-arm64",
        ] {
            let hits = find_active_target_lockfile_placeholders(&embedded, target);
            assert!(
                hits.is_empty(),
                "embedded toolchains.lock.json must have 0 placeholders for `{target}` post-DF-314-18: {hits:?}"
            );
        }

        let synthetic =
            parse_model_lockfile_str(SYNTHETIC_UNPINNED_LINUX_LOCK_JSON, "synthetic-unpinned")
                .expect("parse synthetic lockfile");
        assert!(
            find_active_target_lockfile_placeholders(&synthetic, "darwin-arm64").is_empty(),
            "darwin-arm64 pins in synthetic lockfile should remain pinned"
        );
        for linux_target in [
            "linux-gnu-x86_64",
            "linux-gnu-arm64",
            "linux-musl-x86_64",
            "linux-musl-arm64",
        ] {
            let linux_hits = find_active_target_lockfile_placeholders(&synthetic, linux_target);
            assert!(
                !linux_hits.is_empty(),
                "placeholder detector must flag synthetic REPLACE_WITH_* entries for `{linux_target}`"
            );
        }
    }
"""

old_test_2 = r"""    #[test]
    fn df31418_doc05_active_target_placeholder_matrix_and_zero_writes() {
        let root = fresh_temp_dir("cx-df31418");
        let ws = root.join("ws");
        fs::create_dir_all(&ws).expect("mkdir ws");
        let lock_path = ws.join("toolchains.lock.json");
        fs::write(&lock_path, EMBEDDED_TOOLCHAINS_LOCK_JSON).expect("write workspace lockfile");
        let before_entries: Vec<_> = fs::read_dir(&ws)
            .expect("read_dir before")
            .map(|e| e.expect("entry").file_name())
            .collect();

        for linux_target in ["linux-gnu-x86_64", "linux-gnu-arm64", "linux-musl-x86_64"] {
            let mut outcome = Doc05AdvisoryOutcome::default();
            inspect_lockfile_placeholders_for_target(&ws, linux_target, &mut outcome);
            assert!(
                outcome.failure.is_none(),
                "{linux_target} placeholder warning must stay non-fatal: {:?}",
                outcome.failure
            );
            assert!(
                outcome.warn,
                "{linux_target} workspace placeholders must trigger non-fatal DOC-05 warn"
            );
            let detail = outcome.detail_parts.join("; ");
            assert!(
                detail.contains(&format!(
                    "workspace_toolchains_lock_target({linux_target})=placeholders_unpinned("
                )),
                "{linux_target}: {detail}"
            );
            assert!(
                detail.contains(&format!(
                    "toolchains_lock_target({linux_target})=placeholders_unpinned("
                )),
                "{linux_target}: {detail}"
            );
            let rem = outcome
                .remediation
                .as_deref()
                .expect("placeholder remediation present");
            assert!(
                rem.contains("REPLACE_WITH_*") && rem.contains("--embedder auto"),
                "{linux_target}: {rem}"
            );
        }

        // Pinned-clean macOS (`aarch64-apple-darwin` -> `darwin-arm64`) stays ok with zero warning.
        let mut darwin_outcome = Doc05AdvisoryOutcome::default();
        inspect_lockfile_placeholders_for_target(&ws, "darwin-arm64", &mut darwin_outcome);
        assert!(darwin_outcome.failure.is_none());
        assert!(!darwin_outcome.warn);
        let darwin_detail = darwin_outcome.detail_parts.join("; ");
        assert!(
            darwin_detail.contains("workspace_toolchains_lock_target(darwin-arm64)=pinned"),
            "{darwin_detail}"
        );
        assert!(
            darwin_detail.contains("toolchains_lock_target(darwin-arm64)=pinned"),
            "{darwin_detail}"
        );

        let after_entries: Vec<_> = fs::read_dir(&ws)
            .expect("read_dir after")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(before_entries, after_entries, "DOC-05 must create 0 files");
        assert_eq!(
            fs::read_to_string(&lock_path).expect("read lockfile after"),
            EMBEDDED_TOOLCHAINS_LOCK_JSON
        );

        let _ = fs::remove_dir_all(&root);
    }
"""

new_test_2 = r"""    #[test]
    fn df31418_doc05_active_target_placeholder_matrix_and_zero_writes() {
        let root = fresh_temp_dir("cx-df31418");
        let ws = root.join("ws");
        fs::create_dir_all(&ws).expect("mkdir ws");
        let lock_path = ws.join("toolchains.lock.json");

        // 1. Synthetic unpinned workspace lockfile triggers non-fatal DOC-05 warn for Linux targets
        //    while embedded lockfile reports pinned across all targets post-DF-314-18.
        fs::write(&lock_path, SYNTHETIC_UNPINNED_LINUX_LOCK_JSON)
            .expect("write synthetic unpinned workspace lockfile");
        let before_entries: Vec<_> = fs::read_dir(&ws)
            .expect("read_dir before")
            .map(|e| e.expect("entry").file_name())
            .collect();

        for linux_target in [
            "linux-gnu-x86_64",
            "linux-gnu-arm64",
            "linux-musl-x86_64",
            "linux-musl-arm64",
        ] {
            let mut outcome = Doc05AdvisoryOutcome::default();
            inspect_lockfile_placeholders_for_target(&ws, linux_target, &mut outcome);
            assert!(
                outcome.failure.is_none(),
                "{linux_target} placeholder warning must stay non-fatal: {:?}",
                outcome.failure
            );
            assert!(
                outcome.warn,
                "{linux_target} workspace placeholders must trigger non-fatal DOC-05 warn"
            );
            let detail = outcome.detail_parts.join("; ");
            assert!(
                detail.contains(&format!(
                    "workspace_toolchains_lock_target({linux_target})=placeholders_unpinned("
                )),
                "{linux_target}: {detail}"
            );
            assert!(
                detail.contains(&format!("toolchains_lock_target({linux_target})=pinned")),
                "{linux_target}: {detail}"
            );
            let rem = outcome
                .remediation
                .as_deref()
                .expect("placeholder remediation present");
            assert!(
                rem.contains("REPLACE_WITH_*") && rem.contains("--embedder auto"),
                "{linux_target}: {rem}"
            );
        }

        // 2. Pinned EMBEDDED_TOOLCHAINS_LOCK_JSON reports zero warnings across all 6 target triples.
        fs::write(&lock_path, EMBEDDED_TOOLCHAINS_LOCK_JSON)
            .expect("write pinned workspace lockfile");
        for target in [
            "darwin-arm64",
            "darwin-x86_64",
            "linux-gnu-x86_64",
            "linux-gnu-arm64",
            "linux-musl-x86_64",
            "linux-musl-arm64",
        ] {
            let mut pinned_outcome = Doc05AdvisoryOutcome::default();
            inspect_lockfile_placeholders_for_target(&ws, target, &mut pinned_outcome);
            assert!(
                pinned_outcome.failure.is_none(),
                "{target}: {:?}",
                pinned_outcome.failure
            );
            assert!(
                !pinned_outcome.warn,
                "{target}: unexpected warn {:?}",
                pinned_outcome.detail_parts
            );
            let pinned_detail = pinned_outcome.detail_parts.join("; ");
            assert!(
                pinned_detail.contains(&format!(
                    "workspace_toolchains_lock_target({target})=pinned"
                )),
                "{target}: {pinned_detail}"
            );
            assert!(
                pinned_detail.contains(&format!("toolchains_lock_target({target})=pinned")),
                "{target}: {pinned_detail}"
            );
        }

        let after_entries: Vec<_> = fs::read_dir(&ws)
            .expect("read_dir after")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(before_entries, after_entries, "DOC-05 must create 0 files");
        assert_eq!(
            fs::read_to_string(&lock_path).expect("read lockfile after"),
            EMBEDDED_TOOLCHAINS_LOCK_JSON
        );

        let _ = fs::remove_dir_all(&root);
    }
"""

scip_new = replace_once(scip_new, old_test_1, new_test_1, "scip_checks.rs test 1")
scip_new = replace_once(scip_new, old_test_2, new_test_2, "scip_checks.rs test 2")
scip_patch = make_git_patch(scip_rel, scip_orig, scip_new)
(out_dir / "scip-checks-post-df314-18.patch").write_text(scip_patch, encoding="utf-8")

# ---------------------------------------------------------------------------
# 3. HUMAN_RELEASE_INSTRUCTIONS.md
# ---------------------------------------------------------------------------
ort_note = (
    f"Official Microsoft GitHub Release `.tgz` archives (`v{ort_version}`) with pinned "
    "`archive_sha256` + `extract_member` + `.so` `sha256`."
    if ort_mode == "github_tgz"
    else f"Official Microsoft-signed NuGet `.nupkg` (`{ort_version}`) raw `.so` fallback "
    "(staged in `assets/` and uploaded under this immutable release tag; `archive_sha256` & "
    "`extract_member` omitted per `ADR-0007` all-or-nothing rule)."
)

instructions = f"""# Human `/dev/tty` Release & Pinning Instructions (`DF-314-18` + `DF-314-32`)

Generated by `scripts/build-linux-onnx-assets.sh` for:
- **Repository:** `{repo_slug}`
- **Immutable Asset Tag:** `{asset_tag}`
- **ONNX Runtime (`api-31`):** `{ort_version}` ({ort_note})
- **Staged Bundle:** `{out_dir}`

> **IMPORTANT ORDERING:** Upload the verified release assets to immutable tag `{asset_tag}` on `{repo_slug}` **BEFORE** pushing or merging `toolchains.lock.json` and `.github/workflows/rust-ci.yml`, so CI `cortex toolchain install multilingual-e5-small` resolves live pinned URLs immediately.

## Step 1 — Audit Staged Artifacts, Checksums, and Parity Report

```bash
cat "{out_dir}/SHA256SUMS.txt"
cat "{out_dir}/parity-report.json"
cat "{out_dir}/toolchains.lock.json"
! grep -q "REPLACE_WITH_" "{out_dir}/toolchains.lock.json"
```

## Step 2 — Publish Immutable GitHub Release Assets (`{asset_tag}`)

```bash
git tag -a "{asset_tag}" -m "Immutable multilingual-e5-small Linux ONNX/ORT assets ({asset_tag})"
git push origin "{asset_tag}"

gh release create "{asset_tag}" \\
  --repo "{repo_slug}" \\
  --verify-tag \\
  --title "multilingual-e5-small Linux ONNX/ORT assets ({asset_tag})" \\
  --notes "Immutable SHA-256-verified Linux GNU (ORT {ort_version}, GLIBC <= 2.28) and Linux musl (tract-onnx 0.21.10 unfused INT8) assets for intfloat/multilingual-e5-small (HF commit 614241f622f53c4eeff9890bdc4f31cfecc418b3). Triple-target cosine parity >= 0.992 verified." \\
  "{out_dir}/assets/"* \\
  "{out_dir}/SHA256SUMS.txt"
```

## Step 3 — Apply Tier-1 Lockfile, Post-Pin Test Ratchet, and Opt-In CI Patch (Single Human Commit)

`toolchains.lock.json` is **Tier-1** and `.github/workflows/rust-ci.yml` is **Tier-2A**; apply all three changes together on a human `/dev/tty` branch so `cargo test --workspace --locked` stays green:

```bash
cp "{out_dir}/toolchains.lock.json" toolchains.lock.json
git apply --check "{out_dir}/scip-checks-post-df314-18.patch"
git apply "{out_dir}/scip-checks-post-df314-18.patch"
git apply --check "{out_dir}/rust-ci-linux-neural-parity.patch"
git apply "{out_dir}/rust-ci-linux-neural-parity.patch"
```

## Step 4 — Local Pre-PR Verification

```bash
python3 scripts/docs-ssot-check.py
cargo test --workspace --locked
mise run ci-fast
```

## Step 5 — Open PR with Policy & Opt-In Parity Labels

1. Push your branch and open a PR against `main`.
2. Add label **`cortex:policy-approved`** (required for Tier-1 `toolchains.lock.json` update).
3. Add label **`ci:neural-parity`** (or trigger `Rust CI` via `workflow_dispatch` with `run_neural_parity=true`) to verify real-weight macOS Candle, Linux GNU ORT, Linux musl tract-onnx, and `neural-cross-target-parity` (`>= 0.992` cosine) end-to-end in GitHub Actions while keeping default PR CI 100% offline.
"""

(out_dir / "HUMAN_RELEASE_INSTRUCTIONS.md").write_text(instructions, encoding="utf-8")
print(
    f"Phase 5c: staged {out_dir / 'rust-ci-linux-neural-parity.patch'}, "
    f"{out_dir / 'scip-checks-post-df314-18.patch'}, and "
    f"{out_dir / 'HUMAN_RELEASE_INSTRUCTIONS.md'}"
)
PY
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
  parse_args "$@"
  require_cmd python3

  if [ "${STAGE_PATCHES_ONLY}" -eq 1 ]; then
    log "Running in --stage-patches-only offline mode (zero Docker/network) -> ${OUT_DIR}"
    generate_staged_patches_and_instructions
    log "DONE (--stage-patches-only): outputs staged in ${OUT_DIR}"
    return 0
  fi

  require_docker
  mkdir -p "${OUT_DIR}"
  # Clear stale verification artifacts from prior runs into the same --out-dir so Phase 5
  # never re-ingests mismatched vectors or eval files.
  rm -f "${OUT_DIR}"/vectors-*.json "${OUT_DIR}"/eval-*.json "${OUT_DIR}/parity-report.json"
  CACHE_ROOT="${REPO_ROOT}/target/.cache/linux-onnx-assets"
  HF_CACHE_DIR="${CACHE_ROOT}/hf-${HF_COMMIT}"
  ORT_CACHE_DIR="${CACHE_ROOT}/ort-${ORT_VERSION}"
  mkdir -p "${REPO_ROOT}/target/tmp"
  WORK_TMP="$(mktemp -d "${REPO_ROOT}/target/tmp/g2-onnx-work.XXXXXX")"
  chmod 0700 "${WORK_TMP}"

  run_phase1_hf_fetch
  run_phase2_onnx_export
  run_phase3_ort_acquire_and_audit
  run_phase4_rust_verify
  run_phase5_cosine_gate
  generate_lockfile_and_checksums
  generate_staged_patches_and_instructions

  log "=== ALL PHASES COMPLETE ==="
  log "Staged bundle ready at: ${OUT_DIR}"
  log "Next step: review ${OUT_DIR}/HUMAN_RELEASE_INSTRUCTIONS.md"
}

main "$@"
