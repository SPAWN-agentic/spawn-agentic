#!/usr/bin/env bash
# Download the Qwen2.5 GGUF models SPAWN apps need, verify SHA-256, and place
# each file where that app's loader looks. No telemetry and no other network calls.
#
# Usage: ./tools/get-models.sh [--app atlas|wraith|all] [--with-1.5b]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

APP="all"
WITH_15B=0

RELEASE_BASE="https://github.com/SPAWN-agentic/spawn-agentic/releases/download/models-v1"
HF_CODER="https://huggingface.co/Qwen/Qwen2.5-Coder-0.5B-Instruct-GGUF/resolve/main/qwen2.5-coder-0.5b-instruct-q4_0.gguf"
HF_05B="https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/resolve/main/qwen2.5-0.5b-instruct-q4_k_m.gguf"
HF_15B="https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/resolve/main/qwen2.5-1.5b-instruct-q4_k_m.gguf"

FILE_CODER="qwen2.5-coder-0.5b-instruct-q4_0.gguf"
FILE_05B="qwen2.5-0.5b-instruct-q4_k_m.gguf"
FILE_15B="qwen2.5-1.5b-instruct-q4_k_m.gguf"

SHA_CODER="9739055e046d62a937e5b7879012209ef40ebea8a1569a96028de491f3f091d5"
SHA_05B="74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db"
SHA_15B="6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e"

usage() {
  cat <<'EOF'
Usage: ./tools/get-models.sh [--app atlas|wraith|all] [--with-1.5b]

With no arguments, install the baseline model for every app.
  --app atlas|wraith|all   Install models for one app, or all apps (default).
  --with-1.5b              Also install the optional Qwen2.5-1.5B-Instruct Q4_K_M upgrade.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --app)
      APP="${2:-}"
      shift 2
      ;;
    --app=*)
      APP="${1#--app=}"
      shift
      ;;
    --with-1.5b)
      WITH_15B=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "get-models: unknown option $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

case "$APP" in
  atlas|wraith|all) ;;
  *)
    echo "get-models: --app must be atlas, wraith, or all" >&2
    exit 2
    ;;
esac

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo "get-models: sha256sum or shasum is required" >&2
    exit 1
  fi
}

file_ok() {
  local path="$1" expected="$2"
  [ -f "$path" ] && [ "$(sha256_of "$path")" = "$expected" ]
}

download_url() {
  local url="$1" dest="$2"
  curl -L --fail --retry 3 --retry-delay 2 --silent --show-error -o "$dest" "$url"
}

# Download from the GitHub Release, then Hugging Face. Verify the pinned hash.
fetch_verified() {
  local filename="$1" expected="$2" hf_url="$3" dest="$4"
  local part="${dest}.part"
  local release_url="${RELEASE_BASE}/${filename}"
  local actual=""

  rm -f "$part"
  echo "downloading $filename"
  if download_url "$release_url" "$part"; then
    echo "source: GitHub Release models-v1"
  else
    echo "GitHub Release download failed; trying Hugging Face"
    rm -f "$part"
    if ! download_url "$hf_url" "$part"; then
      rm -f "$part"
      echo "get-models: could not download $filename from the Release or Hugging Face" >&2
      exit 1
    fi
    echo "source: Hugging Face"
  fi

  actual="$(sha256_of "$part")"
  if [ "$actual" != "$expected" ]; then
    rm -f "$part"
    echo "get-models: SHA-256 mismatch for $filename (expected $expected, got $actual). The file was deleted." >&2
    exit 1
  fi
  mv "$part" "$dest"
}

place_file() {
  local src="$1" dest_dir="$2" filename="$3"
  mkdir -p "$dest_dir"
  cp "$src" "$dest_dir/$filename"
}

# AtlasLayout resolves models under the inner atlas/atlas root.
ATLAS_DIR="$REPO_ROOT/atlas/atlas/brain/models"

# WRAITH Python: --home is CLI-only; the script honors WRAITH_HOME, then ~/.wraith.
if [ -n "${WRAITH_HOME:-}" ]; then
  WRAITH_PY_HOME="$WRAITH_HOME"
else
  WRAITH_PY_HOME="$HOME/.wraith"
fi
WRAITH_PY_DIR="$WRAITH_PY_HOME/ai/models"

# WRAITH Rust default_models_dir: HOME/.wraith/ai/models on Linux and macOS.
WRAITH_RS_DIR="$HOME/.wraith/ai/models"

NEED_ATLAS=0
NEED_WRAITH=0
case "$APP" in
  atlas) NEED_ATLAS=1 ;;
  wraith) NEED_WRAITH=1 ;;
  all) NEED_ATLAS=1; NEED_WRAITH=1 ;;
esac

if ! command -v curl >/dev/null 2>&1; then
  echo "get-models: curl is required to download models" >&2
  exit 1
fi

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/spawn-get-models.XXXXXX")"
cleanup() { rm -rf "$WORKDIR"; }
trap cleanup EXIT

SUMMARY=""
append_summary() {
  SUMMARY="${SUMMARY}$1"$'\n'
}

install_one() {
  local filename="$1" expected="$2" hf_url="$3"
  shift 3
  local dest_dirs=("$@")
  local cached="$WORKDIR/$filename"
  local need_fetch=0
  local dir dest status

  for dir in "${dest_dirs[@]}"; do
    dest="$dir/$filename"
    if file_ok "$dest" "$expected"; then
      append_summary "skipped  $dest (already present and verified)"
    else
      if [ -f "$dest" ]; then
        echo "replacing $dest (SHA-256 did not match)"
        rm -f "$dest"
      fi
      need_fetch=1
    fi
  done

  if [ "$need_fetch" = 0 ]; then
    return 0
  fi

  if ! file_ok "$cached" "$expected"; then
    fetch_verified "$filename" "$expected" "$hf_url" "$cached"
  fi

  for dir in "${dest_dirs[@]}"; do
    dest="$dir/$filename"
    if file_ok "$dest" "$expected"; then
      continue
    fi
    place_file "$cached" "$dir" "$filename"
    if ! file_ok "$dest" "$expected"; then
      rm -f "$dest"
      echo "get-models: SHA-256 mismatch after placing $dest. The file was deleted." >&2
      exit 1
    fi
    append_summary "installed $dest"
  done
}

echo "SPAWN model setup"
echo "app: $APP"
if [ "$WITH_15B" = 1 ]; then
  echo "upgrade: Qwen2.5-1.5B-Instruct Q4_K_M"
else
  echo "upgrade: none (pass --with-1.5b to add the 1.5B model)"
fi

if [ "$NEED_ATLAS" = 1 ]; then
  echo "ATLAS models dir: $ATLAS_DIR"
  mkdir -p "$ATLAS_DIR"
  install_one "$FILE_CODER" "$SHA_CODER" "$HF_CODER" "$ATLAS_DIR"
  if [ "$WITH_15B" = 1 ]; then
    install_one "$FILE_15B" "$SHA_15B" "$HF_15B" "$ATLAS_DIR"
  fi
fi

if [ "$NEED_WRAITH" = 1 ]; then
  echo "WRAITH Python models dir: $WRAITH_PY_DIR"
  echo "WRAITH Rust models dir: $WRAITH_RS_DIR"
  mkdir -p "$WRAITH_PY_DIR" "$WRAITH_RS_DIR"
  if [ "$WRAITH_PY_DIR" = "$WRAITH_RS_DIR" ]; then
    install_one "$FILE_05B" "$SHA_05B" "$HF_05B" "$WRAITH_PY_DIR"
    if [ "$WITH_15B" = 1 ]; then
      install_one "$FILE_15B" "$SHA_15B" "$HF_15B" "$WRAITH_PY_DIR"
    fi
  else
    install_one "$FILE_05B" "$SHA_05B" "$HF_05B" "$WRAITH_PY_DIR" "$WRAITH_RS_DIR"
    if [ "$WITH_15B" = 1 ]; then
      install_one "$FILE_15B" "$SHA_15B" "$HF_15B" "$WRAITH_PY_DIR" "$WRAITH_RS_DIR"
    fi
  fi
fi

echo
echo "Summary"
printf '%s' "$SUMMARY"
echo "SHA-256 values were checked against the pinned hashes for Models v1."
echo "Qwen2.5 models are from the Qwen team and licensed under Apache 2.0."
