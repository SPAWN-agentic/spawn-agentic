#!/usr/bin/env bash
# WRAITH quickstart (Linux/macOS): Python check, RAM-based model choice, official GGUF
# download with SHA-256 verification, wraith.pth wiring, and CAT Harness defaults.
#
# Usage: bash scripts/quickstart.sh [--model auto|0.5b|1.5b] [--dry-run] [--skip-download] [--data-dir DIR]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

MODEL="auto"
DRY_RUN=0
SKIP_DOWNLOAD=0
DATA_DIR="${WRAITH_HOME:-$HOME/.wraith}"

while [ $# -gt 0 ]; do
  case "$1" in
    --model) MODEL="${2:-}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --skip-download) SKIP_DOWNLOAD=1; shift ;;
    --data-dir) DATA_DIR="${2:-}"; shift 2 ;;
    -h|--help) sed -n '2,4p' "$0"; exit 0 ;;
    *) echo "quickstart: unknown option $1" >&2; exit 2 ;;
  esac
done

MODEL_05_URL="https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/resolve/main/qwen2.5-0.5b-instruct-q4_k_m.gguf"
MODEL_05_SHA="74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db"
MODEL_15_URL="https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/resolve/main/qwen2.5-1.5b-instruct-q4_k_m.gguf"
MODEL_15_SHA="6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e"

PY=""
for candidate in python3 python; do
  if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
    PY="$candidate"
    break
  fi
done
if [ -z "$PY" ]; then
  echo "quickstart: Python 3.11+ was not found. Install it from https://www.python.org/downloads/" >&2
  exit 1
fi
echo "python: $($PY --version 2>&1)"

ram_gb() {
  if [ -r /proc/meminfo ]; then
    awk '/^MemTotal:/ { printf "%d", ($2 / 1048576) + 0.5 }' /proc/meminfo
  elif command -v sysctl >/dev/null 2>&1; then
    sysctl -n hw.memsize | awk '{ printf "%d", ($1 / 1073741824) + 0.5 }'
  else
    echo 0
  fi
}
RAM_GB="$(ram_gb)"
echo "ram: ${RAM_GB} GB"

case "$MODEL" in
  auto)
    if [ "$RAM_GB" -ge 16 ]; then MODEL="1.5b"; else MODEL="0.5b"; fi ;;
  0.5b|1.5b) ;;
  *) echo "quickstart: --model must be auto, 0.5b, or 1.5b" >&2; exit 2 ;;
esac

if [ "$MODEL" = "1.5b" ]; then
  URL="$MODEL_15_URL"; SHA="$MODEL_15_SHA"; FILE="qwen2.5-1.5b-instruct-q4_k_m.gguf"; PROFILE="qwen15b"
else
  URL="$MODEL_05_URL"; SHA="$MODEL_05_SHA"; FILE="qwen2.5-0.5b-instruct-q4_k_m.gguf"; PROFILE="general"
fi
MODEL_DIR="$DATA_DIR/ai/models"
TARGET="$MODEL_DIR/$FILE"
echo "model: Qwen2.5-${MODEL/b/B}-Instruct Q4_K_M -> profile $PROFILE"
echo "target: $TARGET"

if [ "$DRY_RUN" = 1 ]; then
  echo "dry run: would download $URL (unless present), verify sha256 $SHA,"
  echo "dry run: wire wraith.pth for $REPO_ROOT, and write CAT Harness defaults in $DATA_DIR/config.json"
  exit 0
fi

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  else shasum -a 256 "$1" | awk '{print $1}'; fi
}

mkdir -p "$MODEL_DIR"
if [ "$SKIP_DOWNLOAD" = 1 ]; then
  echo "download skipped"
elif [ -f "$TARGET" ] && [ "$(sha256_of "$TARGET")" = "$SHA" ]; then
  echo "model already present and verified"
else
  command -v curl >/dev/null 2>&1 || { echo "quickstart: curl is required to download the model" >&2; exit 1; }
  curl -L --fail --retry 3 -o "$TARGET.part" "$URL"
  PART_SHA="$(sha256_of "$TARGET.part")"
  if [ "$PART_SHA" != "$SHA" ]; then
    rm -f "$TARGET.part"
    echo "quickstart: SHA-256 mismatch for the download of $FILE (expected $SHA, got $PART_SHA). Nothing was moved into place." >&2
    exit 1
  fi
  mv "$TARGET.part" "$TARGET"
fi
if [ -f "$TARGET" ]; then
  ACTUAL="$(sha256_of "$TARGET")"
  if [ "$ACTUAL" != "$SHA" ]; then
    echo "quickstart: SHA-256 mismatch for $FILE (expected $SHA, got $ACTUAL). The model was not configured." >&2
    exit 1
  fi
  echo "sha256 verified: $SHA"
  MODEL_OK=1
else
  echo "model file not present; profile hash left unset"
  MODEL_OK=0
fi

SITE="$($PY -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')"
if [ -d "$SITE" ] && [ -w "$SITE" ]; then
  printf '%s\n' "$REPO_ROOT" > "$SITE/wraith.pth"
  echo "wired: $SITE/wraith.pth"
else
  USER_SITE="$($PY -c 'import site; print(site.getusersitepackages())')"
  mkdir -p "$USER_SITE"
  printf '%s\n' "$REPO_ROOT" > "$USER_SITE/wraith.pth"
  echo "wired: $USER_SITE/wraith.pth"
fi

export WRAITH_HOME="$DATA_DIR"
( cd "$REPO_ROOT" && "$PY" -m wraith init >/dev/null )

WRAITH_QS_PROFILE="$PROFILE" WRAITH_QS_FILE="models/$FILE" WRAITH_QS_SHA="$SHA" WRAITH_QS_OK="$MODEL_OK" \
"$PY" - <<'PYEOF'
import json, os
from pathlib import Path

home = Path(os.environ["WRAITH_HOME"])
path = home / "config.json"
data = json.loads(path.read_text(encoding="utf-8"))
ai = data.setdefault("ai", {})
ai["idle_seconds"] = 90
ai["router"] = True
ai["doctrine"] = "lite"
profile = os.environ["WRAITH_QS_PROFILE"]
models = ai.setdefault("models", {
    "general": {"path": "general.gguf", "sha256": ""},
    "qwen15b": {"path": "qwen2.5-1.5b-instruct-q4_k_m.gguf", "sha256": ""},
})
entry = models.setdefault(profile, {})
entry["path"] = os.environ["WRAITH_QS_FILE"]
if os.environ["WRAITH_QS_OK"] == "1":
    entry["sha256"] = os.environ["WRAITH_QS_SHA"]
ai["active_model"] = profile
path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
print("config: CAT Harness defaults written (idle_seconds 90, router true, doctrine lite, active_model " + profile + ")")
PYEOF

echo "launch: cd \"$REPO_ROOT\" && $PY -m wraith console"
echo "   or: cd \"$REPO_ROOT\" && $PY -m wraith app"
