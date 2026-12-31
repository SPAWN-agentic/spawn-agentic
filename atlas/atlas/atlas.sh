#!/usr/bin/env bash
set -euo pipefail
ATLAS_ROOT="$(cd "$(dirname "$0")" && pwd)"
export PYTHONPATH="$ATLAS_ROOT/shell${PYTHONPATH:+:$PYTHONPATH}"
export PYTHONDONTWRITEBYTECODE=1

if [ -x "$ATLAS_ROOT/shell/python/linux/bin/python3" ]; then
    exec "$ATLAS_ROOT/shell/python/linux/bin/python3" -m atlas_core --root "$ATLAS_ROOT" "$@"
elif command -v python3 >/dev/null 2>&1; then
    exec python3 -m atlas_core --root "$ATLAS_ROOT" "$@"
else
    echo "[ATLAS] Python 3.10+ not found. Install Python 3 or place a portable runtime in shell/python/linux/bin/python3." >&2
    exit 1
fi
