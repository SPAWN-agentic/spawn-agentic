"""Model file verification. A model loads only when its SHA-256 matches config.

V3.1.1: the full SHA-256 is computed on every load. Size and modification time
can be restored after a file is swapped, so they are never trusted in place of
the hash. ``<data dir>/ai/verified.json`` keeps a record of the last verified
hash per path for status displays only; it never skips hashing.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from wraith.errors import WraithError

_CHUNK = 1024 * 1024


def sha256_file(path: Path, *, progress=None) -> str:
    digest = hashlib.sha256()
    done = 0
    with open(path, "rb") as handle:
        while True:
            block = handle.read(_CHUNK)
            if not block:
                break
            digest.update(block)
            done += len(block)
            if progress is not None:
                progress(done)
    return digest.hexdigest()


def cache_path(ai_home: Path) -> Path:
    return ai_home / "verified.json"


def _load_cache(ai_home: Path) -> dict:
    try:
        data = json.loads(cache_path(ai_home).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _save_cache(ai_home: Path, data: dict) -> None:
    ai_home.mkdir(parents=True, exist_ok=True)
    target = cache_path(ai_home)
    temporary = target.with_suffix(".tmp")
    temporary.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(temporary, target)


def verify_model(path: Path, expected: str, ai_home: Path, *, hasher=sha256_file) -> dict:
    """Return {"sha256", "cached"} or raise WraithError. Hashes the whole file on every call;
    "cached" is always False and kept for callers that read it."""
    expected = (expected or "").strip().lower()
    if not expected:
        raise WraithError(
            "no SHA-256 is set for this model, so it will not be loaded. "
            "Compute it with: certutil -hashfile <model.gguf> SHA256, then run "
            "wraith ai model set <profile> --path <file> --sha256 <hash>"
        )
    try:
        stat = path.stat()
    except OSError as exc:
        raise WraithError(f"model file not found: {path}") from exc
    if not path.is_file():
        raise WraithError(f"model path is not a file: {path}")
    key = str(path.resolve())
    cache = _load_cache(ai_home)
    actual = hasher(path)
    if actual != expected:
        cache.pop(key, None)
        _save_cache(ai_home, cache)
        raise WraithError(
            f"model hash mismatch for {path.name}: expected {expected[:16]}..., "
            f"got {actual[:16]}... The model was NOT loaded."
        )
    cache[key] = {"size": stat.st_size, "mtime_ns": stat.st_mtime_ns, "sha256": actual}
    _save_cache(ai_home, cache)
    return {"sha256": actual, "cached": False}
