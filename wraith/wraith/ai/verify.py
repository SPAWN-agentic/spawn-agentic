"""Model file verification. A model loads only when its SHA-256 matches config.

Hashing a multi-gigabyte file on slow eMMC takes minutes, so a verified hash
is cached in ``<data dir>/ai/verified.json`` keyed by absolute path, size and
modification time. Any change to size or mtime forces a fresh hash.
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
    """Return {"sha256", "cached"} or raise WraithError. Never loads on doubt."""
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
    entry = cache.get(key)
    if (
        isinstance(entry, dict)
        and entry.get("size") == stat.st_size
        and entry.get("mtime_ns") == stat.st_mtime_ns
        and entry.get("sha256") == expected
    ):
        return {"sha256": expected, "cached": True}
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
