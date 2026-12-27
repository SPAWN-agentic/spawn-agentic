"""System prompt ("doctrine"). A shipped default plus an editable copy.

On first use the default is copied to ``<data dir>/ai/doctrine.txt``. The owner
may edit that copy; WRAITH reads it on every request. A missing or empty copy
falls back to the shipped default.
"""

from __future__ import annotations

from pathlib import Path

MAX_DOCTRINE_CHARS = 6000


_FILES = {"full": "doctrine.txt", "lite": "doctrine-lite.txt"}
_SHIPPED = {"full": "doctrine.txt", "lite": "doctrine_lite.txt"}


def default_doctrine(profile: str = "full") -> str:
    return (Path(__file__).with_name(_SHIPPED[profile])).read_text(encoding="utf-8")


def doctrine_path(home: Path, profile: str = "full") -> Path:
    return home / "ai" / _FILES[profile]


def ensure_doctrine(home: Path, profile: str = "full") -> Path:
    path = doctrine_path(home, profile)
    if not path.is_file():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(default_doctrine(profile), encoding="utf-8")
    return path


def load_doctrine(home: Path, profile: str = "full") -> str:
    """profile "lite" (~173-token system prompt with tool help) or "full"."""
    path = ensure_doctrine(home, profile)
    try:
        text = path.read_text(encoding="utf-8").strip()
    except OSError:
        text = ""
    if not text:
        text = default_doctrine(profile).strip()
    return text[:MAX_DOCTRINE_CHARS]
