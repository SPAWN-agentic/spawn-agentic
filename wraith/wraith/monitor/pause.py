"""Pause the monitor while the local AI generates (CPU contention on 4 cores).

The AI request code writes <data dir>/monitor.pause with a deadline and
removes it in a finally block. The monitor loop skips checks while a fresh
pause file exists. A pause can never outlive MAX_PAUSE_SECONDS, and a file
whose deadline has passed is ignored, so a crash cannot silence the monitor.
The model cannot reach this: only WRAITH code around a request does.
"""

from __future__ import annotations

import json
import os
import secrets
import time
from contextlib import contextmanager
from pathlib import Path

PAUSE_FILENAME = "monitor.pause"
MAX_PAUSE_SECONDS = 3600


def pause_path(home: Path) -> Path:
    return home / PAUSE_FILENAME


def _read(home: Path) -> dict | None:
    try:
        data = json.loads(pause_path(home).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def paused(home: Path, *, now=None) -> bool:
    data = _read(home)
    if data is None:
        return False
    try:
        until = float(data.get("until", 0))
    except (TypeError, ValueError):
        return False
    current = time.time() if now is None else now
    return current < until <= current + MAX_PAUSE_SECONDS


def pause(home: Path, seconds: float, *, reason: str = "ai") -> str:
    seconds = max(1.0, min(float(seconds), MAX_PAUSE_SECONDS))
    token = secrets.token_hex(6)
    path = pause_path(home)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"until": time.time() + seconds, "token": token, "pid": os.getpid(), "reason": reason}
    path.write_text(json.dumps(payload), encoding="utf-8")
    return token


def resume(home: Path, token: str) -> bool:
    """Remove the pause file if it is still ours. Returns True if removed."""
    data = _read(home)
    if data is None or data.get("token") != token:
        return False
    try:
        pause_path(home).unlink()
    except OSError:
        return False
    return True


@contextmanager
def monitor_paused(home: Path, seconds: float, *, enabled: bool = True, reason: str = "ai"):
    """Pause for the body. Always resumes, even when the body raises."""
    if not enabled:
        yield None
        return
    try:
        token = pause(home, seconds, reason=reason)
    except OSError:
        token = None
    try:
        yield token
    finally:
        if token is not None:
            resume(home, token)
