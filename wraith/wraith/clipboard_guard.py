"""Opt-in, auto-expiring secret clipboard guard. OFF by default.

When enabled, the guard watches the clipboard for secret-shaped text using
the homoglyph-aware normalizer and the secret redactor. When a secret is
seen, it records only ``[REDACTED]``, the pattern family, a SHA-256
fingerprint, and a timestamp. After ``ttl`` seconds it clears the clipboard
only if the clipboard still holds the same content (same SHA-256). If the
user copied something else meanwhile, the clipboard is left untouched.

Clipboard access goes through ``ClipboardBackend`` so tests run headless.
No child processes and no shell are used.
"""

from __future__ import annotations

import hashlib
import os
import re
import time
from datetime import datetime, timezone
from typing import Callable, Protocol

from wraith.errors import WraithError
from wraith.redact import looks_like_secret
from wraith.textnorm import decode_percent, fold_confusables

DEFAULT_TTL = 30
MIN_TTL = 1
MAX_TTL = 3600
DEFAULT_POLL_SECONDS = 1.0
MAX_CLIPBOARD_CHARS = 1024 * 1024

_FAMILIES = (
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:github_pat_|gh[oprsu]_)[A-Za-z0-9_]{8,}")),
    ("api_key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{8,}")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9_\-]{8,}")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{6,}")),
    ("credential_assignment", re.compile(
        r"(?i)\b(?:api[_-]?key|access[_-]?key|private[_-]?key|token|secret|password|passwd|pwd|passphrase)\b\s*[:=]\s*\S+"
    )),
    ("url_credentials", re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@")),
)


class ClipboardBackend(Protocol):
    def read(self) -> str: ...

    def write(self, text: str) -> None: ...


class InMemoryClipboardBackend:
    """Headless backend for tests and dry runs."""

    def __init__(self, initial: str = "") -> None:
        self._text = initial

    def read(self) -> str:
        return self._text

    def write(self, text: str) -> None:
        self._text = text


class TkClipboardBackend:
    """Clipboard access through a Tk root (cross-platform, no child process)."""

    def __init__(self, root) -> None:
        self.root = root

    def read(self) -> str:
        try:
            return str(self.root.clipboard_get())
        except Exception:
            return ""

    def write(self, text: str) -> None:
        self.root.clipboard_clear()
        if text:
            self.root.clipboard_append(text)
        self.root.update_idletasks()


class WindowsClipboardBackend:
    """Windows clipboard through user32/kernel32 ctypes. No shell, no child process."""

    CF_UNICODETEXT = 13
    GMEM_MOVEABLE = 0x0002

    def __init__(self) -> None:
        if os.name != "nt":
            raise WraithError("Windows clipboard backend is only available on Windows")
        import ctypes

        self._ctypes = ctypes
        self._user32 = ctypes.windll.user32
        self._kernel32 = ctypes.windll.kernel32

    def read(self) -> str:
        ctypes = self._ctypes
        user32, kernel32 = self._user32, self._kernel32
        if not user32.OpenClipboard(None):
            return ""
        try:
            handle = user32.GetClipboardData(self.CF_UNICODETEXT)
            if not handle:
                return ""
            kernel32.GlobalLock.restype = ctypes.c_void_p
            pointer = kernel32.GlobalLock(handle)
            if not pointer:
                return ""
            try:
                return ctypes.c_wchar_p(pointer).value or ""
            finally:
                kernel32.GlobalUnlock(handle)
        finally:
            user32.CloseClipboard()

    def write(self, text: str) -> None:
        ctypes = self._ctypes
        user32, kernel32 = self._user32, self._kernel32
        data = (text or "") + "\x00"
        size = len(data) * ctypes.sizeof(ctypes.c_wchar)
        if not user32.OpenClipboard(None):
            raise WraithError("clipboard is busy")
        try:
            user32.EmptyClipboard()
            kernel32.GlobalAlloc.restype = ctypes.c_void_p
            handle = kernel32.GlobalAlloc(self.GMEM_MOVEABLE, size)
            if not handle:
                raise WraithError("clipboard allocation failed")
            kernel32.GlobalLock.restype = ctypes.c_void_p
            pointer = kernel32.GlobalLock(handle)
            ctypes.memmove(pointer, ctypes.create_unicode_buffer(data), size)
            kernel32.GlobalUnlock(handle)
            user32.SetClipboardData(self.CF_UNICODETEXT, ctypes.c_void_p(handle))
        finally:
            user32.CloseClipboard()


def default_backend() -> ClipboardBackend:
    if os.name == "nt":
        return WindowsClipboardBackend()
    try:
        import tkinter

        root = tkinter.Tk()
        root.withdraw()
        return TkClipboardBackend(root)
    except Exception as exc:
        raise WraithError(f"no clipboard backend available ({type(exc).__name__})") from exc


def fingerprint(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8", errors="surrogatepass")).hexdigest()


def secret_family(text: str) -> str:
    """Return a pattern family label, or '' when the text is not secret-shaped."""
    if not text or len(text) > MAX_CLIPBOARD_CHARS:
        return ""
    if not looks_like_secret(text):
        folded_probe = fold_confusables(decode_percent(text))
        if folded_probe == text or not looks_like_secret(folded_probe):
            return ""
    for candidate in (text, fold_confusables(text), fold_confusables(decode_percent(text))):
        compact = re.sub(r"\s+", "", candidate)
        for label, pattern in _FAMILIES:
            if pattern.search(candidate) or pattern.search(compact):
                return label
    return "secret_shaped"


def check_ttl(ttl: object) -> int:
    if isinstance(ttl, bool) or not isinstance(ttl, int) or not MIN_TTL <= ttl <= MAX_TTL:
        raise WraithError(f"ttl must be an integer {MIN_TTL}..{MAX_TTL} seconds")
    return ttl


def _now_iso(clock: Callable[[], float]) -> str:
    return datetime.fromtimestamp(clock(), timezone.utc).replace(microsecond=0).isoformat()


class ClipboardGuard:
    """State machine: poll() observes, expire() clears after the TTL if unchanged."""

    def __init__(
        self,
        backend: ClipboardBackend,
        *,
        ttl: int = DEFAULT_TTL,
        enabled: bool = False,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.backend = backend
        self.ttl = check_ttl(ttl)
        self.enabled = bool(enabled)
        self.clock = clock
        self.pending: dict | None = None
        self._handled: str = ""
        self.events: list[dict] = []

    def enable(self) -> None:
        self.enabled = True

    def disable(self) -> None:
        self.enabled = False
        self.pending = None

    def _record(self, event: str, entry: dict) -> dict:
        row = {
            "event": event,
            "value": "[REDACTED]",
            "family": entry.get("family", ""),
            "fingerprint": entry.get("fingerprint", ""),
            "at": _now_iso(self.clock),
        }
        self.events.append(row)
        del self.events[:-50]
        return dict(row)

    def poll(self) -> dict | None:
        """Look at the clipboard once. Returns a redacted event or None."""
        if not self.enabled:
            return None
        if self.pending is not None:
            return self.expire()
        try:
            text = self.backend.read() or ""
        except Exception:
            return None
        family = secret_family(text)
        if not family:
            self._handled = ""
            return None
        digest = fingerprint(text)
        if digest == self._handled:
            return None
        self.pending = {
            "family": family,
            "fingerprint": digest,
            "seen_at": self.clock(),
        }
        return self._record("secret_detected", self.pending)

    def expire(self) -> dict | None:
        """After the TTL, clear the clipboard only if it still matches the captured hash."""
        if self.pending is None:
            return None
        entry = self.pending
        if self.clock() - entry["seen_at"] < self.ttl:
            return None
        self.pending = None
        try:
            current = self.backend.read() or ""
        except Exception:
            return self._record("clipboard_unreadable", entry)
        if fingerprint(current) != entry["fingerprint"]:
            return self._record("clipboard_changed_left_untouched", entry)
        try:
            self.backend.write("")
        except Exception:
            return self._record("clear_failed", entry)
        self._handled = ""
        return self._record("cleared", entry)

    def status(self) -> dict:
        return {
            "enabled": self.enabled,
            "ttl": self.ttl,
            "pending": self.pending is not None,
            "family": self.pending["family"] if self.pending else "",
            "value": "[REDACTED]" if self.pending else "",
        }


def run_guard(
    backend: ClipboardBackend,
    *,
    ttl: int = DEFAULT_TTL,
    once: bool = False,
    duration: float | None = None,
    poll_seconds: float = DEFAULT_POLL_SECONDS,
    emit: Callable[[dict], None] | None = None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.time,
) -> list[dict]:
    """Run the guard in the foreground. Bounded by ``once`` or ``duration``."""
    guard = ClipboardGuard(backend, ttl=ttl, enabled=True, clock=clock)
    started = clock()
    log: list[dict] = []
    handled_once = False
    try:
        while True:
            event = guard.poll()
            if event is not None:
                log.append(event)
                if emit is not None:
                    emit(event)
                if event["event"] != "secret_detected":
                    handled_once = True
            if once and handled_once:
                break
            if duration is not None and clock() - started >= duration:
                break
            sleep(poll_seconds)
    except KeyboardInterrupt:
        pass
    return log
