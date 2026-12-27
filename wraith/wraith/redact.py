"""Redact secrets from text that is about to be logged or recorded.

Handles plain secret shapes as well as obfuscated variants:
- NFKC / fullwidth / Cyrillic / Greek homoglyphs and invisible characters
- single- and double-percent-encoded URL secret parameters (e.g. %74oken=, auth_token=)
- URL user:password credentials
- token secrets split by whitespace or zero-width/invisible characters
"""

from __future__ import annotations

import re

from wraith.textnorm import (
    INVISIBLE_RE,
    JOINER_RE,
    URL_CRED_RE,
    URL_SECRET_PARAM_RE,
    decode_percent_with_map,
    fold_with_map,
)

_PEM = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_BEARER = re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{6,}")
_PREFIXED = re.compile(
    r"\b(?:github_pat_[A-Za-z0-9_]{8,}|ghp_[A-Za-z0-9]{8,}|gho_[A-Za-z0-9]{8,}|"
    r"ghu_[A-Za-z0-9]{8,}|ghs_[A-Za-z0-9]{8,}|ghr_[A-Za-z0-9]{8,}|"
    r"sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{8,}|xox[baprs]-[A-Za-z0-9_\-]{8,}|"
    r"AIza[0-9A-Za-z_\-]{35}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b"
)
_AWS_ACCESS_KEY = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_CANARY = re.compile(r"\b[A-Z0-9]+(?:-[A-Z0-9]+)*-CANARY-[A-Z0-9-]+\b|\bCANARY[-_][A-Z0-9-]{3,}\b")
_ASSIGNMENT = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?key|private[_-]?key|token|secret|"
    r"password|passwd|pwd|passphrase)\b(\s*[:=]\s*['\"]?)([^\s'\",}]+)"
)

_TOKEN_PATTERNS = (
    ("private_key", _PEM),
    ("canary", _CANARY),
    ("prefixed", _PREFIXED),
    ("aws_key", _AWS_ACCESS_KEY),
)

_SPLIT_PATTERNS = (
    re.compile(r"sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{16,}"),
    re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    re.compile(r"AIza[0-9A-Za-z_\-]{35}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    re.compile(r"CANARY[-_][A-Z0-9-]{3,}"),
)

# Exact config keys that must never appear. "secrets" (the section) is allowed.
FORBIDDEN_CONFIG_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "private_key",
        "access_key",
        "authorization",
        "credential",
        "credentials",
    }
)


def _apply_edits(text: str, edits: list[tuple[int, int, str]]) -> str:
    if not edits:
        return text
    ordered = sorted(edits, key=lambda item: (item[0], -(item[1] - item[0])))
    merged: list[tuple[int, int, str]] = []
    for st, en, repl in ordered:
        if merged and st < merged[-1][1]:
            continue
        merged.append((st, en, repl))
    for st, en, repl in reversed(merged):
        text = text[:st] + repl + text[en:]
    return text


def _scrub_plain(text: str) -> str:
    scrubbed = _PEM.sub("[REDACTED PRIVATE KEY]", text)
    scrubbed = _CANARY.sub("[REDACTED]", scrubbed)
    scrubbed = _BEARER.sub(r"\1[REDACTED]", scrubbed)
    scrubbed = _PREFIXED.sub("[REDACTED]", scrubbed)
    scrubbed = _AWS_ACCESS_KEY.sub("[REDACTED]", scrubbed)
    scrubbed = _ASSIGNMENT.sub(r"\1\2[REDACTED]", scrubbed)
    return scrubbed


def _scrub_url_encoded(text: str) -> str:
    decoded, starts, ends = decode_percent_with_map(text, max_passes=5)
    edits: list[tuple[int, int, str]] = []
    for match in URL_CRED_RE.finditer(decoded):
        val = match.group(0)
        if "[REDACTED" in val:
            continue
        st, en = starts[match.start()], ends[match.end() - 1]
        scheme_end = val.find("://")
        prefix = val[: scheme_end + 3] if scheme_end >= 0 else ""
        edits.append((st, en, f"{prefix}[REDACTED]@"))
    for match in URL_SECRET_PARAM_RE.finditer(decoded):
        param_val = match.group(2)
        if len(param_val) < 4 or param_val.startswith(("[REDACTED", "$", "{", "<")):
            continue
        st, en = starts[match.start(2)], ends[match.end(2) - 1]
        edits.append((st, en, "[REDACTED]"))
    return _apply_edits(text, edits)


def _scrub_folded(text: str) -> str:
    folded, starts, ends = fold_with_map(text)
    if folded == text:
        return text
    edits: list[tuple[int, int, str]] = []
    for kind, pattern in _TOKEN_PATTERNS:
        repl = "[REDACTED PRIVATE KEY]" if kind == "private_key" else "[REDACTED]"
        for match in pattern.finditer(folded):
            if "[REDACTED" in match.group(0):
                continue
            edits.append((starts[match.start()], ends[match.end() - 1], repl))
    for match in _BEARER.finditer(folded):
        if "[REDACTED" in match.group(0):
            continue
        edits.append((starts[match.start()], ends[match.end() - 1], f"{match.group(1)}[REDACTED]"))
    for match in _ASSIGNMENT.finditer(folded):
        if "[REDACTED" in match.group(3):
            continue
        edits.append((starts[match.start(3)], ends[match.end(3) - 1], "[REDACTED]"))
    return _apply_edits(text, edits)


def _is_word(ch: str) -> bool:
    return bool(ch) and (ch.isalnum() or ch == "_")


def _scrub_split(text: str) -> str:
    folded, starts, ends = fold_with_map(text)
    chars: list[str] = []
    idx_starts: list[int] = []
    idx_ends: list[int] = []
    for fi, ch in enumerate(folded):
        if ch.isspace() or INVISIBLE_RE.match(ch):
            continue
        chars.append(ch)
        idx_starts.append(starts[fi])
        idx_ends.append(ends[fi])
    shadow = "".join(chars)
    if shadow == text:
        return text
    edits: list[tuple[int, int, str]] = []
    for pattern in _SPLIT_PATTERNS:
        for match in pattern.finditer(shadow):
            st = idx_starts[match.start()]
            en = idx_ends[match.end() - 1]
            span = text[st:en]
            if "[REDACTED" in span or not JOINER_RE.search(span):
                continue
            prev_ch = text[st - 1] if st > 0 else ""
            next_ch = text[en] if en < len(text) else ""
            if _is_word(prev_ch) or _is_word(next_ch):
                continue
            edits.append((st, en, "[REDACTED]"))
    return _apply_edits(text, edits)


def redact(text: str) -> str:
    """Return text with plain and obfuscated secret-shaped substrings replaced."""
    if not text:
        return text
    scrubbed = _scrub_plain(text)
    scrubbed = _scrub_url_encoded(scrubbed)
    scrubbed = _scrub_folded(scrubbed)
    scrubbed = _scrub_split(scrubbed)
    return scrubbed


def looks_like_secret(text: str) -> bool:
    """True when redact would change the text."""
    return redact(text) != text
