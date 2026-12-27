"""Text normalization helpers for deterministic security checks (stdlib only).

Provides:
- fold_confusables: NFKC normalize, drop invisible/zero-width characters, and
  map common Cyrillic/Greek look-alike letters to Latin.
- fold_with_map: same folding while returning character index maps back to the
  original text so redaction replaces exact spans.
- decode_percent: iterative URL percent-decoding (up to max_passes) to catch
  single- and double-encoded parameters such as %74oken= or %2574oken=.
"""

from __future__ import annotations

import re
import unicodedata
from urllib.parse import unquote

INVISIBLE = (
    "\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b\u180c\u180d"
    "\u180e\u180f\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c"
    "\u202d\u202e\u2060\u2061\u2062\u2063\u2064\u2066\u2067\u2068"
    "\u2069\u206a\u206b\u206c\u206d\u206e\u206f\ufe00\ufe01\ufe02"
    "\ufe03\ufe0e\ufe0f\ufeff\ufff9\ufffa\ufffb"
)
INVISIBLE_RE = re.compile("[" + INVISIBLE + "]")
JOINER_RE = re.compile(r"[\s" + INVISIBLE + "]+")

# Cyrillic / Greek letters that render like Latin letters (lower and upper case).
CONFUSABLES: dict[str, str] = {
    # Cyrillic lowercase
    "\u0430": "a", "\u0432": "b", "\u0435": "e", "\u043a": "k", "\u043c": "m",
    "\u043d": "h", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0442": "t",
    "\u0443": "y", "\u0445": "x", "\u0455": "s", "\u0456": "i", "\u0458": "j",
    "\u04bb": "h", "\u04cf": "l", "\u0501": "d", "\u051b": "q", "\u051d": "w",
    "\u0261": "g", "\u03f3": "j",
    # Cyrillic uppercase
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M",
    "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T",
    "\u0425": "X", "\u0405": "S", "\u0406": "I", "\u0408": "J", "\u04ba": "H",
    "\u04c0": "I",
    # Greek lowercase
    "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k", "\u03bd": "v",
    "\u03bf": "o", "\u03c1": "p", "\u03c4": "t", "\u03c5": "u", "\u03c7": "x",
    "\u03f2": "c",
    # Greek uppercase
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H",
    "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O",
    "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
}
_CONFUSABLE_TABLE = str.maketrans(CONFUSABLES)

URL_CRED_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://[^/\s:@]+:[^/\s@]+@")
URL_SECRET_PARAM_RE = re.compile(
    r"(?i)(?:^|[?&#;/,\s])"
    r"(auth[_-]?token|access[_-]?token|refresh[_-]?token|id[_-]?token|"
    r"api[_-]?key|apikey|secret|client[_-]?secret|password|passwd|pwd|"
    r"token|key|sig|signature|bearer|session[_-]?id|sessionid|"
    r"auth|authorization|x-api-key)=([^&#;\s]+)"
)
_PERCENT_TOKEN_RE = re.compile(r"[^\s?&#;=:/]+%[^\s?&#;=:/]*|%[^\s?&#;=:/]+")


def fold_confusables(text: str) -> str:
    """NFKC normalize, strip invisibles, and fold Cyrillic/Greek look-alikes."""
    normalized = unicodedata.normalize("NFKC", text or "")
    stripped = INVISIBLE_RE.sub("", normalized)
    return stripped.translate(_CONFUSABLE_TABLE)


def strip_joiners(text: str) -> str:
    """Shadow copy with whitespace and invisible characters removed (NFKC first)."""
    return JOINER_RE.sub("", INVISIBLE_RE.sub("", unicodedata.normalize("NFKC", text or "")))


def fold_with_map(text: str) -> tuple[str, list[int], list[int]]:
    """Return (folded, orig_starts, orig_ends) mapping each folded char to source indices."""
    out: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    for i, ch in enumerate(text or ""):
        if INVISIBLE_RE.match(ch):
            continue
        folded = unicodedata.normalize("NFKC", ch).translate(_CONFUSABLE_TABLE)
        folded = INVISIBLE_RE.sub("", folded)
        for fc in folded:
            out.append(fc)
            starts.append(i)
            ends.append(i + 1)
    return "".join(out), starts, ends


def decode_percent(text: str, max_passes: int = 5) -> str:
    """Iteratively percent-decode text up to max_passes until stable."""
    current = str(text or "")
    for _ in range(max(1, max_passes)):
        nxt = unquote(current)
        if nxt == current:
            break
        current = nxt
    return current


def decode_percent_with_map(text: str, max_passes: int = 5) -> tuple[str, list[int], list[int]]:
    """Return (decoded, orig_starts, orig_ends) for percent-encoded runs in text."""
    source = str(text or "")
    out: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    pos = 0
    for match in _PERCENT_TOKEN_RE.finditer(source):
        if match.start() > pos:
            for idx in range(pos, match.start()):
                out.append(source[idx])
                starts.append(idx)
                ends.append(idx + 1)
        decoded = decode_percent(match.group(0), max_passes=max_passes)
        for ch in decoded:
            out.append(ch)
            starts.append(match.start())
            ends.append(match.end())
        pos = match.end()
    if pos < len(source):
        for idx in range(pos, len(source)):
            out.append(source[idx])
            starts.append(idx)
            ends.append(idx + 1)
    return "".join(out), starts, ends
