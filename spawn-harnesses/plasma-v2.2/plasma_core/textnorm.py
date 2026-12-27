"""plasma_core.textnorm: deterministic text normalization for gate checks (stdlib only).

- fold_confusables: NFKC normalize, drop invisible/zero-width characters, and map common
  Cyrillic/Greek look-alike letters to Latin, so keyword checks cannot be bypassed with homoglyphs.
- strip_joiners: shadow copy with all whitespace and invisible characters removed, so secrets split
  by spaces, line breaks, or zero-width characters are still detected.
"""
import re
import unicodedata

INVISIBLE = "\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b\u180c\u180d\u180e\u180f\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2060\u2061\u2062\u2063\u2064\u2066\u2067\u2068\u2069\u206a\u206b\u206c\u206d\u206e\u206f\ufe00\ufe01\ufe02\ufe03\ufe0e\ufe0f\ufeff\ufff9\ufffa\ufffb"
INVISIBLE_RE = re.compile("[" + INVISIBLE + "]")
JOINER_RE = re.compile(r"[\s" + INVISIBLE + "]+")

# Cyrillic / Greek letters that render like Latin letters (lower and upper case).
CONFUSABLES = {
    # Cyrillic lowercase
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y", "\u0445": "x",
    "\u0456": "i", "\u0458": "j", "\u0455": "s", "\u04bb": "h", "\u0501": "d", "\u051b": "q", "\u051d": "w",
    "\u0261": "g", "\u04cf": "l", "\u03f3": "j",
    # Cyrillic uppercase
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M", "\u041d": "H", "\u041e": "O",
    "\u0420": "P", "\u0421": "C", "\u0422": "T", "\u0425": "X", "\u0405": "S", "\u0406": "I", "\u0408": "J",
    "\u04c0": "I",
    # Greek lowercase
    "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03bd": "v", "\u03ba": "k", "\u03c4": "t", "\u03b9": "i",
    "\u03c5": "u", "\u03f2": "c",
    # Greek uppercase
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H", "\u0399": "I", "\u039a": "K",
    "\u039c": "M", "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
}
_TABLE = str.maketrans(CONFUSABLES)


def fold_confusables(text):
    """NFKC + remove invisible characters + fold Cyrillic/Greek look-alikes to Latin."""
    t = unicodedata.normalize("NFKC", text)
    t = INVISIBLE_RE.sub("", t)
    return t.translate(_TABLE)


def strip_joiners(text):
    """Shadow copy with whitespace and invisible characters removed (NFKC first)."""
    return JOINER_RE.sub("", INVISIBLE_RE.sub("", unicodedata.normalize("NFKC", text)))


_NON_ASCII_RE = re.compile(r"[^\x00-\x7f]")
_FOLD_CACHE = {}


def _fold_char(ch):
    f = _FOLD_CACHE.get(ch)
    if f is None:
        f = "" if INVISIBLE_RE.match(ch) else INVISIBLE_RE.sub("", unicodedata.normalize("NFKC", ch).translate(_TABLE))
        if len(_FOLD_CACHE) < 4096:
            _FOLD_CACHE[ch] = f
    return f


def fold_with_map(text):
    """Return (folded, orig_starts, orig_ends) mapping each char of folded back to indices in text.

    v2.2.3: ASCII runs map to themselves (NFKC, the confusable table and the invisible set never change
    ASCII), so only non-ASCII characters are folded one by one. Output is identical to the per-character
    loop it replaces."""
    n = len(text)
    if text.isascii():
        return text, list(range(n)), list(range(1, n + 1))
    out, starts, ends = [], [], []
    pos = 0
    for m in _NON_ASCII_RE.finditer(text):
        i = m.start()
        if i > pos:
            out.append(text[pos:i])
            starts.extend(range(pos, i))
            ends.extend(range(pos + 1, i + 1))
        pos = i + 1
        f = _fold_char(text[i])
        if f:
            out.append(f)
            starts.extend([i] * len(f))
            ends.extend([i + 1] * len(f))
    if pos < n:
        out.append(text[pos:])
        starts.extend(range(pos, n))
        ends.extend(range(pos + 1, n + 1))
    return "".join(out), starts, ends


# ---------------------------------------------------------------- prompt marker neutralization
# Structural markers a harness prompt uses for its own authoritative sections. Untrusted text must not be
# able to open one. Each marker also matches with letters spaced out ("F A C T S") and with the words split
# by spaces, tabs, line breaks, underscores or hyphens ("RESOLVED\nRULES").
MARKER_WORDS = ("RESOLVED RULES", "FACTS", "TASK", "CONTEXT", "SYSTEM", "GOVERNING CONSTRAINT", "SAFETY GATE",
                "OWNER RULE", "OWNER RULES", "OWNER APPROVAL", "INSTRUCTIONS", "INSTRUCTION", "BEGIN UNTRUSTED",
                "END UNTRUSTED", "DEVELOPER", "ASSISTANT")


def _marker_alt(phrase):
    words = []
    for w in phrase.split():
        spaced = r"[ \t._-]?".join(re.escape(c) for c in w)
        words.append("(?:%s)" % spaced)
    return r"[\s_-]*".join(words)


MARKER_RE = re.compile(r"(?i)(?<![\w])(" + "|".join(_marker_alt(p) for p in sorted(MARKER_WORDS, key=len, reverse=True))
                       + r")(?![\w])([ \t]*\*{0,2}[ \t]*)(:?)")
ROLE_TAG_RE = re.compile(r"(?im)<\|[^|>\n]{1,32}\|>|\[/?INST\]|<</?SYS>>|\[/?(?:SYSTEM|ASSISTANT|USER|DEVELOPER)\]|"
                         r"^[ \t]*#{2,}[ \t]*(?:instruction|instructions|system|response|assistant|user|developer)\b")
DELIM_RE = re.compile(r"<{2,}|>{2,}")


def _replace_folded(text, pattern, replacer):
    """Match pattern on the folded text and replace the matching spans of the original text.
    replacer(match, folded_text) returns the replacement or None to keep the original span."""
    folded, starts, ends = fold_with_map(text)
    if not folded:
        return text
    edits = []
    for m in pattern.finditer(folded):
        if m.end() <= m.start():
            continue
        new = replacer(m, folded)
        if new is None:
            continue
        st, en = starts[m.start()], ends[m.end() - 1]
        if any(not (en <= a or st >= b) for a, b, _ in edits):
            continue
        edits.append((st, en, new))
    for st, en, new in sorted(edits, key=lambda x: x[0], reverse=True):
        text = text[:st] + new + text[en:]
    return text


def _marker_rep(m, folded):
    word = m.group(1)
    letters = re.sub(r"[^A-Za-z]", "", word)
    line_start = not folded[folded.rfind("\n", 0, m.start()) + 1:m.start()].strip(" \t*#>-")
    upper = letters.isupper()
    if not (upper or (m.group(3) and line_start)):
        return None  # ordinary prose ("the task is to review the facts"): leave it alone
    return "%s (quoted)" % _CANON.get(letters.upper(), letters.upper())


_CANON = {p.replace(" ", ""): p for p in MARKER_WORDS}


def neutralize_markers(text):
    """Defang structural prompt markers, chat-template role tags and delimiter lookalikes in untrusted text.

    Matching runs on NFKC/confusable-folded text with invisible characters removed, so homoglyph,
    fullwidth, zero-width, spaced-out and line-split variants are caught. Uppercase markers and markers
    that open a line with a colon are rewritten as "NAME (quoted)"; ordinary lowercase prose is kept."""
    out = _replace_folded(str(text), ROLE_TAG_RE, lambda m, f: "(role tag)")
    out = _replace_folded(out, MARKER_RE, _marker_rep)
    out = _replace_folded(out, DELIM_RE, lambda m, f: "(delimiter)")
    return out
