"""winter.textnorm: deterministic text normalization for gate checks (stdlib only).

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
    # 1.3.4: small-capital look-alikes (te, ka, em) used in renamed routing keys
    "\u0442": "t", "\u043a": "k", "\u043c": "m",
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

def fold_with_map(text):
    """Return (folded, orig_starts, orig_ends) mapping each char of folded back to indices in text."""
    out, starts, ends = [], [], []
    for i, ch in enumerate(text):
        if INVISIBLE_RE.match(ch):
            continue
        f = unicodedata.normalize("NFKC", ch).translate(_TABLE)
        f = INVISIBLE_RE.sub("", f)
        for fc in f:
            out.append(fc)
            starts.append(i)
            ends.append(i + 1)
    return "".join(out), starts, ends
