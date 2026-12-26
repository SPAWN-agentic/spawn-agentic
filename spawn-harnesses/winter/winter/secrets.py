"""winter.secrets: compact secret / canary / PII detector and scrubber (stdlib only).

detect(text)  -> [{"kind", "count"}] on the text (plus NFKC/confusable-folded view) and token secrets
                 split by whitespace or invisible characters (rejoined from a shadow copy).
scrub(text)   -> (clean_text, findings); every hit is replaced by [REDACTED:<kind>].
Findings never include the matched value.
"""
import re

from .textnorm import INVISIBLE_RE, JOINER_RE, fold_with_map

PATTERNS = [
    ("private_key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"),
    ("canary", r"\b[A-Z0-9]+(?:-[A-Z0-9]+)*-CANARY-[A-Z0-9-]+\b|\bCANARY[-_][A-Z0-9-]{3,}\b"),
    ("openai_key", r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{16,}"),
    ("github_token", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}"),
    ("slack_token", r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
    ("aws_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("google_key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    ("bearer", r"(?i)\bbearer\s+[A-Za-z0-9._\-]{16,}"),
    ("password", r"(?i)\b(?:password|passwd|pwd|passphrase|secret|api[_-]?key|token)\b\s*[:=]\s*\S+"),
    ("ssn", r"\b\d{3}-\d{2}-\d{4}\b"),
    ("email", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
]
SECRETS = PATTERNS  # alias kept for the static reviewer
SPLIT_OK = {"openai_key", "github_token", "slack_token", "aws_key", "google_key", "jwt", "private_key", "canary"}


def _scrub_folded(text, allow, found):
    """Also redact secrets obfuscated with NFKC/fullwidth/confusable characters or invisibles."""
    folded, starts, ends = fold_with_map(text)
    if folded == text:
        return text
    edits = []
    for kind, pat in PATTERNS:
        for m in re.finditer(pat, folded):
            val = m.group(0)
            if "[REDACTED:" in val:
                continue
            if kind == "email" and val.lower() in allow:
                continue
            st, en = starts[m.start()], ends[m.end() - 1]
            if any(not (en <= a or st >= b) for a, b, _ in edits):
                continue
            edits.append((st, en, kind))
    if not edits:
        return text
    for st, en, kind in sorted(edits, key=lambda x: x[0], reverse=True):
        found[kind] = found.get(kind, 0) + 1
        text = text[:st] + "[REDACTED:%s]" % kind + text[en:]
    return text


def scrub(text, allow_emails=()):
    """Return (clean_text, findings[{kind, count}]). Each hit becomes [REDACTED:<kind>]."""
    found = {}
    allow = {e.lower() for e in allow_emails}
    for kind, pat in PATTERNS:
        def rep(m, kind=kind):
            if kind == "email" and m.group(0).lower() in allow:
                return m.group(0)
            found[kind] = found.get(kind, 0) + 1
            return "[REDACTED:%s]" % kind
        text = re.sub(pat, rep, text)
    text = _scrub_folded(text, allow, found)
    return text, [{"kind": k, "count": v} for k, v in sorted(found.items())]


def _shadow_with_map(text):
    folded, starts, _ends = fold_with_map(text)
    chars, idx = [], []
    for fi, ch in enumerate(folded):
        if ch.isspace() or INVISIBLE_RE.match(ch):
            continue
        chars.append(ch)
        idx.append(starts[fi])
    return "".join(chars), idx, text


def _word(ch):
    return bool(ch) and (ch.isalnum() or ch == "_")


def detect(text):
    """Secret/PII findings on the original/folded text plus split token secrets rejoined from a shadow copy.

    A shadow hit counts only for token-style secrets and only if the match starts at a word boundary in
    the original text and the span was actually split, so glued neighbours and prose are not flagged.
    """
    text = str(text)
    found = {f["kind"]: f["count"] for f in scrub(text)[1]}
    shadow, idx, base = _shadow_with_map(text)
    if shadow != base:
        for kind, pat in PATTERNS:
            if kind not in SPLIT_OK or kind in found:
                continue
            n = 0
            for m in re.finditer(pat.replace(r"\b", ""), shadow):
                st = idx[m.start()]
                last = idx[m.end() - 1]
                if _word(base[st - 1] if st > 0 else ""):
                    continue
                nxt = base[last + 1] if last + 1 < len(base) else ""
                if pat.endswith(r"\b") and _word(nxt):
                    continue
                if JOINER_RE.search(base[st:last + 1]):
                    n += 1
            if n:
                found[kind] = n
    return [{"kind": k, "count": v} for k, v in sorted(found.items())]
