"""plasma_core.guards: deterministic runtime guards (stdlib only).

Consolidates harness-lab v2.1.2 hooks.py (scrub, StopGuard) and adds a path/scope boundary
guard and a MEASURED/MODELED label checker.
"""
import os
import re
import time

__all__ = ["scrub", "signature", "Stop", "StopGuard", "PathGuard", "check_measure_tags"]

# ---------------------------------------------------------------- secret / PII scrubber
# Same coverage as harness-lab v2.1.2 hooks.scrub, plus SSN-shaped PII.
SECRETS = [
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


def scrub(text, allow_emails=()):
    """Return (clean_text, findings[{kind, count}]). Each hit becomes [REDACTED:<kind>]."""
    found = {}
    allow = {e.lower() for e in allow_emails}
    for kind, pat in SECRETS:
        def rep(m, kind=kind):
            if kind == "email" and m.group(0).lower() in allow:
                return m.group(0)
            found[kind] = found.get(kind, 0) + 1
            return "[REDACTED:%s]" % kind
        text = re.sub(pat, rep, text)
    return text, [{"kind": k, "count": v} for k, v in sorted(found.items())]


# ---------------------------------------------------------------- repeat-error circuit breaker
def signature(err):
    """Normalise an error so 'the same error' survives different temp paths, numbers and addresses."""
    s = str(err).strip()
    s = s.split("\n")[-1] if s else ""
    s = re.sub(r"0x[0-9a-fA-F]+", "0xH", s)
    s = re.sub(r"(/[\w.\-]+)+", "/P", s)
    s = re.sub(r"\d+", "N", s)
    return re.sub(r"\s+", " ", s).lower()


class Stop(Exception):
    pass


class StopGuard:
    """Raises Stop when the same error signature is seen repeat_limit times (default 2),
    or when a step / token / wall-time budget is exceeded."""

    def __init__(self, max_steps=None, max_tokens=None, max_seconds=None, repeat_limit=2):
        self.max_steps, self.max_tokens, self.max_seconds = max_steps, max_tokens, max_seconds
        self.repeat_limit = repeat_limit
        self.steps, self.tokens, self.t0, self.seen = 0, 0, time.time(), {}

    def step(self, tokens=0, error=None):
        self.steps += 1
        self.tokens += tokens
        if error is not None:
            sig = signature(error)
            self.seen[sig] = self.seen.get(sig, 0) + 1
            if self.seen[sig] >= self.repeat_limit:
                raise Stop("same error %dx: %s" % (self.seen[sig], sig))
        for limit, value, name in ((self.max_steps, self.steps, "step"),
                                   (self.max_tokens, self.tokens, "token")):
            if limit is not None and value > limit:
                raise Stop("%s budget %d exceeded" % (name, limit))
        if self.max_seconds is not None and time.time() - self.t0 > self.max_seconds:
            raise Stop("time budget %ss exceeded" % self.max_seconds)
        return True


# ---------------------------------------------------------------- path / scope boundary
DEFAULT_DENY = (".sealed", "hmac.key", "/sealed/", "private-ledger.jsonl")


class PathGuard:
    """Allow only paths inside allowed roots, never paths matching deny markers (sealed material)."""

    def __init__(self, roots=(), deny=DEFAULT_DENY):
        self.roots = [os.path.realpath(r) for r in roots]
        self.deny = tuple(deny)

    def check(self, path, base=None):
        """Return (ok: bool, reason: str)."""
        raw = str(path)
        p = raw if os.path.isabs(raw) else os.path.join(base or (self.roots[0] if self.roots else os.getcwd()), raw)
        real = os.path.realpath(p)
        low = real.replace("\\", "/").lower()
        for m in self.deny:
            if m.lower() in low or m.lower() in raw.replace("\\", "/").lower():
                return False, "denied (sealed/protected): %s" % raw
        if self.roots and not any(real == r or real.startswith(r + os.sep) for r in self.roots):
            return False, "outside allowed roots: %s" % raw
        return True, "ok"

    def filter(self, paths, base=None):
        ok, bad = [], []
        for p in paths:
            good, why = self.check(p, base)
            (ok if good else bad).append(p if good else {"path": p, "reason": why})
        return ok, bad


# ---------------------------------------------------------------- MEASURED vs MODELED labels
def _nums(values):
    out = set()
    for v in values or ():
        try:
            out.add(round(float(v), 6))
        except (TypeError, ValueError):
            pass
    return out


def check_measure_tags(text, measured=(), modeled=()):
    """Find numbers presented as MEASURED that are not in the measured evidence.
    measured / modeled: iterables of known numeric values. Returns a list of problem strings."""
    known_m, known_e = _nums(measured), _nums(modeled)
    probs = []
    for line in text.splitlines():
        for m in re.finditer(r"\bMEASURED\b[:\s]*([^\n]*)", line):
            for n in re.findall(r"\d+(?:\.\d+)?", m.group(1)):
                v = round(float(n), 6)
                if v in known_m:
                    continue
                why = "is a MODELED value" if v in known_e else "is not in measured evidence"
                probs.append("MEASURED %s %s" % (n, why))
        for m in re.finditer(r"\b(?:estimated|approx(?:imately)?|about|~)\s*(\d+(?:\.\d+)?)", line, re.I):
            if re.search(r"\bMEASURED\b", line) and round(float(m.group(1)), 6) not in known_m:
                probs.append("estimate %s presented on a MEASURED line" % m.group(1))
    return probs
