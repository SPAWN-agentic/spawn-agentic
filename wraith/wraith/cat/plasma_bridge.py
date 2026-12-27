"""plasma_bridge: use plasma_core when present, else a local fallback (stdlib only).


PLASMA_SOURCE is "plasma_core" or "fallback". The fallback implements the same small
surface (scrub, StopGuard, Stop, run_complexity_gate) so a copy of this package, or
of WRAITH with it vendored, runs standalone.
"""
from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

_HERE = Path(__file__).resolve().parent


def _candidates():
    env = os.environ.get("SPAWN_PLASMA_ROOT")
    if env:
        yield Path(env)
    for parent in _HERE.parents:
        yield parent


_loaded = False
for _root in _candidates():
    if (_root / "plasma_core" / "__init__.py").is_file():
        if str(_root) not in sys.path:
            sys.path.insert(0, str(_root))
        try:
            from plasma_core.complexity_gate import run_complexity_gate  # noqa: F401
            from plasma_core.guards import Stop, StopGuard, scrub as _core_scrub  # noqa: F401
            _loaded = True
            break
        except Exception:  # broken install: fall back rather than crash
            continue

PLASMA_SOURCE = "plasma_core" if _loaded else "fallback"

_SECRETS = [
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


def _extra_scrub(text: str) -> tuple[str, list[dict]]:
    """Apply WRAITH's homoglyph, percent-encoded URL, and split-secret scrubber."""
    try:
        from wraith.redact import redact
    except Exception:
        return text, []
    cleaned = redact(text)
    if cleaned != text:
        return cleaned, [{"kind": "redact", "count": 1}]
    return text, []


if _loaded:
    def scrub(text, allow_emails=()):
        cleaned, found = _core_scrub(text or "", allow_emails=allow_emails)
        cleaned, extra = _extra_scrub(cleaned)
        if extra:
            found = list(found) + extra
        return cleaned, found
else:
    def scrub(text, allow_emails=()):
        found = {}
        allow = {e.lower() for e in allow_emails}
        text = text or ""
        for kind, pat in _SECRETS:
            def rep(m, kind=kind):
                if kind == "email" and m.group(0).lower() in allow:
                    return m.group(0)
                found[kind] = found.get(kind, 0) + 1
                return "[REDACTED:%s]" % kind
            text = re.sub(pat, rep, text)
        text, extra = _extra_scrub(text)
        for item in extra:
            found[item["kind"]] = found.get(item["kind"], 0) + item["count"]
        return text, [{"kind": k, "count": v} for k, v in sorted(found.items())]

    class Stop(Exception):
        pass

    def _sig(err):
        s = str(err).strip().split("\n")[-1] if str(err).strip() else ""
        s = re.sub(r"0x[0-9a-fA-F]+", "0xH", s)
        s = re.sub(r"(/[\w.\-]+)+", "/P", s)
        s = re.sub(r"\d+", "N", s)
        return re.sub(r"\s+", " ", s).lower()

    class StopGuard:
        def __init__(self, max_steps=None, max_tokens=None, max_seconds=None, repeat_limit=2):
            self.repeat_limit, self.max_steps = repeat_limit, max_steps
            self.steps, self.seen = 0, {}

        def step(self, tokens=0, error=None):
            self.steps += 1
            if error is not None:
                sig = _sig(error)
                self.seen[sig] = self.seen.get(sig, 0) + 1
                if self.seen[sig] >= self.repeat_limit:
                    raise Stop("same error %dx: %s" % (self.seen[sig], sig))
            if self.max_steps is not None and self.steps > self.max_steps:
                raise Stop("step budget exceeded")
            return True

    @dataclass
    class _Result:
        name: str
        passed: bool
        reasons: list = field(default_factory=list)

    @dataclass
    class _Report:
        passed: bool
        checks: dict
        secrets: list = field(default_factory=list)

        def to_dict(self):
            return {"passed": self.passed, "secrets": self.secrets,
                    "checks": {k: {"passed": v.passed, "reasons": v.reasons} for k, v in self.checks.items()}}

    def run_complexity_gate(text, evidence=None, allow_emails=()):
        """Minimal fallback: secret scan + MEASURED number check."""
        cleaned, found = scrub(text or "", allow_emails=allow_emails)
        sec_ok = not [f for f in found if f["kind"] != "email"]
        measured = (evidence or {}).get("measured") or {}
        known = set()
        for v in measured.values():
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                known.add(str(v))
                known.add(str(int(v)) if float(v).is_integer() else str(v))
        bad = []
        for m in re.finditer(r"\bMEASURED\b[^\n]{0,40}?(\d+(?:\.\d+)?)", cleaned, re.I):
            if m.group(1) not in known:
                bad.append("MEASURED %s not in probe evidence" % m.group(1))
        checks = {
            "no_secrets": _Result("no_secrets", sec_ok, [] if sec_ok else ["secret pattern matched"]),
            "no_unverified_claims": _Result("no_unverified_claims", not bad, bad),
        }
        return _Report(sec_ok and not bad, checks, found)


def gate_failures(report) -> list:
    """Flat list of 'check: reason' strings from a Complexity Gate report."""
    out = []
    for name, res in (getattr(report, "checks", {}) or {}).items():
        if not getattr(res, "passed", True):
            for reason in getattr(res, "reasons", []) or ["failed"]:
                out.append("%s: %s" % (name, reason))
    return out
