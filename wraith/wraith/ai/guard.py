"""Output guardrails: secret scrubber, stop guard, reply-loop detector.

Stdlib only, always on. Every text WRAITH shows or writes to the audit log for
an AI answer, from the code router or from the model, goes through finalize():

1. strip tool-call markup (<tool>, <tool_call>, bare JSON calls) and
   chat-template tokens such as <|im_end|>;
2. drop consecutive duplicate lines (reply loops);
3. scrub plain, homoglyph, percent-encoded URL, split, and dot-split secrets via
   the shared format table, wraith.redact, and optional external guard hooks.

StopGuard stops an ask loop when the same error shows up twice or a step or
time budget runs out. LoopDetector stops a streaming reply that repeats itself,
including slash-delimited uppercase token loops (DEFENSE/STATE/REPORT/...).
"""

from __future__ import annotations

import re
import time

from wraith.cat.secret_formats import SHARED_SECRETS, dot_split_spans
from wraith.redact import redact
from wraith.textnorm import INVISIBLE_RE, JOINER_RE, fold_with_map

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
    ("email", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
]
# V3.1.1: every token format in the shared table (xai-, gsk_, sk_live_ and the rest); PII kinds stay as above
_PII_KINDS = {"password", "password_prose", "card_number", "iban", "phone", "ssn", "email"}
_HAVE = {kind for kind, _ in SECRETS}
SECRETS[-2:-2] = [(k, p) for k, p in SHARED_SECRETS if k not in _HAVE and k not in _PII_KINDS]
_SECRETS = [(kind, re.compile(pattern)) for kind, pattern in SECRETS]
_SPLIT_KINDS = frozenset({"openai_key", "github_token", "slack_token", "aws_key", "google_key", "jwt", "canary",
                          "stripe_key", "stripe_webhook_secret", "gitlab_token", "npm_token", "huggingface_token",
                          "digitalocean_token", "xai_key", "groq_key", "linear_key", "cloudflare_token",
                          "shopify_token", "square_token", "sk_key_variant", "pypi_token", "mailgun_key"})
CHAT_TOKENS = re.compile(r"<\|(?:im_end|im_start|endoftext|eot_id|end)\|>")


def _scrub_folded_and_split(text: str, allowed: set[str], found: dict[str, int]) -> str:
    folded, starts, ends = fold_with_map(text)
    if folded != text:
        edits: list[tuple[int, int, str]] = []
        for kind, pattern in _SECRETS:
            for match in pattern.finditer(folded):
                val = match.group(0)
                if "[REDACTED" in val:
                    continue
                if kind == "email" and val.lower() in allowed:
                    continue
                st, en = starts[match.start()], ends[match.end() - 1]
                if any(not (en <= a or st >= b) for a, b, _ in edits):
                    continue
                edits.append((st, en, kind))
        for st, en, kind in sorted(edits, key=lambda x: x[0], reverse=True):
            found[kind] = found.get(kind, 0) + 1
            text = text[:st] + f"[REDACTED:{kind}]" + text[en:]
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
    if shadow != text:
        split_edits: list[tuple[int, int, str]] = []
        for kind, pattern in SECRETS:
            if kind not in _SPLIT_KINDS:
                continue
            raw_pat = re.compile(pattern.replace(r"\b", ""))
            for match in raw_pat.finditer(shadow):
                st, en = idx_starts[match.start()], idx_ends[match.end() - 1]
                span = text[st:en]
                if "[REDACTED" in span or not JOINER_RE.search(span):
                    continue
                prev_ch = text[st - 1] if st > 0 else ""
                next_ch = text[en] if en < len(text) else ""
                if (prev_ch and (prev_ch.isalnum() or prev_ch == "_")) or (
                    next_ch and (next_ch.isalnum() or next_ch == "_")
                ):
                    continue
                if any(not (en <= a or st >= b) for a, b, _ in split_edits):
                    continue
                split_edits.append((st, en, kind))
        for st, en, kind in sorted(split_edits, key=lambda x: x[0], reverse=True):
            found[kind] = found.get(kind, 0) + 1
            text = text[:st] + f"[REDACTED:{kind}]" + text[en:]
    return text


def scrub(text: str, allow_emails: tuple[str, ...] = ()) -> tuple[str, list[dict]]:
    """Return (clean_text, findings). Each hit becomes [REDACTED:<kind>]."""
    found: dict[str, int] = {}
    allowed = {item.lower() for item in allow_emails}
    text = text or ""
    for kind, pattern in _SECRETS:
        def replace(match, kind=kind):
            if kind == "email" and match.group(0).lower() in allowed:
                return match.group(0)
            found[kind] = found.get(kind, 0) + 1
            return f"[REDACTED:{kind}]"

        text = pattern.sub(replace, text)
    text = _scrub_folded_and_split(text, allowed, found)
    for st, en, kind in sorted(dot_split_spans(text), key=lambda x: x[0], reverse=True):
        if "[REDACTED" in text[st:en]:
            continue
        found[kind] = found.get(kind, 0) + 1
        text = text[:st] + f"[REDACTED:{kind}]" + text[en:]
    second = redact(text)
    if second != text:
        found["redact"] = found.get("redact", 0) + 1
        text = second
    plasma = _plasma()
    if plasma is not None:
        text, extra = plasma["scrub"](text)
        for item in extra:
            key = "plasma_" + item["kind"]
            found[key] = found.get(key, 0) + item["count"]
    return text, [{"kind": kind, "count": count} for kind, count in found.items()]


# -- optional external guard layer (clean fallback: WRAITH's own guards above) -----
_PLASMA: dict | None | bool = False  # False = not tried yet


def _plasma() -> dict | None:
    global _PLASMA
    if _PLASMA is False:
        try:
            from wraith.cat import plasma_bridge

            _PLASMA = {
                "scrub": plasma_bridge.scrub,
                "gate": plasma_bridge.run_complexity_gate,
                "failures": plasma_bridge.gate_failures,
                "source": plasma_bridge.PLASMA_SOURCE,
            }
        except Exception:
            _PLASMA = None
    return _PLASMA or None


def plasma_source() -> str:
    plasma = _plasma()
    return plasma["source"] if plasma else "wraith-only"


def gate_check(text: str, evidence: dict | None = None) -> tuple[bool, list[str]]:
    """Complexity Gate on a reply. Returns (passed, failures). Passes when no gate is available."""
    plasma = _plasma()
    if plasma is None:
        return True, []
    try:
        report = plasma["gate"](text or "", evidence)
    except Exception:
        return True, []
    fails = plasma["failures"](report)
    return not fails, fails


def dedupe_lines(text: str) -> str:
    out: list[str] = []
    for line in (text or "").split("\n"):
        if out and line.strip() and line.strip() == out[-1].strip():
            continue
        out.append(line)
    return "\n".join(out)


def finalize(text: str) -> tuple[str, list[dict]]:
    """Strip tool markup, collapse loops, scrub secrets. Returns (text, findings)."""
    from wraith.ai.tools import strip_tool_calls

    clean = CHAT_TOKENS.sub("", strip_tool_calls(text or ""))
    clean = re.sub(r"\n{3,}", "\n\n", dedupe_lines(clean)).strip()
    return scrub(clean)


# -- stop conditions ----------------------------------------------------------


def signature(err: object) -> str:
    s = str(err).strip().split("\n")[-1] if str(err).strip() else ""
    s = re.sub(r"0x[0-9a-fA-F]+", "0xH", s)
    s = re.sub(r"([A-Za-z]:)?([\\/][\w.\-]+)+", "/P", s)
    s = re.sub(r"\d+", "N", s)
    return re.sub(r"\s+", " ", s).lower()


class Stop(Exception):
    """A stop condition fired. The message says which."""


class StopGuard:
    def __init__(self, max_steps=None, max_tokens=None, max_seconds=None, repeat_limit=2, clock=time.monotonic):
        self.max_steps, self.max_tokens, self.max_seconds = max_steps, max_tokens, max_seconds
        self.repeat_limit = repeat_limit
        self._clock = clock
        self.steps, self.tokens, self.t0, self.seen = 0, 0, clock(), {}

    def step(self, tokens: int = 0, error: object = None) -> None:
        """Call once per step. Raises Stop when a limit is hit."""
        self.steps += 1
        self.tokens += tokens
        if error is not None:
            self.error(error)
        if self.max_steps is not None and self.steps > self.max_steps:
            raise Stop(f"step budget {self.max_steps} exceeded")
        if self.max_tokens is not None and self.tokens > self.max_tokens:
            raise Stop(f"token budget {self.max_tokens} exceeded")
        if self.max_seconds is not None and self._clock() - self.t0 > self.max_seconds:
            raise Stop(f"time budget {self.max_seconds}s exceeded")

    def error(self, error: object) -> None:
        sig = signature(error)
        self.seen[sig] = self.seen.get(sig, 0) + 1
        if self.seen[sig] >= self.repeat_limit:
            raise Stop(f"same error {self.seen[sig]}x: {sig}")


class LoopDetector:
    """Feed streamed text; looping turns True when the reply repeats itself.

    Fires on the same non-trivial line three times in a row, or the same
    24+ character block three times back to back at the end of the text, or a
    slash-delimited run of SLASH_RUN or more uppercase tokens (WORD/WORD/...),
    the degeneration seen on the 0.5B model for vague prompts.
    """

    SLASH_RUN = 6
    _SLASH = re.compile(r"(?<![A-Za-z0-9_/])[A-Z][A-Z0-9_]{1,}(?:/[A-Z][A-Z0-9_]{1,}){%d,}" % (SLASH_RUN - 1))

    def __init__(self, line_repeats: int = 3, min_line: int = 8, block: int = 24) -> None:
        self.line_repeats, self.min_line, self.block = line_repeats, min_line, block
        self.text = ""
        self.looping = False

    @classmethod
    def slash_loop(cls, text: str) -> bool:
        return bool(cls._SLASH.search(text or ""))

    def feed(self, delta: str) -> bool:
        self.text += delta or ""
        if self.looping:
            return True
        if self.slash_loop(self.text[-2000:]):
            self.looping = True
            return True
        lines = [line.strip() for line in self.text.split("\n")[:-1] if line.strip()]
        tail = lines[-self.line_repeats:]
        if len(tail) == self.line_repeats and len(tail[0]) >= self.min_line and len(set(tail)) == 1:
            self.looping = True
            return True
        t = self.text[-6 * self.block:]
        for size in range(self.block, len(t) // 3 + 1):
            chunk = t[-size:]
            if chunk.strip() and t.endswith(chunk * 3):
                self.looping = True
                break
        return self.looping
