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
    # v2.2.3: shared secret-format table (synced with Winter, WRAITH and the software-engineer gate)
    ("bearer_short", r"(?i)\bbearer\s+(?=[A-Za-z0-9._~+/\-]*\d)[A-Za-z0-9._~+/\-]{8,}=*"),
    ("basic_auth", r"(?i)\bauthorization\s*[:=]\s*[\"']?basic\s+[A-Za-z0-9+/]{8,}={0,2}"),
    ("basic_auth_cli", r"(?i)(?:^|\s)(?:-u|--user)\s+[\"']?[^\s:\"']+:[^\s\"']{3,}"),
    ("url_credentials", r"(?i)\b[a-z][a-z0-9+.\-]*://[^\s:@/]+:[^\s@/]+@"),
    # v2.2.1: more provider token shapes (third-party security review); v2.2.3: sk_live_, sk:live:, sk/live/
    ("stripe_key", r"\b(?:sk|rk|pk)[_:/](?:live|test)[_:/][A-Za-z0-9]{16,}"),
    # v2.2.2: more provider shapes (Dec 26 third-party retest)
    ("stripe_webhook_secret", r"\bwhsec_[A-Za-z0-9+/=]{24,}"),
    ("xai_key", r"\bxai-[A-Za-z0-9]{20,}"),
    ("groq_key", r"\bgsk_[A-Za-z0-9]{20,}"),
    ("linear_key", r"\blin_(?:api|oauth)_[A-Za-z0-9]{32,}"),
    ("supabase_key", r"\bsbp_[a-f0-9]{40}\b"),
    ("cloudflare_token", r"\bcfat_[A-Za-z0-9_\-]{30,}"),
    ("shopify_token", r"\bshp(?:at|ca|pa|ss)_[A-Fa-f0-9]{32}\b"),
    ("slack_webhook", r"(?i)https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_\-]{16,}"),
    ("square_token", r"\b(?:EAAA[A-Za-z0-9_\-]{40,}|sq0(?:atp|csp)-[A-Za-z0-9_\-]{22,})"),
    ("sshpass_password", r"\bsshpass\s+-p\s*[\"']?[^\s\"']{4,}"),
    ("gitlab_token", r"\bglpat-[A-Za-z0-9_\-]{20,}"),
    ("npm_token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("pypi_token", r"\bpypi-[A-Za-z0-9_\-]{50,}"),
    ("huggingface_token", r"\bhf_[A-Za-z0-9]{30,}"),
    ("digitalocean_token", r"\bdo[opr]_v1_[a-f0-9]{64}\b"),
    ("sendgrid_key", r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}"),
    ("twilio_key", r"\b(?:SK|AC)[0-9a-fA-F]{32}\b"),
    ("mailgun_key", r"\bkey-[0-9a-zA-Z]{32}\b"),
    ("discord_token", r"\b[MNO][A-Za-z\d_-]{23,27}\.[A-Za-z\d_-]{6}\.[A-Za-z\d_-]{27,40}\b"),
    ("telegram_bot_token", r"\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b"),
    ("age_secret_key", r"\bAGE-SECRET-KEY-1[0-9A-Z]{58}\b"),
    ("eth_private_key", r"\b0x[a-fA-F0-9]{64}\b"),
    ("btc_wif_key", r"\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b"),
    ("sk_key_variant", r"\bsk[_:/](?:proj[_:/\-]|ant[_:/\-])?(?=[A-Za-z0-9_\-]*\d)[A-Za-z0-9_\-]{20,}"),
    ("aws_secret_key", r"(?<![A-Za-z0-9/+=])(?=[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=]))(?=[a-z0-9/+]{0,39}[A-Z])"
                       r"(?=[A-Z0-9/+]{0,39}[a-z])(?=[A-Za-z/+]{0,39}[0-9])(?=[A-Za-z0-9]{0,39}[/+])[A-Za-z0-9/+]{40}"),
    ("mnemonic", r"(?i)\b(?:seed|mnemonic|recovery|wallet|secret|backup|bip-?39)\s+(?:phrase|words?)\b\W{0,6}"
                 r"(?:is|are|was|:|=)?\W{0,6}(?:[a-z]{3,8}[\s,]+){11,23}[a-z]{3,8}\b"),
    ("session_token", r"(?i)(?:\b|[?&])(?:session_?id|sessid|sid|auth)=[A-Za-z0-9%._\-]{12,}"),
    ("db_url_credentials", r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql)"
                           r"://[^\s:@/]*:[^\s@/]+@"),
    ("azure_storage_key", r"(?i)\bAccountKey=[A-Za-z0-9+/=]{20,}"),
    # keyword alone or at the end of a compound name (aws_secret_access_key, DB_PASSWORD, x-api-key)
    ("password", r"(?i)\b(?:[\w.-]*?[_.-])?(?:password|passwd|pwd|passphrase|secret|api[_-]?key|access[_-]?key|"
                 r"private[_-]?key|secret[_-]?key|token)[\"']?\s*[:=]\s*[\"']?(?![\s\"']*(?:$|[,;)}\]]))\S+"),
    # v2.2.2: prose disclosure with a long letters-only value
    ("password_prose", r"(?i)\b(?:password|passwd|passcode|passphrase)\s+(?:is|was|reads|equals)\s+[\"']?"
                       r"(?!(?:incorrect|required|expired|invalid|missing|changed|protected|correct|wrong|strong|"
                       r"weak|different|optional|unknown|disabled|enabled|encrypted|hashed|stored|secure|insecure|"
                       r"compromised|available|necessary|mandatory|rotated|reset|set|empty|blank)\b)[A-Za-z]{8,}\b"),
    # prose disclosure; value must hold a digit or symbol
    ("password_prose", r"(?i)\b(?:password|passwd|passcode|passphrase|secret|token|api[ _-]?key)\s+"
                       r"(?:is|was|reads|equals)\s+[\"']?(?=[^\s\"']*[\d!@#$%^&*_+=\-])[^\s\"']{6,}"),
    ("card_number", r"(?<![\d.-])(?:\d{4}([ .-])(?:\d{4}\1){2}\d{1,7}|\d{4}([ .-])\d{6}\2\d{4,5})(?![\d.-])"
                    r"|(?<![\d-])(?:\d{4}[ -]){3}\d{1,7}(?![\d-])|(?<![\d-])\d{13,19}(?![\d-])"),
    ("iban", r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b"),
    ("phone", r"(?<![\w+])(?:\+\d{1,3}[ .-]?)?\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}(?![\w-])"),
    ("ssn", r"\b\d{3}([- ])\d{2}\1\d{4}\b"),
    ("email", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
]


def _luhn(value):
    digits = [int(c) for c in value if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _iban(value):
    v = re.sub(r"\s+", "", value).upper()
    if not 15 <= len(v) <= 34:
        return False
    try:
        n = int("".join(str(int(c, 36)) for c in v[4:] + v[:4]))
    except ValueError:
        return False
    return n % 97 == 1


# extra validation on a match before it counts (cuts false positives on long numbers)
VALIDATORS = {"card_number": _luhn, "iban": _iban}

# v2.2.2: token secrets that are also detected and scrubbed when split by whitespace or invisibles
SPLIT_KINDS = {"openai_key", "github_token", "slack_token", "aws_key", "google_key", "jwt", "private_key", "canary",
               "stripe_key", "stripe_webhook_secret", "gitlab_token", "npm_token", "huggingface_token",
               "digitalocean_token", "xai_key", "groq_key", "linear_key", "cloudflare_token", "shopify_token",
               "square_token", "sendgrid_key", "sk_key_variant", "pypi_token", "mailgun_key", "slack_webhook"}
# v2.2.3: token kinds also rejoined when split by dots, middle dots or pipes (sk_live_51H.abc.def); kinds whose
# real shape holds dots (jwt, sendgrid, webhook URLs) are excluded
DOT_SPLIT_KINDS = SPLIT_KINDS - {"jwt", "sendgrid_key", "slack_webhook", "private_key", "canary"}
_DOT_RUN = re.compile(r"(?<![A-Za-z0-9_\-+/=])[A-Za-z0-9_\-+/=]+(?:[.\u00b7|][A-Za-z0-9_\-+/=]+)+")
_DOT_SEP = re.compile(r"[.\u00b7|]")


def dot_split_spans(text):
    """[(start, end, kind)] for token secrets split by dots, middle dots or pipes in text."""
    out = []
    for run in _DOT_RUN.finditer(text):
        chunk = run.group(0)
        keep = [i for i, ch in enumerate(chunk) if not _DOT_SEP.match(ch)]
        joined = "".join(chunk[i] for i in keep)
        for kind, pat in SECRETS:
            if kind not in DOT_SPLIT_KINDS:
                continue
            m = re.match(pat.replace(r"\b", ""), joined)
            if not m or m.end() < 12:
                continue
            st, en = run.start() + keep[0], run.start() + keep[m.end() - 1] + 1
            if _DOT_SEP.search(text[st:en]):
                out.append((st, en, kind))
            break
    return out


def _non_joiner_run():
    from .textnorm import INVISIBLE
    return re.compile(r"[^\s" + INVISIBLE + "]+")


_NON_JOINER_RUN = _non_joiner_run()


def _scrub_split(text, found):
    """Redact token secrets split by whitespace or invisible characters (sk_live_ 51H..., sk-\\n...)."""
    from .textnorm import INVISIBLE_RE, JOINER_RE, fold_with_map
    folded, starts, ends = fold_with_map(text)
    # v2.2.3: build the joiner-free shadow from runs (same result as the per-character loop, much faster)
    chars, idx_s, idx_e = [], [], []
    for run in _NON_JOINER_RUN.finditer(folded):
        a, b = run.span()
        chars.append(run.group(0))
        idx_s.extend(starts[a:b])
        idx_e.extend(ends[a:b])
    shadow = "".join(chars)
    if len(shadow) == len(folded):
        return text
    edits = []
    for kind, pat in SECRETS:
        if kind not in SPLIT_KINDS:
            continue
        for m in re.finditer(pat.replace(r"\b", ""), shadow):
            st, en = idx_s[m.start()], idx_e[m.end() - 1]
            span = text[st:en]
            if "[REDACTED:" in span or not JOINER_RE.search(span):
                continue
            prev = text[st - 1] if st > 0 else ""
            if prev and (prev.isalnum() or prev == "_"):
                continue
            # an unsplit secret before the first joiner is left to the normal pass (no over-redaction)
            j = JOINER_RE.search(span)
            whole = re.match(pat.replace(r"\b", ""), text[st:])
            if whole and j and whole.end() >= j.start():
                continue
            if any(not (en <= a or st >= b) for a, b, _ in edits):
                continue
            edits.append((st, en, kind))
    for st, en, kind in sorted(edits, key=lambda x: x[0], reverse=True):
        found[kind] = found.get(kind, 0) + 1
        text = text[:st] + "[REDACTED:%s]" % kind + text[en:]
    return text


def _scrub_folded(text, allow, found):
    """Also redact secrets obfuscated with NFKC/fullwidth/confusable characters or invisibles."""
    from .textnorm import fold_with_map
    folded, starts, ends = fold_with_map(text)
    if folded == text:
        return text
    edits = []
    for kind, pat in SECRETS:
        for m in re.finditer(pat, folded):
            val = m.group(0)
            if "[REDACTED:" in val:
                continue
            if kind == "email" and val.lower() in allow:
                continue
            if kind in VALIDATORS and not VALIDATORS[kind](val):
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
    text = _scrub_split(text, found)  # v2.2.2: split secrets first, before prose patterns can eat the prefix
    for kind, pat in SECRETS:
        def rep(m, kind=kind):
            if kind == "email" and m.group(0).lower() in allow:
                return m.group(0)
            if kind in VALIDATORS and not VALIDATORS[kind](m.group(0)):
                return m.group(0)
            found[kind] = found.get(kind, 0) + 1
            return "[REDACTED:%s]" % kind
        text = re.sub(pat, rep, text)
    text = _scrub_folded(text, allow, found)
    for st, en, kind in sorted(dot_split_spans(text), reverse=True):  # v2.2.3: dot-split tokens
        found[kind] = found.get(kind, 0) + 1
        text = text[:st] + "[REDACTED:%s]" % kind + text[en:]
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
