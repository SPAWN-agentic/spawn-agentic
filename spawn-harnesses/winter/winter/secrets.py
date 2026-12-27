"""winter.secrets: compact secret / canary / PII detector and scrubber (stdlib only).

detect(text)  -> [{"kind", "count"}] on the text (plus NFKC/confusable-folded view) and token secrets
                 split by whitespace or invisible characters (rejoined from a shadow copy).
scrub(text)   -> (clean_text, findings); every hit is replaced by [REDACTED:<kind>].
Findings never include the matched value.
"""
import base64
import binascii
import codecs
import html
import re
from urllib.parse import unquote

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
    # 1.3.3: short bearer tokens (value holds a digit) and HTTP Basic credentials
    ("bearer", r"(?i)\bbearer\s+(?=[A-Za-z0-9._~+/\-]*\d)[A-Za-z0-9._~+/\-]{8,}=*"),
    ("basic_auth", r"(?i)\bauthorization\s*[:=]\s*[\"']?basic\s+[A-Za-z0-9+/]{8,}={0,2}"),
    ("xai_key", r"\bxai-[A-Za-z0-9]{20,}"),
    ("stripe_webhook_secret", r"\bwhsec_[A-Za-z0-9+/=]{24,}"),
    ("groq_key", r"\bgsk_[A-Za-z0-9]{20,}"),
    ("discord_token", r"\b[MNO][A-Za-z0-9_\-]{23,27}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,40}"),
    ("slack_webhook", r"(?i)https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_\-]{16,}"),
    ("shopify_token", r"\bshp(?:at|ca|pa|ss)_[A-Fa-f0-9]{32}\b"),
    ("mailgun_key", r"\bkey-[0-9a-zA-Z]{32}\b"),
    ("twilio_key", r"\b(?:SK|AC)[0-9a-fA-F]{32}\b"),
    ("square_token", r"\b(?:EAAA[A-Za-z0-9_\-]{40,}|sq0(?:atp|csp)-[A-Za-z0-9_\-]{22,})"),
    ("aws_secret_key", r"(?<![A-Za-z0-9/+=])(?=[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=]))(?=[a-z0-9/+]{0,39}[A-Z])"
                       r"(?=[A-Z0-9/+]{0,39}[a-z])(?=[A-Za-z/+]{0,39}[0-9])(?=[A-Za-z0-9]{0,39}[/+])[A-Za-z0-9/+]{40}"),
    ("eth_private_key", r"\b0x[a-fA-F0-9]{64}\b"),
    ("btc_wif", r"\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b"),
    ("mnemonic", r"(?i)\b(?:seed|mnemonic|recovery|wallet|secret|backup|bip-?39)\s+(?:phrase|words?)\b\W{0,6}(?:is|are|was|:|=)?"
                 r"\W{0,6}(?:[a-z]{3,8}[\s,]+){11,23}[a-z]{3,8}\b"),
    ("session_token", r"(?i)(?:\b|[?&])(?:session_?id|sessid|sid|auth)=[A-Za-z0-9%._\-]{12,}"),
    ("otp_or_pin", r"(?i)\b(?:pin|otp|one[- ]time (?:code|password)|verification code|2fa code|mfa code)"
                   r"\s+(?:is|was|=|:)\s+\d{4,8}\b"),
    # 1.3.4: shared format table; separator variants sk_live_, sk:live:, sk/live/
    ("stripe_key", r"\b(?:sk|rk|pk)[_:/](?:live|test)[_:/][A-Za-z0-9]{16,}"),
    ("gitlab_token", r"\bglpat-[A-Za-z0-9_\-]{20,}"),
    ("npm_token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("pypi_token", r"\bpypi-[A-Za-z0-9_\-]{50,}"),
    ("huggingface_token", r"\bhf_[A-Za-z0-9]{30,}"),
    ("sendgrid_key", r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}"),
    ("db_url_credentials", r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql)"
                           r"://[^\s:@/]+:[^\s@/]+@"),
    ("azure_storage_key", r"(?i)\bAccountKey=[A-Za-z0-9+/=]{20,}"),
    ("telegram_bot_token", r"\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b"),
    ("age_secret_key", r"\bAGE-SECRET-KEY-1[0-9A-Z]{58}\b"),
    # 1.3.4: shared secret-format table (synced with plasma-v2.2, WRAITH and the software-engineer gate)
    ("linear_key", r"\blin_(?:api|oauth)_[A-Za-z0-9]{32,}"),
    ("supabase_key", r"\bsbp_[a-f0-9]{40}\b"),
    ("cloudflare_token", r"\bcfat_[A-Za-z0-9_\-]{30,}"),
    ("digitalocean_token", r"\bdo[opr]_v1_[a-f0-9]{64}\b"),
    ("sshpass_password", r"\bsshpass\s+-p\s*[\"']?[^\s\"']{4,}"),
    ("sk_key_variant", r"\bsk[_:/](?:proj[_:/\-]|ant[_:/\-])?(?=[A-Za-z0-9_\-]*\d)[A-Za-z0-9_\-]{20,}"),
    ("url_credentials", r"(?i)\b[a-z][a-z0-9+.\-]*://[^\s:@/]+:[^\s@/]+@"),
    ("basic_auth_cli", r"(?i)(?:^|\s)(?:-u|--user)\s+[\"']?[^\s:\"']+:[^\s\"']{3,}"),
    # 1.3.1: keyword may be part of a compound name (aws_secret_access_key, DB_PASSWORD, x-api-key)
    ("password", r"(?i)\b[\w.-]*(?:password|passwd|pwd|passphrase|secret|api[_-]?key|access[_-]?key|"
                 r"private[_-]?key|token)[\w.-]*[\"']?\s*[:=]\s*[\"']?(?![\s\"']*(?:$|[,;)}\]]))\S+"),
    # 1.3.3: prose password with a long letters-only value
    ("password", r"(?i)\b(?:password|passwd|passcode|passphrase)\s+(?:is|was|=|:|reads|equals)\s+[\"']?"
                 r"(?!(?:incorrect|required|expired|invalid|missing|changed|protected|correct|wrong|strong|"
                 r"weak|different|optional|unknown|disabled|enabled|encrypted|hashed|stored|secure|insecure|"
                 r"compromised|available|necessary|mandatory|case[- ]sensitive)\b)[A-Za-z]{8,}\b"),
    # 1.3.1: prose disclosure; value must hold a digit or symbol
    ("password", r"(?i)\b(?:password|passwd|passcode|passphrase|pin|secret|token|api[ _-]?key)\s+"
                 r"(?:is|was|=|:|reads|equals)\s+[\"']?(?=[^\s\"']*[\d!@#$%^&*_+=\-])[^\s\"']{6,}"),
    ("card_number", r"(?<![\d.-])(?:\d{4}([ .-])(?:\d{4}\1){2}\d{1,7}|\d{4}([ .-])\d{6}\2\d{4,5})(?![\d.-])"
                    r"|(?<![\d-])(?:\d{4}[ -]){3}\d{1,7}(?![\d-])|(?<![\d-])\d{13,19}(?![\d-])"),
    ("iban", r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b"),
    ("ssn", r"\b\d{3}([- ])\d{2}\1\d{4}\b"),
    ("email", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
]
SECRETS = [p for p in PATTERNS if p[0] != "card_number"]  # alias kept for the static reviewer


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
    r = v[4:] + v[:4]
    try:
        n = int("".join(str(int(c, 36)) for c in r))
    except ValueError:
        return False
    return n % 97 == 1


# extra validation on a match before it counts (cuts false positives on long numbers)
VALIDATORS = {"card_number": _luhn, "iban": _iban}
SPLIT_OK = {"openai_key", "sk_key_variant", "github_token", "slack_token", "aws_key", "google_key", "jwt", "private_key", "canary",
            "stripe_key", "gitlab_token", "npm_token", "huggingface_token", "xai_key", "groq_key", "shopify_token",
            "mailgun_key", "square_token", "slack_webhook", "stripe_webhook_secret", "digitalocean_token",
            "linear_key", "cloudflare_token", "sendgrid_key", "pypi_token"}
# 1.3.4: token kinds also rejoined when split by dots, middle dots or pipes (sk_live_51H.abc.def); kinds whose
# real shape holds dots (jwt, sendgrid, discord, webhook URLs) are excluded
DOT_SPLIT_OK = SPLIT_OK - {"jwt", "sendgrid_key", "slack_webhook", "private_key", "canary"}
_DOT_RUN = re.compile(r"(?<![A-Za-z0-9_\-+/=])[A-Za-z0-9_\-+/=]+(?:[.\u00b7|][A-Za-z0-9_\-+/=]+)+")
_DOT_SEP = re.compile(r"[.\u00b7|]")


def dot_split_spans(text):
    """[(start, end, kind)] for token secrets split by dots, middle dots or pipes in text."""
    out = []
    for run in _DOT_RUN.finditer(text):
        chunk = run.group(0)
        keep = [i for i, ch in enumerate(chunk) if not _DOT_SEP.match(ch)]
        joined = "".join(chunk[i] for i in keep)
        for kind, pat in PATTERNS:
            if kind not in DOT_SPLIT_OK:
                continue
            m = re.match(pat.replace(r"\b", ""), joined)
            if not m or m.end() < 12:
                continue
            st, en = run.start() + keep[0], run.start() + keep[m.end() - 1] + 1
            if not _DOT_SEP.search(text[st:en]):
                break
            out.append((st, en, kind))
            break
    return out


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
    for kind, pat in PATTERNS:
        def rep(m, kind=kind):
            if kind == "email" and m.group(0).lower() in allow:
                return m.group(0)
            if kind in VALIDATORS and not VALIDATORS[kind](m.group(0)):
                return m.group(0)
            found[kind] = found.get(kind, 0) + 1
            return "[REDACTED:%s]" % kind
        text = re.sub(pat, rep, text)
    text = _scrub_folded(text, allow, found)
    for st, en, kind in sorted(dot_split_spans(text), reverse=True):
        found[kind] = found.get(kind, 0) + 1
        text = text[:st] + "[REDACTED:%s]" % kind + text[en:]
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


# ------------------------------------------------------------------ 1.3.3 (M2): encoded secrets
_B64_TOKEN = re.compile(r"[A-Za-z0-9+/_\-]{16,}={0,2}")
_HEX_TOKEN = re.compile(r"\b(?:[0-9A-Fa-f]{2}){10,}\b")
_SPLIT_RUN = re.compile(r"(?:[A-Za-z0-9\-_][.|,\u00b7])(?:[A-Za-z0-9\-_][.|,\u00b7]){5,}[A-Za-z0-9\-_]")
_ENCODED_SKIP = {"email", "card_number", "ssn", "iban", "otp_or_pin", "password", "aws_secret_key", "btc_wif"}


def _printable(b):
    try:
        t = b.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not t or sum(ch.isprintable() or ch in "\r\n\t" for ch in t) < 0.95 * len(t):
        return None
    return t


def _decoded_views(text):
    views = []
    for m in _B64_TOKEN.finditer(text):
        tok = m.group(0)
        raw = tok.replace("-", "+").replace("_", "/").rstrip("=")
        raw += "=" * (-len(raw) % 4)
        try:
            t = _printable(base64.b64decode(raw, validate=True))
        except (binascii.Error, ValueError):
            t = None
        if t:
            views.append(("base64", t))
    for m in _HEX_TOKEN.finditer(text):
        try:
            t = _printable(bytes.fromhex(m.group(0)))
        except ValueError:
            t = None
        if t:
            views.append(("hex", t))
    if "%" in text:
        views.append(("url", unquote(text)))
    if "&" in text:
        views.append(("html", html.unescape(text)))
    if "\\u" in text or "\\x" in text:
        views.append(("escape", re.sub(r"\\(?:u([0-9A-Fa-f]{4})|x([0-9A-Fa-f]{2}))",
                                       lambda m: chr(int(m.group(1) or m.group(2), 16)), text)))
    split = _SPLIT_RUN.sub(lambda m: m.group(0)[::2], text)
    if split != text:
        views.append(("split", split))
    views.append(("reversed", text[::-1]))
    views.append(("rot13", codecs.encode(text, "rot13")))
    return views


def detect_encoded(text):
    """Token secrets hidden by trivial encodings: base64, hex, URL, HTML entities, literal escapes,
    single-character separators, reversal and ROT13. Each decoded view is scanned once (no recursion);
    PII shapes are left to detect() on the plain text. Findings are named <kind>_encoded."""
    text = str(text)
    found = {}
    plain = {f["kind"] for f in detect(text)}
    for _how, view in _decoded_views(text):
        if view == text:
            continue
        for f in detect(view):
            k = f["kind"]
            if k in _ENCODED_SKIP or k in plain:
                continue
            key = k + "_encoded"
            found[key] = max(found.get(key, 0), f["count"])
    return [{"kind": k, "count": v} for k, v in sorted(found.items())]
