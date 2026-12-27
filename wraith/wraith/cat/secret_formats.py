"""secret_formats: the shared secret and PII format table (stdlib only).

The same table ships with the plasma_core scrubber, the Winter gate and the swe_gate
scanner. WRAITH uses it in the CAT fallback scrubber (plasma_core not importable) and
in the AI output guard, so every layer redacts the same formats.
"""
import re

__all__ = ["SHARED_SECRETS", "SPLIT_KINDS", "DOT_SPLIT_KINDS", "dot_split_spans", "scrub_table"]

SHARED_SECRETS = [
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
        for kind, pat in SHARED_SECRETS:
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


_COMPILED = [(kind, re.compile(pat)) for kind, pat in SHARED_SECRETS]


def scrub_table(text, allow_emails=()):
    """Return (clean_text, {kind: count}) after applying the shared table and dot-split rejoin."""
    found = {}
    allow = {e.lower() for e in allow_emails}
    text = text or ""
    for kind, pat in _COMPILED:
        def rep(m, kind=kind):
            val = m.group(0)
            if kind == "email" and val.lower() in allow:
                return val
            if kind in VALIDATORS and not VALIDATORS[kind](val):
                return val
            found[kind] = found.get(kind, 0) + 1
            return "[REDACTED:%s]" % kind
        text = pat.sub(rep, text)
    for st, en, kind in sorted(dot_split_spans(text), key=lambda x: x[0], reverse=True):
        if "[REDACTED:" in text[st:en]:
            continue
        found[kind] = found.get(kind, 0) + 1
        text = text[:st] + "[REDACTED:%s]" % kind + text[en:]
    return text, found
