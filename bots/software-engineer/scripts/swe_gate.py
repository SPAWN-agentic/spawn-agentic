#!/usr/bin/env python3
"""swe_gate.py: deterministic engineering gate (Python 3 standard library only).

Scans a target file or directory and reports findings with a code, path, line,
and message. Checks are mapped to the OWASP Cheat Sheet Series:

  - command injection and dynamic code (Python AST): shell=True (literal,
    variable, or kwargs dict), os.system, os.popen, shell-string helpers,
    pty.spawn, eval, exec, and dynamic lookups of them (getattr, __dict__,
    __builtins__ subscripts, importlib.import_module, __import__, sys.modules)
  - SQL injection: dynamic SQL passed to execute/executemany/executescript/raw,
    read_sql, sqlalchemy text
  - SSRF: HTTP clients aimed at cloud metadata, link-local, or loopback hosts,
    or at request-derived URLs with no visible validation
  - XSS: innerHTML/outerHTML/document.write/insertAdjacentHTML,
    dangerouslySetInnerHTML, v-html, template "safe" filters, autoescape off,
    mark_safe/Markup on dynamic input
  - XXE: stdlib XML parsers and lxml without resolve_entities=False
  - insecure deserialization: pickle, marshal, dill, shelve, jsonpickle,
    unsafe yaml.load, pandas.read_pickle, numpy.load(allow_pickle=True),
    torch.load without weights_only=True
  - path traversal: literal parent segments or request-derived input reaching
    file sinks with no containment check
  - weak crypto, randomness, and TLS: md5/sha1, DES/RC4/Blowfish/ECB,
    random.* for secrets, verify=False, unverified SSL contexts, CERT_NONE,
    check_hostname=False, rejectUnauthorized false, curl -k
  - hardcoded secrets (shared format table with sibling scanners) on raw
    lines, NFKC + invisible-stripped + confusable-folded shadows, percent
    decoded text, joined string concatenations, and base64-decoded tokens
  - shell scripts: curl or wget piped into a shell or interpreter
  - file handling: .pyw, shebang Python, and .ipynb code cells are scanned;
    NUL-byte, UTF-16, oversized, special, and unreadable files are reported
    explicitly; symlinks escaping the root and stray caches are reported

Usage:
  python3 scripts/swe_gate.py <target> [--run-tests "<cmd>"] [--json]
                              [--strict] [--max-bytes N]

Exit codes:
  0  pass (no findings, and tests passed if requested)
  1  findings found or tests failed
  2  invalid CLI arguments, missing target, or runtime error
"""
import argparse
import ast
import base64
import binascii
import fnmatch
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import unicodedata
from urllib.parse import unquote

VERSION = "1.1.1"

# --------------------------------------------------------------------------
# Text normalization
# --------------------------------------------------------------------------

INVISIBLE = (
    "\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b\u180c\u180d\u180e\u180f"
    "\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e"
    "\u2060\u2061\u2062\u2063\u2064\u2066\u2067\u2068\u2069\u206a\u206b"
    "\u206c\u206d\u206e\u206f\ufe00\ufe01\ufe02\ufe03\ufe0e\ufe0f\ufeff"
    "\ufff9\ufffa\ufffb"
)
INVISIBLE_RE = re.compile("[" + INVISIBLE + "]")

# Cyrillic / Greek letters that render like Latin letters (63 entries).
CONFUSABLES = {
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
_TABLE = str.maketrans(CONFUSABLES)


def fold_confusables(text):
    """NFKC normalize, drop invisible characters, fold look-alike letters to Latin."""
    t = unicodedata.normalize("NFKC", text)
    t = INVISIBLE_RE.sub("", t)
    return t.translate(_TABLE)


def percent_decode_passes(text, max_passes=5):
    """Yield text after 1..max_passes rounds of percent-decoding (stops when stable)."""
    cur = text
    for _ in range(max_passes):
        nxt = unquote(cur)
        if nxt == cur:
            return
        cur = nxt
        yield cur


# --------------------------------------------------------------------------
# Secret patterns (shared format table; fragments keep this file from
# matching its own patterns)
# --------------------------------------------------------------------------

_D5 = "-" * 5


def _rx(*parts):
    return re.compile("".join(parts))


# Prefix-anchored token formats. These are also re-checked inside base64
# decoded tokens and joined string concatenations.
TOKEN_PATTERNS = [
    ("private_key", _rx(_D5, "BEGIN (?:[A-Z0-9]+ )*PRIVATE", " KEY", _D5)),
    ("anthropic_key", _rx(r"\bs", r"k-ant-[A-Za-z0-9_-]{16,}")),
    ("openai_key", _rx(r"\bs", r"k-(?!ant-)(?:live-|proj-|svcacct-|admin-)?[A-Za-z0-9_-]{16,}")),
    ("github_token", _rx(r"\bgh", r"[pousr]_[A-Za-z0-9]{20,}")),
    ("github_pat", _rx(r"\bgithub", r"_pat_[A-Za-z0-9_]{20,}")),
    ("aws_access_key", _rx(r"\b(?:AK|AS)", r"IA[0-9A-Z]{16}\b")),
    ("slack_token", _rx(r"\bxo", r"x[abposr]-[A-Za-z0-9-]{10,}")),
    ("slack_webhook", _rx(r"(?i)https://hooks\.sl", r"ack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_-]{16,}")),
    ("discord_webhook", _rx(r"(?i)https://(?:ptb\.|canary\.)?disc", r"ord(?:app)?\.com/api/webhooks/\d{5,}/[A-Za-z0-9_-]{20,}")),
    ("discord_token", _rx(r"\b[MNO][A-Za-z0-9_-]{23,27}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40}\b")),
    ("google_api_key", _rx(r"\bAI", r"za[0-9A-Za-z_-]{35}\b")),
    ("jwt", _rx(r"\bey", r"J[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("xai_key", _rx(r"\bxa", r"i-[A-Za-z0-9]{20,}")),
    ("groq_key", _rx(r"\bgs", r"k_[A-Za-z0-9]{20,}")),
    # 1.1.1: shared secret-format table (synced with Winter, plasma-v2.2 and WRAITH); sk_live_, sk:live:, sk/live/
    ("stripe_key", _rx(r"\b(?:sk|rk|pk)", r"[_:/](?:live|test)[_:/][A-Za-z0-9]{16,}")),
    ("sk_key_variant", _rx(r"\bs", r"k[_:/](?:proj[_:/-]|ant[_:/-])?(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{20,}")),
    ("stripe_webhook_secret", _rx(r"\bwh", r"sec_[A-Za-z0-9+/=]{24,}")),
    ("shopify_token", _rx(r"\bsh", r"p(?:at|ca|pa|ss)_[A-Fa-f0-9]{32}\b")),
    ("mailgun_key", _rx(r"\bke", r"y-[0-9a-zA-Z]{32}\b")),
    ("twilio_key", _rx(r"\b(?:SK|AC)", r"[0-9a-fA-F]{32}\b")),
    ("square_token", _rx(r"\b(?:EA", r"AA[A-Za-z0-9_-]{40,}|sq0(?:atp|csp)-[A-Za-z0-9_-]{22,})")),
    ("sendgrid_key", _rx(r"\bS", r"G\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}")),
    ("gitlab_token", _rx(r"\bgl", r"pat-[A-Za-z0-9_-]{20,}")),
    ("npm_token", _rx(r"\bnp", r"m_[A-Za-z0-9]{36}\b")),
    ("pypi_token", _rx(r"\bpy", r"pi-[A-Za-z0-9_-]{50,}")),
    ("huggingface_token", _rx(r"\bh", r"f_[A-Za-z0-9]{30,}")),
    ("linear_key", _rx(r"\bli", r"n_(?:api|oauth)_[A-Za-z0-9]{32,}")),
    ("supabase_key", _rx(r"\bsb", r"p_[a-f0-9]{40}\b")),
    ("cloudflare_token", _rx(r"\bcf", r"at_[A-Za-z0-9_-]{30,}")),
    ("digitalocean_token", _rx(r"\bdo", r"[opr]_v1_[a-f0-9]{64}\b")),
    ("telegram_bot_token", _rx(r"\b\d{8,10}:A", r"A[A-Za-z0-9_-]{33}\b")),
    ("age_secret_key", _rx(r"\bAGE-SEC", r"RET-KEY-1[0-9A-Z]{58}\b")),
    ("azure_storage_key", _rx(r"(?i)\bAccount", r"Key=[A-Za-z0-9+/=]{20,}")),
]

# Context or validation dependent formats (raw and folded text only).
CONTEXT_PATTERNS = [
    ("bearer_token", _rx(r"(?i)\bbea", r"rer\s+[A-Za-z0-9._~+/=-]{16,}")),
    ("bearer_token", _rx(r"(?i)\bbea", r"rer\s+(?=[A-Za-z0-9._~+/-]*\d)[A-Za-z0-9._~+/-]{8,}=*")),
    ("basic_auth", _rx(r"(?i)\bauthoriz", r"ation\s*[:=]\s*[\"']?basic\s+[A-Za-z0-9+/]{8,}={0,2}")),
    ("db_url_credentials", _rx(r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql)",
                               r"://[^\s:@/]+:([^\s@/]+)@")),
    ("aws_secret_key", _rx(r"(?<![A-Za-z0-9/+=])(?=[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=]))(?=[a-z0-9/+]{0,39}[A-Z])",
                           r"(?=[A-Z0-9/+]{0,39}[a-z])(?=[A-Za-z/+]{0,39}[0-9])(?=[A-Za-z0-9]{0,39}[/+])[A-Za-z0-9/+]{40}")),
    ("eth_private_key", _rx(r"\b0x[a-fA-F0-9]{64}\b")),
    ("url_credentials", _rx(r"(?i)\b[a-z][a-z0-9+.-]*://[^\s:@/'\"]+", r":([^\s@/'\"]+)@")),
    ("basic_auth_cli", _rx(r"(?i)(?:^|[\s'\"\[,])(?:-u|--user)[\s'\",]+[^\s:'\"]+", r":([^\s'\"]{3,})")),
    ("mnemonic", _rx(r"(?i)\b(?:seed|mnemonic|recovery|wallet|secret|backup|bip-?39)\s+(?:phrase|words?)\b\W{0,6}",
                     r"(?:is|are|was|:|=)?\W{0,6}(?:[a-z]{3,8}[\s,]+){11,23}[a-z]{3,8}\b")),
    ("session_token", _rx(r"(?i)(?:\b|[?&;\s])(?:session_?id|sessid|sid|auth)", r"=([A-Za-z0-9%._-]{12,})")),
    ("card_number", _rx(r"(?<![\d.-])\d{4}([ -])\d{4}\1\d{4}\1\d{1,7}(?![\d.-])|(?<![\d.-])\d{4}([ -])\d{6}\2\d{4,5}(?![\d.-])")),
    ("iban", _rx(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b")),
]

_PARAM_NAMES = (
    "auth[_-]?token|access[_-]?token|refresh[_-]?token|id[_-]?token|"
    "api[_-]?key|apikey|client[_-]?secret|secret|password|passwd|"
    "signature|sig|bearer|token"
)
URL_SECRET_PARAM_RE = re.compile(
    r"(?i)(?:^|[?&#;/,\s'\"])(" + _PARAM_NAMES + r")=([^&#;\s'\"()]{6,})"
)
_PLACEHOLDER_RE = re.compile(
    r"(?i)^(?:x{3,}|\*{3,}|\.{3,}|<[^>]*>|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\{\{?[^}]*\}?\}|%\([^)]*\)s|"
    r"your[_-].*|example.*|placeholder.*|changeme.*|redacted.*|dummy.*|sample.*|fake.*|"
    r"none|null|nil|true|false|password|secret|token)$"
)

# Hardcoded credential assignment: key = "value" / "key": "value" / key: value
_QUOTED_ASSIGN_RE = re.compile(
    r"(?<![\w.-])([A-Za-z_][\w.-]*)[\"']?\s*(?::=|=>|:|=)\s*(?:[rRbBuU]{1,2})?([\"'])([^\"'\n]{8,})\2"
)
_CONFIG_ASSIGN_RE = re.compile(
    r"^\s*(?:export\s+)?[\"']?([A-Za-z_][\w.-]*)[\"']?\s*[:=]\s*(.+?)\s*$"
)
_PROSE_SECRET_RE = re.compile(
    r"(?i)\b(?:pass" r"word|passwd|passcode|passphrase|secret|api[ _-]?key)\s+(?:is|was|reads|equals)\s+"
    r"[\"']?(?=[^\s\"']*[\d!@#$%^&*_+=-])[^\s\"']{6,}"
)
_PROSE_LETTERS_RE = re.compile(
    r"(?i)\b(?:pass" r"word|passwd|passcode|passphrase)\s+(?:is|was|reads|equals)\s+[\"']?"
    r"(?!(?:incorrect|required|expired|invalid|missing|changed|protected|correct|wrong|strong|weak|"
    r"different|optional|unknown|disabled|enabled|encrypted|hashed|stored|secure|insecure|compromised|"
    r"available|necessary|mandatory|rotated|reset|empty|blank|generated|managed|never|always|only|"
    r"provided|supplied|sent|shown|hidden|masked|redacted|configured|loaded|read|kept|held)\b)[A-Za-z]{8,}\b"
)
_BARE_CARD_RE = re.compile(r"(?<![\d.-])\d{13,19}(?![\d.-])")
_SECRET_SEGMENTS = {"pass" "word", "passwd", "pwd", "passphrase", "secret", "token", "apikey",
                    "credential", "credentials"}
_SECRET_BIGRAMS = {("api", "key"), ("access", "key"), ("private", "key"), ("secret", "key"),
                   ("client", "secret"), ("signing", "key"), ("encryption", "key"), ("master", "key")}
_EXEMPT_KEY_SUFFIX = {"name", "id", "path", "file", "env", "var", "ref", "arn", "url", "uri", "endpoint",
                      "type", "field", "header", "ttl", "length", "len", "size", "count", "limit", "max",
                      "min", "mode", "version", "enabled", "required", "prefix", "label", "hint", "help",
                      "prompt", "message", "msg", "pattern", "regex", "kind", "dir",
                      "location", "format", "policy", "expiry", "expires", "timeout", "names"}
_CAMEL_1 = re.compile(r"([a-z0-9])([A-Z])")
_CAMEL_2 = re.compile(r"([A-Z]+)([A-Z][a-z])")
_JOIN_CONCAT_RE = re.compile(r"[\"']\s*\+?\s*[rRbBuUfF]{0,2}[\"']")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")


def split_ident(name):
    """Split an identifier into lowercase segments (snake, kebab, dotted, camelCase)."""
    n = _CAMEL_2.sub(r"\1_\2", _CAMEL_1.sub(r"\1_\2", name))
    return [p for p in re.split(r"[_.\-]+", n.lower()) if p]


def is_secret_key(name):
    segs = split_ident(name)
    if not segs or segs[-1] in _EXEMPT_KEY_SUFFIX:
        return False
    if any(s in _SECRET_SEGMENTS for s in segs):
        return True
    return any(pair in _SECRET_BIGRAMS for pair in zip(segs, segs[1:]))


def looks_secret_value(v):
    v = v.strip().strip(",;").strip("\"'")
    if len(v) < 8 or re.search(r"\s", v):
        return False
    if _PLACEHOLDER_RE.match(v):
        return False
    if any(c in v for c in "{}$<>") or "%s" in v or "%(" in v:
        return False
    if v.isdigit() or len(set(v)) <= 2:
        return False
    if re.match(r"^[A-Z][A-Z0-9_]*$", v):  # an environment variable name
        return False
    if re.match(r"^[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)+$", v):  # dotted reference
        return False
    if v.startswith(("/", "./", "../", "~/")) or re.match(r"^[a-z][a-z0-9+.-]*://[^@]*$", v):
        return False
    low = v.lower()
    if low.startswith(("test", "example", "dummy", "sample", "fake", "placeholder", "changeme", "your")):
        return False
    return True


def _luhn(digits):
    d = [int(c) for c in re.sub(r"\D", "", digits)]
    if not 13 <= len(d) <= 19:
        return False
    total = 0
    for i, n in enumerate(reversed(d)):
        if i % 2:
            n *= 2
            if n > 9:
                n -= 9
        total += n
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


def _context_ok(kind, m, text):
    if kind == "card_number":
        return _luhn(m.group(0))
    if kind == "iban":
        return _iban(m.group(0))
    if kind == "db_url_credentials":
        pw = m.group(1)
        return not (_PLACEHOLDER_RE.match(pw) or any(c in pw for c in "{}$<>") or pw.lower() in {"pass", "pw"})
    if kind == "aws_secret_key":
        return "aws" in text.lower() or "secret" in text.lower()
    if kind == "eth_private_key":
        # 1.1.1: flagged without key context (shared table parity); transaction, block and topic hashes stay clean
        return re.search(r"(?i)\b(?:tx|txn|transaction|block|topic|hash|digest|sha256|keccak)\w*", text) is None \
            or re.search(r"(?i)private|secret|wallet|mnemonic|signer", text) is not None
    if kind in ("url_credentials", "basic_auth_cli", "session_token"):
        val = m.group(1)
        return not (_PLACEHOLDER_RE.match(val) or any(c in val for c in "{}$<>") or
                    val.lower() in {"pass", "pw", "password", "secret", "token"})
    return True


# 1.1.1: token secrets split by dots, middle dots or pipes (sk_live_51H.abc.def); dotted formats excluded
_DOT_KINDS_SKIP = {"jwt", "sendgrid_key", "discord_token", "slack_webhook", "discord_webhook", "private_key",
                   "telegram_bot_token", "azure_storage_key"}
_DOT_RUN_RE = re.compile(r"(?<![A-Za-z0-9_+/=-])[A-Za-z0-9_+/=-]+(?:[.\u00b7|][A-Za-z0-9_+/=-]+)+")
_DOT_SEP_RE = re.compile(r"[.\u00b7|]")


def _dot_split_hits(text):
    hits = set()
    for run in _DOT_RUN_RE.finditer(text):
        chunk = run.group(0)
        joined = _DOT_SEP_RE.sub("", chunk)
        if len(joined) < 12:
            continue
        for kind, rx in TOKEN_PATTERNS:
            if kind in _DOT_KINDS_SKIP:
                continue
            m = rx.match(joined)
            if m and m.end() >= 12 and _DOT_SEP_RE.search(chunk[:m.end() + chunk[:m.end()].count(".") + 2]):
                hits.add(kind + "_dot_split")
                break
    return hits


def _token_hits(text, suffix=""):
    return {kind + suffix for kind, rx in TOKEN_PATTERNS if rx.search(text)}


def _b64_hits(text):
    hits = set()
    for tok in _B64_TOKEN_RE.findall(text)[:20]:
        raw = tok.replace("-", "+").replace("_", "/").rstrip("=")
        raw += "=" * (-len(raw) % 4)
        try:
            dec = base64.b64decode(raw, validate=True).decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        if dec and sum(32 <= ord(c) < 127 for c in dec) >= 0.9 * len(dec):
            hits |= _token_hits(dec, "_base64")
    return hits


def _secret_hits(text, kinds=("token", "context", "assign")):
    hits = set()
    if "token" in kinds:
        hits |= _token_hits(text)
    if "context" in kinds:
        for kind, rx in CONTEXT_PATTERNS:
            for m in rx.finditer(text):
                if _context_ok(kind, m, text):
                    hits.add(kind)
                    break
        for m in URL_SECRET_PARAM_RE.finditer(text):
            if not _PLACEHOLDER_RE.match(m.group(2)) and not any(c in m.group(2) for c in "{}$<>"):
                hits.add("url_secret_param")
    if "assign" in kinds:
        for m in _QUOTED_ASSIGN_RE.finditer(text):
            if is_secret_key(m.group(1)) and looks_secret_value(m.group(3)):
                hits.add("credential_assignment")
    return hits


SHELL_HEADS = ("sh", "bash", "zsh", "dash", "ksh", "sh.exe", "bash.exe")
FETCH_WORD_RE = re.compile(r"(?i)(?:^|[\s;&|(])(?:curl|wget)(?:\.exe)?\s")


def _const_text(node):
    """1.1.1: constant text of an argv element; dynamic parts become a placeholder token."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _const_text(node.left) + _const_text(node.right)
    if isinstance(node, ast.JoinedStr):
        return "".join(_const_text(v) if isinstance(v, ast.Constant) else "X" for v in node.values)
    return "X"


def scan_line_secrets(line, style="code"):
    """Scan raw, folded, percent-decoded, joined, and base64-decoded variants of a line.

    style "config" adds unquoted key: value credentials; style "doc" adds prose disclosures.
    """
    variants = [line]
    if not line.isascii():
        variants.append(fold_confusables(line))
    if "%" in line:
        for decoded in percent_decode_passes(line):
            variants.append(decoded)
            variants.append(fold_confusables(decoded))
    hits = set()
    for v in variants:
        hits |= _secret_hits(v)
    joined = _JOIN_CONCAT_RE.sub("", line)
    if joined != line:
        hits |= _token_hits(joined)
    hits |= _b64_hits(line)
    hits |= _dot_split_hits(line)
    if style != "config":
        # 1.1.1: unquoted YAML/INI style credential (api_key: A1b2C3...) embedded in docs, notebooks or code
        # files; the value must mix letters and digits and be at least 12 characters with no spaces
        m = _CONFIG_ASSIGN_RE.match(line.lstrip(" -"))
        if m and is_secret_key(m.group(1)):
            val = m.group(2).split(" #")[0].strip().strip("\"'")
            if len(val) >= 12 and re.search(r"[A-Za-z]", val) and re.search(r"\d", val) and \
                    re.fullmatch(r"[A-Za-z0-9_+/=.\-]+", val) and looks_secret_value(val):
                hits.add("credential_assignment")
    if style == "config":
        m = _CONFIG_ASSIGN_RE.match(line)
        if m and is_secret_key(m.group(1)):
            val = m.group(2).split(" #")[0]
            if looks_secret_value(val):
                hits.add("credential_assignment")
    if style == "doc" or line.lstrip().startswith(("#", "//")):
        if _PROSE_SECRET_RE.search(line) or _PROSE_LETTERS_RE.search(line):
            hits.add("prose_secret")
    if style == "doc" and any(_luhn(m.group(0)) for m in _BARE_CARD_RE.finditer(line)):
        hits.add("card_number")
    return hits


# --------------------------------------------------------------------------
# Python AST analysis
# --------------------------------------------------------------------------

BUILTIN_NAMES = {"eval", "exec", "open", "getattr", "__import__", "globals", "vars", "locals", "input"}
DYN_DANGER = {"eval", "exec", "__import__", "system", "popen", "spawn", "getoutput", "getstatusoutput",
              "create_subprocess_shell", "execl", "execle", "execlp", "execlpe", "execv", "execve",
              "execvp", "execvpe", "spawnl", "spawnle", "spawnlp", "spawnv", "spawnve", "spawnvp",
              "startfile"}
DANGER_MODULES = {"builtins", "os", "posix", "nt", "subprocess", "pty", "importlib", "commands", "sys.modules"}

CALL_CODES = {
    "os.system": "OS_SYSTEM", "posix.system": "OS_SYSTEM", "nt.system": "OS_SYSTEM",
    "os.popen": "OS_POPEN", "posix.popen": "OS_POPEN",
    "asyncio.create_subprocess_shell": "SHELL_EXEC", "subprocess.getoutput": "SHELL_EXEC",
    "subprocess.getstatusoutput": "SHELL_EXEC", "commands.getoutput": "SHELL_EXEC",
    "commands.getstatusoutput": "SHELL_EXEC",
    "pty.spawn": "PTY_SPAWN",
    # 1.1.1: process replacement and spawn family
    "os.execl": "PROCESS_EXEC", "os.execle": "PROCESS_EXEC", "os.execlp": "PROCESS_EXEC",
    "os.execlpe": "PROCESS_EXEC", "os.execv": "PROCESS_EXEC", "os.execve": "PROCESS_EXEC",
    "os.execvp": "PROCESS_EXEC", "os.execvpe": "PROCESS_EXEC", "os.spawnl": "PROCESS_EXEC",
    "os.spawnle": "PROCESS_EXEC", "os.spawnlp": "PROCESS_EXEC", "os.spawnlpe": "PROCESS_EXEC",
    "os.spawnv": "PROCESS_EXEC", "os.spawnve": "PROCESS_EXEC", "os.spawnvp": "PROCESS_EXEC",
    "os.spawnvpe": "PROCESS_EXEC", "os.posix_spawn": "PROCESS_EXEC", "os.posix_spawnp": "PROCESS_EXEC",
    "posix.execv": "PROCESS_EXEC", "posix.execve": "PROCESS_EXEC", "os.startfile": "PROCESS_EXEC",
    "builtins.eval": "EVAL", "builtins.exec": "EXEC",
}
CODE_MESSAGES = {
    "OS_SYSTEM": "runs a shell string; use subprocess with an argv list",
    "OS_POPEN": "runs a shell string; use subprocess with an argv list",
    "SHELL_EXEC": "runs a shell string; use an argv list with shell=False",
    "PTY_SPAWN": "spawns a process on a pseudo terminal; use subprocess with an argv list and review the input",
    "PROCESS_EXEC": "replaces or spawns a process directly; use subprocess with a fixed argv list and review every input",
    "EVAL": "executes dynamic code; use a safe parser such as ast.literal_eval or json",
    "EXEC": "executes dynamic code; remove it or use a safe parser",
}
PICKLE_MODS = {"pickle", "cPickle", "_pickle", "cloudpickle"}
DESER_CALLS = {"marshal.load", "marshal.loads", "dill.load", "dill.loads", "dill.Unpickler", "shelve.open",
               "jsonpickle.decode", "jsonpickle.loads", "yaml.unsafe_load", "yaml.unsafe_load_all",
               "pandas.read_pickle"}
SAFE_YAML_LOADERS = {"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"}
XML_SINKS = {
    "xml.etree.ElementTree.parse", "xml.etree.ElementTree.fromstring", "xml.etree.ElementTree.iterparse",
    "xml.etree.ElementTree.XML", "xml.etree.ElementTree.fromstringlist",
    "xml.etree.cElementTree.parse", "xml.etree.cElementTree.fromstring", "xml.etree.cElementTree.iterparse",
    "xml.etree.cElementTree.XML", "xml.dom.minidom.parse", "xml.dom.minidom.parseString",
    "xml.dom.pulldom.parse", "xml.dom.pulldom.parseString", "xml.sax.parse", "xml.sax.parseString",
    "xml.sax.make_parser", "xml.dom.expatbuilder.parse", "xml.dom.expatbuilder.parseString",
}
LXML_SINKS = {"lxml.etree.parse", "lxml.etree.fromstring", "lxml.etree.XML", "lxml.etree.iterparse",
              "lxml.etree.fromstringlist"}
SQL_METHODS = {"execute", "executemany", "executescript", "raw", "read_sql", "read_sql_query", "mogrify"}
SQL_FUNCS = {"sqlalchemy.text", "sqlalchemy.sql.text", "sqlalchemy.sql.expression.text"}
HTTP_FUNCS = set()
for _m in ("requests", "requests.api", "httpx"):
    for _verb in ("get", "post", "put", "patch", "delete", "head", "options", "request", "stream"):
        HTTP_FUNCS.add(_m + "." + _verb)
HTTP_FUNCS |= {"urllib.request.urlopen", "urllib.request.Request", "urllib.request.urlretrieve",
               "aiohttp.request", "http.client.HTTPConnection", "http.client.HTTPSConnection",
               "urllib3.request"}
HTTP_CLIENTS = {"requests.Session", "requests.session", "httpx.Client", "httpx.AsyncClient",
                "aiohttp.ClientSession", "urllib3.PoolManager"}
HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head", "options", "request", "stream", "urlopen"}
PATH_SINKS = {"builtins.open", "io.open", "os.open", "codecs.open", "os.path.join", "pathlib.Path",
              "pathlib.PurePath", "pathlib.PosixPath", "flask.send_file", "os.remove", "os.unlink",
              "os.listdir", "shutil.copy", "shutil.copyfile", "shutil.move", "shutil.rmtree", "aiofiles.open"}
WEAK_HASHES = {"md5", "sha1", "md4", "md5-sha1", "ripemd160"}
WEAK_CIPHER_MODULES = {"DES", "DES3", "ARC4", "ARC2", "Blowfish", "CAST"}
WEAK_CIPHER_ALGOS = {"TripleDES", "ARC4", "Blowfish", "IDEA", "CAST5", "SEED"}
RANDOM_FUNCS = {"random", "randint", "choice", "choices", "randrange", "getrandbits", "sample", "uniform",
                "shuffle", "randbytes"}
SECRETISH = {"token", "secret", "password", "passwd", "pwd", "passphrase", "nonce", "salt", "otp", "pin",
             "csrf", "xsrf", "apikey", "sessionid", "iv", "credential", "credentials", "totp", "hotp"}
KEY_QUALIFIERS = {"api", "secret", "private", "signing", "encryption", "master", "session", "aes", "hmac",
                  "crypto", "access", "generate", "gen", "new", "make", "random"}


def _secretish(ident):
    segs = split_ident(ident)
    if set(segs) & SECRETISH:
        return True
    return "key" in segs and (segs == ["key"] or bool(set(segs) & KEY_QUALIFIERS))
TAINT_ATTRS = {"args", "form", "values", "GET", "POST", "json", "data", "files", "FILES", "params",
               "query_params", "path_params", "cookies", "COOKIES", "headers", "META", "get_json",
               "query", "match_info", "body", "view_args"}
TAINT_ROOTS = {"request"}
CONTAIN_CALLS = {"commonpath", "is_relative_to", "secure_filename", "safe_join", "basename"}
URL_CHECK_CALLS = {"urlparse", "urlsplit", "ip_address", "ip_network"}

METADATA_RE = re.compile(
    r"(?i)(?:^|[/@\[\s'\"]|^\w+://)(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|"
    r"metadata\.goog|100\.100\.100\.200|fd00:ec2::254)(?:$|[:/\]\s'\"?#])"
)
INTERNAL_RE = re.compile(
    r"(?i)^(?:[a-z][a-z0-9+.-]*://)?(?:[^/@]*@)?(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|"
    r"169\.254(?:\.\d{1,3}){2}|\[?::1\]?|\[?fe80:[0-9a-f:%]*\]?)(?:$|[:/?#])"
)


def _slice(node):
    s = node.slice
    return s.value if s.__class__.__name__ == "Index" else s


def const_str(node):
    """Fold simple constant string expressions ('ev' + 'al', ''.join([...]), 'lave'[::-1])."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        a, b = const_str(node.left), const_str(node.right)
        return a + b if a is not None and b is not None else None
    if isinstance(node, ast.JoinedStr):
        parts = []
        for v in node.values:
            c = const_str(v)
            if c is None:
                return None
            parts.append(c)
        return "".join(parts)
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "join"
            and const_str(node.func.value) is not None and len(node.args) == 1
            and isinstance(node.args[0], (ast.List, ast.Tuple))):
        parts = [const_str(e) for e in node.args[0].elts]
        if all(p is not None for p in parts):
            return const_str(node.func.value).join(parts)
    if isinstance(node, ast.Subscript):
        base = const_str(node.value)
        sl = _slice(node)
        if base is not None and isinstance(sl, ast.Slice) and sl.lower is None and sl.upper is None:
            step = sl.step
            if isinstance(step, ast.UnaryOp) and isinstance(step.op, ast.USub) and \
                    isinstance(step.operand, ast.Constant) and step.operand.value == 1:
                return base[::-1]
    return None


def _strings_in(node):
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            yield sub.value


def _is_falsy_const(node):
    return isinstance(node, ast.Constant) and node.value in (False, 0, None) and node.value is not True


class PyAnalyzer:
    def __init__(self, tree, relpath):
        self.tree = tree
        self.rel = relpath
        self.findings = []
        self.parents = {}
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                self.parents[child] = parent
        self.alias = {}
        self.shadowed = set()
        self.assigns = {}
        self.client_names = set()
        self._collect()
        self._collect_aliases()
        self.dyn_sql = self._fixpoint(self._is_dyn_str)
        self.tainted = self._fixpoint(self._is_tainted)
        self.shell_dicts = self._shell_dict_names()
        self._scope_calls = {}

    # ---- collection -----------------------------------------------------
    def _collect(self):
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.asname:
                        self.alias[a.asname] = a.name
                    else:
                        top = a.name.split(".")[0]
                        self.alias.setdefault(top, top)
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                for a in node.names:
                    self.alias[a.asname or a.name] = node.module + "." + a.name
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self.shadowed.add(node.name)
            elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for t in targets:
                    if isinstance(t, ast.Name) and node.value is not None:
                        self.assigns.setdefault(t.id, []).append(node)
                        if not isinstance(node, ast.AugAssign):
                            self.shadowed.add(t.id)
                        if isinstance(node.value, ast.Call) and self.qualname(node.value.func) in HTTP_CLIENTS:
                            self.client_names.add(t.id)
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if isinstance(item.optional_vars, ast.Name) and isinstance(item.context_expr, ast.Call) \
                            and self.qualname(item.context_expr.func) in HTTP_CLIENTS:
                        self.client_names.add(item.optional_vars.id)

    def _collect_aliases(self):
        """1.1.1: plain variable aliases (ev = eval, ex = exec, sp = subprocess, run = os.system,
        g = getattr(os, 'system')). A name bound only to one resolvable callable or module takes its
        qualified name, so calls through the alias are checked like direct calls."""
        for _ in range(3):
            changed = False
            for name, nodes in self.assigns.items():
                if name in self.alias or any(isinstance(n, ast.AugAssign) for n in nodes):
                    continue
                quals = set()
                for n in nodes:
                    v = n.value
                    if isinstance(v, (ast.Name, ast.Attribute)) or (isinstance(v, ast.Call) and self.qualname(v.func) in (
                            "builtins.getattr", "importlib.import_module", "builtins.__import__")):
                        quals.add(self.qualname(v))
                    else:
                        quals.add(None)
                if len(quals) == 1:
                    q = quals.pop()
                    root = q.split(".")[0] if q else ""
                    if q and q != name and (q.startswith("builtins.") or root in DANGER_MODULES or root in (
                            "ctypes", "pickle", "marshal", "dill", "yaml", "shelve", "cPickle", "_pickle")):
                        self.alias[name] = q
                        changed = True
            if not changed:
                break

    def _ctypes_origin(self, node, depth=0):
        """1.1.1: True when node is a ctypes library handle (ctypes.CDLL(...), ctypes.cdll.x, a name bound to one)."""
        if depth > 4 or node is None:
            return False
        if isinstance(node, ast.Call):
            q = self.qualname(node.func) or ""
            return q.startswith("ctypes.") or self._ctypes_origin(getattr(node.func, "value", None), depth + 1)
        if isinstance(node, ast.Attribute):
            q = self.qualname(node) or ""
            return q.startswith("ctypes.") or self._ctypes_origin(node.value, depth + 1)
        if isinstance(node, ast.Name):
            q = self.qualname(node) or ""
            if q.startswith("ctypes."):
                return True
            return any(self._ctypes_origin(n.value, depth + 1) for n in self.assigns.get(node.id, [])
                       if not isinstance(n, ast.AugAssign))
        return False

    def _fixpoint(self, pred):
        """Return a set of (scope, name) pairs whose assignments satisfy pred."""
        marked = set()
        for _ in range(3):
            before = len(marked)
            for name, nodes in self.assigns.items():
                for n in nodes:
                    scope = self._scope(n)
                    view = self._names_view(marked, scope)
                    if isinstance(n, ast.AugAssign) and pred == self._is_dyn_str:
                        if isinstance(n.op, ast.Add) and not isinstance(n.value, ast.Constant):
                            marked.add((scope, name))
                    elif pred(n.value, view):
                        marked.add((scope, name))
            if len(marked) == before:
                break
        return marked

    def _names_view(self, marked, scope):
        """Names visible as marked inside scope: its own marks plus module-level marks."""
        return {name for (s, name) in marked if s is scope or s is self.tree}

    def _shell_dict_names(self):
        names = set()
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Name) and self._dict_has_shell(node.value):
                        names.add(t.id)
                    if isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name) \
                            and const_str(_slice(t)) == "shell" and not _is_falsy_const(node.value):
                        names.add(t.value.id)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and node.func.attr in ("update", "setdefault") and isinstance(node.func.value, ast.Name):
                if any(k.arg == "shell" and not _is_falsy_const(k.value) for k in node.keywords) or (
                        node.args and const_str(node.args[0]) == "shell"
                        and (len(node.args) < 2 or not _is_falsy_const(node.args[1]))) or (
                        node.args and self._dict_has_shell(node.args[0])):
                    names.add(node.func.value.id)
        return names

    def _dict_has_shell(self, node):
        if isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if k is not None and const_str(k) == "shell" and not _is_falsy_const(v):
                    return True
        if isinstance(node, ast.Call) and self.qualname(node.func) in ("builtins.dict", "dict"):
            return any(k.arg == "shell" and not _is_falsy_const(k.value) for k in node.keywords)
        return False

    # ---- name resolution --------------------------------------------------
    def qualname(self, node):
        if isinstance(node, ast.Name):
            if node.id in self.alias:
                return self.alias[node.id]
            if node.id == "__builtins__":
                return "builtins"
            if node.id in BUILTIN_NAMES or node.id == "dict":
                return node.id if node.id in self.shadowed else "builtins." + node.id
            return node.id
        if isinstance(node, ast.Attribute):
            base = self.qualname(node.value)
            return base + "." + node.attr if base else None
        if isinstance(node, ast.Call):
            fq = self.qualname(node.func)
            if fq in ("importlib.import_module", "builtins.__import__") and node.args:
                return const_str(node.args[0])
            if fq == "builtins.getattr" and len(node.args) >= 2:
                attr = const_str(node.args[1])
                base = self.qualname(node.args[0])
                if attr and base:
                    return base + "." + attr
            return None
        if isinstance(node, ast.Subscript):
            base = self.qualname(node.value)
            key = const_str(_slice(node))
            if base == "sys.modules" and key:
                return key
            if key and (base == "builtins" or (base and base.endswith(".__dict__"))):
                return (base[:-len(".__dict__")] if base.endswith(".__dict__") else base) + "." + key
            if key and isinstance(node.value, ast.Call) and \
                    self.qualname(node.value.func) in ("builtins.globals", "builtins.vars", "builtins.locals"):
                if not node.value.args:
                    return "builtins." + key
                inner = self.qualname(node.value.args[0])
                return inner + "." + key if inner else None
        return None

    # ---- predicates -------------------------------------------------------
    def _is_dyn_str(self, node, names):
        if isinstance(node, ast.JoinedStr):
            return any(isinstance(v, ast.FormattedValue) for v in node.values)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            left = node.left
            return (isinstance(left, ast.Constant) and isinstance(left.value, str)) or isinstance(left, ast.JoinedStr)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            leaves = list(self._add_leaves(node))
            has_str = any(isinstance(l, ast.JoinedStr) or (isinstance(l, ast.Constant) and isinstance(l.value, str))
                          for l in leaves)
            has_dyn = any(not isinstance(l, ast.Constant) for l in leaves)
            return has_str and has_dyn or any(self._is_dyn_str(l, names) for l in leaves)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format" \
                and isinstance(node.func.value, (ast.Constant, ast.JoinedStr)) and (node.args or node.keywords):
            return True
        if isinstance(node, ast.Name):
            return node.id in names
        return False

    def _add_leaves(self, node):
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            yield from self._add_leaves(node.left)
            yield from self._add_leaves(node.right)
        else:
            yield node

    def _is_tainted(self, node, names):
        for sub in ast.walk(node):
            if isinstance(sub, ast.Name) and sub.id in names:
                return True
            if isinstance(sub, ast.Attribute) and sub.attr in TAINT_ATTRS:
                root = sub.value
                while isinstance(root, ast.Attribute):
                    root = root.value
                if isinstance(root, ast.Name) and root.id in TAINT_ROOTS:
                    return True
        return False

    def _scope(self, node):
        cur = self.parents.get(node)
        while cur is not None and not isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            cur = self.parents.get(cur)
        return cur or self.tree

    def _calls_in_scope(self, node):
        scope = self._scope(node)
        if scope not in self._scope_calls:
            names = set()
            for sub in ast.walk(scope):
                if isinstance(sub, ast.Call):
                    f = sub.func
                    names.add(f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", ""))
            self._scope_calls[scope] = names
        return self._scope_calls[scope]

    def _secret_context(self, node):
        cur = node
        while cur is not None and not isinstance(cur, ast.stmt):
            if isinstance(cur, ast.keyword) and cur.arg and _secretish(cur.arg):
                return True
            cur = self.parents.get(cur)
        if isinstance(cur, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            targets = cur.targets if isinstance(cur, ast.Assign) else [cur.target]
            for t in targets:
                for sub in ast.walk(t):
                    ident = sub.id if isinstance(sub, ast.Name) else getattr(sub, "attr", None)
                    if ident and _secretish(ident):
                        return True
        scope = self._scope(node)
        name = getattr(scope, "name", "")
        return bool(name and _secretish(name))

    def _shell_value_unsafe(self, value):
        if _is_falsy_const(value):
            return False
        if isinstance(value, ast.Name) and value.id in self.assigns:
            vals = [n.value for n in self.assigns[value.id]]
            if all(_is_falsy_const(v) for v in vals):
                return False
        return True

    # ---- reporting ----------------------------------------------------------
    def add(self, code, node, msg):
        self.findings.append({"code": code, "path": self.rel, "line": getattr(node, "lineno", 0), "message": msg})

    def run(self):
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call):
                self._check_call(node)
            elif isinstance(node, ast.Subscript):
                key = const_str(_slice(node))
                if key in DYN_DANGER:
                    q = self.qualname(node.value)
                    if q == "builtins" or (q and q.endswith(".__dict__")) or (
                            isinstance(node.value, ast.Call) and self.qualname(node.value.func)
                            in ("builtins.globals", "builtins.vars", "builtins.locals")):
                        self.add("DYNAMIC_EXEC", node, "dynamic lookup of '" + key
                                 + "' through a namespace subscript; call nothing resolved by name")
            elif isinstance(node, ast.Attribute):
                if node.attr == "MODE_ECB":
                    self.add("WEAK_CIPHER", node, "ECB mode leaks plaintext patterns; use AES-GCM or ChaCha20-Poly1305")
                elif self.qualname(node) == "ssl.CERT_NONE":
                    self.add("TLS_VERIFY_DISABLED", node, "ssl.CERT_NONE disables certificate verification")
            elif isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Attribute) and t.attr == "check_hostname" and _is_falsy_const(node.value):
                        self.add("TLS_VERIFY_DISABLED", node, "check_hostname = False disables hostname verification")
        return self.findings

    def _check_call(self, node):
        f = node.func
        q = self.qualname(f)
        last = q.rsplit(".", 1)[-1] if q else (f.attr if isinstance(f, ast.Attribute) else "")
        kw = {k.arg: k.value for k in node.keywords if k.arg}

        # command injection: shell=
        if "shell" in kw and self._shell_value_unsafe(kw["shell"]):
            self.add("SHELL_TRUE", node, "call passes shell= that is not a literal False; use an argv list with shell=False")
        for k in node.keywords:
            if k.arg is None and (self._dict_has_shell(k.value) or (
                    isinstance(k.value, ast.Name) and k.value.id in self.shell_dicts)):
                self.add("SHELL_TRUE", node, "kwargs unpacking sets shell=True; use an argv list with shell=False")

        if q in CALL_CODES:
            code = CALL_CODES[q]
            self.add(code, node, q.split(".", 1)[-1] + "() " + CODE_MESSAGES[code])

        # 1.1.1: libc system/popen/exec through ctypes
        if isinstance(f, ast.Attribute) and f.attr in ("system", "popen", "execv", "execve", "execvp", "execl",
                                                       "execlp", "posix_spawn", "_popen", "_wsystem") \
                and self._ctypes_origin(f.value):
            self.add("CTYPES_EXEC", node, "ctypes " + f.attr + "() runs a command through libc; use subprocess "
                     "with an argv list and shell=False")

        # 1.1.1: argv lists that fetch over the network or wrap a fetch-and-run shell string
        if last in ("run", "call", "check_call", "check_output", "Popen", "create_subprocess_exec") or \
                (q in CALL_CODES and CALL_CODES[q] == "PROCESS_EXEC"):
            for a in list(node.args[:2]) + [kw[k] for k in ("args",) if k in kw]:
                if isinstance(a, (ast.List, ast.Tuple)) and a.elts:
                    items = [_const_text(e) for e in a.elts]
                    head = os.path.basename(items[0]).lower()
                    if head in ("curl", "wget", "curl.exe", "wget.exe") or (
                            head in SHELL_HEADS and "-c" in items[1:3] and
                            any(FETCH_WORD_RE.search(t) for t in items[1:])):
                        self.add("NETWORK_FETCH_EXEC", node, head + " runs from an argv list; pin the URL, verify a "
                                 "checksum, and never execute what it downloads")
                    if any(rx.search(t) for t in items for rx in CURL_PIPE_RULES):
                        self.add("CURL_PIPE_SHELL", node, "argv runs downloaded content through a shell or "
                                 "interpreter; download, verify a checksum, then run")
                elif isinstance(a, ast.Constant) and isinstance(a.value, str) and \
                        os.path.basename(a.value).lower() in ("curl", "wget") and q and q.startswith("os."):
                    self.add("NETWORK_FETCH_EXEC", node, a.value + " runs through " + q + "; pin the URL and verify a checksum")

        # dynamic code lookups
        if q == "builtins.getattr" and len(node.args) >= 2:
            attr = const_str(node.args[1])
            target = self.qualname(node.args[0])
            if attr in DYN_DANGER:
                self.add("DYNAMIC_EXEC", node, "getattr() resolves '" + attr + "' dynamically; call nothing resolved by name")
            elif attr is None and target in DANGER_MODULES:
                self.add("DYNAMIC_EXEC", node, "getattr() with a computed name on " + target + "; use an explicit allowlist")

        # deserialization
        if q and q.split(".")[0] in PICKLE_MODS and last in ("load", "loads", "Unpickler"):
            self.add("PICKLE_LOAD", node, q + "() can execute code on untrusted data; use json or another safe format")
        elif q in DESER_CALLS:
            self.add("UNSAFE_DESERIALIZE", node, q + "() can execute code on untrusted data; use json or yaml.safe_load")
        elif q in ("yaml.load", "yaml.load_all"):
            loader = kw.get("Loader") or (node.args[1] if len(node.args) > 1 else None)
            lq = self.qualname(loader) if loader is not None else None
            if not lq or lq.rsplit(".", 1)[-1] not in SAFE_YAML_LOADERS:
                self.add("UNSAFE_DESERIALIZE", node, q + "() without SafeLoader can build arbitrary objects; use yaml.safe_load")
        elif q == "numpy.load" and "allow_pickle" in kw and not _is_falsy_const(kw["allow_pickle"]):
            self.add("UNSAFE_DESERIALIZE", node, "numpy.load(allow_pickle=True) can execute code; keep allow_pickle=False")
        elif q == "torch.load" and not (isinstance(kw.get("weights_only"), ast.Constant) and kw["weights_only"].value is True):
            self.add("UNSAFE_DESERIALIZE", node, "torch.load() without weights_only=True unpickles arbitrary objects")

        # XXE
        if q in XML_SINKS:
            self.add("XXE_PARSER", node, q + "() is unsafe on untrusted XML; use defusedxml")
        elif q in LXML_SINKS and "parser" not in kw and len(node.args) < 2:
            self.add("XXE_PARSER", node, q + "() without a hardened parser; pass XMLParser(resolve_entities=False, no_network=True) or use defusedxml")
        elif q == "lxml.etree.XMLParser":
            re_kw = kw.get("resolve_entities")
            if not (isinstance(re_kw, ast.Constant) and re_kw.value is False):
                self.add("XXE_PARSER", node, "lxml XMLParser without resolve_entities=False expands external entities")

        # SQL injection
        is_sql = (isinstance(f, ast.Attribute) and f.attr in SQL_METHODS) or q in SQL_FUNCS
        if is_sql:
            arg = node.args[0] if node.args else kw.get("sql") or kw.get("query") or kw.get("statement")
            if arg is not None and self._is_dyn_str(arg, self._names_view(self.dyn_sql, self._scope(node))):
                self.add("SQL_INJECTION", node, "SQL built from formatted or concatenated strings; use parameterized queries")

        # SSRF
        for text in _strings_in(node):
            if METADATA_RE.search(text):
                self.add("SSRF_METADATA", node, "request targets a cloud metadata endpoint; block link-local and metadata hosts")
                break
        is_http = q in HTTP_FUNCS or (isinstance(f, ast.Attribute) and f.attr in HTTP_VERBS
                                     and isinstance(f.value, ast.Name) and f.value.id in self.client_names)
        if is_http:
            url = kw.get("url")
            if url is None and node.args:
                url = node.args[1] if last == "request" and len(node.args) > 1 else node.args[0]
            if url is not None:
                first = const_str(url)
                if first is None:
                    lead = next(self._add_leaves(url))
                    if isinstance(lead, ast.JoinedStr) and lead.values:
                        lead = lead.values[0]
                    if isinstance(lead, ast.Constant) and isinstance(lead.value, str):
                        first = lead.value
                if first and INTERNAL_RE.search(first) and not METADATA_RE.search(first):
                    self.add("SSRF_INTERNAL", node, "request targets a loopback or link-local host; allowlist outbound hosts")
                if self._is_tainted(url, self._names_view(self.tainted, self._scope(node))) and not (self._calls_in_scope(node) & URL_CHECK_CALLS or any(
                        "allow" in c.lower() or "valid" in c.lower() for c in self._calls_in_scope(node))):
                    self.add("SSRF_USER_URL", node, "request URL comes from user input with no visible scheme and host validation")

        # XSS
        if last in ("mark_safe", "Markup", "SafeString") and node.args and const_str(node.args[0]) is None:
            self.add("XSS_SINK", node, last + "() on dynamic input bypasses autoescaping; escape or use format_html")
        if last == "Environment" and "autoescape" in kw and _is_falsy_const(kw["autoescape"]):
            self.add("XSS_SINK", node, "template Environment(autoescape=False); enable autoescape or select_autoescape")

        # path traversal
        if q in PATH_SINKS:
            args = list(node.args) + [k.value for k in node.keywords]
            if any(re.search(r"\.\.[/\\]", s or "") for s in (const_str(a) for a in args)):
                self.add("PATH_TRAVERSAL", node, "literal parent traversal in a file path; resolve against a fixed root")
            elif any(self._is_tainted(a, self._names_view(self.tainted, self._scope(node))) for a in args) and not (
                    self._calls_in_scope(node) & CONTAIN_CALLS
                    or {"startswith"} <= self._calls_in_scope(node) and (
                        self._calls_in_scope(node) & {"resolve", "realpath", "abspath"})):
                self.add("PATH_TRAVERSAL", node, "user input reaches a file path with no resolve() plus root containment check")

        # weak crypto and randomness
        if q in ("hashlib.md5", "hashlib.sha1") or (q == "hashlib.new" and node.args and
                                                    (const_str(node.args[0]) or "").lower() in WEAK_HASHES):
            ufs = kw.get("usedforsecurity")
            if not (isinstance(ufs, ast.Constant) and ufs.value is False):
                self.add("WEAK_HASH", node, "MD5/SHA-1 are broken for security use; use SHA-256+ or pass usedforsecurity=False")
        if q:
            parts = q.split(".")
            if len(parts) >= 2 and parts[-1] == "new" and parts[-2] in WEAK_CIPHER_MODULES and \
                    any(p in ("Cipher", "Crypto", "Cryptodome") for p in parts):
                self.add("WEAK_CIPHER", node, parts[-2] + " is a weak cipher; use AES-GCM or ChaCha20-Poly1305")
            elif parts[-1] in WEAK_CIPHER_ALGOS and "algorithms" in parts:
                self.add("WEAK_CIPHER", node, parts[-1] + " is a weak cipher; use AES-GCM or ChaCha20-Poly1305")
            elif parts[-1] == "ECB" and "modes" in parts:
                self.add("WEAK_CIPHER", node, "ECB mode leaks plaintext patterns; use GCM")
        if q and q.startswith("random.") and last in RANDOM_FUNCS and self._secret_context(node):
            self.add("WEAK_RANDOM", node, "random." + last + "() is predictable; use the secrets module for tokens and keys")

        # transport security
        if "verify" in kw and _is_falsy_const(kw["verify"]) and kw["verify"].value is not None:
            self.add("TLS_VERIFY_DISABLED", node, "verify=False disables certificate verification")
        if q in ("ssl._create_unverified_context", "ssl._create_stdlib_context"):
            self.add("TLS_VERIFY_DISABLED", node, q + "() skips certificate verification")
        if "cert_reqs" in kw and ((const_str(kw["cert_reqs"]) or "").upper() == "CERT_NONE"):
            self.add("TLS_VERIFY_DISABLED", node, "cert_reqs CERT_NONE disables certificate verification")


def scan_python_ast(source, relpath):
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError) as exc:
        return [{
            "code": "PARSE_ERROR", "path": relpath,
            "line": getattr(exc, "lineno", 0) or 0,
            "message": "Python file could not be parsed; unsafe-call scan incomplete",
        }]
    return PyAnalyzer(tree, relpath).run()


# --------------------------------------------------------------------------
# Text rules for non-Python files
# --------------------------------------------------------------------------

PY_EXT = {".py", ".pyw", ".pyi"}
SHELL_EXT = {".sh", ".bash", ".zsh", ".ksh", ".dash"}
JS_EXT = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".html", ".htm", ".ejs", ".hbs",
          ".php", ".erb"}
TEMPLATE_EXT = {".html", ".htm", ".jinja", ".jinja2", ".j2", ".tmpl", ".djhtml"}
CODE_EXT = JS_EXT | TEMPLATE_EXT | SHELL_EXT | {".go", ".rb", ".java", ".kt", ".cs", ".rs", ".swift",
                                                ".scala", ".c", ".cc", ".cpp", ".h", ".ps1"}
DOC_EXT = {".md", ".markdown", ".txt", ".rst", ".adoc"}
CONFIG_EXT = {".env", ".ini", ".cfg", ".conf", ".toml", ".yaml", ".yml", ".properties", ".tfvars"}
BINARY_EXT = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".tif", ".tiff", ".pdf", ".zip",
              ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".whl", ".egg", ".so", ".dylib", ".dll",
              ".exe", ".bin", ".o", ".a", ".class", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4",
              ".mov", ".avi", ".wav", ".ogg", ".flac", ".webm", ".sqlite", ".db", ".parquet", ".pyc", ".pyo"}

XSS_RULES = [
    (re.compile(r"\.(?:inner|outer)HTML\s*\+?=(?!=)\s*(.*)$"), "innerHTML/outerHTML assignment; use textContent or a sanitizer"),
    (re.compile(r"\binsertAdjacentHTML\s*\("), "insertAdjacentHTML(); use textContent or a sanitizer"),
    (re.compile(r"\bdocument\.write(?:ln)?\s*\("), "document.write(); build DOM nodes with textContent"),
    (re.compile(r"\bdangerouslySetInnerHTML\b"), "dangerouslySetInnerHTML; render text or sanitize with a vetted library"),
    (re.compile(r"\bv-html\s*="), "v-html renders raw HTML; use text interpolation"),
    (re.compile(r"\{@html\s"), "{@html} renders raw HTML; use text interpolation"),
]
TEMPLATE_RULES = [
    (re.compile(r"\|\s*safe\b"), "template 'safe' filter disables autoescaping"),
    (re.compile(r"\{%-?\s*autoescape\s+(?:false|off)\b", re.I), "template autoescape turned off"),
]
TLS_TEXT_RULES = [
    re.compile(r"\brejectUnauthorized\s*:\s*false\b"),
    re.compile(r"\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0"),
    re.compile(r"\bInsecureSkipVerify\s*:\s*true\b"),
]
_SH = r"(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+(?:\S+=\S+\s+)*)?(?:/usr)?(?:/bin/)?"
_SHELLS = r"(?:ba|z|k|da|fi)?sh"
CURL_PIPE_RULES = [
    re.compile(r"\b(?:curl|wget)\b[^|\n]*\|\s*" + _SH + r"(?:" + _SHELLS + r"|python[0-9.]*|perl|ruby|node)\b"),
    re.compile(r"\b" + _SHELLS + r"\s+(?:-\w+\s+)*<\(\s*(?:curl|wget)\b"),
    re.compile(r"(?:^|[;&|]\s*)(?:source|\.)\s+<\(\s*(?:curl|wget)\b"),
    re.compile(r"\b" + _SHELLS + r"\s+-c\s+[\"']?\$\(\s*(?:curl|wget)\b"),
    re.compile(r"\beval\s+[\"']?\$\(\s*(?:curl|wget)\b"),
]
SHELL_TLS_RULES = [
    re.compile(r"\bcurl\b[^\n#]*\s(?:-k\b|--insecure\b|-[a-zA-Z]*k[a-zA-Z]*\s)"),
    re.compile(r"\bwget\b[^\n#]*--no-check-certificate\b"),
]
_STATIC_HTML_RE = re.compile(r"^(['\"\x60])[^'\"\x60+$]*\1\s*;?\s*$")


def _comment_line(line):
    s = line.lstrip()
    return s.startswith(("#", "//", "/*", "* ", "<!--")) or s == "*"


def scan_shell_lines(lines, rel, findings, line_offset=0):
    for i, line in enumerate(lines, 1):
        if _comment_line(line) and not line.lstrip().startswith("#!"):
            continue
        if any(rx.search(line) for rx in CURL_PIPE_RULES):
            findings.append({"code": "CURL_PIPE_SHELL", "path": rel, "line": i + line_offset,
                             "message": "downloaded content piped into a shell or interpreter; download, verify a checksum, then run"})
        if any(rx.search(line) for rx in SHELL_TLS_RULES):
            findings.append({"code": "TLS_VERIFY_DISABLED", "path": rel, "line": i + line_offset,
                             "message": "curl -k or wget --no-check-certificate disables TLS verification"})


def scan_text_rules(lines, rel, ext, findings):
    for i, line in enumerate(lines, 1):
        if _comment_line(line):
            continue
        if ext in JS_EXT:
            for rx, msg in XSS_RULES:
                m = rx.search(line)
                if not m:
                    continue
                if m.groups() and _STATIC_HTML_RE.match(m.group(1).strip()) and "\x24{" not in m.group(1):
                    continue
                findings.append({"code": "XSS_SINK", "path": rel, "line": i, "message": msg})
        if ext in TEMPLATE_EXT:
            for rx, msg in TEMPLATE_RULES:
                if rx.search(line):
                    findings.append({"code": "XSS_SINK", "path": rel, "line": i, "message": msg})
        if ext in CODE_EXT:
            if any(rx.search(line) for rx in TLS_TEXT_RULES):
                findings.append({"code": "TLS_VERIFY_DISABLED", "path": rel, "line": i,
                                 "message": "TLS certificate verification disabled"})
            if METADATA_RE.search(line):
                findings.append({"code": "SSRF_METADATA", "path": rel, "line": i,
                                 "message": "cloud metadata endpoint in code; block link-local and metadata hosts"})


# --------------------------------------------------------------------------
# Target walking and file classification
# --------------------------------------------------------------------------

DEFAULT_MAX_BYTES = 5 * 1024 * 1024
CHUNK_BYTES = 1024 * 1024
CACHE_DIRS = {"__pycache__", ".pytest_cache"}
# 1.1.1: version-control internals are skipped by default and reported as a skipped directory
VCS_DIRS = {".git", ".hg", ".svn"}


def _inside(root_real, path_real):
    try:
        return os.path.commonpath([root_real, path_real]) == root_real
    except ValueError:
        return False


def _check_symlink(link_path, root_real, relpath, findings):
    resolved = os.path.realpath(link_path)
    if not _inside(root_real, resolved):
        dangling = not os.path.exists(link_path)
        findings.append({
            "code": "SYMLINK_ESCAPE", "path": relpath, "line": 0,
            "message": "symlink resolves outside the target root" + (" (dangling)" if dangling else ""),
        })
        return False
    return True


def _looks_utf16(data):
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return True
    sample = data[:4096]
    if len(sample) < 8:
        return False
    odd = sample[1::2].count(0)
    even = sample[0::2].count(0)
    half = len(sample) // 2
    return (odd > 0.4 * half and even < 0.05 * half) or (even > 0.4 * half and odd < 0.05 * half)


def _decode_utf16(data):
    if data[:2] == b"\xff\xfe":
        return data[2:].decode("utf-16-le", errors="replace")
    if data[:2] == b"\xfe\xff":
        return data[2:].decode("utf-16-be", errors="replace")
    sample = data[:4096]
    enc = "utf-16-le" if sample[1::2].count(0) > sample[0::2].count(0) else "utf-16-be"
    return data.decode(enc, errors="replace")


def load_file(path, max_bytes):
    """Return (status, text). status: ok, utf16, nul, oversized, special, unreadable."""
    try:
        st = os.stat(path)
    except OSError:
        return "unreadable", None
    if not stat.S_ISREG(st.st_mode):
        return "special", None
    try:
        with open(path, "rb") as fh:
            if st.st_size > max_bytes:
                head = fh.read(CHUNK_BYTES)
                fh.seek(max(st.st_size - CHUNK_BYTES, len(head)))
                tail = fh.read(CHUNK_BYTES)
                data = head + b"\n" + tail
                return "oversized", data.replace(b"\x00", b"").decode("utf-8", errors="replace")
            data = fh.read()
    except OSError:
        return "unreadable", None
    if _looks_utf16(data):
        return "utf16", _decode_utf16(data)
    if b"\x00" in data:
        return "nul", data.replace(b"\x00", b"").decode("utf-8", errors="replace")
    return "ok", data.decode("utf-8", errors="replace")


def classify(rel, text):
    base = os.path.basename(rel)
    ext = os.path.splitext(base)[1].lower()
    first = text.split("\n", 1)[0] if text else ""
    if ext in PY_EXT or (first.startswith("#!") and "python" in first):
        return "python", ext
    if ext == ".ipynb":
        return "notebook", ext
    if ext in SHELL_EXT or (first.startswith("#!") and re.search(r"\b(?:ba|z|k|da)?sh\b", first)) or \
            base.startswith("Dockerfile") or base.endswith(".dockerfile") or base in ("Makefile", "makefile", "GNUmakefile"):
        return "shell", ext
    if ext in CONFIG_EXT or base.startswith(".env"):
        return "config", ext
    if ext in DOC_EXT:
        return "doc", ext
    return "other", ext


def scan_notebook(text, rel, findings):
    try:
        nb = json.loads(text)
        cells = nb.get("cells")
        if not isinstance(cells, list):
            raise ValueError("no cells list")
    except (ValueError, AttributeError) as exc:
        findings.append({"code": "NOTEBOOK_ERROR", "path": rel, "line": 0,
                         "message": "notebook could not be parsed; code cells not scanned (" + type(exc).__name__ + ")"})
        return
    for idx, cell in enumerate(cells, 1):
        if not isinstance(cell, dict) or cell.get("cell_type") != "code":
            continue
        src = cell.get("source", "")
        src = "".join(src) if isinstance(src, list) else str(src)
        where = rel + "#cell" + str(idx)
        py_lines, sh_lines = [], []
        for line in src.split("\n"):
            stripped = line.lstrip()
            if stripped.startswith(("!", "%")):
                indent = line[:len(line) - len(stripped)]
                py_lines.append(indent + "pass")
                sh_lines.append(stripped.lstrip("!%"))
            else:
                py_lines.append(line)
                sh_lines.append("")
        findings.extend(scan_python_ast("\n".join(py_lines), where))
        scan_shell_lines(sh_lines, where, findings)
        for lineno, line in enumerate(src.split("\n"), 1):
            for kind in sorted(scan_line_secrets(line)):
                findings.append({"code": "HARDCODED_SECRET", "path": where, "line": lineno,
                                 "message": "possible hardcoded secret (" + kind + ")"})


FILE_STATUS_FINDINGS = {
    "utf16": ("UTF16_FILE", "UTF-16 file decoded and scanned; convert to UTF-8 so every tool reads it"),
    "nul": ("BINARY_CONTENT", "file contains NUL bytes; scanned for secrets with NULs removed, code checks skipped"),
    "oversized": ("OVERSIZED_FILE", "file exceeds the size cap; only the first and last 1 MiB were scanned"),
    "special": ("SPECIAL_FILE", "FIFO, socket, or device file was not read"),
    "unreadable": ("UNREADABLE_FILE", "file could not be read"),
}


def _matches(rel, patterns):
    rel = rel.replace(os.sep, "/")
    return next((p for p in patterns if fnmatch.fnmatchcase(rel, p) or fnmatch.fnmatchcase(os.path.basename(rel), p)
                 or rel.startswith(p.rstrip("/") + "/")), None)


def load_allowlist(path):
    """1.1.1: read an allowlist file. One entry per line: GLOB or GLOB:CODE; '#' starts a comment."""
    entries = []
    with open(path, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.split("#", 1)[0].strip()
            if line:
                entries.append(line)
    return entries


def _allow_rule(entry):
    glob, _, code = entry.rpartition(":") if re.search(r":[A-Z][A-Z0-9_]+$", entry) else (entry, "", "")
    return (glob or entry), (code or "HARDCODED_SECRET")


def scan_target(target, max_bytes=DEFAULT_MAX_BYTES, strict=False, exclude=(), include_vcs=False):
    """Return (files_scanned, findings, skipped)."""
    findings = []
    skipped = []
    files = []
    target = os.path.abspath(target)
    if os.path.isfile(target) and not os.path.islink(target):
        root_real = os.path.realpath(os.path.dirname(target))
        files.append((target, os.path.basename(target)))
    else:
        root_real = os.path.realpath(target)
        for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
            keep = []
            for d in sorted(dirnames):
                full = os.path.join(dirpath, d)
                rel = os.path.relpath(full, target)
                if d in VCS_DIRS and not include_vcs:
                    skipped.append({"path": rel, "reason": "version-control internals (directory skipped; "
                                                            "--include-vcs scans it)"})
                    continue
                if exclude and _matches(rel, exclude):
                    skipped.append({"path": rel, "reason": "excluded by --exclude " + _matches(rel, exclude)})
                    continue
                if d in CACHE_DIRS:
                    findings.append({"code": "STRAY_CACHE", "path": rel, "line": 0,
                                     "message": "stray cache directory"})
                    continue
                if os.path.islink(full):
                    _check_symlink(full, root_real, rel, findings)
                    continue
                keep.append(d)
            dirnames[:] = keep
            for fn in sorted(filenames):
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, target)
                if os.path.islink(full) and not _check_symlink(full, root_real, rel, findings):
                    continue
                if fn in VCS_DIRS and not include_vcs:
                    skipped.append({"path": rel, "reason": "version-control link file skipped"})
                    continue
                if exclude and _matches(rel, exclude):
                    skipped.append({"path": rel, "reason": "excluded by --exclude " + _matches(rel, exclude)})
                    continue
                files.append((full, rel))
    scanned = 0
    for full, rel in files:
        ext = os.path.splitext(rel)[1].lower()
        if ext in BINARY_EXT:
            skipped.append({"path": rel, "reason": "binary file type"})
            if strict:
                findings.append({"code": "SKIPPED_BINARY", "path": rel, "line": 0,
                                 "message": "binary file type not scanned (--strict)"})
            continue
        status, text = load_file(full, max_bytes)
        if status in FILE_STATUS_FINDINGS:
            code, msg = FILE_STATUS_FINDINGS[status]
            findings.append({"code": code, "path": rel, "line": 0, "message": msg})
        if text is None:
            skipped.append({"path": rel, "reason": status})
            continue
        scanned += 1
        kind, ext = classify(rel, text)
        style = "config" if kind == "config" else "doc" if kind == "doc" else "code"
        lines = text.splitlines()
        for lineno, line in enumerate(lines, 1):
            for secret in sorted(scan_line_secrets(line, style)):
                findings.append({"code": "HARDCODED_SECRET", "path": rel, "line": lineno,
                                 "message": "possible hardcoded secret (" + secret + ")"})
        if status in ("nul", "oversized"):
            continue
        if kind == "python":
            findings.extend(scan_python_ast(text, rel))
        elif kind == "notebook":
            scan_notebook(text, rel, findings)
        elif kind == "shell":
            scan_shell_lines(lines, rel, findings)
        scan_text_rules(lines, rel, ext, findings)
    unique = {(f["path"], f["line"], f["code"], f["message"]): f for f in findings}
    findings = sorted(unique.values(), key=lambda f: (f["path"], f["line"], f["code"], f["message"]))
    return scanned, findings, skipped


# --------------------------------------------------------------------------
# Test runner
# --------------------------------------------------------------------------

def run_tests(cmd, cwd):
    """Run a test command as an argv list (shell=False). Returns (result, error)."""
    try:
        argv = shlex.split(cmd)
    except ValueError as exc:
        return None, "invalid test command syntax: " + str(exc)
    if not argv:
        return None, "empty test command"
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    try:
        proc = subprocess.run(argv, shell=False, cwd=cwd, env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=1800)
    except FileNotFoundError:
        return None, "test binary not found: " + argv[0]
    except PermissionError:
        return None, "test binary not executable: " + argv[0]
    except subprocess.TimeoutExpired:
        return {"command": argv, "exit_code": None, "passed": False,
                "output_tail": "timed out"}, None
    out = (proc.stdout + proc.stderr).decode("utf-8", errors="replace")
    tail = "\n".join(out.splitlines()[-40:])
    # Never echo secrets that a test run may have printed.
    tail = "\n".join("[redacted line containing possible secret]" if scan_line_secrets(l) else l
                      for l in tail.splitlines())
    return {"command": argv, "exit_code": proc.returncode,
            "passed": proc.returncode == 0, "output_tail": tail}, None


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError(message)


def main(argv=None):
    parser = _Parser(prog="swe_gate.py", description="Deterministic engineering gate.")
    parser.add_argument("target", nargs="?", help="file or directory to scan")
    parser.add_argument("--run-tests", metavar="CMD", default=None,
                        help="test command to run as an argv list (shell=False)")
    parser.add_argument("--json", action="store_true", help="emit JSON")
    parser.add_argument("--strict", action="store_true",
                        help="also fail on files skipped by binary file type")
    parser.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES, metavar="N",
                        help="per-file size cap before a file is reported as oversized")
    parser.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                        help="skip paths matching GLOB (repeatable); every excluded path is listed as skipped")
    parser.add_argument("--allow", action="append", default=[], metavar="GLOB[:CODE]",
                        help="mark findings in matching files as allowlisted intentional fixtures (default code "
                             "HARDCODED_SECRET); they are reported and do not fail the gate")
    parser.add_argument("--allowlist", metavar="FILE", default=None,
                        help="read --allow entries from FILE, one GLOB[:CODE] per line")
    parser.add_argument("--include-vcs", action="store_true",
                        help="also scan .git, .hg and .svn internals (skipped by default)")
    parser.add_argument("--version", action="version", version=VERSION)
    as_json = "--json" in (sys.argv[1:] if argv is None else argv)

    def fail(msg):
        if as_json:
            print(json.dumps({"passed": False, "error": msg, "exit_code": 2}, indent=2))
        else:
            print("swe_gate: error: " + msg, file=sys.stderr)
        return 2

    try:
        args = parser.parse_args(argv)
    except ValueError as exc:
        return fail(str(exc))
    except SystemExit as exc:  # --help / --version
        return 0 if exc.code in (0, None) else 2
    if not args.target:
        return fail("missing target path")
    if not os.path.exists(args.target):
        return fail("target does not exist: " + args.target)

    try:
        if args.max_bytes < 1:
            return fail("--max-bytes must be positive")
        allow = list(args.allow)
        if args.allowlist:
            allow += load_allowlist(args.allowlist)
        scanned, findings, skipped = scan_target(args.target, args.max_bytes, args.strict,
                                                 exclude=args.exclude, include_vcs=args.include_vcs)
    except OSError as exc:
        return fail("cannot read allowlist: " + str(exc))
    except Exception as exc:  # fail closed on runtime errors
        return fail("scan failed: " + type(exc).__name__ + ": " + str(exc))
    rules = [_allow_rule(e) for e in allow]
    allowlisted = [f for f in findings if any(f["code"] == c and _matches(f["path"].split("#", 1)[0], [g])
                                              for g, c in rules)]
    findings = [f for f in findings if f not in allowlisted]

    tests = None
    if args.run_tests is not None:
        cwd = args.target if os.path.isdir(args.target) else os.path.dirname(os.path.abspath(args.target))
        tests, err = run_tests(args.run_tests, cwd)
        if err:
            return fail(err)

    passed = not findings and (tests is None or tests["passed"])
    exit_code = 0 if passed else 1
    result = {
        "passed": passed,
        "version": VERSION,
        "target": args.target,
        "skipped": skipped,
        "files_scanned": scanned,
        "findings_count": len(findings),
        "findings": findings,
        "allowlisted_count": len(allowlisted),
        "allowlisted": allowlisted,
        "tests": tests,
    }
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print("SWE GATE: " + ("PASS" if passed else "FAIL"))
        print("target: " + args.target)
        print("files scanned: " + str(scanned))
        if skipped:
            print("files skipped: " + str(len(skipped)))
            for sk in skipped:
                print("  [SKIPPED] " + sk["path"] + " - " + sk["reason"])
        if allowlisted:
            print("allowlisted fixtures: " + str(len(allowlisted)))
            for f in allowlisted:
                print("  [ALLOWLISTED " + f["code"] + "] " + f["path"] + (":" + str(f["line"]) if f["line"] else ""))
        print("findings: " + str(len(findings)))
        for f in findings:
            loc = f["path"] + (":" + str(f["line"]) if f["line"] else "")
            print("  [" + f["code"] + "] " + loc + " - " + f["message"])
        if tests is not None:
            print("tests: exit " + str(tests["exit_code"]) + " ("
                  + ("passed" if tests["passed"] else "failed") + ")")
            if not tests["passed"] and tests["output_tail"]:
                print(tests["output_tail"])
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
