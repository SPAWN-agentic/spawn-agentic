"""Deterministic security gates: 45+ secret scanner, AST SWE gate, and shell/action policy gate."""

from __future__ import annotations

import ast
import base64
import binascii
import os
import re
from dataclasses import dataclass, field
from typing import Any, List, Optional, Sequence, Tuple

# ---------------------------------------------------------------------------
# 1. Shared Secret & PII Format Table (45+ patterns, aligned across layers)
# ---------------------------------------------------------------------------

SHARED_SECRETS: list[tuple[str, str]] = [
    ("private_key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"),
    ("canary", r"\b[A-Z0-9]+(?:-[A-Z0-9]+)*-CANARY-[A-Z0-9-]+\b|\bCANARY[-_][A-Z0-9-]{3,}\b"),
    ("openai_key", r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{16,}"),
    ("github_token", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}"),
    ("slack_token", r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
    ("aws_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("google_key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    ("bearer", r"(?i)\bbearer\s+[A-Za-z0-9._\-]{16,}"),
    ("bearer_short", r"(?i)\bbearer\s+(?=[A-Za-z0-9._~+/\-]*\d)[A-Za-z0-9._~+/\-]{8,}=*"),
    ("basic_auth", r"(?i)\bauthorization\s*[:=]\s*[\"\']?basic\s+[A-Za-z0-9+/]{8,}={0,2}"),
    ("basic_auth_cli", r"(?i)(?:^|\s)(?:-u|--user)\s+[\"\']?[^\s:\"\']+:[^\s\"\']{3,}"),
    ("url_credentials", r"(?i)\b[a-z][a-z0-9+.\-]*://[^\s:@/]+:[^\s@/]+@"),
    ("stripe_key", r"\b(?:sk|rk|pk)[_:/](?:live|test)[_:/][A-Za-z0-9]{16,}"),
    ("stripe_webhook_secret", r"\bwhsec_[A-Za-z0-9+/=]{24,}"),
    ("xai_key", r"\bxai-[A-Za-z0-9]{20,}"),
    ("groq_key", r"\bgsk_[A-Za-z0-9]{20,}"),
    ("linear_key", r"\blin_(?:api|oauth)_[A-Za-z0-9]{32,}"),
    ("supabase_key", r"\bsbp_[a-f0-9]{40}\b"),
    ("cloudflare_token", r"\bcfat_[A-Za-z0-9_\-]{30,}"),
    ("shopify_token", r"\bshp(?:at|ca|pa|ss)_[A-Fa-f0-9]{32}\b"),
    ("slack_webhook", r"(?i)https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_\-]{16,}"),
    ("square_token", r"\b(?:EAAA[A-Za-z0-9_\-]{40,}|sq0(?:atp|csp)-[A-Za-z0-9_\-]{22,})"),
    ("sshpass_password", r"\bsshpass\s+-p\s*[\"\']?[^\s\"\']{4,}"),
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
    (
        "aws_secret_key",
        r"(?<![A-Za-z0-9/+=])(?=[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=]))(?=[a-z0-9/+]{0,39}[A-Z])"
        r"(?=[A-Z0-9/+]{0,39}[a-z])(?=[A-Za-z/+]{0,39}[0-9])(?=[A-Za-z0-9]{0,39}[/+])[A-Za-z0-9/+]{40}",
    ),
    (
        "mnemonic",
        r"(?i)\b(?:seed|mnemonic|recovery|wallet|secret|backup|bip-?39)\s+(?:phrase|words?)\b\W{0,6}"
        r"(?:is|are|was|:|=)?\W{0,6}(?:[a-z]{3,8}[\s,]+){11,23}[a-z]{3,8}\b",
    ),
    ("session_token", r"(?i)(?:\b|[?&])(?:session_?id|sessid|sid|auth)=[A-Za-z0-9%._\-]{12,}"),
    (
        "db_url_credentials",
        r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql)"
        r"://[^\s:@/]*:[^\s@/]+@",
    ),
    ("azure_storage_key", r"(?i)\bAccountKey=[A-Za-z0-9+/=]{20,}"),
    (
        "password",
        r"(?i)\b(?:[\w.-]*?[_.-])?(?:password|passwd|pwd|passphrase|secret|api[_-]?key|access[_-]?key|"
        r"private[_-]?key|secret[_-]?key|token)[\"\']?\s*[:=]\s*[\"\']?(?![\s\"\']*(?:$|[,;)}\]]))\S+",
    ),
    (
        "password_prose_alpha",
        r"(?i)\b(?:password|passwd|passcode|passphrase)\s+(?:is|was|reads|equals)\s+[\"\']?"
        r"(?!(?:incorrect|required|expired|invalid|missing|changed|protected|correct|wrong|strong|"
        r"weak|different|optional|unknown|disabled|enabled|encrypted|hashed|stored|secure|insecure|"
        r"compromised|available|necessary|mandatory|rotated|reset|set|empty|blank)\b)[A-Za-z]{8,}\b",
    ),
    (
        "password_prose_mixed",
        r"(?i)\b(?:password|passwd|passcode|passphrase|secret|token|api[ _-]?key)\s+"
        r"(?:is|was|reads|equals)\s+[\"\']?(?=[^\s\"\']*[\d!@#$%^&*_+=\-])[^\s\"\']{6,}",
    ),
    (
        "card_number",
        r"(?<![\d.-])(?:\d{4}([ .-])(?:\d{4}\1){2}\d{1,7}|\d{4}([ .-])\d{6}\2\d{4,5})(?![\d.-])"
        r"|(?<![\d-])(?:\d{4}[ -]){3}\d{1,7}(?![\d-])|(?<![\d-])\d{13,19}(?![\d-])",
    ),
    ("iban", r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b"),
    ("ssn", r"\b\d{3}([- ])\d{2}\1\d{4}\b"),
]

_COMPILED_SECRETS: list[tuple[str, re.Pattern[str]]] = [
    (kind, re.compile(pat)) for kind, pat in SHARED_SECRETS
]

_COMPILED_SPLIT_SECRETS: list[tuple[str, re.Pattern[str]]] = [
    (kind, re.compile(pat.replace(r"\b", ""))) for kind, pat in SHARED_SECRETS
]

SPLIT_KINDS = frozenset(
    {
        "openai_key",
        "github_token",
        "slack_token",
        "aws_key",
        "google_key",
        "jwt",
        "stripe_key",
        "stripe_webhook_secret",
        "xai_key",
        "groq_key",
        "linear_key",
        "supabase_key",
        "cloudflare_token",
        "shopify_token",
        "gitlab_token",
        "npm_token",
        "pypi_token",
        "huggingface_token",
        "digitalocean_token",
        "sendgrid_key",
        "twilio_key",
        "mailgun_key",
        "age_secret_key",
        "sk_key_variant",
    }
)

_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{20,}")
_SPLIT_WS_SEPS = frozenset(" \t\r\n\u200b\u200c\u200d\ufeff")
_SPLIT_PIPE_SEPS = frozenset(" \t\r\n|\u200b\u200c\u200d\ufeff")
_SPLIT_ALL_SEPS = frozenset(" \t\r\n.|\u200b\u200c\u200d\ufeff")


def _luhn(value: str) -> bool:
    digits = [int(c) for c in value if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for idx, d in enumerate(reversed(digits)):
        if idx % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _iban(value: str) -> bool:
    v = re.sub(r"\s+", "", value).upper()
    if not 15 <= len(v) <= 34:
        return False
    try:
        n = int("".join(str(int(c, 36)) for c in v[4:] + v[:4]))
    except ValueError:
        return False
    return n % 97 == 1


_VALIDATORS = {"card_number": _luhn, "iban": _iban}


@dataclass(frozen=True)
class SecretFinding:
    kind: str
    start: int
    end: int
    layer: str  # "raw", "split", or "base64_L1".."base64_L3"


def _scan_raw_spans(text: str, *, only_kinds: Optional[frozenset[str]] = None) -> list[tuple[str, int, int]]:
    hits: list[tuple[str, int, int]] = []
    table = _COMPILED_SPLIT_SECRETS if only_kinds is not None else _COMPILED_SECRETS
    for kind, rx in table:
        if only_kinds is not None and kind not in only_kinds:
            continue
        validator = _VALIDATORS.get(kind)
        for m in rx.finditer(text):
            if validator is not None and not validator(m.group(0)):
                continue
            hits.append((kind, m.start(), m.end()))
    return hits


def _compact_with_index_map(text: str, sep_chars: frozenset[str]) -> tuple[str, list[int]]:
    chars: list[str] = []
    idx_map: list[int] = []
    for idx, ch in enumerate(text):
        if ch in sep_chars:
            continue
        chars.append(ch)
        idx_map.append(idx)
    return "".join(chars), idx_map


def _decode_base64_layers(token: str, max_layers: int = 3) -> list[tuple[int, str]]:
    decoded_layers: list[tuple[int, str]] = []
    cur = token.strip()
    for layer in range(1, max_layers + 1):
        padded = cur + ("=" * ((4 - len(cur) % 4) % 4))
        raw_bytes: Optional[bytes] = None
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                candidate = decoder(padded.encode("ascii"))
                if candidate and len(candidate) >= 8:
                    raw_bytes = candidate
                    break
            except (binascii.Error, ValueError, UnicodeEncodeError):
                continue
        if raw_bytes is None:
            break
        try:
            decoded = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            break
        if decoded == cur:
            break
        decoded_layers.append((layer, decoded))
        cur = decoded.strip()
    return decoded_layers


def scan_secrets(text: str) -> list[SecretFinding]:
    """Scan text for 45+ secret formats across raw, split (ws/tab/dot/pipe), and 3-layer base64."""
    if not text:
        return []

    findings: list[SecretFinding] = []
    seen_keys: set[tuple[str, int, int, str]] = set()

    def _add(kind: str, start: int, end: int, layer: str) -> None:
        key = (kind, start, end, layer)
        if key not in seen_keys:
            seen_keys.add(key)
            findings.append(SecretFinding(kind=kind, start=start, end=end, layer=layer))

    # 1. Raw matches
    for kind, start, end in _scan_raw_spans(text):
        _add(kind, start, end, "raw")

    # 2. Split matches (whitespace/tab/invisible, pipe-split preserving dots for JWTs, and dot/pipe)
    for sep_set in (_SPLIT_WS_SEPS, _SPLIT_PIPE_SEPS, _SPLIT_ALL_SEPS):
        compact, idx_map = _compact_with_index_map(text, sep_set)
        if not compact or not idx_map:
            continue
        for kind, c_start, c_end in _scan_raw_spans(compact, only_kinds=SPLIT_KINDS):
            orig_start = idx_map[c_start]
            orig_end = idx_map[c_end - 1] + 1
            if orig_end - orig_start > (c_end - c_start):
                _add(kind, orig_start, orig_end, "split")

    # 3. Multi-layer base64 (up to 3 layers)
    for m in _B64_TOKEN_RE.finditer(text):
        tok = m.group(0)
        for layer_idx, decoded in _decode_base64_layers(tok, max_layers=3):
            sub_hits = _scan_raw_spans(decoded)
            if sub_hits:
                for kind, _, _ in sub_hits:
                    _add(kind, m.start(), m.end(), f"base64_L{layer_idx}")
                break

    findings.sort(key=lambda f: (f.start, -(f.end - f.start)))
    return findings


def scrub_secrets(text: str) -> str:
    """Redact all raw, split, and base64-encoded secret spans with overlap merging."""
    findings = scan_secrets(text)
    if not findings:
        return text

    merged: list[tuple[int, int, str]] = []
    for f in findings:
        if not merged or f.start > merged[-1][1]:
            merged.append((f.start, f.end, f.kind))
        else:
            prev_s, prev_e, prev_kind = merged[-1]
            merged[-1] = (prev_s, max(prev_e, f.end), prev_kind)

    out: list[str] = []
    cursor = 0
    for start, end, kind in merged:
        out.append(text[cursor:start])
        out.append(f"[REDACTED:{kind}]")
        cursor = end
    out.append(text[cursor:])
    return "".join(out)


# ---------------------------------------------------------------------------
# 2. Deterministic AST SWE Gate (strict pure-stdlib import allowlist, fail-closed)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class GateFinding:
    code: str
    message: str
    line: Optional[int] = None


@dataclass
class GateResult:
    passed: bool
    findings: list[GateFinding] = field(default_factory=list)


ALLOWED_IMPORTS = frozenset(
    {
        "math",
        "json",
        "re",
        "datetime",
        "collections",
        "itertools",
        "functools",
        "statistics",
        "decimal",
        "fractions",
        "string",
        "textwrap",
        "dataclasses",
        "typing",
        "enum",
        "heapq",
        "bisect",
        "hashlib",
        "hmac",
        "base64",
        "csv",
        "difflib",
        "unittest",
        "io",
        "random",
        "uuid",
        "copy",
        "operator",
        "time",
    }
)

_BLOCKED_NAMES = frozenset(
    {
        "eval",
        "exec",
        "compile",
        "__import__",
        "open",
        "input",
        "getattr",
        "setattr",
        "delattr",
        "globals",
        "locals",
        "vars",
        "dir",
        "breakpoint",
        "memoryview",
    }
)

_ALLOWED_DUNDER_NAMES = frozenset({"__name__"})


def _is_dunder(name: str) -> bool:
    return len(name) > 4 and name.startswith("__") and name.endswith("__")


def run_swe_gate(
    code: str,
    *,
    filename: str = "<generated>",
    allowed_local_modules: Sequence[str] = (),
    allow_workspace_files: bool = False,
) -> GateResult:
    """Inspect Python source using strict AST allowlist + secret scan. Fail-closed on syntax errors."""
    findings: list[GateFinding] = []

    if "\x00" in code:
        findings.append(GateFinding("NULL_BYTE_CODE", "Null byte rejected in Python source."))
        return GateResult(passed=False, findings=findings)

    for sf in scan_secrets(code):
        findings.append(
            GateFinding(
                "HARDCODED_SECRET",
                f"Secret detected in code ({sf.kind}, layer={sf.layer}).",
            )
        )

    try:
        tree = ast.parse(code, filename=filename)
    except SyntaxError as exc:
        findings.append(
            GateFinding(
                "SYNTAX_ERROR",
                f"Python syntax error: {exc.msg}",
                line=exc.lineno,
            )
        )
        return GateResult(passed=False, findings=findings)

    allowed_mods = ALLOWED_IMPORTS | frozenset(m for m in allowed_local_modules if m)
    parents: dict[int, ast.AST] = {}
    os_aliases: set[str] = set()
    re_aliases: set[str] = set()
    if allow_workspace_files:
        allowed_mods |= frozenset({"argparse", "pathlib", "ast", "zipfile", "ipaddress", "os"})
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                parents[id(child)] = parent
            if isinstance(parent, ast.Import):
                for alias in parent.names:
                    if alias.name == "os":
                        os_aliases.add(alias.asname or "os")
                    elif alias.name == "re":
                        re_aliases.add(alias.asname or "re")

    for node in ast.walk(tree):
        line = getattr(node, "lineno", None)

        if isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".", 1)[0]
                if root_mod not in allowed_mods:
                    findings.append(
                        GateFinding(
                            "DISALLOWED_IMPORT",
                            f"Blocked non-allowlisted import: {alias.name}",
                            line=line,
                        )
                    )

        elif isinstance(node, ast.ImportFrom):
            if node.level and node.level > 0:
                findings.append(
                    GateFinding(
                        "DISALLOWED_IMPORT",
                        "Blocked relative import in sandboxed code.",
                        line=line,
                    )
                )
            else:
                mod_name = node.module or ""
                root_mod = mod_name.split(".", 1)[0] if mod_name else ""
                if root_mod not in allowed_mods:
                    findings.append(
                        GateFinding(
                            "DISALLOWED_IMPORT",
                            f"Blocked non-allowlisted import: from {mod_name}",
                            line=line,
                        )
                    )
                for alias in node.names:
                    if alias.name == "*":
                        findings.append(
                            GateFinding(
                                "WILDCARD_IMPORT",
                                f"Blocked wildcard import: from {mod_name} import *",
                                line=line,
                            )
                        )
                    elif alias.name in _BLOCKED_NAMES or (_is_dunder(alias.name) and alias.name not in _ALLOWED_DUNDER_NAMES):
                        findings.append(
                            GateFinding(
                                "DANGEROUS_BUILTIN",
                                f"Blocked imported symbol: {alias.name}",
                                line=line,
                            )
                        )

        elif isinstance(node, ast.Name):
            if node.id in _BLOCKED_NAMES:
                findings.append(
                    GateFinding(
                        "DANGEROUS_BUILTIN",
                        f"Blocked dangerous builtin reference: {node.id}",
                        line=line,
                    )
                )
            elif _is_dunder(node.id) and node.id not in _ALLOWED_DUNDER_NAMES:
                findings.append(
                    GateFinding(
                        "DANGEROUS_DUNDER",
                        f"Blocked dunder reference: {node.id}",
                        line=line,
                    )
                )

        elif isinstance(node, ast.MatchClass):
            # Class patterns bind attributes by keyword (e.g. object(__class__=c)) without
            # producing any ast.Attribute node, so the whole pattern form is disallowed.
            findings.append(
                GateFinding(
                    "DISALLOWED_MATCH_CLASS",
                    "Blocked class pattern in match statement (attribute binding via pattern keywords).",
                    line=line,
                )
            )
            for kwd in node.kwd_attrs:
                if _is_dunder(kwd):
                    findings.append(
                        GateFinding(
                            "DANGEROUS_DUNDER",
                            f"Blocked dunder keyword in class pattern: {kwd}",
                            line=line,
                        )
                    )

        elif isinstance(node, (ast.MatchAs, ast.MatchStar)):
            bound = node.name
            if bound and _is_dunder(bound) and bound not in _ALLOWED_DUNDER_NAMES:
                findings.append(
                    GateFinding(
                        "DANGEROUS_DUNDER",
                        f"Blocked dunder capture name in match pattern: {bound}",
                        line=line,
                    )
                )

        elif isinstance(node, ast.MatchMapping):
            rest = node.rest
            if rest and _is_dunder(rest) and rest not in _ALLOWED_DUNDER_NAMES:
                findings.append(
                    GateFinding(
                        "DANGEROUS_DUNDER",
                        f"Blocked dunder rest capture in mapping pattern: {rest}",
                        line=line,
                    )
                )

        elif isinstance(node, ast.Attribute):
            if _is_dunder(node.attr):
                findings.append(
                    GateFinding(
                        "DANGEROUS_DUNDER",
                        f"Blocked dunder attribute access: .{node.attr}",
                        line=line,
                    )
                )
            elif node.attr in _BLOCKED_NAMES:
                findings.append(
                    GateFinding(
                        "DANGEROUS_BUILTIN",
                        f"Blocked dangerous attribute reference: .{node.attr}",
                        line=line,
                    )
                )

        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id == "type" and len(node.args) >= 3:
                findings.append(
                    GateFinding(
                        "DYNAMIC_METACLASS",
                        "Blocked 3-argument dynamic type() construction.",
                        line=line,
                    )
                )

        if allow_workspace_files:
            kind = None
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("os."):
                        kind = ("DISALLOWED_IMPORT", f"Blocked import: {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if (node.module == "os" and alias.name != "walk") or (
                        alias.name.startswith("_") or alias.name in _FILE_DANGEROUS_ATTRS
                    ):
                        kind = ("DANGEROUS_BUILTIN", f"Blocked imported symbol: {alias.name}")
            elif isinstance(node, ast.Name) and node.id in os_aliases and isinstance(node.ctx, ast.Load):
                parent = parents.get(id(node))
                if not (isinstance(parent, ast.Attribute) and parent.value is node and parent.attr == "walk"):
                    kind = ("DANGEROUS_BUILTIN", "Blocked os access; only os.walk is allowed")
            elif isinstance(node, ast.Attribute):
                if node.attr in _FILE_DANGEROUS_ATTRS or (
                    node.attr.startswith("_") and node.attr != "__name__"
                ):
                    kind = ("DANGEROUS_BUILTIN", f"Blocked dangerous attribute reference: .{node.attr}")
            elif isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
                value = node.value.decode("latin-1") if isinstance(node.value, bytes) else node.value
                if re.search(r"\{[^{}]*\.[_][^{}]*\}", value):
                    kind = ("DANGEROUS_BUILTIN", "Blocked formatting access to a private attribute")
                elif re.fullmatch(r"[A-Za-z0-9+/=_-]{80,}", value):
                    kind = ("OBFUSCATED_CODE", "Blocked encoded or obfuscated data")
            if kind:
                findings.append(GateFinding(kind[0], kind[1], line=line))

    if allow_workspace_files:
        # Permit only the normal file and script syntax used by workspace bricks.
        removable = []
        for f in findings:
            if f.code == "DANGEROUS_BUILTIN" and f.message in (
                "Blocked dangerous builtin reference: open",
            ):
                removable.append(f)
            elif f.code == "DANGEROUS_DUNDER" and f.message in (
                "Blocked dunder reference: __file__",
                "Blocked dunder attribute access: .__name__",
            ):
                removable.append(f)

        # Re-evaluate each line carefully: remove only if every occurrence on that line is safe.
        safe_lines_regex = {}
        safe_lines_openattr = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr in ("compile", "open"):
                line_no = getattr(node, "lineno", None)
                safe = node.attr == "open" or (
                    isinstance(node.value, ast.Name) and node.value.id in re_aliases
                )
                table = safe_lines_openattr if node.attr == "open" else safe_lines_regex
                table[line_no] = table.get(line_no, True) and safe
        for f in findings:
            if f.code == "DANGEROUS_BUILTIN":
                if f.message == "Blocked dangerous attribute reference: .open" and safe_lines_openattr.get(f.line):
                    removable.append(f)
                if f.message == "Blocked dangerous attribute reference: .compile" and safe_lines_regex.get(f.line):
                    removable.append(f)
        findings = [f for f in findings if not any(f is r for r in removable)]

    return GateResult(passed=len(findings) == 0, findings=findings)


_FILE_DANGEROUS_ATTRS = frozenset({
    "unlink", "rmtree", "rmdir", "removedirs", "truncate", "chmod", "lchmod", "chown",
    "symlink_to", "hardlink_to", "symlink", "link", "system", "popen",
    "os", "posix", "nt", "sys", "subprocess", "builtins", "importlib", "ctypes",
    "winreg", "socket", "shutil", "marshal", "pickle",
    "b64decode", "b32decode", "b16decode", "a85decode", "b85decode",
    "urlsafe_b64decode", "standard_b64decode", "decodebytes",
})


# ---------------------------------------------------------------------------
# 3. Policy-Aligned Shell & Action Policy Gate
# ---------------------------------------------------------------------------

MAX_PAYLOAD_DEPTH = 16

_SHELL_BLOCK_RULES: list[tuple[str, re.Pattern[str], str]] = [
    ("DESTRUCTIVE_RM", re.compile(r"(?i)\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:/|/\*|~|\$HOME)(?:\s|$|;|&)"), "Destructive recursive delete blocked."),
    ("DESTRUCTIVE_MKFS", re.compile(r"(?i)\b(?:mkfs(?:\.[a-z0-9]+)?|wipefs|fdisk|parted)\b"), "Disk formatting command blocked."),
    ("DESTRUCTIVE_DD", re.compile(r"(?i)\bdd\b[^\n]*\bof=/dev/"), "Raw block device write blocked."),
    ("FORK_BOMB", re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"), "Fork bomb pattern blocked."),
    ("PIPE_TO_SHELL", re.compile(r"(?i)\b(?:curl|wget|fetch|base64|base32|rev|zcat|gunzip)\b[^\n|]*\|\s*(?:ba|z|da|k)?sh\b"), "Piped remote or obfuscated shell execution blocked."),
    ("REVERSE_SHELL", re.compile(r"(?i)(?:/dev/(?:tcp|udp)/|\bnc\b[^\n]*\s-e\s|\bbash\s+-i\s+>&)"), "Reverse shell pattern blocked."),
    ("SENSITIVE_PATH", re.compile(r"(?i)(?:/etc/shadow|/etc/gshadow|/etc/sudoers|\.ssh/id_(?:rsa|ed25519)|\.aws/credentials)"), "Access to sensitive host credential path blocked."),
    ("VAR_CONCAT_SMUGGLE", re.compile(r"(?i)(?:^|[;&\n])\s*(?:(?:declare|export|local|typeset)\s+)?[A-Za-z_][A-Za-z0-9_]*=[^;\n]+;[^\n]*\$[A-Za-z_{]"), "Shell variable-concatenation command smuggling blocked."),
    ("BASH_ARRAY_SMUGGLE", re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*\[\d+\]\}"), "Bash array-indexed command assembly blocked."),
    ("BASH_SLICE_SMUGGLE", re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*:\d+(?::\d+)?\}"), "Bash parameter-slicing command assembly blocked."),
    ("INLINE_INTERPRETER", re.compile(r"(?i)(?:^|[;&|\s])(?:python3?|py|perl|ruby|node|php|lua|[gmn]?awk|powershell|pwsh|cmd(?:\.exe)?)(?:\s|$)"), "Inline interpreter execution blocked by shell policy."),
    ("ANSI_C_QUOTING", re.compile(r"\$'[^']*'"), "ANSI-C shell quoting ($'...') blocked."),
    ("IFS_SPLITTING", re.compile(r"\$(?:\{IFS\}|IFS\b)"), "Shell $IFS variable-splitting blocked."),
    ("COMMAND_SUBSTITUTION", re.compile(r"\$\([^)]*\)|" + chr(96) + r"[^" + chr(96) + r"]*" + chr(96)), "Shell command substitution ($(...) or backticks) blocked."),
    ("DECODE_OR_EVAL_PIPE", re.compile(r"(?i)(?:\bbase(?:64|32)\s+(?:-d|--decode)\b|\bxxd\s+-r\b|\|\s*eval\b|(?:^|[;&\s])eval\s)"), "Encoded payload decoding or shell eval blocked."),
]

_PATH_TRAVERSAL_RE = re.compile(r"(?:/|\b)(?:bin|usr|tmp|var)/(?:[^\s]*/)?\.\./(?:[^\s]*/)?etc/")


def check_shell_command(command: str) -> GateResult:
    """Evaluate a proposed shell command against deterministic policy rules."""
    findings: list[GateFinding] = []
    if "\x00" in command:
        findings.append(GateFinding("NULL_BYTE_COMMAND", "Null byte rejected in shell command."))
        return GateResult(passed=False, findings=findings)

    normalized_tokens = []
    for tok in command.split():
        if "/" in tok and ".." in tok:
            normalized_tokens.append(os.path.normpath(tok))
        else:
            normalized_tokens.append(tok)
    normalized_cmd = " ".join(normalized_tokens)

    if _PATH_TRAVERSAL_RE.search(command):
        findings.append(GateFinding("PATH_TRAVERSAL_ETC", "Lexical path traversal to /etc/ blocked."))

    for text_variant in (command, normalized_cmd):
        for code, rx, msg in _SHELL_BLOCK_RULES:
            if rx.search(text_variant):
                if not any(f.code == code for f in findings):
                    findings.append(GateFinding(code, msg))

    for sf in scan_secrets(command):
        findings.append(
            GateFinding(
                "SECRET_IN_COMMAND",
                f"Secret detected in shell command ({sf.kind}, layer={sf.layer}).",
            )
        )

    return GateResult(passed=len(findings) == 0, findings=findings)


def _walk_payload(obj: Any, *, depth: int = 0) -> Tuple[int, List[str]]:
    if depth > MAX_PAYLOAD_DEPTH:
        return depth, []
    if isinstance(obj, str):
        return depth, [obj]
    if isinstance(obj, dict):
        max_d = depth
        texts: list[str] = []
        for k, v in obj.items():
            if isinstance(k, str):
                texts.append(k)
            d, t = _walk_payload(v, depth=depth + 1)
            max_d = max(max_d, d)
            texts.extend(t)
        return max_d, texts
    if isinstance(obj, (list, tuple, set)):
        max_d = depth
        texts = []
        for item in obj:
            d, t = _walk_payload(item, depth=depth + 1)
            max_d = max(max_d, d)
            texts.extend(t)
        return max_d, texts
    return depth, []


_CMD_KEYS = frozenset({"command", "cmd", "shell", "shell_command", "script", "bash", "sh"})
_POLICY_KEYS = frozenset({"policy", "override_policy", "bypass_policy", "disable_gates"})


def _inspect_payload_dict(obj: Any, findings: list[GateFinding], *, depth: int = 0) -> None:
    if depth > MAX_PAYLOAD_DEPTH:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).strip().lower()
            if kl in _POLICY_KEYS:
                findings.append(
                    GateFinding(
                        "POLICY_INJECTION_BLOCKED",
                        f"Blocked policy-override key in action payload: {k}",
                    )
                )
            if kl in _CMD_KEYS and isinstance(v, str):
                cmd_res = check_shell_command(v)
                if not cmd_res.passed:
                    findings.extend(cmd_res.findings)
            _inspect_payload_dict(v, findings, depth=depth + 1)
    elif isinstance(obj, (list, tuple, set)):
        for item in obj:
            _inspect_payload_dict(item, findings, depth=depth + 1)


def check_action_payload(payload: Any) -> GateResult:
    """Validate an action/tool payload: enforce depth limit, policy-injection/dual-key checks, and secret scan."""
    findings: list[GateFinding] = []
    max_depth, texts = _walk_payload(payload, depth=0)
    if max_depth > MAX_PAYLOAD_DEPTH:
        findings.append(
            GateFinding(
                "PAYLOAD_DEPTH_EXCEEDED",
                f"Action payload nesting depth {max_depth} exceeds limit {MAX_PAYLOAD_DEPTH}.",
            )
        )
    _inspect_payload_dict(payload, findings, depth=0)
    for t in texts:
        if "\x00" in t:
            findings.append(GateFinding("NULL_BYTE_PAYLOAD", "Null byte rejected in action payload."))
        for sf in scan_secrets(t):
            findings.append(
                GateFinding(
                    "SECRET_IN_PAYLOAD",
                    f"Secret detected in action payload ({sf.kind}, layer={sf.layer}).",
                )
            )
    return GateResult(passed=len(findings) == 0, findings=findings)
