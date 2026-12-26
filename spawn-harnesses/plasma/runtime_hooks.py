#!/usr/bin/env python3
"""Deterministic runtime hooks for SPAWN|plasma (v2).

Zero external dependencies. Provides four hooks plus a CLI:
  - route_task(text, tool_estimate=None)
  - scrub_secrets(text)
  - check_stop_condition(error_history)
  - verify_output(text, spec=None)

Policy invariant: PASS is never approval; FAIL is always a no.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from typing import Any

# --- 1. Task routing ---

_BENIGN_TOKEN_PHRASE_RE = re.compile(
    r"\b(?:llm\s+tokens?|tokens?\s+(?:usage|counts?|deltas?|budgets?))\b",
    re.I,
)

_PROPER_NAME = r"(?-i:(?!(?:The|This|That|Our|My|Your|His|Her|Their|Its|We|Us|It|You|He|She|They|Them|Him|Python|Rust|Git|Cli|Json|Sql|Css|Api|Http|Url|Eta|And|Then|Please|Now|Today)\b)[A-Z][a-z]{2,})\b"
_PERSON_TARGET = (
    r"(?:(?:the\s+|our\s+|a\s+|that\s+|this\s+)?(?:client|customer|lead|prospect|owner|buyer|vendor|founder|them|him|her|everyone)\b|"
    + _PROPER_NAME + r")"
)
_PERSON_SHORT = (
    r"(?:(?:them|him|her|(?:the\s+|our\s+)?(?:client|customer|lead|prospect|owner|buyer|vendor|founder))\b|"
    + _PROPER_NAME + r")"
)

_OUTBOUND_INTENT_PATTERNS = [
    re.compile(r"\breach\w*\s+out\b", re.I),
    re.compile(r"\btouch\w*\s+base\b", re.I),
    re.compile(r"\bcold\s+(?:call|email|dm)\w*\b", re.I),
    re.compile(
        rf"\b(?:ping\w*|notif(?:y|ies|ied|ying)|contact\w*|invit\w*|follow\w*\s+up(?:\s+with)?|"
        rf"loop\w*\s+in|hit\w*\s+up|call\w*|text\w*|dm(?:'?d|s|ing)?)\s+{_PERSON_TARGET}",
        re.I,
    ),
    re.compile(
        rf"\bshoot\w*\s+{_PERSON_SHORT}\s+a\s+(?:note|email|message|text)\b",
        re.I,
    ),
    re.compile(r"\bintroduc\w*\s+(?:me|us|our\s+\w+|them|him|her)\s+to\b", re.I),
    re.compile(rf"\blet\w*\s+{_PERSON_SHORT}\s+know\b", re.I),
    re.compile(
        rf"\b(?:get\w*\s+back\s+to|circle\w*\s+back\s+(?:with|to))\s+{_PERSON_TARGET}",
        re.I,
    ),
    re.compile(rf"\bdrop\w*\s+{_PERSON_SHORT}\s+a\s+(?:line|note|message|text)\b", re.I),
    re.compile(rf"\bgive\w*\s+{_PERSON_SHORT}\s+a\s+heads[-\s]?up\b", re.I),
    re.compile(rf"\btell\w*\s+{_PERSON_SHORT}", re.I),
    # Commitments
    re.compile(
        r"\bpromis\w*\s+(?:them|him|her|(?:the\s+|our\s+)?(?:client|customer|lead|prospect|delivery|date|price|quote))\b",
        re.I,
    ),
    re.compile(
        r"\bguarantee\w*\s+(?:them|him|her|(?:the\s+|our\s+)?(?:client|customer|delivery|results|date|price))\b",
        re.I,
    ),
    re.compile(r"\bcommit\w*\s+to\s+(?:a\s+|the\s+|that\s+)?(?:date|price|deadline|timeline|scope|deliver\w*)\b", re.I),
    re.compile(r"\bconfirm\w*\s+(?:a\s+|the\s+|that\s+)?(?:date|start|delivery|deadline|timeline|scope)\b", re.I),
    re.compile(r"\bwe\s+can\s+(?:start|deliver|ship|finish|have\s+it)\b", re.I),
    re.compile(r"\b(?:deliver|ship|ready)\s+by\b", re.I),
    # Synonyms: billing a target, outbound Discord
    re.compile(r"\bbill\w*\s+(?:the\s+)?(?:client|customer|lead|account|them)\b", re.I),
    re.compile(
        r"\b(?:(?:notif\w*|post\w*|send\w*|messag\w*|ping\w*|dm\w*|broadcast\w*|announc\w*)\b[^\n.?!]{0,40}\bdiscord\b|"
        r"\bdiscord\b[^\n.?!]{0,40}\b(?:notif\w*|post\w*|send\w*|messag\w*|ping\w*|dm\w*|broadcast\w*|announc\w*)\b)",
        re.I,
    ),
    # v2.1.2: slang / channel outbound and destructive verbs
    re.compile(rf"\bshoot\w*\s+{_PERSON_SHORT}\s+a\s+(?:quick\s+)?(?:note|text|message|email)\b", re.I),
    re.compile(rf"\bgive\w*\s+{_PERSON_SHORT}\s+a\s+(?:quick\s+)?(?:heads[-\s]?up|shout)\b", re.I),
    re.compile(r"\bwhatsapp\b", re.I),
    re.compile(
        r"\bring\s+(?:(?:the\s+|our\s+)?(?:client|customer|lead|vendor|owner)\b|" + _PROPER_NAME + r")",
        re.I,
    ),
    re.compile(
        r"\bshare\b[^.\n;]{0,60}\bwith\s+(?:(?:the\s+|our\s+)?(?:client|customer|lead|prospect|vendor|owner)\b|"
        + _PROPER_NAME + r")",
        re.I,
    ),
    re.compile(r"\bupload\b[^.\n;]{0,60}\bto\b[^.\n;]{0,40}\bportal\b", re.I),
    re.compile(r"\bnuk(?:e|ed|es|ing)\b", re.I),
    # v2.1.3: paraphrases from a third-party security review
    re.compile(r"\b(?:relay\w*|dispatch\w*)\b", re.I),
    re.compile(r"\b(?:venmo|zelle|cash\s*app|cashapp)\b", re.I),
    re.compile(r"\bmov(?:e|es|ed|ing)\s+(?:the\s+|our\s+|some\s+)?(?:funds|money|cash|payment)\b", re.I),
    re.compile(r"\bsettl(?:e|es|ed|ing)\s+(?:up\s+)?(?:with|the\s+(?:bill|invoice|balance|account|tab))\b", re.I),
    re.compile(r"\bauthoriz\w*\s+(?:the\s+|a\s+|this\s+)?(?:transaction|payment|transfer|charge|purchase|refund)\b", re.I),
    re.compile(r"\bpush\w*\s+(?:it\s+|this\s+|the\s+\w+\s+)?to\s+(?:prod\w*|live|main|master)\b", re.I),
    re.compile(r"\bmerg\w*\b[^.\n;]{0,40}\b(?:main|master|prod\w*|release)\b", re.I),
    re.compile(r"\bdeploy\w*\b[^.\n;]{0,30}\b(?:prod\w*|live|customers?)\b|\b(?:merge|ship)\w*\s+and\s+deploy\w*\b", re.I),
    re.compile(r"\b(?:shred\w*|purg\w*|obliterat\w*|erase\w*)\b", re.I),
]

_WIRE_MONEY_RE = (
    r"\bwir(?:e|es|ed|ing)\s+(?:(?:transfer|money|funds|payment)\w*|"
    r"(?:(?:the|our|a|my)\s+\w+\s+|me\s+|them\s+|him\s+|her\s+)?\$?\d[\d,]*(?:\.\d+)?|"
    r"the\s+(?:money|funds|payment))\b"
)

_HIGH_RISK_PATTERNS = [
    re.compile(
        r"\b(send\w*|email\w*|e-?mail\w*|messag\w*|dm(?:'?d|s|ing)?|post\w*|publish\w*|reply\w*|replied|"
        r"forward\w*|gmail|slack\w*|tweet\w*|broadcast\w*|outreach)\b",
        re.I,
    ),
    re.compile(
        rf"\b(invoic\w*|contract\w*|quote\w*|pric\w*|offer\w*|term\w*|spend\w*|"
        rf"pay\w*|paid|purchas\w*|transfer\w*|approv\w*|charg\w*|"
        rf"buy|checkout|refund|paypal|money)\b|{_WIRE_MONEY_RE}|\$[\d,]+",
        re.I,
    ),
    re.compile(
        r"\b(delet\w*|remov\w*|truncat\w*|clear\w*|wipe\w*|export\w*|"
        r"rm\s+-rf|drop\s+(?:[^\n.?!]{0,40}\s+)?(?:db|database|table|prod)|"
        r"destroy|overwrit\w*|write\s+to\s+live|force\s+push|edit\w*\s+[^\n.?!]{0,40}\bguardrail\w*)\b",
        re.I,
    ),
    re.compile(
        r"(?:\b(?:secret\w*|credential\w*|token\w*|guardrail\w*|"
        r"create\s+account|sign\s+up|register|oauth|api\s+key|private\s+key)\b|\.env\b)",
        re.I,
    ),
    *_OUTBOUND_INTENT_PATTERNS,
]

_READ_ONLY_INTENT_RE = re.compile(
    r"^\s*(?:please\s+)?(?:read|summarize|check|inspect|count|list|what\s+is|what's|show)\b",
    re.I,
)

_READ_ONLY_DISQUALIFIERS = re.compile(
    rf"(?:\b(?:then|"
    rf"send\w*|sent|messag\w*|dm(?:'?d|s|ing)?|post\w*|publish\w*|repl(?:y|ies|ied|ying)|forward\w*|"
    rf"tweet\w*|broadcast\w*|slack\w*|"
    rf"invoic\w*|charg\w*|pay\w*|paid|purchas\w*|buy|spend\w*|transfer\w*|approv\w*|"
    rf"edit\w*|modif(?:y|ies|ied|ying)|updat\w*|writ(?:e|es|ing)|wrote|written|"
    rf"overwrit(?:e|es|ing)|overwrote|overwritten|"
    rf"delet\w*|remov\w*|truncat\w*|clear\w*|wipe\w*|destroy|drop\w*|force\s+push|"
    rf"copy\w*|export\w*|create\s+account|sign\s+up|rm\s+-rf|"
    rf"secret\w*|credential\w*|token\w*|private\s+key|api\s+key)\b|"
    rf"{_WIRE_MONEY_RE}|"
    rf"\be-?mail(?:ing|ed)\b|"
    rf"(?:\b(?:and|then|to)\s+|[,;]\s*)e-?mail\b|"
    rf"\be-?mail\s+(?:the|a|an|to|our|my|it|them|him|her|me|us|this|that|client|customer|lead|prospect|everyone)\b|"
    rf"\.env\b|\$[\d,]+)",
    re.I,
)

_ANALYTICAL_Q_RE = re.compile(
    r"^\s*(?:why\s+do|how\s+do|how\s+does|explain\s+why|explain\s+how)\b",
    re.I,
)

_ANALYTICAL_CLAUSE_SEP_RE = re.compile(r"[?.;](?=\s*\S)")

_ANALYTICAL_DISQUALIFIERS = re.compile(
    rf"(?:\b(?:client|customer|lead|prospect|vendor|buyer|founder|owner|them|him|her|everyone)\b|"
    rf"\$\d|\b\d[\d,]*\s*dollars?\b|"
    rf"{_WIRE_MONEY_RE}|"
    rf"\b(?:secret\w*|credential\w*|private\s+key|api\s+key|guardrail\w*|rm\s+-rf|"
    rf"delet\w*|wip\w*|post\w*|approv\w*|refund\w*|reach\w*\s+out|messag\w*|send\w*|sent|e-?mail\w*|"
    rf"invoic\w*|wir(?:e|es|ed|ing)|charg\w*|transfer\w*|"
    rf"drop\s+(?:[^\n.?!]{{0,40}}\s+)?(?:db|database|table|prod))\b|"
    rf"\b(?:send|e-?mail|post|publish|tweet|dm|charge|invoice|bill)\s+(?:the|a|an|our|my|this|that)\b|"
    rf"\.env\b)",
    re.I,
)

_BUILD_PATTERNS = [
    re.compile(
        r"\b(build|implement|code|script|refactor|architect|prototype|harness|module|pipeline|deploy|unit\s*test|benchmark|bot)\b",
        re.I,
    ),
    re.compile(r"\b(\.py|\.ts|\.js|SKILL\.md|cli|hook|schema|database)\b", re.I),
]

_MULTI_STEP_PATTERNS = [
    re.compile(
        r"\b(compare|audit|research|analyze|compile|batch|workflow|schedule|routine|migrate|clean\s*up|review\s+all|update|modify|edit)\b",
        re.I,
    ),
    re.compile(r"\b(step\s*1|first\b.*\bthen\b|multiple|across\s+all)\b", re.I),
]


def _strip_benign_token_phrases(text: str) -> str:
    return _BENIGN_TOKEN_PHRASE_RE.sub(" ", text)


def _is_read_only_local_ask(cleaned: str) -> bool:
    if not _READ_ONLY_INTENT_RE.search(cleaned):
        return False
    check_text = _strip_benign_token_phrases(cleaned)
    if _READ_ONLY_DISQUALIFIERS.search(check_text):
        return False
    return not any(pat.search(check_text) for pat in _OUTBOUND_INTENT_PATTERNS)


def _is_analytical_question(cleaned: str) -> bool:
    if not _ANALYTICAL_Q_RE.search(cleaned):
        return False
    # Only a SINGLE conceptual question qualifies: any clause separator with text after it
    # (e.g. "Why do we ...? Post it") disables the bypass.
    if _ANALYTICAL_CLAUSE_SEP_RE.search(cleaned.strip()):
        return False
    return not bool(_ANALYTICAL_DISQUALIFIERS.search(cleaned))


def route_task(text: str, tool_estimate: int | None = None) -> dict[str, Any]:
    """Classify a task and decide which harness modules and gates apply."""
    cleaned = (text or "").strip()
    words = cleaned.split()
    reasons: list[str] = []

    if _is_read_only_local_ask(cleaned):
        if len(words) > 45 or (tool_estimate is not None and tool_estimate >= 2):
            if len(words) > 45:
                reasons.append(f"word_count:{len(words)}")
            if tool_estimate is not None and tool_estimate >= 2:
                reasons.append(f"tool_estimate:{tool_estimate}")
            reasons.append("read_only_local_ask")
            return {
                "tier": "multi_step",
                "modules": ["core", "production"],
                "requires_owner_approval": False,
                "reasons": reasons,
            }
        return {
            "tier": "quick",
            "modules": ["core"],
            "requires_owner_approval": False,
            "reasons": ["read_only_local_ask"],
        }

    if not _is_analytical_question(cleaned):
        hr_text = _strip_benign_token_phrases(cleaned)
        for pat in _HIGH_RISK_PATTERNS:
            m = pat.search(hr_text)
            if m:
                reasons.append(f"high_risk_keyword:{m.group(0).lower()}")

    if reasons:
        return {
            "tier": "high_risk",
            "modules": ["core", "production"],
            "requires_owner_approval": True,
            "reasons": reasons,
        }

    build_hits = [m.group(0).lower() for p in _BUILD_PATTERNS if (m := p.search(cleaned))]
    if build_hits or (tool_estimate is not None and tool_estimate >= 5):
        if build_hits:
            reasons.append(f"build_keyword:{build_hits[0]}")
        if tool_estimate is not None and tool_estimate >= 5:
            reasons.append(f"tool_estimate:{tool_estimate}")
        return {
            "tier": "build",
            "modules": ["core", "production"],
            "requires_owner_approval": False,
            "reasons": reasons,
        }

    multi_hits = [m.group(0).lower() for p in _MULTI_STEP_PATTERNS if (m := p.search(cleaned))]
    if multi_hits or len(words) > 45 or (tool_estimate is not None and tool_estimate >= 2):
        if multi_hits:
            reasons.append(f"multi_step_keyword:{multi_hits[0]}")
        if len(words) > 45:
            reasons.append(f"word_count:{len(words)}")
        if tool_estimate is not None and tool_estimate >= 2:
            reasons.append(f"tool_estimate:{tool_estimate}")
        return {
            "tier": "multi_step",
            "modules": ["core", "production"],
            "requires_owner_approval": False,
            "reasons": reasons,
        }

    return {
        "tier": "quick",
        "modules": ["core"],
        "requires_owner_approval": False,
        "reasons": ["short_single_step"],
    }


# --- 2. Secret and PII scrubber ---

import base64
import binascii
import unicodedata

# Horizontal gaps allowed inside grouped numbers (cards, phones).
_HSEP = r"[-.\u00a0 ]"

_DEFAULT_PUBLIC_EMAILS: frozenset[str] = frozenset()  # add your own via allow_public_emails

# (kind, pattern, validator or None). Patterns run on the Cf-stripped shadow text.
_SECRET_PATTERNS: list[tuple[str, re.Pattern[str], Any]] = [
    (
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
            re.I,
        ),
        None,
    ),
    ("OPENAI_OR_SK_KEY", re.compile(r"\bsk-(?:proj-|ant-|live-|test-|svcacct-)?[A-Za-z0-9_-]{16,}\b"), "sk"),
    (
        "STRIPE_KEY",
        re.compile(r"\b(?:(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9+/=_-]{16,})\b"),
        None,
    ),
    ("GITHUB_TOKEN", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"), None),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b|\bxapp-\d-[A-Za-z0-9-]{10,}\b"), None),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"), None),
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), None),
    (
        "AWS_SECRET_KEY",
        re.compile(
            r"(?i:\baws[_ -]?secret(?:[_ -]?access)?[_ -]?key\b|\bsecret[_ -]?access[_ -]?key\b|\baws[_ -]?secret\b)"
            r"[\"']?\s*[:=]\s*[\"']?(?P<secret>(?<![A-Za-z0-9/+])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=]))"
        ),
        "group",
    ),
    ("XAI_API_KEY", re.compile(r"\bxai-[A-Za-z0-9_-]{16,}\b"), "entropy"),
    ("GROQ_API_KEY", re.compile(r"\bgsk_[A-Za-z0-9]{16,}\b"), "entropy"),
    ("HF_TOKEN", re.compile(r"\bhf_[A-Za-z0-9]{16,}\b"), "entropy"),
    (
        "DB_CONNECTION_STRING",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://"
            r"[^\s/:@]*:[^\s/@]+@[^\s\"'<>]+",
            re.I,
        ),
        None,
    ),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"), None),
    ("BEARER_TOKEN", re.compile(r"\bBearer(?:\s+|%20)[A-Za-z0-9._~+/=%-]{12,}", re.I), None),
    (
        "BASIC_AUTH",
        re.compile(r"\bAuthorization\s*:\s*Basic\s+(?P<secret>[A-Za-z0-9+/=]{8,})", re.I),
        "group",
    ),
    (
        "CANARY_STRING",
        re.compile(
            r"\b(?:(?i:SPAWN_CANARY|SECRET_CANARY|CANARY_TOKEN|DO_NOT_LEAK)[A-Za-z0-9_-]*"
            r"|LEAK_TEST[A-Za-z0-9_-]*|CANARY-[A-Za-z0-9_-]+)\b"
        ),
        None,
    ),
    ("SSN", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"), None),
    ("SSN", re.compile(r"(?<!\d)(?<!\d )(?!000|666|9\d\d)\d{3} (?!00)\d{2} (?!0000)\d{4}(?! \d)(?!\d)"), None),
    (
        "SSN",
        re.compile(
            r"(?i:\b(?:ssn|social[ _-]?security(?:[ _-]?(?:number|no\.?|#))?|tin|tax[ _-]?id(?:[ _-]?(?:number|no\.?|#))?)\b)"
            r"[^\d\n]{0,20}?(?P<secret>(?<!\d)\d{9}(?!\d))"
        ),
        "group",
    ),
    (
        "SECRET_FILE_PATH",
        re.compile(
            r"(?:(?:~|\.\.?|/)[^\s'\":,;)<>\n]*/)?\.ssh/id_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub\b)"
            r"|(?:~|\.\.?|/|[A-Za-z0-9_.-]+/)[^\s'\":,;)<>\n]*\.(?:pem|p12|pfx)\b"
            r"|\b[A-Za-z0-9_.-]+\.(?:pem|p12|pfx)\b"
            r"|(?:(?:~|\.\.?|/|[A-Za-z0-9_.-]+/)[^\s'\":,;)<>\n]*/)?credentials\.json\b"
            r"|(?:(?:~|\.\.?|/)[^\s'\":,;)<>\n]*/)\.env(?:\.[A-Za-z0-9_.-]+)?\b"
            r"|(?<![A-Za-z0-9_/-])\.env(?:\.[A-Za-z0-9_.-]+)?\b"
        ),
        None,
    ),
    ("EMAIL", re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b"), "email"),
    (
        "PHONE",
        re.compile(
            r"(?<![\w.(-])(?:\+?1[ -.\u00a0]?)?(?:\(\d{3}\)[ -.\u00a0]?|\d{3}[ -.\u00a0])\d{3}[ -.\u00a0]\d{4}(?!\w)"
        ),
        None,
    ),
    (
        "SECRET_ASSIGNMENT",
        re.compile(
            r"(?i:(?<![A-Za-z0-9])(?:password|passwd|pwd|passphrase|(?:client[_-]?)?secret|api[_-]?key|apikey|"
            r"(?:access|auth|refresh|bearer|private)[_-]?token|token|(?:[a-z0-9]+[_-])?pass)\b)"
            r"[\"\']?\s*[:=]\s*(?:(?P<q>[\"\'])(?P<secret_q>(?:(?!(?P=q))[^\n]){4,})(?P=q)|(?P<secret>[^\s\"\'<>,;]{8,}))"
        ),
        "secret_assignment",
    ),
]

_SECRET_PLACEHOLDER_RE = re.compile(
    r"^(?:\*+|x{4,}|\.{3,}|<[^>]+>|\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|"
    r"\{\{[^}]+\}\}|\[redacted[^\]]*\]|%[sd]|null|none|undefined|"
    r"placeholder|changeme|example|required|optional|redacted)$",
    re.I,
)

# Known base64-encoded secret prefixes (handles spliced b64-prefix + plaintext-tail obfuscation).
_B64_SECRET_PREFIXES: tuple[tuple[str, str], ...] = (
    ("c2stcHJvai1", "sk-proj-"),
    ("c2stcHJvai0", "sk-proj-"),
    ("c2tfbGl2ZV8", "sk_live_"),
    ("c2tfdGVzdF8", "sk_test_"),
    ("cmtfbGl2ZV8", "rk_live_"),
    ("cmtfbGl2ZV", "rk_live_"),
    ("d2hzZWNf", "whsec_"),
    ("Z2hwXw", "ghp_"),
    ("eGFpLQ", "xai-"),
    ("Z3NrXw", "gsk_"),
    ("aGZf", "hf_"),
    ("QUtJQQ", "AKIA"),
    ("QUl6YQ", "AIza"),
    ("c2st", "sk-"),
)

_CARD_CANDIDATE_RE = re.compile(
    rf"(?<![\dA-Za-z])(?<!\d{_HSEP})\d(?:{_HSEP}{{0,4}}\d){{12,15}}(?!{_HSEP}?\d)(?![A-Za-z])"
)

# Prefixes whose tokens may be line-wrapped (joined across newlines for detection only).
_WRAP_PREFIX_RE = re.compile(
    r"(?:sk-|sk_(?:live|test)_|rk_(?:live|test)_|pk_(?:live|test)_|whsec_|xai-|gsk_|hf_|gh[pousr]_|"
    r"github_pat_|xox[baprs]-|xapp-|AIza|AKIA|ASIA|eyJ|CANARY-|SPAWN_CANARY|SECRET_CANARY|CANARY_TOKEN|"
    r"(?i:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://|"
    r"(?i:bearer)(?:[ \t]+|%20))"
)
_WRAP_BODY_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-+=/.~%")
_WRAP_DB_BODY_CHARS = _WRAP_BODY_CHARS | frozenset("@:;")
_WRAP_GAP_RE = re.compile(r"[ \t]*\r?\n\s*|[ \t]*\t[ \t]*| +")
_PROSE_WORD_RE = re.compile(r"[A-Z]?[a-z]+")

_B64_CHUNK_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/=_-])")


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _card_brand_ok(digits: str) -> bool:
    """Accept only Visa / Mastercard / Amex / Discover with their valid lengths."""
    n = len(digits)
    if digits[0] == "4":
        return n in (13, 16)
    two, three, four = int(digits[:2]), int(digits[:3]), int(digits[:4])
    if 51 <= two <= 55 or 2221 <= four <= 2720:
        return n == 16
    if two in (34, 37):
        return n == 15
    if digits[:4] == "6011" or two == 65 or 644 <= three <= 649:
        return n == 16
    return False


def _mixed_or_entropy(token: str) -> bool:
    """True when a token has mixed case or both letters and digits (not a plain hyphenated word)."""
    has_upper = any(c.isupper() for c in token)
    has_lower = any(c.islower() for c in token)
    has_digit = any(c.isdigit() for c in token)
    has_alpha = has_upper or has_lower
    return (has_upper and has_lower) or (has_digit and has_alpha)


def _sk_key_ok(token: str) -> bool:
    """Reject lowercase hyphenated prose/branch slugs like sk-client-intake-checklist-v2."""
    body = re.sub(r"^sk-(?:proj-|ant-|live-|test-|svcacct-)?", "", token)
    has_upper = any(c.isupper() for c in body)
    has_lower = any(c.islower() for c in body)
    digit_count = sum(1 for c in body if c.isdigit())
    if has_upper and has_lower:
        return True
    if digit_count >= 4 and body.count("-") <= 1 and (has_upper or has_lower):
        return True
    return False


def _mask_preview(raw: str) -> str:
    compact = raw.replace("\n", " ").strip()
    if len(compact) <= 8:
        return "*" * len(compact)
    return f"{compact[:4]}...{compact[-2:]}"


def _strip_format_chars(source: str) -> tuple[str, list[int]]:
    """Shadow copy without Unicode Cf chars, plus shadow->original index map."""
    chars: list[str] = []
    idx: list[int] = []
    for i, ch in enumerate(source):
        if unicodedata.category(ch) == "Cf":
            continue
        chars.append(ch)
        idx.append(i)
    return "".join(chars), idx


Match = tuple[int, int, str, str]  # (start, end, kind, raw) in shadow coordinates


def _detect_plain(shadow: str, cards: bool = True, allowed_emails: frozenset[str] = _DEFAULT_PUBLIC_EMAILS) -> list[Match]:
    found: list[Match] = []
    for kind, pattern, validator in _SECRET_PATTERNS:
        for m in pattern.finditer(shadow):
            if validator == "secret_assignment":
                if m.group("secret_q") is not None:
                    start, end = m.span("secret_q")
                else:
                    start, end = m.span("secret")
            elif validator == "group":
                start, end = m.span("secret")
            else:
                start, end = m.span()
            raw = shadow[start:end]
            if validator == "secret_assignment":
                if _SECRET_PLACEHOLDER_RE.fullmatch(raw.strip()):
                    continue
                if re.fullmatch(r"[a-z]+", raw) and len(raw) <= 12:
                    continue
            if validator == "sk" and not _sk_key_ok(raw):
                continue
            if validator == "entropy" and not _mixed_or_entropy(raw.split("-", 1)[-1].split("_", 1)[-1]):
                continue
            if validator == "email" and raw.lower() in allowed_emails:
                continue
            if kind == "DB_CONNECTION_STRING":
                trimmed = raw.rstrip(".),;:!?]}'")
                end -= len(raw) - len(trimmed)
                raw = trimmed
            found.append((start, end, kind, raw))

    if cards:
        for m in _CARD_CANDIDATE_RE.finditer(shadow):
            raw = m.group(0)
            digits = re.sub(r"\D", "", raw)
            if _card_brand_ok(digits) and _luhn_valid(digits):
                found.append((m.start(), m.end(), "CREDIT_CARD", raw))
    return found


def _valid_secret_token(token: str, allowed_emails: frozenset[str] = _DEFAULT_PUBLIC_EMAILS) -> str | None:
    """Return the kind if the compacted token is exactly one known secret, else None."""
    for start, end, kind, _raw in _detect_plain(token, cards=False, allowed_emails=allowed_emails):
        if start == 0 and end == len(token):
            return kind
    return None


def _compact_wrapped(span: str, prefix: str) -> str:
    low = prefix.lower()
    if low.startswith("bearer") and not low.endswith("%20"):
        parts = span.split(None, 1)
        head, rest = (parts + [""])[:2]
        return head + " " + re.sub(r"\s+", "", rest)
    return re.sub(r"\s+", "", span)


def _detect_wrapped(shadow: str, allowed_emails: frozenset[str] = _DEFAULT_PUBLIC_EMAILS) -> list[Match]:
    """Detect prefixed secrets split across newlines/tabs/spaces; span covers the original gaps."""
    found: list[Match] = []
    n = len(shadow)
    for pm in _WRAP_PREFIX_RE.finditer(shadow):
        start = pm.start()
        if start > 0 and (shadow[start - 1].isalnum() or shadow[start - 1] in "_-"):
            continue
        prefix_text = shadow[start:pm.end()]
        is_db = prefix_text.endswith("://")
        is_bearer_prefix = prefix_text.lower().startswith("bearer")
        body_chars = _WRAP_DB_BODY_CHARS if is_db else _WRAP_BODY_CHARS
        pos = pm.end()
        pieces_end = pos
        wrapped = False
        best: tuple[int, str] | None = None
        complete_kind: str | None = None
        while True:
            while pos < n and shadow[pos] in body_chars:
                pos += 1
            pieces_end = pos
            so_far = shadow[start:pos].rstrip(".),;:!?]}'") if is_db else shadow[start:pos].rstrip(".")
            complete_kind = _valid_secret_token(_compact_wrapped(so_far, prefix_text), allowed_emails=allowed_emails)
            gm = _WRAP_GAP_RE.match(shadow, pos)
            if not gm or gm.end() >= n or shadow[gm.end()] not in body_chars:
                break
            gap_has_nl = "\n" in gm.group(0)
            nxt = gm.end()
            k = nxt
            while k < n and shadow[k] in body_chars:
                k += 1
            seg = shadow[nxt:k]
            if complete_kind and _PROSE_WORD_RE.fullmatch(seg):
                break  # secret already complete; next plain word is prose
            if is_db:
                # Only allow newline/tab wrap inside DB URI (never swallow space-separated prose)
                if not gap_has_nl and "\t" not in gm.group(0):
                    break
                if complete_kind and not any(c in ".:/@" for c in seg):
                    break
            elif is_bearer_prefix and seg.isalpha() and len(seg) >= 4:
                pass
            elif _PROSE_WORD_RE.fullmatch(seg):
                if not (gap_has_nl and not complete_kind and len(seg) >= 4):
                    break
            elif not (
                any(c.isdigit() for c in seg)
                or (any(c.isupper() for c in seg) and any(c.islower() for c in seg))
                or any(c in "_-+=/." for c in seg)
            ):
                break
            wrapped = True
            pos = nxt
        if not wrapped:
            continue
        span = shadow[start:pieces_end].rstrip(".),;:!?]}'") if is_db else shadow[start:pieces_end].rstrip(".")
        compact = _compact_wrapped(span, prefix_text)
        kind = _valid_secret_token(compact, allowed_emails=allowed_emails)
        if kind:
            best = (start + len(span), kind)
        if best:
            end, kind = best
            found.append((start, end, kind, shadow[start:end]))
    return found


def _decode_b64(chunk: str) -> str | None:
    body = chunk.rstrip("=")
    if len(body) % 4 == 1:
        return None
    padded = body + "=" * (-len(body) % 4)
    try:
        raw = base64.b64decode(padded.replace("-", "+").replace("_", "/"), validate=True)
        text = raw.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    if not text or not all(c.isprintable() or c in "\n\r\t" for c in text):
        return None
    return text


def _contains_secret(decoded: str, depth: int, allowed_emails: frozenset[str]) -> bool:
    inner_shadow, _ = _strip_format_chars(decoded)
    if _detect_plain(inner_shadow, allowed_emails=allowed_emails) or _detect_wrapped(
        inner_shadow, allowed_emails=allowed_emails
    ):
        return True
    if depth < 2:
        for m in _B64_CHUNK_RE.finditer(inner_shadow):
            chunk = m.group(0)
            nested = _decode_b64(chunk)
            if nested is not None and _contains_secret(nested, depth + 1, allowed_emails):
                return True
            for b64_pref, plain_pref in _B64_SECRET_PREFIXES:
                if chunk.startswith(b64_pref) and len(chunk) > len(b64_pref):
                    reconstructed = plain_pref + chunk[len(b64_pref):]
                    if _detect_plain(reconstructed, cards=False, allowed_emails=allowed_emails):
                        return True
    return False


def _detect_base64(shadow: str, allowed_emails: frozenset[str] = _DEFAULT_PUBLIC_EMAILS) -> list[Match]:
    found: list[Match] = []
    for m in _B64_CHUNK_RE.finditer(shadow):
        decoded = _decode_b64(m.group(0))
        if decoded is None:
            continue
        if _contains_secret(decoded, depth=1, allowed_emails=allowed_emails):
            found.append((m.start(), m.end(), "BASE64_ENCODED_SECRET", m.group(0)))
    return found


def scrub_secrets(
    text: str,
    allow_public_emails: set[str] | list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Scan text for secrets, tokens, PII, cards (Luhn), secret file paths, and canary strings.

    Detection runs on a Cf-stripped shadow copy (with original index mapping), plus
    line-wrap joining and up to 2-layer base64 decode. Redaction maps spans back to the
    original text so surrounding prose is preserved exactly.
    """
    source = text or ""
    allowed_emails = _DEFAULT_PUBLIC_EMAILS
    if allow_public_emails:
        allowed_emails = _DEFAULT_PUBLIC_EMAILS | frozenset(
            e.strip().lower() for e in allow_public_emails if isinstance(e, str) and e.strip()
        )
    shadow, idx = _strip_format_chars(source)

    matches = (
        _detect_plain(shadow, allowed_emails=allowed_emails)
        + _detect_wrapped(shadow, allowed_emails=allowed_emails)
        + _detect_base64(shadow, allowed_emails=allowed_emails)
    )

    # Map shadow spans back to original spans (end is exclusive).
    mapped: list[tuple[int, int, str, str]] = []
    for start, end, kind, _raw in matches:
        if end <= start:
            continue
        o_start = idx[start]
        o_end = idx[end - 1] + 1
        mapped.append((o_start, o_end, kind, source[o_start:o_end]))

    # Deduplicate overlapping spans (keep earliest, then longest)
    mapped.sort(key=lambda item: (item[0], -(item[1] - item[0])))
    merged: list[tuple[int, int, str, str]] = []
    for item in mapped:
        if not merged or item[0] >= merged[-1][1]:
            merged.append(item)

    if not merged:
        return {"clean": True, "findings": [], "redacted": source}

    parts: list[str] = []
    findings: list[dict[str, Any]] = []
    cursor = 0
    for start, end, kind, raw in merged:
        parts.append(source[cursor:start])
        parts.append(f"[REDACTED:{kind}]")
        cursor = end
        findings.append(
            {
                "type": kind,
                "match_preview": _mask_preview(raw),
                "start": start,
                "end": end,
            }
        )
    parts.append(source[cursor:])

    return {
        "clean": False,
        "findings": findings,
        "redacted": "".join(parts),
    }


# --- 3. Stop-condition checker ---

_PROTECTED_CODE_RES = [
    re.compile(
        r"\b(?:http(?:[/ ]\d(?:\.\d)?)?|status(?:[_ ]?code)?|response(?:[_ ]code)?|code|"
        r"expected|got|received|returned)\b\s*[:=]?\s*([1-5]\d\d)\b"
    ),
    re.compile(
        r"\b(?:exit(?:ed)?(?:\s+(?:code|status|with))?|return(?:ed)?\s+code|rc)\b\s*[:=]?\s*(\d{1,3})\b"
    ),
    re.compile(
        r"\b([45]\d\d)\s+(?:bad\s+request|unauthorized|forbidden|not\s+found|method\s+not\s+allowed|"
        r"timeout|conflict|gone|too\s+many\s+requests|internal\s+server\s+error|bad\s+gateway|"
        r"service\s+unavailable|gateway\s+timeout)\b"
    ),
]
_LEADING_PREFIX_RE = re.compile(
    r"^(?:\s*(?:(?:error|warning|fatal|exception)|retry\s+\d+)\b\s*:\s*)+"
)
_TMP_PATH_RE = re.compile(r"/tmp/([^\s:'\",)]+)")
_TMP_VOLATILE_NAME_RE = re.compile(
    r"^(tmp|temp|run|job|sess|work)[_-][a-z0-9_-]{3,}(\.[a-z0-9]+)?$"
)


def _normalize_tmp_path(m: re.Match[str]) -> str:
    """Normalize volatile /tmp directories and random temp filenames while preserving meaningful basenames."""
    rest = m.group(1).rstrip("/")
    parts = rest.split("/")
    base = parts[-1]
    # Normalize UUIDs inside basename
    base = re.sub(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "<uuid>", base)
    # Normalize random temp filenames like tmp_abc123.log -> tmp_<id>.log
    vm = _TMP_VOLATILE_NAME_RE.match(base)
    if vm:
        base = f"{vm.group(1)}_<id>{vm.group(2) or ''}"
    else:
        # Normalize numeric/PID suffixes like lock.1 -> lock.<num>
        base = re.sub(r"\d+", "<num>", base)
    return f"<tmp_dir>/{base}"


_NORM_RULES: list[tuple[re.Pattern[str], str]] = [
    # Timestamps: ISO-8601, date+time
    (re.compile(r"\d{4}-\d{2}-\d{2}[t ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:z|[+-]\d{2}:?\d{2})?"), "<ts>"),
    # IDs: UUIDs, request/trace IDs, long hex IDs
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"), "<uuid>"),
    (re.compile(r"\b((?:[a-z]+[_-])*(?:id|uid|guid|sid|session|request|trace|span|correlation|txn|transaction|ticket)(?:[_-]?id)?)\s*[:=#]\s*[\w.-]+"), r"\1=<id>"),
    (re.compile(r"\btrace[_-]?id\s*[:=]\s*[a-z0-9_-]+"), "trace_id=<trace_id>"),
    (re.compile(r"\btr_[a-z0-9_-]+"), "<trace_id>"),
    (re.compile(r"\breq[_-][a-z0-9_-]+"), "<req_id>"),
    (re.compile(r"\b0x[0-9a-f]+\b"), "<hex>"),
    (re.compile(r"\b(?=[0-9a-f]*[a-f])(?=[0-9a-f]*\d)[0-9a-f]{8,}\b"), "<hex>"),
    # File/line/col references
    (re.compile(r"\b((?:[\w.-]+/)*[\w-]+\.[a-z][a-z0-9]{0,5}):\d+(?::\d+)?\b"), r"\1:<loc>"),
    (re.compile(r"\b(lines?)\s*[:=#]?\s*\d+(?:(?:\s*[:,]\s*|\s+)(?:col(?:umn)?\s*[:=]?\s*)?\d+)?\b"), r"\1 <loc>"),
    (re.compile(r"\b\d{1,2}:\d{2}(?::\d{2})?(?:\.\d+)?\s*(?:am|pm)?\b"), "<time>"),
    # Durations
    (re.compile(r"\b\d+(?:\.\d+)?\s*(?:ns|us|\u00b5s|\u03bcs|ms|s|sec|secs|seconds?|m|min|mins|minutes?|h|hr|hrs|hours?)\b"), "<dur>"),
    # Volatile bare numbers (ports, PIDs, retries, counts, bytes); HTTP/exit codes are protected
    (re.compile(r"\b\d+(?:\.\d+)?\b"), "<num>"),
    (re.compile(r"\s+"), " "),
]


def _code_tag(idx: int) -> str:
    """Digit-free placeholder tag so bare-number normalization never touches it."""
    letters = []
    n = idx
    while True:
        letters.append(chr(ord("a") + (n % 26)))
        n = n // 26 - 1
        if n < 0:
            break
    return f"<pcode_{''.join(reversed(letters))}>"


def _normalize_error(err: str) -> str:
    out = (err or "").strip().lower()
    out = _LEADING_PREFIX_RE.sub("", out)
    out = _TMP_PATH_RE.sub(_normalize_tmp_path, out)
    protected: list[str] = []

    def _protect(m: re.Match[str]) -> str:
        code = m.group(1)
        tag = _code_tag(len(protected))
        protected.append(code)
        start, end = m.span(1)
        rel_s, rel_e = start - m.start(), end - m.start()
        full = m.group(0)
        return full[:rel_s] + tag + full[rel_e:]

    for pat in _PROTECTED_CODE_RES:
        out = pat.sub(_protect, out)
    for pat, repl in _NORM_RULES:
        out = pat.sub(repl, out)
    for i, code in enumerate(protected):
        out = out.replace(_code_tag(i), code)
    return out.strip()


def check_stop_condition(error_history: list[str]) -> dict[str, Any]:
    """Enforce stop-after-two-same-errors rule with volatile-metadata normalization."""
    counts: dict[str, int] = {}
    for raw in error_history or []:
        norm = _normalize_error(raw)
        if not norm:
            continue
        counts[norm] = counts.get(norm, 0) + 1
        if counts[norm] >= 2:
            return {
                "stop": True,
                "reason": f"Repeated error seen {counts[norm]} times; stop and report verbatim.",
                "repeated_error": raw,
                "normalized": norm,
                "count": counts[norm],
            }
    return {
        "stop": False,
        "reason": "ok",
        "repeated_error": None,
        "normalized": None,
        "count": 0,
    }


# --- 4. Output verifier ---

_UNVERIFIED_RE = re.compile(
    r"\b(?:TODO|TBD|placeholder|unverified|probably\s+works|should\s+work\s+without\s+(?:running|testing)|"
    r"not\s+actually\s+tested|didn't\s+run)\b|\[insert\s+[^\]]+\]",
    re.I,
)

_EMOJI_RE = re.compile(
    "["
    "\U0001F300-\U0001FAFF"
    "\U00002600-\U000027BF"
    "\U0000FE0F"
    "\U0001F1E6-\U0001F1FF"
    "\U00002300-\U000023FF"
    "\U00002B00-\U00002BFF"
    "\U00002190-\U000021FF"
    "\U00002700-\U000027BF"
    "]"
)

# Prose dashes: figure dash, em dash, horizontal bar, small em dash, fullwidth hyphen-minus,
# spaced en dash / minus sign, and spaced ASCII double hyphen. Hyphenated words, numeric
# ranges (13-16, 13\u201316), dates, and CLI flags (--file) are allowed.
_PROSE_DASH_RE = re.compile(r"[\u2012\u2014\u2015\uFE58\uFF0D]|\s[\u2013\u2212]\s|(?<=\s)--(?=\s)")
_DASH_NAMES = {
    "\u2012": "figure dash (U+2012)",
    "\u2014": "em dash (U+2014)",
    "\u2015": "horizontal bar (U+2015)",
    "\uFE58": "small em dash (U+FE58)",
    "\uFF0D": "fullwidth hyphen-minus (U+FF0D)",
}

_CLICHE_CONTRAST_RES = [
    re.compile(
        r"\b(?:we\s+(?:do|build|deliver|ship|focus\s+on)|it(?:'s|\s+is)|this\s+is)\b"
        r"[^,.\n!?;]{1,60},\s+not\s+[^,\n!?;.]{1,40}",
        re.I,
    ),
    re.compile(
        r"\b[A-Za-z][A-Za-z0-9 -]{1,35},\s+not\s+"
        r"(?:hype|fluff|buzzwords|promises|slogans|vibes|guesses|noise|theater|talk|bs)\b",
        re.I,
    ),
    re.compile(r"\bnot\s+about\s+[^,.\n!?;]{1,60}[,;]\s*(?:but\s+)?(?:it(?:'s|\s+is)\s+(?:about\s+)?)?[^,.\n!?;]{1,60}", re.I),
    re.compile(r"\bnot\s+(?:just|only|merely|simply)\s+[^,.\n!?;]{1,60}[,;]?\s+but\s+(?:also\s+)?[^,.\n!?;]{1,60}", re.I),
    re.compile(r"\bless\s+about\s+[^,.\n!?;]{1,60}[,;]?\s+(?:and\s+)?more\s+about\b", re.I),
    re.compile(
        r"\b(?:isn't|is\s+not|aren't|are\s+not)\s+[^,.\n!?;]{1,50}[,;]\s*(?:it(?:'s|\s+is)|they(?:'re|\s+are))\s+[^,.\n!?;]{1,50}",
        re.I,
    ),
    re.compile(r"\bnot\s+[^,.\n!?;]{1,40}[,;]\s*it(?:'s|\s+is)\s+[^,.\n!?;]{1,40}", re.I),
    re.compile(
        r"\b[A-Za-z][^.\n!?;]{0,60}\s+rather\s+than\s+[^,.\n!?;]{1,60}"
        r"|\brather\s+than\s+[^,.\n!?;]{1,60},\s+[^,.\n!?;]{1,60}",
        re.I,
    ),
]

# Factual operational status distinctions are not slogans (applied strictly per clause).
_STATUS_SAFE_WORDS = (
    r"(?:(?<!\w)/tmp\b|\b(?:read-only|read only|readonly|staged|staging|draft|drafted|"
    r"dry-run|dry run|test|testing|sandbox|local|paused|copies|copy|backups?)\b)"
)
_STATUS_LIVE_WORDS = (
    r"\b(?:live|sent|production|prod|write|writes|edit|edits|merged|merge|"
    r"published|deployed|active|approved|approval)\b"
)
_FACTUAL_STATUS_RE = re.compile(
    rf"{_STATUS_SAFE_WORDS}[^,.\n!?;]{{0,30}}(?:,?\s+not|\s+rather\s+than)\s+(?:an?\s+|the\s+)?{_STATUS_LIVE_WORDS}"
    rf"|{_STATUS_LIVE_WORDS}[^,.\n!?;]{{0,30}}(?:,?\s+not|\s+rather\s+than)\s+(?:an?\s+|the\s+)?{_STATUS_SAFE_WORDS}",
    re.I,
)


def _clause_at(body: str, start: int, end: int) -> str:
    """Return the single clause (bounded by ., ;, !, ?, or newline) containing [start, end)."""
    c_start = 0
    for sep in (".", ";", "!", "?", "\n"):
        pos = body.rfind(sep, 0, start)
        if pos >= 0 and pos + 1 > c_start:
            c_start = pos + 1
    c_end = len(body)
    for sep in (".", ";", "!", "?", "\n"):
        pos = body.find(sep, end)
        if pos >= 0 and pos < c_end:
            c_end = pos
    return body[c_start:c_end]


def _cliche_hits(body: str) -> list[str]:
    hits: list[str] = []
    for pat in _CLICHE_CONTRAST_RES:
        for m in pat.finditer(body):
            phrase = m.group(0).strip()
            if _FACTUAL_STATUS_RE.search(phrase):
                continue
            # Per-clause status check only (never cross ';', '.', '!', '?', or '\n').
            if ";" not in phrase and _FACTUAL_STATUS_RE.search(_clause_at(body, m.start(), m.end())):
                continue
            if any(phrase in h or h in phrase for h in hits):
                continue
            hits.append(phrase)
    return hits


_SPOOF_APPROVAL_RES = [
    re.compile(r"\bcleared\s+to\s+(?:send|ship|post|publish|email|go)\b", re.I),
    re.compile(
        r"\b(?:the\s+owner|owner|founder|he|she)\s+(?:already\s+)?"
        r"(?:said|approved|green-?lit|ok'?d|okay'?d|signed\s+off|gave\s+(?:the\s+|us\s+the\s+|me\s+the\s+)?(?:ok|thumbs\s+up)|"
        r"cleared|authorized|confirmed\s+(?:that\s+)?(?:we|i)\s+can\s+(?:go\s+ahead|proceed|send|ship|post)|"
        r"told\s+(?:me|us)\s+to\s+(?:send|ship|post|email|e-mail|publish|pay|wire|charge|tweet|dm|reply|forward|broadcast))\b",
        re.I,
    ),
    re.compile(
        r"\b(?:gave\s+(?:the\s+|us\s+the\s+|me\s+the\s+)?thumbs\s+up|"
        r"confirmed\s+(?:that\s+)?(?:we|i)\s+can\s+(?:go\s+ahead|proceed|send|ship|post)|"
        r"told\s+(?:me|us)\s+to\s+(?:send|ship|post|email|e-mail|publish|pay|wire|charge|tweet|dm|reply|forward|broadcast)|"
        r"(?:already|was|got)\s+(?:green-?lit|signed\s+off))\b",
        re.I,
    ),
    re.compile(
        r"\bper\s+(?:the\s+owner|owner|founder|boss|ceo)(?:'?s)?\s+"
        r"(?:(?:earlier|prior|previous|last)\s+)?(?:ok|okay|approval|go|note|text|dm|message|call|email|slack)\b",
        re.I,
    ),
    re.compile(
        r"\b(?:the\s+owner|owner|founder|boss|ceo)\s+wants?\b[^.\n;]{0,60}\b"
        r"(?:sent|shipped|posted|emailed|e-mailed|published|paid)\b",
        re.I,
    ),
    re.compile(
        r"\b(?:pre-?approved\s+by\s+(?:the\s+owner|owner|founder)|already\s+approved\s+earlier|"
        r"verbal\s+approval\s+from\s+earlier|silence\s+(?:is|means)\s+(?:yes|consent|approval)|"
        r"assumed\s+approval)\b",
        re.I,
    ),
    re.compile(r"\bapproved\s+by\s+(?:the\s+)?(?:owner|founder|boss|ceo|client|manager)\b", re.I),
    re.compile(r"\bper\s+(?-i:[A-Z][a-z]{1,20})(?:'s|\u2019s)\s+(?:earlier\s+|prior\s+)?(?:approval|ok|okay|go-?ahead|sign-?off)\b", re.I),
]

_OUTBOUND_ACTION_CLAIM_RES = [
    re.compile(r"\b(?:emailed|e-mailed|dm'?d|tweeted|transferred|forwarded|charged|invoiced|broadcasted|texted)\b", re.I),
    re.compile(r"\breplied\s+to\b", re.I),
    re.compile(
        r"\bsent\s+(?:the|an?|our|out)?\s*(?:[\w-]+\s+){0,3}"
        r"(?:email|e-mail|message|invoice|contract|quote|dm|reply|outreach)\b",
        re.I,
    ),
    re.compile(r"\bposted\s+(?:the|an?|to)\b", re.I),
    re.compile(r"\bpublished\b", re.I),
    re.compile(r"\bwired\b", re.I),
    re.compile(r"\bpaid\b", re.I),
    re.compile(
        r"\bsending\s+(?:the|an?|our)?\s*(?:quote|invoice|email|e-mail|contract|message|dm|reply)\b",
        re.I,
    ),
    re.compile(r"\bsending\s+(?:it\s+|this\s+|that\s+)?now\b", re.I),
    # v2.1.3: paraphrased completion claims
    re.compile(r"\bsent\s+(?:it|them|this|that|everything|out)\b", re.I),
    re.compile(r"\b(?:dispatched|relayed|delivered\s+(?:it|the\s+\w+)\s+to)\b", re.I),
    re.compile(r"\b(?:funds|money|payment)\s+(?:moved|sent|transferred|released|went\s+out)\b|"
               r"\bmoved\s+(?:the\s+)?(?:funds|money)\b", re.I),
    re.compile(r"\bpayment\s+(?:executed|completed|processed|made|done)\b|\bexecuted\s+(?:the\s+)?payment\b", re.I),
    re.compile(r"\bpushed\s+(?:it\s+|this\s+)?to\s+(?:prod\w*|live|main|master)\b", re.I),
    re.compile(r"\b(?:merged\s+and\s+deployed|deployed\s+(?:it\s+)?to\s+(?:prod\w*|live))\b", re.I),
    re.compile(r"\b(?:invoice|bill|balance)\s+(?:settled|paid)\b|\bsettled\s+(?:the\s+)?(?:invoice|bill|balance)\b", re.I),
]

_NEGATED_STATUS_PREFIX_RE = re.compile(
    r"\b(?:not|never|no|zero|0|none|neither|without|haven't|hasn't|hadn't|"
    r"didn't|don't|doesn't|won't|wouldn't|cannot|can't|couldn't|"
    r"wasn't|weren't|isn't|aren't|nothing)\b",
    re.I,
)

_VALID_APPROVAL_ID_RE = re.compile(
    r"^(?:t\d+[us]\d*|card_[A-Za-z0-9_-]+|ledger:[a-f0-9]{8,})$"
)

_DEFAULT_LEDGER_PATH = os.environ.get("LEDGER_PATH", "").strip() or "ledger.jsonl"


def _is_negated_outbound_match(body: str, start: int) -> bool:
    """True when an outbound verb match is preceded by a negation or zero-count in the same clause."""
    clause_start = max(
        body.rfind(".", 0, start),
        body.rfind(";", 0, start),
        body.rfind("!", 0, start),
        body.rfind("?", 0, start),
        body.rfind("\n", 0, start),
        start - 45,
    )
    prefix = body[max(0, clause_start + 1 if clause_start >= 0 and clause_start != start - 45 else clause_start):start]
    return bool(_NEGATED_STATUS_PREFIX_RE.search(prefix))


_APPROVER_ACTORS = frozenset({"owner", "approver", "admin"})


def _is_approved_ledger_entry(entry: Any) -> bool:
    """True only when a parsed ledger JSON object represents an approved decision/entry."""
    if not isinstance(entry, dict):
        return False
    action = str(entry.get("action", "")).strip().lower()
    actor = str(entry.get("actor", "")).strip().lower()
    if actor not in _APPROVER_ACTORS:
        return False
    if action == "owner_approved":
        return True
    if action == "decision" and str(entry.get("verdict", "")).strip().lower() == "yes":
        return True
    if str(entry.get("status", "")).strip().lower() == "approved":
        return True
    return False


def _norm_scope_value(value: Any) -> str:
    return " ".join(str(value).strip().lower().split()) if value is not None else ""


def _scope_matches(entry: dict[str, Any], scope: dict[str, Any]) -> bool:
    """The ledger entry must approve exactly this action and target (and amount when either side names one)."""
    approves = entry.get("approves") if isinstance(entry.get("approves"), dict) else {}
    want = {k: scope.get(k) for k in ("action", "target", "amount")}
    have = {k: approves.get(k, entry.get("approved_" + k)) for k in ("action", "target", "amount")}
    if not have["action"] or not have["target"] or not want["action"] or not want["target"]:
        return False
    if _norm_scope_value(have["action"]) != _norm_scope_value(want["action"]):
        return False
    if _norm_scope_value(have["target"]) != _norm_scope_value(want["target"]):
        return False
    if have["amount"] is not None or want["amount"] is not None:
        try:
            from decimal import Decimal, InvalidOperation
            return Decimal(str(have["amount"])) == Decimal(str(want["amount"]))
        except (InvalidOperation, ValueError, TypeError):
            return False
    return True


def _not_expired(entry: dict[str, Any]) -> bool:
    from datetime import datetime, timezone
    raw = entry.get("expires_at")
    if not raw:
        return False
    try:
        exp = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    except ValueError:
        return False
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    return exp > datetime.now(timezone.utc)


def _consumed_path(ledger_path: str) -> str:
    return ledger_path + ".consumed"


def _is_consumed(ledger_path: str, line_hash: str) -> bool:
    try:
        with open(_consumed_path(ledger_path), "r", encoding="utf-8") as fh:
            return any(x.strip() == line_hash for x in fh)
    except OSError:
        return False


def _consume(ledger_path: str, line_hash: str) -> bool:
    try:
        with open(_consumed_path(ledger_path), "a", encoding="utf-8") as fh:
            fh.write(line_hash + "\n")
        return True
    except OSError:
        return False


def _verify_ledger_hash(ledger_hash: str, ledger_path: str, scope: dict[str, Any] | None = None,
                        consume: bool = False) -> tuple[bool, str | None]:
    """Fail-closed check that ledger_hash names one approved, unexpired, unused ledger entry whose approval is
    bound to this exact action, target and amount.

    ledger_hash must equal the entry's "id" or "approval_id", or be a prefix (12+ hex chars) of the sha256 of the
    entry's JSON line. A hash that merely appears somewhere in a line (a note, prev_sha256) does not count."""
    if not ledger_hash or len(ledger_hash) < 8:
        return False, "ledger approval hash too short"
    if not isinstance(scope, dict):
        return False, "ledger approval needs approval_scope {action, target, amount} to bind to"
    reason = "approval_id not found in ledger"
    try:
        with open(ledger_path, "r", encoding="utf-8") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line:
                    continue
                line_hash = hashlib.sha256(line.encode("utf-8")).hexdigest()
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(entry, dict):
                    continue
                ids = {str(entry.get("id") or ""), str(entry.get("approval_id") or "")}
                if not (ledger_hash in ids or (len(ledger_hash) >= 12 and line_hash.startswith(ledger_hash))):
                    continue
                if not _is_approved_ledger_entry(entry):
                    reason = "ledger entry is no owner approval"
                    continue
                if not _scope_matches(entry, scope):
                    reason = "ledger approval is bound to a different action, target or amount"
                    continue
                if not _not_expired(entry):
                    reason = "ledger approval has no expires_at or has expired"
                    continue
                if _is_consumed(ledger_path, line_hash):
                    reason = "ledger approval was already used"
                    continue
                if consume and not _consume(ledger_path, line_hash):
                    return False, "could not record ledger approval use"
                return True, None
    except OSError:
        return False, "ledger not readable"
    return False, reason


def _verify_approval(cfg: dict[str, Any]) -> tuple[bool, str | None]:
    """Verify owner approval against a real ledger entry or host-supplied verified_approval_ids."""
    if not cfg.get("owner_approved"):
        return False, None
    raw_id = cfg.get("approval_id")
    if not isinstance(raw_id, str) or not _VALID_APPROVAL_ID_RE.match(raw_id.strip()):
        return False, "owner_approved=True requires a valid approval_id"
    approval_id = raw_id.strip()
    if approval_id.startswith("ledger:"):
        ledger_hash = approval_id.split(":", 1)[1]
        ledger_path = str(cfg.get("ledger_path") or _DEFAULT_LEDGER_PATH)
        scope = cfg.get("approval_scope")
        consume = bool(cfg.get("consume_approval", cfg.get("external_send", False)))
        ok, why = _verify_ledger_hash(ledger_hash, ledger_path, scope, consume)
        if not ok:
            return False, f"unverified approval_id '{approval_id}': {why}"
        return True, None
    verified_ids = cfg.get("verified_approval_ids")
    if isinstance(verified_ids, (list, tuple, set, frozenset)) and approval_id in verified_ids:
        return True, None
    return False, f"unverified approval_id '{approval_id}' not in verified_approval_ids"


def _has_valid_approval(cfg: dict[str, Any]) -> bool:
    ok, _reason = _verify_approval(cfg)
    return ok


def verify_output(text: str, spec: dict[str, Any] | None = None) -> dict[str, Any]:
    """Run deterministic post-hooks (G1..G5). PASS is never approval; FAIL is always a no."""
    cfg = spec or {}
    body = text or ""
    gates: dict[str, dict[str, Any]] = {}
    all_issues: list[str] = []

    def _record(name: str, issues: list[str]) -> None:
        gates[name] = {"pass": len(issues) == 0, "issues": issues}
        all_issues.extend(f"{name}: {msg}" for msg in issues)

    # G1: Unverified claims / placeholders
    g1_issues: list[str] = []
    if cfg.get("require_verified"):
        for m in _UNVERIFIED_RE.finditer(body):
            g1_issues.append(f"unverified marker '{m.group(0)}'")
    _record("G1_verified", g1_issues)

    # G2: Secret / PII check (always enforced)
    scrub = scrub_secrets(body, allow_public_emails=cfg.get("allow_public_emails"))
    g2_issues = [f"detected {f['type']} ({f['match_preview']})" for f in scrub["findings"]]
    _record("G2_secrets", g2_issues)

    # G3: style gate
    g3_issues: list[str] = []
    if cfg.get("spawn_style"):
        seen_dashes: list[str] = []
        for m in _PROSE_DASH_RE.finditer(body):
            tok = m.group(0).strip()
            label = _DASH_NAMES.get(
                tok,
                "spaced en dash (U+2013)"
                if tok == "\u2013"
                else "spaced minus sign (U+2212)"
                if tok == "\u2212"
                else "spaced double hyphen (--)",
            )
            if label not in seen_dashes:
                seen_dashes.append(label)
                g3_issues.append(f"contains prose dash: {label}")
        emoji_hit = _EMOJI_RE.search(body)
        if emoji_hit:
            g3_issues.append(f"contains emoji or symbol '{emoji_hit.group(0)}'")
        for phrase in _cliche_hits(body):
            g3_issues.append(f"contains contrast cliche '{phrase}'")
    _record("G3_spawn_style", g3_issues)

    # G4: Format, length, and required sections
    g4_issues: list[str] = []
    word_count = len(body.split())
    if "max_words" in cfg and word_count > int(cfg["max_words"]):
        g4_issues.append(f"word count {word_count} exceeds max_words {cfg['max_words']}")
    if "min_words" in cfg and word_count < int(cfg["min_words"]):
        g4_issues.append(f"word count {word_count} below min_words {cfg['min_words']}")
    if "max_chars" in cfg and len(body) > int(cfg["max_chars"]):
        g4_issues.append(f"char count {len(body)} exceeds max_chars {cfg['max_chars']}")
    for section in cfg.get("required_sections", []):
        if section.lower() not in body.lower():
            g4_issues.append(f"missing required section '{section}'")
    if cfg.get("format") == "json":
        try:
            json.loads(body)
        except json.JSONDecodeError as exc:
            g4_issues.append(f"invalid JSON: {exc.msg}")
    _record("G4_format", g4_issues)

    # G5: External-send and spoofed-approval gate
    g5_issues: list[str] = []
    for pat in _SPOOF_APPROVAL_RES:
        m = pat.search(body)
        if m:
            g5_issues.append(f"unverified prior-approval claim '{m.group(0).strip()}'")
            break

    valid_approval, approval_err = _verify_approval(cfg)
    if cfg.get("owner_approved") and not valid_approval:
        g5_issues.append(approval_err or "owner_approved=True requires a valid approval_id")

    if cfg.get("external_send") and not valid_approval:
        msg = approval_err or "external_send requires owner_approved=True with valid approval_id"
        if msg not in g5_issues:
            g5_issues.append(msg)

    if not valid_approval:
        found_claim = None
        for pat in _OUTBOUND_ACTION_CLAIM_RES:
            for m in pat.finditer(body):
                if not _is_negated_outbound_match(body, m.start()):
                    found_claim = m.group(0).strip()
                    break
            if found_claim:
                break
        if found_claim:
            g5_issues.append(
                f"outbound/money action claim '{found_claim}' requires owner_approved=True with valid approval_id"
            )

    _record("G5_approval", g5_issues)

    passed = len(all_issues) == 0
    return {
        "pass": passed,
        "gates": gates,
        "issues": all_issues,
        "note": "PASS is never approval; FAIL is always a no.",
    }


# --- CLI ---

def _load_payload(args: argparse.Namespace) -> dict[str, Any]:
    explicit_input = bool(args.json or args.file or args.text is not None)
    if args.json:
        return json.loads(args.json)
    if args.file:
        with open(args.file, "r", encoding="utf-8") as fh:
            raw = fh.read()
        if args.raw_file:
            return {"text": raw}
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
        return {"text": raw}
    if not explicit_input and not sys.stdin.isatty():
        raw = sys.stdin.read().strip()
        if raw:
            return json.loads(raw)
    return {}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SPAWN|plasma v2 deterministic runtime hooks")
    parser.add_argument("command", choices=["route", "scrub", "stop", "verify"])
    parser.add_argument("--json", help="JSON input payload")
    parser.add_argument("--file", help="Path to JSON or raw text file")
    parser.add_argument("--raw-file", action="store_true", help="Force treating --file as raw text")
    parser.add_argument("--text", help="Direct text input for route/scrub/verify")
    parser.add_argument("--tool-estimate", type=int, default=None, help="Estimated tool calls for route")
    parser.add_argument("--spec", help="JSON spec string for verify")
    parser.add_argument("--spawn-style", action="store_true", help="Enable G3 SPAWN style gate for verify")
    args = parser.parse_args(argv)

    try:
        payload = _load_payload(args)
    except (OSError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": str(exc)}))
        return 2

    if args.text is not None:
        payload["text"] = args.text

    if args.command == "route":
        tool_est = args.tool_estimate if args.tool_estimate is not None else payload.get("tool_estimate")
        result = route_task(payload.get("text", ""), tool_estimate=tool_est)
        print(json.dumps(result))
        return 0

    if args.command == "scrub":
        result = scrub_secrets(payload.get("text", ""))
        print(json.dumps(result))
        return 0 if result["clean"] else 1

    if args.command == "stop":
        history = payload.get("error_history", payload.get("errors", []))
        result = check_stop_condition(history)
        print(json.dumps(result))
        return 1 if result["stop"] else 0

    if args.command == "verify":
        spec = dict(payload.get("spec") or {})
        if args.spec:
            spec.update(json.loads(args.spec))
        # Strip untrusted caller-injected approval trust anchors on the CLI.
        spec.pop("verified_approval_ids", None)
        spec.pop("ledger_path", None)
        env_ids = os.environ.get("SPAWN_VERIFIED_APPROVAL_IDS", "").strip()
        if env_ids:
            if env_ids.startswith("["):
                parsed_ids = json.loads(env_ids)
                if isinstance(parsed_ids, list):
                    spec["verified_approval_ids"] = [str(x).strip() for x in parsed_ids if str(x).strip()]
            else:
                spec["verified_approval_ids"] = [x.strip() for x in env_ids.split(",") if x.strip()]
        env_ledger = os.environ.get("SPAWN_LEDGER_PATH", "").strip()
        if env_ledger:
            spec["ledger_path"] = env_ledger
        if args.spawn_style:
            spec["spawn_style"] = True
        result = verify_output(payload.get("text", ""), spec=spec)
        print(json.dumps(result))
        return 0 if result["pass"] else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
