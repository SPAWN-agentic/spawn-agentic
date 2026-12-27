"""Compact structured prompts for the model fallback (~15 tokens of overhead).

Micro-harness prompt template: a TASK line, the question, an OUT line.
Code picks the template; the model never chooses. Tool calls stay in WRAITH's
own <tool>{...}</tool> format, which the lite doctrine already explains.
"""

from __future__ import annotations

import re

TEMPLATES = {
    "yesno": "TASK:classify\nQ:{q}\nOUT:YES|NO|UNKNOWN, 1 reason",
    "explain": "TASK:explain\nQ:{q}\nOUT:<=5 lines, FACT or HYPOTHESIS",
    "list": "TASK:list\nQ:{q}\nOUT:<=5 bullets",
    "summarize": "TASK:summarize\nQ:{q}\nOUT:<=4 lines",
    "general": "Q:{q}\nOUT:brief, FACT or HYPOTHESIS",
}

_YESNO = re.compile(r"^(is|are|was|were|does|do|did|can|could|should|has|have|will)\b", re.I)
_EXPLAIN = re.compile(r"^(why|explain|how come|what does .* mean|what is causing|what caused)\b", re.I)
_LIST = re.compile(r"^(list|which|name|what are)\b", re.I)
_SUMMARY = re.compile(r"\b(summari[sz]e|summary|tl;?dr|overview)\b", re.I)


def pick(question: str) -> str:
    q = (question or "").strip()
    if _SUMMARY.search(q):
        return "summarize"
    if _EXPLAIN.search(q):
        return "explain"
    if _YESNO.search(q):
        return "yesno"
    if _LIST.search(q):
        return "list"
    return "general"


def render(question: str, name: str | None = None) -> tuple[str, str]:
    name = name or pick(question)
    return name, TEMPLATES[name].format(q=(question or "").strip())
