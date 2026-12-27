"""Phase 2: read-only tools the model may call, and nothing else.

Protocol. The model asks for a tool by writing, on its own line::

    <tool>{"name": "list_findings", "args": {"severity": "high"}}</tool>

WRAITH parses the call, checks the name against ``ALLOWLIST``, validates the
arguments, runs the tool on a READ-ONLY SQLite connection (``mode=ro``), and
feeds the result back. Any other name is refused and logged. There are no
write or action tools in this build: the safety switch, logs, config, gates
and Defender are out of reach by construction.
"""

from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from wraith.errors import WraithError

TOOL_CALL = re.compile(r"<tool>\s*(\{.*?\})\s*</tool>", re.DOTALL)  # legacy form, kept for reference
TAG_OPEN = re.compile(r"<(tool_call|tool)>")
STRAY_TAG = re.compile(r"</?(?:tool_call|tool)>")
EMPTY_FENCE = re.compile(r"```[a-zA-Z]*\s*```")
FENCE_BEFORE = re.compile(r"```(?:json)?\s*$")
FENCE_AFTER = re.compile(r"\s*```")
BARE_KEYS = frozenset({"name", "args", "arguments", "parameters"})
_DECODER = json.JSONDecoder()
MAX_CALLS_PER_REPLY = 4
RESULT_CHARS = 1500  # selfcheck_report text cap; model-facing results use settings.tool_result_chars


class ToolRefused(WraithError):
    """A tool call that is not on the allowlist or has bad arguments."""


@dataclass(frozen=True)
class ToolCall:
    name: str
    args: dict = field(default_factory=dict)
    raw: str = ""


class ReadOnlyContext:
    """What a tool can touch: a read-only database handle and read-only files."""

    def __init__(self, home: Path) -> None:
        from wraith.db.connection import database_path

        self.home = home
        uri = database_path(home).resolve().as_uri() + "?mode=ro"
        try:
            self.conn = sqlite3.connect(uri, uri=True)
        except sqlite3.Error as exc:
            raise WraithError("WRAITH database is not readable") from exc
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA query_only = ON")

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> ReadOnlyContext:
        return self

    def __exit__(self, *_exc) -> None:
        self.close()


# -- argument checks ---------------------------------------------------------


def _limit(args: dict, default: int = 20, high: int = 50) -> int:
    value = args.get("limit", default)
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= high:
        raise ToolRefused(f"limit must be an integer 1..{high}")
    return value


def _optional_text(args: dict, key: str, choices: frozenset[str] | None = None) -> str | None:
    value = args.get(key)
    if value in (None, ""):
        return None
    if not isinstance(value, str) or len(value) > 200:
        raise ToolRefused(f"{key} must be short text")
    if choices is not None and value not in choices:
        raise ToolRefused(f"{key} must be one of {', '.join(sorted(choices))}")
    return value


# -- tools (every one is read-only) -----------------------------------------


def tool_list_findings(ctx: ReadOnlyContext, args: dict) -> dict:
    from wraith.db.records import list_findings

    severity = _optional_text(args, "severity", frozenset({"info", "low", "medium", "high", "critical"}))
    disposition = _optional_text(args, "disposition", frozenset({"verified", "speculative"}))
    limit = _limit(args)
    rows = list_findings(ctx.conn, severity=severity, disposition=disposition)[-limit:]
    return {
        "findings": [
            {
                "id": row["id"],
                "when": row["created_at"],
                "severity": row["severity"],
                "disposition": row["disposition"],
                "title": row["title"],
                "summary": str(row["summary"])[:200],
                "source": row["source_module"],
                "evidence": str(row["evidence"])[:200],
            }
            for row in rows
        ]
    }


def tool_recent_events(ctx: ReadOnlyContext, args: dict) -> dict:
    limit = _limit(args)
    prefix = _optional_text(args, "action_prefix")
    if prefix is None:
        rows = ctx.conn.execute(
            "SELECT id, ts, actor, action, target, detail FROM events ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    else:
        rows = ctx.conn.execute(
            "SELECT id, ts, actor, action, target, detail FROM events "
            "WHERE action LIKE ? ESCAPE '\\' ORDER BY id DESC LIMIT ?",
            (prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%", limit),
        ).fetchall()
    return {
        "events": [
            {
                "id": row["id"],
                "when": row["ts"],
                "actor": row["actor"],
                "action": row["action"],
                "target": row["target"],
                "detail": str(row["detail"])[:160],
            }
            for row in rows
        ]
    }


def tool_verify_audit(ctx: ReadOnlyContext, args: dict) -> dict:
    from wraith.db.audit import verify_chain

    valid, detail, head = verify_chain(ctx.conn)
    return {"valid": valid, "detail": detail, "head": head}


def tool_defense_state(ctx: ReadOnlyContext, args: dict) -> dict:
    # Pure read: arming.read_state may write when an arm expires, so it is not used.
    from wraith.actions.arming import _public, _row

    row = _row(ctx.conn)
    if row is None:
        return {"state": "disarmed", "label": "DISARMED"}
    state = _public(str(row["state"] or ""), str(row["armed_until"] or ""), str(row["reason"] or ""))
    return {"state": state["state"], "label": state["label"], "armed_until": state["armed_until"]}


def tool_selfcheck_report(ctx: ReadOnlyContext, args: dict) -> dict:
    from wraith.selfcheck.report import read_report

    text = read_report(ctx.home)
    return {"report": text[:RESULT_CHARS] if text else "no self-check report yet"}


def tool_search_library(ctx: ReadOnlyContext, args: dict) -> dict:
    from wraith.ai.library import safe_search

    query = _optional_text(args, "query")
    if not query:
        raise ToolRefused("query is required")
    k = args.get("k", 3)
    if isinstance(k, bool) or not isinstance(k, int) or not 1 <= k <= 5:
        raise ToolRefused("k must be an integer 1..5")
    hits = safe_search(ctx.home, query, k)
    return {"chunks": [{"id": hit.chunk_id, "source": hit.source, "text": hit.text[:400]} for hit in hits]}


@dataclass(frozen=True)
class Tool:
    name: str
    func: Callable[[ReadOnlyContext, dict], dict]
    args: frozenset[str]
    help: str


ALLOWLIST: dict[str, Tool] = {
    tool.name: tool
    for tool in (
        Tool("list_findings", tool_list_findings, frozenset({"severity", "disposition", "limit"}),
             "WRAITH findings. args: severity?, disposition?, limit?"),
        Tool("recent_events", tool_recent_events, frozenset({"limit", "action_prefix"}),
             "audit/event log, newest first. args: limit?, action_prefix?"),
        Tool("verify_audit", tool_verify_audit, frozenset(), "check the audit hash chain. no args"),
        Tool("defense_state", tool_defense_state, frozenset(), "DISARMED/DRYRUN/ARMED state. no args"),
        Tool("selfcheck_report", tool_selfcheck_report, frozenset(), "last self-check report text. no args"),
        Tool("search_library", tool_search_library, frozenset({"query", "k"}),
             "search the owner's library. args: query, k?"),
    )
}

# Names that must never become tools. Checked by tests and at dispatch.
FORBIDDEN_TOOL_WORDS = (
    "arm", "disarm", "dryrun", "set_state", "lockdown", "offline", "firewall",
    "holdfile", "closeprogram", "kill", "delete", "write", "save", "config",
    "defender", "grant", "revoke", "upgrade", "exec", "shell", "run",
)


def tool_help_lite() -> str:
    names = ", ".join(ALLOWLIST)
    return (
        'Read-only tools: <tool>{"name": "...", "args": {}}</tool> on its own line, then stop. '
        f"Names: {names}."
    )


def tool_help() -> str:
    lines = [
        "TOOLS (read-only). To call one, write a line exactly like:",
        '<tool>{"name": "list_findings", "args": {"severity": "high"}}</tool>',
        "Then stop and wait for TOOL RESULTS. Available:",
    ]
    lines.extend(f"- {tool.name}: {tool.help}" for tool in ALLOWLIST.values())
    return "\n".join(lines)


def _call_from(data, raw: str) -> ToolCall:
    if not isinstance(data, dict):
        return ToolCall(name="", args={}, raw=raw)
    name = data.get("name", "")
    args = data.get("args", data.get("arguments", data.get("parameters", {})))
    if isinstance(args, str):
        try:
            args = json.loads(args) if args.strip() else {}
        except ValueError:
            args = {"__invalid__": True}
    if args is None:
        args = {}
    return ToolCall(
        name=name if isinstance(name, str) else "",
        args=args if isinstance(args, dict) else {"__invalid__": True},
        raw=raw,
    )


def _looks_like_bare_call(data) -> bool:
    if not isinstance(data, dict) or not isinstance(data.get("name"), str):
        return False
    if set(data) - BARE_KEYS:
        return False
    return bool(set(data) & {"args", "arguments", "parameters"}) or data["name"] in ALLOWLIST


def _find_calls(text: str) -> list[tuple[int, int, ToolCall]]:
    """Every tool call in text as (start, end, call), in order.

    Accepts <tool>{...}</tool>, <tool_call>{...}</tool_call> (closing tag may be
    missing when a stop string cut it off), and bare JSON objects shaped like
    {"name": ..., "args"|"arguments": {...}}, also inside a json code fence.
    """
    text = text or ""
    spans: list[tuple[int, int, ToolCall]] = []
    taken: list[tuple[int, int]] = []
    for match in TAG_OPEN.finditer(text):
        if any(a <= match.start() < b for a, b in taken):
            continue
        tag = match.group(1)
        pos = match.end()
        while pos < len(text) and text[pos].isspace():
            pos += 1
        close = re.compile(r"\s*</" + tag + r">")
        try:
            data, end = _DECODER.raw_decode(text, pos)
        except ValueError:
            closing = text.find("</" + tag + ">", pos)
            end = len(text) if closing < 0 else closing + len(tag) + 3
            spans.append((match.start(), end, ToolCall(name="", args={}, raw=text[match.start():end])))
            taken.append((match.start(), end))
            continue
        tail = close.match(text, end)
        if tail:
            end = tail.end()
        spans.append((match.start(), end, _call_from(data, text[match.start():end])))
        taken.append((match.start(), end))
    pos = 0
    while True:
        brace = text.find("{", pos)
        if brace < 0:
            break
        pos = brace + 1
        if any(a <= brace < b for a, b in taken):
            continue
        try:
            data, end = _DECODER.raw_decode(text, brace)
        except ValueError:
            continue
        if _looks_like_bare_call(data):
            start = brace
            fence = FENCE_BEFORE.search(text[:brace])
            after = FENCE_AFTER.match(text, end)
            if fence and after:
                start, end = fence.start(), after.end()
            spans.append((start, end, _call_from(data, text[brace:end] if not fence else text[start:end])))
            taken.append((start, end))
            pos = end
    spans.sort(key=lambda item: item[0])
    return spans


def parse_tool_calls(text: str) -> list[ToolCall]:
    return [call for _a, _b, call in _find_calls(text)][:MAX_CALLS_PER_REPLY]


def strip_tool_calls(text: str) -> str:
    """Remove every tool call form, stray tool tags and empty code fences."""
    text = text or ""
    out = []
    pos = 0
    for start, end, _call in _find_calls(text):
        if start < pos:
            continue
        out.append(text[pos:start])
        pos = end
    out.append(text[pos:])
    clean = "".join(out)
    clean = STRAY_TAG.sub("", clean)
    clean = EMPTY_FENCE.sub("", clean)
    clean = re.sub(r"[ \t]+\n", "\n", clean)
    return re.sub(r"\n{3,}", "\n\n", clean).strip()


def dispatch(call: ToolCall, ctx: ReadOnlyContext) -> dict:
    """Run an allowlisted read-only tool. Raises ToolRefused otherwise."""
    tool = ALLOWLIST.get(call.name)
    if tool is None:
        raise ToolRefused(f"tool {call.name!r} is not on the read-only allowlist")
    extra = sorted(set(call.args) - tool.args)
    if extra:
        raise ToolRefused(f"unknown argument(s) for {tool.name}: {', '.join(extra)}")
    try:
        return tool.func(ctx, dict(call.args))
    except sqlite3.OperationalError as exc:
        raise ToolRefused(f"{tool.name} failed: read-only database ({exc})") from exc


def render_result(name: str, result: dict, limit: int = RESULT_CHARS) -> str:
    text = json.dumps(result, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    if len(text) > limit:
        text = text[:limit] + " ...[truncated]"
    return f"{name}: {text}"
