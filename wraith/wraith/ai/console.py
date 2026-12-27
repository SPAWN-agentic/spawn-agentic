"""WRAITH V3 AI command console spine: 8-module read-only tools & GBNF grammar.

Design goals:
- Keep every existing module wired as a deterministic, allowlisted, read-only
  Python tool (processes, connections, startup, integrity, decoys, logins,
  laptopopt, self_check).
- Enforce strict path + symlink containment on every file-inspecting tool.
- Constrain local LLM tool-selection output with a deterministic llama.cpp
  GBNF grammar limited strictly to allowlisted read-only tool names.
- Never execute mutating actions or arbitrary commands from this module.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from wraith.ai.tools import ALLOWLIST as CORE_ALLOWLIST, FORBIDDEN_TOOL_WORDS, ReadOnlyContext, ToolRefused
from wraith.boundaries import PathBoundaryError, check_dispatch_policy, validate_path_in_roots
from wraith.errors import WraithError

_JSON_DECODER = json.JSONDecoder()


@dataclass(frozen=True)
class ModuleTool:
    name: str
    args: frozenset[str]
    help: str
    func: Callable[[ReadOnlyContext, dict, object], dict]


def _extract_allowed_roots(ctx: ReadOnlyContext, extra_roots: Iterable[str | Path] | None = None) -> list[Path]:
    roots: list[Path] = [ctx.home]
    if extra_roots is not None:
        roots.extend(Path(r) for r in extra_roots)
    return roots


def _module_processes(ctx: ReadOnlyContext, args: dict, _rctx: object) -> dict:
    from wraith.db.records import list_findings
    from wraith.monitor.processes import collect_processes

    limit = args.get("limit", 15)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 50:
        raise ToolRefused("limit must be an integer 1..50")
    rows = [r for r in list_findings(ctx.conn) if r["source_module"] == "processes_check"][-limit:]
    live: list[dict] = []
    live_error = ""
    try:
        live = collect_processes()[:limit]
    except WraithError as exc:
        live_error = str(exc)
    return {
        "module": "processes",
        "live_count": len(live),
        "live_error": live_error,
        "findings": [
            {"id": r["id"], "severity": r["severity"], "title": r["title"]}
            for r in rows
        ],
    }


def _module_connections(ctx: ReadOnlyContext, args: dict, _rctx: object) -> dict:
    from wraith.db.records import list_findings
    from wraith.monitor.connections import collect_connections

    limit = args.get("limit", 15)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 50:
        raise ToolRefused("limit must be an integer 1..50")
    rows = [r for r in list_findings(ctx.conn) if r["source_module"] == "connections_check"][-limit:]
    live_count = 0
    live_error = ""
    try:
        conns, _meta = collect_connections()
        live_count = len(conns)
    except WraithError as exc:
        live_error = str(exc)
    return {
        "module": "connections",
        "live_count": live_count,
        "live_error": live_error,
        "findings": [
            {"id": r["id"], "severity": r["severity"], "title": r["title"]}
            for r in rows
        ],
    }


def _module_startup(ctx: ReadOnlyContext, args: dict, _rctx: object) -> dict:
    from wraith.db.records import list_findings
    from wraith.monitor.startup import collect_startup

    limit = args.get("limit", 15)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 50:
        raise ToolRefused("limit must be an integer 1..50")
    rows = [r for r in list_findings(ctx.conn) if r["source_module"] == "startup_check"][-limit:]
    entries = 0
    live_error = ""
    try:
        snap = collect_startup()
        entries = len(getattr(snap, "items", snap) or [])
    except Exception as exc:
        live_error = type(exc).__name__
    return {
        "module": "startup",
        "entries": entries,
        "live_error": live_error,
        "findings": [
            {"id": r["id"], "severity": r["severity"], "title": r["title"]}
            for r in rows
        ],
    }


def _module_integrity(ctx: ReadOnlyContext, args: dict, _rctx: object) -> dict:
    from wraith.cat.module_tools import read_integrity_status

    check_path = args.get("path")
    validated_path = ""
    if check_path not in (None, ""):
        if not isinstance(check_path, str):
            raise ToolRefused("path must be text")
        try:
            resolved = validate_path_in_roots(check_path, _extract_allowed_roots(ctx), allow_missing=True)
        except PathBoundaryError as exc:
            raise ToolRefused(str(exc)) from exc
        validated_path = str(resolved)
    return read_integrity_status(ctx.home, ctx.conn, validated_path)


def _module_decoys(ctx: ReadOnlyContext, args: dict, _rctx: object) -> dict:
    from wraith.decoys import list_decoys, observe_decoy

    target_path = args.get("path")
    observed = ""
    if target_path not in (None, ""):
        if not isinstance(target_path, str):
            raise ToolRefused("path must be text")
        try:
            resolved = validate_path_in_roots(target_path, _extract_allowed_roots(ctx), allow_missing=True)
        except PathBoundaryError as exc:
            raise ToolRefused(str(exc)) from exc
        observed = observe_decoy(str(resolved))
    rows = list_decoys(ctx.conn)
    return {
        "module": "decoys",
        "count": len(rows),
        "observed": observed,
        "decoys": [
            {"id": r.get("id"), "path": r.get("path"), "status": r.get("status", "active")}
            for r in rows[:15]
        ],
    }


def _module_logins(ctx: ReadOnlyContext, args: dict, _rctx: object) -> dict:
    from wraith.db.records import list_findings
    from wraith.monitor.logins import collect_logins

    limit = args.get("limit", 15)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 50:
        raise ToolRefused("limit must be an integer 1..50")
    rows = [r for r in list_findings(ctx.conn) if r["source_module"] == "logins_check"][-limit:]
    live_error = ""
    items: list[str] = []
    try:
        snap = collect_logins()
        items = sorted((getattr(snap, "items", None) or {}).keys())[:limit]
    except Exception as exc:
        live_error = type(exc).__name__
    return {
        "module": "logins",
        "items": items,
        "live_error": live_error,
        "findings": [
            {"id": r["id"], "severity": r["severity"], "title": r["title"]}
            for r in rows
        ],
    }


def _module_laptopopt(_ctx: ReadOnlyContext, args: dict, rctx: object) -> dict:
    action = str(args.get("action") or "stats").strip().lower()
    if action not in ("stats", "measure", "drift"):
        raise ToolRefused("laptopopt action must be read-only: stats, measure, or drift")
    stats_fn = getattr(rctx, "stats", None)
    optimizer = getattr(rctx, "optimizer", None)
    if action == "stats":
        if stats_fn is None:
            from wraith.laptopopt import collect_stats

            stats_fn = collect_stats
        try:
            return {"module": "laptopopt", "action": "stats", "stats": stats_fn()}
        except WraithError as exc:
            return {"module": "laptopopt", "action": "stats", "error": str(exc)}
    if optimizer is None:
        return {"module": "laptopopt", "action": action, "error": "optimizer not configured"}
    try:
        res = optimizer.measure() if action == "measure" else optimizer.drift()
        return {"module": "laptopopt", "action": action, "result": res}
    except WraithError as exc:
        return {"module": "laptopopt", "action": action, "error": str(exc)}


def _module_check_diff(ctx: ReadOnlyContext, args: dict, _rctx: object) -> dict:
    from wraith.cat.module_tools import read_baseline_diff

    return read_baseline_diff(ctx.home)


def _module_triage(ctx: ReadOnlyContext, args: dict, _rctx: object) -> dict:
    from wraith.cat.module_tools import read_file_triage
    from wraith.triage import TriageRefused

    target = args.get("path")
    if not isinstance(target, str) or not target.strip():
        raise ToolRefused("triage needs a path")
    try:
        return read_file_triage(target.strip().strip('"'))
    except TriageRefused as exc:
        raise ToolRefused(str(exc)) from exc


def _module_self_check(ctx: ReadOnlyContext, args: dict, _rctx: object) -> dict:
    from wraith.selfcheck.report import read_report

    check_path = args.get("path")
    if check_path not in (None, ""):
        if not isinstance(check_path, str):
            raise ToolRefused("path must be text")
        try:
            resolved = validate_path_in_roots(check_path, _extract_allowed_roots(ctx), allow_missing=True)
        except PathBoundaryError as exc:
            raise ToolRefused(str(exc)) from exc
        if resolved.is_file():
            text = resolved.read_text(encoding="utf-8", errors="replace")[:1500]
        else:
            text = "file not found"
        return {"module": "self_check", "path": str(resolved), "report": text}
    text = read_report(ctx.home)
    return {"module": "self_check", "report": (text[:1500] if text else "no self-check report yet")}


MODULE_TOOLS: dict[str, ModuleTool] = {
    tool.name: tool
    for tool in (
        ModuleTool("processes", frozenset({"limit"}), "process snapshot and findings", _module_processes),
        ModuleTool("connections", frozenset({"limit"}), "connection/listener snapshot and findings", _module_connections),
        ModuleTool("startup", frozenset({"limit"}), "startup persistence entries and findings", _module_startup),
        ModuleTool("integrity", frozenset({"path"}), "integrity manifest and database quick check", _module_integrity),
        ModuleTool("decoys", frozenset({"path"}), "decoy inventory and bounded path observation", _module_decoys),
        ModuleTool("logins", frozenset({"limit"}), "login sessions and findings", _module_logins),
        ModuleTool("laptopopt", frozenset({"action"}), "read-only optimizer status (stats/measure/drift)", _module_laptopopt),
        ModuleTool("self_check", frozenset({"path"}), "read-only self-check report", _module_self_check),
        ModuleTool("check_diff", frozenset(), "what changed since the saved baseline (read-only)", _module_check_diff),
        ModuleTool("triage", frozenset({"path"}), "offline read-only static file triage", _module_triage),
    )
}

MODULE_TOOL_NAMES: tuple[str, ...] = tuple(MODULE_TOOLS)
ALL_READONLY_TOOL_NAMES: tuple[str, ...] = tuple(CORE_ALLOWLIST) + MODULE_TOOL_NAMES


def _assert_safe_name(name: str) -> None:
    if not isinstance(name, str) or not name:
        raise ToolRefused("tool name must be a non-empty string")
    tokens = set(name.lower().split("_"))
    if tokens & set(FORBIDDEN_TOOL_WORDS):
        raise ToolRefused(f"forbidden tool name {name!r}")


def dispatch_module_tool(
    name: str,
    args: dict | None,
    ctx: ReadOnlyContext,
    *,
    router_ctx: object = None,
    origin: str = "local_router",
    origin_verified: bool = True,
    policy: Mapping[str, object] | None = None,
) -> dict:
    """Dispatch a deterministic read-only module tool after fail-closed checks."""
    _assert_safe_name(name)
    check_dispatch_policy(
        origin=origin,
        policy=policy,
        mutating=False,
        origin_verified=origin_verified,
    )
    tool = MODULE_TOOLS.get(name)
    if tool is None:
        raise ToolRefused(f"module tool {name!r} is not on the read-only allowlist")
    clean_args = dict(args or {})
    extra = sorted(set(clean_args) - tool.args)
    if extra:
        raise ToolRefused(f"unknown argument(s) for {tool.name}: {', '.join(extra)}")
    try:
        return tool.func(ctx, clean_args, router_ctx)
    except sqlite3.OperationalError as exc:
        raise ToolRefused(f"{tool.name} failed: read-only database ({exc})") from exc


def build_tool_call_gbnf(allowed_tools: Iterable[str] | None = None) -> str:
    """Build a llama.cpp GBNF grammar locking output to allowlisted read-only tool JSON."""
    names = list(allowed_tools) if allowed_tools is not None else list(ALL_READONLY_TOOL_NAMES)
    if not names:
        raise WraithError("allowed_tools must not be empty")
    safe_names: list[str] = []
    valid_set = set(ALL_READONLY_TOOL_NAMES)
    for name in names:
        _assert_safe_name(name)
        if name not in valid_set:
            raise ToolRefused(f"tool {name!r} is not on the read-only allowlist")
        safe_names.append(name)
    escaped = " | ".join(f'"\\"{name}\\""' for name in sorted(dict.fromkeys(safe_names)))
    return "\n".join(
        [
            'root ::= "{" ws "\\"name\\"" ws ":" ws tool-name ws "," ws "\\"args\\"" ws ":" ws args-obj ws "}"',
            f"tool-name ::= {escaped}",
            'args-obj ::= "{" ws (pair (ws "," ws pair)*)? ws "}"',
            'pair ::= string ws ":" ws scalar',
            'scalar ::= string | number | "true" | "false" | "null"',
            'string ::= "\\"" ([^"\\\\\\x7f\\x00-\\x1f] | "\\\\" (["\\\\/bfnrt] | "u" [0-9a-fA-F]{4}))* "\\""',
            'number ::= ("-"? ([0-9] | [1-9] [0-9]*)) ("." [0-9]+)?',
            "ws ::= [ \\t\\n\\r]*",
        ]
    )


def parse_grammar_tool_call(
    text: str,
    allowed_tools: Iterable[str] | None = None,
) -> dict:
    """Strictly parse and validate a grammar-constrained JSON tool call."""
    raw = (text or "").strip()
    if not raw:
        raise ToolRefused("empty grammar tool call")
    try:
        data, end = _JSON_DECODER.raw_decode(raw, 0)
    except ValueError as exc:
        raise ToolRefused(f"invalid JSON tool call: {exc}") from exc
    if raw[end:].strip():
        raise ToolRefused("unexpected trailing content after JSON tool call")
    if not isinstance(data, dict):
        raise ToolRefused("tool call must be a JSON object")
    if set(data) != {"name", "args"}:
        raise ToolRefused("tool call keys must be exactly 'name' and 'args'")
    name = data.get("name")
    args = data.get("args")
    if not isinstance(name, str) or not isinstance(args, dict):
        raise ToolRefused("tool call 'name' must be string and 'args' must be object")
    _assert_safe_name(name)
    valid = set(allowed_tools) if allowed_tools is not None else set(ALL_READONLY_TOOL_NAMES)
    if name not in valid or name not in ALL_READONLY_TOOL_NAMES:
        raise ToolRefused(f"tool {name!r} is not on the read-only allowlist")
    allowed_args = CORE_ALLOWLIST[name].args if name in CORE_ALLOWLIST else MODULE_TOOLS[name].args
    extra = sorted(set(args) - allowed_args)
    if extra:
        raise ToolRefused(f"unknown argument(s) for {name}: {', '.join(extra)}")
    for val in args.values():
        if not isinstance(val, (str, int, float, bool, type(None))):
            raise ToolRefused(f"argument values for {name} must be scalar JSON values")
    return {"name": name, "args": dict(args)}


def format_tactical_synthesis(
    facts: Iterable[str],
    hypothesis: str = "none yet",
    next_action: str = "Review the telemetry above before approving any change.",
) -> str:
    """Format short structured tactical synthesis over Python-computed facts."""
    fact_lines = [f"FACT: {line.strip()}" for line in facts if str(line).strip()]
    if not fact_lines:
        fact_lines = ["FACT: unknown (no telemetry collected)"]
    hyp = (hypothesis or "").strip() or "unknown"
    nxt = (next_action or "").strip() or "Review telemetry."
    return "\n".join(
        fact_lines
        + [
            f"HYPOTHESIS: {hyp}",
            f"NEXT ACTION (for the owner to approve): {nxt}",
        ]
    )


def render_module_result(name: str, result: dict) -> str:
    """Compact deterministic text view of any 8-module read-only tool result."""
    if name == "laptopopt" and "stats" in result:
        from wraith.laptopopt import render_stats

        return f"FACT (module laptopopt, read-only):\n{render_stats(result['stats'])}"
    if name in ("processes", "connections", "startup", "logins"):
        findings = result.get("findings", [])
        detail = result.get("live_error") or ""
        head = f"FACT (module {name}, read-only): {len(findings)} finding(s)"
        if "live_count" in result and not detail:
            head += f", {result['live_count']} live"
        elif "entries" in result and not detail:
            head += f", {result['entries']} entries"
        elif detail:
            head += f" (live probe unavailable: {detail})"
        lines = [head] + [f"- #{r['id']} [{r['severity']}] {r['title']}" for r in findings[-5:]]
        return "\n".join(lines)
    if name == "integrity":
        return (
            f"FACT (module integrity, read-only): db={result.get('db_quick_check')}, "
            f"manifest={result.get('manifest_status')}, "
            f"changed={len(result.get('changed', []))}, missing={len(result.get('missing', []))}"
        )
    if name == "decoys":
        extra = f", observed={result['observed']}" if result.get("observed") else ""
        return f"FACT (module decoys, read-only): {result.get('count', 0)} decoy(s){extra}"
    if name == "self_check":
        return f"FACT (module self_check, read-only): {str(result.get('report', ''))[:600]}"
    if name == "check_diff":
        from wraith.cat.baseline_diff import render_diff

        return render_diff(result)
    if name == "triage":
        from wraith.triage import render_triage

        return render_triage(result)
    text = json.dumps(result, sort_keys=True, ensure_ascii=False)
    return f"FACT (module {name}, read-only): {text[:600]}"
