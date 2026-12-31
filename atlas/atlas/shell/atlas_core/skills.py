"""Deterministic Skill Cartridges: zero-hallucination pure-stdlib tools for AgentLoop."""

from __future__ import annotations

import ast
import csv
import difflib
import io
import json
import math
import operator
from typing import Any, Callable, Optional

from .gates import run_swe_gate
from .repomap import RepoMap

_BIN_OPS: dict[type[ast.operator], Callable[[float, float], float]] = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
}

_UNARY_OPS: dict[type[ast.unaryop], Callable[[float], float]] = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
}

_SAFE_FUNCS: dict[str, Callable[..., Any]] = {
    "abs": abs,
    "round": round,
    "min": min,
    "max": max,
    "sqrt": math.sqrt,
    "sin": math.sin,
    "cos": math.cos,
    "log": math.log,
}

_SAFE_CONSTS: dict[str, float] = {
    "pi": math.pi,
    "e": math.e,
}

MAX_CALC_NODES = 128
MAX_POWER_EXP = 1000


MAX_INT_BITS = 4096


def _guard_result(value: float | int) -> float | int:
    """Reject oversized intermediate integers and non-finite floats immediately."""
    if isinstance(value, int) and not isinstance(value, bool):
        if abs(value).bit_length() > MAX_INT_BITS:
            raise ValueError(f"Intermediate integer exceeds safety cap ({MAX_INT_BITS} bits).")
    elif isinstance(value, float) and not math.isfinite(value):
        raise ValueError("Non-finite floating-point result.")
    return value


def _eval_ast_num(node: ast.AST) -> float | int:
    if isinstance(node, ast.Expression):
        return _guard_result(_eval_ast_num(node.body))
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
        return _guard_result(node.value)
    if isinstance(node, ast.Name) and node.id in _SAFE_CONSTS:
        return _SAFE_CONSTS[node.id]
    if isinstance(node, ast.UnaryOp) and type(node.op) in _UNARY_OPS:
        return _guard_result(_UNARY_OPS[type(node.op)](_eval_ast_num(node.operand)))
    if isinstance(node, ast.BinOp):
        left = _eval_ast_num(node.left)
        right = _eval_ast_num(node.right)
        if isinstance(node.op, ast.Pow):
            if abs(float(right)) > MAX_POWER_EXP:
                raise ValueError(f"Exponent exceeds safety cap ({MAX_POWER_EXP}).")
            if right >= 0:
                if isinstance(left, int) and not isinstance(left, bool):
                    # Pre-check BEFORE computing: estimated result bits ~= bits(base) * exponent.
                    if abs(left) > 1 and abs(left).bit_length() * int(abs(right)) > MAX_INT_BITS:
                        raise ValueError(f"Power result exceeds safety cap ({MAX_INT_BITS} bits).")
                elif isinstance(left, float):
                    if not math.isfinite(left):
                        raise ValueError("Non-finite floating-point base.")
                    if abs(left) > 1.0:
                        est_bits = math.log2(abs(left)) * float(abs(right))
                        if est_bits > 1024.0:  # well beyond IEEE-754 double range (~1024)
                            raise ValueError("Floating-point power would overflow.")
                    elif 0.0 < abs(left) < 1.0 and float(abs(right)) > 1e6:
                        raise ValueError("Floating-point power exponent too large.")
            try:
                res = left ** right
            except OverflowError as exc:
                raise ValueError("Power overflow.") from exc
            except ZeroDivisionError as exc:
                raise ValueError("Division by zero in power.") from exc
            return _guard_result(res)
        if type(node.op) in _BIN_OPS:
            if isinstance(node.op, ast.Mult) and isinstance(left, int) and isinstance(right, int):
                if abs(left).bit_length() + abs(right).bit_length() > MAX_INT_BITS + 1:
                    raise ValueError(f"Product exceeds safety cap ({MAX_INT_BITS} bits).")
            try:
                res = _BIN_OPS[type(node.op)](left, right)
            except OverflowError as exc:
                raise ValueError("Arithmetic overflow.") from exc
            return _guard_result(res)
        raise ValueError(f"Unsupported binary operator: {type(node.op).__name__}")
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in _SAFE_FUNCS:
        if node.keywords:
            raise ValueError("Keyword arguments are not supported in calc().")
        args = [_eval_ast_num(a) for a in node.args]
        try:
            res = _SAFE_FUNCS[node.func.id](*args)
        except OverflowError as exc:
            raise ValueError("Arithmetic overflow.") from exc
        return _guard_result(res)
    raise ValueError(f"Disallowed expression node: {type(node).__name__}")


def calc(expression: str) -> dict[str, Any]:
    """Safe AST-based arithmetic evaluator (zero eval/exec)."""
    expr = (expression or "").strip()
    if not expr or len(expr) > 512:
        raise ValueError("Expression must be 1..512 characters.")
    tree = ast.parse(expr, mode="eval")
    node_count = sum(1 for _ in ast.walk(tree))
    if node_count > MAX_CALC_NODES:
        raise ValueError("Expression too complex.")
    value = _eval_ast_num(tree)
    return {"expression": expr, "result": value}


def inspect_json_csv(text: str, *, fmt: str = "auto") -> dict[str, Any]:
    """Parse and pretty-print JSON or CSV with schema and row-count summary."""
    raw = (text or "").strip()
    if not raw:
        raise ValueError("Empty input text.")

    mode = (fmt or "auto").strip().lower()
    if mode == "auto":
        mode = "json" if raw[0] in "{[" else "csv"

    if mode == "json":
        obj = json.loads(raw)
        pretty = json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False)
        if isinstance(obj, dict):
            summary = {"type": "object", "keys": sorted(str(k) for k in obj.keys()), "count": len(obj)}
        elif isinstance(obj, list):
            sample_keys = sorted(str(k) for k in obj[0].keys()) if obj and isinstance(obj[0], dict) else []
            summary = {"type": "array", "count": len(obj), "item_keys": sample_keys}
        else:
            summary = {"type": type(obj).__name__, "count": 1}
        return {"format": "json", "summary": summary, "pretty": pretty[:4000]}

    if mode == "csv":
        reader = csv.DictReader(io.StringIO(raw))
        rows = list(reader)
        headers = list(reader.fieldnames or [])
        preview = json.dumps(rows[:5], indent=2, ensure_ascii=False)
        return {
            "format": "csv",
            "summary": {"columns": headers, "column_count": len(headers), "row_count": len(rows)},
            "pretty": preview[:4000],
        }

    raise ValueError(f"Unsupported format: {fmt!r} (expected 'auto', 'json', or 'csv').")


def unified_diff(
    old_text: str,
    new_text: str,
    *,
    from_name: str = "before",
    to_name: str = "after",
) -> dict[str, Any]:
    """Generate a deterministic unified diff between two text buffers."""
    old_lines = (old_text or "").splitlines(keepends=True)
    new_lines = (new_text or "").splitlines(keepends=True)
    diff_lines = list(difflib.unified_diff(old_lines, new_lines, fromfile=from_name, tofile=to_name))
    diff_text = "".join(diff_lines)
    return {
        "changed": bool(diff_lines),
        "line_count": len(diff_lines),
        "diff": diff_text[:8000],
    }


def check_python_syntax(code: str) -> dict[str, Any]:
    """Check Python syntax via ast.parse plus strict SWE-gate pre-check."""
    gate = run_swe_gate(code or "", filename="<check>")
    return {
        "syntax_ok": not any(f.code == "SYNTAX_ERROR" for f in gate.findings),
        "swe_passed": gate.passed,
        "findings": [
            {"code": f.code, "message": f.message, "line": f.line}
            for f in gate.findings
        ],
    }


def repo_symbol_lookup(repo_map: Optional[RepoMap], query: str, *, limit: int = 5) -> dict[str, Any]:
    """Query the offline SQLite FTS5 RepoMap for matching symbols."""
    if repo_map is None:
        return {"count": 0, "hits": []}
    hits = repo_map.search(query, limit=limit)
    return {
        "count": len(hits),
        "hits": [
            {
                "citation": h.citation,
                "relpath": h.relpath,
                "lineno": h.lineno,
                "kind": h.kind,
                "name": h.name,
                "docstring": h.docstring,
            }
            for h in hits
        ],
    }
