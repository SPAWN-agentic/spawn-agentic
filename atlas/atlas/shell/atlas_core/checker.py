"""Deterministic Python checker: ast, py_compile, light static checks, optional unittest."""

from __future__ import annotations

import ast
import os
import py_compile
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Optional

MAX_CODE_CHARS = 200_000


def _syntax(code: str) -> tuple[Optional[ast.AST], Optional[dict[str, Any]]]:
    try:
        return ast.parse(code), None
    except SyntaxError as exc:
        return None, {
            "code": "SYNTAX_ERROR",
            "line": exc.lineno,
            "offset": exc.offset,
            "message": exc.msg,
            "text": (exc.text or "").rstrip("\n"),
        }
    except (ValueError, RecursionError) as exc:
        return None, {"code": "SYNTAX_ERROR", "line": None, "message": str(exc), "text": ""}


def _static_checks(tree: ast.AST) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler) and node.type is None:
            findings.append({"code": "BARE_EXCEPT", "line": node.lineno, "message": "Bare except catches every error, including exits."})
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defaults = list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]
            for default in defaults:
                if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                    findings.append({
                        "code": "MUTABLE_DEFAULT",
                        "line": node.lineno,
                        "message": f"Function {node.name} uses a mutable default argument.",
                    })
                    break
        if isinstance(node, ast.Compare):
            for op, comp in zip(node.ops, node.comparators):
                if isinstance(op, (ast.Eq, ast.NotEq)) and isinstance(comp, ast.Constant) and comp.value is None:
                    findings.append({"code": "COMPARE_NONE", "line": node.lineno, "message": "Compare with None using 'is' or 'is not'."})
    return findings


def _run_unittest(code: str, test_code: Optional[str], timeout_s: float) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="atlas-check-") as td:
        root = Path(td)
        (root / "candidate.py").write_text(code, encoding="utf-8")
        if test_code:
            (root / "test_candidate.py").write_text(test_code, encoding="utf-8")
            target = "test_candidate"
        else:
            (root / "test_candidate.py").write_text(code, encoding="utf-8")
            target = "test_candidate"
        env = {
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
            "PYTHONIOENCODING": "utf-8",
            "PATH": os.environ.get("PATH", ""),
            "PYTHONPATH": str(root),
        }
        try:
            proc = subprocess.run(
                [sys.executable, "-m", "unittest", target, "-v"],
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=timeout_s,
                env=env,
            )
        except subprocess.TimeoutExpired as exc:
            return {
                "ran": True,
                "passed": False,
                "timed_out": True,
                "stdout": (exc.stdout or "") if isinstance(exc.stdout, str) else "",
                "stderr": "unittest timed out",
            }
        output = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
        return {
            "ran": True,
            "passed": proc.returncode == 0,
            "timed_out": False,
            "returncode": proc.returncode,
            "stdout": proc.stdout or "",
            "stderr": proc.stderr or "",
            "output": output[-8000:],
        }


def check_python(
    code: str,
    *,
    test_code: Optional[str] = None,
    run_tests: bool = False,
    timeout_s: float = 20.0,
) -> dict[str, Any]:
    """Check Python source. Syntax errors include the exact line number."""
    source = code or ""
    if len(source) > MAX_CODE_CHARS:
        return {"ok": False, "syntax_ok": False, "findings": [{"code": "CODE_TOO_LARGE", "message": "Code exceeds checker limit."}]}
    tree, syntax_error = _syntax(source)
    findings: list[dict[str, Any]] = []
    compiled = False
    compile_error = None
    if syntax_error:
        findings.append(syntax_error)
    else:
        assert tree is not None
        findings.extend(_static_checks(tree))
        with tempfile.TemporaryDirectory(prefix="atlas-compile-") as td:
            path = Path(td) / "candidate.py"
            path.write_text(source, encoding="utf-8")
            try:
                py_compile.compile(str(path), cfile=str(Path(td) / "candidate.pyc"), doraise=True)
                compiled = True
            except py_compile.PyCompileError as exc:
                compile_error = str(exc)
                findings.append({"code": "COMPILE_ERROR", "line": getattr(exc, "lineno", None), "message": compile_error[:500]})

    tests = None
    if (run_tests or test_code) and syntax_error is None and compiled:
        tests = _run_unittest(source, test_code, timeout_s)

    syntax_ok = syntax_error is None and compiled
    tests_ok = True if tests is None else bool(tests.get("passed"))
    return {
        "ok": syntax_ok and tests_ok,
        "syntax_ok": syntax_ok,
        "compiled": compiled,
        "findings": findings,
        "tests": tests,
    }


def format_check_report(result: dict[str, Any]) -> str:
    lines: list[str] = []
    if result.get("syntax_ok"):
        lines.append("Syntax check passed.")
    for finding in result.get("findings") or []:
        line = finding.get("line")
        where = f" line {line}" if line else ""
        lines.append(f"{finding.get('code')}{where}: {finding.get('message')}")
    tests = result.get("tests")
    if isinstance(tests, dict) and tests.get("ran"):
        lines.append("Tests passed." if tests.get("passed") else "Tests failed.")
        detail = (tests.get("stderr") or tests.get("output") or "").strip()
        if detail and not tests.get("passed"):
            lines.append(detail)
    return "\n".join(lines)
