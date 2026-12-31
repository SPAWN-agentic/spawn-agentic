"""Golden test brick: compare a function's output with saved expected answers.

Source idea: deploy-eval golden evaluation topic and selfcode test-generation note.
Provides: tests. Requires: nothing.
"""
import json
from pathlib import Path


def run_golden(func, cases):
    results = []
    for case in cases:
        expected = case.get("expected")
        try:
            actual = func(*case.get("args", []), **case.get("kwargs", {}))
            ok = actual == expected
            error = ""
        except Exception as exc:
            actual, ok, error = None, False, type(exc).__name__ + ": " + str(exc)
        results.append({"name": case.get("name", ""), "ok": ok, "expected": expected, "actual": actual, "error": error})
    return {"passed": all(r["ok"] for r in results), "total": len(results),
            "failed": sum(1 for r in results if not r["ok"]), "results": results}


def load_cases(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))
