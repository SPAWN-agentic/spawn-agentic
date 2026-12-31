"""Retry loop brick: try a step again a limited number of times, then stop.

Source idea: coding-model test-fix-loop and edit-loop templates.
Provides: retry. Requires: nothing.
"""


def retry(step, check, attempts=3):
    log = []
    result = None
    for attempt in range(1, max(1, int(attempts)) + 1):
        result = step(attempt)
        ok = bool(check(result))
        log.append({"attempt": attempt, "ok": ok})
        if ok:
            return {"ok": True, "result": result, "attempts": attempt, "log": log}
    return {"ok": False, "result": result, "attempts": len(log), "log": log}
