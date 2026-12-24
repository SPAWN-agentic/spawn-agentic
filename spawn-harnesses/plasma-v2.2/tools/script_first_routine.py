#!/usr/bin/env python3
"""Script-first routine wrapper: run a deterministic check, stay silent unless something changed.

Runs a command (after `--`) or a Python callable (`--callable package.module:function`, which returns a
string, bytes, or JSON-serialisable value), normalises its output (line endings, trailing whitespace),
and compares a SHA-256 of it with the local state file. Unchanged: prints nothing, exit 0 (NO_CHANGE).
Changed, first run, or a threshold tripped: prints one compact JSON line {"status": "CHANGED", ...} and
updates the state. The wrapped check's own non-zero exit always emits {"status": "CHECK_FAILED", ...}.

Thresholds: --threshold KEY=VALUE (numeric; trips when the metric > VALUE) or KEY<=VALUE (trips when <).
Metrics come from numeric fields of JSON output, `key=value` / `key: value` lines, or the whole output
if it is a single number (key "value"). A tripped threshold is reported every run while it stays tripped.

Usage: python3 tools/script_first_routine.py --state FILE [--threshold K=V ...] [--timeout S]
           (--callable MOD:FUNC | -- CMD [ARGS...])
Exit: 0 ok (silent or CHANGED), 1 wrapped check failed, 2 usage/state error.
"""
import argparse
import difflib
import hashlib
import importlib
import json
import os
import re
import subprocess
import sys
import tempfile

METRIC = re.compile(r"^\s*[\"']?([A-Za-z_][\w.-]*)[\"']?\s*[=:]\s*(-?\d+(?:\.\d+)?)\s*,?\s*$")


def normalize(text):
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    lines = [ln.rstrip() for ln in str(text).replace("\r\n", "\n").replace("\r", "\n").split("\n")]
    return "\n".join(lines).strip("\n")


def _numbers(obj, prefix, out):
    if isinstance(obj, bool):
        return
    if isinstance(obj, (int, float)):
        out[prefix or "value"] = obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _numbers(v, "%s.%s" % (prefix, k) if prefix else str(k), out)


def metrics_of(text):
    out = {}
    try:
        _numbers(json.loads(text), "", out)
        return out
    except ValueError:
        pass
    try:
        return {"value": float(text)}
    except ValueError:
        pass
    for ln in text.split("\n"):
        m = METRIC.match(ln)
        if m:
            out[m.group(1)] = float(m.group(2))
    return out


def parse_thresholds(specs):
    out = []
    for s in specs or []:
        m = re.match(r"^([\w.-]+)(<=|>=|=|<|>)(-?\d+(?:\.\d+)?)$", s)
        if not m:
            raise ValueError("bad threshold %r (use KEY=VALUE or KEY<=VALUE)" % s)
        op = "<" if m.group(2) == "<=" else ">" if m.group(2) in ("=", ">=") else m.group(2)
        out.append((m.group(1), op, float(m.group(3))))
    return out


def tripped(metrics, thresholds):
    hits = []
    for key, op, val in thresholds:
        if key in metrics and ((op == ">" and metrics[key] > val) or (op == "<" and metrics[key] < val)):
            hits.append({"metric": key, "value": metrics[key], "rule": "%s %s %g" % (key, op, val)})
    return hits


def run_target(cmd=None, callable_ref=None, timeout=300):
    """Return (exit_code, output_text)."""
    if callable_ref:
        mod, _, fn = callable_ref.partition(":")
        if not mod or not fn:
            raise ValueError("--callable needs MOD:FUNC")
        sys.path.insert(0, os.getcwd())
        try:
            val = getattr(importlib.import_module(mod), fn)()
        except Exception as e:  # the wrapped check failed
            return 1, "%s: %s" % (type(e).__name__, e)
        if isinstance(val, tuple) and len(val) == 2 and isinstance(val[0], int):
            return val[0], val[1] if isinstance(val[1], (str, bytes)) else json.dumps(val[1], sort_keys=True)
        if isinstance(val, (str, bytes)) or val is None:
            return 0, val or ""
        return 0, json.dumps(val, sort_keys=True)
    if not cmd:
        raise ValueError("give --callable MOD:FUNC or -- CMD ...")
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, "%s: %s" % (type(e).__name__, e)
    return p.returncode, p.stdout + (("\n" + p.stderr) if p.returncode and p.stderr else "")


def _write_state(path, state):
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".sfr-")
    with os.fdopen(fd, "w") as f:
        json.dump(state, f, sort_keys=True)
    os.replace(tmp, path)


def check(state_path, cmd=None, callable_ref=None, thresholds=(), timeout=300, max_diff_lines=20):
    """Run once. Return (exit_code, report_or_None). None report = NO_CHANGE (stay silent)."""
    rc, out = run_target(cmd, callable_ref, timeout)
    text = normalize(out)
    if rc != 0:
        return 1, {"status": "CHECK_FAILED", "exit_code": rc, "output": text[:500]}
    digest = hashlib.sha256(text.encode()).hexdigest()
    prev = None
    if os.path.exists(state_path):
        try:
            with open(state_path) as f:
                prev = json.load(f)
        except (OSError, ValueError):
            prev = None
    metrics = metrics_of(text)
    hits = tripped(metrics, thresholds)
    changed = prev is None or prev.get("sha256") != digest
    if not changed and not hits:
        return 0, None
    rep = {"status": "CHANGED", "changed": changed, "first_run": prev is None}
    if changed and prev is not None:
        diff = list(difflib.unified_diff(prev.get("output", "").split("\n"), text.split("\n"),
                                         "previous", "current", lineterm="", n=0))
        rep["diff"] = diff[:max_diff_lines] + (["... %d more" % (len(diff) - max_diff_lines)] if len(diff) > max_diff_lines else [])
    if metrics:
        rep["metrics"] = metrics
    if hits:
        rep["thresholds_tripped"] = hits
    _write_state(state_path, {"sha256": digest, "output": text})
    return 0, rep


def main(argv=None):
    ap = argparse.ArgumentParser(prog="script_first_routine", description="Silent-on-no-change check wrapper.")
    ap.add_argument("--state", required=True)
    ap.add_argument("--callable", dest="callable_ref", default=None)
    ap.add_argument("--threshold", action="append", default=[])
    ap.add_argument("--timeout", type=float, default=300)
    argv = list(sys.argv[1:] if argv is None else argv)
    cmd = []
    if "--" in argv:
        i = argv.index("--")
        argv, cmd = argv[:i], argv[i + 1:]
    a = ap.parse_args(argv)
    try:
        if bool(cmd) == bool(a.callable_ref):
            raise ValueError("give exactly one of --callable MOD:FUNC or -- CMD ...")
        rc, rep = check(a.state, cmd or None, a.callable_ref, parse_thresholds(a.threshold), a.timeout)
    except (OSError, ValueError) as e:
        print(json.dumps({"status": "ERROR", "error": str(e)}))
        return 2
    if rep is not None:
        print(json.dumps(rep, sort_keys=True))
    return rc


if __name__ == "__main__":
    sys.exit(main())
