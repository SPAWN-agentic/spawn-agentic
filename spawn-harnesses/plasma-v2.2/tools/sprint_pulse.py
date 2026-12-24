#!/usr/bin/env python3
"""Bounded sprint telemetry pulse (off by default; for active launches/pilots only).

Reads a JSON metrics snapshot (flat or nested numbers, e.g. views, signups, conversions, errors), requires
--expires-at (ISO-8601 UTC), and refuses to run once that time has passed, so a pulse can never become a
forever-running job. Diffs against the previous snapshot file, then saves the current one as previous.

Output: nothing on NO_CHANGE; otherwise at most 5 lines: a CHANGED header, up to 3 metric deltas, and one
line of anomaly flags (errors up, or a metric down by >= --drop-pct percent, default 25).

Usage: python3 tools/sprint_pulse.py --snapshot FILE --previous FILE --expires-at 2026-12-31T00:00:00Z
           [--drop-pct 25] [--now ISO]   (--now is for testing)
Exit: 0 ok (silent or CHANGED), 2 usage/input error, 3 EXPIRED, 4 anomaly flagged.
"""
import argparse
import json
import os
import sys
import tempfile
from datetime import datetime, timezone

MAX_LINES = 5


def parse_utc(s):
    t = datetime.fromisoformat(s.strip().replace("Z", "+00:00").replace("z", "+00:00"))
    if t.tzinfo is None or t.utcoffset().total_seconds() != 0:
        raise ValueError("timestamp must be UTC (end with Z or +00:00): %r" % s)
    return t.astimezone(timezone.utc)


def flatten(obj, prefix=""):
    out = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.update(flatten(v, "%s.%s" % (prefix, k) if prefix else str(k)))
    elif isinstance(obj, (int, float)) and not isinstance(obj, bool):
        out[prefix] = obj
    return out


def _fmt(x):
    return str(int(x)) if float(x).is_integer() else "%.2f" % x


def summarize(cur, prev, drop_pct=25.0):
    """Return (lines, anomalies). lines is empty on NO_CHANGE."""
    deltas = {k: cur[k] - prev[k] for k in cur if k in prev and cur[k] != prev[k]}
    added = [k for k in cur if k not in prev]
    if prev and not deltas and not added:
        return [], []
    flags = []
    for k in sorted(deltas):
        if "error" in k.lower() and deltas[k] > 0:
            flags.append("%s +%s" % (k, _fmt(deltas[k])))
        elif prev.get(k) and deltas[k] < 0 and -deltas[k] * 100.0 / abs(prev[k]) >= drop_pct:
            flags.append("%s -%.0f%%" % (k, -deltas[k] * 100.0 / abs(prev[k])))
    order = sorted(deltas, key=lambda k: (-abs(deltas[k]) / (abs(prev[k]) or 1), k))
    parts = ["%s %s->%s (%s%s)" % (k, _fmt(prev[k]), _fmt(cur[k]), "+" if deltas[k] > 0 else "", _fmt(deltas[k])) for k in order]
    parts += ["%s new=%s" % (k, _fmt(cur[k])) for k in sorted(added)]
    room = MAX_LINES - 1 - (1 if flags else 0)
    lines = ["PULSE: CHANGED" + ("" if prev else " (first snapshot)")]
    if len(parts) > room:
        room -= 1
    lines += parts[:room] + (["... %d more metrics changed" % (len(parts) - room)] if len(parts) > room else [])
    if flags:
        lines.append("ANOMALY: " + "; ".join(flags))
    return lines[:MAX_LINES], flags


def _save(path, data):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)), prefix=".pulse-")
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, sort_keys=True)
    os.replace(tmp, path)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="sprint_pulse", description="Bounded sprint telemetry pulse.")
    ap.add_argument("--snapshot", required=True)
    ap.add_argument("--previous", required=True)
    ap.add_argument("--expires-at", required=True, help="ISO-8601 UTC; pulse refuses to run after this")
    ap.add_argument("--drop-pct", type=float, default=25.0)
    ap.add_argument("--now", default=None, help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    try:
        expires = parse_utc(a.expires_at)
        now = parse_utc(a.now) if a.now else datetime.now(timezone.utc)
    except ValueError as e:
        print(json.dumps({"status": "ERROR", "error": "bad --expires-at/--now: %s" % e}))
        return 2
    if now >= expires:
        print("PULSE: EXPIRED (expired %s; disable this pulse)" % a.expires_at)
        return 3
    try:
        with open(a.snapshot) as f:
            cur = flatten(json.load(f))
        prev = {}
        if os.path.exists(a.previous):
            with open(a.previous) as f:
                prev = flatten(json.load(f))
        if not cur:
            raise ValueError("snapshot has no numeric metrics")
    except (OSError, ValueError) as e:
        print(json.dumps({"status": "ERROR", "error": str(e)}))
        return 2
    lines, flags = summarize(cur, prev, a.drop_pct)
    _save(a.previous, cur)
    if lines:
        print("\n".join(lines))
    return 4 if flags else 0


if __name__ == "__main__":
    sys.exit(main())
