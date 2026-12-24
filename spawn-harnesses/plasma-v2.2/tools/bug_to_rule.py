#!/usr/bin/env python3
"""Bug-to-Rule ("shift left") checker: every closed bug entry in a markdown bug log must carry a
`Rule/Test:` line naming a concrete test/lint/guard reference, or `non-automatable: <reason>`.

Entries:
  - a heading (## Title) is one entry; its body runs to the next heading of the same or higher level.
  - in a log with no headings, each top-level bullet (- **Title**) is one entry.
Status: closed when the title, or a `Status:` line in the body, says closed / resolved / fixed / done.
Bullets under a heading are detail lines of that entry, not separate entries. Open entries are not enforced.
Lines inside fenced code blocks are ignored.

Usage: python3 tools/bug_to_rule.py [BUG_LOG.md] [--allow-missing] [--json]
Exit: 0 valid (or missing log with --allow-missing), 1 violation, 2 missing/unreadable log or bad usage.
"""
import argparse
import json
import os
import re
import sys

CLOSED = re.compile(r"\b(closed|resolved|fixed|done)\b", re.I)
STATUS_LINE = re.compile(r"^\s*(?:[-*+]\s+)?(?:\*\*)?status(?:\*\*)?\s*:\s*(.+)$", re.I | re.M)
RULE_LINE = re.compile(r"^\s*(?:[-*+]\s+)?(?:\*\*)?rule/test(?:\*\*)?\s*:\s*(.*?)\s*$", re.I | re.M)
NON_AUTO = re.compile(r"^non-automatable\s*:\s*\S", re.I)
REF = re.compile(r"[\w-]+(?:[./:#][\w-]+)+|\b(?:tests?|lint|guard|check)\b:?\s+\S", re.I)
HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
BULLET = re.compile(r"^[-*+]\s+(.*)$")
FENCE = re.compile(r"^\s*(```|~~~)")


def _clean(title):
    t = title.replace("`", "").replace("**", "").replace("__", "").strip()
    return t[:-1].strip() if t.endswith(":") else t


def _closed(title, body):
    m = STATUS_LINE.search(body)
    return bool(CLOSED.search(m.group(1)) if m else CLOSED.search(title))


def _unfenced(text):
    out, fence = [], None
    for ln in text.splitlines():
        m = FENCE.match(ln)
        if m and (fence is None or m.group(1) == fence):
            fence = m.group(1) if fence is None else None
            out.append("")
            continue
        out.append("" if fence else ln)
    return out


def parse_entries(text):
    """Return [{title, closed, body}]."""
    lines = _unfenced(text)
    heads = [(i, len(m.group(1)), m.group(2)) for i, ln in enumerate(lines) for m in [HEADING.match(ln)] if m]
    out = []
    if heads:
        for n, (i, level, title) in enumerate(heads):
            if level == 1 and n + 1 < len(heads):
                continue  # document title
            end = next((j for j, lv, _ in heads[n + 1:] if lv <= level), len(lines))
            body = "\n".join(lines[i + 1:end])
            out.append({"title": _clean(title), "closed": _closed(title, body), "body": body})
        return out
    cur = None
    for ln in lines:
        m = BULLET.match(ln)
        if m:
            if cur:
                out.append(cur)
            cur = [_clean(m.group(1)), [ln]]
        elif cur is not None:
            cur[1].append(ln)
    if cur:
        out.append(cur)
    return [{"title": t, "closed": _closed(t, "\n".join(b)), "body": "\n".join(b)} for t, b in out]


def check_text(text):
    """Return {entries, closed, violations: [{title, reason}]}."""
    entries = parse_entries(text)
    closed = [e for e in entries if e["closed"]]
    bad = []
    for e in closed:
        rules = [r.strip() for r in RULE_LINE.findall(e["body"])]
        if not rules:
            bad.append({"title": e["title"], "reason": "missing Rule/Test: line"})
        elif not any(NON_AUTO.match(r) or REF.search(r) for r in rules):
            bad.append({"title": e["title"], "reason": "Rule/Test: names no test/lint/guard reference or non-automatable: <reason>"})
    return {"entries": len(entries), "closed": len(closed), "violations": bad}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="bug_to_rule", description="Enforce Rule/Test lines on closed bug entries.")
    ap.add_argument("log", nargs="?", default="BUG_LOG.md")
    ap.add_argument("--allow-missing", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    if not os.path.exists(a.log):
        if a.allow_missing:
            print(json.dumps({"status": "NO_LOG", "log": a.log}) if a.json else "NO_LOG: %s (allowed)" % a.log)
            return 0
        print("MISSING: %s" % a.log, file=sys.stderr)
        return 2
    try:
        with open(a.log, encoding="utf-8", errors="replace") as f:
            rep = check_text(f.read())
    except OSError as e:
        print("ERROR: %s" % e, file=sys.stderr)
        return 2
    rep["status"] = "FAIL" if rep["violations"] else "PASS"
    rep["log"] = a.log
    if a.json:
        print(json.dumps(rep, indent=1))
    elif rep["violations"]:
        print("BUG_TO_RULE: FAIL (%d of %d closed entries)" % (len(rep["violations"]), rep["closed"]))
        for v in rep["violations"]:
            print("  - %s  [%s]" % (v["title"], v["reason"]))
    else:
        print("BUG_TO_RULE: PASS (%d closed of %d entries)" % (rep["closed"], rep["entries"]))
    return 1 if rep["violations"] else 0


if __name__ == "__main__":
    sys.exit(main())
