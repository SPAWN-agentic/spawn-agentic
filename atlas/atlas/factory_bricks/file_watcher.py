"""File watcher task brick: notice new or changed files in a folder by polling.

Source idea: foundations event stream. Polling keeps it standard-library only.
Provides: watcher. Requires: nothing.
"""
import time
from pathlib import Path


def snapshot(folder):
    base = Path(folder)
    return {p.name: p.stat().st_mtime_ns for p in base.iterdir() if p.is_file()}


def changes(before, after):
    added = sorted(name for name in after if name not in before)
    changed = sorted(name for name in after if name in before and before[name] != after[name])
    removed = sorted(name for name in before if name not in after)
    return {"added": added, "changed": changed, "removed": removed}


def watch(folder, on_change, polls=3, interval=1.0):
    before = snapshot(folder)
    events = []
    for _ in range(max(1, int(polls))):
        time.sleep(max(0.0, float(interval)))
        after = snapshot(folder)
        diff = changes(before, after)
        if diff["added"] or diff["changed"] or diff["removed"]:
            events.append(diff)
            on_change(diff)
        before = after
    return events
