"""Logging setup brick: append timestamped JSON lines to a log file.

Source idea: foundations skeleton emit() and the agentic audit-log block.
Provides: logging. Requires: nothing.
"""
import json
import time
from pathlib import Path


class EventLog:
    def __init__(self, path="app.log"):
        self.path = Path(path)

    def write(self, event, **fields):
        record = {"time": time.strftime("%Y-%m-%dT%H:%M:%S"), "event": str(event)}
        record.update(fields)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")
        return record

    def read(self):
        if not self.path.is_file():
            return []
        return [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip()]
