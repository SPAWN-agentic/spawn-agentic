"""Memory brick: a simple JSONL store for notes the agent wants to remember.

Source idea: agentic memory tiers topic (a small append-only store).
Provides: memory. Requires: nothing.
"""
import json
import time
from pathlib import Path


class JsonlMemory:
    def __init__(self, path="memory.jsonl"):
        self.path = Path(path)

    def remember(self, text, **fields):
        record = {"time": time.strftime("%Y-%m-%dT%H:%M:%S"), "text": str(text)}
        record.update(fields)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")
        return record

    def all(self):
        if not self.path.is_file():
            return []
        return [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip()]

    def recall(self, query, limit=5):
        words = [w for w in str(query).lower().split() if len(w) > 2]
        scored = []
        for record in self.all():
            text = record.get("text", "").lower()
            score = sum(1 for w in words if w in text)
            if score:
                scored.append((score, record))
        scored.sort(key=lambda item: -item[0])
        return [record for _score, record in scored[:limit]]
