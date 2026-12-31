STORE_FILENAME = "memory.jsonl"
MAX_RECORDS = 100
WRITE_TO_DISK = False
import json
import sys
from pathlib import Path

class JsonlMemoryStore:
    def __init__(self):
        self.records = []
    def add(self, text):
        record = {"text": text}
        self.records.append(record)
        self.records = self.records[-MAX_RECORDS:]
        if WRITE_TO_DISK:
            with Path(STORE_FILENAME).open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record) + "\n")
        return record

def main():
    store = JsonlMemoryStore()
    lines = Path(sys.argv[1]).read_text(encoding="utf-8").splitlines() if len(sys.argv) > 1 else []
    for line in lines:
        if line.strip():
            store.add(line.strip())
    print(f"stored: {len(store.records)}")
    print(f"last: {store.records[-1]['text'] if store.records else 'none'}")
    print(f"write_to_disk: {str(WRITE_TO_DISK).lower()}")

if __name__ == "__main__":
    main()
