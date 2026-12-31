WATCH_FOLDER = "watched"
POLL_INTERVAL_SECONDS = 5
SIMULATE_EVENTS = True
import sys
from pathlib import Path

def handle_event(event):
    print(f"event: {event}")

def main():
    lines = Path(sys.argv[1]).read_text(encoding="utf-8").splitlines() if len(sys.argv) > 1 else []
    print(f"watching: {WATCH_FOLDER}")
    count = 0
    if SIMULATE_EVENTS:
        for line in lines:
            if line.strip():
                handle_event(line.strip())
                count += 1
    print(f"events: {count}")

if __name__ == "__main__":
    main()
