MAX_REQUESTS = 3
WINDOW_SECONDS = 60
SIMULATE_REQUESTS = 5
import sys
from pathlib import Path

class RateLimiter:
    def __init__(self):
        self.used = 0
    def allow(self):
        if self.used < MAX_REQUESTS:
            self.used += 1
            return True
        return False

def main():
    text = Path(sys.argv[1]).read_text(encoding="utf-8").strip() if len(sys.argv) > 1 else str(SIMULATE_REQUESTS)
    total = int(text) if text.isdigit() else SIMULATE_REQUESTS
    limiter = RateLimiter()
    allowed = 0
    for i in range(1, total + 1):
        ok = limiter.allow()
        allowed += 1 if ok else 0
        print(f"request {i}: {'allowed' if ok else 'denied'}")
    print(f"allowed: {allowed}/{total} per {WINDOW_SECONDS}s")

if __name__ == "__main__":
    main()
