MAX_RETRIES = 3
BASE_DELAY_SECONDS = 1
SIMULATE_FAILURES = 2
import sys
from pathlib import Path

def run_with_retry(failures):
    for attempt in range(1, MAX_RETRIES + 2):
        if attempt <= failures:
            delay = BASE_DELAY_SECONDS * (2 ** (attempt - 1))
            print(f"attempt {attempt}: failed, retry in {delay}s")
        else:
            print(f"attempt {attempt}: success")
            return True
    print("result: gave up")
    return False

def main():
    text = Path(sys.argv[1]).read_text(encoding="utf-8").strip() if len(sys.argv) > 1 else str(SIMULATE_FAILURES)
    failures = int(text) if text.isdigit() else SIMULATE_FAILURES
    run_with_retry(failures)

if __name__ == "__main__":
    main()
