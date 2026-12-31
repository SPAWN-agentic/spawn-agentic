LOG_LEVEL = "INFO"
LOG_FORMAT = "[{level}] {message}"
WRITE_LOG_FILE = False
LOG_FILENAME = "app.log"
import sys
from pathlib import Path

def log(message, level=None):
    line = LOG_FORMAT.format(level=level or LOG_LEVEL, message=message)
    print(line)
    if WRITE_LOG_FILE:
        with Path(LOG_FILENAME).open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    return line

def main():
    message = Path(sys.argv[1]).read_text(encoding="utf-8").strip() if len(sys.argv) > 1 else "started"
    log(message)
    print(f"write_log_file: {str(WRITE_LOG_FILE).lower()}")

if __name__ == "__main__":
    main()
