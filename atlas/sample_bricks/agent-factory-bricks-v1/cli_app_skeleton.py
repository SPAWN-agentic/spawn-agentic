APP_NAME = "atlas-cli"
DEFAULT_COMMAND = "greet"
import sys
from pathlib import Path

def run(command, argument):
    if command == "greet":
        print(f"hello, {argument or 'world'}")
    elif command == "echo":
        print(argument)
    else:
        print(f"unknown command: {command}")

def main():
    text = Path(sys.argv[1]).read_text(encoding="utf-8").strip() if len(sys.argv) > 1 else DEFAULT_COMMAND
    parts = text.split(None, 1)
    command = parts[0] if parts else DEFAULT_COMMAND
    argument = parts[1] if len(parts) > 1 else ""
    print(f"app: {APP_NAME}")
    run(command, argument)

if __name__ == "__main__":
    main()
