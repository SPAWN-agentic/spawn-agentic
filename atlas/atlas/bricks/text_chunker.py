"""Split a text file into fixed-size chunks."""
import argparse
import json
from pathlib import Path

# Tweak points
TEXT_FILE = "notes.txt"
CHUNK_SIZE = 800


def chunk(text, size=CHUNK_SIZE):
    if size < 1:
        raise ValueError("CHUNK_SIZE must be at least 1")
    return [text[i:i + size] for i in range(0, len(text), size)] if text else []


def main(argv=None):
    parser = argparse.ArgumentParser(description="Split text into chunks.")
    parser.add_argument("--file", default=TEXT_FILE)
    parser.add_argument("--size", type=int, default=CHUNK_SIZE)
    args = parser.parse_args(argv)
    text = Path(args.file).read_text(encoding="utf-8")
    result = chunk(text, args.size)
    print(json.dumps({"chunks": len(result), "items": result}, indent=2))
    return result


if __name__ == "__main__":
    main()
