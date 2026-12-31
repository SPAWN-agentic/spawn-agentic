"""Classify a Python error message into a short category."""
import argparse
import re
from pathlib import Path

# Tweak points
ERROR_FILE = "error.txt"

RULES = [
    ("syntax", r"SyntaxError"),
    ("import", r"(ModuleNotFound|ImportError)"),
    ("type", r"TypeError"),
    ("assert", r"AssertionError"),
    ("timeout", r"Timeout"),
    ("permission", r"PermissionError"),
]


def classify(output):
    for name, pattern in RULES:
        if re.search(pattern, output):
            return name
    return "unknown"


def main(argv=None):
    parser = argparse.ArgumentParser(description="Classify an error message.")
    parser.add_argument("--file", default=ERROR_FILE)
    args = parser.parse_args(argv)
    text = Path(args.file).read_text(encoding="utf-8")
    result = classify(text)
    print(result)
    return result


if __name__ == "__main__":
    main()
