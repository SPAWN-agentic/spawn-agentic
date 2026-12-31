"""Replace one exact piece of text. Fails unless the old text appears exactly once."""
import argparse
from pathlib import Path

# Tweak points
TEXT_FILE = "notes.txt"
OLD_TEXT = "old"
NEW_TEXT = "new"


def apply_replace(text, old, new):
    count = text.count(old)
    if count != 1:
        raise ValueError(f"anchor count {count}, need 1")
    return text.replace(old, new, 1)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Replace one exact text match and print the result.")
    parser.add_argument("--file", default=TEXT_FILE)
    parser.add_argument("--old", default=OLD_TEXT)
    parser.add_argument("--new", default=NEW_TEXT)
    args = parser.parse_args(argv)
    text = Path(args.file).read_text(encoding="utf-8")
    print(apply_replace(text, args.old, args.new), end="")
    return 0


if __name__ == "__main__":
    main()
