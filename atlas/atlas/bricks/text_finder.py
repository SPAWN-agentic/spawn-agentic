"""Find a word or a regular expression in text files, with line numbers."""
import argparse
import json
import os
import re
from pathlib import Path

# Tweak points
FOLDER = "."
QUERY = "print"
USE_REGEX = False
IGNORE_CASE = True
MAX_RESULTS = 100
MAX_FILE_BYTES = 1000000


def find_text(folder=FOLDER, query=QUERY, use_regex=USE_REGEX, ignore_case=IGNORE_CASE, max_results=MAX_RESULTS):
    if not query:
        raise ValueError("Search text cannot be empty.")
    root = Path(folder).expanduser().resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"Folder not found: {root}")
    if max_results < 1:
        raise ValueError("Maximum results must be at least 1.")
    flags = re.IGNORECASE if ignore_case else 0
    pattern = re.compile(query if use_regex else re.escape(query), flags)
    matches = []
    limited = False
    for current, dirs, files in os.walk(root, followlinks=False):
        here = Path(current)
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d != "__pycache__" and not (here / d).is_symlink())
        for name in sorted(files):
            path = here / name
            if name.startswith(".") or path.is_symlink() or not path.is_file():
                continue
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            if "\x00" in text:
                continue
            for number, line in enumerate(text.splitlines(), start=1):
                if pattern.search(line):
                    if len(matches) >= max_results:
                        limited = True
                        return {"matches": matches, "limited": limited}
                    matches.append({"path": path.relative_to(root).as_posix(), "line": number, "text": line})
    return {"matches": matches, "limited": limited}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Find text in a folder.")
    parser.add_argument("--folder", default=FOLDER)
    parser.add_argument("--query", default=QUERY)
    parser.add_argument("--regex", action="store_true", default=USE_REGEX)
    parser.add_argument("--case-sensitive", action="store_true")
    args = parser.parse_args(argv)
    result = find_text(args.folder, args.query, args.regex, IGNORE_CASE and not args.case_sensitive)
    for match in result["matches"]:
        print(f"{match['path']}:{match['line']}: {match['text']}")
    print(f"{len(result['matches'])} matches" + (" (limit reached)" if result["limited"] else ""))
    return result


if __name__ == "__main__":
    main()
