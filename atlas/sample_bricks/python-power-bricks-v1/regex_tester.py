"""Test a regex pattern against text and list matches. Stdlib only, no network, no deleting files."""
import sys, os
IGNORE_CASE = False  # Case-insensitive matching
SHOW_GROUPS = True  # Show capture groups

def input_path():
    return sys.argv[1] if len(sys.argv)>1 else ""

def read_input():
    p=input_path()
    if p and os.path.isfile(p):
        with open(p,encoding="utf-8") as f: return f.read()
    return " ".join(sys.argv[1:])

import re

def main():
    pattern=""; text=""
    for line in read_input().splitlines():
        if line.startswith("pattern="): pattern=line[8:]
        elif line.startswith("text="): text=line[5:]
    flags=re.IGNORECASE if IGNORE_CASE else 0
    for m in re.finditer(pattern,text,flags):
        print(f"match: {m.group(0)} at {m.start()}-{m.end()}")
        if SHOW_GROUPS and m.groups(): print(f"groups: {', '.join(m.groups())}")

if __name__ == "__main__":
    main()
