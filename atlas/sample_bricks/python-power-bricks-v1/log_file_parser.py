"""Parse log lines and summarize counts by level. Stdlib only, no network, no deleting files."""
import sys, os
LEVELS = ["DEBUG","INFO","WARNING","ERROR","CRITICAL"]  # Levels to count
SHOW_ERRORS = True  # List error messages

def input_path():
    return sys.argv[1] if len(sys.argv)>1 else ""

def read_input():
    p=input_path()
    if p and os.path.isfile(p):
        with open(p,encoding="utf-8") as f: return f.read()
    return " ".join(sys.argv[1:])

import re
from collections import Counter

def main():
    counts=Counter(); errors=[]
    for line in read_input().splitlines():
        m=re.search(r"\b("+"|".join(LEVELS)+r")\b[: ]?(.*)",line)
        if m:
            counts[m.group(1)]+=1
            if m.group(1) in ("ERROR","CRITICAL"): errors.append(m.group(2).strip())
    for lv in LEVELS:
        if counts[lv]: print(f"{lv}: {counts[lv]}")
    if SHOW_ERRORS:
        for e in errors: print(f"error: {e}")

if __name__ == "__main__":
    main()
