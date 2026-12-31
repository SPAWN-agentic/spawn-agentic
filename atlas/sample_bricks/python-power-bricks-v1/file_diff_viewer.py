"""Show a unified diff between two text blocks. Stdlib only, no network, no deleting files."""
import sys, os
CONTEXT_LINES = 3  # Context lines in diff
FROM_LABEL = "before"  # Left label
TO_LABEL = "after"  # Right label

def input_path():
    return sys.argv[1] if len(sys.argv)>1 else ""

def read_input():
    p=input_path()
    if p and os.path.isfile(p):
        with open(p,encoding="utf-8") as f: return f.read()
    return " ".join(sys.argv[1:])

import difflib

def main():
    text=read_input()
    a=text.split("---A---")[1].split("---B---")[0].strip().splitlines()
    b=text.split("---B---")[1].strip().splitlines()
    for line in difflib.unified_diff(a,b,fromfile=FROM_LABEL,tofile=TO_LABEL,n=CONTEXT_LINES,lineterm=""):
        print(line)

if __name__ == "__main__":
    main()
