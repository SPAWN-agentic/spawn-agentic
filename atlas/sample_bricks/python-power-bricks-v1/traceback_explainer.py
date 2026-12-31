"""Explain a Python traceback's error in plain language. Stdlib only, no network, no deleting files."""
import sys, os
SHOW_TIP = True  # Show a fix tip

def input_path():
    return sys.argv[1] if len(sys.argv)>1 else ""

def read_input():
    p=input_path()
    if p and os.path.isfile(p):
        with open(p,encoding="utf-8") as f: return f.read()
    return " ".join(sys.argv[1:])

import re

TIPS={"NameError":"Check spelling and that the name is defined before use.",
"TypeError":"Check argument types and counts.",
"ValueError":"Check the value being converted or passed.",
"KeyError":"Check the key exists, or use dict.get().",
"IndexError":"Check list length before indexing.",
"FileNotFoundError":"Check the path exists and is relative to the right folder.",
"ZeroDivisionError":"Guard against a zero divisor."}
def main():
    lines=[l.strip() for l in read_input().splitlines() if l.strip()]
    last=lines[-1]
    m=re.match(r"(\w+Error|\w+Exception):? ?(.*)",last)
    err,msg=(m.group(1),m.group(2)) if m else ("Unknown",last)
    print(f"error: {err}")
    print(f"message: {msg}")
    if SHOW_TIP: print(f"tip: {TIPS.get(err,'Read the last line, then the line of your code above it.')}")

if __name__ == "__main__":
    main()
