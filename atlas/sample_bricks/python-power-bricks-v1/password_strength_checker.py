"""Score password strength (never stored or printed back). Stdlib only, no network, no deleting files."""
import sys, os
MIN_LENGTH = 12  # Length considered strong

def input_path():
    return sys.argv[1] if len(sys.argv)>1 else ""

def read_input():
    p=input_path()
    if p and os.path.isfile(p):
        with open(p,encoding="utf-8") as f: return f.read()
    return " ".join(sys.argv[1:])

import re

def main():
    pw=read_input().strip()
    score=0
    if len(pw)>=8: score+=1
    if len(pw)>=MIN_LENGTH: score+=1
    if re.search(r"[a-z]",pw) and re.search(r"[A-Z]",pw): score+=1
    if re.search(r"\d",pw): score+=1
    if re.search(r"[^A-Za-z0-9]",pw): score+=1
    label=["very weak","weak","fair","good","strong","excellent"][score]
    print(f"score: {score}/5")
    print(f"strength: {label}")

if __name__ == "__main__":
    main()
