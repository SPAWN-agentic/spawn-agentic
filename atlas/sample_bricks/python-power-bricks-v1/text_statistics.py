"""Word, sentence, and reading statistics for text. Stdlib only, no network, no deleting files."""
import sys, os
TOP_WORDS = 5  # Most common words to show
MIN_WORD_LEN = 1  # Minimum word length counted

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
    text=read_input()
    words=[w.lower() for w in re.findall(r"[A-Za-z']+",text) if len(w)>=MIN_WORD_LEN]
    sentences=len(re.findall(r"[.!?]+",text)) or (1 if words else 0)
    print(f"words: {len(words)}")
    print(f"sentences: {sentences}")
    print(f"avg_word_len: {sum(len(w) for w in words)/max(len(words),1):.2f}")
    for w,c in Counter(words).most_common(TOP_WORDS): print(f"{w}: {c}")

if __name__ == "__main__":
    main()
