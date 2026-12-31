"""Search notes; first line is query, notes separated by ---. Stdlib only, no network, no deleting files."""
import sys, os
CASE_SENSITIVE = False  # Case-sensitive search
MAX_RESULTS = 10  # Maximum matches shown

def input_path():
    return sys.argv[1] if len(sys.argv)>1 else ""

def read_input():
    p=input_path()
    if p and os.path.isfile(p):
        with open(p,encoding="utf-8") as f: return f.read()
    return " ".join(sys.argv[1:])

def main():
    parts=read_input().split("---")
    query=parts[0].strip(); notes=[p.strip() for p in parts[1:] if p.strip()]
    q=query if CASE_SENSITIVE else query.lower()
    hits=[]
    for i,note in enumerate(notes,1):
        hay=note if CASE_SENSITIVE else note.lower()
        if q in hay: hits.append((i,note.splitlines()[0]))
    for i,title in hits[:MAX_RESULTS]: print(f"note {i}: {title}")
    print(f"{len(hits)} match(es) for '{query}'")

if __name__ == "__main__":
    main()
