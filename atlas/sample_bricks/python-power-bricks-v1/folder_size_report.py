"""Report total size and largest files in a folder. Stdlib only, no network, no deleting files."""
import sys, os
TOP_N = 5  # Largest files to list
RECURSIVE = True  # Include subfolders

def input_path():
    return sys.argv[1] if len(sys.argv)>1 else ""

def read_input():
    p=input_path()
    if p and os.path.isfile(p):
        with open(p,encoding="utf-8") as f: return f.read()
    return " ".join(sys.argv[1:])

def main():
    folder=input_path() or "."
    items=[]
    for root,dirs,files in os.walk(folder):
        for fn in files:
            p=os.path.join(root,fn); items.append((os.path.getsize(p),os.path.relpath(p,folder)))
        if not RECURSIVE: break
    items.sort(reverse=True)
    print(f"files: {len(items)}")
    print(f"total_bytes: {sum(s for s,_ in items)}")
    for size,name in items[:TOP_N]: print(f"{name}: {size}")

if __name__ == "__main__":
    main()
