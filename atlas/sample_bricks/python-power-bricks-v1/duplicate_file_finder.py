"""Find duplicate files by hash in a folder (report only). Stdlib only, no network, no deleting files."""
import sys, os
RECURSIVE = True  # Search subfolders
MIN_SIZE_BYTES = 1  # Ignore files smaller than this

def input_path():
    return sys.argv[1] if len(sys.argv)>1 else ""

def read_input():
    p=input_path()
    if p and os.path.isfile(p):
        with open(p,encoding="utf-8") as f: return f.read()
    return " ".join(sys.argv[1:])

import hashlib
from collections import defaultdict

def main():
    folder=input_path() or "."
    groups=defaultdict(list)
    for root,dirs,files in os.walk(folder):
        for fn in sorted(files):
            p=os.path.join(root,fn)
            if os.path.getsize(p)<MIN_SIZE_BYTES: continue
            h=hashlib.sha256(open(p,"rb").read()).hexdigest()
            groups[h].append(os.path.relpath(p,folder))
        if not RECURSIVE: break
    found=False
    for h,paths in sorted(groups.items()):
        if len(paths)>1:
            found=True; print("duplicates: "+", ".join(sorted(paths)))
    if not found: print("no duplicates")

if __name__ == "__main__":
    main()
