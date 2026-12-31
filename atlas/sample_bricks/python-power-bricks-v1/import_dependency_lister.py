"""List imports used by a Python source file (ast). Stdlib only, no network, no deleting files."""
import sys, os
INCLUDE_STDLIB = True  # Include standard library imports
SORTED = True  # Sort output

def input_path():
    return sys.argv[1] if len(sys.argv)>1 else ""

def read_input():
    p=input_path()
    if p and os.path.isfile(p):
        with open(p,encoding="utf-8") as f: return f.read()
    return " ".join(sys.argv[1:])

import ast, sys as _sys

def main():
    tree=ast.parse(read_input()); mods=set()
    for node in ast.walk(tree):
        if isinstance(node,ast.Import):
            for a in node.names: mods.add(a.name.split(".")[0])
        elif isinstance(node,ast.ImportFrom) and node.module:
            mods.add(node.module.split(".")[0])
    if not INCLUDE_STDLIB: mods={m for m in mods if m not in _sys.stdlib_module_names}
    for m in sorted(mods) if SORTED else mods: print(m)

if __name__ == "__main__":
    main()
