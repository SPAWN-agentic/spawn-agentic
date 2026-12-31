"""Rename a variable safely using ast (first line: # rename: old -> new). Stdlib only, no network, no deleting files."""
import sys, os
INDENT = 4  # Indent width for output code

def input_path():
    return sys.argv[1] if len(sys.argv)>1 else ""

def read_input():
    p=input_path()
    if p and os.path.isfile(p):
        with open(p,encoding="utf-8") as f: return f.read()
    return " ".join(sys.argv[1:])

import ast, re

def main():
    text=read_input()
    m=re.search(r"# rename:\s*(\w+)\s*->\s*(\w+)",text)
    old,new=m.group(1),m.group(2)
    tree=ast.parse(text)
    for node in ast.walk(tree):
        if isinstance(node,ast.Name) and node.id==old: node.id=new
        if isinstance(node,ast.arg) and node.arg==old: node.arg=new
    print(ast.unparse(tree))

if __name__ == "__main__":
    main()
