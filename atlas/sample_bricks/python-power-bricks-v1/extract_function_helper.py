"""Wrap selected code lines into a named function (ast-checked). Stdlib only, no network, no deleting files."""
import sys, os
FUNCTION_NAME = "extracted"  # New function name
INDENT = 4  # Indent width

def input_path():
    return sys.argv[1] if len(sys.argv)>1 else ""

def read_input():
    p=input_path()
    if p and os.path.isfile(p):
        with open(p,encoding="utf-8") as f: return f.read()
    return " ".join(sys.argv[1:])

import ast

def main():
    code=read_input().strip()
    ast.parse(code)  # validate
    print(f"def {FUNCTION_NAME}():")
    for line in code.splitlines():
        print(" "*INDENT+line if line.strip() else line)
    print()
    print(f"{FUNCTION_NAME}()")

if __name__ == "__main__":
    main()
