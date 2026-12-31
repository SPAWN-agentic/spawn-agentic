"""Summarize a Python file from its syntax tree: functions, imports, and decision points."""
import argparse
import ast
from pathlib import Path

# Tweak points
SOURCE_FILE = "example.py"


def facts(src):
    tree = ast.parse(src)
    found = {"functions": [], "imports": 0, "branches": 0}
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            found["functions"].append(node.name)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            found["imports"] += 1
        elif isinstance(node, (ast.If, ast.For, ast.While)):
            found["branches"] += 1
    return found


def explain(src):
    found = facts(src)
    names = ", ".join(found["functions"]) or "none"
    return (
        f"Functions: {names}. "
        f"Imports: {found['imports']}. "
        f"Decision points: {found['branches']}."
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description="Explain a Python file from its syntax tree.")
    parser.add_argument("--file", default=SOURCE_FILE)
    args = parser.parse_args(argv)
    text = Path(args.file).read_text(encoding="utf-8")
    result = explain(text)
    print(result)
    return result


if __name__ == "__main__":
    main()
