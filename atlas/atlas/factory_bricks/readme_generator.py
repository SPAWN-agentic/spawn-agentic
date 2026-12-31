"""README / doc generator brick: write a README from the project name, bricks and commands.

Source idea: blueprint skeleton manifest and pack README layout.
Provides: docs. Requires: nothing.
"""
from pathlib import Path


def make_readme(name, summary, bricks, commands=(), requirements="Python 3 standard library only."):
    lines = ["# " + name, "", summary, "", "## Built from these bricks", ""]
    lines += ["- " + b for b in bricks]
    if commands:
        lines += ["", "## How to run", ""] + ["    " + c for c in commands]
    lines += ["", "## Requirements", "", requirements, ""]
    return "\n".join(lines)


def write_readme(folder, text):
    path = Path(folder) / "README.md"
    path.write_text(text, encoding="utf-8")
    return str(path)
