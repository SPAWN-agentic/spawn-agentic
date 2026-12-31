"""File organizer rules brick: sort files in one folder into subfolders by type.

Source idea: the installed file_organizer brick, adapted as a chainable module.
Provides: organize. Requires: nothing.
Only moves files inside the chosen folder. dry_run shows the plan without moving anything.
"""
import json
from pathlib import Path

TYPES = {
    "images": (".png", ".jpg", ".jpeg", ".gif", ".bmp"),
    "documents": (".txt", ".md", ".pdf", ".doc", ".docx"),
    "data": (".csv", ".json", ".xml"),
    "code": (".py", ".js", ".c", ".cpp", ".rs", ".go"),
    "archives": (".zip", ".tar", ".gz"),
}


def category_for(name):
    suffix = Path(name).suffix.lower()
    for category, suffixes in TYPES.items():
        if suffix in suffixes:
            return category
    return "other"


def plan(folder):
    base = Path(folder)
    moves = []
    for item in sorted(base.iterdir()):
        if item.is_file() and not item.name.startswith("."):
            moves.append({"file": item.name, "to": category_for(item.name) + "/" + item.name})
    return moves


def organize(folder, dry_run=True):
    base = Path(folder).resolve()
    moves = plan(base)
    if not dry_run:
        for move in moves:
            target = (base / move["to"]).resolve()
            if base not in target.parents:
                raise ValueError("refusing to move outside the folder")
            target.parent.mkdir(parents=True, exist_ok=True)
            if not target.exists():
                (base / move["file"]).rename(target)
    return {"folder": str(base), "dry_run": bool(dry_run), "moves": moves}


if __name__ == "__main__":
    print(json.dumps(organize(".", dry_run=True), indent=2))
