"""Organize files in a folder into subfolders by file extension."""
import argparse
import os
from pathlib import Path

# Tweak points
FOLDER = "."
DRY_RUN = True


def organize_files(folder=FOLDER, dry_run=DRY_RUN):
    root = Path(folder).expanduser().resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"Folder not found: {root}")
    moved = []
    skipped = []
    for item in sorted(root.iterdir()):
        if item.name.startswith(".") or item.is_symlink() or not item.is_file():
            continue
        if Path(__file__).resolve() == item.resolve():
            continue
        extension = item.suffix.lower().lstrip(".") or "no_extension"
        target_dir = root / extension
        target = target_dir / item.name
        if target_dir.is_symlink() or target.exists() or target.is_symlink():
            skipped.append(item.name)
            continue
        if not dry_run:
            target_dir.mkdir(exist_ok=True)
            # Copy without overwriting, then remove the original only after copying succeeds.
            with open(item, "rb") as source, open(target, "xb") as dest:
                while True:
                    chunk = source.read(65536)
                    if not chunk:
                        break
                    dest.write(chunk)
            os.chmod(target, item.stat().st_mode)
            item.unlink()
        moved.append({"from": item.name, "to": f"{extension}/{item.name}"})
    return {"dry_run": bool(dry_run), "moved": moved, "skipped": skipped}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Organize files by extension. Preview only unless --apply is used.")
    parser.add_argument("--folder", default=FOLDER)
    parser.add_argument("--apply", action="store_true", help="Actually move the files.")
    args = parser.parse_args(argv)
    result = organize_files(args.folder, DRY_RUN and not args.apply)
    for entry in result["moved"]:
        action = "Would move" if result["dry_run"] else "Moved"
        print(f"{action}: {entry['from']} -> {entry['to']}")
    for name in result["skipped"]:
        print(f"Skipped (destination exists): {name}")
    return result


if __name__ == "__main__":
    main()
