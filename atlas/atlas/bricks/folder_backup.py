"""Create a timestamped ZIP backup of a folder."""
import argparse
import hashlib
import os
import uuid
import zipfile
from datetime import datetime
from pathlib import Path

# Tweak points
FOLDER = "."
BACKUP_DIR = "atlas-zip-backups"
SKIP_DIRS = {".git", ".atlas_backups", "__pycache__", ".venv"}


def backup_folder(folder=FOLDER, backup_dir=BACKUP_DIR):
    root = Path(folder).expanduser().resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"Folder not found: {root}")
    destination = Path(backup_dir).expanduser().resolve()
    destination.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    archive = destination / f"{root.name or 'folder'}-backup-{stamp}-{uuid.uuid4().hex[:6]}.zip"
    count = 0
    try:
        with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED) as zf:
            for current, dirs, files in os.walk(root, followlinks=False):
                here = Path(current)
                dirs[:] = sorted(
                    d for d in dirs
                    if d not in SKIP_DIRS and not (here / d).is_symlink()
                    and (here / d).resolve() != destination
                )
                for name in sorted(files):
                    path = here / name
                    if path.is_symlink() or not path.is_file():
                        continue
                    zf.write(path, path.relative_to(root).as_posix())
                    count += 1
        with zipfile.ZipFile(archive) as zf:
            bad = zf.testzip()
            if bad is not None:
                raise OSError(f"Backup verification failed for {bad}")
    except BaseException:
        if archive.exists():
            archive.unlink()
        raise
    digest = hashlib.sha256()
    with archive.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return {"archive": str(archive), "files": count, "sha256": digest.hexdigest()}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Back up a folder to a ZIP file.")
    parser.add_argument("--folder", default=FOLDER)
    parser.add_argument("--backup-dir", default=BACKUP_DIR)
    args = parser.parse_args(argv)
    result = backup_folder(args.folder, args.backup_dir)
    print(f"Backed up {result['files']} files to {result['archive']}")
    print(f"SHA-256: {result['sha256']}")
    return result


if __name__ == "__main__":
    main()
