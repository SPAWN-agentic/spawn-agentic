"""Read-only module adapters kept outside wraith.ai so AI imports stay strictly bounded.

V3.1 adds the read-only "check diff" baseline comparison and offline file triage.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path


def read_integrity_status(home: Path, conn: sqlite3.Connection, checked_path: str = "") -> dict:
    """Pure read-only integrity status (manifest verification + DB quick check)."""
    from wraith.monitor.integrity import quick_check, verify_manifest

    try:
        db_state = quick_check(conn)
    except sqlite3.Error as exc:
        db_state = f"error: {type(exc).__name__}"
    manifest = verify_manifest(home)
    return {
        "module": "integrity",
        "db_quick_check": db_state,
        "manifest_status": manifest.get("status", "unknown"),
        "checked_path": checked_path,
        "changed": list(manifest.get("changed", []))[:10],
        "missing": list(manifest.get("missing", []))[:10],
    }


def read_baseline_diff(home: Path) -> dict:
    """Read-only 'what changed?' comparison against <home>/baselines/latest.json."""
    from wraith.cat.baseline_diff import check_diff

    return {"module": "check_diff", **check_diff(Path(home))}


def read_file_triage(path: str, root: Path | None = None) -> dict:
    """Offline, read-only static triage of one file. The file is never executed."""
    from wraith.triage import triage_file

    return {"module": "triage", **triage_file(path, root=root)}
