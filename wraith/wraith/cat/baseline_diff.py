""""What changed?" baseline snapshot and diff (deterministic, read-only collectors).

``save_baseline`` records startup entries, listening ports, and running
processes under ``<data dir>/baselines/latest.json``. ``check_diff`` compares
the current live state with that baseline and returns only added, removed,
and changed items. Collectors are injectable so tests run headless on any OS.

The baseline path is validated inside the data directory with realpath
containment. Values are secret-scrubbed before they are written.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from wraith.boundaries import PathBoundaryError, validate_path_in_roots
from wraith.errors import WraithError
from wraith.redact import redact

SECTIONS = ("startup", "listeners", "processes")
BASELINE_VERSION = 1
MAX_BASELINE_BYTES = 8 * 1024 * 1024
MAX_ITEMS_PER_SECTION = 5000
MAX_REPORT_ITEMS = 25


def baseline_path(home: Path) -> Path:
    home = Path(home)
    try:
        return validate_path_in_roots(home / "baselines" / "latest.json", [home], allow_missing=True)
    except PathBoundaryError as exc:
        raise WraithError(f"baseline path refused: {exc}") from exc


def _clean(value: object, limit: int = 300) -> str:
    return redact(str(value if value is not None else ""))[:limit]


# -- default collectors (existing read-only WRAITH adapters) -----------------------
def _collect_startup() -> tuple[dict[str, str], str]:
    from wraith.monitor.startup import collect_startup

    try:
        snap = collect_startup()
    except Exception as exc:  # collector failure is reported, never fatal
        return {}, type(exc).__name__
    items = getattr(snap, "items", {}) or {}
    return {str(k): str(v) for k, v in items.items()}, ""


def _linux_listeners() -> dict[str, str]:
    found: dict[str, str] = {}
    for name in ("tcp", "tcp6", "udp", "udp6"):
        proto = name
        try:
            lines = Path("/proc/net/" + name).read_text(encoding="ascii", errors="replace").splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 4:
                continue
            if proto.startswith("tcp") and parts[3] != "0A":
                continue
            if proto.startswith("udp") and parts[3] not in ("07", "0A"):
                continue
            try:
                port = int(parts[1].rsplit(":", 1)[1], 16)
            except (IndexError, ValueError):
                continue
            found[proto + ":" + str(port)] = "listening"
    return found


def _collect_listeners() -> tuple[dict[str, str], str]:
    from wraith.monitor.connections import collect_connections

    try:
        rows, programs = collect_connections()
    except Exception as exc:
        return {}, type(exc).__name__
    found: dict[str, str] = {}
    for row in rows or []:
        state = str(row.get("state", "")).lower()
        if state and state not in ("listen", "listening"):
            continue
        proto = str(row.get("proto") or row.get("protocol") or "tcp").lower()
        port = row.get("local_port", row.get("port", ""))
        pid = row.get("pid")
        exe = ""
        if isinstance(programs, dict) and pid in programs:
            exe = str(programs[pid].get("exe", ""))
        exe = exe or str(row.get("exe", ""))
        found[proto + ":" + str(port)] = exe or "listening"
    if not found and sys.platform.startswith("linux"):
        found = _linux_listeners()
    return found, ""


def _linux_processes() -> dict[str, str]:
    found: dict[str, str] = {}
    try:
        entries = list(Path("/proc").iterdir())
    except OSError:
        return found
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            name = (entry / "comm").read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            continue
        try:
            exe = os.readlink(entry / "exe")
        except OSError:
            exe = ""
        key = exe or name
        if key:
            found[key] = name
    return found


def _collect_processes() -> tuple[dict[str, str], str]:
    from wraith.monitor.processes import collect_processes

    try:
        rows = collect_processes()
    except Exception as exc:
        return {}, type(exc).__name__
    found: dict[str, str] = {}
    for row in rows or []:
        exe = str(row.get("exe") or row.get("ExecutablePath") or "").strip()
        name = str(row.get("name") or row.get("Name") or "").strip()
        key = exe or name
        if key:
            found[key] = name or os.path.basename(exe)
    if not found and sys.platform.startswith("linux"):
        found = _linux_processes()
    return found, ""


DEFAULT_COLLECTORS = {
    "startup": _collect_startup,
    "listeners": _collect_listeners,
    "processes": _collect_processes,
}


def capture_state(collectors: dict | None = None) -> dict:
    collectors = collectors or DEFAULT_COLLECTORS
    state: dict[str, dict[str, str]] = {}
    errors: dict[str, str] = {}
    for section in SECTIONS:
        func = collectors.get(section)
        items: dict[str, str] = {}
        if func is not None:
            try:
                result = func()
            except Exception as exc:
                result = ({}, type(exc).__name__)
            if isinstance(result, tuple):
                items, error = result
                if error:
                    errors[section] = str(error)
            else:
                items = result or {}
        clean = {}
        for key in sorted(items, key=str)[:MAX_ITEMS_PER_SECTION]:
            clean[_clean(key)] = _clean(items[key])
        state[section] = clean
    return {"state": state, "errors": errors}


def save_baseline(home: Path, collectors: dict | None = None) -> dict:
    target = baseline_path(home)
    captured = capture_state(collectors)
    payload = {
        "version": BASELINE_VERSION,
        "saved_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        **captured,
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    target = baseline_path(home)
    temporary = target.with_suffix(".tmp")
    temporary.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if os.name == "posix":
        try:
            os.chmod(temporary, 0o600)
        except OSError:
            pass
    os.replace(temporary, target)
    return {
        "ok": True,
        "baseline": str(target),
        "saved_at": payload["saved_at"],
        "counts": {section: len(captured["state"][section]) for section in SECTIONS},
        "errors": captured["errors"],
    }


def load_baseline(home: Path) -> dict | None:
    target = baseline_path(home)
    if not target.is_file():
        return None
    if target.stat().st_size > MAX_BASELINE_BYTES:
        raise WraithError("baseline file is too large; save a new baseline with: wraith diff baseline")
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise WraithError(f"baseline file is unreadable ({type(exc).__name__}); save a new baseline") from exc
    if not isinstance(data, dict) or not isinstance(data.get("state"), dict):
        raise WraithError("baseline file has an unexpected format; save a new baseline")
    return data


def diff_states(before: dict, after: dict) -> dict:
    out: dict[str, dict] = {}
    for section in SECTIONS:
        old = before.get(section) or {}
        new = after.get(section) or {}
        if not isinstance(old, dict) or not isinstance(new, dict):
            old, new = {}, {}
        added = [{"item": k, "value": new[k]} for k in sorted(set(new) - set(old))]
        removed = [{"item": k, "value": old[k]} for k in sorted(set(old) - set(new))]
        changed = [
            {"item": k, "before": old[k], "after": new[k]}
            for k in sorted(set(old) & set(new))
            if old[k] != new[k]
        ]
        out[section] = {"added": added, "removed": removed, "changed": changed}
    return out


def check_diff(home: Path, collectors: dict | None = None) -> dict:
    baseline = load_baseline(home)
    if baseline is None:
        return {
            "ok": False,
            "baseline_present": False,
            "message": "no baseline saved yet; run: wraith diff baseline (or type: save baseline)",
        }
    current = capture_state(collectors)
    sections = diff_states(baseline["state"], current["state"])
    total = sum(len(v[kind]) for v in sections.values() for kind in ("added", "removed", "changed"))
    return {
        "ok": True,
        "baseline_present": True,
        "baseline_saved_at": baseline.get("saved_at", ""),
        "total_changes": total,
        "sections": sections,
        "errors": current["errors"],
    }


def render_baseline(result: dict) -> str:
    counts = ", ".join(k + " " + str(v) for k, v in result["counts"].items())
    text = "FACT (baseline saved, read-only collectors): " + counts + ". File: " + result["baseline"]
    if result.get("errors"):
        text += "\nUnavailable: " + ", ".join(k + " (" + v + ")" for k, v in sorted(result["errors"].items()))
    return text


def render_diff(result: dict) -> str:
    if not result.get("baseline_present"):
        return "FACT (check diff): " + result.get("message", "no baseline")
    lines = [
        "FACT (check diff vs baseline " + str(result.get("baseline_saved_at", "?")) + "): "
        + str(result["total_changes"]) + " change(s)"
    ]
    for section in SECTIONS:
        part = result["sections"][section]
        for row in part["added"][:MAX_REPORT_ITEMS]:
            lines.append("+ " + section + " added: " + row["item"] + (" = " + row["value"] if row["value"] else ""))
        for row in part["removed"][:MAX_REPORT_ITEMS]:
            lines.append("- " + section + " removed: " + row["item"] + (" = " + row["value"] if row["value"] else ""))
        for row in part["changed"][:MAX_REPORT_ITEMS]:
            lines.append("~ " + section + " changed: " + row["item"] + ": " + row["before"] + " -> " + row["after"])
    if result.get("errors"):
        lines.append("Unavailable: " + ", ".join(k + " (" + v + ")" for k, v in sorted(result["errors"].items())))
    return "\n".join(lines)
