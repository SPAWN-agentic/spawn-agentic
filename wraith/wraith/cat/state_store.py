"""state_store: lightweight local .txt state/memory file shared by owner and WRAITH.


Format (plain text, editable in Notepad):

    # WRAITH STATE ...
    [SYSTEM]
    key = value
    [POSTURE]
    [NOTES]
    - 2026-12-23 18:30 [wraith] text
    [RECENT_CHECKS]
    [OWNER_NOTES]
    anything the owner writes by hand

Rules:
* lines WRAITH manages are "key = value" inside [SYSTEM], [POSTURE], [RECENT_CHECKS];
  only those exact keys are rewritten, everything else (comments, custom sections,
  custom lines, all of [OWNER_NOTES]) is kept byte for byte;
* notes are appended, never rewritten; only the newest MAX_NOTES per section are kept;
* every write is scrubbed for plain, homoglyph, percent-encoded, and split secrets
  and saved atomically (temp file + replace).
"""
from __future__ import annotations

import os
import re
import tempfile
import time
from pathlib import Path

try:
    from .plasma_bridge import scrub
except ImportError:  # loaded as a loose module
    from plasma_bridge import scrub

SECTIONS = ("SYSTEM", "POSTURE", "NOTES", "RECENT_CHECKS", "OWNER_NOTES")
MANAGED = ("SYSTEM", "POSTURE", "RECENT_CHECKS")
HEADER = "# WRAITH STATE (SPAWN|wraith CAT_harness v1). Edit freely; WRAITH only rewrites its own key = value lines."
_SECTION = re.compile(r"^\s*\[([^\]\n]+)\]\s*$")
_KV = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*=\s*(.*?)\s*$")
MAX_NOTES = 50


def default_path() -> Path:
    env = os.environ.get("WRAITH_STATE_FILE")
    if env:
        return Path(env)
    return Path.home() / ".wraith" / "wraith_state.txt"


def _stamp() -> str:
    return time.strftime("%Y-%m-%d %H:%M")


def _scrub_all(text: str) -> tuple[str, list]:
    clean, found = scrub(text)
    try:
        from wraith.redact import redact

        second = redact(clean)
        if second != clean:
            found = list(found) + [{"kind": "redact", "count": 1}]
            clean = second
    except Exception:
        pass
    return clean, found


class StateStore:
    def __init__(self, path=None, allowed_roots=None) -> None:
        target = Path(path) if path else default_path()
        if allowed_roots is not None:
            from wraith.boundaries import validate_path_in_roots

            target = validate_path_in_roots(target, allowed_roots, allow_missing=True)
        self.path = target

    # -- raw ------------------------------------------------------------------
    def read_text(self) -> str:
        try:
            return self.path.read_text(encoding="utf-8-sig", errors="replace")
        except FileNotFoundError:
            return ""
        except OSError:
            return ""

    def exists(self) -> bool:
        return self.path.is_file()

    def _template(self) -> list:
        lines = [HEADER, ""]
        for name in SECTIONS:
            lines += ["[%s]" % name, ""]
        return lines

    def _lines(self) -> list:
        text = self.read_text()
        if not text.strip():
            return self._template()
        return text.replace("\r\n", "\n").split("\n")

    @staticmethod
    def _bounds(lines: list, section: str):
        """Return (start, end) line indexes of a section body, or None."""
        start = None
        for i, line in enumerate(lines):
            m = _SECTION.match(line)
            if not m:
                continue
            if start is not None:
                return start, i
            if m.group(1).strip().upper() == section.upper():
                start = i + 1
        return (start, len(lines)) if start is not None else None

    def _ensure_section(self, lines: list, section: str) -> list:
        if self._bounds(lines, section) is None:
            if lines and lines[-1].strip():
                lines.append("")
            lines += ["[%s]" % section, ""]
        return lines

    def _write(self, lines: list) -> list:
        text = "\n".join(lines)
        if not text.endswith("\n"):
            text += "\n"
        text, found = _scrub_all(text)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".wraith_state.", dir=str(self.path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return found

    # -- read -----------------------------------------------------------------
    def sections(self) -> dict:
        lines = self._lines()
        out = {}
        current = None
        for line in lines:
            m = _SECTION.match(line)
            if m:
                current = m.group(1).strip().upper()
                out.setdefault(current, [])
            elif current is not None:
                out[current].append(line)
        return out

    def get(self, section: str) -> dict:
        vals = {}
        for line in self.sections().get(section.upper(), []):
            m = _KV.match(line)
            if m and not line.lstrip().startswith("#"):
                vals[m.group(1)] = m.group(2)
        return vals

    # -- write ----------------------------------------------------------------
    def set_values(self, section: str, values: dict) -> list:
        """Update managed keys in a section; keep every other line."""
        section = section.upper()
        if section not in MANAGED:
            raise ValueError("%s is not a WRAITH-managed section" % section)
        lines = self._ensure_section(self._lines(), section)
        clean = {str(k): _scrub_all(str(v).replace("\n", " "))[0] for k, v in values.items()}
        start, end = self._bounds(lines, section)
        todo = dict(clean)
        for i in range(start, end):
            m = _KV.match(lines[i])
            if m and m.group(1) in todo and not lines[i].lstrip().startswith("#"):
                key = m.group(1)
                lines[i] = "%s = %s" % (key, todo.pop(key))
        if todo:
            insert = end
            while insert > start and not lines[insert - 1].strip():
                insert -= 1
            lines[insert:insert] = ["%s = %s" % (k, v) for k, v in todo.items()]
        return self._write(lines)

    def append_note(self, text: str, author: str = "wraith", section: str = "NOTES") -> tuple:
        """Append one note line. Returns (stored_line, scrub_findings)."""
        section = section.upper()
        if section not in ("NOTES", "OWNER_NOTES"):
            raise ValueError("notes go in NOTES or OWNER_NOTES")
        body = " ".join(str(text).split())
        if not body:
            raise ValueError("empty note")
        body, found = _scrub_all(body)
        line = "- %s [%s] %s" % (_stamp(), author, body[:500])
        lines = self._ensure_section(self._lines(), section)
        start, end = self._bounds(lines, section)
        insert = end
        while insert > start and not lines[insert - 1].strip():
            insert -= 1
        lines.insert(insert, line)
        start, end = self._bounds(lines, section)
        notes = [i for i in range(start, end) if lines[i].startswith("- ")]
        for i in reversed(notes[:max(0, len(notes) - MAX_NOTES)]):
            del lines[i]  # V3.1.1: keep the newest MAX_NOTES notes per section
        self._write(lines)
        return line, found

    def record_check(self, name: str, summary: str) -> None:
        self.set_values("RECENT_CHECKS", {"last_" + re.sub(r"\W+", "_", name).strip("_"): "%s | %s" % (_stamp(), summary)})

    def render(self, scrub_output: bool = True) -> str:
        text = self.read_text()
        if not text.strip():
            return "(no state file yet at %s)" % self.path
        return _scrub_all(text)[0] if scrub_output else text
