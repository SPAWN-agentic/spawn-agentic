"""Coding terminal: allowlisted read-only runs, single-use approval for everything else, journal, rollback."""

from __future__ import annotations

import hashlib
import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .containment import is_within_root
from .gates import scrub_secrets
from .paths import AtlasLayout
from .workspace_editor import BACKUP_DIR, WorkspaceEditor, WorkspaceEditorError

KINDS = ("python", "powershell", "shell")
DEFAULT_TIMEOUT_S = 30.0
MAX_OUTPUT_CHARS = 200_000
SNAPSHOT_MAX_FILES = 2000
SNAPSHOT_MAX_BYTES = 40_000_000

_META_CHARS = set(";&|<>" + chr(96) + "\n\r")
_READONLY_SIMPLE = {
    "pwd", "ls", "dir", "whoami", "date", "uname", "echo", "cat", "type", "head", "tail",
    "wc", "file", "stat", "grep", "findstr", "where", "ver", "hostname", "tree",
    "get-childitem", "gci", "get-content", "gc", "get-location", "gl", "get-item",
    "select-string", "get-date", "write-output",
}
_GIT_READONLY = {"status", "diff", "log", "show", "branch", "rev-parse"}
_PYTHON_NAMES = {"python", "python3", "py"}
_FIND_WRITE_FLAGS = {"-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprintf", "-fls"}


class TerminalError(ValueError):
    """Raised for invalid terminal requests."""


def command_digest(kind: str, command: str, workspace: Path | str) -> str:
    payload = f"{kind}\n{command}\n{os.path.realpath(str(workspace))}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


@dataclass
class TerminalApprovalGrant:
    """Single-use approval bound to one command hash and one workspace."""

    command_sha256: str
    workspace: str
    approved: bool
    _consumed: bool = field(default=False, repr=False)

    def consume_for(self, kind: str, command: str, workspace: Path | str) -> bool:
        if self._consumed or not self.approved:
            return False
        expected = command_digest(kind, command, workspace)
        if self.command_sha256 != expected:
            return False
        if os.path.realpath(self.workspace) != os.path.realpath(str(workspace)):
            return False
        self._consumed = True
        return True


def issue_approval(kind: str, command: str, workspace: Path | str) -> TerminalApprovalGrant:
    """Create a grant for an explicit user approval click. Not reachable from model tool arguments."""
    real = os.path.realpath(str(workspace))
    return TerminalApprovalGrant(command_digest(kind, command, real), real, True)


def _has_shell_meta(command: str) -> bool:
    if any(ch in command for ch in _META_CHARS):
        return True
    if "$(" in command or "$" + "{" in command:
        return True
    return False


def _split(command: str) -> list[str]:
    try:
        return shlex.split(command, posix=os.name != "nt")
    except ValueError:
        return command.split()


def _arg_escapes(arg: str, workspace: Path) -> bool:
    if not arg or arg.startswith("-"):
        return False
    probe = Path(arg).expanduser()
    if ".." in Path(arg).parts or arg.startswith("~") or probe.is_absolute():
        if not probe.is_absolute():
            probe = workspace / probe
        return not is_within_root(probe, workspace, allow_symlinks=False)
    return False


def classify_command(kind: str, command: str, workspace: Path | str) -> tuple[bool, str]:
    """Return (auto_run_allowed, reason). Auto-run only for strict read-only allowlisted commands."""
    kind = (kind or "shell").strip().lower()
    text = (command or "").strip()
    root = Path(os.path.realpath(str(workspace)))
    if kind not in KINDS:
        return False, "UNKNOWN_KIND"
    if not text:
        return False, "EMPTY_COMMAND"
    if "\x00" in text:
        return False, "NULL_BYTE"
    if _has_shell_meta(text):
        return False, "SHELL_METACHARACTER"
    tokens = _split(text)
    if not tokens:
        return False, "EMPTY_COMMAND"
    head = Path(tokens[0]).name.lower()
    if head.endswith(".exe"):
        head = head[:-4]
    args = tokens[1:]

    if kind == "python":
        if head in _PYTHON_NAMES and args == ["--version"] or (head in _PYTHON_NAMES and args == ["-V"]):
            return True, "READONLY_ALLOWLIST"
        if head not in _PYTHON_NAMES and args == [] and head in ("--version", "-v"):
            return True, "READONLY_ALLOWLIST"
        if tokens == ["--version"] or tokens == ["-V"]:
            return True, "READONLY_ALLOWLIST"
        return False, "PYTHON_EXECUTION_REQUIRES_APPROVAL"

    if head in _PYTHON_NAMES:
        if len(args) == 1 and args[0] in ("--version", "-V"):
            return True, "READONLY_ALLOWLIST"
        return False, "PYTHON_EXECUTION_REQUIRES_APPROVAL"

    if head == "git":
        sub = args[0].lower() if args else ""
        if sub in _GIT_READONLY and not any(_arg_escapes(a, root) for a in args[1:]):
            return True, "READONLY_ALLOWLIST"
        return False, "GIT_NOT_READONLY"

    if head == "find":
        if any(a.lower() in _FIND_WRITE_FLAGS for a in args):
            return False, "FIND_CAN_WRITE"
        if any(_arg_escapes(a, root) for a in args):
            return False, "PATH_OUTSIDE_WORKSPACE"
        return True, "READONLY_ALLOWLIST"

    if head in _READONLY_SIMPLE:
        if any(_arg_escapes(a, root) for a in args):
            return False, "PATH_OUTSIDE_WORKSPACE"
        return True, "READONLY_ALLOWLIST"
    return False, "NOT_ON_READONLY_ALLOWLIST"


class CodingTerminal:
    def __init__(
        self,
        layout: AtlasLayout,
        workspace: Optional[Path | str] = None,
        *,
        timeout_s: float = DEFAULT_TIMEOUT_S,
    ) -> None:
        self.layout = layout
        self.editor = WorkspaceEditor(layout, workspace)
        self.workspace = self.editor.root
        self.timeout_s = max(1.0, float(timeout_s))
        self.journal_path = layout.memory_dir / "terminal_journal.jsonl"
        self.snapshot_root = self.workspace / BACKUP_DIR / "terminal"

    def refresh_workspace(self) -> None:
        self.editor = WorkspaceEditor(self.layout)
        self.workspace = self.editor.root
        self.snapshot_root = self.workspace / BACKUP_DIR / "terminal"

    def _journal(self, record: dict[str, Any]) -> None:
        self.layout.memory_dir.mkdir(parents=True, exist_ok=True)
        line = json.dumps(record, ensure_ascii=False, sort_keys=True)
        with open(self.journal_path, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")

    def _snapshot(self) -> Optional[str]:
        snap_id = f"{datetime.now().strftime('%Y%m%dT%H%M%S')}-{uuid.uuid4().hex[:8]}"
        dest = self.snapshot_root / snap_id
        dest.mkdir(parents=True, exist_ok=True)
        files: list[str] = []
        total = 0
        count = 0
        for p in self.workspace.rglob("*"):
            if p.is_symlink() or not p.is_file():
                continue
            try:
                rel = p.relative_to(self.workspace)
            except ValueError:
                continue
            if rel.parts and rel.parts[0] == BACKUP_DIR:
                continue
            size = p.stat().st_size
            if count >= SNAPSHOT_MAX_FILES or total + size > SNAPSHOT_MAX_BYTES:
                shutil.rmtree(dest, ignore_errors=True)
                return None
            target = dest / "files" / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, target)
            files.append(rel.as_posix())
            total += size
            count += 1
        (dest / "manifest.json").write_text(json.dumps({"files": files}) + "\n", encoding="utf-8")
        pointer = self.snapshot_root / "last.json"
        pointer.write_text(json.dumps({"id": snap_id}) + "\n", encoding="utf-8")
        return snap_id

    def rollback_last(self) -> dict[str, Any]:
        pointer = self.snapshot_root / "last.json"
        if not pointer.is_file():
            raise TerminalError("NOTHING_TO_ROLLBACK")
        snap_id = json.loads(pointer.read_text(encoding="utf-8")).get("id")
        dest = self.snapshot_root / str(snap_id)
        manifest = json.loads((dest / "manifest.json").read_text(encoding="utf-8"))
        saved = set(manifest.get("files") or [])
        current: set[str] = set()
        for p in self.workspace.rglob("*"):
            if p.is_symlink() or not p.is_file():
                continue
            rel = p.relative_to(self.workspace)
            if rel.parts and rel.parts[0] == BACKUP_DIR:
                continue
            current.add(rel.as_posix())
        removed = 0
        for rel in sorted(current - saved):
            target = self.workspace / rel
            if target.is_file() and not target.is_symlink():
                target.unlink()
                removed += 1
        restored = 0
        for rel in sorted(saved):
            src = dest / "files" / rel
            target = self.workspace / rel
            if not is_within_root(target, self.workspace, allow_symlinks=False):
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, target)
            restored += 1
        pointer.unlink(missing_ok=True)
        self._journal({
            "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "event": "rollback",
            "snapshot": snap_id,
            "restored": restored,
            "removed": removed,
        })
        return {"snapshot": snap_id, "restored": restored, "removed": removed}

    def _argv(self, kind: str, command: str) -> list[str]:
        tokens = _split(command)
        if kind == "python":
            if tokens and Path(tokens[0]).name.lower().removesuffix(".exe") in _PYTHON_NAMES:
                rest = tokens[1:]
            else:
                rest = tokens
            if rest and not rest[0].startswith("-"):
                script = self.editor.resolve(rest[0])
                rest = [str(script), *rest[1:]]
            return [sys.executable, *rest]
        if kind == "powershell":
            exe = shutil.which("powershell") or shutil.which("pwsh")
            if not exe:
                raise TerminalError("POWERSHELL_NOT_AVAILABLE")
            return [exe, "-NoProfile", "-NonInteractive", "-Command", command]
        if os.name == "nt":
            return ["cmd", "/c", command]
        return ["/bin/sh", "-c", command]

    def _guarded_python(self, argv: list[str]) -> tuple[list[str], list[str]]:
        """Check a Python command and wrap it in the workspace runtime guard."""
        import json
        from .run_guard import check_run

        rest = argv[1:]
        if not rest:
            return argv, ["Interactive Python is not available through checked runs"]
        if rest in (["--version"], ["-V"]):
            return argv, []
        policy: dict[str, Any] = {"workspace": str(self.workspace)}
        if rest[0] == "-c":
            if len(rest) < 2:
                return argv, ["Missing Python code after -c"]
            source = rest[1]
            target = "-c"
            args = rest[2:]
            policy["inline"] = source
        elif rest[0].startswith("-"):
            return argv, [f"Python option is not allowed in checked runs: {rest[0]}"]
        else:
            target = rest[0]
            args = rest[1:]
            data = Path(target).read_bytes()
            source = data.decode("utf-8-sig")
            policy["sha256"] = hashlib.sha256(data).hexdigest()
        findings, _ = check_run(source, args)
        if findings:
            return argv, findings
        guard = str(Path(__file__).with_name("run_guard.py"))
        return [argv[0], "-I", "-B", guard, json.dumps(policy), target, *args], []

    def _execute(self, argv: list[str]) -> dict[str, Any]:
        kwargs: dict[str, Any] = {
            "cwd": str(self.workspace),
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
        }
        if os.name == "nt":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        else:
            kwargs["start_new_session"] = True
        started = time.monotonic()
        proc = subprocess.Popen(argv, **kwargs)
        timed_out = False
        try:
            stdout, stderr = proc.communicate(timeout=self.timeout_s)
        except subprocess.TimeoutExpired:
            timed_out = True
            if os.name != "nt":
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            else:
                proc.kill()
            stdout, stderr = proc.communicate()
        return {
            "returncode": proc.returncode,
            "stdout": (stdout or "")[:MAX_OUTPUT_CHARS],
            "stderr": (stderr or "")[:MAX_OUTPUT_CHARS],
            "timed_out": timed_out,
            "seconds": round(time.monotonic() - started, 3),
        }

    def run(
        self,
        command: str,
        *,
        kind: str = "shell",
        grant: Optional[TerminalApprovalGrant] = None,
    ) -> dict[str, Any]:
        self.refresh_workspace()
        kind = (kind or "shell").strip().lower()
        command = (command or "").strip()
        auto, reason = classify_command(kind, command, self.workspace)
        digest = command_digest(kind, command, self.workspace)
        record: dict[str, Any] = {
            "at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "kind": kind,
            "command": scrub_secrets(command)[:500],
            "sha256": digest,
            "workspace": str(self.workspace),
            "classification": reason,
        }
        if not auto:
            if grant is None or not grant.consume_for(kind, command, self.workspace):
                record["status"] = "approval_required"
                self._journal(record)
                return {
                    "ok": False,
                    "approval_required": True,
                    "reason": reason,
                    "command": command,
                    "kind": kind,
                    "sha256": digest,
                    "error": "APPROVAL_REQUIRED",
                }
            record["approved"] = True
            snapshot = self._snapshot()
            record["snapshot"] = snapshot
        else:
            record["approved"] = False

        try:
            argv = self._argv(kind, command)
            if kind == "python":
                argv, findings = self._guarded_python(argv)
                if findings:
                    message = "RUN_BLOCKED: " + "; ".join(findings)
                    record["status"] = "blocked"
                    record["error"] = scrub_secrets(message)[:1000]
                    self._journal(record)
                    return {
                        "ok": False, "approval_required": False, "blocked": True,
                        "kind": kind, "command": command, "error": message,
                        "stdout": "", "stderr": message, "returncode": -1,
                        "timed_out": False,
                    }
            result = self._execute(argv)
        except (TerminalError, WorkspaceEditorError, OSError) as exc:
            record["status"] = "error"
            record["error"] = str(exc)[:300]
            self._journal(record)
            return {"ok": False, "approval_required": False, "error": str(exc), "kind": kind, "command": command}

        stderr = result["stderr"]
        traceback_text = stderr if "Traceback (most recent call last)" in stderr else ""
        ok = result["returncode"] == 0 and not result["timed_out"]
        record["status"] = "ok" if ok else "failed"
        record["returncode"] = result["returncode"]
        record["timed_out"] = result["timed_out"]
        self._journal(record)
        return {
            "ok": ok,
            "approval_required": False,
            "kind": kind,
            "command": command,
            "auto_ran": auto,
            "returncode": result["returncode"],
            "stdout": result["stdout"],
            "stderr": stderr,
            "traceback": traceback_text,
            "timed_out": result["timed_out"],
            "snapshot": record.get("snapshot"),
        }
