"""Strict realpath/symlink path containment and out-of-workspace approval boundary."""

from __future__ import annotations

import os
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Optional

DEFAULT_APPROVAL_TTL_S = 120


class ContainmentError(PermissionError):
    """Raised when a path escapes containment or lacks explicit approval."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message


def _default_expiry_utc() -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=DEFAULT_APPROVAL_TTL_S)).isoformat()


@dataclass
class ApprovalGrant:
    """Single-use explicit approval bound to exact resolved realpath, reason, and short TTL."""

    target_realpath: str
    approved: bool
    reason: str = "file_write"
    expires_at_utc: str = field(default_factory=_default_expiry_utc)
    _consumed: bool = False

    def is_expired(self, *, now_utc: Optional[datetime] = None) -> bool:
        try:
            exp = datetime.fromisoformat(self.expires_at_utc)
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
        except Exception:
            return True
        now = now_utc or datetime.now(timezone.utc)
        return now > exp

    def consume_for(
        self,
        resolved_target: str,
        *,
        expected_reason: Optional[str] = None,
        now_utc: Optional[datetime] = None,
    ) -> bool:
        if not self.approved or self._consumed:
            return False
        if not self.target_realpath or "*" in self.target_realpath:
            return False
        if self.is_expired(now_utc=now_utc):
            return False
        if expected_reason is not None and self.reason != expected_reason:
            return False
        if os.path.realpath(self.target_realpath) != resolved_target:
            return False
        self._consumed = True
        return True


ApprovalCallback = Callable[[str, str], Optional[ApprovalGrant]]


def _reject_null_bytes(raw: str | os.PathLike[str]) -> str:
    text = os.fspath(raw)
    if "\x00" in text:
        raise ContainmentError("NULL_BYTE_PATH", "Null byte rejected in filesystem path.")
    return text


def has_symlink_in_ancestors(path: Path | str, *, stop_at: Optional[Path | str] = None) -> bool:
    """Return True if path itself or ANY ancestor up to stop_at (or filesystem root) is a symlink."""
    probe = Path(os.fspath(path))
    stop_path = Path(os.fspath(stop_at)) if stop_at is not None else None
    while True:
        if probe.is_symlink():
            return True
        if stop_path is not None and probe == stop_path:
            break
        parent = probe.parent
        if parent == probe:
            break
        probe = parent
    return False


def resolve_realpath_safe(path: Path | str, base_dir: Optional[Path | str] = None) -> Path:
    """Resolve symlinks even when trailing leaf components do not yet exist."""
    raw = _reject_null_bytes(path)
    p = Path(raw)
    if not p.is_absolute():
        anchor = Path(base_dir).resolve() if base_dir is not None else Path.cwd().resolve()
        p = anchor / p

    missing_parts: list[str] = []
    cur = p
    while not cur.exists() and not cur.is_symlink():
        parent = cur.parent
        if parent == cur:
            break
        missing_parts.append(cur.name)
        cur = parent

    real_base = Path(os.path.realpath(str(cur)))
    for part in reversed(missing_parts):
        if part in ("", "."):
            continue
        if part == "..":
            real_base = real_base.parent
        else:
            real_base = real_base / part

    return Path(os.path.realpath(str(real_base)))


def is_within_root(target: Path | str, root: Path | str, *, allow_symlinks: bool = False) -> bool:
    """Return True iff target resolves strictly inside root (or equals root)."""
    try:
        raw_target = _reject_null_bytes(target)
        raw_root = _reject_null_bytes(root)
    except ContainmentError:
        return False

    root_real = Path(os.path.realpath(raw_root))
    target_path = Path(raw_target)
    if not target_path.is_absolute():
        target_path = root_real / target_path

    if not allow_symlinks:
        if has_symlink_in_ancestors(target_path, stop_at=root_real):
            return False

    resolved = resolve_realpath_safe(target_path, base_dir=root_real)
    try:
        resolved.relative_to(root_real)
        return True
    except ValueError:
        return False


def unique_temp_path(dest: Path) -> Path:
    """Generate a thread- and process-unique atomic temp path beside dest."""
    tid = threading.get_ident()
    return dest.parent / f".{dest.name}.tmp.{os.getpid()}.{tid}.{uuid.uuid4().hex[:8]}"


class WorkspaceGuard:
    """Enforces workspace containment and explicit approval for external writes."""

    def __init__(
        self,
        workspace_dir: Path | str,
        approval_callback: Optional[ApprovalCallback] = None,
    ) -> None:
        self.workspace_real = Path(os.path.realpath(str(workspace_dir)))
        self.workspace_real.mkdir(parents=True, exist_ok=True)
        self._approval_callback = approval_callback

    def check_write_path(
        self,
        target: Path | str,
        *,
        reason: str = "file_write",
        grant: Optional[ApprovalGrant] = None,
    ) -> Path:
        """Validate a write target.

        - Any symlink in target or ANY ancestor directory hard-fails SYMLINK_ESCAPE
          before approval_callback is ever invoked.
        - Inside workspace_dir: allowed.
        - Outside workspace_dir: fail-closed unless an explicit single-use
          ApprovalGrant bound to exact resolved realpath, exact reason, and non-expired TTL
          is supplied or returned by approval_callback.
        """
        raw = _reject_null_bytes(target)
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = self.workspace_real / candidate

        # M1: Walk EVERY ancestor directory up to filesystem root BEFORE approval_callback
        if has_symlink_in_ancestors(candidate):
            raise ContainmentError(
                "SYMLINK_ESCAPE",
                f"Symlink detected in target or ancestor directory: {candidate}",
            )

        resolved = resolve_realpath_safe(candidate, base_dir=self.workspace_real)

        try:
            resolved.relative_to(self.workspace_real)
            return resolved
        except ValueError:
            pass

        # Target is outside workspace: require explicit single-use approval bound to exact realpath + reason + TTL
        resolved_str = str(resolved)
        active_grant = grant
        if active_grant is None and self._approval_callback is not None:
            active_grant = self._approval_callback(resolved_str, reason)

        if active_grant is not None and active_grant.consume_for(resolved_str, expected_reason=reason):
            return resolved

        raise ContainmentError(
            "APPROVAL_REQUIRED",
            f"Write outside workspace denied (fail-closed): {resolved_str}",
        )

    def safe_write_text(
        self,
        target: Path | str,
        content: str,
        *,
        reason: str = "file_write",
        grant: Optional[ApprovalGrant] = None,
    ) -> Path:
        """Atomically write UTF-8 text after containment/approval checks."""
        dest = self.check_write_path(target, reason=reason, grant=grant)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = unique_temp_path(dest)
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, dest)
        return dest
