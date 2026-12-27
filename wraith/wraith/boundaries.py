"""Fail-closed path, symlink, origin, and policy boundary checks (stdlib only).

All file tools and action dispatch paths validate inputs here before reading
or acting on the filesystem. No dynamic shell execution is performed.
"""

from __future__ import annotations

import os
from collections.abc import Iterable, Mapping
from pathlib import Path

from wraith.errors import WraithError

DEFAULT_TRUSTED_ORIGINS = frozenset({"owner_console", "owner_cli", "owner_dashboard", "local_router"})
VALID_DEFENSE_STATES = frozenset({"disarmed", "dryrun", "armed"})


class PathBoundaryError(WraithError):
    """Raised when a path escapes allowed roots or contains forbidden syntax."""


class DispatchPolicyError(WraithError):
    """Raised when an origin, policy, or confirmation check fails closed."""


def _has_traversal_segment(raw: str) -> bool:
    normalized = raw.replace("\\", "/")
    return ".." in normalized.split("/")


def validate_path_in_roots(
    candidate: str | os.PathLike[str],
    allowed_roots: Iterable[str | os.PathLike[str]],
    *,
    allow_missing: bool = True,
) -> Path:
    """Resolve candidate with realpath and enforce containment inside allowed_roots.

    Blocks null bytes, parent traversal ('..'), empty paths, empty root lists,
    and symlink escapes whose resolved target lies outside allowed_roots.
    """
    raw = os.fspath(candidate)
    if not isinstance(raw, str) or not raw.strip():
        raise PathBoundaryError("path must be a non-empty string")
    if "\x00" in raw:
        raise PathBoundaryError("path must not contain null bytes")
    if _has_traversal_segment(raw):
        raise PathBoundaryError("path traversal segment '..' is not allowed")
    roots_list = [os.fspath(r) for r in allowed_roots if os.fspath(r).strip()]
    if not roots_list:
        raise PathBoundaryError("allowed_roots must not be empty")

    real_roots: list[str] = []
    for root in roots_list:
        if "\x00" in root:
            raise PathBoundaryError("allowed root must not contain null bytes")
        real_roots.append(os.path.realpath(os.path.expanduser(root)))

    expanded = os.path.expanduser(raw)
    if not os.path.isabs(expanded):
        expanded = os.path.join(real_roots[0], expanded)
    resolved = os.path.realpath(expanded)

    if not any(
        resolved == root or resolved.startswith(root.rstrip(os.sep) + os.sep)
        for root in real_roots
    ):
        raise PathBoundaryError("path escapes allowed_roots")

    if not allow_missing and not os.path.exists(resolved):
        raise PathBoundaryError("path does not exist")
    return Path(resolved)


def check_dispatch_policy(
    *,
    origin: str | None,
    policy: Mapping[str, object] | None = None,
    mutating: bool = False,
    defense_state: str = "disarmed",
    confirmed: bool = False,
    trusted_origins: Iterable[str] | None = None,
    origin_verified: bool | None = None,
) -> None:
    """Fail-closed origin, policy, defense-state, and confirmation gate.

    Defaults to ``require_verified_origin=True``. Missing or empty origins are
    always rejected as untrusted. Caller-supplied ``policy`` dicts must not
    embed inline overrides via ``policy``.
    """
    cfg = dict(policy or {})
    if "policy" in cfg:
        raise DispatchPolicyError("nested policy override in dispatch payload is rejected")
    require_verified = bool(cfg.get("require_verified_origin", True))
    allowed = frozenset(trusted_origins) if trusted_origins is not None else DEFAULT_TRUSTED_ORIGINS

    clean_origin = (origin or "").strip()
    if not clean_origin:
        raise DispatchPolicyError("missing origin: untrusted request rejected")
    if clean_origin not in allowed:
        raise DispatchPolicyError(f"untrusted origin {clean_origin!r}")
    if require_verified and origin_verified is False:
        raise DispatchPolicyError("origin verification failed")
    if require_verified and origin_verified is None and not cfg.get("trusted_context"):
        raise DispatchPolicyError("unverified origin rejected (require_verified_origin=true)")

    if mutating:
        state = (defense_state or "").strip().lower()
        if state not in VALID_DEFENSE_STATES:
            raise DispatchPolicyError(f"invalid defense state {defense_state!r}")
        if state == "disarmed":
            raise DispatchPolicyError("mutating action blocked: defense state is DISARMED")
        if not confirmed:
            raise DispatchPolicyError("mutating action blocked: owner confirmation required")
