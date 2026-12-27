"""Phases 3 and 4. DISABLED in this build.

Phase 3 (self-upgrade) and phase 4 (actions that change this laptop) are not
implemented. These interfaces exist so later work has a fixed place to land;
every method raises NotImplementedError. Nothing in WRAITH calls them, and they
are not, and must not be, reachable from the AI tool allowlist.
"""

from __future__ import annotations

PHASE3_DISABLED = "Phase 3 (AI self-upgrade) is disabled in WRAITH 3.0."
PHASE4_DISABLED = "Phase 4 (AI actions on this laptop) is disabled in WRAITH 3.0."


class SelfUpgrade:
    """Phase 3 placeholder: propose, review and apply changes to WRAITH itself."""

    enabled = False

    def propose(self, *_args, **_kwargs):
        raise NotImplementedError(PHASE3_DISABLED)

    def apply(self, *_args, **_kwargs):
        raise NotImplementedError(PHASE3_DISABLED)


class HostActions:
    """Phase 4 placeholder: owner-approved actions that change this laptop."""

    enabled = False

    def propose(self, *_args, **_kwargs):
        raise NotImplementedError(PHASE4_DISABLED)

    def execute(self, *_args, **_kwargs):
        raise NotImplementedError(PHASE4_DISABLED)
