"""SPAWN|plasma v2.2 backend core (stdlib only)."""
__version__ = "2.2.0"

from .complexity_gate import GateReport, run_complexity_gate  # noqa: F401
from .evidence import EvidenceLedger  # noqa: F401
from .guards import PathGuard, Stop, StopGuard, scrub, signature  # noqa: F401
