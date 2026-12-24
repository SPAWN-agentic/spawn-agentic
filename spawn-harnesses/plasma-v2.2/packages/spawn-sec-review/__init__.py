"""SPAWN|plasma v2.2 Stage 3: defensive, authorized-only static security review (stdlib only)."""
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

__version__ = "1.0.0"
