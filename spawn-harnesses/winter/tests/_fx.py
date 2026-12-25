"""Runtime fixtures for Winter tests.

Synthetic secret-shaped and rule-triggering strings are stored base64-encoded and decoded at runtime,
so the test sources themselves contain no credential-shaped literals or rule-triggering snippets and
the package passes its own scanner. Nothing here is a real credential.
"""
import base64


def fx(s):
    """Decode one base64 fixture."""
    return base64.b64decode(s.encode("ascii")).decode("ascii")
