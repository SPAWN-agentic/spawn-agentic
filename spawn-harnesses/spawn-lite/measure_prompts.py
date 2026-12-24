#!/usr/bin/env python3
"""Measure SPAWN|(lite) prompt size. Bytes/chars/words are exact."""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
path = os.path.join(HERE, "prompt.txt")
raw = open(path, "rb").read()
txt = raw.decode("utf-8")
print(json.dumps({
    "package": "SPAWN|(lite)",
    "path": "prompt.txt",
    "bytes": len(raw),
    "chars": len(txt),
    "words": len(txt.split()),
    "lines": len(txt.splitlines()),
}, indent=1))
