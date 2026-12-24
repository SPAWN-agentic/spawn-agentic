#!/usr/bin/env python3
"""Measure prompt sizes. Bytes/chars/words are exact. Tokens: Qwen tokenizer via the tokenizers library
if the tokenizer file loads; otherwise whitespace tokens."""
import json
import os, os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOK = os.environ.get("PLASMA_TOKENIZER_PATH", "")
tok = None
try:
    from tokenizers import Tokenizer
    tok = Tokenizer.from_file(TOK)
except Exception as e:  # noqa
    tok_err = str(e)
out = {}
for name, rel in (("SPAWN|(chat)", "packages/spawn-chat/prompt.txt"), ("SPAWN|(lite)", "packages/spawn-lite/prompt.txt")):
    raw = open(os.path.join(ROOT, rel), "rb").read()
    txt = raw.decode("utf-8")
    d = {"path": rel, "bytes": len(raw), "chars": len(txt), "words": len(txt.split()),
         "lines": len(txt.splitlines()), "whitespace_tokens": len(txt.split())}
    if tok is not None:
        d["qwen_tokens"] = len(tok.encode(txt).ids)
    out[name] = d
out["tokenizer"] = ("Qwen tokenizer " + TOK) if tok is not None else ("unavailable: " + tok_err)
print(json.dumps(out, indent=1))
