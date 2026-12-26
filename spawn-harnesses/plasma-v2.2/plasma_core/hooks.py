"""plasma_core.hooks: deterministic pre-step / post-step / pre-tool / pre-output hook runner (strict JSON I/O).

Exit codes: 0 = pass, 1 = gate fail, 2 = error.
Also keeps the v2.1.2 hook capabilities: router (first-match rule table) and schema + citation check.

Stages (JSON object in, JSON object out):
  pre_step    {"request": str, "rules"?: [...], "paths"?: [...], "roots"?: [...]}
              -> scrub request, route it, check request paths against PathGuard
  post_step   {"error"?: str, "tokens"?: int, "guard_state"?: {...}}  (StopGuard state round-trips in guard_state)
              -> repeat-error circuit breaker + budgets; fail (1) when it trips
  pre_output  {"text": str, "evidence"?: {...}, "config"?: {...}, "schema"?: {...}, "root"?: str}
              -> schema/citation check, Complexity Gate, then secret scrub of the emitted text
  pre_tool    the proposed tool call, or {"call": {...}, "policy"?: {...}}
              -> plasma_core.tool_gate.evaluate_tool_call; ok/passed = decision.allowed. The runtime must call
              this BEFORE executing any tool and must supply "policy" itself (never from the model/caller).
"""
import json
import os
import re
import sys

from .complexity_gate import run_complexity_gate
from .guards import PathGuard, Stop, StopGuard, scrub

TYPES = {"str": str, "int": int, "float": (int, float), "bool": bool, "list": list, "dict": dict}
CITE = re.compile(r"\[([^\[\]\s]+?):(\d+)\]")


def route(request, rules, default="default"):
    """rules: [{"match": regex, "to": handler, "tags": [words that must all appear]}]; first match wins."""
    low = request.lower()
    for r in rules:
        if re.search(r["match"], request, re.I) and all(t.lower() in low for t in r.get("tags", [])):
            return r["to"]
    return default


def check_output(out, schema=None, root=".", need_citations=False):
    """Schema (required keys + types) and citation check (cited local files exist, lines valid, quotes real).
    Returns list of problems (empty = pass)."""
    probs = []
    if isinstance(out, str):
        try:
            out = json.loads(out)
        except ValueError as e:
            return ["not JSON: %s" % e]
    if not isinstance(out, dict):
        return ["output is not a JSON object"]
    for k, t in (schema or {}).get("required", {}).items():
        if k not in out:
            probs.append("missing key %s" % k)
        elif not isinstance(out[k], TYPES[t]) or (t in ("int", "float") and isinstance(out[k], bool)):
            probs.append("key %s should be %s" % (k, t))
    cites = [dict(s) for s in out.get("sources", []) if isinstance(s, dict)]
    for v in out.values():
        if isinstance(v, str):
            cites += [{"file": f, "line": int(n)} for f, n in CITE.findall(v)]
    if need_citations and not cites:
        probs.append("no citations")
    for c in cites:
        p = os.path.join(root, c.get("file", ""))
        if not os.path.isfile(p):
            probs.append("cited file missing: %s" % c.get("file"))
            continue
        with open(p, errors="replace") as f:
            lines = f.read().split("\n")
        if c.get("line") and not 1 <= int(c["line"]) <= len(lines):
            probs.append("cited line out of range: %s:%s" % (c["file"], c["line"]))
        if c.get("quote") and c["quote"] not in "\n".join(lines):
            probs.append("quote not found in %s" % c["file"])
    return probs


def pre_step(msg):
    req = msg.get("request", "")
    if not isinstance(req, str):
        raise ValueError("request must be a string")
    clean, found = scrub(req, msg.get("allow_emails", ()))
    problems = []
    if msg.get("paths"):
        _, bad = PathGuard(msg.get("roots", [])).filter(msg["paths"])
        problems += [b["reason"] for b in bad]
    return {"stage": "pre_step", "passed": not problems, "request": clean, "scrub_findings": found,
            "route": route(clean, msg.get("rules") or []) if msg.get("rules") is not None else None,
            "problems": problems}


def post_step(msg):
    st = msg.get("guard_state") or {}
    g = StopGuard(max_steps=msg.get("max_steps"), max_tokens=msg.get("max_tokens"),
                  max_seconds=msg.get("max_seconds"), repeat_limit=msg.get("repeat_limit", 2))
    g.steps, g.tokens, g.seen = st.get("steps", 0), st.get("tokens", 0), dict(st.get("seen", {}))
    stopped, reason = False, None
    try:
        g.step(tokens=int(msg.get("tokens", 0)), error=msg.get("error"))
    except Stop as e:
        stopped, reason = True, str(e)
    return {"stage": "post_step", "passed": not stopped, "stop": stopped, "reason": reason,
            "guard_state": {"steps": g.steps, "tokens": g.tokens, "seen": g.seen}}


def pre_output(msg):
    text = msg.get("text", "")
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    problems = []
    if msg.get("schema") is not None:
        problems += check_output(text, msg["schema"], msg.get("root", "."), msg.get("need_citations", False))
    ev = msg.get("evidence")
    if isinstance(ev, dict) and msg.get("root") and "root" not in ev:
        ev = dict(ev, root=msg["root"])
    rep = run_complexity_gate(text, ev, msg.get("config"))
    clean, found = scrub(text, msg.get("allow_emails", ()))
    return {"stage": "pre_output", "passed": rep.passed and not problems, "schema_problems": problems,
            "gate": rep.to_dict(), "text": clean, "scrub_findings": found}


def pre_tool(msg):
    """Pre-call tool boundary: evaluate the proposed tool call with tool_gate before the runtime executes it."""
    from .tool_gate import evaluate_tool_call
    # A flat pre-tool message (no "call" wrapper) is the call itself. A "policy" key on it is an
    # untrusted inline policy override, so reject it (exit 2) instead of applying it.
    # The wrapped form {"call": {...}, "policy": {...}} stays the runtime-supplied policy channel.
    if "call" not in msg and "policy" in msg:
        raise ValueError("flat pre-tool message must not contain a 'policy' key; "
                         "policy is supplied by the runtime only in a wrapped call object")
    if "call" in msg:
        call, policy = msg["call"], msg.get("policy", {})
        if not isinstance(call, dict):
            raise ValueError("call must be a JSON object")
    else:
        call = {k: v for k, v in msg.items() if k != "policy"}
        policy = msg.get("policy", {})
    if policy is None:
        policy = {}
    if not isinstance(policy, dict):
        raise ValueError("policy must be a JSON object")
    dec = evaluate_tool_call(call, policy)
    return {"stage": "pre_tool", "passed": dec.allowed, "ok": dec.allowed, "decision": dec.to_dict(),
            "allowed": dec.allowed, "blocked_by": list(dec.blocked_by), "reasons": list(dec.reasons),
            "requires_approval": dec.requires_approval, "category": dec.category}


STAGES = {"pre_step": pre_step, "pre-step": pre_step, "post_step": post_step, "post-step": post_step,
          "pre_output": pre_output, "pre-output": pre_output,
          "pre_tool": pre_tool, "pre-tool": pre_tool}


def run_hook(stage, msg):
    """Return (result_dict, exit_code)."""
    if stage not in STAGES:
        return {"error": "unknown stage %r" % stage, "stages": sorted(set(STAGES))}, 2
    if not isinstance(msg, dict):
        return {"error": "input must be a JSON object"}, 2
    try:
        res = STAGES[stage](msg)
    except Exception as e:  # malformed input -> error, never a silent pass
        return {"stage": stage, "error": "%s: %s" % (type(e).__name__, e)}, 2
    return res, (0 if res["passed"] else 1)


def hook_cli(stage, stream_in=None, stream_out=None):
    stream_in, stream_out = stream_in or sys.stdin, stream_out or sys.stdout
    try:
        msg = json.load(stream_in)
    except ValueError as e:
        json.dump({"error": "invalid JSON: %s" % e}, stream_out)
        stream_out.write("\n")
        return 2
    res, code = run_hook(stage, msg)
    json.dump(res, stream_out, indent=1, sort_keys=True)
    stream_out.write("\n")
    return code
