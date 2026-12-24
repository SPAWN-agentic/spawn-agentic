"""Two-tier build modes: spike vs ship (stdlib only).

spike  local/sandboxed fast checks only. allow_publish is always False: push, PR, and external release
       are hard-blocked, and asking to publish fails the gate.
ship   full deterministic budget gate. allow_publish is True only when every requirement holds:
       tests pass, leak scan clean, size (bytes) within cap, tokens within cap, and an explicit human
       sign-off. Missing evidence counts as not met (fail closed).

Evidence dict (all optional, missing = not met):
  {"tests_passed": bool, "leak_clean": bool, "size_bytes": int, "size_cap": int,
   "tokens": int, "token_cap": int, "signoff": bool}
"""

MODES = ("spike", "ship")
SHIP_REQUIREMENTS = ("tests_passed", "leak_scan_clean", "size_within_cap", "tokens_within_cap", "human_signoff")


def _within(value, cap):
    ok_types = all(isinstance(x, int) and not isinstance(x, bool) and x >= 0 for x in (value, cap))
    return ok_types and value <= cap


def evaluate_mode(mode, evidence=None, publish=False):
    """Return a report dict: mode, allow_publish, publish_requested, publish_allowed, requirements, blocked, passed."""
    if mode not in MODES:
        raise ValueError("unknown mode %r (use spike or ship)" % (mode,))
    ev = dict(evidence or {})
    if mode == "spike":
        reqs = {"local_only": True}
        blocked = ["spike mode never publishes (push/PR/external release blocked)"] if publish else []
    else:
        reqs = {
            "tests_passed": ev.get("tests_passed") is True,
            "leak_scan_clean": ev.get("leak_clean") is True,
            "size_within_cap": _within(ev.get("size_bytes"), ev.get("size_cap")),
            "tokens_within_cap": _within(ev.get("tokens"), ev.get("token_cap")),
            "human_signoff": ev.get("signoff") is True,
        }
        blocked = [k for k in SHIP_REQUIREMENTS if not reqs[k]]
    allow = mode == "ship" and not blocked
    return {"mode": mode, "allow_publish": allow, "publish_requested": bool(publish),
            "publish_allowed": bool(publish and allow), "requirements": reqs, "blocked": blocked,
            "passed": not blocked}


def mode_main(argv):
    """CLI: plasma-gate mode <spike|ship> | plasma-gate --mode <spike|ship>
    [--evidence FILE] [--publish] [--tests-passed] [--leak-clean] [--size-bytes N] [--size-cap N]
    [--tokens N] [--token-cap N] [--signoff].  Exit 0 pass, 1 blocked, 2 error."""
    import argparse
    import json
    argv = list(argv)
    if argv[:1] == ["--mode"]:
        argv = argv[1:]
    ap = argparse.ArgumentParser(prog="plasma-gate mode")
    ap.add_argument("mode", nargs="?", choices=MODES)
    ap.add_argument("--mode", dest="mode_flag", choices=MODES)
    ap.add_argument("--evidence", default=None, help="JSON evidence file")
    ap.add_argument("--publish", action="store_true", help="ask whether publishing is allowed")
    for flag in ("tests-passed", "leak-clean", "signoff"):
        ap.add_argument("--" + flag, action="store_true", default=None)
    for flag in ("size-bytes", "size-cap", "tokens", "token-cap"):
        ap.add_argument("--" + flag, type=int, default=None)
    try:
        a = ap.parse_args(argv)
        mode = a.mode or a.mode_flag
        if not mode or (a.mode and a.mode_flag and a.mode != a.mode_flag):
            raise ValueError("give exactly one mode: spike or ship")
        ev = {}
        if a.evidence:
            with open(a.evidence) as f:
                ev = json.load(f)
            if not isinstance(ev, dict):
                raise ValueError("evidence must be a JSON object")
        for k in ("tests_passed", "leak_clean", "signoff", "size_bytes", "size_cap", "tokens", "token_cap"):
            v = getattr(a, k)
            if v is not None:
                ev[k] = v
        rep = evaluate_mode(mode, ev, a.publish)
    except (OSError, ValueError, SystemExit) as e:
        if isinstance(e, SystemExit) and e.code == 0:
            return 0
        print(json.dumps({"error": str(e) if not isinstance(e, SystemExit) else "bad usage"}))
        return 2
    print(json.dumps(rep, indent=1, sort_keys=True))
    return 0 if rep["passed"] else 1
