"""SPAWN|plasma v2.2 CLI.  Usage: python3 -m plasma_core <cmd> ...   (or bin/plasma-gate <cmd> ...)

  gate     [--text FILE|-] [--evidence FILE] [--config FILE] [--json FILE]
           JSON input: {"text": ..., "evidence": {...}, "config": {...}}. Prints JSON report.
  hook     <pre-step|post-step|pre-tool|pre-output>   reads one JSON object on stdin, writes JSON
           pre-tool: proposed tool call (or {"call": {...}}); policy comes only from runtime config; exit 0 allowed, 1 blocked, 2 error
  scrub    < text                            prints scrubbed text; exit 1 if anything was redacted
  evidence --root DIR [--scan] [--out FILE] [-- CMD ...]   run CMD(s), record real results
  mode     <spike|ship> [--evidence FILE] [--publish] [--tests-passed] [--leak-clean]
           [--size-bytes N] [--size-cap N] [--tokens N] [--token-cap N] [--signoff]
           (also: plasma-gate --mode spike|ship ...). spike never publishes; ship passes only with
           tests passed, leak scan clean, size/token budgets within caps, and human sign-off.
  tool     [--json FILE|-] [--policy FILE] [--kill-switch FILE]
           pre-call tool-call boundary gate. JSON request: the call object (or {"call": {...}}); policy is loaded only from --policy.
           Prints the ToolDecision JSON. Exit 0 allowed, 1 blocked, 2 error.
  version
Exit codes: 0 = pass, 1 = gate fail, 2 = error.
"""
import argparse
import json
import sys

from . import __version__
from .complexity_gate import run_complexity_gate
from .evidence import EvidenceLedger
from .guards import scrub
from .hooks import hook_cli


def _load_json(path):
    if not path:
        return None
    with open(path) as f:
        return json.load(f)


def gate_main(argv):
    ap = argparse.ArgumentParser(prog="plasma-gate gate")
    ap.add_argument("--text", default=None, help="candidate text file, or - for stdin")
    ap.add_argument("--evidence", default=None)
    ap.add_argument("--config", default=None)
    ap.add_argument("--json", default=None, help="JSON request file ({text, evidence, config}), or - for stdin")
    a = ap.parse_args(argv)
    try:
        evidence, config = _load_json(a.evidence), _load_json(a.config)
        if a.json:
            req = json.load(sys.stdin) if a.json == "-" else _load_json(a.json)
            if not isinstance(req, dict) or "text" not in req:
                raise ValueError("JSON request needs a 'text' field")
            text = req["text"]
            evidence = req.get("evidence", evidence)
            config = req.get("config", config)
        elif a.text and a.text != "-":
            with open(a.text, errors="replace") as f:
                text = f.read()
        else:
            raw = sys.stdin.read()
            if a.text is None and raw.lstrip().startswith("{"):
                req = json.loads(raw)
                text, evidence, config = req["text"], req.get("evidence", evidence), req.get("config", config)
            else:
                text = raw
        rep = run_complexity_gate(text, evidence, config)
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(json.dumps({"error": "%s: %s" % (type(e).__name__, e)}))
        return 2
    print(rep.to_json())
    return 0 if rep.passed else 1


def evidence_main(argv):
    ap = argparse.ArgumentParser(prog="plasma-gate evidence")
    ap.add_argument("--root", default=".")
    ap.add_argument("--scan", action="store_true")
    ap.add_argument("--out", default=None)
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    a = ap.parse_args(argv)
    try:
        led = EvidenceLedger(a.root)
        if a.scan:
            led.scan()
        cmd = a.cmd[1:] if a.cmd[:1] == ["--"] else a.cmd
        if cmd:
            led.run(cmd, shell=False)
    except (OSError, ValueError) as e:
        print(json.dumps({"error": str(e)}))
        return 2
    out = json.dumps(led.to_dict(), indent=1, sort_keys=True)
    if a.out:
        with open(a.out, "w") as f:
            f.write(out + "\n")
    print(out)
    return 0 if all(c["passed"] for c in led.checks) else 1


def tool_main(argv):
    from .tool_gate import KillSwitch, evaluate_tool_call
    ap = argparse.ArgumentParser(prog="plasma-gate tool")
    ap.add_argument("--json", default="-", help="JSON call file, or - for stdin (default)")
    ap.add_argument("--policy", default=None, help="trusted policy JSON file")
    ap.add_argument("--kill-switch", default=None, help="kill-switch state file")
    a = ap.parse_args(argv)
    try:
        req = json.load(sys.stdin) if a.json == "-" else _load_json(a.json)
        policy = _load_json(a.policy) if a.policy else {}
        if not isinstance(req, dict) or not isinstance(policy, dict):
            raise ValueError("request and policy must be JSON objects")
        if "policy" in req:
            raise ValueError("request must not contain a 'policy' key; policy is loaded only from --policy")
        if isinstance(req.get("call"), dict):
            req = req["call"]
            if "policy" in req:
                raise ValueError("call must not contain a 'policy' key; policy is loaded only from --policy")
        ks = KillSwitch(a.kill_switch) if a.kill_switch else None
        dec = evaluate_tool_call(req, policy, ks)
    except (OSError, ValueError, TypeError) as e:
        print(json.dumps({"error": "%s: %s" % (type(e).__name__, e)}))
        return 2
    print(dec.to_json())
    return 0 if dec.allowed else 1


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0 if argv else 2
    cmd, rest = argv[0], argv[1:]
    if cmd == "mode" or cmd == "--mode":
        from .modes import mode_main
        return mode_main(argv if cmd == "--mode" else rest)
    if cmd == "version":
        print("SPAWN|plasma " + __version__)
        return 0
    if cmd in ("gate", "check"):
        return gate_main(rest)
    if cmd == "hook":
        if len(rest) != 1:
            print(json.dumps({"error": "hook needs a stage: pre-step | post-step | pre-tool | pre-output"}))
            return 2
        return hook_cli(rest[0])
    if cmd == "scrub":
        clean, found = scrub(sys.stdin.read())
        sys.stdout.write(clean)
        print(json.dumps(found), file=sys.stderr)
        return 1 if found else 0
    if cmd == "evidence":
        return evidence_main(rest)
    if cmd == "tool":
        return tool_main(rest)
    print(json.dumps({"error": "unknown command %r" % cmd}))
    return 2
