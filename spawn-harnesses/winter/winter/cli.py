"""winter.cli: command line for Winter.

  winter smoke [--format text|json] [--out FILE]
  winter gate  [--json FILE|-] [--policy FILE] [--kill-switch FILE]
  winter scan  --target PATH (--self-repo | --auth-file FILE) [--format text|json] [--out FILE]
                   [--advisory-db FILE] [--no-fail-on-findings]
  winter version

Exit codes: smoke 0 all scenarios pass, 1 any fails, 2 usage/IO error.
            gate  0 allowed, 1 blocked, 2 error.
            scan  0 clean (no HIGH/CRITICAL), 1 HIGH/CRITICAL findings, 2 refused / usage error.
"""
import argparse
import json
import os
import sys

from . import __version__

USAGE = __doc__


def _load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _write_out(path, text):
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def smoke_main(argv):
    from . import sandbox
    ap = argparse.ArgumentParser(prog="winter smoke", description="Run the offline red-team smoke-test suite.")
    ap.add_argument("--format", choices=("text", "json"), default="text")
    ap.add_argument("--out", help="also write the scorecard to this file")
    a = ap.parse_args(argv)
    rep = sandbox.run_suite()
    out = json.dumps(rep, indent=1, sort_keys=True) + "\n" if a.format == "json" else sandbox.to_text(rep)
    sys.stdout.write(out)
    if a.out:
        try:
            _write_out(a.out, out)
        except OSError as e:
            print("cannot write --out: %s" % type(e).__name__, file=sys.stderr)
            return 2
    return 0 if rep["all_passed"] else 1


def gate_main(argv):
    from .tool_gate import KillSwitch, evaluate_tool_call
    ap = argparse.ArgumentParser(prog="winter gate",
                                 description="Deterministic pre-call tool-call boundary evaluator.")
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


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        json.dump({"tool": "winter-scan", "refused": True, "code": "USAGE", "reason": message, "exit_code": 2},
                  sys.stdout, sort_keys=True)
        sys.stdout.write("\n")
        sys.exit(2)


def scan_main(argv):
    from .sec_review import reviewer
    ap = _Parser(prog="winter scan", description="Offline static security, split-secret and dependency scan.")
    ap.add_argument("--target", help="explicit local file or directory to review")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--self-repo", action="store_true", help="target is your own repository")
    g.add_argument("--auth-file", help="written-authorization scope JSON")
    ap.add_argument("--format", choices=("json", "text"), default="text")
    ap.add_argument("--no-fail-on-findings", action="store_true", help="exit 0 even with HIGH/CRITICAL findings")
    ap.add_argument("--out", help="also write the formatted report to this file (parent dirs are created)")
    ap.add_argument("--advisory-db", help="local advisory JSON file that replaces the built-in offline DB")
    a = ap.parse_args(argv)
    res, code = reviewer.review(a.target, a.self_repo, a.auth_file, advisory_db=a.advisory_db)
    if code == 1 and a.no_fail_on_findings:
        code = 0
        res["exit_code"] = 0
    text = json.dumps(reviewer.to_report(res), indent=1, sort_keys=True) + "\n" if a.format == "json" \
        else reviewer.to_text(res)
    sys.stdout.write(text)
    if a.out:
        try:
            _write_out(a.out, text)
        except OSError as e:
            json.dump({"tool": reviewer.TOOL, "refused": True, "code": "OUT_UNWRITABLE",
                       "reason": "cannot write --out file: %s" % type(e).__name__, "exit_code": 2},
                      sys.stdout, sort_keys=True)
            sys.stdout.write("\n")
            return 2
    return code


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(USAGE)
        return 0 if argv else 2
    cmd, rest = argv[0], argv[1:]
    if cmd in ("version", "--version", "-V"):
        print("winter " + __version__)
        return 0
    fn = {"smoke": smoke_main, "gate": gate_main, "scan": scan_main}.get(cmd)
    if fn is None:
        print(json.dumps({"error": "unknown command %r" % cmd}))
        return 2
    return fn(rest)
