"""cli.py: command line for spawn-sec-review.

  python3 -m ... / bin/spawn-sec-review --target <local_path> (--self-repo | --auth-file scope.json)
                                        [--format json|text] [--no-fail-on-findings]
Exit: 0 clean (no HIGH/CRITICAL, or --no-fail-on-findings), 1 HIGH/CRITICAL findings, 2 scope refusal/usage error.
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import reviewer  # noqa: E402


class Parser(argparse.ArgumentParser):
    def error(self, message):
        json.dump({"tool": reviewer.TOOL, "refused": True, "code": "USAGE", "reason": message, "exit_code": 2},
                  sys.stdout, sort_keys=True)
        sys.stdout.write("\n")
        sys.exit(2)


def main(argv=None):
    ap = Parser(prog="spawn-sec-review", description="Defensive, authorized-only static security review.")
    ap.add_argument("--target", help="explicit local file or directory to review")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--self-repo", action="store_true", help="target is your own repository")
    g.add_argument("--auth-file", help="written-authorization scope JSON")
    ap.add_argument("--format", choices=("json", "text"), default="text")
    ap.add_argument("--no-fail-on-findings", action="store_true", help="exit 0 even with HIGH/CRITICAL findings")
    a = ap.parse_args(argv)
    if a.target is None and not a.self_repo and not a.auth_file and argv is None and len(sys.argv) == 1:
        pass
    res, code = reviewer.review(a.target, a.self_repo, a.auth_file)
    if code == 1 and a.no_fail_on_findings:
        code = 0
        res["exit_code"] = 0
    if a.format == "json":
        json.dump(res, sys.stdout, indent=1, sort_keys=True)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(reviewer.to_text(res))
    return code


if __name__ == "__main__":
    sys.exit(main())
