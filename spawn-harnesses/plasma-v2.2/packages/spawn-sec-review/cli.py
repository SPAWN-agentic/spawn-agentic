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


def _is_prior_report(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            body = f.read(4 * 1024 * 1024)
    except OSError:
        return False
    return body.startswith("# SPAWN security review (%s " % reviewer.TOOL) or body.startswith("REFUSED [") \
        or (body.lstrip().startswith("{") and ('"tool": "%s"' % reviewer.TOOL) in body)


def check_out_path(out, res=None):
    """Return (code, reason) when --out must be refused, else None.

    --out writes only a new file or replaces an earlier report from this tool. It never follows a symlink,
    never replaces another existing file, never writes inside the reviewed target, and never touches a
    sealed or denied path."""
    from scope import DEFAULT_DENY
    full = os.path.abspath(out)
    if os.path.islink(full):
        return "OUT_REFUSED", "--out path is a symlink"
    real = os.path.realpath(full)
    low = real.replace("\\", "/").lower()
    if any(m.lower() in low for m in DEFAULT_DENY):
        return "OUT_REFUSED", "--out path is a denied location"
    if os.path.isdir(real):
        return "OUT_REFUSED", "--out path is a directory"
    scope = (res or {}).get("scope") or {}
    root = os.path.realpath(scope["target"]) if scope.get("target") else None
    if root and (real == root or (os.path.isdir(root) and real.startswith(root.rstrip(os.sep) + os.sep))):
        return "OUT_REFUSED", "--out path is inside the reviewed target; write the report elsewhere"
    if os.path.exists(real) and not _is_prior_report(real):
        return "OUT_REFUSED", "--out path already exists and is no earlier %s report" % reviewer.TOOL
    return None


def main(argv=None):
    ap = Parser(prog="spawn-sec-review", description="Defensive, authorized-only static security review.")
    ap.add_argument("--target", help="explicit local file or directory to review")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--self-repo", action="store_true", help="target is your own repository")
    g.add_argument("--auth-file", help="written-authorization scope JSON")
    ap.add_argument("--format", choices=("json", "text"), default="text")
    ap.add_argument("--no-fail-on-findings", action="store_true", help="exit 0 even with HIGH/CRITICAL findings")
    ap.add_argument("--out", help="also write the report to this new file, or replace an earlier report "
                                  "(parent dirs are created; other existing files are refused)")
    ap.add_argument("--advisory-db", help="local advisory JSON file that replaces the built-in offline DB")
    a = ap.parse_args(argv)
    if a.target is None and not a.self_repo and not a.auth_file and argv is None and len(sys.argv) == 1:
        pass
    res, code = reviewer.review(a.target, a.self_repo, a.auth_file, advisory_db=a.advisory_db)
    if code == 1 and a.no_fail_on_findings:
        code = 0
        res["exit_code"] = 0
    if a.format == "json":
        text = json.dumps(reviewer.to_report(res), indent=1, sort_keys=True) + "\n"
    else:
        text = reviewer.to_text(res)
    sys.stdout.write(text)
    if a.out:
        refusal = check_out_path(a.out, res)
        if refusal:
            json.dump({"tool": reviewer.TOOL, "refused": True, "code": refusal[0], "reason": refusal[1],
                       "exit_code": 2}, sys.stdout, sort_keys=True)
            sys.stdout.write("\n")
            return 2
        try:
            parent = os.path.dirname(os.path.abspath(a.out))
            os.makedirs(parent, exist_ok=True)
            with open(a.out, "w", encoding="utf-8") as f:
                f.write(text)
        except OSError as e:
            json.dump({"tool": reviewer.TOOL, "refused": True, "code": "OUT_UNWRITABLE",
                       "reason": "cannot write --out file: %s" % e.__class__.__name__, "exit_code": 2},
                      sys.stdout, sort_keys=True)
            sys.stdout.write("\n")
            return 2
    return code


if __name__ == "__main__":
    sys.exit(main())
