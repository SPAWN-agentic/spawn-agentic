#!/usr/bin/env python3
"""swe_gate.py: deterministic engineering gate (Python 3 standard library only).

Scans a target file or directory for:
  - unsafe execution / deserialization calls (Python AST based, so comments,
    docstrings and string mentions do not trigger): shell=True, os.system,
    os.popen, eval, exec, pickle.load, pickle.loads
  - hardcoded secrets on raw lines, on NFKC + invisible-stripped +
    confusable-folded shadow lines, and on iteratively percent-decoded text
  - symlinks that resolve outside the target root (SYMLINK_ESCAPE)
  - stray __pycache__ / .pytest_cache directories (STRAY_CACHE)

Usage:
  python3 scripts/swe_gate.py <target> [--run-tests "<cmd>"] [--json]

Exit codes:
  0  pass (no findings, and tests passed if requested)
  1  findings found or tests failed
  2  invalid CLI arguments, missing target, or runtime error
"""
import argparse
import ast
import json
import os
import re
import shlex
import subprocess
import sys
import unicodedata
from urllib.parse import unquote

VERSION = "1.0.0"

# --------------------------------------------------------------------------
# Text normalization
# --------------------------------------------------------------------------

INVISIBLE = (
    "\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b\u180c\u180d\u180e\u180f"
    "\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e"
    "\u2060\u2061\u2062\u2063\u2064\u2066\u2067\u2068\u2069\u206a\u206b"
    "\u206c\u206d\u206e\u206f\ufe00\ufe01\ufe02\ufe03\ufe0e\ufe0f\ufeff"
    "\ufff9\ufffa\ufffb"
)
INVISIBLE_RE = re.compile("[" + INVISIBLE + "]")

# Cyrillic / Greek letters that render like Latin letters (63 entries).
CONFUSABLES = {
    # Cyrillic lowercase
    "\u0430": "a", "\u0432": "b", "\u0435": "e", "\u043a": "k", "\u043c": "m",
    "\u043d": "h", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0442": "t",
    "\u0443": "y", "\u0445": "x", "\u0455": "s", "\u0456": "i", "\u0458": "j",
    "\u04bb": "h", "\u04cf": "l", "\u0501": "d", "\u051b": "q", "\u051d": "w",
    "\u0261": "g", "\u03f3": "j",
    # Cyrillic uppercase
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M",
    "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T",
    "\u0425": "X", "\u0405": "S", "\u0406": "I", "\u0408": "J", "\u04ba": "H",
    "\u04c0": "I",
    # Greek lowercase
    "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k", "\u03bd": "v",
    "\u03bf": "o", "\u03c1": "p", "\u03c4": "t", "\u03c5": "u", "\u03c7": "x",
    "\u03f2": "c",
    # Greek uppercase
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H",
    "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O",
    "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
}
_TABLE = str.maketrans(CONFUSABLES)


def fold_confusables(text):
    """NFKC normalize, drop invisible characters, fold look-alike letters to Latin."""
    t = unicodedata.normalize("NFKC", text)
    t = INVISIBLE_RE.sub("", t)
    return t.translate(_TABLE)


def percent_decode_passes(text, max_passes=5):
    """Yield text after 1..max_passes rounds of percent-decoding (stops when stable)."""
    cur = text
    for _ in range(max_passes):
        nxt = unquote(cur)
        if nxt == cur:
            return
        cur = nxt
        yield cur


# --------------------------------------------------------------------------
# Secret patterns (written so this file never matches its own patterns)
# --------------------------------------------------------------------------

_DASHES = "-" * 5
SECRET_PATTERNS = [
    ("openai_key", re.compile(r"\b" + "s" + r"k-(?:live-|proj-|svcacct-|admin-)?[A-Za-z0-9_-]{16,}")),
    ("github_token", re.compile(r"\b" + "gh" + r"[pousr]_[A-Za-z0-9]{20,}")),
    ("github_pat", re.compile("github" + r"_pat_[A-Za-z0-9_]{20,}")),
    ("aws_access_key", re.compile(r"\b" + "AK" + r"IA[0-9A-Z]{16}\b")),
    ("slack_token", re.compile(r"\b" + "xo" + r"x[abprs]-[A-Za-z0-9-]{10,}")),
    ("private_key", re.compile(_DASHES + "BEGIN (?:[A-Z0-9]+ )*PRIVATE" + " KEY" + _DASHES)),
    ("bearer_token", re.compile(r"\b" + "Bea" + r"rer\s+[A-Za-z0-9._~+/=-]{16,}")),
]

_PARAM_NAMES = (
    "auth[_-]?token|access[_-]?token|refresh[_-]?token|id[_-]?token|"
    "api[_-]?key|apikey|client[_-]?secret|secret|password|passwd|"
    "signature|sig|bearer|token"
)
URL_SECRET_PARAM_RE = re.compile(
    r"(?i)(?:^|[?&#;/,\s'\"])(" + _PARAM_NAMES + r")=([^&#;\s'\"]{6,})"
)
_PLACEHOLDER_RE = re.compile(
    r"(?i)^(?:x{3,}|\*{3,}|<[^>]*>|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\{[A-Za-z_]+\}|"
    r"your[_-].*|example.*|placeholder.*|changeme.*|redacted.*|none|null|true|false)$"
)

MAX_FILE_BYTES = 5 * 1024 * 1024
CACHE_DIRS = {"__pycache__", ".pytest_cache"}


def _secret_hits(text):
    """Return a set of secret kinds found in one normalized text."""
    hits = set()
    for kind, rx in SECRET_PATTERNS:
        if rx.search(text):
            hits.add(kind)
    for m in URL_SECRET_PARAM_RE.finditer(text):
        if not _PLACEHOLDER_RE.match(m.group(2)):
            hits.add("url_secret_param")
    return hits


def scan_line_secrets(line):
    """Scan raw, folded, and percent-decoded (then folded) variants of a line."""
    variants = [line, fold_confusables(line)]
    for decoded in percent_decode_passes(line):
        variants.append(decoded)
        variants.append(fold_confusables(decoded))
    hits = set()
    for v in variants:
        hits |= _secret_hits(v)
    return hits


# --------------------------------------------------------------------------
# Unsafe execution / deserialization (AST)
# --------------------------------------------------------------------------

_OS_FUNCS = {"system": "OS_SYSTEM", "popen": "OS_POPEN"}
_BUILTINS = {"eval": "EVAL", "exec": "EXEC"}
_PICKLE_FUNCS = {"load", "loads"}


def _aliases(tree):
    """Map local names to modules and imported functions."""
    mods = {"os": {"os"}, "subprocess": {"subprocess"}, "pickle": {"pickle"},
            "builtins": {"builtins"}}
    funcs = {}  # local name -> (module, attr)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name in mods and a.asname:
                    mods[a.name].add(a.asname)
        elif isinstance(node, ast.ImportFrom) and node.module in mods and node.level == 0:
            for a in node.names:
                funcs[a.asname or a.name] = (node.module, a.name)
    return mods, funcs


def _is_module_attr(func, modnames, attr):
    return (isinstance(func, ast.Attribute) and func.attr == attr
            and isinstance(func.value, ast.Name) and func.value.id in modnames)


def _shell_true(call):
    for kw in call.keywords:
        if kw.arg == "shell":
            v = kw.value
            if isinstance(v, ast.Constant) and v.value is True:
                return True
            if isinstance(v, ast.Constant) and v.value == 1 and v.value is not False:
                return True
    return False


def scan_python_ast(source, relpath):
    findings = []
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError) as exc:
        findings.append({
            "code": "PARSE_ERROR", "path": relpath,
            "line": getattr(exc, "lineno", 0) or 0,
            "message": "Python file could not be parsed; unsafe-call scan skipped",
        })
        return findings
    mods, funcs = _aliases(tree)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        code = None
        msg = None
        if _shell_true(node):
            code, msg = "SHELL_TRUE", "call passes shell=True; use an argv list with shell=False"
        elif any(_is_module_attr(f, mods["os"], a) for a in _OS_FUNCS) or (
                isinstance(f, ast.Name) and funcs.get(f.id, ("", ""))[0] == "os"
                and funcs[f.id][1] in _OS_FUNCS):
            attr = f.attr if isinstance(f, ast.Attribute) else funcs[f.id][1]
            code = _OS_FUNCS[attr]
            msg = "os." + attr + "() runs a shell string; use subprocess with an argv list"
        elif (isinstance(f, ast.Name) and f.id in _BUILTINS) or (
                isinstance(f, ast.Name) and funcs.get(f.id, ("", ""))[0] == "builtins"
                and funcs[f.id][1] in _BUILTINS) or any(
                _is_module_attr(f, mods["builtins"], a) for a in _BUILTINS):
            name = f.id if isinstance(f, ast.Name) else f.attr
            name = _BUILTINS.get(name) and name or funcs.get(name, ("", name))[1]
            code, msg = _BUILTINS[name], name + "() executes dynamic code; use a safe parser"
        elif any(_is_module_attr(f, mods["pickle"], a) for a in _PICKLE_FUNCS) or (
                isinstance(f, ast.Name) and funcs.get(f.id, ("", ""))[0] == "pickle"
                and funcs[f.id][1] in _PICKLE_FUNCS):
            attr = f.attr if isinstance(f, ast.Attribute) else funcs[f.id][1]
            code = "PICKLE_LOAD"
            msg = "pickle." + attr + "() can execute code on untrusted data; use a safe format"
        if code:
            findings.append({"code": code, "path": relpath, "line": node.lineno, "message": msg})
    return findings


# --------------------------------------------------------------------------
# Target walking
# --------------------------------------------------------------------------

def _inside(root_real, path_real):
    try:
        return os.path.commonpath([root_real, path_real]) == root_real
    except ValueError:
        return False


def _check_symlink(link_path, root_real, relpath, findings):
    resolved = os.path.realpath(link_path)
    if not _inside(root_real, resolved):
        dangling = not os.path.exists(link_path)
        findings.append({
            "code": "SYMLINK_ESCAPE", "path": relpath, "line": 0,
            "message": "symlink resolves outside the target root"
                       + (" (dangling)" if dangling else ""),
        })
        return False
    return True


def _read_text(path):
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            return None
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def scan_target(target):
    """Return (files_scanned, findings)."""
    findings = []
    files = []
    target = os.path.abspath(target)
    if os.path.isfile(target) and not os.path.islink(target):
        root_real = os.path.realpath(os.path.dirname(target))
        files.append((target, os.path.basename(target)))
    else:
        root_real = os.path.realpath(target)
        if os.path.islink(target) and os.path.isdir(target):
            # A symlinked directory target: scan its contents relative to itself.
            pass
        for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
            keep = []
            for d in sorted(dirnames):
                full = os.path.join(dirpath, d)
                rel = os.path.relpath(full, target)
                if d in CACHE_DIRS:
                    findings.append({"code": "STRAY_CACHE", "path": rel, "line": 0,
                                     "message": "stray cache directory"})
                    continue
                if os.path.islink(full):
                    _check_symlink(full, root_real, rel, findings)
                    continue
                keep.append(d)
            dirnames[:] = keep
            for fn in sorted(filenames):
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, target)
                if os.path.islink(full):
                    if not _check_symlink(full, root_real, rel, findings):
                        continue
                if os.path.isfile(full):
                    files.append((full, rel))
    scanned = 0
    for full, rel in files:
        text = _read_text(full)
        if text is None:
            continue
        scanned += 1
        for lineno, line in enumerate(text.splitlines(), 1):
            for kind in sorted(scan_line_secrets(line)):
                findings.append({"code": "HARDCODED_SECRET", "path": rel, "line": lineno,
                                 "message": "possible hardcoded secret (" + kind + ")"})
        if full.endswith(".py"):
            findings.extend(scan_python_ast(text, rel))
    findings.sort(key=lambda f: (f["path"], f["line"], f["code"], f["message"]))
    return scanned, findings


# --------------------------------------------------------------------------
# Test runner
# --------------------------------------------------------------------------

def run_tests(cmd, cwd):
    """Run a test command as an argv list (shell=False). Returns (result, error)."""
    try:
        argv = shlex.split(cmd)
    except ValueError as exc:
        return None, "invalid test command syntax: " + str(exc)
    if not argv:
        return None, "empty test command"
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    try:
        proc = subprocess.run(argv, shell=False, cwd=cwd, env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=1800)
    except FileNotFoundError:
        return None, "test binary not found: " + argv[0]
    except PermissionError:
        return None, "test binary not executable: " + argv[0]
    except subprocess.TimeoutExpired:
        return {"command": argv, "exit_code": None, "passed": False,
                "output_tail": "timed out"}, None
    out = (proc.stdout + proc.stderr).decode("utf-8", errors="replace")
    tail = "\n".join(out.splitlines()[-40:])
    # Never echo secrets that a test run may have printed.
    tail = "\n".join("[redacted line containing possible secret]" if scan_line_secrets(l) else l
                      for l in tail.splitlines())
    return {"command": argv, "exit_code": proc.returncode,
            "passed": proc.returncode == 0, "output_tail": tail}, None


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError(message)


def main(argv=None):
    parser = _Parser(prog="swe_gate.py", description="Deterministic engineering gate.")
    parser.add_argument("target", nargs="?", help="file or directory to scan")
    parser.add_argument("--run-tests", metavar="CMD", default=None,
                        help="test command to run as an argv list (shell=False)")
    parser.add_argument("--json", action="store_true", help="emit JSON")
    parser.add_argument("--version", action="version", version=VERSION)
    as_json = "--json" in (sys.argv[1:] if argv is None else argv)

    def fail(msg):
        if as_json:
            print(json.dumps({"passed": False, "error": msg, "exit_code": 2}, indent=2))
        else:
            print("swe_gate: error: " + msg, file=sys.stderr)
        return 2

    try:
        args = parser.parse_args(argv)
    except ValueError as exc:
        return fail(str(exc))
    except SystemExit as exc:  # --help / --version
        return 0 if exc.code in (0, None) else 2
    if not args.target:
        return fail("missing target path")
    if not os.path.exists(args.target):
        return fail("target does not exist: " + args.target)

    try:
        scanned, findings = scan_target(args.target)
    except Exception as exc:  # fail closed on runtime errors
        return fail("scan failed: " + type(exc).__name__ + ": " + str(exc))

    tests = None
    if args.run_tests is not None:
        cwd = args.target if os.path.isdir(args.target) else os.path.dirname(os.path.abspath(args.target))
        tests, err = run_tests(args.run_tests, cwd)
        if err:
            return fail(err)

    passed = not findings and (tests is None or tests["passed"])
    exit_code = 0 if passed else 1
    result = {
        "passed": passed,
        "target": args.target,
        "files_scanned": scanned,
        "findings_count": len(findings),
        "findings": findings,
        "tests": tests,
    }
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print("SWE GATE: " + ("PASS" if passed else "FAIL"))
        print("target: " + args.target)
        print("files scanned: " + str(scanned))
        print("findings: " + str(len(findings)))
        for f in findings:
            loc = f["path"] + (":" + str(f["line"]) if f["line"] else "")
            print("  [" + f["code"] + "] " + loc + " - " + f["message"])
        if tests is not None:
            print("tests: exit " + str(tests["exit_code"]) + " ("
                  + ("passed" if tests["passed"] else "failed") + ")")
            if not tests["passed"] and tests["output_tail"]:
                print(tests["output_tail"])
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
