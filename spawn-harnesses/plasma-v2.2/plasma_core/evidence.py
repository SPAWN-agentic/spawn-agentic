"""plasma_core.evidence: zero-hallucination verification ledger.

Records real command results (exit code, stdout/stderr sha256, captured output) and the
filesystem manifest (files that exist, their line counts, symbols defined) so downstream
checks compare claims against evidence instead of trusting model prose.
"""
import hashlib
import json
import os
import re
import subprocess
import time

from .guards import PathGuard

SEALED_MARKERS = PathGuard().deny


def _sha(s):
    return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()


class EvidenceLedger:
    def __init__(self, root=None, guard=None):
        self.root = os.path.realpath(root) if root else None
        self.guard = guard or PathGuard([self.root] if self.root else [])
        self.checks = []
        self.files = {}        # rel path -> {"lines": int, "symbols": [..]}
        self.modified = []
        self.measured = {}
        self.modeled = {}

    def run(self, cmd, cwd=None, timeout=120, name=None, shell=None):
        """Run a command and record the real result. Returns the record."""
        use_shell = isinstance(cmd, str) if shell is None else shell
        cwd = cwd or self.root
        ok, why = self.guard.check(cwd or os.getcwd())
        blob = cmd if isinstance(cmd, str) else " ".join(cmd)
        if ok and any(m in blob for m in SEALED_MARKERS):
            ok, why = False, "refused: command names a sealed path"
        t0 = time.time()
        if not ok:
            rc, out, err = 126, "", why
        else:
            try:
                r = subprocess.run(cmd, shell=use_shell, cwd=cwd, capture_output=True, text=True, timeout=timeout)
                rc, out, err = r.returncode, r.stdout, r.stderr
            except subprocess.TimeoutExpired:
                rc, out, err = 124, "", "timeout after %ss" % timeout
            except OSError as e:
                rc, out, err = 127, "", str(e)
        return self.record(name or blob, rc, out, err, cmd=blob, seconds=round(time.time() - t0, 3))

    def record(self, name, exit_code, stdout="", stderr="", **extra):
        rec = {"name": name, "exit_code": int(exit_code), "passed": int(exit_code) == 0,
               "stdout_sha256": _sha(stdout), "stderr_sha256": _sha(stderr),
               "stdout": stdout[-4000:], "stderr": stderr[-2000:]}
        rec.update(extra)
        self.checks.append(rec)
        return rec

    def add_file(self, path, modified=False):
        """Record a file as verified-existing (reads it to count lines and collect defined symbols)."""
        full = path if os.path.isabs(path) else os.path.join(self.root or os.getcwd(), path)
        ok, why = self.guard.check(full)
        if not ok:
            raise PermissionError(why)
        rel = os.path.relpath(full, self.root) if self.root else path
        rel = rel.replace(os.sep, "/")
        with open(full, errors="replace") as f:
            txt = f.read()
        syms = sorted(set(re.findall(r"^\s*(?:def|class)\s+(\w+)", txt, re.M)))
        self.files[rel] = {"lines": len(txt.splitlines()), "symbols": syms}
        if modified and rel not in self.modified:
            self.modified.append(rel)
        return rel

    def scan(self, exts=(".py", ".md", ".txt", ".json", ".sh", ".toml")):
        """Add every file under root with one of exts to the manifest."""
        if not self.root:
            raise ValueError("scan needs a root")
        for d, dirs, files in os.walk(self.root):
            dirs[:] = [x for x in dirs if x not in ("__pycache__", ".git")]
            for fn in files:
                if fn.endswith(exts) and self.guard.check(os.path.join(d, fn))[0]:
                    self.add_file(os.path.join(d, fn))
        return self

    def to_dict(self):
        return {"root": self.root, "checks": self.checks, "files": self.files,
                "modified_files": list(self.modified), "measured": dict(self.measured),
                "modeled": dict(self.modeled)}

    def save(self, path):
        with open(path, "w") as f:
            json.dump(self.to_dict(), f, indent=1, sort_keys=True)


def normalize(evidence):
    """Accept None, a ledger dict, or a loose dict ({"files": [...]}) and return a canonical dict."""
    ev = dict(evidence or {})
    files = ev.get("files", {})
    if isinstance(files, (list, tuple, set)):
        files = {str(f).replace(os.sep, "/"): {} for f in files}
    ev["files"] = {str(k).replace(os.sep, "/"): (v or {}) for k, v in dict(files).items()}
    ev.setdefault("checks", [])
    ev.setdefault("modified_files", [])
    ev.setdefault("measured", {})
    ev.setdefault("modeled", {})
    return ev
