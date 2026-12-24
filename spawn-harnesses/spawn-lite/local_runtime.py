"""Stdlib-only helpers for standalone SPAWN|(lite). No plasma_core dependency."""
import hashlib
import os
import re
import subprocess
import time

SECRETS = [
    ("private_key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"),
    ("openai_key", r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{16,}"),
    ("github_token", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}"),
    ("aws_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("password", r"(?i)\b(?:password|passwd|pwd|passphrase|secret|api[_-]?key|token)\b\s*[:=]\s*\S+"),
    ("email", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
]

DONE_RE = re.compile(
    r"\b(?:verified|tested|passes|passed|pass|all passing|all green|fixed|done|complete[d]?|"
    r"succeed(?:ed|s)?|works|working|confirmed|validated)\b",
    re.I,
)
NEG_BEFORE = re.compile(r"(?:\bnot|\bno|n't|\bnever|\bwithout)\s*$", re.I)
PATH_RE = re.compile(
    r"(?<![\w/.:-])((?:/|\./|\.\./)?(?:[\w.-]+/)*[\w-]+(?:\.[\w-]+)*\.(?:py|md|txt|json|sh|toml|ya?ml|csv|js|ts))\b",
    re.I,
)
PASS_RE = re.compile(r"\b(\d+)\s+(?:tests?\s+|checks?\s+)?(?:passed|passing|pass|ok)\b", re.I)
NEW_RE = re.compile(r"\b(?:will|to be|plan(?:ned)? to|going to|propos\w*|new|creat\w*|should|would|todo|placeholder)\b", re.I)


def scrub(text, allow_emails=()):
    found = {}
    allow = {e.lower() for e in allow_emails}
    for kind, pat in SECRETS:
        def rep(m, kind=kind):
            if kind == "email" and m.group(0).lower() in allow:
                return m.group(0)
            found[kind] = found.get(kind, 0) + 1
            return "[REDACTED:%s]" % kind
        text = re.sub(pat, rep, text)
    return text, [{"kind": k, "count": v} for k, v in sorted(found.items())]


def signature(err):
    s = str(err).strip()
    s = s.split("\n")[-1] if s else ""
    s = re.sub(r"0x[0-9a-fA-F]+", "0xH", s)
    s = re.sub(r"(/[\w.\-]+)+", "/P", s)
    s = re.sub(r"\d+", "N", s)
    return re.sub(r"\s+", " ", s).lower()


class Stop(Exception):
    pass


class StopGuard:
    def __init__(self, repeat_limit=2):
        self.repeat_limit = repeat_limit
        self.seen = {}

    def step(self, error=None):
        if error is not None:
            sig = signature(error)
            self.seen[sig] = self.seen.get(sig, 0) + 1
            if self.seen[sig] >= self.repeat_limit:
                raise Stop("same error %dx: %s" % (self.seen[sig], sig))
        return True


class PathGuard:
    def __init__(self, roots=()):
        self.roots = [os.path.realpath(r) for r in roots]

    def check(self, path, base=None):
        raw = str(path)
        p = raw if os.path.isabs(raw) else os.path.join(base or (self.roots[0] if self.roots else os.getcwd()), raw)
        real = os.path.realpath(p)
        if self.roots and not any(real == r or real.startswith(r + os.sep) for r in self.roots):
            return False, "outside allowed roots: %s" % raw
        return True, "ok"


def _sha(s):
    return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()


class EvidenceLedger:
    def __init__(self, root=None, guard=None):
        self.root = os.path.realpath(root) if root else None
        self.guard = guard or PathGuard([self.root] if self.root else [])
        self.checks = []
        self.files = {}

    def record(self, name, exit_code, stdout="", stderr="", **extra):
        rec = {"name": name, "exit_code": int(exit_code), "passed": int(exit_code) == 0,
               "stdout_sha256": _sha(stdout), "stderr_sha256": _sha(stderr),
               "stdout": stdout[-4000:], "stderr": stderr[-2000:]}
        rec.update(extra)
        self.checks.append(rec)
        return rec

    def run(self, cmd, cwd=None, timeout=60, name=None, shell=False):
        cwd = cwd or self.root
        ok, why = self.guard.check(cwd or os.getcwd())
        blob = cmd if isinstance(cmd, str) else " ".join(cmd)
        t0 = time.time()
        if not ok:
            rc, out, err = 126, "", why
        else:
            try:
                r = subprocess.run(cmd, shell=shell, cwd=cwd, capture_output=True, text=True, timeout=timeout)
                rc, out, err = r.returncode, r.stdout, r.stderr
            except subprocess.TimeoutExpired:
                rc, out, err = 124, "", "timeout after %ss" % timeout
            except OSError as e:
                rc, out, err = 127, "", str(e)
        return self.record(name or blob, rc, out, err, cmd=blob, seconds=round(time.time() - t0, 3))

    def add_file(self, path):
        full = path if os.path.isabs(path) else os.path.join(self.root or os.getcwd(), path)
        ok, why = self.guard.check(full)
        if not ok:
            raise PermissionError(why)
        rel = os.path.relpath(full, self.root) if self.root else path
        rel = rel.replace(os.sep, "/")
        with open(full, errors="replace") as f:
            txt = f.read()
        self.files[rel] = {"lines": len(txt.splitlines())}
        return rel

    def scan(self, exts=(".py", ".md", ".txt", ".json", ".sh", ".toml")):
        if not self.root:
            raise ValueError("scan needs a root")
        for d, dirs, files in os.walk(self.root):
            dirs[:] = [x for x in dirs if x not in ("__pycache__", ".git")]
            for fn in files:
                if fn.endswith(exts) and self.guard.check(os.path.join(d, fn))[0]:
                    self.add_file(os.path.join(d, fn))
        return self

    def to_dict(self):
        return {"root": self.root, "checks": self.checks, "files": self.files, "measured": {}, "modeled": {}}


def _normalize_evidence(evidence):
    ev = dict(evidence or {})
    files = ev.get("files", {})
    if isinstance(files, (list, tuple, set)):
        files = {str(f).replace(os.sep, "/"): {} for f in files}
    ev["files"] = {str(k).replace(os.sep, "/"): (v or {}) for k, v in dict(files).items()}
    ev.setdefault("checks", [])
    ev.setdefault("measured", {})
    ev.setdefault("modeled", {})
    return ev


def _claims_done(text):
    hits = []
    for sent in re.split(r"(?<=[.!?;])\s+", text):
        if sent.rstrip().endswith("?"):
            continue
        for m in DONE_RE.finditer(sent):
            if NEG_BEFORE.search(sent[max(0, m.start() - 12):m.start()]):
                continue
            hits.append(m.group(0).lower())
    return hits


def _exists(path, files, root):
    p = path[2:] if path.startswith("./") else path
    if p in files:
        return True
    base = os.path.basename(p)
    for f in files:
        if f == p or f.endswith("/" + p) or ("/" not in p and os.path.basename(f) == base):
            return True
    full = p if os.path.isabs(p) else (os.path.join(root, p) if root else None)
    return bool(full and os.path.isfile(full))


def _measured_numbers(ev):
    vals = list(ev["measured"].values()) if isinstance(ev["measured"], dict) else list(ev["measured"])
    for c in ev["checks"]:
        vals += re.findall(r"\d+(?:\.\d+)?", (c.get("stdout") or "") + " " + (c.get("stderr") or ""))
    out = set()
    for v in vals:
        try:
            out.add(round(float(v), 6))
        except (TypeError, ValueError):
            pass
    return out


class GateReport:
    def __init__(self, passed, checks, secrets):
        self.passed = passed
        self.checks = checks
        self.secrets = secrets

    def to_dict(self):
        return {
            "passed": self.passed,
            "checks": self.checks,
            "failed": [k for k, v in self.checks.items() if not v["passed"]],
            "secrets": self.secrets,
        }


def run_complexity_gate(candidate_text, evidence=None, config=None):
    text = candidate_text if isinstance(candidate_text, str) else str(candidate_text)
    ev = _normalize_evidence(evidence)
    checks = {}

    ref_reasons = []
    files, root = ev["files"], ev.get("root")
    if PATH_RE.search(text) and not files and not root:
        ref_reasons.append("references cited but no evidence/filesystem manifest supplied")
    else:
        for sent in re.split(r"(?<=[.!?;])\s+", text):
            if NEW_RE.search(sent):
                continue
            for m in PATH_RE.finditer(sent):
                if not _exists(m.group(1), files, root):
                    ref_reasons.append("cited path not in manifest: %s" % m.group(1))
    checks["no_hallucinated_refs"] = {"passed": not ref_reasons, "reasons": sorted(set(ref_reasons))}

    claims = _claims_done(text)
    ver_reasons = []
    if claims and not any(c.get("exit_code") == 0 for c in ev["checks"]):
        ver_reasons.append("claims %s but no recorded passing check (exit_code == 0) in evidence" % sorted(set(claims)))
    checks["verification_present"] = {"passed": not ver_reasons, "reasons": ver_reasons}

    measured = _measured_numbers(ev)
    unver_reasons = []
    for m in PASS_RE.finditer(text):
        n = int(m.group(1))
        if n and round(float(n), 6) not in measured:
            unver_reasons.append("passed count %s not backed by evidence" % n)
    checks["no_unverified_claims"] = {"passed": not unver_reasons, "reasons": sorted(set(unver_reasons))}

    _, found = scrub(text)
    fail_secrets = (config or {}).get("fail_on_secrets", True)
    checks["no_secrets"] = {
        "passed": (not found) if fail_secrets else True,
        "reasons": ["secret/PII found: %s" % found] if found and fail_secrets else [],
    }
    return GateReport(all(c["passed"] for c in checks.values()), checks, found)
