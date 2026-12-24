"""plasma_core.legacy: v2.1.2 harness-lab capabilities kept in v2.2, deduplicated onto guards/evidence.

  compile_failure  failure-compiler (#2): failure signature -> deduped unittest regression file
  GoalState        goal-state (#5): typed per-goal state + selective skill/fact loading
  pick_tier        difficulty-routing (#4): cheap/strong tier heuristic
  verify           external-verifiers (#3): run checks, <= 2 repairs, VERIFIED / UNVERIFIED label
Signature normalisation is guards.signature (one copy, shared with StopGuard).
"""
import hashlib
import json
import os
import re
import tempfile

from .evidence import EvidenceLedger
from .guards import signature as norm_error

# ------------------------------------------------------------ failure compiler
def failure_signature(f):
    key = json.dumps([f.get("target") or f.get("cmd"), f.get("input"), f.get("stdin"), f.get("expected"),
                      norm_error(f.get("error"))], sort_keys=True, default=str)
    return hashlib.sha256(key.encode()).hexdigest()[:12]


TEMPLATE = '''"""Regression test compiled from a failure (sig %(sig)s). %(name)s
error seen: %(err)s
actual seen: %(actual)s"""
import json, subprocess, sys, unittest
F = json.loads(%(data)r)

class Regress_%(sig)s(unittest.TestCase):
    def test_expected_behavior(self):
        exp = F["expected"]
        if F.get("cmd"):
            r = subprocess.run(F["cmd"], shell=True, cwd=F.get("cwd") or None, input=F.get("stdin"),
                               capture_output=True, text=True)
            if "rc" in exp: self.assertEqual(r.returncode, exp["rc"], r.stderr[-500:])
            if "stdout" in exp: self.assertEqual(r.stdout.strip(), str(exp["stdout"]).strip())
            if "stdout_has" in exp: self.assertIn(exp["stdout_has"], r.stdout)
            return
        if F.get("path"): sys.path.insert(0, F["path"])
        mod, fn = F["target"].split(":")
        func = getattr(__import__(mod, fromlist=[fn]), fn)
        args = F.get("input", [])
        call = (lambda: func(**args)) if isinstance(args, dict) else (lambda: func(*args))
        if isinstance(exp, dict) and set(exp) == {"raises"}:
            with self.assertRaises(Exception) as cm: call()
            self.assertEqual(type(cm.exception).__name__, exp["raises"])
        else:
            self.assertEqual(call(), exp)

if __name__ == "__main__":
    unittest.main()
'''


def compile_failure(f, out):
    """Returns (sig, path, created: bool). Same signature again -> no new file, seen += 1."""
    if not (f.get("target") or f.get("cmd")) or "expected" not in f:
        raise ValueError("failure needs target or cmd, and expected")
    if f.get("target") and ":" not in f["target"]:
        raise ValueError("target must be module:function")
    os.makedirs(out, exist_ok=True)
    idx_p = os.path.join(out, "index.json")
    if os.path.exists(idx_p):
        with open(idx_p) as fh:
            idx = json.load(fh)
    else:
        idx = {}
    sig = failure_signature(f)
    path = os.path.join(out, "test_regress_%s.py" % sig)
    created = sig not in idx or not os.path.exists(path)
    if created:
        def one(x, n=200):
            return re.sub(r"\s+", " ", str(x))[:n].replace('"""', "'''").replace("\\", "/")
        src = TEMPLATE % {"sig": sig, "name": one(f.get("name", "")), "err": one(f.get("error", "")),
                          "actual": one(f.get("actual", "")), "data": json.dumps(f, sort_keys=True, default=str)}
        compile(src, path, "exec")
        with open(path, "w") as fh:
            fh.write(src)
        idx[sig] = {"file": os.path.basename(path), "seen": 1, "first_error": norm_error(f.get("error"))}
    else:
        idx[sig]["seen"] += 1
    with open(idx_p, "w") as fh:
        json.dump(idx, fh, indent=1, sort_keys=True)
    return sig, path, created


# ------------------------------------------------------------ goal state
GOAL_KEYS = {"version": int, "goal": str, "constraints": list, "decisions": list, "open_items": list,
             "artifacts": list, "next_step": str, "tags": list}
STOP = set("the and for with that this from into are was were will can not but you your all any our use per off "
           "when what which who how its have has had then than them they only each also more most such".split())


def validate_goal(s):
    errs = [k for k, t in GOAL_KEYS.items() if not isinstance(s.get(k), t)]
    errs += ["unknown key %s" % k for k in s if k not in GOAL_KEYS]
    if not errs and not s["goal"].strip():
        errs.append("goal empty")
    if errs:
        raise ValueError("goal-state schema: " + "; ".join(errs))
    return s


def new_goal(goal, constraints=(), tags=()):
    return validate_goal({"version": 1, "goal": goal, "constraints": list(constraints), "decisions": [],
                          "open_items": [], "artifacts": [], "next_step": "", "tags": list(tags)})


def save_goal(s, path):
    validate_goal(s)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)), suffix=".tmp")
    with os.fdopen(fd, "w") as f:
        json.dump(s, f, indent=1)
    os.replace(tmp, path)


def render_goal(s):
    L = ["GOAL: " + s["goal"]]
    L += ["CONSTRAINT: " + c for c in s["constraints"]]
    L += ["DECIDED: " + d["text"] + (" (why: %s)" % d["why"] if d.get("why") else "") for d in s["decisions"]]
    L += ["OPEN #%d: %s" % (o["id"], o["text"]) for o in s["open_items"] if o["status"] == "open"]
    L += ["ARTIFACT: " + a["path"] + (" - " + a["note"] if a.get("note") else "") for a in s["artifacts"]]
    if s["next_step"]:
        L.append("NEXT: " + s["next_step"])
    return "\n".join(L)


def words(text):
    return {w for w in re.findall(r"[a-z0-9][a-z0-9_-]{2,}", text.lower()) if w not in STOP}


def select_goal_context(s, skill_dirs=(), fact_files=(), budget=4000):
    """Pick only skills/facts whose words or tags match the goal state, best first, within budget chars.
    Score = 3 per matching tag + 1 per matching word. Returns (picked items, total chars)."""
    q = words(" ".join([s["goal"]] + s["constraints"] + [o["text"] for o in s["open_items"] if o["status"] == "open"]
                       + [s["next_step"]] + s["tags"]))
    qtags = {t.lower() for t in s["tags"]}
    items = []
    for d in skill_dirs:
        for root, _, files in os.walk(d):
            if "SKILL.md" in files:
                p = os.path.join(root, "SKILL.md")
                txt = open(p, errors="replace").read()
                fm = re.match(r"---\n(.*?)\n---", txt, re.S)
                meta = dict(re.findall(r"^(\w+):\s*(.*)$", fm.group(1), re.M)) if fm else {}
                tags = [t.strip(" []") for t in meta.get("tags", "").split(",") if t.strip(" []")]
                items.append({"kind": "skill", "id": meta.get("name", os.path.basename(root)), "path": p,
                              "text": meta.get("name", "") + " " + meta.get("description", ""), "tags": tags, "body": txt})
    for f in fact_files:
        for line in open(f, errors="replace"):
            line = line.strip()
            if not line:
                continue
            if f.endswith(".jsonl"):
                r = json.loads(line)
                text, tags = r.get("text", ""), r.get("tags", [])
            elif line.startswith("- "):
                tags, text = re.findall(r"#([\w-]+)", line), re.sub(r"\s#[\w-]+", "", line[2:])
            else:
                continue
            items.append({"kind": "fact", "id": text[:40], "path": f, "text": text, "tags": tags, "body": text})
    scored = []
    for it in items:
        sc = 3 * len({t.lower() for t in it["tags"]} & (qtags | q)) + len(words(it["text"]) & q)
        if sc > 0:
            scored.append((sc, it))
    scored.sort(key=lambda x: (-x[0], len(x[1]["body"])))
    picked, used = [], 0
    for sc, it in scored:
        if used + len(it["body"]) <= budget:
            picked.append(dict(it, score=sc))
            used += len(it["body"])
    return picked, used


# ------------------------------------------------------------ difficulty routing
FEATURES = [
    ("code change", 2, r"\b(fix|bug|refactor|implement|patch|regress|test(s)?|debug|migrat\w*)\b"),
    ("multi-step", 2, r"\b(then|after that|step \d|pipeline|multi-step|end to end|across sessions?)\b"),
    ("risky domain", 3, r"\b(ledger|approval|security|secret|key|payment|money|legal|prod(uction)?|delete)\b"),
    ("exact math/dates", 4, r"\b(exact|reconcile|calendar|timezone|checksum|hash|big ?number)\b"),
    ("design/planning", 2, r"\b(architect|design|plan|spec|trade-?offs?)\b"),
    ("trivial", -3, r"^\s*(what is|define|rename|typo|format|summari[sz]e|translate|list)\b"),
]


def pick_tier(task, failures=0, threshold=4):
    """Return (tier, score, reasons). Deterministic; caller decides whether to use it."""
    t = task.lower()
    s, reasons = 0, []
    for name, w, pat in FEATURES:
        if re.search(pat, t):
            s += w
            reasons.append("%+d %s" % (w, name))
    files = len(re.findall(r"[\w./-]+\.(?:py|ts|js|json|md|sh|csv|sql)\b", task))
    if files >= 2:
        s += 2
        reasons.append("+2 %d files named" % files)
    if len(task) > 600:
        s += 1
        reasons.append("+1 long brief")
    if failures:
        s += 3 * failures
        reasons.append("+%d earlier failures" % (3 * failures))
    return ("strong" if s >= threshold else "cheap"), s, reasons


# ------------------------------------------------------------ external verifier
MAX_REPAIRS = 2


def verify(checks, root, ledger_path=None, repair=None):
    """checks: [{"name", "cmd", "expect_rc"?, "stdout_has"?}]. repair(report, attempt) is called on failure.
    Returns (label, ledger). At most MAX_REPAIRS repairs (3 attempts)."""
    led = EvidenceLedger(root)
    attempts = 0
    while True:
        attempts += 1
        start = len(led.checks)
        for c in checks:
            rec = led.run(c["cmd"], name=c.get("name") or c["cmd"])
            rec["passed"] = rec["exit_code"] == c.get("expect_rc", 0) and c.get("stdout_has", "") in rec["stdout"]
        res = led.checks[start:]
        ok = bool(res) and all(r["passed"] for r in res)
        if ok or attempts > MAX_REPAIRS or not repair:
            label = "VERIFIED" if ok else "UNVERIFIED"
            if ledger_path:
                led.save(ledger_path)
            return label, led
        repair("\n".join("%s: rc=%s" % (r["name"], r["exit_code"]) for r in res if not r["passed"]), attempts)
