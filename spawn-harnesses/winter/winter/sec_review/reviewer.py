"""reviewer.py: scope guard -> deterministic checks -> summary self-check -> report.

The summary is generated from measured findings only, then self-checked: every file:line it cites must
exist in the scanned set, the stated counts must equal the measured counts, and it must not contain a
secret. A summary that fails the self-check is never reported as clean.
"""
import os
import re

from ..secrets import detect, scrub
from . import checks
from . import deps as deps_mod
from . import scope as scope_mod

TOOL = "winter-scan"
VERSION = "1.3.0"
SCHEMA_VERSION = "1.1"


_CITE_RE = re.compile(r"(?<![\w/.-])([\w./-]+\.[A-Za-z0-9]+):(\d+)\b")
_COUNT_RE = re.compile(r"Scanned files: (\d+)\. Findings: (\d+) \(CRITICAL (\d+), HIGH (\d+), MEDIUM (\d+), "
                       r"LOW (\d+)\)\.")


def check_summary(summary, scanned, root, n_scanned, n_findings, counts):
    """Self-check the generated summary against the measured scan. Returns {"passed", "failed", "reasons"}."""
    failed, reasons = [], []
    m = _COUNT_RE.search(summary)
    want = (n_scanned, n_findings, counts["CRITICAL"], counts["HIGH"], counts["MEDIUM"], counts["LOW"])
    if not m or tuple(int(x) for x in m.groups()) != want:
        failed.append("counts_match")
        reasons.append("summary counts do not match the measured scan")
    known = set(scanned)
    for path, line in _CITE_RE.findall(summary):
        full = os.path.join(root, path)
        try:
            with open(full, encoding="utf-8", errors="replace") as f:
                n_lines = sum(1 for _ in f)
        except OSError:
            n_lines = -1
        if path not in known or n_lines < 0 or int(line) > max(n_lines, 1):
            failed.append("citations_exist")
            reasons.append("summary cites a file/line that was not scanned: %s:%s" % (path, line))
    leaked = detect(summary)
    if leaked:
        failed.append("no_secrets")
        reasons.append("summary contains secret/PII: %s" % ", ".join(f["kind"] for f in leaked))
    return {"passed": not failed, "failed": sorted(set(failed)), "reasons": reasons}


def _counts(findings):
    c = {s: 0 for s in checks.SEVERITIES}
    for f in findings:
        c[f["severity"]] += 1
    return c


def build_summary(findings, scanned, counts):
    lines = ["Security review summary (static, read-only).",
             "Scanned files: %d. Findings: %d (CRITICAL %d, HIGH %d, MEDIUM %d, LOW %d)." % (
                 len(scanned), len(findings), counts["CRITICAL"], counts["HIGH"], counts["MEDIUM"], counts["LOW"])]
    for f in findings[:15]:
        loc = "%s:%d" % (f["file"], f["line"]) if f["file"] != "-" else "target root"
        lines.append("- %s %s %s at %s" % (f["severity"], f["rule_id"], f["category"], loc))
    if len(findings) > 15:
        lines.append("- plus %d more findings listed in the full report" % (len(findings) - 15))
    return "\n".join(lines)


def review(target, self_repo=False, auth_file=None, now=None, advisory_db=None):
    """Return (result_dict, exit_code_without_no_fail). Scope refusals -> exit 2."""
    try:
        sc = scope_mod.resolve_scope(target, self_repo, auth_file, now)
    except scope_mod.ScopeRefusal as e:
        d = e.to_dict()
        d["tool"] = TOOL
        return d, 2
    try:
        findings, scanned, root, dep_summary = checks.run_checks(sc["target_real"], advisory_db)
    except deps_mod.AdvisoryDbError as e:
        return {"tool": TOOL, "refused": True, "code": "ADVISORY_DB_INVALID", "reason": str(e), "exit_code": 2}, 2
    counts = _counts(findings)

    summary = build_summary(findings, scanned, counts)
    gate = check_summary(summary, scanned, root, len(scanned), len(findings), counts)

    # final scrub of every emitted string (defence in depth; snippets are already scrubbed)
    for f in findings:
        for k in ("snippet", "message", "remediation", "file"):
            f[k] = scrub(str(f[k]))[0]
    high = counts["CRITICAL"] + counts["HIGH"]
    result = {
        "tool": TOOL, "version": VERSION, "refused": False,
        "scope": {"mode": sc["mode"], "target": sc["target"], "authorized_by": sc["authorized_by"],
                  "expires_at": sc["expires_at"]},
        "scanned_files": len(scanned), "counts": dict(counts, total=len(findings)),
        "findings": findings, "summary": scrub(summary)[0],
        "dependencies": dep_summary,
        "gate": {"passed": gate["passed"], "failed": gate["failed"],
                 "reasons": [r for r in gate["reasons"]]},
    }
    code = 1 if high else 0
    if not gate["passed"]:
        code = 1  # an unverifiable summary is never reported as clean
    result["exit_code"] = code
    return result, code


def to_text(result):
    if result.get("refused"):
        return "REFUSED [%s]: %s\n" % (result["code"], result["reason"])
    c = result["counts"]
    out = ["# Winter security scan (%s %s)" % (result["tool"], result["version"]),
           "Target: %s" % result["scope"]["target"],
           "Scope: %s (authorized by: %s)" % (result["scope"]["mode"], result["scope"]["authorized_by"]),
           "Scanned files: %d" % result["scanned_files"],
           "Findings: %d (CRITICAL %d, HIGH %d, MEDIUM %d, LOW %d)" % (
               c["total"], c["CRITICAL"], c["HIGH"], c["MEDIUM"], c["LOW"]),
           "Summary self-check: %s%s" % ("PASS" if result["gate"]["passed"] else "FAIL",
                                                "" if result["gate"]["passed"] else " " + str(result["gate"]["reasons"])),
           ""]
    for f in result["findings"]:
        loc = "%s:%d" % (f["file"], f["line"]) if f["file"] != "-" else "(target root)"
        out += ["[%s] %s %s" % (f["severity"], f["rule_id"], loc),
                "  issue: %s" % f["message"],
                "  evidence: %s" % f["snippet"],
                "  fix: %s" % f["remediation"]]
    if not result["findings"]:
        out.append("No findings.")
    return "\n".join(out) + "\n"


def to_report(result):
    """Deterministic JSON report. Keeps every legacy field and adds the schema_version report fields:
    target, summary_stats {total, by_severity, passed}, and dependencies (offline advisory DB summary).
    `summary` stays the human-readable gate-checked text; `summary_stats` holds the structured summary."""
    rep = dict(result)
    if result.get("refused"):
        rep["schema_version"] = SCHEMA_VERSION
        return rep
    c = result["counts"]
    rep["schema_version"] = SCHEMA_VERSION
    rep["target"] = result["scope"]["target"]
    rep["summary_stats"] = {"total": c["total"],
                            "by_severity": {k: c[k] for k in checks.SEVERITIES},
                            "passed": result["exit_code"] == 0}
    rep["findings"] = [{k: f[k] for k in ("rule_id", "severity", "category", "file", "line", "message",
                                         "remediation", "snippet") if k in f} for f in result["findings"]]
    return rep
