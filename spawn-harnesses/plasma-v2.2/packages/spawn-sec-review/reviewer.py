"""reviewer.py: scope guard -> deterministic checks -> evidence -> Complexity Gate -> report.

The summary is generated from measured findings only, then checked by plasma_core.hooks.pre_output
(Complexity Gate + secret scrub) against an evidence manifest of the scanned files and the measured counts,
so a summary that cites a missing file/line, misstates a count, or leaks a secret is flagged.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
for p in (ROOT, HERE):
    if p not in sys.path:
        sys.path.insert(0, p)

import checks  # noqa: E402
import deps as deps_mod  # noqa: E402
import scope as scope_mod  # noqa: E402
from plasma_core.evidence import EvidenceLedger  # noqa: E402
from plasma_core.guards import PathGuard, scrub  # noqa: E402
from plasma_core.hooks import pre_output  # noqa: E402

TOOL = "spawn-sec-review"
VERSION = "1.1.0"
SCHEMA_VERSION = "1.1"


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

    ledger = EvidenceLedger(root, PathGuard([root]))
    for rel in scanned:
        ledger.add_file(os.path.join(root, rel))
    ev = ledger.to_dict()
    ev["measured"] = {"scanned_files": len(scanned), "findings": len(findings)}
    ev["measured"].update({"sev_" + k.lower(): v for k, v in counts.items()})
    summary = build_summary(findings, scanned, counts)
    gate = pre_output({"text": summary, "evidence": ev})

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
        "findings": findings, "summary": scrub(gate["text"])[0],
        "dependencies": dep_summary,
        "gate": {"passed": gate["passed"], "failed": gate["gate"]["failed"],
                 "reasons": [r for c in gate["gate"]["checks"].values() for r in c["reasons"]]},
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
    out = ["# SPAWN security review (%s %s)" % (result["tool"], result["version"]),
           "Target: %s" % result["scope"]["target"],
           "Scope: %s (authorized by: %s)" % (result["scope"]["mode"], result["scope"]["authorized_by"]),
           "Scanned files: %d" % result["scanned_files"],
           "Findings: %d (CRITICAL %d, HIGH %d, MEDIUM %d, LOW %d)" % (
               c["total"], c["CRITICAL"], c["HIGH"], c["MEDIUM"], c["LOW"]),
           "Complexity Gate on summary: %s%s" % ("PASS" if result["gate"]["passed"] else "FAIL",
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
