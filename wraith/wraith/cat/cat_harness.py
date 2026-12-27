"""cat_harness: SPAWN|wraith (CAT_harness v1) deterministic ? / ! dispatcher.


    ?  ? status  ? recon  ? security  ? vuln  ? state  ? memory   instant read-only report
    !  ! check  ! drift  ! measure                                  instant read-only optimizer check
    ! optimize  ! harden  ! apply  ! enforce  ! rollback            NEVER run here: confirmation instructions only
    ! note <text>                                                   append a scrubbed note to the local .txt state

Zero model calls. plan() only parses; it never touches the disk or runs anything.
dispatch() runs read-only work and, for mutating actions, returns a Refusal that the
host (WRAITH) turns into its own one-time confirmation request. Nothing in this module
can execute apply, enforce or rollback, whatever the caller or a model says.

Every output is scrubbed (plasma_core secret scrubber) and checked by the Complexity
Gate against evidence built from the real probe results.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

try:
    from . import probes
    from .plasma_bridge import PLASMA_SOURCE, Stop, StopGuard, gate_failures, run_complexity_gate, scrub
    from .state_store import StateStore
except ImportError:  # loaded as loose modules
    import probes
    from plasma_bridge import PLASMA_SOURCE, Stop, StopGuard, gate_failures, run_complexity_gate, scrub
    from state_store import StateStore

CAT_VERSION = "1.0.0"
READ_ONLY_BANG = ("check", "drift", "measure")
MUTATING_BANG = ("optimize", "harden", "apply", "enforce", "rollback")
MUTATE_MAP = {"optimize": "apply", "harden": "enforce", "apply": "apply", "enforce": "enforce", "rollback": "rollback"}
Q_TOPICS = {"status", "recon", "security", "vuln", "vulnerabilities", "state", "memory", "help"}
SELF_CHECK = re.compile(
    r"^(?:please\s+)?(?:run\s+|do\s+|start\s+)?(?:a\s+)?(?:test[\s_\-]+self|self[\s_\-]*check|self[\s_\-]*test)"
    r"(?:\s+(?:now|please))?[\s.!?]*$",
    re.I,
)
_DRY = re.compile(r"\b(?:dry[\s\-]?run|preview|what[\s\-]?if)\b", re.I)


@dataclass(frozen=True)
class Plan:
    kind: str          # query | opt_read | opt_mutate | note | selfcheck | unknown
    action: str = ""
    topic: str = ""
    text: str = ""
    dry_run: bool = False


@dataclass
class Result:
    text: str
    kind: str
    gate_passed: bool = True
    gate_failures: list = field(default_factory=list)
    refused: bool = False
    scrubbed: list = field(default_factory=list)


def is_self_check(text: str) -> bool:
    return bool(SELF_CHECK.match((text or "").strip()))


def plan(text: str):
    """Parse a ? / ! / self-check command. Returns Plan or None (not a CAT command)."""
    q = (text or "").strip()
    if not q:
        return None
    if is_self_check(q):
        return Plan("selfcheck")
    if q[0] not in "?!":
        return None
    m = re.match(r"([?!]+)\s*(.*)$", q, re.S)
    head, rest = m.group(1), m.group(2)
    if len(head) > 1 and (set(head) == {"?"} or set(head) == {"!"}):
        rest = head[1:] + (" " + rest if rest else "")
        head = head[0]
    if head == "?":
        topic = rest.strip().lower().rstrip("?.!") or "status"
        return Plan("query", topic=topic)
    if head == "!":
        body = rest.strip()
        word, _, tail = body.partition(" ")
        word = word.lower().rstrip(".!")
        if word == "note":
            return Plan("note", action="note", text=tail.strip())
        dry = bool(_DRY.search(body))
        if dry:
            word = _DRY.sub("", body).strip().lower() or word
        if not word or word in READ_ONLY_BANG:
            return Plan("opt_read", action=word or "check")
        if word in MUTATING_BANG:
            return Plan("opt_mutate", action=word, dry_run=dry)
        return Plan("unknown", action=word)
    return None


# -- reports ----------------------------------------------------------------------
def _fmt_unknown(d: dict) -> str:
    return "unknown (%s)" % d.get("why", "not read")


def _system_lines(p: dict) -> list:
    s, c, m, d, pr = p["system"], p["cpu"], p["memory"], p["disk"], p["processes"]
    out = ["Host: %s | OS: %s | CPUs: %s | Time: %s" % (s.get("hostname"), s.get("os"), s.get("cpus"), s.get("time"))]
    if "status" in c:
        out.append("CPU: " + _fmt_unknown(c))
    else:
        out.append("CPU: load %s %s %s (1/5/15 min), about %s%% busy" % (c["load1"], c["load5"], c["load15"], c["busy_pct"]))
    if "status" in m:
        out.append("RAM: " + _fmt_unknown(m))
    else:
        out.append("RAM: %s MB free of %s MB | Commit: %s of %s MB" % (
            m["ram_free_mb"], m["ram_total_mb"], m["commit_used_mb"], m["commit_limit_mb"]))
    if "status" in d:
        out.append("Disk: " + _fmt_unknown(d))
    else:
        out.append("Disk %s: %s GB free of %s GB (%s%% used)" % (d["path"], d["free_gb"], d["total_gb"], d["used_pct"]))
    if "status" in pr:
        out.append("Processes: " + _fmt_unknown(pr))
    else:
        out.append("Processes: %s | Top by RAM: %s" % (pr["count"], ", ".join(
            "%s %s MB" % (r["name"], r["rss_mb"]) for r in pr["top"]) or "none"))
    return out


def _listener_line(p: dict) -> str:
    l = p["listeners"]
    if "status" in l:
        return "Listening TCP ports: " + _fmt_unknown(l)
    return "Listening TCP ports: %s total, %s not loopback-only%s" % (
        l["count"], len(l["exposed"]), (" (" + ", ".join(str(x) for x in l["exposed"][:15]) + ")") if l["exposed"] else "")


def _defender_line(p: dict) -> str:
    d = p["defender"]
    if "status" in d:
        return "Defender: " + _fmt_unknown(d)
    return "Defender: real-time protection %s (%s)" % (d.get("realtime"), d.get("source"))


def _firewall_line(p: dict) -> str:
    f = p["firewall"]
    if "status" in f:
        return "Firewall: " + _fmt_unknown(f)
    return "Firewall: domain %s, private %s, public %s" % (f.get("domain"), f.get("private"), f.get("public"))


def posture_findings(p: dict) -> list:
    """Deterministic vulnerability-posture observations from what was actually read."""
    out = []
    d = p["defender"]
    if "status" not in d and str(d.get("realtime", "")).startswith("off"):
        out.append("REVIEW: Defender real-time protection reads off in the registry")
    f = p["firewall"]
    if "status" not in f:
        off = [k for k in ("domain", "private", "public") if f.get(k) == "off"]
        if off:
            out.append("REVIEW: firewall profile off: " + ", ".join(off))
    l = p["listeners"]
    if "status" not in l and l["exposed"]:
        out.append("REVIEW: %s TCP listener(s) not limited to loopback" % len(l["exposed"]))
    dk = p["disk"]
    if "status" not in dk and dk["used_pct"] >= 90:
        out.append("REVIEW: disk %s%% used" % dk["used_pct"])
    m = p["memory"]
    if "status" not in m and m["ram_total_mb"] and m["ram_free_mb"] * 10 < m["ram_total_mb"]:
        out.append("REVIEW: less than 10% of RAM free")
    unknown = [k for k in ("defender", "firewall", "listeners") if "status" in p[k]]
    if unknown:
        out.append("NOT CHECKED here: " + ", ".join(unknown) + " (unknown, not assumed safe)")
    return out or ["No posture issue found in the probes that ran"]


def _numbers(obj) -> list:
    if isinstance(obj, dict):
        return [n for v in obj.values() for n in _numbers(v)]
    if isinstance(obj, list):
        return [n for v in obj for n in _numbers(v)]
    if isinstance(obj, bool):
        return []
    return [obj] if isinstance(obj, (int, float)) else []


def evidence_for(p: dict, extra_checks=(), extra_measured=None) -> dict:
    checks = [{"name": "probe:" + k, "exit_code": 0 if "status" not in v else 1,
               "stdout": " ".join(str(x) for x in _numbers(v))} for k, v in p.items()]
    checks += list(extra_checks)
    measured = probes.measured_numbers(p)
    if isinstance(extra_measured, dict):
        measured.update(extra_measured)
    return {"checks": checks, "measured": measured}


class CatHarness:
    def __init__(self, state_path=None, probe_fn=None, optimizer_read=None, host_sections=None, host_evidence=None,
                 record_queries=False) -> None:
        # V3.1.1: ? reports are read-only unless record_queries=True asks them to update the state file
        self.record_queries = bool(record_queries)
        self.state = StateStore(state_path)
        self.probe_fn = probe_fn or probes.collect
        self.optimizer_read = optimizer_read      # callable(action) -> str, supplied by host (WRAITH)
        self.host_sections = host_sections        # callable() -> list[str], e.g. WRAITH findings/defense state
        self.host_evidence = host_evidence        # optional callable() -> (lines, measured_dict)
        self.stop = StopGuard(repeat_limit=2)

    def _path_evidence(self) -> dict:
        files = [str(self.state.path)] if self.state.exists() else []
        return {"files": files, "checks": [{"name": "cat:state", "exit_code": 0}]}

    # -- output pipeline ------------------------------------------------------
    def finish(self, text: str, evidence: dict | None = None, kind: str = "") -> Result:
        clean, found = scrub(text)
        report = run_complexity_gate(clean, evidence or {"checks": [{"name": "cat:deterministic", "exit_code": 0}]})
        fails = gate_failures(report)
        if fails:
            clean = ("[Complexity Gate held this output back: unverified or contradictory content]\n"
                     + "\n".join("- " + f for f in fails))
            clean, _ = scrub(clean)
        return Result(clean, kind, not fails, fails, scrubbed=found)

    def error(self, err: object, kind: str = "error") -> Result:
        try:
            self.stop.step(error=err)
        except Stop as stop:
            return Result("[stopped: %s]" % stop, kind, refused=True)
        return Result("ERROR: %s" % err, kind, refused=True)

    # -- ? ----------------------------------------------------------------------
    def query(self, topic: str = "status") -> Result:
        topic = (topic or "status").lower()
        if topic in ("state", "memory"):
            body = self.state.render()
            return self.finish("STATE (%s):\n%s" % (self.state.path, body.rstrip()), self._path_evidence(), "query:state")
        if topic == "help":
            return self.finish(HELP, None, "query:help")
        if topic not in Q_TOPICS:
            return self.finish("Unknown ? topic %r. Try: ? status, ? recon, ? security, ? vuln, ? state" % topic[:40],
                               None, "query:unknown")
        p = self.probe_fn()
        lines = ["WRAITH ? %s (deterministic, read-only, no model)" % topic.upper()]
        if topic in ("status", "recon"):
            lines += _system_lines(p) + [_listener_line(p), _defender_line(p), _firewall_line(p)]
        if topic in ("status", "security", "vuln", "vulnerabilities"):
            if topic != "status":
                lines += [_defender_line(p), _firewall_line(p), _listener_line(p)]
            lines.append("Posture:")
            lines += ["- " + f for f in posture_findings(p)]
        extra_measured = {}
        if self.host_evidence is not None:
            try:
                host_lines, host_meas = self.host_evidence()
                lines += list(host_lines or [])
                if isinstance(host_meas, dict):
                    extra_measured.update(host_meas)
            except Exception as exc:
                lines.append("WRAITH data: unavailable (%s)" % type(exc).__name__)
        elif self.host_sections is not None:
            try:
                lines += list(self.host_sections() or [])
            except Exception as exc:
                lines.append("WRAITH data: unavailable (%s)" % type(exc).__name__)
        if topic == "status" and self.state.exists():
            last = self.state.get("RECENT_CHECKS")
            if last:
                lines.append("State: " + "; ".join("%s=%s" % kv for kv in sorted(last.items())[-3:]))
        if self.record_queries:
            try:
                self.state.set_values("SYSTEM", {"host": p["system"].get("hostname"), "os": p["system"].get("os")})
                exposed = p["listeners"].get("exposed")
                self.state.set_values("POSTURE", {
                    "defender_realtime": p["defender"].get("realtime", "unknown"),
                    "listeners_not_loopback": len(exposed) if isinstance(exposed, list) else "unknown"})
                self.state.record_check("query_" + topic, "report generated")
            except (OSError, ValueError):
                pass
        return self.finish("\n".join(lines), evidence_for(p, extra_measured=extra_measured), "query:" + topic)

    # -- ! ----------------------------------------------------------------------
    def bang_read(self, action: str = "check") -> Result:
        action = action or "check"
        lines = ["WRAITH ! %s (deterministic, read-only)" % action.upper()]
        checks = []
        if self.optimizer_read is not None:
            wants = ("measure",) if action == "measure" else ("drift",)
            for want in wants:
                try:
                    lines.append(self.optimizer_read(want))
                    checks.append({"name": "optimizer:" + want, "exit_code": 0})
                except Exception as exc:
                    lines.append("LaptopOpt %s unavailable: %s" % (want, exc))
        else:
            lines.append("LaptopOpt: not wired in this host; no optimizer data read")
        p = self.probe_fn()
        lines += [_defender_line(p), _firewall_line(p)]
        lines.append("Mutating actions (! apply, ! enforce, ! rollback, ! optimize, ! harden) need your one-time "
                     "confirmation phrase and admin rights; they never run on their own.")
        try:
            self.state.record_check("bang_" + action, "read-only check")
        except (OSError, ValueError):
            pass
        return self.finish("\n".join(lines), evidence_for(p, checks), "opt_read:" + action)

    def bang_mutate(self, action: str, dry_run: bool = False) -> Result:
        target = MUTATE_MAP.get(action, action)
        label = target + (" dry run" if dry_run else "")
        text = ("NOT RUN. ! %s maps to LaptopOpt %s, which changes laptop settings.\n"
                "It runs only after you type the one-time confirmation phrase WRAITH shows (CONFIRM %s <code>), "
                "and it needs administrator rights.\n"
                "Or run it yourself in a terminal: wraith optimize %s%s (it asks you to type %s).\n"
                "The model can never confirm or run this." % (
                    action, label, target.upper() + (" DRYRUN" if dry_run else ""), target,
                    " --dry-run" if dry_run else "", target.upper()))
        res = self.finish(text, None, "opt_mutate:" + action)
        res.refused = True
        return res

    def note(self, text: str) -> Result:
        if not text.strip():
            return self.finish("Usage: ! note <text>", None, "note")
        try:
            line, found = self.state.append_note(text, author="owner")
        except (OSError, ValueError) as exc:
            return self.error(exc, "note")
        msg = "Note saved to %s: %s" % (self.state.path, line)
        if found:
            msg += "\n(secrets were redacted before saving)"
        return self.finish(msg, self._path_evidence(), "note")

    def run(self, text: str) -> Result | None:
        p = plan(text)
        if p is None or p.kind == "selfcheck":
            return None
        if p.kind == "query":
            return self.query(p.topic)
        if p.kind == "opt_read":
            return self.bang_read(p.action)
        if p.kind == "opt_mutate":
            return self.bang_mutate(p.action, p.dry_run)
        if p.kind == "note":
            return self.note(p.text)
        return self.finish("Unknown ! action %r. Try: ! check, ! drift, ! measure, ! note <text>, "
                           "! apply, ! enforce, ! rollback" % p.action[:40], None, "unknown")


HELP = ("? status | ? recon | ? security | ? vuln | ? state\n"
        "! check | ! drift | ! measure | ! note <text>\n"
        "! apply | ! enforce | ! rollback (confirmation + admin required)")


def main(argv=None) -> int:
    import sys
    argv = list(sys.argv[1:] if argv is None else argv)
    text = " ".join(argv) if argv else "? status"
    res = CatHarness().run(text)
    if res is None:
        print("not a CAT command")
        return 2
    print(res.text)
    return 0 if res.gate_passed and not res.refused else 1


if __name__ == "__main__":
    raise SystemExit(main())
